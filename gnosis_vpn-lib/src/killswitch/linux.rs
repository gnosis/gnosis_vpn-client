//! Killswitch firewall for gnosis_vpn.
//!
//! Implements default-drop filtering via an nftables table (`gnosis_vpn_ks`).
//! All traffic is blocked unless it matches an explicit allowlist:
//! - Loopback interface
//! - DHCP (v4 + v6) client traffic
//! - NDP (IPv6 neighbor discovery)
//! - WireGuard tunnel interface — name-based matching (`meta oifname`/`iifname`)
//!   so the rule safely no-ops when `wg0_gnosisvpn` doesn't yet exist
//! - The worker's sockets, by the mark its cgroup's BPF program sets; replies by conntrack mark

use std::ffi::CString;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnetwork::{IpNetwork, Ipv6Network};

use super::{DNS_PORTS, LAN_MULTICAST_NETS, LAN_NETS, PfWasEnabled, TunnelAccess, tailnet_passes};
use crate::tailnet::{TAILNET_V4, TAILNET_V6};
use crate::worker_identity::WORKER_MARK;
use nftnl::{
    Batch, Chain, FinalizedBatch, Hook, MsgType, Policy, ProtoFamily, Rule, Table,
    expr::{self, Payload, Verdict},
    nft_expr,
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("{0}")]
    NfTables(String),
}

const TABLE_NAME: &std::ffi::CStr = c"gnosis_vpn_ks";
const IN_CHAIN_NAME: &std::ffi::CStr = c"input";
const OUT_CHAIN_NAME: &std::ffi::CStr = c"output";
const FORWARD_CHAIN_NAME: &std::ffi::CStr = c"forward";

const DHCPV4_SERVER_PORT: u16 = 67;
const DHCPV4_CLIENT_PORT: u16 = 68;
const DHCPV6_SERVER_PORT: u16 = 547;
const DHCPV6_CLIENT_PORT: u16 = 546;

const IPV6_LINK_LOCAL: Ipv6Network = Ipv6Network::new_checked(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10).unwrap();
const DHCPV6_SERVER_ADDRS: [Ipv6Addr; 2] = [
    Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2),
    Ipv6Addr::new(0xff05, 0, 0, 0, 0, 0, 1, 3),
];
const ROUTER_SOLICITATION_OUT_DST_ADDR: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);
const SOLICITED_NODE_MULTICAST: Ipv6Network =
    Ipv6Network::new_checked(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 1, 0xFF00, 0), 104).unwrap();

#[derive(Clone, Copy)]
enum Direction {
    In,
    Out,
}

#[derive(Clone, Copy)]
enum End {
    Src,
    Dst,
}

#[derive(Clone, Copy)]
enum Protocol {
    Tcp,
    Udp,
}

/// What `allow_tailnet` lets through next to an up tunnel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tailnet {
    /// The tailnet's tun link, e.g. `tailscale0`.
    pub interface: String,
}

/// Killswitch firewall using nftables.
///
/// Applies a default-drop policy: all traffic blocked unless it matches
/// loopback, DHCP, NDP, the WireGuard tunnel interface, or the worker's mark.
pub struct Firewall {
    /// A previous process's table: until an apply of ours succeeds, a failed one must not remove it.
    kept_table: bool,
}

impl Firewall {
    pub fn new() -> Result<Self, Error> {
        Ok(Firewall { kept_table: false })
    }

    /// Capture platform firewall state that must survive a daemon crash.
    /// nftables has no global enablement bit to restore.
    pub fn capture_recovery_state(&mut self) -> Result<Option<PfWasEnabled>, Error> {
        Ok(None)
    }

    /// Take over recovery state a previous process recorded for a policy that is kept.
    pub fn adopt_recovery_state(&mut self, _was_enabled: Option<PfWasEnabled>) {}

    /// Take over the table a previous process kept.
    pub fn adopt_kept_policy(&mut self) {
        self.kept_table = true;
    }

    /// Apply killswitch policy: block everything except the worker and infrastructure.
    /// When `lan_lockdown` is false, private LAN ranges are also let through.
    pub fn apply_policy(
        &mut self,
        tunnel: &TunnelAccess,
        lan_lockdown: bool,
        tailnet: Option<&Tailnet>,
    ) -> Result<(), Error> {
        let Err(error) = send_policy(tunnel, lan_lockdown, tailnet) else {
            self.kept_table = false;
            return Ok(());
        };
        if self.kept_table {
            return Err(error);
        }
        // A lost ACK can hide a committed table; don't leave a lockdown root thinks failed.
        if let Err(reset_error) = self.reset_policy() {
            tracing::warn!(error = %reset_error, "failed to remove killswitch table after failed apply");
        }
        Err(error)
    }

    /// Re-assert an already applied policy (e.g. after a network change).
    /// Applying is an atomic table replace; on failure the armed lockdown is kept.
    pub fn reapply_policy(
        &mut self,
        tunnel: &TunnelAccess,
        lan_lockdown: bool,
        tailnet: Option<&Tailnet>,
    ) -> Result<(), Error> {
        send_policy(tunnel, lan_lockdown, tailnet)
    }

    /// Remove the killswitch table, restoring normal networking.
    pub fn reset_policy(&mut self) -> Result<(), Error> {
        self.kept_table = false;
        let table = Table::new(TABLE_NAME, ProtoFamily::Inet);
        let mut batch = Batch::new();
        // Add-then-Del avoids ENOENT if the table was never created.
        batch.add(&table, MsgType::Add);
        batch.add(&table, MsgType::Del);
        send_batch(&batch.finalize())
    }

    /// Reset policy using state persisted by a previous process. Linux has no
    /// global firewall enablement bit, so the persisted value is ignored.
    pub fn reset_policy_with_state(&mut self, _was_enabled: Option<PfWasEnabled>) -> Result<(), Error> {
        self.reset_policy()
    }
}

fn send_policy(tunnel: &TunnelAccess, lan_lockdown: bool, tailnet: Option<&Tailnet>) -> Result<(), Error> {
    let table = Table::new(TABLE_NAME, ProtoFamily::Inet);
    let batch = PolicyBatch::new(&table).finalize(tunnel, lan_lockdown, tailnet);
    send_batch(&batch)
}

struct PolicyBatch<'a> {
    batch: Batch,
    in_chain: Chain<'a>,
    out_chain: Chain<'a>,
    forward_chain: Chain<'a>,
}

impl<'a> PolicyBatch<'a> {
    fn new(table: &'a Table) -> Self {
        let mut batch = Batch::new();

        // Add/Del/Add atomically replaces any existing table on re-apply.
        batch.add(table, MsgType::Add);
        batch.add(table, MsgType::Del);
        batch.add(table, MsgType::Add);

        let mut in_chain = Chain::new(IN_CHAIN_NAME, table);
        in_chain.set_hook(Hook::In, 0);
        in_chain.set_policy(Policy::Drop);
        batch.add(&in_chain, MsgType::Add);

        let mut out_chain = Chain::new(OUT_CHAIN_NAME, table);
        out_chain.set_hook(Hook::Out, 0);
        out_chain.set_policy(Policy::Drop);
        batch.add(&out_chain, MsgType::Add);

        let mut forward_chain = Chain::new(FORWARD_CHAIN_NAME, table);
        forward_chain.set_hook(Hook::Forward, 0);
        forward_chain.set_policy(Policy::Drop);
        batch.add(&forward_chain, MsgType::Add);

        PolicyBatch {
            batch,
            in_chain,
            out_chain,
            forward_chain,
        }
    }

    fn finalize(mut self, tunnel: &TunnelAccess, lan_lockdown: bool, tailnet: Option<&Tailnet>) -> FinalizedBatch {
        self.add_loopback_rules();
        self.add_worker_rules();
        // The DHCP and NDP exceptions match any interface, so the tunnel verdict must come first.
        match tunnel {
            TunnelAccess::Closed => {}
            TunnelAccess::GatewayOnly { interface, gateway } => self.add_gateway_rules(interface, *gateway),
            TunnelAccess::Open { interface } => self.add_tunnel_rules(interface),
        }
        if let Some(tailnet) = tailnet.filter(|_| tailnet_passes(tunnel)) {
            self.add_tailnet_rules(&tailnet.interface);
        }
        self.add_dns_drop_rules();
        self.add_dhcp_client_rules();
        self.add_ndp_rules();
        if !lan_lockdown {
            self.add_lan_rules();
        }
        self.batch.finalize()
    }

    fn add_loopback_rules(&mut self) {
        let mut out_rule = Rule::new(&self.out_chain);
        check_iface_by_name(&mut out_rule, Direction::Out, "lo");
        out_rule.add_expr(&Verdict::Accept);
        self.batch.add(&out_rule, MsgType::Add);

        let mut in_rule = Rule::new(&self.in_chain);
        check_iface_by_name(&mut in_rule, Direction::In, "lo");
        in_rule.add_expr(&Verdict::Accept);
        self.batch.add(&in_rule, MsgType::Add);
    }

    /// The worker passes by identity in every state; replies follow the conntrack mark set on the way out.
    fn add_worker_rules(&mut self) {
        let mut out_rule = Rule::new(&self.out_chain);
        out_rule.add_expr(&nft_expr!(meta mark));
        out_rule.add_expr(&nft_expr!(cmp == WORKER_MARK));
        out_rule.add_expr(&nft_expr!(ct mark set));
        out_rule.add_expr(&Verdict::Accept);
        self.batch.add(&out_rule, MsgType::Add);

        let mut in_rule = Rule::new(&self.in_chain);
        in_rule.add_expr(&nft_expr!(ct mark));
        in_rule.add_expr(&nft_expr!(cmp == WORKER_MARK));
        in_rule.add_expr(&Verdict::Accept);
        self.batch.add(&in_rule, MsgType::Add);
    }

    /// After the tunnel verdict, so the open tunnel's resolver still answers; before the LAN accepts, so LAN resolvers do not.
    fn add_dns_drop_rules(&mut self) {
        for chain in &[&self.out_chain, &self.forward_chain] {
            for protocol in [Protocol::Tcp, Protocol::Udp] {
                for port in DNS_PORTS {
                    let mut rule = Rule::new(chain);
                    check_port(&mut rule, protocol, End::Dst, port);
                    rule.add_expr(&Verdict::Drop);
                    self.batch.add(&rule, MsgType::Add);
                }
            }
        }
    }

    fn add_dhcp_client_rules(&mut self) {
        // Outgoing DHCPv4 request: src port 68, any dst port 67; a renew goes unicast to the server, and port 68 needs root.
        let mut renew_rule = Rule::new(&self.out_chain);
        renew_rule.add_expr(&nft_expr!(meta nfproto));
        renew_rule.add_expr(&nft_expr!(cmp == libc::NFPROTO_IPV4 as u8));
        check_port(&mut renew_rule, Protocol::Udp, End::Src, DHCPV4_CLIENT_PORT);
        check_port(&mut renew_rule, Protocol::Udp, End::Dst, DHCPV4_SERVER_PORT);
        renew_rule.add_expr(&Verdict::Accept);
        self.batch.add(&renew_rule, MsgType::Add);
        // Forwarded DHCPv4 request: broadcast only, since port 68 proves nothing about a guest behind this host.
        let mut forward_rule = Rule::new(&self.forward_chain);
        check_port(&mut forward_rule, Protocol::Udp, End::Src, DHCPV4_CLIENT_PORT);
        check_ip(&mut forward_rule, End::Dst, IpAddr::V4(Ipv4Addr::BROADCAST));
        check_port(&mut forward_rule, Protocol::Udp, End::Dst, DHCPV4_SERVER_PORT);
        forward_rule.add_expr(&Verdict::Accept);
        self.batch.add(&forward_rule, MsgType::Add);
        // Incoming DHCPv4 response: src port 67, dst port 68
        for chain in &[&self.in_chain, &self.forward_chain] {
            let mut rule = Rule::new(chain);
            check_port(&mut rule, Protocol::Udp, End::Src, DHCPV4_SERVER_PORT);
            check_port(&mut rule, Protocol::Udp, End::Dst, DHCPV4_CLIENT_PORT);
            rule.add_expr(&Verdict::Accept);
            self.batch.add(&rule, MsgType::Add);
        }
        // Outgoing DHCPv6 request: src fe80::/10, src port 546, dst ff02::1:2/ff05::1:3, dst port 547
        for chain in &[&self.out_chain, &self.forward_chain] {
            for &server in &DHCPV6_SERVER_ADDRS {
                let mut rule = Rule::new(chain);
                check_net(&mut rule, End::Src, IPV6_LINK_LOCAL);
                check_port(&mut rule, Protocol::Udp, End::Src, DHCPV6_CLIENT_PORT);
                check_ip(&mut rule, End::Dst, IpAddr::V6(server));
                check_port(&mut rule, Protocol::Udp, End::Dst, DHCPV6_SERVER_PORT);
                rule.add_expr(&Verdict::Accept);
                self.batch.add(&rule, MsgType::Add);
            }
        }
        // Incoming DHCPv6 response: src fe80::/10 port 547, dst fe80::/10 port 546
        for chain in &[&self.in_chain, &self.forward_chain] {
            let mut rule = Rule::new(chain);
            check_net(&mut rule, End::Src, IPV6_LINK_LOCAL);
            check_port(&mut rule, Protocol::Udp, End::Src, DHCPV6_SERVER_PORT);
            check_net(&mut rule, End::Dst, IPV6_LINK_LOCAL);
            check_port(&mut rule, Protocol::Udp, End::Dst, DHCPV6_CLIENT_PORT);
            rule.add_expr(&Verdict::Accept);
            self.batch.add(&rule, MsgType::Add);
        }
    }

    fn add_ndp_rules(&mut self) {
        // Outgoing Router solicitation (type 133): dst ff02::2
        for chain in &[&self.out_chain, &self.forward_chain] {
            let mut rule = Rule::new(chain);
            check_ip(&mut rule, End::Dst, IpAddr::V6(ROUTER_SOLICITATION_OUT_DST_ADDR));
            check_icmpv6(&mut rule, 133, 0);
            rule.add_expr(&Verdict::Accept);
            self.batch.add(&rule, MsgType::Add);
        }
        // Incoming Router advertisement (type 134): src fe80::/10
        for chain in &[&self.in_chain, &self.forward_chain] {
            let mut rule = Rule::new(chain);
            check_net(&mut rule, End::Src, IPV6_LINK_LOCAL);
            check_icmpv6(&mut rule, 134, 0);
            rule.add_expr(&Verdict::Accept);
            self.batch.add(&rule, MsgType::Add);
        }
        // Incoming Redirect (type 137): src fe80::/10
        for chain in &[&self.in_chain, &self.forward_chain] {
            let mut rule = Rule::new(chain);
            check_net(&mut rule, End::Src, IPV6_LINK_LOCAL);
            check_icmpv6(&mut rule, 137, 0);
            rule.add_expr(&Verdict::Accept);
            self.batch.add(&rule, MsgType::Add);
        }
        // Outgoing Neighbor solicitation (type 135): dst solicited-node multicast
        for chain in &[&self.out_chain, &self.forward_chain] {
            let mut rule = Rule::new(chain);
            check_net(&mut rule, End::Dst, SOLICITED_NODE_MULTICAST);
            check_icmpv6(&mut rule, 135, 0);
            rule.add_expr(&Verdict::Accept);
            self.batch.add(&rule, MsgType::Add);
        }
        // Outgoing Neighbor solicitation (type 135): dst fe80::/10
        for chain in &[&self.out_chain, &self.forward_chain] {
            let mut rule = Rule::new(chain);
            check_net(&mut rule, End::Dst, IPV6_LINK_LOCAL);
            check_icmpv6(&mut rule, 135, 0);
            rule.add_expr(&Verdict::Accept);
            self.batch.add(&rule, MsgType::Add);
        }
        // Incoming Neighbor solicitation (type 135): src fe80::/10
        for chain in &[&self.in_chain, &self.forward_chain] {
            let mut rule = Rule::new(chain);
            check_net(&mut rule, End::Src, IPV6_LINK_LOCAL);
            check_icmpv6(&mut rule, 135, 0);
            rule.add_expr(&Verdict::Accept);
            self.batch.add(&rule, MsgType::Add);
        }
        // Outgoing Neighbor advertisement (type 136): dst fe80::/10
        for chain in &[&self.out_chain, &self.forward_chain] {
            let mut rule = Rule::new(chain);
            check_net(&mut rule, End::Dst, IPV6_LINK_LOCAL);
            check_icmpv6(&mut rule, 136, 0);
            rule.add_expr(&Verdict::Accept);
            self.batch.add(&rule, MsgType::Add);
        }
        // Incoming Neighbor advertisement (type 136)
        for chain in &[&self.in_chain, &self.forward_chain] {
            let mut rule = Rule::new(chain);
            check_icmpv6(&mut rule, 136, 0);
            rule.add_expr(&Verdict::Accept);
            self.batch.add(&rule, MsgType::Add);
        }
    }

    fn add_tunnel_rules(&mut self, interface: &str) {
        // Allow all traffic through the tunnel (name-based: safe when interface doesn't exist yet)
        let mut out_rule = Rule::new(&self.out_chain);
        check_iface_by_name(&mut out_rule, Direction::Out, interface);
        out_rule.add_expr(&Verdict::Accept);
        self.batch.add(&out_rule, MsgType::Add);

        let mut in_rule = Rule::new(&self.in_chain);
        check_iface_by_name(&mut in_rule, Direction::In, interface);
        in_rule.add_expr(&Verdict::Accept);
        self.batch.add(&in_rule, MsgType::Add);

        // Forward out through tunnel
        let mut fwd_out_rule = Rule::new(&self.forward_chain);
        check_iface_by_name(&mut fwd_out_rule, Direction::Out, interface);
        fwd_out_rule.add_expr(&Verdict::Accept);
        self.batch.add(&fwd_out_rule, MsgType::Add);

        // Forward in from tunnel only if ESTABLISHED — prevents unsolicited traffic leaking in
        let established_bits = nftnl::expr::ct::States::ESTABLISHED.bits();
        let mut fwd_in_rule = Rule::new(&self.forward_chain);
        check_iface_by_name(&mut fwd_in_rule, Direction::In, interface);
        fwd_in_rule.add_expr(&nft_expr!(ct state));
        fwd_in_rule.add_expr(&nft_expr!(bitwise mask established_bits, xor 0u32));
        fwd_in_rule.add_expr(&nft_expr!(cmp != 0u32));
        fwd_in_rule.add_expr(&Verdict::Accept);
        self.batch.add(&fwd_in_rule, MsgType::Add);
    }

    /// Before the DNS drop, so MagicDNS answers; tailscaled's own WAN traffic rides our tunnel.
    fn add_tailnet_rules(&mut self, interface: &str) {
        for net in [TAILNET_V4, TAILNET_V6] {
            let mut out_rule = Rule::new(&self.out_chain);
            check_iface_by_name(&mut out_rule, Direction::Out, interface);
            check_net(&mut out_rule, End::Dst, net);
            out_rule.add_expr(&Verdict::Accept);
            self.batch.add(&out_rule, MsgType::Add);

            let mut in_rule = Rule::new(&self.in_chain);
            check_iface_by_name(&mut in_rule, Direction::In, interface);
            check_net(&mut in_rule, End::Src, net);
            in_rule.add_expr(&Verdict::Accept);
            self.batch.add(&in_rule, MsgType::Add);
        }
    }

    fn add_gateway_rules(&mut self, interface: &str, gateway: IpAddr) {
        let mut out_rule = Rule::new(&self.out_chain);
        check_iface_by_name(&mut out_rule, Direction::Out, interface);
        check_ip(&mut out_rule, End::Dst, gateway);
        out_rule.add_expr(&Verdict::Accept);
        self.batch.add(&out_rule, MsgType::Add);

        let mut in_rule = Rule::new(&self.in_chain);
        check_iface_by_name(&mut in_rule, Direction::In, interface);
        check_ip(&mut in_rule, End::Src, gateway);
        in_rule.add_expr(&Verdict::Accept);
        self.batch.add(&in_rule, MsgType::Add);

        // The LAN exceptions match any interface, so the tunnel must be shut before they run.
        let drops = [
            (&self.out_chain, Direction::Out),
            (&self.in_chain, Direction::In),
            (&self.forward_chain, Direction::Out),
            (&self.forward_chain, Direction::In),
        ];
        for (chain, direction) in drops {
            let mut drop_rule = Rule::new(chain);
            check_iface_by_name(&mut drop_rule, direction, interface);
            drop_rule.add_expr(&Verdict::Drop);
            self.batch.add(&drop_rule, MsgType::Add);
        }
    }

    fn add_lan_rules(&mut self) {
        for chain in &[&self.out_chain, &self.forward_chain] {
            for &net in &LAN_NETS {
                let mut rule = Rule::new(chain);
                check_net(&mut rule, End::Dst, net);
                rule.add_expr(&Verdict::Accept);
                self.batch.add(&rule, MsgType::Add);
            }
            for &net in &LAN_MULTICAST_NETS {
                let mut rule = Rule::new(chain);
                check_net(&mut rule, End::Dst, net);
                rule.add_expr(&Verdict::Accept);
                self.batch.add(&rule, MsgType::Add);
            }
        }
        for &net in &LAN_NETS {
            let mut rule = Rule::new(&self.in_chain);
            check_net(&mut rule, End::Src, net);
            rule.add_expr(&Verdict::Accept);
            self.batch.add(&rule, MsgType::Add);
        }
        for &net in &LAN_MULTICAST_NETS {
            let mut rule = Rule::new(&self.in_chain);
            check_net(&mut rule, End::Src, net);
            rule.add_expr(&Verdict::Accept);
            self.batch.add(&rule, MsgType::Add);
        }
    }
}

/// Match interface by name (safe to use for non-existent interfaces — rule simply never matches).
fn check_iface_by_name(rule: &mut Rule<'_>, direction: Direction, iface: &str) {
    let cstr = CString::new(iface).expect("interface name contains null byte");
    rule.add_expr(&match direction {
        Direction::In => nft_expr!(meta iifname),
        Direction::Out => nft_expr!(meta oifname),
    });
    rule.add_expr(&nft_expr!(cmp == expr::InterfaceName::Exact(cstr)));
}

fn check_ip(rule: &mut Rule<'_>, end: End, ip: IpAddr) {
    check_l3proto(rule, ip);
    rule.add_expr(&match (ip, end) {
        (IpAddr::V4(..), End::Src) => nft_expr!(payload ipv4 saddr),
        (IpAddr::V4(..), End::Dst) => nft_expr!(payload ipv4 daddr),
        (IpAddr::V6(..), End::Src) => nft_expr!(payload ipv6 saddr),
        (IpAddr::V6(..), End::Dst) => nft_expr!(payload ipv6 daddr),
    });
    match ip {
        IpAddr::V4(addr) => rule.add_expr(&nft_expr!(cmp == addr)),
        IpAddr::V6(addr) => rule.add_expr(&nft_expr!(cmp == addr)),
    }
}

fn check_net(rule: &mut Rule<'_>, end: End, net: impl Into<IpNetwork>) {
    let net = net.into();
    check_l3proto(rule, net.ip());
    rule.add_expr(&match (net, end) {
        (IpNetwork::V4(_), End::Src) => nft_expr!(payload ipv4 saddr),
        (IpNetwork::V4(_), End::Dst) => nft_expr!(payload ipv4 daddr),
        (IpNetwork::V6(_), End::Src) => nft_expr!(payload ipv6 saddr),
        (IpNetwork::V6(_), End::Dst) => nft_expr!(payload ipv6 daddr),
    });
    // Bitwise-AND the packet address with the subnet mask, then compare against the network address
    match net {
        IpNetwork::V4(_) => rule.add_expr(&nft_expr!(bitwise mask net.mask(), xor 0u32)),
        IpNetwork::V6(_) => rule.add_expr(&nft_expr!(bitwise mask net.mask(), xor &[0u16; 8][..])),
    }
    rule.add_expr(&nft_expr!(cmp == net.ip()));
}

fn check_port(rule: &mut Rule<'_>, protocol: Protocol, end: End, port: u16) {
    check_l4proto(rule, protocol);
    rule.add_expr(&match (protocol, end) {
        (Protocol::Tcp, End::Src) => nft_expr!(payload tcp sport),
        (Protocol::Tcp, End::Dst) => nft_expr!(payload tcp dport),
        (Protocol::Udp, End::Src) => nft_expr!(payload udp sport),
        (Protocol::Udp, End::Dst) => nft_expr!(payload udp dport),
    });
    rule.add_expr(&nft_expr!(cmp == port.to_be()));
}

fn check_icmpv6(rule: &mut Rule<'_>, type_: u8, code: u8) {
    rule.add_expr(&nft_expr!(meta l4proto));
    rule.add_expr(&nft_expr!(cmp == libc::IPPROTO_ICMPV6 as u8));
    rule.add_expr(&Payload::Transport(nftnl::expr::TransportHeaderField::Icmpv6(
        nftnl::expr::Icmpv6HeaderField::Type,
    )));
    rule.add_expr(&nft_expr!(cmp == type_));
    rule.add_expr(&Payload::Transport(nftnl::expr::TransportHeaderField::Icmpv6(
        nftnl::expr::Icmpv6HeaderField::Code,
    )));
    rule.add_expr(&nft_expr!(cmp == code));
}

fn check_l3proto(rule: &mut Rule<'_>, ip: IpAddr) {
    let proto = match ip {
        IpAddr::V4(_) => libc::NFPROTO_IPV4 as u8,
        IpAddr::V6(_) => libc::NFPROTO_IPV6 as u8,
    };
    rule.add_expr(&nft_expr!(meta nfproto));
    rule.add_expr(&nft_expr!(cmp == proto));
}

fn check_l4proto(rule: &mut Rule<'_>, protocol: Protocol) {
    let proto = match protocol {
        Protocol::Tcp => libc::IPPROTO_TCP as u8,
        Protocol::Udp => libc::IPPROTO_UDP as u8,
    };
    rule.add_expr(&nft_expr!(meta l4proto));
    rule.add_expr(&nft_expr!(cmp == proto));
}

fn send_batch(batch: &FinalizedBatch) -> Result<(), Error> {
    let socket = mnl::Socket::new(mnl::Bus::Netfilter)
        .map_err(|e| Error::NfTables(format!("failed to open netlink socket: {e}")))?;
    let portid = socket.portid();

    socket
        .send_all(batch)
        .map_err(|e| Error::NfTables(format!("failed to send batch: {e}")))?;

    let mut buffer = vec![0; nftnl::nft_nlmsg_maxsize() as usize];
    let mut expected_seqs = batch.sequence_numbers();

    while !expected_seqs.is_empty() {
        let messages = socket
            .recv(&mut buffer[..])
            .map_err(|e| Error::NfTables(format!("failed to receive netlink response: {e}")))?;
        for message in messages {
            let message = message.map_err(|e| Error::NfTables(format!("netlink message error: {e}")))?;
            let expected_seq = expected_seqs
                .next()
                .ok_or_else(|| Error::NfTables("unexpected ACK from netfilter".into()))?;
            mnl::cb_run(message, expected_seq, portid)
                .map_err(|e| Error::NfTables(format!("netlink ACK error: {e}")))?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::Ipv4Addr;

    fn open_tunnel() -> TunnelAccess {
        TunnelAccess::Open {
            interface: "wg0_gnosisvpn".into(),
        }
    }

    #[test]
    fn gateway_only_accepts_the_gateway_and_drops_the_rest_of_the_tunnel() {
        let table = Table::new(TABLE_NAME, ProtoFamily::Inet);
        let gateway_only = TunnelAccess::GatewayOnly {
            interface: "wg0_gnosisvpn".into(),
            gateway: IpAddr::V4(Ipv4Addr::new(10, 128, 0, 1)),
        };
        let count = |batch: &FinalizedBatch| batch.sequence_numbers().len();
        for lan_lockdown in [true, false] {
            let closed = PolicyBatch::new(&table).finalize(&TunnelAccess::Closed, lan_lockdown, None);
            let gateway = PolicyBatch::new(&table).finalize(&gateway_only, lan_lockdown, None);
            let open = PolicyBatch::new(&table).finalize(&open_tunnel(), lan_lockdown, None);

            assert_eq!(count(&gateway) - count(&closed), 6);
            assert_eq!(count(&open) - count(&closed), 4);
        }
    }

    #[test]
    fn tailnet_adds_two_accept_pairs_only_with_a_tunnel() {
        let table = Table::new(TABLE_NAME, ProtoFamily::Inet);
        let count = |batch: &FinalizedBatch| batch.sequence_numbers().len();
        let tailnet = test_tailnet();
        let gateway_only = TunnelAccess::GatewayOnly {
            interface: "wg0_gnosisvpn".into(),
            gateway: IpAddr::V4(Ipv4Addr::new(10, 128, 0, 1)),
        };
        for tunnel in [open_tunnel(), gateway_only] {
            let without = PolicyBatch::new(&table).finalize(&tunnel, false, None);
            let with = PolicyBatch::new(&table).finalize(&tunnel, false, Some(&tailnet));
            assert_eq!(count(&with) - count(&without), 4, "{tunnel:?}");
        }
        let without = PolicyBatch::new(&table).finalize(&TunnelAccess::Closed, false, None);
        let with = PolicyBatch::new(&table).finalize(&TunnelAccess::Closed, false, Some(&tailnet));
        assert_eq!(count(&with), count(&without));
    }

    #[test]
    fn policy_batch_carries_no_ip_set() {
        let table = Table::new(TABLE_NAME, ProtoFamily::Inet);
        let batch = PolicyBatch::new(&table).finalize(&open_tunnel(), false, None);
        let bytes: Vec<u8> = batch.iter().flatten().copied().collect();

        for set_name in [c"allowed_v4", c"allowed_v6"] {
            let name = set_name.to_bytes_with_nul();
            let carries_set = bytes.windows(name.len()).any(|window| window == name);
            assert!(!carries_set, "batch carries set {set_name:?}");
        }
    }

    const TEST_NET_IFACE: &str = "gvpntest0";
    const PUBLIC_HOST: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);
    const LAN_IFACE: &str = "gvpnlan0";
    const LAN_HOST: Ipv4Addr = Ipv4Addr::new(192, 168, 77, 1);
    const TUNNEL_HOST: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
    const TAILNET_IFACE: &str = "gvpnts0";
    const TAILNET_PEER: Ipv4Addr = Ipv4Addr::new(100, 101, 102, 103);
    const MAGIC_DNS: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);

    fn test_tailnet() -> Tailnet {
        Tailnet {
            interface: TAILNET_IFACE.into(),
        }
    }

    /// Sends to a tailnet peer and to MagicDNS under `tunnel`, then resets.
    fn send_on_tailnet(tunnel: &TunnelAccess, tailnet: Option<&Tailnet>) -> [std::io::Result<usize>; 2] {
        let _net = route_into_dummy(TAILNET_IFACE, "100.64.0.0/10");
        let mut firewall = Firewall::new().expect("firewall");
        firewall.apply_policy(tunnel, false, tailnet).expect("apply policy");
        let peer = send_udp(TAILNET_PEER, None);
        let magic_dns = send_udp_to_port(MAGIC_DNS, 53, None);
        firewall.reset_policy().expect("reset policy");
        [peer, magic_dns]
    }

    // Needs CAP_NET_ADMIN: unshare -rn <test binary> --ignored --test-threads=1 netns_
    #[test]
    #[ignore]
    fn netns_tailnet_passes_with_a_tunnel() {
        let [peer, _] = send_on_tailnet(&open_tunnel(), Some(&test_tailnet()));
        peer.expect("tailnet traffic was dropped next to the open tunnel");
    }

    // Needs CAP_NET_ADMIN: unshare -rn <test binary> --ignored --test-threads=1 netns_
    #[test]
    #[ignore]
    fn netns_magicdns_passes_on_the_tailnet() {
        let [_, magic_dns] = send_on_tailnet(&open_tunnel(), Some(&test_tailnet()));
        magic_dns.expect("MagicDNS was dropped next to the open tunnel");
    }

    // Needs CAP_NET_ADMIN: unshare -rn <test binary> --ignored --test-threads=1 netns_
    #[test]
    #[ignore]
    fn netns_tailnet_is_dropped_while_closed() {
        let [peer, magic_dns] = send_on_tailnet(&TunnelAccess::Closed, Some(&test_tailnet()));
        assert_dropped(peer, "tailnet traffic passed while Closed");
        assert_dropped(magic_dns, "MagicDNS passed while Closed");
    }

    // Needs CAP_NET_ADMIN: unshare -rn <test binary> --ignored --test-threads=1 netns_
    #[test]
    #[ignore]
    fn netns_tailnet_is_dropped_when_not_allowed() {
        let [peer, magic_dns] = send_on_tailnet(&open_tunnel(), None);
        assert_dropped(peer, "tailnet traffic passed without allow_tailnet");
        assert_dropped(magic_dns, "MagicDNS passed without allow_tailnet");
    }

    /// Routes `net` into a dummy link, so a send reaches the output hook; dropping it deletes the link.
    #[must_use = "dropping it deletes the link at once"]
    struct DummyNet {
        iface: String,
    }

    fn route_into_dummy(iface: &str, net: &str) -> DummyNet {
        ip(&["link", "add", iface, "type", "dummy"]);
        let dummy = DummyNet {
            iface: iface.to_string(),
        };
        ip(&["link", "set", iface, "up"]);
        ip(&["route", "replace", net, "dev", iface]);
        dummy
    }

    // Later tests in the same namespace, root's routing tests among them, must not route through this link.
    impl Drop for DummyNet {
        fn drop(&mut self) {
            let _ = std::process::Command::new("ip")
                .args(["link", "del", self.iface.as_str()])
                .status();
        }
    }

    fn ip(args: &[&str]) {
        let status = std::process::Command::new("ip").args(args).status().expect("ip");
        assert!(status.success(), "ip {args:?}");
    }

    fn route_test_net() -> DummyNet {
        route_into_dummy(TEST_NET_IFACE, "198.51.100.0/24")
    }

    fn route_lan_net() -> DummyNet {
        route_into_dummy(LAN_IFACE, "192.168.77.0/24")
    }

    fn route_tunnel_net() -> DummyNet {
        route_into_dummy("wg0_gnosisvpn", "203.0.113.0/24")
    }

    fn send_udp(to: Ipv4Addr, mark: Option<u32>) -> std::io::Result<usize> {
        send_udp_to_port(to, 9, mark)
    }

    fn send_udp_to_port(to: Ipv4Addr, port: u16, mark: Option<u32>) -> std::io::Result<usize> {
        let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)?;
        if let Some(mark) = mark {
            socket.set_mark(mark).expect("set SO_MARK");
        }
        let address = std::net::SocketAddrV4::new(to, port);
        socket.send_to(b"probe", &address.into())
    }

    fn assert_dropped(sent: std::io::Result<usize>, what: &str) {
        let error = sent.expect_err(what);
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied, "{what}");
    }

    // Needs CAP_NET_ADMIN: unshare -rn <test binary> --ignored --test-threads=1 netns_
    #[test]
    #[ignore]
    fn netns_lan_lockdown_drops_unmarked_lan_traffic() {
        let _net = route_lan_net();
        let mut firewall = Firewall::new().expect("firewall");
        for tunnel in [TunnelAccess::Closed, open_tunnel()] {
            firewall.apply_policy(&tunnel, true, None).expect("apply policy");
            let sent = send_udp(LAN_HOST, None);
            firewall.reset_policy().expect("reset policy");
            assert_dropped(sent, "unmarked LAN send passed under LAN lockdown");
        }
    }

    // Needs CAP_NET_ADMIN: unshare -rn <test binary> --ignored --test-threads=1 netns_
    #[test]
    #[ignore]
    fn netns_marked_worker_reaches_the_lan_under_lan_lockdown() {
        let _net = route_lan_net();
        let mut firewall = Firewall::new().expect("firewall");
        firewall
            .apply_policy(&TunnelAccess::Closed, true, None)
            .expect("apply policy");
        let sent = send_udp(LAN_HOST, Some(WORKER_MARK));
        firewall.reset_policy().expect("reset policy");
        sent.expect("marked LAN send was dropped");
    }

    // Needs CAP_NET_ADMIN: unshare -rn <test binary> --ignored --test-threads=1 netns_
    #[test]
    #[ignore]
    fn netns_lan_traffic_passes_without_lan_lockdown() {
        let _net = route_lan_net();
        let mut firewall = Firewall::new().expect("firewall");
        firewall
            .apply_policy(&TunnelAccess::Closed, false, None)
            .expect("apply policy");
        let sent = send_udp(LAN_HOST, None);
        firewall.reset_policy().expect("reset policy");
        sent.expect("unmarked LAN send was dropped with LAN allowed");
    }

    // Needs CAP_NET_ADMIN: unshare -rn <test binary> --ignored --test-threads=1 netns_
    #[test]
    #[ignore]
    fn netns_dns_to_a_lan_resolver_is_dropped_with_lan_allowed() {
        let _net = route_lan_net();
        let mut firewall = Firewall::new().expect("firewall");
        firewall
            .apply_policy(&TunnelAccess::Closed, false, None)
            .expect("apply policy");
        let plain = send_udp_to_port(LAN_HOST, 53, None);
        let encrypted = send_udp_to_port(LAN_HOST, 853, None);
        let worker = send_udp_to_port(LAN_HOST, 53, Some(WORKER_MARK));
        firewall.reset_policy().expect("reset policy");
        assert_dropped(plain, "DNS to a LAN resolver passed");
        assert_dropped(encrypted, "DNS over TLS to a LAN resolver passed");
        worker.expect("the worker's DNS was dropped");
    }

    // Needs CAP_NET_ADMIN: unshare -rn <test binary> --ignored --test-threads=1 netns_
    #[test]
    #[ignore]
    fn netns_dns_through_the_open_tunnel_passes() {
        let _net = route_tunnel_net();
        let mut firewall = Firewall::new().expect("firewall");
        firewall.apply_policy(&open_tunnel(), true, None).expect("apply policy");
        let sent = send_udp_to_port(TUNNEL_HOST, 53, None);
        firewall.reset_policy().expect("reset policy");
        sent.expect("DNS through the open tunnel was dropped");
    }

    // Needs CAP_NET_ADMIN: unshare -rn <test binary> --ignored --test-threads=1 netns_
    #[test]
    #[ignore]
    fn netns_unmarked_traffic_is_dropped() {
        let _net = route_test_net();
        let mut firewall = Firewall::new().expect("firewall");
        firewall
            .apply_policy(&TunnelAccess::Closed, true, None)
            .expect("apply policy");

        let sent = send_udp(PUBLIC_HOST, None);
        firewall.reset_policy().expect("reset policy");

        let error = sent.expect_err("unmarked send passed the killswitch");
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }

    // Needs CAP_NET_ADMIN: unshare -rn <test binary> --ignored --test-threads=1 netns_
    #[test]
    #[ignore]
    fn netns_marked_worker_traffic_passes_to_any_address() {
        let _net = route_test_net();
        let mut firewall = Firewall::new().expect("firewall");
        firewall
            .apply_policy(&TunnelAccess::Closed, true, None)
            .expect("apply policy");

        let sent = send_udp(PUBLIC_HOST, Some(WORKER_MARK));
        firewall.reset_policy().expect("reset policy");

        sent.expect("marked send was dropped");
    }

    // Needs CAP_NET_ADMIN; a throwaway user+net namespace works: unshare -rn <test binary> --ignored
    #[test]
    #[ignore]
    fn arms_and_rearms_every_tunnel_state() {
        let mut firewall = Firewall::new().expect("firewall");
        let gateway_only = TunnelAccess::GatewayOnly {
            interface: "wg0_gnosisvpn".into(),
            gateway: IpAddr::V4(Ipv4Addr::new(10, 128, 0, 1)),
        };
        firewall.apply_policy(&gateway_only, true, None).expect("apply policy");
        firewall
            .reapply_policy(&open_tunnel(), true, None)
            .expect("reapply policy");
        firewall.reset_policy().expect("reset policy");
    }

    // Root's startup block must not remove the table that kept the host blocked so far.
    // Needs CAP_NET_ADMIN: unshare -rn <test binary> --ignored --test-threads=1 netns_
    #[test]
    #[ignore]
    fn netns_a_failed_first_apply_leaves_an_adopted_table_in_place() {
        let _net = route_test_net();
        let mut previous_root = Firewall::new().expect("firewall");
        previous_root
            .apply_policy(&TunnelAccess::Closed, true, None)
            .expect("apply policy");
        let mut firewall = Firewall::new().expect("firewall");
        firewall.adopt_kept_policy();
        // The kernel rejects interface names of IFNAMSIZ (16) bytes and more.
        let rejected = TunnelAccess::Open {
            interface: "x".repeat(16),
        };

        let applied = firewall.apply_policy(&rejected, true, None);
        let sent = send_udp(PUBLIC_HOST, None);
        firewall.reset_policy().expect("reset policy");

        assert!(applied.is_err());
        assert_eq!(sent.map_err(|error| error.raw_os_error()), Err(Some(libc::EPERM)));
    }

    fn send_to_dhcp_server(src_port: u16) -> std::io::Result<usize> {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, src_port))?;
        socket.send_to(b"dhcp", (PUBLIC_HOST, DHCPV4_SERVER_PORT))
    }

    // A unicast renew goes straight to the server; dropping it delays the lease to the broadcast rebind.
    // Needs CAP_NET_ADMIN: unshare -rn <test binary> --ignored --test-threads=1 netns_
    #[test]
    #[ignore]
    fn netns_unicast_dhcp_renew_reaches_the_server() {
        let _net = route_test_net();
        let mut firewall = Firewall::new().expect("firewall");
        firewall
            .apply_policy(&TunnelAccess::Closed, true, None)
            .expect("apply policy");

        let other_port = send_to_dhcp_server(5067);
        let renew = send_to_dhcp_server(DHCPV4_CLIENT_PORT);
        firewall.reset_policy().expect("reset policy");

        assert_eq!(other_port.map_err(|error| error.raw_os_error()), Err(Some(libc::EPERM)));
        assert!(renew.is_ok(), "{renew:?}");
    }

    // The renew exception names IPv4's DHCP ports; an IPv6 datagram between them is no DHCP.
    // Needs CAP_NET_ADMIN: unshare -rn <test binary> --ignored --test-threads=1 netns_
    #[test]
    #[ignore]
    fn netns_ipv6_between_the_dhcpv4_ports_is_dropped() {
        let _net = route_test_net();
        ip(&["addr", "add", "2001:db8::2/64", "dev", TEST_NET_IFACE, "nodad"]);
        let mut firewall = Firewall::new().expect("firewall");
        firewall
            .apply_policy(&TunnelAccess::Closed, true, None)
            .expect("apply policy");

        let sent = std::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, DHCPV4_CLIENT_PORT)).and_then(|socket| {
            socket.send_to(
                b"dhcp",
                (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), DHCPV4_SERVER_PORT),
            )
        });
        firewall.reset_policy().expect("reset policy");

        assert_eq!(sent.map_err(|error| error.raw_os_error()), Err(Some(libc::EPERM)));
    }

    const HOP_SOURCE: &str = "203.0.113.1";

    /// A veth pair whose far end forwards to the test net, so packets this host sends from 203.0.113.1 arrive as forwarded.
    struct ForwardingHop;

    impl ForwardingHop {
        fn add() -> ForwardingHop {
            ip(&["link", "add", "gvpn-va", "type", "veth", "peer", "name", "gvpn-vb"]);
            let hop = ForwardingHop;
            ip(&["addr", "add", "203.0.113.1/24", "dev", "gvpn-va"]);
            ip(&["link", "set", "gvpn-va", "up"]);
            ip(&["link", "set", "gvpn-vb", "up"]);
            sysctl("net/ipv4/ip_forward", "1");
            sysctl("net/ipv4/conf/all/rp_filter", "0");
            sysctl("net/ipv4/conf/gvpn-vb/rp_filter", "0");
            sysctl("net/ipv4/conf/gvpn-vb/accept_local", "1");
            let far_end_mac = link_field("gvpn-vb", |link| link["address"].as_str().map(str::to_string));
            let public_host = PUBLIC_HOST.to_string();
            ip(&["neigh", "add", &public_host, "lladdr", &far_end_mac, "dev", "gvpn-va"]);
            ip(&["route", "add", &public_host, "dev", "gvpn-va", "table", "100"]);
            ip(&["rule", "add", "from", HOP_SOURCE, "iif", "lo", "lookup", "100"]);
            hop
        }

        /// Sends one DHCP-shaped datagram that leaves through the hop and comes back in to be forwarded.
        fn send_to_dhcp_server(&self) {
            let source: Ipv4Addr = HOP_SOURCE.parse().expect("hop source");
            let socket = std::net::UdpSocket::bind((source, DHCPV4_CLIENT_PORT)).expect("bind");
            socket
                .send_to(b"dhcp", (PUBLIC_HOST, DHCPV4_SERVER_PORT))
                .expect("the output chain lets the renew out");
        }
    }

    impl Drop for ForwardingHop {
        fn drop(&mut self) {
            let _ = std::process::Command::new("ip")
                .args(["rule", "del", "from", HOP_SOURCE, "iif", "lo", "lookup", "100"])
                .status();
            let _ = std::process::Command::new("ip")
                .args(["link", "del", "gvpn-va"])
                .status();
        }
    }

    fn sysctl(key: &str, value: &str) {
        std::fs::write(format!("/proc/sys/{key}"), value).unwrap_or_else(|error| panic!("{key}: {error}"));
    }

    fn link_field<T>(link: &str, field: impl Fn(&serde_json::Value) -> Option<T>) -> T {
        let output = std::process::Command::new("ip")
            .args(["-j", "-s", "link", "show", link])
            .output()
            .expect("ip");
        let links: serde_json::Value = serde_json::from_slice(&output.stdout).expect("ip json");
        field(&links[0]).expect("link field")
    }

    fn test_net_tx_packets() -> u64 {
        link_field(TEST_NET_IFACE, |link| link["stats64"]["tx"]["packets"].as_u64())
    }

    // A VM or container behind this host must not reach any :67 past the block, only the broadcast.
    // Needs CAP_NET_ADMIN: unshare -rn <test binary> --ignored --test-threads=1 netns_
    #[test]
    #[ignore]
    fn netns_a_forwarded_unicast_to_a_dhcp_server_port_is_dropped() {
        let _net = route_test_net();
        let hop = ForwardingHop::add();
        let mut firewall = Firewall::new().expect("firewall");

        let before_block = test_net_tx_packets();
        hop.send_to_dhcp_server();
        std::thread::sleep(std::time::Duration::from_millis(200));
        let forwarded_unblocked = test_net_tx_packets() - before_block;

        firewall
            .apply_policy(&TunnelAccess::Closed, true, None)
            .expect("apply policy");
        let before = test_net_tx_packets();
        hop.send_to_dhcp_server();
        std::thread::sleep(std::time::Duration::from_millis(200));
        let forwarded_blocked = test_net_tx_packets() - before;
        firewall.reset_policy().expect("reset policy");

        assert_eq!(forwarded_unblocked, 1, "the hop forwards without the block");
        assert_eq!(forwarded_blocked, 0);
    }
}
