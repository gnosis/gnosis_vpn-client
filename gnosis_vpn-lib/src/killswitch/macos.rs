use std::net::{IpAddr, Ipv6Addr};

use ipnetwork::{IpNetwork, Ipv6Network};

use super::{DNS_PORTS, LAN_MULTICAST_NETS, LAN_NETS, PfWasEnabled, TunnelAccess};
use pfctl::{DropAction, FilterRuleAction};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("{0}")]
    PacketFilter(#[from] pfctl::Error),
}

const ANCHOR_NAME: &str = "gnosis_vpn_ks";
/// Holds only the worker's pass: PF states carry no gid, but they do carry the anchor that admitted them.
const WORKER_ANCHOR_NAME: &str = "gnosis_vpn_ks_worker";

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

/// Killswitch firewall using macOS PF (packet filter).
///
/// Applies a default-drop policy via a named PF anchor (`gnosis_vpn_ks`).
/// All traffic is blocked unless it matches loopback, DHCP, NDP, the
/// WireGuard tunnel interface, or the worker's group.
pub struct Firewall {
    pf: pfctl::PfCtl,
    // Saved so reset_policy can restore PF to its original state.
    pf_was_enabled: Option<PfWasEnabled>,
    tunnel_open: bool,
    lan_locked: bool,
}

fn must_flush(tunnel_was_open: bool, tunnel_opens: bool, lan_was_locked: bool, lan_locks: bool) -> bool {
    let tunnel_closes = tunnel_was_open && !tunnel_opens;
    let lan_closes = lan_locks && !lan_was_locked;
    tunnel_closes || lan_closes
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PfRestoreAction {
    Enable,
    Disable,
}

fn pf_restore_action(was_enabled: Option<PfWasEnabled>) -> Option<PfRestoreAction> {
    was_enabled.map(|PfWasEnabled(enabled)| {
        if enabled {
            PfRestoreAction::Enable
        } else {
            PfRestoreAction::Disable
        }
    })
}

impl Firewall {
    pub fn new() -> Result<Self, Error> {
        Ok(Firewall {
            pf: pfctl::PfCtl::new()?,
            pf_was_enabled: None,
            tunnel_open: false,
            lan_locked: false,
        })
    }

    /// Capture PF's original global enablement before the killswitch changes it.
    /// The returned bit is persisted by root for crash recovery.
    pub fn capture_recovery_state(&mut self) -> Result<Option<PfWasEnabled>, Error> {
        if self.pf_was_enabled.is_none() {
            self.pf_was_enabled = Some(PfWasEnabled(self.pf.is_enabled()?));
        }
        Ok(self.pf_was_enabled)
    }

    /// Take over PF's original enablement from a previous process whose policy is kept, so a later lift restores it.
    pub fn adopt_recovery_state(&mut self, was_enabled: Option<PfWasEnabled>) {
        if self.pf_was_enabled.is_none() {
            self.pf_was_enabled = was_enabled;
        }
    }

    /// Take over the anchor a previous process kept; PF's apply never removes it on failure.
    pub fn adopt_kept_policy(&mut self) {}

    /// Apply killswitch policy: block everything except the worker gid and infrastructure.
    /// When `lan_lockdown` is false, private LAN ranges are also let through.
    pub fn apply_policy(&mut self, tunnel: &TunnelAccess, worker_gid: u32, lan_lockdown: bool) -> Result<(), Error> {
        self.enable()?;
        self.add_anchor()?;
        self.set_rules(tunnel, worker_gid, lan_lockdown)?;
        self.flush_states();
        self.tunnel_open = matches!(tunnel, TunnelAccess::Open { .. });
        self.lan_locked = lan_lockdown;
        Ok(())
    }

    /// Clears PF states only when the tunnel or the LAN closes, and only the main anchor's, so the worker's flows survive.
    pub fn reapply_policy(&mut self, tunnel: &TunnelAccess, worker_gid: u32, lan_lockdown: bool) -> Result<(), Error> {
        self.enable()?;
        self.add_anchor()?;
        self.set_rules(tunnel, worker_gid, lan_lockdown)?;
        let opens = matches!(tunnel, TunnelAccess::Open { .. });
        // PF states bypass the rules, so flows the old rules admitted would outlive the change.
        if must_flush(self.tunnel_open, opens, self.lan_locked, lan_lockdown) {
            self.clear_main_anchor_states();
        }
        self.tunnel_open = opens;
        self.lan_locked = lan_lockdown;
        Ok(())
    }

    /// Remove the killswitch anchor, restoring normal networking.
    pub fn reset_policy(&mut self) -> Result<(), Error> {
        // Run all three even on partial failure; return first error encountered.
        let rules_result = self.remove_rules();
        let anchor_result = self.remove_anchor();
        let state_result = self.restore_state();
        rules_result.and(anchor_result).and(state_result)
    }

    /// Reset a policy created by this or a previous process, restoring PF's
    /// original global enablement when that state was persisted.
    pub fn reset_policy_with_state(&mut self, was_enabled: Option<PfWasEnabled>) -> Result<(), Error> {
        if self.pf_was_enabled.is_none() {
            self.pf_was_enabled = was_enabled;
        }
        self.reset_policy()
    }

    fn enable(&mut self) -> Result<(), Error> {
        self.capture_recovery_state()?;
        Ok(self.pf.try_enable()?)
    }

    /// The worker's anchor first, so its flows are admitted there.
    fn add_anchor(&mut self) -> Result<(), Error> {
        self.pf.try_add_anchor(WORKER_ANCHOR_NAME, pfctl::AnchorKind::Filter)?;
        self.pf.try_add_anchor(ANCHOR_NAME, pfctl::AnchorKind::Scrub)?;
        self.pf.try_add_anchor(ANCHOR_NAME, pfctl::AnchorKind::Filter)?;
        Ok(())
    }

    fn set_rules(&mut self, tunnel: &TunnelAccess, worker_gid: u32, lan_lockdown: bool) -> Result<(), Error> {
        let mut worker_change = pfctl::AnchorChange::new();
        worker_change.set_filter_rules(vec![worker_rule(worker_gid)?]);
        self.pf.set_rules(WORKER_ANCHOR_NAME, worker_change)?;
        let mut anchor_change = pfctl::AnchorChange::new();
        anchor_change.set_scrub_rules(scrub_rules()?);
        anchor_change.set_filter_rules(filter_rules(tunnel, worker_gid, lan_lockdown)?);
        Ok(self.pf.set_rules(ANCHOR_NAME, anchor_change)?)
    }

    fn remove_rules(&mut self) -> Result<(), Error> {
        self.pf.flush_rules(ANCHOR_NAME, pfctl::RulesetKind::Filter)?;
        self.pf.flush_rules(ANCHOR_NAME, pfctl::RulesetKind::Scrub)?;
        self.pf.flush_rules(WORKER_ANCHOR_NAME, pfctl::RulesetKind::Filter)?;
        Ok(())
    }

    fn remove_anchor(&mut self) -> Result<(), Error> {
        self.pf.try_remove_anchor(ANCHOR_NAME, pfctl::AnchorKind::Scrub)?;
        self.pf.try_remove_anchor(ANCHOR_NAME, pfctl::AnchorKind::Filter)?;
        self.pf
            .try_remove_anchor(WORKER_ANCHOR_NAME, pfctl::AnchorKind::Filter)?;
        Ok(())
    }

    fn restore_state(&mut self) -> Result<(), Error> {
        match pf_restore_action(self.pf_was_enabled.take()) {
            Some(PfRestoreAction::Enable) => Ok(self.pf.try_enable()?),
            Some(PfRestoreAction::Disable) => Ok(self.pf.try_disable()?),
            None => Ok(()),
        }
    }

    /// Kill non-loopback PF states so new rules bind existing connections.
    fn flush_states(&mut self) {
        let states = match self.pf.get_states() {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(?e, "failed to get PF states for flushing");
                return;
            }
        };
        for state in states {
            let is_loopback = state.local_address().map(|a| a.ip().is_loopback()).unwrap_or(true); // keep state if we can't parse it
            if !is_loopback && let Err(e) = self.pf.kill_state(&state) {
                tracing::warn!(?e, "failed to kill PF state");
            }
        }
    }

    fn clear_main_anchor_states(&mut self) {
        match self.pf.clear_states(ANCHOR_NAME, pfctl::AnchorKind::Filter) {
            Ok(cleared) => tracing::debug!(cleared, "cleared the tunnel's PF states"),
            Err(error) => tracing::warn!(?error, "failed to clear the tunnel's PF states"),
        }
    }
}

#[cfg(test)]
mod worker_egress_tests {
    use super::*;

    const WORKER_GID: u32 = 26486;

    fn worker_pass_rule(gid: u32) -> pfctl::FilterRule {
        pfctl::FilterRuleBuilder::default()
            .action(FilterRuleAction::Pass)
            .quick(true)
            .direction(pfctl::Direction::Out)
            .group(gid)
            .keep_state(pfctl::StatePolicy::Keep)
            .build()
            .expect("worker pass rule")
    }

    #[test]
    fn worker_egress_passes_by_group_right_after_loopback() {
        let tunnels = [
            TunnelAccess::Closed,
            TunnelAccess::Open {
                interface: "utun9".into(),
            },
        ];
        for tunnel in tunnels {
            let rules = filter_rules(&tunnel, WORKER_GID, true).expect("filter rules");
            assert_eq!(rules.get(1), Some(&worker_pass_rule(WORKER_GID)), "{tunnel:?}");
        }
    }
}

#[cfg(test)]
mod lan_and_dns_tests {
    use super::*;

    use std::net::Ipv4Addr;

    const WORKER_GID: u32 = 26486;

    fn every_tunnel_state() -> [TunnelAccess; 3] {
        [
            TunnelAccess::Closed,
            TunnelAccess::GatewayOnly {
                interface: "utun9".into(),
                gateway: IpAddr::V4(Ipv4Addr::new(10, 128, 0, 1)),
            },
            TunnelAccess::Open {
                interface: "utun9".into(),
            },
        ]
    }

    fn dns_drop(proto: pfctl::Proto, port: u16) -> pfctl::FilterRule {
        pfctl::FilterRuleBuilder::default()
            .action(FilterRuleAction::Drop(DropAction::Drop))
            .quick(true)
            .direction(pfctl::Direction::Out)
            .proto(proto)
            .to(pfctl::Port::from(port))
            .build()
            .expect("dns drop rule")
    }

    #[test]
    fn locking_the_lan_flushes_pf_states_like_closing_the_tunnel() {
        assert!(must_flush(false, false, false, true));
        assert!(must_flush(true, false, false, false));
        assert!(!must_flush(true, true, false, false));
        assert!(!must_flush(true, true, true, false));
    }

    #[test]
    fn lan_lockdown_passes_nothing_to_or_from_the_lan() {
        let lan = lan_rules().expect("lan rules");
        for tunnel in every_tunnel_state() {
            let rules = filter_rules(&tunnel, WORKER_GID, true).expect("filter rules");
            let leaking = rules.iter().find(|rule| lan.contains(rule));
            assert_eq!(leaking, None, "{tunnel:?}");
        }
    }

    #[test]
    fn loopback_pass_is_bound_to_lo0() {
        let loopback = pfctl::FilterRuleBuilder::default()
            .action(FilterRuleAction::Pass)
            .quick(true)
            .interface("lo0")
            .keep_state(pfctl::StatePolicy::Keep)
            .build()
            .expect("loopback rule");
        for tunnel in every_tunnel_state() {
            let rules = filter_rules(&tunnel, WORKER_GID, true).expect("filter rules");
            assert_eq!(rules.first(), Some(&loopback), "{tunnel:?}");
        }
    }

    // A renew goes unicast to the server; a broadcast-only pass delays the lease to the rebind.
    #[test]
    fn a_unicast_dhcp_renew_passes_in_every_tunnel_state() {
        let renew = pfctl::FilterRuleBuilder::default()
            .action(FilterRuleAction::Pass)
            .quick(true)
            .af(pfctl::AddrFamily::Ipv4)
            .proto(pfctl::Proto::Udp)
            .direction(pfctl::Direction::Out)
            .from(pfctl::Port::from(DHCPV4_CLIENT_PORT))
            .to(pfctl::Port::from(DHCPV4_SERVER_PORT))
            .build()
            .expect("renew rule");
        for tunnel in every_tunnel_state() {
            for lan_lockdown in [true, false] {
                let rules = filter_rules(&tunnel, WORKER_GID, lan_lockdown).expect("filter rules");
                assert!(rules.contains(&renew), "{tunnel:?} lan_lockdown={lan_lockdown}");
            }
        }
    }

    #[test]
    fn dns_is_dropped_after_the_tunnel_and_before_dhcp() {
        let first_dhcp = dhcp_rules().expect("dhcp rules").remove(0);
        for tunnel in every_tunnel_state() {
            for lan_lockdown in [true, false] {
                let rules = filter_rules(&tunnel, WORKER_GID, lan_lockdown).expect("filter rules");
                let position = |rule: &pfctl::FilterRule| rules.iter().position(|candidate| candidate == rule);
                let dhcp_at = position(&first_dhcp).expect("dhcp rule");
                let tunnel_at = match &tunnel {
                    TunnelAccess::Closed => position(&worker_rule(WORKER_GID).expect("worker rule")),
                    TunnelAccess::GatewayOnly { interface, gateway } => {
                        let rest_of_tunnel = gateway_rules(interface, *gateway).expect("gateway rules").remove(2);
                        position(&rest_of_tunnel)
                    }
                    TunnelAccess::Open { interface } => position(&tunnel_rule(interface).expect("tunnel rule")),
                };
                for proto in [pfctl::Proto::Tcp, pfctl::Proto::Udp] {
                    for port in [53, 853] {
                        let dns_at = position(&dns_drop(proto, port));
                        let dns_at = dns_at.unwrap_or_else(|| panic!("no {proto:?} {port} drop for {tunnel:?}"));
                        assert!(dns_at > tunnel_at.expect("tunnel rule"), "{tunnel:?}");
                        assert!(dns_at < dhcp_at, "{tunnel:?}");
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::*;

    #[test]
    fn persisted_disabled_pf_state_requests_disable_after_anchor_cleanup() {
        assert_eq!(
            pf_restore_action(Some(PfWasEnabled(false))),
            Some(PfRestoreAction::Disable)
        );
    }

    #[test]
    fn legacy_state_does_not_change_pf_enablement() {
        assert_eq!(pf_restore_action(None), None);
    }
}

fn filter_rules(tunnel: &TunnelAccess, worker_gid: u32, lan_lockdown: bool) -> Result<Vec<pfctl::FilterRule>, Error> {
    let mut rules = vec![];

    rules.append(&mut loopback_rules()?);
    // Also here: a main anchor kept by an older root sits before the worker's.
    rules.push(worker_rule(worker_gid)?);
    // The DHCP and NDP exceptions match any interface, so the tunnel verdict must come first.
    match tunnel {
        TunnelAccess::Closed => {}
        TunnelAccess::GatewayOnly { interface, gateway } => rules.append(&mut gateway_rules(interface, *gateway)?),
        TunnelAccess::Open { interface } => rules.push(tunnel_rule(interface)?),
    }
    rules.append(&mut dns_rules()?);
    rules.append(&mut dhcp_rules()?);
    rules.append(&mut ndp_rules()?);
    if !lan_lockdown {
        rules.append(&mut lan_rules()?);
    }
    rules.append(&mut drop_rules()?);
    Ok(rules)
}

fn scrub_rules() -> Result<Vec<pfctl::ScrubRule>, Error> {
    let rule = pfctl::ScrubRuleBuilder::default()
        .action(pfctl::ScrubRuleAction::Scrub)
        .build()?;
    Ok(vec![rule])
}

fn loopback_rules() -> Result<Vec<pfctl::FilterRule>, Error> {
    let rule = pfctl::FilterRuleBuilder::default()
        .action(FilterRuleAction::Pass)
        .quick(true)
        .interface("lo0")
        .keep_state(pfctl::StatePolicy::Keep)
        .build()?;
    Ok(vec![rule])
}

/// After the tunnel verdict, so the open tunnel's resolver still answers; before the LAN passes, so LAN resolvers do not.
fn dns_rules() -> Result<Vec<pfctl::FilterRule>, Error> {
    let mut rules = vec![];
    for proto in [pfctl::Proto::Tcp, pfctl::Proto::Udp] {
        for port in DNS_PORTS {
            rules.push(
                pfctl::FilterRuleBuilder::default()
                    .action(FilterRuleAction::Drop(DropAction::Drop))
                    .quick(true)
                    .direction(pfctl::Direction::Out)
                    .proto(proto)
                    .to(pfctl::Port::from(port))
                    .build()?,
            );
        }
    }
    Ok(rules)
}

fn dhcp_rules() -> Result<Vec<pfctl::FilterRule>, Error> {
    let mut rules = vec![];

    // DHCPv4 out: src port 68 → any :67; a renew goes unicast to the server, and port 68 needs root.
    rules.push(
        pfctl::FilterRuleBuilder::default()
            .action(FilterRuleAction::Pass)
            .quick(true)
            .af(pfctl::AddrFamily::Ipv4)
            .proto(pfctl::Proto::Udp)
            .direction(pfctl::Direction::Out)
            .from(pfctl::Port::from(DHCPV4_CLIENT_PORT))
            .to(pfctl::Port::from(DHCPV4_SERVER_PORT))
            .build()?,
    );
    // DHCPv4 in: src port 67 → dst port 68
    rules.push(
        pfctl::FilterRuleBuilder::default()
            .action(FilterRuleAction::Pass)
            .quick(true)
            .af(pfctl::AddrFamily::Ipv4)
            .proto(pfctl::Proto::Udp)
            .direction(pfctl::Direction::In)
            .from(pfctl::Port::from(DHCPV4_SERVER_PORT))
            .to(pfctl::Port::from(DHCPV4_CLIENT_PORT))
            .build()?,
    );

    // DHCPv6 out: fe80::/10 port 546 → server port 547
    for &server in &DHCPV6_SERVER_ADDRS {
        rules.push(
            pfctl::FilterRuleBuilder::default()
                .action(FilterRuleAction::Pass)
                .quick(true)
                .af(pfctl::AddrFamily::Ipv6)
                .proto(pfctl::Proto::Udp)
                .direction(pfctl::Direction::Out)
                .from(pfctl::Endpoint::new(
                    IpNetwork::V6(IPV6_LINK_LOCAL),
                    pfctl::Port::from(DHCPV6_CLIENT_PORT),
                ))
                .to(pfctl::Endpoint::new(server, pfctl::Port::from(DHCPV6_SERVER_PORT)))
                .build()?,
        );
    }
    // DHCPv6 in: fe80::/10 port 547 → fe80::/10 port 546
    rules.push(
        pfctl::FilterRuleBuilder::default()
            .action(FilterRuleAction::Pass)
            .quick(true)
            .af(pfctl::AddrFamily::Ipv6)
            .proto(pfctl::Proto::Udp)
            .direction(pfctl::Direction::In)
            .from(pfctl::Endpoint::new(
                pfctl::Ip::from(IpNetwork::V6(IPV6_LINK_LOCAL)),
                pfctl::Port::from(DHCPV6_SERVER_PORT),
            ))
            .to(pfctl::Endpoint::new(
                pfctl::Ip::from(IpNetwork::V6(IPV6_LINK_LOCAL)),
                pfctl::Port::from(DHCPV6_CLIENT_PORT),
            ))
            .build()?,
    );

    Ok(rules)
}

fn ndp_rules() -> Result<Vec<pfctl::FilterRule>, Error> {
    use pfctl::{Icmp6Type, IcmpType};

    let base = || {
        let mut b = pfctl::FilterRuleBuilder::default();
        b.action(FilterRuleAction::Pass)
            .quick(true)
            .af(pfctl::AddrFamily::Ipv6)
            .proto(pfctl::Proto::IcmpV6);
        b
    };

    Ok(vec![
        // Router solicitation (133) out → ff02::2
        base()
            .direction(pfctl::Direction::Out)
            .icmp_type(IcmpType::Icmp6(Icmp6Type::RouterSol))
            .to(ROUTER_SOLICITATION_OUT_DST_ADDR)
            .build()?,
        // Router advertisement (134) in ← fe80::/10
        base()
            .direction(pfctl::Direction::In)
            .icmp_type(IcmpType::Icmp6(Icmp6Type::RouterAdv))
            .from(pfctl::Ip::from(IpNetwork::V6(IPV6_LINK_LOCAL)))
            .build()?,
        // Redirect (137) in ← fe80::/10
        base()
            .direction(pfctl::Direction::In)
            .icmp_type(IcmpType::Icmp6(Icmp6Type::Redir))
            .from(pfctl::Ip::from(IpNetwork::V6(IPV6_LINK_LOCAL)))
            .build()?,
        // Neighbor solicitation (135) out → solicited-node multicast
        base()
            .direction(pfctl::Direction::Out)
            .icmp_type(IcmpType::Icmp6(Icmp6Type::NeighbrSol))
            .to(pfctl::Ip::from(IpNetwork::V6(SOLICITED_NODE_MULTICAST)))
            .build()?,
        // Neighbor solicitation (135) out → fe80::/10
        base()
            .direction(pfctl::Direction::Out)
            .icmp_type(IcmpType::Icmp6(Icmp6Type::NeighbrSol))
            .to(pfctl::Ip::from(IpNetwork::V6(IPV6_LINK_LOCAL)))
            .build()?,
        // Neighbor solicitation (135) in ← fe80::/10
        base()
            .direction(pfctl::Direction::In)
            .icmp_type(IcmpType::Icmp6(Icmp6Type::NeighbrSol))
            .from(pfctl::Ip::from(IpNetwork::V6(IPV6_LINK_LOCAL)))
            .build()?,
        // Neighbor advertisement (136) out → fe80::/10
        base()
            .direction(pfctl::Direction::Out)
            .icmp_type(IcmpType::Icmp6(Icmp6Type::NeighbrAdv))
            .to(pfctl::Ip::from(IpNetwork::V6(IPV6_LINK_LOCAL)))
            .build()?,
        // Neighbor advertisement (136) in ← anywhere
        base()
            .direction(pfctl::Direction::In)
            .icmp_type(IcmpType::Icmp6(Icmp6Type::NeighbrAdv))
            .build()?,
    ])
}

fn tunnel_rule(interface: &str) -> Result<pfctl::FilterRule, Error> {
    Ok(pfctl::FilterRuleBuilder::default()
        .action(FilterRuleAction::Pass)
        .quick(true)
        .interface(interface)
        .keep_state(pfctl::StatePolicy::Keep)
        .build()?)
}

fn gateway_rules(interface: &str, gateway: IpAddr) -> Result<Vec<pfctl::FilterRule>, Error> {
    let out_rule = pfctl::FilterRuleBuilder::default()
        .action(FilterRuleAction::Pass)
        .quick(true)
        .direction(pfctl::Direction::Out)
        .interface(interface)
        .to(pfctl::Ip::from(IpNetwork::from(gateway)))
        .keep_state(pfctl::StatePolicy::Keep)
        .build()?;
    let in_rule = pfctl::FilterRuleBuilder::default()
        .action(FilterRuleAction::Pass)
        .quick(true)
        .direction(pfctl::Direction::In)
        .interface(interface)
        .from(pfctl::Ip::from(IpNetwork::from(gateway)))
        .keep_state(pfctl::StatePolicy::Keep)
        .build()?;
    // The LAN exceptions match any interface, so the tunnel must be shut before they run.
    let rest_of_tunnel = pfctl::FilterRuleBuilder::default()
        .action(FilterRuleAction::Drop(DropAction::Drop))
        .quick(true)
        .interface(interface)
        .build()?;
    Ok(vec![out_rule, in_rule, rest_of_tunnel])
}

/// pf matches the socket's effective gid; replies ride the state the pass keeps.
fn worker_rule(worker_gid: u32) -> Result<pfctl::FilterRule, Error> {
    Ok(pfctl::FilterRuleBuilder::default()
        .action(FilterRuleAction::Pass)
        .quick(true)
        .direction(pfctl::Direction::Out)
        .group(worker_gid)
        .keep_state(pfctl::StatePolicy::Keep)
        .build()?)
}

fn lan_rules() -> Result<Vec<pfctl::FilterRule>, Error> {
    let mut rules = vec![];
    for &net in LAN_NETS.iter().chain(&LAN_MULTICAST_NETS) {
        rules.push(
            pfctl::FilterRuleBuilder::default()
                .action(FilterRuleAction::Pass)
                .quick(true)
                .direction(pfctl::Direction::Out)
                .to(pfctl::Ip::from(net))
                .keep_state(pfctl::StatePolicy::Keep)
                .build()?,
        );
        rules.push(
            pfctl::FilterRuleBuilder::default()
                .action(FilterRuleAction::Pass)
                .quick(true)
                .direction(pfctl::Direction::In)
                .from(pfctl::Ip::from(net))
                .keep_state(pfctl::StatePolicy::Keep)
                .build()?,
        );
    }
    Ok(rules)
}

fn drop_rules() -> Result<Vec<pfctl::FilterRule>, Error> {
    // Send TCP RST / ICMP unreachable for outbound traffic (less disruptive than silent drop).
    let return_out = pfctl::FilterRuleBuilder::default()
        .action(FilterRuleAction::Drop(DropAction::Return))
        .quick(true)
        .direction(pfctl::Direction::Out)
        .build()?;
    // Silently drop everything else.
    let drop_all = pfctl::FilterRuleBuilder::default()
        .action(FilterRuleAction::Drop(DropAction::Drop))
        .quick(true)
        .build()?;
    Ok(vec![return_out, drop_all])
}
