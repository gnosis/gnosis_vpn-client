//! Reads the WAN link's DNS servers for the worker, never the tunnel's, which would carry its own lookups.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;

use gnosis_vpn_lib::shell_command_ext::{Logs, ShellCommandExt};
use gnosis_vpn_lib::wan_resolver::WanLink;
use gnosis_vpn_lib::wireguard;
use tokio::process::Command;

#[cfg(target_os = "linux")]
use crate::network_info;
use crate::routing::VPN_TUNNEL_SUBNET;
#[cfg(target_os = "linux")]
use crate::routing::resolv_conf;

/// Root and the routing actor both read; the WAN is the host's, so one state serves both.
static WAN: WanTracker = WanTracker::usable();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WanState {
    Usable,
    Offline,
    NoServers,
}

/// Every network burst re-reads, so an unusable WAN is logged only when its state changes.
struct WanTracker {
    state: Mutex<WanState>,
}

impl WanTracker {
    const fn usable() -> Self {
        Self {
            state: Mutex::new(WanState::Usable),
        }
    }

    /// The previous state, when this read changed it.
    fn record(&self, next: WanState) -> Option<WanState> {
        let mut state = self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let previous = std::mem::replace(&mut *state, next);
        (previous != next).then_some(previous)
    }
}

/// Without usable servers the worker keeps the link it has.
pub async fn read() -> WanLink {
    let Some(interface) = wan_interface().await else {
        if WAN.record(WanState::Offline).is_some() {
            tracing::warn!("no WAN default route - no WAN DNS servers");
        }
        return WanLink::default();
    };
    if is_tunnel_interface(&interface) {
        return WanLink::default();
    }
    let servers = read_for(&interface).await;
    let usable: Vec<IpAddr> = servers.into_iter().filter(|ip| is_wan_server(*ip)).collect();
    let next = if usable.is_empty() {
        WanState::NoServers
    } else {
        WanState::Usable
    };
    if let Some(previous) = WAN.record(next) {
        if next == WanState::NoServers {
            tracing::warn!(%interface, "no usable WAN DNS servers");
        } else {
            tracing::info!(%interface, ?previous, "WAN usable again");
        }
    }
    WanLink {
        interface: Some(interface),
        servers: usable,
    }
}

#[cfg(target_os = "linux")]
async fn wan_interface() -> Option<String> {
    network_info::gather_ipv4_route().await.map(|route| route.interface)
}

/// The unscoped default, as the router reads it: `route get` answers through the tunnel's split routes while connected.
#[cfg(target_os = "macos")]
async fn wan_interface() -> Option<String> {
    use crate::routing::route_ops::RouteOps;
    let route_ops = crate::routing::route_ops_macos::DarwinRouteOps;
    let route = route_ops.wan_default_route(wireguard::WG_INTERFACE).await.ok()??;
    Some(route.device)
}

fn is_tunnel_interface(name: &str) -> bool {
    name == wireguard::WG_INTERFACE || name.starts_with("utun")
}

/// A loopback stub forwards from outside the worker's identity, and the tunnel subnet is the exit's.
fn is_wan_server(ip: IpAddr) -> bool {
    let (net, prefix) = VPN_TUNNEL_SUBNET;
    let tunnel_net: Ipv4Addr = net.parse().expect("valid tunnel subnet");
    let mask = u32::MAX << (32 - prefix);
    match ip {
        IpAddr::V4(v4) => {
            let in_tunnel = u32::from(v4) & mask == u32::from(tunnel_net) & mask;
            !v4.is_loopback() && !v4.is_unspecified() && !in_tunnel
        }
        IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified(),
    }
}

#[cfg(target_os = "linux")]
async fn read_for(interface: &str) -> Vec<IpAddr> {
    let resolved = Command::new("resolvectl")
        .args(["dns", interface])
        .run_stdout(Logs::Suppress)
        .await;
    if let Ok(output) = resolved {
        let servers = parse_resolvectl_dns(&output);
        if !servers.is_empty() {
            return servers;
        }
    }
    let global = Command::new("resolvectl").arg("dns").run_stdout(Logs::Suppress).await;
    if let Ok(output) = global {
        let servers = parse_resolvectl_global(&output);
        if !servers.is_empty() {
            return servers;
        }
    }
    resolv_conf_servers(&resolv_conf::Paths::system())
}

#[cfg(target_os = "linux")]
fn resolv_conf_servers(paths: &resolv_conf::Paths) -> Vec<IpAddr> {
    // Our rewrite holds the tunnel's servers and Tailscale's holds MagicDNS; the host file holds the WAN's.
    let host = resolv_conf::host_original(paths).unwrap_or_default();
    parse_resolv_conf(&host)
}

#[cfg(target_os = "macos")]
async fn read_for(interface: &str) -> Vec<IpAddr> {
    match Command::new("scutil").arg("--dns").run_stdout(Logs::Suppress).await {
        Ok(output) => parse_scutil_scoped(&output, interface),
        Err(error) => {
            tracing::warn!(%error, "scutil --dns failed");
            Vec::new()
        }
    }
}

/// `Link 2 (eth0): 192.168.1.1 fe80::1%2`; a scoped IPv6 server is useless without its scope, so it is skipped.
#[cfg(target_os = "linux")]
fn parse_resolvectl_dns(output: &str) -> Vec<IpAddr> {
    output
        .lines()
        .filter_map(|line| line.split_once("): ").map(|(_, servers)| servers))
        .flat_map(parse_ip_list)
        .collect()
}

#[cfg(target_os = "linux")]
fn parse_resolvectl_global(output: &str) -> Vec<IpAddr> {
    output
        .lines()
        .filter_map(|line| line.strip_prefix("Global:"))
        .flat_map(parse_ip_list)
        .collect()
}

#[cfg(target_os = "linux")]
fn parse_ip_list(list: &str) -> Vec<IpAddr> {
    list.split_whitespace()
        // resolvectl may append `#server-name` for DNS-over-TLS.
        .filter_map(|token| token.split('#').next())
        .filter_map(|token| token.parse().ok())
        .collect()
}

#[cfg(target_os = "linux")]
fn parse_resolv_conf(content: &str) -> Vec<IpAddr> {
    content
        .lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver"))
        .filter_map(|rest| rest.split_whitespace().next())
        .filter_map(|token| token.parse().ok())
        .collect()
}

/// The servers of the scoped resolvers bound to `interface`, in `scutil --dns` order.
#[cfg(target_os = "macos")]
fn parse_scutil_scoped(output: &str, interface: &str) -> Vec<IpAddr> {
    let Some((_, scoped)) = output.split_once("DNS configuration (for scoped queries)") else {
        return Vec::new();
    };
    let interface_tag = format!("({interface})");
    scoped
        .split("resolver #")
        .filter(|block| {
            block
                .lines()
                .any(|line| line.trim().starts_with("if_index") && line.trim_end().ends_with(&interface_tag))
        })
        .flat_map(|block| {
            block
                .lines()
                .filter(|line| line.trim().starts_with("nameserver["))
                .filter_map(|line| line.split_once(':').map(|(_, value)| value.trim()))
                .filter_map(|value| value.parse().ok())
                .collect::<Vec<IpAddr>>()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(raw: &str) -> IpAddr {
        raw.parse().expect("valid ip")
    }

    // Every network burst re-reads while the WAN is unusable; field disks are capped.
    #[test]
    fn an_unusable_wan_is_reported_only_on_entering_and_leaving() {
        let wan = WanTracker::usable();
        assert_eq!(wan.record(WanState::Offline), Some(WanState::Usable));
        assert_eq!(wan.record(WanState::Offline), None);
        assert_eq!(wan.record(WanState::NoServers), Some(WanState::Offline));
        assert_eq!(wan.record(WanState::NoServers), None);
        assert_eq!(wan.record(WanState::Usable), Some(WanState::NoServers));
        assert_eq!(wan.record(WanState::Usable), None);
    }

    #[test]
    fn the_tunnel_is_never_read_as_the_wan() {
        assert!(is_tunnel_interface(wireguard::WG_INTERFACE));
        assert!(is_tunnel_interface("utun6"));
        assert!(!is_tunnel_interface("en0"));
        assert!(!is_tunnel_interface("wlp0s20f3"));
    }

    #[test]
    fn stubs_and_tunnel_servers_are_not_wan_servers() {
        assert!(!is_wan_server(ip("127.0.0.53")));
        assert!(!is_wan_server(ip("10.128.0.1")));
        assert!(!is_wan_server(ip("::1")));
        assert!(is_wan_server(ip("192.168.1.1")));
        assert!(is_wan_server(ip("10.0.0.1")));
        assert!(is_wan_server(ip("2001:db8::53")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn resolvectl_link_servers_skip_scoped_ipv6() {
        let output = "Link 2 (wlp0s20f3): 192.168.178.1 2001:db8::1 fe80::1%2 9.9.9.9#dns.quad9.net\n";
        assert_eq!(
            parse_resolvectl_dns(output),
            vec![ip("192.168.178.1"), ip("2001:db8::1"), ip("9.9.9.9")]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn resolvectl_link_without_servers_is_empty() {
        assert!(parse_resolvectl_dns("Link 2 (eth0):\n").is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn resolvectl_global_servers() {
        let output = "Global: 1.1.1.1 8.8.8.8\nLink 2 (eth0):\nLink 5 (wg0_gnosisvpn): 10.128.0.1\n";
        assert_eq!(parse_resolvectl_global(output), vec![ip("1.1.1.1"), ip("8.8.8.8")]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn resolv_conf_nameservers() {
        let content = "# generated\nnameserver 192.168.1.1\nnameserver\tfd00::1\nsearch lan\n";
        assert_eq!(parse_resolv_conf(content), vec![ip("192.168.1.1"), ip("fd00::1")]);
    }

    #[cfg(target_os = "linux")]
    fn paths_in(dir: &tempfile::TempDir) -> resolv_conf::Paths {
        resolv_conf::Paths {
            resolv_conf: dir.path().join("resolv.conf"),
            backup: dir.path().join("resolv.conf.gnosisvpn-backup"),
            tailscale_backup: dir.path().join("resolv.pre-tailscale-backup.conf"),
        }
    }

    #[cfg(target_os = "linux")]
    const TAILSCALE: &str = "# resolv.conf(5) file generated by tailscale\n# For more info, see https://tailscale.com/s/resolvconf-overwrite\nnameserver 100.100.100.100\n";

    #[cfg(target_os = "linux")]
    #[test]
    fn tailscales_file_yields_the_servers_of_its_backup() {
        let dir = tempfile::tempdir().expect("temp dir");
        let paths = paths_in(&dir);
        std::fs::write(&paths.resolv_conf, TAILSCALE).expect("write");
        std::fs::write(&paths.tailscale_backup, "nameserver 192.168.1.1\n").expect("write");
        assert_eq!(resolv_conf_servers(&paths), vec![ip("192.168.1.1")]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tailscales_file_without_a_backup_yields_no_servers() {
        let dir = tempfile::tempdir().expect("temp dir");
        let paths = paths_in(&dir);
        std::fs::write(&paths.resolv_conf, TAILSCALE).expect("write");
        assert!(resolv_conf_servers(&paths).is_empty());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn scutil_takes_the_scoped_resolver_of_the_wan_interface() {
        let output = "\
DNS configuration

resolver #1
  nameserver[0] : 10.128.0.1
  if_index : 20 (utun6)
  flags    : Request A records

DNS configuration (for scoped queries)

resolver #1
  search domain[0] : fritz.box
  nameserver[0] : 192.168.178.1
  nameserver[1] : fd00::ca0e:14ff:fe00:1
  if_index : 6 (en0)
  flags    : Scoped, Request A records

resolver #2
  nameserver[0] : 10.128.0.1
  if_index : 20 (utun6)
  flags    : Scoped, Request A records
";
        assert_eq!(
            parse_scutil_scoped(output, "en0"),
            vec![ip("192.168.178.1"), ip("fd00::ca0e:14ff:fe00:1")]
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn scutil_without_a_scoped_section_is_empty() {
        assert!(parse_scutil_scoped("DNS configuration\n\nresolver #1\n  nameserver[0] : 1.1.1.1\n", "en0").is_empty());
    }
}
