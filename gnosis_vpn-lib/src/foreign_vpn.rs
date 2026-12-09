//! Finds another VPN's tunnel before the first connect: our killswitch would cut it while its routes and DNS break ours.

#[cfg(target_os = "linux")]
pub(crate) use linux::active_tunnels;
#[cfg(target_os = "macos")]
pub(crate) use macos::active_tunnels;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    IO(#[from] std::io::Error),
    #[cfg(target_os = "linux")]
    #[error(transparent)]
    Rtnetlink(#[from] rtnetlink::Error),
    #[cfg(target_os = "macos")]
    #[error("cannot read the routing table: {0}")]
    Netstat(#[from] crate::shell_command_ext::Error),
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::HashSet;

    use futures_util::TryStreamExt;
    use rtnetlink::packet_route::address::{AddressMessage, AddressScope};
    use rtnetlink::packet_route::link::{InfoKind, LinkAttribute, LinkFlags, LinkInfo, LinkLayerType, LinkMessage};

    use super::Error;

    /// Names of the up WireGuard or TUN links besides `own` that carry a global address.
    pub(crate) async fn active_tunnels(own: &str) -> Result<Vec<String>, Error> {
        let (connection, handle, _) = rtnetlink::new_connection()?;
        tokio::spawn(connection);
        let links: Vec<LinkMessage> = handle.link().get().execute().try_collect().await?;
        let addresses: Vec<AddressMessage> = handle.address().get().execute().try_collect().await?;
        Ok(foreign_tunnels(&links, &addresses, own))
    }

    // A stopped VPN may leave its link up with only a link-local address; that one routes nothing.
    fn foreign_tunnels(links: &[LinkMessage], addresses: &[AddressMessage], own: &str) -> Vec<String> {
        let addressed: HashSet<u32> = addresses
            .iter()
            .filter(|address| address.header.scope == AddressScope::Universe)
            .map(|address| address.header.index)
            .collect();
        links
            .iter()
            .filter(|link| addressed.contains(&link.header.index))
            .filter_map(|link| foreign_tunnel_name(link, own))
            .collect()
    }

    // By link kind, not name or point-to-point flag: PPPoE and WWAN modem links are the WAN itself.
    fn foreign_tunnel_name(link: &LinkMessage, own: &str) -> Option<String> {
        let mut name = None;
        let mut is_tunnel = false;
        for attribute in &link.attributes {
            match attribute {
                LinkAttribute::IfName(n) => name = Some(n.clone()),
                LinkAttribute::LinkInfo(infos) => {
                    is_tunnel = infos
                        .iter()
                        .any(|info| matches!(info, LinkInfo::Kind(InfoKind::Wireguard | InfoKind::Tun)))
                }
                _ => (),
            }
        }
        let name = name?;
        let is_up = link.header.flags.contains(LinkFlags::Up);
        // TAP shares the `tun` kind but carries Ethernet, like a local VM's link.
        let is_layer3 = link.header.link_layer_type == LinkLayerType::None;
        let is_ours = name == own;
        (is_up && is_tunnel && is_layer3 && !is_ours).then_some(name)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn link(index: u32, name: &str, kind: InfoKind, up: bool) -> LinkMessage {
            layered_link(index, name, kind, LinkLayerType::None, up)
        }

        fn layered_link(index: u32, name: &str, kind: InfoKind, layer: LinkLayerType, up: bool) -> LinkMessage {
            let mut link = LinkMessage::default();
            link.header.index = index;
            link.header.link_layer_type = layer;
            if up {
                link.header.flags = LinkFlags::Up;
            }
            link.attributes = vec![
                LinkAttribute::IfName(name.to_string()),
                LinkAttribute::LinkInfo(vec![LinkInfo::Kind(kind)]),
            ];
            link
        }

        fn address(index: u32, scope: AddressScope) -> AddressMessage {
            let mut address = AddressMessage::default();
            address.header.index = index;
            address.header.scope = scope;
            address
        }

        #[test]
        fn an_addressed_tun_or_wireguard_link_is_another_vpn() {
            let links = [
                link(1, "tailscale0", InfoKind::Tun, true),
                link(2, "wg0", InfoKind::Wireguard, true),
            ];
            let addresses = [address(1, AddressScope::Universe), address(2, AddressScope::Universe)];

            let found = foreign_tunnels(&links, &addresses, "wg0_gnosisvpn");

            assert_eq!(found, ["tailscale0", "wg0"]);
        }

        #[test]
        fn our_own_down_or_unaddressed_tunnels_and_other_link_kinds_are_not() {
            let links = [
                link(1, "wg0_gnosisvpn", InfoKind::Tun, true),
                link(2, "tun0", InfoKind::Tun, false),
                link(3, "tailscale0", InfoKind::Tun, true),
                link(4, "br0", InfoKind::Bridge, true),
                layered_link(5, "tap0", InfoKind::Tun, LinkLayerType::Ether, true),
            ];
            let addresses = [
                address(1, AddressScope::Universe),
                address(2, AddressScope::Universe),
                address(3, AddressScope::Link),
                address(4, AddressScope::Universe),
                address(5, AddressScope::Universe),
            ];

            let found = foreign_tunnels(&links, &addresses, "wg0_gnosisvpn");

            assert!(found.is_empty(), "{found:?}");
        }
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::collections::HashSet;
    use std::net::IpAddr;

    use tokio::process::Command;

    use super::Error;
    use crate::shell_command_ext::{Logs, ShellCommandExt};

    /// Names of the up `utun` devices besides `own` that carry a routable IPv4 address or a default route.
    pub(crate) async fn active_tunnels(own: &str) -> Result<Vec<String>, Error> {
        let routes = Command::new("netstat").arg("-rn").run_stdout(Logs::Suppress).await?;
        let default_route_devices = default_route_devices(&routes);
        let tunnels = pnet_datalink::interfaces()
            .into_iter()
            .filter(|link| link.is_up() && is_foreign_tunnel(&link.name, own))
            .filter(|link| {
                let has_ipv4 = link.ips.iter().any(|network| is_routable_ipv4(network.ip()));
                has_ipv4 || default_route_devices.contains(link.name.as_str())
            })
            .map(|link| link.name)
            .collect();
        Ok(tunnels)
    }

    fn is_foreign_tunnel(name: &str, own: &str) -> bool {
        name.starts_with("utun") && name != own
    }

    // macOS services keep utuns up with link-local or ULA IPv6 that route nothing; a VPN has IPv4 or takes the default route.
    fn is_routable_ipv4(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => !v4.is_link_local() && !v4.is_loopback() && !v4.is_unspecified(),
            IpAddr::V6(_) => false,
        }
    }

    /// Devices of the default or split-default routes in `netstat -rn` output, both families.
    fn default_route_devices(netstat: &str) -> HashSet<&str> {
        const DEFAULT_DESTINATIONS: [&str; 5] = ["default", "0/1", "128.0/1", "::/1", "8000::/1"];
        netstat
            .lines()
            .filter_map(|line| {
                let tokens: Vec<&str> = line.split_whitespace().collect();
                let [destination, _gateway, _flags, netif, ..] = tokens[..] else {
                    return None;
                };
                DEFAULT_DESTINATIONS.contains(&destination).then_some(netif)
            })
            .collect()
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const NETSTAT: &str = "\
Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.1.254      UGScg                 en4
0/1                10.64.0.1          UGScg               utun7
10.64.0.1          10.64.0.2          UH                  utun7
128.0/1            10.64.0.1          UGSc                utun7

Internet6:
Destination                             Gateway                                 Flags               Netif Expire
default                                 fe80::3a07:16ff:fecb:4ad5%en4           UGcg                  en4
::/1                                    fd00::1                                 UGSc                utun9
fd71::/64                               link#21                                 UCS                 utun4
8000::/1                                fd00::1                                 UGSc                utun9
";

        #[test]
        fn a_utun_besides_ours_is_foreign() {
            assert!(is_foreign_tunnel("utun5", "utun8"));
            assert!(!is_foreign_tunnel("utun8", "utun8"));
            assert!(!is_foreign_tunnel("en0", "utun8"));
        }

        #[test]
        fn only_a_routable_ipv4_address_marks_a_vpn() {
            assert!(is_routable_ipv4("100.101.102.103".parse().expect("ip")));
            assert!(!is_routable_ipv4("169.254.1.1".parse().expect("ip")));
            assert!(!is_routable_ipv4("fd71::1".parse().expect("ip")));
            assert!(!is_routable_ipv4("2a01:e0a::1".parse().expect("ip")));
        }

        #[test]
        fn split_default_routes_of_either_family_mark_their_device() {
            let devices = default_route_devices(NETSTAT);

            assert_eq!(devices, HashSet::from(["en4", "utun7", "utun9"]));
        }
    }
}
