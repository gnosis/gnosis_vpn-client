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
    use std::net::IpAddr;

    use super::Error;

    /// Names of the up `utun` devices besides `own` that carry a routable address.
    pub(crate) async fn active_tunnels(own: &str) -> Result<Vec<String>, Error> {
        let tunnels = pnet_datalink::interfaces()
            .into_iter()
            .filter(|link| link.is_up() && is_foreign_tunnel(&link.name, own))
            .filter(|link| link.ips.iter().any(|network| is_routable(network.ip())))
            .map(|link| link.name)
            .collect();
        Ok(tunnels)
    }

    fn is_foreign_tunnel(name: &str, own: &str) -> bool {
        name.starts_with("utun") && name != own
    }

    // The system keeps utun0-3 up with only link-local IPv6 for its own services.
    fn is_routable(ip: IpAddr) -> bool {
        let is_link_local = match ip {
            IpAddr::V4(v4) => v4.is_link_local(),
            IpAddr::V6(v6) => v6.is_unicast_link_local(),
        };
        !is_link_local && !ip.is_loopback() && !ip.is_unspecified()
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_utun_with_a_routable_address_besides_ours_is_another_vpn() {
            assert!(is_foreign_tunnel("utun5", "utun8"));
            assert!(!is_foreign_tunnel("utun8", "utun8"));
            assert!(!is_foreign_tunnel("en0", "utun8"));
            assert!(is_routable("100.101.102.103".parse().expect("ip")));
            assert!(!is_routable("fe80::1".parse().expect("ip")));
        }
    }
}
