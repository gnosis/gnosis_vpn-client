//! Tailscale next to the tunnel: which link is the tailnet, and (macOS) where its control and DERP servers are.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnetwork::{IpNetwork, Ipv4Network, Ipv6Network};

#[cfg(target_os = "macos")]
pub mod control;

/// Tailscale's CGNAT range for node addresses.
pub const TAILNET_V4: IpNetwork = IpNetwork::V4(Ipv4Network::new_checked(Ipv4Addr::new(100, 64, 0, 0), 10).unwrap());
/// Tailscale's ULA prefix for node addresses.
pub const TAILNET_V6: IpNetwork =
    IpNetwork::V6(Ipv6Network::new_checked(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0), 48).unwrap());

/// A link whose global addresses all lie in the tailnet ranges; a link without any routes nothing.
pub fn is_tailnet(global_addresses: &[IpAddr]) -> bool {
    let in_tailnet = |ip: &IpAddr| TAILNET_V4.contains(*ip) || TAILNET_V6.contains(*ip);
    !global_addresses.is_empty() && global_addresses.iter().all(in_tailnet)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("ip")
    }

    #[test]
    fn tailnet_addresses_are_the_cgnat_range_and_the_tailscale_ula() {
        assert!(is_tailnet(&[ip("100.101.102.103")]));
        assert!(is_tailnet(&[ip("100.101.102.103"), ip("fd7a:115c:a1e0::1")]));
        assert!(is_tailnet(&[ip("fd7a:115c:a1e0:ab12::1")]));
    }

    #[test]
    fn tailnet_addresses_exclude_any_other_global_address() {
        assert!(!is_tailnet(&[]));
        assert!(!is_tailnet(&[ip("100.101.102.103"), ip("10.8.0.2")]));
        assert!(!is_tailnet(&[ip("100.128.0.1")]));
        assert!(!is_tailnet(&[ip("fd00::1")]));
    }
}
