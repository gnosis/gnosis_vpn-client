use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnetwork::{IpNetwork, Ipv4Network, Ipv6Network};
use serde::{Deserialize, Serialize};

/// What the armed killswitch lets through the WireGuard tunnel interface.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TunnelAccess {
    /// No tunnel yet.
    Closed,
    /// Only the gateway, so the exit's payment confirmation can be pinged while user traffic waits.
    GatewayOnly {
        interface: String,
        gateway: IpAddr,
    },
    Open {
        interface: String,
    },
}

/// Why root left the killswitch unarmed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LockdownError {
    /// Its default-drop would cut these tunnels, and their routes and DNS clash with ours.
    #[error("another VPN is active on {}", .interfaces.join(", "))]
    OtherVpnActive { interfaces: Vec<String> },
    #[error("{message}")]
    Failed { message: String },
}

/// RFC-1918 private ranges + link-local + IPv6 ULA/link-local.
/// Traffic to/from these networks is allowed when lan_lockdown is false.
/// Mirrors Mullvad's ALLOWED_LAN_NETS.
pub(super) const LAN_NETS: [IpNetwork; 6] = [
    IpNetwork::V4(Ipv4Network::new_checked(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap()),
    IpNetwork::V4(Ipv4Network::new_checked(Ipv4Addr::new(172, 16, 0, 0), 12).unwrap()),
    IpNetwork::V4(Ipv4Network::new_checked(Ipv4Addr::new(192, 168, 0, 0), 16).unwrap()),
    IpNetwork::V4(Ipv4Network::new_checked(Ipv4Addr::new(169, 254, 0, 0), 16).unwrap()),
    IpNetwork::V6(Ipv6Network::new_checked(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10).unwrap()),
    IpNetwork::V6(Ipv6Network::new_checked(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7).unwrap()),
];

/// Multicast/broadcast ranges allowed alongside LAN traffic.
/// Mirrors Mullvad's ALLOWED_LAN_MULTICAST_NETS.
pub(super) const LAN_MULTICAST_NETS: [IpNetwork; 8] = [
    IpNetwork::V4(Ipv4Network::new_checked(Ipv4Addr::new(255, 255, 255, 255), 32).unwrap()),
    IpNetwork::V4(Ipv4Network::new_checked(Ipv4Addr::new(224, 0, 0, 0), 24).unwrap()),
    IpNetwork::V4(Ipv4Network::new_checked(Ipv4Addr::new(239, 0, 0, 0), 8).unwrap()),
    IpNetwork::V6(Ipv6Network::new_checked(Ipv6Addr::new(0xff01, 0, 0, 0, 0, 0, 0, 0), 16).unwrap()),
    IpNetwork::V6(Ipv6Network::new_checked(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0), 16).unwrap()),
    IpNetwork::V6(Ipv6Network::new_checked(Ipv6Addr::new(0xff03, 0, 0, 0, 0, 0, 0, 0), 16).unwrap()),
    IpNetwork::V6(Ipv6Network::new_checked(Ipv6Addr::new(0xff04, 0, 0, 0, 0, 0, 0, 0), 16).unwrap()),
    IpNetwork::V6(Ipv6Network::new_checked(Ipv6Addr::new(0xff05, 0, 0, 0, 0, 0, 0, 0), 16).unwrap()),
];

cfg_if::cfg_if! {
    if #[cfg(target_os = "linux")] {
        mod linux;
        pub use linux::{Error, Firewall};
    } else if #[cfg(target_os = "macos")] {
        mod macos;
        pub use macos::{Error, Firewall};
    }
}
