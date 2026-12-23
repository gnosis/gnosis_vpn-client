//! Platform-agnostic route manipulation abstraction.
//!
//! Defines the [`RouteOps`] trait the static routers in `routing::linux` and `routing::macos` use.
//!
//! **Limitation:** All operations are IPv4-only. IPv6 routing is not supported.
//!
//! Platform-specific implementations:
//! - Linux: type `NetlinkRouteOps` in module `routing::route_ops_linux` (via rtnetlink)
//! - macOS: type `DarwinRouteOps` in module `routing::route_ops_macos`

use async_trait::async_trait;
use std::net::Ipv4Addr;

use super::Error;

/// A snapshot of the WAN default route.
#[derive(Debug, Clone, PartialEq)]
pub struct WanRoute {
    /// Outbound interface name (e.g. "en0", "wlan0").
    pub device: String,
    /// Next-hop gateway IP, if any.
    pub gateway: Option<String>,
    /// Preferred source address (local IP the kernel would stamp on outbound packets).
    /// `None` when the platform does not expose this (e.g. macOS with no inet address).
    pub src_ip: Option<Ipv4Addr>,
}

/// Abstraction over platform routing table operations.
#[async_trait]
pub trait RouteOps: Send + Sync {
    /// The WAN default route: the `main` default not via `exclude_iface` (the VPN tunnel).
    ///
    /// Returns `None` when WAN connectivity is gone entirely.
    /// The returned [`WanRoute`] includes the preferred source address (local IP),
    /// which lets `wan_changed()` detect DHCP reassignments on the same interface.
    async fn wan_default_route(&self, exclude_iface: &str) -> Result<Option<WanRoute>, Error>;

    /// The default route via `device`, or `None` once the interface lost it (removed, down, route deleted).
    ///
    /// Used by `wan_changed()` to detect DHCP reassignments on the original WAN device without
    /// triggering a false reconnect when a second network interface is added.
    async fn default_route_via(&self, device: &str) -> Result<Option<WanRoute>, Error>;

    /// Add a route: destination via optional gateway through device.
    async fn route_add(&self, dest: &str, gateway: Option<&str>, device: &str) -> Result<(), Error>;

    /// Delete a route by destination and device.
    async fn route_del(&self, dest: &str, device: &str) -> Result<(), Error>;
}

/// Removes `routes`; the ones that fail are returned so they stay recorded for the sweep.
pub async fn remove_routes(ops: &impl RouteOps, routes: Vec<(String, String)>) -> Vec<(String, String)> {
    let mut failed = Vec::new();
    for (dest, device) in routes {
        if let Err(error) = ops.route_del(&dest, &device).await {
            tracing::warn!(%error, %dest, %device, "failed to remove route");
            failed.push((dest, device));
        }
    }
    failed
}

/// Watching only the setup's device keeps a second interface coming up from reading as a WAN change.
pub async fn wan_moved(ops: &impl RouteOps, snapshot: Option<&WanRoute>) -> Result<bool, Error> {
    let Some(snapshot) = snapshot else {
        return Ok(true);
    };
    let Some(current) = ops.default_route_via(&snapshot.device).await? else {
        return Ok(true);
    };
    Ok(current.src_ip != snapshot.src_ip || current.gateway != snapshot.gateway)
}
