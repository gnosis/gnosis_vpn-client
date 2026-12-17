//! Embedded WireGuard data plane built on NepTUN's sans-IO `Tunn`.
//!
//! This module owns the userspace WireGuard tunnel that replaces the external
//! `wg`/`wg-quick` tooling. It has two layers:
//!
//! - [`tunnel::WgTunnel`]: a synchronous single-peer WireGuard state machine that
//!   turns packets and datagrams into owned byte buffers - the entire protocol
//!   surface, unit-testable against a second `WgTunnel`.
//! - [`pump::run`]: the async pump that carries packets between the local TUN
//!   device and a network endpoint.
//!
//! The pump's network side is the raw `HoprSession` spliced directly in-process
//! (see `session`): no loopback UDP hop and no local listener. This module is
//! pure, unprivileged worker-side code; root only provisions the TUN device.

mod pump;
mod session;
mod stats;
#[cfg(unix)]
mod tun;
mod tunnel;

use neptun::noise::errors::WireGuardError;

pub(crate) use pump::STATS_SAMPLE_PERIOD;
pub use pump::{NetworkReceiver, NetworkSender, PumpExit, TunReceiver, TunSender, run};
pub(crate) use session::CloseOnDrop;
pub use session::{SESSION_CLOSE_BUDGET, SessionReceiver, SessionSender};
pub(crate) use stats::HISTORY_CAPACITY;
pub use stats::{TunnelStatsSample, WgTunnelStats};
#[cfg(unix)]
pub use tun::{PLATFORM_TUN_HEADER_LEN, TunReader, TunWriter, tun_endpoints};
pub use tunnel::{Outputs, TimerTick, TunnelEngine, WgTunnel};

/// Upper bound on a single IP packet or WireGuard datagram the pump buffers.
/// WG at MTU 1420 yields ciphertext up to ~1452 bytes; 2048 leaves headroom.
pub(crate) const MAX_FRAME: usize = 2048;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// Kept apart from `Io` so a dead device can be told from a broken session.
    #[error("tun device error: {0}")]
    Tun(std::io::Error),
    #[error(transparent)]
    Key(#[from] crate::wireguard::Error),
    #[error("failed to initialize wireguard tunnel: {0}")]
    Tunn(&'static str),
    #[error("wireguard protocol error: {0:?}")]
    WireGuard(WireGuardError),
    #[error("unexpected tunnel state: {0}")]
    Unexpected(&'static str),
}
