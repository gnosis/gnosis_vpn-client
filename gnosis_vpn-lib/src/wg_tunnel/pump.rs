//! The async pump: a single task that carries packets between the local TUN
//! device and a `HoprSession` byte stream, driving a [`TunnelEngine`] in the
//! middle.
//!
//! It is deliberately a single `tokio::select!` loop over four endpoint halves
//! rather than a task-per-direction with a shared, locked `Tunn`: the loop owns
//! the engine outright (no mutex), and every `WriteToNetwork` becomes exactly one
//! `send` on the session, upholding WireGuard's one-datagram-per-frame contract.
//! Writes are awaited inline, so a slow session applies real backpressure to the
//! TUN reader - replacing the old UDP bridge's silent-drop ingress queue.

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use std::time::Duration;

use super::Error;
use super::stats::TunnelStatsSample;
use super::tunnel::TunnelEngine;

/// Cadence of NepTUN's timer processing, matching its own device loop.
const TIMER_PERIOD: Duration = Duration::from_millis(250);

/// Sample tunnel stats every Nth timer tick rather than every tick: `rtt_ms`
/// and handshake age barely change between WireGuard handshakes (~2 min
/// apart), so sampling every 250ms would mostly record duplicates. Every 16th
/// tick is ~4s.
const STATS_SAMPLE_EVERY_N_TICKS: u32 = 16;
pub(crate) const STATS_SAMPLE_PERIOD: Duration = TIMER_PERIOD.saturating_mul(STATS_SAMPLE_EVERY_N_TICKS);

/// Longest a single session/TUN write may block before the pump treats the
/// endpoint as wedged and tears down so the connection can be re-established.
/// Legitimate backpressure resolves in milliseconds; this only bounds a hang so
/// that expiry detection and reconnect can never be gated forever on a stuck
/// write.
const SEND_TIMEOUT: Duration = Duration::from_secs(30);

/// Number of inbound datagrams over which the decapsulation-failure rate is
/// evaluated. Small enough to react within a few seconds of traffic, large enough
/// that isolated replays/reorderings over the mixnet never trip the guard.
const DECAP_FAILURE_WINDOW: u32 = 256;

/// Reconnect if more than this fraction (expressed as `1/N`th's numerator over the
/// window) of a window's datagrams failed to decapsulate. `> window / 2` means a
/// majority failing - far above the near-zero failure rate of a healthy stream, so
/// only a genuinely desynced session (e.g. coalesced frames) trips it.
const DECAP_FAILURE_MAJORITY_DIVISOR: u32 = 2;

/// Writes whole WireGuard datagrams to the session. Each call MUST become a
/// single session write so datagram boundaries survive as message frames.
#[async_trait::async_trait]
pub trait NetworkSender: Send {
    async fn send(&mut self, datagram: &[u8]) -> std::io::Result<()>;

    /// Signal end-of-stream; `HoprSession` has no `Drop`, so a dropped session leaks at the exit.
    async fn close(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Lets a caller lend the sender to [`run`] and still close it after cancellation.
#[async_trait::async_trait]
impl<T: NetworkSender + ?Sized> NetworkSender for &mut T {
    async fn send(&mut self, datagram: &[u8]) -> std::io::Result<()> {
        (**self).send(datagram).await
    }

    async fn close(&mut self) -> std::io::Result<()> {
        (**self).close().await
    }
}

/// Reads whole WireGuard datagrams from the session, one per call, or `None` on
/// clean close. Implementations must be cancel-safe (a single read, since this is
/// polled inside `select!`) and MUST NOT report a length greater than `buf.len()`.
///
/// The "exactly one datagram per `recv`" property holds because the production
/// network side - the spliced `HoprSession` - is a segmented frame transport sized
/// so one WG data datagram maps 1:1 onto one frame, and its read layer never merges
/// two frames into one read (see `session`'s "Frame boundaries" note for the full
/// argument). The in-memory channel double used in tests preserves boundaries by
/// construction.
#[async_trait::async_trait]
pub trait NetworkReceiver: Send {
    async fn recv(&mut self, buf: &mut [u8]) -> std::io::Result<Option<usize>>;
}

/// Writes whole IP packets to the local TUN device.
#[async_trait::async_trait]
pub trait TunSender: Send {
    async fn send(&mut self, packet: &[u8]) -> std::io::Result<()>;
}

/// Reads whole IP packets from the local TUN device, one per call, or `None` on
/// close. Must be cancel-safe and MUST NOT report a length greater than
/// `buf.len()`.
#[async_trait::async_trait]
pub trait TunReceiver: Send {
    async fn recv(&mut self, buf: &mut [u8]) -> std::io::Result<Option<usize>>;
}

/// Why the pump loop returned.
#[derive(Debug, PartialEq, Eq)]
pub enum PumpExit {
    /// The peer's WireGuard session expired; the caller should reconnect.
    Expired,
    /// The session (network) side closed.
    NetworkClosed,
    /// The TUN side closed.
    TunClosed,
    /// Inbound datagrams failed to decapsulate at a rate high enough that the
    /// session stream is presumed desynced (e.g. a transport that coalesced two
    /// datagrams into one read); the caller should reconnect a fresh session.
    DecapStalled,
}

/// Outcome of a bounded write to an endpoint.
enum Sent {
    Ok,
    /// The endpoint closed cleanly (broken pipe / connection reset).
    Closed,
}

/// Classify a timeout-wrapped write: a clean close (broken pipe/reset) is a
/// normal teardown signal, a timeout or any other io error is fatal.
fn classify(result: Result<std::io::Result<()>, tokio::time::error::Elapsed>) -> Result<Sent, Error> {
    match result {
        Err(_elapsed) => Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "endpoint write timed out",
        ))),
        Ok(Ok(())) => Ok(Sent::Ok),
        Ok(Err(e))
            if matches!(
                e.kind(),
                std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
            ) =>
        {
            Ok(Sent::Closed)
        }
        Ok(Err(e)) => Err(Error::Io(e)),
    }
}

async fn send_network<NS: NetworkSender>(net_tx: &mut NS, datagram: &[u8]) -> Result<Sent, Error> {
    classify(tokio::time::timeout(SEND_TIMEOUT, net_tx.send(datagram)).await)
}

async fn send_tun<TS: TunSender>(tun_tx: &mut TS, packet: &[u8]) -> Result<Sent, Error> {
    match classify(tokio::time::timeout(SEND_TIMEOUT, tun_tx.send(packet)).await) {
        Err(Error::Io(e)) => Err(Error::Tun(e)),
        other => other,
    }
}

/// Run the pump until an endpoint closes, the session expires, or a fatal error
/// occurs. Sends a handshake initiation up front so the tunnel comes up without
/// waiting for the first application packet.
///
/// Network writes are awaited inline, so a slow session backpressures the TUN
/// reader (the intended replacement for the old silent-drop queue). This does
/// mean a long outbound write briefly delays inbound and timer servicing
/// (head-of-line), which is acceptable since the mixnet, not WG crypto, is the
/// bottleneck; the send timeout bound guarantees a wedged write can never
/// stall expiry detection and reconnect forever.
///
/// `handshake_done` is cancelled once the first WireGuard session exists.
pub async fn run<E, NS, NR, TS, TR>(
    mut engine: E,
    mut net_tx: NS,
    mut net_rx: NR,
    mut tun_tx: TS,
    mut tun_rx: TR,
    sample_sender: mpsc::Sender<TunnelStatsSample>,
    handshake_done: CancellationToken,
) -> Result<PumpExit, Error>
where
    E: TunnelEngine + Send + 'static,
    // Borrowed rather than owned by callers that must close the session afterwards.
    NS: NetworkSender,
    NR: NetworkReceiver + 'static,
    TS: TunSender + 'static,
    TR: TunReceiver + 'static,
{
    let initiation = engine.handshake_initiation()?;
    if let Sent::Closed = send_network(&mut net_tx, &initiation).await? {
        return Ok(PumpExit::NetworkClosed);
    }

    let mut tun_buf = vec![0u8; super::MAX_FRAME];
    let mut net_buf = vec![0u8; super::MAX_FRAME];
    // Delay the first tick a full period; the handshake was just sent above.
    let mut timer = tokio::time::interval_at(tokio::time::Instant::now() + TIMER_PERIOD, TIMER_PERIOD);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    // Sliding window over inbound datagrams: if a majority fail to decapsulate the
    // session stream has desynced (a healthy stream fails on nothing but the odd
    // replay), so tear down for a fresh session rather than degrade silently.
    let mut decap_window_total: u32 = 0;
    let mut decap_window_failures: u32 = 0;
    let mut timer_ticks: u32 = 0;

    loop {
        tokio::select! {
            // Outbound: a plaintext IP packet from the local TUN device.
            read = tun_rx.recv(&mut tun_buf) => {
                match read.map_err(Error::Tun)? {
                    None => return Ok(PumpExit::TunClosed),
                    Some(n) => {
                        debug_assert!(n <= tun_buf.len(), "TunReceiver reported oversized read");
                        if let Some(datagram) = engine.encapsulate(&tun_buf[..n])?
                            && let Sent::Closed = send_network(&mut net_tx, &datagram).await?
                        {
                            return Ok(PumpExit::NetworkClosed);
                        }
                    }
                }
            }
            // Inbound: a WireGuard datagram from the session.
            read = net_rx.recv(&mut net_buf) => {
                match read? {
                    None => return Ok(PumpExit::NetworkClosed),
                    Some(n) => {
                        debug_assert!(n <= net_buf.len(), "NetworkReceiver reported oversized read");
                        let outputs = engine.decapsulate(&net_buf[..n])?;
                        // Only an inbound handshake response can create the session, so checking here is enough.
                        let first_session =
                            !handshake_done.is_cancelled() && engine.stats().time_since_last_handshake.is_some();
                        if first_session {
                            handshake_done.cancel();
                        }
                        // Stragglers for a previous incarnation say nothing about this stream's health.
                        if !outputs.stale_receiver {
                            decap_window_total += 1;
                            if outputs.decap_failed {
                                decap_window_failures += 1;
                            }
                        }
                        if decap_window_total >= DECAP_FAILURE_WINDOW {
                            if decap_window_failures * DECAP_FAILURE_MAJORITY_DIVISOR > decap_window_total {
                                tracing::warn!(
                                    failures = decap_window_failures,
                                    window = decap_window_total,
                                    "inbound decapsulation-failure rate too high - session stream desynced, reconnecting"
                                );
                                return Ok(PumpExit::DecapStalled);
                            }
                            decap_window_total = 0;
                            decap_window_failures = 0;
                        }
                        for datagram in outputs.to_network {
                            if let Sent::Closed = send_network(&mut net_tx, &datagram).await? {
                                return Ok(PumpExit::NetworkClosed);
                            }
                        }
                        for packet in outputs.to_tun {
                            if let Sent::Closed = send_tun(&mut tun_tx, &packet).await? {
                                return Ok(PumpExit::TunClosed);
                            }
                        }
                    }
                }
            }
            // Timer: drive WireGuard's own handshake/keepalive/expiry timers.
            _ = timer.tick() => {
                let tick = engine.update_timers()?;
                // Surface expiry before any send so a stuck write can never gate
                // the reconnect signal.
                if tick.expired {
                    return Ok(PumpExit::Expired);
                }
                for datagram in tick.to_network {
                    if let Sent::Closed = send_network(&mut net_tx, &datagram).await? {
                        return Ok(PumpExit::NetworkClosed);
                    }
                }
                timer_ticks += 1;
                if timer_ticks.is_multiple_of(STATS_SAMPLE_EVERY_N_TICKS) {
                    // Best-effort: a full channel or closed receiver must never stall
                    // this loop, so drop the sample rather than await capacity.
                    let _ = sample_sender.try_send(engine.stats());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use base64::prelude::{BASE64_STANDARD, Engine as _};
    use neptun::x25519::{PublicKey, StaticSecret};
    use tokio::sync::mpsc::{Receiver, Sender, channel};

    use super::*;
    use crate::wg_tunnel::tunnel::{Outputs, TimerTick, WgTunnel};

    /// An mpsc-backed endpoint half. Because each `Vec<u8>` is one message, it
    /// preserves datagram/packet boundaries perfectly - the ideal stand-in for a
    /// boundary-preserving `HoprSession` frame stream or a TUN device.
    struct ChannelTx(Sender<Vec<u8>>);
    struct ChannelRx(Receiver<Vec<u8>>);

    fn closed() -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::BrokenPipe, "channel closed")
    }

    #[async_trait::async_trait]
    impl NetworkSender for ChannelTx {
        async fn send(&mut self, datagram: &[u8]) -> std::io::Result<()> {
            self.0.send(datagram.to_vec()).await.map_err(|_| closed())
        }
    }
    #[async_trait::async_trait]
    impl TunSender for ChannelTx {
        async fn send(&mut self, packet: &[u8]) -> std::io::Result<()> {
            self.0.send(packet.to_vec()).await.map_err(|_| closed())
        }
    }
    #[async_trait::async_trait]
    impl NetworkReceiver for ChannelRx {
        async fn recv(&mut self, buf: &mut [u8]) -> std::io::Result<Option<usize>> {
            match self.0.recv().await {
                Some(msg) => {
                    buf[..msg.len()].copy_from_slice(&msg);
                    Ok(Some(msg.len()))
                }
                None => Ok(None),
            }
        }
    }
    #[async_trait::async_trait]
    impl TunReceiver for ChannelRx {
        async fn recv(&mut self, buf: &mut [u8]) -> std::io::Result<Option<usize>> {
            match self.0.recv().await {
                Some(msg) => {
                    buf[..msg.len()].copy_from_slice(&msg);
                    Ok(Some(msg.len()))
                }
                None => Ok(None),
            }
        }
    }

    /// A sender that accepts a write but never completes it - a wedged endpoint.
    struct WedgedTx;

    #[async_trait::async_trait]
    impl NetworkSender for WedgedTx {
        async fn send(&mut self, _datagram: &[u8]) -> std::io::Result<()> {
            std::future::pending().await
        }
    }

    /// A sender whose writes fail with a fixed io error kind.
    struct FailingTx(std::io::ErrorKind);

    #[async_trait::async_trait]
    impl NetworkSender for FailingTx {
        async fn send(&mut self, _datagram: &[u8]) -> std::io::Result<()> {
            Err(std::io::Error::new(self.0, "endpoint failure"))
        }
    }

    #[async_trait::async_trait]
    impl TunSender for FailingTx {
        async fn send(&mut self, _packet: &[u8]) -> std::io::Result<()> {
            Err(std::io::Error::new(self.0, "endpoint failure"))
        }
    }

    /// A TUN reader whose reads fail with a fixed io error kind.
    struct FailingRx(std::io::ErrorKind);

    #[async_trait::async_trait]
    impl TunReceiver for FailingRx {
        async fn recv(&mut self, _buf: &mut [u8]) -> std::io::Result<Option<usize>> {
            Err(std::io::Error::new(self.0, "endpoint failure"))
        }
    }

    /// A programmable engine to test the pump's control flow in isolation from
    /// real crypto and real time.
    #[derive(Default)]
    struct ScriptedEngine {
        init: Vec<u8>,
        decap: VecDeque<Outputs>,
        ticks: VecDeque<TimerTick>,
        /// When set, every `decapsulate` reports a dropped datagram, standing in for
        /// a desynced/coalesced session stream.
        decap_always_fails: bool,
        /// When set, every `decapsulate` reports a previous incarnation's straggler.
        decap_always_stale: bool,
        /// The decapsulate count from which `stats` reports a WireGuard session.
        session_from_decap: Option<usize>,
        decaps: usize,
    }
    impl TunnelEngine for ScriptedEngine {
        fn handshake_initiation(&mut self) -> Result<Vec<u8>, Error> {
            Ok(self.init.clone())
        }
        fn encapsulate(&mut self, packet: &[u8]) -> Result<Option<Vec<u8>>, Error> {
            // Echo the plaintext straight back as the "datagram" so tests can
            // observe the outbound path without crypto.
            Ok(Some(packet.to_vec()))
        }
        fn decapsulate(&mut self, _datagram: &[u8]) -> Result<Outputs, Error> {
            self.decaps += 1;
            if self.decap_always_fails {
                return Ok(Outputs {
                    decap_failed: true,
                    ..Default::default()
                });
            }
            if self.decap_always_stale {
                return Ok(Outputs {
                    stale_receiver: true,
                    ..Default::default()
                });
            }
            Ok(self.decap.pop_front().unwrap_or_default())
        }
        fn update_timers(&mut self) -> Result<TimerTick, Error> {
            Ok(self.ticks.pop_front().unwrap_or_default())
        }
        fn stats(&self) -> crate::wg_tunnel::TunnelStatsSample {
            let has_session = self.session_from_decap.is_some_and(|from| self.decaps >= from);
            crate::wg_tunnel::TunnelStatsSample {
                time_since_last_handshake: has_session.then_some(Duration::ZERO),
                ..Default::default()
            }
        }
    }

    fn ipv4_packet(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0x45, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x40, 0x01, 0x00, 0x00];
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p
    }

    /// A throwaway stats sample sender; these tests don't inspect telemetry.
    fn stats_sender() -> Sender<crate::wg_tunnel::TunnelStatsSample> {
        channel(1).0
    }

    #[tokio::test]
    async fn pump_sends_handshake_initiation_before_anything_else() {
        let engine = ScriptedEngine {
            init: vec![0xaa, 0xbb, 0xcc],
            ..Default::default()
        };
        let (net_tx, mut net_out) = channel(8);
        let (tun_out_tx, _tun_out) = channel(8);
        let (_keep_net_in, net_in) = channel::<Vec<u8>>(8);
        let (_keep_tun_in, tun_in) = channel::<Vec<u8>>(8);

        let handle = tokio::spawn(run(
            engine,
            ChannelTx(net_tx),
            ChannelRx(net_in),
            ChannelTx(tun_out_tx),
            ChannelRx(tun_in),
            stats_sender(),
            CancellationToken::new(),
        ));
        assert_eq!(net_out.recv().await, Some(vec![0xaa, 0xbb, 0xcc]));
        handle.abort();
    }

    #[tokio::test]
    async fn pump_writes_decapsulated_packets_to_tun() {
        let packet = ipv4_packet([10, 128, 0, 1], [10, 0, 0, 2]);
        let engine = ScriptedEngine {
            init: vec![1],
            decap: VecDeque::from([Outputs {
                to_network: vec![],
                to_tun: vec![packet.clone()],
                ..Default::default()
            }]),
            ..Default::default()
        };
        let (net_tx, _net_out) = channel(8);
        let (tun_out_tx, mut tun_out) = channel(8);
        let (net_in_tx, net_in) = channel::<Vec<u8>>(8);
        let (_keep_tun_in, tun_in) = channel::<Vec<u8>>(8);

        let handle = tokio::spawn(run(
            engine,
            ChannelTx(net_tx),
            ChannelRx(net_in),
            ChannelTx(tun_out_tx),
            ChannelRx(tun_in),
            stats_sender(),
            CancellationToken::new(),
        ));
        net_in_tx.send(vec![0x01, 0x02]).await.unwrap();
        assert_eq!(tun_out.recv().await, Some(packet));
        handle.abort();
    }

    /// Feeds two inbound datagrams and reports whether `handshake_done` was cancelled after each one.
    async fn handshake_done_after_each_decap(session_from_decap: Option<usize>) -> (bool, bool) {
        let first = ipv4_packet([10, 128, 0, 1], [10, 0, 0, 2]);
        let second = ipv4_packet([10, 128, 0, 1], [10, 0, 0, 3]);
        let engine = ScriptedEngine {
            init: vec![1],
            decap: VecDeque::from([
                Outputs {
                    to_tun: vec![first.clone()],
                    ..Default::default()
                },
                Outputs {
                    to_tun: vec![second.clone()],
                    ..Default::default()
                },
            ]),
            session_from_decap,
            ..Default::default()
        };
        let (net_tx, _net_out) = channel(8);
        let (tun_out_tx, mut tun_out) = channel(8);
        let (net_in_tx, net_in) = channel::<Vec<u8>>(8);
        let (_keep_tun_in, tun_in) = channel::<Vec<u8>>(8);
        let handshake_done = CancellationToken::new();

        let handle = tokio::spawn(run(
            engine,
            ChannelTx(net_tx),
            ChannelRx(net_in),
            ChannelTx(tun_out_tx),
            ChannelRx(tun_in),
            stats_sender(),
            handshake_done.clone(),
        ));
        // The TUN write follows the session check, so receiving it orders the assertions.
        net_in_tx.send(vec![0x01]).await.unwrap();
        assert_eq!(tun_out.recv().await, Some(first));
        let after_first = handshake_done.is_cancelled();
        net_in_tx.send(vec![0x02]).await.unwrap();
        assert_eq!(tun_out.recv().await, Some(second));
        let after_second = handshake_done.is_cancelled();
        handle.abort();
        (after_first, after_second)
    }

    #[tokio::test]
    async fn pump_reports_handshake_done_on_the_decap_that_brings_the_session() {
        assert_eq!(handshake_done_after_each_decap(Some(2)).await, (false, true));
    }

    #[tokio::test]
    async fn pump_without_a_session_never_reports_handshake_done() {
        assert_eq!(handshake_done_after_each_decap(None).await, (false, false));
    }

    #[tokio::test]
    async fn pump_encapsulates_tun_packets_to_network() {
        let engine = ScriptedEngine {
            init: vec![0xff],
            ..Default::default()
        };
        let (net_tx, mut net_out) = channel(8);
        let (tun_out_tx, _tun_out) = channel(8);
        let (_keep_net_in, net_in) = channel::<Vec<u8>>(8);
        let (tun_in_tx, tun_in) = channel::<Vec<u8>>(8);

        let handle = tokio::spawn(run(
            engine,
            ChannelTx(net_tx),
            ChannelRx(net_in),
            ChannelTx(tun_out_tx),
            ChannelRx(tun_in),
            stats_sender(),
            CancellationToken::new(),
        ));
        // First datagram out is the handshake init; then our echoed packet.
        assert_eq!(net_out.recv().await, Some(vec![0xff]));
        let packet = ipv4_packet([10, 0, 0, 2], [10, 128, 0, 1]);
        tun_in_tx.send(packet.clone()).await.unwrap();
        assert_eq!(net_out.recv().await, Some(packet));
        handle.abort();
    }

    #[tokio::test]
    async fn pump_survives_a_dropped_inbound_datagram() {
        // A datagram the engine drops (replay/garbage/undecryptable) yields empty
        // Outputs; the pump must keep running rather than tearing down.
        let engine = ScriptedEngine {
            init: vec![1],
            decap: VecDeque::from([Outputs::default()]),
            ..Default::default()
        };
        let (net_tx, mut net_out) = channel(8);
        let (tun_out_tx, _tun_out) = channel(8);
        let (net_in_tx, net_in) = channel::<Vec<u8>>(8);
        let (tun_in_tx, tun_in) = channel::<Vec<u8>>(8);

        let handle = tokio::spawn(run(
            engine,
            ChannelTx(net_tx),
            ChannelRx(net_in),
            ChannelTx(tun_out_tx),
            ChannelRx(tun_in),
            stats_sender(),
            CancellationToken::new(),
        ));
        assert_eq!(net_out.recv().await, Some(vec![1])); // handshake init
        net_in_tx.send(vec![0xde, 0xad]).await.unwrap(); // dropped datagram
        // Still alive: a subsequent outbound packet is encapsulated as usual.
        let packet = ipv4_packet([10, 0, 0, 2], [10, 128, 0, 1]);
        tun_in_tx.send(packet.clone()).await.unwrap();
        assert_eq!(net_out.recv().await, Some(packet));
        handle.abort();
    }

    #[tokio::test]
    async fn pump_reconnects_when_decapsulation_failure_rate_is_high() {
        // A stream where every inbound datagram fails to decapsulate (as a coalesced
        // or otherwise desynced session would) trips the failure-rate guard and exits
        // with DecapStalled so the caller reconnects, rather than silently dropping
        // all traffic forever.
        let engine = ScriptedEngine {
            init: vec![1],
            decap_always_fails: true,
            ..Default::default()
        };
        // net_out is kept alive so the up-front handshake write succeeds.
        let (net_tx, _net_out) = channel(8);
        let (tun_out_tx, _tun_out) = channel(8);
        let (net_in_tx, net_in) = channel::<Vec<u8>>(512);
        let (_keep_tun_in, tun_in) = channel::<Vec<u8>>(8);

        let handle = tokio::spawn(run(
            engine,
            ChannelTx(net_tx),
            ChannelRx(net_in),
            ChannelTx(tun_out_tx),
            ChannelRx(tun_in),
            stats_sender(),
            CancellationToken::new(),
        ));
        // Feed more than a full window; every datagram fails, so the guard fires.
        for _ in 0..(super::DECAP_FAILURE_WINDOW + 16) {
            if net_in_tx.send(vec![0xde, 0xad]).await.is_err() {
                break;
            }
        }
        let exit = handle.await.expect("pump task joins").expect("pump ok");
        assert_eq!(exit, PumpExit::DecapStalled);
    }

    #[tokio::test]
    async fn pump_ignores_stale_receiver_datagrams_in_failure_guard() {
        // A full window of stragglers must neither trip the guard nor stop the pump.
        let engine = ScriptedEngine {
            init: vec![1],
            decap_always_stale: true,
            ..Default::default()
        };
        let (net_tx, mut net_out) = channel(8);
        let (tun_out_tx, _tun_out) = channel(8);
        let (net_in_tx, net_in) = channel::<Vec<u8>>(512);
        let (tun_in_tx, tun_in) = channel::<Vec<u8>>(8);

        let handle = tokio::spawn(run(
            engine,
            ChannelTx(net_tx),
            ChannelRx(net_in),
            ChannelTx(tun_out_tx),
            ChannelRx(tun_in),
            stats_sender(),
            CancellationToken::new(),
        ));
        assert_eq!(net_out.recv().await, Some(vec![1])); // handshake init
        for _ in 0..(super::DECAP_FAILURE_WINDOW + 16) {
            net_in_tx.send(vec![0xde, 0xad]).await.expect("pump still reading");
        }
        // Still alive: a subsequent outbound packet is encapsulated as usual.
        let packet = ipv4_packet([10, 0, 0, 2], [10, 128, 0, 1]);
        tun_in_tx.send(packet.clone()).await.unwrap();
        assert_eq!(net_out.recv().await, Some(packet));
        handle.abort();
    }

    #[tokio::test]
    async fn pump_exits_cleanly_when_network_write_side_closes() {
        // A broken-pipe on write surfaces as PumpExit::NetworkClosed, symmetric
        // with the read-side close, rather than a raw error.
        let engine = ScriptedEngine {
            init: vec![1],
            ..Default::default()
        };
        let (net_tx, net_out) = channel(8);
        drop(net_out); // the very first send (handshake init) will fail
        let (tun_out_tx, _tun_out) = channel(8);
        let (_keep_net_in, net_in) = channel::<Vec<u8>>(8);
        let (_keep_tun_in, tun_in) = channel::<Vec<u8>>(8);

        let exit = tokio::time::timeout(
            Duration::from_secs(3),
            run(
                engine,
                ChannelTx(net_tx),
                ChannelRx(net_in),
                ChannelTx(tun_out_tx),
                ChannelRx(tun_in),
                stats_sender(),
                CancellationToken::new(),
            ),
        )
        .await
        .expect("no timeout")
        .expect("pump ok");
        assert_eq!(exit, PumpExit::NetworkClosed);
    }

    #[tokio::test(start_paused = true)]
    async fn pump_fails_when_a_network_write_wedges_past_the_send_timeout() {
        // A hung endpoint must surface as a fatal TimedOut error bounded by
        // SEND_TIMEOUT rather than stalling the pump (and expiry detection)
        // forever. Paused time auto-advances past the timeout while the
        // handshake-init write is wedged.
        let engine = ScriptedEngine {
            init: vec![1],
            ..Default::default()
        };
        let (tun_out_tx, _tun_out) = channel(8);
        let (_keep_net_in, net_in) = channel::<Vec<u8>>(8);
        let (_keep_tun_in, tun_in) = channel::<Vec<u8>>(8);

        let err = run(
            engine,
            WedgedTx,
            ChannelRx(net_in),
            ChannelTx(tun_out_tx),
            ChannelRx(tun_in),
            stats_sender(),
            CancellationToken::new(),
        )
        .await
        .expect_err("a wedged write must be fatal");
        match err {
            Error::Io(e) => assert_eq!(e.kind(), std::io::ErrorKind::TimedOut),
            other => panic!("expected an io timeout, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn pump_reports_a_tun_write_error_as_a_tun_error() {
        let engine = ScriptedEngine {
            init: vec![1],
            decap: VecDeque::from([Outputs {
                to_tun: vec![ipv4_packet([10, 128, 0, 1], [10, 0, 0, 2])],
                ..Default::default()
            }]),
            ..Default::default()
        };
        let (net_tx, _net_out) = channel(8);
        let (net_in_tx, net_in) = channel::<Vec<u8>>(8);
        let (_keep_tun_in, tun_in) = channel::<Vec<u8>>(8);
        net_in_tx.send(vec![0x01]).await.unwrap();

        let err = run(
            engine,
            ChannelTx(net_tx),
            ChannelRx(net_in),
            FailingTx(std::io::ErrorKind::PermissionDenied),
            ChannelRx(tun_in),
            stats_sender(),
            CancellationToken::new(),
        )
        .await
        .expect_err("a TUN write error must be fatal");
        assert!(matches!(err, Error::Tun(_)), "expected a tun error, got: {err:?}");
    }

    #[tokio::test]
    async fn pump_reports_a_tun_read_error_as_a_tun_error() {
        let engine = ScriptedEngine {
            init: vec![1],
            ..Default::default()
        };
        let (net_tx, _net_out) = channel(8);
        let (tun_out_tx, _tun_out) = channel(8);
        let (_keep_net_in, net_in) = channel::<Vec<u8>>(8);

        let err = run(
            engine,
            ChannelTx(net_tx),
            ChannelRx(net_in),
            ChannelTx(tun_out_tx),
            FailingRx(std::io::ErrorKind::PermissionDenied),
            stats_sender(),
            CancellationToken::new(),
        )
        .await
        .expect_err("a TUN read error must be fatal");
        assert!(matches!(err, Error::Tun(_)), "expected a tun error, got: {err:?}");
    }

    #[tokio::test]
    async fn pump_fails_on_a_non_close_network_write_error() {
        // Only BrokenPipe/ConnectionReset count as a clean endpoint close; any
        // other write error is fatal and must surface as Error::Io instead of a
        // PumpExit.
        let engine = ScriptedEngine {
            init: vec![1],
            ..Default::default()
        };
        let (tun_out_tx, _tun_out) = channel(8);
        let (_keep_net_in, net_in) = channel::<Vec<u8>>(8);
        let (_keep_tun_in, tun_in) = channel::<Vec<u8>>(8);

        let err = tokio::time::timeout(
            Duration::from_secs(3),
            run(
                engine,
                FailingTx(std::io::ErrorKind::PermissionDenied),
                ChannelRx(net_in),
                ChannelTx(tun_out_tx),
                ChannelRx(tun_in),
                stats_sender(),
                CancellationToken::new(),
            ),
        )
        .await
        .expect("no timeout")
        .expect_err("a non-close write error must be fatal");
        match err {
            Error::Io(e) => assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied),
            other => panic!("expected a fatal io error, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn pump_returns_expired_when_timers_report_expiry() {
        let engine = ScriptedEngine {
            init: vec![1],
            ticks: VecDeque::from([TimerTick {
                to_network: vec![],
                expired: true,
            }]),
            ..Default::default()
        };
        let (net_tx, _net_out) = channel(8);
        let (tun_out_tx, _tun_out) = channel(8);
        let (_keep_net_in, net_in) = channel::<Vec<u8>>(8);
        let (_keep_tun_in, tun_in) = channel::<Vec<u8>>(8);

        let exit = tokio::time::timeout(
            Duration::from_secs(3),
            run(
                engine,
                ChannelTx(net_tx),
                ChannelRx(net_in),
                ChannelTx(tun_out_tx),
                ChannelRx(tun_in),
                stats_sender(),
                CancellationToken::new(),
            ),
        )
        .await
        .expect("pump should exit before timeout")
        .expect("pump ok");
        assert_eq!(exit, PumpExit::Expired);
    }

    #[tokio::test]
    async fn pump_exits_when_network_closes() {
        let engine = ScriptedEngine {
            init: vec![1],
            ..Default::default()
        };
        let (net_tx, _net_out) = channel(8);
        let (tun_out_tx, _tun_out) = channel(8);
        let (net_in_tx, net_in) = channel::<Vec<u8>>(8);
        let (_keep_tun_in, tun_in) = channel::<Vec<u8>>(8);
        drop(net_in_tx); // close the network receive side

        let exit = tokio::time::timeout(
            Duration::from_secs(3),
            run(
                engine,
                ChannelTx(net_tx),
                ChannelRx(net_in),
                ChannelTx(tun_out_tx),
                ChannelRx(tun_in),
                stats_sender(),
                CancellationToken::new(),
            ),
        )
        .await
        .expect("no timeout")
        .expect("pump ok");
        assert_eq!(exit, PumpExit::NetworkClosed);
    }

    #[tokio::test]
    async fn pump_exits_when_tun_closes() {
        let engine = ScriptedEngine {
            init: vec![1],
            ..Default::default()
        };
        let (net_tx, _net_out) = channel(8);
        let (tun_out_tx, _tun_out) = channel(8);
        let (_keep_net_in, net_in) = channel::<Vec<u8>>(8);
        let (tun_in_tx, tun_in) = channel::<Vec<u8>>(8);
        drop(tun_in_tx); // close the TUN receive side

        let exit = tokio::time::timeout(
            Duration::from_secs(3),
            run(
                engine,
                ChannelTx(net_tx),
                ChannelRx(net_in),
                ChannelTx(tun_out_tx),
                ChannelRx(tun_in),
                stats_sender(),
                CancellationToken::new(),
            ),
        )
        .await
        .expect("no timeout")
        .expect("pump ok");
        assert_eq!(exit, PumpExit::TunClosed);
    }

    /// End-to-end through the real `WgTunnel` engine and a second `WgTunnel`
    /// acting as the exit-node WireGuard server, wired over boundary-preserving
    /// in-memory channels. Exercises handshake, encapsulate, session transport,
    /// decapsulate, drain and both directions of data flow through the pump.
    #[tokio::test]
    async fn pump_carries_data_both_ways_against_a_real_peer() {
        let client_secret = StaticSecret::from(rand::random::<[u8; 32]>());
        let server_secret = StaticSecret::from(rand::random::<[u8; 32]>());
        let client_pub = BASE64_STANDARD.encode(PublicKey::from(&client_secret).to_bytes());
        let server_pub = BASE64_STANDARD.encode(PublicKey::from(&server_secret).to_bytes());
        let client_priv = BASE64_STANDARD.encode(client_secret.to_bytes());
        let server_priv = BASE64_STANDARD.encode(server_secret.to_bytes());
        let all_v4 = ["0.0.0.0/0".parse().unwrap()];

        let client = WgTunnel::new(&client_priv, &server_pub, None, &all_v4).unwrap();
        let mut server = WgTunnel::new(&server_priv, &client_pub, None, &all_v4).unwrap();

        // client pump  --to_server-->  server driver
        //             <--to_client---
        let (to_server_tx, mut to_server_rx) = channel::<Vec<u8>>(16);
        let (to_client_tx, to_client_rx) = channel::<Vec<u8>>(16);
        let (tun_in_tx, tun_in_rx) = channel::<Vec<u8>>(16);
        let (tun_out_tx, mut tun_out_rx) = channel::<Vec<u8>>(16);
        let (captured_tx, mut captured_rx) = channel::<Vec<u8>>(16);

        let down_packet = ipv4_packet([10, 128, 0, 1], [10, 0, 0, 2]);
        let down_for_driver = down_packet.clone();

        // The server driver: decrypt whatever arrives, echo handshake/drain
        // datagrams back, record delivered packets, and reply once with a
        // down-path packet so the pump's inbound-to-TUN path runs on real crypto.
        let driver = tokio::spawn(async move {
            let mut replied = false;
            while let Some(datagram) = to_server_rx.recv().await {
                let out = server.decapsulate(&datagram).expect("server decap");
                for dg in out.to_network {
                    let _ = to_client_tx.send(dg).await;
                }
                for packet in out.to_tun {
                    let _ = captured_tx.send(packet).await;
                    if !replied {
                        replied = true;
                        if let Some(dg) = server.encapsulate(&down_for_driver).expect("server encap") {
                            let _ = to_client_tx.send(dg).await;
                        }
                    }
                }
            }
        });

        let pump = tokio::spawn(run(
            client,
            ChannelTx(to_server_tx),
            ChannelRx(to_client_rx),
            ChannelTx(tun_out_tx),
            ChannelRx(tun_in_rx),
            stats_sender(),
            CancellationToken::new(),
        ));

        // Inject an outbound packet from the "applications" side of the TUN.
        let up_packet = ipv4_packet([10, 0, 0, 2], [10, 128, 0, 1]);
        tun_in_tx.send(up_packet.clone()).await.unwrap();

        // The server must receive it decrypted...
        let delivered = tokio::time::timeout(Duration::from_secs(5), captured_rx.recv())
            .await
            .expect("up packet delivered before timeout");
        assert_eq!(delivered, Some(up_packet));

        // ...and the server's reply must surface on the client's TUN.
        let received = tokio::time::timeout(Duration::from_secs(5), tun_out_rx.recv())
            .await
            .expect("down packet delivered before timeout");
        assert_eq!(received, Some(down_packet));

        pump.abort();
        driver.abort();
    }

    /// The full splice path exactly as the runner wires it (runner.rs:197-201):
    /// the pump's network side is the production `SessionSender`/`SessionReceiver`
    /// over a `tokio::io::split` of a byte-stream session, here a `tokio::io::duplex`
    /// standing in for the spliced `HoprSession`. Unlike the mpsc-backed peer test,
    /// this proves the real adapters carry whole WireGuard datagrams through the
    /// pump loop's `send`/`recv` calls.
    ///
    /// The stand-in here is a bare `tokio::io::duplex`, which (unlike a real
    /// `HoprSession`) does no framing, so the exchange is kept strictly lock-step to
    /// keep one datagram per read: the server is driven inline, one datagram per
    /// read, and the application packet is injected only after the initiator's
    /// post-handshake keepalive confirms the handshake completed with nothing
    /// queued - so every pump write is a solitary datagram. The real transport
    /// preserves these boundaries itself (see `session`'s "Frame boundaries" note).
    #[tokio::test]
    async fn pump_carries_data_over_the_session_splice_adapters() {
        use crate::wg_tunnel::{SessionReceiver, SessionSender};

        let client_secret = StaticSecret::from(rand::random::<[u8; 32]>());
        let server_secret = StaticSecret::from(rand::random::<[u8; 32]>());
        let client_pub = BASE64_STANDARD.encode(PublicKey::from(&client_secret).to_bytes());
        let server_pub = BASE64_STANDARD.encode(PublicKey::from(&server_secret).to_bytes());
        let client_priv = BASE64_STANDARD.encode(client_secret.to_bytes());
        let server_priv = BASE64_STANDARD.encode(server_secret.to_bytes());
        let all_v4 = ["0.0.0.0/0".parse().unwrap()];

        let client = WgTunnel::new(&client_priv, &server_pub, None, &all_v4).unwrap();
        let mut server = WgTunnel::new(&server_priv, &client_pub, None, &all_v4).unwrap();

        // The byte-stream session stand-in, split into halves exactly like the runner.
        let (client_side, server_side) = tokio::io::duplex(crate::wg_tunnel::MAX_FRAME * 4);
        let (client_read, client_write) = tokio::io::split(client_side);
        let net_tx = SessionSender::new(client_write);
        let net_rx = SessionReceiver::new(client_read);

        let (tun_in_tx, tun_in_rx) = channel::<Vec<u8>>(16);
        let (tun_out_tx, mut tun_out_rx) = channel::<Vec<u8>>(16);

        let pump = tokio::spawn(run(
            client,
            net_tx,
            net_rx,
            ChannelTx(tun_out_tx),
            ChannelRx(tun_in_rx),
            stats_sender(),
            CancellationToken::new(),
        ));

        // Drive the server inline over the raw session bytes so ordering is fully
        // controlled and each `recv` returns exactly one datagram.
        let (server_read, server_write) = tokio::io::split(server_side);
        let mut srv_rx = SessionReceiver::new(server_read);
        let mut srv_tx = SessionSender::new(server_write);
        let mut buf = vec![0u8; crate::wg_tunnel::MAX_FRAME];

        async fn one<'a>(rx: &mut impl NetworkReceiver, buf: &'a mut [u8]) -> &'a [u8] {
            let n = tokio::time::timeout(Duration::from_secs(5), rx.recv(buf))
                .await
                .expect("datagram before timeout")
                .expect("recv ok")
                .expect("a datagram, not EOF");
            &buf[..n]
        }

        // 1. handshake initiation -> response.
        let init = one(&mut srv_rx, &mut buf).await.to_vec();
        let handshake = server.decapsulate(&init).expect("server handshake");
        assert_eq!(handshake.to_network.len(), 1, "one handshake response datagram");
        srv_tx.send(&handshake.to_network[0]).await.unwrap();

        // 2. the initiator's post-handshake keepalive: proof the handshake is
        //    complete and nothing is queued. Decrypts to no tunnel packet.
        let keepalive = one(&mut srv_rx, &mut buf).await.to_vec();
        let ka_out = server.decapsulate(&keepalive).expect("server keepalive");
        assert!(ka_out.to_tun.is_empty() && ka_out.to_network.is_empty());

        // 3. now inject an application packet; it encrypts to a single datagram.
        let up_packet = ipv4_packet([10, 0, 0, 2], [10, 128, 0, 1]);
        tun_in_tx.send(up_packet.clone()).await.unwrap();
        let data = one(&mut srv_rx, &mut buf).await.to_vec();
        let up_out = server.decapsulate(&data).expect("server data");
        assert_eq!(up_out.to_tun, vec![up_packet], "up packet delivered decrypted");

        // 4. server replies; the pump must surface it on the client's TUN.
        let down_packet = ipv4_packet([10, 128, 0, 1], [10, 0, 0, 2]);
        let reply = server
            .encapsulate(&down_packet)
            .expect("server encap")
            .expect("datagram");
        srv_tx.send(&reply).await.unwrap();
        let received = tokio::time::timeout(Duration::from_secs(5), tun_out_rx.recv())
            .await
            .expect("down packet before timeout");
        assert_eq!(received, Some(down_packet));

        pump.abort();
    }
}
