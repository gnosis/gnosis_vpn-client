use edgli::hopr_lib::api::types::internal::protocol::HoprPseudonym;
use edgli::hopr_lib::exports::transport::{HoprSessionConfigurator, SurbBalancerConfig};
use gnosis_vpn_ipc::{
    ConnectIssueKind, ConnectStep, InternalFailure, PaymentProgress, PixChunkStats, PixPhase, RegistrationFailure,
};
use thiserror::Error;

use std::collections::VecDeque;
use std::fmt::{self, Display};
use std::time::{Duration, SystemTime};

use crate::connection::destination::Destination;
use crate::connection::options::{SurbConfigError, SurbRampOptions};
use crate::gvpn_client::Registration;
use crate::hopr::pix_chunks::Deposit;
use crate::hopr::types::SessionClientMetadata;
use crate::hopr::{HoprError, RelayerSidecarHandle};
use crate::wg_tunnel::{self, TunnelStatsSample};
use crate::wireguard::WireGuard;
use crate::{gvpn_client, remote_data, wireguard};

pub(crate) mod runner;

#[derive(Debug)]
pub enum Event {
    Progress(Box<Progress>),
    Setback(Box<Setback>),
}

#[derive(Clone, Debug)]
pub enum SessionKind {
    Ping,
    Main,
}

#[derive(Clone, Debug)]
pub enum Progress {
    /// Relayer calls now reach the Curvy relayer through this exit, outside the tunnel.
    RelayerSidecar(RelayerSidecarHandle),
    KillswitchLockdown,
    GenerateWg,
    WgGenerated(WireGuard),
    RegisterWg,
    /// Sent only on refusal: a cancelled open keeps the pseudonym for the retry.
    PaidPseudonymRefused(HoprPseudonym),
    /// Published before the join so a failed registration still finds the session's paid pseudonym.
    MainSessionOpen(SessionClientMetadata),
    /// Sent as soon as registration succeeds, so core stops treating the probe session as needed.
    Registered(Registration),
    OpenPing,
    StaticWgTunnel,
    /// Root's name for the TUN device it set up, e.g. `wg0_gnosisvpn` or `utun4`.
    TunnelInterface(String),
    /// Handle to adjust the active session's SURB balancer, retained on `Up`
    /// so `core` can reconfigure it from live telemetry, not just once here.
    SessionConfigurator(HoprSessionConfigurator),
    /// The exit has asked for this session's deposit and not served it yet; user traffic waits.
    AwaitingPayment,
    Ping,
    AdjustToMain(Duration),
    /// Sets the SURB balancer's desired target; `core` slews toward it at the given ramp pacing.
    SetSurbTarget {
        applied: SurbBalancerConfig,
        target: SurbBalancerConfig,
        ramp: SurbRampOptions,
    },
}

/// An in-flight SURB ramp. Each tick derives the setpoint from total time since `started`, so no fractional progress is lost between ticks.
#[derive(Clone, Copy, Debug, PartialEq)]
struct SurbRamp {
    started: SystemTime,
    from: SurbBalancerConfig,
    rate: SurbSlewRate,
}

/// Max per-second change per SURB balancer knob, so the follower converges gradually instead of jumping.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SurbSlewRate {
    /// Max change in `target_surb_buffer_size`, per second.
    buffer_per_sec: u64,
    /// Max change in `max_surbs_per_sec`, per second.
    rate_per_sec: u64,
}

impl SurbSlewRate {
    /// Rate that closes the gap between `applied` and `target` over `duration`.
    fn to_cover(applied: SurbBalancerConfig, target: SurbBalancerConfig, duration: Duration) -> Self {
        // No floor: config rejects a zero duration, and the ticker only runs for this exact duration.
        let secs = duration.as_secs_f64();
        let buffer_gap = applied.target_surb_buffer_size.abs_diff(target.target_surb_buffer_size);
        let rate_gap = applied.max_surbs_per_sec.abs_diff(target.max_surbs_per_sec);
        Self {
            buffer_per_sec: (buffer_gap as f64 / secs).ceil() as u64,
            rate_per_sec: (rate_gap as f64 / secs).ceil() as u64,
        }
    }
}

/// Move a single value toward `target` by at most `rate * elapsed`, without overshoot.
fn step_towards(current: u64, target: u64, rate_per_sec: u64, elapsed: Duration) -> u64 {
    let max_step = (rate_per_sec as f64 * elapsed.as_secs_f64()) as u64;
    if current < target {
        current.saturating_add(max_step).min(target)
    } else {
        current.saturating_sub(max_step).max(target)
    }
}

/// Moves `applied`'s capacity fields toward `target` by at most `rate`, never overshooting; every other field comes from `target` as-is.
pub(crate) fn slew_towards(
    applied: SurbBalancerConfig,
    target: SurbBalancerConfig,
    elapsed: Duration,
    rate: SurbSlewRate,
) -> SurbBalancerConfig {
    SurbBalancerConfig {
        target_surb_buffer_size: step_towards(
            applied.target_surb_buffer_size,
            target.target_surb_buffer_size,
            rate.buffer_per_sec,
            elapsed,
        ),
        max_surbs_per_sec: step_towards(
            applied.max_surbs_per_sec,
            target.max_surbs_per_sec,
            rate.rate_per_sec,
            elapsed,
        ),
        ..target
    }
}

/// Where the ramp's schedule stands at `now`; `None` when the clock moved backward (e.g. an NTP correction), which can't be measured as elapsed time.
fn ramp_position(ramp: SurbRamp, target: SurbBalancerConfig, now: SystemTime) -> Option<SurbBalancerConfig> {
    let elapsed = now.duration_since(ramp.started).ok()?;
    Some(slew_towards(ramp.from, target, elapsed, ramp.rate))
}

#[derive(Debug)]
pub enum Setback {
    RegisterWg { reason: RegistrationFailure, error: String },
    OpenPing(String),
    Ping(String),
    RelayerSidecar(String),
}

#[derive(Debug, Error)]
pub(crate) enum Error {
    #[error("Hopr error: {0}")]
    Hopr(#[from] HoprError),
    #[error("Relayer side-car error: {0}")]
    RelayerSidecar(#[source] HoprError),
    #[error("Gvpn client error: {0}")]
    GvpnClient(#[from] gvpn_client::Error),
    #[error("Ping error: {0}")]
    Ping(String),
    #[error("Critical error: {0}")]
    Runtime(String),
    #[error("Surb config error: {0}")]
    SurbConfig(#[from] SurbConfigError),
    #[error("Routing error: {0}")]
    Routing(String),
    #[error("WireGuard error: {0}")]
    WireGuard(#[from] wireguard::Error),
    #[error("Remote data error: {0}")]
    RemoteData(#[from] remote_data::Error),
    #[error("PIX deposit for the session {0}, so the exit will not serve it")]
    Payment(Deposit),
}

/// Contains stateful data of establishing a VPN connection to a destination.
/// The state transition runner for this struct is in `core::connection::up::runner`.
/// This decision was made to keep all relevant application state accessible in `core`.
/// And avoid duplicating structs in both `core` and `connection` modules.
#[derive(Clone, Debug)]
pub struct Up {
    pub destination: Destination,
    pub phase: (SystemTime, Phase),
    pub wireguard: Option<WireGuard>,
    pub registration: Option<Registration>,
    /// The TUN device root set up for this attempt.
    pub tunnel_interface: Option<String>,
    /// ICMP pings through the established tunnel; failures drive a reconnect.
    pub tunnel_ping: TunnelPing,
    /// The ping session while connecting, promoted to Main once connected.
    pub ping_session: Option<(SessionKind, SessionClientMetadata)>,
    /// Bounded rolling window of tunnel telemetry, oldest first. Owned directly
    /// by `core` (a single-threaded actor), so no lock is needed. Reset per
    /// connection attempt since `Up` itself is freshly constructed per attempt.
    pub wg_stats: VecDeque<TunnelStatsSample>,
    /// Handle to adjust the active session's SURB balancer from telemetry.
    /// Retained past the initial ping->main adjustment so it can be reused.
    pub session_configurator: Option<HoprSessionConfigurator>,
    /// Desired SURB balancer setpoint; persists past convergence so it can be moved again later.
    pub surb_target: Option<SurbBalancerConfig>,
    /// SURB balancer setpoint actually pushed to the session so far.
    pub surb_applied: Option<SurbBalancerConfig>,
    surb_ramp: Option<SurbRamp>,
    /// Exit packets on the main session seen during the current stall; they tell a PIX gate block from a dead path.
    exit_replies: Option<ExitReplies>,
    /// Set while a stall is held because the exit awaits this session's PIX payment.
    pub payment_hold_since: Option<SystemTime>,
    /// Set once the exit's PIX gate explains the stall; status only, the hold decides reconnects.
    pub awaiting_payment_since: Option<SystemTime>,
    /// Carried over from the previous attempt until this one offers it to the exit.
    pub unoffered_paid_pseudonym: Option<HoprPseudonym>,
    /// Set when the pump exits before the attempt is Connected; it fails the attempt whatever the runner reports.
    pub pump_exit: Option<PumpExit>,
    /// Carries the PIX relayer calls; closed with the attempt.
    pub relayer_sidecar: Option<RelayerSidecarHandle>,
}

#[derive(Clone, Debug)]
pub struct PumpExit {
    pub reason: String,
    /// The TUN fd is gone, so the retry must rebuild the device.
    pub device_lost: bool,
}

#[derive(Clone, Copy, Debug)]
struct ExitReplies {
    surbs_consumed: u64,
    grew_at: Option<SystemTime>,
}

/// What core does about the inbound stall after a WireGuard sample.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum StallVerdict {
    Fine,
    HoldStarted,
    Held,
    /// Inbound came back during the hold: the exit got its payment.
    HoldResumed {
        held_for: Duration,
    },
    /// The exit went quiet on the session during the hold, so the gate no longer explains the stall.
    HoldBroken {
        held_for: Duration,
    },
    /// The deposit for an unconfirmed chunk will not be paid, so the gate will not open.
    HoldFailed {
        held_for: Duration,
        reason: Deposit,
    },
    Reconnect,
}

#[derive(Clone, Debug, Default)]
pub struct TunnelPing {
    pub rtt: Option<Duration>,
    pub failures: u32,
    /// When the current run of counted failures began; None while the path is healthy.
    pub failing_since: Option<SystemTime>,
    pub last_error: Option<String>,
    /// WireGuard samples recorded since the previous ping result; they judge the next one.
    samples_since_result: usize,
    /// WireGuard samples recorded since Connected; None while connecting.
    samples_since_connected: Option<usize>,
    /// How long inbound has been flat while outbound grew, as of the latest sample.
    counter_stall: Duration,
}

/// Inbound flat this long after outbound grew is a stalled path, whatever a late reply says.
const INBOUND_STALL: Duration = Duration::from_secs(8);

/// rx growth over a ping's window that counts as flow; 148 B handshake retries on a dead uplink stay below it.
const MIN_INBOUND_FLOW_BYTES: u64 = 1024;

/// Stall runs past this are logged when they end: the false positives a lower trigger would have produced.
const COUNTER_STALL_MARKER: Duration = Duration::from_secs(16);

/// A counter stall this long is reconnected in place; ~12 h of field pings showed no self-healing gap between 16 s and 26 s.
pub(crate) const COUNTER_STALL_RECONNECT: Duration = Duration::from_secs(20);

/// What the WireGuard counters say about the inbound path over one ping's window.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Inbound {
    /// rx flat for at least `INBOUND_STALL` since tx grew.
    Stalled,
    /// rx grew between every pair of samples, by at least [`MIN_INBOUND_FLOW_BYTES`] over the window.
    Flowing,
    /// Too few samples, or an idle tunnel: the ping result stands on its own.
    Unclear,
}

pub use gnosis_vpn_ipc::ConnectPhase as Phase;

impl Error {
    pub fn is_ping_error(&self) -> bool {
        matches!(self, Error::Ping(_))
    }

    pub fn issue(&self) -> ConnectIssueKind {
        match self {
            Error::Hopr(_) => ConnectIssueKind::ExitUnreachable,
            Error::RelayerSidecar(_) => ConnectIssueKind::PaymentRouteUnavailable,
            Error::GvpnClient(err) => ConnectIssueKind::RegistrationFailed { reason: err.failure() },
            Error::Ping(_) => ConnectIssueKind::TunnelUnverified,
            Error::Payment(Deposit::Refused) => ConnectIssueKind::InsufficientFunds,
            Error::Payment(_) => ConnectIssueKind::PaymentFailed,
            Error::Runtime(_) => internal(InternalFailure::Runtime),
            Error::SurbConfig(_) => internal(InternalFailure::SurbConfig),
            Error::Routing(_) => internal(InternalFailure::Routing),
            Error::WireGuard(_) => internal(InternalFailure::WireGuard),
            Error::RemoteData(_) => internal(InternalFailure::RemoteData),
        }
    }

    /// The kind already names the step, so only the cause is left for the status line.
    pub fn message(&self) -> String {
        match self {
            Error::Ping(text) | Error::Runtime(text) | Error::Routing(text) => text.clone(),
            other => root_cause(other),
        }
    }
}

/// The innermost error in the chain, for the status line; logs keep the full chain.
pub(crate) fn root_cause(err: &dyn std::error::Error) -> String {
    let mut current = err;
    while let Some(source) = current.source() {
        current = source;
    }
    current.to_string()
}

fn internal(reason: InternalFailure) -> ConnectIssueKind {
    ConnectIssueKind::Internal { reason }
}

impl Setback {
    pub fn issue(&self) -> ConnectIssueKind {
        match self {
            Setback::RegisterWg { reason, .. } => ConnectIssueKind::RegistrationFailed { reason: *reason },
            Setback::OpenPing(_) => ConnectIssueKind::ExitUnreachable,
            Setback::Ping(_) => ConnectIssueKind::TunnelUnverified,
            Setback::RelayerSidecar(_) => ConnectIssueKind::PaymentRouteUnavailable,
        }
    }

    pub fn message(&self) -> String {
        match self {
            Setback::RegisterWg { error, .. }
            | Setback::OpenPing(error)
            | Setback::Ping(error)
            | Setback::RelayerSidecar(error) => error.clone(),
        }
    }
}

impl Progress {
    /// Reaching this step means the issue no longer holds the attempt up.
    pub fn resolves(&self, issue: ConnectIssueKind) -> bool {
        match self {
            Progress::RelayerSidecar(_) => issue == ConnectIssueKind::PaymentRouteUnavailable,
            Progress::Registered(_) => matches!(issue, ConnectIssueKind::RegistrationFailed { .. }),
            Progress::StaticWgTunnel => issue == ConnectIssueKind::ExitUnreachable,
            // The exit answers on the session, so failing pings are the payment wait.
            Progress::AwaitingPayment => issue == ConnectIssueKind::TunnelUnverified,
            _ => false,
        }
    }
}

impl Up {
    pub fn new(destination: Destination) -> Self {
        Self {
            destination,
            phase: (SystemTime::now(), Phase::Init),
            wireguard: None,
            registration: None,
            tunnel_interface: None,
            tunnel_ping: TunnelPing::default(),
            ping_session: None,
            wg_stats: VecDeque::new(),
            session_configurator: None,
            surb_target: None,
            surb_applied: None,
            surb_ramp: None,
            exit_replies: None,
            payment_hold_since: None,
            awaiting_payment_since: None,
            unoffered_paid_pseudonym: None,
            pump_exit: None,
            relayer_sidecar: None,
        }
    }

    /// Advances the SURB balancer setpoint one tick toward `surb_target`; a no-op once converged, and logs rather than propagates a failed push so the next tick retries.
    pub fn advance_surb_ramp(&mut self, configurator: &HoprSessionConfigurator, now: SystemTime) {
        let (Some(target), Some(applied), Some(ramp)) = (self.surb_target, self.surb_applied, self.surb_ramp) else {
            return;
        };
        if applied == target {
            return;
        }
        let Some(next) = ramp_position(ramp, target, now) else {
            // Restart the schedule from what is applied now; the old start time is meaningless after a backward clock jump.
            self.surb_ramp = Some(SurbRamp {
                started: now,
                from: applied,
                rate: ramp.rate,
            });
            return;
        };
        if next == applied {
            return;
        }
        match configurator.update_surb_balancer_config(next) {
            Ok(()) => self.surb_applied = Some(next),
            // Unthrottled by design: failure means the session is already gone, so a reconnect self-resolves this within ~tunnel_ping_max_failures * tunnel_ping.
            Err(e) => tracing::warn!(error = ?e, "failed to adjust surb balancer - will retry next tick"),
        }
    }

    /// Returns the consecutive tunnel ping failure count after judging `rtt` with the WireGuard counters.
    pub fn tunnel_ping_result(&mut self, rtt: Result<Duration, String>, max_rtt: Duration) -> u32 {
        let inbound = self.inbound_over_ping_window();
        self.tunnel_ping.samples_since_result = 0;
        match rtt {
            Ok(rtt) if rtt <= max_rtt => {
                self.tunnel_ping.rtt = Some(rtt);
                self.tunnel_ping.failures = 0;
                self.tunnel_ping.failing_since = None;
                self.tunnel_ping.last_error = None;
            }
            Ok(rtt) => {
                self.tunnel_ping.rtt = Some(rtt);
                self.tunnel_ping.last_error = None;
                // A reply this late is a buffered drain; only a confirmed stall makes it a failure.
                if inbound == Inbound::Stalled {
                    self.count_ping_failure();
                    tracing::debug!(
                        ?rtt,
                        failures = self.tunnel_ping.failures,
                        "slow tunnel ping reply counted - inbound stalled"
                    );
                } else {
                    tracing::debug!(?rtt, ?inbound, "slow tunnel ping reply ignored");
                }
            }
            Err(err) => {
                self.tunnel_ping.rtt = None;
                self.tunnel_ping.last_error = Some(err);
                // Under heavy download the ping times out while data keeps arriving; that is load, not an outage.
                if inbound == Inbound::Flowing {
                    tracing::debug!(
                        failures = self.tunnel_ping.failures,
                        "tunnel ping timeout excused - inbound flowing"
                    );
                } else {
                    self.count_ping_failure();
                }
            }
        }
        self.tunnel_ping.failures
    }

    fn count_ping_failure(&mut self) {
        self.tunnel_ping.failures += 1;
        if self.tunnel_ping.failing_since.is_none() {
            self.tunnel_ping.failing_since = Some(SystemTime::now());
        }
    }

    /// Judges the samples since the previous ping result, with the one before them as baseline.
    fn inbound_over_ping_window(&self) -> Inbound {
        let window_len = (self.tunnel_ping.samples_since_result + 1).min(self.wg_stats.len());
        if window_len < 2 {
            return Inbound::Unclear;
        }
        let window: Vec<&TunnelStatsSample> = self.wg_stats.range(self.wg_stats.len() - window_len..).collect();
        let mut longest_stall = Duration::ZERO;
        let mut current_stall = Duration::ZERO;
        let mut rx_grew_every_step = true;
        let mut rx_growth: u64 = 0;
        let mut awaiting_rx = false;
        for pair in window.windows(2) {
            let (before, after) = (pair[0], pair[1]);
            let rx_grew = after.rx_bytes > before.rx_bytes;
            let tx_grew = after.tx_bytes > before.tx_bytes;
            rx_grew_every_step &= rx_grew;
            rx_growth += after.rx_bytes.saturating_sub(before.rx_bytes);
            // A lone ping sends once and then waits, so the stall runs until rx answers.
            awaiting_rx = !rx_grew && (tx_grew || awaiting_rx);
            if awaiting_rx {
                // Measured by timestamps: the pump's sampling cadence stretches under load.
                current_stall += after.at.duration_since(before.at).unwrap_or(Duration::ZERO);
                longest_stall = longest_stall.max(current_stall);
            } else {
                current_stall = Duration::ZERO;
            }
        }
        let rx_flowing = rx_grew_every_step && rx_growth >= MIN_INBOUND_FLOW_BYTES;
        if longest_stall >= INBOUND_STALL {
            Inbound::Stalled
        } else if rx_flowing {
            Inbound::Flowing
        } else {
            Inbound::Unclear
        }
    }

    /// Length of the inbound stall the newest samples are in; like the ping window, a single send keeps it running until rx grows.
    fn trailing_inbound_stall(&self) -> Duration {
        // The exit holds the handshake until paid, so silence while connecting is no stall; +1 keeps the pre-connect baseline.
        let window_len = match self.tunnel_ping.samples_since_connected {
            Some(since_connected) => (since_connected + 1).min(self.wg_stats.len()),
            None => self.wg_stats.len(),
        };
        let samples: Vec<&TunnelStatsSample> = self.wg_stats.range(self.wg_stats.len() - window_len..).collect();
        let mut stall = Duration::ZERO;
        let mut awaiting_rx = false;
        for pair in samples.windows(2) {
            let (before, after) = (pair[0], pair[1]);
            let rx_grew = after.rx_bytes > before.rx_bytes;
            let tx_grew = after.tx_bytes > before.tx_bytes;
            awaiting_rx = !rx_grew && (tx_grew || awaiting_rx);
            stall = if awaiting_rx {
                stall + after.at.duration_since(before.at).unwrap_or(Duration::ZERO)
            } else {
                Duration::ZERO
            };
        }
        stall
    }

    /// When the current stall began, by counted ping failures or by a counter stall; the counter path is the one that reconnects.
    pub fn stall_since(&self) -> Option<SystemTime> {
        let ping_since = self.tunnel_ping.failing_since;
        let counter_stalled = self.tunnel_ping.counter_stall >= INBOUND_STALL;
        let counter_since = match self.wg_stats.back() {
            Some(newest) if counter_stalled => newest.at.checked_sub(self.tunnel_ping.counter_stall),
            _ => None,
        };
        match (ping_since, counter_since) {
            (Some(ping), Some(counter)) => Some(ping.min(counter)),
            (ping, counter) => ping.or(counter),
        }
    }

    /// A handshake retry is no inbound flow, so it can't confirm a payment.
    pub fn inbound_grew_last_sample(&self) -> bool {
        let mut newest_first = self.wg_stats.iter().rev();
        let (Some(newest), Some(previous)) = (newest_first.next(), newest_first.next()) else {
            return false;
        };
        newest.rx_bytes.saturating_sub(previous.rx_bytes) >= MIN_INBOUND_FLOW_BYTES
    }

    /// Records a WireGuard telemetry sample (evicting the oldest at the retention bound) and returns how long inbound has been stalled as of it.
    pub fn record_wg_stats(&mut self, sample: TunnelStatsSample) -> Duration {
        if self.wg_stats.len() >= wg_tunnel::HISTORY_CAPACITY {
            self.wg_stats.pop_front();
        }
        self.wg_stats.push_back(sample);
        self.tunnel_ping.samples_since_result =
            (self.tunnel_ping.samples_since_result + 1).min(wg_tunnel::HISTORY_CAPACITY);
        self.tunnel_ping.samples_since_connected = self
            .tunnel_ping
            .samples_since_connected
            .map(|since_connected| (since_connected + 1).min(wg_tunnel::HISTORY_CAPACITY));
        let stall = self.trailing_inbound_stall();
        let ended = self.tunnel_ping.counter_stall;
        if stall.is_zero() && ended >= INBOUND_STALL {
            tracing::info!(run = ?ended, crossed_marker = ended >= COUNTER_STALL_MARKER, "inbound stall ended on its own");
        }
        self.tunnel_ping.counter_stall = stall;
        stall
    }

    /// The PIX gate parks data but not keep-alives, so a payment-pending stall the exit still talks through is held.
    pub fn judge_stall(
        &mut self,
        stall: Duration,
        awaiting_payment: bool,
        surbs_consumed: Option<u64>,
        unpaid: Option<Deposit>,
        now: SystemTime,
    ) -> StallVerdict {
        if stall.is_zero() {
            self.exit_replies = None;
            self.awaiting_payment_since = None;
            let Some(since) = self.payment_hold_since.take() else {
                return StallVerdict::Fine;
            };
            // The gate explains the failed pings too; they must not outlive the hold.
            self.tunnel_ping.failures = 0;
            self.tunnel_ping.failing_since = None;
            let held_for = now.duration_since(since).unwrap_or(Duration::ZERO);
            return StallVerdict::HoldResumed { held_for };
        }

        self.note_exit_replies(surbs_consumed, now);
        // Silence as long as a data stall we'd reconnect on means the exit can't reach us either.
        let exit_talking = self
            .exit_replies
            .and_then(|replies| replies.grew_at)
            .is_some_and(|at| now.duration_since(at).unwrap_or(Duration::ZERO) < COUNTER_STALL_RECONNECT);
        let gate_block = awaiting_payment && exit_talking;
        // Reported well before the hold, which waits for the reconnect threshold so recovery stays unchanged.
        if gate_block && stall >= INBOUND_STALL {
            self.awaiting_payment_since.get_or_insert(now);
        } else {
            self.awaiting_payment_since = None;
        }
        if stall < COUNTER_STALL_RECONNECT {
            return StallVerdict::Fine;
        }

        if let (Some(since), Some(reason)) = (self.payment_hold_since, unpaid) {
            self.payment_hold_since = None;
            self.awaiting_payment_since = None;
            let held_for = now.duration_since(since).unwrap_or(Duration::ZERO);
            return StallVerdict::HoldFailed { held_for, reason };
        }

        match (gate_block, self.payment_hold_since) {
            (true, None) => {
                if let Some(reason) = unpaid {
                    self.awaiting_payment_since = None;
                    return StallVerdict::HoldFailed {
                        held_for: Duration::ZERO,
                        reason,
                    };
                }
                self.payment_hold_since = Some(now);
                StallVerdict::HoldStarted
            }
            (true, Some(_)) => StallVerdict::Held,
            (false, Some(since)) => {
                self.payment_hold_since = None;
                let held_for = now.duration_since(since).unwrap_or(Duration::ZERO);
                StallVerdict::HoldBroken { held_for }
            }
            (false, None) => StallVerdict::Reconnect,
        }
    }

    pub fn payment_held(&self) -> bool {
        self.payment_hold_since.is_some()
    }

    /// A stall during a payment hold is the exit's PIX gate, not the path.
    pub fn is_degraded(&self) -> bool {
        self.stall_since().is_some() && !self.payment_held()
    }

    fn note_exit_replies(&mut self, surbs_consumed: Option<u64>, now: SystemTime) {
        let Some(surbs_consumed) = surbs_consumed else {
            return;
        };
        match &mut self.exit_replies {
            None => {
                self.exit_replies = Some(ExitReplies {
                    surbs_consumed,
                    grew_at: None,
                })
            }
            Some(replies) if surbs_consumed > replies.surbs_consumed => {
                replies.surbs_consumed = surbs_consumed;
                replies.grew_at = Some(now);
            }
            Some(_) => {}
        }
    }

    pub fn connect_progress(&mut self, evt: Progress) {
        let now = SystemTime::now();
        match evt {
            Progress::GenerateWg => self.phase = (now, Phase::GeneratingWg),
            Progress::WgGenerated(wg) => self.wireguard = Some(wg),
            Progress::RegisterWg => self.phase = (now, Phase::RegisterWg),
            Progress::PaidPseudonymRefused(_) => self.unoffered_paid_pseudonym = None,
            Progress::MainSessionOpen(session) => self.ping_session = Some((SessionKind::Ping, session)),
            Progress::Registered(reg) => self.registration = Some(reg),
            Progress::OpenPing => self.phase = (now, Phase::OpeningPing),
            Progress::RelayerSidecar(sidecar) => self.relayer_sidecar = Some(sidecar),
            Progress::KillswitchLockdown => self.phase = (now, Phase::KillswitchLockdown),
            Progress::StaticWgTunnel => self.phase = (now, Phase::EstablishWgTunnel),
            Progress::TunnelInterface(interface) => self.tunnel_interface = Some(interface),
            Progress::SessionConfigurator(configurator) => self.session_configurator = Some(configurator),
            Progress::AwaitingPayment => self.phase = (now, Phase::AwaitingPayment),
            Progress::Ping => self.phase = (now, Phase::VerifyPing),
            Progress::AdjustToMain(_round_trip_time) => self.phase = (now, Phase::AdjustToMain),
            Progress::SetSurbTarget { applied, target, ramp } => {
                self.surb_ramp = Some(SurbRamp {
                    started: now,
                    from: applied,
                    rate: SurbSlewRate::to_cover(applied, target, ramp.duration),
                });
                self.surb_applied = Some(applied);
                self.surb_target = Some(target);
            }
        }
    }

    /// The deposit the exit asked for turns the tunnel steps into paying.
    pub fn step(&self, pix: Option<&PixChunkStats>) -> ConnectStep {
        let payment = match pix.map(|stats| stats.phase) {
            Some(PixPhase::PaymentPending | PixPhase::PaymentFailed) => Some(PaymentProgress::Requested),
            Some(PixPhase::Funded) => Some(PaymentProgress::Sent),
            Some(PixPhase::Free) | None => None,
        };
        match (&self.phase.1, payment) {
            (Phase::Init, _) => ConnectStep::CheckingExit,
            (Phase::KillswitchLockdown | Phase::GeneratingWg | Phase::RegisterWg, _) => ConnectStep::Securing,
            (Phase::AwaitingPayment, payment) => ConnectStep::Paying {
                payment: payment.unwrap_or(PaymentProgress::Requested),
            },
            (Phase::OpeningPing | Phase::EstablishWgTunnel | Phase::VerifyPing, Some(payment)) => {
                ConnectStep::Paying { payment }
            }
            (Phase::OpeningPing | Phase::EstablishWgTunnel, None) => ConnectStep::OpeningTunnel,
            (Phase::VerifyPing | Phase::AdjustToMain | Phase::ConnectionEstablished, _) => ConnectStep::Verifying,
        }
    }

    pub fn connected(&mut self) {
        self.phase = (SystemTime::now(), Phase::ConnectionEstablished);
        self.tunnel_ping.samples_since_connected = Some(0);
        if let Some((SessionKind::Ping, meta)) = self.ping_session.take() {
            self.ping_session = Some((SessionKind::Main, meta));
        }
    }
}

/// What an automatic reconnect carries over; re-registering the same key returns the exit's existing peer and address.
#[derive(Clone)]
pub struct Resume {
    pub destination: Destination,
    pub wireguard: WireGuard,
    /// Reused so the exit can go on serving the paid chunk instead of asking for a new one.
    pub paid_pseudonym: Option<HoprPseudonym>,
}

impl TryFrom<&Up> for Resume {
    type Error = &'static str;

    fn try_from(up: &Up) -> Result<Self, Self::Error> {
        let Some(wireguard) = up.wireguard.clone() else {
            return Err("connection has no WireGuard key yet");
        };
        Ok(Self {
            destination: up.destination.clone(),
            wireguard,
            paid_pseudonym: up.unoffered_paid_pseudonym,
        })
    }
}

impl Display for Resume {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Resume of {} ({})", self.destination, self.wireguard)?;
        if let Some(pseudonym) = &self.paid_pseudonym {
            write!(f, " paid session {pseudonym}")?;
        }
        Ok(())
    }
}

impl Display for Up {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Connection to {} ({:?} since {})",
            self.destination,
            self.phase.1,
            gnosis_vpn_ipc::elapsed(&self.phase.0)
        )
    }
}

impl Display for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Event::Progress(p) => write!(f, "Progress: {p}"),
            Event::Setback(s) => write!(f, "Setback: {s}"),
        }
    }
}

impl Display for Progress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Progress::GenerateWg => write!(f, "Generating WireGuard keypairs"),
            Progress::WgGenerated(_) => write!(f, "WireGuard keypair generated"),
            Progress::RegisterWg => write!(f, "Registering WireGuard public key"),
            Progress::PaidPseudonymRefused(_) => write!(f, "Exit refused the paid session pseudonym"),
            Progress::MainSessionOpen(_) => write!(f, "Main connection open"),
            Progress::Registered(_) => write!(f, "Main connection registered"),
            Progress::OpenPing => write!(f, "Main connection registered and open"),
            Progress::RelayerSidecar(sidecar) => write!(f, "Relayer side-car {} open", sidecar.number),
            Progress::KillswitchLockdown => write!(f, "Activating killswitch"),
            Progress::StaticWgTunnel => write!(f, "Establishing static WireGuard tunnel"),
            Progress::TunnelInterface(interface) => write!(f, "Tunnel device {interface} set up"),
            Progress::SessionConfigurator(_) => write!(f, "Session configurator retained"),
            Progress::AwaitingPayment => write!(f, "Waiting for the exit to confirm payment"),
            Progress::Ping => write!(f, "Verifying established connection"),
            Progress::AdjustToMain(round_trip_time) => {
                write!(f, "Adjusting to main connection with RTT of {:?}", round_trip_time)
            }
            Progress::SetSurbTarget { .. } => write!(f, "Ramping SURB balancer to main session"),
        }
    }
}

impl Display for Setback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Setback::RegisterWg { error, .. } => write!(f, "Failed to register WireGuard key: {error}"),
            Setback::OpenPing(err) => write!(f, "Failed to open main connection: {err}"),
            Setback::Ping(err) => write!(f, "Ping verification failed: {err}"),
            Setback::RelayerSidecar(err) => write!(f, "Failed to open the payment relayer route: {err}"),
        }
    }
}

#[cfg(test)]
mod surb_ramp_tests {
    use super::*;

    fn config(buffer: u64, rate: u64) -> SurbBalancerConfig {
        SurbBalancerConfig {
            target_surb_buffer_size: buffer,
            max_surbs_per_sec: rate,
            ..Default::default()
        }
    }

    #[test]
    fn step_towards_does_not_move_when_elapsed_is_zero() {
        assert_eq!(step_towards(0, 100, 10, Duration::ZERO), 0);
    }

    #[test]
    fn step_towards_does_not_move_when_already_at_target() {
        assert_eq!(step_towards(100, 100, 10, Duration::from_secs(5)), 100);
    }

    #[test]
    fn step_towards_moves_up_without_overshoot() {
        assert_eq!(step_towards(0, 100, 10, Duration::from_secs(5)), 50);
        // A large elapsed converges exactly on the target, never past it.
        assert_eq!(step_towards(0, 100, 10, Duration::from_secs(50)), 100);
    }

    #[test]
    fn step_towards_moves_down_without_overshoot() {
        // Problem 2's future decay-back-down case: the same function, reversed.
        assert_eq!(step_towards(100, 0, 10, Duration::from_secs(5)), 50);
        assert_eq!(step_towards(100, 0, 10, Duration::from_secs(50)), 0);
    }

    #[test]
    fn slew_towards_keeps_target_decay() {
        let applied = config(0, 0);
        let target = SurbBalancerConfig {
            surb_decay: Some((Duration::from_secs(60), 0.05)),
            ..config(1000, 100)
        };
        let rate = SurbSlewRate::to_cover(applied, target, Duration::from_secs(10));
        let next = slew_towards(applied, target, Duration::from_secs(10), rate);
        assert_eq!(next, target, "a full-duration step should land exactly on the target");
    }

    #[test]
    fn surb_slew_rate_to_cover_closes_the_gap_over_the_given_duration() {
        let applied = config(0, 0);
        let target = config(600, 60);
        let rate = SurbSlewRate::to_cover(applied, target, Duration::from_secs(60));
        let halfway = slew_towards(applied, target, Duration::from_secs(30), rate);
        assert_eq!(halfway, config(300, 30));
        let done = slew_towards(applied, target, Duration::from_secs(60), rate);
        assert_eq!(done, target);
    }

    fn ramp(from: SurbBalancerConfig, target: SurbBalancerConfig, duration: Duration) -> SurbRamp {
        SurbRamp {
            started: SystemTime::now(),
            from,
            rate: SurbSlewRate::to_cover(from, target, duration),
        }
    }

    #[test]
    fn ramp_position_follows_the_schedule_from_the_start() {
        let target = config(600, 60);
        let ramp = ramp(config(0, 0), target, Duration::from_secs(60));
        assert_eq!(ramp_position(ramp, target, ramp.started), Some(config(0, 0)));
        assert_eq!(
            ramp_position(ramp, target, ramp.started + Duration::from_secs(30)),
            Some(config(300, 30))
        );
        assert_eq!(
            ramp_position(ramp, target, ramp.started + Duration::from_secs(300)),
            Some(target),
            "a late tick lands on the target, never past it"
        );
    }

    #[test]
    fn ramp_position_is_none_after_a_backward_clock() {
        let target = config(600, 60);
        let ramp = ramp(config(0, 0), target, Duration::from_secs(60));
        assert_eq!(ramp_position(ramp, target, ramp.started - Duration::from_secs(5)), None);
    }

    #[test]
    fn ramp_converges_in_configured_duration_at_configured_interval() {
        assert_ramp_converges_on_final_tick(SurbRampOptions::default(), config(600, 60));
    }

    /// A sub-second ramp must converge within its own tick budget, not one padded to a full second.
    #[test]
    fn ramp_converges_for_sub_second_duration() {
        let opts = SurbRampOptions {
            interval: Duration::from_millis(50),
            duration: Duration::from_millis(100),
        };
        assert_ramp_converges_on_final_tick(opts, config(600, 60));
    }

    /// Regression: a per-tick delta scheme truncated 1 unit/s * 150ms to zero forever.
    #[test]
    fn ramp_converges_for_a_tiny_gap_at_a_fast_interval() {
        let opts = SurbRampOptions {
            interval: Duration::from_millis(50),
            duration: Duration::from_secs(20),
        };
        assert_ramp_converges_within_budget(opts, config(1, 1));
    }

    /// Regression: 7 units/s over 500ms ticks used to step floor(3.5) = 3 and land short of the target.
    #[test]
    fn ramp_converges_when_rate_times_interval_is_fractional() {
        let opts = SurbRampOptions {
            interval: Duration::from_millis(500),
            duration: Duration::from_secs(20),
        };
        assert_ramp_converges_on_final_tick(opts, config(140, 14));
    }

    fn tick_budget(opts: SurbRampOptions) -> u32 {
        (opts.duration.as_secs_f64() / opts.interval.as_secs_f64()).ceil() as u32
    }

    /// Reaches the target exactly on the last scheduled tick, not a tick earlier.
    fn assert_ramp_converges_on_final_tick(opts: SurbRampOptions, target: SurbBalancerConfig) {
        let ramp = ramp(config(0, 0), target, opts.duration);
        let budget = tick_budget(opts);
        for tick in 1..budget {
            let now = ramp.started + opts.interval * tick;
            assert_ne!(
                ramp_position(ramp, target, now),
                Some(target),
                "converged early at tick {tick}"
            );
        }
        assert_ramp_converges_within_budget(opts, target);
    }

    fn assert_ramp_converges_within_budget(opts: SurbRampOptions, target: SurbBalancerConfig) {
        let ramp = ramp(config(0, 0), target, opts.duration);
        let budget = tick_budget(opts);
        let now = ramp.started + opts.interval * budget;
        assert_eq!(
            ramp_position(ramp, target, now),
            Some(target),
            "should converge within {budget} ticks"
        );
    }
}

#[cfg(test)]
mod resume_tests {
    use super::*;
    use crate::connection::destination::{Address, DestinationSource, HopRouting, Meta};
    use crate::wireguard::KeyPair;

    fn up_with_key() -> Up {
        let destination = Destination::new(
            "exit".to_string(),
            Address::from([7u8; 20]),
            HopRouting::try_from(1).expect("conversion cannot fail"),
            Meta::default(),
            "172.30.0.1:8000".parse().expect("valid socket address"),
            "172.30.0.1:51820".parse().expect("valid socket address"),
            DestinationSource::Configured,
        );
        let mut up = Up::new(destination);
        up.wireguard = Some(WireGuard::new(
            wireguard::Config::new(None, None),
            KeyPair {
                priv_key: "priv".into(),
                public_key: "pub".into(),
            },
        ));
        up
    }

    #[test]
    fn resume_needs_only_the_key() {
        let mut up = up_with_key();
        // Interrupted before the exit answered: the key is still reused.
        assert!(up.registration.is_none());
        let resume = Resume::try_from(&up).expect("resumable");
        assert_eq!(resume.wireguard.key_pair.public_key, "pub");

        up.wireguard = None;
        assert!(Resume::try_from(&up).is_err());
    }
}

#[cfg(test)]
mod tunnel_ping_tests {
    use super::*;
    use crate::connection::destination::{Address, DestinationSource, HopRouting, Meta};
    use std::time::UNIX_EPOCH;

    const MAX_RTT: Duration = Duration::from_secs(3);
    const SAMPLE_GAP: Duration = Duration::from_secs(4);
    const TIMEOUT: Result<Duration, String> = Err(String::new());

    fn up() -> Up {
        Up::new(Destination::new(
            "exit".to_string(),
            Address::from([7u8; 20]),
            HopRouting::try_from(1).expect("conversion cannot fail"),
            Meta::default(),
            "172.30.0.1:8000".parse().expect("valid socket address"),
            "172.30.0.1:51820".parse().expect("valid socket address"),
            DestinationSource::Configured,
        ))
    }

    /// Records `count` samples one gap apart; tx always grows, rx grows only when `rx_flowing`.
    fn record_samples(up: &mut Up, count: usize, rx_flowing: bool) {
        record_samples_step(up, count, if rx_flowing { 100_000 } else { 0 });
    }

    /// Records `count` samples one gap apart; tx always grows, rx grows by `rx_step` each sample.
    fn record_samples_step(up: &mut Up, count: usize, rx_step: u64) {
        for _ in 0..count {
            let previous = up.wg_stats.back().cloned().unwrap_or_default();
            up.record_wg_stats(TunnelStatsSample {
                at: previous.at + SAMPLE_GAP,
                tx_bytes: previous.tx_bytes + 1_000,
                rx_bytes: previous.rx_bytes + rx_step,
                ..Default::default()
            });
        }
    }

    fn drive(up: &mut Up, results: &[Result<Duration, String>], rx_flowing: bool) -> Vec<u32> {
        results
            .iter()
            .map(|rtt| {
                record_samples(up, 3, rx_flowing);
                up.tunnel_ping_result(rtt.clone(), MAX_RTT)
            })
            .collect()
    }

    /// Records `count` stalled samples, the exit's packet count growing by `exit_step` each, and judges each.
    fn judge_stalled(
        up: &mut Up,
        count: usize,
        awaiting: bool,
        consumed: &mut u64,
        exit_step: u64,
        unpaid: Option<Deposit>,
    ) -> Vec<StallVerdict> {
        (0..count)
            .map(|_| {
                record_samples(up, 1, false);
                *consumed += exit_step;
                let now = up.wg_stats.back().expect("sample").at;
                up.judge_stall(up.tunnel_ping.counter_stall, awaiting, Some(*consumed), unpaid, now)
            })
            .collect()
    }

    /// Flowing first, then stalled until the hold starts at the reconnect threshold.
    fn held_up(consumed: &mut u64) -> Up {
        let mut up = up();
        record_samples(&mut up, 2, true);
        let verdicts = judge_stalled(&mut up, 5, true, consumed, 3, None);
        assert_eq!(verdicts.last(), Some(&StallVerdict::HoldStarted), "{verdicts:?}");
        up
    }

    #[test]
    fn a_stall_awaiting_payment_while_the_exit_talks_is_held() {
        let mut consumed = 0;
        let mut up = held_up(&mut consumed);
        // ~2 min of gate block, as on piz-palu-prod.
        let verdicts = judge_stalled(&mut up, 30, true, &mut consumed, 3, None);
        assert!(verdicts.iter().all(|v| *v == StallVerdict::Held), "{verdicts:?}");
        assert!(up.payment_held());
    }

    #[test]
    fn a_failed_deposit_ends_the_hold() {
        for reason in [Deposit::Failed, Deposit::Deferred, Deposit::Refused] {
            let mut consumed = 0;
            let mut up = held_up(&mut consumed);
            let verdicts = judge_stalled(&mut up, 1, true, &mut consumed, 3, Some(reason));
            assert_eq!(
                verdicts,
                vec![StallVerdict::HoldFailed {
                    held_for: SAMPLE_GAP,
                    reason,
                }]
            );
            assert!(!up.payment_held());
            assert!(up.awaiting_payment_since.is_none());
        }
    }

    #[test]
    fn a_failed_deposit_before_the_hold_reconnects_without_holding() {
        for reason in [Deposit::Failed, Deposit::Deferred, Deposit::Refused] {
            let mut up = up();
            record_samples(&mut up, 2, true);
            let verdicts = judge_stalled(&mut up, 5, true, &mut 0, 3, Some(reason));
            assert!(verdicts[..4].iter().all(|verdict| *verdict == StallVerdict::Fine));
            assert_eq!(
                verdicts.last(),
                Some(&StallVerdict::HoldFailed {
                    held_for: Duration::ZERO,
                    reason,
                })
            );
            assert!(!up.payment_held());
            assert!(up.awaiting_payment_since.is_none());
        }
    }

    #[test]
    fn a_pending_deposit_keeps_the_hold() {
        let mut consumed = 0;
        let mut up = held_up(&mut consumed);
        let held_since = up.payment_hold_since;
        let awaiting_since = up.awaiting_payment_since;
        assert_eq!(
            judge_stalled(&mut up, 1, true, &mut consumed, 3, None),
            vec![StallVerdict::Held]
        );
        assert_eq!(up.payment_hold_since, held_since);
        assert_eq!(up.awaiting_payment_since, awaiting_since);
    }

    #[test]
    fn a_resumed_inbound_still_wins_over_an_unpaid_chunk() {
        let mut consumed = 0;
        let mut up = held_up(&mut consumed);
        up.tunnel_ping.failures = 3;
        up.tunnel_ping.failing_since = Some(UNIX_EPOCH);
        record_samples(&mut up, 1, true);
        let now = up.wg_stats.back().expect("sample").at;
        assert_eq!(
            up.judge_stall(up.tunnel_ping.counter_stall, true, None, Some(Deposit::Failed), now),
            StallVerdict::HoldResumed { held_for: SAMPLE_GAP }
        );
        assert!(!up.payment_held());
        assert!(up.awaiting_payment_since.is_none());
        assert_eq!(up.tunnel_ping.failures, 0);
        assert!(up.tunnel_ping.failing_since.is_none());
    }

    #[test]
    fn a_failed_deposit_while_inbound_flows_does_not_reconnect() {
        let mut up = up();
        record_samples(&mut up, 2, true);
        let now = up.wg_stats.back().expect("sample").at;
        assert_eq!(
            up.judge_stall(up.tunnel_ping.counter_stall, true, Some(3), Some(Deposit::Failed), now),
            StallVerdict::Fine
        );
        assert!(!up.payment_held());
        assert!(up.awaiting_payment_since.is_none());
    }

    #[test]
    fn a_failed_deposit_with_a_short_stall_does_not_reconnect() {
        let mut up = up();
        record_samples(&mut up, 2, true);
        let verdicts = judge_stalled(&mut up, 4, true, &mut 0, 3, Some(Deposit::Failed));
        assert!(up.tunnel_ping.counter_stall < COUNTER_STALL_RECONNECT);
        assert_eq!(verdicts, vec![StallVerdict::Fine; 4]);
        assert!(!up.payment_held());
    }

    #[test]
    fn a_silent_exit_reconnects_even_while_awaiting_payment() {
        let mut up = up();
        record_samples(&mut up, 2, true);
        let verdicts = judge_stalled(&mut up, 5, true, &mut 0, 0, None);
        assert_eq!(verdicts.last(), Some(&StallVerdict::Reconnect), "{verdicts:?}");
    }

    #[test]
    fn a_stall_without_a_pending_payment_reconnects() {
        let mut up = up();
        record_samples(&mut up, 2, true);
        let verdicts = judge_stalled(&mut up, 5, false, &mut 0, 3, None);
        assert_eq!(verdicts.last(), Some(&StallVerdict::Reconnect), "{verdicts:?}");
    }

    #[test]
    fn the_hold_breaks_once_the_exit_goes_silent() {
        let mut consumed = 0;
        let mut up = held_up(&mut consumed);
        let verdicts = judge_stalled(&mut up, 5, true, &mut consumed, 0, None);
        assert!(
            matches!(verdicts.last(), Some(StallVerdict::HoldBroken { .. })),
            "{verdicts:?}"
        );
        assert!(!up.payment_held());
    }

    #[test]
    fn inbound_resuming_ends_the_hold_and_forgives_the_gated_pings() {
        let mut consumed = 0;
        let mut up = held_up(&mut consumed);
        judge_stalled(&mut up, 10, true, &mut consumed, 3, None);
        up.tunnel_ping.failures = 3;
        up.tunnel_ping.failing_since = Some(UNIX_EPOCH);

        record_samples(&mut up, 1, true);
        let now = up.wg_stats.back().expect("sample").at;
        let verdict = up.judge_stall(up.tunnel_ping.counter_stall, true, None, None, now);
        assert_eq!(
            verdict,
            StallVerdict::HoldResumed {
                held_for: SAMPLE_GAP * 11
            }
        );
        assert_eq!(up.tunnel_ping.failures, 0);
        assert!(up.stall_since().is_none());
    }

    #[test]
    fn the_payment_wait_shows_once_the_stall_reaches_eight_seconds() {
        let mut up = up();
        record_samples(&mut up, 2, true);
        let mut consumed = 0;

        let at_four = judge_stalled(&mut up, 1, true, &mut consumed, 3, None);
        assert_eq!(at_four, vec![StallVerdict::Fine]);
        assert!(up.awaiting_payment_since.is_none());

        let at_eight = judge_stalled(&mut up, 1, true, &mut consumed, 3, None);
        assert_eq!(at_eight, vec![StallVerdict::Fine]);
        assert_eq!(up.awaiting_payment_since, up.wg_stats.back().map(|s| s.at));
        assert!(!up.payment_held());
    }

    #[test]
    fn the_payment_wait_keeps_its_start_through_the_hold() {
        let mut up = up();
        record_samples(&mut up, 2, true);
        let mut consumed = 0;
        judge_stalled(&mut up, 2, true, &mut consumed, 3, None);
        let shown_at = up.awaiting_payment_since;

        let verdicts = judge_stalled(&mut up, 3, true, &mut consumed, 3, None);
        assert_eq!(verdicts.last(), Some(&StallVerdict::HoldStarted), "{verdicts:?}");
        assert_eq!(up.awaiting_payment_since, shown_at);
    }

    #[test]
    fn no_payment_wait_without_a_pending_chunk() {
        let mut up = up();
        record_samples(&mut up, 2, true);
        for _ in 0..5 {
            judge_stalled(&mut up, 1, false, &mut 0, 3, None);
            assert!(up.awaiting_payment_since.is_none());
        }
    }

    #[test]
    fn no_payment_wait_while_the_exit_is_silent() {
        let mut up = up();
        record_samples(&mut up, 2, true);
        for _ in 0..4 {
            judge_stalled(&mut up, 1, true, &mut 0, 0, None);
            assert!(up.awaiting_payment_since.is_none());
        }
        let verdicts = judge_stalled(&mut up, 1, true, &mut 0, 0, None);
        assert_eq!(verdicts, vec![StallVerdict::Reconnect]);
        assert!(up.awaiting_payment_since.is_none());
    }

    #[test]
    fn inbound_resuming_clears_the_payment_wait() {
        let mut consumed = 0;
        let mut up = held_up(&mut consumed);
        assert!(up.awaiting_payment_since.is_some());

        record_samples(&mut up, 1, true);
        let now = up.wg_stats.back().expect("sample").at;
        up.judge_stall(up.tunnel_ping.counter_stall, true, None, None, now);
        assert!(up.awaiting_payment_since.is_none());
    }

    #[test]
    fn buffered_drain_no_longer_resets_the_counter_during_a_stall() {
        let mut up = up();
        let sequence = [TIMEOUT, Ok(Duration::from_secs(8)), TIMEOUT, TIMEOUT];
        assert_eq!(drive(&mut up, &sequence, false), vec![1, 2, 3, 4]);
    }

    #[test]
    fn timeouts_and_slow_replies_are_excused_while_inbound_flows() {
        let mut up = up();
        let sequence = [TIMEOUT, Ok(Duration::from_secs(8)), TIMEOUT, TIMEOUT];
        assert_eq!(drive(&mut up, &sequence, true), vec![0, 0, 0, 0]);
    }

    #[test]
    fn only_real_inbound_growth_counts_as_grown() {
        let mut idle = up();
        record_samples_step(&mut idle, 2, 0);
        assert!(!idle.inbound_grew_last_sample());

        let mut trickle = up();
        record_samples_step(&mut trickle, 2, 148);
        assert!(!trickle.inbound_grew_last_sample());

        let mut flowing = up();
        record_samples_step(&mut flowing, 2, 4_096);
        assert!(flowing.inbound_grew_last_sample());
    }

    #[test]
    fn a_handshake_trickle_is_not_inbound_flow() {
        let mut up = up();
        // A dead uplink leaves only the Exit's 148 B handshake retries per sample.
        record_samples_step(&mut up, 3, 148);
        assert_eq!(up.inbound_over_ping_window(), Inbound::Unclear);
        assert_eq!(up.tunnel_ping_result(TIMEOUT, MAX_RTT), 1);
    }

    #[test]
    fn a_slow_but_real_flow_still_excuses_a_timeout() {
        let mut up = up();
        // 1 KiB/s is no download, but a timeout under it is still load, not an outage.
        record_samples_step(&mut up, 3, 4_096);
        assert_eq!(up.inbound_over_ping_window(), Inbound::Flowing);
        assert_eq!(up.tunnel_ping_result(TIMEOUT, MAX_RTT), 0);
    }

    #[test]
    fn fast_reply_resets_after_failures() {
        let mut up = up();
        up.tunnel_ping_result(TIMEOUT, MAX_RTT);
        assert_eq!(up.tunnel_ping_result(TIMEOUT, MAX_RTT), 2);
        assert_eq!(up.tunnel_ping_result(Ok(Duration::from_millis(100)), MAX_RTT), 0);
        assert_eq!(up.tunnel_ping.rtt, Some(Duration::from_millis(100)));
        assert!(up.tunnel_ping.last_error.is_none());
    }

    #[test]
    fn slow_reply_with_inbound_flowing_leaves_the_counter_alone() {
        let mut up = up();
        up.tunnel_ping_result(TIMEOUT, MAX_RTT);
        up.tunnel_ping_result(TIMEOUT, MAX_RTT);
        record_samples(&mut up, 3, true);
        assert_eq!(up.tunnel_ping_result(Ok(Duration::from_secs(5)), MAX_RTT), 2);
        assert_eq!(up.tunnel_ping.rtt, Some(Duration::from_secs(5)));
    }

    #[test]
    fn without_samples_the_ping_alone_decides() {
        let mut up = up();
        assert_eq!(up.tunnel_ping_result(TIMEOUT, MAX_RTT), 1);
        assert_eq!(up.tunnel_ping_result(Ok(Duration::from_secs(8)), MAX_RTT), 1);
    }

    #[test]
    fn a_window_is_judged_only_once() {
        let mut up = up();
        record_samples(&mut up, 3, true);
        up.tunnel_ping_result(TIMEOUT, MAX_RTT);
        // The next result has no samples of its own: the earlier flow may not excuse it.
        assert_eq!(up.tunnel_ping_result(TIMEOUT, MAX_RTT), 1);
    }

    #[test]
    fn stall_survives_a_late_burst() {
        let mut up = up();
        record_samples(&mut up, 3, false);
        record_samples(&mut up, 1, true);
        assert_eq!(up.inbound_over_ping_window(), Inbound::Stalled);
    }

    #[test]
    fn counter_stall_counts_from_the_last_flowing_sample_and_resets() {
        let mut up = up();
        record_samples(&mut up, 2, true);
        assert_eq!(up.tunnel_ping.counter_stall, Duration::ZERO);
        record_samples(&mut up, 4, false);
        assert_eq!(up.tunnel_ping.counter_stall, SAMPLE_GAP * 4);
        assert!(up.tunnel_ping.counter_stall < COUNTER_STALL_RECONNECT);
        record_samples(&mut up, 1, false);
        assert!(up.tunnel_ping.counter_stall >= COUNTER_STALL_RECONNECT);
        record_samples(&mut up, 1, true);
        assert_eq!(up.tunnel_ping.counter_stall, Duration::ZERO);
    }

    #[test]
    fn idle_tunnel_never_counts_as_a_counter_stall() {
        let mut up = up();
        for n in 1..=6u64 {
            let stall = up.record_wg_stats(TunnelStatsSample {
                at: UNIX_EPOCH + SAMPLE_GAP * n as u32,
                tx_bytes: 500,
                rx_bytes: 500,
                ..Default::default()
            });
            assert_eq!(stall, Duration::ZERO);
        }
    }

    #[test]
    fn idle_tunnel_is_neither_stalled_nor_flowing() {
        let mut up = up();
        for n in 1..=4u64 {
            up.record_wg_stats(TunnelStatsSample {
                at: UNIX_EPOCH + SAMPLE_GAP * n as u32,
                tx_bytes: 500,
                rx_bytes: 500,
                ..Default::default()
            });
        }
        assert_eq!(up.inbound_over_ping_window(), Inbound::Unclear);
        assert_eq!(up.tunnel_ping_result(TIMEOUT, MAX_RTT), 1);
        record_samples(&mut up, 0, false);
        assert_eq!(up.tunnel_ping_result(Ok(Duration::from_secs(8)), MAX_RTT), 1);
    }

    #[test]
    fn single_send_then_silence_is_a_stall() {
        let mut up = up();
        let samples = [(0, 500, 500), (1, 600, 500), (2, 600, 500), (3, 600, 500)];
        for (step, tx_bytes, rx_bytes) in samples {
            up.record_wg_stats(TunnelStatsSample {
                at: UNIX_EPOCH + SAMPLE_GAP * step,
                tx_bytes,
                rx_bytes,
                ..Default::default()
            });
        }
        assert_eq!(up.tunnel_ping_result(Ok(Duration::from_secs(8)), MAX_RTT), 1);
    }

    #[test]
    fn single_send_then_silence_is_a_counter_stall() {
        let mut up = up();
        up.record_wg_stats(TunnelStatsSample {
            at: UNIX_EPOCH,
            tx_bytes: 500,
            rx_bytes: 500,
            ..Default::default()
        });
        let mut stall = Duration::ZERO;
        for step in 1..=6u32 {
            stall = up.record_wg_stats(TunnelStatsSample {
                at: UNIX_EPOCH + SAMPLE_GAP * step,
                tx_bytes: 600,
                rx_bytes: 500,
                ..Default::default()
            });
        }
        assert!(stall >= COUNTER_STALL_RECONNECT);
        let stall = up.record_wg_stats(TunnelStatsSample {
            at: UNIX_EPOCH + SAMPLE_GAP * 7,
            tx_bytes: 600,
            rx_bytes: 700,
            ..Default::default()
        });
        assert_eq!(stall, Duration::ZERO);
    }

    #[test]
    fn rx_ends_a_single_send_stall() {
        let mut up = up();
        let samples = [(0, 500, 500), (1, 600, 500), (2, 600, 700), (3, 600, 700)];
        for (step, tx_bytes, rx_bytes) in samples {
            up.record_wg_stats(TunnelStatsSample {
                at: UNIX_EPOCH + SAMPLE_GAP * step,
                tx_bytes,
                rx_bytes,
                ..Default::default()
            });
        }
        assert_eq!(up.inbound_over_ping_window(), Inbound::Unclear);
    }

    #[test]
    fn stall_is_measured_by_timestamps() {
        let mut up = up();
        // One flat gap of 4 s is not a stall; the same bytes 8 s apart are.
        record_samples(&mut up, 2, false);
        assert_eq!(up.inbound_over_ping_window(), Inbound::Unclear);
        let last = up.wg_stats.back().cloned().expect("sample");
        up.record_wg_stats(TunnelStatsSample {
            at: last.at + SAMPLE_GAP,
            tx_bytes: last.tx_bytes + 1,
            ..last
        });
        assert_eq!(up.inbound_over_ping_window(), Inbound::Stalled);
    }

    #[test]
    fn failing_since_marks_the_first_counted_failure_until_a_fast_reply() {
        let mut up = up();
        assert!(up.tunnel_ping.failing_since.is_none());
        up.tunnel_ping_result(TIMEOUT, MAX_RTT);
        let started = up
            .tunnel_ping
            .failing_since
            .expect("first counted failure starts the stall");
        up.tunnel_ping_result(TIMEOUT, MAX_RTT);
        assert_eq!(up.tunnel_ping.failing_since, Some(started));
        up.tunnel_ping_result(Ok(Duration::from_millis(100)), MAX_RTT);
        assert!(up.tunnel_ping.failing_since.is_none());
    }

    #[test]
    fn counter_stall_reports_a_stall_without_ping_failures() {
        let mut up = up();
        record_samples(&mut up, 1, true);
        record_samples(&mut up, 3, false);
        assert_eq!(up.tunnel_ping.failures, 0);
        let newest = up.wg_stats.back().expect("sample").at;
        assert_eq!(up.stall_since(), Some(newest - SAMPLE_GAP * 3));
    }

    #[test]
    fn short_counter_stall_without_ping_failures_is_no_stall() {
        let mut up = up();
        record_samples(&mut up, 1, true);
        record_samples(&mut up, 1, false);
        assert!(up.stall_since().is_none());
    }

    #[test]
    fn stall_from_connecting_is_not_reported_once_connected() {
        let mut up = up();
        record_samples(&mut up, 1, true);
        record_samples(&mut up, 5, false);
        up.connected();
        record_samples(&mut up, 1, false);
        assert!(up.tunnel_ping.counter_stall < INBOUND_STALL);
        assert!(up.stall_since().is_none());
    }

    #[test]
    fn stall_starting_after_connected_is_still_reported() {
        let mut up = up();
        record_samples(&mut up, 1, true);
        let connected_at = up.wg_stats.back().expect("sample").at;
        up.connected();
        record_samples(&mut up, 3, false);
        assert_eq!(up.stall_since(), Some(connected_at));
    }

    #[test]
    fn single_send_right_after_connect_is_a_stall() {
        let mut up = up();
        record_samples(&mut up, 1, true);
        up.connected();
        record_samples(&mut up, 1, false);
        let sent = up.wg_stats.back().cloned().expect("sample");
        for gap in 1..=2u32 {
            up.record_wg_stats(TunnelStatsSample {
                at: sent.at + SAMPLE_GAP * gap,
                ..sent.clone()
            });
        }
        assert!(up.stall_since().is_some());
    }

    #[test]
    fn a_stall_degrades_the_connection_unless_payment_holds_it() {
        let mut up = up();
        assert!(!up.is_degraded());
        up.tunnel_ping_result(TIMEOUT, MAX_RTT);
        assert!(up.is_degraded());
        up.payment_hold_since = Some(SystemTime::now());
        assert!(!up.is_degraded());
    }

    #[test]
    fn the_earlier_stall_start_wins() {
        let mut up = up();
        record_samples(&mut up, 1, true);
        record_samples(&mut up, 3, false);
        let counter_since = up.wg_stats.back().expect("sample").at - SAMPLE_GAP * 3;
        up.tunnel_ping.failing_since = Some(counter_since + SAMPLE_GAP);
        assert_eq!(up.stall_since(), Some(counter_since));
        up.tunnel_ping.failing_since = Some(UNIX_EPOCH);
        assert_eq!(up.stall_since(), Some(UNIX_EPOCH));
    }

    #[test]
    fn failed_ping_clears_rtt() {
        let mut up = up();
        up.tunnel_ping_result(Ok(Duration::from_millis(100)), MAX_RTT);
        up.tunnel_ping_result(TIMEOUT, MAX_RTT);
        assert!(up.tunnel_ping.rtt.is_none());

        up.tunnel_ping_result(Ok(Duration::from_millis(100)), MAX_RTT);
        record_samples(&mut up, 3, true);
        assert_eq!(up.tunnel_ping_result(TIMEOUT, MAX_RTT), 0, "timeout is excused");
        assert!(up.tunnel_ping.rtt.is_none());
    }

    #[test]
    fn excused_results_do_not_start_a_stall() {
        let mut up = up();
        drive(&mut up, &[TIMEOUT, Ok(Duration::from_secs(8))], true);
        assert!(up.tunnel_ping.failing_since.is_none());
    }
}

#[cfg(test)]
mod connect_step_tests {
    use super::*;
    use crate::connection::destination::{Address, DestinationSource, HopRouting, Meta};

    fn up_in(phase: Phase) -> Up {
        let mut up = Up::new(Destination::new(
            "exit".to_string(),
            Address::from([7u8; 20]),
            HopRouting::try_from(1).expect("conversion cannot fail"),
            Meta::default(),
            "172.30.0.1:8000".parse().expect("valid socket address"),
            "172.30.0.1:51820".parse().expect("valid socket address"),
            DestinationSource::Configured,
        ));
        up.phase.1 = phase;
        up
    }

    fn pix(phase: PixPhase) -> PixChunkStats {
        PixChunkStats {
            phase,
            chunk_bytes: 900,
            bytes_bought: 900,
            bytes_left: None,
        }
    }

    #[test]
    fn a_requested_deposit_turns_opening_the_tunnel_into_paying() {
        let up = up_in(Phase::EstablishWgTunnel);
        assert_eq!(up.step(None), ConnectStep::OpeningTunnel);
        assert_eq!(
            up.step(Some(&pix(PixPhase::PaymentPending))),
            ConnectStep::Paying {
                payment: PaymentProgress::Requested
            }
        );
        assert_eq!(
            up.step(Some(&pix(PixPhase::Funded))),
            ConnectStep::Paying {
                payment: PaymentProgress::Sent
            }
        );
    }

    #[test]
    fn a_free_session_verifies_without_paying() {
        let up = up_in(Phase::VerifyPing);
        assert_eq!(up.step(Some(&pix(PixPhase::Free))), ConnectStep::Verifying);
    }

    #[test]
    fn a_refused_deposit_reads_as_insufficient_funds() {
        assert_eq!(
            Error::Payment(Deposit::Refused).issue(),
            ConnectIssueKind::InsufficientFunds
        );
        assert_eq!(Error::Payment(Deposit::Failed).issue(), ConnectIssueKind::PaymentFailed);
    }

    #[test]
    fn the_message_drops_the_wrapper_text() {
        assert_eq!(Error::Routing("no path".to_string()).message(), "no path");
    }

    #[test]
    fn host_side_errors_name_their_internal_reason() {
        assert_eq!(
            Error::Routing("no path".to_string()).issue(),
            ConnectIssueKind::Internal {
                reason: InternalFailure::Routing
            }
        );
    }

    #[test]
    fn the_exit_answering_on_the_session_resolves_failing_pings() {
        assert!(Progress::AwaitingPayment.resolves(ConnectIssueKind::TunnelUnverified));
        assert!(!Progress::AwaitingPayment.resolves(ConnectIssueKind::PaymentRouteUnavailable));
    }
}
