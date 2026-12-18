//! Long-lived bridge sessions probed for version, latency and load; connections register over them.
use backon::{BackoffBuilder, ExponentialBuilder};
use edgli::hopr_lib::HoprSessionClientConfig;
use edgli::hopr_lib::exports::transport::{SessionCapabilities, SessionCapability};
use parking_lot::Mutex;
use rand::prelude::*;
use tokio::sync::{mpsc, oneshot};
use tokio::time;
use tokio_util::sync::CancellationToken;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use crate::connection::destination::{Address, Destination, ExitKey};
use crate::connection::options::{
    HealthCheckIntervals, Options, SessionPixOptions, SessionSurbOptions, SurbParams, surb_config_for,
};
use crate::connection::up::root_cause;
use crate::core::runner::Results;
use crate::gvpn_client;
use crate::hopr::types::SessionClientMetadata;
use crate::hopr::{Hopr, HoprError};

use gnosis_vpn_ipc::QuickProbeCheck;
pub use gnosis_vpn_ipc::{ApiVersion, ExitVersions, Health, LoadAvg, ProbeState, ProbeView, RouteHealthState, Slots};

/// Field logs (GNO-1610): 83 % of live check failures are singles that pass on the next try, and every run of 3 reopened.
const REOPEN_AFTER_FAILURES: u32 = 3;
/// Roughly 40 s over `REOPEN_BACKOFF`; a user probe of an exit that never opens is not worth holding the worker for.
const OPEN_RETRIES: usize = 4;
/// Paces session opens against an exit that never got ready, so a dead exit cannot hot-loop opens.
const REOPEN_BACKOFF_MAX: Duration = Duration::from_secs(60);
const REOPEN_BACKOFF: ExponentialBuilder = ExponentialBuilder::new()
    .with_min_delay(Duration::from_secs(5))
    .with_max_delay(REOPEN_BACKOFF_MAX)
    .with_factor(1.5)
    .without_max_times();
/// Gap between retries of an initial check, whose own interval is far too long to wait out.
const CHECK_RETRY_DELAY: Duration = Duration::from_secs(5);

/// Whole quick probe, session open included, so a blocking caller always gets an answer.
const QUICKPROBE_BUDGET: Duration = Duration::from_secs(30);
/// Not `timeouts.http` (60 s by default) - a list sweep cannot wait that long per exit.
const QUICKPROBE_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// Add ±25 % random jitter to `base`; zero stays zero so immediate triggers are not delayed.
pub(crate) fn jitter(base: Duration) -> Duration {
    if base.is_zero() {
        return base;
    }
    let factor = rand::rng().random::<f64>() * 0.5 - 0.25;
    let jitter_secs = base.as_secs_f64() * factor;
    if jitter_secs >= 0.0 {
        base.checked_add(Duration::from_secs_f64(jitter_secs))
            .unwrap_or(Duration::MAX)
    } else {
        base.saturating_sub(Duration::from_secs_f64(-jitter_secs))
    }
}

/// The single place mapping exit API versions to client modules; only v1 (`gvpn_client`) exists.
pub(crate) fn select_api_version(offered: &[ApiVersion]) -> Option<ApiVersion> {
    const SUPPORTED: &[ApiVersion] = &[gvpn_client::API];
    SUPPORTED.iter().copied().filter(|v| offered.contains(v)).max()
}

/// Whether we hold one of the exit's slots, which the exit counts as taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OurSlot {
    Held,
    NotHeld,
}

/// Slots open to us: the exit counts a slot we hold as taken.
pub(crate) fn free_slots(slots: &Slots, our_slot: OurSlot) -> u32 {
    let ours = match our_slot {
        OurSlot::Held => 1,
        OurSlot::NotHeld => 0,
    };
    slots.available.saturating_add(ours).min(slots.total)
}

/// For short-lived unbalanced sessions; retransmission is off as an ACK would spend the one SURB the reply needs.
pub(crate) fn one_shot_capabilities() -> SessionCapabilities {
    SessionCapability::Segmentation | SessionCapability::NoRateControl
}

/// hopr-lib fixes capabilities, SURB balancing and PIX at open, so only an identically opened session can be adopted.
pub(crate) fn quick_session_matches_bridge(
    bridge_caps: SessionCapabilities,
    bridge: &SessionSurbOptions,
    pix: &SessionPixOptions,
) -> bool {
    bridge_caps == one_shot_capabilities() && !bridge.enabled && !bridge.always_max_out_surbs && !pix.enabled
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Check {
    Version,
    Ping,
    Load,
}

#[derive(Debug)]
pub(crate) enum Event {
    Opened {
        session: SessionClientMetadata,
        since: SystemTime,
    },
    OpenFailed {
        error: String,
    },
    /// Every open attempt of a `Bounded` probe failed.
    OpenGaveUp {
        error: String,
    },
    Version {
        checked_at: SystemTime,
        versions: ExitVersions,
    },
    Ping {
        checked_at: SystemTime,
        rtt: Duration,
    },
    Load {
        checked_at: SystemTime,
        health: Health,
    },
    Failed {
        check: Check,
        error: String,
    },
    Reopening {
        error: String,
    },
}

/// How long a probe keeps trying to open its session.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum OpenRetries {
    /// A user probe gives up after `OPEN_RETRIES`.
    Bounded,
    /// A connection's probe keeps reopening: only the user's disconnect ends a connection.
    Unbounded,
}

/// What Core knows about a probe that its task cannot derive itself.
pub(crate) struct Start {
    pub(crate) open_retries: OpenRetries,
    /// A quick check of this exit is in flight; adopt its session instead of opening a second one.
    pub(crate) adopt_quick_session: bool,
}

pub(crate) struct Probe {
    destination: Destination,
    generation: u64,
    state: ProbeState,
    session: Option<SessionClientMetadata>,
    since: Option<SystemTime>,
    versions: Option<ExitVersions>,
    ping_rtt: Option<Duration>,
    load: Option<Health>,
    checked_at: Option<SystemTime>,
    consecutive_failures: u32,
    last_error: Option<String>,
    cancel: CancellationToken,
    /// Present while the task waits for an in-flight quick check's session.
    adoption: Option<oneshot::Sender<Option<ProbeSession>>>,
    /// The task's open session, shared so `degrade` can take it over.
    open_session: Arc<Mutex<Option<ProbeSession>>>,
    /// Read by the task before each give-up, so a user probe taken over by a connection stops giving up.
    retries_unbounded: Arc<AtomicBool>,
}

impl Probe {
    /// Spawns the probe task; `generation` lets Core drop events of a probe it already replaced.
    pub(crate) fn start(
        dest: &Destination,
        generation: u64,
        hopr: Arc<Hopr>,
        options: Options,
        cancel_on_shutdown: &CancellationToken,
        sender: &mpsc::Sender<Results>,
        start: Start,
    ) -> Self {
        let cancel = cancel_on_shutdown.child_token();
        let task_cancel = cancel.clone();
        let destination = dest.clone();
        let sender = sender.clone();
        let (adoption, adopt) = match start.adopt_quick_session {
            true => {
                let (tx, rx) = oneshot::channel();
                (Some(tx), Some(rx))
            }
            false => (None, None),
        };
        let open_session = Arc::new(Mutex::new(None));
        let retries_unbounded = Arc::new(AtomicBool::new(start.open_retries == OpenRetries::Unbounded));
        let task = Task {
            hopr,
            destination,
            options,
            generation,
            sender,
            retries_unbounded: retries_unbounded.clone(),
            open_session: open_session.clone(),
        };
        tokio::spawn(async move {
            task_cancel.run_until_cancelled(run_probe(task, adopt)).await;
        });
        Self {
            destination: dest.clone(),
            generation,
            state: ProbeState::Opening,
            session: None,
            since: None,
            versions: None,
            ping_rtt: None,
            load: None,
            checked_at: None,
            consecutive_failures: 0,
            last_error: None,
            cancel,
            adoption,
            open_session,
            retries_unbounded,
        }
    }

    /// A connection that takes over this probe must never lose it to a give-up.
    pub(crate) fn keep_reopening(&self) {
        self.retries_unbounded.store(true, Ordering::Relaxed);
    }

    /// Stops the checks and hands over the open session, if any, for a last exchange like the unregister.
    pub(crate) fn degrade(self) -> Option<ProbeSession> {
        self.cancel.cancel();
        // A session the task was about to close is gone; the caller then opens its own.
        self.open_session.lock().take()
    }

    /// Hands a finished quick check's session to the waiting task; `None` tells it to open its own.
    pub(crate) fn adopt(&mut self, session: Option<ProbeSession>) {
        let Some(adoption) = self.adoption.take() else {
            // Nothing is waiting; the session falls out of scope and Drop closes it.
            return;
        };
        if adoption.send(session).is_err() {
            tracing::debug!(destination = %self.destination, "probe task gone before adopting the quick session");
        }
    }

    pub(crate) fn key(&self) -> ExitKey {
        self.destination.key()
    }

    pub(crate) fn destination(&self) -> &Destination {
        &self.destination
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    /// The session once every check has passed on it; what a connection may register over.
    pub(crate) fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    /// The route-health phases a probe decides; the route ones above them are Core's.
    pub(crate) fn phase(&self, our_slot: OurSlot) -> RouteHealthState {
        // Before the Ready gate: an exit without our API version also fails the versioned ping and load checks.
        if let Some(versions) = &self.versions
            && select_api_version(&versions.api).is_none()
        {
            return RouteHealthState::Incompatible {
                offered: versions.api.clone(),
            };
        }
        // A ready probe tolerates a few failed checks before it reopens: one failure neither predicts a failed connect nor sticks.
        let (ProbeState::Ready, Some(load)) = (&self.state, &self.load) else {
            return match &self.last_error {
                Some(error) => RouteHealthState::CheckFailed { error: error.clone() },
                None => RouteHealthState::Probing,
            };
        };
        if free_slots(&load.slots, our_slot) == 0 {
            return RouteHealthState::Full;
        }
        RouteHealthState::Ready
    }

    pub(crate) fn ready_session(&self) -> Option<&SessionClientMetadata> {
        match self.state {
            ProbeState::Ready => self.session.as_ref(),
            _ => None,
        }
    }

    /// Whatever session is open right now, ready or not; good enough for a best-effort unregister.
    pub(crate) fn any_session(&self) -> Option<&SessionClientMetadata> {
        self.session.as_ref()
    }

    pub(crate) fn apply(&mut self, event: Event) {
        match event {
            Event::Opened { session, since } => {
                self.state = ProbeState::Checking;
                self.session = Some(session);
                self.since = Some(since);
                // Samples of the previous session must not count towards this one being ready.
                self.versions = None;
                self.ping_rtt = None;
                self.load = None;
                self.consecutive_failures = 0;
            }
            Event::OpenFailed { error } | Event::OpenGaveUp { error } => {
                self.state = ProbeState::Opening;
                self.last_error = Some(error);
            }
            Event::Version { checked_at, versions } => {
                self.versions = Some(versions);
                self.succeeded(checked_at);
            }
            Event::Ping { checked_at, rtt } => {
                self.ping_rtt = Some(rtt);
                self.succeeded(checked_at);
            }
            Event::Load { checked_at, health } => {
                self.load = Some(health);
                self.succeeded(checked_at);
            }
            Event::Failed { check, error } => {
                self.consecutive_failures += 1;
                self.last_error = Some(format!("{check:?} check failed: {error}"));
            }
            Event::Reopening { error } => {
                self.state = ProbeState::Reopening;
                self.session = None;
                self.since = None;
                self.last_error = Some(error);
            }
        }
    }

    fn succeeded(&mut self, checked_at: SystemTime) {
        self.checked_at = Some(checked_at);
        self.consecutive_failures = 0;
        self.last_error = None;
        let all_checked = self.versions.is_some() && self.ping_rtt.is_some() && self.load.is_some();
        if self.state == ProbeState::Checking && all_checked {
            tracing::info!(destination = %self.destination, "probe ready");
            self.state = ProbeState::Ready;
        }
    }

    /// The checks in quick-probe form, ping RTT standing in for the status RTT (a negligible gap); None until each check reported once.
    // One timestamp for all checks: a ping failing while load passes was never seen in field logs, and 3 failures reopen.
    pub(crate) fn last_check(&self) -> Option<QuickProbeCheck> {
        let (Some(checked_at), Some(versions), Some(ping_rtt), Some(load)) =
            (self.checked_at, &self.versions, self.ping_rtt, &self.load)
        else {
            return None;
        };
        Some(QuickProbeCheck {
            checked_at,
            versions: versions.clone(),
            api_version: select_api_version(&versions.api),
            load: load.clone(),
            status_rtt: ping_rtt,
        })
    }

    pub(crate) fn view(&self) -> ProbeView {
        ProbeView {
            destination: self.destination.connect_id.as_str().into(),
            state: self.state.clone(),
            session_since: self.since,
            versions: self.versions.clone(),
            api_version: self.versions.as_ref().and_then(|v| select_api_version(&v.api)),
            ping_rtt: self.ping_rtt,
            load: self.load.clone(),
            checked_at: self.checked_at,
            consecutive_failures: self.consecutive_failures,
            last_error: self.last_error.clone(),
        }
    }
}

/// A replaced probe must not keep its session or hand stale events to its successor.
impl Drop for Probe {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// What the probe task owns; `open_session` is shared with its `Probe`.
struct Task {
    hopr: Arc<Hopr>,
    destination: Destination,
    options: Options,
    generation: u64,
    sender: mpsc::Sender<Results>,
    retries_unbounded: Arc<AtomicBool>,
    open_session: Arc<Mutex<Option<ProbeSession>>>,
}

async fn run_probe(task: Task, adopt: Option<oneshot::Receiver<Option<ProbeSession>>>) {
    let Task {
        hopr,
        destination,
        options,
        generation,
        sender,
        retries_unbounded,
        open_session,
    } = task;
    let send = |event: Event| {
        let sender = sender.clone();
        async move {
            let _ = sender.send(Results::Probe { generation, event }).await;
        }
    };
    // Bridge settings because WireGuard registration runs over this very session.
    let surb = match surb_config_for(&options.surb_balancing.bridge) {
        Ok(surb) => surb,
        Err(err) => {
            // Config load rejects bad SURB settings, so this only guards the invariant.
            tracing::error!(%destination, %err, "probe cannot open a session with this surb config");
            send(Event::OpenGaveUp { error: err.to_string() }).await;
            return;
        }
    };
    // A dropped sender means Core has nothing to hand over: open our own.
    let mut adopted = match adopt {
        Some(rx) => rx.await.unwrap_or(None),
        None => None,
    };
    let mut never_ready = REOPEN_BACKOFF.build();
    loop {
        let session = match adopted.take() {
            Some(session) => {
                tracing::info!(%destination, "probe adopted the quick check's session");
                session
            }
            None => {
                match open_session_with_retries(hopr.clone(), &destination, &options, &surb, &retries_unbounded, &send)
                    .await
                {
                    Some(session) => session,
                    None => return,
                }
            }
        };
        let meta = session.meta.clone();
        *open_session.lock() = Some(session);
        send(Event::Opened {
            session: meta.clone(),
            since: SystemTime::now(),
        })
        .await;

        let checker = Checker {
            client: reqwest::Client::new(),
            bound_host: meta.bound_host,
            timeout: options.timeouts.http,
            sender: sender.clone(),
            generation,
        };
        let broken = checker.run_until_broken(&options.health_check_intervals).await;
        tracing::warn!(%destination, error = %broken.error, "probe session broken - reopening");
        send(Event::Reopening { error: broken.error }).await;
        let broken_session = open_session.lock().take();
        if let Some(session) = broken_session {
            session.close().await;
        }

        // A session that was ready broke on a transient fault: reopen at once.
        if broken.was_ready {
            never_ready = REOPEN_BACKOFF.build();
            continue;
        }
        if let Some(delay) = never_ready.next() {
            tracing::warn!(%destination, ?delay, "probe session never became ready - backing off");
            time::sleep(delay).await;
        }
    }
}

/// Opens a bridge session with growing backoff; a bounded probe returns `None` once `OPEN_RETRIES` ran out, reported as `OpenGaveUp`.
async fn open_session_with_retries<F, Fut>(
    hopr: Arc<Hopr>,
    destination: &Destination,
    options: &Options,
    surb: &SurbParams,
    retries_unbounded: &AtomicBool,
    send: &F,
) -> Option<ProbeSession>
where
    F: Fn(Event) -> Fut,
    Fut: Future<Output = ()>,
{
    let mut delays = REOPEN_BACKOFF.build();
    let mut failures = 0;
    loop {
        let err = match ProbeSession::open(
            hopr.clone(),
            destination,
            options,
            options.sessions.bridge.capabilities,
            surb.clone(),
            options.pix.bridge.enabled,
        )
        .await
        {
            Ok(session) => return Some(session),
            Err(err) => err.to_string(),
        };
        failures += 1;
        let gives_up = failures > OPEN_RETRIES && !retries_unbounded.load(Ordering::Relaxed);
        if gives_up {
            tracing::error!(%destination, %err, retries = OPEN_RETRIES, "opening probe session kept failing - giving up");
            send(Event::OpenGaveUp { error: err }).await;
            return None;
        }
        let delay = delays.next().unwrap_or(REOPEN_BACKOFF_MAX);
        tracing::warn!(%destination, %err, ?delay, "opening probe session failed - retrying");
        send(Event::OpenFailed { error: err }).await;
        time::sleep(delay).await;
    }
}

/// What one quick probe found; `api_version` is None when the exit speaks nothing we support.
#[derive(Debug, Clone)]
pub(crate) struct QuickProbeOutcome {
    pub(crate) versions: ExitVersions,
    pub(crate) api_version: Option<ApiVersion>,
    pub(crate) health: Health,
    /// Round-trip of the status request, so it carries the exit's status-generation time too.
    pub(crate) status_rtt: Duration,
    /// None when the chain read failed; the checks above decide the outcome alone.
    pub(crate) exit_channels: Option<u32>,
}

/// Bounded version and health check over an unbalanced session; the session is handed back only when a probe could adopt it.
pub(crate) async fn quick_probe(
    hopr: Arc<Hopr>,
    destination: Destination,
    options: Options,
) -> (Result<QuickProbeOutcome, String>, Option<ProbeSession>) {
    // Dropping the timed-out future drops any open session, whose Drop closes it.
    match time::timeout(QUICKPROBE_BUDGET, run_quick_probe(hopr, &destination, &options)).await {
        Ok(result) => result,
        Err(_elapsed) => (
            Err(format!("quick probe exceeded its {QUICKPROBE_BUDGET:?} budget")),
            None,
        ),
    }
}

async fn run_quick_probe(
    hopr: Arc<Hopr>,
    destination: &Destination,
    options: &Options,
) -> (Result<QuickProbeOutcome, String>, Option<ProbeSession>) {
    // No balancing and no PIX: the session lives for two requests unless a probe adopts it.
    let surb = SurbParams {
        management: None,
        max_surbs_per_data_packet: 1,
    };
    tracing::debug!(%destination, "opening quick probe session");
    let chain = hopr.clone();
    let session = match ProbeSession::open(hopr, destination, options, one_shot_capabilities(), surb, false).await {
        Ok(session) => session,
        Err(err) => return (Err(format!("opening session failed: {err}")), None),
    };
    let mut outcome = quick_checks(session.meta.bound_host).await;
    if let Ok(found) = &mut outcome {
        found.exit_channels = read_exit_channels(chain, destination.address).await;
    }
    let adoptable = quick_session_matches_bridge(
        options.sessions.bridge.capabilities,
        &options.surb_balancing.bridge,
        &options.pix.bridge,
    );
    if outcome.is_ok() && adoptable {
        return (outcome, Some(session));
    }
    session.close().await;
    (outcome, None)
}

async fn quick_checks(bound_host: std::net::SocketAddr) -> Result<QuickProbeOutcome, String> {
    let client = reqwest::Client::new();
    let versions = gvpn_client::versions(&client, bound_host, QUICKPROBE_HTTP_TIMEOUT)
        .await
        .map_err(|err| format!("versions check failed: {}", root_cause(&err)))?;
    // The second request, because the first one still carries the session's warm-up cost.
    let started = Instant::now();
    let health = gvpn_client::health(&client, bound_host, QUICKPROBE_HTTP_TIMEOUT)
        .await
        .map_err(|err| format!("health check failed: {}", root_cause(&err)))?;
    let status_rtt = started.elapsed();
    Ok(QuickProbeOutcome {
        api_version: select_api_version(&versions.api),
        versions,
        health,
        status_rtt,
        exit_channels: None,
    })
}

/// A local chain-database read (~50 ms), once per quick probe rather than per graph walk: walks run thousands of times an hour.
async fn read_exit_channels(hopr: Arc<Hopr>, exit: Address) -> Option<u32> {
    let read = tokio::task::spawn_blocking(move || hopr.exit_channels(exit)).await;
    match read {
        Ok(Ok(count)) => Some(count),
        Ok(Err(error)) => {
            tracing::debug!(%exit, %error, "reading exit channels failed");
            None
        }
        Err(error) => {
            tracing::debug!(%exit, %error, "exit channel read task failed");
            None
        }
    }
}

/// Runs the checks over one session and reports each result.
struct Checker {
    client: reqwest::Client,
    bound_host: std::net::SocketAddr,
    timeout: Duration,
    sender: mpsc::Sender<Results>,
    generation: u64,
}

struct Broken {
    error: String,
    /// All three initial checks passed, so the break is transient rather than a dead exit.
    was_ready: bool,
}

impl Checker {
    /// Initial version → ping → load, then jittered timers; returns why the session broke.
    async fn run_until_broken(&self, intervals: &HealthCheckIntervals) -> Broken {
        let mut failures = 0;
        // Ready needs all three, and a check that fails here has no timer yet - retry it rather than wait one out.
        let mut pending = vec![Check::Version, Check::Ping, Check::Load];
        while !pending.is_empty() {
            let mut failed = Vec::new();
            for check in pending {
                if let Err(error) = self.run(check).await {
                    failures += 1;
                    if failures >= REOPEN_AFTER_FAILURES {
                        return Broken {
                            error,
                            was_ready: false,
                        };
                    }
                    failed.push(check);
                }
            }
            pending = failed;
            if !pending.is_empty() {
                time::sleep(CHECK_RETRY_DELAY).await;
            }
        }

        let mut next_version = Box::pin(time::sleep(jitter(intervals.version)));
        let mut next_ping = Box::pin(time::sleep(jitter(intervals.ping)));
        let mut next_load = Box::pin(time::sleep(jitter(intervals.load)));
        loop {
            let check = tokio::select! {
                _ = &mut next_version => {
                    next_version.as_mut().reset(time::Instant::now() + jitter(intervals.version));
                    Check::Version
                }
                _ = &mut next_ping => {
                    next_ping.as_mut().reset(time::Instant::now() + jitter(intervals.ping));
                    Check::Ping
                }
                _ = &mut next_load => {
                    next_load.as_mut().reset(time::Instant::now() + jitter(intervals.load));
                    Check::Load
                }
            };
            match self.run(check).await {
                Ok(()) => failures = 0,
                Err(error) => {
                    failures += 1;
                    if failures >= REOPEN_AFTER_FAILURES {
                        return Broken { error, was_ready: true };
                    }
                }
            }
        }
    }

    async fn run(&self, check: Check) -> Result<(), String> {
        let checked_at = SystemTime::now();
        let outcome = match check {
            Check::Version => gvpn_client::versions(&self.client, self.bound_host, self.timeout)
                .await
                .map(|versions| Event::Version { checked_at, versions }),
            Check::Ping => {
                let started = Instant::now();
                gvpn_client::ping(&self.client, self.bound_host, self.timeout)
                    .await
                    .map(|()| Event::Ping {
                        checked_at,
                        rtt: started.elapsed(),
                    })
            }
            Check::Load => gvpn_client::health(&self.client, self.bound_host, self.timeout)
                .await
                .map(|health| Event::Load { checked_at, health }),
        };
        let (event, result) = match outcome {
            Ok(event) => {
                tracing::debug!(?check, "probe check passed");
                (event, Ok(()))
            }
            Err(err) => {
                tracing::warn!(?check, ?err, "probe check failed");
                let error = root_cause(&err);
                (
                    Event::Failed {
                        check,
                        error: error.clone(),
                    },
                    Err(error),
                )
            }
        };
        let _ = self
            .sender
            .send(Results::Probe {
                generation: self.generation,
                event,
            })
            .await;
        result
    }
}

/// RAII guard: cancellation falls through to `Drop`, which detaches a close so the exit port is not leaked.
pub(crate) struct ProbeSession {
    hopr: Arc<Hopr>,
    meta: SessionClientMetadata,
    closed: bool,
}

impl ProbeSession {
    async fn open(
        hopr: Arc<Hopr>,
        destination: &Destination,
        _options: &Options,
        capabilities: SessionCapabilities,
        surb: SurbParams,
        pix_enabled: bool,
    ) -> Result<Self, HoprError> {
        let cfg = HoprSessionClientConfig {
            capabilities,
            forward_path: destination.routing,
            return_path: destination.routing,
            max_surbs_per_data_packet: surb.max_surbs_per_data_packet,
            surb_management: surb.management,
            ..Default::default()
        };
        let cfg = if pix_enabled {
            hopr.pix_aware_session_cfg(cfg)?
        } else {
            cfg
        };
        tracing::debug!(%destination, "opening probe session");
        let meta = hopr
            .open_session(destination.address, destination.bridge_target(), None, None, cfg)
            .await?;
        Ok(Self {
            hopr,
            meta,
            closed: false,
        })
    }

    pub(crate) fn meta(&self) -> &SessionClientMetadata {
        &self.meta
    }

    pub(crate) async fn close(mut self) {
        close_probe_session(&self.hopr, &self.meta).await;
        self.closed = true;
    }
}

impl Drop for ProbeSession {
    fn drop(&mut self) {
        if self.closed {
            return;
        }
        let hopr = self.hopr.clone();
        let meta = self.meta.clone();
        tokio::spawn(async move {
            close_probe_session(&hopr, &meta).await;
        });
    }
}

/// Errors are logged and swallowed; a leaked session does not justify failing the probe.
async fn close_probe_session(hopr: &Hopr, session: &SessionClientMetadata) {
    tracing::debug!(bound_host = ?session.bound_host, "closing probe session");
    if let Err(err) = hopr.close_session(session.bound_host, session.protocol).await {
        tracing::warn!(?err, "failed to close probe session");
    }
}

#[cfg(test)]
impl Probe {
    /// A probe whose task is a no-op, so `apply` can be driven by hand.
    pub(crate) fn without_task(destination: Destination, generation: u64) -> Self {
        Probe {
            destination,
            generation,
            state: ProbeState::Opening,
            session: None,
            since: None,
            versions: None,
            ping_rtt: None,
            load: None,
            checked_at: None,
            consecutive_failures: 0,
            last_error: None,
            cancel: CancellationToken::new(),
            adoption: None,
            open_session: Arc::new(Mutex::new(None)),
            retries_unbounded: Arc::new(AtomicBool::new(false)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_taken_over_probe_keeps_reopening() {
        let probe = Probe::without_task(destination(), 1);
        assert!(!probe.retries_unbounded.load(Ordering::Relaxed));
        probe.keep_reopening();
        assert!(probe.retries_unbounded.load(Ordering::Relaxed));
    }
    use crate::connection::destination::{Address, DestinationSource, HopRouting};

    fn destination() -> Destination {
        Destination::new(
            "test".to_string(),
            Address::from([1u8; 20]),
            HopRouting::try_from(1).unwrap(),
            Default::default(),
            "172.30.0.1:8000".parse().unwrap(),
            "172.30.0.1:51820".parse().unwrap(),
            DestinationSource::Configured,
        )
    }

    fn session() -> SessionClientMetadata {
        SessionClientMetadata {
            target: "172.30.0.1:8000".to_string(),
            destination: Address::from([1u8; 20]),
            forward_path: HopRouting::try_from(1).unwrap(),
            return_path: HopRouting::try_from(1).unwrap(),
            protocol: edgli::hopr_lib::exports::network::types::types::IpProtocol::TCP,
            bound_host: "127.0.0.1:4000".parse().unwrap(),
            hopr_mtu: 1000,
            surb_len: 200,
            active_clients: vec![],
            max_client_sessions: 1,
            max_surb_upstream: None,
            response_buffer: None,
            session_pool: None,
        }
    }

    fn versions() -> ExitVersions {
        ExitVersions {
            api: vec![ApiVersion::new(1)],
            server: None,
        }
    }

    fn health() -> Health {
        Health {
            slots: Slots {
                total: 16,
                available: 10,
                connected: 1,
            },
            load_avg: LoadAvg {
                one: 0.1,
                five: 0.2,
                fifteen: 0.3,
                nproc: 4,
            },
        }
    }

    fn probe() -> Probe {
        Probe::without_task(destination(), 1)
    }

    fn opened() -> Probe {
        let mut p = probe();
        p.apply(Event::Opened {
            session: session(),
            since: SystemTime::UNIX_EPOCH,
        });
        p
    }

    fn now() -> SystemTime {
        SystemTime::UNIX_EPOCH
    }

    fn ready() -> Probe {
        let mut p = opened();
        p.apply(Event::Version {
            checked_at: now(),
            versions: versions(),
        });
        p.apply(Event::Ping {
            checked_at: now(),
            rtt: Duration::from_millis(50),
        });
        p.apply(Event::Load {
            checked_at: now(),
            health: health(),
        });
        p
    }

    #[test]
    fn last_check_needs_every_check_and_carries_the_ping_rtt() {
        let mut p = opened();
        p.apply(Event::Version {
            checked_at: now(),
            versions: versions(),
        });
        assert!(p.last_check().is_none(), "no ping or load yet");

        let check = ready().last_check().expect("every check reported");
        assert_eq!(check.status_rtt, Duration::from_millis(50));
        assert_eq!(check.checked_at, now());
        assert_eq!(check.api_version, Some(ApiVersion::new(1)));
    }

    #[test]
    fn phase_is_probing_until_every_check_passed() {
        let mut p = opened();
        assert_eq!(p.phase(OurSlot::NotHeld), RouteHealthState::Probing);
        p.apply(Event::Version {
            checked_at: now(),
            versions: versions(),
        });
        assert_eq!(p.phase(OurSlot::NotHeld), RouteHealthState::Probing);
        assert_eq!(ready().phase(OurSlot::NotHeld), RouteHealthState::Ready);
    }

    #[test]
    fn phase_stays_ready_through_a_failed_check_until_the_probe_reopens() {
        let mut p = ready();
        p.apply(Event::Failed {
            check: Check::Version,
            error: "timed out".to_string(),
        });
        assert_eq!(p.phase(OurSlot::NotHeld), RouteHealthState::Ready);
        p.apply(Event::Reopening {
            error: "too many failed checks".to_string(),
        });
        assert!(matches!(
            p.phase(OurSlot::NotHeld),
            RouteHealthState::CheckFailed { .. }
        ));
    }

    #[test]
    fn phase_fails_while_no_session_opens() {
        let mut p = probe();
        assert_eq!(p.phase(OurSlot::NotHeld), RouteHealthState::Probing);
        p.apply(Event::OpenFailed {
            error: "no path".to_string(),
        });
        assert!(matches!(
            p.phase(OurSlot::NotHeld),
            RouteHealthState::CheckFailed { .. }
        ));
    }

    #[test]
    fn an_exit_without_our_api_version_is_incompatible_before_the_versioned_checks_pass() {
        let mut p = opened();
        p.apply(Event::Version {
            checked_at: now(),
            versions: ExitVersions {
                api: vec![ApiVersion::new(2)],
                server: None,
            },
        });
        p.apply(Event::Failed {
            check: Check::Ping,
            error: "404".to_string(),
        });
        assert!(matches!(
            p.phase(OurSlot::NotHeld),
            RouteHealthState::Incompatible { .. }
        ));
    }

    #[test]
    fn a_ready_probe_reports_a_full_or_incompatible_exit() {
        let mut full = ready();
        let mut health = health();
        health.slots.available = 0;
        full.apply(Event::Load {
            checked_at: now(),
            health,
        });
        assert_eq!(full.phase(OurSlot::NotHeld), RouteHealthState::Full);

        let mut incompatible = ready();
        incompatible.apply(Event::Version {
            checked_at: now(),
            versions: ExitVersions {
                api: vec![ApiVersion::new(99)],
                server: None,
            },
        });
        assert!(matches!(
            incompatible.phase(OurSlot::NotHeld),
            RouteHealthState::Incompatible { .. }
        ));
    }

    #[test]
    fn a_full_exit_is_ready_while_we_hold_its_last_slot() {
        let mut ours = ready();
        let mut health = health();
        health.slots.available = 0;
        ours.apply(Event::Load {
            checked_at: now(),
            health,
        });
        assert_eq!(ours.phase(OurSlot::Held), RouteHealthState::Ready);
    }

    #[test]
    fn ready_only_once_every_check_passed() {
        let mut p = opened();
        assert!(p.ready_session().is_none());
        p.apply(Event::Version {
            checked_at: now(),
            versions: versions(),
        });
        p.apply(Event::Ping {
            checked_at: now(),
            rtt: Duration::from_millis(100),
        });
        assert!(p.ready_session().is_none(), "load still missing");
        p.apply(Event::Load {
            checked_at: now(),
            health: health(),
        });
        assert!(p.ready_session().is_some());
        assert_eq!(p.state, ProbeState::Ready);
    }

    #[test]
    fn any_session_is_available_before_ready() {
        let p = opened();
        assert!(p.any_session().is_some());
        assert!(p.ready_session().is_none());
    }

    #[test]
    fn failures_count_until_a_success_resets_them() {
        let mut p = opened();
        p.apply(Event::Failed {
            check: Check::Ping,
            error: "timeout".to_string(),
        });
        p.apply(Event::Failed {
            check: Check::Load,
            error: "timeout".to_string(),
        });
        assert_eq!(p.consecutive_failures, 2);
        assert!(p.last_error.as_deref().unwrap().contains("Load"));
        p.apply(Event::Ping {
            checked_at: now(),
            rtt: Duration::from_millis(10),
        });
        assert_eq!(p.consecutive_failures, 0);
        assert!(p.last_error.is_none());
    }

    #[test]
    fn reopening_drops_the_session_but_keeps_the_last_samples() {
        let mut p = opened();
        p.apply(Event::Ping {
            checked_at: now(),
            rtt: Duration::from_millis(10),
        });
        p.apply(Event::Reopening {
            error: "broken".to_string(),
        });
        assert_eq!(p.state, ProbeState::Reopening);
        assert!(p.any_session().is_none());
        assert!(p.ping_rtt.is_some());
        assert_eq!(p.last_error.as_deref(), Some("broken"));
    }

    #[test]
    fn a_reopened_session_needs_every_check_again() {
        let mut p = opened();
        p.apply(Event::Version {
            checked_at: now(),
            versions: versions(),
        });
        p.apply(Event::Ping {
            checked_at: now(),
            rtt: Duration::from_millis(10),
        });
        p.apply(Event::Load {
            checked_at: now(),
            health: health(),
        });
        assert_eq!(p.state, ProbeState::Ready);
        p.apply(Event::Reopening {
            error: "broken".to_string(),
        });
        p.apply(Event::Opened {
            session: session(),
            since: SystemTime::UNIX_EPOCH,
        });
        p.apply(Event::Version {
            checked_at: now(),
            versions: versions(),
        });
        assert!(
            p.ready_session().is_none(),
            "ping and load not yet checked on the new session"
        );
        assert_eq!(p.state, ProbeState::Checking);
    }

    #[test]
    fn an_incompatible_version_is_still_a_successful_check() {
        let mut p = opened();
        p.apply(Event::Version {
            checked_at: now(),
            versions: ExitVersions {
                api: vec![ApiVersion::new(99)],
                server: None,
            },
        });
        assert_eq!(p.consecutive_failures, 0);
        assert!(p.view().api_version.is_none());
    }

    #[test]
    fn dropping_a_probe_cancels_its_task() {
        let p = probe();
        let token = p.cancel.clone();
        assert!(!token.is_cancelled());
        drop(p);
        assert!(token.is_cancelled());
    }

    #[test]
    fn reopen_backoff_never_runs_out_and_caps_at_a_minute() {
        let delays: Vec<Duration> = REOPEN_BACKOFF.build().take(20).collect();
        assert_eq!(delays.len(), 20);
        assert_eq!(delays[0], Duration::from_secs(5));
        assert_eq!(delays[19], Duration::from_secs(60));
    }

    #[test]
    fn select_api_version_finds_v1() {
        assert_eq!(select_api_version(&[ApiVersion::new(1)]), Some(ApiVersion::new(1)));
    }

    #[test]
    fn select_api_version_returns_none_when_no_match() {
        assert_eq!(select_api_version(&[]), None);
        assert_eq!(select_api_version(&[ApiVersion::new(2), ApiVersion::new(99)]), None);
    }

    #[test]
    fn quick_session_matches_only_an_unbalanced_bridge_without_retransmission() {
        use crate::connection::options::{PixOptions, SurbBalancing};

        let caps = one_shot_capabilities();
        let pix = PixOptions::default().bridge;
        let mut unbalanced = SurbBalancing::default().bridge;
        unbalanced.enabled = false;
        unbalanced.always_max_out_surbs = false;
        assert!(quick_session_matches_bridge(caps, &unbalanced, &pix));

        let default_bridge = SurbBalancing::default().bridge;
        assert!(!quick_session_matches_bridge(caps, &default_bridge, &pix));

        let reliable = caps | SessionCapability::RetransmissionAck;
        assert!(!quick_session_matches_bridge(reliable, &unbalanced, &pix));

        let mut maxed_out = unbalanced.clone();
        maxed_out.always_max_out_surbs = true;
        assert!(!quick_session_matches_bridge(caps, &maxed_out, &pix));

        let pix_on = SessionPixOptions { enabled: true };
        assert!(!quick_session_matches_bridge(caps, &unbalanced, &pix_on));
    }

    #[test]
    fn jitter_zero_returns_zero() {
        assert_eq!(jitter(Duration::ZERO), Duration::ZERO);
    }

    const VERSIONS_BODY: &str = r#"{"versions":["v1"],"latest":"v1","server":"0.7.1"}"#;
    const HEALTH_BODY: &str = r#"{"slots":{"total":10,"available":7,"connected":3},"load_avg":{"one":0.5,"five":0.4,"fifteen":0.3,"nproc":4}}"#;

    /// One canned answer per connection, so `quick_checks` runs against the real HTTP client.
    async fn canned_exit(versions_body: &'static str, status: &'static str) -> std::net::SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut buf = [0u8; 512];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => request.extend_from_slice(&buf[..n]),
                        }
                    }
                    let body = match String::from_utf8_lossy(&request).contains("/versions") {
                        true => versions_body,
                        false => HEALTH_BODY,
                    };
                    // `connection: close` keeps every request on its own connection.
                    let response = format!(
                        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {len}\r\nconnection: close\r\n\r\n{body}",
                        len = body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.flush().await;
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn quick_checks_reports_versions_load_and_rtt() {
        let addr = canned_exit(VERSIONS_BODY, "200 OK").await;

        let outcome = quick_checks(addr).await.expect("checks succeed");

        assert_eq!(outcome.api_version, Some(ApiVersion::new(1)));
        assert_eq!(outcome.versions.server, Some(semver::Version::new(0, 7, 1)));
        assert_eq!(outcome.health.slots.available, 7);
        assert!(outcome.status_rtt > Duration::ZERO);
    }

    #[tokio::test]
    async fn quick_checks_still_succeed_on_an_incompatible_api_version() {
        let addr = canned_exit(r#"{"versions":["v2"],"latest":"v2"}"#, "200 OK").await;

        let outcome = quick_checks(addr).await.expect("checks succeed");

        assert_eq!(outcome.api_version, None);
        assert_eq!(outcome.versions.api, vec![ApiVersion::new(2)]);
        assert_eq!(outcome.versions.server, None);
    }

    #[tokio::test]
    async fn quick_checks_skip_unparseable_api_labels() {
        let addr = canned_exit(r#"{"versions":["v1","v2-beta"],"latest":"v2-beta"}"#, "200 OK").await;

        let outcome = quick_checks(addr).await.expect("checks succeed");

        assert_eq!(outcome.api_version, Some(ApiVersion::new(1)));
        assert_eq!(outcome.versions.api, vec![ApiVersion::new(1)]);
    }

    #[tokio::test]
    async fn quick_checks_name_the_check_that_failed() {
        let addr = canned_exit(VERSIONS_BODY, "500 Internal Server Error").await;

        let error = quick_checks(addr).await.expect_err("a failing exit fails the check");

        assert!(error.starts_with("versions check failed"), "unexpected error: {error}");
        assert!(error.contains("500"), "cause missing: {error}");
    }
}
