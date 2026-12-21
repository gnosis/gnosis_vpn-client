//! Every socket message; enums are `{"type": ...}` objects, `Response` adds `data` as its payloads are tagged too.
use serde::{Deserialize, Serialize};

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use crate::traffic;
use crate::values::{
    Address, ApiVersion, Balance, CountryCode, DestinationId, Hops, PeerId, SessionId, WgPublicKey, WxHopr, XDai,
    duration_ms, unix_ms,
};

/// Bumped on every incompatible wire change; the service refuses requests of any other version.
pub const PROTOCOL_VERSION: u32 = 12;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Envelope {
    pub protocol: u32,
    pub request: Request,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    Status,
    NerdStats,
    Connect {
        destination: DestinationId,
    },
    Disconnect,
    Balance,
    Telemetry,
    Ping,
    Info,
    StartClient {
        #[serde(with = "duration_ms")]
        timeout: Duration,
    },
    StopClient,
    Destinations,
    Probe {
        destination: DestinationId,
    },
    Unprobe,
    QuickProbe {
        destination: DestinationId,
    },
    /// Steps network probing up one level; route readiness steps it back down.
    ProbingBoost,
    /// Shield wxHOPR from the Safe into the PIX pool deposits are paid from.
    FundPixPool {
        amount: Balance<WxHopr>,
    },
    /// Starts one gas refuel attempt now; `force` lets it run outside the tunnel.
    Refuel {
        force: bool,
    },
    /// Runs the worker in `mode`; a change restarts it and ends any connection.
    SetMode {
        mode: Mode,
    },
    /// Changes only the killswitch settings given; none just reads them back.
    SetKillswitch {
        lockdown: Option<bool>,
        lan_lockdown: Option<bool>,
        allow_tailnet: Option<bool>,
    },
    /// List interfaces the service may capture traffic on
    TrafficInterfaces,
    /// Begin capturing on one interface, replacing any current capture
    TrafficStart(traffic::StartRequest),
    /// Read aggregated traffic the consumer has not seen yet
    TrafficRead(traffic::ReadRequest),
    /// End the capture session
    TrafficStop(traffic::StopRequest),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Reply {
    Ok { response: Response },
    Err { error: ServiceError },
}

/// Failures any request can hit, before or instead of its own response.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, thiserror::Error)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServiceError {
    #[error("the service speaks protocol version {service}, this client {client}", client = PROTOCOL_VERSION)]
    ProtocolMismatch { service: u32 },
    #[error("the service could not read the request: {reason}")]
    InvalidRequest { reason: String },
    #[error("worker client is currently offline - use command `start-client` to start it")]
    WorkerOffline,
    #[error("worker client is restarting - try again shortly")]
    WorkerRestarting,
    /// Only `ping` and `info` stay open to callers who do not own the running worker.
    #[error("worker client is in use by another user of this machine - wait until they stop it")]
    InUseByOtherUser,
    /// Root runs the service, it never owns a worker.
    #[error("run `start-client` as a regular user - root cannot own the worker client")]
    RootCannotOwnWorker,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum Response {
    Status(Box<Status>),
    NerdStats(Box<NerdStats>),
    Connect(ConnectResponse),
    Disconnect(DisconnectResponse),
    Balance(BalanceResponse),
    /// Prometheus text; none while the edge client is not running.
    Telemetry(Option<String>),
    Pong,
    Info(InfoResponse),
    StartClient(StartClientResponse),
    StopClient(StopClientResponse),
    Destinations(Vec<DestinationId>),
    Probe(ProbeResponse),
    Unprobe(UnprobeResponse),
    QuickProbe(QuickProbeResponse),
    ProbingBoost,
    FundPixPool(FundPixPoolResponse),
    Refuel(RefuelResponse),
    SetMode(SetModeResponse),
    SetKillswitch(SetKillswitchResponse),
    TrafficInterfaces(Vec<traffic::Interface>),
    TrafficStart(traffic::StartReply),
    TrafficRead(traffic::ReadResponse),
    TrafficStop(traffic::StopResponse),
}

// ---- status ----

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Status {
    pub run_mode: RunMode,
    pub destinations: Vec<DestinationStatus>,
    /// Where the service is headed; set before and during every connection attempt.
    pub target: Option<DestinationId>,
    pub connection: Connection,
    /// Teardowns run in the background and may overlap a new connection.
    pub disconnecting: Vec<Disconnecting>,
    /// The connection's probe first, then the one extra probe a connection allows.
    pub probes: Vec<ProbeView>,
    /// Data an exit sells per PIX chunk; none until the node runs.
    pub pix_chunk_bytes: Option<u64>,
    /// The PIX price exit traffic is bought at, from the config, so wxHOPR reads as data in every run mode.
    pub pix_price_per_byte: Balance<WxHopr>,
    /// Recently connected exits on this network, newest first.
    pub recent: Vec<DestinationId>,
    /// The mode the worker runs, or runs next when none runs.
    pub mode: Mode,
    /// Whether the configuration has a bootstrap node set; without it, bootstrap mode is refused.
    pub bootstrap_available: bool,
    /// Another VPN's up tunnels, checked only before a first connect; Connect is refused while any is listed.
    pub other_vpns: Vec<String>,
    /// Root is its only writer; a worker's own value is overwritten.
    pub killswitch: KillswitchStatus,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillswitchStatus {
    pub policy: Policy,
    pub settings: KillswitchSettings,
    /// Tailscale's daemon, unit or app is on the host; says nothing about it running.
    pub tailscale_installed: bool,
}

/// Root keeps these in its own state, never in the config file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillswitchSettings {
    /// Blocked instead of Off while disconnected.
    pub lockdown: bool,
    /// No LAN access outside the tunnel while the killswitch is up.
    pub lan_lockdown: bool,
    /// Tailnet traffic passes next to an up tunnel.
    pub allow_tailnet: bool,
}

/// The firewall policy root holds.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Policy {
    #[default]
    Off,
    /// Nothing but the worker gets out.
    Blocked {
        reason: BlockReason,
    },
    /// The tunnel is being built; only its gateway passes.
    Connecting,
    Connected,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BlockReason {
    Lockdown,
    /// A connect is still in force while no worker serves it yet.
    Reconnecting,
    /// The worker cannot run for its owner; only Disconnect or a new Connect helps.
    WorkerFailed {
        cause: WorkerFailure,
    },
    /// Root's persisted killswitch state cannot be trusted; Disconnect lifts and rewrites it.
    StateUnreadable,
}

/// Why the worker cannot run; respawns fail the same way until the cause is fixed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WorkerFailure {
    /// The user's data cannot be read or written, e.g. a locked encrypted home.
    DataUnavailable,
    /// The identity or its file permissions failed the worker's check.
    IdentityRejected,
    /// The worker refused its configuration or arguments.
    InvalidConfig { exit_code: i32 },
    /// Root could not start the worker process.
    StartFailed,
    /// Any other exit root treats as permanent.
    Other { exit_code: i32 },
}

impl WorkerFailure {
    /// The worker's sysexits codes; root decides which exits are permanent.
    pub fn from_exit_code(exit_code: i32) -> Self {
        match exit_code {
            exitcode::CANTCREAT => WorkerFailure::DataUnavailable,
            exitcode::NOPERM => WorkerFailure::IdentityRejected,
            exitcode::USAGE | exitcode::CONFIG => WorkerFailure::InvalidConfig { exit_code },
            _ => WorkerFailure::Other { exit_code },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Connection {
    Disconnected,
    Connecting {
        destination: DestinationId,
        #[serde(with = "unix_ms")]
        since: SystemTime,
        /// Runner internals for ctl; apps show `step`.
        phase: ConnectPhase,
        step: ConnectStep,
        /// What holds the attempt up right now; none while it progresses.
        issue: Option<ConnectIssue>,
        /// Chunks are bought while connecting; none until the session opens.
        pix: Option<PixChunkStats>,
    },
    /// Between attempts a reconnect has no phase: it waits for route health.
    Reconnecting {
        destination: DestinationId,
        #[serde(with = "unix_ms")]
        since: SystemTime,
        phase: Option<ConnectPhase>,
        step: Option<ConnectStep>,
        issue: Option<ConnectIssue>,
    },
    Connected {
        destination: DestinationId,
        #[serde(with = "unix_ms")]
        since: SystemTime,
        #[serde(with = "duration_ms::option")]
        tunnel_ping_rtt: Option<Duration>,
        stall: Option<TunnelStall>,
        pix: Option<PixChunkStats>,
    },
}

impl Connection {
    pub fn destination(&self) -> Option<&DestinationId> {
        match self {
            Connection::Disconnected => None,
            Connection::Connecting { destination, .. }
            | Connection::Reconnecting { destination, .. }
            | Connection::Connected { destination, .. } => Some(destination),
        }
    }
}

/// Consecutive tunnel pings failing; the service reconnects at `reconnect_at` unless held for PIX payment.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TunnelStall {
    #[serde(with = "unix_ms")]
    pub since: SystemTime,
    pub failed_pings: u32,
    pub reconnect_at: u32,
    /// Inbound stalled while the exit parks data until this session's PIX chunk is paid.
    #[serde(with = "unix_ms::option")]
    pub awaiting_payment_since: Option<SystemTime>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Disconnecting {
    pub destination: DestinationId,
    #[serde(with = "unix_ms")]
    pub since: SystemTime,
    pub phase: DisconnectPhase,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ConnectPhase {
    Init,
    KillswitchLockdown,
    GeneratingWg,
    RegisterWg,
    OpeningPing,
    EstablishWgTunnel,
    /// User traffic waits until the exit serves the session, i.e. has seen its PIX deposit.
    AwaitingPayment,
    VerifyPing,
    AdjustToMain,
    ConnectionEstablished,
}

/// A connect as the user sees it, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ConnectStep {
    CheckingExit,
    Securing,
    OpeningTunnel,
    /// The exit asked for this session's deposit; traffic waits until it serves.
    Paying {
        payment: PaymentProgress,
    },
    Verifying,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PaymentProgress {
    Requested,
    /// Accepted by the relayer; the exit serves once it sees the deposit on chain.
    Sent,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectIssue {
    pub kind: ConnectIssueKind,
    /// In a row, across the in-place retries of this connect.
    pub attempts: u32,
    /// The latest failure's error, for humans; `kind` is what to act on.
    pub message: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ConnectIssueKind {
    /// The announced peers could not be fetched, so the killswitch has no peer list to arm with yet.
    PeersUnavailable,
    ExitUnreachable,
    /// The exit does not open the route to the payment relayer.
    PaymentRouteUnavailable,
    RegistrationFailed {
        reason: RegistrationFailure,
    },
    PaymentFailed,
    /// The deposit was refused, which the strategy does when funds cannot cover it.
    InsufficientFunds,
    /// Pings through the tunnel fail while no payment explains it.
    TunnelUnverified,
    /// A fault on this host, not on the network or the exit.
    Internal {
        reason: InternalFailure,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RegistrationFailure {
    Timeout,
    ConnectionReset,
    /// The request never left this host: its own session listener refused it.
    LocalListenerUnreachable,
    /// The exit does not know the registration.
    NotFound,
    Request,
    InvalidUrl,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum InternalFailure {
    Runtime,
    SurbConfig,
    Routing,
    WireGuard,
    RemoteData,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DisconnectPhase {
    Disconnecting,
    OpeningBridge,
    UnregisterWg,
    ClosingBridge,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RunMode {
    Init {
        issue: Option<StartupIssue>,
    },
    PreparingSafe {
        node_address: Address,
        node_xdai: Balance<XDai>,
        /// Includes the Safe's wxHOPR while a deployed Safe waits for the key-binding fee.
        node_wxhopr: Balance<WxHopr>,
        issue: Option<StartupIssue>,
        balance_recommendation: Option<Box<BalanceRecommendation>>,
    },
    DeployingSafe {
        node_address: Address,
    },
    Warmup {
        stage: WarmupStage,
        issue: Option<StartupIssue>,
    },
    Running {
        hopr_status: Option<HoprStatus>,
        funding_status: Option<FundingStatus>,
        channel_maintenance: ChannelMaintenance,
    },
    Shutdown,
    Restarting,
    NotRunning,
}

/// Which exits and relays the worker runs with.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Mode {
    /// Configured and discovered exits; channels by quality.
    #[default]
    Normal,
    /// Only the configuration's bootstrap exits; channels only to its bootstrap relayers.
    Bootstrap,
}

/// A step the worker needs before running keeps failing; `since` is the first failure of the streak.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StartupIssue {
    pub kind: StartupIssueKind,
    pub message: String,
    #[serde(with = "unix_ms")]
    pub since: SystemTime,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StartupIssueKind {
    /// DNS, connect or TLS failure: the user's network, proxy or firewall.
    Unreachable,
    /// The chain service answers but is unhealthy, overloaded or too slow.
    ServiceUnavailable,
    /// The chain service's answer cannot be understood: this version needs an update.
    Incompatible,
    Other,
}

/// Edge-client start-up followed by node start-up, as one progression.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WarmupStage {
    Initializing,
    ValidatingConfig,
    IdentifyingNode,
    ConnectingBlockchain,
    CreatingNode,
    StartingNode,
    Ready,
    Uninitialized,
    WaitingForFunds,
    CheckingBalance,
    ValidatingNetworkConfig,
    CheckingOnchainAddress,
    RegisteringSafe,
    AnnouncingNode,
    AwaitingKeyBinding,
    InitializingServices,
    Running,
    Terminated,
    Degraded,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HoprStatus {
    Uninitialized,
    WaitingForFunds,
    CheckingBalance,
    ValidatingNetworkConfig,
    CheckingOnchainAddress,
    RegisteringSafe,
    AnnouncingNode,
    AwaitingKeyBinding,
    InitializingServices,
    Running,
    Terminated,
    Degraded,
    Failed,
}

impl From<HoprStatus> for WarmupStage {
    fn from(status: HoprStatus) -> Self {
        match status {
            HoprStatus::Uninitialized => WarmupStage::Uninitialized,
            HoprStatus::WaitingForFunds => WarmupStage::WaitingForFunds,
            HoprStatus::CheckingBalance => WarmupStage::CheckingBalance,
            HoprStatus::ValidatingNetworkConfig => WarmupStage::ValidatingNetworkConfig,
            HoprStatus::CheckingOnchainAddress => WarmupStage::CheckingOnchainAddress,
            HoprStatus::RegisteringSafe => WarmupStage::RegisteringSafe,
            HoprStatus::AnnouncingNode => WarmupStage::AnnouncingNode,
            HoprStatus::AwaitingKeyBinding => WarmupStage::AwaitingKeyBinding,
            HoprStatus::InitializingServices => WarmupStage::InitializingServices,
            HoprStatus::Running => WarmupStage::Running,
            HoprStatus::Terminated => WarmupStage::Terminated,
            HoprStatus::Degraded => WarmupStage::Degraded,
            HoprStatus::Failed => WarmupStage::Failed,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ChannelMaintenance {
    #[default]
    Ok,
    Unavailable {
        #[serde(with = "unix_ms")]
        since: SystemTime,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DestinationStatus {
    pub destination: Destination,
    pub route_health: Option<RouteHealthView>,
}

// ---- destinations ----

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Destination {
    pub id: DestinationId,
    pub meta: Meta,
    /// Derived from the exit's announced address; none until a lookup resolved it.
    pub geo: Option<Geo>,
    pub address: Address,
    pub hops: Hops,
    pub gnosis_vpn_server: SocketAddr,
    pub wireguard_server: SocketAddr,
    pub source: DestinationSource,
    pub overrides: Overrides,
}

/// Operator-published labels: the keys we understand, plus everything else as published.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Meta {
    pub name: Option<String>,
    pub description: Option<String>,
    pub other: BTreeMap<String, String>,
}

impl Meta {
    /// The only place the recognized label names are known.
    pub fn from_labels(labels: impl IntoIterator<Item = (String, String)>) -> Self {
        let mut other: BTreeMap<String, String> = labels.into_iter().collect();
        Self {
            name: other.remove("name"),
            description: other.remove("description"),
            other,
        }
    }
}

/// What configuration pinned; every key present is a pin a discovery tick may not overwrite.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Overrides {
    pub configured_meta: BTreeMap<String, String>,
    pub configured_gnosis_vpn_server: Option<SocketAddr>,
    pub configured_wireguard_server: Option<SocketAddr>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DestinationSource {
    Configured,
    Discovered,
    ConfiguredAndDiscovered,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Geo {
    pub country: CountryCode,
    pub source: GeoSource,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GeoSource {
    AnnouncedIp,
}

/// The suffix a discovered id carries so no later same-named exit can take it; FNV-1a by hand, as `DefaultHasher` drifts per rustc.
pub fn exit_discriminator(address: &Address, hops: Hops) -> String {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    const ALPHABET: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut hash = OFFSET;
    for byte in format!("{address}@{hops}").as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(PRIME);
    }
    (0..4)
        .map(|_| {
            let c = ALPHABET[(hash % ALPHABET.len() as u64) as usize] as char;
            hash /= ALPHABET.len() as u64;
            c
        })
        .collect()
}

// ---- route health ----

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RouteHealthView {
    pub state: RouteHealthState,
    pub last_error: Option<String>,
    /// None before the first graph walk, which tells "checking" apart from "no route".
    #[serde(with = "unix_ms::option")]
    pub walked_at: Option<SystemTime>,
    /// Some exactly while `state` can still lead to a connect; see [`RouteHealthState::has_quality`].
    pub quality: Option<ExitQuality>,
    /// Informational only; connecting needs a probe session.
    pub quick_probe: Option<QuickProbeState>,
    /// Some while a quick probe runs; `quick_probe` keeps the result it refreshes until it reports.
    #[serde(with = "unix_ms::option")]
    pub quick_probing_since: Option<SystemTime>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
/// Where an exit stands on the way to a connect: each phase passed every one above it, and only `Ready` connects.
pub enum RouteHealthState {
    /// 0-hop without `--allow-insecure`, or 2+ hops without `--allow-experimental`.
    NotAllowed,
    /// The graph holds no plannable path to the exit right now.
    NoRoute,
    /// A path, but no probe session on the exit.
    Routable,
    /// The probe session is opening or running its first checks.
    Probing,
    CheckFailed {
        error: String,
    },
    Incompatible {
        offered: Vec<ApiVersion>,
    },
    Full,
    Ready,
}

impl RouteHealthState {
    /// Every phase past `NoRoute` sits on a walked path.
    pub fn has_route(&self) -> bool {
        !matches!(self, RouteHealthState::NotAllowed | RouteHealthState::NoRoute)
    }

    /// The phases that can still lead to a connect; every other phase is a gate and gets no score.
    pub fn has_quality(&self) -> bool {
        matches!(
            self,
            RouteHealthState::Routable | RouteHealthState::Probing | RouteHealthState::Ready
        )
    }
}

/// How well a session through this exit is expected to go, on an absolute scale.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExitQuality {
    /// 0–100; missing components count as a fixed prior, so scores compare across exits.
    pub score: u8,
    /// 0–100: the share of the score's weight that was measured rather than assumed.
    pub confidence: u8,
    /// Every input, weight 0 included, so a reader sees how the score came about.
    pub inputs: Vec<QualityInput>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct QualityInput {
    pub kind: QualityInputKind,
    /// Rounded share of the total weight, 0–100; 0 means logged only.
    pub weight: u8,
    /// In the kind's unit; None means the score used the input's missing value.
    pub value: Option<f64>,
    /// 0–100 counted toward the score: the missing value, a faded last session or the curve value.
    pub points: u8,
    /// 0–100 on the input's curve, before an old last session fades.
    pub measured_points: Option<u8>,
    /// Set only for the last session, the one input that ages.
    #[serde(with = "unix_ms::option")]
    pub measured_at: Option<SystemTime>,
}

/// Named like the `[exit_quality]` config keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum QualityInputKind {
    PathValue,
    StatusRttMs,
    LastSessionMibPerSec,
    FreeSlotsShare,
    LoadPerCore,
    ExitChannels,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum QuickProbeState {
    Checked(QuickProbeCheck),
    Failed {
        #[serde(with = "unix_ms")]
        checked_at: SystemTime,
        error: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QuickProbeCheck {
    #[serde(with = "unix_ms")]
    pub checked_at: SystemTime,
    pub versions: ExitVersions,
    /// The version this client selected from `versions`; none means incompatible.
    pub api_version: Option<ApiVersion>,
    pub load: Health,
    /// Includes the exit's status-generation time.
    #[serde(with = "duration_ms")]
    pub status_rtt: Duration,
}

/// What an exit server publishes about itself.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExitVersions {
    pub api: Vec<ApiVersion>,
    /// Absent on exits that predate publishing it.
    pub server: Option<semver::Version>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Health {
    pub slots: Slots,
    pub load_avg: LoadAvg,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Slots {
    pub total: u32,
    pub available: u32,
    pub connected: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LoadAvg {
    pub one: f32,
    pub five: f32,
    pub fifteen: f32,
    pub nproc: u16,
}

// ---- probe ----

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProbeView {
    pub destination: DestinationId,
    pub state: ProbeState,
    #[serde(with = "unix_ms::option")]
    pub session_since: Option<SystemTime>,
    pub versions: Option<ExitVersions>,
    pub api_version: Option<ApiVersion>,
    #[serde(with = "duration_ms::option")]
    pub ping_rtt: Option<Duration>,
    pub load: Option<Health>,
    #[serde(with = "unix_ms::option")]
    pub checked_at: Option<SystemTime>,
    pub consecutive_failures: u32,
    pub last_error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProbeState {
    /// No session yet, or the last open attempt failed and a retry is pending.
    Opening,
    /// Session open, waiting for the first result of every check.
    Checking,
    /// Every check has succeeded at least once on this session.
    Ready,
    /// Too many consecutive failures; a new session is being opened.
    Reopening,
}

// ---- command responses ----

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ConnectResponse {
    AlreadyConnected {
        destination: Box<Destination>,
    },
    Connecting {
        destination: Box<Destination>,
    },
    /// Accepted; the connection's probe brings the exit to `Ready` first.
    WaitingToConnect {
        destination: Box<Destination>,
        route_health: RouteHealthState,
    },
    /// `NotAllowed` or `Incompatible`: only a config change or an exit upgrade helps.
    UnableToConnect {
        destination: Box<Destination>,
        route_health: RouteHealthState,
    },
    DestinationNotFound,
    /// One exit reached by several paths; the caller must pick one.
    DestinationAmbiguous {
        candidates: Vec<DestinationId>,
    },
    /// Our killswitch would cut these tunnels, so the first connect waits until they are down.
    OtherVpnActive {
        interfaces: Vec<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DisconnectResponse {
    Disconnecting { destination: Box<Destination> },
    NotConnected,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProbeResponse {
    Probing {
        destination: Box<Destination>,
    },
    Replaced {
        destination: Box<Destination>,
        previous: Box<Destination>,
    },
    AlreadyProbing {
        destination: Box<Destination>,
    },
    UnableToProbe {
        destination: Box<Destination>,
        route_health: RouteHealthState,
    },
    NotReady,
    DestinationNotFound,
    DestinationAmbiguous {
        candidates: Vec<DestinationId>,
    },
}

// ---- network probing ----

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProbingView {
    pub level: ProbingLevel,
    pub reason: ProbingReason,
    /// Exits loopback probing is biased towards.
    pub focus: Vec<DestinationId>,
}

/// Pace of the edge client's network probing: Low 30 s, Medium 6 s, High 3 s, Ultra 1.5 s between rounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProbingLevel {
    Off,
    Low,
    Medium,
    High,
    /// A short burst while connecting, when the new session needs path evidence fast.
    Ultra,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProbingReason {
    /// Set by configuration, not by the adaptive policy.
    Fixed,
    /// Some exit is ready; the level steps down per hold.
    Ready {
        #[serde(with = "duration_ms")]
        held_for: Duration,
    },
    /// No exit is ready; the level steps up per hold.
    NotReady {
        #[serde(with = "duration_ms")]
        held_for: Duration,
    },
    Connecting,
    Connected,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UnprobeResponse {
    Closing { destination: Box<Destination> },
    InUse { destination: Box<Destination> },
    NotProbing,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum QuickProbeResponse {
    Checking {
        destination: Box<Destination>,
    },
    UnableToProbe {
        destination: Box<Destination>,
        route_health: RouteHealthState,
    },
    AlreadyProbing {
        destination: Box<Destination>,
    },
    AlreadyChecking {
        destination: Box<Destination>,
    },
    NotReady,
    DestinationNotFound,
    DestinationAmbiguous {
        candidates: Vec<DestinationId>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SetModeResponse {
    /// The worker restarts in the new mode; a connection it had is gone.
    Switching,
    /// Already in that mode; nothing changed.
    Unchanged,
    /// The configuration has no bootstrap node set.
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SetKillswitchResponse {
    /// The settings now in force.
    Applied { settings: KillswitchSettings },
    /// Root cannot trust its persisted state; only Disconnect rewrites it.
    StateUnreadable,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InfoResponse {
    pub version: semver::Version,
    /// The installer's version, a different numbering than the service's.
    pub package_version: Option<String>,
    pub log_file: Option<PathBuf>,
    /// The owner's daily-rolled worker logs; none for callers who are neither the owner nor root.
    pub worker_log_dir: Option<PathBuf>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StartClientResponse {
    Started,
    AlreadyRunning,
    /// Root could not bring a worker up for the caller; the service itself keeps running.
    SpawnFailed {
        reason: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StopClientResponse {
    Stopped,
    NotRunning,
}

// ---- balance ----

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BalanceResponse {
    Available(Box<Balances>),
    Unavailable { reason: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Balances {
    pub node: Balance<XDai>,
    pub safe: Balance<WxHopr>,
    pub channels_out: Vec<ChannelOut>,
    pub info: NodeInfo,
    pub capacity_allocations: Option<CapacityAllocations>,
    pub ideal_balance: Option<BalanceRecommendation>,
    pub funding_status: Option<FundingStatus>,
    /// wxHOPR shielded for PIX deposits, as the pool accounts it; none without a Curvy PIX pool.
    pub pix_pool: Option<Balance<WxHopr>>,
    /// Safe wxHOPR the next PIX pool top-up keeps from the channels; none without a Curvy PIX pool.
    pub pix_reserved: Option<Balance<WxHopr>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FundPixPoolResponse {
    Funded {
        amount: Balance<WxHopr>,
    },
    /// No Curvy PIX pool runs yet.
    NotReady,
    /// An earlier funding is still shielding.
    AlreadyFunding,
    Failed {
        reason: String,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RefuelResponse {
    /// The attempt runs on in the service; it trades only while node xDAI is below the refuel target.
    Started,
    /// `[cowswap.wxhopr2xdai] enabled = false`.
    Disabled,
    /// No Safe confirmed on chain yet.
    NotReady,
    AlreadyRunning,
    /// The config keeps the refuel inside the tunnel; `force` overrides it.
    NotConnected,
    /// The armed killswitch blocks the orderbook until the tunnel is up.
    KillswitchArmed,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ChannelOut {
    pub address: Address,
    pub balance: Balance<WxHopr>,
    /// The first destination id, in sort order, whose exit owns this channel.
    pub matched_exit: Option<DestinationId>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NodeInfo {
    pub node_address: Address,
    pub node_peer_id: PeerId,
    pub safe_address: Address,
}

/// Data-throughput capacity of a wxHOPR stake at the current ticket price.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Capacity {
    pub stake: Balance<WxHopr>,
    pub expected_messages: u64,
    pub min_guaranteed_messages: u64,
    pub byte_capacity: u64,
}

/// The funds paying for relays (open channels, the Safe, the node account) and for exit traffic.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CapacityAllocations {
    /// Outgoing channels, open or pending closure, keyed by peer.
    pub peer_allocations: BTreeMap<Address, Capacity>,
    /// wxHOPR on the node account, not yet swept into the Safe.
    pub node: Capacity,
    /// The unallocated wxHOPR in the Safe.
    pub safe: Capacity,
    /// Pays for exit traffic; zero without a Curvy PIX pool.
    pub exit_traffic: ExitTrafficFunds,
}

/// The funds paying for exit traffic.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ExitTrafficFunds {
    pub stake: Balance<WxHopr>,
    /// What the funds count for in the total, valued at the rate paying for relays.
    pub byte_capacity: u64,
    /// Data the funds buy from exits.
    pub bytes_from_exits: u64,
    /// Data all wxHOPR beyond `kept_from_data` buys at the PIX price.
    pub total_bytes_at_pix_price: u64,
    /// The Activation Fee, wxHOPR that buys no data: one PIX pool top-up and the opening stake of the minimum of open channels, times the multiplier.
    pub kept_from_data: Balance<WxHopr>,
    /// This client's PIX price per byte; zero without a PIX pool.
    pub price_per_byte: Balance<WxHopr>,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct BalanceRecommendation {
    /// Total wxHOPR to fund: channel stakes, the PIX pool and the fee to start.
    pub wxhopr: Balance<WxHopr>,
    /// The total xDai to fund the node with for gas.
    pub xdai: Balance<XDai>,
    pub channel_stakes: Balance<WxHopr>,
    /// PIX pool funding shielded from the Safe once; only onboarding counts it.
    pub pix_pool: Balance<WxHopr>,
    /// One-time key-binding fee; zero once the key is bound on-chain.
    pub fee_to_start: Balance<WxHopr>,
    /// On-chain transactions still needed before channel funding can begin.
    pub txs_to_start: u64,
    /// A ceiling on a single transaction, not expected spend.
    pub xdai_fee_per_tx: Balance<XDai>,
    /// wxHOPR the next top-up pass will try to spend; not part of `wxhopr`.
    pub topup_headroom: Balance<WxHopr>,
    /// wxHOPR one PIX pool top-up shields from the Safe; zero without a pool.
    pub pix_top_up: Balance<WxHopr>,
    /// PIX pool balance below which a top-up is shielded; zero without a pool.
    pub pix_min_available: Balance<WxHopr>,
    /// The Activation Fee, wxHOPR that buys no data: one PIX pool top-up and the opening stake of the minimum of open channels, times the multiplier; zero when unknown.
    pub kept_from_data: Balance<WxHopr>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FundingStatus {
    pub traffic: FundingLevel,
    pub gas: FundingLevel,
    /// wxHOPR still needed for 30 GiB of data at the PIX price, at least back to Good; `None` while `traffic` is Good.
    pub wxhopr_deficit: Option<Balance<WxHopr>>,
    /// xDai still needed to reach the ideal recommendation.
    pub xdai_deficit: Option<Balance<XDai>>,
    /// wxHOPR the Safe lacks for the next top-up pass; informational, never moves `traffic`.
    pub refill_shortfall: Option<Balance<WxHopr>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FundingLevel {
    Good,
    Low,
    Empty,
}

// ---- nerd stats ----

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NerdStats {
    NoInfo {
        tickets: TicketStatsStatus,
        strategies: Option<StrategyStats>,
        /// Network probing as applied to the edge client; none until the node runs.
        probing: Option<ProbingView>,
    },
    Connecting {
        tickets: TicketStatsStatus,
        strategies: Option<StrategyStats>,
        probing: Option<ProbingView>,
        conn: ConnStats,
    },
    Connected {
        tickets: TicketStatsStatus,
        strategies: Option<StrategyStats>,
        probing: Option<ProbingView>,
        conn: ConnStats,
    },
}

/// What the edge node's strategies report; counters are none until hopr telemetry exports them.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StrategyStats {
    pub channel_lifecycle: ChannelLifecycleStats,
    pub pix: PixStats,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ChannelLifecycleStats {
    pub health: StrategyHealth,
    pub opens: Option<u64>,
    pub closes: Option<u64>,
    pub fundings: Option<u64>,
    pub finalizations: Option<u64>,
    pub required_safe_balance: Option<Balance<WxHopr>>,
}

/// Entry-side PIX counters; the Exit-side ones never move on a client.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PixStats {
    pub deposits: Option<u64>,
    pub deposits_rejected: Option<u64>,
    pub deposits_over_budget: Option<u64>,
    pub deposits_failed: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StrategyHealth {
    Running,
    Degraded,
    Failed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TicketStatsStatus {
    Available(TicketStats),
    Waiting,
    Error { message: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct TicketStats {
    pub ticket_price: Balance<WxHopr>,
    pub winning_probability: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConnStats {
    pub node_address: Address,
    pub destination: Destination,
    pub wg_pubkey: Option<WgPublicKey>,
    pub wg_server_pubkey: Option<WgPublicKey>,
    /// The tunnel's own address; always a /32.
    pub wg_ip: Option<Ipv4Addr>,
    pub bridge_session: Option<ActiveSession>,
    pub main_session: Option<ActiveSession>,
    pub wg_stats: Option<WgTunnelStats>,
    pub bridge_surb: Option<SurbStats>,
    pub main_surb: Option<SurbStats>,
    pub surb_setpoint_applied: Option<SurbBalancerSetpoint>,
    pub surb_setpoint_target: Option<SurbBalancerSetpoint>,
    /// The main session's PIX counters; none before it opens.
    pub pix: Option<PixCounters>,
}

/// PIX chunks of one session; a deposit never outlives its session, so this is the whole balance.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PixChunkStats {
    pub phase: PixPhase,
    pub chunk_bytes: u64,
    pub bytes_bought: u64,
    pub bytes_left: Option<u64>,
}

/// The same session's chunk accounting for nerd-stats.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PixCounters {
    /// Chunks the exit asked for and this node agreed to pay.
    pub chunks_committed: u32,
    /// Payments sent; strategy counters are node-wide, but only the main session pays.
    pub chunks_paid: u64,
    /// Payments failed, rejected or over budget.
    pub chunks_failed: u64,
    pub cost: Balance<WxHopr>,
    /// Shares handed out with SURBs since the first chunk, delivered or not; drives the next chunk.
    pub bytes_spent: Option<u64>,
    /// Session data the exit sent since the first chunk; its keep-alives and PIX fill spend shares too but aren't counted.
    pub bytes_received: Option<u64>,
    /// At the current SURB rate, ignoring chunks not yet asked for.
    #[serde(with = "duration_ms::option")]
    pub empty_in: Option<Duration>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PixPhase {
    /// The exit has not asked for a chunk yet; traffic runs on its free allowance.
    Free,
    PaymentPending,
    PaymentFailed,
    Funded,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ActiveSession {
    pub kind: SessionKind,
    pub id: SessionId,
    pub bound_host: SocketAddr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SessionKind {
    Bridge,
    Ping,
    Main,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SurbStats {
    pub buffer_estimate: Option<u64>,
    pub target_buffer: Option<u64>,
    pub rate_per_sec: Option<f64>,
    pub produced: Option<u64>,
    pub consumed: Option<u64>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct SurbBalancerSetpoint {
    pub target_surb_buffer_size: u64,
    pub max_surbs_per_sec: u64,
}

/// The latest tunnel sample plus a bounded window of history, oldest first.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct WgTunnelStats {
    pub current: Option<TunnelStatsSample>,
    pub history: Vec<TunnelStatsSample>,
}

/// `rtt_ms` and `time_since_last_handshake` only advance on a WireGuard handshake, about every two minutes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TunnelStatsSample {
    #[serde(with = "unix_ms")]
    pub at: SystemTime,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub rtt_ms: Option<u32>,
    #[serde(with = "duration_ms::option")]
    pub time_since_last_handshake: Option<Duration>,
    pub estimated_loss: f32,
}

impl Default for TunnelStatsSample {
    fn default() -> Self {
        Self {
            at: SystemTime::UNIX_EPOCH,
            tx_bytes: 0,
            rx_bytes: 0,
            rtt_ms: None,
            time_since_last_handshake: None,
            estimated_loss: 0.0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probing_boost_request_is_a_tagged_object() {
        let request = Request::ProbingBoost;
        let json = serde_json::to_value(&request).expect("serialize");
        assert_eq!(json, serde_json::json!({ "type": "probing_boost" }));
        assert_eq!(serde_json::from_value::<Request>(json).expect("deserialize"), request);
    }

    #[test]
    fn probing_view_round_trips_with_tagged_level_and_reason() {
        let view = ProbingView {
            level: ProbingLevel::High,
            reason: ProbingReason::NotReady {
                held_for: Duration::from_millis(42_000),
            },
            focus: vec![DestinationId::from("germany")],
        };
        let json = serde_json::to_value(&view).expect("serialize");
        assert_eq!(json["level"], serde_json::json!({ "type": "high" }));
        assert_eq!(
            json["reason"],
            serde_json::json!({ "type": "not_ready", "held_for": 42_000 })
        );
        assert_eq!(serde_json::from_value::<ProbingView>(json).expect("deserialize"), view);
    }
}
