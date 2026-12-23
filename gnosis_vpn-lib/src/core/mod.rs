use backon::{BackoffBuilder, ExponentialBackoff, ExponentialBuilder};
use edgli::EdgliInitState;
use edgli::blokli::IncentiveOperations;
use edgli::cowswap;
use edgli::hopr_lib::api::types::internal::protocol::HoprPseudonym;
use edgli::hopr_lib::api::types::primitive::prelude::ToHex;
use edgli::hopr_lib::builder::Keypair;
use futures_util::future::AbortHandle;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot};
use tokio::time;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use gnosis_vpn_ipc::{self as ipc, Response, RunMode};

use crate::command::{self, WorkerCommand};
use crate::compat::SafeModule;
use crate::config::{self, Config};
use crate::connection;
use crate::connection::destination::{self, Address, Destination, ExitKey, HopRouting};
use crate::connection::up::StallVerdict;
use crate::event::{CoreToWorker, RequestToRoot, ResponseFromRoot, RunnerToRoot, WorkerToCore};
use crate::exit_quality::{self, QualityInputs};
use crate::geoip::{self, GeoIp};
use crate::hopr::types::SessionClientMetadata;
use crate::hopr::{self, Hopr, HoprError, config as hopr_config, identity};
use crate::network_probing::{self, Activity, NetworkProbing, Plan};
use crate::peer::Peer;
use crate::probe::{self, OpenRetries, OurSlot, Probe};
use crate::recent_exits::RecentExits;
use crate::route_health::RouteHealth;
use crate::wan_resolver::WanLink;
use crate::worker_params::{self, WorkerParams};
use crate::{balance, foreign_vpn, log_output, wire, wireguard};

mod buy_orders;
mod channel_maintenance;
mod pix_hold_failures;
mod purchase;
pub(crate) mod runner;
pub mod startup_issue;

use pix_hold_failures::PixHoldFailures;
use purchase::Purchase;
use runner::Results;

enum Responder {
    Unit(oneshot::Sender<Result<(), String>>),
    Str(oneshot::Sender<Result<String, String>>),
    Duration(oneshot::Sender<Result<Duration, String>>),
    /// An accepted connect waits for root's block before it replies.
    Connect(Box<PendingConnect>),
}

struct PendingConnect {
    resp: oneshot::Sender<Response>,
    dest: Destination,
    reply: ipc::ConnectResponse,
}

const NODE_WXHOPR_WITHDRAW_INTERVAL: Duration = Duration::from_secs(45);
/// One Gnosis block: how often node xDAI is read while the node waits for funds and its Safe.
const PRE_SAFE_BALANCE_INTERVAL: Duration = Duration::from_secs(5);
/// Gap between looks for the fill of an order no running attempt waits on.
/// Slowest graph walk cadence while a destination is not routable yet or a target is pending.
const ROUTABILITY_EAGER_INTERVAL: Duration = Duration::from_secs(10);
/// The probing policy is time-driven, and without an app nothing else wakes Core.
const PROBING_TICK: Duration = Duration::from_secs(5);
/// What a quick probe reports when discovery moved its exit out from under it.
const QUICK_PROBE_MOVED: &str = "destination moved while the check was running";
/// Balance reads while a started node's channel list is still loading.
const CHANNEL_SETTLE_POLL: Duration = Duration::from_secs(5);
/// The PIX pool is read from its local ledger, so a payment can show within this.
const PIX_POOL_POLL: Duration = Duration::from_secs(5);

#[derive(Debug, Error)]
pub enum Error {
    #[error("Configuration error: {0}")]
    Config(#[from] config::Error),
    #[error("WireGuard error: {0}")]
    WireGuard(#[from] wireguard::Error),
    #[error("HOPR error: {0}")]
    Hopr(#[from] HoprError),
    #[error("Hopr config error: {0}")]
    HoprConfig(#[from] hopr_config::Error),
    #[error("Hopr identity error: {0}")]
    HoprIdentity(#[from] identity::Error),
    #[error("IO error: {0}")]
    IO(#[from] std::io::Error),
    #[error("URL parse error: {0}")]
    Url(#[from] url::ParseError),
    #[error("Hopr params error: {0}")]
    HoprParams(#[from] worker_params::Error),
    #[error("IncentiveOperations creation error: {0}")]
    IncentiveOperationsCreation(String),
    #[error(transparent)]
    GeoIp(#[from] geoip::OpenError),
}

pub struct Core {
    // config data
    config: Config,
    geoip: GeoIp,

    // static data
    worker_params: WorkerParams,
    /// Mirrors root's killswitch: armed by a successful lockdown, lifted by Disconnect; DNS only works while false.
    killswitch_armed: bool,
    node_address: Address,
    outgoing_sender: mpsc::Sender<CoreToWorker>,
    incoming_receiver: mpsc::Receiver<WorkerToCore>,

    // cancellation tokens
    cancel_connection: CancellationToken,
    cancel_node_wxhopr: CancellationToken,
    cancel_on_shutdown: CancellationToken,
    cancel_presafe_queries: CancellationToken,
    /// Replaced with every lookup, so a retry of an older one cannot report beside it.
    cancel_minimum_balance_recommendation: CancellationToken,
    cancel_cached_safe_check: CancellationToken,
    cancel_balances: CancellationToken,
    // Tracks the connection's NepTUN pump task so teardown can wait for it to
    // stop (dropping its TUN fd) before asking root to tear down routing;
    // replaced together with cancel_connection.
    wg_pump_tasks: TaskTracker,

    /// One graph walk in flight at a time; replaced on every spawn.
    cancel_routability: CancellationToken,
    /// Running only before the first connect; see `sync_other_vpn_watch`.
    other_vpn_watch: Option<CancellationToken>,
    other_vpns: Vec<String>,
    /// Root's `allow_tailnet`: the tailnet then no longer counts as another VPN.
    allow_tailnet: bool,
    /// Running only with `allow_tailnet` and a connection; see `sync_tailnet_watch`.
    #[cfg(target_os = "macos")]
    tailnet_watch: Option<CancellationToken>,
    /// What root was last told; `None` until the running watch reports.
    #[cfg(target_os = "macos")]
    tailnet_servers: Option<Vec<net::IpAddr>>,
    announced_peers_loop_running: bool,
    /// What root was last told about its idle hold; see `sync_root_idle_hold`.
    root_idle_hold: bool,
    network_probing: NetworkProbing,
    recent_exits: RecentExits,
    /// The last logged score per exit, to log only changes.
    logged_qualities: HashMap<ExitKey, ipc::ExitQuality>,
    /// The last plan, for status and to log only changes.
    probing_plan: Option<Plan>,

    // user provided data
    /// The connect id, resolved live - a cached clone goes stale on a discovery tick and cannot outlive a restart.
    target: Option<String>,
    /// Start of a connect still checking the exit, before its runner reports a phase of its own.
    target_since: Option<SystemTime>,

    // runtime data
    phase: Phase,
    refuel: RefuelState,
    /// Known before the node runs, so the refuel can fund a node that cannot start without gas.
    /// Only a Safe the chain confirmed, as the node EOA signs orders in its name.
    refuel_safe: Option<Address>,
    /// The chain named another Safe than the cached one the node start is already past aborting on.
    refuel_safe_denied: bool,
    /// A permanent failure is a verdict on the Safe that got it, not on its replacement.
    refuel_disabled_safe: Option<Address>,
    cancel_refuel: CancellationToken,
    /// Numbers the attempt whose result counts; a cancelled one may already have queued its own.
    refuel_attempt: u64,
    purchase: Purchase,
    /// Bumped when the pre-Safe balance chain is replaced; older results are dropped.
    presafe_epoch: u64,
    incentive_operations: Option<Arc<dyn IncentiveOperations>>,
    /// Dropping it stops the watch task.
    ticket_params: Option<edgli::TicketParamsWatcher>,
    hopr: Option<Arc<Hopr>>,
    /// Aborted when the chain disagrees with the Safe the node is starting with.
    hopr_runner: Option<tokio::task::JoinHandle<()>>,
    minimum_balance_recommendation: Option<balance::BalanceRecommendation>,
    // Safe deployment waits on the recommendation, so its failure blocks startup too.
    minimum_balance_recommendation_issue: Option<ipc::StartupIssue>,
    ideal_balance_recommendation: Option<balance::BalanceRecommendation>,
    capacity_allocations: Option<balance::CapacityAllocations>,
    capacity_reconciler: balance::CapacityReconciler,
    /// Holds back balances until a started node's channel list has loaded.
    channel_settle: balance::ChannelSettle,
    balances: Option<balance::Balances>,
    /// PIX pool read after the last capacity snapshot, so a payment shows within seconds.
    pix_pool_since_capacity: Option<balance::Balance<balance::WxHOPR>>,
    /// PIX pool read after the last balances.
    pix_pool_since_balances: Option<balance::Balance<balance::WxHOPR>>,
    strategy_handle: Option<AbortHandle>,
    /// Read handle to the strategy reactor's health, paired with `strategy_handle`.
    strategy_state: Option<edgli::StrategyStateHandle>,
    /// The Curvy PIX pool, paired with `strategy_handle`.
    pix_pool: Option<hopr::PixPool>,
    /// Outlives a pool swap: both shields draw from the same Safe.
    pix_funding: Option<tokio::task::JoinHandle<()>>,
    channel_maintenance: channel_maintenance::Supervisor,
    route_healths: HashMap<ExitKey, RouteHealth>,
    /// Last non-empty announced peers, kept for geo and the traffic view between fetches.
    announced_peers: Option<HashMap<Address, Peer>>,
    /// What each announced hostname last resolved to.
    peer_hosts: HashMap<String, Vec<net::Ipv4Addr>>,
    /// The latest lookup; answers of an older one are superseded.
    peer_hosts_lookup: u64,
    /// Live probe of the target's exit; the connection registers over its session and degrades it on disconnect.
    connection_probe: Option<Probe>,
    /// The one live probe of another exit, from `probe <id>`.
    user_probe: Option<Probe>,
    /// The last discovery snapshot and the exits held from it, re-merged once one of them is released.
    last_discovery: Option<(HashMap<Address, edgli::ExitNodeInfo>, HashSet<ExitKey>)>,
    probe_generation: u64,
    /// Key and exit of a connection we dropped ourselves; the next runner to that exit resumes it.
    resume: Option<connection::up::Resume>,
    next_request_id: u64,
    // Maps a request_id to the oneshot sender waiting for root's response.
    // request_id is needed even though at most one request is in-flight at a time:
    // root runs pings in a JoinSet, so a stale ping from a cancelled connection
    // can arrive after a new responder has been stored — the id mismatch discards it.
    // Cleared in disconnect_from_connection so stale entries don't outlive their connection.
    responders: HashMap<u64, Responder>,
    ongoing_disconnections: Vec<connection::down::Down>,
    pending_unregisters: Vec<PendingUnregister>,
    reconnecting_since: Option<SystemTime>,
    pix_hold_failures: PixHoldFailures,
    /// Retry budget of the current connect attempts; reset once connected or on a user disconnect or switch.
    connect_retries: Option<ExponentialBackoff>,
    /// Takes over from `connect_retries` for payment blockers only; reset with it.
    unfunded_retries: Option<ExponentialBackoff>,
    /// What holds the connect up; kept across in-place retries so the count spans them.
    connect_issue: Option<ipc::ConnectIssue>,
    /// Bumped on every connection teardown so an already-queued RetryConnect of an older attempt is dropped.
    connection_generation: u64,
    /// Delays between node starts after a failure; reset once a node starts.
    start_retries: Option<ExponentialBackoff>,
    /// Why the last node start failed; kept across retries so `since` spans them.
    start_issue: Option<ipc::StartupIssue>,
}

/// A disconnect whose unregister failed; re-run against its own destination snapshot on the next connect to this exit.
struct PendingUnregister {
    down: connection::down::Down,
    since: SystemTime,
}

/// Server GC: client_handshake_timeout_s=300 plus a 180 s sweep - older entries are already collected.
const PENDING_UNREGISTER_TTL: Duration = Duration::from_secs(8 * 60);
const PUMP_STOP_BUDGET: Duration = Duration::from_secs(5);
/// Few, short retries: a fresh worker rebuilds the node and costs minutes offline.
const CONNECT_RETRY_BACKOFF: ExponentialBuilder = ExponentialBuilder::new()
    .with_min_delay(Duration::from_secs(2))
    .with_max_delay(Duration::from_secs(10))
    .with_factor(2.0)
    .with_jitter()
    .with_max_times(3);
/// Never gives up: a top-up or a cheaper relayer quote can still let the deposit through.
const UNFUNDED_RETRY_BACKOFF: ExponentialBuilder = ExponentialBuilder::new()
    .with_min_delay(Duration::from_secs(20))
    .with_max_delay(Duration::from_secs(5 * 60))
    .with_factor(2.0)
    .with_jitter()
    .without_max_times();
const HOPR_START_MAX_DELAY: Duration = Duration::from_secs(5 * 60);
/// Never gives up: funds or the chain service can still arrive; final errors stop it instead.
const HOPR_START_BACKOFF: ExponentialBuilder = ExponentialBuilder::new()
    .with_min_delay(Duration::from_secs(10))
    .with_max_delay(HOPR_START_MAX_DELAY)
    .with_factor(2.0)
    .with_jitter()
    .without_max_times();

#[derive(Debug, Clone)]
enum Phase {
    // initial phase — create the IncentiveOperations handle (Blokli-backed)
    // and determine if a Safe has been deployed for this node
    Initial {
        issue: Option<ipc::StartupIssue>,
    },
    /// safe absent or safe deployment error - repeatedly query node balance and safe info
    CheckingSafe {
        node_balance: Querying<balance::PreSafe>,
        query_safe: Querying<Option<SafeModule>>,
        deploy_safe_issue: Option<ipc::StartupIssue>,
        /// The order took xDAI after `node_balance` was read; the deployment waits for a new read.
        balance_stale: bool,
    },
    /// enough funds and no deployed safe - run safe deployment
    DeployingSafe {
        node_balance: Querying<balance::PreSafe>,
        query_safe: Querying<Option<SafeModule>>,
        // Carried through the attempt so a repeated failure keeps its `since`.
        previous_issue: Option<ipc::StartupIssue>,
        /// The wxHOPR for the first announce is there: status shows the deployment instead of the funding screen.
        start_fee_in_hand: bool,
    },
    /// The Safe exists; the node start waits for the wxHOPR its first announce costs.
    FundingSafe {
        safe_module: SafeModule,
        balances: Querying<balance::PreStart>,
        /// Node wxHOPR is on its way to the Safe; a purchase or the node start would race it.
        sweeping: bool,
        /// Why the last move to the Safe failed, most likely for lack of xDAI; a balance read does not clear it.
        sweep_issue: Option<ipc::StartupIssue>,
        /// The wxHOPR for the first announce is there: status shows the start instead of the funding screen.
        start_fee_in_hand: bool,
    },
    /// construct edge client
    Starting {
        safe_module: SafeModule,
        edgli_init_state: Option<EdgliInitState>,
        issue: Option<ipc::StartupIssue>,
    },
    /// node start failed in a way no retry fixes; stays until the worker restarts
    StartFailed {
        issue: ipc::StartupIssue,
    },
    /// start edge client
    HoprSyncing,
    /// edge client running normally
    HoprRunning,
    // connecting to a destination
    Connecting(connection::up::Up),
    /// connected to a destination
    Connected(connection::up::Up),
    /// dismantle state
    ShuttingDown,
}

#[derive(Debug, Clone)]
enum Querying<T> {
    Init,
    Success(T),
    Error(ipc::StartupIssue),
}

impl<T> Querying<T> {
    fn issue(&self) -> Option<&ipc::StartupIssue> {
        match self {
            Querying::Error(issue) => Some(issue),
            _ => None,
        }
    }
}

impl Core {
    pub async fn init(
        config: Config,
        worker_params: WorkerParams,
        target_dest_id: Option<String>,
        outgoing_sender: mpsc::Sender<CoreToWorker>,
    ) -> Result<(Core, mpsc::Sender<WorkerToCore>), Error> {
        let keys = worker_params.persist_identity_generation().await?;
        let node_address = keys.chain_key.public().to_address();
        // A database that does not open is a broken install, not a reason to run blind.
        let geoip = GeoIp::open(&config.geoip_db)?;
        let cancel_on_shutdown = CancellationToken::new();
        let recent_exits = RecentExits::load(&worker_params.network_data_dir()).await;
        config.exit_quality.log();
        let mut route_healths = HashMap::new();
        for (key, dest) in config.destinations.iter() {
            route_healths.insert(
                *key,
                RouteHealth::new(dest, worker_params.allow_insecure(), worker_params.allow_experimental()),
            );
        }

        // Root replays the connect id; one discovery has not published yet just waits for it.
        let target = target_dest_id;

        let (incoming_sender, incoming_receiver) = mpsc::channel(32);
        let core = Core {
            // config data
            config,
            geoip,

            // static data
            killswitch_armed: worker_params.spawned_armed(),
            allow_tailnet: worker_params.allow_tailnet(),
            #[cfg(target_os = "macos")]
            tailnet_watch: None,
            #[cfg(target_os = "macos")]
            tailnet_servers: None,
            worker_params,
            node_address,
            outgoing_sender,
            incoming_receiver,

            // cancellation tokens
            cancel_connection: cancel_on_shutdown.child_token(),
            cancel_node_wxhopr: cancel_on_shutdown.child_token(),
            cancel_on_shutdown: cancel_on_shutdown.clone(),
            cancel_presafe_queries: cancel_on_shutdown.child_token(),
            cancel_minimum_balance_recommendation: cancel_on_shutdown.child_token(),
            cancel_cached_safe_check: cancel_on_shutdown.child_token(),
            cancel_balances: cancel_on_shutdown.child_token(),
            wg_pump_tasks: TaskTracker::new(),
            cancel_routability: cancel_on_shutdown.child_token(),
            other_vpn_watch: None,
            other_vpns: Vec::new(),
            announced_peers_loop_running: false,
            root_idle_hold: false,
            network_probing: NetworkProbing::new(),
            recent_exits,
            logged_qualities: HashMap::new(),
            probing_plan: None,

            // user provided data
            target_since: target.as_ref().map(|_| SystemTime::now()),
            target,

            // runtime data
            phase: Phase::Initial { issue: None },
            refuel: RefuelState::Idle,
            refuel_safe: None,
            refuel_safe_denied: false,
            refuel_disabled_safe: None,
            cancel_refuel: cancel_on_shutdown.child_token(),
            refuel_attempt: 0,
            purchase: Purchase::new(cancel_on_shutdown.child_token()),
            presafe_epoch: 0,
            hopr: None,
            hopr_runner: None,
            incentive_operations: None,
            ticket_params: None,
            minimum_balance_recommendation: None,
            minimum_balance_recommendation_issue: None,
            ideal_balance_recommendation: None,
            capacity_allocations: None,
            capacity_reconciler: balance::CapacityReconciler::default(),
            channel_settle: balance::ChannelSettle::new(Instant::now()),
            balances: None,
            pix_pool_since_capacity: None,
            pix_pool_since_balances: None,
            strategy_handle: None,
            strategy_state: None,
            pix_pool: None,
            pix_funding: None,
            channel_maintenance: channel_maintenance::Supervisor::default(),
            ongoing_disconnections: Vec::new(),
            pending_unregisters: Vec::new(),
            route_healths,
            announced_peers: None,
            peer_hosts: HashMap::new(),
            peer_hosts_lookup: 0,
            connection_probe: None,
            user_probe: None,
            last_discovery: None,
            probe_generation: 0,
            resume: None,
            next_request_id: 0,
            responders: HashMap::new(),
            reconnecting_since: None,
            pix_hold_failures: PixHoldFailures::default(),
            connect_retries: None,
            unfunded_retries: None,
            connect_issue: None,
            start_retries: None,
            start_issue: None,
            connection_generation: 0,
        };
        Ok((core, incoming_sender))
    }

    /// Every destination's country from the announced addresses of its exit.
    fn refresh_geo(&mut self) {
        let Some(peers) = &self.announced_peers else { return };
        let announced_ipv4 = peer_ipv4_addrs(peers, &self.peer_hosts);
        self.config.destinations.refresh_geo(&announced_ipv4, &self.geoip);
    }

    /// Every announced peer address, for the traffic view.
    fn peer_ips(&self) -> Vec<net::Ipv4Addr> {
        let Some(peers) = &self.announced_peers else {
            return Vec::new();
        };
        let peer_ips: BTreeSet<net::Ipv4Addr> = peer_ipv4_addrs(peers, &self.peer_hosts)
            .into_values()
            .flatten()
            .collect();
        peer_ips.into_iter().collect()
    }

    async fn send_peer_ips(&self) {
        let peer_ips = self.peer_ips();
        let _ = self
            .outgoing_sender
            .send(CoreToWorker::RequestToRoot(RequestToRoot::UpdatePeerIps { peer_ips }))
            .await;
    }

    fn spawn_peer_hosts_resolve(&mut self, results_sender: &mpsc::Sender<Results>) {
        let Some(peers) = &self.announced_peers else { return };
        let hosts: BTreeSet<String> = peers.values().flat_map(|peer| peer.hosts.iter().cloned()).collect();
        if hosts.is_empty() {
            return;
        }
        self.peer_hosts_lookup += 1;
        let lookup = self.peer_hosts_lookup;
        let cancel = self.cancel_on_shutdown.clone();
        let results_sender = results_sender.clone();
        let resolver = self.worker_params.wan_resolver().clone();
        tokio::spawn(async move {
            cancel
                .run_until_cancelled(runner::resolve_peer_hosts(resolver, lookup, hosts, results_sender))
                .await
        });
    }

    /// The old connection's requests die with it; a connect still waiting for root's block is the user's next one.
    fn drop_connection_responders(&mut self) {
        self.responders
            .retain(|_, responder| matches!(responder, Responder::Connect(_)));
    }

    /// The connect's own request and the runner's re-assert for reconnects and retries.
    async fn request_lockdown(&mut self, tunnel: crate::killswitch::TunnelAccess, responder: Responder) {
        let request_id = self.next_request_id();
        self.responders.insert(request_id, responder);
        let request = RequestToRoot::KillswitchLockdown { request_id, tunnel };
        let _ = self.outgoing_sender.send(CoreToWorker::RequestToRoot(request)).await;
    }

    /// The app hears a connect was accepted only once root holds the block.
    async fn finish_accepted_connect(
        &mut self,
        pending: Box<PendingConnect>,
        res: Result<(), String>,
        results_sender: &mpsc::Sender<Results>,
    ) {
        let PendingConnect { resp, dest, reply } = *pending;
        if let Err(reason) = res {
            tracing::error!(%reason, destination = %dest, "refusing connect - root could not apply the block");
            let _ = resp.send(Response::Connect(ipc::ConnectResponse::KillswitchFailed { reason }));
            return;
        }
        self.accept_connect(resp, dest, reply, results_sender).await;
    }

    async fn accept_connect(
        &mut self,
        resp: oneshot::Sender<Response>,
        dest: Destination,
        reply: ipc::ConnectResponse,
        results_sender: &mpsc::Sender<Results>,
    ) {
        self.log_quality_at_connect(&dest);
        self.reset_connect_attempt(results_sender).await;
        let _ = resp.send(Response::Connect(reply));
        self.target = Some(dest.connect_id.clone());
        self.target_since = Some(SystemTime::now());
        self.act_on_target(results_sender);
    }

    fn next_request_id(&mut self) -> u64 {
        let id = self.next_request_id;
        self.next_request_id = self.next_request_id.wrapping_add(1);
        id
    }

    pub async fn start(mut self) {
        let (results_sender, mut results_receiver) = mpsc::channel(32);
        self.spawn_initial_runner(&results_sender, Duration::ZERO);
        self.sync_other_vpn_watch(&results_sender);
        let mut probing_tick = time::interval(PROBING_TICK);
        probing_tick.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                // React to an incoming worker events
                event = self.incoming_receiver.recv() => {
                    // Matched here, not in the pattern: the never-ending tick would keep `else` from firing.
                    let Some(event) = event else {
                        tracing::warn!("event receiver closed");
                        break;
                    };
                    if !self.on_event(event, &results_sender).await {
                        break;
                    }
                    self.sync_discovery_holds(&results_sender);
                    self.sync_root_idle_hold().await;
                    self.sync_recent_exits().await;
                    self.sync_exit_quality_log();
                    self.sync_network_probing();
                    self.sync_pix_deposit_hold();
                    self.sync_refuel_reach();
                    self.sync_other_vpn_watch(&results_sender);
                    #[cfg(target_os = "macos")]
                    self.sync_tailnet_watch(&results_sender);
                }

                // React to internal results from spawned runner tasks
                Some(results) = results_receiver.recv() => {
                    if !self.on_results(results, &results_sender).await {
                        break;
                    }
                    self.sync_discovery_holds(&results_sender);
                    self.sync_root_idle_hold().await;
                    self.sync_recent_exits().await;
                    self.sync_exit_quality_log();
                    self.sync_network_probing();
                    self.sync_pix_deposit_hold();
                    self.sync_refuel_reach();
                    self.sync_other_vpn_watch(&results_sender);
                    #[cfg(target_os = "macos")]
                    self.sync_tailnet_watch(&results_sender);
                }

                _ = probing_tick.tick() => self.sync_network_probing(),
            }
        }
    }

    async fn shut_down(&mut self) {
        // The loop ends here, so a live session is summarised and saved now or never.
        self.recent_exits.end_session();
        self.sync_recent_exits().await;
        self.phase = Phase::ShuttingDown;
        // no need to recreate cancellation tokens after shutdown
        self.cancel_on_shutdown.cancel();
        // Dropping the probes detaches their session close before hopr aborts the listeners.
        self.connection_probe.take();
        self.user_probe.take();
        if let Some(hopr) = self.hopr.clone() {
            let shutdown_tracker = TaskTracker::new();
            if let Some(handle) = self.strategy_handle.take() {
                self.strategy_state = None;
                self.pix_pool = None;
                shutdown_tracker.spawn(async move {
                    tracing::debug!("aborting strategy task");
                    handle.abort();
                });
            }
            shutdown_tracker.spawn(async move {
                tracing::debug!("shutting down hopr");
                hopr.shutdown().await;
            });
            shutdown_tracker.close();
            shutdown_tracker.wait().await;
        }
    }

    /// receive an event from the worker main thread
    #[tracing::instrument(skip(self, results_sender), level = "debug")]
    async fn on_event(&mut self, event: WorkerToCore, results_sender: &mpsc::Sender<Results>) -> bool {
        match event {
            WorkerToCore::Shutdown => {
                tracing::debug!("incoming shutdown request");
                self.shut_down().await;
                false
            }

            WorkerToCore::ResponseFromRoot(resp) => {
                tracing::debug!(?resp, "incoming response from root");
                match resp {
                    ResponseFromRoot::KillswitchLockdown { request_id, res } => {
                        self.killswitch_armed |= res.is_ok();
                        // Before the runner wakes: it opens the wg session right after, and that session's deposit must already be held.
                        self.sync_pix_deposit_hold();
                        match self.responders.remove(&request_id) {
                            Some(Responder::Unit(tx)) => {
                                let _ = tx.send(res).map_err(|_| {
                                    tracing::warn!("responder channel closed for killswitch lockdown response");
                                });
                            }
                            Some(Responder::Connect(pending)) => {
                                self.finish_accepted_connect(pending, res, results_sender).await;
                            }
                            _ => tracing::debug!(
                                request_id,
                                ?res,
                                "no responder for killswitch lockdown response (evicted or duplicate)"
                            ),
                        }
                    }
                    ResponseFromRoot::TunnelReady { request_id, res } => {
                        if let Some(Responder::Str(tx)) = self.responders.remove(&request_id) {
                            let _ = tx.send(res).map_err(|_| {
                                tracing::warn!("responder channel closed for tunnel ready response");
                            });
                        } else {
                            tracing::debug!(
                                request_id,
                                ?res,
                                "no responder for tunnel ready response (evicted or duplicate)"
                            );
                        }
                    }
                    ResponseFromRoot::Ping { request_id, res } => {
                        if let Some(Responder::Duration(tx)) = self.responders.remove(&request_id) {
                            let _ = tx.send(res).map_err(|_| {
                                tracing::warn!("responder channel closed for ping response");
                            });
                        } else {
                            tracing::debug!(
                                request_id,
                                ?res,
                                "no responder for ping response (evicted or duplicate)"
                            );
                        }
                    }
                };

                true
            }

            WorkerToCore::AllowTailnet { allowed } => {
                tracing::info!(allowed, "allow tailnet changed");
                self.allow_tailnet = allowed;
                true
            }

            WorkerToCore::Wan(link) => {
                let Some(hopr) = &self.hopr else {
                    return true;
                };
                match hopr.follow_wan(&link) {
                    hopr::WanFollow::InPlace => true,
                    // edgli fixes its egress at start, so only a new worker follows the new one.
                    hopr::WanFollow::NewNode => {
                        tracing::info!(interface = ?link.interface, "WAN egress changed - exiting so root restarts the worker on it");
                        self.shut_down().await;
                        false
                    }
                }
            }

            WorkerToCore::ForceReconnect => {
                let active_conn = match self.phase.clone() {
                    Phase::Connected(conn) => Some(conn),
                    Phase::Connecting(conn) => Some(conn),
                    _ => None,
                };
                if let Some(conn) = active_conn {
                    tracing::info!(%conn, "force reconnect triggered by WAN change");
                    self.reconnecting_since = Some(SystemTime::now());
                    self.reconnect_in_place(conn, false, results_sender).await;
                } else {
                    tracing::debug!(?self.phase, "force reconnect requested but not connected or connecting");
                }
                true
            }

            WorkerToCore::WorkerCommand { cmd, resp } => {
                // Status is polled frequently; keep it at trace to avoid log spam.
                if matches!(&cmd, WorkerCommand::Status) {
                    tracing::trace!(%cmd, "incoming command");
                } else {
                    tracing::debug!(%cmd, "incoming command");
                }
                // The 5 s poll may be stale; the first connect decides on a fresh look.
                if matches!(cmd, WorkerCommand::Connect { .. }) && self.is_before_first_connect() {
                    self.note_other_vpns(foreign_vpn::active_tunnels(wireguard::WG_INTERFACE).await);
                }
                match cmd {
                    WorkerCommand::NerdStats => {
                        tracing::debug!("incoming nerd stats request");
                        let tickets = match &self.ticket_params {
                            Some(watcher) => ticket_stats_status(watcher.current()),
                            None => ipc::TicketStatsStatus::Waiting,
                        };
                        let _ = resp.send(Response::NerdStats(Box::new(self.nerd_stats(tickets))));
                    }

                    WorkerCommand::Status => {
                        let _ = resp.send(Response::Status(Box::new(self.build_status())));
                    }

                    WorkerCommand::Destinations => {
                        let ids = self
                            .config
                            .destinations
                            .connect_ids()
                            .into_iter()
                            .map(Into::into)
                            .collect();
                        let _ = resp.send(Response::Destinations(ids));
                    }

                    WorkerCommand::Connect { .. } if self.is_before_first_connect() && !self.other_vpns.is_empty() => {
                        tracing::info!(interfaces = ?self.other_vpns, "refusing first connect while another VPN is active");
                        let _ = resp.send(Response::Connect(ipc::ConnectResponse::OtherVpnActive {
                            interfaces: self.other_vpns.clone(),
                        }));
                    }

                    WorkerCommand::Connect { destination: token } => {
                        match self.config.destinations.resolve(token.as_str()).cloned() {
                            Ok(dest) => {
                                let is_already_active = match &self.phase {
                                    Phase::Connected(conn) | Phase::Connecting(conn) => {
                                        conn.destination.same_exit(&dest)
                                    }
                                    _ => false,
                                };
                                if is_already_active {
                                    self.reset_connect_attempt(results_sender).await;
                                    let _ = resp.send(Response::Connect(ipc::ConnectResponse::AlreadyConnected {
                                        destination: command::destination(&dest),
                                    }));
                                } else if let Some(rh) = self.route_healths.get(&dest.key()) {
                                    // The reset below abandons any resume, so no slot is ours by the time we connect.
                                    let phase =
                                        rh.phase(self.probes().find(|p| probe_is_current(p, &dest)), OurSlot::NotHeld);
                                    // Only a config change fixes this; a kept verdict can predate an exit upgrade, so the connection's probe re-checks the rest.
                                    if phase == ipc::RouteHealthState::NotAllowed {
                                        tracing::info!(destination = %dest, ?phase, "refusing connect - the exit cannot be used");
                                        let _ = resp.send(Response::Connect(ipc::ConnectResponse::UnableToConnect {
                                            destination: command::destination(&dest),
                                            route_health: phase,
                                        }));
                                    } else {
                                        let reply = match phase {
                                            ipc::RouteHealthState::Ready => ipc::ConnectResponse::Connecting {
                                                destination: command::destination(&dest),
                                            },
                                            route_health => ipc::ConnectResponse::WaitingToConnect {
                                                destination: command::destination(&dest),
                                                route_health,
                                            },
                                        };
                                        // Connect arms, Disconnect disarms: a target means root already holds the block.
                                        let is_armed = self.target.is_some();
                                        if is_armed {
                                            self.accept_connect(resp, dest, reply, results_sender).await;
                                        } else {
                                            let pending = PendingConnect { resp, dest, reply };
                                            let tunnel = crate::killswitch::TunnelAccess::Closed;
                                            self.request_lockdown(tunnel, Responder::Connect(Box::new(pending)))
                                                .await;
                                        }
                                    }
                                } else {
                                    tracing::warn!(key = %dest.key(), "no route health found for destination - this should not happen");
                                    let _ = resp.send(Response::Connect(ipc::ConnectResponse::DestinationNotFound));
                                }
                            }
                            Err(destination::Unresolved::Ambiguous(ids)) => {
                                tracing::info!(%token, ?ids, "connect names one exit reached by several paths");
                                let _ = resp.send(Response::Connect(ipc::ConnectResponse::DestinationAmbiguous {
                                    candidates: ids.into_iter().map(Into::into).collect(),
                                }));
                            }
                            Err(destination::Unresolved::NotFound) => {
                                tracing::info!(%token, "cannot connect to destination - not known");
                                let _ = resp.send(Response::Connect(ipc::ConnectResponse::DestinationNotFound));
                            }
                        }
                    }

                    WorkerCommand::Disconnect => {
                        // Root lifts the killswitch on every disconnect.
                        self.killswitch_armed = false;
                        self.target = None;
                        self.target_since = None;
                        self.reconnecting_since = None;
                        self.connect_retries = None;
                        self.unfunded_retries = None;
                        self.connect_issue = None;
                        self.pix_hold_failures = PixHoldFailures::default();
                        self.abandon_resume(results_sender).await;
                        // A reconnect gap without a resume has no connection left to end it.
                        self.recent_exits.end_session();
                        match self.phase.clone() {
                            Phase::Connected(conn) | Phase::Connecting(conn) => {
                                tracing::info!(current = %conn.destination, "disconnecting");
                                let _ = resp.send(Response::Disconnect(ipc::DisconnectResponse::Disconnecting {
                                    destination: command::destination(&conn.destination),
                                }));
                            }
                            _ => {
                                tracing::debug!("no active connection to disconnect");
                                let _ = resp.send(Response::Disconnect(ipc::DisconnectResponse::NotConnected));
                            }
                        }
                        self.act_on_target(results_sender);
                    }

                    WorkerCommand::Probe { destination: token } => {
                        let response = match self.config.destinations.resolve(token.as_str()).cloned() {
                            Ok(dest) => self.probe_destination(dest, results_sender),
                            Err(destination::Unresolved::Ambiguous(ids)) => ipc::ProbeResponse::DestinationAmbiguous {
                                candidates: ids.into_iter().map(Into::into).collect(),
                            },
                            Err(destination::Unresolved::NotFound) => ipc::ProbeResponse::DestinationNotFound,
                        };
                        let _ = resp.send(Response::Probe(response));
                    }

                    WorkerCommand::QuickProbe { destination: token } => {
                        match self.config.destinations.resolve(token.as_str()).cloned() {
                            Ok(dest) => self.spawn_quick_probe(dest, resp, results_sender),
                            Err(destination::Unresolved::Ambiguous(ids)) => {
                                let _ =
                                    resp.send(Response::QuickProbe(ipc::QuickProbeResponse::DestinationAmbiguous {
                                        candidates: ids.into_iter().map(Into::into).collect(),
                                    }));
                            }
                            Err(destination::Unresolved::NotFound) => {
                                let _ = resp.send(Response::QuickProbe(ipc::QuickProbeResponse::DestinationNotFound));
                            }
                        }
                    }

                    WorkerCommand::Unprobe => {
                        let stopped = self.user_probe.take();
                        if let Some(probe) = &stopped {
                            self.keep_probe_check(probe);
                        }
                        let response = match (stopped, &self.connection_probe) {
                            (Some(probe), _) => {
                                tracing::info!(destination = %probe.destination(), "stopping user probe");
                                ipc::UnprobeResponse::Closing {
                                    destination: command::destination(probe.destination()),
                                }
                            }
                            (None, Some(probe)) => ipc::UnprobeResponse::InUse {
                                destination: command::destination(probe.destination()),
                            },
                            (None, None) => ipc::UnprobeResponse::NotProbing,
                        };
                        let _ = resp.send(Response::Unprobe(response));
                    }

                    WorkerCommand::ProbingBoost => {
                        self.network_probing.boost(Instant::now());
                        let _ = resp.send(Response::ProbingBoost);
                    }

                    WorkerCommand::FundPixPool { amount } => self.spawn_fund_pix_pool(amount, resp),

                    WorkerCommand::Refuel { force } => {
                        let _ = resp.send(Response::Refuel(self.refuel_on_request(force, results_sender)));
                    }

                    WorkerCommand::Balance => {
                        let _ = resp.send(Response::Balance(self.balance_response()));
                    }

                    WorkerCommand::Telemetry => {
                        let res = match hopr::telemetry() {
                            Ok(t) => Some(t),
                            Err(err) => {
                                tracing::error!(?err, "failed to collect hopr telemetry");
                                None
                            }
                        };
                        let _ = resp.send(Response::Telemetry(res));
                    }
                }
                true
            }
        }
    }

    /// Results are events from async runners
    #[tracing::instrument(skip(self, results_sender, results), level = "debug", ret)]
    async fn on_results(&mut self, results: Results, results_sender: &mpsc::Sender<Results>) -> bool {
        tracing::debug!(%results, phase = ?self.phase, "on runner results");
        match results {
            Results::IncentiveOperations { res } => {
                self.on_results_incentive_operations(res, results_sender).await;
            }
            Results::IncentiveOperationsRetry { kind, message } => {
                if let Phase::Initial { issue } = &self.phase {
                    let since = issue.as_ref().map_or_else(SystemTime::now, |issue| issue.since);
                    self.phase = Phase::Initial {
                        issue: Some(ipc::StartupIssue { kind, message, since }),
                    };
                }
            }
            Results::ExitNodesUpdated { nodes } => {
                self.merge_discovered_destinations(nodes, results_sender);
            }
            Results::ExitNodesRetry { error } => {
                tracing::warn!(%error, "exit node discovery failed - retrying");
                self.spawn_exit_node_discovery_runner(results_sender, Duration::from_secs(30));
            }
            Results::TicketParams { res } => match res {
                Ok(watcher) => self.ticket_params = Some(watcher),
                Err(err) => {
                    tracing::warn!(%err, "ticket parameter watch failed - retrying");
                    self.spawn_ticket_params_runner(results_sender, Duration::from_secs(30));
                }
            },
            Results::HoprConstruction(edgli_state) => {
                if let Phase::Starting { safe_module, issue, .. } = &self.phase {
                    // Progress within an attempt isn't recovery; only a started node clears the issue.
                    self.phase = Phase::Starting {
                        safe_module: safe_module.clone(),
                        edgli_init_state: Some(edgli_state),
                        issue: issue.clone(),
                    };
                } else {
                    tracing::warn!(?self.phase, "hopr construction result received in unexpected phase");
                }
            }
            Results::MinimumBalanceRecommendation { res } => match res {
                Ok(rec) => {
                    tracing::info!(?rec, "received minimum balance recommendation");
                    self.minimum_balance_recommendation = Some(rec);
                    self.minimum_balance_recommendation_issue = None;
                    // safe deployment may be waiting on this recommendation
                    self.trigger_deploy_safe(results_sender);
                }
                Err(err) => {
                    tracing::error!(?err, "failed to fetch minimum balance recommendation - retrying");
                    self.minimum_balance_recommendation_issue = Some(startup_issue::failed(
                        self.minimum_balance_recommendation_issue.as_ref(),
                        &err,
                    ));
                    self.spawn_minimum_balance_recommendation_runner(results_sender, Duration::from_secs(10));
                }
            },
            Results::IdealBalanceRecommendation { res } => match res {
                Ok(rec) => {
                    tracing::info!(?rec, "received ideal balance recommendation");
                    self.ideal_balance_recommendation = Some(rec);
                    self.sync_pix_deposit_hold();
                    self.spawn_ideal_balance_recommendation_runner(results_sender, Duration::from_secs(60));
                }
                Err(err) => {
                    tracing::warn!(?err, "failed to fetch ideal balance recommendation - retrying");
                    self.spawn_ideal_balance_recommendation_runner(results_sender, Duration::from_secs(10));
                }
            },
            Results::CapacityAllocations { res } => match res {
                Ok(mut caps) => {
                    let pool_unread = caps.exit_traffic.unread;
                    if pool_unread && let Some(last) = &self.capacity_allocations {
                        // A failed read says nothing of the funds: it must not lift an out-of-data hold.
                        caps.exit_traffic = last.exit_traffic;
                    }
                    let now = Instant::now();
                    let channels = caps.channels();
                    let count = channels.len();
                    let was_settled = self.channel_settle.is_settled(now);
                    self.channel_settle.observe(channels);
                    let settled = self.channel_settle.is_settled(now);
                    if settled && !was_settled {
                        tracing::info!(channels = count, "channel list loaded - publishing balances");
                    }
                    let caps = self.capacity_reconciler.reconcile(caps);
                    tracing::info!(%caps, "received capacity allocations");
                    self.capacity_allocations = Some(caps);
                    if !pool_unread {
                        // An older pool read would take back a top-up this snapshot already shows.
                        self.pix_pool_since_capacity = None;
                    }
                    self.sync_pix_deposit_hold();
                    let next_read = if settled {
                        Duration::from_secs(60)
                    } else {
                        CHANNEL_SETTLE_POLL
                    };
                    self.spawn_capacity_allocations_runner(results_sender, next_read);
                }
                Err(err) => {
                    tracing::warn!(?err, "failed to fetch capacity allocations - retrying");
                    self.spawn_capacity_allocations_runner(results_sender, Duration::from_secs(10));
                }
            },
            Results::Balances { res } => match res {
                Ok(balances) => {
                    tracing::info!(%balances, "received balances from hopr");
                    self.trigger_refuel(balances.node_xdai, results_sender);
                    self.trigger_buy(balances.node_xdai, results_sender);
                    self.balances = Some(balances);
                    self.pix_pool_since_balances = None;
                    // Re-read while the channel list loads, so the first released balances see it.
                    let next_read = if self.channel_settle.is_settled(Instant::now()) {
                        Duration::from_secs(60)
                    } else {
                        CHANNEL_SETTLE_POLL
                    };
                    self.spawn_balances_runner(results_sender, next_read);
                }
                Err(err) => {
                    tracing::error!(?err, "failed to fetch balances from hopr - retrying");
                    self.spawn_balances_runner(results_sender, Duration::from_secs(10));
                }
            },
            Results::PixPoolFunds { res } => {
                match res {
                    Ok(funds) => {
                        self.pix_pool_since_capacity = Some(funds);
                        self.pix_pool_since_balances = Some(funds);
                    }
                    Err(err) => tracing::debug!(%err, "failed to read the PIX pool between balance polls"),
                }
                self.sync_pix_deposit_hold();
                self.spawn_pix_pool_runner(results_sender, PIX_POOL_POLL);
            }

            Results::NodeBalance { epoch, res } if epoch == self.presafe_epoch => {
                self.on_results_node_balance(res, results_sender).await
            }
            Results::NodeBalance { res, .. } => tracing::debug!(?res, "ignoring node balance of a replaced read"),
            Results::QuerySafe { res } => self.on_results_query_safe(res, results_sender).await,
            Results::CachedSafeChecked { chain_safe } => {
                self.on_results_cached_safe_checked(chain_safe, results_sender).await
            }
            Results::DeploySafe { res } => self.on_results_deploy_safe(res, results_sender).await,
            Results::Refuel { safe, attempt, res } => self.on_results_refuel(safe, attempt, res),
            Results::BuyWxhopr { attempt, res, watching } => {
                self.on_results_buy(attempt, res, watching, results_sender)
            }
            Results::BuyPlaced { attempt, order } => self.on_buy_placed(attempt, order, results_sender),
            Results::PreStartBalances { res } => self.on_results_pre_start_balances(res, results_sender),
            Results::PreStartSweep { res } => {
                if let Err(err) = &res {
                    tracing::warn!(%err, "failed to move node wxHOPR to the safe - retrying");
                }
                if let Phase::FundingSafe {
                    sweeping, sweep_issue, ..
                } = &mut self.phase
                {
                    *sweeping = false;
                    *sweep_issue = res.err().map(|err| startup_issue::failed(sweep_issue.as_ref(), &err));
                }
            }

            Results::PersistSafe { res, safe_module } => match res {
                Ok(()) => {
                    tracing::info!("safe module persisted");
                }
                Err(err) => {
                    tracing::error!(?err, "failed to persist safe module - retrying");
                    self.spawn_store_safe(safe_module, results_sender, Duration::from_secs(10));
                }
            },

            Results::Hopr { res } => {
                self.hopr_runner = None;
                self.cancel_cached_safe_check.cancel();
                self.cancel_cached_safe_check = self.cancel_on_shutdown.child_token();
                match res {
                    Ok(hopr) => {
                        tracing::info!("hopr runner started successfully");
                        self.start_retries = None;
                        self.start_issue = None;
                        self.adopt_unchecked_safe_for_refuel(results_sender);
                        self.phase = Phase::HoprSyncing;
                        self.hopr = Some(Arc::new(hopr));
                        if !self.purchase.in_flight() {
                            self.restart_node_wxhopr_sweep(results_sender);
                        }
                        self.try_start_reactor(results_sender).await;
                        self.spawn_strategy_sample_runner(results_sender, Duration::ZERO);
                        self.spawn_wait_for_running(results_sender, Duration::from_secs(1));
                    }
                    Err(err) => {
                        let issue = startup_issue::failed(self.start_issue.as_ref(), &err);
                        self.start_issue = Some(issue.clone());
                        if err.is_final_start_error() {
                            tracing::error!(?err, "hopr runner failed to start - giving up until restart");
                            self.phase = Phase::StartFailed { issue };
                            return true;
                        }
                        // Safety net when the cached safe check never got an answer.
                        tracing::error!(?err, "hopr runner failed to start - re-checking safe on chain");
                        self.set_aside_cached_safe().await;
                        self.check_safe_on_chain(results_sender);
                    }
                }
            }

            // The runner retries indefinitely so res is always Ok; log just in case.
            Results::NodeWxhoprWithdraw { res } => {
                if let Err(err) = res {
                    tracing::error!(?err, "failed to withdraw node wxHOPR to safe");
                }
                // A purchase in flight moves its own wxHOPR; its result restarts the sweep.
                if !self.purchase.in_flight() {
                    self.spawn_node_wxhopr_withdraw_runner(results_sender, NODE_WXHOPR_WITHDRAW_INTERVAL);
                }
            }

            Results::HoprRunning => {
                self.on_hopr_running(results_sender);
            }

            Results::AnnouncedPeers { res } => match res {
                // Never a real network: the last snapshot still places destinations.
                Ok(peers) if peers.is_empty() => {
                    tracing::warn!("fetched no announced peers - keeping the last snapshot");
                }
                Ok(peers) => {
                    let num_hosts = peers.values().filter(|peer| !peer.hosts.is_empty()).count();
                    tracing::info!(num_announced = %peers.len(), num_hosts, "fetched announced peers");
                    let no_answers_yet = HashMap::new();
                    remember_peer_hosts(&mut self.peer_hosts, &peers, no_answers_yet);
                    self.announced_peers = Some(peers);
                    self.spawn_peer_hosts_resolve(results_sender);
                    self.refresh_geo();
                    self.send_peer_ips().await;
                }
                Err(err) => {
                    tracing::warn!(%err, "failed to fetch announced peers");
                }
            },

            Results::PeerHostsResolved { lookup, resolved } => {
                if lookup != self.peer_hosts_lookup {
                    tracing::debug!(lookup, num_resolved = %resolved.len(), "dropping superseded peer host answers");
                    return true;
                }
                if let Some(peers) = &self.announced_peers {
                    tracing::info!(lookup, num_resolved = %resolved.len(), "resolved announced peer hosts");
                    remember_peer_hosts(&mut self.peer_hosts, peers, resolved);
                }
                self.refresh_geo();
                self.send_peer_ips().await;
            }

            Results::Routability { map } => {
                let was_any_routable = self.route_healths.values().any(|rh| rh.is_routable());
                let mut became_routable = false;
                for (key, walked) in map {
                    if let Some(rh) = self.route_healths.get_mut(&key) {
                        match walked {
                            Ok(walk) => became_routable |= rh.apply_walk(walk),
                            Err(err) => rh.with_error(err),
                        }
                    }
                }
                let is_any_routable = self.route_healths.values().any(|rh| rh.is_routable());
                if is_any_routable && !was_any_routable {
                    tracing::info!("exit routable - probing allowed");
                } else if was_any_routable && !is_any_routable {
                    tracing::info!("no exit routable - probing paused");
                }
                if became_routable && self.target.is_some() {
                    self.act_on_target(results_sender);
                }
                let settling = self
                    .route_healths
                    .values()
                    .any(|rh| rh.is_allowed() && !rh.is_routable());
                let target_pending = self.target.is_some() && !matches!(self.phase, Phase::Connected(_));
                // Before the first plan edgli probes at its default, High.
                let level = self
                    .probing_plan
                    .as_ref()
                    .map_or(ipc::ProbingLevel::High, |plan| plan.level);
                let paced = network_probing::walk_interval(level);
                let delay = if settling || target_pending {
                    paced.min(ROUTABILITY_EAGER_INTERVAL)
                } else {
                    paced
                };
                self.spawn_routability_runner(results_sender, delay);
            }

            Results::ConnectionEvent { generation, evt } => {
                tracing::debug!(%evt, "handling connection runner event");
                match self.phase.clone() {
                    _ if generation != self.connection_generation => {
                        tracing::warn!(generation, current = self.connection_generation, %evt, "dropping connection event of a replaced attempt");
                        self.cancel_late_session_deposits(&evt);
                    }
                    Phase::Connecting(mut conn) => match evt {
                        connection::up::Event::Progress(e) => {
                            if self.connect_issue.as_ref().is_some_and(|issue| e.resolves(issue.kind)) {
                                self.connect_issue = None;
                            }
                            if let connection::up::Progress::PaidPseudonymRefused(session) = e.as_ref() {
                                self.cancel_session_deposits([*session]);
                            }
                            conn.connect_progress(*e);
                            self.phase = Phase::Connecting(conn);
                        }
                        connection::up::Event::Setback(e) => {
                            self.note_connect_issue(e.issue(), e.message());
                        }
                    },
                    phase => {
                        tracing::warn!(%evt, ?phase, "received connection event in unexpected phase");
                    }
                }
            }

            Results::DisconnectionEvent { wg_public_key, evt } => {
                tracing::debug!(%wg_public_key, %evt, "handling disconnection runner event");
                if let Some(conn) = self
                    .ongoing_disconnections
                    .iter_mut()
                    .find(|c| c.wg_public_key == wg_public_key)
                {
                    conn.disconnect_evt(evt);
                } else {
                    tracing::warn!(%evt, ?self.phase, "received disconnection event for unknown connection");
                }
                // Not earlier: a probe swap would close the session the down runner still unregisters over.
                if matches!(evt, connection::down::Event::CloseBridge) {
                    self.act_on_target(results_sender);
                }
            }

            Results::ConnectionResult { res } => match (fail_on_pump_exit(res, &self.phase), self.phase.clone()) {
                (Ok(_session), Phase::Connecting(mut conn)) => {
                    tracing::info!(%conn, "connection established successfully");
                    self.reconnecting_since = None;
                    self.connect_retries = None;
                    self.unfunded_retries = None;
                    self.connect_issue = None;
                    conn.connected();
                    self.phase = Phase::Connected(conn.clone());
                    self.recent_exits.remember_connected(conn.destination.key());
                    let route = format!(
                        "{}({})",
                        conn.destination.pretty_print_path(),
                        wire::address(&conn.destination.address).short()
                    );
                    log_output::print_session_established(route.as_str());
                    // A spliced session has no local listener to poll; the pump task
                    // reports its own death via WgPumpExited instead of a monitor.
                    self.spawn_tunnel_ping_probe(results_sender);
                    if conn.surb_target.is_some() {
                        self.spawn_surb_ramp_ticker(results_sender);
                    }
                }
                (Ok(_), phase) => {
                    tracing::warn!(?phase, "unawaited connection established successfully");
                }
                (Err(connection::up::Error::GvpnClient(err)), Phase::Connecting(conn)) if err.is_listener_gone() => {
                    tracing::warn!(error = ?err, %conn, "probe session listener gone during registration - replacing the probe and restarting the attempt");
                    self.note_connect_issue(
                        ipc::ConnectIssueKind::RegistrationFailed { reason: err.failure() },
                        connection::up::root_cause(&err),
                    );
                    // That session is dead for everyone, so the connection gets a fresh probe.
                    self.connection_probe = self.start_probe(&conn.destination, OpenRetries::Unbounded, results_sender);
                    self.reconnect_in_place(conn, true, results_sender).await;
                }
                (Err(err), Phase::Connecting(mut conn)) => {
                    tracing::error!(?err, %conn, "connection failed");
                    // Holds deposits through the retry delay: the failed attempt's session no longer needs paying.
                    self.close_relayer_sidecar(&conn);
                    conn.relayer_sidecar = None;
                    self.phase = Phase::Connecting(conn.clone());
                    let (error, issue) = match &conn.pump_exit {
                        Some(exit) => (
                            format!("wg pump exited: {}", exit.reason),
                            pump_exit_issue(&conn.phase.1),
                        ),
                        None => (err.message(), err.issue()),
                    };
                    // Whatever failed, only funds can fix it.
                    let issue = if self.out_of_data() {
                        ipc::ConnectIssueKind::InsufficientFunds
                    } else {
                        issue
                    };
                    let payment_blocked = matches!(
                        issue,
                        ipc::ConnectIssueKind::PaymentFailed | ipc::ConnectIssueKind::InsufficientFunds
                    );
                    self.note_connect_issue(issue, error);
                    // By identity: a dropped target must still restart the worker, not stick in Connecting.
                    let failed_the_target = self.target.as_deref() == Some(conn.destination.connect_id.as_str());
                    if !failed_the_target {
                        self.reconnecting_since = None;
                        return true;
                    }
                    let mut delay = self
                        .connect_retries
                        .get_or_insert_with(|| CONNECT_RETRY_BACKOFF.build())
                        .next();
                    // A node restart cannot fix payment blockers.
                    if delay.is_none() && payment_blocked {
                        delay = self
                            .unfunded_retries
                            .get_or_insert_with(|| UNFUNDED_RETRY_BACKOFF.build())
                            .next();
                    }
                    let Some(delay) = delay else {
                        tracing::info!(id = %conn.destination.connect_id, "restarting connection worker process due to final connection error");
                        self.reconnecting_since = None;
                        return false;
                    };
                    // Stays Connecting until the retry fires, so act_on_target leaves it alone and a switch cancels the timer.
                    tracing::warn!(id = %conn.destination.connect_id, ?delay, "connection failed - retrying in place");
                    self.spawn_connect_retry(results_sender, delay);
                }
                (Err(err), phase) => {
                    tracing::warn!(%err, ?phase, "connection failed in unexpecting state");
                }
            },

            Results::DisconnectionResult { wg_public_key, res } => {
                match res {
                    Ok(_) => {
                        tracing::info!(%wg_public_key, "disconnected successful");
                        self.pending_unregisters
                            .retain(|p| p.down.wg_public_key != wg_public_key);
                    }
                    Err(err) => {
                        tracing::warn!(?err, %wg_public_key, "disconnect failed - retrying on next connect to this exit");
                        let down = self
                            .ongoing_disconnections
                            .iter()
                            .find(|c| c.wg_public_key == wg_public_key);
                        // A failed retry keeps its first entry, so the TTL counts from the original failure.
                        let already_pending = self
                            .pending_unregisters
                            .iter()
                            .any(|p| p.down.wg_public_key == wg_public_key);
                        if let (Some(down), false) = (down, already_pending) {
                            self.pending_unregisters.push(PendingUnregister {
                                down: down.clone(),
                                since: SystemTime::now(),
                            });
                        }
                    }
                }
                self.ongoing_disconnections.retain(|c| c.wg_public_key != wg_public_key);
                self.act_on_target(results_sender);
            }

            Results::WgPumpExited {
                reason,
                device_lost,
                generation,
            } => match self.phase.clone() {
                _ if generation != self.connection_generation => {
                    tracing::warn!(generation, current = self.connection_generation, %reason, "dropping pump exit of a replaced attempt");
                }
                Phase::Connected(conn) => {
                    tracing::warn!(%conn, %reason, device_lost, "wg pump exited - reconnecting");
                    self.reconnecting_since = Some(SystemTime::now());
                    self.reconnect_in_place(conn, !device_lost, results_sender).await;
                }
                Phase::Connecting(mut conn) => {
                    // The runner reports next; its ConnectionResult fails the attempt on this.
                    tracing::warn!(%conn, %reason, device_lost, "wg pump exited while connecting");
                    conn.pump_exit = Some(connection::up::PumpExit { reason, device_lost });
                    self.phase = Phase::Connecting(conn);
                }
                phase => {
                    tracing::debug!(?phase, %reason, "wg pump exited outside a connection - already torn down");
                }
            },

            Results::TunnelPingResult { rtt } => {
                if let Phase::Connected(mut conn) = self.phase.clone() {
                    let max_rtt = self.config.connection.health_check_intervals.tunnel_ping_max_rtt;
                    let failures = conn.tunnel_ping_result(rtt, max_rtt);
                    self.phase = Phase::Connected(conn.clone());
                    let max = self.config.connection.health_check_intervals.tunnel_ping_max_failures;
                    // The exit's PIX gate swallows in-tunnel pings too; the stall verdict decides during a hold.
                    if failures >= max && !conn.payment_held() && !self.out_of_data() {
                        tracing::warn!(%conn, failures, "tunnel ping exceeded max failures - reconnecting");
                        self.reconnecting_since = Some(SystemTime::now());
                        self.reconnect_in_place(conn, true, results_sender).await;
                    }
                }
            }

            Results::WgStatsSample { sample, generation } => match self.phase.clone() {
                _ if generation != self.connection_generation => {
                    tracing::debug!(
                        generation,
                        current = self.connection_generation,
                        "dropping stats sample of a replaced pump"
                    );
                }
                Phase::Connecting(mut conn) => {
                    self.recent_exits.add_sample(conn.destination.key(), &sample);
                    conn.record_wg_stats(sample);
                    self.phase = Phase::Connecting(conn);
                }
                Phase::Connected(mut conn) => {
                    self.recent_exits.add_sample(conn.destination.key(), &sample);
                    let stall = conn.record_wg_stats(sample);
                    let main_session_id = conn
                        .ping_session
                        .as_ref()
                        .and_then(|(_, session)| session.active_clients.first().cloned());
                    let pix_chunks = self.hopr.as_ref().map(|hopr| hopr.pix_chunks().clone());
                    if let (Some(chunks), Some(id)) = (&pix_chunks, &main_session_id)
                        && conn.inbound_grew_last_sample()
                    {
                        chunks.confirm_if_paid(id);
                    }
                    let awaiting_payment = match (&pix_chunks, &main_session_id) {
                        (Some(chunks), Some(id)) => chunks.awaiting_payment(id),
                        _ => false,
                    };
                    // A scrape per sample, but only during a stall that a payment might explain.
                    let surbs_consumed = match (&pix_chunks, &main_session_id) {
                        (Some(chunks), Some(id)) if awaiting_payment && !stall.is_zero() => chunks.surbs_consumed(id),
                        _ => None,
                    };
                    let (unpaid, has_refused) = match (&pix_chunks, &main_session_id) {
                        (Some(chunks), Some(id)) => chunks.payment_outcome(id),
                        _ => (None, false),
                    };
                    let end_hold_for =
                        self.pix_hold_failures
                            .end_hold_for(&conn.destination.key(), unpaid, has_refused);
                    let verdict =
                        conn.judge_stall(stall, awaiting_payment, surbs_consumed, end_hold_for, SystemTime::now());
                    self.phase = Phase::Connected(conn.clone());
                    let session_id = main_session_id.unwrap_or_default();
                    if verdict == StallVerdict::HoldStarted {
                        self.pix_hold_failures.hold_started();
                    }
                    if matches!(verdict, StallVerdict::HoldStarted | StallVerdict::Held)
                        && let Some(reason) = unpaid
                        && end_hold_for.is_none()
                        && self.pix_hold_failures.note_retained_failure()
                    {
                        tracing::warn!(%conn, %session_id, %reason, "PIX deposit will not be paid - keeping the hold until the exit closes the session");
                    }
                    let reconnects = matches!(
                        verdict,
                        StallVerdict::HoldBroken { .. } | StallVerdict::HoldFailed { .. } | StallVerdict::Reconnect
                    );
                    match verdict {
                        // The tunnel stays up for the killswitch; a reconnect could not be paid for either.
                        _ if reconnects && self.out_of_data() => {
                            tracing::debug!(%conn, ?verdict, "inbound stalled out of data - keeping the tunnel up");
                        }
                        StallVerdict::Fine | StallVerdict::Held => {}
                        StallVerdict::HoldStarted => {
                            tracing::info!(%conn, %session_id, ?stall, ?surbs_consumed, "inbound stalled while the exit awaits PIX payment - holding");
                        }
                        StallVerdict::HoldResumed { held_for } => {
                            self.pix_hold_failures.hold_resumed(conn.destination.key());
                            if let Some(chunks) = &pix_chunks {
                                chunks.confirm(&session_id);
                            }
                            tracing::info!(%conn, %session_id, ?held_for, "inbound resumed after PIX payment hold");
                        }
                        StallVerdict::HoldBroken { held_for } => {
                            tracing::warn!(%conn, %session_id, ?held_for, ?stall, "exit went silent during PIX payment hold - reconnecting");
                            self.reconnecting_since = Some(SystemTime::now());
                            self.reconnect_in_place(conn, true, results_sender).await;
                        }
                        StallVerdict::HoldFailed { held_for, reason } => {
                            self.pix_hold_failures.record_failed(conn.destination.key());
                            tracing::warn!(%conn, %session_id, ?held_for, %reason, "PIX deposit failed during payment hold - reconnecting");
                            self.reconnecting_since = Some(SystemTime::now());
                            self.reconnect_in_place(conn, true, results_sender).await;
                        }
                        StallVerdict::Reconnect => {
                            tracing::warn!(%conn, ?stall, "inbound counters stalled - reconnecting");
                            self.reconnecting_since = Some(SystemTime::now());
                            self.reconnect_in_place(conn, true, results_sender).await;
                        }
                    }
                }
                phase => {
                    tracing::debug!(?phase, "received wg stats sample outside an active connection");
                }
            },

            Results::OtherVpns { res } => {
                // A result racing a Connect must not show other VPNs once a target is set.
                if self.other_vpn_watch.is_none() {
                    return true;
                }
                self.note_other_vpns(res);
            }

            #[cfg(target_os = "macos")]
            Results::TailnetServers { servers } => {
                let is_news = self.tailnet_watch.is_some() && self.tailnet_servers.as_ref() != Some(&servers);
                if is_news {
                    tracing::info!(count = servers.len(), "tailnet control and DERP servers changed");
                    self.tailnet_servers = Some(servers.clone());
                    let request = RequestToRoot::TailnetServers { servers };
                    let _ = self.outgoing_sender.send(CoreToWorker::RequestToRoot(request)).await;
                }
            }

            Results::SurbRampTick => match self.phase.clone() {
                Phase::Connected(mut conn) => {
                    if let Some(configurator) = conn.session_configurator.clone() {
                        conn.advance_surb_ramp(&configurator, SystemTime::now());
                    }
                    self.phase = Phase::Connected(conn);
                }
                phase => {
                    tracing::warn!(?phase, "received surb ramp tick outside a connected phase");
                }
            },

            Results::ConnectionRequestToRoot(respondable_request) => match respondable_request {
                RunnerToRoot::KillswitchLockdown { tunnel, resp } => {
                    // edgli keeps its spawn-time address, so only a new worker follows a move.
                    let resolve_timeout = self.config.blokli.resolve_timeout;
                    if self.worker_params.blokli_moved(resolve_timeout).await {
                        tracing::info!("blokli moved - exiting so root restarts the worker on the new address");
                        self.shut_down().await;
                        return false;
                    }
                    self.request_lockdown(tunnel, Responder::Unit(resp)).await;
                }

                RunnerToRoot::SetupTunnel {
                    interface_address,
                    mtu,
                    dns,
                    resp,
                } => {
                    let request_id = self.next_request_id();
                    self.responders.insert(request_id, Responder::Str(resp));
                    let request = RequestToRoot::SetupTunnel {
                        request_id,
                        interface_address,
                        mtu,
                        dns,
                    };
                    let _ = self.outgoing_sender.send(CoreToWorker::RequestToRoot(request)).await;
                }

                RunnerToRoot::Ping { options, resp } => {
                    let request_id = self.next_request_id();
                    self.responders.insert(request_id, Responder::Duration(resp));
                    let request = RequestToRoot::Ping { request_id, options };
                    let _ = self.outgoing_sender.send(CoreToWorker::RequestToRoot(request)).await;
                }
            },

            Results::Probe { generation, event } => {
                let user_gave_up = matches!(event, probe::Event::OpenGaveUp { .. })
                    && self.user_probe.as_ref().is_some_and(|p| p.generation() == generation);
                if user_gave_up && let probe::Event::OpenGaveUp { error } = &event {
                    if let Some(probe) = self.user_probe.take() {
                        tracing::error!(destination = %probe.destination(), %error, "user probe gave up opening a session - stopping it");
                        self.keep_probe_check(&probe);
                        if let Some(rh) = self.route_healths.get_mut(&probe.key()) {
                            rh.with_error(error.clone());
                        }
                    }
                    return true;
                }
                // Only a give-up queued before a user probe was taken over lands here.
                let connection_gave_up = matches!(event, probe::Event::OpenGaveUp { .. })
                    && self
                        .connection_probe
                        .as_ref()
                        .is_some_and(|p| p.generation() == generation);
                if connection_gave_up {
                    tracing::warn!(
                        generation,
                        "connection's probe gave up before its takeover - reopening it"
                    );
                    if let Some(probe) = self.connection_probe.take() {
                        self.keep_probe_check(&probe);
                    }
                    self.act_on_target(results_sender);
                    return true;
                }
                let Some(probe) = self.probe_mut(|p| p.generation() == generation) else {
                    tracing::debug!(generation, ?event, "dropping event of a replaced probe");
                    return true;
                };
                let key = probe.key();
                let was_ready = probe.ready_session().is_some();
                let reopening = matches!(event, probe::Event::Reopening { .. });
                let failed = matches!(event, probe::Event::OpenFailed { .. } | probe::Event::Failed { .. });
                probe.apply(event);
                let is_ready = probe.ready_session().is_some();
                let failure = probe.last_error().filter(|_| failed).map(str::to_owned);
                let target_waits = self.target_key() == Some(key) && self.checking_exit();
                if let Some(error) = failure
                    && target_waits
                {
                    self.note_connect_issue(ipc::ConnectIssueKind::ExitUnreachable, error);
                }
                if !was_ready && is_ready {
                    if target_waits {
                        self.connect_issue = None;
                    }
                    self.act_on_target(results_sender);
                }
                // A connection still registering holds a bound_host that just died; restart in place so its key and device survive.
                if reopening
                    && let Phase::Connecting(conn) = self.phase.clone()
                    && conn.destination.key() == key
                    && conn.registration.is_none()
                {
                    tracing::warn!(%conn, "probe session broke during registration - restarting the attempt");
                    self.reconnect_in_place(conn, true, results_sender).await;
                }
            }

            Results::RetryReactor => {
                self.try_start_reactor(results_sender).await;
            }

            Results::RetryConnect { generation } => {
                if generation != self.connection_generation {
                    tracing::warn!(generation, current = self.connection_generation, phase = ?self.phase, "dropping connect retry of a replaced attempt");
                    return true;
                }
                match self.phase.clone() {
                    Phase::Connecting(conn) if self.target.as_deref() == Some(conn.destination.connect_id.as_str()) => {
                        let device_lost = conn.pump_exit.as_ref().is_some_and(|exit| exit.device_lost);
                        self.reconnect_in_place(conn, !device_lost, results_sender).await;
                    }
                    phase => {
                        tracing::debug!(?phase, target = ?self.target, "dropping connect retry - target moved on");
                    }
                }
            }

            Results::StrategySampleTick => {
                let sample = self.strategy_state.as_ref().map(|h| h.state());
                self.channel_maintenance.on_sample(sample, SystemTime::now());
                self.spawn_strategy_sample_runner(results_sender, channel_maintenance::SAMPLE_INTERVAL);
            }

            Results::QuickProbe {
                destination,
                outcome,
                session,
            } => {
                // Nobody waits on a quick probe anymore, so a failure would otherwise only show up in `status`.
                if let Err(error) = &outcome {
                    tracing::warn!(%destination, %error, "quick probe failed");
                }
                // Discovery may have moved this exit mid-check, leaving result and session on the old server.
                let moved = probe_is_stale(self.config.destinations.get(&destination.key()), &destination);
                let (outcome, session) = match moved {
                    true => (Err(QUICK_PROBE_MOVED.to_string()), None),
                    false => (outcome, session),
                };
                match self.route_healths.get_mut(&destination.key()) {
                    Some(rh) => rh.apply_quick_probe(&outcome, SystemTime::now()),
                    None => tracing::debug!(%destination, "quick probe finished for a destination that is gone"),
                }
                match self.probe_mut(|p| p.key() == destination.key()) {
                    // `None` tells a waiting probe task to open its own session.
                    Some(probe) => probe.adopt(session),
                    // Nobody wants it; ProbeSession's Drop closes it.
                    None => drop(session),
                }
            }
        };
        return true;
    }

    async fn on_results_incentive_operations(
        &mut self,
        res: Result<Arc<dyn IncentiveOperations>, runner::Error>,
        results_sender: &mpsc::Sender<Results>,
    ) {
        match res {
            Ok(incentive_operations) => {
                tracing::info!("incentive operations handle created successfully");
                self.incentive_operations = Some(incentive_operations);
                self.spawn_minimum_balance_recommendation_runner(results_sender, Duration::ZERO);
                self.determine_next_phase_from_safe_disk_query(results_sender).await;
            }
            Err(err) => {
                // Retrying in place keeps the issue's `since`; a worker restart would reset it.
                tracing::error!(
                    ?err,
                    "failed to create incentive operations handle after all retries - trying again in 10 seconds"
                );
                if let Phase::Initial { issue } = &self.phase {
                    self.phase = Phase::Initial {
                        issue: Some(startup_issue::failed(issue.as_ref(), &err)),
                    };
                }
                self.spawn_initial_runner(results_sender, Duration::from_secs(10));
            }
        }
    }

    async fn on_results_node_balance(
        &mut self,
        res: Result<balance::PreSafe, runner::Error>,
        results_sender: &mpsc::Sender<Results>,
    ) {
        match (res, self.phase.clone()) {
            (
                Ok(presafe),
                Phase::CheckingSafe {
                    node_balance: _,
                    query_safe,
                    deploy_safe_issue,
                    balance_stale: _,
                },
            ) => {
                tracing::info!(%presafe, "on presafe node balance");
                self.phase = Phase::CheckingSafe {
                    node_balance: Querying::Success(presafe.clone()),
                    query_safe,
                    deploy_safe_issue,
                    balance_stale: false,
                };
                // trigger retry - will be canceled if safe deployment starts
                self.spawn_node_balance_runner(results_sender, PRE_SAFE_BALANCE_INTERVAL);
                self.trigger_deploy_safe(results_sender);
            }
            (
                Err(err),
                Phase::CheckingSafe {
                    node_balance: previous_balance,
                    query_safe,
                    deploy_safe_issue,
                    balance_stale,
                },
            ) => {
                tracing::error!(?err, "failed to fetch presafe node balance - retrying");
                self.phase = Phase::CheckingSafe {
                    node_balance: Querying::Error(startup_issue::failed(previous_balance.issue(), &err)),
                    query_safe,
                    deploy_safe_issue,
                    balance_stale,
                };
                self.spawn_node_balance_runner(results_sender, PRE_SAFE_BALANCE_INTERVAL);
            }
            // hopr-lib refuses to start an unfunded node, so the running node's balances tick never comes.
            (res, Phase::Starting { .. } | Phase::HoprSyncing) => {
                match res {
                    Ok(presafe) => {
                        self.trigger_refuel(presafe.node_xdai, results_sender);
                        self.trigger_buy(presafe.node_xdai, results_sender);
                    }
                    Err(err) => tracing::warn!(?err, "failed to read node xDAI while starting - retrying"),
                }
                // Replaced so a stale pre-Safe result cannot start a second chain.
                self.cancel_presafe_queries.cancel();
                self.cancel_presafe_queries = self.cancel_on_shutdown.child_token();
                self.spawn_node_balance_runner(results_sender, Duration::from_secs(60));
            }
            (res, phase) => {
                tracing::warn!(?res, ?phase, "ignoring presafe node balance result in unexpected phase");
            }
        }
    }

    async fn on_results_query_safe(
        &mut self,
        res: Result<Option<SafeModule>, runner::Error>,
        results_sender: &mpsc::Sender<Results>,
    ) {
        match (res, self.phase.clone()) {
            (Ok(Some(safe_module)), Phase::CheckingSafe { .. }) => {
                tracing::info!(?safe_module, "found safe module");
                self.await_start_funds(safe_module, results_sender);
            }
            (
                Ok(None),
                Phase::CheckingSafe {
                    node_balance,
                    query_safe: _,
                    deploy_safe_issue,
                    balance_stale,
                },
            ) => {
                tracing::info!("found no deployed safe module");
                self.phase = Phase::CheckingSafe {
                    node_balance,
                    query_safe: Querying::Success(None),
                    deploy_safe_issue,
                    balance_stale,
                };
                // trigger retry - will be canceled if safe deployment starts
                self.spawn_query_safe_runner(results_sender, Duration::from_secs(10));
                self.trigger_deploy_safe(results_sender);
            }
            (
                Err(err),
                Phase::CheckingSafe {
                    node_balance,
                    query_safe: previous_query,
                    deploy_safe_issue,
                    balance_stale,
                },
            ) => {
                tracing::error!(?err, "failed to query safe module - retrying");
                self.phase = Phase::CheckingSafe {
                    node_balance,
                    query_safe: Querying::Error(startup_issue::failed(previous_query.issue(), &err)),
                    deploy_safe_issue,
                    balance_stale,
                };
                self.spawn_query_safe_runner(results_sender, Duration::from_secs(10));
            }
            (res, phase) => {
                tracing::warn!(?res, ?phase, "ignoring query safe result in unexpected phase");
            }
        }
    }

    async fn on_results_deploy_safe(
        &mut self,
        res: Result<SafeModule, runner::Error>,
        results_sender: &mpsc::Sender<Results>,
    ) {
        match (res, self.phase.clone()) {
            (Ok(safe_module), Phase::DeployingSafe { .. }) => {
                tracing::info!(?safe_module, "deployed safe module");
                self.retry_buy_after_deployment();
                self.await_start_funds(safe_module, results_sender);
            }
            (
                Err(err),
                Phase::DeployingSafe {
                    node_balance,
                    query_safe,
                    previous_issue,
                    ..
                },
            ) => {
                tracing::error!(?err, "failed to deploy safe module - retrying from balance check");
                self.phase = Phase::CheckingSafe {
                    node_balance,
                    query_safe,
                    deploy_safe_issue: Some(startup_issue::failed(previous_issue.as_ref(), &err)),
                    // The deployment only starts on a fresh read.
                    balance_stale: false,
                };
                self.spawn_node_balance_runner(results_sender, Duration::from_secs(10));
                self.spawn_query_safe_runner(results_sender, Duration::from_secs(10));
            }
            (res, phase) => {
                tracing::warn!(?res, ?phase, "ignoring deploy safe result in unexpected phase");
            }
        }
    }

    /// A new node's first announce is paid by the Safe, so a start on an empty one only fails and costs gas.
    fn await_start_funds(&mut self, safe_module: SafeModule, results_sender: &mpsc::Sender<Results>) {
        self.cancel_presafe_queries.cancel();
        self.cancel_presafe_queries = self.cancel_on_shutdown.child_token();
        // An unparsable address fails the node start itself, which reports it.
        let Ok(safe_address) = safe_module.safe_address.parse::<Address>() else {
            self.start_node_on(safe_module, results_sender);
            return;
        };
        self.refuel_safe = Some(safe_address);
        // Kept while the recommendation reset below is fetched again.
        let start_fee_in_hand = matches!(
            self.phase,
            Phase::DeployingSafe {
                start_fee_in_hand: true,
                ..
            }
        );
        // Its fee is zero once the key is bound, which a start that failed after announcing has changed.
        self.minimum_balance_recommendation = None;
        self.spawn_minimum_balance_recommendation_runner(results_sender, Duration::ZERO);
        self.phase = Phase::FundingSafe {
            safe_module,
            balances: Querying::Init,
            sweeping: false,
            sweep_issue: None,
            start_fee_in_hand,
        };
        self.spawn_pre_start_balances_runner(safe_address, results_sender, Duration::ZERO);
    }

    fn start_node_on(&mut self, safe_module: SafeModule, results_sender: &mpsc::Sender<Results>) {
        self.cancel_presafe_queries.cancel();
        self.cancel_presafe_queries = self.cancel_on_shutdown.child_token();
        self.start_hopr_runner(safe_module.clone(), results_sender);
        self.watch_gas_for_refuel(&safe_module, results_sender);
        // Cached only now, so a restart during the wait asks the chain and waits again.
        self.spawn_store_safe(safe_module, results_sender, Duration::ZERO);
    }

    fn on_results_pre_start_balances(
        &mut self,
        res: Result<balance::PreStart, runner::Error>,
        results_sender: &mpsc::Sender<Results>,
    ) {
        let (
            Phase::FundingSafe {
                safe_module,
                balances,
                sweeping,
                sweep_issue,
                start_fee_in_hand,
            },
            Some(safe_address),
        ) = (self.phase.clone(), self.refuel_safe)
        else {
            tracing::warn!(?res, phase = ?self.phase, "ignoring pre-start balances in unexpected phase");
            return;
        };
        match res {
            Ok(pre_start) => {
                tracing::info!(%pre_start, "on pre-start balances");
                let start_fee_in_hand = match self.minimum_balance_recommendation {
                    Some(recommendation) => pre_start.funded().node_wxhopr >= recommendation.fee_to_start,
                    None => start_fee_in_hand,
                };
                self.phase = Phase::FundingSafe {
                    safe_module: safe_module.clone(),
                    balances: Querying::Success(pre_start.clone()),
                    sweeping,
                    sweep_issue,
                    start_fee_in_hand,
                };
                self.fund_safe_or_start(safe_module, safe_address, sweeping, &pre_start, results_sender);
            }
            Err(err) => {
                tracing::error!(?err, "failed to fetch pre-start balances - retrying");
                self.phase = Phase::FundingSafe {
                    safe_module,
                    balances: Querying::Error(startup_issue::failed(balances.issue(), &err)),
                    sweeping,
                    sweep_issue,
                    start_fee_in_hand,
                };
            }
        }
        if matches!(self.phase, Phase::FundingSafe { .. }) {
            self.spawn_pre_start_balances_runner(safe_address, results_sender, PRE_SAFE_BALANCE_INTERVAL);
        }
    }

    fn fund_safe_or_start(
        &mut self,
        safe_module: SafeModule,
        safe_address: Address,
        sweeping: bool,
        pre_start: &balance::PreStart,
        results_sender: &mpsc::Sender<Results>,
    ) {
        let Some(recommendation) = self.minimum_balance_recommendation else {
            tracing::info!("waiting for the key-binding fee before the node start");
            return;
        };
        // Both move the node's funds: their result decides, not a balance read from the middle of them.
        if self.purchase.in_flight() || sweeping {
            return;
        }
        if pre_start.safe_wxhopr >= recommendation.fee_to_start {
            tracing::info!(%pre_start, fee = %recommendation.fee_to_start, "safe covers the key-binding fee - starting node");
            self.start_node_on(safe_module, results_sender);
        } else if !pre_start.node.node_wxhopr.is_zero() {
            tracing::info!(amount = %pre_start.node.node_wxhopr, "moving node wxHOPR to the safe");
            if let Phase::FundingSafe { sweeping, .. } = &mut self.phase {
                *sweeping = true;
            }
            self.spawn_pre_start_sweep_runner(safe_address, pre_start.node.node_wxhopr, results_sender);
        } else {
            self.trigger_buy(pre_start.node.node_xdai, results_sender);
        }
    }

    fn spawn_pre_start_balances_runner(
        &self,
        safe_address: Address,
        results_sender: &mpsc::Sender<Results>,
        delay: Duration,
    ) {
        let cancel = self.cancel_presafe_queries.clone();
        let results_sender = results_sender.clone();
        if let Some(incentive_operations) = self.incentive_operations.clone() {
            tokio::spawn(async move {
                cancel
                    .run_until_cancelled(async move {
                        time::sleep(delay).await;
                        runner::pre_start_balances(incentive_operations, safe_address, results_sender).await
                    })
                    .await
            });
        }
    }

    fn spawn_pre_start_sweep_runner(
        &self,
        safe_address: Address,
        amount: balance::Balance<balance::WxHOPR>,
        results_sender: &mpsc::Sender<Results>,
    ) {
        // Not under the pre-Safe token: its result has to arrive to clear `FundingSafe::sweeping`.
        let cancel = self.cancel_on_shutdown.clone();
        let results_sender = results_sender.clone();
        if let Some(incentive_operations) = self.incentive_operations.clone() {
            tokio::spawn(async move {
                cancel
                    .run_until_cancelled(runner::pre_start_sweep(
                        incentive_operations,
                        safe_address,
                        amount,
                        results_sender,
                    ))
                    .await
            });
        }
    }

    fn on_results_refuel(&mut self, safe: Address, attempt: u64, res: Result<cowswap::Outcome, runner::Error>) {
        if attempt != self.refuel_attempt {
            tracing::debug!(%safe, ?res, "ignoring result of a cancelled refuel attempt");
            return;
        }
        // Its verdict is about another Safe, e.g. a signature the replaced one rejects for good.
        if self.refuel_safe != Some(safe) {
            tracing::warn!(%safe, ?res, "ignoring refuel result for a replaced safe");
            self.refuel = RefuelState::Idle;
            return;
        }
        self.refuel = match res {
            Ok(cowswap::Outcome::Filled { uid }) => {
                tracing::info!(%uid, "refuel order filled - node xDAI topped up");
                // A later drop below the line is a new need, not a retry; the cooldown only throttles failures.
                RefuelState::Idle
            }
            Ok(cowswap::Outcome::AlreadyRefueled) => RefuelState::Idle,
            Err(runner::Error::Refuel(err)) if err.is_permanent() => {
                tracing::error!(%err, %safe, "refuel failed permanently - auto-refuel disabled for this safe until restart");
                self.refuel_disabled_safe = Some(safe);
                RefuelState::Disabled
            }
            Err(err) => {
                tracing::warn!(%err, "refuel failed - next attempt after cooldown");
                RefuelState::CoolingDown(Instant::now())
            }
        };
    }

    fn trigger_refuel(&mut self, node_xdai: balance::Balance<balance::XDai>, results_sender: &mpsc::Sender<Results>) {
        let cfg = &self.config.cowswap.wxhopr2xdai;
        if !cfg.enabled || node_xdai >= cfg.trigger_below {
            return;
        }
        if matches!(self.refuel, RefuelState::InFlight { .. } | RefuelState::Disabled) {
            return;
        }
        if let Some(remaining) = self.refuel.cooldown_remaining(cfg.cooldown, Instant::now()) {
            tracing::info!(%node_xdai, ?remaining, "gas below the refuel line - refuel cooling down after a failed attempt");
            return;
        }
        if !self.refuel_reaches_cow(false) {
            // A node this low may never run, and then no tunnel comes up for the refuel to wait for.
            if matches!(self.phase, Phase::Starting { .. } | Phase::HoprSyncing) && !self.killswitch_armed {
                tracing::warn!(
                    "gas below the refuel line before the first connection - `gnosis_vpn-ctl refuel --force` refuels outside the tunnel"
                );
            } else {
                tracing::info!("gas below the refuel line - refuel waits for the tunnel");
            }
            return;
        }
        let Some(safe_address) = self.refuel_safe else {
            return;
        };
        let interface = self.current_refuel_interface();
        self.refuel = RefuelState::InFlight {
            forced: false,
            interface: interface.clone(),
        };
        self.refuel_attempt += 1;
        tracing::info!(%node_xdai, ?interface, "gas below the refuel line - refueling via cow protocol");
        self.spawn_refuel_runner(safe_address, false, interface, results_sender);
    }

    /// Asked for by hand, so neither the cooldown nor an earlier permanent failure holds it back.
    fn refuel_on_request(&mut self, force: bool, results_sender: &mpsc::Sender<Results>) -> ipc::RefuelResponse {
        if !self.config.cowswap.wxhopr2xdai.enabled {
            return ipc::RefuelResponse::Disabled;
        }
        if matches!(self.refuel, RefuelState::InFlight { .. }) {
            return ipc::RefuelResponse::AlreadyRunning;
        }
        let Some(safe_address) = self.refuel_safe else {
            return ipc::RefuelResponse::NotReady;
        };
        if !self.refuel_reaches_cow(force) {
            return if force {
                ipc::RefuelResponse::KillswitchArmed
            } else {
                ipc::RefuelResponse::NotConnected
            };
        }
        let interface = self.current_refuel_interface();
        self.refuel = RefuelState::InFlight {
            forced: force,
            interface: interface.clone(),
        };
        self.refuel_attempt += 1;
        tracing::info!(force, ?interface, "refueling via cow protocol on request");
        self.spawn_refuel_runner(safe_address, true, interface, results_sender);
        ipc::RefuelResponse::Started
    }

    /// `forced` leaves only the armed killswitch in the way, which blocks the call anyway.
    fn refuel_reaches_cow(&self, forced: bool) -> bool {
        match (&self.phase, forced, self.config.cowswap.wxhopr2xdai.only_when_connected) {
            // Without the device name the call could not be bound to the tunnel.
            (Phase::Connected(conn), ..) => conn.tunnel_interface.is_some(),
            (_, true, _) => !self.killswitch_armed,
            (_, false, true) => false,
            (phase, false, false) => refuel_reaches_cow_directly(phase, self.killswitch_armed, self.target.is_some()),
        }
    }

    fn current_refuel_interface(&self) -> Option<String> {
        refuel_interface(&self.phase, &self.worker_params.wan_resolver().link())
    }

    /// An attempt bound to the tunnel must not outlive it, and a WAN-bound one must not run into a connection.
    fn sync_refuel_reach(&mut self) {
        let RefuelState::InFlight { forced, interface } = &self.refuel else {
            return;
        };
        let reaches_cow = self.refuel_reaches_cow(*forced);
        let same_interface = *interface == self.current_refuel_interface();
        if reaches_cow && same_interface {
            return;
        }
        tracing::info!(
            reaches_cow,
            same_interface,
            "refuel can no longer reach cow as bound - attempt stopped until it can"
        );
        self.cancel_refuel_attempt();
    }

    /// Dropping the attempt abandons only its wait; the next one resumes the open order.
    fn cancel_refuel_attempt(&mut self) {
        if matches!(self.refuel, RefuelState::InFlight { .. }) {
            self.cancel_refuel.cancel();
            self.cancel_refuel = self.cancel_on_shutdown.child_token();
            self.refuel_attempt += 1;
            self.refuel = RefuelState::Idle;
        }
    }

    /// The cached safe check never answered, but the node now runs on that Safe.
    fn adopt_unchecked_safe_for_refuel(&mut self, results_sender: &mpsc::Sender<Results>) {
        if self.refuel_safe_denied {
            return;
        }
        if let (None, Phase::Starting { safe_module, .. }) = (self.refuel_safe, &self.phase) {
            let safe_module = safe_module.clone();
            self.watch_gas_for_refuel(&safe_module, results_sender);
        }
    }

    /// The chain's answer came too late to restart the node on its Safe; the refuel must still not sell from another.
    fn deny_refuel_safe_unless(&mut self, chain_safe: Option<&SafeModule>, results_sender: &mpsc::Sender<Results>) {
        let chain_address: Option<Address> = chain_safe.and_then(|safe| safe.safe_address.parse().ok());
        if self.refuel_safe.is_some() && self.refuel_safe == chain_address {
            return;
        }
        tracing::warn!(refuel_safe = ?self.refuel_safe, ?chain_safe, "safe not confirmed on chain - refuel off until restart");
        self.refuel_safe = None;
        self.refuel_safe_denied = true;
        self.cancel_refuel_attempt();
        self.cancel_buy_attempt(results_sender);
    }

    fn spawn_refuel_runner(
        &self,
        safe_address: Address,
        manual: bool,
        interface: Option<String>,
        results_sender: &mpsc::Sender<Results>,
    ) {
        let cancel = self.cancel_refuel.clone();
        let attempt = self.refuel_attempt;
        let worker_params = self.worker_params.clone();
        let blokli_timeout = self.config.blokli.request_timeout;
        let api_url = self.worker_params.cow_api_url();
        let cfg = if manual {
            self.config.cowswap.manual_refuel_attempt(api_url)
        } else {
            self.config.cowswap.refuel_attempt(api_url)
        };
        let cfg = cowswap::RefuelConfig { interface, ..cfg };
        let results_sender = results_sender.clone();
        tokio::spawn(async move {
            cancel
                .run_until_cancelled(runner::refuel(
                    worker_params,
                    blokli_timeout,
                    cfg,
                    safe_address,
                    attempt,
                    results_sender,
                ))
                .await
        });
    }

    fn stop_node_wxhopr_sweep(&mut self) {
        self.cancel_node_wxhopr.cancel();
        self.cancel_node_wxhopr = self.cancel_on_shutdown.child_token();
    }

    /// Stops the running chain first, so two never run side by side.
    fn restart_node_wxhopr_sweep(&mut self, results_sender: &mpsc::Sender<Results>) {
        self.stop_node_wxhopr_sweep();
        self.spawn_node_wxhopr_withdraw_runner(results_sender, Duration::ZERO);
    }

    fn trigger_deploy_safe(&mut self, results_sender: &mpsc::Sender<Results>) {
        if let Phase::CheckingSafe {
            node_balance: Querying::Success(presafe),
            query_safe: Querying::Success(None),
            deploy_safe_issue,
            balance_stale: false,
        } = self.phase.clone()
        {
            let Some(recommendation) = self.minimum_balance_recommendation else {
                tracing::info!(balance = %presafe, "waiting for minimum balance recommendation before safe deployment");
                return;
            };
            if presafe.node_xdai < recommendation.xdai {
                tracing::warn!(
                    balance = %presafe,
                    required_xdai = %recommendation.xdai,
                    "insufficient xDAI to start safe deployment - waiting for funding"
                );
                // The xDAI of an expired order may be what is missing.
                if self.purchase.watching() {
                    self.trigger_buy(presafe.node_xdai, results_sender);
                }
            } else if self.purchase.in_flight() && !self.purchase.order_placed() {
                // The order shares the node's nonce.
                tracing::debug!(balance = %presafe, "safe deployment waits for the order of the wxHOPR purchase");
            } else if !self.purchase.order_placed() && presafe.node_wxhopr < recommendation.fee_to_start {
                // No Safe before a purchase is under way: the order comes first.
                self.trigger_buy(presafe.node_xdai, results_sender);
            } else {
                self.phase = Phase::DeployingSafe {
                    node_balance: Querying::Success(presafe.clone()),
                    query_safe: Querying::Success(None),
                    previous_issue: deploy_safe_issue,
                    start_fee_in_hand: presafe.node_wxhopr >= recommendation.fee_to_start,
                };
                self.cancel_presafe_queries.cancel();
                self.cancel_presafe_queries = self.cancel_on_shutdown.child_token();
                self.spawn_safe_deployment_runner(&presafe, results_sender);
            }
        }
    }

    fn spawn_initial_runner(&mut self, results_sender: &mpsc::Sender<Results>, delay: Duration) {
        let cancel = self.cancel_on_shutdown.clone();
        let worker_params = self.worker_params.clone();
        let blokli_config = self.config.blokli.clone();
        let results_sender = results_sender.clone();
        tokio::spawn(async move {
            cancel
                .run_until_cancelled(async move {
                    time::sleep(delay).await;
                    runner::create_incentive_operations(&worker_params, blokli_config, results_sender).await;
                })
                .await
        });
    }

    /// Only runs once the node is up, since tracking the registry needs its chain connector — so a
    /// config with no `[destinations]` has none until then. The guard also stops the
    /// `ExitNodesRetry` re-spawn from resurrecting discovery outside that window.
    fn spawn_exit_node_discovery_runner(&self, results_sender: &mpsc::Sender<Results>, delay: Duration) {
        // Bootstrap exits are not registered, and discovered ones must not join them.
        if self.config.mode == ipc::Mode::Bootstrap {
            return;
        }
        let Some(hopr) = self.hopr.clone() else { return };
        let cancel = self.cancel_on_shutdown.clone();
        let worker_params = self.worker_params.clone();
        let blokli_config = self.config.blokli.clone();
        let results_sender = results_sender.clone();
        tokio::spawn(async move {
            cancel
                .run_until_cancelled(async move {
                    time::sleep(delay).await;
                    runner::watch_exit_nodes(&worker_params, blokli_config, hopr, results_sender).await;
                })
                .await
        });
    }

    /// Merges a discovery snapshot in and keeps `route_healths` in step, mirroring `Core::init`.
    fn merge_discovered_destinations(
        &mut self,
        nodes: HashMap<Address, edgli::ExitNodeInfo>,
        results_sender: &mpsc::Sender<Results>,
    ) {
        // Trackers are what is synced, so one kept past its exit is still seen by the next merge.
        let before: HashSet<ExitKey> = self.route_healths.keys().copied().collect();
        let held = self.held_exits();
        let defaults = self.config.default_targets;
        self.config.destinations.merge_discovered(&nodes, defaults, &held);
        self.last_discovery = Some((nodes, held));
        self.refresh_geo();
        let after: HashSet<ExitKey> = self.config.destinations.keys().copied().collect();

        for removed in before.difference(&after) {
            self.route_healths.remove(removed);
        }

        let fresh: Vec<ExitKey> = after.difference(&before).copied().collect();
        for key in &fresh {
            if let Some(dest) = self.config.destinations.get(key) {
                self.route_healths.insert(
                    *key,
                    RouteHealth::new(
                        dest,
                        self.worker_params.allow_insecure(),
                        self.worker_params.allow_experimental(),
                    ),
                );
            }
        }

        // A tracker that just started over needs a graph walk now, not on the lazy tick.
        if !fresh.is_empty() {
            self.spawn_routability_runner(results_sender, Duration::ZERO);
        }
    }

    async fn determine_next_phase_from_safe_disk_query(&mut self, results_sender: &mpsc::Sender<Results>) {
        let res = hopr_config::read_safe(&self.worker_params.network_cache_dir()).await;
        match res {
            Ok(safe_module) => {
                tracing::debug!(?safe_module, "found existing safe module - starting hopr runner");
                // The cache may belong to another network or identity, so the chain gets asked meanwhile.
                self.start_hopr_runner(safe_module, results_sender);
                self.spawn_cached_safe_check_runner(results_sender);
            }
            Err(err) => {
                if matches!(err, hopr_config::Error::NoFile) {
                    tracing::info!("no persisted safe module found - querying incentive operations");
                } else {
                    tracing::warn!(
                        ?err,
                        "error deserializing existing safe module - querying incentive operations"
                    );
                }
                self.check_safe_on_chain(results_sender);
            }
        }
    }

    fn check_safe_on_chain(&mut self, results_sender: &mpsc::Sender<Results>) {
        self.phase = Phase::CheckingSafe {
            node_balance: Querying::Init,
            query_safe: Querying::Init,
            deploy_safe_issue: None,
            balance_stale: false,
        };
        // Released once the node ran; its creation result comes back here via the persisted-safe check.
        if self.incentive_operations.is_none() {
            self.spawn_initial_runner(results_sender, Duration::ZERO);
            return;
        }
        self.spawn_query_safe_runner(results_sender, Duration::ZERO);
        self.spawn_node_balance_runner(results_sender, Duration::ZERO);
    }

    fn spawn_query_safe_runner(&mut self, results_sender: &mpsc::Sender<Results>, delay: Duration) {
        let cancel = self.cancel_presafe_queries.clone();
        let results_sender = results_sender.clone();
        if let Some(incentive_operations) = self.incentive_operations.clone() {
            tokio::spawn(async move {
                cancel
                    .run_until_cancelled(async move {
                        time::sleep(delay).await;
                        runner::query_safe(incentive_operations, results_sender).await
                    })
                    .await
            });
        }
    }

    fn spawn_node_balance_runner(&self, results_sender: &mpsc::Sender<Results>, delay: Duration) {
        let cancel = self.cancel_presafe_queries.clone();
        let epoch = self.presafe_epoch;
        let results_sender = results_sender.clone();
        if let Some(incentive_operations) = self.incentive_operations.clone() {
            tokio::spawn(async move {
                cancel
                    .run_until_cancelled(async move {
                        time::sleep(delay).await;
                        runner::node_balance(incentive_operations, epoch, results_sender).await
                    })
                    .await
            });
        }
    }

    fn spawn_safe_deployment_runner(&self, presafe: &balance::PreSafe, results_sender: &mpsc::Sender<Results>) {
        let cancel = self.cancel_on_shutdown.clone();
        let presafe = presafe.clone();
        let results_sender = results_sender.clone();
        if let Some(incentive_operations) = self.incentive_operations.clone() {
            tokio::spawn(async move {
                cancel
                    .run_until_cancelled(async move {
                        runner::safe_deployment(incentive_operations, presafe, results_sender).await;
                    })
                    .await
            });
        }
    }

    fn spawn_store_safe(&mut self, safe_module: SafeModule, results_sender: &mpsc::Sender<Results>, delay: Duration) {
        let cancel = self.cancel_on_shutdown.clone();
        let network_cache_dir = self.worker_params.network_cache_dir();
        let results_sender = results_sender.clone();
        tokio::spawn(async move {
            cancel
                .run_until_cancelled(async move {
                    time::sleep(delay).await;
                    runner::persist_safe(network_cache_dir, safe_module, results_sender).await;
                })
                .await
        });
    }

    fn spawn_hopr_runner(&mut self, safe_module: SafeModule, results_sender: &mpsc::Sender<Results>, delay: Duration) {
        let cancel = self.cancel_on_shutdown.clone();
        let worker_params = self.worker_params.clone();
        let blokli_config = self.config.blokli.clone();
        let hopr_config_options = self.config.connection.hopr_config();
        let probe_local_addresses = self.config.connection.probe_local_addresses;
        let results_sender = results_sender.clone();
        self.hopr_runner = Some(tokio::spawn(async move {
            cancel
                .run_until_cancelled(async move {
                    time::sleep(delay).await;
                    runner::hopr(
                        worker_params,
                        blokli_config,
                        hopr_config_options,
                        probe_local_addresses,
                        &safe_module,
                        results_sender,
                    )
                    .await;
                })
                .await;
        }));
    }

    fn start_hopr_runner(&mut self, safe_module: SafeModule, results_sender: &mpsc::Sender<Results>) {
        let delay = self.next_start_delay();
        self.phase = Phase::Starting {
            safe_module: safe_module.clone(),
            edgli_init_state: None,
            issue: self.start_issue.clone(),
        };
        // The disk cache may name another identity's Safe; `watch_gas_for_refuel` follows once the chain confirms it.
        self.refuel_safe = None;
        self.refuel_safe_denied = false;
        self.cancel_refuel_attempt();
        self.cancel_buy_attempt(results_sender);
        self.spawn_hopr_runner(safe_module, results_sender, delay);
    }

    /// At once, or after the backoff delay once a start failed.
    fn next_start_delay(&mut self) -> Duration {
        if self.start_issue.is_none() {
            return Duration::ZERO;
        }
        let retries = self.start_retries.get_or_insert_with(|| HOPR_START_BACKOFF.build());
        retries.next().unwrap_or(HOPR_START_MAX_DELAY).min(HOPR_START_MAX_DELAY)
    }

    /// Lets the refuel sell from a Safe the chain confirmed, and watches the gas of the node starting on it.
    fn watch_gas_for_refuel(&mut self, safe_module: &SafeModule, results_sender: &mpsc::Sender<Results>) {
        // An unparsable address fails the node start itself; the pre-Safe poll keeps watching the gas until it runs.
        self.refuel_safe = safe_module.safe_address.parse().ok();
        if matches!(self.refuel, RefuelState::Disabled) && self.refuel_disabled_safe != self.refuel_safe {
            self.refuel = RefuelState::Idle;
        }
        let cowswap = &self.config.cowswap;
        if !cowswap.wxhopr2xdai.enabled {
            tracing::info!("auto-refuel disabled by [cowswap.wxhopr2xdai] enabled = false");
        }
        if cowswap.wxhopr2xdai.enabled || cowswap.xdai2wxhopr.enabled || self.purchase.watching() {
            self.spawn_node_balance_runner(results_sender, Duration::ZERO);
        }
    }

    fn spawn_cached_safe_check_runner(&self, results_sender: &mpsc::Sender<Results>) {
        let cancel = self.cancel_cached_safe_check.clone();
        let results_sender = results_sender.clone();
        if let Some(incentive_operations) = self.incentive_operations.clone() {
            tokio::spawn(async move {
                cancel
                    .run_until_cancelled(runner::check_cached_safe(incentive_operations, results_sender))
                    .await
            });
        }
    }

    /// Returns false when the runner already finished: its result is queued and decides instead.
    async fn abort_hopr_runner(&mut self) -> bool {
        let Some(handle) = self.hopr_runner.take() else {
            return false;
        };
        handle.abort();
        // Transport tasks may outlive this await; a still-open store fails the new start into the regular failure path.
        let outcome = handle.await;
        outcome.is_err_and(|err| err.is_cancelled())
    }

    async fn set_aside_cached_safe(&self) {
        if let Err(err) = hopr_config::set_aside_safe(&self.worker_params.network_cache_dir()).await {
            tracing::warn!(?err, "failed to set aside cached safe module");
        }
    }

    async fn on_results_cached_safe_checked(
        &mut self,
        chain_safe: Option<SafeModule>,
        results_sender: &mpsc::Sender<Results>,
    ) {
        let Phase::Starting {
            safe_module: cached_safe,
            ..
        } = &self.phase
        else {
            tracing::warn!(?chain_safe, phase = ?self.phase, "cached safe check answered in unexpected phase");
            self.deny_refuel_safe_unless(chain_safe.as_ref(), results_sender);
            return;
        };
        let cache_confirmed = chain_safe.as_ref().is_some_and(|chain| chain.matches(cached_safe));
        if cache_confirmed {
            tracing::info!("cached safe module confirmed on chain");
            let cached_safe = cached_safe.clone();
            self.watch_gas_for_refuel(&cached_safe, results_sender);
            return;
        }
        if !self.abort_hopr_runner().await {
            tracing::warn!(
                ?chain_safe,
                "cached safe differs from chain but the hopr runner already finished"
            );
            self.deny_refuel_safe_unless(chain_safe.as_ref(), results_sender);
            return;
        }
        self.set_aside_cached_safe().await;
        match chain_safe {
            Some(chain_safe) => {
                tracing::warn!(
                    ?chain_safe,
                    "cached safe module differs from chain - restarting hopr runner"
                );
                self.start_hopr_runner(chain_safe.clone(), results_sender);
                self.watch_gas_for_refuel(&chain_safe, results_sender);
                self.spawn_store_safe(chain_safe, results_sender, Duration::ZERO);
            }
            None => {
                tracing::warn!("no safe module on chain for cached one - checking safe on chain");
                self.check_safe_on_chain(results_sender);
            }
        }
    }

    fn spawn_minimum_balance_recommendation_runner(&mut self, results_sender: &mpsc::Sender<Results>, delay: Duration) {
        self.cancel_minimum_balance_recommendation.cancel();
        self.cancel_minimum_balance_recommendation = self.cancel_on_shutdown.child_token();
        let cancel = self.cancel_minimum_balance_recommendation.clone();
        let results_sender = results_sender.clone();
        let cfg = self.config.strategy.clone().into();
        let pix_pool = self.config.pix_strategy.pool_top_up();
        let activation_fee_multiplier = self.config.pix_strategy.activation_fee_multiplier;
        if let Some(incentive_operations) = self.incentive_operations.clone() {
            tokio::spawn(async move {
                cancel
                    .run_until_cancelled(async move {
                        time::sleep(delay).await;
                        runner::minimum_balance_recommendation(
                            incentive_operations,
                            cfg,
                            pix_pool,
                            activation_fee_multiplier,
                            results_sender,
                        )
                        .await;
                    })
                    .await
            });
        }
    }

    fn spawn_ticket_params_runner(&self, results_sender: &mpsc::Sender<Results>, delay: Duration) {
        let Some(hopr) = self.hopr.clone() else { return };
        let cancel = self.cancel_on_shutdown.clone();
        let results_sender = results_sender.clone();
        tokio::spawn(async move {
            cancel
                .run_until_cancelled(async move {
                    time::sleep(delay).await;
                    runner::watch_ticket_params(hopr, results_sender).await;
                })
                .await
        });
    }

    fn spawn_ideal_balance_recommendation_runner(&self, results_sender: &mpsc::Sender<Results>, delay: Duration) {
        if let Some(hopr) = self.hopr.clone() {
            let cancel = self.cancel_on_shutdown.clone();
            let cfg = self.config.strategy.clone().into();
            let pix_top_up = self.config.pix_strategy.pool_top_up();
            let activation_fee_multiplier = self.config.pix_strategy.activation_fee_multiplier;
            let pix_min_available = self.config.pix_strategy.pool_min_available();
            let results_sender = results_sender.clone();
            tokio::spawn(async move {
                cancel
                    .run_until_cancelled(async move {
                        time::sleep(delay).await;
                        runner::ideal_balance_recommendation(
                            hopr,
                            cfg,
                            pix_top_up,
                            activation_fee_multiplier,
                            pix_min_available,
                            results_sender,
                        )
                        .await;
                    })
                    .await
            });
        }
    }

    fn spawn_capacity_allocations_runner(&self, results_sender: &mpsc::Sender<Results>, delay: Duration) {
        if let Some(hopr) = self.hopr.clone() {
            let pix_pool = self.pix_pool.clone();
            let price_per_byte = self.config.pix_strategy.price_per_byte;
            let cancel = self.cancel_on_shutdown.clone();
            let results_sender = results_sender.clone();
            tokio::spawn(async move {
                cancel
                    .run_until_cancelled(async move {
                        time::sleep(delay).await;
                        runner::capacity_allocations(hopr, pix_pool, price_per_byte, results_sender).await;
                    })
                    .await
            });
        }
    }

    fn spawn_balances_runner(&self, results_sender: &mpsc::Sender<Results>, delay: Duration) {
        if let Some(hopr) = self.hopr.clone() {
            let pix_pool = self.pix_pool.clone();
            let cancel = self.cancel_balances.clone();
            let results_sender = results_sender.clone();
            tokio::spawn(async move {
                cancel
                    .run_until_cancelled(async move {
                        time::sleep(delay).await;
                        runner::balances(hopr, pix_pool, results_sender).await;
                    })
                    .await
            });
        }
    }

    fn spawn_pix_pool_runner(&self, results_sender: &mpsc::Sender<Results>, delay: Duration) {
        if let Some(pool) = self.pix_pool.clone() {
            let cancel = self.cancel_on_shutdown.clone();
            let results_sender = results_sender.clone();
            tokio::spawn(async move {
                cancel
                    .run_until_cancelled(async move {
                        time::sleep(delay).await;
                        runner::pix_pool_funds(pool, results_sender).await;
                    })
                    .await
            });
        }
    }

    /// The last snapshots with a later PIX pool drop applied; cached snapshots stay untouched, so an older one can't undo it.
    fn balance_response(&self) -> ipc::BalanceResponse {
        let (Some(hopr), Some(balances)) = (&self.hopr, &self.balances) else {
            return ipc::BalanceResponse::Unavailable {
                reason: "balance data not yet available".to_string(),
            };
        };
        if !self.channel_settle.is_settled(Instant::now()) {
            return ipc::BalanceResponse::Unavailable {
                reason: "channel list still loading".to_string(),
            };
        }
        let mut balances = balances.clone();
        if let Some(funds) = self.pix_pool_since_balances {
            // Only drops: a top-up raises the pool before the Safe read shows it leaving.
            balances.pix_pool_wxhopr = balances
                .pix_pool_wxhopr
                .map(|pool| if funds < pool { funds } else { pool });
        }
        let allocs = self.fresh_capacity_allocations();
        let funding_status = match (&self.ideal_balance_recommendation, &allocs) {
            (Some(ideal), Some(allocs)) => balance::to_funding_status(
                *ideal,
                allocs,
                balances.node_xdai,
                balances.safe_wxhopr,
                balances.pix_reserved.unwrap_or_default(),
            )
            .inspect_err(|err| tracing::error!(%err, "no funding status"))
            .ok(),
            _ => None,
        };
        ipc::BalanceResponse::Available(Box::new(command::balances(
            &hopr.info(),
            &balances,
            &self.config.destinations,
            allocs.as_ref(),
            self.ideal_balance_recommendation,
            funding_status,
        )))
    }

    /// The last capacity snapshot with a later PIX pool drop applied.
    fn fresh_capacity_allocations(&self) -> Option<balance::CapacityAllocations> {
        let allocs = self.capacity_allocations.as_ref()?;
        Some(match self.pix_pool_since_capacity {
            Some(funds) => self.capacity_reconciler.with_pix_pool(allocs, funds),
            None => allocs.clone(),
        })
    }

    /// No wxHOPR left that buys data; never while a figure is still unknown.
    fn out_of_data(&self) -> bool {
        if !self.channel_settle.is_settled(Instant::now()) {
            return false;
        }
        let kept = self
            .ideal_balance_recommendation
            .and_then(|ideal| ideal.kept_from_data().ok());
        match (kept, self.fresh_capacity_allocations()) {
            (Some(kept), Some(allocs)) => {
                !allocs.exit_traffic.unread
                    && !allocs.exit_traffic.price_per_byte.is_zero()
                    && allocs.available_bytes_at_pix_price(kept) == 0
            }
            _ => false,
        }
    }

    fn spawn_node_wxhopr_withdraw_runner(&self, results_sender: &mpsc::Sender<Results>, delay: Duration) {
        if let Some(hopr) = self.hopr.clone() {
            let worker_params = self.worker_params.clone();
            let blokli_config = self.config.blokli.clone();
            let cancel = self.cancel_node_wxhopr.clone();
            let results_sender = results_sender.clone();
            tokio::spawn(async move {
                cancel
                    .run_until_cancelled(async move {
                        time::sleep(delay).await;
                        runner::node_wxhopr_withdraw(worker_params, blokli_config, hopr, results_sender).await;
                    })
                    .await
            });
        }
    }

    fn spawn_wait_for_running(&mut self, results_sender: &mpsc::Sender<Results>, delay: Duration) {
        if let Some(hopr) = self.hopr.clone() {
            let cancel = self.cancel_on_shutdown.clone();
            let results_sender = results_sender.clone();
            tokio::spawn(async move {
                cancel
                    .run_until_cancelled(async move {
                        time::sleep(delay).await;
                        runner::wait_for_running(hopr, results_sender).await;
                    })
                    .await
            });
        }
    }

    fn start_announced_peers_loop(&mut self, results_sender: &mpsc::Sender<Results>) {
        if self.announced_peers_loop_running {
            return;
        }
        let Some(hopr) = self.hopr.clone() else { return };
        let cancel = self.cancel_on_shutdown.clone();
        let results_sender = results_sender.clone();
        self.announced_peers_loop_running = true;
        tokio::spawn(async move {
            cancel
                .run_until_cancelled(runner::announced_peers_loop(hopr, results_sender))
                .await
        });
    }

    /// Walks the graph for the destinations as configured right now; a pending walk is replaced.
    fn spawn_routability_runner(&mut self, results_sender: &mpsc::Sender<Results>, delay: Duration) {
        let Some(hopr) = self.hopr.clone() else { return };
        self.cancel_routability.cancel();
        self.cancel_routability = self.cancel_on_shutdown.child_token();
        let cancel = self.cancel_routability.clone();
        let targets: Vec<(ExitKey, Address, HopRouting)> = self
            .config
            .destinations
            .iter()
            .map(|(key, dest)| (*key, dest.address, dest.routing))
            .collect();
        let results_sender = results_sender.clone();
        tokio::spawn(async move {
            cancel
                .run_until_cancelled(async move {
                    time::sleep(probe::jitter(delay)).await;
                    runner::routability(hopr, targets, results_sender).await;
                })
                .await
        });
    }

    /// Answers `probe <id>`: the connection's exit is already probed, any other exit becomes the one user probe.
    fn probe_destination(&mut self, dest: Destination, results_sender: &mpsc::Sender<Results>) -> ipc::ProbeResponse {
        if self.hopr.is_none() {
            return ipc::ProbeResponse::NotReady;
        }
        let Some(rh) = self.route_healths.get(&dest.key()) else {
            return ipc::ProbeResponse::DestinationNotFound;
        };
        // Without a walked path every session open fails path selection; the app re-asks until one exists.
        if !rh.is_routable() {
            return ipc::ProbeResponse::UnableToProbe {
                destination: command::destination(&dest),
                route_health: rh.phase(None, OurSlot::NotHeld),
            };
        }
        let is_connection_exit = self.connection_probe.as_ref().is_some_and(|p| p.key() == dest.key());
        let is_current_user_probe = self.user_probe.as_ref().is_some_and(|p| probe_is_current(p, &dest));
        if is_connection_exit || is_current_user_probe {
            return ipc::ProbeResponse::AlreadyProbing {
                destination: command::destination(&dest),
            };
        }
        let previous = self.user_probe.take();
        if let Some(previous) = &previous {
            self.keep_probe_check(previous);
        }
        self.user_probe = self.start_probe(&dest, OpenRetries::Bounded, results_sender);
        match previous {
            Some(previous) => ipc::ProbeResponse::Replaced {
                destination: command::destination(&dest),
                previous: command::destination(previous.destination()),
            },
            None => ipc::ProbeResponse::Probing {
                destination: command::destination(&dest),
            },
        }
    }

    /// Shielding waits for a chain transaction, so it answers from its own task.
    fn spawn_fund_pix_pool(&mut self, amount: ipc::Balance<ipc::WxHopr>, resp: oneshot::Sender<Response>) {
        let Some(pool) = self.pix_pool.clone() else {
            let _ = resp.send(Response::FundPixPool(ipc::FundPixPoolResponse::NotReady));
            return;
        };
        // a ctl retry after its 30 s timeout must not shield the amount twice
        let is_funding = self.pix_funding.as_ref().is_some_and(|task| !task.is_finished());
        if is_funding {
            tracing::info!(%amount, "refused PIX pool funding while one is running");
            let _ = resp.send(Response::FundPixPool(ipc::FundPixPoolResponse::AlreadyFunding));
            return;
        }
        let cancel = self.cancel_on_shutdown.clone();
        let task = tokio::spawn(async move {
            let funding = cancel.run_until_cancelled(pool.fund(wire::from_wxhopr(amount))).await;
            let response = match funding {
                Some(Ok(())) => {
                    tracing::info!(%amount, "funded the PIX pool");
                    ipc::FundPixPoolResponse::Funded { amount }
                }
                // a shield already submitted may still land
                None => {
                    tracing::warn!(%amount, "PIX pool funding interrupted by shutdown");
                    ipc::FundPixPoolResponse::Failed {
                        reason: "service shut down while shielding".to_string(),
                    }
                }
                Some(Err(err)) => {
                    tracing::error!(%err, %amount, "failed to fund the PIX pool");
                    ipc::FundPixPoolResponse::Failed {
                        reason: err.to_string(),
                    }
                }
            };
            let _ = resp.send(Response::FundPixPool(response));
        });
        self.pix_funding = Some(task);
    }

    /// Starts `quickprobe <id>` and answers right away; the result lands in the destination's route health.
    fn spawn_quick_probe(
        &mut self,
        dest: Destination,
        resp: oneshot::Sender<Response>,
        results_sender: &mpsc::Sender<Results>,
    ) {
        let Some(hopr) = self.hopr.clone() else {
            let _ = resp.send(Response::QuickProbe(ipc::QuickProbeResponse::NotReady));
            return;
        };
        let is_probed = self.probes().any(|p| p.key() == dest.key());
        let Some(route_health) = self.route_healths.get_mut(&dest.key()) else {
            tracing::warn!(key = %dest.key(), "no route health found for destination - this should not happen");
            let _ = resp.send(Response::QuickProbe(ipc::QuickProbeResponse::DestinationNotFound));
            return;
        };
        if !route_health.is_routable() {
            let state = route_health.phase(None, OurSlot::NotHeld);
            let _ = resp.send(Response::QuickProbe(ipc::QuickProbeResponse::UnableToProbe {
                destination: command::destination(&dest),
                route_health: state,
            }));
            return;
        }
        // The long-lived probe already reports on this exit; a second session would only add load.
        if is_probed {
            let _ = resp.send(Response::QuickProbe(ipc::QuickProbeResponse::AlreadyProbing {
                destination: command::destination(&dest),
            }));
            return;
        }
        if !route_health.start_quick_probe(SystemTime::now()) {
            let _ = resp.send(Response::QuickProbe(ipc::QuickProbeResponse::AlreadyChecking {
                destination: command::destination(&dest),
            }));
            return;
        }
        let _ = resp.send(Response::QuickProbe(ipc::QuickProbeResponse::Checking {
            destination: command::destination(&dest),
        }));

        let options = self.config.connection.clone();
        let cancel = self.cancel_on_shutdown.clone();
        let sender = results_sender.clone();
        tokio::spawn(async move {
            let result = cancel
                .run_until_cancelled(probe::quick_probe(hopr, dest.clone(), options))
                .await;
            let Some((outcome, session)) = result else {
                tracing::debug!(destination = %dest, "quick probe cancelled by shutdown");
                return;
            };
            let _ = sender
                .send(Results::QuickProbe {
                    destination: Box::new(dest),
                    outcome,
                    session,
                })
                .await;
        });
    }

    /// The exit the current target resolves to, once discovery knows it.
    fn target_key(&self) -> Option<ExitKey> {
        let target = self.target.as_ref()?;
        self.config.destinations.by_connect_id(target).map(Destination::key)
    }

    /// A target without a runner yet is still checking its exit: waiting on its route or its probe.
    fn checking_exit(&self) -> bool {
        if !matches!(self.phase, Phase::HoprRunning) {
            return false;
        }
        let Some(dest) = self
            .target
            .as_deref()
            .and_then(|id| self.config.destinations.by_connect_id(id))
        else {
            return false;
        };
        self.route_healths.get(&dest.key()).is_some_and(|rh| {
            connect_step(rh, self.connection_probe.as_ref(), dest, self.our_slot(dest)) != ConnectStep::Refuse
        })
    }

    /// Starts probing `dest`; a quick check in flight for this exit hands over its session.
    fn start_probe(
        &mut self,
        dest: &Destination,
        open_retries: OpenRetries,
        results_sender: &mpsc::Sender<Results>,
    ) -> Option<Probe> {
        let hopr = self.hopr.clone()?;
        self.probe_generation += 1;
        let start = probe::Start {
            open_retries,
            adopt_quick_session: self
                .route_healths
                .get(&dest.key())
                .is_some_and(RouteHealth::is_quick_probing),
        };
        tracing::info!(
            destination = %dest,
            generation = self.probe_generation,
            adopting = start.adopt_quick_session,
            ?open_retries,
            "starting probe"
        );
        Some(Probe::start(
            dest,
            self.probe_generation,
            hopr,
            self.config.connection.clone(),
            &self.cancel_on_shutdown,
            results_sender,
            start,
        ))
    }

    /// Root holds the idle countdown for a target on its own; a user probe it only learns from us.
    async fn sync_root_idle_hold(&mut self) {
        let held = self.user_probe.is_some();
        if held == self.root_idle_hold {
            return;
        }
        self.root_idle_hold = held;
        let request = RequestToRoot::IdleHold { held };
        let _ = self.outgoing_sender.send(CoreToWorker::RequestToRoot(request)).await;
    }

    /// Hopr skips the close once the next attempt has replaced this side-car.
    fn close_relayer_sidecar(&self, conn: &connection::up::Up) {
        let (Some(hopr), Some(sidecar)) = (self.hopr.clone(), conn.relayer_sidecar.clone()) else {
            return;
        };
        tokio::spawn(async move { hopr.close_relayer_sidecar(&sidecar).await });
    }

    /// A closed session's deposit would only hold up the next one and pay an SSA the exit has retired.
    fn cancel_session_deposits(&self, sessions: impl IntoIterator<Item = HoprPseudonym>) {
        let Some(pool) = &self.pix_pool else { return };
        for session in sessions {
            pool.cancel_session_deposits(session);
            if let Some(hopr) = &self.hopr {
                hopr.pix_chunks().cancel_session(session.as_ref());
            }
        }
    }

    /// Out of data nothing is paid and no channel changes.
    fn sync_pix_deposit_hold(&self) {
        if let Some(pool) = &self.pix_pool {
            let out_of_data = self.out_of_data();
            pool.hold_deposits(pix_deposits_held(&self.phase, self.killswitch_armed, out_of_data));
            pool.freeze_channels(out_of_data);
        }
    }

    fn probe_mut(&mut self, matches: impl Fn(&Probe) -> bool) -> Option<&mut Probe> {
        if self.connection_probe.as_ref().is_some_and(&matches) {
            return self.connection_probe.as_mut();
        }
        self.user_probe.as_mut().filter(|p| matches(p))
    }

    fn probes(&self) -> impl Iterator<Item = &Probe> {
        self.connection_probe.iter().chain(&self.user_probe)
    }

    /// Discovery may rename an exit under a running probe; status joins probes to exits by the current id.
    fn probe_view(&self, probe: &Probe) -> ipc::ProbeView {
        let mut view = probe.view();
        if let Some(dest) = self.config.destinations.get(&probe.key()) {
            view.destination = dest.connect_id.as_str().into();
        }
        view
    }

    /// Exits in use: discovery must not remove, re-point or rename them until they are released.
    fn held_exits(&self) -> HashSet<ExitKey> {
        let connection = match &self.phase {
            Phase::Connecting(conn) | Phase::Connected(conn) => Some(conn.destination.key()),
            _ => None,
        };
        let unregistering = self.ongoing_disconnections.iter().map(|d| d.destination.key());
        // An accepted connect sets the target only once root blocked, so until then its exit lives here.
        let awaiting_root = self.responders.values().filter_map(|responder| match responder {
            Responder::Connect(pending) => Some(pending.dest.key()),
            _ => None,
        });
        self.probes()
            .map(Probe::key)
            .chain(self.target_key())
            .chain(connection)
            .chain(unregistering)
            .chain(awaiting_root)
            .collect()
    }

    /// Blokli may not report again for long, so a released exit catches up on the last snapshot right away.
    fn sync_discovery_holds(&mut self, results_sender: &mpsc::Sender<Results>) {
        let Some((_, held_at_merge)) = &self.last_discovery else {
            return;
        };
        let released = held_at_merge.difference(&self.held_exits()).next().is_some();
        if !released {
            return;
        }
        if let Some((nodes, _)) = self.last_discovery.take() {
            self.merge_discovered_destinations(nodes, results_sender);
        }
    }

    /// The exit counts our registration as a taken slot, while connecting, connected and resuming.
    fn our_slot(&self, dest: &Destination) -> OurSlot {
        let ours_here =
            matches!(&self.phase, Phase::Connecting(conn) | Phase::Connected(conn) if conn.destination.same_exit(dest));
        let resumes_here = self.resume.as_ref().is_some_and(|r| r.destination.same_exit(dest));
        if ours_here || resumes_here {
            return OurSlot::Held;
        }
        OurSlot::NotHeld
    }

    /// An ending probe's checks outlive it as the exit's quick-probe result, so status keeps showing them.
    fn keep_probe_check(&mut self, probe: &Probe) {
        let Some(rh) = self.route_healths.get_mut(&probe.key()) else {
            return;
        };
        let phase = probe.phase(OurSlot::NotHeld);
        if let ipc::RouteHealthState::CheckFailed { error } = phase {
            rh.keep_probe_failure(error, SystemTime::now());
            return;
        }
        if let Some(check) = probe.last_check() {
            rh.keep_probe_check(check);
            return;
        }
        // An exit without our API also fails the versioned checks, so its verdict never comes with a complete check.
        if let ipc::RouteHealthState::Incompatible { offered } = phase {
            let offered: Vec<String> = offered.iter().map(ToString::to_string).collect();
            let error = format!("exit offers no API version of ours ({})", offered.join(", "));
            rh.keep_probe_failure(error, SystemTime::now());
        }
    }

    /// The probe session belonging to `conn`'s exit, ready or not.
    fn probe_session_for(&self, conn: &connection::up::Up) -> Option<&SessionClientMetadata> {
        self.connection_probe
            .as_ref()
            .filter(|p| p.key() == conn.destination.key())
            .and_then(Probe::any_session)
    }

    /// Keeps the target's exit probed: takes over a user probe of it, reopens a gone or (without a connection over it) moved one.
    fn ensure_connection_probe(&mut self, dest: &Destination, results_sender: &mpsc::Sender<Results>) {
        // A connection to another exit degraded its probe on disconnect; this one belonged to a target that never connected.
        if let Some(probe) = self.connection_probe.take_if(|p| p.key() != dest.key()) {
            self.keep_probe_check(&probe);
        }
        if self.connection_probe.is_none() {
            self.connection_probe = self.user_probe.take_if(|p| p.key() == dest.key());
            if let Some(probe) = &self.connection_probe {
                probe.keep_reopening();
            }
        }
        let bridging = matches!(self.phase, Phase::Connecting(_) | Phase::Connected(_));
        let usable = self
            .connection_probe
            .as_ref()
            .is_some_and(|p| bridging || probe_is_current(p, dest));
        if usable {
            return;
        }
        // Without a walked path every session open fails path selection; a route result re-runs this.
        let routable = self
            .route_healths
            .get(&dest.key())
            .is_some_and(RouteHealth::is_routable);
        if !routable {
            return;
        }
        if let Some(stale) = self.connection_probe.take() {
            self.keep_probe_check(&stale);
        }
        tracing::info!(destination = %dest, "opening the connection's probe");
        self.connection_probe = self.start_probe(dest, OpenRetries::Unbounded, results_sender);
    }

    fn spawn_connection_runner(
        &mut self,
        destination: Destination,
        bridge_session: SessionClientMetadata,
        results_sender: &mpsc::Sender<Results>,
    ) {
        self.pix_hold_failures.move_to(destination.key());
        // A user-initiated switch already abandoned it; this only guards the invariant.
        let mut resume = self.resume.take();
        if let Some(stale) = resume.take_if(|r| !r.destination.same_exit(&destination)) {
            tracing::warn!(resume = %stale, %destination, "dropping a resume kept for another exit");
            self.cancel_session_deposits(stale.paid_pseudonym);
            self.spawn_unregister_retry(&stale.into(), results_sender);
        }
        self.retry_pending_unregisters(&destination, results_sender);
        if let Some(hopr) = self.hopr.clone() {
            let cancel = self.cancel_connection.clone();
            let mut conn = connection::up::Up::new(destination.clone());
            // Seeded so a disconnect before the runner reports its key still unregisters and tears down.
            if let Some(resume) = &resume {
                conn.wireguard = Some(resume.wireguard.clone());
                conn.unoffered_paid_pseudonym = resume.paid_pseudonym;
            }
            let config_connection = self.config.connection.clone();
            let config_wireguard = self.config.wireguard.clone();
            let prev_conn = connection::up::runner::PreviousConnection { resume };
            let spec = connection::up::runner::ConnectionSpec {
                destination: conn.destination.clone(),
                options: config_connection,
                wg_config: config_wireguard,
                bridge_session,
            };
            let pump_lifecycle = connection::up::runner::PumpLifecycle {
                cancel: self.cancel_connection.clone(),
                tasks: self.wg_pump_tasks.clone(),
                generation: self.connection_generation,
            };
            let runner = connection::up::runner::Runner::new(spec, hopr.clone(), prev_conn, pump_lifecycle);
            let results_sender = results_sender.clone();
            self.phase = Phase::Connecting(conn);
            tokio::spawn(async move {
                cancel
                    .run_until_cancelled(async move {
                        runner.start(results_sender).await;
                    })
                    .await;
            });
        }
    }

    /// Re-runs the failed disconnects of this exit; entries leave only on success or past the server's GC window.
    fn retry_pending_unregisters(&mut self, destination: &Destination, results_sender: &mpsc::Sender<Results>) {
        let now = SystemTime::now();
        let still_registered =
            |p: &PendingUnregister| now.duration_since(p.since).unwrap_or_default() < PENDING_UNREGISTER_TTL;
        self.pending_unregisters.retain(still_registered);
        let retries: Vec<connection::down::Down> = self
            .pending_unregisters
            .iter()
            .filter(|p| p.down.destination.same_exit(destination))
            .map(|p| p.down.clone())
            .collect();
        for down in retries {
            let already_running = self
                .ongoing_disconnections
                .iter()
                .any(|c| c.wg_public_key == down.wg_public_key);
            if already_running {
                continue;
            }
            tracing::info!(%down, "retrying failed disconnect");
            self.spawn_unregister_retry(&down, results_sender);
        }
    }

    /// Like spawn_disconnection_runner without the tunnel teardown - the retry has no live tunnel.
    fn spawn_unregister_retry(&mut self, disconn: &connection::down::Down, results_sender: &mpsc::Sender<Results>) {
        if let Some(hopr) = self.hopr.clone() {
            let cancel = self.cancel_on_shutdown.clone();
            let config_connection = self.config.connection.clone();
            let runner = connection::down::runner::Runner::new(disconn.clone(), hopr, config_connection, None);
            let results_sender = results_sender.clone();
            self.ongoing_disconnections.push(disconn.clone());
            tokio::spawn(async move {
                cancel
                    .run_until_cancelled(async move {
                        runner.start(results_sender).await;
                    })
                    .await;
            });
        }
    }

    fn spawn_disconnection_runner(
        &mut self,
        disconn: &connection::down::Down,
        pump_tasks: TaskTracker,
        reuse: Option<probe::ProbeSession>,
        results_sender: &mpsc::Sender<Results>,
    ) {
        if let Some(hopr) = self.hopr.clone() {
            let cancel = self.cancel_on_shutdown.clone();
            let config_connection = self.config.connection.clone();
            let runner = connection::down::runner::Runner::new(disconn.clone(), hopr, config_connection, reuse);
            let results_sender = results_sender.clone();
            self.ongoing_disconnections.push(disconn.clone());
            let outgoing_sender = self.outgoing_sender.clone();
            tokio::spawn(async move {
                wait_for_pump_stop(pump_tasks).await;
                // this is a oneshot command and we do not wait for any result
                let _ = outgoing_sender
                    .send(CoreToWorker::RequestToRoot(RequestToRoot::TearDownWg))
                    .await;
                cancel
                    .run_until_cancelled(async move {
                        runner.start(results_sender).await;
                    })
                    .await;
            });
        }
    }

    fn spawn_surb_ramp_ticker(&self, results_sender: &mpsc::Sender<Results>) {
        let ramp = self.config.connection.surb_balancing.ramp;
        let cancel = self.cancel_connection.clone();
        let results_sender = results_sender.clone();
        tokio::spawn(async move {
            cancel
                .run_until_cancelled(async move {
                    runner::surb_ramp_loop(ramp, results_sender).await;
                })
                .await
        });
    }

    fn spawn_tunnel_ping_probe(&self, results_sender: &mpsc::Sender<Results>) {
        let interval = self.config.connection.health_check_intervals.tunnel_ping;
        let cancel = self.cancel_connection.clone();
        let results_sender = results_sender.clone();
        tokio::spawn(async move {
            cancel
                .run_until_cancelled(async move {
                    runner::tunnel_ping_loop(interval, results_sender).await;
                })
                .await
        });
    }

    fn nerd_stats(&self, tickets: ipc::TicketStatsStatus) -> ipc::NerdStats {
        let telemetry = scrape_telemetry();
        let strategies = self
            .strategy_state
            .as_ref()
            .map(|h| command::strategy_stats(telemetry.as_deref().unwrap_or_default(), h.state()));
        let probing = self.probing_plan.as_ref().map(|plan| self.probing_view(plan));
        let pix = self
            .main_session_id()
            .and_then(|id| self.main_session_pix(id, telemetry.as_deref().unwrap_or_default()))
            .map(|stats| stats.counters);
        match &self.phase {
            Phase::Connecting(conn) => {
                let bridge = self.probe_session_for(conn);
                let conn = command::conn_stats(conn, self.node_address, telemetry.as_deref(), bridge, pix);
                ipc::NerdStats::Connecting {
                    tickets,
                    strategies,
                    probing,
                    conn,
                }
            }
            Phase::Connected(conn) => {
                let bridge = self.probe_session_for(conn);
                let conn = command::conn_stats(conn, self.node_address, telemetry.as_deref(), bridge, pix);
                ipc::NerdStats::Connected {
                    tickets,
                    strategies,
                    probing,
                    conn,
                }
            }
            _ => ipc::NerdStats::NoInfo {
                tickets,
                strategies,
                probing,
            },
        }
    }

    /// Snapshot of everything `Command::Status` reports.
    fn build_status(&self) -> ipc::Status {
        let runmode = match self.phase.clone() {
            Phase::Initial { issue } => RunMode::Init { issue },
            Phase::CheckingSafe {
                node_balance,
                query_safe,
                deploy_safe_issue,
                ..
            } => {
                let balance = match node_balance {
                    Querying::Success(ref b) => Some(b.clone()),
                    _ => None,
                };
                let issue = startup_issue::longest([
                    node_balance.issue(),
                    query_safe.issue(),
                    deploy_safe_issue.as_ref(),
                    self.purchase.issue(),
                    self.minimum_balance_recommendation_issue.as_ref(),
                    self.start_issue.as_ref(),
                ]);
                command::preparing_safe(self.node_address, &balance, issue, self.minimum_balance_recommendation)
            }
            Phase::DeployingSafe {
                start_fee_in_hand: true,
                ..
            } => command::deploying_safe(self.node_address),
            // The fill is still due, so the funding screen stays through the deployment.
            Phase::DeployingSafe {
                node_balance,
                previous_issue,
                ..
            } => {
                let balance = match node_balance {
                    Querying::Success(b) => Some(b),
                    _ => None,
                };
                let issue = startup_issue::longest([previous_issue.as_ref(), self.purchase.issue()]);
                command::preparing_safe(self.node_address, &balance, issue, self.minimum_balance_recommendation)
            }
            Phase::FundingSafe {
                balances,
                sweep_issue,
                start_fee_in_hand,
                ..
            } => {
                let funded = match &balances {
                    Querying::Success(pre_start) => Some(pre_start.funded()),
                    _ => None,
                };
                let issue = startup_issue::longest([
                    balances.issue(),
                    sweep_issue.as_ref(),
                    self.purchase.issue(),
                    self.minimum_balance_recommendation_issue.as_ref(),
                    self.start_issue.as_ref(),
                ]);
                if start_fee_in_hand {
                    command::warmup(None, None, issue)
                } else {
                    command::preparing_safe(self.node_address, &funded, issue, self.minimum_balance_recommendation)
                }
            }
            Phase::Starting {
                edgli_init_state,
                issue,
                ..
            } => command::warmup(edgli_init_state, None, issue),
            Phase::StartFailed { issue } => RunMode::Warmup {
                stage: ipc::WarmupStage::Failed,
                issue: Some(issue),
            },
            Phase::HoprSyncing => command::warmup(None, self.hopr.as_ref().map(|h| h.status()), None),
            Phase::HoprRunning | Phase::Connecting(_) | Phase::Connected(_) => {
                let funding_status = match (
                    &self.ideal_balance_recommendation,
                    &self.capacity_allocations,
                    &self.balances,
                ) {
                    (Some(ideal), Some(allocs), Some(bals)) => balance::to_funding_status(
                        *ideal,
                        allocs,
                        bals.node_xdai,
                        bals.safe_wxhopr,
                        bals.pix_reserved.unwrap_or_default(),
                    )
                    .inspect_err(|err| tracing::error!(%err, "no funding status"))
                    .ok(),
                    _ => None,
                };
                command::running(
                    self.hopr.as_ref().map(|h| h.status()),
                    funding_status,
                    self.channel_maintenance.health(),
                )
            }
            Phase::ShuttingDown => RunMode::Shutdown,
        };

        let reconnect_at = self.config.connection.health_check_intervals.tunnel_ping_max_failures;
        // no scrape without a main session
        let pix = self
            .main_session_id()
            .and_then(|id| self.main_session_pix(id, &scrape_telemetry().unwrap_or_default()))
            .map(|stats| stats.chunk);
        let checking_exit_since = self.target_since.filter(|_| self.checking_exit());
        let connection = connection_view(
            &self.phase,
            self.reconnecting_since,
            self.target.as_deref(),
            checking_exit_since,
            reconnect_at,
            self.connect_issue.clone(),
            pix,
        );
        let disconnecting = self
            .ongoing_disconnections
            .iter()
            .map(|d| ipc::Disconnecting {
                destination: d.destination.connect_id.as_str().into(),
                since: d.phase.0,
                phase: d.phase.1.clone(),
            })
            .collect();
        let mut qualities: HashMap<ExitKey, ipc::ExitQuality> = self
            .exit_qualities(SystemTime::now())
            .into_iter()
            .map(|(key, _, quality)| (key, quality))
            .collect();
        // One ranking for every reader: scored exits best first, then the rest by id.
        let mut vals = self.config.destinations.values().collect::<Vec<&Destination>>();
        vals.sort_by(|a, b| {
            let score_a = qualities.get(&a.key()).map(|q| q.score);
            let score_b = qualities.get(&b.key()).map(|q| q.score);
            score_b.cmp(&score_a).then_with(|| a.connect_id.cmp(&b.connect_id))
        });
        let destinations = vals
            .into_iter()
            .map(|v| ipc::DestinationStatus {
                destination: v.into(),
                route_health: self.route_healths.get(&v.key()).map(|rh| {
                    rh.view(
                        self.probes().find(|p| probe_is_current(p, v)),
                        self.our_slot(v),
                        qualities.remove(&v.key()),
                    )
                }),
            })
            .collect();
        ipc::Status {
            run_mode: runmode,
            destinations,
            target: self.target.as_deref().map(Into::into),
            connection,
            disconnecting,
            probes: self.probes().map(|p| self.probe_view(p)).collect(),
            pix_chunk_bytes: self.hopr.as_ref().map(|h| h.pix_chunk_bytes()),
            pix_price_per_byte: wire::wxhopr(self.config.pix_strategy.price_per_byte),
            recent: self
                .recent_exits
                .keys()
                .iter()
                .filter_map(|key| self.destination_id(key))
                .collect(),
            mode: self.config.mode,
            bootstrap_available: self.config.bootstrap.is_some(),
            other_vpns: self.other_vpns.clone(),
            // Root fills in the policy it holds.
            killswitch: ipc::KillswitchStatus::default(),
        }
    }

    /// Our killswitch is off and nothing of ours is up, so any tunnel found belongs to another VPN.
    fn is_before_first_connect(&self) -> bool {
        self.target.is_none() && !self.killswitch_armed && self.ongoing_disconnections.is_empty()
    }

    fn note_other_vpns(&mut self, res: Result<Vec<foreign_vpn::ForeignTunnel>, foreign_vpn::Error>) {
        let allow_tailnet = self.allow_tailnet;
        let refusing = |tunnel: &foreign_vpn::ForeignTunnel| !(tunnel.is_tailnet && allow_tailnet);
        let res = res.map(|tunnels| {
            let refusing: Vec<String> = tunnels.into_iter().filter(refusing).map(|tunnel| tunnel.name).collect();
            refusing
        });
        match res {
            Ok(interfaces) if interfaces != self.other_vpns => {
                tracing::info!(?interfaces, "other VPN tunnels changed");
                self.other_vpns = interfaces;
            }
            Ok(_) => (),
            Err(error) => tracing::warn!(%error, "cannot check for other VPN tunnels"),
        }
    }

    /// Root passes tailscaled's servers only next to an up tunnel, so they are read only while connecting or connected.
    #[cfg(target_os = "macos")]
    fn sync_tailnet_watch(&mut self, results_sender: &mpsc::Sender<Results>) {
        let is_connection = matches!(self.phase, Phase::Connecting(_) | Phase::Connected(_));
        let should_watch = self.allow_tailnet && is_connection;
        if should_watch == self.tailnet_watch.is_some() {
            return;
        }
        if let Some(cancel) = self.tailnet_watch.take() {
            cancel.cancel();
            return;
        }
        let cancel = self.cancel_on_shutdown.child_token();
        self.tailnet_watch = Some(cancel.clone());
        // Root may hold a set from an earlier watch; the first read is always sent.
        self.tailnet_servers = None;
        let resolver = self.worker_params.wan_resolver().clone();
        let results_sender = results_sender.clone();
        tokio::spawn(async move {
            cancel
                .run_until_cancelled(runner::tailnet_servers_loop(resolver, results_sender))
                .await;
        });
    }

    /// Only a first connect checks for other VPNs: once a target is set, the killswitch must never wait on them.
    fn sync_other_vpn_watch(&mut self, results_sender: &mpsc::Sender<Results>) {
        let should_watch = self.is_before_first_connect();
        if should_watch == self.other_vpn_watch.is_some() {
            return;
        }
        if let Some(cancel) = self.other_vpn_watch.take() {
            cancel.cancel();
            self.other_vpns.clear();
            return;
        }
        let cancel = self.cancel_on_shutdown.child_token();
        self.other_vpn_watch = Some(cancel.clone());
        let results_sender = results_sender.clone();
        tokio::spawn(async move {
            cancel
                .run_until_cancelled(runner::other_vpns_loop(results_sender))
                .await;
        });
    }

    fn probing_view(&self, plan: &Plan) -> ipc::ProbingView {
        ipc::ProbingView {
            level: plan.level,
            reason: plan.reason.clone(),
            focus: plan.focus.iter().filter_map(|key| self.destination_id(key)).collect(),
        }
    }

    /// A key that discovery no longer reports has no connect id, so it is left out.
    fn destination_id(&self, key: &ExitKey) -> Option<ipc::DestinationId> {
        self.config.destinations.get(key).map(|d| d.connect_id.as_str().into())
    }

    /// Re-decides network probing and hands the plan to edgli.
    fn sync_network_probing(&mut self) {
        let Some(hopr) = self.hopr.clone() else {
            return;
        };
        let now = Instant::now();
        let plan = match Plan::from_override(self.config.probing) {
            Some(plan) => plan,
            None => {
                let inputs = self.probing_inputs();
                self.network_probing.decide(&inputs, now)
            }
        };
        // edgli ignores an unchanged level or focus, and re-applying retries exits whose key was unresolvable.
        let exits: Vec<Address> = plan.focus.iter().map(|key| key.address).collect();
        hopr.apply_probing(plan.level, &exits);
        let previous = self.probing_plan.replace(plan.clone());
        let level_changed = previous.as_ref().is_none_or(|p| p.level != plan.level);
        let focus_changed = previous.as_ref().is_none_or(|p| p.focus != plan.focus);
        let focus: Vec<String> = plan.focus.iter().map(ToString::to_string).collect();
        // The focus rotates every 5 min; only a level change is worth an info line.
        if level_changed {
            let degraded = matches!(&self.phase, Phase::Connected(conn) if conn.is_degraded());
            tracing::info!(level = %plan.level, reason = %plan.reason, degraded, ?focus, "network probing applied");
        } else if focus_changed {
            tracing::debug!(level = %plan.level, reason = %plan.reason, ?focus, "network probing focus moved");
        }
    }

    fn probing_inputs(&self) -> network_probing::Inputs {
        let activity = match &self.phase {
            Phase::Connecting(conn) => Activity::Connecting(conn.destination.key()),
            Phase::Connected(conn) if conn.is_degraded() => Activity::Degraded(conn.destination.key()),
            Phase::Connected(conn) => Activity::Connected(conn.destination.key()),
            // A connect or reconnect waiting on its route or probe needs fresh scores as much as a running attempt.
            Phase::HoprRunning if self.checking_exit() => match self.target_key() {
                Some(key) => Activity::Connecting(key),
                None => Activity::Idle,
            },
            _ => Activity::Idle,
        };
        let selectable = self
            .route_healths
            .iter()
            .filter(|(_, health)| network_probing::is_selectable(health))
            .map(|(key, _)| *key)
            .collect();
        let wall_now = SystemTime::now();
        let any_ready = self
            .route_healths
            .values()
            .any(|health| network_probing::is_ready(health, wall_now));
        network_probing::Inputs {
            activity,
            selectable,
            any_ready,
            // The user probe is the exit the user looks at; the connection's own exit is out of focus anyway.
            probed: self
                .user_probe
                .as_ref()
                .or(self.connection_probe.as_ref())
                .map(Probe::key),
            recent: self.recent_exits.keys(),
        }
    }

    /// Scores of the configured exits in a phase that can still connect, best first.
    fn exit_qualities(&self, now: SystemTime) -> Vec<(ExitKey, QualityInputs, ipc::ExitQuality)> {
        let mut scored: Vec<_> = self
            .config
            .destinations
            .values()
            .filter_map(|dest| {
                let rh = self.route_healths.get(&dest.key())?;
                let probe = self.probes().find(|p| probe_is_current(p, dest));
                let our_slot = self.our_slot(dest);
                if !rh.phase(probe, our_slot).has_quality() {
                    return None;
                }
                let last_session = self.recent_exits.last_session(dest.key());
                let inputs = rh.quality_inputs(&self.config.exit_quality, probe, our_slot, last_session, now)?;
                let quality = exit_quality::score(&self.config.exit_quality, &inputs);
                Some((dest, inputs, quality))
            })
            .collect();
        // Ties by id, as in status, so a connect-time rank matches the list.
        scored.sort_by(|(a, _, quality_a), (b, _, quality_b)| {
            quality_b
                .score
                .cmp(&quality_a.score)
                .then_with(|| a.connect_id.cmp(&b.connect_id))
        });
        scored
            .into_iter()
            .map(|(dest, inputs, quality)| (dest.key(), inputs, quality))
            .collect()
    }

    /// Debug lines only on change, so a field log shows each score's inputs without one line per status.
    fn sync_exit_quality_log(&mut self) {
        let scored = self.exit_qualities(SystemTime::now());
        let mut logged = HashMap::with_capacity(scored.len());
        for (key, inputs, quality) in scored {
            if exit_quality::is_logged_change(self.logged_qualities.get(&key), &quality) {
                exit_quality::log_changed(&key, &inputs, &quality);
            }
            logged.insert(key, quality);
        }
        self.logged_qualities = logged;
    }

    fn log_quality_at_connect(&self, dest: &Destination) {
        let scored = self.exit_qualities(SystemTime::now());
        let Some(rank) = scored.iter().position(|(key, _, _)| *key == dest.key()) else {
            tracing::info!(exit = %dest.key(), "exit quality at connect - not scored in its current phase");
            return;
        };
        let (key, inputs, quality) = &scored[rank];
        let best_other = scored
            .iter()
            .find(|(other, _, _)| other != key)
            .map(|(_, _, q)| q.score);
        exit_quality::log_at_connect(key, inputs, quality, rank + 1, scored.len(), best_other);
    }

    /// Saved after the event that changed it; a connect is recorded on Connected, so failed attempts stay out.
    async fn sync_recent_exits(&mut self) {
        if !self.recent_exits.is_unsaved() {
            return;
        }
        let dir = self.worker_params.network_data_dir();
        if let Err(error) = self.recent_exits.save(&dir).await {
            tracing::warn!(dir = %dir.display(), %error, "cannot save recent exits");
        }
    }

    fn note_connect_issue(&mut self, kind: ipc::ConnectIssueKind, message: String) {
        self.connect_issue = Some(next_connect_issue(self.connect_issue.take(), kind, message));
    }

    /// The ping session becomes the main one, so it is the session that pays the exit.
    fn main_session_id(&self) -> Option<&str> {
        let conn = match &self.phase {
            Phase::Connecting(conn) | Phase::Connected(conn) => conn,
            _ => return None,
        };
        let (_, session) = conn.ping_session.as_ref()?;
        session.active_clients.first().map(String::as_str)
    }

    fn main_session_pix(&self, session_id: &str, telemetry: &str) -> Option<hopr::pix_chunks::SessionPix> {
        let hopr = self.hopr.as_ref()?;
        let price_per_byte = self.config.pix_strategy.price_per_byte;
        Some(hopr.pix_chunks().stats(session_id, price_per_byte, telemetry))
    }

    #[tracing::instrument(skip(self, results_sender), level = "debug", ret)]
    fn act_on_target(&mut self, results_sender: &mpsc::Sender<Results>) {
        tracing::debug!(target = ?self.target, phase = ?self.phase, "acting on target destination");
        // Only an absent target means disconnect; an unresolved one still waits for discovery.
        let Some(target) = self.target.clone() else {
            match self.phase.clone() {
                Phase::Connected(conn) => {
                    tracing::info!(current = %conn.destination, "disconnecting from destination");
                    self.disconnect_from_connection(&conn, results_sender);
                }
                Phase::Connecting(conn) => {
                    tracing::info!(current = %conn.destination, "disconnecting from ongoing connection attempt");
                    self.disconnect_from_connection(&conn, results_sender);
                }
                _ => {}
            }
            // A connection degraded its probe on disconnect; one still here belonged to a target that never connected.
            if let Some(probe) = self.connection_probe.take() {
                self.keep_probe_check(&probe);
            }
            return;
        };
        let Some(dest) = self.config.destinations.by_connect_id(&target).cloned() else {
            tracing::debug!(%target, "target destination not known yet - waiting for discovery");
            return;
        };

        match self.phase.clone() {
            // Connecting from ready
            Phase::HoprRunning => {
                self.ensure_connection_probe(&dest, results_sender);
                let Some(rh) = self.route_healths.get(&dest.key()) else {
                    tracing::warn!(destination = %dest, "refusing connection: destination has no route health tracker");
                    return;
                };
                match connect_step(rh, self.connection_probe.as_ref(), &dest, self.our_slot(&dest)) {
                    ConnectStep::Refuse => {
                        tracing::error!(destination = %dest, route_health = ?rh.phase(None, OurSlot::NotHeld), "refusing connection because of route health");
                    }
                    ConnectStep::WaitRoutable => {
                        tracing::warn!(destination = %dest, route_health = ?rh.phase(None, OurSlot::NotHeld), "waiting for a route before connecting");
                    }
                    ConnectStep::WaitProbe => {
                        tracing::debug!(destination = %dest, "waiting for the probe's initial checks before connecting");
                    }
                    ConnectStep::Connect(bridge_session) => {
                        tracing::info!(destination = %dest, "establishing connection to new destination");
                        self.spawn_connection_runner(dest.clone(), bridge_session, results_sender);
                    }
                }
            }
            // Connecting to different destination while already connected
            Phase::Connected(conn) if !dest.same_exit(&conn.destination) => {
                tracing::info!(current = %conn.destination, new = %dest, "connecting to different destination while connected");
                self.disconnect_from_connection(&conn, results_sender);
            }
            // Connecting to different destination while already connecting
            Phase::Connecting(conn) if !dest.same_exit(&conn.destination) => {
                tracing::info!(current = %conn.destination, new = %dest, "connecting to different destination while already connecting");
                self.disconnect_from_connection(&conn, results_sender);
            }
            // A reconnect in place may have lost the probe; it keeps one while bridging, even on moved endpoints.
            Phase::Connected(_) | Phase::Connecting(_) => self.ensure_connection_probe(&dest, results_sender),
            // No action needed
            _ => {}
        }
    }

    fn disconnect_from_connection(&mut self, conn: &connection::up::Up, results_sender: &mpsc::Sender<Results>) {
        self.recent_exits.end_session();
        self.close_relayer_sidecar(conn);
        self.cancel_session_deposits(closed_sessions(conn, None));
        self.cancel_connection.cancel();
        self.connect_retries = None;
        self.unfunded_retries = None;
        self.connect_issue = None;
        self.connection_generation += 1;
        self.cancel_connection = self.cancel_on_shutdown.child_token();
        let pump_tasks = std::mem::replace(&mut self.wg_pump_tasks, TaskTracker::new());
        self.drop_connection_responders();
        self.phase = Phase::HoprRunning;
        // The unregister is the probe's last exchange, so it stops checking and hands its session over.
        let degraded = self.connection_probe.take_if(|p| p.key() == conn.destination.key());
        if let Some(probe) = &degraded {
            self.keep_probe_check(probe);
        }
        let reuse = degraded.and_then(Probe::degrade);
        if let Ok(disconn) = conn.try_into() {
            self.spawn_disconnection_runner(&disconn, pump_tasks, reuse, results_sender);
        } else {
            // connection did not even generate a wg pub key - so we can immediately try to connect again
            self.act_on_target(results_sender);
        }
    }

    /// Every reconnect we trigger ourselves keeps key and registration; only the user rotates them.
    async fn reconnect_in_place(
        &mut self,
        conn: connection::up::Up,
        keep_device: bool,
        results_sender: &mpsc::Sender<Results>,
    ) {
        // Hold before the side-car closes: the pump-stop wait below runs before the event loop syncs the hold.
        self.phase = Phase::HoprRunning;
        self.sync_pix_deposit_hold();
        self.close_relayer_sidecar(&conn);
        self.recent_exits.restart_pump();
        let resume = connection::up::Resume::try_from(&conn).map(|mut resume| {
            resume.paid_pseudonym = self.paid_pseudonym(&conn).or(conn.unoffered_paid_pseudonym);
            resume
        });
        let carried_over = resume.as_ref().ok().and_then(|resume| resume.paid_pseudonym);
        self.cancel_session_deposits(closed_sessions(&conn, carried_over));
        self.cancel_connection.cancel();
        self.connection_generation += 1;
        self.cancel_connection = self.cancel_on_shutdown.child_token();
        let pump_tasks = std::mem::replace(&mut self.wg_pump_tasks, TaskTracker::new());
        self.drop_connection_responders();

        // A pump still holding the TUN fd would compete with the next one for packets on a reused device.
        let pump_stopped = wait_for_pump_stop(pump_tasks).await;
        if !keep_device || !pump_stopped {
            // Awaited so root sees it before the next runner's SetupTunnel.
            let _ = self
                .outgoing_sender
                .send(CoreToWorker::RequestToRoot(RequestToRoot::TearDownWg))
                .await;
        }

        match resume {
            Ok(resume) => {
                tracing::info!(%resume, keep_device, "reconnecting in place");
                self.resume = Some(resume);
            }
            Err(reason) => tracing::debug!(reason, "reconnecting with a fresh key"),
        }
        self.act_on_target(results_sender);
    }

    fn paid_pseudonym(&self, conn: &connection::up::Up) -> Option<HoprPseudonym> {
        let pix_chunks = self.hopr.as_ref()?.pix_chunks();
        main_session(conn).filter(|session| pix_chunks.has_paid(session.as_ref()))
    }

    /// Teardown ran before this session was known, so it missed its deposits.
    fn cancel_late_session_deposits(&self, evt: &connection::up::Event) {
        let connection::up::Event::Progress(progress) = evt else {
            return;
        };
        let connection::up::Progress::MainSessionOpen(session) = progress.as_ref() else {
            return;
        };
        let Some(late_session) = session_pseudonym(session) else {
            return;
        };
        if self.kept_sessions().contains(&late_session) {
            return;
        }
        self.cancel_session_deposits([late_session]);
    }

    /// The spawn moves the resume's pseudonym onto the next attempt, so both places count.
    fn kept_sessions(&self) -> Vec<HoprPseudonym> {
        let carried_over = self.resume.as_ref().and_then(|resume| resume.paid_pseudonym);
        let live = match &self.phase {
            Phase::Connecting(conn) | Phase::Connected(conn) => vec![conn.unoffered_paid_pseudonym, main_session(conn)],
            _ => vec![],
        };
        live.into_iter().chain([carried_over]).flatten().collect()
    }

    /// An accepted connect starts over: no retries, no issue, no kept registration.
    async fn reset_connect_attempt(&mut self, results_sender: &mpsc::Sender<Results>) {
        self.reconnecting_since = None;
        self.connect_retries = None;
        self.unfunded_retries = None;
        self.connect_issue = None;
        self.abandon_resume(results_sender).await;
    }

    /// A user action rotates the key: the kept registration is removed at the exit and the device torn down.
    async fn abandon_resume(&mut self, results_sender: &mpsc::Sender<Results>) {
        let Some(resume) = self.resume.take() else { return };
        // A session stuck in its reconnect gap ends here; a live one ends with its disconnect, not on every accepted connect.
        self.recent_exits.end_session();
        tracing::info!(%resume, "explicit command replaces pending reconnect - new key");
        self.cancel_session_deposits(resume.paid_pseudonym);
        // Awaited: after a disconnect no later SetupTunnel would replace the kept device.
        if let Err(err) = self
            .outgoing_sender
            .send(CoreToWorker::RequestToRoot(RequestToRoot::TearDownWg))
            .await
        {
            tracing::warn!(%err, "failed to request tunnel teardown for abandoned reconnect");
        }
        self.spawn_unregister_retry(&resume.into(), results_sender);
    }

    fn on_hopr_running(&mut self, results_sender: &mpsc::Sender<Results>) {
        self.phase = Phase::HoprRunning;
        // The balances tick takes the gas watch over from the pre-Safe poll.
        self.cancel_presafe_queries.cancel();
        // Its chain graph duplicates the node's; in-flight runners hold their own clone.
        self.incentive_operations = None;
        self.channel_settle = balance::ChannelSettle::new(Instant::now());
        self.spawn_exit_node_discovery_runner(results_sender, Duration::ZERO);
        self.spawn_ticket_params_runner(results_sender, Duration::ZERO);
        self.spawn_ideal_balance_recommendation_runner(results_sender, Duration::ZERO);
        self.spawn_capacity_allocations_runner(results_sender, Duration::ZERO);
        self.spawn_balances_runner(results_sender, Duration::ZERO);
        self.spawn_routability_runner(results_sender, Duration::ZERO);
        self.start_announced_peers_loop(results_sender);
        self.act_on_target(results_sender);
    }

    async fn try_start_reactor(&mut self, results_sender: &mpsc::Sender<Results>) {
        if self.strategy_handle.is_some() {
            return;
        }
        let Some(edgli) = self.hopr.clone() else { return };
        let identity_pass = match self.worker_params.identity_pass().await {
            Ok(pass) => pass,
            Err(err) => {
                tracing::error!(?err, "no identity pass to seal the PIX state - retrying reactor in 10s");
                self.spawn_retry_reactor(results_sender, Duration::from_secs(10));
                return;
            }
        };
        let pix = self
            .config
            .pix_strategy
            .to_entry_config(self.worker_params.pix_state_dir(), identity_pass.into());
        match edgli
            .start_telemetry_reactor(self.config.strategy.clone().into(), pix)
            .await
        {
            Ok(reactor) => {
                tracing::info!("started edge node telemetry reactor");
                self.pix_pool = hopr::PixPool::of(&reactor);
                self.strategy_handle = Some(reactor.abort_handle);
                self.strategy_state = Some(reactor.strategy_state);
                self.spawn_pix_pool_runner(results_sender, PIX_POOL_POLL);
            }
            Err(err) => {
                tracing::error!(?err, "failed to start edge node telemetry reactor - retrying in 10s");
                self.spawn_retry_reactor(results_sender, Duration::from_secs(10));
            }
        }
    }

    fn spawn_strategy_sample_runner(&self, results_sender: &mpsc::Sender<Results>, delay: Duration) {
        let cancel = self.cancel_on_shutdown.clone();
        let results_sender = results_sender.clone();
        tokio::spawn(async move {
            cancel
                .run_until_cancelled(async move {
                    time::sleep(delay).await;
                    let _ = results_sender.send(Results::StrategySampleTick).await;
                })
                .await
        });
    }

    fn spawn_connect_retry(&self, results_sender: &mpsc::Sender<Results>, delay: Duration) {
        let cancel = self.cancel_connection.clone();
        let generation = self.connection_generation;
        let results_sender = results_sender.clone();
        tokio::spawn(async move {
            cancel
                .run_until_cancelled(async move {
                    time::sleep(delay).await;
                    let _ = results_sender.send(Results::RetryConnect { generation }).await;
                })
                .await
        });
    }

    fn spawn_retry_reactor(&self, results_sender: &mpsc::Sender<Results>, delay: Duration) {
        let cancel = self.cancel_on_shutdown.clone();
        let results_sender = results_sender.clone();
        tokio::spawn(async move {
            cancel
                .run_until_cancelled(async move {
                    time::sleep(delay).await;
                    let _ = results_sender.send(Results::RetryReactor).await;
                })
                .await
        });
    }
}

/// Under strict prepay the exit closes an unpaid session once its deposit times out.
fn pump_exit_issue(phase: &connection::up::Phase) -> ipc::ConnectIssueKind {
    match phase {
        connection::up::Phase::AwaitingPayment => ipc::ConnectIssueKind::PaymentFailed,
        _ => ipc::ConnectIssueKind::ExitUnreachable,
    }
}

/// Another kind starts over, as the earlier step was got past; another reason keeps counting.
fn next_connect_issue(
    current: Option<ipc::ConnectIssue>,
    kind: ipc::ConnectIssueKind,
    message: String,
) -> ipc::ConnectIssue {
    let same_kind = current
        .as_ref()
        .is_some_and(|issue| std::mem::discriminant(&issue.kind) == std::mem::discriminant(&kind));
    let attempts = match current {
        Some(issue) if same_kind => issue.attempts + 1,
        _ => 1,
    };
    ipc::ConnectIssue {
        kind,
        attempts,
        message,
    }
}

/// The one connection the phase describes; between attempts a reconnect has no phase.
fn connection_view(
    phase: &Phase,
    reconnecting_since: Option<SystemTime>,
    target_dest_id: Option<&str>,
    checking_exit_since: Option<SystemTime>,
    reconnect_at: u32,
    issue: Option<ipc::ConnectIssue>,
    pix: Option<ipc::PixChunkStats>,
) -> ipc::Connection {
    if let Some(since) = reconnecting_since {
        let reconnecting = match phase {
            Phase::Connecting(conn) => Some((
                conn.destination.connect_id.as_str(),
                Some(conn.phase.1.clone()),
                Some(conn.step(pix.as_ref())),
            )),
            // Waiting on route health or the probe: the target is the only record of where we are headed.
            Phase::HoprRunning => {
                let step = checking_exit_since.map(|_| ipc::ConnectStep::CheckingExit);
                target_dest_id.map(|id| (id, None, step))
            }
            _ => None,
        };
        if let Some((destination, phase, step)) = reconnecting {
            return ipc::Connection::Reconnecting {
                destination: destination.into(),
                since,
                phase,
                step,
                issue,
            };
        }
    }
    // No runner yet, so no phase of its own: Init is where the runner starts, also at checking the exit.
    if let (Phase::HoprRunning, Some(destination), Some(since)) = (phase, target_dest_id, checking_exit_since) {
        return ipc::Connection::Connecting {
            destination: destination.into(),
            since,
            phase: ipc::ConnectPhase::Init,
            step: ipc::ConnectStep::CheckingExit,
            issue,
            pix: None,
        };
    }
    match phase {
        Phase::Connecting(conn) => ipc::Connection::Connecting {
            destination: conn.destination.connect_id.as_str().into(),
            since: conn.phase.0,
            phase: conn.phase.1.clone(),
            step: conn.step(pix.as_ref()),
            issue,
            pix,
        },
        Phase::Connected(conn) => ipc::Connection::Connected {
            destination: conn.destination.connect_id.as_str().into(),
            since: conn.phase.0,
            tunnel_ping_rtt: conn.tunnel_ping.rtt,
            stall: conn.stall_since().map(|since| ipc::TunnelStall {
                since,
                failed_pings: conn.tunnel_ping.failures,
                reconnect_at,
                awaiting_payment_since: conn.awaiting_payment_since,
            }),
            pix,
        },
        _ => ipc::Connection::Disconnected,
    }
}

fn ticket_stats_status(ts: edgli::blokli::TicketStats) -> ipc::TicketStatsStatus {
    ipc::TicketStatsStatus::Available(ipc::TicketStats {
        ticket_price: wire::wxhopr(ts.ticket_price),
        winning_probability: ts.winning_probability.into(),
    })
}

/// Best-effort, once per request: a scrape serializes the whole metrics registry.
fn scrape_telemetry() -> Option<String> {
    match hopr::telemetry() {
        Ok(t) => Some(t),
        Err(err) => {
            tracing::warn!(?err, "failed to collect hopr telemetry");
            None
        }
    }
}

/// What Core keeps between refuel attempts to decide whether the next one may start.
#[derive(Debug, PartialEq)]
enum RefuelState {
    Idle,
    /// `forced` was asked for by hand to run outside the tunnel.
    InFlight {
        forced: bool,
        /// The interface the attempt's CoW calls are bound to.
        interface: Option<String>,
    },
    /// Since when; set after a failed or expired attempt, a fill does not wait.
    CoolingDown(Instant),
    /// A permanent failure; stays until the process restarts or the Safe is replaced.
    Disabled,
}

impl RefuelState {
    fn cooldown_remaining(&self, cooldown: Duration, now: Instant) -> Option<Duration> {
        match self {
            RefuelState::CoolingDown(at) => cooldown.checked_sub(now.saturating_duration_since(*at)),
            _ => None,
        }
    }
}

/// The interface the CoW calls leave through: api.cow.fi is a third party, so while connected it must not see the WAN.
fn refuel_interface(phase: &Phase, wan: &WanLink) -> Option<String> {
    match phase {
        Phase::Connected(conn) => conn.tunnel_interface.clone(),
        _ => wan.bound_interface().map(String::from),
    }
}

/// Whether a refuel may call api.cow.fi outside a tunnel; asked only with `cowswap.wxhopr2xdai.only_when_connected` off.
///
/// A target without a tunnel means the killswitch blocks the call, or a WAN call would leak the real IP.
/// A node that has yet to run cannot have a tunnel and already starts over the WAN, so only the armed
/// killswitch holds its refuel back; waiting for a tunnel there would wait for the gas it is missing.
/// A worker spawned armed has no target yet, and nothing but a tunnel gets past its lockdown.
fn refuel_reaches_cow_directly(phase: &Phase, killswitch_armed: bool, has_target: bool) -> bool {
    match phase {
        Phase::Starting { .. } | Phase::HoprSyncing => !killswitch_armed,
        _ => !has_target && !killswitch_armed,
    }
}

fn main_session(conn: &connection::up::Up) -> Option<HoprPseudonym> {
    let (_, session) = conn.ping_session.as_ref()?;
    session_pseudonym(session)
}

fn session_pseudonym(session: &SessionClientMetadata) -> Option<HoprPseudonym> {
    let session_id = session.active_clients.first()?;
    HoprPseudonym::from_hex(session_id)
        .inspect_err(|err| tracing::warn!(%err, %session_id, "main session id is not a pseudonym"))
        .ok()
}

/// The sessions paying for `conn` that the next attempt does not take over.
fn closed_sessions(conn: &connection::up::Up, carried_over: Option<HoprPseudonym>) -> Vec<HoprPseudonym> {
    let main = main_session(conn);
    // A reused pseudonym stays unoffered until refused, so it can be the main session too.
    let unoffered = conn.unoffered_paid_pseudonym.filter(|session| Some(*session) != main);
    main.into_iter()
        .chain(unoffered)
        .filter(|session| Some(*session) != carried_over)
        .collect()
}

/// Deposits wait for the side-car (the only relayer route past the killswitch) and the registration (a failed one drops the session); out of data none is paid.
fn pix_deposits_held(phase: &Phase, killswitch_armed: bool, out_of_data: bool) -> bool {
    let ready_to_pay = match phase {
        Phase::Connecting(conn) | Phase::Connected(conn) => {
            conn.relayer_sidecar.is_some() && conn.registration.is_some()
        }
        _ => false,
    };
    out_of_data || (killswitch_armed && !ready_to_pay)
}

/// The pump can die after the runner's last ping, so the runner's Ok would describe a dead tunnel.
fn fail_on_pump_exit(
    res: Result<SessionClientMetadata, connection::up::Error>,
    phase: &Phase,
) -> Result<SessionClientMetadata, connection::up::Error> {
    let pump_exited = matches!(phase, Phase::Connecting(conn) if conn.pump_exit.is_some());
    match res {
        Ok(_) if pump_exited => Err(connection::up::Error::Runtime(
            "wg pump exited before the connection was established".to_string(),
        )),
        res => res,
    }
}

/// The worker's fd must close before root's: on Linux a stale fd turns the next TUN create into a second queue on the old device.
async fn wait_for_pump_stop(pump_tasks: TaskTracker) -> bool {
    pump_tasks.close();
    let stopped = time::timeout(PUMP_STOP_BUDGET, pump_tasks.wait()).await.is_ok();
    if !stopped {
        tracing::warn!(
            ?PUMP_STOP_BUDGET,
            "wg pump did not stop in time - proceeding with tunnel teardown"
        );
    }
    stopped
}

/// What connecting to a destination needs next, given its route and the connection's probe.
#[derive(Debug, PartialEq)]
enum ConnectStep {
    Refuse,
    WaitRoutable,
    WaitProbe,
    Connect(SessionClientMetadata),
}

/// A failed lookup keeps the host's last answer: DNS is out of reach while the killswitch is armed without a tunnel.
fn remember_peer_hosts(
    peer_hosts: &mut HashMap<String, Vec<net::Ipv4Addr>>,
    peers: &HashMap<Address, Peer>,
    resolved: HashMap<String, Vec<net::Ipv4Addr>>,
) {
    let announced: HashSet<&String> = peers.values().flat_map(|peer| &peer.hosts).collect();
    peer_hosts.retain(|host, _| announced.contains(host));
    peer_hosts.extend(resolved);
}

/// Each peer's literal addresses plus what its hostnames last resolved to.
fn peer_ipv4_addrs(
    peers: &HashMap<Address, Peer>,
    peer_hosts: &HashMap<String, Vec<net::Ipv4Addr>>,
) -> HashMap<Address, Vec<net::Ipv4Addr>> {
    peers
        .iter()
        .map(|(address, peer)| {
            let resolved = peer.hosts.iter().filter_map(|host| peer_hosts.get(host)).flatten();
            let ipv4_addrs: BTreeSet<net::Ipv4Addr> = peer.ipv4_addrs.iter().chain(resolved).copied().collect();
            (*address, ipv4_addrs.into_iter().collect())
        })
        .collect()
}

fn connect_step(rh: &RouteHealth, probe: Option<&Probe>, dest: &Destination, our_slot: OurSlot) -> ConnectStep {
    if !rh.is_allowed() {
        return ConnectStep::Refuse;
    }
    if !rh.is_routable() {
        return ConnectStep::WaitRoutable;
    }
    let Some(probe) = probe.filter(|p| probe_is_current(p, dest)) else {
        return ConnectStep::WaitProbe;
    };
    // A session can be up while the exit is full or speaks no API version of ours.
    let usable = rh.phase(Some(probe), our_slot) == ipc::RouteHealthState::Ready;
    match (usable, probe.ready_session()) {
        (true, Some(session)) => ConnectStep::Connect(session.clone()),
        _ => ConnectStep::WaitProbe,
    }
}

/// Same exit is not enough: a probe opened before discovery moved it still talks to the old server.
fn probe_is_current(probe: &Probe, dest: &Destination) -> bool {
    probe.key() == dest.key() && !probe_is_stale(Some(dest), probe.destination())
}

/// A probe whose exit is gone, or whose endpoints moved under it, talks to a server that is no longer current.
fn probe_is_stale(current: Option<&Destination>, probed: &Destination) -> bool {
    current.is_none_or(|current| {
        current.gnosis_vpn_server != probed.gnosis_vpn_server || current.wireguard_server != probed.wireguard_server
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::destination::{DestinationSource, HopRouting, Meta};
    use crate::connection::up::{Phase as UpPhase, Up};
    use crate::hopr::pix_chunks::Deposit;
    use crate::wg_tunnel::TunnelStatsSample;

    #[test]
    fn refused_and_repeated_deposit_failures_keep_the_hold_until_the_exit_goes_silent() {
        for (reason, previously_failed, has_refused) in [
            (Deposit::Refused, false, true),
            (Deposit::Failed, false, true),
            (Deposit::Deferred, false, true),
            (Deposit::Failed, true, false),
            (Deposit::Deferred, true, false),
        ] {
            let mut conn = attempt("exit", UpPhase::ConnectionEstablished);
            let mut failures = PixHoldFailures::default();
            if previously_failed {
                failures.record_failed(conn.destination.key());
            }
            let unpaid = failures.end_hold_for(&conn.destination.key(), Some(reason), has_refused);
            assert_eq!(unpaid, None);
            conn.record_wg_stats(TunnelStatsSample {
                at: SystemTime::UNIX_EPOCH,
                tx_bytes: 1_000,
                rx_bytes: 1_000,
                ..Default::default()
            });
            for sample in 1..=40 {
                let now = SystemTime::UNIX_EPOCH + Duration::from_secs(sample * 4);
                let stall = conn.record_wg_stats(TunnelStatsSample {
                    at: now,
                    tx_bytes: 1_000 + sample * 1_000,
                    rx_bytes: 1_000,
                    ..Default::default()
                });
                let consumed = sample.min(35) * 3;
                let verdict = conn.judge_stall(stall, true, Some(consumed), unpaid, now);
                match sample {
                    1..=4 => assert_eq!(verdict, StallVerdict::Fine),
                    5 => assert_eq!(verdict, StallVerdict::HoldStarted),
                    6..=39 => assert_eq!(verdict, StallVerdict::Held),
                    _ => assert!(matches!(verdict, StallVerdict::HoldBroken { .. })),
                }
            }
            assert!(!conn.payment_held());
        }
    }

    #[test]
    fn connect_retry_backoff_gives_up_after_three_short_retries() {
        let delays: Vec<Duration> = CONNECT_RETRY_BACKOFF.build().collect();
        assert_eq!(delays.len(), 3);
        // Jitter adds up to one more delay on top of the 10 s cap.
        assert!(delays.iter().all(|d| *d <= Duration::from_secs(20)));
    }

    #[test]
    fn unfunded_retry_backoff_never_gives_up_and_stays_capped() {
        let delays: Vec<Duration> = UNFUNDED_RETRY_BACKOFF.build().take(100).collect();
        assert_eq!(delays.len(), 100);
        // Jitter adds up to one more delay on top of the 5 min cap.
        assert!(
            delays
                .iter()
                .all(|d| *d > Duration::ZERO && *d <= Duration::from_secs(10 * 60))
        );
    }

    fn destination(id: &str) -> Destination {
        Destination::new(
            id.to_string(),
            Address::from([1u8; 20]),
            HopRouting::try_from(1).expect("conversion cannot fail"),
            Meta::default(),
            "172.30.0.1:8000".parse().expect("valid socket address"),
            "172.30.0.1:51820".parse().expect("valid socket address"),
            DestinationSource::Configured,
        )
    }

    /// Exit identity is the address, so a different id alone is the same exit.
    fn other_exit(id: &str) -> Destination {
        let mut dest = destination(id);
        dest.address = Address::from([2u8; 20]);
        dest
    }

    fn not_allowed_destination(id: &str) -> Destination {
        let mut dest = destination(id);
        // 0-hop without `allow_insecure`.
        dest.routing = HopRouting::try_from(0).expect("conversion cannot fail");
        dest
    }

    fn tracker(dest: &Destination) -> RouteHealth {
        RouteHealth::new(dest, false, false)
    }

    fn attempt(id: &str, phase: UpPhase) -> Up {
        let mut up = Up::new(destination(id));
        up.phase = (SystemTime::UNIX_EPOCH, phase);
        up
    }

    /// A freshly initialised core: new identity in a temp state home, no node, no target, root on `from_core`.
    struct TestCore {
        core: Core,
        from_core: mpsc::Receiver<CoreToWorker>,
        results: mpsc::Sender<Results>,
        _state_home: tempfile::TempDir,
    }

    async fn fresh_core() -> TestCore {
        core_spawned_with(|spawn| spawn).await
    }

    async fn core_spawned_with(
        adjust: impl FnOnce(crate::worker_params::SpawnParams) -> crate::worker_params::SpawnParams,
    ) -> TestCore {
        let state_home = tempfile::tempdir().expect("temp dir");
        let path = state_home.path().join("config.toml");
        let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let geoip_db = fixtures.join("geoip-country.mmdb");
        let toml = format!("version = 7\ngeoip_db = {geoip_db:?}\ncurvy_zk_dir = {fixtures:?}\n");
        tokio::fs::write(&path, toml).await.expect("write config");
        let config = crate::config::read(&path).await.expect("valid config");
        let spawn = crate::worker_params::SpawnParams::new(
            crate::worker_params::AllowFlags::default(),
            "https://blokli.invalid".parse().expect("valid url"),
            cowswap::DEFAULT_API_URL.parse().expect("valid url"),
            crate::dirs::user_dirs(state_home.path()),
        );
        let spawn = adjust(spawn);
        let blokli_ip = net::Ipv4Addr::new(203, 0, 113, 7);
        let worker_params = crate::worker_params::WorkerParams::new(
            spawn,
            crate::wan_resolver::WanResolver::default(),
            blokli_ip,
            "test-net".to_string(),
        )
        .expect("valid network");
        // The worker creates this before Core::init; the generated pass file lands in it.
        worker_params.ensure_dirs().expect("state home layout");
        let (outgoing, from_core) = mpsc::channel(32);
        let (core, _) = Core::init(config, worker_params, None, outgoing)
            .await
            .expect("core init");
        let (results, _) = mpsc::channel(32);
        TestCore {
            core,
            from_core,
            results,
            _state_home: state_home,
        }
    }

    fn connected_with_key(id: &str) -> Up {
        let mut up = attempt(id, UpPhase::ConnectionEstablished);
        up.wireguard = Some(wireguard::WireGuard::new(
            wireguard::Config::new(None, None),
            wireguard::KeyPair {
                priv_key: "priv".into(),
                public_key: "pub".into(),
            },
        ));
        up
    }

    fn session_metadata() -> SessionClientMetadata {
        SessionClientMetadata {
            target: "172.30.0.1:8000".to_string(),
            destination: Address::from([1u8; 20]),
            forward_path: HopRouting::try_from(1).expect("conversion cannot fail"),
            return_path: HopRouting::try_from(1).expect("conversion cannot fail"),
            protocol: edgli::hopr_lib::exports::network::types::types::IpProtocol::UDP,
            bound_host: "127.0.0.1:4000".parse().expect("valid address"),
            hopr_mtu: 1000,
            surb_len: 200,
            active_clients: vec![],
            max_client_sessions: 1,
            max_surb_upstream: None,
            response_buffer: None,
            session_pool: None,
        }
    }

    fn teardown_requested(from_core: &mut mpsc::Receiver<CoreToWorker>) -> bool {
        matches!(
            from_core.try_recv(),
            Ok(CoreToWorker::RequestToRoot(RequestToRoot::TearDownWg))
        )
    }

    fn cached_safe() -> SafeModule {
        SafeModule {
            safe_address: "0xfd7c0a50b9f0bac4967040c03219e2d452786cd4".to_string(),
            module_address: "0xD9c11f07BfBC1914877d7395459223aFF9Dc2739".to_string(),
        }
    }

    async fn core_starting_with_cached_safe() -> TestCore {
        let mut test = fresh_core().await;
        hopr_config::store_safe(&test.core.worker_params.network_cache_dir(), &cached_safe())
            .await
            .expect("store cached safe");
        test.core.phase = Phase::Starting {
            safe_module: cached_safe(),
            edgli_init_state: None,
            issue: None,
        };
        test.core.hopr_runner = Some(tokio::spawn(std::future::pending()));
        test
    }

    fn chain_safe() -> SafeModule {
        SafeModule {
            safe_address: "0x1111111111111111111111111111111111111111".to_string(),
            module_address: "0x2222222222222222222222222222222222222222".to_string(),
        }
    }

    fn starting_safe(phase: &Phase) -> Option<SafeModule> {
        match phase {
            Phase::Starting { safe_module, .. } => Some(safe_module.clone()),
            _ => None,
        }
    }

    #[tokio::test]
    async fn a_cached_safe_confirmed_on_chain_keeps_the_start_going() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_starting_with_cached_safe().await;
        let mut confirmed = cached_safe();
        confirmed.module_address = confirmed.module_address.to_lowercase();

        core.on_results(
            Results::CachedSafeChecked {
                chain_safe: Some(confirmed),
            },
            &results,
        )
        .await;
        core.cancel_on_shutdown.cancel();

        let runner = core.hopr_runner.as_ref().expect("runner kept");
        assert!(!runner.is_finished());
        assert!(hopr_config::safe_file(&core.worker_params.network_cache_dir()).exists());
    }

    #[tokio::test]
    async fn a_different_safe_on_chain_restarts_the_node_with_it() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_starting_with_cached_safe().await;
        let old_runner = core.hopr_runner.as_ref().expect("runner").abort_handle();

        core.on_results(
            Results::CachedSafeChecked {
                chain_safe: Some(chain_safe()),
            },
            &results,
        )
        .await;
        core.cancel_on_shutdown.cancel();

        assert!(old_runner.is_finished());
        assert!(core.hopr_runner.is_some());
        let restarted_with = starting_safe(&core.phase).expect("still starting");
        assert!(restarted_with.matches(&chain_safe()));
        let cache_dir = core.worker_params.network_cache_dir();
        assert!(cache_dir.join("hopr.safe.stale").exists());
    }

    #[tokio::test]
    async fn no_safe_on_chain_sets_the_cached_safe_aside_and_checks_the_chain() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_starting_with_cached_safe().await;
        let cache_dir = core.worker_params.network_cache_dir();

        core.on_results(Results::CachedSafeChecked { chain_safe: None }, &results)
            .await;
        core.cancel_on_shutdown.cancel();

        assert!(matches!(core.phase, Phase::CheckingSafe { .. }));
        assert!(core.hopr_runner.is_none());
        assert!(!hopr_config::safe_file(&cache_dir).exists());
        assert!(cache_dir.join("hopr.safe.stale").exists());
    }

    fn safe_address(safe_module: &SafeModule) -> Address {
        safe_module.safe_address.parse().expect("valid safe address")
    }

    #[tokio::test]
    async fn a_cached_safe_is_kept_from_the_refuel_until_the_chain_confirms_it() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = fresh_core().await;

        core.start_hopr_runner(cached_safe(), &results);
        assert_eq!(core.refuel_safe, None);

        core.on_results(
            Results::CachedSafeChecked {
                chain_safe: Some(cached_safe()),
            },
            &results,
        )
        .await;
        core.cancel_on_shutdown.cancel();

        assert_eq!(core.refuel_safe, Some(safe_address(&cached_safe())));
    }

    #[tokio::test]
    async fn a_different_safe_on_chain_is_the_one_the_refuel_sells_from() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_starting_with_cached_safe().await;

        core.on_results(
            Results::CachedSafeChecked {
                chain_safe: Some(chain_safe()),
            },
            &results,
        )
        .await;
        core.cancel_on_shutdown.cancel();

        assert_eq!(core.refuel_safe, Some(safe_address(&chain_safe())));
    }

    // The queued start result would otherwise adopt the cached Safe the chain just denied.
    #[tokio::test]
    async fn a_safe_denied_after_the_node_start_finished_is_not_adopted_for_the_refuel() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_starting_with_cached_safe().await;
        let finished = tokio::spawn(async {});
        while !finished.is_finished() {
            tokio::task::yield_now().await;
        }
        core.hopr_runner = Some(finished);

        core.on_results(
            Results::CachedSafeChecked {
                chain_safe: Some(chain_safe()),
            },
            &results,
        )
        .await;
        core.adopt_unchecked_safe_for_refuel(&results);
        core.cancel_on_shutdown.cancel();

        assert_eq!(core.refuel_safe, None);
    }

    #[tokio::test]
    async fn a_safe_denied_once_the_node_runs_on_it_stops_its_refuel() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = fresh_core().await;
        core.phase = Phase::HoprSyncing;
        core.refuel_safe = Some(safe_address(&cached_safe()));
        core.refuel = RefuelState::InFlight {
            forced: false,
            interface: None,
        };
        let attempt = core.cancel_refuel.clone();

        let confirmed = Results::CachedSafeChecked {
            chain_safe: Some(cached_safe()),
        };
        core.on_results(confirmed, &results).await;
        assert_eq!(core.refuel_safe, Some(safe_address(&cached_safe())));
        assert!(!attempt.is_cancelled());

        let denied = Results::CachedSafeChecked {
            chain_safe: Some(chain_safe()),
        };
        core.on_results(denied, &results).await;
        assert_eq!(core.refuel_safe, None);
        assert!(attempt.is_cancelled());
        assert!(matches!(core.refuel, RefuelState::Idle));
    }

    #[test]
    fn a_refuel_cools_down_only_after_a_failed_attempt() {
        let failed_at = Instant::now();
        let cooldown = Duration::from_secs(1800);
        for state in [
            RefuelState::Idle,
            RefuelState::InFlight {
                forced: false,
                interface: None,
            },
            RefuelState::Disabled,
        ] {
            assert_eq!(state.cooldown_remaining(cooldown, failed_at), None);
        }
        let cooling = RefuelState::CoolingDown(failed_at);
        let after = |secs| cooling.cooldown_remaining(cooldown, failed_at + Duration::from_secs(secs));
        assert_eq!(after(600), Some(Duration::from_secs(1200)));
        assert_eq!(after(1801), None);
    }

    #[tokio::test]
    async fn a_permanent_refuel_failure_does_not_outlive_its_safe() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = fresh_core().await;
        core.refuel_safe = Some(safe_address(&cached_safe()));
        core.refuel = RefuelState::InFlight {
            forced: false,
            interface: None,
        };
        core.on_results_refuel(
            safe_address(&cached_safe()),
            core.refuel_attempt,
            Err(cowswap::Error::UnsupportedChain(1).into()),
        );

        core.watch_gas_for_refuel(&cached_safe(), &results);
        assert!(matches!(core.refuel, RefuelState::Disabled));

        core.watch_gas_for_refuel(&chain_safe(), &results);
        core.cancel_on_shutdown.cancel();
        assert!(matches!(core.refuel, RefuelState::Idle));
    }

    #[tokio::test]
    async fn a_node_restart_stops_the_refuel_running_on_the_replaced_safe() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = fresh_core().await;
        core.refuel_safe = Some(safe_address(&cached_safe()));
        core.refuel = RefuelState::InFlight {
            forced: false,
            interface: None,
        };
        let attempt = core.cancel_refuel.clone();

        core.start_hopr_runner(chain_safe(), &results);
        core.cancel_on_shutdown.cancel();

        assert!(attempt.is_cancelled());
        assert!(matches!(core.refuel, RefuelState::Idle));
    }

    fn connected_through(id: &str, tunnel: &str) -> Phase {
        let mut up = attempt(id, UpPhase::AdjustToMain);
        up.tunnel_interface = Some(tunnel.to_string());
        Phase::Connected(up)
    }

    #[test]
    fn a_refuel_takes_the_tunnel_only_while_connected() {
        let wan = WanLink {
            interface: Some("en0".to_string()),
            servers: Vec::new(),
        };
        let mut connected = attempt("exit", UpPhase::AdjustToMain);
        connected.tunnel_interface = Some("wg0_gnosisvpn".to_string());
        let wan_binding = wan.bound_interface().map(String::from);

        assert_eq!(
            refuel_interface(&Phase::Connected(connected.clone()), &wan),
            Some("wg0_gnosisvpn".to_string())
        );
        assert_eq!(refuel_interface(&Phase::Connecting(connected), &wan), wan_binding);
        assert_eq!(refuel_interface(&Phase::HoprRunning, &wan), wan_binding);
    }

    #[tokio::test]
    async fn a_refuel_in_flight_stops_once_cow_is_out_of_reach() {
        let TestCore {
            mut core, _state_home, ..
        } = fresh_core().await;
        core.refuel = RefuelState::InFlight {
            forced: false,
            interface: Some("wg0_gnosisvpn".to_string()),
        };
        core.phase = connected_through("exit", "wg0_gnosisvpn");
        core.target = Some("exit".to_string());
        let attempt = core.cancel_refuel.clone();

        core.sync_refuel_reach();
        assert!(!attempt.is_cancelled());

        core.phase = Phase::HoprRunning;
        core.sync_refuel_reach();
        assert!(attempt.is_cancelled());
        assert!(!core.cancel_refuel.is_cancelled());
        assert!(matches!(core.refuel, RefuelState::Idle));
    }

    // Forced and out of the killswitch, the gate still lets it run; only its binding is gone.
    #[tokio::test]
    async fn a_forced_refuel_bound_to_the_tunnel_stops_on_disconnect() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = fresh_core().await;
        core.refuel_safe = Some(safe_address(&chain_safe()));
        core.phase = connected_through("exit", "wg0_gnosisvpn");
        assert_eq!(core.refuel_on_request(true, &results), ipc::RefuelResponse::Started);
        let attempt = core.cancel_refuel.clone();

        core.phase = Phase::HoprRunning;
        core.sync_refuel_reach();
        core.cancel_on_shutdown.cancel();
        assert!(attempt.is_cancelled());
        assert!(matches!(core.refuel, RefuelState::Idle));
    }

    #[tokio::test]
    async fn a_refuel_is_not_started_on_a_connection_without_its_tunnel_name() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = fresh_core().await;
        core.refuel_safe = Some(safe_address(&chain_safe()));
        core.phase = Phase::Connected(attempt("exit", UpPhase::AdjustToMain));

        assert_eq!(
            core.refuel_on_request(false, &results),
            ipc::RefuelResponse::NotConnected
        );
    }

    #[tokio::test]
    async fn a_cancelled_refuel_attempt_cannot_decide_for_the_next_one() {
        let TestCore {
            mut core, _state_home, ..
        } = fresh_core().await;
        core.refuel_safe = Some(safe_address(&chain_safe()));
        core.refuel = RefuelState::InFlight {
            forced: false,
            interface: None,
        };
        core.phase = Phase::HoprRunning;
        core.target = Some("exit".to_string());
        let cancelled = core.refuel_attempt;
        core.sync_refuel_reach();
        core.refuel = RefuelState::InFlight {
            forced: false,
            interface: None,
        };

        core.on_results_refuel(
            safe_address(&chain_safe()),
            cancelled,
            Err(cowswap::Error::UnsupportedChain(1).into()),
        );
        assert!(matches!(core.refuel, RefuelState::InFlight { .. }));
    }

    #[tokio::test]
    async fn a_refuel_result_for_a_replaced_safe_does_not_disable_refueling() {
        let TestCore {
            mut core, _state_home, ..
        } = fresh_core().await;
        core.refuel_safe = Some(safe_address(&chain_safe()));
        core.refuel = RefuelState::InFlight {
            forced: false,
            interface: None,
        };

        core.on_results_refuel(
            safe_address(&cached_safe()),
            core.refuel_attempt,
            Err(cowswap::Error::UnsupportedChain(1).into()),
        );
        assert!(matches!(core.refuel, RefuelState::Idle));

        core.refuel = RefuelState::InFlight {
            forced: false,
            interface: None,
        };
        core.on_results_refuel(
            safe_address(&chain_safe()),
            core.refuel_attempt,
            Err(cowswap::Error::UnsupportedChain(1).into()),
        );
        assert!(matches!(core.refuel, RefuelState::Disabled));
    }

    // The attempt never reached edgli, so nothing says the next one would fail too.
    #[tokio::test]
    async fn a_refuel_that_could_not_read_its_key_is_retried_after_the_cooldown() {
        let TestCore {
            mut core, _state_home, ..
        } = fresh_core().await;
        core.refuel_safe = Some(safe_address(&chain_safe()));
        core.refuel = RefuelState::InFlight {
            forced: false,
            interface: None,
        };

        let unreadable = worker_params::Error::PassFileMissing { dir: "identity".into() };
        core.on_results_refuel(safe_address(&chain_safe()), core.refuel_attempt, Err(unreadable.into()));

        assert!(matches!(core.refuel, RefuelState::CoolingDown(_)));
    }

    fn xdai(amount: &str) -> balance::Balance<balance::XDai> {
        amount.parse().expect("valid xDAI amount")
    }

    /// On a confirmed Safe, with the look every start owes an unfinished purchase already taken.
    async fn core_ready_to_buy() -> TestCore {
        let mut test = fresh_core().await;
        test.core.refuel_safe = Some(safe_address(&chain_safe()));
        test.core.purchase = Purchase::settled(test.core.cancel_on_shutdown.child_token());
        test
    }

    #[tokio::test]
    async fn a_refuel_fires_below_its_configured_line_and_not_at_it() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = fresh_core().await;
        core.phase = connected_through("exit", "wg0_gnosisvpn");
        core.refuel_safe = Some(safe_address(&chain_safe()));

        core.trigger_refuel(xdai("0.005 xDai"), &results);
        assert!(matches!(core.refuel, RefuelState::Idle));

        core.trigger_refuel(xdai("0.0049 xDai"), &results);
        core.cancel_on_shutdown.cancel();
        let bound_to_tunnel = RefuelState::InFlight {
            forced: false,
            interface: Some("wg0_gnosisvpn".to_string()),
        };
        assert_eq!(core.refuel, bound_to_tunnel);
    }

    #[tokio::test]
    async fn a_purchase_fires_at_its_line_and_not_below() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_ready_to_buy().await;

        core.trigger_buy(xdai("0.9999 xDai"), &results);
        assert!(!core.purchase.in_flight());

        core.trigger_buy(xdai("1 xDai"), &results);
        core.cancel_on_shutdown.cancel();
        assert!(core.purchase.in_flight());
    }

    // A fill leaves xHOPR on the node and no spare xDAI, so only a look below the line finds it.
    #[tokio::test]
    async fn the_first_look_after_a_start_checks_for_an_unfinished_purchase() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = fresh_core().await;
        core.refuel_safe = Some(safe_address(&chain_safe()));

        core.trigger_buy(xdai("0.01 xDai"), &results);
        core.cancel_on_shutdown.cancel();

        assert!(core.purchase.in_flight());
    }

    #[tokio::test]
    async fn a_purchase_needs_a_confirmed_safe_and_stays_off_when_disabled() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_ready_to_buy().await;

        core.refuel_safe = None;
        core.trigger_buy(xdai("5 xDai"), &results);
        assert!(!core.purchase.in_flight());

        // Not even a look at stored orders: their reclaim would race the starting node for its nonce.
        core.purchase = Purchase::new(core.cancel_on_shutdown.child_token());
        core.trigger_buy(xdai("0.01 xDai"), &results);
        assert!(!core.purchase.in_flight());

        // Switched off it only looks at stored orders, and this store is known to be empty.
        core.purchase = Purchase::settled(core.cancel_on_shutdown.child_token());
        core.refuel_safe = Some(safe_address(&chain_safe()));
        core.config.cowswap.xdai2wxhopr.enabled = false;
        core.trigger_buy(xdai("5 xDai"), &results);
        assert!(!core.purchase.in_flight());
    }

    #[tokio::test]
    async fn a_finished_purchase_rearms_at_once_and_stops_looking_below_the_line() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = fresh_core().await;
        core.refuel_safe = Some(safe_address(&chain_safe()));
        let attempt = core.purchase.fly();

        core.on_results_buy(attempt, bought(), false, &results);
        assert!(!core.purchase.in_flight());

        core.trigger_buy(xdai("0.5 xDai"), &results);
        assert!(!core.purchase.in_flight());
        core.trigger_buy(xdai("2 xDai"), &results);
        core.cancel_on_shutdown.cancel();
        assert!(core.purchase.in_flight());
    }

    #[tokio::test]
    async fn a_failed_purchase_cools_down_and_then_looks_again_below_the_line() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_ready_to_buy().await;
        let attempt = core.purchase.fly();

        let unreadable = worker_params::Error::PassFileMissing { dir: "identity".into() };
        core.on_results_buy(attempt, Err(unreadable.into()), true, &results);
        core.trigger_buy(xdai("5 xDai"), &results);
        assert!(core.purchase.cooling_down());

        core.config.cowswap.xdai2wxhopr.cooldown = Duration::ZERO;
        core.trigger_buy(xdai("0.01 xDai"), &results);
        core.cancel_on_shutdown.cancel();
        assert!(core.purchase.in_flight());
    }

    #[tokio::test]
    async fn a_node_restart_stops_the_purchase_and_its_late_result_decides_nothing() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_ready_to_buy().await;
        let attempt = core.purchase.fly();
        let cancelled = core.purchase.cancel_token();

        core.start_hopr_runner(chain_safe(), &results);
        assert!(cancelled.is_cancelled());
        assert!(!core.purchase.in_flight());

        // The cancelled attempt may have placed an order: its claim that nothing is stored does not count.
        core.on_results_buy(attempt, Ok(cowswap::BuyOutcome::NothingToSwap), false, &results);
        core.trigger_buy(xdai("0.01 xDai"), &results);
        assert!(!core.purchase.in_flight());

        core.refuel_safe = Some(safe_address(&chain_safe()));
        core.trigger_buy(xdai("0.01 xDai"), &results);
        core.cancel_on_shutdown.cancel();
        assert!(core.purchase.in_flight());
    }

    fn placed_order() -> cowswap::PlacedOrder {
        cowswap::PlacedOrder {
            sell: Default::default(),
            valid_to: 1_900_000_000,
        }
    }

    #[tokio::test]
    async fn what_the_store_holds_waits_for_a_confirmed_safe() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = fresh_core().await;

        core.trigger_buy(xdai("0.01 xDai"), &results);
        assert!(!core.purchase.in_flight());

        core.refuel_safe = Some(safe_address(&chain_safe()));
        core.trigger_buy(xdai("0.01 xDai"), &results);
        core.cancel_on_shutdown.cancel();
        assert!(core.purchase.running_attempt().is_some());
    }

    #[tokio::test]
    async fn a_switched_off_purchase_still_looks_at_the_store_but_never_buys() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = fresh_core().await;
        core.config.cowswap.xdai2wxhopr.enabled = false;
        core.refuel_safe = Some(safe_address(&chain_safe()));

        core.trigger_buy(xdai("5 xDai"), &results);
        let attempt = core.purchase.running_attempt().expect("a look at the store");
        core.on_results_buy(attempt, Ok(cowswap::BuyOutcome::NothingToSwap), false, &results);

        core.trigger_buy(xdai("5 xDai"), &results);
        core.cancel_on_shutdown.cancel();
        assert!(!core.purchase.in_flight());
    }

    #[tokio::test]
    async fn too_little_xdai_for_the_deployment_still_looks_at_the_store() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_without_safe(10).await;
        core.phase = checking_safe("0.001 xDai");

        core.trigger_deploy_safe(&results);
        assert!(!core.purchase.in_flight());

        core.purchase = Purchase::new(core.cancel_on_shutdown.child_token());
        core.trigger_deploy_safe(&results);
        core.cancel_on_shutdown.cancel();
        assert!(core.purchase.in_flight());
        assert!(matches!(core.phase, Phase::CheckingSafe { .. }));
    }

    #[tokio::test]
    async fn a_safe_denied_after_the_order_was_placed_gets_a_look_once_the_chain_safe_is_known() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_ready_to_buy().await;
        let attempt = core.purchase.fly();
        core.on_buy_placed(attempt, placed_order(), &results);
        assert!(core.purchase.order_placed());

        core.deny_refuel_safe_unless(None, &results);
        assert!(!core.purchase.in_flight());
        assert!(!core.purchase.order_placed());

        core.trigger_buy(xdai("0.01 xDai"), &results);
        assert!(!core.purchase.in_flight());

        core.refuel_safe = Some(safe_address(&chain_safe()));
        core.trigger_buy(xdai("0.01 xDai"), &results);
        core.cancel_on_shutdown.cancel();
        assert!(core.purchase.in_flight());
    }

    #[tokio::test]
    async fn a_deployed_safe_ends_the_cooldown_of_a_purchase_that_failed_beside_it() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_without_safe(10).await;
        core.phase = Phase::DeployingSafe {
            node_balance: Querying::Init,
            query_safe: Querying::Init,
            previous_issue: None,
            start_fee_in_hand: false,
        };
        let attempt = core.purchase.fly();
        let nonce_lost = worker_params::Error::PassFileMissing { dir: "identity".into() };
        core.on_results_buy(attempt, Err(nonce_lost.into()), true, &results);
        assert!(core.purchase.cooling_down());

        core.on_results(Results::DeploySafe { res: Ok(chain_safe()) }, &results)
            .await;
        core.cancel_on_shutdown.cancel();
        assert!(!core.purchase.cooling_down());
    }

    #[tokio::test]
    async fn a_deployed_safe_keeps_the_cooldown_of_a_purchase_that_failed_before_it() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_without_safe(10).await;
        core.phase = checking_safe("5 xDai");
        let attempt = core.purchase.fly();
        let order = placed_order();
        let expired = Err(cowswap::Error::Unfilled { order, reclaimed: true }.into());
        core.on_results_buy(attempt, expired, false, &results);
        assert!(core.purchase.cooling_down());

        core.phase = Phase::DeployingSafe {
            node_balance: Querying::Init,
            query_safe: Querying::Init,
            previous_issue: None,
            start_fee_in_hand: false,
        };
        core.on_results(Results::DeploySafe { res: Ok(chain_safe()) }, &results)
            .await;
        core.cancel_on_shutdown.cancel();
        assert!(core.purchase.cooling_down());
    }

    fn wxhopr(wei: u64) -> balance::Balance<balance::WxHOPR> {
        balance::Balance::<balance::WxHOPR>::from(wei)
    }

    fn recommendation(fee_to_start: u64) -> balance::BalanceRecommendation {
        balance::BalanceRecommendation {
            wxhopr: wxhopr(1_000_000),
            xdai: xdai("0.005 xDai"),
            channel_stakes: wxhopr(1_000_000),
            pix_pool: wxhopr(0),
            fee_to_start: wxhopr(fee_to_start),
            txs_to_start: 3,
            xdai_fee_per_tx: xdai("0.001 xDai"),
            topup_headroom: wxhopr(0),
            pix_top_up: wxhopr(0),
            pix_min_available: wxhopr(0),
            kept_from_data: Some(wxhopr(1)),
            channel_opening_stake: wxhopr(0),
            min_open_channels: 0,
        }
    }

    fn pre_start(node_xdai: &str, node_wxhopr: u64, safe_wxhopr: u64) -> Results {
        Results::PreStartBalances {
            res: Ok(balance::PreStart {
                node: balance::PreSafe {
                    node_xdai: xdai(node_xdai),
                    node_wxhopr: wxhopr(node_wxhopr),
                },
                safe_wxhopr: wxhopr(safe_wxhopr),
            }),
        }
    }

    fn checking_safe(node_xdai: &str) -> Phase {
        checking_safe_holding(node_xdai, 0)
    }

    fn checking_safe_holding(node_xdai: &str, node_wxhopr: u64) -> Phase {
        Phase::CheckingSafe {
            node_balance: Querying::Success(balance::PreSafe {
                node_xdai: xdai(node_xdai),
                node_wxhopr: wxhopr(node_wxhopr),
            }),
            query_safe: Querying::Success(None),
            deploy_safe_issue: None,
            balance_stale: false,
        }
    }

    /// The chain just named the node's Safe, the key-binding fee is known, no purchase is owed a look.
    async fn core_funding_safe(fee_to_start: u64) -> TestCore {
        let mut test = fresh_core().await;
        test.core.phase = checking_safe("5 xDai");
        test.core
            .on_results(
                Results::QuerySafe {
                    res: Ok(Some(chain_safe())),
                },
                &test.results,
            )
            .await;
        test.core.minimum_balance_recommendation = Some(recommendation(fee_to_start));
        test.core.purchase = Purchase::settled(test.core.cancel_on_shutdown.child_token());
        test
    }

    fn bought() -> Result<cowswap::BuyOutcome, runner::Error> {
        Ok(cowswap::BuyOutcome::Filled {
            bought: Default::default(),
        })
    }

    async fn core_without_safe(fee_to_start: u64) -> TestCore {
        let mut test = fresh_core().await;
        test.core.minimum_balance_recommendation = Some(recommendation(fee_to_start));
        test.core.purchase = Purchase::settled(test.core.cancel_on_shutdown.child_token());
        test
    }

    #[tokio::test]
    async fn xdai_alone_deploys_the_safe_once_the_purchase_order_is_placed() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_without_safe(10).await;

        core.phase = checking_safe("0.9999 xDai");
        core.trigger_deploy_safe(&results);
        assert!(!core.purchase.in_flight());

        core.phase = checking_safe("3 xDai");
        core.trigger_deploy_safe(&results);
        assert!(core.purchase.in_flight());
        core.trigger_deploy_safe(&results);
        assert!(matches!(core.phase, Phase::CheckingSafe { .. }));
        assert!(matches!(core.build_status().run_mode, RunMode::PreparingSafe { .. }));

        let attempt = core.purchase.running_attempt().expect("in flight");
        let stale = Results::BuyPlaced {
            attempt: attempt - 1,
            order: placed_order(),
        };
        core.on_results(stale, &results).await;
        assert!(!core.purchase.order_placed());
        core.on_results(
            Results::BuyPlaced {
                attempt,
                order: placed_order(),
            },
            &results,
        )
        .await;
        assert!(core.purchase.order_placed());

        // Read before the order: neither the stored balance nor a queued one may deploy.
        core.on_results(Results::QuerySafe { res: Ok(None) }, &results).await;
        let read = |epoch, node_xdai: &str| Results::NodeBalance {
            epoch,
            res: Ok(balance::PreSafe {
                node_xdai: xdai(node_xdai),
                node_wxhopr: wxhopr(0),
            }),
        };
        let epoch = core.presafe_epoch;
        core.on_results(read(epoch - 1, "3 xDai"), &results).await;
        assert!(matches!(core.phase, Phase::CheckingSafe { .. }));

        core.on_results(read(epoch, "0.0049 xDai"), &results).await;
        assert!(matches!(core.phase, Phase::CheckingSafe { .. }));

        core.on_results(read(epoch, "0.01 xDai"), &results).await;
        assert!(matches!(core.phase, Phase::DeployingSafe { .. }));
        assert!(core.purchase.in_flight());
        assert!(matches!(core.build_status().run_mode, RunMode::PreparingSafe { .. }));

        core.on_results(Results::DeploySafe { res: Ok(chain_safe()) }, &results)
            .await;
        assert!(matches!(core.phase, Phase::FundingSafe { .. }));
        assert!(matches!(core.build_status().run_mode, RunMode::PreparingSafe { .. }));

        core.on_results(
            Results::BuyWxhopr {
                attempt,
                res: bought(),
                watching: false,
            },
            &results,
        )
        .await;
        assert!(!core.purchase.order_placed());
        core.minimum_balance_recommendation = Some(recommendation(10));
        core.on_results(pre_start("0.01 xDai", 10, 0), &results).await;
        core.cancel_on_shutdown.cancel();
        assert!(matches!(core.phase, Phase::FundingSafe { sweeping: true, .. }));
        assert!(matches!(core.build_status().run_mode, RunMode::Warmup { .. }));
    }

    #[tokio::test]
    async fn wxhopr_bought_before_the_order_was_reported_goes_along_with_the_safe() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_without_safe(10).await;
        core.phase = checking_safe("3 xDai");
        core.trigger_deploy_safe(&results);

        let attempt = core.purchase.running_attempt().expect("in flight");
        core.on_results(
            Results::BuyWxhopr {
                attempt,
                res: bought(),
                watching: false,
            },
            &results,
        )
        .await;
        core.on_results(
            Results::BuyPlaced {
                attempt,
                order: placed_order(),
            },
            &results,
        )
        .await;
        assert!(!core.purchase.order_placed());

        core.phase = checking_safe_holding("0.01 xDai", 10);
        core.trigger_deploy_safe(&results);
        core.cancel_on_shutdown.cancel();
        assert!(matches!(core.phase, Phase::DeployingSafe { .. }));
        assert!(matches!(core.build_status().run_mode, RunMode::DeployingSafe { .. }));
    }

    #[tokio::test]
    async fn wxhopr_on_the_node_deploys_the_safe_without_a_purchase() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_without_safe(10).await;

        core.phase = checking_safe_holding("5 xDai", 9);
        core.trigger_deploy_safe(&results);
        assert!(matches!(core.phase, Phase::CheckingSafe { .. }));
        assert!(core.purchase.in_flight());
        let attempt = core.purchase.running_attempt().expect("in flight");
        core.on_results(
            Results::BuyWxhopr {
                attempt,
                res: bought(),
                watching: false,
            },
            &results,
        )
        .await;

        core.phase = checking_safe_holding("0.0049 xDai", 10);
        core.trigger_deploy_safe(&results);
        assert!(matches!(core.phase, Phase::CheckingSafe { .. }));

        core.phase = checking_safe_holding("0.005 xDai", 10);
        core.trigger_deploy_safe(&results);
        core.cancel_on_shutdown.cancel();
        assert!(matches!(core.phase, Phase::DeployingSafe { .. }));
        assert!(!core.purchase.in_flight());
    }

    #[tokio::test]
    async fn a_failed_purchase_before_the_safe_shows_on_the_funding_screen() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_without_safe(10).await;
        core.phase = checking_safe("3 xDai");
        core.trigger_deploy_safe(&results);

        let order = cowswap::PlacedOrder {
            sell: Default::default(),
            valid_to: 0,
        };
        let attempt = core.purchase.running_attempt().expect("in flight");
        let res = Err(cowswap::Error::Unfilled { order, reclaimed: true }.into());
        core.on_results(
            Results::BuyWxhopr {
                attempt,
                res,
                watching: false,
            },
            &results,
        )
        .await;
        core.trigger_deploy_safe(&results);
        core.cancel_on_shutdown.cancel();

        assert!(core.purchase.cooling_down());
        let RunMode::PreparingSafe { issue, .. } = core.build_status().run_mode else {
            panic!("expected the funding screen");
        };
        assert!(issue.is_some_and(|issue| issue.message.contains("expired unfilled")));
    }

    #[tokio::test]
    async fn a_starting_node_buys_nothing_until_the_chain_confirms_its_safe() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_without_safe(10).await;
        core.phase = Phase::Starting {
            safe_module: cached_safe(),
            edgli_init_state: None,
            issue: None,
        };

        core.trigger_buy(xdai("5 xDai"), &results);
        core.cancel_on_shutdown.cancel();
        assert!(!core.purchase.in_flight());
    }

    #[tokio::test]
    async fn a_safe_found_or_deployed_waits_for_the_key_binding_fee_uncached() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_funding_safe(10).await;
        let cache_dir = core.worker_params.network_cache_dir();

        assert!(matches!(core.phase, Phase::FundingSafe { .. }));
        assert_eq!(core.refuel_safe, Some(safe_address(&chain_safe())));
        assert!(core.hopr_runner.is_none());
        assert!(!hopr_config::safe_file(&cache_dir).exists());

        core.phase = Phase::DeployingSafe {
            node_balance: Querying::Init,
            query_safe: Querying::Success(None),
            previous_issue: None,
            start_fee_in_hand: false,
        };
        core.on_results(Results::DeploySafe { res: Ok(chain_safe()) }, &results)
            .await;
        core.cancel_on_shutdown.cancel();

        assert!(matches!(core.phase, Phase::FundingSafe { .. }));
        assert!(core.hopr_runner.is_none());
    }

    #[tokio::test]
    async fn a_safe_that_covers_the_key_binding_fee_starts_the_node() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_funding_safe(10).await;

        core.on_results(pre_start("0.01 xDai", 0, 9), &results).await;
        assert!(matches!(core.phase, Phase::FundingSafe { .. }));

        core.on_results(pre_start("0.01 xDai", 0, 10), &results).await;
        core.cancel_on_shutdown.cancel();

        assert!(starting_safe(&core.phase).is_some_and(|safe| safe.matches(&chain_safe())));
        assert!(core.hopr_runner.is_some());
    }

    #[tokio::test]
    async fn a_bound_key_starts_the_node_on_an_empty_safe() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_funding_safe(0).await;

        core.on_results(pre_start("0.01 xDai", 0, 0), &results).await;
        core.cancel_on_shutdown.cancel();

        assert!(starting_safe(&core.phase).is_some_and(|safe| safe.matches(&chain_safe())));
    }

    #[tokio::test]
    async fn an_empty_safe_buys_its_wxhopr_at_the_purchase_line() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_funding_safe(10).await;

        core.on_results(pre_start("0.9999 xDai", 0, 0), &results).await;
        assert!(!core.purchase.in_flight());

        core.on_results(pre_start("5 xDai", 0, 0), &results).await;
        core.cancel_on_shutdown.cancel();

        assert!(core.purchase.in_flight());
        assert!(matches!(core.phase, Phase::FundingSafe { .. }));
    }

    #[tokio::test]
    async fn wxhopr_on_the_node_is_moved_to_the_safe_instead_of_buying() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_funding_safe(10).await;

        core.on_results(pre_start("5 xDai", 4, 0), &results).await;
        assert!(matches!(core.phase, Phase::FundingSafe { sweeping: true, .. }));
        assert!(!core.purchase.in_flight());

        // Until the move reports, a balance that looks sufficient decides nothing.
        core.on_results(pre_start("5 xDai", 4, 10), &results).await;
        assert!(matches!(core.phase, Phase::FundingSafe { .. }));

        core.on_results(Results::PreStartSweep { res: Ok(()) }, &results).await;
        core.cancel_on_shutdown.cancel();
        assert!(matches!(core.phase, Phase::FundingSafe { sweeping: false, .. }));
    }

    #[tokio::test]
    async fn a_failed_move_to_the_safe_shows_until_one_succeeds() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_funding_safe(10).await;
        let failed = || Results::PreStartSweep {
            res: Err(worker_params::Error::PassFileMissing { dir: "identity".into() }.into()),
        };
        let shown = |core: &Core| match core.build_status().run_mode {
            RunMode::PreparingSafe { issue, .. } => issue.is_some(),
            mode => panic!("unexpected run mode {mode:?}"),
        };

        core.on_results(pre_start("5 xDai", 4, 0), &results).await;
        assert!(!shown(&core));
        core.on_results(failed(), &results).await;
        assert!(shown(&core));

        // The read starts the next move; the failure stays until that one reports.
        core.on_results(pre_start("5 xDai", 4, 0), &results).await;
        assert!(matches!(core.phase, Phase::FundingSafe { sweeping: true, .. }));
        assert!(shown(&core));

        core.on_results(Results::PreStartSweep { res: Ok(()) }, &results).await;
        core.cancel_on_shutdown.cancel();
        assert!(!shown(&core));
    }

    #[tokio::test]
    async fn the_node_start_waits_for_a_running_purchase_and_for_the_fee_to_be_known() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_funding_safe(10).await;

        let attempt = core.purchase.fly();
        core.on_results(pre_start("0.01 xDai", 0, 10), &results).await;
        assert!(matches!(core.phase, Phase::FundingSafe { .. }));

        core.on_results_buy(attempt, Ok(cowswap::BuyOutcome::NothingToSwap), false, &results);
        core.minimum_balance_recommendation = None;
        core.on_results(pre_start("0.01 xDai", 0, 10), &results).await;
        core.cancel_on_shutdown.cancel();

        assert!(matches!(core.phase, Phase::FundingSafe { .. }));
        assert!(core.hopr_runner.is_none());
    }

    #[tokio::test]
    async fn the_funding_screen_counts_safe_wxhopr_and_shows_why_a_purchase_failed() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_funding_safe(10).await;
        let attempt = core.purchase.fly();
        let expired = cowswap::PlacedOrder {
            sell: Default::default(),
            valid_to: 0,
        };

        core.on_results(pre_start("0.01 xDai", 2, 3), &results).await;
        core.on_results(
            Results::BuyWxhopr {
                attempt,
                res: Err(cowswap::Error::Unfilled {
                    order: expired,
                    reclaimed: true,
                }
                .into()),
                watching: false,
            },
            &results,
        )
        .await;
        core.cancel_on_shutdown.cancel();

        let RunMode::PreparingSafe { node_wxhopr, issue, .. } = core.build_status().run_mode else {
            panic!("expected the funding screen");
        };
        assert_eq!(node_wxhopr, wire::wxhopr(wxhopr(5)));
        assert!(issue.is_some_and(|issue| issue.message.contains("expired unfilled")));
    }

    #[tokio::test]
    async fn a_safe_denied_on_chain_stops_the_purchase_heading_for_it() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = fresh_core().await;
        core.phase = Phase::HoprSyncing;
        core.refuel_safe = Some(safe_address(&cached_safe()));
        core.purchase.fly();
        let cancelled = core.purchase.cancel_token();

        let denied = Results::CachedSafeChecked {
            chain_safe: Some(chain_safe()),
        };
        core.on_results(denied, &results).await;

        assert!(cancelled.is_cancelled());
        assert!(!core.purchase.in_flight());
    }

    // Both would move the node's wxHOPR to the Safe, on the same nonce.
    #[tokio::test]
    async fn the_wxhopr_sweep_is_held_while_a_purchase_runs() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_ready_to_buy().await;
        let sweep_before = core.cancel_node_wxhopr.clone();

        core.trigger_buy(xdai("2 xDai"), &results);
        assert!(sweep_before.is_cancelled());

        let sweep_during = core.cancel_node_wxhopr.clone();
        core.on_results(Results::NodeWxhoprWithdraw { res: Ok(()) }, &results)
            .await;
        assert!(!sweep_during.is_cancelled());

        let attempt = core.purchase.running_attempt().expect("in flight");
        core.on_results_buy(attempt, Ok(cowswap::BuyOutcome::NothingToSwap), false, &results);
        core.cancel_on_shutdown.cancel();
        assert!(!core.purchase.in_flight());
    }

    #[tokio::test]
    async fn a_finished_runner_leaves_the_decision_to_its_queued_result() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_starting_with_cached_safe().await;
        let finished = tokio::spawn(async {});
        while !finished.is_finished() {
            tokio::task::yield_now().await;
        }
        core.hopr_runner = Some(finished);

        core.on_results(
            Results::CachedSafeChecked {
                chain_safe: Some(chain_safe()),
            },
            &results,
        )
        .await;
        core.cancel_on_shutdown.cancel();

        let still_cached = starting_safe(&core.phase).expect("still starting");
        assert!(still_cached.matches(&cached_safe()));
        assert!(hopr_config::safe_file(&core.worker_params.network_cache_dir()).exists());
    }

    #[tokio::test]
    async fn a_finished_start_stops_the_cached_safe_check() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_starting_with_cached_safe().await;
        let check = core.cancel_cached_safe_check.clone();

        core.on_results(
            Results::Hopr {
                res: Err(runner::Error::Chain(edgli::errors::EdgliError::OsError(
                    "safe does not exist".to_string(),
                ))),
            },
            &results,
        )
        .await;
        core.cancel_on_shutdown.cancel();

        assert!(check.is_cancelled());
        assert!(core.hopr_runner.is_none());
    }

    #[tokio::test]
    async fn a_failed_start_sets_the_cached_safe_aside_and_checks_the_chain() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_starting_with_cached_safe().await;
        let cache_dir = core.worker_params.network_cache_dir();

        core.on_results(
            Results::Hopr {
                res: Err(runner::Error::Chain(edgli::errors::EdgliError::OsError(
                    "safe does not exist".to_string(),
                ))),
            },
            &results,
        )
        .await;
        core.cancel_on_shutdown.cancel();

        assert!(matches!(core.phase, Phase::CheckingSafe { .. }));
        assert!(!hopr_config::safe_file(&cache_dir).exists());
        assert!(cache_dir.join("hopr.safe.stale").exists());
    }

    fn insufficient_funds() -> Results {
        let err = edgli::hopr_lib::errors::HoprLibError::InsufficientFunds("registering the safe".to_string());
        Results::Hopr {
            res: Err(runner::Error::Hopr(HoprError::Start(err.into()))),
        }
    }

    fn status_issue(core: &Core) -> Option<ipc::StartupIssue> {
        match core.build_status().run_mode {
            RunMode::PreparingSafe { issue, .. } | RunMode::Warmup { issue, .. } => issue,
            other => panic!("unexpected run mode {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_failed_start_shows_its_issue_through_the_retries() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_starting_with_cached_safe().await;

        core.on_results(insufficient_funds(), &results).await;
        let first = status_issue(&core).expect("issue while checking the safe");
        assert!(first.message.contains("insufficient funds"));

        core.start_hopr_runner(chain_safe(), &results);
        assert_eq!(status_issue(&core), Some(first.clone()));

        core.on_results(insufficient_funds(), &results).await;
        core.cancel_on_shutdown.cancel();

        let again = status_issue(&core).expect("issue after the second failure");
        assert_eq!(again.since, first.since);
    }

    #[tokio::test]
    async fn a_start_after_a_failure_waits_for_the_backoff() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_starting_with_cached_safe().await;
        assert_eq!(core.next_start_delay(), Duration::ZERO);

        core.on_results(insufficient_funds(), &results).await;
        core.cancel_on_shutdown.cancel();

        let first = core.next_start_delay();
        let second = core.next_start_delay();
        assert!(first >= Duration::from_secs(10));
        assert!(second >= Duration::from_secs(20));
    }

    #[tokio::test]
    async fn a_final_start_error_stops_retrying() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_starting_with_cached_safe().await;
        let cache_dir = core.worker_params.network_cache_dir();
        let wrong_password = crate::hopr::identity::Error::KeyPair("wrong password".to_string());

        core.on_results(
            Results::Hopr {
                res: Err(runner::Error::WorkerParams(wrong_password.into())),
            },
            &results,
        )
        .await;
        core.cancel_on_shutdown.cancel();

        assert!(matches!(core.phase, Phase::StartFailed { .. }));
        assert!(core.hopr_runner.is_none());
        assert!(hopr_config::safe_file(&cache_dir).exists());
        let RunMode::Warmup { stage, issue } = core.build_status().run_mode else {
            panic!("a failed start reports as warmup");
        };
        assert_eq!(stage, ipc::WarmupStage::Failed);
        assert!(issue.is_some_and(|issue| issue.message.contains("wrong password")));
    }

    #[tokio::test]
    async fn a_bad_cached_safe_address_is_replaced_from_the_chain() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = core_starting_with_cached_safe().await;
        let cache_dir = core.worker_params.network_cache_dir();
        let bad_address = hopr_config::Error::Output("invalid safe address".to_string());

        core.on_results(
            Results::Hopr {
                res: Err(runner::Error::WorkerParams(bad_address.into())),
            },
            &results,
        )
        .await;
        core.cancel_on_shutdown.cancel();

        assert!(matches!(core.phase, Phase::CheckingSafe { .. }));
        assert!(cache_dir.join("hopr.safe.stale").exists());
    }

    #[tokio::test]
    async fn start_backoff_never_gives_up_and_stays_capped() {
        let TestCore { mut core, .. } = fresh_core().await;
        core.start_issue = Some(ipc::StartupIssue {
            kind: ipc::StartupIssueKind::Other,
            message: "insufficient funds".to_string(),
            since: SystemTime::now(),
        });

        let delays: Vec<Duration> = (0..100).map(|_| core.next_start_delay()).collect();

        assert!(delays.iter().all(|d| *d > Duration::ZERO && *d <= HOPR_START_MAX_DELAY));
    }

    #[tokio::test]
    async fn nerd_stats_waits_until_ticket_params_are_watched() {
        let TestCore { mut core, results, .. } = fresh_core().await;

        let (resp, response) = tokio::sync::oneshot::channel();
        core.on_event(
            WorkerToCore::WorkerCommand {
                cmd: WorkerCommand::NerdStats,
                resp,
            },
            &results,
        )
        .await;
        core.cancel_on_shutdown.cancel();

        let Response::NerdStats(stats) = response.await.unwrap() else {
            panic!("expected nerd stats");
        };
        assert!(matches!(
            *stats,
            ipc::NerdStats::NoInfo {
                tickets: ipc::TicketStatsStatus::Waiting,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn a_ping_failure_keeps_key_and_device() {
        let TestCore {
            mut core,
            mut from_core,
            results,
            ..
        } = fresh_core().await;
        core.phase = Phase::Connected(connected_with_key("exit"));

        core.reconnect_in_place(connected_with_key("exit"), true, &results)
            .await;

        assert!(!teardown_requested(&mut from_core));
        assert!(matches!(core.phase, Phase::HoprRunning));
        let resume = core.resume.as_ref().expect("key kept");
        assert_eq!(resume.wireguard.key_pair.public_key, "pub");
    }

    #[tokio::test]
    async fn automatic_reconnect_preserves_pix_failures_but_user_disconnect_resets_them() {
        let TestCore { mut core, results, .. } = fresh_core().await;
        let conn = connected_with_key("exit");
        let destination = conn.destination.key();
        core.phase = Phase::Connected(conn.clone());
        core.pix_hold_failures.record_failed(destination);

        core.reconnect_in_place(conn, true, &results).await;
        assert_eq!(
            core.pix_hold_failures
                .end_hold_for(&destination, Some(Deposit::Failed), false),
            None
        );

        // Also cover a user disconnect between attempts, when there is no active connection.
        let (resp, response) = tokio::sync::oneshot::channel();
        core.on_event(
            WorkerToCore::WorkerCommand {
                cmd: WorkerCommand::Disconnect,
                resp,
            },
            &results,
        )
        .await;
        assert!(matches!(response.await.unwrap(), Response::Disconnect(_)));
        core.pix_hold_failures.move_to(destination);
        assert_eq!(
            core.pix_hold_failures
                .end_hold_for(&destination, Some(Deposit::Failed), false),
            Some(Deposit::Failed)
        );
        core.cancel_on_shutdown.cancel();
    }

    #[tokio::test]
    async fn a_wan_change_keeps_the_key_but_rebuilds_the_device() {
        let TestCore {
            mut core,
            mut from_core,
            results,
            ..
        } = fresh_core().await;

        core.reconnect_in_place(connected_with_key("exit"), false, &results)
            .await;

        assert!(teardown_requested(&mut from_core));
        assert_eq!(
            core.resume.as_ref().map(|r| r.wireguard.key_pair.public_key.as_str()),
            Some("pub")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_pump_that_will_not_stop_forces_a_rebuild() {
        let TestCore {
            mut core,
            mut from_core,
            results,
            ..
        } = fresh_core().await;
        let stuck = TaskTracker::new();
        stuck.spawn(std::future::pending::<()>());
        core.wg_pump_tasks = stuck;

        core.reconnect_in_place(connected_with_key("exit"), true, &results)
            .await;

        assert!(teardown_requested(&mut from_core));
        assert!(core.resume.is_some());
    }

    #[tokio::test]
    async fn a_dead_probe_listener_restarts_the_attempt_instead_of_the_worker() {
        let TestCore { mut core, results, .. } = fresh_core().await;
        let conn = connected_with_key("exit");
        core.target = Some(conn.destination.connect_id.clone());
        core.phase = Phase::Connecting(conn);
        let err = crate::gvpn_client::tests::closed_listener_error().await;

        let keep_worker = core
            .on_results(
                Results::ConnectionResult {
                    res: Err(connection::up::Error::GvpnClient(err)),
                },
                &results,
            )
            .await;

        assert!(keep_worker);
        assert!(matches!(core.phase, Phase::HoprRunning));
        assert!(core.resume.is_some(), "key kept");
        let issue = core.connect_issue.as_ref().expect("connect issue noted");
        assert_eq!(
            issue.kind,
            ipc::ConnectIssueKind::RegistrationFailed {
                reason: ipc::RegistrationFailure::LocalListenerUnreachable
            }
        );
    }

    async fn fail_connecting(core: &mut Core, results: &mpsc::Sender<Results>, err: connection::up::Error) -> bool {
        let conn = attempt("exit", UpPhase::AwaitingPayment);
        core.target = Some(conn.destination.connect_id.clone());
        core.phase = Phase::Connecting(conn);
        core.on_results(Results::ConnectionResult { res: Err(err) }, results)
            .await
    }

    #[tokio::test]
    async fn a_payment_failure_never_restarts_the_worker() {
        let TestCore { mut core, results, .. } = fresh_core().await;

        for _ in 0..6 {
            let err = connection::up::Error::Payment(Deposit::Failed);
            assert!(fail_connecting(&mut core, &results, err).await);
            assert!(matches!(core.phase, Phase::Connecting(_)), "retrying in place");
        }

        let issue = core.connect_issue.as_ref().expect("connect issue noted");
        assert_eq!(issue.kind, ipc::ConnectIssueKind::PaymentFailed);
        assert_eq!(issue.attempts, 6);
        core.cancel_on_shutdown.cancel();
    }

    #[tokio::test]
    async fn an_exhausted_non_payment_failure_still_restarts_the_worker() {
        let TestCore { mut core, results, .. } = fresh_core().await;

        for _ in 0..3 {
            let err = connection::up::Error::Runtime("boom".to_string());
            assert!(fail_connecting(&mut core, &results, err).await);
        }

        let err = connection::up::Error::Runtime("boom".to_string());
        assert!(!fail_connecting(&mut core, &results, err).await);
        core.cancel_on_shutdown.cancel();
    }

    #[tokio::test]
    async fn a_non_payment_failure_after_unfunded_retries_restarts_the_worker() {
        let TestCore { mut core, results, .. } = fresh_core().await;

        for _ in 0..5 {
            let err = connection::up::Error::Payment(Deposit::Failed);
            assert!(fail_connecting(&mut core, &results, err).await);
        }

        let err = connection::up::Error::Runtime("boom".to_string());
        assert!(!fail_connecting(&mut core, &results, err).await);
        core.cancel_on_shutdown.cancel();
    }

    #[tokio::test]
    async fn a_failed_attempt_reengages_the_deposit_hold() {
        let TestCore { mut core, results, .. } = fresh_core().await;
        let conn = ready_to_pay(attempt("exit", UpPhase::RegisterWg));
        core.route_healths
            .insert(conn.destination.key(), tracker(&conn.destination));
        core.target = Some(conn.destination.connect_id.clone());
        core.killswitch_armed = true;
        core.phase = Phase::Connecting(conn);
        assert!(!pix_deposits_held(&core.phase, core.killswitch_armed, false));

        core.on_results(
            Results::ConnectionResult {
                res: Err(connection::up::Error::Runtime(
                    "relayer side-car task failed".to_string(),
                )),
            },
            &results,
        )
        .await;

        // The wg session may already have asked for its deposit; it must wait in the hold through the retry delay.
        assert!(matches!(core.phase, Phase::Connecting(_)), "retrying in place");
        assert!(pix_deposits_held(&core.phase, core.killswitch_armed, false));
        core.cancel_on_shutdown.cancel();
    }

    #[test]
    fn an_opened_wg_session_is_kept_before_registration_finishes() {
        let mut conn = attempt("exit", UpPhase::RegisterWg);

        conn.connect_progress(connection::up::Progress::MainSessionOpen(session_metadata()));

        // A register failure now still finds the session whose payment a retry can reuse.
        assert!(matches!(
            conn.ping_session,
            Some((connection::up::SessionKind::Ping, _))
        ));
        assert!(matches!(conn.phase.1, UpPhase::RegisterWg));
    }

    #[tokio::test]
    async fn a_pump_exit_before_the_connect_result_fails_the_attempt() {
        let TestCore { mut core, results, .. } = fresh_core().await;
        let conn = attempt("exit", UpPhase::ConnectionEstablished);
        let key = conn.destination.key();
        core.route_healths.insert(key, tracker(&conn.destination));
        core.target = Some(conn.destination.connect_id.clone());
        core.phase = Phase::Connecting(conn);

        core.on_results(
            Results::WgPumpExited {
                reason: "SessionClosed".to_string(),
                device_lost: false,
                generation: core.connection_generation,
            },
            &results,
        )
        .await;
        let keep_worker = core
            .on_results(
                Results::ConnectionResult {
                    res: Ok(session_metadata()),
                },
                &results,
            )
            .await;

        assert!(keep_worker);
        assert!(matches!(core.phase, Phase::Connecting(_)), "retrying in place");
        let issue = core.connect_issue.as_ref().expect("connect issue noted");
        assert_eq!(issue.message, "wg pump exited: SessionClosed");
        // Graph walks clear route health errors, so the connect error must live only on the issue.
        let route_error = core.route_healths.get(&key).and_then(|rh| rh.last_error());
        assert_eq!(route_error, None);
        core.cancel_on_shutdown.cancel();
    }

    #[tokio::test]
    async fn a_pump_exit_of_a_replaced_attempt_is_ignored() {
        let TestCore { mut core, results, .. } = fresh_core().await;
        let conn = attempt("exit", UpPhase::ConnectionEstablished);
        core.route_healths
            .insert(conn.destination.key(), tracker(&conn.destination));
        core.target = Some(conn.destination.connect_id.clone());
        core.phase = Phase::Connecting(conn);
        core.connection_generation = 1;

        core.on_results(
            Results::WgPumpExited {
                reason: "SessionClosed".to_string(),
                device_lost: true,
                generation: 0,
            },
            &results,
        )
        .await;
        core.on_results(
            Results::ConnectionResult {
                res: Ok(session_metadata()),
            },
            &results,
        )
        .await;

        assert!(matches!(core.phase, Phase::Connected(_)));
        core.cancel_on_shutdown.cancel();
    }

    #[tokio::test]
    async fn a_main_session_of_a_replaced_attempt_does_not_land_on_the_next_one() {
        let TestCore { mut core, results, .. } = fresh_core().await;
        core.phase = Phase::Connecting(attempt("exit", UpPhase::ConnectionEstablished));
        core.connection_generation = 1;

        core.on_results(
            Results::ConnectionEvent {
                generation: 0,
                evt: connection::up::Event::Progress(Box::new(connection::up::Progress::MainSessionOpen(
                    session_metadata(),
                ))),
            },
            &results,
        )
        .await;

        let Phase::Connecting(conn) = &core.phase else {
            panic!("still connecting")
        };
        assert!(conn.ping_session.is_none());
        core.cancel_on_shutdown.cancel();
    }

    #[tokio::test]
    async fn a_late_main_session_spares_the_one_the_next_attempt_reuses() {
        use edgli::hopr_lib::api::types::crypto_random::Randomizable;
        let TestCore { mut core, .. } = fresh_core().await;
        let carried = HoprPseudonym::random();
        let main = HoprPseudonym::random();
        let mut conn = attempt("exit", UpPhase::ConnectionEstablished);
        conn.unoffered_paid_pseudonym = Some(carried);
        conn.ping_session = Some((
            connection::up::SessionKind::Ping,
            SessionClientMetadata {
                active_clients: vec![main.to_string()],
                ..session_metadata()
            },
        ));
        core.phase = Phase::Connecting(conn);
        core.resume = None;

        let kept = core.kept_sessions();

        assert!(kept.contains(&carried));
        assert!(kept.contains(&main));
        core.cancel_on_shutdown.cancel();
    }

    #[tokio::test]
    async fn a_lost_device_while_connecting_is_rebuilt_on_retry() {
        let TestCore {
            mut core,
            mut from_core,
            results,
            ..
        } = fresh_core().await;
        let mut conn = connected_with_key("exit");
        conn.pump_exit = Some(connection::up::PumpExit {
            reason: "TunClosed".to_string(),
            device_lost: true,
        });
        core.target = Some(conn.destination.connect_id.clone());
        core.phase = Phase::Connecting(conn);

        core.on_results(
            Results::RetryConnect {
                generation: core.connection_generation,
            },
            &results,
        )
        .await;

        assert!(teardown_requested(&mut from_core));
        assert!(core.resume.is_some(), "key kept");
    }

    #[tokio::test]
    async fn a_connection_without_a_key_reconnects_fresh() {
        let TestCore { mut core, results, .. } = fresh_core().await;

        core.reconnect_in_place(attempt("exit", UpPhase::GeneratingWg), true, &results)
            .await;

        assert!(core.resume.is_none());
    }

    #[tokio::test]
    async fn a_user_action_abandons_the_resume_and_tears_down() {
        let TestCore {
            mut core,
            mut from_core,
            results,
            ..
        } = fresh_core().await;
        core.resume = connection::up::Resume::try_from(&connected_with_key("exit")).ok();

        core.abandon_resume(&results).await;

        assert!(core.resume.is_none());
        assert!(teardown_requested(&mut from_core));
    }

    #[tokio::test]
    async fn a_connect_without_a_pending_resume_keeps_the_session_going() {
        let TestCore { mut core, results, .. } = fresh_core().await;
        let key = destination("exit").key();
        let busy = |n: u64| crate::wg_tunnel::TunnelStatsSample {
            at: SystemTime::UNIX_EPOCH + Duration::from_secs(4 * n),
            rx_bytes: n * 1024 * 1024,
            tx_bytes: n * 64 * 1024,
            ..Default::default()
        };
        for n in 0..6 {
            core.recent_exits.add_sample(key, &busy(n));
        }
        core.reset_connect_attempt(&results).await;
        for n in 6..12 {
            core.recent_exits.add_sample(key, &busy(n));
        }
        core.recent_exits.end_session();
        assert!(
            core.recent_exits.last_session(key).is_some(),
            "44 s busy in one session"
        );
    }

    #[tokio::test]
    async fn a_disconnect_without_a_connection_or_resume_ends_the_session() {
        let TestCore { mut core, results, .. } = fresh_core().await;
        let key = destination("exit").key();
        for n in 0..12 {
            core.recent_exits.add_sample(
                key,
                &crate::wg_tunnel::TunnelStatsSample {
                    at: SystemTime::UNIX_EPOCH + Duration::from_secs(4 * n),
                    rx_bytes: n * 1024 * 1024,
                    tx_bytes: n * 64 * 1024,
                    ..Default::default()
                },
            );
        }
        let (resp, reply) = oneshot::channel();
        core.on_event(
            WorkerToCore::WorkerCommand {
                cmd: WorkerCommand::Disconnect,
                resp,
            },
            &results,
        )
        .await;
        reply.await.expect("disconnect answered");

        assert!(
            core.recent_exits.last_session(key).is_some(),
            "a reconnect gap the user ends is recorded now, not merged into a later session"
        );
    }

    #[test]
    fn an_abandoned_resume_unregisters_its_key() {
        let resume = connection::up::Resume::try_from(&connected_with_key("exit")).expect("resumable");
        let down: connection::down::Down = resume.into();
        assert_eq!(down.wg_public_key, "pub");
        assert_eq!(down.destination.connect_id, destination("exit").connect_id);
    }

    #[tokio::test]
    async fn a_reconnect_keeps_the_paid_pseudonym_until_the_exit_refused_it() {
        use edgli::hopr_lib::api::types::crypto_random::Randomizable;
        let TestCore { mut core, results, .. } = fresh_core().await;
        let pseudonym = HoprPseudonym::random();
        let mut not_refused = connected_with_key("exit");
        not_refused.unoffered_paid_pseudonym = Some(pseudonym);
        not_refused.connect_progress(connection::up::Progress::RegisterWg);

        core.reconnect_in_place(not_refused, true, &results).await;

        let resume = core.resume.take().expect("key kept");
        assert_eq!(resume.paid_pseudonym, Some(pseudonym));

        let mut refused = connected_with_key("exit");
        refused.unoffered_paid_pseudonym = Some(pseudonym);
        refused.connect_progress(connection::up::Progress::PaidPseudonymRefused(pseudonym));

        core.reconnect_in_place(refused, true, &results).await;

        let resume = core.resume.take().expect("key kept");
        assert_eq!(resume.paid_pseudonym, None);
    }

    #[test]
    fn a_closed_connection_cancels_every_session_it_paid_for_but_the_carried_one() {
        use edgli::hopr_lib::api::types::crypto_random::Randomizable;
        let main = HoprPseudonym::random();
        let unoffered = HoprPseudonym::random();
        let mut conn = connected_with_key("exit");
        conn.ping_session = Some((
            connection::up::SessionKind::Ping,
            SessionClientMetadata {
                active_clients: vec![main.to_string()],
                ..session_metadata()
            },
        ));
        conn.unoffered_paid_pseudonym = Some(unoffered);

        assert_eq!(closed_sessions(&conn, None), vec![main, unoffered]);
        assert_eq!(closed_sessions(&conn, Some(main)), vec![unoffered]);
        assert_eq!(closed_sessions(&conn, Some(unoffered)), vec![main]);

        conn.unoffered_paid_pseudonym = Some(main);
        assert_eq!(closed_sessions(&conn, None), vec![main]);
    }

    #[test]
    fn a_session_id_parses_back_into_its_pseudonym() {
        use edgli::hopr_lib::api::types::crypto_random::Randomizable;
        let pseudonym = HoprPseudonym::random();
        assert_eq!(HoprPseudonym::from_hex(pseudonym.as_ref()).ok(), Some(pseudonym));
    }

    #[tokio::test(start_paused = true)]
    async fn pump_stop_reports_a_pump_that_ignores_cancellation() {
        let stuck = TaskTracker::new();
        stuck.spawn(std::future::pending::<()>());
        assert!(!wait_for_pump_stop(stuck).await);

        assert!(wait_for_pump_stop(TaskTracker::new()).await);
    }

    #[test]
    fn a_probe_is_stale_once_its_exit_is_gone_or_has_moved() {
        let probed = destination("exit");
        assert!(probe_is_stale(None, &probed));
        assert!(!probe_is_stale(Some(&probed), &probed));

        let mut moved = probed.clone();
        moved.gnosis_vpn_server = "172.30.0.2:8000".parse().expect("valid socket address");
        assert!(probe_is_stale(Some(&moved), &probed));
    }

    #[test]
    fn connect_step_refuses_a_route_that_is_not_allowed() {
        let dest = not_allowed_destination("exit");
        assert_eq!(
            connect_step(&tracker(&dest), None, &dest, OurSlot::NotHeld),
            ConnectStep::Refuse
        );
    }

    #[test]
    fn connect_step_waits_for_a_route_before_probing() {
        let dest = destination("exit");
        assert_eq!(
            connect_step(&tracker(&dest), None, &dest, OurSlot::NotHeld),
            ConnectStep::WaitRoutable
        );
    }

    #[test]
    fn connect_step_waits_for_the_probe_once_routable() {
        let dest = destination("exit");
        let mut rh = tracker(&dest);
        rh.set_routable(true);
        assert_eq!(connect_step(&rh, None, &dest, OurSlot::NotHeld), ConnectStep::WaitProbe);
    }

    #[test]
    fn connect_step_connects_only_over_a_ready_exit() {
        let dest = destination("exit");
        let mut rh = tracker(&dest);
        rh.set_routable(true);
        let ready = ready_probe(dest.clone());
        assert!(matches!(
            connect_step(&rh, Some(&ready), &dest, OurSlot::NotHeld),
            ConnectStep::Connect(_)
        ));

        let full = full_probe(dest.clone());
        assert_eq!(
            connect_step(&rh, Some(&full), &dest, OurSlot::NotHeld),
            ConnectStep::WaitProbe
        );
        assert!(
            matches!(
                connect_step(&rh, Some(&full), &dest, OurSlot::Held),
                ConnectStep::Connect(_)
            ),
            "a slot we hold counts as free"
        );
    }

    fn starting() -> Phase {
        Phase::Starting {
            safe_module: cached_safe(),
            edgli_init_state: None,
            issue: None,
        }
    }

    // A node without gas never runs, so a refuel waiting for its tunnel would wait forever.
    #[test]
    fn a_node_yet_to_run_refuels_directly_with_a_target_set() {
        assert!(refuel_reaches_cow_directly(&starting(), false, true));
        assert!(refuel_reaches_cow_directly(&Phase::HoprSyncing, false, true));
    }

    #[test]
    fn a_node_yet_to_run_does_not_refuel_through_the_armed_killswitch() {
        assert!(!refuel_reaches_cow_directly(&starting(), true, true));
        assert!(!refuel_reaches_cow_directly(&Phase::HoprSyncing, true, false));
    }

    #[test]
    fn a_running_node_refuels_directly_only_without_a_target_or_an_armed_killswitch() {
        assert!(!refuel_reaches_cow_directly(&Phase::HoprRunning, false, true));
        assert!(!refuel_reaches_cow_directly(
            &Phase::Connecting(attempt("exit", UpPhase::KillswitchLockdown)),
            true,
            true
        ));
        assert!(refuel_reaches_cow_directly(&Phase::HoprRunning, false, false));
        assert!(!refuel_reaches_cow_directly(&Phase::HoprRunning, true, false));
    }

    #[tokio::test]
    async fn a_requested_refuel_needs_force_to_run_without_a_connection() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = fresh_core().await;
        core.refuel_safe = Some(safe_address(&chain_safe()));
        core.phase = Phase::HoprRunning;

        assert_eq!(
            core.refuel_on_request(false, &results),
            ipc::RefuelResponse::NotConnected
        );
        assert!(matches!(core.refuel, RefuelState::Idle));

        assert_eq!(core.refuel_on_request(true, &results), ipc::RefuelResponse::Started);
        let attempt = core.cancel_refuel.clone();
        core.sync_refuel_reach();
        assert!(!attempt.is_cancelled());
        assert_eq!(
            core.refuel_on_request(true, &results),
            ipc::RefuelResponse::AlreadyRunning
        );

        core.killswitch_armed = true;
        core.sync_refuel_reach();
        core.cancel_on_shutdown.cancel();
        assert!(attempt.is_cancelled());
        assert_eq!(
            core.refuel_on_request(true, &results),
            ipc::RefuelResponse::KillswitchArmed
        );
    }

    #[tokio::test]
    async fn a_requested_refuel_skips_the_cooldown_and_an_earlier_permanent_failure() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = fresh_core().await;
        core.refuel_safe = Some(safe_address(&chain_safe()));
        core.phase = connected_through("exit", "wg0_gnosisvpn");

        for state in [RefuelState::CoolingDown(Instant::now()), RefuelState::Disabled] {
            core.refuel = state;
            assert_eq!(core.refuel_on_request(false, &results), ipc::RefuelResponse::Started);
            core.cancel_refuel_attempt();
        }
        core.cancel_on_shutdown.cancel();
    }

    #[tokio::test]
    async fn a_requested_refuel_is_refused_without_a_safe_or_when_switched_off() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = fresh_core().await;
        core.phase = Phase::Connected(attempt("exit", UpPhase::AdjustToMain));

        assert_eq!(core.refuel_on_request(true, &results), ipc::RefuelResponse::NotReady);

        core.refuel_safe = Some(safe_address(&chain_safe()));
        core.config.cowswap.wxhopr2xdai.enabled = false;
        assert_eq!(core.refuel_on_request(true, &results), ipc::RefuelResponse::Disabled);
    }

    #[tokio::test]
    async fn a_refuel_leaves_only_through_the_tunnel_unless_the_config_allows_more() {
        let TestCore {
            mut core, _state_home, ..
        } = fresh_core().await;
        assert!(core.config.cowswap.wxhopr2xdai.only_when_connected);

        for phase in [starting(), Phase::HoprSyncing, Phase::HoprRunning] {
            core.phase = phase;
            assert!(!core.refuel_reaches_cow(false), "{:?}", core.phase);
        }
        core.phase = connected_through("exit", "wg0_gnosisvpn");
        core.killswitch_armed = true;
        core.target = Some("exit".to_string());
        assert!(core.refuel_reaches_cow(false));

        core.config.cowswap.wxhopr2xdai.only_when_connected = false;
        assert!(core.refuel_reaches_cow(false));
        core.phase = Phase::HoprRunning;
        assert!(!core.refuel_reaches_cow(false));
        core.killswitch_armed = false;
        core.target = None;
        assert!(core.refuel_reaches_cow(false));
    }

    fn with_sidecar(mut conn: connection::up::Up) -> connection::up::Up {
        conn.relayer_sidecar = Some(hopr::RelayerSidecarHandle {
            number: 1,
            session: session_metadata(),
        });
        conn
    }

    fn ready_to_pay(conn: connection::up::Up) -> connection::up::Up {
        let mut conn = with_sidecar(conn);
        conn.registration = Some(
            serde_json::from_value(serde_json::json!({
                "public_key": "pub",
                "ip": "10.128.0.5",
                "newly_registered": false,
                "server_public_key": "srv",
                "preshared_key": "psk",
            }))
            .expect("valid registration"),
        );
        conn
    }

    #[test]
    fn pix_deposits_wait_for_the_sidecar_and_the_registration() {
        assert!(pix_deposits_held(
            &Phase::Connecting(attempt("exit", UpPhase::KillswitchLockdown)),
            true,
            false
        ));
        // A registration that then fails drops the session, so its deposit must not be in flight.
        assert!(pix_deposits_held(
            &Phase::Connecting(with_sidecar(attempt("exit", UpPhase::RegisterWg))),
            true,
            false
        ));
        // Without its side-car a connected session's relayer calls would ride the tunnel they pay for.
        assert!(pix_deposits_held(
            &Phase::Connected(attempt("exit", UpPhase::AdjustToMain)),
            true,
            false
        ));
        // Waiting on route health between reconnect attempts.
        assert!(pix_deposits_held(&Phase::HoprRunning, true, false));
    }

    #[test]
    fn pix_deposits_flow_once_ready_to_pay_or_the_killswitch_is_lifted() {
        assert!(!pix_deposits_held(
            &Phase::Connecting(ready_to_pay(attempt("exit", UpPhase::KillswitchLockdown))),
            true,
            false
        ));
        assert!(!pix_deposits_held(
            &Phase::Connected(ready_to_pay(attempt("exit", UpPhase::AdjustToMain))),
            true,
            false
        ));
        assert!(!pix_deposits_held(
            &Phase::Connecting(attempt("exit", UpPhase::OpeningPing)),
            false,
            false
        ));
        assert!(!pix_deposits_held(&Phase::HoprRunning, false, false));
    }

    fn view(phase: &Phase, reconnecting_since: Option<SystemTime>, target: Option<&str>) -> ipc::Connection {
        connection_view(phase, reconnecting_since, target, None, 3, None, None)
    }

    #[test]
    fn pix_deposits_are_held_out_of_data_whatever_the_phase() {
        assert!(pix_deposits_held(
            &Phase::Connected(ready_to_pay(attempt("exit", UpPhase::AdjustToMain))),
            true,
            true
        ));
        assert!(pix_deposits_held(&Phase::HoprRunning, false, true));
    }

    #[tokio::test]
    async fn a_pool_read_older_than_the_capacity_snapshot_is_not_applied() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = fresh_core().await;
        let wxhopr = balance::Balance::<balance::WxHOPR>::from;
        let pool = |core: &Core| {
            let allocs = core.fresh_capacity_allocations().expect("a capacity snapshot");
            allocs.exit_traffic.capacity.stake
        };
        // Read before a top-up of 100 that the snapshot already shows.
        core.on_results(Results::PixPoolFunds { res: Ok(wxhopr(0)) }, &results)
            .await;
        let topped_up = balance::CapacityAllocations {
            exit_traffic: balance::ExitTrafficFunds::new(wxhopr(100), wxhopr(1)),
            ..Default::default()
        };
        core.on_results(Results::CapacityAllocations { res: Ok(topped_up) }, &results)
            .await;
        assert_eq!(pool(&core), wxhopr(100));

        core.on_results(Results::PixPoolFunds { res: Ok(wxhopr(90)) }, &results)
            .await;
        assert_eq!(pool(&core), wxhopr(90), "a later read still shows a payment");
        core.cancel_on_shutdown.cancel();
    }

    #[tokio::test]
    async fn a_capacity_snapshot_without_the_pool_keeps_the_last_pool_figure() {
        let TestCore {
            mut core,
            results,
            _state_home,
            ..
        } = fresh_core().await;
        let wxhopr = balance::Balance::<balance::WxHOPR>::from;
        let snapshot = |exit_traffic| balance::CapacityAllocations {
            exit_traffic,
            ..Default::default()
        };
        let unread = || snapshot(balance::ExitTrafficFunds::unread(wxhopr(1)));
        let exit_traffic = |core: &Core| {
            let allocs = core.fresh_capacity_allocations().expect("a capacity snapshot");
            allocs.exit_traffic
        };

        core.on_results(Results::CapacityAllocations { res: Ok(unread()) }, &results)
            .await;
        assert!(exit_traffic(&core).unread, "no figure yet, so nothing to hold on");

        let read = snapshot(balance::ExitTrafficFunds::new(wxhopr(100), wxhopr(1)));
        core.on_results(Results::CapacityAllocations { res: Ok(read) }, &results)
            .await;
        core.on_results(Results::PixPoolFunds { res: Ok(wxhopr(90)) }, &results)
            .await;
        core.on_results(Results::CapacityAllocations { res: Ok(unread()) }, &results)
            .await;
        let kept = exit_traffic(&core);
        assert!(!kept.unread);
        assert_eq!(kept.price_per_byte, wxhopr(1));
        assert_eq!(
            kept.capacity.stake,
            wxhopr(90),
            "the payment read in between still shows"
        );
        core.cancel_on_shutdown.cancel();
    }

    #[test]
    fn waiting_on_route_health_reports_a_reconnect_without_a_phase() {
        let since = SystemTime::UNIX_EPOCH;
        assert_eq!(
            view(&Phase::HoprRunning, Some(since), Some("exit")),
            ipc::Connection::Reconnecting {
                destination: "exit".into(),
                since,
                phase: None,
                step: None,
                issue: None,
            }
        );
    }

    #[test]
    fn a_first_connect_waiting_on_route_health_is_not_a_reconnect() {
        assert_eq!(
            view(&Phase::HoprRunning, None, Some("exit")),
            ipc::Connection::Disconnected
        );
    }

    #[test]
    fn a_connect_waiting_on_the_probe_is_checking_the_exit() {
        let since = SystemTime::UNIX_EPOCH;
        let issue = ipc::ConnectIssue {
            kind: ipc::ConnectIssueKind::ExitUnreachable,
            attempts: 3,
            message: "no path".to_string(),
        };
        let connection = connection_view(
            &Phase::HoprRunning,
            None,
            Some("exit"),
            Some(since),
            3,
            Some(issue.clone()),
            None,
        );
        assert_eq!(
            connection,
            ipc::Connection::Connecting {
                destination: "exit".into(),
                since,
                phase: UpPhase::Init,
                step: ipc::ConnectStep::CheckingExit,
                issue: Some(issue),
                pix: None,
            }
        );
    }

    #[test]
    fn a_reconnect_waiting_on_the_probe_is_checking_the_exit() {
        let since = SystemTime::UNIX_EPOCH;
        let connection = connection_view(
            &Phase::HoprRunning,
            Some(since),
            Some("exit"),
            Some(since),
            3,
            None,
            None,
        );
        assert!(
            matches!(
                connection,
                ipc::Connection::Reconnecting {
                    phase: None,
                    step: Some(ipc::ConnectStep::CheckingExit),
                    ..
                }
            ),
            "{connection:?}"
        );
    }

    // After a worker restart the target can name a discovered exit the config has never seen.
    #[test]
    fn a_target_not_yet_published_by_discovery_is_still_reported() {
        let connection = view(&Phase::HoprRunning, Some(SystemTime::UNIX_EPOCH), Some("0xdiscovered"));
        assert!(matches!(connection, ipc::Connection::Reconnecting { .. }));
        assert_eq!(connection.destination(), Some(&"0xdiscovered".into()));
    }

    #[test]
    fn a_cleared_target_reports_nothing() {
        assert_eq!(
            view(&Phase::HoprRunning, Some(SystemTime::UNIX_EPOCH), None),
            ipc::Connection::Disconnected
        );
    }

    #[test]
    fn an_attempt_in_flight_reports_its_phase() {
        let phase = Phase::Connecting(attempt("exit", UpPhase::VerifyPing));
        assert_eq!(
            view(&phase, Some(SystemTime::UNIX_EPOCH), Some("exit")),
            ipc::Connection::Reconnecting {
                destination: "exit".into(),
                since: SystemTime::UNIX_EPOCH,
                phase: Some(UpPhase::VerifyPing),
                step: Some(ipc::ConnectStep::Verifying),
                issue: None,
            }
        );
    }

    #[test]
    fn a_session_closed_while_awaiting_payment_is_a_failed_payment() {
        assert_eq!(
            pump_exit_issue(&UpPhase::AwaitingPayment),
            ipc::ConnectIssueKind::PaymentFailed
        );
        assert_eq!(
            pump_exit_issue(&UpPhase::EstablishWgTunnel),
            ipc::ConnectIssueKind::ExitUnreachable
        );
    }

    #[test]
    fn a_repeated_issue_counts_up_and_another_starts_over() {
        let route = ipc::ConnectIssueKind::PaymentRouteUnavailable;
        let first = next_connect_issue(None, route, "first".to_string());
        let again = next_connect_issue(Some(first.clone()), route, "again".to_string());
        let other = next_connect_issue(
            Some(again.clone()),
            ipc::ConnectIssueKind::ExitUnreachable,
            "other".to_string(),
        );
        assert_eq!((first.attempts, again.attempts, other.attempts), (1, 2, 1));
        assert_eq!(again.message, "again", "the latest failure wins");
    }

    #[test]
    fn another_registration_reason_keeps_counting() {
        let timeout = ipc::ConnectIssueKind::RegistrationFailed {
            reason: ipc::RegistrationFailure::Timeout,
        };
        let reset = ipc::ConnectIssueKind::RegistrationFailed {
            reason: ipc::RegistrationFailure::ConnectionReset,
        };
        let first = next_connect_issue(None, timeout, "timed out".to_string());
        let again = next_connect_issue(Some(first), reset, "reset".to_string());
        assert_eq!(again.attempts, 2);
        assert_eq!(again.kind, reset, "the latest reason wins");
    }

    #[test]
    fn an_attempt_reports_its_issue() {
        let phase = Phase::Connecting(attempt("exit", UpPhase::KillswitchLockdown));
        let issue = ipc::ConnectIssue {
            kind: ipc::ConnectIssueKind::PaymentRouteUnavailable,
            attempts: 2,
            message: "no relayer route".to_string(),
        };
        let connection = connection_view(&phase, None, None, None, 3, Some(issue.clone()), None);
        assert!(
            matches!(connection, ipc::Connection::Connecting { step: ipc::ConnectStep::Securing, issue: Some(ref i), .. } if *i == issue),
            "{connection:?}"
        );
    }

    // Guards the system tests, which poll for `connecting` to follow a fresh connection.
    #[test]
    fn a_fresh_connection_still_reports_connecting() {
        let phase = Phase::Connecting(attempt("exit", UpPhase::VerifyPing));
        let connection = view(&phase, None, None);
        assert!(
            matches!(connection, ipc::Connection::Connecting { ref phase, .. } if *phase == UpPhase::VerifyPing),
            "{connection:?}"
        );
        assert_eq!(connection.destination(), Some(&"exit".into()));
    }

    #[test]
    fn a_live_connection_never_reports_a_reconnect() {
        let phase = Phase::Connected(attempt("exit", UpPhase::ConnectionEstablished));
        let connection = view(&phase, Some(SystemTime::UNIX_EPOCH), Some("exit"));
        assert!(
            matches!(connection, ipc::Connection::Connected { .. }),
            "{connection:?}"
        );
    }

    fn ipv4(s: &str) -> net::Ipv4Addr {
        s.parse().expect("valid ipv4")
    }

    fn peer(byte: u8, literal: &[&str], hosts: &[&str]) -> (Address, Peer) {
        let address = Address::from([byte; 20]);
        let ipv4_addrs = literal.iter().map(|ip| ipv4(ip)).collect();
        let hosts = hosts.iter().map(|host| host.to_string()).collect();
        (address, Peer::new(address, ipv4_addrs, hosts))
    }

    fn answers(entries: &[(&str, &[&str])]) -> HashMap<String, Vec<net::Ipv4Addr>> {
        entries
            .iter()
            .map(|(host, ips)| (host.to_string(), ips.iter().map(|ip| ipv4(ip)).collect()))
            .collect()
    }

    const RELAY: &str = "test.ddns.hopr.online";

    // DNS is out of reach while the killswitch is armed; losing the address there cuts a peer in use.
    #[test]
    fn a_failed_lookup_keeps_the_hosts_last_answer() {
        let peers = HashMap::from([peer(1, &[], &[RELAY])]);
        let mut peer_hosts = HashMap::new();

        remember_peer_hosts(&mut peer_hosts, &peers, answers(&[(RELAY, &["79.184.15.90"])]));
        remember_peer_hosts(&mut peer_hosts, &peers, HashMap::new());

        assert_eq!(peer_hosts, answers(&[(RELAY, &["79.184.15.90"])]));
    }

    #[test]
    fn a_fresh_answer_replaces_the_last_one() {
        let peers = HashMap::from([peer(1, &[], &[RELAY])]);
        let mut peer_hosts = answers(&[(RELAY, &["79.184.15.90"])]);

        remember_peer_hosts(&mut peer_hosts, &peers, answers(&[(RELAY, &["1.2.3.4"])]));

        assert_eq!(peer_hosts, answers(&[(RELAY, &["1.2.3.4"])]));
    }

    #[test]
    fn a_host_no_longer_announced_is_forgotten() {
        let peers = HashMap::from([peer(1, &["78.60.147.136"], &[])]);
        let mut peer_hosts = answers(&[(RELAY, &["79.184.15.90"])]);

        remember_peer_hosts(&mut peer_hosts, &peers, HashMap::new());

        assert!(peer_hosts.is_empty());
    }

    #[test]
    fn a_peer_gets_its_literal_and_resolved_addresses() {
        let peers = HashMap::from([
            peer(1, &[], &[RELAY]),
            peer(2, &["78.60.147.136"], &[RELAY]),
            peer(3, &[], &["gone.example.com"]),
        ]);
        let peer_hosts = answers(&[(RELAY, &["79.184.15.90", "1.2.3.4"])]);

        let addrs = peer_ipv4_addrs(&peers, &peer_hosts);

        let addrs_of = |byte: u8| addrs[&Address::from([byte; 20])].clone();
        assert_eq!(addrs_of(1), vec![ipv4("1.2.3.4"), ipv4("79.184.15.90")]);
        assert_eq!(
            addrs_of(2),
            vec![ipv4("1.2.3.4"), ipv4("78.60.147.136"), ipv4("79.184.15.90")]
        );
        assert!(addrs_of(3).is_empty());
    }

    fn update_peer_ips(request: Result<CoreToWorker, mpsc::error::TryRecvError>) -> Option<Vec<net::Ipv4Addr>> {
        match request {
            Ok(CoreToWorker::RequestToRoot(RequestToRoot::UpdatePeerIps { peer_ips })) => Some(peer_ips),
            _ => None,
        }
    }

    fn lockdown(tunnel: crate::killswitch::TunnelAccess) -> Results {
        let (resp, _) = oneshot::channel();
        Results::ConnectionRequestToRoot(RunnerToRoot::KillswitchLockdown { tunnel, resp })
    }

    // gnosis_vpn-client#1118: a relay announcing only a hostname still reaches root's peer list.
    #[tokio::test]
    async fn the_resolved_address_of_a_hostname_only_peer_reaches_root() {
        let TestCore {
            mut core,
            mut from_core,
            results,
            ..
        } = fresh_core().await;
        core.announced_peers = Some(HashMap::from([
            peer(1, &[], &[RELAY]),
            peer(2, &["78.60.147.136"], &[]),
        ]));
        core.peer_hosts_lookup = 1;
        let resolved = answers(&[(RELAY, &["79.184.15.90"])]);

        core.on_results(Results::PeerHostsResolved { lookup: 1, resolved }, &results)
            .await;

        let expected = vec![ipv4("78.60.147.136"), ipv4("79.184.15.90")];
        assert_eq!(update_peer_ips(from_core.try_recv()), Some(expected));
    }

    #[tokio::test]
    async fn answers_of_a_superseded_lookup_are_dropped() {
        let TestCore { mut core, results, .. } = fresh_core().await;
        core.announced_peers = Some(HashMap::from([peer(1, &[], &[RELAY])]));
        core.peer_hosts_lookup = 2;

        let resolved = answers(&[(RELAY, &["79.184.15.90"])]);
        core.on_results(Results::PeerHostsResolved { lookup: 1, resolved }, &results)
            .await;

        assert!(core.peer_hosts.is_empty());
    }

    // The worker's own resolver uses the WAN link's servers, so an armed killswitch changes nothing.
    #[tokio::test]
    async fn hostnames_are_looked_up_while_armed() {
        let TestCore { mut core, .. } = fresh_core().await;
        core.announced_peers = Some(HashMap::from([peer(1, &[], &[RELAY])]));
        core.killswitch_armed = true;
        let (results, mut lookups) = mpsc::channel(4);

        core.spawn_peer_hosts_resolve(&results);
        let lookup = tokio::time::timeout(Duration::from_secs(5), lookups.recv()).await;

        assert!(
            matches!(lookup, Ok(Some(Results::PeerHostsResolved { lookup, .. })) if lookup == core.peer_hosts_lookup),
            "a lookup of the latest generation"
        );
        core.cancel_on_shutdown.cancel();
    }

    #[tokio::test]
    async fn the_lockdown_request_names_only_the_tunnel() {
        let TestCore {
            mut core,
            mut from_core,
            results,
            ..
        } = fresh_core().await;

        core.on_results(lockdown(crate::killswitch::TunnelAccess::Closed), &results)
            .await;

        let request = from_core.try_recv();
        assert!(
            matches!(
                &request,
                Ok(CoreToWorker::RequestToRoot(RequestToRoot::KillswitchLockdown {
                    tunnel: crate::killswitch::TunnelAccess::Closed,
                    ..
                }))
            ),
            "{request:?}"
        );
    }

    #[tokio::test]
    async fn a_worker_spawned_armed_starts_armed() {
        let TestCore { core, .. } = core_spawned_with(|spawn| spawn.armed()).await;
        assert!(core.killswitch_armed);
    }

    // The worker routes by identity, so a connect has nothing to wait for in the peer list.
    #[tokio::test]
    async fn a_failed_fetch_does_not_hold_a_connect() {
        let TestCore { mut core, results, .. } = fresh_core().await;
        core.target = Some(destination("exit").connect_id.clone());
        let error = runner::Error::Hopr(HoprError::HoprLib(edgli::hopr_lib::errors::HoprLibError::GeneralError(
            "chain not ready".to_string(),
        )));

        core.on_results(Results::AnnouncedPeers { res: Err(error) }, &results)
            .await;

        assert!(core.connect_issue.is_none());
        core.cancel_on_shutdown.cancel();
    }

    #[tokio::test]
    async fn an_empty_fetch_keeps_the_last_snapshot() {
        let TestCore {
            mut core,
            mut from_core,
            results,
            ..
        } = fresh_core().await;

        core.on_results(
            Results::AnnouncedPeers {
                res: Ok(HashMap::from([peer(1, &["78.60.147.136"], &[])])),
            },
            &results,
        )
        .await;
        let first = update_peer_ips(from_core.try_recv());
        core.on_results(
            Results::AnnouncedPeers {
                res: Ok(HashMap::new()),
            },
            &results,
        )
        .await;

        assert_eq!(first, Some(vec![ipv4("78.60.147.136")]));
        assert!(core.announced_peers.is_some(), "the last snapshot is kept");
        assert!(from_core.try_recv().is_err(), "no empty update sent to root");
        core.cancel_on_shutdown.cancel();
    }

    /// Root applies the block an accepted connect asks for.
    async fn connect_reply(core: &mut Core, results: &mpsc::Sender<Results>) -> Response {
        let (resp, reply) = oneshot::channel();
        core.on_event(
            WorkerToCore::WorkerCommand {
                cmd: WorkerCommand::Connect {
                    destination: "exit".into(),
                },
                resp,
            },
            results,
        )
        .await;
        let awaiting_root = core
            .responders
            .iter()
            .find(|(_, responder)| matches!(responder, Responder::Connect(_)))
            .map(|(request_id, _)| *request_id);
        if let Some(request_id) = awaiting_root {
            let res = Ok(());
            let event = WorkerToCore::ResponseFromRoot(ResponseFromRoot::KillswitchLockdown { request_id, res });
            core.on_event(event, results).await;
        }
        reply.await.expect("connect answered")
    }

    fn quick_check(available_slots: u32) -> Result<probe::QuickProbeOutcome, String> {
        Ok(probe::QuickProbeOutcome {
            versions: probe::ExitVersions {
                api: vec![probe::ApiVersion::new(1)],
                server: None,
            },
            api_version: Some(probe::ApiVersion::new(1)),
            health: probe::Health {
                slots: probe::Slots {
                    total: 10,
                    available: available_slots,
                    connected: 10 - available_slots,
                },
                load_avg: probe::LoadAvg {
                    one: 0.1,
                    five: 0.1,
                    fifteen: 0.1,
                    nproc: 4,
                },
            },
            status_rtt: Duration::from_millis(100),
            exit_channels: None,
        })
    }

    async fn core_with_routable_exit() -> TestCore {
        let mut test = fresh_core().await;
        let dest = destination("exit");
        let mut rh = tracker(&dest);
        rh.set_routable(true);
        test.core.route_healths.insert(dest.key(), rh);
        test.core.config.destinations = destination::Destinations::from_iter([dest]);
        // Past the first connect, so the test host's own VPN tunnels are not scanned.
        test.core.killswitch_armed = true;
        test
    }

    fn lockdown_request(
        from_core: &mut mpsc::Receiver<CoreToWorker>,
    ) -> Option<(u64, crate::killswitch::TunnelAccess)> {
        while let Ok(CoreToWorker::RequestToRoot(request)) = from_core.try_recv() {
            if let RequestToRoot::KillswitchLockdown { request_id, tunnel, .. } = request {
                return Some((request_id, tunnel));
            }
        }
        None
    }

    async fn accepted_connect_awaiting_root(
        core: &mut Core,
        results: &mpsc::Sender<Results>,
        from_core: &mut mpsc::Receiver<CoreToWorker>,
    ) -> (u64, oneshot::Receiver<Response>) {
        let (resp, mut reply) = oneshot::channel();
        let cmd = WorkerCommand::Connect {
            destination: "exit".into(),
        };
        core.on_event(WorkerToCore::WorkerCommand { cmd, resp }, results).await;
        assert!(reply.try_recv().is_err(), "replied before root applied the block");
        assert_eq!(core.target, None);
        let (request_id, tunnel) = lockdown_request(from_core).expect("asked root for the block");
        assert_eq!(tunnel, crate::killswitch::TunnelAccess::Closed);
        (request_id, reply)
    }

    // The block must hold before the app hears the connect was accepted.
    #[tokio::test]
    async fn an_accepted_connect_asks_root_for_the_block_before_it_replies() {
        let TestCore {
            mut core,
            results,
            mut from_core,
            ..
        } = core_with_routable_exit().await;

        let (request_id, reply) = accepted_connect_awaiting_root(&mut core, &results, &mut from_core).await;
        let res = Ok(());
        core.on_event(
            WorkerToCore::ResponseFromRoot(ResponseFromRoot::KillswitchLockdown { request_id, res }),
            &results,
        )
        .await;

        let reply = reply.await.expect("connect answered");
        assert!(
            matches!(reply, Response::Connect(ipc::ConnectResponse::WaitingToConnect { .. })),
            "{reply:?}"
        );
        assert_eq!(core.target.as_deref(), Some("exit"));
    }

    /// Connects to `other` from `phase`, with `exit` as the target that armed the block.
    async fn switch_reply(phase: Phase) -> (Response, Vec<CoreToWorker>, Option<String>) {
        let TestCore {
            mut core,
            results,
            mut from_core,
            ..
        } = core_with_routable_exit().await;
        let other = other_exit("other");
        let mut rh = tracker(&other);
        rh.set_routable(true);
        core.route_healths.insert(other.key(), rh);
        core.config.destinations = destination::Destinations::from_iter([destination("exit"), other]);
        core.target = Some("exit".to_string());
        core.phase = phase;

        let (resp, mut reply) = oneshot::channel();
        let cmd = WorkerCommand::Connect {
            destination: "other".into(),
        };
        core.on_event(WorkerToCore::WorkerCommand { cmd, resp }, &results).await;

        let reply = reply.try_recv().expect("a switch replies without waiting for root");
        let mut sent = Vec::new();
        while let Ok(msg) = from_core.try_recv() {
            sent.push(msg);
        }
        core.cancel_on_shutdown.cancel();
        (reply, sent, core.target)
    }

    fn asks_for_the_block(sent: &[CoreToWorker]) -> bool {
        sent.iter().any(|msg| {
            matches!(
                msg,
                CoreToWorker::RequestToRoot(RequestToRoot::KillswitchLockdown { .. })
            )
        })
    }

    // Connect arms, Disconnect disarms: a switch stays within the armed state.
    #[tokio::test]
    async fn a_switch_while_connected_keeps_the_block_without_asking_root() {
        let phase = Phase::Connected(attempt("exit", UpPhase::ConnectionEstablished));

        let (reply, sent, target) = switch_reply(phase).await;

        assert!(
            matches!(reply, Response::Connect(ipc::ConnectResponse::WaitingToConnect { .. })),
            "{reply:?}"
        );
        assert!(!asks_for_the_block(&sent), "{sent:?}");
        assert_eq!(target.as_deref(), Some("other"));
    }

    #[tokio::test]
    async fn a_switch_while_connecting_keeps_the_block_without_asking_root() {
        let phase = Phase::Connecting(attempt("exit", UpPhase::AwaitingPayment));

        let (reply, sent, target) = switch_reply(phase).await;

        assert!(
            matches!(reply, Response::Connect(ipc::ConnectResponse::WaitingToConnect { .. })),
            "{reply:?}"
        );
        assert!(!asks_for_the_block(&sent), "{sent:?}");
        assert_eq!(target.as_deref(), Some("other"));
    }

    // Between connections (a switch's teardown, a reconnect gap) the target still holds the block.
    #[tokio::test]
    async fn a_switch_between_connections_keeps_the_block_without_asking_root() {
        let (reply, sent, target) = switch_reply(Phase::HoprRunning).await;

        assert!(
            matches!(reply, Response::Connect(ipc::ConnectResponse::WaitingToConnect { .. })),
            "{reply:?}"
        );
        assert!(!asks_for_the_block(&sent), "{sent:?}");
        assert_eq!(target.as_deref(), Some("other"));
    }

    #[tokio::test]
    async fn a_block_root_could_not_apply_refuses_the_connect() {
        let TestCore {
            mut core,
            results,
            mut from_core,
            ..
        } = core_with_routable_exit().await;

        let (request_id, reply) = accepted_connect_awaiting_root(&mut core, &results, &mut from_core).await;
        let res = Err("nft refused".to_string());
        core.on_event(
            WorkerToCore::ResponseFromRoot(ResponseFromRoot::KillswitchLockdown { request_id, res }),
            &results,
        )
        .await;

        let reply = reply.await.expect("connect answered");
        assert!(
            matches!(&reply, Response::Connect(ipc::ConnectResponse::KillswitchFailed { reason }) if reason == "nft refused"),
            "{reply:?}"
        );
        assert_eq!(core.target, None);
    }

    #[tokio::test]
    async fn connect_without_a_probe_waits_for_the_connections_probe() {
        let TestCore { mut core, results, .. } = core_with_routable_exit().await;
        let key = destination("exit").key();
        let rh = core.route_healths.get_mut(&key).expect("tracked");
        rh.apply_quick_probe(&quick_check(3), SystemTime::now());

        let reply = connect_reply(&mut core, &results).await;

        let Response::Connect(ipc::ConnectResponse::WaitingToConnect { route_health, .. }) = reply else {
            panic!("expected an accepted wait, got {reply:?}");
        };
        assert_eq!(route_health, ipc::RouteHealthState::Routable);
        assert_eq!(core.target.as_deref(), Some("exit"));
    }

    #[tokio::test]
    async fn connect_to_an_exit_a_quick_check_found_incompatible_waits_for_the_connections_probe() {
        let TestCore { mut core, results, .. } = core_with_routable_exit().await;
        let key = destination("exit").key();
        let mut incompatible = quick_check(3);
        if let Ok(found) = &mut incompatible {
            found.api_version = None;
        }
        let rh = core.route_healths.get_mut(&key).expect("tracked");
        rh.apply_quick_probe(&incompatible, SystemTime::now());

        let reply = connect_reply(&mut core, &results).await;

        assert!(
            matches!(reply, Response::Connect(ipc::ConnectResponse::WaitingToConnect { .. })),
            "the exit may have upgraded since, got {reply:?}"
        );
        assert_eq!(core.target.as_deref(), Some("exit"));
    }

    #[tokio::test]
    async fn connect_without_a_route_waits_and_names_the_phase() {
        let TestCore { mut core, results, .. } = core_with_routable_exit().await;
        let key = destination("exit").key();
        core.route_healths.get_mut(&key).expect("tracked").set_routable(false);

        let reply = connect_reply(&mut core, &results).await;

        let Response::Connect(ipc::ConnectResponse::WaitingToConnect { route_health, .. }) = reply else {
            panic!("expected an accepted wait, got {reply:?}");
        };
        assert_eq!(route_health, ipc::RouteHealthState::NoRoute);
        let status = core.build_status();
        let view = status.destinations[0].route_health.as_ref().expect("tracked");
        assert_eq!(view.state, ipc::RouteHealthState::NoRoute);
    }

    fn ready_probe(dest: Destination) -> Probe {
        let mut probe = Probe::without_task(dest, 1);
        probe.apply(probe::Event::Opened {
            session: session_metadata(),
            since: SystemTime::UNIX_EPOCH,
        });
        probe.apply(probe::Event::Version {
            checked_at: SystemTime::UNIX_EPOCH,
            versions: probe::ExitVersions {
                api: vec![probe::ApiVersion::new(1)],
                server: None,
            },
        });
        probe.apply(probe::Event::Ping {
            checked_at: SystemTime::UNIX_EPOCH,
            rtt: Duration::from_millis(50),
        });
        let Ok(check) = quick_check(3) else { unreachable!() };
        probe.apply(probe::Event::Load {
            checked_at: SystemTime::UNIX_EPOCH,
            health: check.health,
        });
        probe
    }

    fn full_probe(dest: Destination) -> Probe {
        let mut probe = ready_probe(dest);
        let Ok(check) = quick_check(0) else { unreachable!() };
        probe.apply(probe::Event::Load {
            checked_at: SystemTime::UNIX_EPOCH,
            health: check.health,
        });
        probe
    }

    #[tokio::test]
    async fn a_refused_connect_keeps_the_pending_reconnect() {
        let TestCore {
            mut core,
            results,
            mut from_core,
            ..
        } = core_with_routable_exit().await;
        let resume = connection::up::Resume::try_from(&connected_with_key("other")).expect("has a key");
        core.resume = Some(resume);
        core.reconnecting_since = Some(SystemTime::now());
        let not_allowed = not_allowed_destination("exit");
        core.route_healths = HashMap::from([(not_allowed.key(), tracker(&not_allowed))]);
        core.config.destinations = destination::Destinations::from_iter([not_allowed]);

        let reply = connect_reply(&mut core, &results).await;

        assert!(
            matches!(reply, Response::Connect(ipc::ConnectResponse::UnableToConnect { .. })),
            "got {reply:?}"
        );
        assert!(core.resume.is_some(), "the kept registration survives");
        assert!(core.reconnecting_since.is_some());
        assert!(from_core.try_recv().is_err(), "no tunnel teardown requested");
    }

    #[tokio::test]
    async fn a_connect_abandoning_the_resume_waits_on_a_full_exit() {
        let TestCore { mut core, results, .. } = core_with_routable_exit().await;
        let resume = connection::up::Resume::try_from(&connected_with_key("exit")).expect("has a key");
        core.resume = Some(resume);
        core.user_probe = Some(full_probe(destination("exit")));

        let reply = connect_reply(&mut core, &results).await;

        let Response::Connect(ipc::ConnectResponse::WaitingToConnect { route_health, .. }) = reply else {
            panic!("got {reply:?}");
        };
        assert_eq!(route_health, ipc::RouteHealthState::Full);
    }

    #[tokio::test]
    async fn a_probe_against_moved_endpoints_does_not_count_as_ready() {
        let TestCore { mut core, results, .. } = core_with_routable_exit().await;
        let mut moved = destination("exit");
        moved.gnosis_vpn_server = "10.0.0.9:8000".parse().expect("socket address");
        core.user_probe = Some(ready_probe(moved));

        let reply = connect_reply(&mut core, &results).await;

        let Response::Connect(ipc::ConnectResponse::WaitingToConnect { route_health, .. }) = reply else {
            panic!("expected an accepted wait, got {reply:?}");
        };
        assert_eq!(route_health, ipc::RouteHealthState::Routable);
    }

    #[tokio::test]
    async fn a_ready_user_probe_becomes_the_connections_probe() {
        let TestCore { mut core, results, .. } = core_with_routable_exit().await;
        core.phase = Phase::HoprRunning;
        core.user_probe = Some(ready_probe(destination("exit")));

        let reply = connect_reply(&mut core, &results).await;

        assert!(
            matches!(reply, Response::Connect(ipc::ConnectResponse::Connecting { .. })),
            "{reply:?}"
        );
        assert!(core.user_probe.is_none(), "the user slot is free for another exit");
        assert_eq!(
            core.connection_probe.as_ref().map(Probe::key),
            Some(destination("exit").key())
        );
    }

    #[tokio::test]
    async fn a_target_drops_a_probe_of_an_exit_it_moved_away_from() {
        let TestCore { mut core, results, .. } = core_with_routable_exit().await;
        core.phase = Phase::HoprRunning;
        core.connection_probe = Some(ready_probe(other_exit("old")));
        let mut third = other_exit("third");
        third.address = Address::from([3u8; 20]);
        core.user_probe = Some(ready_probe(third.clone()));

        core.ensure_connection_probe(&destination("exit"), &results);

        assert!(core.connection_probe.is_none(), "no node in tests, so nothing reopens");
        assert_eq!(core.user_probe.as_ref().map(Probe::key), Some(third.key()));
    }

    #[tokio::test]
    async fn a_connection_keeps_its_probe_on_moved_endpoints() {
        let TestCore { mut core, results, .. } = core_with_routable_exit().await;
        let mut moved = destination("exit");
        moved.gnosis_vpn_server = "10.0.0.9:8000".parse().expect("socket address");
        core.phase = Phase::Connected(attempt("exit", UpPhase::ConnectionEstablished));
        core.connection_probe = Some(ready_probe(moved.clone()));

        core.ensure_connection_probe(&destination("exit"), &results);

        assert_eq!(
            core.connection_probe
                .as_ref()
                .map(|p| p.destination().gnosis_vpn_server),
            Some(moved.gnosis_vpn_server)
        );
    }

    #[tokio::test]
    async fn disconnect_degrades_the_connections_probe() {
        let TestCore { mut core, results, .. } = core_with_routable_exit().await;
        let conn = connected_with_key("exit");
        core.phase = Phase::Connected(conn.clone());
        core.connection_probe = Some(ready_probe(destination("exit")));
        core.user_probe = Some(ready_probe(other_exit("other")));

        core.disconnect_from_connection(&conn, &results);

        assert!(core.connection_probe.is_none());
        assert!(core.user_probe.is_some(), "the user probe outlives the connection");
    }

    fn track_routable(core: &mut Core, dest: &Destination) {
        let mut rh = tracker(dest);
        rh.set_routable(true);
        core.route_healths.insert(dest.key(), rh);
    }

    /// The RTT `ready_probe` pings with, so a kept check is told apart from a quick check's.
    fn kept_probe_rtt(core: &Core, dest: &Destination) -> Option<Duration> {
        match core.route_healths.get(&dest.key())?.quick_probe()? {
            ipc::QuickProbeState::Checked(check) => Some(check.status_rtt),
            _ => None,
        }
    }

    const PROBE_RTT: Option<Duration> = Some(Duration::from_millis(50));

    #[tokio::test]
    async fn unprobe_keeps_the_user_probes_check() {
        let TestCore { mut core, results, .. } = core_with_routable_exit().await;
        let other = other_exit("other");
        track_routable(&mut core, &other);
        core.user_probe = Some(ready_probe(other.clone()));

        unprobe_reply(&mut core, &results).await;

        assert_eq!(kept_probe_rtt(&core, &other), PROBE_RTT);
    }

    #[tokio::test]
    async fn a_user_probe_giving_up_keeps_its_earlier_check() {
        let TestCore { mut core, results, .. } = core_with_routable_exit().await;
        let other = other_exit("other");
        track_routable(&mut core, &other);
        core.user_probe = Some(ready_probe(other.clone()));
        let gave_up = Results::Probe {
            generation: 1,
            event: probe::Event::OpenGaveUp {
                error: "no path".to_string(),
            },
        };

        core.on_results(gave_up, &results).await;

        assert!(core.user_probe.is_none());
        assert_eq!(kept_probe_rtt(&core, &other), PROBE_RTT);
    }

    #[tokio::test]
    async fn a_probe_without_every_check_leaves_the_quick_result_alone() {
        let TestCore { mut core, results, .. } = core_with_routable_exit().await;
        let other = other_exit("other");
        track_routable(&mut core, &other);
        let rh = core.route_healths.get_mut(&other.key()).expect("tracked");
        rh.apply_quick_probe(&quick_check(3), SystemTime::now());
        core.user_probe = Some(Probe::without_task(other.clone(), 1));

        unprobe_reply(&mut core, &results).await;

        assert_eq!(kept_probe_rtt(&core, &other), Some(Duration::from_millis(100)));
    }

    #[tokio::test]
    async fn a_connections_probe_giving_up_keeps_its_check() {
        let TestCore { mut core, results, .. } = core_with_routable_exit().await;
        core.target = Some("exit".into());
        core.connection_probe = Some(ready_probe(destination("exit")));
        let gave_up = Results::Probe {
            generation: 1,
            event: probe::Event::OpenGaveUp {
                error: "no path".to_string(),
            },
        };

        core.on_results(gave_up, &results).await;

        assert_eq!(kept_probe_rtt(&core, &destination("exit")), PROBE_RTT);
    }

    #[tokio::test]
    async fn a_target_change_keeps_the_dropped_probes_check() {
        let TestCore { mut core, results, .. } = core_with_routable_exit().await;
        core.phase = Phase::HoprRunning;
        let old = other_exit("old");
        track_routable(&mut core, &old);
        core.connection_probe = Some(ready_probe(old.clone()));

        core.ensure_connection_probe(&destination("exit"), &results);

        assert_eq!(kept_probe_rtt(&core, &old), PROBE_RTT);
    }

    #[tokio::test]
    async fn a_reopened_stale_probe_keeps_its_check() {
        let TestCore { mut core, results, .. } = core_with_routable_exit().await;
        core.phase = Phase::HoprRunning;
        let mut moved = destination("exit");
        moved.gnosis_vpn_server = "10.0.0.9:8000".parse().expect("socket address");
        core.connection_probe = Some(ready_probe(moved));

        core.ensure_connection_probe(&destination("exit"), &results);

        assert!(core.connection_probe.is_none(), "no node in tests, so nothing reopens");
        assert_eq!(kept_probe_rtt(&core, &destination("exit")), PROBE_RTT);
    }

    #[tokio::test]
    async fn clearing_the_target_keeps_the_probes_check() {
        let TestCore { mut core, results, .. } = core_with_routable_exit().await;
        core.phase = Phase::HoprRunning;
        core.connection_probe = Some(ready_probe(destination("exit")));

        core.act_on_target(&results);

        assert!(core.connection_probe.is_none());
        assert_eq!(kept_probe_rtt(&core, &destination("exit")), PROBE_RTT);
    }

    #[tokio::test]
    async fn disconnect_keeps_the_degraded_probes_check() {
        let TestCore { mut core, results, .. } = core_with_routable_exit().await;
        let conn = connected_with_key("exit");
        core.phase = Phase::Connected(conn.clone());
        core.connection_probe = Some(ready_probe(destination("exit")));

        core.disconnect_from_connection(&conn, &results);

        assert_eq!(kept_probe_rtt(&core, &destination("exit")), PROBE_RTT);
    }

    #[tokio::test]
    async fn status_shows_a_kept_check_without_a_running_probe() {
        let TestCore { mut core, results, .. } = core_with_routable_exit().await;
        core.target = Some("exit".into());
        core.connection_probe = Some(ready_probe(destination("exit")));
        core.target = None;
        core.phase = Phase::HoprRunning;

        core.act_on_target(&results);
        let status = core.build_status();

        let view = status.destinations[0].route_health.as_ref().expect("tracked");
        assert_eq!(
            view.state,
            ipc::RouteHealthState::Routable,
            "a kept check never gates a connect"
        );
        assert!(matches!(view.quick_probe, Some(ipc::QuickProbeState::Checked(_))));
        assert!(status.probes.is_empty());
    }

    async fn core_on_full_walked_exit() -> Core {
        let TestCore { mut core, .. } = core_with_routable_exit().await;
        let dest = destination("exit");
        let rh = core.route_healths.get_mut(&dest.key()).expect("tracked");
        rh.apply_walk(crate::route_health::RouteWalk::Paths {
            walked_at: SystemTime::now(),
            count: 1,
            distinct_first_relays: 1,
            best_relays: vec![],
            best_value: 0.5,
            return_count: 1,
            return_best_relays: vec![],
            return_best_value: 0.5,
        });
        core.connection_probe = Some(full_probe(dest));
        core
    }

    #[tokio::test]
    async fn status_scores_the_exit_we_hold_the_last_slot_of() {
        let mut core = core_on_full_walked_exit().await;
        core.phase = Phase::Connected(connected_with_key("exit"));

        let status = core.build_status();

        let view = status.destinations[0].route_health.as_ref().expect("tracked");
        assert_eq!(view.state, ipc::RouteHealthState::Ready);
        assert!(view.quality.is_some());
    }

    #[tokio::test]
    async fn status_scores_the_exit_we_reconnect_to_at_its_last_slot() {
        let mut core = core_on_full_walked_exit().await;
        core.phase = Phase::Connecting(connected_with_key("exit"));

        let status = core.build_status();

        let view = status.destinations[0].route_health.as_ref().expect("tracked");
        assert_eq!(view.state, ipc::RouteHealthState::Ready);
        assert!(view.quality.is_some());
    }

    async fn unprobe_reply(core: &mut Core, results: &mpsc::Sender<Results>) -> Response {
        let (resp, reply) = oneshot::channel();
        core.on_event(
            WorkerToCore::WorkerCommand {
                cmd: WorkerCommand::Unprobe,
                resp,
            },
            results,
        )
        .await;
        reply.await.expect("unprobe answered")
    }

    #[tokio::test]
    async fn unprobe_keeps_an_incompatible_verdict_without_a_complete_check() {
        let TestCore { mut core, results, .. } = core_with_routable_exit().await;
        let mut probe = Probe::without_task(destination("exit"), 1);
        probe.apply(probe::Event::Opened {
            session: session_metadata(),
            since: SystemTime::UNIX_EPOCH,
        });
        probe.apply(probe::Event::Version {
            checked_at: SystemTime::UNIX_EPOCH,
            versions: probe::ExitVersions {
                api: vec![probe::ApiVersion::new(99)],
                server: None,
            },
        });
        core.user_probe = Some(probe);

        unprobe_reply(&mut core, &results).await;

        let status = core.build_status();
        let view = status.destinations[0].route_health.as_ref().expect("tracked");
        assert!(
            matches!(&view.state, ipc::RouteHealthState::CheckFailed { error } if error.contains("no API version")),
            "{:?}",
            view.state
        );
        assert_eq!(view.quality, None);
    }

    #[tokio::test]
    async fn unprobe_closes_the_user_probe_and_refuses_the_connections() {
        let TestCore { mut core, results, .. } = core_with_routable_exit().await;
        core.target = Some("exit".into());
        core.connection_probe = Some(ready_probe(destination("exit")));
        core.user_probe = Some(ready_probe(other_exit("other")));

        let first = unprobe_reply(&mut core, &results).await;
        let second = unprobe_reply(&mut core, &results).await;

        assert!(
            matches!(first, Response::Unprobe(ipc::UnprobeResponse::Closing { .. })),
            "{first:?}"
        );
        assert!(
            matches!(second, Response::Unprobe(ipc::UnprobeResponse::InUse { .. })),
            "{second:?}"
        );
        assert!(core.user_probe.is_none());
        assert!(core.connection_probe.is_some());
    }

    #[tokio::test]
    async fn only_a_user_probe_gives_up_opening() {
        let TestCore { mut core, results, .. } = core_with_routable_exit().await;
        core.target = Some("exit".into());
        core.connection_probe = Some(Probe::without_task(destination("exit"), 1));
        core.user_probe = Some(Probe::without_task(other_exit("other"), 2));
        let gave_up = |generation| Results::Probe {
            generation,
            event: probe::Event::OpenGaveUp {
                error: "no path".to_string(),
            },
        };

        assert!(core.on_results(gave_up(2), &results).await);
        assert!(core.user_probe.is_none());

        // Only a give-up queued before a takeover reaches the connection's probe; it is reopened, not kept dead.
        assert!(core.on_results(gave_up(1), &results).await, "the worker keeps running");
        assert!(core.connection_probe.is_none(), "no node in tests, so nothing reopens");
        assert_eq!(core.target.as_deref(), Some("exit"));
    }

    #[tokio::test]
    async fn discovery_leaves_a_held_exit_alone_until_it_is_released() {
        let TestCore { mut core, results, .. } = core_with_routable_exit().await;
        let mut dest = destination("exit");
        dest.source = DestinationSource::Discovered;
        core.config.destinations = destination::Destinations::from_iter([dest.clone()]);
        core.target = Some(dest.connect_id.clone());
        core.connection_probe = Some(ready_probe(dest.clone()));

        core.merge_discovered_destinations(HashMap::new(), &results);

        assert!(core.config.destinations.by_connect_id("exit").is_some());
        assert!(core.route_healths.contains_key(&dest.key()));
        assert!(core.connection_probe.is_some());

        core.target = None;
        core.connection_probe = None;
        core.sync_discovery_holds(&results);

        assert!(core.config.destinations.by_connect_id("exit").is_none());
        assert!(!core.route_healths.contains_key(&dest.key()));
    }

    // An accepted connect waiting for root's block already names its exit; discovery must not drop it meanwhile.
    #[tokio::test]
    async fn discovery_leaves_the_exit_of_a_connect_awaiting_root_alone() {
        let TestCore {
            mut core,
            results,
            mut from_core,
            ..
        } = core_with_routable_exit().await;
        let mut dest = destination("exit");
        dest.source = DestinationSource::Discovered;
        core.config.destinations = destination::Destinations::from_iter([dest.clone()]);
        let (request_id, reply) = accepted_connect_awaiting_root(&mut core, &results, &mut from_core).await;

        core.merge_discovered_destinations(HashMap::new(), &results);
        let event = WorkerToCore::ResponseFromRoot(ResponseFromRoot::KillswitchLockdown {
            request_id,
            res: Ok(()),
        });
        core.on_event(event, &results).await;

        let answer = reply.await.expect("connect answered");
        assert!(
            matches!(answer, Response::Connect(ipc::ConnectResponse::WaitingToConnect { .. })),
            "{answer:?}"
        );
        assert_eq!(core.target.as_deref(), Some("exit"));
        assert!(
            core.config.destinations.by_connect_id("exit").is_some(),
            "the accepted target's exit was dropped by discovery"
        );
        assert!(core.route_healths.contains_key(&dest.key()));
    }

    #[tokio::test]
    async fn status_reports_a_probe_under_its_exits_current_id() {
        let TestCore { mut core, .. } = core_with_routable_exit().await;
        core.connection_probe = Some(ready_probe(destination("renamed-since")));

        let status = core.build_status();

        assert_eq!(status.probes[0].destination, ipc::DestinationId::from("exit"));
    }

    #[tokio::test]
    async fn the_idle_hold_reaches_root_only_on_a_change() {
        let TestCore {
            mut core,
            mut from_core,
            ..
        } = core_with_routable_exit().await;
        let is_hold = |msg: Result<CoreToWorker, _>, expected: bool| matches!(msg, Ok(CoreToWorker::RequestToRoot(RequestToRoot::IdleHold { held })) if held == expected);

        core.user_probe = Some(ready_probe(other_exit("other")));
        core.sync_root_idle_hold().await;
        assert!(is_hold(from_core.try_recv(), true));
        core.sync_root_idle_hold().await;
        assert!(from_core.try_recv().is_err(), "no change, no message");

        // Root holds for the target itself once the connect is accepted.
        core.target = Some("other".into());
        core.connection_probe = core.user_probe.take();
        core.sync_root_idle_hold().await;
        assert!(is_hold(from_core.try_recv(), false));
    }

    // A switch keeps the killswitch armed, so another VPN must never hold it up.
    #[tokio::test]
    async fn a_switch_is_never_refused_for_another_vpn() {
        let TestCore { mut core, results, .. } = fresh_core().await;
        core.target = Some(destination("other").connect_id.clone());
        core.killswitch_armed = true;
        core.other_vpns = vec!["tailscale0".to_string()];

        let reply = connect_reply(&mut core, &results).await;

        assert!(
            !matches!(reply, Response::Connect(ipc::ConnectResponse::OtherVpnActive { .. })),
            "{reply:?}"
        );
    }

    fn tunnel(name: &str, is_tailnet: bool) -> foreign_vpn::ForeignTunnel {
        foreign_vpn::ForeignTunnel {
            name: name.to_string(),
            is_tailnet,
        }
    }

    async fn other_vpns_seen(allow_tailnet: bool, tunnels: Vec<foreign_vpn::ForeignTunnel>) -> Vec<String> {
        let TestCore { mut core, results, .. } = fresh_core().await;
        core.allow_tailnet = allow_tailnet;
        core.sync_other_vpn_watch(&results);
        core.on_results(Results::OtherVpns { res: Ok(tunnels) }, &results).await;
        core.cancel_on_shutdown.cancel();
        core.other_vpns.clone()
    }

    #[tokio::test]
    async fn an_allowed_tailnet_does_not_refuse_the_first_connect() {
        let seen = other_vpns_seen(true, vec![tunnel("tailscale0", true)]).await;
        assert!(seen.is_empty(), "{seen:?}");
    }

    #[tokio::test]
    async fn a_tailnet_refuses_the_first_connect_when_not_allowed() {
        let seen = other_vpns_seen(false, vec![tunnel("tailscale0", true)]).await;
        assert_eq!(seen, ["tailscale0"]);
    }

    #[tokio::test]
    async fn another_vpn_refuses_with_the_tailnet_allowed() {
        let seen = other_vpns_seen(true, vec![tunnel("tailscale0", true), tunnel("wg0", false)]).await;
        assert_eq!(seen, ["wg0"]);
    }

    #[tokio::test]
    async fn the_other_vpn_watch_runs_only_before_the_first_connect() {
        let TestCore { mut core, results, .. } = fresh_core().await;

        core.sync_other_vpn_watch(&results);
        let watching_before = core.other_vpn_watch.is_some();
        core.on_results(
            Results::OtherVpns {
                res: Ok(vec![tunnel("tailscale0", true)]),
            },
            &results,
        )
        .await;
        let found_before = core.other_vpns.clone();
        core.target = Some(destination("exit").connect_id.clone());
        core.sync_other_vpn_watch(&results);
        core.on_results(
            Results::OtherVpns {
                res: Ok(vec![tunnel("tailscale0", true)]),
            },
            &results,
        )
        .await;

        assert!(watching_before);
        assert_eq!(found_before, ["tailscale0"]);
        assert!(core.other_vpn_watch.is_none());
        assert!(
            core.other_vpns.is_empty(),
            "a late result is dropped once a target is set"
        );
        core.cancel_on_shutdown.cancel();
    }
}
