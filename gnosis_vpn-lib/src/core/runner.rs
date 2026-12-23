//! Various runner tasks that might get extracted into their own modules once applicable.
//! These function expect to be spawn and will deliver their result or progress via channels.

use backon::{BackoffBuilder, ExponentialBuilder, Retryable};
use edgli::blokli::{IncentiveOperations, make_incentive_operations};
use edgli::cowswap;
use edgli::hopr_lib::HopRouting;
use edgli::hopr_lib::api::node::HoprState;
use edgli::hopr_lib::api::types::primitive::prelude::{Address, HoprBalance};
use edgli::{BlockchainConnectorConfig, EdgliInitState, EdgliOptions};
use futures_util::StreamExt;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot};
use tokio::time;

use std::collections::{BTreeSet, HashMap};
use std::fmt::{self, Display};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::compat::SafeModule;
use crate::connection::destination::{Destination, ExitKey};
use crate::hopr::api::resolve_peer_host;
use crate::hopr::blokli_config::BlokliConfig;
use crate::hopr::types::SessionClientMetadata;
use crate::hopr::{self, CowswapConfig, Hopr, HoprError, PixPool, config as hopr_config};
use crate::probe;
use crate::route_health::RouteWalk;
use crate::wan_resolver::WanResolver;
use crate::worker_params::{self, WorkerParams};
use crate::{balance, connection, event, foreign_vpn, peer, ping, remote_data, wireguard};
use gnosis_vpn_ipc::StartupIssueKind;

use super::{buy_orders, startup_issue};

/// Announced peers only feed destination geo and the traffic view, which tolerate a slow refresh.
const ANNOUNCED_PEERS_INTERVAL: Duration = Duration::from_secs(90);
/// Announced hostnames looked up at the same time.
const PEER_HOST_RESOLVE_CONCURRENCY: usize = 16;
/// How soon a Connect button appears after the user turns the other VPN off.
const OTHER_VPNS_INTERVAL: Duration = Duration::from_secs(5);
/// Lets a transaction that took the wrap's nonce confirm before the purchase is finished again.
const BUY_SETTLE_RETRY_DELAY: Duration = Duration::from_secs(15);

/// Results indicate events that arise from concurrent runners.
/// These runners are usually spawned and want to report data or progress back to the core application loop.
pub(crate) enum Results {
    NodeBalance {
        /// Numbers the read chain, so a result queued by a replaced one is told apart.
        epoch: u64,
        res: Result<balance::PreSafe, Error>,
    },
    QuerySafe {
        res: Result<Option<SafeModule>, Error>,
    },
    /// The chain's answer for the identity's Safe while the node starts with the cached one.
    CachedSafeChecked {
        chain_safe: Option<SafeModule>,
    },
    DeploySafe {
        res: Result<SafeModule, Error>,
    },
    PreStartBalances {
        res: Result<balance::PreStart, Error>,
    },
    PreStartSweep {
        res: Result<(), Error>,
    },
    MinimumBalanceRecommendation {
        res: Result<balance::BalanceRecommendation, Error>,
    },
    IdealBalanceRecommendation {
        res: Result<balance::BalanceRecommendation, Error>,
    },
    CapacityAllocations {
        res: Result<balance::CapacityAllocations, Error>,
    },
    Balances {
        res: Result<balance::Balances, Error>,
    },
    PixPoolFunds {
        res: Result<balance::Balance<balance::WxHOPR>, Error>,
    },
    PersistSafe {
        res: Result<(), hopr_config::Error>,
        safe_module: SafeModule,
    },
    Hopr {
        res: Result<Hopr, Error>,
    },
    IncentiveOperations {
        res: Result<Arc<dyn IncentiveOperations>, Error>,
    },
    IncentiveOperationsRetry {
        kind: StartupIssueKind,
        message: String,
    },
    ExitNodesUpdated {
        nodes: std::collections::HashMap<Address, edgli::ExitNodeInfo>,
    },
    ExitNodesRetry {
        error: String,
    },
    TicketParams {
        res: Result<edgli::TicketParamsWatcher, Error>,
    },
    NodeWxhoprWithdraw {
        res: Result<(), Error>,
    },
    Refuel {
        /// The Safe the attempt sold from, so a result outliving it is told apart.
        safe: Address,
        attempt: u64,
        res: Result<cowswap::Outcome, Error>,
    },
    BuyWxhopr {
        attempt: u64,
        res: Result<cowswap::BuyOutcome, Error>,
        /// The order store still holds something for a later look to finish.
        watching: bool,
    },
    /// The attempt's order is on chain; its fill is still awaited.
    BuyPlaced {
        attempt: u64,
        order: cowswap::PlacedOrder,
    },
    AnnouncedPeers {
        res: Result<HashMap<Address, peer::Peer>, Error>,
    },
    /// Only the hostnames whose lookup succeeded.
    PeerHostsResolved {
        lookup: u64,
        resolved: HashMap<String, Vec<std::net::Ipv4Addr>>,
    },
    /// One graph walk over every configured destination.
    Routability {
        map: HashMap<ExitKey, Result<RouteWalk, String>>,
    },
    HoprConstruction(EdgliInitState),
    HoprRunning,
    ConnectionEvent {
        /// Core's connection generation, so a replaced attempt's late event is dropped.
        generation: u64,
        evt: connection::up::Event,
    },
    ConnectionRequestToRoot(event::RunnerToRoot),
    ConnectionResult {
        res: Result<SessionClientMetadata, connection::up::Error>,
    },
    DisconnectionEvent {
        wg_public_key: String,
        evt: connection::down::Event,
    },
    DisconnectionResult {
        wg_public_key: String,
        res: Result<(), connection::down::Error>,
    },
    /// The NepTUN pump task terminated on its own rather than through connection cancellation.
    WgPumpExited {
        reason: String,
        /// The TUN fd is gone, so the device cannot be reused for the reconnect.
        device_lost: bool,
        generation: u64,
    },
    TunnelPingResult {
        rtt: Result<Duration, String>,
    },
    /// A new WireGuard telemetry sample from the running pump; `generation` drops a replaced pump's queued samples.
    WgStatsSample {
        sample: crate::wg_tunnel::TunnelStatsSample,
        generation: u64,
    },
    /// `generation` names the probe that sent it, so a replaced probe's events are dropped.
    Probe {
        generation: u64,
        event: probe::Event,
    },
    /// The SURB ramp ticker fired; Core nudges the active session's setpoint toward its target.
    SurbRampTick,
    OtherVpns {
        res: Result<Vec<foreign_vpn::ForeignTunnel>, foreign_vpn::Error>,
    },
    #[cfg(target_os = "macos")]
    TailnetServers {
        servers: Vec<std::net::IpAddr>,
    },
    RetryReactor,
    /// The backoff delay after a failed connect elapsed; Core reconnects in place.
    RetryConnect {
        generation: u64,
    },
    /// Periodic read of the strategy reactor's health verdict.
    StrategySampleTick,
    /// A quick probe finished; Core records it and offers `session` to a probe of that exit.
    QuickProbe {
        destination: Box<Destination>,
        outcome: Result<probe::QuickProbeOutcome, String>,
        session: Option<probe::ProbeSession>,
    },
}

#[derive(Debug, Error)]
pub(crate) enum Error {
    #[error(transparent)]
    WorkerParams(#[from] worker_params::Error),
    #[error("chain error: {0}")]
    Chain(#[from] edgli::errors::EdgliError),
    #[error(transparent)]
    HoprConfig(#[from] hopr_config::Error),
    #[error(transparent)]
    Hopr(#[from] HoprError),
    #[error("IncentiveOperations creation error: {0}")]
    IncentiveOperationsCreation(#[source] edgli::errors::EdgliError),
    #[error(transparent)]
    Refuel(#[from] cowswap::Error),
    #[error("stored wxHOPR orders: {0}")]
    BuyOrders(#[source] std::io::Error),
}

impl Error {
    pub(crate) fn startup_issue_kind(&self) -> StartupIssueKind {
        let failure = match self {
            Error::Chain(err) | Error::IncentiveOperationsCreation(err) => err.failure_kind(),
            Error::Hopr(HoprError::Start(err)) => err.failure_kind(),
            _ => return StartupIssueKind::Other,
        };
        startup_issue::kind(failure)
    }

    /// A node start that fails this way fails again on every retry: config or identity.
    pub(crate) fn is_final_start_error(&self) -> bool {
        use edgli::errors::EdgliError;
        use edgli::hopr_lib::errors::HoprLibError;
        use worker_params::Error as Params;

        match self {
            Error::WorkerParams(Params::IOFile { .. } | Params::HoprIdentity(_)) => true,
            // Not `FailureKind::Incompatible`: edgli also gives it for one bad Blokli response.
            Error::Hopr(HoprError::Start(err)) => matches!(
                err,
                EdgliError::ConfigError(_)
                    | EdgliError::InvalidSetting { .. }
                    | EdgliError::HoprLibError(HoprLibError::ConfigurationError(_) | HoprLibError::BuilderError(_))
            ),
            _ => false,
        }
    }
}

pub(crate) async fn minimum_balance_recommendation(
    incentive_operations: Arc<dyn IncentiveOperations>,
    cfg: edgli::strategy::IncentiveConfiguration,
    pix_pool: HoprBalance,
    activation_fee_multiplier: f64,
    results_sender: mpsc::Sender<Results>,
) {
    let res = run_minimum_balance_recommendation(incentive_operations, cfg, pix_pool, activation_fee_multiplier).await;
    let _ = results_sender.send(Results::MinimumBalanceRecommendation { res }).await;
}

pub(crate) async fn ideal_balance_recommendation(
    hopr: Arc<Hopr>,
    cfg: edgli::strategy::IncentiveConfiguration,
    pix_top_up: HoprBalance,
    activation_fee_multiplier: f64,
    pix_min_available: HoprBalance,
    results_sender: mpsc::Sender<Results>,
) {
    let res = hopr
        .ideal_balance_recommendation(&cfg, pix_top_up, activation_fee_multiplier)
        .await
        .map(|rec| balance::BalanceRecommendation {
            pix_min_available,
            ..rec
        })
        .map_err(Error::from);
    let _ = results_sender.send(Results::IdealBalanceRecommendation { res }).await;
}

pub(crate) async fn capacity_allocations(
    hopr: Arc<Hopr>,
    pix_pool: Option<PixPool>,
    price_per_byte: balance::Balance<balance::WxHOPR>,
    results_sender: mpsc::Sender<Results>,
) {
    let mut res = hopr.capacity_allocations().await.map_err(Error::Hopr);
    if let (Ok(caps), Some(pool)) = (res.as_mut(), pix_pool) {
        // The pool sums its own notes in memory, so a failure won't clear on the next poll.
        match pool.balance().await {
            Ok(funds) => caps.exit_traffic = balance::ExitTrafficFunds::new(funds, price_per_byte),
            Err(err) => {
                tracing::warn!(%err, "failed to read the funds paying for exit traffic - keeping the last figure");
                caps.exit_traffic = balance::ExitTrafficFunds::unread(price_per_byte);
            }
        }
    }
    let _ = results_sender.send(Results::CapacityAllocations { res }).await;
}

pub(crate) async fn balances(hopr: Arc<Hopr>, pix_pool: Option<PixPool>, results_sender: mpsc::Sender<Results>) {
    tracing::debug!("starting balances runner");
    let mut res = hopr.balances().await.map_err(Error::from);
    if let (Ok(balances), Some(pool)) = (res.as_mut(), pix_pool) {
        balances.pix_reserved = Some(pool.reserved());
        // A missing pool figure must not hide the Safe and channel balances.
        balances.pix_pool_wxhopr = pool
            .balance()
            .await
            .inspect_err(|err| tracing::warn!(%err, "failed to read the PIX pool balance"))
            .ok();
    }
    let _ = results_sender.send(Results::Balances { res }).await;
}

/// The pool's own ledger, no chain read: a payment shows as soon as it is journalled.
pub(crate) async fn pix_pool_funds(pool: PixPool, results_sender: mpsc::Sender<Results>) {
    let res = pool.balance().await.map_err(Error::Hopr);
    let _ = results_sender.send(Results::PixPoolFunds { res }).await;
}

pub(crate) async fn node_balance(
    incentive_operations: Arc<dyn IncentiveOperations>,
    epoch: u64,
    results_sender: mpsc::Sender<Results>,
) {
    let res = run_node_balance(incentive_operations).await;
    let _ = results_sender.send(Results::NodeBalance { epoch, res }).await;
}

pub(crate) async fn query_safe(
    incentive_operations: Arc<dyn IncentiveOperations>,
    results_sender: mpsc::Sender<Results>,
) {
    let res = run_query_safe(incentive_operations).await;
    let _ = results_sender.send(Results::QuerySafe { res }).await;
}

/// Retries until Blokli answers; the core cancels it once the node start finishes.
pub(crate) async fn check_cached_safe(
    incentive_operations: Arc<dyn IncentiveOperations>,
    results_sender: mpsc::Sender<Results>,
) {
    let res = (|| {
        let ops = incentive_operations.clone();
        async move { ops.retrieve_safe().await.map(|b| b.map(SafeModule::from)) }
    })
    .retry(remote_data::backoff_expo_short_delay().without_max_times())
    .notify(|err, delay| {
        tracing::warn!(?err, ?delay, "cached safe check failed, retrying...");
    })
    .await;
    if let Ok(chain_safe) = res {
        let _ = results_sender.send(Results::CachedSafeChecked { chain_safe }).await;
    }
}

pub(crate) async fn safe_deployment(
    incentive_operations: Arc<dyn IncentiveOperations>,
    presafe: balance::PreSafe,
    results_sender: mpsc::Sender<Results>,
) {
    let res = run_safe_deployment(incentive_operations, presafe).await;
    let _ = results_sender.send(Results::DeploySafe { res }).await;
}

pub(crate) async fn persist_safe(
    network_cache_dir: PathBuf,
    safe_module: SafeModule,
    results_sender: mpsc::Sender<Results>,
) {
    tracing::debug!("persisting safe module");
    let res = hopr_config::store_safe(&network_cache_dir, &safe_module).await;
    let _ = results_sender
        .send(Results::PersistSafe {
            res,
            safe_module: safe_module.clone(),
        })
        .await;
}

pub(crate) async fn hopr(
    worker_params: WorkerParams,
    blokli_config: BlokliConfig,
    hopr_config_options: connection::options::HoprConfigOptions,
    probe_local_addresses: bool,
    safe_module: &SafeModule,
    results_sender: mpsc::Sender<Results>,
) {
    let res = run_hopr(
        worker_params,
        blokli_config,
        hopr_config_options,
        probe_local_addresses,
        safe_module,
        &results_sender,
    )
    .await;
    let _ = results_sender.send(Results::Hopr { res }).await;
}

pub(crate) async fn node_wxhopr_withdraw(
    worker_params: WorkerParams,
    blokli_config: BlokliConfig,
    hopr: Arc<Hopr>,
    results_sender: mpsc::Sender<Results>,
) {
    let res = run_node_wxhopr_withdraw(&worker_params, blokli_config, hopr).await;
    let _ = results_sender.send(Results::NodeWxhoprWithdraw { res }).await;
}

pub(crate) async fn refuel(
    worker_params: WorkerParams,
    blokli_timeout: Duration,
    cfg: CowswapConfig,
    safe_address: Address,
    attempt: u64,
    manual: bool,
    results_sender: mpsc::Sender<Results>,
) {
    let res = run_refuel(&worker_params, blokli_timeout, &cfg, safe_address, manual).await;
    let _ = results_sender
        .send(Results::Refuel {
            safe: safe_address,
            attempt,
            res,
        })
        .await;
}

pub(crate) async fn buy_wxhopr(
    worker_params: WorkerParams,
    blokli_timeout: Duration,
    cfg: cowswap::BuyConfig,
    may_sell: bool,
    safe_address: Option<Address>,
    attempt: u64,
    results_sender: mpsc::Sender<Results>,
) {
    let res = run_buy_wxhopr(
        &worker_params,
        blokli_timeout,
        &cfg,
        may_sell,
        safe_address,
        attempt,
        &results_sender,
    )
    .await;
    let watching = buy_orders::watching(&worker_params.network_data_dir()).await;
    let _ = results_sender.send(Results::BuyWxhopr { attempt, res, watching }).await;
}

/// The watcher seeds itself with a chain read, so it is built off the core loop.
pub(crate) async fn watch_ticket_params(hopr: Arc<Hopr>, results_sender: mpsc::Sender<Results>) {
    let res = hopr.watch_ticket_params().await.map_err(Error::from);
    let _ = results_sender.send(Results::TicketParams { res }).await;
}

pub(crate) async fn wait_for_running(hopr: Arc<Hopr>, results_sender: mpsc::Sender<Results>) {
    while hopr.status() != HoprState::Running {
        time::sleep(Duration::from_secs(1)).await;
    }
    let _ = results_sender.send(Results::HoprRunning).await;
}

pub(crate) async fn announced_peers_loop(hopr: Arc<Hopr>, results_sender: mpsc::Sender<Results>) {
    tracing::debug!("starting announced peers runner");
    fetch_peers_loop(
        || async { hopr.announced_peers().await.map_err(Error::from) },
        results_sender,
    )
    .await
}

/// A failed or empty fetch is retried soon, as a connect waits for the first usable one.
async fn fetch_peers_loop<F, Fut>(fetch: F, results_sender: mpsc::Sender<Results>)
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<HashMap<Address, peer::Peer>, Error>>,
{
    let mut retry_delays = remote_data::backoff_expo_short_delay().without_max_times().build();
    loop {
        let res = fetch().await;
        let is_usable = res.as_ref().is_ok_and(|peers| !peers.is_empty());
        if results_sender.send(Results::AnnouncedPeers { res }).await.is_err() {
            return; // Core is gone
        }
        let delay = if is_usable {
            retry_delays = remote_data::backoff_expo_short_delay().without_max_times().build();
            ANNOUNCED_PEERS_INTERVAL
        } else {
            retry_delays.next().unwrap_or(ANNOUNCED_PEERS_INTERVAL)
        };
        time::sleep(delay).await;
    }
}

/// Looks up every announced hostname once.
pub(crate) async fn resolve_peer_hosts(
    resolver: WanResolver,
    lookup: u64,
    hosts: BTreeSet<String>,
    results_sender: mpsc::Sender<Results>,
) {
    let resolver = &resolver;
    let resolved = futures_util::stream::iter(hosts)
        .map(|host| async move {
            let ipv4_addrs = resolve_peer_host(resolver, &host).await;
            ipv4_addrs.map(|ipv4_addrs| (host, ipv4_addrs))
        })
        .buffer_unordered(PEER_HOST_RESOLVE_CONCURRENCY)
        .filter_map(std::future::ready)
        .collect()
        .await;
    let _ = results_sender
        .send(Results::PeerHostsResolved { lookup, resolved })
        .await;
}

/// Walks the graph once for every target; a failed walk is reported as such, not as not routable.
pub(crate) async fn routability(
    hopr: Arc<Hopr>,
    targets: Vec<(ExitKey, Address, HopRouting)>,
    results_sender: mpsc::Sender<Results>,
) {
    // simple_paths is synchronous and may be slow on a large graph; keep it off the async threads.
    let walk = tokio::task::spawn_blocking(move || {
        targets
            .into_iter()
            .map(|(key, address, routing)| {
                let walked = hopr.walk_route(address, routing).map_err(|err| {
                    tracing::warn!(%key, ?err, "graph walk failed");
                    err.to_string()
                });
                (key, walked)
            })
            .collect::<HashMap<_, _>>()
    })
    .await;
    match walk {
        Ok(map) => {
            let _ = results_sender.send(Results::Routability { map }).await;
        }
        Err(err) => tracing::error!(?err, "graph walk task panicked"),
    }
}

/// Extra ramp ticks past the configured duration, so pushes that failed and retried can still land.
const RAMP_RETRY_SLACK_TICKS: u64 = 3;

/// Ticks the SURB ramp at its configured interval; bounded to the ramp duration plus slack for retried pushes, so an idle connection isn't ticked forever.
pub(crate) async fn surb_ramp_loop(ramp: connection::options::SurbRampOptions, sender: mpsc::Sender<Results>) {
    // Saturating: the cast tops out at u64::MAX for an extreme interval/duration ratio and the add must not wrap past it.
    let ticks = (ramp.duration.as_secs_f64() / ramp.interval.as_secs_f64()).ceil() as u64;
    let ticks = ticks.saturating_add(RAMP_RETRY_SLACK_TICKS);
    tracing::debug!(?ramp, ticks, "starting surb ramp ticker");
    for _ in 0..ticks {
        time::sleep(ramp.interval).await;
        if sender.send(Results::SurbRampTick).await.is_err() {
            break;
        }
    }
}

#[cfg(target_os = "macos")]
pub(crate) async fn tailnet_servers_loop(resolver: WanResolver, sender: mpsc::Sender<Results>) {
    loop {
        let servers = crate::tailnet::control::servers(&resolver).await;
        if sender.send(Results::TailnetServers { servers }).await.is_err() {
            break;
        }
        time::sleep(crate::tailnet::control::READ_INTERVAL).await;
    }
}

pub(crate) async fn other_vpns_loop(sender: mpsc::Sender<Results>) {
    loop {
        let res = foreign_vpn::active_tunnels(wireguard::WG_INTERFACE).await;
        if sender.send(Results::OtherVpns { res }).await.is_err() {
            break;
        }
        time::sleep(OTHER_VPNS_INTERVAL).await;
    }
}

pub(crate) async fn tunnel_ping_loop(interval: Duration, sender: mpsc::Sender<Results>) {
    let ping_opts = ping::Options {
        seq_count: 1,
        ..Default::default()
    };
    let ping_timeout = ping_opts.timeout;

    tracing::debug!(?interval, "starting tunnel ping probe");

    loop {
        time::sleep(probe::jitter(interval)).await;

        let (tx, rx) = oneshot::channel();
        let request = Results::ConnectionRequestToRoot(event::RunnerToRoot::Ping {
            options: ping_opts.clone(),
            resp: tx,
        });
        if sender.send(request).await.is_err() {
            break;
        }

        let rtt = match time::timeout(ping_timeout * 2, rx).await {
            Ok(Ok(Ok(rtt))) => Ok(rtt),
            Ok(Ok(Err(err))) => Err(err),
            Ok(Err(_)) => Err("ping response channel closed".to_string()),
            Err(_) => Err("ping response timed out".to_string()),
        };

        if sender.send(Results::TunnelPingResult { rtt }).await.is_err() {
            break;
        }
    }
}

pub(crate) async fn create_incentive_operations(
    worker_params: &WorkerParams,
    blokli_config: BlokliConfig,
    results_sender: mpsc::Sender<Results>,
) {
    let res = run_create_incentive_operations(worker_params, blokli_config, results_sender.clone()).await;
    let _ = results_sender.send(Results::IncentiveOperations { res }).await;
}

/// Watches registered `gvpn:exit` nodes for as long as `Core` keeps re-spawning this task.
///
/// Two steps because upstream splits them: the snapshot needs only a Blokli endpoint, the live
/// event stream behind it needs `hopr`'s connected chain connector.
///
/// Unlike [`create_incentive_operations`], a failure here must never end `Core` — configured
/// destinations have to keep working even with no Blokli reachable at all — so this reports
/// failure and returns rather than retrying with a bounded backoff; `Core` re-spawns it on a
/// fixed delay, the same way it does for every other transient runner failure.
pub(crate) async fn watch_exit_nodes(
    worker_params: &WorkerParams,
    blokli_config: BlokliConfig,
    hopr: Arc<Hopr>,
    results_sender: mpsc::Sender<Results>,
) {
    let blokli_endpoint = worker_params.blokli_endpoint(blokli_config.request_timeout);
    let initial = match edgli::list_exit_nodes(blokli_endpoint).await {
        Ok(nodes) => nodes,
        Err(err) => {
            let _ = results_sender
                .send(Results::ExitNodesRetry { error: err.to_string() })
                .await;
            return;
        }
    };
    // Held for the whole loop: dropping the registry aborts the upstream watch task.
    let mut registry = match hopr.watch_exit_nodes(initial) {
        Ok(registry) => registry,
        Err(err) => {
            let _ = results_sender
                .send(Results::ExitNodesRetry { error: err.to_string() })
                .await;
            return;
        }
    };
    loop {
        if results_sender
            .send(Results::ExitNodesUpdated {
                nodes: registry.nodes(),
            })
            .await
            .is_err()
        {
            return; // Core is gone
        }
        if registry.changed().await.is_err() {
            // Nothing to preserve: the only error here is the watch channel's content-free "closed".
            let _ = results_sender
                .send(Results::ExitNodesRetry {
                    error: "exit node registry task ended unexpectedly".to_string(),
                })
                .await;
            return;
        }
    }
}

/// The node's connector withdraws from the Safe, so a temporary safeless one moves node-wallet funds.
async fn run_node_wxhopr_withdraw(
    worker_params: &WorkerParams,
    blokli_config: BlokliConfig,
    hopr: Arc<Hopr>,
) -> Result<(), Error> {
    let safe_address = hopr.info().safe_address;
    (|| {
        let hopr = hopr.clone();
        let blokli_config = blokli_config.clone();
        async move {
            let wxhopr = hopr.node_wxhopr().await?;
            if wxhopr.is_zero() {
                return Ok(());
            }
            tracing::info!(%wxhopr, %safe_address, "withdrawing node wxHOPR to safe");
            let incentive_operations = worker_params.create_incentive_operations(blokli_config).await?;
            incentive_operations
                .withdraw_wxhopr(safe_address, wxhopr)
                .await
                .map_err(Error::Chain)?;
            Ok(())
        }
    })
    .retry(
        ExponentialBuilder::new()
            .with_min_delay(Duration::from_secs(10))
            .with_max_delay(Duration::from_secs(60))
            .with_factor(2.0)
            .with_jitter()
            .without_max_times(),
    )
    .notify(|err, delay| {
        tracing::warn!(?err, ?delay, "wxHOPR withdrawal attempt failed, retrying...");
    })
    .await
}

/// One attempt, from the identity on disk: the node may not run yet, so there is no connector to ask.
async fn run_refuel(
    worker_params: &WorkerParams,
    blokli_timeout: Duration,
    cfg: &CowswapConfig,
    safe_address: Address,
    manual: bool,
) -> Result<cowswap::Outcome, Error> {
    let chain_key = worker_params.calc_keys().await?.chain_key;
    let endpoint = worker_params.blokli_endpoint(blokli_timeout);
    let attempt = if manual {
        cfg.manual_refuel_attempt(worker_params.cow_api_url())
    } else {
        cfg.refuel_attempt(worker_params.cow_api_url())
    };
    let attempt = cowswap::RefuelConfig {
        interface: worker_params.wan_resolver().link().bound_interface().map(String::from),
        ..attempt
    };
    Ok(cowswap::refuel(&endpoint, &chain_key, safe_address, &attempt).await?)
}

/// One attempt from the identity on disk, as the refuel: it sends with the node key but not through the node.
async fn run_buy_wxhopr(
    worker_params: &WorkerParams,
    blokli_timeout: Duration,
    cfg: &cowswap::BuyConfig,
    may_sell: bool,
    safe_address: Option<Address>,
    attempt: u64,
    results_sender: &mpsc::Sender<Results>,
) -> Result<cowswap::BuyOutcome, Error> {
    let chain_key = worker_params.calc_keys().await?.chain_key;
    let endpoint = worker_params.blokli_endpoint(blokli_timeout);
    let dir = worker_params.network_data_dir();
    reclaim_expired_buy_orders(&dir, &endpoint, &chain_key).await?;
    let place = || async {
        // The fill of an order still stored would pass for the new one's, and the new one's record would go.
        let cfg = if may_sell && !buy_orders::watching(&dir).await {
            cfg.clone()
        } else {
            cowswap::BuyConfig {
                swap_above: u128::MAX.into(),
                ..cfg.clone()
            }
        };
        let unsent = match cowswap::prepare_wxhopr_order(&endpoint, &chain_key, safe_address, &cfg).await? {
            cowswap::Preparation::NothingToSwap => return Ok(None),
            cowswap::Preparation::Leftover(pending) => return Ok(Some((None, pending))),
            cowswap::Preparation::Order(unsent) => unsent,
        };
        let order = unsent.order();
        // Saved first: a send cut short may still reach the chain, and only this record can take its xDAI back.
        buy_orders::add(&dir, &order).await.map_err(Error::BuyOrders)?;
        match unsent.send().await {
            Ok(pending) => {
                let _ = results_sender.send(Results::BuyPlaced { attempt, order }).await;
                Ok::<_, Error>(Some((Some(order), pending)))
            }
            Err(err) => {
                if !err.may_have_landed()
                    && let Err(error) = buy_orders::remove(&dir, &order).await
                {
                    tracing::warn!(%error, "cannot update the stored wxHOPR orders");
                }
                Err(err.into())
            }
        }
    };
    let Some((placed, pending)) = place().await? else {
        return Ok(cowswap::BuyOutcome::NothingToSwap);
    };
    match settle_buy_order(&dir, placed, pending).await {
        Err(err) if !matches!(err, cowswap::Error::Unfilled { .. }) => {
            // The Safe deployment or the node shares the nonce; what was bought is still on the node.
            tracing::warn!(%err, "finishing the wxHOPR purchase failed - trying once more");
            time::sleep(BUY_SETTLE_RETRY_DELAY).await;
            let Some((placed, pending)) = place().await? else {
                return Ok(cowswap::BuyOutcome::NothingToSwap);
            };
            Ok(settle_buy_order(&dir, placed, pending).await?)
        }
        res => Ok(res?),
    }
}

/// Keeps the stored order only while its xDAI may still sit in the eth-flow contract.
async fn settle_buy_order(
    dir: &Path,
    placed: Option<cowswap::PlacedOrder>,
    pending: cowswap::Pending,
) -> Result<cowswap::BuyOutcome, cowswap::Error> {
    let res = pending.settle().await;
    let stored = match (&res, placed) {
        (Ok(_), Some(order)) => buy_orders::remove(dir, &order).await,
        (Err(cowswap::Error::Unfilled { order, reclaimed: true }), _) => buy_orders::remove(dir, order).await,
        (
            Err(cowswap::Error::Unfilled {
                order,
                reclaimed: false,
            }),
            _,
        ) => match buy_orders::count_reclaim(dir, order).await {
            Ok(()) => buy_orders::give_up(dir, order).await.map(|_| ()),
            Err(error) => Err(error),
        },
        // Failed after the fill, or nothing of its own placed: an order left stored is taken back as expired.
        _ => Ok(()),
    };
    if let Err(error) = stored {
        tracing::warn!(%error, "cannot update the stored wxHOPR orders");
    }
    res
}

/// Two tries per order at most: a reclaim that keeps failing must not cost gas on every later purchase.
async fn reclaim_expired_buy_orders(
    dir: &Path,
    endpoint: &edgli::BlokliEndpoint,
    chain_key: &edgli::blokli::ChainKeypair,
) -> Result<(), Error> {
    for order in buy_orders::due(dir, unix_now()).await.map_err(Error::BuyOrders)? {
        if let Err(error) = buy_orders::count_reclaim(dir, &order).await {
            tracing::error!(%error, ?order, "reclaim of an expired wxHOPR order cannot be counted - not sent");
            continue;
        }
        let stored = match cowswap::reclaim(endpoint, chain_key, &order).await {
            Ok(()) => {
                tracing::info!(?order, "reclaimed the xDAI of an expired wxHOPR order");
                buy_orders::remove(dir, &order).await
            }
            Err(err) => {
                let dropped = buy_orders::give_up(dir, &order).await;
                let given_up = matches!(dropped, Ok(true));
                tracing::error!(%err, ?order, given_up, "expired wxHOPR order not reclaimed - its xDAI stays in the eth-flow contract unless CoW refunded it");
                dropped.map(|_| ())
            }
        };
        if let Err(error) = stored {
            tracing::warn!(%error, "cannot update the stored wxHOPR orders");
        }
    }
    Ok(())
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

async fn run_query_safe(incentive_operations: Arc<dyn IncentiveOperations>) -> Result<Option<SafeModule>, Error> {
    tracing::debug!("starting query safe runner");
    (|| {
        let ops = incentive_operations.clone();
        async move {
            ops.retrieve_safe()
                .await
                .map_err(Error::Chain)
                .map(|b| b.map(SafeModule::from))
        }
    })
    .retry(remote_data::backoff_expo_long_delay())
    .notify(|err, delay| {
        tracing::warn!(?err, ?delay, "Safe query attempt failed, retrying...");
    })
    .await
}

pub(crate) async fn pre_start_balances(
    incentive_operations: Arc<dyn IncentiveOperations>,
    safe_address: Address,
    results_sender: mpsc::Sender<Results>,
) {
    let res = run_pre_start_balances(incentive_operations, safe_address).await;
    let _ = results_sender.send(Results::PreStartBalances { res }).await;
}

async fn run_pre_start_balances(
    incentive_operations: Arc<dyn IncentiveOperations>,
    safe_address: Address,
) -> Result<balance::PreStart, Error> {
    let (node_wxhopr, node_xdai) = incentive_operations.balances().await.map_err(Error::Chain)?;
    let safe_wxhopr = incentive_operations
        .wxhopr_balance(safe_address)
        .await
        .map_err(Error::Chain)?;
    Ok(balance::PreStart {
        node: balance::PreSafe { node_xdai, node_wxhopr },
        safe_wxhopr,
    })
}

pub(crate) async fn pre_start_sweep(
    incentive_operations: Arc<dyn IncentiveOperations>,
    safe_address: Address,
    amount: HoprBalance,
    results_sender: mpsc::Sender<Results>,
) {
    let res = incentive_operations
        .withdraw_wxhopr(safe_address, amount)
        .await
        .map_err(Error::Chain);
    let _ = results_sender.send(Results::PreStartSweep { res }).await;
}

async fn run_node_balance(incentive_operations: Arc<dyn IncentiveOperations>) -> Result<balance::PreSafe, Error> {
    tracing::debug!("starting node balance runner");
    (|| {
        let ops = incentive_operations.clone();
        async move {
            let (balance_wxhopr, balance_xdai) = ops.balances().await.map_err(Error::Chain)?;
            Ok(balance::PreSafe {
                node_xdai: balance_xdai,
                node_wxhopr: balance_wxhopr,
            })
        }
    })
    .retry(remote_data::backoff_expo_long_delay())
    .notify(|err, delay| {
        tracing::warn!(?err, ?delay, "PreSafe attempt failed, retrying...");
    })
    .await
}

async fn run_minimum_balance_recommendation(
    incentive_operations: Arc<dyn IncentiveOperations>,
    cfg: edgli::strategy::IncentiveConfiguration,
    pix_pool: HoprBalance,
    activation_fee_multiplier: f64,
) -> Result<balance::BalanceRecommendation, Error> {
    tracing::debug!("starting minimum balance recommendation runner");
    (|| {
        let ops = incentive_operations.clone();
        let cfg = cfg.clone();
        async move {
            let rec = edgli::strategy::minimum_balance_recommendation(&*ops, &cfg, pix_pool)
                .await
                .map_err(Error::Chain)?;
            let stats = ops.ticket_stats().await.map_err(Error::Chain)?;
            let funding = edgli::strategy::compute_funding_config(&cfg).map_err(Error::Chain)?;
            Ok(balance::BalanceRecommendation {
                kept_from_data: Some(edgli::strategy::funds_kept_from_data(
                    &funding,
                    cfg.min_open_channels,
                    stats.ticket_price,
                    stats.winning_probability.as_f64(),
                    pix_pool,
                    activation_fee_multiplier,
                )),
                ..rec.into()
            })
        }
    })
    .retry(remote_data::backoff_expo_long_delay())
    .notify(|err, delay| {
        tracing::warn!(
            ?err,
            ?delay,
            "Minimum balance recommendation attempt failed, retrying..."
        );
    })
    .await
}

async fn run_safe_deployment(
    incentive_operations: Arc<dyn IncentiveOperations>,
    presafe: balance::PreSafe,
) -> Result<SafeModule, Error> {
    tracing::debug!("starting safe deployment runner");
    (|| {
        let ops = incentive_operations.clone();
        async move {
            ops.deploy_safe(presafe.node_wxhopr)
                .await
                .map_err(Error::Chain)
                .map(SafeModule::from)
        }
    })
    .retry(remote_data::backoff_expo_long_delay())
    .notify(|err, delay| {
        tracing::warn!(?err, ?delay, "Safe deployment attempt failed, retrying...");
    })
    .await
}

async fn run_hopr(
    worker_params: WorkerParams,
    blokli_config: BlokliConfig,
    hopr_config_options: connection::options::HoprConfigOptions,
    probe_local_addresses: bool,
    safe_module: &SafeModule,
    results_sender: &mpsc::Sender<Results>,
) -> Result<Hopr, Error> {
    tracing::debug!("starting hopr runner");
    let cfg = worker_params.to_config(safe_module, hopr_config_options).await?;
    let keys = worker_params.calc_keys().await?;
    let blokli_endpoint = worker_params.blokli_endpoint(blokli_config.request_timeout);
    let sender = results_sender.clone();
    let visitor = move |state| {
        if let Err(err) = sender.try_send(Results::HoprConstruction(state)) {
            tracing::warn!(?err, "Failed to send HOPR construction state update");
        }
    };

    let options = EdgliOptions {
        blokli_connector_config: Some(blokli_config.into()),
        probe_local_addresses,
        ticket_store_path: Some(worker_params.ticket_store_file()),
        network_egress: hopr::network_egress(&worker_params.wan_resolver().link()),
    };
    Hopr::new(cfg, keys, blokli_endpoint, options, visitor)
        .await
        .map_err(Error::from)
}

async fn run_create_incentive_operations(
    worker_params: &WorkerParams,
    blokli_config: BlokliConfig,
    results_sender: mpsc::Sender<Results>,
) -> Result<Arc<dyn IncentiveOperations>, Error> {
    let blokli_endpoint = worker_params.blokli_endpoint(blokli_config.request_timeout);
    let connector_config: BlockchainConnectorConfig = blokli_config.into();
    let chain_key = worker_params.calc_keys().await?.chain_key;
    (|| async {
        let ops = make_incentive_operations(blokli_endpoint.clone(), &chain_key, Some(connector_config))
            .await
            .map_err(Error::IncentiveOperationsCreation)?;
        Ok(Arc::from(ops))
    })
    .retry(remote_data::backoff_expo_long_delay())
    .notify(move |err: &Error, delay| {
        tracing::warn!(?err, ?delay, "IncentiveOperations creation attempt failed, retrying...");
        let sender = results_sender.clone();
        let kind = err.startup_issue_kind();
        let message = err.to_string();
        tokio::spawn(async move {
            let _ = sender.send(Results::IncentiveOperationsRetry { kind, message }).await;
        });
    })
    .await
}

impl Display for Results {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Results::HoprConstruction(state) => write!(f, "HoprConstruction: {:?}", state),
            Results::NodeBalance { res, .. } => match res {
                Ok(presafe) => write!(f, "NodeBalance: {}", presafe),
                Err(err) => write!(f, "NodeBalance: Error({})", err),
            },
            Results::MinimumBalanceRecommendation { res } => match res {
                Ok(rec) => write!(
                    f,
                    "MinimumBalanceRecommendation: wxHOPR >= {}, xDAI >= {}",
                    rec.wxhopr, rec.xdai
                ),
                Err(err) => write!(f, "MinimumBalanceRecommendation: Error({})", err),
            },
            Results::IdealBalanceRecommendation { res } => match res {
                Ok(rec) => write!(
                    f,
                    "IdealBalanceRecommendation: wxHOPR >= {}, xDAI >= {}",
                    rec.wxhopr, rec.xdai
                ),
                Err(err) => write!(f, "IdealBalanceRecommendation: Error({})", err),
            },
            Results::CapacityAllocations { res } => match res {
                Ok(caps) => write!(
                    f,
                    "CapacityAllocations: {} channels, node capacity: {}",
                    caps.peer_allocations.len(),
                    caps.node.stake
                ),
                Err(err) => write!(f, "CapacityAllocations: Error({})", err),
            },
            Results::Balances { res } => match res {
                Ok(balances) => write!(f, "Balances: {}", balances),
                Err(err) => write!(f, "Balances: Error({})", err),
            },
            Results::PixPoolFunds { res } => match res {
                Ok(funds) => write!(f, "PixPoolFunds: {}", funds),
                Err(err) => write!(f, "PixPoolFunds: Error({})", err),
            },
            Results::DeploySafe { res } => match res {
                Ok(deployment) => write!(f, "DeploySafe: {:?}", deployment),
                Err(err) => write!(f, "DeploySafe: Error({})", err),
            },
            Results::PersistSafe { res, safe_module: _ } => match res {
                Ok(_) => write!(f, "PersistSafe: Success"),
                Err(err) => write!(f, "PersistSafe: Error({})", err),
            },
            Results::Hopr { res } => match res {
                Ok(_) => write!(f, "Hopr: Initialized Successfully"),
                Err(err) => write!(f, "Hopr: Error({})", err),
            },
            Results::PreStartBalances { res } => match res {
                Ok(pre_start) => write!(f, "PreStartBalances: {}", pre_start),
                Err(err) => write!(f, "PreStartBalances: Error({})", err),
            },
            Results::PreStartSweep { res } => match res {
                Ok(()) => write!(f, "PreStartSweep: Success"),
                Err(err) => write!(f, "PreStartSweep: Error({})", err),
            },
            Results::NodeWxhoprWithdraw { res } => match res {
                Ok(()) => write!(f, "NodeWxhoprWithdraw: Success"),
                Err(err) => write!(f, "NodeWxhoprWithdraw: Error({})", err),
            },
            Results::Refuel { res, .. } => match res {
                Ok(outcome) => write!(f, "Refuel: {}", outcome),
                Err(err) => write!(f, "Refuel: Error({})", err),
            },
            Results::BuyWxhopr { res, .. } => match res {
                Ok(outcome) => write!(f, "BuyWxhopr: {}", outcome),
                Err(err) => write!(f, "BuyWxhopr: Error({})", err),
            },
            Results::BuyPlaced { attempt, .. } => write!(f, "BuyPlaced: attempt {}", attempt),
            Results::AnnouncedPeers { res } => match res {
                Ok(peers) => write!(f, "AnnouncedPeers: {}", peers.len()),
                Err(err) => write!(f, "AnnouncedPeers: Error({})", err),
            },
            Results::PeerHostsResolved { lookup, resolved } => {
                write!(f, "PeerHostsResolved {lookup}: {}", resolved.len())
            }
            Results::Routability { map } => {
                let routable = map
                    .values()
                    .filter(|r| matches!(r, Ok(RouteWalk::Paths { .. })))
                    .count();
                write!(f, "Routability: {routable}/{} routable", map.len())
            }
            Results::IncentiveOperations { res } => match res {
                Ok(_) => write!(f, "IncentiveOperations: Created Successfully"),
                Err(err) => write!(f, "IncentiveOperations: Error({})", err),
            },
            Results::IncentiveOperationsRetry { message, .. } => {
                write!(f, "IncentiveOperationsRetry: Error({})", message)
            }
            Results::ExitNodesUpdated { nodes } => {
                write!(f, "ExitNodesUpdated: {} node(s)", nodes.len())
            }
            Results::ExitNodesRetry { error } => {
                write!(f, "ExitNodesRetry: Error({})", error)
            }
            Results::HoprRunning => write!(f, "HoprRunning: Node is running"),
            Results::ConnectionEvent { generation, evt } => {
                write!(f, "ConnectionEvent: {} (generation={})", evt, generation)
            }
            Results::ConnectionRequestToRoot(req) => {
                write!(f, "ConnectionRequestToRoot: {:?}", req)
            }
            Results::ConnectionResult { res } => match res {
                Ok(_) => write!(f, "ConnectionResult: Success"),
                Err(err) => write!(f, "ConnectionResult: Error({})", err),
            },
            Results::DisconnectionEvent { wg_public_key, evt } => {
                write!(f, "DisconnectionEvent ({}): {}", wg_public_key, evt)
            }
            Results::DisconnectionResult { wg_public_key, res } => match res {
                Ok(_) => write!(f, "DisconnectionResult ({}): Success", wg_public_key),
                Err(err) => write!(f, "DisconnectionResult ({}): Error({})", wg_public_key, err),
            },
            Results::WgPumpExited {
                reason,
                device_lost,
                generation,
            } => {
                write!(
                    f,
                    "WgPumpExited: {} (device_lost={}, generation={})",
                    reason, device_lost, generation
                )
            }
            Results::TunnelPingResult { rtt } => match rtt {
                Ok(d) => write!(f, "TunnelPingResult: {:.1}ms", d.as_secs_f64() * 1000.0),
                Err(err) => write!(f, "TunnelPingResult: Error({})", err),
            },
            Results::WgStatsSample { sample, generation } => write!(
                f,
                "WgStatsSample: tx={} rx={} (generation={})",
                sample.tx_bytes, sample.rx_bytes, generation
            ),
            Results::SurbRampTick => write!(f, "SurbRampTick"),
            Results::OtherVpns { res } => match res {
                Ok(tunnels) => {
                    let names: Vec<&str> = tunnels.iter().map(|tunnel| tunnel.name.as_str()).collect();
                    write!(f, "OtherVpns: {}", names.join(", "))
                }
                Err(error) => write!(f, "OtherVpns: check failed: {error}"),
            },
            #[cfg(target_os = "macos")]
            Results::TailnetServers { servers } => write!(f, "TailnetServers: {}", servers.len()),
            Results::CachedSafeChecked { chain_safe } => match chain_safe {
                Some(_) => write!(f, "CachedSafeChecked: Safe found"),
                None => write!(f, "CachedSafeChecked: No safe found"),
            },
            Results::QuerySafe { res } => match res {
                Ok(Some(_)) => write!(f, "QuerySafe: Safe found"),
                Ok(None) => write!(f, "QuerySafe: No safe found"),
                Err(err) => write!(f, "QuerySafe: Error({})", err),
            },
            Results::Probe { generation, event } => write!(f, "Probe (gen {generation}): {event:?}"),
            Results::RetryReactor => write!(f, "RetryReactor"),
            Results::RetryConnect { generation } => write!(f, "RetryConnect (gen {generation})"),
            Results::StrategySampleTick => write!(f, "StrategySampleTick"),
            Results::TicketParams { res } => match res {
                Ok(_) => write!(f, "TicketParams: Watching"),
                Err(err) => write!(f, "TicketParams: Error({err})"),
            },
            Results::QuickProbe {
                destination, outcome, ..
            } => match outcome {
                Ok(found) => write!(f, "QuickProbe {destination}: checked in {:?}", found.status_rtt),
                Err(err) => write!(f, "QuickProbe {destination}: Error({err})"),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peers(count: u8) -> HashMap<Address, peer::Peer> {
        (1..=count)
            .map(|byte| {
                let address = Address::from([byte; 20]);
                let peer = peer::Peer::new(address, vec![std::net::Ipv4Addr::new(1, 2, 3, byte)], BTreeSet::new());
                (address, peer)
            })
            .collect()
    }

    fn fetch_error() -> Error {
        Error::Hopr(HoprError::HoprLib(edgli::hopr_lib::errors::HoprLibError::GeneralError(
            "chain not ready".to_string(),
        )))
    }

    #[test]
    fn config_and_identity_errors_end_the_start_retries() {
        use edgli::errors::EdgliError;
        use edgli::hopr_lib::errors::HoprLibError;

        let finals = [
            Error::WorkerParams(worker_params::Error::IOFile {
                path: PathBuf::from("/identity.pass"),
                source: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
            }),
            Error::WorkerParams(worker_params::Error::HoprIdentity(
                crate::hopr::identity::Error::KeyPair("wrong password".to_string()),
            )),
            Error::Hopr(HoprError::Start(EdgliError::ConfigError("bad host".to_string()))),
            Error::Hopr(HoprError::Start(EdgliError::HoprLibError(HoprLibError::BuilderError(
                "missing",
            )))),
        ];
        for err in finals {
            assert!(err.is_final_start_error(), "{err} should be final");
        }
    }

    #[test]
    fn missing_funds_and_untyped_errors_keep_the_start_retrying() {
        use edgli::errors::EdgliError;
        use edgli::hopr_lib::errors::HoprLibError;

        let transients = [
            Error::Hopr(HoprError::Start(EdgliError::HoprLibError(
                HoprLibError::InsufficientFunds("registering the safe".to_string()),
            ))),
            // Final, but only its message says so until hopr-lib types it.
            Error::Hopr(HoprError::Start(EdgliError::HoprLibError(HoprLibError::GeneralError(
                "node registered with different safe".to_string(),
            )))),
            Error::Hopr(HoprError::Construction(
                "no local port for the relayer side-car".to_string(),
            )),
            // The address may come from the cached Safe, which the chain re-check replaces.
            Error::WorkerParams(worker_params::Error::Config(hopr_config::Error::Output(
                "invalid safe address".to_string(),
            ))),
        ];
        for err in transients {
            assert!(!err.is_final_start_error(), "{err} should be retried");
        }
    }

    // A connect waits for the first usable fetch; a 90 s wait would stall it.
    #[tokio::test(start_paused = true)]
    async fn a_failed_or_empty_fetch_is_retried_long_before_the_interval() {
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let fetch = || {
            let call = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let res = match call {
                0 => Err(fetch_error()),
                1 => Ok(HashMap::new()),
                _ => Ok(peers(1)),
            };
            std::future::ready(res)
        };
        let (results_sender, mut results) = mpsc::channel(8);
        let started = time::Instant::now();

        let fetching = fetch_peers_loop(fetch, results_sender);
        let watching = async {
            for _ in 0..3 {
                results.recv().await.expect("a fetch result");
            }
            let usable_after = started.elapsed();
            results.recv().await.expect("the next regular fetch");
            (usable_after, started.elapsed() - usable_after)
        };
        let (usable_after, next_after) = tokio::select! {
            _ = fetching => panic!("the loop ended"),
            timings = watching => timings,
        };

        assert!(usable_after < Duration::from_secs(30), "{usable_after:?}");
        assert!(next_after >= ANNOUNCED_PEERS_INTERVAL, "{next_after:?}");
    }
}
