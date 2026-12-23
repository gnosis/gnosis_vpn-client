//! What root forwards to the worker, and how worker state becomes protocol responses.
use edgli::EdgliInitState;
use edgli::hopr_lib::api::node::HoprState;
use edgli::hopr_lib::api::types::primitive::prelude::{Address, Balance, WxHOPR};
use gnosis_vpn_ipc as ipc;
use serde::{Deserialize, Serialize};

use std::collections::HashMap;
use std::fmt::{self, Display};
use std::time::Duration;

use crate::balance;
use crate::connection;
use crate::connection::destination::{Destination, Destinations};
use crate::hopr::types::SessionClientMetadata;
use crate::info::Info;
use crate::wire;

/// The requests root cannot answer itself.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WorkerCommand {
    Status,
    NerdStats,
    Connect { destination: ipc::DestinationId },
    Disconnect,
    Balance,
    Telemetry,
    Destinations,
    Probe { destination: ipc::DestinationId },
    Unprobe,
    QuickProbe { destination: ipc::DestinationId },
    ProbingBoost,
    FundPixPool { amount: ipc::Balance<ipc::WxHopr> },
    Refuel { force: bool },
}

impl Display for WorkerCommand {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// The requests root answers itself; everything else is a [`WorkerCommand`].
#[derive(Clone, Debug, PartialEq)]
pub enum RootCommand {
    Ping,
    Info,
    StartClient(Duration),
    StopClient,
    SetMode(ipc::Mode),
    SetKillswitch {
        lockdown: Option<bool>,
        lan_lockdown: Option<bool>,
        allow_tailnet: Option<bool>,
    },
    TrafficInterfaces,
    TrafficStart(ipc::traffic::StartRequest),
    TrafficRead(ipc::traffic::ReadRequest),
    TrafficStop(ipc::traffic::StopRequest),
}

/// Who answers a socket request.
#[derive(Clone, Debug, PartialEq)]
pub enum CommandRoute {
    Worker(WorkerCommand),
    Root(RootCommand),
}

impl From<ipc::Request> for CommandRoute {
    fn from(request: ipc::Request) -> Self {
        match request {
            ipc::Request::Status => CommandRoute::Worker(WorkerCommand::Status),
            ipc::Request::NerdStats => CommandRoute::Worker(WorkerCommand::NerdStats),
            ipc::Request::Connect { destination } => CommandRoute::Worker(WorkerCommand::Connect { destination }),
            ipc::Request::Disconnect => CommandRoute::Worker(WorkerCommand::Disconnect),
            ipc::Request::Balance => CommandRoute::Worker(WorkerCommand::Balance),
            ipc::Request::Telemetry => CommandRoute::Worker(WorkerCommand::Telemetry),
            ipc::Request::Destinations => CommandRoute::Worker(WorkerCommand::Destinations),
            ipc::Request::Probe { destination } => CommandRoute::Worker(WorkerCommand::Probe { destination }),
            ipc::Request::Unprobe => CommandRoute::Worker(WorkerCommand::Unprobe),
            ipc::Request::QuickProbe { destination } => CommandRoute::Worker(WorkerCommand::QuickProbe { destination }),
            ipc::Request::ProbingBoost => CommandRoute::Worker(WorkerCommand::ProbingBoost),
            ipc::Request::FundPixPool { amount } => CommandRoute::Worker(WorkerCommand::FundPixPool { amount }),
            ipc::Request::Refuel { force } => CommandRoute::Worker(WorkerCommand::Refuel { force }),
            ipc::Request::Ping => CommandRoute::Root(RootCommand::Ping),
            ipc::Request::Info => CommandRoute::Root(RootCommand::Info),
            ipc::Request::StartClient { timeout } => CommandRoute::Root(RootCommand::StartClient(timeout)),
            ipc::Request::StopClient => CommandRoute::Root(RootCommand::StopClient),
            ipc::Request::SetMode { mode } => CommandRoute::Root(RootCommand::SetMode(mode)),
            ipc::Request::SetKillswitch {
                lockdown,
                lan_lockdown,
                allow_tailnet,
            } => CommandRoute::Root(RootCommand::SetKillswitch {
                lockdown,
                lan_lockdown,
                allow_tailnet,
            }),
            ipc::Request::TrafficInterfaces => CommandRoute::Root(RootCommand::TrafficInterfaces),
            ipc::Request::TrafficStart(request) => CommandRoute::Root(RootCommand::TrafficStart(request)),
            ipc::Request::TrafficRead(request) => CommandRoute::Root(RootCommand::TrafficRead(request)),
            ipc::Request::TrafficStop(request) => CommandRoute::Root(RootCommand::TrafficStop(request)),
        }
    }
}

pub fn destination(dest: &Destination) -> Box<ipc::Destination> {
    Box::new(dest.into())
}

pub fn hopr_status(state: HoprState) -> ipc::HoprStatus {
    match state {
        HoprState::Uninitialized => ipc::HoprStatus::Uninitialized,
        HoprState::WaitingForFunds => ipc::HoprStatus::WaitingForFunds,
        HoprState::CheckingBalance => ipc::HoprStatus::CheckingBalance,
        HoprState::ValidatingNetworkConfig => ipc::HoprStatus::ValidatingNetworkConfig,
        HoprState::CheckingOnchainAddress => ipc::HoprStatus::CheckingOnchainAddress,
        HoprState::RegisteringSafe => ipc::HoprStatus::RegisteringSafe,
        HoprState::AnnouncingNode => ipc::HoprStatus::AnnouncingNode,
        HoprState::AwaitingKeyBinding => ipc::HoprStatus::AwaitingKeyBinding,
        HoprState::InitializingServices => ipc::HoprStatus::InitializingServices,
        HoprState::Running => ipc::HoprStatus::Running,
        HoprState::Terminated => ipc::HoprStatus::Terminated,
        HoprState::Degraded => ipc::HoprStatus::Degraded,
        HoprState::Failed => ipc::HoprStatus::Failed,
    }
}

/// The node's own state wins once it has one; before that, the edge client's start-up stage.
fn warmup_stage(edgli_init_state: Option<EdgliInitState>, hopr_state: Option<HoprState>) -> ipc::WarmupStage {
    if let Some(state) = hopr_state {
        return hopr_status(state).into();
    }
    match edgli_init_state {
        None => ipc::WarmupStage::Initializing,
        Some(EdgliInitState::ValidatingConfig) => ipc::WarmupStage::ValidatingConfig,
        Some(EdgliInitState::IdentifyingNode) => ipc::WarmupStage::IdentifyingNode,
        Some(EdgliInitState::ConnectingBlockchain) => ipc::WarmupStage::ConnectingBlockchain,
        Some(EdgliInitState::CreatingNode) => ipc::WarmupStage::CreatingNode,
        Some(EdgliInitState::StartingNode) => ipc::WarmupStage::StartingNode,
        Some(EdgliInitState::Ready) => ipc::WarmupStage::Ready,
    }
}

pub fn preparing_safe(
    node_address: Address,
    pre_safe: &Option<balance::PreSafe>,
    issue: Option<ipc::StartupIssue>,
    balance_recommendation: Option<balance::BalanceRecommendation>,
) -> ipc::RunMode {
    ipc::RunMode::PreparingSafe {
        node_address: wire::address(&node_address),
        node_xdai: wire::xdai(pre_safe.as_ref().map(|s| s.node_xdai).unwrap_or_default()),
        node_wxhopr: wire::wxhopr(pre_safe.as_ref().map(|s| s.node_wxhopr).unwrap_or_default()),
        issue,
        balance_recommendation: balance_recommendation.as_ref().map(|r| Box::new(r.into())),
    }
}

pub fn deploying_safe(node_address: Address) -> ipc::RunMode {
    ipc::RunMode::DeployingSafe {
        node_address: wire::address(&node_address),
    }
}

pub fn warmup(
    edgli_init_state: Option<EdgliInitState>,
    hopr_state: Option<HoprState>,
    issue: Option<ipc::StartupIssue>,
) -> ipc::RunMode {
    ipc::RunMode::Warmup {
        stage: warmup_stage(edgli_init_state, hopr_state),
        issue,
    }
}

pub fn running(
    hopr_state: Option<HoprState>,
    funding_status: Option<balance::FundingStatus>,
    channel_maintenance: ipc::ChannelMaintenance,
) -> ipc::RunMode {
    ipc::RunMode::Running {
        hopr_status: hopr_state.map(hopr_status),
        funding_status: funding_status.as_ref().map(Into::into),
        channel_maintenance,
    }
}

pub fn balances(
    info: &Info,
    balances: &balance::Balances,
    destinations: &Destinations,
    capacity_allocations: Option<&balance::CapacityAllocations>,
    ideal_balance: Option<balance::BalanceRecommendation>,
    funding_status: Option<balance::FundingStatus>,
) -> ipc::Balances {
    ipc::Balances {
        node: wire::xdai(balances.node_xdai),
        safe: wire::wxhopr(balances.safe_wxhopr),
        channels_out: channels_out(balances.channels_out.iter(), destinations),
        info: info.into(),
        // Without the kept share there is no data figure to show.
        capacity_allocations: capacity_allocations
            .zip(ideal_balance.and_then(|ideal| ideal.kept_from_data().ok()))
            .map(|(allocations, kept)| allocations.to_wire(kept)),
        ideal_balance: ideal_balance.as_ref().map(Into::into),
        funding_status: funding_status.as_ref().map(Into::into),
        pix_pool: balances.pix_pool_wxhopr.map(wire::wxhopr),
        pix_reserved: balances.pix_reserved.map(wire::wxhopr),
    }
}

fn channels_out<'a>(
    channels: impl Iterator<Item = (&'a Address, &'a Balance<WxHOPR>)>,
    destinations: &Destinations,
) -> Vec<ipc::ChannelOut> {
    // Several destinations share one channel when they share an exit; the first id names it stably.
    let mut addr_to_id: HashMap<Address, &str> = HashMap::new();
    for dest in destinations.values() {
        let entry = addr_to_id.entry(dest.address).or_insert(&dest.connect_id);
        if dest.connect_id.as_str() < *entry {
            *entry = &dest.connect_id;
        }
    }
    channels
        .map(|(address, balance)| ipc::ChannelOut {
            address: wire::address(address),
            balance: wire::wxhopr(*balance),
            matched_exit: addr_to_id.get(address).map(|id| (*id).into()),
        })
        .collect()
}

/// Live SURB gauges for one session from hopr telemetry; none when the session reports none.
fn surb_stats(telemetry: &str, session_id: &str) -> Option<ipc::SurbStats> {
    use crate::hopr::metrics::{gauge_u64, gauge_value};
    let stats = ipc::SurbStats {
        buffer_estimate: gauge_u64(telemetry, "hopr_session_surb_buffer_estimate", session_id),
        target_buffer: gauge_u64(telemetry, "hopr_session_surb_target_buffer", session_id),
        rate_per_sec: gauge_value(telemetry, "hopr_session_surb_rate_per_sec", session_id),
        produced: gauge_u64(telemetry, "hopr_session_surb_produced_total", session_id),
        consumed: gauge_u64(telemetry, "hopr_session_surb_consumed_total", session_id),
    };
    let counters = [
        stats.buffer_estimate,
        stats.target_buffer,
        stats.produced,
        stats.consumed,
    ];
    let has_any = counters.iter().any(Option::is_some) || stats.rate_per_sec.is_some();
    has_any.then_some(stats)
}

/// Strategy counters from hopr telemetry next to the channel-lifecycle health edgli reports live.
pub fn strategy_stats(telemetry: &str, channel_lifecycle: edgli::StrategyState) -> ipc::StrategyStats {
    use crate::hopr::metrics::{unlabeled_u64, unlabeled_value};
    let health = match channel_lifecycle {
        edgli::StrategyState::Running => ipc::StrategyHealth::Running,
        edgli::StrategyState::Degraded => ipc::StrategyHealth::Degraded,
        edgli::StrategyState::Failed => ipc::StrategyHealth::Failed,
    };
    // exported as an f64 count of wei
    let required_safe_balance =
        unlabeled_value(telemetry, "hopr_strategy_channel_lifecycle_required_safe_balance_hopr")
            .filter(|wei| (0.0..u128::MAX as f64).contains(wei))
            .map(|wei| ipc::Balance::from_wei(wei as u128));
    ipc::StrategyStats {
        channel_lifecycle: ipc::ChannelLifecycleStats {
            health,
            opens: unlabeled_u64(telemetry, "hopr_strategy_channel_lifecycle_opens"),
            closes: unlabeled_u64(telemetry, "hopr_strategy_channel_lifecycle_closes"),
            fundings: unlabeled_u64(telemetry, "hopr_strategy_channel_lifecycle_fundings"),
            finalizations: unlabeled_u64(telemetry, "hopr_strategy_channel_lifecycle_finalizations"),
            required_safe_balance,
        },
        pix: ipc::PixStats {
            deposits: unlabeled_u64(telemetry, "hopr_strategy_pix_deposits_total"),
            deposits_rejected: unlabeled_u64(telemetry, "hopr_strategy_pix_deposits_rejected_total"),
            deposits_over_budget: unlabeled_u64(telemetry, "hopr_strategy_pix_deposits_over_budget_total"),
            deposits_failed: unlabeled_u64(telemetry, "hopr_strategy_pix_deposits_failed_total"),
        },
    }
}

fn active_session(kind: ipc::SessionKind, meta: &SessionClientMetadata) -> Option<ipc::ActiveSession> {
    let id = meta.active_clients.first()?.to_string();
    Some(ipc::ActiveSession {
        kind,
        id: id.into(),
        bound_host: meta.bound_host,
    })
}

/// `bridge` is the probe session the connection registered over, if it is still around.
pub fn conn_stats(
    conn: &connection::up::Up,
    node_address: Address,
    telemetry: Option<&str>,
    bridge: Option<&SessionClientMetadata>,
    pix: Option<ipc::PixCounters>,
) -> ipc::ConnStats {
    use connection::up::SessionKind;
    let bridge_session = bridge.and_then(|meta| active_session(ipc::SessionKind::Bridge, meta));
    let main_session = conn.ping_session.as_ref().and_then(|(kind, meta)| {
        let kind = match kind {
            SessionKind::Ping => ipc::SessionKind::Ping,
            SessionKind::Main => ipc::SessionKind::Main,
        };
        active_session(kind, meta)
    });
    let telemetry = telemetry.unwrap_or_default();
    let bridge_surb = bridge_session
        .as_ref()
        .and_then(|s| surb_stats(telemetry, s.id.as_str()));
    let main_surb = main_session.as_ref().and_then(|s| surb_stats(telemetry, s.id.as_str()));
    let setpoint = |cfg: &edgli::hopr_lib::exports::transport::SurbBalancerConfig| ipc::SurbBalancerSetpoint {
        target_surb_buffer_size: cfg.target_surb_buffer_size,
        max_surbs_per_sec: cfg.max_surbs_per_sec,
    };
    let wg_key = |key: &str| {
        key.parse::<ipc::WgPublicKey>()
            .inspect_err(|err| tracing::warn!(%err, "WireGuard key is not a public key"))
            .ok()
    };
    ipc::ConnStats {
        node_address: wire::address(&node_address),
        destination: (&conn.destination).into(),
        wg_pubkey: conn.wireguard.as_ref().and_then(|wg| wg_key(&wg.key_pair.public_key)),
        wg_server_pubkey: conn
            .registration
            .as_ref()
            .and_then(|reg| wg_key(&reg.server_public_key())),
        wg_ip: conn.registration.as_ref().map(|reg| reg.ip()),
        bridge_session,
        main_session,
        wg_stats: (!conn.wg_stats.is_empty()).then(|| ipc::WgTunnelStats {
            current: conn.wg_stats.back().cloned(),
            history: conn.wg_stats.iter().cloned().collect(),
        }),
        bridge_surb,
        main_surb,
        surb_setpoint_applied: conn.surb_applied.as_ref().map(setpoint),
        surb_setpoint_target: conn.surb_target.as_ref().map(setpoint),
        pix,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::destination::{DestinationSource, HopRouting, Meta};

    use std::time::Duration;

    fn address(byte: u8) -> Address {
        Address::from([byte; 20])
    }

    fn destination_at(connect_id: &str, byte: u8) -> Destination {
        Destination::new(
            connect_id.to_string(),
            address(byte),
            HopRouting::try_from(1).expect("conversion cannot fail"),
            Meta::default(),
            "172.30.0.1:8000".parse().unwrap(),
            "172.30.0.1:51820".parse().unwrap(),
            DestinationSource::Configured,
        )
    }

    /// Shell completion for `connect` lists these, so it must reach the merged map, not the config.
    #[test]
    fn listing_destinations_is_routed_to_the_worker() {
        assert_eq!(
            CommandRoute::Worker(WorkerCommand::Destinations),
            ipc::Request::Destinations.into()
        );
    }

    #[test]
    fn probe_commands_are_routed_to_the_worker() {
        let exit = ipc::DestinationId::from("exit");
        assert_eq!(
            CommandRoute::Worker(WorkerCommand::Probe {
                destination: exit.clone()
            }),
            ipc::Request::Probe { destination: exit }.into()
        );
        assert_eq!(
            CommandRoute::Worker(WorkerCommand::Unprobe),
            ipc::Request::Unprobe.into()
        );
    }

    #[test]
    fn requests_root_answers_itself_never_reach_the_worker() {
        for request in [
            ipc::Request::Info,
            ipc::Request::Ping,
            ipc::Request::StartClient {
                timeout: Duration::from_secs(1),
            },
            ipc::Request::StopClient,
            ipc::Request::SetMode {
                mode: ipc::Mode::Bootstrap,
            },
            ipc::Request::SetKillswitch {
                lockdown: Some(true),
                lan_lockdown: None,
                allow_tailnet: None,
            },
            ipc::Request::TrafficInterfaces,
            ipc::Request::TrafficStop(ipc::traffic::StopRequest { session_id: 1 }),
        ] {
            assert!(matches!(CommandRoute::from(request), CommandRoute::Root(_)));
        }
    }

    #[test]
    fn warmup_prefers_the_node_state_over_the_edge_client_stage() {
        assert_eq!(warmup_stage(None, None), ipc::WarmupStage::Initializing);
        assert_eq!(
            warmup_stage(Some(EdgliInitState::CreatingNode), None),
            ipc::WarmupStage::CreatingNode
        );
        assert_eq!(
            warmup_stage(Some(EdgliInitState::Ready), Some(HoprState::WaitingForFunds)),
            ipc::WarmupStage::WaitingForFunds
        );
    }

    #[test]
    fn running_passes_through_the_hopr_status() {
        let mode = running(Some(HoprState::Running), None, ipc::ChannelMaintenance::Ok);
        assert!(matches!(
            mode,
            ipc::RunMode::Running {
                hopr_status: Some(ipc::HoprStatus::Running),
                ..
            }
        ));
    }

    #[test]
    fn a_channel_is_named_by_the_first_destination_owning_its_exit() {
        let destinations: Destinations = [destination_at("b-exit", 1), destination_at("a-exit", 1)]
            .into_iter()
            .collect();
        let stake = Balance::<WxHOPR>::zero();
        let channels = channels_out([(&address(1), &stake)].into_iter(), &destinations);
        assert_eq!(channels[0].matched_exit, Some(ipc::DestinationId::from("a-exit")));
        assert_eq!(channels[0].balance, ipc::Balance::zero());
    }

    #[test]
    fn a_channel_to_an_unknown_peer_names_no_exit() {
        let destinations: Destinations = [destination_at("a-exit", 1)].into_iter().collect();
        let stake = Balance::<WxHOPR>::zero();
        let channels = channels_out([(&address(9), &stake)].into_iter(), &destinations);
        assert_eq!(channels[0].matched_exit, None);
    }

    #[test]
    fn surb_stats_read_the_session_gauges() {
        let telemetry = concat!(
            "# TYPE hopr_session_surb_buffer_estimate gauge\n",
            "hopr_session_surb_buffer_estimate{session_id=\"aabbcc\"} 12345\n",
            "hopr_session_surb_target_buffer{session_id=\"aabbcc\"} 20000\n",
            "hopr_session_surb_rate_per_sec{session_id=\"aabbcc\"} 512.5\n",
            "hopr_session_surb_produced_total{session_id=\"aabbcc\"} 123456\n",
            "hopr_session_surb_consumed_total{session_id=\"aabbcc\"} 111111\n",
        );
        let stats = surb_stats(telemetry, "aabbcc").expect("gauges present");
        assert_eq!(stats.buffer_estimate, Some(12345));
        assert_eq!(stats.target_buffer, Some(20000));
        assert_eq!(stats.rate_per_sec, Some(512.5));
        assert_eq!(stats.produced, Some(123456));
        assert_eq!(stats.consumed, Some(111111));

        assert!(surb_stats(telemetry, "unknown").is_none());
        assert!(surb_stats("", "aabbcc").is_none());
    }

    #[test]
    fn strategy_stats_read_the_strategy_counters() {
        let telemetry = concat!(
            "# TYPE hopr_strategy_channel_lifecycle_opens counter\n",
            "hopr_strategy_channel_lifecycle_opens 4\n",
            "hopr_strategy_channel_lifecycle_closes 1\n",
            "hopr_strategy_channel_lifecycle_fundings 7\n",
            "hopr_strategy_channel_lifecycle_finalizations 2\n",
            "hopr_strategy_channel_lifecycle_required_safe_balance_hopr 2500000000000000000\n",
            "hopr_strategy_pix_deposits_total 12\n",
            "hopr_strategy_pix_deposits_rejected_total 3\n",
            "hopr_strategy_pix_deposits_over_budget_total 5\n",
            "hopr_strategy_pix_deposits_failed_total 6\n",
        );
        let stats = strategy_stats(telemetry, edgli::StrategyState::Running);
        let lc = stats.channel_lifecycle;
        assert_eq!(lc.opens, Some(4));
        assert_eq!(lc.closes, Some(1));
        assert_eq!(lc.fundings, Some(7));
        assert_eq!(lc.finalizations, Some(2));
        assert_eq!(
            lc.required_safe_balance,
            Some(ipc::Balance::from_wei(2_500_000_000_000_000_000))
        );
        let pix = stats.pix;
        assert_eq!(pix.deposits, Some(12));
        assert_eq!(pix.deposits_rejected, Some(3));
        assert_eq!(pix.deposits_over_budget, Some(5));
        assert_eq!(pix.deposits_failed, Some(6));
    }

    #[test]
    fn strategy_stats_on_an_empty_scrape() {
        let stats = strategy_stats("", edgli::StrategyState::Degraded);
        let expected = ipc::StrategyStats {
            channel_lifecycle: ipc::ChannelLifecycleStats {
                health: ipc::StrategyHealth::Degraded,
                opens: None,
                closes: None,
                fundings: None,
                finalizations: None,
                required_safe_balance: None,
            },
            pix: ipc::PixStats {
                deposits: None,
                deposits_rejected: None,
                deposits_over_budget: None,
                deposits_failed: None,
            },
        };
        assert_eq!(stats, expected);
    }

    #[test]
    fn strategy_health_follows_channel_lifecycle() {
        let cases = [
            (edgli::StrategyState::Running, ipc::StrategyHealth::Running),
            (edgli::StrategyState::Degraded, ipc::StrategyHealth::Degraded),
            (edgli::StrategyState::Failed, ipc::StrategyHealth::Failed),
        ];
        for (state, health) in cases {
            assert_eq!(strategy_stats("", state).channel_lifecycle.health, health);
        }
    }
}
