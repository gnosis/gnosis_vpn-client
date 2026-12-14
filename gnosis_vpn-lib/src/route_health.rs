//! Per-destination routability from Core's graph walks; exit health lives in [`crate::probe`].
use std::collections::HashMap;
use std::time::SystemTime;

pub use gnosis_vpn_ipc::{QuickProbeCheck, QuickProbeState, RouteHealthState, RouteHealthView};

use crate::connection::destination::{Destination, ExitKey, HopRouting};
use crate::probe::{Probe, QuickProbeOutcome};

/// The last graph walk for an exit; planner internals, kept off the wire.
#[derive(Clone, Debug, PartialEq)]
pub enum RouteWalk {
    /// The exit's chain address maps to no packet key - it never announced itself.
    NotAnnounced { walked_at: SystemTime },
    /// No path survived selection and chain validation in at least one direction.
    NoPath {
        walked_at: SystemTime,
        forward_count: u32,
        return_count: u32,
    },
    Paths {
        walked_at: SystemTime,
        // Boxed: two legs inline would make every other variant as large.
        forward: Box<Leg>,
        back: Box<Leg>,
        exit_channels: ExitChannels,
    },
}

/// One direction of a walk; the `best_*` fields describe the best-valued path.
#[derive(Clone, Debug, PartialEq)]
pub struct Leg {
    pub count: u32,
    /// 1 means a single point of failure; 0 only on a direct route.
    pub distinct_first_relays: u32,
    /// Relays in path order.
    pub best_relays: Vec<gnosis_vpn_ipc::Address>,
    /// In (0.0, 1.0]; higher is better.
    pub best_value: f64,
    /// None while any edge lacks a latency measurement.
    pub best_latency_ms: Option<u32>,
    /// The worst edge's; None while no edge has data.
    pub best_ack_rate: Option<f64>,
    pub best_probe_success_rate: Option<f64>,
    /// Single-hop tickets the poorest channel on the path can still fund.
    pub best_fundable_tickets: Option<u128>,
}

/// The exit's open incoming channels on chain; few channels cap what it can relay back.
#[derive(Clone, Debug, PartialEq)]
pub struct ExitChannels {
    pub open: u32,
    pub stake: gnosis_vpn_ipc::Balance<gnosis_vpn_ipc::WxHopr>,
}

impl RouteWalk {
    fn walked_at(&self) -> SystemTime {
        match self {
            RouteWalk::NotAnnounced { walked_at }
            | RouteWalk::NoPath { walked_at, .. }
            | RouteWalk::Paths { walked_at, .. } => *walked_at,
        }
    }
}

pub(crate) struct RouteHealth {
    key: ExitKey,
    /// The hop count passes the allow flags; fixed for the tracker's life.
    allowed: bool,
    routable: bool,
    last_error: Option<String>,
    last_walk: Option<RouteWalk>,
    quick_probe: Option<QuickProbeState>,
}

impl RouteHealth {
    pub(crate) fn new(dest: &Destination, allow_insecure: bool, allow_experimental: bool) -> Self {
        Self {
            key: dest.key(),
            allowed: is_allowed(&dest.routing, allow_insecure, allow_experimental),
            routable: false,
            last_error: None,
            last_walk: None,
            quick_probe: None,
        }
    }

    pub(crate) fn view(&self, percent_of_best: Option<u8>, probe: Option<&Probe>) -> RouteHealthView {
        RouteHealthView {
            state: self.phase(probe),
            last_error: self.last_error().map(str::to_owned),
            walked_at: self.last_walk.as_ref().map(RouteWalk::walked_at),
            percent_of_best,
            quick_probe: self.quick_probe().cloned(),
        }
    }

    /// The first phase the exit fails decides; `probe` is this exit's probe session, if any.
    pub(crate) fn phase(&self, probe: Option<&Probe>) -> RouteHealthState {
        if !self.allowed {
            return RouteHealthState::NotAllowed;
        }
        if !self.routable {
            return RouteHealthState::NoRoute;
        }
        match probe {
            Some(probe) => probe.phase(),
            None => RouteHealthState::Routable,
        }
    }

    pub(crate) fn walk(&self) -> Option<&RouteWalk> {
        self.last_walk.as_ref()
    }

    /// The weaker leg decides, since a session needs both; None unless routable with paths.
    fn path_value(&self) -> Option<f64> {
        if !self.is_routable() {
            return None;
        }
        match self.last_walk {
            Some(RouteWalk::Paths {
                ref forward, ref back, ..
            }) => Some(forward.best_value.min(back.best_value)),
            _ => None,
        }
    }

    pub(crate) fn quick_probe(&self) -> Option<&QuickProbeState> {
        self.quick_probe.as_ref()
    }

    pub(crate) fn is_quick_probing(&self) -> bool {
        matches!(self.quick_probe, Some(QuickProbeState::Checking { .. }))
    }

    /// Claims the exit for one quick probe; false while another is still running against it.
    pub(crate) fn start_quick_probe(&mut self, now: SystemTime) -> bool {
        if self.is_quick_probing() {
            return false;
        }
        // A re-check must not blank the exit it refreshes; `checked_at` still says how stale it is.
        let last = match self.quick_probe.take() {
            Some(QuickProbeState::Checked(check)) => Some(check),
            _ => None,
        };
        self.quick_probe = Some(QuickProbeState::Checking { since: now, last });
        true
    }

    pub(crate) fn apply_quick_probe(&mut self, outcome: &Result<QuickProbeOutcome, String>, now: SystemTime) {
        self.quick_probe = Some(match outcome {
            Ok(found) => QuickProbeState::Checked(QuickProbeCheck {
                checked_at: now,
                versions: found.versions.clone(),
                api_version: found.api_version,
                load: found.health.clone(),
                status_rtt: found.status_rtt,
            }),
            Err(error) => QuickProbeState::Failed {
                checked_at: now,
                error: error.clone(),
            },
        });
    }

    /// An ended live probe's checks become the exit's quick-probe result; an in-flight quick check keeps them as its `last`.
    pub(crate) fn keep_probe_check(&mut self, check: QuickProbeCheck) {
        self.quick_probe = Some(match self.quick_probe.take() {
            Some(QuickProbeState::Checking { since, .. }) => QuickProbeState::Checking {
                since,
                last: Some(check),
            },
            _ => QuickProbeState::Checked(check),
        });
    }

    pub(crate) fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    pub(crate) fn is_allowed(&self) -> bool {
        self.allowed
    }

    /// Allowed and walked to a path; what every probe kind needs.
    pub(crate) fn is_routable(&self) -> bool {
        self.allowed && self.routable
    }

    /// Record what the walk found. Returns true iff the route just became routable.
    pub(crate) fn apply_walk(&mut self, walk: RouteWalk) -> bool {
        let routable = matches!(walk, RouteWalk::Paths { .. });
        self.last_walk = Some(walk);
        self.last_error = None;
        self.set_routable(routable)
    }

    /// Apply a graph walk result. Returns true iff the route just became routable.
    pub(crate) fn set_routable(&mut self, routable: bool) -> bool {
        if !self.allowed || self.routable == routable {
            return false;
        }
        tracing::debug!(destination = %self.key, routable, "routability changed");
        self.routable = routable;
        routable
    }

    /// Surface a transient Core-side failure in the CLI.
    pub(crate) fn with_error(&mut self, err: String) {
        self.last_error = Some(err);
    }
}

/// Share of the best exit's value: path values multiply over edges, so a shared first link cancels out.
pub(crate) fn percents_of_best<'a>(healths: impl IntoIterator<Item = &'a RouteHealth>) -> HashMap<ExitKey, u8> {
    let values = healths
        .into_iter()
        .filter_map(|health| health.path_value().map(|value| (health.key, value)))
        .collect::<Vec<_>>();
    let best = values.iter().map(|(_, value)| *value).fold(0.0, f64::max);
    if best <= 0.0 {
        return HashMap::new();
    }
    values
        .into_iter()
        .map(|(key, value)| (key, (value / best * 100.0).round() as u8))
        .collect()
}

fn is_allowed(routing: &HopRouting, allow_insecure: bool, allow_experimental: bool) -> bool {
    let hops = routing.hop_count();
    let insecure_without_optin = hops == 0 && !allow_insecure;
    let experimental_without_optin = hops > 1 && !allow_experimental;
    !(insecure_without_optin || experimental_without_optin)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::destination::{Address, DestinationSource};
    use crate::probe::{ApiVersion, select_api_version};
    use std::time::Duration;

    fn destination(hops: usize) -> Destination {
        Destination::new(
            "test".to_string(),
            Address::from([1u8; 20]),
            HopRouting::try_from(hops).unwrap(),
            Default::default(),
            "172.30.0.1:8000".parse().unwrap(),
            "172.30.0.1:51820".parse().unwrap(),
            DestinationSource::Configured,
        )
    }

    fn outcome(offered: &[&str]) -> QuickProbeOutcome {
        let versions = crate::probe::ExitVersions {
            api: offered.iter().map(|v| v.parse().expect("api label")).collect(),
            server: None,
        };
        QuickProbeOutcome {
            api_version: select_api_version(&versions.api),
            versions,
            health: crate::probe::Health {
                slots: crate::probe::Slots {
                    total: 10,
                    available: 9,
                    connected: 1,
                },
                load_avg: crate::probe::LoadAvg {
                    one: 0.1,
                    five: 0.1,
                    fifteen: 0.1,
                    nproc: 4,
                },
            },
            status_rtt: Duration::from_millis(120),
        }
    }

    fn leg(value: f64, relay: u8) -> Leg {
        Leg {
            count: 2,
            distinct_first_relays: 2,
            best_relays: vec![gnosis_vpn_ipc::Address::new([relay; 20])],
            best_value: value,
            best_latency_ms: Some(80),
            best_ack_rate: Some(0.99),
            best_probe_success_rate: Some(0.95),
            best_fundable_tickets: Some(1_000),
        }
    }

    fn paths(walked_at: SystemTime, forward: f64, back: f64) -> RouteWalk {
        RouteWalk::Paths {
            walked_at,
            forward: Box::new(Leg {
                count: 3,
                ..leg(forward, 2)
            }),
            back: Box::new(leg(back, 3)),
            exit_channels: ExitChannels {
                open: 4,
                stake: gnosis_vpn_ipc::Balance::zero(),
            },
        }
    }

    fn walk_with_paths(now: SystemTime) -> RouteWalk {
        paths(now, 0.75, 0.5)
    }

    fn no_path(forward_count: u32, return_count: u32) -> RouteWalk {
        RouteWalk::NoPath {
            walked_at: SystemTime::now(),
            forward_count,
            return_count,
        }
    }

    fn phase(rh: &RouteHealth) -> RouteHealthState {
        rh.phase(None)
    }

    #[test]
    fn zero_hop_without_allow_insecure_is_not_allowed() {
        assert_eq!(
            phase(&RouteHealth::new(&destination(0), false, false)),
            RouteHealthState::NotAllowed
        );
    }

    #[test]
    fn zero_hop_with_allow_insecure_starts_without_a_route() {
        assert_eq!(
            phase(&RouteHealth::new(&destination(0), true, false)),
            RouteHealthState::NoRoute
        );
    }

    #[test]
    fn one_hop_always_allowed() {
        assert_eq!(
            phase(&RouteHealth::new(&destination(1), false, false)),
            RouteHealthState::NoRoute
        );
    }

    #[test]
    fn multi_hop_needs_allow_experimental() {
        assert_eq!(
            phase(&RouteHealth::new(&destination(2), false, false)),
            RouteHealthState::NotAllowed
        );
        assert_eq!(
            phase(&RouteHealth::new(&destination(2), false, true)),
            RouteHealthState::NoRoute
        );
    }

    #[test]
    fn set_routable_reports_only_the_transition_to_routable() {
        let mut rh = RouteHealth::new(&destination(1), false, false);
        assert!(rh.set_routable(true));
        assert!(!rh.set_routable(true), "already routable");
        assert!(
            !rh.set_routable(false),
            "losing the route is not a transition to routable"
        );
        assert_eq!(phase(&rh), RouteHealthState::NoRoute);
    }

    #[test]
    fn apply_walk_reports_routable_only_when_the_walk_found_paths() {
        let now = SystemTime::now();
        let mut rh = RouteHealth::new(&destination(1), false, false);
        rh.with_error("graph walk failed".to_string());

        assert!(rh.apply_walk(walk_with_paths(now)));
        assert_eq!(phase(&rh), RouteHealthState::Routable);
        assert!(rh.last_error().is_none(), "a walk that ran clears the previous failure");
        assert!(matches!(rh.walk(), Some(RouteWalk::Paths { forward, .. }) if forward.count == 3));

        assert!(!rh.apply_walk(no_path(0, 0)));
        assert_eq!(phase(&rh), RouteHealthState::NoRoute);

        assert!(!rh.apply_walk(RouteWalk::NotAnnounced { walked_at: now }));
        assert_eq!(phase(&rh), RouteHealthState::NoRoute);
        assert!(matches!(rh.walk(), Some(RouteWalk::NotAnnounced { .. })));
    }

    #[test]
    fn a_missing_return_path_leaves_no_route() {
        let mut rh = RouteHealth::new(&destination(1), false, false);
        assert!(rh.apply_walk(walk_with_paths(SystemTime::now())));
        assert!(!rh.apply_walk(no_path(3, 0)));
        assert_eq!(phase(&rh), RouteHealthState::NoRoute);
    }

    #[test]
    fn a_walk_never_lifts_not_allowed() {
        let mut rh = RouteHealth::new(&destination(0), false, false);
        assert!(!rh.apply_walk(walk_with_paths(SystemTime::now())));
        assert_eq!(phase(&rh), RouteHealthState::NotAllowed);
        assert!(rh.walk().is_some(), "the walk still gets recorded");
        assert!(!rh.is_routable());
    }

    #[test]
    fn a_quick_check_moves_no_phase() {
        let now = SystemTime::now();
        let mut rh = RouteHealth::new(&destination(1), false, false);
        rh.set_routable(true);
        rh.apply_quick_probe(&Ok(outcome(&["v99"])), now);
        assert_eq!(phase(&rh), RouteHealthState::Routable);
        rh.apply_quick_probe(&Err("boom".to_string()), now);
        assert_eq!(phase(&rh), RouteHealthState::Routable);
    }

    #[test]
    fn quick_probe_is_claimed_once_until_it_reports() {
        let now = SystemTime::now();
        let mut rh = RouteHealth::new(&destination(1), false, false);
        assert!(rh.quick_probe().is_none());
        assert!(!rh.is_quick_probing());
        assert!(rh.start_quick_probe(now));
        assert!(!rh.start_quick_probe(now), "still checking");
        assert!(rh.is_quick_probing());
        assert!(matches!(
            rh.quick_probe(),
            Some(QuickProbeState::Checking { last: None, .. })
        ));

        rh.apply_quick_probe(&Err("boom".to_string()), now);
        assert!(!rh.is_quick_probing(), "a failed check is no longer in flight");
        assert!(matches!(rh.quick_probe(), Some(QuickProbeState::Failed { error, .. }) if error == "boom"));
        assert!(rh.start_quick_probe(now), "a finished check can be redone");
        assert!(
            matches!(rh.quick_probe(), Some(QuickProbeState::Checking { last: None, .. })),
            "a failed check leaves nothing to carry forward"
        );

        rh.apply_quick_probe(&Ok(outcome(&["v1"])), now);
        assert!(!rh.is_quick_probing(), "a successful check is no longer in flight");
        assert!(
            matches!(rh.quick_probe(), Some(QuickProbeState::Checked(check)) if check.api_version == Some(ApiVersion::new(1)))
        );
    }

    #[test]
    fn a_re_check_keeps_what_the_last_one_measured() {
        let now = SystemTime::now();
        let mut rh = RouteHealth::new(&destination(1), false, false);
        rh.apply_quick_probe(&Ok(outcome(&["v1"])), now);

        assert!(rh.start_quick_probe(now));
        let Some(QuickProbeState::Checking { last: Some(last), .. }) = rh.quick_probe() else {
            panic!("a re-check must carry the previous result");
        };
        assert_eq!(last.status_rtt, Duration::from_millis(120));
        assert_eq!(last.checked_at, now);
        assert_eq!(last.load.slots.available, 9);
    }

    fn probe_check(at: SystemTime) -> QuickProbeCheck {
        let found = outcome(&["v1"]);
        QuickProbeCheck {
            checked_at: at,
            versions: found.versions,
            api_version: found.api_version,
            load: found.health,
            status_rtt: Duration::from_millis(50),
        }
    }

    #[test]
    fn an_ended_probes_check_replaces_the_quick_result() {
        let now = SystemTime::now();
        let mut rh = RouteHealth::new(&destination(1), false, false);
        rh.apply_quick_probe(&Err("boom".to_string()), now);

        rh.keep_probe_check(probe_check(now));

        assert!(
            matches!(rh.quick_probe(), Some(QuickProbeState::Checked(check)) if check.status_rtt == Duration::from_millis(50))
        );
    }

    #[test]
    fn an_ended_probes_check_leaves_an_in_flight_quick_check_running() {
        let now = SystemTime::now();
        let mut rh = RouteHealth::new(&destination(1), false, false);
        assert!(rh.start_quick_probe(now));

        rh.keep_probe_check(probe_check(now));

        assert!(rh.is_quick_probing(), "the quick check still owns the exit");
        assert!(
            matches!(rh.quick_probe(), Some(QuickProbeState::Checking { last: Some(check), .. }) if check.status_rtt == Duration::from_millis(50))
        );
    }

    // The tag flattens into the check only because it is a newtype variant over a struct.
    #[test]
    fn a_checked_quick_probe_round_trips_internally_tagged() {
        let mut rh = RouteHealth::new(&destination(1), false, false);
        rh.apply_quick_probe(&Ok(outcome(&["v1"])), SystemTime::now());

        let json = serde_json::to_string(rh.quick_probe().expect("a check was applied")).expect("serialize");
        assert!(json.contains(r#""type":"checked""#), "{json}");

        let back: QuickProbeState = serde_json::from_str(&json).expect("deserialize");
        assert!(matches!(back, QuickProbeState::Checked(check) if check.api_version == Some(ApiVersion::new(1))));
    }

    fn graded(values: &[(u8, f64, f64)]) -> HashMap<ExitKey, RouteHealth> {
        values
            .iter()
            .map(|(id, forward, back)| {
                let mut rh = RouteHealth::new(&destination(1), false, false);
                rh.key.address = Address::from([*id; 20]);
                rh.apply_walk(paths(SystemTime::now(), *forward, *back));
                (rh.key, rh)
            })
            .collect()
    }

    fn percent_of(healths: &HashMap<ExitKey, RouteHealth>, id: u8) -> Option<u8> {
        let key = healths.keys().find(|key| key.address == Address::from([id; 20]))?;
        percents_of_best(healths.values()).get(key).copied()
    }

    #[test]
    fn the_top_exit_is_100_however_weak_the_network() {
        let healths = graded(&[(1, 0.05, 0.05), (2, 0.04, 0.9)]);
        assert_eq!(percent_of(&healths, 1), Some(100));
        assert_eq!(percent_of(&healths, 2), Some(80), "the weaker leg decides");
    }

    #[test]
    fn percents_are_shares_of_the_best_value() {
        let healths = graded(&[(1, 0.8, 0.9), (2, 0.6, 1.0), (3, 0.004, 1.0)]);
        assert_eq!(percent_of(&healths, 1), Some(100));
        assert_eq!(percent_of(&healths, 2), Some(75));
        assert_eq!(percent_of(&healths, 3), Some(1));
    }

    #[test]
    fn a_shared_link_moving_changes_no_percent() {
        let values = [(1, 0.9, 0.8), (2, 0.6, 0.7), (3, 0.35, 0.9), (4, 0.1, 0.5)];
        let before = graded(&values);
        let scaled = values.map(|(id, forward, back)| (id, forward * 0.3, back * 0.3));
        let after = graded(&scaled);
        for id in 1..=4 {
            assert_eq!(percent_of(&before, id), percent_of(&after, id), "exit {id}");
        }
    }

    #[test]
    fn exits_without_paths_get_no_percent() {
        let mut healths = graded(&[(1, 0.8, 0.8)]);
        let mut no_route = RouteHealth::new(&destination(1), false, false);
        no_route.key.address = Address::from([2u8; 20]);
        no_route.apply_walk(no_path(3, 0));
        healths.insert(no_route.key, no_route);
        let mut unwalked = RouteHealth::new(&destination(1), false, false);
        unwalked.key.address = Address::from([3u8; 20]);
        healths.insert(unwalked.key, unwalked);

        assert_eq!(percent_of(&healths, 1), Some(100));
        assert_eq!(percent_of(&healths, 2), None);
        assert_eq!(percent_of(&healths, 3), None);
    }

    #[test]
    fn a_not_allowed_exit_neither_gets_a_percent_nor_sets_the_best() {
        let mut healths = graded(&[(1, 0.5, 0.5)]);
        let mut not_allowed = RouteHealth::new(&destination(0), false, false);
        not_allowed.key.address = Address::from([2u8; 20]);
        not_allowed.apply_walk(walk_with_paths(SystemTime::now()));
        healths.insert(not_allowed.key, not_allowed);

        assert_eq!(percent_of(&healths, 1), Some(100));
        assert_eq!(percent_of(&healths, 2), None);
    }
}
