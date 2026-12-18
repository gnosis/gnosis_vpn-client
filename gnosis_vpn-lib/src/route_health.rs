//! Per-destination routability from Core's graph walks; exit health lives in [`crate::probe`].
use std::time::SystemTime;

pub use gnosis_vpn_ipc::{ExitQuality, QuickProbeCheck, QuickProbeState, RouteHealthState, RouteHealthView};

use crate::connection::destination::{Destination, ExitKey, HopRouting};
use crate::exit_quality::{ExitQualityConfig, QualityInputs};
use crate::probe::{OurSlot, Probe, QuickProbeOutcome, free_slots};
use crate::recent_exits::SessionSummary;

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
        count: u32,
        /// 1 means a single point of failure; 0 only on a direct route.
        distinct_first_relays: u32,
        /// Relays of the best-valued path, in path order.
        best_relays: Vec<gnosis_vpn_ipc::Address>,
        /// In (0.0, 1.0]; higher is better.
        best_value: f64,
        return_count: u32,
        return_best_relays: Vec<gnosis_vpn_ipc::Address>,
        return_best_value: f64,
    },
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
    quick_probing_since: Option<SystemTime>,
    /// From the last quick probe that read it, with the read time, so it goes stale like the check.
    exit_channels: Option<(u32, SystemTime)>,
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
            quick_probing_since: None,
            exit_channels: None,
        }
    }

    pub(crate) fn view(
        &self,
        probe: Option<&Probe>,
        our_slot: OurSlot,
        quality: Option<ExitQuality>,
    ) -> RouteHealthView {
        let state = self.phase(probe, our_slot);
        RouteHealthView {
            quality: quality.filter(|_| state.has_quality()),
            state,
            last_error: self.last_error().map(str::to_owned),
            walked_at: self.last_walk.as_ref().map(RouteWalk::walked_at),
            quick_probe: self.quick_probe().cloned(),
            quick_probing_since: self.quick_probing_since,
        }
    }

    /// None without a walked path, which every score starts from.
    pub(crate) fn quality_inputs(
        &self,
        config: &ExitQualityConfig,
        probe: Option<&Probe>,
        our_slot: OurSlot,
        last_session: Option<&SessionSummary>,
        now: SystemTime,
    ) -> Option<QualityInputs> {
        let path_value = self.path_value()?;
        // A running live probe is newer than any kept check, since quick checks are refused while it runs.
        let live = probe.and_then(Probe::last_check);
        let kept = match &self.quick_probe {
            Some(QuickProbeState::Checked(check)) => Some(check),
            _ => None,
        };
        let check = live.as_ref().or(kept);
        Some(QualityInputs::gather(
            config,
            path_value,
            self.exit_channels,
            check,
            our_slot,
            last_session,
            now,
        ))
    }

    /// The first phase the exit fails decides; `probe` is this exit's probe session, if any.
    pub(crate) fn phase(&self, probe: Option<&Probe>, our_slot: OurSlot) -> RouteHealthState {
        if !self.allowed {
            return RouteHealthState::NotAllowed;
        }
        if !self.routable {
            return RouteHealthState::NoRoute;
        }
        match probe {
            Some(probe) => probe.phase(our_slot),
            None => self.checked_phase(our_slot),
        }
    }

    /// Without a live probe the latest check stands until the next one, so a failed exit doesn't look unchecked.
    fn checked_phase(&self, our_slot: OurSlot) -> RouteHealthState {
        let check = match &self.quick_probe {
            Some(QuickProbeState::Failed { error, .. }) => {
                return RouteHealthState::CheckFailed { error: error.clone() };
            }
            Some(QuickProbeState::Checked(check)) => check,
            None => return RouteHealthState::Routable,
        };
        if check.api_version.is_none() {
            return RouteHealthState::Incompatible {
                offered: check.versions.api.clone(),
            };
        }
        if free_slots(&check.load.slots, our_slot) == 0 {
            return RouteHealthState::Full;
        }
        RouteHealthState::Routable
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
                best_value,
                return_best_value,
                ..
            }) => Some(best_value.min(return_best_value)),
            _ => None,
        }
    }

    pub(crate) fn quick_probe(&self) -> Option<&QuickProbeState> {
        self.quick_probe.as_ref()
    }

    pub(crate) fn is_quick_probing(&self) -> bool {
        self.quick_probing_since.is_some()
    }

    /// Claims the exit for one quick probe; false while another is still running against it.
    pub(crate) fn start_quick_probe(&mut self, now: SystemTime) -> bool {
        if self.is_quick_probing() {
            return false;
        }
        self.quick_probing_since = Some(now);
        true
    }

    pub(crate) fn apply_quick_probe(&mut self, outcome: &Result<QuickProbeOutcome, String>, now: SystemTime) {
        if let Ok(QuickProbeOutcome {
            exit_channels: Some(count),
            ..
        }) = outcome
        {
            self.exit_channels = Some((*count, now));
        }
        self.quick_probing_since = None;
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

    /// An ended live probe's failure stands like a failed quick check, until a running quick check reports.
    pub(crate) fn keep_probe_failure(&mut self, error: String, now: SystemTime) {
        self.quick_probe = Some(QuickProbeState::Failed { checked_at: now, error });
    }

    /// An ended live probe's checks become the exit's quick-probe result, until a running quick check reports.
    pub(crate) fn keep_probe_check(&mut self, check: QuickProbeCheck) {
        self.quick_probe = Some(QuickProbeState::Checked(check));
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
            exit_channels: Some(7),
        }
    }

    fn walk_with_paths(now: SystemTime) -> RouteWalk {
        RouteWalk::Paths {
            walked_at: now,
            count: 3,
            distinct_first_relays: 2,
            best_relays: vec![gnosis_vpn_ipc::Address::new([2u8; 20])],
            best_value: 0.75,
            return_count: 2,
            return_best_relays: vec![gnosis_vpn_ipc::Address::new([3u8; 20])],
            return_best_value: 0.5,
        }
    }

    fn no_path(forward_count: u32, return_count: u32) -> RouteWalk {
        RouteWalk::NoPath {
            walked_at: SystemTime::now(),
            forward_count,
            return_count,
        }
    }

    fn phase(rh: &RouteHealth) -> RouteHealthState {
        rh.phase(None, OurSlot::NotHeld)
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
        assert!(matches!(rh.walk(), Some(RouteWalk::Paths { count: 3, .. })));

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
    fn the_latest_check_sets_the_phase_until_the_next_one() {
        let now = SystemTime::now();
        let mut rh = RouteHealth::new(&destination(1), false, false);
        rh.set_routable(true);
        rh.apply_quick_probe(&Err("boom".to_string()), now);
        assert_eq!(
            phase(&rh),
            RouteHealthState::CheckFailed {
                error: "boom".to_string()
            }
        );
        assert!(rh.start_quick_probe(now));
        assert_eq!(
            phase(&rh),
            RouteHealthState::CheckFailed {
                error: "boom".to_string()
            },
            "a re-check keeps the failure until it reports"
        );
        rh.apply_quick_probe(&Ok(outcome(&["v99"])), now);
        assert!(matches!(phase(&rh), RouteHealthState::Incompatible { .. }));
        let mut full = outcome(&["v1"]);
        full.health.slots.available = 0;
        rh.apply_quick_probe(&Ok(full), now);
        assert_eq!(phase(&rh), RouteHealthState::Full);
        rh.apply_quick_probe(&Ok(outcome(&["v1"])), now);
        assert_eq!(phase(&rh), RouteHealthState::Routable);
    }

    #[test]
    fn a_stopped_probe_s_failure_stands_until_a_running_quick_check_reports() {
        let now = SystemTime::now();
        let mut rh = RouteHealth::new(&destination(1), false, false);
        rh.set_routable(true);
        assert!(rh.start_quick_probe(now));
        rh.keep_probe_failure("dead".to_string(), now);
        assert!(matches!(phase(&rh), RouteHealthState::CheckFailed { .. }));
        rh.apply_quick_probe(&Ok(outcome(&["v1"])), now);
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
        assert!(rh.quick_probe().is_none(), "nothing reported yet");

        rh.apply_quick_probe(&Err("boom".to_string()), now);
        assert!(!rh.is_quick_probing(), "a failed check is no longer in flight");
        assert!(matches!(rh.quick_probe(), Some(QuickProbeState::Failed { error, .. }) if error == "boom"));
        assert!(rh.start_quick_probe(now), "a finished check can be redone");
        assert!(
            matches!(rh.quick_probe(), Some(QuickProbeState::Failed { .. })),
            "a re-check keeps the failure it refreshes"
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
        let Some(QuickProbeState::Checked(last)) = rh.quick_probe() else {
            panic!("a re-check must keep the previous result");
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
            matches!(rh.quick_probe(), Some(QuickProbeState::Checked(check)) if check.status_rtt == Duration::from_millis(50))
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

    fn inputs(rh: &RouteHealth, now: SystemTime) -> Option<QualityInputs> {
        rh.quality_inputs(&ExitQualityConfig::default(), None, OurSlot::NotHeld, None, now)
    }

    #[test]
    fn the_weaker_leg_sets_the_path_value_and_the_quick_probe_brings_the_exit_channels() {
        let now = SystemTime::now();
        let mut rh = RouteHealth::new(&destination(1), false, false);
        rh.apply_walk(walk_with_paths(now));
        let found = inputs(&rh, now).expect("a walked path");
        assert_eq!(found.path_value, 0.5);
        assert_eq!(found.exit_channels, None);
        rh.apply_quick_probe(&Ok(outcome(&["v1"])), now);
        rh.apply_quick_probe(&Err("boom".to_string()), now);
        assert_eq!(inputs(&rh, now).expect("a walked path").exit_channels, Some(7));
        let later = now + ExitQualityConfig::default().quick_probe_max_age + Duration::from_secs(1);
        assert_eq!(inputs(&rh, later).expect("a walked path").exit_channels, None, "stale");
    }

    #[test]
    fn a_quick_probe_feeds_the_score_until_it_is_stale() {
        let now = SystemTime::now();
        let mut rh = RouteHealth::new(&destination(1), false, false);
        rh.apply_walk(walk_with_paths(now));
        rh.apply_quick_probe(&Ok(outcome(&["v1"])), now);
        assert_eq!(inputs(&rh, now).expect("walked").status_rtt_ms, Some(120.0));
        assert_eq!(inputs(&rh, now).expect("walked").free_slots_share, Some(0.9));
        let later = now + ExitQualityConfig::default().quick_probe_max_age + Duration::from_secs(1);
        assert_eq!(inputs(&rh, later).expect("walked").status_rtt_ms, None);
    }

    #[test]
    fn a_slot_we_hold_counts_as_free() {
        let now = SystemTime::now();
        let mut rh = RouteHealth::new(&destination(1), false, false);
        rh.set_routable(true);
        rh.apply_walk(walk_with_paths(now));
        let mut last_slot_ours = outcome(&["v1"]);
        last_slot_ours.health.slots.available = 0;
        rh.apply_quick_probe(&Ok(last_slot_ours), now);
        assert_eq!(rh.phase(None, OurSlot::NotHeld), RouteHealthState::Full);
        assert_eq!(rh.phase(None, OurSlot::Held), RouteHealthState::Routable);
        let config = ExitQualityConfig::default();
        let held = rh
            .quality_inputs(&config, None, OurSlot::Held, None, now)
            .expect("walked");
        assert_eq!(held.free_slots_share, Some(0.1));
        let quality = crate::exit_quality::score(&config, &held);
        assert_eq!(
            rh.view(None, OurSlot::Held, Some(quality.clone())).quality,
            Some(quality)
        );
    }

    #[test]
    fn exits_without_a_path_have_no_inputs() {
        let mut rh = RouteHealth::new(&destination(1), false, false);
        assert_eq!(inputs(&rh, SystemTime::now()), None);
        rh.apply_walk(no_path(3, 0));
        assert_eq!(inputs(&rh, SystemTime::now()), None);
    }

    #[test]
    fn only_phases_that_can_connect_carry_a_quality() {
        let now = SystemTime::now();
        let mut not_allowed = RouteHealth::new(&destination(0), false, false);
        not_allowed.apply_walk(walk_with_paths(now));
        let quality = crate::exit_quality::score(&ExitQualityConfig::default(), &QualityInputs::default());
        assert_eq!(
            not_allowed.view(None, OurSlot::NotHeld, Some(quality.clone())).quality,
            None
        );
        let mut routable = RouteHealth::new(&destination(1), false, false);
        routable.apply_walk(walk_with_paths(now));
        assert_eq!(
            routable.view(None, OurSlot::NotHeld, Some(quality.clone())).quality,
            Some(quality)
        );
    }
}
