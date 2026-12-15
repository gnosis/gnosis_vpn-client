//! One weighted score per exit on absolute curves, so exits compare whether or not their optional data exists.
use std::time::{Duration, SystemTime};

use gnosis_vpn_ipc::{ExitQuality, QualityComponents, QuickProbeCheck, QuickProbeState};
use serde::{Deserialize, Serialize};

use crate::connection::destination::ExitKey;
use crate::recent_exits::SessionSummary;

const MIB: f64 = 1024.0 * 1024.0;

/// Maps one input linearly onto 0–1; `zero_at` above `full_at` means lower is better.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Curve {
    pub weight: f64,
    pub zero_at: f64,
    pub full_at: f64,
    /// Counted in place of a missing input, so an unmeasured exit neither wins nor loses by default.
    pub missing: f64,
}

impl Curve {
    const fn new(weight: f64, zero_at: f64, full_at: f64, missing: f64) -> Self {
        Self {
            weight,
            zero_at,
            full_at,
            missing,
        }
    }

    fn value(&self, input: f64) -> f64 {
        ((input - self.zero_at) / (self.full_at - self.zero_at)).clamp(0.0, 1.0)
    }
}

/// Defaults come from the GNO-1610 calibration rounds; a weight of 0 keeps an input in the logs only.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExitQualityConfig {
    pub path_value: Curve,
    pub status_rtt_ms: Curve,
    pub last_session_mib_per_sec: Curve,
    pub free_slots_share: Curve,
    pub load_per_core: Curve,
    pub exit_channels: Curve,
    pub last_session_stall_secs: Curve,
    /// Older quick-probe inputs count as missing.
    pub quick_probe_max_age: Duration,
    /// Older last-session inputs count as missing.
    pub last_session_max_age: Duration,
}

impl Default for ExitQualityConfig {
    fn default() -> Self {
        Self {
            path_value: Curve::new(0.36, 0.1, 0.5, 0.0),
            status_rtt_ms: Curve::new(0.24, 300.0, 150.0, 0.25),
            last_session_mib_per_sec: Curve::new(0.40, 0.5, 1.1, 0.75),
            free_slots_share: Curve::new(0.0, 0.0, 0.5, 0.5),
            load_per_core: Curve::new(0.0, 1.0, 0.25, 0.5),
            exit_channels: Curve::new(0.0, 5.0, 10.0, 0.5),
            last_session_stall_secs: Curve::new(0.0, 30.0, 0.0, 0.5),
            quick_probe_max_age: Duration::from_secs(5 * 60),
            last_session_max_age: Duration::from_secs(7 * 24 * 60 * 60),
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum ConfigError {
    #[error("exit_quality.{curve}: weight must be a finite number of at least 0")]
    InvalidWeight { curve: &'static str },
    #[error("exit_quality.{curve}: zero_at and full_at must differ")]
    FlatCurve { curve: &'static str },
    #[error("exit_quality.{curve}: missing must lie between 0 and 1")]
    InvalidMissing { curve: &'static str },
    #[error("exit_quality: at least one weight must be above 0")]
    NoWeight,
}

impl ExitQualityConfig {
    pub fn curves(&self) -> [(&'static str, &Curve); 7] {
        [
            ("path_value", &self.path_value),
            ("status_rtt_ms", &self.status_rtt_ms),
            ("last_session_mib_per_sec", &self.last_session_mib_per_sec),
            ("free_slots_share", &self.free_slots_share),
            ("load_per_core", &self.load_per_core),
            ("exit_channels", &self.exit_channels),
            ("last_session_stall_secs", &self.last_session_stall_secs),
        ]
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        for (curve, c) in self.curves() {
            let is_weight_valid = c.weight.is_finite() && c.weight >= 0.0;
            if !is_weight_valid {
                return Err(ConfigError::InvalidWeight { curve });
            }
            let is_flat = !(c.full_at - c.zero_at).is_normal();
            if is_flat {
                return Err(ConfigError::FlatCurve { curve });
            }
            if !(0.0..=1.0).contains(&c.missing) {
                return Err(ConfigError::InvalidMissing { curve });
            }
        }
        let total: f64 = self.curves().iter().map(|(_, c)| c.weight).sum();
        if total <= 0.0 {
            return Err(ConfigError::NoWeight);
        }
        Ok(())
    }

    /// One line per start, so every later score in a log can be traced to these numbers.
    pub fn log(&self) {
        let curves: Vec<String> = self
            .curves()
            .iter()
            .map(|(name, c)| {
                format!(
                    "{name}(w={} zero={} full={} missing={})",
                    c.weight, c.zero_at, c.full_at, c.missing
                )
            })
            .collect();
        tracing::info!(
            curves = %curves.join(" "),
            quick_probe_max_age = ?self.quick_probe_max_age,
            last_session_max_age = ?self.last_session_max_age,
            "exit quality config"
        );
    }
}

/// The raw inputs after staleness: None is missing.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct QualityInputs {
    pub path_value: f64,
    pub status_rtt_ms: Option<f64>,
    pub free_slots_share: Option<f64>,
    pub load_per_core: Option<f64>,
    pub exit_channels: Option<u32>,
    pub last_session_mib_per_sec: Option<f64>,
    pub last_session_stall_secs: Option<u32>,
    pub last_session_age: Option<Duration>,
}

impl QualityInputs {
    pub(crate) fn gather(
        config: &ExitQualityConfig,
        path_value: f64,
        exit_channels: Option<u32>,
        quick_probe: Option<&QuickProbeState>,
        last_session: Option<&SessionSummary>,
        now: SystemTime,
    ) -> Self {
        let age_of = |at: SystemTime| now.duration_since(at).unwrap_or(Duration::ZERO);
        let check = latest_check(quick_probe).filter(|c| age_of(c.checked_at) <= config.quick_probe_max_age);
        let session = last_session.filter(|s| age_of(s.ended_at) <= config.last_session_max_age);
        Self {
            path_value,
            status_rtt_ms: check.map(|c| c.status_rtt.as_secs_f64() * 1000.0),
            free_slots_share: check.and_then(|c| {
                let slots = &c.load.slots;
                (slots.total > 0).then(|| f64::from(slots.available) / f64::from(slots.total))
            }),
            load_per_core: check.and_then(|c| {
                let load = &c.load.load_avg;
                (load.nproc > 0).then(|| f64::from(load.one) / f64::from(load.nproc))
            }),
            exit_channels,
            last_session_mib_per_sec: session.map(|s| s.busy_rx_bytes_per_sec as f64 / MIB),
            last_session_stall_secs: session.map(|s| s.stall_secs),
            last_session_age: session.map(|s| age_of(s.ended_at)),
        }
    }
}

/// A running re-check still carries the result it refreshes.
fn latest_check(state: Option<&QuickProbeState>) -> Option<&QuickProbeCheck> {
    match state? {
        QuickProbeState::Checked(check) => Some(check),
        QuickProbeState::Checking { last, .. } => last.as_ref(),
        QuickProbeState::Failed { .. } => None,
    }
}

pub(crate) fn score(config: &ExitQualityConfig, inputs: &QualityInputs) -> ExitQuality {
    let curve_inputs: [(&Curve, Option<f64>); 7] = [
        (&config.path_value, Some(inputs.path_value)),
        (&config.status_rtt_ms, inputs.status_rtt_ms),
        (&config.last_session_mib_per_sec, inputs.last_session_mib_per_sec),
        (&config.free_slots_share, inputs.free_slots_share),
        (&config.load_per_core, inputs.load_per_core),
        (&config.exit_channels, inputs.exit_channels.map(f64::from)),
        (
            &config.last_session_stall_secs,
            inputs.last_session_stall_secs.map(f64::from),
        ),
    ];
    let mut total = 0.0;
    let mut weighted = 0.0;
    let mut measured = 0.0;
    for (curve, input) in curve_inputs {
        total += curve.weight;
        weighted += curve.weight * input.map_or(curve.missing, |i| curve.value(i));
        if input.is_some() {
            measured += curve.weight;
        }
    }
    let percent = |share: f64| (share * 100.0).round() as u8;
    let component = |curve: &Curve, input: Option<f64>| input.map(|i| percent(curve.value(i)));
    ExitQuality {
        score: percent(weighted / total),
        confidence: percent(measured / total),
        components: QualityComponents {
            path: percent(config.path_value.value(inputs.path_value)),
            status_rtt: component(&config.status_rtt_ms, inputs.status_rtt_ms),
            last_session: component(&config.last_session_mib_per_sec, inputs.last_session_mib_per_sec),
        },
    }
}

/// Inputs and result in one line, so a field log shows how a score came about.
pub(crate) fn log_changed(exit: &ExitKey, inputs: &QualityInputs, quality: &ExitQuality) {
    tracing::debug!(
        %exit,
        score = quality.score,
        confidence = quality.confidence,
        path_value = inputs.path_value,
        status_rtt_ms = ?inputs.status_rtt_ms,
        last_session_mib_per_sec = ?inputs.last_session_mib_per_sec,
        last_session_age = ?inputs.last_session_age,
        last_session_stall_secs = ?inputs.last_session_stall_secs,
        free_slots_share = ?inputs.free_slots_share,
        load_per_core = ?inputs.load_per_core,
        exit_channels = ?inputs.exit_channels,
        "exit quality changed"
    );
}

/// Joined with the later "session summary recorded" line, this is one calibration row: inputs at connect, outcome at the end.
pub(crate) fn log_at_connect(
    exit: &ExitKey,
    inputs: &QualityInputs,
    quality: &ExitQuality,
    rank: usize,
    scored: usize,
    best_other: Option<u8>,
) {
    tracing::info!(
        %exit,
        score = quality.score,
        confidence = quality.confidence,
        rank,
        scored,
        best_other = ?best_other,
        path_value = inputs.path_value,
        status_rtt_ms = ?inputs.status_rtt_ms,
        last_session_mib_per_sec = ?inputs.last_session_mib_per_sec,
        last_session_age = ?inputs.last_session_age,
        last_session_stall_secs = ?inputs.last_session_stall_secs,
        free_slots_share = ?inputs.free_slots_share,
        load_per_core = ?inputs.load_per_core,
        exit_channels = ?inputs.exit_channels,
        "exit quality at connect"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn walk_only(path_value: f64) -> QualityInputs {
        QualityInputs {
            path_value,
            ..QualityInputs::default()
        }
    }

    #[test]
    fn curves_ramp_both_ways_and_clamp() {
        let config = ExitQualityConfig::default();
        assert!((config.path_value.value(0.3) - 0.5).abs() < 1e-9);
        assert_eq!(config.path_value.value(0.9), 1.0);
        assert_eq!(config.status_rtt_ms.value(225.0), 0.5);
        assert_eq!(config.status_rtt_ms.value(100.0), 1.0);
        assert_eq!(config.status_rtt_ms.value(400.0), 0.0);
    }

    #[test]
    fn missing_inputs_count_as_their_prior() {
        let config = ExitQualityConfig::default();
        let quality = score(&config, &walk_only(0.5));
        // 0.36 * 1.0 + 0.24 * 0.25 + 0.40 * 0.75
        assert_eq!(quality.score, 72);
        assert_eq!(quality.confidence, 36);
        assert_eq!(quality.components.status_rtt, None);
    }

    #[test]
    fn a_fully_measured_exit_scores_on_its_inputs_alone() {
        let config = ExitQualityConfig::default();
        let inputs = QualityInputs {
            status_rtt_ms: Some(150.0),
            last_session_mib_per_sec: Some(0.5),
            ..walk_only(0.5)
        };
        let quality = score(&config, &inputs);
        assert_eq!(quality.score, 60);
        assert_eq!(quality.confidence, 100);
        assert_eq!(quality.components.last_session, Some(0));
    }

    #[test]
    fn a_weight_of_zero_changes_no_score() {
        let config = ExitQualityConfig::default();
        let with_channels = QualityInputs {
            exit_channels: Some(1),
            load_per_core: Some(4.0),
            ..walk_only(0.3)
        };
        assert_eq!(score(&config, &with_channels), score(&config, &walk_only(0.3)));
    }

    #[test]
    fn stale_quick_probe_and_session_count_as_missing() {
        let config = ExitQualityConfig::default();
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(30 * 24 * 60 * 60);
        let session = SessionSummary {
            ended_at: now - Duration::from_secs(8 * 24 * 60 * 60),
            busy_rx_bytes_per_sec: 1 << 20,
            stall_secs: 0,
        };
        let inputs = QualityInputs::gather(&config, 0.5, Some(9), None, Some(&session), now);
        assert_eq!(inputs.last_session_mib_per_sec, None);
        assert_eq!(inputs.exit_channels, Some(9));
        let fresh = SessionSummary {
            ended_at: now - Duration::from_secs(60),
            ..session
        };
        let inputs = QualityInputs::gather(&config, 0.5, None, None, Some(&fresh), now);
        assert_eq!(inputs.last_session_mib_per_sec, Some(1.0));
    }

    #[test]
    fn validation_rejects_unusable_numbers() {
        let mut config = ExitQualityConfig::default();
        assert_eq!(config.validate(), Ok(()));
        config.status_rtt_ms.full_at = config.status_rtt_ms.zero_at;
        assert_eq!(
            config.validate(),
            Err(ConfigError::FlatCurve { curve: "status_rtt_ms" })
        );
        let mut config = ExitQualityConfig::default();
        config.last_session_mib_per_sec.missing = 1.5;
        assert!(matches!(config.validate(), Err(ConfigError::InvalidMissing { .. })));
        let mut config = ExitQualityConfig::default();
        for curve in [
            &mut config.path_value,
            &mut config.status_rtt_ms,
            &mut config.last_session_mib_per_sec,
        ] {
            curve.weight = 0.0;
        }
        assert_eq!(config.validate(), Err(ConfigError::NoWeight));
    }
}
