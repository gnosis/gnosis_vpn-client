//! One weighted score per exit on absolute curves; settled trade-offs are in `docs/exit-quality.md`.
use std::time::{Duration, SystemTime};

use gnosis_vpn_ipc::{ExitQuality, QualityInput, QualityInputKind, QuickProbeCheck};
use serde::{Deserialize, Serialize};

use crate::connection::destination::ExitKey;
use crate::probe::{OurSlot, free_slots};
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
    /// Older quick-probe inputs count as missing.
    pub quick_probe_max_age: Duration,
    /// A last-session input counts half after this long and fades toward its missing value, so a dead exit gets another chance.
    pub last_session_half_life: Duration,
}

impl Default for ExitQualityConfig {
    fn default() -> Self {
        Self {
            // Round 6: above 0.25 the path value no longer tells connectable exits apart.
            path_value: Curve::new(0.36, 0.0, 0.25, 0.0),
            // Round 6: full points from 175 ms; a ramp steeper than 75 ms adds jitter near the knee.
            status_rtt_ms: Curve::new(0.24, 250.0, 175.0, 0.25),
            // Only a near-dead session scores low: how an exit was used moves the stored rate by up to half.
            last_session_mib_per_sec: Curve::new(0.40, 0.1, 0.5, 0.75),
            free_slots_share: Curve::new(0.0, 0.0, 0.5, 0.5),
            load_per_core: Curve::new(0.0, 1.0, 0.25, 0.5),
            exit_channels: Curve::new(0.0, 5.0, 10.0, 0.5),
            quick_probe_max_age: Duration::from_secs(30 * 60),
            last_session_half_life: Duration::from_secs(48 * 60 * 60),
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
    #[error("exit_quality: the weights must add up to a finite number above 0")]
    InvalidTotalWeight,
    #[error("exit_quality.last_session_half_life must be above 0")]
    ZeroHalfLife,
}

/// The `[exit_quality]` key of each input's curve.
pub fn config_key(kind: QualityInputKind) -> &'static str {
    match kind {
        QualityInputKind::PathValue => "path_value",
        QualityInputKind::StatusRttMs => "status_rtt_ms",
        QualityInputKind::LastSessionMibPerSec => "last_session_mib_per_sec",
        QualityInputKind::FreeSlotsShare => "free_slots_share",
        QualityInputKind::LoadPerCore => "load_per_core",
        QualityInputKind::ExitChannels => "exit_channels",
    }
}

impl ExitQualityConfig {
    /// The one list of inputs; scoring, validation, logs and config keys all follow it.
    pub fn curves(&self) -> [(QualityInputKind, &Curve); 6] {
        [
            (QualityInputKind::PathValue, &self.path_value),
            (QualityInputKind::StatusRttMs, &self.status_rtt_ms),
            (QualityInputKind::LastSessionMibPerSec, &self.last_session_mib_per_sec),
            (QualityInputKind::FreeSlotsShare, &self.free_slots_share),
            (QualityInputKind::LoadPerCore, &self.load_per_core),
            (QualityInputKind::ExitChannels, &self.exit_channels),
        ]
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        for (kind, c) in self.curves() {
            let curve = config_key(kind);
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
        // Finite weights can still sum to infinity, and infinity over infinity scores 0.
        let is_usable_total = total.is_finite() && total > 0.0;
        if !is_usable_total {
            return Err(ConfigError::InvalidTotalWeight);
        }
        if self.last_session_half_life.is_zero() {
            return Err(ConfigError::ZeroHalfLife);
        }
        Ok(())
    }

    /// One line per start, so every later score in a log can be traced to these numbers.
    pub fn log(&self) {
        let curves: Vec<String> = self
            .curves()
            .iter()
            .map(|(kind, c)| {
                format!(
                    "{}(w={} zero={} full={} missing={})",
                    config_key(*kind),
                    c.weight,
                    c.zero_at,
                    c.full_at,
                    c.missing
                )
            })
            .collect();
        tracing::info!(
            curves = %curves.join(" "),
            quick_probe_max_age = ?self.quick_probe_max_age,
            last_session_half_life = ?self.last_session_half_life,
            "exit quality config"
        );
    }
}

/// The raw inputs after quick-probe staleness: None is missing.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct QualityInputs {
    pub path_value: f64,
    pub status_rtt_ms: Option<f64>,
    pub free_slots_share: Option<f64>,
    pub load_per_core: Option<f64>,
    pub exit_channels: Option<u32>,
    pub last_session_mib_per_sec: Option<f64>,
    pub last_session_age: Option<Duration>,
    pub last_session_ended_at: Option<SystemTime>,
}

impl QualityInputs {
    pub(crate) fn gather(
        config: &ExitQualityConfig,
        path_value: f64,
        exit_channels: Option<(u32, SystemTime)>,
        check: Option<&QuickProbeCheck>,
        our_slot: OurSlot,
        last_session: Option<&SessionSummary>,
        now: SystemTime,
    ) -> Self {
        let age_of = |at: SystemTime| now.duration_since(at).unwrap_or(Duration::ZERO);
        let is_fresh = |at: SystemTime| age_of(at) <= config.quick_probe_max_age;
        let check = check.filter(|c| is_fresh(c.checked_at));
        Self {
            path_value,
            status_rtt_ms: check.map(|c| c.status_rtt.as_secs_f64() * 1000.0),
            free_slots_share: check.and_then(|c| {
                let slots = &c.load.slots;
                (slots.total > 0).then(|| f64::from(free_slots(slots, our_slot)) / f64::from(slots.total))
            }),
            load_per_core: check.and_then(|c| {
                let load = &c.load.load_avg;
                (load.nproc > 0).then(|| f64::from(load.one) / f64::from(load.nproc))
            }),
            exit_channels: exit_channels
                .filter(|(_, read_at)| is_fresh(*read_at))
                .map(|(count, _)| count),
            last_session_mib_per_sec: last_session.map(|s| s.p90_rx_bytes_per_sec as f64 / MIB),
            last_session_age: last_session.map(|s| age_of(s.ended_at)),
            last_session_ended_at: last_session.map(|s| s.ended_at),
        }
    }

    fn value(&self, kind: QualityInputKind) -> Option<f64> {
        match kind {
            QualityInputKind::PathValue => Some(self.path_value),
            QualityInputKind::StatusRttMs => self.status_rtt_ms,
            QualityInputKind::LastSessionMibPerSec => self.last_session_mib_per_sec,
            QualityInputKind::FreeSlotsShare => self.free_slots_share,
            QualityInputKind::LoadPerCore => self.load_per_core,
            QualityInputKind::ExitChannels => self.exit_channels.map(f64::from),
        }
    }
}

pub(crate) fn score(config: &ExitQualityConfig, inputs: &QualityInputs) -> ExitQuality {
    let history = inputs.last_session_age.map_or(0.0, |age| {
        let half_lives = age.as_secs_f64() / config.last_session_half_life.as_secs_f64();
        0.5_f64.powf(half_lives)
    });
    let total: f64 = config.curves().iter().map(|(_, curve)| curve.weight).sum();
    let percent = |share: f64| (share * 100.0).round() as u8;
    let mut weighted = 0.0;
    let mut measured = 0.0;
    let mut shown = Vec::new();
    for (kind, curve) in config.curves() {
        let input = inputs.value(kind);
        // Only the last session fades; stale quick-probe inputs are already dropped as missing.
        let is_last_session = kind == QualityInputKind::LastSessionMibPerSec;
        let trusted = if is_last_session { history } else { 1.0 };
        let measured_value = input.map(|i| curve.value(i));
        let value = match measured_value {
            Some(v) => curve.missing + trusted * (v - curve.missing),
            None => curve.missing,
        };
        weighted += curve.weight * value;
        if measured_value.is_some() {
            measured += curve.weight * trusted;
        }
        shown.push(QualityInput {
            kind,
            weight: percent(curve.weight / total),
            value: input,
            points: percent(value),
            measured_points: measured_value.map(percent),
            measured_at: inputs.last_session_ended_at.filter(|_| is_last_session),
        });
    }
    ExitQuality {
        score: percent(weighted / total),
        confidence: percent(measured / total),
        inputs: shown,
    }
}

/// Raw values drift with every walk and the history fade, so only score, confidence and points count.
pub(crate) fn is_logged_change(before: Option<&ExitQuality>, now: &ExitQuality) -> bool {
    let Some(before) = before else {
        return true;
    };
    let points = |quality: &ExitQuality| quality.inputs.iter().map(|input| input.points).collect::<Vec<_>>();
    let is_same = before.score == now.score && before.confidence == now.confidence && points(before) == points(now);
    !is_same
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
        assert!((config.path_value.value(0.125) - 0.5).abs() < 1e-9);
        assert_eq!(config.path_value.value(0.9), 1.0);
        assert!((config.status_rtt_ms.value(212.5) - 0.5).abs() < 1e-9);
        assert_eq!(config.status_rtt_ms.value(100.0), 1.0);
        assert_eq!(config.status_rtt_ms.value(400.0), 0.0);
    }

    #[test]
    fn a_value_that_moves_no_points_is_no_logged_change() {
        let config = ExitQualityConfig::default();
        let before = score(&config, &walk_only(0.6));
        let jittered = score(&config, &walk_only(0.61));
        assert!(!is_logged_change(Some(&before), &jittered));
        assert!(is_logged_change(Some(&before), &score(&config, &walk_only(0.1))));
        assert!(is_logged_change(None, &before));
    }

    #[test]
    fn missing_inputs_count_as_their_prior() {
        let config = ExitQualityConfig::default();
        let quality = score(&config, &walk_only(0.5));
        // 0.36 * 1.0 + 0.24 * 0.25 + 0.40 * 0.75
        assert_eq!(quality.score, 72);
        assert_eq!(quality.confidence, 36);
        let status_rtt = quality.inputs.iter().find(|i| i.kind == QualityInputKind::StatusRttMs);
        assert_eq!(
            status_rtt.map(|i| (i.weight, i.points, i.measured_points)),
            Some((24, 25, None))
        );
        assert_eq!(quality.inputs.len(), 6, "weight-0 inputs are listed too");
    }

    #[test]
    fn a_fully_measured_exit_scores_on_its_inputs_alone() {
        let config = ExitQualityConfig::default();
        let inputs = QualityInputs {
            status_rtt_ms: Some(150.0),
            last_session_mib_per_sec: Some(0.1),
            last_session_age: Some(Duration::ZERO),
            ..walk_only(0.5)
        };
        let quality = score(&config, &inputs);
        assert_eq!(quality.score, 60);
        assert_eq!(quality.confidence, 100);
        let last_session = quality
            .inputs
            .iter()
            .find(|i| i.kind == QualityInputKind::LastSessionMibPerSec);
        assert_eq!(last_session.map(|i| (i.points, i.measured_points)), Some((0, Some(0))));
    }

    #[test]
    fn shown_points_add_up_to_the_score() {
        let config = ExitQualityConfig::default();
        let inputs = QualityInputs {
            status_rtt_ms: Some(200.0),
            last_session_mib_per_sec: Some(0.2),
            last_session_age: Some(config.last_session_half_life),
            ..walk_only(0.3)
        };
        let quality = score(&config, &inputs);
        let sum: f64 = quality
            .inputs
            .iter()
            .map(|i| f64::from(i.weight) * f64::from(i.points) / 100.0)
            .sum();
        assert!(
            (sum - f64::from(quality.score)).abs() <= 1.0,
            "{sum} vs {}",
            quality.score
        );
    }

    #[test]
    fn a_weight_of_zero_changes_no_score() {
        let config = ExitQualityConfig::default();
        let with_channels = QualityInputs {
            exit_channels: Some(1),
            load_per_core: Some(4.0),
            ..walk_only(0.3)
        };
        let logged = score(&config, &with_channels);
        let plain = score(&config, &walk_only(0.3));
        assert_eq!((logged.score, logged.confidence), (plain.score, plain.confidence));
    }

    #[test]
    fn an_old_session_fades_toward_the_prior() {
        let config = ExitQualityConfig::default();
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(30 * 24 * 60 * 60);
        let session = SessionSummary {
            ended_at: now - config.last_session_half_life,
            p90_rx_bytes_per_sec: 2 << 20,
        };
        let inputs = QualityInputs::gather(
            &config,
            0.5,
            Some((9, now)),
            None,
            OurSlot::NotHeld,
            Some(&session),
            now,
        );
        assert_eq!(inputs.last_session_mib_per_sec, Some(2.0));
        let quality = score(&config, &inputs);
        // 0.36 * 1.0 + 0.24 * 0.25 + 0.40 * (0.75 + 0.5 * 0.25)
        assert_eq!(quality.score, 77);
        assert_eq!(quality.confidence, 56);
        let last_session = quality
            .inputs
            .iter()
            .find(|i| i.kind == QualityInputKind::LastSessionMibPerSec);
        assert_eq!(
            last_session.map(|i| (i.points, i.measured_points, i.measured_at)),
            Some((88, Some(100), Some(session.ended_at)))
        );
        let month_old = SessionSummary {
            ended_at: now - Duration::from_secs(30 * 24 * 60 * 60),
            ..session
        };
        let inputs = QualityInputs::gather(&config, 0.5, None, None, OurSlot::NotHeld, Some(&month_old), now);
        let quality = score(&config, &inputs);
        assert_eq!((quality.score, quality.confidence), (72, 36));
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
        assert_eq!(config.validate(), Err(ConfigError::InvalidTotalWeight));
        let mut config = ExitQualityConfig::default();
        config.path_value.weight = 1e308;
        config.last_session_mib_per_sec.weight = 1e308;
        assert_eq!(config.validate(), Err(ConfigError::InvalidTotalWeight));
        let config = ExitQualityConfig {
            last_session_half_life: Duration::ZERO,
            ..ExitQualityConfig::default()
        };
        assert_eq!(config.validate(), Err(ConfigError::ZeroHalfLife));
    }
}
