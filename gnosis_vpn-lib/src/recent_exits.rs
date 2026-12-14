//! Recently connected exits and how their last session went, kept across restarts as a hint.
use std::path::Path;
use std::time::SystemTime;

use gnosis_vpn_ipc::{TunnelStatsSample, unix_ms};
use serde::{Deserialize, Serialize};

use crate::connection::destination::ExitKey;

/// The length of the app's former recent list.
const MAX_ENTRIES: usize = 6;
const FILE: &str = "recent_exits.json";

/// Newest first; saved by the core loop whenever it changed.
#[derive(Debug, Default)]
pub(crate) struct RecentExits {
    entries: Vec<RecentExit>,
    unsaved: bool,
}

#[derive(Clone, Debug, PartialEq)]
struct RecentExit {
    key: ExitKey,
    /// None until a session with the exit ended.
    last_session: Option<SessionSummary>,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct SessionSummary {
    #[serde(with = "unix_ms")]
    pub ended_at: SystemTime,
    /// The busiest sample interval, since idle time says nothing about the exit.
    pub peak_rx_bytes_per_sec: u64,
    pub mean_loss: f32,
    /// The last handshake's.
    pub rtt_ms: Option<u32>,
}

#[derive(Serialize, Deserialize)]
struct RecentFile {
    recent: Vec<FileEntry>,
}

#[derive(Serialize, Deserialize)]
struct FileEntry {
    key: String,
    last_session: Option<SessionSummary>,
}

impl SessionSummary {
    /// None with fewer than two samples, which give no rate.
    pub(crate) fn from_samples<'a>(
        samples: impl IntoIterator<Item = &'a TunnelStatsSample>,
        ended_at: SystemTime,
    ) -> Option<Self> {
        let samples: Vec<&TunnelStatsSample> = samples.into_iter().collect();
        if samples.len() < 2 {
            return None;
        }
        let peak_rx_bytes_per_sec = samples
            .windows(2)
            .filter_map(|pair| {
                let elapsed = pair[1].at.duration_since(pair[0].at).ok()?.as_secs_f64();
                // A reconnect resets the counters, so a drop reads as no traffic.
                let received = pair[1].rx_bytes.saturating_sub(pair[0].rx_bytes);
                let has_interval = elapsed > 0.0;
                has_interval.then(|| (received as f64 / elapsed) as u64)
            })
            .max()
            .unwrap_or(0);
        let mean_loss = samples.iter().map(|s| s.estimated_loss).sum::<f32>() / samples.len() as f32;
        let rtt_ms = samples.iter().rev().find_map(|s| s.rtt_ms);
        Some(Self {
            ended_at,
            peak_rx_bytes_per_sec,
            mean_loss,
            rtt_ms,
        })
    }
}

impl RecentExits {
    pub(crate) fn keys(&self) -> Vec<ExitKey> {
        self.entries.iter().map(|entry| entry.key).collect()
    }

    /// Moves the exit to the front and keeps its last session.
    pub(crate) fn remember_connected(&mut self, key: ExitKey) {
        let position = self.entries.iter().position(|entry| entry.key == key);
        let entry = match position {
            Some(index) => self.entries.remove(index),
            None => RecentExit {
                key,
                last_session: None,
            },
        };
        self.entries.insert(0, entry);
        self.entries.truncate(MAX_ENTRIES);
        self.unsaved = true;
    }

    /// Only exits that connected are kept, so a session on any other exit is dropped.
    pub(crate) fn record_session(&mut self, key: ExitKey, summary: SessionSummary) {
        let Some(entry) = self.entries.iter_mut().find(|entry| entry.key == key) else {
            return;
        };
        tracing::info!(
            exit = %key,
            peak_rx_bytes_per_sec = summary.peak_rx_bytes_per_sec,
            mean_loss = summary.mean_loss,
            rtt_ms = ?summary.rtt_ms,
            "session summary recorded"
        );
        entry.last_session = Some(summary);
        self.unsaved = true;
    }

    pub(crate) fn is_unsaved(&self) -> bool {
        self.unsaved
    }

    /// The file is a hint: anything unreadable starts empty instead of being migrated.
    pub(crate) async fn load(dir: &Path) -> Self {
        let path = dir.join(FILE);
        let content = match tokio::fs::read_to_string(&path).await {
            Ok(content) => content,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Self::default(),
            Err(error) => {
                tracing::warn!(path = %path.display(), %error, "cannot read recent exits - starting empty");
                return Self::default();
            }
        };
        match parse(&content) {
            Ok(entries) => Self {
                entries,
                unsaved: false,
            },
            Err(error) => {
                tracing::warn!(path = %path.display(), %error, "cannot parse recent exits - starting empty");
                Self::default()
            }
        }
    }

    /// Temp file plus rename, so a crash never leaves half a file behind.
    pub(crate) async fn save(&mut self, dir: &Path) -> std::io::Result<()> {
        // One attempt per change, so an unwritable dir warns once instead of on every event.
        self.unsaved = false;
        let recent = self
            .entries
            .iter()
            .map(|entry| FileEntry {
                key: entry.key.to_string(),
                last_session: entry.last_session,
            })
            .collect();
        let file = RecentFile { recent };
        let json = serde_json::to_string(&file).map_err(std::io::Error::other)?;
        let path = dir.join(FILE);
        let tmp = path.with_extension("json.tmp");
        tokio::fs::write(&tmp, json).await?;
        tokio::fs::rename(&tmp, &path).await
    }
}

/// Every key must parse, so a file from another format starts empty as a whole.
fn parse(content: &str) -> Result<Vec<RecentExit>, String> {
    let file: RecentFile = serde_json::from_str(content).map_err(|e| e.to_string())?;
    file.recent
        .into_iter()
        .take(MAX_ENTRIES)
        .map(|entry| {
            let key = entry.key.parse::<ExitKey>().map_err(|e| format!("{e:?}"))?;
            Ok(RecentExit {
                key,
                last_session: entry.last_session,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::destination::{Address, default_path};
    use std::time::Duration;

    fn key(n: u8) -> ExitKey {
        ExitKey {
            address: Address::from([n; 20]),
            routing: default_path(),
        }
    }

    fn sample(at_secs: u64, rx_bytes: u64, loss: f32, rtt_ms: Option<u32>) -> TunnelStatsSample {
        TunnelStatsSample {
            at: SystemTime::UNIX_EPOCH + Duration::from_secs(at_secs),
            rx_bytes,
            estimated_loss: loss,
            rtt_ms,
            ..TunnelStatsSample::default()
        }
    }

    fn summary() -> SessionSummary {
        SessionSummary {
            ended_at: SystemTime::UNIX_EPOCH + Duration::from_secs(60),
            peak_rx_bytes_per_sec: 1_000,
            mean_loss: 0.1,
            rtt_ms: Some(300),
        }
    }

    #[test]
    fn summary_takes_the_busiest_interval_and_the_last_rtt() {
        let samples = [
            sample(0, 0, 0.0, Some(400)),
            sample(4, 4_000, 0.2, None),
            sample(8, 44_000, 0.1, Some(300)),
            sample(12, 44_000, 0.1, None),
        ];
        let summary = SessionSummary::from_samples(&samples, SystemTime::UNIX_EPOCH).expect("summary");
        assert_eq!(summary.peak_rx_bytes_per_sec, 10_000);
        assert!((summary.mean_loss - 0.1).abs() < 1e-6, "{}", summary.mean_loss);
        assert_eq!(summary.rtt_ms, Some(300));
    }

    #[test]
    fn a_counter_reset_reads_as_no_traffic() {
        let samples = [sample(0, 50_000, 0.0, None), sample(4, 100, 0.0, None)];
        let summary = SessionSummary::from_samples(&samples, SystemTime::UNIX_EPOCH).expect("summary");
        assert_eq!(summary.peak_rx_bytes_per_sec, 0);
    }

    #[test]
    fn one_sample_gives_no_summary() {
        assert_eq!(
            SessionSummary::from_samples(&[sample(0, 0, 0.0, None)], SystemTime::UNIX_EPOCH),
            None
        );
    }

    impl RecentExits {
        fn last_session(&self, key: ExitKey) -> Option<SessionSummary> {
            let entry = self.entries.iter().find(|entry| entry.key == key)?;
            entry.last_session
        }
    }

    #[test]
    fn remember_connected_dedups_caps_and_keeps_the_last_session() {
        let mut recent = RecentExits::default();
        for n in 1..=6 {
            recent.remember_connected(key(n));
        }
        recent.record_session(key(3), summary());
        recent.remember_connected(key(3));
        assert_eq!(recent.keys()[0], key(3));
        assert_eq!(recent.last_session(key(3)), Some(summary()));
        recent.remember_connected(key(7));
        assert_eq!(recent.keys().len(), MAX_ENTRIES);
        assert!(!recent.keys().contains(&key(1)));
    }

    #[test]
    fn a_session_on_an_exit_that_never_connected_is_dropped() {
        let mut recent = RecentExits::default();
        recent.record_session(key(1), summary());
        assert_eq!(recent.last_session(key(1)), None);
        assert!(!recent.is_unsaved());
    }

    #[tokio::test]
    async fn entries_round_trip_through_the_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut recent = RecentExits::default();
        recent.remember_connected(key(1));
        recent.remember_connected(key(2));
        recent.record_session(key(1), summary());
        recent.save(dir.path()).await.expect("save");
        assert!(!recent.is_unsaved());
        let loaded = RecentExits::load(dir.path()).await;
        assert_eq!(loaded.keys(), vec![key(2), key(1)]);
        assert_eq!(loaded.last_session(key(1)), Some(summary()));
    }

    #[tokio::test]
    async fn missing_corrupt_or_old_format_starts_empty() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(RecentExits::load(dir.path()).await.keys().is_empty());
        let old_format = format!(r#"{{"recent":["{}"]}}"#, key(1));
        tokio::fs::write(dir.path().join(FILE), old_format)
            .await
            .expect("write");
        assert!(RecentExits::load(dir.path()).await.keys().is_empty());
        tokio::fs::write(
            dir.path().join(FILE),
            r#"{"recent":[{"key":"nope","last_session":null}]}"#,
        )
        .await
        .expect("write");
        assert!(RecentExits::load(dir.path()).await.keys().is_empty());
    }
}
