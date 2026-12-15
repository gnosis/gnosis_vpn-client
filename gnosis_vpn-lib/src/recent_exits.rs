//! Recently connected exits and how their last session went, kept across restarts as a hint.
use std::path::Path;
use std::time::{Duration, SystemTime};

use gnosis_vpn_ipc::{TunnelStatsSample, unix_ms};
use serde::{Deserialize, Serialize};

use crate::connection::destination::ExitKey;

/// The length of the app's former recent list.
const MAX_ENTRIES: usize = 6;
const FILE: &str = "recent_exits.json";
/// Per 4 s sample interval; below it a tunnel carries pings and keepalives, not a download.
const BUSY_FLOOR_BYTES: u64 = 64 * 1024;
const MIN_BUSY: Duration = Duration::from_secs(60);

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
    /// Over busy intervals only, since idle time measures the user, not the exit.
    pub busy_rx_bytes_per_sec: u64,
    pub stall_secs: u32,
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
    /// None until the session was busy for [`MIN_BUSY`], which gives no stable rate.
    pub(crate) fn from_samples<'a>(
        samples: impl IntoIterator<Item = &'a TunnelStatsSample>,
        ended_at: SystemTime,
    ) -> Option<Self> {
        let samples: Vec<&TunnelStatsSample> = samples.into_iter().collect();
        let mut busy = Duration::ZERO;
        let mut stalled = Duration::ZERO;
        let mut busy_rx: u64 = 0;
        let mut in_demand = false;
        for pair in samples.windows(2) {
            let (before, after) = (pair[0], pair[1]);
            let elapsed = after.at.duration_since(before.at).unwrap_or(Duration::ZERO);
            // A reconnect resets the counters, so a drop reads as no traffic.
            let received = after.rx_bytes.saturating_sub(before.rx_bytes);
            let sent = after.tx_bytes > before.tx_bytes;
            let is_flowing = received >= BUSY_FLOOR_BYTES;
            // Sending into silence only counts while demand was already on, so keepalives on an idle tunnel stay idle.
            let is_stalled = received == 0 && sent && in_demand;
            in_demand = is_flowing || is_stalled;
            if !in_demand {
                continue;
            }
            busy += elapsed;
            busy_rx += received;
            if is_stalled {
                stalled += elapsed;
            }
        }
        if busy < MIN_BUSY {
            return None;
        }
        Some(Self {
            ended_at,
            busy_rx_bytes_per_sec: (busy_rx as f64 / busy.as_secs_f64()) as u64,
            stall_secs: stalled.as_secs() as u32,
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
            busy_rx_bytes_per_sec = summary.busy_rx_bytes_per_sec,
            stall_secs = summary.stall_secs,
            "session summary recorded"
        );
        entry.last_session = Some(summary);
        self.unsaved = true;
    }

    pub(crate) fn last_session(&self, key: ExitKey) -> Option<&SessionSummary> {
        let entry = self.entries.iter().find(|entry| entry.key == key)?;
        entry.last_session.as_ref()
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

    /// Samples 4 s apart with `rx_steps[i]` bytes received and `tx_grew[i]` in interval i.
    fn samples(steps: &[(u64, bool)]) -> Vec<TunnelStatsSample> {
        let mut rx = 0;
        let mut tx = 0;
        let mut out = vec![TunnelStatsSample::default()];
        for (n, (received, sent)) in steps.iter().enumerate() {
            rx += received;
            tx += u64::from(*sent) * 100;
            out.push(TunnelStatsSample {
                at: SystemTime::UNIX_EPOCH + Duration::from_secs(4 * (n as u64 + 1)),
                rx_bytes: rx,
                tx_bytes: tx,
                ..TunnelStatsSample::default()
            });
        }
        out
    }

    fn summary() -> SessionSummary {
        SessionSummary {
            ended_at: SystemTime::UNIX_EPOCH + Duration::from_secs(60),
            busy_rx_bytes_per_sec: 1_000_000,
            stall_secs: 4,
        }
    }

    const BUSY: (u64, bool) = (4 * 256 * 1024, true);
    const IDLE: (u64, bool) = (200, true);
    const STALL: (u64, bool) = (0, true);

    #[test]
    fn idle_time_is_left_out_of_the_rate() {
        let mut steps = vec![IDLE; 50];
        steps.extend([BUSY; 15]);
        steps.extend([IDLE; 50]);
        let summary = SessionSummary::from_samples(&samples(&steps), SystemTime::UNIX_EPOCH).expect("busy for 60 s");
        assert_eq!(summary.busy_rx_bytes_per_sec, 256 * 1024);
        assert_eq!(summary.stall_secs, 0);
    }

    #[test]
    fn a_stall_during_demand_lowers_the_rate_and_counts() {
        let mut steps = vec![BUSY; 15];
        steps.extend([STALL; 5]);
        steps.extend([BUSY; 5]);
        let summary = SessionSummary::from_samples(&samples(&steps), SystemTime::UNIX_EPOCH).expect("busy");
        assert_eq!(summary.stall_secs, 20);
        assert_eq!(summary.busy_rx_bytes_per_sec, 256 * 1024 * 20 / 25);
    }

    #[test]
    fn keepalives_on_an_idle_tunnel_are_no_stall() {
        let mut steps = vec![BUSY; 15];
        steps.extend([IDLE; 3]);
        steps.extend([STALL; 20]);
        let summary = SessionSummary::from_samples(&samples(&steps), SystemTime::UNIX_EPOCH).expect("busy");
        assert_eq!(summary.stall_secs, 0);
    }

    #[test]
    fn a_counter_reset_reads_as_no_traffic() {
        let mut list = samples(&[BUSY; 20]);
        let at_reset = list[10].rx_bytes;
        for sample in &mut list[10..] {
            sample.rx_bytes -= at_reset;
        }
        let summary = SessionSummary::from_samples(&list, SystemTime::UNIX_EPOCH);
        assert!(summary.is_some_and(|s| s.busy_rx_bytes_per_sec < 256 * 1024));
    }

    #[test]
    fn a_session_busy_for_under_a_minute_gives_no_summary() {
        let mut steps = vec![BUSY; 14];
        steps.extend([IDLE; 100]);
        assert_eq!(
            SessionSummary::from_samples(&samples(&steps), SystemTime::UNIX_EPOCH),
            None
        );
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
        assert_eq!(recent.last_session(key(3)), Some(&summary()));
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
        assert_eq!(loaded.last_session(key(1)), Some(&summary()));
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
