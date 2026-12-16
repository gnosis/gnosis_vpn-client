//! Recently connected exits and how each exit's last session went, kept across restarts as a hint.
use std::collections::VecDeque;
use std::path::Path;
use std::time::{Duration, SystemTime};

use gnosis_vpn_ipc::{TunnelStatsSample, unix_ms};
use serde::{Deserialize, Serialize};

use crate::connection::destination::ExitKey;
use crate::wg_tunnel::STATS_SAMPLE_PERIOD;

/// The length of the app's former recent list.
const MAX_RECENT: usize = 6;
/// Far above any exit list so far; only bounds a file that is never pruned otherwise.
const MAX_SESSIONS: usize = 64;
const FILE: &str = "recent_exits.json";
/// Per 4 s sample interval; field pings and keepalives stay below both (round 3: at most 4.8 KiB).
const FLOWING_RX_BYTES: u64 = 16 * 1024;
const STALLED_TX_BYTES: u64 = 8 * 1024;
/// Ten intervals; browsing on a good exit stays busy for under a minute, so a longer minimum keeps mostly slow exits.
const MIN_BUSY: Duration = Duration::from_secs(40);
/// An hour of busy 4 s intervals: bounds memory and keeps a long session's summary recent.
const MAX_BUSY_RATES: usize = 900;

#[derive(Debug, Default)]
pub(crate) struct RecentExits {
    /// Newest first.
    recent: Vec<ExitKey>,
    /// Kept apart from `recent`, so an exit's history outlives its place in the short list.
    sessions: Vec<(ExitKey, SessionSummary)>,
    /// Runs across reconnects in place, so a stall that forced one still counts.
    ongoing: Option<OngoingSession>,
    unsaved: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct SessionSummary {
    #[serde(with = "unix_ms")]
    pub ended_at: SystemTime,
    /// 90th percentile of the busy intervals' rates over the session's last hour of busy time: short fetches never reach full speed, so a mean measures the user.
    pub p90_rx_bytes_per_sec: u64,
}

#[derive(Serialize, Deserialize)]
struct RecentFile {
    recent: Vec<String>,
    sessions: Vec<SessionEntry>,
}

#[derive(Serialize, Deserialize)]
struct SessionEntry {
    key: String,
    last_session: SessionSummary,
}

/// Fed one sample at a time, so idle time never pushes busy intervals out of a fixed window.
#[derive(Debug)]
struct OngoingSession {
    key: ExitKey,
    last: TunnelStatsSample,
    /// The next pump's counters start from zero, so its first sample is only a baseline.
    pump_restarted: bool,
    busy: Duration,
    /// Received bytes per second of each busy interval, newest last.
    rates: VecDeque<f64>,
}

impl OngoingSession {
    fn new(key: ExitKey, first: &TunnelStatsSample) -> Self {
        Self {
            key,
            last: first.clone(),
            pump_restarted: false,
            busy: Duration::ZERO,
            rates: VecDeque::new(),
        }
    }

    fn add(&mut self, sample: &TunnelStatsSample) {
        let before = std::mem::replace(&mut self.last, sample.clone());
        if self.pump_restarted {
            self.pump_restarted = false;
            return;
        }
        let elapsed = sample.at.duration_since(before.at).unwrap_or(Duration::ZERO);
        let received = sample.rx_bytes.saturating_sub(before.rx_bytes);
        let sent = sample.tx_bytes.saturating_sub(before.tx_bytes);
        let is_flowing = received >= FLOWING_RX_BYTES;
        let is_stalled = !is_flowing && sent >= STALLED_TX_BYTES;
        let is_busy = is_flowing || is_stalled;
        // Sleep or a clock step stretches the pair; its counters cover only the awake seconds.
        let is_stretched = elapsed > STATS_SAMPLE_PERIOD.saturating_mul(2);
        if !is_busy || elapsed.is_zero() || is_stretched {
            return;
        }
        self.busy += elapsed;
        self.rates.push_back(received as f64 / elapsed.as_secs_f64());
        if self.rates.len() > MAX_BUSY_RATES {
            self.rates.pop_front();
        }
    }

    /// None until the session was busy for [`MIN_BUSY`], which gives no stable rate.
    fn summary(&self) -> Option<SessionSummary> {
        if self.busy < MIN_BUSY {
            return None;
        }
        let mut rates: Vec<f64> = self.rates.iter().copied().collect();
        rates.sort_by(f64::total_cmp);
        let p90_index = (rates.len() * 9).div_ceil(10) - 1;
        Some(SessionSummary {
            ended_at: self.last.at,
            p90_rx_bytes_per_sec: rates[p90_index] as u64,
        })
    }
}

impl RecentExits {
    pub(crate) fn keys(&self) -> Vec<ExitKey> {
        self.recent.clone()
    }

    pub(crate) fn remember_connected(&mut self, key: ExitKey) {
        self.recent.retain(|known| *known != key);
        self.recent.insert(0, key);
        self.recent.truncate(MAX_RECENT);
        self.unsaved = true;
    }

    /// A reconnect in place keeps the session going until [`Self::end_session`].
    pub(crate) fn add_sample(&mut self, key: ExitKey, sample: &TunnelStatsSample) {
        let is_other_exit = self.ongoing.as_ref().is_some_and(|ongoing| ongoing.key != key);
        if is_other_exit {
            self.end_session();
        }
        match &mut self.ongoing {
            Some(ongoing) => ongoing.add(sample),
            None => self.ongoing = Some(OngoingSession::new(key, sample)),
        }
    }

    pub(crate) fn restart_pump(&mut self) {
        if let Some(ongoing) = &mut self.ongoing {
            ongoing.pump_restarted = true;
        }
    }

    pub(crate) fn end_session(&mut self) {
        let Some(ongoing) = self.ongoing.take() else {
            return;
        };
        if let Some(summary) = ongoing.summary() {
            self.record_session(ongoing.key, summary);
        }
    }

    fn record_session(&mut self, key: ExitKey, summary: SessionSummary) {
        tracing::info!(
            exit = %key,
            p90_rx_bytes_per_sec = summary.p90_rx_bytes_per_sec,
            "session summary recorded"
        );
        self.sessions.retain(|(known, _)| *known != key);
        self.sessions.push((key, summary));
        if self.sessions.len() > MAX_SESSIONS {
            self.sessions
                .sort_by_key(|(_, session)| std::cmp::Reverse(session.ended_at));
            self.sessions.truncate(MAX_SESSIONS);
        }
        self.unsaved = true;
    }

    pub(crate) fn last_session(&self, key: ExitKey) -> Option<&SessionSummary> {
        self.sessions
            .iter()
            .find(|(known, _)| *known == key)
            .map(|(_, session)| session)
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
            Ok(loaded) => loaded,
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
        let file = RecentFile {
            recent: self.recent.iter().map(ExitKey::to_string).collect(),
            sessions: self
                .sessions
                .iter()
                .map(|(key, session)| SessionEntry {
                    key: key.to_string(),
                    last_session: *session,
                })
                .collect(),
        };
        let json = serde_json::to_string(&file).map_err(std::io::Error::other)?;
        let path = dir.join(FILE);
        let tmp = path.with_extension("json.tmp");
        tokio::fs::write(&tmp, json).await?;
        tokio::fs::rename(&tmp, &path).await
    }
}

/// Every key must parse, so a file from another format starts empty as a whole.
fn parse(content: &str) -> Result<RecentExits, String> {
    let file: RecentFile = serde_json::from_str(content).map_err(|e| e.to_string())?;
    let parse_key = |key: &str| key.parse::<ExitKey>().map_err(|e| format!("{e:?}"));
    let recent = file
        .recent
        .iter()
        .take(MAX_RECENT)
        .map(|key| parse_key(key))
        .collect::<Result<Vec<_>, _>>()?;
    let sessions = file
        .sessions
        .iter()
        .take(MAX_SESSIONS)
        .map(|entry| Ok((parse_key(&entry.key)?, entry.last_session)))
        .collect::<Result<Vec<_>, String>>()?;
    Ok(RecentExits {
        recent,
        sessions,
        ongoing: None,
        unsaved: false,
    })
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

    /// Samples 4 s apart with `steps[i]` = (rx bytes, tx bytes) in interval i.
    fn samples(steps: &[(u64, u64)]) -> Vec<TunnelStatsSample> {
        let mut rx = 0;
        let mut tx = 0;
        let mut out = vec![TunnelStatsSample::default()];
        for (n, (received, sent)) in steps.iter().enumerate() {
            rx += received;
            tx += sent;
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
            p90_rx_bytes_per_sec: 1_000_000,
        }
    }

    const BUSY: (u64, u64) = (4 * 256 * 1024, 64 * 1024);
    const SLOW: (u64, u64) = (64 * 1024, 4 * 1024);
    const FAST: (u64, u64) = (4 * 1024 * 1024, 64 * 1024);
    const IDLE: (u64, u64) = (148, 4800);
    const STALL: (u64, u64) = (0, 16 * 1024);

    fn feed(recent: &mut RecentExits, n: u8, list: &[TunnelStatsSample]) {
        for sample in list {
            recent.add_sample(key(n), sample);
        }
    }

    /// One session on one exit, ended after its last sample.
    fn summary_of(list: &[TunnelStatsSample]) -> Option<SessionSummary> {
        let mut recent = RecentExits::default();
        feed(&mut recent, 1, list);
        recent.end_session();
        recent.last_session(key(1)).copied()
    }

    #[test]
    fn idle_time_is_left_out_of_the_rate() {
        let mut steps = vec![IDLE; 50];
        steps.extend([BUSY; 15]);
        steps.extend([IDLE; 50]);
        let summary = summary_of(&samples(&steps)).expect("busy for 60 s");
        assert_eq!(summary.p90_rx_bytes_per_sec, 256 * 1024);
    }

    #[test]
    fn a_long_idle_tail_keeps_the_busy_start() {
        let mut steps = vec![BUSY; 15];
        steps.extend([IDLE; 600]);
        let summary = summary_of(&samples(&steps)).expect("busy for 60 s, then 40 min idle");
        assert_eq!(summary.p90_rx_bytes_per_sec, 256 * 1024);
    }

    #[test]
    fn only_the_last_hour_of_busy_time_counts() {
        let mut steps = vec![FAST; MAX_BUSY_RATES];
        steps.extend(vec![SLOW; MAX_BUSY_RATES]);
        let summary = summary_of(&samples(&steps)).expect("busy");
        assert_eq!(summary.p90_rx_bytes_per_sec, 16 * 1024);
    }

    #[test]
    fn short_fetches_do_not_drag_the_rate_down() {
        let mut steps = vec![SLOW; 9];
        steps.extend([FAST; 2]);
        let summary = summary_of(&samples(&steps)).expect("busy for 44 s");
        assert_eq!(summary.p90_rx_bytes_per_sec, 1024 * 1024);
    }

    #[test]
    fn sending_into_silence_counts_as_busy() {
        let mut steps = vec![STALL; 2];
        steps.extend([BUSY; 9]);
        let summary = summary_of(&samples(&steps)).expect("busy for 44 s");
        assert_eq!(summary.p90_rx_bytes_per_sec, 256 * 1024);
    }

    #[test]
    fn pings_and_keepalives_are_idle() {
        let mut steps = vec![BUSY; 9];
        steps.extend([IDLE; 100]);
        assert_eq!(summary_of(&samples(&steps)), None);
    }

    #[test]
    fn a_counter_reset_reads_as_no_traffic() {
        let mut list = samples(&[BUSY; 20]);
        let at_reset = list[10].rx_bytes;
        for sample in &mut list[10..] {
            sample.rx_bytes -= at_reset;
        }
        let summary = summary_of(&list).expect("busy");
        assert_eq!(summary.p90_rx_bytes_per_sec, 256 * 1024);
    }

    /// The second connection's counters start over, 100 s after the first one's samples began.
    fn reconnected(steps: &[(u64, u64)]) -> Vec<TunnelStatsSample> {
        let mut list = samples(steps);
        for sample in &mut list {
            sample.at += Duration::from_secs(100);
        }
        list
    }

    #[test]
    fn a_stall_that_forced_a_reconnect_still_counts() {
        let mut recent = RecentExits::default();
        feed(&mut recent, 1, &samples(&[STALL; 10]));
        recent.restart_pump();
        feed(&mut recent, 1, &reconnected(&[BUSY; 1]));
        recent.end_session();
        let session = recent.last_session(key(1)).expect("busy for 44 s across the reconnect");
        assert_eq!(session.p90_rx_bytes_per_sec, 0);
        assert_eq!(session.ended_at, SystemTime::UNIX_EPOCH + Duration::from_secs(104));
    }

    #[test]
    fn the_reconnect_gap_is_no_busy_interval() {
        let mut recent = RecentExits::default();
        feed(&mut recent, 1, &samples(&[IDLE; 5]));
        recent.restart_pump();
        // A fast reconnect: the new pump's first sample passes the old counters 6 s after the last old one.
        let mut fresh = samples(&[BUSY; 10]);
        for sample in &mut fresh {
            sample.at += Duration::from_secs(22);
        }
        feed(&mut recent, 1, &fresh[1..]);
        recent.end_session();
        assert_eq!(recent.last_session(key(1)), None, "36 s busy without the gap");
    }

    #[test]
    fn a_pair_stretched_by_sleep_is_no_busy_interval() {
        let mut recent = RecentExits::default();
        feed(&mut recent, 1, &samples(&[STALL; 9]));
        // Retransmits right after wake: the pair spans the hour asleep.
        let mut woken = samples(&[STALL; 10]).pop().expect("one sample");
        woken.at += Duration::from_secs(3600);
        recent.add_sample(key(1), &woken);
        recent.end_session();
        assert_eq!(
            recent.last_session(key(1)),
            None,
            "36 s busy without the stretched pair"
        );
    }

    #[test]
    fn samples_of_another_exit_end_the_session() {
        let mut recent = RecentExits::default();
        feed(&mut recent, 1, &samples(&[BUSY; 11]));
        feed(&mut recent, 2, &reconnected(&[BUSY; 2]));
        assert!(recent.last_session(key(1)).is_some());
        assert_eq!(recent.last_session(key(2)), None, "still ongoing");
    }

    #[test]
    fn remember_connected_dedups_and_caps() {
        let mut recent = RecentExits::default();
        for n in 1..=6 {
            recent.remember_connected(key(n));
        }
        recent.remember_connected(key(3));
        assert_eq!(recent.keys()[0], key(3));
        recent.remember_connected(key(7));
        assert_eq!(recent.keys().len(), MAX_RECENT);
        assert!(!recent.keys().contains(&key(1)));
    }

    #[test]
    fn a_session_outlives_the_exit_s_place_in_the_recent_list() {
        let mut recent = RecentExits::default();
        recent.remember_connected(key(1));
        recent.record_session(key(1), summary());
        for n in 2..=11 {
            recent.remember_connected(key(n));
        }
        assert!(!recent.keys().contains(&key(1)));
        assert_eq!(recent.last_session(key(1)), Some(&summary()));
    }

    #[test]
    fn the_oldest_sessions_go_first_past_the_cap() {
        let mut recent = RecentExits::default();
        for n in 0..=MAX_SESSIONS as u8 {
            let ended = SessionSummary {
                ended_at: SystemTime::UNIX_EPOCH + Duration::from_secs(u64::from(n)),
                ..summary()
            };
            recent.record_session(key(n), ended);
        }
        assert_eq!(recent.last_session(key(0)), None);
        assert!(recent.last_session(key(1)).is_some());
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
        tokio::fs::write(dir.path().join(FILE), r#"{"recent":["nope"],"sessions":[]}"#)
            .await
            .expect("write");
        assert!(RecentExits::load(dir.path()).await.keys().is_empty());
    }
}
