//! Killswitch crash survival (docs/killswitch-policy.md): persisted state, stop classification, startup and worker exits.

use backon::{BackoffBuilder, ExponentialBackoff, ExponentialBuilder};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::process::Command;

use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::time::Duration;

use gnosis_vpn_ipc as ipc;
use gnosis_vpn_lib::logging::StartupLog;

use crate::Shutdown;

#[cfg(target_os = "linux")]
const STATE_DIR: &str = "/var/lib/gnosisvpn";
#[cfg(target_os = "macos")]
const STATE_DIR: &str = "/var/db/gnosisvpn";

const STATE_FILE: &str = "killswitch.json";
// The installer writes these by name; keep them in step with its package scripts.
const UPGRADE_MARKER: &str = "upgrade-pending";
const UNINSTALL_MARKER: &str = "uninstall-pending";

/// sysexits codes the worker uses for causes a respawn cannot fix: usage, locked home, identity check, config.
const PERMANENT_WORKER_EXITS: [i32; 4] = [exitcode::USAGE, exitcode::CANTCREAT, exitcode::NOPERM, exitcode::CONFIG];

const SYSTEM_STATE_TIMEOUT: Duration = Duration::from_secs(2);

pub const RESPAWN_MAX_DELAY: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedKillswitch {
    /// Some from an accepted connect until a lifting event.
    pub secured: Option<Secured>,
    pub settings: KillswitchSettings,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Secured {
    pub owner_uid: u32,
    pub target: ipc::DestinationId,
    /// A target only exists in the mode its worker runs.
    pub mode: ipc::Mode,
}

/// Changed only over IPC.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillswitchSettings {
    pub lockdown: bool,
    pub lan_lockdown: bool,
    // Files written before this setting existed lack the key.
    #[serde(default)]
    pub allow_tailnet: bool,
}

/// A `SetKillswitch` request: `None` keeps the current value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SettingsChange {
    pub lockdown: Option<bool>,
    pub lan_lockdown: Option<bool>,
    pub allow_tailnet: Option<bool>,
}

impl KillswitchSettings {
    pub fn changed(self, change: SettingsChange) -> Self {
        KillswitchSettings {
            lockdown: change.lockdown.unwrap_or(self.lockdown),
            lan_lockdown: change.lan_lockdown.unwrap_or(self.lan_lockdown),
            allow_tailnet: change.allow_tailnet.unwrap_or(self.allow_tailnet),
        }
    }

    pub fn reported(self) -> ipc::KillswitchSettings {
        ipc::KillswitchSettings {
            lockdown: self.lockdown,
            lan_lockdown: self.lan_lockdown,
            allow_tailnet: self.allow_tailnet,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockdownEffect {
    Block,
    Lift,
    Keep,
}

/// Lockdown only decides between Off and Blocked; a connection or another block reason holds its own policy.
pub fn lockdown_effect(policy: &ipc::Policy, lockdown: bool) -> LockdownEffect {
    let blocked_by_lockdown = *policy
        == ipc::Policy::Blocked {
            reason: ipc::BlockReason::Lockdown,
        };
    match (policy, lockdown) {
        (ipc::Policy::Off, true) => LockdownEffect::Block,
        (_, false) if blocked_by_lockdown => LockdownEffect::Lift,
        _ => LockdownEffect::Keep,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsDecision {
    Keep,
    Store(KillswitchSettings),
    Refuse,
}

/// Rewriting an untrusted file would end the block at the next start; only Disconnect may replace it.
pub fn settings_decision(
    policy: &ipc::Policy,
    current: KillswitchSettings,
    change: SettingsChange,
) -> SettingsDecision {
    let settings = current.changed(change);
    let state_unreadable = *policy
        == ipc::Policy::Blocked {
            reason: ipc::BlockReason::StateUnreadable,
        };
    if state_unreadable {
        return SettingsDecision::Refuse;
    }
    if settings == current {
        return SettingsDecision::Keep;
    }
    SettingsDecision::Store(settings)
}

/// Where Disconnect, StopClient and a lifting stop leave the firewall.
pub fn policy_after_lift(settings: &KillswitchSettings) -> ipc::Policy {
    if settings.lockdown {
        return ipc::Policy::Blocked {
            reason: ipc::BlockReason::Lockdown,
        };
    }
    ipc::Policy::Off
}

/// A file root cannot trust must not open the LAN.
pub fn lan_lockdown_in_force(persisted: &Result<Option<PersistedKillswitch>, StateError>) -> bool {
    match persisted {
        Ok(Some(persisted)) => persisted.settings.lan_lockdown,
        Ok(None) => false,
        Err(_) => true,
    }
}

#[derive(Debug, Error)]
pub enum StateError {
    #[error("cannot read {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("cannot parse {path}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error("{path} is not owner-only in an owner-only dir")]
    Untrusted { path: PathBuf },
}

pub fn state_dir() -> PathBuf {
    PathBuf::from(STATE_DIR)
}

/// Survives power loss: temp file, fsync, rename, fsync of the dir.
pub fn store_at(dir: &Path, state: &PersistedKillswitch) -> Result<(), StateError> {
    let path = dir.join(STATE_FILE);
    let io_error = |source| StateError::Io {
        path: path.clone(),
        source,
    };
    let payload = serde_json::to_vec(state).map_err(|source| StateError::Parse {
        path: path.clone(),
        source,
    })?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(io_error)?;
    let temporary = dir.join(format!(".{STATE_FILE}.{}.tmp", std::process::id()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&temporary)
        .map_err(io_error)?;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .map_err(io_error)?;
    file.write_all(&payload).map_err(io_error)?;
    file.sync_all().map_err(io_error)?;
    std::fs::rename(&temporary, &path).map_err(io_error)?;
    std::fs::File::open(dir)
        .and_then(|dir| dir.sync_all())
        .map_err(io_error)
}

/// Only a file this process's user owns, mode 0600, in a dir no one else can write is trusted.
pub fn load_at(dir: &Path) -> Result<Option<PersistedKillswitch>, StateError> {
    let path = dir.join(STATE_FILE);
    let file_meta = match std::fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(StateError::Io { path, source }),
    };
    let dir_meta = std::fs::symlink_metadata(dir).map_err(|source| StateError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    let euid = rustix::process::geteuid().as_raw();
    let file_is_private = file_meta.is_file() && file_meta.uid() == euid && file_meta.mode() & 0o777 == 0o600;
    let dir_is_private = dir_meta.is_dir() && dir_meta.uid() == euid && dir_meta.mode() & 0o022 == 0;
    if !file_is_private || !dir_is_private {
        return Err(StateError::Untrusted { path });
    }
    let bytes = std::fs::read(&path).map_err(|source| StateError::Io {
        path: path.clone(),
        source,
    })?;
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|source| StateError::Parse { path, source })
}

/// Installer markers present at SIGTERM.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Markers {
    pub upgrade: bool,
    pub uninstall: bool,
}

pub fn read_markers_at(dir: &Path) -> Markers {
    Markers {
        upgrade: dir.join(UPGRADE_MARKER).exists(),
        uninstall: dir.join(UNINSTALL_MARKER).exists(),
    }
}

/// A stale marker must never turn a later stop into a keep or a reboot into a lift.
pub fn consume_markers_at(dir: &Path) {
    for name in [UPGRADE_MARKER, UNINSTALL_MARKER] {
        let path = dir.join(name);
        match std::fs::remove_file(&path) {
            Ok(()) => tracing::info!(path = %path.display(), "consumed installer marker"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => tracing::error!(%error, path = %path.display(), "failed to remove installer marker"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopSignal {
    /// SIGTERM or SIGINT.
    Terminate,
    /// SIGUSR1, systemd's `RestartKillSignal`.
    Restart,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemState {
    Running,
    Stopping,
    /// The lookup failed or gave an unexpected answer.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopOutcome {
    Keep,
    LiftToOff,
    LiftToBlocked,
}

/// Lifting needs positive evidence of a user stop; the uninstall marker overrides everything.
pub fn stop_outcome(
    signal: StopSignal,
    system: SystemState,
    markers: Markers,
    persisted: &PersistedKillswitch,
) -> StopOutcome {
    if markers.uninstall {
        return StopOutcome::LiftToOff;
    }
    let lockdown = persisted.settings.lockdown;
    let nothing_to_keep = persisted.secured.is_none() && !lockdown;
    if nothing_to_keep {
        return StopOutcome::LiftToOff;
    }
    let is_user_stop = signal == StopSignal::Terminate && system == SystemState::Running && !markers.upgrade;
    if !is_user_stop {
        return StopOutcome::Keep;
    }
    if lockdown {
        StopOutcome::LiftToBlocked
    } else {
        StopOutcome::LiftToOff
    }
}

/// Parses `systemctl is-system-running`.
#[cfg(target_os = "linux")]
pub fn system_state_from_systemctl(stdout: &str) -> SystemState {
    match stdout.trim() {
        // A failed unit leaves the system degraded; a user stop there must still lift.
        "running" | "degraded" => SystemState::Running,
        "stopping" => SystemState::Stopping,
        _ => SystemState::Unknown,
    }
}

/// Parses `kern.willshutdown`; None when the sysctl failed.
#[cfg(target_os = "macos")]
pub fn system_state_from_willshutdown(value: Option<i32>) -> SystemState {
    match value {
        Some(0) => SystemState::Running,
        Some(1) => SystemState::Stopping,
        _ => SystemState::Unknown,
    }
}

/// Bounded, so a hung lookup reads as unknown and keeps the block.
pub async fn query_system_state() -> SystemState {
    #[cfg(target_os = "linux")]
    let mut command = Command::new("systemctl");
    #[cfg(target_os = "linux")]
    command.arg("is-system-running");
    #[cfg(target_os = "macos")]
    let mut command = Command::new("/usr/sbin/sysctl");
    #[cfg(target_os = "macos")]
    command.args(["-n", "kern.willshutdown"]);
    // systemctl exits non-zero for every state but running, so only the output counts.
    let stdout = match tokio::time::timeout(SYSTEM_STATE_TIMEOUT, command.output()).await {
        Ok(Ok(output)) => String::from_utf8_lossy(&output.stdout).into_owned(),
        Ok(Err(error)) => {
            tracing::warn!(%error, "system state lookup failed");
            return SystemState::Unknown;
        }
        Err(_) => {
            tracing::warn!("system state lookup timed out");
            return SystemState::Unknown;
        }
    };
    parse_system_state(&stdout)
}

#[cfg(target_os = "linux")]
fn parse_system_state(stdout: &str) -> SystemState {
    system_state_from_systemctl(stdout)
}

#[cfg(target_os = "macos")]
fn parse_system_state(stdout: &str) -> SystemState {
    system_state_from_willshutdown(stdout.trim().parse().ok())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartupPlan {
    /// Nothing to keep: reset leftovers as before.
    Reset,
    /// Blocked before anything else; `resume` respawns the owner's worker with its target.
    Block {
        reason: ipc::BlockReason,
        resume: Option<Secured>,
    },
}

pub fn startup_plan(persisted: &Result<Option<PersistedKillswitch>, StateError>) -> StartupPlan {
    let persisted = match persisted {
        Ok(Some(persisted)) => persisted,
        Ok(None) => return StartupPlan::Reset,
        Err(_) => {
            return StartupPlan::Block {
                reason: ipc::BlockReason::StateUnreadable,
                resume: None,
            };
        }
    };
    if let Some(secured) = &persisted.secured {
        return StartupPlan::Block {
            reason: ipc::BlockReason::Reconnecting,
            resume: Some(secured.clone()),
        };
    }
    if persisted.settings.lockdown {
        return StartupPlan::Block {
            reason: ipc::BlockReason::Lockdown,
            resume: None,
        };
    }
    StartupPlan::Reset
}

/// What root does with the firewall before it reads the config or opens its socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupFirewall {
    Reset,
    /// After a reboot on macOS no firewall is left, so traffic flows until root blocks.
    BlockFirst,
}

pub fn startup_firewall(plan: &StartupPlan) -> StartupFirewall {
    match plan {
        StartupPlan::Reset => StartupFirewall::Reset,
        StartupPlan::Block { .. } => StartupFirewall::BlockFirst,
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EarlyBoot {
    Block,
    LeaveAlone,
}

/// Blocks exactly when the service's start would, so users who never connected see no boot-time block.
#[cfg(target_os = "linux")]
pub fn early_boot(persisted: &Result<Option<PersistedKillswitch>, StateError>) -> EarlyBoot {
    match startup_plan(persisted) {
        StartupPlan::Block { .. } => EarlyBoot::Block,
        StartupPlan::Reset => EarlyBoot::LeaveAlone,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkerExit {
    Clean,
    /// A sysexits code a respawn cannot fix.
    Permanent {
        cause: ipc::WorkerFailure,
    },
    /// Any other exit code or a signal.
    Crashed,
}

pub fn classify_worker_exit(status: ExitStatus) -> WorkerExit {
    if status.success() {
        return WorkerExit::Clean;
    }
    match status.code() {
        Some(code) if PERMANENT_WORKER_EXITS.contains(&code) => WorkerExit::Permanent {
            cause: ipc::WorkerFailure::from_exit_code(code),
        },
        Some(_) => WorkerExit::Crashed,
        None => {
            tracing::debug!(signal = status.signal(), "worker was killed by a signal");
            WorkerExit::Crashed
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkerExitAction {
    Respawn,
    RespawnAfterBackoff,
    /// Owner and target stay; `Status` shows the worker failed.
    StayBlocked {
        cause: ipc::WorkerFailure,
    },
    Forget,
    ExitService,
}

pub fn worker_exit_action(shutdown: Shutdown, exit: WorkerExit, persisted: &PersistedKillswitch) -> WorkerExitAction {
    let secured = persisted.secured.is_some();
    match (shutdown, exit) {
        (Shutdown::None, WorkerExit::Clean) => WorkerExitAction::Respawn,
        (Shutdown::None, WorkerExit::Crashed) if secured => WorkerExitAction::RespawnAfterBackoff,
        (Shutdown::None, WorkerExit::Permanent { cause }) if secured => WorkerExitAction::StayBlocked { cause },
        // A failed per-user init (CANTCREAT) or the owner killing its own worker; neither may take root down for everyone.
        (Shutdown::None, _) => WorkerExitAction::Forget,
        (Shutdown::Worker, _) => WorkerExitAction::Forget,
        (Shutdown::Service, _) => WorkerExitAction::ExitService,
        (Shutdown::RestartWorker, _) => WorkerExitAction::Respawn,
    }
}

/// Only the connect in force may arm: root sets its target before the worker's first arm request, and Disconnect clears it.
pub fn arm_request_is_current(shutdown: Shutdown, connect_in_force: bool) -> bool {
    matches!(shutdown, Shutdown::None) && connect_in_force
}

/// A Connect respawns the worker only here; elsewhere it needs a running worker.
pub fn is_worker_failed(policy: &ipc::Policy) -> bool {
    matches!(
        policy,
        ipc::Policy::Blocked {
            reason: ipc::BlockReason::WorkerFailed { .. }
        }
    )
}

/// The failure stays in Status until the respawned worker arms the killswitch, so repeated StartClient attempts don't flip it.
pub fn block_on_spawn(policy: &ipc::Policy, secured: bool) -> Option<ipc::BlockReason> {
    if !secured || is_worker_failed(policy) {
        return None;
    }
    Some(ipc::BlockReason::Reconnecting)
}

/// Clients repeat StartClient every few seconds while a permanent failure lasts; root already logged it once.
pub fn startup_log(policy: &ipc::Policy) -> StartupLog {
    if is_worker_failed(policy) {
        return StartupLog::QuietRetry;
    }
    StartupLog::Full
}

/// No retry limit: only a permanent exit or the user's Disconnect ends the retries.
pub fn respawn_backoff() -> ExponentialBackoff {
    ExponentialBuilder::default()
        .with_min_delay(Duration::from_secs(1))
        .with_max_delay(RESPAWN_MAX_DELAY)
        .without_max_times()
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secured() -> Secured {
        Secured {
            owner_uid: 1000,
            target: ipc::DestinationId::from("exit-a".to_string()),
            mode: ipc::Mode::Bootstrap,
        }
    }

    fn connected() -> PersistedKillswitch {
        PersistedKillswitch {
            secured: Some(secured()),
            settings: KillswitchSettings::default(),
        }
    }

    fn idle_in_lockdown() -> PersistedKillswitch {
        PersistedKillswitch {
            secured: None,
            settings: KillswitchSettings {
                lockdown: true,
                ..KillswitchSettings::default()
            },
        }
    }

    fn connected_in_lockdown() -> PersistedKillswitch {
        PersistedKillswitch {
            secured: Some(secured()),
            ..idle_in_lockdown()
        }
    }

    fn no_markers() -> Markers {
        Markers::default()
    }

    // Persisted state

    #[test]
    fn persisted_state_round_trips() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let state = connected_in_lockdown();
        store_at(dir.path(), &state)?;
        assert_eq!(load_at(dir.path())?, Some(state));
        Ok(())
    }

    #[test]
    fn persisted_state_is_written_owner_only() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        store_at(dir.path(), &connected())?;
        let path = dir.path().join(STATE_FILE);
        assert!(path.exists(), "{} was not written", path.display());
        assert_eq!(std::fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
        Ok(())
    }

    #[test]
    fn missing_state_file_reads_as_nothing_persisted() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        assert_eq!(load_at(dir.path())?, None);
        Ok(())
    }

    #[test]
    fn group_readable_state_file_is_untrusted() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(STATE_FILE);
        std::fs::write(&path, serde_json::to_vec(&connected())?)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
        let loaded = load_at(dir.path());
        assert!(matches!(loaded, Err(StateError::Untrusted { .. })), "{loaded:?}");
        Ok(())
    }

    // Files from other client versions may carry settings this one dropped.
    #[test]
    fn unknown_settings_keys_are_ignored() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(STATE_FILE);
        std::fs::write(
            &path,
            br#"{"secured":null,"settings":{"lockdown":true,"lan_lockdown":false,"retired":true}}"#,
        )?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        assert_eq!(load_at(dir.path())?, Some(idle_in_lockdown()));
        Ok(())
    }

    // Unlike the teardown record, a broken file must block instead of reading as "nothing persisted".
    #[test]
    fn garbage_state_file_is_unreadable_not_absent() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(STATE_FILE);
        std::fs::write(&path, b"not json")?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let loaded = load_at(dir.path());
        assert!(matches!(loaded, Err(StateError::Parse { .. })), "{loaded:?}");
        Ok(())
    }

    // Installer markers

    #[test]
    fn upgrade_marker_is_seen() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join(UPGRADE_MARKER), "1.6.0\n")?;
        let markers = read_markers_at(dir.path());
        assert_eq!(
            markers,
            Markers {
                upgrade: true,
                uninstall: false
            }
        );
        Ok(())
    }

    #[test]
    fn uninstall_marker_is_seen() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join(UNINSTALL_MARKER), "1.6.0\n")?;
        let markers = read_markers_at(dir.path());
        assert_eq!(
            markers,
            Markers {
                upgrade: false,
                uninstall: true
            }
        );
        Ok(())
    }

    #[test]
    fn markers_are_consumed_at_start() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join(UPGRADE_MARKER), "1.6.0\n")?;
        std::fs::write(dir.path().join(UNINSTALL_MARKER), "1.6.0\n")?;
        consume_markers_at(dir.path());
        assert!(!dir.path().join(UPGRADE_MARKER).exists(), "upgrade marker left behind");
        assert!(
            !dir.path().join(UNINSTALL_MARKER).exists(),
            "uninstall marker left behind"
        );
        Ok(())
    }

    // Lift matrix

    #[test]
    fn user_stop_lifts_to_off() {
        let outcome = stop_outcome(StopSignal::Terminate, SystemState::Running, no_markers(), &connected());
        assert_eq!(outcome, StopOutcome::LiftToOff);
    }

    #[test]
    fn user_stop_under_lockdown_lifts_to_blocked() {
        let outcome = stop_outcome(
            StopSignal::Terminate,
            SystemState::Running,
            no_markers(),
            &connected_in_lockdown(),
        );
        assert_eq!(outcome, StopOutcome::LiftToBlocked);
    }

    #[test]
    fn reboot_keeps_the_block() {
        let outcome = stop_outcome(StopSignal::Terminate, SystemState::Stopping, no_markers(), &connected());
        assert_eq!(outcome, StopOutcome::Keep);
    }

    #[test]
    fn service_restart_keeps_the_block() {
        let outcome = stop_outcome(StopSignal::Restart, SystemState::Running, no_markers(), &connected());
        assert_eq!(outcome, StopOutcome::Keep);
    }

    #[test]
    fn upgrade_marker_keeps_the_block_on_a_running_system() {
        let markers = Markers {
            upgrade: true,
            uninstall: false,
        };
        let outcome = stop_outcome(StopSignal::Terminate, SystemState::Running, markers, &connected());
        assert_eq!(outcome, StopOutcome::Keep);
    }

    // Lifting needs positive evidence.
    #[test]
    fn unknown_system_state_keeps_the_block() {
        let outcome = stop_outcome(StopSignal::Terminate, SystemState::Unknown, no_markers(), &connected());
        assert_eq!(outcome, StopOutcome::Keep);
    }

    #[test]
    fn uninstall_marker_lifts_to_off_over_lockdown_and_reboot() {
        let markers = Markers {
            upgrade: true,
            uninstall: true,
        };
        let outcome = stop_outcome(
            StopSignal::Terminate,
            SystemState::Stopping,
            markers,
            &connected_in_lockdown(),
        );
        assert_eq!(outcome, StopOutcome::LiftToOff);
    }

    #[test]
    fn lockdown_without_a_target_stays_blocked_on_reboot() {
        let outcome = stop_outcome(
            StopSignal::Terminate,
            SystemState::Stopping,
            no_markers(),
            &idle_in_lockdown(),
        );
        assert_eq!(outcome, StopOutcome::Keep);
    }

    #[test]
    fn nothing_secured_and_no_lockdown_stops_to_off() {
        let outcome = stop_outcome(
            StopSignal::Restart,
            SystemState::Stopping,
            no_markers(),
            &PersistedKillswitch::default(),
        );
        assert_eq!(outcome, StopOutcome::LiftToOff);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn systemctl_stopping_reads_as_stopping() {
        assert_eq!(system_state_from_systemctl("stopping\n"), SystemState::Stopping);
    }

    // A failed unit leaves the system degraded; a user stop there must still lift.
    #[cfg(target_os = "linux")]
    #[test]
    fn systemctl_running_or_degraded_reads_as_running() {
        assert_eq!(system_state_from_systemctl("running\n"), SystemState::Running);
        assert_eq!(system_state_from_systemctl("degraded\n"), SystemState::Running);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn systemctl_other_or_empty_reads_as_unknown() {
        assert_eq!(system_state_from_systemctl(""), SystemState::Unknown);
        assert_eq!(system_state_from_systemctl("maintenance\n"), SystemState::Unknown);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn willshutdown_one_reads_as_stopping() {
        assert_eq!(system_state_from_willshutdown(Some(1)), SystemState::Stopping);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn willshutdown_zero_reads_as_running() {
        assert_eq!(system_state_from_willshutdown(Some(0)), SystemState::Running);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn failed_willshutdown_reads_as_unknown() {
        assert_eq!(system_state_from_willshutdown(None), SystemState::Unknown);
    }

    // Startup

    #[test]
    fn secured_state_blocks_and_resumes_the_owner_target() {
        let plan = startup_plan(&Ok(Some(connected())));
        assert_eq!(
            plan,
            StartupPlan::Block {
                reason: ipc::BlockReason::Reconnecting,
                resume: Some(secured()),
            }
        );
    }

    #[test]
    fn lockdown_without_a_target_blocks_without_a_worker() {
        let plan = startup_plan(&Ok(Some(idle_in_lockdown())));
        assert_eq!(
            plan,
            StartupPlan::Block {
                reason: ipc::BlockReason::Lockdown,
                resume: None,
            }
        );
    }

    #[test]
    fn unreadable_state_blocks_without_a_worker() {
        let path = PathBuf::from(STATE_FILE);
        let causes = [
            StateError::Io {
                path: path.clone(),
                source: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
            },
            StateError::Parse {
                path: path.clone(),
                source: serde_json::from_str::<PersistedKillswitch>("not json").unwrap_err(),
            },
            StateError::Untrusted { path },
        ];
        for cause in causes {
            let plan = startup_plan(&Err(cause));
            assert_eq!(
                plan,
                StartupPlan::Block {
                    reason: ipc::BlockReason::StateUnreadable,
                    resume: None,
                }
            );
        }
    }

    #[test]
    fn nothing_persisted_resets_leftovers() {
        assert_eq!(startup_plan(&Ok(None)), StartupPlan::Reset);
        assert_eq!(
            startup_plan(&Ok(Some(PersistedKillswitch::default()))),
            StartupPlan::Reset
        );
    }

    #[test]
    fn a_start_that_keeps_the_block_applies_it_before_the_config_is_read() {
        let unreadable = Err(StateError::Untrusted {
            path: PathBuf::from(STATE_FILE),
        });
        for loaded in [Ok(Some(connected())), Ok(Some(idle_in_lockdown())), unreadable] {
            let plan = startup_plan(&loaded);
            assert_eq!(startup_firewall(&plan), StartupFirewall::BlockFirst, "{plan:?}");
        }
    }

    #[test]
    fn an_unsecured_start_resets_the_firewall() {
        assert_eq!(startup_firewall(&StartupPlan::Reset), StartupFirewall::Reset);
    }

    // Early boot

    #[cfg(target_os = "linux")]
    #[test]
    fn early_boot_blocks_a_secured_state() {
        assert_eq!(early_boot(&Ok(Some(connected()))), EarlyBoot::Block);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn early_boot_blocks_under_lockdown() {
        assert_eq!(early_boot(&Ok(Some(idle_in_lockdown()))), EarlyBoot::Block);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn early_boot_blocks_an_unreadable_state() {
        let unreadable = Err(StateError::Untrusted {
            path: PathBuf::from(STATE_FILE),
        });
        assert_eq!(early_boot(&unreadable), EarlyBoot::Block);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn early_boot_leaves_an_unsecured_host_alone() {
        assert_eq!(early_boot(&Ok(None)), EarlyBoot::LeaveAlone);
        assert_eq!(
            early_boot(&Ok(Some(PersistedKillswitch::default()))),
            EarlyBoot::LeaveAlone
        );
    }

    // Settings

    #[test]
    fn a_settings_change_touches_only_the_given_fields() {
        let current = KillswitchSettings {
            lockdown: false,
            lan_lockdown: true,
            allow_tailnet: true,
        };
        let changed = current.changed(SettingsChange {
            lockdown: Some(true),
            ..SettingsChange::default()
        });
        assert_eq!(
            changed,
            KillswitchSettings {
                lockdown: true,
                lan_lockdown: true,
                allow_tailnet: true,
            }
        );
        assert_eq!(current.changed(SettingsChange::default()), current);
    }

    #[test]
    fn allow_tailnet_changes_only_itself() {
        let current = KillswitchSettings {
            lockdown: true,
            lan_lockdown: false,
            allow_tailnet: false,
        };
        let changed = current.changed(SettingsChange {
            allow_tailnet: Some(true),
            ..SettingsChange::default()
        });
        assert_eq!(
            changed,
            KillswitchSettings {
                allow_tailnet: true,
                ..current
            }
        );
        assert!(!KillswitchSettings::default().allow_tailnet, "off by default");
    }

    #[test]
    fn allow_tailnet_is_reported() {
        let settings = KillswitchSettings {
            allow_tailnet: true,
            ..KillswitchSettings::default()
        };
        assert!(settings.reported().allow_tailnet);
    }

    #[test]
    fn turning_lockdown_on_while_off_blocks() {
        assert_eq!(lockdown_effect(&ipc::Policy::Off, true), LockdownEffect::Block);
        assert_eq!(lockdown_effect(&ipc::Policy::Off, false), LockdownEffect::Keep);
    }

    #[test]
    fn turning_lockdown_off_while_blocked_by_lockdown_goes_off() {
        let blocked = ipc::Policy::Blocked {
            reason: ipc::BlockReason::Lockdown,
        };
        assert_eq!(lockdown_effect(&blocked, false), LockdownEffect::Lift);
        assert_eq!(lockdown_effect(&blocked, true), LockdownEffect::Keep);
    }

    #[test]
    fn lockdown_changes_leave_a_connection_alone() {
        let policies = [
            ipc::Policy::Connecting,
            ipc::Policy::Connected,
            ipc::Policy::Blocked {
                reason: ipc::BlockReason::Reconnecting,
            },
            ipc::Policy::Blocked {
                reason: ipc::BlockReason::WorkerFailed {
                    cause: ipc::WorkerFailure::DataUnavailable,
                },
            },
            ipc::Policy::Blocked {
                reason: ipc::BlockReason::StateUnreadable,
            },
        ];
        for policy in policies {
            for lockdown in [true, false] {
                assert_eq!(lockdown_effect(&policy, lockdown), LockdownEffect::Keep, "{policy:?}");
            }
        }
    }

    #[test]
    fn disconnect_under_lockdown_returns_to_blocked() {
        let settings = idle_in_lockdown().settings;
        assert_eq!(
            policy_after_lift(&settings),
            ipc::Policy::Blocked {
                reason: ipc::BlockReason::Lockdown
            }
        );
    }

    fn state_unreadable() -> ipc::Policy {
        ipc::Policy::Blocked {
            reason: ipc::BlockReason::StateUnreadable,
        }
    }

    // Rewriting the file would end the block at the next start, and the caller must learn why nothing changed.
    #[test]
    fn a_settings_change_under_an_unreadable_state_is_refused() {
        let current = KillswitchSettings::default();
        let changes = [
            SettingsChange {
                lockdown: Some(true),
                ..SettingsChange::default()
            },
            SettingsChange {
                allow_tailnet: Some(true),
                ..SettingsChange::default()
            },
            SettingsChange::default(),
        ];
        for change in changes {
            let decision = settings_decision(&state_unreadable(), current, change);
            assert_eq!(decision, SettingsDecision::Refuse, "{change:?}");
        }
    }

    #[test]
    fn a_settings_change_is_stored() {
        let change = SettingsChange {
            lockdown: Some(true),
            ..SettingsChange::default()
        };
        let change = settings_decision(&ipc::Policy::Off, KillswitchSettings::default(), change);
        let expected = KillswitchSettings {
            lockdown: true,
            ..KillswitchSettings::default()
        };
        assert_eq!(change, SettingsDecision::Store(expected));
    }

    #[test]
    fn an_unchanged_setting_is_kept() {
        let change = SettingsChange {
            lockdown: Some(false),
            ..SettingsChange::default()
        };
        let change = settings_decision(&ipc::Policy::Off, KillswitchSettings::default(), change);
        assert_eq!(change, SettingsDecision::Keep);
    }

    #[test]
    fn disconnect_without_lockdown_goes_off() {
        assert_eq!(policy_after_lift(&KillswitchSettings::default()), ipc::Policy::Off);
    }

    #[test]
    fn lockdown_keeps_a_crashed_worker_on_the_reconnect_path() {
        let action = worker_exit_action(Shutdown::None, WorkerExit::Crashed, &connected_in_lockdown());
        assert_eq!(action, WorkerExitAction::RespawnAfterBackoff);
    }

    #[test]
    fn lan_lockdown_comes_from_the_persisted_settings() {
        let persisted = PersistedKillswitch {
            secured: None,
            settings: KillswitchSettings {
                lan_lockdown: true,
                ..KillswitchSettings::default()
            },
        };
        assert!(lan_lockdown_in_force(&Ok(Some(persisted))));
        assert!(!lan_lockdown_in_force(&Ok(Some(connected()))));
    }

    #[test]
    fn unreadable_state_locks_the_lan() {
        let unreadable = Err(StateError::Untrusted {
            path: PathBuf::from(STATE_FILE),
        });
        assert!(lan_lockdown_in_force(&unreadable));
    }

    #[test]
    fn nothing_persisted_leaves_the_lan_open() {
        assert!(!lan_lockdown_in_force(&Ok(None)));
    }

    // Arm requests

    #[test]
    fn an_arm_request_after_disconnect_is_ignored() {
        assert!(!arm_request_is_current(Shutdown::None, false));
    }

    #[test]
    fn an_arm_request_during_a_stop_is_ignored() {
        for shutdown in [Shutdown::Worker, Shutdown::RestartWorker, Shutdown::Service] {
            assert!(!arm_request_is_current(shutdown, true), "{shutdown:?}");
        }
    }

    #[test]
    fn the_connect_in_force_may_arm() {
        assert!(arm_request_is_current(Shutdown::None, true));
    }

    // Worker exit

    fn exited_with(code: i32) -> ExitStatus {
        ExitStatus::from_raw(code << 8)
    }

    #[test]
    fn worker_exit_codes_are_classified() {
        assert_eq!(classify_worker_exit(exited_with(0)), WorkerExit::Clean);
        assert_eq!(
            classify_worker_exit(exited_with(exitcode::CANTCREAT)),
            WorkerExit::Permanent {
                cause: ipc::WorkerFailure::DataUnavailable
            }
        );
        assert_eq!(
            classify_worker_exit(exited_with(exitcode::NOPERM)),
            WorkerExit::Permanent {
                cause: ipc::WorkerFailure::IdentityRejected
            }
        );
        assert_eq!(classify_worker_exit(exited_with(exitcode::OSERR)), WorkerExit::Crashed);
    }

    #[test]
    fn a_worker_killed_by_a_signal_crashed() {
        assert_eq!(classify_worker_exit(ExitStatus::from_raw(9)), WorkerExit::Crashed);
    }

    #[test]
    fn secured_worker_crash_respawns_after_a_backoff() {
        let action = worker_exit_action(Shutdown::None, WorkerExit::Crashed, &connected());
        assert_eq!(action, WorkerExitAction::RespawnAfterBackoff);
    }

    #[test]
    fn secured_worker_with_a_permanent_exit_stays_blocked() {
        let cause = ipc::WorkerFailure::DataUnavailable;
        let exit = WorkerExit::Permanent { cause };
        let action = worker_exit_action(Shutdown::None, exit, &connected());
        assert_eq!(action, WorkerExitAction::StayBlocked { cause });
    }

    #[test]
    fn unsecured_worker_crash_forgets_its_owner() {
        let action = worker_exit_action(Shutdown::None, WorkerExit::Crashed, &PersistedKillswitch::default());
        assert_eq!(action, WorkerExitAction::Forget);
    }

    #[test]
    fn requested_worker_stop_forgets_its_owner_even_when_secured() {
        let action = worker_exit_action(Shutdown::Worker, WorkerExit::Clean, &connected());
        assert_eq!(action, WorkerExitAction::Forget);
    }

    fn worker_failed() -> ipc::Policy {
        ipc::Policy::Blocked {
            reason: ipc::BlockReason::WorkerFailed {
                cause: ipc::WorkerFailure::DataUnavailable,
            },
        }
    }

    #[test]
    fn a_permanent_worker_failure_is_recognised() {
        assert!(is_worker_failed(&worker_failed()));
    }

    #[test]
    fn other_policies_are_no_worker_failure() {
        let reconnecting = ipc::Policy::Blocked {
            reason: ipc::BlockReason::Reconnecting,
        };
        for policy in [ipc::Policy::Off, reconnecting] {
            assert!(!is_worker_failed(&policy), "{policy:?}");
        }
    }

    // Clients repeat StartClient while the failure lasts; each attempt must not flip Status.
    #[test]
    fn a_respawn_keeps_a_permanent_worker_failure_in_status() {
        assert_eq!(block_on_spawn(&worker_failed(), true), None);
    }

    #[test]
    fn a_retry_after_a_permanent_failure_starts_quietly() {
        assert_eq!(startup_log(&worker_failed()), StartupLog::QuietRetry);
    }

    #[test]
    fn other_spawns_log_their_startup_in_full() {
        let reconnecting = ipc::Policy::Blocked {
            reason: ipc::BlockReason::Reconnecting,
        };
        for policy in [ipc::Policy::Off, ipc::Policy::Connected, reconnecting] {
            assert_eq!(startup_log(&policy), StartupLog::Full, "{policy:?}");
        }
    }

    #[test]
    fn a_respawn_of_a_secured_worker_otherwise_reconnects() {
        let reconnecting = ipc::Policy::Blocked {
            reason: ipc::BlockReason::Reconnecting,
        };
        for policy in [ipc::Policy::Off, ipc::Policy::Connected, reconnecting] {
            assert_eq!(
                block_on_spawn(&policy, true),
                Some(ipc::BlockReason::Reconnecting),
                "{policy:?}"
            );
        }
    }

    #[test]
    fn a_respawn_of_an_unsecured_worker_keeps_the_policy() {
        assert_eq!(block_on_spawn(&ipc::Policy::Off, false), None);
    }

    #[test]
    fn respawn_backoff_grows_from_one_second_to_a_thirty_second_cap() {
        let delays: Vec<Duration> = respawn_backoff().take(8).collect();
        assert_eq!(delays[0], Duration::from_secs(1));
        assert_eq!(delays[1], Duration::from_secs(2));
        assert_eq!(delays[7], Duration::from_secs(30));
    }
}
