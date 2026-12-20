//! Killswitch crash survival (docs/killswitch-policy.md). Red phase: bodies mirror today, tests state the target.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use std::path::{Path, PathBuf};

use gnosis_vpn_ipc as ipc;

use crate::Shutdown;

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

/// Persisted for C3 and C4; C1 changes none of them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillswitchSettings {
    pub lockdown: bool,
    pub lan_lockdown: bool,
    pub allow_tailnet: bool,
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

pub fn store_at(_dir: &Path, _state: &PersistedKillswitch) -> Result<(), StateError> {
    Ok(())
}

pub fn load_at(_dir: &Path) -> Result<Option<PersistedKillswitch>, StateError> {
    Ok(None)
}

/// Installer markers present at SIGTERM.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Markers {
    pub upgrade: bool,
    pub uninstall: bool,
}

pub fn read_markers_at(_dir: &Path) -> Markers {
    Markers::default()
}

pub fn consume_markers_at(_dir: &Path) {}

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

pub fn stop_outcome(
    _signal: StopSignal,
    _system: SystemState,
    _markers: Markers,
    _persisted: &PersistedKillswitch,
) -> StopOutcome {
    StopOutcome::LiftToOff
}

/// Parses `systemctl is-system-running`.
#[cfg(target_os = "linux")]
pub fn system_state_from_systemctl(_stdout: &str) -> SystemState {
    SystemState::Running
}

/// Parses `kern.willshutdown`; None when the sysctl failed.
#[cfg(target_os = "macos")]
pub fn system_state_from_willshutdown(_value: Option<i32>) -> SystemState {
    SystemState::Running
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockReason {
    Reconnecting,
    Lockdown,
    StateUnreadable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartupPlan {
    /// Nothing to keep: reset leftovers as before.
    Reset,
    /// Blocked before anything else; `resume` respawns the owner's worker with its target.
    Block {
        reason: BlockReason,
        resume: Option<Secured>,
    },
}

pub fn startup_plan(_persisted: Result<Option<PersistedKillswitch>, StateError>) -> StartupPlan {
    StartupPlan::Reset
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkerExit {
    Clean,
    FailedBeforeCore,
    FailedAfterCore,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkerExitAction {
    Respawn,
    /// Owner and target stay; `Status` shows the worker failed.
    StayBlocked,
    Forget,
    ExitService,
}

pub fn worker_exit_action(shutdown: Shutdown, exit: WorkerExit, _persisted: &PersistedKillswitch) -> WorkerExitAction {
    match shutdown {
        Shutdown::None => match exit {
            WorkerExit::Clean => WorkerExitAction::Respawn,
            WorkerExit::FailedBeforeCore | WorkerExit::FailedAfterCore => WorkerExitAction::Forget,
        },
        Shutdown::Worker => WorkerExitAction::Forget,
        Shutdown::Service => WorkerExitAction::ExitService,
        Shutdown::RestartWorker => WorkerExitAction::Respawn,
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    const STATE_FILE: &str = "killswitch.json";
    const UPGRADE_MARKER: &str = "upgrade-pending";
    const UNINSTALL_MARKER: &str = "uninstall-pending";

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
        let plan = startup_plan(Ok(Some(connected())));
        assert_eq!(
            plan,
            StartupPlan::Block {
                reason: BlockReason::Reconnecting,
                resume: Some(secured()),
            }
        );
    }

    #[test]
    fn lockdown_without_a_target_blocks_without_a_worker() {
        let plan = startup_plan(Ok(Some(idle_in_lockdown())));
        assert_eq!(
            plan,
            StartupPlan::Block {
                reason: BlockReason::Lockdown,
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
            let plan = startup_plan(Err(cause));
            assert_eq!(
                plan,
                StartupPlan::Block {
                    reason: BlockReason::StateUnreadable,
                    resume: None,
                }
            );
        }
    }

    #[test]
    fn nothing_persisted_resets_leftovers() {
        assert_eq!(startup_plan(Ok(None)), StartupPlan::Reset);
        assert_eq!(
            startup_plan(Ok(Some(PersistedKillswitch::default()))),
            StartupPlan::Reset
        );
    }

    // Worker exit

    #[test]
    fn secured_worker_crash_respawns() {
        let action = worker_exit_action(Shutdown::None, WorkerExit::FailedAfterCore, &connected());
        assert_eq!(action, WorkerExitAction::Respawn);
    }

    // A failed respawn counts as a failure before the core: no respawn loop.
    #[test]
    fn secured_worker_failing_before_its_core_stays_blocked() {
        let action = worker_exit_action(Shutdown::None, WorkerExit::FailedBeforeCore, &connected());
        assert_eq!(action, WorkerExitAction::StayBlocked);
    }

    #[test]
    fn unsecured_worker_crash_forgets_its_owner() {
        let action = worker_exit_action(
            Shutdown::None,
            WorkerExit::FailedAfterCore,
            &PersistedKillswitch::default(),
        );
        assert_eq!(action, WorkerExitAction::Forget);
    }

    #[test]
    fn requested_worker_stop_forgets_its_owner_even_when_secured() {
        let action = worker_exit_action(Shutdown::Worker, WorkerExit::Clean, &connected());
        assert_eq!(action, WorkerExitAction::Forget);
    }
}
