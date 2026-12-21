use thiserror::Error;
use tracing::{Metadata, Subscriber};
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::filter::{FilterFn, LevelFilter, filter_fn};
use tracing_subscriber::fmt::writer::BoxMakeWriter;
use tracing_subscriber::{EnvFilter, Layer, fmt, prelude::*, reload};

use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::str::FromStr;

use crate::dirs;

pub type FileFmtLayer =
    fmt::Layer<tracing_subscriber::Registry, fmt::format::DefaultFields, fmt::format::Format, BoxMakeWriter>;

pub type LogReloadHandle = reload::Handle<FileFmtLayer, tracing_subscriber::Registry>;

const DEFAULT_LOG_FILTER: &str = "info";
/// hoprnet logs a SURB round-trip summary here at INFO on every one-second flush while traffic flows.
const SURB_TELEMETRY_TARGET: &str = "hopr_transport::protocol::surb_telemetry";
pub const ENV_VAR_LOG_FILE: &str = "GNOSISVPN_LOG_FILE";
pub const ENV_VAR_STARTUP_LOG: &str = "GNOSISVPN_STARTUP_LOG";

/// How loudly a worker logs until it gets past its startup failure points.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupLog {
    Full,
    /// Root respawns after a permanent failure it already logged; a repeat of it goes to debug.
    QuietRetry,
}

#[derive(Debug, Error)]
#[error("unknown startup log mode {0:?}")]
pub struct UnknownStartupLog(String);

impl StartupLog {
    pub fn as_str(self) -> &'static str {
        match self {
            StartupLog::Full => "full",
            StartupLog::QuietRetry => "quiet-retry",
        }
    }
}

impl FromStr for StartupLog {
    type Err = UnknownStartupLog;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "full" => Ok(StartupLog::Full),
            "quiet-retry" => Ok(StartupLog::QuietRetry),
            other => Err(UnknownStartupLog(other.to_string())),
        }
    }
}

/// Root's log layer: append to one file that logrotate/newsyslog rotate, after which SIGHUP calls this again to reopen it.
pub fn make_file_fmt_layer(log_path: &Path) -> Result<FileFmtLayer, std::io::Error> {
    if let Some(parent) = log_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o644)
        .open(log_path)?;
    Ok(fmt::layer().with_writer(BoxMakeWriter::new(file)).with_ansi(false))
}

/// Root passes `<logs>/worker.log`; the appender writes `worker.log.YYYY-MM-DD` next to it.
pub const WORKER_LOG_FILE: &str = "worker.log";
/// Generations the worker keeps of its daily files.
pub const WORKER_MAX_LOG_FILES: usize = 7;

/// The worker's log layer: lives in the user's own log dir, so it rotates itself instead of relying on a system rotator.
pub fn make_rolling_fmt_layer(log_path: &Path) -> Result<FileFmtLayer, std::io::Error> {
    let (Some(log_dir), Some(prefix)) = (log_path.parent(), log_path.file_name()) else {
        return Err(std::io::Error::other("log file path has no directory or file name"));
    };
    dirs::ensure_private_dir(log_dir, log_dir)?;
    let appender = RollingFileAppender::builder()
        .rotation(Rotation::DAILY)
        .filename_prefix(prefix.to_string_lossy())
        .max_log_files(WORKER_MAX_LOG_FILES)
        .build(log_dir)
        .map_err(std::io::Error::other)?;
    Ok(fmt::layer().with_writer(BoxMakeWriter::new(appender)).with_ansi(false))
}

/// Installs the file layer, or stdout when it could not be opened: a log must never keep the client from running.
pub fn setup_file_or_stdout(log_path: &Path, layer: Result<FileFmtLayer, std::io::Error>) -> Option<LogReloadHandle> {
    match layer {
        Ok(layer) => Some(setup_log_file(layer)),
        Err(err) => {
            // No subscriber exists yet and RUST_LOG must not be able to hide this line.
            eprintln!(
                "log file {} not writable ({err}), logging to stdout only",
                log_path.display()
            );
            setup_stdout();
            None
        }
    }
}

/// Installs the global subscriber with a reloadable file layer and the `RUST_LOG` filter (default `info`).
pub fn setup_log_file(file_fmt_layer: FileFmtLayer) -> LogReloadHandle {
    let filter = log_filter(rust_log().as_deref());
    let (reload_layer, reload_handle): (
        reload::Layer<FileFmtLayer, tracing_subscriber::Registry>,
        LogReloadHandle,
    ) = reload::Layer::new(file_fmt_layer);
    tracing_subscriber::registry().with(reload_layer).with(filter).init();
    reload_handle
}

/// Installs the global subscriber writing to stdout with the `RUST_LOG` filter (default `info`).
pub fn setup_stdout() {
    let filter = log_filter(rust_log().as_deref());
    tracing_subscriber::registry()
        .with(fmt::layer().with_ansi(true))
        .with(filter)
        .init();
}

fn rust_log() -> Option<String> {
    std::env::var(EnvFilter::DEFAULT_ENV).ok()
}

/// `RUST_LOG`, or `info` when it is unset or invalid, without hoprnet's SURB flush tick unless `RUST_LOG` names its module.
fn log_filter<S: Subscriber>(rust_log: Option<&str>) -> impl Layer<S> {
    let env_filter = rust_log
        .and_then(|directives| EnvFilter::try_new(directives).ok())
        .unwrap_or_else(|| EnvFilter::new(DEFAULT_LOG_FILTER));
    let user_asked_for_surb_telemetry = rust_log.is_some_and(names_surb_telemetry);
    let tick_filter = (!user_asked_for_surb_telemetry).then(surb_flush_tick_filter);
    env_filter.and_then(tick_filter)
}

/// Like `EnvFilter`, a directive's target matches every target it is a prefix of.
fn names_surb_telemetry(directives: &str) -> bool {
    directives.split(',').any(|directive| {
        let target = directive.split(['=', '[']).next().unwrap_or_default().trim();
        let is_bare_level = target.parse::<LevelFilter>().is_ok();
        !target.is_empty() && !is_bare_level && SURB_TELEMETRY_TARGET.starts_with(target)
    })
}

fn surb_flush_tick_filter() -> FilterFn<fn(&Metadata<'_>) -> bool> {
    // The tick is the module's only event with `legs`; its relayer verdicts are state changes and stay.
    filter_fn(|metadata| !(metadata.target() == SURB_TELEMETRY_TARGET && metadata.fields().field("legs").is_some()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_log_survives_the_env_hop() {
        for mode in [StartupLog::Full, StartupLog::QuietRetry] {
            assert_eq!(mode.as_str().parse::<StartupLog>().unwrap(), mode);
        }
        assert!("loud".parse::<StartupLog>().is_err());
    }

    #[test]
    fn file_layer_creates_the_parent_and_the_rolling_layer_the_private_dir() {
        let dir = tempfile::tempdir().unwrap();
        assert!(make_file_fmt_layer(&dir.path().join("root/gnosisvpn.log")).is_ok());
        assert!(dir.path().join("root").is_dir());
        assert!(make_rolling_fmt_layer(&dir.path().join("worker/worker.log")).is_ok());
        assert!(dir.path().join("worker").is_dir());
    }

    #[test]
    fn an_unwritable_location_is_an_error_not_a_panic() {
        // A file where a directory is needed makes both opens fail without needing privileges.
        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, "x").unwrap();
        assert!(make_file_fmt_layer(&blocker.join("gnosisvpn.log")).is_err());
        assert!(make_rolling_fmt_layer(&blocker.join("worker.log")).is_err());
        assert!(make_rolling_fmt_layer(std::path::Path::new("/")).is_err());
    }

    #[derive(Clone, Default)]
    struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("lock").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// What the filter for `rust_log` lets through of hoprnet's flush tick and a relayer verdict, mirroring their call sites.
    fn surb_telemetry_lines(rust_log: Option<&str>) -> String {
        let captured = Captured::default();
        let writer = {
            let captured = captured.clone();
            move || captured.clone()
        };
        let subscriber = tracing_subscriber::registry()
            .with(fmt::layer().with_writer(writer).with_ansi(false))
            .with(log_filter(rust_log));
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: SURB_TELEMETRY_TARGET, legs = 2, expected = 4, observed = 4, "surb round-trip flush tick");
            tracing::info!(target: SURB_TELEMETRY_TARGET, relayer = "r1", "relayer judged dead");
        });
        String::from_utf8(captured.0.lock().expect("lock").clone()).expect("utf8")
    }

    // The tick is logged every second while traffic flows; the verdicts around it are state changes.
    #[test]
    fn the_default_level_drops_the_surb_flush_tick_but_keeps_relayer_verdicts() {
        for rust_log in [None, Some("info"), Some("debug"), Some("not a filter ===")] {
            let lines = surb_telemetry_lines(rust_log);
            assert!(!lines.contains("flush tick"), "{rust_log:?}: {lines}");
            assert!(lines.contains("relayer judged dead"), "{rust_log:?}: {lines}");
        }
    }

    #[test]
    fn a_directive_naming_the_surb_telemetry_module_keeps_the_flush_tick() {
        for rust_log in [
            "info,hopr_transport=debug",
            "info,hopr_transport::protocol::surb_telemetry=info",
        ] {
            let lines = surb_telemetry_lines(Some(rust_log));
            assert!(lines.contains("flush tick"), "{rust_log}: {lines}");
        }
    }
}
