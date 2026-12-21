use std::path::PathBuf;

use clap::Parser;
use gnosis_vpn_lib::logging::{self, StartupLog};

/// Gnosis VPN system service - client application for Gnosis VPN connections
#[derive(Clone, Debug, Parser)]
#[command(version)]
pub struct Cli {
    #[arg(
        long,
        env = logging::ENV_VAR_LOG_FILE,
    )]
    pub log_file: Option<PathBuf>,

    #[arg(long, env = logging::ENV_VAR_STARTUP_LOG, default_value = "full")]
    pub startup_log: StartupLog,
}

pub fn parse() -> Cli {
    Cli::parse()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_log_defaults_to_full_and_takes_root_s_value() {
        let default = Cli::try_parse_from(["gnosis_vpn-worker"]).unwrap();
        assert_eq!(default.startup_log, StartupLog::Full);
        let quiet = StartupLog::QuietRetry.as_str();
        let retry = Cli::try_parse_from(["gnosis_vpn-worker", "--startup-log", quiet]).unwrap();
        assert_eq!(retry.startup_log, StartupLog::QuietRetry);
    }
}
