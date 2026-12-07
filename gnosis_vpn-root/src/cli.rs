use clap::Parser;
use url::Url;

use std::net::Ipv4Addr;
use std::path::PathBuf;

use gnosis_vpn_lib::dirs::UserDirs;
use gnosis_vpn_lib::worker_params::{self, SpawnParams};
use gnosis_vpn_lib::{config, hopr, logging};

use crate::{ENV_VAR_PID_FILE, worker};

/// Gnosis VPN system service - client application for Gnosis VPN connections
#[derive(Clone, Debug, Parser)]
#[command(version)]
pub struct Cli {
    /// Socket path for communication with this service
    #[arg(
        short,
        long,
        env = gnosis_vpn_ipc::ENV_VAR,
        default_value = gnosis_vpn_ipc::DEFAULT_PATH
    )]
    pub socket_path: PathBuf,

    /// General configuration file
    #[arg(
        short,
        long,
        env = config::ENV_VAR,
        default_value = config::DEFAULT_PATH,
        )]
    pub config_path: PathBuf,

    /// Log file path - provide if you want the service to manage the log file
    #[arg(
        long,
        env = logging::ENV_VAR_LOG_FILE,
    )]
    pub log_file: Option<PathBuf>,

    /// PID file path - needed if cannot get the process id otherwise
    #[arg(
        long,
        env = ENV_VAR_PID_FILE,
    )]
    pub pid_file: Option<PathBuf>,

    /// Path to the worker binary
    #[arg(long, env = worker::ENV_VAR_WORKER_BINARY, default_value = worker::DEFAULT_WORKER_BINARY)]
    pub worker_binary: PathBuf,

    /// Hopr Blokli URL used for on chain queries
    #[arg(long, env = hopr::ENV_VAR_BLOKLI_URL)]
    pub hopr_blokli_url: Url,

    /// Allow insecure non-private connections (only for testing purposes)
    #[arg(long)]
    pub allow_insecure: bool,

    /// Allow experimental multi-hop connections with 2+ hops (only for testing purposes)
    #[arg(long)]
    pub allow_experimental: bool,

    /// Trust the cached Safe as is and never deploy one: for test nodes in a Safe they do not own
    #[arg(long)]
    pub use_shared_safe: bool,
}

pub fn parse() -> Cli {
    Cli::parse()
}

impl Cli {
    /// The worker's view of these arguments, its owner's dirs and the Blokli pin while the killswitch blocks DNS.
    pub fn spawn_params(&self, pinned_blokli_ip: Option<Ipv4Addr>, user_dirs: UserDirs) -> SpawnParams {
        let allow = worker_params::AllowFlags {
            insecure: self.allow_insecure,
            experimental: self.allow_experimental,
            shared_safe: self.use_shared_safe,
        };

        SpawnParams::new(allow, self.hopr_blokli_url.clone(), pinned_blokli_ip, user_dirs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_args() -> Vec<&'static str> {
        vec![
            "gnosis_vpn",
            "--socket-path",
            "/tmp/gnosis.socket",
            "--config-path",
            "/tmp/gnosis.toml",
            // required since edgli dropped its production default
            "--hopr-blokli-url",
            "https://blokli.example.com",
        ]
    }

    #[test]
    fn parses_cli_with_minimum_arguments() -> anyhow::Result<()> {
        let args = Cli::try_parse_from(base_args())?;
        assert_eq!(args.hopr_blokli_url.as_str(), "https://blokli.example.com/");

        Ok(())
    }

    /// There is deliberately no fallback Blokli endpoint: a deployment must say which one it talks to.
    #[test]
    fn rejects_cli_without_a_blokli_url() {
        let args = [
            "gnosis_vpn",
            "--socket-path",
            "/tmp/gnosis.socket",
            "--config-path",
            "/tmp/gnosis.toml",
        ];
        assert!(Cli::try_parse_from(args).is_err());
    }

    fn worker_params(args: Vec<&str>) -> anyhow::Result<worker_params::WorkerParams> {
        let cli = Cli::try_parse_from(args)?;
        let dirs = gnosis_vpn_lib::dirs::user_dirs(std::path::Path::new("/tmp"));
        let spawn = cli.spawn_params(None, dirs);
        Ok(worker_params::WorkerParams::new(
            spawn,
            Ipv4Addr::LOCALHOST,
            "jura-dev".to_string(),
        )?)
    }

    #[test]
    fn the_cached_safe_is_checked_on_chain_by_default() -> anyhow::Result<()> {
        assert!(!worker_params(base_args())?.use_shared_safe());

        Ok(())
    }

    #[test]
    fn use_shared_safe_reaches_the_worker() -> anyhow::Result<()> {
        let mut args = base_args();
        args.push("--use-shared-safe");

        assert!(worker_params(args)?.use_shared_safe());

        Ok(())
    }
}
