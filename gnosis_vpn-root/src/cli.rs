use clap::Parser;
use url::Url;

use std::path::PathBuf;

use gnosis_vpn_lib::dirs::UserDirs;
use gnosis_vpn_lib::worker_params::{self, SpawnParams};
use gnosis_vpn_lib::{config, hopr, logging};

use crate::{ENV_VAR_PID_FILE, worker};
#[cfg(target_os = "macos")]
use gnosis_vpn_lib::worker_identity;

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

    /// CoW Protocol orderbook URL used by the gasless xDAI refuel
    #[arg(long, env = hopr::ENV_VAR_COW_API_URL, default_value = hopr::DEFAULT_COW_API_URL)]
    pub cow_api_url: Url,

    /// Allow insecure non-private connections (only for testing purposes)
    #[arg(long)]
    pub allow_insecure: bool,

    /// Allow experimental multi-hop connections with 2+ hops (only for testing purposes)
    #[arg(long)]
    pub allow_experimental: bool,

    /// The gid the worker runs on; the killswitch lets out exactly this gid. Chosen by the installer.
    #[cfg(target_os = "macos")]
    #[arg(long, env = worker_identity::ENV_VAR_WORKER_GID)]
    pub worker_gid: u32,
}

/// The early-boot oneshot runs without the service's environment, so it takes only the config path.
#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Parser)]
pub struct EarlyBootCli {
    /// Apply the Blocked firewall before the network comes up, then exit
    #[arg(long, required = true)]
    pub early_boot_block: bool,

    /// General configuration file
    #[arg(
        short,
        long,
        env = config::ENV_VAR,
        default_value = config::DEFAULT_PATH,
        )]
    pub config_path: PathBuf,
}

pub enum Invocation {
    Service(Box<Cli>),
    #[cfg(target_os = "linux")]
    EarlyBootBlock(EarlyBootCli),
}

#[cfg(target_os = "linux")]
pub const EARLY_BOOT_FLAG: &str = "--early-boot-block";

pub fn parse() -> Invocation {
    #[cfg(target_os = "linux")]
    if std::env::args().any(|arg| arg == EARLY_BOOT_FLAG) {
        return Invocation::EarlyBootBlock(EarlyBootCli::parse());
    }
    Invocation::Service(Box::new(Cli::parse()))
}

impl Cli {
    /// The worker's view of these arguments and its owner's dirs.
    pub fn spawn_params(&self, user_dirs: UserDirs) -> SpawnParams {
        let allow = worker_params::AllowFlags {
            insecure: self.allow_insecure,
            experimental: self.allow_experimental,
        };

        SpawnParams::new(allow, self.hopr_blokli_url.clone(), self.cow_api_url.clone(), user_dirs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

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

    #[cfg(target_os = "linux")]
    fn minimum_args() -> Vec<&'static str> {
        base_args()
    }

    #[cfg(target_os = "macos")]
    fn minimum_args() -> Vec<&'static str> {
        [base_args(), vec!["--worker-gid", "26486"]].concat()
    }

    #[test]
    fn parses_cli_with_minimum_arguments() -> anyhow::Result<()> {
        let args = Cli::try_parse_from(minimum_args())?;
        assert_eq!(args.hopr_blokli_url.as_str(), "https://blokli.example.com/");

        Ok(())
    }

    // Read off the definition: a parse would pick up GNOSISVPN_COW_API_URL from the environment.
    #[test]
    fn cow_api_url_defaults_to_the_production_orderbook() {
        let command = Cli::command();
        let arg = command
            .get_arguments()
            .find(|arg| arg.get_id() == "cow_api_url")
            .expect("cow_api_url argument");
        assert_eq!(arg.get_default_values(), [hopr::DEFAULT_COW_API_URL]);
    }

    /// The installer owns the worker gid; root has no default to fall back to.
    #[cfg(target_os = "macos")]
    #[test]
    fn rejects_cli_without_a_worker_gid() {
        assert!(Cli::try_parse_from(base_args()).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn early_boot_block_needs_no_service_arguments() -> anyhow::Result<()> {
        let args = EarlyBootCli::try_parse_from(["gnosis_vpn-root", EARLY_BOOT_FLAG])?;
        assert!(args.early_boot_block);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn early_boot_block_refuses_service_arguments() {
        let mut args = base_args();
        args.push(EARLY_BOOT_FLAG);
        assert!(EarlyBootCli::try_parse_from(args).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_service_refuses_the_early_boot_flag() {
        let mut args = minimum_args();
        args.push(EARLY_BOOT_FLAG);
        assert!(Cli::try_parse_from(args).is_err());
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
}
