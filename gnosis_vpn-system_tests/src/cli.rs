use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;
use url::Url;

#[derive(Debug, Parser)]
#[command(author, version, about, long_about = None)]
pub struct Cli {
    #[command(flatten)]
    pub shared: SharedArgs,
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    Download(DownloadArgs),
}

#[derive(Debug, Clone, Args)]
pub struct SharedArgs {
    /// Blokli URL used by the system tests.
    #[arg(
        long = "blokliUrl",
        env = "SYSTEM_TEST_BLOKLI_URL",
        value_name = "URL",
        default_value = "https://blokli.piz-palu.gnosisvpn.io/"
    )]
    pub blokli_url: Url,

    /// Allow insecure connections (e.g., self-signed certificates).
    #[arg(long = "allowInsecure", env = "SYSTEM_TEST_ALLOW_INSECURE", default_value_t = false)]
    pub allow_insecure: bool,

    /// Allow experimental multi-hop connections with 2+ hops.
    #[arg(
        long = "allowExperimental",
        env = "SYSTEM_TEST_ALLOW_EXPERIMENTAL",
        default_value_t = false
    )]
    pub allow_experimental: bool,

    /// The user the worker runs as; root refuses to start a worker for root itself.
    #[arg(
        long = "workerUser",
        env = "SYSTEM_TEST_WORKER_USER",
        value_name = "NAME",
        default_value = "gvpn-test"
    )]
    pub worker_user: String,

    /// The `vpn-smoke-test.sh` run through the tunnel once connected.
    #[arg(long = "smokeTest", env = "SYSTEM_TEST_SMOKE_TEST_SCRIPT", value_name = "PATH")]
    pub smoke_test: PathBuf,

    /// Markdown file the run's summary is appended to, e.g. GitHub's `$GITHUB_STEP_SUMMARY`.
    #[arg(long = "summaryFile", value_name = "PATH")]
    pub summary_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, Args)]
pub struct DownloadArgs {
    /// Minimum download size in bytes used for the connectivity check.
    #[arg(
        long = "minSizeBytes",
        env = "SYSTEM_TEST_DOWNLOAD_MIN_SIZE_BYTES",
        value_name = "SIZE_IN_BYTES",
        default_value = "16000"
    )]
    pub min_size_bytes: u64,

    /// Number of download attempts, each time multiplying the download size by size_factor
    #[arg(
        long = "attempts",
        env = "SYSTEM_TEST_DOWNLOAD_ATTEMPTS",
        value_name = "ATTEMPTS",
        default_value = "5"
    )]
    pub attempts: u32,

    /// Factor to multiply the download size after each attempt.
    #[arg(
        long = "sizeFactor",
        env = "SYSTEM_TEST_DOWNLOAD_SIZE_FACTOR",
        value_name = "SIZE_FACTOR",
        default_value = "2"
    )]
    pub size_factor: u32,

    /// Number of repetitions per file size when measuring download performance.
    #[arg(
        long = "downloadRepetitions",
        env = "SYSTEM_TEST_DOWNLOAD_REPETITIONS",
        value_name = "REPETITIONS",
        default_value = "5"
    )]
    pub repetitions: usize,
}
