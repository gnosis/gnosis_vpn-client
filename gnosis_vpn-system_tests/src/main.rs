mod cli;
mod download;
mod fixtures;
mod report;
mod summary;
mod workflow;

use anyhow::Result;
use clap::Parser;
use tracing::{error, info, warn};

fn main() {
    let env_filter = match tracing_subscriber::EnvFilter::try_from_default_env() {
        Ok(filter) => filter,
        Err(_) => tracing_subscriber::filter::EnvFilter::new("info"),
    };

    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_thread_ids(true)
        .with_thread_names(true)
        .init();

    info!(
        version = env!("CARGO_PKG_VERSION"),
        "starting {}",
        env!("CARGO_PKG_NAME")
    );

    // Plain runtime: pulling in gnosis_vpn-lib for hopr's runtime setup bloats this crate's CI build.
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build();
    let res = match runtime {
        Ok(rt) => rt.block_on(main_inner()),
        Err(error) => {
            error!("error preparing tokio runtime: {error}");
            std::process::exit(exitcode::IOERR);
        }
    };

    match res {
        Ok(_) => std::process::exit(exitcode::OK),
        Err(error) => {
            error!("error running system tests: {error}");
            std::process::exit(exitcode::SOFTWARE);
        }
    }
}

/// Entry point for the asynchronous system test workflow.
async fn main_inner() -> Result<()> {
    let cli = cli::Cli::parse();
    let summary_file = cli.shared.summary_file.clone();
    let mut summary = summary::JobSummary::default();
    summary.begin(summary::Step::StartService);
    let wf = match workflow::SystemTestWorkflow::new(cli).await {
        Ok(wf) => wf,
        Err(error) => {
            let outcome = Err(error);
            summary.finish_step();
            if let Some(path) = &summary_file
                && let Err(error) = summary.append_to(path, &outcome)
            {
                warn!(%error, path = %path.display(), "cannot write the job summary");
            }
            return outcome;
        }
    };

    wf.run(summary).await
}
