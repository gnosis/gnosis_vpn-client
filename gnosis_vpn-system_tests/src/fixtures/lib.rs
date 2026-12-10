use anyhow::Context;
use std::{
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    time::Duration,
};
use tokio::time::Instant;
use tracing::{debug, warn};

// The smoke test's egress check reads the same endpoint.
const TRACE_URL: &str = "https://cloudflare.com/cdn-cgi/trace";

/// Result of a single condition evaluation.
#[derive(Debug)]
pub enum ConditionCheck<T> {
    /// Condition not satisfied yet and no partial result available.
    Pending,
    /// Condition not satisfied yet but we captured a partial result.
    PendingWithValue(T),
    /// Condition satisfied with the provided value.
    Ready(T),
}

/// Repeatedly evaluates `check` until it yields a value or the timeout expires.
pub async fn wait_for_condition<T, F, Fut>(
    label: &str,
    timeout: Duration,
    interval: Duration,
    mut check: F,
) -> anyhow::Result<T>
where
    T: std::fmt::Debug,
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<ConditionCheck<T>>>,
{
    let start = Instant::now();
    let mut last_progress: Option<T> = None;

    loop {
        debug!("checking condition for {label}");
        match check().await? {
            ConditionCheck::Ready(result) => return Ok(result),
            ConditionCheck::Pending => {}
            ConditionCheck::PendingWithValue(result) => {
                last_progress = Some(result);
            }
        }

        let elapsed = start.elapsed();
        if elapsed > timeout {
            if let Some(result) = last_progress {
                warn!(%label, "timeout expired, returning last known progress");
                return Ok(result);
            }
            Err(anyhow::anyhow!("timeout on {label}"))?;
        }

        let sleep_duration = interval.min(timeout.saturating_sub(elapsed));
        tokio::time::sleep(sleep_duration).await;
    }
}

/// The public IPv4 address Cloudflare sees for this host.
pub async fn public_ipv4() -> anyhow::Result<Ipv4Addr> {
    // The tunnel blackholes IPv6, so a leak shows up on IPv4
    let body = reqwest::Client::builder()
        .local_address(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        .timeout(Duration::from_secs(30))
        .build()?
        .get(TRACE_URL)
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    let ip = body
        .lines()
        .find_map(|line| line.strip_prefix("ip="))
        .with_context(|| format!("no ip line in {TRACE_URL}"))?;
    ip.parse().with_context(|| format!("{TRACE_URL} returned ip {ip}"))
}

/// Attempts to resolve the a binary path for the current build profile.
pub fn find_binary(name: &str) -> anyhow::Result<PathBuf> {
    let env_key = format!("CARGO_BIN_EXE_{}", name.replace('-', "_").to_uppercase());

    if let Ok(path) = std::env::var(env_key) {
        return Ok(PathBuf::from(path));
    }

    let target_dir = std::env::var("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("./target"));

    let profile = std::env::var("PROFILE").unwrap_or_else(|_| "debug".to_string());
    let candidate = target_dir.join(profile).join(name);

    if candidate.exists() {
        return Ok(candidate);
    }

    // When running via `nix build`/`nix run` the binaries are available under `result/bin`.
    let result_candidate = std::env::current_dir()
        .ok()
        .map(|cwd| cwd.join("result").join("bin").join(name));

    if let Some(path) = result_candidate
        && path.exists()
    {
        return Ok(path);
    }

    // Finally, search PATH so the Nix-installed binary can be picked up when it's symlinked globally.
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in path_var.split(':').map(PathBuf::from) {
            let path_candidate = dir.join(name);
            if path_candidate.exists() {
                return Ok(path_candidate);
            }
        }
    }

    Err(anyhow::anyhow!(
        "could not locate binary {name} in {candidate:?}, result/bin, or PATH"
    ))
}

/// Resolves the test configuration, binary path, and socket location on disk.
pub async fn prepare_configs() -> anyhow::Result<(PathBuf, PathBuf)> {
    let gnosis_bin = find_binary("gnosis_vpn-root").with_context(|| "Build the gnosis_vpn binary first")?;

    let working_dir = std::env::temp_dir().join("gnosis_vpn_tests");
    let socket_path = working_dir.join("gnosis_vpn.sock");

    std::fs::create_dir_all(&working_dir)?;

    Ok((gnosis_bin, socket_path))
}
