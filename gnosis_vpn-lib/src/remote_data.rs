use backon::ExponentialBuilder;
use edgli::{BlokliDnsOverride, BlokliEndpoint, FailureKind};
use gnosis_vpn_ipc::StartupIssueKind;
use reqwest::header::{self, HeaderMap, HeaderValue};
use thiserror::Error;

use crate::wan_resolver::{self, WanLink, WanResolver};

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

#[derive(Debug, Error)]
pub enum Error {
    #[error("Host not found in the provided URL")]
    NoHost,
    #[error("Host has no IPv4 address")]
    NoIpv4,
    #[error(transparent)]
    Resolve(#[from] wan_resolver::Error),
    #[error("Blokli query failed: {message}")]
    Blokli { kind: FailureKind, message: String },
}

impl Error {
    /// How the app explains this failure while it blocks startup.
    pub fn startup_issue_kind(&self) -> StartupIssueKind {
        match self {
            Error::Resolve(_) | Error::NoIpv4 => StartupIssueKind::Unreachable,
            Error::Blokli { kind, .. } => crate::core::startup_issue::kind(*kind),
            Error::NoHost => StartupIssueKind::Other,
        }
    }
}

pub fn json_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
    headers
}

/// Creates a backoff strategy with exponential backoff and jitter, suitable for retrying remote
/// data fetches with long delays.
pub fn backoff_expo_long_delay() -> ExponentialBuilder {
    ExponentialBuilder::new()
        .with_min_delay(std::time::Duration::from_secs(10))
        .with_max_delay(std::time::Duration::from_secs(60))
        .with_factor(2.0)
        .with_jitter()
}

/// Creates a backoff strategy with exponential backoff and jitter, suitable for retrying remote
/// data fetches with short delays.
pub fn backoff_expo_short_delay() -> ExponentialBuilder {
    ExponentialBuilder::new()
        .with_min_delay(std::time::Duration::from_secs(1))
        .with_max_delay(std::time::Duration::from_secs(10))
        .with_factor(2.0)
        .with_jitter()
}

/// Every address, so a round-robin answer does not read as Blokli moving.
pub async fn resolve_blokli_ips(
    resolver: &WanResolver,
    url: &url::Url,
    timeout: Duration,
) -> Result<Vec<Ipv4Addr>, Error> {
    let host = url.host_str().ok_or(Error::NoHost)?;
    Ok(resolver.ipv4(host, timeout).await?)
}

/// Blokli through the already pinned address, leaving like the worker's other WAN sockets.
pub fn blokli_endpoint(url: &url::Url, ip: Ipv4Addr, request_timeout: Duration, wan: &WanLink) -> BlokliEndpoint {
    // A `None` port keeps the endpoint URL's port, which is what the IP was resolved for.
    let endpoint = BlokliEndpoint::new(url.clone())
        .with_request_timeout(request_timeout)
        .with_dns_override(BlokliDnsOverride::new(IpAddr::V4(ip), None));
    match wan.bound_interface() {
        Some(interface) => endpoint.with_interface(interface),
        None => endpoint,
    }
}

/// Blokli's `chainInfo.network`.
pub async fn query_blokli_network(endpoint: &BlokliEndpoint) -> Result<String, Error> {
    edgli::query_network(endpoint).await.map_err(|e| Error::Blokli {
        kind: e.failure_kind(),
        message: format!("{e:#}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blokli_failures_keep_their_kind() {
        let error = Error::Blokli {
            kind: FailureKind::ServiceUnavailable,
            message: "503 Service Unavailable".to_string(),
        };

        assert_eq!(error.startup_issue_kind(), StartupIssueKind::ServiceUnavailable);
        assert_eq!(error.to_string(), "Blokli query failed: 503 Service Unavailable");
    }

    #[test]
    fn a_failed_lookup_is_unreachable_and_a_bad_url_is_not() {
        assert_eq!(
            Error::Resolve(wan_resolver::Error::Timeout).startup_issue_kind(),
            StartupIssueKind::Unreachable
        );
        assert_eq!(Error::NoIpv4.startup_issue_kind(), StartupIssueKind::Unreachable);
        assert_eq!(Error::NoHost.startup_issue_kind(), StartupIssueKind::Other);
    }
}
