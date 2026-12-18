//! Pushes hopr's metrics to an OTLP collector by swapping the meter provider hopr records into.

use edgli::hopr_lib::api::types::telemetry::init_with_provider;
use opentelemetry::KeyValue;
use opentelemetry_otlp::{ExporterBuildError, MetricExporter, WithExportConfig as _};
use opentelemetry_prometheus_text_exporter::PrometheusExporter;
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::metrics::{PeriodicReader, SdkMeterProvider};
use thiserror::Error;

use std::time::Duration;

pub const ENV_ENDPOINT: &str = "OTEL_EXPORTER_OTLP_ENDPOINT";
pub const ENV_METRICS_ENDPOINT: &str = "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT";
const ENV_PROTOCOL: &str = "OTEL_EXPORTER_OTLP_PROTOCOL";
const ENV_METRICS_PROTOCOL: &str = "OTEL_EXPORTER_OTLP_METRICS_PROTOCOL";
const ENV_SDK_DISABLED: &str = "OTEL_SDK_DISABLED";
const ENV_SERVICE_NAME: &str = "OTEL_SERVICE_NAME";
const ENV_RESOURCE_ATTRIBUTES: &str = "OTEL_RESOURCE_ATTRIBUTES";

const DEFAULT_SERVICE_NAME: &str = "gnosis_vpn-worker";

#[derive(Debug, Error)]
pub enum Error {
    #[error("unsupported OTLP protocol {0:?}, only http/protobuf is available")]
    UnsupportedProtocol(String),
    #[error("unable to build the OTLP exporter: {0}")]
    Exporter(#[from] ExporterBuildError),
    #[error("hopr metrics are already initialized")]
    AlreadyInitialized,
    #[error("the OTLP setup thread panicked")]
    SetupPanicked,
}

/// Flushes the last interval to the collector when dropped.
#[must_use = "dropping the guard flushes and stops the export"]
pub struct Guard(SdkMeterProvider);

impl Drop for Guard {
    fn drop(&mut self) {
        if let Err(err) = self.0.shutdown() {
            tracing::warn!(%err, "OTLP metrics export did not shut down cleanly");
        }
    }
}

/// Starts the export when the OTLP environment asks for it; failures are logged and leave hopr's default metrics.
///
/// Must run before the first hopr metric is created.
pub fn init() -> Option<Guard> {
    let env = |key: &str| std::env::var(key).ok();
    if !enabled(&env) {
        return None;
    }
    let started = protocol_supported(&env).and_then(|()| start(None));
    match started {
        Ok(guard) => {
            tracing::info!("forwarding hopr metrics to the OTLP collector");
            Some(guard)
        }
        Err(err) => {
            tracing::warn!(%err, "OTLP metrics export is off");
            None
        }
    }
}

/// Starts the export to `endpoint`, pushing every `interval`, whatever the environment says.
pub fn init_with(endpoint: &str, interval: Duration) -> Result<Guard, Error> {
    start(Some((endpoint, interval)))
}

fn enabled(env: &dyn Fn(&str) -> Option<String>) -> bool {
    let set = |key: &str| env(key).is_some_and(|v| !v.trim().is_empty());
    let disabled = env(ENV_SDK_DISABLED).is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    !disabled && (set(ENV_ENDPOINT) || set(ENV_METRICS_ENDPOINT))
}

fn protocol_supported(env: &dyn Fn(&str) -> Option<String>) -> Result<(), Error> {
    match env(ENV_METRICS_PROTOCOL).or_else(|| env(ENV_PROTOCOL)) {
        Some(protocol) if protocol.trim() != "http/protobuf" => Err(Error::UnsupportedProtocol(protocol)),
        _ => Ok(()),
    }
}

/// On its own thread: the blocking HTTP client must not be built or dropped inside the async runtime.
fn start(explicit: Option<(&str, Duration)>) -> Result<Guard, Error> {
    std::thread::scope(|scope| {
        scope
            .spawn(|| build(explicit))
            .join()
            .map_err(|_| Error::SetupPanicked)?
    })
}

fn build(explicit: Option<(&str, Duration)>) -> Result<Guard, Error> {
    let mut exporter = MetricExporter::builder().with_http();
    if let Some((endpoint, _)) = explicit {
        exporter = exporter.with_endpoint(endpoint);
    }
    let exporter = exporter.build()?;

    // Rendered like hopr's default, so `gnosis_vpn-ctl telemetry` reads the same.
    let prometheus = PrometheusExporter::builder()
        .without_counter_suffixes()
        .without_units()
        .without_target_info()
        .without_scope_info()
        .build();

    let mut resource = Resource::builder().with_attribute(KeyValue::new("service.version", env!("CARGO_PKG_VERSION")));
    if !service_name_configured(
        std::env::var(ENV_SERVICE_NAME).ok().as_deref(),
        std::env::var(ENV_RESOURCE_ATTRIBUTES).ok().as_deref(),
    ) {
        resource = resource.with_service_name(DEFAULT_SERVICE_NAME);
    }
    let provider = SdkMeterProvider::builder().with_reader(prometheus.clone());
    let provider = match explicit {
        Some((_, interval)) => provider.with_reader(PeriodicReader::builder(exporter).with_interval(interval).build()),
        None => provider.with_periodic_exporter(exporter),
    }
    .with_resource(resource.build())
    .build();

    if !init_with_provider(prometheus, provider.clone()) {
        return Err(Error::AlreadyInitialized);
    }
    Ok(Guard(provider))
}

/// Whether the environment names the service itself; the default applies only when it doesn't.
fn service_name_configured(service_name: Option<&str>, resource_attributes: Option<&str>) -> bool {
    service_name.is_some()
        || resource_attributes.is_some_and(|attrs| {
            attrs
                .split(',')
                .filter_map(|pair| pair.split_once('='))
                .any(|(key, value)| key.trim() == "service.name" && !value.trim().is_empty())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |key| pairs.iter().find(|(k, _)| *k == key).map(|(_, v)| (*v).to_owned())
    }

    #[test]
    fn export_needs_an_endpoint() {
        assert!(!enabled(&env(&[])));
        assert!(!enabled(&env(&[(ENV_ENDPOINT, "  ")])));
        assert!(enabled(&env(&[(ENV_ENDPOINT, "http://c:4318")])));
        assert!(enabled(&env(&[(ENV_METRICS_ENDPOINT, "http://c:4318/v1/metrics")])));
    }

    #[test]
    fn sdk_disabled_wins_over_an_endpoint() {
        assert!(!enabled(&env(&[
            (ENV_ENDPOINT, "http://c:4318"),
            (ENV_SDK_DISABLED, "TRUE")
        ])));
    }

    #[test]
    fn only_http_protobuf_is_supported() {
        assert!(protocol_supported(&env(&[])).is_ok());
        assert!(protocol_supported(&env(&[(ENV_PROTOCOL, "http/protobuf")])).is_ok());
        assert!(matches!(
            protocol_supported(&env(&[(ENV_PROTOCOL, "grpc")])),
            Err(Error::UnsupportedProtocol(_))
        ));
        // the metrics-specific protocol wins
        assert!(protocol_supported(&env(&[(ENV_PROTOCOL, "grpc"), (ENV_METRICS_PROTOCOL, "http/protobuf")])).is_ok());
    }

    #[test]
    fn the_default_service_name_yields_to_either_environment_source() {
        assert!(!service_name_configured(None, None));
        assert!(!service_name_configured(None, Some("deployment.environment=prod")));
        assert!(service_name_configured(Some("a"), None));
        assert!(service_name_configured(None, Some("k=v, service.name=my-vpn")));
        assert!(!service_name_configured(None, Some("service.name=")));
    }
}
