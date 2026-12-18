//! Forwards the hopr metrics to an OTLP collector.
//!
//! hopr-lib creates every metric through a process-wide meter provider that it builds lazily, with
//! one reader that renders the Prometheus text `gnosis_vpn-ctl telemetry` prints. Its
//! `init_with_provider` hook lets the application supply that provider instead. [`init`] supplies
//! one with the same text reader plus an OTLP periodic reader, so the instruments hopr already
//! records feed the collector directly: no scraping, no re-parsing.
//!
//! The hook only works before the first metric is created, so [`init`] runs at the very start of
//! the worker, before the runtime and the node exist.
//!
//! The export is off unless the standard OpenTelemetry environment asks for it, that is
//! `OTEL_EXPORTER_OTLP_ENDPOINT` or `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` is set. Root hands its
//! environment to the worker. Transport is OTLP over HTTP/protobuf; headers, timeout, export
//! interval (`OTEL_METRIC_EXPORT_INTERVAL`), `OTEL_SERVICE_NAME` and `OTEL_RESOURCE_ATTRIBUTES` are
//! read by the SDK itself.

use edgli::hopr_lib::api::types::telemetry::init_with_provider;
use opentelemetry::KeyValue;
use opentelemetry_otlp::MetricExporter;
use opentelemetry_prometheus_text_exporter::PrometheusExporter;
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::metrics::SdkMeterProvider;

pub const ENV_ENDPOINT: &str = "OTEL_EXPORTER_OTLP_ENDPOINT";
pub const ENV_METRICS_ENDPOINT: &str = "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT";
const ENV_PROTOCOL: &str = "OTEL_EXPORTER_OTLP_PROTOCOL";
const ENV_METRICS_PROTOCOL: &str = "OTEL_EXPORTER_OTLP_METRICS_PROTOCOL";
const ENV_SDK_DISABLED: &str = "OTEL_SDK_DISABLED";
const ENV_SERVICE_NAME: &str = "OTEL_SERVICE_NAME";
const ENV_RESOURCE_ATTRIBUTES: &str = "OTEL_RESOURCE_ATTRIBUTES";

const DEFAULT_SERVICE_NAME: &str = "gnosis_vpn-worker";

/// Flushes the last interval to the collector when dropped.
#[must_use = "dropping the guard flushes and stops the export"]
pub struct Guard(SdkMeterProvider);

impl Drop for Guard {
    fn drop(&mut self) {
        if let Err(err) = self.0.shutdown() {
            eprintln!("OTLP metrics export did not shut down cleanly: {err}");
        }
    }
}

/// Whether the environment asks for an OTLP export.
pub fn enabled() -> bool {
    let set = |key: &str| std::env::var(key).is_ok_and(|v| !v.trim().is_empty());
    let disabled = std::env::var(ENV_SDK_DISABLED).is_ok_and(|v| v.trim().eq_ignore_ascii_case("true"));
    !disabled && (set(ENV_ENDPOINT) || set(ENV_METRICS_ENDPOINT))
}

/// Wires the OTLP export into hopr's metrics when the environment asks for it.
///
/// Call before the async runtime starts and before any hopr metric exists. Without the
/// environment, or when the export cannot be set up, hopr keeps its default provider.
pub fn init() -> Option<Guard> {
    if !enabled() {
        return None;
    }
    let (exporter, provider) = match build() {
        Ok(parts) => parts,
        Err(err) => {
            eprintln!("unable to set up the OTLP metrics export: {err}");
            return None;
        }
    };
    if !init_with_provider(exporter, provider.clone()) {
        eprintln!("unable to set up the OTLP metrics export: hopr metrics are already initialized");
        return None;
    }
    Some(Guard(provider))
}

/// Whether the environment names the service, through `OTEL_SERVICE_NAME` or a `service.name`
/// entry of `OTEL_RESOURCE_ATTRIBUTES`; the default applies only when neither does.
fn service_name_configured(service_name: Option<&str>, resource_attributes: Option<&str>) -> bool {
    service_name.is_some()
        || resource_attributes.is_some_and(|attrs| {
            attrs
                .split(',')
                .filter_map(|pair| pair.split_once('='))
                .any(|(key, value)| key.trim() == "service.name" && !value.trim().is_empty())
        })
}

fn build() -> Result<(PrometheusExporter, SdkMeterProvider), String> {
    let protocol = std::env::var(ENV_METRICS_PROTOCOL)
        .or_else(|_| std::env::var(ENV_PROTOCOL))
        .unwrap_or_else(|_| "http/protobuf".into());
    if protocol.trim() != "http/protobuf" {
        return Err(format!(
            "unsupported OTLP protocol {protocol:?}, only http/protobuf is available"
        ));
    }
    // The endpoint, headers and timeout come from the environment.
    let otlp = MetricExporter::builder()
        .with_http()
        .build()
        .map_err(|err| err.to_string())?;

    // Same rendering as hopr's default, so `gnosis_vpn-ctl telemetry` reads the same.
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
    let provider = SdkMeterProvider::builder()
        .with_reader(prometheus.clone())
        .with_periodic_exporter(otlp)
        .with_resource(resource.build())
        .build();
    Ok((prometheus, provider))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_service_name_yields_to_either_environment_source() {
        assert!(!service_name_configured(None, None));
        assert!(!service_name_configured(None, Some("deployment.environment=prod")));
        assert!(service_name_configured(Some("a"), None));
        assert!(service_name_configured(None, Some("k=v, service.name=my-vpn")));
        assert!(!service_name_configured(None, Some("service.name=")));
    }

    #[test]
    fn export_stays_off_without_an_endpoint() {
        // the test environment sets none of the OTEL variables
        if std::env::var(ENV_ENDPOINT).is_err() && std::env::var(ENV_METRICS_ENDPOINT).is_err() {
            assert!(!enabled());
            assert!(init().is_none());
        }
    }
}
