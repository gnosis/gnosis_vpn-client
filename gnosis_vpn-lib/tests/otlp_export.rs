//! A hopr metric recorded after `otlp::init` reaches the collector, and `ctl telemetry`'s text
//! keeps rendering. Own test binary: the hook only works once per process.

use edgli::hopr_lib::api::types::telemetry::{SimpleCounter, gather_all_metrics};

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use std::time::Duration;

#[test]
fn hopr_metrics_are_pushed_over_otlp_and_stay_scrapable() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let (tx, rx) = mpsc::channel::<(String, Vec<u8>)>();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.expect("accept");
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            let (head_end, len) = loop {
                let n = stream.read(&mut chunk).expect("read");
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..pos]).to_lowercase();
                    let len = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    break (pos + 4, len);
                }
            };
            while buf.len() < head_end + len {
                let n = stream.read(&mut chunk).expect("read body");
                buf.extend_from_slice(&chunk[..n]);
            }
            let request_line = String::from_utf8_lossy(&buf)
                .lines()
                .next()
                .unwrap_or_default()
                .to_owned();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\ncontent-type: application/x-protobuf\r\n\r\n")
                .expect("respond");
            let _ = tx.send((request_line, buf[head_end..].to_vec()));
        }
    });

    // SAFETY: single test in this binary, nothing else reads the environment concurrently.
    // Everything the SDK reads is set or cleared, so a developer's own OTEL variables cannot
    // redirect, disable or reconfigure the export.
    unsafe {
        for key in [
            "OTEL_EXPORTER_OTLP_ENDPOINT",
            "OTEL_SDK_DISABLED",
            "OTEL_EXPORTER_OTLP_PROTOCOL",
            "OTEL_EXPORTER_OTLP_METRICS_PROTOCOL",
            "OTEL_EXPORTER_OTLP_HEADERS",
            "OTEL_EXPORTER_OTLP_METRICS_HEADERS",
            "OTEL_EXPORTER_OTLP_TIMEOUT",
            "OTEL_EXPORTER_OTLP_METRICS_TIMEOUT",
        ] {
            std::env::remove_var(key);
        }
        // the signal-specific endpoint is used as given, and wins over the generic one
        std::env::set_var(
            "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
            format!("http://127.0.0.1:{port}/v1/metrics"),
        );
        std::env::set_var("OTEL_METRIC_EXPORT_INTERVAL", "200");
    }
    let guard = gnosis_vpn_lib::otlp::init().expect("export set up");

    let counter = SimpleCounter::new("gvpn_otlp_probe_total", "probe").expect("counter");
    counter.increment_by(7);

    let (request_line, body) = rx.recv_timeout(Duration::from_secs(10)).expect("collector got a push");
    assert!(request_line.starts_with("POST /v1/metrics"), "{request_line}");
    assert!(
        body.windows(b"gvpn_otlp_probe_total".len())
            .any(|w| w == b"gvpn_otlp_probe_total"),
        "metric name missing from the OTLP payload"
    );

    let text = gather_all_metrics().expect("text scrape");
    assert!(text.contains("gvpn_otlp_probe_total 7"), "{text}");
    drop(guard);
}
