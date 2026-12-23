//! The plain `status` views: an overview with one line per exit, and every detail of one exit.
use bytesize::ByteSize;
use gnosis_vpn_ipc as ipc;

const LEGEND: &str =
    "Destinations, best first (* connected, + probing, - failed, · checked; quality 0-100, ? path only)";
/// The longest source word plus its comma, so the columns after it line up.
const SOURCE_COLUMN: usize = "overwritten,".len();

pub enum Lookup<'a> {
    Found(&'a ipc::DestinationStatus),
    NotFound,
    /// One address reached by several paths.
    Ambiguous(Vec<&'a ipc::DestinationId>),
}

pub fn overview(status: &ipc::Status) -> String {
    let mut out = node_lines(status);
    let summary = summary_lines(status);
    if !summary.is_empty() {
        out.push_str(&format!("---\n{summary}"));
    }
    if status.destinations.is_empty() {
        return out;
    }
    out.push_str(&format!("---\n{LEGEND}\n"));
    let id_width = status
        .destinations
        .iter()
        .map(|d| d.destination.id.as_str().len())
        .max()
        .unwrap_or(0);
    let route_width = status
        .destinations
        .iter()
        .map(|d| route_word(d.route_health.as_ref()).len())
        .max()
        .unwrap_or(0);
    for dest_state in &status.destinations {
        out.push_str(&destination_line(status, dest_state, id_width, route_width));
        out.push('\n');
    }
    out
}

/// Matches the id `status` shows, or the exit's address.
pub fn one_destination<'a>(status: &'a ipc::Status, token: &str) -> Lookup<'a> {
    let by_id = status.destinations.iter().find(|d| d.destination.id.as_str() == token);
    let matches: Vec<&ipc::DestinationStatus> = match by_id {
        Some(found) => vec![found],
        None => status
            .destinations
            .iter()
            .filter(|d| d.destination.address.to_string().eq_ignore_ascii_case(token))
            .collect(),
    };
    match matches.as_slice() {
        [] => Lookup::NotFound,
        [one] => Lookup::Found(one),
        several => Lookup::Ambiguous(several.iter().map(|d| &d.destination.id).collect()),
    }
}

fn node_lines(status: &ipc::Status) -> String {
    let mut out = format!("{}\n", status.run_mode);
    if status.mode == ipc::Mode::Bootstrap {
        out.push_str("Mode: bootstrap\n");
    }
    if let Some(bytes) = status.pix_chunk_bytes {
        out.push_str(&format!("PIX chunk per exit: {}\n", ByteSize(bytes)));
    }
    if !status.pix_price_per_byte.is_zero() {
        out.push_str(&format!("PIX price per byte: {}\n", status.pix_price_per_byte));
    }
    if !status.other_vpns.is_empty() {
        out.push_str(&format!("Another VPN is active on {}\n", status.other_vpns.join(", ")));
    }
    if let Some(line) = killswitch_line(&status.killswitch.policy) {
        out.push_str(&line);
    }
    // Off is the default and stays silent.
    if status.killswitch.settings.lockdown {
        out.push_str("Lockdown: on\n");
    }
    if status.killswitch.settings.lan_lockdown {
        out.push_str("LAN lockdown: on\n");
    }
    if status.killswitch.settings.allow_tailnet {
        out.push_str("Allow tailnet: on\n");
    }
    out
}

/// Off is the normal idle state and stays silent.
fn killswitch_line(policy: &ipc::Policy) -> Option<String> {
    let text = match policy {
        ipc::Policy::Off => return None,
        ipc::Policy::Connecting => "connecting, only the tunnel gateway passes".to_string(),
        ipc::Policy::Connected => "connected, traffic only through the tunnel".to_string(),
        ipc::Policy::Blocked { reason } => match reason {
            ipc::BlockReason::Lockdown => "blocked by lockdown".to_string(),
            ipc::BlockReason::Reconnecting => "blocked until the worker reconnects".to_string(),
            ipc::BlockReason::WorkerFailed { cause } => format!("blocked, {cause}"),
            ipc::BlockReason::StateUnreadable => "blocked, persisted state unreadable; disconnect lifts it".to_string(),
        },
    };
    Some(format!("Killswitch: {text}\n"))
}

fn summary_lines(status: &ipc::Status) -> String {
    let mut out = String::new();
    if let Some(id) = waiting_target(status) {
        out.push_str(&format!("Waiting to connect to {id}\n"));
    }
    if status.connection != ipc::Connection::Disconnected {
        out.push_str(&format!("{}\n", status.connection));
    }
    if !status.disconnecting.is_empty() {
        let ids: Vec<&ipc::DestinationId> = status.disconnecting.iter().map(|d| &d.destination).collect();
        out.push_str(&format!("Disconnecting from {}\n", ipc::join(&ids)));
    }
    if !status.probes.is_empty() {
        let probes: Vec<String> = status
            .probes
            .iter()
            .map(|p| format!("{} ({})", p.destination, p.state))
            .collect();
        out.push_str(&format!("Probing {}\n", probes.join(", ")));
    }
    if !status.recent.is_empty() {
        out.push_str(&format!("Recent exits: {}\n", ipc::join(&status.recent)));
    }
    out
}

/// A target the connection has not picked up yet.
fn waiting_target(status: &ipc::Status) -> Option<&ipc::DestinationId> {
    let target = status.target.as_ref()?;
    let is_active = status.connection.destination() == Some(target);
    (!is_active).then_some(target)
}

fn destination_line(
    status: &ipc::Status,
    dest_state: &ipc::DestinationStatus,
    id_width: usize,
    route_width: usize,
) -> String {
    let dest = &dest_state.destination;
    let rh = dest_state.route_health.as_ref();
    let is_connection = status.connection.destination() == Some(&dest.id);
    let probe = status.probes.iter().find(|p| p.destination == dest.id);
    let is_probed = probe.is_some();
    let quick = rh.and_then(|rh| rh.quick_probe.as_ref());
    // A running probe is newer than any quick check, since quick checks are refused while it runs.
    let has_failed = match probe {
        Some(_) => rh.is_some_and(|rh| matches!(rh.state, ipc::RouteHealthState::CheckFailed { .. })),
        None => matches!(quick, Some(ipc::QuickProbeState::Failed { .. })),
    };
    let has_check = matches!(quick, Some(ipc::QuickProbeState::Checked(_)));
    let marker = if is_connection {
        '*'
    } else if has_failed {
        '-'
    } else if is_probed {
        '+'
    } else if has_check {
        '·'
    } else {
        ' '
    };
    let country = dest
        .geo
        .as_ref()
        .map(|g| g.country.to_string())
        .unwrap_or("--".to_string());
    let source = format!("{},", source_word(dest.source));
    let route = format!("{},", route_word(rh));
    let quality = rh
        .and_then(|rh| rh.quality.as_ref())
        .map(quality_word)
        .unwrap_or("--".to_string());
    let version = exit_version(probe, quick);
    // The comma rides on the route word so the padding lines up the quality after it.
    let route_column = route_width + 1;
    format!(
        "{marker} {id:<id_width$} {source:<SOURCE_COLUMN$} country: {country}, {route:<route_column$} {quality:>3} quality, {version}",
        id = dest.id.as_str(),
    )
}

/// Exits nobody quick-probed or used tie on the path value alone, so the mark says the tie is made of defaults.
fn quality_word(quality: &ipc::ExitQuality) -> String {
    let is_path_only = quality
        .inputs
        .iter()
        .filter(|input| input.weight > 0 && input.kind != ipc::QualityInputKind::PathValue)
        .all(|input| input.value.is_none());
    if is_path_only {
        return format!("{}?", quality.score);
    }
    quality.score.to_string()
}

fn source_word(source: ipc::DestinationSource) -> &'static str {
    match source {
        ipc::DestinationSource::Configured => "configured",
        ipc::DestinationSource::Discovered => "discovered",
        ipc::DestinationSource::ConfiguredAndDiscovered => "overwritten",
    }
}

/// A running probe's versions are live; a quick check's carry their age, since nothing refreshes them.
fn exit_version(probe: Option<&ipc::ProbeView>, quick: Option<&ipc::QuickProbeState>) -> String {
    if let Some(versions) = probe.and_then(|p| p.versions.as_ref()) {
        return versions_word(versions);
    }
    match quick {
        Some(ipc::QuickProbeState::Checked(check)) => {
            format!(
                "{} ({} ago)",
                versions_word(&check.versions),
                ipc::elapsed(&check.checked_at)
            )
        }
        Some(ipc::QuickProbeState::Failed { checked_at, .. }) => format!("failed ({} ago)", ipc::elapsed(checked_at)),
        None => "--".to_string(),
    }
}

/// Exits that predate publishing a server version show their API versions.
fn versions_word(versions: &ipc::ExitVersions) -> String {
    if let Some(server) = &versions.server {
        return format!("v{server}");
    }
    let api: Vec<String> = versions.api.iter().map(|v| v.to_string()).collect();
    format!("api {}", api.join(", "))
}

fn route_word(rh: Option<&ipc::RouteHealthView>) -> &'static str {
    match rh.map(|rh| &rh.state) {
        Some(ipc::RouteHealthState::NotAllowed) => "not allowed",
        Some(ipc::RouteHealthState::NoRoute) => "no route",
        Some(ipc::RouteHealthState::Routable) => "routable",
        Some(ipc::RouteHealthState::Probing) => "probing",
        Some(ipc::RouteHealthState::CheckFailed { .. }) => "check failed",
        Some(ipc::RouteHealthState::Incompatible { .. }) => "incompatible",
        Some(ipc::RouteHealthState::Full) => "full",
        Some(ipc::RouteHealthState::Ready) => "ready",
        None => "--",
    }
}

pub fn destination_details(status: &ipc::Status, dest_state: &ipc::DestinationStatus) -> String {
    let dest = &dest_state.destination;
    let mut out = format!("{dest}\n");
    match &dest_state.route_health {
        Some(rh) => {
            out.push_str(&format!("Route health: {rh}\n"));
            if let Some(quality) = &rh.quality {
                out.push_str(&format!("Quality: {quality}\n"));
                for input in &quality.inputs {
                    out.push_str(&format!("  {input}\n"));
                }
            }
            if let Some(quick) = &rh.quick_probe {
                out.push_str(&format!("Quick check: {quick}\n"));
            }
            if let Some(since) = &rh.quick_probing_since {
                out.push_str(&format!("Quick check running for {}\n", ipc::elapsed(since)));
            }
        }
        None => out.push_str("Route health: not tracked yet\n"),
    }
    if waiting_target(status) == Some(&dest.id) {
        out.push_str("---\nWaiting to connect\n");
    }
    if status.connection.destination() == Some(&dest.id) {
        out.push_str(&format!("---\n{}\n", status.connection));
        if let ipc::Connection::Connecting { pix: Some(pix), .. } | ipc::Connection::Connected { pix: Some(pix), .. } =
            &status.connection
        {
            out.push_str(&format_pix_chunk_stats(pix));
        }
    }
    for info in status.disconnecting.iter().filter(|d| d.destination == dest.id) {
        out.push_str(&format!("---\n{info}\n"));
    }
    for probe in status.probes.iter().filter(|p| p.destination == dest.id) {
        out.push_str(&format!("---\n{probe}\n"));
    }
    out
}

fn format_pix_chunk_stats(pix: &ipc::PixChunkStats) -> String {
    let phase = match pix.phase {
        ipc::PixPhase::Free => "free allowance",
        ipc::PixPhase::PaymentPending => "payment pending",
        ipc::PixPhase::PaymentFailed => "payment failed",
        ipc::PixPhase::Funded => "funded",
    };
    let left = pix
        .bytes_left
        .map(|b| ByteSize(b).to_string())
        .unwrap_or("--".to_string());
    format!("PIX: {phase}, {left} left of {} bought\n", ByteSize(pix.bytes_bought))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::SystemTime;

    fn destination(id: &str, byte: u8) -> ipc::DestinationStatus {
        ipc::DestinationStatus {
            destination: ipc::Destination {
                id: id.into(),
                meta: ipc::Meta::default(),
                geo: Some(ipc::Geo {
                    country: "DE".parse().expect("country code"),
                    source: ipc::GeoSource::AnnouncedIp,
                }),
                address: ipc::Address::new([byte; 20]),
                hops: ipc::Hops::try_from(1).expect("one hop"),
                gnosis_vpn_server: "10.0.0.1:8000".parse().expect("socket address"),
                wireguard_server: "10.0.0.1:51820".parse().expect("socket address"),
                source: ipc::DestinationSource::Discovered,
                overrides: ipc::Overrides::default(),
            },
            route_health: Some(ipc::RouteHealthView {
                state: ipc::RouteHealthState::CheckFailed {
                    error: "versions check failed".to_string(),
                },
                last_error: None,
                walked_at: None,
                quality: Some(ipc::ExitQuality {
                    score: 72,
                    confidence: 36,
                    inputs: vec![ipc::QualityInput {
                        kind: ipc::QualityInputKind::PathValue,
                        weight: 36,
                        value: Some(0.5),
                        points: 100,
                        measured_points: Some(100),
                        measured_at: None,
                    }],
                }),
                quick_probe: None,
                quick_probing_since: None,
            }),
        }
    }

    fn status() -> ipc::Status {
        ipc::Status {
            run_mode: ipc::RunMode::Init { issue: None },
            destinations: vec![destination("berlin", 1), destination("frankfurt-long-id", 2)],
            target: Some("berlin".into()),
            connection: ipc::Connection::Connected {
                destination: "berlin".into(),
                since: SystemTime::now(),
                tunnel_ping_rtt: None,
                stall: None,
                pix: None,
            },
            disconnecting: vec![],
            probes: vec![],
            pix_chunk_bytes: None,
            pix_price_per_byte: ipc::Balance::from_wei(0),
            recent: vec![],
            mode: ipc::Mode::Normal,
            bootstrap_available: false,
            other_vpns: vec![],
            killswitch: ipc::KillswitchStatus::default(),
        }
    }

    fn quick_check(server: Option<&str>) -> ipc::QuickProbeState {
        ipc::QuickProbeState::Checked(ipc::QuickProbeCheck {
            checked_at: SystemTime::now(),
            versions: ipc::ExitVersions {
                api: vec![ipc::ApiVersion::new(1)],
                server: server.map(|v| v.parse().expect("semver")),
            },
            api_version: Some(ipc::ApiVersion::new(1)),
            load: ipc::Health {
                slots: ipc::Slots {
                    total: 10,
                    available: 9,
                    connected: 1,
                },
                load_avg: ipc::LoadAvg {
                    one: 0.1,
                    five: 0.1,
                    fifteen: 0.1,
                    nproc: 4,
                },
            },
            status_rtt: std::time::Duration::from_millis(100),
        })
    }

    #[test]
    fn the_overview_prints_one_aligned_line_per_destination() {
        let mut status = status();
        for dest_state in &mut status.destinations {
            let rh = dest_state.route_health.as_mut().expect("tracked");
            rh.state = ipc::RouteHealthState::Routable;
        }
        status.destinations[0]
            .route_health
            .as_mut()
            .expect("tracked")
            .quick_probe = Some(quick_check(Some("0.9.2")));
        status.destinations[1]
            .route_health
            .as_mut()
            .expect("tracked")
            .quick_probe = Some(ipc::QuickProbeState::Failed {
            checked_at: SystemTime::now(),
            error: "timed out".to_string(),
        });

        let out = overview(&status);
        let lines: Vec<&str> = out
            .lines()
            .skip_while(|l| !l.starts_with("Destinations"))
            .skip(1)
            .collect();
        assert_eq!(lines.len(), 2, "{out}");
        assert!(
            lines[0].starts_with("* berlin            discovered,  country: DE, routable, 72? quality, v0.9.2 ("),
            "{out}"
        );
        assert!(
            lines[1].starts_with("- frankfurt-long-id discovered,  country: DE, routable, 72? quality, failed ("),
            "{out}"
        );
        assert!(lines.iter().all(|l| l.ends_with(" ago)")), "{out}");
        assert!(out.contains("Connected to berlin (since"), "{out}");
    }

    #[test]
    fn a_checked_exit_without_another_marker_gets_a_dot() {
        let mut status = status();
        status.connection = ipc::Connection::Disconnected;
        let berlin = status.destinations[0].route_health.as_mut().expect("tracked");
        berlin.quick_probe = Some(quick_check(Some("0.9.2")));
        let out = overview(&status);
        assert!(out.lines().any(|l| l.starts_with("· berlin")), "{out}");
    }

    #[test]
    fn a_blocked_killswitch_names_its_reason() {
        let mut status = status();
        status.killswitch.policy = ipc::Policy::Blocked {
            reason: ipc::BlockReason::WorkerFailed {
                cause: ipc::WorkerFailure::DataUnavailable,
            },
        };
        let out = overview(&status);
        assert!(
            out.contains(
                "Killswitch: blocked, Gnosis VPN cannot access your data, e.g. while your home directory is locked\n"
            ),
            "{out}"
        );
    }

    #[test]
    fn lockdown_settings_show_in_status() {
        let mut status = status();
        status.killswitch.settings = ipc::KillswitchSettings {
            lockdown: true,
            lan_lockdown: true,
            allow_tailnet: false,
        };
        let out = overview(&status);
        assert!(out.contains("Lockdown: on\n"), "{out}");
        assert!(out.contains("LAN lockdown: on\n"), "{out}");

        status.killswitch.settings.lockdown = false;
        let out = overview(&status);
        assert!(!out.contains("\nLockdown"), "{out}");
    }

    #[test]
    fn allow_tailnet_shows_in_status() {
        let mut status = status();
        status.killswitch.settings.allow_tailnet = true;
        let out = overview(&status);
        assert!(out.contains("Allow tailnet: on\n"), "{out}");

        status.killswitch.settings.allow_tailnet = false;
        let out = overview(&status);
        assert!(!out.contains("Allow tailnet"), "{out}");
    }

    #[test]
    fn an_off_killswitch_shows_no_line() {
        let out = overview(&status());
        assert!(!out.contains("Killswitch"), "{out}");
    }

    #[test]
    fn the_overview_shows_the_connect_phase() {
        let mut status = status();
        status.connection = ipc::Connection::Connecting {
            destination: "berlin".into(),
            since: SystemTime::now(),
            phase: ipc::ConnectPhase::EstablishWgTunnel,
            step: ipc::ConnectStep::OpeningTunnel,
            issue: None,
            pix: None,
        };
        let out = overview(&status);
        assert!(out.contains("phase Establishing WireGuard tunnel"), "{out}");
    }

    #[test]
    fn an_exit_without_a_server_version_shows_its_api_versions() {
        let version = exit_version(None, Some(&quick_check(None)));
        assert!(version.starts_with("api v1 ("), "{version}");
        assert_eq!(exit_version(None, None), "--");
    }

    #[test]
    fn one_destination_shows_its_errors_and_connection_only() {
        let status = status();
        let Lookup::Found(berlin) = one_destination(&status, "berlin") else {
            panic!("berlin is listed");
        };
        let out = destination_details(&status, berlin);
        assert!(out.contains("Check failed: versions check failed"), "{out}");
        assert!(out.contains("Connected to berlin"), "{out}");
        assert!(!out.contains("frankfurt"), "{out}");

        let Lookup::Found(frankfurt) = one_destination(&status, "frankfurt-long-id") else {
            panic!("frankfurt is listed");
        };
        let other = destination_details(&status, frankfurt);
        assert!(!other.contains("Connected"), "{other}");
    }

    #[test]
    fn quality_lists_every_input_with_its_weight_and_unit() {
        let quality = ipc::ExitQuality {
            score: 37,
            confidence: 60,
            inputs: vec![
                ipc::QualityInput {
                    kind: ipc::QualityInputKind::StatusRttMs,
                    weight: 24,
                    value: Some(310.0),
                    points: 0,
                    measured_points: Some(0),
                    measured_at: None,
                },
                ipc::QualityInput {
                    kind: ipc::QualityInputKind::LastSessionMibPerSec,
                    weight: 40,
                    value: Some(0.05),
                    points: 37,
                    measured_points: Some(0),
                    measured_at: Some(SystemTime::now() - std::time::Duration::from_secs(2 * 24 * 60 * 60)),
                },
                ipc::QualityInput {
                    kind: ipc::QualityInputKind::ExitChannels,
                    weight: 0,
                    value: None,
                    points: 50,
                    measured_points: None,
                    measured_at: None,
                },
            ],
        };
        assert_eq!(quality_word(&quality), "37");
        let mut status = status();
        let berlin = &mut status.destinations[0];
        berlin.route_health.as_mut().expect("tracked").quality = Some(quality);
        let Lookup::Found(berlin) = one_destination(&status, "berlin") else {
            panic!("berlin is listed");
        };
        let out = destination_details(&status, berlin);
        assert!(out.contains("Quality: 37/100 (60% measured)\n"), "{out}");
        assert!(out.contains("  status rtt: 0/100 (weight 24%, 310 ms)\n"), "{out}");
        assert!(
            out.contains("  last session: 37/100 (weight 40%, 0.05 MiB/s measured 2days "),
            "{out}"
        );
        assert!(out.contains(" ago, recovering from 0/100)\n"), "{out}");
        assert!(
            out.contains("  exit channels: 50/100 assumed (weight 0%, not measured)\n"),
            "{out}"
        );
    }

    #[test]
    fn one_destination_matches_an_address_and_reports_unknown_ids() {
        let address = ipc::Address::new([2u8; 20]).to_string().to_lowercase();
        assert!(matches!(one_destination(&status(), &address), Lookup::Found(_)));
        assert!(matches!(one_destination(&status(), "nowhere"), Lookup::NotFound));
    }
}
