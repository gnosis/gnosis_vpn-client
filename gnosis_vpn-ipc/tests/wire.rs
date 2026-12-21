//! Golden JSON for the socket protocol; every user interface parses exactly these shapes.
use gnosis_vpn_ipc::*;
use serde_json::{Value, json};

use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn at(ms: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_millis(ms)
}

fn address(byte: u8) -> Address {
    Address::new([byte; 20])
}

fn destination() -> Destination {
    Destination {
        id: "berlin".into(),
        meta: Meta::from_labels([("name".to_string(), "Berlin".to_string())]),
        geo: Some(Geo {
            country: "DE".parse().unwrap(),
            source: GeoSource::AnnouncedIp,
        }),
        address: address(1),
        hops: Hops::try_from(1).unwrap(),
        gnosis_vpn_server: "10.0.0.1:8000".parse().unwrap(),
        wireguard_server: "10.0.0.1:51820".parse().unwrap(),
        source: DestinationSource::Discovered,
        overrides: Overrides::default(),
    }
}

fn round_trips<T: serde::Serialize + serde::de::DeserializeOwned>(value: &T, expected: Value) {
    let json = serde_json::to_value(value).expect("serialize");
    assert_eq!(json, expected);
    let back: T = serde_json::from_value(json.clone()).expect("deserialize");
    assert_eq!(serde_json::to_value(back).expect("re-serialize"), json);
}

#[test]
fn a_request_travels_in_a_versioned_envelope() {
    let envelope = Envelope {
        protocol: PROTOCOL_VERSION,
        request: Request::Connect {
            destination: "berlin".into(),
        },
    };
    round_trips(
        &envelope,
        json!({"protocol": 12, "request": {"type": "connect", "destination": "berlin"}}),
    );
}

#[test]
fn unit_requests_are_tagged_objects() {
    round_trips(&Request::Status, json!({"type": "status"}));
    round_trips(
        &Request::StartClient {
            timeout: Duration::from_secs(600),
        },
        json!({"type": "start_client", "timeout": 600_000}),
    );
}

#[test]
fn replies_carry_a_tagged_response_or_a_service_error() {
    round_trips(
        &Reply::Ok {
            response: Response::Pong,
        },
        json!({"type": "ok", "response": {"type": "pong"}}),
    );
    round_trips(
        &Reply::Err {
            error: ServiceError::ProtocolMismatch { service: 1 },
        },
        json!({"type": "err", "error": {"type": "protocol_mismatch", "service": 1}}),
    );
}

#[test]
fn a_destination_is_flat_with_typed_values() {
    round_trips(
        &destination(),
        json!({
            "id": "berlin",
            "meta": {"name": "Berlin", "description": null, "other": {}},
            "geo": {"country": "DE", "source": {"type": "announced_ip"}},
            "address": address(1).to_string(),
            "hops": 1,
            "gnosis_vpn_server": "10.0.0.1:8000",
            "wireguard_server": "10.0.0.1:51820",
            "source": {"type": "discovered"},
            "overrides": {"configured_meta": {}, "configured_gnosis_vpn_server": null, "configured_wireguard_server": null}
        }),
    );
}

#[test]
fn a_connect_response_nests_inside_the_adjacently_tagged_response() {
    let response = Response::Connect(ConnectResponse::DestinationAmbiguous {
        candidates: vec!["berlin-1".into(), "berlin-2".into()],
    });
    round_trips(
        &response,
        json!({"type": "connect", "data": {"type": "destination_ambiguous", "candidates": ["berlin-1", "berlin-2"]}}),
    );
}

#[test]
fn a_connect_refused_for_another_vpn_names_its_interfaces() {
    let response = Response::Connect(ConnectResponse::OtherVpnActive {
        interfaces: vec!["tailscale0".to_string()],
    });
    round_trips(
        &response,
        json!({"type": "connect", "data": {"type": "other_vpn_active", "interfaces": ["tailscale0"]}}),
    );
}

#[test]
fn a_connect_waiting_for_its_probe_names_the_phase() {
    let response = Response::Connect(ConnectResponse::WaitingToConnect {
        destination: Box::new(destination()),
        route_health: RouteHealthState::CheckFailed {
            error: "versions check failed".to_string(),
        },
    });
    let value = serde_json::to_value(&response).expect("serializes");
    assert_eq!(value["data"]["type"], "waiting_to_connect");
    assert_eq!(
        value["data"]["route_health"],
        json!({"type": "check_failed", "error": "versions check failed"})
    );
}

#[test]
fn a_connect_refused_names_the_phase() {
    let response = Response::Connect(ConnectResponse::UnableToConnect {
        destination: Box::new(destination()),
        route_health: RouteHealthState::NotAllowed,
    });
    let value = serde_json::to_value(&response).expect("serializes");
    assert_eq!(value["data"]["type"], "unable_to_connect");
    assert_eq!(value["data"]["route_health"], json!({"type": "not_allowed"}));
}

#[test]
fn the_connection_is_one_tagged_state() {
    round_trips(&Connection::Disconnected, json!({"type": "disconnected"}));
    round_trips(
        &Connection::Reconnecting {
            destination: "berlin".into(),
            since: at(1_000),
            phase: None,
            step: None,
            issue: None,
        },
        json!({"type": "reconnecting", "destination": "berlin", "since": 1_000, "phase": null, "step": null, "issue": null}),
    );
    round_trips(
        &Connection::Connected {
            destination: "berlin".into(),
            since: at(2_000),
            tunnel_ping_rtt: Some(Duration::from_millis(90)),
            stall: Some(TunnelStall {
                since: at(3_000),
                failed_pings: 2,
                reconnect_at: 3,
                awaiting_payment_since: None,
            }),
            pix: None,
        },
        json!({
            "type": "connected",
            "destination": "berlin",
            "since": 2_000,
            "tunnel_ping_rtt": 90,
            "stall": {"since": 3_000, "failed_pings": 2, "reconnect_at": 3, "awaiting_payment_since": null},
            "pix": null
        }),
    );
}

#[test]
fn warmup_reports_one_merged_stage() {
    let warmup = RunMode::Warmup {
        stage: WarmupStage::WaitingForFunds,
        issue: None,
    };
    let json = serde_json::to_value(&warmup).expect("serialize");
    assert_eq!(
        json,
        json!({"type": "warmup", "stage": {"type": "waiting_for_funds"}, "issue": null})
    );
}

#[test]
fn a_startup_issue_carries_a_tagged_kind_and_its_streak_start() {
    let init = RunMode::Init {
        issue: Some(StartupIssue {
            kind: StartupIssueKind::Unreachable,
            message: "connection refused".to_string(),
            since: at(1_700_000_000_000),
        }),
    };
    let json = serde_json::to_value(&init).expect("serialize");
    assert_eq!(
        json,
        json!({"type": "init", "issue": {
            "kind": {"type": "unreachable"},
            "message": "connection refused",
            "since": 1_700_000_000_000u64,
        }})
    );
}

#[test]
fn balances_are_wei_strings() {
    let balances = BalanceResponse::Available(Box::new(Balances {
        node: Balance::from_wei(1_500_000_000_000_000_000),
        safe: Balance::zero(),
        channels_out: vec![ChannelOut {
            address: address(2),
            balance: Balance::from_wei(750_000_000),
            matched_exit: Some("berlin".into()),
        }],
        info: NodeInfo {
            node_address: address(3),
            node_peer_id: "12D3KooW".into(),
            safe_address: address(4),
        },
        capacity_allocations: None,
        ideal_balance: None,
        funding_status: Some(FundingStatus {
            traffic: FundingLevel::Low,
            gas: FundingLevel::Good,
            wxhopr_deficit: Some(Balance::from_wei(5)),
            xdai_deficit: None,
            refill_shortfall: None,
        }),
        pix_pool: Some(Balance::from_wei(42)),
        pix_reserved: Some(Balance::from_wei(7)),
    }));
    let json = serde_json::to_value(&balances).expect("serialize");
    assert_eq!(json["type"], "available");
    assert_eq!(json["node"], "1500000000000000000");
    assert_eq!(json["safe"], "0");
    assert_eq!(json["channels_out"][0]["balance"], "750000000");
    assert_eq!(json["funding_status"]["traffic"], json!({"type": "low"}));
    assert_eq!(json["funding_status"]["wxhopr_deficit"], "5");
    assert_eq!(json["pix_pool"], "42");
    assert_eq!(json["pix_reserved"], "7");

    let mut older = json;
    older.as_object_mut().expect("object").remove("pix_reserved");
    let BalanceResponse::Available(parsed) = serde_json::from_value(older).expect("an older service still parses")
    else {
        panic!("available");
    };
    assert_eq!(parsed.pix_reserved, None);
}

#[test]
fn exit_traffic_funds_carry_stake_bytes_and_the_kept_share() {
    let funds = ExitTrafficFunds {
        stake: Balance::from_wei(84),
        byte_capacity: 17,
        bytes_from_exits: 78,
        total_bytes_at_pix_price: 90,
        kept_from_data: Balance::from_wei(155),
        price_per_byte: Balance::from_wei(9),
    };
    assert_eq!(
        serde_json::to_value(funds).expect("serialize"),
        json!({"stake": "84", "byte_capacity": 17, "bytes_from_exits": 78, "total_bytes_at_pix_price": 90,
            "kept_from_data": "155", "price_per_byte": "9"})
    );
}

#[test]
fn status_carries_the_pix_price() {
    let json = json!({"run_mode": {"type": "not_running"}, "destinations": [], "target": null,
        "connection": {"type": "disconnected"}, "disconnecting": [], "probes": [], "pix_chunk_bytes": null,
        "pix_price_per_byte": "9", "recent": [], "mode": {"type": "normal"},
        "bootstrap_available": false, "other_vpns": ["tailscale0"],
        "killswitch": {"policy": {"type": "off"}, "settings": {"lockdown": false, "lan_lockdown": false, "allow_tailnet": false}, "tailscale_installed": false}});
    let parsed: Status = serde_json::from_value(json.clone()).expect("parse");
    assert_eq!(parsed.pix_price_per_byte, Balance::from_wei(9));
    assert_eq!(serde_json::to_value(&parsed).expect("serialize"), json);
}

#[test]
fn set_mode_is_a_tagged_request_with_a_tagged_answer() {
    round_trips(
        &Request::SetMode { mode: Mode::Bootstrap },
        json!({"type": "set_mode", "mode": {"type": "bootstrap"}}),
    );
    for (response, tag) in [
        (SetModeResponse::Switching, "switching"),
        (SetModeResponse::Unchanged, "unchanged"),
        (SetModeResponse::Unavailable, "unavailable"),
    ] {
        round_trips(
            &Response::SetMode(response),
            json!({"type": "set_mode", "data": {"type": tag}}),
        );
    }
}

#[test]
fn fund_pix_pool_request_carries_wei() {
    let request = Request::FundPixPool {
        amount: "1.5".parse().expect("token amount"),
    };
    let json = serde_json::to_value(&request).expect("serialize");
    assert_eq!(json, json!({"type": "fund_pix_pool", "amount": "1500000000000000000"}));
}

#[test]
fn fund_pix_pool_already_funding_is_tagged() {
    let response = FundPixPoolResponse::AlreadyFunding;
    let json = serde_json::to_value(&response).expect("serialize");
    assert_eq!(json, json!({"type": "already_funding"}));
}

#[test]
fn refuel_request_carries_its_force_flag() {
    let json = serde_json::to_value(Request::Refuel { force: true }).expect("serialize");
    assert_eq!(json, json!({"type": "refuel", "force": true}));
}

#[test]
fn refuel_response_is_tagged_inside_the_response_data() {
    let json = serde_json::to_value(Response::Refuel(RefuelResponse::NotConnected)).expect("serialize");
    assert_eq!(json, json!({"type": "refuel", "data": {"type": "not_connected"}}));
}

#[test]
fn nerd_stats_carry_tagged_strategy_health_and_optional_counters() {
    let stats = NerdStats::NoInfo {
        tickets: TicketStatsStatus::Waiting,
        strategies: Some(StrategyStats {
            channel_lifecycle: ChannelLifecycleStats {
                health: StrategyHealth::Degraded,
                opens: Some(4),
                closes: Some(1),
                fundings: None,
                finalizations: Some(0),
                required_safe_balance: Some(Balance::from_wei(2_500_000_000_000_000_000)),
            },
            pix: PixStats {
                deposits: Some(12),
                deposits_rejected: None,
                deposits_over_budget: Some(0),
                deposits_failed: Some(1),
            },
        }),
        probing: None,
    };
    round_trips(
        &stats,
        json!({
            "type": "no_info",
            "tickets": {"type": "waiting"},
            "strategies": {
                "channel_lifecycle": {
                    "health": {"type": "degraded"},
                    "opens": 4,
                    "closes": 1,
                    "fundings": null,
                    "finalizations": 0,
                    "required_safe_balance": "2500000000000000000"
                },
                "pix": {
                    "deposits": 12,
                    "deposits_rejected": null,
                    "deposits_over_budget": 0,
                    "deposits_failed": 1
                }
            },
            "probing": null
        }),
    );
}

#[test]
fn an_incompatible_exit_names_its_api_labels() {
    round_trips(
        &RouteHealthState::Incompatible {
            offered: vec![ApiVersion::new(2)],
        },
        json!({"type": "incompatible", "offered": ["v2"]}),
    );
}

#[test]
fn route_health_reports_the_exit_quality() {
    round_trips(
        &RouteHealthView {
            state: RouteHealthState::Routable,
            last_error: None,
            walked_at: Some(at(5_000)),
            quality: Some(ExitQuality {
                score: 72,
                confidence: 36,
                inputs: vec![
                    QualityInput {
                        kind: QualityInputKind::PathValue,
                        weight: 36,
                        value: Some(0.5),
                        points: 100,
                        measured_points: Some(100),
                        measured_at: None,
                    },
                    QualityInput {
                        kind: QualityInputKind::ExitChannels,
                        weight: 0,
                        value: None,
                        points: 50,
                        measured_points: None,
                        measured_at: None,
                    },
                ],
            }),
            quick_probe: None,
            quick_probing_since: None,
        },
        json!({
            "state": {"type": "routable"},
            "last_error": null,
            "walked_at": 5_000,
            "quality": {
                "score": 72,
                "confidence": 36,
                "inputs": [
                    {"kind": {"type": "path_value"}, "weight": 36, "value": 0.5, "points": 100, "measured_points": 100, "measured_at": null},
                    {"kind": {"type": "exit_channels"}, "weight": 0, "value": null, "points": 50, "measured_points": null, "measured_at": null}
                ]
            },
            "quick_probe": null,
            "quick_probing_since": null
        }),
    );
}

#[test]
fn exit_versions_carry_api_labels_and_an_optional_server_version() {
    round_trips(
        &ExitVersions {
            api: vec![ApiVersion::new(1)],
            server: Some(semver::Version::new(0, 7, 1)),
        },
        json!({"api": ["v1"], "server": "0.7.1"}),
    );
}

#[test]
fn slots_name_the_ones_a_registration_still_holds() {
    let slots = |connected, available, total| {
        Slots {
            total,
            available,
            connected,
        }
        .to_string()
    };
    assert_eq!("slots: 1 / 16", slots(1, 15, 16));
    assert_eq!("slots: 1(5 pending) / 16", slots(1, 10, 16));
    // A server reporting more in use than it has must not panic the status output.
    assert_eq!("slots: 9 / 8", slots(9, 4, 8));
}

#[test]
fn pix_chunk_stats_ride_on_the_connection() {
    round_trips(
        &Connection::Connecting {
            destination: "berlin".into(),
            since: at(1_000),
            phase: ConnectPhase::VerifyPing,
            step: ConnectStep::Paying {
                payment: PaymentProgress::Requested,
            },
            issue: None,
            pix: Some(PixChunkStats {
                phase: PixPhase::PaymentPending,
                chunk_bytes: 900,
                bytes_bought: 900,
                bytes_left: Some(800),
            }),
        },
        json!({
            "type": "connecting",
            "destination": "berlin",
            "since": 1_000,
            "phase": {"type": "verify_ping"},
            "step": {"type": "paying", "payment": {"type": "requested"}},
            "issue": null,
            "pix": {
                "phase": {"type": "payment_pending"},
                "chunk_bytes": 900,
                "bytes_bought": 900,
                "bytes_left": 800
            }
        }),
    );
}

#[test]
fn pix_counters_carry_the_empty_in_as_millis() {
    round_trips(
        &PixCounters {
            chunks_committed: 1,
            chunks_paid: 0,
            chunks_failed: 0,
            cost: Balance::from_wei(900),
            bytes_spent: Some(100),
            bytes_received: Some(10),
            empty_in: Some(Duration::from_secs(8)),
        },
        json!({
            "chunks_committed": 1,
            "chunks_paid": 0,
            "chunks_failed": 0,
            "cost": serde_json::to_value(Balance::<WxHopr>::from_wei(900)).expect("serialize"),
            "bytes_spent": 100,
            "bytes_received": 10,
            "empty_in": 8_000
        }),
    );
}

#[test]
fn a_status_from_a_client_without_pix_still_reads() {
    let connected: Connection = serde_json::from_value(json!({
        "type": "connected",
        "destination": "berlin",
        "since": 2_000,
        "tunnel_ping_rtt": null,
        "stall": null
    }))
    .expect("deserialize");
    assert!(matches!(connected, Connection::Connected { pix: None, .. }));
}

#[test]
fn a_stall_shows_only_while_pings_fail() {
    let connected = |stall| Connection::Connected {
        destination: "berlin".into(),
        since: UNIX_EPOCH,
        tunnel_ping_rtt: Some(Duration::from_millis(90)),
        stall,
        pix: None,
    };
    let healthy = connected(None).to_string();
    assert!(!healthy.contains("stalled"), "{healthy}");
    let stalled = connected(Some(TunnelStall {
        since: UNIX_EPOCH,
        failed_pings: 2,
        reconnect_at: 3,
        awaiting_payment_since: None,
    }))
    .to_string();
    assert!(stalled.ends_with("(2/3)"), "{stalled}");
    let held = connected(Some(TunnelStall {
        since: UNIX_EPOCH,
        failed_pings: 2,
        reconnect_at: 3,
        awaiting_payment_since: Some(UNIX_EPOCH),
    }))
    .to_string();
    assert!(held.contains("held for PIX payment"), "{held}");
    assert!(!held.contains("(2/3)"), "{held}");
}

#[test]
fn a_reconnect_without_attempt_names_the_wait() {
    let waiting = Connection::Reconnecting {
        destination: "berlin".into(),
        since: UNIX_EPOCH,
        phase: None,
        step: None,
        issue: None,
    }
    .to_string();
    assert!(waiting.contains("waiting for route health"), "{waiting}");
}

#[test]
fn ownership_refusals_are_service_errors() {
    round_trips(&ServiceError::InUseByOtherUser, json!({"type": "in_use_by_other_user"}));
    round_trips(
        &ServiceError::RootCannotOwnWorker,
        json!({"type": "root_cannot_own_worker"}),
    );
}

#[test]
fn a_failed_spawn_names_its_reason() {
    round_trips(
        &Response::StartClient(StartClientResponse::SpawnFailed {
            reason: "no home dir".to_string(),
        }),
        json!({"type": "start_client", "data": {"type": "spawn_failed", "reason": "no home dir"}}),
    );
}

#[test]
fn info_carries_the_owners_worker_log_dir() {
    round_trips(
        &Response::Info(InfoResponse {
            version: "1.2.3".parse().unwrap(),
            package_version: None,
            log_file: Some("/var/log/gnosisvpn/gnosisvpn.log".into()),
            worker_log_dir: Some("/home/alice/.local/state/gnosisvpn/logs".into()),
        }),
        json!({"type": "info", "data": {
            "version": "1.2.3",
            "package_version": null,
            "log_file": "/var/log/gnosisvpn/gnosisvpn.log",
            "worker_log_dir": "/home/alice/.local/state/gnosisvpn/logs",
        }}),
    );
}

#[test]
fn traffic_requests_are_tagged_objects() {
    round_trips(&Request::TrafficInterfaces, json!({"type": "traffic_interfaces"}));
    round_trips(
        &Request::TrafficStart(traffic::StartRequest {
            interface_id: "en0".to_string(),
        }),
        json!({"type": "traffic_start", "interface_id": "en0"}),
    );
    round_trips(
        &Request::TrafficRead(traffic::ReadRequest {
            session_id: 2,
            cursor: 7,
        }),
        json!({"type": "traffic_read", "session_id": 2, "cursor": 7}),
    );
    round_trips(
        &Request::TrafficStop(traffic::StopRequest { session_id: 2 }),
        json!({"type": "traffic_stop", "session_id": 2}),
    );
}

#[test]
fn traffic_start_replies_are_tagged_objects() {
    let interface = traffic::Interface {
        id: "en0".to_string(),
        name: "en0".to_string(),
        addresses: vec!["192.0.2.2".parse().unwrap()],
        is_default: true,
    };
    round_trips(
        &Response::TrafficStart(traffic::StartReply::Started(traffic::StartResponse {
            session_id: 1,
            interface,
            protocol: traffic::PROTOCOL_VERSION,
        })),
        json!({"type": "traffic_start", "data": {
            "type": "started",
            "session_id": 1,
            "interface": {"id": "en0", "name": "en0", "addresses": ["192.0.2.2"], "is_default": true},
            "protocol": 5,
        }}),
    );
    round_trips(
        &Response::TrafficStart(traffic::StartReply::Failed {
            reason: "Interface wg0 is not available".to_string(),
        }),
        json!({"type": "traffic_start", "data": {"type": "failed", "reason": "Interface wg0 is not available"}}),
    );
}

#[test]
fn connect_issue_names_its_kind_and_reason() {
    round_trips(
        &Connection::Reconnecting {
            destination: "berlin".into(),
            since: at(1_000),
            phase: Some(ConnectPhase::KillswitchLockdown),
            step: Some(ConnectStep::Securing),
            issue: Some(ConnectIssue {
                kind: ConnectIssueKind::RegistrationFailed {
                    reason: RegistrationFailure::Timeout,
                },
                attempts: 2,
                message: "Request timed out".to_string(),
            }),
        },
        json!({
            "type": "reconnecting",
            "destination": "berlin",
            "since": 1_000,
            "phase": {"type": "killswitch_lockdown"},
            "step": {"type": "securing"},
            "issue": {
                "kind": {"type": "registration_failed", "reason": {"type": "timeout"}},
                "attempts": 2,
                "message": "Request timed out"
            }
        }),
    );
}

#[test]
fn connect_issue_prints_kind_count_reason_and_cause() {
    let issue = |kind, message: &str| ConnectIssue {
        kind,
        attempts: 2,
        message: message.to_string(),
    };
    let timeout = ConnectIssueKind::RegistrationFailed {
        reason: RegistrationFailure::Timeout,
    };
    let not_found = ConnectIssueKind::RegistrationFailed {
        reason: RegistrationFailure::NotFound,
    };

    assert_eq!(
        issue(timeout, "operation timed out").to_string(),
        "registration failed (2x): timeout, operation timed out"
    );
    assert_eq!(
        issue(not_found, "Registration not found").to_string(),
        "registration failed (2x): registration not found"
    );
    assert_eq!(
        issue(ConnectIssueKind::ExitUnreachable, "no route to peer").to_string(),
        "exit unreachable (2x): no route to peer"
    );
}

#[test]
fn the_killswitch_policy_is_a_tagged_state() {
    round_trips(&Policy::Off, json!({"type": "off"}));
    round_trips(&Policy::Connected, json!({"type": "connected"}));
    round_trips(
        &Policy::Blocked {
            reason: BlockReason::Reconnecting,
        },
        json!({"type": "blocked", "reason": {"type": "reconnecting"}}),
    );
    round_trips(
        &KillswitchStatus {
            policy: Policy::Blocked {
                reason: BlockReason::WorkerFailed {
                    cause: WorkerFailure::DataUnavailable,
                },
            },
            settings: KillswitchSettings::default(),
            tailscale_installed: false,
        },
        json!({"policy": {"type": "blocked", "reason": {"type": "worker_failed", "cause": {"type": "data_unavailable"}}}, "settings": {"lockdown": false, "lan_lockdown": false, "allow_tailnet": false}, "tailscale_installed": false}),
    );
}

#[test]
fn killswitch_settings_travel_in_status_and_requests() {
    let settings = KillswitchSettings {
        lockdown: true,
        lan_lockdown: false,
        allow_tailnet: true,
    };
    round_trips(
        &KillswitchStatus {
            policy: Policy::Blocked {
                reason: BlockReason::Lockdown,
            },
            settings,
            tailscale_installed: true,
        },
        json!({"policy": {"type": "blocked", "reason": {"type": "lockdown"}}, "settings": {"lockdown": true, "lan_lockdown": false, "allow_tailnet": true}, "tailscale_installed": true}),
    );
    round_trips(
        &Request::SetKillswitch {
            lockdown: Some(true),
            lan_lockdown: None,
            allow_tailnet: Some(false),
        },
        json!({"type": "set_killswitch", "lockdown": true, "lan_lockdown": null, "allow_tailnet": false}),
    );
    round_trips(
        &Response::SetKillswitch(SetKillswitchResponse::Applied { settings }),
        json!({"type": "set_killswitch", "data": {"type": "applied", "settings": {"lockdown": true, "lan_lockdown": false, "allow_tailnet": true}}}),
    );
    round_trips(
        &Response::SetKillswitch(SetKillswitchResponse::StateUnreadable),
        json!({"type": "set_killswitch", "data": {"type": "state_unreadable"}}),
    );
}

#[test]
fn a_worker_failure_is_a_tagged_cause() {
    round_trips(&WorkerFailure::DataUnavailable, json!({"type": "data_unavailable"}));
    round_trips(
        &WorkerFailure::InvalidConfig { exit_code: 78 },
        json!({"type": "invalid_config", "exit_code": 78}),
    );
    round_trips(
        &WorkerFailure::Other { exit_code: 99 },
        json!({"type": "other", "exit_code": 99}),
    );
}

#[test]
fn a_permanent_worker_exit_code_maps_to_its_cause() {
    assert_eq!(WorkerFailure::from_exit_code(73), WorkerFailure::DataUnavailable);
    assert_eq!(WorkerFailure::from_exit_code(77), WorkerFailure::IdentityRejected);
    assert_eq!(
        WorkerFailure::from_exit_code(64),
        WorkerFailure::InvalidConfig { exit_code: 64 }
    );
    assert_eq!(
        WorkerFailure::from_exit_code(78),
        WorkerFailure::InvalidConfig { exit_code: 78 }
    );
    assert_eq!(
        WorkerFailure::from_exit_code(99),
        WorkerFailure::Other { exit_code: 99 }
    );
}

#[test]
fn a_worker_failure_reads_as_a_plain_sentence() {
    assert_eq!(
        WorkerFailure::DataUnavailable.to_string(),
        "Gnosis VPN cannot access your data, e.g. while your home directory is locked"
    );
    assert_eq!(
        WorkerFailure::InvalidConfig { exit_code: 78 }.to_string(),
        "Gnosis VPN rejected its configuration (exit code 78)"
    );
    assert_eq!(
        WorkerFailure::Other { exit_code: 99 }.to_string(),
        "Gnosis VPN stopped with exit code 99"
    );
}
