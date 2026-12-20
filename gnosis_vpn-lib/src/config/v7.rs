/// Config v7: the current, canonical config schema. Older version modules (`v3`–`v6`) hold only
/// their own historical dialect differences and forward-convert into this module's `Config`
/// rather than duplicating the shared schema.
///
/// Two things are new relative to v6: `[destinations]` is optional — a config with none is valid,
/// relying entirely on `gnosis_vpn-lib`'s exit-node discovery instead of static config — and each
/// configured destination may carry its own `gnosis_vpn_server`/`wireguard_server`, overriding the
/// global `[connection.bridge/wg].target` default for that destination when present.
use bytesize::ByteSize;
use edgli::hopr_lib::HopRouting;
use edgli::hopr_lib::api::types::primitive::prelude::{Address, HoprBalance, XDaiBalance};
use edgli::hopr_lib::exports::network::types::types::{IpOrHost, SealedHost};
use edgli::hopr_lib::exports::transport::{SessionCapabilities, SessionCapability, SessionTarget};
use human_bandwidth::re::bandwidth::Bandwidth;
use serde::{Deserialize, Deserializer, Serialize};
use serde_with::{DisplayFromStr, serde_as};

use std::collections::HashMap;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use std::vec::Vec;

use crate::config;
use crate::connection::destination::{
    DEFAULT_HOPS, DefaultTargets, Destination as ConnDestination, DestinationSource, Destinations, Meta,
    configured_overrides,
};
use crate::connection::options;
use crate::exit_quality::{self, ConfigError as ExitQualityConfigError, Curve, ExitQualityConfig};
use crate::hopr::blokli_config::BlokliConfig as HoprBlokliConfig;
use crate::hopr::cowswap_config::{self, CowswapConfig};
use crate::hopr::pix_config::PixConfig;
use crate::hopr::strategy_config::StrategyConfig;
use crate::network_probing::ProbingPolicy;
use crate::ping;
use crate::wireguard::Config as WireGuardConfig;

// Maximum supported hop count.
pub(super) const MAX_HOPS: u8 = 3;

const MIN_ORDER_VALIDITY: Duration = Duration::from_secs(120);
const MAX_ORDER_VALIDITY: Duration = Duration::from_secs(24 * 60 * 60);
/// 0.1 xDAI between the target and the purchase line: the purchase's three transactions are paid out of it.
const PURCHASE_GAS_ROOM_WEI: u64 = 100_000_000_000_000_000;

// ── Connection / session config ───────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct Connection {
    #[serde(default, with = "humantime_serde::option")]
    pub(super) http_timeout: Option<Duration>,
    #[serde(default, with = "humantime_serde::option")]
    pub(super) register_timeout: Option<Duration>,
    pub(super) bridge: Option<ConnectionProtocol>,
    pub(super) wg: Option<ConnectionProtocol>,
    pub(super) ping: Option<PingOptions>,
    pub(super) surb_balancing: Option<SurbBalancingConfig>,
    pub(super) pix: Option<PixOptionsConfig>,
    pub(super) health_check_intervals: Option<HealthCheckIntervalOptions>,
    pub(super) lan_lockdown: Option<bool>,
    pub(super) probe_local_addresses: Option<bool>,
    #[serde(default, deserialize_with = "validate_path_planner_min_ack_rate")]
    pub(super) path_planner_min_ack_rate: Option<f64>,
    #[serde(default)]
    pub(super) path_planner: Option<options::PathPlannerOptions>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) enum Capability {
    #[serde(alias = "segmentation")]
    Segmentation,
    #[serde(alias = "retransmission")]
    Retransmission,
    #[serde(alias = "retransmission_ack_only")]
    RetransmissionAckOnly,
    #[serde(alias = "no_delay")]
    NoDelay,
    #[serde(alias = "no_rate_control")]
    NoRateControl,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct ConnectionProtocol {
    pub(super) capabilities: Option<Vec<Capability>>,
    pub(super) target: Option<SocketAddr>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct PingOptions {
    #[serde(default, deserialize_with = "validate_ping_address")]
    pub(super) address: Option<IpAddr>,
    #[serde(default, with = "humantime_serde::option")]
    pub(super) timeout: Option<Duration>,
    pub(super) ttl: Option<u32>,
    pub(super) seq_count: Option<u16>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct HealthCheckIntervalOptions {
    #[serde(
        default,
        deserialize_with = "validate_nonzero_duration",
        serialize_with = "humantime_serde::option::serialize"
    )]
    pub(super) version: Option<Duration>,
    #[serde(
        default,
        deserialize_with = "validate_nonzero_duration",
        serialize_with = "humantime_serde::option::serialize"
    )]
    pub(super) ping: Option<Duration>,
    #[serde(
        default,
        deserialize_with = "validate_nonzero_duration",
        serialize_with = "humantime_serde::option::serialize"
    )]
    pub(super) load: Option<Duration>,
    #[serde(
        default,
        deserialize_with = "validate_nonzero_duration",
        serialize_with = "humantime_serde::option::serialize"
    )]
    pub(super) tunnel_ping: Option<Duration>,
    #[serde(default, deserialize_with = "validate_tunnel_ping_max_failures")]
    pub(super) tunnel_ping_max_failures: Option<u32>,
    #[serde(
        default,
        deserialize_with = "validate_nonzero_duration",
        serialize_with = "humantime_serde::option::serialize"
    )]
    pub(super) tunnel_ping_max_rtt: Option<Duration>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct SessionSurbConfig {
    pub(super) enabled: Option<bool>,
    pub(super) buffer: Option<ByteSize>,
    #[serde(default, with = "human_bandwidth::serde")]
    pub(super) max_surb_upstream: Option<Bandwidth>,
    pub(super) always_max_out_surbs: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct SurbRampConfig {
    #[serde(default, with = "humantime_serde::option")]
    pub(super) interval: Option<Duration>,
    #[serde(default, with = "humantime_serde::option")]
    pub(super) duration: Option<Duration>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct SurbBalancingConfig {
    pub(super) ping: Option<SessionSurbConfig>,
    pub(super) main: Option<SessionSurbConfig>,
    pub(super) bridge: Option<SessionSurbConfig>,
    pub(super) relayer: Option<SessionSurbConfig>,
    pub(super) ramp: Option<SurbRampConfig>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct SessionPixConfig {
    enabled: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct PixOptionsConfig {
    ping_main: Option<SessionPixConfig>,
    bridge: Option<SessionPixConfig>,
    pub(super) dimensions: Option<options::PixDimensionOptions>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct WireGuard {
    pub(super) allowed_ips: Option<String>,
    pub(super) dns: Option<WireGuardDNS>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct WireGuardDNS {
    pub overwrite: bool,
    pub servers: Option<String>,
}

impl WireGuardDNS {
    fn default_server() -> String {
        "1.1.1.1,8.8.8.8".to_string()
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct BlokliConfig {
    #[serde(default, with = "humantime_serde::option")]
    pub(super) connection_sync_timeout: Option<Duration>,
    pub(super) sync_tolerance: Option<usize>,
    #[serde(default, with = "humantime_serde::option")]
    pub(super) request_timeout: Option<Duration>,
    #[serde(default, with = "humantime_serde::option")]
    pub(super) resolve_timeout: Option<Duration>,
}

// ── Shared helpers ────────────────────────────────────────────────────────────

fn validate_path_planner_min_ack_rate<'de, D>(deserializer: D) -> Result<Option<f64>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<f64>::deserialize(deserializer)?;
    match value {
        Some(v) if !(0.0..=1.0).contains(&v) => Err(serde::de::Error::custom(
            "path_planner_min_ack_rate must be in the range [0.0, 1.0]",
        )),
        other => Ok(other),
    }
}

fn validate_refuel_slippage<'de, D>(deserializer: D) -> Result<Option<f64>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<f64>::deserialize(deserializer)?;
    match value {
        Some(v) if !(0.0..=0.5).contains(&v) => Err(serde::de::Error::custom(
            "cowswap.wxhopr2xdai.slippage must be in the range [0.0, 0.5]",
        )),
        other => Ok(other),
    }
}

fn validate_tunnel_ping_max_failures<'de, D>(deserializer: D) -> Result<Option<u32>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<i64>::deserialize(deserializer)?;
    match value {
        None => Ok(None),
        Some(n) if n < 1 => Err(serde::de::Error::custom("tunnel_ping_max_failures must be at least 1")),
        Some(n) => u32::try_from(n)
            .map(Some)
            .map_err(|_| serde::de::Error::custom("tunnel_ping_max_failures is out of range")),
    }
}

// The ping gates user traffic, so only a reply that crossed the tunnel may answer it.
fn validate_ping_address<'de, D>(deserializer: D) -> Result<Option<IpAddr>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<IpAddr>::deserialize(deserializer)?;
    let Some(address) = value else {
        return Ok(None);
    };
    let is_link_local = match address {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    };
    let is_host_local = address.is_loopback() || address.is_unspecified() || is_link_local;
    if is_host_local {
        return Err(serde::de::Error::custom(format!(
            "connection.ping.address {address} is host-local and can't verify the tunnel"
        )));
    }
    Ok(Some(address))
}

// Zero intervals feed `time::sleep(0)` and hammer the exit; a zero RTT ceiling calls every reply slow.
fn validate_nonzero_duration<'de, D>(deserializer: D) -> Result<Option<Duration>, D::Error>
where
    D: Deserializer<'de>,
{
    let value: Option<Duration> = humantime_serde::option::deserialize(deserializer)?;
    match value {
        Some(d) if d.is_zero() => Err(serde::de::Error::custom(
            "health check intervals must be greater than zero",
        )),
        other => Ok(other),
    }
}

pub(super) fn validate_hops<'de, D>(deserializer: D) -> Result<u8, D::Error>
where
    D: Deserializer<'de>,
{
    let value = u8::deserialize(deserializer)?;
    if value <= MAX_HOPS {
        Ok(value)
    } else {
        Err(serde::de::Error::custom(format!(
            "hops must be less than or equal to {MAX_HOPS}"
        )))
    }
}

pub(super) fn to_flags(caps: Vec<Capability>) -> SessionCapabilities {
    let mut flags = SessionCapabilities::empty();
    for cap in caps {
        let cap = match cap {
            Capability::Segmentation => SessionCapability::Segmentation,
            Capability::Retransmission => SessionCapability::RetransmissionNack,
            Capability::RetransmissionAckOnly => SessionCapability::RetransmissionAck,
            Capability::NoDelay => SessionCapability::NoDelay,
            Capability::NoRateControl => SessionCapability::NoRateControl,
        };
        flags |= cap;
    }
    flags
}

impl Connection {
    // ACK-only: NACKs cannot recover a single-frame request lost whole; retransmission also activates flow control.
    pub fn default_bridge_capabilities() -> Vec<Capability> {
        vec![
            Capability::Segmentation,
            Capability::RetransmissionAckOnly,
            Capability::NoRateControl,
        ]
    }

    pub fn default_wg_capabilities() -> Vec<Capability> {
        // NoDelay on a stateless session preserves UDP/WireGuard datagram boundaries over the
        // session (hoprnet#8356): each datagram is delivered as exactly one read, so neptun never
        // sees a split/coalesced buffer.
        vec![Capability::Segmentation, Capability::NoDelay]
    }

    pub fn default_bridge_socket() -> SocketAddr {
        SocketAddr::from(([172, 30, 0, 1], 8000))
    }

    pub fn default_bridge_target() -> SessionTarget {
        SessionTarget::TcpStream(SealedHost::Plain(IpOrHost::Ip(Self::default_bridge_socket())))
    }

    pub fn default_wg_socket() -> SocketAddr {
        SocketAddr::from(([172, 30, 0, 1], 51820))
    }

    pub fn default_wg_target() -> SessionTarget {
        SessionTarget::UdpStream(SealedHost::Plain(IpOrHost::Ip(Self::default_wg_socket())))
    }

    pub fn default_http_timeout() -> Duration {
        Duration::from_secs(60)
    }

    pub fn default_register_timeout() -> Duration {
        Duration::from_secs(10)
    }
}

pub(super) fn apply_session_surb(
    cfg: Option<SessionSurbConfig>,
    def: options::SessionSurbOptions,
) -> options::SessionSurbOptions {
    match cfg {
        None => def,
        Some(c) => {
            let enabled = c.enabled.unwrap_or(def.enabled);
            // A tier that never maxes out by default (bridge) stays at 1 SURB per request.
            let max_out_by_default = enabled && def.always_max_out_surbs;
            options::SessionSurbOptions {
                enabled,
                buffer: c.buffer.unwrap_or(def.buffer),
                max_surb_upstream: c.max_surb_upstream.unwrap_or(def.max_surb_upstream),
                always_max_out_surbs: c.always_max_out_surbs.unwrap_or(max_out_by_default),
            }
        }
    }
}

fn apply_session_pix(cfg: Option<SessionPixConfig>, def: options::SessionPixOptions) -> options::SessionPixOptions {
    match cfg {
        None => def,
        Some(c) => options::SessionPixOptions {
            enabled: c.enabled.unwrap_or(def.enabled),
        },
    }
}

impl From<Option<Connection>> for options::Options {
    fn from(conn: Option<Connection>) -> Self {
        let connection = conn.as_ref();
        let bridge_target = connection
            .and_then(|c| c.bridge.as_ref())
            .and_then(|b| b.target)
            .map(|socket| SessionTarget::TcpStream(SealedHost::Plain(IpOrHost::Ip(socket))))
            .unwrap_or(Connection::default_bridge_target());
        let bridge_caps = connection
            .and_then(|c| c.bridge.as_ref())
            .and_then(|b| b.capabilities.clone())
            .unwrap_or(Connection::default_bridge_capabilities());
        let params_bridge = options::SessionParameters::new(bridge_target, to_flags(bridge_caps));

        let wg_target = connection
            .and_then(|c| c.wg.as_ref())
            .and_then(|w| w.target)
            .map(|socket| SessionTarget::UdpStream(SealedHost::Plain(IpOrHost::Ip(socket))))
            .unwrap_or(Connection::default_wg_target());
        let wg_caps = connection
            .and_then(|c| c.wg.as_ref())
            .and_then(|w| w.capabilities.clone())
            .unwrap_or(Connection::default_wg_capabilities());
        let params_wg = options::SessionParameters::new(wg_target, to_flags(wg_caps));

        let sessions = options::Sessions {
            bridge: params_bridge,
            wg: params_wg,
        };

        let def_opts = ping::Options::default();
        let ping_opts = connection
            .and_then(|c| c.ping.as_ref())
            .map(|p| ping::Options {
                address: p.address.unwrap_or(def_opts.address),
                timeout: p.timeout.unwrap_or(def_opts.timeout),
                ttl: p.ttl.unwrap_or(def_opts.ttl),
                seq_count: p.seq_count.unwrap_or(def_opts.seq_count),
            })
            .unwrap_or(def_opts);

        let surb_cfg = connection.and_then(|c| c.surb_balancing.clone());
        let def = options::SurbBalancing::default();
        let surb_balancing = options::SurbBalancing {
            ping: apply_session_surb(surb_cfg.as_ref().and_then(|s| s.ping.clone()), def.ping),
            main: apply_session_surb(surb_cfg.as_ref().and_then(|s| s.main.clone()), def.main),
            bridge: apply_session_surb(surb_cfg.as_ref().and_then(|s| s.bridge.clone()), def.bridge),
            relayer: apply_session_surb(surb_cfg.as_ref().and_then(|s| s.relayer.clone()), def.relayer),
            ramp: options::SurbRampOptions {
                interval: surb_cfg
                    .as_ref()
                    .and_then(|s| s.ramp.as_ref())
                    .and_then(|r| r.interval)
                    .unwrap_or(def.ramp.interval),
                duration: surb_cfg
                    .as_ref()
                    .and_then(|s| s.ramp.as_ref())
                    .and_then(|r| r.duration)
                    .unwrap_or(def.ramp.duration),
            },
        };

        let pix_cfg = connection.and_then(|c| c.pix.clone());
        let def_pix = options::PixOptions::default();
        let pix = options::PixOptions {
            ping_main: apply_session_pix(pix_cfg.as_ref().and_then(|s| s.ping_main.clone()), def_pix.ping_main),
            bridge: apply_session_pix(pix_cfg.as_ref().and_then(|s| s.bridge.clone()), def_pix.bridge),
            dimensions: pix_cfg
                .as_ref()
                .and_then(|s| s.dimensions.clone())
                .unwrap_or(def_pix.dimensions),
        };

        let http_timeout = connection
            .and_then(|c| c.http_timeout)
            .unwrap_or(Connection::default_http_timeout());

        let register_timeout = connection
            .and_then(|c| c.register_timeout)
            .unwrap_or(Connection::default_register_timeout());

        let timeouts = options::Timeouts {
            http: http_timeout,
            register: register_timeout,
        };

        let def_intervals = options::HealthCheckIntervals::default();
        let health_check_intervals = connection
            .and_then(|c| c.health_check_intervals.as_ref())
            .map(|h| options::HealthCheckIntervals {
                version: h.version.unwrap_or(def_intervals.version),
                ping: h.ping.unwrap_or(def_intervals.ping),
                load: h.load.unwrap_or(def_intervals.load),
                tunnel_ping: h.tunnel_ping.unwrap_or(def_intervals.tunnel_ping),
                tunnel_ping_max_failures: h
                    .tunnel_ping_max_failures
                    .unwrap_or(def_intervals.tunnel_ping_max_failures),
                tunnel_ping_max_rtt: h.tunnel_ping_max_rtt.unwrap_or(def_intervals.tunnel_ping_max_rtt),
            })
            .unwrap_or(def_intervals);

        options::Options {
            sessions,
            ping_options: ping_opts,
            surb_balancing,
            pix,
            timeouts,
            health_check_intervals,
            lan_lockdown: connection.and_then(|c| c.lan_lockdown).unwrap_or(false),
            probe_local_addresses: connection.and_then(|c| c.probe_local_addresses).unwrap_or(false),
            path_planner_min_ack_rate: connection
                .and_then(|c| c.path_planner_min_ack_rate)
                .unwrap_or(options::DEFAULT_PATH_PLANNER_MIN_ACK_RATE),
            path_planner: connection.and_then(|c| c.path_planner.clone()).unwrap_or_default(),
        }
    }
}

impl From<Option<WireGuard>> for WireGuardConfig {
    fn from(value: Option<WireGuard>) -> Self {
        let allowed_ips = value.as_ref().and_then(|wg| wg.allowed_ips.clone());
        let dns = value
            .as_ref()
            .and_then(|wg| {
                wg.dns.as_ref().map(|dns| {
                    if dns.overwrite {
                        Some(dns.servers.clone().unwrap_or(WireGuardDNS::default_server()))
                    } else {
                        None
                    }
                })
            })
            .unwrap_or(Some(WireGuardDNS::default_server()));
        WireGuardConfig::new(allowed_ips, dns)
    }
}

impl From<Option<BlokliConfig>> for HoprBlokliConfig {
    fn from(value: Option<BlokliConfig>) -> Self {
        let connection_sync_timeout = value
            .as_ref()
            .and_then(|b| b.connection_sync_timeout)
            .unwrap_or_else(|| HoprBlokliConfig::default().connection_sync_timeout);
        let sync_tolerance = value
            .as_ref()
            .and_then(|b| b.sync_tolerance)
            .unwrap_or_else(|| HoprBlokliConfig::default().sync_tolerance);
        let request_timeout = value
            .as_ref()
            .and_then(|b| b.request_timeout)
            .unwrap_or_else(|| HoprBlokliConfig::default().request_timeout);
        let resolve_timeout = value
            .as_ref()
            .and_then(|b| b.resolve_timeout)
            .unwrap_or_else(|| HoprBlokliConfig::default().resolve_timeout);
        HoprBlokliConfig {
            connection_sync_timeout,
            sync_tolerance,
            request_timeout,
            resolve_timeout,
        }
    }
}

// ── Strategy config ────────────────────────────────────────────────────────────

#[serde_as]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct ChannelAllowlistConfig {
    pub(super) enabled: bool,
    #[serde_as(as = "Vec<DisplayFromStr>")]
    pub(super) peers: Vec<Address>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct Strategy {
    pub(super) min_open_channels: Option<usize>,
    pub(super) target_open_channels: Option<usize>,
    pub(super) channel_allowlist: Option<ChannelAllowlistConfig>,
    #[serde(default, deserialize_with = "validate_channel_capacity")]
    pub(super) channel_capacity: Option<ByteSize>,
    pub(super) topup_capacity: Option<ByteSize>,
    pub(super) lower_capacity_threshold: Option<ByteSize>,
    pub(super) sizing_mode: Option<edgli::strategy::CapacitySizingMode>,
}

/// Rejects a capacity edgli cannot turn into a funding config.
///
/// It derives the safe balance gate by scaling the capacity up, so a value near
/// `u64::MAX` overflows and fails every reactor start. That failure is retried on a
/// timer with a generic message, so without this the config loads fine and the node
/// silently never opens a channel — naming the key here turns it into a load error.
fn validate_channel_capacity<'de, D>(deserializer: D) -> Result<Option<ByteSize>, D::Error>
where
    D: Deserializer<'de>,
{
    /// Headroom edgli needs above the requested capacity to size the safe gate.
    const MAX_SAFE_SCALING: u64 = 2;

    match Option::<ByteSize>::deserialize(deserializer)? {
        Some(v) if v.as_u64() > u64::MAX / MAX_SAFE_SCALING => Err(serde::de::Error::custom(format!(
            "channel_capacity must not exceed {}",
            ByteSize::b(u64::MAX / MAX_SAFE_SCALING)
        ))),
        other => Ok(other),
    }
}

impl From<Option<Strategy>> for StrategyConfig {
    fn from(v: Option<Strategy>) -> Self {
        let def = StrategyConfig::default();
        Self {
            min_open_channels: v
                .as_ref()
                .and_then(|s| s.min_open_channels)
                .unwrap_or(def.min_open_channels),
            target_open_channels: v
                .as_ref()
                .and_then(|s| s.target_open_channels)
                .unwrap_or(def.target_open_channels),
            channel_allowlist: v
                .as_ref()
                .and_then(|s| s.channel_allowlist.as_ref())
                .and_then(|c| c.enabled.then(|| c.peers.iter().cloned().collect())),
            channel_capacity: v.as_ref().and_then(|s| s.channel_capacity),
            topup_capacity: v.as_ref().and_then(|s| s.topup_capacity),
            lower_capacity_threshold: v.as_ref().and_then(|s| s.lower_capacity_threshold),
            sizing_mode: v.as_ref().and_then(|s| s.sizing_mode.clone()),
        }
    }
}

#[serde_as]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct PixStrategy {
    #[serde_as(as = "Option<DisplayFromStr>")]
    #[serde(default)]
    pub(super) price_per_byte: Option<HoprBalance>,
    #[serde_as(as = "Option<DisplayFromStr>")]
    #[serde(default)]
    pub(super) max_ssa_allocation: Option<HoprBalance>,
    #[serde_as(as = "Option<DisplayFromStr>")]
    #[serde(default)]
    pub(super) max_spend_per_window: Option<HoprBalance>,
    #[serde(default, with = "humantime_serde::option")]
    pub(super) spend_window: Option<Duration>,
    #[serde(default, with = "humantime_serde::option")]
    pub(super) deposit_buffer_period: Option<Duration>,
    #[serde(default, with = "humantime_serde::option")]
    pub(super) max_deposit_tracking_time: Option<Duration>,
    pub(super) max_deposit_retries: Option<usize>,
    #[serde_as(as = "Option<DisplayFromStr>")]
    #[serde(default)]
    pub(super) min_safe_hopr_reserve: Option<HoprBalance>,
    #[serde(default)]
    pub(super) relayer_url: Option<url::Url>,
    #[serde_as(as = "Option<DisplayFromStr>")]
    #[serde(default)]
    pub(super) funding_min_available: Option<HoprBalance>,
    #[serde_as(as = "Option<DisplayFromStr>")]
    #[serde(default)]
    pub(super) funding_top_up: Option<HoprBalance>,
    #[serde(default)]
    pub(super) fund_at_startup: Option<bool>,
    #[serde(default)]
    pub(super) reclaim_channels: Option<bool>,
    #[serde(default)]
    pub(super) activation_fee_multiplier: Option<f64>,
    #[serde(default, with = "humantime_serde::option")]
    pub(super) max_funding_time: Option<Duration>,
    #[serde(default, with = "humantime_serde::option")]
    pub(super) direct_shield_settle_grace: Option<Duration>,
}

impl From<Option<PixStrategy>> for PixConfig {
    fn from(v: Option<PixStrategy>) -> Self {
        let def = PixConfig::default();
        Self {
            price_per_byte: v.as_ref().and_then(|p| p.price_per_byte).unwrap_or(def.price_per_byte),
            max_ssa_allocation: v
                .as_ref()
                .and_then(|p| p.max_ssa_allocation)
                .unwrap_or(def.max_ssa_allocation),
            max_spend_per_window: v
                .as_ref()
                .and_then(|p| p.max_spend_per_window)
                .unwrap_or(def.max_spend_per_window),
            spend_window: v.as_ref().and_then(|p| p.spend_window).unwrap_or(def.spend_window),
            deposit_buffer_period: v
                .as_ref()
                .and_then(|p| p.deposit_buffer_period)
                .unwrap_or(def.deposit_buffer_period),
            max_deposit_tracking_time: v
                .as_ref()
                .and_then(|p| p.max_deposit_tracking_time)
                .unwrap_or(def.max_deposit_tracking_time),
            max_deposit_retries: v.as_ref().and_then(|p| p.max_deposit_retries),
            min_safe_hopr_reserve: v.as_ref().and_then(|p| p.min_safe_hopr_reserve),
            funding_min_available: v
                .as_ref()
                .and_then(|p| p.funding_min_available)
                .unwrap_or(def.funding_min_available),
            funding_top_up: v.as_ref().and_then(|p| p.funding_top_up).unwrap_or(def.funding_top_up),
            fund_at_startup: v
                .as_ref()
                .and_then(|p| p.fund_at_startup)
                .unwrap_or(def.fund_at_startup),
            reclaim_channels: v
                .as_ref()
                .and_then(|p| p.reclaim_channels)
                .unwrap_or(def.reclaim_channels),
            activation_fee_multiplier: v
                .as_ref()
                .and_then(|p| p.activation_fee_multiplier)
                .unwrap_or(def.activation_fee_multiplier),
            max_funding_time: v.as_ref().and_then(|p| p.max_funding_time),
            direct_shield_settle_grace: v.as_ref().and_then(|p| p.direct_shield_settle_grace),
            relayer_url: v.and_then(|p| p.relayer_url).unwrap_or(def.relayer_url),
        }
    }
}

#[serde_as]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct Cowswap {
    #[serde_as(as = "Option<DisplayFromStr>")]
    #[serde(default)]
    pub(super) xdai_target: Option<XDaiBalance>,
    pub(super) wxhopr2xdai: Option<WxHopr2XDai>,
    pub(super) xdai2wxhopr: Option<XDai2WxHopr>,
}

#[serde_as]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct WxHopr2XDai {
    pub(super) enabled: Option<bool>,
    pub(super) only_when_connected: Option<bool>,
    #[serde_as(as = "Option<DisplayFromStr>")]
    #[serde(default)]
    pub(super) trigger_below: Option<XDaiBalance>,
    #[serde(default, deserialize_with = "validate_refuel_slippage")]
    pub(super) slippage: Option<f64>,
    #[serde(default, with = "humantime_serde::option")]
    pub(super) cooldown: Option<Duration>,
    #[serde(default, with = "humantime_serde::option")]
    pub(super) order_validity: Option<Duration>,
    #[serde(default, with = "humantime_serde::option")]
    pub(super) request_timeout: Option<Duration>,
}

#[serde_as]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct XDai2WxHopr {
    pub(super) enabled: Option<bool>,
    #[serde_as(as = "Option<DisplayFromStr>")]
    #[serde(default)]
    pub(super) trigger_above: Option<XDaiBalance>,
    #[serde(default, with = "humantime_serde::option")]
    pub(super) cooldown: Option<Duration>,
    #[serde(default, with = "humantime_serde::option")]
    pub(super) order_validity: Option<Duration>,
}

impl From<Option<Cowswap>> for CowswapConfig {
    fn from(v: Option<Cowswap>) -> Self {
        let def = CowswapConfig::default();
        let Some(v) = v else {
            return def;
        };
        Self {
            xdai_target: v.xdai_target.unwrap_or(def.xdai_target),
            wxhopr2xdai: v
                .wxhopr2xdai
                .map_or(def.wxhopr2xdai.clone(), |r| cowswap_config::WxHopr2XDai {
                    enabled: r.enabled.unwrap_or(def.wxhopr2xdai.enabled),
                    only_when_connected: r.only_when_connected.unwrap_or(def.wxhopr2xdai.only_when_connected),
                    trigger_below: r.trigger_below.unwrap_or(def.wxhopr2xdai.trigger_below),
                    slippage: r.slippage.unwrap_or(def.wxhopr2xdai.slippage),
                    cooldown: r.cooldown.unwrap_or(def.wxhopr2xdai.cooldown),
                    order_validity: r.order_validity.unwrap_or(def.wxhopr2xdai.order_validity),
                    request_timeout: r.request_timeout.unwrap_or(def.wxhopr2xdai.request_timeout),
                }),
            xdai2wxhopr: v
                .xdai2wxhopr
                .map_or(def.xdai2wxhopr.clone(), |b| cowswap_config::XDai2WxHopr {
                    enabled: b.enabled.unwrap_or(def.xdai2wxhopr.enabled),
                    trigger_above: b.trigger_above.unwrap_or(def.xdai2wxhopr.trigger_above),
                    cooldown: b.cooldown.unwrap_or(def.xdai2wxhopr.cooldown),
                    order_validity: b.order_validity.unwrap_or(def.xdai2wxhopr.order_validity),
                }),
        }
    }
}

/// Timings are not configurable on purpose; only the policy is.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct Probing {
    pub(super) policy: Option<ProbingPolicy>,
}

// ── Destinations ───────────────────────────────────────────────────────────────

#[serde_as]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Config {
    pub version: u8,
    pub(super) destinations: Option<HashMap<String, Destination>>,
    pub(super) connection: Option<Connection>,
    pub(super) wireguard: Option<WireGuard>,
    pub(super) blokli: Option<BlokliConfig>,
    pub(super) strategy: Option<Strategy>,
    pub(super) pix_strategy: Option<PixStrategy>,
    pub(super) probing: Option<Probing>,
    pub(super) geoip_db: Option<PathBuf>,
    pub(super) cowswap: Option<Cowswap>,
    pub(super) curvy_zk_dir: Option<PathBuf>,
    pub(super) bootstrap: Option<Bootstrap>,
    pub(super) exit_quality: Option<ExitQuality>,
}

/// Every key overrides one calibrated default; the rest keep theirs.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct ExitQuality {
    pub(super) path_value: Option<CurveOverride>,
    pub(super) status_rtt_ms: Option<CurveOverride>,
    pub(super) last_session_mib_per_sec: Option<CurveOverride>,
    pub(super) free_slots_share: Option<CurveOverride>,
    pub(super) load_per_core: Option<CurveOverride>,
    pub(super) exit_channels: Option<CurveOverride>,
    #[serde(default, with = "humantime_serde::option")]
    pub(super) quick_probe_max_age: Option<Duration>,
    #[serde(default, with = "humantime_serde::option")]
    pub(super) last_session_half_life: Option<Duration>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct CurveOverride {
    pub(super) weight: Option<f64>,
    pub(super) zero_at: Option<f64>,
    pub(super) full_at: Option<f64>,
    pub(super) missing: Option<f64>,
}

fn apply_curve(curve: &mut Curve, value: Option<CurveOverride>) {
    let Some(value) = value else {
        return;
    };
    curve.weight = value.weight.unwrap_or(curve.weight);
    curve.zero_at = value.zero_at.unwrap_or(curve.zero_at);
    curve.full_at = value.full_at.unwrap_or(curve.full_at);
    curve.missing = value.missing.unwrap_or(curve.missing);
}

impl TryFrom<Option<ExitQuality>> for ExitQualityConfig {
    type Error = ExitQualityConfigError;

    fn try_from(value: Option<ExitQuality>) -> Result<Self, Self::Error> {
        let value = value.unwrap_or_default();
        let mut config = ExitQualityConfig::default();
        apply_curve(&mut config.path_value, value.path_value);
        apply_curve(&mut config.status_rtt_ms, value.status_rtt_ms);
        apply_curve(&mut config.last_session_mib_per_sec, value.last_session_mib_per_sec);
        apply_curve(&mut config.free_slots_share, value.free_slots_share);
        apply_curve(&mut config.load_per_core, value.load_per_core);
        apply_curve(&mut config.exit_channels, value.exit_channels);
        config.quick_probe_max_age = value.quick_probe_max_age.unwrap_or(config.quick_probe_max_age);
        config.last_session_half_life = value.last_session_half_life.unwrap_or(config.last_session_half_life);
        config.validate()?;
        Ok(config)
    }
}

/// Bootstrap mode's fixed node set; none of it comes from discovery.
#[serde_as]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct Bootstrap {
    #[serde_as(as = "Vec<DisplayFromStr>")]
    pub(super) relayers: Vec<Address>,
    pub(super) exits: Option<HashMap<String, Destination>>,
}

#[serde_as]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct Destination {
    #[serde_as(as = "DisplayFromStr")]
    pub(super) address: Address,
    pub(super) meta: Option<HashMap<String, String>>,
    pub(super) path: Option<DestinationPath>,
    pub(super) gnosis_vpn_server: Option<SocketAddr>,
    pub(super) wireguard_server: Option<SocketAddr>,
}

/// Routing path — only hop-count routing is supported.
///
/// `Intermediates` is a v4/v5-only historical alias; those versions resolve it to a hop count
/// while forward-converting into this module, so it never appears here.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) enum DestinationPath {
    #[serde(alias = "hops", deserialize_with = "validate_hops")]
    Hops(u8),
}

pub fn wrong_keys(table: &toml::Table) -> Vec<String> {
    let mut wrong = Vec::new();
    for (key, value) in table.iter() {
        if key == "version" || key == "geoip_db" || key == "curvy_zk_dir" {
            continue;
        }
        if key == "bootstrap" {
            if let Some(bootstrap) = value.as_table() {
                for (k, v) in bootstrap.iter() {
                    if k == "relayers" {
                        continue;
                    }
                    if k == "exits"
                        && let Some(exits) = v.as_table()
                    {
                        for (id, exit) in exits.iter() {
                            let Some(exit) = exit.as_table() else {
                                wrong.push(format!("bootstrap.exits.{id}"));
                                continue;
                            };
                            for (k2, _) in exit.iter() {
                                if !matches!(
                                    k2.as_str(),
                                    "address" | "meta" | "path" | "gnosis_vpn_server" | "wireguard_server"
                                ) {
                                    wrong.push(format!("bootstrap.exits.{id}.{k2}"));
                                }
                            }
                        }
                        continue;
                    }
                    wrong.push(format!("bootstrap.{k}"));
                }
            }
            continue;
        }
        if key == "wireguard" {
            if let Some(wg) = value.as_table() {
                for (k, v) in wg.iter() {
                    if k == "allowed_ips" {
                        continue;
                    }
                    if k == "dns" {
                        if let Some(dns) = v.as_table() {
                            for (k2, _) in dns.iter() {
                                if k2 == "overwrite" || k2 == "servers" {
                                    continue;
                                }
                                wrong.push(format!("wireguard.dns.{k2}"));
                            }
                        }
                        continue;
                    }
                    wrong.push(format!("wireguard.{k}"));
                }
            }
            continue;
        }
        if key == "blokli" {
            if let Some(blokli) = value.as_table() {
                for (k, _) in blokli.iter() {
                    let is_known = k == "connection_sync_timeout"
                        || k == "sync_tolerance"
                        || k == "request_timeout"
                        || k == "resolve_timeout";
                    if is_known {
                        continue;
                    }
                    wrong.push(format!("blokli.{k}"));
                }
            }
            continue;
        }
        if key == "connection" {
            if let Some(connection) = value.as_table() {
                for (k, v) in connection.iter() {
                    if k == "http_timeout"
                        || k == "register_timeout"
                        || k == "lan_lockdown"
                        || k == "probe_local_addresses"
                        || k == "path_planner_min_ack_rate"
                    {
                        continue;
                    }
                    if k == "path_planner" {
                        if let Some(pp) = v.as_table() {
                            for (k2, _) in pp.iter() {
                                if matches!(
                                    k2.as_str(),
                                    "max_cache_capacity"
                                        | "cache_ttl"
                                        | "refresh_period"
                                        | "max_cached_paths"
                                        | "edge_penalty"
                                        | "min_paths_anonymity_floor"
                                        | "latency_halflife"
                                        | "capacity_reference"
                                        | "return_path_weight_temper"
                                        | "return_path_exploration"
                                        | "max_plausible_loopback_rtt"
                                ) {
                                    continue;
                                }
                                wrong.push(format!("connection.path_planner.{k2}"));
                            }
                        }
                        continue;
                    }
                    if k == "bridge" || k == "wg" {
                        if let Some(prot) = v.as_table() {
                            for (k2, _) in prot.iter() {
                                if k2 == "capabilities" || k2 == "target" {
                                    continue;
                                }
                                wrong.push(format!("connection.{k}.{k2}"));
                            }
                        }
                        continue;
                    }
                    if k == "ping" {
                        if let Some(ping) = v.as_table() {
                            for (k2, _) in ping.iter() {
                                if k2 == "address" || k2 == "timeout" || k2 == "ttl" || k2 == "seq_count" {
                                    continue;
                                }
                                wrong.push(format!("connection.ping.{k2}"));
                            }
                        }
                        continue;
                    }
                    if k == "surb_balancing" {
                        if let Some(surb) = v.as_table() {
                            for (k2, v2) in surb.iter() {
                                if k2 == "ping" || k2 == "main" || k2 == "bridge" || k2 == "relayer" {
                                    if let Some(session) = v2.as_table() {
                                        for (k3, _) in session.iter() {
                                            if k3 == "enabled"
                                                || k3 == "buffer"
                                                || k3 == "max_surb_upstream"
                                                || k3 == "always_max_out_surbs"
                                            {
                                                continue;
                                            }
                                            wrong.push(format!("connection.surb_balancing.{k2}.{k3}"));
                                        }
                                    }
                                    continue;
                                }
                                if k2 == "ramp" {
                                    if let Some(ramp) = v2.as_table() {
                                        for (k3, _) in ramp.iter() {
                                            if k3 == "interval" || k3 == "duration" {
                                                continue;
                                            }
                                            wrong.push(format!("connection.surb_balancing.ramp.{k3}"));
                                        }
                                    }
                                    continue;
                                }
                                wrong.push(format!("connection.surb_balancing.{k2}"));
                            }
                        }
                        continue;
                    }
                    if k == "pix" {
                        if let Some(pix) = v.as_table() {
                            for (k2, v2) in pix.iter() {
                                if k2 == "ping_main" || k2 == "bridge" {
                                    if let Some(session) = v2.as_table() {
                                        for (k3, _) in session.iter() {
                                            if k3 == "enabled" {
                                                continue;
                                            }
                                            wrong.push(format!("connection.pix.{k2}.{k3}"));
                                        }
                                    }
                                    continue;
                                }
                                if k2 == "dimensions" {
                                    if let Some(dims) = v2.as_table() {
                                        for (k3, _) in dims.iter() {
                                            if k3 == "num_ssa_parts"
                                                || k3 == "ssa_part_size"
                                                || k3 == "additional_shares"
                                            {
                                                continue;
                                            }
                                            wrong.push(format!("connection.pix.{k2}.{k3}"));
                                        }
                                    }
                                    continue;
                                }
                                wrong.push(format!("connection.pix.{k2}"));
                            }
                        }
                        continue;
                    }
                    if k == "health_check_intervals" {
                        if let Some(hci) = v.as_table() {
                            for (k2, _) in hci.iter() {
                                if k2 == "version"
                                    || k2 == "ping"
                                    || k2 == "load"
                                    || k2 == "tunnel_ping"
                                    || k2 == "tunnel_ping_max_failures"
                                    || k2 == "tunnel_ping_max_rtt"
                                {
                                    continue;
                                }
                                wrong.push(format!("connection.health_check_intervals.{k2}"));
                            }
                        }
                        continue;
                    }
                    wrong.push(format!("connection.{k}"));
                }
            }
            continue;
        }
        if key == "destinations" {
            if let Some(destinations) = value.as_table() {
                for (id, v) in destinations.iter() {
                    if let Some(dest) = v.as_table() {
                        for (k, _) in dest.iter() {
                            if k == "address"
                                || k == "meta"
                                || k == "path"
                                || k == "gnosis_vpn_server"
                                || k == "wireguard_server"
                            {
                                continue;
                            }
                            wrong.push(format!("destinations.{id}.{k}"));
                        }
                        continue;
                    }
                    wrong.push(format!("destinations.{id}"));
                }
            }
            continue;
        }
        if key == "strategy" {
            if let Some(strategy) = value.as_table() {
                for (k, v) in strategy.iter() {
                    if matches!(
                        k.as_str(),
                        "min_open_channels"
                            | "target_open_channels"
                            | "channel_capacity"
                            | "topup_capacity"
                            | "lower_capacity_threshold"
                    ) {
                        continue;
                    }
                    if k == "channel_allowlist" {
                        if let Some(allowlist) = v.as_table() {
                            for (k2, _) in allowlist.iter() {
                                if k2 == "enabled" || k2 == "peers" {
                                    continue;
                                }
                                wrong.push(format!("strategy.channel_allowlist.{k2}"));
                            }
                        }
                        continue;
                    }
                    if k == "sizing_mode" {
                        if let Some(mode) = v.as_table() {
                            for (k2, v2) in mode.iter() {
                                if k2 == "deterministic" {
                                    continue;
                                }
                                if k2 != "probabilistic" {
                                    wrong.push(format!("strategy.sizing_mode.{k2}"));
                                    continue;
                                }
                                if let Some(probabilistic) = v2.as_table() {
                                    for (k3, _) in probabilistic.iter() {
                                        if k3 == "success_probability" {
                                            continue;
                                        }
                                        wrong.push(format!("strategy.sizing_mode.probabilistic.{k3}"));
                                    }
                                }
                            }
                        }
                        continue;
                    }
                    wrong.push(format!("strategy.{k}"));
                }
            }
            continue;
        }
        if key == "pix_strategy" {
            if let Some(pix) = value.as_table() {
                for (k, _) in pix.iter() {
                    if matches!(
                        k.as_str(),
                        "price_per_byte"
                            | "max_ssa_allocation"
                            | "max_spend_per_window"
                            | "spend_window"
                            | "deposit_buffer_period"
                            | "max_deposit_tracking_time"
                            | "max_deposit_retries"
                            | "min_safe_hopr_reserve"
                            | "relayer_url"
                            | "funding_min_available"
                            | "funding_top_up"
                            | "fund_at_startup"
                            | "reclaim_channels"
                            | "activation_fee_multiplier"
                            | "max_funding_time"
                            | "direct_shield_settle_grace"
                    ) {
                        continue;
                    }
                    wrong.push(format!("pix_strategy.{k}"));
                }
            }
            continue;
        }
        if key == "cowswap" {
            if let Some(cowswap) = value.as_table() {
                for (k, v) in cowswap.iter() {
                    let known: &[&str] = match k.as_str() {
                        "xdai_target" => continue,
                        "wxhopr2xdai" => &[
                            "enabled",
                            "only_when_connected",
                            "trigger_below",
                            "slippage",
                            "cooldown",
                            "order_validity",
                            "request_timeout",
                        ],
                        "xdai2wxhopr" => &["enabled", "trigger_above", "cooldown", "order_validity"],
                        _ => {
                            wrong.push(format!("cowswap.{k}"));
                            continue;
                        }
                    };
                    if let Some(trade) = v.as_table() {
                        for (tk, _) in trade.iter() {
                            if !known.contains(&tk.as_str()) {
                                wrong.push(format!("cowswap.{k}.{tk}"));
                            }
                        }
                    }
                }
            }
            continue;
        }
        if key == "exit_quality" {
            if let Some(exit_quality) = value.as_table() {
                for (k, v) in exit_quality.iter() {
                    if matches!(k.as_str(), "quick_probe_max_age" | "last_session_half_life") {
                        continue;
                    }
                    let is_curve = ExitQualityConfig::default()
                        .curves()
                        .iter()
                        .any(|(kind, _)| exit_quality::config_key(*kind) == k);
                    if !is_curve {
                        wrong.push(format!("exit_quality.{k}"));
                        continue;
                    }
                    for (field, _) in v.as_table().into_iter().flatten() {
                        if matches!(field.as_str(), "weight" | "zero_at" | "full_at" | "missing") {
                            continue;
                        }
                        wrong.push(format!("exit_quality.{k}.{field}"));
                    }
                }
            }
            continue;
        }
        if key == "probing" {
            if let Some(probing) = value.as_table() {
                for (k, _) in probing.iter() {
                    if k == "policy" {
                        continue;
                    }
                    wrong.push(format!("probing.{k}"));
                }
            }
            continue;
        }
        wrong.push(key.clone());
    }
    wrong
}

impl TryFrom<Config> for config::Config {
    type Error = config::Error;

    fn try_from(value: Config) -> Result<Self, Self::Error> {
        let default_gnosis_vpn_server = value
            .connection
            .as_ref()
            .and_then(|c| c.bridge.as_ref())
            .and_then(|b| b.target)
            .unwrap_or_else(Connection::default_bridge_socket);
        let default_wireguard_server = value
            .connection
            .as_ref()
            .and_then(|c| c.wg.as_ref())
            .and_then(|w| w.target)
            .unwrap_or_else(Connection::default_wg_socket);
        let connection: options::Options = value.connection.into();
        if connection.surb_balancing.ping.enabled != connection.surb_balancing.main.enabled {
            return Err(config::Error::SurbBalancingMismatch);
        }
        let ramp = connection.surb_balancing.ramp;
        if ramp.interval.is_zero() || ramp.duration.is_zero() {
            return Err(config::Error::SurbRampZero);
        }
        // Sessions open long after startup, so a bad tier must fail the load, not the first connect or probe.
        let surb = &connection.surb_balancing;
        let tiers = [
            ("ping", &surb.ping),
            ("main", &surb.main),
            ("bridge", &surb.bridge),
            ("relayer", &surb.relayer),
        ];
        for (tier, opts) in tiers {
            options::surb_config_for(opts).map_err(|source| config::Error::InvalidSurbBalancing { tier, source })?;
        }
        let default_targets = DefaultTargets {
            gnosis_vpn_server: default_gnosis_vpn_server,
            wireguard_server: default_wireguard_server,
        };
        let destinations = convert_destinations(value.destinations, default_targets)?;
        let bootstrap = value
            .bootstrap
            .map(|b| convert_bootstrap(b, default_targets))
            .transpose()?;
        let wireguard = value.wireguard.into();
        let blokli = value.blokli.into();
        let strategy = value.strategy.into();
        let pix_strategy = value.pix_strategy.into();
        let exit_quality = ExitQualityConfig::try_from(value.exit_quality)?;
        let cowswap: CowswapConfig = value.cowswap.into();
        if cowswap.xdai_target < cowswap.wxhopr2xdai.trigger_below {
            return Err(config::Error::CowswapTargetBelowRefuelLine);
        }
        if cowswap.xdai2wxhopr.trigger_above < cowswap.xdai_target + XDaiBalance::from(PURCHASE_GAS_ROOM_WEI) {
            return Err(config::Error::CowswapPurchaseLineTooLow);
        }
        // A refuel asked for by hand trades anywhere below the target, so it can leave up to twice that.
        if cowswap.xdai2wxhopr.trigger_above <= cowswap.xdai_target + cowswap.xdai_target {
            return Err(config::Error::CowswapPurchaseLineWithinRefuel);
        }
        for (trade, validity) in [
            ("wxhopr2xdai", cowswap.wxhopr2xdai.order_validity),
            ("xdai2wxhopr", cowswap.xdai2wxhopr.order_validity),
        ] {
            if validity < MIN_ORDER_VALIDITY {
                return Err(config::Error::CowswapValidityTooShort(trade));
            }
            if validity > MAX_ORDER_VALIDITY {
                return Err(config::Error::CowswapValidityTooLong(trade));
            }
        }
        Ok(config::Config {
            connection,
            destinations,
            default_targets,
            wireguard,
            blokli,
            strategy,
            pix_strategy,
            probing: value.probing.and_then(|p| p.policy).unwrap_or_default(),
            geoip_db: value.geoip_db.unwrap_or_else(|| crate::geoip::DEFAULT_DB_PATH.into()),
            cowswap,
            curvy_zk_dir: value
                .curvy_zk_dir
                .unwrap_or_else(|| crate::hopr::pix_config::DEFAULT_CURVY_ZK_DIR.into()),
            bootstrap,
            mode: gnosis_vpn_ipc::Mode::Normal,
            exit_quality,
        })
    }
}

/// Exits are read like `[destinations]`.
fn convert_bootstrap(value: Bootstrap, defaults: DefaultTargets) -> Result<config::Bootstrap, config::Error> {
    if value.relayers.is_empty() {
        return Err(config::Error::EmptyBootstrap("relayers"));
    }
    let entries = value.exits.unwrap_or_default();
    if entries.is_empty() {
        return Err(config::Error::EmptyBootstrap("exits"));
    }
    let exits = convert_destinations(Some(entries), defaults)?;
    Ok(config::Bootstrap {
        relayers: value.relayers.into_iter().collect(),
        exits,
    })
}

/// The per-destination `Option`s survive as the pins; discovery fills in what they leave open.
pub fn convert_destinations(
    value: Option<HashMap<String, Destination>>,
    defaults: DefaultTargets,
) -> Result<Destinations, config::Error> {
    let config_dests = value.unwrap_or_default();

    let mut result = Destinations::default();
    for (id, dest) in config_dests.iter() {
        let path = match dest.path {
            Some(DestinationPath::Hops(h)) => HopRouting::try_from(h as usize)?,
            None => HopRouting::try_from(DEFAULT_HOPS)?,
        };

        let labels = dest.meta.clone().unwrap_or_default();
        let meta = Meta::from_labels(labels.clone());
        let overrides = configured_overrides(labels, dest.gnosis_vpn_server, dest.wireguard_server);
        let dest = ConnDestination::new(
            id.to_string(),
            dest.address,
            path,
            meta,
            dest.gnosis_vpn_server.unwrap_or(defaults.gnosis_vpn_server),
            dest.wireguard_server.unwrap_or(defaults.wireguard_server),
            DestinationSource::Configured,
        )
        .with_overrides(overrides);
        // Keyed by identity, the entry this displaces is the duplicate.
        if let Some(other) = result.insert(dest) {
            return Err(config::Error::DuplicateDestination {
                first: other.connect_id,
                second: id.to_string(),
                address: other.address.to_checksum(),
                hops: other.routing.hop_count(),
            });
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::{
        ChannelAllowlistConfig, Config, Connection, DefaultTargets, DestinationSource, Strategy, WireGuardConfig,
        convert_destinations, wrong_keys,
    };
    use crate::hopr::blokli_config::BlokliConfig as HoprBlokliConfig;
    use crate::hopr::cowswap_config::{self, CowswapConfig};
    use crate::hopr::pix_config::PixConfig;
    use crate::hopr::strategy_config::StrategyConfig;
    use edgli::hopr_lib::HopRouting;
    use edgli::hopr_lib::api::types::primitive::prelude::Address;
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::time::Duration;

    fn parse(toml: &str) -> Config {
        toml::from_str(toml).expect("valid TOML")
    }

    fn convert_with_defaults(value: Option<HashMap<String, super::Destination>>) -> super::Destinations {
        convert_destinations(
            value,
            DefaultTargets {
                gnosis_vpn_server: Connection::default_bridge_socket(),
                wireguard_server: Connection::default_wg_socket(),
            },
        )
        .expect("should succeed")
    }

    #[test]
    fn blokli_request_timeout_is_parsed() {
        let cfg = parse(
            r#####"
version = 7

[blokli]
request_timeout = "45s"
"#####,
        );
        let blokli = cfg.blokli.expect("blokli section present");
        assert_eq!(blokli.request_timeout, Some(Duration::from_secs(45)));
    }

    #[test]
    fn absent_blokli_request_timeout_falls_back_to_the_default() {
        let cfg = parse(
            r#####"
version = 7

[blokli]
sync_tolerance = 50
"#####,
        );
        let blokli: HoprBlokliConfig = cfg.blokli.into();
        assert_eq!(blokli.request_timeout, HoprBlokliConfig::default().request_timeout);
    }

    #[test]
    fn configured_blokli_request_timeout_wins_over_the_default() {
        let cfg = parse(
            r#####"
version = 7

[blokli]
request_timeout = "45s"
"#####,
        );
        let blokli: HoprBlokliConfig = cfg.blokli.into();
        assert_eq!(blokli.request_timeout, Duration::from_secs(45));
    }

    #[test]
    fn absent_blokli_resolve_timeout_falls_back_to_the_default() {
        let cfg = parse("version = 7\n\n[blokli]\nsync_tolerance = 50\n");
        let blokli: HoprBlokliConfig = cfg.blokli.into();
        assert_eq!(blokli.resolve_timeout, HoprBlokliConfig::default().resolve_timeout);
    }

    #[test]
    fn configured_blokli_resolve_timeout_wins_over_the_default() {
        let cfg = parse("version = 7\n\n[blokli]\nresolve_timeout = \"7s\"\n");
        let blokli: HoprBlokliConfig = cfg.blokli.into();
        assert_eq!(blokli.resolve_timeout, Duration::from_secs(7));
    }

    #[test]
    fn absent_register_timeout_falls_back_to_the_default() {
        let cfg = parse("version = 7\n\n[connection]\nhttp_timeout = \"60s\"\n");
        let options: crate::connection::options::Options = cfg.connection.into();
        assert_eq!(options.timeouts.register, Connection::default_register_timeout());
    }

    #[test]
    fn configured_register_timeout_wins_over_the_default() {
        let cfg = parse("version = 7\n\n[connection]\nregister_timeout = \"5s\"\n");
        let options: crate::connection::options::Options = cfg.connection.into();
        assert_eq!(options.timeouts.register, Duration::from_secs(5));
    }

    #[test]
    fn register_timeout_is_a_supported_key() {
        let table = "version = 7\n\n[connection]\nregister_timeout = \"5s\"\n"
            .parse::<toml::Table>()
            .expect("valid TOML");
        assert!(wrong_keys(&table).is_empty());
    }

    #[test]
    fn blokli_request_timeout_is_a_supported_key() {
        let table = r#####"
version = 7

[blokli]
connection_sync_timeout = "30s"
sync_tolerance = 50
request_timeout = "10s"
resolve_timeout = "3s"
nonsense = 1
"#####
            .parse::<toml::Table>()
            .expect("valid TOML");

        assert_eq!(wrong_keys(&table), vec!["blokli.nonsense".to_string()]);
    }

    #[test]
    fn absent_destinations_table_converts_to_empty_map() {
        let cfg = parse("version = 7\n");
        let result = convert_with_defaults(cfg.destinations);
        assert!(result.is_empty());
    }

    #[test]
    fn empty_destinations_table_converts_to_empty_map() {
        let cfg = parse(
            r#####"
version = 7

[destinations]
"#####,
        );
        let result = convert_with_defaults(cfg.destinations);
        assert!(result.is_empty());
    }

    #[test]
    fn the_same_exit_at_the_same_path_under_two_ids_is_rejected() {
        let cfg = parse(
            r#####"
version = 7

[destinations.Germany]
address = "0xD9c11f07BfBC1914877d7395459223aFF9Dc2739"
path = { hops = 2 }

[destinations.Frankfurt]
address = "0xD9c11f07BfBC1914877d7395459223aFF9Dc2739"
path = { hops = 2 }
"#####,
        );

        let err = convert_destinations(
            cfg.destinations,
            DefaultTargets {
                gnosis_vpn_server: Connection::default_bridge_socket(),
                wireguard_server: Connection::default_wg_socket(),
            },
        )
        .expect_err("a duplicate exit and path is rejected");

        assert!(matches!(
            err,
            crate::config::Error::DuplicateDestination { hops: 2, .. }
        ));
    }

    #[test]
    fn the_same_exit_at_two_paths_is_two_destinations() {
        let cfg = parse(
            r#####"
version = 7

[destinations.Germany]
address = "0xD9c11f07BfBC1914877d7395459223aFF9Dc2739"
path = { hops = 1 }

[destinations.GermanyLongRoute]
address = "0xD9c11f07BfBC1914877d7395459223aFF9Dc2739"
path = { hops = 3 }
"#####,
        );

        let result = convert_with_defaults(cfg.destinations);

        assert_eq!(2, result.len());
    }

    #[test]
    fn convert_destinations_hops_path_preserved() {
        let cfg = parse(
            r#####"
version = 7

[destinations.Germany]
address = "0xD9c11f07BfBC1914877d7395459223aFF9Dc2739"
path = { hops = 2 }
"#####,
        );
        let result = convert_with_defaults(cfg.destinations);
        let d = result.values().next().unwrap();
        assert_eq!(d.routing, HopRouting::try_from(2).unwrap());
    }

    #[test]
    fn convert_destinations_none_path_defaults_to_1_hop() {
        let cfg = parse(
            r#####"
version = 7

[destinations.Germany]
address = "0xD9c11f07BfBC1914877d7395459223aFF9Dc2739"
"#####,
        );
        let result = convert_with_defaults(cfg.destinations);
        let d = result.values().next().unwrap();
        assert_eq!(d.routing, HopRouting::try_from(1).unwrap());
    }

    #[test]
    fn configured_destination_has_configured_source_and_default_targets_by_default() {
        let cfg = parse(
            r#####"
version = 7

[destinations.Germany]
address = "0xD9c11f07BfBC1914877d7395459223aFF9Dc2739"
"#####,
        );
        let result = convert_with_defaults(cfg.destinations);
        let d = result.values().next().unwrap();
        assert_eq!(d.source, DestinationSource::Configured);
        assert_eq!(d.gnosis_vpn_server, Connection::default_bridge_socket());
        assert_eq!(d.wireguard_server, Connection::default_wg_socket());
    }

    #[test]
    fn configured_destination_target_overrides_win_over_the_default() {
        let cfg = parse(
            r#####"
version = 7

[destinations.Germany]
address = "0xD9c11f07BfBC1914877d7395459223aFF9Dc2739"
gnosis_vpn_server = "172.30.0.1:8000"
wireguard_server = "172.30.0.1:51820"
"#####,
        );
        let result = convert_with_defaults(cfg.destinations);
        let d = result.values().next().unwrap();
        assert_eq!(d.gnosis_vpn_server, "172.30.0.1:8000".parse::<SocketAddr>().unwrap());
        assert_eq!(d.wireguard_server, "172.30.0.1:51820".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn destination_without_override_uses_the_configured_global_bridge_and_wg_target() {
        let cfg = parse(
            r#####"
version = 7

[connection.bridge]
target = "10.0.0.5:9999"

[connection.wg]
target = "10.0.0.5:8888"

[destinations.Germany]
address = "0xD9c11f07BfBC1914877d7395459223aFF9Dc2739"
"#####,
        );
        let result: crate::config::Config = cfg.try_into().expect("should succeed");
        let d = result.destinations.values().next().unwrap();
        assert_eq!(d.gnosis_vpn_server, "10.0.0.5:9999".parse::<SocketAddr>().unwrap());
        assert_eq!(d.wireguard_server, "10.0.0.5:8888".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn destinations_gnosis_vpn_server_is_a_supported_key() {
        let table = r#####"
version = 7

[destinations.Germany]
address = "0xD9c11f07BfBC1914877d7395459223aFF9Dc2739"
gnosis_vpn_server = "172.30.0.1:8000"
wireguard_server = "172.30.0.1:51820"
nonsense = 1
"#####
            .parse::<toml::Table>()
            .expect("valid TOML");

        assert_eq!(wrong_keys(&table), vec!["destinations.Germany.nonsense".to_string()]);
    }

    #[test]
    fn intermediates_path_rejected() {
        // `intermediates` is a v4/v5-only historical alias, already resolved to a hop count by
        // the time a config reaches this module — v7 itself never accepts it.
        let result = toml::from_str::<Config>(
            r#####"
version = 7

[destinations.Germany]
address = "0xD9c11f07BfBC1914877d7395459223aFF9Dc2739"
path = { intermediates = ["0xD88064F7023D5dA2Efa35eAD1602d5F5d86BB6BA"] }
"#####,
        );
        assert!(result.is_err(), "v7 must reject intermediates path");
    }

    #[test]
    fn hops_validation_rejects_above_max() {
        let result = toml::from_str::<Config>(
            r#####"
version = 7

[destinations.Germany]
address = "0xD9c11f07BfBC1914877d7395459223aFF9Dc2739"
path = { hops = 4 }
"#####,
        );
        assert!(result.is_err(), "v7 must reject hops > MAX_HOPS");
    }

    #[test]
    fn lan_lockdown_is_reported_as_an_unsupported_key() {
        let table: toml::Table = r#####"
version = 7

[connection]
lan_lockdown = true
"#####
            .parse()
            .expect("valid TOML");
        assert_eq!(super::wrong_keys(&table), vec!["connection.lan_lockdown".to_string()]);
    }

    #[test]
    fn wireguard_listen_port_is_reported_as_a_wrong_key() {
        // `listen_port` is not part of the schema: WireGuard runs in-process
        // without a listening socket, so the key is flagged like any other
        // unknown key instead of being special-cased.
        let table: toml::Table = r#####"
version = 7

[wireguard]
listen_port = 51820
allowed_ips = "10.0.0.0/8"
"#####
            .parse()
            .expect("valid TOML");
        assert_eq!(super::wrong_keys(&table), vec!["wireguard.listen_port".to_string()]);
    }

    #[test]
    fn a_leftover_force_private_key_is_ignored_and_reported() {
        let raw = r#####"
version = 7

[wireguard]
force_private_key = "QLWiv7VCpJl8DNc09NGp9QRpLjrdZ7vd990qub98V3Q="
"#####;
        let table: toml::Table = raw.parse().expect("valid TOML");
        assert_eq!(
            super::wrong_keys(&table),
            vec!["wireguard.force_private_key".to_string()]
        );
        let cfg: Config = toml::from_str(raw).expect("old configs keep loading");
        let result: crate::config::Config = cfg.try_into().expect("should succeed");
        assert_eq!(
            result.wireguard,
            WireGuardConfig::new(None, Some("1.1.1.1,8.8.8.8".to_string()))
        );
    }

    #[test]
    fn wireguard_section_converts_to_config() {
        let cfg = parse(
            r#####"
version = 7

[wireguard]
allowed_ips = "10.0.0.0/8"
"#####,
        );
        let wg = cfg.wireguard.expect("wireguard section parsed");
        let converted: WireGuardConfig = Some(wg).into();
        assert_eq!(
            converted,
            WireGuardConfig::new(Some("10.0.0.0/8".to_string()), Some("1.1.1.1,8.8.8.8".to_string()))
        );
    }

    #[test]
    fn probe_local_addresses_defaults_to_false() {
        let cfg = parse("version = 7\n");
        let result: crate::config::Config = cfg.try_into().expect("should succeed");
        assert!(!result.connection.probe_local_addresses);
    }

    #[test]
    fn probe_local_addresses_reads_from_connection() {
        let cfg = parse(
            r#####"
version = 7

[connection]
probe_local_addresses = true
"#####,
        );
        let result: crate::config::Config = cfg.try_into().expect("should succeed");
        assert!(result.connection.probe_local_addresses);
    }

    #[test]
    fn path_planner_min_ack_rate_defaults_to_point_one() {
        let cfg = parse("version = 7\n");
        let result: crate::config::Config = cfg.try_into().expect("should succeed");
        assert_eq!(result.connection.path_planner_min_ack_rate, 0.1);
    }

    #[test]
    fn path_planner_min_ack_rate_reads_from_connection() {
        let cfg = parse(
            r#####"
version = 7

[connection]
path_planner_min_ack_rate = 0.5
"#####,
        );
        let result: crate::config::Config = cfg.try_into().expect("should succeed");
        assert_eq!(result.connection.path_planner_min_ack_rate, 0.5);
    }

    #[test]
    fn path_planner_min_ack_rate_rejects_out_of_range() {
        for bad in &[-0.1_f64, 1.1, 2.0, -1.0] {
            let toml = format!(
                r#####"
version = 7

[connection]
path_planner_min_ack_rate = {bad}
"#####
            );
            let result = toml::from_str::<Config>(&toml);
            assert!(
                result.is_err(),
                "expected rejection for path_planner_min_ack_rate = {bad}"
            );
        }
    }

    #[test]
    fn path_planner_defaults_to_empty_overrides() {
        let cfg = parse("version = 7\n");
        let result: crate::config::Config = cfg.try_into().expect("should succeed");
        assert_eq!(
            result.connection.path_planner,
            crate::connection::options::PathPlannerOptions::default()
        );
    }

    #[test]
    fn path_planner_reads_overrides_from_connection() {
        let cfg = parse(
            r#####"
version = 7

[connection.path_planner]
min_paths_anonymity_floor = 4
latency_halflife = "50ms"
edge_penalty = 0.25
capacity_reference = 20000000
"#####,
        );
        let result: crate::config::Config = cfg.try_into().expect("should succeed");
        let pp = &result.connection.path_planner;
        assert_eq!(pp.min_paths_anonymity_floor, Some(4));
        assert_eq!(pp.latency_halflife, Some(Duration::from_millis(50)));
        assert_eq!(pp.edge_penalty, Some(0.25));
        assert_eq!(pp.capacity_reference, Some(20_000_000));
        assert_eq!(pp.return_path_exploration, None);
    }

    #[test]
    fn path_planner_rejects_out_of_range() {
        for line in &[
            "edge_penalty = 1.5",
            "edge_penalty = -0.1",
            "return_path_weight_temper = 0.0",
            "return_path_weight_temper = 1.5",
            "return_path_exploration = 1.1",
        ] {
            let toml = format!(
                r#####"
version = 7

[connection.path_planner]
{line}
"#####
            );
            let result = toml::from_str::<Config>(&toml);
            assert!(result.is_err(), "expected rejection for `{line}`");
        }
    }

    #[test]
    fn surb_ramp_defaults() {
        let cfg = parse("version = 7");
        let result: crate::config::Config = cfg.try_into().expect("should succeed");
        let ramp = result.connection.surb_balancing.ramp;
        assert_eq!(ramp.interval, Duration::from_secs(1));
        assert_eq!(ramp.duration, Duration::from_secs(20));
    }

    #[test]
    fn surb_ramp_reads_from_connection() {
        let cfg = parse(
            r#####"
version = 7

[connection.surb_balancing.ramp]
interval = "500ms"
duration = "10s"
"#####,
        );
        let result: crate::config::Config = cfg.try_into().expect("should succeed");
        let ramp = result.connection.surb_balancing.ramp;
        assert_eq!(ramp.interval, Duration::from_millis(500));
        assert_eq!(ramp.duration, Duration::from_secs(10));
    }

    #[test]
    fn surb_ramp_rejects_zero() {
        for line in &["interval = \"0s\"", "duration = \"0s\""] {
            let cfg = parse(&format!(
                r#####"
version = 7

[connection.surb_balancing.ramp]
{line}
"#####
            ));
            let result: Result<crate::config::Config, _> = cfg.try_into();
            assert!(result.is_err(), "expected rejection for `{line}`");
        }
    }

    #[test]
    fn tunnel_ping_max_rtt_defaults_and_parses() {
        let cfg = parse("version = 7\n");
        let result: crate::config::Config = cfg.try_into().expect("should succeed");
        assert_eq!(
            result.connection.health_check_intervals.tunnel_ping_max_rtt,
            Duration::from_secs(3)
        );

        let cfg = parse(
            r#####"
version = 7

[connection.health_check_intervals]
tunnel_ping_max_rtt = "5s"
"#####,
        );
        let result: crate::config::Config = cfg.try_into().expect("should succeed");
        assert_eq!(
            result.connection.health_check_intervals.tunnel_ping_max_rtt,
            Duration::from_secs(5)
        );
    }

    #[test]
    fn health_check_intervals_reject_zero() {
        for line in &[
            "version = \"0s\"",
            "ping = \"0s\"",
            "load = \"0s\"",
            "tunnel_ping = \"0s\"",
            "tunnel_ping_max_rtt = \"0s\"",
        ] {
            let toml = format!(
                r#####"
version = 7

[connection.health_check_intervals]
{line}
"#####
            );
            let result = toml::from_str::<Config>(&toml);
            assert!(result.is_err(), "expected rejection for `{line}`");
        }
    }

    #[test]
    fn surb_ramp_unknown_key_is_flagged() {
        let table = r#####"
version = 7

[connection.surb_balancing.ramp]
interval = "1s"
nonsense = 1
"#####
            .parse::<toml::Table>()
            .expect("valid TOML");

        assert_eq!(
            wrong_keys(&table),
            vec!["connection.surb_balancing.ramp.nonsense".to_string()]
        );
    }

    #[test]
    fn path_planner_unknown_key_is_flagged() {
        let table = r#####"
version = 7

[connection.path_planner]
min_paths_anonymity_floor = 4
nonsense = 1
"#####
            .parse::<toml::Table>()
            .expect("valid TOML");

        assert_eq!(wrong_keys(&table), vec!["connection.path_planner.nonsense".to_string()]);
    }

    #[test]
    fn strategy_channel_capacity_is_parsed() {
        let cfg = parse(
            r#####"
version = 7

[strategy]
channel_capacity = "1 GiB"
"#####,
        );
        let strategy = cfg.strategy.expect("strategy section present");
        assert_eq!(strategy.channel_capacity, Some(bytesize::ByteSize::gib(1)));

        let converted: StrategyConfig = Some(strategy).into();
        assert_eq!(converted.channel_capacity, Some(bytesize::ByteSize::gib(1)));
    }

    #[test]
    fn strategy_channel_capacity_rejects_a_value_that_overflows_the_safe_gate() {
        let err = toml::from_str::<Config>(
            r#####"
version = 7

[strategy]
channel_capacity = "16 EiB"
"#####,
        )
        .expect_err("16 EiB must be rejected");
        assert!(
            err.to_string().contains("channel_capacity"),
            "error should name the key, got: {err}"
        );
    }

    #[test]
    fn strategy_channel_allowlist_enabled_produces_some() {
        let addr: Address = "0xD9c11f07BfBC1914877d7395459223aFF9Dc2739".parse().unwrap();
        let strategy = Some(Strategy {
            min_open_channels: None,
            target_open_channels: None,
            channel_allowlist: Some(ChannelAllowlistConfig {
                enabled: true,
                peers: vec![addr],
            }),
            channel_capacity: None,
            topup_capacity: None,
            lower_capacity_threshold: None,
            sizing_mode: None,
        });
        let cfg: StrategyConfig = strategy.into();
        assert_eq!(cfg.channel_allowlist, Some(std::collections::HashSet::from([addr])));
    }

    #[test]
    fn strategy_channel_allowlist_disabled_produces_none() {
        let addr: Address = "0xD9c11f07BfBC1914877d7395459223aFF9Dc2739".parse().unwrap();
        let strategy = Some(Strategy {
            min_open_channels: None,
            target_open_channels: None,
            channel_allowlist: Some(ChannelAllowlistConfig {
                enabled: false,
                peers: vec![addr],
            }),
            channel_capacity: None,
            topup_capacity: None,
            lower_capacity_threshold: None,
            sizing_mode: None,
        });
        let cfg: StrategyConfig = strategy.into();
        assert!(cfg.channel_allowlist.is_none());
    }

    #[test]
    fn obsolete_min_safe_capacity_is_flagged() {
        let table = r#####"
version = 7

[strategy]
min_safe_capacity_required = "640 MiB"
"#####
            .parse::<toml::Table>()
            .expect("valid TOML");

        assert_eq!(
            wrong_keys(&table),
            vec!["strategy.min_safe_capacity_required".to_string()]
        );
    }

    #[test]
    fn strategy_new_capacity_fields_are_parsed() {
        let cfg = parse(
            r#####"
version = 7

[strategy]
topup_capacity = "384 MiB"
lower_capacity_threshold = "128 MiB"
"#####,
        );
        let strategy = cfg.strategy.expect("strategy section present");
        assert_eq!(strategy.topup_capacity, Some(bytesize::ByteSize::mib(384)));
        assert_eq!(strategy.lower_capacity_threshold, Some(bytesize::ByteSize::mib(128)));

        let converted: StrategyConfig = Some(strategy).into();
        assert_eq!(converted.topup_capacity, Some(bytesize::ByteSize::mib(384)));
        assert_eq!(converted.lower_capacity_threshold, Some(bytesize::ByteSize::mib(128)));
    }

    #[test]
    fn strategy_new_capacity_fields_are_optional() {
        let cfg = parse(
            r#####"
version = 7

[strategy]
channel_capacity = "1 GiB"
"#####,
        );
        let strategy = cfg.strategy.expect("strategy section present");
        assert!(strategy.topup_capacity.is_none());
        assert!(strategy.lower_capacity_threshold.is_none());

        let converted: StrategyConfig = Some(strategy).into();
        assert!(converted.topup_capacity.is_none());
        assert!(converted.lower_capacity_threshold.is_none());
    }

    #[test]
    fn strategy_sizing_mode_deterministic_is_parsed() {
        let cfg = parse(
            r#####"
version = 7

[strategy]
sizing_mode = "deterministic"
"#####,
        );
        let strategy = cfg.strategy.expect("strategy section present");
        assert_eq!(
            strategy.sizing_mode,
            Some(edgli::strategy::CapacitySizingMode::Deterministic)
        );

        let converted: StrategyConfig = Some(strategy).into();
        assert_eq!(
            converted.sizing_mode,
            Some(edgli::strategy::CapacitySizingMode::Deterministic)
        );
    }

    #[test]
    fn strategy_sizing_mode_probabilistic_is_parsed() {
        let cfg = parse(
            r#####"
version = 7

[strategy.sizing_mode.probabilistic]
success_probability = 0.95
"#####,
        );
        let strategy = cfg.strategy.expect("strategy section present");
        assert_eq!(
            strategy.sizing_mode,
            Some(edgli::strategy::CapacitySizingMode::Probabilistic {
                success_probability: 0.95
            })
        );
    }

    #[test]
    fn strategy_new_capacity_fields_are_known_keys() {
        let table = r#####"
version = 7

[strategy]
topup_capacity = "384 MiB"
lower_capacity_threshold = "128 MiB"
sizing_mode = "deterministic"
"#####
            .parse::<toml::Table>()
            .expect("valid TOML");

        assert_eq!(wrong_keys(&table), Vec::<String>::new());
    }

    #[test]
    fn strategy_sizing_mode_probabilistic_typo_is_reported() {
        let table = r#####"
version = 7

[strategy.sizing_mode.probabilistic]
success_probabilty = 0.95
"#####
            .parse::<toml::Table>()
            .expect("valid TOML");

        assert_eq!(
            wrong_keys(&table),
            vec!["strategy.sizing_mode.probabilistic.success_probabilty".to_string()]
        );
    }

    #[test]
    fn strategy_sizing_mode_table_form_deterministic_is_known() {
        let table = r#####"
version = 7

[strategy.sizing_mode]
deterministic = {}
"#####
            .parse::<toml::Table>()
            .expect("valid TOML");

        assert_eq!(wrong_keys(&table), Vec::<String>::new());
    }

    #[test]
    fn strategy_all_requested_capacity_fields_round_trip() {
        // assumed_hops is absent on purpose -- it's a fixed protocol constant, not a config key.
        let cfg = parse(
            r#####"
version = 7

[destinations.Germany]
address = "0xD9c11f07BfBC1914877d7395459223aFF9Dc2739"

[strategy]
channel_capacity = "640 MiB"
topup_capacity = "384 MiB"
lower_capacity_threshold = "128 MiB"
sizing_mode = "deterministic"
"#####,
        );
        let result: crate::config::Config = cfg.try_into().expect("should succeed");
        assert_eq!(result.strategy.channel_capacity, Some(bytesize::ByteSize::mib(640)));
        assert_eq!(result.strategy.topup_capacity, Some(bytesize::ByteSize::mib(384)));
        assert_eq!(
            result.strategy.lower_capacity_threshold,
            Some(bytesize::ByteSize::mib(128))
        );
        assert_eq!(
            result.strategy.sizing_mode,
            Some(edgli::strategy::CapacitySizingMode::Deterministic)
        );
    }

    #[test]
    fn pix_strategy_is_always_registered() {
        let cfg = parse(
            r#####"
version = 7

[destinations.Germany]
address = "0xD9c11f07BfBC1914877d7395459223aFF9Dc2739"
"#####,
        );
        let result: crate::config::Config = cfg.try_into().expect("should succeed");
        assert_eq!(result.pix_strategy, PixConfig::default());
    }

    #[test]
    fn pix_strategy_fields_are_parsed_and_override_the_default() {
        let cfg = parse(
            r#####"
version = 7

[pix_strategy]
price_per_byte = "5 wxHOPR"
max_ssa_allocation = "50 wxHOPR"
max_spend_per_window = "5000 wxHOPR"
spend_window = "2h"
deposit_buffer_period = "250ms"
max_deposit_tracking_time = "30s"
max_deposit_retries = 5
min_safe_hopr_reserve = "10 wxHOPR"
relayer_url = "https://api.curvy.dev"
funding_min_available = "1 wxHOPR"
funding_top_up = "10 wxHOPR"
fund_at_startup = false
max_funding_time = "10m"
direct_shield_settle_grace = "1m"
"#####,
        );
        let pix_strategy = cfg.pix_strategy.expect("pix_strategy section present");
        let converted: PixConfig = Some(pix_strategy).into();
        assert_eq!(converted.max_spend_per_window, "5000 wxHOPR".parse().unwrap());
        assert_eq!(converted.spend_window, Duration::from_secs(2 * 60 * 60));
        assert_eq!(converted.deposit_buffer_period, Duration::from_millis(250));
        assert_eq!(converted.max_deposit_tracking_time, Duration::from_secs(30));
        assert_eq!(converted.max_deposit_retries, Some(5));
        assert_eq!(converted.min_safe_hopr_reserve, Some("10 wxHOPR".parse().unwrap()));
        assert_eq!(converted.relayer_url.as_str(), "https://api.curvy.dev/");
        assert_eq!(converted.funding_min_available, "1 wxHOPR".parse().unwrap());
        assert_eq!(converted.funding_top_up, "10 wxHOPR".parse().unwrap());
        assert!(!converted.fund_at_startup);
        assert_eq!(converted.max_funding_time, Some(Duration::from_secs(600)));
        assert_eq!(converted.direct_shield_settle_grace, Some(Duration::from_secs(60)));
    }

    #[test]
    fn pix_strategy_invalid_relayer_url_is_rejected() {
        let result = toml::from_str::<Config>(
            r#####"
version = 7

[pix_strategy]
relayer_url = "not a url"
"#####,
        );
        assert!(result.is_err());
    }

    #[test]
    fn pix_strategy_fields_are_optional_and_fall_back_to_defaults() {
        let cfg = parse(
            r#####"
version = 7

[pix_strategy]
max_deposit_retries = 7
"#####,
        );
        let pix_strategy = cfg.pix_strategy.expect("pix_strategy section present");
        let converted: PixConfig = Some(pix_strategy).into();
        let def = PixConfig::default();
        assert_eq!(converted.max_deposit_retries, Some(7));
        assert_eq!(converted.price_per_byte, def.price_per_byte);
        assert_eq!(converted.max_ssa_allocation, def.max_ssa_allocation);
        assert_eq!(converted.max_spend_per_window, def.max_spend_per_window);
        assert_eq!(converted.spend_window, def.spend_window);
        assert_eq!(converted.deposit_buffer_period, def.deposit_buffer_period);
        assert_eq!(converted.max_deposit_tracking_time, def.max_deposit_tracking_time);
        assert_eq!(converted.min_safe_hopr_reserve, def.min_safe_hopr_reserve);
        assert_eq!(converted.relayer_url, def.relayer_url);
        assert_eq!(converted.funding_min_available, def.funding_min_available);
        assert_eq!(converted.funding_top_up, def.funding_top_up);
        assert_eq!(converted.fund_at_startup, def.fund_at_startup);
    }

    #[test]
    fn pix_strategy_fields_are_known_keys() {
        let table = r#####"
version = 7

[pix_strategy]
price_per_byte = "5 wxHOPR"
max_ssa_allocation = "50 wxHOPR"
max_spend_per_window = "5000 wxHOPR"
spend_window = "2h"
deposit_buffer_period = "250ms"
max_deposit_tracking_time = "30s"
max_deposit_retries = 5
min_safe_hopr_reserve = "10 wxHOPR"
relayer_url = "https://api.curvy.box"
funding_min_available = "1 wxHOPR"
funding_top_up = "10 wxHOPR"
fund_at_startup = true
max_funding_time = "10m"
direct_shield_settle_grace = "1m"
"#####
            .parse::<toml::Table>()
            .expect("valid TOML");

        assert_eq!(wrong_keys(&table), Vec::<String>::new());
    }

    #[test]
    fn pix_strategy_typo_is_reported() {
        let table = r#####"
version = 7

[pix_strategy]
pric_per_byte = "5 wxHOPR"
"#####
            .parse::<toml::Table>()
            .expect("valid TOML");

        assert_eq!(wrong_keys(&table), vec!["pix_strategy.pric_per_byte".to_string()]);
    }

    #[test]
    fn exit_quality_keys_override_single_defaults() {
        let cfg = parse(
            r#####"
version = 7

[exit_quality]
last_session_half_life = "1d"
status_rtt_ms = { weight = 0.5 }
exit_channels = { weight = 0.1, full_at = 12 }
"#####,
        );
        let result: crate::config::Config = cfg.try_into().expect("should succeed");
        let defaults = crate::exit_quality::ExitQualityConfig::default();
        let quality = result.exit_quality;
        assert_eq!(quality.last_session_half_life, Duration::from_secs(24 * 60 * 60));
        assert_eq!(quality.status_rtt_ms.weight, 0.5);
        assert_eq!(quality.status_rtt_ms.zero_at, defaults.status_rtt_ms.zero_at);
        assert_eq!(quality.exit_channels.weight, 0.1);
        assert_eq!(quality.exit_channels.full_at, 12.0);
        assert_eq!(quality.path_value, defaults.path_value);
    }

    #[test]
    fn exit_quality_with_a_flat_curve_fails_the_load() {
        let cfg = parse(
            r#####"
version = 7

[exit_quality]
path_value = { zero_at = 0.5, full_at = 0.5 }
"#####,
        );
        let result: Result<crate::config::Config, _> = cfg.try_into();
        assert!(
            matches!(result, Err(crate::config::Error::InvalidExitQuality(_))),
            "{result:?}"
        );
    }

    #[test]
    fn exit_quality_typos_are_reported() {
        let table = r#####"
version = 7

[exit_quality]
status_rtt = { weight = 0.5 }
path_value = { wieght = 0.5 }
"#####
            .parse::<toml::Table>()
            .expect("valid TOML");

        let mut wrong = wrong_keys(&table);
        wrong.sort();
        assert_eq!(
            wrong,
            vec![
                "exit_quality.path_value.wieght".to_string(),
                "exit_quality.status_rtt".to_string()
            ]
        );
    }

    #[test]
    fn cowswap_is_always_registered() {
        let cfg = parse(
            r#####"
version = 7

[destinations.Germany]
address = "0xD9c11f07BfBC1914877d7395459223aFF9Dc2739"
"#####,
        );
        let result: crate::config::Config = cfg.try_into().expect("should succeed");
        assert_eq!(result.cowswap, CowswapConfig::default());
    }

    #[test]
    fn cowswap_fields_are_parsed_and_override_the_default() {
        let cfg = parse(
            r#####"
version = 7

[cowswap]
xdai_target = "0.02 xDai"

[cowswap.wxhopr2xdai]
enabled = false
only_when_connected = false
trigger_below = "0.004 xDai"
slippage = 0.05
cooldown = "1h"
order_validity = "15m"
request_timeout = "45s"

[cowswap.xdai2wxhopr]
enabled = false
trigger_above = "3 xDai"
cooldown = "2h"
order_validity = "10m"
"#####,
        );
        let converted: CowswapConfig = cfg.cowswap.into();
        assert_eq!(converted.xdai_target, "0.02 xDai".parse().unwrap());
        let refuel = converted.wxhopr2xdai;
        assert!(!refuel.enabled);
        assert!(!refuel.only_when_connected);
        assert_eq!(refuel.trigger_below, "0.004 xDai".parse().unwrap());
        assert_eq!(refuel.slippage, 0.05);
        assert_eq!(refuel.cooldown, Duration::from_secs(60 * 60));
        assert_eq!(refuel.order_validity, Duration::from_secs(15 * 60));
        assert_eq!(refuel.request_timeout, Duration::from_secs(45));
        let purchase = converted.xdai2wxhopr;
        assert!(!purchase.enabled);
        assert_eq!(purchase.trigger_above, "3 xDai".parse().unwrap());
        assert_eq!(purchase.cooldown, Duration::from_secs(2 * 60 * 60));
        assert_eq!(purchase.order_validity, Duration::from_secs(10 * 60));
    }

    #[test]
    fn cowswap_fields_are_optional_and_fall_back_to_defaults() {
        let cfg = parse(
            r#####"
version = 7

[cowswap.wxhopr2xdai]
enabled = false

[cowswap.xdai2wxhopr]
trigger_above = "2 xDai"
"#####,
        );
        let converted: CowswapConfig = cfg.cowswap.into();
        let def = CowswapConfig::default();
        assert_eq!(
            converted,
            CowswapConfig {
                wxhopr2xdai: cowswap_config::WxHopr2XDai {
                    enabled: false,
                    ..def.wxhopr2xdai
                },
                xdai2wxhopr: cowswap_config::XDai2WxHopr {
                    trigger_above: "2 xDai".parse().unwrap(),
                    ..def.xdai2wxhopr
                },
                ..def
            }
        );
    }

    #[test]
    fn cowswap_keys_are_known_and_a_typo_is_reported_in_each_table() {
        let table = r#####"
version = 7

[cowswap]
xdai_target = "0.02 xDai"
target = "0.02 xDai"

[cowswap.wxhopr2xdai]
enabled = true
only_when_connected = false
trigger_below = "0.004 xDai"
slippage = 0.05
cooldown = "1h"
order_validity = "15m"
request_timeout = "45s"
nonsense = 1

[cowswap.xdai2wxhopr]
enabled = true
trigger_above = "3 xDai"
cooldown = "1h"
order_validity = "15m"
slippage = 0.05
"#####
            .parse::<toml::Table>()
            .expect("valid TOML");

        let mut wrong = wrong_keys(&table);
        wrong.sort();
        assert_eq!(
            wrong,
            vec![
                "cowswap.target".to_string(),
                "cowswap.wxhopr2xdai.nonsense".to_string(),
                "cowswap.xdai2wxhopr.slippage".to_string(),
            ]
        );
    }

    #[test]
    fn the_refuel_section_of_the_unreleased_layout_is_an_unknown_key() {
        let table = "version = 7\n\n[refuel]\nenabled = true\n"
            .parse::<toml::Table>()
            .expect("valid TOML");
        assert_eq!(wrong_keys(&table), vec!["refuel".to_string()]);
    }

    #[test]
    fn refuel_slippage_above_half_is_rejected() {
        let result: Result<Config, _> = toml::from_str(
            r#####"
version = 7

[cowswap.wxhopr2xdai]
slippage = 0.6
"#####,
        );
        assert!(result.is_err());
    }

    #[test]
    fn a_target_under_the_refuel_line_is_a_load_error() {
        let with_target = |target: &str| {
            parse(&format!(
                r#####"
version = 7

[cowswap]
xdai_target = "{target}"
"#####
            ))
        };
        for target in ["0 xDai", "0.0049 xDai"] {
            let result: Result<crate::config::Config, _> = with_target(target).try_into();
            assert!(
                matches!(result, Err(crate::config::Error::CowswapTargetBelowRefuelLine)),
                "{target}"
            );
        }
        assert!(TryInto::<crate::config::Config>::try_into(with_target("0.005 xDai")).is_ok());
    }

    #[test]
    fn a_purchase_line_a_refuel_can_reach_is_a_load_error() {
        let with_line = |line: &str| {
            parse(&format!(
                r#####"
version = 7

[cowswap]
xdai_target = "1 xDai"

[cowswap.xdai2wxhopr]
trigger_above = "{line}"
"#####
            ))
        };
        for line in ["1.1 xDai", "2 xDai"] {
            let result: Result<crate::config::Config, _> = with_line(line).try_into();
            assert!(
                matches!(result, Err(crate::config::Error::CowswapPurchaseLineWithinRefuel)),
                "{line}"
            );
        }
        assert!(TryInto::<crate::config::Config>::try_into(with_line("2.01 xDai")).is_ok());
    }

    #[test]
    fn a_purchase_line_without_gas_room_over_the_target_is_a_load_error() {
        let with_line = |line: &str| {
            parse(&format!(
                r#####"
version = 7

[cowswap.xdai2wxhopr]
trigger_above = "{line}"
"#####
            ))
        };
        for line in ["0.01 xDai", "0.1099 xDai"] {
            let result: Result<crate::config::Config, _> = with_line(line).try_into();
            assert!(
                matches!(result, Err(crate::config::Error::CowswapPurchaseLineTooLow)),
                "{line}"
            );
        }
        assert!(TryInto::<crate::config::Config>::try_into(with_line("0.11 xDai")).is_ok());
    }

    #[test]
    fn an_order_validity_over_a_day_is_a_load_error_for_either_trade() {
        for trade in ["wxhopr2xdai", "xdai2wxhopr"] {
            for (validity, ok) in [("1d", true), ("25h", false), ("5124095576030431h", false)] {
                let cfg = parse(&format!(
                    "version = 7\n\n[cowswap.{trade}]\norder_validity = \"{validity}\"\n"
                ));
                let result: Result<crate::config::Config, _> = cfg.try_into();
                match result {
                    Ok(_) => assert!(ok, "{trade} {validity}"),
                    Err(crate::config::Error::CowswapValidityTooLong(named)) => assert!(!ok && named == trade),
                    Err(err) => panic!("{trade} {validity}: {err}"),
                }
            }
        }
    }

    #[test]
    fn an_order_validity_under_two_minutes_is_a_load_error_for_either_trade() {
        for trade in ["wxhopr2xdai", "xdai2wxhopr"] {
            let cfg = parse(&format!("version = 7\n\n[cowswap.{trade}]\norder_validity = \"90s\"\n"));
            let result: Result<crate::config::Config, _> = cfg.try_into();
            assert!(
                matches!(result, Err(crate::config::Error::CowswapValidityTooShort(named)) if named == trade),
                "{trade}"
            );
        }
    }

    #[test]
    fn probing_defaults_to_adaptive() {
        let result: crate::config::Config = parse("version = 7\n").try_into().expect("should succeed");
        assert_eq!(result.probing, crate::network_probing::ProbingPolicy::Adaptive);
    }

    #[test]
    fn probing_policy_is_parsed() {
        let toml = r#####"
version = 7

[probing]
policy = { type = "fixed", level = { type = "high" } }
"#####;
        assert_eq!(
            wrong_keys(&toml.parse::<toml::Table>().expect("valid TOML")),
            Vec::<String>::new()
        );
        let result: crate::config::Config = parse(toml).try_into().expect("should succeed");
        assert_eq!(
            result.probing,
            crate::network_probing::ProbingPolicy::Fixed {
                level: gnosis_vpn_ipc::ProbingLevel::High
            }
        );
        let off: crate::config::Config = parse("version = 7\n[probing]\npolicy = { type = \"off\" }\n")
            .try_into()
            .expect("should succeed");
        assert_eq!(off.probing, crate::network_probing::ProbingPolicy::Off);
    }

    #[test]
    fn probing_typo_is_reported() {
        let table = "version = 7\n[probing]\npolcy = { type = \"off\" }\n"
            .parse::<toml::Table>()
            .expect("valid TOML");
        assert_eq!(wrong_keys(&table), vec!["probing.polcy".to_string()]);
    }

    #[test]
    fn bridge_defaults_to_ack_retransmission_and_minimal_surb_balancing() {
        use edgli::hopr_lib::exports::transport::SessionCapability;

        let cfg = parse(
            r#####"
version = 7

[destinations.Germany]
address = "0xD9c11f07BfBC1914877d7395459223aFF9Dc2739"
"#####,
        );
        let result: crate::config::Config = cfg.try_into().expect("should succeed");
        let caps = result.connection.sessions.bridge.capabilities;
        assert!(caps.contains(SessionCapability::RetransmissionAck));
        assert!(!caps.contains(SessionCapability::RetransmissionNack));
        let surb = crate::connection::options::surb_config_for(&result.connection.surb_balancing.bridge)
            .expect("a valid SURB configuration");
        assert!(surb.management.is_some());
        assert_eq!(surb.max_surbs_per_data_packet, 1);
    }

    #[test]
    fn a_surb_tier_that_cannot_open_a_session_fails_the_load() {
        let cfg = parse(
            r#####"
version = 7

[destinations.Germany]
address = "0xD9c11f07BfBC1914877d7395459223aFF9Dc2739"

[connection.surb_balancing.bridge]
buffer = "1 B"
"#####,
        );
        let result: Result<crate::config::Config, _> = cfg.try_into();
        assert!(
            matches!(
                result,
                Err(crate::config::Error::InvalidSurbBalancing { tier: "bridge", .. })
            ),
            "{result:?}"
        );
    }

    #[test]
    fn a_bridge_surb_section_without_max_out_keeps_one_surb_per_request() {
        let cfg = parse(
            r#####"
version = 7

[destinations.Germany]
address = "0xD9c11f07BfBC1914877d7395459223aFF9Dc2739"

[connection.surb_balancing.bridge]
buffer = "32 KB"

[connection.surb_balancing.ping]
buffer = "2 MB"
"#####,
        );
        let result: crate::config::Config = cfg.try_into().expect("should succeed");
        let surb = &result.connection.surb_balancing;
        assert!(surb.bridge.enabled);
        assert!(!surb.bridge.always_max_out_surbs);
        assert!(surb.ping.always_max_out_surbs, "ping still maxes out with balancing");
    }

    #[test]
    fn relayer_tier_defaults_to_a_buffer_ready_on_the_first_keep_alive_and_maxed_out_surbs() {
        let cfg = parse(
            r#####"
version = 7

[destinations.Germany]
address = "0xD9c11f07BfBC1914877d7395459223aFF9Dc2739"
"#####,
        );
        let result: crate::config::Config = cfg.try_into().expect("should succeed");
        let surb = crate::connection::options::surb_config_for(&result.connection.surb_balancing.relayer)
            .expect("a valid SURB configuration");
        let management = surb.management.expect("balanced");
        assert_eq!(management.target_surb_buffer_size, 16);
        assert_eq!(
            surb.max_surbs_per_data_packet,
            crate::connection::options::MAXED_OUT_SURBS_PER_PACKET
        );
    }

    #[test]
    fn relayer_tier_is_configurable() {
        let cfg = parse(
            r#####"
version = 7

[destinations.Germany]
address = "0xD9c11f07BfBC1914877d7395459223aFF9Dc2739"

[connection.surb_balancing.relayer]
buffer = "64 KB"
"#####,
        );
        let result: crate::config::Config = cfg.try_into().expect("should succeed");
        assert_eq!(
            result.connection.surb_balancing.relayer.buffer,
            bytesize::ByteSize::kb(64)
        );
    }

    #[test]
    fn pix_defaults_to_enabled_for_ping_main_only() {
        let cfg = parse(
            r#####"
version = 7

[destinations.Germany]
address = "0xD9c11f07BfBC1914877d7395459223aFF9Dc2739"
"#####,
        );
        let result: crate::config::Config = cfg.try_into().expect("should succeed");
        assert!(result.connection.pix.ping_main.enabled);
        assert!(!result.connection.pix.bridge.enabled);
    }

    #[test]
    fn pix_overrides_are_applied() {
        let cfg = parse(
            r#####"
version = 7

[destinations.Germany]
address = "0xD9c11f07BfBC1914877d7395459223aFF9Dc2739"

[connection.pix.bridge]
enabled = true

[connection.pix.ping_main]
enabled = false
"#####,
        );
        let result: crate::config::Config = cfg.try_into().expect("should succeed");
        assert!(result.connection.pix.bridge.enabled);
        assert!(!result.connection.pix.ping_main.enabled);
    }

    #[test]
    fn bootstrap_keys_are_known_and_typos_in_them_are_not() {
        let table = r#####"
version = 7

[bootstrap]
relayers = ["0x2598c0773e3fa07437de329737d3e1a18f272e8f"]
relayer = []

[bootstrap.exits.amsterdam]
address = "0xc9a0ab0f96608b4da489321003070fda0d45f4ac"
meta = { name = "Amsterdam" }
path = { hops = 1 }
gnosis_vpn_server = "172.30.0.1:8000"
wireguard_server = "172.30.0.1:51820"
location = "NL"
"#####
            .parse::<toml::Table>()
            .expect("valid TOML");

        let mut wrong = wrong_keys(&table);
        wrong.sort();
        assert_eq!(
            wrong,
            vec![
                "bootstrap.exits.amsterdam.location".to_string(),
                "bootstrap.relayer".to_string()
            ]
        );
    }

    #[test]
    fn geoip_db_is_a_known_key() {
        let table = r#####"
version = 7
geoip_db = "/usr/share/gnosisvpn/geoip.mmdb"
curvy_zk_dir = "/usr/share/gnosisvpn/curvy-zk"
"#####
            .parse::<toml::Table>()
            .expect("valid TOML");

        assert_eq!(wrong_keys(&table), Vec::<String>::new());
    }

    #[test]
    fn geoip_db_is_carried_into_the_config_and_defaults_to_the_installer_path() {
        let with: crate::config::Config = parse("version = 7\ngeoip_db = \"/opt/geoip.mmdb\"\n")
            .try_into()
            .unwrap();
        let without: crate::config::Config = parse("version = 7\n").try_into().unwrap();

        assert_eq!(std::path::PathBuf::from("/opt/geoip.mmdb"), with.geoip_db);
        assert_eq!(
            std::path::PathBuf::from(crate::geoip::DEFAULT_DB_PATH),
            without.geoip_db
        );
    }

    #[test]
    fn pix_fields_are_known_keys() {
        let table = r#####"
version = 7

[connection.pix.bridge]
enabled = false

[connection.pix.ping_main]
enabled = true
"#####
            .parse::<toml::Table>()
            .expect("valid TOML");

        assert_eq!(wrong_keys(&table), Vec::<String>::new());
    }

    #[test]
    fn legacy_health_check_keys_are_reported_as_wrong() {
        let table = r#####"
version = 7

[connection.health_check_intervals]
ping = "10s"
health_every_n_pings = 4
version_every_n_pings = 20

[connection.pix.health_check]
enabled = false

[connection.surb_balancing.health_check]
enabled = false
"#####
            .parse::<toml::Table>()
            .expect("valid TOML");

        let wrong = wrong_keys(&table);
        assert!(
            wrong.contains(&"connection.health_check_intervals.health_every_n_pings".to_string()),
            "{wrong:?}"
        );
        assert!(
            wrong.contains(&"connection.health_check_intervals.version_every_n_pings".to_string()),
            "{wrong:?}"
        );
        assert!(wrong.contains(&"connection.pix.health_check".to_string()), "{wrong:?}");
        assert!(
            wrong.contains(&"connection.surb_balancing.health_check".to_string()),
            "{wrong:?}"
        );
    }

    #[test]
    fn pix_dimensions_default_to_upstream() {
        let cfg = parse(
            r#####"
version = 7

[destinations.Germany]
address = "0xD9c11f07BfBC1914877d7395459223aFF9Dc2739"
"#####,
        );
        let result: crate::config::Config = cfg.try_into().expect("should succeed");
        assert_eq!(
            result.connection.pix.dimensions,
            crate::connection::options::PixDimensionOptions::default()
        );
    }

    #[test]
    fn pix_dimensions_are_applied() {
        let cfg = parse(
            r#####"
version = 7

[destinations.Germany]
address = "0xD9c11f07BfBC1914877d7395459223aFF9Dc2739"

[connection.pix.dimensions]
num_ssa_parts     = 8
ssa_part_size     = 2
additional_shares = 2
"#####,
        );
        let result: crate::config::Config = cfg.try_into().expect("should succeed");
        assert_eq!(result.connection.pix.dimensions.num_ssa_parts, Some(8));
        assert_eq!(result.connection.pix.dimensions.ssa_part_size, Some(2));
        assert_eq!(result.connection.pix.dimensions.additional_shares, Some(2));
        // Sibling toggles still use their defaults.
        assert!(result.connection.pix.ping_main.enabled);
    }

    #[test]
    fn pix_dimensions_are_known_keys() {
        let table = r#####"
version = 7

[connection.pix.dimensions]
num_ssa_parts     = 8
ssa_part_size     = 2
additional_shares = 2
"#####
            .parse::<toml::Table>()
            .expect("valid TOML");

        assert_eq!(wrong_keys(&table), Vec::<String>::new());
    }

    #[test]
    fn pix_dimensions_typo_is_reported() {
        let table = r#####"
version = 7

[connection.pix.dimensions]
num_ssa_part = 8
"#####
            .parse::<toml::Table>()
            .expect("valid TOML");

        assert_eq!(
            wrong_keys(&table),
            vec!["connection.pix.dimensions.num_ssa_part".to_string()]
        );
    }

    #[test]
    fn pix_dimensions_reject_out_of_range() {
        // Match hopr-lib's PIX bounds.
        for bad in [
            "num_ssa_parts = 7",
            "num_ssa_parts = 16193",
            "ssa_part_size = 1",
            "ssa_part_size = 256",
            "additional_shares = 256",
        ] {
            let toml = format!(
                r#####"
version = 7

[connection.pix.dimensions]
{bad}
"#####
            );
            assert!(toml::from_str::<Config>(&toml).is_err(), "expected rejection for {bad}");
        }
    }

    #[test]
    fn ping_address_rejects_host_local_targets() {
        for bad in ["127.0.0.1", "::1", "0.0.0.0", "169.254.1.1", "fe80::1"] {
            let toml = format!(
                r#####"
version = 7

[connection.ping]
address = "{bad}"
"#####
            );
            assert!(toml::from_str::<Config>(&toml).is_err(), "expected rejection for {bad}");
        }
        let ok = r#####"
version = 7

[connection.ping]
address = "10.128.0.1"
"#####;
        assert!(toml::from_str::<Config>(ok).is_ok());
    }

    #[test]
    fn pix_surplus_may_exceed_the_threshold() {
        // The deployed piz-palu geometry, allowed since hoprnet#8519.
        let toml = r#####"
version = 7

[connection.pix.dimensions]
num_ssa_parts     = 4096
ssa_part_size     = 32
additional_shares = 79
"#####;
        assert!(toml::from_str::<Config>(toml).is_ok());
    }

    #[test]
    fn pix_typo_is_reported() {
        let table = r#####"
version = 7

[connection.pix.bridge]
enalbed = false
"#####
            .parse::<toml::Table>()
            .expect("valid TOML");

        assert_eq!(wrong_keys(&table), vec!["connection.pix.bridge.enalbed".to_string()]);
    }

    #[test]
    fn pix_unknown_session_key_is_reported() {
        let table = r#####"
version = 7

[connection.pix.main]
enabled = true
"#####
            .parse::<toml::Table>()
            .expect("valid TOML");

        assert_eq!(wrong_keys(&table), vec!["connection.pix.main".to_string()]);
    }

    #[test]
    fn announced_peer_minimum_score_is_no_longer_supported() {
        let table = r#####"
version = 7

[connection]
announced_peer_minimum_score = 0.1
"#####
            .parse::<toml::Table>()
            .expect("valid TOML");

        assert_eq!(
            wrong_keys(&table),
            vec!["connection.announced_peer_minimum_score".to_string()]
        );
    }
}
