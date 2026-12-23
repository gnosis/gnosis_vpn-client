pub mod killswitch;

pub mod app_nap;
pub mod balance;
pub mod command;
pub mod config;
pub mod connection;
pub mod core;
pub mod dirs;
pub mod event;
pub mod exit_quality;
pub mod foreign_vpn;
pub mod geoip;
pub mod hopr;
pub mod logging;
pub mod network_probing;
pub mod ping;
pub mod probe;
pub mod recent_exits;
pub mod route_health;
pub mod shell_command_ext;
pub mod socket;
pub mod tailnet;
pub mod wan_resolver;
pub mod wg_tunnel;
pub mod wire;
pub mod wireguard;
pub mod worker;
pub mod worker_identity;
pub mod worker_params;

pub mod prelude {
    pub use edgli::hopr_lib::api::types::primitive::prelude::Address;
}

pub const IDENTIFIER: &str = "com.gnosisvpn.gnosisvpnclient";

pub(crate) mod compat;
pub(crate) mod gvpn_client;
pub(crate) mod info;

mod log_output;
mod peer;
pub mod remote_data;
mod serde_utils;
