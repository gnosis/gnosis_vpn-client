pub(crate) mod api;
pub(crate) mod errors;
pub(crate) mod metrics;
pub(crate) mod types;
pub use edgli::EdgliInitState;
pub use edgli::hopr_lib;
pub use edgli::hopr_lib::api::node::HoprState;
pub use {
    api::{Hopr, RelayerSidecarHandle, WanFollow, network_egress},
    errors::HoprError,
};

pub(crate) mod blokli_config;
pub(crate) mod config;
pub(crate) mod cowswap_config;
pub(crate) mod identity;
pub(crate) mod pix_chunks;
pub(crate) mod pix_config;
pub(crate) mod pix_pool;
pub(crate) mod strategy_config;
pub use cowswap_config::CowswapConfig;
pub use edgli::cowswap::DEFAULT_API_URL as DEFAULT_COW_API_URL;
pub use pix_config::{CURVY_ZK_DIR_ENV, PixConfig};
pub use pix_pool::PixPool;
pub use strategy_config::StrategyConfig;

pub const ENV_VAR_BLOKLI_URL: &str = "GNOSISVPN_HOPR_BLOKLI_URL";
pub const ENV_VAR_COW_API_URL: &str = "GNOSISVPN_COW_API_URL";

pub fn telemetry() -> Result<String, HoprError> {
    tracing::debug!("query hopr telemetry");
    edgli::collect_hopr_metrics().map_err(|e| HoprError::Telemetry(e.to_string()))
}
