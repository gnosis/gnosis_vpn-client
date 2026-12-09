use edgli::cowswap;
use edgli::hopr_lib::api::types::primitive::prelude::XDaiBalance;
use serde::{Deserialize, Serialize};
use url::Url;

use std::time::Duration;

use crate::balance;

/// Names this client in every refuel order; an attempt resumes the open order that carries it.
const APP_CODE: &str = "gnosis_vpn";

/// The gasless xDAI refuel edgli runs on CoW Protocol, and when Core lets it run.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RefuelConfig {
    pub enabled: bool,
    /// Off lets a refuel leave outside the tunnel, where CoW sees the real IP next to the Safe.
    pub only_when_connected: bool,
    /// xDAI bought per refuel; lands an Empty EOA well above the Low line.
    pub target: XDaiBalance,
    /// Sell-side buffer as a fraction; unused buffer comes back as xDAI surplus.
    pub slippage: f64,
    /// Gap after a failed or expired attempt before the trigger may fire again; a fill does not wait.
    pub cooldown: Duration,
    /// validFor of the order; a stale order expires on its own, nothing cancels it.
    pub order_validity: Duration,
    /// Bound on one api.cow.fi request; the Linux killswitch drops silently.
    pub request_timeout: Duration,
}

impl Default for RefuelConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            only_when_connected: true,
            target: "0.01 xDai".parse().expect("valid default refuel target"),
            slippage: 0.02,
            cooldown: Duration::from_secs(30 * 60),
            order_validity: Duration::from_secs(30 * 60),
            request_timeout: Duration::from_secs(20),
        }
    }
}

impl RefuelConfig {
    /// What one attempt trades; `enabled`, `only_when_connected` and `cooldown` stay with Core's trigger.
    pub(crate) fn attempt(&self, api_url: Url) -> cowswap::RefuelConfig {
        cowswap::RefuelConfig {
            api_url,
            empty_below: balance::gas_empty_below(),
            target: self.target,
            // The config keeps the fraction within [0.0, 0.5].
            slippage_bps: (self.slippage * 10_000.0).round() as u32,
            order_validity: self.order_validity,
            request_timeout: self.request_timeout,
            ..cowswap::RefuelConfig::new(APP_CODE)
        }
    }
}

impl RefuelConfig {
    /// An attempt asked for by hand tops up early: it trades whenever the node is below the target.
    pub(crate) fn manual_attempt(&self, api_url: Url) -> cowswap::RefuelConfig {
        cowswap::RefuelConfig {
            empty_below: self.target,
            ..self.attempt(api_url)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_attempt_trades_what_the_config_says_at_the_given_orderbook() {
        let config = RefuelConfig {
            target: "0.02 xDai".parse().unwrap(),
            slippage: 0.05,
            order_validity: Duration::from_secs(15 * 60),
            request_timeout: Duration::from_secs(45),
            ..RefuelConfig::default()
        };
        let api_url: Url = "https://barn.api.cow.fi/xdai/api/v1".parse().unwrap();

        let attempt = config.attempt(api_url.clone());

        assert_eq!(attempt.api_url, api_url);
        assert_eq!(attempt.app_code, "gnosis_vpn");
        assert_eq!(attempt.target, config.target);
        assert_eq!(attempt.slippage_bps, 500);
        assert_eq!(attempt.order_validity, Duration::from_secs(15 * 60));
        assert_eq!(attempt.request_timeout, Duration::from_secs(45));
    }

    #[test]
    fn a_manual_attempt_trades_whenever_the_node_is_below_the_target() {
        let config = RefuelConfig::default();
        let api_url: Url = crate::hopr::DEFAULT_COW_API_URL.parse().unwrap();

        let manual = config.manual_attempt(api_url.clone());

        assert_eq!(manual.empty_below, config.target);
        assert_eq!(
            cowswap::RefuelConfig {
                empty_below: balance::gas_empty_below(),
                ..manual
            },
            config.attempt(api_url)
        );
    }

    // Core triggers on Empty; an attempt drawing the line elsewhere would skip or trade against it.
    #[test]
    fn an_attempt_skips_exactly_where_gas_stops_being_empty() {
        let empty_below = RefuelConfig::default()
            .attempt(crate::hopr::DEFAULT_COW_API_URL.parse().unwrap())
            .empty_below;
        assert_eq!(balance::gas_level(empty_below), balance::FundingLevel::Low);
        assert_eq!(
            balance::gas_level(empty_below - balance::Balance::<balance::XDai>::from(1u64)),
            balance::FundingLevel::Empty
        );
    }
}
