use edgli::cowswap;
use edgli::hopr_lib::api::types::primitive::prelude::XDaiBalance;
use serde::{Deserialize, Serialize};
use url::Url;

use std::time::Duration;

/// Names this client in every refuel order; an attempt resumes the open order that carries it.
const APP_CODE: &str = "gnosis_vpn";

/// The two CoW Protocol trades edgli runs for the node, and when Core lets each run.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CowswapConfig {
    /// xDAI one refuel buys, and what a wxHOPR purchase leaves on the node.
    pub xdai_target: XDaiBalance,
    pub wxhopr2xdai: WxHopr2XDai,
    pub xdai2wxhopr: XDai2WxHopr,
}

/// The gasless refuel: Safe wxHOPR sold for node xDAI through CoW's orderbook.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WxHopr2XDai {
    pub enabled: bool,
    /// Off lets a refuel leave outside the tunnel, where CoW sees the real IP next to the Safe.
    pub only_when_connected: bool,
    /// Node xDAI below which a refuel is due.
    pub trigger_below: XDaiBalance,
    /// Sell-side buffer as a fraction; unused buffer comes back as xDAI surplus.
    pub slippage: f64,
    /// Gap after a failed or expired attempt before the trigger may fire again; a fill does not wait.
    pub cooldown: Duration,
    /// validFor of the order; a stale order expires on its own, nothing cancels it.
    pub order_validity: Duration,
    /// Bound on one api.cow.fi request; the Linux killswitch drops silently.
    pub request_timeout: Duration,
}

/// The purchase: node xDAI above the target sold for Safe wxHOPR, sent on-chain through Blokli alone.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct XDai2WxHopr {
    pub enabled: bool,
    /// Node xDAI at or above which the excess over the target is sold.
    pub trigger_above: XDaiBalance,
    /// Gap after a failed or expired attempt before the next one; a fill does not wait.
    pub cooldown: Duration,
    /// How long the order may fill; an unfilled one has its xDAI reclaimed after that.
    pub order_validity: Duration,
}

impl Default for CowswapConfig {
    fn default() -> Self {
        Self {
            xdai_target: cowswap::DEFAULT_GAS_TARGET.parse().expect("valid default xDAI target"),
            wxhopr2xdai: WxHopr2XDai::default(),
            xdai2wxhopr: XDai2WxHopr::default(),
        }
    }
}

impl Default for WxHopr2XDai {
    fn default() -> Self {
        Self {
            enabled: true,
            only_when_connected: true,
            trigger_below: "0.005 xDai".parse().expect("valid default refuel line"),
            slippage: 0.02,
            cooldown: Duration::from_secs(30 * 60),
            order_validity: Duration::from_secs(30 * 60),
            request_timeout: Duration::from_secs(20),
        }
    }
}

impl Default for XDai2WxHopr {
    fn default() -> Self {
        Self {
            enabled: true,
            trigger_above: "1 xDai".parse().expect("valid default purchase line"),
            cooldown: Duration::from_secs(30 * 60),
            order_validity: Duration::from_secs(30 * 60),
        }
    }
}

impl CowswapConfig {
    /// What one refuel trades; `enabled`, `only_when_connected` and `cooldown` stay with Core's trigger.
    pub(crate) fn refuel_attempt(&self, api_url: Url) -> cowswap::RefuelConfig {
        let refuel = &self.wxhopr2xdai;
        cowswap::RefuelConfig {
            api_url,
            empty_below: refuel.trigger_below,
            target: self.xdai_target,
            // The config keeps the fraction within [0.0, 0.5].
            slippage_bps: (refuel.slippage * 10_000.0).round() as u32,
            order_validity: refuel.order_validity,
            request_timeout: refuel.request_timeout,
            ..cowswap::RefuelConfig::new(APP_CODE)
        }
    }

    /// An attempt asked for by hand tops up early: it trades whenever the node is below the target.
    pub(crate) fn manual_refuel_attempt(&self, api_url: Url) -> cowswap::RefuelConfig {
        cowswap::RefuelConfig {
            empty_below: self.xdai_target,
            ..self.refuel_attempt(api_url)
        }
    }

    /// What one purchase trades; `enabled` and `cooldown` stay with Core's trigger.
    pub(crate) fn buy_attempt(&self) -> cowswap::BuyConfig {
        cowswap::BuyConfig {
            swap_above: self.xdai2wxhopr.trigger_above,
            keep: self.xdai_target,
            order_validity: self.xdai2wxhopr.order_validity,
            ..cowswap::BuyConfig::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn api_url() -> Url {
        crate::hopr::DEFAULT_COW_API_URL.parse().unwrap()
    }

    #[test]
    fn a_refuel_attempt_trades_what_the_config_says_at_the_given_orderbook() {
        let config = CowswapConfig {
            xdai_target: "0.02 xDai".parse().unwrap(),
            wxhopr2xdai: WxHopr2XDai {
                trigger_below: "0.004 xDai".parse().unwrap(),
                slippage: 0.05,
                order_validity: Duration::from_secs(15 * 60),
                request_timeout: Duration::from_secs(45),
                ..WxHopr2XDai::default()
            },
            ..CowswapConfig::default()
        };
        let api_url: Url = "https://barn.api.cow.fi/xdai/api/v1".parse().unwrap();

        let attempt = config.refuel_attempt(api_url.clone());

        assert_eq!(attempt.api_url, api_url);
        assert_eq!(attempt.app_code, "gnosis_vpn");
        assert_eq!(attempt.empty_below, config.wxhopr2xdai.trigger_below);
        assert_eq!(attempt.target, config.xdai_target);
        assert_eq!(attempt.slippage_bps, 500);
        assert_eq!(attempt.order_validity, Duration::from_secs(15 * 60));
        assert_eq!(attempt.request_timeout, Duration::from_secs(45));
    }

    #[test]
    fn a_manual_refuel_attempt_trades_whenever_the_node_is_below_the_target() {
        let config = CowswapConfig::default();

        let manual = config.manual_refuel_attempt(api_url());

        assert_eq!(manual.empty_below, config.xdai_target);
        assert_eq!(
            cowswap::RefuelConfig {
                empty_below: config.wxhopr2xdai.trigger_below,
                ..manual
            },
            config.refuel_attempt(api_url())
        );
    }

    #[test]
    fn a_purchase_sells_down_to_the_target_a_refuel_buys() {
        let config = CowswapConfig {
            xdai_target: "0.02 xDai".parse().unwrap(),
            xdai2wxhopr: XDai2WxHopr {
                trigger_above: "3 xDai".parse().unwrap(),
                order_validity: Duration::from_secs(15 * 60),
                ..XDai2WxHopr::default()
            },
            ..CowswapConfig::default()
        };

        let attempt = config.buy_attempt();

        assert_eq!(attempt.keep, config.refuel_attempt(api_url()).target);
        assert_eq!(attempt.swap_above, config.xdai2wxhopr.trigger_above);
        assert_eq!(attempt.order_validity, Duration::from_secs(15 * 60));
    }

    // Each trade must end outside the other's trigger, or the two would undo one another.
    #[test]
    fn the_default_lines_keep_the_two_trades_apart() {
        let config = CowswapConfig::default();
        assert!(config.wxhopr2xdai.trigger_below < config.xdai_target);
        assert!(config.xdai_target < config.xdai2wxhopr.trigger_above);
    }
}
