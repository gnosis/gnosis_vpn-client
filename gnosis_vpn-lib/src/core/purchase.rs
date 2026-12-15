//! Buying wxHOPR with the node's spare xDAI: when an attempt may start, and what its result leaves behind.
//!
//! Recovery has one source, the order store ([`super::buy_orders`]): while it holds anything the node is
//! looked at below the xDAI line too, which wraps a late fill and takes back an order that expired.

use edgli::cowswap;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use std::time::{Duration, Instant};

use gnosis_vpn_ipc as ipc;

use super::runner::{self, Results};
use super::{Core, Phase, startup_issue};
use crate::balance;
use crate::connection::destination::Address;

const LOOK_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug)]
enum State {
    Idle,
    InFlight {
        attempt: u64,
        /// On chain, so the Safe deployment need not wait for the fill.
        placed: Option<cowswap::PlacedOrder>,
    },
    /// Set after a failed or expired attempt; a fill does not wait.
    CoolingDown {
        since: Instant,
    },
}

#[derive(Debug)]
pub(super) struct Purchase {
    state: State,
    cancel: CancellationToken,
    /// Numbers the attempt whose result counts; a cancelled one may already have queued its own.
    attempts: u64,
    /// The store may hold something; unknown counts as yes until an attempt has read it.
    watching: bool,
    last_look: Option<Instant>,
    /// Why the last attempt failed, for the funding screen that waits on the purchase.
    issue: Option<ipc::StartupIssue>,
}

pub(super) struct Attempt {
    pub(super) number: u64,
    pub(super) cancel: CancellationToken,
    /// No purchase may run, but what the store holds is still taken back.
    pub(super) reclaim_only: bool,
}

impl Purchase {
    pub(super) fn new(cancel: CancellationToken) -> Self {
        Self {
            state: State::Idle,
            cancel,
            attempts: 0,
            watching: true,
            last_look: None,
            issue: None,
        }
    }

    pub(super) fn in_flight(&self) -> bool {
        matches!(self.state, State::InFlight { .. })
    }

    pub(super) fn order_placed(&self) -> bool {
        matches!(self.state, State::InFlight { placed: Some(_), .. })
    }

    pub(super) fn issue(&self) -> Option<&ipc::StartupIssue> {
        self.issue.as_ref()
    }

    /// An attempt starts at the xDAI line, or for a look at what the store holds.
    fn start(&mut self, at_line: bool, may_buy: bool, cooldown: Duration, now: Instant) -> Option<Attempt> {
        let look_due = self.watching
            && self
                .last_look
                .is_none_or(|at| now.saturating_duration_since(at) >= LOOK_INTERVAL);
        match self.state {
            State::InFlight { .. } => return None,
            State::CoolingDown { since } if now.saturating_duration_since(since) < cooldown => return None,
            State::Idle | State::CoolingDown { .. } => {}
        }
        if !look_due && !(may_buy && at_line) {
            return None;
        }
        self.attempts += 1;
        self.last_look = Some(now);
        self.state = State::InFlight {
            attempt: self.attempts,
            placed: None,
        };
        Some(Attempt {
            number: self.attempts,
            cancel: self.cancel.clone(),
            reclaim_only: !may_buy,
        })
    }

    /// Returns whether the order belongs to the running attempt.
    fn placed(&mut self, attempt: u64, order: cowswap::PlacedOrder) -> bool {
        match &mut self.state {
            State::InFlight {
                attempt: running,
                placed,
            } if *running == attempt => {
                *placed = Some(order);
                true
            }
            _ => false,
        }
    }

    /// Returns whether the result belongs to the running attempt.
    fn finished(
        &mut self,
        attempt: u64,
        res: &Result<cowswap::BuyOutcome, runner::Error>,
        watching: bool,
        now: Instant,
    ) -> bool {
        if !matches!(self.state, State::InFlight { attempt: running, .. } if running == attempt) {
            return false;
        }
        self.watching = watching;
        self.state = match res {
            // More xDAI arriving is a new purchase, not a retry; the cooldown only throttles failures.
            Ok(_) => {
                self.issue = None;
                State::Idle
            }
            Err(err) => {
                self.issue = Some(startup_issue::failed(self.issue.as_ref(), err));
                State::CoolingDown { since: now }
            }
        };
        true
    }

    /// Returns whether an attempt was running. What it left on chain is in the store, so the next look is due at once.
    fn cancel(&mut self, fresh: CancellationToken) -> bool {
        if !self.in_flight() {
            return false;
        }
        self.cancel.cancel();
        self.cancel = fresh;
        self.state = State::Idle;
        self.watching = true;
        self.last_look = None;
        true
    }

    fn end_cooldown(&mut self) {
        if matches!(self.state, State::CoolingDown { .. }) {
            self.state = State::Idle;
            self.last_look = None;
        }
    }
}

impl Core {
    pub(super) fn trigger_buy(
        &mut self,
        node_xdai: balance::Balance<balance::XDai>,
        results_sender: &mpsc::Sender<Results>,
    ) {
        let cfg = &self.config.cowswap.xdai2wxhopr;
        if !cfg.enabled {
            return;
        }
        // A starting node's Safe is only cached until the chain confirms it; the wxHOPR waits for that.
        let may_buy = self.refuel_safe.is_some() || matches!(self.phase, Phase::CheckingSafe { .. });
        let at_line = node_xdai >= cfg.trigger_above;
        let Some(attempt) = self.purchase.start(at_line, may_buy, cfg.cooldown, Instant::now()) else {
            return;
        };
        // An attempt's transactions would race the sweep for the same nonce, and its forward for the same wxHOPR.
        self.stop_node_wxhopr_sweep();
        if attempt.reclaim_only {
            tracing::info!("checking for an expired wxHOPR order to take back");
            self.spawn_reclaim_buy_orders_runner(attempt, results_sender);
            return;
        }
        if at_line {
            tracing::info!(%node_xdai, "buying wxHOPR with the node's spare xDAI");
        } else {
            tracing::info!(%node_xdai, "checking the node for an unfinished wxHOPR purchase");
        }
        // Without a Safe the wxHOPR stays on the node; the deployment or the pre-start sweep moves it.
        self.spawn_buy_runner(attempt, self.refuel_safe, results_sender);
    }

    pub(super) fn on_buy_placed(
        &mut self,
        attempt: u64,
        order: cowswap::PlacedOrder,
        results_sender: &mpsc::Sender<Results>,
    ) {
        if !self.purchase.placed(attempt, order) {
            return;
        }
        if let Phase::CheckingSafe { balance_stale, .. } = &mut self.phase {
            // The order took the xDAI: the deployment decides on what is left, read now.
            *balance_stale = true;
            self.presafe_epoch += 1;
            self.cancel_presafe_queries.cancel();
            self.cancel_presafe_queries = self.cancel_on_shutdown.child_token();
            self.spawn_node_balance_runner(results_sender, Duration::ZERO);
            self.spawn_query_safe_runner(results_sender, Duration::from_secs(10));
        }
    }

    pub(super) fn on_results_buy(
        &mut self,
        attempt: u64,
        res: Result<cowswap::BuyOutcome, runner::Error>,
        watching: bool,
        results_sender: &mpsc::Sender<Results>,
    ) {
        if !self.purchase.finished(attempt, &res, watching, Instant::now()) {
            tracing::debug!(?res, "ignoring result of a cancelled wxHOPR purchase");
            return;
        }
        match res {
            Ok(outcome) => tracing::info!(%outcome, watching, "wxHOPR purchase attempt done"),
            Err(err) => tracing::warn!(%err, watching, "wxHOPR purchase failed - next attempt after cooldown"),
        }
        // Also moves what an attempt that failed between wrap and forward left on the node.
        self.restart_node_wxhopr_sweep(results_sender);
    }

    /// Dropping the attempt abandons only its wait: what it placed is stored, so it is still wrapped or taken back.
    pub(super) fn cancel_buy_attempt(&mut self, results_sender: &mpsc::Sender<Results>) {
        if self.purchase.cancel(self.cancel_on_shutdown.child_token()) {
            self.restart_node_wxhopr_sweep(results_sender);
        }
    }

    /// A finish that lost the nonce to the Safe deployment is retried now, not after the cooldown.
    pub(super) fn retry_buy_after_deployment(&mut self) {
        self.purchase.end_cooldown();
    }

    fn spawn_buy_runner(
        &self,
        attempt: Attempt,
        safe_address: Option<Address>,
        results_sender: &mpsc::Sender<Results>,
    ) {
        let worker_params = self.worker_params.clone();
        let blokli_timeout = self.config.blokli.request_timeout;
        let mut cfg = self.config.cowswap.buy_attempt();
        // Without a Safe, what the purchase leaves must still pay for the deployment.
        if let (None, Some(recommendation)) = (safe_address, self.minimum_balance_recommendation) {
            cfg.keep = cfg.keep.max(recommendation.xdai);
        }
        let results_sender = results_sender.clone();
        tokio::spawn(async move {
            attempt
                .cancel
                .run_until_cancelled(runner::buy_wxhopr(
                    worker_params,
                    blokli_timeout,
                    cfg,
                    safe_address,
                    attempt.number,
                    results_sender,
                ))
                .await
        });
    }

    fn spawn_reclaim_buy_orders_runner(&self, attempt: Attempt, results_sender: &mpsc::Sender<Results>) {
        let worker_params = self.worker_params.clone();
        let blokli_timeout = self.config.blokli.request_timeout;
        let results_sender = results_sender.clone();
        tokio::spawn(async move {
            attempt
                .cancel
                .run_until_cancelled(runner::reclaim_buy_orders(
                    worker_params,
                    blokli_timeout,
                    attempt.number,
                    results_sender,
                ))
                .await
        });
    }
}

#[cfg(test)]
impl Purchase {
    /// As after an attempt that found the store empty.
    pub(super) fn settled(cancel: CancellationToken) -> Self {
        Self {
            watching: false,
            ..Self::new(cancel)
        }
    }

    pub(super) fn fly(&mut self) -> u64 {
        self.attempts += 1;
        self.state = State::InFlight {
            attempt: self.attempts,
            placed: None,
        };
        self.attempts
    }

    pub(super) fn running_attempt(&self) -> Option<u64> {
        match self.state {
            State::InFlight { attempt, .. } => Some(attempt),
            _ => None,
        }
    }

    pub(super) fn cooling_down(&self) -> bool {
        matches!(self.state, State::CoolingDown { .. })
    }

    pub(super) fn cancel_token(&self) -> CancellationToken {
        self.cancel.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worker_params;

    const COOLDOWN: Duration = Duration::from_secs(30 * 60);

    fn settled() -> Purchase {
        Purchase::settled(CancellationToken::new())
    }

    fn failure() -> Result<cowswap::BuyOutcome, runner::Error> {
        Err(worker_params::Error::PassFileMissing { dir: "identity".into() }.into())
    }

    fn order() -> cowswap::PlacedOrder {
        cowswap::PlacedOrder {
            sell: Default::default(),
            valid_to: 1_900_000_000,
        }
    }

    #[test]
    fn a_purchase_starts_at_the_line_and_only_where_one_may_run() {
        let now = Instant::now();
        let mut purchase = settled();

        assert!(purchase.start(false, true, COOLDOWN, now).is_none());
        assert!(purchase.start(true, false, COOLDOWN, now).is_none());

        let attempt = purchase.start(true, true, COOLDOWN, now).expect("starts at the line");
        assert!(!attempt.reclaim_only);
        assert!(purchase.start(true, true, COOLDOWN, now).is_none());
    }

    #[test]
    fn a_start_looks_at_once_at_what_an_earlier_run_may_have_stored() {
        let now = Instant::now();
        let mut purchase = Purchase::new(CancellationToken::new());

        let attempt = purchase.start(false, true, COOLDOWN, now).expect("first look");
        assert!(purchase.finished(attempt.number, &Ok(cowswap::BuyOutcome::NothingToSwap), false, now));
        assert!(purchase.start(false, true, COOLDOWN, now + LOOK_INTERVAL).is_none());
    }

    #[test]
    fn a_stored_order_is_looked_at_every_interval_until_the_store_is_empty() {
        let now = Instant::now();
        let mut purchase = settled();
        let attempt = purchase.start(true, true, COOLDOWN, now).expect("starts");
        assert!(purchase.finished(attempt.number, &Ok(cowswap::BuyOutcome::NothingToSwap), true, now));

        assert!(purchase.start(false, true, COOLDOWN, now + LOOK_INTERVAL / 2).is_none());
        let look = purchase
            .start(false, true, COOLDOWN, now + LOOK_INTERVAL)
            .expect("look");
        assert!(purchase.finished(look.number, &Ok(cowswap::BuyOutcome::NothingToSwap), false, now));
        assert!(purchase.start(false, true, COOLDOWN, now + LOOK_INTERVAL * 3).is_none());
    }

    #[test]
    fn a_stored_order_is_taken_back_where_no_purchase_may_run() {
        let now = Instant::now();
        let mut purchase = Purchase::new(CancellationToken::new());

        let attempt = purchase.start(true, false, COOLDOWN, now).expect("look");
        assert!(attempt.reclaim_only);
    }

    #[test]
    fn a_failed_attempt_cools_down_and_keeps_its_issue_until_one_succeeds() {
        let now = Instant::now();
        let mut purchase = settled();
        let attempt = purchase.start(true, true, COOLDOWN, now).expect("starts");

        assert!(purchase.finished(attempt.number, &failure(), true, now));
        assert!(purchase.issue().is_some());
        assert!(purchase.start(true, true, COOLDOWN, now + COOLDOWN / 2).is_none());

        let retry = purchase.start(false, true, COOLDOWN, now + COOLDOWN).expect("retries");
        assert!(purchase.issue().is_some());
        assert!(purchase.finished(retry.number, &Ok(cowswap::BuyOutcome::NothingToSwap), false, now));
        assert!(purchase.issue().is_none());
    }

    #[test]
    fn an_ended_cooldown_looks_again_at_once() {
        let now = Instant::now();
        let mut purchase = settled();
        let attempt = purchase.start(true, true, COOLDOWN, now).expect("starts");
        assert!(purchase.finished(attempt.number, &failure(), true, now));

        purchase.end_cooldown();
        assert!(purchase.start(false, true, COOLDOWN, now).is_some());
    }

    #[test]
    fn a_cancelled_attempt_decides_nothing_and_is_looked_for_at_once() {
        let now = Instant::now();
        let mut purchase = settled();
        let attempt = purchase.start(true, true, COOLDOWN, now).expect("starts");
        assert!(purchase.placed(attempt.number, order()));
        assert!(purchase.order_placed());

        assert!(purchase.cancel(CancellationToken::new()));
        assert!(attempt.cancel.is_cancelled());
        assert!(!purchase.order_placed());
        assert!(!purchase.placed(attempt.number, order()));
        assert!(!purchase.finished(attempt.number, &failure(), false, now));
        assert!(purchase.issue().is_none());

        let look = purchase.start(false, true, COOLDOWN, now).expect("look");
        assert!(look.number > attempt.number);
        assert!(!look.cancel.is_cancelled());
    }
}
