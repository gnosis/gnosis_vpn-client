use edgli::hopr_lib::api::types::internal::protocol::HoprPseudonym;

use crate::balance::{Balance, WxHOPR};

use super::HoprError;

/// The Curvy PIX pool that PIX deposits are paid from.
#[derive(Clone)]
pub struct PixPool {
    #[cfg(feature = "pix-curvy")]
    float: edgli::PixFloatHandle,
    #[cfg(feature = "pix-curvy")]
    hold: edgli::PixDepositHold,
    #[cfg(feature = "pix-curvy")]
    cancel: edgli::PixDepositCancel,
    #[cfg(feature = "pix-curvy")]
    reserve: edgli::SafeReserve,
    #[cfg(feature = "pix-curvy")]
    freeze: edgli::ChannelFreeze,
    // `pix-test` pays straight from the Safe, so it never has a pool to construct.
    #[cfg(not(feature = "pix-curvy"))]
    never: std::convert::Infallible,
}

impl PixPool {
    pub fn of(reactor: &edgli::ReactorHandle) -> Option<Self> {
        #[cfg(feature = "pix-curvy")]
        return reactor
            .pix_float
            .clone()
            .zip(reactor.pix_deposits.clone())
            .zip(reactor.pix_deposit_cancel.clone())
            .map(|((float, hold), cancel)| Self {
                float,
                hold,
                cancel,
                reserve: reactor.safe_reserve.clone(),
                freeze: reactor.channel_freeze.clone(),
            });
        #[cfg(not(feature = "pix-curvy"))]
        {
            let _ = reactor;
            None
        }
    }

    /// Deposits made while held reach the relayer only after the hold is lifted.
    pub fn hold_deposits(&self, held: bool) {
        #[cfg(feature = "pix-curvy")]
        if held {
            self.hold.hold();
        } else {
            self.hold.release();
        }
        #[cfg(not(feature = "pix-curvy"))]
        {
            let _ = held;
            match self.never {}
        }
    }

    /// While frozen no channel is opened, topped up or newly closed.
    pub fn freeze_channels(&self, frozen: bool) {
        #[cfg(feature = "pix-curvy")]
        self.freeze.set(frozen);
        #[cfg(not(feature = "pix-curvy"))]
        {
            let _ = frozen;
            match self.never {}
        }
    }

    /// Queued and retrying deposits of the session are dropped; an attempt already submitted still completes.
    pub fn cancel_session_deposits(&self, session: HoprPseudonym) {
        #[cfg(feature = "pix-curvy")]
        self.cancel.cancel_session(session);
        #[cfg(not(feature = "pix-curvy"))]
        {
            let _ = session;
            match self.never {}
        }
    }

    pub async fn balance(&self) -> Result<Balance<WxHOPR>, HoprError> {
        #[cfg(feature = "pix-curvy")]
        return self
            .float
            .available_balance()
            .await
            .map_err(|e| HoprError::PixPool(e.to_string()));
        #[cfg(not(feature = "pix-curvy"))]
        match self.never {}
    }

    pub async fn fund(&self, amount: Balance<WxHOPR>) -> Result<(), HoprError> {
        #[cfg(feature = "pix-curvy")]
        return self
            .float
            .fund(amount)
            .await
            .map_err(|e| HoprError::PixPool(e.to_string()));
        #[cfg(not(feature = "pix-curvy"))]
        {
            let _ = amount;
            match self.never {}
        }
    }

    /// Safe wxHOPR the next pool top-up keeps from the channels.
    pub fn reserved(&self) -> Balance<WxHOPR> {
        #[cfg(feature = "pix-curvy")]
        return self.reserve.get();
        #[cfg(not(feature = "pix-curvy"))]
        match self.never {}
    }
}
