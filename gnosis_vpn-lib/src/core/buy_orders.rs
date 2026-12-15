//! Placed wxHOPR orders whose xDAI may still sit in CoW's ETH-flow contract, kept across restarts.
//!
//! The file is the one record a purchase is recovered from: while it holds anything, the node is looked at.

use edgli::cowswap::PlacedOrder;
use serde::{Deserialize, Serialize};
use tokio::fs;
use tokio::io::AsyncWriteExt;

use std::path::Path;

const FILE: &str = "buy_orders.json";
/// A reclaim that keeps failing is most likely an order CoW already refunded.
const MAX_FAILED_RECLAIMS: u8 = 2;
/// The contract compares against block time, which may trail the local clock.
const EXPIRY_MARGIN_SECS: u64 = 30;

#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Stored {
    #[serde(default)]
    orders: Vec<StoredOrder>,
    /// An order may be on its way to the chain without being known here; its fill is looked for until then.
    #[serde(default)]
    placing_until: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct StoredOrder {
    /// xDAI sold, in wei.
    sell: String,
    valid_to: u32,
    #[serde(default)]
    failed_reclaims: u8,
}

impl StoredOrder {
    fn is(&self, order: &PlacedOrder) -> bool {
        self.valid_to == order.valid_to && self.sell == order.sell.to_string()
    }

    fn placed(&self) -> Option<PlacedOrder> {
        Some(PlacedOrder {
            sell: self.sell.parse().ok()?,
            valid_to: self.valid_to,
        })
    }
}

/// Written before the order is sent: a send cut short may still reach the chain.
pub(crate) async fn begin_placing(dir: &Path, until: u64) -> std::io::Result<()> {
    let mut stored = load(dir).await;
    stored.placing_until = Some(until);
    save(dir, &stored).await
}

/// The placement returned: what it placed, if anything, is known from here on.
pub(crate) async fn placed(dir: &Path, order: Option<&PlacedOrder>) -> std::io::Result<()> {
    let mut stored = load(dir).await;
    stored.placing_until = None;
    if let Some(order) = order
        && !stored.orders.iter().any(|known| known.is(order))
    {
        stored.orders.push(StoredOrder {
            sell: order.sell.to_string(),
            valid_to: order.valid_to,
            failed_reclaims: 0,
        });
    }
    save(dir, &stored).await
}

pub(crate) async fn remove(dir: &Path, order: &PlacedOrder) -> std::io::Result<()> {
    let mut stored = load(dir).await;
    let before = stored.orders.len();
    stored.orders.retain(|known| !known.is(order));
    if stored.orders.len() == before {
        return Ok(());
    }
    save(dir, &stored).await
}

/// Returns whether the order was given up on and dropped.
pub(crate) async fn note_failed_reclaim(dir: &Path, order: &PlacedOrder) -> std::io::Result<bool> {
    let mut stored = load(dir).await;
    let Some(known) = stored.orders.iter_mut().find(|known| known.is(order)) else {
        return Ok(false);
    };
    known.failed_reclaims = known.failed_reclaims.saturating_add(1);
    let given_up = known.failed_reclaims >= MAX_FAILED_RECLAIMS;
    if given_up {
        stored.orders.retain(|known| !known.is(order));
    }
    save(dir, &stored).await?;
    Ok(given_up)
}

/// The orders that can no longer fill, so their xDAI can be taken back.
pub(crate) async fn due(dir: &Path, unix_now: u64) -> Vec<PlacedOrder> {
    load(dir)
        .await
        .orders
        .iter()
        .filter(|known| unix_now > u64::from(known.valid_to) + EXPIRY_MARGIN_SECS)
        .filter_map(StoredOrder::placed)
        .collect()
}

/// Whether anything is left that a look at the node could finish.
pub(crate) async fn watching(dir: &Path, unix_now: u64) -> bool {
    let stored = load(dir).await;
    !stored.orders.is_empty() || stored.placing_until.is_some_and(|until| unix_now <= until)
}

async fn load(dir: &Path) -> Stored {
    let path = dir.join(FILE);
    let content = match fs::read_to_string(&path).await {
        Ok(content) => content,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Stored::default(),
        Err(error) => {
            tracing::error!(path = %path.display(), %error, "cannot read the stored wxHOPR orders");
            return Stored::default();
        }
    };
    match serde_json::from_str::<Stored>(&content) {
        Ok(mut stored) => {
            // An entry that cannot be reclaimed would keep the node looked at for ever.
            stored.orders.retain(|known| known.placed().is_some());
            stored
        }
        Err(error) => {
            tracing::error!(path = %path.display(), %error, %content, "cannot parse the stored wxHOPR orders");
            Stored::default()
        }
    }
}

/// Temp file plus rename, so a crash never leaves half a file behind.
async fn save(dir: &Path, stored: &Stored) -> std::io::Result<()> {
    let json = serde_json::to_string(stored).map_err(std::io::Error::other)?;
    let path = dir.join(FILE);
    let tmp = path.with_extension("json.tmp");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .await?;
    file.write_all(json.as_bytes()).await?;
    file.sync_all().await?;
    fs::rename(&tmp, &path).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn order(valid_to: u32) -> PlacedOrder {
        PlacedOrder {
            sell: "1500000000000000000".parse().expect("valid amount"),
            valid_to,
        }
    }

    #[tokio::test]
    async fn a_stored_order_is_read_back_until_it_is_removed() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (first, second) = (order(1_000), order(2_000));

        assert!(due(dir.path(), u64::MAX).await.is_empty());
        assert!(!watching(dir.path(), 0).await);
        placed(dir.path(), Some(&first)).await.expect("placed");
        placed(dir.path(), Some(&first)).await.expect("placed again");
        placed(dir.path(), Some(&second)).await.expect("placed");
        assert_eq!(due(dir.path(), u64::MAX).await, vec![first, second]);

        remove(dir.path(), &first).await.expect("remove");
        remove(dir.path(), &first).await.expect("remove again");
        assert_eq!(due(dir.path(), u64::MAX).await, vec![second]);
        assert!(watching(dir.path(), u64::MAX).await);

        remove(dir.path(), &second).await.expect("remove");
        assert!(!watching(dir.path(), 0).await);
    }

    #[tokio::test]
    async fn an_order_is_due_only_once_it_can_no_longer_fill() {
        let dir = tempfile::tempdir().expect("temp dir");
        placed(dir.path(), Some(&order(1_000))).await.expect("placed");

        assert!(due(dir.path(), 1_000 + EXPIRY_MARGIN_SECS).await.is_empty());
        assert_eq!(due(dir.path(), 1_001 + EXPIRY_MARGIN_SECS).await, vec![order(1_000)]);
    }

    #[tokio::test]
    async fn an_order_is_dropped_after_its_last_failed_reclaim() {
        let dir = tempfile::tempdir().expect("temp dir");
        let order = order(1_000);
        placed(dir.path(), Some(&order)).await.expect("placed");

        for _ in 1..MAX_FAILED_RECLAIMS {
            assert!(!note_failed_reclaim(dir.path(), &order).await.expect("note"));
        }
        assert_eq!(due(dir.path(), u64::MAX).await, vec![order]);
        assert!(note_failed_reclaim(dir.path(), &order).await.expect("note"));
        assert!(due(dir.path(), u64::MAX).await.is_empty());
        assert!(!note_failed_reclaim(dir.path(), &order).await.expect("note"));
    }

    #[tokio::test]
    async fn a_placement_cut_short_is_watched_until_its_order_could_no_longer_fill() {
        let dir = tempfile::tempdir().expect("temp dir");

        begin_placing(dir.path(), 500).await.expect("begin");
        assert!(watching(dir.path(), 500).await);
        assert!(!watching(dir.path(), 501).await);

        // A placement that returned leaves only what it placed.
        placed(dir.path(), None).await.expect("placed");
        assert!(!watching(dir.path(), 0).await);
    }

    #[tokio::test]
    async fn an_unreadable_file_counts_as_no_orders() {
        let dir = tempfile::tempdir().expect("temp dir");
        fs::write(dir.path().join(FILE), "not json").await.expect("write");

        assert!(due(dir.path(), u64::MAX).await.is_empty());
        assert!(!watching(dir.path(), 0).await);
    }
}
