//! Placed wxHOPR orders whose xDAI may still sit in CoW's ETH-flow contract, kept across restarts.
//!
//! The file is the one record a purchase is recovered from: while it holds anything, the node is looked at.

use edgli::cowswap::PlacedOrder;
use serde::{Deserialize, Serialize};
use tokio::fs;
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;

use std::path::Path;

const FILE: &str = "buy_orders.json";
/// A reclaim that keeps failing is most likely an order CoW already refunded.
const MAX_RECLAIMS: u8 = 2;
/// The contract compares against block time, which may trail the local clock.
const EXPIRY_MARGIN_SECS: u64 = 30;
/// A cancelled attempt's write outlives it and would otherwise interleave with the next attempt's.
static WRITING: Mutex<()> = Mutex::const_new(());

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
    /// Counted before a reclaim is sent, so a count that cannot be saved stops it.
    #[serde(default)]
    reclaims: u8,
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
    let _writing = WRITING.lock().await;
    let mut stored = load(dir).await?;
    stored.placing_until = Some(until);
    save(dir, &stored).await
}

/// The placement returned: what it placed, if anything, is known from here on.
pub(crate) async fn placed(dir: &Path, order: Option<&PlacedOrder>) -> std::io::Result<()> {
    let _writing = WRITING.lock().await;
    let mut stored = load(dir).await?;
    stored.placing_until = None;
    if let Some(order) = order
        && !stored.orders.iter().any(|known| known.is(order))
    {
        stored.orders.push(StoredOrder {
            sell: order.sell.to_string(),
            valid_to: order.valid_to,
            reclaims: 0,
        });
    }
    save(dir, &stored).await
}

pub(crate) async fn remove(dir: &Path, order: &PlacedOrder) -> std::io::Result<()> {
    let _writing = WRITING.lock().await;
    let mut stored = load(dir).await?;
    let before = stored.orders.len();
    stored.orders.retain(|known| !known.is(order));
    if stored.orders.len() == before {
        return Ok(());
    }
    save(dir, &stored).await
}

pub(crate) async fn count_reclaim(dir: &Path, order: &PlacedOrder) -> std::io::Result<()> {
    let _writing = WRITING.lock().await;
    let mut stored = load(dir).await?;
    let Some(known) = stored.orders.iter_mut().find(|known| known.is(order)) else {
        return Ok(());
    };
    known.reclaims = known.reclaims.saturating_add(1);
    save(dir, &stored).await
}

/// After a failed reclaim: returns whether that was the last one, which drops the order.
pub(crate) async fn give_up(dir: &Path, order: &PlacedOrder) -> std::io::Result<bool> {
    let _writing = WRITING.lock().await;
    let mut stored = load(dir).await?;
    let before = stored.orders.len();
    stored
        .orders
        .retain(|known| !(known.is(order) && known.reclaims >= MAX_RECLAIMS));
    if stored.orders.len() == before {
        return Ok(false);
    }
    save(dir, &stored).await?;
    Ok(true)
}

/// The orders that can no longer fill, so their xDAI can be taken back.
pub(crate) async fn due(dir: &Path, unix_now: u64) -> std::io::Result<Vec<PlacedOrder>> {
    Ok(load(dir)
        .await?
        .orders
        .iter()
        .filter(|known| unix_now > u64::from(known.valid_to) + EXPIRY_MARGIN_SECS)
        .filter_map(StoredOrder::placed)
        .collect())
}

/// Whether anything is left that a look at the node could finish.
pub(crate) async fn watching(dir: &Path, unix_now: u64) -> bool {
    match load(dir).await {
        Ok(stored) => !stored.orders.is_empty() || stored.placing_until.is_some_and(|until| unix_now <= until),
        Err(error) => {
            tracing::error!(%error, "cannot read the stored wxHOPR orders - nothing is sold until they are readable");
            true
        }
    }
}

/// Only a missing file is an empty store: an unreadable one may hold orders, and a save would replace it.
async fn load(dir: &Path) -> std::io::Result<Stored> {
    let content = match fs::read_to_string(dir.join(FILE)).await {
        Ok(content) => content,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Stored::default()),
        Err(error) => return Err(error),
    };
    let stored: Stored = serde_json::from_str(&content).map_err(std::io::Error::other)?;
    if stored.orders.iter().any(|known| known.placed().is_none()) {
        return Err(std::io::Error::other("a stored order has no readable amount"));
    }
    Ok(stored)
}

/// Temp file plus rename, so a crash never leaves half a file behind; the directory sync makes the rename last.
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
    fs::rename(&tmp, &path).await?;
    fs::File::open(dir).await?.sync_all().await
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

        assert!(due(dir.path(), u64::MAX).await.expect("readable").is_empty());
        assert!(!watching(dir.path(), 0).await);
        placed(dir.path(), Some(&first)).await.expect("placed");
        placed(dir.path(), Some(&first)).await.expect("placed again");
        placed(dir.path(), Some(&second)).await.expect("placed");
        assert_eq!(due(dir.path(), u64::MAX).await.expect("readable"), vec![first, second]);

        remove(dir.path(), &first).await.expect("remove");
        remove(dir.path(), &first).await.expect("remove again");
        assert_eq!(due(dir.path(), u64::MAX).await.expect("readable"), vec![second]);
        assert!(watching(dir.path(), u64::MAX).await);

        remove(dir.path(), &second).await.expect("remove");
        assert!(!watching(dir.path(), 0).await);
    }

    #[tokio::test]
    async fn an_order_is_due_only_once_it_can_no_longer_fill() {
        let dir = tempfile::tempdir().expect("temp dir");
        placed(dir.path(), Some(&order(1_000))).await.expect("placed");

        assert!(
            due(dir.path(), 1_000 + EXPIRY_MARGIN_SECS)
                .await
                .expect("readable")
                .is_empty()
        );
        assert_eq!(
            due(dir.path(), 1_001 + EXPIRY_MARGIN_SECS).await.expect("readable"),
            vec![order(1_000)]
        );
    }

    #[tokio::test]
    async fn an_order_is_dropped_after_its_last_failed_reclaim() {
        let dir = tempfile::tempdir().expect("temp dir");
        let order = order(1_000);
        placed(dir.path(), Some(&order)).await.expect("placed");

        for _ in 1..MAX_RECLAIMS {
            count_reclaim(dir.path(), &order).await.expect("count");
            assert!(!give_up(dir.path(), &order).await.expect("kept"));
        }
        assert_eq!(due(dir.path(), u64::MAX).await.expect("readable"), vec![order]);
        count_reclaim(dir.path(), &order).await.expect("count");
        assert!(give_up(dir.path(), &order).await.expect("dropped"));
        assert!(due(dir.path(), u64::MAX).await.expect("readable").is_empty());
        assert!(!give_up(dir.path(), &order).await.expect("gone"));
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
    async fn an_unreadable_file_is_kept_and_stops_every_write() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE);
        fs::write(&path, "not json").await.expect("write");

        assert!(due(dir.path(), u64::MAX).await.is_err());
        assert!(watching(dir.path(), 0).await);
        assert!(begin_placing(dir.path(), 500).await.is_err());
        assert!(placed(dir.path(), Some(&order(1_000))).await.is_err());
        assert_eq!(fs::read_to_string(&path).await.expect("read"), "not json");
    }
}
