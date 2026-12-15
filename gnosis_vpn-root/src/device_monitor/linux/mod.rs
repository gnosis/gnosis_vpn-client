mod rtnetlink;

use std::io::Result;

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::NetworkEvent;

pub fn start(tx: mpsc::UnboundedSender<NetworkEvent>) -> Result<(CancellationToken, tokio::task::JoinHandle<()>)> {
    rtnetlink::start(tx)
}
