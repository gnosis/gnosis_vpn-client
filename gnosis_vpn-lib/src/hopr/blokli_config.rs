use edgli::BlockchainConnectorConfig;
use serde::{Deserialize, Serialize};

use std::time::Duration;

/// Timeout for a single Blokli request.
///
/// Wider than the connector's own default because this client runs on consumer links, where
/// the TLS handshake alone can take several round trips before the request goes out.
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// The connector's 30 s default regularly cuts off a prod graph sync, which then restarts from scratch.
const DEFAULT_CONNECTION_SYNC_TIMEOUT: Duration = Duration::from_secs(120);

/// Only looked up while DNS is still open, so a slow answer is a broken resolver.
const DEFAULT_RESOLVE_TIMEOUT: Duration = Duration::from_secs(3);

/// Default tolerance for sync, in percentage of the total expected account and channel updates.
const DEFAULT_SYNC_TOLERANCE: usize = 100;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BlokliConfig {
    pub connection_sync_timeout: Duration,
    pub sync_tolerance: usize,
    /// Bound on one request to Blokli, applied to the [`edgli::BlokliEndpoint`] rather than to
    /// [`BlockchainConnectorConfig`] - see the `From` impl below.
    pub request_timeout: Duration,
    /// Bound on the worker's lookups of the Blokli host, at startup and before the first killswitch arm.
    pub resolve_timeout: Duration,
}

impl From<BlokliConfig> for BlockchainConnectorConfig {
    fn from(config: BlokliConfig) -> Self {
        let defaults = BlockchainConnectorConfig::default();
        // `request_timeout` is deliberately absent: the connector receives an already-built
        // Blokli client, so the timeout belongs to the endpoint that builds it.
        BlockchainConnectorConfig {
            connection_sync_timeout: config.connection_sync_timeout,
            sync_tolerance: config.sync_tolerance,
            tx_timeout_multiplier: defaults.tx_timeout_multiplier,
            tx_timeout_floor: defaults.tx_timeout_floor,
            nonce_gap_tolerance: defaults.nonce_gap_tolerance,
        }
    }
}

impl Default for BlokliConfig {
    fn default() -> Self {
        Self {
            connection_sync_timeout: DEFAULT_CONNECTION_SYNC_TIMEOUT,
            sync_tolerance: DEFAULT_SYNC_TOLERANCE,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            resolve_timeout: DEFAULT_RESOLVE_TIMEOUT,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_request_timeout_is_ten_seconds() {
        assert_eq!(BlokliConfig::default().request_timeout, Duration::from_secs(10));
    }

    #[test]
    fn default_connection_sync_timeout_is_two_minutes() {
        assert_eq!(
            BlokliConfig::default().connection_sync_timeout,
            Duration::from_secs(120)
        );
    }

    #[test]
    fn default_connection_sync_timeout_is_wider_than_the_connector_default() {
        let connector_default = BlockchainConnectorConfig::default().connection_sync_timeout;
        assert!(BlokliConfig::default().connection_sync_timeout > connector_default);
    }

    /// The connector's own default is deliberately tighter than ours; if upstream ever
    /// widens it to match, this override can go away.
    #[test]
    fn default_request_timeout_is_wider_than_the_connector_default() {
        assert!(BlokliConfig::default().request_timeout > edgli::DEFAULT_REQUEST_TIMEOUT);
    }
}
