//! The worker's WAN names via the WAN link's servers: the system resolver answers from the tunnel or a stub the killswitch blocks.

use hickory_resolver::Resolver;
use hickory_resolver::config::{LookupIpStrategy, NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

#[derive(Debug, Error)]
pub enum Error {
    #[error("root reported no WAN DNS servers")]
    NoServers,
    #[error("DNS lookup failed: {0}")]
    Lookup(#[from] hickory_resolver::net::NetError),
    #[error("resolving the host timed out")]
    Timeout,
}

/// The WAN link root reads for the worker.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WanLink {
    /// On macOS the worker binds its sockets to it, since the tunnel's routes take the routing table over.
    pub interface: Option<String>,
    pub servers: Vec<IpAddr>,
}

/// Shared by every lookup of one worker; root replaces the link when the WAN changes.
#[derive(Clone, Debug, Default)]
pub struct WanResolver {
    link: Arc<RwLock<WanLink>>,
}

impl WanResolver {
    pub fn new(link: WanLink) -> Self {
        Self {
            link: Arc::new(RwLock::new(link)),
        }
    }

    pub fn set_link(&self, link: WanLink) {
        *self.link.write().unwrap_or_else(|poisoned| poisoned.into_inner()) = link;
    }

    pub fn link(&self) -> WanLink {
        self.link
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn servers(&self) -> Vec<IpAddr> {
        self.link().servers
    }

    /// The host's IPv4 addresses, bounded by `timeout`.
    pub async fn ipv4(&self, host: &str, timeout: Duration) -> Result<Vec<Ipv4Addr>, Error> {
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            return Ok(vec![ip]);
        }
        let servers = self.servers();
        if servers.is_empty() {
            return Err(Error::NoServers);
        }
        // A fresh resolver per lookup: answers never outlive a server change, and lookups are rare.
        let name_servers = servers.into_iter().map(NameServerConfig::udp_and_tcp).collect();
        let mut builder = Resolver::builder_with_config(
            ResolverConfig::from_name_servers(name_servers),
            TokioRuntimeProvider::default(),
        );
        builder.options_mut().ip_strategy = LookupIpStrategy::Ipv4Only;
        let resolver = builder.build()?;
        let lookup = tokio::time::timeout(timeout, resolver.lookup_ip(host))
            .await
            .map_err(|_| Error::Timeout)??;
        let ipv4_addrs = lookup
            .iter()
            .filter_map(|ip| match ip {
                IpAddr::V4(ipv4) => Some(ipv4),
                IpAddr::V6(_) => None,
            })
            .collect();
        Ok(ipv4_addrs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TIMEOUT: Duration = Duration::from_secs(1);

    #[tokio::test]
    async fn without_servers_a_name_is_not_looked_up() {
        let resolver = WanResolver::default();
        let result = resolver.ipv4("blokli.example.com", TIMEOUT).await;
        assert!(matches!(result, Err(Error::NoServers)));
    }

    #[tokio::test]
    async fn an_address_literal_needs_no_server() -> anyhow::Result<()> {
        let resolver = WanResolver::default();
        let ips = resolver.ipv4("203.0.113.7", TIMEOUT).await?;
        assert_eq!(ips, vec![Ipv4Addr::new(203, 0, 113, 7)]);
        Ok(())
    }

    #[test]
    fn clones_share_the_link_root_sends_later() {
        let resolver = WanResolver::default();
        let held_by_core = resolver.clone();
        let link = WanLink {
            interface: Some("en0".to_string()),
            servers: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53))],
        };
        resolver.set_link(link.clone());
        assert_eq!(held_by_core.link(), link);
    }
}
