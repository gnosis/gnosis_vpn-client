//! The worker's WAN names via the WAN link's servers: the system resolver answers from the tunnel or a stub the killswitch blocks.

use hickory_resolver::Resolver;
use hickory_resolver::config::{LookupIpStrategy, NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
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

/// Shared by every lookup of one worker; root replaces the servers when the WAN link changes.
#[derive(Clone, Debug, Default)]
pub struct WanResolver {
    servers: Arc<RwLock<Vec<IpAddr>>>,
}

impl WanResolver {
    pub fn new(servers: Vec<IpAddr>) -> Self {
        Self {
            servers: Arc::new(RwLock::new(servers)),
        }
    }

    pub fn set_servers(&self, servers: Vec<IpAddr>) {
        tracing::info!(?servers, "WAN DNS servers");
        *self.servers.write().unwrap_or_else(|poisoned| poisoned.into_inner()) = servers;
    }

    pub fn servers(&self) -> Vec<IpAddr> {
        self.servers
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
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
    fn clones_share_the_servers_root_sends_later() {
        let resolver = WanResolver::default();
        let held_by_core = resolver.clone();
        resolver.set_servers(vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53))]);
        assert_eq!(held_by_core.servers(), vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53))]);
    }
}
