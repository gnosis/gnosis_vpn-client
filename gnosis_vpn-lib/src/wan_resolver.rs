//! The worker's WAN names via the WAN link's servers: the system resolver answers from the tunnel or a stub the killswitch blocks.

use hickory_resolver::Resolver;
use hickory_resolver::config::{LookupIpStrategy, NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::iocompat::AsyncIoTokioAsStd;
use hickory_resolver::net::runtime::{RuntimeProvider, TokioHandle, TokioRuntimeProvider, TokioTime};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;

/// Bounds a DNS-over-TCP connect; hickory's own default for its Tokio provider.
const DNS_TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Error)]
pub enum Error {
    #[error("root reported no WAN DNS servers")]
    NoServers,
    #[error("DNS lookup failed: {0}")]
    Lookup(#[from] hickory_resolver::net::NetError),
    #[error("resolving the host timed out")]
    Timeout,
    #[error("WAN interface {interface} not found: {source}")]
    Interface { interface: String, source: nix::Error },
}

/// The WAN link root reads for the worker.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WanLink {
    /// On macOS the worker binds its sockets to it, since the tunnel's routes take the routing table over.
    pub interface: Option<String>,
    pub servers: Vec<IpAddr>,
}

impl WanLink {
    /// The interface the worker's own sockets are bound to.
    #[cfg(target_os = "macos")]
    pub fn bound_interface(&self) -> Option<&str> {
        self.interface.as_deref()
    }

    /// The worker's mark already routes it via the WAN.
    #[cfg(target_os = "linux")]
    pub fn bound_interface(&self) -> Option<&str> {
        None
    }

    fn bound_index(&self) -> Result<Option<NonZeroU32>, Error> {
        let Some(interface) = self.bound_interface() else {
            return Ok(None);
        };
        let index = nix::net::if_::if_nametoindex(interface).map_err(|source| Error::Interface {
            interface: interface.to_string(),
            source,
        })?;
        Ok(NonZeroU32::new(index))
    }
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
        let link = self.link();
        if link.servers.is_empty() {
            return Err(Error::NoServers);
        }
        let provider = BoundRuntimeProvider {
            tokio: TokioRuntimeProvider::default(),
            interface: link.bound_index()?,
        };
        // A fresh resolver per lookup: answers never outlive a link change, and lookups are rare.
        let name_servers = link.servers.into_iter().map(NameServerConfig::udp_and_tcp).collect();
        let mut builder = Resolver::builder_with_config(ResolverConfig::from_name_servers(name_servers), provider);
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

/// Tokio's DNS runtime with every socket bound to the WAN interface, if any.
#[derive(Clone)]
struct BoundRuntimeProvider {
    tokio: TokioRuntimeProvider,
    interface: Option<NonZeroU32>,
}

fn bind_to(interface: Option<NonZeroU32>, socket: &socket2::SockRef<'_>, addr: SocketAddr) -> io::Result<()> {
    // Loopback never leaves the host, and binding it to another interface breaks it.
    if interface.is_none() || addr.ip().is_loopback() {
        return Ok(());
    }
    match addr {
        SocketAddr::V4(_) => socket.bind_device_by_index_v4(interface),
        SocketAddr::V6(_) => socket.bind_device_by_index_v6(interface),
    }
}

impl RuntimeProvider for BoundRuntimeProvider {
    type Handle = TokioHandle;
    type Timer = TokioTime;
    type Udp = tokio::net::UdpSocket;
    type Tcp = AsyncIoTokioAsStd<tokio::net::TcpStream>;

    fn create_handle(&self) -> Self::Handle {
        self.tokio.create_handle()
    }

    fn connect_tcp(
        &self,
        server_addr: SocketAddr,
        bind_addr: Option<SocketAddr>,
        timeout: Option<Duration>,
    ) -> Pin<Box<dyn Send + Future<Output = io::Result<Self::Tcp>>>> {
        let interface = self.interface;
        Box::pin(async move {
            let socket = match server_addr {
                SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4(),
                SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6(),
            }?;
            // Before connect: the route is picked when the connection opens.
            bind_to(interface, &socket2::SockRef::from(&socket), server_addr)?;
            if let Some(bind_addr) = bind_addr {
                socket.bind(bind_addr)?;
            }
            socket.set_nodelay(true)?;
            let wait_for = timeout.unwrap_or(DNS_TCP_CONNECT_TIMEOUT);
            let Ok(connected) = tokio::time::timeout(wait_for, socket.connect(server_addr)).await else {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "DNS TCP connect timed out"));
            };
            Ok(AsyncIoTokioAsStd(connected?))
        })
    }

    fn bind_udp(
        &self,
        local_addr: SocketAddr,
        server_addr: SocketAddr,
    ) -> Pin<Box<dyn Send + Future<Output = io::Result<Self::Udp>>>> {
        let interface = self.interface;
        Box::pin(async move {
            let socket = tokio::net::UdpSocket::bind(local_addr).await?;
            bind_to(interface, &socket2::SockRef::from(&socket), server_addr)?;
            Ok(socket)
        })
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
