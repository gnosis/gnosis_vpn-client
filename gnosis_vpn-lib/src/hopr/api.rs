use bytesize::ByteSize;
use edgli::multiaddr;
use edgli::{BlockchainConnectorConfig, BlokliEndpoint, EdgeNodeApi, EdgliInitState};
use edgli::{
    Edgli,
    hopr_lib::{
        HopRouting, HoprSessionClientConfig,
        api::{
            chain::{AccountSelector, ChainKeyOperations, ChainPathResolver, ChainReadAccountOperations, ChainValues},
            graph::NetworkGraphView,
            node::{HasChainApi, PacketTransport},
            types::{
                crypto::prelude::OffchainPublicKey,
                internal::{NodeId, channels::ChannelStatus, path::ValidatedPath},
                primitive::prelude::{Address, HoprBalance},
            },
        },
        errors::HoprLibError,
        exports::{
            network::types::types::{IpOrHost, IpProtocol, SealedHost},
            transport::{
                PACKET_PAYLOAD_SIZE, SESSION_MTU, SURB_SIZE, SessionTarget,
                path::{HoprGraphPathSelector, PathSelector},
            },
        },
    },
};
use futures_util::StreamExt;
use hopr_utils_session::{
    HopSessionFactory, ListenerId, ListenerJoinHandles, SessionFactory, SessionTargetSpec, create_tcp_client_binding,
    create_udp_client_binding,
};
use tracing::instrument;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime},
};

use crate::peer::Peer;
use crate::route_health::RouteWalk;
use crate::{
    balance::{self, Balances},
    hopr::{
        HoprError,
        pix_chunks::PixChunks,
        types::{SessionClientMetadata, SplicedWgSession},
    },
    info::Info,
    wire,
};

/// Bounded, since a resolver behind the armed killswitch never answers.
const PEER_HOST_RESOLVE_TIMEOUT: Duration = Duration::from_secs(3);

/// The packet payload size hopr-strategy converts a data capacity with.
struct PacketPayload;

impl PacketTransport for PacketPayload {
    fn packet_payload_size() -> usize {
        PACKET_PAYLOAD_SIZE
    }
}

pub struct Hopr {
    edgli: Arc<edgli::Edgli>,
    open_listeners: Arc<ListenerJoinHandles>,
    pix_chunks: PixChunks,
    pix_chunk_bytes: u64,
    relayer: RelayerSidecar,
    /// The last addresses each announced hostname resolved to, kept for when a lookup fails.
    peer_hosts: tokio::sync::Mutex<HashMap<String, Vec<Ipv4Addr>>>,
}

/// Carries the Curvy relayer's traffic through an exit, so a payment never rides the session it pays for.
struct RelayerSidecar {
    /// Fixed, so the PIX pool's HTTP client, built once, reaches every side-car.
    via: SocketAddr,
    /// `host:port` of the relayer, known once the PIX reactor runs with one.
    target: std::sync::OnceLock<String>,
    /// Number of the open side-car, so a late close cannot hit its successor.
    current: tokio::sync::Mutex<u64>,
}

/// An open relayer side-car; close it with [`Hopr::close_relayer_sidecar`].
#[derive(Clone, Debug)]
pub struct RelayerSidecarHandle {
    pub number: u64,
    pub session: SessionClientMetadata,
}

impl Hopr {
    #[instrument(skip_all, level = "debug", err)]
    pub async fn new(
        cfg: edgli::hopr_lib::config::HoprLibConfig,
        keys: edgli::hopr_lib::HoprKeys,
        blokli_endpoint: BlokliEndpoint,
        blokli_config: BlockchainConnectorConfig,
        probe_local_addresses: bool,
        ticket_store_file: PathBuf,
        init_visitor: impl Fn(EdgliInitState) + Send + 'static,
    ) -> Result<Self, HoprError> {
        tracing::debug!("running hopr edge node");
        let edge_node = Edgli::new(
            cfg,
            keys,
            blokli_endpoint,
            Some(blokli_config),
            probe_local_addresses,
            Some(ticket_store_file),
            init_visitor,
        )
        .await
        .map_err(HoprError::Start)?;

        tracing::debug!("hopr edge node finished setup");
        let pix_params = edge_node
            .pix_ssa_quota()
            .map_err(|e| HoprError::Construction(format!("invalid PIX dimensions: {e}")))?;
        let pix_chunks = PixChunks::listen(edge_node.as_hopr().as_ref());
        let relayer_via = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .and_then(|listener| listener.local_addr())
            .map_err(|e| HoprError::Construction(format!("no local port for the relayer side-car: {e}")))?;
        Ok(Self {
            edgli: Arc::new(edge_node),
            open_listeners: Default::default(),
            pix_chunks,
            pix_chunk_bytes: edgli::strategy::quota_per_ssa(&pix_params),
            relayer: RelayerSidecar {
                via: relayer_via,
                target: Default::default(),
                current: Default::default(),
            },
            peer_hosts: Default::default(),
        })
    }

    pub fn pix_chunks(&self) -> &PixChunks {
        &self.pix_chunks
    }

    /// What one deposit buys; exits ask for chunks of this size.
    pub fn pix_chunk_bytes(&self) -> u64 {
        self.pix_chunk_bytes
    }

    /// `cfg` with PIX applied. Callers opt in per session kind — see `options::PixOptions`.
    pub(crate) fn pix_aware_session_cfg(
        &self,
        cfg: HoprSessionClientConfig,
    ) -> Result<HoprSessionClientConfig, HoprError> {
        self.edgli
            .with_pix(cfg)
            .map_err(|e| HoprError::Strategy(format!("failed to apply PIX to session config: {e}")))
    }

    // --- session management ---

    /// Open a local port and return the configuration
    #[tracing::instrument(skip(self), level = "debug", ret, err)]
    pub async fn open_session(
        &self,
        destination: Address,
        target: SessionTarget,
        session_pool: Option<usize>,
        max_client_sessions: Option<usize>,
        cfg: HoprSessionClientConfig,
    ) -> Result<SessionClientMetadata, HoprError> {
        let bind_host: SocketAddr = std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into();
        self.open_session_at(bind_host, destination, target, session_pool, max_client_sessions, cfg)
            .await
    }

    /// Opens the relayer side-car through `destination`, replacing any earlier one; `None` when this build pays without a relayer.
    #[tracing::instrument(skip(self, cfg), level = "debug", err)]
    pub async fn open_relayer_sidecar(
        &self,
        destination: Address,
        cfg: HoprSessionClientConfig,
    ) -> Result<Option<RelayerSidecarHandle>, HoprError> {
        if !cfg!(feature = "pix-curvy") {
            return Ok(None);
        }
        let target = self
            .relayer
            .target
            .get()
            .ok_or_else(|| HoprError::Construction("the PIX reactor has not named its relayer yet".into()))?;
        let host: IpOrHost = target
            .parse()
            .map_err(|e| HoprError::Construction(format!("relayer target {target}: {e}")))?;
        let mut current = self.relayer.current.lock().await;
        // A failed attempt leaves its side-car open; the fixed address must be free again.
        if let Err(error) = self.close_session(self.relayer.via, IpProtocol::TCP).await {
            tracing::debug!(%error, "no earlier relayer side-car to close");
        }
        // Pre-opening one session makes an exit that refuses the relayer fail the attempt here.
        let session = self
            .open_session_at(
                self.relayer.via,
                destination,
                SessionTarget::TcpStream(SealedHost::Plain(host)),
                Some(1),
                None,
                cfg,
            )
            .await?;
        *current += 1;
        tracing::info!(number = *current, %destination, via = %self.relayer.via, "relayer side-car open");
        Ok(Some(RelayerSidecarHandle {
            number: *current,
            session,
        }))
    }

    /// Closes the side-car, unless a newer one has replaced it.
    pub async fn close_relayer_sidecar(&self, sidecar: &RelayerSidecarHandle) {
        let current = self.relayer.current.lock().await;
        if *current != sidecar.number {
            return;
        }
        match self
            .close_session(sidecar.session.bound_host, sidecar.session.protocol)
            .await
        {
            Ok(()) => tracing::info!(number = sidecar.number, "relayer side-car closed"),
            Err(error) => tracing::debug!(%error, number = sidecar.number, "relayer side-car was already closed"),
        }
    }

    async fn open_session_at(
        &self,
        bind_host: SocketAddr,
        destination: Address,
        target: SessionTarget,
        session_pool: Option<usize>,
        max_client_sessions: Option<usize>,
        cfg: HoprSessionClientConfig,
    ) -> Result<SessionClientMetadata, HoprError> {
        tracing::debug!("open hopr session");

        let protocol = match target {
            SessionTarget::TcpStream(_) => IpProtocol::TCP,
            SessionTarget::UdpStream(_) => IpProtocol::UDP,
            SessionTarget::ExitNode(_) => {
                return Err(HoprError::Construction(
                    "cannot open session for exit node target".into(),
                ));
            }
        };

        let session_target_spec = match target {
            SessionTarget::TcpStream(addr) => match addr {
                edgli::hopr_lib::exports::transport::session::SealedHost::Plain(ip_or_host) => {
                    SessionTargetSpec::Plain(ip_or_host.to_string())
                }
                edgli::hopr_lib::exports::transport::session::SealedHost::Sealed(items) => {
                    SessionTargetSpec::Sealed(items.into())
                }
            },
            SessionTarget::UdpStream(addr) => match addr {
                edgli::hopr_lib::exports::transport::session::SealedHost::Plain(ip_or_host) => {
                    SessionTargetSpec::Plain(ip_or_host.to_string())
                }
                edgli::hopr_lib::exports::transport::session::SealedHost::Sealed(items) => {
                    SessionTargetSpec::Sealed(items.into())
                }
            },
            SessionTarget::ExitNode(_) => {
                return Err(HoprError::Construction(
                    "cannot open session for exit node target".into(),
                ));
            }
        };

        let open_listeners = self.open_listeners.clone();

        let port_range = std::env::var("GNOSISVPN_CLIENT_SESSION_PORT_RANGE").ok();
        tracing::debug!(
            "binding {protocol} session listening socket to {bind_host} (port range limitations: {port_range:?})"
        );

        let (bound_host, udp_session_id, max_clients) = match protocol {
            IpProtocol::TCP => create_tcp_client_binding(
                bind_host,
                port_range,
                HopSessionFactory::new(self.edgli.as_hopr()),
                open_listeners.clone(),
                destination,
                session_target_spec.clone(),
                cfg.clone(),
                session_pool,
                max_client_sessions,
            )
            .await
            .map_err(|e| HoprError::Construction(format!("failed to create TCP client binding: {e}")))?,
            IpProtocol::UDP => create_udp_client_binding(
                bind_host,
                port_range,
                HopSessionFactory::new(self.edgli.as_hopr()),
                open_listeners.clone(),
                destination,
                session_target_spec.clone(),
                cfg.clone(),
            )
            .await
            .map_err(|e| HoprError::Construction(format!("failed to create UDP client binding: {e}")))?,
        };

        let max_surb_upstream = cfg.surb_management.as_ref().map(|v| {
            human_bandwidth::parse_bandwidth(format!("{} bps", v.max_surbs_per_sec * SURB_SIZE as u64 * 8).as_ref())
                .expect("config value extract that cannot fail")
        });

        let response_buffer: Option<bytesize::ByteSize> = cfg
            .surb_management
            .as_ref()
            .map(|v| ByteSize::b(v.target_surb_buffer_size * SESSION_MTU as u64));

        Ok(SessionClientMetadata {
            protocol,
            bound_host,
            target: session_target_spec.to_string(),
            destination,
            forward_path: cfg.forward_path,
            return_path: cfg.return_path,
            hopr_mtu: SESSION_MTU,
            surb_len: SURB_SIZE,
            active_clients: udp_session_id.into_iter().map(|s| s.to_string()).collect(),
            max_client_sessions: max_clients,
            max_surb_upstream,
            response_buffer,
            session_pool,
        })
    }

    /// Open a raw HOPR session for the spliced WireGuard data plane.
    ///
    /// Bypasses the local UDP listener bridge that [`Self::open_session`] sets up:
    /// the returned session is consumed in-process by the NepTUN pump, so no
    /// loopback socket is bound and no listener is registered. The metadata mirrors
    /// what `open_session` reports, with a placeholder `bound_host`.
    #[tracing::instrument(skip(self, cfg), level = "debug", err)]
    pub async fn open_wg_session(
        &self,
        destination: Address,
        target: SessionTarget,
        cfg: HoprSessionClientConfig,
    ) -> Result<SplicedWgSession, HoprError> {
        tracing::debug!("open spliced hopr wg session");
        let target_spec = match &target {
            SessionTarget::UdpStream(addr) => match addr {
                edgli::hopr_lib::exports::transport::session::SealedHost::Plain(ip_or_host) => {
                    SessionTargetSpec::Plain(ip_or_host.to_string())
                }
                edgli::hopr_lib::exports::transport::session::SealedHost::Sealed(items) => {
                    SessionTargetSpec::Sealed(items.clone().into())
                }
            },
            _ => {
                return Err(HoprError::Construction(
                    "spliced wg session requires a UdpStream target".into(),
                ));
            }
        };

        let factory = HopSessionFactory::new(self.edgli.as_hopr());
        let (session, configurator) = factory
            .create_session(destination, target, cfg.clone())
            .await
            .map_err(|e| HoprError::Construction(format!("failed to create spliced wg session: {e}")))?;

        let max_surb_upstream = cfg.surb_management.as_ref().map(|v| {
            human_bandwidth::parse_bandwidth(format!("{} bps", v.max_surbs_per_sec * SURB_SIZE as u64 * 8).as_ref())
                .expect("config value extract that cannot fail")
        });
        let response_buffer: Option<bytesize::ByteSize> = cfg
            .surb_management
            .as_ref()
            .map(|v| ByteSize::b(v.target_surb_buffer_size * SESSION_MTU as u64));

        // No socket is bound for a spliced session; the placeholder keeps the
        // metadata shape identical for status reporting.
        let bound_host: SocketAddr = std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into();

        let metadata = SessionClientMetadata {
            protocol: IpProtocol::UDP,
            bound_host,
            target: target_spec.to_string(),
            destination,
            forward_path: cfg.forward_path,
            return_path: cfg.return_path,
            hopr_mtu: SESSION_MTU,
            surb_len: SURB_SIZE,
            active_clients: vec![session.id().to_string()],
            max_client_sessions: 1,
            max_surb_upstream,
            response_buffer,
            session_pool: None,
        };

        Ok(SplicedWgSession {
            session,
            configurator,
            metadata,
        })
    }

    #[tracing::instrument(skip(self), level = "debug", ret, err)]
    pub async fn close_session(
        &self,
        bound_session: SocketAddr,
        protocol: IpProtocol,
    ) -> std::result::Result<(), HoprError> {
        tracing::debug!("close hopr session");
        let unspecified: std::net::SocketAddr = std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 0).into();

        // Find all listeners with protocol, listening IP and optionally port number (if > 0)
        let to_remove = self
            .open_listeners
            .as_ref()
            .0
            .iter()
            .filter_map(|record| {
                let ListenerId(proto, addr) = record.key();
                if protocol == *proto && (addr == &bound_session || addr == &unspecified) {
                    Some(ListenerId(*proto, *addr))
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();

        if to_remove.is_empty() {
            return Err(HoprError::SessionNotFound);
        }

        for bound_addr in to_remove {
            let entry = self
                .open_listeners
                .as_ref()
                .0
                .remove(&bound_addr)
                .ok_or(HoprError::SessionNotFound)?;

            entry.1.abort_handle.abort();
        }

        Ok(())
    }

    #[tracing::instrument(skip(self), level = "debug", ret)]
    pub fn info(&self) -> Info {
        tracing::debug!("query hopr info");
        Info {
            node_address: self.edgli.me_onchain(),
            node_peer_id: self.edgli.me_peer_id().to_string(),
            safe_address: self.edgli.safe_address(),
        }
    }

    #[tracing::instrument(skip(self), level = "debug", ret, err)]
    pub async fn balances(&self) -> Result<Balances, HoprError> {
        tracing::debug!("query hopr balances");
        let node_balances = self.edgli.balances().await.map_err(HoprError::HoprLib)?;
        let channels_out = self
            .edgli
            .my_outgoing_channels()
            .await
            .map_err(HoprError::HoprLib)?
            .into_iter()
            .filter_map(|ch| {
                if matches!(ch.status, ChannelStatus::Open) || matches!(ch.status, ChannelStatus::PendingToClose(_)) {
                    Some((ch.destination, ch.balance))
                } else {
                    None
                }
            })
            .collect();
        Ok(Balances {
            node_xdai: node_balances.node_xdai,
            safe_wxhopr: node_balances.safe_wxhopr,
            channels_out,
            pix_pool_wxhopr: None,
            pix_reserved: None,
        })
    }

    /// wxHOPR on the node wallet, which belongs in the Safe.
    #[tracing::instrument(skip(self), level = "debug", ret, err)]
    pub async fn node_wxhopr(&self) -> Result<HoprBalance, HoprError> {
        let node_balances = self.edgli.balances().await.map_err(HoprError::HoprLib)?;
        Ok(node_balances.node_wxhopr)
    }

    #[tracing::instrument(skip(self), level = "debug")]
    pub fn status(&self) -> edgli::hopr_lib::api::node::HoprState {
        tracing::trace!("query hopr status");
        self.edgli.status()
    }

    /// Tracks the `gvpn:exit` registry off this node's chain connector, seeded from
    /// [`edgli::list_exit_nodes`].
    #[tracing::instrument(skip_all, level = "debug", err)]
    pub fn watch_exit_nodes(&self, initial: Vec<edgli::ExitNodeInfo>) -> Result<edgli::ExitNodeRegistry, HoprError> {
        self.edgli
            .watch_exit_nodes(initial)
            .map_err(|e| HoprError::ExitNodeWatch(e.to_string()))
    }

    /// Live ticket price and winning probability off this node's chain connector.
    #[tracing::instrument(skip_all, level = "debug", err)]
    pub async fn watch_ticket_params(&self) -> Result<edgli::TicketParamsWatcher, HoprError> {
        self.edgli
            .watch_ticket_params()
            .await
            .map_err(HoprError::TicketParamsWatch)
    }

    #[tracing::instrument(skip(self), level = "debug")]
    pub async fn start_telemetry_reactor(
        &self,
        sizing: edgli::strategy::IncentiveConfiguration,
        pix: edgli::strategy::PixEntryConfig,
    ) -> Result<edgli::ReactorHandle, HoprError> {
        let mut cfg = edgli::strategy::default_strategy_cfg(&sizing)
            .map_err(|e| HoprError::TelemetryReactorStart(e.to_string()))?;
        match cfg.strategies.first_mut() {
            Some(edgli::strategy::EdgeStrategyKind::ChannelLifecycle(lc)) => {
                lc.selector = edgli::strategy::SelectorProfile::LowLatency;
            }
            // Non-exhaustive enum; `default_strategy_cfg` only ever emits `ChannelLifecycle` first, so unreached today.
            Some(_) => {}
            None => tracing::warn!("default_strategy_cfg returned no strategies; LowLatency selector not applied"),
        }
        // `default_strategy_cfg` never emits `Pix` on its own; PIX always runs, so add it explicitly.
        // Drop any pre-existing entry first so a future upstream default can't register it twice.
        cfg.strategies
            .retain(|s| !matches!(s, edgli::strategy::EdgeStrategyKind::Pix(_)));
        #[cfg(feature = "pix-curvy")]
        let pix = self.route_relayer_through_sidecar(pix)?;
        // Boxed upstream (edge-client #186): the variant grew with the Curvy pool's config.
        cfg.strategies
            .push(edgli::strategy::EdgeStrategyKind::Pix(Box::new(pix)));
        self.edgli
            .run_reactor_from_cfg(cfg)
            .map_err(|e| HoprError::TelemetryReactorStart(e.to_string()))
    }

    /// Points the pool's relayer calls at the side-car address and remembers the relayer to open side-cars to.
    #[cfg(feature = "pix-curvy")]
    fn route_relayer_through_sidecar(
        &self,
        mut pix: edgli::strategy::PixEntryConfig,
    ) -> Result<edgli::strategy::PixEntryConfig, HoprError> {
        let edgli::strategy::PixCurvySubmission::Relayer(url) = &pix.pool.submission else {
            return Ok(pix);
        };
        let host = url
            .host_str()
            .ok_or_else(|| HoprError::TelemetryReactorStart(format!("relayer URL {url} has no host")))?;
        let port = url
            .port_or_known_default()
            .ok_or_else(|| HoprError::TelemetryReactorStart(format!("relayer URL {url} has no port")))?;
        let _ = self.relayer.target.set(format!("{host}:{port}"));
        pix.pool.relayer_via = Some(self.relayer.via);
        Ok(pix)
    }

    #[tracing::instrument(skip(self), level = "debug", ret)]
    pub async fn announced_peers(&self) -> Result<HashMap<Address, Peer>, HoprError> {
        tracing::debug!("query hopr announced peers");
        let selector = AccountSelector::default().with_public_only(true);
        let mut stream = self
            .edgli
            .chain_api()
            .stream_accounts(selector)
            .map_err(|e| HoprError::HoprLib(HoprLibError::GeneralError(e.to_string())))?;

        let mut announced = Vec::new();
        while let Some(entry) = stream.next().await {
            announced.push((entry.chain_addr, entry.get_multiaddrs().to_vec()));
        }
        let hosts = announced
            .iter()
            .flat_map(|(_, multiaddrs)| extract_dns_hosts(multiaddrs))
            .collect();
        let resolved = self.resolve_peer_hosts(hosts).await;

        let mut peers = HashMap::new();
        for (chain_addr, multiaddrs) in announced {
            let ipv4_addrs = peer_ipv4_addrs(&multiaddrs, &resolved);
            if !ipv4_addrs.is_empty() {
                peers.insert(chain_addr, Peer::new(chain_addr, ipv4_addrs));
            }
        }
        tracing::debug!(
            peers = %peers.iter()
                .map(|(addr, p)| format!("{addr}:{:?}", p.ipv4_addrs))
                .collect::<Vec<_>>()
                .join(" "),
            "announced peers"
        );
        Ok(peers)
    }

    /// Resolves announced hostnames through the system resolver, all at once.
    ///
    /// A failed lookup keeps the host's last known addresses, since DNS may be out of reach
    /// while the killswitch is armed; hosts no longer announced are forgotten.
    async fn resolve_peer_hosts(&self, hosts: BTreeSet<String>) -> HashMap<String, Vec<Ipv4Addr>> {
        let lookups = hosts.into_iter().map(|host| async move {
            let res = tokio::time::timeout(PEER_HOST_RESOLVE_TIMEOUT, lookup_ipv4(&host)).await;
            (host, res)
        });
        let results = futures_util::future::join_all(lookups).await;

        let lookups = results
            .into_iter()
            .map(|(host, res)| {
                let ips = match res {
                    Ok(Ok(ips)) => Some(ips),
                    Ok(Err(error)) => {
                        tracing::warn!(%host, %error, "announced peer host not resolvable");
                        None
                    }
                    Err(_) => {
                        tracing::warn!(%host, "resolving announced peer host timed out");
                        None
                    }
                };
                (host, ips)
            })
            .collect();

        let mut known = self.peer_hosts.lock().await;
        *known = settle_peer_hosts(&known, lookups);
        known.clone()
    }

    /// Sets edgli's probing pace and biases loopbacks towards `exits`; no exits clears the focus.
    pub fn apply_probing(&self, level: gnosis_vpn_ipc::ProbingLevel, exits: &[Address]) {
        let dial = match level {
            gnosis_vpn_ipc::ProbingLevel::Off => None,
            gnosis_vpn_ipc::ProbingLevel::Low => Some(edgli::Dial::LOW),
            gnosis_vpn_ipc::ProbingLevel::Medium => Some(edgli::Dial::MEDIUM),
            gnosis_vpn_ipc::ProbingLevel::High => Some(edgli::Dial::HIGH),
            gnosis_vpn_ipc::ProbingLevel::Ultra => Some(edgli::Dial::ULTRA),
        };
        self.edgli.set_probing_dial(dial);
        if exits.is_empty() {
            self.edgli.clear_probing_focus();
            return;
        }
        let chain_api = self.edgli.chain_api();
        // An unannounced exit has no packet key; the next sync retries it.
        let keys: Vec<OffchainPublicKey> = exits
            .iter()
            .filter_map(|exit| match chain_api.chain_key_to_packet_key(exit) {
                Ok(Some(key)) => Some(key),
                Ok(None) => {
                    tracing::debug!(%exit, "probing focus skips exit without packet key");
                    None
                }
                Err(error) => {
                    tracing::debug!(%exit, %error, "probing focus cannot resolve exit");
                    None
                }
            })
            .collect();
        self.edgli.set_probing_focus(keys);
    }

    /// Walks the graph for `dest` with the path planner's own selector; blocks, so run it on a blocking thread.
    #[tracing::instrument(skip(self), level = "debug", ret, err)]
    pub fn walk_route(&self, dest: Address, routing: HopRouting) -> Result<RouteWalk, HoprError> {
        let chain_api = self.edgli.chain_api();
        let now = SystemTime::now();
        let dest_key = chain_api
            .chain_key_to_packet_key(&dest)
            .map_err(|e| HoprError::HoprLib(HoprLibError::GeneralError(e.to_string())))?;
        let Some(dest_key) = dest_key else {
            tracing::debug!(%dest, "destination has no packet key on chain - not routable");
            return Ok(RouteWalk::NotAnnounced { walked_at: now });
        };
        // hopr-lib resolves a 0-hop route directly, off the graph, so it needs no channel; the probe tests reachability.
        if routing.hop_count() == 0 {
            return Ok(RouteWalk::Paths {
                walked_at: now,
                count: 1,
                distinct_first_relays: 0,
                best_relays: Vec::new(),
                best_value: 1.0,
                return_count: 1,
                return_best_relays: Vec::new(),
                return_best_value: 1.0,
            });
        }
        let graph = self.edgli.graph();
        let me = graph.identity();
        let planner = &self.edgli.config().protocol.path_planner;
        // Built as hopr-lib builds it, so selection and pruning match the session planner's.
        let selector = HoprGraphPathSelector::new(
            *me,
            graph.clone(),
            planner.max_cached_paths,
            planner.edge_penalty,
            planner.min_ack_rate,
            planner.min_paths_anonymity_floor,
        );
        // The planner drops candidates that fail chain validation (unresolvable key, loop, no open channel); so do we.
        let resolver = ChainPathResolver::from(&chain_api);
        let runtime = tokio::runtime::Handle::current();
        let plan_leg = |src: &OffchainPublicKey, dest: &OffchainPublicKey| {
            // `select_path` errs only when it found nothing.
            let candidates = selector
                .select_path(*src, *dest, routing.hop_count())
                .unwrap_or_default();
            candidates
                .into_iter()
                .filter_map(|candidate| {
                    let validated =
                        runtime.block_on(ValidatedPath::new(NodeId::Offchain(*src), candidate.path, &resolver));
                    let mut chain = match validated {
                        Ok(validated) => validated.chain_path().to_vec(),
                        Err(error) => {
                            tracing::debug!(%error, "walked path failed validation");
                            return None;
                        }
                    };
                    // Relays only: the selector's paths end at the leg destination.
                    chain.pop();
                    Some((chain, candidate.cost))
                })
                .collect::<Vec<_>>()
        };
        // The planner plans each leg on its own (`exit -> me` with the returning selector); a session needs both.
        // One arbitrary survivor per leg would give neither a path count nor a comparable value.
        let forward = summarize_paths(plan_leg(me, &dest_key));
        let back = summarize_paths(plan_leg(&dest_key, me));
        let (Some(forward), Some(back)) = (&forward, &back) else {
            return Ok(RouteWalk::NoPath {
                walked_at: now,
                forward_count: wire_count(forward.as_ref().map_or(0, |f| f.count)),
                return_count: wire_count(back.as_ref().map_or(0, |b| b.count)),
            });
        };

        Ok(RouteWalk::Paths {
            walked_at: now,
            count: wire_count(forward.count),
            distinct_first_relays: wire_count(forward.distinct_first_relays),
            best_relays: forward.best_relays.iter().map(wire::address).collect(),
            best_value: forward.best_value,
            return_count: wire_count(back.count),
            return_best_relays: back.best_relays.iter().map(wire::address).collect(),
            return_best_value: back.best_value,
        })
    }

    #[tracing::instrument(skip(self), level = "debug", ret, err)]
    pub async fn ideal_balance_recommendation(
        &self,
        cfg: &edgli::strategy::IncentiveConfiguration,
    ) -> Result<balance::BalanceRecommendation, HoprError> {
        let rec = self
            .edgli
            .ideal_balance_recommendation(cfg)
            .await
            .map_err(|e| HoprError::Strategy(e.to_string()))?;
        let chain = self.edgli.chain_api();
        let ticket_price = chain
            .minimum_ticket_price()
            .await
            .map_err(|e| HoprError::Strategy(e.to_string()))?;
        let win_prob = chain
            .minimum_incoming_ticket_win_prob()
            .await
            .map_err(|e| HoprError::Strategy(e.to_string()))?;
        let funding = edgli::strategy::compute_funding_config(cfg)
            .map_err(|e| HoprError::Strategy(e.to_string()))?
            .resolve::<PacketPayload>(ticket_price, win_prob.as_f64());
        Ok(balance::BalanceRecommendation {
            channel_max_balance: balance::channel_max_balance(&funding),
            ..rec.into()
        })
    }

    /// Capacity allocations: open outgoing channels, the unallocated Safe
    /// balance, and wxHOPR sitting on the node EOA (deposited but not yet
    /// swept into the Safe) — edgli's struct mirrored into
    /// [`balance::CapacityAllocations`] for serialization — plus the channels
    /// pending closure, unvalued until [`balance::CapacityReconciler::reconcile`].
    #[tracing::instrument(skip(self), level = "debug", ret, err)]
    pub async fn capacity_allocations(&self) -> Result<balance::CapacityAllocations, HoprError> {
        let mut caps: balance::CapacityAllocations = self
            .edgli
            .describe_current_capacity_allocations()
            .await
            .map_err(|e| HoprError::Strategy(e.to_string()))?
            .into();
        let channels = self.edgli.my_outgoing_channels().await.map_err(HoprError::HoprLib)?;
        // The later read wins: a channel that started closing since the first one leaves the relay funds.
        for ch in channels
            .into_iter()
            .filter(|ch| matches!(ch.status, ChannelStatus::PendingToClose(_)))
        {
            caps.peer_allocations.remove(&ch.destination);
            let capacity = balance::Capacity {
                stake: ch.balance,
                ..balance::Capacity::default()
            };
            caps.closing.insert(ch.destination, capacity);
        }
        Ok(caps)
    }

    #[tracing::instrument(skip(self), level = "debug", ret)]
    pub async fn shutdown(&self) {
        tracing::debug!("shutdown hopr session listeners");

        for process in self.open_listeners.as_ref().0.iter() {
            tracing::info!("shutting down session listener: {:?}", process.key());
            process.value().abort_handle.abort();
        }

        // Otherwise the restarted node issues the ticket indices used since the last periodic save again
        if let Err(error) = self.edgli.save_outgoing_ticket_indices().await {
            tracing::error!(%error, "failed to save outgoing ticket indices");
        }
    }
}

/// One leg of a graph walk, reduced to what [`RouteWalk::Paths`] reports.
struct PathSummary {
    count: usize,
    distinct_first_relays: usize,
    best_relays: Vec<Address>,
    best_value: f64,
}

/// None when no path is left.
fn summarize_paths(paths: Vec<(Vec<Address>, f64)>) -> Option<PathSummary> {
    let mut count = 0;
    let mut first_relays = HashSet::new();
    let mut best: Option<(Vec<Address>, f64)> = None;
    for (relays, value) in paths {
        count += 1;
        if let Some(first) = relays.first() {
            first_relays.insert(*first);
        }
        if best.as_ref().is_none_or(|(_, best_value)| value > *best_value) {
            best = Some((relays, value));
        }
    }
    let (best_relays, best_value) = best?;
    Some(PathSummary {
        count,
        distinct_first_relays: first_relays.len(),
        best_relays,
        best_value,
    })
}

/// Path counts are bounded by the planner's cache size, far below `u32::MAX`.
fn wire_count(count: usize) -> u32 {
    u32::try_from(count).unwrap_or(u32::MAX)
}

/// Extract the peer's IPv4 addresses that may carry a WAN bypass route.
///
/// Walks each multiaddr from right to left (via `pop`), collecting
/// `Protocol::Ip4` components, and keeps only globally routable unicast addresses
/// (see [`is_bypass_routable`]). The result is deduplicated and sorted
/// via `BTreeSet`, then returned as a `Vec`.
fn extract_ipv4_addrs(multiaddrs: &[multiaddr::Multiaddr]) -> Vec<Ipv4Addr> {
    multiaddrs
        .iter()
        .flat_map(|addr| {
            let mut addr = addr.clone();
            let mut found = vec![];
            while let Some(protocol) = addr.pop() {
                if let multiaddr::Protocol::Ip4(ipv4) = protocol {
                    found.push(ipv4);
                }
            }
            found
        })
        .filter(|ipv4| is_bypass_routable(*ipv4))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Hostnames a peer announced in place of an IPv4 literal: `/dns4/` and the family-agnostic `/dns/`.
fn extract_dns_hosts(multiaddrs: &[multiaddr::Multiaddr]) -> BTreeSet<String> {
    multiaddrs
        .iter()
        .flat_map(|addr| addr.iter())
        .filter_map(|protocol| match protocol {
            multiaddr::Protocol::Dns4(host) | multiaddr::Protocol::Dns(host) => Some(host.into_owned()),
            _ => None,
        })
        .collect()
}

/// A peer's bypass addresses: the literals it announced plus what its announced hostnames resolved to.
fn peer_ipv4_addrs(multiaddrs: &[multiaddr::Multiaddr], resolved: &HashMap<String, Vec<Ipv4Addr>>) -> Vec<Ipv4Addr> {
    let hosts = extract_dns_hosts(multiaddrs);
    extract_ipv4_addrs(multiaddrs)
        .into_iter()
        .chain(hosts.iter().filter_map(|host| resolved.get(host)).flatten().copied())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// The addresses of every looked up host; a failed lookup (`None`) falls back to what `known` holds for it.
fn settle_peer_hosts(
    known: &HashMap<String, Vec<Ipv4Addr>>,
    lookups: Vec<(String, Option<Vec<Ipv4Addr>>)>,
) -> HashMap<String, Vec<Ipv4Addr>> {
    lookups
        .into_iter()
        .filter_map(|(host, ips)| {
            let ips = ips.or_else(|| known.get(&host).cloned())?;
            Some((host, ips))
        })
        .collect()
}

/// The host's IPv4 addresses that may carry a WAN bypass route (see [`is_bypass_routable`]).
async fn lookup_ipv4(host: &str) -> std::io::Result<Vec<Ipv4Addr>> {
    let addrs = tokio::net::lookup_host((host, 0)).await?;
    Ok(bypass_ipv4_addrs(addrs.map(|addr| addr.ip())))
}

/// Drops IPv6 answers, as bypass routes and killswitch exceptions are IPv4 only.
fn bypass_ipv4_addrs(addrs: impl Iterator<Item = IpAddr>) -> Vec<Ipv4Addr> {
    addrs
        .filter_map(|addr| match addr {
            IpAddr::V4(ipv4) => Some(ipv4),
            IpAddr::V6(_) => None,
        })
        .filter(|ipv4| is_bypass_routable(*ipv4))
        .collect()
}

/// Every kept address becomes a WAN host route, e.g. an announced `127.0.0.1` would break loopback.
fn is_bypass_routable(ipv4: Ipv4Addr) -> bool {
    let octets = ipv4.octets();
    let is_shared = octets[0] == 100 && (64..=127).contains(&octets[1]); // 100.64.0.0/10, CGNAT
    let is_benchmarking = octets[0] == 198 && (18..=19).contains(&octets[1]); // 198.18.0.0/15
    let is_reserved = octets[0] >= 240; // 240.0.0.0/4, includes broadcast
    !(ipv4.is_unspecified()
        || ipv4.is_loopback()
        || ipv4.is_private()
        || ipv4.is_link_local()
        || ipv4.is_documentation()
        || ipv4.is_multicast()
        || is_shared
        || is_benchmarking
        || is_reserved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn multiaddr(s: &str) -> multiaddr::Multiaddr {
        multiaddr::Multiaddr::from_str(s).expect("valid multiaddr")
    }

    #[test]
    fn extract_ipv4_single_address() {
        let addrs = vec![multiaddr("/ip4/1.2.3.4/tcp/9091")];
        let result = extract_ipv4_addrs(&addrs);
        assert_eq!(result, vec!["1.2.3.4".parse::<Ipv4Addr>().unwrap()]);
    }

    #[test]
    fn extract_ipv4_deduplicates_same_ip_across_multiaddrs() {
        let addrs = vec![multiaddr("/ip4/1.2.3.4/tcp/9091"), multiaddr("/ip4/1.2.3.4/udp/9092")];
        let result = extract_ipv4_addrs(&addrs);
        assert_eq!(result, vec!["1.2.3.4".parse::<Ipv4Addr>().unwrap()]);
    }

    #[test]
    fn extract_ipv4_ignores_non_ipv4_protocols() {
        let addrs = vec![multiaddr("/dns4/example.com/tcp/9091")];
        let result = extract_ipv4_addrs(&addrs);
        assert!(result.is_empty());
    }

    #[test]
    fn extract_dns_hosts_takes_dns4_and_dns_but_no_other_names() {
        let addrs = vec![
            multiaddr("/dns4/node.example.com/tcp/9091"),
            multiaddr("/dns/any.example.com/udp/9091"),
            multiaddr("/dns4/node.example.com/udp/9091"),
            multiaddr("/dns6/v6.example.com/tcp/9091"),
            multiaddr("/ip4/1.2.3.4/tcp/9091"),
        ];
        let hosts: Vec<String> = extract_dns_hosts(&addrs).into_iter().collect();
        assert_eq!(
            hosts,
            vec!["any.example.com".to_string(), "node.example.com".to_string()]
        );
    }

    fn ipv4(s: &str) -> Ipv4Addr {
        s.parse().expect("valid ipv4")
    }

    fn resolved(entries: &[(&str, &[&str])]) -> HashMap<String, Vec<Ipv4Addr>> {
        entries
            .iter()
            .map(|(host, ips)| (host.to_string(), ips.iter().map(|ip| ipv4(ip)).collect()))
            .collect()
    }

    // gnosis_vpn-client#1118: a relay announcing only a hostname had no killswitch exception.
    #[test]
    fn a_peer_announcing_only_a_hostname_gets_its_resolved_addresses() {
        let addrs = vec![multiaddr("/dns4/test.ddns.hopr.online/udp/9191/quic-v1")];
        let resolved = resolved(&[("test.ddns.hopr.online", &["79.184.15.90"])]);
        assert_eq!(peer_ipv4_addrs(&addrs, &resolved), vec![ipv4("79.184.15.90")]);
    }

    #[test]
    fn a_peer_gets_its_literal_and_resolved_addresses_but_no_other_hosts() {
        let addrs = vec![
            multiaddr("/ip4/78.60.147.136/udp/9292/quic-v1"),
            multiaddr("/dns4/node.example.com/tcp/9091"),
        ];
        let resolved = resolved(&[
            ("node.example.com", &["78.60.147.136", "1.2.3.4"]),
            ("other.example.com", &["5.6.7.8"]),
        ]);
        assert_eq!(
            peer_ipv4_addrs(&addrs, &resolved),
            vec![ipv4("1.2.3.4"), ipv4("78.60.147.136")]
        );
    }

    #[test]
    fn a_peer_whose_hostname_never_resolved_has_no_addresses() {
        let addrs = vec![multiaddr("/dns4/node.example.com/tcp/9091")];
        assert!(peer_ipv4_addrs(&addrs, &HashMap::new()).is_empty());
    }

    #[test]
    fn a_failed_lookup_keeps_the_last_known_addresses() {
        let known = resolved(&[("node.example.com", &["1.2.3.4"])]);
        let settled = settle_peer_hosts(&known, vec![("node.example.com".to_string(), None)]);
        assert_eq!(settled, known);
    }

    #[test]
    fn a_fresh_lookup_replaces_the_known_addresses_and_unannounced_hosts_are_forgotten() {
        let known = resolved(&[("node.example.com", &["1.2.3.4"]), ("gone.example.com", &["5.6.7.8"])]);
        let lookups = vec![
            ("node.example.com".to_string(), Some(vec![ipv4("9.9.9.9")])),
            ("never.example.com".to_string(), None),
        ];
        assert_eq!(
            settle_peer_hosts(&known, lookups),
            resolved(&[("node.example.com", &["9.9.9.9"])])
        );
    }

    #[test]
    fn a_peer_announcing_only_ipv6_names_and_addresses_has_no_addresses() {
        let addrs = vec![
            multiaddr("/dns6/v6.example.com/tcp/9091"),
            multiaddr("/ip6/2a01:4f8::1/udp/9091/quic-v1"),
        ];
        // Even a known IPv4 for the name must not leak in through a `/dns6/` announcement.
        let resolved = resolved(&[("v6.example.com", &["1.2.3.4"])]);
        assert!(extract_dns_hosts(&addrs).is_empty());
        assert!(peer_ipv4_addrs(&addrs, &resolved).is_empty());
    }

    #[test]
    fn a_dual_stack_peer_keeps_its_ipv4_side_only() {
        let addrs = vec![
            multiaddr("/dns6/node.example.com/tcp/9091"),
            multiaddr("/dns4/node.example.com/tcp/9091"),
            multiaddr("/ip6/2a01:4f8::1/tcp/9091"),
        ];
        let resolved = resolved(&[("node.example.com", &["1.2.3.4"])]);
        assert_eq!(peer_ipv4_addrs(&addrs, &resolved), vec![ipv4("1.2.3.4")]);
    }

    #[test]
    fn a_dual_stack_answer_keeps_its_routable_ipv4_addresses_only() {
        let answer = ["2a01:4f8::1", "1.2.3.4", "::1", "10.0.0.1", "::ffff:5.6.7.8"]
            .into_iter()
            .map(|ip| ip.parse::<IpAddr>().expect("valid ip"));
        assert_eq!(bypass_ipv4_addrs(answer), vec![ipv4("1.2.3.4")]);
    }

    #[test]
    fn an_ipv6_only_answer_yields_no_addresses() {
        let answer = ["2a01:4f8::1", "2606:4700:4700::1111"]
            .into_iter()
            .map(|ip| ip.parse::<IpAddr>().expect("valid ip"));
        assert!(bypass_ipv4_addrs(answer).is_empty());
    }

    #[tokio::test]
    async fn lookup_ipv4_drops_addresses_that_must_not_be_routed() -> anyhow::Result<()> {
        assert!(lookup_ipv4("localhost").await?.is_empty());
        Ok(())
    }

    #[test]
    fn extract_ipv4_empty_input_returns_empty() {
        assert!(extract_ipv4_addrs(&[]).is_empty());
    }

    #[test]
    fn extract_ipv4_keeps_only_globally_routable_addresses() {
        let cases = [
            ("127.0.0.1", false),
            ("127.9.9.9", false),
            ("0.0.0.0", false),
            ("224.0.0.1", false),
            ("239.255.255.250", false),
            ("255.255.255.255", false),
            ("169.254.10.1", false),
            ("10.1.2.3", false),
            ("172.16.5.4", false),
            ("192.168.88.1", false),
            ("192.0.2.10", false),
            ("100.100.100.100", false),
            ("198.18.0.1", false),
            ("240.0.0.1", false),
            ("1.2.3.4", true),
            ("34.159.222.103", true),
        ];

        for (ip, kept) in cases {
            let addrs = vec![multiaddr(&format!("/ip4/{ip}/tcp/9091"))];
            let expected = kept.then(|| ip.parse::<Ipv4Addr>().unwrap());
            assert_eq!(
                extract_ipv4_addrs(&addrs),
                expected.into_iter().collect::<Vec<_>>(),
                "{ip}: kept = {kept}"
            );
        }
    }

    #[test]
    fn extract_ipv4_drops_a_loopback_announcement_from_a_mixed_peer() {
        let addrs = vec![
            multiaddr("/ip4/127.0.0.1/tcp/9091"),
            multiaddr("/ip4/34.159.222.103/tcp/9091"),
        ];
        assert_eq!(
            extract_ipv4_addrs(&addrs),
            vec!["34.159.222.103".parse::<Ipv4Addr>().unwrap()]
        );
    }
}
