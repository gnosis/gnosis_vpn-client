//! Routing and killswitch actor.
//!
//! Serialises all routing and firewall mutations through a single message queue so that
//! setup, teardown, and policy changes cannot interleave.
//!
//! The killswitch passes the worker by identity; macOS still routes its WAN destinations by `/32`.

#[cfg(target_os = "macos")]
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::OwnedFd;
use std::time::Duration;
#[cfg(target_os = "macos")]
use std::time::Instant;

use gnosis_vpn_lib::foreign_vpn;
use gnosis_vpn_lib::killswitch::{self, Firewall, PfWasEnabled, Tailnet, TunnelAccess};
use gnosis_vpn_lib::shell_command_ext::Logs;
use gnosis_vpn_lib::wireguard;
use tokio::sync::{mpsc, oneshot};
use tokio::time;
use tokio_util::sync::CancellationToken;

use crate::device_monitor::{self, NetworkEvent};
use crate::routing::{self, Routing};
use crate::wan_dns;

const DEBOUNCE_SETTLE: Duration = Duration::from_millis(250);
const DEBOUNCE_MAX: Duration = Duration::from_secs(1);

pub enum Msg {
    SetupRouting {
        interface_address: String,
        mtu: u32,
        dns: Option<String>,
        /// Real WAN-bound destination the router picks and re-checks the WAN route with.
        blokli_ip: Ipv4Addr,
        /// Peers, Blokli and the WAN DNS servers, routed via the WAN.
        #[cfg(target_os = "macos")]
        worker_remotes: Vec<Ipv4Addr>,
        reply: oneshot::Sender<Result<(String, OwnedFd), String>>,
    },
    TeardownRouting {
        reply: oneshot::Sender<()>,
    },
    ApplyPolicy {
        tunnel: TunnelAccess,
        reply: oneshot::Sender<Result<(), String>>,
    },
    /// Fire-and-forget: rules follow at once, a live tunnel reconnects to rebuild its routes.
    SetLanLockdown {
        lan_lockdown: bool,
    },
    /// Fire-and-forget: the rules follow at once, a live tunnel reconnects for the scoped WAN default or resolv.conf.
    SetAllowTailnet {
        allow_tailnet: bool,
    },
    /// Fire-and-forget: tailscaled's control and DERP servers as the worker reads them.
    #[cfg(target_os = "macos")]
    SetTailnetServers {
        servers: Vec<std::net::IpAddr>,
    },
    DisableKillswitch,
    WorkerStarted,
    WorkerExited,
    /// Fire-and-forget: update the peer bypass routes from a snapshot of announced peer IPv4 addresses.
    /// The actor applies hysteresis and diffs against its current active set.
    #[cfg(target_os = "macos")]
    UpdatePeerIps {
        peer_ips: Vec<Ipv4Addr>,
    },
    /// Tear down routing and stop; the firewall stays up when root keeps the block.
    Stop {
        firewall: ExitFirewall,
    },
}

/// A killswitch that outlives a root: kept for the next one, or reset by name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitFirewall {
    Keep,
    Reset,
}

/// A settled burst of network events, as root acts on it.
#[derive(Debug, PartialEq)]
pub struct NetworkChange {
    /// The WAN link's DNS servers now; empty keeps the worker's.
    pub wan_dns: Vec<IpAddr>,
    pub session: SessionAction,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SessionAction {
    Keep,
    /// The tunnel, the WAN under it or the routes it needs changed.
    Reconnect,
}

#[cfg(target_os = "macos")]
const PEER_IP_HYSTERESIS_SECS: u64 = 300;

/// Source of truth for routing state: owns the static router and the firewall.
/// All routing and killswitch mutations are serialized through this actor's
/// message queue, so setup, teardown and policy changes cannot interleave.
struct Actor {
    firewall: Firewall,
    router: Option<Box<dyn Routing + Send>>,
    /// The tunnel access of the armed killswitch; None while it is down.
    applied_policy: Option<TunnelAccess>,
    /// Shapes both the firewall and the routes.
    lan_lockdown: bool,
    /// The tailnet passes next to an up tunnel; it also shapes the macOS routes and the Linux resolv.conf.
    allow_tailnet: bool,
    /// Public unicast only; root passes them to root-owned sockets on the WAN.
    #[cfg(target_os = "macos")]
    tailnet_servers: Vec<std::net::IpAddr>,
    /// Tells root about network changes and asks for the one reconnect path.
    network_change_tx: mpsc::UnboundedSender<NetworkChange>,
    /// The only gid the killswitch lets out.
    #[cfg(target_os = "macos")]
    worker_gid: u32,
    /// The worker's WAN destinations of the live router's setup.
    #[cfg(target_os = "macos")]
    setup_remotes: Vec<Ipv4Addr>,
    /// Timestamp of the last `update_peer_ips` observation per IP.
    /// An IP keeps its route for `PEER_IP_HYSTERESIS_SECS` after last observation.
    #[cfg(target_os = "macos")]
    peer_ip_last_seen: std::collections::HashMap<Ipv4Addr, Instant>,
    /// Peers discovered after the setup, with a bypass route; reset to empty on routing teardown.
    #[cfg(target_os = "macos")]
    active_bypass: HashSet<Ipv4Addr>,
    /// Resolved WireGuard interface name (e.g. "utun8" on macOS, "wg0_gnosisvpn" on Linux).
    /// Populated after a successful routing setup; cleared on teardown.
    wg_interface_name: Option<String>,
    /// What the live router was built for; a matching request reuses the device instead of rebuilding it.
    last_setup: Option<SetupRequest>,
    worker_running: bool,
}

/// The parameters that decide whether an existing TUN device can serve a new connection.
#[derive(Clone, Debug, PartialEq)]
struct SetupRequest {
    interface_address: String,
    mtu: u32,
    dns: Option<String>,
    /// The LAN bypass routes exist only without LAN lockdown.
    lan_lockdown: bool,
    /// The macOS scoped WAN default and the Linux MagicDNS keep exist only with the tailnet allowed.
    allow_tailnet: bool,
}

/// Reuse is only sound when the live device matches and the WAN its bypass routes use is unchanged.
fn can_reuse(last_setup: Option<&SetupRequest>, request: &SetupRequest, wan_changed: bool) -> bool {
    !wan_changed && last_setup == Some(request)
}

impl Actor {
    fn new(
        kept_recovery_state: Option<PfWasEnabled>,
        leftover: ExitFirewall,
        lan_lockdown: bool,
        allow_tailnet: bool,
        network_change_tx: mpsc::UnboundedSender<NetworkChange>,
        #[cfg(target_os = "macos")] worker_gid: u32,
    ) -> Result<Self, String> {
        let mut firewall = Firewall::new().map_err(|e| e.to_string())?;
        firewall.adopt_recovery_state(kept_recovery_state);
        if leftover == ExitFirewall::Keep {
            firewall.adopt_kept_policy();
        }
        Ok(Actor {
            firewall,
            router: None,
            applied_policy: None,
            lan_lockdown,
            allow_tailnet,
            #[cfg(target_os = "macos")]
            tailnet_servers: Vec::new(),
            network_change_tx,
            #[cfg(target_os = "macos")]
            worker_gid,
            #[cfg(target_os = "macos")]
            setup_remotes: Vec::new(),
            #[cfg(target_os = "macos")]
            peer_ip_last_seen: std::collections::HashMap::new(),
            #[cfg(target_os = "macos")]
            active_bypass: HashSet::new(),
            wg_interface_name: None,
            last_setup: None,
            worker_running: false,
        })
    }

    // Firewall ops (netlink / PF ioctls) are synchronous but complete in < 1 ms,
    // so they run inline. Routing setup/teardown (wg-quick, route changes) is
    // genuinely async and may take seconds — queued messages simply wait,
    // which is exactly the serialization we want.
    async fn handle(&mut self, msg: Msg) {
        match msg {
            Msg::SetupRouting {
                interface_address,
                mtu,
                dns,
                blokli_ip,
                #[cfg(target_os = "macos")]
                worker_remotes,
                reply,
            } => {
                #[cfg(target_os = "macos")]
                {
                    self.setup_remotes = worker_remotes;
                }
                let result = self.setup_routing(interface_address, mtu, dns, blokli_ip).await;
                let _ = reply.send(result);
            }
            Msg::TeardownRouting { reply } => {
                self.teardown_routing().await;
                let _ = reply.send(());
            }
            Msg::ApplyPolicy { tunnel, reply } => {
                let result = self.apply_policy(tunnel).await;
                let _ = reply.send(result);
            }
            Msg::SetLanLockdown { lan_lockdown } => self.set_lan_lockdown(lan_lockdown).await,
            Msg::SetAllowTailnet { allow_tailnet } => self.set_allow_tailnet(allow_tailnet).await,
            #[cfg(target_os = "macos")]
            Msg::SetTailnetServers { servers } => self.set_tailnet_servers(servers).await,
            Msg::DisableKillswitch => {
                self.applied_policy = None;
                if let Err(error) = self.firewall.reset_policy() {
                    tracing::warn!(?error, "failed to disable killswitch on disconnect");
                } else {
                    routing::sweep::clear_killswitch();
                }
            }
            Msg::WorkerStarted => self.worker_running = true,
            Msg::WorkerExited => self.worker_running = false,
            #[cfg(target_os = "macos")]
            Msg::UpdatePeerIps { peer_ips } => self.update_peer_ips(peer_ips).await,
            // `run` intercepts it.
            Msg::Stop { .. } => {}
        }
    }

    /// The worker resolves with the WAN's DNS servers in every policy; applied rules re-apply on link changes.
    fn wants_monitor(&self) -> bool {
        self.worker_running || self.applied_policy.is_some()
    }

    async fn settle(&mut self, removed_link: Option<String>) -> NetworkChange {
        let session = if self.should_reconnect(removed_link).await {
            SessionAction::Reconnect
        } else {
            SessionAction::Keep
        };
        NetworkChange {
            wan_dns: wan_dns::read().await,
            session,
        }
    }

    /// Unbounded, so it never waits on root, which may be awaiting this actor.
    fn request_reconnect(&self) {
        let _ = self.network_change_tx.send(NetworkChange {
            wan_dns: Vec::new(),
            session: SessionAction::Reconnect,
        });
    }

    async fn should_reconnect(&mut self, removed_link: Option<String>) -> bool {
        // On macOS the WireGuard interface is a dynamic utunN, not the config name.
        // Use the resolved name so comparisons and kernel lookups target the real interface.
        let wg_iface = self
            .wg_interface_name
            .as_deref()
            .unwrap_or(wireguard::WG_INTERFACE)
            .to_string();

        let Some(router) = &mut self.router else {
            tracing::debug!("should_reconnect: no active router, skipping");
            return false;
        };

        tracing::debug!(removed_link = ?removed_link, wg_iface = %wg_iface, "should_reconnect: evaluating");

        // Tunnel gone — reconnect regardless of WAN state.
        // Planned teardown can't reach here: TeardownRouting is awaited before
        // NetworkChanged is dispatched, so self.router is None by then.
        if removed_link.as_deref() == Some(&wg_iface) {
            tracing::info!("WireGuard device removed — reconnect needed");
            return true;
        }

        // On macOS, when a utunN interface is deleted, RTM_IFINFO fires but
        // if_indextoname already fails, so we emit LinkRemoved with a synthetic
        // "if#N" name. Check whether the resolved WG interface still exists.
        #[cfg(target_os = "macos")]
        if removed_link.as_ref().is_some_and(|n| n.starts_with("if#")) {
            let wg_gone = std::ffi::CString::new(wg_iface.as_str())
                .map(|name| unsafe { libc::if_nametoindex(name.as_ptr()) } == 0)
                .unwrap_or(false);
            if wg_gone {
                tracing::info!("WireGuard interface gone (confirmed via if_nametoindex) — reconnect needed");
                return true;
            }
        }

        // Only reconnect if the WAN actually changed; our own route mutations
        // also emit events, so checking WAN breaks the reconnect feedback loop.
        let wan_result = router.wan_changed().await;
        tracing::debug!(wan_result = ?wan_result, "should_reconnect: WAN changed check result");
        match wan_result {
            Ok(changed) => changed,
            Err(error) => {
                tracing::warn!(?error, "failed to query WAN default route, assuming network change");
                true
            }
        }
    }

    async fn setup_routing(
        &mut self,
        interface_address: String,
        mtu: u32,
        dns: Option<String>,
        blokli_ip: Ipv4Addr,
    ) -> Result<(String, OwnedFd), String> {
        let request = SetupRequest {
            interface_address,
            mtu,
            dns,
            lan_lockdown: self.lan_lockdown,
            allow_tailnet: self.allow_tailnet,
        };
        if let Some(reused) = self.reuse_live_device(&request).await {
            return Ok(reused);
        }

        // ensure clean slate
        self.teardown_routing().await;

        let SetupRequest {
            interface_address,
            mtu,
            dns,
            lan_lockdown,
            allow_tailnet,
        } = request.clone();
        #[cfg(target_os = "linux")]
        let built = routing::static_router(interface_address, mtu, dns, blokli_ip, lan_lockdown, allow_tailnet);
        #[cfg(target_os = "macos")]
        let built = routing::static_router(
            interface_address,
            mtu,
            dns,
            self.setup_remotes.clone(),
            blokli_ip,
            lan_lockdown,
            allow_tailnet,
        );
        let mut router = match built {
            Ok(router) => router,
            Err(error) => {
                tracing::error!(?error, "failed to build static router");
                return Err(error.to_string());
            }
        };
        let res_setup = router.setup().await;
        // Duplicate the TUN fd with close-on-exec while the router still owns the
        // original. The duplicate can then cross the actor channel as an OwnedFd.
        let tun_fd = router
            .tun_fd()
            .map(|fd| rustix::io::fcntl_dupfd_cloexec(fd, 0))
            .transpose();
        // store the router even on setup error so partial state can be torn down
        self.router = Some(Box::new(router));
        match res_setup {
            Ok(interface_name) => match tun_fd {
                Ok(Some(fd)) => {
                    self.wg_interface_name = Some(interface_name.clone());
                    self.last_setup = Some(request);
                    tracing::debug!(
                        fd = std::os::fd::AsRawFd::as_raw_fd(&fd),
                        "duplicated TUN fd for worker handoff"
                    );
                    tracing::info!("static routing setup successfully");
                    Ok((interface_name, fd))
                }
                Ok(None) => {
                    tracing::error!("routing setup reported success but produced no TUN fd");
                    self.teardown_routing().await;
                    Err("routing setup produced no TUN fd".to_string())
                }
                Err(error) => {
                    tracing::error!(?error, "failed to duplicate TUN fd");
                    self.teardown_routing().await;
                    Err(format!("failed to duplicate TUN fd: {error}"))
                }
            },
            Err(error) => {
                tracing::error!(?error, "static routing setup error");
                self.teardown_routing().await;
                Err(error.to_string())
            }
        }
    }

    /// A dup of the live TUN fd keeps the interface, its address and routes - established flows survive.
    async fn reuse_live_device(&mut self, request: &SetupRequest) -> Option<(String, OwnedFd)> {
        let (Some(router), Some(interface_name)) = (self.router.as_mut(), self.wg_interface_name.clone()) else {
            return None;
        };
        let wan_changed = router.wan_changed().await.unwrap_or(true);
        if !can_reuse(self.last_setup.as_ref(), request, wan_changed) {
            return None;
        }
        let fd = match router.tun_fd().map(|fd| rustix::io::fcntl_dupfd_cloexec(fd, 0)) {
            Some(Ok(fd)) => fd,
            Some(Err(error)) => {
                tracing::warn!(?error, "failed to duplicate live TUN fd - rebuilding device");
                return None;
            }
            None => return None,
        };
        tracing::info!(interface = %interface_name, "reusing live tunnel device");
        Some((interface_name, fd))
    }

    async fn teardown_routing(&mut self) {
        #[cfg(target_os = "macos")]
        self.remove_dynamic_bypass_routes().await;
        if let Some(ref mut router) = self.router {
            router.teardown(Logs::Print).await;
        }
        self.router = None;
        self.wg_interface_name = None;
        self.last_setup = None;
    }

    #[cfg(target_os = "macos")]
    async fn remove_dynamic_bypass_routes(&mut self) {
        if let Some(ref mut router) = self.router {
            for ip in self.active_bypass.drain().collect::<Vec<_>>() {
                if let Err(e) = router.remove_peer_bypass_route(ip).await {
                    tracing::warn!(error = %e, peer_ip = %ip, "failed to remove dynamic bypass route on teardown");
                }
            }
        }
        self.peer_ip_last_seen.clear();
        self.active_bypass.clear();
    }

    #[cfg(target_os = "macos")]
    async fn update_peer_ips(&mut self, peer_ips: Vec<Ipv4Addr>) {
        let now = Instant::now();
        for ip in &peer_ips {
            self.peer_ip_last_seen.insert(*ip, now);
        }
        self.peer_ip_last_seen
            .retain(|_, t| now.duration_since(*t) < Duration::from_secs(PEER_IP_HYSTERESIS_SECS));

        let alive: HashSet<Ipv4Addr> = self.peer_ip_last_seen.keys().copied().collect();

        if alive == self.active_bypass {
            return;
        }

        let mut reconciled = self.active_bypass.clone();
        if let Some(ref mut router) = self.router {
            for ip in alive.difference(&self.active_bypass) {
                match router.add_peer_bypass_route(*ip).await {
                    Ok(()) => {
                        reconciled.insert(*ip);
                    }
                    Err(error) => {
                        tracing::warn!(%error, peer_ip = %ip, "failed to add dynamic peer bypass route");
                    }
                }
            }
            for ip in self.active_bypass.difference(&alive) {
                match router.remove_peer_bypass_route(*ip).await {
                    Ok(()) => {
                        reconciled.remove(ip);
                    }
                    Err(error) => {
                        tracing::warn!(%error, peer_ip = %ip, "failed to remove dynamic peer bypass route");
                    }
                }
            }
        }
        self.active_bypass = reconciled;
    }

    async fn apply_policy(&mut self, tunnel: TunnelAccess) -> Result<(), String> {
        let recovery_state = self
            .firewall
            .capture_recovery_state()
            .map_err(|error| error.to_string())?;
        routing::sweep::record_killswitch(recovery_state);
        // Flushing PF states again would cut the HOPR flows opened while the killswitch was already up.
        let is_first_arm = self.applied_policy.is_none();
        match self.send_rules(&tunnel, is_first_arm).await {
            Ok(()) => {
                self.applied_policy = Some(tunnel);
                Ok(())
            }
            Err(error) => {
                tracing::error!(%error, "failed to apply killswitch policy");
                Err(error.to_string())
            }
        }
    }

    async fn reapply_policy(&mut self) {
        let Some(tunnel) = self.applied_policy.take() else {
            return;
        };
        tracing::info!("re-applying killswitch after network change");
        if let Err(error) = self.send_rules(&tunnel, false).await {
            tracing::warn!(%error, "failed to re-apply killswitch after network change");
        }
        self.applied_policy = Some(tunnel);
    }

    async fn set_lan_lockdown(&mut self, lan_lockdown: bool) {
        if self.lan_lockdown == lan_lockdown {
            return;
        }
        self.lan_lockdown = lan_lockdown;
        self.resend_rules("failed to apply the LAN lockdown change").await;
        if self.router.is_some() {
            tracing::info!(
                lan_lockdown,
                "LAN lockdown changed - reconnecting to rebuild the routes"
            );
            self.request_reconnect();
        }
    }

    async fn set_allow_tailnet(&mut self, allow_tailnet: bool) {
        if self.allow_tailnet == allow_tailnet {
            return;
        }
        self.allow_tailnet = allow_tailnet;
        self.resend_rules("failed to apply the allow tailnet change").await;
        if self.router.is_some() {
            tracing::info!(
                allow_tailnet,
                "allow tailnet changed - reconnecting to rebuild the routes and DNS"
            );
            self.request_reconnect();
        }
    }

    #[cfg(target_os = "macos")]
    async fn set_tailnet_servers(&mut self, servers: Vec<std::net::IpAddr>) {
        let servers = public_unicast(servers);
        if self.tailnet_servers == servers {
            return;
        }
        tracing::info!(count = servers.len(), "tailnet servers changed");
        self.tailnet_servers = servers;
        self.resend_rules("failed to apply the tailnet servers").await;
    }

    async fn resend_rules(&mut self, failure: &'static str) {
        let Some(tunnel) = self.applied_policy.take() else {
            return;
        };
        if let Err(error) = self.send_rules(&tunnel, false).await {
            tracing::warn!(%error, "{failure}");
        }
        self.applied_policy = Some(tunnel);
    }

    /// Looked up on every apply: a link event reapplies, so a tailnet that comes up later is picked up.
    async fn tailnet(&mut self, tunnel: &TunnelAccess) -> Option<Tailnet> {
        let needs_tailnet = self.allow_tailnet && !matches!(tunnel, TunnelAccess::Closed);
        if !needs_tailnet {
            return None;
        }
        let own = self.wg_interface_name.as_deref().unwrap_or(wireguard::WG_INTERFACE);
        let interface = match foreign_vpn::tailnet_interface(own).await {
            Ok(Some(interface)) => interface,
            Ok(None) => return None,
            Err(error) => {
                tracing::warn!(%error, "cannot look up the tailnet interface");
                return None;
            }
        };
        #[cfg(target_os = "linux")]
        return Some(Tailnet { interface });
        #[cfg(target_os = "macos")]
        return Some(Tailnet {
            interface,
            wan_interface: self.router.as_ref()?.wan_device()?,
            control_servers: self.tailnet_servers.clone(),
        });
    }

    #[cfg(target_os = "linux")]
    async fn send_rules(&mut self, tunnel: &TunnelAccess, first_arm: bool) -> Result<(), killswitch::Error> {
        let tailnet = self.tailnet(tunnel).await;
        if first_arm {
            return self.firewall.apply_policy(tunnel, self.lan_lockdown, tailnet.as_ref());
        }
        self.firewall
            .reapply_policy(tunnel, self.lan_lockdown, tailnet.as_ref())
    }

    #[cfg(target_os = "macos")]
    async fn send_rules(&mut self, tunnel: &TunnelAccess, first_arm: bool) -> Result<(), killswitch::Error> {
        let tailnet = self.tailnet(tunnel).await;
        if first_arm {
            return self
                .firewall
                .apply_policy(tunnel, self.worker_gid, self.lan_lockdown, tailnet.as_ref());
        }
        let worker_remotes: Vec<std::net::IpAddr> = self
            .setup_remotes
            .iter()
            .chain(&self.active_bypass)
            .map(|ip| std::net::IpAddr::V4(*ip))
            .collect();
        self.firewall.reapply_policy(
            tunnel,
            self.worker_gid,
            self.lan_lockdown,
            tailnet.as_ref(),
            &worker_remotes,
        )
    }

    async fn teardown(&mut self, firewall: ExitFirewall) {
        self.teardown_routing().await;
        if firewall == ExitFirewall::Keep {
            tracing::info!("keeping the killswitch past this root");
            return;
        }
        if let Err(error) = self.firewall.reset_policy() {
            tracing::warn!(?error, "failed to reset killswitch policy on shutdown");
        } else {
            routing::sweep::clear_killswitch();
        }
    }
}

pub fn start(
    cancel: CancellationToken,
    network_change_tx: mpsc::UnboundedSender<NetworkChange>,
    kept_recovery_state: Option<PfWasEnabled>,
    leftover: ExitFirewall,
    lan_lockdown: bool,
    allow_tailnet: bool,
    #[cfg(target_os = "macos")] worker_gid: u32,
) -> Result<(mpsc::Sender<Msg>, tokio::task::JoinHandle<()>), String> {
    let actor = Actor::new(
        kept_recovery_state,
        leftover,
        lan_lockdown,
        allow_tailnet,
        network_change_tx,
        #[cfg(target_os = "macos")]
        worker_gid,
    )?;
    let (sender, receiver) = mpsc::channel(32);
    let handle = tokio::spawn(run(actor, receiver, cancel));
    Ok((sender, handle))
}

async fn run(mut actor: Actor, receiver: mpsc::Receiver<Msg>, cancel: CancellationToken) {
    tracing::info!("routing actor started");
    let exit_firewall = serve(&mut actor, receiver, cancel).await;
    actor.teardown(exit_firewall).await;
}

/// Runs until root stops it; the outcome is the firewall root asked for.
async fn serve(actor: &mut Actor, mut receiver: mpsc::Receiver<Msg>, cancel: CancellationToken) -> ExitFirewall {
    let (network_tx, mut network_rx) = mpsc::unbounded_channel::<NetworkEvent>();
    let mut monitor_cancel: Option<CancellationToken> = None;

    let debounce = time::sleep(Duration::MAX);
    tokio::pin!(debounce);
    let mut debounce_pending = false;
    let mut debounce_started: Option<time::Instant> = None;
    let mut removed_link: Option<String> = None;
    let mut burst_affects_firewall = false;
    // Without a Stop root ended unexpectedly; lifting needs positive evidence.
    let mut exit_firewall = ExitFirewall::Keep;

    loop {
        tokio::select! {
            // Root sends Stop right before it cancels; a queued Stop must decide the exit firewall.
            biased;
            msg = receiver.recv() => {
                match msg {
                    Some(Msg::Stop { firewall }) => {
                        tracing::info!(?firewall, "routing actor stopping");
                        exit_firewall = firewall;
                        break;
                    }
                    Some(msg) => {
                        actor.handle(msg).await;
                        let wants_monitor = actor.wants_monitor();
                        if wants_monitor && monitor_cancel.is_none() {
                            match device_monitor::start(network_tx.clone()) {
                                Ok((cancel_dm, _handle)) => {
                                    tracing::debug!("device monitor started");
                                    monitor_cancel = Some(cancel_dm);
                                    // Changes before the start went unseen, e.g. the network coming up after root.
                                    debounce.as_mut().reset(time::Instant::now() + DEBOUNCE_SETTLE);
                                    debounce_pending = true;
                                }
                                Err(error) => tracing::error!(?error, "failed to start device monitor"),
                            }
                        }
                        if !wants_monitor && let Some(c) = monitor_cancel.take() {
                            c.cancel();
                            tracing::debug!("device monitor stopped");
                            debounce_pending = false;
                            debounce_started = None;
                            removed_link = None;
                            burst_affects_firewall = false;
                        }
                    }
                    None => {
                        tracing::info!("routing actor channel closed");
                        break;
                    }
                }
            }
            _ = cancel.cancelled() => {
                tracing::info!("routing actor stopping");
                break;
            }
            event = network_rx.recv() => {
                if let Some(event) = event {
                    log_network_event(&event);
                    if let NetworkEvent::LinkRemoved { name, .. } | NetworkEvent::AddressRemoved { name, .. } = &event {
                        removed_link = Some(name.clone());
                    }
                    burst_affects_firewall |= event_affects_firewall(&event);
                    let burst_started = *debounce_started.get_or_insert_with(time::Instant::now);
                    let deadline = burst_started + DEBOUNCE_MAX;
                    let settle = time::Instant::now() + DEBOUNCE_SETTLE;
                    debounce.as_mut().reset(settle.min(deadline));
                    debounce_pending = true;
                }
            }
            _ = debounce.as_mut(), if debounce_pending => {
                debounce_pending = false;
                debounce_started = None;
                tracing::debug!(removed_link = ?removed_link, burst_affects_firewall, "network burst settled");
                if burst_affects_firewall {
                    actor.reapply_policy().await;
                }
                burst_affects_firewall = false;
                let change = actor.settle(removed_link.take()).await;
                tracing::debug!(?change, "network change settled");
                // Unbounded: root may be awaiting this actor's reply, so a bounded send could deadlock.
                let _ = actor.network_change_tx.send(change);
            }
        }
    }

    if let Some(c) = monitor_cancel.take() {
        c.cancel();
    }
    exit_firewall
}

/// The worker reports these from Tailscale's own state; root lets nothing but a public server through.
#[cfg(target_os = "macos")]
fn public_unicast(servers: Vec<std::net::IpAddr>) -> Vec<std::net::IpAddr> {
    use std::net::IpAddr;
    let is_public = |ip: &IpAddr| match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_shared = octets[0] == 100 && (octets[1] & 0xc0) == 64;
            let is_reserved = octets[0] == 0 || octets[0] >= 240;
            let is_special =
                v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_multicast() || v4.is_documentation();
            !(is_shared || is_reserved || is_special)
        }
        IpAddr::V6(v6) => {
            let is_global_unicast = (v6.segments()[0] & 0xe000) == 0x2000;
            let is_documentation = v6.segments()[0] == 0x2001 && v6.segments()[1] == 0x0db8;
            is_global_unicast && !is_documentation
        }
    };
    servers.into_iter().filter(is_public).collect()
}

fn log_network_event(event: &NetworkEvent) {
    match event {
        NetworkEvent::LinkChanged { index, name } => tracing::debug!(index, name, "network link changed"),
        NetworkEvent::LinkRemoved { index, name } => tracing::debug!(index, name, "network link removed"),
        NetworkEvent::AddressAdded { index, name } => tracing::debug!(index, name, "network address added"),
        NetworkEvent::AddressRemoved { index, name } => tracing::debug!(index, name, "network address removed"),
        // The macOS monitor logs route events with pid and destination.
        NetworkEvent::RouteAdded => tracing::debug!("route added"),
        NetworkEvent::RouteRemoved => tracing::debug!("route removed"),
        #[cfg(target_os = "macos")]
        NetworkEvent::RouteChanged => tracing::debug!("route changed"),
    }
}

/// Whether an event can invalidate the applied killswitch rules.
///
/// The PF/nft killswitch references only the loopback, the tunnel interface, and
/// the worker identity - never the routing table - so route add/remove/change
/// events cannot affect it. Link and address events can (interfaces vanish or
/// renumber under the rules). Reapplying on route events would re-run the
/// firewall front-end for every kernel route-cache flap, which on macOS showed
/// up as a permanent 1Hz pfctl loop while connected.
fn event_affects_firewall(event: &NetworkEvent) -> bool {
    match event {
        NetworkEvent::LinkChanged { .. }
        | NetworkEvent::LinkRemoved { .. }
        | NetworkEvent::AddressAdded { .. }
        | NetworkEvent::AddressRemoved { .. } => true,
        NetworkEvent::RouteAdded | NetworkEvent::RouteRemoved => false,
        #[cfg(target_os = "macos")]
        NetworkEvent::RouteChanged => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(address: &str) -> SetupRequest {
        SetupRequest {
            interface_address: address.to_string(),
            mtu: 1280,
            dns: Some("10.128.0.1".to_string()),
            lan_lockdown: false,
            allow_tailnet: false,
        }
    }

    #[test]
    fn an_allow_tailnet_change_rebuilds_the_device() {
        let live = request("10.128.0.5/32");
        let allowed = SetupRequest {
            allow_tailnet: true,
            ..request("10.128.0.5/32")
        };
        assert!(!can_reuse(Some(&live), &allowed, false));
    }

    #[test]
    fn a_lan_lockdown_change_rebuilds_the_device() {
        let live = request("10.128.0.5/32");
        let locked = SetupRequest {
            lan_lockdown: true,
            ..request("10.128.0.5/32")
        };
        assert!(!can_reuse(Some(&live), &locked, false));
    }

    #[test]
    fn device_is_reused_only_for_an_identical_request_on_a_stable_wan() {
        let live = request("10.128.0.5/32");
        assert!(can_reuse(Some(&live), &request("10.128.0.5/32"), false));
        assert!(!can_reuse(Some(&live), &request("10.128.0.9/32"), false));
        assert!(!can_reuse(Some(&live), &request("10.128.0.5/32"), true));
        assert!(!can_reuse(None, &request("10.128.0.5/32"), false));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn tailnet_servers_keep_only_public_unicast() {
        let ip = |text: &str| -> std::net::IpAddr { text.parse().expect("ip") };
        let reported = [
            "1.1.1.1",
            "2606:4700:4700::1111",
            "10.0.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "224.0.0.1",
            "255.255.255.255",
            "0.0.0.0",
            "192.0.2.1",
            "fd7a:115c:a1e0::1",
            "fe80::1",
            "::1",
            "ff02::1",
            "2001:db8::1",
        ];
        let kept = public_unicast(reported.iter().map(|text| ip(text)).collect());
        assert_eq!(kept, [ip("1.1.1.1"), ip("2606:4700:4700::1111")]);
    }

    // Root sends Stop and cancels right after; the Stop must win every time.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "current_thread")]
    async fn a_queued_stop_decides_the_exit_firewall_even_when_cancelled() {
        for _ in 0..64 {
            let (network_change_tx, _network_change_rx) = mpsc::unbounded_channel();
            let mut actor = Actor::new(None, ExitFirewall::Reset, true, false, network_change_tx).expect("actor");
            let (sender, receiver) = mpsc::channel(1);
            let cancel = CancellationToken::new();
            sender
                .send(Msg::Stop {
                    firewall: ExitFirewall::Reset,
                })
                .await
                .expect("send");
            cancel.cancel();

            assert_eq!(serve(&mut actor, receiver, cancel).await, ExitFirewall::Reset);
        }
    }

    // A worker in Off still needs the network's DNS servers; rules without a worker still need re-applying.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "current_thread")]
    async fn the_device_monitor_watches_while_a_worker_runs_or_rules_hold() {
        let (network_change_tx, _network_change_rx) = mpsc::unbounded_channel();
        let mut actor = Actor::new(None, ExitFirewall::Reset, false, false, network_change_tx).expect("actor");
        assert!(!actor.wants_monitor());

        actor.handle(Msg::WorkerStarted).await;
        assert!(actor.wants_monitor());
        actor.handle(Msg::WorkerExited).await;
        assert!(!actor.wants_monitor());

        actor.applied_policy = Some(TunnelAccess::Closed);
        assert!(actor.wants_monitor());
    }

    // Root may start before the network and before any tunnel: a monitor start counts as a change, without a reconnect.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "current_thread")]
    async fn a_device_monitor_start_reports_a_network_change_without_a_tunnel() {
        let (network_change_tx, mut network_change_rx) = mpsc::unbounded_channel();
        let mut actor = Actor::new(None, ExitFirewall::Reset, false, false, network_change_tx).expect("actor");
        let (sender, receiver) = mpsc::channel(4);
        let cancel = CancellationToken::new();
        sender.send(Msg::WorkerStarted).await.expect("send");
        let serving = tokio::spawn(async move { serve(&mut actor, receiver, cancel).await });

        let change = time::timeout(Duration::from_secs(5), network_change_rx.recv())
            .await
            .expect("a network change within the debounce")
            .expect("channel open");
        assert_eq!(change.session, SessionAction::Keep);

        sender
            .send(Msg::Stop {
                firewall: ExitFirewall::Reset,
            })
            .await
            .expect("send");
        assert_eq!(serving.await.expect("serve"), ExitFirewall::Reset);
    }

    #[test]
    fn route_events_do_not_trigger_a_killswitch_reapply() {
        assert!(!event_affects_firewall(&NetworkEvent::RouteAdded));
        assert!(!event_affects_firewall(&NetworkEvent::RouteRemoved));
        #[cfg(target_os = "macos")]
        assert!(!event_affects_firewall(&NetworkEvent::RouteChanged));
    }

    #[test]
    fn link_and_address_events_trigger_a_killswitch_reapply() {
        let name = "en0".to_string();
        assert!(event_affects_firewall(&NetworkEvent::LinkChanged {
            index: 1,
            name: name.clone()
        }));
        assert!(event_affects_firewall(&NetworkEvent::LinkRemoved {
            index: 1,
            name: name.clone()
        }));
        assert!(event_affects_firewall(&NetworkEvent::AddressAdded {
            index: 1,
            name: name.clone()
        }));
        assert!(event_affects_firewall(&NetworkEvent::AddressRemoved { index: 1, name }));
    }
}
