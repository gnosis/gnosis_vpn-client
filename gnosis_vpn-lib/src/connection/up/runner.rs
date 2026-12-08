//! The runner module for `core::connection::up` struct.
//! It handles state transitions up until wg tunnel initiation and forwards transition events though its channel.
//! This allows keeping the source of truth for data in `core` and avoiding structs duplication.
use backon::{FibonacciBuilder, Retryable};
use edgli::FlowControlConfig;
use edgli::hopr_lib::api::types::internal::protocol::HoprPseudonym;
use edgli::hopr_lib::exports::transport::{
    HoprSession, HoprSessionConfigurator, SessionCapabilities, SessionCapability,
};
use edgli::hopr_lib::{HopRouting, HoprSessionClientConfig};
use ipnetwork::IpNetwork;
use tokio::io::{ReadHalf, WriteHalf};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tokio_util::task::{AbortOnDropHandle, TaskTracker};

use std::fmt::{self, Display};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::time;

use crate::connection::destination::Destination;
use crate::connection::options::{Options, SurbParams, surb_config_for};
use crate::core::runner::Results;
use crate::event::RunnerToRoot;
use crate::gvpn_client::{self, Registration};
use crate::hopr::pix_chunks::PixChunks;
use crate::hopr::types::{SessionClientMetadata, SplicedWgSession};
use crate::hopr::{Hopr, HoprError};
use crate::killswitch::TunnelAccess;
use crate::wireguard::{self, WireGuard};
use crate::{ping, remote_data, wg_tunnel};

use super::{COUNTER_STALL_RECONNECT, Error, Event, Progress, Resume, Setback, root_cause};

/// State carried over from a previous connection attempt.
pub(crate) struct PreviousConnection {
    /// WireGuard public key from the previous connection to unregister during bridge cleanup.
    pub resume: Option<Resume>,
}

/// What to connect to and how to configure it, as supplied by the caller.
pub(crate) struct ConnectionSpec {
    pub destination: Destination,
    pub options: Options,
    pub wg_config: wireguard::Config,
    /// The probe's long-lived bridge session; registration runs over it and it is never closed here.
    pub bridge_session: SessionClientMetadata,
}

/// Scopes the spawned NepTUN pump task.
pub(crate) struct PumpLifecycle {
    /// Cancelled when the connection is torn down; scopes the lifetime of the
    /// spawned NepTUN pump so it stops (dropping the TUN fd and its network
    /// endpoint) on disconnect or reconnect.
    pub cancel: CancellationToken,
    /// Tracks the spawned pump task so core can wait for it to finish (and thus
    /// for the TUN fd to close) before asking root to tear down routing.
    pub tasks: TaskTracker,
    /// Core's connection generation, so a replaced attempt's pump exit is dropped.
    pub generation: u64,
}

pub(crate) struct Runner {
    destination: Destination,
    hopr: Arc<Hopr>,
    options: Options,
    wg_config: wireguard::Config,
    bridge_session: SessionClientMetadata,
    prev_conn: PreviousConnection,
    cancel: CancellationToken,
    pump_tasks: TaskTracker,
    generation: u64,
}

impl Runner {
    pub(crate) fn new(
        spec: ConnectionSpec,
        hopr: Arc<Hopr>,
        prev_conn: PreviousConnection,
        pump_lifecycle: PumpLifecycle,
    ) -> Self {
        let ConnectionSpec {
            destination,
            options,
            wg_config,
            bridge_session,
        } = spec;
        let PumpLifecycle {
            cancel,
            tasks: pump_tasks,
            generation,
        } = pump_lifecycle;
        Self {
            destination,
            hopr,
            options,
            wg_config,
            bridge_session,
            prev_conn,
            cancel,
            pump_tasks,
            generation,
        }
    }

    pub(crate) async fn start(&self, results_sender: mpsc::Sender<Results>) {
        let res = self.run(results_sender.clone()).await;
        let _ = results_sender.send(Results::ConnectionResult { res }).await;
    }

    async fn run(&self, results_sender: mpsc::Sender<Results>) -> Result<SessionClientMetadata, Error> {
        let started = Instant::now();
        let generation = self.generation;
        // 0. the relayer side-car first, alongside steps 1-3: the PIX deposit for the step 3 session goes through it
        let sidecar = AbortOnDropHandle::new(tokio::spawn(open_relayer_sidecar(
            self.hopr.clone(),
            self.destination.clone(),
            self.options.clone(),
            generation,
            results_sender.clone(),
        )));

        // 1. arm the killswitch first so leaks stop as the attempt starts; it also holds PIX deposits until the side-car is open
        let _ = results_sender
            .send(progress(generation, Progress::KillswitchLockdown))
            .await;
        request_killswitch_lockdown(TunnelAccess::Closed, &results_sender).await?;

        // 2. generate wg keys - or keep the previous ones so the exit returns the same address
        let _ = results_sender.send(progress(generation, Progress::GenerateWg)).await;
        let wg = match &self.prev_conn.resume {
            Some(resume) => {
                tracing::info!(%resume, "resuming connection with the previous key");
                resume.wireguard.clone()
            }
            None => WireGuard::from_config(self.wg_config.clone()).await?,
        };
        let public_key = wg.key_pair.public_key.clone();

        let _ = results_sender
            .send(progress(generation, Progress::WgGenerated(wg.clone())))
            .await;

        // 3. register and open the wg session beside the side-car: the exit asks for the deposit at open, the hold keeps it off the relayer until the side-car is up
        let _ = results_sender.send(progress(generation, Progress::RegisterWg)).await;
        let ping_surb_management = surb_config_for(&self.options.surb_balancing.ping)?.management;
        let sidecar_open = async {
            sidecar
                .await
                .map_err(|e| Error::Runtime(format!("relayer side-car task failed: {e}")))?
        };
        let paid_pseudonym = self.prev_conn.resume.as_ref().and_then(|r| r.paid_pseudonym);
        let (
            registration,
            GuardedWgSession {
                net_tx,
                net_rx,
                configurator,
                metadata: session,
            },
        ) = join_connect_steps(
            sidecar_open,
            register(
                &self.options,
                &self.bridge_session,
                public_key,
                generation,
                &results_sender,
            ),
            open_wg_session(
                &self.hopr,
                &self.destination,
                &self.options,
                paid_pseudonym,
                started,
                generation,
                &results_sender,
            ),
        )
        .await?;

        // 4. signal ping phase
        let _ = results_sender.send(progress(generation, Progress::OpenPing)).await;
        // Retain the configurator on `Up` (not just used once below) so core can
        // reconfigure the SURB balancer later from live telemetry.
        let _ = results_sender
            .send(progress(
                generation,
                Progress::SessionConfigurator(configurator.clone()),
            ))
            .await;

        // 5. set up the NepTUN data plane — root provisions the TUN device + routing
        //    and returns the resolved interface name; the worker then receives the
        //    TUN fd out-of-band and starts the pump. The pump's network side is the
        //    spliced session itself, driven directly by the WireGuard engine.
        let _ = results_sender
            .send(progress(generation, Progress::StaticWgTunnel))
            .await;
        let allowed_ips = parse_allowed_ips(self.wg_config.allowed_ips.as_deref());
        let interface = request_setup_tunnel(&registration, &self.wg_config, &results_sender).await?;
        let (engine, tun_reader, tun_writer) = prepare_pump(&wg, &registration, allowed_ips).await?;
        let pump_exited = CancellationToken::new();
        let handshake_done = self.spawn_pump_task(
            engine,
            net_tx,
            net_rx,
            (tun_writer, tun_reader),
            &results_sender,
            pump_exited.clone(),
        );

        // 6. let only the gateway through: user traffic must not run on a session the exit does not serve yet
        let gateway_only = TunnelAccess::GatewayOnly {
            interface: interface.clone(),
            gateway: self.options.ping_options.address,
        };
        request_killswitch_lockdown(gateway_only, &results_sender).await?;

        // 7. after the first WireGuard handshake, ping until the exit serves: under strict prepay the first answer confirms the payment; a closed session ends it
        let _ = results_sender.send(progress(generation, Progress::Ping)).await;
        let main_session_id = session
            .active_clients
            .first()
            .cloned()
            .ok_or_else(|| Error::Runtime("spliced wg session has no id".to_string()))?;
        let round_trip_time = pump_exited
            .run_until_cancelled(await_exit_serving(
                self.hopr.pix_chunks(),
                &main_session_id,
                &self.options.ping_options,
                &handshake_done,
                generation,
                &results_sender,
            ))
            .await
            .ok_or_else(|| Error::Runtime("wg pump exited during tunnel verification".to_string()))??;

        // 8. let user traffic through the tunnel
        request_killswitch_lockdown(TunnelAccess::Open { interface }, &results_sender).await?;

        // 9. adjust to main session
        let _ = results_sender
            .send(progress(generation, Progress::AdjustToMain(round_trip_time)))
            .await;
        // PIX has no live-adjust path, so it was already decided at session-open (`options.pix.ping_main`).
        let main_surb = surb_config_for(&self.options.surb_balancing.main)?;
        match (ping_surb_management, main_surb.management) {
            (Some(applied), Some(target)) => {
                // Not in the listener registry, so the target is tracked on `Up` and slewed toward gradually by `core`, instead of jumping straight to it here (which floods the response buffer at startup).
                let ramp = self.options.surb_balancing.ramp;
                let _ = results_sender
                    .send(progress(generation, Progress::SetSurbTarget { applied, target, ramp }))
                    .await;
            }
            (None, Some(target)) => {
                // No ping-tier config to ramp from - fall back to the direct jump.
                tracing::debug!("adjusting spliced wg session to main session");
                configurator
                    .update_surb_balancer_config(target)
                    .map_err(|e| HoprError::SessionNotAdjusted(e.to_string()))?;
                // Already converged, so the ramp is a no-op - this only records the setpoint for nerd-stats.
                let ramp = self.options.surb_balancing.ramp;
                let _ = results_sender
                    .send(progress(
                        generation,
                        Progress::SetSurbTarget {
                            applied: target,
                            target,
                            ramp,
                        },
                    ))
                    .await;
            }
            _ => {}
        }

        Ok(session.clone())
    }
}

impl Display for Runner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ConnectionRunner pre WireGuard {{ {} }}", self.destination)
    }
}

/// Any failed step fails the attempt; dropping the others' results closes an already opened wg session.
async fn join_connect_steps<R, S>(
    sidecar_open: impl Future<Output = Result<(), Error>>,
    registered: impl Future<Output = Result<R, Error>>,
    wg_session_open: impl Future<Output = Result<S, Error>>,
) -> Result<(R, S), Error> {
    // Only the side-car cuts the open short: without it no deposit leaves the hold, so nothing paid is lost.
    let register_and_open = async {
        let (registration, session) = tokio::join!(registered, wg_session_open);
        Ok::<_, Error>((registration?, session?))
    };
    let ((), steps) = tokio::try_join!(sidecar_open, register_and_open)?;
    Ok(steps)
}

/// A dead probe listener fails fast so `core` replaces the probe and restarts the attempt.
async fn register(
    options: &Options,
    session_client_metadata: &SessionClientMetadata,
    public_key: String,
    generation: u64,
    results_sender: &mpsc::Sender<Results>,
) -> Result<Registration, Error> {
    // A lost reply must not cost the long HTTP timeout - a retry answers in milliseconds.
    let input = gvpn_client::Input::new(
        public_key,
        session_client_metadata.bound_host,
        options.timeouts.register,
    );
    let registration = (|| async {
        tracing::debug!(?input, "attempting to register gvpn client public key");
        let client = reqwest::Client::new();
        gvpn_client::register(&client, &input).await
    })
    .retry(remote_data::backoff_expo_short_delay())
    // A local connect failure is not the exit's fault: retrying over the same listener cannot help.
    .when(|err: &gvpn_client::Error| !err.is_local_connect())
    .notify(|err: &gvpn_client::Error, dur: Duration| {
        tracing::warn!(error = ?err, "register wg pubkey failed - will retry after {:?}", dur);
        let tx = results_sender.clone();
        let payload = setback(
            generation,
            Setback::RegisterWg {
                reason: err.failure(),
                error: root_cause(err),
            },
        );
        tokio::spawn(async move {
            let _ = tx.send(payload).await;
        });
    })
    .await?;
    let _ = results_sender
        .send(progress(generation, Progress::Registered(registration.clone())))
        .await;
    Ok(registration)
}

/// The wg session, guarded from the open on: dropping it before the pump closes the session.
struct GuardedWgSession {
    net_tx: wg_tunnel::SessionSender<wg_tunnel::CloseOnDrop<WriteHalf<HoprSession>>>,
    net_rx: wg_tunnel::SessionReceiver<ReadHalf<HoprSession>>,
    configurator: HoprSessionConfigurator,
    metadata: SessionClientMetadata,
}

/// Spliced straight into the pump, so no local listener and no loopback hop.
async fn open_wg_session(
    hopr: &Hopr,
    destination: &Destination,
    options: &Options,
    paid_pseudonym: Option<HoprPseudonym>,
    started: Instant,
    generation: u64,
    results_sender: &mpsc::Sender<Results>,
) -> Result<GuardedWgSession, Error> {
    let surb = surb_config_for(&options.surb_balancing.ping)?;
    let cfg = HoprSessionClientConfig {
        capabilities: options.sessions.wg.capabilities,
        forward_path: destination.routing,
        return_path: destination.routing,
        max_surbs_per_data_packet: surb.max_surbs_per_data_packet,
        surb_management: surb.management,
        // Robust tail-tolerance profile for the WireGuard data session.
        flow_control: Some(FlowControlConfig::robust()),
        ..Default::default()
    };
    let cfg = if options.pix.ping_main.enabled {
        hopr.pix_aware_session_cfg(cfg)?
    } else {
        cfg
    };
    // One try only: exits that cannot take over the paid session refuse it, and a fresh one must not wait.
    let reused = match paid_pseudonym {
        Some(pseudonym) => {
            let reuse_cfg = HoprSessionClientConfig {
                pseudonym: Some(pseudonym),
                ..cfg.clone()
            };
            match hopr
                .open_wg_session(destination.address, destination.wg_target(), reuse_cfg)
                .await
            {
                Ok(session) => {
                    tracing::info!(%pseudonym, "reused paid session pseudonym");
                    Some(session)
                }
                Err(err) => {
                    tracing::info!(%pseudonym, error = %err, "exit refused paid session pseudonym - opening a fresh session");
                    let _ = results_sender
                        .send(progress(generation, Progress::PaidPseudonymRefused(pseudonym)))
                        .await;
                    None
                }
            }
        }
        None => None,
    };
    let spliced = match reused {
        Some(session) => session,
        None => {
            (|| async {
                tracing::debug!(%destination, "attempting to open spliced wg session");
                hopr.open_wg_session(destination.address, destination.wg_target(), cfg.clone())
                    .await
            })
            .retry(remote_data::backoff_expo_short_delay())
            .notify(|err: &HoprError, dur: Duration| {
                tracing::warn!(error = ?err, "error opening spliced wg session - will retry after {:?}", dur);
                let tx = results_sender.clone();
                let payload = setback(generation, Setback::OpenPing(root_cause(err)));
                tokio::spawn(async move {
                    let _ = tx.send(payload).await;
                });
            })
            .await?
        }
    };
    let SplicedWgSession {
        session,
        configurator,
        metadata,
    } = spliced;
    // Guarded before the next await: a failed sibling step drops this future and must not leak the session.
    let (read_half, write_half) = tokio::io::split(session);
    let guarded = GuardedWgSession {
        net_tx: wg_tunnel::SessionSender::new(wg_tunnel::CloseOnDrop::new(write_half)),
        net_rx: wg_tunnel::SessionReceiver::new(read_half),
        configurator,
        metadata,
    };
    tracing::info!(elapsed_ms = started.elapsed().as_millis(), "wg session open");
    let _ = results_sender
        .send(progress(
            generation,
            Progress::MainSessionOpen(guarded.metadata.clone()),
        ))
        .await;
    Ok(guarded)
}

/// Opens the session the PIX relayer calls take, so a deposit never waits behind the tunnel it pays for.
async fn open_relayer_sidecar(
    hopr: Arc<Hopr>,
    destination: Destination,
    options: Options,
    generation: u64,
    results_sender: mpsc::Sender<Results>,
) -> Result<(), Error> {
    let surb = surb_config_for(&options.surb_balancing.relayer)?;
    let cfg = relayer_sidecar_cfg(options.sessions.bridge.capabilities, destination.routing, surb);
    let opened = (|| async { hopr.open_relayer_sidecar(destination.address, cfg.clone()).await })
        .retry(remote_data::backoff_expo_short_delay())
        .notify(|err: &HoprError, dur: Duration| {
            tracing::warn!(error = ?err, "error opening relayer side-car - will retry after {:?}", dur);
            let tx = results_sender.clone();
            let payload = setback(generation, Setback::RelayerSidecar(root_cause(err)));
            tokio::spawn(async move {
                let _ = tx.send(payload).await;
            });
        })
        .await
        .map_err(Error::RelayerSidecar)?;
    if let Some(sidecar) = opened {
        let _ = results_sender
            .send(progress(generation, Progress::RelayerSidecar(sidecar)))
            .await;
    }
    Ok(())
}

fn relayer_sidecar_cfg(
    capabilities: SessionCapabilities,
    routing: HopRouting,
    surb: SurbParams,
) -> HoprSessionClientConfig {
    HoprSessionClientConfig {
        // A charged side-car would be gated like the session whose payment it carries.
        capabilities: capabilities - SessionCapability::UsePIX,
        forward_path: routing,
        return_path: routing,
        max_surbs_per_data_packet: surb.max_surbs_per_data_packet,
        surb_management: surb.management,
        flow_control: Some(FlowControlConfig::robust()),
        ..Default::default()
    }
}

async fn request_killswitch_lockdown(
    tunnel: TunnelAccess,
    results_sender: &mpsc::Sender<Results>,
) -> Result<(), Error> {
    let (tx, rx) = oneshot::channel();
    let _ = results_sender
        .send(Results::ConnectionRequestToRoot(RunnerToRoot::KillswitchLockdown {
            tunnel,
            resp: tx,
        }))
        .await;

    tokio::select!(
        res = rx => match res {
            Ok(Ok(interface)) => Ok(interface),
            Ok(Err(e)) => Err(Error::Routing(e)),
            Err(reason) => Err(Error::Runtime(format!("Channel closed unexpectedly: {reason}"))),
        },
        _ = tokio::time::sleep(Duration::from_secs(20)) => {
            Err(Error::Runtime("Timed out waiting for killswitch lockdown".to_string()))
        }
    )
}

/// Ask root to provision the TUN device + split-tunnel routing and return the
/// resolved interface name. No key material is sent: the WireGuard keys stay in
/// the worker, where the `WgTunnel` runs.
async fn request_setup_tunnel(
    registration: &Registration,
    wg_config: &wireguard::Config,
    results_sender: &mpsc::Sender<Results>,
) -> Result<String, Error> {
    let (tx, rx) = oneshot::channel();
    let _ = results_sender
        .send(Results::ConnectionRequestToRoot(RunnerToRoot::SetupTunnel {
            interface_address: registration.address(),
            mtu: wireguard::WG_MTU,
            dns: wg_config.dns.clone(),
            resp: tx,
        }))
        .await;

    tokio::select!(
        res = rx => match res {
            Ok(Ok(interface)) => Ok(interface),
            Ok(Err(e)) => Err(Error::Routing(e)),
            Err(reason) => Err(Error::Runtime(format!("Channel closed unexpectedly: {}", reason))),
        },
        _ = tokio::time::sleep(Duration::from_secs(20)) => {
            Err(Error::Runtime("Timed out waiting for response".to_string()))
        }
    )
}

/// Receive the TUN fd from root and build the pump's engine and TUN endpoints.
/// The network endpoint is supplied by the caller per the data-plane selection.
async fn prepare_pump(
    wg: &WireGuard,
    registration: &Registration,
    allowed_ips: Vec<IpNetwork>,
) -> Result<(wg_tunnel::WgTunnel, wg_tunnel::TunReader, wg_tunnel::TunWriter), Error> {
    // The TUN fd is delivered out-of-band by root over the dedicated fd-passing
    // socket; block for it off the async runtime.
    let tun_fd = tokio::task::spawn_blocking(crate::socket::worker::recv_tun_fd)
        .await
        .map_err(|e| Error::Runtime(format!("tun fd receive task failed: {e}")))?
        .map_err(|e| Error::Runtime(format!("failed to receive tun fd from root: {e}")))?;
    let (tun_reader, tun_writer) = wg_tunnel::tun_endpoints(tun_fd, wg_tunnel::PLATFORM_TUN_HEADER_LEN)
        .map_err(|e| Error::Runtime(format!("failed to wrap tun fd: {e}")))?;

    let preshared = registration.preshared_key();
    let preshared = if preshared.is_empty() { None } else { Some(preshared) };
    let engine = wg_tunnel::WgTunnel::new(
        &wg.key_pair.priv_key,
        &registration.server_public_key(),
        preshared.as_deref(),
        &allowed_ips,
    )
    .map_err(|e| Error::Runtime(format!("failed to build wg tunnel: {e}")))?;

    Ok((engine, tun_reader, tun_writer))
}

impl Runner {
    /// Spawn the NepTUN pump onto the connection's task tracker. The task runs
    /// until `cancel` fires (disconnect/reconnect), at which point the TUN fd and
    /// network endpoint are dropped; core waits on the tracker before asking root
    /// to tear down routing. A pump that exits on its own (WG session expiry, an
    /// endpoint closing, or a pump error) reports through the results channel so
    /// core reconnects immediately instead of waiting for a ping failure.
    /// Returns a token cancelled at the first completed WireGuard handshake.
    fn spawn_pump_task<NS, NR>(
        &self,
        engine: wg_tunnel::WgTunnel,
        mut net_tx: NS,
        net_rx: NR,
        tun: (wg_tunnel::TunWriter, wg_tunnel::TunReader),
        results_sender: &mpsc::Sender<Results>,
        pump_exited: CancellationToken,
    ) -> CancellationToken
    where
        NS: wg_tunnel::NetworkSender + 'static,
        NR: wg_tunnel::NetworkReceiver + 'static,
    {
        let (tun_writer, tun_reader) = tun;
        let cancel = self.cancel.clone();
        let generation = self.generation;
        let results_sender = results_sender.clone();
        let handshake_done = CancellationToken::new();
        let pump_handshake_done = handshake_done.clone();

        // Forwards stats samples so `wg_tunnel` stays unaware of core's Results enum.
        // Cancellable: core awaits this tracker from its own Results handler, so a blocked send would never drain.
        let (sample_tx, mut sample_rx) = mpsc::channel(4);
        let forward_results_sender = results_sender.clone();
        let forward_cancel = self.cancel.clone();
        self.pump_tasks.spawn(async move {
            forward_cancel
                .run_until_cancelled(async move {
                    while let Some(sample) = sample_rx.recv().await {
                        if forward_results_sender
                            .send(Results::WgStatsSample(sample))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                })
                .await;
        });

        self.pump_tasks.spawn(async move {
            let outcome = cancel
                .run_until_cancelled(wg_tunnel::run(
                    engine,
                    &mut net_tx,
                    net_rx,
                    tun_writer,
                    tun_reader,
                    sample_tx,
                    pump_handshake_done,
                ))
                .await;
            // Owned out here: cancellation drops `run`, and this awaited close goes through the guard, so its later drop is a no-op.
            // Bounded: a dead session can stall shutdown, and core waits on this task before reusing the TUN device.
            match time::timeout(wg_tunnel::SESSION_CLOSE_BUDGET, net_tx.close()).await {
                Ok(Err(error)) => tracing::warn!(%error, "failed to close spliced wg session"),
                Err(_) => tracing::warn!("closing spliced wg session timed out"),
                Ok(Ok(())) => {}
            }
            match pump_exit_reason(outcome) {
                None => tracing::debug!("wg pump stopped (connection cancelled)"),
                Some((reason, device_lost)) => {
                    tracing::warn!(%reason, device_lost, "wg pump exited - requesting reconnect");
                    let _ = results_sender
                        .send(Results::WgPumpExited {
                            reason,
                            device_lost,
                            generation,
                        })
                        .await;
                    // After the send: core must see the exit before the runner's ConnectionResult.
                    pump_exited.cancel();
                }
            }
        });
        handshake_done
    }
}

/// The reconnect reason and whether the TUN side is gone, or `None` for a cancelled pump (deliberate teardown).
fn pump_exit_reason(outcome: Option<Result<wg_tunnel::PumpExit, wg_tunnel::Error>>) -> Option<(String, bool)> {
    match outcome {
        None => None,
        // Only a dead TUN fd rules out reusing the device; a lost session is rebuilt on top of it.
        Some(Ok(exit)) => Some((format!("{exit:?}"), exit == wg_tunnel::PumpExit::TunClosed)),
        Some(Err(e)) => {
            let device_lost = match e {
                wg_tunnel::Error::Tun(_) => true,
                wg_tunnel::Error::Io(_)
                | wg_tunnel::Error::Key(_)
                | wg_tunnel::Error::Tunn(_)
                | wg_tunnel::Error::WireGuard(_)
                | wg_tunnel::Error::Unexpected(_) => false,
            };
            Some((e.to_string(), device_lost))
        }
    }
}

/// Parse the peer's allowed-IPs (comma-separated CIDRs) used for INGRESS filtering
/// in the `WgTunnel`. Defaults to `0.0.0.0/0` (accept all from the single server
/// peer), matching the client-side config that was replaced. Unparseable entries
/// are skipped with a warning; an empty result falls back to the default.
fn parse_allowed_ips(allowed: Option<&str>) -> Vec<IpNetwork> {
    let default: IpNetwork = "0.0.0.0/0".parse().expect("valid default cidr");
    let nets: Vec<IpNetwork> = allowed
        .unwrap_or("0.0.0.0/0")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|s| match s.parse::<IpNetwork>() {
            Ok(net) => Some(net),
            Err(e) => {
                tracing::warn!(entry = %s, %e, "ignoring unparseable allowed-ip");
                None
            }
        })
        .collect();
    if nets.is_empty() { vec![default] } else { nets }
}

async fn request_ping(
    options: &ping::Options,
    max_backoff: usize,
    generation: u64,
    results_sender: &mpsc::Sender<Results>,
) -> Result<Duration, Error> {
    (|| async {
        let (tx, rx) = oneshot::channel();
        let _ = results_sender
            .send(Results::ConnectionRequestToRoot(RunnerToRoot::Ping {
                options: options.clone(),
                resp: tx,
            }))
            .await;
        tokio::select!(
            res = rx => match res {
                Ok(Ok(duration)) => Ok(duration),
                Ok(Err(e)) => Err(Error::Ping(e)),
                Err(reason) => Err(Error::Runtime(format!("Channel closed unexpectedly: {}", reason))),
            },
            _ = tokio::time::sleep(options.timeout + Duration::from_secs(20)) => {
                Err(Error::Runtime("Timed out waiting for response".to_string()))
            }
        )
    })
    .retry(FibonacciBuilder::new().with_jitter().with_max_times(max_backoff))
    .when(|err: &Error| err.is_ping_error())
    .notify(|err: &Error, dur: Duration| {
        tracing::warn!(error = ?err, "ping request failed - will retry after {:?}", dur);
        let tx = results_sender.clone();
        let payload = setback(generation, Setback::Ping(err.message()));
        tokio::spawn(async move {
            let _ = tx.send(payload).await;
        });
    })
    .await
}

/// Failed pings a dead path gets, as before the payment wait existed.
const PING_FAILURES_BEFORE_GIVING_UP: u32 = 5;

/// Paces the payment checks while the exit holds the handshake or the pings.
const PAYMENT_WAIT_INTERVAL: Duration = Duration::from_secs(1);

/// WireGuard's own handshake give-up (`REKEY_ATTEMPT_TIME`), which persistent keepalive disables in NepTUN.
const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(90);

/// Waits for the first WireGuard handshake, then pings until the exit serves the session; failures only count while the exit is not just awaiting its deposit.
async fn await_exit_serving(
    chunks: &PixChunks,
    session_id: &str,
    options: &ping::Options,
    handshake_done: &CancellationToken,
    generation: u64,
    results_sender: &mpsc::Sender<Results>,
) -> Result<Duration, Error> {
    let mut keep_alives = ExitKeepAlives::default();
    let mut failures = 0;
    let mut reported_wait = false;
    let mut held = false;

    // Pre-handshake echoes can't be decrypted; NepTUN retries the handshake forever, so only the deadline ends a dead path.
    let mut silent_since = time::Instant::now();
    let waiting_since = time::Instant::now();
    loop {
        // Checking only after a round keeps a handshake the exit didn't hold from counting as a payment wait.
        tokio::select! {
            _ = handshake_done.cancelled() => break,
            _ = time::sleep(PAYMENT_WAIT_INTERVAL) => {}
        }
        // A non-strict exit may still answer, so a deposit outcome waits out the grace a ping used to get.
        let past_ping_grace = waiting_since.elapsed() >= options.timeout;
        if past_ping_grace && let (Some(unpaid), _) = chunks.payment_outcome(session_id) {
            return Err(Error::Payment(unpaid));
        }
        let awaiting_payment = chunks.awaiting_payment(session_id);
        let exit_talking = keep_alives.talking(chunks.surbs_consumed(session_id), Instant::now());
        let payment_hold = awaiting_payment && exit_talking;
        if payment_hold {
            silent_since = time::Instant::now();
        } else if silent_since.elapsed() >= HANDSHAKE_DEADLINE {
            return Err(Error::Ping(format!(
                "no WireGuard handshake within {}s",
                HANDSHAKE_DEADLINE.as_secs()
            )));
        }
        if payment_hold && !held {
            held = true;
            reported_wait = true;
            tracing::info!(%session_id, "exit holds the handshake until it confirms the payment");
            let _ = results_sender
                .send(progress(generation, Progress::AwaitingPayment))
                .await;
        }
    }

    loop {
        let error = match request_ping(options, 0, generation, results_sender).await {
            Ok(rtt) => {
                // Mirrors core's HoldResumed: an answer after a payment wait confirms the payment.
                if held {
                    chunks.confirm(session_id);
                }
                return Ok(rtt);
            }
            Err(error) if error.is_ping_error() => error,
            Err(error) => return Err(error),
        };
        if let (Some(unpaid), _) = chunks.payment_outcome(session_id) {
            return Err(Error::Payment(unpaid));
        }
        let awaiting_payment = chunks.awaiting_payment(session_id);
        let exit_talking = keep_alives.talking(chunks.surbs_consumed(session_id), Instant::now());
        if awaiting_payment && exit_talking {
            held = true;
            if !reported_wait {
                tracing::info!(%session_id, "holding user traffic until the exit confirms the payment");
                let _ = results_sender
                    .send(progress(generation, Progress::AwaitingPayment))
                    .await;
                reported_wait = true;
            }
            time::sleep(PAYMENT_WAIT_INTERVAL).await;
            continue;
        }
        // The setback below re-raises the issue, so a resumed wait must report itself again.
        reported_wait = false;
        failures += 1;
        if failures >= PING_FAILURES_BEFORE_GIVING_UP {
            return Err(error);
        }
        tracing::warn!(%error, failures, "ping through the tunnel failed - will retry");
        let _ = results_sender
            .send(setback(generation, Setback::Ping(error.message())))
            .await;
        time::sleep(Duration::from_secs(u64::from(failures))).await;
    }
}

/// The PIX gate parks data but not the exit's keep-alives, so their SURB use tells a payment wait from a dead path.
#[derive(Default)]
struct ExitKeepAlives {
    consumed: Option<u64>,
    grew_at: Option<Instant>,
}

impl ExitKeepAlives {
    fn talking(&mut self, consumed: Option<u64>, now: Instant) -> bool {
        let grew = match (self.consumed, consumed) {
            (Some(before), Some(after)) => after > before,
            // The first reading has nothing to compare with; it starts the silence clock.
            (None, Some(_)) => true,
            (_, None) => false,
        };
        if consumed.is_some() {
            self.consumed = consumed;
        }
        if grew {
            self.grew_at = Some(now);
        }
        self.grew_at
            .is_some_and(|at| now.duration_since(at) < COUNTER_STALL_RECONNECT)
    }
}

fn setback(generation: u64, setback: Setback) -> Results {
    Results::ConnectionEvent {
        generation,
        evt: Event::Setback(Box::new(setback)),
    }
}

fn progress(generation: u64, progress: Progress) -> Results {
    Results::ConnectionEvent {
        generation,
        evt: Event::Progress(Box::new(progress)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hopr::pix_chunks::Deposit;

    #[tokio::test(start_paused = true)]
    async fn the_wg_session_opens_without_waiting_for_the_sidecar() -> anyhow::Result<()> {
        let (sidecar_tx, sidecar_rx) = oneshot::channel::<()>();
        let (opened_tx, opened_rx) = oneshot::channel::<()>();
        let joined = tokio::spawn(join_connect_steps(
            async move {
                let _ = sidecar_rx.await;
                Ok(())
            },
            async { Ok("registration") },
            async move {
                let _ = opened_tx.send(());
                Ok("session")
            },
        ));

        opened_rx.await?;
        time::sleep(Duration::from_secs(5)).await;
        assert!(!joined.is_finished(), "the join waits for the side-car");

        let _ = sidecar_tx.send(());
        assert_eq!(joined.await??, ("registration", "session"));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_registration_lets_the_wg_session_finish_opening() -> anyhow::Result<()> {
        let (opened_tx, opened_rx) = oneshot::channel::<()>();

        let res = join_connect_steps(
            async { Ok(()) },
            async { Err::<(), _>(Error::Runtime("registration failed".to_string())) },
            async move {
                time::sleep(Duration::from_secs(2)).await;
                let _ = opened_tx.send(());
                Ok("session")
            },
        )
        .await;

        assert!(matches!(res, Err(Error::Runtime(_))));
        assert!(
            opened_rx.await.is_ok(),
            "the open published its session before the join failed"
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_sidecar_closes_the_opened_wg_session() -> anyhow::Result<()> {
        use tokio::io::AsyncReadExt;
        let (session, mut exit_side) = tokio::io::duplex(64);
        // Kept alive here so only the guard's shutdown, not dropping the whole stream, can end it.
        let (_session_read, session_write) = tokio::io::split(session);

        let res = join_connect_steps(
            async {
                time::sleep(Duration::from_secs(2)).await;
                Err(Error::Runtime("relayer side-car task failed".to_string()))
            },
            async { Ok("registration") },
            async move { Ok(wg_tunnel::CloseOnDrop::new(session_write)) },
        )
        .await;

        assert!(matches!(res, Err(Error::Runtime(_))));
        let mut buf = [0u8; 1];
        let read = time::timeout(Duration::from_secs(1), exit_side.read(&mut buf)).await??;
        assert_eq!(read, 0, "the exit side sees the session closed");
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn pings_start_only_after_the_handshake() -> anyhow::Result<()> {
        let (results_sender, mut results) = mpsc::channel(16);
        let handshake_done = CancellationToken::new();
        let serving = tokio::spawn({
            let handshake_done = handshake_done.clone();
            async move {
                let options = ping::Options::default();
                await_exit_serving(
                    &PixChunks::default(),
                    "s1",
                    &options,
                    &handshake_done,
                    0,
                    &results_sender,
                )
                .await
            }
        });

        time::sleep(PAYMENT_WAIT_INTERVAL * 5).await;
        assert!(results.try_recv().is_err(), "no ping before the handshake");
        assert!(!serving.is_finished());

        handshake_done.cancel();
        let Some(Results::ConnectionRequestToRoot(RunnerToRoot::Ping { resp, .. })) = results.recv().await else {
            anyhow::bail!("expected a ping request after the handshake");
        };
        let rtt = Duration::from_millis(42);
        let _ = resp.send(Ok(rtt));
        assert_eq!(serving.await??, rtt);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_handshake_that_never_comes_ends_the_wait() {
        let (results_sender, mut results) = mpsc::channel(16);
        let serving = tokio::spawn(async move {
            let options = ping::Options::default();
            let handshake_done = CancellationToken::new();
            await_exit_serving(
                &PixChunks::default(),
                "s1",
                &options,
                &handshake_done,
                0,
                &results_sender,
            )
            .await
        });

        time::sleep(HANDSHAKE_DEADLINE - PAYMENT_WAIT_INTERVAL * 2).await;
        assert!(!serving.is_finished());

        // Bounded, since a paused clock auto-advances to whatever deadline the wait has.
        let ended = time::timeout(PAYMENT_WAIT_INTERVAL * 3, serving).await;
        assert!(matches!(ended, Ok(Ok(Err(Error::Ping(_))))));
        assert!(results.try_recv().is_err(), "no ping without a handshake");
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_deposit_waits_out_the_ping_grace() {
        let (results_sender, _results) = mpsc::channel(16);
        let options = ping::Options::default();
        let grace = options.timeout;
        let serving = tokio::spawn(async move {
            let handshake_done = CancellationToken::new();
            let chunks = PixChunks::with_failed_deposit("s1");
            await_exit_serving(&chunks, "s1", &options, &handshake_done, 0, &results_sender).await
        });

        time::sleep(grace - PAYMENT_WAIT_INTERVAL * 2).await;
        assert!(!serving.is_finished());

        // Bounded, since a paused clock auto-advances to whatever deadline the wait has.
        let ended = time::timeout(PAYMENT_WAIT_INTERVAL * 3, serving).await;
        assert!(matches!(ended, Ok(Ok(Err(Error::Payment(Deposit::Failed))))));
    }

    #[test]
    fn exit_keep_alives_count_as_talking_until_they_stop_for_the_stall_threshold() {
        let start = Instant::now();
        let mut keep_alives = ExitKeepAlives::default();
        assert!(keep_alives.talking(Some(10), start));
        assert!(keep_alives.talking(Some(10), start + Duration::from_secs(5)));
        assert!(keep_alives.talking(Some(12), start + Duration::from_secs(15)));
        assert!(keep_alives.talking(Some(12), start + Duration::from_secs(34)));
        assert!(!keep_alives.talking(Some(12), start + COUNTER_STALL_RECONNECT + Duration::from_secs(15)));
    }

    #[test]
    fn an_exit_without_telemetry_is_not_talking() {
        let mut keep_alives = ExitKeepAlives::default();
        assert!(!keep_alives.talking(None, Instant::now()));
    }

    #[test]
    fn relayer_sidecar_never_pays() -> anyhow::Result<()> {
        let capabilities = SessionCapability::Segmentation | SessionCapability::UsePIX;
        let surb = SurbParams {
            management: None,
            max_surbs_per_data_packet: 1,
        };
        let cfg = relayer_sidecar_cfg(capabilities, HopRouting::try_from(1)?, surb);
        assert!(!cfg.capabilities.contains(SessionCapability::UsePIX));
        assert!(cfg.capabilities.contains(SessionCapability::Segmentation));
        Ok(())
    }

    #[test]
    fn pump_exit_reason_none_for_cancellation() {
        // A cancelled pump (deliberate teardown) reports no reason, so core does not
        // reconnect.
        assert!(pump_exit_reason(None).is_none());
    }

    #[test]
    fn pump_exit_reason_names_the_exit_variant() {
        // A clean pump exit reports a reason naming the variant, driving a reconnect.
        assert_eq!(
            pump_exit_reason(Some(Ok(wg_tunnel::PumpExit::DecapStalled))),
            Some(("DecapStalled".to_string(), false))
        );
        assert_eq!(
            pump_exit_reason(Some(Ok(wg_tunnel::PumpExit::Expired))),
            Some(("Expired".to_string(), false))
        );
    }

    #[test]
    fn pump_exit_reason_flags_a_lost_device() {
        assert_eq!(
            pump_exit_reason(Some(Ok(wg_tunnel::PumpExit::TunClosed))),
            Some(("TunClosed".to_string(), true))
        );
    }

    #[test]
    fn pump_exit_reason_carries_the_error_message() {
        let (reason, _) = pump_exit_reason(Some(Err(wg_tunnel::Error::Unexpected("boom")))).expect("a reason");
        assert!(reason.contains("boom"), "reason should surface the error: {reason}");
    }

    #[test]
    fn pump_exit_reason_flags_only_tun_errors_as_a_lost_device() {
        let io = || std::io::Error::new(std::io::ErrorKind::TimedOut, "endpoint write timed out");
        let device_lost = |e| pump_exit_reason(Some(Err(e))).expect("a reason").1;
        assert!(device_lost(wg_tunnel::Error::Tun(io())));
        assert!(!device_lost(wg_tunnel::Error::Io(io())));
        assert!(!device_lost(wg_tunnel::Error::Unexpected("boom")));
    }

    fn nets(s: &[&str]) -> Vec<IpNetwork> {
        s.iter().map(|n| n.parse().expect("valid cidr")).collect()
    }

    #[test]
    fn allowed_ips_default_to_accept_all_when_unset() {
        assert_eq!(parse_allowed_ips(None), nets(&["0.0.0.0/0"]));
    }

    #[test]
    fn allowed_ips_parse_a_comma_separated_list() {
        assert_eq!(
            parse_allowed_ips(Some("10.128.0.0/9,192.168.0.1/32")),
            nets(&["10.128.0.0/9", "192.168.0.1/32"])
        );
    }

    #[test]
    fn allowed_ips_tolerate_whitespace_and_empty_entries() {
        assert_eq!(
            parse_allowed_ips(Some(" 10.128.0.0/9 , ,192.168.0.1/32 ")),
            nets(&["10.128.0.0/9", "192.168.0.1/32"])
        );
    }

    #[test]
    fn allowed_ips_skip_unparseable_entries() {
        assert_eq!(
            parse_allowed_ips(Some("10.128.0.0/9,not-a-cidr")),
            nets(&["10.128.0.0/9"])
        );
    }

    #[test]
    fn allowed_ips_fall_back_to_default_when_nothing_parses() {
        assert_eq!(parse_allowed_ips(Some("not-a-cidr,also/bad")), nets(&["0.0.0.0/0"]));
        assert_eq!(parse_allowed_ips(Some("")), nets(&["0.0.0.0/0"]));
    }

    #[test]
    fn allowed_ips_parse_mixed_ipv4_and_ipv6_cidrs() {
        assert_eq!(
            parse_allowed_ips(Some("10.128.0.0/9, fd00::/8 , 2001:db8::1/128")),
            nets(&["10.128.0.0/9", "fd00::/8", "2001:db8::1/128"])
        );
    }
}
