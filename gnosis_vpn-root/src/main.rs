use backon::ExponentialBackoff;
use gnosis_vpn_lib::logging::LogReloadHandle;
use notify::{Event, EventKind, RecursiveMode, Watcher};
use tokio::fs;
use tokio::io::{self, AsyncBufReadExt, AsyncWriteExt, BufReader, BufWriter, WriteHalf};
use tokio::net::unix::OwnedWriteHalf;
use tokio::net::{UnixListener as TokioUnixListener, UnixStream as TokioUnixStream};
use tokio::process::Command as TokioCommand;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time;
use tokio_util::sync::CancellationToken;

use std::collections::HashMap;
use std::fs::File;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{self, Stdio};
use std::time::Duration;

use gnosis_vpn_ipc::{self as ipc, Reply, Request, Response, ServiceError};
use gnosis_vpn_lib::command::{CommandRoute, RootCommand, WorkerCommand};
use gnosis_vpn_lib::config::{self, Config};
use gnosis_vpn_lib::event::{RequestToRoot, ResponseFromRoot, RootToWorker, WorkerToRoot};
use gnosis_vpn_lib::killswitch::{PfWasEnabled, TunnelAccess};
use gnosis_vpn_lib::worker::{self, WorkerOwner};
#[cfg(target_os = "macos")]
use gnosis_vpn_lib::worker_identity;
use gnosis_vpn_lib::{dirs, hopr, logging, ping, socket};

use killswitch_policy::{
    LockdownEffect, Markers, PersistedKillswitch, Secured, StartupPlan, StopOutcome, StopSignal, SystemState,
    WorkerExitAction,
};
use routing_actor::ExitFirewall;

mod cli;
mod device_monitor;
mod killswitch_policy;
mod network_info;
mod routing;
mod routing_actor;
mod traffic;
mod wan_dns;
#[cfg(target_os = "linux")]
mod worker_cgroup;

// Avoid musl's default allocator due to degraded performance
// https://nickb.dev/blog/default-musl-allocator-considered-harmful-to-performance
#[cfg(target_os = "linux")]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub const ENV_VAR_PID_FILE: &str = "GNOSISVPN_PID_FILE";
const DAEMON_LOCK_FILE: &str = "daemon.lock";

fn try_acquire_daemon_lock_at(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive).map_err(std::io::Error::from)?;
    Ok(file)
}

struct DaemonState {
    cli: cli::Cli,
    worker_binary: PathBuf,
    /// Whose worker runs or is still shutting down; outlives `worker_child` until forgotten.
    worker_owner: Option<WorkerOwner>,
    /// Whose killswitch is armed; outlives a crashed owner so no other user can lift it.
    killswitch_holder: Option<u32>,
    /// The WAN link's DNS servers as last read; the worker resolves its WAN names with them.
    wan_dns: Vec<IpAddr>,
    /// The config file as read; workers run [`DaemonState::effective_config`].
    config: Config,
    /// The mode the app asked for; a restarted service takes it from the persisted target, else runs normal mode.
    mode: ipc::Mode,
    /// The mode the last worker started in; a target it accepted only exists in that mode.
    worker_mode: Option<ipc::Mode>,
    config_path: PathBuf,
    reload_handle: Option<LogReloadHandle>,
    shutdown_ongoing: Shutdown,
    // keep track of the current target for restore/restart/reload logic
    target_dest_id: Option<String>,
    /// Mirrors core's `IdleHold`: a user probe runs.
    probe_held: bool,
    /// The last Suspend/Resume sent, so `sync_idle_hold` sends only changes.
    countdown_suspended: bool,
    /// The idle countdown of the owner's last StartClient; saved with the target.
    keepalive: Duration,
    // used to forward messages incoming on unix socket to worker process
    incoming_worker_channel: (mpsc::Sender<String>, mpsc::Receiver<String>),
    // optional worker paramters set after construction
    worker_child: Option<WorkerChild>,
    // status code channel for when the worker process exits
    worker_exit_channel: (mpsc::Sender<process::ExitStatus>, mpsc::Receiver<process::ExitStatus>),
    // keep track of longer running root tasks
    ping_tasks: JoinSet<(u64, Result<Duration, String>)>,
    // External socket commands need an internal mapping:
    // root process will keep track of worker requests and map their responses
    // so that the requesting stream on the socket receives it's answer
    pending_response_counter: u64,
    /// The last command id issued before the latest lift; a Connect accepted up to it was withdrawn.
    lifted_through_id: u64,
    /// The id of the last Connect sent to the worker; past a lift, its block request may arm.
    connect_issued_id: u64,
    pending_responses: HashMap<u64, oneshot::Sender<Reply>>,
    // keepalive instructions from service to timer loop
    keep_alive_instruction_sender: mpsc::Sender<KeepAliveInstruction>,
    routing_actor_sender: mpsc::Sender<routing_actor::Msg>,
    traffic: traffic::TrafficService,
    /// What survives this process; every change is written to `state_dir`.
    persisted: PersistedKillswitch,
    state_dir: PathBuf,
    /// What `Status.killswitch` reports.
    policy: ipc::Policy,
    /// Decided at the first stop signal, before any teardown.
    stop_outcome: Option<StopOutcome>,
    respawn_backoff: ExponentialBackoff,
    /// When a backoff respawn is due; Disconnect and StopClient cancel it.
    respawn_at: Option<time::Instant>,
    /// `daemon` keeps the mark program attached for this root's lifetime.
    #[cfg(target_os = "linux")]
    worker_cgroup_dir: PathBuf,
    /// The only gid pf passes; the installer picks it.
    #[cfg(target_os = "macos")]
    worker_gid: u32,
    /// Why the last killswitch write failed; every later write stores the whole state again.
    state_not_saved: Option<String>,
    /// The state file failed to load at startup; only a lift or uninstall may replace it.
    state_unreadable: bool,
}

#[derive(Debug, Clone, Copy)]
enum Shutdown {
    Worker,
    RestartWorker,
    Service,
    None,
}

enum SignalMessage {
    Shutdown(StopSignal),
    RotateLogs,
}

struct SocketCmd {
    request: Request,
    resp: oneshot::Sender<Reply>,
    /// Kernel-reported uid of the socket peer; the ownership gate trusts nothing else.
    peer_uid: u32,
}

struct WorkerChild {
    socket_writer: BufWriter<WriteHalf<TokioUnixStream>>,
    cancel: CancellationToken,
    /// Parent end of the dedicated fd-passing socket; used to hand the TUN device
    /// fd to the worker via `SCM_RIGHTS` (kept blocking for a blocking `sendmsg`).
    tun_fd_socket: UnixStream,
    /// The worker's end of the fd-passing socket. Root must keep this open for the
    /// worker's lifetime: on macOS, closing a socket end while its `SCM_RIGHTS`
    /// copy is still in flight (the bootstrap message sent before the worker
    /// spawns) corrupts the kernel's accounting for the socketpair, after which
    /// every `sendmsg` carrying rights over `tun_fd_socket` fails with `EINVAL`
    /// (see gnosis_vpn-root/tests/tun_fd_pass.rs). There is no consumption ack to
    /// close on, so it is held until the worker exits.
    _child_tun_socket: UnixStream,
    /// SIGKILLs the worker; its exit is still reported through the exit channel.
    kill: CancellationToken,
}

#[derive(Debug)]
enum KeepAliveInstruction {
    /// First start: store duration and begin countdown.
    Ignite(Duration),
    /// Connected: halt countdown and mark as suspended.
    /// A Restart while suspended is a no-op, so the unconditional
    /// post-command Restart in incoming_socket_command cannot accidentally
    /// re-enable the timer while the VPN tunnel is active.
    Suspend,
    /// Disconnected: un-suspend and restart countdown from stored duration.
    Resume,
    /// Activity while not suspended: reset countdown to stored duration.
    Restart,
    /// A repeated start-client: store the new duration, a running countdown restarts with it.
    SetDuration(Duration),
}

async fn signal_channel() -> Result<(CancellationToken, mpsc::Receiver<SignalMessage>), exitcode::ExitCode> {
    let (sender, receiver) = mpsc::channel(32);
    let mut sigint = signal(SignalKind::interrupt()).map_err(|error| {
        tracing::error!(?error, "error setting up SIGINT handler");
        exitcode::IOERR
    })?;
    let mut sigterm = signal(SignalKind::terminate()).map_err(|error| {
        tracing::error!(?error, "error setting up SIGTERM handler");
        exitcode::IOERR
    })?;
    let mut sighup = signal(SignalKind::hangup()).map_err(|error| {
        tracing::error!(?error, "error setting up SIGHUP handler");
        exitcode::IOERR
    })?;
    let mut sigusr1 = signal(SignalKind::user_defined1()).map_err(|error| {
        tracing::error!(?error, "error setting up SIGUSR1 handler");
        exitcode::IOERR
    })?;

    let cancel = CancellationToken::new();
    let owned_cancel = cancel.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                Some(_) = sigint.recv() => {
                    tracing::info!("received SIGINT");
                    let _ =  sender.send(SignalMessage::Shutdown(StopSignal::Terminate)).await;
                },
                Some(_) = sigterm.recv() => {
                    tracing::info!("received SIGTERM");
                    let _ =  sender.send(SignalMessage::Shutdown(StopSignal::Terminate)).await;
                },
                Some(_) = sigusr1.recv() => {
                    tracing::info!("received SIGUSR1");
                    let _ =  sender.send(SignalMessage::Shutdown(StopSignal::Restart)).await;
                },
                Some(_) = sighup.recv() => {
                    tracing::info!("received SIGHUP");
                    let _ =  sender.send(SignalMessage::RotateLogs).await;
                }
                _ = cancel.cancelled() => {
                    tracing::info!("signal channel received cancellation");
                    break;
                }
                else => {
                    tracing::warn!("signal channel streams closed");
                    break;
                }
            }
        }
    });

    tracing::info!("signal handlers set up for SIGINT, SIGTERM, SIGUSR1 and SIGHUP");
    Ok((owned_cancel, receiver))
}

/// Serves one connection: each request line is answered in order until the caller hangs up.
async fn incoming_on_root_socket(stream: TokioUnixStream, socket_cmd_sender: mpsc::Sender<SocketCmd>) {
    let peer_uid = match stream.peer_cred() {
        Ok(cred) => cred.uid(),
        Err(err) => {
            tracing::error!(error = ?err, "failed to read socket peer credentials - dropping connection");
            return;
        }
    };
    let (socket_reader_half, socket_writer_half) = stream.into_split();
    let mut lines = BufReader::new(socket_reader_half).lines();
    let mut writer = BufWriter::new(socket_writer_half);
    loop {
        let line = match lines.next_line().await {
            Ok(Some(line)) => line,
            Ok(None) => return,
            Err(err) => {
                tracing::error!(error = ?err, "error reading from socket");
                return;
            }
        };
        let reply = match ipc::decode_request(&line) {
            Ok(request) => {
                tracing::debug!(?request, "received socket request");
                let (resp_sender, resp_receiver) = oneshot::channel();
                let socket_cmd = SocketCmd {
                    request,
                    resp: resp_sender,
                    peer_uid,
                };
                if let Err(err) = socket_cmd_sender.send(socket_cmd).await {
                    tracing::error!(error = ?err, "failed to send socket request to main loop");
                    return;
                }
                match resp_receiver.await {
                    Ok(reply) => reply,
                    Err(err) => {
                        tracing::error!(error = ?err, "socket request response channel closed");
                        return;
                    }
                }
            }
            Err(error) => {
                tracing::warn!(%error, "refusing socket request");
                Reply::Err { error }
            }
        };
        if let Err(err) = send_to_socket(&reply, &mut writer).await {
            tracing::error!(error = ?err, "failed to send reply to socket");
            return;
        }
    }
}

async fn socket_listener(
    socket_path: &Path,
) -> Result<(CancellationToken, mpsc::Receiver<SocketCmd>), exitcode::ExitCode> {
    // The daemon lock guarantees no other instance is running, so a leftover
    // socket file is always stale — remove it without pinging.
    match socket_path.try_exists() {
        Ok(true) => {
            fs::remove_file(socket_path).await.map_err(|e| {
                tracing::error!(error = ?e, "error removing stale socket file");
                exitcode::IOERR
            })?;
        }
        Ok(false) => (),
        Err(e) => {
            tracing::error!(error = ?e, "error checking socket path");
            return Err(exitcode::IOERR);
        }
    };

    if let Some(socket_dir) = socket_path.parent() {
        fs::create_dir_all(socket_dir).await.map_err(|e| {
            tracing::error!(error = %e, "error creating socket directory");
            exitcode::IOERR
        })?;
    }

    let listener = TokioUnixListener::bind(socket_path).map_err(|e| {
        tracing::error!(error = ?e, "error binding socket");
        exitcode::OSFILE
    })?;

    // update permissions to allow unprivileged access
    fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o666))
        .await
        .map_err(|e| {
            tracing::error!(error = ?e, "error setting socket permissions");
            exitcode::NOPERM
        })?;

    let mut ongoing = JoinSet::new();
    let cancel = CancellationToken::new();
    let owned_cancel = cancel.clone();
    let (sender, receiver) = mpsc::channel(32);
    tokio::spawn(async move {
        loop {
            let cloned_sender = sender.clone();
            tokio::select! {
                Ok((stream, _addr)) = listener.accept() => {
                    ongoing.spawn(incoming_on_root_socket(stream, cloned_sender));
                },
                _ = cancel.cancelled() => {
                    tracing::debug!("socket listener received cancellation");
                    ongoing.shutdown().await;
                    break;
                }
                else => {
                    tracing::warn!("socket listener streams closed");
                    break;
                }

            }
        }
    });

    Ok((owned_cancel, receiver))
}

pub async fn config_watcher(
    config_path: PathBuf,
) -> Result<(CancellationToken, mpsc::Receiver<()>), exitcode::ExitCode> {
    let parent = match config_path.parent() {
        Some(parent) => parent,
        None => {
            tracing::error!(config_path = %config_path.display(), "config path has no parent directory");
            return Err(exitcode::IOERR);
        }
    };

    let config_file = config_path.clone();
    // Bridge from sync OS thread to async Tokio task
    let (notify_tx, mut notify_rx) = mpsc::unbounded_channel();
    let mut watcher = notify::recommended_watcher(move |res: notify::Result<Event>| {
        if let Ok(event) = res
            && event.paths.iter().any(|path| path == &config_file)
        {
            match event.kind {
                EventKind::Modify(_data) => {
                    let _ = notify_tx.send(());
                }
                EventKind::Create(_data) => {
                    let _ = notify_tx.send(());
                }
                _ => {}
            }
        }
    })
    .map_err(|e| {
        tracing::error!(error = ?e, "error setting up config file watcher");
        exitcode::IOERR
    })?;

    let cancel = CancellationToken::new();
    let owned_cancel = cancel.clone();
    watcher.watch(parent, RecursiveMode::NonRecursive).map_err(|e| {
        tracing::error!(error = ?e, "error watching config file");
        exitcode::IOERR
    })?;
    tracing::info!(config_path = %config_path.display(), "watching config file for changes");

    let (sender, receiver) = mpsc::channel(1);
    let debounce_duration = Duration::from_millis(250);
    tokio::spawn(async move {
        // keep watcher alive
        let _watcher = watcher;
        loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    tracing::debug!("config watcher received cancellation.");
                    return;
                }
                Some(_) = notify_rx.recv() => {
                    // create second debounce loop
                    let debounce_timeout = time::sleep(debounce_duration);
                    tokio::pin!(debounce_timeout);
                    loop {
                        tokio::select! {
                            _ = cancel.cancelled() => {
                                tracing::debug!("config watcher received cancellation during debounce.");
                                return;
                            }
                            _ = debounce_timeout.as_mut() => {
                                let _ = sender.send(()).await;
                                break;
                            }
                            Some(_) = notify_rx.recv() => {
                                debounce_timeout.as_mut().reset(time::Instant::now() + debounce_duration);
                            }
                        }
                    }
                }
            }
        }
    });

    Ok((owned_cancel, receiver))
}

async fn keep_alive_timer(
    mut keep_alive_instruction_receiver: mpsc::Receiver<KeepAliveInstruction>,
) -> Result<(CancellationToken, mpsc::Receiver<Duration>), exitcode::ExitCode> {
    let cancel = CancellationToken::new();
    let owned_cancel = cancel.clone();
    let (sender, receiver) = mpsc::channel(1);
    tokio::spawn(async move {
        let mut active = false;
        let mut suspended = false;
        let mut dur = Duration::ZERO;
        let keepalive = time::sleep(dur);
        tokio::pin!(keepalive);
        loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    tracing::debug!("keep alive timer received cancellation.");
                    return;
                }
                Some(msg) = keep_alive_instruction_receiver.recv() => {
                    match msg {
                        KeepAliveInstruction::Ignite(duration) => {
                            // Clients repeat StartClient while a worker failure lasts; only a new countdown is news.
                            let is_repeat = (active || suspended) && duration == dur;
                            if is_repeat {
                                tracing::debug!(?duration, "ignite keep alive timer");
                            } else {
                                tracing::info!(?duration, "ignite keep alive timer");
                            }
                            active = true;
                            suspended = false;
                            dur = duration;
                            keepalive.as_mut().reset(time::Instant::now() + dur);
                        }
                        KeepAliveInstruction::Suspend => {
                            tracing::debug!("suspend keep alive timer");
                            active = false;
                            suspended = true;
                            keepalive.as_mut().reset(time::Instant::now());
                        }
                        KeepAliveInstruction::Resume => {
                            tracing::debug!(?dur, "resume keep alive timer");
                            active = true;
                            suspended = false;
                            keepalive.as_mut().reset(time::Instant::now() + dur);
                        }
                        KeepAliveInstruction::SetDuration(duration) => {
                            tracing::info!(?duration, suspended, "update keep alive duration");
                            dur = duration;
                            if active {
                                keepalive.as_mut().reset(time::Instant::now() + dur);
                            }
                        }
                        KeepAliveInstruction::Restart => {
                            // no-op while suspended: the VPN tunnel is active,
                            // we must not restart the idle countdown
                            if !suspended {
                                tracing::trace!(?dur, "restart keep alive timer");
                                active = true;
                                keepalive.as_mut().reset(time::Instant::now() + dur);
                            }
                        }
                    }
                }
                _ = keepalive.as_mut(), if active => {
                    active = false;
                    let _ = sender.send(dur).await;
                }
            }
        }
    });

    Ok((owned_cancel, receiver))
}

async fn daemon(args: cli::Cli) -> Result<(), exitcode::ExitCode> {
    // Checked as root once; whether an owner may execute it is probed at every spawn.
    let worker_binary = worker::resolve_binary(&args.worker_binary).map_err(|error| {
        eprintln!("error locating worker binary: {error}");
        exitcode::NOINPUT
    })?;

    // setup logging
    let reload_handle = setup_logging(args.log_file.as_deref());

    // introduce ourself in the logs
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        "starting {}",
        env!("CARGO_PKG_NAME")
    );

    // This fixed lock guards global recovery and networking state. It must be held
    // before the startup sweep, including when an alternate socket path is used.
    let lock_path = dirs::runtime_file(DAEMON_LOCK_FILE);
    let _daemon_lock = try_acquire_daemon_lock_at(&lock_path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::WouldBlock {
            tracing::error!("system service is already running - cannot start another instance");
            exitcode::TEMPFAIL
        } else {
            tracing::error!(%error, path = %lock_path.display(), "failed to acquire daemon lock");
            exitcode::IOERR
        }
    })?;

    // Before any spawn: the worker is let out only by this identity.
    #[cfg(target_os = "linux")]
    let worker_cgroup = worker_cgroup::WorkerCgroup::install().map_err(|error| {
        tracing::error!(%error, "unable to set up the worker cgroup");
        exitcode::UNAVAILABLE
    })?;
    #[cfg(target_os = "macos")]
    let worker_gid = args.worker_gid;
    #[cfg(target_os = "macos")]
    worker_identity::check_gid_unclaimed_in_directory(worker_gid)
        .await
        .map_err(|error| {
            tracing::error!(%error, worker_gid, "refusing a worker gid another account can take");
            exitcode::CONFIG
        })?;

    // Markers describe the previous stop only.
    let state_dir = killswitch_policy::state_dir();
    killswitch_policy::consume_markers_at(&state_dir);
    let loaded = killswitch_policy::load_at(&state_dir);
    if let Err(error) = &loaded {
        tracing::error!(%error, "persisted killswitch state is unreadable - staying blocked until Disconnect");
    }
    let startup_plan = killswitch_policy::startup_plan(&loaded);
    let lan_lockdown = killswitch_policy::lan_lockdown_in_force(&loaded);
    let persisted = loaded.ok().flatten().unwrap_or_default();
    // After a reboot on macOS no firewall is left, so traffic flows until root blocks.
    let keeps_block = startup_plan.keeps_block();
    let leftover_killswitch = if keeps_block {
        ExitFirewall::Keep
    } else {
        ExitFirewall::Reset
    };

    // Sweep persistent tunnel side effects left behind if a previous root exited
    // without tearing down its tunnel.
    let mut recovery_state = routing::sweep::startup_sweep(leftover_killswitch).await;
    if keeps_block {
        recovery_state = block_now(
            recovery_state,
            lan_lockdown,
            #[cfg(target_os = "macos")]
            worker_gid,
        )
        .unwrap_or_else(|error| {
            tracing::error!(%error, "failed to apply the startup block ahead of the config");
            recovery_state
        });
    }

    let network_info = network_info::NetworkInfo::gather().await;
    tracing::info!(%network_info, "host network info");

    // Before blokli, whose startup query honors the configured request timeout.
    let config_path = match args.config_path.canonicalize() {
        Ok(path) => path,
        Err(e) => {
            tracing::error!(config_path = %args.config_path.display(), error = %e, "error during canonicalization");
            return Err(exitcode::IOERR);
        }
    };

    let config = config::read(config_path.as_path()).await.map_err(|err| {
        tracing::error!(error = ?err, "unable to read initial configuration file");
        exitcode::NOINPUT
    })?;

    // Write root pidfile for the newsyslog service to send signals to
    write_pidfile(&args.pid_file).await?;

    // set up signal handlers
    let (cancel_signal_handlers, signal_receiver) = signal_channel().await?;

    // Before any Blokli contact, or an unreachable Blokli reads as a stopped service to every client.
    let socket_path = args.socket_path.clone();
    let (cancel_socket_listener, socket_listener) = socket_listener(&args.socket_path).await?;

    // set up config file watcher
    let (cancel_config_watcher, config_receiver) = config_watcher(config_path.clone()).await?;

    // set up keepalive timer
    let (keep_alive_instruction_sender, keep_alive_instruction_receiver) = mpsc::channel(32);
    let (cancel_keep_alive_timer, keep_alive_expired) = keep_alive_timer(keep_alive_instruction_receiver).await?;

    let (network_change_tx, network_change_rx) = mpsc::unbounded_channel();

    let cancel_routing_actor = CancellationToken::new();
    let (routing_actor_sender, routing_actor_handle) = routing_actor::start(
        cancel_routing_actor.clone(),
        network_change_tx,
        recovery_state,
        leftover_killswitch,
        lan_lockdown,
        persisted.settings.allow_tailnet,
        #[cfg(target_os = "macos")]
        worker_gid,
    )
    .map_err(|error| {
        tracing::error!(?error, "failed to initialize firewall");
        exitcode::UNAVAILABLE
    })?;

    let mut state = DaemonState {
        cli: args,
        worker_binary,
        worker_owner: None,
        killswitch_holder: None,
        wan_dns: Vec::new(),
        config,
        mode: ipc::Mode::Normal,
        config_path,
        incoming_worker_channel: mpsc::channel(32),
        pending_response_counter: 0,
        lifted_through_id: 0,
        connect_issued_id: 0,
        pending_responses: HashMap::new(),
        ping_tasks: JoinSet::new(),
        reload_handle,
        shutdown_ongoing: Shutdown::None,
        target_dest_id: None,
        worker_mode: None,
        probe_held: false,
        countdown_suspended: false,
        keepalive: Duration::ZERO,
        worker_child: None,
        worker_exit_channel: mpsc::channel(1),
        keep_alive_instruction_sender,
        routing_actor_sender,
        traffic: traffic::TrafficService::new(),
        persisted,
        state_dir,
        policy: ipc::Policy::Off,
        stop_outcome: None,
        respawn_backoff: killswitch_policy::respawn_backoff(),
        respawn_at: None,
        #[cfg(target_os = "linux")]
        worker_cgroup_dir: worker_cgroup.dir().to_path_buf(),
        #[cfg(target_os = "macos")]
        worker_gid,
        state_not_saved: None,
        state_unreadable: false,
    };
    state.apply_startup_plan(startup_plan).await;
    let res = state
        .daemon_loop(
            signal_receiver,
            socket_listener,
            config_receiver,
            keep_alive_expired,
            network_change_rx,
        )
        .await;

    // cancel running tasks and run teardown logic
    state.teardown().await;
    state.finish_killswitch().await;
    cancel_routing_actor.cancel();
    cancel_socket_listener.cancel();
    cancel_signal_handlers.cancel();
    cancel_config_watcher.cancel();
    cancel_keep_alive_timer.cancel();
    let _ = routing_actor_handle.await;

    // remove socket file
    let _ = fs::remove_file(&socket_path).await.map_err(|err| {
        tracing::error!(error = ?err, "failed removing socket on shutdown");
    });

    res
}

async fn send_to_worker(
    msg: RootToWorker,
    writer: &mut BufWriter<WriteHalf<TokioUnixStream>>,
) -> Result<(), exitcode::ExitCode> {
    let serialized = serde_json::to_string(&msg).map_err(|err| {
        tracing::error!(msg = ?msg, error = ?err, "failed to serialize message");
        exitcode::DATAERR
    })?;
    writer.write_all(serialized.as_bytes()).await.map_err(|err| {
        tracing::error!(serialized = ?serialized, error = ?err, "error writing to UnixStream pair write half");
        exitcode::IOERR
    })?;
    writer.write_all(b"\n").await.map_err(|err| {
        tracing::error!(error = ?err, "error appending newline to UnixStream pair write half");
        exitcode::IOERR
    })?;
    writer.flush().await.map_err(|err| {
        tracing::error!(error = ?err, "error flushing UnixStream pair write half");
        exitcode::IOERR
    })?;
    Ok(())
}

/// Send to the worker, tolerating failure.
///
/// `worker_child` being `Some` does not guarantee a writable peer: the worker
/// process can die at any moment, and its exit is only observed asynchronously
/// (`incoming_worker_exit`, which restarts it). A message that races that window
/// must not take the daemon down with it - the send is logged and reported as
/// `false`, and recovery is left to the exit handler.
async fn send_to_worker_lossy(msg: RootToWorker, writer: &mut BufWriter<WriteHalf<TokioUnixStream>>) -> bool {
    match send_to_worker(msg, writer).await {
        Ok(()) => true,
        Err(_) => {
            tracing::warn!("send to worker failed; leaving recovery to the worker exit handler");
            false
        }
    }
}

async fn run_blocking_io<T>(operation: impl FnOnce() -> io::Result<T> + Send + 'static) -> io::Result<T>
where
    T: Send + 'static,
{
    tokio::task::spawn_blocking(operation).await.map_err(io::Error::other)?
}

async fn send_fd_async(sock: UnixStream, fd: OwnedFd) -> io::Result<()> {
    run_blocking_io(move || gnosis_vpn_lib::socket::fd_passing::send_fd(&sock, &fd)).await
}

/// How long to wait before retrying a failed TUN fd handoff.
const FD_SEND_RETRY_DELAY: Duration = Duration::from_millis(100);

/// Run `attempt` and, if it fails, run it once more after `delay`.
///
/// The TUN fd handoff can fail transiently (observed as a spurious EINVAL from
/// `sendmsg` on macOS); without a retry a single failed send tears down routing
/// and restarts the whole worker process. The failure is not masked: the caller's
/// `attempt` logs its own error with full fd forensics before returning it, and a
/// failed retry propagates the error into the existing teardown path.
async fn retry_once<F, Fut>(delay: Duration, mut attempt: F) -> io::Result<()>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = io::Result<()>>,
{
    match attempt().await {
        Ok(()) => Ok(()),
        Err(error) => {
            tracing::warn!(retry_in_ms = delay.as_millis() as u64, %error, "retrying failed operation once");
            time::sleep(delay).await;
            attempt().await
        }
    }
}

async fn send_to_socket(reply: &Reply, writer: &mut BufWriter<OwnedWriteHalf>) -> Result<(), exitcode::ExitCode> {
    writer
        .write_all(ipc::encode_reply(reply).as_bytes())
        .await
        .map_err(|err| {
            tracing::error!(error = ?err, "error writing to system socket");
            exitcode::IOERR
        })?;
    writer.flush().await.map_err(|err| {
        tracing::error!(error = ?err, "error flushing system socket");
        exitcode::IOERR
    })?;
    Ok(())
}

fn service_version() -> semver::Version {
    semver::Version::parse(env!("CARGO_PKG_VERSION")).expect("cargo package versions are semver")
}

/// Dropping a pending sender closes the caller's socket with zero bytes, read as EOF.
fn answer_pending(pending: &mut HashMap<u64, oneshot::Sender<Reply>>, error: ServiceError) {
    for (_, resp) in pending.drain() {
        let reply = Reply::Err { error: error.clone() };
        let _ = resp.send(reply).map_err(|error| {
            tracing::error!(?error, "socket command response channel closed");
        });
    }
}

async fn spawn_ping(options: ping::Options) -> Result<Duration, String> {
    // Waits out the burst of held handshake replies, so the echo leaves on the last session.
    time::sleep(Duration::from_secs(1)).await;
    ping::ping(&options).await.map_err(|e| {
        tracing::debug!(error = ?e, "ping error");
        e.to_string()
    })
}

/// Root reads and stops but never owns; everyone else must be the owner.
fn gate(owner_uid: Option<u32>, request: &Request, peer_uid: u32) -> Option<ServiceError> {
    if matches!(request, Request::Ping | Request::Info) {
        return None;
    }
    let caller_is_root = peer_uid == 0;
    if caller_is_root && matches!(request, Request::StartClient { .. }) {
        return Some(ServiceError::RootCannotOwnWorker);
    }
    if caller_is_root {
        return None;
    }
    let owner_uid = owner_uid?;
    if owner_uid == peer_uid {
        return None;
    }
    Some(ServiceError::InUseByOtherUser)
}

/// A target only exists among the exits of the mode its worker runs; a worker that a mode switch
/// is stopping still answers with exits of the old mode.
fn target_from_reply(destination_id: String, worker_mode: Option<ipc::Mode>, mode: ipc::Mode) -> Option<String> {
    (worker_mode == Some(mode)).then_some(destination_id)
}

/// Bootstrap mode needs the config's node set; leaving it never does.
fn mode_change(current: ipc::Mode, requested: ipc::Mode, bootstrap_available: bool) -> ipc::SetModeResponse {
    if requested == ipc::Mode::Bootstrap && !bootstrap_available {
        return ipc::SetModeResponse::Unavailable;
    }
    if requested == current {
        return ipc::SetModeResponse::Unchanged;
    }
    ipc::SetModeResponse::Switching
}

/// An unopenable log file degrades to stdout; only a configured file yields a reload handle for SIGHUP.
fn setup_logging(log_file: Option<&std::path::Path>) -> Option<logging::LogReloadHandle> {
    let Some(log_path) = log_file else {
        logging::setup_stdout();
        return None;
    };
    logging::setup_file_or_stdout(log_path, logging::make_file_fmt_layer(log_path))
}

// On macOS newsyslog service needs the pid accessible via pidfile
// Launchctl will not create that pidfile for us
async fn write_pidfile(pid_file: &Option<PathBuf>) -> Result<(), exitcode::ExitCode> {
    if let Some(pid_file) = pid_file {
        if let Some(pid_dir) = pid_file.parent() {
            fs::create_dir_all(pid_dir).await.map_err(|e| {
                tracing::error!(error = %e, "error creating pid_file directory");
                exitcode::IOERR
            })?;
        }

        tracing::debug!(path = ?pid_file, "writing pidfile");
        let pid = process::id().to_string();
        fs::write(pid_file, pid).await.map_err(|e| {
            tracing::error!(error = ?e, "error writing pid file");
            exitcode::IOERR
        })?;
    }
    Ok(())
}

/// limit root service to two threads
/// one for the socket to be responsive
/// one for handling worker task orchestration
#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let args = match cli::parse() {
        cli::Invocation::Service(args) => *args,
        #[cfg(target_os = "linux")]
        cli::Invocation::EarlyBootBlock => {
            if let Err(code) = early_boot_block().await {
                process::exit(code);
            }
            return;
        }
    };

    match daemon(args).await {
        Ok(_) => (),
        Err(exitcode::OK) => (),
        Err(code) => {
            tracing::warn!(exit_code = code, "abnormal exit");
            process::exit(code);
        }
    }
}

/// Runs before `network-pre.target`: no socket, no worker; the service start takes the table over.
#[cfg(target_os = "linux")]
async fn early_boot_block() -> Result<(), exitcode::ExitCode> {
    logging::setup_stdout();
    let loaded = killswitch_policy::load_at(&killswitch_policy::state_dir());
    if let Err(error) = &loaded {
        tracing::error!(%error, "persisted killswitch state is unreadable - blocking");
    }
    if !killswitch_policy::startup_plan(&loaded).keeps_block() {
        tracing::info!("killswitch not secured - leaving the firewall alone");
        return Ok(());
    }
    let lan_lockdown = killswitch_policy::lan_lockdown_in_force(&loaded);
    block_now(None, lan_lockdown).map_err(|error| {
        tracing::error!(%error, "failed to apply the early-boot block");
        exitcode::OSERR
    })?;
    tracing::info!(lan_lockdown, "applied the early-boot block");
    Ok(())
}

/// Blocked with the tunnel closed; returns the recovery state to hand on, adopting a kept one first so PF's original bit survives.
fn block_now(
    kept_recovery_state: Option<PfWasEnabled>,
    lan_lockdown: bool,
    #[cfg(target_os = "macos")] worker_gid: u32,
) -> Result<Option<PfWasEnabled>, gnosis_vpn_lib::killswitch::Error> {
    let mut firewall = gnosis_vpn_lib::killswitch::Firewall::new()?;
    firewall.adopt_recovery_state(kept_recovery_state);
    // A failed block must leave the kept or early-boot table that blocks the host until now.
    firewall.adopt_kept_policy();
    let recovery_state = match firewall.capture_recovery_state() {
        Ok(recovery_state) => recovery_state,
        Err(error) => {
            tracing::warn!(%error, "failed to capture firewall recovery state");
            kept_recovery_state
        }
    };
    routing::sweep::record_killswitch(recovery_state);
    // The tailnet is let through once the routing actor takes over.
    #[cfg(target_os = "linux")]
    firewall.apply_policy(&TunnelAccess::Closed, lan_lockdown, None)?;
    #[cfg(target_os = "macos")]
    firewall.apply_policy(&TunnelAccess::Closed, worker_gid, lan_lockdown, None)?;
    Ok(recovery_state)
}

impl DaemonState {
    async fn daemon_loop(
        &mut self,
        mut signal_receiver: mpsc::Receiver<SignalMessage>,
        mut socket_listener: mpsc::Receiver<SocketCmd>,
        mut config_receiver: mpsc::Receiver<()>,
        mut keep_alive_expired: mpsc::Receiver<Duration>,
        mut network_change_rx: mpsc::UnboundedReceiver<routing_actor::NetworkChange>,
    ) -> Result<(), exitcode::ExitCode> {
        tracing::info!("entering root main loop");
        loop {
            // Evaluated but never polled while no respawn is due.
            let respawn_due = time::sleep_until(self.respawn_at.unwrap_or_else(time::Instant::now));
            tokio::select! {
                Some(signal) = signal_receiver.recv() => self.incoming_signal(signal).await?,
                Some(cmd) = socket_listener.recv() => self.incoming_socket_command(cmd).await?,
                Some(_) = config_receiver.recv() => self.incoming_config_change().await?,
                Some(res) = self.ping_tasks.join_next() =>  match res {
                        Ok((request_id, res)) => self.outgoing_response_from_root(ResponseFromRoot::Ping { request_id, res }).await?,
                        Err(err) => tracing::error!(error = ?err, "ping task join error"),
                },
                Some(line) = self.incoming_worker_channel.1.recv() => self.incoming_worker_line(line).await?,
                Some(res) = self.worker_exit_channel.1.recv() => self.incoming_worker_exit(res).await?,
                Some(dur) = keep_alive_expired.recv() => self.keep_alive_expired(dur).await?,
                Some(change) = network_change_rx.recv() => self.incoming_network_change(change).await,
                _ = respawn_due, if self.respawn_at.is_some() => self.respawn_due().await,
                else => {
                    tracing::error!("unexpected channel closure");
                    return Err(exitcode::IOERR);
                }
            }
        }
    }

    /// Hands new WAN servers to the worker; a changed tunnel or WAN also restarts its HOPR session, fire-and-forget.
    async fn incoming_network_change(&mut self, change: routing_actor::NetworkChange) {
        self.offer_wan_dns(change.wan_dns).await;
        if change.session == routing_actor::SessionAction::Keep {
            return;
        }
        tracing::info!("network changed — triggering HOPR session reconnect");
        if matches!(self.shutdown_ongoing, Shutdown::None)
            && let Some(ref mut child) = self.worker_child
            && let Err(e) = send_to_worker(RootToWorker::ForceReconnect, &mut child.socket_writer).await
        {
            tracing::warn!(?e, "failed to send ForceReconnect to worker");
        }
    }

    async fn refresh_wan_dns(&mut self) {
        let servers = wan_dns::read().await;
        self.offer_wan_dns(servers).await;
    }

    /// Hands changed servers to a running worker; an empty read keeps the last ones.
    async fn offer_wan_dns(&mut self, servers: Vec<IpAddr>) {
        let changed = !servers.is_empty() && servers != self.wan_dns;
        if !changed {
            return;
        }
        tracing::info!(?servers, "WAN DNS servers changed");
        self.wan_dns = servers.clone();
        if matches!(self.shutdown_ongoing, Shutdown::None)
            && let Some(ref mut child) = self.worker_child
        {
            send_to_worker_lossy(RootToWorker::WanDns { servers }, &mut child.socket_writer).await;
        }
    }

    async fn incoming_signal(&mut self, signal: SignalMessage) -> Result<(), exitcode::ExitCode> {
        match signal {
            SignalMessage::Shutdown(stop_signal) => {
                if self.stop_outcome.is_none() {
                    self.stop_outcome = Some(self.classify_stop(stop_signal).await);
                }
                match self.shutdown_ongoing {
                    Shutdown::None => {
                        tracing::info!("received shutdown signal - initiating shutdown");
                        self.shutdown_ongoing = Shutdown::Service;
                        if let Some(ref mut child) = self.worker_child {
                            tracing::debug!("sending shutdown signal to worker process");
                            send_to_worker_lossy(RootToWorker::Shutdown, &mut child.socket_writer).await;
                            self.cleanup_worker_resources().await;
                            Ok(())
                        } else {
                            tracing::debug!("no worker process active - shutdown immediately");
                            Err(exitcode::OK)
                        }
                    }
                    Shutdown::Worker => {
                        tracing::info!(
                            "received shutdown signal but worker already shutting down - escalate to service shutdown"
                        );
                        self.shutdown_ongoing = Shutdown::Service;
                        Ok(())
                    }
                    Shutdown::Service => {
                        tracing::warn!(
                            "received shutdown signal but service shutdown already ongoing - forcing immediate exit"
                        );
                        Err(exitcode::OK)
                    }
                    Shutdown::RestartWorker => {
                        tracing::info!(
                            "received shutdown signal but worker restart already ongoing - escalate to service shutdown"
                        );
                        self.shutdown_ongoing = Shutdown::Service;
                        Ok(())
                    }
                }
            }
            // Root-only: the worker log lives in the owner's dir and rolls itself.
            SignalMessage::RotateLogs => {
                if let (Some(handle), Some(path)) = (&self.reload_handle, &self.cli.log_file) {
                    // A failed reopen keeps the current file descriptor; a log must never stop the service.
                    match logging::make_file_fmt_layer(path).map(|new_layer| handle.reload(new_layer)) {
                        Ok(Ok(())) => tracing::info!("reopened log file after SIGHUP"),
                        Ok(Err(e)) => {
                            tracing::error!(error = %e, "failed to swap the log layer after SIGHUP, keeping the current one")
                        }
                        Err(e) => {
                            tracing::error!(path = %path.display(), error = %e, "failed to reopen log file after SIGHUP, keeping the current one")
                        }
                    }
                    Ok(())
                } else {
                    tracing::debug!("no log file configured, skipping log reload on SIGHUP");
                    Ok(())
                }
            }
        }
    }

    async fn incoming_socket_command(&mut self, socket_cmd: SocketCmd) -> Result<(), exitcode::ExitCode> {
        let SocketCmd {
            request,
            resp,
            peer_uid,
        } = socket_cmd;
        // Before any side effect: a refused connect must not touch the owner's idle countdown.
        let owner_uid = self
            .worker_owner
            .as_ref()
            .map(|owner| owner.uid)
            .or(self.killswitch_holder);
        if let Some(error) = gate(owner_uid, &request, peer_uid) {
            tracing::debug!(?request, peer_uid, owner_uid, "refusing socket request");
            let _ = resp.send(Reply::Err { error }).map_err(|error| {
                tracing::error!(?error, "socket command response channel closed");
            });
            return Ok(());
        }
        match CommandRoute::from(request) {
            CommandRoute::Worker(w_cmd) => {
                let lifted = self.handle_disconnect_cmd(&w_cmd).await;
                if matches!(self.shutdown_ongoing, Shutdown::None)
                    && let Some(ref mut child) = self.worker_child
                {
                    self.pending_response_counter += 1;
                    self.pending_responses.insert(self.pending_response_counter, resp);
                    if matches!(w_cmd, WorkerCommand::Connect { .. }) {
                        self.connect_issued_id = self.pending_response_counter;
                    }
                    let msg = RootToWorker::WorkerCommand {
                        cmd: w_cmd,
                        id: self.pending_response_counter,
                    };
                    if !send_to_worker_lossy(msg, &mut child.socket_writer).await {
                        // The worker died before the command could reach it; answer
                        // the caller directly instead of leaving the response pending.
                        if let Some(resp) = self.pending_responses.remove(&self.pending_response_counter) {
                            let reply = Reply::Err {
                                error: ServiceError::WorkerRestarting,
                            };
                            let _ = resp.send(reply).map_err(|error| {
                                tracing::error!(?error, "socket command response channel closed");
                            });
                        }
                        return Ok(());
                    }
                    let _ = self
                        .keep_alive_instruction_sender
                        .send(KeepAliveInstruction::Restart)
                        .await;
                    Ok(())
                } else {
                    let reply = if lifted {
                        self.lifted_without_worker_reply()
                    } else {
                        match self.offline_response(&w_cmd) {
                            Some(response) => Reply::Ok { response },
                            None => Reply::Err {
                                error: self.worker_gone_error(),
                            },
                        }
                    };
                    let _ = resp.send(reply).map_err(|error| {
                        tracing::error!(?error, "socket command response channel closed");
                    });
                    Ok(())
                }
            }
            CommandRoute::Root(root_cmd) => {
                let is_stop = matches!(root_cmd, RootCommand::StopClient);
                let reply = self.incoming_root_command(root_cmd, peer_uid).await?;
                let switched_mode = matches!(
                    reply,
                    Reply::Ok {
                        response: Response::SetMode(ipc::SetModeResponse::Switching)
                    }
                );
                // SetKillswitch is left out: it saves the whole state and its reply already reports a failed write.
                let changes_intent = is_stop || switched_mode;
                let reply = match (reply, self.unsaved_state_error()) {
                    (Reply::Ok { .. }, Some(error)) if changes_intent => Reply::Err { error },
                    (reply, _) => reply,
                };
                let _ = resp.send(reply).map_err(|error| {
                    tracing::error!(?error, "socket command response channel closed");
                });
                Ok(())
            }
        }
    }

    async fn incoming_config_change(&mut self) -> Result<(), exitcode::ExitCode> {
        tracing::info!("configuration file change detected - reloading configuration");

        match config::read(self.config_path.as_path()).await {
            Ok(new_config) => {
                self.config = new_config;
                // Leaving bootstrap mode this way disconnects, like a mode switch does.
                if self.config.bootstrap.is_none() && self.mode == ipc::Mode::Bootstrap {
                    self.disconnect_now().await;
                    self.mode = ipc::Mode::Normal;
                }
                if matches!(self.shutdown_ongoing, Shutdown::None)
                    && let Some(ref mut child) = self.worker_child
                {
                    tracing::debug!("sending shutdown signal to worker process due to config reload");
                    self.shutdown_ongoing = Shutdown::RestartWorker;
                    send_to_worker_lossy(RootToWorker::Shutdown, &mut child.socket_writer).await;
                    self.cleanup_worker_resources().await;
                }
            }
            Err(err) => {
                tracing::error!(error = ?err, "unable to read updated configuration file - ignoring change");
            }
        }
        Ok(())
    }

    async fn outgoing_response_from_root(&mut self, resp: ResponseFromRoot) -> Result<(), exitcode::ExitCode> {
        if matches!(self.shutdown_ongoing, Shutdown::None)
            && let Some(ref mut child) = self.worker_child
        {
            let msg = RootToWorker::ResponseFromRoot(resp);
            send_to_worker_lossy(msg, &mut child.socket_writer).await;
            Ok(())
        } else {
            tracing::warn!(
                ?resp,
                "received response from root but no active worker process - ignoring"
            );
            Ok(())
        }
    }

    /// What root can still answer from the config file alone once the worker is gone.
    fn offline_response(&self, cmd: &WorkerCommand) -> Option<Response> {
        match cmd {
            WorkerCommand::Status => Some(self.status_response_offline()),
            WorkerCommand::Destinations => Some(Response::Destinations(self.configured_destination_ids())),
            _ => None,
        }
    }

    /// Root's half of the Disconnect was all there was to do: no tunnel was up for a worker to end.
    fn lifted_without_worker_reply(&self) -> Reply {
        match self.unsaved_state_error() {
            Some(error) => Reply::Err { error },
            None => Reply::Ok {
                response: Response::Disconnect(ipc::DisconnectResponse::NotConnected),
            },
        }
    }

    /// What root answers once the worker is gone and it has no config-level answer.
    fn worker_gone_error(&self) -> ServiceError {
        match self.shutdown_ongoing {
            Shutdown::RestartWorker => ServiceError::WorkerRestarting,
            _ => ServiceError::WorkerOffline,
        }
    }

    /// The config file in the requested mode: what a worker spawned now runs with.
    fn effective_config(&self) -> Config {
        self.config.clone().in_mode(self.mode)
    }

    /// Only what the config file names; the worker's answer also carries whatever discovery found.
    fn configured_destination_ids(&self) -> Vec<ipc::DestinationId> {
        self.effective_config()
            .destinations
            .connect_ids()
            .into_iter()
            .map(Into::into)
            .collect()
    }

    fn status_response_offline(&self) -> Response {
        let run_mode = match self.shutdown_ongoing {
            Shutdown::RestartWorker => ipc::RunMode::Restarting,
            _ => ipc::RunMode::NotRunning,
        };
        let mut status = self
            .effective_config()
            .offline_status(run_mode, self.target_dest_id.as_deref());
        status.killswitch = self.killswitch_status();
        Response::Status(Box::new(status))
    }

    async fn incoming_root_command(&mut self, cmd: RootCommand, peer_uid: u32) -> Result<Reply, exitcode::ExitCode> {
        let response = match cmd {
            RootCommand::Ping => Ok(Response::Pong),
            RootCommand::Info => {
                let package_version = fs::read_to_string("/etc/gnosisvpn/version.txt")
                    .await
                    .ok()
                    .map(|s| s.trim().to_string());
                // Another user's home path is not for everyone to see.
                // Without a root log file the worker logs to stdout, so its log dir stays empty.
                let worker_logs_to_file = self.cli.log_file.is_some();
                let worker_log_dir = self
                    .worker_owner
                    .as_ref()
                    .filter(|_| worker_logs_to_file)
                    .filter(|owner| peer_uid == 0 || owner.uid == peer_uid)
                    .map(|owner| owner.dirs.logs.clone());
                let info = ipc::InfoResponse {
                    version: service_version(),
                    log_file: self.cli.log_file.clone(),
                    package_version,
                    worker_log_dir,
                };
                Ok(Response::Info(info))
            }
            RootCommand::StartClient(keepalive) => match (self.shutdown_ongoing, &self.worker_child) {
                (Shutdown::None, Some(_)) => {
                    self.remember_keepalive(keepalive).await;
                    let _ = self
                        .keep_alive_instruction_sender
                        .send(KeepAliveInstruction::SetDuration(keepalive))
                        .await;
                    Ok(Response::StartClient(ipc::StartClientResponse::AlreadyRunning))
                }
                (Shutdown::None, None) => {
                    let owner = match WorkerOwner::from_uid(peer_uid) {
                        Ok(owner) => owner,
                        Err(error) => {
                            tracing::warn!(%error, peer_uid, "cannot start a worker for this caller");
                            let response = Response::StartClient(ipc::StartClientResponse::SpawnFailed {
                                reason: error.to_string(),
                            });
                            return Ok(Reply::Ok { response });
                        }
                    };
                    // Clients repeat StartClient while a permanent failure lasts.
                    if killswitch_policy::is_worker_failed(&self.policy) {
                        tracing::debug!(uid = owner.uid, user = %owner.name, "retrying the failed worker for user");
                    } else {
                        tracing::info!(uid = owner.uid, user = %owner.name, "starting worker for user");
                    }
                    self.worker_owner = Some(owner);
                    if let Err(reason) = self.setup_worker().await {
                        self.worker_failed(ipc::WorkerFailure::StartFailed).await;
                        let response = Response::StartClient(ipc::StartClientResponse::SpawnFailed { reason });
                        return Ok(Reply::Ok { response });
                    }
                    self.ignite_idle_countdown(keepalive).await;
                    Ok(Response::StartClient(ipc::StartClientResponse::Started))
                }
                (Shutdown::Worker, _) => {
                    // escalate to restart
                    tracing::debug!("received start client command during worker shutdown - escalating to restart");
                    self.shutdown_ongoing = Shutdown::RestartWorker;
                    self.ignite_idle_countdown(keepalive).await;
                    Ok(Response::StartClient(ipc::StartClientResponse::Started))
                }
                (Shutdown::RestartWorker, _) => {
                    // ignore already restarting
                    tracing::debug!("received start client command during worker restart - ignoring");
                    self.ignite_idle_countdown(keepalive).await;
                    Ok(Response::StartClient(ipc::StartClientResponse::Started))
                }
                (Shutdown::Service, _) => {
                    tracing::warn!("received start client command during service shutdown - cannot start client");
                    Err(exitcode::TEMPFAIL)
                }
            },

            RootCommand::StopClient => match (self.shutdown_ongoing, &mut self.worker_child) {
                (Shutdown::None, None) => {
                    // A crashed worker leaves the killswitch armed with nothing left to disconnect.
                    self.disable_killswitch().await;
                    // A failed worker keeps its owner and target only until the user gives up.
                    self.forget_owner();
                    Ok(Response::StopClient(ipc::StopClientResponse::NotRunning))
                }
                (Shutdown::None, Some(child)) => {
                    tracing::debug!("sending shutdown signal to worker process due to stop client command");
                    self.shutdown_ongoing = Shutdown::Worker;
                    send_to_worker_lossy(RootToWorker::Shutdown, &mut child.socket_writer).await;
                    self.cleanup_worker_resources().await;
                    self.disable_killswitch().await;
                    self.target_dest_id = None;
                    Ok(Response::StopClient(ipc::StopClientResponse::Stopped))
                }
                (Shutdown::Worker, _) => {
                    // ignore already stopping
                    tracing::debug!("received stop client command during worker shutdown - ignoring");
                    Ok(Response::StopClient(ipc::StopClientResponse::Stopped))
                }
                (Shutdown::RestartWorker, _) => {
                    // cancel worker restart and keep it stopped
                    tracing::debug!("received stop client command during worker restart - cancelling restart");
                    self.shutdown_ongoing = Shutdown::Worker;
                    self.disable_killswitch().await;
                    self.target_dest_id = None;
                    Ok(Response::StopClient(ipc::StopClientResponse::Stopped))
                }
                (Shutdown::Service, _) => {
                    tracing::warn!("received stop client command during service shutdown - cannot stop client");
                    Err(exitcode::TEMPFAIL)
                }
            },

            RootCommand::SetMode(mode) => Ok(Response::SetMode(self.set_mode(mode).await)),
            RootCommand::SetKillswitch {
                lockdown,
                lan_lockdown,
                allow_tailnet,
            } => {
                let change = killswitch_policy::SettingsChange {
                    lockdown,
                    lan_lockdown,
                    allow_tailnet,
                };
                let reply = match self.set_killswitch(change).await {
                    Ok(change) => Reply::Ok {
                        response: Response::SetKillswitch(change),
                    },
                    Err(error) => Reply::Err { error },
                };
                return Ok(reply);
            }

            RootCommand::TrafficInterfaces => Ok(Response::TrafficInterfaces(self.traffic.interfaces())),
            RootCommand::TrafficStart(request) => {
                let reply = match self.traffic.start(request).await {
                    Ok(started) => ipc::traffic::StartReply::Started(started),
                    Err(reason) => ipc::traffic::StartReply::Failed { reason },
                };
                Ok(Response::TrafficStart(reply))
            }
            RootCommand::TrafficRead(request) => Ok(Response::TrafficRead(self.traffic.read(request))),
            RootCommand::TrafficStop(request) => Ok(Response::TrafficStop(self.traffic.stop(request))),
        }?;
        Ok(Reply::Ok { response })
    }

    async fn incoming_worker_line(&mut self, line: String) -> Result<(), exitcode::ExitCode> {
        let cmd: WorkerToRoot = match serde_json::from_str(&line) {
            Ok(cmd) => cmd,
            Err(error) => {
                // The worker runs as its user, who may write anything; that must not stop root for everyone.
                tracing::error!(%error, "failed parsing incoming worker command - killing worker");
                if let Some(child) = self.worker_child.as_ref() {
                    child.kill.cancel();
                }
                return Ok(());
            }
        };
        match cmd {
            WorkerToRoot::Response { id, resp } => self.incoming_worker_response(id, *resp).await,
            WorkerToRoot::Refused { id, error } => {
                if let Some(resp_sender) = self.pending_responses.remove(&id) {
                    let _ = resp_sender.send(Reply::Err { error });
                }
                Ok(())
            }
            WorkerToRoot::RequestToRoot(request) => self.incoming_worker_request(request).await,
        }
    }

    async fn incoming_worker_response(&mut self, id: u64, mut resp: Response) -> Result<(), exitcode::ExitCode> {
        tracing::debug!(?resp, "received worker response");
        if let Response::Status(status) = &mut resp {
            status.killswitch = self.killswitch_status();
        }
        // Only an accepted connect sets the target, and as the connect id, not the typed token.
        let issued_before_lift = id <= self.lifted_through_id;
        if issued_before_lift && matches!(resp, Response::Connect(_)) {
            tracing::debug!(id, "ignoring a connect reply the user withdrew");
        } else if let Response::Connect(
            ipc::ConnectResponse::Connecting { destination }
            | ipc::ConnectResponse::WaitingToConnect { destination, .. }
            | ipc::ConnectResponse::AlreadyConnected { destination },
        ) = &resp
        {
            match target_from_reply(destination.id.to_string(), self.worker_mode, self.mode) {
                Some(target) => {
                    tracing::debug!(id = %target, "remembering target destination from connect response");
                    if let Some(owner) = &self.worker_owner {
                        let secured = Secured {
                            owner_uid: owner.uid,
                            target: target.as_str().into(),
                            mode: self.mode,
                            keepalive: self.keepalive,
                        };
                        self.set_secured(Some(secured)).await;
                    }
                    self.target_dest_id = Some(target);
                }
                None => tracing::debug!(id = %destination.id, "ignoring connect response from the previous mode"),
            }
            self.sync_idle_hold().await;
        }
        let accepted_connect = matches!(
            resp,
            Response::Connect(ipc::ConnectResponse::Connecting { .. } | ipc::ConnectResponse::WaitingToConnect { .. })
        );
        let changes_intent = accepted_connect || matches!(resp, Response::Disconnect(_));
        let reply = match self.unsaved_state_error() {
            Some(error) if changes_intent => Reply::Err { error },
            _ => Reply::Ok { response: resp },
        };
        if let Some(resp_sender) = self.pending_responses.remove(&id) {
            if resp_sender.send(reply).is_err() {
                tracing::error!(id, "unexpected channel closure");
            }
        } else {
            tracing::warn!(id, "no pending response found for worker response");
        }
        Ok(())
    }

    async fn send_policy(&self, tunnel: TunnelAccess) -> Result<(), String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        let _ = self
            .routing_actor_sender
            .send(routing_actor::Msg::ApplyPolicy {
                tunnel,
                reply: reply_tx,
            })
            .await;
        match reply_rx.await {
            Ok(res) => res,
            Err(_) => Err("killswitch actor dropped reply channel".to_string()),
        }
    }

    /// A stopping worker never reads the answer.
    async fn answer_killswitch_request(&mut self, request_id: u64, res: Result<(), String>) {
        if matches!(self.shutdown_ongoing, Shutdown::None)
            && let Some(ref mut child) = self.worker_child
        {
            let answer = ResponseFromRoot::KillswitchLockdown { request_id, res };
            send_to_worker_lossy(RootToWorker::ResponseFromRoot(answer), &mut child.socket_writer).await;
        }
    }

    /// What the worker's tunnel steps arm; the owner becomes the holder.
    async fn apply_killswitch(&mut self, tunnel: TunnelAccess) -> Result<(), String> {
        let tunnel_policy = tunnel.clone();
        let res = self.send_policy(tunnel).await;
        if res.is_ok() {
            if killswitch_policy::is_worker_failed(&self.policy) {
                tracing::info!(failed = ?self.policy, "worker recovered from its permanent failure");
            }
            self.killswitch_holder = self.worker_owner.as_ref().map(|owner| owner.uid);
            self.policy = match tunnel_policy {
                TunnelAccess::Open { .. } => ipc::Policy::Connected,
                TunnelAccess::Closed | TunnelAccess::GatewayOnly { .. } => ipc::Policy::Connecting,
            };
        }
        // A worker that got the tunnel open recovered; its next crash starts the backoff over.
        if res.is_ok() && self.policy == ipc::Policy::Connected {
            self.respawn_backoff = killswitch_policy::respawn_backoff();
        }
        res
    }

    /// Lifting: what Disconnect and StopClient do; lockdown lowers only to Blocked.
    async fn disable_killswitch(&mut self) {
        self.lifted_through_id = self.pending_response_counter;
        // A Disconnect ends the unreadable state even when the write below fails.
        self.end_unreadable_state().await;
        self.killswitch_holder = None;
        self.respawn_at = None;
        self.set_secured(None).await;
        if self.persisted.settings.lockdown {
            self.block(ipc::BlockReason::Lockdown).await;
        } else {
            self.lift_to_off().await;
        }
    }

    /// Closed rules that no worker asked for, so no holder; Status never says Blocked without them.
    async fn block(&mut self, reason: ipc::BlockReason) {
        if let Err(error) = self.send_policy(TunnelAccess::Closed).await {
            tracing::error!(%error, ?reason, kept = ?self.policy, "failed to apply the block");
            return;
        }
        self.policy = ipc::Policy::Blocked { reason };
    }

    /// Any policy but Off arms the firewall; a worker spawned armed keeps payment traffic off the WAN.
    fn killswitch_armed(&self) -> bool {
        self.policy != ipc::Policy::Off
    }

    async fn lift_to_off(&mut self) {
        self.policy = ipc::Policy::Off;
        let _ = self
            .routing_actor_sender
            .send(routing_actor::Msg::DisableKillswitch)
            .await;
    }

    fn killswitch_status(&self) -> ipc::KillswitchStatus {
        ipc::KillswitchStatus {
            policy: self.policy.clone(),
            settings: self.persisted.settings,
            tailscale_installed: gnosis_vpn_lib::tailnet::tailscale_installed(),
        }
    }

    /// Persisted before it takes effect: a setting the next start would not see is not in force.
    async fn set_killswitch(
        &mut self,
        change: killswitch_policy::SettingsChange,
    ) -> Result<ipc::SetKillswitchResponse, ServiceError> {
        // Rewriting an untrusted file would end the block at the next start; only a Disconnect or a saved Connect may replace it.
        if self.state_unreadable {
            tracing::warn!("refusing a killswitch settings change while the persisted state is unreadable");
            return Ok(ipc::SetKillswitchResponse::StateUnreadable);
        }
        let current = self.persisted.settings;
        let settings = killswitch_policy::changed_settings(current, change);
        if settings == current {
            return Ok(ipc::SetKillswitchResponse::Applied { settings });
        }
        let changed = PersistedKillswitch {
            settings,
            ..self.persisted.clone()
        };
        // Nothing changed, so only this reply reports the failure; state_not_saved means in force but unsaved.
        if let Err(error) = killswitch_policy::store_at(&self.state_dir, &changed) {
            tracing::error!(%error, "failed to persist killswitch settings - keeping the previous ones");
            return Err(ServiceError::StateNotSaved {
                reason: error.to_string(),
            });
        }
        let tailnet_changed = settings.allow_tailnet != self.persisted.settings.allow_tailnet;
        self.state_not_saved = None;
        self.persisted = changed;
        tracing::info!(
            lockdown = settings.lockdown,
            lan_lockdown = settings.lan_lockdown,
            allow_tailnet = settings.allow_tailnet,
            "killswitch settings changed"
        );
        let _ = self
            .routing_actor_sender
            .send(routing_actor::Msg::SetLanLockdown {
                lan_lockdown: settings.lan_lockdown,
            })
            .await;
        let _ = self
            .routing_actor_sender
            .send(routing_actor::Msg::SetAllowTailnet {
                allow_tailnet: settings.allow_tailnet,
            })
            .await;
        if tailnet_changed
            && matches!(self.shutdown_ongoing, Shutdown::None)
            && let Some(ref mut child) = self.worker_child
        {
            let message = RootToWorker::AllowTailnet {
                allowed: settings.allow_tailnet,
            };
            send_to_worker_lossy(message, &mut child.socket_writer).await;
        }
        match killswitch_policy::lockdown_effect(&self.policy, settings.lockdown) {
            LockdownEffect::Block => self.block(ipc::BlockReason::Lockdown).await,
            LockdownEffect::Lift => self.lift_to_off().await,
            LockdownEffect::Keep => {}
        }
        Ok(ipc::SetKillswitchResponse::Applied { settings })
    }

    async fn incoming_worker_request(&mut self, request: RequestToRoot) -> Result<(), exitcode::ExitCode> {
        tracing::debug!(?request, "received worker request to root");
        match request {
            RequestToRoot::KillswitchLockdown { request_id, tunnel } => {
                // A Disconnect or stop may have lifted the killswitch while this request was in flight; never re-arm after it.
                let connect_since_lift = self.connect_issued_id > self.lifted_through_id;
                let connect_in_force = self.target_dest_id.is_some() || connect_since_lift;
                if !killswitch_policy::arm_request_is_current(self.shutdown_ongoing, connect_in_force) {
                    tracing::info!(request_id, shutdown = ?self.shutdown_ongoing, connect_in_force, "ignoring killswitch arm request from a superseded connect");
                    let refused = Err("the connect was superseded".to_string());
                    self.answer_killswitch_request(request_id, refused).await;
                    return Ok(());
                }
                // Each connect starts here, so the worker's lookups for it see the current WAN.
                self.refresh_wan_dns().await;
                let res = self.apply_killswitch(tunnel).await;
                self.answer_killswitch_request(request_id, res).await;
                Ok(())
            }
            RequestToRoot::SetupTunnel {
                request_id,
                interface_address,
                mtu,
                dns,
                blokli_ip,
                #[cfg(target_os = "macos")]
                peer_ips,
            } => {
                let res = match self
                    .setup_static_routing(
                        interface_address,
                        mtu,
                        dns,
                        blokli_ip,
                        #[cfg(target_os = "macos")]
                        peer_ips,
                    )
                    .await
                {
                    Ok((interface, tun_fd)) => match self.worker_child {
                        // Pass the fd out-of-band first; the worker recv_fd's it only
                        // after seeing TunnelReady below (a simple happens-before).
                        Some(ref child) => {
                            let tun_sock = &child.tun_fd_socket;
                            let tun_fd = &tun_fd;
                            let send_result = retry_once(FD_SEND_RETRY_DELAY, || {
                                // Duplicate both descriptors synchronously so each
                                // attempt owns its copies; send_fd_async consumes
                                // them on the blocking thread.
                                let socket = tun_sock.try_clone();
                                let fd = tun_fd.try_clone();
                                async move {
                                    let socket = socket.inspect_err(|error| {
                                        tracing::error!(%error, "failed to clone TUN fd socket for handoff");
                                    })?;
                                    let fd = fd.inspect_err(|error| {
                                        tracing::error!(%error, "failed to duplicate TUN fd for handoff");
                                    })?;
                                    send_fd_async(socket, fd).await.inspect_err(|error| {
                                        tracing::error!(
                                            %error,
                                            fds = %socket::fd_passing::diagnose(tun_sock, tun_fd),
                                            "failed to send TUN fd to worker"
                                        );
                                    })
                                }
                            })
                            .await;
                            match send_result {
                                Ok(()) => Ok(interface),
                                Err(e) => {
                                    tracing::error!(error = %e, "failed to pass TUN fd to worker");
                                    self.teardown_any_routing().await;
                                    Err(format!("failed to pass TUN fd to worker: {e}"))
                                }
                            }
                        }
                        None => {
                            // Routing was set up but the worker vanished before the fd
                            // could be handed over; tear it back down so we don't leave
                            // an orphaned TUN + split routes with nothing driving them
                            // (matches the send_fd-failure arm above).
                            self.teardown_any_routing().await;
                            Err("worker gone before TUN fd could be passed".to_string())
                        }
                    },
                    Err(e) => Err(e),
                };
                if matches!(self.shutdown_ongoing, Shutdown::None)
                    && let Some(ref mut child) = self.worker_child
                {
                    send_to_worker_lossy(
                        RootToWorker::ResponseFromRoot(ResponseFromRoot::TunnelReady { request_id, res }),
                        &mut child.socket_writer,
                    )
                    .await;
                }
                Ok(())
            }
            RequestToRoot::TearDownWg => {
                self.teardown_any_routing().await;
                Ok(())
            }
            RequestToRoot::Ping { request_id, options } => {
                self.ping_tasks
                    .spawn(async move { (request_id, spawn_ping(options).await) });
                Ok(())
            }
            RequestToRoot::IdleHold { held } => {
                self.probe_held = held;
                self.sync_idle_hold().await;
                Ok(())
            }
            RequestToRoot::UpdatePeerIps { peer_ips } => {
                self.traffic.update_hopr_peers(&peer_ips);
                #[cfg(target_os = "macos")]
                let _ = self
                    .routing_actor_sender
                    .send(routing_actor::Msg::UpdatePeerIps { peer_ips })
                    .await;
                Ok(())
            }
            #[cfg(target_os = "macos")]
            RequestToRoot::TailnetServers { servers } => {
                let _ = self
                    .routing_actor_sender
                    .send(routing_actor::Msg::SetTailnetServers { servers })
                    .await;
                Ok(())
            }
        }
    }

    async fn incoming_worker_exit(&mut self, status: process::ExitStatus) -> Result<(), exitcode::ExitCode> {
        // Gone first, so a drained SetupTunnel hits the "worker gone" arm instead of a dead socket.
        self.worker_child = None;
        let _ = self.routing_actor_sender.send(routing_actor::Msg::WorkerExited).await;
        // Lines were sent before the exit but select! may pick the exit first; a late connect would leak the target to the next owner.
        while let Ok(line) = self.incoming_worker_channel.1.try_recv() {
            self.incoming_worker_line(line).await?;
        }
        self.probe_held = false;
        // A dead worker's device must never be handed to its replacement as a reusable one.
        self.teardown_any_routing().await;
        let exit = killswitch_policy::classify_worker_exit(status);
        let action = killswitch_policy::worker_exit_action(self.shutdown_ongoing, exit, &self.persisted);
        let user = self.worker_owner.as_ref().map(|owner| owner.name.as_str());
        let shutdown = self.shutdown_ongoing;
        let is_repeat = matches!(action, WorkerExitAction::StayBlocked { cause } if self.repeats_worker_failure(cause));
        if is_repeat {
            tracing::debug!(user, %status, ?shutdown, ?exit, ?action, "worker process exited");
        } else {
            tracing::info!(user, %status, ?shutdown, ?exit, ?action, "worker process exited");
        }
        if action == WorkerExitAction::ExitService {
            return Err(if status.success() {
                exitcode::OK
            } else {
                exitcode::IOERR
            });
        }
        self.shutdown_ongoing = Shutdown::None;
        match action {
            WorkerExitAction::Forget => self.forget_owner(),
            WorkerExitAction::Respawn => {
                // Ids issued to the dead worker are never answered by its replacement.
                answer_pending(&mut self.pending_responses, ServiceError::WorkerRestarting);
                self.respawn_or_forget().await;
            }
            WorkerExitAction::RespawnAfterBackoff => {
                answer_pending(&mut self.pending_responses, ServiceError::WorkerRestarting);
                self.block(ipc::BlockReason::Reconnecting).await;
                self.schedule_respawn();
            }
            WorkerExitAction::StayBlocked { cause } => self.worker_failed(cause).await,
            // Handled above: root exits with its worker.
            WorkerExitAction::ExitService => {}
        }
        Ok(())
    }

    /// A failed respawn is not fatal: root stays up with no worker and the next `start-client` tries again.
    async fn respawn_or_forget(&mut self) {
        match self.setup_worker().await {
            Ok(()) => self.restart_idle_countdown().await,
            Err(reason) => {
                tracing::error!(%reason, "respawning the worker failed");
                self.worker_failed(ipc::WorkerFailure::StartFailed).await;
            }
        }
    }

    /// Secured: stay blocked with owner and target until a StartClient respawns it. Otherwise the owner goes.
    async fn worker_failed(&mut self, cause: ipc::WorkerFailure) {
        if self.persisted.secured.is_none() {
            self.forget_owner();
            return;
        }
        if self.repeats_worker_failure(cause) {
            tracing::debug!(?cause, "worker still cannot run");
        } else {
            tracing::error!(?cause, "worker cannot run - staying blocked with its target");
        }
        self.block(ipc::BlockReason::WorkerFailed { cause }).await;
        answer_pending(&mut self.pending_responses, ServiceError::WorkerOffline);
    }

    fn repeats_worker_failure(&self, cause: ipc::WorkerFailure) -> bool {
        self.policy
            == ipc::Policy::Blocked {
                reason: ipc::BlockReason::WorkerFailed { cause },
            }
    }

    fn schedule_respawn(&mut self) {
        let delay = self
            .respawn_backoff
            .next()
            .unwrap_or(killswitch_policy::RESPAWN_MAX_DELAY);
        tracing::warn!(
            delay_ms = delay.as_millis() as u64,
            "respawning the crashed worker after a backoff"
        );
        self.respawn_at = Some(time::Instant::now() + delay);
    }

    async fn respawn_due(&mut self) {
        self.respawn_at = None;
        let worker_runs = self.worker_child.is_some();
        let shutting_down = !matches!(self.shutdown_ongoing, Shutdown::None);
        if worker_runs || shutting_down {
            return;
        }
        self.respawn_or_forget().await;
    }

    /// Always writes, so a lift also replaces an unreadable file.
    async fn set_secured(&mut self, secured: Option<Secured>) {
        self.persisted.secured = secured;
        match killswitch_policy::store_at(&self.state_dir, &self.persisted) {
            Ok(()) => {
                self.state_not_saved = None;
                self.end_unreadable_state().await;
            }
            Err(error) => {
                tracing::error!(%error, "failed to persist killswitch state");
                self.state_not_saved = Some(error.to_string());
            }
        }
    }

    /// Startup locked the LAN for the untrusted file; from here the persisted settings decide.
    async fn end_unreadable_state(&mut self) {
        if !self.state_unreadable {
            return;
        }
        self.state_unreadable = false;
        let _ = self
            .routing_actor_sender
            .send(routing_actor::Msg::SetLanLockdown {
                lan_lockdown: self.persisted.settings.lan_lockdown,
            })
            .await;
    }

    /// A command that changes what a restart resumes must not be acknowledged while the disk lags behind.
    fn unsaved_state_error(&self) -> Option<ServiceError> {
        let reason = self.state_not_saved.clone()?;
        Some(ServiceError::StateNotSaved { reason })
    }

    /// Blocked again through the routing actor, which re-asserts it on network changes, then the persisted owner's worker reconnects to its target.
    async fn apply_startup_plan(&mut self, plan: StartupPlan) {
        let StartupPlan::Block { reason, resume } = plan else {
            return;
        };
        tracing::info!(
            ?reason,
            resume = resume.is_some(),
            "keeping the killswitch from the previous run"
        );
        // Set before the block, so a block that fails to apply still keeps the file on stop.
        self.state_unreadable = reason == ipc::BlockReason::StateUnreadable;
        self.block(reason).await;
        let Some(secured) = resume else {
            return;
        };
        self.mode = secured.mode;
        self.target_dest_id = Some(secured.target.as_str().to_string());
        self.killswitch_holder = Some(secured.owner_uid);
        // As if the owner's last StartClient came again, so a later Disconnect idles out as before the restart.
        self.ignite_idle_countdown(secured.keepalive).await;
        match WorkerOwner::from_uid(secured.owner_uid) {
            Ok(owner) => {
                tracing::info!(uid = owner.uid, user = %owner.name, "resuming worker for user");
                self.worker_owner = Some(owner);
                self.respawn_or_forget().await;
            }
            Err(error) => {
                tracing::error!(%error, uid = secured.owner_uid, "cannot resume the worker for its owner");
                self.worker_failed(ipc::WorkerFailure::StartFailed).await;
            }
        }
    }

    /// Classified before any teardown: a lookup that fails keeps the block.
    async fn classify_stop(&self, stop_signal: StopSignal) -> StopOutcome {
        let markers = killswitch_policy::read_markers_at(&self.state_dir);
        let system = killswitch_policy::query_system_state().await;
        let outcome = self.decide_stop(stop_signal, system, markers);
        tracing::info!(?stop_signal, ?system, ?markers, ?outcome, "classified service stop");
        outcome
    }

    fn decide_stop(&self, stop_signal: StopSignal, system: SystemState, markers: Markers) -> StopOutcome {
        // Until root writes a fresh file, only uninstall may lift a block over one it could not trust.
        if self.state_unreadable && !markers.uninstall {
            return StopOutcome::Keep;
        }
        killswitch_policy::stop_outcome(stop_signal, system, markers, &self.persisted)
    }

    /// The last step before exit: keep the firewall, or lift it to Off or Blocked.
    async fn finish_killswitch(&mut self) {
        let unclassified = || self.decide_stop(StopSignal::Terminate, SystemState::Unknown, Markers::default());
        let outcome = self.stop_outcome.unwrap_or_else(unclassified);
        tracing::info!(?outcome, "finishing the killswitch on exit");
        let firewall = match outcome {
            StopOutcome::Keep => {
                // Retries an earlier failed write, so the next root resumes what this one held.
                if self.state_not_saved.is_some() {
                    self.set_secured(self.persisted.secured.clone()).await;
                }
                ExitFirewall::Keep
            }
            StopOutcome::LiftToOff => {
                self.set_secured(None).await;
                ExitFirewall::Reset
            }
            StopOutcome::LiftToBlocked => {
                self.set_secured(None).await;
                self.block(ipc::BlockReason::Lockdown).await;
                ExitFirewall::Keep
            }
        };
        let _ = self
            .routing_actor_sender
            .send(routing_actor::Msg::Stop { firewall })
            .await;
    }

    /// A switch disconnects, since the target is an exit of the old mode, then restarts a running worker in the new mode.
    async fn set_mode(&mut self, mode: ipc::Mode) -> ipc::SetModeResponse {
        let response = mode_change(self.mode, mode, self.config.bootstrap.is_some());
        if response != ipc::SetModeResponse::Switching {
            return response;
        }
        tracing::info!(?mode, "switching mode");
        self.disconnect_now().await;
        self.mode = mode;
        // A switch back before the old worker exits would otherwise let its replies match again.
        self.worker_mode = None;
        if matches!(self.shutdown_ongoing, Shutdown::None)
            && let Some(ref mut child) = self.worker_child
        {
            tracing::debug!("sending shutdown signal to worker process due to mode switch");
            self.shutdown_ongoing = Shutdown::RestartWorker;
            send_to_worker_lossy(RootToWorker::Shutdown, &mut child.socket_writer).await;
            self.cleanup_worker_resources().await;
        }
        response
    }

    /// The target goes with the owner; the killswitch stays as it is (recovery while armed is an invariant).
    fn forget_owner(&mut self) {
        self.worker_owner = None;
        self.target_dest_id = None;
        // Only the failed-exit path still has pending ids, and nothing restarts for them.
        answer_pending(&mut self.pending_responses, ServiceError::WorkerOffline);
    }

    /// A fresh worker runs no user probe yet; a carried target keeps the countdown suspended.
    async fn restart_idle_countdown(&mut self) {
        self.probe_held = false;
        self.sync_idle_hold().await;
    }

    async fn keep_alive_expired(&mut self, duration: Duration) -> Result<(), exitcode::ExitCode> {
        tracing::info!(?duration, "keepalive timer expired - shutting down worker process");
        if matches!(self.shutdown_ongoing, Shutdown::None)
            && let Some(ref mut child) = self.worker_child
        {
            self.shutdown_ongoing = Shutdown::Worker;
            send_to_worker_lossy(RootToWorker::Shutdown, &mut child.socket_writer).await;
            self.cleanup_worker_resources().await;
            self.target_dest_id = None;
        }
        Ok(())
    }

    /// Every failure is a reason for `SpawnFailed`, never a root exit; the caller decides what to forget.
    /// An unmarked worker fails closed, so a failed move is a failed spawn.
    #[cfg(target_os = "linux")]
    fn adopt_into_worker_cgroup(&self, child: &tokio::process::Child) -> Result<(), String> {
        let pid = child
            .id()
            .ok_or_else(|| "worker exited before joining its cgroup".to_string())?;
        worker_cgroup::adopt(&self.worker_cgroup_dir, pid).map_err(|error| error.to_string())
    }

    async fn setup_worker(&mut self) -> Result<(), String> {
        // This attempt supersedes a scheduled one; after a permanent failure that deadline would spawn again.
        self.respawn_at = None;
        let owner = self
            .worker_owner
            .clone()
            .ok_or_else(|| "no worker owner recorded".to_string())?;
        worker::probe_version(&self.worker_binary, &owner, env!("CARGO_PKG_VERSION"))
            .await
            .map_err(|error| {
                tracing::error!(%error, uid = owner.uid, "worker binary probe failed");
                error.to_string()
            })?;

        let (parent_socket, child_socket) = UnixStream::pair().map_err(|err| {
            tracing::error!(error = ?err, "unable to create socket pair for worker communication");
            format!("socket pair: {err}")
        })?;
        // Dedicated socket for passing the TUN device fd to the worker via SCM_RIGHTS,
        // kept separate from the newline-JSON control channel (a BufReader there would
        // consume bytes past a newline that a raw recvmsg for the ancillary data needs).
        let (parent_tun_socket, child_tun_socket) = UnixStream::pair().map_err(|err| {
            tracing::error!(error = ?err, "unable to create socket pair for TUN fd passing");
            format!("TUN fd socket pair: {err}")
        })?;

        // Hand the worker its end of the TUN-fd socket as the first message on the
        // control socket (a single SCM_RIGHTS datagram ahead of any JSON traffic).
        // The kernel dups the fd into the message, so it can be sent before the
        // worker even spawns. The local end must NOT be closed while that copy is
        // in flight - on macOS that poisons the socketpair and every later
        // SCM_RIGHTS send over the parent end fails with EINVAL - so it is
        // retained in WorkerChild until the worker exits.
        socket::fd_passing::send_fd(&parent_socket, &child_tun_socket).map_err(|err| {
            tracing::error!(error = ?err, "unable to send TUN fd socket to worker");
            format!("TUN fd socket handoff: {err}")
        })?;
        tracing::debug!(
            fd = std::os::fd::AsRawFd::as_raw_fd(&parent_tun_socket),
            "created TUN fd passing socket (parent end)"
        );

        let mut worker_command = TokioCommand::new(&self.worker_binary);

        // Root's whole env is inherited: its keys are world-readable config, and an allowlist would silently drop proxy/cert vars.
        worker_command
            .current_dir(&owner.home)
            // The control channel arrives as the worker's stdin: spawn dup2s the fd
            // onto fd 0 in the child, so no fd number crosses the environment and
            // no CLOEXEC toggling is needed.
            .stdin(Stdio::from(OwnedFd::from(child_socket)))
            .env("HOME", &owner.home)
            .env("USER", &owner.name)
            .env("LOGNAME", &owner.name)
            .env(hopr::CURVY_ZK_DIR_ENV, &self.config.curvy_zk_dir);
        // std clears the supplementary groups on the uid drop; only the primary gid remains.
        #[cfg(target_os = "linux")]
        worker_command.uid(owner.uid).gid(owner.gid);
        // pf passes the worker by this gid; the worker verifies it holds nothing else.
        #[cfg(target_os = "macos")]
        worker_command.uid(owner.uid).gid(self.worker_gid);

        // Before spawn, so only the startup send can fail with a worker running, and that path kills it.
        parent_socket.set_nonblocking(true).map_err(|err| {
            tracing::error!(error = ?err, "unable to set non-blocking mode on parent socket");
            format!("parent socket: {err}")
        })?;

        let parent_stream = TokioUnixStream::from_std(parent_socket).map_err(|err| {
            tracing::error!(error = ?err, "unable to create unix stream from socket");
            format!("parent stream: {err}")
        })?;

        // Always set, so a value in root's own env never leaks into the worker.
        worker_command.env(
            logging::ENV_VAR_STARTUP_LOG,
            killswitch_policy::startup_log(&self.policy).as_str(),
        );
        // Only when root itself logs to a file; otherwise both log to stdout.
        if self.cli.log_file.is_some() {
            worker_command.env(
                logging::ENV_VAR_LOG_FILE,
                owner.dirs.logs.join(logging::WORKER_LOG_FILE),
            );
        }
        let mut child = worker_command.spawn().map_err(|err| {
            tracing::error!(error = ?err, uid = owner.uid, "unable to spawn worker process");
            format!("spawn: {err}")
        })?;
        #[cfg(target_os = "linux")]
        if let Err(error) = self.adopt_into_worker_cgroup(&child) {
            tracing::error!(%error, "unable to move the worker into its cgroup");
            let _ = child.start_kill();
            return Err(error);
        }

        // root <-> worker communication setup
        tracing::debug!("splitting unix stream into reader and writer halves");
        let (reader_half, writer_half) = io::split(parent_stream);
        let reader = BufReader::new(reader_half);
        let mut socket_lines_reader = reader.lines();
        let mut socket_writer = BufWriter::new(writer_half);

        // send initial configuration and resources to worker
        self.refresh_wan_dns().await;
        let mut spawn_params = self
            .cli
            .spawn_params(owner.dirs.clone())
            .with_wan_dns(self.wan_dns.clone())
            .with_allow_tailnet(self.persisted.settings.allow_tailnet);
        if self.killswitch_armed() {
            spawn_params = spawn_params.armed();
        }
        self.worker_mode = Some(self.mode);
        let delivered = send_to_worker(
            RootToWorker::StartupParams {
                config: Box::new(self.effective_config()),
                spawn_params: Box::new(spawn_params),
                target_dest_id: self.target_dest_id.clone(),
            },
            &mut socket_writer,
        )
        .await;
        // No kill_on_drop: the listener drops the child on teardown, and the worker must get EOF, not SIGKILL.
        if delivered.is_err() {
            let _ = child.start_kill();
            return Err("startup params not delivered to the worker".to_string());
        }

        let cancel = CancellationToken::new();
        let owned_cancel = cancel.clone();
        let lines_sender = self.incoming_worker_channel.0.clone();
        let exit_sender = self.worker_exit_channel.0.clone();
        let kill = CancellationToken::new();
        let owned_kill = kill.clone();
        tokio::spawn(async move {
            // A cancelled token resolves on every poll; kill once, then keep waiting for the exit.
            let mut kill_sent = false;
            loop {
                tokio::select! {
                    _ = owned_kill.cancelled(), if !kill_sent => {
                        kill_sent = true;
                        let _ = child.start_kill();
                    },
                    Ok(Some(line)) = socket_lines_reader.next_line() => {
                        let _ = lines_sender.send(line.clone()).await.map_err(|err| {
                            tracing::error!(error = ?err, "worker channel receiver dropped");
                        });
                    },
                    Ok(status) = child.wait() => {
                        let _ = exit_sender.send(status).await.map_err(|err| {
                            tracing::error!(error = ?err, "worker exit channel receiver dropped");
                        });
                        break;
                    },
                    _ = owned_cancel.cancelled() => {
                        tracing::debug!("worker command listener received cancellation");
                        break;
                    }
                    else => {
                        tracing::warn!("worker streams closed");
                        break;
                    }
                }
            }
        });

        self.worker_child = Some(WorkerChild {
            cancel,
            socket_writer,
            tun_fd_socket: parent_tun_socket,
            _child_tun_socket: child_tun_socket,
            kill,
        });
        let _ = self.routing_actor_sender.send(routing_actor::Msg::WorkerStarted).await;
        if let Some(reason) = killswitch_policy::block_on_spawn(&self.policy, self.persisted.secured.is_some()) {
            self.block(reason).await;
        }
        Ok(())
    }

    /// Asks the routing actor to tear down any active routing and waits for completion,
    /// so callers (disconnect, worker cleanup, shutdown) don't proceed mid-teardown.
    async fn teardown_any_routing(&self) {
        let (reply_tx, reply_rx) = oneshot::channel();
        let _ = self
            .routing_actor_sender
            .send(routing_actor::Msg::TeardownRouting { reply: reply_tx })
            .await;
        let _ = reply_rx.await;
    }

    /// Remove routing and stop ping tasks
    async fn teardown(&mut self) {
        self.traffic.shutdown();
        self.cleanup_worker_resources().await;
        if let Some(ref mut child) = self.worker_child {
            child.cancel.cancel();
        }
    }

    async fn cleanup_worker_resources(&mut self) {
        self.probe_held = false;
        // Without a node no address is an announced peer.
        self.traffic.update_hopr_peers(&[]);
        self.ping_tasks.shutdown().await;
        self.teardown_any_routing().await;
        let worker_gone = self.worker_gone_error();
        answer_pending(&mut self.pending_responses, worker_gone);
        // No worker to idle out; the next start syncs the hold again.
        self.countdown_suspended = true;
        let _ = self
            .keep_alive_instruction_sender
            .send(KeepAliveInstruction::Suspend)
            .await;
    }

    async fn setup_static_routing(
        &self,
        interface_address: String,
        mtu: u32,
        dns: Option<String>,
        blokli_ip: Ipv4Addr,
        #[cfg(target_os = "macos")] peer_ips: Vec<Ipv4Addr>,
    ) -> Result<(String, OwnedFd), String> {
        // macOS still routes the worker's WAN destinations by address; Linux routes it by its mark.
        #[cfg(target_os = "macos")]
        let worker_remotes = {
            let wan_dns_v4 = self.wan_dns.iter().filter_map(|ip| match ip {
                IpAddr::V4(v4) => Some(*v4),
                IpAddr::V6(_) => None,
            });
            let mut remotes: Vec<Ipv4Addr> = peer_ips.into_iter().chain([blokli_ip]).chain(wan_dns_v4).collect();
            remotes.sort();
            remotes.dedup();
            remotes
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        let _ = self
            .routing_actor_sender
            .send(routing_actor::Msg::SetupRouting {
                interface_address,
                mtu,
                dns,
                blokli_ip,
                #[cfg(target_os = "macos")]
                worker_remotes,
                reply: reply_tx,
            })
            .await;
        match reply_rx.await {
            Ok(res) => res,
            Err(_) => Err("routing actor dropped reply channel".to_string()),
        }
    }

    /// Ignite runs the countdown, so a carried target must suspend it again right away.
    async fn ignite_idle_countdown(&mut self, keepalive: Duration) {
        self.remember_keepalive(keepalive).await;
        let _ = self
            .keep_alive_instruction_sender
            .send(KeepAliveInstruction::Ignite(keepalive))
            .await;
        self.countdown_suspended = false;
        self.sync_idle_hold().await;
    }

    /// A secured target saves the new duration, so a resume after a restart idles out the same.
    async fn remember_keepalive(&mut self, keepalive: Duration) {
        self.keepalive = keepalive;
        let Some(secured) = &self.persisted.secured else {
            return;
        };
        let unchanged = secured.keepalive == keepalive;
        // After a failed save memory is ahead of the disk, so a repeat must still write.
        let saved = self.state_not_saved.is_none();
        if unchanged && saved {
            return;
        }
        let updated = Secured {
            keepalive,
            ..secured.clone()
        };
        self.set_secured(Some(updated)).await;
    }

    /// A target or a user probe holds the idle countdown; Suspend/Resume go out only on change.
    async fn sync_idle_hold(&mut self) {
        let held = self.target_dest_id.is_some() || self.probe_held;
        if held == self.countdown_suspended {
            return;
        }
        self.countdown_suspended = held;
        let instruction = match held {
            true => KeepAliveInstruction::Suspend,
            false => KeepAliveInstruction::Resume,
        };
        let _ = self.keep_alive_instruction_sender.send(instruction).await;
    }

    /// True when this Disconnect changed the policy; under lockdown it may keep the block as it was.
    async fn handle_disconnect_cmd(&mut self, cmd: &WorkerCommand) -> bool {
        if !matches!(cmd, WorkerCommand::Disconnect) {
            return false;
        }
        tracing::debug!("clearing target destination from disconnect command");
        let policy_before = self.policy.clone();
        self.disconnect_now().await;
        let lifted = policy_before != self.policy;
        if lifted {
            tracing::info!(?policy_before, policy_after = ?self.policy, "disconnect lifted the killswitch");
        }
        lifted
    }

    /// Disconnect's root half; idempotent, so callers need not know whether anything is connected.
    async fn disconnect_now(&mut self) {
        self.target_dest_id = None;
        // The killswitch must not open while the exit's routes and DNS are still in place.
        self.teardown_any_routing().await;
        self.disable_killswitch().await;
        self.sync_idle_hold().await;
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    // The caller is blocked on this oneshot; dropping it is what produced the EOF.
    #[tokio::test]
    async fn pending_callers_are_answered_instead_of_dropped() {
        let (tx, rx) = oneshot::channel();
        let mut pending = HashMap::from([(1u64, tx)]);

        answer_pending(&mut pending, ServiceError::WorkerRestarting);

        assert!(matches!(
            rx.await,
            Ok(Reply::Err {
                error: ServiceError::WorkerRestarting
            })
        ));
        assert!(pending.is_empty());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fd_send_does_not_block_the_async_runtime() {
        let started = Instant::now();
        let operation = tokio::spawn(run_blocking_io(|| {
            std::thread::sleep(Duration::from_millis(150));
            Ok(())
        }));

        time::sleep(Duration::from_millis(20)).await;
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "the async runtime was blocked by send_fd"
        );

        operation.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn lossy_send_survives_a_dead_peer_without_erroring_out() {
        let (a, b) = UnixStream::pair().expect("socketpair");
        a.set_nonblocking(true).expect("nonblocking");
        let stream = TokioUnixStream::from_std(a).expect("tokio stream");
        let (_read_half, write_half) = io::split(stream);
        let mut writer = BufWriter::new(write_half);
        drop(b);
        // The kernel may accept a first write into the dead socket's buffer;
        // the broken pipe must surface within a few flushes and be reported as
        // `false`, never as a daemon-fatal error.
        for _ in 0..8 {
            if !send_to_worker_lossy(RootToWorker::Shutdown, &mut writer).await {
                return;
            }
        }
        panic!("send to a dead peer never failed");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn lossy_send_reports_success_on_a_live_peer() {
        let (a, b) = UnixStream::pair().expect("socketpair");
        a.set_nonblocking(true).expect("nonblocking");
        let stream = TokioUnixStream::from_std(a).expect("tokio stream");
        let (_read_half, write_half) = io::split(stream);
        let mut writer = BufWriter::new(write_half);
        assert!(send_to_worker_lossy(RootToWorker::Shutdown, &mut writer).await);
        drop(b);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fd_send_retry_succeeds_first_try_without_retrying() {
        let attempts = std::cell::Cell::new(0u32);
        let result = retry_once(Duration::ZERO, || {
            attempts.set(attempts.get() + 1);
            async { Ok(()) }
        })
        .await;
        assert!(result.is_ok());
        assert_eq!(attempts.get(), 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fd_send_retry_recovers_from_a_single_failure() {
        let attempts = std::cell::Cell::new(0u32);
        let result = retry_once(Duration::ZERO, || {
            attempts.set(attempts.get() + 1);
            let attempt = attempts.get();
            async move {
                if attempt == 1 {
                    Err(io::Error::from_raw_os_error(libc::EINVAL))
                } else {
                    Ok(())
                }
            }
        })
        .await;
        assert!(result.is_ok());
        assert_eq!(attempts.get(), 2);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fd_send_retry_gives_up_after_the_second_failure() {
        let attempts = std::cell::Cell::new(0u32);
        let result = retry_once(Duration::ZERO, || {
            attempts.set(attempts.get() + 1);
            async { Err(io::Error::from_raw_os_error(libc::EINVAL)) }
        })
        .await;
        assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::EINVAL));
        assert_eq!(attempts.get(), 2);
    }

    #[test]
    fn a_mode_request_switches_only_to_an_available_other_mode() {
        use ipc::Mode::{Bootstrap, Normal};
        use ipc::SetModeResponse::{Switching, Unavailable, Unchanged};

        assert_eq!(Switching, mode_change(Normal, Bootstrap, true));
        assert_eq!(Switching, mode_change(Bootstrap, Normal, true));
        assert_eq!(Unchanged, mode_change(Normal, Normal, true));
        assert_eq!(Unchanged, mode_change(Bootstrap, Bootstrap, true));
        assert_eq!(Unavailable, mode_change(Normal, Bootstrap, false));
        // Leaving bootstrap mode stays possible after a reload removed the section.
        assert_eq!(Switching, mode_change(Bootstrap, Normal, false));
    }

    #[test]
    fn only_a_worker_of_the_current_mode_sets_the_target() {
        use ipc::Mode::{Bootstrap, Normal};
        let exit = || "exit-a".to_string();

        assert_eq!(Some(exit()), target_from_reply(exit(), Some(Normal), Normal));
        assert_eq!(Some(exit()), target_from_reply(exit(), Some(Bootstrap), Bootstrap));
        // A late reply from the worker a mode switch is stopping names an exit of the old mode.
        assert_eq!(None, target_from_reply(exit(), Some(Normal), Bootstrap));
        assert_eq!(None, target_from_reply(exit(), Some(Bootstrap), Normal));
        // A worker a switch is retiring has no mode, even if the mode switched back.
        assert_eq!(None, target_from_reply(exit(), None, Normal));
        assert_eq!(None, target_from_reply(exit(), None, Bootstrap));
    }

    const ALICE: u32 = 1000;
    const BOB: u32 = 1001;

    fn start_client() -> Request {
        Request::StartClient {
            timeout: Duration::from_secs(1),
        }
    }

    #[test]
    fn without_an_owner_everything_is_open_except_owning_as_root() {
        assert!(gate(None, &Request::Status, BOB).is_none());
        assert!(gate(None, &Request::StopClient, BOB).is_none());
        assert!(gate(None, &start_client(), BOB).is_none());
        assert_eq!(gate(None, &start_client(), 0), Some(ServiceError::RootCannotOwnWorker));
    }

    #[test]
    fn another_user_is_refused_everything_but_ping_and_info() {
        for request in [
            Request::Status,
            Request::Destinations,
            Request::Connect {
                destination: "x".into(),
            },
            Request::StopClient,
            Request::SetKillswitch {
                lockdown: Some(false),
                lan_lockdown: None,
                allow_tailnet: None,
            },
            start_client(),
        ] {
            assert_eq!(
                gate(Some(ALICE), &request, BOB),
                Some(ServiceError::InUseByOtherUser),
                "{request:?}"
            );
            assert!(gate(Some(ALICE), &request, ALICE).is_none(), "{request:?}");
        }
        assert!(gate(Some(ALICE), &Request::Ping, BOB).is_none());
        assert!(gate(Some(ALICE), &Request::Info, BOB).is_none());
    }

    #[test]
    fn root_reads_and_stops_but_never_owns() {
        assert!(gate(Some(ALICE), &Request::Status, 0).is_none());
        assert!(gate(Some(ALICE), &Request::StopClient, 0).is_none());
        assert_eq!(
            gate(Some(ALICE), &start_client(), 0),
            Some(ServiceError::RootCannotOwnWorker)
        );
    }

    /// Root as `daemon` builds it, with a routing actor that applies nothing and reports each policy it was sent.
    fn daemon_state(state_dir: &Path) -> (DaemonState, mpsc::UnboundedReceiver<TunnelAccess>) {
        use clap::Parser;
        #[cfg(target_os = "linux")]
        let args = vec!["gnosis_vpn-root", "--hopr-blokli-url", "http://127.0.0.1:1"];
        #[cfg(target_os = "macos")]
        let args = vec![
            "gnosis_vpn-root",
            "--hopr-blokli-url",
            "http://127.0.0.1:1",
            "--worker-gid",
            "26486",
        ];
        let cli = cli::Cli::try_parse_from(args).expect("cli");
        let (routing_actor_sender, mut routing_actor) = mpsc::channel(32);
        let (applied_tx, applied_rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Some(msg) = routing_actor.recv().await {
                match msg {
                    routing_actor::Msg::ApplyPolicy { tunnel, reply, .. } => {
                        let _ = applied_tx.send(tunnel);
                        let _ = reply.send(Ok(()));
                    }
                    routing_actor::Msg::TeardownRouting { reply } => {
                        let _ = reply.send(());
                    }
                    _ => {}
                }
            }
        });
        let state = DaemonState {
            cli,
            worker_binary: PathBuf::from("/nonexistent/gnosis_vpn-worker"),
            worker_owner: None,
            killswitch_holder: None,
            wan_dns: Vec::new(),
            config: config::parse("version = 7").expect("minimal config"),
            mode: ipc::Mode::Normal,
            config_path: PathBuf::from("/nonexistent/config.toml"),
            incoming_worker_channel: mpsc::channel(32),
            pending_response_counter: 0,
            lifted_through_id: 0,
            connect_issued_id: 0,
            pending_responses: HashMap::new(),
            ping_tasks: JoinSet::new(),
            reload_handle: None,
            shutdown_ongoing: Shutdown::None,
            target_dest_id: None,
            worker_mode: None,
            probe_held: false,
            countdown_suspended: false,
            keepalive: Duration::ZERO,
            worker_child: None,
            worker_exit_channel: mpsc::channel(1),
            keep_alive_instruction_sender: mpsc::channel(32).0,
            routing_actor_sender,
            traffic: traffic::TrafficService::new(),
            persisted: PersistedKillswitch::default(),
            state_dir: state_dir.to_path_buf(),
            policy: ipc::Policy::Off,
            stop_outcome: None,
            respawn_backoff: killswitch_policy::respawn_backoff(),
            respawn_at: None,
            #[cfg(target_os = "linux")]
            worker_cgroup_dir: state_dir.join("worker"),
            #[cfg(target_os = "macos")]
            worker_gid: 0,
            state_not_saved: None,
            state_unreadable: false,
        };
        (state, applied_rx)
    }

    /// A Connect was accepted while the killswitch was Off; the worker dies before it arms anything.
    fn accepted_connect_without_rules(state: &mut DaemonState) {
        state.persisted.secured = Some(Secured {
            owner_uid: ALICE,
            target: ipc::DestinationId::from("exit-a".to_string()),
            mode: ipc::Mode::Normal,
            keepalive: Duration::from_secs(60),
        });
        state.policy = ipc::Policy::Connecting;
    }

    fn last_applied(applied: &mut mpsc::UnboundedReceiver<TunnelAccess>) -> Option<TunnelAccess> {
        let mut last = None;
        while let Ok(tunnel) = applied.try_recv() {
            last = Some(tunnel);
        }
        last
    }

    #[tokio::test(flavor = "current_thread")]
    async fn every_blocked_status_after_a_worker_exit_has_closed_rules_behind_it() -> anyhow::Result<()> {
        use std::os::unix::process::ExitStatusExt;
        let killed = process::ExitStatus::from_raw(libc::SIGKILL);
        let permanent = process::ExitStatus::from_raw(exitcode::CONFIG << 8);

        for status in [killed, permanent] {
            let dir = tempfile::tempdir()?;
            let (mut state, mut applied) = daemon_state(dir.path());
            accepted_connect_without_rules(&mut state);

            let _ = state.incoming_worker_exit(status).await;

            assert!(
                matches!(state.policy, ipc::Policy::Blocked { .. }),
                "{status}: {:?}",
                state.policy
            );
            assert_eq!(last_applied(&mut applied), Some(TunnelAccess::Closed), "{status}");
        }
        Ok(())
    }

    /// A running worker; the returned lines are what root sends it.
    fn attach_worker(state: &mut DaemonState) -> anyhow::Result<io::Lines<BufReader<TokioUnixStream>>> {
        let (root_end, worker_end) = TokioUnixStream::pair()?;
        let (_, writer_half) = io::split(root_end);
        let (tun_fd_socket, child_tun_socket) = UnixStream::pair()?;
        state.worker_child = Some(WorkerChild {
            socket_writer: BufWriter::new(writer_half),
            cancel: CancellationToken::new(),
            tun_fd_socket,
            _child_tun_socket: child_tun_socket,
            kill: CancellationToken::new(),
        });
        Ok(BufReader::new(worker_end).lines())
    }

    // Root may start before the network; the servers it brings must reach the worker whatever the policy.
    #[tokio::test(flavor = "current_thread")]
    async fn a_network_change_hands_only_new_wan_dns_to_the_worker_in_every_policy() -> anyhow::Result<()> {
        use routing_actor::{NetworkChange, SessionAction};
        let servers: Vec<IpAddr> = vec!["192.0.2.53".parse()?];
        let policies = [
            ipc::Policy::Off,
            ipc::Policy::Blocked {
                reason: ipc::BlockReason::Reconnecting,
            },
            ipc::Policy::Blocked {
                reason: ipc::BlockReason::Lockdown,
            },
            ipc::Policy::Connecting,
            ipc::Policy::Connected,
        ];
        for policy in policies {
            let dir = tempfile::tempdir()?;
            let (mut state, _applied) = daemon_state(dir.path());
            state.policy = policy.clone();
            let mut worker = attach_worker(&mut state)?;

            for wan_dns in [servers.clone(), servers.clone(), Vec::new()] {
                state
                    .incoming_network_change(NetworkChange {
                        wan_dns,
                        session: SessionAction::Keep,
                    })
                    .await;
            }
            state.worker_child = None;

            let mut sent = Vec::new();
            while let Some(line) = worker.next_line().await? {
                sent.push(serde_json::from_str::<RootToWorker>(&line)?);
            }
            assert_eq!(sent.len(), 1, "{policy:?}: {sent:?}");
            assert!(
                matches!(&sent[0], RootToWorker::WanDns { servers: sent_servers } if *sent_servers == servers),
                "{policy:?}: {sent:?}"
            );
        }
        Ok(())
    }

    // A persisted target of the old mode would resume after a restart and undo the switch.
    #[tokio::test(flavor = "current_thread")]
    async fn a_mode_switch_lifts_like_disconnect() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let (mut state, _applied) = daemon_state(dir.path());
        state.mode = ipc::Mode::Bootstrap;
        accepted_connect_without_rules(&mut state);
        state.policy = ipc::Policy::Connected;
        state.target_dest_id = Some("exit-a".to_string());

        let response = state.set_mode(ipc::Mode::Normal).await;

        assert_eq!(response, ipc::SetModeResponse::Switching);
        assert_eq!(state.policy, ipc::Policy::Off);
        assert_eq!(state.target_dest_id, None);
        let persisted = killswitch_policy::load_at(dir.path())?.expect("state file written");
        assert_eq!(persisted.secured, None);
        Ok(())
    }

    // Disconnect cancels a pending respawn; its timer must not serve the next crash's longer backoff.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_cancelled_respawns_stale_timer_does_not_respawn_early() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let (mut state, _applied) = daemon_state(dir.path());
        accepted_connect_without_rules(&mut state);
        state.schedule_respawn();
        state.disable_killswitch().await;
        accepted_connect_without_rules(&mut state);
        // The second backoff step: due 2 s from now, while the cancelled one was due after 1 s.
        state.schedule_respawn();

        // Without an owner a due respawn fails at once, so a WorkerFailed policy marks when it ran.
        let (_signal_tx, signal_rx) = mpsc::channel(1);
        let (_socket_tx, socket_rx) = mpsc::channel(1);
        let (_config_tx, config_rx) = mpsc::channel(1);
        let (_expired_tx, expired_rx) = mpsc::channel(1);
        let (_network_change_tx, network_change_rx) = mpsc::unbounded_channel();
        let main_loop = state.daemon_loop(signal_rx, socket_rx, config_rx, expired_rx, network_change_rx);
        let _ = time::timeout(Duration::from_millis(1500), main_loop).await;
        assert_eq!(state.policy, ipc::Policy::Connecting, "respawned before its backoff");

        let (_signal_tx, signal_rx) = mpsc::channel(1);
        let (_socket_tx, socket_rx) = mpsc::channel(1);
        let (_config_tx, config_rx) = mpsc::channel(1);
        let (_expired_tx, expired_rx) = mpsc::channel(1);
        let (_network_change_tx, network_change_rx) = mpsc::unbounded_channel();
        let main_loop = state.daemon_loop(signal_rx, socket_rx, config_rx, expired_rx, network_change_rx);
        let _ = time::timeout(Duration::from_secs(1), main_loop).await;
        assert!(
            killswitch_policy::is_worker_failed(&state.policy),
            "no respawn once the backoff passed: {:?}",
            state.policy
        );
        Ok(())
    }

    // The block never applied, so Status stays Off, yet the unreadable file must survive settings changes and the stop.
    #[tokio::test(flavor = "current_thread")]
    async fn an_unreadable_state_is_kept_when_its_startup_block_fails() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let (mut state, _applied) = daemon_state(dir.path());
        let (failing_sender, mut failing_actor) = mpsc::channel(32);
        tokio::spawn(async move {
            while let Some(msg) = failing_actor.recv().await {
                if let routing_actor::Msg::ApplyPolicy { reply, .. } = msg {
                    let _ = reply.send(Err("nft failed".to_string()));
                }
            }
        });
        state.routing_actor_sender = failing_sender;

        state
            .apply_startup_plan(StartupPlan::Block {
                reason: ipc::BlockReason::StateUnreadable,
                resume: None,
            })
            .await;

        assert_eq!(state.policy, ipc::Policy::Off);
        let outcome = state.decide_stop(StopSignal::Terminate, SystemState::Running, Markers::default());
        assert_eq!(outcome, StopOutcome::Keep);
        let lockdown = killswitch_policy::SettingsChange {
            lockdown: Some(true),
            ..killswitch_policy::SettingsChange::default()
        };
        let change = state.set_killswitch(lockdown).await?;
        assert_eq!(change, ipc::SetKillswitchResponse::StateUnreadable);
        state.disable_killswitch().await;
        let outcome = state.decide_stop(StopSignal::Terminate, SystemState::Running, Markers::default());
        assert_eq!(outcome, StopOutcome::LiftToOff, "a Disconnect replaced the file");
        Ok(())
    }

    // The saved connect replaced the untrusted file, so a user stop lifts like any other.
    #[tokio::test(flavor = "current_thread")]
    async fn a_saved_connect_ends_an_unreadable_state() -> anyhow::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir()?;
        let (mut state, _applied) = daemon_state(dir.path());
        state
            .apply_startup_plan(StartupPlan::Block {
                reason: ipc::BlockReason::StateUnreadable,
                resume: None,
            })
            .await;
        state.worker_owner = Some(WorkerOwner::from_uid(dir.path().metadata()?.uid())?);
        state.worker_mode = Some(ipc::Mode::Normal);

        let lan_lockdown = killswitch_policy::SettingsChange {
            lan_lockdown: Some(true),
            ..killswitch_policy::SettingsChange::default()
        };
        let refused = state.set_killswitch(lan_lockdown).await?;
        let _ = state.incoming_worker_response(1, connecting_to("exit-a")).await;

        assert!(state.unsaved_state_error().is_none());
        let outcome = state.decide_stop(StopSignal::Terminate, SystemState::Running, Markers::default());
        assert_eq!(outcome, StopOutcome::LiftToOff);
        assert_eq!(refused, ipc::SetKillswitchResponse::StateUnreadable);
        let change = state.set_killswitch(lan_lockdown).await?;
        assert!(
            matches!(change, ipc::SetKillswitchResponse::Applied { .. }),
            "{change:?}"
        );
        assert!(state.persisted.settings.lan_lockdown);
        Ok(())
    }

    // Startup locked the LAN for the untrusted file; the replacement's settings must reach the firewall.
    #[tokio::test(flavor = "current_thread")]
    async fn replacing_an_unreadable_state_syncs_lan_lockdown() -> anyhow::Result<()> {
        use std::os::unix::fs::MetadataExt;
        for replace_with_connect in [false, true] {
            let dir = tempfile::tempdir()?;
            let (mut state, _applied) = daemon_state(dir.path());
            let (recording_sender, mut recording_actor) = mpsc::channel(32);
            let (lan_tx, mut lan_rx) = mpsc::unbounded_channel();
            tokio::spawn(async move {
                while let Some(msg) = recording_actor.recv().await {
                    match msg {
                        routing_actor::Msg::ApplyPolicy { reply, .. } => {
                            let _ = reply.send(Ok(()));
                        }
                        routing_actor::Msg::SetLanLockdown { lan_lockdown } => {
                            let _ = lan_tx.send(lan_lockdown);
                        }
                        _ => {}
                    }
                }
            });
            state.routing_actor_sender = recording_sender;
            state
                .apply_startup_plan(StartupPlan::Block {
                    reason: ipc::BlockReason::StateUnreadable,
                    resume: None,
                })
                .await;

            if replace_with_connect {
                state.worker_owner = Some(WorkerOwner::from_uid(dir.path().metadata()?.uid())?);
                state.worker_mode = Some(ipc::Mode::Normal);
                let _ = state.incoming_worker_response(1, connecting_to("exit-a")).await;
            } else {
                state.disable_killswitch().await;
            }

            tokio::task::yield_now().await;
            assert_eq!(lan_rx.try_recv().ok(), Some(false), "connect: {replace_with_connect}");
        }
        Ok(())
    }

    // Lockdown lowers a lift only to Blocked; without it the firewall goes Off.
    #[tokio::test(flavor = "current_thread")]
    async fn a_disconnect_under_lockdown_returns_to_blocked() -> anyhow::Result<()> {
        for lockdown in [true, false] {
            let dir = tempfile::tempdir()?;
            let (mut state, mut applied) = daemon_state(dir.path());
            accepted_connect_without_rules(&mut state);
            state.persisted.settings.lockdown = lockdown;

            state.disable_killswitch().await;

            let expected = match lockdown {
                true => ipc::Policy::Blocked {
                    reason: ipc::BlockReason::Lockdown,
                },
                false => ipc::Policy::Off,
            };
            assert_eq!(state.policy, expected, "lockdown: {lockdown}");
            let closed = last_applied(&mut applied) == Some(TunnelAccess::Closed);
            assert_eq!(closed, lockdown, "lockdown: {lockdown}");
        }
        Ok(())
    }

    // No worker asked for these rules, so the stop must not read as a connect in progress.
    #[tokio::test(flavor = "current_thread")]
    async fn a_lockdown_stop_blocks_for_lockdown() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let (mut state, mut applied) = daemon_state(dir.path());
        accepted_connect_without_rules(&mut state);
        state.persisted.settings.lockdown = true;
        state.stop_outcome = Some(StopOutcome::LiftToBlocked);

        state.finish_killswitch().await;

        assert_eq!(
            state.policy,
            ipc::Policy::Blocked {
                reason: ipc::BlockReason::Lockdown
            }
        );
        assert_eq!(last_applied(&mut applied), Some(TunnelAccess::Closed));
        assert_eq!(state.persisted.secured, None);
        Ok(())
    }

    // A persisted bootstrap target would resume after a restart into a mode the config no longer has.
    #[tokio::test(flavor = "current_thread")]
    async fn a_config_without_bootstrap_lifts_a_bootstrap_connection_like_disconnect() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let (mut state, _applied) = daemon_state(dir.path());
        state.config_path = dir.path().join("config.toml");
        let geoip_db = dir.path().join("geoip.mmdb");
        std::fs::write(&geoip_db, "")?;
        let config = format!(
            "version = 7\ngeoip_db = {geoip_db:?}\ncurvy_zk_dir = {:?}\n",
            dir.path()
        );
        std::fs::write(&state.config_path, config)?;
        state.mode = ipc::Mode::Bootstrap;
        state
            .set_secured(Some(Secured {
                owner_uid: ALICE,
                target: ipc::DestinationId::from("exit-a".to_string()),
                mode: ipc::Mode::Bootstrap,
                keepalive: Duration::from_secs(60),
            }))
            .await;
        state.policy = ipc::Policy::Connected;
        state.target_dest_id = Some("exit-a".to_string());

        let _ = state.incoming_config_change().await;

        assert_eq!(state.mode, ipc::Mode::Normal);
        assert_eq!(state.policy, ipc::Policy::Off);
        assert_eq!(state.target_dest_id, None);
        let persisted = killswitch_policy::load_at(dir.path())?.expect("state file written");
        assert_eq!(persisted.secured, None);
        Ok(())
    }

    // A StartClient during the backoff spawns early; the old deadline would spawn again after a permanent failure.
    #[tokio::test(flavor = "current_thread")]
    async fn a_spawn_attempt_cancels_a_pending_respawn() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut state, _applied) = daemon_state(dir.path());
        state.respawn_at = Some(time::Instant::now() + Duration::from_secs(4));

        let _ = state.setup_worker().await;

        assert_eq!(state.respawn_at, None);
    }

    /// A routing actor whose firewall refuses every policy.
    fn refusing_routing_actor() -> mpsc::Sender<routing_actor::Msg> {
        let (sender, mut receiver) = mpsc::channel(32);
        tokio::spawn(async move {
            while let Some(msg) = receiver.recv().await {
                if let routing_actor::Msg::ApplyPolicy { reply, .. } = msg {
                    let _ = reply.send(Err("nft refused".to_string()));
                }
            }
        });
        sender
    }

    // Status must never claim a block the firewall does not enforce.
    #[tokio::test(flavor = "current_thread")]
    async fn a_refused_block_keeps_the_last_confirmed_policy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut state, _applied) = daemon_state(dir.path());
        state.routing_actor_sender = refusing_routing_actor();
        state.policy = ipc::Policy::Connected;

        state.block(ipc::BlockReason::Reconnecting).await;

        assert_eq!(state.policy, ipc::Policy::Connected);
    }

    fn destination(id: &str) -> Box<ipc::Destination> {
        Box::new(ipc::Destination {
            id: id.to_string().into(),
            meta: ipc::Meta::default(),
            geo: None,
            address: ipc::Address::new([1; 20]),
            hops: ipc::Hops::try_from(1).expect("hops"),
            gnosis_vpn_server: "10.0.0.1:8000".parse().expect("addr"),
            wireguard_server: "10.0.0.1:51820".parse().expect("addr"),
            source: ipc::DestinationSource::Discovered,
            overrides: ipc::Overrides::default(),
        })
    }

    fn connecting_to(id: &str) -> Response {
        Response::Connect(ipc::ConnectResponse::Connecting {
            destination: destination(id),
        })
    }

    /// The worker's request for the block, as its core sends it for an accepted connect.
    fn lockdown_request(tunnel: TunnelAccess) -> RequestToRoot {
        RequestToRoot::KillswitchLockdown { request_id: 1, tunnel }
    }

    /// A Connect sent to the worker and not answered yet.
    fn connect_in_flight(state: &mut DaemonState) {
        state.pending_response_counter += 1;
        state.connect_issued_id = state.pending_response_counter;
    }

    // The block must hold from the click; the worker asks for it before it replies, so the reply arms nothing itself.
    #[tokio::test(flavor = "current_thread")]
    async fn the_block_at_a_connect_comes_from_the_workers_request() -> anyhow::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir()?;
        let (mut state, mut applied) = daemon_state(dir.path());
        let owner_uid = dir.path().metadata()?.uid();
        state.worker_owner = Some(WorkerOwner::from_uid(owner_uid)?);
        state.worker_mode = Some(ipc::Mode::Normal);
        connect_in_flight(&mut state);

        let _ = state
            .incoming_worker_request(lockdown_request(TunnelAccess::Closed))
            .await;

        assert_eq!(last_applied(&mut applied), Some(TunnelAccess::Closed));
        assert_eq!(state.policy, ipc::Policy::Connecting);
        assert_eq!(state.killswitch_holder, Some(owner_uid));

        let accepted = [
            connecting_to("exit-a"),
            Response::Connect(ipc::ConnectResponse::WaitingToConnect {
                destination: destination("exit-a"),
                route_health: ipc::RouteHealthState::Probing,
            }),
        ];
        for reply in accepted {
            let dir = tempfile::tempdir()?;
            let (mut state, mut applied) = daemon_state(dir.path());
            state.worker_owner = Some(WorkerOwner::from_uid(owner_uid)?);
            state.worker_mode = Some(ipc::Mode::Normal);

            let _ = state.incoming_worker_response(1, reply.clone()).await;

            assert_eq!(last_applied(&mut applied), None, "{reply:?}");
            assert_eq!(state.policy, ipc::Policy::Off, "{reply:?}");
        }
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_refused_or_stale_connect_applies_nothing() -> anyhow::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let refused = [
            Response::Connect(ipc::ConnectResponse::DestinationNotFound),
            Response::Connect(ipc::ConnectResponse::OtherVpnActive {
                interfaces: vec!["wg0".to_string()],
            }),
            Response::Connect(ipc::ConnectResponse::UnableToConnect {
                destination: destination("exit-a"),
                route_health: ipc::RouteHealthState::NotAllowed,
            }),
            Response::Connect(ipc::ConnectResponse::AlreadyConnected {
                destination: destination("exit-a"),
            }),
            Response::Connect(ipc::ConnectResponse::KillswitchFailed {
                reason: "nft refused".to_string(),
            }),
        ];
        for reply in refused {
            let dir = tempfile::tempdir()?;
            let (mut state, mut applied) = daemon_state(dir.path());
            state.worker_owner = Some(WorkerOwner::from_uid(dir.path().metadata()?.uid())?);
            state.worker_mode = Some(ipc::Mode::Normal);

            let _ = state.incoming_worker_response(1, reply.clone()).await;

            assert_eq!(last_applied(&mut applied), None, "{reply:?}");
            assert_eq!(state.policy, ipc::Policy::Off, "{reply:?}");
        }

        // A Disconnect racing the accept: the worker's request arrives after the lift.
        let dir = tempfile::tempdir()?;
        let (mut state, mut applied) = daemon_state(dir.path());
        state.worker_owner = Some(WorkerOwner::from_uid(dir.path().metadata()?.uid())?);
        state.worker_mode = Some(ipc::Mode::Normal);
        connect_in_flight(&mut state);
        state.handle_disconnect_cmd(&WorkerCommand::Disconnect).await;
        let _ = applied.try_recv();
        let _ = state
            .incoming_worker_request(lockdown_request(TunnelAccess::Closed))
            .await;
        assert_eq!(last_applied(&mut applied), None, "stale request");
        assert_eq!(state.policy, ipc::Policy::Off, "stale request");

        // The previous mode's worker asks after a mode switch lifted.
        let (mut state, mut applied) = daemon_state(dir.path());
        state.worker_owner = Some(WorkerOwner::from_uid(dir.path().metadata()?.uid())?);
        state.mode = ipc::Mode::Bootstrap;
        state.worker_mode = Some(ipc::Mode::Bootstrap);
        connect_in_flight(&mut state);
        let _ = state.set_mode(ipc::Mode::Normal).await;
        let _ = state
            .incoming_worker_request(lockdown_request(TunnelAccess::Closed))
            .await;
        assert_eq!(last_applied(&mut applied), None, "previous mode's request");
        assert_eq!(state.policy, ipc::Policy::Off, "previous mode's request");
        Ok(())
    }

    // The worker answered a Connect the user already withdrew; securing it would resume after a restart.
    #[tokio::test(flavor = "current_thread")]
    async fn a_connect_reply_from_before_a_disconnect_secures_nothing() -> anyhow::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir()?;
        let (mut state, _applied) = daemon_state(dir.path());
        state.worker_owner = Some(WorkerOwner::from_uid(dir.path().metadata()?.uid())?);
        state.worker_mode = Some(ipc::Mode::Normal);
        let (stale_tx, _stale_rx) = oneshot::channel();
        state.pending_response_counter = 1;
        state.pending_responses.insert(1, stale_tx);

        state.handle_disconnect_cmd(&WorkerCommand::Disconnect).await;
        let _ = state.incoming_worker_response(1, connecting_to("exit-a")).await;

        assert_eq!(state.target_dest_id, None);
        assert_eq!(killswitch_policy::load_at(dir.path())?.and_then(|p| p.secured), None);

        let (fresh_tx, _fresh_rx) = oneshot::channel();
        state.pending_response_counter = 2;
        state.pending_responses.insert(2, fresh_tx);
        let _ = state.incoming_worker_response(2, connecting_to("exit-b")).await;

        assert_eq!(state.target_dest_id.as_deref(), Some("exit-b"));
        Ok(())
    }

    /// A state dir that cannot be created, so every killswitch write fails.
    fn unwritable_state_dir(dir: &Path) -> PathBuf {
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, "x").expect("blocker file");
        blocker.join("state")
    }

    // An acknowledged lift that the disk did not take would come back as a block after a restart.
    #[tokio::test(flavor = "current_thread")]
    async fn a_lift_that_could_not_be_saved_is_reported() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut state, _applied) = daemon_state(dir.path());
        state.state_dir = unwritable_state_dir(dir.path());
        state.persisted.secured = Some(Secured {
            owner_uid: ALICE,
            target: ipc::DestinationId::from("exit-a".to_string()),
            mode: ipc::Mode::Normal,
            keepalive: Duration::from_secs(60),
        });
        state.policy = ipc::Policy::Blocked {
            reason: ipc::BlockReason::Reconnecting,
        };
        let (resp, reply) = oneshot::channel();

        let socket_cmd = SocketCmd {
            request: Request::StopClient,
            resp,
            peer_uid: 0,
        };
        let _ = state.incoming_socket_command(socket_cmd).await;

        assert!(matches!(
            reply.await,
            Ok(Reply::Err {
                error: ServiceError::StateNotSaved { .. }
            })
        ));
    }

    // A setting the disk did not take is not in force, so the caller must not see success.
    #[tokio::test(flavor = "current_thread")]
    async fn a_killswitch_setting_that_could_not_be_saved_is_reported() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut state, _applied) = daemon_state(dir.path());
        state.state_dir = unwritable_state_dir(dir.path());
        let (resp, reply) = oneshot::channel();

        let socket_cmd = SocketCmd {
            request: Request::SetKillswitch {
                lockdown: Some(true),
                lan_lockdown: None,
                allow_tailnet: None,
            },
            resp,
            peer_uid: 0,
        };
        let _ = state.incoming_socket_command(socket_cmd).await;

        let reply = reply.await;
        assert!(
            matches!(
                reply,
                Ok(Reply::Err {
                    error: ServiceError::StateNotSaved { .. }
                })
            ),
            "{reply:?}"
        );
        assert!(!state.persisted.settings.lockdown);
    }

    // The failed setting never took effect, so once the disk is back nothing is left unsaved.
    #[tokio::test(flavor = "current_thread")]
    async fn a_failed_setting_does_not_fail_later_commands() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut state, _applied) = daemon_state(dir.path());
        state.state_dir = unwritable_state_dir(dir.path());
        let lockdown = killswitch_policy::SettingsChange {
            lockdown: Some(true),
            ..killswitch_policy::SettingsChange::default()
        };
        let _ = state.set_killswitch(lockdown).await;
        state.state_dir = dir.path().to_path_buf();
        let (resp, reply) = oneshot::channel();

        let socket_cmd = SocketCmd {
            request: Request::SetKillswitch {
                lockdown: Some(false),
                lan_lockdown: None,
                allow_tailnet: None,
            },
            resp,
            peer_uid: 0,
        };
        let _ = state.incoming_socket_command(socket_cmd).await;

        let reply = reply.await;
        assert!(
            matches!(
                reply,
                Ok(Reply::Ok {
                    response: Response::SetKillswitch(ipc::SetKillswitchResponse::Applied { .. })
                })
            ),
            "{reply:?}"
        );
    }

    // An acknowledged connect that the disk did not take would not survive a restart.
    #[tokio::test(flavor = "current_thread")]
    async fn a_connect_that_could_not_be_saved_is_reported() -> anyhow::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir()?;
        let (mut state, _applied) = daemon_state(dir.path());
        state.state_dir = unwritable_state_dir(dir.path());
        state.worker_owner = Some(WorkerOwner::from_uid(dir.path().metadata()?.uid())?);
        state.worker_mode = Some(ipc::Mode::Normal);
        let (resp, reply) = oneshot::channel();
        state.pending_response_counter = 1;
        state.pending_responses.insert(1, resp);

        let _ = state.incoming_worker_response(1, connecting_to("exit-a")).await;

        assert!(matches!(
            reply.await,
            Ok(Reply::Err {
                error: ServiceError::StateNotSaved { .. }
            })
        ));
        Ok(())
    }

    // A refused connect changed nothing a restart resumes, so an earlier failed write must not hide the refusal.
    #[tokio::test(flavor = "current_thread")]
    async fn a_refused_connect_passes_an_unsaved_state_through() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut state, _applied) = daemon_state(dir.path());
        state.state_not_saved = Some("earlier write failed".to_string());
        let (resp, reply) = oneshot::channel();
        state.pending_response_counter = 1;
        state.pending_responses.insert(1, resp);
        let refused = Response::Connect(ipc::ConnectResponse::DestinationNotFound);

        let _ = state.incoming_worker_response(1, refused).await;

        let reply = reply.await.expect("reply");
        assert!(
            matches!(
                reply,
                Reply::Ok {
                    response: Response::Connect(ipc::ConnectResponse::DestinationNotFound)
                }
            ),
            "{reply:?}"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn an_unchanged_mode_passes_an_unsaved_state_through() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut state, _applied) = daemon_state(dir.path());
        state.state_not_saved = Some("earlier write failed".to_string());
        let (resp, reply) = oneshot::channel();
        let socket_cmd = SocketCmd {
            request: Request::SetMode { mode: state.mode },
            resp,
            peer_uid: 0,
        };

        let _ = state.incoming_socket_command(socket_cmd).await;

        let reply = reply.await.expect("reply");
        assert!(
            matches!(
                reply,
                Reply::Ok {
                    response: Response::SetMode(ipc::SetModeResponse::Unchanged)
                }
            ),
            "{reply:?}"
        );
    }

    async fn disconnect_without_a_worker(state: &mut DaemonState) -> Result<Reply, oneshot::error::RecvError> {
        let (resp, reply) = oneshot::channel();
        let socket_cmd = SocketCmd {
            request: Request::Disconnect,
            resp,
            peer_uid: ALICE,
        };
        let _ = state.incoming_socket_command(socket_cmd).await;
        reply.await
    }

    // Root lifted the block itself, so "worker offline" would tell the user nothing happened.
    #[tokio::test(flavor = "current_thread")]
    async fn a_disconnect_that_lifts_an_unreadable_state_without_a_worker_is_done() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let (mut state, _applied) = daemon_state(dir.path());
        state
            .apply_startup_plan(StartupPlan::Block {
                reason: ipc::BlockReason::StateUnreadable,
                resume: None,
            })
            .await;

        let reply = disconnect_without_a_worker(&mut state).await?;

        assert!(
            matches!(
                reply,
                Reply::Ok {
                    response: Response::Disconnect(ipc::DisconnectResponse::NotConnected)
                }
            ),
            "{reply:?}"
        );
        assert_eq!(state.policy, ipc::Policy::Off);
        Ok(())
    }

    // The lockdown block stays as it was, so nothing was lifted for root to report.
    #[tokio::test(flavor = "current_thread")]
    async fn a_disconnect_that_keeps_the_lockdown_block_without_a_worker_is_not_a_lift() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let (mut state, _applied) = daemon_state(dir.path());
        state.persisted.settings.lockdown = true;
        state.block(ipc::BlockReason::Lockdown).await;

        let reply = disconnect_without_a_worker(&mut state).await?;

        assert!(
            matches!(
                reply,
                Reply::Err {
                    error: ServiceError::WorkerOffline
                }
            ),
            "{reply:?}"
        );
        assert_eq!(
            state.policy,
            ipc::Policy::Blocked {
                reason: ipc::BlockReason::Lockdown
            }
        );
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_disconnect_that_lifts_a_failed_worker_block_without_a_worker_is_done() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let (mut state, _applied) = daemon_state(dir.path());
        accepted_connect_without_rules(&mut state);
        state.killswitch_holder = Some(ALICE);
        state.target_dest_id = Some("exit-a".to_string());
        state.worker_failed(ipc::WorkerFailure::StartFailed).await;
        assert!(killswitch_policy::is_worker_failed(&state.policy));

        let reply = disconnect_without_a_worker(&mut state).await?;

        assert!(
            matches!(
                reply,
                Reply::Ok {
                    response: Response::Disconnect(ipc::DisconnectResponse::NotConnected)
                }
            ),
            "{reply:?}"
        );
        assert_eq!(state.policy, ipc::Policy::Off);
        Ok(())
    }

    /// INFO lines this thread logs while the guard lives.
    #[derive(Clone, Default)]
    struct InfoLines(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for InfoLines {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("lock").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl InfoLines {
        fn capture(&self) -> tracing::subscriber::DefaultGuard {
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(tracing::Level::INFO)
                .with_ansi(false)
                .with_writer({
                    let lines = self.clone();
                    move || lines.clone()
                })
                .finish();
            tracing::subscriber::set_default(subscriber)
        }

        fn count(&self, message: &str) -> usize {
            let text = String::from_utf8(self.0.lock().expect("lock").clone()).expect("utf8");
            text.lines().filter(|line| line.contains(message)).count()
        }
    }

    // Clients repeat StartClient every few seconds while a permanent failure lasts; the target holds the countdown.
    #[tokio::test(flavor = "current_thread")]
    async fn a_repeated_ignite_with_the_same_duration_logs_once() {
        let lines = InfoLines::default();
        let _guard = lines.capture();
        let (sender, receiver) = mpsc::channel(32);
        let (cancel, _expired) = keep_alive_timer(receiver).await.expect("timer");
        let duration = Duration::from_secs(14400);

        for _ in 0..3 {
            sender.send(KeepAliveInstruction::Ignite(duration)).await.expect("send");
            sender.send(KeepAliveInstruction::Suspend).await.expect("send");
        }
        while sender.capacity() < sender.max_capacity() {
            tokio::task::yield_now().await;
        }
        tokio::task::yield_now().await;
        cancel.cancel();

        assert_eq!(lines.count("ignite keep alive timer"), 1);
    }

    // A repeated StartClient while connected changes how long the resumed worker idles.
    #[tokio::test(flavor = "current_thread")]
    async fn a_new_keepalive_while_secured_is_saved() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let (mut state, _applied) = daemon_state(dir.path());
        accepted_connect_without_rules(&mut state);

        state.remember_keepalive(Duration::from_secs(900)).await;

        let saved = killswitch_policy::load_at(dir.path())?.and_then(|persisted| persisted.secured);
        assert_eq!(saved.map(|secured| secured.keepalive), Some(Duration::from_secs(900)));
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_repeated_keepalive_after_a_failed_save_is_saved() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let (mut state, _applied) = daemon_state(dir.path());
        accepted_connect_without_rules(&mut state);
        let writable_dir = state.state_dir.clone();
        state.state_dir = unwritable_state_dir(dir.path());
        state.remember_keepalive(Duration::from_secs(900)).await;
        state.state_dir = writable_dir;

        state.remember_keepalive(Duration::from_secs(900)).await;

        let saved = killswitch_policy::load_at(dir.path())?.and_then(|persisted| persisted.secured);
        assert_eq!(saved.map(|secured| secured.keepalive), Some(Duration::from_secs(900)));
        Ok(())
    }

    // Before the restart this Disconnect kept the worker for the StartClient duration; the resumed worker must too.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_disconnect_after_a_resume_idles_out_after_the_saved_keepalive() -> anyhow::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir()?;
        let keepalive = Duration::from_secs(600);
        let before_restart = PersistedKillswitch {
            secured: Some(Secured {
                owner_uid: dir.path().metadata()?.uid(),
                target: ipc::DestinationId::from("exit-a".to_string()),
                mode: ipc::Mode::Normal,
                keepalive,
            }),
            ..PersistedKillswitch::default()
        };
        killswitch_policy::store_at(dir.path(), &before_restart)?;
        let (mut state, _applied) = daemon_state(dir.path());
        let (sender, receiver) = mpsc::channel(32);
        let (cancel, mut expired) = keep_alive_timer(receiver).await.expect("timer");
        state.keep_alive_instruction_sender = sender;
        let loaded = killswitch_policy::load_at(dir.path());
        let plan = killswitch_policy::startup_plan(&loaded);
        state.persisted = loaded?.expect("state file");
        state.apply_startup_plan(plan).await;
        // Unit tests have no worker binary; this is what a successful respawn runs.
        state.restart_idle_countdown().await;

        state.disconnect_now().await;

        let early = time::timeout(keepalive - Duration::from_secs(1), expired.recv()).await;
        assert!(early.is_err(), "worker stopped early: {early:?}");
        assert_eq!(expired.recv().await, Some(keepalive));
        cancel.cancel();
        Ok(())
    }

    #[test]
    fn daemon_lock_excludes_another_instance_until_released() -> anyhow::Result<()> {
        let path = std::env::temp_dir().join(format!("gvpn-daemon-lock-{}", std::process::id()));
        let first = try_acquire_daemon_lock_at(&path)?;

        assert_eq!(
            try_acquire_daemon_lock_at(&path).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );

        drop(first);
        let _second = try_acquire_daemon_lock_at(&path)?;
        std::fs::remove_file(path)?;
        Ok(())
    }
}
