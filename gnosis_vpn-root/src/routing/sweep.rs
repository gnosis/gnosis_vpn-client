//! Crash-recovery sweep for tunnel side effects that survive an unclean root exit.
//!
//! Routes bound to the TUN interface vanish when the *last* fd on the interface
//! closes - both root's fd and the worker's `SCM_RIGHTS` dup of it. On root death
//! the worker's control socket (its stdin) hits EOF, the worker exits, its dup
//! closes, and the kernel then destroys the interface and its bound split-default
//! routes automatically - which is why the sweep neither records nor removes them.
//! Several other side effects are NOT tied to the interface and survive: the IPv6
//! blackhole routes, the DNS diversion
//! (resolvectl/resolvconf on Linux, the `State:/Network/Service/<utunN>/DNS` scutil
//! key on macOS), the WAN-scoped bypass routes (peer `/32` + RFC1918, pinned to the
//! physical device), and the killswitch firewall lockdown. Tunnel setup records the
//! interface, DNS mechanism, blackhole status, and bypass routes in a small state
//! file which clean teardown deletes; if the file is still present at the next
//! daemon start, the recorded side effects are removed best-effort. The killswitch
//! is reset by name at start unless root keeps it (docs/killswitch-policy.md).

use serde::{Deserialize, Serialize};

use std::path::PathBuf;

use gnosis_vpn_lib::{dirs, killswitch};

use super::{dns, ipv6_blackhole};

/// Side effects recorded at tunnel setup so a SIGKILLed root can be swept at the
/// next daemon start.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeardownState {
    /// Resolved TUN interface name (`wg0_gnosisvpn` on Linux, `utunN` on macOS).
    #[serde(default)]
    pub interface_name: Option<String>,
    /// DNS mechanism that took effect at setup, if any.
    #[serde(default)]
    pub dns_mechanism_applied: Option<dns::Mechanism>,
    /// Whether the IPv6 blackhole routes were added.
    #[serde(default)]
    pub blackholes_added: bool,
    /// WAN-scoped bypass routes installed at setup and as peers are discovered:
    /// `(dest_cidr, wan_device)`. Pinned to the physical device, so unlike TUN
    /// routes they survive an unclean exit and must be removed explicitly. Defaults
    /// to empty when reading a state file written before this field existed.
    #[serde(default)]
    pub bypass_routes: Vec<(String, String)>,
    /// The WAN device of the `-ifscope` default added for the tailnet (macOS); `route delete default` without it would drop the main default.
    #[serde(default)]
    pub scoped_wan_default: Option<String>,
    /// Whether the worker's fwmark rule and table may be installed (Linux).
    #[serde(default)]
    pub worker_routing: bool,
    /// Whether the named killswitch policy needs to be reset.
    #[serde(default)]
    pub killswitch_active: bool,
    /// Whether PF was enabled before the macOS killswitch first changed it.
    #[serde(default)]
    pub pf_was_enabled: Option<bool>,
}

impl TeardownState {
    pub fn is_empty(&self) -> bool {
        self.dns_mechanism_applied.is_none()
            && !self.blackholes_added
            && self.bypass_routes.is_empty()
            && self.scoped_wan_default.is_none()
            && !self.worker_routing
            && !self.killswitch_active
    }
}

/// Root-owned location for the teardown state file.
fn candidate_paths() -> [PathBuf; 1] {
    [dirs::runtime_file("teardown-state.json")]
}

/// Persist `state` so a crashed root can be swept at the next start. Best-effort:
/// losing the record only costs crash recovery, never the connection.
pub fn record(state: &TeardownState) {
    record_routing_at(&candidate_paths(), state);
}

/// Persist killswitch recovery without overwriting routing recovery owned by the
/// static router.
pub fn record_killswitch(pf_was_enabled: Option<bool>) {
    record_killswitch_at(&candidate_paths(), pf_was_enabled);
}

/// Clear only killswitch recovery after a successful reset.
pub fn clear_killswitch() {
    clear_killswitch_at(&candidate_paths());
}

/// Whether the startup sweep resets the killswitch a previous root left behind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeftoverKillswitch {
    Reset,
    Keep,
}

/// Sweep tunnel side effects recorded by a previous root that exited without
/// tearing down (e.g. SIGKILL). Route entries bound to the TUN interface are gone
/// once its last fd closes (root's and the worker's dup, the worker exiting on
/// control-socket EOF); only the interface-independent side effects - the IPv6
/// blackhole routes, the DNS diversion, the WAN-scoped bypass routes, and the
/// killswitch - survive and are removed here, best-effort. Returns the recorded
/// firewall recovery state when the killswitch is kept.
pub async fn startup_sweep(leftover_killswitch: LeftoverKillswitch) -> Option<bool> {
    let paths = candidate_paths();
    let mut state = load_leftover_at(&paths).unwrap_or_default();
    let kept_recovery_state = match leftover_killswitch {
        LeftoverKillswitch::Keep => state.pf_was_enabled,
        // Reset by name: it can outlive a lost state file.
        LeftoverKillswitch::Reset => {
            if reset_leftover_killswitch(state.pf_was_enabled) {
                state.killswitch_active = false;
                state.pf_was_enabled = None;
            } else {
                state.killswitch_active = true;
            }
            None
        }
    };

    // The /etc backup outlives the state file and a reboot, so it is swept by its own presence.
    #[cfg(target_os = "linux")]
    dns::restore_leftover_resolv_conf();

    if state.is_empty() {
        clear_at(&paths);
        return kept_recovery_state;
    }
    tracing::info!(
        interface = ?state.interface_name,
        dns_mechanism = ?state.dns_mechanism_applied,
        blackholes = state.blackholes_added,
        bypass_routes = state.bypass_routes.len(),
        "found teardown state from an unclean exit - sweeping leftover tunnel side effects"
    );
    if state.blackholes_added && ipv6_blackhole::remove().await {
        state.blackholes_added = false;
    }
    if let (Some(mechanism), Some(interface_name)) = (state.dns_mechanism_applied, state.interface_name.as_deref()) {
        if dns::restore(interface_name, mechanism).await {
            state.dns_mechanism_applied = None;
        }
    } else if state.dns_mechanism_applied.is_some() {
        tracing::warn!("cannot restore leftover DNS because its interface name was not recorded");
    }
    state.bypass_routes = remove_bypass_routes(&state.bypass_routes).await;
    #[cfg(target_os = "macos")]
    if let Some(device) = state.scoped_wan_default.clone() {
        match super::route_ops_macos::delete_scoped_default(&device).await {
            Ok(()) => state.scoped_wan_default = None,
            Err(e) => tracing::warn!(%e, %device, "failed to remove leftover scoped WAN default (continuing)"),
        }
    }
    #[cfg(target_os = "linux")]
    if state.worker_routing && remove_worker_routing().await {
        state.worker_routing = false;
    }
    if state.is_empty() {
        clear_at(&paths);
    } else {
        record_at(&paths, &state);
    }
    tracing::info!("crash-recovery sweep complete");
    kept_recovery_state
}

/// Reset the killswitch firewall by its fixed anchor/table name. Idempotent and safe
/// to call when nothing is installed.
fn reset_leftover_killswitch(pf_was_enabled: Option<bool>) -> bool {
    match killswitch::Firewall::new() {
        Ok(mut firewall) => {
            if let Err(e) = firewall.reset_policy_with_state(pf_was_enabled) {
                tracing::warn!(%e, "failed to reset leftover killswitch at startup (continuing)");
                false
            } else {
                true
            }
        }
        Err(e) => {
            tracing::warn!(%e, "failed to build firewall for startup killswitch reset (continuing)");
            false
        }
    }
}

/// Remove WAN-scoped bypass routes recorded by a previous root. Best-effort: a route
/// that is already gone (or whose WAN device changed) just logs a warning.
#[cfg(target_os = "macos")]
async fn remove_bypass_routes(routes: &[(String, String)]) -> Vec<(String, String)> {
    use super::route_ops::RouteOps;
    let ops = super::route_ops_macos::DarwinRouteOps;
    let mut failed = Vec::new();
    for (dest, device) in routes {
        if let Err(e) = ops.route_del(dest, device).await {
            tracing::warn!(%e, dest = %dest, "failed to remove leftover bypass route (continuing)");
            failed.push((dest.clone(), device.clone()));
        }
    }
    failed
}

#[cfg(target_os = "linux")]
async fn remove_bypass_routes(routes: &[(String, String)]) -> Vec<(String, String)> {
    use super::route_ops::RouteOps;
    if routes.is_empty() {
        return Vec::new();
    }
    let (connection, handle, _) = match rtnetlink::new_connection() {
        Ok(conn) => conn,
        Err(e) => {
            tracing::warn!(%e, "failed to open netlink for bypass-route sweep (continuing)");
            return routes.to_vec();
        }
    };
    tokio::spawn(connection);
    let ops = super::route_ops_linux::NetlinkRouteOps::new(handle);
    let mut failed = Vec::new();
    for (dest, device) in routes {
        if let Err(e) = ops.route_del(dest, device).await {
            tracing::warn!(%e, dest = %dest, device = %device, "failed to remove leftover bypass route (continuing)");
            failed.push((dest.clone(), device.clone()));
        }
    }
    failed
}

#[cfg(target_os = "linux")]
async fn remove_worker_routing() -> bool {
    let (connection, handle, _) = match rtnetlink::new_connection() {
        Ok(conn) => conn,
        Err(e) => {
            tracing::warn!(%e, "failed to open netlink for worker-routing sweep (continuing)");
            return false;
        }
    };
    tokio::spawn(connection);
    let ops = super::route_ops_linux::NetlinkRouteOps::new(handle);
    match ops.remove_worker_routing().await {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(%e, "failed to remove leftover worker routing (continuing)");
            false
        }
    }
}

/// Persist `state` at the first writable candidate path.
fn record_at(paths: &[PathBuf], state: &TeardownState) {
    let payload = match serde_json::to_string(state) {
        Ok(payload) => payload,
        Err(e) => {
            tracing::warn!(%e, "failed to serialize teardown state (crash recovery disabled for this tunnel)");
            return;
        }
    };
    for path in paths {
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        match write_owner_only(path, payload.as_bytes()) {
            Ok(()) => {
                tracing::debug!(path = %path.display(), "recorded teardown state");
                return;
            }
            Err(e) => {
                tracing::debug!(%e, path = %path.display(), "could not write teardown state here (trying next location)")
            }
        }
    }
    tracing::warn!("failed to persist teardown state (crash recovery disabled for this tunnel)");
}

fn mutate_at(paths: &[PathBuf], update: impl FnOnce(&mut TeardownState)) {
    let mut state = load_leftover_at(paths).unwrap_or_default();
    update(&mut state);
    if state.is_empty() {
        clear_at(paths);
    } else {
        record_at(paths, &state);
    }
}

fn record_routing_at(paths: &[PathBuf], routing: &TeardownState) {
    mutate_at(paths, |state| {
        state.interface_name.clone_from(&routing.interface_name);
        state.dns_mechanism_applied = routing.dns_mechanism_applied;
        state.blackholes_added = routing.blackholes_added;
        state.bypass_routes.clone_from(&routing.bypass_routes);
        state.scoped_wan_default.clone_from(&routing.scoped_wan_default);
        state.worker_routing = routing.worker_routing;
    });
}

/// Clear only routing recovery, preserving killswitch recovery. Exercised by the
/// tests; production clean teardown clears routing state implicitly by persisting an
/// empty snapshot (`mutate_at` -> `is_empty` -> `clear_at`).
#[cfg(test)]
fn clear_routing_at(paths: &[PathBuf]) {
    mutate_at(paths, |state| {
        state.interface_name = None;
        state.dns_mechanism_applied = None;
        state.blackholes_added = false;
        state.bypass_routes.clear();
        state.scoped_wan_default = None;
        state.worker_routing = false;
    });
}

fn record_killswitch_at(paths: &[PathBuf], pf_was_enabled: Option<bool>) {
    mutate_at(paths, |state| {
        state.killswitch_active = true;
        state.pf_was_enabled = pf_was_enabled;
    });
}

fn clear_killswitch_at(paths: &[PathBuf]) {
    mutate_at(paths, |state| {
        state.killswitch_active = false;
        state.pf_was_enabled = None;
    });
}

/// Write `payload` at `path` readable by the owner only (0600): the file holds
/// routing/DNS details of a privileged tunnel. The mode is enforced via `fchmod`
/// on the open handle, so a pre-existing file with looser permissions is
/// tightened as well.
fn write_owner_only(path: &std::path::Path, payload: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("teardown-state");
    let temporary = path.with_file_name(format!(".{file_name}.{}.tmp", std::process::id()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&temporary)?;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    file.write_all(payload)?;
    // No fsync: this state describes in-memory kernel routes/blackholes that do not
    // survive a machine reboot, so only process-death recovery (SIGKILL/OOM/panic/
    // upgrade) matters - and there the page cache is intact without an fsync. The
    // temp-file + rename below is what guarantees a reader sees old-or-new, never a
    // torn file. Skipping the fsyncs keeps this off the async routing-actor thread's
    // critical path (it runs once per bypass route at setup and per reconciliation).
    std::fs::rename(&temporary, path)?;
    Ok(())
}

/// Remove the state file from every candidate path.
fn clear_at(paths: &[PathBuf]) {
    for path in paths {
        match std::fs::remove_file(path) {
            Ok(()) => tracing::debug!(path = %path.display(), "cleared teardown state"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => tracing::warn!(%e, path = %path.display(), "failed to remove teardown state file"),
        }
    }
}

/// Load a leftover state file without consuming valid recovery work.
fn load_leftover_at(paths: &[PathBuf]) -> Option<TeardownState> {
    for path in paths {
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(_) => continue,
        };
        match serde_json::from_slice(&bytes) {
            Ok(state) => return Some(state),
            Err(e) => {
                tracing::warn!(%e, path = %path.display(), "ignoring unparseable teardown state file");
                if let Err(remove_error) = std::fs::remove_file(path) {
                    tracing::warn!(%remove_error, path = %path.display(), "failed to remove unparseable teardown state file");
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_state() -> TeardownState {
        TeardownState {
            interface_name: Some("utun8".to_string()),
            dns_mechanism_applied: Some(dns::Mechanism::Scutil),
            blackholes_added: true,
            bypass_routes: vec![("35.213.7.172".to_string(), "en0".to_string())],
            scoped_wan_default: Some("en0".to_string()),
            worker_routing: true,
            killswitch_active: true,
            pf_was_enabled: Some(false),
        }
    }

    fn test_dir(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("gvpn-sweep-{name}-{}", std::process::id()))
    }

    #[test]
    fn state_survives_a_serde_round_trip() -> anyhow::Result<()> {
        let state = sample_state();
        let json = serde_json::to_string(&state)?;
        let parsed: TeardownState = serde_json::from_str(&json)?;
        assert_eq!(parsed, state);
        Ok(())
    }

    #[test]
    fn state_without_dns_survives_a_serde_round_trip() -> anyhow::Result<()> {
        let state = TeardownState {
            interface_name: Some("wg0_gnosisvpn".to_string()),
            dns_mechanism_applied: None,
            blackholes_added: false,
            bypass_routes: Vec::new(),
            scoped_wan_default: None,
            worker_routing: false,
            killswitch_active: false,
            pf_was_enabled: None,
        };
        let json = serde_json::to_string(&state)?;
        let parsed: TeardownState = serde_json::from_str(&json)?;
        assert_eq!(parsed, state);
        Ok(())
    }

    #[test]
    fn legacy_state_without_bypass_routes_field_defaults_to_empty() -> anyhow::Result<()> {
        // A state file written before the bypass_routes field existed must still
        // parse (upgrade path), with bypass_routes defaulting to empty.
        let mut value = serde_json::to_value(sample_state())?;
        value
            .as_object_mut()
            .expect("state serializes to an object")
            .remove("bypass_routes");
        value
            .as_object_mut()
            .expect("state serializes to an object")
            .remove("killswitch_active");
        value
            .as_object_mut()
            .expect("state serializes to an object")
            .remove("pf_was_enabled");
        let parsed: TeardownState = serde_json::from_value(value)?;
        assert!(parsed.bypass_routes.is_empty());
        assert!(!parsed.killswitch_active);
        assert_eq!(parsed.pf_was_enabled, None);
        Ok(())
    }

    #[test]
    fn legacy_interface_name_string_remains_compatible() -> anyhow::Result<()> {
        let parsed: TeardownState = serde_json::from_str(
            r#"{"interface_name":"utun8","dns_mechanism_applied":null,"blackholes_added":false}"#,
        )?;
        assert_eq!(parsed.interface_name.as_deref(), Some("utun8"));
        assert!(parsed.is_empty());
        Ok(())
    }

    #[test]
    fn bypass_routes_survive_a_serde_round_trip() -> anyhow::Result<()> {
        let state = sample_state();
        let parsed: TeardownState = serde_json::from_str(&serde_json::to_string(&state)?)?;
        assert_eq!(parsed.bypass_routes, state.bypass_routes);
        Ok(())
    }

    #[test]
    fn production_state_path_is_root_owned() {
        let paths = candidate_paths();
        assert_eq!(paths.len(), 1);
        assert!(paths[0].starts_with(dirs::RUNTIME_DIR), "{:?}", paths[0]);
        assert_eq!(paths[0].file_name().unwrap(), "teardown-state.json");
    }

    #[test]
    fn loading_state_does_not_consume_it_before_cleanup_succeeds() {
        let dir = test_dir("roundtrip");
        let paths = [dir.join("teardown-state.json")];
        let state = sample_state();
        record_at(&paths, &state);
        assert_eq!(load_leftover_at(&paths), Some(state.clone()));
        assert_eq!(load_leftover_at(&paths), Some(state));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // The post-crash sweep removes the worker's fwmark rule and table only if the record says so.
    #[test]
    fn recorded_routing_round_trips_every_routing_effect() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let paths = [dir.path().join("teardown-state.json")];
        let routing = TeardownState {
            killswitch_active: false,
            pf_was_enabled: None,
            ..sample_state()
        };

        record_routing_at(&paths, &routing);

        assert_eq!(load_leftover_at(&paths), Some(routing));
        Ok(())
    }

    #[test]
    fn record_falls_back_when_the_first_location_is_unwritable() -> anyhow::Result<()> {
        let dir = test_dir("fallback");
        std::fs::create_dir_all(&dir)?;
        // A plain file where the first candidate expects its parent directory
        // makes that location unwritable.
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, b"")?;
        let paths = [blocker.join("teardown-state.json"), dir.join("teardown-state.json")];
        let state = sample_state();
        record_at(&paths, &state);
        assert_eq!(load_leftover_at(&paths), Some(state));
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn unparseable_state_file_is_consumed_and_ignored() -> anyhow::Result<()> {
        let dir = test_dir("unparseable");
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("teardown-state.json");
        std::fs::write(&path, "not json")?;
        let paths = [path.clone()];
        assert_eq!(load_leftover_at(&paths), None);
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn recorded_state_is_owner_readable_only() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = test_dir("perms");
        let path = dir.join("teardown-state.json");
        let paths = [path.clone()];
        record_at(&paths, &sample_state());
        assert_eq!(std::fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
        // A state file left behind with looser permissions is tightened on the
        // next record, not just at creation.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
        record_at(&paths, &sample_state());
        assert_eq!(std::fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn clear_removes_the_state_file() {
        let dir = test_dir("clear");
        let paths = [dir.join("teardown-state.json")];
        record_at(&paths, &sample_state());
        clear_at(&paths);
        assert_eq!(load_leftover_at(&paths), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clearing_one_effect_keeps_other_recovery_work_retryable() {
        let mut state = sample_state();
        state.blackholes_added = false;
        assert!(!state.is_empty());
        assert!(state.killswitch_active);
        assert_eq!(state.dns_mechanism_applied, Some(dns::Mechanism::Scutil));
        assert_eq!(state.bypass_routes.len(), 1);
    }

    #[test]
    fn scoped_default_alone_needs_a_sweep() {
        let state = TeardownState {
            scoped_wan_default: Some("en0".to_string()),
            ..TeardownState::default()
        };
        assert!(!state.is_empty());
    }

    #[test]
    fn scoped_default_is_recorded_with_the_routing() {
        let dir = test_dir("scoped-default");
        let paths = [dir.join("teardown-state.json")];
        record_routing_at(&paths, &sample_state());

        let recorded = load_leftover_at(&paths).expect("recorded state");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(recorded.scoped_wan_default.as_deref(), Some("en0"));
    }

    #[test]
    fn killswitch_updates_preserve_recorded_routing_effects() {
        let dir = test_dir("merge-killswitch");
        let paths = [dir.join("teardown-state.json")];
        let state = sample_state();
        record_at(&paths, &state);

        record_killswitch_at(&paths, Some(true));

        let merged = load_leftover_at(&paths).expect("merged recovery state");
        assert_eq!(merged.interface_name, state.interface_name);
        assert_eq!(merged.dns_mechanism_applied, state.dns_mechanism_applied);
        assert_eq!(merged.bypass_routes, state.bypass_routes);
        assert!(merged.killswitch_active);
        assert_eq!(merged.pf_was_enabled, Some(true));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn successful_routing_cleanup_preserves_killswitch_recovery() {
        let dir = test_dir("clear-routing");
        let paths = [dir.join("teardown-state.json")];
        record_at(&paths, &sample_state());

        clear_routing_at(&paths);

        let remaining = load_leftover_at(&paths).expect("killswitch recovery remains");
        assert_eq!(remaining.interface_name, None);
        assert_eq!(remaining.dns_mechanism_applied, None);
        assert!(!remaining.blackholes_added);
        assert!(remaining.bypass_routes.is_empty());
        assert!(remaining.killswitch_active);
        assert_eq!(remaining.pf_was_enabled, Some(false));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
