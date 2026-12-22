//! DNS diversion for the NepTUN data plane: setting DNS is mandatory, restoring it is best-effort so a disconnect never blocks.

use serde::{Deserialize, Serialize};
use tokio::process::Command;

use super::Error;

#[cfg(target_os = "linux")]
use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
};

#[cfg(target_os = "linux")]
use super::resolv_conf;

/// The resolver mechanism used to apply DNS at setup, recorded so teardown (and the
/// crash-recovery sweep after an unclean exit) reverses the matching one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mechanism {
    /// systemd-resolved via `resolvectl` (Linux).
    Resolvectl,
    /// resolvconf via `resolvconf -a`/`-d` (Linux distros without systemd-resolved).
    Resolvconf,
    /// `/etc/resolv.conf` rewritten in place with a backup (Linux hosts where no resolver manager owns it).
    StaticFile,
    /// Supplemental resolver in the dynamic store via `scutil` (macOS).
    Scutil,
    /// Session-owned temporary macOS resolver; no startup sweep needed.
    TemporaryMacos,
}

/// What [`set`] put in place: the mechanism [`restore`] reverses, plus the guard handing `/etc/resolv.conf` back.
pub struct Diversion {
    pub(super) mechanism: Mechanism,
    #[cfg(target_os = "macos")]
    pub(super) session: TemporaryDnsGuard,
    #[cfg(target_os = "linux")]
    pub(super) resolv_conf: Option<resolv_conf::Managed>,
}

#[cfg(target_os = "linux")]
impl Diversion {
    /// A mechanism reversed by command, with no file of ours to hand back.
    fn by_command(mechanism: Mechanism) -> Self {
        Self {
            mechanism,
            #[cfg(target_os = "linux")]
            resolv_conf: None,
        }
    }
}

/// Scope `servers` (comma-separated) to the tunnel interface; errors when nothing took effect, as connecting would leak DNS.
pub async fn set(interface: &str, servers: &str) -> Result<Diversion, Error> {
    let list = split_servers(servers);
    if list.is_empty() {
        return Err(Error::Dns(format!("no valid server address in '{servers}'")));
    }
    #[cfg(target_os = "linux")]
    let diversion = set_linux(interface, &list).await?;
    #[cfg(target_os = "macos")]
    let diversion = set_macos(interface, &list).await?;
    tracing::info!(%interface, servers = ?list, mechanism = ?diversion.mechanism, "set DNS");
    Ok(diversion)
}

/// Restore the resolver configuration that was in effect before [`set`], scoped to
/// the tunnel interface, reversing the recorded mechanism.
pub async fn restore(interface: &str, mechanism: Mechanism) -> bool {
    #[cfg(target_os = "linux")]
    let restored = restore_linux(interface, mechanism).await;
    #[cfg(target_os = "macos")]
    let restored = restore_macos(interface, mechanism).await;
    if restored {
        tracing::info!(%interface, ?mechanism, "restored DNS");
    }
    restored
}

/// Split the comma-separated server list into validated IP address tokens, trimming
/// whitespace and dropping blank/malformed entries.
///
/// Each surviving token is spliced verbatim into the `resolvconf` stdin protocol
/// (one `nameserver <token>` line) or the `scutil` script (`d.add ServerAddresses *
/// <token>...`) - both line-oriented formats where an embedded space or newline
/// would inject an extra directive/command. Requiring a valid IP address rules
/// that out structurally instead of trying to blocklist bad characters.
fn split_servers(servers: &str) -> Vec<&str> {
    servers
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter(|s| match s.parse::<std::net::IpAddr>() {
            Ok(_) => true,
            Err(_) => {
                tracing::warn!(server = %s, "dropping non-IP DNS server entry");
                false
            }
        })
        .collect()
}

/// Argv for scoping the resolvers to the tunnel interface via systemd-resolved.
#[cfg(any(target_os = "linux", test))]
fn resolvectl_dns_args<'a>(interface: &'a str, servers: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec!["dns", interface];
    args.extend_from_slice(servers);
    args
}

/// Argv for routing all queries through the tunnel interface (`~.` is the
/// catch-all routing domain).
#[cfg(any(target_os = "linux", test))]
fn resolvectl_domain_args(interface: &str) -> [&str; 3] {
    ["domain", interface, "~."]
}

/// Argv for clearing the per-interface DNS servers applied at setup.
#[cfg(any(target_os = "linux", test))]
fn resolvectl_dns_reset_args(interface: &str) -> [&str; 3] {
    ["dns", interface, ""]
}

/// Argv for clearing the `~.` routing domain applied at setup.
#[cfg(any(target_os = "linux", test))]
fn resolvectl_domain_reset_args(interface: &str) -> [&str; 3] {
    ["domain", interface, ""]
}

/// Argv for registering the tunnel resolvers with resolvconf, matching wg-quick's
/// invocation; the servers are piped via stdin (see [`resolvconf_stdin`]).
#[cfg(any(target_os = "linux", test))]
fn resolvconf_add_args(interface: &str) -> [&str; 5] {
    ["-a", interface, "-m", "0", "-x"]
}

/// stdin payload for `resolvconf -a`: one `nameserver` line per server.
#[cfg(any(target_os = "linux", test))]
fn resolvconf_stdin(servers: &[&str]) -> String {
    servers.iter().map(|s| format!("nameserver {s}\n")).collect()
}

/// Argv for deregistering the tunnel resolvers from resolvconf.
#[cfg(any(target_os = "linux", test))]
fn resolvconf_del_args(interface: &str) -> [&str; 2] {
    ["-d", interface]
}

/// scutil script removing the supplemental resolver registered by
/// the legacy persistent registration.
#[cfg(any(target_os = "macos", test))]
fn scutil_remove_script(interface: &str) -> String {
    format!("open\nremove State:/Network/Service/{interface}/DNS\nquit\n")
}

/// scutil script inspecting a legacy persistent resolver.
#[cfg(any(target_os = "macos", test))]
fn scutil_show_script(interface: &str) -> String {
    format!("open\nshow State:/Network/Service/{interface}/DNS\nquit\n")
}

/// Run a command to completion, logging (never returning) failures. Reports whether
/// the command ran and exited successfully.
#[cfg(target_os = "linux")]
async fn run(what: &str, mut cmd: Command) -> bool {
    match cmd.status().await {
        Ok(status) if status.success() => true,
        Ok(status) => {
            tracing::warn!(%status, "{what} exited unsuccessfully (continuing)");
            false
        }
        Err(e) => {
            tracing::warn!(%e, "{what} failed to run (continuing)");
            false
        }
    }
}

#[cfg(target_os = "linux")]
async fn set_linux(interface: &str, servers: &[&str]) -> Result<Diversion, Error> {
    let resolved_owns = resolved_owns_resolv_conf();
    let resolvconf_owns = resolvconf_owns_resolv_conf();
    let mut failures = Vec::new();

    // systemd-resolved: scope the resolvers to the tunnel interface; `~.` routes every query through it.
    if resolved_owns {
        let mut dns = Command::new("resolvectl");
        dns.args(resolvectl_dns_args(interface, servers));
        if run("resolvectl dns", dns).await {
            let mut domain = Command::new("resolvectl");
            domain.args(resolvectl_domain_args(interface));
            if run("resolvectl domain", domain).await {
                return Ok(Diversion::by_command(Mechanism::Resolvectl));
            }
            // Without `~.` unmatched queries still reach WAN resolvers, so drop the half-applied scope.
            restore_linux(interface, Mechanism::Resolvectl).await;
            failures.push("resolvectl domain failed");
        } else {
            failures.push("resolvectl dns failed");
        }
    } else {
        failures.push("systemd-resolved does not own /etc/resolv.conf");
    }
    // resolvconf for distros without systemd-resolved, mirroring wg-quick.
    if resolvconf_owns {
        if run_resolvconf_add(interface, servers).await {
            return Ok(Diversion::by_command(Mechanism::Resolvconf));
        }
        // `-a` stores the entry before its update hooks run, so a failed add can stay registered.
        restore_linux(interface, Mechanism::Resolvconf).await;
        failures.push("resolvconf -a failed");
    } else {
        failures.push("resolvconf does not own /etc/resolv.conf");
    }
    // Last resort, as in Mullvad: a manager-owned file is regenerated anyway, so a failed owner must not land here.
    let no_manager_owns_the_file = !resolved_owns && !resolvconf_owns;
    if !no_manager_owns_the_file {
        failures.push("not rewriting /etc/resolv.conf owned by a resolver manager");
        return Err(Error::Dns(failures.join("; ")));
    }
    let Some(managed) = resolv_conf::apply(servers) else {
        failures.push("rewriting /etc/resolv.conf failed");
        return Err(Error::Dns(failures.join("; ")));
    };
    tracing::info!(backup = resolv_conf::BACKUP, "managing /etc/resolv.conf directly");
    Ok(Diversion {
        mechanism: Mechanism::StaticFile,
        resolv_conf: Some(managed),
    })
}

/// resolved can run beside a NetworkManager-written file; then `resolvectl dns` succeeds while glibc never asks it.
#[cfg(target_os = "linux")]
fn resolved_owns_resolv_conf() -> bool {
    let content = std::fs::read_to_string(resolv_conf::RESOLV_CONF).unwrap_or_default();
    let nsswitch = std::fs::read_to_string("/etc/nsswitch.conf").unwrap_or_default();
    resolved_in_use(&content, &nsswitch)
}

/// True only where queries reach resolved - its stub or the NSS module, as Tailscale checks; who wrote the file says nothing.
#[cfg(target_os = "linux")]
fn resolved_in_use(resolv_conf: &str, nsswitch: &str) -> bool {
    // glibc fails over to any other nameserver listed, so only an all-stub file routes every query to resolved.
    let nameservers = resolv_conf::nameservers(resolv_conf);
    let only_stub = !nameservers.is_empty() && nameservers.iter().all(|ns| ns == "127.0.0.53");
    if only_stub {
        return true;
    }
    let hosts = nsswitch
        .lines()
        .find(|line| line.starts_with("hosts:"))
        .unwrap_or_default();
    // glibc stops at the first service that answers, so a `dns` before `resolve` bypasses resolved (as Tailscale checks).
    for service in hosts.split_whitespace() {
        if service == "dns" {
            return false;
        }
        if service == "resolve" {
            return true;
        }
    }
    false
}

/// Ubuntu's resolvconf is a resolvectl alias, and an installed resolvconf may not own the file; `-a` then changes nothing.
#[cfg(target_os = "linux")]
fn resolvconf_owns_resolv_conf() -> bool {
    let Some(binary) = find_in_path("resolvconf") else {
        return false;
    };
    let binary_target = std::fs::canonicalize(&binary).unwrap_or(binary);
    let file_target = std::fs::canonicalize(resolv_conf::RESOLV_CONF).ok();
    let content = std::fs::read_to_string(resolv_conf::RESOLV_CONF).unwrap_or_default();
    resolvconf_in_use(&binary_target, file_target.as_deref(), &content)
}

#[cfg(target_os = "linux")]
fn resolvconf_in_use(binary_target: &Path, resolv_conf_target: Option<&Path>, resolv_conf: &str) -> bool {
    let is_resolvectl_alias = binary_target.file_name() == Some(OsStr::new("resolvectl"));
    let links_into_run =
        resolv_conf_target.is_some_and(|p| p.starts_with("/run/resolvconf") || p.starts_with("/var/run/resolvconf"));
    // openresolv writes the file in place and only leaves its header behind.
    let generated_by_resolvconf = resolv_conf
        .lines()
        .any(|line| line.starts_with('#') && line.contains("resolvconf"));
    !is_resolvectl_alias && (links_into_run || generated_by_resolvconf)
}

#[cfg(target_os = "linux")]
fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|p| p.is_file())
}

/// Sweep a backup left by a root that died while connected; unlike the state file it survives a reboot.
#[cfg(target_os = "linux")]
pub fn restore_leftover_resolv_conf() {
    if resolv_conf::backup_exists() {
        tracing::info!(
            backup = resolv_conf::BACKUP,
            "found a resolv.conf backup from an unclean exit - restoring it"
        );
        resolv_conf::restore_backup();
    }
}

#[cfg(target_os = "linux")]
async fn run_resolvconf_add(interface: &str, servers: &[&str]) -> bool {
    use tokio::io::AsyncWriteExt;

    let mut child = match Command::new("resolvconf")
        .args(resolvconf_add_args(interface))
        .stdin(std::process::Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            tracing::warn!(%e, "failed to spawn resolvconf for DNS (continuing)");
            return false;
        }
    };
    if let Some(mut stdin) = child.stdin.take()
        && let Err(e) = stdin.write_all(resolvconf_stdin(servers).as_bytes()).await
    {
        tracing::warn!(%e, "failed to write resolvconf DNS payload (continuing)");
    }
    match child.wait().await {
        Ok(status) if status.success() => true,
        Ok(status) => {
            tracing::warn!(%status, "resolvconf -a exited unsuccessfully (continuing)");
            false
        }
        Err(e) => {
            tracing::warn!(%e, "resolvconf -a failed to run (continuing)");
            false
        }
    }
}

#[cfg(target_os = "linux")]
async fn restore_linux(interface: &str, mechanism: Mechanism) -> bool {
    match mechanism {
        Mechanism::Resolvectl => {
            // Explicit resets instead of `revert`: resolved journals them, so a disconnect is visible next to its set.
            let mut dns = Command::new("resolvectl");
            dns.args(resolvectl_dns_reset_args(interface));
            let dns_reset = run("resolvectl dns reset", dns).await;
            let mut domain = Command::new("resolvectl");
            domain.args(resolvectl_domain_reset_args(interface));
            let domain_reset = run("resolvectl domain reset", domain).await;
            dns_reset && domain_reset
        }
        Mechanism::Resolvconf => {
            let mut cmd = Command::new("resolvconf");
            cmd.args(resolvconf_del_args(interface));
            run("resolvconf -d", cmd).await
        }
        Mechanism::StaticFile => resolv_conf::restore_backup(),
        Mechanism::Scutil | Mechanism::TemporaryMacos => {
            tracing::warn!("recorded DNS mechanism scutil does not apply on Linux (skipping restore)");
            false
        }
    }
}

// Keep the non-Send Core Foundation session on its owning thread.
#[cfg(target_os = "macos")]
pub(super) struct TemporaryDnsGuard {
    stop: Option<std::sync::mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(target_os = "macos")]
impl Drop for TemporaryDnsGuard {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(target_os = "macos")]
fn temporary_dns_key(interface: &str) -> String {
    // Keep the service-key shape used by the existing macOS resolver setup.
    // The temporary-value session owns this key, and AddTemporaryValue refuses
    // to overwrite an existing entry (including one belonging to another client).
    format!("State:/Network/Service/{interface}/DNS")
}

#[cfg(target_os = "macos")]
fn register_temporary_dns(
    interface: &str,
    servers: &[String],
    ready: tokio::sync::oneshot::Sender<Result<(), String>>,
    stop: std::sync::mpsc::Receiver<()>,
) {
    use core_foundation::{
        array::CFArray, base::TCFType, dictionary::CFDictionary, number::CFNumber, string::CFString,
    };
    use core_foundation_sys::base::CFRelease;
    use system_configuration_sys::dynamic_store::{SCDynamicStoreAddTemporaryValue, SCDynamicStoreCreate};

    let name = CFString::new("Gnosis VPN DNS");
    // SAFETY: valid CFString; default allocator, no callback or context.
    let store =
        unsafe { SCDynamicStoreCreate(std::ptr::null(), name.as_concrete_TypeRef(), None, std::ptr::null_mut()) };
    if store.is_null() {
        let _ = ready.send(Err("cannot create DNS dynamic-store session".into()));
        return;
    }
    struct Session(system_configuration_sys::dynamic_store::SCDynamicStoreRef);
    impl Drop for Session {
        fn drop(&mut self) {
            // SAFETY: owns the non-null reference returned by Create.
            unsafe { CFRelease(self.0.cast()) };
        }
    }
    let session = Session(store);
    let key = CFString::new(&temporary_dns_key(interface));
    let addresses: Vec<_> = servers.iter().map(|s| CFString::new(s)).collect();
    let values = CFDictionary::from_CFType_pairs(&[
        (
            CFString::new("ServerAddresses"),
            CFArray::from_CFTypes(&addresses).as_CFType(),
        ),
        (
            CFString::new("SupplementalMatchDomains"),
            CFArray::from_CFTypes(&[CFString::new("")]).as_CFType(),
        ),
        (
            CFString::new("SupplementalMatchOrders"),
            CFArray::from_CFTypes(&[CFNumber::from(1i32)]).as_CFType(),
        ),
    ]);
    // SAFETY: all references remain valid for the call. Add refuses existing keys.
    let added =
        unsafe { SCDynamicStoreAddTemporaryValue(session.0, key.as_concrete_TypeRef(), values.as_CFTypeRef()) } != 0;
    if !added {
        let _ = ready.send(Err("cannot add temporary DNS resolver (key may already exist)".into()));
        return;
    }
    if ready.send(Ok(())).is_ok() {
        let _ = stop.recv();
    }
    // Closing the owning session removes the temporary value, including on process death.
}

#[cfg(target_os = "macos")]
async fn set_macos(interface: &str, servers: &[&str]) -> Result<Diversion, Error> {
    let (stop, receiver) = std::sync::mpsc::channel();
    let (ready, result) = tokio::sync::oneshot::channel();
    let interface = interface.to_owned();
    let servers = servers.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let thread = std::thread::Builder::new()
        .name("gnosis-dns".into())
        .spawn(move || register_temporary_dns(&interface, &servers, ready, receiver))
        .map_err(|e| Error::Dns(e.to_string()))?;
    let session = TemporaryDnsGuard {
        stop: Some(stop),
        thread: Some(thread),
    };
    result
        .await
        .map_err(|e| Error::Dns(e.to_string()))?
        .map_err(Error::Dns)?;
    Ok(Diversion {
        mechanism: Mechanism::TemporaryMacos,
        session,
    })
}

#[cfg(target_os = "macos")]
async fn restore_macos(interface: &str, mechanism: Mechanism) -> bool {
    match mechanism {
        Mechanism::TemporaryMacos => true, // The owning session has already closed.
        Mechanism::Scutil => {
            run_scutil(&scutil_remove_script(interface)).await;
            run_scutil(&scutil_show_script(interface))
                .await
                .is_some_and(|output| output.contains("No such key"))
        }
        Mechanism::Resolvectl | Mechanism::Resolvconf | Mechanism::StaticFile => {
            tracing::warn!(
                ?mechanism,
                "recorded DNS mechanism does not apply on macOS (skipping restore)"
            );
            false
        }
    }
}

/// Run a scutil script to completion, logging (never returning) failures. Returns
/// its stdout when the command ran and exited successfully.
#[cfg(target_os = "macos")]
async fn run_scutil(script: &str) -> Option<String> {
    use tokio::io::AsyncWriteExt;

    let mut child = match Command::new("scutil")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            tracing::warn!(%e, "failed to spawn scutil for DNS (continuing)");
            return None;
        }
    };
    if let Some(mut stdin) = child.stdin.take()
        && let Err(e) = stdin.write_all(script.as_bytes()).await
    {
        tracing::warn!(%e, "failed to write scutil DNS script (continuing)");
    }
    match child.wait_with_output().await {
        Ok(output) if output.status.success() => Some(String::from_utf8_lossy(&output.stdout).into_owned()),
        Ok(output) => {
            tracing::warn!(status = %output.status, "scutil DNS command exited unsuccessfully (continuing)");
            None
        }
        Err(e) => {
            tracing::warn!(%e, "scutil DNS command failed (continuing)");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_comma_separated_servers() {
        assert_eq!(split_servers("1.1.1.1,8.8.8.8"), vec!["1.1.1.1", "8.8.8.8"]);
    }

    #[test]
    fn split_trims_whitespace_and_drops_blank_entries() {
        assert_eq!(split_servers(" 1.1.1.1 , ,8.8.8.8, "), vec!["1.1.1.1", "8.8.8.8"]);
    }

    #[test]
    fn split_of_blank_list_is_empty() {
        assert!(split_servers("").is_empty());
        assert!(split_servers(" , ").is_empty());
    }

    #[test]
    fn split_drops_entries_that_are_not_a_bare_ip_address() {
        // A hostname, and a token smuggling a second resolvconf/scutil directive
        // via embedded whitespace, must both be dropped rather than passed through.
        assert_eq!(split_servers("1.1.1.1,example.com,8.8.8.8"), vec!["1.1.1.1", "8.8.8.8"]);
        assert_eq!(split_servers("1.1.1.1,8.8.8.8 domain evil.example"), vec!["1.1.1.1"]);
    }

    #[tokio::test]
    async fn set_fails_when_no_server_address_is_valid() {
        assert!(matches!(set("wg0_gnosisvpn", "example.com").await, Err(Error::Dns(_))));
        assert!(matches!(set("wg0_gnosisvpn", " , ").await, Err(Error::Dns(_))));
    }

    #[test]
    fn resolvectl_args_scope_servers_and_catchall_domain_to_interface() {
        assert_eq!(
            resolvectl_dns_args("wg0_gnosisvpn", &["1.1.1.1", "8.8.8.8"]),
            vec!["dns", "wg0_gnosisvpn", "1.1.1.1", "8.8.8.8"]
        );
        assert_eq!(
            resolvectl_domain_args("wg0_gnosisvpn"),
            ["domain", "wg0_gnosisvpn", "~."]
        );
        assert_eq!(resolvectl_dns_reset_args("wg0_gnosisvpn"), ["dns", "wg0_gnosisvpn", ""]);
        assert_eq!(
            resolvectl_domain_reset_args("wg0_gnosisvpn"),
            ["domain", "wg0_gnosisvpn", ""]
        );
    }

    #[test]
    fn resolvconf_commands_match_wg_quick_verbatim() {
        assert_eq!(
            format!("resolvconf {}", resolvconf_add_args("wg0_gnosisvpn").join(" ")),
            "resolvconf -a wg0_gnosisvpn -m 0 -x"
        );
        assert_eq!(
            format!("resolvconf {}", resolvconf_del_args("wg0_gnosisvpn").join(" ")),
            "resolvconf -d wg0_gnosisvpn"
        );
    }

    #[test]
    fn resolvconf_stdin_is_one_nameserver_line_per_server() {
        assert_eq!(
            resolvconf_stdin(&["1.1.1.1", "8.8.8.8"]),
            "nameserver 1.1.1.1\nnameserver 8.8.8.8\n"
        );
    }

    #[test]
    fn scutil_scripts_target_the_interface_service_key() {
        assert_eq!(
            scutil_remove_script("utun8"),
            "open\nremove State:/Network/Service/utun8/DNS\nquit\n"
        );
        assert_eq!(
            scutil_show_script("utun8"),
            "open\nshow State:/Network/Service/utun8/DNS\nquit\n"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn temporary_key_matches_the_tunnel_service_key() {
        assert_eq!(temporary_dns_key("utun8"), "State:/Network/Service/utun8/DNS");
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    use super::*;

    #[test]
    fn resolved_is_detected_by_stub_file_or_nss_module() {
        assert!(resolved_in_use("nameserver 127.0.0.53\n", ""));
        assert!(resolved_in_use(
            "nameserver 192.168.1.1\n",
            "hosts: files resolve [!UNAVAIL=return] dns\n"
        ));
    }

    #[test]
    fn resolved_running_next_to_a_networkmanager_file_does_not_count() {
        let nm_file = "# Generated by NetworkManager\nnameserver 192.168.122.1\n";
        assert!(!resolved_in_use(
            nm_file,
            "hosts: files mdns4_minimal [NOTFOUND=return] dns\n"
        ));
        assert!(!resolved_in_use("", ""));
    }

    /// resolved's uplink mode hands glibc the upstream servers, so `resolvectl domain ~.` never sees those queries.
    #[test]
    fn resolved_uplink_file_counts_only_through_the_nss_module() {
        let uplink = "# This is /run/systemd/resolve/resolv.conf managed by man:systemd-resolved(8).\nnameserver 192.168.1.1\nnameserver 9.9.9.9\n";
        assert!(!resolved_in_use(uplink, "hosts: files dns\n"));
        assert!(resolved_in_use(uplink, "hosts: files resolve [!UNAVAIL=return] dns\n"));
    }

    #[test]
    fn resolve_counts_only_before_dns() {
        let lan = "nameserver 192.168.1.1\n";
        assert!(!resolved_in_use(lan, "hosts: files dns resolve\n"));
        assert!(resolved_in_use(
            lan,
            "hosts: files mdns4_minimal [NOTFOUND=return] resolve\n"
        ));
    }

    #[test]
    fn stub_counts_only_when_it_is_the_sole_nameserver() {
        assert!(!resolved_in_use("nameserver 127.0.0.53\nnameserver 192.168.1.1\n", ""));
        assert!(resolved_in_use("nameserver 127.0.0.53\nnameserver 127.0.0.53\n", ""));
    }

    #[test]
    fn resolvconf_counts_only_when_it_owns_the_file() {
        let debian = Path::new("/usr/sbin/resolvconf");
        let run_file = Some(Path::new("/run/resolvconf/resolv.conf"));
        let plain = Some(Path::new("/etc/resolv.conf"));
        assert!(resolvconf_in_use(debian, run_file, ""));
        assert!(resolvconf_in_use(
            debian,
            plain,
            "# Generated by resolvconf\nnameserver 10.0.0.1\n"
        ));
        // Installed while another program still owns the file.
        assert!(!resolvconf_in_use(
            debian,
            plain,
            "# Generated by NetworkManager\nnameserver 10.0.0.1\n"
        ));
    }

    #[test]
    fn ubuntu_resolvectl_alias_is_not_resolvconf() {
        let alias = Path::new("/usr/bin/resolvectl");
        assert!(!resolvconf_in_use(
            alias,
            Some(Path::new("/run/resolvconf/resolv.conf")),
            ""
        ));
    }
}
