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
}

/// What [`set`] put in place: the mechanism [`restore`] reverses, plus the guard handing `/etc/resolv.conf` back.
pub struct Diversion {
    pub(super) mechanism: Mechanism,
    #[cfg(target_os = "linux")]
    pub(super) resolv_conf: Option<resolv_conf::Managed>,
}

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
pub async fn set(
    interface: &str,
    servers: &str,
    #[cfg(target_os = "linux")] allow_tailnet: bool,
) -> Result<Diversion, Error> {
    let list = split_servers(servers);
    if list.is_empty() {
        return Err(Error::Dns(format!("no valid server address in '{servers}'")));
    }
    #[cfg(target_os = "linux")]
    let diversion = set_linux(interface, &list, allow_tailnet).await?;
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

/// scutil script registering a supplemental resolver in the dynamic store keyed by
/// the tunnel interface (mirrors wg-quick).
#[cfg(any(target_os = "macos", test))]
fn scutil_set_script(interface: &str, servers: &[&str]) -> String {
    format!(
        "open\nd.init\nd.add ServerAddresses * {}\nd.add SupplementalMatchDomains * \"\"\nd.add SupplementalMatchOrders * # 1\nset State:/Network/Service/{}/DNS\nquit\n",
        servers.join(" "),
        interface
    )
}

/// scutil script removing the supplemental resolver registered by
/// [`scutil_set_script`].
#[cfg(any(target_os = "macos", test))]
fn scutil_remove_script(interface: &str) -> String {
    format!("open\nremove State:/Network/Service/{interface}/DNS\nquit\n")
}

/// scutil script printing the resolver stored by [`scutil_set_script`].
#[cfg(any(target_os = "macos", test))]
fn scutil_show_script(interface: &str) -> String {
    format!("open\nshow State:/Network/Service/{interface}/DNS\nquit\n")
}

/// The `ServerAddresses` array entries in scutil's `show` output.
#[cfg(any(target_os = "macos", test))]
fn scutil_server_addresses(show_output: &str) -> Vec<&str> {
    let mut addresses = Vec::new();
    let mut in_array = false;
    for line in show_output.lines().map(str::trim) {
        if line.starts_with("ServerAddresses : <array>") {
            in_array = true;
            continue;
        }
        if !in_array {
            continue;
        }
        if line == "}" {
            break;
        }
        if let Some((_index, address)) = line.split_once(" : ") {
            addresses.push(address);
        }
    }
    addresses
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
async fn set_linux(interface: &str, servers: &[&str], allow_tailnet: bool) -> Result<Diversion, Error> {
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
    let Some(managed) = resolv_conf::apply(servers, allow_tailnet) else {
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
    // Tailscale's header links its resolvconf-overwrite page, yet tailscaled writes the file itself.
    let generated_by_resolvconf = generated_by_resolvconf && !resolv_conf::written_by_tailscale(resolv_conf);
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
        Mechanism::Scutil => {
            tracing::warn!("recorded DNS mechanism scutil does not apply on Linux (skipping restore)");
            false
        }
    }
}

#[cfg(target_os = "macos")]
async fn set_macos(interface: &str, servers: &[&str]) -> Result<Diversion, Error> {
    // Mirror wg-quick: register a supplemental resolver in the dynamic store keyed
    // by the tunnel interface. Removed on restore.
    let set_output = run_scutil(&scutil_set_script(interface, servers))
        .await
        .unwrap_or_default();
    // scutil exits 0 even when `set` is denied, so only the stored key proves the resolver took effect.
    let show_output = run_scutil(&scutil_show_script(interface)).await.unwrap_or_default();
    let stored = scutil_server_addresses(&show_output);
    let took_effect = servers.iter().all(|server| stored.contains(server));
    if !took_effect {
        run_scutil(&scutil_remove_script(interface)).await;
        return Err(Error::Dns(format!(
            "scutil did not store the resolvers: {}",
            set_output.trim()
        )));
    }
    Ok(Diversion::by_command(Mechanism::Scutil))
}

#[cfg(target_os = "macos")]
async fn restore_macos(interface: &str, mechanism: Mechanism) -> bool {
    match mechanism {
        Mechanism::Scutil => run_scutil(&scutil_remove_script(interface)).await.is_some(),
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

    async fn set_on_tunnel(servers: &str) -> Result<Diversion, Error> {
        #[cfg(target_os = "linux")]
        return set("wg0_gnosisvpn", servers, false).await;
        #[cfg(target_os = "macos")]
        return set("wg0_gnosisvpn", servers).await;
    }

    #[tokio::test]
    async fn set_fails_when_no_server_address_is_valid() {
        assert!(matches!(set_on_tunnel("example.com").await, Err(Error::Dns(_))));
        assert!(matches!(set_on_tunnel(" , ").await, Err(Error::Dns(_))));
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
            scutil_set_script("utun8", &["1.1.1.1", "8.8.8.8"]),
            "open\nd.init\nd.add ServerAddresses * 1.1.1.1 8.8.8.8\nd.add SupplementalMatchDomains * \"\"\nd.add SupplementalMatchOrders * # 1\nset State:/Network/Service/utun8/DNS\nquit\n"
        );
        assert_eq!(
            scutil_remove_script("utun8"),
            "open\nremove State:/Network/Service/utun8/DNS\nquit\n"
        );
        assert_eq!(
            scutil_show_script("utun8"),
            "open\nshow State:/Network/Service/utun8/DNS\nquit\n"
        );
    }

    #[test]
    fn scutil_server_addresses_reads_only_the_server_array() {
        let shown = "<dictionary> {\n  SearchDomains : <array> {\n    0 : fritz.box\n  }\n  ServerAddresses : <array> {\n    0 : 10.128.0.1\n    1 : 10.128.0.2\n  }\n  __FLAGS__ : 2\n}\n";
        assert_eq!(scutil_server_addresses(shown), ["10.128.0.1", "10.128.0.2"]);
    }

    #[test]
    fn scutil_server_addresses_of_a_missing_key_is_empty() {
        assert!(scutil_server_addresses("  No such key\n").is_empty());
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
    fn tailscales_file_is_not_resolvconfs() {
        let tailscale = "# resolv.conf(5) file generated by tailscale\n# For more info, see https://tailscale.com/s/resolvconf-overwrite\nnameserver 100.100.100.100\n";
        assert!(!resolvconf_in_use(
            Path::new("/usr/sbin/resolvconf"),
            Some(Path::new("/etc/resolv.conf")),
            tailscale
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
