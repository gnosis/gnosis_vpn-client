//! Manages `/etc/resolv.conf` directly where no resolver manager owns it, mirroring Mullvad's static-file DNS module.

use notify::{RecursiveMode, Watcher};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub(crate) const RESOLV_CONF: &str = "/etc/resolv.conf";
pub(crate) const BACKUP: &str = "/etc/resolv.conf.gnosisvpn-backup";
const MARKER: &str =
    "# nameserver lines set by gnosisvpn while connected; original in /etc/resolv.conf.gnosisvpn-backup";
/// Where tailscaled keeps the file it replaced while it owns `/etc/resolv.conf`.
const TAILSCALE_BACKUP: &str = "/etc/resolv.pre-tailscale-backup.conf";

/// The files the rules read and write; tests point them into a temp dir.
struct Paths {
    resolv_conf: PathBuf,
    backup: PathBuf,
    tailscale_backup: PathBuf,
}

impl Paths {
    fn system() -> Self {
        Paths {
            resolv_conf: PathBuf::from(RESOLV_CONF),
            backup: PathBuf::from(BACKUP),
            tailscale_backup: PathBuf::from(TAILSCALE_BACKUP),
        }
    }
}

/// Owns the management of the file: dropping it stops re-applying and hands the original back.
pub(super) struct Managed {
    /// `None` when the watcher could not be created; the file is managed regardless.
    _watcher: Option<notify::RecommendedWatcher>,
    cancel: CancellationToken,
    /// Held across a re-apply so a restore cannot interleave with one.
    gate: Arc<Mutex<()>>,
}

impl Drop for Managed {
    fn drop(&mut self) {
        let _gate = self.gate.lock();
        self.cancel.cancel();
        // A no-op once the backup is already gone.
        restore_backup();
    }
}

/// Point the host resolver at `servers` until the returned guard drops; `None` when the file is unusable.
pub(super) fn apply(servers: &[&str], allow_tailnet: bool) -> Option<Managed> {
    let servers: Vec<String> = servers.iter().map(|s| s.to_string()).collect();
    if !apply_at(&Paths::system(), &servers) {
        return None;
    }
    Some(start_watching(servers, allow_tailnet))
}

fn apply_at(paths: &Paths, servers: &[String]) -> bool {
    // A leftover backup means root died mid-connection: the backup is the real original, not the current file.
    let original = match read_optional(&paths.backup) {
        Ok(Some(backup)) => backup,
        Ok(None) => match read_optional(&paths.resolv_conf) {
            Ok(content) => content.unwrap_or_default(),
            Err(e) => {
                tracing::warn!(%e, path = %paths.resolv_conf.display(), "cannot read resolv.conf (continuing)");
                return false;
            }
        },
        Err(e) => {
            tracing::warn!(%e, path = %paths.backup.display(), "cannot read resolv.conf backup (continuing)");
            return false;
        }
    };
    if let Err(e) = write_backup(&paths.backup, &original) {
        tracing::warn!(%e, path = %paths.backup.display(), "cannot write resolv.conf backup (continuing)");
        return false;
    }
    if let Err(e) = std::fs::write(&paths.resolv_conf, with_nameservers(&original, servers)) {
        tracing::warn!(%e, path = %paths.resolv_conf.display(), "cannot write resolv.conf (continuing)");
        // A backup left behind would pose as the original on the next connect.
        restore_backup_at(paths);
        return false;
    }
    true
}

pub(super) fn backup_exists() -> bool {
    Path::new(BACKUP).exists()
}

/// Write the backup back over our own file only, then delete it; true when no backup is left, including when there was none.
pub(super) fn restore_backup() -> bool {
    restore_backup_at(&Paths::system())
}

fn restore_backup_at(paths: &Paths) -> bool {
    let (resolv_conf, backup) = (paths.resolv_conf.as_path(), paths.backup.as_path());
    let original = match read_optional(backup) {
        Ok(Some(content)) => content,
        Ok(None) => return true,
        Err(e) => {
            tracing::warn!(%e, path = %backup.display(), "cannot read resolv.conf backup (continuing)");
            return false;
        }
    };
    let current = match read_optional(resolv_conf) {
        Ok(content) => content.unwrap_or_default(),
        Err(e) => {
            tracing::warn!(%e, path = %resolv_conf.display(), "cannot read resolv.conf before restoring (continuing)");
            return false;
        }
    };
    let we_own_the_file = current.lines().any(|line| line == MARKER);
    if !we_own_the_file {
        tracing::info!("resolv.conf was rewritten by another program - leaving it and dropping our backup");
    }
    if we_own_the_file && let Err(e) = std::fs::write(resolv_conf, original) {
        tracing::warn!(%e, path = %resolv_conf.display(), "cannot restore resolv.conf (continuing)");
        return false;
    }
    if let Err(e) = std::fs::remove_file(backup) {
        tracing::warn!(%e, path = %backup.display(), "cannot remove resolv.conf backup (continuing)");
        return false;
    }
    true
}

/// Atomic, so a crash mid-write cannot leave a partial backup for the sweep to restore.
fn write_backup(backup: &Path, content: &str) -> std::io::Result<()> {
    let mut tmp = backup.as_os_str().to_owned();
    tmp.push(".tmp");
    let mut file = std::fs::File::create(&tmp)?;
    file.write_all(content.as_bytes())?;
    file.sync_all()?;
    std::fs::rename(&tmp, backup)
}

fn read_optional(path: impl AsRef<Path>) -> std::io::Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(content) => Ok(Some(content)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// `original` with only its `nameserver` lines replaced by `servers`; idempotent.
pub(super) fn with_nameservers(original: &str, servers: &[String]) -> String {
    let mut out = String::new();
    for line in original.lines() {
        if is_nameserver_line(line) || line == MARKER {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out.push_str(MARKER);
    out.push('\n');
    for server in servers {
        out.push_str("nameserver ");
        out.push_str(server);
        out.push('\n');
    }
    out
}

/// A rewrite that copied our file keeps our lines; they must not pose as the host's original.
fn without_our_lines(content: &str, servers: &[String]) -> String {
    let mut out = String::new();
    for line in content.lines() {
        let is_our_server = nameservers(line).iter().any(|server| servers.contains(server));
        if line == MARKER || is_our_server {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// The nameserver addresses listed in a resolv.conf text, in order.
pub(super) fn nameservers(content: &str) -> Vec<String> {
    content
        .lines()
        .filter(|line| is_nameserver_line(line))
        .filter_map(|line| line.split_whitespace().nth(1))
        .map(str::to_string)
        .collect()
}

fn is_nameserver_line(line: &str) -> bool {
    line.split_whitespace().next() == Some("nameserver")
}

/// Re-apply after an external rewrite; watches directories because NetworkManager replaces the file by rename.
fn start_watching(servers: Vec<String>, allow_tailnet: bool) -> Managed {
    let gate = Arc::new(Mutex::new(()));
    let cancel = CancellationToken::new();
    let managed = |watcher| Managed {
        _watcher: watcher,
        cancel: cancel.clone(),
        gate: gate.clone(),
    };

    let targets = watched_paths();
    let (event_tx, mut event_rx) = mpsc::unbounded_channel();
    let watcher = notify::recommended_watcher(move |event: notify::Result<notify::Event>| {
        if let Ok(event) = event
            && event.paths.iter().any(|path| targets.contains(path))
        {
            let _ = event_tx.send(());
        }
    });
    let mut watcher = match watcher {
        Ok(watcher) => watcher,
        Err(e) => {
            tracing::warn!(%e, "cannot watch resolv.conf; external rewrites will not be re-applied");
            // The file is ours either way, so the guard must still restore it.
            return managed(None);
        }
    };
    for dir in watched_dirs() {
        if let Err(e) = watcher.watch(&dir, RecursiveMode::NonRecursive) {
            tracing::warn!(%e, dir = %dir.display(), "cannot watch resolv.conf directory (continuing)");
        }
    }

    let task_cancel = cancel.clone();
    let task_gate = gate.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = task_cancel.cancelled() => return,
                Some(()) = event_rx.recv() => {
                    // A rewrite arrives as a burst (tmp file, rename, chmod); settle first.
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    while event_rx.try_recv().is_ok() {}
                    // Holding the gate serializes with the guard's drop, which cancels under it before restoring.
                    let _gate = task_gate.lock();
                    if task_cancel.is_cancelled() {
                        return;
                    }
                    reapply_at(&Paths::system(), &servers, allow_tailnet);
                }
            }
        }
    });
    managed(Some(watcher))
}

fn reapply_at(paths: &Paths, servers: &[String], _allow_tailnet: bool) {
    let (resolv_conf, backup) = (paths.resolv_conf.as_path(), paths.backup.as_path());
    let current = match read_optional(resolv_conf) {
        Ok(content) => content.unwrap_or_default(),
        Err(e) => {
            tracing::warn!(%e, path = %resolv_conf.display(), "cannot re-read resolv.conf (continuing)");
            return;
        }
    };
    // Our own write, or a rewrite that kept the tunnel servers: nothing to do.
    if nameservers(&current) == servers {
        return;
    }
    tracing::info!("resolv.conf was rewritten by another program - re-applying tunnel DNS");
    // The newcomer is what the host wants once we disconnect, so it becomes the backup.
    if let Err(e) = write_backup(backup, &without_our_lines(&current, servers)) {
        tracing::warn!(%e, path = %backup.display(), "cannot update resolv.conf backup (continuing)");
        return;
    }
    if let Err(e) = std::fs::write(resolv_conf, with_nameservers(&current, servers)) {
        tracing::warn!(%e, path = %resolv_conf.display(), "cannot re-apply resolv.conf (continuing)");
    }
}

/// The symlink and its target, both of which a rewrite may touch.
fn watched_paths() -> HashSet<PathBuf> {
    let mut paths = HashSet::from([PathBuf::from(RESOLV_CONF)]);
    if let Ok(target) = std::fs::canonicalize(RESOLV_CONF) {
        paths.insert(target);
    }
    paths
}

fn watched_dirs() -> HashSet<PathBuf> {
    watched_paths()
        .into_iter()
        .filter_map(|path| path.parent().map(Path::to_path_buf))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn servers(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn replaces_nameservers_and_keeps_everything_else() {
        let original = "# Generated by NetworkManager\nsearch lan\nnameserver 192.168.1.1\noptions edns0\n";
        let rewritten = with_nameservers(original, &servers(&["1.1.1.1", "8.8.8.8"]));
        assert_eq!(
            rewritten,
            format!(
                "# Generated by NetworkManager\nsearch lan\noptions edns0\n{MARKER}\nnameserver 1.1.1.1\nnameserver 8.8.8.8\n"
            )
        );
    }

    #[test]
    fn rewriting_twice_is_stable() {
        let once = with_nameservers("nameserver 10.0.0.1\n", &servers(&["1.1.1.1"]));
        let twice = with_nameservers(&once, &servers(&["1.1.1.1"]));
        assert_eq!(once, twice);
    }

    #[test]
    fn empty_original_gets_only_the_tunnel_servers() {
        assert_eq!(
            with_nameservers("", &servers(&["1.1.1.1"])),
            format!("{MARKER}\nnameserver 1.1.1.1\n")
        );
    }

    #[test]
    fn nameservers_are_parsed_in_order_and_tolerate_indentation() {
        let content =
            "search lan\n  nameserver 10.0.0.1\nnameserver\t10.0.0.2 # trailing\n#nameserver 10.0.0.3\nnameserverx 1\n";
        assert_eq!(nameservers(content), servers(&["10.0.0.1", "10.0.0.2"]));
    }

    struct Files {
        _dir: tempfile::TempDir,
        paths: Paths,
    }

    fn empty_files() -> Files {
        let dir = tempfile::tempdir().expect("temp dir");
        let paths = Paths {
            resolv_conf: dir.path().join("resolv.conf"),
            backup: dir.path().join("resolv.conf.gnosisvpn-backup"),
            tailscale_backup: dir.path().join("resolv.pre-tailscale-backup.conf"),
        };
        Files { _dir: dir, paths }
    }

    fn files(resolv_conf: &str, backup: &str) -> Files {
        let files = empty_files();
        std::fs::write(&files.paths.resolv_conf, resolv_conf).expect("write resolv.conf");
        std::fs::write(&files.paths.backup, backup).expect("write backup");
        files
    }

    fn read(path: &Path) -> String {
        std::fs::read_to_string(path).unwrap_or_default()
    }

    #[test]
    fn restore_writes_the_backup_back_over_our_file() {
        let ours = with_nameservers("search lan\n", &servers(&["10.128.0.1"]));
        let files = files(&ours, "search lan\nnameserver 192.168.1.1\n");
        assert!(restore_backup_at(&files.paths));
        assert_eq!(read(&files.paths.resolv_conf), "search lan\nnameserver 192.168.1.1\n");
        assert!(!files.paths.backup.exists());
    }

    #[test]
    fn restore_leaves_a_file_another_writer_owns() {
        let foreign = "# written by another tool\nnameserver 100.100.100.100\n";
        let files = files(foreign, "nameserver 192.168.1.1\n");
        assert!(restore_backup_at(&files.paths));
        assert_eq!(read(&files.paths.resolv_conf), foreign);
        assert!(!files.paths.backup.exists());
    }

    #[test]
    fn reapply_backs_up_a_foreign_file_without_our_lines() {
        let tunnel = servers(&["10.128.0.1"]);
        let foreign =
            format!("# written by another tool\n{MARKER}\nnameserver 10.128.0.1\nnameserver 100.100.100.100\n");
        let files = files(&foreign, "nameserver 192.168.1.1\n");
        reapply_at(&files.paths, &tunnel, false);
        assert_eq!(
            read(&files.paths.backup),
            "# written by another tool\nnameserver 100.100.100.100\n"
        );
        assert_eq!(
            read(&files.paths.resolv_conf),
            with_nameservers("# written by another tool\n", &tunnel)
        );
    }

    const HOST: &str = "# Generated by NetworkManager\nsearch lan\nnameserver 192.168.1.1\n";
    const TAILSCALE: &str = "# resolv.conf(5) file generated by tailscale\n# For more info, see https://tailscale.com/s/resolvconf-overwrite\n# DO NOT EDIT THIS FILE BY HAND -- CHANGES WILL BE OVERWRITTEN\n\nnameserver 100.100.100.100\nsearch example.ts.net\n";

    fn host_files() -> Files {
        let files = empty_files();
        std::fs::write(&files.paths.resolv_conf, HOST).expect("write resolv.conf");
        files
    }

    fn tunnel() -> Vec<String> {
        servers(&["10.128.0.1"])
    }

    fn owned_by_tailscale(paths: &Paths) -> bool {
        read(&paths.resolv_conf).contains("generated by tailscale")
    }

    /// tailscaled's direct manager setting DNS: it backs up a file it does not own, then writes its own.
    fn tailscale_sets_dns(paths: &Paths) {
        if !owned_by_tailscale(paths) {
            std::fs::rename(&paths.resolv_conf, &paths.tailscale_backup).expect("tailscale backup");
        }
        std::fs::write(&paths.resolv_conf, TAILSCALE).expect("tailscale write");
    }

    /// tailscaled's stop: it restores its backup over its own file only.
    fn tailscale_stops(paths: &Paths) {
        if !paths.tailscale_backup.exists() {
            return;
        }
        if owned_by_tailscale(paths) {
            std::fs::rename(&paths.tailscale_backup, &paths.resolv_conf).expect("tailscale restore");
            return;
        }
        std::fs::remove_file(&paths.tailscale_backup).expect("tailscale drop backup");
    }

    /// Where MagicDNS forwards names it cannot answer.
    fn tailscale_upstream(paths: &Paths) -> Vec<String> {
        let base = match owned_by_tailscale(paths) {
            true => &paths.tailscale_backup,
            false => &paths.resolv_conf,
        };
        let mut upstream = nameservers(&read(base));
        upstream.retain(|server| server != "100.100.100.100");
        upstream
    }

    fn assert_only_the_host_file_is_left(paths: &Paths) {
        assert_eq!(read(&paths.resolv_conf), HOST);
        assert!(!paths.backup.exists(), "our backup is gone");
        assert!(!paths.tailscale_backup.exists(), "tailscale's backup is gone");
    }

    #[test]
    fn tailscale_starting_and_stopping_while_connected_leaves_the_host_file() {
        for allow_tailnet in [true, false] {
            let files = host_files();
            let paths = &files.paths;
            assert!(apply_at(paths, &tunnel()));
            tailscale_sets_dns(paths);
            reapply_at(paths, &tunnel(), allow_tailnet);
            tailscale_stops(paths);
            reapply_at(paths, &tunnel(), allow_tailnet);
            assert!(restore_backup_at(paths));
            assert_only_the_host_file_is_left(paths);
        }
    }

    #[test]
    fn tailscale_stopping_after_a_disconnect_restores_the_host_file() {
        let files = host_files();
        let paths = &files.paths;
        assert!(apply_at(paths, &tunnel()));
        tailscale_sets_dns(paths);
        reapply_at(paths, &tunnel(), true);
        assert!(restore_backup_at(paths));
        // tailscaled 1.94+ re-takes a file another writer replaced.
        tailscale_sets_dns(paths);
        assert_eq!(tailscale_upstream(paths), servers(&["192.168.1.1"]));
        tailscale_stops(paths);
        assert_only_the_host_file_is_left(paths);
    }

    #[test]
    fn tailscale_stopping_after_a_disconnect_without_its_retake_leaves_the_host_file() {
        let files = host_files();
        let paths = &files.paths;
        assert!(apply_at(paths, &tunnel()));
        tailscale_sets_dns(paths);
        reapply_at(paths, &tunnel(), true);
        assert!(restore_backup_at(paths));
        tailscale_stops(paths);
        assert_only_the_host_file_is_left(paths);
    }

    #[test]
    fn magicdns_stays_in_front_of_the_tunnel_servers_with_the_tailnet_allowed() {
        let files = host_files();
        let paths = &files.paths;
        tailscale_sets_dns(paths);
        assert!(apply_at(paths, &tunnel()));
        assert!(!owned_by_tailscale(paths), "our file never carries tailscale's header");
        assert_eq!(read(&paths.backup), HOST);
        tailscale_sets_dns(paths);
        reapply_at(paths, &tunnel(), true);
        assert_eq!(nameservers(&read(&paths.resolv_conf)), servers(&["100.100.100.100"]));
        assert_eq!(tailscale_upstream(paths), tunnel());
        assert!(restore_backup_at(paths));
        tailscale_sets_dns(paths);
        assert_eq!(tailscale_upstream(paths), servers(&["192.168.1.1"]));
        tailscale_stops(paths);
        assert_only_the_host_file_is_left(paths);
    }

    #[test]
    fn a_tailscale_file_is_replaced_with_the_tailnet_blocked() {
        let files = host_files();
        let paths = &files.paths;
        tailscale_sets_dns(paths);
        assert!(apply_at(paths, &tunnel()));
        tailscale_sets_dns(paths);
        reapply_at(paths, &tunnel(), false);
        assert_eq!(nameservers(&read(&paths.resolv_conf)), tunnel());
        assert!(!owned_by_tailscale(paths));
        assert_eq!(read(&paths.backup), HOST);
    }
}
