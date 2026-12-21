//! Tailscale next to the tunnel: which link is the tailnet, and (macOS) where its control and DERP servers are.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use ipnetwork::{IpNetwork, Ipv4Network, Ipv6Network};

#[cfg(target_os = "macos")]
pub mod control;

/// Tailscale's CGNAT range for node addresses.
pub const TAILNET_V4: IpNetwork = IpNetwork::V4(Ipv4Network::new_checked(Ipv4Addr::new(100, 64, 0, 0), 10).unwrap());
/// Tailscale's ULA prefix for node addresses.
pub const TAILNET_V6: IpNetwork =
    IpNetwork::V6(Ipv6Network::new_checked(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0), 48).unwrap());

/// A link whose global addresses all lie in the tailnet ranges; a link without any routes nothing.
pub fn is_tailnet(global_addresses: &[IpAddr]) -> bool {
    let in_tailnet = |ip: &IpAddr| TAILNET_V4.contains(*ip) || TAILNET_V6.contains(*ip);
    !global_addresses.is_empty() && global_addresses.iter().all(in_tailnet)
}

/// Whether Tailscale is on the host, from file presence alone: no process or CLI is asked.
pub fn tailscale_installed() -> bool {
    installed_under(Path::new("/"))
}

/// tailscaled from a distro package, a manual install or NixOS, or its systemd unit.
#[cfg(target_os = "linux")]
const INSTALL_PATHS: [&str; 8] = [
    "usr/sbin/tailscaled",
    "usr/bin/tailscaled",
    "usr/local/sbin/tailscaled",
    "usr/local/bin/tailscaled",
    "run/current-system/sw/bin/tailscaled",
    "etc/systemd/system/tailscaled.service",
    "usr/lib/systemd/system/tailscaled.service",
    "lib/systemd/system/tailscaled.service",
];

/// The standalone or App Store app, or the Homebrew CLI on Apple silicon and Intel.
#[cfg(target_os = "macos")]
const INSTALL_PATHS: [&str; 3] = [
    "Applications/Tailscale.app",
    "opt/homebrew/bin/tailscale",
    "usr/local/bin/tailscale",
];

fn installed_under(root: &Path) -> bool {
    INSTALL_PATHS.iter().any(|path| root.join(path).exists())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("ip")
    }

    #[test]
    fn tailnet_addresses_are_the_cgnat_range_and_the_tailscale_ula() {
        assert!(is_tailnet(&[ip("100.101.102.103")]));
        assert!(is_tailnet(&[ip("100.101.102.103"), ip("fd7a:115c:a1e0::1")]));
        assert!(is_tailnet(&[ip("fd7a:115c:a1e0:ab12::1")]));
    }

    #[test]
    fn tailnet_addresses_exclude_any_other_global_address() {
        assert!(!is_tailnet(&[]));
        assert!(!is_tailnet(&[ip("100.101.102.103"), ip("10.8.0.2")]));
        assert!(!is_tailnet(&[ip("100.128.0.1")]));
        assert!(!is_tailnet(&[ip("fd00::1")]));
    }

    fn root_with(paths: &[&str]) -> tempfile::TempDir {
        let root = tempfile::tempdir().expect("temp dir");
        for path in paths {
            let full = root.path().join(path);
            std::fs::create_dir_all(full.parent().expect("parent")).expect("dirs");
            std::fs::write(&full, "").expect("file");
        }
        root
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tailscale_is_installed_by_its_daemon_or_unit() {
        for path in [
            "usr/sbin/tailscaled",
            "usr/bin/tailscaled",
            "usr/local/sbin/tailscaled",
            "usr/local/bin/tailscaled",
            "run/current-system/sw/bin/tailscaled",
            "etc/systemd/system/tailscaled.service",
            "usr/lib/systemd/system/tailscaled.service",
            "lib/systemd/system/tailscaled.service",
        ] {
            assert!(installed_under(root_with(&[path]).path()), "{path}");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn tailscale_is_installed_by_the_app_or_homebrew() {
        for path in [
            "Applications/Tailscale.app/Contents/MacOS/Tailscale",
            "opt/homebrew/bin/tailscale",
            "usr/local/bin/tailscale",
        ] {
            assert!(installed_under(root_with(&[path]).path()), "{path}");
        }
    }

    #[test]
    fn nothing_else_counts_as_tailscale_installed() {
        let root = root_with(&[
            "usr/bin/tailscale-other",
            "opt/tailscaled",
            "etc/systemd/system/other.service",
        ]);
        assert!(!installed_under(root.path()));
    }
}
