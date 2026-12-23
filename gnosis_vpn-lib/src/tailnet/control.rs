//! The worker reads where the local Tailscale's control and DERP servers are, so root can let tailscaled reach them over the WAN.

use serde::Deserialize;
use tokio::process::Command;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::wan_resolver::WanResolver;

/// How often the worker re-reads Tailscale's servers while it watches.
pub const READ_INTERVAL: Duration = Duration::from_secs(60);
/// A hung tailscaled must not hold the read.
const CLI_TIMEOUT: Duration = Duration::from_secs(5);
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
/// The standalone app ships its CLI inside the bundle; Homebrew and App Store installs put `tailscale` on PATH.
const STANDALONE_CLI: &str = "/Applications/Tailscale.app/Contents/MacOS/Tailscale";

/// A DERP server: its name, and the addresses the map pins, which need no lookup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerpNode {
    pub host_name: String,
    pub addresses: Vec<IpAddr>,
}

#[derive(Deserialize)]
struct Prefs {
    #[serde(rename = "ControlURL")]
    control_url: String,
}

#[derive(Deserialize)]
struct DerpMap {
    #[serde(rename = "Regions")]
    regions: BTreeMap<String, DerpRegion>,
}

#[derive(Deserialize)]
struct DerpRegion {
    #[serde(rename = "Nodes", default)]
    nodes: Vec<DerpMapNode>,
}

#[derive(Deserialize)]
struct DerpMapNode {
    #[serde(rename = "HostName")]
    host_name: String,
    /// An address, empty, or "none" to turn the family off.
    #[serde(rename = "IPv4", default)]
    ipv4: String,
    #[serde(rename = "IPv6", default)]
    ipv6: String,
}

/// The host of `ControlURL` in `tailscale debug prefs` output.
pub fn control_host(prefs_json: &str) -> Option<String> {
    let prefs: Prefs = serde_json::from_str(prefs_json).ok()?;
    let url = url::Url::parse(&prefs.control_url).ok()?;
    url.host_str().map(str::to_string)
}

/// Every node of every region in `tailscale debug derp-map` output.
pub fn derp_nodes(derp_map_json: &str) -> Vec<DerpNode> {
    let Ok(map) = serde_json::from_str::<DerpMap>(derp_map_json) else {
        return Vec::new();
    };
    map.regions
        .into_values()
        .flat_map(|region| region.nodes)
        .map(|node| {
            let ipv4 = node.ipv4.parse::<Ipv4Addr>().ok().map(IpAddr::V4);
            let ipv6 = node.ipv6.parse::<Ipv6Addr>().ok().map(IpAddr::V6);
            DerpNode {
                host_name: node.host_name,
                addresses: ipv4.into_iter().chain(ipv6).collect(),
            }
        })
        .collect()
}

/// The control server's and every DERP node's addresses; empty when Tailscale is absent or not answering.
pub async fn servers(resolver: &WanResolver) -> Vec<IpAddr> {
    let Some(cli) = find_cli() else {
        return Vec::new();
    };
    let mut hosts = BTreeSet::new();
    let mut addresses = BTreeSet::new();
    if let Some(prefs) = read(&cli, "prefs").await {
        hosts.extend(control_host(&prefs));
    }
    if let Some(derp_map) = read(&cli, "derp-map").await {
        for node in derp_nodes(&derp_map) {
            if node.addresses.is_empty() {
                hosts.insert(node.host_name);
            }
            addresses.extend(node.addresses);
        }
    }
    for host in hosts {
        match resolver.ipv4(&host, RESOLVE_TIMEOUT).await {
            Ok(ips) => addresses.extend(ips.into_iter().map(IpAddr::V4)),
            Err(error) => tracing::debug!(%host, %error, "cannot resolve a tailnet server"),
        }
    }
    addresses.into_iter().collect()
}

fn find_cli() -> Option<PathBuf> {
    if Path::new(STANDALONE_CLI).exists() {
        return Some(PathBuf::from(STANDALONE_CLI));
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join("tailscale"))
        .find(|candidate| candidate.is_file())
}

/// Only read-only `debug` subcommands: others (e.g. `break-tcp-conns`) cut tailscaled's connections.
async fn read(cli: &Path, subcommand: &'static str) -> Option<String> {
    let mut command = Command::new(cli);
    command.args(["debug", subcommand]).kill_on_drop(true);
    let output = match tokio::time::timeout(CLI_TIMEOUT, command.output()).await {
        Ok(Ok(output)) => output,
        Ok(Err(error)) => {
            tracing::debug!(%error, subcommand, "cannot run the tailscale CLI");
            return None;
        }
        Err(_) => {
            tracing::debug!(subcommand, "the tailscale CLI timed out");
            return None;
        }
    };
    if !output.status.success() {
        tracing::debug!(status = %output.status, subcommand, "the tailscale CLI failed");
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PREFS: &str = r#"{
        "ControlURL": "https://control.example.com",
        "RouteAll": true,
        "WantRunning": true,
        "Config": {"PrivateNodeKey": "privkey:0000"}
    }"#;

    const DERP_MAP: &str = r#"{
        "Regions": {
            "900": {
                "RegionID": 900,
                "RegionCode": "example",
                "Nodes": [
                    {"Name": "900a", "RegionID": 900, "HostName": "derp1.example.com", "STUNPort": 3478, "DERPPort": 443},
                    {"Name": "900b", "RegionID": 900, "HostName": "derp2.example.com", "IPv4": "192.0.2.10", "IPv6": "2001:db8::10"}
                ]
            },
            "901": {
                "RegionID": 901,
                "Nodes": [
                    {"Name": "901a", "RegionID": 901, "HostName": "derp3.example.com", "IPv4": "none"}
                ]
            }
        }
    }"#;

    #[test]
    fn control_url_is_read_from_prefs() {
        assert_eq!(control_host(PREFS).as_deref(), Some("control.example.com"));
        assert_eq!(control_host(r#"{"ControlURL": ""}"#), None);
        assert_eq!(control_host("not json"), None);
    }

    #[test]
    fn derp_nodes_carry_their_host_and_pinned_addresses() {
        let mut nodes = derp_nodes(DERP_MAP);
        nodes.sort_by(|a, b| a.host_name.cmp(&b.host_name));
        let pinned: Vec<IpAddr> = vec!["192.0.2.10".parse().expect("ip"), "2001:db8::10".parse().expect("ip")];
        assert_eq!(
            nodes,
            [
                DerpNode {
                    host_name: "derp1.example.com".into(),
                    addresses: vec![],
                },
                DerpNode {
                    host_name: "derp2.example.com".into(),
                    addresses: pinned,
                },
                DerpNode {
                    host_name: "derp3.example.com".into(),
                    addresses: vec![],
                },
            ]
        );
    }

    #[test]
    fn derp_nodes_of_unreadable_output_are_none() {
        assert!(derp_nodes("").is_empty());
        assert!(derp_nodes(r#"{"Regions": {}}"#).is_empty());
    }
}
