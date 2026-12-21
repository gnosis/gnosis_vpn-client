//! The worker reads where the local Tailscale's control and DERP servers are, so root can let tailscaled reach them over the WAN.

use std::net::IpAddr;

/// A DERP server: its name, and the addresses the map pins, which need no lookup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerpNode {
    pub host_name: String,
    pub addresses: Vec<IpAddr>,
}

/// The host of `ControlURL` in `tailscale debug prefs` output.
pub fn control_host(prefs_json: &str) -> Option<String> {
    let _ = prefs_json;
    None
}

/// Every node of every region in `tailscale debug derp-map` output.
pub fn derp_nodes(derp_map_json: &str) -> Vec<DerpNode> {
    let _ = derp_map_json;
    Vec::new()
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
