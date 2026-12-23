//! Linux route operations using rtnetlink.
//!
//! [`NetlinkRouteOps`] implements [`RouteOps`] using typed netlink messages via `rtnetlink::Handle`.

use async_trait::async_trait;
use futures::TryStreamExt;
use rtnetlink::packet_route::link::LinkAttribute;
use rtnetlink::packet_route::route::{RouteAddress, RouteAttribute, RouteMessage};
use rtnetlink::packet_route::rule::{RuleAction, RuleAttribute};

use gnosis_vpn_lib::worker_identity::WORKER_MARK;
use std::net::Ipv4Addr;
use std::str::FromStr;

use super::Error;
use super::route_ops::{RouteOps, WanRoute};

fn out_interface(route: &RouteMessage) -> Option<u32> {
    route.attributes.iter().find_map(|a| match a {
        RouteAttribute::Oif(idx) => Some(*idx),
        _ => None,
    })
}

fn metric(route: &RouteMessage) -> u32 {
    route
        .attributes
        .iter()
        .find_map(|a| match a {
            RouteAttribute::Priority(m) => Some(*m),
            _ => None,
        })
        .unwrap_or(0)
}

fn wan_route(route: &RouteMessage, device: String) -> WanRoute {
    let gateway = route.attributes.iter().find_map(|a| match a {
        RouteAttribute::Gateway(RouteAddress::Inet(ip)) => Some(ip.to_string()),
        _ => None,
    });
    let src_ip = route.attributes.iter().find_map(|a| match a {
        RouteAttribute::PrefSource(RouteAddress::Inet(ip)) => Some(*ip),
        _ => None,
    });
    WanRoute {
        device,
        gateway,
        src_ip,
    }
}

/// The kernel can drop an entry between the dump and its delete; netlink has no table flush to avoid the race.
fn skip_already_gone(result: Result<(), rtnetlink::Error>) -> Result<(), rtnetlink::Error> {
    match result {
        Err(rtnetlink::Error::NetlinkError(message))
            if matches!(message.to_io().raw_os_error(), Some(libc::ESRCH | libc::ENOENT)) =>
        {
            Ok(())
        }
        other => other,
    }
}

/// Production [`RouteOps`] for Linux backed by an `rtnetlink::Handle`.
pub struct NetlinkRouteOps {
    handle: rtnetlink::Handle,
}

impl NetlinkRouteOps {
    pub fn new(handle: rtnetlink::Handle) -> Self {
        Self { handle }
    }

    /// Parse a destination string like "10.0.0.0/8" or "1.2.3.4" into (addr, prefix_len).
    fn parse_dest(dest: &str) -> Result<(Ipv4Addr, u8), Error> {
        if let Some((addr_str, prefix_str)) = dest.split_once('/') {
            let addr = Ipv4Addr::from_str(addr_str)
                .map_err(|e| Error::General(format!("invalid route destination address: {e}")))?;
            let prefix_len: u8 = prefix_str
                .parse()
                .map_err(|e| Error::General(format!("invalid route prefix length: {e}")))?;
            Ok((addr, prefix_len))
        } else {
            let addr =
                Ipv4Addr::from_str(dest).map_err(|e| Error::General(format!("invalid route destination: {e}")))?;
            // Host route
            Ok((addr, 32))
        }
    }

    /// Marked worker sockets look routes up in table `WORKER_MARK`, ahead of the tunnel's split routes in `main`.
    pub async fn add_worker_rule(&self) -> Result<(), Error> {
        self.handle
            .rule()
            .add()
            .v4()
            .fw_mark(WORKER_MARK)
            .table_id(WORKER_MARK)
            .priority(WORKER_MARK)
            .action(RuleAction::ToTable)
            .execute()
            .await?;
        Ok(())
    }

    /// A route in the worker's table.
    pub async fn worker_route_add(&self, dest: &str, gateway: Option<&str>, device: &str) -> Result<(), Error> {
        let (addr, prefix_len) = Self::parse_dest(dest)?;
        let if_index = self.resolve_ifindex(device).await?;
        let mut builder = rtnetlink::RouteMessageBuilder::<Ipv4Addr>::default()
            .destination_prefix(addr, prefix_len)
            .output_interface(if_index)
            .table_id(WORKER_MARK);
        if let Some(gw_str) = gateway {
            let gw = Ipv4Addr::from_str(gw_str).map_err(|e| Error::General(format!("invalid gateway address: {e}")))?;
            builder = builder.gateway(gw);
        }
        self.handle.route().add(builder.build()).execute().await?;
        Ok(())
    }

    /// Removes the worker rule and every route in its table; idempotent.
    pub async fn remove_worker_routing(&self) -> Result<(), Error> {
        let rules: Vec<_> = self
            .handle
            .rule()
            .get(rtnetlink::IpVersion::V4)
            .execute()
            .try_collect()
            .await?;
        for rule in rules {
            let is_worker_rule = rule.attributes.contains(&RuleAttribute::FwMark(WORKER_MARK));
            if is_worker_rule {
                skip_already_gone(self.handle.rule().del(rule).execute().await)?;
            }
        }
        let routes: Vec<_> = self
            .handle
            .route()
            .get(rtnetlink::RouteMessageBuilder::<Ipv4Addr>::default().build())
            .execute()
            .try_collect()
            .await?;
        for route in routes {
            let in_worker_table = route.attributes.contains(&RouteAttribute::Table(WORKER_MARK));
            if in_worker_table {
                skip_already_gone(self.handle.route().del(route).execute().await)?;
            }
        }
        Ok(())
    }

    /// The `main` table's default routes; host routes and the tunnel's `/1` halves never describe the WAN.
    async fn main_default_routes(&self) -> Result<Vec<RouteMessage>, Error> {
        let routes: Vec<_> = self
            .handle
            .route()
            .get(rtnetlink::RouteMessageBuilder::<Ipv4Addr>::default().build())
            .execute()
            .try_collect()
            .await?;
        let is_main_default = |route: &RouteMessage| {
            route.header.table == rtnetlink::packet_route::route::RouteHeader::RT_TABLE_MAIN
                && route.header.destination_prefix_length == 0
        };
        Ok(routes.into_iter().filter(is_main_default).collect())
    }

    /// Resolve a device name to its interface index.
    async fn resolve_ifindex(&self, device: &str) -> Result<u32, Error> {
        let links: Vec<_> = self
            .handle
            .link()
            .get()
            .match_name(device.to_string())
            .execute()
            .try_collect()
            .await
            .map_err(|e| Error::General(format!("failed to resolve interface '{device}': {e}")))?;

        links
            .first()
            .map(|l| l.header.index)
            .ok_or_else(|| Error::General(format!("interface '{device}' not found")))
    }

    async fn resolve_ifname(&self, index: u32) -> Result<String, Error> {
        let links: Vec<_> = self.handle.link().get().execute().try_collect().await?;
        links
            .iter()
            .find(|l| l.header.index == index)
            .and_then(|l| {
                l.attributes.iter().find_map(|a| match a {
                    LinkAttribute::IfName(n) => Some(n.clone()),
                    _ => None,
                })
            })
            .ok_or_else(|| Error::General(format!("interface name not found for index {index}")))
    }
}

#[async_trait]
impl RouteOps for NetlinkRouteOps {
    async fn wan_default_route(&self, exclude_iface: &str) -> Result<Option<WanRoute>, Error> {
        let exclude_idx = self.resolve_ifindex(exclude_iface).await.ok();
        let defaults = self.main_default_routes().await?;
        let is_wan = |route: &&RouteMessage| {
            let oif = out_interface(route);
            oif.is_some() && oif != exclude_idx
        };
        let best = defaults.iter().filter(is_wan).min_by_key(|route| metric(route));
        let Some(route) = best else {
            return Ok(None);
        };
        let oif = out_interface(route).ok_or(Error::NoInterface)?;
        let device = self.resolve_ifname(oif).await?;
        Ok(Some(wan_route(route, device)))
    }

    async fn default_route_via(&self, device: &str) -> Result<Option<WanRoute>, Error> {
        // If the interface is gone entirely, treat that as no route.
        let device_idx = match self.resolve_ifindex(device).await {
            Ok(idx) => idx,
            Err(_) => return Ok(None),
        };
        let defaults = self.main_default_routes().await?;
        let best = defaults
            .iter()
            .filter(|route| out_interface(route) == Some(device_idx))
            .min_by_key(|route| metric(route));
        Ok(best.map(|route| wan_route(route, device.to_owned())))
    }

    async fn route_add(&self, dest: &str, gateway: Option<&str>, device: &str) -> Result<(), Error> {
        let (addr, prefix_len) = Self::parse_dest(dest)?;
        let if_index = self.resolve_ifindex(device).await?;

        let mut builder = rtnetlink::RouteMessageBuilder::<Ipv4Addr>::default()
            .destination_prefix(addr, prefix_len)
            .output_interface(if_index);

        if let Some(gw_str) = gateway {
            let gw = Ipv4Addr::from_str(gw_str).map_err(|e| Error::General(format!("invalid gateway address: {e}")))?;
            builder = builder.gateway(gw);
        }

        self.handle.route().add(builder.build()).execute().await?;
        Ok(())
    }

    async fn route_del(&self, dest: &str, device: &str) -> Result<(), Error> {
        let (addr, prefix_len) = Self::parse_dest(dest)?;
        let if_index = self.resolve_ifindex(device).await?;

        let msg = rtnetlink::RouteMessageBuilder::<Ipv4Addr>::default()
            .destination_prefix(addr, prefix_len)
            .output_interface(if_index)
            .build();

        self.handle.route().del(msg).execute().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── parse_dest ───────────────────────────────────────────────────────────

    #[test]
    fn parse_dest_cidr_notation() {
        let (addr, prefix) = NetlinkRouteOps::parse_dest("10.0.0.0/8").unwrap();
        assert_eq!(addr, Ipv4Addr::new(10, 0, 0, 0));
        assert_eq!(prefix, 8);
    }

    #[test]
    fn parse_dest_host_address_defaults_to_slash32() {
        let (addr, prefix) = NetlinkRouteOps::parse_dest("1.2.3.4").unwrap();
        assert_eq!(addr, Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(prefix, 32);
    }

    #[test]
    fn parse_dest_rejects_invalid_address() {
        assert!(NetlinkRouteOps::parse_dest("not-an-ip").is_err());
        assert!(NetlinkRouteOps::parse_dest("1.2.3.4/256").is_err()); // 256 overflows u8
    }

    /// The device `ip route get` picks for `dest`, optionally as marked worker traffic.
    fn route_device(dest: &str, mark: Option<u32>) -> String {
        let mut args = vec!["-4".to_string(), "route".into(), "get".into(), dest.into()];
        if let Some(mark) = mark {
            args.extend(["mark".into(), format!("{mark:#x}")]);
        }
        let output = std::process::Command::new("ip")
            .args(&args)
            .output()
            .expect("ip route get");
        let text = String::from_utf8_lossy(&output.stdout).to_string();
        let tokens: Vec<&str> = text.split_whitespace().collect();
        tokens
            .windows(2)
            .find(|pair| pair[0] == "dev")
            .map(|pair| pair[1].to_string())
            .unwrap_or_default()
    }

    /// A WAN link and a tunnel that takes over `main` with split routes, as during a connection.
    fn wan_and_tunnel_links() {
        let steps: [&[&str]; 8] = [
            &["link", "add", "gvpnwan0", "type", "dummy"],
            &["link", "set", "gvpnwan0", "up"],
            &["addr", "add", "192.0.2.2/24", "dev", "gvpnwan0"],
            &["link", "add", "gvpntun0", "type", "dummy"],
            &["link", "set", "gvpntun0", "up"],
            &["addr", "add", "10.128.0.5/32", "dev", "gvpntun0"],
            &["route", "add", "0.0.0.0/1", "dev", "gvpntun0"],
            &["route", "add", "128.0.0.0/1", "dev", "gvpntun0"],
        ];
        for args in steps {
            let status = std::process::Command::new("ip").args(args).status().expect("ip");
            assert!(status.success(), "ip {args:?}");
        }
    }

    // Needs CAP_NET_ADMIN: unshare -rn <test binary> --ignored --test-threads=1 netns_
    #[tokio::test]
    #[ignore]
    async fn netns_marked_worker_traffic_takes_the_wan_and_reaches_the_tunnel_subnet() {
        wan_and_tunnel_links();
        let (connection, handle, _) = rtnetlink::new_connection().expect("netlink");
        tokio::spawn(connection);
        let ops = NetlinkRouteOps::new(handle);

        ops.add_worker_rule().await.expect("worker rule");
        ops.worker_route_add("0.0.0.0/0", Some("192.0.2.1"), "gvpnwan0")
            .await
            .expect("worker default");
        ops.worker_route_add("10.128.0.0/9", None, "gvpntun0")
            .await
            .expect("worker tunnel subnet");
        let marked_public = route_device("198.51.100.7", Some(WORKER_MARK));
        let unmarked_public = route_device("198.51.100.7", None);
        let marked_gateway = route_device("10.128.0.1", Some(WORKER_MARK));

        ops.remove_worker_routing().await.expect("remove worker routing");
        let marked_after_removal = route_device("198.51.100.7", Some(WORKER_MARK));

        assert_eq!(marked_public, "gvpnwan0");
        assert_eq!(unmarked_public, "gvpntun0");
        assert_eq!(marked_gateway, "gvpntun0");
        assert_eq!(marked_after_removal, "gvpntun0");
    }

    // Needs CAP_NET_ADMIN: unshare -rn <test binary> --ignored --test-threads=1 netns_
    #[tokio::test]
    #[ignore]
    async fn netns_the_wan_is_the_main_default_past_the_tunnel_and_narrower_routes() {
        let steps: [&[&str]; 12] = [
            &["link", "add", "gvpnwan2", "type", "dummy"],
            &["link", "set", "gvpnwan2", "up"],
            &["addr", "add", "192.0.2.2/24", "dev", "gvpnwan2"],
            &[
                "route",
                "add",
                "default",
                "via",
                "192.0.2.1",
                "dev",
                "gvpnwan2",
                "metric",
                "100",
            ],
            &["link", "add", "gvpntun2", "type", "dummy"],
            &["link", "set", "gvpntun2", "up"],
            &["route", "add", "default", "dev", "gvpntun2", "metric", "50"],
            &["link", "add", "gvpnlan2", "type", "dummy"],
            &["link", "set", "gvpnlan2", "up"],
            &["addr", "add", "198.51.100.2/24", "dev", "gvpnlan2"],
            &[
                "route",
                "add",
                "203.0.113.0/24",
                "via",
                "198.51.100.1",
                "dev",
                "gvpnlan2",
            ],
            &[
                "route",
                "add",
                "203.0.113.9/32",
                "via",
                "198.51.100.1",
                "dev",
                "gvpnlan2",
            ],
        ];
        for args in steps {
            let status = std::process::Command::new("ip").args(args).status().expect("ip");
            assert!(status.success(), "ip {args:?}");
        }
        let (connection, handle, _) = rtnetlink::new_connection().expect("netlink");
        tokio::spawn(connection);
        let ops = NetlinkRouteOps::new(handle);

        let wan = ops.wan_default_route("gvpntun2").await.expect("lookup");
        let via_lan = ops.default_route_via("gvpnlan2").await.expect("lookup");

        let wan = wan.expect("a WAN default");
        assert_eq!(wan.device, "gvpnwan2");
        assert_eq!(wan.gateway.as_deref(), Some("192.0.2.1"));
        assert_eq!(via_lan, None);
    }

    // After a crash an entry can vanish between the dump and its delete; removal must still clear the rest.
    // Needs CAP_NET_ADMIN: unshare -rn <test binary> --ignored --test-threads=1 netns_
    #[tokio::test]
    #[ignore]
    async fn netns_worker_routing_removal_skips_entries_already_gone() {
        let steps: [&[&str]; 3] = [
            &["link", "add", "gvpnwan1", "type", "dummy"],
            &["link", "set", "gvpnwan1", "up"],
            &["addr", "add", "203.0.113.2/24", "dev", "gvpnwan1"],
        ];
        for args in steps {
            let status = std::process::Command::new("ip").args(args).status().expect("ip");
            assert!(status.success(), "ip {args:?}");
        }
        let (connection, handle, _) = rtnetlink::new_connection().expect("netlink");
        tokio::spawn(connection);
        let ops = NetlinkRouteOps::new(handle);
        ops.add_worker_rule().await.expect("worker rule");
        ops.worker_route_add("0.0.0.0/0", Some("203.0.113.1"), "gvpnwan1")
            .await
            .expect("worker default");
        ops.worker_route_add("198.51.100.7/32", None, "gvpnwan1")
            .await
            .expect("worker host route");

        // Both dump the same entries, so the second deletes ones the first already removed.
        let (first, second) = tokio::join!(ops.remove_worker_routing(), ops.remove_worker_routing());

        first.expect("first removal");
        second.expect("second removal");
        let table = std::process::Command::new("ip")
            .args(["-4", "route", "show", "table", &WORKER_MARK.to_string()])
            .output()
            .expect("ip route show");
        assert_eq!(String::from_utf8_lossy(&table.stdout), "");
    }
}
