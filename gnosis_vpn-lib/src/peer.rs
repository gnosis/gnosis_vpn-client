use serde::{Deserialize, Serialize};

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use crate::connection::destination::Address;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Peer {
    pub address: Address,
    pub ipv4_addrs: Vec<Ipv4Addr>,
    /// Announced as `/dns4/` or `/dns/`; core resolves them for geo and the traffic view.
    pub hosts: BTreeSet<String>,
}

impl Peer {
    pub fn new(address: Address, ipv4_addrs: Vec<Ipv4Addr>, hosts: BTreeSet<String>) -> Self {
        Self {
            address,
            ipv4_addrs,
            hosts,
        }
    }
}
