use serde::{Deserialize, Serialize};

use std::net::Ipv4Addr;

use crate::connection::destination::Address;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Peer {
    pub address: Address,
    /// Public only: literal ones plus what edgli resolved the announced hostnames to.
    pub ipv4_addrs: Vec<Ipv4Addr>,
}

impl Peer {
    pub fn new(address: Address, ipv4_addrs: Vec<Ipv4Addr>) -> Self {
        Self { address, ipv4_addrs }
    }
}
