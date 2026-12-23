# Worker egress identity

The worker passes the killswitch and leaves the tunnel because of who sends, never because of where
it sends. Every other process stays held to the [killswitch policy](killswitch-policy.md), whatever
address it targets. No firewall rule or route names a peer, Blokli or DNS server address.

| Layer    | Linux                         | macOS                                                  |
| -------- | ----------------------------- | ------------------------------------------------------ |
| Identity | socket mark `0x6776`          | worker gid                                             |
| Firewall | nft accepts the mark          | pf `pass out quick group <gid> keep state`             |
| Routing  | fwmark rule to table `0x6776` | sockets bound to the WAN interface, scoped WAN default |
| DNS      | in-process resolver           | in-process resolver, edgli's resolver for peer `/dns*` |

The identity rules are part of every policy root builds, Blocked included, right after loopback.
They are in place before the worker spawns and before the tunnel routes, so no worker flow starts on
the wrong path.

The CoW orderbook client is the one worker socket bound to the tunnel while connected
(`SO_BINDTODEVICE` / `IP_BOUND_IF`), since api.cow.fi is a third party; outside that it keeps the
WAN binding below. The refuel's Blokli calls stay on the WAN.

## Linux: BPF socket mark and fwmark routing

- **Worker cgroup.** Root derives `<service cgroup>/worker` from the single `0::` line of
  `/proc/self/cgroup`. Root refuses to start on a cgroup v1 or hybrid hierarchy, or in the root
  cgroup.
- **Mark program.** At every start root loads a `cgroup/sock_create` BPF program that sets
  `sk->mark = 0x6776` and attaches it to the worker cgroup. A service restart creates a new cgroup,
  so attaching once is not enough.
- **Spawn.** Root writes the worker's pid to the worker cgroup's `cgroup.procs` before it sends the
  startup params; the worker opens no IP socket before them. A worker left in the service cgroup is
  unmarked and fails closed. Root itself stays outside the worker cgroup.
- **nft.** Output: `meta mark 0x6776` sets `ct mark` and accepts. Input: `ct mark 0x6776` accepts.
- **Routing.** `ip rule fwmark 0x6776 lookup 0x6776 pref 0x6776`. Table `0x6776` holds the WAN
  default and the tunnel subnet via the tunnel device (the worker pings the exit gateway through the
  tunnel it carries). It is rebuilt with the tunnel; teardown and the startup sweep remove the rule
  and the table.
- **Hardening.** The worker sets `PR_SET_DUMPABLE 0` first thing, so no other process of the same
  user can read its memory or take its sockets.
- The mark covers every socket regardless of library, so no per-client hook is needed.

The worker table holds IPv4 routes only.

## macOS: worker gid

pf `user` and `group` match the socket's effective ids only, so the worker gid must be one no other
process can take as its effective gid.

- **Source.** `GNOSISVPN_WORKER_GID` / `--worker-gid`, required: root does not start without it.
- **Unclaimed.** At every start root refuses to run when, on any directory node of the search path,
  a group record with members or a user record with that primary gid claims the worker gid: a member
  could take it as effective gid.
- **Spawn.** Root spawns the worker with uid = owner uid and gid = worker gid.
- **Settled ids.** Before its runtime starts, the worker sets real, effective and saved gid to its
  gid and verifies: egid equals gid, `getgroups` holds nothing else, `setegid(0)` and `seteuid(0)`
  fail. Otherwise it exits 77 (`identity_rejected`).
- **pf.** `pass out quick group <gid> keep state`, no destination list.
- **pf states.** States carry no gid, only the anchor whose rule admitted them. The worker's pass
  rule therefore sits in its own anchor, `gnosis_vpn_ks_worker`, added ahead of `gnosis_vpn_ks`.
  When the tunnel closes, root clears only the main anchor's states, so flows the open tunnel
  admitted end and the worker's survive. The first arm flushes every non-loopback state. The main
  anchor repeats the worker rule, so the worker still passes behind a main anchor an older root
  kept.
- **Routing.** The tunnel's `/1` routes take the routing table over, so every worker socket is bound
  to the WAN interface (`IP_BOUND_IF`): edgli binds the node's sockets through
  `EdgliOptions.network_egress`, the Blokli client and, outside a connection, the CoW client through
  their `interface` settings, and the worker binds its own DNS sockets. A bound socket routes only
  by a default scoped to its interface, so root adds `route add -ifscope <wan> default <gateway>`
  before the tunnel routes, unless the system already holds one, records it for the startup sweep
  and removes it on teardown. Other apps keep the tunnel for every address, including a resolver the
  WAN hands out.
- **WAN change.** edgli binds its sockets once, so a new WAN interface makes the worker exit and root
  respawn it on the new one. New WAN servers alone apply in place (`set_egress_nameservers`).

## Worker DNS

System resolvers (systemd-resolved, mDNSResponder) send from their own identity, so their queries
never carry the worker's mark or gid. The worker resolves Blokli with an in-process resolver and the
WAN link's servers. edgli resolves the peers' `/dns*` addresses with the same servers
(`network_egress`), through sockets bound to the WAN on macOS. Destination geo and the traffic view
reuse edgli's answers (`announced_peer_ips`) instead of resolving the peer hostnames again. On
Linux `network_egress` carries the servers only: the mark already routes the node, and binding would
add `SO_BINDTODEVICE` for nothing. A worker that spawned without servers exits once they arrive, so
root respawns it with them.

Root reads the WAN link, its interface and servers, before each spawn and each connect, and after
each settled network change while a worker runs or the killswitch holds, including the network
coming up after root. The interface is the default route's that is not the tunnel; on macOS the
unscoped default, which the tunnel's `/1` routes leave in place. Root sends the link in
`SpawnParams`, and as `RootToWorker::Wan` only when it differs from the last one sent:

| OS    | Source, first match wins                                                                |
| ----- | --------------------------------------------------------------------------------------- |
| Linux | `resolvectl dns <wan>`, then the global servers, then the host's original `resolv.conf` |
| macOS | the scoped `scutil --dns` resolvers of the WAN interface                                |

Loopback stubs and the tunnel subnet are dropped: a stub forwards outside the worker's identity, and
the tunnel subnet is the exit's. A read without servers keeps the link the worker has. The host's
original `resolv.conf` is the backup root or Tailscale keeps while either owns the file, else the
file itself.

The worker learns from `SpawnParams` whether it spawned with the killswitch armed, so payment traffic
stays gated.

## Installer requirements

- **Linux unit:** `Delegate=yes`; `CAP_BPF` in `CapabilityBoundingSet` and `AmbientCapabilities`
  next to `CAP_NET_ADMIN`; `LimitMEMLOCK=infinity` for kernels before 5.11, which charge BPF maps and
  programs to memlock.
- **macOS:** postinstall picks a worker gid with no group record and no user using it as primary
  gid, keeps it across upgrades, and writes it to the launchd plist as `GNOSISVPN_WORKER_GID`. No
  `dscl` writes, nothing to remove on uninstall.
