# Worker egress identity

The worker passes the killswitch because of who sends, never because of where it sends. Every other
process stays held to the [killswitch policy](killswitch-policy.md), whatever address it targets.
No firewall rule names a peer, Blokli or DNS server address.

| Layer    | Linux                         | macOS                                      |
| -------- | ----------------------------- | ------------------------------------------ |
| Identity | socket mark `0x6776`          | worker gid                                 |
| Firewall | nft accepts the mark          | pf `pass out quick group <gid> keep state` |
| Routing  | fwmark rule to table `0x6776` | `/32` routes to the worker's remotes       |
| DNS      | in-process resolver           | in-process resolver                        |

The identity rules are part of every policy root builds, Blocked included, right after loopback.
They are in place before the worker spawns and before the tunnel routes, so no worker flow starts on
the wrong path.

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
- **Routing.** pf passes by gid, but routing still goes by address: root adds `/32` WAN routes for
  the worker's remotes (peers, Blokli, the WAN DNS servers) when the tunnel comes up and for each
  new peer. Other apps cannot reach those addresses while connected: their packets take the WAN
  route and pf drops them. That includes a public resolver the WAN hands out, such as `1.1.1.1`: an
  app that queries it directly gets no answer while connected.

## Worker DNS

System resolvers (systemd-resolved, mDNSResponder) send from their own identity, so their queries
never carry the worker's mark or gid. The worker resolves Blokli and the peers' `/dns4` names with
an in-process resolver and the WAN link's servers.

Root reads the WAN servers before each spawn and each connect, and after each settled network change
while a worker runs or the killswitch holds, including the network coming up after root. It sends
them in `SpawnParams`, and as `RootToWorker::WanDns` only when they differ from the last ones sent:

| OS    | Source, first match wins                                                                |
| ----- | --------------------------------------------------------------------------------------- |
| Linux | `resolvectl dns <wan>`, then the global servers, then the host's original `resolv.conf` |
| macOS | the scoped `scutil --dns` resolvers of the WAN interface                                |

Loopback stubs and the tunnel subnet are dropped: a stub forwards outside the worker's identity, and
the tunnel subnet is the exit's. An empty read keeps the servers the worker has. The host's original
`resolv.conf` is the backup root or Tailscale keeps while either owns the file, else the file itself.

The worker learns from `SpawnParams` whether it spawned with the killswitch armed, so payment traffic
stays gated.

## Installer requirements

- **Linux unit:** `Delegate=yes`; `CAP_BPF` in `CapabilityBoundingSet` and `AmbientCapabilities`
  next to `CAP_NET_ADMIN`; `LimitMEMLOCK=infinity` for kernels before 5.11, which charge BPF maps and
  programs to memlock.
- **macOS:** postinstall picks a worker gid with no group record and no user using it as primary
  gid, keeps it across upgrades, and writes it to the launchd plist as `GNOSISVPN_WORKER_GID`. No
  `dscl` writes, nothing to remove on uninstall.
