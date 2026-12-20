# Worker egress identity (C2)

Implementation checklist for GNO-972. The design and its measurements are in
[killswitch-policy.md](killswitch-policy.md), sections "Worker egress identity", "Rule order" and
"Delivery". Code links are pinned to
[`9c5464d1`](https://github.com/gnosis/gnosis_vpn-client/tree/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8).

The worker passes the killswitch because of who sends, never because of where it sends. Every
other process stays held to the policy, whatever address it targets.

## What goes away

| Item                 | Linux                       | macOS                      |
| -------------------- | --------------------------- | -------------------------- |
| Peer IP allow rules  | [nft sets][nft-set]         | [pf pass per IP][pf-ip]    |
| Peer `/32` routes    | [setup][lx-p1], [add][lx-a] | stay until CORE-1581       |
| Blokli in allow list | [lockdown handler][ks-req]  | same                       |
| Peer and Blokli pins | [spawn pins][pins]          | [spawn pins][pins]         |
| Allow list plumbing  | [`allowed_ips`][actor-ips]  | [`allowed_ips`][actor-ips] |

- `KillswitchLockdown` carries only the tunnel access. `SetupTunnel` keeps `peer_ips` on macOS
  only, for the interim routes and for the pf state flush keep list
  ([`flush_states`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-lib/src/killswitch/macos.rs#L187-L206)).
- `UpdatePeerIps` stays on both: root counts HOPR traffic by peer address.
- The RFC1918 bypass routes are LAN policy, not worker egress, and stay.

## Linux

Section "Linux: BPF socket mark + fwmark routing".

- [x] **Worker cgroup.** Root derives `<service cgroup>/worker` from `/proc/self/cgroup` (the
      single `0::` line). Root refuses to start on a cgroup v1 or hybrid hierarchy, or when it runs
      in the root cgroup. No fallback path.
- [x] **Mark program.** Root loads a `cgroup/sock_create` program that sets `sk->mark = 0x6776` and
      attaches it to the worker cgroup. Reattached on every start: a restart makes a new cgroup.
- [x] **Spawn.** Root moves the spawned worker into the worker cgroup by writing its pid to
      `cgroup.procs`, before it sends `StartupParams`. The worker opens no IP socket before
      `StartupParams`. A worker left in the service cgroup is unmarked and fails closed. No
      `pre_exec`.
- [x] **nft.** Output: right after loopback, `meta mark 0x6776` sets `ct mark` and accepts. Input:
      right after loopback, `ct mark 0x6776` accepts. No `allowed_v4` / `allowed_v6` sets, in
      every state (Blocked, Connecting, Connected).
- [x] **Routing.** `ip rule fwmark 0x6776 lookup 0x6776 pref 0x6776`. Table `0x6776` holds the WAN
      default and the tunnel subnet via the TUN (the worker pings the exit gateway through the
      tunnel it carries), rebuilt with the tunnel. The rule and table are in place before the tunnel split
      routes
      ([phase 1](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/routing/linux.rs#L249-L258)
      replaced). Teardown and the startup sweep remove both.
- [x] **Hardening.** The worker sets `PR_SET_DUMPABLE 0` first thing in `main`.

## macOS

Sections "macOS: worker gid" and "macOS routing: interim, then CORE-1581".

- [x] **Worker gid source.** `GNOSISVPN_WORKER_GID` / `--worker-gid`, required: root does not start
      without it.
- [x] **Gid unclaimed.** At every start root refuses to run when a group record with members, or a
      user record with that primary gid, claims the worker gid.
- [x] **Spawn.** Root spawns the worker with uid = owner uid, gid = worker gid
      ([spawn](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/main.rs#L1571-L1586)).
- [x] **Worker settles its ids** before the runtime starts: real, effective and saved gid set to
      its gid, then verified: egid equals gid, `getgroups` holds nothing but gid, `setegid(0)` and
      `seteuid(0)` fail. Otherwise exit 77 (`EX_NOPERM`).
- [x] **pf.** Right after loopback: `pass out quick group <gid> keep state`. No pass rule names a
      peer or Blokli address.
- [x] **Routing, interim.** Peer, Blokli and WAN DNS server `/32` routes stay
      ([setup](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/routing/macos.rs#L198-L208),
      [add](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/routing/macos.rs#L332-L344)).
      `IP_BOUND_IF` with an en-scoped default route follows CORE-1581 and is out of scope; C4 needs
      the same scoped route.

## Both

- [x] Identity rules are part of every policy root builds, Blocked included, and are installed
      before the worker spawns and before the tunnel routes.
- [x] The worker resolves Blokli and the peers' `/dns4` names in-process (hickory) with the WAN
      link's servers; system resolvers never carry the worker's mark or gid. Root reads them before
      each spawn, each connect and each WAN change: Linux `resolvectl dns <wan>`, then the global
      servers, then `resolv.conf` (our backup first); macOS the scoped `scutil --dns` resolver of
      the WAN interface. Loopback stubs and the tunnel subnet are dropped. Root sends them in
      `SpawnParams` and as `RootToWorker::WanDns`.
- [x] The worker learns whether it spawned armed from `SpawnParams`, not from a pin, so payment
      traffic stays gated.
- [x] The early-boot block is Linux only: macOS has no early-boot unit.

## Tests

| Spec item          | Crate, module          | Tests                                                 |
| ------------------ | ---------------------- | ----------------------------------------------------- |
| nft: no IP set     | lib `killswitch`       | `policy_batch_carries_no_ip_set`                      |
| nft: mark passes   | lib `killswitch`       | `netns_*` (ignored, run under `unshare -rn`)          |
| fwmark table       | root `route_ops_linux` | `netns_*` (ignored, run under `unshare -rn`)          |
| pf: group pass     | lib `killswitch`       | `worker_egress_passes_by_group_right_after_loopback`  |
| Worker cgroup      | lib `worker_identity`  | `worker_cgroup_*`                                     |
| Gid unclaimed      | lib `worker_identity`  | `gid_*`                                               |
| Spawn ids          | lib `worker_identity`  | `spawn_ids_use_the_worker_gid`                        |
| Gid source         | root `cli`             | `rejects_cli_without_a_worker_gid`                    |
| Worker settles ids | lib `worker_identity`  | `settled_ids_*`, `*_is_refused`                       |
| Hardening          | lib `worker_identity`  | `denying_process_access_makes_the_process_undumpable` |
| WAN resolver       | lib `wan_resolver`     | all                                                   |
| WAN DNS read       | root `wan_dns`         | all                                                   |
| Armed spawn        | lib `worker_params`    | `the_armed_flag_and_wan_dns_survive_*`                |

Left for a VM round: the BPF attach under systemd with `Delegate=yes`, a real worker's marked
sockets through table `0x6776`, and the rule order in a live nft table; on macOS the pf group pass
with a real worker, the id settle under launchd and `dscl` on a managed Mac.

## Installer follow-ups

- Linux unit: `Delegate=yes`; `CAP_BPF` in `CapabilityBoundingSet` and `AmbientCapabilities`
  (load and attach also use the existing `CAP_NET_ADMIN`); `LimitMEMLOCK=infinity` for kernels
  before 5.11, which charge BPF maps and programs to memlock.
- macOS: postinstall picks a worker gid with no group record and no user using it as primary gid,
  keeps it across upgrades, and writes it to the launchd plist as `GNOSISVPN_WORKER_GID`. No
  `dscl` writes, nothing to remove on uninstall.
- Client system-test configs mirror the macOS gid variable.

[nft-set]: https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-lib/src/killswitch/linux.rs#L407-L465
[pf-ip]: https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-lib/src/killswitch/macos.rs#L409-L426
[lx-p1]: https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/routing/linux.rs#L249-L258
[lx-a]: https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/routing/linux.rs#L373-L396
[ks-req]: https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/main.rs#L1279-L1294
[pins]: https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/main.rs#L1618-L1629
[actor-ips]: https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/routing_actor.rs#L106-L115
