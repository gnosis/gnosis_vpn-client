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

- `KillswitchLockdown` keeps `peer_ips` and `blokli_ip` on macOS only, for the interim routes and
  for the pf state flush keep list
  ([`flush_states`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-lib/src/killswitch/macos.rs#L187-L206)).
- The RFC1918 bypass routes are LAN policy, not worker egress, and stay.

## Linux

Section "Linux: BPF socket mark + fwmark routing".

- [ ] **Worker cgroup.** Root derives `<service cgroup>/worker` from `/proc/self/cgroup` (the
      single `0::` line). Root refuses to start on a cgroup v1 or hybrid hierarchy, or when it runs
      in the root cgroup. No fallback path.
- [ ] **Mark program.** Root loads a `cgroup/sock_create` program that sets `sk->mark = 0x6776` and
      attaches it to the worker cgroup. Reattached on every start: a restart makes a new cgroup.
- [ ] **Spawn.** Root moves the spawned worker into the worker cgroup by writing its pid to
      `cgroup.procs`, before it sends `StartupParams`. The worker opens no IP socket before
      `StartupParams`. A worker left in the service cgroup is unmarked and fails closed. No
      `pre_exec`.
- [ ] **nft.** Output: right after loopback, `meta mark 0x6776` sets `ct mark` and accepts. Input:
      right after loopback, `ct mark 0x6776` accepts. No `allowed_v4` / `allowed_v6` sets, in
      every state (Blocked, Connecting, Connected).
- [ ] **Routing.** `ip rule fwmark 0x6776 lookup 0x6776 pref 0x6776`. Table `0x6776` holds the WAN
      default, rebuilt with the tunnel. The rule and table are in place before the tunnel split
      routes
      ([phase 1](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/routing/linux.rs#L249-L258)
      replaced). Teardown and the startup sweep remove both.
- [ ] **Hardening.** The worker sets `PR_SET_DUMPABLE 0` first thing in `main`.

## macOS

Sections "macOS: worker gid" and "macOS routing: interim, then CORE-1581".

- [ ] **Worker gid source.** `GNOSISVPN_WORKER_GID` / `--worker-gid`, required: root does not start
      without it.
- [ ] **Gid unclaimed.** At every start root refuses to run when a group record with members, or a
      user record with that primary gid, claims the worker gid.
- [ ] **Spawn.** Root spawns the worker with uid = owner uid, gid = worker gid
      ([spawn](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/main.rs#L1571-L1586)).
- [ ] **Worker settles its ids** before the runtime starts: real, effective and saved gid set to
      its gid, then verified: egid equals gid, `getgroups` holds nothing but gid, `setegid(0)` and
      `seteuid(0)` fail. Otherwise exit 77 (`EX_NOPERM`).
- [ ] **pf.** Right after loopback: `pass out quick group <gid> keep state`. No pass rule names a
      peer or Blokli address.
- [ ] **Routing, interim.** Peer and Blokli `/32` routes stay
      ([setup](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/routing/macos.rs#L198-L208),
      [add](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/routing/macos.rs#L332-L344)).
      `IP_BOUND_IF` with an en-scoped default route follows CORE-1581 and is out of scope; C4 needs
      the same scoped route.

## Both

- [ ] Identity rules are part of every policy root builds, Blocked included, and are installed
      before the worker spawns and before the tunnel routes.
- [ ] The worker resolves names in-process with upstreams handed over by root; system resolvers
      never carry the worker's mark or gid.

## Tests

| Spec item          | Crate, module         | Tests                                                 |
| ------------------ | --------------------- | ----------------------------------------------------- |
| nft: no peer set   | lib `killswitch`      | `policy_batch_carries_no_peer_ip_set`                 |
| nft: mark passes   | lib `killswitch`      | `netns_*` (ignored, run under `unshare -rn`)          |
| pf: group pass     | lib `killswitch`      | `worker_egress_passes_by_group_right_after_loopback`  |
| pf: no peer pass   | lib `killswitch`      | `peer_ips_open_no_pass_rule`                          |
| Worker cgroup      | lib `worker_identity` | `worker_cgroup_*`                                     |
| Gid unclaimed      | lib `worker_identity` | `gid_*`                                               |
| Spawn ids          | lib `worker_identity` | `spawn_ids_use_the_worker_gid`                        |
| Gid source         | root `cli`            | `rejects_cli_without_a_worker_gid`                    |
| Worker settles ids | lib `worker_identity` | `settled_ids_*`, `*_is_refused`                       |
| Hardening          | lib `worker_identity` | `denying_process_access_makes_the_process_undumpable` |

Ordering (rules before spawn and before routes) and the fwmark table are covered by netns tests
with the implementation.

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
