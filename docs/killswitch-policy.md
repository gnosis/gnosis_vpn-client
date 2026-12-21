# Killswitch policy

One firewall policy model for four features: a killswitch that survives crashes (C1), a worker
exemption by identity instead of by IP (C2), lockdown and LAN lockdown (C3), and Tailscale next to
the tunnel (C4). Root owns the policy and persists it. The worker only asks for tunnel steps. The
app renders `Status.killswitch`.

Status: C1 implemented on GNO-1444, C2 on GNO-972, C3 on GNO-672, C4 on GNO-1669. Code links are pinned to
[`9c5464d1`](https://github.com/gnosis/gnosis_vpn-client/tree/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8).

## Policy states

| Policy     | Firewall rules               | Entered when                           |
| ---------- | ---------------------------- | -------------------------------------- |
| Off        | table / anchor removed       | not secured, lockdown off              |
| Blocked    | `Closed` + worker identity   | secured without a worker, or lockdown  |
| Connecting | `Closed`, then `GatewayOnly` | worker's `KillswitchLockdown`          |
| Connected  | `Open`                       | worker's `KillswitchLockdown { Open }` |

- The rules keep today's
  [`TunnelAccess`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-lib/src/killswitch/mod.rs#L9-L20).
  Blocked and Connecting emit the same `Closed` rules. The new root-side `Policy` enum exists for
  `Status` and for deciding who may change state.
- The model follows Mullvad's `Blocked` / `Connecting` / `Connected` firewall policies. Mullvad's
  `Disconnecting` has no equivalent: our teardown runs before the lift
  ([`handle_disconnect_cmd`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/main.rs#L1780-L1790)).
- "Secured" means a connect was accepted and no Disconnect followed. It is the persisted fact that
  keeps the block across restarts.

```mermaid
stateDiagram-v2
    Off --> Connecting: connect accepted
    Connecting --> Connected: worker asks Open
    Connected --> Connecting: reconnect
    Connecting --> Blocked: worker exits
    Connected --> Blocked: worker exits
    Blocked --> Connecting: respawned worker asks Closed
    Connected --> Off: Disconnect, lockdown off
    Connected --> Blocked: Disconnect, lockdown on
    Off --> Blocked: lockdown on
    Blocked --> Off: lockdown off, not secured
```

| Transition             | Trigger                                                            | Who                       |
| ---------------------- | ------------------------------------------------------------------ | ------------------------- |
| Off → Connecting       | connect accepted, then `KillswitchLockdown`                        | worker asks, root applies |
| Connecting ↔ Connected | `GatewayOnly` / `Open`; a reconnect steps back                     | worker asks, root applies |
| any → Blocked          | root start while secured or in lockdown; worker exit while secured | root alone                |
| Blocked → Connecting   | the respawned worker's `KillswitchLockdown`                        | worker asks, root applies |
| any → Off              | a lifting event (see lift matrix), lockdown off                    | root alone                |

- A refused or failed reconnect stays Blocked and shows in `Status`. Only Disconnect leaves it: the
  client never disconnects on its own.

## Persisted root state

| OS    | Path                                 | Owner, mode                            |
| ----- | ------------------------------------ | -------------------------------------- |
| Linux | `/var/lib/gnosisvpn/killswitch.json` | root, 0600; `StateDirectory=gnosisvpn` |
| macOS | `/var/db/gnosisvpn/killswitch.json`  | root:wheel, 0600; dir 0700             |

```rust
struct PersistedKillswitch {
    /// Some from an accepted connect until a lifting event.
    secured: Option<Secured>,
    settings: KillswitchSettings,
}
struct Secured {
    owner_uid: u32,
    target: DestinationId,
    /// A target only exists in the mode its worker runs.
    mode: Mode,
}
struct KillswitchSettings { lockdown: bool, lan_lockdown: bool, allow_tailnet: bool }
```

- **Written** on an accepted connect, every lift and every settings change. A mode switch keeps the
  last accepted target until the next connect or Disconnect.
  Temp file in the same dir, `fsync`, `rename`, `fsync` the dir: it must survive power loss.
- **`secured` cleared** by Disconnect, a user stop and uninstall. Settings stay.
- **File deleted** only by a purge uninstall.
- **Trust:** root ignores the file unless it is root-owned, 0600, in a root-owned dir.
- **Unreadable or untrusted file:** Blocked, no worker, `Status` names the reason. Disconnect lifts
  and rewrites it; any other stop but uninstall keeps the block. A settings change is refused
  until then: rewriting the file would end the block at the next start.
- `mode` is new state: today it is not persisted
  ([`main.rs#L81-L82`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/main.rs#L81-L82)).
- **Settings source:** `lockdown`, `lan_lockdown` and `allow_tailnet` live only in this file and
  change only over IPC. `connection.lan_lockdown`
  ([`config/v7.rs#L62`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-lib/src/config/v7.rs#L62))
  leaves `config.toml` through a `gnosis_vpn-migrate` row that carries its value over.

### Teardown state stays separate

The teardown record
([`sweep.rs#L64-L66`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/routing/sweep.rs#L64-L66))
lists kernel side effects (bypass routes, blackholes, DNS, pf enablement) that die at reboot, so it
stays on tmpfs.

- Linux: `gnosisvpn.service` sets `RuntimeDirectoryPreserve=yes`, so the record lives until reboot,
  the lifetime of what it records, and is still there for the next root after a crash.
- macOS: teardown restores the main pf ruleset as found, including other software's anchors.

## Lift matrix

**Keep:** rules stay, `secured` stays, the next root reconnects to the persisted target.
**Lift:** Disconnect semantics: teardown, `secured` cleared, then Off, or Blocked when lockdown is on.

| Event            | Lockdown off | Lockdown on    | Linux: how root tells              | macOS: how root tells                |
| ---------------- | ------------ | -------------- | ---------------------------------- | ------------------------------------ |
| Disconnect       | lift → Off   | lift → Blocked | IPC                                | IPC                                  |
| User stop        | lift → Off   | lift → Blocked | SIGTERM, system running, no marker | SIGTERM, `willshutdown=0`, no marker |
| Uninstall        | lift → Off   | lift → Off     | SIGTERM + uninstall marker         | SIGTERM + uninstall marker           |
| Root crash       | keep         | keep           | no handler runs                    | no handler runs                      |
| Worker crash     | keep         | keep           | worker exit status                 | worker exit status                   |
| Service restart  | keep         | keep           | SIGUSR1 (`RestartKillSignal`)      | no product path                      |
| Upgrade          | keep         | keep           | SIGTERM + upgrade marker           | SIGTERM + upgrade marker             |
| Reboot, poweroff | keep         | keep           | SIGTERM, system stopping           | SIGTERM, `willshutdown=1`            |

Root classifies at SIGTERM, before any teardown. A failed lookup means keep: lifting needs positive
evidence. The uninstall marker wins over every other input, the upgrade marker over the system state.

- **User stop under lockdown** clears `secured` and stays Blocked. The next start does not
  reconnect; only switching lockdown off or uninstall reaches Off.

### Linux

- **Reboot vs stop:** `SystemState` (`systemctl is-system-running`) reads `stopping` during reboot
  and poweroff, `running` on a user stop. Measured with systemd 257.
- **Restart:** `gnosisvpn.service` sets `RestartKillSignal=SIGUSR1`. Root treats SIGUSR1 as a
  keep-shutdown, like Mullvad. The signal goes to the whole cgroup, so the worker ignores SIGUSR1
  first thing; today it handles only INT, TERM and HUP
  ([`signal_swallower`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-worker/src/main.rs#L65)).
- **Upgrade:** packages upgrade with `stop` + `start`, never `restart`, so signal and system state
  alone cannot tell it from a user stop. The installer marker does.

### macOS

- **Reboot vs stop:** `sysctlbyname("kern.willshutdown")` in the SIGTERM handler reads 1 on
  `shutdown -r` and on an Apple-menu restart, 0 on `launchctl bootout`, `kickstart -k` and `kill`.
- `kickstart -k` therefore reads as a user stop and lifts. No product path restarts the service.

### Installer markers

| Item         | Upgrade marker                                  | Uninstall marker                             |
| ------------ | ----------------------------------------------- | -------------------------------------------- |
| File         | `upgrade-pending`                               | `uninstall-pending`                          |
| Dir          | `/var/lib/gnosisvpn`, macOS `/var/db/gnosisvpn` | same                                         |
| Linux writer | deb prerm `upgrade`; rpm `%pre`                 | deb prerm `remove`; rpm `%preun` when `$1=0` |
| macOS writer | pkg `preinstall`                                | `uninstall.sh`                               |
| When         | before the package stops the service            | before the uninstaller stops the service     |
| Content      | installer version, one line                     | same                                         |
| Reader       | root's SIGTERM handler                          | same                                         |
| Consumer     | root deletes it at every start                  | same                                         |

- Upgrade marker present: keep. Uninstall marker present: lift to Off, lockdown or not, and clear
  `secured`; settings stay unless the uninstall purges.
- Deleting at start means a stale marker never turns a later stop into a keep or a reboot into a
  lift.
- Mullvad's installers send an IPC `prepare-restart` instead. A file works whether or not root is
  up and needs no IPC client in the package scripts.

## Startup

Replaces the unconditional reset in
[`startup_sweep`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/routing/sweep.rs#L91-L103)
(called at
[`main.rs#L520`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/main.rs#L520)).

1. Take the daemon lock, consume both installer markers, read `killswitch.json`.
2. Secured or lockdown: apply Blocked at once, worker identity included. Otherwise reset leftovers
   as today.
3. Sweep routing leftovers as today (bypass routes, blackholes, DNS). They belong to a dead tunnel;
   the reconnect rebuilds them through the one setup path.
4. Read the config, open the socket, start the actors.
5. Secured: restore owner, killswitch holder, mode and target, then spawn the worker through
   [`setup_worker`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/main.rs#L1531).
   The worker reconnects to the replayed target.

The worker dies with root on both OSes (systemd kills the cgroup; on macOS the worker exits on
control-socket EOF), so step 5 runs after every root crash.

- **Worker exit while secured:** decided by the worker's exit code, never by a message from it.
  - A sysexits code a respawn cannot fix (64 usage, 73 locked home or identity dir, 77 identity check,
    78 config): stay Blocked with owner and target, show `WorkerFailed` in `Status`, no retry. A
    failed spawn counts the same. Root answers `StartClient` with the stored cause as a sentence
    (`SpawnFailed`) instead of respawning; only Disconnect or a new Connect clears it.
  - `WorkerFailed` carries a typed `cause`, so user interfaces show a plain message without parsing
    text: 73 is `data_unavailable`, 77 `identity_rejected`, 64 and 78 `invalid_config` (with the
    exit code), a failed spawn `start_failed`, any other permanent code `other` (with the exit code).
    The detailed error goes to root's log.
  - Any other code or a signal: Blocked, then respawn after a backon backoff (1 s doubling to 30 s,
    no limit). Reaching `Connected` resets it.
  - A clean exit without a stop request respawns at once, as before.
- **Owner home not available** (locked encrypted home at boot): the worker exits with 73, so root
  stays Blocked with `WorkerFailed { cause: data_unavailable }`. The app's `StartClient` at login
  gets that cause; a new Connect
  respawns with the persisted owner. Measured with an fscrypt home on Linux: the identity is untouched.

### Early-boot blocking

`gnosisvpn.service` starts after `network-online.target`, so root alone can never block early.

**Linux:** a oneshot unit shipped by the installer runs `gnosis_vpn-root --early-boot-block`.

```ini
[Unit]
Description=Gnosis VPN early boot network blocker
DefaultDependencies=no
Before=network-pre.target gnosisvpn.service
Wants=network-pre.target
After=local-fs.target nftables.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/gnosis_vpn-root --early-boot-block

[Install]
WantedBy=gnosisvpn.service
```

- Secured, lockdown or unreadable state: apply Blocked. Its worker rule matches nothing yet: no
  mark program is attached before the service starts. Otherwise exit without touching anything. Unlike Mullvad, users who never
  connected see no boot-time block.
- `After=nftables.service` is required: Debian's `flush ruleset` otherwise wipes our table.
- Measured on Debian 13, Ubuntu 24.04 and Fedora 45: the table was loaded before the first link-up
  in 15 of 15 boots. Only DHCP and ARP left earlier. The Debian margin is small (60–120 ms).

**macOS:** launchd has no network-pre equivalent. Root applies Blocked as step 2 of startup, before
the config read and the network lookup. With FileVault on, launch daemons start only after the login
unlock. The gap between network up and the Blocked anchor is not measured yet.

## Worker egress identity

Today the worker gets out by destination: the announced peer IPs in the firewall (Linux
[`add_allowed_ip_rules`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-lib/src/killswitch/linux.rs#L407),
macOS
[`allowed_ip_rules`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-lib/src/killswitch/macos.rs#L409))
plus `/32` WAN routes (Linux
[`add_peer_bypass_route`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/routing/linux.rs#L373),
macOS
[`add_peer_bypass_route`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/routing/macos.rs#L332)).
GNO-972 replaces that with "who sends": the worker passes by identity, every other process is held
to the policy.

| Layer    | Linux        | macOS interim       | macOS with CORE-1581 |
| -------- | ------------ | ------------------- | -------------------- |
| Firewall | socket mark  | pf `group <gid>`    | pf `group <gid>`     |
| Routing  | fwmark table | peer + Blokli `/32` | scoped WAN default   |
| IP set   | removed      | removed             | removed              |
| DNS pins | removed      | removed             | removed              |

Both OSes: the worker resolves every name with an in-process resolver and explicit upstreams handed
over by root. System resolvers (systemd-resolved, mDNSResponder) send from their own identity, so
their queries never carry the worker's mark or gid.

### Linux: BPF socket mark + fwmark routing

- Root creates `<service cgroup>/worker` and attaches a cgroup `sock_create` BPF program to it that
  marks every new socket with `0x6776`. Root gets a BPF loader for this.
- Every spawn, respawns included, lands in that sub-cgroup before the worker opens any socket. A
  worker in the service cgroup is unmarked and fails closed.
- Root stays outside the sub-cgroup. `gnosisvpn.service` sets `Delegate=yes`.
  `DelegateSubgroup=` needs systemd 254 and is not used.
- Policy routing: `ip rule fwmark 0x6776 lookup <table>`, with the WAN default in that table,
  rebuilt with the tunnel.
- nft: accept the mark in output, and its conntrack replies in input, right after loopback.
- **Reinstall on every start:** the cgroup is a new inode after a service restart, so the program
  and the rules are attached again each time, before the spawn.
- The identity rules are part of every table root builds: root replaces the table several times per
  connect.
- The mark covers every socket regardless of library, so no per-client hook is needed.
- Measured on Linux with a real worker: connected, QUIC and TCP marked, no unmarked non-LAN
  packet, desktop traffic to a peer IP only into the tunnel. firewalld and ufw defaults leave the
  table and the routing alone.

Rejected: masquerade on a mark set by an nft `socket cgroupv2` match (QUIC sends from one socket
with and without explicit source, NAT splits the flow), and `SO_MARK` through ambient
`CAP_NET_ADMIN` (enough to flush the killswitch).

### macOS: worker gid

pf `user` and `group` match the socket's **effective** ids only. Supplementary group membership
never matters (measured). So the worker gid must be one that no other process can take as its
effective gid.

Requirements:

- The worker gid is a bare number with no Directory Services group record. The installer writes no
  `dscl` entries and needs no admin prompt for it.
- Root spawns the worker with real, effective and saved gid equal to the worker gid. The worker
  verifies all three at start and exits otherwise.
- At every start root refuses to run if a group record with members claims that gid: a member can
  take it as effective gid (`newgrp`, `sudo -g`).
- The pf pass is `pass out quick group <gid> keep state`, no destination list.

Rejected: a dedicated user or a named group (install-time admin prompt, members regain the gid), a
root worker (all root traffic would bypass), Apple-owned groups, socket binding without a pf
identity (unprivileged `IP_BOUND_IF` is open to any process).

### macOS routing: interim, then CORE-1581

- **Interim:** the peer and Blokli `/32` routes stay. `route-to` cannot move the worker's packets
  (every variant measured failed). Consequence, accepted: announced peer IPs and Blokli are
  unreachable for other apps while connected.
- **Target:** `IP_BOUND_IF` on the WAN interface for every worker socket, plus
  `route add -ifscope <wan if> default <gateway>`. Measured with no leak of unbound traffic. hoprnet's
  transport has no socket hook; CORE-1581 adds one for QUIC, TCP, DNS and every HTTP client,
  including the Curvy SDK's own client. Then the `/32` routes go.

### Worker hardening

- No other process can obtain the worker's sockets. On Linux the worker sets `PR_SET_DUMPABLE 0`
  first thing in `main`.
- The identity rules are in place before the worker starts and before the tunnel routes, so no
  worker flow starts on the wrong path. Blocked at startup precedes the spawn.

## Lockdown and LAN lockdown

| Setting         | Off             | Blocked         | Connecting    | Connected       |
| --------------- | --------------- | --------------- | ------------- | --------------- |
| `lockdown`      | becomes Blocked | is a cause      | –             | –               |
| `lan_lockdown`  | –               | LAN rules off   | LAN rules off | LAN rules off   |
| `allow_tailnet` | –               | tailnet blocked | with a tunnel | tailnet allowed |

- **Lockdown** is Blocked while disconnected, with the same worker identity, so a reconnect needs no
  extra hole. Disconnect and a user stop leave Blocked and clear `secured`. Only switching lockdown
  off, or uninstall, reaches Off.
- C2 comes before C3: lockdown with IP holes would keep the GNO-972 surface open while
  disconnected.
- **LAN lockdown** drops the LAN accept rules
  ([`LAN_NETS`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-lib/src/killswitch/mod.rs#L25-L32))
  and the RFC1918 bypass routes
  ([`RFC1918_BYPASS_NETS`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/routing/mod.rs#L49-L54)),
  on both OSes. Only loopback, the worker by identity, DHCP and NDP reach the LAN outside the
  tunnel, the gateway included. The value comes from the persisted settings instead of the config at
  arm time
  ([`main.rs#L1253`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/main.rs#L1253)).
- A LAN lockdown change applies the rules at once (on macOS with a pf state flush, so no LAN flow
  outlives it) and, while a tunnel is up, reconnects through the network-change path so the routes
  are rebuilt.
- Measured: DHCPv4 and SLAAC survive Blocked in both LAN modes on Linux (NetworkManager); DHCPv4
  renewal does on macOS.

## Tailnet

Scope: tailnet-internal traffic (peers, MagicDNS, the node's control and DERP connections) keeps
working **while a tunnel is up** (Connected, or Connecting past `GatewayOnly`) with `allow_tailnet`
on. Blocked and lockdown keep the tailnet dark: exempting tailscaled while Blocked leaks MagicDNS
forwarding to the WAN. Tailscale exit nodes are out of scope.

**Tailnet interface:** the up tun link whose global addresses all lie in `100.64.0.0/10` or
`fd7a:115c:a1e0::/48` (Linux default `tailscale0`, macOS a `utunN`). Root re-resolves it on every
link event, which already reapplies the table
([`reapply_policy`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/routing_actor.rs#L441)).

**Linux:** two rule pairs in our table (a separate table cannot override our drop):

```nft
oifname <tailnet if> ip daddr 100.64.0.0/10 accept
oifname <tailnet if> ip6 daddr fd7a:115c:a1e0::/48 accept
# and the iifname / saddr pair in input
```

tailscaled's control and DERP ride our tunnel while Connected; no underlay exemption needed.

**macOS:** the Tailscale network extension binds its control socket to the WAN interface, so it
needs a route and a pass.

- The scoped WAN default, `route add -ifscope <wan if> default <gateway>`, shared with the
  CORE-1581 worker path. Added with the tunnel routes, so a setting change reconnects; a scoped
  default the system already holds is left alone.
- `pass` to `100.64.0.0/10` and `fd7a:115c:a1e0::/48` on the tailnet utun, never the whole utun:
  system DNS would follow it out of our tunnel.
- `pass out quick on <wan if> proto tcp to <control/DERP set> port 443 user root` and the same for
  UDP 3478. `user root` keeps desktop processes off these addresses.
- **Control/DERP set:** the worker reads the control URL (`tailscale debug prefs`) and the DERP map
  (`tailscale debug derp-map`) with a hard timeout, from the standalone app's CLI or `tailscale` on
  PATH, while it connects or is connected with `allow_tailnet` on. It resolves the hosts with its
  WAN resolver (a node's `IPv4` / `IPv6` fields need no lookup) and sends the set to root on change.
  Root keeps only public unicast addresses. Never run a `debug` command that changes tailscaled state.
- Measured with Tailscale 1.106.7 (standalone): online within 10 s, DERP and direct peers,
  tailnet TCP and MagicDNS work; no other public egress on the WAN interface.

**Tailscale installed:** `Status.killswitch.tailscale_installed` says whether Tailscale is on the
host, so the app can grey out an `allow_tailnet` toggle that would do nothing. Root computes it on
every Status from file presence alone (no process, no CLI call):

- Linux: `tailscaled` in `/usr/sbin`, `/usr/bin`, `/usr/local/sbin`, `/usr/local/bin` or
  `/run/current-system/sw/bin`, or a `tailscaled.service` unit in `/etc/systemd/system`,
  `/usr/lib/systemd/system` or `/lib/systemd/system`.
- macOS: `/Applications/Tailscale.app`, or `tailscale` in `/opt/homebrew/bin` or `/usr/local/bin`.

It says nothing about whether tailscaled runs or is logged in. The app greys the toggle out only
while it is false and `allow_tailnet` is off, so a user can always switch it off.

**Stale control/DERP states (macOS):** when the control/DERP set shrinks, root kills the pf states
to the dropped addresses along with their pass rules, so an established DERP flow cannot outlive
its rule. A worker remote among them keeps its states.

**Connect refusal:** with `allow_tailnet` on,
[`foreign_tunnels`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-lib/src/foreign_vpn.rs#L37)
skips the tailnet link. Every other tunnel still refuses Connect with
[`OtherVpnActive`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-ipc/src/protocol.rs#L757).
Root hands the setting to the worker in `SpawnParams` and as `RootToWorker::AllowTailnet` on change.

## DNS

- **Port 53/853 drop:** TCP and UDP to ports 53 and 853 are dropped outside the tunnel, after the
  tunnel and tailnet accepts and before DHCP, NDP and LAN. Loopback (stub resolvers), the open
  tunnel, MagicDNS on the tailnet while Connected, and the worker by identity still pass. Mullvad
  orders it the same way.
- **resolv.conf on NetworkManager / file hosts:** another tool that also backs up and restores
  `/etc/resolv.conf` crosses backups with ours. Fix in `resolv_conf.rs`:
  1. [`restore_backup`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/routing/resolv_conf.rs#L72)
     writes the backup only while the current file carries our marker or is Tailscale's.
     Otherwise a later writer owns the file: drop the backup, leave the file.
  2. [`reapply`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/routing/resolv_conf.rs#L199)
     first refreshes the backup from a foreign-written file, minus our lines, so a restore hands
     back the newest original. Tailscale's file never becomes the backup.
- **Tailscale's file** is one containing `generated by tailscale`, tailscaled's own ownership test
  in direct mode. While it owns `/etc/resolv.conf`, tailscaled keeps the file it replaced in
  `/etc/resolv.pre-tailscale-backup.conf`, forwards MagicDNS misses to that file's servers, and
  restores it on stop. Since 1.94 it also re-takes the file whenever another writer replaces it.
  Our rules around it:
  1. Connect over Tailscale's file takes tailscaled's backup as the original (empty when it has
     none) and writes our file from it, never with Tailscale's header. tailscaled re-takes it, so
     our file becomes its backup and the tunnel servers its upstream.
  2. A re-apply leaves Tailscale's file in place with `allow_tailnet` on: tailnet names resolve at
     `100.100.100.100`, public names are forwarded to the tunnel servers through the tunnel, as
     with systemd-resolved's split DNS. With it off, the tailnet is dropped, so the re-apply
     writes our file from the backup.
  3. Disconnect writes the host original over Tailscale's file too. tailscaled re-takes it with
     the host file as its backup, so its later stop restores the host file, not our servers.
- **What remains with Tailscale's own restore:** before 1.94, tailscaled does not re-take a
  replaced file. Started before the connect, MagicDNS is then replaced by the tunnel servers until
  tailscaled next sets DNS; after a disconnect, MagicDNS is missing until then. The final state
  after both stop is the host file either way. With `allow_tailnet` off, tailscaled (1.94+)
  re-takes our file up to 10 times in a row, then gives up and leaves ours.
- systemd-resolved needs nothing: our `~.` and Tailscale's split domains coexist, and restore is
  exact (measured).

### Rule order

Output chain; pf mirrors it with `quick`.

1. loopback accept
2. worker identity accept
3. tunnel verdict: `Open` accept; `GatewayOnly` gateway accept, rest of tunnel drop
4. tailnet accept (a tunnel up and `allow_tailnet`)
5. DNS 53/853 drop
6. DHCP, NDP
7. LAN (unless `lan_lockdown`)
8. policy drop

## IPC and Status

[`PROTOCOL_VERSION`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-ipc/src/protocol.rs#L16)
is 11 and has shipped: tags `v1.5.0` and `v1.5.1` carry it. The first slice that changes IPC (C1)
bumps to 12; later slices reuse 12 until a release ships it.

```rust
// Request, owner-gated like StopClient; changes only the settings given, none just reads them
SetKillswitch { lockdown: Option<bool>, lan_lockdown: Option<bool>, allow_tailnet: Option<bool> },
// Response: the settings now in force
SetKillswitch(KillswitchSettings),
pub struct KillswitchSettings { pub lockdown: bool, pub lan_lockdown: bool, pub allow_tailnet: bool }

// Status
pub killswitch: KillswitchStatus,
pub struct KillswitchStatus { pub policy: Policy, pub settings: KillswitchSettings, pub tailscale_installed: bool } // C3 adds settings, C4 tailscale_installed
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Policy { Off, Blocked { reason: BlockReason }, Connecting, Connected }
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BlockReason { Lockdown, Reconnecting, WorkerFailed { cause: WorkerFailure }, StateUnreadable }
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WorkerFailure {
    DataUnavailable,
    IdentityRejected,
    InvalidConfig { exit_code: i32 },
    StartFailed,
    Other { exit_code: i32 },
}
```

- Root is the only writer of `Status.killswitch`: on every Status it forwards
  ([`incoming_worker_response`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/main.rs#L1218))
  and when no worker runs
  ([`status_response_offline`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/main.rs#L1063)).
- The owner gate is today's
  [`gate`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/main.rs#L731).
- C1 adds `Policy` with protocol 12, so Blocked / Reconnecting shows after a crash. C3 adds the
  request and `settings`. C4 adds `allow_tailnet` and `tailscale_installed`.
- ctl: `gnosis_vpn-ctl killswitch [--lockdown on|off] [--lan-lockdown on|off] [--allow-tailnet on|off]`.
- Optional fields instead of a whole settings value: two callers never overwrite each other's
  change, and ctl needs no Status read first.

## C1 spec

Acceptance list for GNO-1444. Unit tests live in `gnosis_vpn-root/src/killswitch_policy.rs`; items
marked Linux VM or macOS host need root and are checked in a test round.

**Persisted root state** (see [Persisted root state](#persisted-root-state))

- [x] `killswitch.json` holds `secured` (owner uid, target, mode) and the reserved settings, and
      round-trips. `persisted_state_round_trips`
- [ ] Written 0600 via temp file and rename. `persisted_state_is_written_owner_only`; fsync: VM
- [x] Missing file means nothing persisted. `missing_state_file_reads_as_nothing_persisted`
- [x] A loose-mode or unparseable file is unreadable, never "nothing persisted".
      `group_readable_state_file_is_untrusted`, `garbage_state_file_is_unreadable_not_absent`
- [ ] Written on an accepted connect and every lift; replaces the in-memory
      `mode` at [`main.rs#L81-L82`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/main.rs#L81-L82). VM

**Startup** (see [Startup](#startup)); replaces the unconditional reset in
[`startup_sweep`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/routing/sweep.rs#L91-L103), called at
[`main.rs#L520`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/main.rs#L520)

- [x] Secured: Blocked first, then respawn the persisted owner with target and mode.
      `secured_state_blocks_and_resumes_the_owner_target`
- [x] Lockdown without a target: Blocked, no worker. `lockdown_without_a_target_blocks_without_a_worker`
- [x] Unreadable state: Blocked, no worker. `unreadable_state_blocks_without_a_worker`
- [x] Otherwise reset leftovers as today. `nothing_persisted_resets_leftovers`
- [x] Both installer markers are deleted at start. `markers_are_consumed_at_start`
- [ ] Routing leftovers are still swept while Blocked; the teardown record
      ([`sweep.rs#L64-L66`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/routing/sweep.rs#L64-L66)) stays on tmpfs. VM

**Lift matrix** (see [Lift matrix](#lift-matrix)); today every SIGTERM lifts in
[`routing_actor.rs#L455-L462`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/routing_actor.rs#L455-L462), reached via
[`main.rs#L600`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/main.rs#L600)

- [x] User stop lifts to Off. `user_stop_lifts_to_off`
- [x] User stop under lockdown clears `secured` and stays Blocked. `user_stop_under_lockdown_lifts_to_blocked`
- [x] Reboot or poweroff keeps. `reboot_keeps_the_block`, `lockdown_without_a_target_stays_blocked_on_reboot`
- [x] SIGUSR1 keeps; root registers it next to INT, TERM, HUP
      ([`signal_channel`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/main.rs#L168)). `service_restart_keeps_the_block`
- [x] Upgrade marker keeps. `upgrade_marker_keeps_the_block_on_a_running_system`, `upgrade_marker_is_seen`
- [x] Uninstall marker lifts to Off over lockdown and reboot.
      `uninstall_marker_lifts_to_off_over_lockdown_and_reboot`, `uninstall_marker_is_seen`
- [x] A failed or unexpected lookup keeps. `unknown_system_state_keeps_the_block`
- [x] Nothing secured, no lockdown: Off. `nothing_secured_and_no_lockdown_stops_to_off`
- [x] Linux: `running` and `degraded` read as running, `stopping` as stopping, anything else unknown.
      `systemctl_*`
- [ ] macOS: `kern.willshutdown` 1 stopping, 0 running, failure unknown. `willshutdown_*` (macOS only)
- [ ] Keep tears down routing and DNS but leaves the firewall and `secured`. VM
- [ ] The worker ignores SIGUSR1
      ([`signal_swallower`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-worker/src/main.rs#L65)). VM

**Teardown (macOS)**

- [ ] A lift removes our anchors and restores pf enablement as recorded
      ([`reset_policy`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-lib/src/killswitch/macos.rs#L113-L128)); other anchors in the main
      ruleset stay. A keep changes nothing. macOS host
- [ ] A kept block hands the recorded pf enablement to the next root (`adopt_recovery_state`), so a
      later lift restores the state from before the first arm. macOS host

**Worker exit** (see [Startup](#startup)); today a failed exit forgets owner and target
([`main.rs#L1420-L1428`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/main.rs#L1420-L1428)), and so does a failed respawn
([`respawn_or_forget`](https://github.com/gnosis/gnosis_vpn-client/blob/9c5464d1fc73c6c08ece8ed67cc8ecff93e810b8/gnosis_vpn-root/src/main.rs#L1469-L1477))

- [x] Exit codes 64, 73, 77, 78 are permanent; any other code or a signal is a crash.
      `worker_exit_codes_are_classified`, `a_worker_killed_by_a_signal_crashed`
- [x] Secured crash with root alive keeps the target and respawns after a backoff.
      `secured_worker_crash_respawns_after_a_backoff`, `respawn_backoff_grows_from_one_second_to_a_thirty_second_cap`
- [x] Secured permanent exit or failed spawn stays Blocked with owner and target, `WorkerFailed` in
      `Status`. `secured_worker_with_a_permanent_exit_stays_blocked`
- [x] Under `WorkerFailed`, `StartClient` gets the stored error and no respawn; a new Connect
      respawns. `start_client_after_a_permanent_worker_failure_is_refused_with_the_stored_error`,
      `a_new_connect_after_a_permanent_worker_failure_spawns`
- [x] Unsecured crash and requested stop forget as today. `unsecured_worker_crash_forgets_its_owner`,
      `requested_worker_stop_forgets_its_owner_even_when_secured`

**Status**

- [x] Protocol 12; `Status.killswitch.policy` is a tagged enum, written by root only.
      `the_killswitch_policy_is_a_tagged_state` (ipc), `a_blocked_killswitch_names_its_reason` (ctl)

**Not in this PR:** installer units, plist and maintainer-script markers; the early-boot unit;
lockdown IPC (C3); C2 identity work. Until C2 lands, a worker respawned under Blocked has no way out.

## C3 spec

Acceptance list for GNO-672. Decisions are unit-tested in `gnosis_vpn-root/src/killswitch_policy.rs`;
`netns_*` tests are ignored and run under `unshare -rn`; items marked Linux VM or macOS host need root.

**Settings** (see [IPC and Status](#ipc-and-status))

- [x] `lockdown` and `lan_lockdown` live only in `killswitch.json` and change only over IPC; a
      change touches only the fields given. `a_settings_change_touches_only_the_given_fields`
- [x] `SetKillswitch` and `Status.killswitch.settings` keep protocol 12. `killswitch_settings_travel_in_status_and_requests` (ipc)
- [x] ctl sends only the flags given and shows settings that are on.
      `killswitch_sends_only_the_given_settings`, `lockdown_settings_show_in_status` (ctl)
- [x] `connection.lan_lockdown` leaves the config schema; a leftover key is reported, not applied.
      `lan_lockdown_is_reported_as_an_unsupported_key` (lib config)

**Lockdown** (see [Lockdown and LAN lockdown](#lockdown-and-lan-lockdown))

- [x] Lockdown on while Off blocks. `turning_lockdown_on_while_off_blocks`
- [x] Lockdown off while blocked by lockdown goes Off. `turning_lockdown_off_while_blocked_by_lockdown_goes_off`
- [x] Lockdown changes leave a connection, a reconnect and an unreadable state alone.
      `lockdown_changes_leave_a_connection_alone`
- [x] Disconnect and StopClient under lockdown return to Blocked, not Off; without lockdown Off.
      `disconnect_under_lockdown_returns_to_blocked`, `disconnect_without_lockdown_goes_off`
- [x] Disconnect under lockdown clears `WorkerFailed` to Blocked by lockdown, and `StartClient` spawns
      again. `disconnect_under_lockdown_clears_a_worker_failure_to_the_lockdown_block`
- [ ] Connect works from Blocked by lockdown: the worker's `KillswitchLockdown` moves it to
      Connecting. VM
- [x] A session drop under lockdown stays on the one reconnect path with the block up; a worker
      crash keeps its target. `lockdown_keeps_a_crashed_worker_on_the_reconnect_path`

**LAN lockdown** (requirement: with `lan_lockdown` on, no traffic but the worker's, loopback, DHCP and
NDP reaches a LAN address outside the tunnel, the gateway included, while armed or connected)

- [x] No LAN bypass routes under LAN lockdown, Linux and macOS. `lan_lockdown_installs_no_lan_bypass_routes`
- [x] A LAN lockdown change never reuses a device built for the other value.
      `a_lan_lockdown_change_rebuilds_the_device`
- [x] nft: unmarked LAN traffic is dropped, the worker's passes; LAN passes without LAN lockdown.
      `netns_lan_lockdown_drops_unmarked_lan_traffic`, `netns_marked_worker_reaches_the_lan_under_lan_lockdown`,
      `netns_lan_traffic_passes_without_lan_lockdown`
- [x] pf: no LAN pass rule under LAN lockdown; the loopback pass is bound to `lo0`.
      `lan_lockdown_passes_nothing_to_or_from_the_lan`, `loopback_pass_is_bound_to_lo0` (macOS)
- [x] The value in force comes from `killswitch.json`, at service start and in the early-boot block;
      an unreadable file locks the LAN. `lan_lockdown_comes_from_the_persisted_settings`,
      `unreadable_state_locks_the_lan`, `nothing_persisted_leaves_the_lan_open`
- [ ] A change applies at once and, with a tunnel up, rebuilds the routes through the network-change
      reconnect; on macOS locking the LAN flushes pf states.
      `locking_the_lan_flushes_pf_states_like_closing_the_tunnel` (macOS); live: Linux VM, macOS host

**DNS** (see [DNS](#dns))

- [x] TCP and UDP to 53 and 853 are dropped outside the tunnel, after the tunnel verdict and before
      DHCP, NDP and LAN, in both LAN modes; the open tunnel and the worker still pass.
      `netns_dns_to_a_lan_resolver_is_dropped_with_lan_allowed`, `netns_dns_through_the_open_tunnel_passes`,
      `dns_is_dropped_after_the_tunnel_and_before_dhcp` (macOS)
- [x] resolv.conf restore writes the backup back only while the file carries our marker.
      `restore_leaves_a_file_another_writer_owns`
- [x] A re-apply takes a foreign-written file, minus our lines, as the new backup.
      `reapply_backs_up_a_foreign_file_without_our_lines`

**Not in this PR:** the `gnosis_vpn-migrate` row that carries `connection.lan_lockdown` over
(toolkit), installer wording, the app's lockdown settings and banner.

## C4 spec

Acceptance list for GNO-1669. `netns_*` tests are ignored and run under `unshare -rn`; items marked
(macOS) run on macOS only; Linux VM or macOS host need root.

**Setting** (see [IPC and Status](#ipc-and-status))

- [x] `allow_tailnet` lives only in `killswitch.json`, default off, and changes only over
      `SetKillswitch`; a change touches only that field. `allow_tailnet_changes_only_itself`
- [x] Status and `SetKillswitch` report it, protocol 12.
      `killswitch_settings_travel_in_status_and_requests` (ipc), `allow_tailnet_is_reported`
- [x] ctl `--allow-tailnet on|off`; Status shows it when on. `killswitch_sends_only_the_given_settings`,
      `allow_tailnet_shows_in_status` (ctl)
- [x] The worker learns it in `SpawnParams` and as `RootToWorker::AllowTailnet` on change.
      `allow_tailnet_reaches_the_worker_params`
- [x] Status reports `tailscale_installed`, protocol 12. `killswitch_settings_travel_in_status_and_requests` (ipc)
- [x] Tailscale counts as installed from a `tailscaled` binary or unit (Linux) or the app or a
      Homebrew CLI (macOS) under the standard paths; nothing else does.
      `tailscale_is_installed_by_its_daemon_or_unit` (Linux), `tailscale_is_installed_by_the_app_or_homebrew` (macOS),
      `nothing_else_counts_as_tailscale_installed`

**Tailnet interface** (see [Tailnet](#tailnet))

- [x] An up tun whose global addresses all lie in `100.64.0.0/10` or `fd7a:115c:a1e0::/48` is the
      tailnet; one with any other global address, or none, is not.
      `tailnet_addresses_are_the_cgnat_range_and_the_tailscale_ula`,
      `tailnet_addresses_exclude_any_other_global_address`, `a_tun_with_only_tailnet_addresses_is_the_tailnet` (Linux)
- [x] Root looks it up on every apply, so a tailnet that comes up later is picked up by the link
      event's re-apply.

**Connect refusal**

- [x] With `allow_tailnet` on the tailnet no longer refuses the first connect; another VPN still does,
      and the tailnet does with the setting off. `an_allowed_tailnet_does_not_refuse_the_first_connect`,
      `a_tailnet_refuses_the_first_connect_when_not_allowed`, `another_vpn_refuses_with_the_tailnet_allowed`

**Rules**

- [x] The tailnet rules need the setting, a tunnel (`GatewayOnly` or `Open`) and a tailnet interface.
      `tailnet_rules_need_a_tunnel`
- [x] nft: two accept pairs on the tailnet interface, nothing while Closed.
      `tailnet_adds_two_accept_pairs_only_with_a_tunnel`
- [x] nft: tailnet traffic and MagicDNS pass with a tunnel; dropped while Closed or with the setting
      off. `netns_tailnet_passes_with_a_tunnel`, `netns_magicdns_passes_on_the_tailnet`,
      `netns_tailnet_is_dropped_while_closed`, `netns_tailnet_is_dropped_when_not_allowed`
- [x] pf: tailnet ranges pass on the tailnet utun, after the tunnel verdict and before the DNS drop;
      never the whole utun. `tailnet_passes_its_ranges_after_the_tunnel_and_before_dns`,
      `the_tailnet_utun_never_passes_whole` (macOS)
- [x] pf: control/DERP pass only `user root`, on the WAN interface, TCP 443 and UDP 3478.
      `tailnet_control_passes_only_root_on_the_wan` (macOS)
- [x] pf: turning the tailnet off flushes states. `closing_the_tailnet_flushes_pf_states` (macOS)
- [x] Root keeps only public unicast control/DERP addresses. `tailnet_servers_keep_only_public_unicast` (macOS)
- [x] macOS: the scoped WAN default is added with `-ifscope` and deleted the same way; an existing one
      is left alone; the sweep removes a recorded one. `scoped_default_is_added_and_deleted_with_ifscope`,
      `scoped_default_already_held_is_seen` (macOS), `scoped_default_alone_needs_a_sweep`,
      `scoped_default_is_recorded_with_the_routing`
- [x] pf: a shrinking control/DERP set kills the states to the dropped addresses, never a worker
      remote's. `a_shrinking_control_set_kills_states_to_the_dropped_servers` (macOS)
- [x] An `allow_tailnet` change re-applies the rules, and a live tunnel reconnects: on macOS for the
      scoped route, on Linux for the resolv.conf rules. `an_allow_tailnet_change_rebuilds_the_device`
- [ ] Live: the rules in a real table / anchor while Connected. Linux VM, macOS host

**Control/DERP read** (macOS)

- [x] The control URL comes from `debug prefs`, the DERP hosts from `debug derp-map`, each call
      bounded by a 5 s timeout, re-read every 60 s while the worker connects or is connected with
      the setting on; root hears only changes. `control_url_is_read_from_prefs`,
      `derp_nodes_carry_their_host_and_pinned_addresses`, `derp_nodes_of_unreadable_output_are_none`
- [ ] Live: Tailscale online, tailnet TCP and MagicDNS work while Connected, no other public egress
      on the WAN interface. macOS host

**DNS**

- [x] Tailscale starting and stopping while connected leaves the host file after the disconnect.
      `tailscale_starting_and_stopping_while_connected_leaves_the_host_file`
- [x] Tailscale stopping after our disconnect restores the host file, with and without its re-take.
      `tailscale_stopping_after_a_disconnect_restores_the_host_file`,
      `tailscale_stopping_after_a_disconnect_without_its_retake_leaves_the_host_file`
- [x] Tailscale started first: with `allow_tailnet` on MagicDNS stays and forwards to the tunnel
      servers; with it off our servers replace it; the host file is our backup either way.
      `magicdns_stays_in_front_of_the_tunnel_servers_with_the_tailnet_allowed`,
      `a_tailscale_file_is_replaced_with_the_tailnet_blocked`
- [ ] systemd-resolved: no change. Live: both crossing orders with tailscaled on a NetworkManager
      host without resolved. VM

**Not in this PR:** the app toggle; Tailscale exit nodes.

## Delivery

| Slice                 | Ticket   | Repos                      | Depends on  |
| --------------------- | -------- | -------------------------- | ----------- |
| C1 crash survival     | GNO-1444 | client, installer, app     | –           |
| C2 identity exemption | GNO-972  | client, installer, hoprnet | –           |
| C3 lockdown           | GNO-672  | client, app                | C2          |
| C4 allow tailnet      | GNO-1669 | client, app                | C3 settings |

- **C1 and C2 ship in one release.** C1 alone would have to persist the IP pins to reconnect while
  DNS is blocked; together it needs none.
- C1: persisted state, startup, lift matrix, installer markers, early-boot unit,
  `RuntimeDirectoryPreserve=yes`, `StateDirectory=`, worker respawn, SIGUSR1, `Policy` in `Status`.
- C2: BPF mark and fwmark table, `Delegate=yes`, worker hardening, macOS gid and pf `group`, IP set
  and pins removed. CORE-1581 later removes the macOS `/32` routes.
- C3: `SetKillswitch`, Blocked while disconnected, `lan_lockdown` migration, DNS 53/853 drop,
  resolv.conf fix, app settings.
- C4: tailnet rules while Connected, `foreign_vpn` skip, app toggle.

Every PR shows `nft list table inet gnosis_vpn_ks` / `pfctl -a gnosis_vpn_ks -sr` and a WAN capture
with no non-worker egress for each state it touches.

## Out of scope

- Tailscale exit nodes.
- IPv6 where unmeasured: worker egress over v6, and v6 replies under firewalld's rpfilter (needs a
  v6 route in the fwmark table).
- systemd-homed and SSSD/LDAP users: root reads only `/etc/passwd`, so they get no worker.
