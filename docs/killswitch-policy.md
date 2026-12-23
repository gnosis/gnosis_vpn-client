# Killswitch policy

**Rule.** The killswitch is hot from the Connect click until Disconnect; with lockdown on, it is hot
the whole time. While hot, LAN lockdown off lets local-network traffic through, and LAN lockdown on
lets only DHCP and NDP reach the LAN. A user service stop lifts it when lockdown is off and uninstall
lifts it; crashes, restarts, upgrades and reboots keep it. Nothing may leave outside the tunnel from
the moment the user asks for it.

Root owns the killswitch: it decides the firewall policy, persists what must survive a restart, and
is the only writer of `Status.killswitch`. The worker asks root for tunnel steps; it never lifts the
killswitch itself. Only the user lifts it: Disconnect, StopClient, a mode switch, stopping the
service, or uninstall. Crashes, restarts, upgrades and reboots keep it.

The decisions live in `gnosis_vpn-root/src/killswitch_policy.rs`; the firewall rules in
`gnosis_vpn-lib/src/killswitch/`.

## Policy states

| Policy     | Firewall rules                                | Entered when                          |
| ---------- | --------------------------------------------- | ------------------------------------- |
| Off        | table / anchor removed                        | nothing secured, lockdown off         |
| Blocked    | worker identity, `Closed`                     | secured without a tunnel, or lockdown |
| Connecting | worker identity, `Closed`, then `GatewayOnly` | the worker's `KillswitchLockdown`     |
| Connected  | worker identity, `Open`                       | the worker asks for `Open`            |

- `TunnelAccess` (`Closed`, `GatewayOnly`, `Open`) is the rule set; `Policy` is what `Status`
  shows and what decides who may change state. Blocked and the first Connecting step emit the same
  `Closed` rules.
- The worker passes by identity in every state, so a reconnect needs no extra hole (see
  [Worker egress identity](#worker-egress-identity)).
- On an accepted connect from Off the worker asks for `Closed` and replies only once root applied
  it; if root cannot, the reply is `KillswitchFailed` and nothing is targeted. On macOS a refused
  apply can leave PF enabled with empty `gnosis_vpn_ks` anchor references; they filter nothing, and
  the next lift (Disconnect, stop, or a later connect's lift) removes them and restores PF's previous
  enablement. A switch to another exit keeps the armed state and replies at once. The connection's
  own `KillswitchLockdown` steps then re-assert it on every attempt. Root refuses a request a lift
  overtook, unless a target or a later Connect stands, so a Disconnect racing the accept ends Off.
- **Secured** means a connect was accepted and no Disconnect followed. It is persisted and keeps the
  block across restarts.
- There is no Disconnecting state: teardown runs before the lift.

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

| Transition             | Trigger                                                                           | Who                       |
| ---------------------- | --------------------------------------------------------------------------------- | ------------------------- |
| Off → Connecting       | connect accepted: the worker asks `Closed`, root applies, then the worker replies | worker asks, root applies |
| Connecting ↔ Connected | `GatewayOnly` / `Open`; a reconnect steps back                                    | worker asks, root applies |
| any → Blocked          | root start while secured or in lockdown; worker exit while secured                | root alone                |
| Blocked → Connecting   | the respawned worker's `KillswitchLockdown`                                       | worker asks, root applies |
| any → Off              | a lifting event (see [lift matrix](#lift-matrix)), lockdown off                   | root alone                |
| Off ↔ Blocked          | lockdown switched on / off                                                        | owner asks, root applies  |

A failed reconnect stays Blocked and shows in `Status`. The client never disconnects on its own.

## Persisted state

| OS    | Path                                 | Owner, mode                |
| ----- | ------------------------------------ | -------------------------- |
| Linux | `/var/lib/gnosisvpn/killswitch.json` | root, 0600; dir 0755       |
| macOS | `/var/db/gnosisvpn/killswitch.json`  | root:wheel, 0600; dir 0700 |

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
    /// The owner's last StartClient duration.
    keepalive: Duration,
}
struct KillswitchSettings { lockdown: bool, lan_lockdown: bool, allow_tailnet: bool }
```

- **Written** on an accepted connect, a new keepalive while secured, every lift and every settings
  change: temp file in the same dir, `fsync`, `rename`, `fsync` of the dir, so it survives power
  loss.
- **`secured` cleared** by Disconnect, StopClient, a mode switch, a user stop and uninstall. Settings
  stay.
- **Trusted** only when the file is a regular file owned by root with mode 0600, in a root-owned dir
  that no one else can write.
- **Missing** means nothing persisted. **Unreadable or untrusted** means Blocked with
  `StateUnreadable` and no worker. Until root writes the file again, by a Disconnect or a saved
  Connect, every stop except uninstall keeps the block and `SetKillswitch` is refused with
  `StateUnreadable`, since rewriting the file would end the block at the next start.
  Replacing it hands the persisted `lan_lockdown` to the firewall in place of the startup's LAN block.
- **Settings** live only in this file and change only over `SetKillswitch`. The config key
  `connection.lan_lockdown` is not read; a leftover is reported as an unsupported key.
  A change the disk does not take stays out of force and is answered `StateNotSaved`.

The teardown record of the routing side effects (LAN bypass routes, the worker's WAN route,
blackholes, DNS, pf enablement) is separate and lives in the runtime dir: those effects die at
reboot, and so does the record.

## Lift matrix

**Keep:** the rules stay, `secured` stays, the next root reconnects to the persisted target.
**Lift:** teardown, `secured` cleared, then Off, or Blocked when lockdown is on.

| Event            | Lockdown off | Lockdown on    | Linux: how root tells              | macOS: how root tells                |
| ---------------- | ------------ | -------------- | ---------------------------------- | ------------------------------------ |
| Disconnect       | lift → Off   | lift → Blocked | IPC                                | IPC                                  |
| Mode switch      | lift → Off   | lift → Blocked | IPC, or a config without bootstrap | IPC, or a config without bootstrap   |
| User stop        | lift → Off   | lift → Blocked | SIGTERM, system running, no marker | SIGTERM, `willshutdown=0`, no marker |
| Uninstall        | lift → Off   | lift → Off     | SIGTERM + uninstall marker         | SIGTERM + uninstall marker           |
| Root crash       | keep         | keep           | no handler runs                    | no handler runs                      |
| Worker crash     | keep         | keep           | worker exit status                 | worker exit status                   |
| Service restart  | keep         | keep           | SIGUSR1                            | –                                    |
| Upgrade          | keep         | keep           | SIGTERM + upgrade marker           | SIGTERM + upgrade marker             |
| Reboot, poweroff | keep         | keep           | SIGTERM, system stopping           | SIGTERM, `willshutdown=1`            |

Root classifies the stop at the first stop signal, before any teardown. Lifting needs positive
evidence: a failed or slow (over 2 s) lookup keeps. The uninstall marker wins over every other
input, the upgrade marker over the system state. With nothing secured and lockdown off, every stop
ends Off.

- **Linux:** `systemctl is-system-running` reads `running` or `degraded` on a user stop and
  `stopping` during reboot and poweroff; anything else is unknown. SIGUSR1 is the service's
  restart signal: root keeps. Stop and restart signals reach root only; root stops the worker over
  its socket, and the worker handles no signals.
- **macOS:** `sysctl kern.willshutdown` reads 1 during shutdown and restart, 0 otherwise. A
  `launchctl kickstart -k` therefore reads as a user stop and lifts.
- **Unreadable state** keeps on every stop but uninstall, until root writes the file again.

## Installer requirements

**Markers.** Packages stop the service with `stop` + `start`, never `restart`, so only a marker tells
an upgrade from a user stop.

| Item         | Upgrade marker                                  | Uninstall marker                             |
| ------------ | ----------------------------------------------- | -------------------------------------------- |
| File         | `upgrade-pending`                               | `uninstall-pending`                          |
| Dir          | `/var/lib/gnosisvpn`, macOS `/var/db/gnosisvpn` | same                                         |
| Linux writer | deb prerm `upgrade`; rpm `%pre`                 | deb prerm `remove`; rpm `%preun` when `$1=0` |
| macOS writer | pkg `preinstall`                                | uninstall script                             |
| When         | before the package stops the service            | before the uninstaller stops the service     |

Root reads the markers at SIGTERM and deletes both at every start, so a stale marker never turns a
later stop into a keep or a reboot into a lift. A purge uninstall deletes `killswitch.json`.

**Linux unit** `gnosisvpn.service`:

- `StateDirectory=gnosisvpn` for the persisted state.
- `RuntimeDirectoryPreserve=yes`, so the teardown record outlives a crashed root until reboot.
- `RestartKillSignal=SIGUSR1`, so a restart keeps the block.
- `KillMode=mixed`, so stop signals reach root only. With the default `control-group`, systemd's
  cgroup sweep kills root's `systemctl is-system-running` child, and the stop reads as unknown and
  keeps.
- Log rotation sends SIGHUP with `systemctl kill --kill-who=main`, so it reaches root only.

**Linux early-boot unit**, shipped next to the service (see [Early-boot block](#early-boot-block)):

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

`After=nftables.service` matters: a `flush ruleset` in the distribution's nftables config would wipe
the table otherwise.

## Startup

1. Take the daemon lock. Set up the worker identity: on Linux attach the mark program to the worker
   cgroup, on macOS check that the worker gid is unclaimed. Either failing stops root.
2. Delete both installer markers, read `killswitch.json`.
3. Secured, lockdown or unreadable: keep the firewall the previous root left. Otherwise reset it.
4. Sweep routing leftovers (LAN bypass routes, the worker's WAN route, blackholes, DNS). They belong
   to a dead tunnel; the reconnect rebuilds them.
5. Secured, lockdown or unreadable: apply Blocked at once, tailnet shut. Blocked needs only the state
   file (LAN rules included), the firewall and the worker identity, no config and no network
   interface.
6. Read the config, open the socket, start the routing actor.
7. Secured, lockdown or unreadable: hand Blocked to the routing actor, which lets the tailnet through
   when allowed and re-asserts the block on network changes.
8. Secured: restore owner, mode and target, start the idle countdown with the saved keepalive as
   StartClient does, then spawn the owner's worker, which reconnects to the target.

The worker dies with root on both OSes, so step 8 runs after every root crash.

## Worker exits

Root decides by the worker's exit status, never by a message from it.

| Exit                       | Secured                                  | Not secured     |
| -------------------------- | ---------------------------------------- | --------------- |
| clean, no stop requested   | respawn at once                          | respawn at once |
| permanent code (see below) | Blocked, `WorkerFailed`                  | forget owner    |
| any other code or a signal | Blocked, respawn after a backoff         | forget owner    |
| spawn failed               | Blocked, `WorkerFailed { start_failed }` | forget owner    |
| requested stop             | forget owner                             | forget owner    |

- Every Blocked here applies the closed rules, also when the worker died before it armed the killswitch.
- The backoff starts at 1 s, doubles up to 30 s and has no limit. Reaching Connected resets it.
- Under `WorkerFailed`, owner and target stay. Root keeps no retry of its own: each `StartClient`
  respawns the worker, so it recovers once the cause is fixed outside Gnosis VPN. Connect needs a
  running worker and never respawns one. Status
  keeps `WorkerFailed` through failed attempts, each updating the `cause`, until the respawned worker
  arms the killswitch for the persisted target. Disconnect lifts it.
- Root logs the failure when it starts or its cause changes; identical repeats log at debug.
  A worker respawned under `WorkerFailed` logs its startup and failure at debug until its core starts,
  and root logs one line when it recovers.

Permanent exit codes are the sysexits a respawn cannot fix until the user acts. `WorkerFailed`
carries a typed `cause`, so user interfaces show a plain message without parsing text; the detail goes to root's log.

| Exit code | Meaning                                                   | `cause`                        |
| --------- | --------------------------------------------------------- | ------------------------------ |
| 73        | user data unavailable, e.g. a locked home                 | `data_unavailable`             |
| 77        | identity, its file permissions or the worker gid rejected | `identity_rejected`            |
| 64, 78    | usage or configuration rejected                           | `invalid_config { exit_code }` |
| –         | root could not start the worker                           | `start_failed`                 |

A locked encrypted home at boot therefore stays Blocked with `data_unavailable`. After login, the
next `StartClient` respawns the worker for the persisted owner.

## Early-boot block

`gnosisvpn.service` starts after `network-online.target`, too late to block anything before the
network comes up.

- **Linux:** the early-boot unit runs `gnosis_vpn-root --early-boot-block` before
  `network-pre.target`. With a secured, lockdown or unreadable state it applies Blocked and exits
  (its worker rule matches nothing yet: no mark program is attached before the service starts);
  otherwise it touches nothing, so users who never connected see no boot-time block. The LAN rules
  follow the persisted `lan_lockdown`; an unreadable state blocks the LAN too. The unit orders
  before `network-pre.target` but cannot make networking wait for its success: if nft fails at boot,
  root's own startup block fails the same way.
- **macOS:** there is no early-boot block; launchd has no equivalent of `network-pre.target`. The
  firewall a previous root left stays across a service restart; after a reboot, root applies Blocked
  right after its worker identity check.

## Worker egress identity

The worker gets out by who sends: a socket mark set by a BPF program on its cgroup (Linux), its
effective gid (macOS). Its routing follows the same identity: the mark selects the worker's table
(Linux), and every worker socket is bound to the WAN interface (macOS). No rule or route names a
peer, Blokli or DNS server address. The worker resolves its own names in-process with the WAN link's
servers. Details in [worker-egress-identity.md](worker-egress-identity.md).

## Lockdown and LAN lockdown

| Setting         | Off             | Blocked       | Connecting    | Connected     |
| --------------- | --------------- | ------------- | ------------- | ------------- |
| `lockdown`      | becomes Blocked | a reason      | –             | –             |
| `lan_lockdown`  | –               | LAN rules off | LAN rules off | LAN rules off |
| `allow_tailnet` | –               | tailnet dark  | with a tunnel | tailnet open  |

- **Lockdown** is Blocked while disconnected, with the same worker identity, so Connect needs no
  extra hole: the worker's `KillswitchLockdown` moves it to Connecting. Disconnect, StopClient and a
  user stop clear `secured` and return to Blocked, not Off. Only switching lockdown off, or
  uninstall, reaches Off.
- Switching lockdown on or off leaves a connection, a reconnect and an unreadable state alone.
- Disconnect under lockdown also clears `WorkerFailed`: the block reason becomes `Lockdown`, and
  `StartClient` spawns again.
- **LAN lockdown** drops the LAN accept rules and the RFC1918 bypass routes, on both OSes. Only
  loopback, the worker, DHCP and NDP reach the LAN outside the tunnel, the gateway included.
- A LAN lockdown change applies the rules at once (on macOS with a pf state flush, so no LAN flow
  outlives it) and, while a tunnel is up, reconnects through the network-change path so the routes
  are rebuilt.

## Tailnet

With `allow_tailnet` on, tailnet traffic (peers, MagicDNS, the node's control and DERP connections)
works **while a tunnel is up**: `GatewayOnly` or `Open`. Blocked and the `Closed` step keep the
tailnet dark, since tailscaled would forward MagicDNS to the WAN. Tailscale exit nodes are not
supported.

**Tailnet interface:** the up tun link, other than ours, whose global addresses all lie in
`100.64.0.0/10` or `fd7a:115c:a1e0::/48` (Linux default `tailscale0`, macOS a `utunN`). Root looks
it up on every rule apply, so a tailnet that comes up later is picked up by the link event's
re-apply.

**Linux:** two accept pairs in our table on the tailnet interface: output to and input from
`100.64.0.0/10` and `fd7a:115c:a1e0::/48`. tailscaled's control and DERP traffic rides our tunnel,
so no WAN exemption is needed.

**macOS:** the Tailscale network extension binds its control and DERP sockets to the WAN interface,
so it needs a route and a pass.

- The scoped WAN default the worker's bound sockets need already serves these sockets.
- Passes to and from `100.64.0.0/10` and `fd7a:115c:a1e0::/48` on the tailnet utun, never the whole
  utun: system DNS would follow it out of our tunnel.
- `pass out quick on <wan if> proto tcp to <server> port 443 user root`, and the same for UDP 3478,
  per control or DERP server. `user root` keeps desktop processes off these addresses.
- **Control/DERP set:** while it connects or is connected with `allow_tailnet` on, the worker reads
  the control URL (`tailscale debug prefs`) and the DERP map (`tailscale debug derp-map`) every 60 s,
  each call bounded by 5 s, from the standalone app's CLI or `tailscale` on PATH. It resolves the
  hosts with its WAN resolver (pinned DERP addresses need no lookup) and sends the set to root on
  change. Root keeps only public unicast addresses. Only read-only `debug` subcommands are run.
- When the set shrinks, root kills the pf states to the dropped addresses along with their pass
  rules, so an established DERP flow cannot outlive its rule. Turning the tailnet off clears the
  main anchor's states.

**Setting changes** re-apply the rules at once; a live tunnel reconnects, so the Linux resolv.conf
rules follow. Root hands the setting to the worker in `SpawnParams` and as
`RootToWorker::AllowTailnet`.

**Connect refusal:** another VPN's up tunnel refuses the first connect with `OtherVpnActive`. With
`allow_tailnet` on, the tailnet link does not count.

**Tailscale installed:** `Status.killswitch.tailscale_installed` says whether Tailscale is on the
host, so an `allow_tailnet` toggle that would do nothing can be greyed out. Root computes it on every
Status from file presence alone, with no process or CLI call:

- Linux: `tailscaled` in `/usr/sbin`, `/usr/bin`, `/usr/local/sbin`, `/usr/local/bin` or
  `/run/current-system/sw/bin`, or a `tailscaled.service` unit in `/etc/systemd/system`,
  `/usr/lib/systemd/system` or `/lib/systemd/system`.
- macOS: `/Applications/Tailscale.app`, or `tailscale` in `/opt/homebrew/bin` or `/usr/local/bin`.

It says nothing about whether tailscaled runs or is logged in. A UI should grey the toggle out only
while it is false and `allow_tailnet` is off, so a user can always switch it off.

## DNS

- **Port 53/853 drop:** TCP and UDP to ports 53 and 853 are dropped outside the tunnel, after the
  tunnel and tailnet accepts and before DHCP, NDP and LAN, in both LAN modes. Loopback (stub
  resolvers), the open tunnel, MagicDNS on the tailnet and the worker still pass, so no resolver but the tunnel's or the worker's is asked.
- **resolv.conf** on hosts where no resolver manager owns it: root rewrites the file and keeps a
  backup. Another tool that also backs up and restores the file would cross backups with it, so:
  1. Restore writes the backup back only while the file carries our marker line or is Tailscale's. Otherwise a
     later writer owns the file: the backup is dropped and the file left alone.
  2. When another writer replaces the file while connected, its version, minus our lines, becomes
     the new backup, and root writes the tunnel servers again. A restore hands back the newest
     original. Tailscale's file never becomes the backup.
- **Tailscale's file** is one containing `generated by tailscale`, tailscaled's own ownership test.
  While it owns `/etc/resolv.conf`, tailscaled keeps the file it replaced in
  `/etc/resolv.pre-tailscale-backup.conf`, forwards MagicDNS misses to that file's servers, restores
  it on stop and, from version 1.94, re-takes the file whenever another writer replaces it. Around
  it:
  1. Connect over Tailscale's file takes tailscaled's backup as the original (empty when it has
     none) and writes our file from it, never with Tailscale's header. tailscaled re-takes the file,
     so our file becomes its backup and the tunnel servers its upstream.
  2. With `allow_tailnet` on, a re-apply leaves Tailscale's file in place: tailnet names resolve at
     `100.100.100.100`, public names go to the tunnel servers through the tunnel. With it off, the
     tailnet is dropped, so the re-apply writes our file from the backup.
  3. Disconnect writes the host original over Tailscale's file too. tailscaled re-takes it with the
     host file as its backup, so its later stop restores the host file, not our servers.
- Before 1.94, tailscaled does not re-take a replaced file: MagicDNS is replaced by the tunnel
  servers, or missing after a disconnect, until tailscaled next sets DNS. With `allow_tailnet` off,
  tailscaled 1.94+ re-takes our file up to 10 times in a row, then leaves ours. Either way the host
  file is what remains once both have stopped.
- systemd-resolved needs neither: the tunnel link's `~.` routing domain coexists with other links'
  domains, and restore is exact.

## Rule order

Output chain; pf mirrors it with `quick`.

1. loopback accept
2. worker identity accept (on macOS in its own anchor ahead of the main one, see
   [pf states](worker-egress-identity.md#macos-worker-gid))
3. tunnel verdict: `Open` accepts the tunnel; `GatewayOnly` accepts the gateway and drops the rest
   of the tunnel
4. tailnet accept (a tunnel up and `allow_tailnet`)
5. DNS 53/853 drop
6. DHCP, NDP
7. LAN (unless `lan_lockdown`)
8. policy drop

DHCP, NDP and LAN match any interface, so the tunnel verdict must come first.

## IPC and Status

`PROTOCOL_VERSION` is 12.

```rust
// Request, owner-gated like StopClient; changes only the settings given, none just reads them
SetKillswitch { lockdown: Option<bool>, lan_lockdown: Option<bool>, allow_tailnet: Option<bool> },
// Response
SetKillswitch(SetKillswitchResponse),
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SetKillswitchResponse { Applied { settings: KillswitchSettings }, StateUnreadable }

// Status
pub killswitch: KillswitchStatus,
pub struct KillswitchStatus { pub policy: Policy, pub settings: KillswitchSettings, pub tailscale_installed: bool }
pub struct KillswitchSettings { pub lockdown: bool, pub lan_lockdown: bool, pub allow_tailnet: bool }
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
}
```

- Root writes `Status.killswitch` on every Status it forwards from the worker and on every Status it
  answers itself while no worker runs.
- `Reconnecting`: a connect is in force and no worker serves it yet.
- `SetKillswitch` takes optional fields, so two callers never overwrite each other's change and ctl
  needs no Status read first.
- ctl: `gnosis_vpn-ctl killswitch [--lockdown on|off] [--lan-lockdown on|off] [--allow-tailnet on|off]`.
