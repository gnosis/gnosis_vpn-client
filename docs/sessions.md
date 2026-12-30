# HOPR sessions

A connection uses three HOPR sessions, all through the same exit. The connect order is in
[connection_sequence.mmd](connection_sequence.mmd).

| Session          | Kind | Target                  | Paid           | Lifetime            |
| ---------------- | ---- | ----------------------- | -------------- | ------------------- |
| Probe (bridge)   | TCP  | gvpn server at the exit | no             | per probed exit     |
| Relayer side-car | TCP  | `api.curvy.box:443`     | no             | per connect attempt |
| WireGuard        | UDP  | WG server at the exit   | yes (`UsePIX`) | per connect attempt |

## Probe session

- Opened by the probe (`probe.rs`) when an exit is probed or targeted. Checks version, ping and
  load, then counts as ready.
- A connect starts only on a ready probe. The WG public key is registered over it, and a
  disconnect unregisters over it.
- It stays open while a connection, a disconnect or a waiting target uses it.
- A quick probe (list sweeps) opens a short, unbalanced session; a probe starting meanwhile
  adopts it instead of opening a second one.

## Relayer side-car

- Carries every Curvy relayer call: fee quote, allocate, proof submit.
- Opens first, alongside killswitch lockdown, WG keys and registration, so the deposit never waits
  for the tunnel it pays for.
- Bound to a local port fixed per worker start. edgli resolves `api.curvy.box` to that port; TLS
  still checks `api.curvy.box`. One connection is reused for all calls.
- Free at the exit: the allow-list admits the target and the admission rule does not enforce PIX.
  Its SURBs come from their own `relayer` tier.
- PIX deposits are held while the killswitch is armed and no side-car is open
  (`pix_deposits_held`).

## WireGuard session

- Opened after registration and the side-car, spliced into the NepTUN pump.
- The exit asks for the deposit on this session. The payment then runs over the side-car.
- Until the exit serves the session, the killswitch lets only the gateway through, and the
  worker pings it (`AwaitingPayment`). The first answer confirms the payment; then the tunnel
  opens to user traffic.
- Later chunks follow the same path. A late one shows as an in-session stall.

## Failure and teardown

| Event              | WireGuard       | Side-car         | Held deposits        | Probe                  |
| ------------------ | --------------- | ---------------- | -------------------- | ---------------------- |
| Attempt fails      | reopened        | closed, reopened | held through backoff | kept                   |
| Retries exhausted  | worker restarts | worker restarts  | lost with the worker | worker restarts        |
| Disconnect         | closed          | closed           | dropped, refunded    | unregisters, then free |
| Reconnect in place | reopened        | closed, reopened | dropped, refunded    | kept                   |

A deposit already inside the pool's `allocate` is past the hold: if the attempt fails, it can
still pay for the closed session once the next side-car is up.

## Rules

- **Close what you open.** Every path that opens a session (bridge, WireGuard, ping) reaches its
  close on success, failure and timeout. A timeout may bound a call made _through_ a session,
  never the future that also owns its close. Dangling sessions take long to be collected at the
  exit.
- **Tear down on the snapshot.** Only `connection::up::Up` and `connection::down::Down` hold a
  `Destination`; teardown uses that copy, not a fresh lookup. Everything else holds an id and
  resolves the current entry when it acts.

## Destinations

- Identity is `ExitKey { address, routing }`
  ([destination.rs](../gnosis_vpn-lib/src/connection/destination.rs)); `same_exit()` compares
  it. `meta` and `source` are display state a discovery tick rewrites: keep them out of identity
  and reconnect decisions.
- Discovery and config meet on `(address, path)`. A discovered exit sits at `DEFAULT_HOPS`; a
  configured entry at another path is a separate destination beside it.
- Values resolve per key: destination config, then the exit's published value, then the global
  `[connection.*]` default. `(c)` in `status` marks an overridden value.
- `connect_id` is the handle `status` shows and `connect` takes. Configured: the TOML key, always.
  Discovered: the slugged published name plus `-<discriminator>` (FNV-1a over the key, pinned by
  a golden test, never `DefaultHasher`). A published rename moves the id. A bare exit address also
  resolves while it names exactly one destination; the target is always stored as the connect id.
- Daemon and ctl ship as one version and the socket negotiates none: new wire fields need no
  `#[serde(default)]`.

## Disconnect

- `UNREGISTER_BUDGET` (15 s, [down/runner.rs](../gnosis_vpn-lib/src/connection/down/runner.rs))
  bounds only the unregister, so the bridge still closes.
- A failed unregister is kept as `PendingUnregister` and re-run as a down runner on its stored
  `Down` at the next connect to the same exit, for `PENDING_UNREGISTER_TTL` (8 min, the server's
  GC window). It leaves `ongoing_disconnections`, so status doesn't show it until the retry runs.

## Reconnect in place

`Core::reconnect_in_place` ([core/mod.rs](../gnosis_vpn-lib/src/core/mod.rs)) is the one path
for client-triggered reconnects.

- `Resume` carries the destination, the WireGuard key and the paid pseudonym. Re-registering a
  known key returns the exit's existing peer and address, so nothing else is carried. User
  actions (connect, disconnect, switch) rotate the key; client triggers keep it. A connect to the
  active destination answers `AlreadyConnected` and keeps it too.
- `wg_tunnel::Error::Tun`, `PumpExit::TunClosed` and a pump that misses `PUMP_STOP_BUDGET` (5 s)
  drop the device; session and engine errors keep it.
- Device reuse leaves peer bypass routes to the announced-peers loop.
- Flows survive a resume if the outage stays under the server's send timeout (about 60 s);
  measured blackouts of 45 s kept a download alive, 75 s killed it.

## Stall detection

- WireGuard counters are sampled every 4 s (`STATS_SAMPLE_PERIOD`,
  [pump.rs](../gnosis_vpn-lib/src/wg_tunnel/pump.rs)).
- Inbound flat while outbound grew for `COUNTER_STALL_RECONNECT` (20 s) reconnects in place
  ([up/mod.rs](../gnosis_vpn-lib/src/connection/up/mod.rs)). About 12 h of 1 s field pings showed
  every gap ≥ 26 s was an outage and every gap ≤ 15.6 s healed itself.
- Two exceptions keep the tunnel up instead: a stall while the exit awaits PIX payment and still
  answers is held (`judge_stall`, [up/mod.rs](../gnosis_vpn-lib/src/connection/up/mod.rs)), and
  nothing reconnects while the node is out of data (`out_of_data`, [core/mod.rs](../gnosis_vpn-lib/src/core/mod.rs)).
- A failed attempt out of data waits for a top-up instead of a retry timer (`needs_data`), unless it
  has a paid session to resume.
- Runs past `COUNTER_STALL_MARKER` (16 s) log `inbound stall ended on its own … crossed_marker`;
  count those before lowering the trigger.
- The ping-strike path (10 s interval, 15 s timeout, 3 failures) stays as the idle-tunnel
  fallback.
- neptun (pinned in [Cargo.toml](../Cargo.toml)) counts handshake bytes in `rx_bytes` and starts
  its own handshake 15 s after an unanswered packet, which ends a stall on a healthy path before
  the 20 s trigger. Persistent keepalive is 25 s
  ([tunnel.rs](../gnosis_vpn-lib/src/wg_tunnel/tunnel.rs)).
