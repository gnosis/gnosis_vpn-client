# Route health

Each exit carries a `RouteHealthState` ([protocol.rs](../gnosis_vpn-ipc/src/protocol.rs)), a
ladder where every phase passed the ones above it:

`not_allowed` → `no_route` → `routable` → `probing` → `check_failed` / `incompatible` / `full` →
`ready`

- Only a live probe reaches `ready`. Without one, the last quick probe still sets `check_failed`,
  `incompatible` or `full`; a passing quick probe leaves the exit `routable` (`checked_phase`).
- A connect is refused only in `not_allowed`; otherwise it waits for a route, then for a `ready`
  probe, and registers over that probe's session (`connect_step`,
  [core/mod.rs](../gnosis_vpn-lib/src/core/mod.rs)). Resumes are not gated.
- A slot we hold (connecting, connected or resuming to that exit) counts as free, because the
  exit's `/health` already counts our registration (`OurSlot`, `probe::free_slots`).
- Scoring and the settled trade-offs of each phase are in [exit-quality.md](exit-quality.md).

## Graph walk

`Hopr::walk_route` ([hopr/api.rs](../gnosis_vpn-lib/src/hopr/api.rs)) answers `no_route` vs
`routable`.

- It runs the session planner's own pipeline: `HoprGraphPathSelector::select_path` with the
  node's effective `path_planner` config, then `ValidatedPath::new` per candidate. Route health
  must agree with session planning, so mirror a planner detail by calling planner code, never by
  re-deriving it.
- Both legs are walked (`exit → me` is planned on its own); a session needs both.
- It is a prediction with the same selector: it says what the planner could pick, never what it
  picked.
- Blocking: it runs on `spawn_blocking` in [core/runner.rs](../gnosis_vpn-lib/src/core/runner.rs).

Signals not used yet, if `routable` needs more detail:

- A relaxed second walk (no penalty, no ack-rate floor, zero ticket value) separates "pruned by
  policy or funding" (self-healing) from "no path in the topology".
- `NetworkGraphView::edge` exposes per-edge staleness and QoS. `score() == None` means never
  observed; `Some(0.0)` means measured dead.
- An empty walk also covers "graph still warming up" and "our own node cannot route", both
  separable via `graph.node_count` and `contains_node`.

## Probes

Implemented in [probe.rs](../gnosis_vpn-lib/src/probe.rs). Core holds at most two live probes:
`connection_probe` (the target's exit) and `user_probe` (`gnosis_vpn-ctl probe <id>`).

- A live probe checks version (1 h), ping (10 s) and load (15 s); `[connection.health_check_intervals]`
  configures them. Repeated check failures reopen it.
- If opening the session keeps failing, a user probe gives up after `OPEN_RETRIES` (about 40 s) and
  Core removes it. A connection probe retries without bound, and so does a user probe a connection
  took over.
- A reopened probe must pass every check again before it reads `ready`.
- `unprobe` closes only the user probe; the connection's probe ends with disconnect.
- A probe whose exit's endpoints moved under it is stale (`probe_is_stale`): `ExitKey` excludes
  the endpoints, so a connect must not register over the old server.
- `quickprobe <id>` is fire-and-forget: Core answers `Checking` at once and the result lands in
  `status`. It opens a short session with no SURB balancing and no PIX, so it never disturbs a
  live probe or a connection. It exists for the app's exit list, which sweeps visible exits.
- A live probe starting while a quick check of the same exit runs adopts that session, but only
  when the bridge config is SURB-less and PIX-less (`quick_session_matches_bridge`): hopr-lib fixes
  both at session open.
- A discarded quick-probe result still clears `Checking` and answers any probe parked on it.
- A target or a user probe holds root's idle countdown (`sync_idle_hold`, [root main.rs](../gnosis_vpn-root/src/main.rs)).
