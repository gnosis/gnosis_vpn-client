# HOPR integration

What the client sets, reads and cannot reach in hopr-lib (via edgli). Read upstream source at the
pinned rev: take the sha from `Cargo.lock`, then `git show <rev>:<path>` in a local hoprnet clone.

## SURB balancing

- hoprd runs its own per-session balancer (PID control, 100 ms cadence) plus AIMD flow control
  (`transport/session/src/balancer/`, `protocols/session/src/flow_control.rs` in hoprnet). The
  client only moves two setpoints, `target_surb_buffer_size` and `max_surbs_per_sec`, through
  `SurbBalancerConfig`. PID gains are not exposed.
- **Startup ramp.** A connect moves the balancer from the ping tier to the main tier gradually;
  a jump floods the response buffer. `SurbRamp` in
  [up/mod.rs](../gnosis_vpn-lib/src/connection/up/mod.rs) is an absolute schedule from
  `started`, ticked by `surb_ramp_loop` ([core/runner.rs](../gnosis_vpn-lib/src/core/runner.rs)),
  paced by `[connection.surb_balancing.ramp]` (1 s / 20 s). The ramp is time-based only; WireGuard
  usage cannot be linked to SURB upstream.
- `update_surb_balancer_config` fails only when the session is gone (manager dropped, session
  evicted, or opened without balancing). Its warning is unthrottled on purpose: the tunnel-ping
  reconnect ends it within about 30 s. The ramp ticker also stops after its duration plus
  `RAMP_RETRY_SLACK_TICKS` (about 23 s by default), so silence alone doesn't mean recovery.
- `HoprSessionConfigurator` has no public constructor or trait, so code taking it cannot be
  unit-tested; keep the decision logic in free functions over plain values.

## Telemetry

The only live view into hopr-lib state is its in-process Prometheus text
([hopr/metrics.rs](../gnosis_vpn-lib/src/hopr/metrics.rs)), surfaced by `gnosis_vpn-ctl nerd-stats`.

- SURB gauges: `hopr_session_surb_buffer_estimate`, `_target_buffer`, `_rate_per_sec`,
  `_produced_total`, `_consumed_total`, labelled `{session_id}`. Match the label pair exactly;
  a substring match also hits `peer_session_id`.
- The buffer estimate is our dead reckoning of the exit's stock (produced − consumed). It drifts
  far above reality during return-path loss, and gauges refresh lazily, so idle tunnels show
  stale values.
- Received data: `hopr_session_transport_bytes_in_total{session_id}`. Consumed SURBs × 1452
  measures quota, not data.
- Strategies: edgli runs ChannelLifecycle and Pix (`start_telemetry_reactor`,
  [hopr/api.rs](../gnosis_vpn-lib/src/hopr/api.rs)). Only ChannelLifecycle reports live health;
  Pix always reads `Running`. Counters (`hopr_strategy_*`) need `hopr-strategy/telemetry`, which
  is why `gnosis_vpn-lib` depends on `hopr-strategy` directly. They register lazily: missing
  means "not reported", not 0. On an Entry only the PIX `deposits*` counters move, and they are
  node-wide; there is no per-session PIX outcome upstream.
- `wg_stats` in `nerd-stats` is neptun's own counter history (~4 s cadence), usable where OS
  interface counters are not.

## Path planner

- Knobs, units and defaults are documented in
  [documented-config.toml](../documented-config.toml) `[connection.path_planner]`.
  `min_paths_anonymity_floor` is a cap, not a floor, and `capacity_reference` counts single-hop
  tickets (upstream rustdoc says otherwise).
- The preset is `edgli::latency_path_planner_config` (floor `0`, pinned by
  `default_keeps_the_preset_floor` in [hopr/config.rs](../gnosis_vpn-lib/src/hopr/config.rs));
  installer-shipped configs set `3`.
- `HoprGraphPathSelector::select_path` returns `PathWithMetrics`. `total_latency_ms`,
  `min_probe_success_rate`, `min_ack_rate` and `fundable_tickets_floor` compare across exits;
  `cost` does not (it shrinks with hop count, and an unprobed edge costs the same as a
  half-working one).

## Compatibility with a deployed network

A client whose hoprnet pin speaks another wire level than the exits fails without a clear error:
either `invalid start protocol version` on every packet, or WireGuard session inits timing out
at 20 s with nothing in either log while the free TCP registration session still opens.

To check:

1. `gnosis_vpn-infrastructure` `inventory/<network>/group_vars/gnosisvpn_{exit,relayer}_nodes/vars.yaml`
   → `hoprd_version`, a release tag or `…-commit.<sha>` in the **hoprd** repo.
2. hoprd's `Cargo.toml` at that ref pins `hopr-lib` at a hoprnet rev.
3. In hoprnet, diff both directions:
   `git log <exit rev>...<client rev> -- protocols/start protocols/pix transport/session`. Empty
   means those paths match; it doesn't prove wire identity on its own.

The [`bump-hopr-stack`](../.agents/skills/bump-hopr-stack/SKILL.md) skill walks through this.

PIX: the exit adopts the geometry the client offers while its quota sits inside the exit's
`quota_range`; otherwise the entry logs `UnacceptablePixParams`. `[connection.pix.dimensions]`
overrides the client's offer when hoprnet defaults drift.

Blokli: `POST {"query":"{ version }"}` to the network's Blokli GraphQL endpoint returns the
`blokli-api` crate version. An `Unknown type` error on a subscription means our blokli-client is
newer than the server.
