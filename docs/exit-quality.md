# Exit quality

Every routable exit gets one score from 0 to 100 (`exit_quality.rs`). The status list sorts
destinations by it, best first, and whoever picks an exit takes that order.

## Score

The score is a weighted mean of linear 0–1 curves, one per input. An input with no measurement
counts as its curve's `missing` value, so scores compare across exits whether or not optional data
exists. Weights, curves and ages are set in `[exit_quality]` (see `documented-config.toml`).

| Input                      | Source                                         | Default weight | Zero → full points |
| -------------------------- | ---------------------------------------------- | -------------- | ------------------ |
| `path_value`               | graph walk, weaker of the two legs             | 0.36           | 0.0 → 0.25         |
| `status_rtt_ms`            | quick probe or live probe                      | 0.24           | 250 → 175 ms       |
| `last_session_mib_per_sec` | p90 busy rate of the last session              | 0.40           | 0.1 → 0.5 MiB/s    |
| `free_slots_share`         | exit status                                    | 0              | 0.0 → 0.5          |
| `load_per_core`            | exit status                                    | 0              | 1.0 → 0.25         |
| `exit_channels`            | local node database, read once per quick probe | 0              | 5 → 10             |

- A check older than `quick_probe_max_age` no longer feeds the score.
- The last session fades toward its `missing` value with `last_session_half_life`.
- `confidence` is the share of weight that was measured rather than assumed.
- Each input shows the points it counts, assumed or faded included, so the lines add up to the score.

## Design decisions

These are settled. Each one names the evidence or the reason, so a reviewer can tell an
intended trade-off from a bug.

### Defaults

The defaults are chosen on real sessions (rounds 1–6) by the share of session pairs the score
puts in the right order, on mean, median and 10th-percentile throughput.

- **`path_value` gets full points at 0.25.** 90 % of sessions had a path value of 0.25 or more,
  and above that a higher value did not tell connectable exits apart.
- **`status_rtt_ms` gets full points at 175 ms, over a 75 ms ramp.** Moving full points from 150 to
  175 ms ranks the slowest sessions better. A 25 ms ramp (200 → 175) scored about the same but nearly
  doubled the score jitter for exits in the 175–200 ms band.
- **The weights stay.** A version without path weight ranked mean throughput better but the
  slowest sessions worse.
- **The weight-0 inputs stay at 0.** None of them explains what the score misses.

### Probes

- **Live probes tolerate single failures.** Any passing check resets the count, and 3 failures in a
  row reopen the probe (`REOPEN_AFTER_FAILURES`). Field logs: 83 % of failures were singles that
  passed on the next try, and they did not predict a failed connect.
- **One `checked_at` per live probe.** Any passing check refreshes it. Ping and load are not timed
  separately: a ping that keeps failing while load passes was never seen, and 3 failed pings reopen.
- **The live probe's ping RTT stands in for the quick probe's status RTT.** Both are the second HTTP
  request over a warm session; `/status` only adds a small reply and server time. The gap is
  negligible next to the 175–250 ms ramp.
- **The channel count is a local read.** `exit_channels` reads the node's own chain database, not
  Blokli or the network; it takes about 50 ms. It runs inside the quick probe budget on purpose.

### Route health

- **The latest check stands until the next one.** Without a live probe, a failed, incompatible or
  full check keeps its phase with no expiry. A running quick check (`quick_probing_since`) does not
  hide the result it refreshes.
- **Connect refuses only `NotAllowed`.** A kept `Incompatible` verdict may predate an exit upgrade,
  so the connection's own probe checks again before anything connects.

### Recent exits

- **`save` clears `unsaved` before writing.** One attempt per change, so an unwritable directory
  warns once. The file is only a hint.
- **Sample pairs spanning a pump restart or more than two sample periods are skipped** (sleep, clock
  step). The wall-clock `TunnelStatsSample.at` is enough for that.
- **A session ends on disconnect, shutdown, an abandoned resume or a switch to another exit.** A
  reconnect in place keeps it going.
- **No migration for `recent_exits.json`.** No released client wrote an older format.
