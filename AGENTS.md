# gnosis_vpn-client

Root service (`gnosis_vpn-root`), unprivileged worker (`gnosis_vpn-worker`), CLI (`gnosis_vpn-ctl`), shared library (`gnosis_vpn-lib`) and IPC types (`gnosis_vpn-ipc`). Background lives in [`docs/`](docs/).

## Invariants

- **Killswitch never auto-lifts.** Only `disable_killswitch` (Disconnect, StopClient, a mode switch, a lifting service stop) lowers it. Crashes, restarts, upgrades and reboots keep it ([lift matrix](docs/killswitch-policy.md#lift-matrix)). No timeouts, stall limits or keepalive disarm; recovery runs with it armed. Never arm a partial policy ahead of the peer lookup: on macOS the first arm flushes PF states.
- **Target id is the user's intent.** `target_dest_id` (root) and `target` (core) hold the connect id, set when the worker accepts a Connect and cleared only by Disconnect/StopClient, a mode switch, a lifting service stop, losing an unsecured owner or keepalive expiry; never by connection trouble or a crash. Resolve it live via `by_connect_id`; never cache it as a key or `Destination`.
- **Close what you open.** Every HOPR session reaches its close on success, failure and timeout. Bound the remote call, never the future that owns the close.
- **Tear down on the snapshot.** Teardown uses the `Destination` stored on `connection::up::Up` / `connection::down::Down`, not a fresh lookup.
- **Answer every socket command.** Each worker-ending path drains `pending_responses` with `answer_pending`, using the response that matches what happens next (`WorkerRestarting` vs `WorkerOffline`). Callers wait without a timeout.
- **Settle every handoff in `Results` arms.** No early `return` in a core `Results` arm: compute the decision, then run the existing steps. A discarded quick probe still leaves the checking state and calls `Probe::adopt(None)`.
- **Root does no unprivileged I/O.** DNS, HTTP and Blokli go through the worker; root stores what it reports.
- **Restart on changed spawn-time values.** When Blokli's address moves, the worker exits and root respawns it, rather than widening exemptions.
- **Everything stays in the tunnel.** No new WAN or killswitch exemptions for payment infra; exits offer a deposit free tier.
- **Destination = (address, path).** Config overrides discovery per value.

## Design rules

- Never auto-disconnect. On unrecoverable errors, stop retrying and surface the error in `Status`.
- The service has no notion of an app; the app only renders the daemon's `Status`.
- No legacy paths or migrations in the client. Relocations are rows in the toolkit's `gnosis_vpn-migrate` (`src/layout.rs`), run by the installer's postinstall.
- Required values fail startup loudly: no fallback constants, one source per derived value.
- Deployment endpoints live in typed config, validated at parse time. Policy that differs from the upstream preset goes in the installer's per-network configs, never a client constant.
- Logging never stops a process: an unopenable log falls back to stdout/stderr with one notice.
- Never raise log levels, field disks are capped. Use state-change lines, bounded summaries or telemetry.
- Platform cfgs name the OS (`target_os = "linux"` / `"macos"`): no `not(...)`, no fallback stubs.
- No sudoers files or permission groups. Connect and disconnect never need admin.
- One recovery path: a broken session goes through the existing teardown/reconnect. Gate on known state, not attempt-and-fallback.
- Prefer the simplest policy; skip extra caps, cooldowns and smoothing when today's behaviour is the unguarded worst case.
- Behaviour every edge node needs identically (e.g. the mixer) is pinned in edgli, not a client setting.
- Dependents (app, testenv, fleet) adapt after a change ships; they don't shape its design.

## Code

- Avoid `unsafe`: find a safe type first.
- Libraries return typed `thiserror` errors, classified in the crate that owns the types; `anyhow` only in binaries and tests.
- Two valid outcomes are a named enum, not `Result`. Backoffs go through `backon`. Prefer `const` tables over lazily parsed data.
- Config-file comments state only the hidden fact, such as an exception.
- A close-on-drop guard owns its resource to the end: no `disarm`, no handing the value back, one guard per resource.
- Fire-and-forget signals use `CancellationToken`, not `oneshot::Sender<()>`.
- When both ends of a protocol are ours, choose a type that can't hold the bad value over validation (e.g. durations are whole `u64` ms).
- Tests supply real dependencies (tempdir, generated identity); no constructor seams just for tests.
- Env-var reads ship without env-mutating tests: `set_var` is `unsafe` on edition 2024.
- New config keys go into `config/v7.rs` only. v6 shares v7's `Connection`, so leave the key out of `v6::wrong_keys` (it gets reported) and clear it in v6's `TryFrom`.
- `gnosis_vpn-ctl` status lines show concrete facts: values, when they were measured, which way they move, and assumed defaults.

## Workflow

- Justfile recipes stay thin and call `scripts/<name>.sh`, since treefmt only lints `.sh` files.
- Per-network client configs live in the installer repo (`gnosis/gnosis_vpn`, `linux/resources/config-<network>.toml`). Copy from there, not from `documented-config.toml`.
- On an `outputHashes` merge conflict in `nix/gnosisvpn.nix`, keep the entries that match the merged `Cargo.lock`, since both sides already hold valid hashes. Prefetch (`scripts/update-nix-git-hashes.sh`) only for a rev that exists nowhere in the tree. Check every key against the lock afterwards: a stale key only shows up as an evaluation warning.
- Hoprnet stack bumps follow the [`bump-hopr-stack`](.agents/skills/bump-hopr-stack/SKILL.md) skill.
