# CI

Workflows live in [.github/workflows](../.github/workflows).

## Binaries

- `pr.yml` builds x86_64-linux on every PR. aarch64-linux and aarch64-darwin need the
  `binary:aarch64-linux` / `binary:aarch64-darwin` label, or `binary:all`; adding a label re-runs
  the workflow.
- `merge.yaml` builds every architecture after merge, so a darwin break first shows as a red check
  on an already merged PR. `gh run list --workflow merge.yaml` finds where it started.

## System tests

`System tests` in `pr.yml` runs only in the merge queue (it uses a funded node identity), against
piz-palu-prod, from [gnosis_vpn-system_tests](../gnosis_vpn-system_tests). Its job summary (steps,
exit ranking, probes, connect timeline, smoke test, PIX stats) renders only there.

Phases and their timeouts are constants at the top of
[workflow.rs](../gnosis_vpn-system_tests/src/workflow.rs): service → safe → node running → run
funding → exit discovery → readiness and quick probes → connect → smoke test → PIX funded →
disconnect.

Reading a red run:

- Find the phase the log died in: grep `gnosis_vpn_system_tests` for its phase lines and diff the
  timestamps against a green run. Progress inside readiness is under `gnosis_vpn_lib::probe`.
- **Lost runner:** job `failure`, every step's `conclusion` null, annotation "The hosted runner
  lost communication with the server", log stopping mid-phase. One isolated loss: rerun once.
  Repeated losses: pull the logs and compare; don't wave them off as infra.
- A red smoke step can come from a testenv script bump (`vpn-smoke-test`), not the client.
- A lone `pix chunks not paid within 600s` has been network-side PIX lag; rerun once.
- Network-side protocol drift shows as every exit failing at once; check the exit pin
  ([hopr-integration.md](hopr-integration.md#compatibility-with-a-deployed-network)).
- Compare `gh run list --workflow pr.yml` across branches before blaming a PR.

Runner build: the runner talks IPC only. Keep `gnosis_vpn-lib` and edgli out of its dependencies,
or every lock change rebuilds the whole dependency layer (~13 min instead of ~4).

## Logs

`gh run view --job <id> --log` returns nothing until the whole run finishes. Read a finished job
mid-run with `gh api repos/<owner>/<repo>/actions/jobs/<job-id>/logs`; the job id is the last
number in the check link.

## CodeQL

Default setup (actions + rust), not a checked-in workflow. The `CodeQL` check passes once the
actions upload lands; the Rust analysis follows 11–17 min later, and until then the PR shows
"Code scanning is still expecting 1 result". Superseded heads keep scanning; default setup allows
no cancellation.

## Audit

- Run `nix run -L .#audit` (nix-lib's `mkAuditApp`); the devShell has no `cargo audit`, and an
  ad-hoc `nixpkgs#cargo-audit` runs another version and config.
- Ignores live in [.cargo/audit.toml](../.cargo/audit.toml) and match the advisory id, not the
  crate version: grep the lock for every version of the crate before ignoring, and bump any
  fixable copy in the same PR.
- Don't list `informational_warnings`; it is an allowlist of kinds to show, not a downgrade.
- `[database] path` does not expand `~`; leave the block out.
- Single-crate lock bump without churn: hand-edit that package's `version` and `checksum` lines,
  then prove it with `cargo build --locked` and the audit. `cargo update -p --precise` may flip
  unrelated edges.
