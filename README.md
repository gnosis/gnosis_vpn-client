# Gnosis VPN Client

Gnosis VPN is a VPN solution build on top the HOPR mixnet. This repo contains
the system service and a control application. It is part of a larger project
consisting of:

- [Gnosis VPN App](https://github.com/gnosis/gnosis_vpn-app) handling user
  interface
- [Gnosis VPN Server](https://github.com/gnosis/gnosis_vpn-server) handling VPN
  server side

## Reporting Issues

We use **[Gnosis VPN](https://github.com/gnosis/gnosis_vpn)** repository as the
central hub for all user feedback.

### How to report an issue

1. Visit
   [Gnosis VPN Discussions](https://github.com/gnosis/gnosis_vpn/discussions)
   board.
1. Search existing Discussions and
   [Issues](https://github.com/gnosis/gnosis_vpn/issues) to see if your topic is
   already covered.
1. If not, start a new Discussion in the
   [Issues & Bug Reports](https://github.com/gnosis/gnosis_vpn/discussions/new?category=issues-bug-reports)
   category.
1. Provide as much detail as possible using the provided template.

The team will review all discussions and promote confirmed bugs or planned
features to actionable issues. This repository is reserved for tracking
actionable work on this component.

## General concept

The client offers three binaries, `gnosis_vpn-root`, `gnosis_vpn-worker` and
`gnosis_vpn-ctl`. The client system service (`gnosis_vpn-root`) runs with root
privileges and takes care of routing setup. It spawn the worker process
(`gnosis_vpn-worker`) which is responsible for the application logic. The
control application (`gnosis_vpn-ctl`) is used to manage the client and its
connections.

## Multi-user model

`gnosis_vpn-root` is the only privileged component; there is no service
account. Whoever runs `gnosis_vpn-ctl start-client` gets a worker running as
themselves, with state in their own per-user directories. The kernel reports the
caller's uid on the control socket, so nothing is configured for this.

- **One worker per machine.** While user A's worker runs (or is still shutting
  down), every other user's `start-client`, `status`, `destinations`, `connect`,
  … is answered with `InUseByOtherUser` (`gnosis_vpn-ctl` exits `NOPERM`).
  `ping` and `info` stay open to everyone; `info` reports the worker log
  directory only to the owner and root. The tunnel is machine-wide, so all local
  traffic uses A's connection while it is up.
- **Root may use anyone's worker, never own one.** `sudo gnosis_vpn-ctl status` and
  `stop-client` work on anyone's worker; `sudo gnosis_vpn-ctl start-client` is
  refused with `RootCannotOwnWorker`.
- **A failed spawn is a response, not an outage.** `start-client` answers
  `SpawnFailed { reason }` (exit `UNAVAILABLE`) and the service stays up.

### Per-user directories

The worker asks Blokli for `chainInfo.network` before it touches any state;
the name is never configured. Per user and network:

| Content                                          | Linux                                          | macOS                                                         |
| ------------------------------------------------ | ---------------------------------------------- | ------------------------------------------------------------- |
| identity `hopr.id`/`hopr.pass`, PIX state `pix/` | `~/.local/share/gnosisvpn/networks/<network>/` | `~/Library/Application Support/GnosisVPN/networks/<network>/` |
| safe cache `hopr.safe`                           | `~/.cache/gnosisvpn/networks/<network>/`       | `~/Library/Caches/GnosisVPN/networks/<network>/`              |
| worker logs `worker.log.YYYY-MM-DD`              | `~/.local/state/gnosisvpn/`                    | `~/Library/Logs/GnosisVPN/`                                   |

An empty `networks/<network>/` means a fresh identity is generated; `hopr.pass` is `0600`, the directories are
`0700`. The worker keeps seven daily log files; the root log
(`--log-file`) is root-owned and rotated by logrotate/newsyslog via SIGHUP as
before. A log file that cannot be opened never stops either process: it logs
to stdout instead and says so on stderr, and a failed reopen after SIGHUP keeps
the current file. Root's own runtime files (control socket, lock,
crash-recovery state) live in `/run/gnosisvpn/` on Linux and under `/var/run/`
on macOS.

## Development setup

1. _**Only for: Ubuntu 26.04 LTS**_ (TODO: remove once userspace wireguard is
   merged)

```
sudo tee /etc/apparmor.d/local/wg-quick >/dev/null <<'EOF'
# Local build: allow wg-quick to read the dev user's managed config.
/home/<VPN_USER>/wg0_gnosisvpn.conf r, # VPN_USER: e.g. gnosisvpn, gnosisvpnrotsee, gnosisvpnjura
EOF

sudo apparmor_parser -r /etc/apparmor.d/wg-quick`
```

2. Build binaries via: `cargo build` or `nix build .#gnosis_vpn-dev`.

3. Run the root binary with sudo and point it at the worker binary; the worker
   binary must be executable by whoever runs `start-client`:

```bash
> sudo RUST_LOG="debug" ./target/debug/gnosis_vpn-root -c <config.toml> \
    --hopr-blokli-url <hopr blokli url> --worker-binary ./target/debug/gnosis_vpn-worker
# or from nix build:
> sudo RUST_LOG="debug" ./result/bin/gnosis_vpn-root -c <config.toml> \
    --hopr-blokli-url <hopr blokli url> --worker-binary ./result/bin/gnosis_vpn-worker
```

4. From your own shell: `gnosis_vpn-ctl start-client 10m`. The worker runs as you,
   with state under your home (see [Per-user directories](#per-user-directories)).

### Worker configuration

- `GNOSISVPN_WORKER_BINARY` / `--worker-binary`: the worker binary to spawn.
  Defaults to `./gnosis_vpn-worker`.

### CoW Protocol orderbook

`GNOSISVPN_COW_API_URL` (or `--cow-api-url`) sets the CoW Protocol orderbook the
gasless xDAI refuel talks to. Defaults to `https://api.cow.fi/xdai/api/v1`; point
it at `https://barn.api.cow.fi/xdai/api/v1` for CoW's staging orderbook.

### OpenTelemetry metrics export

The worker can push the node's metrics to an OTLP collector. It is off unless one of the
endpoint variables below is set in root's environment, which root hands on to the worker.
Without them the metrics are only available through `gnosis_vpn-ctl telemetry`, which
prints the same metrics as Prometheus text whether or not the export is on.

| Variable                              | Meaning                                                                                |
| ------------------------------------- | -------------------------------------------------------------------------------------- |
| `OTEL_EXPORTER_OTLP_ENDPOINT`         | Collector base URL, for example `http://localhost:4318`. Enables the export.           |
| `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` | Metrics-only endpoint, used as given. Enables the export.                              |
| `OTEL_EXPORTER_OTLP_PROTOCOL`         | Only `http/protobuf` (the default) is supported; anything else disables the export.    |
| `OTEL_EXPORTER_OTLP_METRICS_PROTOCOL` | Same, for metrics only. Takes precedence over the generic one.                         |
| `OTEL_EXPORTER_OTLP_HEADERS`          | Extra request headers, such as `authorization=Bearer ...`.                             |
| `OTEL_EXPORTER_OTLP_TIMEOUT`          | Export request timeout in milliseconds.                                                |
| `OTEL_METRIC_EXPORT_INTERVAL`         | Push interval in milliseconds. Defaults to 60000.                                      |
| `OTEL_SERVICE_NAME`                   | `service.name` resource attribute. The SDK reports `unknown_service` when it is unset. |
| `OTEL_RESOURCE_ATTRIBUTES`            | Extra resource attributes, as `key=value,key=value`.                                   |
| `OTEL_SDK_DISABLED`                   | `true` turns the export off even when an endpoint is set.                              |

With `OTEL_EXPORTER_OTLP_ENDPOINT` the SDK appends `/v1/metrics`. The node address is
deliberately not attached as a resource attribute. A setup problem is logged as a warning
in the worker log and the worker runs on without the export.

The variables live in root's environment, so a package upgrade or service-unit rewrite can
drop them. That is by design: the export is an internal feature for end-to-end test
environments, which set them in a way the installer does not touch.

#### Killswitch

The export is ordinary worker traffic, so the killswitch applies to it:

- A collector on a private address (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
  link-local or IPv6 ULA) stays reachable while the killswitch is armed, as long as
  `lan_lockdown` is `false` (the default). This is the setup to use for a collector in the
  same network or Kubernetes cluster. Use its IP address, or a name that a
  resolver on a private address can answer (such as the cluster DNS): while the killswitch is
  armed, DNS queries to resolvers outside the private ranges are blocked.
- Any other collector is blocked while the killswitch is armed and no tunnel is up. Once the
  tunnel is open its traffic goes through the VPN, so the collector sees the exit's address.
  There is no setting to allow an extra public address.
- With `lan_lockdown = true` the private ranges are blocked too, and the export fails.

While the collector is unreachable the export fails and retries on the next interval; nothing
else in the worker is affected.

## Testing

### Unit tests

```bash
cargo test
```

## Installation

Use the latest
[installer](https://github.com/gnosis/gnosis_vpn/releases/latest).

Verify integrity before installing - see [SECURITY.md](./SECURITY.md).

## Idle shutdown

`gnosis_vpn-ctl start-client <duration>` shuts the worker down after it has been
idle for the given duration.

The idle countdown behaves as follows:

- **Idle**: countdown runs; worker shuts down when it reaches zero.
- **Connected**: countdown is suspended for the lifetime of the VPN tunnel.
- **Probing**: `probe <id>` suspends the countdown like a connection; `unprobe` resumes it unless a connection target is still set. A probe started during a quick check of the same exit takes over that session instead of opening a second one. The probe `connect` opens on its way in is implicit - it never suspends the countdown and closes again once the target is cleared.
- **Quick probing**: `quickprobe <id>` only resets the countdown like any other command - it is bounded and holds no session. It returns as soon as the check starts; its result is kept under the destination in `status`.
- **Disconnected**: countdown resumes from the full duration.
- Any other command to the worker (e.g. status) resets the countdown.

Example — shut down the worker after 10 minutes of idle time:

```bash
gnosis_vpn-ctl start-client 10m
```

## General usage

Check available params and env vars via:

`gnosis_vpn-root --help` `gnosis_vpn-ctl --help`

Diagnostic/ops scripts (connectivity smoke test, capacity/latency drain tour, WireGuard traffic sampling) live in [`scripts/`](scripts/README.md).

## Docker

`just docker-build` then `just docker-run`. The worker runs as the image's
`gnosisvpn` user (home `/var/lib/gnosisvpn`):

```bash
docker exec -u gnosisvpn gnosis_vpn-client gnosis_vpn-ctl start-client 10m
```

To use an existing identity, mount a writable directory holding `hopr.id` and
`hopr.pass` at `/var/lib/gnosisvpn/.local/share/gnosisvpn/networks/<network>/`
(`just docker-run` does this for `IDENTITY_DIR` and `NETWORK`). `<network>` is
what root logs at startup as `blokli network`.

### Migrating a pre-GNO-958 volume

The image does not migrate; native installs are migrated by the installer
through the toolkit's `gnosis_vpn-migrate`. With the container stopped, inside
the volume (formerly `/var/lib/gnosisvpn`):

```bash
net=.local/share/gnosisvpn/networks/<network>
mkdir -p "$net/pix"
mv .config/gnosisvpn-hopr.id "$net/hopr.id"
mv .config/gnosisvpn-hopr.pass "$net/hopr.pass"
mv curvy-pix.redb "$net/pix/curvy-pix.redb" # pending PIX deposits of that identity
rm -f .config/gnosisvpn-hopr.safe           # cache, rebuilt on start
chmod 0600 "$net/hopr.pass"
chmod -R go-rwx .local
```

## Branches

`main` is the only release line (hoprd v5); `release/hoprdv4` (hoprd v4) is
frozen. See [docs/branch-strategy.md](docs/branch-strategy.md).

## Dependency Updates

Renovate runs on Renovate's `schedule:earlyMondays` preset with a 14-day minimum
release age, so most PRs appear early Monday morning and only for packages that
have been released for at least two weeks.

Updates are grouped by ecosystem:

| Group               | What it covers                                        | Notes                                                                                                 |
| ------------------- | ----------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| `nix flake updates` | `flake.lock` inputs (nixpkgs, crane, rust-overlay, …) | digest/pinDigest updates; `pinDigests` disabled for the `nix` manager since nix pins via `flake.lock` |
| `github-actions`    | `.github/workflows` action refs                       | digest-pinned                                                                                         |
| _(individual PRs)_  | Cargo crates                                          | one PR per crate                                                                                      |

`prCreation: immediate` is intentional — CI only triggers on pull request
events, so waiting for branch checks would deadlock.

## Deployment

Show potential deployment targets:

`nix flake show`

Build for a target, e.g. `x86_64-linux` or `aarch64-linux`:

```bash
# For x86_64 (AMD64)
nix build -L .#binary-gnosis_vpn-x86_64-linux

# For ARM64
nix build -L .#binary-gnosis_vpn-aarch64-linux
```

These settle PIX through the Curvy pool (`pix-curvy`, the default). For testing against Exits built
with hoprd's `strategy-pix-test`, which settle to plain secp256k1 transfers, build the `pix-test`
variant instead: `nix build -L .#binary-gnosis_vpn-pix-test-x86_64-linux` or
`just docker-build-pix-test` (image `gnosis_vpn-client:pix-test`). The pool is fixed at build time
and never negotiated, so an Exit refuses every PIX session from a client built for the other one.

The resulting binaries are in `result/bin/`:

```
$ ls -l result*/bin/
result/bin/:
total 4752
-r-xr-xr-x 1 root root  4863367 Jan  1  1970 gnosis_vpn-root
-r-xr-xr-x 1 root root 14863367 Jan  1  1970 gnosis_vpn-worker
-r-xr-xr-x 1 root root  1740059 Jan  1  1970 gnosis_vpn-ctl
```
