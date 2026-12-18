# Scripts

`vpn-smoke-test.sh`, `vpn-drain-tour.sh`, `vpn-drain-report.sh`, and `wg-traffic.sh` moved to
[`gnosis_vpn-testenv/scripts`](https://github.com/gnosis/gnosis_vpn-testenv/tree/main/scripts).

## `update-nix-git-hashes.sh`

Syncs `nix/gnosisvpn.nix`'s `outputHashes` with `Cargo.lock` after a dependency bump.

## `blokli-exits.sh <network | url>`

Lists the live `gvpn:exit` registry entries with their metadata decoded from hex. Invalid publisher JSON shows up as
`invalid JSON:`.

## `blokli-curvy-fees.sh <network | url>`

Prints the live Curvy deposit fee (bps), protocol fee and wxHOPR gas. A direct shield nets
`gross - gross * deposit_fee_bps / 10000 - pendingNoteCommitment`, which sets the smallest workable PIX float.

Both Blokli scripts take a network name (`piz-palu-prod`) and derive the URL like the installer, or a URL, or
`GNOSISVPN_HOPR_BLOKLI_URL`.

## `fake-service.sh [ctl args]` (`just fake-service`)

Runs `gnosis_vpn-ctl` against the ipc `fake_service` example without root. Canned replies only: it checks formatting,
not data.
