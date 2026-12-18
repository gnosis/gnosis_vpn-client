---
name: bump-hopr-stack
description: Bump the client's edgli (edge-client) and hoprnet git pins, keep nix outputHashes in sync with Cargo.lock, resolve outputHashes merge conflicts, and check the new hoprnet pin is wire-compatible with a deployed network. Use when asked to bump edgli/edge-client/hoprnet/hopr-lib, when a main merge conflicts in nix/gnosisvpn.nix, or when sessions time out against a network after a bump.
---

# Bump the HOPR stack

The client depends on edgli by `branch = "main"` and on hoprnet by `branch = "master"` (see `Cargo.toml`). Cargo treats
`?branch=X#sha` and `?rev=sha` as different sources, so never reintroduce a `rev` pin: hoprnet would be vendored twice.
Run everything in the devShell: `nix develop --command <cmd>`.

## 1. Move the lock

1. Pick the edge-client commit, then read the hoprnet sha edgli itself locks:
   `gh api 'repos/hoprnet/edge-client/contents/Cargo.lock?ref=<edgli sha>' --jq .content | base64 -d | grep 'hoprnet?branch=master'`.
2. Never `cargo update -p edgli` alone: it moves every hoprnet crate to the newest hoprnet master, not edgli's pin.
   Hand-edit the `edge-client.git?branch=main#<sha>` source lines in `Cargo.lock`, then
   `cargo update -p hopr-lib -p hopr-utils-session --precise <hoprnet sha>`. Default to edgli's hoprnet sha. The client
   may pin a newer hoprnet master commit on purpose (as in #1146); then edgli's sha must be its ancestor
   (`git merge-base --is-ancestor`), and say so in the PR.
3. Done when `grep -o 'git+https://github.com/hoprnet/[^"]*' Cargo.lock | sort -u` shows exactly one edge-client and
   one hoprnet source, and `cargo check --locked` passes.

`cargo update` may re-point ~a dozen unrelated crates with wide version ranges (`windows-sys`, `syn`, `getrandom`)
at another already-locked duplicate. No package is added or removed; leave that churn alone.

## 2. Sync `nix/gnosisvpn.nix` outputHashes

Every `"git+…"` key must equal a `source = "<key>"` line in `Cargo.lock`. A stale key does not fail the build; Nix only
prints `evaluation warning: No output hash provided for <key>`. Check on every touch:

```
grep -o '"git+[^"]*"' nix/gnosisvpn.nix | tr -d '"' | while read -r key; do grep -q "source = \"$key\"" Cargo.lock || echo "stale: $key"; done
```

- New commit, no hash anywhere in the tree: `scripts/update-nix-git-hashes.sh`, or set the key's sha with a dummy
  `sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=` and copy the `got:` hash from `nix build .#binary-gnosis_vpn-dev`.
- Collapsing a duplicate rev onto one already present: delete the dead entry, keep the surviving hash. No prefetch.

Renovate bumps on main are synced by `.github/workflows/renovate-nix-hashes.yaml`; hand-made bumps are not.

## 3. Resolve a main → branch merge conflict in outputHashes

Both sides rewrite the whole block, so every merge conflicts there even when the bumps are disjoint. `Cargo.toml` and
`Cargo.lock` usually auto-merge and are the answer: take each entry verbatim from whichever side the merged
`Cargo.lock` agrees with, then run the key check above. Never compute or hand-type a new hash for a conflict.

## 4. Check wire compatibility with a network

Before calling a bump done, compare the new hoprnet pin with what the network's nodes speak:

1. `gnosis_vpn-infrastructure` at its current `origin/main`:
   `inventory/<network>/group_vars/gnosisvpn_{exit,relayer}_nodes/vars.yaml` → `hoprd_version`.
2. That version is a tag (or `…-commit.<sha>`) in the **hoprd** repo, not hoprnet. Its `Cargo.toml` `hopr-lib` `rev`
   is the hoprnet level the nodes speak.
3. In hoprnet: `git merge-base --is-ancestor <nodes' sha> <client sha>` and
   `git log <nodes' sha>..<client sha> -- protocols/start protocols/pix transport/session`. Empty log = wire-identical.

Incompatibility symptoms: `invalid start protocol version` on every packet, or, silently, every PIX-enforced UDP session
init timing out at 20 s while the free TCP registration session opens. Check the exit pin before suspecting the
killswitch or the PIX float.

Blokli has its own API level: POST `{"query":"{ version }"}` to the network's Blokli `/graphql`. `Unknown type …` errors
in the worker log mean the client's blokli-client is newer than the server.
