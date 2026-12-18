#!/usr/bin/env bash
#
# fake-service.sh - smoke-test gnosis_vpn-ctl output against the ipc fake_service example, no root needed.
#
# Usage: fake-service.sh [ctl args...]   (default: status)
#
# The fake service serves canned replies only: it exercises formatting, not real data.

set -euo pipefail

# Session temp dirs can exceed SUN_LEN, which panics the socket bind.
socket_dir=$(mktemp -d /tmp/gvpn.XXXX)
export GNOSISVPN_SOCKET_PATH="$socket_dir/gnosisvpn.sock"

cargo build --quiet -p gnosis_vpn-ipc --example fake_service
cargo build --quiet -p gnosis_vpn-ctl

target_dir=$(cargo metadata --format-version 1 --no-deps | jq -r .target_directory)
"$target_dir/debug/examples/fake_service" 60 &
service_pid=$!
trap 'kill "$service_pid" 2>/dev/null; rm -rf "$socket_dir"' EXIT

for _ in $(seq 50); do
    [[ -S $GNOSISVPN_SOCKET_PATH ]] && break
    sleep 0.1
done

"$target_dir/debug/gnosis_vpn-ctl" "${@:-status}"
