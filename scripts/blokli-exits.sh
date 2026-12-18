#!/usr/bin/env bash
#
# blokli-exits.sh - list the live gvpn:exit entries in a network's service registry, metadata decoded.
#
# Usage: blokli-exits.sh <network-name | blokli-url>   (or set GNOSISVPN_HOPR_BLOKLI_URL)

set -euo pipefail

target="${1:-${GNOSISVPN_HOPR_BLOKLI_URL:-}}"
if [[ -z $target ]]; then
    echo "usage: $0 <network-name | blokli-url>  (e.g. piz-palu-prod)" >&2
    exit 1
fi

# Same derivation as the installer's postinstall get_blokli_url.
if [[ $target == http* ]]; then
    blokli_url="${target%/}"
else
    network_prefix="${target%-*}"
    network_env="${target##*-}"
    if [[ $network_env == "prod" ]]; then
        blokli_url="https://blokli.${network_prefix}.gnosisvpn.io"
    else
        blokli_url="https://blokli.${network_prefix}.${network_env}.gnosisvpn.io"
    fi
fi

# Blokli rejects first: 1000 as too complex.
query='{ services(serviceType: \"gvpn:exit\", first: 100, liveOnly: true) { ... on ServicesList { services { node safe metadata updatedAt } } ... on MissingFilterError { message } ... on QueryFailedError { message } } }'
response=$(curl -sS --fail -X POST "$blokli_url/graphql" -H 'content-type: application/json' -d "{\"query\":\"$query\"}")

error=$(jq -r '.errors[0].message // .data.services.message // empty' <<<"$response")
if [[ -n $error ]]; then
    echo "error from $blokli_url: $error" >&2
    exit 1
fi

jq -r '.data.services.services[] | [.node, .safe, .updatedAt, (.metadata | ltrimstr("0x"))] | @tsv' <<<"$response" |
    while IFS=$'\t' read -r node safe updated_at metadata_hex; do
        echo "== node $node  safe $safe  updated $(date -u -d "@$updated_at" +%FT%TZ)"
        # Metadata is hex-encoded JSON; a publisher writing invalid JSON is only visible once decoded.
        metadata=""
        for ((i = 0; i < ${#metadata_hex}; i += 2)); do
            metadata+=$(printf '%b' "\\x${metadata_hex:i:2}")
        done
        jq . <<<"$metadata" 2>/dev/null || echo "invalid JSON: $metadata"
    done
