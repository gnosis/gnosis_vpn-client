#!/usr/bin/env bash
#
# blokli-curvy-fees.sh - print the live Curvy fees that size a PIX float.
#
# Usage: blokli-curvy-fees.sh <network-name | blokli-url>   (or set GNOSISVPN_HOPR_BLOKLI_URL)
#
# A direct shield nets gross - gross*depositFee/10000 - pendingNoteCommitment (wei).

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

# wxHOPR is Curvy vault token 2 on Gnosis.
query='{ curvyVaultFees { ... on CurvyVaultFees { depositFee withdrawalFee } ... on QueryFailedError { message } } curvyAggregatorFees { ... on CurvyAggregatorFees { protocolFeePerThousand } ... on QueryFailedError { message } } curvyVaultToken(tokenId: \"2\") { ... on CurvyVaultToken { gasFees { pendingNoteCommitment portalDeployment withdrawal } } ... on QueryFailedError { message } } }'
response=$(curl -sS --fail -X POST "$blokli_url/graphql" -H 'content-type: application/json' -d "{\"query\":\"$query\"}")

jq '{
    deposit_fee_bps: .data.curvyVaultFees.depositFee,
    withdrawal_fee_bps: .data.curvyVaultFees.withdrawalFee,
    protocol_fee_per_thousand: .data.curvyAggregatorFees.protocolFeePerThousand,
    wxhopr_gas_wei: .data.curvyVaultToken.gasFees,
    errors: ([.errors[]?.message] + [.data[]?.message // empty])
}' <<<"$response"
