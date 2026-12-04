#!/usr/bin/env bash
# list-users — Show all VPN users with cert and TOTP status.
# list-users --json — machine-readable array for API consumers
# (davpn2fa-fleet). The human table format is unchanged.
#
# Parsing note: easy-rsa's index.txt is TAB-separated with EMPTY fields
# (revocation is empty on valid certs). bash `read` collapses
# consecutive IFS-whitespace — which shifts every field left — so the
# parse goes through `awk -F'\t'`, which preserves empty fields.
set -euo pipefail

DATA_DIR="/etc/openvpn/data"
PKI_DIR="$DATA_DIR/pki"
INDEX="$PKI_DIR/index.txt"

JSON=0
[[ "${1:-}" == "--json" ]] && JSON=1

[[ -f "$INDEX" ]] || { (( JSON )) && echo "[]" || echo "No certificates issued yet."; exit 0; }

if (( ! JSON )); then
    echo ""
    printf "  %-20s %-10s %-12s %-20s\n" "USERNAME" "CERT" "TOTP" "EXPIRES"
    echo "  $(printf '%.0s─' {1..64})"
fi

ROWS=()
# easy-rsa index — REAL column order (openssl index.txt):
#   $1=status  $2=expiry  $3=revocation(often empty)  $4=serial
#   $5=filename (easy-rsa writes "unknown")  $6=subject(/CN=…)
# The first live fleet test exposed it: every row rendered USERNAME
# "unknown" — that was the filename column, not the subject.
while read -r status expiry cn; do
    [[ "$status" =~ ^[VRE]$ ]] || continue
    [[ -z "$cn" ]] && continue
    cn="${cn#*/CN=}"
    [[ "$cn" =~ ^(OpenVPN-CA|server|Easy-RSA CA)$ ]] && continue
    expiry_fmt="20${expiry:0:2}-${expiry:2:2}-${expiry:4:2}"
    cert_status=$(case "$status" in V) echo valid;; R) echo revoked;; E) echo expired;; *) echo "$status";; esac)
    totp_status=$([[ -f "$DATA_DIR/users/$cn/.google_authenticator" ]] && echo configured || echo missing)
    if (( JSON )); then
        # CN comes from add-user (validated [a-zA-Z0-9_-]); escape the
        # two JSON-hostile chars anyway for imported/legacy certs
        cn_json=$(printf '%s' "$cn" | sed 's/\\/\\\\/g; s/"/\\"/g')
        ROWS+=("{\"username\":\"$cn_json\",\"cert\":\"$cert_status\",\"totp\":\"$totp_status\",\"expires\":\"$expiry_fmt\"}")
    else
        printf "  %-20s %-10s %-12s %-20s\n" "$cn" "$cert_status" "$totp_status" "$expiry_fmt"
    fi
done < <(awk -F'\t' '{ cn = $6; sub(/^.*CN=/, "", cn); sub(/\/.*/, "", cn); print $1, $2, cn }' "$INDEX")

if (( JSON )); then
    printf "[%s]\n" "$(IFS=,; echo "${ROWS[*]:-}")"
else
    echo ""
fi
