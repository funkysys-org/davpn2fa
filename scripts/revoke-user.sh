#!/usr/bin/env bash
# revoke-user — Revoke certificate, update CRL, remove TOTP secret.
# Usage: docker exec -it openvpn revoke-user <username>
set -euo pipefail

DATA_DIR="/etc/openvpn/data"
PKI_DIR="$DATA_DIR/pki"

USERNAME=""
ASSUME_YES=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        -y|--yes) ASSUME_YES=true; shift ;;
        *)
            if [[ -z "$USERNAME" ]]; then USERNAME="$1"; shift
            else echo "[ERROR] Unknown argument: $1 (usage: revoke-user <username> [--yes])" >&2; exit 1; fi ;;
    esac
done
[[ -z "$USERNAME" ]] && { echo "[ERROR] Usage: revoke-user <username> [--yes]"; exit 1; }
[[ -f "$PKI_DIR/issued/$USERNAME.crt" ]] || { echo "[ERROR] User '$USERNAME' not found"; exit 1; }

# Live fleet lesson: read -rp prints its prompt ONLY when stdin is a
# terminal — a non-interactive run (docker exec -T) died on EOF with
# rc=1 and ZERO output, which surfaced upstream as an empty 502.
if [[ "$ASSUME_YES" == true ]]; then
    echo "[INFO] --yes: revoking without interactive confirmation"
elif [[ -t 0 ]]; then
    read -rp "Permanently revoke '$USERNAME'? [y/N] " ans
    [[ "${ans,,}" == "y" ]] || { echo "Aborted."; exit 0; }
else
    echo "[ERROR] stdin is not a terminal and --yes was not given — refusing to guess. Re-run with --yes to revoke without confirmation." >&2
    exit 1
fi

export EASYRSA_PKI="$PKI_DIR"
export EASYRSA_BATCH=1

easyrsa revoke "$USERNAME"
easyrsa gen-crl

rm -f "$DATA_DIR/clients/$USERNAME.ovpn"
rm -rf "$DATA_DIR/users/$USERNAME"

echo "[OK] '$USERNAME' revoked. CRL updated."
