#!/usr/bin/env bash
set -euo pipefail

DATA_DIR="/etc/openvpn/data"
SERVER_CONF="$DATA_DIR/server.conf"
# OPENVPN_NETWORK is the BARE network address; consumers that need the
# mask append it (the iptables block adds /24). Live fleet lesson: a
# value that already carries the mask (someone writing 10.8.0.0/24)
# built '10.8.0.0/24/24' — an invalid spec that BOTH iptables backends
# refuse ('host/network not found'). Sanitize once, here, always.
VPN_NET="${OPENVPN_NETWORK:-10.8.0.0}"
[[ "$VPN_NET" == */* ]] && VPN_NET="${VPN_NET%%/*}"

die()  { echo "[ERROR] $*" >&2; exit 1; }
info() { echo "[INFO]  $*"; }
warn() { echo "[WARN]  $*" >&2; }

# Locate PAM plugin
PLUGIN_PATH=$(cat /etc/openvpn/plugin-auth-pam.path 2>/dev/null || true)
if [[ -z "$PLUGIN_PATH" ]]; then
    PLUGIN_PATH=$(find /usr/lib -name "openvpn-plugin-auth-pam.so" 2>/dev/null | head -1)
fi
[[ -z "$PLUGIN_PATH" ]] && die "openvpn-plugin-auth-pam.so not found"
info "PAM plugin: $PLUGIN_PATH"

# Wait for PKI
if [[ ! -f "$DATA_DIR/pki/ca.crt" ]]; then
    echo "[WARN] PKI not initialised. Run: docker exec -it openvpn init-pki"
    exec sleep infinity
fi

# Generate server.conf from template if missing
if [[ ! -f "$SERVER_CONF" ]]; then
    info "Generating server.conf..."
    cp /usr/local/share/openvpn/server.conf.tpl "$SERVER_CONF"
    sed -i "s|OPENVPN_PORT|${OPENVPN_PORT:-1194}|g"           "$SERVER_CONF"
    sed -i "s|OPENVPN_PROTO|${OPENVPN_PROTO:-udp}|g"         "$SERVER_CONF"
    sed -i "s|OPENVPN_NETWORK|${VPN_NET}|g" "$SERVER_CONF"
    sed -i "s|OPENVPN_NETMASK|${OPENVPN_NETMASK:-255.255.255.0}|g" "$SERVER_CONF"
    sed -i "s|OPENVPN_DNS1|${OPENVPN_DNS1:-1.1.1.1}|g"       "$SERVER_CONF"
    sed -i "s|OPENVPN_DNS2|${OPENVPN_DNS2:-8.8.8.8}|g"       "$SERVER_CONF"
    sed -i "s|OPENVPN_PAM_PLUGIN|$PLUGIN_PATH|g"              "$SERVER_CONF"
fi

# ── Routing mode — rebuilt EVERY boot from the CURRENT env ──────────
# server.conf PERSISTS on the volume, so the old code applied the
# static-routes mode only on the first boot: a stack created full-tunnel
# kept redirect-gateway forever (adding routes later changed nothing),
# and one created split-tunnel could never return to full-tunnel —
# live-reported as an inverted full/split behaviour across stacks.
# Idempotent: strip every routing push, then re-push per the env.
sed -i '/^push "redirect-gateway/d; /^push "route /d' "$SERVER_CONF"

ROUTES_CONF=$(mktemp)
if [[ -n "${OPENVPN_STATIC_ROUTES:-}" ]]; then
    # Convert CIDR notation to OpenVPN route format (common masks)
    IFS=',' read -ra ROUTE_LIST <<< "$OPENVPN_STATIC_ROUTES"
    for route in "${ROUTE_LIST[@]}"; do
        route=$(echo "$route" | xargs)  # trim whitespace
        if [[ -z "$route" ]]; then continue; fi
        if [[ "$route" =~ ^([0-9.]+)/([0-9]+)$ ]]; then
            network="${BASH_REMATCH[1]}"
            cidr="${BASH_REMATCH[2]}"
            case "$cidr" in
                8)  netmask="255.0.0.0" ;;
                16) netmask="255.255.0.0" ;;
                24) netmask="255.255.255.0" ;;
                25) netmask="255.255.255.128" ;;
                26) netmask="255.255.255.192" ;;
                27) netmask="255.255.255.224" ;;
                28) netmask="255.255.255.240" ;;
                29) netmask="255.255.255.248" ;;
                30) netmask="255.255.255.252" ;;
                31) netmask="255.255.255.254" ;;
                32) netmask="255.255.255.255" ;;
                *)  info "Skipping route $route: unsupported CIDR /$cidr"; continue ;;
            esac
            echo "push \"route $network $netmask\"" >> "$ROUTES_CONF"
            info "Route: $network $netmask"
        else
            info "Skipping invalid CIDR: $route"
        fi
    done

    if [[ -s "$ROUTES_CONF" ]]; then
        cat "$ROUTES_CONF" >> "$SERVER_CONF"
        info "Split-tunnel active: $(grep -c '^push "route' "$SERVER_CONF") route(s) pushed — redirect-gateway off."
    else
        echo 'push "redirect-gateway def1 bypass-dhcp"' >> "$SERVER_CONF"
        warn "No valid route in OPENVPN_STATIC_ROUTES — falling back to full-tunnel."
    fi
else
    echo 'push "redirect-gateway def1 bypass-dhcp"' >> "$SERVER_CONF"
    info "Full-tunnel active: redirect-gateway pushed."
fi
rm -f "$ROUTES_CONF"

# Ensure CRL exists
if [[ ! -f "$DATA_DIR/pki/crl.pem" ]]; then
    info "Generating initial CRL..."
    EASYRSA_PKI="$DATA_DIR/pki" EASYRSA_BATCH=1 easyrsa gen-crl
fi

mkdir -p "$DATA_DIR/users" "$DATA_DIR/clients"

# iptables NAT — idempotent, NEVER fatal, and backend-agnostic: some
# hosts ship kernels without nft_chain_nat (or run a legacy-only
# firewall) — live-reported from fleet tenants with iptables-nft 1.8.9
# ("host/network ... not found" on a valid CIDR = the nft backend
# failing, not the CIDR). Try nft first, fall back to legacy, report
# honestly which one won.
IFACE=$(ip route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}' | head -1)
IFACE="${IFACE:-eth0}"
NET="${VPN_NET}/24"

MASQ_BIN=""
for BIN in iptables iptables-legacy; do
    command -v "$BIN" >/dev/null 2>&1 || continue
    if "$BIN" -t nat -C POSTROUTING -s "$NET" -o "$IFACE" -j MASQUERADE 2>/dev/null; then
        info "MASQUERADE already in place for $NET via $IFACE ($BIN)"
        MASQ_BIN="$BIN"; break
    fi
    OUT=$("$BIN" -t nat -A POSTROUTING -s "$NET" -o "$IFACE" -j MASQUERADE 2>&1) \
        && { info "MASQUERADE installed for $NET via $IFACE ($BIN)"; MASQ_BIN="$BIN"; break; } \
        || warn "$BIN could not install MASQUERADE: $OUT"
done
[[ -z "$MASQ_BIN" ]] && warn \
    "MASQUERADE FAILED for $NET via $IFACE — VPN clients will reach the server only, not the internet (no working iptables backend in this container)."

info "Starting OpenVPN..."
exec openvpn --config "$SERVER_CONF"
