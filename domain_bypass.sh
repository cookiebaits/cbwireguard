#!/usr/bin/env bash
# Split tunneling for WireGuard: keep the whitelist working.
#
# Why the old whitelist failed:
#   1. domains were written but nothing recalculated AllowedIPs
#   2. the old helper script (domain_bypass.sh) was never installed
#   3. 'www.' hosts and IP changes were never followed
#   4. grep matched unescaped dots, so 'max.com' also matched 'maxXcom'
#
# How this works: WireGuard cannot exclude routes. So we resolve each
# whitelisted domain, then write AllowedIPs = "everything minus those IPs".

set -Eeuo pipefail
umask 077

BASE_DIR="${BASE_DIR:-/root/easy_wireguard}"
WG_DIR="${WG_DIR:-/etc/wireguard}"
DOMAIN_FILE="${WG_DIR}/bypass_domains.txt"
RESOLVED_FILE="${WG_DIR}/bypass_resolved.txt"
ALLOWED_FILE="${WG_DIR}/split_allowed_ips.txt"
CLIENT_DIR="${BASE_DIR}/clients"
MAX_PREFIXES="${MAX_PREFIXES:-8000}"

log()  { printf '%s\n' "$*"; }
warn() { printf 'Warning: %s\n' "$*" >&2; }

die() { warn "$*"; exit 1; }

valid_domain() { [[ "$1" =~ ^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,63}$ ]]; }

normalize_domain() {
    local d="$1"
    d="${d,,}"
    d="${d#http://}"; d="${d#https://}"
    d="${d%%/*}"; d="${d%%:*}"; d="${d%.}"
    printf '%s' "$d"
}

ensure_domain_file() {
    mkdir -p "$WG_DIR"
    [[ -f "$DOMAIN_FILE" ]] || install -m 600 /dev/null "$DOMAIN_FILE"
}

add_domains() {
    local tmp changed=0
    ensure_domain_file
    tmp=$(mktemp)
    cp -a "$DOMAIN_FILE" "$tmp"
    for raw in "$@"; do
        dom=$(normalize_domain "$raw")
        if ! valid_domain "$dom"; then
            warn "not a valid domain: $raw"
            continue
        fi
        if grep -Fxq -- "$dom" "$tmp"; then
            continue
        fi
        printf '%s\n' "$dom" >> "$tmp"
        changed=1
        log "added: $dom"
    done
    if (( changed )); then
        sort -u "$tmp" > "$DOMAIN_FILE"
        chmod 600 "$DOMAIN_FILE"
    fi
    rm -f "$tmp"
    return 0
}

remove_domains() {
    local tmp
    ensure_domain_file
    tmp=$(mktemp)
    cp -a "$DOMAIN_FILE" "$tmp"
    for raw in "$@"; do
        dom=$(normalize_domain "$raw")
        if grep -Fxq -- "$dom" "$tmp"; then
            grep -Fxv -- "$dom" "$tmp" > "${tmp}.new" || true
            mv "${tmp}.new" "$tmp"
            log "removed: $dom"
        else
            warn "not in whitelist: $dom"
        fi
    done
    sort -u "$tmp" > "$DOMAIN_FILE"
    chmod 600 "$DOMAIN_FILE"
    rm -f "$tmp"
}

list_domains() {
    ensure_domain_file
    if [[ -s "$DOMAIN_FILE" ]]; then
        cat "$DOMAIN_FILE"
    else
        log "(whitelist is empty)"
    fi
}

resolve_one() {
    local host="$1" out=""
    if command -v dig >/dev/null 2>&1; then
        out=$(dig +short +time=2 +tries=1 A "$host" 2>/dev/null | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' || true)
    fi
    if [[ -z "$out" ]]; then
        out=$(getent ahostsv4 "$host" 2>/dev/null | awk '{print $1}' | sort -u || true)
    fi
    printf '%s\n' "$out" | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' || true
}

# Write AllowedIPs = 0.0.0.0/0 minus the whitelisted IPv4 addresses.
compute_allowed_ips() {
    local exclude_file="$1"
    python3 - "$exclude_file" "$MAX_PREFIXES" <<'PY'
import ipaddress, sys

path, limit = sys.argv[1], int(sys.argv[2])
addrs = set()
with open(path) as fh:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        try:
            addrs.add(ipaddress.IPv4Address(line))
        except ValueError:
            pass

if not addrs:
    print("0.0.0.0/0")
    raise SystemExit(0)

excluded = list(ipaddress.collapse_addresses(
    ipaddress.IPv4Network(f"{a}/32") for a in addrs))

result = []
pool = [ipaddress.IPv4Network("0.0.0.0/0")]
for net in excluded:
    nxt = []
    for part in pool:
        if net.subnet_of(part):
            nxt.extend(part.address_exclude(net))
        elif part.subnet_of(net):
            continue
        else:
            nxt.append(part)
    pool = nxt

result = list(ipaddress.collapse_addresses(pool))
if len(result) > limit:
    # Too many prefixes for a client config: keep the full tunnel.
    print("0.0.0.0/0")
    print(f"# too many prefixes ({len(result)}), full tunnel kept", file=sys.stderr)
else:
    print(f"# {len(addrs)} whitelisted IPs, {len(result)} prefixes", file=sys.stderr)
    print(",".join(str(n) for n in result))
PY
}

patch_client_configs() {
    local ips_file="$1" ips cfg tmp
    ips=$(grep -v '^#' "$ips_file" | tail -n1)
    [[ -z "$ips" ]] && ips="0.0.0.0/0"
    if [[ ! -d "$CLIENT_DIR" ]]; then
        warn "no client directory: $CLIENT_DIR"
        return 0
    fi
    shopt -s nullglob
    for cfg in "$CLIENT_DIR"/*.conf; do
        tmp=$(mktemp)
        awk -v ips="$ips" '
            BEGIN { done = 0 }
            /^[[:space:]]*[Aa]llowedIPs[[:space:]]*=/ {
                if (!done) { print "AllowedIPs = " ips; done = 1 }
                next
            }
            { print }
            END { if (!done) print "AllowedIPs = " ips }
        ' "$cfg" > "$tmp"
        chmod 600 "$tmp"
        mv "$tmp" "$cfg"
        log "updated: $cfg"
    done
    shopt -u nullglob
}

refresh() {
    ensure_domain_file
    : > "${RESOLVED_FILE}.tmp"
    chmod 600 "${RESOLVED_FILE}.tmp"
    local count=0 dom
    while IFS= read -r dom; do
        [[ -z "$dom" ]] && continue
        valid_domain "$dom" || continue
        for host in "$dom" "www.$dom"; do
            while IFS= read -r ip; do
                [[ -z "$ip" ]] && continue
                printf '%s\n' "$ip" >> "${RESOLVED_FILE}.tmp"
                count=$(( count + 1 ))
            done < <(resolve_one "$host")
        done
    done < "$DOMAIN_FILE"
    sort -u "${RESOLVED_FILE}.tmp" > "$RESOLVED_FILE"
    rm -f "${RESOLVED_FILE}.tmp"
    chmod 600 "$RESOLVED_FILE"
    log "resolved ${count} addresses for $(wc -l < "$DOMAIN_FILE") domains"

    if [[ ! -s "$RESOLVED_FILE" ]]; then
        warn "no address resolved. Full tunnel kept."
        printf '%s\n' "0.0.0.0/0" > "$ALLOWED_FILE"
        chmod 600 "$ALLOWED_FILE"
        patch_client_configs "$ALLOWED_FILE"
        return 0
    fi

    local ips
    if ! ips=$(compute_allowed_ips "$RESOLVED_FILE" 2>/tmp/wg-split.err); then
        warn "prefix computation failed: $(cat /tmp/wg-split.err)"
        return 1
    fi
    cat /tmp/wg-split.err >&2 || true
    printf '%s\n' "$ips" > "$ALLOWED_FILE"
    chmod 600 "$ALLOWED_FILE"
    patch_client_configs "$ALLOWED_FILE"

    # Live clients: nothing to reload. AllowedIPs live in the client config.
    log "allowed IPs written to $ALLOWED_FILE"
}

usage() {
    cat <<'EOF'
Usage: domain_bypass.sh <command> [domains...]

  --cli-update        resolve the whitelist and rewrite client AllowedIPs
  --add DOMAIN...     add domains, then update
  --remove DOMAIN...  remove domains, then update
  --list              show the whitelist
  --refresh           same as --cli-update
EOF
}

main() {
    local cmd="${1:---cli-update}"
    shift || true
    case "$cmd" in
        --add|-a)       add_domains "$@"; refresh ;;
        --remove|-r)    remove_domains "$@"; refresh ;;
        --list|-l)      list_domains ;;
        --refresh|--cli-update|--update|-u) refresh ;;
        -h|--help)      usage ;;
        *)              usage; exit 1 ;;
    esac
}

main "$@"
