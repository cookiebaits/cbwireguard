#!/usr/bin/env bash
# Geo / anti-VPN filter for the WireGuard egress.
#
# This script is fail-safe by design:
#   - no list file, or an empty list => no iptables rules, no blocking
#   - rules are idempotent (checked with iptables -C before adding)
#   - the interface never fails to start because of this script
#
# Data files (create them yourself, one CIDR or ASN-range per line):
#   /root/easy_wireguard/geo_block_cidrs.txt   addresses to refuse
#   /root/easy_wireguard/geo_allow_cidrs.txt   addresses to permit (if set)
#
# Optional feed:
#   GEO_FEED_URL=https://example.com/list.txt geo_vpn_filter.sh --update

set -Eeuo pipefail
umask 077

BASE_DIR="${BASE_DIR:-/root/easy_wireguard}"
BLOCK_FILE="${BASE_DIR}/geo_block_cidrs.txt"
ALLOW_FILE="${BASE_DIR}/geo_allow_cidrs.txt"
SET_BLOCK="wg_geo_block"
SET_ALLOW="wg_geo_allow"
SET_MAXELEM=200000

log()  { printf '%s\n' "$*"; }
warn() { printf 'Warning: %s\n' "$*" >&2; }
die()  { warn "$*"; exit 1; }

need() {
    command -v "$1" >/dev/null 2>&1 || die "missing command: $1"
}

install_lists() {
    mkdir -p "$BASE_DIR"
    [[ -f "$BLOCK_FILE" ]] || install -m 600 /dev/null "$BLOCK_FILE"
    [[ -f "$ALLOW_FILE" ]] || install -m 600 /dev/null "$ALLOW_FILE"
}

clean_cidrs() {
    local src="$1" out="$2"
    if [[ ! -s "$src" ]]; then
        : > "$out"
        return 0
    fi
    grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$' "$src" 2>/dev/null \
        | sort -u > "$out" || : > "$out"
    chmod 600 "$out"
}

update() {
    install_lists
    if [[ -n "${GEO_FEED_URL:-}" ]]; then
        if ! command -v curl >/dev/null 2>&1; then
            die "curl is missing"
        fi
        local tmp
        tmp=$(mktemp)
        if curl -fsSL --max-time 60 --retry 2 "$GEO_FEED_URL" -o "$tmp"; then
            if [[ -s "$tmp" ]]; then
                install -m 600 "$tmp" "$BLOCK_FILE"
                log "feed downloaded: $(wc -l < "$BLOCK_FILE") lines"
            else
                warn "feed was empty. Kept the old list."
            fi
        else
            warn "feed download failed. Kept the old list."
        fi
        rm -f "$tmp"
    fi
    local clean
    clean=$(mktemp)
    clean_cidrs "$BLOCK_FILE" "$clean"
    install -m 600 "$clean" "$BLOCK_FILE"
    rm -f "$clean"

    clean=$(mktemp)
    clean_cidrs "$ALLOW_FILE" "$clean"
    install -m 600 "$clean" "$ALLOW_FILE"
    rm -f "$clean"

    log "block list: $(wc -l < "$BLOCK_FILE") entries"
    log "allow list: $(wc -l < "$ALLOW_FILE") entries"
}

load_set() {
    local set_name="$1" file="$2"
    [[ -s "$file" ]] || { return 1; }
    ipset create "$set_name" hash:net family inet -exist maxelem "$SET_MAXELEM" hashsize 4096
    ipset flush "$set_name"
    # -exist keeps duplicates quiet; one pass is enough for normal lists.
    ipset restore -exist < <(awk -v s="$set_name" 'NF {print "add "s" "$1}' "$file")
    [[ "$(ipset list -n "$set_name" 2>/dev/null)" == "$set_name" ]]
}

add_rules() {
    need ipset
    need iptables
    local have_block=0 have_allow=0
    if load_set "$SET_BLOCK" "$BLOCK_FILE"; then have_block=1; fi
    if load_set "$SET_ALLOW" "$ALLOW_FILE"; then have_allow=1; fi

    if (( have_allow )); then
        # Only the allow list may leave the tunnel. Everything else is dropped.
        iptables -C FORWARD -i wg0 -m set ! --match-set "$SET_ALLOW" dst -j DROP 2>/dev/null \
            || iptables -I FORWARD 1 -i wg0 -m set ! --match-set "$SET_ALLOW" dst -j DROP
        log "allow list active: traffic outside the allow list is dropped"
        (( have_block )) && log "block list active as well"
        return 0
    fi

    if (( have_block )); then
        iptables -C FORWARD -i wg0 -m set --match-set "$SET_BLOCK" dst -j DROP 2>/dev/null \
            || iptables -I FORWARD 1 -i wg0 -m set --match-set "$SET_BLOCK" dst -j DROP
        iptables -C FORWARD -o wg0 -m set --match-set "$SET_BLOCK" src -j DROP 2>/dev/null \
            || iptables -I FORWARD 1 -o wg0 -m set --match-set "$SET_BLOCK" src -j DROP
        log "block list active"
        return 0
    fi

    log "no list data. Filter disabled."
    return 0
}

remove_rules() {
    command -v ipset >/dev/null 2>&1 || { log "ipset is absent. Nothing to remove."; return 0; }
    command -v iptables >/dev/null 2>&1 || { log "iptables is absent. Nothing to remove."; return 0; }
    local n
    for n in 1 2 3 4 5; do
        iptables -D FORWARD -i wg0 -m set ! --match-set "$SET_ALLOW" dst -j DROP 2>/dev/null || break
    done
    for n in 1 2 3 4 5; do
        iptables -D FORWARD -i wg0 -m set --match-set "$SET_BLOCK" dst -j DROP 2>/dev/null || break
    done
    for n in 1 2 3 4 5; do
        iptables -D FORWARD -o wg0 -m set --match-set "$SET_BLOCK" src -j DROP 2>/dev/null || break
    done
    ipset destroy "$SET_BLOCK" 2>/dev/null || true
    ipset destroy "$SET_ALLOW" 2>/dev/null || true
    log "filter removed"
}

status() {
    if ! command -v iptables >/dev/null 2>&1; then
        log "mode: off (iptables not installed)"
        return 0
    fi
    if iptables -C FORWARD -i wg0 -m set ! --match-set "$SET_ALLOW" dst -j DROP 2>/dev/null; then
        log "mode: allow list only"
    elif iptables -C FORWARD -i wg0 -m set --match-set "$SET_BLOCK" dst -j DROP 2>/dev/null; then
        log "mode: block list"
    else
        log "mode: off"
    fi
    log "block entries: $(wc -l < "$BLOCK_FILE" 2>/dev/null || echo 0)"
    log "allow entries: $(wc -l < "$ALLOW_FILE" 2>/dev/null || echo 0)"
}

main() {
    install_lists
    case "${1:---status}" in
        --update|-u) update ;;
        --apply|-a)  add_rules ;;
        --remove|-r) remove_rules ;;
        --status|-s) status ;;
        -h|--help)
            echo "Usage: geo_vpn_filter.sh [--update|--apply|--remove|--status]"
            ;;
        *) die "unknown option: $1" ;;
    esac
}

main "$@"
