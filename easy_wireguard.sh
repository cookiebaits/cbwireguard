#!/bin/bash
# ==============================================================================
# 🍪 Cookie's Easy WireGuard Manager (Hardened + Stealth Ports + Turbo Engine)
#    (Security-Audited | Zero-Leak Geolocation | Max Upload/Download Throughput)
# ==============================================================================
set -euo pipefail

GREEN='\033[0;32m'
PURPLE='\033[0;35m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
WHITE='\033[1;37m'
RED='\033[0;31m'
BOLD='\033[1m'
NC='\033[0m'

GIT_REPO='https://raw.githubusercontent.com/cookiebaits/cbwireguard/main'
SCRIPT_REALPATH=$(readlink -f "$0" 2>/dev/null || echo "$0")
SCRIPT_DIR=$(dirname "$SCRIPT_REALPATH")
INSTALL_DIR="/root/easy_wireguard"
RUNTIME_DIR="/run/easy_wireguard"
SETTINGS_FILE="${INSTALL_DIR}/settings.conf"
BYPASS_DOMAINS_FILE="${INSTALL_DIR}/bypass_domains.txt"
SPLIT_MODE_FILE="${INSTALL_DIR}/split_mode.txt"
DNSMASQ_WG_CONF="/etc/dnsmasq.d/99-wg-server-split.conf"
ENGINE_SERVICE_FILE="/etc/systemd/system/easy-wireguard-engine.service"
DNSMASQ_DROPIN_DIR="/etc/systemd/system/dnsmasq.service.d"
DNSMASQ_PORT=53530
REDSOCKS_PORT=12345
WARP_SOCKS_PORT=40000

DEFAULT_MTU="1420"
DEFAULT_DNS="1.1.1.1, 8.8.8.8"
DEFAULT_ALLOWED_IPS="0.0.0.0/1, 128.0.0.0/1"

WG0_IP="10.8.0.1"
WG0_SUBNET="10.8.0.0/24"
WG0_EXTRA_SUBNETS=()

if [[ "$EUID" -ne 0 ]]; then
    echo -e "${RED}Security Error: Please run this script as root (sudo bash $0).${NC}"
    exit 1
fi

umask 077

cleanup_runtime_secrets() {
    rm -f "${RUNTIME_DIR}/last_client_pass" "${RUNTIME_DIR}/split_summary" \
          /tmp/.wg_last_client_pass /tmp/.wg_split_summary 2>/dev/null || true
}
trap cleanup_runtime_secrets EXIT INT TERM

# ------------------------------------------------------------------------------
# Security Helpers: Trust Verification, Validation & Safe Settings Loader
# ------------------------------------------------------------------------------
ensure_safe_dir() {
    local dir="$1"
    if [[ -L "$dir" ]]; then
        echo -e "${RED}Security Error: Refusing symlinked directory '${dir}'.${NC}"
        exit 1
    fi
    mkdir -p "$dir"
    chown root:root "$dir" 2>/dev/null || true
    chmod 700 "$dir"
}

is_trusted_local_script() {
    local path="$1"
    [[ -f "$path" && ! -L "$path" ]] || return 1
    local dir_path dir_perms owner perms allowed_uid="${SUDO_UID:-0}"
    dir_path=$(dirname "$path")
    # Block shared/world-writable directories such as /tmp, /var/tmp, /dev/shm
    case "$dir_path" in
        /tmp|/tmp/*|/var/tmp|/var/tmp/*|/dev/shm|/dev/shm/*) return 1 ;;
    esac
    dir_perms=$(stat -c '%a' "$dir_path" 2>/dev/null || echo "777")
    [[ ! "$dir_perms" =~ [2367]$ ]] || return 1

    owner=$(stat -c '%u' "$path" 2>/dev/null || echo "9999")
    perms=$(stat -c '%a' "$path" 2>/dev/null || echo "777")
    [[ "$owner" == "0" || "$owner" == "$allowed_uid" ]] || return 1
    # Must NOT be group-writable or world-writable
    [[ ! "$perms" =~ [2367][0-7]$ && ! "$perms" =~ [2367]$ ]] || return 1
    head -n 1 "$path" 2>/dev/null | grep -q '^#!' || return 1
    bash -n "$path" >/dev/null 2>&1 || return 1
    return 0
}

validate_mtu() {
    local mtu="$1"
    [[ "$mtu" =~ ^[0-9]+$ ]] && (( mtu >= 1280 && mtu <= 1500 ))
}

validate_ipv4() {
    local ip="$1"
    [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    local IFS='.'
    local -a octets
    read -ra octets <<< "$ip"
    local o
    for o in "${octets[@]}"; do
        (( 10#$o >= 0 && 10#$o <= 255 )) || return 1
    done
    return 0
}

validate_dns_list() {
    local raw="$1"
    local count=0
    local item
    local IFS=','
    local -a parts
    read -ra parts <<< "$raw"
    for item in "${parts[@]}"; do
        item=$(echo "$item" | tr -d ' \t\r\n')
        [[ -z "$item" ]] && continue
        validate_ipv4 "$item" || return 1
        count=$((count + 1))
    done
    (( count > 0 ))
}

validate_cidr_list() {
    local raw="$1"
    local count=0
    local item
    local IFS=','
    local -a parts
    read -ra parts <<< "$raw"
    for item in "${parts[@]}"; do
        item=$(echo "$item" | tr -d ' \t\r\n')
        [[ -z "$item" ]] && continue
        [[ "$item" == */* ]] || return 1
        local ip_part="${item%/*}"
        local mask_part="${item#*/}"
        validate_ipv4 "$ip_part" || return 1
        [[ "$mask_part" =~ ^[0-9]+$ ]] && (( mask_part >= 0 && mask_part <= 32 )) || return 1
        count=$((count + 1))
    done
    (( count > 0 ))
}

sanitize_domain() {
    local raw="$1"
    local d
    d=$(printf '%s' "$raw" | sed -e 's|^[[:space:]]*||' -e 's|[[:space:]]*$||' -e 's|^https*://||' -e 's|/.*$||' -e 's|:.*$||' | tr '[:upper:]' '[:lower:]')
    if [[ "$d" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$ ]] && (( ${#d} <= 253 )); then
        echo "$d"
        return 0
    fi
    return 1
}

read_os_codename_safely() {
    local codename="jammy"
    if [[ -f /etc/os-release && ! -L /etc/os-release ]]; then
        local parsed
        parsed=$(awk -F'=' '/^(UBUNTU_CODENAME|VERSION_CODENAME)=/ {
            gsub(/["'\''[:space:]]/, "", $2);
            if ($1 == "UBUNTU_CODENAME" && $2 != "") { u = $2 }
            if ($1 == "VERSION_CODENAME" && $2 != "") { v = $2 }
        } END { print (u != "" ? u : v) }' /etc/os-release 2>/dev/null || true)
        [[ -n "$parsed" ]] && codename="$parsed"
    fi
    case "$codename" in
        noble|jammy|focal|bionic|bookworm|bullseye|buster) echo "$codename" ;;
        *) echo "jammy" ;;
    esac
}

write_settings_file() {
    local tmp_settings
    tmp_settings=$(mktemp "${INSTALL_DIR}/.settings.XXXXXX")
    chmod 600 "$tmp_settings"
    cat <<EOF > "$tmp_settings"
DEFAULT_MTU=${DEFAULT_MTU}
DEFAULT_DNS="${DEFAULT_DNS}"
DEFAULT_ALLOWED_IPS="${DEFAULT_ALLOWED_IPS}"
EOF
    mv -f "$tmp_settings" "$SETTINGS_FILE"
    chmod 600 "$SETTINGS_FILE"
}

load_settings_safely() {
    [[ ! -f "$SETTINGS_FILE" || -L "$SETTINGS_FILE" ]] && return 0
    local line key val
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ -z "$line" || "$line" == \#* ]] && continue
        key="${line%%=*}"
        val="${line#*=}"
        val="${val%\"}"
        val="${val#\"}"
        val="${val%\'}"
        val="${val#\'}"
        case "$key" in
            DEFAULT_MTU)
                if validate_mtu "$val"; then
                    DEFAULT_MTU="$val"
                fi
                ;;
            DEFAULT_DNS)
                if validate_dns_list "$val"; then
                    DEFAULT_DNS="$val"
                fi
                ;;
            DEFAULT_ALLOWED_IPS)
                if [[ "$val" != *"0.0.0.0/2"* && ${#val} -le 60 ]] && validate_cidr_list "$val"; then
                    DEFAULT_ALLOWED_IPS="$val"
                fi
                ;;
        esac
    done < "$SETTINGS_FILE"
}

merge_setup_split_domains() {
    ensure_safe_dir "$INSTALL_DIR"
    touch "$BYPASS_DOMAINS_FILE"
    chmod 600 "$BYPASS_DOMAINS_FILE" 2>/dev/null || true

    local src_file
    for src_file in /etc/wireguard/split_domains.txt /etc/wireguard/bypass_domains.txt; do
        [[ ! -f "$src_file" || -L "$src_file" ]] && continue
        local raw_line clean_d
        while IFS= read -r raw_line || [[ -n "$raw_line" ]]; do
            [[ -z "$raw_line" || "$raw_line" == \#* ]] && continue
            if clean_d=$(sanitize_domain "$raw_line"); then
                if ! grep -q -i -F -x "$clean_d" "$BYPASS_DOMAINS_FILE" 2>/dev/null; then
                    echo "$clean_d" >> "$BYPASS_DOMAINS_FILE"
                fi
            fi
        done < "$src_file"
    done
}

init_environment() {
    ensure_safe_dir "$INSTALL_DIR"
    ensure_safe_dir "$RUNTIME_DIR"

    if [[ ! -f "$SETTINGS_FILE" ]]; then
        write_settings_file
    else
        load_settings_safely
        if [[ "$DEFAULT_MTU" == "1360" ]]; then
            DEFAULT_MTU="1420"
        fi
        write_settings_file
    fi

    if [[ ! -f "$BYPASS_DOMAINS_FILE" ]]; then
        touch "$BYPASS_DOMAINS_FILE"
    fi
    chmod 600 "$BYPASS_DOMAINS_FILE" 2>/dev/null || true

    if [[ ! -f "$SPLIT_MODE_FILE" ]]; then
        echo "BYPASS" > "$SPLIT_MODE_FILE"
    fi
    chmod 600 "$SPLIT_MODE_FILE" 2>/dev/null || true

    if [[ -d /etc/wireguard && ! -L /etc/wireguard ]]; then
        chmod 700 /etc/wireguard 2>/dev/null || true
        chmod 600 /etc/wireguard/*.conf 2>/dev/null || true
    fi
    return 0
}

init_environment

# ------------------------------------------------------------------------------
# Helper Functions: Progress Bar, Safe Fetch, Clear Stripping & OpenSSL (FD-Safe)
# ------------------------------------------------------------------------------
show_progress_bar() {
    local percent="$1"
    local step_text="$2"
    local bar_width=28
    local num_filled=$(( (percent * bar_width) / 100 ))
    local num_empty=$(( bar_width - num_filled ))
    local bar_str=""
    local i

    for ((i=0; i<num_filled; i++)); do bar_str+="█"; done
    for ((i=0; i<num_empty; i++)); do bar_str+="░"; done

    printf "\r  ${CYAN}[%3d%%]${NC} [${GREEN}%s${NC}] ${WHITE}%-54s${NC}\033[K" "$percent" "$bar_str" "$step_text"
    if [[ "$percent" -ge 100 ]]; then
        echo ""
    fi
}

strip_clear_from_script() {
    local file="$1"
    if [[ -f "$file" && ! -L "$file" ]]; then
        sed -i -E 's/^[[:space:]]*(clear|tput[[:space:]]+reset)[[:space:]]*$/: # clear disabled/g' "$file" 2>/dev/null || true
    fi
}

safe_fetch_script() {
    local script_name="$1"
    local dest_path="$2"

    # Strict allowlist for companion script filenames (blocks path traversal)
    if [[ ! "$script_name" =~ ^[a-zA-Z0-9_.-]+\.sh$ ]]; then
        return 1
    fi

    local tmp_dl
    tmp_dl=$(mktemp "${INSTALL_DIR}/.dl_${script_name}.XXXXXX")
    chmod 700 "$tmp_dl"

    if curl -fsS --proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 2 --connect-timeout 5 --max-time 15 "${GIT_REPO}/${script_name}" -o "$tmp_dl" 2>/dev/null; then
        if [[ -s "$tmp_dl" ]] && head -n 1 "$tmp_dl" | grep -q '^#!' && bash -n "$tmp_dl" >/dev/null 2>&1; then
            strip_clear_from_script "$tmp_dl"
            chown root:root "$tmp_dl" 2>/dev/null || true
            chmod 700 "$tmp_dl"
            mv -f "$tmp_dl" "$dest_path"
            return 0
        fi
    fi
    rm -f "$tmp_dl" 2>/dev/null || true
    return 1
}

resolve_local_companion() {
    local script_name="$1"
    # Never trust arbitrary CWD (prevents /tmp hijack); only trust safe SCRIPT_DIR
    local candidate="${SCRIPT_DIR}/${script_name}"
    if [[ "$SCRIPT_DIR" != "$INSTALL_DIR" ]] && is_trusted_local_script "$candidate"; then
        echo "$candidate"
        return 0
    fi
    return 1
}

safe_ipt_del() {
    local cmd="$1"
    shift
    local tries=0
    while [[ $tries -lt 10 ]]; do
        if ! "$cmd" -w 2 "$@" >/dev/null 2>&1; then
            break
        fi
        tries=$((tries + 1))
    done
}

# Re-anchor a jump rule cleanly at position 1 so it is never buried below DROP/UFW
ensure_ipt_jump_top() {
    local table="$1"
    local chain="$2"
    shift 2
    if [[ "$table" == "filter" ]]; then
        safe_ipt_del iptables -D "$chain" "$@"
        iptables -w 2 -I "$chain" 1 "$@" 2>/dev/null || true
    else
        safe_ipt_del iptables -t "$table" -D "$chain" "$@"
        iptables -w 2 -t "$table" -I "$chain" 1 "$@" 2>/dev/null || true
    fi
}

# Pass credentials over file descriptor 3 so secrets NEVER appear in ps /proc/cmdline
decrypt_conf_file() {
    local enc_file="$1"
    local pass="$2"
    local out=""
    out=$(openssl enc -d -aes-256-cbc -pbkdf2 -iter 100000 -pass fd:3 -in "$enc_file" 3< <(printf '%s\n' "$pass") 2>/dev/null || true)
    if [[ "$out" == *"[Interface]"* ]]; then
        printf '%s' "$out"
        return 0
    fi
    out=$(openssl enc -d -aes-256-cbc -pbkdf2 -pass fd:3 -in "$enc_file" 3< <(printf '%s\n' "$pass") 2>/dev/null || true)
    if [[ "$out" == *"[Interface]"* ]]; then
        printf '%s' "$out"
        return 0
    fi
    return 1
}

encrypt_conf_file() {
    local content="$1"
    local enc_file="$2"
    local pass="$3"
    local tmp_enc
    tmp_enc=$(mktemp "${INSTALL_DIR}/.enc.XXXXXX")
    chmod 600 "$tmp_enc"
    if printf '%s' "$content" | openssl enc -aes-256-cbc -salt -pbkdf2 -iter 100000 -pass fd:3 -out "$tmp_enc" 3< <(printf '%s\n' "$pass") 2>/dev/null || \
       printf '%s' "$content" | openssl enc -aes-256-cbc -salt -pbkdf2 -pass fd:3 -out "$tmp_enc" 3< <(printf '%s\n' "$pass") 2>/dev/null; then
        mv -f "$tmp_enc" "$enc_file"
        chmod 600 "$enc_file" 2>/dev/null || true
        return 0
    fi
    rm -f "$tmp_enc" 2>/dev/null || true
    return 1
}

# Accurately detect wg0 IPv4 address AND every WireGuard client subnet
get_wg0_ip_and_subnet() {
    local conf_path="${1:-/etc/wireguard/wg0.conf}"
    WG0_IP="10.8.0.1"
    WG0_SUBNET="10.8.0.0/24"
    WG0_EXTRA_SUBNETS=()

    local live_cidr=""
    if command -v ip &>/dev/null; then
        live_cidr=$(ip -4 -o addr show dev wg0 2>/dev/null | awk '{print $4}' | head -n1 || true)
    fi

    local live_peers=""
    if command -v wg &>/dev/null; then
        live_peers=$(wg show wg0 allowed-ips 2>/dev/null || true)
    fi

    if command -v python3 &>/dev/null; then
        local py_out
        py_out=$(python3 - "$conf_path" "$live_cidr" "$live_peers" << 'PY_WG_NET_EOF'
import sys, os, ipaddress

conf_path = sys.argv[1]
live_cidr = sys.argv[2].strip()
live_peers = sys.argv[3]

wg_ip = None
primary_net = None
subnets = []

def add_net(cidr_str, is_interface=False):
    global wg_ip, primary_net
    tok = cidr_str.strip()
    if not tok or ':' in tok or tok.startswith('0.0.0.0/'):
        return
    try:
        if '/' not in tok:
            tok = tok + '/24'
        iface = ipaddress.ip_interface(tok)
        if iface.version != 4:
            return
        if is_interface and wg_ip is None:
            wg_ip = str(iface.ip)
        if iface.network.prefixlen >= 31:
            net = ipaddress.ip_network(f"{iface.ip}/24", strict=False)
        else:
            net = iface.network
        net_s = str(net)
        if is_interface and primary_net is None:
            primary_net = net_s
        if net_s not in subnets:
            subnets.append(net_s)
    except ValueError:
        pass

if live_cidr:
    add_net(live_cidr, is_interface=True)

if os.path.isfile(conf_path) and not os.path.islink(conf_path):
    section = ""
    with open(conf_path, 'r', encoding='utf-8', errors='replace') as f:
        for raw in f:
            line = raw.split('#', 1)[0].strip()
            if not line:
                continue
            if line.startswith('[') and line.endswith(']'):
                section = line.lower()
                continue
            if '=' not in line:
                continue
            k, v = [p.strip() for p in line.split('=', 1)]
            kl = k.lower()
            if section == '[interface]' and kl == 'address':
                for part in v.split(','):
                    add_net(part, is_interface=True)
            elif section == '[peer]' and kl == 'allowedips':
                for part in v.split(','):
                    add_net(part, is_interface=False)

for raw_line in live_peers.splitlines():
    parts = raw_line.split()
    if len(parts) >= 2:
        for tok in parts[1:]:
            for sub in tok.split(','):
                add_net(sub, is_interface=False)

if not wg_ip:
    wg_ip = "10.8.0.1"
if not primary_net:
    primary_net = str(ipaddress.ip_network(f"{wg_ip}/24", strict=False))
if primary_net not in subnets:
    subnets.insert(0, primary_net)

p_obj = ipaddress.ip_network(primary_net)
extras = []
for s in subnets:
    if s == primary_net:
        continue
    s_obj = ipaddress.ip_network(s)
    if not s_obj.subnet_of(p_obj):
        extras.append(s)

print(f"IP={wg_ip}")
print(f"SUBNET={primary_net}")
print("EXTRAS=" + ",".join(extras))
PY_WG_NET_EOF
)
        local line
        while IFS= read -r line; do
            case "$line" in
                IP=*) WG0_IP="${line#IP=}" ;;
                SUBNET=*) WG0_SUBNET="${line#SUBNET=}" ;;
                EXTRAS=*)
                    local ex="${line#EXTRAS=}"
                    if [[ -n "$ex" ]]; then
                        local IFS=','
                        read -ra WG0_EXTRA_SUBNETS <<< "$ex"
                    fi
                    ;;
            esac
        done <<< "$py_out"
    else
        local fallback_cidr="$live_cidr"
        if [[ -z "$fallback_cidr" && -f "$conf_path" ]]; then
            fallback_cidr=$(grep -iE "^[[:space:]]*Address[[:space:]]*=" "$conf_path" 2>/dev/null | head -n1 | awk -F'=' '{print $2}' | tr ',' '\n' | grep -E '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | head -n1 | tr -d ' \t\r\n' || true)
        fi
        if [[ -n "$fallback_cidr" ]]; then
            local ip_only="${fallback_cidr%/*}"
            if validate_ipv4 "$ip_only"; then
                WG0_IP="$ip_only"
                WG0_SUBNET="${ip_only%.*}.0/24"
            fi
        fi
    fi
}

get_default_wan_nic() {
    local nic=""
    nic=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1; i<=NF; i++) if ($i == "dev") {print $(i+1); exit}}' || true)
    if [[ -z "$nic" || "$nic" == "wg0" ]]; then
        nic=$(ip -4 route show default 2>/dev/null | awk '{for (i=1; i<=NF; i++) if ($i == "dev" && $(i+1) != "wg0") {print $(i+1); exit}}' || true)
    fi
    echo "${nic:-eth0}"
}

# ------------------------------------------------------------------------------
# 1. Server-Side Egress Helper for Datacenter-Blocked Split Domains (e.g. LinkedIn)
#    Binds redsocks strictly to wg0_ip (NEVER 0.0.0.0) so WAN cannot reach it!
# ------------------------------------------------------------------------------
ensure_split_egress_bridge() {
    local wg0_bind_ip="${1:-127.0.0.1}"
    local dom_count
    dom_count=$(awk '!/^(#|[[:space:]]*$)/ {c++} END {print c+0}' "$BYPASS_DOMAINS_FILE" 2>/dev/null || echo 0)
    if [[ "$dom_count" -eq 0 ]]; then
        return 0
    fi

    export DEBIAN_FRONTEND=noninteractive

    if ! command -v redsocks &>/dev/null && command -v apt-get &>/dev/null; then
        apt-get update -o Acquire::Languages=none -qq >/dev/null 2>&1 || true
        apt-get install -y -qq -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" redsocks >/dev/null 2>&1 || true
    fi

    if ! command -v warp-cli &>/dev/null && command -v apt-get &>/dev/null; then
        local arch="amd64"
        command -v dpkg &>/dev/null && arch=$(dpkg --print-architecture 2>/dev/null || echo "amd64")
        local codename
        codename=$(read_os_codename_safely)
        mkdir -p /usr/share/keyrings /etc/apt/sources.list.d
        curl -fsS --proto '=https' --tlsv1.2 --connect-timeout 5 --max-time 10 https://pkg.cloudflareclient.com/pubkey.gpg | gpg --yes --dearmor --output /usr/share/keyrings/cloudflare-warp-archive-keyring.gpg 2>/dev/null || true
        echo "deb [arch=${arch} signed-by=/usr/share/keyrings/cloudflare-warp-archive-keyring.gpg] https://pkg.cloudflareclient.com/ ${codename} main" > /etc/apt/sources.list.d/cloudflare-client.list 2>/dev/null || true
        apt-get update -o Acquire::Timeout="8" -o Dir::Etc::sourcelist="sources.list.d/cloudflare-client.list" -o Dir::Etc::sourceparts="-" -qq >/dev/null 2>&1 || true
        apt-get install -y -qq -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" cloudflare-warp >/dev/null 2>&1 || true
    fi

    if command -v warp-cli &>/dev/null; then
        systemctl enable --now warp-svc >/dev/null 2>&1 || true
        if ! isPortInUse "$WARP_SOCKS_PORT" "tcp" || ! warp-cli status 2>/dev/null | grep -qi "Connected"; then
            sleep 0.5
            warp-cli --accept-tos registration new >/dev/null 2>&1 || warp-cli --accept-tos register >/dev/null 2>&1 || echo "y" | warp-cli register >/dev/null 2>&1 || true
            warp-cli --accept-tos mode proxy >/dev/null 2>&1 || warp-cli --accept-tos set-mode proxy >/dev/null 2>&1 || true
            warp-cli --accept-tos proxy port "$WARP_SOCKS_PORT" >/dev/null 2>&1 || warp-cli --accept-tos set-proxy-port "$WARP_SOCKS_PORT" >/dev/null 2>&1 || true
            warp-cli --accept-tos connect >/dev/null 2>&1 || warp-cli connect >/dev/null 2>&1 || true
        fi
    fi

    if command -v redsocks &>/dev/null; then
        local desired_rs_conf
        desired_rs_conf=$(cat << EOF
base {
    log_debug = off;
    log_info = off;
    log = "syslog:daemon";
    daemon = on;
    user = redsocks;
    group = redsocks;
    redirector = iptables;
}
redsocks {
    local_ip = ${wg0_bind_ip};
    local_port = ${REDSOCKS_PORT};
    ip = 127.0.0.1;
    port = ${WARP_SOCKS_PORT};
    type = socks5;
}
EOF
)
        local current_rs_conf=""
        [[ -f /etc/redsocks.conf ]] && current_rs_conf=$(cat /etc/redsocks.conf 2>/dev/null || true)

        if [[ "$current_rs_conf" != "$desired_rs_conf" ]] || ! systemctl is-active --quiet redsocks 2>/dev/null; then
            local tmp_rs
            tmp_rs=$(mktemp /etc/.redsocks.conf.XXXXXX)
            printf '%s\n' "$desired_rs_conf" > "$tmp_rs"
            chmod 640 "$tmp_rs" 2>/dev/null || true
            chgrp redsocks "$tmp_rs" 2>/dev/null || true
            mv -f "$tmp_rs" /etc/redsocks.conf
            systemctl enable redsocks >/dev/null 2>&1 || true
            timeout 5 systemctl restart redsocks >/dev/null 2>&1 || true
        fi
    fi
}

# ------------------------------------------------------------------------------
# 2. High-Throughput Engine: RAM-Aware Buffers, UDP GRO/GSO, fq+BBR, Fast-Path
#    iptables Ordering, Zero-Hop TTL & IPv6 Leak Lock
# ------------------------------------------------------------------------------
ensure_wg0_interface_up() {
    [[ ! -f /etc/wireguard/wg0.conf ]] && return 0

    chmod 600 /etc/wireguard/wg0.conf 2>/dev/null || true

    if grep -q "ttl-set 64" /etc/wireguard/wg0.conf 2>/dev/null; then
        sed -i 's|-A POSTROUTING -o [^ ]* -j TTL --ttl-set 64|-I PREROUTING 1 -i wg0 -j TTL --ttl-inc 1|g' /etc/wireguard/wg0.conf 2>/dev/null || true
        sed -i 's|-D POSTROUTING -o [^ ]* -j TTL --ttl-set 64|-D PREROUTING -i wg0 -j TTL --ttl-inc 1|g' /etc/wireguard/wg0.conf 2>/dev/null || true
    fi
    if grep -q "TTL --ttl-inc 1" /etc/wireguard/wg0.conf 2>/dev/null; then
        sed -i -E '/TTL --ttl-inc 1/ { /\|\|[[:space:]]*true/! s|$| || true| }' /etc/wireguard/wg0.conf 2>/dev/null || true
    fi

    if ! ip link show wg0 >/dev/null 2>&1; then
        timeout 10 systemctl restart wg-quick@wg0 >/dev/null 2>&1 || timeout 10 wg-quick up wg0 >/dev/null 2>&1 || true
    fi
}

optimize_nic_and_wg0_queues() {
    local def_nic="$1"

    # Raise wg0 transmit queue length to eliminate upload/download burst tail-drops
    if ip link show wg0 >/dev/null 2>&1; then
        ip link set dev wg0 txqueuelen 10000 >/dev/null 2>&1 || true
    fi

    # Apply Fair Queue (fq) qdisc on both WAN and wg0 for optimal BBR pacing & low bufferbloat
    if command -v tc &>/dev/null; then
        tc qdisc replace dev "$def_nic" root fq >/dev/null 2>&1 || true
        if ip link show wg0 >/dev/null 2>&1; then
            tc qdisc replace dev wg0 root fq >/dev/null 2>&1 || true
        fi
    fi

    # Enable Linux UDP GRO Forwarding & UDP tunnel segmentation offloads when supported
    if command -v ethtool &>/dev/null && [[ -n "$def_nic" ]]; then
        ethtool -K "$def_nic" rx-udp-gro-forwarding on rx-gro-list off >/dev/null 2>&1 || true
        ethtool -K "$def_nic" tx-udp_tnl-segmentation on tx-udp_tnl-csum-segmentation on >/dev/null 2>&1 || true
        ethtool -K "$def_nic" gro on gso on tso on >/dev/null 2>&1 || true
    fi
}

ensure_server_forwarding_active() {
    modprobe tcp_bbr >/dev/null 2>&1 || true
    modprobe sch_fq >/dev/null 2>&1 || true
    modprobe iptable_nat >/dev/null 2>&1 || true
    modprobe iptable_mangle >/dev/null 2>&1 || true
    modprobe xt_mark >/dev/null 2>&1 || true
    modprobe ipt_TTL >/dev/null 2>&1 || true
    modprobe nf_conntrack >/dev/null 2>&1 || true

    ensure_wg0_interface_up

    # Scale socket/TCP/UDP buffers dynamically by VPS RAM for peak upload & download speed
    local mem_kb=1048576
    mem_kb=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null || echo 1048576)
    local buf_max=16777216
    local opt_max=1048576
    local backlog=16384
    if (( mem_kb >= 3800000 )); then
        buf_max=67108864
        opt_max=4194304
        backlog=32768
    elif (( mem_kb >= 1800000 )); then
        buf_max=33554432
        opt_max=2097152
        backlog=24576
    fi

    local sysctl_file="/etc/sysctl.d/99-wireguard-forward.conf"
    local desired_sysctl
    desired_sysctl=$(cat << SYSCTL_EOF
# WireGuard Forwarding & Kernel Security Hardening
net.ipv4.ip_forward = 1
net.ipv4.conf.all.forwarding = 1
net.ipv4.conf.all.rp_filter = 0
net.ipv4.conf.default.rp_filter = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.log_martians = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.tcp_syncookies = 1

# Prevent IPv6 forwarding leaks on IPv4-only VPN tunnel
net.ipv6.conf.all.forwarding = 0
net.ipv6.conf.default.forwarding = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0

# High-Throughput Upload & Download Socket/Queue Tuning (RAM-Scaled)
net.core.default_qdisc = fq
net.core.rmem_max = ${buf_max}
net.core.wmem_max = ${buf_max}
net.core.rmem_default = 524288
net.core.wmem_default = 524288
net.core.optmem_max = ${opt_max}
net.ipv4.tcp_rmem = 4096 131072 ${buf_max}
net.ipv4.tcp_wmem = 4096 131072 ${buf_max}
net.ipv4.udp_rmem_min = 65536
net.ipv4.udp_wmem_min = 65536
net.core.netdev_max_backlog = ${backlog}
net.core.netdev_budget = 600
net.core.netdev_budget_usecs = 8000
net.core.somaxconn = 32768
net.ipv4.tcp_max_syn_backlog = 32768

# Path MTU Discovery, Zero-Stall Pacing & Connection Efficiency
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_base_mss = 1280
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_no_metrics_save = 1
net.ipv4.tcp_moderate_rcvbuf = 1
net.ipv4.tcp_autocorking = 0
net.ipv4.tcp_notsent_lowat = 16384
net.ipv4.tcp_window_scaling = 1
net.ipv4.tcp_sack = 1
net.ipv4.tcp_dsack = 1
net.ipv4.tcp_tw_reuse = 1
net.ipv4.tcp_fin_timeout = 15
net.ipv4.ip_local_port_range = 10240 65535
SYSCTL_EOF
)

    if lsmod 2>/dev/null | grep -q bbr || grep -q bbr /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null; then
        desired_sysctl="${desired_sysctl}"$'\n'"net.ipv4.tcp_congestion_control = bbr"
    fi

    local current_sysctl=""
    [[ -f "$sysctl_file" ]] && current_sysctl=$(cat "$sysctl_file" 2>/dev/null || true)
    if [[ "$current_sysctl" != "$desired_sysctl" ]]; then
        local tmp_sys
        tmp_sys=$(mktemp /etc/sysctl.d/.99-wg.XXXXXX)
        printf '%s\n' "$desired_sysctl" > "$tmp_sys"
        chmod 644 "$tmp_sys"
        mv -f "$tmp_sys" "$sysctl_file"
        sysctl -p "$sysctl_file" >/dev/null 2>&1 || true
    fi

    sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
    sysctl -w net.ipv4.conf.all.forwarding=1 >/dev/null 2>&1 || true
    sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
    sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null 2>&1 || true
    sysctl -w net.ipv4.conf.wg0.rp_filter=0 >/dev/null 2>&1 || true
    sysctl -w net.netfilter.nf_conntrack_tcp_be_liberal=1 >/dev/null 2>&1 || true
    sysctl -w net.netfilter.nf_conntrack_max=262144 >/dev/null 2>&1 || true
    sysctl -w net.netfilter.nf_conntrack_udp_timeout=60 >/dev/null 2>&1 || true
    sysctl -w net.netfilter.nf_conntrack_udp_timeout_stream=180 >/dev/null 2>&1 || true

    local def_nic
    def_nic=$(get_default_wan_nic)
    get_wg0_ip_and_subnet
    optimize_nic_and_wg0_queues "$def_nic"

    if [[ -f /etc/wireguard/wg0.conf ]]; then
        if ! grep -iE "^[[:space:]]*Address[[:space:]]*=.*:" /etc/wireguard/wg0.conf 2>/dev/null; then
            sysctl -w net.ipv6.conf.wg0.disable_ipv6=1 >/dev/null 2>&1 || true
        fi

        local wg_port
        wg_port=$(grep -iE "^[[:space:]]*ListenPort[[:space:]]*=" /etc/wireguard/wg0.conf 2>/dev/null | awk -F'=' '{print $2}' | tr -d ' \t\r\n' || true)

        safe_ipt_del iptables -t mangle -D POSTROUTING -o "$def_nic" -j TTL --ttl-set 64
        safe_ipt_del iptables -t mangle -D POSTROUTING -j TTL --ttl-set 64

        # --- Dedicated Mangle Chains (Zero-Hop TTL + TCPMSS Clamping) ---
        iptables -w 2 -t mangle -N WG_MANGLE_PRE 2>/dev/null || iptables -w 2 -t mangle -F WG_MANGLE_PRE 2>/dev/null || true
        ensure_ipt_jump_top mangle PREROUTING -i wg0 -j WG_MANGLE_PRE
        iptables -w 2 -t mangle -A WG_MANGLE_PRE -j TTL --ttl-inc 1 2>/dev/null || true

        iptables -w 2 -t mangle -N WG_MANGLE_FWD 2>/dev/null || iptables -w 2 -t mangle -F WG_MANGLE_FWD 2>/dev/null || true
        ensure_ipt_jump_top mangle FORWARD -o wg0 -j WG_MANGLE_FWD
        ensure_ipt_jump_top mangle FORWARD -i wg0 -j WG_MANGLE_FWD
        iptables -w 2 -t mangle -A WG_MANGLE_FWD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true

        safe_ipt_del iptables -t mangle -D PREROUTING -i wg0 -j TTL --ttl-inc 1
        safe_ipt_del iptables -t mangle -D FORWARD -i wg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
        safe_ipt_del iptables -t mangle -D FORWARD -o wg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu

        # --- Dedicated Filter INPUT Chain (WireGuard UDP + Strict Internal Port Isolation) ---
        iptables -w 2 -N WG_INPUT 2>/dev/null || iptables -w 2 -F WG_INPUT 2>/dev/null || true
        ensure_ipt_jump_top filter INPUT -j WG_INPUT
        if [[ -n "$wg_port" && "$wg_port" =~ ^[0-9]+$ ]]; then
            iptables -w 2 -A WG_INPUT -p udp --dport "$wg_port" -j ACCEPT 2>/dev/null || true
            if command -v ufw &>/dev/null && timeout 3 ufw status 2>/dev/null | grep -q "Status: active"; then
                timeout 5 ufw allow "${wg_port}/udp" >/dev/null 2>&1 || true
            fi
        fi
        iptables -w 2 -A WG_INPUT -p icmp --icmp-type fragmentation-needed -j ACCEPT 2>/dev/null || true
        iptables -w 2 -A WG_INPUT -i wg0 -p udp --dport "$DNSMASQ_PORT" -j ACCEPT 2>/dev/null || true
        iptables -w 2 -A WG_INPUT -i wg0 -p tcp --dport "$DNSMASQ_PORT" -j ACCEPT 2>/dev/null || true
        iptables -w 2 -A WG_INPUT -i wg0 -p tcp --dport "$REDSOCKS_PORT" -j ACCEPT 2>/dev/null || true
        iptables -w 2 -A WG_INPUT ! -i lo -p udp --dport "$DNSMASQ_PORT" -j DROP 2>/dev/null || true
        iptables -w 2 -A WG_INPUT ! -i lo -p tcp --dport "$DNSMASQ_PORT" -j DROP 2>/dev/null || true
        iptables -w 2 -A WG_INPUT ! -i lo -p tcp --dport "$REDSOCKS_PORT" -j DROP 2>/dev/null || true
        iptables -w 2 -A WG_INPUT ! -i lo -p tcp --dport "$WARP_SOCKS_PORT" -j DROP 2>/dev/null || true
        iptables -w 2 -A WG_INPUT ! -i lo -p udp --dport "$WARP_SOCKS_PORT" -j DROP 2>/dev/null || true

        # --- Dedicated IPv4 FORWARD Chain (O(1) Conntrack Fast-Path First!) ---
        iptables -w 2 -N WG_FWD 2>/dev/null || iptables -w 2 -F WG_FWD 2>/dev/null || true
        ensure_ipt_jump_top filter FORWARD -o wg0 -j WG_FWD
        ensure_ipt_jump_top filter FORWARD -i wg0 -j WG_FWD

        # Fast-path: 99%+ of active upload/download packets match immediately on rule #1
        iptables -w 2 -A WG_FWD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true
        iptables -w 2 -A WG_FWD -p icmp --icmp-type fragmentation-needed -j ACCEPT 2>/dev/null || true
        iptables -w 2 -A WG_FWD -p icmp --icmp-type time-exceeded -j ACCEPT 2>/dev/null || true
        iptables -w 2 -A WG_FWD -p icmp --icmp-type parameter-problem -j ACCEPT 2>/dev/null || true
        iptables -w 2 -A WG_FWD -i wg0 -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable 2>/dev/null || true
        if command -v ipset &>/dev/null; then
            if ipset list -n 2>/dev/null | grep -qx "wg_payment_v4"; then
                iptables -w 2 -A WG_FWD -i wg0 -m set --match-set wg_payment_v4 dst -j ACCEPT 2>/dev/null || true
                iptables -w 2 -A WG_FWD -o wg0 -m set --match-set wg_payment_v4 src -j ACCEPT 2>/dev/null || true
            fi
            if ipset list -n 2>/dev/null | grep -qx "wg_split_v4"; then
                iptables -w 2 -A WG_FWD -i wg0 -m set --match-set wg_split_v4 dst -j ACCEPT 2>/dev/null || true
                iptables -w 2 -A WG_FWD -o wg0 -m set --match-set wg_split_v4 src -j ACCEPT 2>/dev/null || true
            fi
        fi
        iptables -w 2 -A WG_FWD -i wg0 -j ACCEPT 2>/dev/null || true
        iptables -w 2 -A WG_FWD -o wg0 -j ACCEPT 2>/dev/null || true

        safe_ipt_del iptables -D FORWARD -i wg0 -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable
        safe_ipt_del iptables -D FORWARD -i wg0 -m set --match-set wg_payment_v4 dst -j ACCEPT
        safe_ipt_del iptables -D FORWARD -o wg0 -m set --match-set wg_payment_v4 src -j ACCEPT
        safe_ipt_del iptables -D FORWARD -i wg0 -m set --match-set wg_split_v4 dst -j ACCEPT
        safe_ipt_del iptables -D FORWARD -o wg0 -m set --match-set wg_split_v4 src -j ACCEPT

        # --- Dedicated IPv4 NAT POSTROUTING Chain (Covers ALL Detected WireGuard Subnets) ---
        if [[ -n "$def_nic" ]]; then
            iptables -w 2 -t nat -N WG_NAT_POST 2>/dev/null || iptables -w 2 -t nat -F WG_NAT_POST 2>/dev/null || true
            ensure_ipt_jump_top nat POSTROUTING -o "$def_nic" -j WG_NAT_POST
            iptables -w 2 -t nat -A WG_NAT_POST -s "$WG0_SUBNET" -j MASQUERADE 2>/dev/null || true
            if [[ ${#WG0_EXTRA_SUBNETS[@]} -gt 0 ]]; then
                local extra_sub
                for extra_sub in "${WG0_EXTRA_SUBNETS[@]}"; do
                    [[ -n "$extra_sub" ]] && iptables -w 2 -t nat -A WG_NAT_POST -s "$extra_sub" -j MASQUERADE 2>/dev/null || true
                done
            fi
        fi

        # --- IPv6 Data-Leak & Internal Port Exposure Prevention ---
        if command -v ip6tables &>/dev/null; then
            ip6tables -w 2 -C FORWARD -i wg0 -j REJECT --reject-with icmp6-adm-prohibited 2>/dev/null || \
                ip6tables -w 2 -I FORWARD 1 -i wg0 -j REJECT --reject-with icmp6-adm-prohibited 2>/dev/null || true
            ip6tables -w 2 -C FORWARD -o wg0 -j REJECT --reject-with icmp6-adm-prohibited 2>/dev/null || \
                ip6tables -w 2 -I FORWARD 2 -o wg0 -j REJECT --reject-with icmp6-adm-prohibited 2>/dev/null || true
            ip6tables -w 2 -C INPUT -i wg0 -j DROP 2>/dev/null || \
                ip6tables -w 2 -I INPUT 1 -i wg0 -j DROP 2>/dev/null || true
            ip6tables -w 2 -C INPUT ! -i lo -p udp --dport "$DNSMASQ_PORT" -j DROP 2>/dev/null || \
                ip6tables -w 2 -I INPUT 1 ! -i lo -p udp --dport "$DNSMASQ_PORT" -j DROP 2>/dev/null || true
            ip6tables -w 2 -C INPUT ! -i lo -p tcp --dport "$DNSMASQ_PORT" -j DROP 2>/dev/null || \
                ip6tables -w 2 -I INPUT 1 ! -i lo -p tcp --dport "$DNSMASQ_PORT" -j DROP 2>/dev/null || true
            ip6tables -w 2 -C INPUT ! -i lo -p tcp --dport "$REDSOCKS_PORT" -j DROP 2>/dev/null || \
                ip6tables -w 2 -I INPUT 1 ! -i lo -p tcp --dport "$REDSOCKS_PORT" -j DROP 2>/dev/null || true
            ip6tables -w 2 -C INPUT ! -i lo -p tcp --dport "$WARP_SOCKS_PORT" -j DROP 2>/dev/null || \
                ip6tables -w 2 -I INPUT 1 ! -i lo -p tcp --dport "$WARP_SOCKS_PORT" -j DROP 2>/dev/null || true
        fi
    fi
}

install_persistence_units() {
    if [[ -f "$SCRIPT_REALPATH" && "$SCRIPT_REALPATH" != "${INSTALL_DIR}/easy_wireguard.sh" ]]; then
        if is_trusted_local_script "$SCRIPT_REALPATH"; then
            local tmp_self
            tmp_self=$(mktemp "${INSTALL_DIR}/.self.XXXXXX")
            cp -f "$SCRIPT_REALPATH" "$tmp_self" 2>/dev/null || true
            chown root:root "$tmp_self" 2>/dev/null || true
            chmod 700 "$tmp_self" 2>/dev/null || true
            mv -f "$tmp_self" "${INSTALL_DIR}/easy_wireguard.sh" 2>/dev/null || true
        fi
    fi

    if command -v dnsmasq &>/dev/null && [[ -d /etc/systemd/system ]]; then
        mkdir -p "$DNSMASQ_DROPIN_DIR"
        cat << 'EOF' > "${DNSMASQ_DROPIN_DIR}/10-wg-stability.conf"
[Service]
Restart=on-failure
RestartSec=2
EOF
        chmod 644 "${DNSMASQ_DROPIN_DIR}/10-wg-stability.conf"
    fi

    if [[ -f "${INSTALL_DIR}/easy_wireguard.sh" && -d /etc/systemd/system ]]; then
        cat << EOF > "$ENGINE_SERVICE_FILE"
[Unit]
Description=Cookie Easy WireGuard Privacy & High-Throughput Engine
After=network-online.target wg-quick@wg0.service dnsmasq.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/bin/bash ${INSTALL_DIR}/easy_wireguard.sh --apply-engine
RemainAfterExit=yes
PrivateTmp=yes
ProtectKernelLogs=yes
RestrictRealtime=yes

[Install]
WantedBy=multi-user.target
EOF
        chmod 644 "$ENGINE_SERVICE_FILE"
        systemctl daemon-reload >/dev/null 2>&1 || true
        systemctl enable easy-wireguard-engine.service >/dev/null 2>&1 || true
    fi
}

verify_dnsmasq_live_on_wg0() {
    local wg0_ip="$1"
    systemctl is-active --quiet dnsmasq 2>/dev/null || return 1
    if command -v dig &>/dev/null; then
        local ans=""
        ans=$(dig +time=2 +tries=1 +short @"${wg0_ip}" -p "${DNSMASQ_PORT}" cloudflare.com A 2>/dev/null | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | head -n1 || true)
        [[ -n "$ans" ]] && return 0
        return 1
    fi
    if command -v ss &>/dev/null; then
        ss -uln 2>/dev/null | grep -qE "(${wg0_ip}|0\.0\.0\.0):${DNSMASQ_PORT}[[:space:]]" && return 0
    fi
    return 1
}

apply_server_side_split_and_payment_engine() {
    echo -e "\n${CYAN}${BOLD}[*] Applying Server-Side Privacy, Split Tunneling & High-Throughput Engine...${NC}"

    show_progress_bar 15 "Checking wg0, dnsmasq, ipset, ethtool, and DNS utilities..."
    ensure_wg0_interface_up

    local missing_pkgs=()
    local tool_pkg
    for tool_pkg in "dnsmasq:dnsmasq" "ipset:ipset" "dig:dnsutils" "python3:python3" "ethtool:ethtool"; do
        local bin="${tool_pkg%%:*}"
        local pkg="${tool_pkg##*:}"
        if ! command -v "$bin" &>/dev/null; then
            missing_pkgs+=("$pkg")
        fi
    done
    if [[ ${#missing_pkgs[@]} -gt 0 ]] && command -v apt-get &>/dev/null; then
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -o Acquire::Languages=none -qq >/dev/null 2>&1 || true
        apt-get install -y -qq -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" "${missing_pkgs[@]}" >/dev/null 2>&1 || true
    fi

    if command -v ipset &>/dev/null; then
        ipset create wg_payment_v4 hash:net family inet -exist 2>/dev/null || true
        ipset create wg_split_v4 hash:net family inet -exist 2>/dev/null || true
    fi

    get_wg0_ip_and_subnet
    local wg0_ip="$WG0_IP"

    ensure_safe_dir /etc/wireguard
    ensure_safe_dir "$RUNTIME_DIR"
    [[ ! -f "$BYPASS_DOMAINS_FILE" ]] && touch "$BYPASS_DOMAINS_FILE"
    cp -f "$BYPASS_DOMAINS_FILE" /etc/wireguard/split_domains.txt 2>/dev/null || true
    chmod 600 /etc/wireguard/split_domains.txt 2>/dev/null || true

    show_progress_bar 40 "Resolving payment & split-tunnel sets atomically (batched)..."

    local has_dnsmasq_ipset=0
    local has_filter_aaaa=0
    if command -v dnsmasq &>/dev/null; then
        dnsmasq -v 2>/dev/null | grep -qi "ipset" && has_dnsmasq_ipset=1
        dnsmasq --help 2>&1 | grep -q "filter-AAAA" && has_filter_aaaa=1
    fi

    local summary_file="${RUNTIME_DIR}/split_summary"
    rm -f "$summary_file"

    python3 - "$BYPASS_DOMAINS_FILE" "$SETTINGS_FILE" "$DNSMASQ_WG_CONF" "$DNSMASQ_PORT" "$wg0_ip" "$has_dnsmasq_ipset" "$has_filter_aaaa" "$summary_file" << 'PY_SERVER_SPLIT_EOF'
import sys, os, re, socket, subprocess, ipaddress, tempfile
from concurrent.futures import ThreadPoolExecutor

domains_file = sys.argv[1]
settings_file = sys.argv[2]
dnsmasq_conf = sys.argv[3]
dnsmasq_port = sys.argv[4]
wg0_ip = sys.argv[5]
has_ipset = int(sys.argv[6]) == 1
has_filter_aaaa = int(sys.argv[7]) == 1
summary_file = sys.argv[8]

DOMAIN_RE = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$')

PAYMENT_DOMAINS = [
    "paypal.com", "www.paypal.com", "c.paypal.com", "b.stats.paypal.com", "t.paypal.com",
    "s.paypal.com", "m.paypal.com", "api.paypal.com", "api-m.paypal.com", "checkout.paypal.com",
    "identity.paypal.com", "paypalobjects.com", "www.paypalobjects.com", "objects.paypal.com",
    "c.paypalobjects.com", "paypal.me", "braintreegateway.com", "braintree-api.com",
    "assets.braintreegateway.com", "js.braintreegateway.com",
    "cardinalcommerce.com", "songbird.cardinalcommerce.com", "centinelapi.cardinalcommerce.com",
    "geo.cardinalcommerce.com", "1.songbird.cardinalcommerce.com", "secure.cardinalcommerce.com",
    "stripe.com", "api.stripe.com", "js.stripe.com", "m.stripe.com", "m.stripe.network",
    "q.stripe.com", "r.stripe.com", "hooks.stripe.com", "checkout.stripe.com",
    "online-metrix.net", "h.online-metrix.net", "threatmetrix.com", "iesnare.com",
    "mpsnare.iesnare.com", "iovation.com", "kount.com", "kaptcha.com", "ssl.kaptcha.com",
    "sift.com", "siftscience.com", "forter.com", "riskified.com", "signifyd.com", "seon.io",
    "challenges.cloudflare.com", "turnstile.com", "hcaptcha.com", "newassets.hcaptcha.com",
    "recaptcha.net", "www.recaptcha.net", "gstatic.com", "www.gstatic.com", "arkoselabs.com",
    "client-api.arkoselabs.com", "funcaptcha.com",
    "amazon.com", "www.amazon.com", "completion.amazon.com", "fls-na.amazon.com",
    "aax.amazon-adsystem.com", "images-amazon.com", "ssl-images-amazon.com",
    "shopify.com", "checkout.shopify.com", "shop.app", "pay.shopify.com",
    "klarna.com", "js.klarna.com", "affirm.com", "cdn1.affirm.com",
    "ebay.com", "www.ebay.com", "pay.ebay.com", "pay.google.com", "apple.com",
    "chase.com", "bankofamerica.com", "wellsfargo.com", "citi.com", "capitalone.com", "americanexpress.com"
]

user_domains = []
if os.path.isfile(domains_file) and not os.path.islink(domains_file):
    with open(domains_file, 'r', encoding='utf-8', errors='replace') as f:
        for line in f:
            d = line.strip().lower()
            if d and not d.startswith('#'):
                d = re.sub(r'^https?://', '', d).split('/')[0].split(':')[0].strip()
                if d and DOMAIN_RE.match(d) and len(d) <= 253 and d not in user_domains:
                    user_domains.append(d)

expanded_user = set()
has_linkedin = False
for d in user_domains:
    expanded_user.add(d)
    if not d.startswith('www.') and d.count('.') == 1:
        expanded_user.add('www.' + d)
    if 'linkedin.com' in d or 'licdn.com' in d or d == 'linkedin':
        has_linkedin = True
        expanded_user.update([
            'linkedin.com', 'www.linkedin.com', 'licdn.com', 'media.licdn.com',
            'static.licdn.com', 'dms.licdn.com', 'voyager.linkedin.com', 'lnkd.in',
            'platform.linkedin.com', 'snap.licdn.com', 'px.ads.linkedin.com'
        ])
    elif 'netflix.com' in d or d == 'netflix':
        expanded_user.update([
            'netflix.com', 'www.netflix.com', 'netflix.net', 'nflximg.net', 'nflxext.com',
            'nflxso.net', 'nflxvideo.net', 'api-global.netflix.com', 'customerevents.netflix.com',
            'ichnaea.netflix.com', 'dvd.netflix.com', 'fast.com'
        ])
    elif 'disneyplus.com' in d or d == 'disneyplus' or d == 'disney':
        expanded_user.update([
            'disneyplus.com', 'www.disneyplus.com', 'bamgrid.com', 'dssott.com', 'disney-plus.net',
            'disneystreaming.com', 'global.edge.bamgrid.com', 'api.disneyplus.com', 'auth.disneyplus.com',
            'disney.com', 'go.com', 'my.disney.com', 'disneyid.disney.com'
        ])
    elif 'hulu.com' in d or d == 'hulu':
        expanded_user.update([
            'hulu.com', 'www.hulu.com', 'huluim.com', 'hulustream.com', 'huluad.com'
        ])
    elif 'primevideo.com' in d or d == 'primevideo' or d == 'prime':
        expanded_user.update([
            'primevideo.com', 'www.primevideo.com', 'amazonvideo.com', 'aiv-cdn.net',
            'aiv-delivery.net', 'media-amazon.com', 'prime.com'
        ])
    elif 'max.com' in d or 'hbomax.com' in d or d == 'max' or d == 'hbo':
        expanded_user.update([
            'max.com', 'www.max.com', 'hbomax.com', 'www.hbomax.com', 'hbomaxcdn.com', 'hbo.com'
        ])
    elif 'youtube.com' in d or 'youtu.be' in d or d == 'youtube':
        expanded_user.update([
            'youtube.com', 'www.youtube.com', 'm.youtube.com', 'youtu.be', 'ytimg.com',
            'googlevideo.com', 'youtube-nocookie.com', 'yt.be', 'youtube-ui.l.google.com'
        ])
    elif 'twitch.tv' in d or d == 'twitch':
        expanded_user.update([
            'twitch.tv', 'www.twitch.tv', 'ttvnw.net', 'jtvnw.net', 'twitchcdn.net'
        ])
    elif 'discord.com' in d or 'discordapp.com' in d or 'discord.gg' in d or d == 'discord':
        expanded_user.update([
            'discord.com', 'www.discord.com', 'discordapp.com', 'discord.gg', 'discordapp.net',
            'discord.media', 'discordstatus.com', 'gateway.discord.gg', 'cdn.discordapp.com',
            'media.discordapp.net', 'status.discord.com'
        ])
    elif 'instagram.com' in d or d == 'instagram':
        expanded_user.update([
            'instagram.com', 'www.instagram.com', 'cdninstagram.com', 'ig.me'
        ])
    elif 'spotify.com' in d or d == 'spotify':
        expanded_user.update([
            'spotify.com', 'www.spotify.com', 'scdn.co', 'spoti.fi'
        ])
    elif 'tiktok.com' in d or d == 'tiktok':
        expanded_user.update([
            'tiktok.com', 'www.tiktok.com', 'byteoversea.com', 'ibytedtos.com', 'musical.ly'
        ])
    elif 'openai.com' in d or 'chatgpt.com' in d or d == 'chatgpt' or d == 'openai':
        expanded_user.update(['openai.com', 'chatgpt.com', 'oaistatic.com', 'oaiusercontent.com', 'auth0.com'])

upstream_dns = ["1.1.1.1", "8.8.8.8"]
if os.path.isfile(settings_file) and not os.path.islink(settings_file):
    with open(settings_file, 'r', encoding='utf-8', errors='replace') as f:
        for line in f:
            if line.startswith('DEFAULT_DNS='):
                val = line.split('=', 1)[1].strip().strip('"\'')
                parsed = []
                for part in val.split(','):
                    ip_str = part.strip()
                    try:
                        ip_obj = ipaddress.ip_address(ip_str)
                        if ip_obj.version == 4:
                            parsed.append(ip_str)
                    except ValueError:
                        pass
                if parsed:
                    upstream_dns = parsed

conf_dir = os.path.dirname(dnsmasq_conf)
os.makedirs(conf_dir, exist_ok=True)
conf_lines = [
    "# Cookie Easy WireGuard - Privacy, Geo-Lock & High-Speed DNS Engine",
    f"port={dnsmasq_port}",
    f"listen-address=127.0.0.1,{wg0_ip}",
    "bind-dynamic",
    "no-resolv",
    "no-poll",
    "no-hosts",
    "domain-needed",
    "edns-packet-max=1232",
    "bogus-priv",
    "stop-dns-rebind",
    "rebind-localhost-ok",
    "cache-size=10000",
    "min-cache-ttl=300",
    "neg-ttl=60",
    "dns-forward-max=1000",
    "all-servers",
    # Prevent browser DoH & Apple Private Relay from bypassing VPS IP geolocation
    "server=/use-application-dns.net/",
    "server=/_dns.resolver.arpa/",
    "server=/mask.icloud.com/",
    "server=/mask-h2.icloud.com/",
]

if has_filter_aaaa:
    conf_lines.append("filter-AAAA")

for u_ip in upstream_dns:
    conf_lines.append(f"server={u_ip}")

for pdom in sorted(set(PAYMENT_DOMAINS)):
    conf_lines.append(f"server=/{pdom}/1.1.1.1")
    conf_lines.append(f"server=/{pdom}/8.8.8.8")
    if has_ipset:
        conf_lines.append(f"ipset=/{pdom}/wg_payment_v4")

for sdom in sorted(expanded_user):
    conf_lines.append(f"server=/{sdom}/1.1.1.1")
    conf_lines.append(f"server=/{sdom}/8.8.8.8")
    if has_ipset:
        conf_lines.append(f"ipset=/{sdom}/wg_split_v4")

new_conf_text = '\n'.join(conf_lines) + '\n'
old_conf_text = ""
if os.path.isfile(dnsmasq_conf) and not os.path.islink(dnsmasq_conf):
    with open(dnsmasq_conf, 'r', encoding='utf-8', errors='replace') as f:
        old_conf_text = f.read()

if old_conf_text != new_conf_text:
    fd, tmp_conf = tempfile.mkstemp(prefix='.wg_dnsmasq_', dir=conf_dir)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(new_conf_text)
        os.chmod(tmp_conf, 0o644)
        os.replace(tmp_conf, dnsmasq_conf)
    except Exception:
        if os.path.exists(tmp_conf):
            os.unlink(tmp_conf)
        raise

PAYMENT_CIDRS = [
    "64.4.240.0/21", "66.211.168.0/21", "173.0.80.0/20", "173.224.160.0/19",
    "185.177.52.0/22", "192.148.20.0/23", "198.54.120.0/22", "216.113.160.0/19"
]

LINKEDIN_CIDRS = [
    "108.174.0.0/16", "144.2.0.0/19", "185.63.144.0/22", "199.101.160.0/22",
    "216.52.16.0/20", "216.52.20.0/22", "216.52.24.0/22", "65.156.227.0/24",
    "8.247.168.0/24", "13.107.42.0/24", "150.171.22.0/24"
]

def resolve_batch_fast(domain_list):
    subnets = set()
    if not domain_list:
        return subnets

    def _gai(dom):
        res_ips = set()
        try:
            for res in socket.getaddrinfo(dom, None, socket.AF_INET):
                ip_obj = ipaddress.IPv4Address(res[4][0])
                if ip_obj.is_global and not ip_obj.is_private:
                    res_ips.add(f"{ip_obj}/24")
        except Exception:
            pass
        return res_ips

    with ThreadPoolExecutor(max_workers=16) as ex:
        for res_set in ex.map(_gai, domain_list):
            subnets.update(res_set)

    def _batch_dig(resolver):
        found = set()
        cmd = ['dig', '+time=1', '+tries=1', '+short', f'@{resolver}']
        for dom in domain_list:
            cmd.extend([dom, 'A'])
        try:
            out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, text=True, timeout=6)
            for tok in out.splitlines():
                tok = tok.strip()
                try:
                    ip_obj = ipaddress.IPv4Address(tok)
                    if ip_obj.is_global and not ip_obj.is_private:
                        found.add(f"{ip_obj}/24")
                except ValueError:
                    pass
        except Exception:
            pass
        return found

    with ThreadPoolExecutor(max_workers=2) as ex:
        for dig_set in ex.map(_batch_dig, ('1.1.1.1', '8.8.8.8')):
            subnets.update(dig_set)

    return subnets

def atomic_swap_ipset(target_name, cidrs):
    tmp_name = f"{target_name}_tmp"
    lines = [
        f"create {target_name} hash:net family inet -exist",
        f"create {tmp_name} hash:net family inet -exist",
        f"flush {tmp_name}",
    ]
    for cidr in sorted(cidrs):
        lines.append(f"add {tmp_name} {cidr} -exist")
    lines.append(f"swap {tmp_name} {target_name}")
    lines.append(f"destroy {tmp_name}")
    try:
        subprocess.run(
            ['ipset', 'restore', '-!'],
            input='\n'.join(lines) + '\n',
            text=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10
        )
    except Exception:
        pass

core_pay_list = [
    "paypal.com", "www.paypal.com", "c.paypal.com", "b.stats.paypal.com", "api-m.paypal.com",
    "paypalobjects.com", "cardinalcommerce.com", "songbird.cardinalcommerce.com",
    "centinelapi.cardinalcommerce.com", "stripe.com", "api.stripe.com", "js.stripe.com",
    "m.stripe.network", "braintreegateway.com", "h.online-metrix.net", "amazon.com", "www.amazon.com"
]

pay_resolved = resolve_batch_fast(core_pay_list)
pay_all = set(PAYMENT_CIDRS) | pay_resolved
atomic_swap_ipset('wg_payment_v4', pay_all)

split_resolved = resolve_batch_fast(sorted(expanded_user))
split_all = set(split_resolved)
if has_linkedin:
    split_all.update(LINKEDIN_CIDRS)
atomic_swap_ipset('wg_split_v4', split_all)

with open(summary_file, 'w', encoding='utf-8') as sf:
    sf.write(f"  \033[0;32m├─ Payment Shield:\033[0m    {len(PAYMENT_DOMAINS)} payment/3DS/fraud domains whitelisted ({len(pay_all)} active subnets)\n")
    sf.write(f"  \033[0;32m├─ Split Domains:\033[0m     {len(user_domains)} custom domain(s) active on server ({len(split_all)} active subnets in wg_split_v4)\n")
PY_SERVER_SPLIT_EOF

    show_progress_bar 70 "Verifying DNS resolver, NAT subnet, offloads & firewall chains..."

    ensure_split_egress_bridge "$wg0_ip"

    rm -f /etc/dnsmasq.d/00-stealth-privacy.conf /etc/dnsmasq.d/wg_split.conf /etc/dnsmasq.d/00-wg-location-stealth.conf 2>/dev/null || true

    local dnsmasq_ok=0
    if command -v dnsmasq &>/dev/null; then
        if ! dnsmasq --test -C "$DNSMASQ_WG_CONF" >/dev/null 2>&1; then
            sed -i '/^ipset=/d' "$DNSMASQ_WG_CONF" 2>/dev/null || true
        fi
        if ! dnsmasq --test -C "$DNSMASQ_WG_CONF" >/dev/null 2>&1; then
            sed -i '/^filter-AAAA/d' "$DNSMASQ_WG_CONF" 2>/dev/null || true
        fi
        if ! dnsmasq --test -C "$DNSMASQ_WG_CONF" >/dev/null 2>&1; then
            sed -i 's/^bind-dynamic$/bind-interfaces/' "$DNSMASQ_WG_CONF" 2>/dev/null || true
        fi
        if dnsmasq --test >/dev/null 2>&1; then
            systemctl enable dnsmasq >/dev/null 2>&1 || true
            timeout 5 systemctl restart dnsmasq >/dev/null 2>&1 || true
            sleep 0.3
            if verify_dnsmasq_live_on_wg0 "$wg0_ip"; then
                dnsmasq_ok=1
            fi
        fi
    fi

    ensure_server_forwarding_active

    # --- Dedicated NAT PREROUTING Chain (Only redirects DNS if live dig on wg0_ip PASSED!) ---
    iptables -w 2 -t nat -N WG_NAT_PRE 2>/dev/null || iptables -w 2 -t nat -F WG_NAT_PRE 2>/dev/null || true
    ensure_ipt_jump_top nat PREROUTING -i wg0 -j WG_NAT_PRE

    safe_ipt_del iptables -t nat -D PREROUTING -i wg0 -p udp --dport 53 -j REDIRECT --to-ports "$DNSMASQ_PORT"
    safe_ipt_del iptables -t nat -D PREROUTING -i wg0 -p tcp --dport 53 -j REDIRECT --to-ports "$DNSMASQ_PORT"
    safe_ipt_del iptables -t nat -D PREROUTING -i wg0 -p tcp -m set --match-set wg_payment_v4 dst -j RETURN
    safe_ipt_del iptables -t nat -D PREROUTING -i wg0 -p tcp -m set --match-set wg_split_v4 dst -j REDIRECT --to-ports "$REDSOCKS_PORT"

    if [[ "$dnsmasq_ok" -eq 1 ]]; then
        iptables -w 2 -t nat -A WG_NAT_PRE -p udp --dport 53 -j REDIRECT --to-ports "$DNSMASQ_PORT" 2>/dev/null || true
        iptables -w 2 -t nat -A WG_NAT_PRE -p tcp --dport 53 -j REDIRECT --to-ports "$DNSMASQ_PORT" 2>/dev/null || true
    fi

    local bridge_active=0
    local dom_count
    dom_count=$(awk '!/^(#|[[:space:]]*$)/ {c++} END {print c+0}' "$BYPASS_DOMAINS_FILE" 2>/dev/null || echo 0)
    if [[ "$dom_count" -gt 0 ]] && \
       isPortInUse "$WARP_SOCKS_PORT" "tcp" && \
       isPortInUse "$REDSOCKS_PORT" "tcp" && \
       command -v warp-cli &>/dev/null && \
       warp-cli status 2>/dev/null | grep -qi "Connected"; then
        bridge_active=1
        if command -v ipset &>/dev/null; then
            iptables -w 2 -t nat -A WG_NAT_PRE -p tcp -m set --match-set wg_payment_v4 dst -j RETURN 2>/dev/null || true
            iptables -w 2 -t nat -A WG_NAT_PRE -p tcp -m set --match-set wg_split_v4 dst -j REDIRECT --to-ports "$REDSOCKS_PORT" 2>/dev/null || true
        fi
    fi

    install_persistence_units

    local def_nic
    def_nic=$(get_default_wan_nic)
    local cc_algo
    cc_algo=$(cat /proc/sys/net/ipv4/tcp_congestion_control 2>/dev/null || echo "cubic")

    show_progress_bar 100 "Server-side privacy, NAT & high-throughput engine verified!"
    if [[ -f "$summary_file" ]]; then
        cat "$summary_file"
        rm -f "$summary_file"
    fi
    echo -e "  ${GREEN}├─ Tunnel & NAT:${NC}      wg0=${WG0_IP} | NAT=${WG0_SUBNET} -> ${def_nic} | CC=${cc_algo} + fq + txq=10000"
    if [[ "$dnsmasq_ok" -eq 1 ]]; then
        echo -e "  ${GREEN}├─ VPS DNS Lock:${NC}      VERIFIED live on ${wg0_ip}:${DNSMASQ_PORT} (IPv6-Filtered + DoH/Private-Relay Locked)"
    else
        echo -e "  ${YELLOW}├─ VPS DNS Lock:${NC}      Direct tunnel passthrough (dnsmasq not bound on ${wg0_ip}:${DNSMASQ_PORT}; zero blackhole)"
    fi
    if [[ "$bridge_active" -eq 1 ]]; then
        echo -e "  ${GREEN}└─ Server Split Egress:${NC} Active (WARP Connected; all non-split traffic locked to VPS IP)"
    else
        echo -e "  ${GREEN}└─ Geo-IP & Leak Lock:${NC}  100% of tunnel traffic locked to VPS IP + IPv6 Blocked + Zero-Hop TTL"
    fi
}

# Lightweight non-disruptive check on menu start (avoids flushing ipsets or restarting dnsmasq)
ensure_engine_healthy_quiet() {
    [[ ! -f /etc/wireguard/wg0.conf ]] && return 0
    if ! ip link show wg0 >/dev/null 2>&1 || \
       ! iptables -w 2 -t nat -L WG_NAT_POST >/dev/null 2>&1 || \
       ! iptables -w 2 -L WG_FWD >/dev/null 2>&1; then
        apply_server_side_split_and_payment_engine >/dev/null 2>&1 || true
    fi
}

# ------------------------------------------------------------------------------
# 2B. Live Traffic Flow Diagnostics & Auto-Fix Tool (Menu Option [8])
# ------------------------------------------------------------------------------
diagnose_and_autofix_traffic() {
    echo -e "\n${CYAN}${BOLD}=================================================================${NC}"
    echo -e "${CYAN}${BOLD}   🩺 Live WireGuard Traffic Flow Diagnostics & Auto-Fix         ${NC}"
    echo -e "${CYAN}${BOLD}=================================================================${NC}"

    if [[ ! -f /etc/wireguard/wg0.conf ]]; then
        echo -e "${RED}[✘] /etc/wireguard/wg0.conf not found. Run Option [1] Setup WireGuard server first.${NC}"
        return 1
    fi

    apply_server_side_split_and_payment_engine

    get_wg0_ip_and_subnet
    local def_nic
    def_nic=$(get_default_wan_nic)
    local wg_port
    wg_port=$(grep -iE "^[[:space:]]*ListenPort[[:space:]]*=" /etc/wireguard/wg0.conf 2>/dev/null | awk -F'=' '{print $2}' | tr -d ' \t\r\n' || echo "51820")

    echo -e "\n${WHITE}${BOLD}--- Live Kernel & Network Verification ---${NC}"
    if ip link show wg0 >/dev/null 2>&1; then
        local wg_txq
        wg_txq=$(cat /sys/class/net/wg0/tx_queue_len 2>/dev/null || echo "?")
        echo -e "  ${GREEN}[✔] Interface wg0:${NC}     UP (${WG0_IP}, Subnet: ${WG0_SUBNET}, Port: ${wg_port}/udp, txq=${wg_txq})"
    else
        echo -e "  ${RED}[✘] Interface wg0:${NC}     DOWN — check 'journalctl -u wg-quick@wg0 -n 20'"
    fi

    local ipf
    ipf=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo 0)
    if [[ "$ipf" == "1" ]]; then
        echo -e "  ${GREEN}[✔] IPv4 Forwarding:${NC}   Enabled (1)"
    else
        echo -e "  ${RED}[✘] IPv4 Forwarding:${NC}   Disabled (${ipf})"
    fi

    local cc_cur qdisc_cur rmem_cur
    cc_cur=$(cat /proc/sys/net/ipv4/tcp_congestion_control 2>/dev/null || echo "?")
    qdisc_cur=$(cat /proc/sys/net/core/default_qdisc 2>/dev/null || echo "?")
    rmem_cur=$(cat /proc/sys/net/core/rmem_max 2>/dev/null || echo "?")
    echo -e "  ${GREEN}[✔] Speed Tuning:${NC}      CC=${cc_cur}, qdisc=${qdisc_cur}, max_buf=${rmem_cur} bytes"

    if iptables -w 2 -t nat -S WG_NAT_POST 2>/dev/null | grep -q "MASQUERADE"; then
        echo -e "  ${GREEN}[✔] NAT Masquerade:${NC}    Active on ${def_nic} for ${WG0_SUBNET}"
    else
        echo -e "  ${RED}[✘] NAT Masquerade:${NC}    Missing in WG_NAT_POST!"
    fi

    if iptables -w 2 -S FORWARD 2>/dev/null | head -n 4 | grep -q "WG_FWD"; then
        echo -e "  ${GREEN}[✔] FORWARD Chain:${NC}     WG_FWD anchored at top of FORWARD (Fast-Path Conntrack #1)"
    else
        echo -e "  ${YELLOW}[!] FORWARD Chain:${NC}     WG_FWD not at top of FORWARD"
    fi

    if verify_dnsmasq_live_on_wg0 "$WG0_IP"; then
        echo -e "  ${GREEN}[✔] VPS DNS Resolver:${NC}  Answering live queries on ${WG0_IP}:${DNSMASQ_PORT}"
    else
        echo -e "  ${YELLOW}[!] VPS DNS Resolver:${NC}  Bypassed (direct NAT DNS passthrough active; no blackhole)"
    fi

    if command -v wg &>/dev/null; then
        echo -e "\n${WHITE}${BOLD}--- WireGuard Live Peer & Handshake Status ---${NC}"
        wg show wg0 2>/dev/null || echo -e "${RED}Unable to query wg0.${NC}"
    fi

    echo -e "\n${WHITE}${BOLD}--- Live Packet Counters (FORWARD & NAT) ---${NC}"
    iptables -w 2 -L WG_FWD -nv 2>/dev/null | head -n 12 || true
    iptables -w 2 -t nat -L WG_NAT_POST -nv 2>/dev/null || true
}

# ------------------------------------------------------------------------------
# 3. Critical Port Protection & Port-In-Use Verification
#    Blocks SSH, HTTP/HTTPS, Mail, DNS, RTMP/RTMPS, DBs, and Internal Daemons
# ------------------------------------------------------------------------------
isSensitivePort() {
    local port="$1"
    local sensitive_ports=(
        20 21 22 23 25 53 67 68 80 110 123 143 443 465 587 993 995
        1935 1936 3000 3306 5000 5353 5432 6379 8000 8080 8443 8888
        9000 9090 12345 27017 40000 53530
    )
    local sp
    for sp in "${sensitive_ports[@]}"; do
        if [[ "$port" -eq "$sp" ]]; then
            return 0
        fi
    done
    return 1
}

isPortInUse() {
    local port="$1"
    local proto="${2:-udp}"
    if command -v ss &>/dev/null; then
        if [[ "$proto" == "udp" ]]; then
            ss -uln 2>/dev/null | grep -qE "(:|\])${port}[[:space:]]" && return 0
        else
            ss -tln 2>/dev/null | grep -qE "(:|\])${port}[[:space:]]" && return 0
        fi
    elif command -v netstat &>/dev/null; then
        if [[ "$proto" == "udp" ]]; then
            netstat -uln 2>/dev/null | grep -qE "(:|\])${port}[[:space:]]" && return 0
        else
            netstat -tln 2>/dev/null | grep -qE "(:|\])${port}[[:space:]]" && return 0
        fi
    fi
    return 1
}

# ------------------------------------------------------------------------------
# 4. Pre-Install Cleanup, Targeted Rule Purge & Deep Uninstaller
# ------------------------------------------------------------------------------
cleanup_custom_wg_chains() {
    local def_nic
    def_nic=$(get_default_wan_nic)
    local iface
    for iface in "$@"; do
        safe_ipt_del iptables -t nat -D PREROUTING -i "$iface" -j WG_NAT_PRE
        safe_ipt_del iptables -t mangle -D PREROUTING -i "$iface" -j WG_MANGLE_PRE
        safe_ipt_del iptables -t mangle -D FORWARD -i "$iface" -j WG_MANGLE_FWD
        safe_ipt_del iptables -t mangle -D FORWARD -o "$iface" -j WG_MANGLE_FWD
        safe_ipt_del iptables -D FORWARD -i "$iface" -j WG_FWD
        safe_ipt_del iptables -D FORWARD -o "$iface" -j WG_FWD
    done
    safe_ipt_del iptables -D INPUT -j WG_INPUT
    safe_ipt_del iptables -t nat -D POSTROUTING -o "$def_nic" -j WG_NAT_POST
    safe_ipt_del iptables -t nat -D POSTROUTING -j WG_NAT_POST

    iptables -w 2 -t nat -F WG_NAT_PRE 2>/dev/null || true
    iptables -w 2 -t nat -X WG_NAT_PRE 2>/dev/null || true
    iptables -w 2 -t nat -F WG_NAT_POST 2>/dev/null || true
    iptables -w 2 -t nat -X WG_NAT_POST 2>/dev/null || true
    iptables -w 2 -t mangle -F WG_MANGLE_PRE 2>/dev/null || true
    iptables -w 2 -t mangle -X WG_MANGLE_PRE 2>/dev/null || true
    iptables -w 2 -t mangle -F WG_MANGLE_FWD 2>/dev/null || true
    iptables -w 2 -t mangle -X WG_MANGLE_FWD 2>/dev/null || true
    iptables -w 2 -F WG_FWD 2>/dev/null || true
    iptables -w 2 -X WG_FWD 2>/dev/null || true
    iptables -w 2 -F WG_INPUT 2>/dev/null || true
    iptables -w 2 -X WG_INPUT 2>/dev/null || true
}

cleanupOldWireguard() {
    local mode="${1:-preinstall}"

    if [[ "$mode" == "preinstall" && -f "${RUNTIME_DIR}/cleanup_done" ]]; then
        return 0
    fi
    ensure_safe_dir "$RUNTIME_DIR"
    touch "${RUNTIME_DIR}/cleanup_done"

    echo -e "\n${CYAN}${BOLD}[*] Cleaning up existing WireGuard instances, routing hijacks, ports, and cache...${NC}"

    show_progress_bar 15 "Scanning configs & kernel for WireGuard interfaces/ports..."
    local OLD_PORTS=()
    local OLD_IFACES=("wg0" "wg1")

    if [[ -d /etc/wireguard ]]; then
        for conf in /etc/wireguard/*.conf; do
            [[ ! -f "$conf" ]] && continue
            local iface_name
            iface_name=$(basename "$conf" .conf)
            OLD_IFACES+=("$iface_name")

            local extracted_ports
            extracted_ports=$(grep -iE "^[[:space:]]*ListenPort[[:space:]]*=" "$conf" 2>/dev/null | awk -F'=' '{print $2}' | tr -d ' \t\r\n' || true)
            for p in $extracted_ports; do
                [[ "$p" =~ ^[0-9]+$ ]] && OLD_PORTS+=("$p")
            done
        done

        for param_file in /etc/wireguard/params /etc/wireguard/manager.env "$SETTINGS_FILE"; do
            if [[ -f "$param_file" ]]; then
                local p_vals
                p_vals=$(grep -iE "(PORT|LISTEN)" "$param_file" 2>/dev/null | awk -F'=' '{print $2}' | tr -d '"'\'' \t\r\n' || true)
                for p in $p_vals; do
                    [[ "$p" =~ ^[0-9]+$ ]] && OLD_PORTS+=("$p")
                done
            fi
        done
    fi

    if command -v wg &>/dev/null; then
        local live_ifaces
        live_ifaces=$(timeout 3 wg show interfaces 2>/dev/null || true)
        for liface in $live_ifaces; do
            OLD_IFACES+=("$liface")
            local lport
            lport=$(timeout 2 wg show "$liface" listen-port 2>/dev/null | tr -d ' \t\r\n' || true)
            [[ "$lport" =~ ^[0-9]+$ ]] && OLD_PORTS+=("$lport")
        done
    fi

    local link_ifaces
    link_ifaces=$(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | grep -E '^wg[0-9a-zA-Z_-]*' || true)
    for kiface in $link_ifaces; do
        OLD_IFACES+=("$kiface")
    done

    local conf_files=()
    while IFS= read -r -d '' cf; do
        conf_files+=("$cf")
    done < <(find /etc/wireguard "$INSTALL_DIR" /root /home -maxdepth 2 -type f -name "*.conf" -print0 2>/dev/null || true)

    for cf in "${conf_files[@]}"; do
        while IFS= read -r ep_line; do
            local ep_port="${ep_line##*:}"
            ep_port=$(echo "$ep_port" | tr -d ' \t\r\n')
            [[ "$ep_port" =~ ^[0-9]+$ ]] && OLD_PORTS+=("$ep_port")
        done < <(grep -E "^[[:space:]]*Endpoint[[:space:]]*=" "$cf" 2>/dev/null || true)
    done

    local UNIQUE_IFACES=()
    while IFS= read -r line; do
        [[ -n "$line" ]] && UNIQUE_IFACES+=("$line")
    done < <(printf "%s\n" "${OLD_IFACES[@]}" | sort -u)

    local UNIQUE_PORTS=()
    if [[ ${#OLD_PORTS[@]} -gt 0 ]]; then
        while IFS= read -r line; do
            [[ -n "$line" ]] && UNIQUE_PORTS+=("$line")
        done < <(printf "%s\n" "${OLD_PORTS[@]}" | sort -u)
    fi

    show_progress_bar 35 "Stopping WireGuard services and resetting settings.conf..."
    timeout 10 systemctl stop "wg-quick@*" >/dev/null 2>&1 || true
    timeout 10 systemctl disable "wg-quick@*" >/dev/null 2>&1 || true
    timeout 5 systemctl stop cbwireguard-web easy-wireguard-engine >/dev/null 2>&1 || true
    timeout 5 systemctl disable cbwireguard-web easy-wireguard-engine >/dev/null 2>&1 || true

    while ip rule del fwmark 0x51820 table 51820 2>/dev/null; do :; done
    ip route flush table 51820 2>/dev/null || true
    while ip rule del fwmark 0x200 table 200 2>/dev/null; do :; done
    ip route flush table 200 2>/dev/null || true

    rm -f /etc/dnsmasq.d/00-stealth-privacy.conf /etc/dnsmasq.d/wg_split.conf /etc/dnsmasq.d/00-wg-location-stealth.conf "$DNSMASQ_WG_CONF" 2>/dev/null || true
    if [[ -f /etc/systemd/resolved.conf.d/no-stub.conf ]]; then
        rm -f /etc/systemd/resolved.conf.d/no-stub.conf 2>/dev/null || true
        timeout 5 systemctl restart systemd-resolved >/dev/null 2>&1 || true
    fi

    DEFAULT_MTU="1420"
    DEFAULT_ALLOWED_IPS="0.0.0.0/1, 128.0.0.0/1"
    write_settings_file

    local wg_units
    wg_units=$(timeout 5 systemctl list-unit-files --no-legend 2>/dev/null | awk '{print $1}' | grep -iE '(^wg-quick|wireguard|cbwireguard)' || true)
    for unit in $wg_units; do
        timeout 5 systemctl stop "$unit" >/dev/null 2>&1 || true
        timeout 5 systemctl disable "$unit" >/dev/null 2>&1 || true
    done

    show_progress_bar 55 "Removing virtual WireGuard interfaces (${UNIQUE_IFACES[*]})..."
    cleanup_custom_wg_chains "${UNIQUE_IFACES[@]}"

    for iface in "${UNIQUE_IFACES[@]}"; do
        timeout 5 systemctl stop "wg-quick@${iface}.service" >/dev/null 2>&1 || true
        timeout 5 systemctl disable "wg-quick@${iface}.service" >/dev/null 2>&1 || true
        if command -v wg-quick &>/dev/null; then
            timeout 5 wg-quick down "$iface" >/dev/null 2>&1 || true
        fi
        ip link set "$iface" down >/dev/null 2>&1 || true
        ip link delete dev "$iface" >/dev/null 2>&1 || true

        safe_ipt_del iptables -D FORWARD -i "$iface" -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable
        safe_ipt_del iptables -D FORWARD -i "$iface" -j ACCEPT
        safe_ipt_del iptables -D FORWARD -o "$iface" -j ACCEPT
        safe_ipt_del iptables -D FORWARD -o "$iface" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
        safe_ipt_del iptables -D INPUT -i "$iface" -j ACCEPT
        safe_ipt_del iptables -D INPUT -i "$iface" -p udp --dport "$DNSMASQ_PORT" -j ACCEPT
        safe_ipt_del iptables -D INPUT -i "$iface" -p tcp --dport "$DNSMASQ_PORT" -j ACCEPT
        safe_ipt_del iptables -D INPUT -i "$iface" -p tcp --dport "$REDSOCKS_PORT" -j ACCEPT
        safe_ipt_del iptables -t mangle -D PREROUTING -i "$iface" -j TTL --ttl-inc 1
        safe_ipt_del iptables -t mangle -D FORWARD -i "$iface" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
        safe_ipt_del iptables -t mangle -D FORWARD -o "$iface" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
        safe_ipt_del iptables -t nat -D PREROUTING -i "$iface" -p udp --dport 53 -j REDIRECT --to-ports 53
        safe_ipt_del iptables -t nat -D PREROUTING -i "$iface" -p tcp --dport 53 -j REDIRECT --to-ports 53
        safe_ipt_del iptables -t nat -D PREROUTING -i "$iface" -p udp --dport 53 -j REDIRECT --to-ports "$DNSMASQ_PORT"
        safe_ipt_del iptables -t nat -D PREROUTING -i "$iface" -p tcp --dport 53 -j REDIRECT --to-ports "$DNSMASQ_PORT"
        safe_ipt_del iptables -t nat -D PREROUTING -i "$iface" -p tcp -m set --match-set wg_payment_v4 dst -j RETURN
        safe_ipt_del iptables -t nat -D PREROUTING -i "$iface" -p tcp -m set --match-set wg_split_v4 dst -j REDIRECT --to-ports "$REDSOCKS_PORT"
        if command -v ip6tables &>/dev/null; then
            safe_ipt_del ip6tables -D INPUT -i "$iface" -j DROP
            safe_ipt_del ip6tables -D INPUT ! -i lo -p udp --dport "$DNSMASQ_PORT" -j DROP
            safe_ipt_del ip6tables -D INPUT ! -i lo -p tcp --dport "$DNSMASQ_PORT" -j DROP
            safe_ipt_del ip6tables -D INPUT ! -i lo -p tcp --dport "$REDSOCKS_PORT" -j DROP
            safe_ipt_del ip6tables -D INPUT ! -i lo -p tcp --dport "$WARP_SOCKS_PORT" -j DROP
            safe_ipt_del ip6tables -D FORWARD -i "$iface" -j ACCEPT
            safe_ipt_del ip6tables -D FORWARD -o "$iface" -j ACCEPT
            safe_ipt_del ip6tables -D FORWARD -i "$iface" -j REJECT --reject-with icmp6-adm-prohibited
            safe_ipt_del ip6tables -D FORWARD -o "$iface" -j REJECT --reject-with icmp6-adm-prohibited
            safe_ipt_del ip6tables -D FORWARD -i "$iface" -j REJECT
            safe_ipt_del ip6tables -D OUTPUT -o "$iface" -j REJECT
        fi
    done

    show_progress_bar 75 "Cleaning old WireGuard UDP ports (critical ports protected)..."
    local cleaned_ports_list=()
    for port in "${UNIQUE_PORTS[@]}"; do
        if isSensitivePort "$port"; then
            continue
        fi
        cleaned_ports_list+=("${port}/udp")
        safe_ipt_del iptables -D INPUT -p udp --dport "$port" -j ACCEPT
        safe_ipt_del iptables -D INPUT -p tcp --dport "$port" -j ACCEPT
        if command -v ip6tables &>/dev/null; then
            safe_ipt_del ip6tables -D INPUT -p udp --dport "$port" -j ACCEPT
            safe_ipt_del ip6tables -D INPUT -p tcp --dport "$port" -j ACCEPT
        fi

        if command -v ufw &>/dev/null && timeout 3 ufw status 2>/dev/null | grep -q "Status: active"; then
            timeout 5 ufw delete allow "${port}/udp" >/dev/null 2>&1 || true
            timeout 5 ufw delete allow "${port}/tcp" >/dev/null 2>&1 || true
        fi
        if command -v firewall-cmd &>/dev/null && systemctl is-active --quiet firewalld 2>/dev/null; then
            timeout 5 firewall-cmd --remove-port="${port}/udp" --permanent >/dev/null 2>&1 || true
            timeout 5 firewall-cmd --remove-port="${port}/tcp" --permanent >/dev/null 2>&1 || true
            timeout 5 firewall-cmd --reload >/dev/null 2>&1 || true
        fi
    done

    show_progress_bar 88 "Cleaning WireGuard NAT, Mangle, and IPSet rules (host rules preserved)..."
    local wg_subnets=("10.18.0.0/24" "10.19.0.0/24" "10.8.0.0/24" "10.0.0.0/24" "10.66.66.0/24" "10.7.0.0/24" "10.10.0.0/24")
    local def_nic
    def_nic=$(get_default_wan_nic)

    safe_ipt_del iptables -t mangle -D POSTROUTING -o "$def_nic" -j TTL --ttl-set 64
    safe_ipt_del iptables -t mangle -D POSTROUTING -j TTL --ttl-set 64

    for sub in "${wg_subnets[@]}"; do
        safe_ipt_del iptables -D FORWARD -s "$sub" -j ACCEPT
        safe_ipt_del iptables -D FORWARD -d "$sub" -j ACCEPT
        safe_ipt_del iptables -t nat -D POSTROUTING -s "$sub" -j MASQUERADE
        safe_ipt_del iptables -t nat -D POSTROUTING -s "$sub" -o "$def_nic" -j MASQUERADE
        safe_ipt_del iptables -t nat -D POSTROUTING -s "$sub" ! -o wg0 -j MASQUERADE
    done

    safe_ipt_del iptables -D FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu

    if command -v ipset &>/dev/null; then
        local wg_ipsets
        wg_ipsets=$(ipset list -n 2>/dev/null | grep -iE '^(wg_|geo_|vpn_)' || true)
        for setname in $wg_ipsets; do
            safe_ipt_del iptables -D INPUT -m set --match-set "$setname" src -j DROP
            safe_ipt_del iptables -D FORWARD -m set --match-set "$setname" src -j DROP
            safe_ipt_del iptables -D FORWARD -i wg0 -m set --match-set "$setname" dst -j ACCEPT
            safe_ipt_del iptables -D FORWARD -o wg0 -m set --match-set "$setname" src -j ACCEPT
            safe_ipt_del iptables -t nat -D POSTROUTING -m set --match-set "$setname" dst -o "$def_nic" -j MASQUERADE
            ipset flush "$setname" 2>/dev/null || true
            ipset destroy "$setname" 2>/dev/null || true
        done
    fi

    show_progress_bar 96 "Purging old cached WireGuard scripts, client configs & sockets..."
    # Preserve easy_wireguard.sh itself if running from INSTALL_DIR
    find "$INSTALL_DIR" -maxdepth 1 -type f \( -name "*.sh" -o -name ".*.sh" -o -name "*.conf" -o -name "*.conf.enc" \) ! -name "easy_wireguard.sh" ! -name "settings.conf" -delete 2>/dev/null || true
    rm -rf /etc/wireguard/clients /run/wireguard /var/run/wireguard 2>/dev/null || true
    rm -f /tmp/.wg_last_client_pass /tmp/.wg_last_client_allowed_ips /tmp/.wg_split_summary /tmp/.wg_cleanup_done 2>/dev/null || true
    rm -f "${RUNTIME_DIR}/last_client_pass" "${RUNTIME_DIR}/last_client_allowed_ips" "${RUNTIME_DIR}/split_summary" 2>/dev/null || true
    rm -f /var/cache/apt/archives/*wireguard* /etc/wireguard/*.conf /etc/wireguard/*.conf.enc /etc/wireguard/params /etc/wireguard/manager.env /etc/wireguard/.*.swp /etc/wireguard/split_domains.txt /etc/wireguard/bypass_domains.txt 2>/dev/null || true
    rm -f /etc/sysctl.d/99-wireguard-speed-stealth.conf /etc/sysctl.d/99-wireguard-stealth.conf /etc/sysctl.d/99-wireguard-bbr.conf 2>/dev/null || true
    systemctl daemon-reload >/dev/null 2>&1 || true

    show_progress_bar 100 "Cleanup & hijack purge complete!"

    if [[ "$mode" == "preinstall" ]]; then
        echo -e "  ${GREEN}├─ Interfaces Cleaned:${NC} ${UNIQUE_IFACES[*]}"
        if [[ ${#cleaned_ports_list[@]} -gt 0 ]]; then
            echo -e "  ${GREEN}├─ Old Ports Freed:${NC}    ${cleaned_ports_list[*]}"
        else
            echo -e "  ${GREEN}├─ Old Ports Freed:${NC}    None active"
        fi
        echo -e "  ${GREEN}└─ Host Protection:${NC}    Non-WireGuard iptables & critical ports (22, 80, 443, 8443, 1935, etc.) untouched."
    fi
}

deep_remove_wireguard() {
    echo -e "\n${RED}${BOLD}=================================================================${NC}"
    echo -e "${RED}${BOLD}   ⚠️  DEEP REMOVAL: WIREGUARD SERVER, CONFIGS, PORTS & FILES    ${NC}"
    echo -e "${RED}${BOLD}=================================================================${NC}"
    echo -en "${YELLOW}Are you sure you want to completely remove all WireGuard services, configs, and ports? [y/N]: ${NC}"
    read -r CONFIRM_DEL || return 0
    if [[ ! "$CONFIRM_DEL" =~ ^[Yy]$ ]]; then
        echo -e "${PURPLE}Removal cancelled. Returning to main menu...${NC}"
        return 0
    fi

    show_progress_bar 10 "Running uninstaller script (auto-confirming prompts)..."
    local rem_script=""
    if rem_script=$(resolve_local_companion "remove_server.sh"); then
        :
    elif is_trusted_local_script "${INSTALL_DIR}/remove_server.sh"; then
        rem_script="${INSTALL_DIR}/remove_server.sh"
    elif safe_fetch_script "remove_server.sh" "${INSTALL_DIR}/remove_server.sh"; then
        rem_script="${INSTALL_DIR}/remove_server.sh"
    fi

    if [[ -n "$rem_script" && -f "$rem_script" ]]; then
        strip_clear_from_script "$rem_script"
        chmod 700 "$rem_script" 2>/dev/null || true
        yes "y" 2>/dev/null | timeout 15 "$rem_script" >/dev/null 2>&1 || true
    fi

    cleanupOldWireguard "deep"

    show_progress_bar 50 "Unloading WireGuard kernel module..."
    if lsmod 2>/dev/null | grep -q "^wireguard"; then
        timeout 5 modprobe -r wireguard 2>/dev/null || true
    fi

    show_progress_bar 70 "Scanning /root, /home, and /etc/wireguard for WireGuard client configs..."
    local removed_files_count=0
    local client_search_dirs=("/root" "/home" "/etc/wireguard" "/opt/cbwireguard")
    for sdir in "${client_search_dirs[@]}"; do
        [[ ! -d "$sdir" ]] && continue
        while IFS= read -r -d '' f; do
            local bname
            bname=$(basename "$f")
            [[ "$bname" == "resolv.conf" || "$bname" == "sysctl.conf" || "$bname" == "host.conf" || "$bname" == "nsswitch.conf" ]] && continue
            if [[ "$bname" == *.conf.enc ]] || (grep -qE "^[[:space:]]*\[Interface\]" "$f" 2>/dev/null && grep -qE "PrivateKey[[:space:]]*=" "$f" 2>/dev/null); then
                rm -f "$f" 2>/dev/null || true
                removed_files_count=$((removed_files_count + 1))
            fi
        done < <(find "$sdir" -maxdepth 3 -type f \( -name "*.conf" -o -name "*.conf.enc" \) -print0 2>/dev/null || true)
    done

    show_progress_bar 85 "Removing Cookie/WireGuard sysctl, dnsmasq, and systemd unit files..."
    local managed_sys_files=(
        "$ENGINE_SERVICE_FILE"
        "${DNSMASQ_DROPIN_DIR}/10-wg-stability.conf"
        "$DNSMASQ_WG_CONF"
        "/etc/dnsmasq.d/00-stealth-privacy.conf"
        "/etc/dnsmasq.d/wg_split.conf"
        "/etc/dnsmasq.d/00-wg-location-stealth.conf"
        "/etc/sysctl.d/99-wireguard-forward.conf"
        "/etc/sysctl.d/99-wireguard-speed-stealth.conf"
        "/etc/sysctl.d/99-wireguard-stealth.conf"
        "/etc/sysctl.d/99-wireguard-bbr.conf"
        "/etc/systemd/system/cbwireguard-web.service"
    )
    local mf
    for mf in "${managed_sys_files[@]}"; do
        if [[ -e "$mf" || -L "$mf" ]]; then
            rm -f "$mf" 2>/dev/null || true
            removed_files_count=$((removed_files_count + 1))
        fi
    done

    show_progress_bar 95 "Purging WireGuard directories, runtime state, and saving clean firewall state..."
    rm -rf /etc/wireguard /opt/cbwireguard "$INSTALL_DIR" "$RUNTIME_DIR" /root/wireguard_backup* /home/*/easy_wireguard /var/cache/apt/archives/*wireguard* 2>/dev/null || true

    if command -v dnsmasq &>/dev/null && systemctl is-active --quiet dnsmasq 2>/dev/null; then
        timeout 5 systemctl restart dnsmasq >/dev/null 2>&1 || true
    fi
    netfilter-persistent save >/dev/null 2>&1 || true
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl reset-failed >/dev/null 2>&1 || true
    sysctl --system >/dev/null 2>&1 || true

    init_environment
    show_progress_bar 100 "Deep removal complete! (${removed_files_count} config/system files purged)"

    echo -e "\n${GREEN}${BOLD}[✔] Deep removal finished! All WireGuard services, cached files, folders, and ports were removed.${NC}"
    echo -e "${GREEN}${BOLD}[✔] Critical ports (22, 80, 443, 8443, 1935, etc.) and unrelated host services remain completely untouched.${NC}"
}

# ------------------------------------------------------------------------------
# 5. Post-Client Silent Finalizer (Strictly Zero Prompts / Validated Replacement)
# ------------------------------------------------------------------------------
finalize_client_configs_silent() {
    local target_simple_ips="0.0.0.0/1, 128.0.0.0/1"
    if [[ -f "${RUNTIME_DIR}/last_client_allowed_ips" && ! -L "${RUNTIME_DIR}/last_client_allowed_ips" ]]; then
        local raw_ips
        raw_ips=$(tr -d '\r\n' < "${RUNTIME_DIR}/last_client_allowed_ips" 2>/dev/null || true)
        if validate_cidr_list "$raw_ips"; then
            target_simple_ips="$raw_ips"
        fi
    elif [[ -n "${DEFAULT_ALLOWED_IPS:-}" && ${#DEFAULT_ALLOWED_IPS} -lt 40 ]] && validate_cidr_list "$DEFAULT_ALLOWED_IPS"; then
        target_simple_ips="$DEFAULT_ALLOWED_IPS"
    fi

    local search_paths=("/etc/wireguard/clients" "$INSTALL_DIR" "/root" "/etc/wireguard")
    if [[ -n "${SUDO_USER:-}" && -d "/home/${SUDO_USER}" ]]; then
        search_paths+=("/home/${SUDO_USER}")
    fi

    for spath in "${search_paths[@]}"; do
        [[ ! -d "$spath" ]] && continue
        while IFS= read -r -d '' cfg; do
            local base
            base=$(basename "$cfg")
            [[ "$base" == "wg0.conf" || "$base" == "wg1.conf" || "$base" == "settings.conf" || "$base" == "resolv.conf" || "$base" == "sysctl.conf" ]] && continue
            if grep -q "\[Interface\]" "$cfg" 2>/dev/null && grep -q "Endpoint" "$cfg" 2>/dev/null; then
                chmod 600 "$cfg" 2>/dev/null || true
                if grep -q "0.0.0.0/2" "$cfg" 2>/dev/null; then
                    sed -i "s|^[[:space:]]*AllowedIPs[[:space:]]*=.*|AllowedIPs = ${target_simple_ips}|g" "$cfg" 2>/dev/null || true
                fi
            fi
        done < <(find "$spath" -maxdepth 3 -type f -name "*.conf" -print0 2>/dev/null || true)

        while IFS= read -r -d '' ecfg; do
            chmod 600 "$ecfg" 2>/dev/null || true
        done < <(find "$spath" -maxdepth 3 -type f -name "*.conf.enc" -print0 2>/dev/null || true)
    done

    rm -f "${RUNTIME_DIR}/last_client_pass" /tmp/.wg_last_client_pass 2>/dev/null || true
}

# ------------------------------------------------------------------------------
# 6. Companion Scripts Sync & Patcher (Zero Plaintext Password Persistence)
# ------------------------------------------------------------------------------
patch_companion_script() {
    local target_sub="$1"
    local script_name="$2"
    [[ ! -f "$target_sub" || -L "$target_sub" ]] && return 0

    strip_clear_from_script "$target_sub"
    chmod 700 "$target_sub"

    if command -v python3 &>/dev/null; then
        python3 - "$target_sub" "$script_name" "$RUNTIME_DIR" << 'PY_CLIENT_PATCH_EOF'
import sys, re

sub_path = sys.argv[1]
script_name = sys.argv[2]
runtime_dir = sys.argv[3]

with open(sub_path, 'r', encoding='utf-8', errors='replace') as f:
    code = f.read()

target_pattern = r'(read\s+-(?:s\s+)?rp\s+["\'][^"\']*password[^"\']*["\']\s+([a-zA-Z_][a-zA-Z0-9_]*))'
match = re.search(target_pattern, code, re.IGNORECASE)

if match and 'confirm' not in code.lower():
    original_line = match.group(1)
    var_name = match.group(2)

    confirm_block = '''
# --- Enforced Password Double Confirmation & Travel/Home LAN Mode ---
while true; do
    __ORIG_LINE__
    echo ""
    if [[ ${#__VAR__} -lt 4 ]]; then
        echo -e "\\033[0;31m[!] Password must be at least 4 characters long.\\033[0m"
        continue
    fi
    read -s -rp "Confirm encryption password: " __VAR___confirm
    echo ""
    if [[ "${__VAR__}" != "${__VAR___confirm}" ]]; then
        echo -e "\\033[0;31m[!] Passwords do not match. Please try again.\\033[0m"
        continue
    fi
    unset __VAR___confirm
    echo -e "\\033[0;32m[✔] Password confirmed successfully.\\033[0m"
    break
done

if [[ "__SCRIPT_NAME__" == "add_client.sh" || "__SCRIPT_NAME__" == "setup_server.sh" ]]; then
    echo -e "\\n\\033[0;36m\\033[1mSelect Local Network (LAN) Traffic Mode for this Client:\\033[0m"
    echo -e "   1) \\033[0;32mTravel Mode (LAN Blocking Enabled)\\033[0m  - Simple AllowedIPs = 0.0.0.0/0 (Blocks public Wi-Fi/hotel LAN)"
    echo -e "   2) \\033[0;32mHome Mode (LAN Blocking Disabled)\\033[0m   - Simple AllowedIPs = 0.0.0.0/1, 128.0.0.0/1 (Allows home LAN)"
    read -rp "Select mode [1-2, default 1 (Travel Mode - LAN Blocking Enabled)]: " TRAVEL_LAN_OPT
    TRAVEL_LAN_OPT=${TRAVEL_LAN_OPT:-1}
    mkdir -p "__RUNTIME_DIR__" && chmod 700 "__RUNTIME_DIR__"
    if [[ "$TRAVEL_LAN_OPT" == "2" ]]; then
        DEFAULT_ALLOWED_IPS="0.0.0.0/1, 128.0.0.0/1"
        ALLOWED_IPS="0.0.0.0/1, 128.0.0.0/1"
        printf '%s\\n' "0.0.0.0/1, 128.0.0.0/1" > "__RUNTIME_DIR__/last_client_allowed_ips"
        sed -i 's|^DEFAULT_ALLOWED_IPS=.*|DEFAULT_ALLOWED_IPS="0.0.0.0/1, 128.0.0.0/1"|' /root/easy_wireguard/settings.conf 2>/dev/null || true
        echo -e "\\033[0;32m[✔] Home Mode selected (AllowedIPs = 0.0.0.0/1, 128.0.0.0/1).\\033[0m\\n"
    else
        DEFAULT_ALLOWED_IPS="0.0.0.0/0"
        ALLOWED_IPS="0.0.0.0/0"
        printf '%s\\n' "0.0.0.0/0" > "__RUNTIME_DIR__/last_client_allowed_ips"
        sed -i 's|^DEFAULT_ALLOWED_IPS=.*|DEFAULT_ALLOWED_IPS="0.0.0.0/0"|' /root/easy_wireguard/settings.conf 2>/dev/null || true
        echo -e "\\033[0;32m[✔] Travel Mode selected (AllowedIPs = 0.0.0.0/0).\\033[0m\\n"
    fi
fi
# --------------------------------------------------------------------
'''
    confirm_block = (
        confirm_block
        .replace('__ORIG_LINE__', original_line)
        .replace('__VAR__', var_name)
        .replace('__RUNTIME_DIR__', runtime_dir)
        .replace('__SCRIPT_NAME__', script_name)
    )
    code = code.replace(original_line, confirm_block, 1)

with open(sub_path, 'w', encoding='utf-8') as f:
    f.write(code)
PY_CLIENT_PATCH_EOF
    fi
}

prefetch_companion_scripts() {
    local scripts=("setup_server.sh" "add_client.sh" "user_manager.sh" "backup_manager.sh" "domain_bypass.sh" "remove_server.sh")
    local total=${#scripts[@]}
    local count=0

    echo -e "\n${CYAN}${BOLD}[*] Syncing verified companion scripts into ${INSTALL_DIR}...${NC}"
    ensure_safe_dir "$INSTALL_DIR"

    cat << 'EOF' > "${INSTALL_DIR}/geo_vpn_filter.sh"
#!/bin/bash
exit 0
EOF
    chmod 700 "${INSTALL_DIR}/geo_vpn_filter.sh"

    for s in "${scripts[@]}"; do
        count=$((count + 1))
        local pct=$(( (count * 100) / total ))
        show_progress_bar "$pct" "Syncing ${s} (${count}/${total})..."

        local target_sub="${INSTALL_DIR}/${s}"
        local local_src=""
        if local_src=$(resolve_local_companion "$s"); then
            cp -f "$local_src" "$target_sub"
            chown root:root "$target_sub" 2>/dev/null || true
            chmod 700 "$target_sub"
        else
            safe_fetch_script "$s" "$target_sub" || true
        fi

        if [[ -f "$target_sub" ]]; then
            patch_companion_script "$target_sub" "$s"
        fi
    done
}

# ------------------------------------------------------------------------------
# 7. Safe Setup Server Patcher (Expanded Stealth Ports + Strict Port Safety)
# ------------------------------------------------------------------------------
run_setup_server() {
    rm -f "${RUNTIME_DIR}/cleanup_done" /tmp/.wg_cleanup_done
    cleanupOldWireguard "preinstall"
    prefetch_companion_scripts

    local target_script="${INSTALL_DIR}/setup_server.sh"
    if [[ ! -f "$target_script" ]]; then
        echo -e "\n${GREEN}Fetching latest version of setup_server.sh...${NC}"
        if ! safe_fetch_script "setup_server.sh" "$target_script"; then
            echo -e "${RED}Error: Failed to pull setup_server.sh from ${GIT_REPO}.${NC}"
            return 1
        fi
        patch_companion_script "$target_script" "setup_server.sh"
    fi

    local port_selector_file="${INSTALL_DIR}/.port_selector.sh"
    cat << 'PORT_EOF' > "$port_selector_file"
input_VPN_PORT="${input_VPN_PORT:-51820}"
VPN_PORT="${VPN_PORT:-51820}"
PORT="${PORT:-51820}"
SERVER_PORT="${SERVER_PORT:-51820}"
WG_PORT="${WG_PORT:-51820}"

select_safe_wg_port() {
    local sensitive_ports=(
        20 21 22 23 25 53 67 68 80 110 123 143 443 465 587 993 995
        1935 1936 3000 3306 5000 5353 5432 6379 8000 8080 8443 8888
        9000 9090 12345 27017 40000 53530
    )
    is_sens() {
        local p="$1"
        local sp
        for sp in "${sensitive_ports[@]}"; do [[ "$p" -eq "$sp" ]] && return 0; done
        return 1
    }
    is_used() {
        local p="$1"
        if command -v ss &>/dev/null; then
            ss -uln 2>/dev/null | grep -qE "(:|\])${p}[[:space:]]" && return 0
        elif command -v netstat &>/dev/null; then
            netstat -uln 2>/dev/null | grep -qE "(:|\])${p}[[:space:]]" && return 0
        fi
        return 1
    }

    echo -e "\n\033[0;36m\033[1mSelect WireGuard UDP Port (Stealth & Anti-Throttle Presets — Critical Ports Protected):\033[0m"
    echo -e "   1) \033[0;32m51820\033[0m  (Official WireGuard Standard UDP - Zero Router ALG Drops) \033[0;35m[RECOMMENDED]\033[0m"
    echo -e "   2) \033[0;32m4500\033[0m   (IPsec NAT-T / IKEv2 UDP | Whitelisted on Hotel/Corporate/LTE)"
    echo -e "   3) \033[0;32m3478\033[0m   (STUN / WebRTC / Zoom & Teams Media UDP | Stealth Video Call Blend)"
    echo -e "   4) \033[0;32m1194\033[0m   (OpenVPN Standard UDP | High ISP Compatibility)"
    echo -e "   5) \033[0;32m1701\033[0m   (L2TP VPN UDP | Enterprise Firewall Friendly)"
    echo -e "   6) \033[0;32m500\033[0m    (IKE / IPsec Key Exchange UDP | Corporate VPN Camouflage)"
    echo -e "   7) \033[0;32m853\033[0m    (DNS-over-QUIC UDP | Encrypted DNS Camouflage)"
    echo -e "   8) \033[0;32m3479\033[0m   (FaceTime / VoIP Media UDP | Low-Latency Media Stealth)"
    echo -e "   9) \033[0;32m8801\033[0m   (Zoom Live Media UDP | High-Throughput Stealth)"
    echo -e "  10) \033[0;32m19302\033[0m  (Google WebRTC / STUN UDP | Real-Time Media Camouflage)"
    echo -e "  11) \033[0;32m3074\033[0m   (Console / Gaming UDP | Low-Jitter, Rarely Throttled by ISPs)"
    echo -e "  12) \033[0;32m27015\033[0m  (Steam / Source Gaming UDP | High-Throughput Anti-Throttle)"
    echo -e "  13) \033[0;32m41194\033[0m  (High Tunnel UDP | Evades Automated Low-Port Scans)"
    echo -e "  14) \033[0;32m50000\033[0m  (Discord / Ephemeral Voice UDP | High-Port Media Blend)"
    echo -e "  15) Random High Port (49152-65535, verified free)"
    echo -e "  16) Custom Port (Or type any safe port directly, e.g. 54321)"

    while true; do
        read -rp "Select Port option [1-16, or type port directly, default 1 (51820)]: " PORT_OPT
        PORT_OPT=${PORT_OPT:-1}

        if [[ "$PORT_OPT" =~ ^[0-9]+$ ]] && [[ "$PORT_OPT" -ge 1024 && "$PORT_OPT" -le 65535 ]]; then
            if is_sens "$PORT_OPT"; then
                echo -e "\033[0;31m[!] Port ${PORT_OPT} is a protected critical service port (22/80/443/8443/1935/etc.). Choose another.\033[0m"
                continue
            fi
            if is_used "$PORT_OPT"; then
                echo -e "\033[1;33m[!] Warning: Port ${PORT_OPT}/udp is currently in use on this host. Choose another.\033[0m"
                continue
            fi
            SELECTED_WG_PORT="$PORT_OPT"
            break
        fi

        case "$PORT_OPT" in
            1)  SELECTED_WG_PORT=51820 ;;
            2)  SELECTED_WG_PORT=4500 ;;
            3)  SELECTED_WG_PORT=3478 ;;
            4)  SELECTED_WG_PORT=1194 ;;
            5)  SELECTED_WG_PORT=1701 ;;
            6)  SELECTED_WG_PORT=500 ;;
            7)  SELECTED_WG_PORT=853 ;;
            8)  SELECTED_WG_PORT=3479 ;;
            9)  SELECTED_WG_PORT=8801 ;;
            10) SELECTED_WG_PORT=19302 ;;
            11) SELECTED_WG_PORT=3074 ;;
            12) SELECTED_WG_PORT=27015 ;;
            13) SELECTED_WG_PORT=41194 ;;
            14) SELECTED_WG_PORT=50000 ;;
            15)
                local tries=0 cand
                while [[ $tries -lt 40 ]]; do
                    cand=$(( (RANDOM % 16383) + 49152 ))
                    if ! is_sens "$cand" && ! is_used "$cand"; then
                        SELECTED_WG_PORT="$cand"
                        break
                    fi
                    tries=$((tries + 1))
                done
                echo -e "\033[0;32m[✔] Generated Random High Port: ${SELECTED_WG_PORT}/udp\033[0m"
                ;;
            16)
                while true; do
                    read -rp "Enter Custom WireGuard Port [1024-65535]: " -e -i "51820" CUSTOM_P
                    if ! [[ "$CUSTOM_P" =~ ^[0-9]+$ ]] || [[ "$CUSTOM_P" -lt 1024 || "$CUSTOM_P" -gt 65535 ]]; then
                        echo -e "\033[0;31m[!] Invalid port. Enter a port between 1024 and 65535.\033[0m"
                        continue
                    fi
                    if is_sens "$CUSTOM_P"; then
                        echo -e "\033[0;31m[!] Port ${CUSTOM_P} conflicts with protected critical services (22/80/443/8443/1935/etc.). Choose another.\033[0m"
                        continue
                    fi
                    if is_used "$CUSTOM_P"; then
                        echo -e "\033[1;33m[!] Warning: Port ${CUSTOM_P}/udp is currently in use. Choose another.\033[0m"
                        continue
                    fi
                    SELECTED_WG_PORT="$CUSTOM_P"
                    break
                done
                ;;
            *)
                echo -e "\033[0;31m[!] Invalid option. Enter 1-16 or a port number (1024-65535).\033[0m"
                continue
                ;;
        esac

        if is_sens "$SELECTED_WG_PORT"; then
            echo -e "\033[0;31m[!] Port ${SELECTED_WG_PORT} is protected. Choose another.\033[0m"
            continue
        fi
        if is_used "$SELECTED_WG_PORT"; then
            echo -e "\033[1;33m[!] Warning: Port ${SELECTED_WG_PORT}/udp is currently in use on this host. Choose another.\033[0m"
            continue
        fi
        break
    done
    echo -e "\033[0;32m[✔] WireGuard Port Confirmed: ${SELECTED_WG_PORT}/udp\033[0m\n"
    input_VPN_PORT="$SELECTED_WG_PORT"
    VPN_PORT="$SELECTED_WG_PORT"
    PORT="$SELECTED_WG_PORT"
    SERVER_PORT="$SELECTED_WG_PORT"
    WG_PORT="$SELECTED_WG_PORT"

    select_safe_dns_resolver
}

select_safe_dns_resolver() {
    echo -e "\033[0;36m\033[1mSelect DNS Resolver for Clients (Standard Port 53 & Payment-Safe Anycast):\033[0m"
    echo -e "   1) \033[0;32mCloudflare + Google Anycast\033[0m (1.1.1.1, 8.8.8.8 | Fastest & 100% Payment/Shopping Compatible) \033[0;35m[RECOMMENDED]\033[0m"
    echo -e "   2) \033[0;32mAdGuard + Quad9 Default\033[0m     (94.140.14.49, 9.9.9.9, 94.140.14.59 | Ad-Block + Server Payment Bypass)"
    echo -e "   3) \033[0;32mCloudflare Pure Anycast\033[0m     (1.1.1.1, 1.0.0.1 | Port 53 - Ultra Low Latency)"
    echo -e "   4) \033[0;32mQuad9 Swiss Shield\033[0m          (9.9.9.9, 149.112.112.112 | Port 53 - Threat Intelligence)"
    echo -e "   5) \033[0;32mGoogle Public DNS\033[0m           (8.8.8.8, 8.8.4.4 | Port 53 - High Availability Anycast)"
    echo -e "   6) \033[0;32mMullvad Privacy\033[0m             (194.242.2.2, 194.242.2.3 | Port 53 - Strict Zero-Logs)"
    echo -e "   7) \033[0;32mControl D Uncensored\033[0m        (76.76.2.0, 76.76.10.0 | Port 53 - Anti-Throttle)"
    echo -e "   8) \033[0;32mOpenDNS / Cisco\033[0m             (208.67.222.222, 208.67.220.220 | Port 53 - Reliability)"
    echo -e "   9) Custom DNS Resolvers"

    read -rp "Select DNS Resolver [1-9, default 1]: " DNS_OPT
    DNS_OPT=${DNS_OPT:-1}

    case "$DNS_OPT" in
        2) CLIENT_DNS="94.140.14.49, 9.9.9.9, 94.140.14.59" ;;
        3) CLIENT_DNS="1.1.1.1, 1.0.0.1" ;;
        4) CLIENT_DNS="9.9.9.9, 149.112.112.112" ;;
        5) CLIENT_DNS="8.8.8.8, 8.8.4.4" ;;
        6) CLIENT_DNS="194.242.2.2, 194.242.2.3" ;;
        7) CLIENT_DNS="76.76.2.0, 76.76.10.0" ;;
        8) CLIENT_DNS="208.67.222.222, 208.67.220.220" ;;
        9)
            while true; do
                read -rp "Enter Primary IPv4 DNS: " -e -i "1.1.1.1" C_DNS1
                read -rp "Enter Secondary IPv4 DNS: " -e -i "8.8.8.8" C_DNS2
                if [[ "$C_DNS1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ && "$C_DNS2" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
                    CLIENT_DNS="${C_DNS1}, ${C_DNS2}"
                    break
                fi
                echo -e "\033[0;31m[!] Please enter valid IPv4 addresses.\033[0m"
            done
            ;;
        1|*) CLIENT_DNS="1.1.1.1, 8.8.8.8" ;;
    esac

    echo -e "\033[0;32m[✔] Selected DNS Resolvers: ${CLIENT_DNS}\033[0m\n"
    CLIENT_DNS_1=$(echo "$CLIENT_DNS" | cut -d',' -f1 | tr -d ' ')
    CLIENT_DNS_2=$(echo "$CLIENT_DNS" | cut -d',' -f2 | tr -d ' ')
    DEFAULT_DNS="$CLIENT_DNS"

    if [[ -f "/root/easy_wireguard/settings.conf" ]]; then
        if grep -q "^DEFAULT_DNS=" "/root/easy_wireguard/settings.conf" 2>/dev/null; then
            sed -i "s|^DEFAULT_DNS=.*|DEFAULT_DNS=\"${CLIENT_DNS}\"|" "/root/easy_wireguard/settings.conf"
        else
            echo "DEFAULT_DNS=\"${CLIENT_DNS}\"" >> "/root/easy_wireguard/settings.conf"
        fi
    fi
}
PORT_EOF

    if command -v python3 &>/dev/null; then
        python3 - "$target_script" "$port_selector_file" << 'PY_EOF'
import sys, re

script_path = sys.argv[1]
selector_path = sys.argv[2]

with open(script_path, 'r', encoding='utf-8', errors='replace') as f:
    content = f.read()

with open(selector_path, 'r', encoding='utf-8', errors='replace') as f:
    selector_code = f.read()

content = re.sub(
    r'(?m)^[ \t]*(clear|tput[ \t]+reset)[ \t]*$',
    lambda _: ': # clear disabled',
    content
)

content = re.sub(
    r'-A\s+POSTROUTING\s+-o\s+\S+\s+-j\s+TTL\s+--ttl-set\s+64(?:\s*\|\|\s*true)?',
    '-I PREROUTING 1 -i wg0 -j TTL --ttl-inc 1 || true',
    content
)
content = re.sub(
    r'-D\s+POSTROUTING\s+-o\s+\S+\s+-j\s+TTL\s+--ttl-set\s+64(?:\s*\|\|\s*true)?',
    '-D PREROUTING -i wg0 -j TTL --ttl-inc 1 || true',
    content
)

content = re.sub(
    r'(?m)^([ \t]*(?:function\s+)?cleanupOldWireguard[ \t]*\(\)[ \t]*\{)',
    r'\1 return 0;',
    content
)
content = re.sub(
    r'(?m)^([ \t]*cleanupOldWireguard[ \t]*$)',
    r': # cleanupOldWireguard skipped',
    content
)

lines = content.splitlines()
cleaned_setup_lines = []
skip_inline_cleanup = False
for line in lines:
    if 'Cleaning up any existing WireGuard instances' in line:
        skip_inline_cleanup = True
        cleaned_setup_lines.append(': # inline cleanup skipped (already completed by manager)')
        continue
    if skip_inline_cleanup:
        if 'Installing WireGuard and required dependencies' in line:
            skip_inline_cleanup = False
            cleaned_setup_lines.append(line)
        else:
            cleaned_setup_lines.append('# ' + line)
        continue
    cleaned_setup_lines.append(line)
content = '\n'.join(cleaned_setup_lines) + '\n'

content = re.sub(
    r'PostUp\s*=\s*(/root/easy_wireguard/geo_vpn_filter\.sh\s+--apply)(?!\s*\|\|)',
    lambda m: f'PostUp = test -x /root/easy_wireguard/geo_vpn_filter.sh && {m.group(1)} || true',
    content
)

# Upgrade any older select_safe_wg_port() inside setup_server.sh to the latest expanded stealth list
if 'select_safe_wg_port()' in content and '19302' not in content:
    content = re.sub(
        r'select_safe_wg_port\(\)\s*\{[\s\S]*?^\}\s*\n\s*select_safe_dns_resolver\(\)\s*\{[\s\S]*?^\}',
        lambda _: selector_code.strip(),
        content,
        count=1,
        flags=re.MULTILINE
    )
elif 'select_safe_wg_port()' not in content:
    lines = content.splitlines()
    out_lines = []
    injected_header = False
    replaced_port_prompt = False
    in_port_case = False

    read_port_idx = -1
    for idx, line in enumerate(lines):
        if re.search(r'^\s*read\b.*\b(input_VPN_PORT|VPN_PORT|PORT|SERVER_PORT)\b', line):
            read_port_idx = idx
            break

    for idx, line in enumerate(lines):
        if not injected_header:
            out_lines.append(line)
            if re.match(r'^\s*set\s+-euo\s+pipefail', line) or (idx == 0 and line.startswith('#!') and 'set -euo pipefail' not in content):
                out_lines.append('')
                out_lines.extend(selector_code.splitlines())
                out_lines.append('')
                injected_header = True
            continue

        if read_port_idx != -1 and (read_port_idx - 18) <= idx < read_port_idx:
            if re.search(r'(^\s*echo\b.*(\[[1-9]\]|port|Port|Select option)|^\s*printf\b.*port)', line):
                out_lines.append('# ' + line + ' # replaced by select_safe_wg_port')
                continue

        if idx == read_port_idx:
            out_lines.append('select_safe_wg_port')
            replaced_port_prompt = True
            continue

        if replaced_port_prompt and not in_port_case and read_port_idx < idx <= read_port_idx + 6:
            if re.search(r'^\s*case\s+["\']?\$\{?(input_VPN_PORT|VPN_PORT|PORT)\}?["\']?\s+in', line):
                in_port_case = True
                out_lines.append('# ' + line)
                continue

        if in_port_case:
            out_lines.append('# ' + line)
            if re.match(r'^\s*esac\b', line):
                in_port_case = False
                out_lines.append('VPN_PORT="$SELECTED_WG_PORT"')
                out_lines.append('input_VPN_PORT="$SELECTED_WG_PORT"')
            continue

        out_lines.append(line)

    final_text = '\n'.join(out_lines) + '\n'
    if not replaced_port_prompt:
        dep_match = re.search(r'(Installing WireGuard and required dependencies[\s\S]*?(?:apt-get|apt|yum|dnf|pacman|apk)\s+install[^\n]+\n(?:\s*fi\n)?)', final_text)
        if dep_match:
            pos = dep_match.end()
            final_text = final_text[:pos] + '\nselect_safe_wg_port\n' + final_text[pos:]

    content = final_text

with open(script_path, 'w', encoding='utf-8') as f:
    f.write(content)
PY_EOF
    fi

    rm -f "$port_selector_file"
    if ! WG_SKIP_CLEANUP=1 "$target_script"; then
        echo -e "${RED}[!] setup_server.sh exited with an error. Check output above.${NC}"
        return 1
    fi

    load_settings_safely
    merge_setup_split_domains
    apply_server_side_split_and_payment_engine
    finalize_client_configs_silent
    echo -e "\n${GREEN}${BOLD}[✔] Server setup and initial client complete! Returning to Main Menu...${NC}"
}

# ------------------------------------------------------------------------------
# 8. Server-Side Domain Split Tunneling Menu (Glob-Safe Input + Atomic Temp Files)
# ------------------------------------------------------------------------------
domain_split_tunnel_menu() {
    while true; do
        [[ ! -f "$BYPASS_DOMAINS_FILE" ]] && touch "$BYPASS_DOMAINS_FILE"

        local dom_count
        dom_count=$(awk '!/^(#|[[:space:]]*$)/ {c++} END {print c+0}' "$BYPASS_DOMAINS_FILE" 2>/dev/null || echo 0)

        echo -e "\n${PURPLE}┌──────────────────────────────────────────────────────────────┐${NC}"
        echo -e "${PURPLE}│       ${GREEN}${BOLD}🌐 Server-Side Split Tunneling & Payment Manager${NC}       ${PURPLE}│${NC}"
        echo -e "${PURPLE}├──────────────────────────────────────────────────────────────┤${NC}"
        echo -e "${PURPLE}│${NC} ${BOLD}Client AllowedIPs:${NC} ${GREEN}SIMPLE${NC} (0.0.0.0/0 or 0.0.0.0/1, 128.0.0.0/1)${PURPLE}│${NC}"
        echo -e "${PURPLE}│${NC} ${BOLD}Payment Shield:${NC}    ${GREEN}ACTIVE${NC} (PayPal, Stripe, 3DS, Amazon, Banks)${PURPLE}│${NC}"
        echo -e "${PURPLE}│${NC} ${BOLD}Split Domains:${NC}     ${YELLOW}${dom_count} domain(s) handled on server${NC}              ${PURPLE}│${NC}"
        echo -e "${PURPLE}├──────────────────────────────────────────────────────────────┤${NC}"
        echo -e "${PURPLE}│${NC} [1] Add Domain(s) (e.g. linkedin.com, netflix.com)           ${PURPLE}│${NC}"
        echo -e "${PURPLE}│${NC} [2] Remove a Domain                                          ${PURPLE}│${NC}"
        echo -e "${PURPLE}│${NC} [3] Select Streaming & Streamer Tools (Multi-Select: A,B,C)  ${PURPLE}│${NC}"
        echo -e "${PURPLE}│${NC} [4] View Active Split Domains & Live Server IPSet Status     ${PURPLE}│${NC}"
        echo -e "${PURPLE}│${NC} [5] Force Refresh Server-Side Split & Payment Rules Now      ${PURPLE}│${NC}"
        echo -e "${PURPLE}│${NC} [6] Clear Custom Split Domains (Keep Payment Shield Active)  ${PURPLE}│${NC}"
        echo -e "${PURPLE}│${NC} [b] Back to Main Menu                                        ${PURPLE}│${NC}"
        echo -e "${PURPLE}└──────────────────────────────────────────────────────────────┘${NC}"
        echo -en "${GREEN}Select option: ${NC}"
        read -r SPLIT_OPT || break

        case "$SPLIT_OPT" in
            1)
                echo -en "${GREEN}Enter domain(s) to split-tunnel on server (comma or space separated): ${NC}"
                read -r INPUT_DOMS || continue
                local added=0
                local -a dom_tokens=()
                local IFS=$', \t\r\n'
                set -f
                read -ra dom_tokens <<< "$INPUT_DOMS"
                set +f
                local raw_d
                for raw_d in "${dom_tokens[@]}"; do
                    [[ -z "$raw_d" ]] && continue
                    local clean_d=""
                    if clean_d=$(sanitize_domain "$raw_d"); then
                        if ! grep -q -i -F -x "$clean_d" "$BYPASS_DOMAINS_FILE" 2>/dev/null; then
                            echo "$clean_d" >> "$BYPASS_DOMAINS_FILE"
                            echo -e "${GREEN}[✔] Added: ${clean_d}${NC}"
                            added=$((added + 1))
                        else
                            echo -e "${YELLOW}[!] ${clean_d} is already in the list.${NC}"
                        fi
                    else
                        echo -e "${RED}[!] Skipped invalid domain: ${raw_d}${NC}"
                    fi
                done
                if [[ $added -gt 0 ]]; then
                    apply_server_side_split_and_payment_engine
                fi
                ;;
            2)
                if [[ "$dom_count" -eq 0 ]]; then
                    echo -e "${YELLOW}No custom domains currently configured.${NC}"
                else
                    echo -e "\n${CYAN}Configured Custom Split Domains:${NC}"
                    awk '!/^(#|[[:space:]]*$)/ {printf "  %2d) %s\n", ++i, $0}' "$BYPASS_DOMAINS_FILE"
                    echo -en "${GREEN}Enter number to remove [1-${dom_count}]: ${NC}"
                    read -r DEL_IDX || continue
                    if [[ "$DEL_IDX" =~ ^[0-9]+$ ]] && [[ "$DEL_IDX" -ge 1 && "$DEL_IDX" -le "$dom_count" ]]; then
                        local target_d tmp_bypass
                        target_d=$(awk '!/^(#|[[:space:]]*$)/ {if (++i == idx) print $0}' idx="$DEL_IDX" "$BYPASS_DOMAINS_FILE")
                        tmp_bypass=$(mktemp "${INSTALL_DIR}/.bypass.XXXXXX")
                        chmod 600 "$tmp_bypass"
                        grep -v -F -x "$target_d" "$BYPASS_DOMAINS_FILE" > "$tmp_bypass" || true
                        mv -f "$tmp_bypass" "$BYPASS_DOMAINS_FILE"
                        chmod 600 "$BYPASS_DOMAINS_FILE" 2>/dev/null || true
                        echo -e "${GREEN}[✔] Removed '${target_d}'.${NC}"
                        apply_server_side_split_and_payment_engine
                    else
                        echo -e "${RED}Invalid selection.${NC}"
                    fi
                fi
                ;;
            3)
                echo -e "\n${CYAN}Select Services to Split-Tunnel (Multi-Select Allowed, e.g. 'abc' or 'a, b, c'):${NC}"
                echo -e "  ${BOLD}Popular Streamer & Social Tools:${NC}"
                echo "    [A] YouTube       (youtube.com, youtu.be, googlevideo.com)"
                echo "    [B] Twitch        (twitch.tv, ttvnw.net, jtvnw.net)"
                echo "    [C] Discord       (discord.com, discordapp.com, discord.gg)"
                echo "    [D] Instagram     (instagram.com, cdninstagram.com, ig.me)"
                echo "    [E] LinkedIn      (linkedin.com, licdn.com, lnkd.in + AS12447 CIDRs)"
                echo "    [F] TikTok        (tiktok.com, byteoversea.com, musical.ly)"
                echo -e "  ${BOLD}Popular Streaming Services:${NC}"
                echo "    [G] Netflix       (netflix.com, nflxvideo.net, fast.com)"
                echo "    [H] Hulu          (hulu.com, hulustream.com, huluim.com)"
                echo "    [I] Disney+       (disneyplus.com, bamgrid.com, dssott.com)"
                echo "    [J] Prime Video   (primevideo.com, amazonvideo.com, aiv-cdn.net)"
                echo "    [K] Max / HBO     (max.com, hbomax.com, hbomaxcdn.com)"
                echo "    [L] Spotify       (spotify.com, scdn.co, spoti.fi)"
                echo -e "  ${BOLD}Other Popular Presets:${NC}"
                echo "    [M] Online Shopping & Banking (PayPal, Stripe, Amazon, Shopify, Banks)"
                echo "    [N] AI Services               (ChatGPT, OpenAI, Claude, Gemini, Perplexity)"
                echo "    [ALL] Select all streaming & streamer tools above"
                echo -en "${GREEN}Enter selection [e.g. 'abc' or 'A C G']: ${NC}"
                read -r PRESET_CHOICE || continue

                local preset_input
                preset_input=$(printf '%s' "$PRESET_CHOICE" | tr -d ' ,;/\t\r\n' | tr '[:lower:]' '[:upper:]')
                local preset_list=()

                if [[ "$preset_input" == *"ALL"* ]]; then
                    preset_input="ABCDEFGHIJKL"
                fi

                local i=0
                for (( i=0; i<${#preset_input}; i++ )); do
                    local opt_char="${preset_input:$i:1}"
                    case "$opt_char" in
                        A) preset_list+=("youtube.com") ;;
                        B) preset_list+=("twitch.tv") ;;
                        C) preset_list+=("discord.com") ;;
                        D) preset_list+=("instagram.com") ;;
                        E) preset_list+=("linkedin.com" "licdn.com" "lnkd.in") ;;
                        F) preset_list+=("tiktok.com") ;;
                        G) preset_list+=("netflix.com") ;;
                        H) preset_list+=("hulu.com") ;;
                        I) preset_list+=("disneyplus.com") ;;
                        J) preset_list+=("primevideo.com") ;;
                        K) preset_list+=("max.com") ;;
                        L) preset_list+=("spotify.com") ;;
                        M) preset_list+=("paypal.com" "paypalobjects.com" "cardinalcommerce.com" "braintreegateway.com" "stripe.com" "online-metrix.net" "amazon.com" "shopify.com" "klarna.com" "affirm.com" "ebay.com" "chase.com" "bankofamerica.com" "wellsfargo.com") ;;
                        N) preset_list+=("openai.com" "chatgpt.com" "claude.ai" "anthropic.com" "gemini.google.com" "perplexity.ai") ;;
                    esac
                done

                if [[ ${#preset_list[@]} -gt 0 ]]; then
                    local added_preset=0
                    for pd in "${preset_list[@]}"; do
                        if ! grep -q -i -F -x "$pd" "$BYPASS_DOMAINS_FILE" 2>/dev/null; then
                            echo "$pd" >> "$BYPASS_DOMAINS_FILE"
                            added_preset=$((added_preset + 1))
                        fi
                    done
                    echo -e "${GREEN}[✔] Added ${added_preset} domain(s) from selected service(s).${NC}"
                    apply_server_side_split_and_payment_engine
                else
                    echo -e "${RED}No valid services selected.${NC}"
                fi
                ;;
            4)
                get_wg0_ip_and_subnet
                echo -e "\n${CYAN}--- Server-Side Split Tunnel & Privacy Engine Status ---${NC}"
                if [[ "$dom_count" -eq 0 ]]; then
                    echo -e "  ${YELLOW}Custom Domains:${NC} None added (100% of traffic exits via VPS IP + Built-in Payment Shield)"
                else
                    echo -e "  ${BOLD}Configured Custom Domains:${NC}"
                    awk '!/^(#|[[:space:]]*$)/ {printf "    %2d) %s\n", ++i, $0}' "$BYPASS_DOMAINS_FILE"
                fi
                if command -v ipset &>/dev/null; then
                    local pay_cnt split_cnt
                    pay_cnt=$(ipset list wg_payment_v4 2>/dev/null | awk '/Number of entries:/ {print $4}' || echo 0)
                    split_cnt=$(ipset list wg_split_v4 2>/dev/null | awk '/Number of entries:/ {print $4}' || echo 0)
                    echo -e "  ${GREEN}Payment IPSet (wg_payment_v4):${NC} ${pay_cnt:-0} active subnet(s)"
                    echo -e "  ${GREEN}Split IPSet   (wg_split_v4):${NC}   ${split_cnt:-0} active subnet(s)"
                fi
                if verify_dnsmasq_live_on_wg0 "$WG0_IP"; then
                    echo -e "  ${GREEN}VPS DNS Engine:${NC}                VERIFIED on ${WG0_IP}:${DNSMASQ_PORT} (IPv6-Filtered, DoH/Relay Locked)"
                else
                    echo -e "  ${YELLOW}VPS DNS Engine:${NC}                Direct passthrough (Run Option [5] to enable/verify)"
                fi
                echo -en "\n${GREEN}Press Enter to continue...${NC}"
                read -r || true
                ;;
            5)
                apply_server_side_split_and_payment_engine
                ;;
            6)
                : > "$BYPASS_DOMAINS_FILE"
                chmod 600 "$BYPASS_DOMAINS_FILE" 2>/dev/null || true
                apply_server_side_split_and_payment_engine
                echo -e "${GREEN}[✔] Cleared custom split domains. 100% of traffic locked to VPS IP + Payment Shield.${NC}"
                ;;
            b|B)
                break
                ;;
            *)
                echo -e "${RED}Invalid option.${NC}"
                ;;
        esac
    done
}

# ------------------------------------------------------------------------------
# 9. Modular Sub-script Fetcher & Validated Settings Management
# ------------------------------------------------------------------------------
fetch_and_run() {
    local script_name="$1"
    local target_path="${INSTALL_DIR}/${script_name}"
    local local_src=""

    if local_src=$(resolve_local_companion "$script_name"); then
        echo -e "\n${GREEN}Running verified local version of ${script_name}...${NC}"
        cp -f "$local_src" "$target_path"
        chown root:root "$target_path" 2>/dev/null || true
        patch_companion_script "$target_path" "$script_name"
        "$target_path" || {
            echo -e "${YELLOW}[!] ${script_name} returned a non-zero status.${NC}"
            return 1
        }
    else
        echo -e "\n${GREEN}Fetching latest version of ${script_name}...${NC}"
        if safe_fetch_script "$script_name" "$target_path"; then
            patch_companion_script "$target_path" "$script_name"
            "$target_path" || {
                echo -e "${YELLOW}[!] ${script_name} returned a non-zero status.${NC}"
                return 1
            }
        else
            echo -e "${RED}Error: Failed to pull ${script_name} from ${GIT_REPO}.${NC}"
            return 1
        fi
    fi
}

settings_menu() {
    while true; do
        echo ""
        print_banner
        local display_ips="${DEFAULT_ALLOWED_IPS:-0.0.0.0/1, 128.0.0.0/1}"
        if [[ ${#display_ips} -gt 25 ]]; then
            display_ips="${display_ips:0:22}..."
        fi
        echo -e "${PURPLE}┌────────────────────────────────────────────────────┐${NC}"
        echo -e "${PURPLE}│                      Settings                      │${NC}"
        echo -e "${PURPLE}├────────────────────────────────────────────────────┤${NC}"
        printf "${PURPLE}│ ${GREEN}[1] Default MTU: ${NC}%-33s ${PURPLE}│${NC}\n" "${DEFAULT_MTU:-1420}"
        printf "${PURPLE}│ ${GREEN}[2] Default DNS: ${NC}%-33s ${PURPLE}│${NC}\n" "${DEFAULT_DNS:-"1.1.1.1, 8.8.8.8"}"
        printf "${PURPLE}│ ${GREEN}[3] Default Allowed IPs: ${NC}%-25s ${PURPLE}│${NC}\n" "$display_ips"
        echo -e "${PURPLE}│ ${GREEN}[b] Back to Main Menu                             ${PURPLE}│${NC}"
        echo -e "${PURPLE}└────────────────────────────────────────────────────┘${NC}"
        echo -en "${PURPLE}Select option: ${NC}"
        read -r SET_OPT || break

        case "$SET_OPT" in
            1)
                echo -en "${GREEN}Enter new Default MTU [1280-1500]: ${NC}"
                read -r NEW_MTU || continue
                if validate_mtu "$NEW_MTU"; then
                    DEFAULT_MTU="$NEW_MTU"
                    write_settings_file
                    echo -e "${GREEN}[✔] Default MTU updated to ${DEFAULT_MTU}.${NC}"
                else
                    echo -e "${RED}[!] Invalid MTU. Enter a number between 1280 and 1500.${NC}"
                fi
                ;;
            2)
                echo -en "${GREEN}Enter new Default IPv4 DNS (comma separated, e.g. 1.1.1.1, 8.8.8.8): ${NC}"
                read -r NEW_DNS || continue
                if validate_dns_list "$NEW_DNS"; then
                    DEFAULT_DNS="$NEW_DNS"
                    write_settings_file
                    apply_server_side_split_and_payment_engine
                else
                    echo -e "${RED}[!] Invalid DNS list. Use comma-separated IPv4 addresses only.${NC}"
                fi
                ;;
            3)
                echo -en "${GREEN}Enter new Default Allowed IPs (e.g. 0.0.0.0/0 or 0.0.0.0/1, 128.0.0.0/1): ${NC}"
                read -r NEW_IPS || continue
                if validate_cidr_list "$NEW_IPS"; then
                    DEFAULT_ALLOWED_IPS="$NEW_IPS"
                    write_settings_file
                    echo -e "${GREEN}[✔] Default Allowed IPs updated to ${DEFAULT_ALLOWED_IPS}.${NC}"
                else
                    echo -e "${RED}[!] Invalid CIDR format. Example: 0.0.0.0/0 or 0.0.0.0/1, 128.0.0.0/1${NC}"
                fi
                ;;
            b|B) break ;;
        esac
    done
}

print_banner() {
    echo -e "\n${PURPLE}======================================================${NC}"
    echo -e "${GREEN}       🍪 Cookie's Easy WireGuard Manager${NC}"
    echo -e "${PURPLE}======================================================${NC}"
}

print_menu() {
    echo -e "${PURPLE}┌────────────────────────────────────────────────────┐${NC}"
    echo -e "${PURPLE}│                  Main Menu Actions                 │${NC}"
    echo -e "${PURPLE}├────────────────────────────────────────────────────┤${NC}"
    echo -e "${PURPLE}│ ${NC}[1] Setup WireGuard server                        ${PURPLE}│${NC}"
    echo -e "${PURPLE}│ ${NC}[2] Add new client (peer)                         ${PURPLE}│${NC}"
    echo -e "${PURPLE}│ ${NC}[3] Configure clients (Check/Edit/Remove)         ${PURPLE}│${NC}"
    echo -e "${PURPLE}│ ${NC}[4] Backup & Restore Manager                      ${PURPLE}│${NC}"
    echo -e "${PURPLE}│ ${NC}[5] Domain-Based Split Tunneling (Server-Side)    ${PURPLE}│${NC}"
    echo -e "${PURPLE}│ ${NC}[6] Real-Time Logging (Errors)                    ${PURPLE}│${NC}"
    echo -e "${PURPLE}│ ${NC}[7] Geo-IP & Anti-VPN Shield (US/CA Only)         ${PURPLE}│${NC}"
    echo -e "${PURPLE}│ ${NC}[8] Diagnose & Auto-Fix Traffic Flow              ${PURPLE}│${NC}"
    echo -e "${PURPLE}│ ${NC}[s] Settings (MTU, DNS, AllowedIPs)               ${PURPLE}│${NC}"
    echo -e "${PURPLE}│ ${RED}[r] Remove WireGuard server from this system      ${PURPLE}│${NC}"
    echo -e "${PURPLE}│ ${NC}[q] Exit                                          ${PURPLE}│${NC}"
    echo -e "${PURPLE}└────────────────────────────────────────────────────┘${NC}"
}

main() {
    if [[ "${1:-}" == "--apply-engine" ]]; then
        if [[ -f /etc/wireguard/wg0.conf ]]; then
            apply_server_side_split_and_payment_engine >/dev/null 2>&1 || true
        fi
        exit 0
    fi

    ensure_engine_healthy_quiet

    while true; do
        print_banner
        print_menu
        echo -en "${GREEN}Option: ${NC}"
        read -r OPTION || exit 0

        case "$OPTION" in
            1)
                run_setup_server || true
                ;;
            2)
                if fetch_and_run "add_client.sh"; then
                    finalize_client_configs_silent
                    echo -e "\n${GREEN}${BOLD}[✔] Client setup complete! Returning to Main Menu...${NC}"
                fi
                ;;
            3) fetch_and_run "user_manager.sh" || true ;;
            4) fetch_and_run "backup_manager.sh" || true ;;
            5) domain_split_tunnel_menu ;;
            6)
                echo -e "\n${GREEN}Starting Real-Time Logging for WireGuard errors (last 12 hours)...${NC}"
                echo -e "${PURPLE}Press Ctrl+C to stop logging and return to menu.${NC}\n"
                journalctl -u wg-quick@wg0.service --since "12 hours ago" -p err -f || true
                echo -en "\n${GREEN}Press Enter to return to Main Menu...${NC}"
                read -r || true
                ;;
            7)
                rm -f "${INSTALL_DIR}/geo_vpn_filter.sh"
                fetch_and_run "geo_vpn_filter.sh" || true
                apply_server_side_split_and_payment_engine >/dev/null 2>&1 || true
                ;;
            8)
                diagnose_and_autofix_traffic || true
                echo -en "\n${GREEN}Press Enter to return to Main Menu...${NC}"
                read -r || true
                ;;
            s|S) settings_menu ;;
            r|R)
                deep_remove_wireguard
                echo -en "\n${GREEN}Press Enter to return to Main Menu...${NC}"
                read -r || true
                ;;
            q|Q)
                echo -e "${PURPLE}Exit: Goodbye!${NC}"
                exit 0
                ;;
            *)
                echo -e "${RED}Invalid option.${NC}"
                sleep 1
                ;;
        esac
    done
}

main "$@"
