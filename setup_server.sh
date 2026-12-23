#!/bin/bash
# ==============================================================================
# 🍪 Cookie's WireGuard Server Setup (setup_server.sh)
#    (Zero-Leak IP Geolocation | Safe NAT & MTU | Single-Pass Setup)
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
INSTALL_DIR="/root/easy_wireguard"
SETTINGS_FILE="${INSTALL_DIR}/settings.conf"
BYPASS_DOMAINS_FILE="${INSTALL_DIR}/bypass_domains.txt"
WG_DIR="/etc/wireguard"
WG_CONF="${WG_DIR}/wg0.conf"
WG_PARAMS="${WG_DIR}/params"
WG_SUBNET_CIDR="10.18.0.0/24"
WG_SERVER_IP="10.18.0.1"
WG_SERVER_ADDR="10.18.0.1/24"

if [[ "$EUID" -ne 0 ]]; then
    echo -e "${RED}Security Error: Please run this script as root (sudo bash $0).${NC}"
    exit 1
fi

umask 077

mkdir -p "$INSTALL_DIR" "$WG_DIR" "${WG_DIR}/clients"
chmod 700 "$INSTALL_DIR" "$WG_DIR" "${WG_DIR}/clients"

# ------------------------------------------------------------------------------
# 1. Standalone Cleanup (Skipped automatically when launched by easy_wireguard.sh)
# ------------------------------------------------------------------------------
cleanupOldWireguard() {
    if [[ "${WG_SKIP_CLEANUP:-0}" == "1" ]]; then
        return 0
    fi
    echo -e "${CYAN}[*] Stopping any existing wg0 instance...${NC}"
    timeout 10 systemctl stop wg-quick@wg0 >/dev/null 2>&1 || true
    timeout 10 systemctl disable wg-quick@wg0 >/dev/null 2>&1 || true
    if command -v wg-quick &>/dev/null; then
        timeout 5 wg-quick down wg0 >/dev/null 2>&1 || true
    fi
    ip link set wg0 down >/dev/null 2>&1 || true
    ip link delete dev wg0 >/dev/null 2>&1 || true
    rm -f "$WG_CONF" "$WG_PARAMS" "${WG_DIR}/privatekey" "${WG_DIR}/publickey" 2>/dev/null || true
}

cleanupOldWireguard

# ------------------------------------------------------------------------------
# 2. Install Required Dependencies (Native Packages Only — No Extra Plugins)
# ------------------------------------------------------------------------------
echo -e "\n${CYAN}${BOLD}[*] Installing WireGuard and required dependencies...${NC}"
export DEBIAN_FRONTEND=noninteractive

missing_pkgs=()
for cmd_pkg in \
    "wg:wireguard-tools" \
    "iptables:iptables" \
    "ip:iproute2" \
    "qrencode:qrencode" \
    "curl:curl" \
    "openssl:openssl" \
    "dnsmasq:dnsmasq" \
    "ipset:ipset" \
    "dig:dnsutils" \
    "python3:python3"; do
    cmd_name="${cmd_pkg%%:*}"
    pkg_name="${cmd_pkg##*:}"
    if ! command -v "$cmd_name" &>/dev/null; then
        missing_pkgs+=("$pkg_name")
    fi
done

if ! modinfo wireguard >/dev/null 2>&1 && ! command -v wg &>/dev/null; then
    missing_pkgs+=("wireguard")
fi

if [[ ${#missing_pkgs[@]} -gt 0 ]]; then
    if command -v apt-get &>/dev/null; then
        apt-get update -o Acquire::Languages=none -qq >/dev/null 2>&1 || true
        apt-get install -y -qq \
            -o Dpkg::Options::="--force-confdef" \
            -o Dpkg::Options::="--force-confold" \
            "${missing_pkgs[@]}" >/dev/null 2>&1 || true
    elif command -v dnf &>/dev/null; then
        dnf install -y -q wireguard-tools iptables iproute qrencode curl openssl dnsmasq ipset bind-utils python3 >/dev/null 2>&1 || true
    elif command -v yum &>/dev/null; then
        yum install -y -q wireguard-tools iptables iproute qrencode curl openssl dnsmasq ipset bind-utils python3 >/dev/null 2>&1 || true
    fi
fi

if ! command -v wg &>/dev/null; then
    echo -e "${RED}[✘] Error: WireGuard (wg) failed to install. Please check your package manager.${NC}"
    exit 1
fi

# ------------------------------------------------------------------------------
# 3. Interactive Server Configuration (Single Pass — Zero Duplicate Prompts)
# ------------------------------------------------------------------------------
echo -e "\n${PURPLE}======================================================${NC}"
echo -e "${GREEN}       🍪 Cookie's WireGuard Server Setup${NC}"
echo -e "${PURPLE}======================================================${NC}"

# Hooked automatically by easy_wireguard.sh (select_safe_wg_port + DNS selector)
read -rp "Enter WireGuard UDP port, leave blank for default [51820]: " input_VPN_PORT
VPN_PORT="${SELECTED_WG_PORT:-${input_VPN_PORT:-51820}}"
if ! [[ "$VPN_PORT" =~ ^[0-9]+$ ]] || (( VPN_PORT < 1024 || VPN_PORT > 65535 )); then
    echo -e "${YELLOW}[!] Invalid port '${VPN_PORT}', falling back to 51820.${NC}"
    VPN_PORT=51820
fi

# Load existing settings safely (preserves DNS chosen in easy_wireguard.sh)
DEFAULT_DNS="${CLIENT_DNS:-${DEFAULT_DNS:-1.1.1.1, 8.8.8.8}}"
DEFAULT_ALLOWED_IPS="${DEFAULT_ALLOWED_IPS:-0.0.0.0/1, 128.0.0.0/1}"
if [[ -f "$SETTINGS_FILE" ]]; then
    while IFS= read -r sline || [[ -n "$sline" ]]; do
        [[ -z "$sline" || "$sline" == \#* ]] && continue
        skey="${sline%%=*}"
        sval="${sline#*=}"
        sval="${sval%\"}"; sval="${sval#\"}"
        sval="${sval%\'}"; sval="${sval#\'}"
        case "$skey" in
            DEFAULT_DNS)
                [[ -z "${CLIENT_DNS:-}" && -n "$sval" ]] && DEFAULT_DNS="$sval"
                ;;
            DEFAULT_ALLOWED_IPS)
                [[ -n "$sval" && "$sval" != *"0.0.0.0/2"* && ${#sval} -le 60 ]] && DEFAULT_ALLOWED_IPS="$sval"
                ;;
        esac
    done < "$SETTINGS_FILE"
fi
CLIENT_DNS_1="${CLIENT_DNS_1:-$(echo "$DEFAULT_DNS" | cut -d',' -f1 | tr -d ' \t\r\n')}"
CLIENT_DNS_2="${CLIENT_DNS_2:-$(echo "$DEFAULT_DNS" | cut -d',' -f2 | tr -d ' \t\r\n')}"
[[ -z "$CLIENT_DNS_2" || "$CLIENT_DNS_2" == "$CLIENT_DNS_1" ]] && CLIENT_DNS_2="8.8.8.8"

# SSH Port Prompt
while true; do
    read -rp "$(echo -e "${GREEN}Enter your SSH port, leave blank for default [22]: ${NC}")" SSH_PORT
    SSH_PORT="${SSH_PORT:-22}"
    if [[ "$SSH_PORT" =~ ^[0-9]+$ ]] && (( SSH_PORT >= 1 && SSH_PORT <= 65535 )); then
        break
    fi
    echo -e "${RED}[!] Invalid SSH port. Enter a number between 1 and 65535.${NC}"
done

# MTU Prompt
while true; do
    read -rp "$(echo -e "${GREEN}Enter MTU, leave blank for default [1420]: ${NC}")" WG_MTU
    WG_MTU="${WG_MTU:-1420}"
    if [[ "$WG_MTU" =~ ^[0-9]+$ ]] && (( WG_MTU >= 1280 && WG_MTU <= 1500 )); then
        break
    fi
    echo -e "${RED}[!] Invalid MTU. Enter a number between 1280 and 1500.${NC}"
done

# Persist validated settings.conf atomically
tmp_settings=$(mktemp "${INSTALL_DIR}/.settings.XXXXXX")
chmod 600 "$tmp_settings"
cat <<EOF > "$tmp_settings"
DEFAULT_MTU=${WG_MTU}
DEFAULT_DNS="${DEFAULT_DNS}"
DEFAULT_ALLOWED_IPS="${DEFAULT_ALLOWED_IPS}"
EOF
mv -f "$tmp_settings" "$SETTINGS_FILE"
chmod 600 "$SETTINGS_FILE"

# Split Tunneling Prompt (Runs ONCE Here — Never Duplicated)
echo -e "${GREEN}Split Tunneling Options (Enter preset letters e.g. 'abc', custom domains, or leave blank to skip):${NC}"
echo -e "  ${WHITE}[A] YouTube     [B] Twitch      [C] Discord       [D] Instagram${NC}"
echo -e "  ${WHITE}[E] LinkedIn    [F] TikTok      [G] Netflix       [H] Hulu${NC}"
echo -e "  ${WHITE}[I] Disney+     [J] Prime Video [K] Max / HBO     [L] Spotify${NC}"
read -rp "$(echo -e "${GREEN}Selection / domain [e.g. 'abc' or 'netflix.com', Enter to skip]: ${NC}")" SPLIT_INPUT

touch "$BYPASS_DOMAINS_FILE"
chmod 600 "$BYPASS_DOMAINS_FILE"

if [[ -n "${SPLIT_INPUT:-}" ]]; then
    letter_chars=""
    custom_tokens=()
    for tok in ${SPLIT_INPUT//,/ }; do
        tok_clean=$(echo "$tok" | tr -d ' \t\r\n')
        if [[ "$tok_clean" =~ ^[a-lA-L]+$ ]]; then
            letter_chars+="$tok_clean"
        elif [[ "$tok_clean" == *.* ]]; then
            custom_tokens+=("$tok_clean")
        fi
    done

    queued_domains=()
    letter_chars=$(echo "$letter_chars" | tr '[:upper:]' '[:lower:]')
    for (( i=0; i<${#letter_chars}; i++ )); do
        ch="${letter_chars:$i:1}"
        case "$ch" in
            a) queued_domains+=("youtube.com") ;;
            b) queued_domains+=("twitch.tv") ;;
            c) queued_domains+=("discord.com") ;;
            d) queued_domains+=("instagram.com") ;;
            e) queued_domains+=("linkedin.com" "licdn.com" "lnkd.in") ;;
            f) queued_domains+=("tiktok.com") ;;
            g) queued_domains+=("netflix.com") ;;
            h) queued_domains+=("hulu.com") ;;
            i) queued_domains+=("disneyplus.com") ;;
            j) queued_domains+=("primevideo.com") ;;
            k) queued_domains+=("max.com") ;;
            l) queued_domains+=("spotify.com") ;;
        esac
    done

    for cdom in "${custom_tokens[@]}"; do
        clean_d=$(echo "$cdom" | sed -e 's|^https*://||' -e 's|/.*$||' -e 's|:.*$||' | tr '[:upper:]' '[:lower:]' | tr -d ' \t\r\n')
        if [[ "$clean_d" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$ ]] && (( ${#clean_d} <= 253 )); then
            queued_domains+=("$clean_d")
        fi
    done

    for qd in "${queued_domains[@]}"; do
        if ! grep -q -i -F -x "$qd" "$BYPASS_DOMAINS_FILE" 2>/dev/null; then
            echo "$qd" >> "$BYPASS_DOMAINS_FILE"
        fi
    done
fi
cp -f "$BYPASS_DOMAINS_FILE" "${WG_DIR}/split_domains.txt" 2>/dev/null || true
chmod 600 "${WG_DIR}/split_domains.txt" 2>/dev/null || true

# ------------------------------------------------------------------------------
# 4. Detect Public IPv4 & WAN Interface
# ------------------------------------------------------------------------------
SERVER_NIC=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1; i<=NF; i++) if ($i == "dev") {print $(i+1); exit}}' || true)
if [[ -z "$SERVER_NIC" || "$SERVER_NIC" == "wg0" ]]; then
    SERVER_NIC=$(ip -4 route show default 2>/dev/null | awk '{for (i=1; i<=NF; i++) if ($i == "dev" && $(i+1) != "wg0") {print $(i+1); exit}}' || echo "eth0")
fi

SERVER_PUB_IP=""
for ip_url in "https://api.ipify.org" "https://ifconfig.me/ip" "https://icanhazip.com" "https://checkip.amazonaws.com"; do
    cand=$(curl -4 -fsSL --proto '=https' --tlsv1.2 --connect-timeout 4 --max-time 6 "$ip_url" 2>/dev/null | tr -d ' \t\r\n' || true)
    if [[ "$cand" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
        SERVER_PUB_IP="$cand"
        break
    fi
done
if [[ -z "$SERVER_PUB_IP" ]]; then
    SERVER_PUB_IP=$(ip -4 -o addr show dev "$SERVER_NIC" scope global 2>/dev/null | awk '{print $4}' | cut -d'/' -f1 | head -n1 || true)
fi
if [[ -z "$SERVER_PUB_IP" ]]; then
    echo -e "${RED}[✘] Could not auto-detect public IPv4 address.${NC}"
    read -rp "Enter this server's public IPv4 address: " SERVER_PUB_IP
fi

# ------------------------------------------------------------------------------
# 5. Generate Keys & Write WireGuard Server Config (wg0.conf)
# ------------------------------------------------------------------------------
echo -e "${GREEN}Generating secure encryption keys...${NC}"
SERVER_PRIV_KEY=$(wg genkey)
SERVER_PUB_KEY=$(printf '%s' "$SERVER_PRIV_KEY" | wg pubkey)

printf '%s\n' "$SERVER_PRIV_KEY" > "${WG_DIR}/privatekey"
printf '%s\n' "$SERVER_PUB_KEY" > "${WG_DIR}/publickey"
chmod 600 "${WG_DIR}/privatekey" "${WG_DIR}/publickey"

echo -e "${GREEN}Configuring WireGuard interface (wg0)...${NC}"
cat <<EOF > "$WG_CONF"
[Interface]
PrivateKey = ${SERVER_PRIV_KEY}
Address = ${WG_SERVER_ADDR}
ListenPort = ${VPN_PORT}
MTU = ${WG_MTU}
SaveConfig = false

PostUp = iptables -w 2 -I FORWARD 1 -i wg0 -j ACCEPT; iptables -w 2 -I FORWARD 2 -o wg0 -j ACCEPT; iptables -w 2 -t nat -I POSTROUTING 1 -s ${WG_SUBNET_CIDR} -o ${SERVER_NIC} -j MASQUERADE; iptables -w 2 -t mangle -I PREROUTING 1 -i wg0 -j TTL --ttl-inc 1 || true
PostDown = iptables -w 2 -D FORWARD -i wg0 -j ACCEPT || true; iptables -w 2 -D FORWARD -o wg0 -j ACCEPT || true; iptables -w 2 -t nat -D POSTROUTING -s ${WG_SUBNET_CIDR} -o ${SERVER_NIC} -j MASQUERADE || true; iptables -w 2 -t mangle -D PREROUTING -i wg0 -j TTL --ttl-inc 1 || true
EOF
chmod 600 "$WG_CONF"

# Write standard params metadata for companion scripts (add_client.sh / user_manager.sh)
cat <<EOF > "$WG_PARAMS"
SERVER_PUB_IP=${SERVER_PUB_IP}
SERVER_PUB_NIC=${SERVER_NIC}
SERVER_WG_NIC=wg0
SERVER_WG_IPV4=${WG_SERVER_IP}
SERVER_PORT=${VPN_PORT}
SERVER_PRIV_KEY=${SERVER_PRIV_KEY}
SERVER_PUB_KEY=${SERVER_PUB_KEY}
CLIENT_DNS_1=${CLIENT_DNS_1}
CLIENT_DNS_2=${CLIENT_DNS_2}
ALLOWED_IPS="${DEFAULT_ALLOWED_IPS}"
MTU=${WG_MTU}
SSH_PORT=${SSH_PORT}
EOF
chmod 600 "$WG_PARAMS"

# ------------------------------------------------------------------------------
# 6. Network Optimization, Firewall Rules & Bring Up wg0
# ------------------------------------------------------------------------------
echo -e "${GREEN}Optimizing Network & Hardening Security...${NC}"
modprobe wireguard >/dev/null 2>&1 || true
modprobe tcp_bbr >/dev/null 2>&1 || true
modprobe nf_conntrack >/dev/null 2>&1 || true

cat <<'SYSCTL_EOF' > /etc/sysctl.d/99-wireguard-forward.conf
net.ipv4.ip_forward = 1
net.ipv4.conf.all.forwarding = 1
net.ipv4.conf.all.rp_filter = 0
net.ipv4.conf.default.rp_filter = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv6.conf.all.forwarding = 0
net.ipv6.conf.default.forwarding = 0
net.core.default_qdisc = fq
SYSCTL_EOF
if lsmod 2>/dev/null | grep -q bbr || grep -q bbr /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null; then
    echo "net.ipv4.tcp_congestion_control = bbr" >> /etc/sysctl.d/99-wireguard-forward.conf
fi
sysctl -p /etc/sysctl.d/99-wireguard-forward.conf >/dev/null 2>&1 || true
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true

# Open SSH & WireGuard UDP port safely
iptables -w 2 -C INPUT -p tcp --dport "$SSH_PORT" -j ACCEPT 2>/dev/null || \
    iptables -w 2 -I INPUT 1 -p tcp --dport "$SSH_PORT" -j ACCEPT 2>/dev/null || true
iptables -w 2 -C INPUT -p udp --dport "$VPN_PORT" -j ACCEPT 2>/dev/null || \
    iptables -w 2 -I INPUT 2 -p udp --dport "$VPN_PORT" -j ACCEPT 2>/dev/null || true

if command -v ufw &>/dev/null && timeout 3 ufw status 2>/dev/null | grep -q "Status: active"; then
    timeout 5 ufw allow "${SSH_PORT}/tcp" >/dev/null 2>&1 || true
    timeout 5 ufw allow "${VPN_PORT}/udp" >/dev/null 2>&1 || true
fi
if command -v firewall-cmd &>/dev/null && systemctl is-active --quiet firewalld 2>/dev/null; then
    timeout 5 firewall-cmd --add-port="${SSH_PORT}/tcp" --permanent >/dev/null 2>&1 || true
    timeout 5 firewall-cmd --add-port="${VPN_PORT}/udp" --permanent >/dev/null 2>&1 || true
    timeout 5 firewall-cmd --reload >/dev/null 2>&1 || true
fi

# Start and enable WireGuard interface
systemctl enable wg-quick@wg0 >/dev/null 2>&1 || true
if ! systemctl restart wg-quick@wg0 2>/dev/null; then
    wg-quick down wg0 >/dev/null 2>&1 || true
    wg-quick up wg0
fi

if ! ip link show wg0 >/dev/null 2>&1; then
    echo -e "${RED}[✘] Error: wg0 interface failed to come up.${NC}"
    exit 1
fi

echo -e "${GREEN}[✔] WireGuard server (wg0) is UP on ${SERVER_PUB_IP}:${VPN_PORT}/udp (${WG_SERVER_ADDR}).${NC}"

# ------------------------------------------------------------------------------
# 7. Launch Client Setup ONCE to Create Initial Peer
# ------------------------------------------------------------------------------
ADD_CLIENT_SCRIPT=""
if [[ -x "${INSTALL_DIR}/add_client.sh" ]]; then
    ADD_CLIENT_SCRIPT="${INSTALL_DIR}/add_client.sh"
elif [[ -f "./add_client.sh" ]]; then
    cp -f "./add_client.sh" "${INSTALL_DIR}/add_client.sh"
    chmod 700 "${INSTALL_DIR}/add_client.sh"
    ADD_CLIENT_SCRIPT="${INSTALL_DIR}/add_client.sh"
else
    tmp_ac=$(mktemp "${INSTALL_DIR}/.dl_add_client.XXXXXX")
    chmod 700 "$tmp_ac"
    if curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 5 --max-time 15 "${GIT_REPO}/add_client.sh" -o "$tmp_ac" 2>/dev/null && [[ -s "$tmp_ac" ]] && head -n 1 "$tmp_ac" | grep -q '^#!'; then
        mv -f "$tmp_ac" "${INSTALL_DIR}/add_client.sh"
        chmod 700 "${INSTALL_DIR}/add_client.sh"
        ADD_CLIENT_SCRIPT="${INSTALL_DIR}/add_client.sh"
    else
        rm -f "$tmp_ac" 2>/dev/null || true
    fi
fi

if [[ -n "$ADD_CLIENT_SCRIPT" && -f "$ADD_CLIENT_SCRIPT" ]]; then
    "$ADD_CLIENT_SCRIPT"
else
    echo -e "${YELLOW}[!] Could not find add_client.sh — you can add clients from the Main Menu (Option [2]).${NC}"
fi
