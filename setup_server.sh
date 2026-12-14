#!/usr/bin/env bash
# Cookie's WireGuard server setup - hardened, performance tuned.
#
# Notes about "beating" proxy/VPN/bot detection:
# WireGuard has a fixed handshake fingerprint. A server cannot change that.
# What this script DOES do, on the server only:
#   - normalises outbound TTL to 64 (looks like a normal router)
#   - clamps TCP MSS so no weird fragmentation signature
#   - drops IPv6 leaks (a common VPN tell)
#   - forces client DNS through the server (no DNS leak)
#   - refuses ICMP timestamp/address-mask probes
#   - fills UDP checksums so NAT devices do not mangle packets
# Client stays a plain wg0.conf. Nothing is installed on the client.

set -Eeuo pipefail
umask 077

GREEN='\033[0;32m'
PURPLE='\033[0;35m'
RED='\033[0;31m'
ORANGE='\033[0;33m'
NC='\033[0m'

BASE_DIR="/root/easy_wireguard"
WG_DIR="/etc/wireguard"
SETTINGS_FILE="${BASE_DIR}/settings.conf"
DOMAIN_FILE="${WG_DIR}/bypass_domains.txt"
CLIENT_DIR="${BASE_DIR}/clients"
SERVER_PRIVATE_IP="10.18.0.1"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

on_error() {
    echo -e "${RED}Error at line ${1:-?} (exit $?). Setup stopped.${NC}" >&2
}
trap 'on_error $LINENO' ERR

if [[ -f "$SETTINGS_FILE" ]]; then
    # shellcheck source=/dev/null
    source "$SETTINGS_FILE"
fi

MTU="${DEFAULT_MTU:-1420}"

if [[ "$EUID" -ne 0 ]]; then
    echo -e "${RED}Security Error: Please run this script as root (sudo).${NC}"
    exit 1
fi

if [[ ! -d /run/systemd/system ]]; then
    echo -e "${RED}This system does not use systemd. The script needs systemd.${NC}"
    exit 1
fi

# Find the public interface early: cleanup and NAT rules both need it.
NETWORK_DEVICE=$(ip route get 8.8.8.8 2>/dev/null | grep -Po '(?<=dev )(\S+)' | head -1 || true)
if [[ -z "$NETWORK_DEVICE" ]]; then
    NETWORK_DEVICE=$(ip -o link show up 2>/dev/null | awk -F': ' '{print $2}' | grep -vE '^(lo|wg)' | head -n1 || true)
fi
if [[ -z "$NETWORK_DEVICE" ]]; then
    echo -e "${RED}Cannot find the public network device. Aborting.${NC}"
    exit 1
fi

print_banner() {
    echo -e "${PURPLE}======================================================${NC}"
    echo -e "${GREEN}       Cookie's WireGuard Server Setup${NC}"
    echo -e "${PURPLE}======================================================${NC}"
}

is_interactive() { [[ -t 0 ]]; }

# --- helpers ---------------------------------------------------------------

# Only UDP matters for WireGuard. A TCP service on 443 does not block us.
port_in_use() {
    local port=$1
    ss -H -lnup "sport = :${port}" 2>/dev/null | grep -q .
}

valid_port() {
    [[ "$1" =~ ^[0-9]{1,5}$ ]] && (( 1 <= 10#$1 && 10#$1 <= 65535 ))
}

dokploy_traefik_id() {
    command -v docker >/dev/null 2>&1 || return 1
    docker ps -q -f name=dokploy-traefik 2>/dev/null | head -n1
}

detect_ssh_port() {
    local p=""
    if command -v sshd >/dev/null 2>&1; then
        p=$(sshd -T 2>/dev/null | awk '/^port /{print $2; exit}' || true)
    fi
    if [[ -z "$p" && -f /etc/ssh/sshd_config ]]; then
        p=$(awk '/^[[:space:]]*Port[[:space:]]+[0-9]+/{print $2; exit}' /etc/ssh/sshd_config || true)
    fi
    echo "${p:-22}"
}

valid_domain() {
    [[ "$1" =~ ^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,63}$ ]]
}

normalize_domain() {
    local d="$1"
    d="${d,,}"
    d="${d#http://}"; d="${d#https://}"
    d="${d%%/*}"; d="${d%%:*}"
    d="${d%.}"
    printf '%s\n' "$d"
}

apt_locked_install() {
    apt-get -o DPkg::Lock::Timeout=300 install -y "$@"
}

echo
print_banner

# --- clean up a previous install ------------------------------------------

echo -e "${GREEN}Cleaning up any existing WireGuard instances...${NC}"
while IFS= read -r svc; do
    [[ -z "$svc" ]] && continue
    systemctl stop "$svc" 2>/dev/null || true
    systemctl disable "$svc" 2>/dev/null || true
    echo -e "${ORANGE}- Stopped and disabled service: $svc${NC}"
done < <(systemctl list-units --type=service --state=active --no-legend 'wg-quick@*.service' 2>/dev/null | awk '{print $1}')

# Keep the old keys. A fresh install must not silently destroy the old peer list.
if [[ -d "$WG_DIR" ]] && [[ -n "$(ls -A "$WG_DIR" 2>/dev/null || true)" ]]; then
    backup_dir="/root/wireguard-backup-$(date +%Y%m%d-%H%M%S)"
    cp -a "$WG_DIR" "$backup_dir" 2>/dev/null || true
    echo -e "${ORANGE}- Old configuration copied to: $backup_dir${NC}"
fi

# Remove stale rules from an earlier run (PostUp rules can survive a hard kill).
# Only exact matches of our own rules are deleted. Docker rules stay.
while iptables -t nat -D POSTROUTING -o "$NETWORK_DEVICE" -j MASQUERADE 2>/dev/null; do :; done
while iptables -t mangle -D POSTROUTING -o "$NETWORK_DEVICE" -j TTL --ttl-set 64 2>/dev/null; do :; done
while iptables -t mangle -D POSTROUTING -p udp -j CHECKSUM --checksum-fill 2>/dev/null; do :; done
while iptables -D FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null; do :; done

if [[ -f "${WG_DIR}/wg0.conf" ]]; then
    while IFS= read -r p; do
        [[ -z "$p" ]] && continue
        ufw delete allow "${p}/udp" >/dev/null 2>&1 || true
        echo -e "${ORANGE}- Removed firewall rule for port: ${p}/udp${NC}"
    done < <(grep -E '^(ListenPort|# ExternalPort)[[:space:]]*=' "${WG_DIR}/wg0.conf" 2>/dev/null \
                | awk -F'=' '{gsub(/[^0-9]/,"",$2); print $2}' || true)
fi

if command -v docker >/dev/null 2>&1 && [[ -n "$(docker ps -a --format '{{.Names}}' 2>/dev/null | grep -Fx 'wg-dokploy-bridge' || true)" ]]; then
    docker rm -f wg-dokploy-bridge >/dev/null 2>&1 || true
    echo -e "${ORANGE}- Removed docker container: wg-dokploy-bridge${NC}"
fi

# --- packages --------------------------------------------------------------

echo -e "${GREEN}Updating package lists and installing latest versions...${NC}"
export DEBIAN_FRONTEND=noninteractive
if [[ ! -d /var/lib/apt/lists ]] || [[ -z "$(ls -A /var/lib/apt/lists 2>/dev/null || true)" ]]; then
    apt-get -o DPkg::Lock::Timeout=300 update
fi

apt-get -o DPkg::Lock::Timeout=300 purge -y wireguard wireguard-tools >/dev/null 2>&1 || true
apt-get -o DPkg::Lock::Timeout=300 autoremove -y >/dev/null 2>&1 || true

apt_locked_install wireguard wireguard-tools ufw iptables iproute2 ipset \
    dnsutils qrencode jq python3 curl ca-certificates dnsmasq unattended-upgrades

# Newest kernel and libraries need a reboot. Say so instead of forcing one.
if [[ -f /var/run/reboot-required ]]; then
    echo -e "${ORANGE}A reboot is required to use all updates.${NC}"
fi
systemctl enable --now unattended-upgrades >/dev/null 2>&1 || true

mkdir -p "$BASE_DIR" "$CLIENT_DIR"
chmod 700 "$BASE_DIR" "$CLIENT_DIR"

for helper in geo_vpn_filter.sh domain_bypass.sh add_client.sh; do
    if [[ -f "${SCRIPT_DIR}/${helper}" ]]; then
        install -m 750 "${SCRIPT_DIR}/${helper}" "${BASE_DIR}/${helper}"
    fi
done

# Drop the old user-space wireguard-go shim: it breaks wg-quick.
rm -f /usr/local/bin/wireguard-go
rm -f /etc/systemd/system/wg-quick@wg0.service.d/override.conf
systemctl daemon-reload

# --- questions -------------------------------------------------------------

echo -e "${PURPLE}┌────────────────────────────────────────────────────┐${NC}"
echo -e "${PURPLE}│      VPN Port Selection (Recommended Stealthy)     │${NC}"
echo -e "${PURPLE}├────────────────────────────────────────────────────┤${NC}"
echo -e "${PURPLE}│ ${NC}[1] 443 (HTTPS/QUIC - Most Stealthy)             ${PURPLE}│${NC}"
echo -e "${PURPLE}│ ${NC}[2] 53 (DNS)                                     ${PURPLE}│${NC}"
echo -e "${PURPLE}│ ${NC}[3] 123 (NTP)                                    ${PURPLE}│${NC}"
echo -e "${PURPLE}│ ${NC}[4] 1194 (OpenVPN UDP)                           ${PURPLE}│${NC}"
echo -e "${PURPLE}│ ${NC}[5] 500 (ISAKMP)                                 ${PURPLE}│${NC}"
echo -e "${PURPLE}│ ${NC}[6] 4500 (IPsec NAT-T)                           ${PURPLE}│${NC}"
echo -e "${PURPLE}└────────────────────────────────────────────────────┘${NC}"

INTERNAL_PORT=""
if is_interactive; then
    echo -en "${PURPLE}Select option [1-6] or enter custom port [Default 443]: ${NC}"
    read -r input_VPN_PORT
else
    input_VPN_PORT=""
fi

while true; do
    case "$input_VPN_PORT" in
        1) PORT="443" ;;
        2) PORT="53" ;;
        3) PORT="123" ;;
        4) PORT="1194" ;;
        5) PORT="500" ;;
        6) PORT="4500" ;;
        "") PORT="443" ;;
        *)
            if valid_port "$input_VPN_PORT"; then
                PORT=$((10#$input_VPN_PORT))
            else
                PORT="443"
                echo -e "${RED}Invalid port. Using 443.${NC}"
            fi
            ;;
    esac

    if port_in_use "$PORT"; then
        if [[ "$PORT" == "443" ]] && [[ -n "$(dokploy_traefik_id || true)" ]]; then
            echo -e "${ORANGE}dokploy-traefik holds UDP 443. WireGuard will listen on 51820 behind it.${NC}"
            INTERNAL_PORT="51820"
            break
        fi
        echo -e "${RED}Error: UDP port ${PORT} is already in use by another process.${NC}"
        if ! is_interactive; then
            PORT="443"
            break
        fi
        echo -en "${GREEN}Enter another port or select from the menu: ${NC}"
        read -r input_VPN_PORT
    else
        break
    fi
done

SSH_DEFAULT=$(detect_ssh_port)
if is_interactive; then
    echo -en "${GREEN}Enter your SSH port, leave blank for [${SSH_DEFAULT}]: ${NC}"
    read -r input_SSH_PORT
else
    input_SSH_PORT=""
fi
SSH_PORT="${input_SSH_PORT:-$SSH_DEFAULT}"
if ! valid_port "$SSH_PORT"; then
    echo -e "${RED}Invalid SSH port. Using ${SSH_DEFAULT}.${NC}"
    SSH_PORT="$SSH_DEFAULT"
fi

if is_interactive; then
    echo -en "${GREEN}Enter MTU, leave blank for [${MTU}]: ${NC}"
    read -r input_MTU
else
    input_MTU=""
fi
if [[ -n "${input_MTU:-}" ]]; then
    if [[ "$input_MTU" =~ ^[0-9]+$ ]] && (( input_MTU >= 1280 && input_MTU <= 1500 )); then
        MTU="$input_MTU"
    else
        echo -e "${RED}MTU must be 1280-1500. Keeping ${MTU}.${NC}"
    fi
fi

echo -e "${GREEN}Split Tunneling (Enter preset letters e.g. 'abc', domains, or leave blank to skip):${NC}"
echo -e "  [A] YouTube     [B] Twitch      [C] Discord       [D] Instagram"
echo -e "  [E] LinkedIn    [F] TikTok      [G] Netflix       [H] Hulu"
echo -e "  [I] Disney+     [J] Prime Video [K] Max / HBO     [L] Spotify"
if is_interactive; then
    echo -en "${GREEN}Selection / domain [e.g. 'abc' or 'netflix.com', Enter to skip]: ${NC}"
    read -r input_BYPASS
else
    input_BYPASS=""
fi

BYPASS_DOMAINS=()
if [[ -n "${input_BYPASS:-}" ]]; then
    clean_letters=""
    for tok in ${input_BYPASS//,/ }; do
        tok_clean=$(printf '%s' "$tok" | tr -d ' \t\r\n')
        [[ -z "$tok_clean" ]] && continue
        if [[ "$tok_clean" =~ ^[a-l]+$ ]]; then
            clean_letters+="$tok_clean"
        elif [[ "$tok_clean" =~ ^[a-lA-L]+$ ]] && [[ "$tok_clean" != *.* ]]; then
            clean_letters+="${tok_clean,,}"
        else
            dom=$(normalize_domain "$tok_clean")
            if valid_domain "$dom"; then
                BYPASS_DOMAINS+=("$dom")
            else
                echo -e "${ORANGE}Ignored invalid domain: ${tok_clean}${NC}"
            fi
        fi
    done
    for (( i=0; i<${#clean_letters}; i++ )); do
        case "${clean_letters:$i:1}" in
            a) BYPASS_DOMAINS+=("youtube.com" "youtu.be" "googlevideo.com") ;;
            b) BYPASS_DOMAINS+=("twitch.tv" "ttvnw.net") ;;
            c) BYPASS_DOMAINS+=("discord.com" "discordapp.com" "discord.gg") ;;
            d) BYPASS_DOMAINS+=("instagram.com" "cdninstagram.com") ;;
            e) BYPASS_DOMAINS+=("linkedin.com" "licdn.com") ;;
            f) BYPASS_DOMAINS+=("tiktok.com" "tiktokcdn.com") ;;
            g) BYPASS_DOMAINS+=("netflix.com" "nflxvideo.net" "nflximg.net") ;;
            h) BYPASS_DOMAINS+=("hulu.com" "huluim.com") ;;
            i) BYPASS_DOMAINS+=("disneyplus.com" "dssott.com" "bamgrid.com") ;;
            j) BYPASS_DOMAINS+=("primevideo.com" "amazonvideo.com" "aiv-cdn.net") ;;
            k) BYPASS_DOMAINS+=("max.com" "hbomax.com" "hbo.com") ;;
            l) BYPASS_DOMAINS+=("spotify.com" "scdn.co" "spotifycdn.com") ;;
        esac
    done
fi

# The whitelist always exists, also when the user skipped the question.
mkdir -p "$WG_DIR"
[[ -f "$DOMAIN_FILE" ]] || install -m 600 /dev/null "$DOMAIN_FILE"
if (( ${#BYPASS_DOMAINS[@]} > 0 )); then
    {
        cat "$DOMAIN_FILE" 2>/dev/null || true
        printf '%s\n' "${BYPASS_DOMAINS[@]}"
    } | sort -u > "${DOMAIN_FILE}.new"
    install -m 600 "${DOMAIN_FILE}.new" "$DOMAIN_FILE"
    rm -f "${DOMAIN_FILE}.new"
    echo -e "${GREEN}Whitelist now has $(wc -l < "$DOMAIN_FILE") entries (${DOMAIN_FILE})${NC}"
fi
HAS_BYPASS=false
if [[ -s "$DOMAIN_FILE" ]]; then HAS_BYPASS=true; fi

# --- keys ------------------------------------------------------------------

echo -e "${GREEN}Generating encryption keys...${NC}"
mkdir -p "$WG_DIR"
chmod 700 "$WG_DIR"

SERVER_PRIVATE=$(wg genkey)
SERVER_PUBLIC=$(printf '%s' "$SERVER_PRIVATE" | wg pubkey)
printf '%s\n' "$SERVER_PRIVATE" > "${WG_DIR}/server_private.key"
printf '%s\n' "$SERVER_PUBLIC" > "${WG_DIR}/server_public.key"
chmod 600 "${WG_DIR}"/server_*.key

echo -e "${GREEN}Public network device: ${NETWORK_DEVICE}${NC}"

LISTEN_PORT="${INTERNAL_PORT:-$PORT}"

echo -e "${GREEN}Configuring WireGuard interface (wg0)...${NC}"
cat <<EOF > "${WG_DIR}/wg0.conf"
[Interface]
PrivateKey = ${SERVER_PRIVATE}
Address = ${SERVER_PRIVATE_IP}/24
# ExternalPort = ${PORT}
ListenPort = ${LISTEN_PORT}
MTU = ${MTU}
SaveConfig = false

# Routing and NAT
PostUp = sysctl -q -w net.ipv4.conf.wg0.rp_filter=2 || true
PostUp = iptables -t nat -A POSTROUTING -o ${NETWORK_DEVICE} -j MASQUERADE
PostDown = iptables -t nat -D POSTROUTING -o ${NETWORK_DEVICE} -j MASQUERADE || true

# Performance and packet hygiene
PostUp = iptables -I FORWARD 1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu || true
PostUp = iptables -t mangle -A POSTROUTING -o ${NETWORK_DEVICE} -j TTL --ttl-set 64 || true
PostUp = iptables -t mangle -A POSTROUTING -p udp --sport ${LISTEN_PORT} -j CHECKSUM --checksum-fill || true
PostDown = iptables -D FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu || true
PostDown = iptables -t mangle -D POSTROUTING -o ${NETWORK_DEVICE} -j TTL --ttl-set 64 || true
PostDown = iptables -t mangle -D POSTROUTING -p udp --sport ${LISTEN_PORT} -j CHECKSUM --checksum-fill || true

# No IPv6 leak. A client that leaks IPv6 is easy to detect.
PostUp = ip6tables -A FORWARD -i wg0 -j REJECT || true
PostUp = ip6tables -A OUTPUT -o wg0 -j REJECT || true
PostDown = ip6tables -D FORWARD -i wg0 -j REJECT || true
PostDown = ip6tables -D OUTPUT -o wg0 -j REJECT || true

# Look like a normal host: refuse probe ICMP types
PostUp = iptables -A INPUT -p icmp --icmp-type timestamp-request -j DROP || true
PostUp = iptables -A INPUT -p icmp --icmp-type address-mask-request -j DROP || true
PostDown = iptables -D INPUT -p icmp --icmp-type timestamp-request -j DROP || true
PostDown = iptables -D INPUT -p icmp --icmp-type address-mask-request -j DROP || true

# Geo / anti-VPN filter. It must never keep the interface down.
PostUp = ${BASE_DIR}/geo_vpn_filter.sh --apply || true
PreDown = ${BASE_DIR}/geo_vpn_filter.sh --remove || true
EOF
chmod 600 "${WG_DIR}/wg0.conf"

# --- kernel tuning ---------------------------------------------------------

echo -e "${GREEN}Optimizing network and hardening the kernel...${NC}"
modprobe tcp_bbr 2>/dev/null || true
modprobe ip_set 2>/dev/null || true
modprobe ip_set_hash_net 2>/dev/null || true
modprobe xt_set 2>/dev/null || true

# Own file, so we never edit /etc/sysctl.conf with fragile sed expressions.
{
    echo "# Managed by Cookie's WireGuard setup"
    echo "net.ipv4.ip_forward=1"
    echo "net.core.default_qdisc=fq"
    echo "net.ipv4.tcp_congestion_control=bbr"
    echo "net.ipv4.tcp_mtu_probing=1"
    echo "net.core.netdev_max_backlog=10000"
    echo "net.core.netdev_budget=600"
    echo "net.core.somaxconn=4096"
    echo "net.core.rmem_max=16777216"
    echo "net.core.wmem_max=16777216"
    echo "net.core.rmem_default=262144"
    echo "net.core.wmem_default=262144"
    echo "net.ipv4.tcp_rmem=4096 87380 16777216"
    echo "net.ipv4.tcp_wmem=4096 65536 16777216"
    echo "net.ipv4.udp_rmem_min=8192"
    echo "net.ipv4.udp_wmem_min=8192"
    echo "net.ipv4.ip_local_port_range=10240 65000"
    echo "net.ipv4.tcp_fin_timeout=15"
    echo "net.ipv4.tcp_keepalive_time=60"
    echo "net.ipv4.tcp_keepalive_intvl=10"
    echo "net.ipv4.tcp_keepalive_probes=6"
    echo "net.ipv4.tcp_syncookies=1"
    echo "net.ipv4.tcp_syn_retries=3"
    echo "net.ipv4.tcp_fastopen=3"
    echo "# Loose rp_filter: split tunneling sends some traffic outside the tunnel."
    echo "net.ipv4.conf.all.rp_filter=2"
    echo "net.ipv4.conf.default.rp_filter=2"
    echo "net.ipv4.conf.all.accept_redirects=0"
    echo "net.ipv4.conf.default.accept_redirects=0"
    echo "net.ipv4.conf.all.secure_redirects=0"
    echo "net.ipv4.conf.all.send_redirects=0"
    echo "net.ipv4.conf.all.accept_source_route=0"
    echo "net.ipv4.conf.default.accept_source_route=0"
    echo "net.ipv4.icmp_echo_ignore_broadcasts=1"
    echo "net.ipv4.icmp_ignore_bogus_error_responses=1"
    echo "net.ipv4.conf.all.log_martians=0"
    echo "# Keep host IPv6. Only wg0 is blocked, see wg0.conf."
    echo "net.ipv6.conf.all.disable_ipv6=0"
    echo "net.ipv6.conf.default.disable_ipv6=0"
} > /etc/sysctl.d/99-wireguard.conf

# Remove an old duplicate ip_forward line so two files do not fight.
if grep -qE '^[[:space:]]*net\.ipv4\.ip_forward[[:space:]]*=' /etc/sysctl.conf 2>/dev/null; then
    sed -i -E '/^[[:space:]]*net\.ipv4\.ip_forward[[:space:]]*=/d' /etc/sysctl.conf
fi

if ! sysctl -q -p /etc/sysctl.d/99-wireguard.conf; then
    echo -e "${ORANGE}Some sysctl keys were rejected by this kernel. The rest is active.${NC}"
fi
sysctl -q -w net.ipv4.ip_forward=1

# Raise the file descriptor limit for the tunnel.
mkdir -p /etc/systemd/system/wg-quick@.service.d
cat > /etc/systemd/system/wg-quick@.service.d/limits.conf <<'EOF'
[Service]
LimitNOFILE=65535
EOF
systemctl daemon-reload

# --- firewall --------------------------------------------------------------

echo -e "${GREEN}Configuring UFW firewall...${NC}"
# Allow SSH first: a wrong port here locks you out.
ufw allow "${SSH_PORT}/tcp" >/dev/null
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
ufw default deny routed >/dev/null
ufw allow "${PORT}/udp" >/dev/null
if [[ -n "${INTERNAL_PORT:-}" ]]; then
    ufw allow "${INTERNAL_PORT}/udp" >/dev/null
fi
ufw route allow in on wg0 out on "$NETWORK_DEVICE" >/dev/null
ufw allow in on wg0 to any port 53 proto udp >/dev/null
ufw --force enable >/dev/null
echo -e "${GREEN}UFW active. SSH: ${SSH_PORT}/tcp, VPN: ${PORT}/udp${NC}"

# --- DNS for clients -------------------------------------------------------

echo -e "${GREEN}Configuring DNS for tunnel clients (no DNS leak)...${NC}"
# WireGuard binds UDP ${PORT} on all addresses. Port 53 cannot be shared.
if [[ "$LISTEN_PORT" == "53" ]]; then
    echo -e "${ORANGE}VPN uses UDP 53, so the tunnel DNS server is disabled. Clients must use a public DNS resolver.${NC}"
    rm -f /etc/dnsmasq.d/wireguard.conf
else
    cat > /etc/dnsmasq.d/wireguard.conf <<EOF
# Managed by Cookie's WireGuard setup
interface=wg0
listen-address=${SERVER_PRIVATE_IP}
bind-dynamic
no-resolv
server=1.1.1.1
server=9.9.9.9
cache-size=2000
domain-needed
bogus-priv
no-hosts
EOF
    systemctl enable dnsmasq >/dev/null 2>&1 || true
    if ! systemctl restart dnsmasq >/dev/null 2>&1; then
        echo -e "${ORANGE}dnsmasq did not start (port conflict?). Clients must use their own DNS.${NC}"
    fi
fi

# --- start -----------------------------------------------------------------

echo -e "${GREEN}Starting WireGuard service...${NC}"
systemctl enable wg-quick@wg0.service >/dev/null 2>&1
if ! systemctl restart wg-quick@wg0.service; then
    echo -e "${RED}Error: Failed to start WireGuard service.${NC}"
    echo -e "${PURPLE}--- Diagnostic Logs ---${NC}"
    journalctl -xeu wg-quick@wg0.service | tail -n 20
    echo -e "${PURPLE}-----------------------${NC}"
    systemctl status wg-quick@wg0.service --no-pager || true
    exit 1
fi
systemctl status --no-pager -l wg-quick@wg0.service || true

echo -e "${GREEN}Initializing Geo-IP (US/CA only) and anti-VPN filter...${NC}"
if [[ -x "${BASE_DIR}/geo_vpn_filter.sh" ]]; then
    "${BASE_DIR}/geo_vpn_filter.sh" --update || true
    "${BASE_DIR}/geo_vpn_filter.sh" --apply || true
fi

# --- whitelist / split tunnel ---------------------------------------------

if [[ "$HAS_BYPASS" == "true" ]]; then
    if [[ -x "${BASE_DIR}/domain_bypass.sh" ]]; then
        echo -e "${GREEN}Calculating split tunneling AllowedIPs...${NC}"
        if ! "${BASE_DIR}/domain_bypass.sh" --cli-update; then
            echo -e "${ORANGE}Whitelist update failed. Run: ${BASE_DIR}/domain_bypass.sh --cli-update${NC}"
        fi
    else
        echo -e "${ORANGE}domain_bypass.sh is missing. Split tunneling was skipped.${NC}"
    fi
fi

# Weekly refresh: whitelisted domains change their IPs.
cat > /etc/systemd/system/wireguard-split-refresh.service <<EOF
[Unit]
Description=Refresh WireGuard split tunnel routes
After=network-online.target

[Service]
Type=oneshot
ExecStart=${BASE_DIR}/domain_bypass.sh --cli-update
EOF
cat > /etc/systemd/system/wireguard-split-refresh.timer <<'EOF'
[Unit]
Description=Weekly WireGuard split tunnel refresh

[Timer]
OnCalendar=weekly
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
if [[ "$HAS_BYPASS" == "true" ]]; then
    systemctl enable --now wireguard-split-refresh.timer >/dev/null 2>&1 || true
fi

# --- optional dokploy ------------------------------------------------------

if [[ -n "${INTERNAL_PORT:-}" ]]; then
    echo -e "${GREEN}Configuring Dokploy Traefik proxy for port 443 -> ${INTERNAL_PORT}...${NC}"
    TRAEFIK_CONTAINER=$(dokploy_traefik_id || true)
    if [[ -z "$TRAEFIK_CONTAINER" ]]; then
        echo -e "${RED}dokploy-traefik not found. Skipping the proxy container.${NC}"
    else
        TRAEFIK_NETWORK=$(docker inspect --format '{{json .NetworkSettings.Networks}}' "$TRAEFIK_CONTAINER" | jq -r 'keys[0]')
        GATEWAY_IP=$(docker network inspect "$TRAEFIK_NETWORK" -f '{{(index .IPAM.Config 0).Gateway}}')
        HAS_UDP_443=$(docker inspect "$TRAEFIK_CONTAINER" | jq -r '.[0].NetworkSettings.Ports // {} | to_entries[] | select(.value != null and .value[0].HostPort == "443" and (.key | endswith("/udp"))) | .key' || true)
        if [[ -z "$HAS_UDP_443" ]]; then
            echo -e "${RED}dokploy-traefik does not publish UDP 443. Proxy skipped.${NC}"
        else
            docker rm -f wg-dokploy-bridge >/dev/null 2>&1 || true
            if docker run -d --name wg-dokploy-bridge --network "$TRAEFIK_NETWORK" --restart always \
                -l "traefik.enable=true" \
                -l "traefik.udp.routers.wg.service=wg" \
                -l "traefik.udp.services.wg.loadbalancer.server.port=${INTERNAL_PORT}" \
                alpine/socat -T 60 udp4-listen:"${INTERNAL_PORT}",fork,reuseaddr udp4-connect:"${GATEWAY_IP}":"${INTERNAL_PORT}" >/dev/null; then
                echo -e "${GREEN}Proxy container started.${NC}"
            else
                echo -e "${RED}Proxy container failed to start. WireGuard itself is running.${NC}"
            fi
        fi
    fi
fi

echo
echo -e "${PURPLE}======================================================${NC}"
echo -e "${GREEN}Server Setup Complete!${NC}"
echo -e "${PURPLE}WireGuard listens on UDP ${PORT} (interface port ${LISTEN_PORT})${NC}"
echo -e "${PURPLE}Client DNS (no leak): ${SERVER_PRIVATE_IP}${NC}"
echo -e "${PURPLE}======================================================${NC}"

if [[ -f "${BASE_DIR}/add_client.sh" ]]; then
    echo -e "${GREEN}Launching client generator (add_client.sh)...${NC}"
    bash "${BASE_DIR}/add_client.sh" || true
elif [[ -f "${SCRIPT_DIR}/add_client.sh" ]]; then
    echo -e "${GREEN}Launching client generator (add_client.sh)...${NC}"
    bash "${SCRIPT_DIR}/add_client.sh" || true
else
    echo -e "${ORANGE}add_client.sh not found. Copy it next to this script and run it to create clients.${NC}"
fi
