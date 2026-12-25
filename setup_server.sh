#!/bin/bash
# ==============================================================================
# 🍪 Cookie's Easy WireGuard — Server Setup Script (setup_server.sh)
#    Single-Pass Install | Zero Duplicate Client Prompts | Safe Menu Return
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

INSTALL_DIR="/root/easy_wireguard"
RUNTIME_DIR="/run/easy_wireguard"
SETTINGS_FILE="${INSTALL_DIR}/settings.conf"
BYPASS_DOMAINS_FILE="${INSTALL_DIR}/bypass_domains.txt"
WG_DIR="/etc/wireguard"
CLIENTS_DIR="${WG_DIR}/clients"
PARAMS_FILE="${WG_DIR}/params"

SERVER_WG_NIC="wg0"
SERVER_WG_IPV4="10.8.0.1"
SERVER_WG_SUBNET="10.8.0.0/24"
DEFAULT_MTU="1420"
DEFAULT_DNS="1.1.1.1, 8.8.8.8"
DEFAULT_ALLOWED_IPS="0.0.0.0/0"

if [[ "$EUID" -ne 0 ]]; then
    echo -e "${RED}Security Error: Please run this script as root (sudo bash $0).${NC}"
    exit 1
fi

umask 077
mkdir -p "$INSTALL_DIR" "$RUNTIME_DIR" "$WG_DIR" "$CLIENTS_DIR"
chmod 700 "$INSTALL_DIR" "$RUNTIME_DIR" "$WG_DIR" "$CLIENTS_DIR"

# ------------------------------------------------------------------------------
# Helpers: Validation, Network Detection & Settings Sync
# ------------------------------------------------------------------------------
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

sanitize_domain() {
    local raw="$1"
    local d
    d=$(echo "$raw" | sed -e 's|^[[:space:]]*||' -e 's|[[:space:]]*$||' -e 's|^https*://||' -e 's|/.*$||' -e 's|:.*$||' | tr '[:upper:]' '[:lower:]')
    if [[ "$d" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$ ]] && (( ${#d} <= 253 )); then
        echo "$d"
        return 0
    fi
    return 1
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

detect_wan_nic() {
    local nic=""
    nic=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1; i<=NF; i++) if ($i == "dev") {print $(i+1); exit}}' || true)
    if [[ -z "$nic" || "$nic" == "$SERVER_WG_NIC" ]]; then
        nic=$(ip -4 route show default 2>/dev/null | awk -v wg="$SERVER_WG_NIC" '{for (i=1; i<=NF; i++) if ($i == "dev" && $(i+1) != wg) {print $(i+1); exit}}' || true)
    fi
    echo "${nic:-eth0}"
}

detect_public_ip() {
    local ip=""
    local url
    for url in "https://api.ipify.org" "https://ipv4.icanhazip.com" "https://ifconfig.me/ip"; do
        ip=$(curl -4 -fsS --connect-timeout 4 --max-time 6 "$url" 2>/dev/null | tr -d ' \t\r\n' || true)
        if validate_ipv4 "$ip"; then
            echo "$ip"
            return 0
        fi
    done
    ip=$(ip -4 addr show dev "$(detect_wan_nic)" 2>/dev/null | awk '/inet / {print $2}' | cut -d'/' -f1 | head -n1 || true)
    echo "${ip}"
}

encrypt_conf_file() {
    local src_file="$1"
    local enc_file="$2"
    local pass="$3"
    local tmp_enc
    tmp_enc=$(mktemp "${INSTALL_DIR}/.enc.XXXXXX")
    chmod 600 "$tmp_enc"
    if openssl enc -aes-256-cbc -salt -pbkdf2 -iter 100000 -pass fd:3 -in "$src_file" -out "$tmp_enc" 3< <(printf '%s\n' "$pass") 2>/dev/null || \
       openssl enc -aes-256-cbc -salt -pbkdf2 -pass fd:3 -in "$src_file" -out "$tmp_enc" 3< <(printf '%s\n' "$pass") 2>/dev/null; then
        mv -f "$tmp_enc" "$enc_file"
        chmod 600 "$enc_file"
        return 0
    fi
    rm -f "$tmp_enc" 2>/dev/null || true
    return 1
}

# ------------------------------------------------------------------------------
# Port & DNS Selectors (Matched to easy_wireguard.sh — Never Double-Patched)
# ------------------------------------------------------------------------------
input_VPN_PORT="${input_VPN_PORT:-51820}"
VPN_PORT="${VPN_PORT:-51820}"
SELECTED_WG_PORT="51820"
CLIENT_DNS="1.1.1.1, 8.8.8.8"
CLIENT_DNS_1="1.1.1.1"
CLIENT_DNS_2="8.8.8.8"

select_safe_wg_port() {
    local sensitive_ports=(20 21 22 23 25 53 67 68 80 110 143 443 1935 8080 8443 3306 5432 6379 27017)
    is_sens() {
        local p="$1"
        local sp
        for sp in "${sensitive_ports[@]}"; do
            [[ "$p" -eq "$sp" ]] && return 0
        done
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

    echo -e "\n${CYAN}${BOLD}Select WireGuard UDP Port:${NC}"
    echo -e "   1) ${GREEN}51820${NC} (Official WireGuard Standard Port - Zero Router ALG Drops) ${PURPLE}[RECOMMENDED]${NC}"
    echo -e "   2) ${GREEN}1194${NC}  (OpenVPN Standard UDP | High ISP Compatibility)"
    echo -e "   3) ${GREEN}41194${NC} (High Tunnel UDP | Evades Low-Port Scans)"
    echo -e "   4) ${GREEN}3478${NC}  (STUN / WebRTC Media UDP)"
    echo -e "   5) ${GREEN}4500${NC}  (IPsec NAT-T UDP)"
    echo -e "   6) ${GREEN}853${NC}   (DNS-over-QUIC UDP)"
    echo -e "   7) Random High Port (49152-65535)"
    echo -e "   8) Custom Port (Or type any port directly, e.g. 8008)"

    while true; do
        read -rp "Select Port option [1-8, or type port directly, default 1 (51820)]: " PORT_OPT || PORT_OPT="1"
        PORT_OPT=${PORT_OPT:-1}

        if [[ "$PORT_OPT" =~ ^[0-9]+$ ]] && (( PORT_OPT >= 1024 && PORT_OPT <= 65535 )); then
            if is_sens "$PORT_OPT"; then
                echo -e "${RED}[!] Port ${PORT_OPT} is a sensitive service port (80/443/22/1935/etc.). Choose another.${NC}"
                continue
            fi
            if is_used "$PORT_OPT"; then
                echo -e "${YELLOW}[!] Warning: Port ${PORT_OPT}/udp is currently in use on this host. Choose another.${NC}"
                continue
            fi
            SELECTED_WG_PORT="$PORT_OPT"
            break
        fi

        case "$PORT_OPT" in
            1) SELECTED_WG_PORT=51820 ;;
            2) SELECTED_WG_PORT=1194 ;;
            3) SELECTED_WG_PORT=41194 ;;
            4) SELECTED_WG_PORT=3478 ;;
            5) SELECTED_WG_PORT=4500 ;;
            6) SELECTED_WG_PORT=853 ;;
            7)
                SELECTED_WG_PORT=$(( (RANDOM % 16383) + 49152 ))
                echo -e "${GREEN}[✔] Generated Random High Port: ${SELECTED_WG_PORT}/udp${NC}"
                ;;
            8)
                while true; do
                    read -rp "Enter Custom WireGuard Port [1024-65535]: " -e -i "51820" CUSTOM_P || CUSTOM_P="51820"
                    if ! [[ "$CUSTOM_P" =~ ^[0-9]+$ ]] || (( CUSTOM_P < 1024 || CUSTOM_P > 65535 )); then
                        echo -e "${RED}[!] Invalid port. Enter a port between 1024 and 65535.${NC}"
                        continue
                    fi
                    if is_sens "$CUSTOM_P"; then
                        echo -e "${RED}[!] Port ${CUSTOM_P} conflicts with sensitive services (80/443/22/1935/etc.). Choose another.${NC}"
                        continue
                    fi
                    if is_used "$CUSTOM_P"; then
                        echo -e "${YELLOW}[!] Warning: Port ${CUSTOM_P}/udp is currently in use. Choose another.${NC}"
                        continue
                    fi
                    SELECTED_WG_PORT="$CUSTOM_P"
                    break
                done
                ;;
            *)
                echo -e "${RED}[!] Invalid option. Enter 1-8 or a port number (1024-65535).${NC}"
                continue
                ;;
        esac

        if is_used "$SELECTED_WG_PORT"; then
            echo -e "${YELLOW}[!] Warning: Port ${SELECTED_WG_PORT}/udp is currently in use. Choose another.${NC}"
            continue
        fi
        break
    done

    echo -e "${GREEN}[✔] WireGuard Port Confirmed: ${SELECTED_WG_PORT}/udp${NC}\n"
    input_VPN_PORT="$SELECTED_WG_PORT"
    VPN_PORT="$SELECTED_WG_PORT"

    select_safe_dns_resolver
}

select_safe_dns_resolver() {
    echo -e "${CYAN}${BOLD}Select DNS Resolver for Clients (Standard Port 53 & Payment-Safe Anycast):${NC}"
    echo -e "   1) ${GREEN}Cloudflare + Google Anycast${NC} (1.1.1.1, 8.8.8.8 | Fastest & 100% Payment/Shopping Compatible) ${PURPLE}[RECOMMENDED]${NC}"
    echo -e "   2) ${GREEN}AdGuard + Quad9 Default${NC}     (94.140.14.49, 9.9.9.9, 94.140.14.59 | Ad-Block + Server Payment Bypass)"
    echo -e "   3) ${GREEN}Cloudflare Pure Anycast${NC}     (1.1.1.1, 1.0.0.1 | Port 53 - Ultra Low Latency)"
    echo -e "   4) ${GREEN}Quad9 Swiss Shield${NC}          (9.9.9.9, 149.112.112.112 | Port 53 - Threat Intelligence)"
    echo -e "   5) ${GREEN}Google Public DNS${NC}           (8.8.8.8, 8.8.4.4 | Port 53 - High Availability Anycast)"
    echo -e "   6) ${GREEN}Mullvad Privacy${NC}             (194.242.2.2, 194.242.2.3 | Port 53 - Strict Zero-Logs)"
    echo -e "   7) ${GREEN}Control D Uncensored${NC}        (76.76.2.0, 76.76.10.0 | Port 53 - Anti-Throttle)"
    echo -e "   8) ${GREEN}OpenDNS / Cisco${NC}             (208.67.222.222, 208.67.220.220 | Port 53 - Reliability)"
    echo -e "   9) Custom DNS Resolvers"

    read -rp "Select DNS Resolver [1-9, default 1]: " DNS_OPT || DNS_OPT="1"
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
                read -rp "Enter Primary IPv4 DNS: " -e -i "1.1.1.1" C_DNS1 || C_DNS1="1.1.1.1"
                read -rp "Enter Secondary IPv4 DNS: " -e -i "8.8.8.8" C_DNS2 || C_DNS2="8.8.8.8"
                if validate_ipv4 "$C_DNS1" && validate_ipv4 "$C_DNS2"; then
                    CLIENT_DNS="${C_DNS1}, ${C_DNS2}"
                    break
                fi
                echo -e "${RED}[!] Please enter valid IPv4 addresses.${NC}"
            done
            ;;
        1|*) CLIENT_DNS="1.1.1.1, 8.8.8.8" ;;
    esac

    echo -e "${GREEN}[✔] Selected DNS Resolvers: ${CLIENT_DNS}${NC}\n"
    CLIENT_DNS_1=$(echo "$CLIENT_DNS" | cut -d',' -f1 | tr -d ' ')
    CLIENT_DNS_2=$(echo "$CLIENT_DNS" | cut -d',' -f2 | tr -d ' ')
    DEFAULT_DNS="$CLIENT_DNS"
    write_settings_file
}

# ------------------------------------------------------------------------------
# Step 1: Install Required Packages
# ------------------------------------------------------------------------------
install_dependencies() {
    echo -e "\n${CYAN}${BOLD}[1/5] Installing WireGuard and required dependencies...${NC}"
    export DEBIAN_FRONTEND=noninteractive

    if command -v apt-get &>/dev/null; then
        apt-get update -o Acquire::Languages=none -qq >/dev/null 2>&1 || true
        apt-get install -y -qq \
            -o Dpkg::Options::="--force-confdef" \
            -o Dpkg::Options::="--force-confold" \
            wireguard wireguard-tools iptables iproute2 qrencode openssl curl dnsmasq ipset dnsutils python3 >/dev/null 2>&1 || true
    elif command -v dnf &>/dev/null; then
        dnf install -y -q wireguard-tools iptables iproute qrencode openssl curl dnsmasq ipset bind-utils python3 >/dev/null 2>&1 || true
    elif command -v yum &>/dev/null; then
        yum install -y -q epel-release >/dev/null 2>&1 || true
        yum install -y -q wireguard-tools iptables iproute qrencode openssl curl dnsmasq ipset bind-utils python3 >/dev/null 2>&1 || true
    fi

    if ! command -v wg &>/dev/null || ! command -v wg-quick &>/dev/null; then
        echo -e "${RED}[✘] WireGuard installation failed: 'wg' or 'wg-quick' not found.${NC}"
        exit 1
    fi

    echo -e "${GREEN}[✔] Core dependencies verified.${NC}"
}

# ------------------------------------------------------------------------------
# Step 2: Gather Endpoint, Port, DNS & Optional Split-Tunnel Domains
# ------------------------------------------------------------------------------
configure_server_options() {
    echo -e "\n${CYAN}${BOLD}[2/5] Configuring WireGuard Server Parameters...${NC}"

    SERVER_PUB_NIC=$(detect_wan_nic)
    local detected_ip
    detected_ip=$(detect_public_ip)

    while true; do
        read -rp "Public IPv4 or hostname for clients [default: ${detected_ip:-none}]: " INPUT_PUB_IP || INPUT_PUB_IP=""
        SERVER_PUB_IP="${INPUT_PUB_IP:-$detected_ip}"
        SERVER_PUB_IP=$(echo "$SERVER_PUB_IP" | tr -d ' \t\r\n')
        if [[ -n "$SERVER_PUB_IP" ]]; then
            break
        fi
        echo -e "${RED}[!] A public IPv4 address or hostname is required.${NC}"
    done

    echo -e "${GREEN}[✔] Endpoint Host: ${SERVER_PUB_IP} (WAN NIC: ${SERVER_PUB_NIC})${NC}"

    select_safe_wg_port

    # Optional server-side split tunneling domains (Press Enter to skip)
    echo -e "${CYAN}${BOLD}Optional Server-Side Split-Tunnel Domains:${NC}"
    echo -e "  Leave blank and press Enter to skip (you can always manage these later from Main Menu Option [5])."
    read -rp "Enter domain(s) to split-tunnel (comma/space separated, or Enter to skip): " SPLIT_INPUT || SPLIT_INPUT=""

    touch "$BYPASS_DOMAINS_FILE" "${WG_DIR}/split_domains.txt"
    chmod 600 "$BYPASS_DOMAINS_FILE" "${WG_DIR}/split_domains.txt"

    if [[ -n "${SPLIT_INPUT// /}" ]]; then
        local raw_d clean_d added=0
        for raw_d in ${SPLIT_INPUT//,/ }; do
            if clean_d=$(sanitize_domain "$raw_d"); then
                if ! grep -q -i -F -x "$clean_d" "$BYPASS_DOMAINS_FILE" 2>/dev/null; then
                    echo "$clean_d" >> "$BYPASS_DOMAINS_FILE"
                    added=$((added + 1))
                fi
                if ! grep -q -i -F -x "$clean_d" "${WG_DIR}/split_domains.txt" 2>/dev/null; then
                    echo "$clean_d" >> "${WG_DIR}/split_domains.txt"
                fi
            else
                echo -e "${YELLOW}[!] Skipped invalid domain: ${raw_d}${NC}"
            fi
        done
        echo -e "${GREEN}[✔] Saved ${added} split-tunnel domain(s) for server-side engine.${NC}"
    else
        echo -e "${GREEN}[✔] Skipped custom split domains (100% VPS IP + Payment Shield active).${NC}"
    fi
}

# ------------------------------------------------------------------------------
# Step 3: Generate Server Keys, Write wg0.conf & Start Service
# ------------------------------------------------------------------------------
build_and_start_server() {
    echo -e "\n${CYAN}${BOLD}[3/5] Generating Server Keys & Starting ${SERVER_WG_NIC}...${NC}"

    if [[ "${WG_SKIP_CLEANUP:-0}" != "1" ]]; then
        systemctl stop "wg-quick@${SERVER_WG_NIC}" >/dev/null 2>&1 || true
        wg-quick down "$SERVER_WG_NIC" >/dev/null 2>&1 || true
    fi

    SERVER_PRIV_KEY=$(wg genkey)
    SERVER_PUB_KEY=$(printf '%s' "$SERVER_PRIV_KEY" | wg pubkey)

    cat <<EOF > "${WG_DIR}/${SERVER_WG_NIC}.conf"
[Interface]
Address = ${SERVER_WG_IPV4}/24
ListenPort = ${VPN_PORT}
PrivateKey = ${SERVER_PRIV_KEY}
SaveConfig = false
PostUp = sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true; iptables -C FORWARD -i %i -j ACCEPT 2>/dev/null || iptables -A FORWARD -i %i -j ACCEPT; iptables -C FORWARD -o %i -j ACCEPT 2>/dev/null || iptables -A FORWARD -o %i -j ACCEPT; iptables -t nat -C POSTROUTING -s ${SERVER_WG_SUBNET} -o ${SERVER_PUB_NIC} -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s ${SERVER_WG_SUBNET} -o ${SERVER_PUB_NIC} -j MASQUERADE; iptables -t mangle -I PREROUTING 1 -i %i -j TTL --ttl-inc 1 2>/dev/null || true
PostDown = iptables -D FORWARD -i %i -j ACCEPT 2>/dev/null || true; iptables -D FORWARD -o %i -j ACCEPT 2>/dev/null || true; iptables -t nat -D POSTROUTING -s ${SERVER_WG_SUBNET} -o ${SERVER_PUB_NIC} -j MASQUERADE 2>/dev/null || true; iptables -t mangle -D PREROUTING -i %i -j TTL --ttl-inc 1 2>/dev/null || true
EOF
    chmod 600 "${WG_DIR}/${SERVER_WG_NIC}.conf"

    sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
    sysctl -w net.ipv4.conf.all.forwarding=1 >/dev/null 2>&1 || true

    systemctl enable "wg-quick@${SERVER_WG_NIC}" >/dev/null 2>&1 || true
    if ! systemctl restart "wg-quick@${SERVER_WG_NIC}" >/dev/null 2>&1; then
        wg-quick up "$SERVER_WG_NIC"
    fi

    if ! ip link show "$SERVER_WG_NIC" >/dev/null 2>&1; then
        echo -e "${RED}[✘] Failed to bring up interface ${SERVER_WG_NIC}.${NC}"
        exit 1
    fi

    echo -e "${GREEN}[✔] WireGuard interface ${SERVER_WG_NIC} is UP on port ${VPN_PORT}/udp.${NC}"
}

# ------------------------------------------------------------------------------
# Step 4: Create Initial Client ONCE (No Loops, No Crash on Blank Enter)
# ------------------------------------------------------------------------------
create_initial_client_once() {
    echo -e "\n${CYAN}${BOLD}[4/5] Creating Initial WireGuard Client Profile...${NC}"

    local CLIENT_NAME=""
    while true; do
        read -rp "Enter initial client name [default: client1, or type 'skip' to skip]: " RAW_NAME || RAW_NAME=""
        RAW_NAME=$(echo "$RAW_NAME" | tr -d ' \t\r\n')
        if [[ -z "$RAW_NAME" ]]; then
            CLIENT_NAME="client1"
            break
        fi
        if [[ "${RAW_NAME,,}" == "skip" ]]; then
            echo -e "${YELLOW}[!] Skipped initial client creation. You can add clients anytime from Main Menu Option [2].${NC}"
            return 0
        fi
        if [[ "$RAW_NAME" =~ ^[a-zA-Z0-9_-]{1,15}$ ]]; then
            CLIENT_NAME="$RAW_NAME"
            break
        fi
        echo -e "${RED}[!] Use 1-15 letters, numbers, underscores, or hyphens only (e.g. laptop, phone1).${NC}"
    done

    # LAN Traffic Mode Selection
    echo -e "\n${CYAN}${BOLD}Select Local Network (LAN) Traffic Mode for '${CLIENT_NAME}':${NC}"
    echo -e "   1) ${GREEN}Travel Mode (LAN Blocking Enabled)${NC}  - AllowedIPs = 0.0.0.0/0 (Blocks public Wi-Fi/hotel LAN)"
    echo -e "   2) ${GREEN}Home Mode (LAN Blocking Disabled)${NC}   - AllowedIPs = 0.0.0.0/1, 128.0.0.0/1 (Allows home LAN)"
    read -rp "Select mode [1-2, default 1 (Travel Mode)]: " TRAVEL_LAN_OPT || TRAVEL_LAN_OPT="1"
    TRAVEL_LAN_OPT=${TRAVEL_LAN_OPT:-1}

    local CLIENT_ALLOWED_IPS="0.0.0.0/0"
    if [[ "$TRAVEL_LAN_OPT" == "2" ]]; then
        CLIENT_ALLOWED_IPS="0.0.0.0/1, 128.0.0.0/1"
        echo -e "${GREEN}[✔] Home Mode selected (AllowedIPs = ${CLIENT_ALLOWED_IPS}).${NC}"
    else
        CLIENT_ALLOWED_IPS="0.0.0.0/0"
        echo -e "${GREEN}[✔] Travel Mode selected (AllowedIPs = ${CLIENT_ALLOWED_IPS}).${NC}"
    fi

    DEFAULT_ALLOWED_IPS="$CLIENT_ALLOWED_IPS"
    printf '%s\n' "$CLIENT_ALLOWED_IPS" > "${RUNTIME_DIR}/last_client_allowed_ips"
    chmod 600 "${RUNTIME_DIR}/last_client_allowed_ips"
    write_settings_file

    # Optional Encryption with Double Confirmation (Safe: 'confirm' prevents re-patching)
    local ENCRYPT_CHOICE="n"
    local ENC_PASS=""
    read -rp "Encrypt client config file with a password? [y/N]: " ENCRYPT_CHOICE || ENCRYPT_CHOICE="n"
    if [[ "$ENCRYPT_CHOICE" =~ ^[Yy]$ ]]; then
        while true; do
            read -s -rp "Enter encryption password (min 4 chars): " ENC_PASS || ENC_PASS=""
            echo ""
            if (( ${#ENC_PASS} < 4 )); then
                echo -e "${RED}[!] Password must be at least 4 characters long.${NC}"
                continue
            fi
            read -s -rp "Confirm encryption password: " ENC_PASS_CONFIRM || ENC_PASS_CONFIRM=""
            echo ""
            if [[ "$ENC_PASS" != "$ENC_PASS_CONFIRM" ]]; then
                echo -e "${RED}[!] Passwords do not match. Please try again.${NC}"
                continue
            fi
            echo -e "${GREEN}[✔] Password confirmed successfully.${NC}"
            break
        done
    fi

    # Generate Client Keys & Assign 10.8.0.2/32
    local CLIENT_IPV4="10.8.0.2"
    local CLIENT_PRIV_KEY CLIENT_PUB_KEY CLIENT_PSK
    CLIENT_PRIV_KEY=$(wg genkey)
    CLIENT_PUB_KEY=$(printf '%s' "$CLIENT_PRIV_KEY" | wg pubkey)
    CLIENT_PSK=$(wg genpsk)

    cat <<EOF >> "${WG_DIR}/${SERVER_WG_NIC}.conf"

### Client ${CLIENT_NAME}
[Peer]
PublicKey = ${CLIENT_PUB_KEY}
PresharedKey = ${CLIENT_PSK}
AllowedIPs = ${CLIENT_IPV4}/32
EOF
    chmod 600 "${WG_DIR}/${SERVER_WG_NIC}.conf"

    # Live-sync new peer without tearing down wg0
    wg syncconf "$SERVER_WG_NIC" <(wg-quick strip "$SERVER_WG_NIC") >/dev/null 2>&1 || \
        systemctl reload "wg-quick@${SERVER_WG_NIC}" >/dev/null 2>&1 || \
        systemctl restart "wg-quick@${SERVER_WG_NIC}" >/dev/null 2>&1 || true

    local CLIENT_CONF="${CLIENTS_DIR}/${CLIENT_NAME}.conf"
    cat <<EOF > "$CLIENT_CONF"
[Interface]
PrivateKey = ${CLIENT_PRIV_KEY}
Address = ${CLIENT_IPV4}/32
DNS = ${CLIENT_DNS}
MTU = ${DEFAULT_MTU}

[Peer]
PublicKey = ${SERVER_PUB_KEY}
PresharedKey = ${CLIENT_PSK}
Endpoint = ${SERVER_PUB_IP}:${VPN_PORT}
AllowedIPs = ${CLIENT_ALLOWED_IPS}
PersistentKeepalive = 25
EOF
    chmod 600 "$CLIENT_CONF"

    if [[ -n "$ENC_PASS" ]]; then
        local CLIENT_ENC="${CLIENTS_DIR}/${CLIENT_NAME}.conf.enc"
        if encrypt_conf_file "$CLIENT_CONF" "$CLIENT_ENC" "$ENC_PASS"; then
            rm -f "$CLIENT_CONF"
            echo -e "\n${GREEN}[✔] Encrypted client config saved to: ${WHITE}${CLIENT_ENC}${NC}"
            echo -e "${CYAN}    Decrypt with: openssl enc -d -aes-256-cbc -pbkdf2 -iter 100000 -in ${CLIENT_ENC} -out ${CLIENT_NAME}.conf${NC}"
        else
            echo -e "${YELLOW}[!] Encryption failed; kept plaintext config at ${CLIENT_CONF}.${NC}"
        fi
    else
        echo -e "\n${GREEN}[✔] Client config saved to: ${WHITE}${CLIENT_CONF}${NC}"
        if command -v qrencode &>/dev/null; then
            echo -e "\n${CYAN}${BOLD}Scan QR Code (WireGuard Mobile App):${NC}"
            qrencode -t ansiutf8 -l L < "$CLIENT_CONF" || true
        fi
    fi
}

# ------------------------------------------------------------------------------
# Step 5: Persist Server Parameters & Return Cleanly to Main Menu
# ------------------------------------------------------------------------------
save_server_params() {
    echo -e "\n${CYAN}${BOLD}[5/5] Saving Server Parameters...${NC}"
    cat <<EOF > "$PARAMS_FILE"
SERVER_PUB_IP=${SERVER_PUB_IP}
SERVER_PUB_NIC=${SERVER_PUB_NIC}
SERVER_WG_NIC=${SERVER_WG_NIC}
SERVER_WG_IPV4=${SERVER_WG_IPV4}
SERVER_PORT=${VPN_PORT}
SERVER_PRIV_KEY=${SERVER_PRIV_KEY}
SERVER_PUB_KEY=${SERVER_PUB_KEY}
CLIENT_DNS_1=${CLIENT_DNS_1}
CLIENT_DNS_2=${CLIENT_DNS_2}
ALLOWED_IPS="${DEFAULT_ALLOWED_IPS}"
EOF
    chmod 600 "$PARAMS_FILE"
    write_settings_file
    echo -e "${GREEN}[✔] Server parameters saved to ${PARAMS_FILE}.${NC}"
}

main() {
    install_dependencies
    configure_server_options
    build_and_start_server
    create_initial_client_once
    save_server_params
    exit 0
}

main "$@"
