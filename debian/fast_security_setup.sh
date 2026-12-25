#!/bin/bash
#
# Idempotent Fast Security Setup v2.1 (Debian 11/12/13+)
#
# 用途: 针对新购裸奔 Debian VPS 的快速、幂等基础安全加固。
#
# 用法:
# 方式 A: 交互式模式 (推荐，密码不会留在 shell 历史与进程列表中)
#   wget -O setup.sh <URL> && bash setup.sh
# 方式 B: 一键命令行模式 (公钥请包裹在双引号中)
#   wget -O setup.sh <URL> && bash setup.sh -u 用户名 -P SSH端口号 -k "公钥内容"
#
# 注意: 如使用了 -p 参数，执行后请运行 `history -c` 清理历史记录。

# 颜色设置
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
RED='\033[0;31m'
NC='\033[0m'

# 默认设置
DEFAULT_SSH_PORT="22222"
SSH_PORT=""
NEW_USER=""
NEW_USER_PASSWORD=""
SSH_PUBLIC_KEY=""

usage() {
    echo "Usage: $0 [options]"
    echo "Options:"
    echo "  -u <user>      New administrative username (non-root)"
    echo "  -p <password>  New password (Not recommended via CLI flag for security)"
    echo "  -k <key>       SSH public key (Must be quoted)"
    echo "  -P <port>      SSH port 1-65535 (Default: $DEFAULT_SSH_PORT)"
    echo "  -h             Show help"
    exit 1
}

# 1. 解析命令行参数
while getopts "u:p:k:P:h" opt; do
    case $opt in
        u) NEW_USER="$OPTARG" ;;
        p) NEW_USER_PASSWORD="$OPTARG" ;;
        k) SSH_PUBLIC_KEY="$OPTARG" ;;
        P) SSH_PORT="$OPTARG" ;;
        h) usage ;;
        *) usage ;;
    esac
done

# 2. 前置 Root 权限检查 (放在交互输入之前，避免白填信息)
if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}Error: This script must be run as root.${NC}"
    exit 1
fi

# 开启严格模式 (-E 确保 ERR trap 在函数内部也生效)
set -eEuo pipefail
trap 'echo -e "${RED}Error: Command failed at line $LINENO. Aborting.${NC}"; exit 1' ERR

export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_SUSPEND=1

# 3. 交互式输入与参数校验
echo -e "${GREEN}=== Setup Initialization ===${NC}"

# --- 用户名 ---
if [[ -z "$NEW_USER" ]]; then
    read -r -p "Enter new username (non-root): " NEW_USER
fi

if [[ "$NEW_USER" == "root" ]]; then
    echo -e "${RED}Error: Username cannot be 'root' because PermitRootLogin is disabled.${NC}"
    exit 1
fi
if [[ ! "$NEW_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; then
    echo -e "${RED}Error: Invalid username '$NEW_USER'. Use lowercase letters, digits, '_' or '-', starting with a letter or '_'.${NC}"
    exit 1
fi

# --- 密码 (交互模式隐藏输入且需二次确认，防止盲输手误锁死 sudo) ---
if [[ -z "$NEW_USER_PASSWORD" ]]; then
    while true; do
        read -r -s -p "Enter new password: " NEW_USER_PASSWORD
        echo ""
        if [[ -z "$NEW_USER_PASSWORD" ]]; then
            echo -e "${RED}Password cannot be empty.${NC}"
            continue
        fi
        read -r -s -p "Confirm new password: " password_confirm
        echo ""
        if [[ "$NEW_USER_PASSWORD" != "$password_confirm" ]]; then
            echo -e "${RED}Passwords do not match. Please try again.${NC}"
            NEW_USER_PASSWORD=""
            continue
        fi
        unset password_confirm
        break
    done
fi

if [[ "$NEW_USER_PASSWORD" == *$'\n'* ]]; then
    echo -e "${RED}Error: Password cannot contain newlines.${NC}"
    exit 1
fi

# --- SSH 端口 ---
if [[ -z "$SSH_PORT" ]]; then
    read -r -p "Enter SSH Port [Press Enter for default $DEFAULT_SSH_PORT]: " input_port
    SSH_PORT="${input_port:-$DEFAULT_SSH_PORT}"
fi

if [[ ! "$SSH_PORT" =~ ^[0-9]+$ ]] || (( SSH_PORT < 1 || SSH_PORT > 65535 )); then
    echo -e "${RED}Error: Invalid SSH port '$SSH_PORT'. Must be an integer between 1 and 65535.${NC}"
    exit 1
fi

# --- SSH 公钥 ---
if [[ -z "$SSH_PUBLIC_KEY" ]]; then
    echo -e "${YELLOW}Paste your full SSH Public Key (e.g. ssh-ed25519 or ssh-rsa):${NC}"
    read -r SSH_PUBLIC_KEY
fi

if [[ -z "$SSH_PUBLIC_KEY" || ! "$SSH_PUBLIC_KEY" =~ ^(ssh-|ecdsa-sha2-|sk-) ]]; then
    echo -e "${RED}Error: Invalid SSH public key format. Aborting.${NC}"
    exit 1
fi

echo -e "${GREEN}Configuration ready. Starting hardening process in 3 seconds...${NC}"
sleep 3

# --- 核心任务函数 ---

# [1/4] 系统初始化
system_init() {
    echo -e "${YELLOW}[1/4] Installing/Updating essential packages...${NC}"
    apt-get -o DPkg::Lock::Timeout=60 update -qq
    echo -e "${BLUE}Ensuring packages are installed...${NC}"
    apt-get -o DPkg::Lock::Timeout=60 install -y --no-install-recommends sudo ufw openssh-server
}

# [2/4] 用户配置 (幂等: 创建或更新)
configure_user() {
    echo -e "${YELLOW}[2/4] Configuring administrative user '$NEW_USER'...${NC}"

    if id "$NEW_USER" &>/dev/null; then
        echo -e "${BLUE}User $NEW_USER already exists. Updating configuration...${NC}"
    else
        echo -e "${BLUE}Creating user $NEW_USER...${NC}"
        # 兼容 Debian 11 (--gecos) 与 Debian 12/13+ (--comment)
        if grep -q -- '--comment' < <(adduser --help 2>&1); then
            adduser --disabled-password --comment "" "$NEW_USER"
        else
            adduser --disabled-password --gecos "" "$NEW_USER"
        fi
    fi

    echo -e "${BLUE}Updating password for $NEW_USER...${NC}"
    printf '%s:%s\n' "$NEW_USER" "$NEW_USER_PASSWORD" | chpasswd

    if ! id -nG "$NEW_USER" | grep -qw 'sudo'; then
        echo -e "${BLUE}Adding $NEW_USER to sudo group...${NC}"
        usermod -aG sudo "$NEW_USER"
    else
        echo -e "${BLUE}User $NEW_USER is already in sudo group.${NC}"
    fi
}

# [3/4] SSH 配置与密钥 (必须在重置防火墙之前完成，防止失联)
configure_ssh() {
    echo -e "${YELLOW}[3/4] Hardening SSH and configuring keys...${NC}"

    # 使用 ssh-keygen 验证公钥真实有效，避免写入坏公钥后关闭密码登录导致锁死
    local tmp_key_file
    tmp_key_file=$(mktemp)
    printf '%s\n' "$SSH_PUBLIC_KEY" > "$tmp_key_file"
    if ! ssh-keygen -l -f "$tmp_key_file" &>/dev/null; then
        rm -f "$tmp_key_file"
        echo -e "${RED}Error: SSH public key failed ssh-keygen validation. Aborting before changing SSH config.${NC}"
        exit 1
    fi
    rm -f "$tmp_key_file"

    local user_home
    user_home=$(getent passwd "$NEW_USER" | cut -d: -f6)
    if [[ -z "$user_home" || ! -d "$user_home" ]]; then
        echo -e "${RED}Error: Home directory for '$NEW_USER' not found.${NC}"
        exit 1
    fi

    local user_ssh_dir="$user_home/.ssh"
    local auth_keys_file="$user_ssh_dir/authorized_keys"
    local ssh_config_file="/etc/ssh/sshd_config"
    local ssh_backup=""
    local timestamp
    timestamp=$(date +%Y%m%d_%H%M%S)

    # --- 配置公钥 ---
    mkdir -p "$user_ssh_dir"
    if [[ -f "$auth_keys_file" ]]; then
        echo -e "${BLUE}Backing up existing authorized_keys...${NC}"
        cp -p "$auth_keys_file" "${auth_keys_file}.bak.${timestamp}"
    fi

    echo -e "${BLUE}Overwriting authorized_keys with provided key...${NC}"
    printf '%s\n' "$SSH_PUBLIC_KEY" > "$auth_keys_file"
    chmod 700 "$user_ssh_dir"
    chmod 600 "$auth_keys_file"
    chown -R "$NEW_USER:$NEW_USER" "$user_ssh_dir"

    # 确保主机密钥存在 (部分极简容器模板可能缺失)
    ssh-keygen -A

    # --- 写入 sshd_config ---
    if [[ -f "$ssh_config_file" ]]; then
        ssh_backup="${ssh_config_file}.bak.${timestamp}"
        echo -e "${BLUE}Backing up sshd_config to $ssh_backup...${NC}"
        cp -p "$ssh_config_file" "$ssh_backup"
    fi

    echo -e "${BLUE}Writing hardened sshd_config...${NC}"
    cat > "$ssh_config_file" << EOF
# Hardened SSH Configuration (Applied: $timestamp)
# 说明: 加密算法交由 OpenSSH 现代默认策略自动管理，以保留抗量子混合算法等新特性。
# 说明: 未设置 AcceptEnv，防止本地桌面区域设置 (如 zh_CN.UTF-8) 穿透导致服务端报错。

# Port
Port ${SSH_PORT}

# Authentication
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
AuthenticationMethods publickey
UsePAM yes

# Access Control
AllowUsers ${NEW_USER}

# Security Settings
LoginGraceTime 30
MaxAuthTries 3
MaxSessions 5
StrictModes yes

# Logging
LogLevel VERBOSE
SyslogFacility AUTH

# Disable unwanted features
X11Forwarding no
PrintMotd no

# File Transfer
Subsystem sftp internal-sftp

# Include Modular Configs
# 必须放在末尾: OpenSSH 对单值指令采用 First-match-wins，放末尾可防止 50-cloud-init.conf 覆盖上方策略。
Include /etc/ssh/sshd_config.d/*.conf
EOF

    # --- 语法与最终生效配置校验 ---
    echo -e "${BLUE}Verifying sshd_config syntax...${NC}"
    if ! /usr/sbin/sshd -t -f "$ssh_config_file"; then
        echo -e "${RED}CRITICAL ERROR: sshd_config syntax check failed!${NC}"
        if [[ -n "$ssh_backup" && -f "$ssh_backup" ]]; then
            cp -p "$ssh_backup" "$ssh_config_file"
            echo -e "${YELLOW}Restored backup sshd_config.${NC}"
        fi
        exit 1
    fi

    # 检查 drop-in 文件是否通过累加指令偷偷注入 Port 22 等异常配置
    local effective_cfg
    effective_cfg=$(/usr/sbin/sshd -T -f "$ssh_config_file")
    if [[ "$SSH_PORT" != "22" ]] && grep -qx 'port 22' <<< "$effective_cfg"; then
        echo -e "${YELLOW}Warning: Port 22 is still active via a file in /etc/ssh/sshd_config.d/. Check drop-in configs if unexpected.${NC}"
    fi
    if ! grep -qx 'passwordauthentication no' <<< "$effective_cfg"; then
        echo -e "${RED}CRITICAL ERROR: PasswordAuthentication is NOT disabled in effective config!${NC}"
        exit 1
    fi

    # 禁用可能干扰端口变更的 ssh.socket，确保使用 ssh.service
    if systemctl is-enabled --quiet ssh.socket 2>/dev/null || systemctl is-active --quiet ssh.socket 2>/dev/null; then
        echo -e "${BLUE}Disabling ssh.socket so sshd listens on configured Port...${NC}"
        systemctl disable --now ssh.socket
    fi

    echo -e "${GREEN}Syntax check passed. Restarting SSH service...${NC}"
    systemctl enable ssh.service
    systemctl restart ssh.service

    if ! systemctl is-active --quiet ssh.service; then
        echo -e "${RED}Error: ssh.service failed to stay active after restart.${NC}"
        exit 1
    fi
}

# [4/4] 防火墙配置 (幂等: 重置并重新应用)
configure_firewall_ufw() {
    echo -e "${YELLOW}[4/4] Configuring UFW firewall (Idempotent Reset)...${NC}"

    # 停用可能与 UFW 冲突的防火墙服务
    for svc in nftables netfilter-persistent firewalld; do
        if systemctl is-active --quiet "$svc" 2>/dev/null || systemctl is-enabled --quiet "$svc" 2>/dev/null; then
            echo -e "${BLUE}Stopping and disabling conflicting service: $svc...${NC}"
            systemctl disable --now "$svc" || true
        fi
    done

    # 若宿主机内核禁用了 IPv6，同步关闭 UFW 的 IPv6 规则以防 enable 报错
    if [[ ! -d /proc/sys/net/ipv6 ]] && [[ -f /etc/default/ufw ]]; then
        echo -e "${BLUE}IPv6 disabled in kernel; setting IPV6=no in /etc/default/ufw...${NC}"
        sed -i 's/^IPV6=yes/IPV6=no/' /etc/default/ufw
    fi

    echo -e "${BLUE}Resetting UFW to default state...${NC}"
    ufw --force reset

    echo -e "${BLUE}Setting deny incoming / allow outgoing...${NC}"
    ufw default deny incoming
    ufw default allow outgoing

    echo -e "${BLUE}Allowing SSH port $SSH_PORT...${NC}"
    ufw allow "${SSH_PORT}/tcp" comment "SSH"

    echo -e "${BLUE}Enabling UFW...${NC}"
    ufw --force enable
    systemctl enable ufw

    echo -e "${GREEN}UFW rules refreshed.${NC}"
}

# --- 主流程 ---
main() {
    echo -e "\n${GREEN}=== Starting Idempotent Security Setup ===${NC}"

    system_init
    configure_user
    configure_ssh
    configure_firewall_ufw

    echo -e "\n${GREEN}--- Setup Complete! ---${NC}\n"
    echo -e "${YELLOW}IMPORTANT: Keep this current SSH session open until you verify the new connection!${NC}"
    echo -e "New Login Command:"
    echo -e "${BLUE}ssh -p $SSH_PORT -i /path/to/private_key $NEW_USER@<server_ip>${NC}\n"
}

main

exit 0
