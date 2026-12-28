#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Please run this installer as root: sudo bash install.sh" >&2
  exit 1
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="/opt/docker-vps-bot"
ENV_FILE="/etc/default/bot"
SERVICE_FILE="/etc/systemd/system/bot.service"

if [[ ! -f "$SCRIPT_DIR/bot.py" ]]; then
  echo "bot.py must be in the same directory as install.sh." >&2
  exit 1
fi

echo "VPS Bot installer"
echo "================="
read -rsp "Enter your Discord bot token: " DISCORD_TOKEN
echo
if [[ ! "$DISCORD_TOKEN" =~ ^[A-Za-z0-9._-]+$ ]]; then
  echo "The bot token is empty or contains unsupported characters." >&2
  exit 1
fi

read -rp "Enter the administrator's Discord user ID: " ADMIN_ID
if [[ ! "$ADMIN_ID" =~ ^[0-9]+$ || ! "$ADMIN_ID" =~ [1-9] ]]; then
  echo "Enter a valid numeric Discord user ID." >&2
  exit 1
fi

read -rp "Enter the bot command prefix (default: !): " BOT_PREFIX
BOT_PREFIX="${BOT_PREFIX:-!}"
if [[ ! "$BOT_PREFIX" =~ ^[a-zA-Z0-9!?._-]{1,16}$ ]]; then
  echo "Use 1-16 letters, numbers, or these symbols: ! ? . _ -" >&2
  exit 1
fi

echo "[1/5] Installing system dependencies..."
apt-get update
apt-get install -y --no-install-recommends \
  ca-certificates curl lxcfs python3 python3-venv

if ! command -v docker >/dev/null 2>&1; then
  echo "Installing Docker..."
  curl -fsSL https://get.docker.com | sh
fi

echo "[2/5] Installing the bot..."
mkdir -p "$APP_DIR"
chmod 0750 "$APP_DIR"
if [[ "$SCRIPT_DIR" != "$APP_DIR" ]]; then
  install -m 0640 "$SCRIPT_DIR/bot.py" "$APP_DIR/bot.py"
fi
python3 -m venv "$APP_DIR/venv"
"$APP_DIR/venv/bin/python" -m pip install --upgrade pip discord.py

echo "[3/5] Starting Docker and LXCFS..."
systemctl enable --now docker.service lxcfs.service

echo "[4/5] Building the VPS image..."
cat > "$APP_DIR/Dockerfile.systemd" <<'DOCKERFILE'
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
ENV container=docker

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus openssh-server sudo curl ca-certificates iproute2 \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/*

RUN rm -f /lib/systemd/system/multi-user.target.wants/* \
          /etc/systemd/system/*.wants/* \
          /lib/systemd/system/local-fs.target.wants/* \
          /lib/systemd/system/sockets.target.wants/*udev* \
          /lib/systemd/system/sockets.target.wants/*initctl* \
          /sys/fs/cgroup/systemd 2>/dev/null || true

RUN mkdir -p /var/run/sshd \
 && sed -i 's/#PermitRootLogin prohibit-password/PermitRootLogin yes/' /etc/ssh/sshd_config

STOPSIGNAL SIGRTMIN+3
VOLUME [ "/sys/fs/cgroup" ]
CMD ["/sbin/init"]
DOCKERFILE
docker build -f "$APP_DIR/Dockerfile.systemd" -t ubuntu-systemd:24.04 "$APP_DIR"

echo "[5/5] Configuring and starting bot.service..."
umask 077
printf 'DISCORD_TOKEN=%s\nADMIN_ID=%s\nBOT_PREFIX=%s\n' \
  "$DISCORD_TOKEN" "$ADMIN_ID" "$BOT_PREFIX" > "$ENV_FILE"
chmod 0600 "$ENV_FILE"

cat > "$SERVICE_FILE" <<'SERVICE'
[Unit]
Description=VPS Bot
Wants=network-online.target
After=network-online.target docker.service lxcfs.service
Requires=docker.service

[Service]
Type=simple
User=root
WorkingDirectory=/opt/docker-vps-bot
EnvironmentFile=/etc/default/bot
Environment=PYTHONUNBUFFERED=1
UMask=0077
ExecStart=/opt/docker-vps-bot/venv/bin/python /opt/docker-vps-bot/bot.py
Restart=on-failure
RestartSec=5
TimeoutStopSec=30

[Install]
WantedBy=multi-user.target
SERVICE
chmod 0644 "$SERVICE_FILE"

if [[ -f /etc/systemd/system/docker-vps-bot.service ]]; then
  systemctl disable --now docker-vps-bot.service
  rm -f /etc/systemd/system/docker-vps-bot.service
fi

systemctl daemon-reload
systemctl enable --now bot.service

echo
echo "Installation complete."
systemctl --no-pager --full status bot.service | sed -n '1,12p'
echo
echo "Useful commands:"
echo "  journalctl -u bot.service -f   # Follow bot logs"
echo "  systemctl restart bot.service  # Restart the bot"
