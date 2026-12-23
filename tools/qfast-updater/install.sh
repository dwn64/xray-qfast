#!/usr/bin/env bash
set -euo pipefail

# Installs the xray-qfast Linux server auto-updater script and systemd timer.
# Pulls releases directly from public GitHub Releases (dwn64/xray-qfast) — no token required.
#
# Usage (as root):
#   SERVICE_NAME=xray-qfast.service \
#   TARGET_BIN=/usr/local/bin/xray-qfast \
#   CONFIG_FILE=/etc/xray-qfast/server.json \
#   bash tools/qfast-updater/install.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

: "${SERVICE_NAME:?Set SERVICE_NAME (e.g. xray-qfast.service)}"
: "${TARGET_BIN:?Set TARGET_BIN (e.g. /usr/local/bin/xray-qfast)}"
: "${CONFIG_FILE:?Set CONFIG_FILE (e.g. /etc/xray-qfast/server.json)}"

GITHUB_REPO="${GITHUB_REPO:-dwn64/xray-qfast}"
GH_TOKEN="${GH_TOKEN:-}"
ASSET_NAME="${ASSET_NAME:-}"
CHECK_INTERVAL="${CHECK_INTERVAL:-30min}"
SUB_TXT="${SUB_TXT:-}"
SUB_B64="${SUB_B64:-}"

install -d -m 0700 /etc/xray-qfast /var/lib/xray-qfast
install -m 0755 "${SCRIPT_DIR}/xray-qfast-updater.sh" /usr/local/bin/xray-qfast-updater

umask 077
cat >/etc/xray-qfast/updater.env <<EOF
GITHUB_REPO="${GITHUB_REPO}"
GH_TOKEN="${GH_TOKEN}"
ASSET_NAME="${ASSET_NAME}"
SERVICE_NAME="${SERVICE_NAME}"
TARGET_BIN="${TARGET_BIN}"
CONFIG_FILE="${CONFIG_FILE}"
SUB_TXT="${SUB_TXT}"
SUB_B64="${SUB_B64}"
HEALTH_WAIT_SEC="5"
EOF
chmod 0600 /etc/xray-qfast/updater.env

cat >/etc/systemd/system/xray-qfast-updater.service <<'EOF'
[Unit]
Description=xray-qfast GitHub Releases Auto-Updater
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/xray-qfast-updater --env /etc/xray-qfast/updater.env
Nice=10
IOSchedulingClass=idle
EOF

cat >/etc/systemd/system/xray-qfast-updater.timer <<EOF
[Unit]
Description=Periodically check and upgrade xray-qfast Xray server

[Timer]
OnBootSec=2min
OnUnitActiveSec=${CHECK_INTERVAL}
RandomizedDelaySec=60s
Persistent=true

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl enable --now xray-qfast-updater.timer
systemctl status xray-qfast-updater.timer --no-pager || true
