#!/usr/bin/env bash
set -euo pipefail

# --- Configuration ---
REPO_URL="https://github.com/user/mem.git"
SERVICE_NAME="memserver"
SERVICE_USER="memserver"
INSTALL_DIR="/var/lib/${SERVICE_NAME}"
BUILD_DIR="/tmp/${SERVICE_NAME}-build"
BIN_PATH="${INSTALL_DIR}/${SERVICE_NAME}"

# Ensure steamos-readonly is ALWAYS re-enabled, even if the script fails midway
cleanup() {
    echo "[*] Re-enabling SteamOS read-only filesystem..."
    sudo steamos-readonly enable || true
    rm -rf "${BUILD_DIR}"
}
trap cleanup EXIT

# 1. Install scanmem, git, and go via pacman
echo "[*] Unlocking SteamOS filesystem and installing dependencies..."
sudo steamos-readonly disable
sudo pacman-key --init
sudo pacman-key --populate archlinux holo
sudo pacman -Sy --noconfirm --needed scanmem git go
sudo steamos-readonly enable

# 2. Create dedicated system user (idempotent)
if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
    echo "[*] Creating system user '${SERVICE_USER}'..."
    sudo useradd --system --no-create-home --shell /usr/bin/nologin "${SERVICE_USER}"
else
    echo "[*] User '${SERVICE_USER}' already exists."
fi

# 3. Grant passwordless sudo strictly for scanmem (idempotent)
echo "[*] Configuring sudoers for scanmem..."
SUDOERS_FILE="/etc/sudoers.d/${SERVICE_NAME}-scanmem"
echo "${SERVICE_USER} ALL=(ALL) NOPASSWD: /usr/bin/scanmem" | sudo tee "${SUDOERS_FILE}" >/dev/null
sudo chmod 0440 "${SUDOERS_FILE}"
sudo visudo -cf "${SUDOERS_FILE}"

# 4. Freshly clone and compile the Go server
echo "[*] Downloading repository from ${REPO_URL}..."
rm -rf "${BUILD_DIR}"
git clone --depth 1 "${REPO_URL}" "${BUILD_DIR}"

echo "[*] Compiling Go binary..."
cd "${BUILD_DIR}"
go build -o "${BUILD_DIR}/${SERVICE_NAME}" .

# 5. Stop existing service (avoids "Text file busy" when replacing the binary)
if systemctl is-active --quiet "${SERVICE_NAME}.service"; then
    echo "[*] Stopping running ${SERVICE_NAME} service..."
    sudo systemctl stop "${SERVICE_NAME}.service"
fi

# 6. Install binary and set directory ownership
echo "[*] Installing binary to ${BIN_PATH}..."
sudo mkdir -p "${INSTALL_DIR}"
sudo mv "${BUILD_DIR}/${SERVICE_NAME}" "${BIN_PATH}"
sudo chown -R "${SERVICE_USER}:${SERVICE_USER}" "${INSTALL_DIR}"
sudo chmod 0750 "${BIN_PATH}"

# 7. Create/update systemd service file
echo "[*] Writing systemd service..."
sudo tee "/etc/systemd/system/${SERVICE_NAME}.service" >/dev/null <<EOF
[Unit]
Description=Steam Deck Memory Scanner Go Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_USER}
WorkingDirectory=${INSTALL_DIR}
ExecStart=${BIN_PATH}
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

# 8. Reload systemd and start the service
echo "[*] Enabling and starting ${SERVICE_NAME}..."
sudo systemctl daemon-reload
sudo systemctl enable "${SERVICE_NAME}.service"
sudo systemctl restart "${SERVICE_NAME}.service"

echo "[*] Done. Service status:"
sudo systemctl status "${SERVICE_NAME}.service" --no-pager