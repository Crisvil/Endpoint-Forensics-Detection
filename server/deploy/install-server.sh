#!/usr/bin/env bash
# Installs the EFD Admin Console on Linux as the systemd service efd-server.
#   sudo ./install-server.sh [--port 8443]
#   sudo ./install-server.sh --uninstall      (keeps /var/lib/efd-server)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ $EUID -eq 0 ]] || { echo "Run with sudo." >&2; exit 1; }
PORT=8443
if [[ "${1:-}" == --uninstall ]]; then
    systemctl disable --now efd-server 2>/dev/null || true
    rm -rf /opt/efd-server /etc/systemd/system/efd-server.service
    systemctl daemon-reload
    echo "[+] EFD Admin Console removed. Data kept in /var/lib/efd-server."
    exit 0
fi
[[ "${1:-}" == --port ]] && PORT="$2"
id efd >/dev/null 2>&1 || useradd --system --home /var/lib/efd-server --shell /usr/sbin/nologin efd
install -d -m 0750 -o efd -g efd /var/lib/efd-server
rm -rf /opt/efd-server && mkdir -p /opt/efd-server
cp -r "$HERE/server/." /opt/efd-server/
chmod +x /opt/efd-server/EFD.Server
# Linux agent files for the personal install packages (Endpoint installer page > Personal install package).
if [[ -f "$HERE/agent/EFD_Agent" && -d "$HERE/efd-linux" ]]; then
    L=/opt/efd-server/installer/linux
    mkdir -p "$L/agent"
    cp "$HERE/agent/EFD_Agent" "$L/agent/" && chmod 0755 "$L/agent/EFD_Agent"
    cp "$HERE/install-agent.sh" "$HERE/efd-agent.service" "$L/"
    cp -r "$HERE/efd-linux" "$L/"
fi
sed "s/EFD_PORT=8443/EFD_PORT=$PORT/" "$HERE/efd-server.service" > /etc/systemd/system/efd-server.service
systemctl daemon-reload
systemctl enable --now efd-server
if command -v ufw >/dev/null && ufw status | grep -q active; then ufw allow "$PORT/tcp" || true; fi
sleep 3
echo "[+] EFD Admin Console running on https://$(hostname):$PORT"
journalctl -u efd-server --no-pager -n 20 | grep -i fingerprint || true
echo "    Open https://localhost:$PORT on this machine to create the first administrator."
