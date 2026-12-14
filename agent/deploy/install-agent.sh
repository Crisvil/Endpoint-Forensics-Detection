#!/usr/bin/env bash
# Installs the EFD Agent on Linux (CSI Linux, Ubuntu, Debian...). EFD itself must be in /opt/efd
# (run linux/install.sh first).
#   sudo ./install-agent.sh --server https://console:8443 --code XXXXX-... --fingerprint AA:BB:...
#   sudo ./install-agent.sh --uninstall
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ $EUID -eq 0 ]] || { echo "Run with sudo." >&2; exit 1; }
if [[ "${1:-}" == --uninstall ]]; then
    systemctl disable --now efd-agent 2>/dev/null || true
    rm -rf /opt/efd-agent /etc/systemd/system/efd-agent.service /var/lib/efd-agent
    systemctl daemon-reload
    echo "[+] EFD Agent removed. Remove the endpoint in the Admin Console too."
    exit 0
fi
[[ -x /opt/efd/linux/efd.sh ]] || echo "[!] /opt/efd/linux/efd.sh not found: install EFD for Linux first (linux/install.sh)." >&2
rm -rf /opt/efd-agent && mkdir -p /opt/efd-agent
cp "$HERE/agent/EFD_Agent" /opt/efd-agent/ && chmod 0755 /opt/efd-agent/EFD_Agent
install -d -m 0700 /var/lib/efd-agent
cp "$HERE/efd-agent.service" /etc/systemd/system/efd-agent.service
if [[ $# -gt 0 ]]; then
    EFD_AGENT_DATA=/var/lib/efd-agent /opt/efd-agent/EFD_Agent enroll "$@"
fi
systemctl daemon-reload
systemctl enable --now efd-agent
echo "[+] EFD Agent installed. Status: sudo EFD_AGENT_DATA=/var/lib/efd-agent /opt/efd-agent/EFD_Agent status"
