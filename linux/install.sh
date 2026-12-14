#!/usr/bin/env bash
# EFD - Endpoint Forensics & Detection (Linux) installer.
# Installs EFD to /opt/efd, links `efd` into /usr/local/bin, and (optionally)
# installs the scanning engines: YARA and ClamAV with fresh signatures.
#   sudo ./install.sh             # EFD + yara + clamav (Debian/Ubuntu/CSI Linux, Fedora, Arch)
#   sudo ./install.sh --no-deps   # EFD only
#   sudo ./install.sh --uninstall
set -euo pipefail
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST=/opt/efd
[[ $EUID -eq 0 ]] || { echo "Run with sudo." >&2; exit 1; }

if [[ "${1:-}" == --uninstall ]]; then
    rm -rf "$DEST" /usr/local/bin/efd
    echo "[+] EFD removed (scanning engines were left installed)."
    exit 0
fi

if [[ "${1:-}" != --no-deps ]]; then
    echo "[*] Installing YARA and ClamAV..."
    if command -v apt-get >/dev/null; then
        apt-get update -q && apt-get install -y -q yara clamav clamav-freshclam
    elif command -v dnf >/dev/null; then
        dnf install -y yara clamav clamav-update
    elif command -v pacman >/dev/null; then
        pacman -Sy --noconfirm yara clamav
    else
        echo "[!] Unknown package manager: install yara and clamav yourself." >&2
    fi
    if command -v freshclam >/dev/null; then
        echo "[*] Updating ClamAV signatures..."
        systemctl stop clamav-freshclam 2>/dev/null || true
        freshclam || echo "[!] freshclam failed; run it again later." >&2
        systemctl start clamav-freshclam 2>/dev/null || true
    fi
fi

echo "[*] Installing EFD to $DEST"
mkdir -p "$DEST"
cp -r "$SRC/linux" "$SRC/rules" "$SRC/iocs" "$DEST/"
[[ -d "$SRC/assets" ]] && cp -r "$SRC/assets" "$DEST/"
chmod +x "$DEST/linux/efd.sh"
ln -sf "$DEST/linux/efd.sh" /usr/local/bin/efd
echo "[+] Installed. Run: sudo efd --help   (evidence goes to $DEST/linux/IR_Collection unless you pass -o)"
