#!/usr/bin/env bash
# Downloads YARA 4.5.2 for Windows (BSD-3-Clause) into installer/yara/ and checks its SHA-256.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)/yara"
URL="https://github.com/VirusTotal/yara/releases/download/v4.5.2/yara-v4.5.2-2326-win64.zip"
SHA="9f934cc4c5de653324a5714736077f57667a06009bee7984d960634ae0662dc6"
mkdir -p "$DIR"; TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
curl -fsSL "$URL" -o "$TMP/yara.zip"
echo "$SHA  $TMP/yara.zip" | sha256sum -c -
unzip -o -q "$TMP/yara.zip" yara64.exe -d "$DIR"
curl -fsSL https://raw.githubusercontent.com/VirusTotal/yara/v4.5.2/COPYING -o "$DIR/LICENSE"
echo "[+] YARA ready in $DIR"
