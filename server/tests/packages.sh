#!/usr/bin/env bash
# Personal install packages (round 16): an Admin builds a Windows and a Linux package for one user with their
# password; the Linux package's one-use code enrolls an agent, which gets the user's name and a device type.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
T="$(mktemp -d)"; PORT="${PORT:-9547}"; URL="https://localhost:$PORT"
cleanup() { kill "${SRV:-0}" "${AG:-0}" 2>/dev/null || true; rm -rf "$T"; }
trap cleanup EXIT
dotnet build "$ROOT/server/EFD.Server.csproj" -c Release -v q -nologo >/dev/null
dotnet build "$ROOT/agent/EFD.Agent.csproj" -c Release -v q -nologo >/dev/null
BIN="$ROOT/server/bin/Release/net8.0"
# Stand-ins for the bundled installers (the release build copies the real ones).
mkdir -p "$BIN/installer/linux/agent" "$BIN/installer/linux/efd-linux"
created_setup=0; [[ -f "$BIN/installer/EFD_Setup.exe" ]] || { head -c 300000 /dev/urandom > "$BIN/installer/EFD_Setup.exe"; created_setup=1; }
printf '#!/bin/sh\necho agent\n' > "$BIN/installer/linux/agent/EFD_Agent"
cp "$ROOT/agent/deploy/install-agent.sh" "$ROOT/agent/deploy/efd-agent.service" "$BIN/installer/linux/"
cp -r "$ROOT/linux" "$ROOT/rules" "$ROOT/iocs" "$BIN/installer/linux/efd-linux/"
trap 'cleanup; rm -rf "$BIN/installer/linux"; [[ $created_setup == 1 ]] && rm -f "$BIN/installer/EFD_Setup.exe"; true' EXIT

EFD_DATA="$T/srv" EFD_PORT=$PORT dotnet "$BIN/EFD.Server.dll" >"$T/srv.log" 2>&1 & SRV=$!
for _ in $(seq 30); do curl -sk --noproxy localhost "$URL/api/auth/state" >/dev/null && break; sleep 1; done
C=(curl -sk --noproxy localhost -c "$T/cj" -b "$T/cj" -H 'Content-Type: application/json')
json() { python3 -c "import json,sys;print(json.load(sys.stdin)$1)"; }
FP=$("${C[@]}" "$URL/api/auth/state" | json '["fingerprint"]')
CSRF=$("${C[@]}" -X POST -d '{"username":"ci-admin","password":"ci-password-123456"}' "$URL/api/auth/setup" | json '["csrf"]')
P=(-X POST -H "X-EFD-CSRF: $CSRF")

"${C[@]}" "$URL/api/installer/package" | json '' | grep -q "'linux': True" || { echo "linux not available"; exit 1; }
code=$("${C[@]}" -o /dev/null -w '%{http_code}' "${P[@]}" -d '{"user":"Maria","os":"windows","serverUrl":"'"$URL"'","myPassword":"wrong"}' "$URL/api/installer/package")
test "$code" = 403 || { echo "wrong password accepted ($code)"; exit 1; }
code=$("${C[@]}" -o /dev/null -w '%{http_code}' "${P[@]}" -d '{"user":"Maria","os":"windows","serverUrl":"http://x","myPassword":"ci-password-123456"}' "$URL/api/installer/package")
test "$code" = 400 || { echo "http URL accepted"; exit 1; }

W=$("${C[@]}" "${P[@]}" -d '{"user":"Maria Santos","os":"windows","serverUrl":"'"$URL"'","hours":24,"myPassword":"ci-password-123456"}' "$URL/api/installer/package")
echo "$W"
DL=$(echo "$W" | json '["download"]'); SHA=$(echo "$W" | json '["sha256"]')
"${C[@]}" -o "$T/w.zip" "$URL$DL"
echo "$SHA  $T/w.zip" | sha256sum -c -
unzip -l "$T/w.zip" | grep -q "Install EFD.cmd"
unzip -p "$T/w.zip" "Install EFD.cmd" | grep -q "/AGENT /SERVER=\"$URL\" /CODE=\""
unzip -p "$T/w.zip" "README.txt" | grep -q "Maria Santos"

L=$("${C[@]}" "${P[@]}" -d '{"user":"dev-box","os":"linux","serverUrl":"'"$URL"'","myPassword":"ci-password-123456"}' "$URL/api/installer/package")
echo "$L"
"${C[@]}" -o "$T/l.tgz" "$URL$(echo "$L" | json '["download"]')"
tar -tvzf "$T/l.tgz" | grep -E "EFD_dev-box_Linux/install.sh|agent/EFD_Agent|efd-linux/linux/efd.sh" | grep -c rwx | grep -q 3 || { tar -tvzf "$T/l.tgz" | head; echo "modes wrong"; exit 1; }
mkdir "$T/x" && tar -xzf "$T/l.tgz" -C "$T/x"
bash -n "$T/x/EFD_dev-box_Linux/install.sh"
LCODE=$(grep -o "\-\-code '[^']*'" "$T/x/EFD_dev-box_Linux/install.sh" | cut -d"'" -f2)

# The package code enrolls once; the endpoint is named after the user and reports a device type.
export EFD_AGENT_DATA="$T/agent" EFD_SCRIPTS="$ROOT"
A=(dotnet "$ROOT/agent/bin/Release/net8.0/EFD_Agent.dll")
"${A[@]}" enroll --server "$URL" --code "$LCODE" --fingerprint "$FP"
if EFD_AGENT_DATA="$T/agent2" "${A[@]}" enroll --server "$URL" --code "$LCODE" --fingerprint "$FP" 2>/dev/null; then echo "code reused"; exit 1; fi
"${A[@]}" run >"$T/agent.log" 2>&1 & AG=$!
for _ in $(seq 20); do DT=$("${C[@]}" "$URL/api/agents" | json '[0].get("device_type")'); [[ "$DT" != None ]] && break; sleep 2; done
"${C[@]}" "$URL/api/agents" | json '[0]["label"]' | grep -qx "dev-box" || { echo "label missing"; exit 1; }
echo "device_type: $DT"; test "$DT" != None
"${C[@]}" "$URL/api/audit" | grep -q "package-built" || "${C[@]}" "$URL/api/audit?limit=200" | grep -q "package-built"
echo "[+] Personal install package test passed"
