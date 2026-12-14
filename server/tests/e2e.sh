#!/usr/bin/env bash
# End-to-end test: Admin Console + Agent on one Linux machine.
# Starts the console, creates an admin, enrolls an agent with a pinned fingerprint,
# queues a confirmed darkweb scan and waits for the report. Needs the .NET 8 SDK and root (efd.sh).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
T="$(mktemp -d)"; PORT="${PORT:-9543}"; URL="https://localhost:$PORT"
cleanup() { kill "${SRV:-0}" "${AG:-0}" 2>/dev/null || true; rm -rf "$T"; }
trap cleanup EXIT
dotnet build "$ROOT/server/EFD.Server.csproj" -c Release -v q -nologo >/dev/null
dotnet build "$ROOT/agent/EFD.Agent.csproj" -c Release -v q -nologo >/dev/null
EFD_DATA="$T/srv" EFD_PORT=$PORT dotnet "$ROOT/server/bin/Release/net8.0/EFD.Server.dll" >"$T/srv.log" 2>&1 & SRV=$!
for _ in $(seq 30); do curl -sk --noproxy localhost "$URL/api/auth/state" >/dev/null && break; sleep 1; done
C=(curl -sk --noproxy localhost -c "$T/cj" -b "$T/cj" -H 'Content-Type: application/json')
json() { python3 -c "import json,sys;print(json.load(sys.stdin)$1)"; }

FP=$("${C[@]}" "$URL/api/auth/state" | json '["fingerprint"]')
CSRF=$("${C[@]}" -X POST -d '{"username":"ci-admin","password":"ci-password-123456"}' "$URL/api/auth/setup" | json '["csrf"]')
CODE=$("${C[@]}" -X POST -H "X-EFD-CSRF: $CSRF" -d '{"label":"ci","uses":1}' "$URL/api/enroll" | json '["code"]')
test "$("${C[@]}" -o /dev/null -w '%{http_code}' -X POST -d '{"label":"x"}' "$URL/api/enroll")" = 403 || { echo "CSRF check failed"; exit 1; }

A=(dotnet "$ROOT/agent/bin/Release/net8.0/EFD_Agent.dll")
export EFD_AGENT_DATA="$T/agent" EFD_SCRIPTS="$ROOT"
if "${A[@]}" enroll --server "$URL" --code "$CODE" --fingerprint "00${FP:2}"; then echo "pinning check failed"; exit 1; fi
"${A[@]}" enroll --server "$URL" --code "$CODE" --fingerprint "$FP"
"${A[@]}" run >"$T/agent.log" 2>&1 & AG=$!
sleep 3
AID=$("${C[@]}" "$URL/api/agents" | json '[0]["id"]')
HOST=$("${C[@]}" "$URL/api/agents" | json '[0]["hostname"]')
test "$("${C[@]}" -o /dev/null -w '%{http_code}' -X POST -H "X-EFD-CSRF: $CSRF" -d '{"kind":"darkweb","confirm":"nope"}' "$URL/api/agents/$AID/jobs")" = 422
"${C[@]}" -X POST -H "X-EFD-CSRF: $CSRF" -d "{\"kind\":\"darkweb\",\"confirm\":\"$HOST\"}" "$URL/api/agents/$AID/jobs" >/dev/null
for _ in $(seq 60); do
  S=$("${C[@]}" "$URL/api/jobs" | json '[0]["status"]')
  [[ $S == "done" || $S == "failed" ]] && break; sleep 5
done
"${C[@]}" "$URL/api/jobs" | json '[0]'
test "$S" = "done"
R=$("${C[@]}" "$URL/api/jobs" | json '[0]["report_id"]')
"${C[@]}" "$URL/api/reports/$R" | json '["report"]["verdict"]'
"${C[@]}" -X POST -H "X-EFD-CSRF: $CSRF" -d "{\"confirm\":\"$HOST\"}" "$URL/api/agents/$AID/revoke" >/dev/null
"${A[@]}" status | grep -q 'answered 401'
echo "[+] Admin Console end-to-end test passed"
