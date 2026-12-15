#!/usr/bin/env bash
# Builds everything for a release:
#   EFD_Setup.exe          full endpoint package (Dashboard, scripts, EFD_Tool, YARA, Linux edition, Agent)
#   EFD_Server_Setup.exe   EFD Admin Console for Windows
#   EFD_Server_linux.tar.gz  Admin Console + Agent for Linux
# Needs the .NET 8 SDK and NSIS (makensis). Works on Linux and on Windows (Git Bash).
# YARA: put yara64.exe and its LICENSE in installer/yara/ (or set YARA_DIR) before building.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$ROOT/installer/out}"
STAGE="$OUT/stage"
SSTAGE="$OUT/stage-server"
YARA_DIR="${YARA_DIR:-$ROOT/installer/yara}"
VERSION="$(grep -oP '(?<=<Version>)[^<]+' "$ROOT/dashboard/EFDDashboard.csproj")"
SVERSION="$(grep -oP '(?<=<Version>)[^<]+' "$ROOT/server/EFD.Server.csproj")"
export DOTNET_CLI_TELEMETRY_OPTOUT=1
[[ -f "$YARA_DIR/yara64.exe" && -f "$YARA_DIR/LICENSE" ]] || { echo "yara64.exe and LICENSE are missing from $YARA_DIR" >&2; exit 1; }
rm -rf "$STAGE" "$SSTAGE"; mkdir -p "$STAGE/scripts" "$STAGE/assets" "$STAGE/yara" "$STAGE/agent" "$SSTAGE"

PUB=(-c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableWindowsTargeting=true)
LPUB=(-c Release -r linux-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true)
dotnet publish "$ROOT/dashboard/EFDDashboard.csproj" "${PUB[@]}" -p:EnableCompressionInSingleFile=true -o "$OUT/dashboard"
dotnet publish "$ROOT/tray/EFD.Tray.csproj" "${PUB[@]}" -p:EnableCompressionInSingleFile=true -o "$OUT/tray"
dotnet publish "$ROOT/IRTriageLauncher.csproj" "${PUB[@]}" -o "$OUT/launcher"
dotnet publish "$ROOT/agent/EFD.Agent.csproj" "${PUB[@]}" -p:EnableCompressionInSingleFile=true -o "$OUT/agent-win"
dotnet publish "$ROOT/agent/EFD.Agent.csproj" "${LPUB[@]}" -p:EnableCompressionInSingleFile=true -o "$OUT/agent-linux"
dotnet publish "$ROOT/server/EFD.Server.csproj" "${PUB[@]}" -p:EnableCompressionInSingleFile=true -o "$OUT/server-win"
dotnet publish "$ROOT/server/EFD.Server.csproj" "${LPUB[@]}" -p:EnableCompressionInSingleFile=true -o "$OUT/server-linux"

# ---- endpoint package
cp "$OUT/dashboard/EFD Dashboard.exe" "$OUT/tray/EFD_Tray.exe" "$OUT/launcher/EFD_Tool.exe" "$STAGE/"
cp "$OUT/agent-win/EFD_Agent.exe" "$STAGE/agent/"
cp "$ROOT"/*.ps1 "$STAGE/scripts/"
cp -r "$ROOT/rules" "$ROOT/iocs" "$STAGE/scripts/"
mkdir -p "$STAGE/scripts/Tools"
cat > "$STAGE/scripts/Tools/README.txt" <<'T'
Tools used by EFD. Setup installs yara64.exe and downloads the Sysinternals tools when you pick them.
  yara64.exe       https://github.com/VirusTotal/yara/releases (BSD license, see YARA-LICENSE.txt)
  autorunsc64.exe  https://learn.microsoft.com/sysinternals/downloads/autoruns
  procdump64.exe   https://learn.microsoft.com/sysinternals/downloads/procdump
T
cp "$YARA_DIR/yara64.exe" "$YARA_DIR/LICENSE" "$STAGE/yara/"
mkdir -p "$STAGE/linux-edition"
cp -r "$ROOT/linux" "$ROOT/rules" "$ROOT/iocs" "$STAGE/linux-edition/"
mkdir -p "$STAGE/linux-edition/assets" && cp "$ROOT/assets/efd-icon-256.png" "$STAGE/linux-edition/assets/"
cp "$ROOT/assets/efd.ico" "$ROOT/assets/efd-icon-256.png" "$ROOT/assets/efd-logo-owner-dark.png" "$STAGE/assets/"
cp "$ROOT/README.md" "$ROOT/WALKTHROUGH.md" "$STAGE/"
cp "$ROOT/installer/art/welcome.bmp" "$ROOT/installer/art/header.bmp" "$STAGE/"
makensis -V2 -DSTAGE="$STAGE" -DVERSION="$VERSION" -DOUTFILE="$OUT/EFD_Setup.exe" "$ROOT/installer/efd_setup.nsi"

# ---- Admin Console for Windows
mkdir -p "$SSTAGE/app"
cp -r "$OUT/server-win/." "$SSTAGE/app/"
rm -f "$SSTAGE"/app/*.pdb
cp "$ROOT/assets/efd.ico" "$ROOT/server/README-Server.md" "$SSTAGE/"
cp "$ROOT/installer/art/welcome.bmp" "$ROOT/installer/art/header.bmp" "$SSTAGE/"
# The console serves the endpoint installer to signed-in admins (page "Endpoint installer").
mkdir -p "$SSTAGE/app/installer" && cp "$OUT/EFD_Setup.exe" "$SSTAGE/app/installer/"
# Linux agent files for the personal install packages (Endpoint installer > Personal install package).
LA="$SSTAGE/app/installer/linux"; mkdir -p "$LA/agent" "$LA/efd-linux/assets"
cp "$OUT/agent-linux/EFD_Agent" "$LA/agent/"
cp "$ROOT/agent/deploy/install-agent.sh" "$ROOT/agent/deploy/efd-agent.service" "$LA/"
cp -r "$ROOT/linux" "$ROOT/rules" "$ROOT/iocs" "$LA/efd-linux/" && cp "$ROOT/assets/efd-icon-256.png" "$LA/efd-linux/assets/"
makensis -V2 -DSTAGE="$SSTAGE" -DVERSION="$SVERSION" -DOUTFILE="$OUT/EFD_Server_Setup.exe" "$ROOT/installer/efd_server_setup.nsi"

# ---- Admin Console + Agent for Linux
L="$OUT/EFD_Server_linux"
rm -rf "$L"; mkdir -p "$L/server" "$L/agent"
cp -r "$OUT/server-linux/." "$L/server/"; rm -f "$L"/server/*.pdb "$L"/server/*.dbg
cp "$OUT/agent-linux/EFD_Agent" "$L/agent/"
mkdir -p "$L/server/installer" && cp "$OUT/EFD_Setup.exe" "$L/server/installer/"
cp "$ROOT/server/deploy/"* "$ROOT/agent/deploy/"* "$ROOT/server/README-Server.md" "$L/"
# EFD for Linux (efd.sh scanner, YARA rules, IOCs) so the agent can run scans: sudo ./efd-linux/linux/install.sh
mkdir -p "$L/efd-linux/assets" && cp -r "$ROOT/linux" "$ROOT/rules" "$ROOT/iocs" "$L/efd-linux/" && cp "$ROOT/assets/efd-icon-256.png" "$L/efd-linux/assets/"
cp "$ROOT/docs/EFD_Installation_Guide.md" "$L/INSTALL.md"
tar -czf "$OUT/EFD_Server_linux.tar.gz" -C "$OUT" EFD_Server_linux

( cd "$OUT" && sha256sum EFD_Setup.exe EFD_Server_Setup.exe EFD_Server_linux.tar.gz | tee SHA256SUMS.txt )
