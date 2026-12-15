#!/usr/bin/env bash
# =============================================================================
#  EFD - Endpoint Forensics & Detection (Linux)
#  Darkweb indicator detection and malware scanning for Linux endpoints.
#  Same report format as the Windows toolkit (Darkweb_*, Malware_*, EFD_Verdict.txt).
#
#  Read-only: nothing is killed, deleted, blocked or quarantined. ClamAV runs
#  in report-only mode. Run as root for full visibility (all processes,
#  sockets and home directories).
# =============================================================================
set -u
set -o pipefail

VERSION="3.6.0"
SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"

usage() {
cat <<'EOF'
Usage: sudo ./efd.sh [options]

Modules (default: both):
  --darkweb-only           Only darkweb indicators (Tor/I2P, .onion traces, IOCs)
  --scan-only              Only the malware scan

Options:
  -o, --output DIR         Output root (default: ./IR_Collection next to this script)
  -i, --ioc-file FILE      IOC CSV: Type,Value[,Description]  (sha256|ip|domain|path|filename)
  -r, --relay-list FILE    Tor relay IP list (any text; every IP address in it is used)
  -f, --fetch-relays       Download the running Tor relay list from onionoo.torproject.org
  -s, --scan-type TYPE     ClamAV scan: quick (default, high-risk folders + process images),
                           full (whole filesystem) or none
  -u, --update-sigs        Run freshclam before scanning
  -p, --scan-path DIR      Extra folder to examine (repeatable)
  -y, --yara-rules DIR     YARA rules folder (default: ../rules next to this script, or ./rules)
  -H, --hash-list FILE     Known-bad SHA-256 list (every 64-hex string is used)
  -V, --virustotal         VirusTotal hash lookups (key in EFD_VT_API_KEY). Hashes only, never files.
      --max-files N        Cap on files examined (default 20000)
      --recent-days N      Flag executables created within N days (default 7)
      --no-archive         Do not create the .tar.gz
  -h, --help               Show this help

Feature modules (same reports as the Windows Dashboard pages):
  efd timeline    [--days N]     Forensic Timeline (logons, sudo, accounts, packages, cron/systemd, new executables)
  efd assess                     Vulnerability Assessment, score 0-100 (updates, firewall, SSH, kernel, accounts, services)
  efd threats     [--sample N]   Threat Hunt (C2 beaconing, reverse shells, miners, ransomware, rootkits, AI keys)
  efd updates                    App Updates (pending package / flatpak updates, security first)
  efd netdiscover [--iface IF]   Network Capture: devices on your subnet (ping + ARP, max /24)

Examples:
  sudo ./efd.sh
  sudo ./efd.sh -i ../iocs/darkweb_iocs.sample.csv -f -s full -u
  sudo ./efd.sh --scan-only -H bad_hashes.txt -p /mnt/evidence
EOF
}

# ------------------------------------------------------------------ feature modules (round 16)
# efd timeline | assess | threats | updates | netdiscover  -> linux/efd_modules.sh (same reports as Windows)
case "${1:-}" in
    timeline|assess|threats|updates|netdiscover) exec bash "$SCRIPT_DIR/efd_modules.sh" "$@" ;;
esac

# ------------------------------------------------------------------ options
OUT_ROOT="$SCRIPT_DIR/IR_Collection"
IOC_FILE=""; RELAY_LIST=""; FETCH_RELAYS=0; SCAN_TYPE="quick"; UPDATE_SIGS=0
SCAN_PATHS=(); YARA_RULES=""; HASH_LIST=""; USE_VT=0; MAX_FILES=20000; RECENT_DAYS=7
DO_DARKWEB=1; DO_SCAN=1; DO_ARCHIVE=1

while [[ $# -gt 0 ]]; do
    case "$1" in
        --darkweb-only) DO_SCAN=0 ;;
        --scan-only) DO_DARKWEB=0 ;;
        -o|--output) OUT_ROOT="$2"; shift ;;
        -i|--ioc-file) IOC_FILE="$2"; shift ;;
        -r|--relay-list) RELAY_LIST="$2"; shift ;;
        -f|--fetch-relays) FETCH_RELAYS=1 ;;
        -s|--scan-type) SCAN_TYPE="$2"; shift ;;
        -u|--update-sigs) UPDATE_SIGS=1 ;;
        -p|--scan-path) SCAN_PATHS+=("$2"); shift ;;
        -y|--yara-rules) YARA_RULES="$2"; shift ;;
        -H|--hash-list) HASH_LIST="$2"; shift ;;
        -V|--virustotal) USE_VT=1 ;;
        --max-files) MAX_FILES="$2"; shift ;;
        --recent-days) RECENT_DAYS="$2"; shift ;;
        --no-archive) DO_ARCHIVE=0 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
    esac
    shift
done
case "$SCAN_TYPE" in quick|full|none) ;; *) echo "--scan-type must be quick, full or none" >&2; exit 2 ;; esac
if [[ -z "$YARA_RULES" ]]; then
    if [[ -d "$SCRIPT_DIR/../rules" ]]; then YARA_RULES="$(cd "$SCRIPT_DIR/../rules" && pwd)"; else YARA_RULES="$SCRIPT_DIR/rules"; fi
fi

# ------------------------------------------------------------------ setup
C_RED=$'\e[31m'; C_YEL=$'\e[33m'; C_GRN=$'\e[32m'; C_CYN=$'\e[36m'; C_OFF=$'\e[0m'
[[ -t 1 ]] || { C_RED=""; C_YEL=""; C_GRN=""; C_CYN=""; C_OFF=""; }
info() { echo "${C_CYN}[*] $*${C_OFF}"; }
ok()   { echo "${C_GRN}    [+] $*${C_OFF}"; }
skip() { echo "${C_YEL}    [-] $*${C_OFF}"; }

HOST="$(hostname 2>/dev/null || cat /etc/hostname)"
TS="$(date +%Y%m%d_%H%M%S)"
OUT="$OUT_ROOT/EFD_Linux_${HOST}_${TS}"
mkdir -p "$OUT" || { echo "Cannot create $OUT" >&2; exit 1; }
TMP="$(mktemp -d /tmp/efd.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT
ERRLOG="$OUT/EFD_Errors.txt"
exec 2> >(tee -a "$ERRLOG" >&2)

echo "${C_GRN}"
echo "  ╔══════════════════════════════════════════════╗"
echo "  ║     EFD - Endpoint Forensics & Detection     ║"
echo "  ║          Linux edition  v$VERSION              ║"
echo "  ╚══════════════════════════════════════════════╝${C_OFF}"
echo "[*] Output: $OUT"
[[ $EUID -eq 0 ]] || echo "${C_YEL}[!] Not running as root: other users' processes, sockets and homes will be incomplete.${C_OFF}"

have() { command -v "$1" >/dev/null 2>&1; }
now_iso() { date -u +%Y-%m-%dT%H:%M:%SZ; }
sha256() { [[ -f "$1" && -r "$1" ]] && sha256sum -- "$1" 2>/dev/null | awk '{print toupper($1)}'; }
csv() { local s="${1//\"/\"\"}"; s="${s//$'\n'/ }"; printf '"%s"' "$s"; }

HDR_IND='"TimeUtc","Category","Severity","Indicator","Evidence","Path","ProcessId","RemoteAddress","Action"'
HDR_Q='"Type","Value","Detail","Severity","Reason"'
for m in Darkweb Malware; do
    echo "$HDR_IND" > "$TMP/${m}_ind.csv"
    echo "$HDR_Q"   > "$TMP/${m}_q.csv"
done
declare -A SEENQ=()

# add_finding MODULE CATEGORY SEVERITY INDICATOR EVIDENCE PATH PID REMOTE ACTION
add_finding() {
    printf '%s,%s,%s,%s,%s,%s,%s,%s,%s\n' "$(csv "$(now_iso)")" "$(csv "$2")" "$(csv "$3")" "$(csv "$4")" \
        "$(csv "$5")" "$(csv "$6")" "$(csv "$7")" "$(csv "$8")" "$(csv "$9")" >> "$TMP/${1}_ind.csv"
    [[ "$1" == Malware && -n "$6" ]] && printf '%s\n' "$6" >> "$TMP/flagged.txt"
    return 0
}
# add_q MODULE TYPE VALUE DETAIL SEVERITY REASON
add_q() {
    [[ -n "$3" ]] || return 0
    local key="$1|$2|${3,,}"
    [[ -n "${SEENQ[$key]:-}" ]] && return 0
    SEENQ[$key]=1
    printf '%s,%s,%s,%s,%s\n' "$(csv "$2")" "$(csv "$3")" "$(csv "$4")" "$(csv "$5")" "$(csv "$6")" >> "$TMP/${1}_q.csv"
}

ONION_RE='([a-z2-7]{56}|[a-z2-7]{16})\.onion'
TOR2WEB_RE='[a-z2-7]{16,56}\.onion\.[a-z0-9-]+(\.[a-z]{2,})?|[a-z0-9.-]*tor2web[a-z0-9.-]*'
ANON_RE='^(tor|obfs4proxy|lyrebird|snowflake-client|meek-client|conjure-client|i2p|i2pd|i2prouter|wrapper-linux.*|onionshare.*|torbrowser.*|start-tor-browser|firefox\.real)$'
WRAP_RE='(^|[ /])(torsocks|torify|proxychains4?)( |$)'
TOR_PATH_RE='tor-browser|torbrowser|/\.tor|/tor/tor$|/i2p|/\.i2pd?|tbb/'
TOR_PORTS=" 9050 9051 9150 9151 "
I2P_PORTS=" 4444 4447 7656 7657 7070 "
OR_PORTS=" 9001 9030 "
# Well-known legitimate onion services, reported as Low instead of High.
declare -A KNOWN_ONIONS=(
    [facebookwkhpilnemxj7asaniu7vnjjbiltxjqhye3mhbshg7kx5tfyd.onion]="Facebook"
    [duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion]="DuckDuckGo"
    [protonmailrmez3lotccipshtkleegetolb73fuirgj7r4o4vfu7ozyd.onion]="Proton Mail"
    [protonirockerxow.onion]="Proton Mail (legacy v2)"
    [bbcnewsd73hkzno2ini43t4gblxvycyac5aw4gnv7t2rccijh7745uqd.onion]="BBC News"
    [nytimesn7cgmftshazwhfgzm37qxb44r64ytbb2dj3x62d2lljsciiyd.onion]="New York Times"
    [ciadotgov4sjwlzihbbgxnqg3xiyrg7so2r2o3lt5wz5ypk4sxyjstad.onion]="CIA"
    [2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion]="Tor Project"
)

mapfile -t HOMES < <( { getent passwd 2>/dev/null || cat /etc/passwd; } | awk -F: '$6 ~ /^\/(home|root|var\/home)/ {print $6}' | sort -u | while read -r h; do [[ -d "$h" ]] && echo "$h"; done )

# ------------------------------------------------------------------ shared snapshots
info "Process snapshot"
PROCS="$TMP/procs.tsv"   # pid \t ppid \t user \t comm \t exe \t sha256 \t args
: > "$PROCS"
declare -A EXEHASH=()
for d in /proc/[0-9]*; do
    pid="${d#/proc/}"
    [[ -r "$d/stat" ]] || continue
    comm="$(cat "$d/comm" 2>/dev/null)"
    args="$(tr '\0' ' ' < "$d/cmdline" 2>/dev/null | sed 's/ *$//')"
    ppid="$(awk '{print $4}' "$d/stat" 2>/dev/null)"
    user="$(stat -c %U "$d" 2>/dev/null)"
    exe="$(readlink "$d/exe" 2>/dev/null)"
    hash=""
    if [[ -n "$exe" && "$exe" != *" (deleted)" ]]; then
        if [[ -z "${EXEHASH[$exe]+x}" ]]; then EXEHASH[$exe]="$(sha256 "$exe")"; fi
        hash="${EXEHASH[$exe]}"
    elif [[ "$exe" == *" (deleted)" ]]; then
        hash="$(sha256sum "$d/exe" 2>/dev/null | awk '{print toupper($1)}')"
    fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$pid" "$ppid" "$user" "$comm" "$exe" "$hash" "$args" >> "$PROCS"
done
ok "$(wc -l < "$PROCS") processes"

info "Socket snapshot"
SOCKS="$TMP/socks.txt"
if have ss; then ss -Htanp 2>/dev/null > "$SOCKS"; elif have netstat; then netstat -tanp 2>/dev/null | tail -n +3 > "$SOCKS"; else : > "$SOCKS"; skip "ss/netstat not found"; fi
# pid_of_sock: extract first pid=NNN from ss users:(...) field
sock_pid()  { grep -oE 'pid=[0-9]+' <<<"$1" | head -1 | cut -d= -f2; }
sock_name() { grep -oE '\(\("[^"]+"' <<<"$1" | head -1 | sed 's/(("//'; }
addr_host() { local a="$1"; a="${a%:*}"; a="${a#[}"; a="${a%]}"; echo "${a%%%*}"; }
addr_port() { echo "${1##*:}"; }

FOUND_FILES="$TMP/found_files.tsv"   # path \t name \t sha256
: > "$FOUND_FILES"

# =================================================================== DARKWEB
if [[ $DO_DARKWEB -eq 1 ]]; then
M=Darkweb

info "Tor / I2P software on disk"
roots=("${HOMES[@]}" /opt /usr/local /usr/bin /usr/sbin /usr/lib /usr/share /tmp /var/tmp /dev/shm /srv)
for r in "${roots[@]}"; do
    [[ -d "$r" ]] || continue
    while IFS= read -r -d '' f; do
        name="$(basename "$f")"
        if [[ -d "$f" ]]; then
            add_finding $M Software Medium "Anonymizer folder present: $name" "Modified $(date -u -r "$f" +%FT%TZ 2>/dev/null)" "$f" "" "" "Confirm whether Tor/I2P use is authorized on this endpoint"
        else
            h=""; sev=Low
            if [[ -x "$f" ]]; then h="$(sha256 "$f")"; sev=Medium; fi
            printf '%s\t%s\t%s\n' "$f" "$name" "$h" >> "$FOUND_FILES"
            add_finding $M Software $sev "Anonymizer file: $name" "SHA256=$h; Modified $(date -u -r "$f" +%FT%TZ 2>/dev/null); Size $(stat -c %s "$f" 2>/dev/null)" "$f" "" "" "Preserve file; review torrc for bridges, hidden services or ExitNodes"
            [[ -x "$f" ]] && add_q $M File "$f" "SHA256=$h" $sev "Anonymizer binary on disk"
        fi
    done < <(find "$r" -maxdepth 6 \( -path /proc -o -path /sys \) -prune -o \
        \( -type d \( -iname 'tor-browser*' -o -name '.tor-browser' -o -name 'torbrowser' -o -name '.i2p' -o -name '.i2pd' -o -name 'i2p' \) -print0 \) -o \
        \( -type f \( -name tor -o -name torrc -o -name 'torrc-defaults' -o -name obfs4proxy -o -name lyrebird -o -name snowflake-client -o -name i2pd -o -name i2prouter -o -name 'start-tor-browser*' -o -name 'onionshare*' \) -print0 \) 2>/dev/null)
done

info "Tor configuration and onion services hosted here"
mapfile -t TORRCS < <(printf '%s\n' /etc/tor/torrc /etc/tor/torrc.d/* "${HOMES[@]/%//.torrc}"; cut -f1 "$FOUND_FILES" | grep '/torrc$')
for t in "${TORRCS[@]}"; do
    [[ -f "$t" ]] || continue
    hs="$(grep -E '^\s*(HiddenServiceDir|HiddenServicePort)' "$t" 2>/dev/null | tr '\n' '|' )"
    [[ -n "$hs" ]] && add_finding $M Software High "torrc configures an onion (hidden) service" "$hs" "$t" "" "" "This host may be serving a .onion site: preserve torrc and the HiddenServiceDir contents"
    br="$(grep -cE '^\s*Bridge\s' "$t" 2>/dev/null)"
    [[ "${br:-0}" -gt 0 ]] && add_finding $M Software Medium "torrc uses $br bridge(s)" "Bridges hide Tor use from network monitoring" "$t" "" "" "Record bridge addresses for blocking"
done
for hn in /var/lib/tor/*/hostname /var/lib/tor/hidden_service*/hostname; do
    [[ -f "$hn" ]] || continue
    onion="$(head -1 "$hn" 2>/dev/null)"
    add_finding $M Software High "Onion service hosted on this machine: $onion" "Hidden service key directory $(dirname "$hn")" "$hn" "" "" "Preserve the directory (private key proves ownership of the onion address)"
done

info "Installed anonymizer packages and services"
pkgs=""
if have dpkg-query; then pkgs="$(dpkg-query -W -f='${Package} ${Version}\n' 2>/dev/null)"
elif have rpm; then pkgs="$(rpm -qa --qf '%{NAME} %{VERSION}\n' 2>/dev/null)"
elif have pacman; then pkgs="$(pacman -Q 2>/dev/null)"; fi
grep -E '^(tor|torbrowser-launcher|tor-geoipdb|torsocks|obfs4proxy|i2p|i2pd|i2p-router|onionshare|nyx|proxychains[0-9-]*|snowflake-client) ' <<<"$pkgs" | while read -r p v; do
    add_finding $M Software Medium "Installed package: $p $v" "Package manager" "" "" "" "Confirm authorization; note install date (/var/log/dpkg.log, /var/log/apt/history.log)"
done
if have flatpak; then flatpak list --app --columns=application 2>/dev/null | grep -iE 'torbrowser|onionshare' | while read -r a; do
    add_finding $M Software Medium "Installed flatpak: $a" "flatpak" "" "" "" "Confirm authorization"; done; fi
if have systemctl; then
    for s in tor tor@default i2p i2pd; do
        st="$(systemctl is-active "$s" 2>/dev/null)"
        [[ "$st" == active ]] && add_finding $M Process High "Service running: $s" "systemctl is-active" "" "" "" "Tor/I2P daemon is active on this host"
    done
fi
for pc in /etc/proxychains.conf /etc/proxychains4.conf; do
    [[ -f "$pc" ]] && grep -qE '^\s*socks[45]\s+127\.0\.0\.1\s+9050' "$pc" && \
        add_finding $M Software Low "proxychains routes through Tor" "$(grep -E '^\s*socks' "$pc" | head -3 | tr '\n' '|')" "$pc" "" "" "Tools may be tunnelled through Tor via proxychains"
done

info "Running anonymizer processes"
while IFS=$'\t' read -r pid ppid user comm exe hash args; do
    why=()
    [[ "$comm" =~ $ANON_RE ]] && why+=(name)
    [[ -n "$exe" && "$exe" =~ $TOR_PATH_RE ]] && why+=(path)
    grep -qE "$ONION_RE" <<<"$args" && why+=(".onion in command line")
    [[ "$args" =~ $WRAP_RE ]] && why+=("Tor wrapper")
    if [[ ${#why[@]} -gt 0 ]]; then
        add_finding $M Process High "Anonymizer process: $comm (matched ${why[*]})" "PPID=$ppid; User=$user; SHA256=$hash; CmdLine=$args" "$exe" "$pid" "" "Capture memory (e.g. gcore $pid or AVML) before containment"
        add_q $M Process "$pid" "$comm $exe" High "Running anonymizer process"
        [[ -n "$exe" ]] && add_q $M File "${exe% (deleted)}" "SHA256=$hash" High "Image of running anonymizer process"
    fi
done < "$PROCS"

info "Tor relay list"
declare -A RELAYS=()
relay_text=""
if [[ -n "$RELAY_LIST" ]]; then relay_text="$(cat -- "$RELAY_LIST" 2>/dev/null)"
elif [[ $FETCH_RELAYS -eq 1 ]]; then
    if have curl; then relay_text="$(curl -fsS --max-time 60 'https://onionoo.torproject.org/summary?running=true' 2>/dev/null)"
    elif have wget; then relay_text="$(wget -qO- --timeout=60 'https://onionoo.torproject.org/summary?running=true' 2>/dev/null)"; fi
    [[ -n "$relay_text" ]] && printf '%s\n' "$relay_text" > "$OUT/Darkweb_TorRelays.txt"
fi
if [[ -n "$relay_text" ]]; then
    while read -r ip; do RELAYS[$ip]=1; done < <(grep -oE '\b((25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\b|\[[0-9a-fA-F:]{3,39}\]' <<<"$relay_text" | tr -d '[]' | sort -u)
    ok "${#RELAYS[@]} relay addresses loaded"
else
    skip "No relay list (use -r FILE or -f); relay matching skipped"
fi

info "Tor / I2P network activity"
while read -r line; do
    [[ -n "$line" ]] || continue
    read -r state _ _ local remote _ <<<"$line"
    lport="$(addr_port "$local")"; rhost="$(addr_host "$remote")"; rport="$(addr_port "$remote")"
    spid="$(sock_pid "$line")"; sname="$(sock_name "$line")"
    if [[ "$state" == LISTEN ]]; then
        [[ "$TOR_PORTS" == *" $lport "* ]] && add_finding $M Network High "Tor SOCKS/control port listening: $local" "Process $sname" "" "$spid" "" "Tor client is active; identify which applications proxy through it"
        [[ "$I2P_PORTS" == *" $lport "* ]] && add_finding $M Network Medium "I2P proxy/router port listening: $local" "Process $sname" "" "$spid" "" "Confirm whether this is an I2P router"
        continue
    fi
    [[ "$state" == ESTAB ]] || continue
    [[ "$rhost" =~ ^(127\.|::1$|0\.0\.0\.0$) ]] && continue
    if [[ -n "${RELAYS[$rhost]:-}" ]]; then
        add_finding $M Network High "Connection to known Tor relay" "$local -> $remote by $sname" "" "$spid" "$rhost" "Block at perimeter after evidence capture"
        add_q $M RemoteIP "$rhost" "port $rport, $sname" High "Known Tor relay"
    elif [[ "$OR_PORTS" == *" $rport "* ]]; then
        add_finding $M Network Low "Outbound connection to common Tor ORPort/DirPort $rport" "$local -> $remote by $sname" "" "$spid" "$rhost" "Verify against a Tor relay list (-r / -f)"
    elif [[ "$sname" =~ $ANON_RE ]]; then
        add_finding $M Network High "Anonymizer process connection ($sname)" "$local -> $remote" "" "$spid" "$rhost" "Likely guard relay or bridge; record for blocking"
        add_q $M RemoteIP "$rhost" "port $rport, $sname" High "Contacted by anonymizer process"
    fi
done < "$SOCKS"

info "Hosts file and shell history"
grep -nE '\.onion\b|tor2web' /etc/hosts 2>/dev/null | while IFS= read -r l; do
    add_finding $M DNS High "Onion/tor2web entry in /etc/hosts" "$l" /etc/hosts "" "" "Preserve hosts file; investigate who modified it"; done
for h in "${HOMES[@]}"; do
    for hf in "$h/.bash_history" "$h/.zsh_history" "$h/.local/share/fish/fish_history" "$h/.python_history"; do
        [[ -f "$hf" ]] || continue
        grep -aoE "$ONION_RE" "$hf" 2>/dev/null | sort -u | while read -r o; do
            printf '%s\t%s\n' "$o" "$hf" >> "$TMP/onions.tsv"
            add_finding $M History High "Onion address in shell history: $o" "User home $h" "$hf" "" "" "Review surrounding commands for what was accessed or downloaded"; done
        n="$(grep -acE '(^|[ ;|&])(torsocks|torify|proxychains4?|tor --|torbrowser-launcher|onionshare)' "$hf" 2>/dev/null)"
        [[ "${n:-0}" -gt 0 ]] && add_finding $M History Medium "$n Tor-related command(s) in shell history" "torsocks / torify / proxychains / torbrowser-launcher" "$hf" "" "" "Review the commands for the timeline"
    done
done

info "Browser history (.onion and tor2web references)"
HIST="$TMP/hist.txt"; : > "$HIST"
for h in "${HOMES[@]}"; do
    find "$h/.mozilla" "$h/snap/firefox" "$h/.var/app" "$h/.local/share/torbrowser" "$h/.tor-browser" "$h"/tor-browser* "$h/Desktop" "$h/Downloads" \
        -maxdepth 9 -type f \( -name places.sqlite -o -name History \) 2>/dev/null >> "$HIST"
    find "$h/.config" -maxdepth 4 -type f -name History 2>/dev/null >> "$HIST"
done
sort -u "$HIST" | while IFS= read -r hf; do
    c="$TMP/h_$RANDOM"; cp -- "$hf" "$c" 2>/dev/null || continue
    for s in -wal -journal; do [[ -f "$hf$s" ]] && cp -- "$hf$s" "$c$s" 2>/dev/null; done
    browser="Browser"; [[ "$hf" == *mozilla* || "$hf" == *firefox* ]] && browser=Firefox
    [[ "$hf" =~ $TOR_PATH_RE ]] && browser="Tor Browser"; [[ "$hf" == *chrom* || "$hf" == *brave* ]] && browser=Chromium
    cat "$c" "$c-wal" "$c-journal" 2>/dev/null | tr 'A-Z' 'a-z' > "$c.txt"
    # URL-looking printable runs, to tell a visited onion URL from one only mentioned inside another URL.
    grep -aoE '(https?|ftp)://[!-~]{4,600}' "$c.txt" > "$c.urls" 2>/dev/null
    grep -aoE "$ONION_RE" "$c.txt" | sort -u | while read -r o; do
        printf '%s\t%s\n' "$o" "$hf" >> "$TMP/onions.tsv"
        oe="${o//./\\.}"
        visit="$(grep -m1 -E "^https?://([a-z0-9-]+\.)*${oe}([:/?#]|$)" "$c.urls" | cut -c1-200)"
        mention="$(grep -F -- "$o" "$c.urls" | grep -vE "^https?://([a-z0-9-]+\.)*${oe}" | head -1 | cut -c1-200)"
        who="$(stat -c %U "$hf" 2>/dev/null)"
        if [[ -n "${KNOWN_ONIONS[$o]:-}" ]]; then
            add_finding $M BrowserKnown Low "Well-known public onion service (${KNOWN_ONIONS[$o]}) in $browser data: $o" "User=$who; Context=${visit:-$mention}" "$hf" "" "" "Legitimate service; still shows Tor awareness. Note for the timeline only"
        elif [[ -n "$visit" ]]; then
            add_finding $M Browser High "Onion URL visited or typed in $browser: $o" "User=$who; URL=$visit" "$hf" "" "" "Look up the onion service in threat intel; parse the history DB for visit times"
        else
            add_finding $M BrowserMention Medium "Onion address mentioned in $browser data (not a visit): $o" "User=$who; Inside=$mention" "$hf" "" "" "Appears in a search, link list or other page URL; review the context before treating it as access"
        fi
    done
    cat "$c" "$c-wal" "$c-journal" 2>/dev/null | tr 'A-Z' 'a-z' | grep -aoE "$TOR2WEB_RE" | sort -u | while read -r g; do
        printf '%s\t%s\n' "$g" "$hf" >> "$TMP/onions.tsv"
        add_finding $M Browser High "tor2web gateway in $browser data: $g" "$(stat -c %U "$hf" 2>/dev/null)" "$hf" "" "" "Darkweb accessed from a normal browser; block the gateway domain"
        add_q $M Domain "$g" "$browser" High "tor2web gateway in browser history"; done
    rm -f "$c" "$c-wal" "$c-journal" "$c.txt" "$c.urls"
done

fi  # DO_DARKWEB

# =================================================================== MALWARE
INVENTORY="$TMP/inventory.tsv"   # path \t size \t sha256 \t mode \t owner \t mtime \t running_pid
: > "$INVENTORY"
declare -A RUNPID=()
while IFS=$'\t' read -r pid _ _ _ exe _ _; do [[ -n "$exe" ]] && RUNPID["${exe% (deleted)}"]="$pid"; done < "$PROCS"

if [[ $DO_SCAN -eq 1 ]]; then
M=Malware

info "Collecting candidate files"
# root:depth, most suspicious locations first so the --max-files cap keeps them.
SCAN_ROOTS=(/tmp:6 /var/tmp:6 /dev/shm:6 /run/user:4 /usr/local/bin:2)
for p in "${SCAN_PATHS[@]}"; do SCAN_ROOTS+=("$p:20"); done
for h in "${HOMES[@]}"; do SCAN_ROOTS+=("$h:6"); done
SCAN_ROOTS+=(/opt:3 /srv:4)
CAND="$TMP/cand.txt"; : > "$CAND"
for rd in "${SCAN_ROOTS[@]}"; do
    r="${rd%:*}"; depth="${rd##*:}"
    [[ -d "$r" ]] || continue
    find "$r" -xdev -maxdepth "$depth" -type f \( -perm -u+x -o -regextype posix-extended -iregex '.*\.(sh|py|pl|rb|elf|bin|run|so|appimage|jar|exe|dll|scr|bat|ps1|vbs|js|hta|lnk|deb|rpm)$' \) \
        -not -path '*/.cache/mozilla/*' -not -path '*/node_modules/*' -not -path '*/.git/*' 2>/dev/null
done | head -n "$MAX_FILES" | sort -u > "$CAND"
for e in "${!RUNPID[@]}"; do [[ -f "$e" ]] && echo "$e"; done >> "$CAND"
sort -u -o "$CAND" "$CAND"
NFILES="$(wc -l < "$CAND")"
ok "$NFILES files"
[[ "$NFILES" -ge "$MAX_FILES" ]] && add_finding $M Coverage Info "File limit reached ($MAX_FILES)" "Some files were not examined" "" "" "" "Re-run with --max-files or a narrower --scan-path"

# True when the file is really runnable code (ELF binary or #! script), not just a file with +x.
is_code() { local m; m="$(head -c 4 -- "$1" 2>/dev/null | od -An -tx1 | tr -d ' \n')"; [[ "$m" == 7f454c46 || "$m" == 2321* ]]; }

info "Hashing and heuristics"
NOW="$(date +%s)"; RECENT=$(( NOW - RECENT_DAYS * 86400 ))
STD_BIN_RE='^/(usr/)?(s?bin|lib|lib32|lib64|libexec)/|^/usr/(local/)?(s?bin|lib|libexec)/|^/snap/|^/opt/google/|^/usr/share/'
DOUBLE_RE='\.(pdf|docx?|xlsx?|pptx?|rtf|txt|csv|jpe?g|png|gif|mp3|mp4|zip|rar|7z)\s*\.(sh|py|elf|bin|run|desktop|appimage|exe|scr|bat|js|vbs|hta|jar)$'
while IFS= read -r f; do
    [[ -f "$f" ]] || continue
    size="$(stat -c %s "$f" 2>/dev/null)"; mode="$(stat -c %A "$f" 2>/dev/null)"; owner="$(stat -c %U "$f" 2>/dev/null)"
    mtime="$(stat -c %Y "$f" 2>/dev/null)"; ctime="$(stat -c %W "$f" 2>/dev/null)"; [[ "$ctime" == 0 || "$ctime" == "-" ]] && ctime="$mtime"
    h=""; [[ "${size:-0}" -le 104857600 ]] && h="$(sha256 "$f")"
    rp="${RUNPID[$f]:-}"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$f" "$size" "$h" "$mode" "$owner" "$(date -u -d "@$mtime" +%FT%TZ)" "$rp" >> "$INVENTORY"
    ev="SHA256=$h; Mode=$mode; Owner=$owner; Modified=$(date -u -d "@$mtime" +%FT%TZ)"
    name="$(basename "$f")"
    code=0; is_code "$f" && code=1
    if [[ "${name,,}" =~ $DOUBLE_RE ]]; then
        add_finding $M Heuristic High "Double extension: $name" "$ev" "$f" "$rp" "" "Classic trojan lure: preserve and analyze"
        add_q $M File "$f" "SHA256=$h" High "Double extension"
    fi
    if [[ "$f" =~ ^/(tmp|var/tmp|dev/shm|run/user)/ && "$mode" == -??x* && $code -eq 1 ]]; then
        if [[ -n "$rp" ]]; then
            add_finding $M Heuristic High "Running executable from temp folder: $name" "$ev" "$f" "$rp" "" "Common malware staging location: capture memory, then contain"
            add_q $M Process "$rp" "$f" High "Running from temp folder"; add_q $M File "$f" "SHA256=$h" High "Running from temp folder"
        else
            add_finding $M Heuristic Medium "Executable in temp folder: $name" "$ev" "$f" "" "" "Check origin and reputation"
        fi
    fi
    if [[ "$name" == .* && "$mode" == -??x* && $code -eq 1 && ! "$f" =~ /\.(git|cache|local/share/(Steam|flatpak))/ ]]; then
        add_finding $M Heuristic Medium "Hidden executable: $name" "$ev" "$f" "$rp" "" "Malware often hides with a leading dot"
    fi
    if [[ "$mode" =~ ^-..[sS] || "$mode" =~ ^-.....[sS] ]] && [[ ! "$f" =~ $STD_BIN_RE ]]; then
        add_finding $M Heuristic High "SUID/SGID binary outside system folders: $name" "$ev" "$f" "$rp" "" "Possible privilege-escalation backdoor"
        add_q $M File "$f" "SHA256=$h" High "Unexpected SUID/SGID"
    fi
    # Pre-2000 mtimes are normal for reproducible-build packages, so only future dates are flagged.
    if [[ "${mtime:-0}" -gt $(( NOW + 86400 )) ]]; then
        add_finding $M Heuristic Medium "Implausible timestamp: $name" "$ev" "$f" "$rp" "" "Possible timestomping: compare mtime, ctime and birth time (stat)"
    elif [[ $code -eq 1 && "${ctime:-0}" -gt "$RECENT" && ! "$f" =~ $STD_BIN_RE ]]; then
        add_finding $M Heuristic Low "Recently created executable: $name" "$ev" "$f" "$rp" "" "Correlate with downloads and process start times"
    fi
done < "$CAND"

info "Process anomalies"
while IFS=$'\t' read -r pid ppid user comm exe hash args; do
    if [[ "$exe" == /memfd:* ]]; then
        add_finding $M Process Medium "Process executing from memory (memfd): $comm" "Exe=$exe; SHA256=$hash; User=$user; CmdLine=$args" "" "$pid" "" "Used by some sandboxes/runtimes and by fileless malware: confirm the parent ($ppid) is expected; dump with cp /proc/$pid/exe"
    elif [[ "$exe" == *" (deleted)" ]]; then
        add_finding $M Process High "Process running from a deleted file: $comm" "Exe=$exe; SHA256=$hash; User=$user; CmdLine=$args" "${exe% (deleted)}" "$pid" "" "Fileless/self-deleting malware pattern: recover with cp /proc/$pid/exe, then contain"
        add_q $M Process "$pid" "$comm (deleted image)" High "Running from deleted file"
    fi
    if [[ "$args" == \[*\] && -n "$exe" ]]; then
        add_finding $M Process High "User process disguised as a kernel thread: $args" "Exe=$exe; SHA256=$hash; User=$user" "$exe" "$pid" "" "Kernel threads have no executable: this is masquerading"
        add_q $M Process "$pid" "$exe" High "Kernel-thread masquerade"
    fi
    if [[ "$exe" =~ ^/(tmp|var/tmp|dev/shm)/ ]]; then
        add_q $M Process "$pid" "$exe" High "Running from temp folder"
    fi
done < "$PROCS"

info "Persistence and rootkit indicators"
SUSP_CMD='(curl|wget)[^|]*\|\s*(ba)?sh|base64\s+-d|/dev/shm/|/tmp/|/var/tmp/|\bnc(at)?\b.*-e|bash\s+-i\s+>&|python[23]?\s+-c|socat\s|mkfifo'
if [[ -s /etc/ld.so.preload ]]; then
    add_finding $M Rootkit High "/etc/ld.so.preload is in use" "$(tr '\n' '|' < /etc/ld.so.preload)" /etc/ld.so.preload "" "" "Userland rootkits hook every process this way: verify each library"
    while read -r lib; do [[ -n "$lib" ]] && add_q $M File "$lib" "ld.so.preload" High "Preloaded library"; done < /etc/ld.so.preload
fi
for c in /etc/crontab /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* /var/spool/cron/* /var/spool/cron/crontabs/*; do
    [[ -f "$c" ]] || continue
    grep -nE "$SUSP_CMD" "$c" 2>/dev/null | grep -vE '^[0-9]+:\s*#' | while IFS= read -r l; do
        add_finding $M Persistence High "Suspicious cron entry" "$l" "$c" "" "" "Download-and-execute or temp-folder job: preserve and remove after analysis"; done
done
for u in /etc/systemd/system /lib/systemd/system /usr/lib/systemd/system "${HOMES[@]/%//.config/systemd/user}"; do
    [[ -d "$u" ]] || continue
    grep -rlE "^\s*Exec(Start|StartPre|StartPost)=.*($SUSP_CMD)" "$u" 2>/dev/null | while IFS= read -r unit; do
        add_finding $M Persistence High "Suspicious systemd unit: $(basename "$unit")" "$(grep -E '^\s*Exec' "$unit" | head -3 | tr '\n' '|')" "$unit" "" "" "Service runs from a temp folder or downloads code"; done
done
RCFILES=(/etc/profile /etc/bash.bashrc /etc/rc.local /etc/profile.d/*.sh)
for h in "${HOMES[@]}"; do RCFILES+=("$h/.bashrc" "$h/.profile" "$h/.bash_profile" "$h/.zshrc"); done
for rc in "${RCFILES[@]}"; do
    [[ -f "$rc" ]] || continue
    grep -nE "$SUSP_CMD" "$rc" 2>/dev/null | grep -vE '^[0-9]+:\s*#' | while IFS= read -r l; do
        add_finding $M Persistence High "Suspicious shell startup line" "$l" "$rc" "" "" "Runs on every login: preserve and review"; done
done
for h in "${HOMES[@]}"; do
    ak="$h/.ssh/authorized_keys"
    if [[ -f "$ak" && "$(stat -c %Y "$ak")" -gt "$RECENT" ]]; then
        add_finding $M Persistence Low "authorized_keys changed in the last $RECENT_DAYS days" "$(wc -l < "$ak") key(s)" "$ak" "" "" "Confirm every key is expected"
    fi
done
if have lsmod && [[ -r /proc/modules ]]; then
    tainted="$(cat /proc/sys/kernel/tainted 2>/dev/null)"
    [[ "${tainted:-0}" -ne 0 ]] && add_finding $M Rootkit Low "Kernel is tainted (value $tainted)" "Unsigned or out-of-tree modules loaded" /proc/sys/kernel/tainted "" "" "Review lsmod for unexpected modules"
fi

info "Known-bad hash list"
if [[ -n "$HASH_LIST" && -r "$HASH_LIST" ]]; then
    grep -oE '\b[0-9a-fA-F]{64}\b' "$HASH_LIST" | tr 'a-f' 'A-F' | sort -u > "$TMP/bad.txt"
    ok "$(wc -l < "$TMP/bad.txt") hashes loaded"
    [[ -s "$TMP/bad.txt" ]] && awk -F'\t' 'NR==FNR {bad[$1]=1; next} ($3 in bad)' "$TMP/bad.txt" "$INVENTORY" | while IFS=$'\t' read -r f _ h _ _ _ rp; do
        add_finding $M Hash Critical "Known-bad hash: $(basename "$f")" "SHA256=$h" "$f" "$rp" "" "Known malware: capture memory if running, then contain"
        add_q $M File "$f" "SHA256=$h" Critical "Known-bad hash"
        [[ -n "$rp" ]] && add_q $M Process "$rp" "$f" Critical "Known-bad hash"
    done
else skip "No -H hash list; skipped"; fi

info "VirusTotal hash lookups"
if [[ $USE_VT -eq 1 && -n "${EFD_VT_API_KEY:-}" ]] && have curl; then
    n=0
    # Flagged files first (paths in the Malware findings), then running images; hashes only.
    { cat "$TMP/flagged.txt" 2>/dev/null; cut -f5 "$PROCS"; } | awk 'NF' | awk '!s[$0]++' | while IFS= read -r p; do
        h="$(awk -F'\t' -v p="$p" '$1==p {print $3; exit}' "$INVENTORY")"; [[ -n "$h" ]] || continue
        [[ $n -ge 20 ]] && break
        [[ $n -gt 0 ]] && sleep 16; n=$((n+1))
        code="$(curl -s -o "$TMP/vt.json" -w '%{http_code}' -H "x-apikey: $EFD_VT_API_KEY" "https://www.virustotal.com/api/v3/files/$h")"
        if [[ "$code" == 200 ]]; then
            mal="$(grep -oE '"malicious": *[0-9]+' "$TMP/vt.json" | head -1 | grep -oE '[0-9]+$')"
            if [[ "${mal:-0}" -ge 5 ]]; then add_finding $M VirusTotal Critical "VirusTotal: $mal engines detect $(basename "$p")" "SHA256=$h" "$p" "" "" "Confirmed malware: contain"; add_q $M File "$p" "SHA256=$h" Critical "VirusTotal detections"
            elif [[ "${mal:-0}" -gt 0 ]]; then add_finding $M VirusTotal High "VirusTotal: $mal engines detect $(basename "$p")" "SHA256=$h" "$p" "" "" "Low detection count: review engines and behavior"
            else add_finding $M VirusTotal Info "VirusTotal: no detections for $(basename "$p")" "SHA256=$h" "$p" "" "" "Zero detections does not prove the file is safe"; fi
        elif [[ "$code" == 404 ]]; then add_finding $M VirusTotal Medium "Unknown to VirusTotal: $(basename "$p")" "SHA256=$h" "$p" "" "" "Never-seen file: analyze in a sandbox"
        else echo "VirusTotal HTTP $code for $h" >&2; [[ "$code" =~ ^(401|403|429)$ ]] && break; fi
    done
else skip "VirusTotal off (use -V with EFD_VT_API_KEY)"; fi

info "YARA rules"
if have yara && [[ -d "$YARA_RULES" ]]; then
    mapfile -t RULES < <(find "$YARA_RULES" -type f \( -name '*.yar' -o -name '*.yara' \) 2>/dev/null)
    if [[ ${#RULES[@]} -gt 0 ]]; then
        cut -f1 "$INVENTORY" > "$TMP/scanlist.txt"
        yara -w --scan-list "${RULES[@]}" "$TMP/scanlist.txt" 2>>"$ERRLOG" | while read -r rule path; do
            [[ -n "$path" ]] || continue
            sev=High; [[ "${rule,,}" =~ test|info ]] && sev=Low
            add_finding $M YARA $sev "YARA rule $rule" "Rules: $YARA_RULES" "$path" "${RUNPID[$path]:-}" "" "Review the rule and the file; preserve a copy"
            [[ $sev == High ]] && add_q $M File "$path" "YARA $rule" High "YARA rule $rule"
        done
        ok "${#RULES[@]} rule file(s)"
    else skip "No .yar files in $YARA_RULES"; fi
else skip "yara not installed or no rules folder (apt install yara)"; fi

info "ClamAV scan ($SCAN_TYPE)"
if [[ "$SCAN_TYPE" != none ]] && have clamscan; then
    if [[ $UPDATE_SIGS -eq 1 ]] && have freshclam; then freshclam --quiet 2>>"$ERRLOG" || echo "freshclam failed (is clamav-freshclam running?)" >&2; fi
    db_age="$(find /var/lib/clamav -maxdepth 1 -name '*.c[lv]d' -printf '%T@\n' 2>/dev/null | sort -n | tail -1 | cut -d. -f1)"
    [[ -n "$db_age" && $(( (NOW - db_age) / 86400 )) -gt 7 ]] && add_finding $M ClamAV Medium "ClamAV signatures are $(( (NOW - db_age) / 86400 )) days old" "/var/lib/clamav" "" "" "" "Run with -u (freshclam) so new threats are detected"
    if [[ "$SCAN_TYPE" == full ]]; then
        clamscan -r -i --no-summary --cross-fs=no --exclude-dir='^/(proc|sys|dev|run)' / 2>>"$ERRLOG" > "$TMP/clam.txt"
    else
        clamscan -i --no-summary --file-list="$CAND" 2>>"$ERRLOG" > "$TMP/clam.txt"
    fi
    grep ' FOUND$' "$TMP/clam.txt" | while IFS= read -r l; do
        path="${l%%: *}"; sig="${l#*: }"; sig="${sig% FOUND}"
        sev=Critical; [[ "$sig" == *PUA* || "$sig" == *Heuristics* ]] && sev=Medium
        add_finding $M ClamAV $sev "ClamAV: $sig" "Detected by clamscan (report only, file not removed)" "$path" "${RUNPID[$path]:-}" "" "Confirmed by signature: contain and analyze"
        add_q $M File "$path" "$sig" $sev "ClamAV: $sig"
    done
    ok "$(grep -c ' FOUND$' "$TMP/clam.txt") detection(s)"
elif [[ "$SCAN_TYPE" != none ]]; then
    add_finding $M ClamAV Info "ClamAV not installed" "" "" "" "" "Install with: sudo apt install clamav && sudo freshclam"
    skip "clamscan not installed (apt install clamav)"
else skip "--scan-type none"; fi

fi  # DO_SCAN

# =================================================================== IOC matching (both modules' data)
if [[ -n "$IOC_FILE" && $DO_DARKWEB -eq 1 ]]; then
info "IOC matching"
M=Darkweb
n=0
while IFS=, read -r type value desc || [[ -n "${type:-}" ]]; do
    type="$(tr -d '"\r ' <<<"${type,,}")"; value="$(tr -d '"\r' <<<"$value" | sed 's/^ *//;s/ *$//')"; desc="$(tr -d '"\r' <<<"${desc:-}")"
    [[ -z "$type" || "$type" == type || "$type" == \#* || -z "$value" ]] && continue
    n=$((n+1)); label="IOC $type=$value${desc:+ ($desc)}"
    case "$type" in
        sha256)
            v="${value^^}"
            awk -F'\t' -v v="$v" '$6==v' "$PROCS" | while IFS=$'\t' read -r pid _ _ comm exe _ _; do
                add_finding $M IOC Critical "$label" "Running process $comm" "$exe" "$pid" "" "Known-bad binary running: capture memory, then contain"
                add_q $M Process "$pid" "$comm" Critical "$label"; done
            awk -F'\t' -v v="$v" '$3==v {print $1}' "$FOUND_FILES" "$INVENTORY" | sort -u | while IFS= read -r f; do
                add_finding $M IOC Critical "$label" "File on disk" "$f" "" "" "Known-bad binary on disk"; add_q $M File "$f" "SHA256=$v" Critical "$label"; done ;;
        ip)
            grep -F -- "$value" "$SOCKS" | while read -r line; do
                read -r state _ _ local remote _ <<<"$line"
                [[ "$(addr_host "$remote")" == "$value" ]] || continue
                add_finding $M IOC Critical "$label" "$state $local -> $remote by $(sock_name "$line")" "" "$(sock_pid "$line")" "$value" "Connection to known-bad address"
                add_q $M RemoteIP "$value" "$(sock_name "$line")" Critical "$label"; done ;;
        domain)
            v="${value,,}"; v="${v#.}"
            grep -iE "(^|[[:space:].])${v//./\\.}([[:space:]]|$)" /etc/hosts 2>/dev/null | while IFS= read -r l; do
                add_finding $M IOC Critical "$label" "/etc/hosts: $l" /etc/hosts "" "" "Known-bad domain in hosts file"; done
            awk -F'\t' -v v="$v" 'tolower($1)==v || index(tolower($1), "." v) {print $2}' "$TMP/onions.tsv" 2>/dev/null | sort -u | while IFS= read -r p; do
                add_finding $M IOC Critical "$label" "Found in browser data or shell history" "$p" "" "" "Known-bad domain/onion visited"
                add_q $M Domain "$v" "" Critical "$label"; done ;;
        path|filename)
            { cut -f5 "$PROCS"; cut -f1 "$FOUND_FILES" "$INVENTORY"; } | awk 'NF' | sort -u | while IFS= read -r p; do
                t="$p"; [[ "$type" == filename ]] && t="$(basename "$p")"
                pat="${value//\\//}"
                # shellcheck disable=SC2053
                if [[ "$t" == $pat ]]; then
                    add_finding $M IOC Critical "$label" "Path matches IOC" "$p" "${RUNPID[$p]:-}" "" "File or process matches IOC path/name"
                    add_q $M File "$p" "" Critical "$label"
                fi
            done ;;
        *) echo "IOC skipped, unknown type '$type': $value" >&2 ;;
    esac
done < "$IOC_FILE"
ok "$n IOCs checked"
fi

# =================================================================== outputs
rank() { case "$1" in Critical) echo 0;; High) echo 1;; Medium) echo 2;; Low) echo 3;; *) echo 4;; esac; }

# sort_csv IN OUT SEVCOL: header first, rows by severity (python-free, handles quoted commas)
sort_csv() {
    head -1 "$1" > "$2"
    tail -n +2 "$1" | awk -v col="$3" '
        { line=$0; n=0; f=""; inq=0; field=0; val="";
          for (i=1;i<=length(line);i++) { c=substr(line,i,1);
            if (c=="\"") { inq=!inq; continue }
            if (c=="," && !inq) { field++; if (field==col) break; val=""; continue }
            if (field==col-1) val=val c }
          r=4; if (val=="Critical") r=0; else if (val=="High") r=1; else if (val=="Medium") r=2; else if (val=="Low") r=3;
          print r "\t" line }' | sort -s -t$'\t' -k1,1n | cut -f2- | awk -F'","' '!seen[$1 FS $2 FS $3 FS $4]++' >> "$2"
}

count_sev() { tail -n +2 "$1" | grep -c ",\"$2\"," ; }

write_summary() {   # MODULE TITLE
    local m="$1" title="$2" ind="$OUT/${1}_Indicators.csv" q="$OUT/${1}_Quarantine_Candidates.csv"
    local c h md l i v
    c=$(count_sev "$ind" Critical); h=$(count_sev "$ind" High); md=$(count_sev "$ind" Medium); l=$(count_sev "$ind" Low); i=$(count_sev "$ind" Info)
    if   [[ $c -gt 0 ]]; then v="CRITICAL - confirmed malicious indicator: escalate and contain"
    elif [[ $h -gt 0 ]]; then v="HIGH - active threat or darkweb use found"
    elif [[ $md -gt 0 ]]; then v="MEDIUM - suspicious items to review"
    elif [[ $l -gt 0 ]]; then v="LOW - weak indicators only, review manually"
    else v="NONE - no indicators found"; fi
    {
        echo "EFD - Endpoint Forensics & Detection (Linux): $title"
        echo "=================================================="
        echo "Host        : $HOST"
        echo "Collected   : $(now_iso)"
        echo "Verdict     : $v"
        [[ $m == Malware ]] && echo "Files       : $(wc -l < "$INVENTORY") examined (Malware_FileInventory.csv); ClamAV scan: $SCAN_TYPE"
        [[ $m == Darkweb ]] && echo "IOC file    : ${IOC_FILE:-(none)}; relay list: ${#RELAYS[@]} addresses"
        echo
        echo "Findings by severity"
        printf '  %-9s %s\n' Critical "$c" High "$h" Medium "$md" Low "$l" Info "$i"
        echo
        echo "Findings by category"
        tail -n +2 "$ind" | awk -F'","' '{print $2}' | sort | uniq -c | awk '{printf "  %-11s %s\n", $2, $1}'
        echo
        echo "Quarantine candidates: $(( $(wc -l < "$q") - 1 )) (see ${m}_Quarantine_Candidates.csv)"
        echo
        echo "Top findings"
        tail -n +2 "$ind" | awk -F'","' '$3=="Critical" || $3=="High" {print "  [" $3 "] " $2 ": " $4}' | head -20
        echo
        echo "This collection is read-only. Capture memory and network first, then contain deliberately."
    } > "$OUT/${m}_Summary.txt"
    echo "$v"
}

V_D=""; V_M=""
if [[ $DO_DARKWEB -eq 1 ]]; then
    sort_csv "$TMP/Darkweb_ind.csv" "$OUT/Darkweb_Indicators.csv" 3
    sort_csv "$TMP/Darkweb_q.csv"   "$OUT/Darkweb_Quarantine_Candidates.csv" 4
    V_D="$(write_summary Darkweb 'darkweb summary')"
fi
if [[ $DO_SCAN -eq 1 ]]; then
    sort_csv "$TMP/Malware_ind.csv" "$OUT/Malware_Indicators.csv" 3
    sort_csv "$TMP/Malware_q.csv"   "$OUT/Malware_Quarantine_Candidates.csv" 4
    { echo '"Path","SizeBytes","SHA256","Mode","Owner","LastWriteTimeUtc","RunningPid"'
      while IFS=$'\t' read -r a b c d e f g; do printf '%s,%s,%s,%s,%s,%s,%s\n' "$(csv "$a")" "$(csv "$b")" "$(csv "$c")" "$(csv "$d")" "$(csv "$e")" "$(csv "$f")" "$(csv "$g")"; done < "$INVENTORY"
    } > "$OUT/Malware_FileInventory.csv"
    V_M="$(write_summary Malware 'malware scan summary')"
fi

worst=None
for m in Darkweb Malware; do
    f="$OUT/${m}_Indicators.csv"; [[ -f "$f" ]] || continue
    for s in Info Low Medium High Critical; do [[ $(count_sev "$f" $s) -gt 0 ]] && cur=$s || cur=""; [[ -n "$cur" && $(rank "$cur") -lt $(rank "$worst") ]] && worst=$cur; done
done
{
    echo "EFD - Endpoint Forensics & Detection (Linux): combined verdict"
    echo "Host    : $HOST"
    echo "Verdict : ${worst^^}"
    [[ -n "$V_D" ]] && echo "Darkweb : $V_D"
    [[ -n "$V_M" ]] && echo "Malware : $V_M"
    echo
    echo "Details: Darkweb_Summary.txt, Malware_Summary.txt"
} > "$OUT/EFD_Verdict.txt"

# Process list for the report.
{ echo '"ProcessId","ParentProcessId","User","Name","ExecutablePath","SHA256","CommandLine"'
  while IFS=$'\t' read -r a b c d e f g; do printf '%s,%s,%s,%s,%s,%s,%s\n' "$(csv "$a")" "$(csv "$b")" "$(csv "$c")" "$(csv "$d")" "$(csv "$e")" "$(csv "$f")" "$(csv "$g")"; done < "$PROCS"
} > "$OUT/Processes.csv"
cp "$SOCKS" "$OUT/Sockets.txt"

exec 2>&1
[[ -s "$ERRLOG" ]] || rm -f "$ERRLOG"
( cd "$OUT" && sha256sum -- * > SHA256_Manifest.txt )

col="$C_GRN"; [[ "$worst" == Medium ]] && col="$C_YEL"; [[ "$worst" == High || "$worst" == Critical ]] && col="$C_RED"
echo
echo "${col}[!] EFD combined verdict: ${worst^^}${C_OFF}"
[[ -n "$V_D" ]] && echo "    Darkweb: $V_D"
[[ -n "$V_M" ]] && echo "    Malware: $V_M"
if [[ $DO_ARCHIVE -eq 1 ]]; then
    tar -czf "$OUT.tar.gz" -C "$OUT_ROOT" "$(basename "$OUT")" && \
        echo "${C_GRN}[+] Archive: $OUT.tar.gz  SHA256: $(sha256sum "$OUT.tar.gz" | cut -d' ' -f1)${C_OFF}"
fi
echo "${C_GRN}[+] EFD collection complete: $OUT${C_OFF}"
