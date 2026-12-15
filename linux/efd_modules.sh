#!/usr/bin/env bash
# =============================================================================
#  EFD - Endpoint Forensics & Detection (Linux): the features the Windows
#  Dashboard has, for Linux laptops, desktops and servers. Same output files
#  and columns as the Windows scripts, so the EFD Admin Console reads them the
#  same way.
#
#    sudo efd timeline   [-o DIR] [--days N]      Forensic Timeline
#    sudo efd assess     [-o DIR]                 Vulnerability Assessment (score 0-100)
#    sudo efd threats    [-o DIR] [--sample N]    Threat Hunt (C2, miners, ransomware, rootkits)
#    sudo efd updates    [-o DIR]                 App Updates (pending package updates)
#    sudo efd netdiscover [-o DIR] [--iface IF]   Network Capture: discover devices on the subnet
#
#  Read-only: nothing is killed, deleted, blocked or changed. netdiscover sends
#  ping and ARP to your own subnet only (max /24): only scan networks you own.
# =============================================================================
set -u
set -o pipefail

VERSION="3.6.0"
MODE="${1:-}"; shift || true
OUT_ROOT="/var/lib/efd/cases"; [[ $EUID -eq 0 ]] || OUT_ROOT="$HOME/EFD_Cases"
OUT_PATH=""; DAYS=30; SAMPLE=60; IFACE=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        -o|--output) OUT_ROOT="$2"; shift ;;
        --output-path) OUT_PATH="$2"; shift ;;
        --days) DAYS="$2"; shift ;;
        --sample) SAMPLE="$2"; shift ;;
        --iface) IFACE="$2"; shift ;;
        -h|--help) sed -n 2,17p "$0"; exit 0 ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done
[[ "$DAYS" =~ ^[0-9]+$ ]] || DAYS=30; (( DAYS < 1 )) && DAYS=1; (( DAYS > 365 )) && DAYS=365
[[ "$SAMPLE" =~ ^[0-9]+$ ]] || SAMPLE=60; (( SAMPLE < 10 )) && SAMPLE=10; (( SAMPLE > 600 )) && SAMPLE=600

HOST="$(hostname 2>/dev/null || cat /etc/hostname)"
TS="$(date +%Y%m%d_%H%M%S)"
have() { command -v "$1" >/dev/null 2>&1; }
now_iso() { date -u +%Y-%m-%dT%H:%M:%SZ; }
csv() { local s="${1//\"/\"\"}"; s="${s//$'\n'/ }"; s="${s//$'\r'/}"; printf '"%s"' "$s"; }
row() { local out="" f; for f in "$@"; do out+="$(csv "$f"),"; done; printf '%s\n' "${out%,}"; }
C_RED=$'\e[31m'; C_YEL=$'\e[33m'; C_GRN=$'\e[32m'; C_CYN=$'\e[36m'; C_OFF=$'\e[0m'
[[ -t 1 ]] || { C_RED=""; C_YEL=""; C_GRN=""; C_CYN=""; C_OFF=""; }
info() { echo "${C_CYN}[*] $*${C_OFF}"; }
ok()   { echo "${C_GRN}    [+] $*${C_OFF}"; }
warn() { echo "${C_YEL}    [!] $*${C_OFF}"; }

new_out() { # prefix
    OUT="${OUT_PATH:-$OUT_ROOT/${1}_${HOST}_${TS}}"
    mkdir -p "$OUT" || { echo "Cannot create $OUT" >&2; exit 1; }
    ERRLOG="$OUT/${1}_Errors.txt"
    exec 2> >(tee -a "$ERRLOG" >&2)
    info "EFD $MODE for $HOST (Linux, v$VERSION). Output: $OUT"
    [[ $EUID -eq 0 ]] || warn "Not running as root: some sources are skipped (run with sudo for full results)."
}
manifest() {
    ( cd "$OUT" && { echo '"File","Hash"'; for f in *; do [[ -f "$f" && "$f" != SHA256_Manifest.csv ]] && printf '"%s","%s"\n' "$f" "$(sha256sum -- "$f" | awk '{print toupper($1)}')"; done; } > SHA256_Manifest.csv )
}
sev_rank() { case "$1" in Critical) echo 0;; High) echo 1;; Medium) echo 2;; Low) echo 3;; *) echo 4;; esac; }
verdict_of() { # file with Severity in column $2
    local f="$1" c="$2" s
    for s in Critical High Medium Low; do
        if awk -F'","' -v c="$c" -v s="$s" 'NR>1 {v=$c; gsub(/"/,"",v); if (v==s) found=1} END {exit !found}' "$f" 2>/dev/null; then echo "$s"; return; fi
    done
    echo NONE
}

# Coverage (every check and its result) and findings, shared by assess and threats.
FINDINGS=""; COVER=""; CUR_AREA=""
cover() { row "$CUR_AREA" "$1" "$2" "$3" >> "$COVER"; }

# =============================================================================
#  Forensic Timeline
# =============================================================================
timeline() {
    new_out Timeline
    local T="$OUT/.tl.tmp" since; : > "$T"
    since="$(date -d "-$DAYS days" '+%Y-%m-%d %H:%M:%S')"
    local since_epoch; since_epoch=$(date -d "$since" +%s)
    add() { # epoch source event detail path user severity
        local t="$1"; [[ "$t" =~ ^[0-9]+$ ]] || return 0; (( t < since_epoch )) && return 0
        printf '%s\t%s\n' "$t" "$(row "$(date -u -d "@$t" '+%Y-%m-%d %H:%M:%S')" "$(date -d "@$t" '+%Y-%m-%d %H:%M:%S')" "$2" "$3" "${4:0:600}" "$5" "$6" "$7")" >> "$T"
    }
    jr() { journalctl --no-pager -q -o short-unix --since "$since" "$@" 2>/dev/null; }
    local n

    info "Logons and failed logons (wtmp/btmp, sshd)"
    if have last; then
        while read -r user tty from rest; do
            [[ -z "$user" || "$user" == reboot || "$user" == wtmp ]] && continue
            local ts; ts=$(date -d "$(echo "$rest" | grep -oE '[A-Z][a-z]{2} [A-Z][a-z]{2} +[0-9]+ [0-9:]{8} [0-9]{4}' | head -1)" +%s 2>/dev/null) || continue
            add "$ts" "wtmp" "Logon" "$user on $tty from ${from:-local}" "" "$user" "Info"
        done < <(last -F -w -i 2>/dev/null | head -2000)
    fi
    if [[ $EUID -eq 0 ]] && have lastb; then
        lastb -F -w -i 2>/dev/null | head -3000 | awk '{print $3}' | grep -E '^[0-9a-f.:]+$' | sort | uniq -c | sort -rn | head -10 | while read -r cnt ip; do
            local sev=Low; (( cnt >= 20 )) && sev=High; (( cnt >= 5 && cnt < 20 )) && sev=Medium
            add "$(date +%s)" "btmp" "Failed logons" "$cnt failed logon(s) from $ip (lastb)" "" "" "$sev"
        done
    fi
    if have journalctl; then
        jr _COMM=sshd | grep -E 'Accepted|Failed password|Invalid user' | head -3000 | while read -r ts host proc msg; do
            local sev=Info ev="SSH logon"; [[ "$msg" == *Failed* || "$msg" == *Invalid* ]] && { sev=Low; ev="SSH failed logon"; }
            add "${ts%.*}" "sshd" "$ev" "$msg" "" "$(echo "$msg" | grep -oE 'for (invalid user )?[^ ]+' | awk '{print $NF}')" "$sev"
        done
        info "sudo, su and account changes"
        jr _COMM=sudo | grep 'COMMAND=' | head -2000 | while read -r ts host proc msg; do
            local u; u=$(echo "$msg" | awk '{print $1}'); local sev=Info
            [[ "$msg" =~ (/tmp/|/dev/shm/|base64|curl.*\||wget.*\||chmod\ \+s|nc\ -e|bash\ -i) ]] && sev=High
            add "${ts%.*}" "sudo" "Command as root" "$msg" "" "$u" "$sev"
        done
        jr | grep -E 'useradd|userdel|usermod|groupadd|passwd\[|gpasswd|new user|new group|delete user' | head -500 | while read -r ts host proc msg; do
            add "${ts%.*}" "accounts" "Account change" "$proc $msg" "" "" "Medium"
        done
        info "Services, kernel modules and USB devices"
        jr _PID=1 | grep -E 'Started |Created slice|Reloading' | grep -vE 'session-[0-9]+|user@|Started (Session|User)' | head -800 | while read -r ts host proc msg; do
            add "${ts%.*}" "systemd" "Service started" "$msg" "" "" "Info"
        done
        jr -k | grep -E 'loading out-of-tree module|module verification failed|taints kernel|New USB device found|Product:|usb-storage|Attached SCSI removable' | head -800 | while read -r ts host proc msg; do
            local sev=Info ev="USB device"; [[ "$msg" == *module* || "$msg" == *taints* ]] && { sev=High; ev="Unsigned / out-of-tree kernel module"; }
            add "${ts%.*}" "kernel" "$ev" "$msg" "" "" "$sev"
        done
    else
        for f in /var/log/auth.log /var/log/secure; do
            [[ -r "$f" ]] || continue
            grep -E 'Accepted|Failed password|sudo:.*COMMAND=|useradd|usermod|userdel' "$f" | tail -3000 | while read -r line; do
                local ts; ts=$(date -d "$(echo "$line" | cut -c1-15)" +%s 2>/dev/null) || continue
                local sev=Info; [[ "$line" == *Failed* ]] && sev=Low; [[ "$line" =~ user(add|mod|del) ]] && sev=Medium
                add "$ts" "$(basename "$f")" "Auth event" "$line" "" "" "$sev"
            done
        done
    fi

    info "Package installs and removals"
    for f in /var/log/dpkg.log /var/log/dnf.rpm.log /var/log/pacman.log; do
        [[ -r "$f" ]] || continue
        grep -E ' (install|remove|purge) |Installed:|Erased:|\[ALPM\] (installed|removed|upgraded)' "$f" | tail -1500 | while read -r line; do
            local ts; ts=$(date -d "$(echo "$line" | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9:]{5,8}' | head -1 | tr T ' ')" +%s 2>/dev/null) || continue
            local sev=Info; [[ "$line" =~ (tor|i2pd?|proxychains|torsocks|nmap|hydra|john|hashcat|xmrig|netcat|ncat|socat)[\ :] ]] && sev=Medium
            add "$ts" "packages" "Package change" "$line" "" "" "$sev"
        done
    done

    info "Scheduled tasks (cron, systemd timers) and autostart files changed in the last $DAYS days"
    while IFS= read -r -d '' f; do
        local sev=Medium; grep -qE '(curl|wget).*\|\s*(ba)?sh|base64 -d|/dev/tcp/|/tmp/|/dev/shm/' "$f" 2>/dev/null && sev=High
        add "$(stat -c %Y "$f")" "persistence" "Autostart or schedule changed" "$(head -c 300 "$f" 2>/dev/null | tr '\n' ' ')" "$f" "$(stat -c %U "$f")" "$sev"
    done < <(find /etc/cron* /var/spool/cron /etc/systemd/system /usr/lib/systemd/system /etc/init.d /etc/rc.local /etc/profile.d /etc/xdg/autostart /home/*/.config/autostart /root/.config/autostart /home/*/.config/systemd/user -xdev -type f -newermt "$since" -print0 2>/dev/null)

    info "New executables in temporary and user folders"
    while IFS= read -r -d '' f; do
        local sev=Medium; [[ "$f" == /tmp/* || "$f" == /dev/shm/* || "$f" == /var/tmp/* ]] && sev=High
        add "$(stat -c %Y "$f")" "files" "New executable" "$(file -b "$f" 2>/dev/null | cut -c1-120)" "$f" "$(stat -c %U "$f")" "$sev"
    done < <(find /tmp /var/tmp /dev/shm /home /root -xdev -type f -perm -u+x -newermt "$since" -size -64M -not -path '*/.cache/*' -not -path '*/node_modules/*' -not -path '*/.local/share/Trash/*' -not -path '*/.git/*' -print0 2>/dev/null | head -z -n 1500)
    while IFS= read -r -d '' f; do
        add "$(stat -c %Y "$f")" "files" "New SUID/SGID file" "mode $(stat -c %A "$f")" "$f" "$(stat -c %U "$f")" "High"
    done < <(find / -xdev \( -perm -4000 -o -perm -2000 \) -type f -newermt "$since" -print0 2>/dev/null | head -z -n 300)

    info "Shell history of the last $DAYS days (suspicious commands only)"
    for h in /root/.bash_history /home/*/.bash_history /home/*/.zsh_history /root/.zsh_history; do
        [[ -r "$h" ]] || continue
        local mt; mt=$(stat -c %Y "$h")
        grep -nE '(curl|wget)[^|]*\|\s*(ba)?sh|base64 -d|/dev/tcp/|nc -e|ncat -e|chmod \+s|history -c|unset HISTFILE|rm -rf /var/log|xmrig|\.onion|torsocks|proxychains|iptables -F|setenforce 0' "$h" 2>/dev/null | tail -200 | while IFS=: read -r ln cmd; do
            add "$mt" "history" "Suspicious shell command" "line $ln: $cmd" "$h" "$(stat -c %U "$h")" "High"
        done
    done

    { echo '"TimeUtc","TimeLocal","Source","Event","Detail","Path","User","Severity"'; sort -t$'\t' -k1,1nr "$T" | cut -f2-; } > "$OUT/Timeline.csv"
    # Findings for the console: every Medium and above event.
    { echo '"TimeUtc","Category","Severity","Indicator","Evidence","Path","ProcessId","RemoteAddress","Action"'
      sort -t$'\t' -k1,1nr "$T" | cut -f2- | awk -F'","' '$8 ~ /^(Critical|High|Medium)"?$/ {print}' | while IFS= read -r l; do
        local f; IFS=$'\x1f' read -r -a f < <(echo "$l" | sed 's/^"//; s/"$//; s/","/\x1f/g')
        row "${f[0]}" "Timeline/${f[2]}" "${f[7]}" "${f[3]}: ${f[4]:0:200}" "${f[4]}" "${f[5]}" "" "" "Review the event; if it was not you or an administrator, contain the account or file (EFD Respond)."
      done; } > "$OUT/Timeline_Indicators.csv"
    rm -f "$T"
    n=$(( $(wc -l < "$OUT/Timeline.csv") - 1 ))
    {
        echo "EFD - Endpoint Forensics & Detection: forensic timeline (Linux)"
        echo "==============================================================="
        echo "Host      : $HOST"
        echo "Collected : $(now_iso)"
        echo "Range     : last $DAYS day(s) (since $since)"
        echo "Events    : $n"
        echo "Verdict   : $(verdict_of "$OUT/Timeline.csv" 8)"
        echo
        echo "Events by source"
        awk -F'","' 'NR>1 {print $3}' "$OUT/Timeline.csv" | sort | uniq -c | sort -rn | sed 's/^/  /'
        echo
        echo "Events by severity"
        awk -F'","' 'NR>1 {gsub(/"/,"",$8); print $8}' "$OUT/Timeline.csv" | sort | uniq -c | sort -rn | sed 's/^/  /'
    } > "$OUT/Timeline_Summary.txt"
    manifest
    ok "Timeline.csv: $n event(s). Output: $OUT"
}

# =============================================================================
#  Vulnerability Assessment
# =============================================================================
assess() {
    new_out Assessment
    FINDINGS="$OUT/.find.tmp"; COVER="$OUT/Assessment_Coverage.csv"; : > "$FINDINGS"
    echo '"Area","Check","Result","Detail"' > "$COVER"
    local PASSED=()
    find_() { # category severity indicator evidence fix owasp check [bump] [path] [confidence]
        local base; case "$2" in Critical) base=95;; High) base=80;; Medium) base=55;; Low) base=25;; *) base=0;; esac
        local risk=$(( base + ${8:-0} )); (( risk > 100 )) && risk=100
        printf '%s\t%s\n' "$(sev_rank "$2")" "$(row "$(now_iso)" "$1" "$2" "${10:-95}" "$3" "$4" "${9:-}" "$5" "$risk" "$6" "$7")" >> "$FINDINGS"
        cover "$7" "Finding" "[$2] $3"
    }
    pass() { PASSED+=("$1"); cover "$1" "Pass" "$1"; }
    skipc() { cover "$1" "Skipped" "$2"; }

    CUR_AREA="Patch"; info "Pending security updates and kernel"
    local upd=0 secu=0
    if have apt-get; then
        upd=$(apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | grep -c '^Inst ')
        secu=$(apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | grep '^Inst ' | grep -ci 'security')
    elif have dnf; then
        upd=$(dnf -q check-update 2>/dev/null | grep -cE '^[A-Za-z0-9]')
        secu=$(dnf -q updateinfo list --security 2>/dev/null | grep -c .)
    elif have pacman; then upd=$(pacman -Qu 2>/dev/null | wc -l)
    fi
    if (( secu > 0 )); then find_ Patch High "$secu security update(s) not installed ($upd update(s) in total)" "package manager simulation" "Install updates now: sudo apt upgrade (Debian/Ubuntu) or sudo dnf upgrade --security (Fedora/RHEL)." A03 "Security updates" 5
    elif (( upd > 20 )); then find_ Patch Medium "$upd package update(s) not installed" "package manager simulation" "Install the pending updates and enable automatic security updates." A03 "Security updates"
    else pass "Security updates: none pending ($upd update(s) in total)"; fi
    if [[ -f /var/run/reboot-required ]]; then find_ Patch Medium "A reboot is required to finish updates (new kernel or libraries not active)" "/var/run/reboot-required" "Reboot the computer at the next opportunity." A03 "Reboot pending" 0 /var/run/reboot-required
    else pass "No reboot pending"; fi
    if have apt-get; then
        if dpkg -l unattended-upgrades 2>/dev/null | grep -q '^ii' && grep -qsE 'Unattended-Upgrade "1"' /etc/apt/apt.conf.d/20auto-upgrades; then pass "Automatic security updates on"
        else find_ Patch Low "Automatic security updates are off" "unattended-upgrades not enabled" "sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades" A03 "Automatic updates"; fi
    fi
    if [[ -r /etc/os-release ]]; then
        . /etc/os-release
        local eol=""
        case "${ID:-}-${VERSION_ID:-}" in
            ubuntu-14.04|ubuntu-16.04|ubuntu-18.04|ubuntu-20.10|ubuntu-21.*|ubuntu-22.10|ubuntu-23.*|debian-8|debian-9|debian-10|centos-7|centos-8|fedora-3[0-9]) eol=1 ;;
        esac
        if [[ -n "$eol" ]]; then find_ Patch High "Unsupported Linux release: ${PRETTY_NAME:-$ID $VERSION_ID} (no more security updates)" "/etc/os-release" "Upgrade to a supported release." A03 "Supported OS" 5
        else pass "OS release supported: ${PRETTY_NAME:-unknown}"; fi
    fi

    CUR_AREA="Hardening"; info "Firewall, SSH, kernel hardening"
    local fw=""
    if have ufw && ufw status 2>/dev/null | grep -q 'Status: active'; then fw=ufw
    elif have firewall-cmd && firewall-cmd --state 2>/dev/null | grep -q running; then fw=firewalld
    elif have nft && [[ $(nft list ruleset 2>/dev/null | grep -c 'hook input') -gt 0 ]]; then fw=nftables
    elif have iptables && [[ $(iptables -S INPUT 2>/dev/null | grep -vc '^-P INPUT ACCEPT') -gt 0 ]]; then fw=iptables; fi
    if [[ -n "$fw" ]]; then pass "Firewall active ($fw)"
    elif [[ $EUID -ne 0 ]]; then skipc "Firewall" "needs root to read the firewall rules"
    else find_ Hardening High "No host firewall is active" "ufw/firewalld/nftables/iptables" "Enable a firewall: sudo ufw default deny incoming && sudo ufw enable (allow only the services you need)." A02 "Firewall" 5; fi
    local sshd_t=""
    if have sshd && [[ $EUID -eq 0 ]]; then sshd_t=$(sshd -T 2>/dev/null); fi
    [[ -z "$sshd_t" && -r /etc/ssh/sshd_config ]] && sshd_t=$(grep -hvE '^\s*#' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | tr 'A-Z' 'a-z')
    if [[ -n "$sshd_t" ]] && (systemctl is-active -q ssh 2>/dev/null || systemctl is-active -q sshd 2>/dev/null); then
        if echo "$sshd_t" | grep -qE '^permitrootlogin\s+yes'; then find_ Authentication High "SSH allows root to log in with a password" "sshd: PermitRootLogin yes" "Set PermitRootLogin no (or prohibit-password) in /etc/ssh/sshd_config and restart sshd." A07 "SSH root login" 5 /etc/ssh/sshd_config
        else pass "SSH root password logon disabled"; fi
        if echo "$sshd_t" | grep -qE '^passwordauthentication\s+yes'; then find_ Authentication Medium "SSH accepts passwords (brute-force target)" "sshd: PasswordAuthentication yes" "Use SSH keys and set PasswordAuthentication no." A07 "SSH passwords" 0 /etc/ssh/sshd_config 85
        else pass "SSH password logon disabled"; fi
        if echo "$sshd_t" | grep -qE '^permitemptypasswords\s+yes'; then find_ Authentication Critical "SSH allows empty passwords" "sshd: PermitEmptyPasswords yes" "Set PermitEmptyPasswords no and restart sshd." A07 "SSH empty passwords" 5 /etc/ssh/sshd_config; fi
    else pass "SSH server not running"; fi
    local k v want
    for kv in "kernel.randomize_va_space=2" "net.ipv4.tcp_syncookies=1" "kernel.kptr_restrict=1" "kernel.dmesg_restrict=1" "fs.protected_symlinks=1" "fs.protected_hardlinks=1" "net.ipv4.conf.all.accept_redirects=0" "net.ipv4.conf.all.send_redirects=0"; do
        k=${kv%=*}; want=${kv#*=}; v=$(sysctl -n "$k" 2>/dev/null) || continue
        if [[ "$v" -ge "$want" && "$want" != 0 ]] || [[ "$want" == 0 && "$v" == 0 ]]; then pass "Kernel setting $k = $v"
        else find_ Hardening Low "Kernel hardening setting $k is $v (recommended $want)" "sysctl $k" "Add '$k = $want' to /etc/sysctl.d/99-efd.conf and run sudo sysctl --system." A02 "Kernel hardening"; fi
    done
    if [[ "$(sysctl -n net.ipv4.ip_forward 2>/dev/null)" == 1 ]] && ! have docker && ! have podman && ! have libvirtd; then
        find_ Hardening Low "IP forwarding is on (this computer routes traffic)" "net.ipv4.ip_forward = 1" "Turn it off unless this computer is a router: net.ipv4.ip_forward = 0" A02 "IP forwarding"; fi
    if have aa-status && aa-status --enabled 2>/dev/null; then pass "AppArmor enabled"
    elif have getenforce && [[ "$(getenforce 2>/dev/null)" == Enforcing ]]; then pass "SELinux enforcing"
    elif have getenforce && [[ "$(getenforce 2>/dev/null)" =~ Permissive|Disabled ]]; then find_ Hardening Medium "SELinux is $(getenforce)" "getenforce" "Set SELINUX=enforcing in /etc/selinux/config and reboot." A02 "Mandatory access control"
    else find_ Hardening Low "No mandatory access control (AppArmor/SELinux) active" "aa-status / getenforce" "Enable AppArmor (Debian/Ubuntu) or SELinux (Fedora/RHEL)." A02 "Mandatory access control" 0 "" 70; fi
    if lsblk -o TYPE 2>/dev/null | grep -q crypt; then pass "Disk encryption (LUKS) in use"
    else find_ Hardening Medium "The system disk is not encrypted (a lost or stolen laptop exposes all data)" "lsblk: no crypt device" "Use full-disk encryption (LUKS) when you reinstall, or encrypt the home folder." A04 "Disk encryption" 0 "" 75; fi

    CUR_AREA="AccessControl"; info "Accounts, sudo and file permissions"
    if [[ -r /etc/shadow ]]; then
        local empty; empty=$(awk -F: '($2=="") {print $1}' /etc/shadow | paste -sd, -)
        [[ -n "$empty" ]] && find_ AccessControl Critical "Account(s) without a password: $empty" "/etc/shadow" "Set a password or lock the account: sudo passwd -l <user>." A07 "Empty passwords" 5 /etc/shadow || pass "No accounts without a password"
    else skipc "Empty passwords" "needs root to read /etc/shadow"; fi
    local uid0; uid0=$(awk -F: '($3==0 && $1!="root") {print $1}' /etc/passwd | paste -sd, -)
    [[ -n "$uid0" ]] && find_ AccessControl Critical "Extra account(s) with root rights (UID 0): $uid0" "/etc/passwd" "Remove the account or give it a normal UID; only root should have UID 0." A01 "UID 0 accounts" 5 /etc/passwd || pass "Only root has UID 0"
    local nopw; nopw=$(grep -rhsE '^[^#].*NOPASSWD' /etc/sudoers /etc/sudoers.d/ 2>/dev/null | head -5 | paste -sd';' -)
    [[ -n "$nopw" ]] && find_ AccessControl Medium "sudo without password is allowed: $nopw" "/etc/sudoers*" "Remove NOPASSWD unless an automated service really needs it (limit it to one command)." A01 "sudo NOPASSWD" 0 /etc/sudoers 85 || pass "sudo always asks for a password"
    local ww; ww=$(find /etc /usr/local/bin /usr/local/sbin /usr/bin /usr/sbin -xdev -type f -perm -0002 2>/dev/null | head -10 | paste -sd' ' -)
    [[ -n "$ww" ]] && find_ AccessControl High "World-writable system file(s): $ww" "find -perm -0002" "chmod o-w on each file." A01 "World-writable files" 5 || pass "No world-writable system files"
    local suid_odd; suid_odd=$(find / -xdev -perm -4000 -type f 2>/dev/null | grep -vE '^/(usr/)?(s?bin|lib(exec)?|lib64)/|^/snap/|^/opt/google/chrome' | head -10 | paste -sd' ' -)
    [[ -n "$suid_odd" ]] && find_ AccessControl High "SUID program(s) outside system folders: $suid_odd" "find -perm -4000" "Check each one; remove the SUID bit (chmod u-s) if it is not needed." A01 "Unusual SUID" 5 || pass "No SUID programs outside system folders"
    for f in /etc/passwd /etc/shadow /etc/sudoers; do
        [[ -e "$f" ]] || continue
        local m; m=$(stat -c %a "$f")
        case "$f" in /etc/passwd) [[ "$m" -le 644 ]] && continue ;; *) [[ "$m" -le 640 ]] && continue ;; esac
        find_ AccessControl High "$f has loose permissions ($m)" "stat $f" "chmod $( [[ $f == /etc/passwd ]] && echo 644 || echo 640 ) $f" A01 "Sensitive file permissions" 5 "$f"
    done

    CUR_AREA="ExposedService"; info "Listening services"
    if have ss; then
        local risky="21:FTP 23:Telnet 25:SMTP 111:rpcbind 139:SMB 445:SMB 512:rexec 513:rlogin 514:rsh 2049:NFS 3306:MySQL 5432:PostgreSQL 5900:VNC 6379:Redis 9200:Elasticsearch 11211:memcached 27017:MongoDB 2375:Docker-API"
        local found=0 pr
        for pr in $risky; do
            local port=${pr%%:*} name=${pr#*:}
            if ss -Hltn "( sport = :$port )" 2>/dev/null | awk '{print $4}' | grep -qvE '^(127\.|\[::1\]|::1)'; then
                local sev=Medium; [[ "$port" =~ ^(23|512|513|514|2375|6379|9200|11211|27017)$ ]] && sev=High
                find_ ExposedService "$sev" "$name (port $port) is reachable from the network" "ss -ltn" "Stop the service if unused, bind it to 127.0.0.1, or allow it only from trusted addresses in the firewall." A02 "Exposed services" 0 "" 85
                found=1
            fi
        done
        (( found == 0 )) && pass "No risky services listening on the network"
    else skipc "Exposed services" "ss not installed"; fi

    CUR_AREA="Logging"; info "Logging and auditing"
    if systemctl is-active -q systemd-journald 2>/dev/null || systemctl is-active -q rsyslog 2>/dev/null; then pass "System logging active"
    else find_ Logging Medium "No system logging service is running" "journald/rsyslog" "Start systemd-journald or rsyslog so events are recorded." A09 "System logging"; fi
    if systemctl is-active -q auditd 2>/dev/null; then pass "auditd running"
    else find_ Logging Low "auditd is not running (no detailed audit trail)" "systemctl is-active auditd" "sudo apt install auditd (or dnf install audit) && sudo systemctl enable --now auditd" A09 "Audit daemon" 0 "" 80; fi
    if [[ -d /var/log/journal ]] || grep -qsE '^Storage=persistent' /etc/systemd/journald.conf; then pass "Persistent journal"
    else find_ Logging Low "The journal is not kept across reboots" "/var/log/journal missing" "sudo mkdir -p /var/log/journal && sudo systemctl restart systemd-journald" A09 "Persistent logs"; fi

    CUR_AREA="Authentication"; info "Brute force (last 24 h)"
    if have journalctl; then
        local burst; burst=$(journalctl --no-pager -q --since "-24h" _COMM=sshd 2>/dev/null | grep -oE 'Failed password .* from [0-9a-f.:]+' | awk '{print $NF}' | sort | uniq -c | sort -rn | awk '$1>=20' | head -5)
        if [[ -n "$burst" ]]; then
            while read -r c ip; do find_ Authentication High "SSH brute force: $c failed logons from $ip in 24 h" "journal sshd" "Block the address (ufw deny from $ip), use SSH keys only and install fail2ban." A07 "Brute force" 5 "" 85; done <<< "$burst"
        else pass "No SSH brute-force bursts in 24 h"; fi
    else skipc "Brute force" "journalctl not available"; fi

    # Score and outputs (same files as EFD_Assess.ps1).
    local c h m l
    c=$(grep -c $'^0\t' "$FINDINGS"); h=$(grep -c $'^1\t' "$FINDINGS"); m=$(grep -c $'^2\t' "$FINDINGS"); l=$(grep -c $'^3\t' "$FINDINGS")
    local penalty=$(( c*22 + h*10 + m*4 + l )) score; score=$(( 100 - penalty )); (( score < 0 )) && score=0
    local grade; if (( score >= 90 )); then grade=A; elif (( score >= 75 )); then grade=B; elif (( score >= 60 )); then grade=C; elif (( score >= 40 )); then grade=D; else grade=F; fi
    { echo '"TimeUtc","Category","Severity","Confidence","Indicator","Evidence","Path","Action","RiskScore","Owasp","Check"'; sort -t$'\t' -k1,1n "$FINDINGS" | cut -f2-; } > "$OUT/Assessment_Indicators.csv"
    rm -f "$FINDINGS"
    local cp cf cs ce
    cp=$(grep -c '","Pass","' "$COVER"); cf=$(grep -c '","Finding","' "$COVER"); cs=$(grep -c '","Skipped","' "$COVER"); ce=$(grep -c '","Error","' "$COVER")
    local verdict; if (( c )); then verdict="CRITICAL - severe weaknesses: fix today"; elif (( h )); then verdict="HIGH - important weaknesses to fix this week"; elif (( m )); then verdict="MEDIUM - hardening needed"; elif (( l )); then verdict="LOW - minor improvements"; else verdict="NONE - no weaknesses found"; fi
    local passed_json; passed_json=$(printf '%s\n' "${PASSED[@]}" | sed 's/\\/\\\\/g; s/"/\\"/g; s/.*/"&"/' | paste -sd, -)
    printf '{"score":%d,"grade":"%s","critical":%d,"high":%d,"medium":%d,"low":%d,"outdatedApps":0,"passed":[%s],"checksPassed":%d,"checksFailed":%d,"checksSkipped":%d,"checksError":%d,"collected":"%s","llm":"","os":"linux"}\n' \
        "$score" "$grade" "$c" "$h" "$m" "$l" "$passed_json" "$cp" "$cf" "$cs" "$ce" "$(now_iso)" > "$OUT/Assessment_Score.json"
    {
        echo "EFD - Endpoint Forensics & Detection: vulnerability assessment (Linux)"
        echo "======================================================================="
        echo "Host        : $HOST"
        echo "Collected   : $(now_iso) UTC"
        echo "Score       : $score/100 (grade $grade)"
        echo "Verdict     : $verdict"
        echo "Scope       : this computer only, read-only (no exploitation, no network scanning)"
        echo "Checks      : $cp passed, $cf found a weakness, $cs skipped, $ce could not run (see Assessment_Coverage.csv); root $([[ $EUID -eq 0 ]] && echo True || echo False)"
        echo
        echo "Findings by severity"
        printf '  %-9s %s\n' Critical "$c" High "$h" Medium "$m" Low "$l"
        echo
        echo "AI analyst (built-in, offline)"
        echo "  Security score $score/100 (grade $grade). $c critical, $h high, $m medium and $l low finding(s)."
        if (( c + h )); then echo "  Fix the critical and high findings first: they are the ones attackers use to get in or to spread."; fi
        echo "  Do these first (highest risk first):"
        awk -F'","' 'NR>1 && NR<=9 {gsub(/"/,"",$3); printf "    %d. [%s, risk %s] %s. Fix: %s\n", NR-1, $3, $9, $5, $8}' "$OUT/Assessment_Indicators.csv"
        echo
        echo "Passed checks (${#PASSED[@]})"
        printf '  OK  %s\n' "${PASSED[@]}"
    } > "$OUT/Assessment_Summary.txt"
    manifest
    ok "Assessment score $score/100 (grade $grade): $verdict. See Assessment_Summary.txt"
}

# =============================================================================
#  Threat Hunt
# =============================================================================
threats() {
    new_out Threats
    FINDINGS="$OUT/.find.tmp"; COVER="$OUT/Threats_Coverage.csv"; : > "$FINDINGS"
    echo '"Area","Check","Result","Detail"' > "$COVER"
    hit() { # category severity indicator evidence signals path pid remote action confidence
        printf '%s\t%s\n' "$(sev_rank "$2")" "$(row "$(now_iso)" "$1" "$2" "${10:-60}" "$3" "$4" "$5" "$6" "$7" "$8" "$9" "$CUR_AREA")" >> "$FINDINGS"
    }
    local before
    chk() { CUR_AREA="$1"; before=$(wc -l < "$FINDINGS"); info "$1"; }
    done_() { local n=$(( $(wc -l < "$FINDINGS") - before )); (( n > 0 )) && cover "$CUR_AREA" Finding "$n finding(s)" || cover "$CUR_AREA" Pass "nothing found"; }

    chk "C2 beaconing (regular connections over ${SAMPLE}s)"
    if have ss; then
        local samples=$(( SAMPLE / 5 )); (( samples < 2 )) && samples=2
        local S="$OUT/.ss.tmp"; : > "$S"
        for ((i=0; i<samples; i++)); do ss -Htnp state established 2>/dev/null | awk -v t="$i" '{print t" "$4" "$5" "$6}' >> "$S"; sleep 5; done
        # A remote endpoint seen in most samples on a new source port each time = periodic re-connection (beacon).
        awk '{key=$3; if (!((key, $1) in seen)) {seen[key, $1]=1; ns[key]++}; if (!((key, $2) in src)) {src[key, $2]=1; nsrc[key]++}; proc[key]=$4}
             END {for (k in ns) if (ns[k]>=3 && nsrc[k]>=3) print k"\t"ns[k]"\t"nsrc[k]"\t"proc[k]}' "$S" 2>/dev/null |
        while IFS=$'\t' read -r k n s p; do
            local ra=${k%:*} rp=${k##*:} pid; pid=$(echo "$p" | grep -oE 'pid=[0-9]+' | head -1 | cut -d= -f2)
            [[ "$ra" =~ ^(127\.|::1|\[::1\]) ]] && continue
            local sev=Medium conf=55; [[ " 4444 1337 31337 6667 8443 9001 9030 50050 " == *" $rp "* ]] && { sev=High; conf=75; }
            hit C2Beacon "$sev" "Regular re-connection to $ra:$rp ($s new connections in $n of $samples samples)" "ss sampling every 5 s" "periodic connection" "$(readlink -f /proc/$pid/exe 2>/dev/null)" "$pid" "$ra" "Check the process; if unknown, block $ra and contain the process." "$conf"
        done
        rm -f "$S"
        ss -Htnp state established 2>/dev/null | awk '{print $5" "$6}' | while read -r peer p; do
            local rp=${peer##*:}
            [[ " 4444 1337 31337 6667 9001 9030 9050 9150 50050 3333 5555 7777 14444 " == *" $rp "* ]] || continue
            local pid; pid=$(echo "$p" | grep -oE 'pid=[0-9]+' | head -1 | cut -d= -f2)
            local cat=C2Beacon; [[ " 3333 5555 7777 14444 " == *" $rp "* ]] && cat=CryptoMiner
            [[ " 9001 9030 9050 9150 " == *" $rp "* ]] && cat=Darkweb
            hit "$cat" Medium "Connection to port $rp ($cat port): $peer" "ss -tnp" "suspicious port" "$(readlink -f /proc/$pid/exe 2>/dev/null)" "$pid" "${peer%:*}" "Identify the program; block the address if it is not expected." 50
        done
    else cover "$CUR_AREA" Skipped "ss not installed"; fi
    done_

    chk "Reverse shells and suspicious command lines"
    for d in /proc/[0-9]*; do
        local pid=${d#/proc/} cmd; cmd=$(tr '\0' ' ' < "$d/cmdline" 2>/dev/null) || continue
        [[ -z "$cmd" ]] && continue
        if [[ "$cmd" =~ (bash|sh)\ -i\ .*\>\&\ */dev/tcp/|/dev/tcp/[0-9]|nc\ (-e|-c)\ |ncat\ .*(-e|--exec)|socat\ .*exec:|python[0-9.]*\ -c\ .*socket.*connect|perl\ -e\ .*socket|php\ -r\ .*fsockopen|mkfifo\ /tmp/.*\|\ *nc ]]; then
            hit Malware High "Reverse shell command line (PID $pid)" "${cmd:0:300}" "reverse shell pattern" "$(readlink -f $d/exe 2>/dev/null)" "$pid" "" "Kill the process and find how it started (Forensic Timeline)." 85
        elif [[ "$cmd" =~ (curl|wget)\ [^|]*\|\ *(ba)?sh|base64\ -d\ *\|\ *(ba)?sh|echo\ [A-Za-z0-9+/=]{60,}\ *\|\ *base64 ]]; then
            hit Malware Medium "Download-and-run command line (PID $pid)" "${cmd:0:300}" "download|sh" "$(readlink -f $d/exe 2>/dev/null)" "$pid" "" "Check what was downloaded and run." 65
        fi
        local exe; exe=$(readlink "$d/exe" 2>/dev/null)
        if [[ "$exe" == *" (deleted)" ]]; then
            hit Malware Medium "Process runs from a deleted file (PID $pid): ${exe% (deleted)}" "/proc/$pid/exe" "deleted binary" "${exe% (deleted)}" "$pid" "" "Copy /proc/$pid/exe for analysis, then stop the process." 60
        elif [[ "$exe" =~ ^/(tmp|dev/shm|var/tmp)/ ]]; then
            hit Malware High "Process runs from a temporary folder (PID $pid): $exe" "/proc/$pid/exe" "temp-folder binary" "$exe" "$pid" "" "Stop the process and quarantine the file." 75
        fi
    done
    done_

    chk "Crypto miners"
    ps -eo pid=,pcpu=,comm=,args= 2>/dev/null | while read -r pid cpu comm args; do
        if [[ "$comm $args" =~ (xmrig|xmr-stak|minerd|cpuminer|ethminer|nbminer|t-rex|lolminer|phoenixminer|stratum\+tcp|stratum\+ssl|--donate-level|-o\ pool\.|nicehash|monero) ]]; then
            hit CryptoMiner High "Crypto miner running: $comm (PID $pid, CPU $cpu%)" "${args:0:300}" "miner name/pool in command line" "$(readlink -f /proc/$pid/exe 2>/dev/null)" "$pid" "" "Stop the process, remove its file and its autostart, and change passwords." 85
        elif awk "BEGIN {exit !($cpu > 90)}" && [[ ! "$comm" =~ ^(gcc|cc1|make|cargo|rustc|ffmpeg|java|node|python|dotnet|chrome|firefox|Xorg|gnome-shell|kwin|apt|dpkg|dnf)$ ]]; then
            hit CryptoMiner Low "Process uses over 90% CPU: $comm (PID $pid)" "${args:0:200}" "high CPU only" "$(readlink -f /proc/$pid/exe 2>/dev/null)" "$pid" "" "Check that this program is expected." 30
        fi
    done
    done_

    chk "Ransomware traces (notes, encrypted extensions)"
    local notes; notes=$(find /home /root /srv /var/www -xdev -maxdepth 4 -type f \( -iname '*readme*decrypt*' -o -iname '*how_to_*decrypt*' -o -iname '*restore*files*' -o -iname '*recover*files*.txt' -o -iname '*_readme.txt' -o -iname 'readme_for_decrypt*' \) -mtime -30 2>/dev/null | head -10)
    [[ -n "$notes" ]] && while read -r f; do hit Ransomware High "Possible ransom note: $f" "$(head -c 200 "$f" | tr '\n' ' ')" "ransom-note name" "$f" "" "" "Isolate the computer (EFD Respond > Isolate) and check for encrypted files." 70; done <<< "$notes"
    local enc; enc=$(find /home /root /srv -xdev -maxdepth 5 -type f -mtime -2 \( -iname '*.locked' -o -iname '*.encrypted' -o -iname '*.crypt' -o -iname '*.lockbit' -o -iname '*.akira' -o -iname '*.royal' -o -iname '*.blackcat' -o -iname '*.enc' \) 2>/dev/null | head -200 | wc -l)
    (( enc >= 20 )) && hit Ransomware Critical "$enc files with ransomware extensions changed in the last 2 days" "find -mtime -2" "encrypted extensions" "" "" "" "Isolate the computer now, stop unknown processes and restore from backup." 85
    done_

    chk "Rootkits and stealth (LD_PRELOAD, hidden processes, kernel taint)"
    if [[ -s /etc/ld.so.preload ]]; then hit Rootkit High "/etc/ld.so.preload is set: $(tr '\n' ' ' < /etc/ld.so.preload)" "/etc/ld.so.preload" "library preload" /etc/ld.so.preload "" "" "Check the listed libraries; userland rootkits use this file." 80; fi
    for d in /proc/[0-9]*; do
        grep -qsa 'LD_PRELOAD=' "$d/environ" 2>/dev/null && { hit Rootkit Medium "Process with LD_PRELOAD (PID ${d#/proc/}): $(tr '\0' '\n' < $d/environ | grep -a LD_PRELOAD= | head -1)" "/proc/${d#/proc/}/environ" "LD_PRELOAD" "$(readlink -f $d/exe 2>/dev/null)" "${d#/proc/}" "" "Check the preloaded library." 55; break; }
    done
    local psn procn; psn=$(ps -e --no-headers 2>/dev/null | wc -l); procn=$(ls -d /proc/[0-9]* 2>/dev/null | wc -l)
    (( procn - psn > 15 )) && hit Rootkit Medium "$((procn - psn)) process(es) visible in /proc but not in ps" "ps vs /proc" "hidden processes" "" "" "" "Run a rootkit checker (rkhunter, chkrootkit) from trusted media." 45
    local taint; taint=$(cat /proc/sys/kernel/tainted 2>/dev/null || echo 0)
    (( taint & 12288 )) && hit Rootkit Medium "Kernel tainted by an unsigned or out-of-tree module (taint $taint)" "/proc/sys/kernel/tainted" "kernel taint" "" "" "" "List modules (lsmod) and check unknown ones (modinfo)." 50
    done_

    chk "AI / LLM tools, local models and exposed API keys"
    for p in ollama lmstudio llama-server text-generation gpt4all; do pgrep -x "$p" >/dev/null 2>&1 && hit AI Info "Local AI tool running: $p" "pgrep" "AI tool" "" "$(pgrep -x $p | head -1)" "" "Make sure its API is not reachable from the network." 90; done
    ss -Hltn 2>/dev/null | awk '{print $4}' | grep -E ':(11434|1234|8080)$' | grep -vE '^(127\.|\[::1\])' | while read -r a; do hit AI Medium "AI model API reachable from the network: $a" "ss -ltn" "exposed AI API" "" "" "" "Bind it to 127.0.0.1 or allow only trusted addresses." 60; done
    grep -rIlsE 'sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{40,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}' /home/*/.bashrc /home/*/.zshrc /home/*/.profile /home/*/.env /home/*/*/.env /root/.bashrc /root/.env 2>/dev/null | head -10 | while read -r f; do
        hit CredentialTheft Medium "API key stored in plain text: $f" "pattern match (key not shown)" "exposed key" "$f" "" "" "Move the key to a secret store and rotate it." 70
    done
    done_

    chk "Darkweb and anonymity tools"
    for p in tor i2pd i2prouter obfs4proxy snowflake-client torsocks proxychains proxychains4; do
        pgrep -x "$p" >/dev/null 2>&1 && hit Darkweb Medium "Anonymity tool running: $p" "pgrep" "Tor/I2P" "$(readlink -f /proc/$(pgrep -x $p | head -1)/exe 2>/dev/null)" "$(pgrep -x $p | head -1)" "" "Check that Tor/I2P use is allowed on this computer." 80
    done
    done_

    { echo '"TimeUtc","Category","Severity","Confidence","Indicator","Evidence","Signals","Path","ProcessId","RemoteAddress","Action","Check"'; sort -t$'\t' -k1,1n "$FINDINGS" | cut -f2-; } > "$OUT/Threats_Indicators.csv"
    rm -f "$FINDINGS"
    local v; v=$(verdict_of "$OUT/Threats_Indicators.csv" 3)
    {
        echo "EFD - Endpoint Forensics & Detection: threat hunt (Linux)"
        echo "========================================================="
        echo "Host      : $HOST"
        echo "Collected : $(now_iso)"
        echo "Verdict   : $v"
        echo "Findings  : $(( $(wc -l < "$OUT/Threats_Indicators.csv") - 1 ))"
        echo
        echo "Findings by category"
        awk -F'","' 'NR>1 {print $2" ("$3")"}' "$OUT/Threats_Indicators.csv" | sort | uniq -c | sort -rn | sed 's/^/  /'
        echo
        echo "Checks"
        awk -F'","' 'NR>1 {r=$3; c=$2; gsub(/"/,"",r); print "  "r"  "c}' "$COVER"
    } > "$OUT/Threats_Summary.txt"
    echo "$v" > "$OUT/EFD_Verdict.txt"
    manifest
    ok "Threat hunt verdict: $v. See Threats_Summary.txt"
}

# =============================================================================
#  App Updates
# =============================================================================
updates() {
    new_out Software
    info "Installed packages"
    {
        echo '"Name","Version","Publisher","InstallDate","Location","Scope"'
        if have dpkg-query; then dpkg-query -W -f='${Package}\t${Version}\t${Maintainer}\n' 2>/dev/null | while IFS=$'\t' read -r n v p; do row "$n" "$v" "$p" "" "" "system"; done
        elif have rpm; then rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\t%{INSTALLTIME:date}\n' 2>/dev/null | while IFS=$'\t' read -r n v p d; do row "$n" "$v" "$p" "$d" "" "system"; done
        elif have pacman; then pacman -Q 2>/dev/null | while read -r n v; do row "$n" "$v" "" "" "" "system"; done; fi
        have flatpak && flatpak list --app --columns=application,version,origin 2>/dev/null | while IFS=$'\t' read -r n v o; do row "$n" "$v" "$o" "" "" "flatpak"; done
        have snap && snap list 2>/dev/null | tail -n +2 | while read -r n v r t p rest; do row "$n" "$v" "$p" "" "" "snap"; done
    } > "$OUT/Installed_Software.csv"
    info "Pending updates"
    local U="$OUT/.u.tmp"; : > "$U"
    if have apt-get; then
        apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | sed -nE 's/^Inst ([^ ]+) (\[([^]]*)\] )?\(([^ ]+) ([^)]*)\).*/\1\t\3\t\4\t\5/p' >> "$U"
    elif have dnf; then
        dnf -q check-update 2>/dev/null | awk 'NF==3 && $1 ~ /\./ {split($1,a,"."); print a[1]"\t\t"$2"\t"$3}' >> "$U"
    elif have pacman && have checkupdates; then
        checkupdates 2>/dev/null | awk '{print $1"\t"$2"\t"$4"\t"}' >> "$U"
    fi
    have flatpak && flatpak remote-ls --updates --app --columns=application,version 2>/dev/null | awk -F'\t' '{print $1"\t\t"$2"\tflatpak"}' >> "$U"
    { echo '"Name","InstalledVersion","AvailableVersion","Source","Security","UpdateCommand"'
      while IFS=$'\t' read -r n cur av src; do
          local sec=No; [[ "$src" == *security* ]] && sec=Yes
          local cmd; if have apt-get; then cmd="sudo apt install --only-upgrade $n"; elif have dnf; then cmd="sudo dnf upgrade $n"; elif have pacman; then cmd="sudo pacman -S $n"; fi
          [[ "$src" == flatpak ]] && cmd="flatpak update $n"
          row "$n" "$cur" "$av" "$src" "$sec" "$cmd"
      done < "$U"; } > "$OUT/Software_Updates.csv"
    # Findings: security updates High (browsers, kernel, ssl, ssh: exploited families), other updates Low.
    { echo '"TimeUtc","Category","Severity","Indicator","Evidence","Path","ProcessId","RemoteAddress","Action"'
      while IFS=$'\t' read -r n cur av src; do
          local sev=Low
          [[ "$src" == *security* ]] && sev=Medium
          [[ "$src" == *security* && "$n" =~ ^(linux-image|linux-|kernel|openssl|libssl|openssh|sudo|firefox|chromium|google-chrome|thunderbird|glibc|libc6|polkit|xz-utils|liblzma|curl|libcurl|bind9|exim|samba|apache2|nginx|systemd)$|^(linux-image|libssl|openssh|firefox|chromium|libc6|systemd) ]] && sev=High
          row "$(now_iso)" "OutdatedApp" "$sev" "$n $cur -> $av$( [[ "$src" == *security* ]] && echo " (security update)")" "$src" "" "" "" "Update: $( have apt-get && echo "sudo apt install --only-upgrade $n" || echo "sudo dnf upgrade $n" )"
      done < "$U"; } > "$OUT/Software_Indicators.csv"
    local total sec; total=$(wc -l < "$U"); sec=$(grep -c security "$U")
    rm -f "$U"
    {
        echo "EFD - Endpoint Forensics & Detection: installed applications and updates (Linux)"
        echo "================================================================================="
        echo "Host       : $HOST"
        echo "Collected  : $(now_iso)"
        echo "Installed  : $(( $(wc -l < "$OUT/Installed_Software.csv") - 1 )) package(s)"
        echo "Updates    : $total pending, $sec security"
        echo "Verdict    : $(verdict_of "$OUT/Software_Indicators.csv" 3)"
        echo
        echo "Update everything: $(have apt-get && echo 'sudo apt update && sudo apt upgrade' || (have dnf && echo 'sudo dnf upgrade') || echo 'sudo pacman -Syu')"
    } > "$OUT/Software_Summary.txt"
    manifest
    ok "$total update(s) pending ($sec security). See Software_Updates.csv"
}

# =============================================================================
#  Network Capture: device discovery
# =============================================================================
netdiscover() {
    new_out NetDiscover
    local ifc="$IFACE"
    # iproute2 when present; otherwise /proc (minimal containers and old systems).
    [[ -z "$ifc" ]] && ifc=$(ip route show default 2>/dev/null | awk '{print $5; exit}')
    [[ -z "$ifc" ]] && ifc=$(awk '$2=="00000000" {print $1; exit}' /proc/net/route 2>/dev/null)
    local cidr; cidr=$(ip -4 -o addr show dev "$ifc" 2>/dev/null | awk '{print $4; exit}')
    [[ -z "$cidr" ]] && cidr=$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -E '^[0-9]+\.' | head -1)
    [[ -n "$cidr" && "$cidr" != */* ]] && cidr="$cidr/24"
    [[ -n "$cidr" ]] || { echo "No IPv4 address on ${ifc:-any adapter}" >&2; exit 1; }
    local self=${cidr%/*} bits=${cidr#*/}
    (( bits < 24 )) && { warn "Subnet /$bits is larger than /24: scanning only the /24 around $self"; bits=24; }
    local base; base=$(echo "$self" | awk -F. '{print $1"."$2"."$3}')
    info "Ping sweep of $base.0/24 on $ifc (only scan networks you own or administer)"
    # Wait only for the ping jobs (a bare `wait` would also wait for the error-log tee).
    local pids=() i
    if have ping; then
        for i in $(seq 1 254); do
            ( ping -c1 -W1 "$base.$i" >/dev/null 2>&1 && echo "$base.$i" >> "$OUT/.alive" ) & pids+=($!)
            if (( i % 64 == 0 )); then wait "${pids[@]}"; pids=(); fi
        done
        (( ${#pids[@]} )) && wait "${pids[@]}"
    else warn "ping is not installed: listing devices from the ARP cache only"; fi
    local oui="/opt/efd/iocs/oui_vendors.csv"; [[ -r "$oui" ]] || oui="$(dirname "$(readlink -f "$0")")/../iocs/oui_vendors.csv"
    { echo '"IP","MAC","Vendor","Hostname","NetBIOS","TTL","OSGuess","DeviceType","OpenPorts","OSExact","Browsers","Seen","Notes"'
      { cat "$OUT/.alive" 2>/dev/null; ip neigh show dev "$ifc" 2>/dev/null | awk '$1 ~ /\./ && $0 !~ /FAILED|INCOMPLETE/ {print $1}'; awk 'NR>1 && $3!="0x0" {print $1}' /proc/net/arp 2>/dev/null; echo "$self"; } | sort -t. -k4,4n -u | while read -r h; do
          local mac vendor name ttl os type seen=""
          mac=$(ip neigh show "$h" dev "$ifc" 2>/dev/null | awk '{print $3}' | head -1)
          [[ -z "$mac" ]] && mac=$(awk -v ip="$h" '$1==ip && $4!="00:00:00:00:00:00" {print $4; exit}' /proc/net/arp 2>/dev/null)
          [[ "$h" == "$self" ]] && mac=$(cat /sys/class/net/$ifc/address 2>/dev/null)
          vendor=""; [[ -n "$mac" && -r "$oui" ]] && vendor=$(grep -i "^\"\?${mac:0:8}" "$oui" 2>/dev/null | head -1 | cut -d, -f2 | tr -d '"')
          name=$(getent hosts "$h" 2>/dev/null | awk '{print $2}' | head -1)
          ttl=$(have ping && ping -c1 -W1 "$h" 2>/dev/null | grep -oE 'ttl=[0-9]+' | cut -d= -f2)
          os=""; [[ -n "$ttl" ]] && { (( ttl <= 64 )) && os="Linux/Unix/Android/macOS"; (( ttl > 64 && ttl <= 128 )) && os="Windows"; (( ttl > 128 )) && os="Network device"; }
          type="other"
          if [[ "${mac:1:1}" =~ [26aAeE] ]]; then type="phone/tablet (likely, private MAC)"
          elif [[ "$vendor $name" =~ [Pp]rinter|HP|Epson|Canon|Brother ]]; then type="printer"
          elif [[ "$os" == "Network device" || "$vendor" =~ Cisco|Ubiquiti|TP-Link|Netgear|MikroTik|Juniper ]]; then type="network device"
          elif [[ "$vendor" =~ Apple ]]; then type="Apple device (Mac, iPhone or iPad)"
          elif [[ "$os" == Windows ]]; then type="laptop/desktop"; fi
          local osx="" notes=""
          if [[ "$h" == "$self" ]]; then
              . /etc/os-release 2>/dev/null; osx="${PRETTY_NAME:-Linux}"; os="Linux (this computer)"
              local ct; ct=$(cat /sys/class/dmi/id/chassis_type 2>/dev/null)
              case "$ct" in 8|9|10|11|14|30|31|32) type="laptop (this computer)";; 3|4|5|6|7|13|15|16|24|35|36) type="desktop (this computer)";; *) type="this computer";; esac
              seen="self"
          else seen=$(grep -qx "$h" "$OUT/.alive" 2>/dev/null && echo ping); [[ -n "$mac" ]] && seen="${seen:+$seen+}arp"; fi
          row "$h" "$mac" "$vendor" "$name" "" "$ttl" "$os" "$type" "" "$osx" "" "$seen" "$notes"
      done; } > "$OUT/Network_Devices.csv"
    rm -f "$OUT/.alive"
    local n; n=$(( $(wc -l < "$OUT/Network_Devices.csv") - 1 ))
    {
        echo "EFD - Endpoint Forensics & Detection: network device discovery (Linux)"
        echo "======================================================================="
        echo "Host      : $HOST"
        echo "Collected : $(now_iso)"
        echo "Adapter   : $ifc ($cidr)"
        echo "Devices   : $n"
        echo
        echo "Devices by type"
        awk -F'","' 'NR>1 {print $8}' "$OUT/Network_Devices.csv" | sort | uniq -c | sort -rn | sed 's/^/  /'
    } > "$OUT/Network_Discovery_Summary.txt"
    manifest
    ok "$n device(s) on $base.0/24. See Network_Devices.csv"
}

case "$MODE" in
    timeline) timeline ;;
    assess) assess ;;
    threats) threats ;;
    updates) updates ;;
    netdiscover) netdiscover ;;
    *) sed -n 2,17p "$0"; exit 2 ;;
esac
