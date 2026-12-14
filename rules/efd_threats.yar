/*
    EFD - Endpoint Forensics & Detection: botnet / C2, crypto-miner and newer ransomware rules (EFD's own, behaviour-based).
    Used by EFD_Scan.ps1 and the EFD Agent's real-time YARA checks. Rule names containing "Ransom" are raised as
    Critical in real time. These rules look for generic traits and public, documented strings, not for one sample.
*/

rule EFD_Miner_Stratum_Config
{
    meta:
        description = "Crypto miner: stratum pool URL with miner options (XMRig and forks, often dropped by malware)"
        severity = "high"
    strings:
        $s1 = "stratum+tcp://" ascii wide nocase
        $s2 = "stratum+ssl://" ascii wide nocase
        $s3 = "stratum+tls://" ascii wide nocase
        $o1 = "--donate-level" ascii wide
        $o2 = "\"donate-level\"" ascii
        $o3 = "randomx" ascii wide nocase
        $o4 = "cryptonight" ascii wide nocase
        $o5 = "\"nicehash\"" ascii
        $o6 = "--cpu-max-threads-hint" ascii wide
        $efd = "Endpoint Forensics & Detection" ascii wide
    condition:
        filesize < 40MB and not $efd and 1 of ($s*) and 1 of ($o*)
}

rule EFD_Miner_Hidden_Launch
{
    meta:
        description = "Script that starts a miner hidden and keeps it running (scheduled task or Run key with pool options)"
        severity = "high"
    strings:
        $m1 = "xmrig" ascii wide nocase
        $m2 = "--background" ascii wide
        $m3 = "-o pool." ascii wide nocase
        $h1 = "-WindowStyle Hidden" ascii wide nocase
        $h2 = "schtasks /create" ascii wide nocase
        $h3 = "CurrentVersion\\Run" ascii wide nocase
        $efd = "Endpoint Forensics & Detection" ascii wide
    condition:
        filesize < 5MB and not $efd and ($m1 or $m3) and ($m2 or 1 of ($h*))
}

rule EFD_C2_Beacon_Config_Traits
{
    meta:
        description = "Possible C2 implant: jittered sleep / beacon settings together with a hard-coded callback and named pipe (common to Cobalt Strike-style, Sliver and Havoc implants)"
        severity = "high"
    strings:
        $j1 = "jitter" ascii wide nocase
        $j2 = "sleeptime" ascii wide nocase
        $j3 = "beacon" ascii wide nocase
        $p1 = "\\\\.\\pipe\\" ascii wide
        $p2 = "\\\\%s\\pipe\\" ascii wide
        $u1 = "User-Agent: Mozilla/5.0" ascii wide
        $u2 = "/submit.php?id=" ascii wide
        $x1 = "ReflectiveLoader" ascii
        $x2 = "sliverpb" ascii
        $x3 = "demon.x64" ascii wide nocase
        $efd = "Endpoint Forensics & Detection" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 20MB and not $efd and
        ( 1 of ($x*) or (2 of ($j*) and 1 of ($p*) and 1 of ($u*)) )
}

rule EFD_Botnet_DGA_Seed_Loop
{
    meta:
        description = "Script that builds random domain names from the date and tries each one (domain generation algorithm used by botnets)"
        severity = "medium"
    strings:
        $d1 = "Get-Date" ascii wide nocase
        $d2 = "new Date()" ascii wide
        $r1 = "Resolve-DnsName" ascii wide nocase
        $r2 = "nslookup" ascii wide nocase
        $r3 = "GetHostEntry" ascii wide nocase
        $l1 = "[char]" ascii wide nocase
        $l2 = "fromCharCode" ascii wide
        $t1 = ".top\"" ascii wide nocase
        $t2 = ".xyz\"" ascii wide nocase
        $t3 = ".biz\"" ascii wide nocase
        $efd = "Endpoint Forensics & Detection" ascii wide
    condition:
        filesize < 2MB and not $efd and 1 of ($d*) and 1 of ($r*) and 1 of ($l*) and 1 of ($t*)
}

rule EFD_Ransom_Recovery_Sabotage_2025
{
    meta:
        description = "Ransomware preparation: stops backup and database services and disables recovery in one program (seen with Qilin, Akira, Play, SafePay, The Gentlemen and others)"
        severity = "critical"
    strings:
        $s1 = "net stop \"Veeam" ascii wide nocase
        $s2 = "VeeamDeploymentService" ascii wide nocase
        $s3 = "sql writer" ascii wide nocase
        $s4 = "MSSQLSERVER" ascii wide
        $s5 = "BackupExecJobEngine" ascii wide nocase
        $s6 = "vss" ascii wide nocase
        $r1 = "bcdedit /set {default} recoveryenabled no" ascii wide nocase
        $r2 = "wevtutil cl" ascii wide nocase
        $r3 = "vssadmin delete shadows" ascii wide nocase
        $r4 = "Win32_ShadowCopy" ascii wide nocase
        $efd = "Endpoint Forensics & Detection" ascii wide
    condition:
        filesize < 30MB and not $efd and 3 of ($s*) and 1 of ($r*)
}

rule EFD_Ransom_Note_Family_Names
{
    meta:
        description = "Ransom note naming a current ransomware brand or its leak site wording"
        severity = "critical"
    strings:
        $n1 = "qilin" ascii wide nocase
        $n2 = "safepay" ascii wide nocase
        $n3 = "akira" ascii wide nocase
        $n4 = "lockbit" ascii wide nocase
        $n5 = "dragonforce" ascii wide nocase
        $n6 = "the gentlemen" ascii wide nocase
        $n7 = "medusa" ascii wide nocase
        $n8 = "interlock" ascii wide nocase
        $n9 = "blacksuit" ascii wide nocase
        $n10 = "play team" ascii wide nocase
        $w1 = "decrypt" ascii wide nocase
        $w2 = "tor browser" ascii wide nocase
        $w3 = ".onion" ascii wide nocase
        $w4 = "leak" ascii wide nocase
        $w5 = "your files" ascii wide nocase
        $efd = "Endpoint Forensics & Detection" ascii wide
        $efd_old = "Endpoint Forensic Darkweb" ascii wide
    condition:
        filesize < 200KB and not any of ($efd*) and 1 of ($n*) and 3 of ($w*)
}

rule EFD_EDR_Killer_Vulnerable_Driver_Loader
{
    meta:
        description = "Bring-your-own-vulnerable-driver: a program that installs a kernel driver service and kills security products (used before ransomware)"
        severity = "high"
    strings:
        $d1 = "\\\\.\\" ascii wide
        $d2 = "CreateServiceW" ascii
        $d3 = "SERVICE_KERNEL_DRIVER" ascii wide
        $d4 = "sc create" ascii wide nocase
        $k1 = "MsMpEng.exe" ascii wide nocase
        $k2 = "MsSense.exe" ascii wide nocase
        $k3 = "SentinelAgent.exe" ascii wide nocase
        $k4 = "CSFalconService.exe" ascii wide nocase
        $k5 = "SophosHealth.exe" ascii wide nocase
        $k6 = "ekrn.exe" ascii wide nocase
        $efd = "Endpoint Forensics & Detection" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 15MB and not $efd and 2 of ($d*) and 3 of ($k*)
}
