/*
    EFD - Endpoint Forensics & Detection: starter YARA rules.
    Add your own .yar files to this folder, or drop in community rule sets
    (for example YARA Forge or signature-base). EFD_Scan.ps1 runs every .yar/.yara file here.
*/

rule EFD_PE_Embedded_Onion_Address
{
    meta:
        description = "Executable containing a v3 .onion address (ransomware payment sites, darkweb C2)"
        severity = "high"
    strings:
        $onion = /[a-z2-7]{56}\.onion/ ascii wide nocase
        $efd = "Endpoint Forensics & Detection" ascii wide
        $efd_old = "Endpoint Forensic Darkweb" ascii wide
    condition:
        uint16(0) == 0x5A4D and $onion and not any of ($efd*)
}

rule EFD_PE_Bundled_Tor_Client
{
    meta:
        description = "Executable that carries its own Tor configuration (malware tunnelling C2 over Tor)"
        severity = "high"
    strings:
        $a = "SocksPort" ascii wide
        $b = "HiddenServiceDir" ascii wide
        $c = "DataDirectory" ascii wide
        $d = "torrc" ascii wide nocase
        $e = "__OwningControllerProcess" ascii wide
        $efd = "Endpoint Forensics & Detection" ascii wide   // EFD_Tool.exe embeds the detection scripts
        $efd_old = "Endpoint Forensic Darkweb" ascii wide
    condition:
        uint16(0) == 0x5A4D and $d and 2 of ($a, $b, $c, $e) and not any of ($efd*)
}

rule EFD_Script_Onion_Download
{
    meta:
        description = "Script that downloads from an onion service or tor2web gateway"
        severity = "high"
    strings:
        $onion = /[a-z2-7]{16,56}\.onion(\.[a-z]{2,6})?/ ascii wide nocase
        $dl1 = "DownloadString" ascii wide nocase
        $dl2 = "DownloadFile" ascii wide nocase
        $dl3 = "Invoke-WebRequest" ascii wide nocase
        $dl4 = "curl" ascii wide nocase
        $dl5 = "XMLHTTP" ascii wide nocase
        $dl6 = "bitsadmin" ascii wide nocase
        $efd = "Endpoint Forensics & Detection" ascii wide
        $efd_old = "Endpoint Forensic Darkweb" ascii wide
    condition:
        filesize < 2MB and $onion and any of ($dl*) and not any of ($efd*)
}

rule EFD_Test_Rule
{
    meta:
        description = "Harmless test rule: matches a file containing EFD-YARA-TEST-MARKER. Reported as Low."
        severity = "low"
    strings:
        $t = "EFD-YARA-TEST-MARKER" ascii wide
    condition:
        $t
}
