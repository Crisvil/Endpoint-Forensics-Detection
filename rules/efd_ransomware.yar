/*
    EFD - Endpoint Forensics & Detection: ransomware YARA rules (EFD's own, behaviour-based).
    Used by EFD_Scan.ps1 and by the EFD Agent's real-time YARA checks of new programs, scripts and
    macro documents. Rule names containing "Ransom" are raised as Critical in real time.
    Newer rules arrive with the signature packs published in the EFD Admin Console (rules/updates).
*/

rule EFD_Ransom_Shadow_Copy_Deletion
{
    meta:
        description = "Program or script that deletes Volume Shadow Copies / Windows backups (done by almost all ransomware before encrypting)"
        severity = "critical"
    strings:
        $v1 = "vssadmin delete shadows" ascii wide nocase
        $v2 = "vssadmin.exe delete shadows" ascii wide nocase
        $v3 = "shadowcopy delete" ascii wide nocase
        $v4 = "resize shadowstorage" ascii wide nocase
        $v5 = "Win32_ShadowCopy" ascii wide nocase
        $b1 = "recoveryenabled no" ascii wide nocase
        $b2 = "bootstatuspolicy ignoreallfailures" ascii wide nocase
        $w1 = "wbadmin delete catalog" ascii wide nocase
        $w2 = "delete systemstatebackup" ascii wide nocase
        $efd = "Endpoint Forensics & Detection" ascii wide
        $efd_old = "Endpoint Forensic Darkweb" ascii wide
    condition:
        filesize < 30MB and not any of ($efd*) and
        ( 2 of ($v*, $b*, $w*) or ($v5 and ($v3 or $b1)) )
}

rule EFD_Ransom_Note_Text
{
    meta:
        description = "Ransom note: tells the victim files are encrypted and how to pay or contact the attackers"
        severity = "critical"
    strings:
        $e1 = "your files have been encrypted" ascii wide nocase
        $e2 = "all your files are encrypted" ascii wide nocase
        $e3 = "your files are encrypted" ascii wide nocase
        $e4 = "your network has been penetrated" ascii wide nocase
        $e5 = "your data has been stolen" ascii wide nocase
        $e6 = "files were encrypted" ascii wide nocase
        $p1 = "bitcoin" ascii wide nocase
        $p2 = "monero" ascii wide nocase
        $p3 = "decryption key" ascii wide nocase
        $p4 = "decryptor" ascii wide nocase
        $p5 = "tor browser" ascii wide nocase
        $p6 = /[a-z2-7]{56}\.onion/ ascii wide nocase
        $p7 = "do not rename" ascii wide nocase
        $p8 = "personal id" ascii wide nocase
        $efd = "Endpoint Forensics & Detection" ascii wide
    condition:
        filesize < 2MB and not $efd and 1 of ($e*) and 2 of ($p*)
}

rule EFD_Ransom_Encryptor_Traits
{
    meta:
        description = "Executable combining file-encryption APIs, extension lists and ransom-note strings"
        severity = "critical"
    strings:
        $c1 = "CryptEncrypt" ascii
        $c2 = "BCryptEncrypt" ascii
        $c3 = "CryptGenRandom" ascii
        $c4 = "ChaCha" ascii nocase
        $c5 = "Salsa20" ascii nocase
        $c6 = "expand 32-byte k" ascii
        $f1 = "FindFirstFileW" ascii
        $f2 = "FindNextFileW" ascii
        $f3 = "MoveFileExW" ascii
        $n1 = "readme" ascii wide nocase
        $n2 = "decrypt" ascii wide nocase
        $n3 = "restore" ascii wide nocase
        $n4 = "ransom" ascii wide nocase
        $x1 = ".docx" ascii wide nocase
        $x2 = ".xlsx" ascii wide nocase
        $x3 = ".pdf" ascii wide nocase
        $x4 = ".jpg" ascii wide nocase
        $x5 = ".sql" ascii wide nocase
        $s1 = "vssadmin" ascii wide nocase
        $s2 = "bcdedit" ascii wide nocase
        $s3 = "wbadmin" ascii wide nocase
        $efd = "Endpoint Forensics & Detection" ascii wide
        $efd_old = "Endpoint Forensic Darkweb" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 30MB and not any of ($efd*) and
        2 of ($c*) and 2 of ($f*) and 2 of ($n*) and 3 of ($x*) and 1 of ($s*)
}

rule EFD_Ransom_Script_Mass_Encrypt
{
    meta:
        description = "PowerShell / script that walks user folders, encrypts files and renames them"
        severity = "critical"
    strings:
        $a1 = "Get-ChildItem" ascii wide nocase
        $a2 = "-Recurse" ascii wide nocase
        $e1 = "AesManaged" ascii wide nocase
        $e2 = "AesCryptoServiceProvider" ascii wide nocase
        $e3 = "CreateEncryptor" ascii wide nocase
        $e4 = "RijndaelManaged" ascii wide nocase
        $r1 = "Rename-Item" ascii wide nocase
        $r2 = "Remove-Item" ascii wide nocase
        $r3 = ".MoveTo(" ascii wide nocase
        $n1 = "decrypt" ascii wide nocase
        $n2 = "bitcoin" ascii wide nocase
        $n3 = "readme" ascii wide nocase
        $efd = "Endpoint Forensics & Detection" ascii wide
    condition:
        filesize < 5MB and not $efd and all of ($a*) and 1 of ($e*) and 1 of ($r*) and 1 of ($n*)
}

rule EFD_Macro_Document_Dropper
{
    meta:
        description = "Office macro that starts PowerShell / cmd or downloads a program (common ransomware and malware delivery)"
        severity = "high"
    strings:
        $m1 = "AutoOpen" ascii wide nocase
        $m2 = "Document_Open" ascii wide nocase
        $m3 = "Workbook_Open" ascii wide nocase
        $x1 = "WScript.Shell" ascii wide nocase
        $x2 = "powershell" ascii wide nocase
        $x3 = "cmd.exe /c" ascii wide nocase
        $x4 = "URLDownloadToFile" ascii wide nocase
        $x5 = "MSXML2.XMLHTTP" ascii wide nocase
        $x6 = "Shell(" ascii wide nocase
    condition:
        filesize < 20MB and 1 of ($m*) and 2 of ($x*)
}
