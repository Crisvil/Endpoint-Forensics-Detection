# EFD 3.6.0: detection accuracy of Threat Hunt and Vulnerability Assessment

This page explains what EFD's accuracy figures are based on and how to measure them on your own computer. No
detection tool can honestly promise a fixed accuracy such as "99%" for every threat. Real attacks vary, and a
figure only means something together with the test it was measured on. EFD therefore does three things:

1. It gives every finding a **confidence score (0-100)** and lists the **signals** behind it.
2. It lists **every check it ran** and the result of each one: clean, findings, skipped (with the reason) or failed.
3. It ships a **Detection Test Bench**, so you can measure detection and false alarms on your own machine.

## 1. Confidence and corroboration (Threat Hunt)

Each check gives a finding a base confidence that reflects how specific its signal is. Examples:

| Signal | Base confidence |
|---|---|
| A connection on a port that remote-access trojans use | 20 |
| A connection on a mining-pool port | 35 |
| A regular check-in pattern (beaconing) | 40 to 80, rising with the number of check-ins and steadier timing |
| A command line with a known attack pattern (encoded PowerShell, download cradle, LOLBins) | 60 to 65 |
| A default pipe name of an attack framework (Cobalt Strike and others) | 80 |
| A ransom note name found in three or more folders | 92 |
| An address or domain on a downloaded threat feed | 85 |
| A Microsoft Defender verdict | 95 |

The corroboration step then checks the same program or address against independent evidence and adjusts the
score:

| Evidence | Effect |
|---|---|
| Authenticode signature | Signed by Microsoft: -30. Signed by another publisher: -15. Unsigned: +10. Tampered signature: +25. |
| Location | Runs from AppData, Temp, ProgramData, Public or Downloads: +10 |
| Persistence | Starts automatically from a Run key, service or scheduled task: +10 |
| Defender | Defender detected the same file: +30 |
| Threat feeds | The file's SHA-256 is on a feed: +40. The remote address is on a feed: +30. |
| YARA | EFD's YARA rules match the file: +30 |
| File age | Created in the last 7 days: +5 |

Signatures are not counted for behaviour findings (command lines, pipes, look-alike names, Defender verdicts),
because attackers abuse signed Windows tools.

**Severity follows the evidence:**
- Below 35, a finding is shown as Low.
- Below 50, Critical and High become Medium.
- At 85 or more, a Medium threat becomes High.

The Signals column lists every point that was given or taken away. Policy findings (AI use, crypto wallets,
exposed keys) are facts about the computer and keep their own confidence.

**Assessment findings** read Windows settings directly and carry confidence 95. Findings that depend on
interpretation carry less, for example:
- reach through the firewall: 60 to 85
- whether an account really has no password: 60 to 75
- writable folders: 85 to 90

The security score weights each finding by its confidence, with a minimum weight of 0.5.

## 2. Coverage: no silent failures

- `Threats_Coverage.csv` lists every hunt with its status (Clean, Findings, Skipped, Error), how long it took
  and why it was skipped.
- `Assessment_Coverage.csv` lists every individual check (Pass, Finding, Skipped, Error). For example, the audit
  policy check needs administrator rights, and Credential Guard is not available on Windows Home.

Both summaries show the totals, so a short findings list is clearly a clean result and not a check that quietly
failed.

## 3. Measured results (cloud tests, 14 December 2026)

### 3.1 Random domain names (DGA), the rebuilt scorer

The scorer was measured on two sets:
- **Benign:** the top 100,000 domains of a public popularity list.
- **DGA-style:** 2,000 generated names for each style below.

The new scorer uses an English letter-pair (bigram) model, plus length, digits, consonant runs and hexadecimal
labels. The PowerShell scorer in EFD_Threats.ps1 was checked against the reference implementation on 20,000
domains: they give the same scores.

| Threshold | False positives (of 100,000 popular domains) | Random letters (Cryptolocker/Ramnit style) | Letters + digits (Necurs/Qakbot style) | Hex strings | Pronounceable syllables (Pykspa/Simda style) | Dictionary words (Suppobox/Matsnu style) |
|---|---|---|---|---|---|---|
| 0.6 (Threat Hunt) | 0.13% | 79.6% | 81.7% | 100% | 0.2% | 0.0% |
| 0.7 | 0.063% | 57.4% | 73.8% | 100% | 0.0% | 0.0% |
| Round 11 scorer at 0.7 | 0.016% | 0.9% | 19.4% | 1.6% | 0.0% | 0.0% |

**Limits:**
- DGAs built from dictionary words or pronounceable syllables look like real names. No name-only test
  catches them. EFD relies on other evidence for those: lookups that fail, beaconing, and threat feeds.
- A single random-looking name is reported as Low or Medium. Five or more random-looking names that fail to
  resolve are reported as a High "DGA pattern", because that is how DGA malware searches for its server and
  CDNs do not behave that way.

### 3.2 Simulated computers (Linux pwsh with mocked Windows commands)

The harness is in `tests/windows_mocks`.

**Infected and misconfigured computer.** Threat Hunt reported all 17 planted threats:
- ransomware mass rename (Critical, 90)
- miner command line (High, 90)
- mining-pool DNS lookup
- AI model server open to the network
- svch0st.exe look-alike process
- Cobalt Strike pipe
- Word starting cmd.exe
- beaconing (72)
- DGA pattern (72)
- encoded PowerShell
- Defender EICAR detection
- BYOVD driver
- miner CPU use
- PsExec pipe
- mining port
- unsanctioned AI tool
- unsanctioned AI service

With a threat feed loaded, it also reported the feed address and the feed domain at High, 85.

**Clean computer** (normal Windows processes, browsers, Teams, OneDrive, VS Code, ordinary and CDN DNS names,
everyday file renames): **0 findings.**

**Vulnerability Assessment** on the misconfigured computer ran 70 checks: 42 passed, 27 found a weakness, 1 was
skipped and none failed.
- The audit-policy check read German auditpol output correctly. This is the "Setting Value" error that was fixed.
- The account that had a password set was no longer reported as "may have no password".

These are logic tests in the cloud. They do not replace a run on real Windows: use the Test Bench below.

## 4. Measure it on your own computer: Detection Test Bench

Open the Dashboard, go to **Detection Test Bench** and click **Run** (as administrator). Or run:

```
powershell -ExecutionPolicy Bypass -File "C:\Program Files\EFD\scripts\EFD_TestBench.ps1" -SampleSeconds 60
```

The bench works in four steps:

1. It runs a **baseline** hunt. High or Critical findings at this point are either real problems or false
   positives, and you review each one.
2. It **plants harmless look-alikes:**
   - ransom-note files in three folders
   - six .akira files
   - a fake API key
   - a Cobalt Strike default pipe
   - a miner-style command line
   - encoded PowerShell
   - svch0st.exe (a renamed copy of PING)
   - random DNS lookups
   - a check-in to example.com every 8 seconds
   - optional: the EICAR test file
3. It **hunts again** and records which planted tests were found, with their severity and confidence.
4. It **removes everything** it planted: files, helper processes, jobs and DNS cache entries.

`TestBench_Report.txt` gives the detection rate (found / planted) and the baseline alerts.
`TestBench_Results.csv` has one row per test.
