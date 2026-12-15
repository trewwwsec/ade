---
tags: [ade, module, summary, report, exam]
---

# summary

> **Order:** 14 of 14  
> **Auth:** none (reads existing artifacts)  
> **Prerequisites:** none  
> **Tools:** none (pure Python)

Generates a structured findings report and writes it to disk.

## What It Does

1. **Artifact inventory** — lists every generated file, path, size, and hashcat crack commands
2. **Attack path suggestions** — prioritized escalation routes based on findings
3. **Quick reference commands** — WinRM, secretsdump, spray commands
4. **Writes `ade_summary.txt`** to the output directory

## Artifact Inventory

GPP and LAPS credentials get top billing — they're direct plaintext creds,
more immediately actionable than a hash file that still needs cracking.

| File | Hashcat Mode | Purpose |
|------|:---:|---|
| [[gpp_passwords.txt]] | — | Recovered GPP/cpassword credentials (if any) |
| [[laps_passwords.txt]] | — | Readable LAPS local admin passwords (if any) |
| [[users.txt]] | — | Username list |
| `bloodyad_writable.txt` | — | Complete writable-object identities and permissions |
| [[asrep_hashes.txt]] | 18200 | AS-REP roastable hashes |
| [[kerberoast_hashes.txt]] | 13100 | Kerberoastable TGS hashes |
| `certipy/` | — | ADCS findings (JSON and TXT) |
| `*.ccache` | — | Kerberos ticket caches |
| `**/*.zip` | — | BloodHound and collector archives |

## Attack Path Suggestions

The summary is data-driven — it reflects the actual results from earlier
modules rather than generic advice wherever a real finding is available:

- **SMB Relay** — reflects the real [[smb-signing]] verdict (disabled /
  enabled-not-required), with concrete Responder + ntlmrelayx commands
- **RBCD via Machine Quota** — shows the real [[maq]] quota value and the
  exact `impacket-addcomputer` command, when quota > 0
- **Lockout Caution** — warns when the [[asrep#Password Policy Check|password
  policy]] lockout threshold is dangerously low (≤ 3)

**Anonymous context:**
- SMB share enumeration → sensitive files
- AS-REP → Kerberoast chain (no-auth SPN requests)

**Authenticated context:**
- BloodHound analysis (shortest path to DA)
- Kerberoasting → crack service accounts
- ADCS escalation (ESC1-ESC13)
- Lateral movement (LSASS dump, session hunting)

## Quick Reference Commands

```bash
# WinRM (NTLM)
evil-winrm -i 10.10.10.161 -u user -p '<password>'

# WinRM (Kerberos)
KRB5CCNAME=loot/user.ccache evil-winrm -i dc01.corp.local -r CORP.LOCAL

# NTDS dump (Domain Admin)
secretsdump.py CORP.LOCAL/user:'<password>'@10.10.10.161 -just-dc

# Spray cracked password
nxc smb 10.10.10.161 -u loot/users.txt -p '<cracked>' --continue-on-success
```

## Summary File

The report is written to `<output-dir>/ade_summary.txt`.

## Related

- [[CPTS Exam Guide]] — how to use this in exams
- [[Output Artifacts]] — all output files
- [[laps]] — previous module
- [[Modules]] — full module list
- [[ADE]] — back to hub
