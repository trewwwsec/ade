#!/usr/bin/env python3
"""
CPTS-focused security checks for ADE — SMB signing, MachineAccountQuota,
GPP/LAPS credential recovery, and other exam-critical misconfigurations.
"""

import ast
import json
import shlex
import re
from .config import SECTION_ART, get_output_path, ensure_output_parent, write_private_text
from termcolor import colored

from .utils import print_status, print_header, run_command


def smb_signing(r: str, u: str = "", p: str = "") -> dict:
    """
    Check whether SMB signing is required on the target.

    SMB signing status is a critical finding for CPTS exams:
    - If signing is disabled or not required, relay attacks (NTLM relay,
      SMB relay with Responder/ntlmrelayx) are viable.
    - If signing is required, relay attacks against SMB are blocked.

    Args:
        r: Target IP address
        u: Username (empty for anonymous check)
        p: Password (empty for anonymous check)

    Returns:
        dict: {"status": "required"|"enabled_not_required"|"disabled"|"unknown"}
    """
    print_header(SECTION_ART["smb_signing"])

    if u and p:
        auth_opts = ["-u", u, "-p", p]
        label = "Check SMB signing (authenticated)"
    else:
        auth_opts = ["-u", "", "-p", ""]
        label = "Check SMB signing (anonymous)"

    output, return_code = run_command(
        ["nxc", "smb", r] + auth_opts,
        label,
        capture_output=True,
    )
    if return_code != 0:
        print_status("[!] SMB signing check failed.")
        return {"status": "unknown", "ok": False}

    if not output or not output.strip():
        print_status("[!] Could not retrieve SMB signing status.")
        return {"status": "unknown"}

    match = re.search(r"\bsigning\s*:\s*(true|false)\b", output, re.IGNORECASE)
    if not match:
        print_status("[!] Could not parse SMB signing status from output.")
        print_status(f"    Raw: {output[:300]}")
        return {"status": "unknown"}

    if match.group(1).lower() == "true":
        print_status(
            colored(
                "[+] SMB signing is REQUIRED — relay attacks against SMB are blocked.",
                "red",
            )
        )
        return {"status": "required"}

    print_status(
        colored(
            "[+] SMB signing is NOT REQUIRED — relay attacks are viable! "
            "Run Responder + ntlmrelayx.",
            "green",
        )
    )
    return {"status": "disabled"}


def build_addcomputer_command(r: str, d: str, u: str) -> str:
    """Return redacted, shell-safe MachineAccountQuota guidance."""
    return shlex.join(
        [
            "addcomputer.py",
            "-dc-ip",
            r,
            "-computer-pass",
            "Passw0rd!",
            f"{d}/{u}:<password>",
        ]
    )


def machine_account_quota(r: str, u: str, p: str, d: str, k: bool = False) -> dict:
    """
    Check the MachineAccountQuota (ms-DS-MachineAccountQuota) attribute.

    If non-zero, any authenticated user can create machine accounts, which
    enables Resource-Based Constrained Delegation (RBCD) attacks and other
    AD escalation paths. This is a high-value check for CPTS exams.

    Args:
        r: Target IP address
        u: Username (must be authenticated)
        p: Password
        d: Domain name
        k: Whether Kerberos auth is in use

    Returns:
        dict: {"quota": int|None, "addcomputer_cmd": str|None}
    """
    print_header(SECTION_ART["machine_account_quota"])

    if not u or not p:
        print_status(
            "[!] MachineAccountQuota check requires credentials — skipping."
        )
        return {"quota": None, "addcomputer_cmd": None}

    kerberos_opts = ["-k"] if k else []

    output, rc = run_command(
        ["nxc", "ldap", r, "-u", u, "-p", p] + kerberos_opts + ["-M", "maq"],
        "Check MachineAccountQuota (MAQ)",
        capture_output=True,
    )
    if rc != 0:
        print_status("[!] MachineAccountQuota enumeration failed.")
        return {"quota": None, "addcomputer_cmd": None, "ok": False}

    if not output or not output.strip():
        print_status("[!] Could not retrieve MachineAccountQuota.")
        return {"quota": None, "addcomputer_cmd": None}

    output_lower = output.lower()

    if "machineaccountquota" in output_lower:
        # Try to extract the numeric value
        maq_match = re.search(
            r"MachineAccountQuota[:\s]*(\d+)", output, re.IGNORECASE
        )
        if maq_match:
            quota = int(maq_match.group(1))
            if quota == 0:
                print_status(
                    colored(
                        f"[!] MachineAccountQuota = {quota} — cannot add machine accounts.",
                        "red",
                    )
                )
                return {"quota": quota, "addcomputer_cmd": None}
            else:
                addcomputer_cmd = build_addcomputer_command(r, d, u)
                print_status(
                    colored(
                        f"[+] MachineAccountQuota = {quota} — you CAN add machine accounts!",
                        "green",
                    )
                )
                print_status(
                    colored(
                        "    → RBCD / shadow credentials attacks are viable.",
                        "yellow",
                    )
                )
                print_status(colored(f"    → {addcomputer_cmd}", "yellow"))
                return {"quota": quota, "addcomputer_cmd": addcomputer_cmd}
        else:
            print_status("[+] MachineAccountQuota attribute found (see output).")
            print_status(f"    {output[:300]}")
            return {"quota": None, "addcomputer_cmd": None}
    else:
        print_status("[!] Unexpected MAQ output format.")
        print_status(f"    Raw: {output[:300]}")
        return {"quota": None, "addcomputer_cmd": None}


def _parse_gpp_output(output: str, module: str) -> list:
    """Extract recovered cleartext password(s) from gpp_password/gpp_autologin output."""
    results = []

    if module == "gpp_password":
        # nxc prints: "Password: <cleartext>" for each cpassword it decrypts.
        for match in re.finditer(r"Password:\s*(\S.*)", output):
            results.append(match.group(1).strip())
    elif module == "gpp_autologin":
        # nxc prints a Python list representation. literal_eval preserves quoted
        # and escaped password characters without executing arbitrary code.
        for match in re.finditer(r"Passwords:\s*(\[.*\])", output):
            try:
                values = ast.literal_eval(match.group(1))
            except (SyntaxError, ValueError):
                continue
            if isinstance(values, list):
                results.extend(value for value in values if isinstance(value, str) and value)

    return results


def gpp_passwords(r: str, u: str = "", p: str = "") -> dict:
    """
    Check for Group Policy Preferences (GPP) cached credentials in SYSVOL.

    GPP cpassword values (Groups.xml, Services.xml, ScheduledTasks.xml, etc.)
    and cached autologon credentials (Registry.xml) are encrypted with a
    publicly known AES key and trivially reversible — a classic, fast CPTS
    exam win that only needs SYSVOL read access (often available anonymously).

    Args:
        r: Target IP address
        u: Username (empty for anonymous check)
        p: Password (empty for anonymous check)

    Returns:
        dict: {"found": bool, "count": int, "path": str|None}
    """
    print_header(SECTION_ART["gpp"])

    if u and p:
        auth_opts = ["-u", u, "-p", p]
        label_suffix = "authenticated"
    else:
        auth_opts = ["-u", "", "-p", ""]
        label_suffix = "anonymous"

    findings = []
    raw_outputs = []
    all_commands_ok = True

    for module in ("gpp_password", "gpp_autologin"):
        output, rc = run_command(
            ["nxc", "smb", r] + auth_opts + ["-M", module],
            f"Check for GPP cached credentials ({module}, {label_suffix})",
            capture_output=True,
        )
        if rc != 0:
            all_commands_ok = False
            continue
        if output:
            raw_outputs.append(output.rstrip())
            findings.extend(_parse_gpp_output(output, module))

    if not findings:
        print_status("[!] No GPP credentials recovered.")
        result = {"found": False, "count": 0, "path": None}
        if not all_commands_ok:
            result["ok"] = False
        return result

    path = get_output_path("gpp_passwords.txt")
    try:
        write_private_text(path, "\n\n".join(raw_outputs) + "\n")
        print_status(
            colored(
                f"[+] Recovered {len(findings)} GPP credential(s) — saved to {path}",
                "green",
            )
        )
    except Exception as e:
        print_status(f"[-] Failed to save GPP credentials to {path}: {e}")
        return {"found": False, "count": 0, "path": None, "ok": False}

    result = {"found": True, "count": len(findings), "path": path}
    if not all_commands_ok:
        result["ok"] = False
    return result


def laps_readable(r: str, u: str, p: str, d: str, k: bool = False) -> dict:
    """
    Check whether the current credentials can read LAPS local admin passwords.

    If any computer's LAPS password is readable, that's an immediate local
    admin credential for lateral movement — a high-value, fast CPTS finding.

    Args:
        r: Target IP address
        u: Username (must be authenticated)
        p: Password
        d: Domain name
        k: Whether Kerberos auth is in use

    Returns:
        dict: {"found": bool, "count": int, "path": str|None}
    """
    print_header(SECTION_ART["laps"])

    if not u or not p:
        print_status("[!] LAPS check requires credentials — skipping.")
        return {"found": False, "count": 0, "path": None}

    kerberos_opts = ["-k"] if k else []

    output, rc = run_command(
        ["nxc", "ldap", r, "-u", u, "-p", p] + kerberos_opts + ["-M", "laps"],
        "Check LAPS password readability",
        capture_output=True,
    )
    if rc != 0:
        print_status("[!] LAPS enumeration failed.")
        return {"found": False, "count": 0, "path": None, "ok": False}

    if not output or not output.strip():
        print_status("[!] Could not retrieve LAPS status.")
        return {"found": False, "count": 0, "path": None}

    entries = []
    pattern = re.compile(
        r"Computer:(?P<computer>\S+)\s+"
        r"User:(?P<user>.*?)\s+"
        r"Password:(?P<password>[^\r\n]*)$",
        re.MULTILINE,
    )
    for match in pattern.finditer(output):
        entries.append(
            (
                match.group("computer"),
                match.group("user"),
                match.group("password"),
            )
        )

    if not entries:
        print_status("[!] No LAPS passwords readable with current credentials.")
        return {"found": False, "count": 0, "path": None}

    path = get_output_path("laps_passwords.txt")

    try:
        content = "".join(
            json.dumps(
                {
                    "computer": computer,
                    "username": user,
                    "password": password,
                }
            )
            + "\n"
            for computer, user, password in entries
        )
        write_private_text(path, content)
        print_status(
            colored(
                f"[+] Recovered {len(entries)} LAPS password(s) — saved to {path}",
                "green",
            )
        )
        for computer, user, password in entries:
            print_status(colored(f"    → {computer} ({user}): {password}", "green"))
    except Exception as e:
        print_status(f"[-] Failed to save LAPS passwords to {path}: {e}")
        return {"found": False, "count": 0, "path": None, "ok": False}

    return {"found": True, "count": len(entries), "path": path}
