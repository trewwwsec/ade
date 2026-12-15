#!/usr/bin/env python3
"""
Post-exploitation collection modules for ADE - BloodHound, bloodyAD, Certipy.
"""

import time
import os
import zipfile

from .config import SECTION_ART, ensure_output_parent, get_output_path
from .utils import print_status, print_header, run_command


def _zip_snapshot(directory: str) -> dict[str, tuple[int, int]]:
    """Capture ZIP file signatures so a run cannot reuse stale artifacts."""
    snapshot = {}
    if not os.path.isdir(directory):
        return snapshot
    for name in os.listdir(directory):
        if name.lower().endswith(".zip"):
            path = os.path.join(directory, name)
            stat = os.stat(path)
            snapshot[name] = (stat.st_mtime_ns, stat.st_size)
    return snapshot


def _new_valid_zip(directory: str, before: dict[str, tuple[int, int]]) -> str | None:
    """Return a new or changed nonempty, structurally valid ZIP archive."""
    for name in os.listdir(directory):
        if not name.lower().endswith(".zip"):
            continue
        path = os.path.join(directory, name)
        stat = os.stat(path)
        if before.get(name) == (stat.st_mtime_ns, stat.st_size):
            continue
        try:
            with zipfile.ZipFile(path) as archive:
                if archive.namelist() and archive.testzip() is None:
                    return path
        except (OSError, zipfile.BadZipFile):
            continue
    return None


def bloodhound(r: str, f: str, d: str, u: str, p: str, k: bool) -> bool:
    """Run BloodHound and return whether a fresh valid archive was produced."""
    print_header(SECTION_ART["bloodhound"])

    kerberos_auth = ["-k"] if k else []
    
    # Introduce a retry loop
    max_retries = 2  # 1 initial attempt + 1 retry
    current_attempt = 1
    
    output_dir = os.path.abspath(get_output_path(u))
    output_prefix = os.path.basename(u) or "bloodhound"
    os.makedirs(output_dir, exist_ok=True)

    while current_attempt <= max_retries:
        print_status(f"[*] Running BloodHound collector (Attempt {current_attempt}/{max_retries})...")
        before = _zip_snapshot(output_dir)

        _, return_code = run_command(
            [
                "bloodhound-ce-python",
                "-d", d,
                "-u", u,
                "-p", p,
                "-dc", f,
                "-ns", r,
                "--dns-timeout", "10",
                "-c", "all",
                "-op", output_prefix,
                *kerberos_auth,
                "--zip"
            ],
            "Run BloodHound collector",
            capture_output=True,
            timeout=180,
            cwd=output_dir,
        )

        archive_path = _new_valid_zip(output_dir, before) if return_code == 0 else None
        if archive_path:
            print_status(f"\n[+] BloodHound collector saved {archive_path}.")
            return True
        if return_code == 0:
            print_status("[-] BloodHound exited successfully but produced no valid nonempty ZIP archive.")
        
        # If it failed, check if we have more retries
        current_attempt += 1
        if current_attempt <= max_retries:
            print_status("[-] BloodHound collector failed. Retrying in 5 seconds...")
            time.sleep(5)
        
    print_status("\nbloodhound-ce-python failed")
    print_status("[*] Trying bloodyAD for BloodHound data collection...")
    before = _zip_snapshot(output_dir)
    bloody_cmd = [
        "bloodyAD",
        "-u", u,
        "-p", p,
        *kerberos_auth,
        "-d", d,
        "--dc-ip", r,
        "--host", f,
        "get", "bloodhound",
    ]
    _, bloody_return_code = run_command(
        bloody_cmd,
        "BloodHound collection via bloodyAD",
        capture_output=True,
        timeout=180,
        cwd=output_dir,
    )
    archive_path = (
        _new_valid_zip(output_dir, before)
        if bloody_return_code == 0
        else None
    )
    if archive_path:
        print_status(f"\n[+] bloodyAD BloodHound collection saved {archive_path}.")
        return True

    if bloody_return_code == 0:
        print_status("[-] bloodyAD exited successfully but produced no valid nonempty ZIP archive.")
    print_status("\n[!!!] BLOODHOUND FAILURE — BOTH METHODS FAILED [!!!]")
    print_status("[-] bloodhound-ce-python and bloodyAD both failed.")
    print_status("[-] Check credentials, DNS resolution, and network connectivity.")
    return False


def bloodyad(r: str, u: str, p: str, k: bool, d: str, f: str) -> bool:
    """
    Check for writable AD objects using bloodyAD.
    
    Args:
        r: Target IP address (used for DC IP)
        u: Username
        p: Password
        k: Boolean indicating if Kerberos authentication is enabled
        d: Domain name
        f: Fully qualified domain name (used as host for Kerberos)
    """
    print_header(SECTION_ART["bloodyad"])

    # Define the Kerberos flag ONLY if 'k' is True
    kerberos_auth = ["-k"] if k else []

    # Construct command, using FQDN (f) as the host for Kerberos and DC IP (r) for the DC-IP.
    # Note: bloodyAD often requires FQDN for the host argument when using Kerberos.
    cmd = ["bloodyAD", "-u", u, "-p", p] + kerberos_auth + ["-d", d, "--dc-ip", r, "--host", f, "get", "writable"]

    output, return_code = run_command(
        cmd,
        "Check for writable objects with bloodyAD",
        capture_output=True,
    )
    if return_code != 0:
        print_status("[-] bloodyAD writable-object enumeration failed.")
        return False
    if output:
        path = get_output_path("bloodyad_writable.txt")
        try:
            ensure_output_parent(path)
            with open(path, "w", encoding="utf-8") as artifact:
                artifact.write(output)
            print_status(f"[+] Saved complete writable-object output to {path}")
        except Exception as e:
            print_status(f"[-] Failed to save writable-object output to {path}: {e}")
            return False
    return True


def adcs_certipy(r: str, f: str, d: str, u: str, p: str, k: bool) -> bool:
    """
    Enumerate ADCS (Active Directory Certificate Services) vulnerabilities.
    
    Args:
        r: Target IP address
        f: Fully qualified domain name of DC
        d: Domain name
        u: Username
        p: Password
        k: Boolean indicating if Kerberos authentication is enabled
    """
    print_header(SECTION_ART["adcs"])

    auth_opts = ["-u", u, "-p", p]
    kerberos_flag_list = ["-k"] if k else []

    _, nxc_return_code = run_command(
        ["nxc", "ldap", r] + auth_opts + kerberos_flag_list + ["-M", "adcs"],
        "Check for ADCS with nxc",
    )

    certipy_dir = os.path.abspath(get_output_path("certipy"))
    os.makedirs(certipy_dir, exist_ok=True)
    output_prefix = os.path.join(certipy_dir, "certipy")
    common_find_args = [
        "-dc-ip", r,
        "-vulnerable",
        "-text",
        "-json",
        "-ldap-scheme", "ldap",
        "-output", output_prefix,
    ]

    if k:
        certipy_cmd = [
            "certipy", "find", "-target", f, "-u", f"{u}@{d}", "-p", p, "-k",
            *common_find_args,
        ]
        _, certipy_return_code = run_command(certipy_cmd, "Find vulnerable cert templates (Kerberos)", timeout=120)
    else:
        certipy_cmd = [
            "certipy", "find", "-u", u, "-p", p,
            *common_find_args,
        ]
        _, certipy_return_code = run_command(certipy_cmd, "Find vulnerable cert templates (NTLM)", timeout=120)
    return nxc_return_code == 0 and certipy_return_code == 0
