#!/usr/bin/env python3
"""
SMB enumeration for ADE.
"""

import os
import shutil
import shlex
import tempfile
import time

from termcolor import colored

from .config import SECTION_ART, USERS_FILE, get_output_path, ensure_output_parent, copy_private_file
from .utils import print_status, print_header, run_command
from .users import create_users_from_nxc


def _find_or_stage_ccache(username: str, source_path: str | None = None) -> str | None:
    """
    Stage a specific Kerberos cache in the configured output directory.

    When source_path is omitted, use the historical CWD location.
    """
    source_path = os.path.abspath(source_path or f"{username}.ccache")
    routed_path = os.path.abspath(get_output_path(f"{username}.ccache"))

    if not os.path.exists(source_path):
        return None

    if source_path == routed_path:
        return source_path

    try:
        ensure_output_parent(routed_path)
        copy_private_file(source_path, routed_path)
        return routed_path
    except Exception as e:
        print_status(f"[!] Failed to copy Kerberos cache into output dir: {e}")
        return None


def smb_enum(r: str, f: str, d: str, u: str, p: str, k: bool) -> bool:
    """
    Perform SMB share enumeration and user discovery.

    Returns False only when Kerberos ticket acquisition fails; callers must
    stop Kerberos-dependent modules in that case.
    """
    print_header(SECTION_ART["smb_enumeration"])
    
    # Authenticated Path (u and p are set) 
    if u and p:
        print_status("\n[*] Running Authenticated checks...")
        if k and (not f or not d):
            print_status("[-] Kerberos SMB enumeration requires both domain and FQDN context.")
            return False

        
        if k and d:
            auth_opts = ["-u", u, "-p", p] 
        elif u and p:
            # Standard NTLM authentication (initial run or when k is False).
            auth_opts = ["-u", u, "-p", p]
        else:
            auth_opts = []
        
        # Kerberos Ticket/Connection Logic (for the second run)
        if k and f and d:
            ccache_file = os.path.abspath(get_output_path(f"{u}.ccache"))
            os.environ.pop("KRB5CCNAME", None)

            # Acquire into an isolated directory so an old CWD cache can never
            # satisfy this invocation, even when getTGT.py exits zero on error.
            active_ccache = None
            with tempfile.TemporaryDirectory(prefix="ade-tgt-") as acquisition_dir:
                output, tgt_return_code = run_command(
                    ["getTGT.py", f"{d}/{u}:{p}", "-k", "-dc-ip", r],
                    "Get Kerberos TGT with getTGT.py",
                    timeout=60,
                    cwd=acquisition_dir,
                )
                acquired_cache = os.path.join(acquisition_dir, f"{u}.ccache")
                if tgt_return_code == 0 and os.path.isfile(acquired_cache):
                    active_ccache = _find_or_stage_ccache(
                        u,
                        source_path=acquired_cache,
                    )
                else:
                    detail = output.strip().splitlines()[-1] if output and output.strip() else "no cache produced"
                    print_status(
                        f"[-] Kerberos TGT acquisition failed ({detail}); "
                        "refusing to reuse any existing cache."
                    )
            
            if active_ccache is not None:
                os.environ["KRB5CCNAME"] = active_ccache
                print_status(f"[+] Found TGT cache {active_ccache} and exported KRB5CCNAME.")
                
                # Small additional delay to ensure file is fully written
                time.sleep(0.5)
                
                _, share_return_code = run_command(
                    ["nxc", "smb", f, "-u", u, "-p", p, "-k", "--shares"],
                    "Enumerate SMB shares (Kerberos with nxc)",
                    retry_on_invalid=True,
                )
                if share_return_code != 0:
                    return False
                
                cmd_str = (
                    f"KRB5CCNAME={shlex.quote(active_ccache)} "
                    f"{shlex.join(['smbclient.py', '-k', f])}"
                )
                print(colored(f"\nConnect to SMB using Kerberos ticket", 'blue'))
                print(colored(f"\n{'='*60}", 'yellow'))
                print(colored(f"  MANUAL SMB CONNECTION COMMAND", 'yellow'))
                print(colored(f"  {cmd_str}", 'yellow'))
                print(colored(f"{'='*60}", 'yellow'))                
                print_status("[*] Kerberos ticket is now active for this script's remaining commands.")
                print_status("[*] To use manually in your shell, run the command shown above.")
            else:
                print_status(f"[-] ERROR: no newly acquired Kerberos ticket was staged at '{ccache_file}'.")
                return False

            print_status(f"\n[*] Ensuring {USERS_FILE} is up-to-date via nxc RID-brute (may merge new names).")
            create_users_from_nxc(r, users_file=get_output_path(USERS_FILE), username=u, password=p, kerberos=True, fqdn=f)
        else:
            # NTLM/Kerberos Authenticated Checks (Uses IP address)
            _, share_return_code = run_command(
                ["nxc", "smb", r] + auth_opts + ["--shares"],
                "Enumerate SMB shares (Authenticated)",
                retry_on_invalid=True,
            )
            if share_return_code != 0:
                return False

    # Anonymous/Guest Path (ONLY runs if NO credentials were provided) 
    else:
        print_status("\n[*] Running initial Anonymous/Guest checks...")

        _, anonymous_return_code = run_command(
            ["nxc", "smb", r, "-u", "anonymous", "-p", "", "--shares"],
            "Enumerate SMB shares (Anonymous) ",
            retry_on_invalid=True,
        )
        time.sleep(1)
        _, guest_return_code = run_command(
            ["nxc", "smb", r, "-u", "guest", "-p", "", "--shares"],
            "Enumerate SMB shares (Guest) ",
            retry_on_invalid=True,
        )
        if anonymous_return_code != 0 and guest_return_code != 0:
            return False
        
        # Add delay before RID brute-force
        time.sleep(1)

        # RID Brute-Force to create user list 
        create_users_from_nxc(r, users_file=get_output_path(USERS_FILE))

    return True
