#!/usr/bin/env python3
"""
LDAP enumeration for ADE.
"""

import re

from .config import SECTION_ART, USERS_FILE, get_output_path
from .utils import print_status, print_header, run_command
from .users import update_users_file


_LDAP_OBJECT = re.compile(r"Response for object:\s*", re.IGNORECASE)
_LDAP_ATTRIBUTE = re.compile(
    r"\b(?P<name>dn|sAMAccountName|description)(?::\s*|\s{2,})(?P<value>.*)$",
    re.IGNORECASE,
)


def _parse_ldap_user_records(output: str) -> list[dict[str, str]]:
    """Parse NetExec LDAP attributes without crossing directory-object boundaries."""
    records = []
    current = {}

    def flush():
        nonlocal current
        if current.get("username"):
            records.append(
                {
                    "username": current["username"],
                    "description": current.get("description", ""),
                }
            )
        current = {}

    for line in output.splitlines():
        if _LDAP_OBJECT.search(line):
            flush()
            continue
        match = _LDAP_ATTRIBUTE.search(line)
        if not match:
            continue
        name = match.group("name").lower()
        value = match.group("value")
        if name == "dn":
            flush()
        elif name == "samaccountname":
            if "username" in current:
                flush()
            current["username"] = value
        elif name == "description":
            current["description"] = value

    flush()
    return records


def ldap_enumeration(r: str, u: str, p: str, k: bool) -> bool:
    """
    Perform LDAP enumeration to discover domain information and usernames.
    
    Args:
        r: Target IP address
        u: Username (empty string for anonymous)
        p: Password (empty string for anonymous)
        k: Boolean indicating if Kerberos authentication should be used
    
    Actions:
        1. Anonymous LDAP query to discover domain/FQDN
        2. Extract user descriptions from LDAP
        3. Extract usernames and update users.txt file
    """
    print_header(SECTION_ART["ldap_enumeration"])

    auth_type = "Authenticated" if u and p else "Anonymous"
    command = [
        "nxc",
        "ldap",
        r,
        "-u",
        u or "",
        "-p",
        p or "",
        *(["-k"] if k else []),
        "--query",
        "(objectclass=user)",
        "",
    ]

    print_status("[*] Running LDAP user record extraction.")
    output, return_code = run_command(
        command,
        f"Enumerate LDAP user records ({auth_type})",
        capture_output=True,
    )
    if return_code != 0:
        print_status("[!] LDAP user enumeration failed.")
        return False
    records = _parse_ldap_user_records(output or "")

    for record in records:
        description = record["description"]
        if description and "Built-in account for guest access to the computer/domain" not in description:
            print_status(
                f"[+]Description: {description:<30} User: {record['username']}"
            )

    usernames = [record["username"] for record in records]
    if usernames:
        print_status("[+] Found unique usernames from LDAP.")
        return update_users_file(
            usernames,
            get_output_path(USERS_FILE),
            print_status,
        )
    print_status("[*] No usernames discovered via LDAP username extraction.")
    return True
