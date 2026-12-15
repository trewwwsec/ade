#!/usr/bin/env python3
"""
Host checking and /etc/hosts management for ADE.
"""

import hashlib
import ipaddress
import subprocess
import re
import time

from .utils import print_status, print_header, run_command


def check_host_nmap(
    r: str,
    use_pn_fallback: bool = True,
    timeout: float = 10.0,
) -> bool:
    """
    Check if target host is active using nmap and ping.
    
    Args:
        r: Target IP address
        use_pn_fallback: Currently unused (kept for compatibility)
        timeout: Maximum total seconds for all probes.
    
    Returns:
        bool: True if host is up, False otherwise
    
    Method:
        1. Try ICMP echo with nmap (-PE -sn -n)
        2. Fallback to direct ping if nmap doesn't confirm
    """
    print_header(f"Checking if host {r} is active with nmap")
    deadline = time.time() + max(timeout, 0)


    def run_nmap(args):
        """Run nmap within the shared probe deadline."""
        remaining = deadline - time.time()
        if remaining <= 0:
            return ""
        try:
            result = subprocess.run(
                args,
                capture_output=True,
                text=True,
                check=False,
                timeout=remaining,
            )
            return (result.stdout or "").strip()
        except (FileNotFoundError, PermissionError, subprocess.TimeoutExpired) as e:
            print_status(f"[!] Unable to run '{' '.join(args)}': {e}")
            return ""

    # Prefer non-sudo nmap so non-interactive runs don't crash when sudo is unavailable.
    nmap_commands = [
        ["nmap", "-PE", "-sn", "-n", r],
        ["sudo", "-n", "nmap", "-PE", "-sn", "-n", r],
    ]

    for command in nmap_commands:
        output = run_nmap(command)
        if re.search(r"Host is up.*latency", output, re.IGNORECASE):
            print_status(f"[+] Host {r} is active (nmap confirmed).")
            return True

    # Ping fallback uses only the deadline remaining after nmap probes.
    remaining = deadline - time.time()
    if remaining <= 0:
        return False
    try:
        ping = subprocess.run(
            ["ping", "-c", "1", "-W", "2", r],
            capture_output=True,
            text=True,
            check=False,
            timeout=remaining,
        )
        if "1 received" in ping.stdout or "bytes from" in ping.stdout:
            print_status(f"[+] Host {r} is active (confirmed via ping fallback).")
            return True
    except (FileNotFoundError, PermissionError, subprocess.TimeoutExpired) as e:
        print_status(f"[!] Unable to run ping fallback: {e}")

    return False


def wait_for_host(r: str, max_wait_seconds: int, poll_interval: int = 15) -> bool:
    """
    Poll check_host_nmap() until the host responds or the time budget runs out.

    Labs often take several minutes to finish booting after being started —
    this lets an operator launch ADE immediately instead of manually waiting
    and re-invoking it once the host is reachable.

    Args:
        r: Target IP address
        max_wait_seconds: Total time budget to keep polling, in seconds
        poll_interval: Seconds to sleep between polling attempts (default: 15)

    Returns:
        bool: True if the host became active within the time budget, False otherwise
    """
    start = time.time()
    deadline = start + max_wait_seconds

    while True:
        remaining = deadline - time.time()
        if remaining <= 0:
            return False

        host_up = check_host_nmap(r, timeout=remaining)
        now = time.time()
        if now > deadline:
            return False
        if host_up:
            return True

        elapsed = now - start
        remaining = deadline - now

        sleep_for = min(poll_interval, remaining)
        print_status(
            f"[*] Host not up yet — retrying in {sleep_for:.0f}s "
            f"(elapsed {elapsed:.0f}s / {max_wait_seconds}s budget)..."
        )
        time.sleep(sleep_for)


_DNS_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


def _validate_hosts_mapping(ip: str, fqdn: str, domain: str) -> None:
    """Reject values that cannot be represented as one safe hosts-file mapping."""
    ipaddress.ip_address(ip)
    for value, label in ((fqdn, "FQDN"), (domain, "domain")):
        if not value or len(value) > 253 or any(char.isspace() for char in value):
            raise ValueError(f"Invalid {label}: {value!r}")
        if any(not _DNS_LABEL.fullmatch(part) for part in value.split(".")):
            raise ValueError(f"Invalid {label}: {value!r}")


def _updated_hosts_content(lines: list[str], ip: str, fqdn: str, domain: str) -> tuple[str, bool]:
    """Return hosts content with exact target tokens replaced and other mappings preserved."""
    _validate_hosts_mapping(ip, fqdn, domain)
    targets = {fqdn.casefold(), domain.casefold()}
    references = []

    for index, raw_line in enumerate(lines):
        data = raw_line.split("#", 1)[0].split()
        if len(data) < 2:
            continue
        matched = {host.casefold() for host in data[1:] if host.casefold() in targets}
        if matched:
            references.append((index, data[0], matched))

    if (
        len(references) == 1
        and references[0][1] == ip
        and references[0][2] == targets
    ):
        return "".join(lines), False

    updated = []
    for raw_line in lines:
        newline = "\n" if raw_line.endswith("\n") else ""
        body = raw_line[:-1] if newline else raw_line
        data_part, marker, comment_part = body.partition("#")
        fields = data_part.split()
        if len(fields) < 2:
            updated.append(raw_line)
            continue

        hosts = fields[1:]
        remaining = [host for host in hosts if host.casefold() not in targets]
        if len(remaining) == len(hosts):
            updated.append(raw_line)
            continue

        comment = f"#{comment_part}" if marker else ""
        if remaining:
            rebuilt = f"{fields[0]} {' '.join(remaining)}"
            if comment:
                rebuilt += f" {comment}"
            updated.append(rebuilt + newline)
        elif comment:
            updated.append(comment + newline)

    if updated and not updated[-1].endswith("\n"):
        updated[-1] += "\n"
    updated.append(f"{ip} {fqdn} {domain}\n")
    return "".join(updated), True


_PRIVILEGED_HOSTS_UPDATE = r"""
import fcntl
import hashlib
import os
import stat
import sys
import tempfile

path, expected = sys.argv[1:3]
lock_fd = os.open(path + ".ade.lock", os.O_RDWR | os.O_CREAT, 0o600)
with os.fdopen(lock_fd, "r+b") as lock_file:
    fcntl.flock(lock_file, fcntl.LOCK_EX)
    metadata = os.stat(path, follow_symlinks=False)
    if not stat.S_ISREG(metadata.st_mode):
        raise SystemExit(74)
    with open(path, "rb") as current_file:
        current = current_file.read()
    if hashlib.sha256(current).hexdigest() != expected:
        raise SystemExit(75)

    replacement = sys.stdin.buffer.read()
    fd, temporary = tempfile.mkstemp(prefix=".ade-hosts-", dir=os.path.dirname(path))
    try:
        os.fchmod(fd, stat.S_IMODE(metadata.st_mode))
        os.fchown(fd, metadata.st_uid, metadata.st_gid)
        with os.fdopen(fd, "wb") as output:
            output.write(replacement)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        directory_fd = os.open(os.path.dirname(path), os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
"""


def ensure_hosts_entry(ip: str, fqdn: str, domain: str) -> bool:
    """
    Ensure /etc/hosts maps domain and FQDN to the correct IP.
    
    Args:
        ip: Target IP address
        fqdn: Fully qualified domain name (e.g., dc01.corp.local)
        domain: Domain name (e.g., corp.local)
    
    Returns:
        bool: True if modifications were made, False otherwise
    
    Behavior:
        - If domain maps to same IP: no change
        - If domain maps to different IP: remove old entry and add new one
        - If domain not present: add new entry
        - Always displays /etc/hosts content afterward
    """
    hosts_path = "/etc/hosts"
    try:
        _validate_hosts_mapping(ip, fqdn, domain)
    except ValueError as e:
        print_status(f"[!] Refusing unsafe /etc/hosts mapping: {e}")
        return False

    try:
        with open(hosts_path, "r", encoding="utf-8") as fh:
            original_content = fh.read()
            lines = original_content.splitlines(keepends=True)
    except Exception as e:
        print_status(f"[!] Unable to read {hosts_path}: {e}")
        return False

    new_content, modified = _updated_hosts_content(lines, ip, fqdn, domain)
    if not modified:
        print_status(
            f"\n[*] Domain '{domain}' and FQDN '{fqdn}' already map to {ip} "
            "in /etc/hosts (no change)."
        )
        run_command("cat /etc/hosts", "Current /etc/hosts contents", is_shell_command=True)
        return False

    try:
        expected_digest = hashlib.sha256(original_content.encode("utf-8")).hexdigest()
        subprocess.run(
            [
                "sudo",
                "python3",
                "-c",
                _PRIVILEGED_HOSTS_UPDATE,
                hosts_path,
                expected_digest,
            ],
            input=new_content,
            text=True,
            capture_output=True,
            check=True,
        )
        print_status(f"[+] Atomically updated /etc/hosts entry: {ip} {fqdn} {domain}")
    except Exception as e:
        print_status(f"[!] Failed to update {hosts_path}: {e}")
        run_command("cat /etc/hosts", "Current /etc/hosts contents", is_shell_command=True)
        return False
    # Always show current /etc/hosts contents
    run_command("cat /etc/hosts", "Current /etc/hosts contents", is_shell_command=True)
    return modified
