#!/usr/bin/env python3
"""
Utility functions for ADE - output formatting and command execution.
"""

import subprocess
import time
import re
from termcolor import colored

import datetime
from .config import TAG_COLORS, DEBUG, DEBUG_LOG_FILE
import sys
from . import config  # Import config module to access/modify global vars


RAW_OUTPUT_SUCCESS_PATTERNS = [
    re.compile(r"\[\+\]"),
    re.compile(r"Authenticated", re.IGNORECASE),
    re.compile(r"\bREAD\b", re.IGNORECASE),
    re.compile(r"\bWRITE\b", re.IGNORECASE),
    re.compile(r"SidTypeUser", re.IGNORECASE),
    re.compile(r"Pwn3d", re.IGNORECASE),
    re.compile(r"\$krb5asrep\$", re.IGNORECASE),
    re.compile(r"\$krb5tgs\$", re.IGNORECASE),
    re.compile(r"\bESC\d+\b", re.IGNORECASE),
    re.compile(r"VULNERABLE", re.IGNORECASE),
    re.compile(r"Template Name", re.IGNORECASE),
    re.compile(r"CA Name", re.IGNORECASE),
]


def init_debug_log():
    """Initialize the debug log file with a timestamp."""
    from .config import ensure_output_parent, get_output_path
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = get_output_path(f"ade_debug_{timestamp}.log")
    config.DEBUG_LOG_FILE = filename
    
    try:
        ensure_output_parent(filename)
        with open(filename, "w", encoding="utf-8") as f:
            f.write(f"[*] ADE Debug Log Started at {datetime.datetime.now()}\n")
            f.write(f"[*] Version: {config.__version__}\n")
            f.write("="*60 + "\n\n")
    except Exception as e:
        print(f"[!] Failed to create debug log file: {e}")


def log_debug(message: str):
    """Write a message to the debug log file if enabled."""
    if not config.DEBUG_LOG_FILE:
        return
        
    try:
        timestamp = datetime.datetime.now().strftime("%H:%M:%S")
        with open(config.DEBUG_LOG_FILE, "a", encoding="utf-8") as f:
            f.write(f"[{timestamp}] {message}\n")
    except Exception:
        pass


def debug_print(message: str):
    """Print a message only if debug mode is enabled."""
    if config.DEBUG:
        timestamp = datetime.datetime.now().strftime("%H:%M:%S")
        msg = f"[DEBUG] {message}"
        print(colored(msg, "cyan"))
        log_debug(msg)


def print_status(message: str) -> None:
    """
    Prints a status message with colored tags.
    
    Supported tags: [+], [-], [!], [!!!], [*], [INFO]
    Only the tags are colored, not the entire message.
    """
    # Write raw message to debug log
    log_debug(message)
    
    for tag, color in TAG_COLORS.items():
        if tag in message:
            message = message.replace(tag, colored(tag, color))
    print(f"{message}")


def print_header(title: str) -> None:
    """Prints a formatted section header in magenta."""
    log_debug(f"\n[HEADER] {title}")
    print(colored(f"\n\n{title}", "magenta"))


def line_has_successful_enumeration(line: str) -> bool:
    """Return True when a raw tool-output line looks like a useful positive finding."""
    return any(pattern.search(line) for pattern in RAW_OUTPUT_SUCCESS_PATTERNS)


def _output_as_text(value) -> str:
    """Normalize subprocess output, including timeout byte streams, to text."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def run_command(
    cmd_list_or_str,
    title: str,
    is_shell_command: bool = False,
    capture_output: bool = False,
    retry_on_empty: bool = False,
    retry_on_invalid: bool = False,
    max_retries: int = 2,
    timeout: int = None,
    cwd: str = None,
):
    """
    Execute a command with optional intelligent retry logic.

    Args:
        cmd_list_or_str: Command as list (e.g., ["nxc", "smb", ip]) or string for shell commands
        title: Description printed before command execution
        is_shell_command: If True, execute as shell command (default: False)
        capture_output: If True, return (output, returncode) tuple (default: False)
        retry_on_empty: Retry if command returns completely empty output (default: False)
        retry_on_invalid: Retry if output is empty, too short, or lacks success indicators (default: False)
                         This is a superset of retry_on_empty - handles all empty cases plus validation
        max_retries: Maximum number of attempts (default: 2)
        timeout: Maximum seconds to wait for the command before killing it and treating
                 it as a failed attempt (default: None = no timeout, matches prior behavior)
        cwd: Optional working directory for the subprocess.

    Returns:
        If capture_output=True: tuple of (output_string, return_code)
        If capture_output=False: tuple of (None, return_code)
    """
    print(colored(f"\n{title}", "blue"))
    log_debug(f"\n[COMMAND-TITLE] {title}")

    if isinstance(cmd_list_or_str, list):
        # Create display string with proper quoting for empty strings
        display_parts = []
        for part in cmd_list_or_str:
            if part == "":
                display_parts.append("''")
            elif " " in part:
                display_parts.append(f"'{part}'")
            else:
                display_parts.append(part)
        cmd_str = " ".join(display_parts)
    else:
        cmd_str = cmd_list_or_str

    if config.DEBUG:
        print(colored(f"$ {cmd_str}", "white"))
    log_debug(f"[EXEC] $ {cmd_str}")

    attempt = 0
    full_output = ""
    result = None
    
    # Success indicators for SMB commands (when retry_on_invalid is True)
    success_patterns = [
        r'\[\+\]',           # Success tag
        r'READ',             # Share permissions
        r'WRITE',            # Share permissions
        r'Authenticated',    # Auth success
        r'STATUS_SUCCESS',   # Explicit success
        r'SidTypeUser',      # RID brute results
        r'Connection Error', # Not a success per se, but valid output (don't retry endlessly)
    ]
    
    def colorize_tags(line):
        """Color only tags, not the whole line."""
        tag_patterns = {
            r"\[\+\]": colored("[+]", "green"),
            r"\[\-\]": colored("[-]", "red"),
            r"\[\!\]": colored("[!]", "red"),
            r"\[!!!\]": colored("[!!!]", "red"),
            r"\[\*\]": colored("[*]", "blue"),
            r"\[INFO\]": colored("[INFO]", "blue"),
        }
        for pattern, repl in tag_patterns.items():
            line = re.sub(pattern, repl, line)
        return line

    start_time = time.time()

    while attempt < max_retries:
        if attempt > 0:
            msg = f"[*] Retry attempt {attempt + 1}/{max_retries} (waiting 2 seconds)..."
            print_status(msg)
            time.sleep(2)  # Wait before retry
        
        try:
            run_kwargs = {
                "shell": is_shell_command,
                "capture_output": True,
                "text": True,
                "check": False,
                "timeout": timeout,
            }
            if cwd is not None:
                run_kwargs["cwd"] = cwd
            result = subprocess.run(cmd_list_or_str, **run_kwargs)
            full_output = result.stdout + result.stderr
            return_code = result.returncode
        except subprocess.TimeoutExpired as e:
            error_msg = f"[!] Command timed out after {timeout}s: {title}"
            print_status(error_msg)
            log_debug(error_msg)
            result = None
            full_output = _output_as_text(e.stdout) + _output_as_text(e.stderr)
            return_code = 124
        except Exception as e:
            error_msg = f"[!] Execution failed: {e}"
            print_status(error_msg)
            log_debug(error_msg)
            result = None
            full_output = ""
            return_code = 1

        # Debug logging of output
        if config.DEBUG:
            elapsed = time.time() - start_time
            debug_print(f"Command finished in {elapsed:.2f}s with RC: {return_code}")
            if result and result.stdout:
                log_debug("[STDOUT] " + result.stdout)
            if result and result.stderr:
                log_debug("[STDERR] " + result.stderr)

        lines = full_output.splitlines()
        if not lines and config.DEBUG:
            debug_print("(No output received)")

        if config.DEBUG:
            for line in lines:
                print(colorize_tags(line))
        else:
            for line in lines:
                if line_has_successful_enumeration(line):
                    print(colorize_tags(line))

        # Check if we should retry
        should_retry = False
        
        # Check for empty output
        if retry_on_empty and not full_output.strip() and attempt < max_retries - 1:
            should_retry = True
            msg = "[!] Command returned empty output, retrying..."
            print_status(msg)
        
        # Check for invalid/incomplete output (also checks for empty if retry_on_invalid is True)
        if retry_on_invalid and attempt < max_retries - 1:
            # Empty output is also invalid
            if not full_output.strip():
                should_retry = True
                msg = "[!] Command returned empty output, retrying..."
                print_status(msg)
            else:
                has_success_indicator = any(re.search(pattern, full_output, re.IGNORECASE) for pattern in success_patterns)
                
                # Check if output is suspiciously short (less than 50 chars, likely incomplete)
                is_too_short = len(full_output.strip()) < 50
                
                # If no success indicators, the output might be wrong/incomplete
                # OR if the output is suspiciously short
                if not has_success_indicator or is_too_short:
                    should_retry = True
                    if is_too_short:
                        msg = f"[!] Command output suspiciously short ({len(full_output.strip())} chars), retrying..."
                    else:
                        msg = "[!] Command output appears incomplete (no success indicators), retrying..."
                    print_status(msg)
        
        if should_retry:
            attempt += 1
            continue
        
        # Success or final attempt - break the loop
        break
    
    if capture_output:
        return full_output, return_code
    else:
        return None, return_code
