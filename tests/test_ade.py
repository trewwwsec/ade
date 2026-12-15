#!/usr/bin/env python3
"""
Test suite for ADE modular package.
"""

import sys
import os
import tempfile
import io
import contextlib
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def test_imports():
    """Test all module imports work correctly."""
    print("Testing module imports...")
    import ade
    from ade import main, __version__
    from ade.config import USERS_FILE, DEPENDENCIES, SECTION_ART, TAG_COLORS
    from ade.config import OUTPUT_DIR, get_output_path, AVAILABLE_MODULES, ENABLED_MODULES, module_enabled
    from ade.utils import print_status, print_header, run_command
    from ade.dependencies import check_dependencies
    from ade.host import check_host_nmap, ensure_hosts_entry
    from ade.discovery import domain_discovery
    from ade.credentials import verify_credentials
    from ade.ldap import ldap_enumeration
    from ade.users import update_users_file, create_users_from_nxc
    from ade.smb import smb_enum
    from ade.policy import get_password_policy, line_matches
    from ade.attacks import user_spraying, kerberoasting, try_user_file, save_hashes
    from ade.collection import bloodhound, bloodyad, adcs_certipy
    print("✓ All imports successful")


def test_config_values():
    """Test config values are set correctly."""
    print("Testing config values...")
    from ade.config import USERS_FILE, DEPENDENCIES, SECTION_ART, TAG_COLORS, __version__
    from ade.config import AVAILABLE_MODULES, INSTALL_COMMANDS
    
    assert USERS_FILE == "users.txt", f"USERS_FILE should be 'users.txt', got {USERS_FILE}"
    assert "nmap" in DEPENDENCIES, "nmap should be in DEPENDENCIES"
    assert "domain_discovery" in SECTION_ART, "domain_discovery should be in SECTION_ART"
    assert "[+]" in TAG_COLORS, "[+] should be in TAG_COLORS"
    assert __version__ == "1.2.0", f"Version should be 1.2.0, got {__version__}"
    assert "discovery" in AVAILABLE_MODULES, "discovery should be in AVAILABLE_MODULES"
    assert "kerberoast" in AVAILABLE_MODULES, "kerberoast should be in AVAILABLE_MODULES"
    assert len(AVAILABLE_MODULES) == 14, f"Should have 14 modules, got {len(AVAILABLE_MODULES)}"
    assert INSTALL_COMMANDS["bloodhound"] == "pipx install bloodhound-ce"
    print("✓ Config values correct")
    print(f"✓ Version: {__version__}")


def test_uv_install_config():
    """Test uv install config suppresses cross-filesystem link warnings."""
    print("Testing uv install config...")

    pyproject = Path(__file__).resolve().parent.parent / "pyproject.toml"
    content = pyproject.read_text(encoding="utf-8")

    assert "[tool.uv.pip]" in content, "Expected a [tool.uv.pip] section in pyproject.toml"
    assert 'link-mode = "copy"' in content, "Expected uv pip installs to force link-mode = copy"

    print("✓ uv install config is present")


def test_line_matches():
    """Test the line_matches pattern function."""
    print("Testing line_matches patterns...")
    from ade.policy import line_matches
    
    # Should match
    assert line_matches("[+] Success") == True, "Should match [+]"
    assert line_matches("[-] Failure") == False, "Should suppress failed output in normal mode"
    assert line_matches("[!] Warning") == False, "Should suppress warnings in normal mode"
    assert line_matches("STATUS_LOGON_FAILURE") == False, "Should suppress STATUS_ failures in normal mode"
    assert line_matches("User Authenticated successfully") == True, "Should match Authenticated"
    assert line_matches("Connection Error occurred") == False, "Should suppress connection errors in normal mode"
    
    # Should not match
    assert line_matches("random text without patterns") == False, "Should not match random text"
    assert line_matches("") == False, "Should not match empty string"
    
    print("✓ line_matches() works correctly")


def test_print_functions():
    """Test print utility functions don't crash."""
    print("Testing print utility functions...")
    from ade.utils import print_status, print_header
    
    # These should not raise exceptions
    print_status("[+] Test success message")
    print_status("[-] Test failure message")
    print_status("[*] Test info message")
    print_status("[!] Test warning message")
    print_status("[INFO] Test info tag")
    print_header("Test Header")
    
    print("✓ print_status() and print_header() work correctly")


def test_cli_help():
    """Test CLI argument parser."""
    print("Testing CLI argument parser...")
    import argparse
    
    # Create a parser to test args (without actually running)
    parser = argparse.ArgumentParser()
    parser.add_argument("-r", "--rhosts", required=True)
    parser.add_argument("-d", "--domain")
    parser.add_argument("-f", "--fqdn")
    parser.add_argument("-u", "--username", default="")
    parser.add_argument("-p", "--password", default="")
    parser.add_argument("-o", "--output-dir", default=None)
    parser.add_argument("--modules", default=None)
    parser.add_argument("--skip", default=None)
    
    # Test parsing
    args = parser.parse_args(["-r", "10.10.10.161", "-u", "testuser", "-p", "testpass"])
    assert args.rhosts == "10.10.10.161"
    assert args.username == "testuser"
    assert args.password == "testpass"
    assert args.output_dir is None
    assert args.modules is None
    assert args.skip is None
    
    # Test with output dir and modules
    args2 = parser.parse_args(["-r", "10.10.10.161", "-o", "myloot", "--skip", "bloodhound,adcs"])
    assert args2.output_dir == "myloot"
    assert args2.skip == "bloodhound,adcs"
    
    print("✓ CLI argument parsing works correctly")


def test_update_users_file():
    """Test the update_users_file function."""
    print("Testing update_users_file...")
    from ade.users import update_users_file
    
    # Create a temp file
    with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as f:
        temp_file = f.name
        f.write("ExistingUser\n")
        f.write("AnotherUser\n")
    
    try:
        # Test adding new users
        new_users = ["NewUser", "existinguser"]  # existinguser should be deduped (case-insensitive)
        update_users_file(new_users, temp_file, print)
        
        with open(temp_file, 'r') as f:
            content = f.read()
        
        assert "ExistingUser" in content or "existinguser" in content
        assert "NewUser" in content or "newuser" in content
        
        print("✓ update_users_file() works correctly")
    finally:
        os.unlink(temp_file)
    


def test_debug_mode():
    """Test debug mode configuration."""
    print("Testing debug mode configuration...")
    from ade import config
    from ade.utils import debug_print, init_debug_log
    
    # Test debug state initialization (default should be off)
    assert config.DEBUG == False, "Default debug state should be False"
    
    # Enable debug
    config.DEBUG = True
    assert config.DEBUG == True, "Debug state should be True after setting"
    
    # Test logger init doesn't crash
    old_output_dir = config.OUTPUT_DIR
    config.OUTPUT_DIR = None  # Use CWD for test
    init_debug_log()
    if config.DEBUG_LOG_FILE:
        assert "ade_debug_" in config.DEBUG_LOG_FILE, "Log filename format incorrect"
        # Cleanup log file
        try:
            os.unlink(config.DEBUG_LOG_FILE)
        except:
            pass
            
    # Reset
    config.DEBUG = False
    config.DEBUG_LOG_FILE = None
    config.OUTPUT_DIR = old_output_dir
    print("✓ Debug mode configuration works correctly")


def test_get_output_path():
    """Test the get_output_path helper routes files correctly."""
    print("Testing get_output_path...")
    from ade import config
    from ade.config import get_output_path
    
    # When OUTPUT_DIR is None, should return the filename as-is (CWD)
    old_output_dir = config.OUTPUT_DIR
    config.OUTPUT_DIR = None
    assert get_output_path("users.txt") == "users.txt", "Should return bare filename when OUTPUT_DIR is None"
    
    # When OUTPUT_DIR is set, should join paths
    config.OUTPUT_DIR = "/tmp/ade_test_loot"
    assert get_output_path("users.txt") == "/tmp/ade_test_loot/users.txt"
    assert get_output_path("hashes.txt") == "/tmp/ade_test_loot/hashes.txt"
    assert get_output_path("debug.log") == "/tmp/ade_test_loot/debug.log"
    
    # Restore
    config.OUTPUT_DIR = old_output_dir
    print("✓ get_output_path() works correctly")


def test_output_dir_creation():
    """Test that resolving OUTPUT_DIR does not eagerly create it."""
    print("Testing lazy output dir resolution...")
    from ade import cli, config
    
    with tempfile.TemporaryDirectory() as tmpdir:
        test_dir = os.path.join(tmpdir, "ade_test_output")
        
        # Should not exist yet
        assert not os.path.exists(test_dir)

        class _Args:
            rhosts = "10.10.10.10"
            output_dir = test_dir

        resolved = cli._resolve_output_dir(_Args())
        assert resolved == os.path.abspath(test_dir)
        assert config.OUTPUT_DIR == os.path.abspath(test_dir)
        assert not os.path.exists(test_dir), "Output directory should not be created during CLI setup"

        config.OUTPUT_DIR = None

    print("✓ Output directory is resolved lazily")


def test_module_enabled():
    """Test the module_enabled filter logic."""
    print("Testing module_enabled...")
    from ade import config
    from ade.config import module_enabled
    
    old_enabled = config.ENABLED_MODULES
    
    # When None, everything is enabled
    config.ENABLED_MODULES = None
    assert module_enabled("discovery") == True
    assert module_enabled("nonexistent") == True
    
    # When set, only listed modules are enabled
    config.ENABLED_MODULES = {"discovery", "smb", "ldap"}
    assert module_enabled("discovery") == True
    assert module_enabled("smb") == True
    assert module_enabled("bloodhound") == False
    assert module_enabled("adcs") == False
    
    # --skip simulation: all except skipped
    config.ENABLED_MODULES = set(config.AVAILABLE_MODULES) - {"bloodhound", "adcs"}
    assert module_enabled("discovery") == True
    assert module_enabled("smb") == True
    assert module_enabled("bloodhound") == False
    assert module_enabled("adcs") == False
    assert module_enabled("kerberoast") == True
    
    # Restore
    config.ENABLED_MODULES = old_enabled
    print("✓ module_enabled() works correctly")


def test_setup_modules_exact_selection():
    """Test --modules selects exactly the requested modules."""
    print("Testing exact --modules selection...")
    from ade import cli, config

    class _Args:
        modules = "bloodhound,smb"
        skip = None

    old_enabled = config.ENABLED_MODULES
    try:
        cli._setup_modules(_Args())
        assert config.ENABLED_MODULES == {"bloodhound", "smb"}, f"Unexpected module set: {config.ENABLED_MODULES}"
    finally:
        config.ENABLED_MODULES = old_enabled

    print("✓ --modules uses exact selection")


def test_setup_modules_skip_selection():
    """Test --skip removes only the requested modules."""
    print("Testing --skip selection...")
    from ade import cli, config

    class _Args:
        modules = None
        skip = "bloodhound,adcs"

    old_enabled = config.ENABLED_MODULES
    try:
        cli._setup_modules(_Args())
        assert "bloodhound" not in config.ENABLED_MODULES
        assert "adcs" not in config.ENABLED_MODULES
        assert "smb" in config.ENABLED_MODULES
    finally:
        config.ENABLED_MODULES = old_enabled

    print("✓ --skip selection works correctly")


def test_module_prerequisite_detection():
    """Test module prerequisite reporting helpers."""
    print("Testing module prerequisite detection...")
    from ade import cli

    class _Args:
        username = ""
        password = ""
        domain = None
        fqdn = None

    missing_asrep = cli._missing_module_requirements("asrep", _Args())
    missing_bloodhound = cli._missing_module_requirements("bloodhound", _Args())
    missing_laps = cli._missing_module_requirements("laps", _Args())

    class _AuthenticatedArgs(_Args):
        username = "alice"
        password = "secret"

    missing_authenticated_asrep = cli._missing_module_requirements("asrep", _AuthenticatedArgs())

    assert missing_asrep == [], f"Unexpected anonymous AS-REP requirements: {missing_asrep}"
    assert missing_authenticated_asrep == ["domain"], (
        f"Unexpected authenticated AS-REP requirements: {missing_authenticated_asrep}"
    )
    assert missing_bloodhound == ["credentials", "domain", "fqdn"], f"Unexpected bloodhound requirements: {missing_bloodhound}"
    assert missing_laps == ["credentials", "domain"], f"Unexpected laps requirements: {missing_laps}"

    print("✓ Module prerequisites are reported correctly")


def test_credential_success_wins_over_share_authorization_failure():
    """Authenticated sessions remain valid when share listing is denied."""
    from ade import credentials

    old_run = credentials.subprocess.run

    class _Result:
        stdout = "[+] CORP\\alice:secret\nError enumerating shares: STATUS_ACCESS_DENIED\n"
        stderr = ""

    credentials.subprocess.run = lambda *args, **kwargs: _Result()
    try:
        assert credentials.verify_credentials(
            "10.10.10.10", "alice", "secret"
        ) == "ok"
    finally:
        credentials.subprocess.run = old_run


def test_credential_failure_status_wins_over_password_text():
    """Failed-login status cannot be overridden by success-like password text."""
    from ade import credentials

    old_run = credentials.subprocess.run

    class _Result:
        stdout = "[-] CORP\\alice:Authenticated123 STATUS_LOGON_FAILURE\n"
        stderr = ""

    credentials.subprocess.run = lambda *args, **kwargs: _Result()
    try:
        assert credentials.verify_credentials(
            "10.10.10.10", "alice", "Authenticated123"
        ) == "bad"
    finally:
        credentials.subprocess.run = old_run


def test_credential_classification_ignores_status_text_inside_secrets():
    """Echoed usernames and passwords cannot supply classification tokens."""
    from ade import credentials

    old_run = credentials.subprocess.run
    cases = [
        ("alice", "MySTATUS_LOGON_FAILURE!", "[+] CORP\\alice:MySTATUS_LOGON_FAILURE!\n", "ok"),
        ("alice", "SPNEGO123!", "[-] CORP\\alice:SPNEGO123! STATUS_LOGON_FAILURE\n", "bad"),
        ("alice", "Authenticated123", "[-] CORP\\alice:Authenticated123 STATUS_ACCOUNT_DISABLED\n", "bad"),
        ("alice", "_", "[-] CORP\\alice:_ STATUS_LOGON_FAILURE\n", "bad"),
        ("STATUS", "secret", "[-] CORP\\STATUS:secret STATUS_LOGON_FAILURE\n", "bad"),
    ]

    try:
        for username, password, output, expected in cases:
            class _Result:
                stdout = output
                stderr = ""

            credentials.subprocess.run = lambda *args, **kwargs: _Result()
            assert credentials.verify_credentials(
                "10.10.10.10", username, password
            ) == expected
    finally:
        credentials.subprocess.run = old_run


def test_ldap_parser_preserves_record_boundaries_and_full_names():
    """LDAP records retain their own descriptions and complete attribute values."""
    from ade.ldap import _parse_ldap_user_records

    output = (
        "LDAP 10.10.10.10 389 DC01 [+] Response for object: CN=Carol,CN=Users,DC=corp,DC=local\n"
        "LDAP 10.10.10.10 389 DC01 sAMAccountName       carol\n"
        "LDAP 10.10.10.10 389 DC01 description          Carol description\n"
        "LDAP 10.10.10.10 389 DC01 dn: CN=Service Account,CN=Users,DC=corp,DC=local\n"
        "LDAP 10.10.10.10 389 DC01 description: Password hint for service\n"
        "LDAP 10.10.10.10 389 DC01 sAMAccountName: Service Account\n"
    )

    assert _parse_ldap_user_records(output) == [
        {"username": "carol", "description": "Carol description"},
        {"username": "Service Account", "description": "Password hint for service"},
    ]


def test_rid_parser_preserves_full_account_names():
    """RID brute output retains spaces inside account names."""
    from ade.users import _parse_rid_users

    output = (
        "SMB 10.10.10.10 445 DC01 1104: CORP\\Service Account (SidTypeUser)\n"
        "SMB 10.10.10.10 445 DC01 1105: CORP\\alice (SidTypeUser)\n"
    )

    assert _parse_rid_users(output) == ["Service Account", "alice"]


def test_machine_account_quota_uses_packaged_impacket_command():
    """Generated MAQ guidance uses the executable installed by Impacket."""
    from ade import checks
    import shlex

    old_run_command = checks.run_command
    checks.run_command = lambda *args, **kwargs: ("MachineAccountQuota: 10", 0)
    try:
        result = checks.machine_account_quota(
            "10.10.10.10",
            "alice",
            "O'Brien",
            "CORP.LOCAL",
        )
    finally:
        checks.run_command = old_run_command

    assert shlex.split(result["addcomputer_cmd"]) == [
        "addcomputer.py",
        "-dc-ip",
        "10.10.10.10",
        "-computer-pass",
        "Passw0rd!",
        "CORP.LOCAL/alice:<password>",
    ]


def test_hash_parsing():
    """Test that save_hashes correctly parses hash output."""
    print("Testing hash parsing...")
    from ade import config
    from ade.attacks import save_hashes
    
    with tempfile.TemporaryDirectory() as tmpdir:
        old_output_dir = config.OUTPUT_DIR
        config.OUTPUT_DIR = tmpdir
        
        # Test AS-REP hash parsing
        asrep_output = """
[*] Getting TGT for jsmith
$krb5asrep$23$jsmith@CORP.LOCAL:abc123def456...longhashdatahere
[*] Getting TGT for admin
$krb5asrep$23$admin@CORP.LOCAL:789xyz012abc...anotherlonghash
"""
        count = save_hashes(
            asrep_output,
            r'(\$krb5asrep\$.+)$',
            "asrep_hashes.txt",
            18200,
            "AS-REP"
        )
        assert count == 2, f"Should find 2 AS-REP hashes, got {count}"
        
        hash_file = os.path.join(tmpdir, "asrep_hashes.txt")
        assert os.path.exists(hash_file), "Hash file should be created"
        with open(hash_file) as f:
            lines = [l.strip() for l in f if l.strip()]
        assert len(lines) == 2, f"Hash file should have 2 lines, got {len(lines)}"
        assert lines[0].startswith("$krb5asrep$"), "First line should be an AS-REP hash"
        
        # Test Kerberoast hash parsing
        kerb_output = """
ServicePrincipalName  Name     MemberOf
----                  ----     --------
HTTP/web.corp.local   websvc   CN=Domain Admins
$krb5tgs$23$*websvc$CORP.LOCAL$HTTP/web.corp.local*$deadbeef...tgshash
"""
        count2 = save_hashes(
            kerb_output,
            r'(\$krb5tgs\$.+)$',
            "kerberoast_hashes.txt",
            13100,
            "Kerberoast"
        )
        assert count2 == 1, f"Should find 1 Kerberoast hash, got {count2}"
        
        # Test no-match case
        count3 = save_hashes("no hashes here", r'(\$krb5asrep\$.+)$', "none.txt", 18200, "AS-REP")
        assert count3 == 0, "Should find 0 hashes"
        
        # Test empty output
        count4 = save_hashes("", r'(\$krb5asrep\$.+)$', "none.txt", 18200, "AS-REP")
        assert count4 == 0, "Should return 0 for empty output"
        
        count5 = save_hashes(None, r'(\$krb5asrep\$.+)$', "none.txt", 18200, "AS-REP")
        assert count5 == 0, "Should return 0 for None output"
        
        # Restore
        config.OUTPUT_DIR = old_output_dir
    
    print("✓ Hash parsing works correctly")


def test_kerberoast_hashes_use_encryption_specific_modes():
    """Kerberoast artifacts and commands match each ticket encryption type."""
    from ade import attacks, config, summary

    old_output_dir = config.OUTPUT_DIR
    output = "\n".join(
        [
            "$krb5tgs$23$*rc4$CORP.LOCAL$svc*$one",
            "$krb5tgs$17$alice$CORP.LOCAL$svc$two",
            "$krb5tgs$18$bob$CORP.LOCAL$svc$three",
        ]
    )
    with tempfile.TemporaryDirectory() as tmpdir:
        config.OUTPUT_DIR = tmpdir
        try:
            count = attacks.save_kerberoast_hashes(output)
        finally:
            config.OUTPUT_DIR = old_output_dir

        assert count == 3
        assert Path(tmpdir, "kerberoast_hashes.txt").exists()
        assert Path(tmpdir, "kerberoast_aes128_hashes.txt").exists()
        assert Path(tmpdir, "kerberoast_aes256_hashes.txt").exists()

    assert summary._ARTIFACT_INFO["kerberoast_hashes.txt"]["mode"] == 13100
    assert summary._ARTIFACT_INFO["kerberoast_aes128_hashes.txt"]["mode"] == 19600
    assert summary._ARTIFACT_INFO["kerberoast_aes256_hashes.txt"]["mode"] == 19700


def test_save_hashes_quotes_spaced_artifact_paths():
    """Console cracking guidance round-trips paths containing spaces."""
    from ade import attacks, config
    import shlex

    old_output_dir = config.OUTPUT_DIR
    with tempfile.TemporaryDirectory(prefix="ade hashes ") as tmpdir:
        config.OUTPUT_DIR = tmpdir
        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf):
                attacks.save_hashes(
                    "$krb5asrep$23$alice@CORP.LOCAL:hash",
                    r"(\$krb5asrep\$.+)$",
                    "asrep_hashes.txt",
                    18200,
                    "AS-REP",
                )
        finally:
            config.OUTPUT_DIR = old_output_dir

        artifact = os.path.join(tmpdir, "asrep_hashes.txt")
        lines = buf.getvalue().splitlines()
        hashcat = next(line.strip() for line in lines if line.strip().startswith("hashcat "))
        john = next(line.strip() for line in lines if line.strip().startswith("john "))
        assert artifact in shlex.split(hashcat)
        assert artifact in shlex.split(john)


def test_asrep_roastable_user_extraction():
    """Test AS-REP hash output yields unique no-preauth usernames."""
    print("Testing AS-REP roastable user extraction...")
    from ade.attacks import _extract_asrep_roastable_users

    output = """
$krb5asrep$23$JSmith@CORP.LOCAL:abc123
$krb5asrep$23$admin@CORP.LOCAL:def456
$krb5asrep$23$jsmith@CORP.LOCAL:duplicate
$krb5asrep$23$Service Account@CORP.LOCAL:spaced
not a hash
"""

    assert _extract_asrep_roastable_users(output) == ["JSmith", "admin", "Service Account"]
    assert _extract_asrep_roastable_users("") == []
    assert _extract_asrep_roastable_users(None) == []

    print("✓ AS-REP roastable usernames are extracted correctly")


def test_get_user_spns_no_preauth_args_with_spaced_users_file():
    """Test no-preauth GetUserSPNs.py argv construction is shell-safe."""
    print("Testing no-preauth GetUserSPNs.py argv construction...")
    from ade.attacks import _get_user_spns_no_preauth_args

    users_file = "/tmp/ade spaced/users.txt"
    cmd = _get_user_spns_no_preauth_args("CORP.LOCAL", "dc01.corp.local", users_file, "jsmith")

    assert isinstance(cmd, list), "Command should be an argv list"
    assert cmd[0] == "GetUserSPNs.py"
    assert cmd == [
        "GetUserSPNs.py",
        "-no-preauth",
        "jsmith",
        "-usersfile",
        users_file,
        "-dc-host",
        "dc01.corp.local",
        "CORP.LOCAL/",
    ]

    print("✓ no-preauth GetUserSPNs.py argv construction is correct")


def test_asrep_roastable_users_request_spns_without_auth():
    """Test AS-REP roastable users trigger no-auth SPN requests and save TGS hashes."""
    print("Testing no-auth SPN requests from AS-REP roastable users...")
    from ade import attacks, config

    old_output_dir = config.OUTPUT_DIR
    old_run_command = attacks.run_command
    calls = []

    with tempfile.TemporaryDirectory(prefix="ade spaced ") as tmpdir:
        users_file = os.path.join(tmpdir, "users.txt")
        with open(users_file, "w", encoding="utf-8") as f:
            f.write("svc-http\n")

        def fake_run_command(cmd, title, **kwargs):
            calls.append((cmd, title, kwargs))
            return ("$krb5tgs$23$*svc-http$CORP.LOCAL$HTTP/web*$checksum$cipher", 0)

        config.OUTPUT_DIR = tmpdir
        attacks.run_command = fake_run_command

        try:
            count = attacks.request_spns_with_asrep_roastable_users(
                "$krb5asrep$23$jsmith@CORP.LOCAL:hashdata",
                "CORP.LOCAL",
                "dc01.corp.local",
                users_file,
            )
        finally:
            config.OUTPUT_DIR = old_output_dir
            attacks.run_command = old_run_command

        hash_file = os.path.join(tmpdir, "kerberoast_hashes.txt")
        assert count == 1, f"Expected one no-auth Kerberoast hash, got {count}"
        assert os.path.exists(hash_file), "No-auth Kerberoast hash file should be created"
        assert "$krb5tgs$23$*svc-http" in Path(hash_file).read_text(encoding="utf-8")

    assert len(calls) == 1
    cmd, title, kwargs = calls[0]
    assert cmd[0] == "GetUserSPNs.py"
    assert "-no-preauth" in cmd
    assert "jsmith" in cmd
    assert "-usersfile" in cmd
    assert " " in cmd[cmd.index("-usersfile") + 1], "Test requires a spaced users file path"
    assert "-dc-host" in cmd
    assert kwargs.get("capture_output") is True
    assert "without authentication" in title

    print("✓ AS-REP roastable users request SPNs without authentication")


def test_asrep_spn_request_skips_without_fqdn():
    """Test no-auth SPN requests skip cleanly when FQDN is unavailable."""
    print("Testing no-auth SPN request FQDN prerequisite...")
    from ade import attacks

    old_run_command = attacks.run_command
    calls = []
    attacks.run_command = lambda *args, **kwargs: calls.append((args, kwargs))

    try:
        count = attacks.request_spns_with_asrep_roastable_users(
            "$krb5asrep$23$jsmith@CORP.LOCAL:hashdata",
            "CORP.LOCAL",
            None,
            "/tmp/users.txt",
        )
    finally:
        attacks.run_command = old_run_command

    assert count == 0
    assert calls == [], "GetUserSPNs.py should not run without FQDN"

    print("✓ no-auth SPN requests skip without FQDN")


def test_gpp_passwords_recovers_and_saves_credentials():
    """Test gpp_passwords() parses nxc gpp_password/gpp_autologin output and saves findings."""
    print("Testing GPP password recovery and parsing...")
    from ade import checks, config

    old_output_dir = config.OUTPUT_DIR
    old_run_command = checks.run_command
    calls = []

    gpp_password_output = (
        "SMB   10.10.10.10   445   DC01   [+] Found credentials in Policies/{GUID}/Groups.xml\n"
        "SMB   10.10.10.10   445   DC01   GPP_PASSWORD Password: SuperSecretP@ss1\n"
        "SMB   10.10.10.10   445   DC01   GPP_PASSWORD userName: svc-backup\n"
        "SMB   10.10.10.10   445   DC01   GPP_PASSWORD changed: 2012-01-01 00:00:00\n"
    )
    gpp_autologin_output = (
        "SMB   10.10.10.10   445   DC01   GPP_AUTOLOGIN Usernames: ['svc-auto']\n"
        "SMB   10.10.10.10   445   DC01   GPP_AUTOLOGIN Domains: ['CORP']\n"
        "SMB   10.10.10.10   445   DC01   GPP_AUTOLOGIN Passwords: ['AutoLoginP@ss']\n"
    )

    def fake_run_command(cmd, title, **kwargs):
        calls.append((cmd, title, kwargs))
        if "gpp_password" in cmd:
            return (gpp_password_output, 0)
        return (gpp_autologin_output, 0)

    with tempfile.TemporaryDirectory() as tmpdir:
        config.OUTPUT_DIR = tmpdir
        checks.run_command = fake_run_command

        try:
            result = checks.gpp_passwords("10.10.10.10")
        finally:
            config.OUTPUT_DIR = old_output_dir
            checks.run_command = old_run_command

        assert result["found"] is True
        assert result["count"] == 2, f"Expected 2 GPP credentials, got {result['count']}"

        gpp_file = os.path.join(tmpdir, "gpp_passwords.txt")
        assert os.path.exists(gpp_file), "gpp_passwords.txt should be created"
        contents = Path(gpp_file).read_text(encoding="utf-8")
        assert "SuperSecretP@ss1" in contents
        assert "AutoLoginP@ss" in contents
        assert "svc-backup" in contents
        assert "Policies/{GUID}/Groups.xml" in contents
        assert "svc-auto" in contents
        assert "CORP" in contents

    assert len(calls) == 2, "Both gpp_password and gpp_autologin modules should run"
    assert any("-M" in cmd and "gpp_password" in cmd for cmd, _t, _k in calls)
    assert any("-M" in cmd and "gpp_autologin" in cmd for cmd, _t, _k in calls)

    print("✓ GPP passwords are recovered, parsed, and saved")


def test_gpp_passwords_no_findings():
    """Test gpp_passwords() reports no findings cleanly when nothing is recovered."""
    print("Testing GPP password recovery with no findings...")
    from ade import checks, config

    old_run_command = checks.run_command
    checks.run_command = lambda cmd, title, **kwargs: ("[*] Enumerated shares", 0)

    try:
        result = checks.gpp_passwords("10.10.10.10")
    finally:
        checks.run_command = old_run_command

    assert result == {"found": False, "count": 0, "path": None}

    print("✓ GPP passwords cleanly reports no findings")


def test_laps_readable_recovers_and_saves_passwords():
    """Test laps_readable() parses nxc laps output and saves recovered passwords."""
    print("Testing LAPS password recovery and parsing...")
    from ade import checks, config
    import json

    old_output_dir = config.OUTPUT_DIR
    old_run_command = checks.run_command
    calls = []

    laps_output = (
        "LDAP   10.10.10.10   389   DC01   [*] Getting LAPS Passwords\n"
        "LDAP   10.10.10.10   389   DC01   LAPS Computer:DC01$          User:Administrator     Password:R4nd0mL@psPassw0rd!\n"
    )

    def fake_run_command(cmd, title, **kwargs):
        calls.append((cmd, title, kwargs))
        return (laps_output, 0)

    with tempfile.TemporaryDirectory() as tmpdir:
        config.OUTPUT_DIR = tmpdir
        checks.run_command = fake_run_command

        try:
            result = checks.laps_readable("10.10.10.10", "jsmith", "Passw0rd!", "CORP.LOCAL")
        finally:
            config.OUTPUT_DIR = old_output_dir
            checks.run_command = old_run_command

        assert result["found"] is True
        assert result["count"] == 1, f"Expected 1 LAPS password, got {result['count']}"

        laps_file = os.path.join(tmpdir, "laps_passwords.txt")
        assert os.path.exists(laps_file), "laps_passwords.txt should be created"
        contents = json.loads(Path(laps_file).read_text(encoding="utf-8"))
        assert contents == {
            "computer": "DC01$",
            "username": "Administrator",
            "password": "R4nd0mL@psPassw0rd!",
        }

    assert len(calls) == 1
    cmd, _title, _kwargs = calls[0]
    assert cmd[0:2] == ["nxc", "ldap"]
    assert "-M" in cmd and "laps" in cmd

    print("✓ LAPS passwords are recovered, parsed, and saved")


def test_laps_readable_requires_credentials():
    """Test laps_readable() skips cleanly without credentials."""
    print("Testing LAPS check skips without credentials...")
    from ade import checks

    old_run_command = checks.run_command
    calls = []
    checks.run_command = lambda *args, **kwargs: calls.append((args, kwargs))

    try:
        result = checks.laps_readable("10.10.10.10", "", "", "CORP.LOCAL")
    finally:
        checks.run_command = old_run_command

    assert result == {"found": False, "count": 0, "path": None}
    assert calls == [], "LAPS module should not run without credentials"

    print("✓ LAPS check requires credentials")


def test_generate_summary_uses_real_findings():
    """Test generate_summary() surfaces real check results instead of static boilerplate."""
    print("Testing data-driven findings summary...")
    from ade import config, summary

    old_output_dir = config.OUTPUT_DIR

    with tempfile.TemporaryDirectory() as tmpdir:
        config.OUTPUT_DIR = tmpdir

        gpp_result = {"found": True, "count": 1, "path": os.path.join(tmpdir, "gpp_passwords.txt")}
        laps_result = {"found": True, "count": 1, "path": os.path.join(tmpdir, "laps_passwords.txt")}
        maq_result = {"quota": 10, "addcomputer_cmd": "addcomputer.py -dc-ip 10.10.10.10 -computer-pass 'Passw0rd!' 'CORP.LOCAL/user:pass'"}
        smb_signing_result = {"status": "disabled"}
        policy = {"lockout_threshold": 3}

        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf):
                summary.generate_summary(
                    "10.10.10.10", "CORP.LOCAL", "dc01.corp.local", "jsmith", False,
                    tmpdir, "ok",
                    smb_signing_result=smb_signing_result,
                    maq_result=maq_result,
                    gpp_result=gpp_result,
                    laps_result=laps_result,
                    policy=policy,
                )
        finally:
            config.OUTPUT_DIR = old_output_dir

        printed = buf.getvalue()
        assert "GPP/cpassword Credentials" in printed
        assert "LAPS Local Admin Passwords" in printed
        assert "MachineAccountQuota = 10" in printed
        assert "addcomputer.py -dc-ip 10.10.10.10" in printed
        assert "SMB Relay (Signing Disabled)" in printed
        assert "Lockout Caution" in printed

        summary_path = os.path.join(tmpdir, "ade_summary.txt")
        assert os.path.exists(summary_path), "ade_summary.txt should be written"
        contents = Path(summary_path).read_text(encoding="utf-8")
        assert "GPP/cpassword Credentials" in contents
        assert "LAPS Local Admin Passwords" in contents
        assert "QUICK REFERENCE COMMANDS" in contents
        assert "evil-winrm -i 10.10.10.10 -u jsmith" in contents
        assert "secretsdump.py" in contents
        assert "nxc smb 10.10.10.10" in contents
        assert "sudo bloodhound-ce" in contents

    print("✓ generate_summary() reflects real findings instead of static text")


def test_summary_shell_quotes_kerberos_cache_and_artifact_paths():
    """Persisted commands round-trip paths containing spaces."""
    from ade import config, summary
    import shlex

    old_output_dir = config.OUTPUT_DIR
    with tempfile.TemporaryDirectory(prefix="ade summary ") as tmpdir:
        config.OUTPUT_DIR = tmpdir
        Path(tmpdir, "asrep_hashes.txt").write_text("hash\n", encoding="utf-8")
        try:
            summary.generate_summary(
                "10.10.10.10",
                "CORP.LOCAL",
                "dc01.corp.local",
                "alice",
                True,
                tmpdir,
                "kerberos",
            )
        finally:
            config.OUTPUT_DIR = old_output_dir

        contents = Path(tmpdir, "ade_summary.txt").read_text(encoding="utf-8")
        winrm = next(line.strip() for line in contents.splitlines() if "evil-winrm" in line)
        secrets = next(line.strip() for line in contents.splitlines() if "secretsdump.py" in line)
        spray = next(line.strip() for line in contents.splitlines() if "nxc smb" in line)
        cache_assignment = f"KRB5CCNAME={os.path.join(tmpdir, 'alice.ccache')}"
        hashcat = next(line.strip() for line in contents.splitlines() if line.strip().startswith("hashcat "))

        assert shlex.split(winrm)[0] == cache_assignment
        assert shlex.split(secrets)[0] == cache_assignment
        assert os.path.join(tmpdir, "users.txt") in shlex.split(spray)
        assert os.path.join(tmpdir, "asrep_hashes.txt") in shlex.split(hashcat)


def test_generate_summary_degrades_gracefully_without_results():
    """Test generate_summary() still works when no result dicts are passed (skipped modules)."""
    print("Testing findings summary with no check results available...")
    from ade import config, summary

    old_output_dir = config.OUTPUT_DIR

    with tempfile.TemporaryDirectory() as tmpdir:
        config.OUTPUT_DIR = tmpdir

        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf):
                summary.generate_summary(
                    "10.10.10.10", None, None, "", False, tmpdir, "no-creds"
                )
        finally:
            config.OUTPUT_DIR = old_output_dir

        printed = buf.getvalue()
        assert "GPP/cpassword Credentials" not in printed
        assert "LAPS Local Admin Passwords" not in printed
        assert "Lockout Caution" not in printed

    print("✓ generate_summary() degrades gracefully without check results")


def test_plaintext_credential_artifacts_are_owner_only():
    """Recovered plaintext credentials and new output directories are private."""
    from ade import checks, config
    import stat

    old_output_dir = config.OUTPUT_DIR
    old_run_command = checks.run_command
    gpp_output = (
        "SMB DC01 [+] Found credentials in Policies/{GUID}/Groups.xml\n"
        "SMB DC01 GPP_PASSWORD Password: secret\n"
        "SMB DC01 GPP_PASSWORD userName: svc-backup\n"
    )
    laps_output = "LDAP DC01 LAPS Computer:WS01$ User:Admin Password:local-secret\n"

    with tempfile.TemporaryDirectory() as tmpdir:
        output_dir = Path(tmpdir, "loot")
        config.OUTPUT_DIR = str(output_dir)

        def fake_run(cmd, *args, **kwargs):
            if "gpp_password" in cmd:
                return gpp_output, 0
            if "gpp_autologin" in cmd:
                return "", 0
            return laps_output, 0

        checks.run_command = fake_run
        try:
            checks.gpp_passwords("10.10.10.10")
            checks.laps_readable("10.10.10.10", "alice", "secret", "CORP.LOCAL")
        finally:
            config.OUTPUT_DIR = old_output_dir
            checks.run_command = old_run_command

        assert stat.S_IMODE(output_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(Path(output_dir, "gpp_passwords.txt").stat().st_mode) == 0o600
        assert stat.S_IMODE(Path(output_dir, "laps_passwords.txt").stat().st_mode) == 0o600
def test_private_writer_rejects_symlink_destinations():
    """Sensitive writes never follow pre-existing symlinks."""
    from ade.config import write_private_text

    with tempfile.TemporaryDirectory() as tmpdir:
        target = Path(tmpdir, "target.txt")
        target.write_text("preserve", encoding="utf-8")
        link = Path(tmpdir, "gpp_passwords.txt")
        link.symlink_to(target)

        try:
            write_private_text(str(link), "overwrite")
        except OSError:
            pass
        else:
            raise AssertionError("Private writer must reject symlink destinations")

        assert target.read_text(encoding="utf-8") == "preserve"
        assert link.is_symlink()


def test_all_sensitive_artifacts_use_private_policy_and_redaction():
    """Logs, summaries, RID output, and staged tickets are owner-only."""
    from ade import config, smb, summary, users, utils
    import stat

    old_output_dir = config.OUTPUT_DIR
    old_debug_log = config.DEBUG_LOG_FILE
    old_users_run = users.run_command

    with tempfile.TemporaryDirectory() as tmpdir:
        output_dir = Path(tmpdir, "loot")
        config.OUTPUT_DIR = str(output_dir)
        config.DEBUG_LOG_FILE = None
        users.run_command = lambda *args, **kwargs: (
            "SMB DC01 1105: CORP\\alice (SidTypeUser)\n",
            0,
        )
        source_cache = Path(tmpdir, "alice.ccache")
        source_cache.write_bytes(b"ticket")
        source_cache.chmod(0o644)

        try:
            utils.init_debug_log()
            utils.log_debug("secret diagnostic")
            users.create_users_from_nxc(
                "10.10.10.10",
                users_file=str(output_dir / "users.txt"),
                debug_log=str(output_dir / "nxc_rid_debug.log"),
                username="alice",
                password="supersecret",
            )
            staged = smb._find_or_stage_ccache("alice", source_path=str(source_cache))
            summary.generate_summary(
                "10.10.10.10",
                "CORP.LOCAL",
                "dc01.corp.local",
                "alice",
                False,
                str(output_dir),
                "ok",
                maq_result={
                    "quota": 10,
                    "addcomputer_cmd": "addcomputer.py CORP.LOCAL/alice:supersecret",
                },
            )
        finally:
            config.OUTPUT_DIR = old_output_dir
            config.DEBUG_LOG_FILE = old_debug_log
            users.run_command = old_users_run

        sensitive = [
            Path(staged),
            output_dir / "nxc_rid_debug.log",
            output_dir / "ade_summary.txt",
            next(output_dir.glob("ade_debug_*.log")),
        ]
        assert all(stat.S_IMODE(path.stat().st_mode) == 0o600 for path in sensitive)
        assert "supersecret" not in (output_dir / "ade_summary.txt").read_text(encoding="utf-8")




def test_summary_inventories_persisted_credential_artifacts():
    """Rebuilt summaries discover credential artifacts from prior runs."""
    from ade import config, summary

    old_output_dir = config.OUTPUT_DIR
    with tempfile.TemporaryDirectory() as tmpdir:
        config.OUTPUT_DIR = tmpdir
        Path(tmpdir, "gpp_passwords.txt").write_text("raw GPP record\n", encoding="utf-8")
        Path(tmpdir, "laps_passwords.txt").write_text(
            '{"computer":"WS01$","username":"Admin","password":"secret"}\n',
            encoding="utf-8",
        )
        Path(tmpdir, "alice.ccache").write_bytes(b"ticket")
        bloodhound_dir = Path(tmpdir, "alice")
        bloodhound_dir.mkdir()
        Path(bloodhound_dir, "alice_bloodhound.zip").write_bytes(b"zip")
        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf):
                summary.generate_summary(
                    "10.10.10.10", "CORP.LOCAL", None, "", False, tmpdir, "no-creds"
                )
        finally:
            config.OUTPUT_DIR = old_output_dir

        printed = buf.getvalue()
        saved = Path(tmpdir, "ade_summary.txt").read_text(encoding="utf-8")
        assert "GPP/cpassword Credentials" in printed
        assert "LAPS Local Admin Passwords" in printed
        assert "gpp_passwords.txt" in saved
        assert "laps_passwords.txt" in saved
        assert "alice.ccache" in saved
        assert "alice_bloodhound.zip" in saved


def test_init_debug_log_creates_output_dir_on_first_write():
    """Test debug log creation lazily creates the configured output dir."""
    print("Testing debug log lazy output dir creation...")
    from ade import config, utils

    old_output_dir = config.OUTPUT_DIR
    old_debug_log = config.DEBUG_LOG_FILE

    with tempfile.TemporaryDirectory() as tmpdir:
        output_dir = os.path.join(tmpdir, "loot")
        assert not os.path.exists(output_dir)

        config.OUTPUT_DIR = output_dir
        config.DEBUG_LOG_FILE = None
        utils.init_debug_log()

        assert os.path.isdir(output_dir), "Output directory should be created when writing the first artifact"
        assert config.DEBUG_LOG_FILE is not None
        assert os.path.exists(config.DEBUG_LOG_FILE), "Debug log file should be created"

        os.unlink(config.DEBUG_LOG_FILE)

    config.OUTPUT_DIR = old_output_dir
    config.DEBUG_LOG_FILE = old_debug_log
    print("✓ Debug log creation lazily creates output dir")


def test_main_host_failure_does_not_create_output_dir():
    """Test startup failures do not leave an empty output directory behind."""
    print("Testing startup failure avoids creating output dir...")
    from ade import cli, config

    old_output_dir = config.OUTPUT_DIR
    old_debug = config.DEBUG
    old_check_dependencies = cli.check_dependencies
    old_check_host_nmap = cli.check_host_nmap
    argv_backup = sys.argv[:]

    with tempfile.TemporaryDirectory() as tmpdir:
        output_dir = os.path.join(tmpdir, "loot")
        cli.check_dependencies = lambda: None
        cli.check_host_nmap = lambda _target: False
        sys.argv = ["ade", "-r", "10.10.10.10", "-o", output_dir]

        try:
            try:
                cli.main()
            except SystemExit as exc:
                assert exc.code == 1, f"Expected exit code 1, got {exc.code}"
        finally:
            cli.check_dependencies = old_check_dependencies
            cli.check_host_nmap = old_check_host_nmap
            sys.argv = argv_backup
            config.OUTPUT_DIR = old_output_dir
            config.DEBUG = old_debug

        assert not os.path.exists(output_dir), "Startup failure should not create the output directory"

    print("✓ Startup failure leaves no empty output dir behind")


def test_main_resets_runtime_state_between_runs():
    """Test repeated main() calls do not leak mutable runtime state."""
    print("Testing repeated main() runtime-state cleanup...")
    from ade import cli, config

    old_check_dependencies = cli.check_dependencies
    old_check_host_nmap = cli.check_host_nmap
    old_domain_discovery = cli.domain_discovery
    old_verify_credentials = cli.verify_credentials
    old_smb_enum = cli.smb_enum
    old_ldap_enumeration = cli.ldap_enumeration
    old_user_spraying = cli.user_spraying
    old_kerberoasting = cli.kerberoasting
    old_bloodhound = cli.bloodhound
    old_bloodyad = cli.bloodyad
    old_adcs_certipy = cli.adcs_certipy
    old_smb_signing = cli.smb_signing
    old_machine_account_quota = cli.machine_account_quota
    old_gpp_passwords = cli.gpp_passwords
    old_laps_readable = cli.laps_readable
    old_get_password_policy = cli.get_password_policy
    old_generate_summary = cli.generate_summary
    argv_backup = sys.argv[:]
    old_krb5ccname = os.environ.get("KRB5CCNAME")

    cli.check_dependencies = lambda: None
    cli.check_host_nmap = lambda _target: True
    cli.domain_discovery = lambda _target: (None, None)
    cli.verify_credentials = lambda *_args, **_kwargs: "no-creds"
    def fake_smb_enum(*_args, **_kwargs):
        os.environ["KRB5CCNAME"] = "/tmp/ade-replacement.ccache"

    cli.smb_enum = fake_smb_enum
    cli.ldap_enumeration = lambda *_args, **_kwargs: None
    cli.user_spraying = lambda *_args, **_kwargs: None
    cli.kerberoasting = lambda *_args, **_kwargs: False
    cli.bloodhound = lambda *_args, **_kwargs: None
    cli.bloodyad = lambda *_args, **_kwargs: None
    cli.adcs_certipy = lambda *_args, **_kwargs: None
    cli.smb_signing = lambda *_args, **_kwargs: None
    cli.machine_account_quota = lambda *_args, **_kwargs: None
    cli.gpp_passwords = lambda *_args, **_kwargs: {"found": False, "count": 0, "path": None}
    cli.laps_readable = lambda *_args, **_kwargs: {"found": False, "count": 0, "path": None}
    cli.get_password_policy = lambda *_args, **_kwargs: None
    cli.generate_summary = lambda *_args, **_kwargs: None

    try:
        os.environ["KRB5CCNAME"] = "/tmp/operator-existing.ccache"
        sys.argv = ["ade", "-r", "10.10.10.10", "-o", "/tmp/ade_run_one", "--modules", "smb", "-v"]
        cli.main()
        assert config.OUTPUT_DIR is None, "OUTPUT_DIR should be reset after first run"
        assert config.ENABLED_MODULES is None, "ENABLED_MODULES should be reset after first run"
        assert config.DEBUG is False, "DEBUG should be reset after first run"
        assert config.DEBUG_LOG_FILE is None, "DEBUG_LOG_FILE should be reset after first run"
        assert os.environ["KRB5CCNAME"] == "/tmp/operator-existing.ccache", (
            "main() should restore the caller's Kerberos cache environment"
        )

        sys.argv = ["ade", "-r", "10.10.10.11", "-o", "/tmp/ade_run_two", "--skip", "bloodhound"]
        cli.main()
        assert config.OUTPUT_DIR is None, "OUTPUT_DIR should be reset after second run"
        assert config.ENABLED_MODULES is None, "ENABLED_MODULES should be reset after second run"
        assert config.DEBUG is False, "DEBUG should be reset after second run"
        assert config.DEBUG_LOG_FILE is None, "DEBUG_LOG_FILE should be reset after second run"
        assert os.environ["KRB5CCNAME"] == "/tmp/operator-existing.ccache", (
            "main() should restore the caller's Kerberos cache environment"
        )
    finally:
        cli.check_dependencies = old_check_dependencies
        cli.check_host_nmap = old_check_host_nmap
        cli.domain_discovery = old_domain_discovery
        cli.verify_credentials = old_verify_credentials
        cli.smb_enum = old_smb_enum
        cli.ldap_enumeration = old_ldap_enumeration
        cli.user_spraying = old_user_spraying
        cli.kerberoasting = old_kerberoasting
        cli.bloodhound = old_bloodhound
        cli.bloodyad = old_bloodyad
        cli.adcs_certipy = old_adcs_certipy
        cli.smb_signing = old_smb_signing
        cli.machine_account_quota = old_machine_account_quota
        cli.gpp_passwords = old_gpp_passwords
        cli.laps_readable = old_laps_readable
        cli.get_password_policy = old_get_password_policy
        cli.generate_summary = old_generate_summary
        sys.argv = argv_backup
        config.reset_runtime_state()
        if old_krb5ccname is None:
            os.environ.pop("KRB5CCNAME", None)
        else:
            os.environ["KRB5CCNAME"] = old_krb5ccname

    print("✓ Repeated main() calls reset runtime state")


def test_user_spraying_uses_argv_for_output_dir_with_spaces():
    """Test AS-REP roasting uses argv safely when output paths contain spaces."""
    print("Testing user_spraying() path safety with spaced output dir...")
    from ade import attacks, config

    old_output_dir = config.OUTPUT_DIR
    old_run_command = attacks.run_command
    old_print_header = attacks.print_header

    captured = {}

    with tempfile.TemporaryDirectory(prefix="ade spaced ") as tmpdir:
        users_file = os.path.join(tmpdir, "users.txt")
        with open(users_file, "w", encoding="utf-8") as f:
            f.write("jsmith\n")

        def fake_run_command(cmd, title, **kwargs):
            captured["cmd"] = cmd
            captured["title"] = title
            captured["kwargs"] = kwargs
            return ("$krb5asrep$23$jsmith@CORP.LOCAL:hashdata", 0)

        config.OUTPUT_DIR = tmpdir
        attacks.run_command = fake_run_command
        attacks.print_header = lambda *_args, **_kwargs: None

        try:
            attacks.user_spraying("10.10.10.10", "CORP.LOCAL", u="user", p="pass", cred_status="ok")
        finally:
            config.OUTPUT_DIR = old_output_dir
            attacks.run_command = old_run_command
            attacks.print_header = old_print_header

    assert isinstance(captured["cmd"], list), "GetNPUsers.py should be executed via argv list"
    assert captured["cmd"][0] == "GetNPUsers.py"
    assert "-usersfile" in captured["cmd"], "Expected -usersfile arg"
    users_idx = captured["cmd"].index("-usersfile") + 1
    assert " " in captured["cmd"][users_idx], "Test requires a spaced path"
    assert captured["kwargs"].get("capture_output") is True, "AS-REP call should capture output"
    print("✓ user_spraying() safely handles spaced output dirs")


def test_smb_enum_stages_newly_acquired_cache():
    """Test Kerberos SMB flow stages the cache created by this acquisition."""
    print("Testing smb_enum() ccache handling with output dir...")
    from ade import config, smb
    import shlex

    old_output_dir = config.OUTPUT_DIR
    old_run_command = smb.run_command
    old_print_header = smb.print_header
    old_create_users = smb.create_users_from_nxc
    old_krb5ccname = os.environ.get("KRB5CCNAME")

    with tempfile.TemporaryDirectory(prefix="ade smb ") as tmpdir:
        previous_cwd = os.getcwd()
        os.chdir(tmpdir)
        try:
            output_dir = os.path.join(tmpdir, "loot")
            config.OUTPUT_DIR = output_dir
            calls = []

            def fake_run_command(cmd, title, **kwargs):
                calls.append((cmd, title, kwargs))
                if isinstance(cmd, list) and cmd and cmd[0] == "getTGT.py":
                    acquisition_dir = kwargs["cwd"]
                    with open(
                        os.path.join(acquisition_dir, "alice.ccache"),
                        "w",
                        encoding="utf-8",
                    ) as f:
                        f.write("ticket")
                return ("", 0)

            smb.run_command = fake_run_command
            smb.print_header = lambda *_args, **_kwargs: None
            smb.create_users_from_nxc = lambda *args, **kwargs: True

            with io.StringIO() as buf, contextlib.redirect_stdout(buf):
                smb.smb_enum("10.10.10.10", "dc01.corp.local", "CORP.LOCAL", "alice", "pass", True)
                printed = buf.getvalue()

            routed_ccache = os.path.join(output_dir, "alice.ccache")
            assert os.path.exists(routed_ccache), "Cache should be copied into OUTPUT_DIR"
            assert os.environ.get("KRB5CCNAME") == os.path.abspath(routed_ccache)
            tgt_call = next(call for call in calls if call[0][0] == "getTGT.py")
            assert tgt_call[2]["cwd"] != tmpdir, "Ticket acquisition must use an isolated directory"
            manual = next(
                line.strip()
                for line in printed.splitlines()
                if line.strip().startswith("KRB5CCNAME=")
            )
            assert shlex.split(manual)[0] == f"KRB5CCNAME={os.path.abspath(routed_ccache)}"
        finally:
            os.chdir(previous_cwd)
            config.OUTPUT_DIR = old_output_dir
            smb.run_command = old_run_command
            smb.print_header = old_print_header
            smb.create_users_from_nxc = old_create_users
            if old_krb5ccname is None:
                os.environ.pop("KRB5CCNAME", None)
            else:
                os.environ["KRB5CCNAME"] = old_krb5ccname

    print("✓ smb_enum() handles ccache staging correctly")


def test_smb_enum_rejects_incomplete_kerberos_context():
    """Kerberos mode never falls back to NTLM when FQDN context is missing."""
    from ade import smb

    old_run_command = smb.run_command
    calls = []
    smb.run_command = lambda *args, **kwargs: calls.append((args, kwargs))
    try:
        assert smb.smb_enum(
            "10.10.10.10", None, "CORP.LOCAL", "alice", "secret", True
        ) is False
    finally:
        smb.run_command = old_run_command

    assert calls == []


def test_smb_enum_rejects_stale_cache_after_failed_acquisition():
    """A zero-exit getTGT error must not activate a pre-existing cache."""
    from ade import config, smb

    old_output_dir = config.OUTPUT_DIR
    old_run_command = smb.run_command
    old_print_header = smb.print_header
    old_create_users = smb.create_users_from_nxc
    old_krb5ccname = os.environ.get("KRB5CCNAME")

    with tempfile.TemporaryDirectory() as tmpdir:
        previous_cwd = os.getcwd()
        os.chdir(tmpdir)
        try:
            config.OUTPUT_DIR = os.path.join(tmpdir, "loot")
            Path("alice.ccache").write_text("stale", encoding="utf-8")
            calls = []

            def fake_run_command(cmd, title, **kwargs):
                calls.append((cmd, title, kwargs))
                if cmd[0] == "getTGT.py":
                    return ("KDC_ERR_PREAUTH_FAILED", 0)
                return ("", 0)

            smb.run_command = fake_run_command
            smb.print_header = lambda *_args, **_kwargs: None
            smb.create_users_from_nxc = lambda *args, **kwargs: True
            os.environ["KRB5CCNAME"] = "/operator/bob.ccache"

            result = smb.smb_enum(
                "10.10.10.10",
                "dc01.corp.local",
                "CORP.LOCAL",
                "alice",
                "wrong",
                True,
            )

            assert "KRB5CCNAME" not in os.environ
            assert result is False
            assert not any(
                cmd[0] == "nxc" and "-k" in cmd
                for cmd, _title, _kwargs in calls
            )
            assert not Path(config.OUTPUT_DIR, "alice.ccache").exists()
        finally:
            os.chdir(previous_cwd)
            config.OUTPUT_DIR = old_output_dir
            smb.run_command = old_run_command
            smb.print_header = old_print_header
            smb.create_users_from_nxc = old_create_users
            if old_krb5ccname is None:
                os.environ.pop("KRB5CCNAME", None)
            else:
                os.environ["KRB5CCNAME"] = old_krb5ccname


def test_main_stops_kerberos_modules_after_cache_acquisition_failure():
    """A failed ticket acquisition must stop downstream Kerberos modules."""
    from ade import cli

    old_check_dependencies = cli.check_dependencies
    old_check_host_nmap = cli.check_host_nmap
    old_verify_credentials = cli.verify_credentials
    old_smb_enum = cli.smb_enum
    old_bloodhound = cli.bloodhound
    old_generate_summary = cli.generate_summary
    old_krb5ccname = os.environ.get("KRB5CCNAME")
    argv_backup = sys.argv[:]
    bloodhound_calls = []
    summary_calls = []

    cli.check_dependencies = lambda: None
    cli.check_host_nmap = lambda _target: True
    cli.verify_credentials = lambda *_args: "kerberos"

    def failed_smb(*_args, **_kwargs):
        assert "KRB5CCNAME" not in os.environ
        return False

    cli.smb_enum = failed_smb
    cli.bloodhound = lambda *args, **kwargs: bloodhound_calls.append((args, kwargs))
    cli.generate_summary = lambda *args, **kwargs: summary_calls.append((args, kwargs))
    os.environ["KRB5CCNAME"] = "/operator/bob.ccache"
    sys.argv = [
        "ade",
        "-r", "10.10.10.10",
        "-d", "CORP.LOCAL",
        "-f", "dc01.corp.local",
        "-u", "alice",
        "-p", "wrong",
        "--modules", "creds,smb,bloodhound,summary",
    ]

    try:
        try:
            cli.main()
        except SystemExit as exc:
            assert exc.code == 1
        else:
            raise AssertionError("Kerberos acquisition failure must exit nonzero")
    finally:
        cli.check_dependencies = old_check_dependencies
        cli.check_host_nmap = old_check_host_nmap
        cli.verify_credentials = old_verify_credentials
        cli.smb_enum = old_smb_enum
        cli.bloodhound = old_bloodhound
        cli.generate_summary = old_generate_summary
        sys.argv = argv_backup
        if old_krb5ccname is None:
            os.environ.pop("KRB5CCNAME", None)
        else:
            os.environ["KRB5CCNAME"] = old_krb5ccname

    assert bloodhound_calls == []
    assert len(summary_calls) == 1
    assert "Kerberos ticket acquisition failed" in summary_calls[0][1]["failure"]


def test_host_check_handles_sudo_permission_error():
    """Test check_host_nmap gracefully handles sudo PermissionError."""
    print("Testing host check sudo PermissionError handling...")
    from ade import host

    original_run = host.subprocess.run
    calls = []

    class _Result:
        def __init__(self, stdout=""):
            self.stdout = stdout
            self.stderr = ""

    def fake_run(args, capture_output=True, text=True, check=False, timeout=None):
        calls.append((args, timeout))
        if args and args[0] == "sudo":
            raise PermissionError(1, "Operation not permitted", "sudo")
        if args and args[0] == "nmap":
            # Simulate no positive nmap match so function proceeds to ping fallback.
            return _Result(stdout="Host seems down.")
        if args and args[0] == "ping":
            return _Result(stdout="1 packets transmitted, 1 received, 0% packet loss")
        return _Result(stdout="")

    host.subprocess.run = fake_run
    try:
        ok = host.check_host_nmap("127.0.0.1")
        assert ok is True, "Host check should succeed via ping fallback without crashing"
        assert any(cmd[:2] == ["sudo", "-n"] for cmd, _timeout in calls)
        assert all(timeout is not None for _cmd, timeout in calls)
    finally:
        host.subprocess.run = original_run

    print("✓ check_host_nmap() handles sudo PermissionError correctly")


def test_wait_for_host_succeeds_after_retries():
    """Test wait_for_host() polls check_host_nmap until it succeeds within budget."""
    print("Testing wait_for_host() success after retries...")
    from ade import host

    old_check_host_nmap = host.check_host_nmap
    old_sleep = host.time.sleep
    calls = [0]

    def fake_check_host_nmap(_r, timeout=None):
        calls[0] += 1
        assert timeout is not None and timeout <= 300
        return calls[0] >= 3

    host.check_host_nmap = fake_check_host_nmap
    host.time.sleep = lambda _seconds: None  # Don't actually sleep in tests

    try:
        result = host.wait_for_host("10.10.10.10", max_wait_seconds=300, poll_interval=15)
        assert result is True, "wait_for_host should succeed once check_host_nmap returns True"
        assert calls[0] == 3, f"Expected 3 polling attempts, got {calls[0]}"
    finally:
        host.check_host_nmap = old_check_host_nmap
        host.time.sleep = old_sleep

    print("✓ wait_for_host() succeeds after retries within budget")


def test_wait_for_host_times_out():
    """Test wait_for_host() gives up once the time budget is exhausted."""
    print("Testing wait_for_host() timeout behavior...")
    from ade import host

    old_check_host_nmap = host.check_host_nmap
    old_time = host.time.time
    old_sleep = host.time.sleep
    calls = [0]

    # Simulate a clock that advances by 20s every check, exceeding a 50s budget after 3 checks.
    fake_clock = [1000.0]

    def fake_time():
        return fake_clock[0]

    def fake_check_host_nmap(_r, timeout=None):
        calls[0] += 1
        assert timeout is not None
        fake_clock[0] += 20
        return False

    host.check_host_nmap = fake_check_host_nmap
    host.time.time = fake_time
    host.time.sleep = lambda _seconds: None

    try:
        result = host.wait_for_host("10.10.10.10", max_wait_seconds=50, poll_interval=15)
        assert result is False, "wait_for_host should give up once the budget is exhausted"
        assert calls[0] >= 2, f"Expected at least 2 polling attempts, got {calls[0]}"
    finally:
        host.check_host_nmap = old_check_host_nmap
        host.time.time = old_time
        host.time.sleep = old_sleep

    print("✓ wait_for_host() stops once the time budget is exhausted")


def test_wait_for_host_rejects_success_after_deadline():
    """A probe that finishes after the deadline cannot report success."""
    from ade import host

    old_check_host_nmap = host.check_host_nmap
    old_time = host.time.time
    fake_clock = [1000.0]

    def fake_time():
        return fake_clock[0]

    def late_success(_r, timeout=None):
        assert timeout == 1
        fake_clock[0] += 2
        return True

    host.check_host_nmap = late_success
    host.time.time = fake_time
    try:
        assert host.wait_for_host("10.10.10.10", max_wait_seconds=1) is False
    finally:
        host.check_host_nmap = old_check_host_nmap
        host.time.time = old_time


def test_run_command_timeout_retries_and_reports():
    """Test run_command() treats subprocess.TimeoutExpired as a failed, retryable attempt."""
    print("Testing run_command() timeout handling...")
    from ade import config, utils
    import subprocess as subprocess_module

    original_run = utils.subprocess.run
    old_debug = config.DEBUG
    call_count = [0]

    def fake_run(cmd, shell, capture_output, text, check, timeout=None):
        call_count[0] += 1
        raise subprocess_module.TimeoutExpired(cmd=cmd, timeout=timeout)

    utils.subprocess.run = fake_run
    config.DEBUG = False

    try:
        output, rc = utils.run_command(
            ["certipy", "find"], "Find vulnerable cert templates",
            capture_output=True, max_retries=2, timeout=5
        )
        assert rc == 124, f"Expected return code 124 for a timeout, got {rc}"
        assert output == "", f"Expected empty output on timeout, got {output!r}"
        assert call_count[0] == 1, f"Timeout without retry_on_invalid should not retry, got {call_count[0]} attempts"
    finally:
        utils.subprocess.run = original_run
        config.DEBUG = old_debug

    print("✓ run_command() handles subprocess timeouts cleanly")


def test_run_command_filters_raw_output_by_default():
    """Test run_command only prints successful findings unless verbose mode is enabled."""
    print("Testing run_command() default output filtering...")
    from ade import config, utils

    original_run = utils.subprocess.run
    old_debug = config.DEBUG

    class _Result:
        stdout = "[+] share READ\n[-] STATUS_LOGON_FAILURE\nTemplate Name: ESC1-Web\n"
        stderr = ""
        returncode = 0

    utils.subprocess.run = lambda *args, **kwargs: _Result()
    config.DEBUG = False

    try:
        with io.StringIO() as buf, contextlib.redirect_stdout(buf):
            utils.run_command(["demo"], "Demo command")
            output = buf.getvalue()
    finally:
        utils.subprocess.run = original_run
        config.DEBUG = old_debug

    assert "Demo command" in output, "Command title should still be shown"
    assert "[+] share READ" in output, "Successful findings should be shown"
    assert "Template Name: ESC1-Web" in output, "Positive ADCS findings should be shown"
    assert "STATUS_LOGON_FAILURE" not in output, "Failure chatter should be hidden by default"
    assert "$ demo" not in output, "Raw command should be hidden by default"
    print("✓ run_command() hides noisy raw output by default")


def test_run_command_exception_clears_result_on_retry():
    """Test run_command clears result when subprocess.run raises during retry."""
    print("Testing run_command() exception clears stale result on retry...")
    from ade import config, utils

    original_run = utils.subprocess.run
    old_debug = config.DEBUG

    call_count = [0]

    class _Result:
        stdout = "valid output"
        stderr = ""
        returncode = 0

    def fake_run(cmd, shell, capture_output, text, check, timeout=None):
        call_count[0] += 1
        if call_count[0] == 1:
            return _Result()
        # Second call raises an exception
        raise OSError("command not found")

    utils.subprocess.run = fake_run
    config.DEBUG = True

    try:
        # Should not crash; first call succeeds, second raises, result cleared to None
        _, rc = utils.run_command(["demo"], "Demo retry command",
                                  capture_output=True, retry_on_invalid=True, max_retries=2)
        assert rc == 1, f"Expected return code 1 after exception, got {rc}"
        assert call_count[0] == 2, f"Expected 2 attempts, got {call_count[0]}"
    finally:
        utils.subprocess.run = original_run
        config.DEBUG = old_debug

    print("✓ run_command() clears result on exception retry")


def test_run_command_shows_raw_output_in_verbose_mode():
    """Test run_command prints full subprocess output in verbose mode."""
    print("Testing run_command() verbose mode...")
    from ade import config, utils

    original_run = utils.subprocess.run
    old_debug = config.DEBUG

    class _Result:
        stdout = "[+] share READ\n[-] STATUS_LOGON_FAILURE\n"
        stderr = ""
        returncode = 0

    utils.subprocess.run = lambda *args, **kwargs: _Result()
    config.DEBUG = True

    try:
        with io.StringIO() as buf, contextlib.redirect_stdout(buf):
            utils.run_command(["demo"], "Demo command")
            output = buf.getvalue()
    finally:
        utils.subprocess.run = original_run
        config.DEBUG = old_debug

    assert "$ demo" in output, "Verbose mode should show the raw command"
    assert "STATUS_LOGON_FAILURE" in output, "Verbose mode should show full raw output"
    print("✓ run_command() preserves raw output in verbose mode")


def test_asrep_command_failure_propagates():
    """An enabled AS-REP command timeout is a module failure."""
    from ade import attacks, config

    old_output_dir = config.OUTPUT_DIR
    old_run_command = attacks.run_command
    with tempfile.TemporaryDirectory() as tmpdir:
        config.OUTPUT_DIR = tmpdir
        Path(tmpdir, "users.txt").write_text("alice\n", encoding="utf-8")
        attacks.run_command = lambda *args, **kwargs: ("timeout", 124)
        try:
            assert attacks.user_spraying(
                "10.10.10.10", "CORP.LOCAL", "dc01.corp.local"
            ) is False
        finally:
            config.OUTPUT_DIR = old_output_dir
            attacks.run_command = old_run_command


def test_username_persistence_failure_propagates():
    """Username writers and LDAP report persistence failures."""
    from ade import ldap, users
    from unittest.mock import patch

    with tempfile.TemporaryDirectory() as tmpdir:
        with patch("builtins.open", side_effect=PermissionError("denied")):
            assert users.update_users_file(
                ["alice"], os.path.join(tmpdir, "users.txt"), lambda _message: None
            ) is False

    old_run_command = ldap.run_command
    old_update_users = ldap.update_users_file
    ldap.run_command = lambda *args, **kwargs: (
        "LDAP DC01 [+] Response for object: CN=Alice\n"
        "LDAP DC01 sAMAccountName       alice\n",
        0,
    )
    ldap.update_users_file = lambda *args, **kwargs: False
    try:
        assert ldap.ldap_enumeration("10.10.10.10", "", "", False) is False
    finally:
        ldap.run_command = old_run_command
        ldap.update_users_file = old_update_users


def test_explicit_context_skips_discovery():
    """Supplied domain and FQDN are authoritative and avoid discovery."""
    from ade import cli

    old_check_dependencies = cli.check_dependencies
    old_check_host_nmap = cli.check_host_nmap
    old_domain_discovery = cli.domain_discovery
    argv_backup = sys.argv[:]
    calls = []
    cli.check_dependencies = lambda: None
    cli.check_host_nmap = lambda _target: True
    cli.domain_discovery = lambda _target: calls.append(_target)
    sys.argv = [
        "ade", "-r", "10.10.10.10", "-d", "CORP.LOCAL",
        "-f", "dc01.corp.local", "--modules", "discovery",
    ]
    try:
        cli.main()
    finally:
        cli.check_dependencies = old_check_dependencies
        cli.check_host_nmap = old_check_host_nmap
        cli.domain_discovery = old_domain_discovery
        sys.argv = argv_backup

    assert calls == []


def test_summary_only_cli_is_offline():
    """Summary-only selection bypasses dependencies, host probes, and policy refresh."""
    from ade import cli

    old_check_dependencies = cli.check_dependencies
    old_check_host_nmap = cli.check_host_nmap
    old_get_password_policy = cli.get_password_policy
    old_generate_summary = cli.generate_summary
    argv_backup = sys.argv[:]
    calls = []

    cli.check_dependencies = lambda: calls.append("dependencies")
    cli.check_host_nmap = lambda _target: calls.append("host")
    cli.get_password_policy = lambda *args, **kwargs: calls.append("policy")
    cli.generate_summary = lambda *args, **kwargs: True
    sys.argv = ["ade", "-r", "10.10.10.10", "--modules", "summary"]
    try:
        cli.main()
    finally:
        cli.check_dependencies = old_check_dependencies
        cli.check_host_nmap = old_check_host_nmap
        cli.get_password_policy = old_get_password_policy
        cli.generate_summary = old_generate_summary
        sys.argv = argv_backup

    assert calls == []


def test_unverified_exact_asrep_selection_still_roasts_without_spraying():
    """Skipping credential verification must not disable non-auth AS-REP requests."""
    from ade import attacks, config

    old_output_dir = config.OUTPUT_DIR
    old_run_command = attacks.run_command
    old_try_user_file = attacks.try_user_file
    calls = []

    with tempfile.TemporaryDirectory() as tmpdir:
        config.OUTPUT_DIR = tmpdir
        Path(tmpdir, "users.txt").write_text("alice\n", encoding="utf-8")

        def fake_run_command(cmd, title, **kwargs):
            calls.append((cmd, title, kwargs))
            return ("", 0)

        attacks.run_command = fake_run_command
        attacks.try_user_file = lambda *args, **kwargs: calls.append(("spray", args, kwargs))
        try:
            attacks.user_spraying(
                "10.10.10.10",
                "CORP.LOCAL",
                "dc01.corp.local",
                "alice",
                "secret",
                cred_status="not-checked",
            )
        finally:
            config.OUTPUT_DIR = old_output_dir
            attacks.run_command = old_run_command
            attacks.try_user_file = old_try_user_file

    assert any(call[0][0] == "GetNPUsers.py" for call in calls if isinstance(call[0], list))
    assert not any(call[0] == "spray" for call in calls)



def test_user_spraying_without_domain_only_attempts_safe_spray():
    """Domainless anonymous runs spray discovered users without invoking Kerberos tools."""
    from ade import attacks, config

    old_output_dir = config.OUTPUT_DIR
    old_run_command = attacks.run_command
    old_get_password_policy = attacks.get_password_policy
    old_try_user_file = attacks.try_user_file
    command_calls = []
    policy_calls = []
    spray_calls = []
    policy = {"lockout_threshold": 0, "safe_to_spray": True}

    with tempfile.TemporaryDirectory() as tmpdir:
        config.OUTPUT_DIR = tmpdir
        users_file = Path(tmpdir, "users.txt")
        users_file.write_text("alice\n", encoding="utf-8")
        attacks.run_command = lambda *args, **kwargs: command_calls.append((args, kwargs)) or ("", 0)
        attacks.get_password_policy = (
            lambda *args, **kwargs: policy_calls.append((args, kwargs)) or policy
        )
        attacks.try_user_file = lambda *args, **kwargs: spray_calls.append((args, kwargs))

        try:
            result = attacks.user_spraying("10.10.10.10", None)
        finally:
            config.OUTPUT_DIR = old_output_dir
            attacks.run_command = old_run_command
            attacks.get_password_policy = old_get_password_policy
            attacks.try_user_file = old_try_user_file

    assert result is True
    assert command_calls == []
    assert policy_calls == [(("10.10.10.10", None, None, False), {})]
    assert spray_calls == [
        ((str(users_file), "10.10.10.10"), {"note": "Attempt user:user", "policy": policy})
    ]


def test_supplied_unverified_credentials_never_fall_through_to_spraying():
    """Supplied credentials must never enter the anonymous spraying path."""
    from ade import attacks, config

    old_output_dir = config.OUTPUT_DIR
    old_run_command = attacks.run_command
    old_try_user_file = attacks.try_user_file
    old_print_header = attacks.print_header
    calls = []

    with tempfile.TemporaryDirectory() as tmpdir:
        config.OUTPUT_DIR = tmpdir
        Path(tmpdir, "users.txt").write_text("alice\n", encoding="utf-8")
        attacks.run_command = lambda *args, **kwargs: calls.append(("command", args, kwargs))
        attacks.try_user_file = lambda *args, **kwargs: calls.append(("spray", args, kwargs))
        attacks.print_header = lambda *_args, **_kwargs: None

        try:
            attacks.user_spraying(
                "10.10.10.10",
                "CORP.LOCAL",
                "dc01.corp.local",
                "alice",
                "secret",
                cred_status="no-creds",
            )
        finally:
            config.OUTPUT_DIR = old_output_dir
            attacks.run_command = old_run_command
            attacks.try_user_file = old_try_user_file
            attacks.print_header = old_print_header

    assert not any(call[0] == "spray" for call in calls)


def test_unknown_password_policy_blocks_spraying():
    """An unavailable policy must fail closed before any login attempt."""
    from ade import attacks

    old_run = attacks.subprocess.run
    calls = []

    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8") as users:
        users.write("Alice\n")
        users.flush()
        attacks.subprocess.run = lambda *args, **kwargs: calls.append((args, kwargs))
        try:
            attacks.try_user_file(users.name, "10.10.10.10", policy=None)
        finally:
            attacks.subprocess.run = old_run

    assert calls == []


def test_password_policy_without_threshold_is_not_safe_to_spray():
    """A response that does not contain a threshold is still an unknown policy."""
    from ade import policy

    old_run_command = policy.run_command
    policy.run_command = lambda *args, **kwargs: ("STATUS_ACCESS_DENIED", 1)
    try:
        result = policy.get_password_policy("10.10.10.10")
    finally:
        policy.run_command = old_run_command

    assert result["lockout_threshold"] is None
    assert result["safe_to_spray"] is False


def test_spraying_deduplicates_case_insensitive_principals():
    """Case variants in users.txt represent one AD principal and one attempt."""
    from ade import attacks

    old_run = attacks.subprocess.run
    calls = []

    class _Result:
        stdout = ""

    def fake_run(args, **kwargs):
        calls.append(args)
        return _Result()

    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8") as users:
        users.write("Alice\nalice\nALICE\n")
        users.flush()
        attacks.subprocess.run = fake_run
        try:
            attacks.try_user_file(
                users.name,
                "10.10.10.10",
                policy={"lockout_threshold": 0, "safe_to_spray": True},
            )
        finally:
            attacks.subprocess.run = old_run

    assert len(calls) == 1


def test_bloodhound_uses_output_directory_and_validates_archive():
    """BloodHound must run in its artifact directory with a basename prefix."""
    from ade import collection, config
    import zipfile

    old_output_dir = config.OUTPUT_DIR
    old_run_command = collection.run_command
    calls = []

    with tempfile.TemporaryDirectory() as tmpdir:
        config.OUTPUT_DIR = tmpdir

        def fake_run_command(cmd, title, **kwargs):
            calls.append((cmd, kwargs))
            assert kwargs["cwd"] == os.path.join(tmpdir, "alice")
            assert cmd[cmd.index("-op") + 1] == "alice"
            archive = Path(kwargs["cwd"], "alice_bloodhound.zip")
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("users.json", "{}")
            return ("", 0)

        collection.run_command = fake_run_command
        try:
            collection.bloodhound(
                "10.10.10.10", "dc01.corp.local", "CORP.LOCAL", "alice", "secret", False
            )
        finally:
            config.OUTPUT_DIR = old_output_dir
            collection.run_command = old_run_command

    assert len(calls) == 1



def test_bloodhound_falls_back_to_bloodyad_and_validates_archive():
    """Exhausted BloodHound retries use bloodyAD and require a fresh valid ZIP."""
    from ade import collection, config
    import zipfile

    old_output_dir = config.OUTPUT_DIR
    old_run_command = collection.run_command
    old_sleep = collection.time.sleep
    calls = []

    with tempfile.TemporaryDirectory() as tmpdir:
        config.OUTPUT_DIR = tmpdir

        def fake_run_command(cmd, title, **kwargs):
            calls.append((cmd, title, kwargs))
            if cmd[0] == "bloodhound-ce-python":
                return ("collector failed", 1)
            archive = Path(kwargs["cwd"], "bloodyad_bloodhound.zip")
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("users.json", "{}")
            return ("", 0)

        collection.run_command = fake_run_command
        collection.time.sleep = lambda _seconds: None
        try:
            result = collection.bloodhound(
                "10.10.10.10",
                "dc01.corp.local",
                "CORP.LOCAL",
                "alice",
                "secret",
                True,
            )
        finally:
            config.OUTPUT_DIR = old_output_dir
            collection.run_command = old_run_command
            collection.time.sleep = old_sleep

    assert result is True
    assert [call[0][0] for call in calls] == [
        "bloodhound-ce-python",
        "bloodhound-ce-python",
        "bloodyAD",
    ]
    fallback_cmd, _, fallback_kwargs = calls[-1]
    assert fallback_cmd == [
        "bloodyAD",
        "-u", "alice",
        "-p", "secret",
        "-k",
        "-d", "CORP.LOCAL",
        "--dc-ip", "10.10.10.10",
        "--host", "dc01.corp.local",
        "get", "bloodhound",
    ]
    assert fallback_kwargs["cwd"] == os.path.join(tmpdir, "alice")


def test_bloodhound_returns_failure_after_exhausted_retries():
    """BloodHound reports False when no attempt produces a valid archive."""
    from ade import collection, config

    old_output_dir = config.OUTPUT_DIR
    old_run_command = collection.run_command
    old_sleep = collection.time.sleep
    calls = []

    with tempfile.TemporaryDirectory() as tmpdir:
        config.OUTPUT_DIR = tmpdir
        collection.run_command = lambda *args, **kwargs: calls.append((args, kwargs)) or ("timeout", 124)
        collection.time.sleep = lambda _seconds: None
        try:
            result = collection.bloodhound(
                "10.10.10.10",
                "dc01.corp.local",
                "CORP.LOCAL",
                "alice",
                "secret",
                False,
            )
        finally:
            config.OUTPUT_DIR = old_output_dir
            collection.run_command = old_run_command
            collection.time.sleep = old_sleep

    assert result is False
    assert len(calls) == 3


def test_main_propagates_bloodhound_failure():
    """An enabled collector failure writes a failure summary and exits nonzero."""
    from ade import cli

    old_check_dependencies = cli.check_dependencies
    old_check_host_nmap = cli.check_host_nmap
    old_bloodhound = cli.bloodhound
    old_generate_summary = cli.generate_summary
    argv_backup = sys.argv[:]
    summary_calls = []

    cli.check_dependencies = lambda: None
    cli.check_host_nmap = lambda _target: True
    cli.bloodhound = lambda *args, **kwargs: False
    cli.generate_summary = lambda *args, **kwargs: summary_calls.append((args, kwargs))
    sys.argv = [
        "ade",
        "-r", "10.10.10.10",
        "-d", "CORP.LOCAL",
        "-f", "dc01.corp.local",
        "-u", "alice",
        "-p", "secret",
        "--modules", "bloodhound,summary",
    ]

    try:
        try:
            cli.main()
        except SystemExit as exc:
            assert exc.code == 1
        else:
            raise AssertionError("BloodHound failure must exit nonzero")
    finally:
        cli.check_dependencies = old_check_dependencies
        cli.check_host_nmap = old_check_host_nmap
        cli.bloodhound = old_bloodhound
        cli.generate_summary = old_generate_summary
        sys.argv = argv_backup

    assert len(summary_calls) == 1
    assert "BloodHound collection failed" in summary_calls[0][1]["failure"]


def test_remaining_modules_and_summary_report_failures():
    """Discovery, LDAP, signing, MAQ, and summary expose execution failures."""
    from ade import checks, config, discovery, ldap, summary
    from unittest.mock import patch

    old_discovery_run = discovery.run_command
    old_ldap_run = ldap.run_command
    old_checks_run = checks.run_command
    old_output_dir = config.OUTPUT_DIR

    discovery.run_command = lambda *args, **kwargs: ("", 124)
    ldap.run_command = lambda *args, **kwargs: ("", 124)
    checks.run_command = lambda *args, **kwargs: ("", 124)
    try:
        assert discovery.domain_discovery("10.10.10.10") == (None, None, False)
        assert ldap.ldap_enumeration("10.10.10.10", "", "", False) is False
        assert checks.smb_signing("10.10.10.10")["ok"] is False
        assert checks.machine_account_quota(
            "10.10.10.10", "alice", "secret", "CORP.LOCAL"
        )["ok"] is False

        with tempfile.TemporaryDirectory() as tmpdir:
            config.OUTPUT_DIR = tmpdir
            with patch.object(
                summary,
                "write_private_text",
                side_effect=PermissionError("denied"),
            ):
                assert summary.generate_summary(
                    "10.10.10.10", None, None, "", False, tmpdir, "no-creds"
                ) is False
    finally:
        discovery.run_command = old_discovery_run
        ldap.run_command = old_ldap_run
        checks.run_command = old_checks_run
        config.OUTPUT_DIR = old_output_dir


def test_main_continues_anonymous_modules_after_discovery_failure():
    """Discovery and anonymous LDAP failures do not block SMB-based spraying."""
    from ade import cli

    old_check_dependencies = cli.check_dependencies
    old_check_host_nmap = cli.check_host_nmap
    old_domain_discovery = cli.domain_discovery
    old_ldap_enumeration = cli.ldap_enumeration
    old_smb_enum = cli.smb_enum
    old_user_spraying = cli.user_spraying
    argv_backup = sys.argv[:]
    calls = []
    exit_code = None

    cli.check_dependencies = lambda: None
    cli.check_host_nmap = lambda _target: True
    cli.domain_discovery = lambda _target: calls.append("discovery") or (None, None, False)
    cli.ldap_enumeration = lambda *_args, **_kwargs: calls.append("ldap") or False
    cli.smb_enum = lambda *_args, **_kwargs: calls.append("smb") or True
    cli.user_spraying = lambda *_args, **_kwargs: calls.append("asrep") or True
    sys.argv = [
        "ade",
        "-r", "10.10.10.10",
        "--modules", "discovery,ldap,smb,asrep",
    ]

    try:
        try:
            cli.main()
        except SystemExit as exc:
            exit_code = exc.code
    finally:
        cli.check_dependencies = old_check_dependencies
        cli.check_host_nmap = old_check_host_nmap
        cli.domain_discovery = old_domain_discovery
        cli.ldap_enumeration = old_ldap_enumeration
        cli.smb_enum = old_smb_enum
        cli.user_spraying = old_user_spraying
        sys.argv = argv_backup

    assert exit_code is None, f"Anonymous fallback exited with code {exit_code}"
    assert calls == ["discovery", "ldap", "smb", "asrep"]


def test_module_functions_report_command_failures():
    """Enabled modules distinguish execution failure from empty findings."""
    from ade import attacks, checks, collection, config, smb

    old_output_dir = config.OUTPUT_DIR
    old_collection_run = collection.run_command
    old_checks_run = checks.run_command
    old_attacks_run = attacks.run_command
    old_smb_run = smb.run_command
    old_create_users = smb.create_users_from_nxc

    with tempfile.TemporaryDirectory() as tmpdir:
        config.OUTPUT_DIR = tmpdir
        try:
            collection.run_command = lambda *args, **kwargs: ("authentication failed", 1)
            assert collection.bloodyad(
                "10.10.10.10", "alice", "secret", False, "CORP.LOCAL", "dc01.corp.local"
            ) is False
            assert not Path(tmpdir, "bloodyad_writable.txt").exists()

            collection.run_command = lambda cmd, *args, **kwargs: (
                ("timeout", 124) if cmd[0] == "certipy" else ("", 0)
            )
            assert collection.adcs_certipy(
                "10.10.10.10", "dc01.corp.local", "CORP.LOCAL", "alice", "secret", False
            ) is False

            checks.run_command = lambda *args, **kwargs: ("execution failed", 1)
            assert checks.gpp_passwords("10.10.10.10")["ok"] is False
            assert checks.laps_readable(
                "10.10.10.10", "alice", "secret", "CORP.LOCAL"
            )["ok"] is False

            attacks.run_command = lambda *args, **kwargs: ("execution failed", 1)
            assert attacks.kerberoasting(
                "10.10.10.10", "dc01.corp.local", "CORP.LOCAL", "alice", "secret", False
            ) == "failed"

            smb.run_command = lambda *args, **kwargs: ("execution failed", 1)
            smb.create_users_from_nxc = lambda *args, **kwargs: False
            assert smb.smb_enum(
                "10.10.10.10", "dc01.corp.local", "CORP.LOCAL", "alice", "secret", False
            ) is False
        finally:
            config.OUTPUT_DIR = old_output_dir
            collection.run_command = old_collection_run
            checks.run_command = old_checks_run
            attacks.run_command = old_attacks_run
            smb.run_command = old_smb_run
            smb.create_users_from_nxc = old_create_users


def test_main_propagates_bloodyad_failure():
    """A non-collector module failure also exits nonzero and reaches summary."""
    from ade import cli

    old_check_dependencies = cli.check_dependencies
    old_check_host_nmap = cli.check_host_nmap
    old_bloodyad = cli.bloodyad
    old_generate_summary = cli.generate_summary
    argv_backup = sys.argv[:]
    summary_calls = []

    cli.check_dependencies = lambda: None
    cli.check_host_nmap = lambda _target: True
    cli.bloodyad = lambda *args, **kwargs: False
    cli.generate_summary = lambda *args, **kwargs: summary_calls.append((args, kwargs))
    sys.argv = [
        "ade", "-r", "10.10.10.10", "-d", "CORP.LOCAL", "-f", "dc01.corp.local",
        "-u", "alice", "-p", "secret", "--modules", "bloodyad,summary",
    ]

    try:
        try:
            cli.main()
        except SystemExit as exc:
            assert exc.code == 1
        else:
            raise AssertionError("bloodyAD failure must exit nonzero")
    finally:
        cli.check_dependencies = old_check_dependencies
        cli.check_host_nmap = old_check_host_nmap
        cli.bloodyad = old_bloodyad
        cli.generate_summary = old_generate_summary
        sys.argv = argv_backup

    assert len(summary_calls) == 1
    assert "bloodyAD" in summary_calls[0][1]["failure"]


def test_certipy_writes_persistent_text_and_json_artifacts():
    """Certipy findings must be written beneath the inventoried certipy directory."""
    from ade import collection, config

    old_output_dir = config.OUTPUT_DIR
    old_run_command = collection.run_command
    calls = []

    with tempfile.TemporaryDirectory() as tmpdir:
        config.OUTPUT_DIR = tmpdir
        collection.run_command = lambda cmd, title, **kwargs: calls.append((cmd, title, kwargs)) or ("", 0)
        try:
            collection.adcs_certipy(
                "10.10.10.10", "dc01.corp.local", "CORP.LOCAL", "alice", "secret", False
            )
        finally:
            config.OUTPUT_DIR = old_output_dir
            collection.run_command = old_run_command

        certipy_cmd = calls[-1][0]
        prefix = certipy_cmd[certipy_cmd.index("-output") + 1]
        assert "-stdout" not in certipy_cmd
        assert "-text" in certipy_cmd
        assert "-json" in certipy_cmd
        assert prefix == os.path.join(tmpdir, "certipy", "certipy")
        assert os.path.isdir(os.path.join(tmpdir, "certipy"))


def test_bloodyad_persists_complete_writable_object_records():
    """Writable-object identities and permissions must survive output filtering."""
    from ade import collection, config

    old_output_dir = config.OUTPUT_DIR
    old_run_command = collection.run_command
    raw = "distinguishedName: CN=Target,CN=Users,DC=corp,DC=local\npermission: WRITE\n"

    with tempfile.TemporaryDirectory() as tmpdir:
        config.OUTPUT_DIR = tmpdir
        collection.run_command = lambda *args, **kwargs: (raw, 0)
        try:
            collection.bloodyad(
                "10.10.10.10", "alice", "secret", False, "CORP.LOCAL", "dc01.corp.local"
            )
        finally:
            config.OUTPUT_DIR = old_output_dir
            collection.run_command = old_run_command

        artifact = Path(tmpdir, "bloodyad_writable.txt")
        assert artifact.read_text(encoding="utf-8") == raw


def test_hosts_update_preserves_unrelated_hosts_and_aliases():
    """Replacing a domain mapping must not delete subdomains or sibling aliases."""
    from ade import host
    from unittest.mock import mock_open, patch

    hosts = (
        "10.0.0.1 old.corp.local corp.local keep-alias\n"
        "10.0.0.2 dc02.corp.local\n"
        "127.0.0.1 localhost\n"
    )
    calls = []

    def fake_run(args, **kwargs):
        calls.append((args, kwargs))

        class _Result:
            returncode = 0

        return _Result()

    with patch("builtins.open", mock_open(read_data=hosts)):
        with patch.object(host.subprocess, "run", side_effect=fake_run):
            with patch.object(host, "run_command", return_value=(None, 0)):
                assert host.ensure_hosts_entry(
                    "10.0.0.9", "dc01.corp.local", "corp.local"
                )

    command, kwargs = next(
        (args, kwargs)
        for args, kwargs in calls
        if args[:3] == ["sudo", "python3", "-c"]
    )
    write = kwargs["input"]
    import hashlib
    assert command[-1] == hashlib.sha256(hosts.encode("utf-8")).hexdigest()
    assert "10.0.0.2 dc02.corp.local" in write
    assert "keep-alias" in write
    assert "10.0.0.9 dc01.corp.local corp.local" in write


def test_hosts_update_reports_stale_concurrent_snapshot():
    """A stale hosts snapshot aborts instead of overwriting another writer."""
    from ade import host
    import subprocess as subprocess_module
    from unittest.mock import mock_open, patch

    with patch(
        "builtins.open",
        mock_open(read_data="127.0.0.1 localhost\n"),
    ):
        with patch.object(
            host.subprocess,
            "run",
            side_effect=subprocess_module.CalledProcessError(75, "stale"),
        ):
            assert host.ensure_hosts_entry(
                "10.0.0.9", "dc01.corp.local", "corp.local"
            ) is False


def test_hosts_update_rejects_untrusted_mapping_values():
    """Invalid IP and DNS values never reach privileged hosts-file commands."""
    from ade import host
    from unittest.mock import mock_open, patch

    invalid_mappings = [
        ("not-an-ip", "dc01.corp.local", "corp.local"),
        ("10.0.0.9", "dc01.corp.local", "corp.local\n10.0.0.8 injected"),
        ("10.0.0.9", "dc01..corp.local", "corp.local"),
    ]

    for ip, fqdn, domain in invalid_mappings:
        calls = []
        with patch("builtins.open", mock_open(read_data="127.0.0.1 localhost\n")):
            with patch.object(
                host.subprocess,
                "run",
                side_effect=lambda *args, **kwargs: calls.append((args, kwargs)),
            ):
                assert host.ensure_hosts_entry(ip, fqdn, domain) is False
        assert calls == []

        try:
            host._updated_hosts_content([], ip, fqdn, domain)
        except ValueError:
            pass
        else:
            raise AssertionError("Invalid mapping must be rejected before rendering")


def test_timeout_partial_byte_streams_are_normalized_to_text():
    """TimeoutExpired may carry byte streams even when text mode was requested."""
    from ade import utils
    import subprocess as subprocess_module

    old_run = utils.subprocess.run

    def fake_run(*args, **kwargs):
        raise subprocess_module.TimeoutExpired(
            cmd=args[0], timeout=5, output=b"partial stdout\n", stderr=b"partial stderr\n"
        )

    utils.subprocess.run = fake_run
    try:
        output, rc = utils.run_command(["demo"], "Demo", capture_output=True, timeout=5)
    finally:
        utils.subprocess.run = old_run

    assert rc == 124
    assert output == "partial stdout\npartial stderr\n"


def test_smb_signing_uses_standard_banner_semantics():
    """NetExec's signing boolean means signing is required."""
    from ade import checks

    old_run_command = checks.run_command
    calls = []
    checks.run_command = lambda cmd, *args, **kwargs: calls.append(cmd) or (
        "SMB 10.10.10.10 445 DC01 [*] Windows 2022 (signing:True) (SMBv1:False)",
        0,
    )
    try:
        result = checks.smb_signing("10.10.10.10")
    finally:
        checks.run_command = old_run_command

    assert result == {"status": "required"}
    assert "-M" not in calls[0]


def test_autologon_parser_preserves_quotes_and_backslashes():
    """Python-list output from NetExec must be parsed without corrupting secrets."""
    from ade.checks import _parse_gpp_output

    passwords = ["O'Brien", r"C:\Temp\secret"]
    output = f"GPP_AUTOLOGIN Passwords: {passwords!r}\n"
    assert _parse_gpp_output(output, "gpp_autologin") == passwords


def test_laps_artifact_preserves_account_and_whitespace_in_password():
    """LAPS artifacts must retain the complete account identity and password."""
    from ade import checks, config
    import json

    old_output_dir = config.OUTPUT_DIR
    old_run_command = checks.run_command
    output = (
        "LDAP 10.10.10.10 389 DC01 LAPS "
        "Computer:WS01$ User:Local Admin     Password: Secret! \n"
    )

    with tempfile.TemporaryDirectory() as tmpdir:
        config.OUTPUT_DIR = tmpdir
        checks.run_command = lambda *args, **kwargs: (output, 0)
        try:
            result = checks.laps_readable(
                "10.10.10.10", "alice", "secret", "CORP.LOCAL"
            )
        finally:
            config.OUTPUT_DIR = old_output_dir
            checks.run_command = old_run_command

        record = json.loads(Path(result["path"]).read_text(encoding="utf-8"))
        assert record == {
            "computer": "WS01$",
            "username": "Local Admin",
            "password": " Secret! ",
        }


def test_new_kerberos_cache_replaces_staged_cache():
    """A newly acquired CWD cache must overwrite an older staged copy."""
    from ade import config, smb

    old_output_dir = config.OUTPUT_DIR

    with tempfile.TemporaryDirectory() as tmpdir:
        previous_cwd = os.getcwd()
        os.chdir(tmpdir)
        try:
            output_dir = Path(tmpdir, "loot")
            output_dir.mkdir()
            Path(output_dir, "alice.ccache").write_text("stale", encoding="utf-8")
            Path("alice.ccache").write_text("fresh", encoding="utf-8")
            config.OUTPUT_DIR = str(output_dir)

            staged = smb._find_or_stage_ccache("alice")
            assert Path(staged).read_text(encoding="utf-8") == "fresh"
        finally:
            os.chdir(previous_cwd)
            config.OUTPUT_DIR = old_output_dir


def test_hash_artifacts_merge_without_overwriting_prior_results():
    """Multiple Kerberoast producers must contribute to one deduplicated artifact."""
    from ade import attacks, config

    old_output_dir = config.OUTPUT_DIR
    with tempfile.TemporaryDirectory() as tmpdir:
        config.OUTPUT_DIR = tmpdir
        try:
            attacks.save_hashes(
                "$krb5tgs$23$*first$CORP.LOCAL$svc*$one",
                r"(\$krb5tgs\$.+)$",
                "kerberoast_hashes.txt",
                13100,
                "Kerberoast",
            )
            attacks.save_hashes(
                "$krb5tgs$23$*second$CORP.LOCAL$svc*$two",
                r"(\$krb5tgs\$.+)$",
                "kerberoast_hashes.txt",
                13100,
                "Kerberoast",
            )
        finally:
            config.OUTPUT_DIR = old_output_dir

        lines = Path(tmpdir, "kerberoast_hashes.txt").read_text(encoding="utf-8").splitlines()
        assert lines == [
            "$krb5tgs$23$*first$CORP.LOCAL$svc*$one",
            "$krb5tgs$23$*second$CORP.LOCAL$svc*$two",
        ]


def _sandbox_installer_environment(env):
    """Remove host package-manager paths and stores from installer test environments."""
    for key in (
        "PIPX_HOME",
        "PIPX_BIN_DIR",
        "UV_INSTALL_DIR",
        "UV_TOOL_DIR",
        "UV_TOOL_BIN_DIR",
        "UV_CACHE_DIR",
        "XDG_BIN_HOME",
        "XDG_CACHE_HOME",
        "XDG_DATA_HOME",
    ):
        env.pop(key, None)
    return env


def test_installer_exits_nonzero_when_dependency_installation_fails():
    """Parallel package failures must prevent a success exit and completion banner."""
    import subprocess as subprocess_module

    project_root = Path(__file__).resolve().parent.parent
    with tempfile.TemporaryDirectory() as tmpdir:
        bin_dir = Path(tmpdir)
        pipx = bin_dir / "pipx"
        pipx.write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = list ]; then exit 1; fi\n"
            "if [ \"$1\" = install ]; then exit 73; fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        pipx.chmod(0o755)
        nmap = bin_dir / "nmap"
        nmap.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        nmap.chmod(0o755)
        env = os.environ.copy()
        _sandbox_installer_environment(env)
        home = Path(tmpdir, "home")
        home.mkdir()
        env["HOME"] = str(home)
        env["PYTHONUSERBASE"] = str(Path(tmpdir, "user-base"))
        env["PATH"] = f"{bin_dir}:/usr/bin:/bin"
        result = subprocess_module.run(
            ["bash", "install.sh"],
            cwd=project_root,
            input="1\n",
            text=True,
            capture_output=True,
            env=env,
            timeout=30,
        )

    assert result.returncode != 0
    assert "Installation complete!" not in result.stdout


def test_installer_fails_when_nmap_cannot_be_provided():
    """Installer completion requires the mandatory nmap executable."""
    import subprocess as subprocess_module

    project_root = Path(__file__).resolve().parent.parent
    with tempfile.TemporaryDirectory() as tmpdir:
        bin_dir = Path(tmpdir)
        python3 = bin_dir / "python3"
        python3.write_text("#!/bin/sh\nprintf '3.13\\n'\n", encoding="utf-8")
        python3.chmod(0o755)
        os.symlink("/usr/bin/cut", bin_dir / "cut")
        env = os.environ.copy()
        _sandbox_installer_environment(env)
        home = Path(tmpdir, "home")
        home.mkdir()
        env["HOME"] = str(home)
        env["PYTHONUSERBASE"] = str(Path(tmpdir, "user-base"))
        env["PATH"] = str(bin_dir)
        result = subprocess_module.run(
            ["/bin/bash", "install.sh"],
            cwd=project_root,
            input="1\n",
            text=True,
            capture_output=True,
            env=env,
            timeout=30,
        )

    assert result.returncode != 0
    assert "nmap is required" in result.stdout
    assert "Installation complete!" not in result.stdout


def test_installer_exposes_user_installed_pipx_in_current_shell():
    """Fallback pipx bootstrap must be usable without starting a new shell."""
    import subprocess as subprocess_module

    project_root = Path(__file__).resolve().parent.parent
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        bin_dir = root / "bin"
        user_bin = root / "user-base" / "bin"
        bin_dir.mkdir()
        user_bin.mkdir(parents=True)

        python3 = bin_dir / "python3"
        python3.write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = \"-c\" ]; then printf '3.13\\n'; exit 0; fi\n"
            "if [ \"$1\" = \"-m\" ] && [ \"$2\" = \"site\" ]; then printf '%s\\n' \"$FAKE_USER_BASE\"; exit 0; fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        python3.chmod(0o755)
        nmap = bin_dir / "nmap"
        nmap.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        nmap.chmod(0o755)
        pipx = user_bin / "pipx"
        pipx.write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = \"list\" ]; then\n"
            "  for package in netexec certipy-ad bloodyad impacket bloodhound-ce ade; do\n"
            "    printf 'package %s\\n' \"$package\"\n"
            "  done\n"
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        pipx.chmod(0o755)
        os.symlink("/usr/bin/cut", bin_dir / "cut")
        os.symlink("/usr/bin/grep", bin_dir / "grep")

        env = os.environ.copy()
        _sandbox_installer_environment(env)
        home = root / "home"
        home.mkdir()
        env["HOME"] = str(home)
        env["PYTHONUSERBASE"] = str(root / "user-base")
        env["PATH"] = str(bin_dir)
        env["FAKE_USER_BASE"] = str(root / "user-base")
        result = subprocess_module.run(
            ["/bin/bash", "install.sh"],
            cwd=project_root,
            input="1\n",
            text=True,
            capture_output=True,
            env=env,
            timeout=30,
        )

    assert result.returncode == 0, result.stdout + result.stderr
    assert "Installation complete!" in result.stdout


def test_installer_configures_existing_pipx_application_path():
    """Existing pipx installations still run ensurepath and current-shell setup."""
    import subprocess as subprocess_module

    project_root = Path(__file__).resolve().parent.parent
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        bin_dir = root / "bin"
        bin_dir.mkdir()
        custom_bin = root / "custom-pipx-bin"
        custom_bin.mkdir()
        custom_tool = custom_bin / "custom-tool"
        custom_tool.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        custom_tool.chmod(0o755)
        custom_marker = root / "custom-bin-exposed"
        marker = root / "ensurepath-called"

        python3 = bin_dir / "python3"
        python3.write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = \"-c\" ]; then printf '3.13\\n'; exit 0; fi\n"
            "if [ \"$1\" = \"-m\" ] && [ \"$2\" = \"site\" ]; then printf '%s\\n' \"$FAKE_USER_BASE\"; exit 0; fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        python3.chmod(0o755)
        nmap = bin_dir / "nmap"
        nmap.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        nmap.chmod(0o755)
        pipx = bin_dir / "pipx"
        pipx.write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = \"ensurepath\" ]; then : > \"$PIPX_MARKER\"; exit 0; fi\n"
            "if [ \"$1\" = \"list\" ]; then\n"
            "  if command -v custom-tool >/dev/null 2>&1; then : > \"$PIPX_CUSTOM_MARKER\"; fi\n"
            "  for package in netexec certipy-ad bloodyad impacket bloodhound-ce ade; do\n"
            "    printf 'package %s\\n' \"$package\"\n"
            "  done\n"
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        pipx.chmod(0o755)
        os.symlink("/usr/bin/cut", bin_dir / "cut")
        os.symlink("/usr/bin/grep", bin_dir / "grep")

        env = os.environ.copy()
        _sandbox_installer_environment(env)
        home = root / "home"
        home.mkdir()
        env["HOME"] = str(home)
        env["PYTHONUSERBASE"] = str(root / "user-base")
        env["PATH"] = str(bin_dir)
        env["FAKE_USER_BASE"] = str(root / "user-base")
        env["PIPX_MARKER"] = str(marker)
        env["PIPX_BIN_DIR"] = str(custom_bin)
        env["PIPX_CUSTOM_MARKER"] = str(custom_marker)
        result = subprocess_module.run(
            ["/bin/bash", "install.sh"],
            cwd=project_root,
            input="1\n",
            text=True,
            capture_output=True,
            env=env,
            timeout=30,
        )
        ensurepath_called = marker.exists()
        custom_bin_exposed = custom_marker.exists()

    assert result.returncode == 0, result.stdout + result.stderr
    assert ensurepath_called
    assert custom_bin_exposed


def test_installer_configures_existing_uv_tool_path():
    """Existing uv installations expose their configured tool-bin directory."""
    import subprocess as subprocess_module

    project_root = Path(__file__).resolve().parent.parent
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        bin_dir = root / "bin"
        tool_bin = root / "uv-tools"
        home = root / "home"
        bin_dir.mkdir()
        tool_bin.mkdir()
        home.mkdir()
        marker = root / "uv-tool-dir-called"

        python3 = bin_dir / "python3"
        python3.write_text("#!/bin/sh\nprintf '3.13\\n'\n", encoding="utf-8")
        python3.chmod(0o755)
        nmap = bin_dir / "nmap"
        nmap.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        nmap.chmod(0o755)
        uv = bin_dir / "uv"
        uv.write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = tool ] && [ \"$2\" = dir ] && [ \"$3\" = --bin ]; then\n"
            "  : > \"$UV_MARKER\"; printf '%s\\n' \"$UV_TOOL_BIN_DIR\"; exit 0\n"
            "fi\n"
            "if [ \"$1\" = tool ] && [ \"$2\" = list ]; then\n"
            "  for package in netexec certipy-ad bloodyad impacket bloodhound-ce ade; do printf '%s 1.0\\n' \"$package\"; done\n"
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        uv.chmod(0o755)
        os.symlink("/usr/bin/cut", bin_dir / "cut")
        os.symlink("/usr/bin/grep", bin_dir / "grep")

        env = os.environ.copy()
        _sandbox_installer_environment(env)
        env.update(
            {
                "PATH": str(bin_dir),
                "HOME": str(home),
                "PYTHONUSERBASE": str(root / "user-base"),
                "UV_TOOL_BIN_DIR": str(tool_bin),
                "UV_MARKER": str(marker),
            }
        )
        result = subprocess_module.run(
            ["/bin/bash", "install.sh"],
            cwd=project_root,
            input="2\n",
            text=True,
            capture_output=True,
            env=env,
            timeout=30,
        )
        configured = marker.exists()

    assert result.returncode == 0, result.stdout + result.stderr
    assert configured


def test_installer_exposes_fresh_uv_in_current_shell():
    """A freshly bootstrapped uv is found through UV_INSTALL_DIR immediately."""
    import subprocess as subprocess_module

    project_root = Path(__file__).resolve().parent.parent
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        bin_dir = root / "bin"
        install_dir = root / "uv-install"
        tool_bin = root / "uv-tools"
        home = root / "home"
        bin_dir.mkdir()
        install_dir.mkdir()
        tool_bin.mkdir()
        home.mkdir()
        marker = root / "uv-tool-dir-called"

        python3 = bin_dir / "python3"
        python3.write_text("#!/bin/sh\nprintf '3.13\\n'\n", encoding="utf-8")
        python3.chmod(0o755)
        nmap = bin_dir / "nmap"
        nmap.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        nmap.chmod(0o755)
        curl = bin_dir / "curl"
        curl.write_text(
            "#!/bin/sh\n"
            "printf '%s\\n' '#!/bin/sh' "
            "'if [ \"$1\" = tool ] && [ \"$2\" = dir ] && [ \"$3\" = --bin ]; then : > \"$UV_MARKER\"; printf \"%s\\\\n\" \"$UV_TOOL_BIN_DIR\"; exit 0; fi' "
            "'if [ \"$1\" = tool ] && [ \"$2\" = list ]; then for package in netexec certipy-ad bloodyad impacket bloodhound-ce ade; do printf \"%s 1.0\\\\n\" \"$package\"; done; fi' "
            "'exit 0' > \"$UV_INSTALL_DIR/uv\"\n"
            "/bin/chmod +x \"$UV_INSTALL_DIR/uv\"\n"
            "printf ':\\n'\n",
            encoding="utf-8",
        )
        curl.chmod(0o755)
        os.symlink("/bin/sh", bin_dir / "sh")
        os.symlink("/usr/bin/cut", bin_dir / "cut")
        os.symlink("/usr/bin/grep", bin_dir / "grep")

        env = os.environ.copy()
        _sandbox_installer_environment(env)
        env.update(
            {
                "PATH": str(bin_dir),
                "HOME": str(home),
                "PYTHONUSERBASE": str(root / "user-base"),
                "UV_INSTALL_DIR": str(install_dir),
                "UV_TOOL_BIN_DIR": str(tool_bin),
                "UV_MARKER": str(marker),
            }
        )
        result = subprocess_module.run(
            ["/bin/bash", "install.sh"],
            cwd=project_root,
            input="2\n",
            text=True,
            capture_output=True,
            env=env,
            timeout=30,
        )
        configured = marker.exists()

    assert result.returncode == 0, result.stdout + result.stderr
    assert configured


def test_installer_uv_dependency_failure_propagates():
    """uv tool installation failures prevent a successful installer exit."""
    import subprocess as subprocess_module

    project_root = Path(__file__).resolve().parent.parent
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        bin_dir = root / "bin"
        home = root / "home"
        tool_bin = root / "uv-tools"
        bin_dir.mkdir()
        home.mkdir()
        tool_bin.mkdir()

        python3 = bin_dir / "python3"
        python3.write_text("#!/bin/sh\nprintf '3.13\\n'\n", encoding="utf-8")
        python3.chmod(0o755)
        nmap = bin_dir / "nmap"
        nmap.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        nmap.chmod(0o755)
        uv = bin_dir / "uv"
        uv.write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = tool ] && [ \"$2\" = dir ]; then printf '%s\\n' \"$UV_TOOL_BIN_DIR\"; exit 0; fi\n"
            "if [ \"$1\" = tool ] && [ \"$2\" = list ]; then exit 0; fi\n"
            "if [ \"$1\" = tool ] && [ \"$2\" = install ]; then exit 73; fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        uv.chmod(0o755)
        os.symlink("/usr/bin/cut", bin_dir / "cut")
        os.symlink("/usr/bin/grep", bin_dir / "grep")

        env = os.environ.copy()
        _sandbox_installer_environment(env)
        env.update(
            {
                "PATH": str(bin_dir),
                "HOME": str(home),
                "PYTHONUSERBASE": str(root / "user-base"),
                "UV_TOOL_BIN_DIR": str(tool_bin),
            }
        )
        result = subprocess_module.run(
            ["/bin/bash", "install.sh"],
            cwd=project_root,
            input="2\n",
            text=True,
            capture_output=True,
            env=env,
            timeout=30,
        )

    assert result.returncode != 0
    assert "Installation complete!" not in result.stdout


def test_installer_uv_uses_python_313_on_python_314():
    """uv installs every tool with Python 3.13 when the host is Python 3.14."""
    import subprocess as subprocess_module

    project_root = Path(__file__).resolve().parent.parent
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        bin_dir = root / "bin"
        home = root / "home"
        tool_bin = root / "uv-tools"
        log_path = root / "uv-installs.log"
        bin_dir.mkdir()
        home.mkdir()
        tool_bin.mkdir()

        python3 = bin_dir / "python3"
        python3.write_text("#!/bin/sh\nprintf '3.14\\n'\n", encoding="utf-8")
        python3.chmod(0o755)
        nmap = bin_dir / "nmap"
        nmap.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        nmap.chmod(0o755)
        uv = bin_dir / "uv"
        uv.write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = tool ] && [ \"$2\" = dir ]; then printf '%s\\n' \"$UV_TOOL_BIN_DIR\"; exit 0; fi\n"
            "if [ \"$1\" = tool ] && [ \"$2\" = list ]; then exit 0; fi\n"
            "if [ \"$1\" = tool ] && [ \"$2\" = install ]; then printf '%s\\n' \"$*\" >> \"$UV_INSTALL_LOG\"; exit 0; fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        uv.chmod(0o755)
        os.symlink("/usr/bin/cut", bin_dir / "cut")
        os.symlink("/usr/bin/grep", bin_dir / "grep")

        env = os.environ.copy()
        _sandbox_installer_environment(env)
        env.update(
            {
                "PATH": str(bin_dir),
                "HOME": str(home),
                "PYTHONUSERBASE": str(root / "user-base"),
                "UV_TOOL_BIN_DIR": str(tool_bin),
                "UV_INSTALL_LOG": str(log_path),
            }
        )
        result = subprocess_module.run(
            ["/bin/bash", "install.sh"],
            cwd=project_root,
            input="2\n",
            text=True,
            capture_output=True,
            env=env,
            timeout=30,
        )
        installs = log_path.read_text(encoding="utf-8").splitlines()

    assert result.returncode == 0, result.stdout + result.stderr
    assert len(installs) == 6
    assert all("--python 3.13" in line for line in installs)


def test_installer_package_detection_uses_exact_names():
    """ade-tools must not satisfy the installed-package check for ade."""
    import subprocess as subprocess_module

    project_root = Path(__file__).resolve().parent.parent
    for manager, choice in (("pipx", "1\n"), ("uv", "2\n")):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            bin_dir = root / "bin"
            home = root / "home"
            tool_bin = root / "tool-bin"
            log_path = root / "installs.log"
            bin_dir.mkdir()
            home.mkdir()
            tool_bin.mkdir()

            python3 = bin_dir / "python3"
            python3.write_text("#!/bin/sh\nprintf '3.13\\n'\n", encoding="utf-8")
            python3.chmod(0o755)
            nmap = bin_dir / "nmap"
            nmap.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            nmap.chmod(0o755)
            executable = bin_dir / manager
            if manager == "pipx":
                executable.write_text(
                    "#!/bin/sh\n"
                    "if [ \"$1\" = list ]; then\n"
                    "  for package in netexec certipy-ad bloodyad impacket bloodhound-ce; do printf 'package %s 1.0\\n' \"$package\"; done\n"
                    "  printf 'package ade-tools 1.0\\n'; exit 0\n"
                    "fi\n"
                    "if [ \"$1\" = install ]; then printf '%s\\n' \"$*\" >> \"$INSTALL_LOG\"; fi\n"
                    "exit 0\n",
                    encoding="utf-8",
                )
            else:
                executable.write_text(
                    "#!/bin/sh\n"
                    "if [ \"$1\" = tool ] && [ \"$2\" = dir ]; then printf '%s\\n' \"$UV_TOOL_BIN_DIR\"; exit 0; fi\n"
                    "if [ \"$1\" = tool ] && [ \"$2\" = list ]; then\n"
                    "  for package in netexec certipy-ad bloodyad impacket bloodhound-ce; do printf '%s 1.0\\n' \"$package\"; done\n"
                    "  printf 'ade-tools 1.0\\n'; exit 0\n"
                    "fi\n"
                    "if [ \"$1\" = tool ] && [ \"$2\" = install ]; then printf '%s\\n' \"$*\" >> \"$INSTALL_LOG\"; fi\n"
                    "exit 0\n",
                    encoding="utf-8",
                )
            executable.chmod(0o755)
            os.symlink("/usr/bin/cut", bin_dir / "cut")
            os.symlink("/usr/bin/grep", bin_dir / "grep")

            env = _sandbox_installer_environment(os.environ.copy())
            env.update(
                {
                    "PATH": str(bin_dir),
                    "HOME": str(home),
                    "PYTHONUSERBASE": str(root / "user-base"),
                    "UV_TOOL_BIN_DIR": str(tool_bin),
                    "INSTALL_LOG": str(log_path),
                }
            )
            result = subprocess_module.run(
                ["/bin/bash", "install.sh"],
                cwd=project_root,
                input=choice,
                text=True,
                capture_output=True,
                env=env,
                timeout=30,
            )
            installs = log_path.read_text(encoding="utf-8") if log_path.exists() else ""

        assert result.returncode == 0, result.stdout + result.stderr
        assert " ." in installs


def run_all_tests():
    """Run all tests."""
    print("=" * 60)
    print("ADE Modular Package Test Suite")
    print("=" * 60)
    
    tests = [
        test_imports,
        test_config_values,
        test_uv_install_config,
        test_line_matches,
        test_print_functions,
        test_cli_help,
        test_update_users_file,
        test_debug_mode,
        test_get_output_path,
        test_output_dir_creation,
        test_module_enabled,
        test_setup_modules_exact_selection,
        test_setup_modules_skip_selection,
        test_module_prerequisite_detection,
        test_credential_success_wins_over_share_authorization_failure,
        test_credential_failure_status_wins_over_password_text,
        test_credential_classification_ignores_status_text_inside_secrets,
        test_ldap_parser_preserves_record_boundaries_and_full_names,
        test_rid_parser_preserves_full_account_names,
        test_machine_account_quota_uses_packaged_impacket_command,
        test_hash_parsing,
        test_kerberoast_hashes_use_encryption_specific_modes,
        test_save_hashes_quotes_spaced_artifact_paths,
        test_gpp_passwords_recovers_and_saves_credentials,
        test_gpp_passwords_no_findings,
        test_laps_readable_recovers_and_saves_passwords,
        test_plaintext_credential_artifacts_are_owner_only,
        test_private_writer_rejects_symlink_destinations,
        test_all_sensitive_artifacts_use_private_policy_and_redaction,
        test_laps_readable_requires_credentials,
        test_generate_summary_uses_real_findings,
        test_summary_shell_quotes_kerberos_cache_and_artifact_paths,
        test_generate_summary_degrades_gracefully_without_results,
        test_summary_inventories_persisted_credential_artifacts,
        test_asrep_roastable_user_extraction,
        test_get_user_spns_no_preauth_args_with_spaced_users_file,
        test_asrep_roastable_users_request_spns_without_auth,
        test_asrep_spn_request_skips_without_fqdn,
        test_init_debug_log_creates_output_dir_on_first_write,
        test_main_host_failure_does_not_create_output_dir,
        test_main_resets_runtime_state_between_runs,
        test_user_spraying_uses_argv_for_output_dir_with_spaces,
        test_smb_enum_stages_newly_acquired_cache,
        test_smb_enum_rejects_incomplete_kerberos_context,
        test_smb_enum_rejects_stale_cache_after_failed_acquisition,
        test_main_stops_kerberos_modules_after_cache_acquisition_failure,
        test_host_check_handles_sudo_permission_error,
        test_wait_for_host_succeeds_after_retries,
        test_wait_for_host_times_out,
        test_wait_for_host_rejects_success_after_deadline,
        test_run_command_timeout_retries_and_reports,
        test_run_command_filters_raw_output_by_default,
        test_run_command_shows_raw_output_in_verbose_mode,
        test_run_command_exception_clears_result_on_retry,
        test_asrep_command_failure_propagates,
        test_username_persistence_failure_propagates,
        test_explicit_context_skips_discovery,
        test_summary_only_cli_is_offline,
        test_unverified_exact_asrep_selection_still_roasts_without_spraying,
        test_user_spraying_without_domain_only_attempts_safe_spray,
        test_supplied_unverified_credentials_never_fall_through_to_spraying,
        test_unknown_password_policy_blocks_spraying,
        test_password_policy_without_threshold_is_not_safe_to_spray,
        test_spraying_deduplicates_case_insensitive_principals,
        test_bloodhound_uses_output_directory_and_validates_archive,
        test_bloodhound_falls_back_to_bloodyad_and_validates_archive,
        test_bloodhound_returns_failure_after_exhausted_retries,
        test_main_propagates_bloodhound_failure,
        test_remaining_modules_and_summary_report_failures,
        test_main_continues_anonymous_modules_after_discovery_failure,
        test_module_functions_report_command_failures,
        test_main_propagates_bloodyad_failure,
        test_certipy_writes_persistent_text_and_json_artifacts,
        test_bloodyad_persists_complete_writable_object_records,
        test_hosts_update_preserves_unrelated_hosts_and_aliases,
        test_hosts_update_reports_stale_concurrent_snapshot,
        test_hosts_update_rejects_untrusted_mapping_values,
        test_timeout_partial_byte_streams_are_normalized_to_text,
        test_smb_signing_uses_standard_banner_semantics,
        test_autologon_parser_preserves_quotes_and_backslashes,
        test_laps_artifact_preserves_account_and_whitespace_in_password,
        test_new_kerberos_cache_replaces_staged_cache,
        test_hash_artifacts_merge_without_overwriting_prior_results,
        test_installer_exits_nonzero_when_dependency_installation_fails,
        test_installer_fails_when_nmap_cannot_be_provided,
        test_installer_exposes_user_installed_pipx_in_current_shell,
        test_installer_configures_existing_pipx_application_path,
        test_installer_configures_existing_uv_tool_path,
        test_installer_exposes_fresh_uv_in_current_shell,
        test_installer_uv_dependency_failure_propagates,
        test_installer_uv_uses_python_313_on_python_314,
        test_installer_package_detection_uses_exact_names,
    ]
    
    passed = 0
    failed = 0
    
    for test in tests:
        try:
            test()
            passed += 1
        except Exception as e:
            print(f"✗ {test.__name__} FAILED: {e}")
            failed += 1
        print()
    
    print("=" * 60)
    print(f"Results: {passed} passed, {failed} failed")
    print("=" * 60)
    
    return failed == 0


if __name__ == "__main__":
    success = run_all_tests()
    sys.exit(0 if success else 1)
