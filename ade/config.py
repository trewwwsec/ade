#!/usr/bin/env python3
"""
Configuration constants and defaults for ADE.
"""

import os
import errno
import stat
import tempfile

# Version
__version__ = "1.2.0"

# Debug mode (set by CLI --debug/-v flag)
DEBUG = False
DEBUG_LOG_FILE = None

# Default credentials (empty = anonymous)
USERNAME_DEFAULT = ""
PASSWORD_DEFAULT = ""

# File paths
USERS_FILE = "users.txt"

# Output directory (set by CLI -o flag; None = use CWD)
OUTPUT_DIR = None


def get_output_path(filename):
    """Return filename routed to OUTPUT_DIR (or CWD if unset)."""
    if OUTPUT_DIR:
        return os.path.join(OUTPUT_DIR, filename)
    return filename


def ensure_output_parent(path):
    """Create a private parent directory for a new output path."""
    parent = os.path.dirname(os.path.abspath(path))
    if parent and not os.path.exists(parent):
        os.makedirs(parent, mode=0o700, exist_ok=True)


def _reject_unsafe_destination(path: str) -> None:
    try:
        mode = os.lstat(path).st_mode
    except FileNotFoundError:
        return
    if not stat.S_ISREG(mode):
        raise OSError(errno.ELOOP, "Refusing non-regular artifact destination", path)


def write_private_bytes(path: str, content: bytes) -> None:
    """Atomically replace a sensitive artifact without following symlinks."""
    ensure_output_parent(path)
    _reject_unsafe_destination(path)
    parent = os.path.dirname(os.path.abspath(path))
    fd, temporary = tempfile.mkstemp(prefix=".ade-private-", dir=parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as artifact:
            artifact.write(content)
            artifact.flush()
            os.fsync(artifact.fileno())
        os.replace(temporary, path)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def write_private_text(path: str, content: str) -> None:
    write_private_bytes(path, content.encode("utf-8"))


def append_private_text(path: str, content: str) -> None:
    ensure_output_parent(path)
    _reject_unsafe_destination(path)
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as artifact:
        artifact.write(content)


def copy_private_file(source: str, destination: str) -> None:
    with open(source, "rb") as source_file:
        write_private_bytes(destination, source_file.read())


# Selective module execution
AVAILABLE_MODULES = [
    "discovery",
    "creds",
    "ldap",
    "smb",
    "asrep",
    "kerberoast",
    "bloodhound",
    "bloodyad",
    "adcs",
    "smb-signing",
    "gpp",
    "maq",
    "laps",
    "summary",
]

ENABLED_MODULES = None  # None = all enabled


def module_enabled(name):
    """Check if a module is enabled for this run."""
    if ENABLED_MODULES is None:
        return True
    return name in ENABLED_MODULES


def reset_runtime_state():
    """Reset mutable per-run state so repeated main() calls stay isolated."""
    global DEBUG, DEBUG_LOG_FILE, OUTPUT_DIR, ENABLED_MODULES
    DEBUG = False
    DEBUG_LOG_FILE = None
    OUTPUT_DIR = None
    ENABLED_MODULES = None

# ASCII Art
ASCII_ART_BANNER = r"""                        
                                                         
         .8.          8 888888888o.      8 8888888888   
        .888.         8 8888    `^888.   8 8888         
       :88888.        8 8888        `88. 8 8888         
      . `88888.       8 8888         `88 8 8888         
     .8. `88888.      8 8888          88 8 888888888888 
    .8`8. `88888.     8 8888          88 8 8888         
   .8' `8. `88888.    8 8888         ,88 8 8888         
  .8'   `8. `88888.   8 8888        ,88' 8 8888         
 .888888888. `88888.  8 8888    ,o88P'   8 8888         
.8'       `8. `88888. 8 888888888P'      8 888888888888 
                 
                            by Ｂｌｕｅ  Ｐｈｏ３ｎｉｘ                                      
            """

ASCII_ART_KERBEROS = r"""888  /                    888                                        
888 /     e88~~8e  888-~\ 888-~88e   e88~~8e  888-~\  e88~-_   d88~\ 
888/\    d888  88b 888    888  888b d888  88b 888    d888   i C888   
888  \   8888__888 888    888  8888 8888__888 888    8888   |  Y88b  
888   \  Y888    , 888    888  888P Y888    , 888    Y888   '   888D 
888    \  "88___/  888    888-_88"   "88___/  888     "88_-~  \_88P  
                                                                        """

ASCII_ART_KERBEROS_DETECTED = r"""888~-_               d8                       d8                   888 
888   \   e88~~8e  _d88__  e88~~8e   e88~~\ _d88__  e88~~8e   e88~\888 
888    | d888  88b  888   d888  88b d888     888   d888  88b d888  888 
888    | 8888__888  888   8888__888 8888     888   8888__888 8888  888 
888   /  Y888    ,  888   Y888    , Y888     888   Y888    , Y888  888 
888_-~    "88___/   "88_/  "88___/   "88__/  "88_/  "88___/   "88_/888 
                                                                        """

ASCII_ART_FINISH = r"""Enumeration Finished :)
*   * * *   ** * *** * 
 * * *   **   *        
  *    *        *      
      *                
                *      
       *               
  **               *   
**  *     *   *   *  * 
         *  *         *
                       
                 *   **
     *  *    * *       """

# Section ASCII art templates
SECTION_ART = {
    "domain_discovery": r"""Domain Discovery
*  **  ** *  *  
 **  *     *  * 
         *  *  *
   *            
         *      
          *     
* *    *        
     *      **  
 *         *    
                
               *
    *   *     * """,

    "credentials_check": r"""Credentials Check
* ***  **   **** 
 *   *   *      *
      *   *      
        *        
          *     *
*     *  *  *  * 
   *             
  * **        *  
                 
                 
             *   
 *     *         """,

    "ldap_enumeration": r"""LDAP Enumeration
 **  *   * * *  
*  *  * * *   **
       *    *   
  *        *    
                
*           *   
 *     **       
     **  *     *
              * 
   *            
                
          *  *  """,

    "smb_enumeration": r"""SMB Enumeration
  * *   * * *  
 *   * * *   **
*     *    *   
          *    
* *            
           *   
 *    **       
    **  *     *
             * 
               
               
         *  *  """,

    "user_spraying": r"""AS-REP Roasting & Credential Spraying
*   *    *  * * * * ***  **     * * *
  ** * **    *     *   *   *  **   * 
 *        **            *    *   *   
*        *                *     *    
 *        *                  *       
           *      *     *  *         
                     *               
    *        *      * **           * 
        *                            
     *        *               *     *
                                 *   
   *   *    *      *     *     *  *  """,

    "password_policy": r"""Password Policy Check
*  *  * *   *   * 
 *   * * *   **   
**   *    *       
    *             
            *     
       *          
                  
   *  * *  *    * 
        *  *     *
                  
             *  **
    *  *    * *   """,

    "kerberoasting": r"""Find SPNs (Kerberoasting)
** *        * **  *  * * 
  *   **   * *  **    *  
     *  *          **    
                  *      
     *  *  *  *    *     
                    *    
   *                     
  *    *  * *  *      *  
*                *      *
      *                * 
          *             *
 *           *  *    *   """,

    "bloodhound": r"""Collect BloodHound Data
*   **  *   **   * ** *
 ***     ***  * *      
      *        *     * 
                    * *
        *              
* ** **  *           * 
            *  * * *   
    *           *      
 *        **  *        
                       
             *         """,

    "bloodyad": r"""Check Permissions (bloodyAD)
****   *  *  *     *   * ** 
    * * **    **    ***     
           **   *       *   
                         *  
    *      **   *  *        
*  *                *       
         *             *  * 
  *    *       *  *         
              *      **    *
      *                     
 *                *     *  *
        * *  *              """,

    "adcs": r"""ADCS Enumeration (Certipy)
***  *   * * *    **  *   
      * * *   **    *  *  
   *   *    *        *  * 
*          *              
   *                      
  *         *     *  *    
 *     **                 
     **  *     * * *      
              *          *
                       *  
                 *      **
          *  *      * *   """,

    "smb_signing": r"""SMB Signing Check
**  * * *  **   **  
  *  * * *   *     
*         *   *   *
           *       
*    *  *       *  
    *             *
 *    *  *  *  *   
  *              * 
         *    *   *
                   
  *         *   *  
        *          """,

    "gpp": r"""GPP Password Recovery
*  *   * *  **  *   *
 *   *  *      *  *
  *      *  *      *
*    *        *
    *    *       *
 *          *     *
       *  *        *
  *  *      *   *
*      *        *
   *       *    *
 *    *  *      *
        *   *      *""",

    "laps": r"""LAPS Password Readability
*   *  **  *  *   * *
  *   *      *  *
 *  *    *       *  *
*      *    *
   *       *  *   *
 *    *  *       *
      *       *   *
  *      *  *       *
*   *          *
    *      *    *
 *      *    *     * """,

    "machine_account_quota": r"""MachineAccountQuota Check
*   *   *   * *   ** * *  
*  *  *  *    *   *     * 
    *  *  *  *         *  
*           *    *  *      
              *  *  *   *  
   *  *  *  *           * 
*          *  *  *       *
  *  *  *                *
           *  *   *  *   *
*    *                   *
          *         *     """,

    "findings_summary": r"""Findings Summary
* * *  *   * *  **   *
 *   *  *  *   *   * *
  *  *  *  *       *  
*  *  *     *  *      
  *       *     *     
*    *  *       *   * 
              *      *
*   *      *         *
  *  *           *    
*      *         *   """,
}

# Tag colors for status messages
TAG_COLORS = {
    "[+]": "green",
    "[-]": "red",
    "[!]": "red",
    "[!!!]": "red",
    "[*]": "blue",
    "[INFO]": "blue",
}

# Dependencies required by ADE
DEPENDENCIES = {
    # command_to_check: ("Display Name", "install_key")
    "nmap": ("nmap", "nmap"),
    "nxc": ("NetExec (nxc)", "netexec"),
    "certipy": ("Certipy (ly4k/Certipy)", "certipy"),
    "bloodhound-ce-python": ("BloodHound Python Collector", "bloodhound"),
    "bloodyAD": ("bloodyAD", "bloodyad"),
    "GetNPUsers.py": ("Impacket Script: GetNPUsers.py", "impacket"),
    "getTGT.py": ("Impacket Script: getTGT.py", "impacket"),
    "GetUserSPNs.py": ("Impacket Script: GetUserSPNs.py", "impacket"),
}

# Installation commands for missing dependencies
INSTALL_COMMANDS = {
    "nmap": "sudo apt update && sudo apt install nmap -y   # For Debian/Ubuntu based systems",
    "netexec": "pipx install git+https://github.com/Pennyw0rth/NetExec",
    "certipy": "pipx install certipy-ad",
    "bloodhound": "pipx install bloodhound-ce",
    "bloodyad": "pipx install bloodyAD",
    "impacket": "pipx install impacket",
}
