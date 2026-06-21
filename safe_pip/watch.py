"""
Watch mode — intercepts system-wide `pip install` commands.

How it works
------------
A lightweight shim script is written to a directory that appears on PATH
*before* the real pip.  When the user runs `pip install X`, the shim
catches it, runs `safe-pip install X` (which scans before installing),
and exits.  All other pip subcommands (pip list, pip show, pip freeze …)
are forwarded transparently to the real pip.

Platform support
----------------
Windows  — %APPDATA%\\safe-pip\\shims\\pip.bat
           Registered via HKCU\\Environment PATH entry (no admin needed)
Unix/Mac — ~/.local/share/safe-pip/shims/pip (chmod +x shell script)
           Registered by adding a line to the user's shell rc file

Commands
--------
  safe-pip watch enable   — install shim and update PATH
  safe-pip watch disable  — remove shim and restore PATH
  safe-pip watch status   — show current state
"""

from __future__ import annotations

import os
import platform
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Optional

# ---------------------------------------------------------------------------
# Platform detection
# ---------------------------------------------------------------------------

IS_WINDOWS = platform.system() == "Windows"
IS_MAC     = platform.system() == "Darwin"

# ---------------------------------------------------------------------------
# Shim directory
# ---------------------------------------------------------------------------

def _shim_dir() -> Path:
    if IS_WINDOWS:
        base = os.environ.get("APPDATA", str(Path.home() / "AppData" / "Roaming"))
        return Path(base) / "safe-pip" / "shims"
    return Path.home() / ".local" / "share" / "safe-pip" / "shims"


def _shim_path() -> Path:
    if IS_WINDOWS:
        return _shim_dir() / "pip.bat"
    return _shim_dir() / "pip"


# ---------------------------------------------------------------------------
# Real pip discovery
# ---------------------------------------------------------------------------

def _find_real_pip() -> Optional[str]:
    """Find the real pip executable, skipping any shim we installed."""
    shim = str(_shim_path())

    # Walk PATH entries in order, skip our shim directory
    path_dirs = os.environ.get("PATH", "").split(os.pathsep)
    shim_dir  = str(_shim_dir())

    for d in path_dirs:
        if os.path.normcase(d) == os.path.normcase(shim_dir):
            continue
        candidate = Path(d) / ("pip.exe" if IS_WINDOWS else "pip")
        if candidate.exists() and str(candidate) != shim:
            return str(candidate)

    # Fallback: use python -m pip
    return None


def _pip_invocation() -> str:
    """Return the shell command to invoke the real pip."""
    real = _find_real_pip()
    if real:
        return f'"{real}"' if IS_WINDOWS else real
    # Use the Python that installed us
    py = sys.executable
    return f'"{py}" -m pip' if IS_WINDOWS else f'"{py}" -m pip'


# ---------------------------------------------------------------------------
# Shim content
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# CMD-level shim — writes pip.bat directly beside pip.exe
# This works in ALL terminals: PowerShell, CMD, Admin CMD, Windows Terminal
# because the shim lives in the same dir as pip.exe and PATHEXT has .BAT first
# ---------------------------------------------------------------------------

def _find_all_pip_exes() -> list[Path]:
    """Find every pip.exe on the system PATH (there may be several)."""
    import shutil as _shutil
    found = []
    seen  = set()
    path_dirs = os.environ.get("PATH", "").split(os.pathsep)
    shim_dir  = str(_shim_dir())

    for d in path_dirs:
        if os.path.normcase(d) == os.path.normcase(shim_dir):
            continue
        for name in ("pip.exe", "pip3.exe"):
            candidate = Path(d) / name
            norm = os.path.normcase(str(candidate))
            if candidate.exists() and norm not in seen:
                seen.add(norm)
                found.append(candidate)
    return found


def _write_cmd_shim(pip_exe: Path, safe_pip_exe: str, real_pip: str) -> tuple[bool, str]:
    """
    Write a pip.bat shim next to pip.exe so CMD always intercepts pip install.

    Returns (success, message).
    The original pip.exe is left untouched — pip.bat takes precedence when
    .BAT is before .EXE in PATHEXT (which _windows_fix_pathext() ensures).
    """
    shim = pip_exe.parent / "pip.bat"

    # Don't overwrite if we already wrote it (idempotent)
    if shim.exists():
        content = shim.read_text(encoding="utf-8", errors="ignore")
        if "safe-pip" in content:
            return False, f"Already installed at {shim}"

    content = _windows_shim_content(safe_pip_exe, real_pip)
    try:
        shim.write_text(content, encoding="utf-8")
        return True, str(shim)
    except PermissionError:
        return False, f"Permission denied writing to {shim} — needs admin for this location"
    except Exception as e:
        return False, str(e)


def _remove_cmd_shim(pip_exe: Path) -> tuple[bool, str]:
    """Remove a pip.bat shim we wrote beside pip.exe."""
    shim = pip_exe.parent / "pip.bat"
    if not shim.exists():
        return False, f"No shim at {shim}"
    content = shim.read_text(encoding="utf-8", errors="ignore")
    if "safe-pip" not in content:
        return False, f"{shim} exists but was not written by safe-pip — leaving untouched"
    try:
        shim.unlink()
        return True, str(shim)
    except PermissionError:
        return False, f"Permission denied removing {shim} — needs admin"
    except Exception as e:
        return False, str(e)


def _try_elevate_cmd_shim(pip_exe: Path, safe_pip_exe: str, real_pip: str) -> dict:
    """
    Try to install CMD shim with UAC elevation (ShellExecuteW runas).
    Returns dict with ok, message, elevated.
    """
    import subprocess, tempfile

    shim_path = pip_exe.parent / "pip.bat"
    content   = _windows_shim_content(safe_pip_exe, real_pip)

    # Write content to a temp file, then use elevated copy to place it
    tmp = Path(tempfile.mktemp(suffix=".bat", prefix="safe_pip_shim_"))
    try:
        tmp.write_text(content, encoding="utf-8")
    except Exception as e:
        return {"ok": False, "message": str(e), "elevated": False}

    # Use PowerShell Start-Process with -Verb RunAs to copy file as admin
    ps_cmd = (
        f"Start-Process -Verb RunAs -Wait -FilePath 'cmd.exe' "
        f"-ArgumentList '/c copy /Y \"{tmp}\" \"{shim_path}\"'"
    )
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True, text=True, timeout=30
        )
        tmp.unlink(missing_ok=True)
        if shim_path.exists() and "safe-pip" in shim_path.read_text(errors="ignore"):
            return {"ok": True,
                    "message": f"Shim installed at {shim_path} (elevated)",
                    "elevated": True}
        return {"ok": False,
                "message": "UAC elevation cancelled or failed",
                "elevated": False}
    except Exception as e:
        tmp.unlink(missing_ok=True)
        return {"ok": False, "message": str(e), "elevated": False}


def _cmd_shim_status() -> list[dict]:
    """Return status of cmd shims for all pip.exe locations."""
    results = []
    for pip_exe in _find_all_pip_exes():
        shim = pip_exe.parent / "pip.bat"
        installed = shim.exists() and "safe-pip" in shim.read_text(
            encoding="utf-8", errors="ignore"
        )
        results.append({
            "pip_exe":   str(pip_exe),
            "shim_path": str(shim),
            "installed": installed,
            "writable":  os.access(str(pip_exe.parent), os.W_OK),
        })
    return results



def _windows_shim_content(safe_pip_exe: str, real_pip: str) -> str:
    return f"""@echo off
REM safe-pip shim — intercepts pip install and routes through safe-pip scan
REM Generated by: safe-pip watch enable
REM Remove with:  safe-pip watch disable
REM
REM Emergency bypass (CMD):        set SAFE_PIP_BYPASS=1 && pip install X && set SAFE_PIP_BYPASS=
REM Emergency bypass (PowerShell): $env:SAFE_PIP_BYPASS=1; pip install X; $env:SAFE_PIP_BYPASS=""

REM Only intercept "pip install ..." — forward everything else immediately
if /i not "%~1"=="install" goto :real_pip

REM --- Emergency bypass ---
if not "%SAFE_PIP_BYPASS%"=="" (
    echo [safe-pip] SAFE_PIP_BYPASS set -- skipping scan
    goto :real_pip
)

REM --- Bypass conditions: go straight to real pip ---

REM 1. Editable install: pip install -e .
if /i "%~2"=="-e" goto :real_pip
if /i "%~2"=="--editable" goto :real_pip

REM 2. Requirements file: pip install -r requirements.txt
if /i "%~2"=="-r" goto :real_pip
if /i "%~2"=="--requirement" goto :real_pip

REM 3. Installing safe-pip itself (avoid chicken-and-egg)
echo %* | findstr /i "safe-pip safe_pip safe-pip-scanner" >nul 2>&1
if not errorlevel 1 goto :real_pip

REM 4. safe-pip not installed yet
if not exist "{safe_pip_exe}" goto :real_pip

REM 5. Local path installs (.whl, .tar.gz, or starts with .)
echo %2 | findstr /r "^[.]" >nul 2>&1
if not errorlevel 1 goto :real_pip
echo %2 | findstr /i ".whl .tar.gz .zip" >nul 2>&1
if not errorlevel 1 goto :real_pip

REM --- Run safe-pip scan ---
REM NOTE: called outside any if() block so its output never confuses CMD parser
REM Using "scan" not "install" — scan just checks and exits, no interactive prompt
"{safe_pip_exe}" scan %2 --fail-on high
set SAFEPIP_RC=%ERRORLEVEL%

if %SAFEPIP_RC% neq 0 (
    echo.
    echo [safe-pip] Blocked ^(exit %SAFEPIP_RC%^). Run: safe-pip doctor
    echo [safe-pip] Bypass: set SAFE_PIP_BYPASS=1 ^&^& pip install X ^&^& set SAFE_PIP_BYPASS=
    exit /b %SAFEPIP_RC%
)

REM --- Scan passed: run real pip to actually install ---
:real_pip
{real_pip} %*
exit /b %ERRORLEVEL%
"""


def _unix_shim_content(safe_pip_exe: str, real_pip: str) -> str:
    return f"""#!/bin/sh
# safe-pip shim — intercepts pip install and routes through safe-pip scan
# Generated by: safe-pip watch enable
# Remove with:  safe-pip watch disable
# Emergency bypass: SAFE_PIP_BYPASS=1 pip install <package>

if [ "$1" = "install" ]; then
    # Emergency bypass — skips safe-pip scan entirely
    if [ -n "$SAFE_PIP_BYPASS" ]; then
        echo "[safe-pip] SAFE_PIP_BYPASS set — skipping scan"
        exec {real_pip} "$@"
    fi

    # Skip interception when installing safe-pip itself (avoid chicken-and-egg)
    case "$*" in
        *safe-pip*|*safe_pip*)
            exec {real_pip} "$@"
            ;;
    esac
    # Also fall through if safe-pip is not yet installed
    if [ ! -x "{safe_pip_exe}" ]; then
        exec {real_pip} "$@"
    fi
    # Run safe-pip scan — fail closed: any non-zero exit blocks the install
    # Using "scan" not "install" — scan just checks and exits, no interactive prompt
    "{safe_pip_exe}" scan "$2" --fail-on high
    SAFEPIP_RC=$?
    if [ "$SAFEPIP_RC" -ne 0 ]; then
        echo ""
        echo "[safe-pip] Installation blocked (exit code $SAFEPIP_RC)."
        echo "[safe-pip] Diagnose with: safe-pip doctor"
        echo "[safe-pip] Emergency bypass: SAFE_PIP_BYPASS=1 pip install <package>"
        exit $SAFEPIP_RC
    fi
    # Scan passed: now run the real pip to actually install
    exec {real_pip} "$@"
else
    exec {real_pip} "$@"
fi
"""


# ---------------------------------------------------------------------------
# PATH management — Windows (registry, no admin needed)
# ---------------------------------------------------------------------------

def _windows_get_user_path() -> str:
    import winreg
    key = winreg.OpenKey(
        winreg.HKEY_CURRENT_USER,
        r"Environment",
        0,
        winreg.KEY_READ,
    )
    try:
        value, _ = winreg.QueryValueEx(key, "PATH")
        return value
    except FileNotFoundError:
        return ""
    finally:
        winreg.CloseKey(key)


def _windows_set_user_path(new_path: str) -> None:
    import winreg
    key = winreg.OpenKey(
        winreg.HKEY_CURRENT_USER,
        r"Environment",
        0,
        winreg.KEY_SET_VALUE,
    )
    winreg.SetValueEx(key, "PATH", 0, winreg.REG_EXPAND_SZ, new_path)
    winreg.CloseKey(key)
    # Broadcast WM_SETTINGCHANGE so new terminals pick it up
    try:
        import ctypes
        HWND_BROADCAST  = 0xFFFF
        WM_SETTINGCHANGE = 0x001A
        ctypes.windll.user32.SendMessageW(
            HWND_BROADCAST, WM_SETTINGCHANGE, 0, "Environment"
        )
    except Exception:
        pass


def _windows_add_to_path(directory: str) -> bool:
    """
    Prepend directory to user PATH, ensuring it is FIRST.

    If the directory is already on PATH but not first (e.g. another pip
    is ahead of it), we remove it and re-add at the front so the shim
    always wins. Returns True if PATH was changed.
    """
    current  = _windows_get_user_path()
    norm_dir = os.path.normcase(directory)
    entries  = [e for e in current.split(";") if e.strip()]

    # Check if already first
    if entries and os.path.normcase(entries[0]) == norm_dir:
        return False   # already at front — nothing to do

    # Remove any existing occurrence then prepend
    filtered = [e for e in entries if os.path.normcase(e) != norm_dir]
    new_path = directory + (";" + ";".join(filtered) if filtered else "")
    _windows_set_user_path(new_path)
    return True


def _windows_remove_from_path(directory: str) -> bool:
    """Remove directory from user PATH. Returns True if changed."""
    current = _windows_get_user_path()
    norm_dir = os.path.normcase(directory)
    entries  = [e for e in current.split(";") if e.strip()]
    filtered = [e for e in entries if os.path.normcase(e) != norm_dir]
    if len(filtered) == len(entries):
        return False   # wasn't there
    _windows_set_user_path(";".join(filtered))
    return True


# ---------------------------------------------------------------------------
# PATH management — Unix/Mac (shell rc files)
# ---------------------------------------------------------------------------

_SHELL_RC_MARKER_START = "# >>> safe-pip watch >>>"
_SHELL_RC_MARKER_END   = "# <<< safe-pip watch <<<"


def _detect_shell_rc() -> Path:
    shell = os.environ.get("SHELL", "")
    home  = Path.home()
    if "zsh" in shell:
        return home / ".zshrc"
    if "fish" in shell:
        rc = home / ".config" / "fish" / "config.fish"
        rc.parent.mkdir(parents=True, exist_ok=True)
        return rc
    return home / ".bashrc"


def _windows_get_pathext() -> str:
    """Get current PATHEXT from user registry, falling back to system."""
    import winreg
    # Try user registry first
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Environment", 0, winreg.KEY_READ)
        try:
            val, _ = winreg.QueryValueEx(key, "PATHEXT")
            return val
        except FileNotFoundError:
            pass
        finally:
            winreg.CloseKey(key)
    except Exception:
        pass
    # Fall back to current process PATHEXT
    return os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC")


def _windows_set_pathext(new_pathext: str) -> None:
    """Set PATHEXT in user registry."""
    import winreg
    key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Environment", 0, winreg.KEY_SET_VALUE)
    winreg.SetValueEx(key, "PATHEXT", 0, winreg.REG_SZ, new_pathext)
    winreg.CloseKey(key)
    try:
        import ctypes
        ctypes.windll.user32.SendMessageW(0xFFFF, 0x001A, 0, "Environment")
    except Exception:
        pass


def _windows_fix_pathext() -> bool:
    """
    Move .BAT before .EXE in PATHEXT so pip.bat wins over pip.exe.
    Returns True if PATHEXT was changed.
    """
    current = _windows_get_pathext()
    parts   = [p.strip().upper() for p in current.split(";") if p.strip()]

    # Check if .BAT is already before .EXE
    try:
        bat_idx = parts.index(".BAT")
        exe_idx = parts.index(".EXE")
        if bat_idx < exe_idx:
            return False   # already correct
    except ValueError:
        pass   # .BAT or .EXE not in list — add .BAT at front

    # Remove .BAT if present, then insert before .EXE
    parts = [p for p in parts if p != ".BAT"]
    try:
        exe_idx = parts.index(".EXE")
        parts.insert(exe_idx, ".BAT")
    except ValueError:
        parts.insert(0, ".BAT")

    _windows_set_pathext(";".join(parts))
    return True


def _windows_restore_pathext() -> bool:
    """Restore .BAT after .EXE in PATHEXT (undo _windows_fix_pathext)."""
    current = _windows_get_pathext()
    parts   = [p.strip().upper() for p in current.split(";") if p.strip()]

    try:
        bat_idx = parts.index(".BAT")
        exe_idx = parts.index(".EXE")
        if bat_idx > exe_idx:
            return False   # already in default order
    except ValueError:
        return False

    # Move .BAT after .EXE
    parts = [p for p in parts if p != ".BAT"]
    try:
        exe_idx = parts.index(".EXE")
        parts.insert(exe_idx + 1, ".BAT")
    except ValueError:
        parts.append(".BAT")

    _windows_set_pathext(";".join(parts))
    return True


def _unix_add_to_path(directory: str) -> bool:
    rc = _detect_shell_rc()
    content = rc.read_text(encoding="utf-8") if rc.exists() else ""
    if _SHELL_RC_MARKER_START in content:
        return False   # already installed
    snippet = (
        f'\n{_SHELL_RC_MARKER_START}\n'
        f'export PATH="{directory}:$PATH"\n'
        f'{_SHELL_RC_MARKER_END}\n'
    )
    with rc.open("a", encoding="utf-8") as f:
        f.write(snippet)
    return True


def _unix_remove_from_path(directory: str) -> bool:
    rc = _detect_shell_rc()
    if not rc.exists():
        return False
    content = rc.read_text(encoding="utf-8")
    if _SHELL_RC_MARKER_START not in content:
        return False
    lines   = content.splitlines(keepends=True)
    out     = []
    inside  = False
    for line in lines:
        if _SHELL_RC_MARKER_START in line:
            inside = True
            continue
        if _SHELL_RC_MARKER_END in line:
            inside = False
            continue
        if not inside:
            out.append(line)
    rc.write_text("".join(out), encoding="utf-8")
    return True


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# PowerShell profile alias (Windows — works regardless of PATH order)
# ---------------------------------------------------------------------------

_PS_MARKER_START = "# >>> safe-pip watch >>>"
_PS_MARKER_END   = "# <<< safe-pip watch <<<"

_PS_ALIAS_TEMPLATE = """# >>> safe-pip watch >>>
# Auto-generated by: safe-pip watch enable
# Remove with:       safe-pip watch disable
function pip {{
    if ($args.Count -gt 0 -and $args[0] -eq "install") {{
        # Run safe-pip scan first
        # Using "scan" not "install" — scan just checks and exits, no interactive prompt
        & "{safe_pip_exe}" scan ($args[1]) --fail-on high
        $rc = $LASTEXITCODE
        if ($rc -ne 0) {{
            Write-Host ""
            Write-Host "[safe-pip] Installation blocked (exit code $rc)." -ForegroundColor Red
            Write-Host "[safe-pip] Emergency bypass: `$env:SAFE_PIP_BYPASS=1; pip install <package>; `$env:SAFE_PIP_BYPASS=''" -ForegroundColor Yellow
            return
        }}
        # Scan passed: now run the real pip to actually install
        & "{real_pip}" @args
    }} else {{
        & "{real_pip}" @args
    }}
}}
# <<< safe-pip watch <<<
"""


def _find_powershell_profiles() -> list[Path]:
    """
    Return all PowerShell profile paths that exist OR could be created.

    Covers:
      - Windows PowerShell 5 (powershell.exe)  → Documents/WindowsPowerShell/Microsoft.PowerShell_profile.ps1
      - PowerShell 7+        (pwsh.exe)         → Documents/PowerShell/Microsoft.PowerShell_profile.ps1
    Both CurrentUser/AllHosts profiles are included.
    """
    home = Path.home()
    docs = home / "Documents"
    candidates = [
        docs / "WindowsPowerShell" / "Microsoft.PowerShell_profile.ps1",
        docs / "PowerShell"        / "Microsoft.PowerShell_profile.ps1",
        docs / "WindowsPowerShell" / "profile.ps1",
        docs / "PowerShell"        / "profile.ps1",
    ]
    # Return all — enable() writes to all, so both PS5 and PS7 are covered
    return candidates


def _ps_profile_has_alias(profile: Path) -> bool:
    if not profile.exists():
        return False
    return _PS_MARKER_START in profile.read_text(encoding="utf-8", errors="ignore")


def _write_ps_alias(profile: Path, safe_pip_exe: str, real_pip: str) -> bool:
    """Write the pip function alias to a PowerShell profile. Returns True if written."""
    if _ps_profile_has_alias(profile):
        return False   # already there
    profile.parent.mkdir(parents=True, exist_ok=True)
    snippet = _PS_ALIAS_TEMPLATE.format(
        safe_pip_exe=safe_pip_exe.replace("\\\\", "\\"),
        real_pip=real_pip.strip('"'),
    )
    with profile.open("a", encoding="utf-8") as f:
        f.write("\n" + snippet)
    return True


def _remove_ps_alias(profile: Path) -> bool:
    """Remove the safe-pip alias block from a PowerShell profile. Returns True if removed."""
    if not profile.exists():
        return False
    content = profile.read_text(encoding="utf-8", errors="ignore")
    if _PS_MARKER_START not in content:
        return False
    lines  = content.splitlines(keepends=True)
    out    = []
    inside = False
    for line in lines:
        if _PS_MARKER_START in line:
            inside = True
            continue
        if _PS_MARKER_END in line:
            inside = False
            continue
        if not inside:
            out.append(line)
    profile.write_text("".join(out), encoding="utf-8")
    return True


def _ps_execution_policy_ok() -> bool:
    """
    Check if PowerShell execution policy allows running profile scripts.
    Returns True if scripts can run (RemoteSigned, Unrestricted, Bypass).
    """
    import subprocess
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", "Get-ExecutionPolicy"],
            capture_output=True, text=True, timeout=5
        )
        policy = result.stdout.strip().lower()
        return policy in ("remotesigned", "unrestricted", "bypass")
    except Exception:
        return False  # assume not OK if we can't check


def _set_ps_execution_policy() -> tuple[bool, str]:
    """
    Try to set ExecutionPolicy to RemoteSigned for current user (no admin needed).
    Returns (success, message).
    """
    import subprocess
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser -Force"],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode == 0:
            return True, "ExecutionPolicy set to RemoteSigned for current user."
        return False, result.stderr.strip()
    except Exception as e:
        return False, str(e)


def enable() -> dict:
    """
    Install the pip shim and register the shim directory on PATH.

    Returns a status dict:
        ok          bool
        shim_path   str
        message     str
        needs_restart bool   — True if the user must open a new terminal
    """
    shim_dir  = _shim_dir()
    shim_path = _shim_path()
    shim_dir.mkdir(parents=True, exist_ok=True)

    # Find our own executable
    safe_pip_exe = shutil.which("safe-pip") or sys.argv[0]
    real_pip     = _pip_invocation()

    # Write shim
    if IS_WINDOWS:
        content = _windows_shim_content(safe_pip_exe, real_pip)
    else:
        content = _unix_shim_content(safe_pip_exe, real_pip)

    shim_path.write_text(content, encoding="utf-8")

    if not IS_WINDOWS:
        shim_path.chmod(shim_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    # Register on PATH
    if IS_WINDOWS:
        path_changed = _windows_add_to_path(str(shim_dir))
        # Also move .BAT before .EXE in PATHEXT so pip.bat wins over pip.exe
        _windows_fix_pathext()
    else:
        path_changed = _unix_add_to_path(str(shim_dir))

    # PowerShell alias — works in PowerShell regardless of PATH order
    ps_profiles_written = []
    ps_policy_fixed     = False
    ps_policy_msg       = ""
    if IS_WINDOWS:
        if not _ps_execution_policy_ok():
            ok, msg = _set_ps_execution_policy()
            ps_policy_fixed = ok
            ps_policy_msg   = msg
        for profile in _find_powershell_profiles():
            if _write_ps_alias(profile, safe_pip_exe, real_pip.strip('"')):
                ps_profiles_written.append(str(profile))

    # CMD shim — write pip.bat beside every pip.exe found on PATH
    # This covers: CMD, Admin CMD, Windows Terminal, anything that isn't PowerShell
    cmd_shims_ok    = []   # successfully written (no elevation needed)
    cmd_shims_need_elevation = []   # writable only with admin
    cmd_shims_elevated = []  # written via UAC elevation
    if IS_WINDOWS:
        for pip_exe in _find_all_pip_exes():
            ok, msg = _write_cmd_shim(pip_exe, safe_pip_exe, real_pip.strip('"'))
            if ok:
                cmd_shims_ok.append(msg)
            elif "Permission denied" in msg:
                # Try with UAC elevation
                elev = _try_elevate_cmd_shim(pip_exe, safe_pip_exe, real_pip.strip('"'))
                if elev["ok"]:
                    cmd_shims_elevated.append(elev["message"])
                else:
                    cmd_shims_need_elevation.append(str(pip_exe))
            elif "Already installed" in msg:
                cmd_shims_ok.append(msg)   # count as OK

    return {
        "ok":                      True,
        "shim_path":               str(shim_path),
        "real_pip":                real_pip,
        "path_changed":            path_changed,
        "ps_profiles_written":     ps_profiles_written,
        "ps_policy_fixed":         ps_policy_fixed,
        "ps_policy_msg":           ps_policy_msg,
        "cmd_shims_ok":            cmd_shims_ok,
        "cmd_shims_elevated":      cmd_shims_elevated,
        "cmd_shims_need_elevation":cmd_shims_need_elevation,
        "needs_restart":           True,
        "message":                 "Watch mode enabled.",
    }


def disable() -> dict:
    """
    Remove the pip shim and unregister the shim directory from PATH.
    """
    shim_path = _shim_path()
    shim_dir  = _shim_dir()

    removed_shim = False
    if shim_path.exists():
        shim_path.unlink()
        removed_shim = True

    if IS_WINDOWS:
        path_changed = _windows_remove_from_path(str(shim_dir))
        _windows_restore_pathext()
    else:
        path_changed = _unix_remove_from_path(str(shim_dir))

    # Clean up empty shim dir
    try:
        if shim_dir.exists() and not any(shim_dir.iterdir()):
            shim_dir.rmdir()
    except Exception:
        pass

    # Remove PowerShell alias from all profiles
    ps_profiles_cleaned = []
    if IS_WINDOWS:
        for profile in _find_powershell_profiles():
            if _remove_ps_alias(profile):
                ps_profiles_cleaned.append(str(profile))

    # Remove CMD shims beside all pip.exe locations
    cmd_shims_removed        = []
    cmd_shims_remove_failed  = []
    if IS_WINDOWS:
        for pip_exe in _find_all_pip_exes():
            ok, msg = _remove_cmd_shim(pip_exe)
            if ok:
                cmd_shims_removed.append(msg)
            elif "Permission denied" in msg:
                # Try with UAC elevation
                import subprocess, tempfile
                shim_path_str = str(pip_exe.parent / "pip.bat")
                ps_cmd = (
                    f"Start-Process -Verb RunAs -Wait -FilePath 'cmd.exe' "
                    f"-ArgumentList '/c del /F /Q \"{shim_path_str}\"'"
                )
                try:
                    subprocess.run(
                        ["powershell", "-NoProfile", "-Command", ps_cmd],
                        capture_output=True, timeout=30
                    )
                    if not Path(shim_path_str).exists():
                        cmd_shims_removed.append(f"{shim_path_str} (elevated)")
                    else:
                        cmd_shims_remove_failed.append(shim_path_str)
                except Exception:
                    cmd_shims_remove_failed.append(shim_path_str)

    return {
        "ok":                      True,
        "removed_shim":            removed_shim,
        "path_changed":            path_changed,
        "ps_profiles_cleaned":     ps_profiles_cleaned,
        "cmd_shims_removed":       cmd_shims_removed,
        "cmd_shims_remove_failed": cmd_shims_remove_failed,
        "needs_restart":           True,
        "message":                 "Watch mode disabled.",
    }


def status() -> dict:
    """Return current watch mode status."""
    shim_path = _shim_path()
    shim_dir  = _shim_dir()

    shim_exists = shim_path.exists()

    on_path = False
    if IS_WINDOWS:
        try:
            current = _windows_get_user_path()
            on_path = any(
                os.path.normcase(e) == os.path.normcase(str(shim_dir))
                for e in current.split(";")
                if e.strip()
            )
        except Exception:
            pass
    else:
        rc = _detect_shell_rc()
        if rc.exists():
            on_path = _SHELL_RC_MARKER_START in rc.read_text(encoding="utf-8")

    # Check PowerShell alias status
    ps_alias_profiles = []
    if IS_WINDOWS:
        for profile in _find_powershell_profiles():
            if _ps_profile_has_alias(profile):
                ps_alias_profiles.append(str(profile))

    ps_alias_active = bool(ps_alias_profiles)
    # Active = shim exists AND (on path OR PS alias covers it)
    active = shim_exists and (on_path or ps_alias_active)

    # CMD shim status
    cmd_shims = _cmd_shim_status() if IS_WINDOWS else []
    cmd_shims_installed = [s for s in cmd_shims if s["installed"]]

    return {
        "active":              active,
        "shim_exists":         shim_exists,
        "shim_path":           str(shim_path),
        "on_path":             on_path,
        "ps_alias_active":     ps_alias_active,
        "ps_alias_profiles":   ps_alias_profiles,
        "cmd_shims":           cmd_shims,
        "cmd_shims_installed": cmd_shims_installed,
        "platform":            platform.system(),
    }
