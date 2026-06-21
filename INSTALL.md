# safe-pip v1.2.0 — Installation Guide

## PyPI Package Name

The PyPI package is published as **`safe-pip-scanner`** (not `safe-pip` — that
name was already taken by an unrelated package on PyPI).

```powershell
pip install safe-pip-scanner
```

This installs the `safe-pip` command-line tool.

## Quick Install (Windows)

Open PowerShell or Command Prompt in this folder, then run:

```powershell
pip install -e .
```

Verify the version:

```powershell
safe-pip --version
```

Expected output:
```
safe-pip, version 1.2.0
```

## Upgrading from an older version

If you previously installed from an older ZIP, reinstall after extracting:

```powershell
pip install -e . --force-reinstall
safe-pip --version     # → safe-pip, version 1.2.0
safe-pip --help        # → should list compare, doctor, self-test
```

## Diagnose installation issues

```powershell
safe-pip doctor
```

Checks all dependencies, PyPI connectivity, typosquat engine, and watch mode.

## Emergency bypass (watch mode deadlock)

If watch mode is active and safe-pip itself has a problem, you can bypass it:

**PowerShell (Windows):**
```powershell
$env:SAFE_PIP_BYPASS = "1"
pip install requests
$env:SAFE_PIP_BYPASS = ""
```

**CMD (Windows):**
```cmd
set SAFE_PIP_BYPASS=1 && pip install requests && set SAFE_PIP_BYPASS=
```

**Linux/macOS:**
```bash
SAFE_PIP_BYPASS=1 pip install requests
```

> Note: `set VAR=value` is CMD syntax and does **not** work in PowerShell.  
> Use `$env:VAR = "value"` in PowerShell.

## Key facts about dependencies

safe-pip uses **Python's standard library `urllib`** for all HTTP calls.
It does NOT depend on `requests` for its core functionality, so it cannot
be broken by a user uninstalling `requests`.

Required dependencies (auto-installed):
- `click` — CLI framework
- `rich` — terminal output
- `pyyaml` — config file parsing
- `anthropic` — optional AI analysis (only used when `ANTHROPIC_API_KEY` is set)
