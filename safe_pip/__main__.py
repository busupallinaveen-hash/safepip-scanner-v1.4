"""
Allow running safe-pip as a module:

    python -m safe_pip scan requests
    python -m safe_pip --help

This is the recommended fallback when the safe-pip executable is blocked
by Device Guard, antivirus, or is not on PATH.
"""
from safe_pip.cli import main

if __name__ == "__main__":
    main()
