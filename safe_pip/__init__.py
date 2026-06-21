"""
safe-pip — AI-powered Python package security scanner.
Intercepts pip installs and scans packages with Claude before downloading.
"""

__version__ = "1.4.0"
__author__  = "safe-pip contributors"
__license__ = "MIT"

# ---------------------------------------------------------------------------
# Graceful startup dependency check
# Report missing third-party deps with a clear fix message instead of a raw
# ImportError / traceback that confuses users.
# ---------------------------------------------------------------------------

def _check_deps() -> None:
    """Check required third-party dependencies are installed."""
    # NOTE: 'requests' is intentionally NOT here.  All HTTP calls now use
    # Python's stdlib urllib so safe-pip works even when requests is absent.
    _REQUIRED = {
        "rich":  "pip install rich",
        "click": "pip install click",
        "yaml":  "pip install pyyaml",
    }
    missing = []
    for mod, fix in _REQUIRED.items():
        try:
            __import__(mod)
        except ImportError:
            missing.append((mod, fix))

    if missing:
        import sys
        print("safe-pip: missing required dependencies\n", file=sys.stderr)
        for mod, fix in missing:
            print(f"  ✗  {mod:<12}  →  run: {fix}", file=sys.stderr)
        print(
            "\nTo fix all at once:\n"
            "  pip install safe-pip --force-reinstall\n",
            file=sys.stderr,
        )
        sys.exit(1)


_check_deps()
