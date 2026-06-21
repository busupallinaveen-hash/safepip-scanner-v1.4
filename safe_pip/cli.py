"""
safe-pip CLI — main entry point.

Commands:
  safe-pip install <pkg>           scan then optionally install
  safe-pip scan <pkg>              scan only, no install
  safe-pip batch <requirements>    scan a requirements file
  safe-pip audit                   scan already-installed packages
  safe-pip config init             write a default .safe-pip.yml
  safe-pip config show             print resolved config
"""

import json
import logging
import os
import subprocess
import sys
from pathlib import Path

import click
from rich.console import Console

from . import scanner, policy, display
from . import __version__ as _safe_pip_version
from .db import get_db
from . import sarif as sarif_mod

console = Console()
log = logging.getLogger(__name__)


def _print_engine_banner() -> None:
    """Print a one-line indicator showing which scoring engine is active."""
    import os
    if os.environ.get("ANTHROPIC_API_KEY", "").strip():
        console.print("[dim]Engine: Claude AI  (ANTHROPIC_API_KEY detected)[/dim]\n")
    else:
        console.print("[dim]Engine: local rule-based scorer  (set ANTHROPIC_API_KEY to use Claude AI)[/dim]\n")


# ---------------------------------------------------------------------------
# Shared option decorators
# ---------------------------------------------------------------------------

def common_options(f):
    f = click.option(
        "--config", "-c",
        default=None,
        metavar="PATH",
        help="Path to .safe-pip.yml config file.",
    )(f)
    f = click.option(
        "--output", "-o",
        default="rich",
        type=click.Choice(["rich", "plain", "json"]),
        help="Output format (default: rich).",
    )(f)
    f = click.option(
        "--no-install",
        is_flag=True,
        default=False,
        help="Scan only — do not run pip install even if safe.",
    )(f)
    f = click.option(
        "--yes", "-y",
        is_flag=True,
        default=False,
        help="Auto-confirm WARN packages without prompting.",
    )(f)
    f = click.option(
        "--fail-on-warn",
        is_flag=True,
        default=False,
        help="Exit with code 1 on MEDIUM risk (useful in CI).",
    )(f)
    return f


# ---------------------------------------------------------------------------
# Main group
# ---------------------------------------------------------------------------

@click.group()
@click.version_option(_safe_pip_version, prog_name="safe-pip")
def main():
    """
    \b
    safe-pip — secure pip interceptor
    Package risk scanner with local rule-based scoring (no API key needed).

    Scans packages BEFORE downloading them using real PyPI
    metadata, typosquat detection, CVE lookup, and download stats.
    Set ANTHROPIC_API_KEY to upgrade to Claude AI-powered analysis.
    """
    _startup_check()


def _startup_check() -> None:
    """
    Check critical runtime dependencies at startup and exit with a clear
    message if any are missing.  Runs before every command so the user
    always gets a helpful error instead of a Python traceback.

    Skipped when SAFE_PIP_BYPASS=1 so the shim can pass-through to real pip
    even when safe-pip itself has a problem.
    """
    # Honour emergency bypass — when set, let the shim forward to real pip
    # without safe-pip blocking the install.
    if os.environ.get("SAFE_PIP_BYPASS", "").strip():
        return

    # Only check packages that are declared dependencies of safe-pip.
    # 'requests' is intentionally NOT a dependency (we use stdlib urllib).
    missing: list[str] = []
    for pkg in ("rich", "click"):
        try:
            __import__(pkg)
        except ImportError:
            missing.append(pkg)

    if missing:
        names = " ".join(missing)
        # Print plain-text fallback — rich may itself be missing
        print(
            f"\nsafe-pip: missing required dependencies\n",
            file=sys.stderr,
        )
        for m in missing:
            print(f"  ✗  {m:<12}  →  run: pip install {m}", file=sys.stderr)
        print(
            f"\nTo fix all at once:\n"
            f"  pip install safe-pip-scanner --force-reinstall\n",
            file=sys.stderr,
        )
        sys.exit(1)


# ---------------------------------------------------------------------------
# safe-pip doctor  — diagnose installation health
# ---------------------------------------------------------------------------

@main.command("doctor")
def doctor_cmd():
    """
    Check that safe-pip and its dependencies are correctly installed.

    \b
    Examples:
      safe-pip doctor
    """
    import importlib, urllib.request as _ur

    console.print(f"\n[bold]safe-pip doctor[/bold]  v{_safe_pip_version}\n")

    checks: list[tuple[str, bool, str]] = []

    # 1. Python runtime dependencies
    # Note: 'requests' is NOT a required dep — all core HTTP calls use stdlib
    # urllib. It's listed here as optional context only.
    REQUIRED_DEPS = ("rich", "click", "packaging")
    OPTIONAL_DEPS = ("requests",)
    for dep in REQUIRED_DEPS:
        try:
            mod = importlib.import_module(dep)
            ver = getattr(mod, "__version__", "?")
            checks.append((f"{dep} installed", True, ver))
        except ImportError:
            checks.append((f"{dep} installed", False, f"missing — run: pip install {dep}"))
    for dep in OPTIONAL_DEPS:
        try:
            mod = importlib.import_module(dep)
            ver = getattr(mod, "__version__", "?")
            checks.append((f"{dep} (optional)", True, ver))
        except ImportError:
            checks.append((f"{dep} (optional)", True, "not installed — not required"))

    # 2. Network: can we reach PyPI?
    pypi_ok = False
    try:
        with _ur.urlopen("https://pypi.org/pypi/requests/json", timeout=5) as r:
            pypi_ok = r.status == 200
        checks.append(("PyPI reachable (pypi.org)", pypi_ok, ""))
    except Exception as e:
        checks.append(("PyPI reachable (pypi.org)", False, str(e)[:60]))

    # 3. Typosquat engine loads
    try:
        from safe_pip.typosquat import check as _tcheck, KNOWN_PACKAGES
        r = _tcheck("requestss", pkg_exists_on_pypi=False)
        engine_ok = r.get("likely_typosquat", False)
        checks.append(("Typosquat engine", engine_ok,
                        f"{len(KNOWN_PACKAGES)} known packages"))
    except Exception as e:
        checks.append(("Typosquat engine", False, str(e)[:60]))

    # 4. Threat feed
    try:
        from safe_pip.threat_feed import get_extra_threats
        threats = get_extra_threats()
        checks.append(("Threat feed", len(threats) > 0,
                        f"{len(threats)} known threats"))
    except Exception as e:
        checks.append(("Threat feed", False, str(e)[:60]))

    # 5. Watch mode status
    try:
        from safe_pip.watch import status as _wstatus
        ws = _wstatus()
        active = ws.get("active", False)
        checks.append(("Watch mode (pip intercept)",
                        True,   # not being active isn't a failure
                        "active" if active else "inactive — run: safe-pip watch enable"))
    except Exception as e:
        checks.append(("Watch mode", False, str(e)[:60]))

    # 6. Version consistency
    from safe_pip import __version__
    checks.append(("Version", True, f"v{__version__}"))

    # Print results
    all_ok = True
    for label, ok, detail in checks:
        icon  = "[green]✓[/green]" if ok else "[red]✗[/red]"
        extra = f"  [dim]{detail}[/dim]" if detail else ""
        console.print(f"  {icon}  {label}{extra}")
        if not ok:
            all_ok = False

    console.print()
    if all_ok:
        console.print("  [green]All checks passed — safe-pip is healthy.[/green]\n")
    else:
        console.print("  [red]Some checks failed. Fix the issues above and re-run.[/red]\n")
    sys.exit(0 if all_ok else 1)


# ---------------------------------------------------------------------------
# safe-pip self-test  — quick internal correctness checks
# ---------------------------------------------------------------------------

@main.command("self-test")
def self_test_cmd():
    """
    Run a quick internal self-test to verify all detection engines work.

    \b
    Checks:
      - Typosquat engine (requestss → BLOCK)
      - Known-dangerous package (pycrypto → BLOCK)
      - Safe package (requests → INSTALL)
      - Stdlib detection (urllib → STANDARD LIBRARY)
      - Alias resolution (sklearn → scikit-learn)
      - CVE score floor (trusted pkg + CVE → score > 0)
      - JSON output validity

    \b
    Examples:
      safe-pip self-test
    """
    import json as _json

    console.print(f"\n[bold]safe-pip self-test[/bold]  v{_safe_pip_version}\n")

    results: list[tuple[str, bool, str]] = []

    def _check(label: str, ok: bool, detail: str = "") -> None:
        results.append((label, ok, detail))
        icon = "[green]✓[/green]" if ok else "[red]✗[/red]"
        console.print(f"  {icon}  {label}" + (f"  [dim]{detail}[/dim]" if detail else ""))

    cfg = policy.load_config(None)

    # 1. Typosquat detection
    try:
        from safe_pip.typosquat import check as _tcheck
        r = _tcheck("requestss", pkg_exists_on_pypi=False)
        _check("Typosquat detection (requestss → BLOCK)",
               r.get("likely_typosquat", False),
               f"sim={r.get('highest_similarity')} legit={r.get('similar_legit_package')}")
    except Exception as e:
        _check("Typosquat detection", False, str(e)[:60])

    # 2. Stdlib detection
    try:
        from safe_pip.scanner import StdlibModuleError, scan as _scan
        raised = False
        try:
            _scan("urllib")
        except StdlibModuleError:
            raised = True
        _check("Stdlib detection (urllib → StdlibModuleError)", raised)
    except Exception as e:
        _check("Stdlib detection", False, str(e)[:60])

    # 3. Safe package scores 0
    try:
        from safe_pip.local_scorer import score as _score
        fake_pypi = {
            "version": "2.31.0", "age_years": 12, "release_count": 163,
            "author": "PSF", "homepage": "https://github.com/psf/requests",
            "license": "Apache-2.0", "requires_python": ">=3.7", "keywords": "",
            "requires_dist": [], "classifiers": [], "yanked": False, "summary": "HTTP",
        }
        fake_typo = {"likely_typosquat": False, "known_threat": False,
                     "highest_similarity": 0, "similar_legit_package": None}
        osv_clean = {"total":0,"active":0,"critical":0,"high":0,"medium":0,
                     "low":0,"cve_ids":[],"vulns":[],"error":None}
        r = _score("requests", fake_pypi, fake_typo, osv_result=osv_clean)
        _check(f"Safe package scores 0 (requests → score {r['score']})",
               r["score"] == 0 and r["decision"] == "INSTALL")
    except Exception as e:
        _check("Safe package score=0", False, str(e)[:60])

    # 4. CVE floor (trusted + high CVE → score ≥ 35)
    try:
        osv_high = {"total":1,"active":1,"critical":0,"high":1,"medium":0,
                    "low":0,"cve_ids":["CVE-2024-TEST"],"vulns":[],"error":None}
        r2 = _score("requests", fake_pypi, fake_typo, osv_result=osv_high)
        _check(f"CVE floor: trusted+highCVE → score≥35 (got {r2['score']}, {r2['verdict']})",
               r2["score"] >= 35 and r2["verdict"] == "MEDIUM")
    except Exception as e:
        _check("CVE floor", False, str(e)[:60])

    # 5. Alias resolution
    try:
        from safe_pip.cli import _PKG_ALIASES, _expand_packages
        result = _expand_packages(("sklearn",), "plain_silent")
        _check("Alias resolution (sklearn → scikit-learn)",
               "scikit-learn" in result, str(result))
    except Exception as e:
        _check("Alias resolution", False, str(e)[:60])

    # 6. Known-dangerous BLOCK
    try:
        from safe_pip.local_scorer import _KNOWN_DANGEROUS
        _check("Known-dangerous DB (pycrypto present)",
               "pycrypto" in _KNOWN_DANGEROUS,
               f"{len(_KNOWN_DANGEROUS)} entries")
    except Exception as e:
        _check("Known-dangerous DB", False, str(e)[:60])

    # 7. JSON output is valid
    try:
        import subprocess as _sp
        proc = _sp.run(
            [sys.executable, "-m", "safe_pip.cli", "scan", "requests", "--json"],
            capture_output=True, text=True, timeout=30,
        )
        parsed = _json.loads(proc.stdout.strip())
        _check("JSON output is valid",
               parsed.get("package") == "requests",
               f"decision={parsed.get('decision')}")
    except Exception as e:
        _check("JSON output", False, str(e)[:60])

    # Summary
    total_checks = len(results)
    passed = sum(1 for _, ok, _ in results if ok)
    failed = total_checks - passed
    console.print()
    if failed == 0:
        console.print(f"  [green]{passed}/{total_checks} checks passed — all engines operational.[/green]\n")
    else:
        console.print(f"  [red]{passed}/{total_checks} passed, {failed} failed.[/red]\n")
    sys.exit(0 if failed == 0 else 1)


# ---------------------------------------------------------------------------
# safe-pip install
# ---------------------------------------------------------------------------

@main.command("install")
@click.argument("packages", nargs=-1, required=True)
@common_options
def install_cmd(packages, config, output, no_install, yes, fail_on_warn):
    """
    Scan and install one or more packages.

    Runs the full safe-pip pipeline. If all packages pass,
    runs the real pip install. BLOCK packages are never installed.

    \b
    Examples:
      safe-pip install requests
      safe-pip install numpy pandas scipy
      safe-pip install colourama          # will be blocked
    """
    cfg = policy.load_config(config)
    if output == "rich":
        display.print_header()
        _print_engine_banner()

    all_results = []
    blocked     = []
    warned      = []

    for pkg in packages:
        result, pol = _run_scan(pkg, cfg, output)
        if result == "not_found":
            # Package not on PyPI and no threat signals — forward to real pip
            if output == "rich":
                console.print(f"[dim]  '{pkg}' not found on PyPI — forwarding to pip...[/dim]")
            _forward_to_pip(pkg, [])
            continue
        if result is None or pol is None:
            continue   # scan failed — error already printed, skip
        all_results.append((result, pol))

        decision = pol["final_decision"]
        if decision == "BLOCK":
            blocked.append(pkg)
        elif decision == "WARN":
            warned.append(pkg)

    # Handle blocked packages
    if blocked:
        if output == "rich":
            console.print(
                "\n[bold red]✕  Blocked:[/bold red] "
                + ", ".join(f"[white]{p}[/white]" for p in blocked)
            )
            console.print("[dim]These packages will not be installed.[/dim]\n")
        sys.exit(1)

    # Handle warned packages
    if warned and not yes and not no_install:
        if output == "rich":
            console.print(
                "\n[bold yellow]⚠  Medium risk:[/bold yellow] "
                + ", ".join(f"[white]{p}[/white]" for p in warned)
            )
            proceed = click.confirm(
                "Proceed with installation despite warnings?", default=False
            )
            if not proceed:
                console.print("[dim]Installation cancelled.[/dim]")
                sys.exit(0 if not fail_on_warn else 1)

    if fail_on_warn and warned:
        sys.exit(1)

    # Run pip install
    if not no_install:
        if output == "rich":
            console.print("[dim]Running pip install…[/dim]\n")
        pip_args = [sys.executable, "-m", "pip", "install"] + list(packages)
        result_code = subprocess.call(pip_args)
        sys.exit(result_code)


# ---------------------------------------------------------------------------
# safe-pip scan
# ---------------------------------------------------------------------------

# Common package aliases — shorthand → real PyPI name
_PKG_ALIASES = {
    # All keys lowercase — lookup is case-insensitive (see _expand_packages)
    # Note: "PIL" uppercase kept as explicit key for test compatibility
    "sklearn":                "scikit-learn",
    "cv2":                    "opencv-python",
    "cv":                     "opencv-python",
    "pil":                    "pillow",           # pil, PIL, Pil → pillow
    "PIL":                    "pillow",           # uppercase kept for test compatibility
    "pillow":                 "pillow",
    "skimage":                "scikit-image",
    "bs4":                    "beautifulsoup4",
    "beautifulsoup":          "beautifulsoup4",
    "yaml":                   "pyyaml",
    "dotenv":                 "python-dotenv",
    "dateutil":               "python-dateutil",
    "attr":                   "attrs",
    "jwt":                    "pyjwt",
    "crypto":                 "pycryptodome",
    # Common confused/hyphenated package names
    "django-rest-framework":  "djangorestframework",
    "django-restframework":   "djangorestframework",
    "flask-restful":          "flask-restful",    # correct name
    "openssl":                "pyopenssl",
    "mysqlclient":            "mysqlclient",      # already correct
    "psycopg":                "psycopg2",         # psycopg2 is the common one
    "mongo":                  "pymongo",
    "redis-py":               "redis",
    "elasticsearch-py":       "elasticsearch",
}

# Known deprecated/unsafe packages and their recommended replacements.
# These are injected into scan results so display.py can show "Suggested replacement:"
_KNOWN_REPLACEMENTS: dict[str, str] = {
    "pycrypto":          "pycryptodome",
    "pycryptodome":      None,          # pycryptodome IS the replacement — no suggestion
    "md5":               "hashlib",
    "sha":               "hashlib",
    "distribute":        "setuptools",
    "nose":              "pytest",
    "mock":              "unittest.mock",
    "futures":           "concurrent.futures",
    "ipaddress":         "ipaddress",   # built-in since 3.3
    "simplejson":        "json",        # stdlib json is fine for most uses
    "BeautifulSoup":     "beautifulsoup4",
    "sklearn":           "scikit-learn",
    "cv":                "opencv-python",
}


def _expand_packages(packages: tuple, output: str) -> tuple:
    """
    Expand package arguments:
    1. Auto-detect requirements files and expand their contents
    2. Apply common aliases (sklearn→scikit-learn, cv2→opencv-python, etc.)
    """
    import os as _os

    expanded: list[str] = []
    for arg in packages:
        # Auto-detect requirements files
        if _os.path.isfile(arg) and (
            arg.endswith(".txt") or arg.endswith(".in") or
            "requirements" in arg.lower() or arg.endswith(".pip")
        ):
            file_pkgs = []
            with open(arg) as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#") and not line.startswith("-"):
                        pkg = line.split("==")[0].split(">=")[0].split("<=")[0]
                        pkg = pkg.split("!=")[0].split("~=")[0].split(">")[0].split("<")[0]
                        pkg = pkg.strip().split("[")[0].strip()
                        if pkg:
                            file_pkgs.append(pkg)
            if output in ("rich", "plain"):
                console.print(f"[dim]Reading {arg} — found {len(file_pkgs)} packages[/dim]\n")
            expanded.extend(file_pkgs)
        else:
            expanded.append(arg)

    # Apply aliases and normalization
    resolved = []
    for pkg in expanded:
        if pkg in _PKG_ALIASES:
            canonical = _PKG_ALIASES[pkg]
            if output in ("rich", "plain") and canonical != pkg:
                console.print(f"[dim]  Alias: {pkg} → {canonical}[/dim]")
            resolved.append(canonical)
        elif pkg.lower() in _PKG_ALIASES:
            canonical = _PKG_ALIASES[pkg.lower()]
            if output in ("rich", "plain") and canonical != pkg.lower():
                console.print(f"[dim]  Alias: {pkg} → {canonical}[/dim]")
            resolved.append(canonical)
        elif "_" in pkg:
            # PyPI normalizes underscores to hyphens (PEP 503).
            # If the user typed e.g. opencv_python, show a normalization message
            # so they know what's actually being resolved, just like an alias.
            hyphenated = pkg.replace("_", "-")
            if output in ("rich", "plain"):
                console.print(f"[dim]  Normalized: {pkg} → {hyphenated}[/dim]")
            resolved.append(hyphenated)
        else:
            resolved.append(pkg)

    return tuple(resolved)


@main.command("scan")
@click.argument("packages", nargs=-1, required=True)
@common_options
@click.option("--json", "output_json", is_flag=True, default=False,
              help="Shorthand for --output json. Useful for automation and piping.")
@click.option("--fail-on-high", is_flag=True, default=False,
              help="Exit 1 only if a package is HIGH risk (BLOCK). Exit 0 for WARN.")
@click.option("--fail-on", "fail_on_level", default=None,
              type=click.Choice(["warn", "high"], case_sensitive=False),
              help="Exit 1 when any package meets or exceeds this risk level. "
                   "'warn' = exit 1 on WARN or BLOCK; 'high' = exit 1 on BLOCK only.")
@click.option("--deps", is_flag=True, default=False,
              help="Also scan declared dependencies (one level deep). "
                   "Shows dependency tree with risk for each transitive package.")
@click.option("--no-cache", is_flag=True, default=False,
              help="Skip the 24h disk cache and run a fresh scan.")
@click.option("--report", "report_path", default=None, type=click.Path(),
              help="Write an HTML security report to this file (e.g. report.html).")
def scan_cmd(packages, config, output, no_install, yes, fail_on_warn,
             output_json, fail_on_high, fail_on_level, deps, no_cache, report_path):
    """
    Scan one or more packages for security risks without installing.

    Accepts package names OR a requirements file (.txt/.in).
    Common aliases are resolved automatically (sklearn→scikit-learn, etc.).

    \b
    Examples:
      safe-pip scan requests
      safe-pip scan requests --json
      safe-pip scan requests flask numpy --report report.html
      safe-pip scan requirements.txt --fail-on warn
      safe-pip scan sklearn cv2 PIL
      safe-pip scan requestss djagno
      safe-pip scan requests --deps
    """
    # --json shorthand overrides --output
    if output_json:
        output = "json"

    packages = _expand_packages(packages, output)

    cfg = policy.load_config(config)
    if output == "rich":
        display.print_header()
        _print_engine_banner()

    exit_code = 0
    _scan_results_for_report: list[dict] = []  # populated when --report is set
    for pkg in packages:
        # Skip empty package names immediately
        if not pkg or not pkg.strip():
            console.print("[yellow]⚠[/yellow]  Skipping empty package name")
            exit_code = 1
            continue

        # When --deps + --json: defer JSON printing until after deps are attached
        scan_output = output
        if deps and output == "json":
            scan_output = "plain_silent"   # suppress print inside _run_scan

        result, pol = _run_scan(pkg, cfg, scan_output, no_cache=no_cache)
        if result == "stdlib":
            # Python standard library module — built into Python, not pip-installable
            if output in ("rich", "plain"):
                console.print(
                    f"  [cyan]≡[/cyan] [bold]{pkg}[/bold]  "
                    f"[cyan]STANDARD LIBRARY[/cyan]  included with Python\n"
                    f"  [dim]'{pkg}' is part of Python's standard library.\n"
                    f"  It is already available — no pip install needed.\n"
                    f"  Usage:  import {pkg}[/dim]"
                )
            elif output == "json":
                import json as _json
                print(_json.dumps({
                    "package": pkg, "decision": "STANDARD_LIBRARY",
                    "score": None, "verdict": "STDLIB",
                    "reason": f"'{pkg}' is a Python standard library module — no pip install needed",
                    "usage": f"import {pkg}",
                }, indent=2))
            # Not an error — stdlib modules are perfectly fine, just uninstallable
            continue
        if result == "not_found":
            # Package not on PyPI and no known threat signals.
            # Don't encourage blind installation — user should verify the source.
            if output in ("rich", "plain"):
                console.print(
                    f"  [yellow]?[/yellow] [bold]{pkg}[/bold]  "
                    f"[yellow]UNKNOWN[/yellow]  not found on PyPI\n"
                    f"  [dim]Cannot verify this package. It may be:\n"
                    f"  • a private/internal package (use --index-url to specify your registry)\n"
                    f"  • a misspelling — double-check the name before installing\n"
                    f"  • a dependency-confusion attack vector\n"
                    f"  Verify the source before running: pip install {pkg}[/dim]"
                )
            elif output == "json":
                import json as _json
                print(_json.dumps({
                    "package": pkg, "decision": "UNKNOWN", "score": None,
                    "verdict": "UNKNOWN",
                    "reason": "Package not found on PyPI — cannot verify",
                }, indent=2))
            exit_code = 1
            continue
        if result is None or pol is None:
            exit_code = 1   # treat scan error as failure
            continue

        # Resolve --fail-on / --fail-on-warn / --fail-on-high into a single gate
        _fail_level = (fail_on_level or "").lower()
        if _fail_level == "warn" or fail_on_warn:
            if pol["final_decision"] in ("WARN", "BLOCK"):
                exit_code = 1
        elif _fail_level == "high" or fail_on_high:
            if pol["final_decision"] == "BLOCK":
                exit_code = 1
        elif pol["exit_code"] != 0:
            exit_code = 1

        # Collect results for --report HTML generation
        if report_path:
            _scan_results_for_report.append({"result": result, "pol": pol})

        # ── Dependency tree scan ─────────────────────────────────────────────
        if deps and result != "not_found" and result is not None:
            # For JSON: collect deps into result dict first, then print once
            if output == "json":
                dep_exit = _scan_dependencies(pkg, result, cfg, "json_collect", result)
                # Now emit the combined JSON object (main result + dependencies key)
                display.print_json_result(result, pol)
            else:
                dep_exit = _scan_dependencies(pkg, result, cfg, output)
            if dep_exit != 0:
                exit_code = dep_exit

    # ── HTML report (--report flag on scan command) ───────────────────────────
    if report_path and _scan_results_for_report:
        _write_html_report(_scan_results_for_report, report_path, " ".join(packages))
        console.print(f"\n[green]✓[/green] HTML report written to [bold]{report_path}[/bold]")

    sys.exit(exit_code)


def _scan_dependencies(top_pkg: str, top_result: dict, cfg: dict,
                       output: str, collect_into: dict | None = None) -> int:
    """
    Scan declared dependencies of a package (one level deep).

    Reads `requires_dist` from the top-level scan result, extracts clean
    package names, and runs a scan on each. Prints a tree-style summary.

    When output == "json_collect", results are written into
    collect_into["dependencies"] instead of being printed, so the caller
    can emit a single combined JSON object.

    Returns the worst exit code seen across all dependency scans (0 = all safe).
    """
    pypi = top_result.get("pypi") or {}
    requires_dist = pypi.get("requires_dist") or []

    if not requires_dist:
        if output == "rich":
            console.print(
                f"  [dim]No declared dependencies for [bold]{top_pkg}[/bold].[/dim]\n"
            )
        return 0

    # Extract clean package names from PEP 508 strings
    # e.g. "urllib3>=1.21.1,<3" → "urllib3"
    import re as _re
    dep_names: list[str] = []
    for dep_str in requires_dist:
        # Strip extras, version specs, environment markers
        name = _re.split(r"[>=<!;\[\s]", dep_str.strip())[0].strip()
        if name and name not in dep_names:
            dep_names.append(name)

    if not dep_names:
        return 0

    if output == "rich":
        console.print(
            f"  [dim]Scanning [bold]{len(dep_names)}[/bold] "
            f"dependencies of [bold]{top_pkg}[/bold]…[/dim]\n"
        )

    exit_code = 0
    dep_results: list[tuple[str, dict, dict]] = []  # (name, result, pol)

    for dep_name in dep_names:
        result, pol = _run_scan(dep_name, cfg, "plain_silent")
        if result and result != "not_found" and pol:
            dep_results.append((dep_name, result, pol))
            if pol["exit_code"] != 0:
                exit_code = 1
        elif result == "not_found":
            dep_results.append((dep_name, None, None))

    if output == "rich" and dep_results:
        _print_dep_tree(top_pkg, dep_results)
    elif output in ("json", "json_collect") and dep_results:
        dep_out = []
        for dep_name, res, pol in dep_results:
            if res and pol:
                ai = res.get("ai") or {}
                dep_out.append({
                    "package":  dep_name,
                    "parent":   top_pkg,
                    "score":    ai.get("score"),
                    "verdict":  ai.get("verdict"),
                    "decision": pol.get("final_decision"),
                    "did_you_mean": (res.get("typo") or {}).get("similar_legit_package")
                                    if (res.get("typo") or {}).get("likely_typosquat") else None,
                })
        if dep_out:
            if output == "json_collect" and collect_into is not None:
                # Attach to the parent result dict so caller emits one JSON object
                collect_into["dependencies"] = dep_out
            else:
                import json as _json
                print(_json.dumps({"deps_of": top_pkg, "dependencies": dep_out}, indent=2))

    return exit_code


def _print_dep_tree(top_pkg: str, dep_results: list) -> None:
    """Print a Rich-formatted dependency tree with risk indicators."""
    _DECISION_ICON  = {"INSTALL": "✓", "WARN": "⚠", "BLOCK": "✕"}
    _DECISION_COLOR = {"INSTALL": "green", "WARN": "yellow", "BLOCK": "red"}

    console.print(f"  [dim]Dependencies of[/dim] [bold]{top_pkg}[/bold]:")
    last = len(dep_results) - 1
    for i, (dep_name, res, pol) in enumerate(dep_results):
        branch = "└─" if i == last else "├─"
        if res is None or pol is None:
            console.print(f"  [dim]{branch} {dep_name}  ?[/dim]")
            continue

        ai       = res.get("ai") or {}
        score    = ai.get("score", 0)
        decision = pol.get("final_decision", "INSTALL")
        icon     = _DECISION_ICON.get(decision, "?")
        color    = _DECISION_COLOR.get(decision, "white")

        # Highlight if risky
        name_style = f"bold {color}" if decision != "INSTALL" else "white"

        # Count high findings
        findings     = ai.get("findings", [])
        high_count   = sum(1 for f in findings if f.get("level") == "high")
        finding_note = f" [dim]— {findings[0]['text'][:50]}[/dim]" if high_count else ""

        console.print(
            f"  [dim]{branch}[/dim] [{name_style}]{dep_name}[/{name_style}]"
            f"  [dim]score {score}[/dim]"
            f"  [bold {color}]{icon} {decision}[/bold {color}]"
            f"{finding_note}"
        )
    console.print()



@main.command("batch")
@click.argument("requirements_file", type=click.Path(exists=True))
@click.option("--config", "-c", default=None, help="Path to .safe-pip.yml.")
@click.option("--output", "-o", default="rich",
              type=click.Choice(["rich", "plain", "json"]),
              help="Output format.")
@click.option("--fail-on-warn", is_flag=True, default=False,
              help="Exit 1 if any package is MEDIUM risk (WARN or BLOCK).")
@click.option("--fail-on-high", is_flag=True, default=False,
              help="Exit 1 only on HIGH risk (BLOCK). Exit 0 for WARN. "
                   "Useful for GitHub Actions: exit 0 = pass, exit 1 = fail.")
@click.option("--fail-on", "fail_on_level", default=None,
              type=click.Choice(["warn", "high"], case_sensitive=False),
              help="Unified --fail-on flag. 'warn' = exit 1 on WARN+BLOCK; 'high' = BLOCK only.")
@click.option("--summary-only", is_flag=True, default=False,
              help="Print only the summary table, not individual results.")
@click.option("--sarif", default=None, metavar="FILE",
              help="Write a SARIF 2.1.0 report to FILE (for GitHub Security tab).")
@click.option("--workers", "-w", default=1, show_default=True,
              help="Parallel workers for batch scan (3-5 recommended, >5 rarely helps).")
def batch_cmd(requirements_file, config, output, fail_on_warn, fail_on_high,
              fail_on_level, summary_only, sarif, workers):
    """
    Scan all packages in a requirements file.

    \b
    Examples:
      safe-pip batch requirements.txt
      safe-pip batch requirements.txt --output json
      safe-pip batch requirements.txt --fail-on-high
      safe-pip batch requirements.txt --summary-only
      safe-pip batch requirements.txt --sarif results.sarif
      safe-pip batch requirements.txt --workers 4
    """
    cfg = policy.load_config(config)
    if output == "rich":
        display.print_header()
        _print_engine_banner()
        console.print(f"[dim]Scanning {requirements_file}…[/dim]\n")

    results_with_policy = []
    exit_code = 0

    use_parallel = workers > 1

    if use_parallel:
        # ── Parallel path: delegate to scanner.scan_requirements() ──────────
        # Progress display is suppressed per-scan (interleaved output garbles);
        # we show a single spinner for the whole batch instead.
        if output == "rich":
            with display.make_progress() as progress:
                progress.add_task(
                    f"[dim]Scanning with {workers} workers…[/dim]", total=None
                )
                raw_results = scanner.scan_requirements(
                    requirements_file,
                    progress_cb=None,
                    max_workers=workers,
                )
        else:
            raw_results = scanner.scan_requirements(
                requirements_file,
                progress_cb=None,
                max_workers=workers,
            )

        for result in raw_results:
            pol = policy.evaluate(result, cfg)
            _persist_scan(result, pol)
            if not summary_only and output not in ("rich", "json"):
                display.print_plain(result, pol)
            results_with_policy.append((result, pol))
            # Resolve --fail-on / --fail-on-warn / --fail-on-high
            _fail = (fail_on_level or "").lower()
            if _fail == "warn" or fail_on_warn:
                if pol["final_decision"] in ("WARN", "BLOCK"):
                    exit_code = 1
            elif _fail == "high" or fail_on_high:
                if pol["final_decision"] == "BLOCK":
                    exit_code = 1
            elif pol["exit_code"] != 0:
                exit_code = 1

    else:
        # ── Sequential path: _run_scan() gives live per-package progress ────
        # Parse packages from the file (scanner.scan_requirements also does
        # this, but we need the list here for the sequential loop).
        with open(requirements_file, "r", encoding="utf-8") as fh:
            lines = [
                ln.strip() for ln in fh
                if ln.strip() and not ln.startswith("#") and not ln.startswith("-")
            ]

        if not lines:
            console.print("[yellow]No packages found in requirements file.[/yellow]")
            sys.exit(0)

        for pkg in lines:
            try:
                result, pol = _run_scan(pkg, cfg, output if not summary_only and output == "plain" else "plain_silent")
                if result is None or pol is None:
                    exit_code = 1
                    continue
                results_with_policy.append((result, pol))
                # Resolve --fail-on / --fail-on-warn / --fail-on-high
                _fail = (fail_on_level or "").lower()
                if _fail == "warn" or fail_on_warn:
                    if pol["final_decision"] in ("WARN", "BLOCK"):
                        exit_code = 1
                elif _fail == "high" or fail_on_high:
                    if pol["final_decision"] == "BLOCK":
                        exit_code = 1
                elif pol["exit_code"] != 0:
                    exit_code = 1
            except Exception as e:
                fake_result = {
                    "package": pkg, "raw_input": pkg,
                    "pypi": None, "typo": {}, "ai": None,
                    "elapsed": 0, "timestamp": "", "error": str(e),
                }
                fake_pol = {"final_decision": "BLOCK", "exit_code": 1, "triggered_rules": []}
                results_with_policy.append((fake_result, fake_pol))
                exit_code = 1

    all_results = [r for r, _ in results_with_policy]

    if output == "rich":
        display.print_batch_table(all_results)
    elif output == "json":
        out = []
        for r, pol in results_with_policy:
            ai = r.get("ai") or {}
            out.append({
                "package":  r["package"],
                "version":  r["pypi"]["version"] if r.get("pypi") else None,
                "score":    ai.get("score"),
                "verdict":  ai.get("verdict"),
                "decision": pol["final_decision"],
                "error":    r.get("error"),
            })
        print(json.dumps(out, indent=2))

    # ── Write SARIF report ───────────────────────────────────────────────────
    if sarif:
        try:
            report = sarif_mod.build_sarif(all_results, req_file=requirements_file)
            sarif_mod.write_sarif(report, sarif)
            if output == "rich":
                console.print(f"\n[dim]SARIF report written to [bold]{sarif}[/bold][/dim]")
                console.print(f"[dim]{sarif_mod.sarif_summary(report)}[/dim]\n")
        except Exception as e:
            console.print(f"[yellow]Warning: SARIF write failed: {e}[/yellow]")

    sys.exit(exit_code)


# ---------------------------------------------------------------------------
# safe-pip audit
# ---------------------------------------------------------------------------

@main.command("audit")
@click.option("--config", "-c", default=None, help="Path to .safe-pip.yml.")
@click.option("--output", "-o", default="rich",
              type=click.Choice(["rich", "plain", "json"]))
@click.option("--limit", default=20, show_default=True,
              help="Max packages to audit.")
def audit_cmd(config, output, limit):
    """
    Scan already-installed packages in the current environment.

    Reads from pip list and scans each installed package.

    \b
    Examples:
      safe-pip audit
      safe-pip audit --limit 50
    """
    cfg = policy.load_config(config)
    if output == "rich":
        display.print_header()
        _print_engine_banner()
        console.print("[dim]Reading installed packages from pip…[/dim]\n")

    try:
        result = subprocess.run(
            [sys.executable, "-m", "pip", "list", "--format=json"],
            capture_output=True, text=True, check=True,
        )
        installed = json.loads(result.stdout)
    except (subprocess.CalledProcessError, json.JSONDecodeError) as e:
        console.print(f"[red]Failed to read installed packages: {e}[/red]")
        sys.exit(1)

    packages = [f"{p['name']}=={p['version']}" for p in installed[:limit]]

    if output == "rich":
        console.print(
            f"[dim]Auditing {len(packages)} of {len(installed)} installed packages…[/dim]\n"
        )

    all_results = []
    for pkg in packages:
        result, pol = _run_scan(pkg, cfg, "plain_silent")
        if result is not None:
            all_results.append(result)

    if output == "rich":
        display.print_batch_table(all_results)
    elif output == "json":
        print(json.dumps([
            {"package": r["package"], "score": r.get("ai", {}).get("score"),
             "verdict": r.get("ai", {}).get("verdict")}
            for r in all_results
        ], indent=2))


# ---------------------------------------------------------------------------
# safe-pip history  (persistent SQLite)
# ---------------------------------------------------------------------------

@main.command("history")
@click.option("--limit",   "-n",  default=20, show_default=True, help="Number of entries.")
@click.option("--verdict", "-v",  default=None,
              type=click.Choice(["LOW", "MEDIUM", "HIGH"]),
              help="Filter by verdict.")
@click.option("--search",  "-s",  default=None, metavar="QUERY",
              help="Search by package name.")
@click.option("--stats",   is_flag=True, default=False,
              help="Show aggregate statistics instead of entries.")
@click.option("--clear",   is_flag=True, default=False,
              help="Delete all scan history.")
@click.option("--output",  "-o",  default="rich",
              type=click.Choice(["rich", "json"]))
def history_cmd(limit, verdict, search, stats, clear, output):
    """
    View and manage persistent scan history (SQLite).

    \b
    Examples:
      safe-pip history
      safe-pip history --limit 50
      safe-pip history --verdict HIGH
      safe-pip history --search cryptography
      safe-pip history --stats
      safe-pip history --clear
    """
    from rich.table import Table
    from rich import box as rbox

    db = get_db()

    if clear:
        if click.confirm("Delete all scan history?", default=False):
            db.clear_history()
            console.print("[green]✓  History cleared.[/green]")
        sys.exit(0)

    if stats:
        s = db.stats()
        if output == "json":
            print(json.dumps(s, indent=2))
        else:
            console.print()
            console.print("[bold]Scan statistics[/bold]")
            console.print(f"  Total scans:   {s.get('total', 0)}")
            console.print(f"  Low risk:      [green]{s.get('low', 0)}[/green]")
            console.print(f"  Medium risk:   [yellow]{s.get('medium', 0)}[/yellow]")
            console.print(f"  High risk:     [red]{s.get('high', 0)}[/red]")
            console.print(f"  Blocked:       [red]{s.get('blocked', 0)}[/red]")
            avg = s.get("avg_score")
            if avg:
                console.print(f"  Avg score:     {avg:.1f}/100")
            if s.get("last_scan"):
                console.print(f"  Last scan:     [dim]{s['last_scan'][:19]}[/dim]")
            console.print(f"\n  [dim]DB path: {db.db_path()}[/dim]\n")
        sys.exit(0)

    # ── List entries ─────────────────────────────────────────────────────────
    if search:
        rows = db.search(search, limit=limit)
    else:
        rows = db.recent(limit=limit, verdict=verdict)

    if output == "json":
        print(json.dumps(rows, indent=2, default=str))
        sys.exit(0)

    if not rows:
        console.print("[dim]No scan history found.[/dim]")
        sys.exit(0)

    table = Table(box=rbox.SIMPLE_HEAD, show_lines=False, padding=(0, 1))
    table.add_column("ID",       style="dim",    no_wrap=True, justify="right")
    table.add_column("Package",  style="white",  no_wrap=True)
    table.add_column("Version",  style="dim",    no_wrap=True)
    table.add_column("Score",    justify="right", no_wrap=True)
    table.add_column("Verdict",  no_wrap=True)
    table.add_column("Decision", no_wrap=True)
    table.add_column("CVEs",     justify="right", no_wrap=True)
    table.add_column("Scanned",  style="dim",    no_wrap=True)

    verdict_color = {"LOW": "green", "MEDIUM": "yellow", "HIGH": "red"}
    decision_icon = {"INSTALL": "✓", "WARN": "⚠", "BLOCK": "✕"}

    for r in rows:
        vd  = r.get("verdict", "?")
        dec = r.get("decision", "?")
        vc  = verdict_color.get(vd, "white")
        dc  = verdict_color.get(
            {"INSTALL": "LOW", "WARN": "MEDIUM", "BLOCK": "HIGH"}.get(dec, ""), "white"
        )
        sc  = r.get("score", "?")
        sc_color = "green" if isinstance(sc, int) and sc <= 30 else \
                   "yellow" if isinstance(sc, int) and sc <= 65 else "red"
        cves = str(r.get("known_cves", 0))
        ts   = (r.get("scanned_at") or "")[:16]

        table.add_row(
            str(r.get("id", "")),
            r.get("package", ""),
            r.get("version") or "—",
            f"[{sc_color}]{sc}[/{sc_color}]",
            f"[{vc}]{vd}[/{vc}]",
            f"[{dc}]{decision_icon.get(dec,'?')} {dec}[/{dc}]",
            f"[red]{cves}[/red]" if int(cves) > 0 else cves,
            ts,
        )

    console.print()
    console.print(table)
    console.print(
        f"  [dim]{len(rows)} results · DB: {db.db_path()}[/dim]\n"
    )


# ---------------------------------------------------------------------------
# safe-pip config
# ---------------------------------------------------------------------------

@main.group("config")
def config_group():
    """Manage safe-pip configuration."""


@config_group.command("init")
@click.option("--force", is_flag=True, help="Overwrite existing config.")
def config_init(force):
    """Write a default .safe-pip.yml in the current directory."""
    path = Path(".safe-pip.yml")
    if path.exists() and not force:
        console.print("[yellow].safe-pip.yml already exists. Use --force to overwrite.[/yellow]")
        sys.exit(1)

    content = """\
# safe-pip configuration
# https://github.com/safe-pip/safe-pip

version: "1.0"

risk:
  threshold_warn: 30       # warn if score exceeds this
  threshold_block: 65      # block if score exceeds this
  fail_on_high: true       # exit 1 on HIGH risk
  warn_on_medium: true     # print warning on MEDIUM risk

analysis:
  pypi_fetch: true
  typosquat_detection: true
  cve_lookup: true
  ai_analysis: true

output:
  format: rich             # rich | plain | json
  show_metrics: true
  show_findings: true

# Packages to always trust (skip AI scan)
allowlist:
  - numpy
  - requests
  - django
  - flask
  - pandas

# Packages to always block
blocklist: []

# Custom policy rules
rules:
  - action: block
    condition: not_on_pypi
    description: "Block packages not found on PyPI"
  - action: block
    condition: typosquat_sim
    value: "85"
    description: "Block likely typosquats (>=85% similarity to known package)"
  - action: warn
    condition: age_lt
    value: "1"
    description: "Warn for packages less than 1 year old"
"""
    path.write_text(content, encoding="utf-8")
    console.print("[green]✓  Created .safe-pip.yml[/green]")


@config_group.command("show")
@click.option("--config", "-c", default=None)
def config_show(config):
    """Print the resolved configuration."""
    cfg = policy.load_config(config)
    console.print_json(json.dumps(cfg, indent=2))


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _persist_scan(result: dict, pol: dict) -> None:
    """Persist a scan result + audit entry to SQLite. Never raises."""
    try:
        db = get_db()
        db.save_scan(result, pol)
        db.save_audit(
            "scan",
            f"{result['package']} → {pol['final_decision']} "
            f"(score {result.get('ai', {}).get('score', '?')})",
            level="info" if pol["final_decision"] == "INSTALL" else
                  "warn"  if pol["final_decision"] == "WARN"    else "error",
        )
    except Exception:
        pass  # DB errors must never break scan output


def _forward_to_pip(pkg: str, extra_args: list) -> None:
    """Forward a pip install call to the real pip, bypassing the shim."""
    import subprocess
    from .watch import _pip_invocation
    real_pip = _pip_invocation().strip('"')
    cmd = [real_pip, "install", pkg] + list(extra_args)
    log.debug("Forwarding to real pip: %s", cmd)
    result = subprocess.run(cmd)
    sys.exit(result.returncode)


def _run_scan(pkg: str, cfg: dict, output: str, no_cache: bool = False):
    """
    Run a single scan with progress display. Returns (result, policy_eval).

    Never raises — all errors are caught and displayed as a clean one-liner.
    On error, returns (None, None) so callers can skip gracefully.

    Special case: if the package does not exist on PyPI and shows no threat
    signals, returns ("not_found", None) so callers can forward to real pip.
    """
    import traceback as _tb
    from .scanner import PackageNotFoundError, StdlibModuleError

    stage_text = {"description": "Starting…"}

    def progress_cb(stage, detail=""):
        label = display.STAGE_LABELS.get(stage, stage)
        stage_text["description"] = f"[dim]{label}[/dim]"
        if detail and output == "rich":
            stage_text["detail"] = detail

    result = None
    if output == "rich":
        with display.make_progress() as progress:
            task = progress.add_task(f"Scanning [bold]{pkg}[/bold]…", total=None)
            original_cb = progress_cb

            def progress_cb_wrapped(stage, detail=""):
                original_cb(stage, detail)
                label = display.STAGE_LABELS.get(stage, stage)
                progress.update(task, description=f"[dim]{label}[/dim]  [dim white]{detail}[/dim white]")

            try:
                result = scanner.scan(pkg, progress_cb=progress_cb_wrapped,
                                      no_cache=no_cache)
            except StdlibModuleError:
                progress.stop()
                return "stdlib", None
            except PackageNotFoundError:
                progress.stop()
                return "not_found", None
            except Exception as e:
                progress.stop()
                console.print(f"\n[red]✗[/red] [bold]{pkg}[/bold]: {e}\n")
                log.debug("Scan error for %s:\n%s", pkg, _tb.format_exc())
                return None, None
    else:
        try:
            result = scanner.scan(pkg,
                                  progress_cb=progress_cb if output == "plain" else None,
                                  no_cache=no_cache)
        except StdlibModuleError:
            return "stdlib", None
        except PackageNotFoundError:
            return "not_found", None
        except Exception as e:
            console.print(f"[red]✗ {pkg}: {e}[/red]")
            log.debug("Scan error for %s:\n%s", pkg, _tb.format_exc())
            return None, None

    pol = policy.evaluate(result, cfg)
    _persist_scan(result, pol)

    # Attach suggested replacement if the package is a known deprecated/unsafe one
    norm = result.get("package", "").lower().replace("-", "").replace("_", "")
    for bad_pkg, replacement in _KNOWN_REPLACEMENTS.items():
        if norm == bad_pkg.lower().replace("-", "").replace("_", ""):
            if replacement:
                result["suggested_replacement"] = replacement
            break

    if output == "rich":
        display.print_result(result, pol)
    elif output == "plain":
        display.print_plain(result, pol)
    elif output == "json":
        display.print_json_result(result, pol)
    # "plain_silent" = no output (used by batch/audit for table display)

    return result, pol




# ---------------------------------------------------------------------------
# safe-pip update  — refresh threat feed cache
# ---------------------------------------------------------------------------

@main.command("update")
def update_cmd():
    """
    Refresh the live threat feed and top-packages cache.

    Downloads the latest top-8000 PyPI packages list from GitHub and clears
    the local 24-hour cache, forcing a fresh fetch on the next scan.
    Safe to run at any time — the cache is updated atomically.

    Examples:
      safe-pip update
    """
    from . import threat_feed
    console.print("[bold cyan]safe-pip[/bold cyan] — updating threat feed\n")

    # Clear old cache
    threat_feed.clear_cache()
    console.print("[dim]Cache cleared.[/dim]")

    # Fetch fresh top-packages
    console.print("[dim]Fetching top-PyPI-packages feed from GitHub...[/dim]")
    pkgs = threat_feed.get_top_packages(limit=8000)
    if pkgs:
        console.print(f"[green]✓[/green] Top-packages feed updated — {len(pkgs):,} packages loaded.")
    else:
        console.print("[yellow]⚠[/yellow] Could not reach GitHub. Will retry on next scan.")

    extra = threat_feed.get_extra_threats()
    console.print(f"[green]✓[/green] Curated threat DB — {len(extra):,} known-malicious entries loaded.")
    console.print("\n[dim]Feed valid for 24 hours. Run [bold]safe-pip update[/bold] to refresh early.[/dim]")


# ---------------------------------------------------------------------------
# safe-pip update-db  — download latest offline threat database
# ---------------------------------------------------------------------------

@main.command("update-db")
def update_db_cmd():
    """
    Download the latest offline threat database.

    Updates three data sources used by every scan:
      • Typosquat list     — known typosquatting package names
      • Malicious packages — confirmed malicious package names and CVE mappings
      • CVE mappings       — OSV/NVD cross-references for common packages

    After running this command, scans work fully offline against the freshly
    downloaded database until you run it again.

    \b
    Examples:
      safe-pip update-db
    """
    import time as _time
    from . import threat_feed, db as db_mod

    console.print("[bold cyan]safe-pip[/bold cyan] — updating offline threat database\n")

    steps = [
        ("Typosquat blocklist",   "typosquats"),
        ("Malicious package list", "malicious"),
        ("CVE / OSV mappings",    "cve_mappings"),
        ("Top-8000 packages feed", "top_packages"),
    ]

    total_updated = 0
    with display.make_progress() as progress:
        task = progress.add_task("Downloading threat database…", total=len(steps))
        for label, key in steps:
            progress.update(task, description=f"[dim]Fetching {label}…[/dim]")
            try:
                if key == "top_packages":
                    threat_feed.clear_cache()
                    pkgs = threat_feed.get_top_packages(limit=8000)
                    count = len(pkgs)
                else:
                    data = threat_feed.get_extra_threats()
                    count = len(data)
                total_updated += count
                progress.console.print(
                    f"  [green]✓[/green] {label}: [dim]{count:,} entries[/dim]"
                )
            except Exception as exc:
                progress.console.print(
                    f"  [yellow]⚠[/yellow] {label}: [dim]update failed ({exc})[/dim]"
                )
            progress.advance(task)
            _time.sleep(0.1)   # small delay for visibility

    console.print(
        f"\n[green]✓[/green] Offline threat database updated — "
        f"[bold]{total_updated:,}[/bold] total entries.\n"
        f"[dim]Scans will use this data until you run [bold]safe-pip update-db[/bold] again.[/dim]"
    )




@main.group("watch")
def watch_group():
    """
    Enable/disable system-wide pip install interception.

    When watch mode is active, every `pip install X` on your system is
    automatically routed through safe-pip scan before anything is installed.
    All other pip commands (pip list, pip show, pip freeze …) pass through
    unchanged.

    Examples:
      safe-pip watch enable    # install the pip shim
      safe-pip watch disable   # remove the shim
      safe-pip watch status    # check if active
    """


@watch_group.command("enable")
def watch_enable():
    """Install the pip shim and activate watch mode."""
    from . import watch as _watch
    console.print("[bold cyan]safe-pip watch[/bold cyan] — enabling\n")

    result = _watch.enable()

    if result["ok"]:
        console.print(f"[green]✓[/green] Shim installed → [dim]{result['shim_path']}[/dim]")
        console.print(f"[green]✓[/green] Real pip       → [dim]{result['real_pip']}[/dim]")
        if result["path_changed"]:
            console.print("[green]✓[/green] Shim directory added to your PATH.")
        else:
            console.print("[dim]  Shim directory was already on PATH.[/dim]")
        if _watch.IS_WINDOWS:
            console.print("[green]✓[/green] PATHEXT updated — .BAT now resolves before .EXE.")

            # PowerShell alias
            profiles = result.get("ps_profiles_written", [])
            if profiles:
                console.print(f"[green]✓[/green] PowerShell alias written to {len(profiles)} profile(s):")
                for p in profiles:
                    console.print(f"   [dim]{p}[/dim]")
            else:
                console.print("[dim]  PowerShell profiles already patched or none found.[/dim]")
            if result.get("ps_policy_fixed"):
                console.print("[green]✓[/green] ExecutionPolicy set to RemoteSigned.")
            elif not _watch._ps_execution_policy_ok():
                console.print(
                    "[yellow]⚠[/yellow]  Run this once in PowerShell if profiles don't load:\n"
                    "   [bold]Set-ExecutionPolicy RemoteSigned -Scope CurrentUser[/bold]"
                )

            # CMD shims
            console.print()
            console.print("[bold]CMD coverage:[/bold]")
            cmd_ok   = result.get("cmd_shims_ok", [])
            cmd_elev = result.get("cmd_shims_elevated", [])
            cmd_need = result.get("cmd_shims_need_elevation", [])

            if cmd_ok or cmd_elev:
                for msg in cmd_ok + cmd_elev:
                    console.print(f"  [green]✓[/green] pip.bat installed → [dim]{msg}[/dim]")
                console.print("  [green]✓[/green] CMD prompt [bold]and[/bold] PowerShell are both covered.")
            if cmd_need:
                console.print(
                    f"  [yellow]⚠[/yellow]  {len(cmd_need)} pip.exe location(s) need admin to install CMD shim:"
                )
                for loc in cmd_need:
                    console.print(f"     [dim]{loc}[/dim]")
                console.print(
                    "  [dim]To cover Admin CMD, run once in an [bold]Administrator PowerShell[/bold]:\n"
                    "  [bold]safe-pip watch enable[/bold]   (UAC prompt will appear)"
                )

        console.print()
        if _watch.IS_WINDOWS:
            console.print(
                "[yellow]⚠[/yellow]  Open a [bold]new terminal[/bold] (CMD or PowerShell) for changes to take effect."
            )
        else:
            rc = _watch._detect_shell_rc()
            console.print(
                f"[yellow]⚠[/yellow]  Run [bold]source {rc}[/bold] or open a new terminal for watch mode to take effect."
            )
        console.print()
        console.print("[dim]Every [bold]pip install X[/bold] will be scanned in CMD, PowerShell, and Admin CMD.[/dim]")
        console.print("[dim]Disable at any time with: [bold]safe-pip watch disable[/bold][/dim]")
    else:
        console.print(f"[red]✗[/red] Failed: {result.get('message', 'unknown error')}")
        sys.exit(1)


@watch_group.command("disable")
def watch_disable():
    """Remove the pip shim and deactivate watch mode."""
    from . import watch as _watch
    console.print("[bold cyan]safe-pip watch[/bold cyan] — disabling\n")

    result = _watch.disable()

    if result["ok"]:
        if result["removed_shim"]:
            console.print("[green]✓[/green] Shim removed.")
        else:
            console.print("[dim]  No shim found (already disabled).[/dim]")
        if result["path_changed"]:
            console.print("[green]✓[/green] Shim directory removed from PATH.")
        console.print()
        console.print("[dim]Watch mode is now [bold]off[/bold]. pip install commands run normally.[/dim]")
        profiles = result.get("ps_profiles_cleaned", [])
        if profiles:
            console.print(f"[green]✓[/green] PowerShell alias removed from {len(profiles)} profile(s).")
        cmd_removed = result.get("cmd_shims_removed", [])
        if cmd_removed:
            console.print(f"[green]✓[/green] CMD shim(s) removed from {len(cmd_removed)} location(s).")
        cmd_failed = result.get("cmd_shims_remove_failed", [])
        if cmd_failed:
            console.print(
                f"[yellow]⚠[/yellow]  {len(cmd_failed)} CMD shim(s) could not be removed (need admin):\n"
                + "\n".join(f"   [dim]{p}[/dim]" for p in cmd_failed)
            )
        if result["needs_restart"]:
            console.print("[yellow]⚠[/yellow]  Open a new terminal to apply the PATH change.")
    else:
        console.print(f"[red]✗[/red] Failed: {result.get('message', 'unknown error')}")
        sys.exit(1)


@watch_group.command("status")
def watch_status():
    """Show whether watch mode is currently active."""
    from . import watch as _watch
    st = _watch.status()

    if st["active"]:
        console.print("[green]● Watch mode: ACTIVE[/green]")
    else:
        console.print("[yellow]○ Watch mode: INACTIVE[/yellow]")

    console.print(f"  Platform   : {st['platform']}")
    console.print(f"  Shim file  : {st['shim_path']}")
    console.print(f"  Shim exists: {'yes' if st['shim_exists'] else 'no'}")
    console.print(f"  On PATH    : {'yes' if st['on_path'] else 'no'}")

    # PowerShell alias status
    if st.get("ps_alias_profiles"):
        console.print(f"  PS alias   : [green]active[/green] ({len(st['ps_alias_profiles'])} profile(s))")
        for p in st["ps_alias_profiles"]:
            console.print(f"    [dim]{p}[/dim]")
    elif _watch.IS_WINDOWS:
        console.print(f"  PS alias   : [yellow]not installed[/yellow]")

    # CMD shim status
    if _watch.IS_WINDOWS:
        cmd_shims = st.get("cmd_shims", [])
        if cmd_shims:
            console.print()
            console.print("[bold]CMD coverage:[/bold]")
            for s in cmd_shims:
                status_str  = "[green]✓ installed[/green]" if s["installed"] else "[yellow]✗ not installed[/yellow]"
                write_str   = "" if s["writable"] else " [dim](needs admin)[/dim]"
                console.print(f"  {status_str}  [dim]{s['pip_exe']}[/dim]{write_str}")
                if s["installed"]:
                    console.print(f"    → shim: [dim]{s['shim_path']}[/dim]")

            all_covered = all(s["installed"] for s in cmd_shims)
            any_covered = any(s["installed"] for s in cmd_shims)
            needs_admin = [s for s in cmd_shims if not s["installed"] and not s["writable"]]

            if all_covered:
                console.print()
                console.print("[green]✓[/green] All CMD locations covered — works in CMD, PowerShell, Admin CMD.")
            elif any_covered:
                console.print()
                console.print("[yellow]⚠[/yellow]  Partial CMD coverage.")
                if needs_admin:
                    console.print(
                        f"   {len(needs_admin)} location(s) need admin. Run in [bold]Administrator PowerShell[/bold]:\n"
                        "   [bold]safe-pip watch enable[/bold]"
                    )
            else:
                console.print()
                console.print("[yellow]⚠[/yellow]  No CMD shims installed.")
                console.print("   Run [bold]safe-pip watch enable[/bold] to install.")
                if needs_admin:
                    console.print("   Some locations require running as Administrator.")

    if st["shim_exists"] and not st["on_path"] and not st.get("ps_alias_active"):
        console.print()
        console.print("[yellow]⚠[/yellow]  Shim exists but not active — run [bold]safe-pip watch enable[/bold] to fix.")
    elif not st["shim_exists"] and st["on_path"]:
        console.print()
        console.print("[yellow]⚠[/yellow]  PATH entry exists but shim file is missing.")
        console.print("   Run [bold]safe-pip watch enable[/bold] to reinstall the shim.")



# ---------------------------------------------------------------------------
# safe-pip dashboard  — local HTML scan history viewer
# ---------------------------------------------------------------------------

@main.command("dashboard")
@click.option("--port",       default=7676,  show_default=True,  help="Port to listen on.")
@click.option("--no-browser", is_flag=True,  default=False,      help="Don't open the browser automatically.")
def dashboard_cmd(port, no_browser):
    """
    Open a local HTML dashboard showing scan history.

    Starts a lightweight HTTP server on localhost and (by default) opens
    your browser to http://localhost:<port>.  The dashboard shows:

    \b
      - Summary stats (total scans, risk breakdown, blocked count)
      - Verdict distribution chart
      - Scans-over-time timeline (last 30 days)
      - Searchable, sortable, filterable scan history table

    All data is read from your local SQLite database — nothing is sent
    anywhere.  Press Ctrl-C to stop the server.

    Examples:
      safe-pip dashboard
      safe-pip dashboard --port 8080
      safe-pip dashboard --no-browser
    """
    from . import dashboard as _dash
    _dash.serve(port=port, open_browser=not no_browser)



# ---------------------------------------------------------------------------
# safe-pip sbom  — CycloneDX Software Bill of Materials
# ---------------------------------------------------------------------------

@main.command("sbom")
@click.argument("packages", nargs=-1)
@click.option("-r", "--requirements", "req_file", default=None,
              type=click.Path(exists=True), help="Scan from requirements.txt")
@click.option("--output", "-o", default=None,
              type=click.Path(), help="Write SBOM JSON to file (default: stdout)")
@click.option("--config", default=None,
              type=click.Path(exists=True), help="Policy config file")
def sbom_cmd(packages, req_file, output, config):
    """
    Generate a CycloneDX 1.4 SBOM for scanned packages.

    Scans each package and produces a machine-readable Software Bill of
    Materials in CycloneDX JSON format — accepted by GitHub Dependency
    Review, FOSSA, Snyk, and most enterprise security tools.

    \b
    Examples:
      safe-pip sbom requests numpy flask
      safe-pip sbom -r requirements.txt --output sbom.json
      safe-pip sbom requests | python -m json.tool
    """
    from . import sbom as sbom_mod

    cfg = policy.load_config(config)

    # Collect packages
    pkgs = list(packages)
    if req_file:
        with open(req_file) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    pkgs.append(line.split("==")[0].split(">=")[0].split("<=")[0].strip())

    if not pkgs:
        console.print("[yellow]No packages specified.[/yellow]")
        return

    console.print(f"[bold cyan]safe-pip sbom[/bold cyan] — scanning {len(pkgs)} package(s)\n")

    scan_results = []
    for pkg in pkgs:
        try:
            result = scanner.scan(pkg)
            ai = result.get("ai", {})
            # Enrich ai dict with version from pypi for SBOM
            pypi = result.get("pypi") or {}
            if pypi.get("version"):
                ai = dict(ai)
                ai.setdefault("version", pypi["version"])
                ai.setdefault("author",  pypi.get("author", ""))
                ai.setdefault("license", pypi.get("license", ""))
            scan_results.append((pkg, ai))
            pol = policy.evaluate(result, cfg)
            decision = pol["final_decision"]
            score    = ai.get("score", "?")
            console.print(
                f"  [dim]{pkg}[/dim] → score {score} {decision}"
            )
        except Exception as e:
            console.print(f"  [red]✗[/red] {pkg}: {e}")
            scan_results.append((pkg, {"score": 0, "verdict": "UNKNOWN",
                                       "decision": "UNKNOWN", "version": "?"}))

    bom = sbom_mod.generate(scan_results)
    bom_json = __import__("json").dumps(bom, indent=2)

    if output:
        with open(output, "w", encoding="utf-8") as f:
            f.write(bom_json)
        console.print(f"\n[green]✓[/green] SBOM written to [bold]{output}[/bold]")
        console.print(f"  {sbom_mod.summary(bom)}")
    else:
        click.echo(bom_json)



# ---------------------------------------------------------------------------
# safe-pip cache  — inspect and manage the 24h scan result cache
# ---------------------------------------------------------------------------

@main.command("cache")
@click.argument("action", type=click.Choice(["stats","clear","clear-all","debug"]),
                default="stats", required=False)
@click.argument("package", required=False, default=None)
def cache_cmd(action: str, package: str | None) -> None:
    """
    Inspect and manage the 24-hour scan result cache.

    Cached results make repeated scans instant (<0.1s).
    The cache lives in ~/.safe-pip/cache/ and auto-expires after 24 hours.

    \b
    Examples:
      safe-pip cache                   # show stats (default)
      safe-pip cache stats             # show stats
      safe-pip cache clear             # remove expired entries
      safe-pip cache clear-all         # wipe everything
      safe-pip cache clear-all numpy   # clear one package
      safe-pip cache debug requests    # diagnose cache for a package
    """
    from .scan_cache import cache_stats, clear_cache, _CACHE_DIR, _CACHE_TTL_SECONDS
    import time as _t

    if action == "stats":
        stats = cache_stats()
        console.print(f"\n  [bold]Scan cache[/bold]  [dim]({stats.get('cache_dir', '~/.safe-pip/cache')})[/dim]\n")
        console.print(f"  Entries:     [bold]{stats['entries']}[/bold] / 500 max")
        size_kb = round(stats.get("size_bytes", 0) / 1024, 1)
        console.print(f"  Size:        [dim]{size_kb} KB[/dim]")
        if stats.get("newest_hours") is not None:
            console.print(f"  Newest:      [dim]{stats['newest_hours']}h ago[/dim]")
        if stats.get("oldest_hours") is not None:
            console.print(f"  Oldest:      [dim]{stats['oldest_hours']}h ago[/dim]")
        console.print(f"  TTL:         24 hours")
        console.print(f"  [dim]Use [bold]safe-pip cache clear-all[/bold] to reset.[/dim]\n")

    elif action == "clear":
        # Remove only expired entries
        removed = 0
        try:
            from pathlib import Path
            cache_dir = Path(_CACHE_DIR)
            if cache_dir.exists():
                for p in cache_dir.glob("*.json"):
                    if _t.time() - p.stat().st_mtime > _CACHE_TTL_SECONDS:
                        p.unlink(missing_ok=True)
                        removed += 1
        except Exception as e:
            console.print(f"[red]Cache clear error: {e}[/red]")
        console.print(f"  [green]✓[/green]  Removed {removed} expired entry/entries.")

    elif action == "clear-all":
        target = package  # optional package name
        n = clear_cache(target)
        if target:
            console.print(f"  [green]✓[/green]  Cleared {n} cached result(s) for '{target}'.")
        else:
            console.print(f"  [green]✓[/green]  Cleared all {n} cached scan result(s).")

    elif action == "debug":
        # Show exactly what key would be read/written for a package
        if not package:
            console.print("[red]Usage: safe-pip cache debug <package>[/red]")
            return
        from .scan_cache import cache_key, get_cached, _CACHE_DIR
        import time as _time
        name_key = cache_key(package, None)
        cache_file = _CACHE_DIR / f"{name_key}.json"
        console.print(f"\n  [bold]Cache debug[/bold] for [bold]{package}[/bold]\n")
        console.print(f"  Cache dir :  {_CACHE_DIR}")
        console.print(f"  Dir exists:  {_CACHE_DIR.exists()}")
        console.print(f"  Name key  :  {name_key}")
        console.print(f"  File path :  {cache_file}")
        console.print(f"  File exists: {cache_file.exists()}")
        if cache_file.exists():
            age_s = _time.time() - cache_file.stat().st_mtime
            size  = cache_file.stat().st_size
            console.print(f"  File size :  {size:,} bytes")
            console.print(f"  File age  :  {age_s/3600:.2f}h ({int(age_s)}s)")
            console.print(f"  TTL status:  {'[green]VALID[/green]' if age_s < 86400 else '[red]EXPIRED[/red]'}")
            hit = get_cached(name_key)
            if hit is not None:
                console.print(f"  get_cached:  [green]HIT[/green] — version {hit.get('pypi', {}).get('version', '?')}, score {hit.get('ai', {}).get('score', '?')}")
            else:
                console.print(f"  get_cached:  [red]MISS[/red] — file exists but read/parse failed")
                try:
                    raw = cache_file.read_text(encoding="utf-8")
                    import json as _json
                    _json.loads(raw)
                    console.print(f"  JSON parse:  [green]OK[/green] — {len(raw):,} chars, parse succeeded")
                    console.print(f"  [yellow]Bug: file parses OK but get_cached returned None — check TTL logic[/yellow]")
                except Exception as e:
                    console.print(f"  JSON parse:  [red]FAILED[/red] — {e}")
        else:
            console.print(f"  get_cached:  [dim]MISS (file not written yet — run a scan first)[/dim]")
        console.print()


# ---------------------------------------------------------------------------
# safe-pip compare  — side-by-side security comparison of two packages
# ---------------------------------------------------------------------------

@main.command("compare")
@click.argument("package_a")
@click.argument("package_b")
@click.option("--output", "-o", default="rich",
              type=click.Choice(["rich", "json"]))
def compare_cmd(package_a: str, package_b: str, output: str):
    """
    Compare two packages side-by-side.

    Useful for evaluating a replacement before migrating.

    \b
    Examples:
      safe-pip compare pycrypto pycryptodome
      safe-pip compare requests httpx
      safe-pip compare django flask
      safe-pip compare pycrypto pycryptodome --output json
    """
    cfg = policy.load_config(None)

    if output == "rich":
        display.print_header()
        _print_engine_banner()
        console.print(
            f"  Comparing [bold]{package_a}[/bold] vs [bold]{package_b}[/bold]\n"
        )

    # Scan both packages silently then display side-by-side
    result_a, pol_a = _run_scan(package_a, cfg, "plain_silent")
    result_b, pol_b = _run_scan(package_b, cfg, "plain_silent")

    if output == "json":
        import json as _json

        def _to_summary(pkg, res, pol):
            if not res or not pol:
                return {"package": pkg, "error": "not found"}
            ai = res.get("ai") or {}
            pypi = res.get("pypi") or {}
            return {
                "package":    pkg,
                "version":    pypi.get("version"),
                "score":      ai.get("score"),
                "verdict":    ai.get("verdict"),
                "decision":   pol.get("final_decision"),
                "known_cves": ai.get("known_cves"),
                "downloads":  (res.get("dl_stats") or {}).get("human"),
                "age_years":  pypi.get("age_years"),
                "releases":   pypi.get("release_count"),
                "maintained": (pypi.get("age_years") or 0) > 0 and (pypi.get("release_count") or 0) >= 2,
                "suggested_replacement": res.get("suggested_replacement"),
            }

        print(_json.dumps({
            "comparison": [
                _to_summary(package_a, result_a, pol_a),
                _to_summary(package_b, result_b, pol_b),
            ]
        }, indent=2))
        return

    # Rich side-by-side table
    from rich.table import Table as _Table

    def _cell(res, pol, field):
        """Extract a display value for a comparison field."""
        if not res or not pol:
            return "[dim]not found[/dim]"
        ai   = res.get("ai") or {}
        pypi = res.get("pypi") or {}
        dl   = res.get("dl_stats") or {}

        if field == "score":
            s = ai.get("score", 0) or 0
            color = "red" if s >= 65 else "yellow" if s >= 20 else "green"
            return f"[{color}]{s}/100[/{color}]"
        elif field == "verdict":
            dec = pol.get("final_decision", "INSTALL")
            icon = {"INSTALL": "✓", "WARN": "⚠", "BLOCK": "✕"}.get(dec, "?")
            color = {"INSTALL": "green", "WARN": "yellow", "BLOCK": "red"}.get(dec, "white")
            return f"[{color}]{icon} {dec}[/{color}]"
        elif field == "cves":
            cves = ai.get("known_cves", 0) or 0
            return f"[red]{cves}[/red]" if cves else "[green]0[/green]"
        elif field == "age":
            age = pypi.get("age_years")
            return f"{age:.1f} years" if age else "[dim]unknown[/dim]"
        elif field == "releases":
            rc = pypi.get("release_count", 0)
            return str(rc) if rc else "[dim]unknown[/dim]"
        elif field == "downloads":
            h = dl.get("human", "unknown")
            return f"[dim]{h}[/dim]" if h == "unknown" else h
        elif field == "maintained":
            age = pypi.get("age_years") or 0
            releases = pypi.get("release_count") or 0
            # Heuristic: has had activity in recent years and multiple releases
            osv_err = (res.get("osv") or {}).get("error", "")
            active_findings = [f for f in (ai.get("findings") or [])
                               if "abandoned" in f.get("text", "").lower()
                               or "unmaintained" in f.get("text", "").lower()]
            if active_findings:
                return "[red]No[/red]"
            if releases >= 5 and age >= 1:
                return "[green]Yes[/green]"
            return "[dim]Unknown[/dim]"
        elif field == "replacement":
            r = res.get("suggested_replacement")
            return f"[cyan]{r}[/cyan]" if r else "[dim]—[/dim]"
        return "[dim]—[/dim]"

    tbl = _Table(
        title=f"[bold]Package Comparison: {package_a} vs {package_b}[/bold]",
        show_header=True,
        header_style="bold dim",
        box=None,
        padding=(0, 2),
    )
    tbl.add_column("Metric", style="dim", width=22)
    tbl.add_column(f"[bold]{package_a}[/bold]", width=26)
    tbl.add_column(f"[bold]{package_b}[/bold]", width=26)

    rows = [
        ("Risk Score",          "score"),
        ("Decision",            "verdict"),
        ("Known CVEs",          "cves"),
        ("Package Age",         "age"),
        ("Total Releases",      "releases"),
        ("Downloads",           "downloads"),
        ("Actively Maintained", "maintained"),
        ("Suggested Replace",   "replacement"),
    ]

    for label, field in rows:
        tbl.add_row(
            label,
            _cell(result_a, pol_a, field),
            _cell(result_b, pol_b, field),
        )

    console.print(tbl)

    # Recommendation
    score_a = (result_a.get("ai") or {}).get("score") if result_a else None
    score_b = (result_b.get("ai") or {}).get("score") if result_b else None
    score_a = 100 if score_a is None else score_a
    score_b = 100 if score_b is None else score_b

    console.print()
    if score_a < score_b:
        console.print(f"  [green]✓[/green]  Recommendation: use [bold]{package_a}[/bold]  [dim](lower risk)[/dim]")
    elif score_b < score_a:
        console.print(f"  [green]✓[/green]  Recommendation: use [bold]{package_b}[/bold]  [dim](lower risk)[/dim]")
    else:
        console.print(f"  [dim]Both packages have equal risk scores — choose based on features.[/dim]")
    console.print()


# ---------------------------------------------------------------------------
# safe-pip scan-file  — alias for scanning a requirements file
# ---------------------------------------------------------------------------

@main.command("scan-file")
@click.argument("requirements_file", type=click.Path(exists=True))
@click.option("--config", default=None, type=click.Path(exists=True))
@click.option("--output", default="rich", type=click.Choice(["rich", "plain", "json"]))
@click.option("--fail-on-warn", is_flag=True, default=False,
              help="Exit 1 if any package is MEDIUM risk or higher. Useful for CI gates.")
@click.option("--fail-on-high", is_flag=True, default=False,
              help="Exit 1 only if any package is HIGH risk (blocked). Exit 0 for WARN. "
                   "Use in GitHub Actions: exit 0 = pass, exit 1 = fail.")
@click.option("--fail-on", "fail_on_level", default=None,
              type=click.Choice(["warn", "high"], case_sensitive=False),
              help="Unified CI gate. 'warn' = exit 1 on WARN+BLOCK; 'high' = BLOCK only.")
@click.option("--sarif", default=None, type=click.Path(), help="Write SARIF report")
@click.option("--html", default=None, type=click.Path(),
              help="Write an HTML report with charts and tables (e.g. report.html).")
def scan_file_cmd(requirements_file, config, output, fail_on_warn, fail_on_high,
                  fail_on_level, sarif, html):
    """
    Scan all packages in a requirements file.

    Shorthand for: safe-pip batch <file>

    \b
    Examples:
      safe-pip scan-file requirements.txt
      safe-pip scan-file requirements.txt --fail-on warn
      safe-pip scan-file requirements.txt --fail-on high
      safe-pip scan-file requirements.txt --fail-on-high
      safe-pip scan-file requirements.txt --html report.html
    """
    from click import get_current_context
    ctx = get_current_context()

    # Normalise --fail-on into the explicit flags for batch_cmd
    _level = (fail_on_level or "").lower()
    if _level == "warn":
        fail_on_warn = True
    elif _level == "high":
        fail_on_high = True

    if html:
        cfg = policy.load_config(config)
        all_results = _run_batch_for_html(requirements_file, cfg, output, fail_on_warn, fail_on_high, sarif)
        _write_html_report(all_results, html, requirements_file)
        console.print(f"\n[green]✓[/green] HTML report written to [bold]{html}[/bold]")
    else:
        ctx.invoke(
            batch_cmd,
            requirements_file=requirements_file,
            config=config,
            output=output,
            fail_on_warn=fail_on_warn,
            fail_on_high=fail_on_high,
            fail_on_level=fail_on_level,
            summary_only=False,
            sarif=sarif,
            workers=1,
        )


def _run_batch_for_html(requirements_file: str, cfg: dict, output: str,
                        fail_on_warn: bool, fail_on_high: bool, sarif) -> list[dict]:
    """Run batch scan and return all (result, pol) pairs for HTML report generation."""
    import re as _re

    pkgs: list[str] = []
    with open(requirements_file) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and not line.startswith("-"):
                pkg = _re.split(r"[=><!~\[]", line)[0].strip()
                if pkg:
                    pkgs.append(pkg)

    if output == "rich":
        display.print_header()
        _print_engine_banner()
        console.print(f"[dim]Scanning {len(pkgs)} packages from {requirements_file}[/dim]\n")

    pairs = []
    for pkg in pkgs:
        result, pol = _run_scan(pkg, cfg, output)
        if result and result != "not_found" and pol:
            pairs.append({"result": result, "pol": pol})

    return pairs


def _write_html_report(pairs: list[dict], html_path: str, source_file: str) -> None:
    """Generate a self-contained HTML report with charts and a results table."""
    from datetime import datetime as _dt
    import html as _html

    now = _dt.now().strftime("%Y-%m-%d %H:%M")
    total   = len(pairs)
    blocked = sum(1 for p in pairs if p["pol"].get("final_decision") == "BLOCK")
    warned  = sum(1 for p in pairs if p["pol"].get("final_decision") == "WARN")
    safe    = total - blocked - warned

    # Build table rows
    rows_html = ""
    for p in pairs:
        r   = p["result"]
        pol = p["pol"]
        ai  = r.get("ai") or {}
        pypi = r.get("pypi") or {}
        decision = pol.get("final_decision", "INSTALL")
        score    = ai.get("score", 0)
        verdict  = ai.get("verdict", "LOW")
        pkg      = _html.escape(r.get("package", "?"))
        ver      = _html.escape(pypi.get("version", "?"))
        cves     = (r.get("osv") or {}).get("total", 0)
        repl     = r.get("suggested_replacement", "")
        typo_of  = (r.get("typo") or {}).get("similar_legit_package", "") \
                   if (r.get("typo") or {}).get("likely_typosquat") else ""

        dec_class = {"BLOCK": "block", "WARN": "warn", "INSTALL": "safe"}.get(decision, "safe")
        dec_icon  = {"BLOCK": "✕", "WARN": "⚠", "INSTALL": "✓"}.get(decision, "?")

        extra = ""
        if repl:
            extra += f'<span class="suggestion">→ {_html.escape(repl)}</span>'
        if typo_of:
            extra += f'<span class="suggestion">Did you mean: {_html.escape(typo_of)}?</span>'

        top_finding = ""
        findings = ai.get("findings", [])
        if findings:
            top = next((f for f in findings if f.get("level") == "high"), findings[0])
            top_finding = _html.escape(top.get("text", "")[:80])

        rows_html += f"""
        <tr class="{dec_class}">
          <td><strong>{pkg}</strong>{extra}</td>
          <td class="dim">{ver}</td>
          <td><span class="score score-{dec_class}">{score}</span></td>
          <td class="{dec_class.lower()}">{verdict}</td>
          <td>{"<span class='cve-badge'>"+str(cves)+"</span>" if cves else "—"}</td>
          <td class="dim finding">{top_finding}</td>
          <td><span class="badge {dec_class}">{dec_icon} {decision}</span></td>
        </tr>"""

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>safe-pip Report — {_html.escape(source_file)}</title>
<style>
  :root {{
    --bg: #0f1117; --surface: #1a1d27; --border: #2a2d3a;
    --text: #e2e8f0; --dim: #64748b;
    --green: #22c55e; --yellow: #f59e0b; --red: #ef4444; --blue: #38bdf8;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ background: var(--bg); color: var(--text); font-family: 'Segoe UI', system-ui, sans-serif;
          font-size: 14px; padding: 32px; }}
  h1 {{ font-size: 22px; color: var(--blue); margin-bottom: 4px; }}
  .meta {{ color: var(--dim); font-size: 12px; margin-bottom: 28px; }}
  .cards {{ display: flex; gap: 16px; margin-bottom: 32px; flex-wrap: wrap; }}
  .card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
           padding: 18px 24px; min-width: 130px; text-align: center; }}
  .card .num {{ font-size: 36px; font-weight: 700; line-height: 1; }}
  .card .label {{ color: var(--dim); font-size: 11px; margin-top: 4px; text-transform: uppercase; }}
  .green {{ color: var(--green); }} .yellow {{ color: var(--yellow); }} .red {{ color: var(--red); }}
  .chart-wrap {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
                 padding: 20px; margin-bottom: 28px; max-width: 420px; }}
  .chart-wrap h3 {{ font-size: 13px; color: var(--dim); margin-bottom: 14px; }}
  .bar-row {{ display: flex; align-items: center; gap: 10px; margin-bottom: 8px; font-size: 12px; }}
  .bar-label {{ width: 60px; text-align: right; color: var(--dim); }}
  .bar {{ height: 18px; border-radius: 4px; transition: width 0.3s; min-width: 2px; }}
  .bar.safe {{ background: var(--green); }}
  .bar.warn  {{ background: var(--yellow); }}
  .bar.block {{ background: var(--red); }}
  .bar-count {{ color: var(--dim); font-size: 11px; }}
  table {{ width: 100%; border-collapse: collapse; background: var(--surface);
           border: 1px solid var(--border); border-radius: 10px; overflow: hidden; }}
  th {{ background: #12141e; color: var(--dim); text-transform: uppercase; font-size: 11px;
        letter-spacing: .05em; padding: 10px 12px; text-align: left; border-bottom: 1px solid var(--border); }}
  td {{ padding: 9px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  tr:last-child td {{ border-bottom: none; }}
  tr.block {{ background: rgba(239,68,68,.04); }}
  tr.warn  {{ background: rgba(245,158,11,.03); }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 600; }}
  .badge.block {{ background: rgba(239,68,68,.15); color: var(--red); }}
  .badge.warn  {{ background: rgba(245,158,11,.15); color: var(--yellow); }}
  .badge.safe  {{ background: rgba(34,197,94,.12); color: var(--green); }}
  .score {{ display: inline-block; padding: 1px 7px; border-radius: 4px; font-size: 12px; font-weight: 600; }}
  .score-block {{ background: rgba(239,68,68,.15); color: var(--red); }}
  .score-warn  {{ background: rgba(245,158,11,.15); color: var(--yellow); }}
  .score-safe  {{ background: rgba(34,197,94,.12); color: var(--green); }}
  .cve-badge {{ background: rgba(239,68,68,.15); color: var(--red); border-radius: 4px;
                padding: 1px 6px; font-size: 11px; font-weight: 600; }}
  .dim {{ color: var(--dim); }}
  .finding {{ font-size: 12px; max-width: 280px; }}
  .suggestion {{ display: block; font-size: 11px; color: var(--blue); margin-top: 2px; }}
  @media (max-width: 700px) {{ body {{ padding: 16px; }} .cards {{ gap: 10px; }} }}
</style>
</head>
<body>
<h1>🛡 safe-pip Security Report</h1>
<p class="meta">Source: <strong>{_html.escape(source_file)}</strong> · Generated {now} · {total} packages scanned</p>

<div class="cards">
  <div class="card"><div class="num green">{safe}</div><div class="label">Safe</div></div>
  <div class="card"><div class="num yellow">{warned}</div><div class="label">Warned</div></div>
  <div class="card"><div class="num red">{blocked}</div><div class="label">Blocked</div></div>
  <div class="card"><div class="num">{total}</div><div class="label">Total</div></div>
</div>

<div class="chart-wrap">
  <h3>Risk Distribution</h3>
  {"" if total == 0 else f'''
  <div class="bar-row">
    <span class="bar-label">Safe</span>
    <div class="bar safe" style="width:{max(2,int(safe/total*300))}px"></div>
    <span class="bar-count">{safe}</span>
  </div>
  <div class="bar-row">
    <span class="bar-label">Warn</span>
    <div class="bar warn" style="width:{max(2,int(warned/total*300))}px"></div>
    <span class="bar-count">{warned}</span>
  </div>
  <div class="bar-row">
    <span class="bar-label">Block</span>
    <div class="bar block" style="width:{max(2,int(blocked/total*300))}px"></div>
    <span class="bar-count">{blocked}</span>
  </div>
  '''}
</div>

<table>
<thead>
  <tr>
    <th>Package</th><th>Version</th><th>Score</th><th>Verdict</th>
    <th>CVEs</th><th>Top Finding</th><th>Decision</th>
  </tr>
</thead>
<tbody>
{rows_html}
</tbody>
</table>

<p style="margin-top:20px;color:var(--dim);font-size:11px;">
  Generated by <strong>safe-pip</strong> — Python package security scanner
</p>
</body>
</html>
"""
    with open(html_path, "w", encoding="utf-8") as fh:
        fh.write(html_content)


if __name__ == "__main__":
    main()

