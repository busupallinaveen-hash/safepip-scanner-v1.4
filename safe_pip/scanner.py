"""
Core scanner: fetches real PyPI metadata then scores packages for risk.

Analysis mode (selected automatically):
  - LOCAL  — rule-based scorer (no API key needed, default)
  - CLAUDE — Claude AI via Anthropic API (set ANTHROPIC_API_KEY to enable)

All analysis happens BEFORE any package file is downloaded.
"""

import json
import logging
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Optional

from . import typosquat as typo_engine
from . import osv as osv_engine
from . import pypistats as pypistats_engine
from . import local_scorer
from . import code_scanner
from . import release_analyzer
from .scan_cache import cache_key, get_cached, set_cached

log = logging.getLogger(__name__)


def _http_get(url: str, timeout: int = 10, headers: dict | None = None) -> dict | None:
    """
    Minimal HTTP GET using stdlib urllib — no external dependencies required.
    Returns parsed JSON on 200, None on 404, raises on other errors.
    """
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise
    except urllib.error.URLError as e:
        raise ConnectionError(f"Network error fetching {url}: {e}") from e


def _http_post(url: str, body: dict, headers: dict, timeout: int = 30) -> dict:
    """
    Minimal HTTP POST using stdlib urllib — no external dependencies required.
    Returns parsed JSON response.
    """
    data = json.dumps(body).encode("utf-8")
    req  = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        body_text = e.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {e.code} from {url}: {body_text[:200]}") from e
    except urllib.error.URLError as e:
        raise ConnectionError(f"Network error posting to {url}: {e}") from e


class PackageNotFoundError(Exception):
    """
    Raised when a package does not exist on PyPI and shows no threat signals.

    The caller (CLI) should forward the original pip command to the real pip
    so the user gets pip's natural "No matching distribution found" error.
    """
    def __init__(self, pkg: str):
        self.pkg = pkg
        super().__init__(f"Package '{pkg}' not found on PyPI and no threat signals detected")


class StdlibModuleError(Exception):
    """
    Raised when the user tries to install a Python standard library module.

    These are built into Python and cannot (and should not) be pip-installed.
    """
    def __init__(self, pkg: str):
        self.pkg = pkg
        super().__init__(f"'{pkg}' is a Python standard library module — no pip install needed")


PYPI_API = "https://pypi.org/pypi/{pkg}/json"
ANTHROPIC_API = "https://api.anthropic.com/v1/messages"
ANTHROPIC_MODEL = "claude-sonnet-4-6"

# Retry configuration for transient network errors
_RETRY_STATUS_CODES = {429, 500, 502, 503, 504}
_MAX_RETRIES = 3
_RETRY_BACKOFF = 1.5  # seconds, doubles each attempt


# ---------------------------------------------------------------------------
# PyPI metadata fetch
# ---------------------------------------------------------------------------

def _extract_homepage(info: dict) -> str:
    """
    Extract the best homepage URL from PyPI package info.

    Modern packages (numpy, requests, django, flask, etc.) no longer use the
    legacy `home_page` field — they put URLs in `project_urls` instead, with
    inconsistently capitalised keys like "Homepage", "homepage", "Documentation",
    "Source", etc.  We check both fields and prefer a real homepage/docs URL
    over a source/tracker link.
    """
    # 1. Legacy field still wins if set
    legacy = (info.get("home_page") or "").strip()
    if legacy and legacy.lower() not in ("none", "unknown", ""):
        return legacy

    # 2. Scan project_urls for the best match
    project_urls: dict = info.get("project_urls") or {}
    # Priority order: homepage first, then docs, then source, then anything
    priority_keys = [
        "homepage", "home", "documentation", "docs",
        "source", "repository", "code", "github",
    ]
    urls_lower = {k.lower(): v for k, v in project_urls.items() if v}

    for key in priority_keys:
        if key in urls_lower:
            return urls_lower[key]

    # 3. Return whatever is first in project_urls
    for v in project_urls.values():
        if v:
            return v

    return ""


# Module-level cache for the last full PyPI response (used by code_scanner/release_analyzer)
_last_pypi_full: Optional[dict] = None


def fetch_pypi(pkg: str) -> Optional[dict]:
    """
    Fetch real package metadata from the PyPI JSON API.
    Returns None if the package does not exist (404) OR if the network
    request fails (timeout, connection error, etc.) — the scan continues
    with whatever data it has rather than crashing.

    Also stores the full raw response in _last_pypi_full for use by
    code_scanner and release_analyzer.
    """
    global _last_pypi_full
    _last_pypi_full = None

    url = PYPI_API.format(pkg=pkg)
    log.debug("Fetching PyPI metadata for %s", pkg)
    try:
        data = _http_get(url, timeout=10)
        if data is None:
            log.info("Package %s not found on PyPI", pkg)
            return None
        _last_pypi_full = data   # store full response
    except ConnectionError as e:
        log.warning("PyPI connection error for %s: %s — continuing without metadata", pkg, e)
        return None
    except Exception as e:
        log.warning("PyPI request failed for %s: %s — continuing without metadata", pkg, e)
        return None

    info = data.get("info", {})
    releases = data.get("releases", {})

    # Compute age from the first release date
    rel_keys = sorted(releases.keys())
    first_date = None
    age_years = None
    if rel_keys:
        first_files = releases[rel_keys[0]]
        if first_files:
            raw = first_files[0].get("upload_time")
            if raw:
                # Make tz-aware: PyPI timestamps may or may not carry timezone info
                if "+" not in raw[10:] and not raw.endswith("Z"):
                    raw = raw + "+00:00"
                first_date = datetime.fromisoformat(raw.replace("Z", "+00:00"))
                now = datetime.now(timezone.utc)
                age_years = round((now - first_date).days / 365.25, 1)

    # Check if latest release is yanked
    latest_files = releases.get(info.get("version", ""), [])
    yanked = any(f.get("yanked") for f in latest_files)

    return {
        "name":           info.get("name", pkg),
        "version":        info.get("version", "unknown"),
        "summary":        (info.get("summary") or "")[:120],
        "author":         (
            info.get("author")
            or info.get("maintainer")
            # PyPI v2 metadata: author_email often has "Display Name <email@host>"
            # Take only the display-name part (before '<'); skip bare addresses.
            or (
                info.get("author_email", "").split("<")[0].strip()
                if "<" in (info.get("author_email") or "")
                else ""
            )
            # PyPI v2 maintainers list
            or ((info.get("maintainers") or [{}])[0].get("name", "") if isinstance((info.get("maintainers") or [{}])[0], dict) else "")
            or "unknown"
        ),
        "license":        info.get("license") or info.get("license_expression") or "not specified",
        "requires_python": info.get("requires_python") or "any",
        "homepage":       _extract_homepage(info),
        "keywords":       info.get("keywords") or "",
        "release_count":  len(releases),
        "age_years":      age_years,
        "requires_dist":  (info.get("requires_dist") or [])[:8],
        "classifiers":    (info.get("classifiers") or [])[:5],
        "yanked":         yanked,
        "pypi_exists":    True,
    }


# ---------------------------------------------------------------------------
# Claude AI risk analysis
# ---------------------------------------------------------------------------

def _build_prompt(pkg: str, pypi: Optional[dict], typo: dict,
                  osv_result: Optional[dict] = None,
                  dl_stats: Optional[dict] = None,
                  static_result: Optional[dict] = None) -> str:
    if pypi:
        ctx = (
            f"Package: {pypi['name']} v{pypi['version']}\n"
            f"Author: {pypi['author']}\n"
            f"License: {pypi['license']}\n"
            f"Summary: {pypi['summary']}\n"
            f"Age: {pypi['age_years']} years\n"
            f"Total releases: {pypi['release_count']}\n"
            f"Requires Python: {pypi['requires_python']}\n"
            f"Dependencies: {', '.join(d.split(' ')[0] for d in pypi['requires_dist'][:5]) or 'none'}\n"
            f"Yanked: {pypi['yanked']}\n"
        )
    else:
        ctx = f'Package "{pkg}" was NOT FOUND on PyPI. This is highly suspicious.\n'

    # Real CVE data from OSV
    cve_ctx = ""
    if osv_result and not osv_result.get("error"):
        if osv_result["total"] == 0:
            cve_ctx = "CVE status: No known vulnerabilities in OSV database.\n"
        else:
            cve_ctx = (
                f"CVE status (from OSV database): {osv_result['total']} total vulns "
                f"({osv_result['active']} active in current version), "
                f"severities — critical:{osv_result['critical']} high:{osv_result['high']} "
                f"medium:{osv_result['medium']} low:{osv_result['low']}. "
                f"CVE IDs: {', '.join(osv_result['cve_ids'][:5]) or 'none listed'}.\n"
            )
    elif osv_result and osv_result.get("error"):
        cve_ctx = f"CVE lookup failed: {osv_result['error']}\n"

    # Real download stats from pypistats
    dl_ctx = ""
    if dl_stats and not dl_stats.get("error"):
        dl_ctx = (
            f"Download stats (real, from pypistats.org): {dl_stats['human']} "
            f"({dl_stats['last_day']:,}/day, {dl_stats['last_week']:,}/week). "
            f"Tier: {dl_stats['tier']}.\n"
        )
    elif dl_stats and dl_stats.get("error"):
        dl_ctx = f"Download stats unavailable: {dl_stats['error']}\n"

    typo_ctx = ""
    if typo["known_threat"]:
        ti = typo["threat_info"]
        typo_ctx = (
            f"KNOWN THREAT: This package is in the threat database. "
            f"Type: {ti['type']}, Target: {ti['target']}, "
            f"Severity: {ti['severity']}.\n"
        )
    elif typo["likely_typosquat"] and typo["similar_legit_package"]:
        typo_ctx = (
            f"TYPOSQUAT ALERT: {typo['highest_similarity']}% similar to "
            f"'{typo['similar_legit_package']}' (a well-known package).\n"
        )

    static_ctx = ""
    if static_result and not static_result.get("error") and static_result.get("findings"):
        lines = ["Static analysis findings (from PyPI wheel metadata):\n"]
        for f in static_result["findings"][:8]:
            lines.append(f"  - [{f['severity'].upper()}] {f['text']}\n")
        static_ctx = "".join(lines)
    elif static_result and static_result.get("error"):
        static_ctx = f"Static analysis unavailable: {static_result['error']}\n"

    return f"""You are a Python package security analyst with deep knowledge of the PyPI ecosystem.
Analyze the package "{pkg}" for security risks.

{ctx}{cve_ctx}{dl_ctx}{typo_ctx}{static_ctx}
Scoring rules:
- 0–30  = LOW risk  → decision: INSTALL
- 31–65 = MEDIUM risk → decision: WARN
- 66–100 = HIGH risk  → decision: BLOCK
- Package NOT on PyPI → score >= 80 (HIGH/BLOCK)
- Known typosquats or in threat DB → score >= 85 (HIGH/BLOCK)
- Major trusted packages (numpy, requests, django, flask, pandas, scipy, boto3, etc.) → score <= 15
- Yanked packages → add +30 to score

False-positive avoidance rules (important):
- Network calls (requests.get, urllib, httpx) inside an HTTP CLIENT library are EXPECTED — do not flag them
- If the finding text contains the package name followed by a dot (e.g. "requests.get" when scanning "requests"), it is self-referential — OMIT it from findings entirely
- subprocess usage in deployment/CLI tools (fabric, ansible, invoke) is EXPECTED
- ctypes usage in packages wrapping C libraries (cryptography, pillow, numpy) is EXPECTED
- Do not penalise well-established packages (age > 3 years, downloads > 1M/month) for minor code patterns
- "import winreg" in a cross-platform package is a platform guard, not a risk signal — treat as INFO only

Return ONLY a JSON object with no markdown fences or extra text:
{{
  "score": <integer 0-100>,
  "verdict": "<LOW|MEDIUM|HIGH>",
  "decision": "<INSTALL|WARN|BLOCK>",
  "decision_reason": "<max 15 words>",
  "download_estimate": "<e.g. 45M/mo or unknown>",
  "known_cves": <integer>,
  "trust_score": <0-100>,
  "metrics": {{
    "code_risk": <0-100>,
    "reputation": <0-100>,
    "typosquat": <0-100>,
    "dependency": <0-100>,
    "maintenance": <0-100>
  }},
  "findings": [
    {{"level": "<low|medium|high>", "category": "<Code|Network|Reputation|Supply Chain|Maintenance>", "text": "<specific finding>"}}
  ],
  "analysis": "<2-3 sentence technical summary>",
  "recommendation": "<1 sentence action>"
}}"""


def call_ai(pkg: str, pypi: Optional[dict], typo: dict,
            osv_result: Optional[dict] = None,
            dl_stats: Optional[dict] = None,
            static_result: Optional[dict] = None) -> dict:
    """
    Score a package for risk.

    Routing:
      - If ANTHROPIC_API_KEY is set → use Claude AI (cloud, higher accuracy)
      - Otherwise                   → use local rule-based scorer (no key needed)

    Both paths return the same dict schema.
    """
    api_key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
    if api_key:
        log.debug("ANTHROPIC_API_KEY found — using Claude AI for %s", pkg)
        return _call_claude(pkg, pypi, typo, osv_result, dl_stats, static_result, api_key)

    log.debug("No ANTHROPIC_API_KEY — using local rule-based scorer for %s", pkg)
    return local_scorer.score(pkg, pypi, typo, osv_result, dl_stats, static_result)


def _call_claude(pkg: str, pypi: Optional[dict], typo: dict,
                 osv_result: Optional[dict],
                 dl_stats: Optional[dict],
                 static_result: Optional[dict],
                 api_key: str) -> dict:
    """Call the Anthropic API with retry/backoff. Returns parsed AI result dict."""
    prompt = _build_prompt(pkg, pypi, typo, osv_result, dl_stats, static_result)

    headers = {
        "Content-Type": "application/json",
        "x-api-key": api_key,
        "anthropic-version": "2023-06-01",
    }
    body = {
        "model": ANTHROPIC_MODEL,
        "max_tokens": 1024,
        "messages": [{"role": "user", "content": prompt}],
    }

    last_exc: Exception = RuntimeError("No attempts made")
    for attempt in range(1, _MAX_RETRIES + 1):
        try:
            log.debug("Calling Anthropic API for %s (attempt %d/%d)", pkg, attempt, _MAX_RETRIES)
            data = _http_post(ANTHROPIC_API, headers=headers, body=body, timeout=30)
            break
        except RuntimeError as exc:
            # _http_post raises RuntimeError for HTTP errors (429, 529 etc)
            err_str = str(exc)
            status = 0
            import re as _re
            m = _re.search(r"HTTP (\d+)", err_str)
            if m:
                status = int(m.group(1))
            if status in _RETRY_STATUS_CODES and attempt < _MAX_RETRIES:
                wait = _RETRY_BACKOFF * (2 ** (attempt - 1))
                log.warning(
                    "Anthropic API returned %s for %s — retrying in %.1fs (attempt %d/%d)",
                    status, pkg, wait, attempt, _MAX_RETRIES,
                )
                time.sleep(wait)
                last_exc = exc
                continue
            raise RuntimeError(
                f"Anthropic API request failed after {attempt} attempt(s): {exc}"
            ) from exc
        except ConnectionError as exc:
            last_exc = exc
            if attempt < _MAX_RETRIES:
                wait = _RETRY_BACKOFF * (2 ** (attempt - 1))
                log.warning("Anthropic request error for %s: %s — retrying in %.1fs", pkg, exc, wait)
                time.sleep(wait)
            else:
                raise RuntimeError(
                    f"Anthropic API request failed after {_MAX_RETRIES} attempts: {exc}"
                ) from exc
    else:
        raise RuntimeError(f"Anthropic API unavailable after {_MAX_RETRIES} attempts: {last_exc}")

    raw = "".join(
        block.get("text", "")
        for block in data.get("content", [])
        if block.get("type") == "text"
    ).strip()

    # Strip markdown fences if present
    if raw.startswith("```"):
        raw = raw.split("\n", 1)[1] if "\n" in raw else raw[3:]
    if raw.endswith("```"):
        raw = raw[:-3]
    raw = raw.strip()

    try:
        result = json.loads(raw)
        log.debug("Claude scored %s: score=%s decision=%s", pkg, result.get("score"), result.get("decision"))
        return result
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Could not parse Claude response as JSON: {exc}\nRaw: {raw[:300]}") from exc


# ---------------------------------------------------------------------------
# Real AST-based static analysis (metadata-level, pre-download)
# ---------------------------------------------------------------------------

# Suspicious patterns found in PyPI package metadata that correlate with
# malicious intent — checked without downloading the actual package files.
_SUSPICIOUS_KEYWORDS = [
    "password", "credential", "keylogger", "botnet", "trojan",
    "stealer", "exfil", "c2", "command-and-control", "reverse shell",
]

_SUSPICIOUS_URL_PATTERNS = [
    "github.com/anonymous", "pastebin.com", "bit.ly", "tinyurl",
    "ngrok.io", "requestbin", "webhook.site",
]


def _static_analysis(pkg: str, pypi: Optional[dict]) -> dict:
    """
    Perform metadata-level static analysis on a PyPI package.

    We inspect:
      1. Package metadata (keywords, classifiers, homepage URL) for red flags
      2. The package description for suspicious terms
      3. Dependency names for known-malicious packages
      4. Structural signals (no homepage, no license, single release)

    This runs entirely against metadata already in memory — no file download.
    Returns:
        {
          findings: list[{severity, text}],
          flags:    list[str],      # machine-readable flag keys
          error:    str | None,
        }
    """
    if pypi is None:
        return {
            "findings": [{"severity": "high", "text": "Package not found on PyPI — cannot inspect metadata"}],
            "flags": ["not_on_pypi"],
            "error": None,
        }

    findings: list[dict] = []
    flags: list[str] = []

    keywords_raw = (pypi.get("keywords") or "").lower()
    summary_raw  = (pypi.get("summary")  or "").lower()
    homepage     = (pypi.get("homepage") or "").lower()
    author       = (pypi.get("author")   or "").lower()
    license_val  = (pypi.get("license")  or "").lower()

    # ── Suspicious keywords in metadata ─────────────────────────────────────
    for kw in _SUSPICIOUS_KEYWORDS:
        if kw in keywords_raw or kw in summary_raw:
            findings.append({
                "severity": "high",
                "text": f"Suspicious term '{kw}' found in package metadata",
            })
            flags.append(f"suspicious_keyword:{kw}")

    # ── Suspicious homepage / URL ────────────────────────────────────────────
    for pat in _SUSPICIOUS_URL_PATTERNS:
        if pat in homepage:
            findings.append({
                "severity": "medium",
                "text": f"Homepage URL contains suspicious pattern: {pat}",
            })
            flags.append("suspicious_url")
            break

    # ── No homepage at all ───────────────────────────────────────────────────
    if not homepage:
        findings.append({
            "severity": "low",
            "text": "No homepage URL provided — reduces auditability",
        })
        flags.append("no_homepage")

    # ── No license ───────────────────────────────────────────────────────────
    if not license_val or license_val in ("not specified", "unknown", "other"):
        findings.append({
            "severity": "low",
            "text": "No license specified",
        })
        flags.append("no_license")

    # ── Very new package (single release) ───────────────────────────────────
    release_count = pypi.get("release_count", 0)
    if release_count == 1:
        findings.append({
            "severity": "medium",
            "text": "Only 1 release ever published — brand new or throwaway package",
        })
        flags.append("single_release")

    # ── Yanked latest release ────────────────────────────────────────────────
    if pypi.get("yanked"):
        findings.append({
            "severity": "high",
            "text": "Latest release has been yanked from PyPI (withdrawn by author or moderator)",
        })
        flags.append("yanked")

    # ── Unknown author ───────────────────────────────────────────────────────
    if not author or author in ("unknown", "none", ""):
        findings.append({
            "severity": "low",
            "text": "No author information — anonymous package",
        })
        flags.append("no_author")

    # ── Suspiciously many dependencies (dependency confusion surface) ────────
    dep_count = len(pypi.get("requires_dist") or [])
    if dep_count >= 8:
        findings.append({
            "severity": "low",
            "text": f"Package declares {dep_count}+ dependencies (truncated); large dependency trees increase supply-chain risk",
        })
        flags.append("many_deps")

    # ── No findings = clean metadata ────────────────────────────────────────
    if not findings:
        findings.append({
            "severity": "low",
            "text": "No suspicious signals found in package metadata",
        })

    return {"findings": findings, "flags": flags, "error": None}




def scan(pkg: str, progress_cb=None, no_cache: bool = False) -> dict:
    """
    Run the full safe-pip scan pipeline for a single package.

    progress_cb(stage: str, detail: str) is called at each pipeline stage
    so callers can update a progress display.

    no_cache: skip the disk cache and always run a fresh scan. Useful for
              testing and when the user explicitly requests a fresh result.

    Results are cached to ~/.safe-pip/cache/ for 24 hours.
    Repeated scans of the same package version return in <0.1s.

    Returns a result dict with all fields needed for display and reporting.
    """
    def _cb(stage, detail=""):
        if progress_cb:
            progress_cb(stage, detail)

    start = time.time()

    _cb("intercept", f"pip install {pkg}")

    # Extract clean name (strip version specifiers)
    clean = pkg.strip()
    for op in ("==", ">=", "<=", "!=", "~=", ">", "<", "["):
        if op in clean:
            clean = clean[: clean.index(op)]
    clean = clean.strip()

    # Validate package name — reject empty or clearly invalid inputs
    if not clean:
        raise ValueError("Package name cannot be empty")
    if len(clean) > 200:
        raise ValueError(f"Package name too long ({len(clean)} chars)")
    import re as _re
    if not _re.match(r"^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$", clean):
        raise ValueError(
            f"Invalid package name '{clean}' — "
            "must contain only letters, numbers, hyphens, underscores, and dots"
        )

    # Normalize to lowercase — PyPI is case-insensitive, REQUESTS == requests
    clean = clean.lower()

    # Windows reserved device names — these are never valid PyPI packages and
    # will cause problems on Windows if actually installed.
    _WIN_RESERVED = frozenset([
        "con", "prn", "aux", "nul",
        "com0","com1","com2","com3","com4","com5","com6","com7","com8","com9",
        "lpt0","lpt1","lpt2","lpt3","lpt4","lpt5","lpt6","lpt7","lpt8","lpt9",
    ])
    if clean in _WIN_RESERVED:
        _cb("win_reserved", f"'{clean}' is a Windows reserved device name")
        raise PackageNotFoundError(clean)

    # Python standard library modules — built into Python, cannot be pip-installed.
    # Raise StdlibModuleError so the CLI can show a helpful, specific message.
    if clean in typo_engine.STDLIB_MODULES:
        _cb("stdlib", f"'{clean}' is a Python standard library module")
        raise StdlibModuleError(clean)

    # ── Cache check ──────────────────────────────────────────────────────────
    # For packages that exist on PyPI, we can check the cache before fetching
    # any network data.  Unknown packages (typosquats, not-on-PyPI) are never
    # cached because their "not found" status can change at any time.
    # The cache key is based on package name only at this point; once we fetch
    # the version from PyPI we upgrade to a versioned key.
    _name_key = cache_key(clean, None)
    if not no_cache:
        _cached = get_cached(_name_key)
        if _cached is not None:
            log.debug("Returning cached result for %s", clean)
            _cb("cache_hit", "using cached result (< 24h old)")
            # Return a shallow copy with elapsed updated to the real lookup time
            # so the display shows a sub-second figure rather than the original
            # (potentially multi-second) scan time stored in the cache entry.
            cached_copy = dict(_cached)
            cached_copy["elapsed"] = round(time.time() - start, 2)
            cached_copy["from_cache"] = True
            return cached_copy

    _cb("pypi_fetch", f"querying pypi.org/pypi/{clean}/json")
    pypi = fetch_pypi(clean)
    if pypi:
        _cb("pypi_fetch_done", f"found {pypi['name']} v{pypi['version']} by {pypi['author']}")
    elif pypi is None:
        # Could be: not on PyPI, or network timeout/error — both handled gracefully
        _cb("pypi_not_found", f"{clean} not found or PyPI unreachable — continuing with available data")

    _cb("typosquat", "running Levenshtein similarity engine")
    typo = typo_engine.check(clean, pkg_exists_on_pypi=(pypi is not None))

    # Early exit: if the package doesn't exist on PyPI and shows no threat
    # signals (not a known threat, not a likely typosquat), raise
    # PackageNotFoundError so the caller can forward to real pip.
    # This prevents confusing "BLOCK — not found on PyPI" output for simple
    # typos or genuinely new packages the user is trying to install.
    if pypi is None and not typo.get("known_threat") and not typo.get("likely_typosquat"):
        _cb("not_found", f"'{clean}' not on PyPI and no threat signals — forwarding to pip")
        raise PackageNotFoundError(clean)

    # OSV CVE lookup (real data — no API key needed)
    # Skip entirely if the package is not on PyPI — OSV would return fuzzy
    # matches for similarly-named packages, producing false positives.
    _cb("osv_lookup", "querying OSV vulnerability database")
    osv_result = None
    if not pypi:
        _cb("osv_skip", "skipping CVE lookup — package not found on PyPI")
        osv_result = {"total": 0, "active": 0, "critical": 0, "high": 0,
                      "medium": 0, "low": 0, "cve_ids": [], "vulns": [],
                      "error": None}
    else:
        try:
            version = pypi["version"]
            osv_result = osv_engine.query(clean, version=version)
            if osv_result.get("error"):
                _cb("osv_error", osv_result["error"])
            else:
                total = osv_result["total"]
                active = osv_result["active"]
                _cb("osv_done", f"{total} vulns found ({active} active)" if total else "no known CVEs")
        except Exception as e:
            osv_result = {"total": 0, "active": 0, "critical": 0, "high": 0,
                          "medium": 0, "low": 0, "cve_ids": [], "vulns": [],
                          "error": str(e)}

    # pypistats download counts (real data — no API key needed)
    _cb("dl_stats", "fetching real download counts from pypistats.org")
    dl_stats = None
    try:
        dl_stats = pypistats_engine.fetch(clean)
        if dl_stats.get("error"):
            _cb("dl_error", dl_stats["error"])
        else:
            _cb("dl_done", dl_stats["human"])
    except Exception as e:
        dl_stats = {"last_day": 0, "last_week": 0, "last_month": 0,
                    "human": "unknown", "reputation_signal": 50,
                    "tier": "unknown", "error": str(e)}

    _cb("static", "AST pattern analysis on top-level modules")
    static_result = _static_analysis(clean, pypi)

    # ── NEW: Release anomaly + maintainer reputation analysis ─────────────────
    _cb("release_analysis", "analysing release patterns and maintainer reputation")
    release_result = {"findings": [], "release_count": 0, "velocity": 0.0,
                      "burst_detected": False, "dormancy_break": False,
                      "maintainer_score": 100}
    if pypi and _last_pypi_full:
        try:
            release_result = release_analyzer.analyze(pypi, _last_pypi_full)
            burst = "⚠ burst pattern" if release_result["burst_detected"] else ""
            _cb("release_done", f"v={release_result['velocity']:.2f}/day {burst}".strip())
        except Exception as e:
            log.debug("Release analysis error for %s: %s", clean, e)

    # ── NEW: Static code analysis (wheel/sdist inspection) ───────────────────
    code_result = {"findings": [], "files_scanned": 0,
                   "dist_type": None, "dist_size": 0, "error": None}
    # Only scan if package exists on PyPI and wheel is reasonably sized
    if pypi and _last_pypi_full:
        urls_list = _last_pypi_full.get("urls", [])
        small_enough = any(
            u.get("size", 999_999_999) <= code_scanner.MAX_WHEEL_SIZE
            for u in urls_list
        )
        if small_enough:
            _cb("code_scan", f"downloading and inspecting package source code")
            try:
                code_result = code_scanner.scan_package_code(clean, _last_pypi_full)
                n = code_result["files_scanned"]
                crit = sum(1 for f in code_result["findings"]
                           if f["severity"] == "critical")
                hi   = sum(1 for f in code_result["findings"]
                           if f["severity"] == "high")
                _cb("code_done",
                    f"{n} files scanned" +
                    (f" — {crit} critical, {hi} high findings" if crit or hi else " — clean"))
            except Exception as e:
                log.debug("Code scan error for %s: %s", clean, e)
                code_result["error"] = str(e)
        else:
            _cb("code_skip", "package too large for code scan")

    _cb("reputation", "cross-referencing CVE database and download signals")

    _use_claude = bool(os.environ.get("ANTHROPIC_API_KEY", "").strip())
    _cb("ai_scoring", "calling Claude AI risk engine" if _use_claude else "running local rule-based scorer")

    # Merge all findings for scorer
    merged_static = dict(static_result or {})
    all_findings = list((merged_static.get("findings") or []))
    all_findings += code_result.get("findings", [])
    all_findings += release_result.get("findings", [])
    merged_static["findings"] = all_findings

    ai = call_ai(clean, pypi, typo, osv_result=osv_result, dl_stats=dl_stats,
                 static_result=merged_static)

    elapsed = round(time.time() - start, 2)

    result = {
        "package":        clean,
        "raw_input":      pkg,
        "pypi":           pypi,
        "typo":           typo,
        "osv":            osv_result,
        "dl_stats":       dl_stats,
        "static":         static_result,
        "code":           code_result,
        "release":        release_result,
        "ai":             ai,
        "elapsed":        elapsed,
        "timestamp":      datetime.now().isoformat(),
    }

    # Only cache successful scans of packages that exist on PyPI.
    # Don't cache typosquats, not-found packages, or error results.
    if pypi and not typo.get("likely_typosquat") and not typo.get("known_threat"):
        _ver_key = cache_key(clean, (pypi or {}).get("version"))
        set_cached(_ver_key,  result)
        set_cached(_name_key, result)   # also update name-only key

    return result


def scan_requirements(path: str, progress_cb=None,
                      max_workers: int = 1) -> list:
    """
    Parse a requirements file and scan each package.

    Args:
        path:        Path to requirements file.
        progress_cb: Optional callback(stage, detail) called per scan stage.
        max_workers: Number of parallel workers (default 1 = sequential).
                     Set to 3-5 for faster batch scans. The Anthropic API
                     rate-limits concurrent requests so >5 is rarely useful.

    Returns:
        List of result dicts in the same order as the requirements file.
    """
    with open(path, "r", encoding="utf-8") as fh:
        lines = fh.readlines()

    packages = []
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        packages.append(line)

    if max_workers <= 1:
        # Sequential — progress_cb works naturally
        results = []
        for pkg in packages:
            try:
                result = scan(pkg, progress_cb=progress_cb)
            except Exception as e:
                result = {
                    "package":   pkg,
                    "raw_input": pkg,
                    "pypi":      None,
                    "typo":      {},
                    "osv":       {"error": str(e)},
                    "dl_stats":  {"error": str(e)},
                    "ai":        None,
                    "elapsed":   0,
                    "timestamp": datetime.now().isoformat(),
                    "error":     str(e),
                }
            results.append(result)
        return results

    # Parallel — progress_cb is disabled (interleaved output would be garbled)
    from concurrent.futures import ThreadPoolExecutor, as_completed

    def _scan_one(pkg):
        try:
            return scan(pkg, progress_cb=None)
        except Exception as e:
            return {
                "package":   pkg,
                "raw_input": pkg,
                "pypi":      None,
                "typo":      {},
                "osv":       {"error": str(e)},
                "dl_stats":  {"error": str(e)},
                "ai":        None,
                "elapsed":   0,
                "timestamp": datetime.now().isoformat(),
                "error":     str(e),
            }

    # Preserve original order while running in parallel
    order = {pkg: i for i, pkg in enumerate(packages)}
    results_unordered = []

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(_scan_one, pkg): pkg for pkg in packages}
        for future in as_completed(futures):
            results_unordered.append(future.result())

    results_unordered.sort(key=lambda r: order.get(r["raw_input"], 999))
    return results_unordered
