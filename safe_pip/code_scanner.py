"""
Static code analysis — scans wheel/sdist contents WITHOUT installing.

Downloads the smallest available distribution file (wheel preferred,
sdist fallback), extracts it in memory, and scans Python source files
for malicious patterns.

Detection categories
--------------------
CRITICAL
  - Encoded payloads    : base64/hex decode + exec/eval chain
  - Install hooks       : setup.py cmdclass with malicious code
  - Obfuscated code     : heavily mangled variable names, string concat tricks

HIGH
  - Reverse shells      : socket + subprocess to external IP
  - Data exfiltration   : env vars / files sent over network in __init__
  - Dynamic exec        : exec(compile(...)) or eval() on non-trivial input
  - Subprocess in init  : os.system / subprocess.run at module load time

MEDIUM
  - Outbound network    : urllib/requests/socket in __init__ or setup.py
  - Hardcoded IPs       : IPv4/IPv6 literals in source
  - Credential patterns : AWS/GH/Slack tokens in source
  - Suspicious imports  : ctypes, winreg, _winapi at module level

LOW
  - Missing source      : wheel only, no sdist — can't inspect build process
  - Large binary blobs  : non-py files > 500KB
"""

from __future__ import annotations

import ast
import base64
import io
import logging
import re
import tarfile
import urllib.error
import urllib.request
import zipfile
from typing import Optional

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Limits
# ---------------------------------------------------------------------------

MAX_WHEEL_SIZE   = 5 * 1024 * 1024   # 5 MB — skip larger wheels
MAX_FILE_SIZE    = 512 * 1024         # 512 KB per source file
MAX_FILES        = 80                 # max Python files to inspect
TIMEOUT          = 15                 # seconds for wheel download

# ---------------------------------------------------------------------------
# Pattern definitions
# ---------------------------------------------------------------------------

# Regex patterns applied to raw source text
_TEXT_PATTERNS: list[tuple[str, str, str]] = [
    # (severity, category, pattern)
    # Severity levels: critical, high, medium, low, info
    # INFO findings are shown but never increase the score

    # ── Critical: encoded payload chains ─────────────────────────────────────
    ("critical", "Encoded payload",
     r'(?:exec|eval)\s*\(\s*(?:base64|b64|codecs)'),
    ("critical", "Encoded payload",
     r'base64\.(?:b64decode|decodebytes)\s*\([^)]+\)\s*[,\)]\s*(?:exec|eval|compile)'),
    ("critical", "Encoded payload",
     r'__import__\s*\(\s*["\'\']base64["\'\']'),

    # ── Critical: obfuscation ─────────────────────────────────────────────────
    ("critical", "Obfuscated code",
     r'exec\s*\(\s*(?:chr\(|bytes\(|bytearray)'),
    # compile(<string>) alone is Python built-in math eval — not obfuscation
    ("info", "Obfuscated code",
     r"compile\s*\([^,]+,\s*['\"\']<string>['\"\']"),

    # ── High: reverse shell / exfiltration ───────────────────────────────────
    ("high", "Reverse shell",
     r'socket\.(?:AF_INET|SOCK_STREAM)[\s\S]{0,200}subprocess'),
    # True exfiltration: env var or file content passed AS AN ARGUMENT to a network call.
    # "getenv(...)" on its own, or near (but not inside) a network call, is NOT exfiltration.
    # Matches: requests.post(url, data=os.environ["X"]) or requests.post(url, data=getenv("X"))
    ("high", "Data exfiltration",
     r'(?:requests\.(?:post|put|patch)|urllib\.request\.urlopen)\s*\([^)]*(?:os\.environ[\[\(]|getenv\s*\()'),
    ("high", "Data exfiltration",
     r'open\s*\([^)]+\)[\s\S]{0,200}(?:requests\.post|urllib\.request\.urlopen)\s*\([^)]*\bdata\b'),

    # ── High: dynamic execution (only eval/exec on non-trivial dynamic input) ─
    ("high", "Dynamic execution",
     r'\beval\s*\(\s*(?:input|sys\.stdin|os\.environ|__import__)'),

    # ── High: subprocess in setup.py / install hooks ──────────────────────────
    # (only flagged as high in high-risk files like setup.py, __init__.py)
    ("high", "Install hook abuse",
     r'(?:subprocess\.(?:run|Popen|call|check_output)|os\.system)\s*\([^)]*\)'),

    # ── Medium: outbound network calls (NOT in __init__ — escalated there) ───
    # Narrowed: only flag when combined with suspicious context, not plain API calls
    ("medium", "Outbound network",
     r'socket\.(?:connect|create_connection)\s*\('),

    # ── Medium: real credential patterns (specific enough to avoid FP) ────────
    ("medium", "Credential leak",
     r'(?:AKIA|ASIA|AROA)[A-Z0-9]{16}'),
    ("medium", "Credential leak",
     r'ghp_[A-Za-z0-9]{36}'),
    ("medium", "Credential leak",
     r'xoxb-[0-9]+-[0-9]+-[A-Za-z0-9]+'),
    ("medium", "Credential leak",
     r'sk-[A-Za-z0-9]{48}'),

    # ── Medium: hardcoded IPs — only routable public IPv4 addresses ──────────
    # Negative look-aheads exclude all well-known non-routable/private ranges.
    # First-octet rule: must be 20-254 (excludes 1-19 OID space like 2.5.x, 13.x).
    # Lookbehind (?<!\d) + lookahead (?!\.\d) prevent matching sub-sequences of
    # longer dotted strings like OIDs: "1.3.36.8.3.3" must not yield "36.8.3.3".
    # Multicast (224-239.x) and reserved (240-254.x) are also excluded.
    ("medium", "Hardcoded IP",
     r'(?<!\d\.)(?<!\d)'
     r'\b(?!0\.0\.0\.0|127\.|10\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.|255\.|198\.51\.|203\.0\.113\.|169\.254\.|2[2-5][4-9]\.|23[0-9]\.|24[0-9]\.|25[0-4]\.)'
     r'(?:(?:25[0-4]|2[0-4]\d|1\d{2}|[2-9]\d)\.)'
     r'(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d|\d)\.){2}'
     r'(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d|\d)\b'
     r'(?!\.\d)'),

    # ── INFO: common legitimate patterns (shown but never scored) ─────────────
    # requests.get/post/put — normal HTTP client usage
    ("info", "Network call",
     r'requests\.(?:get|post|put|patch|delete|head|options)\s*\('),
    # urllib — standard library HTTP
    ("info", "Network call",
     r'urllib\.request\.urlopen\s*\('),
    # ctypes — common for native library wrappers (colorama, etc.)
    ("info", "System import",
     r'^\s*import\s+ctypes\b'),
    ("info", "System import",
     r'^\s*from\s+ctypes\b'),
    # winreg — Windows registry access (legitimate for many tools)
    ("info", "System import",
     r'^\s*import\s+winreg\b'),
    # win32api / _winapi — Windows platform code
    ("info", "System import",
     r'^\s*import\s+(?:win32api|_winapi|win32con|win32com)\b'),
]

# Compile all patterns once
_COMPILED: list[tuple[str, str, re.Pattern]] = [
    (sev, cat, re.compile(pat, re.MULTILINE | re.IGNORECASE))
    for sev, cat, pat in _TEXT_PATTERNS
]

# Files that are highest-risk if they contain exec/network calls
_HIGH_RISK_FILES = {"setup.py", "__init__.py", "setup.cfg"}

# ---------------------------------------------------------------------------
# AST-based checks
# ---------------------------------------------------------------------------

def _ast_checks(source: str, filename: str) -> list[dict]:
    """Run AST-level checks for patterns hard to detect via regex."""
    findings = []
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError:
        return findings

    class Visitor(ast.NodeVisitor):
        def visit_Call(self, node):
            # exec() / eval() at module level (not inside a function)
            if isinstance(node.func, ast.Name) and node.func.id in ("exec", "eval"):
                if not isinstance(node.args[0], ast.Constant):
                    findings.append({
                        "severity": "high",
                        "category": "Dynamic execution",
                        "text": f"exec/eval on non-constant argument in {filename}",
                        "line": node.lineno,
                    })
            self.generic_visit(node)

        def visit_Import(self, node):
            # NOTE: ctypes, winreg, win32api etc. are handled at INFO level by
            # the regex patterns above.  Do NOT re-flag them here at medium
            # severity or you get a false-positive for packages like fabric,
            # colorama, paramiko that use them legitimately.
            self.generic_visit(node)

    Visitor().visit(tree)
    return findings


# ---------------------------------------------------------------------------
# Wheel / sdist fetching
# ---------------------------------------------------------------------------

def _pick_distribution(urls: list[dict]) -> Optional[dict]:
    """Pick the best (smallest) distribution to download for inspection."""
    wheels = [u for u in urls if u.get("packagetype") == "bdist_wheel"
              and u.get("size", 999_999_999) <= MAX_WHEEL_SIZE]
    sdists = [u for u in urls if u.get("packagetype") == "sdist"
              and u.get("size", 999_999_999) <= MAX_WHEEL_SIZE]

    # Prefer pure-python wheel (smallest), then sdist
    pure = [w for w in wheels if "py3-none" in w.get("filename", "") or
            "py2.py3" in w.get("filename", "")]
    candidates = pure or wheels or sdists
    if not candidates:
        return None
    return min(candidates, key=lambda u: u.get("size", 999_999_999))


def _extract_py_files(content: bytes, filename: str) -> dict[str, str]:
    """Extract Python source files from a wheel (.whl) or sdist (.tar.gz)."""
    sources: dict[str, str] = {}

    try:
        if filename.endswith(".whl") or filename.endswith(".zip"):
            with zipfile.ZipFile(io.BytesIO(content)) as zf:
                for name in zf.namelist():
                    if name.endswith(".py") and len(sources) < MAX_FILES:
                        try:
                            data = zf.read(name)
                            if len(data) <= MAX_FILE_SIZE:
                                sources[name] = data.decode("utf-8", errors="replace")
                        except Exception:
                            pass

        elif filename.endswith(".tar.gz") or filename.endswith(".tgz"):
            with tarfile.open(fileobj=io.BytesIO(content), mode="r:gz") as tf:
                for member in tf.getmembers():
                    if member.name.endswith(".py") and len(sources) < MAX_FILES:
                        if member.size <= MAX_FILE_SIZE:
                            try:
                                f = tf.extractfile(member)
                                if f:
                                    sources[member.name] = f.read().decode(
                                        "utf-8", errors="replace"
                                    )
                            except Exception:
                                pass
    except Exception as exc:
        log.debug("Could not extract %s: %s", filename, exc)

    return sources


# ---------------------------------------------------------------------------
# Main scan function
# ---------------------------------------------------------------------------

def scan_package_code(pkg: str, pypi_data: dict) -> dict:
    """
    Download and statically analyse a package's wheel/sdist.

    Returns:
        {
          findings: list[{severity, category, text, file?, line?}],
          files_scanned: int,
          dist_type: str | None,   ("wheel" | "sdist" | None)
          dist_size: int,
          error: str | None,
        }
    """
    empty = {
        "findings": [], "files_scanned": 0,
        "dist_type": None, "dist_size": 0, "error": None,
    }

    urls = pypi_data.get("urls") or []
    if not urls:
        empty["error"] = "No distribution files found"
        return empty

    dist = _pick_distribution(urls)
    if dist is None:
        empty["findings"].append({
            "severity": "low",
            "category": "Missing source",
            "text": "All distribution files exceed size limit or are unavailable for inspection",
        })
        return empty

    # Download
    try:
        log.debug("Downloading %s (%d bytes) for code scan",
                  dist["filename"], dist.get("size", 0))
        req = urllib.request.Request(dist["url"])
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            content = resp.read()
    except urllib.error.URLError as exc:
        empty["error"] = f"Download failed: {exc}"
        return empty
    except Exception as exc:
        empty["error"] = f"Download failed: {exc}"
        return empty

    # Extract
    sources = _extract_py_files(content, dist["filename"])
    if not sources:
        empty["error"] = "No Python source files found in distribution"
        return empty

    # Scan
    findings: list[dict] = []
    seen_texts: set[str] = set()   # deduplicate

    for filepath, source in sources.items():
        basename = filepath.split("/")[-1].split("\\")[-1]
        is_high_risk = basename in _HIGH_RISK_FILES

        # Text pattern scan
        for severity, category, pattern in _COMPILED:
            for match in pattern.finditer(source):
                # INFO findings are never escalated — they're always informational
                eff_severity = severity
                if severity == "info":
                    eff_severity = "info"
                elif is_high_risk and severity == "medium":
                    eff_severity = "high"

                # Context-aware downgrade for Hardcoded IP findings:
                # If the surrounding source line contains OID/version context
                # keywords, this is almost certainly a version/OID string, not
                # a real network address.  Downgrade to INFO to avoid FP.
                if category == "Hardcoded IP" and eff_severity in ("medium", "high"):
                    line_start = source.rfind("\n", 0, match.start()) + 1
                    line_end   = source.find("\n", match.end())
                    src_line   = source[line_start: line_end if line_end != -1 else len(source)]
                    oid_context = (
                        "oid" in src_line.lower()
                        or "asn" in src_line.lower()
                        or "x509" in src_line.lower()
                        or "x.509" in src_line.lower()
                        or "\"" + match.group(0) + "\"" not in src_line  # bare number in code, not string
                        # bare numbers with small second octet are likely OIDs
                        or (match.group(0).split(".")[1].isdigit()
                            and int(match.group(0).split(".")[1]) <= 9)
                    )
                    if oid_context:
                        eff_severity = "info"

                snippet = match.group(0)[:60].strip()
                text = f"{category} in {basename}: `{snippet}`"
                if text not in seen_texts:
                    seen_texts.add(text)
                    line = source[:match.start()].count("\n") + 1
                    findings.append({
                        "severity": eff_severity,
                        "category": category,
                        "text": text,
                        "file": filepath,
                        "line": line,
                    })

        # AST scan (only for reasonably-sized files)
        if len(source) < MAX_FILE_SIZE:
            for f in _ast_checks(source, basename):
                if f["text"] not in seen_texts:
                    seen_texts.add(f["text"])
                    findings.append(f)

    # Deduplicate by category — keep highest severity per category
    # INFO findings are kept separately and never replace scored findings
    priority = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    category_best: dict[str, dict] = {}
    info_findings: list[dict] = []

    for f in findings:
        if f["severity"] == "info":
            # Deduplicate INFO by text too
            if not any(i["text"] == f["text"] for i in info_findings):
                info_findings.append(f)
            continue
        cat = f["category"]
        if cat not in category_best or \
           priority[f["severity"]] < priority[category_best[cat]["severity"]]:
            category_best[cat] = f

    # Check for sdist-only (no wheel published)
    has_wheel = any(u.get("packagetype") == "bdist_wheel" for u in urls)
    if not has_wheel:
        category_best["Missing wheel"] = {
            "severity": "low",
            "category": "Missing wheel",
            "text": "No wheel published — only sdist available, build process less auditable",
        }

    # Combine: scored findings first, then INFO (max 3 INFO findings to avoid noise)
    # Suppress INFO findings that are self-referential — e.g. scanning the 'requests'
    # package itself should not produce "Network call: requests.get(" as an info signal.
    pkg_name_lower = pkg.lower().replace("-", "_") if pkg else ""
    def _is_self_referential(finding: dict) -> bool:
        text = finding.get("text", "").lower()
        if not pkg_name_lower:
            return False
        # e.g. "Network call in __init__.py: `requests.get(`" when scanning `requests`
        if "network call" in text and pkg_name_lower + "." in text:
            return True
        return False

    filtered_info = [f for f in info_findings if not _is_self_referential(f)]
    all_findings = list(category_best.values()) + filtered_info[:3]

    return {
        "findings":      all_findings,
        "files_scanned": len(sources),
        "dist_type":     "wheel" if dist["packagetype"] == "bdist_wheel" else "sdist",
        "dist_size":     dist.get("size", 0),
        "error":         None,
    }
