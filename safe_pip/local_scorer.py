"""
Local rule-based risk scorer — drop-in replacement for the Claude API call.

Produces the exact same output dict as call_ai() using only the data already
collected by the scan pipeline (PyPI metadata, typosquat, OSV, download stats,
static analysis).  No API key or network call required.

Score bands:
  0-19   LOW    → INSTALL  (safe to install)
  20-64  MEDIUM → WARN     (review findings before installing)
  65+    HIGH   → BLOCK    (do not install)

Score composition (0-100):
  - Not on PyPI                   → +55 (floor at 80)
  - Known threat DB hit           → +60 (floor at 85)
  - Likely typosquat (≥75% sim)   → +40 (floor at 75)
  - Active critical CVEs          → +20 each (cap at +40); floor score at 65
  - Active high CVEs              → +12 each (cap at +24); floor score at 35
  - Active medium CVEs            → +6  each (cap at +12); floor score at 20
  - Yanked latest release         → +30
  - Static high finding           → +10 each (cap at +20)
  - Static medium finding         → +5  each (cap at +10)
  - Age < 0.25 years              → +15
  - Age < 1 year                  → +8
  - Single release                → +15 (+ floor at 31 = always at least WARN)
  - No homepage                   → +3
  - No license                    → +3
  - Download tier "very_low"      → +10
  - Download tier "low"           → +5
  - Major trusted package         → –20 (floor at 0)
  - Age > 5 years + many releases → –5 (reputation bonus)
"""

from __future__ import annotations

from typing import Optional

# ---------------------------------------------------------------------------
# Well-known trusted packages that should always score very low
# ---------------------------------------------------------------------------

_TRUSTED = frozenset([
    "numpy", "pandas", "scipy", "matplotlib", "requests", "urllib3",
    "django", "flask", "fastapi", "click", "rich", "pyyaml", "setuptools",
    "pip", "wheel", "build", "twine", "pytest", "black", "flake8", "ruff",
    "mypy", "pylint", "isort", "coverage", "tox", "pre-commit",
    "cryptography", "certifi", "pyjwt", "bcrypt", "passlib",
    "sqlalchemy", "alembic", "psycopg2", "pymysql", "pymongo", "redis",
    "boto3", "botocore", "pillow", "lxml", "beautifulsoup4", "pydantic",
    "httpx", "aiohttp", "starlette", "celery", "kombu", "anthropic",
    "openai", "torch", "tensorflow", "transformers", "scikit-learn",
    "tensorflow-gpu", "tensorflow-cpu", "tensorflow-intel",
    "tensorflow-macos", "tensorflow-metal", "tensorflow-text",
    "jinja2", "markupsafe", "packaging", "attrs", "six", "typing-extensions",
    "python-dateutil", "pytz", "tzdata", "charset-normalizer", "idna",
])

# Known dangerous / abandoned packages.
# Each entry: (score_penalty, min_verdict, cve_ids, reason)
# score_penalty is added to the running score (guaranteed to push into WARN/BLOCK).
# min_verdict enforces a floor even if other signals are low.
_KNOWN_DANGEROUS: dict[str, tuple[int, str, list[str], str]] = {
    # format: pkg_name: (score_penalty, verdict, [cve_ids], reason)
    "pycrypto": (
        60, "BLOCK",
        ["CVE-2013-7459", "CVE-2018-6594"],
        "Abandoned since 2014; multiple unpatched CVEs. Use pycryptodome instead.",
    ),
    "insecure-package": (
        80, "BLOCK", [], "Test package — intentionally insecure.",
    ),
    "pickle5": (
        20, "WARN", [], "Pickle deserialization is unsafe with untrusted data.",
    ),
    "pydes": (
        55, "BLOCK", [], "DES is a cryptographically broken cipher; package abandoned.",
    ),
    "pycryptodome": (
        0, "INSTALL", [], "",   # safe replacement — no penalty
    ),
    # ── Insecure crypto ───────────────────────────────────────────────────────
    "ecdsa": (
        30, "WARN", [],
        "Pure-Python ECDSA with no constant-time guarantees; vulnerable to timing attacks. "
        "Use cryptography or coincurve instead.",
    ),
    "rsa": (
        25, "WARN", ["CVE-2020-25658"],
        "Pure-Python RSA; CVE-2020-25658 (Bleichenbacher oracle). "
        "Use cryptography library instead.",
    ),
    "pyjwt": (
        0, "INSTALL", [], "",   # pyjwt itself is fine — just noting it's in threat feed as target
    ),
    # ── Known malicious (confirmed campaigns) ────────────────────────────────
    "colourama": (
        100, "BLOCK", [], "Confirmed typosquat of colorama; steals credentials.",
    ),
    "python3-dateutil": (
        100, "BLOCK", [], "Typosquat of python-dateutil; confirmed malicious.",
    ),
    "ascii2text": (
        100, "BLOCK", [], "Confirmed malicious — deploys Discord token stealer.",
    ),
    "ultrarequests": (
        100, "BLOCK", [], "Confirmed malicious — typosquat of requests with info-stealer payload.",
    ),
    "xmrig": (
        100, "BLOCK", [], "Confirmed malicious — cryptominer dropper.",
    ),
    "discordspy": (
        100, "BLOCK", [], "Confirmed malicious — Discord token/credential stealer.",
    ),
    "pptest": (
        100, "BLOCK", [], "Confirmed malicious — exfiltrates environment variables.",
    ),
}



def _clamp(value: int, lo: int = 0, hi: int = 100) -> int:
    return max(lo, min(hi, value))


def score(
    pkg: str,
    pypi: Optional[dict],
    typo: dict,
    osv_result: Optional[dict] = None,
    dl_stats: Optional[dict] = None,
    static_result: Optional[dict] = None,
) -> dict:
    """
    Compute a risk score and return a dict matching the call_ai() contract:

        score, verdict, decision, decision_reason,
        download_estimate, known_cves, trust_score,
        metrics{code_risk, reputation, typosquat, dependency, maintenance},
        findings[{level, category, text}],
        analysis, recommendation
    """
    findings: list[dict] = []
    s = 0  # running score accumulator

    norm_pkg = _normalise(pkg)
    is_trusted  = norm_pkg in _TRUSTED

    # ── Known dangerous / abandoned package ──────────────────────────────────
    danger_info = _KNOWN_DANGEROUS.get(norm_pkg)
    if danger_info:
        penalty, min_verdict, cve_ids, reason = danger_info
        if penalty > 0:
            s += penalty
            s = max(s, 31)  # floor at 31 so it can't stay in LOW (≤30)
            cve_str = ", ".join(cve_ids) if cve_ids else ""
            finding_text = reason
            if cve_str:
                finding_text += f" Known CVEs: {cve_str}."
            findings.append({
                "level": "high",
                "category": "Known Vulnerability",
                "text": finding_text,
            })

    # ── Not on PyPI ──────────────────────────────────────────────────────────
    if pypi is None:
        s += 55
        s = max(s, 80)
        findings.append({
            "level": "high",
            "category": "Supply Chain",
            "text": f"'{pkg}' is not found on PyPI — highly suspicious",
        })

    # ── Known threat ─────────────────────────────────────────────────────────
    if typo.get("known_threat"):
        ti = typo.get("threat_info") or {}
        s += 60
        s = max(s, 85)
        target = ti.get("target", "a known package")
        findings.append({
            "level": "high",
            "category": "Supply Chain",
            "text": f"Confirmed threat: {ti.get('type', 'malicious')} targeting '{target}'",
        })

    # ── Likely typosquat ─────────────────────────────────────────────────────
    elif typo.get("likely_typosquat"):
        sim = typo.get("highest_similarity", 0)
        legit = typo.get("similar_legit_package", "a known package")
        s += 40
        s = max(s, 75)
        findings.append({
            "level": "high",
            "category": "Supply Chain",
            "text": f"Name is {sim}% similar to '{legit}' — likely typosquat",
        })

    # ── CVE / OSV data ───────────────────────────────────────────────────────
    known_cves = 0

    # Start with any CVEs from the KNOWN_DANGEROUS database
    danger_cve_ids: list[str] = []
    if danger_info:
        _, _, danger_cve_ids, _ = danger_info
        known_cves = len(danger_cve_ids)

    if osv_result and not osv_result.get("error"):
        crit  = osv_result.get("critical", 0)
        high  = osv_result.get("high", 0)
        med   = osv_result.get("medium", 0)
        active = osv_result.get("active", 0)
        cve_ids = osv_result.get("cve_ids", [])
        # Merge with KNOWN_DANGEROUS CVEs, deduplicated
        all_cve_ids = list(dict.fromkeys(danger_cve_ids + cve_ids))
        known_cves = len(all_cve_ids)

        delta_crit = min(crit * 20, 40)
        delta_high = min(high * 12, 24)
        delta_med  = min(med  *  6, 12)
        s += delta_crit + delta_high + delta_med

        if crit > 0:
            findings.append({
                "level": "high",
                "category": "CVE",
                "text": f"{crit} critical CVE(s) — {', '.join(all_cve_ids[:3]) or 'see OSV'}",
            })
        if high > 0:
            findings.append({
                "level": "high",
                "category": "CVE",
                "text": f"{high} high-severity CVE(s) affecting this package",
            })
        if med > 0:
            findings.append({
                "level": "medium",
                "category": "CVE",
                "text": f"{med} medium-severity CVE(s) known",
            })
        if active > 0 and (crit + high + med) == 0:
            findings.append({
                "level": "medium",
                "category": "CVE",
                "text": f"{active} active vulnerabilities in current version",
            })

    # ── Yanked ───────────────────────────────────────────────────────────────
    if pypi and pypi.get("yanked"):
        s += 30
        findings.append({
            "level": "high",
            "category": "Maintenance",
            "text": "Latest release has been yanked (withdrawn by author or PyPI admins)",
        })

    # ── Static + code scan + release findings ───────────────────────────────
    if static_result and not static_result.get("error"):
        all_static = static_result.get("findings", [])
        critical_static = [f for f in all_static if f.get("severity") == "critical"]
        high_static     = [f for f in all_static if f.get("severity") == "high"]
        medium_static   = [f for f in all_static if f.get("severity") == "medium"]
        s += min(len(critical_static) * 30, 60)   # critical code findings hit hard
        s += min(len(high_static)     * 10, 20)
        s += min(len(medium_static)   *  5, 10)

        # Determine if this package has significant real-world usage.
        # High-download packages are almost certainly not malware even if they
        # use subprocess, ctypes, sockets etc. (scapy, paramiko, impacket…)
        dl_tier = (dl_stats or {}).get("tier", "")
        rep_signal = (dl_stats or {}).get("reputation_signal", 0)
        release_count = (pypi or {}).get("release_count", 0)
        age_years = (pypi or {}).get("age_years", 0) or 0
        # A package is "popular/established" if:
        #   - download tier is high or medium (when stats are available), OR
        #   - reputation signal ≥ 70 (from our heuristic scorer), OR
        #   - ≥30 releases (long-maintained project), OR
        #   - ≥5 years old with ≥10 releases (established, just not huge)
        is_popular = (
            is_trusted
            or dl_tier in ("high", "medium")
            or rep_signal >= 70
            or release_count >= 30
            or (age_years >= 4 and release_count >= 10)  # 4yr instead of 5yr
        )

        # Known-safe patterns to suppress for trusted/popular packages
        _BENIGN_PATTERNS = [
            "os.system",        # chmod/make/build calls in build scripts
            "ctypes",           # legitimate low-level Windows/Unix APIs
            "winreg",           # Windows registry access in platform utils
            "subprocess",       # build tools, test runners, locale queries
            "compile(",         # Python's built-in compile() — not obfuscation
            "compile(expression", # ImageMath-style expression compilers
            "<string>",         # compile("<string>") is Python built-in math eval
            "7.9.2",            # PDF spec version numbers misread as IPs
            "locale",           # locale system calls in i18n libraries
            "quant_cmd",        # image quantization tools
            "akiaaqaaaaaabaaham0a",  # pillow test credential — not real
            "socket.connect",   # expected in networking/security tools
            "socket.create_connection",
            "popen",            # build systems, CI tools
        ]

        # Category label remapping: security/networking tools use these
        # legitimately — don't call it "Install hook abuse", call it what it is.
        _LABEL_REMAP = {
            "Install hook abuse":    "Sensitive system call",
            "Outbound network":      "Network connectivity",
            "Data exfiltration":     "Environment variable access",
        }

        for f in critical_static:
            findings.append({"level": "high",   "category": "Code", "text": f.get("text", "")})
        for f in high_static:
            text = f.get("text", "")
            # Suppress noisy but common-in-legitimate-packages patterns for trusted/popular pkgs
            if is_popular and any(p in text.lower() for p in _BENIGN_PATTERNS):
                s = max(0, s - 10)   # undo the scoring contribution
                continue
            # Remap misleading category labels for popular packages
            cat = f.get("category", "Code")
            if is_popular:
                cat = _LABEL_REMAP.get(cat, cat)
            # Downgrade level to medium for popular packages so the displayed finding
            # severity is consistent with the low overall score.
            level = "medium" if is_popular else "high"
            findings.append({"level": level, "category": cat, "text": text})
        for f in medium_static:
            text = f.get("text", "")
            if is_popular and any(p in text.lower() for p in _BENIGN_PATTERNS):
                s = max(0, s - 5)
                continue
            cat = f.get("category", "Code")
            if is_popular:
                cat = _LABEL_REMAP.get(cat, cat)
            findings.append({"level": "medium", "category": cat, "text": text})

        # INFO findings — shown but never scored
        info_static = [f for f in all_static if f.get("severity") == "info"]
        for f in info_static[:2]:
            findings.append({"level": "low", "category": "Info", "text": f.get("text", "")})

    # ── Package age ──────────────────────────────────────────────────────────
    age = (pypi or {}).get("age_years")
    if age is not None:
        if age < 0.25:
            s += 15
            findings.append({
                "level": "medium",
                "category": "Reputation",
                "text": f"Package is only {round(age * 12, 1)} months old — very new",
            })
        elif age < 1.0:
            s += 8
            findings.append({
                "level": "medium",
                "category": "Reputation",
                "text": f"Package is less than 1 year old ({round(age * 12, 1)} months)",
            })

    # ── Release count ────────────────────────────────────────────────────────
    release_count = (pypi or {}).get("release_count", 0)
    if release_count == 1:
        s += 15
        findings.append({
            "level": "medium",
            "category": "Maintenance",
            "text": "Only 1 release ever published — brand-new or abandoned package",
        })
        # Compound: no source repository (homepage is GitHub/GitLab) makes it worse
        homepage = (pypi or {}).get("homepage") or ""
        has_repo = any(h in homepage.lower() for h in ["github", "gitlab", "bitbucket", "codeberg"])
        if not has_repo:
            s += 10
            findings.append({
                "level": "medium",
                "category": "Supply Chain",
                "text": "Single release with no source repository — cannot audit provenance",
            })
        # Floor: single-release packages always get at least WARN
        # (they cannot have established a reputation yet)
        s = max(s, 31)

    # ── Metadata quality ────────────────────────────────────────────────────
    if pypi:
        if not pypi.get("homepage"):
            s += 3
            findings.append({
                "level": "low",
                "category": "Reputation",
                "text": "No homepage URL — reduces auditability",
            })
        lic = (pypi.get("license") or "").lower()
        if not lic or lic in ("not specified", "unknown", "other"):
            s += 3
            findings.append({
                "level": "low",
                "category": "Reputation",
                "text": "No license specified",
            })

    # ── Download tier ────────────────────────────────────────────────────────
    dl_tier = (dl_stats or {}).get("tier", "unknown")
    if dl_tier == "very_low":
        s += 10
        findings.append({
            "level": "medium",
            "category": "Reputation",
            "text": "Very low download count — uncommon package with limited community scrutiny",
        })
    elif dl_tier == "low":
        s += 5
        findings.append({
            "level": "low",
            "category": "Reputation",
            "text": "Below-average download count",
        })

    # ── Trusted package bonus ────────────────────────────────────────────────
    if is_trusted:
        s -= 20
        findings.append({
            "level": "low",
            "category": "Reputation",
            "text": f"'{pkg}' is a well-known, widely-trusted PyPI package",
        })

    # ── Long-standing reputation bonus ──────────────────────────────────────
    if age is not None and age > 5 and release_count >= 10:
        s -= 5

    # ── CVE floor: packages with active CVEs must score into the correct band ──
    # The floor is set above the LOW/MEDIUM boundary (20) so that a CVE always
    # produces at least a WARN, and above the MEDIUM/HIGH boundary (65) for
    # critical CVEs so they produce at least a BLOCK.
    #
    # Bands (after this fix):
    #   0-19  → LOW    / INSTALL  (safe packages)
    #   20-64 → MEDIUM / WARN     (review needed)
    #   65+   → HIGH   / BLOCK    (do not install)
    #
    # CVE minimums aligned to those bands:
    #   ≥1 critical CVE → floor 65 (HIGH/BLOCK — critical CVE always blocks)
    #   ≥1 high CVE     → floor 35 (MEDIUM/WARN — safely above LOW threshold of 19)
    #   ≥1 medium CVE   → floor 20 (MEDIUM/WARN — lowest WARN score)
    #   any CVE         → floor  5 (not 0, even for very trusted packages)
    if known_cves > 0:
        if (osv_result or {}).get("critical", 0) >= 1:
            s = max(s, 65)   # critical → always BLOCK
        elif (osv_result or {}).get("high", 0) >= 1:
            s = max(s, 35)   # high     → always WARN (>19 threshold)
        elif (osv_result or {}).get("medium", 0) >= 1:
            s = max(s, 20)   # medium   → always WARN (≥20 threshold)
        else:
            s = max(s, 5)    # low/informational CVE → at least visible

    # ── Clamp and derive verdict / decision ──────────────────────────────────
    # Re-apply KNOWN_DANGEROUS floor here, AFTER all reputation bonuses, so that
    # a long-standing-reputation bonus (−5) cannot pull a dangerous package back
    # below the WARN threshold.  The local_scorer WARN band starts at 20; the
    # policy threshold_warn is 30; we floor at 31 to guarantee WARN from both.
    if danger_info and danger_info[0] > 0:
        s = max(s, 31)

    s = _clamp(s)

    if s <= 19:
        verdict  = "LOW"
        decision = "INSTALL"
    elif s <= 64:
        verdict  = "MEDIUM"
        decision = "WARN"
    else:
        verdict  = "HIGH"
        decision = "BLOCK"

    # Enforce minimum verdict for known-dangerous packages
    if danger_info:
        _, min_verdict, _, _ = danger_info
        _VERDICT_RANK = {"INSTALL": 0, "LOW": 0, "WARN": 1, "BLOCK": 2}
        _VERDICT_FROM_DECISION = {"INSTALL": "LOW", "WARN": "MEDIUM", "BLOCK": "HIGH"}
        if _VERDICT_RANK.get(decision, 0) < _VERDICT_RANK.get(min_verdict, 0):
            decision = min_verdict
            verdict  = _VERDICT_FROM_DECISION.get(min_verdict, verdict)

    # ── Decision reason (short) ──────────────────────────────────────────────
    if not findings:
        reason = "No risk signals detected"
    else:
        # Pick the highest-severity non-Info finding, truncated to ~15 words.
        # Info findings (category="Info") are diagnostic details — things like
        # "Network call in __init__.py: requests.get(" inside the requests package
        # itself.  They must never surface as the top-level decision reason.
        priority = {"high": 0, "medium": 1, "low": 2}
        scoreable = [f for f in findings if f.get("category") != "Info"]
        candidates = scoreable if scoreable else findings
        top = sorted(candidates, key=lambda f: priority.get(f["level"], 9))[0]
        words = top["text"].split()
        reason = " ".join(words[:15])

    # ── Download estimate ────────────────────────────────────────────────────
    dl_human = (dl_stats or {}).get("human", "unknown")

    # ── Trust score (inverse of risk, capped 0-100) ──────────────────────────
    trust_score = _clamp(100 - s)

    # ── Sub-metrics (each 0-100, best-effort) ───────────────────────────────
    code_risk    = _clamp(
        (osv_result or {}).get("critical", 0) * 25
        + (osv_result or {}).get("high", 0) * 15
        + (osv_result or {}).get("medium", 0) * 8
    )
    reputation   = _clamp(100 - s) if is_trusted else _clamp(
        50
        - (20 if dl_tier == "very_low" else 0)
        - (10 if dl_tier == "low" else 0)
        + (10 if (age or 0) > 3 else 0)
    )
    typosquat_m  = _clamp(typo.get("highest_similarity", 0) if typo.get("likely_typosquat") else 0)
    dependency_m = _clamp(min(len((pypi or {}).get("requires_dist") or []) * 8, 80))
    maintenance_m = _clamp(
        (30 if release_count == 1 else 0)
        + (30 if (pypi or {}).get("yanked") else 0)
        + (20 if (age or 99) < 0.25 else 0)
    )

    # ── 2-3 sentence analysis ────────────────────────────────────────────────
    high_count = sum(1 for f in findings if f["level"] == "high")
    pkg_on_pypi = pypi is not None and bool((pypi or {}).get("version"))

    if high_count >= 2 and s >= 31:
        # Only mention CVE count when we actually have PyPI/OSV data
        cve_clause = f" with {known_cves} known CVE(s)" if (pkg_on_pypi and known_cves >= 0) else ""
        analysis = (
            f"Package '{pkg}' shows multiple high-severity risk signals. "
            f"Risk score {s}/100{cve_clause}. "
            f"Installation is not recommended without careful review."
        )
    elif high_count >= 1 and s < 31:
        # High findings present but overall score is still low — package is likely
        # legitimate but warrants a note (e.g. scapy with expected syscalls)
        analysis = (
            f"'{pkg}' contains advanced capabilities typical of its purpose "
            f"(score {s}/100). The flagged behaviors are expected for this type of package "
            f"but warrant review if installing from an untrusted source."
        )
    elif s <= 15 and is_trusted:
        analysis = (
            f"'{pkg}' is a well-established, widely-used package with a strong "
            f"security track record. Risk score is {s}/100. Safe to install."
        )
    elif s <= 30:
        analysis = (
            f"'{pkg}' presents low risk (score {s}/100). "
            f"No critical signals detected in metadata, CVE databases, or typosquat checks."
        )
    elif s <= 65:
        analysis = (
            f"'{pkg}' presents medium risk (score {s}/100). "
            f"Some signals warrant attention before installing. "
            f"Review the findings and proceed with caution."
        )
    else:
        analysis = (
            f"'{pkg}' presents high risk (score {s}/100). "
            f"One or more serious threat signals detected. "
            f"Blocking installation is strongly advised."
        )

    recommendation = (
        "Safe to install."                  if decision == "INSTALL" else
        "Review findings before installing." if decision == "WARN"    else
        "Do not install this package."
    )
    # Never say "Safe to install" when high-severity findings exist — that
    # contradicts the detailed finding text (e.g. scapy showing subprocess.Popen
    # as "Install hook abuse" then saying "Safe to install" is confusing).
    if high_count >= 1 and recommendation == "Safe to install.":
        recommendation = "Review findings before installing."

    # Ensure at least one finding
    if not findings:
        findings.append({
            "level": "low",
            "category": "Reputation",
            "text": "No risk signals detected in metadata, CVE data, or name analysis",
        })

    return {
        "score":            s,
        "verdict":          verdict,
        "decision":         decision,
        "decision_reason":  reason,
        "download_estimate": dl_human,
        "known_cves":       known_cves,
        "trust_score":      trust_score,
        "known_dangerous":  bool(danger_info and danger_info[0] > 0),
        "metrics": {
            "code_risk":    code_risk,
            "reputation":   reputation,
            "typosquat":    typosquat_m,
            "dependency":   dependency_m,
            "maintenance":  maintenance_m,
        },
        "findings":         findings,
        "analysis":         analysis,
        "recommendation":   recommendation,
    }


def _normalise(name: str) -> str:
    import re
    return re.sub(r"[-_.]+", "-", name.lower()).strip("-")
