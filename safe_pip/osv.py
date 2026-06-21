"""
OSV (Open Source Vulnerabilities) database client.

Queries https://api.osv.dev/v1/query for known CVEs / vulnerabilities
affecting a PyPI package. No API key required.

Usage:
    from safe_pip.osv import query
    result = query("requests", version="2.28.0")
    # result["total"]    → int  total vulns found
    # result["active"]   → int  vulns affecting this version
    # result["critical"] → int
    # result["high"]     → int
    # result["cve_ids"]  → list[str]
    # result["vulns"]    → list[dict]  raw OSV records
    # result["error"]    → str | None
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_VULNS_URL = "https://api.osv.dev/v1/vulns/{osv_id}"

# Severity levels in descending order
_SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

# Map CVSS score ranges to severity labels
def _cvss_to_severity(score: float | None) -> str:
    if score is None:
        return "LOW"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def _extract_severity(vuln: dict) -> str:
    """
    Extract the highest severity label from an OSV vulnerability record.
    OSV embeds severity in 'severity' list or inside 'database_specific'.
    """
    # Try OSV severity field (list of {type, score})
    for sev in vuln.get("severity", []):
        sev_type  = sev.get("type", "")
        sev_score = sev.get("score", "")
        if sev_type in ("CVSS_V3", "CVSS_V2"):
            try:
                return _cvss_to_severity(float(sev_score))
            except (ValueError, TypeError):
                # Sometimes score is a vector string like "CVSS:3.1/AV:N/..."
                pass
        # String severity label (e.g. from GitHub Advisory)
        if sev_score in _SEVERITY_ORDER:
            return sev_score

    # Try database_specific.severity (GitHub / PyPA advisories)
    db_sev = (
        vuln.get("database_specific", {}).get("severity", "")
        or vuln.get("database_specific", {}).get("cvss_score", "")
    )
    if isinstance(db_sev, str) and db_sev.upper() in _SEVERITY_ORDER:
        return db_sev.upper()
    if isinstance(db_sev, (int, float)):
        return _cvss_to_severity(float(db_sev))

    return "LOW"


def _extract_cve_ids(vuln: dict) -> list[str]:
    """Pull CVE-* identifiers out of aliases and related fields."""
    ids: list[str] = []
    for alias in vuln.get("aliases", []):
        if alias.startswith("CVE-"):
            ids.append(alias)
    # Some OSV records put CVEs in related[]
    for related in vuln.get("related", []):
        if related.startswith("CVE-") and related not in ids:
            ids.append(related)
    return ids


def _version_affected(vuln: dict, version: str | None) -> bool:
    """
    Check if the given version string appears in any affected.ranges or
    versions lists. Returns False if version is None — we only count a
    vuln as active when we can confirm it with a real version string.
    Returning True for unknown versions caused false positives on packages
    that don't exist on PyPI (no version available).
    """
    if version is None:
        return False

    for affected in vuln.get("affected", []):
        # Exact version list
        if version in affected.get("versions", []):
            return True
        # Range-based check (simplified: treat as affected if version listed)
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                if event.get("introduced") and not event.get("fixed"):
                    # Open-ended range — assume affected
                    return True
                if event.get("fixed") == version:
                    # Fixed AT this version → not affected
                    return False

    return False


def query(pkg: str, version: str | None = None, timeout: int = 10) -> dict:
    """
    Query OSV for vulnerabilities in a PyPI package.

    Args:
        pkg:     Package name (exact PyPI name).
        version: Optional version string to check for active vulns.
        timeout: HTTP timeout in seconds.

    Returns:
        {
          total:    int,
          active:   int,
          critical: int,
          high:     int,
          medium:   int,
          low:      int,
          cve_ids:  list[str],
          vulns:    list[dict],   # raw OSV records (trimmed)
          error:    str | None,
        }
    """
    payload: dict = {"package": {"name": pkg, "ecosystem": "PyPI"}}
    if version:
        payload["version"] = version

    try:
        body = json.dumps(payload).encode("utf-8")
        req  = urllib.request.Request(
            OSV_QUERY_URL,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.URLError as exc:
        reason = str(exc.reason) if hasattr(exc, "reason") else str(exc)
        if "timed out" in reason.lower():
            return _error_result("OSV request timed out")
        return _error_result(f"Could not connect to OSV API: {reason}")
    except Exception as exc:
        return _error_result(f"Unexpected error querying OSV: {exc}")

    vulns_raw = data.get("vulns", [])
    if not vulns_raw:
        return {
            "total": 0, "active": 0,
            "critical": 0, "high": 0, "medium": 0, "low": 0,
            "cve_ids": [], "vulns": [], "error": None,
        }

    # ── Exact-name filter ────────────────────────────────────────────────────
    # OSV sometimes returns fuzzy matches. Keep only vulns where at least one
    # affected entry references our exact package name (case-insensitive,
    # normalised: hyphens and underscores treated as equivalent).
    def _norm(s: str) -> str:
        import re
        return re.sub(r"[-_]+", "-", s.lower())

    pkg_norm = _norm(pkg)

    def _vuln_matches_pkg(vuln: dict) -> bool:
        for affected in vuln.get("affected", []):
            af_pkg = affected.get("package", {})
            # Must be PyPI ecosystem
            if af_pkg.get("ecosystem", "").upper() != "PYPI":
                continue
            if _norm(af_pkg.get("name", "")) == pkg_norm:
                return True
        return False

    vulns_raw = [v for v in vulns_raw if _vuln_matches_pkg(v)]

    if not vulns_raw:
        return {
            "total": 0, "active": 0,
            "critical": 0, "high": 0, "medium": 0, "low": 0,
            "cve_ids": [], "vulns": [], "error": None,
        }
    # ────────────────────────────────────────────────────────────────────────

    total     = len(vulns_raw)
    active    = 0
    counts    = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    all_cves: list[str] = []
    trimmed: list[dict] = []

    for vuln in vulns_raw:
        sev = _extract_severity(vuln)
        counts[sev] = counts.get(sev, 0) + 1

        cves = _extract_cve_ids(vuln)
        for c in cves:
            if c not in all_cves:
                all_cves.append(c)

        is_active = _version_affected(vuln, version)
        if is_active:
            active += 1

        trimmed.append({
            "id":       vuln.get("id", ""),
            "summary":  (vuln.get("summary") or "")[:120],
            "severity": sev,
            "cve_ids":  cves,
            "active":   is_active,
        })

    return {
        "total":    total,
        "active":   active,
        "critical": counts["CRITICAL"],
        "high":     counts["HIGH"],
        "medium":   counts["MEDIUM"],
        "low":      counts["LOW"],
        "cve_ids":  all_cves[:10],
        "vulns":    trimmed[:20],   # cap to avoid huge payloads
        "error":    None,
    }


def _error_result(msg: str) -> dict:
    return {
        "total": 0, "active": 0,
        "critical": 0, "high": 0, "medium": 0, "low": 0,
        "cve_ids": [], "vulns": [],
        "error": msg,
    }
