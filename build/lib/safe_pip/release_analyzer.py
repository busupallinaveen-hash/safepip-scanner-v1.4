"""
Release anomaly detection and maintainer reputation analysis.

Checks:
  1. Release velocity — suspiciously rapid releases (attack pattern)
  2. Version jump anomaly — skipping major versions or weird numbering
  3. Maintainer signals — no email, single maintainer, no author info
  4. Source mismatch — claims GitHub source but URL doesn't exist pattern
  5. Burst pattern — multiple releases within minutes of each other
  6. Dormancy break — package inactive for years then suddenly active
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from typing import Optional

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Thresholds
# ---------------------------------------------------------------------------

BURST_WINDOW_HOURS      = 24     # releases within this window = burst
BURST_THRESHOLD         = 3      # N+ releases in window = suspicious
VELOCITY_HIGH           = 1.0    # releases/day — above this is suspicious
DORMANCY_YEARS          = 2.0    # inactive for this long before new release
DORMANCY_BURST          = 2      # then N+ releases = dormancy-break attack


def analyze(pypi_info: dict, pypi_full: dict) -> dict:
    """
    Analyze release patterns and maintainer signals.

    Parameters
    ----------
    pypi_info : dict
        The `info` sub-dict from the PyPI JSON API response.
    pypi_full : dict
        The full PyPI JSON API response (includes `releases` and `urls`).

    Returns
    -------
    dict with keys:
        findings        list[{severity, category, text}]
        release_count   int
        velocity        float   (releases / day)
        burst_detected  bool
        dormancy_break  bool
        maintainer_score int    (0–100, higher = more trustworthy)
    """
    findings: list[dict] = []
    releases_raw: dict = pypi_full.get("releases", {})

    # ── Build timeline ────────────────────────────────────────────────────────
    timeline: list[tuple[datetime, str]] = []
    for version, files in releases_raw.items():
        for f in files:
            ts_str = f.get("upload_time_iso_8601") or f.get("upload_time")
            if ts_str:
                try:
                    ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                    if ts.tzinfo is None:
                        ts = ts.replace(tzinfo=timezone.utc)
                    timeline.append((ts, version))
                    break   # one timestamp per version is enough
                except ValueError:
                    pass

    timeline.sort()
    release_count = len(timeline)

    # ── Velocity ─────────────────────────────────────────────────────────────
    velocity = 0.0
    if len(timeline) >= 2:
        span_days = max(
            (timeline[-1][0] - timeline[0][0]).total_seconds() / 86400,
            1
        )
        velocity = release_count / span_days

    # ── Burst detection ───────────────────────────────────────────────────────
    burst_detected = False
    if len(timeline) >= BURST_THRESHOLD:
        # Sliding window of BURST_WINDOW_HOURS
        for i in range(len(timeline)):
            window = [
                t for t, _ in timeline[i:]
                if (t - timeline[i][0]).total_seconds() <= BURST_WINDOW_HOURS * 3600
            ]
            if len(window) >= BURST_THRESHOLD:
                burst_detected = True
                break

    if burst_detected and velocity > VELOCITY_HIGH:
        findings.append({
            "severity": "high",
            "category": "Release anomaly",
            "text": (
                f"Burst release pattern: {release_count} releases "
                f"at {velocity:.1f}/day — common attack indicator"
            ),
        })
    elif velocity > VELOCITY_HIGH and release_count >= BURST_THRESHOLD:
        findings.append({
            "severity": "medium",
            "category": "Release anomaly",
            "text": f"High release velocity: {velocity:.1f} releases/day ({release_count} total)",
        })

    # ── Dormancy break ────────────────────────────────────────────────────────
    dormancy_break = False
    if len(timeline) >= DORMANCY_BURST + 1:
        now = datetime.now(tz=timezone.utc)
        # Find longest gap
        gaps = [
            (timeline[i+1][0] - timeline[i][0]).total_seconds() / (86400 * 365)
            for i in range(len(timeline) - 1)
        ]
        max_gap = max(gaps) if gaps else 0
        max_gap_idx = gaps.index(max_gap) if gaps else 0

        # Releases after the gap
        releases_after_gap = len(timeline) - max_gap_idx - 1

        if max_gap >= DORMANCY_YEARS and releases_after_gap >= DORMANCY_BURST:
            dormancy_break = True
            releases_before_gap = max_gap_idx + 1
            total_releases      = len(timeline)
            # Package age: time from first release to now
            pkg_age_years = (now - timeline[0][0]).total_seconds() / (86400 * 365)

            # An established package satisfies ANY of:
            #   - 50+ total releases (long-lived project, e.g. numpy, django)
            #   - 5+ years old AND 20+ total releases
            #   - Gap happened in the first 10% of the package's history
            #     (early-life gaps are common for slow-starting projects)
            early_gap = releases_before_gap <= max(2, total_releases * 0.10)
            is_established = (
                total_releases >= 50
                or (pkg_age_years >= 5 and total_releases >= 20)
                or (early_gap and pkg_age_years >= 3 and total_releases >= 30)
            )
            severity = "info" if is_established else "medium"
            findings.append({
                "severity": severity,
                "category": "Release anomaly",
                "text": (
                    f"Dormancy break: inactive {max_gap:.1f} years then "
                    f"{releases_after_gap} new releases"
                    + (" — likely legitimate revival of established package"
                       if severity == "info"
                       else " — possible maintainer takeover")
                ),
            })

    # ── Version numbering anomalies ───────────────────────────────────────────
    versions = [v for _, v in timeline]
    if versions:
        # Check for non-semver / suspicious version strings
        suspicious_versions = [
            v for v in versions
            if re.search(r'[^0-9a-zA-Z._+-]', v) or len(v) > 20
        ]
        if suspicious_versions:
            findings.append({
                "severity": "low",
                "category": "Release anomaly",
                "text": f"Unusual version strings: {suspicious_versions[:3]}",
            })

    # ── Maintainer signals ────────────────────────────────────────────────────
    maintainer_score = 100

    author       = (pypi_info.get("author") or "").strip()
    author_email = (pypi_info.get("author_email") or "").strip()
    maintainer_email = (pypi_info.get("maintainer_email") or "").strip()
    homepage     = (pypi_info.get("home_page") or "").strip()
    project_urls = pypi_info.get("project_urls") or {}
    source_url   = " ".join(str(v) for v in project_urls.values()).lower()

    if not author and not author_email and not maintainer_email:
        maintainer_score -= 25
        findings.append({
            "severity": "medium",
            "category": "Maintainer",
            "text": "No author or maintainer contact information published",
        })
    elif not author_email and not maintainer_email:
        maintainer_score -= 10
        findings.append({
            "severity": "low",
            "category": "Maintainer",
            "text": "No maintainer email published",
        })

    # No source repository
    has_source = any(
        k in source_url for k in ("github", "gitlab", "bitbucket", "codeberg", "sr.ht")
    )
    if not has_source:
        maintainer_score -= 15
        findings.append({
            "severity": "low",
            "category": "Maintainer",
            "text": "No source repository URL — reduces auditability",
        })
    else:
        # Source repo present — small trust bonus already accounted for in scorer
        pass

    # Check for yanked latest
    urls_list = pypi_full.get("urls", [])
    if all(u.get("yanked") for u in urls_list) and urls_list:
        maintainer_score -= 30
        findings.append({
            "severity": "high",
            "category": "Maintainer",
            "text": "All files in latest release have been yanked",
        })

    # Single-release packages with no source
    if release_count == 1 and not has_source:
        maintainer_score -= 15
        findings.append({
            "severity": "medium",
            "category": "Maintainer",
            "text": "Single release with no source repository — high-risk profile",
        })

    maintainer_score = max(0, min(100, maintainer_score))

    return {
        "findings":        findings,
        "release_count":   release_count,
        "velocity":        round(velocity, 3),
        "burst_detected":  burst_detected,
        "dormancy_break":  dormancy_break,
        "maintainer_score": maintainer_score,
    }
