"""
pypistats.org download-count client.

Fetches real recent download statistics for a PyPI package from
https://pypistats.org/api — no API key required.

Usage:
    from safe_pip.pypistats import fetch
    result = fetch("requests")
    # result["last_day"]          → int
    # result["last_week"]         → int
    # result["last_month"]        → int
    # result["human"]             → "45.2M/mo"
    # result["tier"]              → "popular" | "established" | "moderate" | "minimal" | "new"
    # result["reputation_signal"] → int 0-100 (higher = more reputable by popularity)
    # result["error"]             → str | None
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request

PYPISTATS_RECENT_URL = "https://pypistats.org/api/packages/{pkg}/recent"

# Download tiers — thresholds in downloads/month
_TIERS = [
    (10_000_000, "popular",     8),    # >10M/mo  → very high reputation signal
    (1_000_000,  "established", 20),   # >1M/mo   → high
    (100_000,    "moderate",    40),   # >100K/mo → moderate
    (1_000,      "minimal",     65),   # >1K/mo   → low
    (0,          "new",         80),   # ≤1K/mo   → very low
]


def _human_readable(count: int) -> str:
    """Format a download count as a human-readable string."""
    if count >= 1_000_000:
        return f"{count / 1_000_000:.1f}M/mo"
    if count >= 1_000:
        return f"{count / 1_000:.1f}K/mo"
    return f"{count}/mo"


def _tier_info(monthly: int) -> tuple[str, int]:
    """Return (tier_label, reputation_signal) for a monthly download count."""
    for threshold, label, signal in _TIERS:
        if monthly >= threshold:
            return label, signal
    return "new", 80


def fetch(pkg: str, timeout: int = 10) -> dict:
    """
    Fetch recent download statistics for *pkg* from pypistats.org.

    Returns:
        {
          last_day:          int,
          last_week:         int,
          last_month:        int,
          human:             str,   e.g. "45.2M/mo"
          tier:              str,   one of popular/established/moderate/minimal/new
          reputation_signal: int,   0–100 (lower = more reputable)
          error:             str | None,
        }
    """
    url = PYPISTATS_RECENT_URL.format(pkg=pkg.lower())

    try:
        req = urllib.request.Request(
            url,
            headers={"Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return _error_result(f"Package '{pkg}' not found on pypistats.org")
        return _error_result(f"pypistats request failed: HTTP {exc.code}")
    except urllib.error.URLError as exc:
        reason = str(exc.reason) if hasattr(exc, "reason") else str(exc)
        if "timed out" in reason.lower():
            return _error_result("pypistats.org request timed out")
        return _error_result(f"Could not connect to pypistats.org: {reason}")
    except Exception as exc:
        return _error_result(f"Unexpected error: {exc}")

    # pypistats returns {"data": {"last_day": N, "last_week": N, "last_month": N}, ...}
    raw = data.get("data", {})
    last_day   = int(raw.get("last_day",   0) or 0)
    last_week  = int(raw.get("last_week",  0) or 0)
    last_month = int(raw.get("last_month", 0) or 0)

    tier, signal = _tier_info(last_month)

    return {
        "last_day":          last_day,
        "last_week":         last_week,
        "last_month":        last_month,
        "human":             _human_readable(last_month),
        "tier":              tier,
        "reputation_signal": signal,
        "error":             None,
    }


def _error_result(msg: str) -> dict:
    return {
        "last_day":          0,
        "last_week":         0,
        "last_month":        0,
        "human":             "unknown",
        "tier":              "unknown",
        "reputation_signal": 50,
        "error":             msg,
    }
