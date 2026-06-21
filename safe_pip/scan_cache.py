"""
24-hour disk cache for scan results.

Stores completed scan results in ~/.safe-pip/cache/ as JSON files keyed by
package name + version.  A cached result is used as-is for 24 hours, then
discarded and a fresh scan is performed.

This reduces repeated scan times from 5-10s to <0.1s for already-scanned
packages without sacrificing security (threat DB and typosquat checks still
run on cache miss or stale entries).

Usage:
    from safe_pip.scan_cache import get_cached, set_cached, cache_key

    key = cache_key("requests", "2.31.0")
    result = get_cached(key)
    if result is None:
        result = run_full_scan()
        set_cached(key, result)
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import time
from pathlib import Path
from typing import Optional

log = logging.getLogger(__name__)

# Cache lives in ~/.safe-pip/cache/
_CACHE_DIR = Path.home() / ".safe-pip" / "cache"

# Results are valid for 24 hours
_CACHE_TTL_SECONDS = 60 * 60 * 24

# Maximum cached entries (oldest evicted first)
_CACHE_MAX_ENTRIES = 500


def cache_key(pkg: str, version: Optional[str]) -> str:
    """Return a filesystem-safe cache key for a package+version pair."""
    raw = f"{pkg.lower()}=={version or 'unknown'}"
    h   = hashlib.sha1(raw.encode()).hexdigest()[:12]
    # Keep the package name readable in the filename
    safe_name = "".join(c if c.isalnum() or c in "-_." else "_" for c in pkg.lower())[:40]
    return f"{safe_name}-{h}"


def get_cached(key: str) -> Optional[dict]:
    """
    Return a cached scan result if it exists and is less than 24 hours old.
    Returns None on cache miss, expired entry, or any read error.
    """
    path = _CACHE_DIR / f"{key}.json"
    try:
        if not path.exists():
            return None
        age = time.time() - path.stat().st_mtime
        if age > _CACHE_TTL_SECONDS:
            log.debug("Cache expired for %s (%.1fh old)", key, age / 3600)
            path.unlink(missing_ok=True)
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        log.debug("Cache hit for %s (%.1fh old)", key, age / 3600)
        return data
    except Exception as e:
        log.debug("Cache read error for %s: %s", key, e)
        return None


def set_cached(key: str, result: dict) -> None:
    """
    Write a scan result to disk cache.  Logs a warning on write errors
    (cache is best-effort — a miss just means a slower scan).
    """
    try:
        _CACHE_DIR.mkdir(parents=True, exist_ok=True)
        path = _CACHE_DIR / f"{key}.json"
        # Serialize first — catch any non-serializable objects before opening file
        serialized = json.dumps(result, default=str)
        path.write_text(serialized, encoding="utf-8")
        log.debug("Cache written for %s (%d bytes)", key, len(serialized))
        _evict_old_entries()
    except Exception as e:
        log.warning("Cache write error for %s: %s", key, e)


def clear_cache(pkg: Optional[str] = None) -> int:
    """
    Clear cached scan results.

    If pkg is given, clears only entries for that package.
    Otherwise clears all entries.

    Returns the number of entries removed.
    """
    removed = 0
    if not _CACHE_DIR.exists():
        return 0
    try:
        for path in _CACHE_DIR.glob("*.json"):
            if pkg is None or path.name.startswith(pkg.lower()[:20]):
                path.unlink(missing_ok=True)
                removed += 1
    except Exception as e:
        log.debug("Cache clear error: %s", e)
    return removed


def cache_stats() -> dict:
    """Return info about the current cache state."""
    if not _CACHE_DIR.exists():
        return {"entries": 0, "size_bytes": 0, "oldest_hours": None, "newest_hours": None}
    try:
        files  = list(_CACHE_DIR.glob("*.json"))
        now    = time.time()
        ages   = [(now - f.stat().st_mtime) / 3600 for f in files]
        sizes  = [f.stat().st_size for f in files]
        return {
            "entries":     len(files),
            "size_bytes":  sum(sizes),
            "oldest_hours": round(max(ages), 1) if ages else None,
            "newest_hours": round(min(ages), 1) if ages else None,
            "cache_dir":   str(_CACHE_DIR),
        }
    except Exception:
        return {"entries": 0, "size_bytes": 0}


def _evict_old_entries() -> None:
    """Remove expired and excess cache entries."""
    try:
        files = sorted(_CACHE_DIR.glob("*.json"), key=lambda f: f.stat().st_mtime)
        now   = time.time()
        for path in files:
            if now - path.stat().st_mtime > _CACHE_TTL_SECONDS:
                path.unlink(missing_ok=True)
        # Keep only newest N entries
        remaining = sorted(_CACHE_DIR.glob("*.json"), key=lambda f: f.stat().st_mtime)
        for path in remaining[:-_CACHE_MAX_ENTRIES]:
            path.unlink(missing_ok=True)
    except Exception:
        pass
