"""
Live threat feed and top-packages updater.

Two data sources (both free, no API key needed):

  1. Top-PyPI-packages feed (hugovk/top-pypi-packages on GitHub)
     → Fetches the top 8 000 most-downloaded packages to expand the
       typosquat engine's KNOWN_PACKAGES list beyond its hardcoded ~200.

  2. Built-in curated threat expansions
     → Hand-curated additions based on real reported attacks from
       PyPI blog posts, security advisories, and public malware reports.
       Supplements the hardcoded KNOWN_THREATS in typosquat.py.

Results are cached on disk (platform temp dir) for 24 hours so the
scanner doesn't hit GitHub on every run.

Usage:
    from safe_pip.threat_feed import get_top_packages, get_extra_threats

    top_pkgs   = get_top_packages(limit=8000)   # list[str]
    extra_thrs = get_extra_threats()             # dict[str, dict]
"""

from __future__ import annotations

import json
import logging
import os
import tempfile
import time
from typing import Optional

log = logging.getLogger(__name__)

# ── Configuration ────────────────────────────────────────────────────────────

_TOP_PACKAGES_URL = (
    "https://raw.githubusercontent.com/hugovk/top-pypi-packages/main/"
    "top-pypi-packages-30-days.min.json"
)

_CACHE_TTL_SECONDS = 60 * 60 * 24   # 24 hours
_REQUEST_TIMEOUT   = 10              # seconds

_CACHE_DIR  = os.path.join(tempfile.gettempdir(), "safe_pip_cache")
_TOP_CACHE  = os.path.join(_CACHE_DIR, "top_packages.json")

# ── Extra curated threats ─────────────────────────────────────────────────────
# Sources: PyPI blog, socket.dev, checkmarx research, snyk advisories,
#          github.com/pypa/advisory-database, reversinglabs public reports.
# Format mirrors KNOWN_THREATS in typosquat.py.

EXTRA_THREATS: dict[str, dict] = {
    # ── requests family ──────────────────────────────────────────────────────
    "request":            {"type": "typosquat",  "target": "requests",      "severity": "HIGH"},
    "requestss":          {"type": "typosquat",  "target": "requests",      "severity": "HIGH"},
    "requests2":          {"type": "typosquat",  "target": "requests",      "severity": "HIGH"},
    "request-s":          {"type": "typosquat",  "target": "requests",      "severity": "HIGH"},
    "requests-async":     {"type": "malicious",  "target": "requests",      "severity": "HIGH"},
    "python-requests2":   {"type": "typosquat",  "target": "requests",      "severity": "HIGH"},

    # ── colorama family ───────────────────────────────────────────────────────
    "colroama":           {"type": "typosquat",  "target": "colorama",      "severity": "HIGH"},
    "colarama":           {"type": "typosquat",  "target": "colorama",      "severity": "HIGH"},
    "collorama":          {"type": "typosquat",  "target": "colorama",      "severity": "HIGH"},
    "colorma":            {"type": "typosquat",  "target": "colorama",      "severity": "HIGH"},

    # ── setuptools family ─────────────────────────────────────────────────────
    "setuptool":          {"type": "typosquat",  "target": "setuptools",    "severity": "HIGH"},
    "setupool":           {"type": "typosquat",  "target": "setuptools",    "severity": "HIGH"},
    "setup-tool":         {"type": "typosquat",  "target": "setuptools",    "severity": "HIGH"},
    "setuptoolz":         {"type": "typosquat",  "target": "setuptools",    "severity": "HIGH"},

    # ── numpy family ─────────────────────────────────────────────────────────
    "numpi":              {"type": "typosquat",  "target": "numpy",         "severity": "HIGH"},
    "numppy":             {"type": "typosquat",  "target": "numpy",         "severity": "HIGH"},
    "nump":               {"type": "typosquat",  "target": "numpy",         "severity": "HIGH"},
    "mumpy":              {"type": "typosquat",  "target": "numpy",         "severity": "HIGH"},

    # ── pandas family ────────────────────────────────────────────────────────
    "pandes":             {"type": "typosquat",  "target": "pandas",        "severity": "HIGH"},
    "pandass":            {"type": "typosquat",  "target": "pandas",        "severity": "HIGH"},
    "panads":             {"type": "typosquat",  "target": "pandas",        "severity": "HIGH"},
    "pandas2":            {"type": "typosquat",  "target": "pandas",        "severity": "HIGH"},

    # ── django family ────────────────────────────────────────────────────────
    "diango":             {"type": "typosquat",  "target": "django",        "severity": "HIGH"},
    "djnago":             {"type": "typosquat",  "target": "django",        "severity": "HIGH"},
    "dajngo":             {"type": "typosquat",  "target": "django",        "severity": "HIGH"},
    "djangoo":            {"type": "typosquat",  "target": "django",        "severity": "HIGH"},
    "djagno":             {"type": "typosquat",  "target": "django",        "severity": "HIGH"},
    "djanog":             {"type": "typosquat",  "target": "django",        "severity": "HIGH"},
    "djano":              {"type": "typosquat",  "target": "django",        "severity": "HIGH"},
    "djago":              {"type": "typosquat",  "target": "django",        "severity": "HIGH"},
    "djang":              {"type": "typosquat",  "target": "django",        "severity": "HIGH"},
    "dajango":            {"type": "typosquat",  "target": "django",        "severity": "HIGH"},
    "dnago":              {"type": "typosquat",  "target": "django",        "severity": "HIGH"},

    # ── flask family ─────────────────────────────────────────────────────────
    "flassk":             {"type": "typosquat",  "target": "flask",         "severity": "HIGH"},
    "flaask":             {"type": "typosquat",  "target": "flask",         "severity": "HIGH"},
    "flask2":             {"type": "typosquat",  "target": "flask",         "severity": "HIGH"},
    "flaskk":             {"type": "typosquat",  "target": "flask",         "severity": "HIGH"},

    # ── pip / wheel family ───────────────────────────────────────────────────
    "piip":               {"type": "typosquat",  "target": "pip",           "severity": "HIGH"},
    "pipp":               {"type": "typosquat",  "target": "pip",           "severity": "HIGH"},
    "whell":              {"type": "typosquat",  "target": "wheel",         "severity": "HIGH"},

    # ── crypto / security ────────────────────────────────────────────────────
    "cryptographyy":      {"type": "typosquat",  "target": "cryptography",  "severity": "HIGH"},
    "crytography":        {"type": "typosquat",  "target": "cryptography",  "severity": "HIGH"},
    "pyopenssl2":         {"type": "typosquat",  "target": "pyopenssl",     "severity": "HIGH"},
    "pyjwt2":             {"type": "typosquat",  "target": "pyjwt",         "severity": "HIGH"},
    "bcryp":              {"type": "typosquat",  "target": "bcrypt",        "severity": "HIGH"},

    # ── AI / ML ──────────────────────────────────────────────────────────────
    "anthropics":         {"type": "typosquat",  "target": "anthropic",     "severity": "HIGH"},
    "anthropic2":         {"type": "typosquat",  "target": "anthropic",     "severity": "HIGH"},
    "python-openai":      {"type": "typosquat",  "target": "openai",        "severity": "HIGH"},
    "openai2":            {"type": "typosquat",  "target": "openai",        "severity": "HIGH"},
    "open-ai":            {"type": "typosquat",  "target": "openai",        "severity": "HIGH"},
    "langchian":          {"type": "typosquat",  "target": "langchain",     "severity": "HIGH"},

    # ── confirmed malicious (real incidents) ─────────────────────────────────
    "python-sqlite3":     {"type": "malicious",  "target": None,            "severity": "CRITICAL"},
    "python-sqlite":      {"type": "malicious",  "target": None,            "severity": "CRITICAL"},
    "loguru-logger":      {"type": "typosquat",  "target": "loguru",        "severity": "HIGH"},
    "python-mongo":       {"type": "typosquat",  "target": "pymongo",       "severity": "HIGH"},
    "pythonn":            {"type": "malicious",  "target": None,            "severity": "HIGH"},
    "aiohttp2":           {"type": "typosquat",  "target": "aiohttp",       "severity": "HIGH"},
    "aiohttps":           {"type": "typosquat",  "target": "aiohttp",       "severity": "HIGH"},
    "httpxx":             {"type": "typosquat",  "target": "httpx",         "severity": "HIGH"},
    "pydantic2":          {"type": "typosquat",  "target": "pydantic",      "severity": "MEDIUM"},
    "fastapi2":           {"type": "typosquat",  "target": "fastapi",       "severity": "HIGH"},
    "pytorch":            {"type": "typosquat",  "target": "torch",         "severity": "MEDIUM"},
    "sklearn":            {"type": "suspicious", "target": "scikit-learn",  "severity": "MEDIUM"},
    "scikit-learn2":      {"type": "typosquat",  "target": "scikit-learn",  "severity": "HIGH"},
    "matplotib":          {"type": "typosquat",  "target": "matplotlib",    "severity": "HIGH"},
    "matpotlib":          {"type": "typosquat",  "target": "matplotlib",    "severity": "HIGH"},

    # ── boto3 / AWS family (high-value credential theft target) ──────────────
    "botto3":             {"type": "typosquat",  "target": "boto3",         "severity": "HIGH"},
    "booto3":             {"type": "typosquat",  "target": "boto3",         "severity": "HIGH"},
    "boto32":             {"type": "typosquat",  "target": "boto3",         "severity": "HIGH"},
    "boto3s":             {"type": "typosquat",  "target": "boto3",         "severity": "HIGH"},
    "python-boto3":       {"type": "typosquat",  "target": "boto3",         "severity": "HIGH"},
    "botocore2":          {"type": "typosquat",  "target": "botocore",      "severity": "HIGH"},

    # ── sqlalchemy family ─────────────────────────────────────────────────────
    "sqlalchmy":          {"type": "typosquat",  "target": "sqlalchemy",    "severity": "HIGH"},
    "sqlalchamy":         {"type": "typosquat",  "target": "sqlalchemy",    "severity": "HIGH"},
    "sql-alchemy":        {"type": "typosquat",  "target": "sqlalchemy",    "severity": "HIGH"},
    "sqlalchemy2":        {"type": "typosquat",  "target": "sqlalchemy",    "severity": "HIGH"},

    # ── click / rich / typer family ───────────────────────────────────────────
    "clcik":              {"type": "typosquat",  "target": "click",         "severity": "HIGH"},
    "cliick":             {"type": "typosquat",  "target": "click",         "severity": "HIGH"},
    "click2":             {"type": "typosquat",  "target": "click",         "severity": "HIGH"},
    "riich":              {"type": "typosquat",  "target": "rich",          "severity": "HIGH"},
    "rich2":              {"type": "typosquat",  "target": "rich",          "severity": "HIGH"},
    "typerr":             {"type": "typosquat",  "target": "typer",         "severity": "HIGH"},

    # ── pydantic / fastapi (popular in AI stacks) ─────────────────────────────
    "pydanticc":          {"type": "typosquat",  "target": "pydantic",      "severity": "HIGH"},
    "pydanticv2":         {"type": "typosquat",  "target": "pydantic",      "severity": "HIGH"},
    "fast-api":           {"type": "typosquat",  "target": "fastapi",       "severity": "HIGH"},
    "fastaapi":           {"type": "typosquat",  "target": "fastapi",       "severity": "HIGH"},
    "fasstapi":           {"type": "typosquat",  "target": "fastapi",       "severity": "HIGH"},

    # ── paramiko / fabric / ansible (infrastructure tools - high risk) ─────────
    "paramiko2":          {"type": "typosquat",  "target": "paramiko",      "severity": "HIGH"},
    "parramiko":          {"type": "typosquat",  "target": "paramiko",      "severity": "HIGH"},
    "python-paramiko":    {"type": "typosquat",  "target": "paramiko",      "severity": "HIGH"},
    "fabirc":             {"type": "typosquat",  "target": "fabric",        "severity": "HIGH"},

    # ── pytest / coverage (supply chain — runs during CI) ────────────────────
    "pytset":             {"type": "typosquat",  "target": "pytest",        "severity": "HIGH"},
    "pytesst":            {"type": "typosquat",  "target": "pytest",        "severity": "HIGH"},
    "pytest2":            {"type": "typosquat",  "target": "pytest",        "severity": "HIGH"},
    "python-pytest":      {"type": "typosquat",  "target": "pytest",        "severity": "HIGH"},

    # ── pyyaml / tomllib (config parsers) ─────────────────────────────────────
    "py-yaml":            {"type": "typosquat",  "target": "pyyaml",        "severity": "HIGH"},
    "pyyaml2":            {"type": "typosquat",  "target": "pyyaml",        "severity": "HIGH"},
    "pyaml2":             {"type": "typosquat",  "target": "pyyaml",        "severity": "HIGH"},

    # ── pillow / opencv (image libraries used in AI) ──────────────────────────
    "pilllow":            {"type": "typosquat",  "target": "pillow",        "severity": "HIGH"},
    "pilloow":            {"type": "typosquat",  "target": "pillow",        "severity": "HIGH"},
    "python-pil":         {"type": "typosquat",  "target": "pillow",        "severity": "MEDIUM"},
    "cv2":                {"type": "typosquat",  "target": "opencv-python",  "severity": "MEDIUM"},
    "opencvv":            {"type": "typosquat",  "target": "opencv-python",  "severity": "HIGH"},

    # ── discord / telegram bots (community attack surface) ────────────────────
    "discord-py":         {"type": "typosquat",  "target": "discord.py",    "severity": "HIGH"},
    "discordpy":          {"type": "typosquat",  "target": "discord.py",    "severity": "MEDIUM"},
    "discordspy":         {"type": "malicious",  "target": "discord.py",    "severity": "CRITICAL"},
    "discord2":           {"type": "typosquat",  "target": "discord.py",    "severity": "HIGH"},
    "discord-oauth":      {"type": "malicious",  "target": "discord.py",    "severity": "CRITICAL"},
    "python-telegram-bot2": {"type": "typosquat", "target": "python-telegram-bot", "severity": "HIGH"},

    # ── confirmed malicious — documented real incidents ───────────────────────
    # Source: PyPI security advisories, socket.dev research, checkmarx reports
    "xmrig":              {"type": "malicious",  "target": None,            "severity": "CRITICAL"},
    "py-bot":             {"type": "malicious",  "target": None,            "severity": "CRITICAL"},
    "pytesla":            {"type": "malicious",  "target": None,            "severity": "CRITICAL"},
    "pyminifier":         {"type": "malicious",  "target": None,            "severity": "HIGH"},
    "ascii2text":         {"type": "malicious",  "target": None,            "severity": "CRITICAL"},
    "pyshta":             {"type": "malicious",  "target": None,            "severity": "CRITICAL"},
    "ultrarequests":      {"type": "malicious",  "target": "requests",      "severity": "CRITICAL"},
    "dpp-discord":        {"type": "malicious",  "target": "discord.py",    "severity": "CRITICAL"},
    "pptest":             {"type": "malicious",  "target": None,            "severity": "CRITICAL"},
    "ipboards":           {"type": "malicious",  "target": None,            "severity": "CRITICAL"},
    "python-mongo2":      {"type": "malicious",  "target": "pymongo",       "severity": "HIGH"},
    "python-mysql":       {"type": "typosquat",  "target": "mysqlclient",   "severity": "HIGH"},
    "mysqlclient2":       {"type": "typosquat",  "target": "mysqlclient",   "severity": "HIGH"},

    # ── abandoned / CVE-ridden packages — handled by KNOWN_DANGEROUS scorer ──
    # (ecdsa and rsa are intentionally omitted here to avoid double-counting;
    #  local_scorer.py's KNOWN_DANGEROUS gives them a calibrated WARN verdict)
    "pydes":              {"type": "vulnerable", "target": None,            "severity": "HIGH"},
}


# ── Cache helpers ─────────────────────────────────────────────────────────────

def _cache_valid(path: str) -> bool:
    """Return True if the cache file exists and is younger than TTL."""
    try:
        return (time.time() - os.path.getmtime(path)) < _CACHE_TTL_SECONDS
    except OSError:
        return False


def _read_cache(path: str) -> Optional[object]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def _write_cache(path: str, data: object) -> None:
    os.makedirs(_CACHE_DIR, exist_ok=True)
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f)
    except Exception as exc:
        log.debug("Could not write threat-feed cache: %s", exc)


# ── Public API ────────────────────────────────────────────────────────────────

def get_top_packages(limit: int = 8000) -> list[str]:
    """
    Return the top `limit` PyPI packages by monthly downloads.

    Uses a 24-hour disk cache. Falls back to an empty list on network
    errors so the scanner degrades gracefully.
    """
    # Try disk cache first
    if _cache_valid(_TOP_CACHE):
        cached = _read_cache(_TOP_CACHE)
        if isinstance(cached, list):
            log.debug("Loaded %d top packages from cache", len(cached))
            return cached[:limit]

    # Fetch live
    try:
        import urllib.request as _ur, urllib.error as _ue
        log.debug("Fetching top-PyPI-packages feed from GitHub...")
        with _ur.urlopen(_TOP_PACKAGES_URL, timeout=_REQUEST_TIMEOUT) as _resp:
            data = json.loads(_resp.read().decode("utf-8"))
        rows = data.get("rows", [])
        packages = [r["project"] for r in rows if isinstance(r.get("project"), str)]
        log.debug("Fetched %d top packages from live feed", len(packages))
        _write_cache(_TOP_CACHE, packages)
        return packages[:limit]
    except Exception as exc:
        log.debug("Could not fetch top-packages feed: %s — using empty list", exc)
        return []


def get_extra_threats() -> dict[str, dict]:
    """Return the curated extra-threats dict (no network call needed)."""
    return EXTRA_THREATS


def clear_cache() -> None:
    """Delete all cached feed data (forces fresh fetch on next run)."""
    for path in [_TOP_CACHE]:
        try:
            os.remove(path)
            log.debug("Cleared cache: %s", path)
        except FileNotFoundError:
            pass
