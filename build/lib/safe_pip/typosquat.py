"""
Typosquat detection engine.

Detection methods (applied in order, all pure-Python, no dependencies):

  1. Known-threat DB       — exact match against confirmed malicious packages
  2. Levenshtein distance  — catches insertions, deletions, substitutions
  3. Keyboard-proximity    — catches adjacent-key typos (reguests → requests)
  4. Homoglyph / l33t      — catches character-swap attacks (reque5ts, requêsts)
  5. Vowel-swap            — catches vowel substitutions (reqeusts, numpey)
  6. Prefix/suffix padding — catches wrapper attacks (requests-lib, python-numpy)
  7. Repetition/omission   — catches doubled or dropped chars (reeequests, reqests)

Each method returns a 0-100 confidence score. The highest score across all
methods determines the final verdict.

Usage:
    from safe_pip.typosquat import check
    result = check("colourama")
    # result["likely_typosquat"]      → True
    # result["similar_legit_package"] → "colorama"
    # result["highest_similarity"]    → 93
    # result["detection_method"]      → "levenshtein"
"""

from __future__ import annotations

import logging
import re
from typing import Optional

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Python standard library module names (Python 3.x)
# Developers sometimes accidentally try to pip install these; they should get
# a helpful "this is built into Python" message rather than UNKNOWN.
# ---------------------------------------------------------------------------

STDLIB_MODULES = frozenset([
    # Built-ins and core
    "os", "sys", "io", "re", "json", "csv", "xml", "html", "email",
    "logging", "threading", "multiprocessing", "subprocess", "shutil",
    "pathlib", "glob", "fnmatch", "tempfile", "time", "datetime",
    "calendar", "random", "math", "statistics", "decimal", "fractions",
    # Network / internet
    "urllib", "urllib2", "httplib", "http", "https", "ssl", "socket",
    "xmlrpc", "ftplib", "poplib", "imaplib", "smtplib", "telnetlib",
    # Crypto / hashing
    "hashlib", "hmac", "secrets", "base64", "binascii", "struct",
    # Data structures / algorithms
    "copy", "pprint", "enum", "abc", "typing", "functools", "itertools",
    "collections", "heapq", "queue", "array", "string", "textwrap",
    "difflib", "bisect", "weakref",
    # Serialization / storage
    "pickle", "shelve", "marshal", "sqlite3", "dbm",
    "gzip", "zipfile", "tarfile", "zlib", "bz2", "lzma",
    # Testing / debugging
    "unittest", "doctest", "pdb", "profile", "timeit", "trace",
    "traceback", "inspect", "ast", "dis", "code", "codeop", "tokenize",
    # Config / CLI
    "argparse", "configparser", "getopt", "getpass", "readline",
    # System / platform
    "gc", "ctypes", "platform", "signal", "errno", "warnings",
    "sysconfig", "importlib", "pkgutil", "zipimport",
    # Concurrent
    "asyncio", "concurrent", "selectors",
    # Text
    "unicodedata", "codecs", "locale",
])

# ---------------------------------------------------------------------------
# Well-known legitimate packages — top ~200 by downloads
# ---------------------------------------------------------------------------

KNOWN_PACKAGES = [
    # Networking / HTTP
    "requests", "urllib3", "httpx", "aiohttp", "httplib2", "websocket-client",
    "websockets", "grpcio", "paramiko", "pycurl",
    # Data / science
    "numpy", "pandas", "scipy", "matplotlib", "scikit-learn", "statsmodels",
    "seaborn", "plotly", "bokeh", "pyarrow", "polars", "xarray",
    # ML / AI
    "torch", "tensorflow", "keras", "transformers", "huggingface-hub",
    "tensorflow-gpu", "tensorflow-cpu", "tensorflow-intel",
    "tensorflow-macos", "tensorflow-metal", "tensorflow-text",
    "pytorch-lightning", "gpytorch", "torchvision", "torchaudio",
    "anthropic", "openai", "langchain", "sentence-transformers",
    # Web frameworks
    "django", "flask", "fastapi", "starlette", "tornado", "bottle",
    "falcon", "sanic", "aiohttp", "quart",
    # Database
    "sqlalchemy", "alembic", "psycopg2", "pymysql", "pymongo", "redis",
    "motor", "databases", "peewee", "tortoise-orm",
    # CLI / terminal
    "click", "typer", "rich", "colorama", "tqdm", "prompt-toolkit",
    "blessed", "curtsies", "tabulate", "prettytable",
    # Dev tools
    "pytest", "setuptools", "pip", "wheel", "build", "twine",
    "black", "flake8", "pylint", "mypy", "ruff", "isort",
    "coverage", "hypothesis", "tox", "nox", "pre-commit",
    # Parsing / serialisation
    "pydantic", "marshmallow", "attrs", "cattrs", "cerberus",
    "lxml", "beautifulsoup4", "html5lib", "pyparsing", "ply",
    "pyyaml", "toml", "tomli", "tomllib", "msgpack", "orjson",
    # Async / concurrency
    "celery", "dramatiq", "rq", "apscheduler", "asyncio", "trio",
    "anyio", "gevent", "eventlet",
    # Security / crypto
    "cryptography", "pyopenssl", "bcrypt", "passlib", "pyjwt",
    "certifi", "pyca", "nacl", "paramiko",
    # Cloud / infra
    "boto3", "botocore", "google-cloud-storage", "azure-storage-blob",
    "kubernetes", "docker", "ansible", "fabric",
    # Utilities
    "six", "attrs", "more-itertools", "toolz", "cytoolz",
    "python-dateutil", "arrow", "pendulum", "pytz", "tzdata",
    "pillow", "imageio", "opencv-python", "pdf2image",
    "openpyxl", "xlrd", "xlwt", "python-docx", "python-pptx",
    "jinja2", "mako", "chameleon", "markupsafe",
    "wrapt", "decorator", "boltons", "cachetools", "diskcache",
    "filelock", "portalocker", "tenacity", "backoff", "retry",
    "loguru", "structlog", "sentry-sdk",
    "dotenv", "python-dotenv", "decouple",
    "psutil", "sh", "invoke", "plumbum",
    "pathlib", "pathspec", "watchdog", "schedule",
    "pygments", "markdown", "mistune", "docutils", "sphinx",
    "packaging", "distlib", "importlib-metadata", "importlib-resources",
    "virtualenv", "pipenv", "poetry", "hatch",
]

# ---------------------------------------------------------------------------
# Known confirmed-malicious packages (name → threat info)
# ---------------------------------------------------------------------------

KNOWN_THREATS: dict[str, dict] = {
    "colourama":       {"type": "typosquat",  "target": "colorama",    "severity": "HIGH"},
    "colourama2":      {"type": "typosquat",  "target": "colorama",    "severity": "HIGH"},
    "setup-tools":     {"type": "typosquat",  "target": "setuptools",  "severity": "HIGH"},
    "setuptool":       {"type": "typosquat",  "target": "setuptools",  "severity": "HIGH"},
    "requets":         {"type": "typosquat",  "target": "requests",    "severity": "HIGH"},
    "request":         {"type": "typosquat",  "target": "requests",    "severity": "MEDIUM"},
    "python-sqlite":   {"type": "malicious",  "target": None,          "severity": "HIGH"},
    "loguru-logger":   {"type": "typosquat",  "target": "loguru",      "severity": "HIGH"},
    "python-mongo":    {"type": "typosquat",  "target": "pymongo",     "severity": "HIGH"},
    "nmap3":           {"type": "suspicious", "target": None,          "severity": "MEDIUM"},
    "diango":          {"type": "typosquat",  "target": "django",      "severity": "HIGH"},
    "djnago":          {"type": "typosquat",  "target": "django",      "severity": "HIGH"},
    "flassk":          {"type": "typosquat",  "target": "flask",       "severity": "HIGH"},
    "fastapi2":        {"type": "typosquat",  "target": "fastapi",     "severity": "HIGH"},
    "pandes":          {"type": "typosquat",  "target": "pandas",      "severity": "HIGH"},
    "numpi":           {"type": "typosquat",  "target": "numpy",       "severity": "HIGH"},
    "pyopenssl2":      {"type": "typosquat",  "target": "pyopenssl",   "severity": "HIGH"},
    "cryptographyy":   {"type": "typosquat",  "target": "cryptography","severity": "HIGH"},
    "boto":            {"type": "suspicious", "target": "boto3",       "severity": "MEDIUM"},
    "python-openai":   {"type": "typosquat",  "target": "openai",      "severity": "HIGH"},
    "anthropics":      {"type": "typosquat",  "target": "anthropic",   "severity": "HIGH"},
}

# Similarity threshold above which we flag as likely typosquat (0–100)
TYPOSQUAT_THRESHOLD = 75

# Packages that already exist on PyPI are almost certainly legitimate.
# Only flag them as typosquats if similarity is extremely high (near-identical name).
TYPOSQUAT_THRESHOLD_EXISTING = 95

# ---------------------------------------------------------------------------
# Keyboard layout proximity map (QWERTY)
# Each key maps to the set of physically adjacent keys
# ---------------------------------------------------------------------------

_QWERTY_ADJACENT: dict[str, str] = {
    "q": "was",   "w": "qase", "e": "wsdr", "r": "edft", "t": "rfgy",
    "y": "tghu",  "u": "yhji", "i": "ujko", "o": "iklp", "p": "ol",
    "a": "qwsz",  "s": "awedxz", "d": "serfcx", "f": "drtgvc", "g": "ftyhbv",
    "h": "gyujnb", "j": "huikmn", "k": "jiolm", "l": "kop",
    "z": "asx",   "x": "zsdc",  "c": "xdfv", "v": "cfgb", "b": "vghn",
    "n": "bhjm",  "m": "njk",
    "1": "2q",    "2": "13qw",  "3": "24we", "4": "35er", "5": "46rt",
    "6": "57ty",  "7": "68yu",  "8": "79ui", "9": "80io", "0": "9op",
}

# ---------------------------------------------------------------------------
# Homoglyph / l33t-speak substitution map
# Maps lookalike/leet characters → their canonical form
# ---------------------------------------------------------------------------

_HOMOGLYPH_MAP: dict[str, str] = {
    # l33t digits
    "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
    # Unicode lookalikes (latin extended)
    "à": "a", "á": "a", "â": "a", "ã": "a", "ä": "a", "å": "a",
    "è": "e", "é": "e", "ê": "e", "ë": "e",
    "ì": "i", "í": "i", "î": "i", "ï": "i",
    "ò": "o", "ó": "o", "ô": "o", "õ": "o", "ö": "o",
    "ù": "u", "ú": "u", "û": "u", "ü": "u",
    "ç": "c", "ñ": "n", "ý": "y",
    # Cyrillic lookalikes that appear in Latin text
    "а": "a", "е": "e", "і": "i", "о": "o", "р": "r", "с": "s",
    "х": "x", "у": "y",
}

# Common prefixes/suffixes used in wrapper-attack packages
_SUSPICIOUS_AFFIXES = [
    "python-", "py-", "py", "-py", "-python",
    "lib", "-lib", "2", "-2", "3", "-3",
    "fast", "-fast", "real", "-real", "true", "-true",
    "new", "-new", "pro", "-pro", "plus", "-plus",
]


# ---------------------------------------------------------------------------
# Normalisation
# ---------------------------------------------------------------------------

def _normalise(name: str) -> str:
    """Normalise package name: lowercase, collapse separators to '-'."""
    return re.sub(r"[-_.]+", "-", name.lower()).strip("-")


def _dehomoglyph(name: str) -> str:
    """Replace homoglyphs/l33t chars with their canonical ASCII equivalents."""
    return "".join(_HOMOGLYPH_MAP.get(ch, ch) for ch in name)


# ---------------------------------------------------------------------------
# Detection method 1: Levenshtein distance
# ---------------------------------------------------------------------------

def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    if len(a) > len(b):
        a, b = b, a
    prev = list(range(len(a) + 1))
    for j, cb in enumerate(b, 1):
        curr = [j]
        for i, ca in enumerate(a, 1):
            cost = 0 if ca == cb else 1
            curr.append(min(prev[i] + 1, curr[i - 1] + 1, prev[i - 1] + cost))
        prev = curr
    return prev[-1]


def _lev_similarity(a: str, b: str) -> int:
    if a == b:
        return 100
    max_len = max(len(a), len(b))
    if max_len == 0:
        return 100
    return round((1 - _levenshtein(a, b) / max_len) * 100)


# Alias for backward compatibility with tests
_similarity = _lev_similarity


# ---------------------------------------------------------------------------
# Detection method 2: Keyboard-proximity score
# ---------------------------------------------------------------------------

def _keyboard_distance(ch_a: str, ch_b: str) -> float:
    """
    Return 0.0 if identical, 0.5 if adjacent on keyboard, 1.0 otherwise.
    """
    if ch_a == ch_b:
        return 0.0
    adjacent = _QWERTY_ADJACENT.get(ch_a, "")
    if ch_b in adjacent:
        return 0.5
    return 1.0


def _keyboard_similarity(a: str, b: str) -> int:
    """
    Like Levenshtein but substitution cost is 0.5 for adjacent keys.
    Returns 0-100 similarity score.
    """
    if a == b:
        return 100
    la, lb = len(a), len(b)
    if la == 0 or lb == 0:
        return _lev_similarity(a, b)

    # DP with fractional substitution costs
    prev = [float(i) for i in range(la + 1)]
    for j, cb in enumerate(b, 1):
        curr = [float(j)]
        for i, ca in enumerate(a, 1):
            cost = _keyboard_distance(ca, cb)
            curr.append(min(prev[i] + 1.0, curr[i-1] + 1.0, prev[i-1] + cost))
        prev = curr

    max_len = max(la, lb)
    return round((1 - prev[-1] / max_len) * 100)


# ---------------------------------------------------------------------------
# Detection method 3: Homoglyph / l33t similarity
# ---------------------------------------------------------------------------

def _homoglyph_similarity(a: str, b: str) -> int:
    """
    Normalise both strings through the homoglyph map then compare with
    Levenshtein. Returns 0-100.
    """
    return _lev_similarity(_dehomoglyph(a), _dehomoglyph(b))


# ---------------------------------------------------------------------------
# Detection method 4: Vowel-swap similarity
# ---------------------------------------------------------------------------

_VOWELS = set("aeiou")


def _strip_vowels(s: str) -> str:
    """Remove all vowels from a string, keeping consonants and separators."""
    return "".join(ch for ch in s if ch not in _VOWELS)


def _vowel_similarity(a: str, b: str) -> int:
    """
    Compare consonant skeletons of both names. A high score means the names
    share the same consonant structure — a classic vowel-swap attack signal.
    Only meaningful if the consonant skeletons are at least 3 chars long.
    """
    sa, sb = _strip_vowels(a), _strip_vowels(b)
    if len(sa) < 3 or len(sb) < 3:
        return 0
    return _lev_similarity(sa, sb)


# ---------------------------------------------------------------------------
# Detection method 5: Prefix/suffix padding detection
# ---------------------------------------------------------------------------

def _strip_affixes(name: str) -> Optional[str]:
    """
    If the name has a suspicious prefix or suffix, strip it and return the
    core. Returns None if no affix found.
    """
    for affix in _SUSPICIOUS_AFFIXES:
        if name.startswith(affix) and len(name) > len(affix) + 2:
            return name[len(affix):]
        if name.endswith(affix) and len(name) > len(affix) + 2:
            return name[:-len(affix)]
    return None


def _affix_similarity(candidate: str, legit: str) -> int:
    """
    Strip suspicious affixes from candidate and check if the core matches the
    legit package. Returns 0-100.
    """
    core = _strip_affixes(candidate)
    if core is None:
        return 0
    sim = _lev_similarity(core, legit)
    # Penalise slightly — affix attacks are less certain
    return round(sim * 0.90)


# ---------------------------------------------------------------------------
# Detection method 6: Repetition / omission
# ---------------------------------------------------------------------------

def _dedup_chars(s: str) -> str:
    """Collapse consecutive duplicate characters: 'reeequests' → 'requests'."""
    if not s:
        return s
    result = [s[0]]
    for ch in s[1:]:
        if ch != result[-1]:
            result.append(ch)
    return "".join(result)


def _repetition_similarity(a: str, b: str) -> int:
    """
    Collapse repeated chars in both strings then compare. Catches both
    repetition attacks ('reeequests') and the legit package having them.
    """
    return _lev_similarity(_dedup_chars(a), _dedup_chars(b))


# ---------------------------------------------------------------------------
# Combined scorer
# ---------------------------------------------------------------------------

def _best_score(candidate: str, legit: str) -> tuple[int, str]:
    """
    Run all detection methods against one (candidate, legit) pair.
    Returns (best_score_0_to_100, method_name).
    """
    norm_c = _normalise(candidate)
    norm_l = _normalise(legit)

    scores: list[tuple[int, str]] = [
        (_lev_similarity(norm_c, norm_l),         "levenshtein"),
        (_keyboard_similarity(norm_c, norm_l),    "keyboard_proximity"),
        (_homoglyph_similarity(norm_c, norm_l),   "homoglyph"),
        (_vowel_similarity(norm_c, norm_l),        "vowel_swap"),
        (_affix_similarity(norm_c, norm_l),        "affix_padding"),
        (_repetition_similarity(norm_c, norm_l),   "repetition"),
    ]

    best_score, best_method = max(scores, key=lambda x: x[0])
    return best_score, best_method


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def check(pkg: str, _use_feed: bool = True, pkg_exists_on_pypi: bool = False) -> dict:
    """
    Run multi-method typosquat detection on a package name.

    pkg_exists_on_pypi: set True when the package was found on PyPI (non-404).
        Existing packages require ≥95% similarity to be flagged (vs 75% for
        unknown names), preventing false positives on packages like flask-security
        and django-rest that happen to resemble other package names.

    Returns a dict with keys:
        known_threat           bool
        threat_info            dict | None
        top_matches            list of {package, similarity, method}
        highest_similarity     int   (0–100)
        likely_typosquat       bool
        similar_legit_package  str | None
        detection_method       str | None   — which method flagged it
    """
    # Merge live-feed data into the static lists (cached, fast after first call)
    if _use_feed:
        try:
            from . import threat_feed
            all_threats = {**KNOWN_THREATS, **threat_feed.get_extra_threats()}
            top_pkgs    = threat_feed.get_top_packages(limit=8000)
            # Merge top packages into known packages, deduplicated
            all_packages = list(dict.fromkeys(KNOWN_PACKAGES + top_pkgs))
        except Exception as exc:
            log.debug("threat_feed unavailable: %s — using static lists", exc)
            all_threats  = KNOWN_THREATS
            all_packages = KNOWN_PACKAGES
    else:
        all_threats  = KNOWN_THREATS
        all_packages = KNOWN_PACKAGES

    norm = _normalise(pkg)

    # ── 1. Known-threat database (exact normalised match) ────────────────────
    if norm in all_threats:
        threat = all_threats[norm]
        return {
            "known_threat":          True,
            "threat_info":           threat,
            "top_matches":           [],
            "highest_similarity":    100,
            "likely_typosquat":      True,
            "similar_legit_package": threat.get("target"),
            "detection_method":      "known_threat_db",
        }

    # ── 2–6. Multi-method similarity against all known-good packages ─────────
    scores: list[dict] = []
    for legit in all_packages:
        legit_norm = _normalise(legit)

        # Exact match → this IS a known-good package, not a typosquat
        if norm == legit_norm:
            return {
                "known_threat":          False,
                "threat_info":           None,
                "top_matches":           [{"package": legit, "similarity": 100, "method": "exact"}],
                "highest_similarity":    100,
                "likely_typosquat":      False,
                "similar_legit_package": None,
                "detection_method":      None,
            }

        sim, method = _best_score(pkg, legit)
        scores.append({"package": legit, "similarity": sim, "method": method})

    # Sort descending
    scores.sort(key=lambda x: x["similarity"], reverse=True)
    top = scores[:5]
    highest = top[0]["similarity"] if top else 0
    best_pkg = top[0]["package"] if top else None
    best_method = top[0]["method"] if top else None

    # ── Generic-word guard: common words that are never meaningful typosquats ─
    # "test", "demo", "example", "sample" etc. are typed intentionally and should
    # never be suggested as typosquats of r-test, x-demo, etc.
    _GENERIC_WORDS = frozenset([
        "test", "tests", "demo", "example", "sample", "hello", "world",
        "foo", "bar", "baz", "qux", "tmp", "temp", "dev", "debug",
        "a", "b", "c",
    ])
    if norm in _GENERIC_WORDS:
        highest = 0
        best_pkg = None
        best_method = None

    # ── Known Python stdlib module names — never a typosquat ────────────────
    # These are standard library modules that have no PyPI equivalents.
    # Developers may try `pip install urllib` by mistake; don't call it a typosquat.
    if norm in STDLIB_MODULES:
        highest = 0
        best_pkg = None
        best_method = None

    # ── Repetition guard: repeated-character strings match each other trivially
    # e.g. "aaaaaaaaaaaaaa" is 100% similar to "aaaaaaaaa" — meaningless.
    # If the candidate consists of a single repeated character, skip.
    if len(set(norm.replace("-", "").replace("_", ""))) <= 1:
        highest = 0
        best_pkg = None
        best_method = None

    # ── Length-ratio guard: names that share no common prefix aren't typosquats
    # Real typosquats always share most of their prefix (for edit-distance methods):
    #   "numppy" vs "numpy"   → prefix "nump" (4) ✓ flag
    #   "corp-common" vs "azure-common" → prefix 0 ✗ don't flag
    # Exception 1: similarity ≥90 → high confidence, skip guard.
    # Exception 2: repetition method (e.g. "pytorchh" detected via char repetition)
    #              — these don't need to share a prefix.
    if best_pkg and 75 <= highest < 90 and best_method != "repetition":
        norm_clean  = norm.replace("-","").replace("_","")
        best_clean  = best_pkg.replace("-","").replace("_","")
        common_prefix = 0
        for a, b in zip(norm_clean, best_clean):
            if a == b:
                common_prefix += 1
            else:
                break
        if common_prefix < 3:
            highest = 0
            best_pkg = None
            best_method = None

    # ── Length guard: very short names (≤3 chars) produce noise ─────────────
    likely = (
        highest >= TYPOSQUAT_THRESHOLD
        and len(norm) >= 4
        and best_pkg is not None
    )

    # ── PyPI-existence guard ─────────────────────────────────────────────────
    # If the candidate package EXISTS on PyPI (i.e. the scanner already fetched
    # its metadata without a 404), it is almost certainly a real package and not
    # a typosquat — unless the similarity is extremely high (≥95%).
    if likely and pkg_exists_on_pypi:
        likely = highest >= TYPOSQUAT_THRESHOLD_EXISTING

    return {
        "known_threat":          False,
        "threat_info":           None,
        "top_matches":           top,
        "highest_similarity":    highest,
        "likely_typosquat":      likely,
        "similar_legit_package": best_pkg if likely else None,
        "detection_method":      best_method if likely else None,
    }
