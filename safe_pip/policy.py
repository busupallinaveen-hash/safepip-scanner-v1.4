"""
Policy engine — evaluates scan results against configuration rules.

Loads .safe-pip.yml (or defaults), applies allow/block lists and custom
rules, then returns a policy evaluation dict with a final decision.

Usage:
    from safe_pip import policy
    cfg = policy.load_config(None)          # load from cwd or defaults
    eval = policy.evaluate(scan_result, cfg)
    # eval["final_decision"]  → "INSTALL" | "WARN" | "BLOCK"
    # eval["exit_code"]       → 0 | 1
    # eval["triggered_rules"] → list[str]
    # eval["override"]        → bool
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Optional

log = logging.getLogger(__name__)

try:
    import yaml
    _YAML_AVAILABLE = True
except ImportError:
    _YAML_AVAILABLE = False

# ---------------------------------------------------------------------------
# Default configuration
# ---------------------------------------------------------------------------

DEFAULT_CONFIG: dict = {
    "version": "1.0",
    "risk": {
        "threshold_warn":  30,
        "threshold_block": 65,
        "fail_on_high":    True,
        "warn_on_medium":  True,
    },
    "analysis": {
        "pypi_fetch":           True,
        "typosquat_detection":  True,
        "cve_lookup":           True,
        "ai_analysis":          True,
    },
    "output": {
        "format":        "rich",
        "show_metrics":  True,
        "show_findings": True,
    },
    "allowlist": [
        "numpy", "requests", "django", "flask", "pandas",
    ],
    "blocklist": [],
    "rules": [
        {
            "action":      "block",
            "condition":   "not_on_pypi",
            "description": "Block packages not found on PyPI",
        },
        {
            "action":      "block",
            "condition":   "typosquat_sim",
            "value":       "85",
            "description": "Block likely typosquats (>=85% similar to known package)",
        },
        {
            "action":      "warn",
            "condition":   "age_lt",
            "value":       "1",
            "description": "Warn for packages less than 1 year old",
        },
    ],
}


# ---------------------------------------------------------------------------
# Config loader
# ---------------------------------------------------------------------------

_CONFIG_FILENAMES = [".safe-pip.yml", ".safe-pip.yaml", "safe-pip.yml"]


def _find_config() -> Optional[Path]:
    """Search cwd and parents for a config file."""
    cwd = Path.cwd()
    for directory in [cwd, *cwd.parents]:
        for name in _CONFIG_FILENAMES:
            candidate = directory / name
            if candidate.is_file():
                return candidate
    return None


def _merge(base: dict, override: dict) -> dict:
    """Deep-merge *override* into *base* (non-destructively)."""
    result = dict(base)
    for key, val in override.items():
        if key in result and isinstance(result[key], dict) and isinstance(val, dict):
            result[key] = _merge(result[key], val)
        else:
            result[key] = val
    return result


def _validate_config(cfg: dict) -> dict:
    """
    Validate and sanitise a loaded config dict.

    Enforces that warn_threshold < block_threshold. If the user has set
    them the wrong way around, swaps them and logs a warning. Clamps both
    values to the range [1, 99].
    """
    risk = cfg.get("risk", {})
    warn  = int(risk.get("threshold_warn",  30))
    block = int(risk.get("threshold_block", 65))

    warn  = max(1, min(warn,  99))
    block = max(1, min(block, 99))

    if warn >= block:
        log.warning(
            "Config error: threshold_warn (%d) >= threshold_block (%d) — "
            "swapping values to restore valid ordering.",
            warn, block,
        )
        warn, block = min(warn, block) - 5, max(warn, block)
        warn = max(1, warn)

    cfg.setdefault("risk", {})
    cfg["risk"]["threshold_warn"]  = warn
    cfg["risk"]["threshold_block"] = block
    return cfg


def load_config(path: Optional[str] = None) -> dict:
    """
    Load and return the resolved configuration dict.

    Search order:
      1. *path* if provided
      2. SAFE_PIP_CONFIG env var
      3. Auto-discovery from cwd upwards
      4. Built-in defaults

    Always validates the returned config before returning it.
    """
    cfg_path: Optional[Path] = None

    if path:
        cfg_path = Path(path)
    elif os.environ.get("SAFE_PIP_CONFIG"):
        cfg_path = Path(os.environ["SAFE_PIP_CONFIG"])
    else:
        cfg_path = _find_config()

    if cfg_path is None or not cfg_path.is_file():
        return _validate_config(dict(DEFAULT_CONFIG))

    if not _YAML_AVAILABLE:
        log.warning("pyyaml not installed — using default config")
        return _validate_config(dict(DEFAULT_CONFIG))

    try:
        with open(cfg_path, "r", encoding="utf-8") as fh:
            user_cfg = yaml.safe_load(fh) or {}
        if not isinstance(user_cfg, dict):
            log.warning("Config file %s did not parse as a dict — using defaults", cfg_path)
            return _validate_config(dict(DEFAULT_CONFIG))
        merged = _merge(DEFAULT_CONFIG, user_cfg)
        log.debug("Loaded config from %s", cfg_path)
        return _validate_config(merged)
    except Exception as exc:
        log.warning("Failed to load config from %s: %s — using defaults", cfg_path, exc)
        return _validate_config(dict(DEFAULT_CONFIG))


# ---------------------------------------------------------------------------
# Policy evaluation
# ---------------------------------------------------------------------------

def _ai_decision_from_score(score: int, threshold_warn: int, threshold_block: int) -> str:
    if score > threshold_block:
        return "BLOCK"
    if score > threshold_warn:
        return "WARN"
    return "INSTALL"


def evaluate(result: dict, cfg: dict) -> dict:
    """
    Evaluate a scan result against the loaded configuration.

    Returns:
        {
          final_decision:  "INSTALL" | "WARN" | "BLOCK",
          exit_code:       0 | 1,
          triggered_rules: list[str],
          override:        bool,   True when allow/block list overrode AI
        }
    """
    pkg     = result.get("package", "")
    ai      = result.get("ai") or {}
    pypi    = result.get("pypi")
    typo    = result.get("typo") or {}
    osv_res = result.get("osv") or {}

    risk_cfg     = cfg.get("risk", DEFAULT_CONFIG["risk"])
    threshold_warn  = int(risk_cfg.get("threshold_warn",  30))
    threshold_block = int(risk_cfg.get("threshold_block", 65))
    allowlist    = [n.lower() for n in cfg.get("allowlist", [])]
    blocklist    = [n.lower() for n in cfg.get("blocklist", [])]
    rules        = cfg.get("rules", [])

    triggered: list[str] = []
    override = False

    # 1. Explicit blocklist — always BLOCK
    if pkg.lower() in blocklist:
        triggered.append(f"blocklist: '{pkg}' is in the blocklist")
        return _result("BLOCK", triggered, override=True)

    # 2. Explicit allowlist — always INSTALL (skip further checks)
    if pkg.lower() in allowlist:
        triggered.append(f"allowlist: '{pkg}' is trusted")
        return _result("INSTALL", triggered, override=True)

    # 3. Start from AI decision (fallback to score-based if AI failed)
    ai_score    = ai.get("score")
    ai_decision = ai.get("decision", "INSTALL")
    if ai_score is not None:
        ai_decision = _ai_decision_from_score(ai_score, threshold_warn, threshold_block)

    decision = ai_decision

    # 4. Apply custom rules — rules can only tighten the decision
    for rule in rules:
        action    = rule.get("action", "warn").upper()
        condition = rule.get("condition", "")
        value     = rule.get("value", "")
        desc      = rule.get("description", condition)

        matched = False

        if condition == "not_on_pypi":
            matched = pypi is None

        elif condition == "typosquat_sim":
            threshold = int(value) if value else 85
            sim = int(typo.get("highest_similarity", 0) or 0)
            matched = bool(
                (typo.get("likely_typosquat") or typo.get("known_threat"))
                and sim >= threshold
            )

        elif condition == "age_lt":
            raw_age = (pypi or {}).get("age_years")
            age_years: float = float(raw_age) if raw_age is not None else 999.0
            threshold_f = float(value) if value else 1.0
            matched = age_years < threshold_f

        elif condition == "cve_count_gt":
            threshold = int(value) if value else 0
            matched = osv_res.get("total", 0) > threshold

        elif condition == "score_gt":
            threshold = int(value) if value else threshold_block
            matched = (ai_score or 0) > threshold

        elif condition == "yanked":
            matched = bool((pypi or {}).get("yanked"))

        if matched:
            triggered.append(f"rule: {desc}")
            if action == "BLOCK" and decision != "BLOCK":
                decision = "BLOCK"
            elif action == "WARN" and decision == "INSTALL":
                decision = "WARN"

    # 5. Known-threat hard BLOCK
    if typo.get("known_threat"):
        triggered.append("typosquat: package is in the known-threat database")
        decision = "BLOCK"

    # 6. Known-dangerous package (abandoned/CVE) from local scorer
    if ai.get("known_dangerous"):
        triggered.append("known-dangerous: package is abandoned or has unpatched CVEs")

    return _result(decision, triggered, override=override)


def _result(decision: str, triggered: list, override: bool = False) -> dict:
    return {
        "final_decision":  decision,
        "exit_code":       0 if decision == "INSTALL" else 1,
        "triggered_rules": triggered,
        "override":        override,
    }
