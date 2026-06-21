"""
Tests for safe_pip.policy — rule evaluation engine and config loader.
No network required.
"""

import os
import pytest
from pathlib import Path
from safe_pip.policy import (
    load_config,
    evaluate,
    _validate_config,
    _merge,
    DEFAULT_CONFIG,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def make_result(pkg="requests", score=7, verdict="LOW", decision="INSTALL",
                pypi=True, typo_threat=False, typo_squat=False, typo_sim=0,
                typo_similar=None, cves=0, age=10.0, yanked=False):
    return {
        "package": pkg,
        "ai": {"score": score, "verdict": verdict, "decision": decision},
        "pypi": {
            "version": "1.0.0", "age_years": age, "yanked": yanked,
            "requires_dist": [],
        } if pypi else None,
        "typo": {
            "known_threat": typo_threat,
            "threat_info": {"type": "typosquat", "target": "requests", "severity": "HIGH"} if typo_threat else None,
            "likely_typosquat": typo_squat,
            "highest_similarity": typo_sim,
            "similar_legit_package": typo_similar,
        },
        "osv": {"total": cves, "active": cves},
    }


# ---------------------------------------------------------------------------
# _merge
# ---------------------------------------------------------------------------

class TestMerge:
    def test_override_simple_key(self):
        base = {"a": 1, "b": 2}
        result = _merge(base, {"b": 99})
        assert result["b"] == 99
        assert result["a"] == 1

    def test_deep_merge(self):
        base = {"risk": {"threshold_warn": 30, "threshold_block": 65}}
        override = {"risk": {"threshold_warn": 20}}
        result = _merge(base, override)
        assert result["risk"]["threshold_warn"] == 20
        assert result["risk"]["threshold_block"] == 65

    def test_new_key_added(self):
        result = _merge({"a": 1}, {"b": 2})
        assert result["b"] == 2

    def test_base_not_mutated(self):
        base = {"a": 1}
        _merge(base, {"a": 99})
        assert base["a"] == 1


# ---------------------------------------------------------------------------
# _validate_config
# ---------------------------------------------------------------------------

class TestValidateConfig:
    def test_valid_thresholds_unchanged(self):
        cfg = {"risk": {"threshold_warn": 30, "threshold_block": 65}}
        out = _validate_config(cfg)
        assert out["risk"]["threshold_warn"] == 30
        assert out["risk"]["threshold_block"] == 65

    def test_inverted_thresholds_swapped(self):
        cfg = {"risk": {"threshold_warn": 70, "threshold_block": 20}}
        out = _validate_config(cfg)
        assert out["risk"]["threshold_warn"] < out["risk"]["threshold_block"]

    def test_values_clamped_to_99(self):
        cfg = {"risk": {"threshold_warn": 0, "threshold_block": 200}}
        out = _validate_config(cfg)
        assert 1 <= out["risk"]["threshold_warn"] <= 99
        assert 1 <= out["risk"]["threshold_block"] <= 99

    def test_equal_thresholds_fixed(self):
        cfg = {"risk": {"threshold_warn": 50, "threshold_block": 50}}
        out = _validate_config(cfg)
        assert out["risk"]["threshold_warn"] < out["risk"]["threshold_block"]


# ---------------------------------------------------------------------------
# load_config
# ---------------------------------------------------------------------------

class TestLoadConfig:
    def test_returns_defaults_when_no_file(self):
        cfg = load_config(None)
        assert "risk" in cfg
        assert "allowlist" in cfg
        assert "rules" in cfg
        assert cfg["risk"]["threshold_warn"] == 30
        assert cfg["risk"]["threshold_block"] == 65

    def test_nonexistent_path_returns_defaults(self):
        cfg = load_config("/nonexistent/path/.safe-pip.yml")
        assert cfg["risk"]["threshold_warn"] == 30

    def test_valid_yaml_file_loaded(self, tmp_path):
        config_file = tmp_path / ".safe-pip.yml"
        config_file.write_text(
            "risk:\n  threshold_warn: 20\n  threshold_block: 70\n"
        )
        cfg = load_config(str(config_file))
        assert cfg["risk"]["threshold_warn"] == 20
        assert cfg["risk"]["threshold_block"] == 70

    def test_partial_yaml_merged_with_defaults(self, tmp_path):
        config_file = tmp_path / ".safe-pip.yml"
        config_file.write_text("risk:\n  threshold_warn: 25\n")
        cfg = load_config(str(config_file))
        assert cfg["risk"]["threshold_warn"] == 25
        # block threshold kept from defaults
        assert cfg["risk"]["threshold_block"] == DEFAULT_CONFIG["risk"]["threshold_block"]

    def test_invalid_yaml_returns_defaults(self, tmp_path):
        config_file = tmp_path / ".safe-pip.yml"
        config_file.write_text("{invalid yaml{{{\n")
        cfg = load_config(str(config_file))
        assert cfg["risk"]["threshold_warn"] == 30

    def test_env_var_path_used(self, tmp_path, monkeypatch):
        config_file = tmp_path / "custom.yml"
        config_file.write_text("risk:\n  threshold_warn: 15\n")
        monkeypatch.setenv("SAFE_PIP_CONFIG", str(config_file))
        cfg = load_config(None)
        assert cfg["risk"]["threshold_warn"] == 15

    def test_explicit_path_overrides_env(self, tmp_path, monkeypatch):
        env_file = tmp_path / "env.yml"
        env_file.write_text("risk:\n  threshold_warn: 10\n")
        explicit_file = tmp_path / "explicit.yml"
        explicit_file.write_text("risk:\n  threshold_warn: 40\n")
        monkeypatch.setenv("SAFE_PIP_CONFIG", str(env_file))
        cfg = load_config(str(explicit_file))
        assert cfg["risk"]["threshold_warn"] == 40

    def test_validation_applied_to_loaded_config(self, tmp_path):
        # Inverted thresholds should be fixed even when loaded from file
        config_file = tmp_path / ".safe-pip.yml"
        config_file.write_text(
            "risk:\n  threshold_warn: 80\n  threshold_block: 20\n"
        )
        cfg = load_config(str(config_file))
        assert cfg["risk"]["threshold_warn"] < cfg["risk"]["threshold_block"]


# ---------------------------------------------------------------------------
# evaluate — allowlist / blocklist
# ---------------------------------------------------------------------------

class TestEvaluateOverrides:
    def test_allowlist_package_always_install(self):
        cfg = {**DEFAULT_CONFIG, "allowlist": ["requests"], "blocklist": [], "rules": []}
        pol = evaluate(make_result("requests", score=50), cfg)
        assert pol["final_decision"] == "INSTALL"
        assert pol["override"] is True

    def test_blocklist_package_always_block(self):
        cfg = {**DEFAULT_CONFIG, "allowlist": [], "blocklist": ["evil-pkg"], "rules": []}
        pol = evaluate(make_result("evil-pkg", score=5), cfg)
        assert pol["final_decision"] == "BLOCK"
        assert pol["override"] is True

    def test_blocklist_beats_allowlist(self):
        # If a package is in both (misconfiguration), blocklist wins
        cfg = {**DEFAULT_CONFIG, "allowlist": ["evil"], "blocklist": ["evil"], "rules": []}
        pol = evaluate(make_result("evil"), cfg)
        assert pol["final_decision"] == "BLOCK"

    def test_allowlist_case_insensitive(self):
        cfg = {**DEFAULT_CONFIG, "allowlist": ["requests"], "blocklist": [], "rules": []}
        pol = evaluate(make_result("Requests"), cfg)
        assert pol["final_decision"] == "INSTALL"


# ---------------------------------------------------------------------------
# evaluate — score-based decisions
# ---------------------------------------------------------------------------

class TestEvaluateScores:
    def setup_method(self):
        self.cfg = {**DEFAULT_CONFIG, "allowlist": [], "blocklist": [], "rules": []}

    def test_low_score_install(self):
        pol = evaluate(make_result(score=10, verdict="LOW", decision="INSTALL"), self.cfg)
        assert pol["final_decision"] == "INSTALL"

    def test_medium_score_warn(self):
        pol = evaluate(make_result(score=50, verdict="MEDIUM", decision="WARN"), self.cfg)
        assert pol["final_decision"] == "WARN"

    def test_high_score_block(self):
        pol = evaluate(make_result(score=80, verdict="HIGH", decision="BLOCK"), self.cfg)
        assert pol["final_decision"] == "BLOCK"

    def test_exit_code_0_on_install(self):
        pol = evaluate(make_result(score=5), self.cfg)
        assert pol["exit_code"] == 0

    def test_exit_code_1_on_block(self):
        pol = evaluate(make_result(score=90, verdict="HIGH", decision="BLOCK"), self.cfg)
        assert pol["exit_code"] == 1

    def test_exit_code_1_on_warn(self):
        pol = evaluate(make_result(score=50, verdict="MEDIUM", decision="WARN"), self.cfg)
        assert pol["exit_code"] == 1


# ---------------------------------------------------------------------------
# evaluate — custom rules
# ---------------------------------------------------------------------------

class TestEvaluateRules:
    def test_not_on_pypi_rule_blocks(self):
        cfg = {**DEFAULT_CONFIG, "allowlist": [], "blocklist": [], "rules": [
            {"action": "block", "condition": "not_on_pypi", "value": "", "description": "Not on PyPI"},
        ]}
        pol = evaluate(make_result("fake-pkg", pypi=False), cfg)
        assert pol["final_decision"] == "BLOCK"
        assert any("Not on PyPI" in r for r in pol["triggered_rules"])

    def test_typosquat_sim_rule_blocks(self):
        cfg = {**DEFAULT_CONFIG, "allowlist": [], "blocklist": [], "rules": [
            {"action": "block", "condition": "typosquat_sim", "value": "85", "description": "Typosquat"},
        ]}
        r = make_result("numpyy", typo_squat=True, typo_sim=90, typo_similar="numpy")
        pol = evaluate(r, cfg)
        assert pol["final_decision"] == "BLOCK"

    def test_age_lt_rule_warns(self):
        cfg = {**DEFAULT_CONFIG, "allowlist": [], "blocklist": [], "rules": [
            {"action": "warn", "condition": "age_lt", "value": "1", "description": "Too new"},
        ]}
        pol = evaluate(make_result(score=5, age=0.3), cfg)
        assert pol["final_decision"] == "WARN"
        assert any("Too new" in r for r in pol["triggered_rules"])

    def test_yanked_rule_blocks(self):
        cfg = {**DEFAULT_CONFIG, "allowlist": [], "blocklist": [], "rules": [
            {"action": "block", "condition": "yanked", "value": "", "description": "Yanked"},
        ]}
        pol = evaluate(make_result(yanked=True), cfg)
        assert pol["final_decision"] == "BLOCK"

    def test_known_threat_always_blocks(self):
        cfg = {**DEFAULT_CONFIG, "allowlist": [], "blocklist": [], "rules": []}
        pol = evaluate(make_result("colourama", typo_threat=True), cfg)
        assert pol["final_decision"] == "BLOCK"
        assert any("threat" in r.lower() for r in pol["triggered_rules"])

    def test_warn_rule_cannot_downgrade_block(self):
        cfg = {**DEFAULT_CONFIG, "allowlist": [], "blocklist": [], "rules": [
            {"action": "warn", "condition": "age_lt", "value": "100", "description": "Warn age"},
        ]}
        # AI already said BLOCK — warn rule should not downgrade it
        pol = evaluate(make_result(score=90, verdict="HIGH", decision="BLOCK"), cfg)
        assert pol["final_decision"] == "BLOCK"

    def test_triggered_rules_list_populated(self):
        cfg = {**DEFAULT_CONFIG, "allowlist": [], "blocklist": [], "rules": [
            {"action": "block", "condition": "not_on_pypi", "value": "", "description": "Not on PyPI"},
        ]}
        pol = evaluate(make_result(pypi=False), cfg)
        assert len(pol["triggered_rules"]) > 0

    def test_result_keys_present(self):
        cfg = load_config(None)
        pol = evaluate(make_result(), cfg)
        for key in ["final_decision", "exit_code", "triggered_rules", "override"]:
            assert key in pol
