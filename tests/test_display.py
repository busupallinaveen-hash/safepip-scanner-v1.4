"""
Tests for safe_pip.display — Rich terminal output layer.
Tests plain-text and JSON output paths (Rich output tested via CLI tests).
"""

import json
import pytest
from io import StringIO
from unittest.mock import patch
from safe_pip.display import (
    print_plain,
    print_json_result,
    print_batch_table,
    STAGE_LABELS,
    _score_color,
    _vc,
    _dc,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

def make_result(pkg="requests", score=7, verdict="LOW", decision="INSTALL"):
    return {
        "package": pkg,
        "raw_input": pkg,
        "elapsed": 1.23,
        "timestamp": "2026-04-07T10:00:00",
        "pypi": {
            "name": pkg, "version": "2.31.0", "author": "Test Author",
            "license": "MIT", "age_years": 10.0, "release_count": 50,
            "requires_dist": [], "yanked": False, "summary": "Test pkg",
        },
        "typo": {"known_threat": False, "likely_typosquat": False,
                 "similar_legit_package": None, "highest_similarity": 100},
        "osv": {"total": 0, "active": 0},
        "dl_stats": {"human": "45.2M/mo", "tier": "popular", "error": None},
        "static": {"findings": [], "flags": [], "error": None},
        "ai": {
            "score": score, "verdict": verdict, "decision": decision,
            "decision_reason": "Test reason", "known_cves": 0, "trust_score": 95,
            "metrics": {"code_risk": 5, "reputation": 3, "typosquat": 0,
                        "dependency": 8, "maintenance": 4},
            "findings": [{"level": "low", "category": "Code", "text": "No issues"}],
            "analysis": "This package is safe.",
            "recommendation": "Install it.",
            "download_estimate": "45M/mo",
        },
    }


def make_pol(decision="INSTALL"):
    return {"final_decision": decision, "exit_code": 0 if decision == "INSTALL" else 1,
            "triggered_rules": [], "override": False}


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------

class TestScoreColor:
    def test_low_score_green(self):
        assert "green" in _score_color(10)

    def test_medium_score_yellow(self):
        assert "yellow" in _score_color(50)

    def test_high_score_red(self):
        assert "red" in _score_color(80)

    def test_boundary_low_medium(self):
        assert "green" in _score_color(30)
        assert "yellow" in _score_color(31)

    def test_boundary_medium_high(self):
        assert "yellow" in _score_color(65)
        assert "red" in _score_color(66)

    def test_none_returns_white(self):
        assert _score_color(None) == "white"


class TestVerdictColor:
    def test_low_is_green(self):    assert "green"  in _vc("LOW")
    def test_medium_is_yellow(self): assert "yellow" in _vc("MEDIUM")
    def test_high_is_red(self):     assert "red"    in _vc("HIGH")
    def test_unknown_is_white(self): assert _vc("UNKNOWN") == "white"


class TestDecisionColor:
    def test_install_is_green(self): assert "green"  in _dc("INSTALL")
    def test_warn_is_yellow(self):   assert "yellow" in _dc("WARN")
    def test_block_is_red(self):     assert "red"    in _dc("BLOCK")


# ---------------------------------------------------------------------------
# print_plain
# ---------------------------------------------------------------------------

class TestPrintPlain:
    def test_outputs_package_name(self, capsys):
        print_plain(make_result(), make_pol())
        out = capsys.readouterr().out
        assert "requests" in out

    def test_outputs_score(self, capsys):
        print_plain(make_result(score=42), make_pol("WARN"))
        out = capsys.readouterr().out
        assert "42" in out

    def test_outputs_decision(self, capsys):
        print_plain(make_result(decision="BLOCK", verdict="HIGH", score=90), make_pol("BLOCK"))
        out = capsys.readouterr().out
        assert "BLOCK" in out

    def test_outputs_elapsed(self, capsys):
        print_plain(make_result(), make_pol())
        out = capsys.readouterr().out
        assert "1.23" in out

    def test_outputs_findings(self, capsys):
        print_plain(make_result(), make_pol())
        out = capsys.readouterr().out
        assert "Code" in out

    def test_outputs_triggered_rules(self, capsys):
        pol = make_pol("BLOCK")
        pol["triggered_rules"] = ["rule: Not on PyPI"]
        print_plain(make_result(), pol)
        out = capsys.readouterr().out
        assert "Not on PyPI" in out


# ---------------------------------------------------------------------------
# print_json_result
# ---------------------------------------------------------------------------

class TestPrintJsonResult:
    def test_valid_json(self, capsys):
        print_json_result(make_result(), make_pol())
        out = capsys.readouterr().out
        parsed = json.loads(out)
        assert parsed["package"] == "requests"

    def test_all_required_fields(self, capsys):
        print_json_result(make_result(), make_pol())
        parsed = json.loads(capsys.readouterr().out)
        for field in ["package", "version", "score", "verdict", "decision",
                      "trust_score", "known_cves", "metrics", "findings",
                      "analysis", "recommendation", "elapsed", "timestamp"]:
            assert field in parsed, f"Missing field: {field}"

    def test_score_correct(self, capsys):
        print_json_result(make_result(score=42), make_pol())
        assert json.loads(capsys.readouterr().out)["score"] == 42

    def test_decision_from_policy(self, capsys):
        print_json_result(make_result(), make_pol("BLOCK"))
        assert json.loads(capsys.readouterr().out)["decision"] == "BLOCK"

    def test_triggered_rules_included(self, capsys):
        pol = make_pol("WARN")
        pol["triggered_rules"] = ["rule: age_lt 1 year"]
        print_json_result(make_result(), pol)
        parsed = json.loads(capsys.readouterr().out)
        assert "age_lt" in parsed["triggered_rules"][0]

    def test_none_pypi_handled(self, capsys):
        r = make_result()
        r["pypi"] = None
        print_json_result(r, make_pol())
        parsed = json.loads(capsys.readouterr().out)
        assert parsed["version"] is None


# ---------------------------------------------------------------------------
# STAGE_LABELS
# ---------------------------------------------------------------------------

class TestStageLabels:
    def test_all_expected_stages_present(self):
        expected = [
            "intercept", "pypi_fetch", "pypi_fetch_done", "pypi_not_found",
            "typosquat", "osv_lookup", "osv_done", "dl_stats", "dl_done",
            "static", "reputation", "ai_scoring",
        ]
        for stage in expected:
            assert stage in STAGE_LABELS, f"Missing stage: {stage}"

    def test_all_labels_are_strings(self):
        for key, val in STAGE_LABELS.items():
            assert isinstance(val, str) and len(val) > 0

    def test_labels_end_with_ellipsis_or_text(self):
        # All active stages should be descriptive
        assert "PyPI" in STAGE_LABELS["pypi_fetch"]
        assert "risk" in STAGE_LABELS["ai_scoring"].lower() or "scor" in STAGE_LABELS["ai_scoring"].lower()
