"""
Targeted tests to close remaining coverage gaps across all modules.
Each test is written to exercise a specific uncovered line or branch.
No network required — all external calls mocked.
"""

import json
import os
import subprocess
import pytest
import urllib.error
from unittest.mock import patch, MagicMock
from pathlib import Path
from unittest.mock import patch, MagicMock
from click.testing import CliRunner

from safe_pip.cli import main
from safe_pip.db import DB, _db_path
from safe_pip.display import (
    print_header, print_result, print_batch_table, make_progress,
    _score_color, STAGE_LABELS,
)
from safe_pip.osv import query, OSV_QUERY_URL
from safe_pip.policy import load_config, evaluate, _validate_config
from safe_pip.pypistats import fetch, PYPISTATS_RECENT_URL
from safe_pip.typosquat import _similarity
from safe_pip import scanner


# ---------------------------------------------------------------------------
# Shared fixtures
# ---------------------------------------------------------------------------

def make_scan_result(pkg="requests", score=7, verdict="LOW", decision="INSTALL"):
    return {
        "package": pkg, "raw_input": pkg,
        "pypi": {"name": pkg, "version": "2.31.0", "author": "Test",
                 "license": "MIT", "requires_python": ">=3.7",
                 "age_years": 10.0, "release_count": 50,
                 "requires_dist": [], "classifiers": [],
                 "yanked": False, "summary": "", "keywords": "",
                 "homepage": "", "pypi_exists": True},
        "typo": {"known_threat": False, "threat_info": None,
                 "top_matches": [], "highest_similarity": 0,
                 "likely_typosquat": False, "similar_legit_package": None},
        "osv": {"total": 0, "active": 0, "critical": 0, "high": 0,
                "medium": 0, "low": 0, "cve_ids": [], "vulns": [], "error": None},
        "dl_stats": {"last_day": 1000, "last_week": 7000, "last_month": 30000,
                     "human": "30.0K/mo", "reputation_signal": 55,
                     "tier": "minimal", "error": None},
        "static": {"findings": [], "flags": [], "error": None},
        "ai": {"score": score, "verdict": verdict, "decision": decision,
               "decision_reason": "test", "download_estimate": "30M/mo",
               "known_cves": 0, "trust_score": 95,
               "metrics": {"code_risk": 5, "reputation": 5, "typosquat": 0,
                           "dependency": 5, "maintenance": 5},
               "findings": [{"level": "low", "category": "Code", "text": "OK"}],
               "analysis": "Safe.", "recommendation": "Install."},
        "elapsed": 1.0, "timestamp": "2026-04-09T12:00:00",
    }


def make_pol(decision="INSTALL"):
    return {"final_decision": decision,
            "exit_code": 0 if decision == "INSTALL" else 1,
            "triggered_rules": [], "override": False}


# ===========================================================================
# display.py — print_header, make_progress, print_result, print_batch_table
# ===========================================================================

class TestDisplayRichPaths:
    """Exercise Rich terminal output paths (captured via capsys)."""

    def test_print_header_runs(self, capsys):
        print_header()
        # Rich output goes to Rich's console, not capsys — just ensure no exception

    def test_make_progress_returns_progress_object(self):
        from rich.progress import Progress
        p = make_progress()
        assert isinstance(p, Progress)

    def test_print_result_low_risk(self):
        r = make_scan_result("requests", 7, "LOW", "INSTALL")
        pol = make_pol("INSTALL")
        print_result(r, pol)  # must not raise

    def test_print_result_high_risk_with_threat(self):
        r = make_scan_result("colourama", 95, "HIGH", "BLOCK")
        r["typo"]["known_threat"] = True
        r["osv"]["total"] = 2
        pol = make_pol("BLOCK")
        pol["triggered_rules"] = ["rule: known threat"]
        print_result(r, pol)

    def test_print_result_medium_typosquat(self):
        r = make_scan_result("numpyy", 80, "HIGH", "BLOCK")
        r["typo"]["likely_typosquat"] = True
        r["typo"]["similar_legit_package"] = "numpy"
        print_result(r, pol=make_pol("BLOCK"))

    def test_print_result_no_pypi(self):
        r = make_scan_result("ghost-pkg", 90, "HIGH", "BLOCK")
        r["pypi"] = None
        r["dl_stats"] = None
        print_result(r, make_pol("BLOCK"))

    def test_print_result_with_metrics(self):
        r = make_scan_result()
        r["ai"]["metrics"] = {"code_risk": 20, "reputation": 30,
                              "typosquat": 5, "dependency": 10, "maintenance": 15}
        print_result(r, make_pol())

    def test_print_result_with_findings(self):
        r = make_scan_result("evil", 90, "HIGH", "BLOCK")
        r["ai"]["findings"] = [
            {"level": "high",   "category": "Supply Chain", "text": "Typosquat detected"},
            {"level": "medium", "category": "Code",         "text": "Suspicious import"},
            {"level": "low",    "category": "Maintenance",  "text": "No changelog"},
        ]
        print_result(r, make_pol("BLOCK"))

    def test_print_batch_table_empty(self, capsys):
        print_batch_table([])  # should print "No results"

    def test_print_batch_table_mixed(self):
        results = [
            make_scan_result("requests", 7,  "LOW",    "INSTALL"),
            make_scan_result("evil",     90, "HIGH",   "BLOCK"),
            make_scan_result("risky",    45, "MEDIUM", "WARN"),
        ]
        print_batch_table(results)  # must not raise

    def test_print_batch_table_cve_highlight(self):
        r = make_scan_result("cryptography", 35, "MEDIUM", "WARN")
        r["osv"]["total"] = 5
        print_batch_table([r])

    def test_print_batch_table_no_score(self):
        r = make_scan_result()
        r["ai"]["score"] = None
        print_batch_table([r])


# ===========================================================================
# cli.py — _run_scan plain/json paths, history rich table, scan error path
# ===========================================================================

class TestCliRunScanPaths:
    """Test _run_scan output modes and error handling."""

    def test_run_scan_plain_output(self):
        runner = CliRunner()
        cfg = load_config(None)
        with patch("safe_pip.scanner.scan", return_value=make_scan_result()), \
             patch("safe_pip.policy.load_config", return_value=cfg):
            result = runner.invoke(main, ["scan", "requests", "--output", "plain"])
        assert result.exit_code == 0

    def test_run_scan_plain_error_message(self):
        runner = CliRunner()
        with patch("safe_pip.cli._run_scan", side_effect=RuntimeError("Network error")):
            result = runner.invoke(main, ["scan", "requests", "--output", "plain"])
        assert result.exit_code != 0

    def test_history_rich_with_rows(self):
        runner = CliRunner()
        rows = [
            {"id": 1, "package": "requests", "version": "2.31.0",
             "score": 7, "verdict": "LOW", "decision": "INSTALL",
             "known_cves": 0, "scanned_at": "2026-04-09T10:00:00",
             "downloads": "30M/mo", "dl_tier": "popular",
             "analysis": "Safe.", "findings": [], "pypi_json": {},
             "typo_json": {}, "osv_json": {}, "ai_json": {}},
            {"id": 2, "package": "evil", "version": "0.1.0",
             "score": 95, "verdict": "HIGH", "decision": "BLOCK",
             "known_cves": 2, "scanned_at": "2026-04-09T11:00:00",
             "downloads": None, "dl_tier": None,
             "analysis": None, "findings": [], "pypi_json": {},
             "typo_json": {}, "osv_json": {}, "ai_json": {}},
        ]
        with patch("safe_pip.cli.get_db") as mock_db:
            db_inst = MagicMock()
            db_inst.recent.return_value = rows
            db_inst.db_path.return_value = ":memory:"
            mock_db.return_value = db_inst
            result = runner.invoke(main, ["history"])
        assert result.exit_code == 0

    def test_history_rich_no_rows(self):
        runner = CliRunner()
        with patch("safe_pip.cli.get_db") as mock_db:
            db_inst = MagicMock()
            db_inst.recent.return_value = []
            db_inst.db_path.return_value = ":memory:"
            mock_db.return_value = db_inst
            result = runner.invoke(main, ["history"])
        assert result.exit_code == 0

    def test_batch_sarif_output(self, tmp_path):
        req_file = tmp_path / "requirements.txt"
        req_file.write_text("requests\n")
        sarif_file = str(tmp_path / "out.sarif")
        runner = CliRunner()
        with patch("safe_pip.cli._run_scan") as mock_scan:
            mock_scan.return_value = (
                make_scan_result("requests", 7, "LOW", "INSTALL"),
                make_pol("INSTALL"),
            )
            result = runner.invoke(main, [
                "batch", str(req_file), "--output", "plain",
                "--sarif", sarif_file,
            ])
        assert result.exit_code == 0
        assert Path(sarif_file).exists()

    def test_batch_summary_only(self, tmp_path):
        req_file = tmp_path / "requirements.txt"
        req_file.write_text("requests\nnumpy\n")
        runner = CliRunner()
        with patch("safe_pip.cli._run_scan") as mock_scan:
            mock_scan.return_value = (
                make_scan_result("requests", 7, "LOW", "INSTALL"),
                make_pol("INSTALL"),
            )
            result = runner.invoke(main, [
                "batch", str(req_file), "--output", "plain", "--summary-only",
            ])
        assert result.exit_code == 0

    def test_batch_empty_file(self, tmp_path):
        req_file = tmp_path / "requirements.txt"
        req_file.write_text("# just a comment\n\n")
        runner = CliRunner()
        result = runner.invoke(main, ["batch", str(req_file), "--output", "plain"])
        assert result.exit_code == 0

    def test_batch_scan_error_marks_block(self, tmp_path):
        req_file = tmp_path / "requirements.txt"
        req_file.write_text("bad-pkg\n")
        runner = CliRunner()
        with patch("safe_pip.cli._run_scan", side_effect=RuntimeError("scan failed")):
            result = runner.invoke(main, ["batch", str(req_file), "--output", "plain"])
        assert result.exit_code == 1


# ===========================================================================
# db.py — _db_path env var, in-memory fallback, migration path
# ===========================================================================

class TestDbPaths:
    def test_db_path_uses_env_var(self, tmp_path, monkeypatch):
        custom = str(tmp_path / "custom.db")
        monkeypatch.setenv("SAFE_PIP_DB", custom)
        p = _db_path()
        assert str(p) == custom

    def test_db_path_permission_error_returns_none(self, monkeypatch):
        monkeypatch.delenv("SAFE_PIP_DB", raising=False)
        with patch("safe_pip.db.Path.mkdir", side_effect=PermissionError):
            p = _db_path()
        assert p is None

    def test_db_migration_runs_on_fresh_db(self, tmp_path):
        db = DB(path=tmp_path / "test.db")
        version = db._conn.execute("PRAGMA user_version").fetchone()[0]
        assert version == DB._SCHEMA_VERSION
        db.close()

    def test_db_migration_idempotent_on_existing(self, tmp_path):
        """Opening the same DB twice should not fail or reset version."""
        p = tmp_path / "test.db"
        db1 = DB(path=p)
        db1.close()
        db2 = DB(path=p)
        version = db2._conn.execute("PRAGMA user_version").fetchone()[0]
        assert version == DB._SCHEMA_VERSION
        db2.close()

    def test_row_to_dict_invalid_json_handled(self):
        db = DB(":memory:")
        # Insert a row with invalid JSON in findings
        db._conn.execute(
            "INSERT INTO scans (package, scanned_at, findings) VALUES (?, ?, ?)",
            ("test", "2026-01-01", "not-valid-json")
        )
        db._conn.commit()
        rows = db.recent(limit=1)
        # Should not raise — invalid JSON left as string
        assert rows[0]["package"] == "test"
        db.close()


# ===========================================================================
# osv.py — general RequestException branch
# ===========================================================================

class TestOsvEdgeCases:
    def test_general_request_exception(self):
        with patch("urllib.request.urlopen",
                   side_effect=urllib.error.URLError("generic error")):
            r = query("test-pkg")
        assert r["error"] is not None
        assert r["total"] == 0

    def test_unexpected_exception(self):
        with patch("urllib.request.urlopen", side_effect=Exception("unexpected")):
            r = query("test-pkg")
        assert r["error"] is not None


# ===========================================================================
# policy.py — cve_count_gt rule, score_gt rule, yanked rule, not-dict yaml
# ===========================================================================

class TestPolicyEdgeCases:
    def _cfg(self, rules):
        return {**load_config(None), "allowlist": [], "blocklist": [], "rules": rules}

    def _result(self, cves=0, score=50, yanked=False, age=5.0):
        return {
            "package": "testpkg",
            "ai": {"score": score, "verdict": "MEDIUM", "decision": "WARN"},
            "pypi": {"version": "1.0", "age_years": age, "yanked": yanked, "requires_dist": []},
            "typo": {"known_threat": False, "likely_typosquat": False,
                     "highest_similarity": 0, "similar_legit_package": None},
            "osv": {"total": cves, "active": cves},
        }

    def test_cve_count_gt_rule_triggers(self):
        cfg = self._cfg([{"action": "block", "condition": "cve_count_gt",
                           "value": "2", "description": "Too many CVEs"}])
        pol = evaluate(self._result(cves=5), cfg)
        assert pol["final_decision"] == "BLOCK"
        assert any("CVE" in r for r in pol["triggered_rules"])

    def test_cve_count_gt_rule_not_triggered(self):
        cfg = self._cfg([{"action": "block", "condition": "cve_count_gt",
                           "value": "10", "description": "Too many CVEs"}])
        pol = evaluate(self._result(cves=3), cfg)
        assert pol["final_decision"] != "BLOCK"

    def test_score_gt_rule_triggers(self):
        cfg = self._cfg([{"action": "block", "condition": "score_gt",
                           "value": "40", "description": "High score"}])
        pol = evaluate(self._result(score=50), cfg)
        assert pol["final_decision"] == "BLOCK"

    def test_yanked_rule_triggers(self):
        cfg = self._cfg([{"action": "block", "condition": "yanked",
                           "value": "", "description": "Yanked"}])
        pol = evaluate(self._result(yanked=True), cfg)
        assert pol["final_decision"] == "BLOCK"

    def test_yaml_not_dict_uses_defaults(self, tmp_path):
        cfg_file = tmp_path / ".safe-pip.yml"
        cfg_file.write_text("- this is a list not a dict\n")
        cfg = load_config(str(cfg_file))
        assert cfg["risk"]["threshold_warn"] == 30

    def test_validate_config_missing_risk_key(self):
        cfg = _validate_config({})
        assert "risk" in cfg
        assert cfg["risk"]["threshold_warn"] < cfg["risk"]["threshold_block"]


# ===========================================================================
# pypistats.py — generic RequestException branch
# ===========================================================================

class TestPypiStatsEdgeCases:
    def test_generic_request_exception(self):
        with patch("urllib.request.urlopen",
                   side_effect=urllib.error.URLError("generic")):
            r = fetch("test-pkg")
        assert r["error"] is not None

    def test_unexpected_exception(self):
        with patch("urllib.request.urlopen", side_effect=Exception("unexpected")):
            r = fetch("test-pkg")
        assert r["error"] is not None


# ===========================================================================
# typosquat.py — _similarity both-empty edge case
# ===========================================================================

class TestTyposquatEdgeCases:
    def test_similarity_both_empty_strings(self):
        # Line 144: max_len == 0 → return 100
        assert _similarity("", "") == 100


# ===========================================================================
# scanner.py — OSV error branch, pypistats error branch, pypi found branch,
#              exhausted retry for network error, scan_requirements parallel error
# ===========================================================================

class TestScannerEdgeCases:
    MOCK_AI = {
        "score": 7, "verdict": "LOW", "decision": "INSTALL",
        "decision_reason": "safe", "download_estimate": "5M/mo",
        "known_cves": 0, "trust_score": 90,
        "metrics": {"code_risk": 5, "reputation": 5, "typosquat": 0,
                    "dependency": 5, "maintenance": 5},
        "findings": [], "analysis": "OK", "recommendation": "Install.",
    }

    MOCK_PYPI = {
        "name": "requests", "version": "2.31.0", "summary": "HTTP lib",
        "author": "KR", "license": "Apache 2.0", "requires_python": ">=3.7",
        "homepage": "https://requests.readthedocs.io", "keywords": "http",
        "release_count": 148, "age_years": 14.2, "requires_dist": ["urllib3"],
        "classifiers": [], "yanked": False, "pypi_exists": True,
    }

    def test_scan_with_osv_error_does_not_crash(self):
        with patch("safe_pip.scanner.call_ai", return_value=self.MOCK_AI), \
             patch("safe_pip.scanner.fetch_pypi", return_value=self.MOCK_PYPI), \
             patch("safe_pip.scanner.osv_engine.query",
                   side_effect=RuntimeError("OSV down")), \
             patch("safe_pip.scanner.pypistats_engine.fetch",
                   return_value={"last_day":0,"last_week":0,"last_month":0,
                                 "human":"unknown","tier":"new",
                                 "reputation_signal":80,"error":None}):
            r = scanner.scan("requests", no_cache=True)
        assert r["osv"]["error"] is not None
        assert r["ai"]["score"] == 7

    def test_scan_with_pypistats_error_does_not_crash(self):
        with patch("safe_pip.scanner.call_ai", return_value=self.MOCK_AI), \
             patch("safe_pip.scanner.fetch_pypi", return_value=self.MOCK_PYPI), \
             patch("safe_pip.scanner.osv_engine.query",
                   return_value={"total":0,"active":0,"critical":0,"high":0,
                                 "medium":0,"low":0,"cve_ids":[],"vulns":[],"error":None}), \
             patch("safe_pip.scanner.pypistats_engine.fetch",
                   side_effect=RuntimeError("pypistats down")):
            r = scanner.scan("requests", no_cache=True)
        assert r["dl_stats"]["error"] is not None

    def test_scan_pypi_found_progress_stages(self):
        stages = []
        def cb(stage, detail=""): stages.append(stage)

        with patch("safe_pip.scanner.call_ai", return_value=self.MOCK_AI), \
             patch("safe_pip.scanner.fetch_pypi", return_value=self.MOCK_PYPI), \
             patch("safe_pip.scanner.osv_engine.query",
                   return_value={"total":0,"active":0,"critical":0,"high":0,
                                 "medium":0,"low":0,"cve_ids":[],"vulns":[],"error":None}), \
             patch("safe_pip.scanner.pypistats_engine.fetch",
                   return_value={"last_day":0,"last_week":0,"last_month":0,
                                 "human":"1M/mo","tier":"established",
                                 "reputation_signal":20,"error":None}):
            scanner.scan("requests", progress_cb=cb, no_cache=True)

        # pypi_fetch_done stage only fires when pypi is found
        assert "pypi_fetch_done" in stages
        assert "osv_done" in stages
        assert "dl_done" in stages

    def test_scan_pypi_not_found_progress_stage(self):
        """
        pypi_not_found stage fires when pypi is None AND threat signals exist
        (otherwise PackageNotFoundError is raised before progress is emitted).
        """
        stages = []
        def cb(stage, detail=""): stages.append(stage)
        threat_typo = {
            "known_threat": True,
            "threat_info": {"type": "typosquat", "target": "requests", "severity": "HIGH"},
            "likely_typosquat": True, "highest_similarity": 95,
            "similar_legit_package": "requests", "detection_method": "levenshtein",
            "top_matches": [],
        }
        with patch("safe_pip.scanner.call_ai", return_value=self.MOCK_AI), \
             patch("safe_pip.scanner.fetch_pypi", return_value=None), \
             patch("safe_pip.scanner.typo_engine.check", return_value=threat_typo), \
             patch("safe_pip.scanner.pypistats_engine.fetch",
                   return_value={"last_day":0,"last_week":0,"last_month":0,
                                 "human":"unknown","tier":"new",
                                 "reputation_signal":80,"error":None}):
            scanner.scan("ghost-pkg-xyz", progress_cb=cb, no_cache=True)

        assert "pypi_not_found" in stages

    def test_scan_osv_error_progress_stage(self):
        """
        OSV errors only fire when the package IS on PyPI (we have a version).
        When pypi is None we skip OSV entirely (osv_skip fires instead).
        This test now covers the skip path and the real-pypi error path.
        """
        # Path 1: package not on PyPI → osv_skip fires, osv_error does NOT
        # Use a known-threat package so PackageNotFoundError is NOT raised
        stages = {}
        def cb(stage, detail=""): stages[stage] = detail

        with patch("safe_pip.scanner.call_ai", return_value=self.MOCK_AI), \
             patch("safe_pip.scanner.fetch_pypi", return_value=None), \
             patch("safe_pip.scanner.typo_engine.check", return_value={
                 "known_threat": True,
                 "threat_info": {"type": "typosquat", "target": "requests", "severity": "HIGH"},
                 "likely_typosquat": True, "highest_similarity": 95,
                 "similar_legit_package": "requests", "detection_method": "levenshtein",
                 "top_matches": [],
             }), \
             patch("safe_pip.scanner.pypistats_engine.fetch",
                   return_value={"last_day":0,"last_week":0,"last_month":0,
                                 "human":"unknown","tier":"new",
                                 "reputation_signal":80,"error":None}):
            scanner.scan("test-pkg", progress_cb=cb, no_cache=True)

        assert "osv_skip" in stages
        assert "osv_error" not in stages

        # Path 2: package IS on PyPI but OSV call fails → osv_error fires
        stages2 = {}
        def cb2(stage, detail=""): stages2[stage] = detail
        mock_pypi = {"name":"test-pkg","version":"1.0.0","author":"x",
                     "license":"MIT","summary":"test","age_years":1.0,
                     "release_count":2,"homepage":"https://x.com","keywords":"",
                     "requires_dist":[],"classifiers":[],"yanked":False,
                     "requires_python":">=3.8","pypi_exists":True}

        with patch("safe_pip.scanner.call_ai", return_value=self.MOCK_AI), \
             patch("safe_pip.scanner.fetch_pypi", return_value=mock_pypi), \
             patch("safe_pip.scanner.osv_engine.query",
                   return_value={"total":0,"active":0,"critical":0,"high":0,
                                 "medium":0,"low":0,"cve_ids":[],"vulns":[],
                                 "error":"timeout"}), \
             patch("safe_pip.scanner.pypistats_engine.fetch",
                   return_value={"last_day":0,"last_week":0,"last_month":0,
                                 "human":"unknown","tier":"new",
                                 "reputation_signal":80,"error":None}):
            scanner.scan("test-pkg", progress_cb=cb2, no_cache=True)

        assert "osv_error" in stages2

    def test_scan_dl_error_progress_stage(self):
        stages = {}
        def cb(stage, detail=""): stages[stage] = detail

        with patch("safe_pip.scanner.call_ai", return_value=self.MOCK_AI), \
             patch("safe_pip.scanner.fetch_pypi", return_value={"name": "test-pkg", "version": "1.0.0", "author": "x", "license": "MIT", "summary": "test", "age_years": 2.0, "release_count": 3, "homepage": "https://example.com", "keywords": "", "requires_dist": [], "classifiers": [], "yanked": False, "requires_python": ">=3.8", "pypi_exists": True}), \
             patch("safe_pip.scanner.osv_engine.query",
                   return_value={"total":0,"active":0,"critical":0,"high":0,
                                 "medium":0,"low":0,"cve_ids":[],"vulns":[],"error":None}), \
             patch("safe_pip.scanner.pypistats_engine.fetch",
                   return_value={"last_day":0,"last_week":0,"last_month":0,
                                 "human":"unknown","tier":"unknown",
                                 "reputation_signal":50,"error":"timeout"}):
            scanner.scan("test-pkg", progress_cb=cb, no_cache=True)

        assert "dl_error" in stages

    def test_call_ai_network_error_retry_exhausted(self, monkeypatch):
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
        with patch("urllib.request.urlopen",
                   side_effect=urllib.error.URLError("unreachable")):
            with patch("safe_pip.scanner.time.sleep"):
                with pytest.raises(RuntimeError, match="Anthropic API request failed"):
                    scanner.call_ai("test", None,
                                    {"known_threat": False, "likely_typosquat": False,
                                     "highest_similarity": 0, "similar_legit_package": None})

    def test_scan_requirements_parallel_error_captured(self, tmp_path):
        req = tmp_path / "requirements.txt"
        req.write_text("bad-pkg\n")
        with patch("safe_pip.scanner.scan",
                   side_effect=RuntimeError("scan exploded")):
            results = scanner.scan_requirements(str(req), max_workers=2)
        assert len(results) == 1
        assert "error" in results[0]


# ===========================================================================
# Final gap closers — targeted at every remaining uncovered line
# ===========================================================================

class TestCliFinalGaps:
    """Cover the remaining CLI branches: rich install/scan/batch/audit paths."""

    def test_install_rich_blocked(self):
        runner = CliRunner()
        with patch("safe_pip.cli._run_scan") as mock_scan:
            mock_scan.return_value = (
                make_scan_result("colourama", 95, "HIGH", "BLOCK"),
                make_pol("BLOCK"),
            )
            # rich output + blocked → prints rich blocked message
            result = runner.invoke(main, ["install", "colourama"])
        assert result.exit_code == 1

    def test_install_rich_warned_cancel(self):
        runner = CliRunner()
        with patch("safe_pip.cli._run_scan") as mock_scan:
            mock_scan.return_value = (
                make_scan_result("risky", 42, "MEDIUM", "WARN"),
                make_pol("WARN"),
            )
            # Simulate user typing "n" to cancel
            result = runner.invoke(main, ["install", "risky"],
                                   input="n\n")
        assert result.exit_code == 0

    def test_install_rich_warned_proceed(self):
        runner = CliRunner()
        with patch("safe_pip.cli._run_scan") as mock_scan, \
             patch("subprocess.call", return_value=0):
            mock_scan.return_value = (
                make_scan_result("risky", 42, "MEDIUM", "WARN"),
                make_pol("WARN"),
            )
            result = runner.invoke(main, ["install", "risky"],
                                   input="y\n")
        assert result.exit_code == 0

    def test_scan_rich_output(self):
        runner = CliRunner()
        cfg = load_config(None)
        with patch("safe_pip.scanner.scan", return_value=make_scan_result()), \
             patch("safe_pip.policy.load_config", return_value=cfg):
            result = runner.invoke(main, ["scan", "requests"])
        assert result.exit_code == 0

    def test_batch_rich_output(self, tmp_path):
        req_file = tmp_path / "requirements.txt"
        req_file.write_text("requests\n")
        runner = CliRunner()
        with patch("safe_pip.cli._run_scan") as mock_scan:
            mock_scan.return_value = (
                make_scan_result("requests", 7, "LOW", "INSTALL"),
                make_pol("INSTALL"),
            )
            result = runner.invoke(main, ["batch", str(req_file)])
        assert result.exit_code == 0

    def test_batch_rich_sarif(self, tmp_path):
        req_file = tmp_path / "requirements.txt"
        req_file.write_text("requests\n")
        sarif_out = str(tmp_path / "out.sarif")
        runner = CliRunner()
        with patch("safe_pip.cli._run_scan") as mock_scan:
            mock_scan.return_value = (
                make_scan_result("requests", 7, "LOW", "INSTALL"),
                make_pol("INSTALL"),
            )
            result = runner.invoke(main, [
                "batch", str(req_file), "--sarif", sarif_out,
            ])
        assert result.exit_code == 0

    def test_batch_rich_workers(self, tmp_path):
        req_file = tmp_path / "requirements.txt"
        req_file.write_text("requests\n")
        runner = CliRunner()
        scan_result = make_scan_result("requests", 7, "LOW", "INSTALL")
        with patch("safe_pip.scanner.scan_requirements",
                   return_value=[scan_result]) as mock_sr, \
             patch("safe_pip.policy.evaluate", return_value=make_pol("INSTALL")), \
             patch("safe_pip.cli._persist_scan"):
            result = runner.invoke(main, [
                "batch", str(req_file), "--workers", "2",
            ])
        assert result.exit_code == 0

    def test_audit_rich_output(self):
        runner = CliRunner()
        installed = [{"name": "requests", "version": "2.31.0"}]
        with patch("subprocess.run") as mock_run, \
             patch("safe_pip.cli._run_scan") as mock_scan:
            mock_run.return_value = MagicMock(
                stdout=json.dumps(installed), returncode=0
            )
            mock_scan.return_value = (
                make_scan_result("requests", 7, "LOW", "INSTALL"),
                make_pol("INSTALL"),
            )
            result = runner.invoke(main, ["audit", "--limit", "1"])
        assert result.exit_code == 0

    def test_batch_fail_on_warn_parallel(self, tmp_path):
        req_file = tmp_path / "requirements.txt"
        req_file.write_text("risky\n")
        runner = CliRunner()
        scan_result = make_scan_result("risky", 42, "MEDIUM", "WARN")
        warn_pol = {**make_pol("WARN"), "exit_code": 1}
        with patch("safe_pip.scanner.scan_requirements",
                   return_value=[scan_result]) as mock_sr, \
             patch("safe_pip.policy.evaluate", return_value=warn_pol), \
             patch("safe_pip.cli._persist_scan"):
            result = runner.invoke(main, [
                "batch", str(req_file), "--workers", "2", "--fail-on-warn",
                "--output", "plain",
            ])
        assert result.exit_code == 1


class TestDbMigrationPath:
    """Cover DB migration for upgrades from older schema versions."""

    def test_migration_applied_from_version_zero(self, tmp_path):
        """Simulate a DB at user_version=0 (fresh) being opened."""
        p = tmp_path / "fresh.db"
        import sqlite3
        # Create a raw DB at version 0 (no tables)
        conn = sqlite3.connect(str(p))
        conn.execute("PRAGMA user_version = 0")
        conn.commit()
        conn.close()
        # Now open with DB class — should apply DDL
        db = DB(path=p)
        version = db._conn.execute("PRAGMA user_version").fetchone()[0]
        assert version == DB._SCHEMA_VERSION
        # Tables should exist
        tables = {r[0] for r in db._conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()}
        assert "scans" in tables
        db.close()

    def test_db_in_memory_fallback(self, monkeypatch):
        """When _db_path returns None, DB falls back to :memory:."""
        monkeypatch.delenv("SAFE_PIP_DB", raising=False)
        with patch("safe_pip.db._db_path", return_value=None):
            db = DB()
            assert db.db_path() == ":memory:"
            db.close()


class TestPolicyYamlNotAvailable:
    """Cover the _YAML_AVAILABLE=False branch in load_config."""

    def test_yaml_unavailable_returns_defaults(self, tmp_path):
        cfg_file = tmp_path / ".safe-pip.yml"
        cfg_file.write_text("risk:\n  threshold_warn: 10\n")
        import safe_pip.policy as pol_mod
        orig = pol_mod._YAML_AVAILABLE
        try:
            pol_mod._YAML_AVAILABLE = False
            cfg = pol_mod.load_config(str(cfg_file))
            assert cfg["risk"]["threshold_warn"] == 30  # defaults
        finally:
            pol_mod._YAML_AVAILABLE = orig


class TestPypistatsFinalGap:
    """Cover _tier_info fallthrough (monthly=0 hits the last tier)."""

    def test_tier_info_zero_downloads(self):
        from safe_pip.pypistats import _tier_info
        label, signal = _tier_info(0)
        assert label == "new"


class TestScannerBuildPrompt:
    """Cover _build_prompt branches: pypi found, cve counts, typo, static."""

    def test_build_prompt_with_full_data(self):
        from safe_pip.scanner import _build_prompt
        pypi = {
            "name": "requests", "version": "2.31.0", "summary": "HTTP lib",
            "author": "KR", "license": "Apache", "requires_python": ">=3.7",
            "homepage": "https://requests.readthedocs.io", "keywords": "http",
            "release_count": 148, "age_years": 14.2, "requires_dist": ["urllib3"],
            "classifiers": [], "yanked": False, "pypi_exists": True,
        }
        typo = {"known_threat": False, "likely_typosquat": True,
                "highest_similarity": 83, "similar_legit_package": "numpy",
                "threat_info": None}
        osv = {"total": 3, "active": 2, "critical": 1, "high": 1,
               "medium": 1, "low": 0, "cve_ids": ["CVE-2023-0001"], "error": None}
        dl = {"human": "45M/mo", "last_day": 1_500_000, "last_week": 10_000_000,
              "tier": "popular", "error": None}
        static = {"findings": [{"severity": "high", "text": "Suspicious keyword"}],
                  "flags": [], "error": None}
        prompt = _build_prompt("requests", pypi, typo, osv, dl, static)
        assert "requests" in prompt
        assert "CVE" in prompt
        assert "TYPOSQUAT" in prompt
        assert "Static analysis" in prompt
        assert "45M/mo" in prompt

    def test_build_prompt_with_known_threat(self):
        from safe_pip.scanner import _build_prompt
        typo = {"known_threat": True, "likely_typosquat": True,
                "highest_similarity": 100, "similar_legit_package": "colorama",
                "threat_info": {"type": "typosquat", "target": "colorama",
                                "severity": "HIGH"}}
        prompt = _build_prompt("colourama", None, typo, None, None, None)
        assert "KNOWN THREAT" in prompt

    def test_build_prompt_pypi_not_found(self):
        from safe_pip.scanner import _build_prompt
        typo = {"known_threat": False, "likely_typosquat": False,
                "highest_similarity": 0, "similar_legit_package": None,
                "threat_info": None}
        prompt = _build_prompt("ghost-pkg", None, typo, None, None, None)
        assert "NOT FOUND" in prompt

    def test_build_prompt_osv_error(self):
        from safe_pip.scanner import _build_prompt
        typo = {"known_threat": False, "likely_typosquat": False,
                "highest_similarity": 0, "similar_legit_package": None,
                "threat_info": None}
        osv = {"total": 0, "active": 0, "critical": 0, "high": 0,
               "medium": 0, "low": 0, "cve_ids": [], "error": "timeout"}
        prompt = _build_prompt("pkg", None, typo, osv, None, None)
        assert "CVE lookup failed" in prompt

    def test_build_prompt_dl_error(self):
        from safe_pip.scanner import _build_prompt
        typo = {"known_threat": False, "likely_typosquat": False,
                "highest_similarity": 0, "similar_legit_package": None,
                "threat_info": None}
        dl = {"human": "unknown", "last_day": 0, "last_week": 0,
              "tier": "unknown", "error": "timeout"}
        prompt = _build_prompt("pkg", None, typo, None, dl, None)
        assert "Download stats unavailable" in prompt

    def test_build_prompt_static_error(self):
        from safe_pip.scanner import _build_prompt
        typo = {"known_threat": False, "likely_typosquat": False,
                "highest_similarity": 0, "similar_legit_package": None,
                "threat_info": None}
        static = {"findings": [], "flags": [], "error": "failed to parse"}
        prompt = _build_prompt("pkg", None, typo, None, None, static)
        assert "Static analysis unavailable" in prompt

    def test_call_ai_retry_for_loop_exhausted(self, monkeypatch):
        """Cover the for-else branch: loop completes without break → raise."""
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
        with patch("safe_pip.scanner._http_post",
                   side_effect=RuntimeError("HTTP 503 from url: unavailable")), \
             patch("safe_pip.scanner.time.sleep"):
            with pytest.raises(RuntimeError):
                scanner.call_ai("test", None,
                                {"known_threat": False, "likely_typosquat": False,
                                 "highest_similarity": 0, "similar_legit_package": None})


class TestTyposquatBothEmpty:
    """Cover _similarity max_len == 0 branch (line 144)."""

    def test_both_empty_via_check(self):
        # _similarity is called internally — trigger via check("")
        from safe_pip.typosquat import check
        r = check("")
        # Empty string → no match → not flagged
        assert r["likely_typosquat"] is False


# ===========================================================================
# Final gap closers — targeted at every remaining uncovered line
# ===========================================================================

class TestCliFinalGaps:
    """Cover the remaining CLI branches: rich install/scan/batch/audit paths."""

    def test_install_rich_blocked(self):
        runner = CliRunner()
        with patch("safe_pip.cli._run_scan") as mock_scan:
            mock_scan.return_value = (
                make_scan_result("colourama", 95, "HIGH", "BLOCK"),
                make_pol("BLOCK"),
            )
            result = runner.invoke(main, ["install", "colourama"])
        assert result.exit_code == 1

    def test_install_rich_warned_cancel(self):
        runner = CliRunner()
        with patch("safe_pip.cli._run_scan") as mock_scan:
            mock_scan.return_value = (
                make_scan_result("risky", 42, "MEDIUM", "WARN"),
                make_pol("WARN"),
            )
            result = runner.invoke(main, ["install", "risky"], input="n\n")
        assert result.exit_code == 0

    def test_install_rich_warned_proceed(self):
        runner = CliRunner()
        with patch("safe_pip.cli._run_scan") as mock_scan, \
             patch("subprocess.call", return_value=0):
            mock_scan.return_value = (
                make_scan_result("risky", 42, "MEDIUM", "WARN"),
                make_pol("WARN"),
            )
            result = runner.invoke(main, ["install", "risky"], input="y\n")
        assert result.exit_code == 0

    def test_scan_rich_output(self):
        runner = CliRunner()
        cfg = load_config(None)
        with patch("safe_pip.scanner.scan", return_value=make_scan_result()), \
             patch("safe_pip.policy.load_config", return_value=cfg):
            result = runner.invoke(main, ["scan", "requests"])
        assert result.exit_code == 0

    def test_batch_rich_output(self, tmp_path):
        req_file = tmp_path / "requirements.txt"
        req_file.write_text("requests\n")
        runner = CliRunner()
        with patch("safe_pip.cli._run_scan") as mock_scan:
            mock_scan.return_value = (
                make_scan_result("requests", 7, "LOW", "INSTALL"),
                make_pol("INSTALL"),
            )
            result = runner.invoke(main, ["batch", str(req_file)])
        assert result.exit_code == 0

    def test_batch_rich_sarif(self, tmp_path):
        req_file = tmp_path / "requirements.txt"
        req_file.write_text("requests\n")
        sarif_out = str(tmp_path / "out.sarif")
        runner = CliRunner()
        with patch("safe_pip.cli._run_scan") as mock_scan:
            mock_scan.return_value = (
                make_scan_result("requests", 7, "LOW", "INSTALL"),
                make_pol("INSTALL"),
            )
            result = runner.invoke(main, ["batch", str(req_file), "--sarif", sarif_out])
        assert result.exit_code == 0

    def test_batch_rich_workers(self, tmp_path):
        req_file = tmp_path / "requirements.txt"
        req_file.write_text("requests\n")
        scan_result = make_scan_result("requests", 7, "LOW", "INSTALL")
        runner = CliRunner()
        with patch("safe_pip.scanner.scan_requirements", return_value=[scan_result]), \
             patch("safe_pip.policy.evaluate", return_value=make_pol("INSTALL")), \
             patch("safe_pip.cli._persist_scan"):
            result = runner.invoke(main, ["batch", str(req_file), "--workers", "2"])
        assert result.exit_code == 0

    def test_audit_rich_output(self):
        runner = CliRunner()
        installed = [{"name": "requests", "version": "2.31.0"}]
        with patch("subprocess.run") as mock_run, \
             patch("safe_pip.cli._run_scan") as mock_scan:
            mock_run.return_value = MagicMock(stdout=json.dumps(installed), returncode=0)
            mock_scan.return_value = (
                make_scan_result("requests", 7, "LOW", "INSTALL"),
                make_pol("INSTALL"),
            )
            result = runner.invoke(main, ["audit", "--limit", "1"])
        assert result.exit_code == 0


class TestDbMigrationPath:
    def test_migration_applied_from_version_zero(self, tmp_path):
        import sqlite3
        p = tmp_path / "fresh.db"
        conn = sqlite3.connect(str(p))
        conn.execute("PRAGMA user_version = 0")
        conn.commit()
        conn.close()
        db = DB(path=p)
        version = db._conn.execute("PRAGMA user_version").fetchone()[0]
        assert version == DB._SCHEMA_VERSION
        tables = {r[0] for r in db._conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()}
        assert "scans" in tables
        db.close()

    def test_db_in_memory_fallback(self, monkeypatch):
        monkeypatch.delenv("SAFE_PIP_DB", raising=False)
        with patch("safe_pip.db._db_path", return_value=None):
            db = DB()
            assert db.db_path() == ":memory:"
            db.close()


class TestPolicyYamlUnavailable:
    def test_yaml_unavailable_returns_defaults(self, tmp_path):
        cfg_file = tmp_path / ".safe-pip.yml"
        cfg_file.write_text("risk:\n  threshold_warn: 10\n")
        import safe_pip.policy as pol_mod
        orig = pol_mod._YAML_AVAILABLE
        try:
            pol_mod._YAML_AVAILABLE = False
            cfg = pol_mod.load_config(str(cfg_file))
            assert cfg["risk"]["threshold_warn"] == 30
        finally:
            pol_mod._YAML_AVAILABLE = orig


class TestPypistatsTierFallthrough:
    def test_tier_info_zero_downloads(self):
        from safe_pip.pypistats import _tier_info
        label, signal = _tier_info(0)
        assert label == "new"


class TestScannerBuildPrompt:
    def _typo(self, threat=False, squat=False, sim=0, similar=None):
        return {"known_threat": threat, "likely_typosquat": squat,
                "highest_similarity": sim, "similar_legit_package": similar,
                "threat_info": {"type":"typosquat","target":"colorama","severity":"HIGH"} if threat else None}

    def _pypi(self):
        return {"name":"requests","version":"2.31.0","summary":"HTTP","author":"KR",
                "license":"Apache","requires_python":">=3.7","homepage":"https://r.io",
                "keywords":"http","release_count":148,"age_years":14.2,
                "requires_dist":["urllib3"],"classifiers":[],"yanked":False,"pypi_exists":True}

    def test_prompt_with_pypi_cves_typo_static(self):
        from safe_pip.scanner import _build_prompt
        osv = {"total":3,"active":2,"critical":1,"high":1,"medium":1,"low":0,
               "cve_ids":["CVE-2023-0001"],"error":None}
        dl  = {"human":"45M/mo","last_day":1_500_000,"last_week":10_000_000,
               "tier":"popular","error":None}
        static = {"findings":[{"severity":"high","text":"Suspicious"}],"flags":[],"error":None}
        p = _build_prompt("requests", self._pypi(), self._typo(squat=True,sim=83,similar="numpy"),
                          osv, dl, static)
        assert "TYPOSQUAT" in p and "CVE" in p and "Static analysis" in p

    def test_prompt_with_known_threat(self):
        from safe_pip.scanner import _build_prompt
        p = _build_prompt("colourama", None, self._typo(threat=True), None, None, None)
        assert "KNOWN THREAT" in p

    def test_prompt_pypi_not_found(self):
        from safe_pip.scanner import _build_prompt
        p = _build_prompt("ghost", None, self._typo(), None, None, None)
        assert "NOT FOUND" in p

    def test_prompt_osv_error(self):
        from safe_pip.scanner import _build_prompt
        osv = {"total":0,"active":0,"critical":0,"high":0,"medium":0,"low":0,
               "cve_ids":[],"error":"timeout"}
        p = _build_prompt("pkg", None, self._typo(), osv, None, None)
        assert "CVE lookup failed" in p

    def test_prompt_dl_error(self):
        from safe_pip.scanner import _build_prompt
        dl = {"human":"unknown","last_day":0,"last_week":0,"tier":"unknown","error":"timeout"}
        p = _build_prompt("pkg", None, self._typo(), None, dl, None)
        assert "Download stats unavailable" in p

    def test_prompt_static_error(self):
        from safe_pip.scanner import _build_prompt
        static = {"findings":[],"flags":[],"error":"failed"}
        p = _build_prompt("pkg", None, self._typo(), None, None, static)
        assert "Static analysis unavailable" in p

    def test_call_ai_503_for_else_exhausted(self, monkeypatch):
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
        with patch("safe_pip.scanner._http_post",
                   side_effect=RuntimeError("HTTP 503 from url: unavailable")), \
             patch("safe_pip.scanner.time.sleep"):
            with pytest.raises(RuntimeError):
                scanner.call_ai("test", None, self._typo())


class TestTyposquatBothEmpty:
    def test_check_empty_string(self):
        from safe_pip.typosquat import check
        r = check("")
        assert r["likely_typosquat"] is False
