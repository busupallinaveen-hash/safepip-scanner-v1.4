"""
Tests for safe_pip.cli — all commands via Click's CliRunner (no subprocess).
"""
import subprocess

import json
import os
import pytest
from unittest.mock import patch, MagicMock
from click.testing import CliRunner
from safe_pip.cli import main


# ── Shared mock scan result ───────────────────────────────────────────────────

def make_scan_result(pkg="requests", score=7, verdict="LOW", decision="INSTALL"):
    return {
        "package":   pkg,
        "raw_input": pkg,
        "pypi": {
            "name": pkg, "version": "2.31.0", "author": "Test Author",
            "license": "MIT", "requires_python": ">=3.7",
            "age_years": 10.0, "release_count": 50,
            "requires_dist": [], "classifiers": [], "yanked": False,
            "summary": "Test package", "keywords": "", "homepage": "",
            "pypi_exists": True,
        },
        "typo": {
            "known_threat": False, "threat_info": None,
            "top_matches": [], "highest_similarity": 0.0,
            "likely_typosquat": False, "similar_legit_package": None,
        },
        "osv": {
            "total": 0, "active": 0, "critical": 0, "high": 0,
            "medium": 0, "low": 0, "cve_ids": [], "vulns": [], "error": None,
        },
        "dl_stats": {
            "last_day": 1_000_000, "last_week": 7_000_000,
            "last_month": 30_000_000, "human": "30.0M/mo",
            "reputation_signal": 8, "tier": "popular", "error": None,
        },
        "ai": {
            "score": score, "verdict": verdict, "decision": decision,
            "decision_reason": "Test reason",
            "download_estimate": "30M/mo",
            "known_cves": 0, "trust_score": 95,
            "metrics": {"code_risk": 5, "reputation": 5, "typosquat": 0,
                        "dependency": 10, "maintenance": 5},
            "findings": [{"level": "low", "category": "Code", "text": "Clean package"}],
            "analysis": "This is a safe package.",
            "recommendation": "Safe to install.",
        },
        "elapsed": 2.5,
        "timestamp": "2026-04-02T12:00:00",
    }


def make_policy_eval(decision="INSTALL", exit_code=0):
    return {
        "final_decision": decision,
        "triggered_rules": [],
        "override": False,
        "exit_code": exit_code,
    }


# ── scan command ──────────────────────────────────────────────────────────────

class TestScanCommand:

    def test_scan_low_risk_exits_0(self):
        runner = CliRunner()
        with patch("safe_pip.cli._run_scan") as mock_scan:
            mock_scan.return_value = (
                make_scan_result("requests", 7, "LOW", "INSTALL"),
                make_policy_eval("INSTALL", 0),
            )
            result = runner.invoke(main, ["scan", "requests", "--output", "plain"])

        assert result.exit_code == 0

    def test_scan_high_risk_exits_1(self):
        runner = CliRunner()
        with patch("safe_pip.cli._run_scan") as mock_scan:
            mock_scan.return_value = (
                make_scan_result("colourama", 95, "HIGH", "BLOCK"),
                make_policy_eval("BLOCK", 1),
            )
            result = runner.invoke(main, ["scan", "colourama", "--output", "plain"])

        assert result.exit_code == 1

    def test_scan_json_output(self):
        """JSON mode output must be parseable. Mock at scanner.scan level so
        display.print_json_result actually runs and writes to stdout."""
        runner = CliRunner()
        scan_result = make_scan_result("requests", 7, "LOW", "INSTALL")
        cfg = {
            "risk": {"threshold_warn": 30, "threshold_block": 65,
                     "fail_on_high": True, "warn_on_medium": True},
            "analysis": {}, "output": {},
            "allowlist": [], "blocklist": [], "rules": [],
        }
        with patch("safe_pip.scanner.scan", return_value=scan_result), \
             patch("safe_pip.policy.load_config", return_value=cfg):
            result = runner.invoke(
                main,
                ["scan", "requests", "--output", "json"],
                catch_exceptions=False,
            )

        assert result.exit_code == 0, f"stderr: {result.output}"
        parsed = json.loads(result.output.strip())
        assert parsed["package"] == "requests"
        assert parsed["score"] == 7
        assert parsed["verdict"] == "LOW"
        assert parsed["decision"] == "INSTALL"

    def test_scan_multiple_packages(self):
        runner = CliRunner()
        with patch("safe_pip.cli._run_scan") as mock_scan:
            mock_scan.return_value = (
                make_scan_result("requests", 7, "LOW", "INSTALL"),
                make_policy_eval("INSTALL", 0),
            )
            result = runner.invoke(
                main,
                ["scan", "requests", "numpy", "--output", "plain"]
            )

        assert mock_scan.call_count == 2

    def test_scan_fail_on_warn_exits_1(self):
        runner = CliRunner()
        with patch("safe_pip.cli._run_scan") as mock_scan:
            mock_scan.return_value = (
                make_scan_result("cryptography", 42, "MEDIUM", "WARN"),
                make_policy_eval("WARN", 0),
            )
            result = runner.invoke(
                main,
                ["scan", "cryptography", "--output", "plain", "--fail-on-warn"]
            )

        assert result.exit_code == 1


# ── config commands ───────────────────────────────────────────────────────────

class TestConfigCommands:

    def test_config_init_creates_file(self, tmp_path):
        runner = CliRunner()
        with runner.isolated_filesystem(temp_dir=tmp_path):
            result = runner.invoke(main, ["config", "init"])
            assert result.exit_code == 0
            assert ".safe-pip.yml" in result.output
            import os
            assert os.path.exists(".safe-pip.yml")

    def test_config_init_force_overwrites(self, tmp_path):
        runner = CliRunner()
        with runner.isolated_filesystem(temp_dir=tmp_path):
            runner.invoke(main, ["config", "init"])
            result = runner.invoke(main, ["config", "init", "--force"])
            assert result.exit_code == 0

    def test_config_init_no_force_fails_if_exists(self, tmp_path):
        runner = CliRunner()
        with runner.isolated_filesystem(temp_dir=tmp_path):
            runner.invoke(main, ["config", "init"])
            result = runner.invoke(main, ["config", "init"])
            assert result.exit_code != 0

    def test_config_show_outputs_json(self):
        runner = CliRunner()
        result = runner.invoke(main, ["config", "show"])
        assert result.exit_code == 0
        parsed = json.loads(result.output)
        assert "risk" in parsed
        assert "allowlist" in parsed


# ── version ───────────────────────────────────────────────────────────────────

class TestVersion:

    def test_version_flag(self):
        runner = CliRunner()
        result = runner.invoke(main, ["--version"])
        assert result.exit_code == 0
        from safe_pip import __version__
        assert __version__ in result.output

    def test_help_flag(self):
        runner = CliRunner()
        result = runner.invoke(main, ["--help"])
        assert result.exit_code == 0
        assert "scan" in result.output
        assert "batch" in result.output
        assert "audit" in result.output


# ── batch command ─────────────────────────────────────────────────────────────

class TestBatchCommand:

    def test_batch_scans_all_packages(self, tmp_path):
        req_file = tmp_path / "requirements.txt"
        req_file.write_text("requests\nnumpy\ndjango\n")

        runner = CliRunner()
        with patch("safe_pip.cli._run_scan") as mock_scan:
            mock_scan.return_value = (
                make_scan_result("requests", 7, "LOW", "INSTALL"),
                make_policy_eval("INSTALL", 0),
            )
            result = runner.invoke(
                main,
                ["batch", str(req_file), "--output", "plain"]
            )

        assert mock_scan.call_count == 3

    def test_batch_skips_comments(self, tmp_path):
        req_file = tmp_path / "requirements.txt"
        req_file.write_text("# comment\nrequests\n# another comment\nnumpy\n")

        runner = CliRunner()
        with patch("safe_pip.cli._run_scan") as mock_scan:
            mock_scan.return_value = (
                make_scan_result("requests", 7, "LOW", "INSTALL"),
                make_policy_eval("INSTALL", 0),
            )
            runner.invoke(main, ["batch", str(req_file), "--output", "plain"])

        assert mock_scan.call_count == 2

    def test_batch_skips_empty_lines(self, tmp_path):
        req_file = tmp_path / "requirements.txt"
        req_file.write_text("\nrequests\n\nnumpy\n\n")

        runner = CliRunner()
        with patch("safe_pip.cli._run_scan") as mock_scan:
            mock_scan.return_value = (
                make_scan_result("requests", 7, "LOW", "INSTALL"),
                make_policy_eval("INSTALL", 0),
            )
            runner.invoke(main, ["batch", str(req_file), "--output", "plain"])

        assert mock_scan.call_count == 2

    def test_batch_json_output(self, tmp_path):
        req_file = tmp_path / "requirements.txt"
        req_file.write_text("requests\n")

        runner = CliRunner()
        with patch("safe_pip.cli._run_scan") as mock_scan:
            mock_scan.return_value = (
                make_scan_result("requests", 7, "LOW", "INSTALL"),
                make_policy_eval("INSTALL", 0),
            )
            result = runner.invoke(
                main,
                ["batch", str(req_file), "--output", "json"]
            )

        assert result.exit_code == 0
        parsed = json.loads(result.output)
        assert isinstance(parsed, list)
        assert parsed[0]["package"] == "requests"

    def test_batch_fail_on_warn_exits_1(self, tmp_path):
        req_file = tmp_path / "requirements.txt"
        req_file.write_text("cryptography\n")

        runner = CliRunner()
        with patch("safe_pip.cli._run_scan") as mock_scan:
            mock_scan.return_value = (
                make_scan_result("cryptography", 42, "MEDIUM", "WARN"),
                make_policy_eval("WARN", 0),
            )
            result = runner.invoke(
                main,
                ["batch", str(req_file), "--output", "plain", "--fail-on-warn"]
            )

        assert result.exit_code == 1


# ── history command ───────────────────────────────────────────────────────────

class TestHistoryCommand:
    """Tests for safe-pip history — reads from SQLite DB."""

    def _seed_db(self, db, entries):
        """Helper: seed DB with list of (pkg, score, verdict, decision) tuples."""
        from datetime import datetime
        for pkg, score, verdict, decision in entries:
            r = make_scan_result(pkg, score, verdict, decision)
            r["timestamp"] = datetime.now().isoformat()
            db.save_scan(r, make_policy_eval(decision, 1 if decision == "BLOCK" else 0))

    def test_history_empty(self):
        runner = CliRunner()
        with patch("safe_pip.cli.get_db") as mock_db:
            db_inst = MagicMock()
            db_inst.recent.return_value = []
            db_inst.db_path.return_value = ":memory:"
            mock_db.return_value = db_inst
            result = runner.invoke(main, ["history", "--output", "json"])
        assert result.exit_code == 0

    def test_history_json_output(self):
        runner = CliRunner()
        rows = [
            {"id": 1, "package": "requests", "version": "2.31.0", "score": 7,
             "verdict": "LOW", "decision": "INSTALL", "known_cves": 0,
             "scanned_at": "2026-04-01T10:00:00", "downloads": "30M/mo",
             "dl_tier": "popular", "analysis": "Safe.", "findings": [],
             "pypi_json": {}, "typo_json": {}, "osv_json": {}, "ai_json": {}},
        ]
        with patch("safe_pip.cli.get_db") as mock_db:
            db_inst = MagicMock()
            db_inst.recent.return_value = rows
            db_inst.db_path.return_value = ":memory:"
            mock_db.return_value = db_inst
            result = runner.invoke(main, ["history", "--output", "json"])
        assert result.exit_code == 0
        parsed = json.loads(result.output)
        assert isinstance(parsed, list)
        assert parsed[0]["package"] == "requests"

    def test_history_stats(self):
        runner = CliRunner()
        with patch("safe_pip.cli.get_db") as mock_db:
            db_inst = MagicMock()
            db_inst.stats.return_value = {
                "total": 10, "low": 7, "medium": 2, "high": 1,
                "blocked": 1, "avg_score": 18.5, "last_scan": "2026-04-01"
            }
            db_inst.db_path.return_value = ":memory:"
            mock_db.return_value = db_inst
            result = runner.invoke(main, ["history", "--stats"])
        assert result.exit_code == 0
        assert "10" in result.output

    def test_history_stats_json(self):
        runner = CliRunner()
        with patch("safe_pip.cli.get_db") as mock_db:
            db_inst = MagicMock()
            db_inst.stats.return_value = {"total": 5, "low": 5, "medium": 0,
                                           "high": 0, "blocked": 0,
                                           "avg_score": 8.0, "last_scan": None}
            db_inst.db_path.return_value = ":memory:"
            mock_db.return_value = db_inst
            result = runner.invoke(main, ["history", "--stats", "--output", "json"])
        assert result.exit_code == 0
        parsed = json.loads(result.output)
        assert parsed["total"] == 5

    def test_history_search(self):
        runner = CliRunner()
        with patch("safe_pip.cli.get_db") as mock_db:
            db_inst = MagicMock()
            db_inst.search.return_value = []
            db_inst.db_path.return_value = ":memory:"
            mock_db.return_value = db_inst
            result = runner.invoke(main, ["history", "--search", "requests"])
        assert result.exit_code == 0
        db_inst.search.assert_called_once_with("requests", limit=20)

    def test_history_filter_verdict(self):
        runner = CliRunner()
        with patch("safe_pip.cli.get_db") as mock_db:
            db_inst = MagicMock()
            db_inst.recent.return_value = []
            db_inst.db_path.return_value = ":memory:"
            mock_db.return_value = db_inst
            runner.invoke(main, ["history", "--verdict", "HIGH"])
        db_inst.recent.assert_called_once_with(limit=20, verdict="HIGH")

    def test_history_clear_with_confirm(self):
        runner = CliRunner()
        with patch("safe_pip.cli.get_db") as mock_db:
            db_inst = MagicMock()
            mock_db.return_value = db_inst
            # Simulate user typing "y" to confirm
            result = runner.invoke(main, ["history", "--clear"], input="y\n")
        assert result.exit_code == 0
        db_inst.clear_history.assert_called_once()

    def test_history_clear_cancel(self):
        runner = CliRunner()
        with patch("safe_pip.cli.get_db") as mock_db:
            db_inst = MagicMock()
            mock_db.return_value = db_inst
            result = runner.invoke(main, ["history", "--clear"], input="n\n")
        assert result.exit_code == 0
        db_inst.clear_history.assert_not_called()


# ── Additional coverage for install, audit, batch parallel, history rich ──────

class TestInstallCommand:

    def test_install_blocked_exits_1(self):
        runner = CliRunner()
        with patch("safe_pip.cli._run_scan") as mock_scan:
            mock_scan.return_value = (
                make_scan_result("colourama", 95, "HIGH", "BLOCK"),
                make_policy_eval("BLOCK", 1),
            )
            result = runner.invoke(main, ["install", "colourama", "--output", "plain"])
        assert result.exit_code == 1

    def test_install_no_install_flag(self):
        runner = CliRunner()
        with patch("safe_pip.cli._run_scan") as mock_scan:
            mock_scan.return_value = (
                make_scan_result("requests", 7, "LOW", "INSTALL"),
                make_policy_eval("INSTALL", 0),
            )
            result = runner.invoke(main, ["install", "requests", "--no-install", "--output", "plain"])
        assert result.exit_code == 0

    def test_install_yes_flag_skips_confirm(self):
        runner = CliRunner()
        with patch("safe_pip.cli._run_scan") as mock_scan, \
             patch("subprocess.call", return_value=0):
            mock_scan.return_value = (
                make_scan_result("cryptography", 42, "MEDIUM", "WARN"),
                make_policy_eval("WARN", 0),
            )
            result = runner.invoke(main, ["install", "cryptography",
                                          "--yes", "--output", "plain"])
        assert result.exit_code == 0

    def test_install_fail_on_warn_exits_1(self):
        runner = CliRunner()
        with patch("safe_pip.cli._run_scan") as mock_scan:
            mock_scan.return_value = (
                make_scan_result("cryptography", 42, "MEDIUM", "WARN"),
                make_policy_eval("WARN", 0),
            )
            result = runner.invoke(main, ["install", "cryptography",
                                          "--no-install", "--fail-on-warn",
                                          "--output", "plain"])
        assert result.exit_code == 1


class TestAuditCommand:

    def test_audit_runs_without_error(self):
        runner = CliRunner()
        installed = [{"name": "requests", "version": "2.31.0"},
                     {"name": "numpy", "version": "1.26.0"}]
        with patch("subprocess.run") as mock_run, \
             patch("safe_pip.cli._run_scan") as mock_scan:
            mock_run.return_value = MagicMock(
                stdout=json.dumps(installed), returncode=0
            )
            mock_scan.return_value = (
                make_scan_result("requests", 7, "LOW", "INSTALL"),
                make_policy_eval("INSTALL", 0),
            )
            result = runner.invoke(main, ["audit", "--limit", "2", "--output", "plain"])
        assert result.exit_code == 0

    def test_audit_json_output(self):
        runner = CliRunner()
        installed = [{"name": "requests", "version": "2.31.0"}]
        with patch("subprocess.run") as mock_run, \
             patch("safe_pip.cli._run_scan") as mock_scan:
            mock_run.return_value = MagicMock(
                stdout=json.dumps(installed), returncode=0
            )
            mock_scan.return_value = (
                make_scan_result("requests", 7, "LOW", "INSTALL"),
                make_policy_eval("INSTALL", 0),
            )
            result = runner.invoke(main, ["audit", "--output", "json"])
        assert result.exit_code == 0
        parsed = json.loads(result.output)
        assert isinstance(parsed, list)

    def test_audit_pip_failure_exits_1(self):
        runner = CliRunner()
        with patch("subprocess.run", side_effect=subprocess.CalledProcessError(1, "pip")):
            result = runner.invoke(main, ["audit", "--output", "plain"])
        assert result.exit_code == 1


class TestBatchParallel:

    def test_batch_workers_flag(self, tmp_path):
        req_file = tmp_path / "requirements.txt"
        req_file.write_text("requests\nnumpy\n")
        runner = CliRunner()
        scan_result = make_scan_result("requests", 7, "LOW", "INSTALL")
        cfg = {
            "risk": {"threshold_warn": 30, "threshold_block": 65,
                     "fail_on_high": True, "warn_on_medium": True},
            "analysis": {}, "output": {}, "allowlist": [], "blocklist": [], "rules": [],
        }
        with patch("safe_pip.scanner.scan_requirements") as mock_sr, \
             patch("safe_pip.policy.load_config", return_value=cfg), \
             patch("safe_pip.policy.evaluate", return_value={"final_decision": "INSTALL",
                                                               "exit_code": 0,
                                                               "triggered_rules": [],
                                                               "override": False}), \
             patch("safe_pip.cli._persist_scan"):
            mock_sr.return_value = [scan_result, scan_result]
            result = runner.invoke(main, ["batch", str(req_file),
                                          "--workers", "2", "--output", "plain"])
        assert result.exit_code == 0
        mock_sr.assert_called_once()
