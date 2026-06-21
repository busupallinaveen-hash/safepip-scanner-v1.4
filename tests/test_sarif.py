"""
Tests for safe_pip.sarif — SARIF 2.1.0 report generator.
No network required.
"""

import json
import pytest
from pathlib import Path
from safe_pip.sarif import build_sarif, write_sarif, sarif_summary, _rule


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def make_result(pkg="requests", score=7, verdict="LOW", decision="INSTALL", findings=None):
    """
    Build a minimal scan result. Default findings is a single low-level finding.
    For SARIF emission: LOW packages are skipped entirely.
    MEDIUM/HIGH: low-level findings are skipped unless verdict is HIGH.
    """
    return {
        "package": pkg,
        "pypi": {"version": "2.31.0"},
        "ai": {
            "score": score,
            "verdict": verdict,
            "decision": decision,
            "findings": findings if findings is not None else [
                {"level": "low", "category": "Code", "text": "OK"}
            ],
        },
        "typo": {"known_threat": False, "likely_typosquat": False},
        "osv": {"total": 0, "active": 0},
    }


# ---------------------------------------------------------------------------
# _rule
# ---------------------------------------------------------------------------

class TestRule:
    def test_rule_structure(self):
        r = _rule("requests", "LOW", "Code")
        assert "id" in r
        assert "name" in r
        assert "shortDescription" in r
        assert "fullDescription" in r

    def test_rule_id_format(self):
        r = _rule("requests", "LOW", "Code")
        assert "safe-pip" in r["id"]
        assert "requests" in r["id"]

    def test_high_verdict_maps_to_error(self):
        r = _rule("evil", "HIGH", "Supply Chain")
        assert r["defaultConfiguration"]["level"] == "error"

    def test_medium_verdict_maps_to_warning(self):
        r = _rule("pkg", "MEDIUM", "Reputation")
        assert r["defaultConfiguration"]["level"] == "warning"

    def test_low_verdict_maps_to_note(self):
        r = _rule("pkg", "LOW", "Maintenance")
        assert r["defaultConfiguration"]["level"] == "note"

    def test_cwe_present_in_properties(self):
        r = _rule("pkg", "HIGH", "Supply Chain")
        assert "cwe" in r["properties"]
        assert r["properties"]["cwe"].startswith("CWE-")

    def test_security_severity_present(self):
        r = _rule("pkg", "HIGH", "Code")
        assert "security-severity" in r["properties"]


# ---------------------------------------------------------------------------
# build_sarif — schema and structure
# ---------------------------------------------------------------------------

class TestBuildSarif:
    def test_schema_and_version(self):
        report = build_sarif([])
        assert report["$schema"].startswith("https://")
        assert report["version"] == "2.1.0"

    def test_single_run(self):
        assert len(build_sarif([])["runs"]) == 1

    def test_tool_info_present(self):
        tool = build_sarif([])["runs"][0]["tool"]
        assert "driver" in tool
        assert tool["driver"]["name"] == "safe-pip"
        assert "version" in tool["driver"]

    def test_empty_results_valid_sarif(self):
        assert build_sarif([])["runs"][0]["results"] == []

    def test_properties_contain_counts(self):
        props = build_sarif([make_result()])["runs"][0]["properties"]
        assert "safe-pip/total-scanned" in props
        assert "safe-pip/flagged" in props


# ---------------------------------------------------------------------------
# build_sarif — emission rules
# ---------------------------------------------------------------------------

class TestBuildSarifEmission:
    def test_low_install_package_not_emitted(self):
        """LOW/INSTALL packages produce zero SARIF results."""
        report = build_sarif([make_result("requests", score=7, verdict="LOW")])
        assert len(report["runs"][0]["results"]) == 0

    def test_high_block_package_emitted_as_error(self):
        """HIGH packages with any finding → level=error."""
        findings = [{"level": "high", "category": "Supply Chain", "text": "Known threat"}]
        report = build_sarif([make_result("evil", score=95, verdict="HIGH",
                                          decision="BLOCK", findings=findings)])
        results = report["runs"][0]["results"]
        assert len(results) == 1
        assert results[0]["level"] == "error"

    def test_medium_warn_package_emitted_as_warning(self):
        """MEDIUM packages with medium/high findings → level=warning."""
        findings = [{"level": "medium", "category": "Reputation", "text": "Low downloads"}]
        report = build_sarif([make_result("pkg", score=45, verdict="MEDIUM",
                                          decision="WARN", findings=findings)])
        results = report["runs"][0]["results"]
        assert len(results) == 1
        assert results[0]["level"] == "warning"

    def test_medium_with_no_findings_gets_generic_result(self):
        """MEDIUM packages with no findings get a generic auto-generated result."""
        report = build_sarif([make_result("pkg", score=45, verdict="MEDIUM",
                                          decision="WARN", findings=[])])
        assert len(report["runs"][0]["results"]) == 1

    def test_high_with_no_findings_gets_generic_result(self):
        report = build_sarif([make_result("evil", score=90, verdict="HIGH",
                                          decision="BLOCK", findings=[])])
        assert len(report["runs"][0]["results"]) == 1

    def test_high_low_findings_included(self):
        """HIGH packages include ALL findings, even low-level ones."""
        findings = [
            {"level": "low",    "category": "Maintenance", "text": "Old package"},
            {"level": "high",   "category": "Supply Chain", "text": "Typosquat"},
        ]
        report = build_sarif([make_result("evil", score=95, verdict="HIGH",
                                          decision="BLOCK", findings=findings)])
        assert len(report["runs"][0]["results"]) == 2

    def test_medium_low_findings_skipped(self):
        """MEDIUM packages skip low-level findings. If no findings remain AND
        the original findings list was non-empty, zero results are emitted
        (no generic fallback — the package had findings, they were just filtered)."""
        findings = [{"level": "low", "category": "Code", "text": "Minor issue"}]
        report = build_sarif([make_result("pkg", score=45, verdict="MEDIUM",
                                          decision="WARN", findings=findings)])
        # low findings are filtered for MEDIUM → nothing emitted
        assert len(report["runs"][0]["results"]) == 0

    def test_mixed_batch(self):
        """Only MEDIUM/HIGH packages appear in results."""
        high_findings = [{"level": "high", "category": "Supply Chain", "text": "Threat"}]
        med_findings  = [{"level": "medium", "category": "Reputation", "text": "Low dl"}]
        inputs = [
            make_result("safe",  score=7,  verdict="LOW",    findings=[]),
            make_result("evil",  score=95, verdict="HIGH",   findings=high_findings),
            make_result("risky", score=45, verdict="MEDIUM", findings=med_findings),
        ]
        report = build_sarif(inputs)
        assert len(report["runs"][0]["results"]) == 2

    def test_req_file_appears_in_result_location(self):
        """req_file path appears inside result artifactLocation."""
        findings = [{"level": "high", "category": "Code", "text": "Malicious"}]
        report = build_sarif(
            [make_result("evil", score=95, verdict="HIGH", findings=findings)],
            req_file="requirements.txt",
        )
        run_str = json.dumps(report["runs"][0])
        assert "requirements.txt" in run_str

    def test_result_has_message(self):
        findings = [{"level": "high", "category": "Supply Chain", "text": "Known typosquat"}]
        report = build_sarif([make_result("evil", score=95, verdict="HIGH", findings=findings)])
        result = report["runs"][0]["results"][0]
        assert "message" in result
        assert result["message"]["text"]

    def test_rules_deduped(self):
        """Same package/category should not produce duplicate rules."""
        findings = [
            {"level": "high", "category": "Code", "text": "Issue 1"},
            {"level": "high", "category": "Code", "text": "Issue 2"},
        ]
        report = build_sarif([make_result("evil", score=95, verdict="HIGH", findings=findings)])
        rules = report["runs"][0]["tool"]["driver"]["rules"]
        rule_ids = [r["id"] for r in rules]
        assert len(rule_ids) == len(set(rule_ids))


# ---------------------------------------------------------------------------
# write_sarif
# ---------------------------------------------------------------------------

class TestWriteSarif:
    def test_writes_valid_json(self, tmp_path):
        path = str(tmp_path / "results.sarif")
        findings = [{"level": "high", "category": "Code", "text": "Issue"}]
        report = build_sarif([make_result("evil", score=90, verdict="HIGH", findings=findings)])
        write_sarif(report, path)
        loaded = json.loads(Path(path).read_text())
        assert loaded["version"] == "2.1.0"

    def test_file_created(self, tmp_path):
        path = str(tmp_path / "results.sarif")
        write_sarif(build_sarif([]), path)
        assert Path(path).exists()

    def test_file_is_valid_json(self, tmp_path):
        path = tmp_path / "out.sarif"
        write_sarif(build_sarif([]), str(path))
        json.loads(path.read_text())  # must not raise


# ---------------------------------------------------------------------------
# sarif_summary
# ---------------------------------------------------------------------------

class TestSarifSummary:
    def test_summary_is_string(self):
        assert isinstance(sarif_summary(build_sarif([])), str)

    def test_zero_scanned_in_empty_summary(self):
        assert "0" in sarif_summary(build_sarif([]))

    def test_scanned_count_in_summary(self):
        inputs = [make_result("a"), make_result("b"), make_result("c")]
        summary = sarif_summary(build_sarif(inputs))
        assert "3" in summary

    def test_flagged_count_in_summary(self):
        findings = [{"level": "high", "category": "Code", "text": "Issue"}]
        inputs = [
            make_result("safe", score=7, verdict="LOW"),
            make_result("evil", score=90, verdict="HIGH", findings=findings),
        ]
        summary = sarif_summary(build_sarif(inputs))
        # 2 scanned, 1 flagged
        assert "2" in summary
        assert "1" in summary
