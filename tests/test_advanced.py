"""Tests for release_analyzer.py and sbom.py."""

import json
from datetime import datetime, timezone, timedelta

import pytest

from safe_pip.release_analyzer import analyze
from safe_pip import sbom as sbom_mod


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _ts(days_ago: int = 0) -> str:
    dt = datetime.now(tz=timezone.utc) - timedelta(days=days_ago)
    return dt.isoformat()


def _make_pypi(
    versions: list[tuple[str, str]],   # [(version, upload_time_iso), ...]
    author_email: str = "dev@example.com",
    maintainer_email: str = "",
    project_urls: dict = None,
    author: str = "Dev",
) -> tuple[dict, dict]:
    """Build minimal (pypi_info, pypi_full) dicts for testing."""
    releases = {}
    for ver, ts in versions:
        releases[ver] = [{
            "upload_time_iso_8601": ts,
            "upload_time": ts,
            "packagetype": "bdist_wheel",
            "yanked": False,
            "size": 1000,
            "filename": f"pkg-{ver}-py3-none-any.whl",
            "url": f"https://files.pythonhosted.org/pkg-{ver}.whl",
        }]

    info = {
        "author":            author,
        "author_email":      author_email,
        "maintainer_email":  maintainer_email,
        "home_page":         "",
        "project_urls":      project_urls if project_urls is not None else {"Source": "https://github.com/dev/pkg"},
        "version":           versions[-1][0] if versions else "0.0.0",
        "yanked":            False,
    }
    full = {
        "info":     info,
        "releases": releases,
        "urls":     list(releases.get(info["version"], [])),
    }
    return info, full


# ---------------------------------------------------------------------------
# release_analyzer — velocity and burst
# ---------------------------------------------------------------------------

class TestReleaseAnalyzerVelocity:
    def test_normal_velocity_no_findings(self):
        # 5 releases over 2 years — slow, normal
        versions = [
            ("0.1.0", _ts(730)),
            ("0.2.0", _ts(500)),
            ("0.3.0", _ts(300)),
            ("0.4.0", _ts(150)),
            ("1.0.0", _ts(30)),
        ]
        info, full = _make_pypi(versions)
        result = analyze(info, full)
        release_anomalies = [f for f in result["findings"]
                             if f["category"] == "Release anomaly"]
        # Slow velocity — no anomaly
        assert result["velocity"] < 1.0
        high_anomalies = [f for f in release_anomalies if f["severity"] == "high"]
        assert len(high_anomalies) == 0

    def test_burst_pattern_detected(self):
        # 4 releases within 24 hours
        now = datetime.now(tz=timezone.utc)
        versions = [
            ("0.1.0", (now - timedelta(hours=20)).isoformat()),
            ("0.2.0", (now - timedelta(hours=15)).isoformat()),
            ("0.3.0", (now - timedelta(hours=10)).isoformat()),
            ("0.4.0", (now - timedelta(hours=2)).isoformat()),
        ]
        info, full = _make_pypi(versions)
        result = analyze(info, full)
        assert result["burst_detected"] is True
        anomalies = [f for f in result["findings"] if f["category"] == "Release anomaly"]
        assert len(anomalies) > 0

    def test_single_release_no_anomaly(self):
        versions = [("1.0.0", _ts(365))]
        info, full = _make_pypi(versions)
        result = analyze(info, full)
        assert result["velocity"] == 0.0
        burst = [f for f in result["findings"]
                 if "burst" in f.get("text", "").lower()]
        assert len(burst) == 0

    def test_high_velocity_flagged(self):
        # 10 releases over 5 days
        now = datetime.now(tz=timezone.utc)
        versions = [(f"0.{i}.0", (now - timedelta(hours=i*12)).isoformat())
                    for i in range(10)]
        info, full = _make_pypi(versions)
        result = analyze(info, full)
        assert result["velocity"] > 1.0
        anomalies = [f for f in result["findings"] if f["category"] == "Release anomaly"]
        assert len(anomalies) > 0


# ---------------------------------------------------------------------------
# release_analyzer — dormancy break
# ---------------------------------------------------------------------------

class TestDormancyBreak:
    def test_dormancy_break_detected(self):
        # Active 3 years ago, then suddenly 3 new releases
        versions = [
            ("0.1.0", _ts(1200)),
            ("0.2.0", _ts(1100)),
            ("0.3.0", _ts(1000)),   # dormant for ~2.5 years
            ("1.0.0", _ts(10)),
            ("1.0.1", _ts(8)),
            ("1.0.2", _ts(6)),
        ]
        info, full = _make_pypi(versions)
        result = analyze(info, full)
        assert result["dormancy_break"] is True
        db_findings = [f for f in result["findings"]
                       if "dormancy" in f.get("text", "").lower() or
                          "takeover" in f.get("text", "").lower()]
        assert len(db_findings) > 0

    def test_continuous_development_no_dormancy(self):
        # Regular releases every 2 months
        versions = [(f"1.{i}.0", _ts(i * 60)) for i in range(8)]
        versions.reverse()
        info, full = _make_pypi(versions)
        result = analyze(info, full)
        assert result["dormancy_break"] is False


# ---------------------------------------------------------------------------
# release_analyzer — maintainer signals
# ---------------------------------------------------------------------------

class TestMaintainerSignals:
    def test_full_info_high_score(self):
        info, full = _make_pypi(
            [("1.0.0", _ts(100))],
            author_email="author@example.com",
            project_urls={"Source": "https://github.com/dev/pkg"},
        )
        result = analyze(info, full)
        assert result["maintainer_score"] >= 75

    def test_no_contact_info_penalised(self):
        info, full = _make_pypi(
            [("1.0.0", _ts(100))],
            author="",
            author_email="",
            maintainer_email="",
        )
        result = analyze(info, full)
        assert result["maintainer_score"] < 100
        contact_findings = [f for f in result["findings"]
                            if "contact" in f.get("text", "").lower() or
                               "author" in f.get("text", "").lower() or
                               "maintainer" in f.get("text", "").lower()]
        assert len(contact_findings) > 0

    def test_no_source_repo_penalised(self):
        info, full = _make_pypi(
            [("1.0.0", _ts(100))],
            project_urls={},
        )
        result = analyze(info, full)
        repo_findings = [f for f in result["findings"]
                         if "repository" in f.get("text", "").lower() or
                            "source" in f.get("text", "").lower()]
        assert len(repo_findings) > 0

    def test_single_release_no_source_flagged(self):
        info, full = _make_pypi(
            [("0.1.0", _ts(5))],
            project_urls={},
            author_email="",
            author="",
        )
        result = analyze(info, full)
        assert result["maintainer_score"] <= 75   # penalised for no contact + no source

    def test_result_schema(self):
        info, full = _make_pypi([("1.0.0", _ts(100))])
        result = analyze(info, full)
        for key in ("findings", "release_count", "velocity",
                    "burst_detected", "dormancy_break", "maintainer_score"):
            assert key in result, f"Missing key: {key}"

    def test_findings_have_required_fields(self):
        info, full = _make_pypi(
            [("1.0.0", _ts(5))],
            author="", author_email="", project_urls={},
        )
        result = analyze(info, full)
        for f in result["findings"]:
            assert "severity"  in f
            assert "category"  in f
            assert "text"      in f
            assert f["severity"] in ("critical", "high", "medium", "low")


# ---------------------------------------------------------------------------
# SBOM generation
# ---------------------------------------------------------------------------

MOCK_SCAN = {
    "score":          5,
    "verdict":        "LOW",
    "decision":       "INSTALL",
    "version":        "2.31.0",
    "author":         "Kenneth Reitz",
    "license":        "Apache-2.0",
    "analysis":       "Safe package.",
    "findings":       [],
    "known_cves":     0,
    "trust_score":    95,
    "download_estimate": "1B/mo",
    "recommendation": "Safe to install.",
}

MOCK_SCAN_BLOCKED = {
    "score":          100,
    "verdict":        "HIGH",
    "decision":       "BLOCK",
    "version":        "?",
    "author":         "unknown",
    "license":        "not specified",
    "analysis":       "Known threat.",
    "findings":       [{"level": "high", "category": "Supply Chain",
                        "text": "Known typosquat targeting requests"}],
    "known_cves":     0,
    "trust_score":    0,
    "download_estimate": "unknown",
    "recommendation": "Do not install.",
}


class TestSbomGenerate:
    def test_valid_cyclonedx_structure(self):
        bom = sbom_mod.generate([("requests", MOCK_SCAN)])
        assert bom["bomFormat"] == "CycloneDX"
        assert bom["specVersion"] == "1.4"
        assert "serialNumber" in bom
        assert "metadata" in bom
        assert "components" in bom

    def test_component_count(self):
        bom = sbom_mod.generate([
            ("requests", MOCK_SCAN),
            ("colourama", MOCK_SCAN_BLOCKED),
        ])
        assert len(bom["components"]) == 2

    def test_purl_format(self):
        bom = sbom_mod.generate([("requests", MOCK_SCAN)])
        comp = bom["components"][0]
        assert comp["purl"].startswith("pkg:pypi/requests@")

    def test_properties_contain_score(self):
        bom = sbom_mod.generate([("requests", MOCK_SCAN)])
        comp = bom["components"][0]
        props = {p["name"]: p["value"] for p in comp.get("properties", [])}
        assert "safe-pip:score" in props
        assert props["safe-pip:score"] == "5"
        assert props["safe-pip:verdict"] == "LOW"
        assert props["safe-pip:decision"] == "INSTALL"

    def test_license_included(self):
        bom = sbom_mod.generate([("requests", MOCK_SCAN)])
        comp = bom["components"][0]
        assert "licenses" in comp
        assert "Apache-2.0" in comp["licenses"][0]["expression"]

    def test_author_included(self):
        bom = sbom_mod.generate([("requests", MOCK_SCAN)])
        comp = bom["components"][0]
        assert comp.get("author") == "Kenneth Reitz"

    def test_empty_input(self):
        bom = sbom_mod.generate([])
        assert bom["components"] == []

    def test_none_result_skipped(self):
        bom = sbom_mod.generate([("requests", None)])
        assert bom["components"] == []

    def test_json_serialisable(self):
        bom = sbom_mod.generate([
            ("requests", MOCK_SCAN),
            ("colourama", MOCK_SCAN_BLOCKED),
        ])
        # Should not raise
        dumped = json.dumps(bom)
        parsed = json.loads(dumped)
        assert parsed["bomFormat"] == "CycloneDX"

    def test_serial_number_unique(self):
        bom1 = sbom_mod.generate([("requests", MOCK_SCAN)])
        bom2 = sbom_mod.generate([("requests", MOCK_SCAN)])
        assert bom1["serialNumber"] != bom2["serialNumber"]

    def test_metadata_tool_name(self):
        bom = sbom_mod.generate([("requests", MOCK_SCAN)])
        tools = bom["metadata"]["tools"]
        assert any(t["name"] == "safe-pip" for t in tools)

    def test_summary_text(self):
        bom = sbom_mod.generate([
            ("requests", MOCK_SCAN),
            ("colourama", MOCK_SCAN_BLOCKED),
        ])
        s = sbom_mod.summary(bom)
        assert "2 components" in s
        assert "1 blocked" in s

    def test_blocked_package_in_properties(self):
        bom = sbom_mod.generate([("colourama", MOCK_SCAN_BLOCKED)])
        comp = bom["components"][0]
        props = {p["name"]: p["value"] for p in comp.get("properties", [])}
        assert props["safe-pip:decision"] == "BLOCK"
        assert props["safe-pip:verdict"] == "HIGH"


# ---------------------------------------------------------------------------
# CLI integration
# ---------------------------------------------------------------------------

class TestSbomCli:
    def test_sbom_help(self):
        from click.testing import CliRunner
        from safe_pip.cli import main
        runner = CliRunner()
        result = runner.invoke(main, ["sbom", "--help"])
        assert result.exit_code == 0
        assert "--output" in result.output
        assert "CycloneDX" in result.output

    def test_sbom_in_main_help(self):
        from click.testing import CliRunner
        from safe_pip.cli import main
        runner = CliRunner()
        result = runner.invoke(main, ["--help"])
        assert "sbom" in result.output
