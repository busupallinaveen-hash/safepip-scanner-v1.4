"""
Tests for safe_pip.osv — OSV CVE database client.
Network calls are mocked via unittest.mock (no requests dependency).
"""

import json
import urllib.error
import pytest
from unittest.mock import patch, MagicMock
from io import BytesIO

from safe_pip.osv import (
    query,
    _cvss_to_severity,
    _extract_severity,
    _extract_cve_ids,
    _version_affected,
    _error_result,
    OSV_QUERY_URL,
)


# ---------------------------------------------------------------------------
# Helper: build a mock urllib response
# ---------------------------------------------------------------------------

def _mock_urlopen(body: dict | None = None, status: int = 200):
    """Return a context-manager mock that yields a readable response."""
    raw = json.dumps(body or {}).encode()
    mock_resp = MagicMock()
    mock_resp.read.return_value = raw
    mock_resp.__enter__ = lambda s: s
    mock_resp.__exit__ = MagicMock(return_value=False)
    return mock_resp


# ---------------------------------------------------------------------------
# _cvss_to_severity
# ---------------------------------------------------------------------------

class TestCvssToSeverity:
    def test_none_is_low(self):
        assert _cvss_to_severity(None) == "LOW"

    def test_below_4_is_low(self):
        assert _cvss_to_severity(3.9) == "LOW"
        assert _cvss_to_severity(0.0) == "LOW"

    def test_4_to_7_is_medium(self):
        assert _cvss_to_severity(4.0) == "MEDIUM"
        assert _cvss_to_severity(6.9) == "MEDIUM"

    def test_7_to_9_is_high(self):
        assert _cvss_to_severity(7.0) == "HIGH"
        assert _cvss_to_severity(8.9) == "HIGH"

    def test_9_plus_is_critical(self):
        assert _cvss_to_severity(9.0) == "CRITICAL"
        assert _cvss_to_severity(10.0) == "CRITICAL"


# ---------------------------------------------------------------------------
# _extract_severity
# ---------------------------------------------------------------------------

class TestExtractSeverity:
    def test_cvss_v3_numeric(self):
        vuln = {"severity": [{"type": "CVSS_V3", "score": "9.8"}]}
        assert _extract_severity(vuln) == "CRITICAL"

    def test_cvss_v2_numeric(self):
        vuln = {"severity": [{"type": "CVSS_V2", "score": "7.5"}]}
        assert _extract_severity(vuln) == "HIGH"

    def test_string_severity_label(self):
        vuln = {"severity": [{"type": "other", "score": "HIGH"}]}
        assert _extract_severity(vuln) == "HIGH"

    def test_database_specific_string(self):
        vuln = {"severity": [], "database_specific": {"severity": "MEDIUM"}}
        assert _extract_severity(vuln) == "MEDIUM"

    def test_database_specific_numeric(self):
        vuln = {"severity": [], "database_specific": {"cvss_score": 5.5}}
        assert _extract_severity(vuln) == "MEDIUM"

    def test_no_severity_returns_low(self):
        assert _extract_severity({}) == "LOW"
        assert _extract_severity({"severity": []}) == "LOW"

    def test_non_numeric_cvss_score_falls_through(self):
        vuln = {"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L"}]}
        result = _extract_severity(vuln)
        assert result in ("LOW", "MEDIUM", "HIGH", "CRITICAL")


# ---------------------------------------------------------------------------
# _extract_cve_ids
# ---------------------------------------------------------------------------

class TestExtractCveIds:
    def test_extracts_from_aliases(self):
        vuln = {"aliases": ["CVE-2023-1234", "GHSA-xxxx-yyyy-zzzz"]}
        ids = _extract_cve_ids(vuln)
        assert "CVE-2023-1234" in ids
        assert "GHSA-xxxx-yyyy-zzzz" not in ids

    def test_extracts_from_related(self):
        vuln = {"aliases": [], "related": ["CVE-2023-9999"]}
        assert "CVE-2023-9999" in _extract_cve_ids(vuln)

    def test_no_duplicates(self):
        vuln = {"aliases": ["CVE-2023-1234"], "related": ["CVE-2023-1234"]}
        ids = _extract_cve_ids(vuln)
        assert ids.count("CVE-2023-1234") == 1

    def test_empty_vuln(self):
        assert _extract_cve_ids({}) == []

    def test_non_cve_aliases_excluded(self):
        vuln = {"aliases": ["GHSA-xxxx", "PYSEC-2023-1"]}
        assert _extract_cve_ids(vuln) == []


# ---------------------------------------------------------------------------
# _version_affected
# ---------------------------------------------------------------------------

class TestVersionAffected:
    def test_none_version_always_affected(self):
        assert _version_affected({}, None) is False

    def test_version_in_list(self):
        vuln = {"affected": [{"versions": ["1.0.0", "1.1.0"]}]}
        assert _version_affected(vuln, "1.0.0") is True

    def test_version_not_in_list(self):
        vuln = {"affected": [{"versions": ["1.0.0"]}]}
        assert _version_affected(vuln, "2.0.0") is False

    def test_open_ended_range_is_affected(self):
        vuln = {"affected": [{"ranges": [{"events": [{"introduced": "0"}]}]}]}
        assert _version_affected(vuln, "1.2.3") is True

    def test_fixed_version_not_affected(self):
        vuln = {"affected": [{"ranges": [{"events": [{"fixed": "2.0.0"}]}]}]}
        assert _version_affected(vuln, "2.0.0") is False

    def test_no_affected_field(self):
        assert _version_affected({}, "1.0.0") is False


# ---------------------------------------------------------------------------
# _error_result
# ---------------------------------------------------------------------------

class TestErrorResult:
    def test_structure(self):
        r = _error_result("timeout")
        assert r["total"] == 0
        assert r["active"] == 0
        assert r["error"] == "timeout"
        assert r["cve_ids"] == []
        assert r["vulns"] == []
        for key in ("critical", "high", "medium", "low"):
            assert r[key] == 0


# ---------------------------------------------------------------------------
# query() — mocked urllib
# ---------------------------------------------------------------------------

class TestQuery:
    def test_no_vulns_returns_empty(self):
        with patch("urllib.request.urlopen", return_value=_mock_urlopen({"vulns": []})):
            r = query("safe-package")
        assert r["total"] == 0
        assert r["error"] is None

    def test_single_vuln_counted(self):
        vuln = {
            "id": "GHSA-test-0001",
            "summary": "Test vulnerability",
            "severity": [{"type": "CVSS_V3", "score": "7.5"}],
            "aliases": ["CVE-2023-0001"],
            "affected": [{"package": {"name": "test-pkg", "ecosystem": "PyPI"}, "versions": ["1.0.0"]}],
        }
        with patch("urllib.request.urlopen", return_value=_mock_urlopen({"vulns": [vuln]})):
            r = query("test-pkg", version="1.0.0")
        assert r["total"] == 1
        assert r["high"] == 1
        assert "CVE-2023-0001" in r["cve_ids"]
        assert r["error"] is None

    def test_critical_severity_counted(self):
        vuln = {
            "id": "GHSA-test-crit",
            "summary": "Critical vuln",
            "severity": [{"type": "CVSS_V3", "score": "9.8"}],
            "aliases": [],
            "affected": [{"package": {"name": "test-pkg", "ecosystem": "PyPI"}, "versions": ["1.0.0"]}],
        }
        with patch("urllib.request.urlopen", return_value=_mock_urlopen({"vulns": [vuln]})):
            r = query("test-pkg")
        assert r["critical"] == 1

    def test_timeout_returns_error(self):
        with patch("urllib.request.urlopen",
                   side_effect=urllib.error.URLError("timed out")):
            r = query("test-pkg")
        assert r["error"] is not None
        assert r["total"] == 0

    def test_connection_error_returns_error(self):
        with patch("urllib.request.urlopen",
                   side_effect=urllib.error.URLError("connection refused")):
            r = query("test-pkg")
        assert r["error"] is not None

    def test_http_error_returns_error(self):
        with patch("urllib.request.urlopen",
                   side_effect=urllib.error.HTTPError(OSV_QUERY_URL, 500, "Server Error", {}, None)):
            r = query("test-pkg")
        assert r["error"] is not None

    def test_multiple_vulns_severity_breakdown(self):
        vulns = [
            {"id": "A", "summary": "A", "severity": [{"type": "CVSS_V3", "score": "9.0"}],
             "aliases": [], "affected": [{"package": {"name": "test-pkg", "ecosystem": "PyPI"}, "versions": ["1.0.0"]}]},
            {"id": "B", "summary": "B", "severity": [{"type": "CVSS_V3", "score": "7.0"}],
             "aliases": [], "affected": [{"package": {"name": "test-pkg", "ecosystem": "PyPI"}, "versions": ["1.0.0"]}]},
            {"id": "C", "summary": "C", "severity": [{"type": "CVSS_V3", "score": "4.0"}],
             "aliases": [], "affected": [{"package": {"name": "test-pkg", "ecosystem": "PyPI"}, "versions": ["1.0.0"]}]},
            {"id": "D", "summary": "D", "severity": [{"type": "CVSS_V3", "score": "2.0"}],
             "aliases": [], "affected": [{"package": {"name": "test-pkg", "ecosystem": "PyPI"}, "versions": ["1.0.0"]}]},
        ]
        with patch("urllib.request.urlopen", return_value=_mock_urlopen({"vulns": vulns})):
            r = query("test-pkg")
        assert r["total"] == 4
        assert r["critical"] == 1
        assert r["high"] == 1
        assert r["medium"] == 1
        assert r["low"] == 1

    def test_cve_ids_capped_at_10(self):
        vulns = [
            {"id": f"GHSA-{i:04d}", "summary": "x",
             "severity": [], "aliases": [f"CVE-2023-{i:04d}"], "affected": []}
            for i in range(15)
        ]
        with patch("urllib.request.urlopen", return_value=_mock_urlopen({"vulns": vulns})):
            r = query("test-pkg")
        assert len(r["cve_ids"]) <= 10

    def test_vulns_capped_at_20(self):
        vulns = [
            {"id": f"GHSA-{i:04d}", "summary": "x",
             "severity": [], "aliases": [], "affected": []}
            for i in range(25)
        ]
        with patch("urllib.request.urlopen", return_value=_mock_urlopen({"vulns": vulns})):
            r = query("test-pkg")
        assert len(r["vulns"]) <= 20

    def test_fuzzy_match_filtered_out(self):
        vuln = {
            "id": "GHSA-fake-0001",
            "summary": "Vuln in termcolor not termncolor",
            "severity": [{"type": "CVSS_V3", "score": "7.5"}],
            "aliases": ["CVE-2023-9999"],
            "affected": [{"package": {"name": "termcolor", "ecosystem": "PyPI"}, "versions": ["1.1.0"]}],
        }
        with patch("urllib.request.urlopen", return_value=_mock_urlopen({"vulns": [vuln]})):
            r = query("termncolor")
        assert r["total"] == 0
        assert r["active"] == 0
        assert r["cve_ids"] == []
        assert r["error"] is None

    def test_exact_match_kept(self):
        vuln = {
            "id": "GHSA-real-0001",
            "summary": "Vuln in termcolor",
            "severity": [{"type": "CVSS_V3", "score": "7.5"}],
            "aliases": ["CVE-2023-1234"],
            "affected": [{"package": {"name": "termcolor", "ecosystem": "PyPI"}, "versions": ["1.1.0"]}],
        }
        with patch("urllib.request.urlopen", return_value=_mock_urlopen({"vulns": [vuln]})):
            r = query("termcolor")
        assert r["total"] == 1
        assert r["high"] == 1

    def test_hyphen_underscore_normalised(self):
        vuln = {
            "id": "GHSA-sk-0001",
            "summary": "Vuln in scikit-learn",
            "severity": [],
            "aliases": [],
            "affected": [{"package": {"name": "scikit_learn", "ecosystem": "PyPI"}, "versions": ["1.0.0"]}],
        }
        with patch("urllib.request.urlopen", return_value=_mock_urlopen({"vulns": [vuln]})):
            r = query("scikit-learn")
        assert r["total"] == 1
