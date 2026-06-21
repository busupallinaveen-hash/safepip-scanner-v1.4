"""
Tests for safe_pip.scanner — core pipeline, static analysis, and AI call.
Network calls mocked via unittest.mock and responses library.
"""

import json
import pytest
from unittest.mock import patch, MagicMock
from safe_pip.scanner import (
    fetch_pypi,
    _static_analysis,
    call_ai,
    scan,
    scan_requirements,
    PYPI_API,
    ANTHROPIC_API,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

MOCK_AI_RESPONSE = {
    "score": 7, "verdict": "LOW", "decision": "INSTALL",
    "decision_reason": "Well-known safe library",
    "download_estimate": "45M/mo", "known_cves": 0, "trust_score": 97,
    "metrics": {"code_risk": 5, "reputation": 3, "typosquat": 0, "dependency": 8, "maintenance": 4},
    "findings": [{"level": "low", "category": "Code", "text": "No suspicious patterns"}],
    "analysis": "requests is the most popular HTTP library.",
    "recommendation": "Safe to install.",
}

MOCK_PYPI_RESPONSE = {
    "info": {
        "name": "requests", "version": "2.31.0",
        "summary": "Python HTTP for Humans.", "author": "Kenneth Reitz",
        "license": "Apache 2.0", "requires_python": ">=3.7",
        "home_page": "https://requests.readthedocs.io",
        "keywords": "http", "requires_dist": ["urllib3>=1.21.1"],
        "classifiers": ["Development Status :: 5 - Production/Stable"],
    },
    "releases": {
        "2.31.0": [{"upload_time": "2023-05-22T15:00:00", "yanked": False}],
        "2.0.0":  [{"upload_time": "2014-01-01T00:00:00", "yanked": False}],
    },
}


# ---------------------------------------------------------------------------
# fetch_pypi
# ---------------------------------------------------------------------------

class TestFetchPypi:
    def test_successful_fetch(self):
        with patch("safe_pip.scanner._http_get", return_value=MOCK_PYPI_RESPONSE):
            result = fetch_pypi("requests")
        assert result is not None
        assert result["name"] == "requests"
        assert result["version"] == "2.31.0"
        assert result["pypi_exists"] is True

    def test_404_returns_none(self):
        with patch("safe_pip.scanner._http_get", return_value=None):
            assert fetch_pypi("nonexistent-zzz") is None

    def test_network_error_returns_none(self):
        """Network/timeout errors return None gracefully instead of raising."""
        with patch("safe_pip.scanner._http_get", side_effect=ConnectionError("connection failed")):
            result = fetch_pypi("test")
        assert result is None

    def test_timeout_returns_none(self):
        import socket
        with patch("safe_pip.scanner._http_get", side_effect=ConnectionError("timed out")):
            result = fetch_pypi("test")
        assert result is None

    def test_age_computed(self):
        with patch("safe_pip.scanner._http_get", return_value=MOCK_PYPI_RESPONSE):
            result = fetch_pypi("requests")
        assert result["age_years"] is not None
        assert float(result["age_years"]) > 5  # requests is old

    def test_yanked_detected(self):
        data = {
            "info": {**MOCK_PYPI_RESPONSE["info"]},   # version = "2.31.0"
            "releases": {
                # Key must match info.version for yanked detection to work
                "2.31.0": [{"upload_time": "2023-05-22T15:00:00", "yanked": True}],
                "2.0.0":  [{"upload_time": "2014-01-01T00:00:00", "yanked": False}],
            },
        }
        with patch("safe_pip.scanner._http_get", return_value=data):
            result = fetch_pypi("yanked-pkg")
        assert result["yanked"] is True

    def test_summary_truncated_at_120(self):
        long_summary = "x" * 200
        data = {**MOCK_PYPI_RESPONSE, "info": {**MOCK_PYPI_RESPONSE["info"], "summary": long_summary}}
        with patch("safe_pip.scanner._http_get", return_value=data):
            result = fetch_pypi("requests")
        assert len(result["summary"]) <= 120

    def test_requires_dist_capped_at_8(self):
        deps = [f"dep{i}" for i in range(20)]
        data = {**MOCK_PYPI_RESPONSE, "info": {**MOCK_PYPI_RESPONSE["info"], "requires_dist": deps}}
        with patch("safe_pip.scanner._http_get", return_value=data):
            result = fetch_pypi("requests")
        assert len(result["requires_dist"]) <= 8


# ---------------------------------------------------------------------------
# _static_analysis
# ---------------------------------------------------------------------------

class TestStaticAnalysis:
    def _base_pypi(self, **kwargs):
        base = {
            "name": "testpkg", "version": "1.0.0",
            "summary": "A test package", "author": "Test Author",
            "license": "MIT", "homepage": "https://example.com",
            "keywords": "", "release_count": 10, "yanked": False,
            "requires_dist": [], "age_years": 5.0, "pypi_exists": True,
        }
        base.update(kwargs)
        return base

    def test_none_pypi_returns_not_on_pypi_flag(self):
        r = _static_analysis("testpkg", None)
        assert "not_on_pypi" in r["flags"]
        assert any(f["severity"] == "high" for f in r["findings"])

    def test_clean_package_no_bad_flags(self):
        r = _static_analysis("requests", self._base_pypi())
        assert "suspicious_keyword" not in " ".join(r["flags"])
        assert "suspicious_url" not in r["flags"]
        assert "yanked" not in r["flags"]

    def test_suspicious_keyword_in_summary(self):
        r = _static_analysis("testpkg", self._base_pypi(summary="a password stealer"))
        assert any("suspicious_keyword" in f for f in r["flags"])
        assert any(f["severity"] == "high" for f in r["findings"])

    def test_suspicious_url_in_homepage(self):
        r = _static_analysis("testpkg", self._base_pypi(homepage="https://pastebin.com/abc"))
        assert "suspicious_url" in r["flags"]

    def test_yanked_package_flagged(self):
        r = _static_analysis("testpkg", self._base_pypi(yanked=True))
        assert "yanked" in r["flags"]
        assert any(f["severity"] == "high" for f in r["findings"])

    def test_single_release_flagged(self):
        r = _static_analysis("testpkg", self._base_pypi(release_count=1))
        assert "single_release" in r["flags"]

    def test_no_license_flagged(self):
        r = _static_analysis("testpkg", self._base_pypi(license="not specified"))
        assert "no_license" in r["flags"]

    def test_no_homepage_flagged(self):
        r = _static_analysis("testpkg", self._base_pypi(homepage=""))
        assert "no_homepage" in r["flags"]

    def test_no_author_flagged(self):
        r = _static_analysis("testpkg", self._base_pypi(author="unknown"))
        assert "no_author" in r["flags"]

    def test_many_deps_flagged(self):
        deps = [f"dep{i}" for i in range(9)]
        r = _static_analysis("testpkg", self._base_pypi(requires_dist=deps))
        assert "many_deps" in r["flags"]

    def test_result_has_required_keys(self):
        r = _static_analysis("testpkg", self._base_pypi())
        assert "findings" in r
        assert "flags" in r
        assert "error" in r

    def test_findings_always_nonempty(self):
        r = _static_analysis("clean", self._base_pypi())
        assert len(r["findings"]) >= 1


# ---------------------------------------------------------------------------
# call_ai
# ---------------------------------------------------------------------------

class TestCallAi:
    """
    call_ai() now routes to local_scorer when ANTHROPIC_API_KEY is absent
    and to _call_claude when the key is present.

    Tests without a key verify local scorer behaviour.
    Tests with a key verify the Claude path (HTTP mocked).
    """

    _TYPO = {"known_threat": False, "likely_typosquat": False,
              "highest_similarity": 0, "similar_legit_package": None}

    # ── Local scorer path (no API key) ───────────────────────────────────────

    def test_no_api_key_uses_local_scorer(self, monkeypatch):
        """Without an API key, call_ai returns a valid dict from local scorer."""
        monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
        result = call_ai("requests", None, self._TYPO)
        assert "score" in result
        assert result["verdict"] in ("LOW", "MEDIUM", "HIGH")
        assert result["decision"] in ("INSTALL", "WARN", "BLOCK")

    def test_local_scorer_trusted_package_low_score(self, monkeypatch):
        monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
        pypi = {
            "name": "requests", "version": "2.31.0", "author": "Kenneth Reitz",
            "license": "Apache 2.0", "summary": "HTTP library", "age_years": 12.0,
            "release_count": 50, "homepage": "https://requests.readthedocs.io",
            "keywords": "", "requires_dist": [], "classifiers": [],
            "yanked": False, "requires_python": ">=3.7", "pypi_exists": True,
        }
        result = call_ai("requests", pypi, self._TYPO)
        assert result["score"] <= 30
        assert result["verdict"] == "LOW"

    def test_local_scorer_not_on_pypi_high_score(self, monkeypatch):
        monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
        result = call_ai("totally-fake-pkg-xyz", None, self._TYPO)
        assert result["score"] >= 80
        assert result["verdict"] == "HIGH"
        assert result["decision"] == "BLOCK"

    def test_local_scorer_known_threat_blocks(self, monkeypatch):
        monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
        typo = {
            "known_threat": True,
            "threat_info": {"type": "typosquat", "target": "requests", "severity": "critical"},
            "likely_typosquat": False, "highest_similarity": 0, "similar_legit_package": None,
        }
        result = call_ai("requestss", None, typo)
        assert result["score"] >= 85
        assert result["decision"] == "BLOCK"

    def test_local_scorer_yanked_raises_score(self, monkeypatch):
        monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
        pypi = {
            "name": "yankedpkg", "version": "1.0", "author": "Bob",
            "license": "MIT", "summary": "A package", "age_years": 2.0,
            "release_count": 3, "homepage": "https://example.com",
            "keywords": "", "requires_dist": [], "classifiers": [],
            "yanked": True, "requires_python": ">=3.8", "pypi_exists": True,
        }
        result = call_ai("yankedpkg", pypi, self._TYPO)
        assert result["score"] >= 30

    def test_local_scorer_output_schema(self, monkeypatch):
        """Verify all required keys are present in local scorer output."""
        monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
        result = call_ai("numpy", None, self._TYPO)
        for key in ("score", "verdict", "decision", "decision_reason",
                    "download_estimate", "known_cves", "trust_score",
                    "metrics", "findings", "analysis", "recommendation"):
            assert key in result, f"Missing key: {key}"
        for mk in ("code_risk", "reputation", "typosquat", "dependency", "maintenance"):
            assert mk in result["metrics"], f"Missing metric: {mk}"
        assert isinstance(result["findings"], list)

    # ── Claude path (API key present, HTTP mocked) ───────────────────────────

    def test_claude_path_successful_call(self, monkeypatch):
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
        mock_response = {"content": [{"type": "text", "text": json.dumps(MOCK_AI_RESPONSE)}]}
        with patch("safe_pip.scanner._http_post", return_value=mock_response):
            result = call_ai("requests", None, self._TYPO)
        assert result["score"] == 7
        assert result["verdict"] == "LOW"

    def test_claude_path_strips_markdown_fences(self, monkeypatch):
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
        raw = f"```json\n{json.dumps(MOCK_AI_RESPONSE)}\n```"
        mock_response = {"content": [{"type": "text", "text": raw}]}
        with patch("safe_pip.scanner._http_post", return_value=mock_response):
            result = call_ai("requests", None, self._TYPO)
        assert result["score"] == 7

    def test_claude_path_invalid_json_raises(self, monkeypatch):
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
        mock_response = {"content": [{"type": "text", "text": "not valid json"}]}
        with patch("safe_pip.scanner._http_post", return_value=mock_response):
            with pytest.raises(RuntimeError, match="Could not parse Claude response"):
                call_ai("requests", None, self._TYPO)

    def test_claude_path_retries_on_429(self, monkeypatch):
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
        mock_ok = {"content": [{"type": "text", "text": json.dumps(MOCK_AI_RESPONSE)}]}
        call_count = {"n": 0}
        def _post_side_effect(*args, **kwargs):
            call_count["n"] += 1
            if call_count["n"] == 1:
                raise RuntimeError("HTTP 429 from url: rate limited")
            return mock_ok
        with patch("safe_pip.scanner._http_post", side_effect=_post_side_effect), \
             patch("safe_pip.scanner.time.sleep"):
            result = call_ai("requests", None, self._TYPO)
        assert result["score"] == 7

    def test_claude_path_exhausted_retries_raises(self, monkeypatch):
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
        with patch("safe_pip.scanner._http_post",
                   side_effect=RuntimeError("HTTP 503 from url: unavailable")), \
             patch("safe_pip.scanner.time.sleep"):
            with pytest.raises(RuntimeError):
                call_ai("requests", None, self._TYPO)


# ---------------------------------------------------------------------------
# scan() — full pipeline
# ---------------------------------------------------------------------------

class TestScan:
    def test_version_specifier_stripped(self):
        with patch("safe_pip.scanner.call_ai", return_value=MOCK_AI_RESPONSE), \
             patch("safe_pip.scanner.fetch_pypi", return_value={"name": "requests", "version": "2.31.0", "author": "x", "license": "MIT", "summary": "test", "age_years": 5.0, "release_count": 10, "homepage": "https://example.com", "keywords": "", "requires_dist": [], "classifiers": [], "yanked": False, "requires_python": ">=3.8", "pypi_exists": True}), \
             patch("safe_pip.scanner.osv_engine.query", return_value={"total": 0, "active": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "cve_ids": [], "vulns": [], "error": None}), \
             patch("safe_pip.scanner.pypistats_engine.fetch", return_value={"last_day": 0, "last_week": 0, "last_month": 0, "human": "unknown", "tier": "new", "reputation_signal": 80, "error": None}):
            r = scan("requests==2.31.0")
            assert r["package"] == "requests"

    def test_bracket_extras_stripped(self):
        with patch("safe_pip.scanner.call_ai", return_value=MOCK_AI_RESPONSE), \
             patch("safe_pip.scanner.fetch_pypi", return_value={"name": "requests", "version": "2.31.0", "author": "x", "license": "MIT", "summary": "test", "age_years": 5.0, "release_count": 10, "homepage": "https://example.com", "keywords": "", "requires_dist": [], "classifiers": [], "yanked": False, "requires_python": ">=3.8", "pypi_exists": True}), \
             patch("safe_pip.scanner.osv_engine.query", return_value={"total": 0, "active": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "cve_ids": [], "vulns": [], "error": None}), \
             patch("safe_pip.scanner.pypistats_engine.fetch", return_value={"last_day": 0, "last_week": 0, "last_month": 0, "human": "unknown", "tier": "new", "reputation_signal": 80, "error": None}):
            r = scan("flask[async]")
            assert r["package"] == "flask"

    def test_result_has_all_keys(self):
        with patch("safe_pip.scanner.call_ai", return_value=MOCK_AI_RESPONSE), \
             patch("safe_pip.scanner.fetch_pypi", return_value={"name": "requests", "version": "2.31.0", "author": "x", "license": "MIT", "summary": "test", "age_years": 5.0, "release_count": 10, "homepage": "https://example.com", "keywords": "", "requires_dist": [], "classifiers": [], "yanked": False, "requires_python": ">=3.8", "pypi_exists": True}), \
             patch("safe_pip.scanner.osv_engine.query", return_value={"total": 0, "active": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "cve_ids": [], "vulns": [], "error": None}), \
             patch("safe_pip.scanner.pypistats_engine.fetch", return_value={"last_day": 0, "last_week": 0, "last_month": 0, "human": "unknown", "tier": "new", "reputation_signal": 80, "error": None}):
            r = scan("requests", no_cache=True)
        for key in ["package", "raw_input", "pypi", "typo", "osv", "dl_stats", "static", "ai", "elapsed", "timestamp"]:
            assert key in r, f"Missing key: {key}"

    def test_progress_cb_called(self):
        stages = []
        def cb(stage, detail=""): stages.append(stage)

        with patch("safe_pip.scanner.call_ai", return_value=MOCK_AI_RESPONSE), \
             patch("safe_pip.scanner.fetch_pypi", return_value={"name": "requests", "version": "2.31.0", "author": "x", "license": "MIT", "summary": "test", "age_years": 5.0, "release_count": 10, "homepage": "https://example.com", "keywords": "", "requires_dist": [], "classifiers": [], "yanked": False, "requires_python": ">=3.8", "pypi_exists": True}), \
             patch("safe_pip.scanner.osv_engine.query", return_value={"total": 0, "active": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "cve_ids": [], "vulns": [], "error": None}), \
             patch("safe_pip.scanner.pypistats_engine.fetch", return_value={"last_day": 0, "last_week": 0, "last_month": 0, "human": "unknown", "tier": "new", "reputation_signal": 80, "error": None}):
            scan("requests", progress_cb=cb, no_cache=True)

        assert "intercept" in stages
        assert "ai_scoring" in stages

    def test_elapsed_is_float(self):
        with patch("safe_pip.scanner.call_ai", return_value=MOCK_AI_RESPONSE), \
             patch("safe_pip.scanner.fetch_pypi", return_value={"name": "requests", "version": "2.31.0", "author": "x", "license": "MIT", "summary": "test", "age_years": 5.0, "release_count": 10, "homepage": "https://example.com", "keywords": "", "requires_dist": [], "classifiers": [], "yanked": False, "requires_python": ">=3.8", "pypi_exists": True}), \
             patch("safe_pip.scanner.osv_engine.query", return_value={"total": 0, "active": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "cve_ids": [], "vulns": [], "error": None}), \
             patch("safe_pip.scanner.pypistats_engine.fetch", return_value={"last_day": 0, "last_week": 0, "last_month": 0, "human": "unknown", "tier": "new", "reputation_signal": 80, "error": None}):
            r = scan("requests", no_cache=True)
        assert isinstance(r["elapsed"], float)
        assert r["elapsed"] >= 0


# ---------------------------------------------------------------------------
# scan_requirements
# ---------------------------------------------------------------------------

class TestScanRequirements:
    def _make_req_file(self, tmp_path, content):
        f = tmp_path / "requirements.txt"
        f.write_text(content)
        return str(f)

    def test_sequential_order_preserved(self, tmp_path):
        req = self._make_req_file(tmp_path, "requests\nnumpy\nflask\n")
        with patch("safe_pip.scanner.scan") as mock_scan:
            mock_scan.side_effect = lambda pkg, **kw: {
                "package": pkg, "raw_input": pkg, "pypi": None, "typo": {},
                "osv": {}, "dl_stats": {}, "static": {}, "ai": MOCK_AI_RESPONSE,
                "elapsed": 0.1, "timestamp": "2026-01-01",
            }
            results = scan_requirements(req, max_workers=1)
        assert [r["package"] for r in results] == ["requests", "numpy", "flask"]

    def test_parallel_order_preserved(self, tmp_path):
        req = self._make_req_file(tmp_path, "requests\nnumpy\nflask\n")
        with patch("safe_pip.scanner.scan") as mock_scan:
            mock_scan.side_effect = lambda pkg, **kw: {
                "package": pkg, "raw_input": pkg, "pypi": None, "typo": {},
                "osv": {}, "dl_stats": {}, "static": {}, "ai": MOCK_AI_RESPONSE,
                "elapsed": 0.1, "timestamp": "2026-01-01",
            }
            results = scan_requirements(req, max_workers=3)
        assert [r["package"] for r in results] == ["requests", "numpy", "flask"]

    def test_comments_and_blanks_skipped(self, tmp_path):
        req = self._make_req_file(tmp_path, "# comment\nrequests\n\n# another\nnumpy\n")
        with patch("safe_pip.scanner.scan") as mock_scan:
            mock_scan.side_effect = lambda pkg, **kw: {
                "package": pkg, "raw_input": pkg, "pypi": None, "typo": {},
                "osv": {}, "dl_stats": {}, "static": {}, "ai": MOCK_AI_RESPONSE,
                "elapsed": 0.1, "timestamp": "2026-01-01",
            }
            results = scan_requirements(req, max_workers=1)
        assert len(results) == 2
        assert results[0]["package"] == "requests"

    def test_scan_error_produces_error_result(self, tmp_path):
        req = self._make_req_file(tmp_path, "bad-package\n")
        with patch("safe_pip.scanner.scan", side_effect=RuntimeError("API key missing")):
            results = scan_requirements(req, max_workers=1)
        assert len(results) == 1
        assert "error" in results[0]

    def test_flags_option_passed(self, tmp_path):
        req = self._make_req_file(tmp_path, "-r other.txt\nrequests\n")
        with patch("safe_pip.scanner.scan") as mock_scan:
            mock_scan.return_value = {
                "package": "requests", "raw_input": "requests", "pypi": None,
                "typo": {}, "osv": {}, "dl_stats": {}, "static": {}, "ai": MOCK_AI_RESPONSE,
                "elapsed": 0.1, "timestamp": "2026-01-01",
            }
            results = scan_requirements(req, max_workers=1)
        # -r lines should be skipped
        assert len(results) == 1


class TestPackageNotFoundError:
    """scan() should raise PackageNotFoundError for genuinely missing packages."""

    _CLEAN_TYPO = {
        "known_threat": False, "threat_info": None,
        "likely_typosquat": False, "highest_similarity": 0,
        "similar_legit_package": None, "detection_method": None, "top_matches": [],
    }
    _THREAT_TYPO = {
        "known_threat": True,
        "threat_info": {"type": "typosquat", "target": "requests", "severity": "HIGH"},
        "likely_typosquat": True, "highest_similarity": 95,
        "similar_legit_package": "requests", "detection_method": "levenshtein",
        "top_matches": [],
    }

    def test_raises_when_not_on_pypi_no_threat(self):
        from safe_pip.scanner import PackageNotFoundError
        with patch("safe_pip.scanner.fetch_pypi", return_value=None),              patch("safe_pip.scanner.typo_engine.check", return_value=self._CLEAN_TYPO),              patch("safe_pip.scanner.pypistats_engine.fetch",
                   return_value={"last_day":0,"last_week":0,"last_month":0,
                                 "human":"unknown","tier":"unknown",
                                 "reputation_signal":50,"error":None}):
            with pytest.raises(PackageNotFoundError) as exc_info:
                scan("totally-nonexistent-pkg-xyz")
            assert "totally-nonexistent-pkg-xyz" in str(exc_info.value)

    def test_does_not_raise_when_known_threat(self):
        """Known threats that are missing from PyPI should still be scanned."""
        from safe_pip.scanner import PackageNotFoundError
        with patch("safe_pip.scanner.fetch_pypi", return_value=None),              patch("safe_pip.scanner.typo_engine.check", return_value=self._THREAT_TYPO),              patch("safe_pip.scanner.pypistats_engine.fetch",
                   return_value={"last_day":0,"last_week":0,"last_month":0,
                                 "human":"unknown","tier":"unknown",
                                 "reputation_signal":50,"error":None}),              patch("safe_pip.scanner.call_ai", return_value=MOCK_AI_RESPONSE):
            result = scan("requestss")   # should NOT raise — it's a known threat
        assert "package" in result

    def test_does_not_raise_when_likely_typosquat(self):
        """Likely typosquats missing from PyPI should still be scanned."""
        from safe_pip.scanner import PackageNotFoundError
        typo = {**self._CLEAN_TYPO, "likely_typosquat": True,
                "highest_similarity": 88, "similar_legit_package": "requests"}
        with patch("safe_pip.scanner.fetch_pypi", return_value=None),              patch("safe_pip.scanner.typo_engine.check", return_value=typo),              patch("safe_pip.scanner.pypistats_engine.fetch",
                   return_value={"last_day":0,"last_week":0,"last_month":0,
                                 "human":"unknown","tier":"unknown",
                                 "reputation_signal":50,"error":None}),              patch("safe_pip.scanner.call_ai", return_value=MOCK_AI_RESPONSE):
            result = scan("requets")   # typosquat — should proceed
        assert result is not None

    def test_does_not_raise_when_on_pypi(self):
        """Normal packages that exist on PyPI never raise PackageNotFoundError."""
        mock_pypi = {"name":"requests","version":"2.31.0","author":"x",
                     "license":"MIT","summary":"test","age_years":12.0,
                     "release_count":50,"homepage":"https://example.com",
                     "keywords":"","requires_dist":[],"classifiers":[],
                     "yanked":False,"requires_python":">=3.8","pypi_exists":True}
        with patch("safe_pip.scanner.fetch_pypi", return_value=mock_pypi),              patch("safe_pip.scanner.typo_engine.check", return_value=self._CLEAN_TYPO),              patch("safe_pip.scanner.osv_engine.query",
                   return_value={"total":0,"active":0,"critical":0,"high":0,
                                 "medium":0,"low":0,"cve_ids":[],"vulns":[],"error":None}),              patch("safe_pip.scanner.pypistats_engine.fetch",
                   return_value={"last_day":0,"last_week":0,"last_month":0,
                                 "human":"unknown","tier":"new",
                                 "reputation_signal":80,"error":None}),              patch("safe_pip.scanner.call_ai", return_value=MOCK_AI_RESPONSE):
            result = scan("requests", no_cache=True)
        assert result["package"] == "requests"


class TestInputValidation:
    """Scanner must reject invalid/empty package names gracefully."""

    def test_empty_string_raises(self):
        with pytest.raises((ValueError, Exception)):
            scan("")

    def test_whitespace_only_raises(self):
        with pytest.raises((ValueError, Exception)):
            scan("   ")

    def test_too_long_name_raises(self):
        with pytest.raises((ValueError, Exception)):
            scan("a" * 201)

    def test_invalid_chars_raises(self):
        with pytest.raises((ValueError, Exception)):
            scan("req uests")   # space in name

    def test_valid_name_with_hyphens(self):
        """Valid names with hyphens should not raise on validation."""
        from safe_pip.scanner import PackageNotFoundError
        clean_typo = {
            "known_threat": False, "threat_info": None,
            "likely_typosquat": False, "highest_similarity": 0,
            "similar_legit_package": None, "detection_method": None, "top_matches": [],
        }
        with patch("safe_pip.scanner.fetch_pypi", return_value=None),              patch("safe_pip.scanner.typo_engine.check", return_value=clean_typo),              patch("safe_pip.scanner.pypistats_engine.fetch",
                   return_value={"error": None, "human": "unknown", "tier": "unknown",
                                 "reputation_signal": 50, "last_day": 0,
                                 "last_week": 0, "last_month": 0}):
            with pytest.raises(PackageNotFoundError):
                scan("my-valid-package")   # valid name — raises not-found not ValueError

    def test_case_normalized_to_lowercase(self):
        """Package names should be normalized to lowercase before lookup."""
        from safe_pip.scanner import PackageNotFoundError
        clean_typo = {
            "known_threat": False, "threat_info": None,
            "likely_typosquat": False, "highest_similarity": 0,
            "similar_legit_package": None, "detection_method": None, "top_matches": [],
        }
        captured = {}
        def mock_fetch(pkg):
            captured["pkg"] = pkg
            return None

        with patch("safe_pip.scanner.fetch_pypi", side_effect=mock_fetch),              patch("safe_pip.scanner.typo_engine.check", return_value=clean_typo),              patch("safe_pip.scanner.pypistats_engine.fetch",
                   return_value={"error": None, "human": "unknown", "tier": "unknown",
                                 "reputation_signal": 50, "last_day": 0,
                                 "last_week": 0, "last_month": 0}):
            try:
                scan("REQUESTS", no_cache=True)
            except Exception:
                pass
        assert captured.get("pkg") == "requests", f"Expected 'requests', got {captured.get('pkg')}"

    def test_version_spec_stripped_before_validation(self):
        """requests==2.31.0 should be treated as 'requests' (valid)."""
        from safe_pip.scanner import PackageNotFoundError
        clean_typo = {
            "known_threat": False, "threat_info": None,
            "likely_typosquat": False, "highest_similarity": 0,
            "similar_legit_package": None, "detection_method": None, "top_matches": [],
        }
        mock_pypi = {"name": "requests", "version": "2.31.0", "author": "x",
                     "license": "MIT", "summary": "test", "age_years": 12.0,
                     "release_count": 50, "homepage": "https://example.com",
                     "keywords": "", "requires_dist": [], "classifiers": [],
                     "yanked": False, "requires_python": ">=3.8", "pypi_exists": True}
        with patch("safe_pip.scanner.fetch_pypi", return_value=mock_pypi),              patch("safe_pip.scanner.typo_engine.check", return_value=clean_typo),              patch("safe_pip.scanner.osv_engine.query",
                   return_value={"total":0,"active":0,"critical":0,"high":0,
                                 "medium":0,"low":0,"cve_ids":[],"vulns":[],"error":None}),              patch("safe_pip.scanner.pypistats_engine.fetch",
                   return_value={"error":None,"human":"1B/mo","tier":"high",
                                 "reputation_signal":10,"last_day":0,"last_week":0,"last_month":0}),              patch("safe_pip.scanner.call_ai", return_value=MOCK_AI_RESPONSE):
            result = scan("requests==2.31.0")   # should not raise
        assert result["package"] == "requests"
