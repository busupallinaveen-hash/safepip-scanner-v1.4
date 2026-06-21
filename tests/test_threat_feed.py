"""
Tests for threat_feed.py and the expanded typosquat engine.
"""

import json
import os
import time
import pytest
from unittest.mock import patch, MagicMock

from safe_pip.threat_feed import (
    get_top_packages,
    get_extra_threats,
    clear_cache,
    EXTRA_THREATS,
    _TOP_CACHE,
    _cache_valid,
    _read_cache,
    _write_cache,
)
from safe_pip.typosquat import check


# ---------------------------------------------------------------------------
# get_extra_threats
# ---------------------------------------------------------------------------

class TestGetExtraThreats:
    def test_returns_dict(self):
        result = get_extra_threats()
        assert isinstance(result, dict)

    def test_nonempty(self):
        assert len(get_extra_threats()) > 20

    def test_all_entries_have_required_keys(self):
        for name, info in get_extra_threats().items():
            assert "type"     in info, f"{name} missing 'type'"
            assert "severity" in info, f"{name} missing 'severity'"

    def test_severity_values_valid(self):
        valid = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
        for name, info in get_extra_threats().items():
            assert info["severity"] in valid, f"{name} has invalid severity {info['severity']}"

    def test_known_entries_present(self):
        t = get_extra_threats()
        assert "requestss"     in t
        assert "python-sqlite" in t
        assert "anthropics"    in t
        assert "diango"        in t


# ---------------------------------------------------------------------------
# get_top_packages — cache path
# ---------------------------------------------------------------------------

class TestGetTopPackages:
    def _make_urlopen_mock(self, data: dict):
        """Return a context-manager mock that mimics urllib.request.urlopen."""
        import io
        from unittest.mock import MagicMock
        mock_cm = MagicMock()
        mock_cm.__enter__ = MagicMock(return_value=mock_cm)
        mock_cm.__exit__ = MagicMock(return_value=False)
        mock_cm.read = MagicMock(return_value=__import__("json").dumps(data).encode())
        return mock_cm

    def test_returns_list(self, tmp_path, monkeypatch):
        monkeypatch.setattr("safe_pip.threat_feed._TOP_CACHE",
                            str(tmp_path / "top.json"))
        monkeypatch.setattr("safe_pip.threat_feed._CACHE_DIR",
                            str(tmp_path))
        mock_data = {"rows": [{"project": f"pkg{i}", "download_count": 1000-i}
                               for i in range(100)]}
        with patch("urllib.request.urlopen", return_value=self._make_urlopen_mock(mock_data)):
            result = get_top_packages(limit=50)
        assert isinstance(result, list)
        assert len(result) == 50

    def test_limit_respected(self, tmp_path, monkeypatch):
        monkeypatch.setattr("safe_pip.threat_feed._TOP_CACHE",
                            str(tmp_path / "top.json"))
        monkeypatch.setattr("safe_pip.threat_feed._CACHE_DIR", str(tmp_path))
        mock_data = {"rows": [{"project": f"p{i}", "download_count": i}
                               for i in range(500)]}
        with patch("urllib.request.urlopen", return_value=self._make_urlopen_mock(mock_data)):
            result = get_top_packages(limit=10)
        assert len(result) <= 10

    def test_network_error_returns_empty_list(self, tmp_path, monkeypatch):
        monkeypatch.setattr("safe_pip.threat_feed._TOP_CACHE",
                            str(tmp_path / "top.json"))
        monkeypatch.setattr("safe_pip.threat_feed._CACHE_DIR", str(tmp_path))
        with patch("urllib.request.urlopen", side_effect=Exception("network down")):
            result = get_top_packages()
        assert result == []

    def test_reads_from_cache_when_valid(self, tmp_path, monkeypatch):
        cache_path = str(tmp_path / "top.json")
        monkeypatch.setattr("safe_pip.threat_feed._TOP_CACHE", cache_path)
        monkeypatch.setattr("safe_pip.threat_feed._CACHE_DIR", str(tmp_path))

        cached_pkgs = [f"cached-pkg-{i}" for i in range(200)]
        _write_cache(cache_path, cached_pkgs)

        with patch("urllib.request.urlopen") as mock_open:
            result = get_top_packages(limit=100)
            mock_open.assert_not_called()   # should NOT hit network
        assert result[:3] == cached_pkgs[:3]

    def test_stale_cache_triggers_fetch(self, tmp_path, monkeypatch):
        cache_path = str(tmp_path / "top.json")
        monkeypatch.setattr("safe_pip.threat_feed._TOP_CACHE", cache_path)
        monkeypatch.setattr("safe_pip.threat_feed._CACHE_DIR", str(tmp_path))
        monkeypatch.setattr("safe_pip.threat_feed._CACHE_TTL_SECONDS", -1)

        _write_cache(cache_path, ["old-pkg"])

        fresh_data = {"rows": [{"project": "fresh-pkg", "download_count": 99}]}
        with patch("urllib.request.urlopen",
                   return_value=self._make_urlopen_mock(fresh_data)) as mock_open:
            result = get_top_packages()
            mock_open.assert_called_once()
        assert "fresh-pkg" in result


# ---------------------------------------------------------------------------
# clear_cache
# ---------------------------------------------------------------------------

class TestClearCache:
    def test_removes_cache_file(self, tmp_path, monkeypatch):
        cache_path = str(tmp_path / "top.json")
        monkeypatch.setattr("safe_pip.threat_feed._TOP_CACHE", cache_path)
        _write_cache(cache_path, ["pkg1"])
        assert os.path.exists(cache_path)
        clear_cache()
        assert not os.path.exists(cache_path)

    def test_no_error_if_cache_missing(self, tmp_path, monkeypatch):
        monkeypatch.setattr("safe_pip.threat_feed._TOP_CACHE",
                            str(tmp_path / "nonexistent.json"))
        clear_cache()   # should not raise


# ---------------------------------------------------------------------------
# Typosquat engine with expanded threats
# ---------------------------------------------------------------------------

class TestTyposquatWithFeed:
    _EMPTY_FEED = {"top": [], "threats": {}}

    def _no_feed(self, pkg):
        """Run check() with feed disabled for deterministic unit tests."""
        return check(pkg, _use_feed=False)

    def test_extra_threats_catch_new_entries(self):
        """Extra threats in EXTRA_THREATS should be caught by check()."""
        # Patch get_extra_threats to return EXTRA_THREATS and get_top_packages to []
        with patch("safe_pip.threat_feed.get_extra_threats",
                   return_value={"requestss": {"type": "typosquat",
                                               "target": "requests",
                                               "severity": "HIGH"}}), \
             patch("safe_pip.threat_feed.get_top_packages", return_value=[]):
            result = check("requestss")
        assert result["known_threat"] is True
        assert result["similar_legit_package"] == "requests"

    def test_top_packages_expand_known_list(self):
        """A package in top-feed but not hardcoded KNOWN_PACKAGES is still detected."""
        with patch("safe_pip.threat_feed.get_extra_threats", return_value={}), \
             patch("safe_pip.threat_feed.get_top_packages",
                   return_value=["some-rare-package"]):
            result = check("some-rare-packagge")   # one extra g
        # Should detect similarity via levenshtein
        assert result["highest_similarity"] >= 90

    def test_feed_failure_falls_back_gracefully(self):
        """If threat_feed raises, check() should still work with static lists."""
        with patch("safe_pip.threat_feed.get_extra_threats",
                   side_effect=RuntimeError("import error")):
            result = check("colourama")   # in static KNOWN_THREATS
        assert result["known_threat"] is True

    def test_no_feed_flag_skips_import(self):
        """_use_feed=False should never import threat_feed."""
        result = self._no_feed("colourama")
        assert result["known_threat"] is True   # still in static list

    def test_clean_package_not_flagged_with_feed(self):
        with patch("safe_pip.threat_feed.get_extra_threats", return_value={}), \
             patch("safe_pip.threat_feed.get_top_packages", return_value=[]):
            result = check("requests")
        assert result["known_threat"] is False
        assert result["likely_typosquat"] is False

    def test_extra_threat_severity_critical(self):
        with patch("safe_pip.threat_feed.get_extra_threats",
                   return_value={"python-sqlite": {"type": "malicious",
                                                   "target": None,
                                                   "severity": "CRITICAL"}}), \
             patch("safe_pip.threat_feed.get_top_packages", return_value=[]):
            result = check("python-sqlite")
        assert result["known_threat"] is True
        assert result["threat_info"]["severity"] == "CRITICAL"
