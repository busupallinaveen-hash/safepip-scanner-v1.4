"""
Tests for safe_pip.pypistats — pypistats.org download stats client.
Network calls mocked via unittest.mock (no requests dependency).
"""

import json
import urllib.error
import pytest
from unittest.mock import patch, MagicMock

from safe_pip.pypistats import (
    fetch,
    _human_readable,
    _tier_info,
    _error_result,
    PYPISTATS_RECENT_URL,
)


# ---------------------------------------------------------------------------
# Helper: build a mock urllib response
# ---------------------------------------------------------------------------

def _mock_urlopen(body: dict):
    raw = json.dumps(body).encode()
    mock_resp = MagicMock()
    mock_resp.read.return_value = raw
    mock_resp.__enter__ = lambda s: s
    mock_resp.__exit__ = MagicMock(return_value=False)
    return mock_resp


# ---------------------------------------------------------------------------
# _human_readable
# ---------------------------------------------------------------------------

class TestHumanReadable:
    def test_millions(self):
        assert _human_readable(45_200_000) == "45.2M/mo"

    def test_thousands(self):
        assert _human_readable(5_300) == "5.3K/mo"

    def test_small_number(self):
        assert _human_readable(42) == "42/mo"

    def test_exactly_one_million(self):
        assert _human_readable(1_000_000) == "1.0M/mo"

    def test_exactly_one_thousand(self):
        assert _human_readable(1_000) == "1.0K/mo"

    def test_zero(self):
        assert _human_readable(0) == "0/mo"


# ---------------------------------------------------------------------------
# _tier_info
# ---------------------------------------------------------------------------

class TestTierInfo:
    def test_popular(self):
        label, signal = _tier_info(10_000_001)
        assert label == "popular"
        assert signal < 30

    def test_established(self):
        label, signal = _tier_info(1_000_001)
        assert label == "established"

    def test_moderate(self):
        label, signal = _tier_info(100_001)
        assert label == "moderate"

    def test_minimal(self):
        label, signal = _tier_info(1_001)
        assert label == "minimal"

    def test_new(self):
        label, signal = _tier_info(0)
        assert label == "new"
        assert signal > 50

    def test_boundary_popular(self):
        label, _ = _tier_info(10_000_000)
        assert label == "popular"

    def test_reputation_signal_ordering(self):
        _, sig_popular = _tier_info(50_000_000)
        _, sig_new = _tier_info(100)
        assert sig_popular < sig_new


# ---------------------------------------------------------------------------
# _error_result
# ---------------------------------------------------------------------------

class TestErrorResult:
    def test_structure(self):
        r = _error_result("timeout")
        assert r["error"] == "timeout"
        assert r["last_day"] == 0
        assert r["last_week"] == 0
        assert r["last_month"] == 0
        assert r["human"] == "unknown"
        assert r["tier"] == "unknown"


# ---------------------------------------------------------------------------
# fetch() — mocked urllib
# ---------------------------------------------------------------------------

class TestFetch:
    def test_successful_fetch(self):
        with patch("urllib.request.urlopen", return_value=_mock_urlopen({
            "data": {"last_day": 1_000_000, "last_week": 7_000_000, "last_month": 30_000_000}
        })):
            r = fetch("requests")
        assert r["last_day"] == 1_000_000
        assert r["last_week"] == 7_000_000
        assert r["last_month"] == 30_000_000
        assert r["human"] == "30.0M/mo"
        assert r["tier"] == "popular"
        assert r["error"] is None

    def test_404_returns_error(self):
        with patch("urllib.request.urlopen",
                   side_effect=urllib.error.HTTPError(
                       PYPISTATS_RECENT_URL.format(pkg="nonexistent"),
                       404, "Not Found", {}, None)):
            r = fetch("nonexistent-pkg-xyz")
        assert r["error"] is not None
        assert r["last_month"] == 0

    def test_timeout_returns_error(self):
        with patch("urllib.request.urlopen",
                   side_effect=urllib.error.URLError("timed out")):
            r = fetch("test-pkg")
        assert r["error"] is not None
        assert "timed out" in r["error"]

    def test_connection_error_returns_error(self):
        with patch("urllib.request.urlopen",
                   side_effect=urllib.error.URLError("connection refused")):
            r = fetch("test-pkg")
        assert r["error"] is not None

    def test_server_error_returns_error(self):
        with patch("urllib.request.urlopen",
                   side_effect=urllib.error.HTTPError(
                       PYPISTATS_RECENT_URL.format(pkg="test-pkg"),
                       503, "Service Unavailable", {}, None)):
            r = fetch("test-pkg")
        assert r["error"] is not None

    def test_null_values_handled(self):
        with patch("urllib.request.urlopen", return_value=_mock_urlopen({
            "data": {"last_day": None, "last_week": None, "last_month": None}
        })):
            r = fetch("test-pkg")
        assert r["last_day"] == 0
        assert r["last_month"] == 0
        assert r["error"] is None

    def test_small_downloads_new_tier(self):
        with patch("urllib.request.urlopen", return_value=_mock_urlopen({
            "data": {"last_day": 10, "last_week": 70, "last_month": 300}
        })):
            r = fetch("tiny-pkg")
        assert r["tier"] == "new"
        assert r["human"] == "300/mo"

    def test_pkg_name_lowercased(self):
        with patch("urllib.request.urlopen", return_value=_mock_urlopen({
            "data": {"last_day": 100, "last_week": 700, "last_month": 3000}
        })):
            r = fetch("Requests")
        assert r["error"] is None
