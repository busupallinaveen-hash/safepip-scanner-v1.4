"""
Tests for safe_pip/dashboard.py — local HTTP dashboard server.
"""

import json
import threading
import time
import urllib.request
from unittest.mock import MagicMock, patch

import pytest

from safe_pip import dashboard as _dash


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_mock_db(scans=None, stats=None):
    db = MagicMock()
    db.recent.return_value = scans or [
        {
            "id": 1, "package": "requests", "version": "2.31.0",
            "score": 5, "verdict": "LOW", "decision": "INSTALL",
            "known_cves": 0, "trust_score": 95, "downloads": "1B/mo",
            "analysis": "Safe.", "findings": "[]",
            "scanned_at": "2025-05-01T10:00:00",
        },
        {
            "id": 2, "package": "colourama", "version": "?",
            "score": 100, "verdict": "HIGH", "decision": "BLOCK",
            "known_cves": 0, "trust_score": 0, "downloads": "unknown",
            "analysis": "Known threat.", "findings": json.dumps([
                {"level": "high", "category": "Supply Chain", "text": "Known typosquat"}
            ]),
            "scanned_at": "2025-05-02T11:00:00",
        },
    ]
    db.stats.return_value = {
        "total": 2, "low": 1, "medium": 0, "high": 1,
        "blocked": 1, "avg_score": 52.5, "last_scan": "2025-05-02T11:00:00",
    }
    return db


def _start_server(port, db):
    """Start dashboard server in a background thread. Returns thread."""
    t = threading.Thread(
        target=_dash.serve,
        kwargs={"port": port, "open_browser": False, "db": db},
        daemon=True,
    )
    t.start()
    # Give server time to bind
    time.sleep(0.3)
    return t


def _get(url: str) -> tuple[int, str]:
    try:
        resp = urllib.request.urlopen(url, timeout=5)
        return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


# ---------------------------------------------------------------------------
# Handler unit tests (no server, direct handler calls)
# ---------------------------------------------------------------------------

class TestHandlerRouting:
    def _make_handler(self, path, db):
        handler = _dash._Handler.__new__(_dash._Handler)
        handler.path = path
        handler.db   = db
        sent = []

        def fake_send(code, ctype, body):
            sent.append({"code": code, "ctype": ctype, "body": body})

        handler._send      = fake_send
        handler._send_json = lambda data: sent.append({"json": data})
        return handler, sent

    def test_root_returns_html(self):
        db = _make_mock_db()
        handler, sent = self._make_handler("/", db)
        handler.do_GET()
        assert sent[0]["code"] == 200
        assert b"safe-pip" in sent[0]["body"]
        assert b"<!DOCTYPE html>" in sent[0]["body"]

    def test_index_html_alias(self):
        db = _make_mock_db()
        handler, sent = self._make_handler("/index.html", db)
        handler.do_GET()
        assert sent[0]["code"] == 200

    def test_api_scans_calls_db(self):
        db = _make_mock_db()
        handler, sent = self._make_handler("/api/scans", db)
        handler.do_GET()
        db.recent.assert_called_once()
        assert "json" in sent[0]

    def test_api_scans_limit_param(self):
        db = _make_mock_db()
        handler, sent = self._make_handler("/api/scans?limit=10", db)
        handler.do_GET()
        db.recent.assert_called_once_with(limit=10)

    def test_api_stats_calls_db(self):
        db = _make_mock_db()
        handler, sent = self._make_handler("/api/stats", db)
        handler.do_GET()
        db.stats.assert_called_once()

    def test_unknown_path_returns_404(self):
        db = _make_mock_db()
        handler, sent = self._make_handler("/not-a-thing", db)
        handler.do_GET()
        assert sent[0]["code"] == 404


# ---------------------------------------------------------------------------
# send helpers
# ---------------------------------------------------------------------------

class TestSendHelpers:
    def _make_handler_with_wfile(self):
        import io
        handler = _dash._Handler.__new__(_dash._Handler)
        handler.wfile = io.BytesIO()
        handler.db = MagicMock()
        sent_headers = {}

        def fake_send_response(code):
            sent_headers["code"] = code

        def fake_send_header(k, v):
            sent_headers[k] = v

        def fake_end_headers():
            pass

        handler.send_response = fake_send_response
        handler.send_header   = fake_send_header
        handler.end_headers   = fake_end_headers
        return handler, sent_headers

    def test_send_json_serialises_list(self):
        handler, _ = self._make_handler_with_wfile()
        handler._send_json([{"a": 1}])
        handler.wfile.seek(0)
        data = json.loads(handler.wfile.read())
        assert data == [{"a": 1}]

    def test_send_json_handles_non_serialisable(self):
        """_send_json uses default=str so dates don't crash it."""
        from datetime import datetime
        handler, _ = self._make_handler_with_wfile()
        handler._send_json({"ts": datetime(2025, 1, 1)})
        handler.wfile.seek(0)
        data = json.loads(handler.wfile.read())
        assert "2025" in data["ts"]


# ---------------------------------------------------------------------------
# HTML content checks
# ---------------------------------------------------------------------------

class TestHtmlContent:
    def test_html_contains_chart_js(self):
        assert "Chart.js" in _dash._HTML or "chart.umd" in _dash._HTML

    def test_html_contains_api_calls(self):
        assert "/api/scans" in _dash._HTML
        assert "/api/stats" in _dash._HTML

    def test_html_has_score_bar(self):
        assert "score-bar" in _dash._HTML

    def test_html_has_verdict_badges(self):
        assert "LOW" in _dash._HTML
        assert "MEDIUM" in _dash._HTML
        assert "HIGH" in _dash._HTML

    def test_html_has_pagination(self):
        assert "PAGE_SIZE" in _dash._HTML or "pagination" in _dash._HTML

    def test_html_has_auto_refresh(self):
        assert "setInterval" in _dash._HTML

    def test_html_is_valid_utf8(self):
        _dash._HTML.encode("utf-8")   # should not raise


# ---------------------------------------------------------------------------
# Integration: real HTTP server
# ---------------------------------------------------------------------------

class TestLiveServer:
    """
    These tests actually start a server on a random high port.
    Marked as integration — skip if port binding fails.
    """

    BASE_PORT = 17676   # unlikely to be in use

    def test_root_returns_200(self):
        db = _make_mock_db()
        _start_server(self.BASE_PORT, db)
        code, body = _get(f"http://localhost:{self.BASE_PORT}/")
        assert code == 200
        assert "safe-pip" in body

    def test_api_scans_returns_json(self):
        db = _make_mock_db()
        _start_server(self.BASE_PORT + 1, db)
        code, body = _get(f"http://localhost:{self.BASE_PORT + 1}/api/scans")
        assert code == 200
        data = json.loads(body)
        assert isinstance(data, list)
        assert len(data) == 2
        assert data[0]["package"] == "requests"

    def test_api_stats_returns_json(self):
        db = _make_mock_db()
        _start_server(self.BASE_PORT + 2, db)
        code, body = _get(f"http://localhost:{self.BASE_PORT + 2}/api/stats")
        assert code == 200
        data = json.loads(body)
        assert data["total"] == 2
        assert data["blocked"] == 1

    def test_404_for_unknown_path(self):
        db = _make_mock_db()
        _start_server(self.BASE_PORT + 3, db)
        code, _ = _get(f"http://localhost:{self.BASE_PORT + 3}/does-not-exist")
        assert code == 404

    def test_scans_limit_param(self):
        db = _make_mock_db()
        _start_server(self.BASE_PORT + 4, db)
        _get(f"http://localhost:{self.BASE_PORT + 4}/api/scans?limit=42")
        db.recent.assert_called_with(limit=42)


# ---------------------------------------------------------------------------
# CLI integration
# ---------------------------------------------------------------------------

class TestDashboardCli:
    def test_dashboard_help(self):
        from click.testing import CliRunner
        from safe_pip.cli import main
        runner = CliRunner()
        result = runner.invoke(main, ["dashboard", "--help"])
        assert result.exit_code == 0
        assert "--port" in result.output
        assert "--no-browser" in result.output

    def test_dashboard_in_main_help(self):
        from click.testing import CliRunner
        from safe_pip.cli import main
        runner = CliRunner()
        result = runner.invoke(main, ["--help"])
        assert "dashboard" in result.output
