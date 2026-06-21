"""Tests for safe_pip.db — SQLite persistence layer (in-memory)."""

import pytest
from safe_pip.db import DB


@pytest.fixture
def db():
    d = DB(path=":memory:")
    yield d
    d.close()


def result(pkg="requests", score=7, verdict="LOW", decision="INSTALL", cves=0, pypi=True):
    return {
        "package": pkg, "raw_input": pkg,
        "pypi": {"name": pkg, "version": "2.31.0", "author": "Test",
                 "license": "MIT", "requires_python": ">=3.7",
                 "age_years": 10.0, "release_count": 50,
                 "requires_dist": [], "classifiers": [],
                 "yanked": False, "summary": "", "keywords": "",
                 "homepage": "", "pypi_exists": True} if pypi else None,
        "typo": {"known_threat": False, "threat_info": None,
                 "top_matches": [], "highest_similarity": 0.0,
                 "likely_typosquat": False, "similar_legit_package": None},
        "osv": {"total": cves, "active": cves, "critical": 0, "high": 0,
                "medium": 0, "low": 0, "cve_ids": [], "vulns": [], "error": None},
        "dl_stats": {"last_day": 1000, "last_week": 7000, "last_month": 30000,
                     "human": "30.0K/mo", "reputation_signal": 55,
                     "tier": "minimal", "error": None},
        "ai": {"score": score, "verdict": verdict, "decision": decision,
               "decision_reason": "Test", "download_estimate": "30M/mo",
               "known_cves": cves, "trust_score": 95,
               "metrics": {"code_risk": 5, "reputation": 5, "typosquat": 0,
                           "dependency": 10, "maintenance": 5},
               "findings": [{"level": "low", "category": "Code", "text": "Clean"}],
               "analysis": "Safe.", "recommendation": "Install."},
        "elapsed": 2.5, "timestamp": "2026-04-02T12:00:00",
    }


def policy(decision="INSTALL", exit_code=0):
    return {"final_decision": decision, "triggered_rules": [],
            "override": False, "exit_code": exit_code}


# ── Schema ────────────────────────────────────────────────────────────────────

class TestSchema:
    def test_tables_created(self, db):
        names = {r[0] for r in db._conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        assert "scans" in names
        assert "audit" in names

    def test_indexes_created(self, db):
        idx = {r[0] for r in db._conn.execute(
            "SELECT name FROM sqlite_master WHERE type='index'").fetchall()}
        assert "idx_scans_package"    in idx
        assert "idx_scans_scanned_at" in idx

    def test_in_memory_path(self, db):
        assert db.db_path() == ":memory:"


# ── save_scan ────────────────────────────────────────────────────────────────

class TestSaveScan:
    def test_returns_int_row_id(self, db):
        rid = db.save_scan(result(), policy())
        assert isinstance(rid, int) and rid >= 1

    def test_ids_increment(self, db):
        id1 = db.save_scan(result("requests"), policy())
        id2 = db.save_scan(result("numpy"),    policy())
        assert id2 > id1

    def test_fields_persisted(self, db):
        db.save_scan(result("requests", score=7), policy("INSTALL"))
        r = db.recent(limit=1)[0]
        assert r["package"] == "requests"
        assert r["score"]   == 7

    def test_findings_round_trip_as_list(self, db):
        db.save_scan(result(), policy())
        findings = db.recent(limit=1)[0]["findings"]
        assert isinstance(findings, list)
        assert findings[0]["category"] == "Code"

    def test_pypi_json_round_trip_as_dict(self, db):
        db.save_scan(result(), policy())
        pypi = db.recent(limit=1)[0]["pypi_json"]
        assert isinstance(pypi, dict)
        assert pypi["name"] == "requests"

    def test_none_pypi_handled(self, db):
        db.save_scan(result("fake", pypi=False), policy("BLOCK", 1))
        assert db.recent(limit=1)[0]["package"] == "fake"

    def test_multiple_scans_same_package(self, db):
        db.save_scan(result("requests", score=7),  policy())
        db.save_scan(result("requests", score=12), policy())
        assert len(db.search("requests")) == 2


# ── recent ────────────────────────────────────────────────────────────────────

class TestRecent:
    def test_most_recent_first(self, db):
        for pkg in ["a", "b", "c"]:
            db.save_scan(result(pkg), policy())
        assert db.recent(limit=1)[0]["package"] == "c"

    def test_limit_respected(self, db):
        for pkg in "abcde":
            db.save_scan(result(pkg), policy())
        assert len(db.recent(limit=3)) == 3

    def test_filter_by_verdict_high(self, db):
        db.save_scan(result("ok",  verdict="LOW"),  policy("INSTALL"))
        db.save_scan(result("bad", verdict="HIGH"),  policy("BLOCK"))
        rows = db.recent(verdict="HIGH")
        assert len(rows) == 1
        assert rows[0]["package"] == "bad"

    def test_empty_db_returns_empty(self, db):
        assert db.recent() == []


# ── get_scan ─────────────────────────────────────────────────────────────────

class TestGetScan:
    def test_retrieve_by_id(self, db):
        id1 = db.save_scan(result("requests"), policy())
        id2 = db.save_scan(result("numpy"),    policy())
        assert db.get_scan(id1)["package"] == "requests"
        assert db.get_scan(id2)["package"] == "numpy"

    def test_missing_id_returns_none(self, db):
        assert db.get_scan(99999) is None


# ── search ────────────────────────────────────────────────────────────────────

class TestSearch:
    def test_partial_match(self, db):
        db.save_scan(result("requests"),      policy())
        db.save_scan(result("requests-mock"), policy())
        db.save_scan(result("numpy"),         policy())
        rows = db.search("request")
        assert len(rows) == 2

    def test_no_match_returns_empty(self, db):
        db.save_scan(result("numpy"), policy())
        assert db.search("zzz-nope") == []


# ── stats ─────────────────────────────────────────────────────────────────────

class TestStats:
    def test_empty_stats(self, db):
        assert db.stats().get("total") == 0

    def test_counts(self, db):
        db.save_scan(result("a", verdict="LOW"),    policy("INSTALL"))
        db.save_scan(result("b", verdict="LOW"),    policy("INSTALL"))
        db.save_scan(result("c", verdict="MEDIUM"), policy("WARN"))
        db.save_scan(result("d", verdict="HIGH"),   policy("BLOCK",  1))
        s = db.stats()
        assert s["total"]   == 4
        assert s["low"]     == 2
        assert s["medium"]  == 1
        assert s["high"]    == 1
        assert s["blocked"] == 1

    def test_avg_score(self, db):
        db.save_scan(result("a", score=10), policy())
        db.save_scan(result("b", score=30), policy())
        assert abs(db.stats()["avg_score"] - 20.0) < 0.01


# ── audit log ─────────────────────────────────────────────────────────────────

class TestAuditLog:
    def test_save_entry(self, db):
        db.save_audit("scan", "requests → INSTALL")
        rows = db.audit_log(limit=1)
        assert rows[0]["action"] == "scan"
        assert rows[0]["detail"] == "requests → INSTALL"

    def test_level_stored(self, db):
        db.save_audit("block", "colourama", level="error")
        assert db.audit_log()[0]["level"] == "error"

    def test_most_recent_first(self, db):
        db.save_audit("scan", "first")
        db.save_audit("scan", "second")
        assert db.audit_log()[0]["detail"] == "second"

    def test_clear_audit(self, db):
        db.save_audit("scan", "entry")
        db.clear_audit()
        assert db.audit_log() == []


# ── delete / clear ────────────────────────────────────────────────────────────

class TestDeleteClear:
    def test_delete_single(self, db):
        id1 = db.save_scan(result("requests"), policy())
        db.save_scan(result("numpy"), policy())
        db.delete_scan(id1)
        assert db.get_scan(id1) is None
        assert len(db.recent()) == 1

    def test_clear_history(self, db):
        db.save_scan(result("a"), policy())
        db.save_scan(result("b"), policy())
        db.clear_history()
        assert db.recent() == []

    def test_clear_history_does_not_affect_audit(self, db):
        db.save_audit("x", "kept")
        db.save_scan(result("a"), policy())
        db.clear_history()
        assert db.audit_log() != []


# ── context manager ───────────────────────────────────────────────────────────

class TestContextManager:
    def test_with_block(self):
        with DB(path=":memory:") as d:
            rid = d.save_scan(result(), policy())
            assert rid >= 1

    def test_file_db_created(self, tmp_path):
        p = tmp_path / "test.db"
        with DB(path=p) as d:
            d.save_scan(result(), policy())
        assert p.exists()
