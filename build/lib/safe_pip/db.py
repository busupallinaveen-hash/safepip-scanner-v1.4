"""
SQLite persistence layer for safe-pip scan history.

Database location (in priority order):
  1. Path from SAFE_PIP_DB environment variable
  2. ~/.safe-pip/history.db  (user home)
  3. In-memory fallback (no persistence)

Schema:
  scans  — one row per scan result
  events — audit log entries

Usage:
  from safe_pip.db import DB
  db = DB()
  db.save_scan(result, policy_eval)
  rows = db.recent(limit=20)
  db.save_audit("scan", "requests -> INSTALL")
"""

import json
import logging
import os
import sqlite3
import threading
from datetime import datetime
from pathlib import Path
from typing import Optional

log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Database location
# ---------------------------------------------------------------------------

def _db_path() -> Optional[Path]:
    """Resolve where to store the database. Returns None to use in-memory."""
    env = os.environ.get("SAFE_PIP_DB", "").strip()
    if env:
        return Path(env)
    home_dir = Path.home() / ".safe-pip"
    try:
        home_dir.mkdir(parents=True, exist_ok=True)
        return home_dir / "history.db"
    except (PermissionError, OSError):
        return None


# ---------------------------------------------------------------------------
# DDL
# ---------------------------------------------------------------------------

_DDL = """
CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    package     TEXT    NOT NULL,
    version     TEXT,
    score       INTEGER,
    verdict     TEXT,
    decision    TEXT,
    known_cves  INTEGER DEFAULT 0,
    trust_score INTEGER DEFAULT 0,
    downloads   TEXT,
    dl_tier     TEXT,
    analysis    TEXT,
    findings    TEXT,    -- JSON array
    pypi_json   TEXT,    -- JSON object
    typo_json   TEXT,    -- JSON object
    osv_json     TEXT,    -- JSON object
    ai_json      TEXT,    -- JSON object
    code_json    TEXT,    -- JSON object (code scan results)
    release_json TEXT,    -- JSON object (release analysis)
    scanned_at   TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS audit (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    action     TEXT    NOT NULL,
    detail     TEXT,
    level      TEXT    DEFAULT 'info',
    logged_at  TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scans_package    ON scans(package);
CREATE INDEX IF NOT EXISTS idx_scans_verdict    ON scans(verdict);
CREATE INDEX IF NOT EXISTS idx_scans_scanned_at ON scans(scanned_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logged_at  ON audit(logged_at DESC);
"""


# ---------------------------------------------------------------------------
# DB class
# ---------------------------------------------------------------------------

class DB:
    """
    Thin SQLite wrapper.  Thread-safe via check_same_thread=False since
    each CLI invocation is single-threaded anyway.
    """

    def __init__(self, path=None):
        # Accept ":memory:" string explicitly, or None to auto-resolve
        if path == ":memory:":
            self._path = None
            self._conn = sqlite3.connect(":memory:", check_same_thread=False)
        elif path is not None:
            self._path = path
            self._conn = sqlite3.connect(
                str(self._path),
                check_same_thread=False,
                timeout=10,
            )
        else:
            self._path = _db_path()
            if self._path:
                self._conn = sqlite3.connect(
                    str(self._path),
                    check_same_thread=False,
                    timeout=10,
                )
            else:
                self._conn = sqlite3.connect(":memory:", check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._migrate()

    # Current schema version — increment when adding columns/tables
    _SCHEMA_VERSION = 1

    def _migrate(self) -> None:
        """
        Apply schema migrations in order.

        Uses SQLite's PRAGMA user_version to track which migrations have
        been applied. Adding a new migration is as simple as appending a
        (version, sql) tuple to _MIGRATIONS and bumping _SCHEMA_VERSION.

        This means existing ~/.safe-pip/history.db files from older
        versions of safe-pip are upgraded automatically without data loss.
        """
        current = self._conn.execute("PRAGMA user_version").fetchone()[0]
        log.debug("DB schema version: current=%d, target=%d", current, self._SCHEMA_VERSION)

        if current == 0:
            # Fresh database — apply full DDL in one shot
            self._conn.executescript(_DDL)
            self._conn.execute(f"PRAGMA user_version = {self._SCHEMA_VERSION}")
            self._conn.commit()
            log.debug("DB schema initialised at version %d", self._SCHEMA_VERSION)
            return

        # Incremental migrations for users upgrading from older versions.
        # Each entry is (target_version, sql_to_apply).
        _MIGRATIONS = [
            # v1 → nothing to do (initial schema)
            # Future: (2, "ALTER TABLE scans ADD COLUMN static_json TEXT"),
        ]

        for target_ver, sql in _MIGRATIONS:
            if current < target_ver:
                log.info("Applying DB migration to version %d", target_ver)
                self._conn.executescript(sql)
                self._conn.execute(f"PRAGMA user_version = {target_ver}")
                self._conn.commit()
                current = target_ver

    # ── Write ────────────────────────────────────────────────────────────────

    def save_scan(self, result: dict, policy_eval: dict) -> int:
        """
        Persist a scan result.  Returns the new row id.
        """
        ai  = result.get("ai") or {}
        pypi = result.get("pypi") or {}
        dl   = result.get("dl_stats") or {}
        osv  = result.get("osv") or {}
        typo = result.get("typo") or {}

        cur = self._conn.execute(
            """
            INSERT INTO scans
              (package, version, score, verdict, decision,
               known_cves, trust_score, downloads, dl_tier,
               analysis, findings,
               pypi_json, typo_json, osv_json, ai_json,
               code_json, release_json,
               scanned_at)
            VALUES
              (?, ?, ?, ?, ?,
               ?, ?, ?, ?,
               ?, ?,
               ?, ?, ?, ?,
               ?, ?,
               ?)
            """,
            (
                result.get("package", ""),
                pypi.get("version"),
                ai.get("score"),
                ai.get("verdict", "LOW"),                              # verdict = ai verdict (LOW/MEDIUM/HIGH)
                policy_eval.get("final_decision", ai.get("decision")), # decision = policy decision (INSTALL/WARN/BLOCK)
                ai.get("known_cves", osv.get("active", 0)),
                ai.get("trust_score", 0),
                dl.get("human"),
                dl.get("tier"),
                ai.get("analysis"),
                json.dumps(ai.get("findings", [])),
                json.dumps(pypi),
                json.dumps(typo),
                json.dumps(osv),
                json.dumps(ai),
                json.dumps(result.get("code") or {}),
                json.dumps(result.get("release") or {}),
                result.get("timestamp", datetime.now().isoformat()),
            ),
        )
        self._conn.commit()
        return cur.lastrowid

    def save_audit(self, action: str, detail: str = "", level: str = "info"):
        """Append an audit log entry."""
        self._conn.execute(
            "INSERT INTO audit (action, detail, level, logged_at) VALUES (?, ?, ?, ?)",
            (action, detail, level, datetime.now().isoformat()),
        )
        self._conn.commit()

    # ── Read ─────────────────────────────────────────────────────────────────

    def recent(self, limit: int = 50, verdict: Optional[str] = None) -> list:
        """Return recent scans as list of dicts."""
        if verdict:
            rows = self._conn.execute(
                "SELECT * FROM scans WHERE verdict = ? ORDER BY scanned_at DESC, id DESC LIMIT ?",
                (verdict, limit),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM scans ORDER BY scanned_at DESC, id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_scan(self, scan_id: int) -> Optional[dict]:
        row = self._conn.execute(
            "SELECT * FROM scans WHERE id = ?", (scan_id,)
        ).fetchone()
        return self._row_to_dict(row) if row else None

    def stats(self) -> dict:
        """Return aggregate statistics."""
        row = self._conn.execute("""
            SELECT
                COUNT(*)                               AS total,
                SUM(verdict = 'LOW')                   AS low,
                SUM(verdict = 'MEDIUM')                AS medium,
                SUM(verdict = 'HIGH')                  AS high,
                SUM(decision = 'BLOCK')                AS blocked,
                AVG(score)                             AS avg_score,
                MAX(scanned_at)                        AS last_scan
            FROM scans
        """).fetchone()
        return dict(row) if row else {}

    def audit_log(self, limit: int = 100) -> list:
        rows = self._conn.execute(
            "SELECT * FROM audit ORDER BY logged_at DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]

    def search(self, query: str, limit: int = 50) -> list:
        """Search scans by package name (partial match)."""
        rows = self._conn.execute(
            "SELECT * FROM scans WHERE package LIKE ? ORDER BY scanned_at DESC, id DESC LIMIT ?",
            (f"%{query}%", limit),
        ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def delete_scan(self, scan_id: int):
        self._conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        self._conn.commit()

    def clear_history(self):
        self._conn.execute("DELETE FROM scans")
        self._conn.commit()

    def clear_audit(self):
        self._conn.execute("DELETE FROM audit")
        self._conn.commit()

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _row_to_dict(self, row: sqlite3.Row) -> dict:
        d = dict(row)
        for key in ("findings", "pypi_json", "typo_json", "osv_json", "ai_json"):
            if d.get(key):
                try:
                    d[key] = json.loads(d[key])
                except (json.JSONDecodeError, TypeError):
                    pass
        return d

    def db_path(self) -> str:
        return str(self._path) if self._path else ":memory:"

    def close(self):
        if self._conn:
            self._conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


# ---------------------------------------------------------------------------
# Module-level singleton (thread-safe)
# ---------------------------------------------------------------------------

_instance: Optional[DB] = None
_instance_lock = threading.Lock()


def get_db() -> DB:
    """Return the module-level DB singleton, creating it on first call.
    Thread-safe: uses a lock so parallel batch scans don't double-init."""
    global _instance
    if _instance is None:
        with _instance_lock:
            if _instance is None:  # double-checked locking
                _instance = DB()
    return _instance
