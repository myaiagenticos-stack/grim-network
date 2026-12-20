"""SQLite storage for GRIM Network Intelligence Engine.

Stdlib only. WAL mode, schema versioned via ``PRAGMA user_version``.
Stores scan jobs, their normalized results, and an append-only audit log.
No secrets are stored here.
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any, Optional

SCHEMA_VERSION = 1

_DEFAULT_PATH = Path.home() / ".local" / "share" / "grimnet" / "grimnet.db"

_SCHEMA_V1 = """
CREATE TABLE IF NOT EXISTS jobs (
    id          TEXT PRIMARY KEY,
    created_at  REAL NOT NULL,
    status      TEXT NOT NULL DEFAULT 'running',
    engine      TEXT NOT NULL,
    target_spec TEXT NOT NULL,
    result_json TEXT
);
CREATE TABLE IF NOT EXISTS audit (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    ts     REAL NOT NULL,
    actor  TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_jobs_created ON jobs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit(ts DESC);
"""


class Store:
    """Job + audit persistence backed by a single SQLite database."""

    def __init__(self, path: str | os.PathLike | None = None) -> None:
        self.path = Path(path) if path is not None else _DEFAULT_PATH
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._migrate()

    # -- schema -----------------------------------------------------------
    def _migrate(self) -> None:
        version = self._conn.execute("PRAGMA user_version").fetchone()[0]
        if version < 1:
            self._conn.executescript(_SCHEMA_V1)
            self._conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            self._conn.commit()
        # Future migrations: add `if version < N:` blocks, never rewrite v1.

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- jobs -------------------------------------------------------------
    def create_job(self, engine: str, target_spec: str) -> str:
        """Create a job in 'running' state; returns its 12-char hex id."""
        job_id = uuid.uuid4().hex[:12]
        self._conn.execute(
            "INSERT INTO jobs (id, created_at, status, engine, target_spec)"
            " VALUES (?, ?, 'running', ?, ?)",
            (job_id, time.time(), engine, target_spec),
        )
        self._conn.commit()
        return job_id

    def finish_job(self, job_id: str, result: dict,
                   status: str = "completed") -> None:
        cur = self._conn.execute(
            "UPDATE jobs SET status=?, result_json=? WHERE id=?",
            (status, json.dumps(result, default=str), job_id),
        )
        self._conn.commit()
        if cur.rowcount == 0:
            raise KeyError(f"unknown job id: {job_id}")

    def fail_job(self, job_id: str, error: str) -> None:
        self.finish_job(job_id, {"error": str(error)}, status="failed")

    def get_job(self, job_id: str) -> Optional[dict[str, Any]]:
        row = self._conn.execute(
            "SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
        if row is None:
            return None
        job = dict(row)
        raw = job.pop("result_json")
        job["result"] = json.loads(raw) if raw else None
        return job

    def list_jobs(self, limit: int = 20) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT id, created_at, status, engine, target_spec FROM jobs"
            " ORDER BY created_at DESC LIMIT ?", (int(limit),)).fetchall()
        return [dict(r) for r in rows]

    # -- audit ------------------------------------------------------------
    def audit(self, actor: str, action: str, detail: str = "") -> None:
        self._conn.execute(
            "INSERT INTO audit (ts, actor, action, detail) VALUES (?, ?, ?, ?)",
            (time.time(), actor, action, str(detail)),
        )
        self._conn.commit()

    def list_audit(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT id, ts, actor, action, detail FROM audit"
            " ORDER BY id DESC LIMIT ?", (int(limit),)).fetchall()
        return [dict(r) for r in rows]
