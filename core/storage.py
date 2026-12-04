"""Riwayat scan (SQLite lokal, tabel scan_history)."""
from __future__ import annotations

import json
import os
import sqlite3

from .scanner import ScanResult

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scan_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT NOT NULL, mode TEXT NOT NULL, engine TEXT NOT NULL,
    started_at TEXT NOT NULL, queries_used INTEGER NOT NULL,
    total_findings INTEGER NOT NULL, high INTEGER NOT NULL,
    medium INTEGER NOT NULL, low INTEGER NOT NULL,
    payload TEXT NOT NULL
)"""


def _conn(path: str) -> sqlite3.Connection:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    c = sqlite3.connect(path)
    c.row_factory = sqlite3.Row
    c.execute(_SCHEMA)
    return c


def save_scan(path: str, r: ScanResult) -> int:
    cnt = r.counts()
    with _conn(path) as c:
        cur = c.execute(
            "INSERT INTO scan_history (domain, mode, engine, started_at, queries_used, total_findings,"
            " high, medium, low, payload) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (r.domain, r.mode, r.engine, r.started_at, r.queries_used, len(r.findings),
             cnt["high"], cnt["medium"], cnt["low"], json.dumps(r.to_dict())))
        return int(cur.lastrowid)


def list_scans(path: str, limit: int = 100) -> list[dict]:
    with _conn(path) as c:
        rows = c.execute(
            "SELECT id, domain, mode, engine, started_at, queries_used, total_findings, high, medium, low"
            " FROM scan_history ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


def get_scan(path: str, scan_id: int) -> ScanResult | None:
    with _conn(path) as c:
        row = c.execute("SELECT payload FROM scan_history WHERE id=?", (scan_id,)).fetchone()
    return ScanResult.from_dict(json.loads(row["payload"])) if row else None


def delete_scan(path: str, scan_id: int) -> None:
    with _conn(path) as c:
        c.execute("DELETE FROM scan_history WHERE id=?", (scan_id,))
