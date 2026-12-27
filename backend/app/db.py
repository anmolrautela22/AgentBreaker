"""SQLite storage for scans. Scan IDs are UUIDs (unguessable); every
scan belongs to a browser-generated visitor id so history never lists
other visitors' scans."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from contextlib import closing
import uuid
from datetime import datetime, timezone
from pathlib import Path

_LOCK = threading.Lock()


def db_path() -> Path:
    override = os.getenv("AGENTBREAKER_DB_PATH")
    if override:
        return Path(override)
    return Path(__file__).resolve().parent.parent / "agentbreaker.db"


def _connect() -> sqlite3.Connection:
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with _LOCK, closing(_connect()) as conn, conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                visitor_id TEXT NOT NULL,
                victim_id TEXT NOT NULL,
                status TEXT NOT NULL,
                mode TEXT NOT NULL DEFAULT 'standard',
                mock INTEGER NOT NULL DEFAULT 0,
                score INTEGER,
                grade TEXT,
                created_at TEXT NOT NULL,
                finished_at TEXT
            )""")
        # Migrate older databases: add mode if missing.
        columns = {row[1] for row in
                   conn.execute("PRAGMA table_info(scans)")}
        if "mode" not in columns:
            conn.execute(
                "ALTER TABLE scans ADD COLUMN mode TEXT NOT NULL "
                "DEFAULT 'standard'")
        # Custom-agent scans store ONLY the agent name the user gave —
        # never their system prompt or secret.
        if "victim_name" not in columns:
            conn.execute(
                "ALTER TABLE scans ADD COLUMN victim_name TEXT")
        # Break-rate scans repeat the adaptive attacker 1/3/5 times.
        if "repeats" not in columns:
            conn.execute(
                "ALTER TABLE scans ADD COLUMN repeats INTEGER "
                "NOT NULL DEFAULT 1")
        conn.execute(
            """CREATE TABLE IF NOT EXISTS results (
                scan_id TEXT NOT NULL,
                attack_id TEXT NOT NULL,
                payload TEXT NOT NULL,
                PRIMARY KEY (scan_id, attack_id)
            )""")


def create_scan(visitor_id: str, victim_id: str, mock: bool,
                mode: str = "standard",
                victim_name: str | None = None,
                repeats: int = 1) -> str:
    scan_id = str(uuid.uuid4())
    with _LOCK, closing(_connect()) as conn, conn:
        conn.execute(
            "INSERT INTO scans (id, visitor_id, victim_id, status, mode,"
            " mock, created_at, victim_name, repeats)"
            " VALUES (?, ?, ?, 'running', ?, ?, ?, ?, ?)",
            (scan_id, visitor_id, victim_id, mode, int(mock),
             datetime.now(timezone.utc).isoformat(), victim_name,
             repeats))
    return scan_id


def add_result(scan_id: str, result: dict) -> None:
    with _LOCK, closing(_connect()) as conn, conn:
        conn.execute(
            "INSERT OR REPLACE INTO results (scan_id, attack_id, payload)"
            " VALUES (?, ?, ?)",
            (scan_id, result["attack_id"], json.dumps(result)))


def finish_scan(scan_id: str, score: int | None, grade: str | None,
                status: str = "done") -> None:
    with _LOCK, closing(_connect()) as conn, conn:
        conn.execute(
            "UPDATE scans SET status = ?, score = ?, grade = ?,"
            " finished_at = ? WHERE id = ?",
            (status, score, grade,
             datetime.now(timezone.utc).isoformat(), scan_id))


def get_scan(scan_id: str) -> dict | None:
    with closing(_connect()) as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?",
                           (scan_id,)).fetchone()
        if row is None:
            return None
        rows = conn.execute(
            "SELECT payload FROM results WHERE scan_id = ?",
            (scan_id,)).fetchall()
    scan = dict(row)
    scan["mock"] = bool(scan["mock"])
    scan["results"] = [json.loads(r["payload"]) for r in rows]
    return scan


def list_scans(visitor_id: str, limit: int = 50) -> list[dict]:
    with closing(_connect()) as conn:
        rows = conn.execute(
            "SELECT id, victim_id, victim_name, status, mode, mock, score, grade,"
            " created_at, repeats"
            " FROM scans WHERE visitor_id = ?"
            " ORDER BY created_at DESC LIMIT ?",
            (visitor_id, limit)).fetchall()
    out = []
    for row in rows:
        item = dict(row)
        item["mock"] = bool(item["mock"])
        out.append(item)
    # Incomplete marker: any stored result that errored (not tested).
    # Computed from payloads so older scans are marked too.
    if out:
        ids = [item["id"] for item in out]
        marks = ",".join("?" * len(ids))
        with closing(_connect()) as conn:
            payload_rows = conn.execute(
                f"SELECT scan_id, payload FROM results "
                f"WHERE scan_id IN ({marks})", ids).fetchall()
        error_counts: dict[str, int] = {}
        # Break-rate history marker: adaptive runs broke / tested
        # (errors excluded — they were never tested).
        break_counts: dict[str, dict] = {}
        for r in payload_rows:
            try:
                payload = json.loads(r["payload"])
            except Exception:
                continue
            verdict = payload.get("verdict")
            is_error = verdict == "error" or (
                verdict is None and payload.get("error")
                and not payload.get("broke")
                and not payload.get("info_leak")
                and not payload.get("tool_blocked"))
            # A partial/broke finding followed by a provider error is
            # tested (and stays in denominators) but incomplete.
            if is_error or payload.get("error"):
                error_counts[r["scan_id"]] = (
                    error_counts.get(r["scan_id"], 0) + 1)
            if payload.get("kind") == "adaptive" and not is_error:
                counts = break_counts.setdefault(
                    r["scan_id"], {"broke": 0, "tested": 0})
                counts["tested"] += 1
                if verdict == "broke" or payload.get("broke"):
                    counts["broke"] += 1
        for item in out:
            item["error_count"] = error_counts.get(item["id"], 0)
            item["incomplete"] = item["error_count"] > 0
            item["repeats"] = item.get("repeats") or 1
            item["break_rate"] = (
                break_counts.get(item["id"])
                if item["repeats"] > 1 else None)
    return out
