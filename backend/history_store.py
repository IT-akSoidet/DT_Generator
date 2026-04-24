"""SQLite storage for daily metric snapshots (for trends)."""

from __future__ import annotations

import json
import os
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from backend.metrics_calc import diff_counters


@dataclass(frozen=True)
class Snapshot:
    project_uuid: str
    captured_at: datetime
    metrics: Dict[str, Any]


class HistoryStore:
    def __init__(self, db_path: str | None = None) -> None:
        self.db_path = db_path or os.getenv("DTRG_HISTORY_DB", os.path.join("reports", "history.sqlite3"))
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(self.db_path)
        con.execute("PRAGMA journal_mode=WAL;")
        con.execute("PRAGMA foreign_keys=ON;")
        return con

    def _init_db(self) -> None:
        with self._connect() as con:
            con.execute(
                """
                CREATE TABLE IF NOT EXISTS snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    project_uuid TEXT NOT NULL,
                    captured_at TEXT NOT NULL,
                    metrics_json TEXT NOT NULL
                );
                """
            )
            con.execute(
                "CREATE INDEX IF NOT EXISTS idx_snapshots_project_time ON snapshots(project_uuid, captured_at);"
            )

    def insert_snapshot(self, snapshot: Snapshot) -> None:
        captured = snapshot.captured_at.astimezone(timezone.utc).isoformat()
        with self._connect() as con:
            con.execute(
                "INSERT INTO snapshots(project_uuid, captured_at, metrics_json) VALUES (?, ?, ?)",
                (snapshot.project_uuid, captured, json.dumps(snapshot.metrics, ensure_ascii=False)),
            )

    def get_latest_snapshot(self, project_uuid: str) -> Optional[Snapshot]:
        with self._connect() as con:
            row = con.execute(
                "SELECT project_uuid, captured_at, metrics_json FROM snapshots WHERE project_uuid=? "
                "ORDER BY captured_at DESC LIMIT 1",
                (project_uuid,),
            ).fetchone()
        if not row:
            return None
        return Snapshot(
            project_uuid=row[0],
            captured_at=datetime.fromisoformat(row[1]),
            metrics=json.loads(row[2]),
        )

    def get_previous_snapshot(self, project_uuid: str) -> Optional[Snapshot]:
        with self._connect() as con:
            rows = con.execute(
                "SELECT project_uuid, captured_at, metrics_json FROM snapshots WHERE project_uuid=? "
                "ORDER BY captured_at DESC LIMIT 2",
                (project_uuid,),
            ).fetchall()
        if len(rows) < 2:
            return None
        row = rows[1]
        return Snapshot(
            project_uuid=row[0],
            captured_at=datetime.fromisoformat(row[1]),
            metrics=json.loads(row[2]),
        )

    def get_trend_deltas(self, project_uuid: str) -> Dict[str, Any]:
        """Return deltas between latest and previous snapshot (by severity buckets)."""
        latest = self.get_latest_snapshot(project_uuid)
        prev = self.get_previous_snapshot(project_uuid)
        if not latest or not prev:
            return {"has_trend": False}

        def _get_counter(m: Dict[str, Any], key: str) -> Dict[str, int]:
            v = m.get(key) or {}
            return {k: int(v.get(k, 0)) for k in v.keys()} if isinstance(v, dict) else {}

        cur_vuln = _get_counter(latest.metrics, "vulnerability_breakdown")
        prev_vuln = _get_counter(prev.metrics, "vulnerability_breakdown")
        cur_vuln_components = _get_counter(latest.metrics, "vulnerable_component_breakdown")
        prev_vuln_components = _get_counter(prev.metrics, "vulnerable_component_breakdown")
        cur_direct = _get_counter(latest.metrics, "direct_breakdown")
        prev_direct = _get_counter(prev.metrics, "direct_breakdown")
        cur_transitive = _get_counter(latest.metrics, "transitive_breakdown")
        prev_transitive = _get_counter(prev.metrics, "transitive_breakdown")

        return {
            "has_trend": True,
            "captured_at": latest.captured_at.isoformat(),
            "previous_captured_at": prev.captured_at.isoformat(),
            "vulnerabilities_by_severity_delta": diff_counters(cur_vuln, prev_vuln),
            "vulnerable_components_by_severity_delta": diff_counters(
                cur_vuln_components, prev_vuln_components
            ),
            "direct_vulnerable_components_by_severity_delta": diff_counters(cur_direct, prev_direct),
            "transitive_vulnerable_components_by_severity_delta": diff_counters(
                cur_transitive, prev_transitive
            ),
        }

    def get_last_n(self, project_uuid: str, n: int = 7) -> List[Snapshot]:
        with self._connect() as con:
            rows = con.execute(
                "SELECT project_uuid, captured_at, metrics_json FROM snapshots WHERE project_uuid=? "
                "ORDER BY captured_at DESC LIMIT ?",
                (project_uuid, int(n)),
            ).fetchall()
        snapshots: List[Snapshot] = []
        for row in rows:
            snapshots.append(
                Snapshot(
                    project_uuid=row[0],
                    captured_at=datetime.fromisoformat(row[1]),
                    metrics=json.loads(row[2]),
                )
            )
        return snapshots[::-1]

