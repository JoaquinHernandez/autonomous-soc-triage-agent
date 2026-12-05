import json
import os
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, List
from app.config import settings


def init_db() -> None:
    os.makedirs(os.path.dirname(settings.sqlite_db_path) or ".", exist_ok=True)
    with sqlite3.connect(settings.sqlite_db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS triage_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                alert_id TEXT,
                rule_id TEXT,
                agent_name TEXT,
                verdict TEXT NOT NULL,
                severity TEXT,
                confidence INTEGER,
                summary TEXT,
                iocs_json TEXT,
                escalation_json TEXT
            )
            """
        )


def save_triage_record(
    alert: Dict[str, Any],
    triage: Dict[str, Any],
    iocs: Dict[str, Any],
    escalation: Dict[str, Any],
) -> None:
    with sqlite3.connect(settings.sqlite_db_path) as conn:
        conn.execute(
            """
            INSERT INTO triage_logs (
                timestamp, alert_id, rule_id, agent_name, verdict,
                severity, confidence, summary, iocs_json, escalation_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                datetime.now(timezone.utc).isoformat(),
                str(alert.get("id", "")),
                str(alert.get("rule", {}).get("id", "")),
                str(alert.get("agent", {}).get("name", "")),
                triage.get("verdict", "NEEDS_INVESTIGATION"),
                triage.get("severity", "MEDIUM"),
                int(triage.get("confidence", 0)),
                triage.get("summary", ""),
                json.dumps(iocs),
                json.dumps(escalation),
            ),
        )


def list_recent_records(limit: int = 25) -> List[Dict[str, Any]]:
    with sqlite3.connect(settings.sqlite_db_path) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM triage_logs ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(row) for row in rows]
