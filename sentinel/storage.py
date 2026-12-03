import sqlite3
import json
from pathlib import Path
from datetime import datetime, timezone


DB_PATH = Path(__file__).resolve().parent.parent / "sentinel.db"


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                host TEXT,
                status_code INTEGER,
                created_at TEXT NOT NULL,
                report_json TEXT NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                id TEXT PRIMARY KEY,
                scan_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                evidence TEXT,
                recommendation TEXT,
                verification_status TEXT NOT NULL,
                confidence TEXT NOT NULL,
                source TEXT NOT NULL,
                FOREIGN KEY(scan_id) REFERENCES scans(id)
            )
        """)


def save_scan(report, findings):
    created_at = datetime.now(timezone.utc).isoformat()

    with get_connection() as conn:
        cursor = conn.execute("""
            INSERT INTO scans (
                target, host, status_code, created_at, report_json
            ) VALUES (?, ?, ?, ?, ?)
        """, (
            report.get("target"),
            report.get("host"),
            report.get("status_code"),
            created_at,
            json.dumps(report),
        ))

        scan_id = cursor.lastrowid

        for finding in findings:
            storage_id = f"{scan_id}:{finding['id']}"

            conn.execute("""
                INSERT INTO findings (
                    id, scan_id, title, severity, evidence,
                    recommendation, verification_status,
                    confidence, source
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                storage_id,
                scan_id,
                finding["title"],
                finding["severity"],
                finding["evidence"],
                finding["recommendation"],
                finding["verification_status"],
                finding["confidence"],
                finding["source"],
            ))

        return scan_id


def list_scans(limit=50):
    with get_connection() as conn:
        rows = conn.execute("""
            SELECT id, target, host, status_code, created_at
            FROM scans
            ORDER BY id DESC
            LIMIT ?
        """, (limit,)).fetchall()

        return [dict(row) for row in rows]


def get_scan(scan_id):
    with get_connection() as conn:
        scan = conn.execute("""
            SELECT * FROM scans WHERE id = ?
        """, (scan_id,)).fetchone()

        if scan is None:
            return None

        findings = conn.execute("""
            SELECT * FROM findings WHERE scan_id = ?
        """, (scan_id,)).fetchall()

        result = dict(scan)
        result["report"] = json.loads(result.pop("report_json"))
        result["findings"] = [dict(row) for row in findings]

        return result
def update_finding_status(finding_id, status):
    allowed = {"Unverified", "Reviewed", "Resolved", "False Positive"}

    if status not in allowed:
        return False

    with get_connection() as conn:
        cursor = conn.execute("""
            UPDATE findings
            SET verification_status = ?
            WHERE id = ?
        """, (status, finding_id))

        return cursor.rowcount > 0
