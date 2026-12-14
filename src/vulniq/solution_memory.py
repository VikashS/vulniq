"""Small local precedent store. Only human-attested validated fixes are reusable."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class SQLiteSolutionMemory:
    def __init__(self, path: str | Path = "outputs/vulniq_memory.db"):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as con:
            con.execute("""
                CREATE TABLE IF NOT EXISTS validated_solutions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    vulnerability_id TEXT NOT NULL,
                    package TEXT NOT NULL,
                    installed_version TEXT,
                    fixed_version TEXT,
                    source_image TEXT,
                    recommendation TEXT NOT NULL,
                    steps_json TEXT NOT NULL,
                    verification_json TEXT NOT NULL,
                    reviewer TEXT NOT NULL,
                    validation_note TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
            """)
            con.execute(
                "CREATE INDEX IF NOT EXISTS idx_solution_lookup ON validated_solutions(vulnerability_id, package)"
            )

    def _connect(self):
        return sqlite3.connect(self.path)

    def find_solutions(self, finding: dict[str, Any], limit: int = 3) -> list[dict[str, Any]]:
        vuln_id = finding.get("vulnerability_id") or finding.get("cve_id") or ""
        package = finding.get("package") or ""
        if not vuln_id or not package:
            return []
        with self._connect() as con:
            con.row_factory = sqlite3.Row
            rows = con.execute(
                """SELECT vulnerability_id, package, installed_version, fixed_version,
                          source_image, recommendation, steps_json, verification_json,
                          reviewer, validation_note, created_at
                   FROM validated_solutions
                   WHERE vulnerability_id = ? AND package = ?
                   ORDER BY created_at DESC LIMIT ?""",
                (vuln_id, package, limit),
            ).fetchall()
        return [
            {
                "vulnerability_id": r["vulnerability_id"],
                "package": r["package"],
                "installed_version": r["installed_version"],
                "fixed_version": r["fixed_version"],
                "source_image": r["source_image"],
                "recommendation": r["recommendation"],
                "steps": json.loads(r["steps_json"]),
                "verification_tests": json.loads(r["verification_json"]),
                "reviewer": r["reviewer"],
                "validation_note": r["validation_note"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def save_validated_solution(
        self, finding: dict[str, Any], remediation: dict[str, Any], reviewer: str, validation_note: str
    ) -> None:
        with self._connect() as con:
            con.execute(
                """INSERT INTO validated_solutions
                   (vulnerability_id, package, installed_version, fixed_version, source_image,
                    recommendation, steps_json, verification_json, reviewer, validation_note, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    finding.get("vulnerability_id") or finding.get("cve_id") or "",
                    finding.get("package") or "",
                    finding.get("installed_version"),
                    remediation.get("proposed_fixed_version") or finding.get("fixed_version"),
                    finding.get("application"),
                    remediation.get("recommendation", ""),
                    json.dumps(remediation.get("steps", [])),
                    json.dumps(remediation.get("verification_tests", [])),
                    reviewer,
                    validation_note,
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
