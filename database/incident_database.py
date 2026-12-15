import json
import sqlite3

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path


class IncidentDatabase:

    VALID_STATUSES = {"OPEN", "ACKNOWLEDGED", "RESOLVED"}

    def __init__(self, db_path=None):
        root = Path(__file__).resolve().parents[1]

        if db_path is None:
            db_path = root / "database" / "campus_surveillance.db"

        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

        self.initialize()

    @contextmanager
    def _connection(self):
        connection = sqlite3.connect(
            str(self.db_path),
            timeout=10,
        )
        connection.row_factory = sqlite3.Row

        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def initialize(self):
        with self._connection() as connection:

            connection.execute("""
                CREATE TABLE IF NOT EXISTS incidents (
                    event_id TEXT PRIMARY KEY,
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    risk_score INTEGER NOT NULL DEFAULT 0,
                    message TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    details_json TEXT NOT NULL DEFAULT '{}',
                    source_camera TEXT NOT NULL DEFAULT 'CAM-01',
                    status TEXT NOT NULL DEFAULT 'OPEN'
                        CHECK (
                            status IN (
                                'OPEN',
                                'ACKNOWLEDGED',
                                'RESOLVED'
                            )
                        ),
                    acknowledged_at TEXT,
                    resolved_at TEXT,
                    created_at TEXT NOT NULL
                )
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS idx_incident_timestamp
                ON incidents(timestamp)
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS idx_incident_status
                ON incidents(status)
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS idx_incident_severity
                ON incidents(severity)
            """)

            # New table. Existing incidents are preserved.
            connection.execute("""
                CREATE TABLE IF NOT EXISTS crowd_observations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    observed_at TEXT NOT NULL,
                    source_camera TEXT NOT NULL,
                    people_count INTEGER NOT NULL DEFAULT 0,
                    vehicle_count INTEGER NOT NULL DEFAULT 0,
                    fire_count INTEGER NOT NULL DEFAULT 0,
                    smoke_count INTEGER NOT NULL DEFAULT 0
                )
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS idx_crowd_observed_at
                ON crowd_observations(observed_at)
            """)

    def save_event(self, event, source_camera="CAM-01"):
        required = [
            "event_id", "event_type", "severity",
            "message", "timestamp"
        ]

        for field in required:
            if field not in event:
                raise ValueError(f"Missing incident field: {field}")

        risk_score = int(event.get("risk_score", 0))

        if not 0 <= risk_score <= 100:
            raise ValueError("Risk score must be between 0 and 100.")

        details = event.get("details", {})

        if not isinstance(details, dict):
            raise ValueError("Incident details must be a dictionary.")

        with self._connection() as connection:
            cursor = connection.execute("""
                INSERT OR IGNORE INTO incidents (
                    event_id, event_type, severity, risk_score,
                    message, timestamp, details_json,
                    source_camera, status, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?)
            """, (
                str(event["event_id"]),
                str(event["event_type"]),
                str(event["severity"]).upper(),
                risk_score,
                str(event["message"]),
                str(event["timestamp"]),
                json.dumps(details),
                str(source_camera),
                datetime.now(timezone.utc).isoformat(),
            ))

            return cursor.rowcount == 1

    def save_events(self, events, source_camera="CAM-01"):
        return sum(
            self.save_event(event, source_camera)
            for event in events
        )

    def get_recent(self, limit=50, status=None):
        limit = int(limit)

        if not 1 <= limit <= 500:
            raise ValueError("Limit must be between 1 and 500.")

        if status is not None:
            status = status.upper()

            if status not in self.VALID_STATUSES:
                raise ValueError("Invalid incident status.")

        with self._connection() as connection:
            if status:
                rows = connection.execute("""
                    SELECT * FROM incidents
                    WHERE status = ?
                    ORDER BY timestamp DESC
                    LIMIT ?
                """, (status, limit)).fetchall()
            else:
                rows = connection.execute("""
                    SELECT * FROM incidents
                    ORDER BY timestamp DESC
                    LIMIT ?
                """, (limit,)).fetchall()

        results = []

        for row in rows:
            item = dict(row)
            item["details"] = json.loads(item.pop("details_json"))
            results.append(item)

        return results

    def update_status(self, event_id, status):
        status = str(status).upper()

        if status not in self.VALID_STATUSES:
            raise ValueError("Invalid incident status.")

        now = datetime.now(timezone.utc).isoformat()

        with self._connection() as connection:
            cursor = connection.execute("""
                UPDATE incidents
                SET
                    status = ?,
                    acknowledged_at = CASE
                        WHEN ? = 'ACKNOWLEDGED'
                        THEN COALESCE(acknowledged_at, ?)
                        ELSE acknowledged_at
                    END,
                    resolved_at = CASE
                        WHEN ? = 'RESOLVED'
                        THEN COALESCE(resolved_at, ?)
                        ELSE resolved_at
                    END
                WHERE event_id = ?
            """, (
                status, status, now,
                status, now, str(event_id),
            ))

            return cursor.rowcount == 1

    def get_summary(self):
        with self._connection() as connection:
            total = connection.execute(
                "SELECT COUNT(*) FROM incidents"
            ).fetchone()[0]

            statuses = connection.execute("""
                SELECT status, COUNT(*) AS total
                FROM incidents GROUP BY status
            """).fetchall()

            severities = connection.execute("""
                SELECT severity, COUNT(*) AS total
                FROM incidents GROUP BY severity
            """).fetchall()

        return {
            "total": total,
            "by_status": {
                row["status"]: row["total"] for row in statuses
            },
            "by_severity": {
                row["severity"]: row["total"] for row in severities
            },
        }

    def record_crowd_observation(
        self,
        source_camera="CAM-01",
        people_count=0,
        vehicle_count=0,
        fire_count=0,
        smoke_count=0,
        observed_at=None,
    ):
        values = [
            people_count,
            vehicle_count,
            fire_count,
            smoke_count,
        ]

        values = [int(value) for value in values]

        if any(value < 0 for value in values):
            raise ValueError("Detection counts cannot be negative.")

        if observed_at is None:
            observed_at = datetime.now(timezone.utc).isoformat()

        with self._connection() as connection:
            cursor = connection.execute("""
                INSERT INTO crowd_observations (
                    observed_at,
                    source_camera,
                    people_count,
                    vehicle_count,
                    fire_count,
                    smoke_count
                )
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                observed_at,
                source_camera,
                *values,
            ))

            return cursor.lastrowid

    def get_crowd_history(self, hours=24, limit=500):
        hours = int(hours)
        limit = int(limit)

        if not 1 <= hours <= 168:
            raise ValueError("Hours must be between 1 and 168.")

        if not 1 <= limit <= 1000:
            raise ValueError("Limit must be between 1 and 1000.")

        cutoff = (
            datetime.now(timezone.utc) - timedelta(hours=hours)
        ).isoformat()

        with self._connection() as connection:
            rows = connection.execute("""
                SELECT *
                FROM crowd_observations
                WHERE observed_at >= ?
                ORDER BY observed_at DESC
                LIMIT ?
            """, (cutoff, limit)).fetchall()

        # Return chronological order for charts.
        return [dict(row) for row in reversed(rows)]
