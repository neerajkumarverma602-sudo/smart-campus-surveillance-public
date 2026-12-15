import json
import sqlite3
import threading
import uuid

from datetime import datetime, timezone
from pathlib import Path


class EventCorrelationEngine:
    """
    Correlates visual fire/smoke detections with elevated MQ-2 readings.

    Call process() only after the original events have been saved
    to the shared IncidentDatabase.
    """

    VISUAL_EVENTS = {
        "fire_detected",
        "smoke_detected",
    }

    SENSOR_EVENT = "sensor_mq2_threshold"

    def __init__(self, database, window_seconds=30):
        self.database = database

        db_path = getattr(database, "db_path", None)
        if db_path is None:
            raise ValueError(
                "IncidentDatabase must expose its db_path."
            )

        self.db_path = Path(db_path)
        self.window_seconds = float(window_seconds)

        if not 1 <= self.window_seconds <= 300:
            raise ValueError(
                "Correlation window must be between 1 and 300 seconds."
            )

        self._lock = threading.Lock()

    @staticmethod
    def _parse_timestamp(value):
        if not value:
            return None

        try:
            timestamp = str(value).replace("Z", "+00:00")
            result = datetime.fromisoformat(timestamp)

            if result.tzinfo is None:
                result = result.replace(tzinfo=timezone.utc)

            return result.astimezone(timezone.utc)

        except (TypeError, ValueError):
            return None

    @staticmethod
    def _normalise_event(event):
        details = event.get("details")

        if not isinstance(details, dict):
            try:
                details = json.loads(
                    event.get("details_json") or "{}"
                )
            except (TypeError, ValueError):
                details = {}

        return {
            "event_id": str(event.get("event_id", "")),
            "event_type": str(event.get("event_type", "")),
            "severity": str(event.get("severity", "MEDIUM")).upper(),
            "risk_score": int(event.get("risk_score", 0)),
            "message": str(event.get("message", "")),
            "timestamp": str(event.get("timestamp", "")),
            "source_camera": str(event.get("source_camera", "")),
            "details": details if isinstance(details, dict) else {},
        }

    def _load_candidates(self):
        query = """
            SELECT
                event_id,
                event_type,
                severity,
                risk_score,
                message,
                timestamp,
                details_json,
                source_camera
            FROM incidents
            WHERE event_type IN (?, ?, ?)
            ORDER BY timestamp DESC
            LIMIT 1000
        """

        connection = sqlite3.connect(
            str(self.db_path),
            timeout=10,
        )

        try:
            connection.row_factory = sqlite3.Row

            rows = connection.execute(
                query,
                (
                    "fire_detected",
                    "smoke_detected",
                    self.SENSOR_EVENT,
                ),
            ).fetchall()

        finally:
            connection.close()

        results = []

        for row in rows:
            record = dict(row)

            try:
                record["details"] = json.loads(
                    record.pop("details_json") or "{}"
                )
            except (TypeError, ValueError):
                record["details"] = {}

            results.append(record)

        return results

    @staticmethod
    def _source_summary(event):
        return {
            "event_id": event["event_id"],
            "event_type": event["event_type"],
            "severity": event["severity"],
            "risk_score": event["risk_score"],
            "timestamp": event["timestamp"],
            "source": event["source_camera"],
            "details": event["details"],
        }

    def _build_correlated_event(self, camera_event, sensor_event):
        camera_time = self._parse_timestamp(
            camera_event["timestamp"]
        )
        sensor_time = self._parse_timestamp(
            sensor_event["timestamp"]
        )

        if camera_time is None or sensor_time is None:
            return None

        difference = abs(
            (camera_time - sensor_time).total_seconds()
        )

        if difference > self.window_seconds:
            return None

        visual_type = camera_event["event_type"]

        if visual_type == "fire_detected":
            severity = "CRITICAL"
            event_type = "correlated_fire_mq2"
            message = (
                "Visual fire detection coincided with an elevated "
                "MQ-2 sensor reading. Corroborated warning requires "
                "verification."
            )
        else:
            severity = "HIGH"
            event_type = "correlated_smoke_mq2"
            message = (
                "Visual smoke detection coincided with an elevated "
                "MQ-2 sensor reading. Corroborated warning requires "
                "verification."
            )

        risk_score = min(
            100,
            max(
                int(camera_event["risk_score"]),
                int(sensor_event["risk_score"]),
            ) + 5,
        )

        camera_id = camera_event["event_id"]
        sensor_id = sensor_event["event_id"]

        # Deterministic ID prevents duplicate records for the same pair.
        event_id = str(uuid.uuid5(
            uuid.NAMESPACE_URL,
            f"smart-campus-correlation:{event_type}:{camera_id}:{sensor_id}",
        ))

        details = {
            "detection_source": "event_correlation",
            "correlation_rule": event_type,
            "correlation_window_seconds": self.window_seconds,
            "time_difference_seconds": round(difference, 3),
            "source_event_ids": [camera_id, sensor_id],
            "camera_event": self._source_summary(camera_event),
            "sensor_event": self._source_summary(sensor_event),
            "interpretation": (
                "Two independent detection sources produced events "
                "within the configured time window. MQ-2 readings "
                "are raw prototype measurements and do not alone "
                "establish the presence of fire."
            ),
        }

        evidence_path = camera_event["details"].get("evidence_path")
        if evidence_path:
            details["evidence_path"] = evidence_path

        return {
            "event_id": event_id,
            "event_type": event_type,
            "severity": severity,
            "risk_score": risk_score,
            "message": message,
            "timestamp": max(
                camera_time, sensor_time
            ).isoformat(),
            "details": details,
        }

    def process(self, events):
        """
        Match newly saved source events against recent database events.

        Returns only newly inserted correlated incidents.
        """

        if not events:
            return []

        saved_events = []

        with self._lock:
            candidates = self._load_candidates()

            records_by_id = {
                item["event_id"]: self._normalise_event(item)
                for item in candidates
            }

            for raw_event in events:
                event_id = str(raw_event.get("event_id", ""))

                current = records_by_id.get(
                    event_id,
                    self._normalise_event(raw_event),
                )

                event_type = current["event_type"]

                if event_type in self.VISUAL_EVENTS:
                    visual_event = current
                    counterpart_type = self.SENSOR_EVENT

                elif event_type == self.SENSOR_EVENT:
                    visual_event = None
                    counterpart_type = None

                else:
                    continue

                if counterpart_type is None:
                    possible_matches = [
                        item for item in candidates
                        if item["event_type"] in self.VISUAL_EVENTS
                    ]
                else:
                    possible_matches = [
                        item for item in candidates
                        if item["event_type"] == counterpart_type
                    ]

                for raw_match in possible_matches:
                    match = self._normalise_event(raw_match)

                    if match["event_id"] == event_id:
                        continue

                    if visual_event is None:
                        camera_event = match
                        sensor_event = current
                    else:
                        camera_event = visual_event
                        sensor_event = match

                    correlated = self._build_correlated_event(
                        camera_event,
                        sensor_event,
                    )

                    if correlated is None:
                        continue

                    inserted = self.database.save_event(
                        correlated,
                        source_camera=(
                            camera_event["source_camera"] or "CAM-01"
                        ),
                    )

                    if inserted:
                        saved_events.append(correlated)

        return saved_events
