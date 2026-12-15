import json
import uuid

from datetime import datetime, timezone
from pathlib import Path


class IncidentEngine:
    """
    Rule-based incident engine.

    Handles:
    - Fire and smoke alerts
    - Crowd threshold alerts
    - Restricted-zone intrusion alerts

    Events are deduplicated using a configurable cooldown.
    """

    def __init__(self, config_path=None):

        root = Path(__file__).resolve().parents[1]

        if config_path is None:
            config_path = root / "config" / "surveillance_rules.json"

        config_path = Path(config_path)

        if not config_path.exists():
            raise FileNotFoundError(
                f"Rules configuration not found: {config_path}"
            )

        self.config = json.loads(
            config_path.read_text(encoding="utf-8-sig")
        )

        self.crowd_threshold = int(
            self.config.get("crowd_threshold", 5)
        )

        self.cooldown_seconds = int(
            self.config.get("cooldown_seconds", 30)
        )

        if self.crowd_threshold < 1:
            raise ValueError("Crowd threshold must be at least 1.")

        if self.cooldown_seconds < 0:
            raise ValueError("Cooldown cannot be negative.")

        self.restricted_zones = self.config.get(
            "restricted_zones", []
        )

        self._last_emitted = {}

    @staticmethod
    def _inside_polygon(point, polygon):
        """Check whether a normalized point is inside a polygon."""

        x, y = point
        inside = False

        j = len(polygon) - 1

        for i in range(len(polygon)):
            xi, yi = polygon[i]
            xj, yj = polygon[j]

            intersects = (
                ((yi > y) != (yj > y))
                and (
                    x < (xj - xi) * (y - yi)
                    / ((yj - yi) if (yj - yi) != 0 else 1e-12)
                    + xi
                )
            )

            if intersects:
                inside = not inside

            j = i

        return inside

    def _create_event(
        self,
        event_type,
        severity,
        risk_score,
        message,
        details,
        dedupe_key,
        event_time,
    ):

        last_time = self._last_emitted.get(dedupe_key)

        if last_time is not None:
            elapsed = (event_time - last_time).total_seconds()

            if elapsed < self.cooldown_seconds:
                return None

        self._last_emitted[dedupe_key] = event_time

        return {
            "event_id": str(uuid.uuid4()),
            "event_type": event_type,
            "severity": severity,
            "risk_score": risk_score,
            "message": message,
            "timestamp": event_time.isoformat(),
            "details": details,
        }

    def process(self, detections, frame_shape, event_time=None):
        """
        Analyze detections and return newly generated incidents.

        frame_shape should be an image shape: (height, width, channels).
        Bounding boxes use [x1, y1, x2, y2].
        Restricted zone polygons use normalized [x, y] coordinates.
        """

        if frame_shape is None or len(frame_shape) < 2:
            raise ValueError("Invalid frame dimensions.")

        height, width = frame_shape[:2]

        if height <= 0 or width <= 0:
            raise ValueError("Frame dimensions must be positive.")

        if event_time is None:
            event_time = datetime.now(timezone.utc)

        elif event_time.tzinfo is None:
            event_time = event_time.replace(tzinfo=timezone.utc)

        events = []

        # 1. FIRE AND SMOKE ALERTS
        for class_name, severity, score in [
            ("fire", "CRITICAL", 95),
            ("smoke", "HIGH", 85),
        ]:

            matching = [
                item for item in detections
                if item.get("class_name", "").lower() == class_name
            ]

            if matching:
                event = self._create_event(
                    event_type=f"{class_name}_detected",
                    severity=severity,
                    risk_score=score,
                    message=f"{class_name.title()} detection reported.",
                    details={
                        "detection_count": len(matching),
                        "maximum_confidence": max(
                            item.get("confidence", 0)
                            for item in matching
                        ),
                    },
                    dedupe_key=class_name,
                    event_time=event_time,
                )

                if event is not None:
                    events.append(event)

        # 2. CROWD MONITORING
        people = [
            item for item in detections
            if item.get("class_name", "").lower() == "person"
        ]

        if len(people) >= self.crowd_threshold:

            score = min(90, 50 + len(people) * 5)

            event = self._create_event(
                event_type="crowd_threshold_exceeded",
                severity="MEDIUM",
                risk_score=score,
                message=(
                    f"Crowd threshold exceeded: "
                    f"{len(people)} people detected."
                ),
                details={
                    "people_count": len(people),
                    "configured_threshold": self.crowd_threshold,
                },
                dedupe_key="crowd",
                event_time=event_time,
            )

            if event is not None:
                events.append(event)

        # 3. RESTRICTED-ZONE MONITORING
        for zone in self.restricted_zones:

            if not zone.get("enabled", False):
                continue

            zone_name = zone.get("name", "Unnamed zone")
            polygon = zone.get("polygon", [])
            applies_to = zone.get("applies_to", ["person"])

            if len(polygon) < 3:
                continue

            entered = []

            for detection in detections:

                class_name = detection.get(
                    "class_name", ""
                ).lower()

                if class_name not in applies_to:
                    continue

                box = detection.get("bounding_box")

                if not box or len(box) != 4:
                    continue

                x1, y1, x2, y2 = box

                center_x = ((x1 + x2) / 2) / width
                center_y = ((y1 + y2) / 2) / height

                if self._inside_polygon(
                    (center_x, center_y),
                    polygon,
                ):
                    entered.append(class_name)

            if entered:

                event = self._create_event(
                    event_type="restricted_zone_intrusion",
                    severity="HIGH",
                    risk_score=80,
                    message=(
                        f"Restricted-zone activity detected "
                        f"in {zone_name}."
                    ),
                    details={
                        "zone_name": zone_name,
                        "object_count": len(entered),
                        "object_classes": entered,
                    },
                    dedupe_key=f"zone:{zone_name}",
                    event_time=event_time,
                )

                if event is not None:
                    events.append(event)

        return events
