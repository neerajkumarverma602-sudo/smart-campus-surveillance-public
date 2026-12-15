import json
import inspect
import math
import os
import sys

from pathlib import Path

from flask import (
    Flask,
    Response,
    jsonify,
    render_template,
    request,
    send_from_directory,
)

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from database.incident_database import IncidentDatabase
from detection.event_correlation_engine import EventCorrelationEngine
from hardware.sensor_manager import SensorManager
from hardware.sensor_service import SensorAcquisitionService


ALLOWED_ZONE_CLASSES = {
    "person",
    "car",
    "bus",
    "truck",
    "bicycle",
    "motorcycle",
}


def create_app(database=None, camera_manager=None, rules_path=None, sensor_manager=None, correlation_engine=None):

    app = Flask(
        __name__,
        template_folder="templates",
    )

    db = database or IncidentDatabase()
    correlation_engine = correlation_engine or EventCorrelationEngine(db)

    if rules_path is None:
        rules_path = ROOT / "config" / "surveillance_rules.json"

    rules_path = Path(rules_path)

    app.config["INCIDENT_DATABASE"] = db
    app.config["CAMERA_MANAGER"] = camera_manager
    app.config["EVENT_CORRELATION_ENGINE"] = correlation_engine

    active_pipeline = getattr(camera_manager, "pipeline", None)
    if active_pipeline is not None:
        active_pipeline.correlation_engine = correlation_engine
    app.config["RULES_PATH"] = rules_path

    # Shared environmental sensor database.
    sensor_db_path = getattr(
        db,
        "db_path",
        ROOT / "database" / "campus_surveillance.db",
    )

    sensor_store = sensor_manager

    if sensor_store is None:
        parameters = inspect.signature(SensorManager).parameters

        if "database_path" in parameters:
            sensor_store = SensorManager(database_path=sensor_db_path)
        elif "db_path" in parameters:
            sensor_store = SensorManager(db_path=sensor_db_path)
        elif parameters:
            sensor_store = SensorManager(sensor_db_path)
        else:
            sensor_store = SensorManager()

    app.config["SENSOR_MANAGER"] = sensor_store

    app.config["SENSOR_SERVICE"] = SensorAcquisitionService(
        manager=sensor_store,
        config_path=ROOT / "hardware" / "sensor_config.json",
        incident_database=db,
        incident_rules_path=ROOT / "config" / "sensor_rules.json",
        correlation_engine=correlation_engine,
    )



    def read_rules():
        if not rules_path.exists():
            return {
                "crowd_threshold": 5,
                "cooldown_seconds": 30,
                "restricted_zones": [],
            }

        return json.loads(
            rules_path.read_text(encoding="utf-8-sig")
        )

    def get_camera():
        return app.config.get("CAMERA_MANAGER")

    @app.route("/")
    def dashboard():
        return render_template("index.html")

    @app.route("/api/health")
    def health():
        return jsonify({
            "status": "online",
            "application": "Smart Campus Surveillance",
            "database": "connected",
        })

    @app.route("/api/summary")
    def summary():
        return jsonify(db.get_summary())

    @app.route("/api/incidents")
    def incidents():

        try:
            limit = int(request.args.get("limit", 100))
            status = request.args.get("status")

            result = db.get_recent(
                limit=limit,
                status=status,
            )

            return jsonify({
                "count": len(result),
                "incidents": result,
            })

        except ValueError as error:
            return jsonify({"error": str(error)}), 400

    @app.route("/api/incidents/<event_id>/status", methods=["POST"])
    def update_incident_status(event_id):

        data = request.get_json(silent=True) or {}
        status = str(data.get("status", "")).upper()

        if status not in db.VALID_STATUSES:
            return jsonify({"error": "Invalid incident status."}), 400

        if not db.update_status(event_id, status):
            return jsonify({"error": "Incident not found."}), 404

        return jsonify({
            "success": True,
            "event_id": event_id,
            "status": status,
        })

    @app.route("/api/incidents/<event_id>/evidence")
    def incident_evidence(event_id):

        matching = [
            item for item in db.get_recent(limit=500)
            if item["event_id"] == event_id
        ]

        if not matching:
            return jsonify({"error": "Incident not found."}), 404

        relative_path = matching[0].get(
            "details", {}
        ).get("evidence_path")

        if not relative_path:
            return jsonify({"error": "Evidence unavailable."}), 404

        return send_from_directory(
            str(ROOT / "evidence"),
            relative_path,
            conditional=True,
        )

    # Crowd analytics history
    @app.route("/api/analytics/crowd")
    def crowd_analytics():

        try:
            hours = int(request.args.get("hours", 24))
            records = db.get_crowd_history(
                hours=hours,
                limit=500,
            )

            return jsonify({
                "count": len(records),
                "hours": hours,
                "observations": records,
            })

        except ValueError as error:
            return jsonify({"error": str(error)}), 400

    # Latest in-memory detection metrics
    @app.route("/api/analytics/live")
    def live_analytics():

        camera = get_camera()

        if camera is None:
            return jsonify({
                "running": False,
                "metrics": None,
            })

        return jsonify({
            "running": camera.running,
            "metrics": camera.pipeline.latest_metrics,
            "frames_processed": camera.frames_processed,
            "total_detections": camera.total_detections,
        })

    # Read current crowd and zone configuration
    @app.route("/api/zones", methods=["GET"])
    def get_zones():
        return jsonify(read_rules())

    # Save crowd threshold and restricted-area configuration
    @app.route("/api/zones", methods=["POST"])
    def save_zones():

        data = request.get_json(silent=True)

        if not isinstance(data, dict):
            return jsonify({"error": "JSON object required."}), 400

        try:
            threshold = int(data.get("crowd_threshold", 5))

            if not 1 <= threshold <= 500:
                raise ValueError(
                    "Crowd threshold must be between 1 and 500."
                )

            zones = data.get("restricted_zones", [])

            if not isinstance(zones, list) or len(zones) > 20:
                raise ValueError(
                    "Provide a list of no more than 20 zones."
                )

            validated_zones = []
            used_names = set()

            for zone in zones:

                if not isinstance(zone, dict):
                    raise ValueError("Each zone must be a JSON object.")

                name = str(zone.get("name", "")).strip()

                if not name or len(name) > 60:
                    raise ValueError(
                        "Each zone requires a name of 1–60 characters."
                    )

                if name.casefold() in used_names:
                    raise ValueError("Zone names must be unique.")

                used_names.add(name.casefold())

                enabled = zone.get("enabled", True)

                if not isinstance(enabled, bool):
                    raise ValueError("Zone enabled must be true or false.")

                polygon = zone.get("polygon", [])

                if not isinstance(polygon, list) or not 3 <= len(polygon) <= 30:
                    raise ValueError(
                        f"{name}: polygon must contain 3–30 points."
                    )

                clean_polygon = []

                for point in polygon:

                    if not isinstance(point, (list, tuple)) or len(point) != 2:
                        raise ValueError(
                            f"{name}: each polygon point must be [x, y]."
                        )

                    x = float(point[0])
                    y = float(point[1])

                    if not math.isfinite(x) or not math.isfinite(y):
                        raise ValueError("Zone coordinates must be finite.")

                    if not 0 <= x <= 1 or not 0 <= y <= 1:
                        raise ValueError(
                            f"{name}: coordinates must be normalized from 0 to 1."
                        )

                    clean_polygon.append([x, y])

                applies_to = zone.get("applies_to", ["person"])

                if (
                    not isinstance(applies_to, list)
                    or not applies_to
                    or any(item not in ALLOWED_ZONE_CLASSES for item in applies_to)
                ):
                    raise ValueError(
                        f"{name}: unsupported applies_to class."
                    )

                validated_zones.append({
                    "name": name,
                    "enabled": enabled,
                    "polygon": clean_polygon,
                    "applies_to": sorted(set(applies_to)),
                })

            previous = read_rules()

            config = {
                "crowd_threshold": threshold,
                "cooldown_seconds": int(
                    previous.get("cooldown_seconds", 30)
                ),
                "restricted_zones": validated_zones,
            }

            rules_path.parent.mkdir(
                parents=True,
                exist_ok=True,
            )

            temporary_path = rules_path.with_suffix(".tmp")

            temporary_path.write_text(
                json.dumps(config, indent=2),
                encoding="utf-8",
            )

            temporary_path.replace(rules_path)

            camera = get_camera()

            if camera is not None:
                camera.pipeline.incident_engine.crowd_threshold = threshold
                camera.pipeline.incident_engine.restricted_zones = validated_zones

            return jsonify({
                "success": True,
                "message": "Surveillance rules saved.",
                "config": config,
            })

        except (ValueError, TypeError) as error:
            return jsonify({"error": str(error)}), 400

    @app.route("/api/camera/status")
    def camera_status():

        camera = get_camera()

        if camera is None:
            return jsonify({
                "available": False,
                "running": False,
            })

        return jsonify({
            "available": True,
            **camera.status(),
        })

    @app.route("/api/camera/start", methods=["POST"])
    def camera_start():

        camera = get_camera()

        if camera is None:
            return jsonify({
                "error": "Camera manager not initialized."
            }), 503

        data = request.get_json(silent=True) or {}

        try:
            index = int(data.get("camera_index", 0))
            camera.start(camera_index=index)

            return jsonify({
                "success": True,
                "message": "Camera started.",
                "camera": camera.status(),
            })

        except (ValueError, RuntimeError) as error:
            return jsonify({
                "success": False,
                "error": str(error),
            }), 400

    @app.route("/api/camera/stop", methods=["POST"])
    def camera_stop():

        camera = get_camera()

        if camera is None:
            return jsonify({
                "error": "Camera manager not initialized."
            }), 503

        camera.stop()

        return jsonify({
            "success": True,
            "message": "Camera stopped.",
        })

    @app.route("/video_feed")
    def video_feed():

        camera = get_camera()

        if camera is None or not camera.running:
            return jsonify({
                "error": "Camera is not running."
            }), 503

        return Response(
            camera.generate_frames(),
            mimetype="multipart/x-mixed-replace; boundary=frame",
            headers={"Cache-Control": "no-store"},
        )


    # ENVIRONMENTAL SENSOR API

    @app.route("/api/sensors/latest", methods=["GET"])
    def get_latest_sensor_reading():
        manager = app.config["SENSOR_MANAGER"]
        return jsonify({
            "success": True,
            "reading": manager.get_latest(),
        })

    @app.route("/api/sensors/history", methods=["GET"])
    def get_sensor_history():
        manager = app.config["SENSOR_MANAGER"]

        try:
            hours = int(request.args.get("hours", 24))
            limit = int(request.args.get("limit", 500))

            return jsonify({
                "success": True,
                "readings": manager.get_history(
                    hours=hours,
                    limit=limit,
                ),
            })

        except (ValueError, TypeError) as error:
            return jsonify({
                "success": False,
                "error": str(error),
            }), 400

    @app.route("/api/sensors/analytics", methods=["GET"])
    def get_sensor_analytics():
        manager = app.config["SENSOR_MANAGER"]

        try:
            hours = int(request.args.get("hours", 24))
            buckets = int(request.args.get("buckets", 300))

            return jsonify({
                "success": True,
                **manager.get_aggregated_history(
                    hours=hours,
                    buckets=buckets,
                ),
            })

        except (ValueError, TypeError) as error:
            return jsonify({
                "success": False,
                "error": str(error),
            }), 400

    @app.route("/api/sensors/readings", methods=["POST"])
    def save_sensor_reading():
        manager = app.config["SENSOR_MANAGER"]
        reading = request.get_json(silent=True)

        if not isinstance(reading, dict):
            return jsonify({
                "success": False,
                "error": "A JSON sensor-reading object is required.",
            }), 400

        try:
            reading_id = manager.record_reading(reading)

            return jsonify({
                "success": True,
                "reading_id": reading_id,
            }), 201

        except (ValueError, TypeError) as error:
            return jsonify({
                "success": False,
                "error": str(error),
            }), 400

    @app.route("/api/sensors/config", methods=["GET"])
    def get_sensor_configuration():
        config_path = ROOT / "hardware" / "sensor_config.json"

        try:
            config = json.loads(
                config_path.read_text(encoding="utf-8-sig")
            )
        except FileNotFoundError:
            config = {"backend": "MOCK"}

        return jsonify({
            "success": True,
            "config": config,
        })


    # SENSOR ACQUISITION SERVICE CONTROLS

    @app.route("/api/sensors/service/status", methods=["GET"])
    def sensor_service_status():
        service = app.config["SENSOR_SERVICE"]
        return jsonify({
            "success": True,
            "service": service.status(),
        })

    @app.route("/api/sensors/service/start", methods=["POST"])
    def sensor_service_start():
        service = app.config["SENSOR_SERVICE"]
        try:
            result = service.start()
            return jsonify(result), 200 if result["success"] else 409
        except Exception as error:
            return jsonify({
                "success": False,
                "running": False,
                "message": str(error),
            }), 400

    @app.route("/api/sensors/service/stop", methods=["POST"])
    def sensor_service_stop():
        service = app.config["SENSOR_SERVICE"]
        try:
            result = service.stop()
            return jsonify(result), 200 if result["success"] else 409
        except Exception as error:
            return jsonify({
                "success": False,
                "message": str(error),
            }), 400

    return app


if __name__ == "__main__":

    from camera.surveillance_pipeline import SurveillancePipeline
    from camera.live_camera import LiveCameraManager

    database = IncidentDatabase()

    pipeline = SurveillancePipeline(
        source_camera="CAM-01",
        object_confidence=0.35,
        fire_smoke_confidence=0.55,
        device="cpu",
        database=database,
    )

    camera_manager = LiveCameraManager(
        pipeline=pipeline,
        camera_index=0,
        width=640,
        height=480,
    )

    app = create_app(
        database=database,
        camera_manager=camera_manager,
    )

    print("\nSMART CAMPUS SURVEILLANCE")
    print("Dashboard: http://127.0.0.1:5004")
    print("Analytics: Crowd + detection history")
    print("Restricted zones: Configurable")
    print("Browser alerts: Enabled by user permission")
    print("Database: SQLite")

    try:
        app.run(
            host=os.environ.get("SMART_CAMPUS_HOST", "127.0.0.1"),
            port=5004,
            debug=False,
            threaded=True,
        )
    finally:
        camera_manager.stop()
