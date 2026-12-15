# Smart Campus Surveillance and Incident Detection

**Project Group: GAP-3**

This is the main surveillance project I worked on for the smart-campus idea. I combined a camera feed with environmental sensors so that incidents could be viewed from one dashboard instead of checking each input separately.

The main application runs on a Raspberry Pi 4. An Arduino Nano reads the analogue sensors and sends the readings to the Pi. The software side contains the Flask dashboard, camera processing, fire/smoke detection, incident storage and the logic used to compare related events.

The Raspberry Pi 4 is the platform used for the main build. The Pi deployment notes are in [docs/PI_DEPLOYMENT.md](docs/PI_DEPLOYMENT.md).

## Main parts

| Part | Location |
| --- | --- |
| Flask dashboard and API | dashboard/app_5004_runtime.py, dashboard/templates/ |
| Camera capture and processing | camera/live_camera.py, camera/surveillance_pipeline.py |
| Object and fire/smoke detection | detection/object_detector.py, detection/fire_smoke_detector.py |
| Sensor reading and rules | hardware/sensor_reader.py, hardware/sensor_service.py, config/sensor_rules.json |
| Incident database and event matching | database/incident_database.py, detection/event_correlation_engine.py |
| Arduino Nano bridge | hardware/arduino_nano_mq_bridge.ino |

## Running the dashboard locally

I used Python 3.11 for the local setup.

~~~powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-web.txt
.\.venv\Scripts\python.exe -m flask --app dashboard.app_5004_runtime:create_app run --host 127.0.0.1 --port 5004
~~~

Open <http://127.0.0.1:5004>. This starts the dashboard without connecting a camera or loading model weights, so it is useful for checking the interface and API first.

For the camera version, install the full requirements and run:

~~~powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m dashboard.app_5004_runtime
~~~

The camera runtime uses webcam index 0 by default. The model files are not included in the repository; their expected locations and notes are in [models/fire_detection/MODEL_INFO.txt](models/fire_detection/MODEL_INFO.txt).

## Sensor bridge

The checked-in Nano sketch reads the two analogue inputs below and prints one JSON line every two seconds at 115200 baud.

| Sensor | Nano pin |
| --- | --- |
| MQ-2 analogue output | A0 through a voltage divider |
| MQ-135 analogue output | A1 through a voltage divider |

The MQ values are raw ADC readings. They are used for the prototype's rules and should not be treated as calibrated gas-concentration values.

## Checks I used

The repository contains tests for the incident database, dashboard routes, sensor backends, incident logic and event correlation. They can be run from the root with:

~~~powershell
.\.venv\Scripts\python.exe -m tests.test_incident_database
.\.venv\Scripts\python.exe -m unittest tests.test_recovered_correlation tests.test_recovered_dashboard tests.test_sensor_backends
~~~

These tests use temporary data and simulated inputs. A final hardware test still needs the Raspberry Pi, camera and physical sensors connected together.

## Photos and project evidence

![Smart campus surveillance overview](docs/media/smart-campus-overview.webp)

![Sensor board](docs/media/smart-campus-sensor-board.webp)

![Raspberry Pi and sensor system](docs/media/smart-campus-pi-sensor-system.webp)

![Hardware from the project report](docs/media/smart-campus-report-hardware.jpg)

![Sensor board from the project report](docs/media/smart-campus-report-sensor-board.jpg)

![System architecture](docs/media/smart-campus-system-architecture.png)

![Camera data path](docs/media/smart-campus-camera-data-path.png)

![Dashboard](docs/media/smart-campus-dashboard.png)

![Development journey](docs/media/smart-campus-development-journey.png)

## Limitations

This is a working academic prototype, not a certified security product. Camera accuracy depends on the model and lighting, and the sensor values need calibration for the actual environment. Keep the dashboard on a trusted local network and do not commit model files, databases, camera frames or credentials.
