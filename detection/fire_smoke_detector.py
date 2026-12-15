from pathlib import Path

from ultralytics import YOLO


class FireSmokeDetector:
    """
    YOLOv8n fire and smoke detector.

    Model class mapping:
        0 = smoke
        1 = fire
    """

    def __init__(
        self,
        model_path=None,
        confidence=0.55,
        image_size=640,
        device="cpu",
    ):
        root = Path(__file__).resolve().parents[1]

        if model_path is None:
            model_path = (
                root
                / "models"
                / "fire_detection"
                / "fire_smoke_yolov8n_best.pt"
            )

        self.model_path = Path(model_path)

        if not self.model_path.exists():
            raise FileNotFoundError(
                f"Fire/smoke model not found: {self.model_path}"
            )

        if not 0 < confidence < 1:
            raise ValueError(
                "Confidence must be between 0 and 1."
            )

        self.confidence = confidence
        self.image_size = image_size
        self.device = device

        self.model = YOLO(str(self.model_path))

        self.names = {
            int(key): str(value).lower()
            for key, value in self.model.names.items()
        }

        if set(self.names.values()) != {"smoke", "fire"}:
            raise ValueError(
                f"Unexpected model class mapping: {self.names}"
            )

    def detect(self, frame):
        """Detect smoke and fire in an OpenCV image frame."""

        if frame is None:
            raise ValueError("Input frame is empty.")

        results = self.model.predict(
            source=frame,
            imgsz=self.image_size,
            conf=self.confidence,
            device=self.device,
            verbose=False,
        )

        detections = []

        if not results or results[0].boxes is None:
            return detections

        for box in results[0].boxes:
            class_id = int(box.cls.item())
            class_name = self.names[class_id]

            confidence = float(box.conf.item())

            x1, y1, x2, y2 = box.xyxy[0].tolist()

            detections.append({
                "class_name": class_name,
                "confidence": round(confidence, 4),
                "bounding_box": [
                    int(x1),
                    int(y1),
                    int(x2),
                    int(y2),
                ],
            })

        return detections

    def annotate(self, frame, detections):
        """Draw fire/smoke detection boxes on a frame."""

        import cv2

        if frame is None:
            raise ValueError("Input frame is empty.")

        output = frame.copy()

        for item in detections:
            x1, y1, x2, y2 = item["bounding_box"]

            name = item["class_name"]
            confidence = item["confidence"]

            # BGR colors
            color = (0, 0, 255) if name == "fire" else (0, 165, 255)

            label = f"{name} {confidence:.2f}"

            cv2.rectangle(
                output,
                (x1, y1),
                (x2, y2),
                color,
                2,
            )

            cv2.putText(
                output,
                label,
                (x1, max(y1 - 10, 20)),
                cv2.FONT_HERSHEY_SIMPLEX,
                0.6,
                color,
                2,
            )

        return output
