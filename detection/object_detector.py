from pathlib import Path

import cv2
from ultralytics import YOLO


class ObjectDetector:
    """
    Pretrained YOLO26 detector for campus people and vehicle detection.
    """

    TARGET_CLASSES = {
        "person",
        "bicycle",
        "car",
        "motorcycle",
        "bus",
        "truck",
    }

    def __init__(
        self,
        model_path=None,
        confidence=0.35,
        image_size=640,
        device="cpu",
    ):
        root = Path(__file__).resolve().parents[1]

        if model_path is None:
            model_path = root / "models" / "object_detection" / "yolo26n.pt"

        self.model_path = Path(model_path)

        if not self.model_path.exists():
            raise FileNotFoundError(
                f"YOLO model weights not found: {self.model_path}"
            )

        if not 0 < confidence < 1:
            raise ValueError("Confidence must be between 0 and 1.")

        self.confidence = confidence
        self.image_size = image_size
        self.device = device

        self.model = YOLO(str(self.model_path))

    def detect(self, frame):
        """
        Detect people and vehicles in an OpenCV image frame.

        Returns a list of dictionaries containing:
        class_name, confidence and bounding_box.
        """

        if frame is None:
            raise ValueError("Input frame is empty.")

        if not hasattr(frame, "shape") or len(frame.shape) < 2:
            raise ValueError("Input must be a valid OpenCV image frame.")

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

        result = results[0]

        for box in result.boxes:
            class_id = int(box.cls.item())
            class_name = result.names[class_id].lower()

            if class_name not in self.TARGET_CLASSES:
                continue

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
        """
        Draw bounding boxes and detection labels on a copy of the frame.
        """

        if frame is None:
            raise ValueError("Input frame is empty.")

        output = frame.copy()

        for detection in detections:
            x1, y1, x2, y2 = detection["bounding_box"]

            label = (
                f"{detection['class_name']} "
                f"{detection['confidence']:.2f}"
            )

            cv2.rectangle(
                output,
                (x1, y1),
                (x2, y2),
                (0, 200, 0),
                2,
            )

            cv2.putText(
                output,
                label,
                (x1, max(y1 - 10, 20)),
                cv2.FONT_HERSHEY_SIMPLEX,
                0.55,
                (0, 200, 0),
                2,
            )

        return output
