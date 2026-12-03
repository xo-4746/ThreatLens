import cv2
import numpy as np
from url_analyzer import analyze_url


def analyze_qr(image_bytes):
	try:
		image_array = np.frombuffer(image_bytes, dtype=np.uint8)
		image = cv2.imdecode(image_array, cv2.IMREAD_COLOR)

		if image is None:
			return {"error": "Invalid image file."}

		detector = cv2.QRCodeDetector()
		data, _, _ = detector.detectAndDecode(image)

		if not data:
			return {"error": "No readable QR code detected."}

		result = {
			"content": data,
			"type": "Text",
			"analysis": None,
		}

		if data.lower().startswith(("http://", "https://")):
			result["type"] = "URL"
			result["analysis"] = analyze_url(data)

		return result

	except Exception:
		return {"error": "Unable to process QR code image."}
