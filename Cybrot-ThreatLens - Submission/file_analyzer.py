import hashlib
import mimetypes
import math
import re

from collections import Counter
from pathlib import Path


def calculate_entropy(data):
	if not data:
		return 0.0

	counts = Counter(data)
	length = len(data)
	return round(
		-sum((count / length) * math.log2(count / length)
			 for count in counts.values()),
		3,
	)


def detect_file_type(data):
	signatures = [
		(b"MZ", "Windows Executable"),
		(b"\x7fELF", "Linux ELF Executable"),
		(b"%PDF-", "PDF Document"),
		(b"PK\x03\x04", "ZIP-Based Archive"),
		(b"\x89PNG\r\n\x1a\n", "PNG Image"),
		(b"\xff\xd8\xff", "JPEG Image"),
		(b"GIF87a", "GIF Image"),
		(b"GIF89a", "GIF Image"),
		(b"Rar!\x1a\x07", "RAR Archive"),
		(b"7z\xbc\xaf\x27\x1c", "7-Zip Archive"),
		(b"\x1f\x8b", "GZIP Archive"),
		(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE Compound Document"),
	]
	for signature, file_type in signatures:
		if data.startswith(signature):
			return file_type
	return "Unknown"


def analyze_file(filename, file_bytes):
	if not file_bytes:
		return {"error": "The uploaded file is empty."}

	filename = Path(filename).name
	extension = Path(filename).suffix.lower()
	md5 = hashlib.md5(file_bytes).hexdigest()
	sha1 = hashlib.sha1(file_bytes).hexdigest()
	sha256 = hashlib.sha256(file_bytes).hexdigest()
	mime_type = mimetypes.guess_type(filename)[0] or "Unknown"
	detected_type = detect_file_type(file_bytes)
	entropy = calculate_entropy(file_bytes)
	findings = []
	score = 0

	def add_finding(description, evidence, points):
		nonlocal score
		findings.append({
			"Finding": description,
			"Evidence": str(evidence),
			"Risk Points": points,
		})
		score += points

	add_finding("Detected file signature", detected_type, 0)
	add_finding("File entropy", f"{entropy}/8.0", 0)

	risky_extensions = {
		".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".scr",
		".msi", ".js", ".jar", ".hta", ".com", ".sh", ".elf",
	}
	if extension in risky_extensions:
		add_finding("Potentially executable file extension", extension, 25)

	if detected_type in ("Windows Executable", "Linux ELF Executable"):
		add_finding("Possible executable file signature", detected_type, 20)

	expected_extensions = {
		"Windows Executable": {".exe", ".dll", ".scr", ".sys", ".ocx"},
		"Linux ELF Executable": {"", ".elf", ".so", ".bin"},
		"PDF Document": {".pdf"},
		"PNG Image": {".png"},
		"JPEG Image": {".jpg", ".jpeg", ".jfif"},
		"GIF Image": {".gif"},
		"ZIP-Based Archive": {
			".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk",
			".odt", ".epub",
		},
		"RAR Archive": {".rar"},
		"7-Zip Archive": {".7z"},
		"GZIP Archive": {".gz", ".tgz"},
		"OLE Compound Document": {".doc", ".xls", ".ppt", ".msi"},
	}
	expected = expected_extensions.get(detected_type)
	if expected and extension not in expected:
		add_finding(
			"File extension and signature mismatch",
			f"{extension} vs {detected_type}",
			30,
		)

	if entropy >= 7.5 and len(file_bytes) >= 4096:
		compressed_types = {
			"PNG Image", "JPEG Image", "GIF Image", "ZIP-Based Archive",
			"RAR Archive", "7-Zip Archive", "GZIP Archive",
		}
		if detected_type not in compressed_types:
			add_finding(
				"High file entropy",
				"Possible compression, encryption or packing",
				10,
			)

	# Limit string analysis to the first 10 MB.
	sample = file_bytes[:10 * 1024 * 1024]
	strings = [
		item.decode("ascii", errors="ignore")
		for item in re.findall(rb"[\x20-\x7e]{6,}", sample)
	]
	searchable = sample.lower()
	suspicious_keywords = {
		"powershell": 5,
		"cmd.exe": 5,
		"wscript": 5,
		"cscript": 5,
		"invoke-expression": 10,
		"downloadstring": 10,
		"virtualalloc": 5,
		"writeprocessmemory": 10,
		"createremotethread": 10,
		"frombase64string": 5,
		"regsvr32": 5,
		"rundll32": 5,
		"schtasks": 5,
	}
	for keyword, points in suspicious_keywords.items():
		if keyword.encode() in searchable:
			add_finding("Potentially suspicious string", keyword, points)

	extracted_urls = sorted(set(
		match.decode("ascii", errors="ignore")
		for match in re.findall(
			rb'https?://[^\s<>"\'\x00-\x20\x7f-\xff]+',
			sample,
			re.IGNORECASE,
		)
	))[:50]
	if extracted_urls:
		add_finding(
			"Embedded URLs detected",
			f"{len(extracted_urls)} extracted URLs",
			0,
		)
	if len(file_bytes) > len(sample):
		add_finding(
			"String analysis limitation",
			"Only the first 10 MB was inspected",
			0,
		)

	score = min(100, score)
	if score >= 80:
		risk = "Critical"
	elif score >= 50:
		risk = "High"
	elif score >= 25:
		risk = "Medium"
	else:
		risk = "Low"

	return {
		"filename": filename,
		"extension": extension,
		"file_size": len(file_bytes),
		"mime_type": mime_type,
		"detected_type": detected_type,
		"entropy": entropy,
		"string_count": len(strings),
		"strings": strings[:100],
		"urls": extracted_urls,
		"md5": md5,
		"sha1": sha1,
		"sha256": sha256,
		"indicator": sha256,
		"score": score,
		"risk": risk,
		"findings": findings,
		"intelligence": {},
	}
