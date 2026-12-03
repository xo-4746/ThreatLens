import re


def analyze_scam(message):
	findings = []
	score = 0
	content = message.lower()

	rules = [
		("Equipment purchase request", 25,
		 ["purchase equipment", "buy equipment",
		  "approved vendor", "equipment payment"]),
		("Fake check scam indicators", 30,
		 ["deposit the check", "send you a check",
		  "mobile deposit", "cash the check"]),
		("Upfront payment request", 30,
		 ["processing fee", "training fee",
		  "registration fee", "upfront payment"]),
		("Sensitive information request", 25,
		 ["social security number", "bank account",
		  "routing number", "driver's license"]),
		("Messaging platform interview", 10,
		 ["telegram", "whatsapp", "signal messenger"]),
		("Suspicious hiring process", 20,
		 ["no interview required", "hired immediately",
		  "instant hiring", "text-only interview"]),
		("Unusual payment method", 25,
		 ["gift card", "bitcoin", "cryptocurrency",
		  "western union"]),
		("Pressure or urgency", 10,
		 ["respond immediately", "urgent response",
		  "limited time", "act now"]),
		("Unrealistic employment promises", 15,
		 ["guaranteed income", "no experience needed",
		  "unlimited earnings", "easy money"])
	]

	for description, points, phrases in rules:
		matched = [phrase for phrase in phrases if phrase in content]
		if matched:
			findings.append({
				"Finding": description,
				"Evidence": ", ".join(matched),
				"Risk Points": points
			})
			score += points

	emails = re.findall(r"[\w.+-]+@[\w.-]+\.[a-zA-Z]{2,}", message)
	urls = re.findall(r'https?://[^\s<>"\']+', message)
	score = min(score, 100)

	if score >= 80:
		risk = "Critical"
	elif score >= 50:
		risk = "High"
	elif score >= 25:
		risk = "Medium"
	else:
		risk = "Low"

	return {
		"score": score,
		"risk": risk,
		"findings": findings,
		"emails": list(dict.fromkeys(emails)),
		"urls": list(dict.fromkeys(urls))
	}
