import re
from email import policy
from email.parser import Parser
from email.utils import parseaddr


def analyze_email(raw_email):
	findings = []
	score = 0

	message = Parser(policy=policy.default).parsestr(raw_email)

	sender = parseaddr(message.get("From", ""))[1]
	reply_to = parseaddr(message.get("Reply-To", ""))[1]
	subject = str(message.get("Subject", ""))
	auth = str(message.get("Authentication-Results", "")).lower()

	def add_finding(description, points):
		nonlocal score
		findings.append({
			"Finding": description,
			"Risk Points": points
		})
		score += points

	if sender and reply_to:
		if sender.split("@")[-1].lower() != reply_to.split("@")[-1].lower():
			add_finding("Sender and Reply-To domains do not match", 25)

	for protocol in ["spf", "dkim", "dmarc"]:
		if re.search(rf"\b{protocol}\s*=\s*fail\b", auth):
			add_finding(f"{protocol.upper()} authentication failed", 20)

	if not auth:
		findings.append({
			"Finding": "Authentication results unavailable",
			"Risk Points": 0
		})

	suspicious_phrases = {
		"urgent": 10,
		"verify your account": 15,
		"password": 10,
		"gift card": 25,
		"wire transfer": 20,
		"immediate action": 15,
		"account suspended": 15,
		"processing fee": 25,
		"bank account": 15,
		"social security": 20,
		"cryptocurrency": 15,
		"telegram": 10,
		"whatsapp": 10
	}

	content = raw_email.lower()

	for phrase, points in suspicious_phrases.items():
		if phrase in content:
			add_finding(f"Suspicious phrase: {phrase}", points)

	urls = re.findall(r'https?://[^\s<>"\']+', raw_email)

	if any(url.lower().startswith("http://") for url in urls):
		add_finding("Unencrypted HTTP link detected", 10)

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
		"sender": sender,
		"reply_to": reply_to,
		"subject": subject,
		"score": score,
		"risk": risk,
		"findings": findings,
		"urls": urls
	}
