import ipaddress
from urllib.parse import urlsplit, unquote


def analyze_url(url):
	findings = []
	score = 0
	url = url.strip()

	def add_finding(description, points):
		nonlocal score
		findings.append({
			"Finding": description,
			"Risk Points": points
		})
		score += points

	try:
		parsed = urlsplit(url)
		domain = parsed.hostname or ""

		if parsed.scheme not in ("http", "https") or not domain:
			raise ValueError("Invalid URL")

		port = parsed.port

	except ValueError:
		return {
			"error": "Enter a valid HTTP or HTTPS URL."
		}

	if parsed.scheme == "http":
		add_finding("Unencrypted HTTP connection", 15)

	try:
		ipaddress.ip_address(domain)
		add_finding("IP address used instead of domain", 25)
	except ValueError:
		pass

	if parsed.username is not None:
		add_finding("Potentially misleading URL user information", 25)

	if len(url) > 100:
		add_finding("Unusually long URL", 10)

	if domain.count(".") > 3:
		add_finding("Multiple subdomains detected", 15)

	if "xn--" in domain.lower():
		add_finding("Punycode domain detected", 20)

	if domain.count("-") > 2:
		add_finding("Excessive hyphens in domain", 10)

	if port not in (None, 80, 443):
		add_finding("Nonstandard web port", 10)

	suspicious_words = [
		"login", "verify", "secure", "update",
		"password", "wallet", "payment",
		"account", "confirm", "recovery"
	]

	decoded_url = unquote(url).lower()

	for word in suspicious_words:
		if word in decoded_url:
			add_finding(
				f"Potentially suspicious keyword: {word}",
				5
			)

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
		"url": url,
		"domain": domain,
		"protocol": parsed.scheme,
		"score": score,
		"risk": risk,
		"findings": findings
	}
