import yara

YARA_RULES = r"""
rule ThreatLens_Test
{
	meta:
		description = "Safe ThreatLens detection test"
		severity = "Informational"

	strings:
		$test = "THREATLENS_YARA_TEST" ascii wide

	condition:
		$test
}

rule Suspicious_PowerShell
{
	meta:
		description = "Potentially suspicious PowerShell content"
		severity = "Medium"

	strings:
		$a = "Invoke-Expression" nocase ascii wide
		$b = "EncodedCommand" nocase ascii wide
		$c = "DownloadString" nocase ascii wide
		$d = "FromBase64String" nocase ascii wide

	condition:
		2 of them
}

rule Potential_Ransomware_Indicators
{
	meta:
		description = "Potential ransomware-related language"
		severity = "High"

	strings:
		$a = "your files have been encrypted" nocase ascii wide
		$b = "decrypt your files" nocase ascii wide
		$c = "ransom payment" nocase ascii wide
		$d = "bitcoin wallet" nocase ascii wide

	condition:
		2 of them
}

rule Potential_Credential_Theft
{
	meta:
		description = "Potential credential theft indicators"
		severity = "Medium"

	strings:
		$a = "sekurlsa::logonpasswords" nocase ascii wide
		$b = "lsass.dmp" nocase ascii wide
		$c = "mimikatz" nocase ascii wide

	condition:
		any of them
}

rule Suspicious_Script_Obfuscation
{
	meta:
		description = "Potentially obfuscated script content"
		severity = "Medium"

	strings:
		$a = "eval(" nocase ascii wide
		$b = "atob(" nocase ascii wide
		$c = "String.fromCharCode" nocase ascii wide
		$d = "unescape(" nocase ascii wide

	condition:
		2 of them
}
"""

RULES = yara.compile(source=YARA_RULES)


def scan_with_yara(file_bytes):

	try:
		matches = RULES.match(
			data=file_bytes,
			timeout=10
		)

		results = []

		for match in matches:

			results.append({
				"Rule": match.rule,
				"Description": match.meta.get(
					"description", "Unknown"
				),
				"Severity": match.meta.get(
					"severity", "Informational"
				)
			})

		return {
			"status": "Completed",
			"match_count": len(results),
			"matches": results
		}

	except yara.Error as error:

		return {
			"status": "Error",
			"error": str(error),
			"match_count": 0,
			"matches": []
		}
