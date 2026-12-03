import os
import base64
import ipaddress
import requests

from pathlib import Path
from dotenv import load_dotenv
from urllib.parse import quote

load_dotenv(Path(__file__).with_name(".env"))

API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
BASE_URL = "https://www.virustotal.com/api/v3"


def vt_request(endpoint):
	if not API_KEY:
		return {"error": "VirusTotal API key is missing."}

	headers = {
		"x-apikey": API_KEY,
		"accept": "application/json",
	}

	try:
		response = requests.get(
			f"{BASE_URL}/{endpoint}",
			headers=headers,
			timeout=20,
		)

		if response.status_code == 401:
			return {"error": "Invalid VirusTotal API key."}

		if response.status_code == 403:
			return {"error": "API access denied."}

		if response.status_code == 404:
			return {"error": "No existing VirusTotal record found."}

		if response.status_code == 429:
			return {"error": "VirusTotal API rate limit reached."}

		response.raise_for_status()

		data = response.json()["data"]
		attributes = data.get("attributes", {})
		stats = attributes.get("last_analysis_stats", {})

		return {
			"malicious": stats.get("malicious", 0),
			"suspicious": stats.get("suspicious", 0),
			"harmless": stats.get("harmless", 0),
			"undetected": stats.get("undetected", 0),
			"timeout": stats.get("timeout", 0),
			"reputation": attributes.get("reputation"),
			"last_analysis_date": attributes.get("last_analysis_date"),
			"vendors": attributes.get("last_analysis_results", {}),
			"categories": attributes.get("categories", {}),
			"source": "VirusTotal",
		}

	except requests.RequestException:
		return {"error": "Unable to connect to VirusTotal."}

	except (ValueError, KeyError, TypeError):
		return {"error": "Unexpected VirusTotal response."}


def lookup_domain(domain):
	domain = domain.strip().lower()
	return vt_request(f"domains/{quote(domain, safe='')}")


def lookup_ip(ip_address):
	try:
		address = ipaddress.ip_address(ip_address.strip())
	except ValueError:
		return {"error": "Invalid IP address."}

	return vt_request(f"ip_addresses/{quote(str(address), safe='')}")


def lookup_url(url):
	url_id = base64.urlsafe_b64encode(
		url.strip().encode()
	).decode().rstrip("=")

	return vt_request(f"urls/{url_id}")


def lookup_file_hash(file_hash):

    file_hash = str(file_hash).strip().lower()

    if len(file_hash) not in (32, 40, 64):
        return {
            "error": "Invalid file hash length."
        }

    if not all(
        char in "0123456789abcdef"
        for char in file_hash
    ):
        return {
            "error": "Invalid file hash format."
        }

    return vt_request(f"files/{file_hash}")



def check_api_connection():
	result = lookup_domain("google.com")

	if "error" in result:
		return result

	return {
		"status": "Connected",
		"provider": "VirusTotal",
	}
