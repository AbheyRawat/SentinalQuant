import urllib.request
import urllib.parse
import json

def scan_target(domain: str) -> dict:
    """
    Calls the OSINT Data Layer (Tier 1) to retrieve domain information.
    """
    url = f"http://localhost:8000/scan?domain={urllib.parse.quote(domain)}"
    req = urllib.request.Request(url)
    try:
        with urllib.request.urlopen(req) as response:
            return json.loads(response.read().decode('utf-8'))
    except Exception as e:
        raise Exception(f"Failed to fetch OSINT data: {str(e)}")
