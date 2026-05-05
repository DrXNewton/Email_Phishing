import requests
import re
import os
from dotenv import load_dotenv

load_dotenv()

ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")

def extract_ips(text):
    # Extract IPv4 addresses
    ip_pattern = r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b'
    return re.findall(ip_pattern, text)

def check_ip_abuse(ip):
    if not ABUSEIPDB_API_KEY:
        return {"error": "AbuseIPDB API key not configured"}

    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {
        "Key": ABUSEIPDB_API_KEY,
        "Accept": "application/json"
    }
    params = {
        "ipAddress": ip,
        "maxAgeInDays": 90  # Check reports from last 90 days
    }

    try:
        response = requests.get(url, headers=headers, params=params, timeout=10)
        if response.status_code == 200:
            return response.json()
        else:
            return {"error": f"AbuseIPDB API error: {response.status_code}", "response": response.text}
    except Exception as e:
        return {"error": str(e)}

def check_ips_abuse(text):
    ips = extract_ips(text)
    results = []
    for ip in ips:
        result = check_ip_abuse(ip)
        result["ip"] = ip
        results.append(result)
    return results