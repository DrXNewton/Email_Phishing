import requests
import os
from dotenv import load_dotenv

load_dotenv()

GOOGLE_SAFE_BROWSING_API_KEY = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY")

def check_urls_safe_browsing(urls):
    if not GOOGLE_SAFE_BROWSING_API_KEY:
        return [{"error": "Google Safe Browsing API key not configured"}]

    if not urls:
        return []

    # Google Safe Browsing API v4
    url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GOOGLE_SAFE_BROWSING_API_KEY}"

    payload = {
        "client": {
            "clientId": "email-phish-catcher",
            "clientVersion": "1.0.0"
        },
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url} for url in urls]
        }
    }

    try:
        response = requests.post(url, json=payload, timeout=10)
        if response.status_code == 200:
            data = response.json()
            if "matches" in data:
                return data["matches"]
            else:
                return []  # No threats found
        else:
            return [{"error": f"Google Safe Browsing API error: {response.status_code}", "response": response.text}]
    except Exception as e:
        return [{"error": str(e)}]