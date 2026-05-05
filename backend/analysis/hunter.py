import requests
import re
import os
from dotenv import load_dotenv

load_dotenv()

HUNTER_API_KEY = os.getenv("HUNTER_API_KEY")

def extract_emails(text):
    # Extract email addresses
    email_pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
    return re.findall(email_pattern, text)

def verify_email(email):
    if not HUNTER_API_KEY:
        return {"error": "Hunter.io API key not configured"}

    url = "https://api.hunter.io/v2/email-verifier"
    params = {
        "email": email,
        "api_key": HUNTER_API_KEY
    }

    try:
        response = requests.get(url, params=params, timeout=10)
        if response.status_code == 200:
            return response.json()
        else:
            return {"error": f"Hunter.io API error: {response.status_code}", "response": response.text}
    except Exception as e:
        return {"error": str(e)}

def check_emails_hunter(text):
    emails = extract_emails(text)
    results = []
    for email in emails:
        result = verify_email(email)
        result["email"] = email
        results.append(result)
    return results

def domain_search(domain):
    if not HUNTER_API_KEY:
        return {"error": "Hunter.io API key not configured"}

    url = "https://api.hunter.io/v2/domain-search"
    params = {
        "domain": domain,
        "api_key": HUNTER_API_KEY
    }

    try:
        response = requests.get(url, params=params, timeout=10)
        if response.status_code == 200:
            return response.json()
        else:
            return {"error": f"Hunter.io API error: {response.status_code}", "response": response.text}
    except Exception as e:
        return {"error": str(e)}

def check_domains_hunter(text):
    # Extract domains from URLs
    url_pattern = r'https?://([^\s/]+)'
    urls = re.findall(url_pattern, text)
    domains = []
    for url in urls:
        domain = url.split(':')[0]
        if domain.startswith('www.'):
            domain = domain[4:]
        domains.append(domain)

    results = []
    for domain in domains:
        result = domain_search(domain)
        result["domain"] = domain
        results.append(result)
    return results