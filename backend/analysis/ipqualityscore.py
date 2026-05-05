import requests
import re
import os
from dotenv import load_dotenv

load_dotenv()

IPQUALITYSCORE_API_KEY = os.getenv("IPQUALITYSCORE_API_KEY")

def extract_ips_and_domains(text):
    # Extract IPv4 addresses
    ip_pattern = r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b'
    ips = re.findall(ip_pattern, text)

    # Extract domains from URLs
    url_pattern = r'https?://([^\s/]+)'
    urls = re.findall(url_pattern, text)
    domains = []
    for url in urls:
        # Remove port if present
        domain = url.split(':')[0]
        # Remove www. prefix if present
        if domain.startswith('www.'):
            domain = domain[4:]
        domains.append(domain)

    return ips + domains

def check_ipqualityscore(target):
    if not IPQUALITYSCORE_API_KEY:
        return {"error": "IPQualityScore API key not configured"}

    # Determine if target is IP or domain
    is_ip = re.match(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', target) is not None

    if is_ip:
        url = f"https://ipqualityscore.com/api/json/ip/{IPQUALITYSCORE_API_KEY}/{target}"
    else:
        url = f"https://ipqualityscore.com/api/json/domain/{IPQUALITYSCORE_API_KEY}/{target}"

    try:
        response = requests.get(url, timeout=10)
        if response.status_code == 200:
            return response.json()
        else:
            return {"error": f"IPQualityScore API error: {response.status_code}", "response": response.text}
    except Exception as e:
        return {"error": str(e)}

def check_targets_quality(text):
    targets = extract_ips_and_domains(text)
    results = []
    for target in targets:
        result = check_ipqualityscore(target)
        result["target"] = target
        results.append(result)
    return results