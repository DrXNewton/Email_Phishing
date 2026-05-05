from fastapi import FastAPI
import requests
import re
from analysis.virustotal import scan_urls
from analysis.mxtoolbox import check_domain
from analysis.yara_scan import yara_match
from analysis.google_safe_browsing import check_urls_safe_browsing
from analysis.abuseipdb import check_ips_abuse
from analysis.ipqualityscore import check_targets_quality
from analysis.hunter import check_emails_hunter, check_domains_hunter

MAILHOG_API = "http://localhost:8025/api/v2/messages"

app = FastAPI()

@app.get("/analyze")
def analyze_emails():
    resp = requests.get(MAILHOG_API)
    emails = resp.json().get("items", [])
    results = []
    for email in emails:
        content = email['Content']['Body']
        urls = re.findall(r'https?://[^\s]+', content)  # Extract URLs directly here
        vt_results = scan_urls(content)  # Scan all URLs in the email body at once
        domains = [url.split('/')[2] for url in urls if '://' in url]
        mx_results = [check_domain(domain) for domain in domains]
        yara_results = yara_match(content)
        gsb_results = check_urls_safe_browsing(urls)
        abuseipdb_results = check_ips_abuse(content)
        ipqs_results = check_targets_quality(content)
        hunter_email_results = check_emails_hunter(content)
        hunter_domain_results = check_domains_hunter(content)
        results.append({
            "subject": email['Content']['Headers'].get('Subject', [''])[0],
            "urls": urls,
            "virustotal": vt_results,
            "mxtoolbox": mx_results,
            "yara": yara_results,
            "google_safe_browsing": gsb_results,
            "abuseipdb": abuseipdb_results,
            "ipqualityscore": ipqs_results,
            "hunter_emails": hunter_email_results,
            "hunter_domains": hunter_domain_results
        })
    return results