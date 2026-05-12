from fastapi import FastAPI, Request
import requests
import re
from analysis.virustotal import scan_urls
from analysis.mxtoolbox import check_domain
from analysis.yara_scan import yara_match
from analysis.google_safe_browsing import check_urls_safe_browsing
from analysis.abuseipdb import check_ips_abuse
from analysis.ipqualityscore import check_targets_quality
from analysis.hunter import check_emails_hunter

MAILHOG_API = "http://localhost:8025/api/v2/messages"

app = FastAPI()

def analyze_text(content: str, subject: str = "Custom Email"):
    urls = re.findall(r'https?://[^\s]+', content)
    vt_results = scan_urls(content)
    domains = [url.split('/')[2] for url in urls if '://' in url]
    mx_results = [check_domain(domain) for domain in domains]
    yara_results = yara_match(content)
    gsb_results = check_urls_safe_browsing(urls)
    abuseipdb_results = check_ips_abuse(content)
    ipqs_results = check_targets_quality(content)
    hunter_email_results = check_emails_hunter(content)

    return {
        "subject": subject,
        "urls": urls,
        "virustotal": vt_results,
        "mxtoolbox": mx_results,
        "yara": yara_results,
        "google_safe_browsing": gsb_results,
        "abuseipdb": abuseipdb_results,
        "ipqualityscore": ipqs_results,
        "hunter_emails": hunter_email_results
    }

@app.get("/analyze")
def analyze_emails():
    resp = requests.get(MAILHOG_API)
    emails = resp.json().get("items", [])
    results = []
    for email in emails:
        content = email['Content']['Body']
        subject = email['Content']['Headers'].get('Subject', [''])[0]
        results.append(analyze_text(content, subject))
    return results

@app.post("/analyze/custom")
async def analyze_custom(request: Request):
    payload = await request.json()
    text = payload.get("text", "")
    subject = payload.get("subject", "Custom Email")
    if not isinstance(text, str) or not text.strip():
        return [{"subject": subject, "error": "No email body provided. Please enter sample email text."}]
    return [analyze_text(text, subject)]