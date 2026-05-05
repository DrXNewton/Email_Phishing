# Email Phish Catcher

A comprehensive email phishing detection system that analyzes emails using multiple security APIs and tools.

## Features

The system integrates the following analysis tools:

- **VirusTotal**: Scans URLs for malware and phishing indicators
- **MX Toolbox**: Performs DNS and MX record analysis on domains
- **YARA Rules**: Custom pattern matching for known phishing signatures
- **Google Safe Browsing**: Checks URLs against Google's unsafe site database
- **AbuseIPDB**: Analyzes IP addresses for abuse reports and reputation
- **IPQualityScore**: Assesses IP addresses and domains for quality and risk scores
- **Hunter.io**: Verifies email addresses and performs domain analysis

## Setup

1. Clone the repository
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

3. Configure API keys in `.env` file:
   ```
   MXTOOLBOX_API_KEY = "your_mxtoolbox_key"
   VIRUSTOTAL_API_KEY = "your_virustotal_key"
   GOOGLE_SAFE_BROWSING_API_KEY = "your_google_safe_browsing_key"
   ABUSEIPDB_API_KEY = "your_abuseipdb_key"
   IPQUALITYSCORE_API_KEY = "your_ipqualityscore_key"
   HUNTER_API_KEY = "your_hunter_key"
   ```

## API Keys Setup

### Google Safe Browsing API
1. Go to [Google Cloud Console](https://console.cloud.google.com/)
2. Create a new project or select existing one
3. Enable the Safe Browsing API
4. Create credentials (API Key)
5. Add the key to `.env` as `GOOGLE_SAFE_BROWSING_API_KEY`

### AbuseIPDB
1. Sign up at [AbuseIPDB](https://www.abuseipdb.com/)
2. Get your API key from the account settings
3. Add to `.env` as `ABUSEIPDB_API_KEY`

### IPQualityScore
1. Sign up at [IPQualityScore](https://www.ipqualityscore.com/)
2. Get your API key
3. Add to `.env` as `IPQUALITYSCORE_API_KEY`

### Hunter.io
1. Sign up at [Hunter.io](https://hunter.io/)
2. Get your API key
3. Add to `.env` as `HUNTER_API_KEY`

## Running the Application

### Backend
```bash
cd backend
uvicorn main:app --reload
```

### Dashboard
```bash
cd dashboard
streamlit run app.py
```

### Email Testing
```bash
cd email_sender
python send_email.py
```

## API Endpoints

- `GET /analyze`: Analyzes emails from MailHog and returns comprehensive security analysis

## Architecture

- **Backend**: FastAPI server handling analysis requests
- **Analysis Modules**: Individual API integrations in `backend/analysis/`
- **Dashboard**: Streamlit web interface for visualization
- **Email Sender**: Test email sending functionality
- **MailHog**: Local email server for testing

## Analysis Results

Each email analysis returns:
- Subject line
- Extracted URLs
- VirusTotal scan results
- MX Toolbox domain analysis
- YARA rule matches
- Google Safe Browsing threats
- AbuseIPDB IP reputation
- IPQualityScore risk assessment
- Hunter.io email verification
- Hunter.io domain information