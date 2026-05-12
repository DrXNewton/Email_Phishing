import streamlit as st
import requests
import pandas as pd
from datetime import datetime

# Page configuration
st.set_page_config(
    page_title="Email Phishing Detector",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS for better styling
st.markdown("""
    <style>
    .main {
        padding: 0rem 0rem;
    }
    .stMetric {
        background-color: #f0f2f6;
        padding: 10px;
        border-radius: 5px;
    }
    .tool-header {
        background: linear-gradient(90deg, #667eea 0%, #764ba2 100%);
        color: white;
        padding: 15px;
        border-radius: 8px;
        margin-bottom: 10px;
    }
    .alert-box {
        background-color: #fee;
        border-left: 4px solid #f00;
        padding: 12px;
        border-radius: 4px;
        margin: 10px 0;
    }
    .success-box {
        background-color: #efe;
        border-left: 4px solid #0a0;
        padding: 12px;
        border-radius: 4px;
        margin: 10px 0;
    }
    .info-box {
        background-color: #eef;
        border-left: 4px solid #00a;
        padding: 12px;
        border-radius: 4px;
        margin: 10px 0;
    }
    </style>
""", unsafe_allow_html=True)

# Header
st.markdown("# 🛡️ Email Phishing Detector")
st.markdown("### Comprehensive Email Security Analysis")

# Sidebar
with st.sidebar:
    st.markdown("## ⚙️ Settings")
    auto_refresh = st.checkbox("Auto-refresh results", value=False)
    refresh_interval = st.slider("Refresh interval (seconds)", 5, 60, 10) if auto_refresh else None
    st.markdown("---")
    st.markdown("## 🧪 Suspicious Email Samples")
    st.markdown("Use the sample list to quickly load test data into the custom email analyzer.")

analysis_mode = st.sidebar.radio("Analysis mode", ["MailHog inbox", "Custom email sample"], index=1)

# Custom email sample inputs
if analysis_mode == "Custom email sample":
    st.header("🔧 Custom Email Analyzer")
    suspicious_samples = {
        "Urgent Account Lockout": {
            "subject": "Your account has been locked - verify now",
            "body": "Dear User,\n\nWe detected suspicious activity on your account. To avoid permanent suspension, please verify your account immediately by clicking here:\nhttp://malicious.example.com/verify-account\n\nThank you,\nSecurity Team"
        },
        "Password Reset Scam": {
            "subject": "Password reset required immediately",
            "body": "Hello,\n\nWe received a request to reset your password. If this was not you, confirm your identity here:\nhttp://secure-your-account.example.com/reset\n\nBest regards,\nSupport Team"
        },
        "Fake Invoice Notice": {
            "subject": "Invoice overdue - please pay now",
            "body": "Dear Customer,\n\nYour payment is past due. Download the invoice and pay immediately:\nhttp://invoice-warning.example.com/pay-now\n\nSincerely,\nBilling Department"
        },
        "Bank Alert Fraud": {
            "subject": "Important bank alert: unauthorized login attempt",
            "body": "Attention,\n\nWe detected an unauthorized login attempt to your bank account. Verify your details at:\nhttp://secure-bank.example.com/login\n\nIf you do not act within 24 hours, access will be removed."
        }
    }

    sample_titles = list(suspicious_samples.keys())
    selected_sample = st.selectbox("Choose a suspicious sample email", sample_titles)
    sample_data = suspicious_samples[selected_sample]

    subject_input = st.text_input("Email subject", value=sample_data["subject"])
    body_input = st.text_area("Email body", value=sample_data["body"], height=260)
    analyze_button = st.button("Analyze custom email")

    if analyze_button:
        try:
            resp = requests.post(
                "http://localhost:8000/analyze/custom",
                json={"text": body_input, "subject": subject_input},
                timeout=20
            )
            resp.raise_for_status()
            data = resp.json()
            if not isinstance(data, list):
                data = [data]
        except Exception as e:
            st.error(f"❌ Failed to analyze custom email: {e}")
            st.markdown("**Make sure the backend is running:** `uvicorn main:app --reload`")
            st.stop()

        if not data:
            st.info("📭 No results returned from custom analysis.")
            st.stop()
    else:
        st.info("Select a sample or paste your own email text, then click Analyze custom email.")
        st.stop()

else:
    st.subheader("Inbox Analyzer")
    # Fetch data
    try:
        resp = requests.get("http://localhost:8000/analyze")
        resp.raise_for_status()
        data = resp.json()
        
        if not data:
            st.info("📭 No emails to analyze. Send some test emails first!")
            st.stop()
            
    except Exception as e:
        st.error(f"❌ Failed to fetch data: {e}")
        st.markdown("**Make sure the backend is running:** `uvicorn main:app --reload`")
        st.stop()

# Main analysis
for idx, email in enumerate(data):
    with st.container():
        # Email header
        col1, col2 = st.columns([4, 1])
        with col1:
            st.markdown(f"### 📧 Email {idx + 1}: {email.get('subject', 'No Subject')}")
        with col2:
            st.caption(f"Last analyzed: {datetime.now().strftime('%H:%M:%S')}")
        
        st.markdown("---")
        
        # Create tabs for different analysis tools
        tab1, tab2, tab3, tab4, tab5, tab6, tab7, tab8 = st.tabs([
            "🔗 URLs", 
            "🦠 VirusTotal", 
            "📧 MX Toolbox",
            "🎯 YARA",
            "🌐 Safe Browsing",
            "🚨 AbuseIPDB",
            "⚡ IPQualityScore",
            "🔍 Hunter.io"
        ])
        
        # Tab 1: URLs
        with tab1:
            urls = email.get("urls", [])
            if urls:
                st.success(f"✅ Found {len(urls)} URL(s)")
                for url in urls:
                    st.code(url, language="text")
            else:
                st.info("ℹ️ No URLs found in email")
        
        # Tab 2: VirusTotal
        with tab2:
            vt_results = email.get("virustotal", [])
            if vt_results:
                if isinstance(vt_results, list) and len(vt_results) > 0:
                    st.info(f"📊 Analyzed {len(vt_results)} URL(s)")
                    for vt in vt_results:
                        if "error" in vt:
                            st.markdown(f'<div class="alert-box">❌ Error: {vt["error"]}</div>', unsafe_allow_html=True)
                        else:
                            with st.expander(f"Details for {vt.get('url', 'URL')}"):
                                st.json(vt)
                else:
                    st.json(vt_results)
            else:
                st.info("ℹ️ No VirusTotal data available")
        
        # Tab 3: MX Toolbox
        with tab3:
            mx_results = email.get("mxtoolbox", [])
            if mx_results:
                if isinstance(mx_results, list) and len(mx_results) > 0:
                    st.info(f"📊 Analyzed {len(mx_results)} domain(s)")
                    for mx in mx_results:
                        if isinstance(mx, dict):
                            if "error" in mx:
                                st.markdown(f'<div class="alert-box">❌ {mx["error"]}</div>', unsafe_allow_html=True)
                            else:
                                with st.expander(f"MX Records"):
                                    st.json(mx)
                else:
                    st.json(mx_results)
            else:
                st.info("ℹ️ No MX Toolbox data available")
        
        # Tab 4: YARA
        with tab4:
            yara_results = email.get("yara", [])
            if yara_results:
                if isinstance(yara_results, dict) and yara_results.get("matches"):
                    st.markdown(f'<div class="alert-box">⚠️ Found {len(yara_results["matches"])} YARA match(es)</div>', unsafe_allow_html=True)
                    st.json(yara_results)
                else:
                    st.markdown(f'<div class="success-box">✅ No malicious patterns detected</div>', unsafe_allow_html=True)
            else:
                st.info("ℹ️ No YARA scan data available")
        
        # Tab 5: Google Safe Browsing
        with tab5:
            gsb_results = email.get("google_safe_browsing", [])
            if gsb_results:
                if isinstance(gsb_results, list) and len(gsb_results) > 0:
                    st.markdown(f'<div class="alert-box">⚠️ {len(gsb_results)} threat(s) detected by Google Safe Browsing</div>', unsafe_allow_html=True)
                    for threat in gsb_results:
                        st.json(threat)
                else:
                    st.markdown(f'<div class="success-box">✅ No threats detected by Google Safe Browsing</div>', unsafe_allow_html=True)
            else:
                st.info("ℹ️ No Google Safe Browsing data available")
        
        # Tab 6: AbuseIPDB
        with tab6:
            abuse_results = email.get("abuseipdb", [])
            if abuse_results:
                if isinstance(abuse_results, list) and len(abuse_results) > 0:
                    st.info(f"📊 Analyzed {len(abuse_results)} IP address(es)")
                    for result in abuse_results:
                        if "error" in result:
                            st.markdown(f'<div class="alert-box">❌ {result["error"]}</div>', unsafe_allow_html=True)
                        else:
                            ip = result.get("ip", "Unknown")
                            with st.expander(f"🔍 IP: {ip}"):
                                st.json(result)
                else:
                    st.markdown(f'<div class="success-box">✅ No suspicious IPs found</div>', unsafe_allow_html=True)
            else:
                st.info("ℹ️ No AbuseIPDB data available")
        
        # Tab 7: IPQualityScore
        with tab7:
            ipqs_results = email.get("ipqualityscore", [])
            if ipqs_results:
                if isinstance(ipqs_results, list) and len(ipqs_results) > 0:
                    st.info(f"📊 Analyzed {len(ipqs_results)} target(s)")
                    for result in ipqs_results:
                        if "error" in result:
                            st.markdown(f'<div class="alert-box">❌ {result["error"]}</div>', unsafe_allow_html=True)
                        else:
                            target = result.get("target", "Unknown")
                            with st.expander(f"🎯 Target: {target}"):
                                st.json(result)
                else:
                    st.markdown(f'<div class="success-box">✅ Good quality scores</div>', unsafe_allow_html=True)
            else:
                st.info("ℹ️ No IPQualityScore data available")
        
        # Tab 8: Hunter.io
        with tab8:
            st.subheader("📨 Email Verification")
            hunter_email = email.get("hunter_emails", [])
            if hunter_email:
                if isinstance(hunter_email, list) and len(hunter_email) > 0:
                    st.info(f"✉️ Found {len(hunter_email)} email(s)")
                    for h_email in hunter_email:
                        if "error" in h_email:
                            st.markdown(f'<div class="alert-box">❌ {h_email["error"]}</div>', unsafe_allow_html=True)
                        else:
                            with st.expander(f"📧 {h_email.get('email', 'Unknown')}"):
                                st.json(h_email)
                else:
                    st.info("ℹ️ No email verification data")
            else:
                st.info("ℹ️ No Hunter.io email data available")
        
        st.markdown("---")
        st.markdown("")  # Add spacing between emails