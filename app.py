import streamlit as st
import re
import pandas as pd
from urllib.parse import urlparse

# ---------------- PAGE CONFIG ----------------
st.set_page_config(
    page_title="PhishGuard | Email Security",
    page_icon="🛡️",
    layout="wide"
)

# ---------------- DESIGN ----------------
st.markdown("""
<style>
.stApp {
    background: #0b1120;
    color: #e5e7eb;
}
.main-title {
    font-size: 42px;
    font-weight: 800;
    color: #38bdf8;
}
.subtitle {
    color: #94a3b8;
    font-size: 17px;
}
.result {
    padding: 22px;
    border-radius: 12px;
    background: #172338;
    border: 1px solid #334155;
}
div.stButton > button {
    background: #0284c7;
    color: white;
    border-radius: 9px;
    border: none;
    font-weight: bold;
    height: 48px;
}
div.stButton > button:hover {
    background: #0369a1;
    color: white;
}
</style>
""", unsafe_allow_html=True)

# ---------------- HEADER ----------------
st.markdown(
    '<div class="main-title">🛡️ PhishGuard</div>',
    unsafe_allow_html=True
)
st.markdown(
    '<div class="subtitle">Intelligent Phishing Email Analyzer</div>',
    unsafe_allow_html=True
)

st.write("")
st.success("Cybersecurity Email Protection Dashboard")

# ---------------- SIDEBAR ----------------
with st.sidebar:
    st.title("🛡️ PhishGuard")
    st.caption("Email Security System")
    st.divider()
    st.markdown("### Navigation")
    st.markdown("🏠 Email Scanner")
    st.markdown("🔍 Threat Analysis")
    st.markdown("📊 Security Report")
    st.divider()
    st.caption("Hackathon Project")

# ---------------- DETECTION ENGINE ----------------

SUSPICIOUS_WORDS = [
    "urgent", "verify your account", "password",
    "click here", "bank account", "login",
    "suspended", "winner", "claim your prize",
    "confirm your identity", "limited time",
    "update payment", "send money"
]

URL_PATTERN = r'https?://[^\s<>"\']+|www\.[^\s<>"\']+'

def analyze_email(sender, subject, email):
    score = 0
    findings = []

    combined = (sender + " " + subject + " " + email).lower()

    # Suspicious keywords
    found_words = [
        word for word in SUSPICIOUS_WORDS
        if word in combined
    ]

    if found_words:
        points = min(30, len(found_words) * 7)
        score += points
        findings.append({
            "Indicator": "Suspicious keywords",
            "Details": ", ".join(found_words),
            "Risk": "High"
        })

    # Sender analysis
    sender = sender.strip().lower()

    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", sender):
        score += 15
        findings.append({
            "Indicator": "Invalid sender format",
            "Details": "Sender address is missing or malformed",
            "Risk": "Medium"
        })

    free_domains = [
        "gmail.com", "yahoo.com", "outlook.com",
        "hotmail.com", "proton.me"
    ]

    domain = sender.split("@")[-1] if "@" in sender else ""

    if domain in free_domains:
        findings.append({
            "Indicator": "Free email provider",
            "Details": f"Sender uses {domain}",
            "Risk": "Review"
        })

    # URL analysis
    urls = re.findall(URL_PATTERN, email, re.IGNORECASE)

    for url in urls:
        clean_url = url.rstrip(".,;:!?)\"]")
        parsed = urlparse(
            clean_url if "://" in clean_url else "http://" + clean_url
        )
        host = parsed.hostname or ""

        if parsed.scheme == "http":
            score += 10
            findings.append({
                "Indicator": "Unencrypted URL",
                "Details": clean_url,
                "Risk": "High"
            })

        if re.search(r"\d+\.\d+\.\d+\.\d+", host):
            score += 20
            findings.append({
                "Indicator": "IP address link",
                "Details": clean_url,
                "Risk": "High"
            })

        if "xn--" in host:
            score += 20
            findings.append({
                "Indicator": "Internationalized domain",
                "Details": clean_url,
                "Risk": "High"
            })

        if len(clean_url) > 100:
            score += 5
            findings.append({
                "Indicator": "Long URL",
                "Details": clean_url,
                "Risk": "Medium"
            })

    # Urgent language
    urgent_words = ["immediately", "act now", "within 24 hours"]

    if any(word in combined for word in urgent_words):
        score += 10
        findings.append({
            "Indicator": "Urgency detected",
            "Details": "Email pressures the reader to act quickly",
            "Risk": "Medium"
        })

    score = min(score, 100)

    if score >= 60:
        verdict = "Likely Phishing"
        level = "High Risk"
    elif score >= 30:
        verdict = "Suspicious Email"
        level = "Medium Risk"
    else:
        verdict = "No obvious phishing indicators"
        level = "Low Risk"

    return score, verdict, level, findings, urls


# ---------------- EMAIL INPUT ----------------

st.markdown("## 📩 Email Security Scanner")
st.write("Enter the details of a suspicious email below.")

col1, col2 = st.columns(2)

with col1:
    sender = st.text_input(
        "📧 Sender Email Address",
        placeholder="example@domain.com"
    )

with col2:
    subject = st.text_input(
        "📝 Email Subject",
        placeholder="Enter email subject"
    )

email = st.text_area(
    "📨 Paste Email Content",
    height=230,
    placeholder="Paste the complete suspicious email here..."
)

st.caption("Tip: Include the sender, subject and email body for better analysis.")

analyze = st.button(
    "🔍 ANALYZE EMAIL",
    use_container_width=True
)

# ---------------- RESULTS ----------------

if analyze:

    if not sender and not subject and not email:
        st.warning("Please enter some email details before analyzing.")

    else:
        score, verdict, level, findings, urls = analyze_email(
            sender, subject, email
        )

        st.divider()
        st.markdown("## 📊 Security Analysis Results")

        col1, col2, col3 = st.columns(3)

        with col1:
            st.metric("Risk Score", f"{score}/100")

        with col2:
            st.metric("Threat Level", level)

        with col3:
            st.metric("Links Found", len(urls))

        st.progress(score / 100)

        if score >= 60:
            st.error("🚨 " + verdict)
            st.warning("Avoid clicking links or sharing sensitive information.")
        elif score >= 30:
            st.warning("⚠️ " + verdict)
        else:
            st.success("✅ " + verdict)

        st.markdown("### 🔎 Detected Indicators")

        if findings:
            df = pd.DataFrame(findings)
            st.dataframe(df, use_container_width=True, hide_index=True)
        else:
            st.info("No obvious suspicious indicators were detected.")

        st.markdown("### 🔗 Extracted Links")

        if urls:
            for url in urls:
                st.code(url)
        else:
            st.info("No URLs found in the email.")

        st.markdown("### 🛡️ Security Recommendations")

        recommendations = [
            "Do not share passwords or OTPs through email links.",
            "Verify the sender through an independent trusted channel.",
            "Avoid opening unexpected attachments.",
            "Check website domains carefully before logging in."
        ]

        for item in recommendations:
            st.markdown("✓ " + item)

        st.caption(
            "This is a rule-based preliminary screening tool, "
            "not a guarantee of whether an email is safe. "
            "A low score does not prove an email is legitimate."
        )

# ---------------- FOOTER ----------------

st.divider()

st.markdown(
    "<center>🛡️ <b>PhishGuard</b> | "
    "Cybersecurity Email Protection System</center>",
    unsafe_allow_html=True
)
