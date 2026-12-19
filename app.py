import streamlit as st
import re
import ipaddress
from urllib.parse import urlparse

st.set_page_config(
    page_title="Phishing URL Detector",
    page_icon="🔐",
    layout="centered"
)

# Page title
st.title("🔐 Phishing URL Detector")

st.write(
    "Analyse website URLs and identify suspicious characteristics "
    "that may indicate phishing attempts."
)

st.info(
    "This tool uses rule-based analysis. It does not guarantee "
    "whether a website is safe or malicious."
)

# Suspicious keywords
SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "account",
    "password",
    "secure",
    "update",
    "banking",
    "signin",
    "confirm",
    "wallet"
]

# Common URL shorteners
URL_SHORTENERS = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "shorturl.at"
]


def analyse_url(url):

    findings = []
    score = 0

    # Add scheme if missing
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "https://" + url

    parsed = urlparse(url)
    hostname = parsed.hostname or ""

    if parsed.scheme not in ["http", "https"]:
        findings.append("Unsupported URL protocol.")
        score += 3

    # HTTPS check
    if parsed.scheme == "https":
        findings.append("HTTPS is enabled.")
    else:
        findings.append("Website does not use HTTPS.")
        score += 1

    # IP address check
    try:
        ipaddress.ip_address(hostname)
        findings.append("URL uses an IP address instead of a domain name.")
        score += 3
    except ValueError:
        findings.append("URL uses a domain name.")

    # URL length
    if len(url) > 100:
        findings.append("URL is unusually long.")
        score += 2
    else:
        findings.append("URL length appears normal.")

    # Suspicious keywords
    detected_keywords = [
        keyword for keyword in SUSPICIOUS_KEYWORDS
        if keyword in url.lower()
    ]

    if detected_keywords:
        findings.append(
            "Suspicious keywords detected: "
            + ", ".join(detected_keywords)
        )
        score += min(len(detected_keywords), 3)
    else:
        findings.append("No selected suspicious keywords detected.")

    # URL shortener check
    if hostname.lower() in URL_SHORTENERS:
        findings.append("URL uses a recognised URL shortening service.")
        score += 2
    else:
        findings.append("No recognised URL shortener detected.")

    # '@' symbol check
    if "@" in parsed.netloc:
        findings.append("URL contains an @ symbol in its network location.")
        score += 3

    # Hyphen check
    if hostname.count("-") >= 3:
        findings.append("Domain contains multiple hyphens.")
        score += 2
    else:
        findings.append("No excessive hyphens detected.")

    # Risk classification
    if score >= 6:
        risk = "HIGH"
    elif score >= 3:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    return url, score, risk, findings


# User input
st.subheader("Website URL Analysis")

url_input = st.text_input(
    "Enter a website URL:",
    placeholder="Example: https://example.com"
)

if st.button("Analyse URL", use_container_width=True):

    if not url_input.strip():
        st.warning("Please enter a website URL.")

    else:
        try:
            url, score, risk, findings = analyse_url(
                url_input.strip()
            )

            st.divider()

            st.subheader("Analysis Results")

            st.write("**Analysed URL:**")
            st.code(url)

            st.metric("Risk Score", score)

            if risk == "HIGH":
                st.error("🚨 HIGH RISK: Multiple suspicious characteristics detected.")

            elif risk == "MEDIUM":
                st.warning("⚠️ MEDIUM RISK: Some suspicious characteristics detected.")

            else:
                st.success("✅ LOW RISK: Few suspicious characteristics detected.")

            st.subheader("Security Findings")

            for finding in findings:
                st.write("•", finding)

            st.caption(
                "Risk scores are heuristic indicators, not "
                "verified phishing classifications."
            )

        except Exception:
            st.error("Unable to analyse this URL. Please check your input.")


st.divider()

st.subheader("How It Works")

st.write("""
This application analyses URLs using several basic detection techniques:

- HTTPS protocol checking.
- IP address detection.
- Suspicious keyword identification.
- URL length analysis.
- URL shortener detection.
- Suspicious URL character checking.
- Domain hyphen analysis.
""")

st.caption(
    "Cybersecurity Project | Python | Streamlit | Rule-Based Detection"
)
