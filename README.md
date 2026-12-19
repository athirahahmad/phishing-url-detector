# Phishing URL Detector

A Python-based web application that analyses website URLs and identifies suspicious characteristics that may indicate phishing attempts.

🔗 **Live Demo:** [Try Phishing URL Detector](https://phishing-url-detector-mnh8gebximjbjwpyz3fspo.streamlit.app/)

## Features

- Analyse website URLs.
- Detect whether HTTPS is enabled.
- Identify URLs containing IP addresses.
- Detect suspicious keywords.
- Identify unusually long URLs.
- Detect recognised URL shortening services.
- Identify suspicious URL characteristics.
- Generate Low, Medium or High risk assessments.
- Display detailed security analysis findings.

## Technologies Used

- Python 3
- Streamlit
- Regular Expressions
- IP Address Validation
- URL Parsing

## Getting Started

1. Clone this repository.
2. Open the project folder.
3. Install the required dependencies:

```bash
pip install -r requirements.txt
```

4. Run the application:

```bash
streamlit run app.py
```

## Project Purpose

This project demonstrates basic cybersecurity concepts related to phishing detection and URL analysis.

It uses rule-based detection techniques to identify suspicious URL characteristics, helping users understand common indicators associated with phishing websites.

**Disclaimer:** This application is an educational tool. Its risk assessment does not guarantee whether a website is safe or malicious.

## Author

Developed as part of a personal cybersecurity learning portfolio.
