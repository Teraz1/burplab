# VulnLab - intentionally vulnerable Flask app for Burp Suite demos

This repository contains a small Flask app intentionally designed with insecure patterns
for teaching common web vulnerabilities (XSS, insecure cookies, unsafe file upload, etc.).

## Quickstart
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python vuln_lab_app.py
```

## Warning
This app is intentionally insecure. Do NOT run it on a public-facing host without proper isolation.
