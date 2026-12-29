# SENTINEL 🛡️
### Explainable Email Phishing & Social Engineering Firewall

SENTINEL is a Python-based defensive security tool that analyses suspicious emails, detects phishing indicators, identifies social-engineering tactics, and explains potential threats.

## Features
- Brand impersonation and typosquatting detection.
- Reply-To mismatch detection.
- Suspicious URL and domain analysis.
- Social-engineering tactic detection.
- AI-assisted threat analysis using Google Gemini.
- Interactive Streamlit Threat Dossier.
- JSON report export.

## Tech Stack
Python 3.10+, Streamlit, Google Gemini API, Pydantic, Ollama.

## Installation

```bash
git clone https://github.com/YOUR-USERNAME/phishing-sentinel.git
cd phishing-sentinel
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env