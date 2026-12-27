# 🛡️ TrustHire AI – AI-Powered Job Scam Detection Portal

TrustHire AI is a cybersecurity-focused Streamlit application that analyzes job postings, recruiter emails, job links, screenshots, and PDF offer letters to detect employment scams and phishing attempts.

## Key Features

1. **Hybrid AI + Rule Scam Detection**
   - Uses the **Google Gemini API (`google-genai`)** for contextual scam analysis with structured JSON outputs (`gemini-helium` by default).
   - Combines AI analysis with 18+ deterministic threat rules and verbatim evidence extraction from the actual job description.
   - Transparently runs in deterministic heuristic + telemetry mode if `GEMINI_API_KEY` is not configured (never fakes AI output).

2. **3-State Company Verification (`Verified` / `Unverified` / `Suspicious`)**
   - Cross-checks corporate domains via DNS & TLS certificates, public Wikipedia/Wikidata entity records, and brand-impersonation rules.
   - Never flags a legitimate startup or local business as fake merely because its website could not be guessed automatically.

3. **Advanced Email & Safe Passive URL Security**
   - Checks recruiter email syntax, free/disposable providers, MX/SPF DNS records, and brand lookalike domains.
   - Inspects job URLs **passively without opening dangerous links** — detecting SSRF private IPs, URL shorteners, messaging/form traps, suspicious TLDs, punycode homographs, brand typosquatting, and phishing paths.

4. **Screenshot OCR & PDF Document Analysis**
   - Extracts text from uploaded screenshots (PNG, JPG, WEBP) using Gemini Multimodal Vision or Pillow-preprocessed Tesseract OCR.
   - Extracts text from uploaded PDF job descriptions / offer letters (`pypdf`, Gemini Document AI, or built-in fallback) and runs them through the same detection engine.

5. **Real-Data Dashboard, Scan History & PDF Reports**
   - Live Altair charts powered strictly by real scans in `data/scan_history.json` (risk distribution, scam category breakdown, score trend).
   - Searchable & filterable Scan History, Community Scam Reporting (`data/scam_reports.json`), downloadable **PDF** and **TXT** reports, sample job postings, trusted job portals, and **English, Hindi, Telugu, and Tamil** support.

---

## Project Structure

```text
trusthire-ai/
├── app.py                     # Main Streamlit portal & multi-page UI
├── requirements.txt           # Python dependencies
├── .env.example               # Environment variable template
├── modules/
│   ├── ai_engine.py           # Gemini API contextual & multimodal analysis
│   ├── company_verifier.py    # Verified / Unverified / Suspicious verification
│   ├── config.py              # Keyword banks, sample jobs, portals, env loader
│   ├── document_parser.py     # Screenshot OCR & PDF text extraction + validation
│   ├── i18n.py                # English, Hindi, Telugu, Tamil translations
│   ├── report_generator.py    # Downloadable PDF (fpdf2 + fallback) & TXT reports
│   ├── risk_engine.py         # Unified 0-100 scoring & evidence synthesis
│   ├── rule_engine.py         # Deterministic rules & XSS-safe highlighting
│   ├── security_checks.py     # Email DNS/MX/SPF & passive safe URL analysis
│   ├── storage.py             # JSON persistence for history & reports
│   └── ui_styles.py           # Dark navy & electric blue cybersecurity UI theme
└── tests/
    └── test_core.py           # Automated test suite
```

---

## Setup & Installation

### 1. Install Python Dependencies
```bash
cd trusthire-ai
pip install -r requirements.txt
```

*(Optional for offline screenshot OCR when not using Gemini Vision)*: Install [Tesseract-OCR](https://github.com/tesseract-ocr/tesseract) on your system.

### 2. Configure Your Gemini API Key (Recommended for AI Contextual Analysis)
Never hardcode API keys in source files. Set `GEMINI_API_KEY` via environment variable or `.env`:

**Windows PowerShell:**
```powershell
$env:GEMINI_API_KEY="your_gemini_api_key_here"
streamlit run app.py
```

**macOS / Linux:**
```bash
export GEMINI_API_KEY="your_gemini_api_key_here"
streamlit run app.py
```

Or copy `.env.example` to `.env` and set `GEMINI_API_KEY=...` (or enter a temporary session key in the sidebar).

### 3. Run the Application
```bash
streamlit run app.py
```

### 4. Run Automated Tests
```bash
python -m unittest discover -s tests -v
```
