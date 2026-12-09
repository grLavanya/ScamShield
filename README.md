# ScamShield

ScamShield is an explainable scam-message analyzer built for Indian SMS, WhatsApp,
and email fraud. It inspects suspicious messages in real time, assigns a 0–100
risk score (`Safe`, `Caution`, or `High Risk`), highlights the exact fraud
indicators and lookalike links triggered, and provides practical next steps
including the National Cyber Crime Helpline (`1930`).

## Why ScamShield

Digital fraud in India relies heavily on urgent social engineering rather than
obvious malware. ScamShield targets the most common attack patterns affecting
everyday users:

- **Fake KYC and Account Suspension Alerts:** Impersonation of SBI, HDFC,
  ICICI, telecom providers, and electricity boards.
- **UPI Collect & Cashback Traps:** Messages tricking users into approving
  collect requests or entering a UPI PIN to receive rewards.
- **Digital Arrest & Law Enforcement Threats:** Fake CBI, TRAI, customs, and
  cyber-crime notices demanding video-call inquiries.
- **OTP, PIN, and Card Harvesting:** Direct requests for OTPs, CVVs, or ATM PINs.
- **Part-Time Task & Prepaid Job Lures:** WhatsApp and Telegram offers
  promising daily payouts for liking videos or rating hotels.
- **Courier & Customs Fee Scams:** Spoofed India Post, BlueDart, and DTDC
  alerts requesting small redelivery payments.

## Architecture & Tech Stack

ScamShield runs as a single-origin FastAPI application serving both the JSON
API and the static HTML5/CSS3/Vanilla JS interface:

- **Backend:** Python 3.12, FastAPI, Pydantic v2, Uvicorn
- **Analysis Pipeline:**
  - `app/services/normalizer.py`: Unicode NFKC folding, Cyrillic/Greek homoglyph
    normalization, zero-width stripping, and phone/email/URL extraction.
  - `app/services/scam_rules.py`: Deterministic Indian scam rule catalog paired
    with negation guards so legitimate RBI/bank advisories are not misflagged.
  - `app/services/url_analyzer.py`: URL shortener detection, raw IP-host checks,
    suspicious TLD flagging, punycode detection, and Levenshtein lookalike
    checks against official Indian bank and government domains.
  - `app/services/scorer.py`: Weighted scoring engine (0–100), verdict banding,
    and tailored safety advice.
  - `app/services/history_store.py`: In-memory privacy-safe repository storing
    SHA-256 fingerprints and digit-masked previews.
- **Frontend:** Plain HTML5, CSS3, and Vanilla JS using safe DOM node APIs.

## Local Setup

Create a virtual environment, install pinned dependencies, and start FastAPI:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

On Windows PowerShell, activate with `.venv\Scripts\Activate.ps1`, then open
`http://127.0.0.1:8000` in your browser. Run the automated test suite with:

```bash
pytest
```

## Docker Deployment

Build and run the production container image on port `8000`:

```bash
docker build -t scamshield:latest .
docker run --rm -p 8000:8000 scamshield:latest
```

## Project Links

- **Demo Video:** [Watch Demo Video](https://drive.google.com/file/d/1ZJK9HCCCBlf_EpuLqUuSErW4M5R809GB/view?usp=sharing)
- **Live Deployed App:** [Live ScamShield Prototype](https://scamshield-ez2e.onrender.com/)
- **LinkedIn Post (tagging COPG Global and Zero Day Arena):**
  [LinkedIn Showcase Post](https://lnkd.in/p/d7Xh3ZNy)
