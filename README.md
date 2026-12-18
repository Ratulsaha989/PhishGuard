# PhishGuard – Phishing URL Detector

An educational, locally hosted web application that analyzes URL text using transparent heuristic rules. It stores scan reports in SQLite and provides a dashboard, history page, and printable report.

## Features
- QR-code image upload and live camera scanning (browser-side decoding with jsQR)
- Decoded HTTP/HTTPS QR destinations can be sent to the same URL analyzer
- URL syntax validation and parsing
- Explainable rule-based risk scoring (0–100)
- Checks for HTTP, IP-address hosts (including decimal/hex-obfuscated IPs), `@` in authority, non-standard ports, long URLs, many subdomains, whole-word suspicious terms, known URL shorteners, brand impersonation (official-domain allowlist, look-alike/typo spellings, brand in subdomain), risky TLDs, game-scam wording (free robux/cheats/generators), direct installer downloads, punycode, and percent-encoding
- Official domains of well-known brands (Google, Amazon, Steam, Roblox, ...) are not penalised; add more in `BRAND_DOMAINS` in `detector.py`
- Low Risk / Suspicious / High Risk labels
- SQLite scan history
- Responsive dashboard and printable report
- JSON endpoint at `POST /api/scan`
- Health endpoint at `/health`

## Requirements
- Python 3.9+
- macOS, Linux, or Windows

## Run on macOS
Open Terminal in this folder:

```bash
python3 -m venv venv
source venv/bin/activate
python -m pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000 in your browser. QR decoding loads jsQR from jsDelivr, so the browser needs internet access for that library. Camera access works on localhost in modern browsers; image upload is an alternative.

Stop the server with `Control + C`.

## Run tests
With the virtual environment activated:

```bash
python -m unittest discover -s tests -v
```

## Project structure
```text
PhishGuard/
├── app.py
├── detector.py
├── requirements.txt
├── README.md
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── detail.html
│   ├── history.html
│   ├── about.html
│   └── 404.html
├── static/
│   ├── style.css
│   └── script.js
└── tests/
    └── test_detector.py
```

## Risk scoring
The weights are illustrative, manually selected educational heuristics. They are not statistically calibrated probabilities and should be evaluated and adjusted using a labeled dataset before any real-world use.

- 0–24: Low Risk
- 25–49: Suspicious
- 50–100: High Risk

## Important limitations and safe use
- QR codes are decoded locally in the browser; their content is displayed but never automatically opened.
- The QR feature depends on loading jsQR from a CDN; if the CDN is unavailable, QR decoding will not work.
- PhishGuard analyzes the URL string only. It does not visit the URL, follow redirects, fetch page content, check a live certificate, or query a threat-intelligence service.
- A low score is not proof that a URL is safe. False positives and false negatives are possible.
- The project does not execute downloaded content or interact with suspicious sites.
- Use only for education and defensive analysis.
- Before deploying publicly, replace the development secret key, disable debug mode, use a production WSGI server, add CSRF protection and rate limiting, and review privacy/data-retention requirements.


## Changelog (bug-fix release)
- Fixed official sites (google.com, amazon.com, ...) being flagged as brand impersonation.
- Fixed substring false positives (e.g. `supportive.com` matched `support`); keywords now match whole words.
- Brand-in-subdomain tricks such as `paypal.com.evil.tk` now score High Risk.
- Scheme-less input (`example.com`) is analyzed as HTTPS instead of being penalised for HTTP.
- Added obfuscated-IP, risky-TLD, non-standard-port, game-scam and installer-download checks.
- Stricter validation (spaces, bad TLDs, invalid labels) and clear message for `javascript:`/`data:`/`mailto:` URLs.
- SQLite connections are now closed; `/api/scan` handles non-object JSON; debug mode only with `FLASK_DEBUG=1`; secret key via `PHISHGUARD_SECRET_KEY`.
- QR scanner: scheme-less domains are accepted, same image can be re-selected, back-button no longer leaves the Analyze button stuck.

## Deploy on Render
1. Push this folder to a GitHub repository (the `PhishGuard` folder contents must be the repo root).
2. In Render: New + > Web Service > connect the repo.
3. Runtime `Python 3`, Build Command `pip install -r requirements.txt`, Start Command `gunicorn app:app --bind 0.0.0.0:$PORT`.
4. Add environment variable `PHISHGUARD_SECRET_KEY` with any long random string.
5. Deploy. Note: on Render's free plan the disk is temporary, so scan history (SQLite) resets on each redeploy/restart.
