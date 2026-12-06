# LINKGUARD – Advanced URL Security Scanner

**LINKGUARD** is a modular, asynchronous Python 3.11+ cybersecurity tool designed to inspect URLs before opening them. It combines lexical URL structure analysis, phishing and homograph detection, multi-source threat intelligence, SSRF-guarded HTTP redirect tracing, DNS & RDAP domain intelligence, SSL/TLS certificate validation, official domain verification, and a transparent 0–100 risk scoring engine.

- **Tool Name**: LINKGUARD – Advanced URL Security Scanner
- **Version**: 1.0.0
- **Author**: R4Z0R404
- **Python**: 3.11+
- **Platforms**: Windows (CMD / PowerShell), Linux, Kali Linux, Termux (Android)

---

## Key Capabilities

1. **URL Structure Analyzer (`core/url_analyzer.py`)**
   - Detects plain HTTP vs HTTPS, unusually long URLs, embedded credentials (`user:pass@host`), raw/obfuscated IPv4/IPv6 hosts, uncommon ports, deep subdomain nesting, double/excessive URL encoding, Unicode mixed-script homograph attacks, suspicious query parameters, and direct executable/archive extensions.
2. **Phishing & Lookalike Detector (`core/phishing_detector.py`)**
   - Detects typosquatting via Damerau-Levenshtein similarity, Unicode/leet confusable normalization (`paypa1`, Cyrillic `аpple`), deceptive subdomains, phishing keywords (`login`, `verify`, `otp`, `kyc`, `banking`), and high-abuse TLDs.
3. **Malware & Threat Intelligence (`core/threat_checker.py`, `services/`)**
   - Integrates **abuse.ch URLhaus**, **OpenPhish** (cached locally so target URLs are never leaked), **Google Safe Browsing API v4** (optional `GSB_API_KEY`), and **VirusTotal API v3** read-only lookup (optional `VT_API_KEY`).
   - Enforces a **Privacy Guard**: private/internal URLs are never sent to external APIs, and embedded credentials/sensitive query parameters (`token`, `password`, `jwt`, etc.) are stripped/redacted before outbound checks.
   - Explicitly separates `MALICIOUS`, `SUSPICIOUS`, `CLEAN`, `UNKNOWN`, `UNAVAILABLE`, `ERROR`, and `SKIPPED`—never claiming a link is 100% safe based on absence from a database.
4. **Hidden Redirect Analyzer (`core/redirect_analyzer.py`)**
   - Traces HTTP `3xx` redirects and static HTML `<meta http-equiv="refresh">` tags without executing JavaScript or downloading binary files.
   - Enforces strict SSRF and DNS-rebinding protection (validating DNS resolution at every hop and pinning the validated IP).
5. **Domain Intelligence (`core/dns_checker.py`, `core/domain_intel.py`)**
   - Resolves `A`, `AAAA`, `MX`, and `NS` records asynchronously and fetches registrar, creation/expiration dates, and domain age via **RDAP**.
   - Treats newly registered domains as a risk indicator rather than standalone proof of malice.
6. **SSL/TLS Certificate Checker (`core/ssl_checker.py`)**
   - Validates HTTPS certificates over IP-pinned TLS sockets (preventing DNS rebinding), extracting issuer, subject CN, SANs, validity period, expiry, and self-signed/hostname mismatch errors.
7. **Official Website Verification (`core/official_checker.py`, `database/official_domains.json`)**
   - Compares domains against a curated local registry of verified banking, e-wallet, e-commerce, tech, and government domains.
   - Returns `UNKNOWN` (not `FAKE`) when a domain is simply absent from the registry, and flags `IMPERSONATION_SUSPECTED` when lookalike/brand spoofing is detected.
8. **Risk Scoring Engine (`core/risk_engine.py`)**
   - Produces a weighted `0–100` score across five bands:
     - `0–19`: `LOW RISK`
     - `20–39`: `MODERATE RISK`
     - `40–59`: `SUSPICIOUS`
     - `60–79`: `HIGH RISK`
     - `80–100`: `CRITICAL RISK`

---

## Project Structure

```text
LINKGUARD/
├── main.py
├── config.py
├── requirements.txt
├── README.md
├── .env.example
├── .gitignore
├── core/
│   ├── models.py
│   ├── scanner.py
│   ├── url_parser.py
│   ├── url_analyzer.py
│   ├── phishing_detector.py
│   ├── threat_checker.py
│   ├── redirect_analyzer.py
│   ├── domain_intel.py
│   ├── ssl_checker.py
│   ├── dns_checker.py
│   ├── official_checker.py
│   └── risk_engine.py
├── services/
│   ├── urlhaus.py
│   ├── openphish.py
│   ├── virustotal.py
│   └── google_safebrowsing.py
├── interface/
│   ├── banner.py
│   ├── menu.py
│   └── display.py
├── utils/
│   ├── validator.py
│   ├── logger.py
│   ├── storage.py
│   └── helpers.py
├── database/
│   └── official_domains.json
├── output/
│   ├── reports/
│   ├── json/
│   ├── csv/
│   ├── txt/
│   └── history/
└── tests/
    ├── test_url_parser.py
    ├── test_url_analyzer.py
    ├── test_risk_engine.py
    ├── test_validator.py
    └── test_security_suite.py
```

---

## Installation

### Prerequisites
- Python **3.11** or higher
- `pip`

### 1. Windows (PowerShell / CMD)
```powershell
cd path\to\LINKGUARD
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
python main.py
```

### 2. Linux / Kali Linux
```bash
cd path/to/LINKGUARD
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python3 main.py
```

### 3. Termux (Android)
```bash
pkg update && pkg upgrade -y
pkg install python python-cryptography git -y
cd ~/LINKGUARD
pip install -r requirements.txt
cp .env.example .env
python main.py
```

---

## Configuration (`.env`)

All third-party API keys are **optional**. Copy `.env.example` to `.env`:

```env
VT_API_KEY=
GSB_API_KEY=
URLHAUS_AUTH_KEY=
LINKGUARD_SCAN_MODE=passive
LINKGUARD_MAX_CONCURRENCY=5
LINKGUARD_REQUEST_TIMEOUT=10
LINKGUARD_MAX_REDIRECTS=5
LINKGUARD_RETRY_COUNT=2
```

> **Security Note:** Never store real API keys in source code. Non-secret settings edited in Menu `[10] Settings` are stored in `output/config.json`, while API keys remain strictly in `.env` or session RAM.

---

## Usage

### Interactive Terminal Menu
```bash
python main.py
```
Available options:
- `[1]` Scan Single URL (Passive default or Active mode)
- `[2]` Scan Multiple URLs (comma-separated or multi-line, deduplicated)
- `[3]` Scan TXT File (batch processing with progress bar)
- `[4]` Redirect Analysis (SSRF-protected trace)
- `[5]` Domain Intelligence (DNS + RDAP)
- `[6]` SSL/TLS Certificate Checker
- `[7]` Official Website Verification (auto or claimed entity check)
- `[8]` Scan History
- `[9]` Export Report (`TXT`, `CSV`, `JSON`, `HTML`)
- `[10]` Settings
- `[0]` Exit

### CLI Mode
```bash
# Passive scan (default, no direct connection to target web server)
python main.py --url https://example.com --export all

# Active scan (includes SSRF-guarded HTTP redirect & live TLS handshake)
python main.py --url https://example.com --active --export html

# Batch scan from TXT file
python main.py --file targets.txt --passive --export csv
```

---

## Application Security Controls

- **Passive Mode by Default:** Does not initiate direct HTTP/TLS requests to target servers unless Active Mode is explicitly chosen.
- **SSRF & DNS Rebinding Protection:** Blocks localhost, RFC1918 private networks, CGNAT (`100.64.0.0/10`), link-local/cloud metadata IPs (`169.254.169.254`), obfuscated decimal/hex/octal IPs, and validates resolved IPs at every redirect hop using IP-pinned connections.
- **No Active Content Execution:** Never opens a browser, never executes JavaScript, and caps HTML reads at 512 KB without downloading binary payloads.
- **Log & Output Sanitization:** Strips ANSI escape sequences, userinfo credentials, and secret query tokens from logs and exports; HTML output escapes all dynamic values.

---

## Running Tests

```bash
pytest -v
```

---

## Disclaimer

LINKGUARD is an educational and defensive cybersecurity analysis tool. No automated scanner can guarantee 100% safety—absence from threat databases does not prove a URL is benign. Always verify critical links independently and never scan unauthorized targets intrusively.
