# Email-Threat
## SIH 2026 — AI-Powered Email Threat Detection, GeoLocation and Forensic Intelligence Platform

---

## Project Overview

This platform analyses suspicious emails and provides:
- Email parsing and metadata extraction
- SPF, DKIM and DMARC authentication analysis
- AI-powered phishing and threat detection
- URL extraction and suspicious-link investigation
- Email routing analysis using Received headers
- IP address geolocation and infrastructure intelligence
- An explainable risk score (0–100)
- A downloadable PDF forensic investigation report
- A user-friendly web dashboard

---

## Module 1 — Email Ingestion and Parsing Engine (Complete)

Accepts a `.eml` file and extracts its full contents into a structured
Python dictionary ready for consumption by downstream modules.

### Setup & Virtual Environment (PowerShell)

- Python 3.10 or newer (tested locally on Python 3.14.2; CI verified on Python 3.12)
- Module 1 uses standard library packages only; full platform dependencies (Modules 2–8) are listed in `requirements.txt`.

Create and activate a project virtual environment, then install dependencies:
```powershell
python --version
python -m venv .venv
.\.venv\Scripts\Activate.ps1
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

> **Optional Offline GeoIP:** To enable offline country/region/city lookups in Module 4, install `geoip2>=4.8.0` and provide a local MaxMind GeoLite2 City `.mmdb` file path in configuration or the dashboard sidebar.

---

### Repository Structure

```
Email-Threat/
├── src/
│   ├── __init__.py            ← Package entrypoint exporting public APIs
│   ├── email_parser.py        ← Module 1: Email parser & attachment extractor
│   ├── auth_verifier.py       ← Module 2: SPF, DKIM, DMARC verifier
│   ├── url_analyzer.py        ← Module 3: URL threat analysis engine
│   ├── routing_analyzer.py    ← Module 4: Routing & GeoIP engine
│   ├── ai_text_analyzer.py    ← Module 5: AI phishing & scam-text classifier
│   ├── bec_analyzer.py        ← Phase 4B: Offline BEC & social-engineering engine
│   ├── risk_scorer.py         ← Module 6: Evidence-based five-pillar risk scorer
│   ├── report_generator.py    ← Module 7: PDF forensic intelligence report generator
│   └── dashboard_pipeline.py  ← Module 8: Pipeline orchestrator for interactive UI
├── tests/
│   ├── __init__.py
│   ├── test_email_parser.py   ← Module 1 tests
│   ├── test_auth_verifier.py  ← Module 2 tests
│   ├── test_url_analyzer.py   ← Module 3 tests
│   ├── test_routing_analyzer.py ← Module 4 tests
│   ├── test_ai_text_analyzer.py ← Module 5 tests
│   ├── test_bec_analyzer.py   ← Phase 4B: BEC detection & corroboration tests
│   ├── test_risk_scorer.py    ← Module 6 tests
│   ├── test_report_generator.py ← Module 7 tests
│   ├── test_dashboard_pipeline.py ← Module 8 tests: Pipeline orchestrator
│   └── test_dashboard_ui.py   ← Module 8 tests: UI & PDF export integration
├── docs/
│   └── PS26106_COMPLIANCE.md  ← Requirement traceability & audit boundary record
├── scripts/
│   └── verify.ps1             ← Offline test + Git whitespace/status verification script
├── samples/
│   ├── plain_text.eml         ← Synthetic plain-text sample
│   ├── multipart.eml          ← Synthetic multipart (text + HTML) sample
│   ├── phishing_sample.eml    ← Synthetic phishing-style sample
│   ├── dkim_signed.eml        ← Synthetic DKIM-signed sample
│   ├── bec_gift_card_demo.eml ← Synthetic executive gift-card BEC demo fixture
│   └── attachment_mismatch_demo.eml ← Synthetic benign payload .js MIME-mismatch demo fixture
├── reports/                   ← Generated PDF forensic investigation reports
├── demo_report.py             ← Module 7 runnable CLI PDF demonstration
├── app.py                     ← Module 8 Streamlit forensic intelligence dashboard
├── requirements.txt
├── README.md
└── gautham.txt                ← Team test file (untouched)
```

---

### Running the Parser (Quick Demo)

Open PowerShell, navigate to the project root, then run:

```powershell
cd "C:\Users\hansi\OneDrive\Desktop\Email-Threat\Email-Threat"

python -c "
import json, sys
sys.path.insert(0, '.')
from src.email_parser import parse_email_file

result = parse_email_file('samples/plain_text.eml')
print('Subject :', result['email_metadata']['subject'])
print('From    :', result['email_metadata']['from'])
print('URLs    :', len(result['urls']))
print('Warnings:', result['parse_warnings'])
print('Errors  :', result['errors'])
"
```

To see the full JSON output:

```powershell
python -c "
import json, sys
sys.path.insert(0, '.')
from src.email_parser import parse_email_file
result = parse_email_file('samples/phishing_sample.eml')
print(json.dumps(result, indent=2))
" | more
```

---

### Running the Automated Tests

```powershell
cd "C:\Users\hansi\OneDrive\Desktop\Email-Threat\Email-Threat"

# Run all tests with verbose output (recommended)
python -m unittest discover -s tests -v

# Run tests and show only failures
python -m unittest discover -s tests

# Run a single test class
python -m unittest tests.test_email_parser.TestPlainTextEmail -v
```

Expected output (all tests passing):
```
test_date_extracted (tests.test_email_parser.TestPlainTextEmail) ... ok
test_file_metadata (tests.test_email_parser.TestPlainTextEmail) ... ok
...
Ran 42 tests in 0.XXXs
OK
```

---

### Output Structure

`parse_email_file(path)` always returns a dictionary with these keys:

| Key                      | Type          | Description |
|--------------------------|---------------|-------------|
| `file_metadata`          | dict          | Filename, size, parse timestamp |
| `email_metadata`         | dict          | From, To, Cc, Subject, Date, etc. |
| `headers`                | dict          | All raw headers in original order |
| `received_headers`       | list[str]     | Routing hops (first = most recent) |
| `authentication_headers` | dict          | SPF, DKIM, DMARC evidence |
| `body`                   | dict          | `plain_text` and `html` content |
| `urls`                   | list[dict]    | Extracted URLs (never visited) |
| `parse_warnings`         | list[str]     | Non-fatal issues |
| `errors`                 | list[str]     | Fatal issues (parser stopped early) |

---

### Security Guarantees (Module 1)

- URLs are **extracted for analysis only** — never visited or opened
- Attachments are **identified but never executed**
- HTML is **extracted as raw text** — never rendered in a browser
- **Zero network requests** are made by any function in this module
- Email data is **never transmitted** to external services

---

### Known Limitations (Module 1)

1. SPF, DKIM and DMARC headers are **extracted as-is** — live DNS verification
   is not performed (that is Module 2's responsibility).
2. Attachments are detected and skipped — their contents are not read or analysed.
3. Nested multipart structures are walked correctly, but only the first
   `text/plain` and first `text/html` part are returned.
4. The maximum accepted file size is 25 MB.

---

## Module 2 — SPF, DKIM and DMARC Authentication Verification (Complete)

Performs rigorous email authentication analysis implementing a **Three-Layer Evidence Model** with **local-first hybrid DNS control (`allow_live_dns=False` by default)**:
1. **Layer 1: Observed Evidence (Untrusted)** — Preserves raw header claims (`Received-SPF`, `Authentication-Results`, `Return-Path`) exactly as recorded by original receiving systems without treating them as verified facts.
2. **Layer 2: Independently Verified Checks (Opt-In DNS)**:
   - **DKIM**: Cryptographic signature verification using `dkimpy` against the email's original, un-decoded bytes. When `allow_live_dns=False` (default), public-key DNS retrieval is skipped (`not_checked`) unless an offline resolver/fixture is provided.
   - **SPF**: DNS TXT record retrieval only when `allow_live_dns=True` (otherwise `not_checked`). Explicitly documents that SPF mechanism evaluation (`include`, `redirect`, `ip4`, `mx`, etc.) cannot be performed on uploaded `.eml` files without a delivery-time connecting IP. `independent_result` is always `not_checked`.
   - **DMARC**: RFC 7489 DNS policy lookup (only when `allow_live_dns=True`, otherwise `not_checked`), structural tag-value parsing, Public Suffix List (PSL)-aware organizational domain alignment via `tldextract` (bundled offline snapshot), and fallback to organizational domain if a subdomain publishes no policy.
3. **Layer 3: Derived Conclusions**: Clear policy verdicts (`not_checked`, `pass`, `indeterminate`, `none`, `temperror`, `permerror`). Because SPF cannot be independently evaluated from an uploaded file, DMARC never emits `fail` (failure of both SPF and DKIM is required to declare DMARC failure).

### Dependencies

```
dnspython>=2.6.0
dkimpy>=1.1.8
tldextract>=5.1.0
```

Install via the project virtual environment:
```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

---

### Running the Verifier (Quick Demo)

```powershell
python -c "
import sys, json
sys.path.insert(0, '.')
from src.email_parser import parse_email_file
from src.auth_verifier import verify_authentication

sample = 'samples/dkim_signed.eml'
with open(sample, 'rb') as f:
    raw_bytes = f.read()

parsed = parse_email_file(sample)
report = verify_authentication(parsed, raw_bytes)

print('Overall Result :', report['overall_result'])
print('Summary        :', report['summary'])
print('DKIM Overall   :', report['dkim']['overall_result'])
print('SPF Independent:', report['spf']['independent_result'])
print('DMARC Result   :', report['dmarc']['result'])
"
```

---

### Running Individual Module Test Suites

All tests run locally and offline by default (`allow_live_dns=False`, `local_files_only=True`):

```powershell
# Run the complete offline test suite across all modules
.\.venv\Scripts\python.exe -m unittest discover -s tests -v

# Run only Module 5 AI text classification tests
.\.venv\Scripts\python.exe -m unittest tests.test_ai_text_analyzer -v

# Run only Module 4 routing and geolocation tests
.\.venv\Scripts\python.exe -m unittest tests.test_routing_analyzer -v

# Run only Module 3 URL analysis tests
.\.venv\Scripts\python.exe -m unittest tests.test_url_analyzer -v

# Run only Module 2 authentication tests
.\.venv\Scripts\python.exe -m unittest tests.test_auth_verifier -v

# Run only Module 1 parser tests
.\.venv\Scripts\python.exe -m unittest tests.test_email_parser -v
```

---

## Module 3 — URL Threat Analysis Engine (Complete)

Performs comprehensive static, heuristic, lexical, and structural analysis on URLs extracted from emails, with **strict offline safety guarantees**.

### Core Features & Heuristics Evaluated

1. **Syntax & Component Extraction**: Protocol scheme, hostname, port, path, query parameters, fragment.
2. **IP Address Literals**: Identifies direct IPv4 and IPv6 host literals, categorized by scope (global/public, private, loopback, reserved), plus integer/dword obfuscation.
3. **Embedded Authority Credentials**: Detects deceptive `user:pass@host` or `brand.com@attacker.com` patterns; masks sensitive passwords in normalized logs.
4. **Punycode & IDN Homographs**: Flags `xn--` Punycode domains and detects non-Latin scripts (Cyrillic, Greek, etc.) visually mimicking ASCII characters.
5. **Brand Spoofing & Deceptive Subdomains**: Detects high-profile brand names (PayPal, Microsoft, Google, Apple, etc.) or pseudo-TLDs embedded in subdomains on unrelated organizational domains, including leetspeak typosquatting (e.g. `paypa1-restore`).
6. **Excessive Subdomain Depth**: Flags deep subdomain structures (>= 4 levels) typical of bulletproof infrastructure.
7. **Known URL Shorteners**: Identifies URL shortening domains (`bit.ly`, `tinyurl.com`, `t.co`, etc.) that mask actual destinations.
8. **Payload File Extensions**: Flags direct download paths pointing to executables, scripts, or archives (`.exe`, `.scr`, `.bat`, `.iso`, `.zip`, `.apk`, etc.).
9. **Path Traversal & Obfuscation**: Detects directory traversal sequences (`../`, `..%2f`), null-byte injection (`%00`), and double percent-encoding (`%25`).
10. **High-Risk TLDs**: Flags disposable domains under high-abuse TLDs (`.xyz`, `.top`, `.buzz`, etc.).
11. **Scheme Analysis**: Flags executable/dangerous URI schemes (`javascript:`, `data:`, `file:`) with critical severity. Notes insecure plaintext HTTP transport (without treating HTTP alone as proof of malice).

### Security & Forensic Invariants

- **Zero Network Access**: Never opens, visits, crawls, or resolves DNS for any URL. Completely immune to token triggering, CSRF, or tracking-pixel activation.
- **Original Evidence Preservation**: Preserves the original raw URL unmodified for forensic records.
- **Safe Defanging**: Automatically generates human-safe representations (e.g., `hxxps://example[.]com/login`).
- **Bounded Scoring**: Produces an explainable heuristic risk score strictly bounded between 0 and 100 (`none`: 0, `low`: 1–29, `medium`: 30–69, `high`: 70–89, `critical`: 90–100).
- **Transparent Threat Intelligence Reporting**: Explicitly reports external reputation status as `not_checked` rather than falsely declaring URLs "safe".

---

### Running the URL Analyzer (Quick Demo)

```powershell
python -c "
import sys, json
sys.path.insert(0, '.')
from src.email_parser import parse_email_file
from src.url_analyzer import analyze_urls

# Parse email and pass directly to the URL analyzer
parsed = parse_email_file('samples/phishing_sample.eml')
url_report = analyze_urls(parsed)

print('Total URLs Analyzed   :', url_report['total_urls_analyzed'])
print('Max URL Risk Score    :', url_report['max_risk_score'])
print('Overall Risk Level    :', url_report['overall_url_risk_level'])
print('High-Risk URL Count   :', url_report['high_risk_url_count'])
print('Summary               :', url_report['summary'])
print('\nIndividual URL Findings:')
for item in url_report['results']:
    print(f'  [{item[\"risk_level\"].upper()}] {item[\"defanged_url\"]}')
    for ind in item['indicators']:
        print(f'     - {ind[\"title\"]} (+{ind[\"score_contribution\"]})')
"
```

---

## Module 4 — Email Routing Analysis and IP Geolocation Engine (Complete)

Performs forensic hop-by-hop analysis of `Received` headers, classifies candidate IP address scopes, enforces explicit trust boundaries, models chronological routes, and integrates an offline, decoupled IP geolocation provider.

### Core Features & Analysis Capabilities

1. **Header Parsing & Normalization**:
   - Parses unfolded, folded, and multi-line `Received` headers.
   - Extracts routing clauses: `from_host`, `by_host`, `protocol` (`with`), queue/message ID (`id`), recipient (`for`).
   - Extracts RFC 2822 timestamps with pattern fallback for malformed headers lacking semicolons.
   - Preserves original raw header text verbatim as forensic evidence.
2. **Evidence & Trust Boundaries**:
   - Solves the core forensic problem: **Received headers can be forged or prepended by attackers**.
   - Assigns explicit trust labels:
     - `verified_by_configured_source`: Hops recorded directly by your configured trusted receiving mail servers.
     - `untrusted_header_claim`: Hops reported by upstream, external, or unknown relays.
     - `parsed_but_unverified`: Hops successfully parsed when no trusted boundary configuration is supplied.
     - `not_checked`: Evidence or lookups that were not verified.
   - Never assumes the earliest IP found is the sender's authentic originating IP.
3. **Candidate IP Extraction & Classification**:
   - Scans and extracts bracketed and bare IPv4 and IPv6 addresses across all hops.
   - Uses standard-library `ipaddress` to strictly classify:
     - Global / Public routable IPs
     - Private networks (RFC 1918: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)
     - Loopback (`127.0.0.0/8`, `::1`)
     - Link-Local (`169.254.0.0/16`, `fe80::/10`)
     - Multicast (`224.0.0.0/4`, `ff00::/8`)
     - Reserved & documentation networks (e.g. RFC 5737 `TEST-NET`)
   - Deduplicates repeated IPs while preserving occurrences and hop associations.
   - **Strict Privacy & Safety Rule**: Private, loopback, link-local, multicast, reserved, and invalid IPs are **never** submitted to any geolocation provider.
4. **Decoupled Offline Geolocation Provider Interface**:
   - `BaseGeoLocationProvider`: Abstract base class allowing modular provider implementations.
   - `OfflineGeoIPProvider`: Supports offline MaxMind GeoLite2 City databases (`.mmdb`).
     - **Zero Automatic Downloads**: Never downloads databases automatically.
     - **Zero External API Calls**: Does not transmit email headers or IPs across the Internet.
     - **Graceful Degradation**: If no database path is configured or `geoip2` is not installed, marks lookups as `not_checked` with an informative reason rather than crashing or inventing data.
   - `MockGeoIPProvider`: In-memory mock provider enabling deterministic, zero-network unit testing.
5. **Route Order vs Chronological Order**:
   - Maintains document/header order (Hop 0 = recipient/newest MTA).
   - Reconstructs chronological route order (oldest timestamp first to newest last).
   - Flags ordering ambiguities and notes when timestamps are missing or malformed.
6. **Forensic Distinction (Mail Server Geolocation vs Human Location)**:
   - Geolocation coordinates indicate the hosting facility or data center of the relaying mail server.
   - Mail servers, corporate gateways, VPNs, cloud services, and webmail interfaces regularly relay mail from different regions than where the author physically resides.

---

### Running the Routing Analyzer (Quick Demo)

```powershell
python -c "
import sys
sys.path.insert(0, '.')
from src.email_parser import parse_email_file
from src.routing_analyzer import analyze_email_routing

parsed = parse_email_file('samples/phishing_sample.eml')
config = {'trusted_hosts': ['mx.example-victim.com']}
report = analyze_email_routing(parsed, config=config)

print('Total Hops Analyzed   :', len(report['hops']))
print('Trusted Hops Count    :', report['trust_analysis']['trusted_hops_count'])
print('Untrusted Hops Count  :', report['trust_analysis']['untrusted_hops_count'])
print('Trust Summary         :', report['trust_analysis']['summary'])
print('Route Order (Header)  :', report['route_order']['header_order'])
print('Route Order (Chrono)  :', report['route_order']['chronological_order'])
print('\nHop Details:')
for h in report['hops']:
    idx = h['index']
    trust = h['trust_label']
    f_h = h['from_host']
    b_h = h['by_host']
    print(f'  Hop {idx}: [{trust}] from {f_h} by {b_h}')

print('\nUnique IP Classifications:')
for ip in report['unique_ips']:
    ip_addr = ip['ip']
    label = ip['ip_type_label']
    elig = ip['is_eligible_for_geolocation']
    print(f'  IP: {ip_addr} ({label}) -> Eligible for GeoIP: {elig}')
"
```

---

## Module 5 — AI-Based Phishing and Scam-Text Classification Engine (Complete)

Performs deep textual classification of email subject lines and body text using fine-tuned sequence classification transformer models.

### Core Features & Design Principles

1. **Transformer-Based Architecture**:
   - Default Model: `aamoshdahal/email-phishing-distilbert-finetuned` (lightweight, high-speed DistilBERT sequence classifier).
   - Evaluates combined email context (`Subject: <subject>\n\n<body>`) as optimized during fine-tuning.
   - Enforces configurable context limits (`max_length=512` tokens) with explicit truncation detection and warnings.
2. **Verified Label Mapping Evidence**:
   - Solves the ambiguity of `LABEL_0` and `LABEL_1`:
     - The model's `config.json` lacks explicit `id2label` fields, causing Hugging Face Transformers to emit default synthetic labels (`LABEL_0`, `LABEL_1`).
     - Analysis of the author's published model card documentation (README.md) verified the exact training label encoding:
       - **Index 0 (`LABEL_0`) = `legitimate`**
       - **Index 1 (`LABEL_1`) = `phishing`**
   - Unmapped or unverified labels (e.g. multi-class models or missing configurations) are strictly marked `semantic_verdict = "unknown"` and `interpretation_status = "unverified_label_mapping"` rather than guessed.
3. **Decoupled Raw & Semantic Outputs**:
   - Preserves raw model output (`predicted_index`, `raw_label`, `confidence`, `probabilities` dictionary) completely separate from semantic interpretation.
4. **Calibrated Confidence Disclaimer**:
   - Explicitly notes that model softmax confidence represents statistical training distribution probability, **not** a calibrated probability of real-world maliciousness.
5. **Graceful Degradation & Local-Only Default**:
   - Model loading defaults to `local_files_only=True` (`allow_model_download=False`), so Weights are loaded strictly from local cache without contacting Hugging Face Hub unless explicitly authorized per session.
   - In environments without `torch`/`transformers` installed or without cached weights, the engine reports `analysis_status = "unavailable"` and `semantic_verdict = "unknown"` without fabricating predictions.
   - All automated unit tests run completely offline without downloading models.
6. **Thread-Safe In-Memory Caching**:
   - Prevents expensive re-loading of model weights on every email via a thread-safe singleton cache (`_MODEL_CACHE`) with an explicit cache clearing utility (`clear_model_cache()`).

---

### Running the AI Text Analyzer (Quick Demo)

#### Demo A: Real Environment Check (Reports Unavailable Gracefully if PyTorch is not yet installed)
```powershell
python -c "
import sys
sys.path.insert(0, '.')
from src.email_parser import parse_email_file
from src.ai_text_analyzer import analyze_email_text

parsed = parse_email_file('samples/phishing_sample.eml')
report = analyze_email_text(parsed)

print('Analysis Status      :', report['analysis_status'])
print('Model Status         :', report['model_metadata']['model_status'])
print('Semantic Verdict     :', report['classification']['semantic_verdict'])
print('Interpretation Status:', report['classification']['interpretation_status'])
print('Risk Indication      :', report['risk_indication'])
print('Warnings             :', report['warnings'])
"
```

#### Demo B: Mocked/Simulated Model Run (Demonstrating Verified Classification)
```powershell
python -c "
import sys
sys.path.insert(0, '.')
from src.email_parser import parse_email_file
from src.ai_text_analyzer import analyze_email_text

parsed = parse_email_file('samples/phishing_sample.eml')

# Simulated model classifier output
mock_classifier = lambda text: {
    'predicted_index': 1,
    'raw_label': 'LABEL_1',
    'confidence': 0.9942,
    'probabilities': {'LABEL_0': 0.0058, 'LABEL_1': 0.9942},
    'is_truncated': False
}

report = analyze_email_text(parsed, config={'custom_classifier': mock_classifier})

print('Analysis Status      :', report['analysis_status'])
print('Model Status         :', report['model_metadata']['model_status'])
print('Raw Model Label      :', report['raw_model_output']['raw_label'])
print('Raw Confidence       :', report['raw_model_output']['confidence'])
print('Semantic Verdict     :', report['classification']['semantic_verdict'])
print('Interpretation Status:', report['classification']['interpretation_status'])
print('Mapping Evidence     :', report['classification']['mapping_evidence'])
print('Risk Indication      :', report['risk_indication'])
print('Subject Extracted    :', report['text_extracted']['subject'])
print('Body Preview         :', report['text_extracted']['body_preview'][:80])
"
```

---

## Module 6 — Evidence-Based Email Risk Scoring Engine (Complete)

Synthesizes, cross-correlates, and aggregates forensic findings across Modules 1 through 5 into a unified, explainable, bounded email threat assessment.

### Five-Pillar Evidence Architecture

| Pillar | Focus | Maximum Weight Budget | Key Indicators Evaluated |
|---|---|---|---|
| **Pillar 1: Identity & Authentication** | Modules 1 & 2 | **35 points** | Display-name brand impersonation, Return-Path domain mismatch, DKIM signature failure, DMARC policy failure, and sender spoofing. |
| **Pillar 2: URL & Link Threat Heuristics** | Module 3 | **35 points** | Subdomain brand deception, credential authority embedding, dangerous URI schemes (`javascript:`, `data:`), executable downloads (`.exe`, `.scr`), path traversal, homoglyphs, and high-abuse TLDs. Includes diminishing returns for repeated indicators. |
| **Pillar 3: AI Textual Phishing Intent** | Module 5 | **25 points** | Deep semantic classification via `aamoshdahal/email-phishing-distilbert-finetuned` evaluating subject + body (with HTML fallback) weighted by softmax confidence, paired with statistical caveats. |
| **Pillar 4: Transport & Routing Anomalies** | Module 4 | **15 points** | Relay hops, loop conditions, and chronological order inconsistencies. Public/foreign IPs are strictly neutral (0 points). |
| **Pillar 5: Attachment Threats & Payloads** | Module 1 → 6 | **35 points** | Metadata-only checks: executable/script/macro extensions flagged via filename-extension and MIME rules, double-extension deception, MIME mismatches, and decoding defects (payload contents are not inspected, executed, or antivirus-scanned). |

### Core Scoring Formula & Principles

1. **Strict Range Bounding**:
   $$\text{Final Risk Score} \in [0, 100]$$
2. **Correlated Evidence Dampening**:
   Multiple occurrences of the same underlying indicator class are scaled using `DIMINISHING_RETURNS_SCALE = (1.0, 1.3, 1.5)` ($1.0\times$ for the 1st occurrence, $1.3\times$ cumulative [$+0.3\times$] for the 2nd, and capped at $1.5\times$ cumulative [$+0.2\times$ beyond the 2nd] for 3 or more occurrences), then capped at the pillar's budget ceiling.
3. **Single-Signal Safeguard**:
   An isolated low-severity heuristic indicator (such as an unfamiliar TLD or single shortened link alone) is capped at a maximum score of 25 (Low risk) to prevent false positives without independent corroboration.
4. **Cross-Vector Synergy Bonus**:
   When multiple independent pillars simultaneously detect significant threats ($\ge 15$ points each, such as identity spoofing + phishing URL + AI phishing intent), a synergy bonus of $+10$ points is applied to reflect cross-vector coordination.
5. **Cryptographic Authentication Mitigations vs. Benign Heuristics**:
   Verified cryptographic authentication passes (`AUTH_DKIM_PASS`, `AUTH_DMARC_PASS`) and non-cryptographic benign heuristic signals (`URL_ALL_CLEAN`, `AI_LEGITIMATE_CONTENT_PREDICTION`) are tracked separately under positive signal mitigations (up to $-28$ total points) so non-cryptographic clean heuristics are never misrepresented as cryptographic proof. Mitigations are automatically disabled if a critical dangerous-extension, dangerous URI scheme, or unmitigatable threat floor is triggered.
6. **Honest Absence of Evidence**:
   Missing or unverified checks (`not_checked` SPF, absent GeoLite2 database, unavailable AI model, zero URLs, private routing hops) are strictly **0 points (NEUTRAL)** and never penalize the score.

### Orthogonal BEC Behavioral Layer (`src/bec_analyzer.py`)

Alongside the deterministic five-pillar composite score, `src/bec_analyzer.py::analyze_bec_indicators` evaluates nine explainable offline BEC and social-engineering rule families (`BEC_EXEC_TITLE_EXTERNAL_DOMAIN`, `BEC_LOOKALIKE_SENDER_DOMAIN`, `BEC_GIFT_CARD_PURCHASE_SCAM`, `BEC_PAYMENT_DIVERSION_REQUEST`, `BEC_VERIFICATION_BYPASS_PLEA`, `BEC_SECRECY_CONFIDENTIALITY_FRAMING`, `BEC_COERCIVE_URGENCY_PRESSURE`, `BEC_REPLY_TO_DIVERGENCE_CONTEXT`, `BEC_THREAD_PREFIX_SPOOFING`) using independent corroboration and false-positive safeguards.
- **Zero Composite Score Coupling**: BEC risk (`none`, `low`, `medium`, `high`, `unavailable`) never adds points to the five-pillar 0–100 composite score and never becomes a sixth pillar.
- **Independent Escalation**: `escalation_recommended` can flag `HIGH` or `MEDIUM` social-engineering risk even when technical five-pillar indicators yield a low composite score.
- **Explicit Trusted Domains**: Lookalike and executive domain checks accept explicit `trusted_org_domains` configuration only and never infer trusted domains from email recipients (`To`/`Cc`).

### Risk Level Thresholds

- **0 – 19**: `none` (Minimal or No Threat Detected)
- **20 – 39**: `low` (Low Risk — Minor Informational Anomalies)
- **40 – 69**: `medium` (Medium Risk — Suspicious Indicators Present)
- **70 – 89**: `high` (High Risk — Phishing or Identity Spoofing Detected)
- **90 – 100**: `critical` (Critical Threat — Severe Phishing or Malicious Payload)

---

### Running Module 6 (Quick Demo)

```powershell
.\.venv\Scripts\python.exe -c "
import json, sys
sys.path.insert(0, '.')
from src.email_parser import parse_email_file
from src.url_analyzer import analyze_urls
from src.routing_analyzer import analyze_email_routing
from src.ai_text_analyzer import analyze_email_text
from src.risk_scorer import calculate_email_risk

# 1. Parse email
parsed = parse_email_file('samples/phishing_sample.eml')

# 2. Run analysis modules
urls = analyze_urls(parsed.get('urls', []))
routing = analyze_email_routing(parsed.get('received_headers', []))
ai = analyze_email_text(parsed)

# 3. Calculate unified risk score
risk = calculate_email_risk(
    parsed_email=parsed,
    url_result=urls,
    routing_result=routing,
    ai_result=ai
)

print('=== EMAIL THREAT RISK ASSESSMENT ===')
print('Analysis Status     :', risk['analysis_status'])
print('Composite Risk Score:', str(risk['risk_score']) + '/100 (' + risk['risk_level'].upper() + ')')
print('Verdict Title       :', risk['verdict_title'])
print('Summary             :', risk['summary'])
print('\nPillar Scores:')
for p_name, p_data in risk['pillar_scores'].items():
    print('  -', p_name, ':', p_data['score'], '/', p_data['max_possible'], '(status: ' + p_data['status'] + ')')
print('\nTop Evidence Findings:')
for ev in risk['evidence']:
    print('  * [' + ev['severity'].upper() + '] ' + ev['title'] + ' (+' + str(ev['score_contribution']) + ' pts)')
print('\nRecommended Actions:')
for rec in risk['recommended_actions']:
    print('  >', rec)
"
```

---

---

## Module 7 — PDF Forensic Report Generation Engine (Complete)

Transforms already-computed multi-modular analysis outputs (Modules 1 through 6) into an executive-ready, print-friendly, mathematically auditable PDF forensic report using ReportLab Platypus.

### Forensic Document Architecture & Visual Palette

The generated PDF adheres to modern, professional cybersecurity design guidelines:
- **Palette**: Deep slate and navy primary tones (`#0f172a`, `#1e293b`) with high-contrast, curated risk badges (`critical` red, `high` orange, `medium` amber, `low` blue, `none` green).
- **Two-Pass Dynamic Numbered Canvas**: Employs a custom `NumberedCanvas` to calculate total pages dynamically, stamping running headers and accurate `Page X of Y` footers across documents of any length.
- **Defensive Cell Geometry**: All table cells are wrapped in constrained `Paragraph` flowables with explicit column widths to prevent page-margin clipping or layout distortion.
- **Repeatable Table Headers**: Long tables (such as URL findings and evidence ledgers) repeat column headers across page breaks for continuous readability.

### Report Sections & Forensic Elements

1. **Header & Case Identification**: Unique per-artifact Case/Reference identifier (`CASE-YYYYMMDD-HHMMSS-<SHA8>` or analyst override), RFC 3339 generation timestamp, engine version, and visual Composite Threat Score banner.
2. **Executive Forensic Summary**: Composite threat verdict, AI semantic confidence box, indicator-discrepancy notice when applicable, and independent **Page 1 BEC Assessment Callout** when BEC risk is `HIGH`, `MEDIUM`, or `UNAVAILABLE`.
3. **1. Email Artifact & Message Metadata**: Subject, From, Return-Path, To, Message-ID, Date, artifact size, and a static file-integrity SHA-256 hash (explicitly noting hashes validate file integrity, not sender identity).
4. **2. Five-Pillar Threat Vector Breakdown**: Budget allocation table displaying capped scores, budget caps (`35/35/25/15/35`), pre-cap dampened points, cap reductions, and signal counts for all five pillars.
5. **3. Sender Authentication Forensics**: Detailed SPF, DKIM, DMARC, display-name impersonation, Return-Path, and Reply-To header divergence status table (`dns_policy.raw_record` when retrieved, `not_checked` when live DNS is disabled, and explicit distinction between passive policy lookup and delivery-time SPF validation).
6. **4. Suspicious URL & Link Threat Heuristics & Normalization**: Defanged target links (`hxxp://`), heuristic flags, severity levels, standalone vs. normalized pillar reconciliation, and `not_checked` external threat intelligence notice.
7. **4B. File Attachment Evidence & Forensic Heuristics**: Metadata-only attachment table (filename, sanitized name, declared MIME type, payload size, SHA-256 digest, extension audit, double-extension check, MIME consistency, decoding integrity) with explicit non-execution and non-AV caveats.
8. **5. Email Routing & Network Topology Forensics**: Relay hop table with RFC IP scopes (public, RFC 1918 private, documentation, loopback), trust labels, and `unique_ips` GeoIP status (`not_checked` when offline/unconfigured, zero simulated coordinates).
9. **6. AI Semantic & Phishing Intent Classification**: Semantic verdict, model architecture, internal softmax confidence, execution status, and mandatory uncalibrated-probability caveat.
10. **6B. Business Email Compromise (BEC) Analysis**: Independent behavioral assessment explicitly scoped outside the composite score, detailing status, risk level, escalation recommendation, detected patterns, triggered rules, corroborated evidence groups, domain-level identity observations, contextual modifiers, limitations, and redacted `local@domain` email PII (`[redacted]@domain`). Reports `UNAVAILABLE` or `NOT PROVIDED / UNAVAILABLE` cleanly without implying safety.
11. **7. Evidence Ledger & Reconciliation Status**: Complete accounting ledger showing raw points, occurrence counts, multi-occurrence dampening adjustments, pillar cap adjustments, and mathematical audit trail.
12. **8. Forensic Limitations & Incident Response Playbook**: Unverified checks and actionable SOC triage steps.
13. **9. Extracted Message Body Excerpt (Inert Text Snippet)**: Safely bounded monospace excerpt clearly labeled as untrusted email content.

### Privacy & Anti-Tampering Safeguards

- **Zero Outbound Sockets**: Report compilation is 100% offline. It makes zero HTTP requests, visits zero URLs, and runs zero scripts.
- **XML/HTML Entity Neutralization**: All email-derived text (subjects, senders, headers, body excerpts, URLs) is escaped via `html.escape` to neutralize `<script>`, `<img>`, and raw markup before ReportLab compilation.
- **Defanged Links**: URLs are rendered with defanged schemes (`hxxp://`, `hxxps://`) to prevent accidental clicks or URL execution.
- **No Legal Overclaiming**: Clear running footers disclaim certified chain-of-custody or legal admissibility guarantees.

---

### Running Module 7 Demonstration Script

To run the complete end-to-end pipeline on `samples/phishing_sample.eml` and generate the forensic PDF report:

```powershell
.\.venv\Scripts\python.exe demo_report.py
```

**Expected Output:**
```
========================================================================
SIH 2026 — AI-POWERED EMAIL THREAT DETECTION PLATFORM
MODULE 7 DEMONSTRATION: PDF FORENSIC REPORT GENERATION
========================================================================

[Step 1/7] Ingesting & Parsing Email Artifact: samples/phishing_sample.eml ...
  * Extracted Subject : URGENT: Your PayPal account has been suspended
  * Extracted Sender  : "PayPal Security Team" <security@paypa1-secure.totally-not-evil.com>
  * Extracted URLs    : 4 link(s)

[Step 2/7] Verifying Sender Authentication (SPF, DKIM, DMARC) ...
  * SPF Independent   : not_checked
  * DKIM Status       : none
  * DMARC Result      : none

[Step 3/7] Analyzing URL & Link Threat Heuristics ...
  * URLs Analyzed     : 4
  * Max Risk Score    : 55

[Step 4/7] Analyzing Email Transmission Hops & Routing ...
  * Total Hops        : 3
  * Anomalies Flagged : NO

[Step 5/7] Executing AI Phishing & Scam Intent Analysis ...
  * AI Verdict        : phishing
  * Model Confidence  : 0.9998

[Step 6/7] Synthesizing Multi-Pillar Evidence Risk Score ...
  * Final Risk Score  : 85 / 100 (HIGH)
  * Verdict Title     : High Risk — Phishing or Spoofing Detected
  * Reconciliation    : final_risk_score (85) = capped_pillar_scores_sum (75) + synergy_bonus (10) - mitigation_discount (0)

[Step 7/7] Generating PDF Forensic Intelligence Report ...

========================================================================
DEMONSTRATION REPORT GENERATED SUCCESSFULLY
========================================================================
Exact Generated PDF Path : ...\Email-Threat\reports\phishing_sample_forensic_report.pdf
PDF File Size            : ~13,377 bytes
Case Reference ID        : SIH-2026-DEMO-001
Final Risk Score         : 85 / 100 (HIGH)
Generation Timestamp     : 2026-10-20 08:16:28 UTC
========================================================================
```

---

### Python API Usage

#### Option A: End-to-End Helper
Run all modules on a raw `.eml` file and produce a forensic PDF in a single call:

```python
from src.report_generator import generate_email_forensic_report

result = generate_email_forensic_report(
    email_path="samples/phishing_sample.eml",
    output_path="reports/forensic_investigation.pdf",
    case_id="CASE-2026-ETH-001",
)

print("Generated PDF :", result["pdf_path"])
print("Risk Score    :", result["risk_score"], f"({result['risk_level']})")
```

#### Option B: Decoupled Render from Precomputed Results
Pass existing module outputs without re-running the AI model or analysis engines:

```python
from src.report_generator import generate_forensic_pdf

result = generate_forensic_pdf(
    email_data=parsed_email,
    auth_data=auth_result,
    url_data=url_result,
    routing_data=routing_result,
    ai_data=ai_result,
    risk_data=risk_report,
    output_path="reports/custom_report.pdf",
    case_id="TICKET-8841",
    include_body_excerpt=True,
    max_body_excerpt_chars=800,
)
```

---

## Module 8 — Interactive Forensic Intelligence Web Dashboard (Complete)

Provides a lightweight, local-first hybrid Streamlit web application (`app.py`) for manual, on-demand investigation of uploaded `.eml` files (not a real-time mail gateway).

### Key Features
1. **Artifact Ingestion**: Drag-and-drop `.eml` file upload (up to 25 MB) and quick sample buttons (`phishing_sample.eml`, `plain_text.eml`, `dkim_signed.eml`, `multipart.eml`). Upload `samples/bec_gift_card_demo.eml` and `samples/attachment_mismatch_demo.eml` via the file uploader to demonstrate BEC escalation and attachment metadata mismatch analysis.
2. **Optional Per-Session Configuration (Sidebar)**:
   - **Live DNS Lookups (`OFF` by default)**: Explicit per-session opt-in for `SPF`/`DMARC`/`DKIM` TXT queries.
   - **Hugging Face Model Downloads (`OFF` by default)**: Uses `local_files_only=True` unless explicitly enabled per session (or run offline with `HF_HUB_OFFLINE=1`).
   - **Trusted Mail Server Hostnames**: Optional comma-separated hostnames defining the `Received` hop trust boundary.
   - **BEC Trusted Organization Domains**: Optional comma-separated organizational domains (for example, `acme.example` when testing `samples/bec_gift_card_demo.eml`); never inferred from `To`/`Cc` recipients.
   - **Offline GeoLite2 Database Path**: Optional local filesystem path to MaxMind GeoLite2 City `.mmdb` (requires optional `geoip2`; zero automatic downloads).
3. **Safe Pre-Analysis Preview**: Sanitizes untrusted body text and neutralizes active links (`hxxps://`) without rendering HTML or JavaScript.
4. **Five-Pillar Threat Scoreboard & Orthogonal BEC Strip**: Displays 0–100 composite score, risk level badge, score equation, all five pillar vectors, AI vs. composite discrepancy notice, and an independent BEC escalation/unavailable banner when BEC triggers `HIGH`/`MEDIUM` or `unavailable`.
5. **Interactive Forensic Tabs (8 Views)**:
   - **Authentication & Identity**: DNS authorization status, honest SPF `not_checked` context, DKIM cryptographic results, and DMARC alignment.
   - **Business Email Compromise (BEC)**: Independent behavioral risk level, escalation recommendation, detected patterns, triggered rules with bounded explanations, corroborated evidence groups, domain-only identity observations, behavioral modifiers, masked PII (`[redacted]@domain`), HTML-escaped rendering, and non-additive disclosure.
   - **URL Threat Analysis**: Defanged URL table (`original_url`), hostname extraction, `threat_intel` (`not_checked`), context-aware double-encoding / first-party portal / passive CDN length heuristics, cryptographically authenticated third-party redirect alignment (Stage 5.1 — never trusted from visible `From` headers alone), and lexical threat indicators.
   - **Attachment Forensics**: Metadata-only attachment table (filename, sanitized name, extension, MIME type, size, SHA-256, dangerous/double extension, MIME mismatch, decoding defects) with explicit non-execution and non-AV caveats.
   - **Email Routing & IP Trace**: Hop-by-hop transmission trace, trust boundaries, extracted IP classifications, and `unique_ips` offline GeoIP status.
   - **AI Phishing Classification**: DistilBERT intent verdict (evaluating Subject + body/HTML), explicit model execution/output state taxonomy (`MODEL LOADED`, `MODEL NOT CACHED / UNAVAILABLE IN OFFLINE MODE (MODEL DOWNLOAD DISABLED)`, `MODEL LOAD ERROR`, `MODEL INFERENCE ERROR`, `MODEL OUTPUT INVALID`, `MODEL OUTPUT UNCERTAIN`), telemetry (`device`, `local_files_only`), and epistemic confidence caveats.
   - **Evidence Ledger & Audit Trail**: Scored indicator breakdown with dual-pathway mathematical audit trail.
   - **Recommendations & Limitations**: Actionable incident response playbooks and missing evidence (`field` / `reason`).
6. **PDF Report Export**: One-click generation and instant download of verified `%PDF-` forensic investigation reports (`bec_data` included automatically when exported from the dashboard).

### Launching the Dashboard

Open PowerShell in the project root and run:

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py
```

The application launches locally at `http://localhost:8501`. For completely offline environments with pre-cached DistilBERT weights, set `$env:HF_HUB_OFFLINE="1"` prior to launch (or leave the sidebar Hugging Face download toggle unchecked).

---

### Running the Full Test Suite & Verification Script

To execute all `492` offline-isolated tests across Modules 1–8 and Phase 4B BEC:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests
```

Or run the repository verification helper (offline `HF_HUB_OFFLINE=1`, full `unittest` suite, `git diff --check`, and working-tree summary):

```powershell
.\scripts\verify.ps1
```

**Test Coverage by Module:**
- `tests/test_email_parser.py`: Module 1 (Email parser and attachment metadata extraction)
- `tests/test_auth_verifier.py`: Module 2 (SPF, DKIM, DMARC verification and local-first DNS gating)
- `tests/test_url_analyzer.py`: Module 3 (Static offline URL threat heuristics)
- `tests/test_routing_analyzer.py`: Module 4 (Routing trace, trust boundaries, RFC IP scopes, and offline GeoIP)
- `tests/test_ai_text_analyzer.py`: Module 5 (DistilBERT classification, `local_files_only=True` default, and HTML fallback)
- `tests/test_bec_analyzer.py`: Phase 4B (Offline 9-rule BEC detection, corroboration, false-positive safeguards, PII redaction)
- `tests/test_risk_scorer.py`: Module 6 (Five-pillar risk scoring, auth/heuristic mitigation split, and mathematical reconciliation)
- `tests/test_report_generator.py`: Module 7 (Five-pillar + BEC Section 6B forensic PDF generation and schema alignment)
- `tests/test_dashboard_pipeline.py`: Module 8 (Pipeline orchestrator, BEC pass-through, opt-in flags, and view-model helpers)
- `tests/test_dashboard_ui.py`: Module 8 (UI contracts, BEC banners/escaping/PII masking, Case IDs, and PDF export integration)
- All tests run offline by default with mocked external resolvers and local-only model loading.

### Known Limitations (Current Baseline)
- **No external threat intelligence, WHOIS, RDAP, MX, ASN, hosting, proxy, VPN, or TOR feeds** (`threat_intel` and GeoIP without a supplied `.mmdb` remain `not_checked`).
- **Metadata-only attachment analysis**: No antivirus/signature scanning, payload unpacking, or dynamic sandbox execution is performed; clean metadata does not certify file safety.
- **Static `.eml` authentication limits**: Delivery-time connecting IP is unavailable in static `.eml` files, preventing independent SPF pass/fail verification.
- **No persistent case database, campaign/graph correlation, geolocation map, or real-time mail-gateway pre-delivery alerting** (manual `.eml` investigation tool).
- **Official SIH PS26106 portal source wording remains UNVERIFIED** against an external portal artifact; compliance tracking uses the accepted working baseline in `docs/PS26106_COMPLIANCE.md`.