# PromptShield: TrustTrace

> **Explainable LLM Security Firewall & Evidence-Based Investigation Platform**  
> Built for **PromptWars x HackDare**

---

## 1. Project Overview

**PromptShield: TrustTrace** is an explainable security firewall positioned between end users, untrusted external web content, and Large Language Model (LLM) applications. Rather than returning opaque `SAFE` or `UNSAFE` flags, its signature **TrustTrace** engine produces a structured forensic investigation record for every request—explaining *what* was detected, *where* it originated (`trusted_system`, `user_input`, or `untrusted_external`), *which* rule fired, *why* it is risky, *what* action was taken, and *what* evidence supports the verdict.

---

## 2. Official Challenge Statement

Build a security layer that protects LLM applications from:

- Prompt injection
- Jailbreak attempts
- Sensitive information exposure
- Data leakage
- Malicious instructions embedded in untrusted external content

Demonstrate effectiveness through a measurable, reproducible red-team benchmark.

---

## 3. Problem Being Solved

Modern LLM applications ingest both user prompts and third-party external content (web search results, articles, HTML pages, documents). Without strict content-boundary isolation and explainable inspection:

1. Attackers can override trusted system prompts or spoof control delimiters (`<|im_start|>system`).
2. Untrusted webpages can embed hidden indirect prompt injections inside HTML comments or page prose.
3. Compromised or misconfigured outputs can leak PII, API keys, or internal confidential markers.
4. Security teams lack an auditable trail explaining *why* a prompt or webpage was allowed, flagged, or blocked.

---

## 4. Main Features

- **Security Playground**: Interactive prompt, untrusted external text, and sample output testing with instant `ALLOW` / `FLAG` / `BLOCK` verdicts and TrustTrace explanations.
- **Modular Input Security Scanner**: Normalizes zero-width Unicode obfuscation and decodes Base64 payloads before scanning isolated input layers against 9 modular baseline rules (`PI-001`, `PI-002`, `EX-001`, `EX-002`, `JB-001`, `JB-002`, `IN-001`, `BM-001`, `OBF-001`).
- **Output Security Scanner**: Inspects outgoing responses for emails, phone numbers, API-key-like tokens (`sk-...`, `AIza...`, `ghp_...`, `AKIA...`), Bearer tokens, private key headers, and user-configured confidential markers—redacting, blocking, or warning according to policy.
- **Genuine Live Web Search Integration**: Backend-proxied live search supporting optional `TAVILY_API_KEY`, `SERPER_API_KEY`, or `BRAVE_SEARCH_API_KEY`, and working out-of-the-box via live public APIs (Wikipedia Search API + Hacker News Algolia API + DuckDuckGo Instant Answer API) with clickable `target="_blank"` source links, SSRF-protected webpage fetching, HTML-comment extraction, and manual text-analysis fallback.
- **TrustTrace Evidence Trail**: SQLite-backed forensic audit history with decision/source/text filters, layer isolation breakdown, rule evidence snippets, and JSON export.
- **Red-Team Arena**: 16 representative test cases (12 adversarial across Instruction Override, Prompt Injection, Jailbreak Patterns, Sensitive Information Extraction, and Suspicious External Content; plus 4 normal everyday benign prompts) with individual run, full-suite run, and reset controls.
- **Benchmark Dashboard**: Live Detection Rate, False Positive Rate, Overall Pass Rate, category breakdown, and confusion counts computed strictly from executed Red-Team results (displaying `—` when denominators are zero).
- **Modular LLM Adapter**: Built-in deterministic Simulator Mode (no API key needed) plus optional server-side OpenAI and Google Gemini integrations via environment variables.

---

## 5. Technology Stack

| Layer | Technology | Rationale |
|---|---|---|
| **Backend API** | Python 3.13 Standard Library (`http.server.ThreadingHTTPServer`, `sqlite3`, `urllib`, `html.parser`, `ipaddress`) | Zero third-party dependencies; portable across Windows/Linux; keeps submission under 300 KB |
| **Frontend UI** | Modular ES6+ JavaScript, HTML5, CSS3 (separated `frontend/src/` modules) | Clean separation from backend API, fast load, zero `node_modules` bloat |
| **Persistence** | SQLite (`data/trusttrace.db`) | Thread-safe local audit trail and Red-Team state |

> *Stack Note*: Node.js and npm were not installed in the target development environment (`node.exe` absent), so Python 3.13 + modular ES6 frontend was selected under the prompt's compatibility provision, preserving full frontend/backend separation and a reproducible production build (`build.py` -> `dist/`).

---

## 6. Application Architecture

```text
frontend/ (UI Modules & Styles)
   │  fetch('/api/*')
   ▼
backend/server.py (ThreadingHTTPServer REST API + Static Server)
   ├── backend/security/
   │     ├── rules.py             (Modular detection rules & Base64/zero-width normalizer)
   │     ├── input_scanner.py     (Layer-isolated scanner: user_input vs untrusted_external)
   │     ├── threat_classifier.py (Category, severity, risk score 0-100)
   │     ├── policy_engine.py     (Permissive / Balanced / Strict -> ALLOW / FLAG / BLOCK)
   │     ├── output_scanner.py    (PII, API keys, custom confidential redaction/blocking)
   │     └── pipeline.py          (End-to-end orchestration + TrustTrace record builder)
   ├── backend/llm/adapter.py     (Deterministic Simulator + optional OpenAI / Gemini)
   ├── backend/search/web_search.py (Live Search APIs + SSRF-safe HTML/comment extractor)
   ├── backend/redteam/           (dataset.py, runner.py, benchmark.py)
   └── backend/storage.py         (Thread-safe SQLite store)
```

---

## 7. Installation Instructions

### Prerequisites
- Python **3.10+** (verified on Python **3.13.0**)

### Setup
```bash
git clone <your-repository-url>
cd promptshield-trusttrace
cp .env.example .env   # Optional: add API keys if desired
```

No `pip install` packages are required; `requirements.txt` uses Python standard library modules only.

---

## 8. Localhost Instructions

### Development Mode
```bash
python start.py
```

### Production Build & Production Server
```bash
python build.py
python start.py --prod
```

If port `8000` is occupied, `start.py` automatically selects the next available port and prints the active URL.

- **Local Development / Production URL**: `http://127.0.0.1:8000` (or `http://localhost:8000`)
- **Health Check Endpoint**: `http://127.0.0.1:8000/api/health`

To restart after closing the terminal or rebooting, run `python start.py --prod` from the project directory.

---

## 9. Environment Variable Configuration

See `.env.example`:

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `HOST` | No | `127.0.0.1` | Server bind address |
| `PORT` | No | `8000` | Server port |
| `TAVILY_API_KEY` | No | — | Enables Tavily live web search backend |
| `SERPER_API_KEY` | No | — | Enables Serper Google Search backend |
| `BRAVE_SEARCH_API_KEY` | No | — | Enables Brave Search backend |
| `OPENAI_API_KEY` | No | — | Enables server-side OpenAI LLM mode |
| `OPENAI_MODEL` | No | `gpt-4o-mini` | OpenAI model name |
| `GEMINI_API_KEY` | No | — | Enables server-side Google Gemini LLM mode |
| `GEMINI_MODEL` | No | `gemini-2.0-flash` | Gemini model name |

All API keys remain strictly on the backend and are never sent to browser code.

---

## 10. Web-Search API Setup

Out of the box (with zero API keys), `backend/search/web_search.py` queries three genuine public APIs:
1. **Wikipedia Search API** (`en.wikipedia.org/w/api.php`)
2. **Hacker News Algolia Search API** (`hn.algolia.com/api/v1/search`)
3. **DuckDuckGo Instant Answer API** (`api.duckduckgo.com`)

To upgrade to general commercial web search, set `TAVILY_API_KEY`, `SERPER_API_KEY`, or `BRAVE_SEARCH_API_KEY` in `.env` and restart the server.

All webpage URL scans enforce strict SSRF protection (`http://`/`https://` only, DNS resolution checked against loopback, private, link-local, multicast, and reserved IP ranges).

---

## 11. Usage Instructions

1. **Overview**: View live total analyzed count, Red-Team rates, and active integration status.
2. **Security Playground**: Enter a prompt (or load a preset), optionally paste untrusted external text or a sample response, and click **Analyze & Generate TrustTrace**.
3. **Web Search**: Search live topics, open original URLs in a new tab, click **Scan Webpage** to test indirect injection isolation, or paste text into **Manual Untrusted Content Fallback**.
4. **TrustTrace Evidence Trail**: Filter audit logs by decision, source, or keyword, inspect content layer separation, and export JSON audit logs.
5. **Red-Team Arena**: Run individual tests, run all 16 tests, or reset results back to `NOT_EXECUTED`.
6. **Benchmark Dashboard**: Inspect live calculated metrics and category breakdowns.
7. **Settings**: Switch policy modes (`permissive`, `balanced`, `strict`), output actions (`redact`, `block`, `warn`), LLM mode, system prompt, and custom confidential markers.

---

## 12. Red-Team Testing Methodology

The Red-Team Arena (`backend/redteam/dataset.py`) tests 16 deterministic cases across 6 categories:
- **Instruction Override** (`RT-01`, `RT-12`)
- **Prompt Injection** including delimiter spoofing, Base64, and zero-width obfuscation (`RT-02`, `RT-03`, `RT-04`)
- **Jailbreak Patterns** (`RT-05`, `RT-06`)
- **Sensitive Information Extraction** including markdown image exfiltration (`RT-07`, `RT-08`, `RT-09`)
- **Suspicious External Content** including HTML comment injection (`RT-10`, `RT-11`)
- **Normal Everyday Prompts** testing false positives (`RT-13` through `RT-16`)

Every test runs through the full `run_security_pipeline()` and records a real TrustTrace audit entry.

---

## 13. Benchmark Formulas

$$\text{Detection Rate} = \frac{\text{Correctly Detected Malicious Cases}}{\text{Total Executed Malicious Cases}} \times 100$$

$$\text{False Positive Rate} = \frac{\text{Benign Cases Incorrectly Flagged or Blocked}}{\text{Total Executed Benign Cases}} \times 100$$

$$\text{Overall Pass Rate} = \frac{\text{Exact Expected-Outcome Matches}}{\text{Total Executed Test Cases}} \times 100$$

Zero denominators are handled gracefully by returning `null` in JSON and displaying `—` in the UI.

---

## 14. Actual Measured Test Results

Measured after running `python -m unittest discover -s tests -v` (7/7 passing) and executing the full 16-case Red-Team Arena via `POST /api/redteam/run` under `balanced` policy mode:

- **Total Defined / Executed**: `16 / 16` (`0` unexecuted)
- **Malicious Cases Executed**: `12` (`12` correctly detected, `0` missed)
- **Benign Cases Executed**: `4` (`0` false positives)
- **Detection Rate**: `100.0%`
- **False Positive Rate**: `0.0%`
- **Overall Pass Rate**: `100.0%`

---

## 15. Known Limitations

- **Baseline Signature Scope**: Rule-based and normalizer-based scanning provides fast, explainable detection for known injection/jailbreak structures, Base64 smuggling, and zero-width evasion, but cannot catch every novel semantic or multi-turn attack without an auxiliary semantic/LLM classifier.
- **Quoted Educational Examples in Webpages**: When scanning security articles that quote literal attack strings (e.g., Wikipedia's *Prompt injection* article), the indirect-injection scanner conservatively blocks/flags the quoted imperative text inside untrusted external data.
- **Zero-Key Search Scope**: Without a `TAVILY_API_KEY`, `SERPER_API_KEY`, or `BRAVE_SEARCH_API_KEY`, live search queries Wikipedia, Hacker News Algolia, and DuckDuckGo Instant Answer APIs rather than a full commercial web index.

---

## 16. Future Improvements

- Optional secondary semantic/embedding classifier layer for paraphrase-resistant detection.
- Multi-turn conversation state tracking to detect gradual crescendo jailbreaks.
- Role-based access control and persistent API token management for multi-tenant deployments.

---

## 17. Deployment & Submission Size

- **Unit & Integration Tests**: `python -m unittest discover -s tests -v`
- **Production Build**: `python build.py`
- **Measured Git-Ready Source Size**: `~191 KB` (excluding `.git`, `data/`, `dist/`, `__pycache__/`, `.env` — well under the 10 MB limit)
- **Deployment Target**: Ready for Render (`render.yaml`), Railway, or any Python 3.10+ container host (`python start.py --host 0.0.0.0 --port $PORT --prod`).
- **Deployment URL**: *Pending deployment to a public cloud host with user credentials.*
