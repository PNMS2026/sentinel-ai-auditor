# Sentinel AI Auditor

**Multi-Model AI Security Assessment & Code Auditing Platform**

Sentinel AI Auditor is a Node.js + Express security auditing platform combining automated web and source-code scanners with multi-model AI analysis (**NVIDIA NIM** + **Google Gemini**), built-in rate limiting, a web dashboard, and HTML report generation.

> **Important Legal & Safety Disclaimer:** **Run only on systems, websites, and codebases you own or have explicit written permission to test.** Unauthorized scanning, crawling, or vulnerability testing may violate laws and terms of service. Use responsibly and defensively.

---

## Features

- **Web Security Scanning:** Crawling, header checks, directory checks, subdomain enumeration, redirect testing, SQLi/XSS checks, and orchestrated scan engine (`scanners/`).
- **Source Code Auditing:** Static pattern detection paired with AI-assisted vulnerability review (`scanners/code-scanner.js`).
- **Multi-Model AI Orchestration:** Combines Google Gemini and NVIDIA NIM (`ai/gemini.js`, `ai/nvidia-nim.js`, `ai/multi-model.js`) with rate limiting (`utils/rate-limiter.js`).
- **HTML Report Generator:** Produces structured security audit reports (`reports/generator.js` + `reports/templates/report.html`).
- **Interactive Web Dashboard:** Express + static dashboard (`public/`).

---

## Quick Start

### 1. Install Dependencies

```bash
npm install
```

### 2. Configure API Keys

```bash
cp .env.example .env
# Add NVIDIA_NIM_API_KEY and/or GEMINI_API_KEY
```

### 3. Start the Server

```bash
npm start
# Opens API & dashboard at http://localhost:3000
```

> **Note:** For production/remote deployments, bind to `localhost` or place behind authentication/TLS rather than exposing an unauthenticated scanner API on `0.0.0.0`.

---

## Project Structure

```text
sentinel-ai-auditor/
├── ai/
│   ├── gemini.js             # Google Gemini client
│   ├── nvidia-nim.js         # NVIDIA NIM client
│   └── multi-model.js        # Multi-model orchestrator
├── public/                   # Web dashboard (HTML/CSS/JS)
├── reports/
│   ├── generator.js          # HTML report builder
│   └── templates/report.html # Report template
├── scanners/                 # Web, code, crawler & vulnerability scanners
├── utils/rate-limiter.js     # API rate-limit guard
├── config.js                 # Ports, models, timeouts & pattern rules
├── server.js                 # Express API server
├── .env.example
└── package.json
```

---

## Publishing Ideas

- **Code:** GitHub (include a demo scan against a local vulnerable test app like OWASP Juice Shop or your own app)
- **Showcase:** Hacker News (`Show HN`), DEV.to write-up, `r/opensource` / `r/netsec`

---

## License

MIT License — see [LICENSE](./LICENSE).
