<div align="center">

# 🛡 Sentinel AI Auditor

### Multi-Model AI Security Assessment & Code Auditing Platform

[![Node.js](https://img.shields.io/badge/Node.js-18%2B-339933?style=for-the-badge&logo=nodedotjs&logoColor=white)](https://nodejs.org/)
[![Express](https://img.shields.io/badge/Express-4-000000?style=for-the-badge&logo=express&logoColor=white)](https://expressjs.com/)
[![Puppeteer](https://img.shields.io/badge/Puppeteer-Dynamic%20Crawl-40B5A4?style=for-the-badge&logo=puppeteer&logoColor=white)](https://pptr.dev/)
[![Google Gemini](https://img.shields.io/badge/Google%20Gemini-AI%20Analysis-4285F4?style=for-the-badge&logo=google&logoColor=white)](https://ai.google.dev/)
[![NVIDIA NIM](https://img.shields.io/badge/NVIDIA%20NIM-DeepSeek%20R1-76B900?style=for-the-badge&logo=nvidia&logoColor=white)](https://build.nvidia.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg?style=for-the-badge)](./LICENSE)

[![GitHub Stars](https://img.shields.io/github/stars/PNMS2026/sentinel-ai-auditor?style=flat-square)](https://github.com/PNMS2026/sentinel-ai-auditor/stargazers)
[![GitHub Issues](https://img.shields.io/github/issues/PNMS2026/sentinel-ai-auditor?style=flat-square)](https://github.com/PNMS2026/sentinel-ai-auditor/issues)
[![Last Commit](https://img.shields.io/github/last-commit/PNMS2026/sentinel-ai-auditor?style=flat-square)](https://github.com/PNMS2026/sentinel-ai-auditor/commits/main)

**9 Scanner Modules • 6 Static Code Rule Suites • 10 Security Header Checks • Multi-Model AI Triage • HTML Report Export**

[Features](#-features) • [Architecture](#-architecture) • [Scanner Modules](#-scanner-modules) • [Quick Start](#-quick-start) • [API Reference](#-api-reference) • [Security & Legal](#-authorized-use-only)

</div>

---

> [!CAUTION]
> ## Authorized Use Only
> **Run Sentinel AI Auditor strictly on websites, APIs, and source codebases you own or have explicit written permission to test** (for example, your own apps or local training targets such as OWASP Juice Shop / DVWA).
> Unauthorized scanning, crawling, or vulnerability probing may violate laws and terms of service. Use responsibly and defensively.

---

## ✨ Features

- **Unified Web + Code Auditing:** Combines automated web security checks, deep crawling, active test modules, and static source-code analysis behind one Express dashboard.
- **Multi-Model AI Orchestration:** Pairs **NVIDIA NIM** (`deepseek-ai/deepseek-r1` default) with **Google Gemini** (`gemini-2.0-flash` default) to reduce false positives, explain impact, and propose remediations.
- **Built-In Rate Limiter:** Protects upstream AI quotas (`~35 req/min` NVIDIA NIM, `~12 req/min` Gemini) in `utils/rate-limiter.js`.
- **10 HTTP Security Header Audits:** Checks CSP, `X-Content-Type-Options`, `X-Frame-Options`, HSTS, `X-XSS-Protection`, `Referrer-Policy`, `Permissions-Policy`, COOP, CORP, and COEP.
- **Structured HTML Reports:** Generates polished, shareable audit reports via `reports/generator.js` and `reports/templates/report.html`.
- **Web Dashboard:** Clean local browser interface (`public/`) for launching URL/code scans and inspecting results.

---

## 🏗 Architecture

```mermaid
flowchart TD
    UI["Web Dashboard (public/index.html)"] --> API["Express Server (server.js :3000)"]

    API -->|"POST /api/scan/url"| WS["web-scanner.js + pentest-engine.js"]
    API -->|"POST /api/scan/code"| CS["code-scanner.js"]
    API -->|"POST /api/reports/export"| RG["reports/generator.js (report.html)"]

    subgraph Scanners["9 Security Modules (scanners/)"]
        WS --> CR["crawler.js"]
        WS --> DB["dir-bruteforce.js"]
        WS --> SE["subdomain-enum.js"]
        WS --> RD["redirect-tester.js"]
        WS --> SQ["sqli-tester.js"]
        WS --> XS["xss-tester.js"]
    end

    subgraph AI["Multi-Model AI Layer (ai/)"]
        OR["multi-model.js Orchestrator"]
        NV["nvidia-nim.js (DeepSeek R1)"]
        GM["gemini.js (Gemini 2.0 Flash)"]
        RL["utils/rate-limiter.js"]
        OR --> NV
        OR --> GM
        NV --> RL
        GM --> RL
    end

    WS --> OR
    CS --> OR
    OR --> RG
```

---

## 🔬 Scanner Modules

### Web & Active Testing (`scanners/`)

| Module | File | Responsibility |
| :--- | :--- | :--- |
| **Web Scanner** | `web-scanner.js` | HTTP security headers (10 checks), SSL, cookies, forms & tech detection |
| **Pentest Engine** | `pentest-engine.js` | Master orchestrator running active modules sequentially |
| **Deep Crawler** | `crawler.js` | Discovers pages, forms, query parameters, links & API endpoints (`maxDepth: 3`, `maxPages: 20`) |
| **Directory Bruteforcer** | `dir-bruteforce.js` | Checks hidden paths, backup/config files & admin panels |
| **Subdomain Enumerator** | `subdomain-enum.js` | DNS brute-forcing & certificate transparency discovery |
| **SQLi Tester** | `sqli-tester.js` | Error-based & boolean-based SQL injection checks |
| **XSS Tester** | `xss-tester.js` | Reflected XSS payload probing across discovered forms & parameters |
| **Open Redirect Tester** | `redirect-tester.js` | Tests URL redirect parameters for unvalidated redirects |
| **Code Scanner** | `code-scanner.js` | Regex static analysis + AI-assisted deep code review |

### Static Code Rule Categories (`config.js`)

| Category | Example Risks Flagged |
| :--- | :--- |
| `sqlInjection` | String-concatenated queries, template interpolation in `query`/`execute`/`raw` |
| `xss` | Unsafe DOM/HTML injection sinks |
| `hardcodedSecrets` | Embedded credentials, tokens, or API keys |
| `insecureFunctions` | Dangerous execution / deserialization helpers |
| `pathTraversal` | Unvalidated filesystem path joining |
| `authentication` | Weak auth / session handling patterns |

---

## 🚀 Quick Start

### 1. Clone & Install

```bash
git clone https://github.com/PNMS2026/sentinel-ai-auditor.git
cd sentinel-ai-auditor
npm install
```

### 2. Configure API Keys

```bash
cp .env.example .env
```

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `NVIDIA_NIM_API_KEY` | — | NVIDIA NIM key (`https://build.nvidia.com/`) |
| `NVIDIA_MODEL` | `deepseek-ai/deepseek-r1` | Optional NVIDIA NIM model override |
| `GEMINI_API_KEY` | — | Google Gemini key (`https://aistudio.google.com/`) |
| `GEMINI_MODEL` | `gemini-2.0-flash` | Optional Gemini model override |
| `PORT` | `3000` | Express server & dashboard port |

### 3. Start the Server

```bash
npm start
```

Open **`http://localhost:3000`**.

> [!IMPORTANT]
> **Deployment hardening:** In `config.js`, the server binds to `0.0.0.0` by default for convenience. For remote hosting, bind to `127.0.0.1` or place behind authentication, TLS, and strict target allow-lists — never expose an unauthenticated scanner API to the public internet.

---

## 🔌 API Reference

| Method | Endpoint | Description |
| :---: | :--- | :--- |
| `GET` | `/api/status` | Server health & configured AI provider availability |
| `POST` | `/api/scan/url` | Runs web/active security scan on an **authorized** target URL |
| `POST` | `/api/scan/code` | Runs static + AI-assisted security audit on submitted code |
| `POST` | `/api/reports/export` | Exports findings into a formatted HTML security report |

---

## 📁 Project Structure

<details>
<summary><b>Click to expand full repository tree</b></summary>

```text
sentinel-ai-auditor/
├── ai/
│   ├── gemini.js                 # Google Gemini API client
│   ├── multi-model.js            # Multi-model synthesis orchestrator
│   └── nvidia-nim.js             # NVIDIA NIM API client
├── public/
│   ├── css/styles.css
│   ├── js/app.js
│   └── index.html                # Interactive dashboard UI
├── reports/
│   ├── templates/report.html     # Printable HTML report template
│   └── generator.js              # Report builder (generated reports are gitignored)
├── scanners/                     # 9 web, crawl, pentest & code scanner modules
├── utils/
│   └── rate-limiter.js           # Per-provider sliding-window rate guard
├── config.js                     # Ports, models, timeouts, headers & rule patterns
├── server.js                     # Express API & static server
├── .env.example
├── .gitignore
├── LICENSE
└── package.json
```

</details>

---

## 🗺 Roadmap

- [ ] Add demo walkthrough scanning a local OWASP Juice Shop container
- [ ] Add SARIF / JSON report export alongside HTML
- [ ] Add explicit target allow-list & localhost-only bind option via env var
- [ ] Add unit tests for static rule matchers and rate limiter

---

## 🤝 Contributing

Contributions and detection rule improvements are welcome via [Issues](https://github.com/PNMS2026/sentinel-ai-auditor/issues) and Pull Requests.

## 📄 License

Released under the [MIT License](./LICENSE).

---

<div align="center">

Built by **[PNMS2026](https://github.com/PNMS2026)** • Explore more: [Seed Brain Lab](https://github.com/PNMS2026/seed-brain-lab) • [AI Arena](https://github.com/PNMS2026/ai-arena) • [PatternX](https://github.com/PNMS2026/patternx) • [CosmoGen AI](https://github.com/PNMS2026/cosmogen-ai)

</div>
