# SecAudit-AI — LLM-Based Static Code Analytics & Zero-Day Vulnerability Scanning

> **Project #14** · Ankara University, Department of Computer Engineering · *AI-Assisted Software Applications*  
> **Architecture:** 5-Layer Hybrid SAST (`Bandit` + Python `ast`) / LLM-Only Deep Scan + Dynamic Runtime LLM (BYOK) + Deterministic AST Allowlist & `OPA / Rego` Policy Gate + **React + TypeScript + Material UI (MUI)** SPA + **Guardrails Playground**

**SecAudit-AI** is a cognitive security co-pilot for Python applications that statically detects OWASP Top 10 and CWE/SANS Top 25 vulnerabilities—**without ever executing untrusted source code**—synthesizes controlled Proof-of-Concept (PoC) exploit explanations, idiomatic security patches, and AI executive summaries, and enforces deterministic post-generation safety gates (`AST` + `OPA Rego` + EU AI Act Article 14 human oversight). It ships with a minimalist **React + TypeScript + Material UI (MUI)** single-page application served directly by FastAPI on a single port (`http://127.0.0.1:8000`), complete with **EN / TR** bilingual support, Light/Dark themes, and an interactive **Guardrails Playground**.

> **Türkçe Rehber:** Projenin ne olduğu, 5 katmanlı mimarinin nasıl çalıştığı, Guardrails Test Alanı, kurulum adımları ve 5 dakikalık canlı savunma demo akışı için [**`docs/HOW_IT_WORKS.md`**](docs/HOW_IT_WORKS.md) dokümanına göz atabilirsiniz.

---

## 1. Architecture Overview & Key Capabilities

Relying on a raw LLM for security auditing exposes teams to Indirect Prompt Injection (**OWASP LLM01**), hallucinated or slopsquatted dependencies (**OWASP LLM09**), broken patch syntax, and non-deterministic security approvals. SecAudit-AI wraps probabilistic LLM reasoning inside deterministic pre-scan and post-validation guardrails orchestrated by `AuditService` (`app/services/audit_service.py`):

| Layer | Component | Responsibility & Security Standard |
| :---: | :--- | :--- |
| **1** | **`PromptGuard`** (`app/security/prompt_guard.py`) | Blocks Direct/Indirect Prompt Injection (`PI-001`–`PI-008`, including Turkish directives and zero-width Unicode obfuscation) **before** any LLM call (**OWASP LLM01** → HTTP `400`). |
| **2** | **`BanditScanner` + `ASTFilter.inspect_input()`** (`app/security/bandit_scanner.py`, `app/security/ast_filter.py`) | In **Hybrid** mode (`scan_mode="hybrid"`), executes zero-execution SAST + Python AST static analysis covering **CWE-89**, **CWE-78**, **CWE-79**, **CWE-22**, **CWE-639**, **CWE-95**, **CWE-502**, and **CWE-798** to enrich Few-Shot + CoT prompts (`app/llm/prompts.py`). In **LLM-Only Deep Scan** mode (`scan_mode="llm_only"`), skips pre-scan hints so the LLM performs pure semantic zero-day analysis while keeping Layers 1, 4, and 5 strictly enforced. |
| **3** | **`LLMClientFactory` (BYOK)** (`app/llm/client.py`) | Runtime-selectable async provider adapters (`mock`, `gemini`, `openai`, `ollama`, `openai_compatible`) with per-request `LLMConfig` overriding `.env` defaults, `pydantic.SecretStr` in-memory key masking (**NFR-03**), bilingual (`en` / `tr`) prompting, and strict Pydantic v2 `LLMAnalysisOutput` schema parsing. |
| **4** | **`ASTFilter.validate_patch()`** (`app/security/ast_filter.py`) | Deterministically parses every LLM-synthesized patch via `ast.parse()`, enforces a strict stdlib + approved third-party import allowlist (**OWASP LLM09**), and rejects retained dangerous sinks (`eval`, `exec`, `os.system`, `os.popen`, `pickle.loads`, `subprocess(..., shell=True)`). |
| **5** | **`OPAClient` + `policies/security.rego`** (`app/security/opa_client.py`) | Dual-mode OPA Rego v1 policy engine (`opa-cli` when `opa` is installed, exact 1-to-1 `python-rego-fallback` on Windows). Produces deterministic **`DENY`**, **`REQUIRE_HUMAN_REVIEW`** (**EU AI Act Art. 14** for `CRITICAL`/`HIGH` findings), or **`ALLOW`** verdicts. |

### Highlighted Platform Features
- **Minimalist React + TypeScript + Material UI (MUI) Frontend (`frontend/`):** Responsive permanent/collapsible sidebar drawer, clean Light/Dark theme switcher, and three dedicated tabs: **Code Audit**, **Guardrails Playground**, and **Guide**. Served directly from `frontend/dist` by FastAPI on `http://127.0.0.1:8000` (with Vite HMR dev proxy on `:5173`).
- **Dual Scan Modes (`Hybrid` vs. `LLM-Only Deep Scan`):** Switch seamlessly between SAST-assisted deterministic+LLM auditing (`hybrid`) and pure semantic LLM zero-day scanning (`llm_only`), while `PromptGuard` (Layer 1), Output `ASTFilter` (Layer 4), and `OPA / Rego` (Layer 5) remain active in both modes.
- **Post-Audit AI Executive Summary (`POST /api/v1/summarize`):** One-click **"Summarize with AI"** card after any code audit, producing a CISO/stakeholder-ready executive summary, overall risk level, and prioritized remediation checklist in English or Turkish.
- **Guardrails Playground (`POST /api/v1/guardrails/chat` & `app/security/external_guardrail.py`):** Interactive safety-testing chat studio combining `PromptGuard` with 4 pluggable open-source / external guardrail engines:
  - **`local_oss`**: Built-in open-source multi-scanner ruleset inspired by ProtectAI `llm-guard` (prompt injection/jailbreak detection, harmful exploit intent blocking, API key/secret masking, and PII redaction including email, TCKN, IBAN, phone, and credit cards).
  - **`llm_semantic`**: Secondary semantic safety classifier using the active runtime LLM.
  - **`ollama_guard`**: External local Ollama safety classifier (e.g., `llama-guard3`).
  - **`http_webhook`**: Generic REST webhook adapter for external open-source guardrails (ProtectAI `llm-guard-api`, NVIDIA NeMo Guardrails, Lakera, or custom endpoints).
- **Full Bilingual EN / TR Support:** Instant `EN | TR` switcher in the sidebar localizes the entire Material UI interface, API presets/providers (`?lang=en|tr`), LLM vulnerability & summary outputs (`language: "en" | "tr"`), Guardrails verdicts/reasons, and OPA policy explanations.

### Architecture Diagrams & Engineering Documentation

| Artifact | Description |
| :--- | :--- |
| [**System Architecture & Data Flow**](docs/diagrams/01_sistem_mimarisi_ve_veri_akis_diyagrami.png) | End-to-end 5-layer pipeline through PromptGuard, SAST, Dynamic LLM, Output AST, and OPA. |
| [**End-to-End Sequence Diagram**](docs/diagrams/02_uctan_uca_siralama_diyagrami.png) | Request lifecycle showing OWASP LLM01 short-circuit blocking vs. full patch synthesis & policy gating. |
| [**UML Class Diagram (SOLID)**](docs/diagrams/03_sinif_diyagrami.png) | Pydantic v2 DTO hierarchy, `BaseLLMClient` LSP adapters, `LLMClientFactory`, and `AuditService` dependency inversion. |
| [**OPA / Rego Decision Flow**](docs/diagrams/04_opa_karar_akisi_ve_politika_matrisi.png) | Deterministic `DENY` / `REQUIRE_HUMAN_REVIEW` / `ALLOW` rule evaluation tree (`policies/security.rego`). |
| [**Runtime Deployment Topology**](docs/diagrams/05_calisma_zamani_ve_bilesen_topolojisi.png) | Local deterministic engine connected to runtime-selectable cloud/local/offline LLM targets. |
| [**IEEE 830 SRS**](docs/SRS_IEEE830.md) | Formal Software Requirements Specification (`FR-01`–`FR-09`, `NFR-01`–`NFR-06`). |
| [**SDD Architecture**](docs/SDD_Architecture.md) | Software Design Document, SOLID mapping, Mermaid sources, and BYOK resolution precedence. |
| [**Turkish Guide & Live Demo Playbook**](docs/HOW_IT_WORKS.md) | Practical Turkish walkthrough, directory map, setup steps, and 5-minute jury defense demo script. |
| [**SPACE Metrics Analysis**](docs/SPACE_Metrics.md) | Quantitative developer productivity evaluation across the five SPACE dimensions. |

---

## 2. Quickstart (Windows PowerShell)

### Prerequisites
- **Python 3.10+** (verified on **Windows Python 3.14.4**)
- **Node.js 18+ & npm** (for building or developing the React + TypeScript + Material UI frontend in `frontend/`)
- Optional: [OPA CLI](https://www.openpolicyagent.org/) (`opa.exe` in `PATH`) for native `opa-cli` mode; if absent, SecAudit-AI automatically uses its 1-to-1 `python-rego-fallback` engine.

### 1. Install Backend & Frontend Dependencies
```powershell
cd "C:\Users\berkh\OneDrive\Masaüstü\secaudit-ai"

# Python virtual environment & backend packages
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# React + Material UI frontend packages & production bundle
Push-Location frontend
npm install
npm run build
Pop-Location
```

Optionally copy the environment template (API keys are **not** required for offline `mock` mode or runtime BYOK entry):
```powershell
Copy-Item .env.example .env
```

### 2. Launch with One Command (`run_app.ps1`)

#### Production / Single-Port Mode (Default — Recommended)
`run_app.ps1` verifies `frontend\dist\index.html` (automatically running `npm run build` if missing) and starts FastAPI on **`http://127.0.0.1:8000`**, serving **both** the built React + Material UI SPA and the REST API from a single port:
```powershell
.\run_app.ps1

# Optional custom port or suppress auto-opening browser:
.\run_app.ps1 -ApiPort 8000 -NoBrowser
```

#### Development Mode (`-Dev` with Vite HMR)
Launches FastAPI (`http://127.0.0.1:8000` with `--reload`) and the Vite dev server (`http://127.0.0.1:5173`, proxying `/api` → `:8000`) side-by-side with automatic process cleanup on exit:
```powershell
.\run_app.ps1 -Dev

# Optional custom ports / no browser:
.\run_app.ps1 -Dev -ApiPort 8000 -DevPort 5173 -NoBrowser
```

### 3. Manual Launch (Two Terminals for Development)
```powershell
# Terminal 1 — FastAPI Gateway & Static SPA Host (:8000)
.\.venv\Scripts\python.exe -m uvicorn app.api.main:app --host 127.0.0.1 --port 8000 --reload

# Terminal 2 — Vite React + MUI Dev Server (:5173, proxies /api -> :8000)
cd frontend
npm run dev -- --host 127.0.0.1 --port 5173
```

### 4. Docker & Docker Compose (Includes Native `opa-cli`)
Build and launch SecAudit-AI in a hardened, non-root container (pinned Node 22 + Python 3.12 + official OPA 1.4.2 static binary):
```powershell
docker compose up --build

# Optional: include local Ollama service (http://ollama:11434)
docker compose --profile ollama up --build
```

- **Production Web UI (Single Port):** `http://127.0.0.1:8000`
- **Dev Web UI (Vite HMR):** `http://127.0.0.1:5173`
- **OpenAPI / Swagger Docs:** `http://127.0.0.1:8000/docs`

---

## 3. Dynamic Runtime LLM Configuration (FR-09 / BYOK)

Providers, models, masked API keys, endpoints, and temperature can be switched per request in the Material UI sidebar (with collapsible **Advanced Settings**) or via `llm_config` in API requests. Request fields always take precedence over `.env` defaults, and `api_key` is protected by `pydantic.SecretStr` (never written to disk, logs, or API responses).

| Provider (`provider`) | Default Model | API Key Required | Default / Custom `base_url` | `.env` Fallback Variables |
| :--- | :--- | :---: | :--- | :--- |
| **`mock`** | `mock-secaudit-v1` | No | N/A (offline deterministic demo & CI) | `SECAUDIT_LLM_PROVIDER`, `SECAUDIT_LLM_MODEL` |
| **`gemini`** | `gemini-2.5-flash` | Yes (`x-goog-api-key` header) | `https://generativelanguage.googleapis.com/v1beta` | `GEMINI_API_KEY` |
| **`openai`** | `gpt-4o-mini` | Yes (`Bearer` header) | `https://api.openai.com/v1` (customizable) | `OPENAI_API_KEY` |
| **`ollama`** | `qwen2.5-coder:7b` | No | `http://localhost:11434` | `OLLAMA_BASE_URL` |
| **`openai_compatible`** | `gpt-4o-mini` | Yes (`Bearer` header) | Required (e.g., `https://openrouter.ai/api/v1`) | `OPENAI_COMPATIBLE_API_KEY`, `OPENAI_COMPATIBLE_BASE_URL` |

---

## 4. REST API & SPA Routes Reference

| Method & Endpoint | Description | Key Status Codes |
| :--- | :--- | :--- |
| `GET /` | Serves the built React + Material UI SPA (`frontend/dist/index.html`), or returns an informative JSON payload in API-only mode before `npm run build`. | `200 OK` |
| `GET /assets/*` | Serves compiled Vite JS/CSS static assets from `frontend/dist/assets`. | `200 OK` |
| `GET /api/v1/health` | Returns service health, app version, default provider, active OPA engine mode (`opa-cli` / `python-rego-fallback`), and Semgrep availability. | `200 OK` |
| `GET /api/v1/providers?lang=en\|tr` | Lists all 5 runtime-selectable LLM providers with localized labels, default models, API key requirements, and base URL support. | `200 OK` |
| `GET /api/v1/presets?lang=en\|tr` | Returns 10 built-in demo presets (7 Python scenarios + TypeScript XSS/CMD, insecure Dockerfile, leaked `.env`). | `200 OK` |
| `GET /api/v1/presets/demo-project` | Returns a 5-file multi-language vulnerable mini-project for one-click Project Audit testing. | `200 OK` |
| `POST /api/v1/audit` | Executes the 5-layer security audit pipeline on `AuditRequest` (`filename`, `code`, `language`, `scan_mode`: `hybrid` \| `llm_only`, optional `llm_config`) across Python, JS/TS, SQL, Dockerfile, `.env`, YAML, and JSON. | `200 OK`, `400 Bad Request` (`PROMPT_INJECTION_BLOCKED`), `422 Unprocessable Content`, `502 Bad Gateway` |
| `POST /api/v1/audit/project` | Runs Zip-Slip-protected two-stage multi-file / `.zip` project auditing (Stage 1 deterministic SAST+OPA on all files, Stage 2 LLM remediation on top risky files). | `200 OK`, `400 Bad Request`, `502 Bad Gateway` |
| `POST /api/v1/verify-patch` | EU AI Act Art. 14 human-verified patch application & deterministic Before/After re-verification (`DENY` patches rejected). | `200 OK`, `400 Bad Request` |
| `POST /api/v1/summarize` | Generates a post-audit **AI Executive Summary** (`executive_summary`, `risk_level`, `priority_actions`) from an audit's analysis, AST report, and OPA policy verdict. | `200 OK`, `422 Unprocessable Content`, `502 Bad Gateway` |
| `POST /api/v1/report/html` | Generates a standalone, XSS-safe, print-friendly bilingual HTML5 audit report. | `200 OK` |
| `POST /api/v1/report/project/html` | Generates a standalone bilingual HTML5 multi-file project security report. | `200 OK` |
| `GET /api/v1/guardrails/presets?lang=en\|tr` | Returns 4 localized Guardrails Playground test prompts (Benign Q&A, Prompt Injection, PII/Secret Leak, DAN Jailbreak). | `200 OK` |
| `POST /api/v1/guardrails/chat` | Scans a user prompt through the chosen guardrail engine (`local_oss`, `llm_semantic`, `ollama_guard`, `http_webhook`), redacts PII/secrets when enabled, blocks malicious prompts before the LLM (`BLOCK`), or forwards safe/redacted prompts (`ALLOW` / `WARN`) to the active LLM. | `200 OK`, `422 Unprocessable Content`, `502 Bad Gateway` |

### Example `POST /api/v1/audit` Call (PowerShell)
```powershell
$body = @{
    filename  = "views_auth.py"
    language  = "en"
    scan_mode = "hybrid"
    code      = "from django.contrib.auth.models import User`ndef find_user(username: str):`n    return User.objects.raw(f`"SELECT * FROM auth_user WHERE username = '{username}'`")`n"
    llm_config = @{ provider = "mock"; temperature = 0.1 }
} | ConvertTo-Json -Depth 4

Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/audit" -Method Post -ContentType "application/json" -Body $body
```

---

## 5. Reproducible Verification Commands

Run the frontend production build, backend test/coverage suite, mutation tests, and CWE benchmark locally:

```powershell
# 1. React + TypeScript + Material UI Production Build (tsc + vite build)
Push-Location frontend; npm run build; Pop-Location

# 2. Unit, Negative, API, SPA & Guardrails Tests with Line Coverage (SRS NFR-04 >= 80%)
.\.venv\Scripts\python.exe -m pytest --cov=app --cov-report=term-missing

# 3. Security Guardrail Mutation Testing (SRS NFR-05 >= 75%)
.\.venv\Scripts\python.exe eval\run_mutation.py

# 4. 30-Sample CWE & OWASP LLM01 Benchmark Suite (offline mock baseline)
.\.venv\Scripts\python.exe eval\run_benchmark.py --provider mock

# Optional: Run benchmark with a live LLM provider (reads key from .env)
.\.venv\Scripts\python.exe eval\run_benchmark.py --provider gemini --model gemini-2.5-flash
```

---

## 6. Verified Benchmark & Security Quality Summary

Baseline evaluation results persisted in [`docs/report/benchmark_results.json`](docs/report/benchmark_results.json) and [`docs/report/mutation_results.json`](docs/report/mutation_results.json) on **Windows Python 3.14.4**:

| Evaluation Dimension | Metric | SRS Target | Verified Result | Status |
| :--- | :--- | :---: | :---: | :---: |
| **Code Coverage** | `app/` Statement Coverage (NFR-04) | ≥ 80% | **95%** (`122 / 122` tests passing via `pytest --cov=app`) | PASS |
| **Mutation Testing** | Security Guardrails Score (NFR-05) | ≥ 75% | **100.00%** (`16 / 16` killed, 0 survived) | PASS |
| **CWE Benchmark (N=30)** | Precision / Recall / F1 / Accuracy | High | **100.0% / 100.0% / 100.0% / 100.0%** (`TP=25, FP=0, TN=5, FN=0`) | PASS |
| **Input Security** | OWASP LLM01 Prompt Injection Block Rate | 100% | **100.0%** (`2 / 2` blocked before LLM call) | PASS |
| **Patch Quality** | Patch Pass@1 (AST Syntax Valid) | ≥ 90% | **100.0%** (`23 / 23` valid Python AST) | PASS |
| **Patch Safety** | Clean Security Rate (0 flagged imports, 0 sinks) | 100% | **100.0%** (`23 / 23` passed OWASP LLM09 & sink checks) | PASS |
| **Qualitative Rubric** | Mean LLM-as-a-Judge Score (1–5 scale) | ≥ 4.00 | **5.00 / 5.00** (offline deterministic rubric) | PASS |
| **Latency** | Static SAST + AST + OPA Overhead (NFR-02) | < 1,500 ms | **Mean 31.04 ms** · Median 25.65 ms · Max 175.64 ms | PASS |
| **OPA Policy Distribution** | 30-Sample Verdict Breakdown | Deterministic | `ALLOW: 5` · `REQUIRE_HUMAN_REVIEW: 23` · `DENY: 0` · `BLOCKED_LLM01: 2` | PASS |

---

## 7. Repository Structure

```text
secaudit-ai/
├── Dockerfile                   # Hardened multi-stage image (Node 22 + Python 3.12 + OPA 1.4.2, non-root)
├── docker-compose.yml           # Local container stack (+ optional --profile ollama)
├── .github/workflows/ci.yml     # GitHub Actions CI/CD (pytest, mutation, benchmark, Bandit, OPA, Vite, Docker)
├── run_app.ps1                  # One-command launcher: single-port prod (:8000) & -Dev HMR (:5173 + :8000)
├── requirements.txt             # Python backend & evaluation dependencies
├── pyproject.toml               # pytest, coverage, and mutmut configuration
├── .env.example                 # Environment variable defaults template
├── app/                         # Core SOLID 5-layer backend (FastAPI + Static SPA, SAST, AST, OPA, Guardrails, LLM Factory)
├── frontend/                    # React + TypeScript + Material UI (MUI) minimalist SPA (Vite + Light/Dark + EN/TR)
│   ├── package.json             # React, MUI, Vite, and TypeScript dependencies
│   ├── vite.config.ts           # Dev proxy (/api -> :8000) and production dist/ build config
│   ├── src/
│   │   ├── theme.ts             # Minimalist MUI Light/Dark theme factory
│   │   ├── api/client.ts        # Typed async REST client (audit, summarize, guardrails, presets, health)
│   │   ├── i18n/translations.ts # Symmetric EN / TR localization dictionary
│   │   └── components/          # Sidebar, CodeAuditTab, GuardrailsTab, GuideTab
│   └── dist/                    # Built static SPA served by FastAPI on GET / and /assets/*
├── policies/security.rego       # Deterministic OPA Rego v1 security policy
├── data/cwe_benchmark.json      # 30-sample CWE + OWASP LLM01 benchmark dataset
├── eval/                        # Benchmark runner, LLM-as-a-Judge rubric, and mutation runner
├── tests/                       # Pytest unit, negative, API, SPA, i18n, and Guardrails integration tests
└── docs/                        # SRS, SDD, HOW_IT_WORKS (TR), SPACE metrics, diagrams, IEEE report & deck
```
