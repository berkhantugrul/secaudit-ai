# Quantitative SPACE Framework Analysis — SecAudit-AI (v2.0)

**Project:** SecAudit-AI — LLM-Based Static Code Analytics & Zero-Day Vulnerability Scanning (Project #14)  
**Author:** Berk Han Tuğrul (`berkhantugrul@outlook.com`)  
**Course:** BİL-5XX AI-Assisted Software Applications, Department of Computer Engineering, Ankara University  
**Instructor:** Dr. Feyza Toktas  
**Framework Reference:** N. Forsgren et al., *"The SPACE of Developer Productivity: There's more to it than you think,"* ACM Queue, vol. 19, no. 1, pp. 20–48, 2021 [7].  
**Measurement Baseline:** Python 3.14.4 (Windows) & Ubuntu Linux CI (Python 3.12 + OPA 1.4.2 CLI), `pytest --cov=app`, `eval/run_mutation.py`, `eval/run_benchmark.py` (`benchmark_results.json` & `benchmark_results_gemini.json`, `mutation_results.json`).

---

## 1. Executive Summary

Following Forsgren et al. [7], evaluating an AI-assisted security co-pilot solely on raw throughput obscures defect risk and developer cognitive load. SecAudit-AI v2.0 is evaluated across all five balanced **SPACE** dimensions—**S**atisfaction and Well-Being, **P**erformance, **A**ctivity, **C**ommunication and Collaboration, and **E**fficiency and Flow—connecting measured metrics directly to IEEE Std 830 SRS requirements (FR-01–FR-09, NFR-01–NFR-06), OWASP LLM Top 10 [6], and EU AI Act Article 14.

| SPACE Dimension | Primary Indicator | SRS / Target | Measured Value (v2.0) | Status |
| :--- | :--- | :---: | :---: | :---: |
| **S — Satisfaction** | Minimalist dark React+MUI SPA, EN/TR localization, BYOK freedom, closed-loop HITL verification | Zero lock-in & EU AI Act Art. 14 | 5 runtime providers, 8 code/config formats, 1-click Before→After verification (`N → 0`), HTML export | **PASS** |
| **P — Performance** | 30-Sample CWE Benchmark — **Mock vs. Live `gemini-3.5-flash-lite`** | ≥ 90.0% | **Both 100.0% P / 100.0% R / 100.0% F1 / 100.0% Acc** (`TP=25, TN=5, FP=0, FN=0`, 100% exact CWE) | **PASS** |
| **P — Performance** | OWASP LLM01 Prompt Injection Block Rate | 100.0% | **100.0%** (`2/2` blocked pre-LLM, 0 Gemini tokens spent) | **PASS** |
| **P — Performance** | Patch Pass@1 (AST Valid) & Clean Security Rate (Mock & Live Gemini) | ≥ 95.0% / 100% | **100.0%** (`23/23`) / **100.0%** (`23/23`) on both Mock & `gemini-3.5-flash-lite` | **PASS** |
| **P — Performance** | Mean LLM-as-a-Judge Quality Score (1–5 Rubric) | ≥ 4.00 / 5.00 | **5.00 / 5.00** (both Mock and Live `gemini-3.5-flash-lite`) | **PASS** |
| **P — Performance** | Core Code Coverage (NFR-04) & Mutation Score (NFR-05) | ≥ 80% (CI ≥ 90%) / ≥ 75% | **94.98%** (`95%`, `2,367/2,492` stmts) / **100.00%** (`16/16` mutants killed) | **PASS** |
| **A — Activity** | Automated Test Suite, Multi-Lang & DevOps Surface | Comprehensive | **122 passed** (`0` failed), 13 backend modules, 8 languages, GitHub Actions CI + Docker | **PASS** |
| **C — Communication** | Structured DTO Compliance (NFR-01), Reports & Privacy (NFR-03) | 100% / 0 leaks | **100%** Pydantic v2 DTOs, AI executive summary, XSS-safe HTML reports, **0** `SecretStr` leaks | **PASS** |
| **E — Efficiency** | Deterministic Static+OPA Overhead vs. Live Gemini E2E RTT (NFR-02) | Static < 1,500 ms | Static+OPA mean **10.47 ms** (Gemini run) / **22.08 ms** (Mock); Live Gemini E2E mean **1,743.72 ms** | **PASS** |

---

## 2. Dimension-by-Dimension Quantitative Analysis

### 2.1. S — Satisfaction and Well-Being
- **Minimalist Dark-Theme React 19 + Material UI v6 SPA:** Replaces cluttered multi-port scripts with a single-port (`:8000`) responsive workspace offering instant `EN | TR` switching, `Single File | Project (Multi-File / ZIP)` mode toggle, and collapsible advanced controls.
- **Alert Deduplication & Actionable PoCs:** Overlapping SAST/AST alerts are merged by `(cwe_id, line_number, rule_id)`, while every finding delivers root-cause analysis, controlled PoC, side-by-side + unified diff, and an optional AI executive summary.
- **Closed-Loop Human Agency (EU AI Act Art. 14):** Developers review diffs and explicitly sign off via `POST /api/v1/verify-patch`, receiving immediate deterministic **Before → After** proof (`Findings: N → 0`, `OPA: REQUIRE_HUMAN_REVIEW → ALLOW`) while `DENY` patches remain strictly unapplicable.

### 2.2. P — Performance (Comparative Empirical Evaluation: Mock vs. Live Gemini)

| Metric (30-Sample CWE/OWASP Suite) | Offline Deterministic (`mock-secaudit-v1`) | Live Cloud LLM (`gemini-3.5-flash-lite`) |
| :--- | :---: | :---: |
| Confusion Matrix (`TP / TN / FP / FN`) | `25 / 5 / 0 / 0` | `25 / 5 / 0 / 0` |
| Precision / Recall / F1 / Accuracy | **100.0% / 100.0% / 100.0% / 100.0%** | **100.0% / 100.0% / 100.0% / 100.0%** |
| Exact CWE Match Rate (23 vulnerable) | **100.0%** (`23/23`) | **100.0%** (`23/23`) |
| OWASP LLM01 Block Rate (2 adversarial) | **100.0%** (`2/2`) | **100.0%** (`2/2`, 0 cloud tokens) |
| Patch Pass@1 (AST Syntax Valid) | **100.0%** (`23/23`) | **100.0%** (`23/23`) |
| Patch Clean Security Rate (0 LLM09 / 0 Sinks) | **100.0%** (`23/23`) | **100.0%** (`23/23`) |
| Mean LLM-as-a-Judge Score (1–5 Rubric) | **5.00 / 5.00** | **5.00 / 5.00** |
| Static + AST + OPA Overhead (Mean / Med / Max) | **22.08 / 17.84 / 127.71 ms** | **10.47 / 7.21 / 85.24 ms** |
| End-to-End Audit Latency (Mean / Med / Max) | **22.29 / 18.02 / 127.95 ms** | **1,743.72 / 1,451.38 / 5,031.66 ms** |
| OPA Verdicts (`REVIEW / ALLOW / DENY / LLM01`) | `23 / 5 / 0 / 2` | `23 / 5 / 0 / 2` |

- **Automated Verification (`pytest --cov=app`):** **122 passed, 0 failed**, **94.98%** (`95%`, `2,367 / 2,492` statements) overall coverage—exceeding NFR-04 (`≥ 80%`) and the enforced GitHub Actions CI gate (`≥ 90%`).
- **Mutation Testing (`eval/run_mutation.py`):** **16 / 16 mutants killed (100.00%)** across `PromptGuard`, `ASTFilter`, and `OPAClient`—exceeding NFR-05 (`≥ 75%`) by `+25.00` percentage points.

### 2.3. A — Activity (Engineering Output & DevSecOps Surface)

| Engineering Artifact | Measured Count | Verification Scope |
| :--- | :---: | :--- |
| Core Application Python Modules (`app/`) | **13** | `2,492` executable statements across API, Config, DTOs, LLM, Security, MultiLang, Project, Reports |
| Automated Unit, Negative, SPA & API Tests (`tests/`) | **122** | 100% pass rate on Windows Python 3.14 & Ubuntu CI Python 3.12 + OPA 1.4.2 |
| Supported Code & Infrastructure Formats | **8** | Python, JavaScript, TypeScript, SQL, Dockerfile, `.env`, YAML, JSON |
| Security AST Mutation Targets (`eval/run_mutation.py`) | **16** | 100% killed (`M01`–`M16`) |
| PromptGuard + Guardrails Playground Engines | **8 rules + 4 engines** | OWASP LLM01, LLM06 credential harvesting, PII/secret redaction (`local_oss`, `llm_semantic`, `ollama_guard`, `http_webhook`) |
| GitHub Actions CI Jobs & Hardened Docker Stages | **3 CI jobs / 3 stages** | Node 22 SPA build → Python 3.12 + OPA 1.4.2 tests/mutation/Bandit → Non-root Docker image |

### 2.4. C — Communication and Collaboration
- **Machine-Readable Contracts (NFR-01):** All 11 REST endpoints enforce Pydantic v2 schemas (`extra="forbid"`).
- **Stakeholder-Ready Outputs:** One-click AI Executive Summaries (`/api/v1/summarize`), standalone print-friendly bilingual HTML5 reports (`/api/v1/report/html` and `/api/v1/report/project/html` with strict `html.escape` XSS protection), and sanitized `logs/audit_trail.jsonl` telemetry (`0` leaked secrets via `SecretStr`).

### 2.5. E — Efficiency and Flow
- **Negligible Guardrail Tax (~0.6% of Cloud RTT):** During the live `gemini-3.5-flash-lite` benchmark, deterministic static+AST+OPA verification averaged **10.47 ms** (median **7.21 ms**, max **85.24 ms**) compared to **1,743.72 ms** mean cloud LLM end-to-end RTT—confirming that deterministic defense-in-depth imposes under **1%** latency overhead while remaining **143× faster** than the 1,500 ms NFR-02 budget.
- **Two-Stage Project Cost Control:** Multi-file / `.zip` scanning filters noise directories (`node_modules/`, `.git/`, `.venv/`), runs sub-50 ms deterministic SAST+OPA across all files, and concentrates cloud LLM calls exclusively on the top-N riskiest files.

---

## 3. Threats to Validity and Future SPACE Tracking
1. **Cloud API Transient Demand:** Live `gemini-3.5-flash-lite` runs experienced transient HTTP 503 demand spikes and occasional unescaped JSON control characters; exponential retry backoff and lenient JSON parsing (`_loads_lenient_json`) mitigated both reliably.
2. **Longitudinal Human Telemetry:** Future enterprise deployments will capture opt-in PR merge time and developer Likert satisfaction scores across multi-team GitHub repositories.
