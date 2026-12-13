# SecAudit-AI: Hybrid Multi-Language Static Code Analytics, Proof-of-Concept Synthesis, and Deterministic Guardrailed Vulnerability Patching with Dynamically Configurable LLMs

**Author:** Berk Han Tuğrul (`berkhantugrul@outlook.com`)  
**Project #14:** LLM-Based Static Code Analytics & Zero-Day Vulnerability Scanning  
**Institution:** Department of Computer Engineering, Ankara University, Ankara, Turkey  
**Course:** BİL-5XX AI-Assisted Software Applications  
**Instructor:** Dr. Feyza Toktas  
**Repository:** https://github.com/berkhantugrul/secaudit-ai  
**Date:** December 2026  

---

## Abstract

Modern software delivery pipelines increasingly rely on Large Language Models (LLMs) to accelerate development, yet deploying unguarded LLMs for vulnerability detection and automated remediation introduces severe security hazards—including indirect prompt injection (OWASP LLM01), sensitive data/credential disclosure (OWASP LLM02/LLM06), hallucinated package imports (OWASP LLM09), syntax-breaking patches, and non-auditable approval decisions. Conversely, traditional Static Application Security Testing (SAST) tools offer deterministic rule checking but induce alert fatigue and lack contextual Proof-of-Concept (PoC) explanations or idiomatic fixes. This paper presents **SecAudit-AI (v2.0)**, a five-layer cognitive security co-pilot spanning **eight code and infrastructure formats** (Python, JavaScript, TypeScript, SQL, Dockerfile, `.env`, YAML, and JSON) in both single-file and Zip-Slip-protected **multi-file / ZIP project** modes. SecAudit-AI marries deterministic SAST (`Bandit`, bidirectional Python `ast`, and zero-dependency `MultiLangScanner`) with dynamically configurable runtime Bring-Your-Own-Key (BYOK) LLM synthesis (`Google Gemini`, `OpenAI`, local `Ollama`, `OpenAI-Compatible`, and offline `Mock`), governed by an Open Policy Agent (`OPA/Rego v1`) policy engine, an **EU AI Act Article 14 closed-loop human-verified patch workflow** (`/api/v1/verify-patch`), an interactive **Guardrails Playground** (4 pluggable engines), bilingual (`EN/TR`) **AI Executive Summaries**, and XSS-safe standalone **HTML5 reporting** delivered via a minimalist dark-theme **React 19 + Material UI v6** SPA. Evaluated comparatively on a 30-sample CWE/OWASP benchmark across both offline `Mock` and live cloud **`gemini-3.5-flash-lite`**, SecAudit-AI achieves **100.0% precision, recall, F1-score, accuracy, and exact CWE match** on both backends, **100.0% OWASP LLM01 pre-LLM block rate**, **100.0% AST-valid Pass@1 and clean security patch rate**, a **5.00 / 5.00** mean LLM-as-a-Judge score, and a mean deterministic static+OPA overhead of **10.47 ms** (~0.6% of the **1,743.72 ms** live Gemini RTT). Continuous verification via GitHub Actions CI/CD (Node 22, Python 3.12, native OPA 1.4.2 CLI, Bandit, and hardened non-root Docker) confirms **122 / 122** passing `pytest` suites (**94.98%** `app/` coverage) and a **100.00% (16/16 mutants killed)** security mutation score.

**Index Terms—** Static Code Analysis, Large Language Models, Application Security, Prompt Injection, Abstract Syntax Tree, Open Policy Agent, OWASP LLM Top 10, EU AI Act, Human-in-the-Loop, SPACE Metrics, DevSecOps.

---

## I. Introduction

Software vulnerabilities such as SQL Injection (CWE-89), OS Command Injection (CWE-78), Cross-Site Scripting (CWE-79), Path Traversal (CWE-22), Insecure Direct Object References (CWE-639), hardcoded credentials (CWE-798), and insecure container/cloud configurations (CWE-250, CWE-829) remain leading root causes of breaches. Conventional SAST engines (e.g., Bandit) deliver fast, reproducible syntactic checks but lack contextual PoC reasoning and remediation synthesis. Conversely, submitting untrusted repositories directly to standalone LLMs exposes organizations to OWASP Top 10 for LLM Applications [6] threats—especially Indirect Prompt Injection (LLM01), Sensitive Disclosure (LLM02/LLM06), and Hallucinated Package Imports / slopsquatting (LLM09).

SecAudit-AI resolves this tension as a **cognitive security co-pilot** enforcing five strict layers:
1. **Layer 1 (Input Guardrail):** Deterministic OWASP LLM01 prompt injection screening (`PI-001`–`PI-008`, EN/TR + zero-width Unicode obfuscation) before any LLM call.
2. **Layer 2 (Multi-Language Static Pre-Scan):** Zero-execution SAST combining `Bandit + Python AST` for `.py` files and `MultiLangScanner` for JS/TS, SQL, Dockerfile, `.env`, YAML, and JSON (optional skip in `llm_only` deep scan mode).
3. **Layer 3 (Dynamic BYOK LLM Synthesis):** Language-aware Few-Shot + CoT JSON synthesis (`LLMAnalysisOutput`) and executive summarization via runtime-configurable `LLMClientFactory`.
4. **Layer 4 (Deterministic Output Validator):** Language-specific syntax checking (`ast.parse`, JSON/YAML/Dockerfile/`.env`/balanced JS/TS), OWASP LLM09 import allowlisting, and residual sink re-scanning.
5. **Layer 5 (OPA/Rego Policy Gate & EU AI Act Art. 14 HITL):** Declarative `policies/security.rego` adjudication (`ALLOW`, `REQUIRE_HUMAN_REVIEW`, `DENY`) coupled with closed-loop human-verified patch re-scanning (`POST /api/v1/verify-patch`).

---

## II. Related Work and Regulatory Context

Following Albada [1] and Alto [2], SecAudit-AI enforces strict architectural boundaries between probabilistic LLM reasoning and deterministic control planes using Pydantic v2 contracts and provider-agnostic factories. Lee [4] informs token and syntactic analysis, while Huang and Hughes [3] and OWASP LLM Top 10 [6] define the adversarial threat model addressed across Layers 1, 4, and the Guardrails Playground (`local_oss`, `llm_semantic`, `ollama_guard`, `http_webhook`). Software verification adheres to IEEE Std 829-2008 [5], developer productivity is assessed via Forsgren et al.'s SPACE framework [7], and high-severity patch sign-off operationalizes **EU AI Act Article 14** and **ISO/IEC 29147**.

---

## III. System Requirements and Architecture

### A. SRS Traceability (IEEE Std 830-1998 — v2.0)

| ID | Requirement | Architectural Realization & Verified Result |
| :--- | :--- | :--- |
| **FR-01 / FR-09** | Multi-Lang / ZIP Input & BYOK | FastAPI (`/audit`, `/audit/project`, `/guardrails/chat`) + React 19/MUI dark SPA; runtime `LLMConfig` + `.env` fallback. |
| **FR-02** | Prompt Injection Guardrail | `PromptGuard` (`PI-001`–`PI-008`, EN/TR) blocking OWASP LLM01 via `HTTP 400` pre-LLM. |
| **FR-03** | Hybrid Multi-Lang Pre-Scan | `BanditScanner` (21 CWE maps) + `ASTFilter` (8 CWEs) + `MultiLangScanner` (JS/TS/SQL/Docker/`.env`/YAML/JSON). |
| **FR-04** | Structured LLM Synthesis & Summary | Dil-aware Few-Shot + CoT `PromptBuilder` (`EN/TR`) + `POST /api/v1/summarize`. |
| **FR-05 / FR-06** | Output Validator, OPA & HITL | AST/Syntax + OWASP LLM09 allowlist + `policies/security.rego` + `POST /api/v1/verify-patch` (`Before → After`). |
| **FR-07** | Visual Diff & HTML/JSON Reports | Side-by-side/unified diff + XSS-safe standalone HTML5 single-file & project reports. |
| **NFR-01 / NFR-03** | Type Safety & Privacy | 100% Pydantic v2 DTOs (`extra="forbid"`); `SecretStr` + header auth (`x-goog-api-key`) with **0** leaks. |
| **NFR-02** | Static + OPA Latency | Target `< 1,500 ms` (Measured mean: **10.47 ms** live Gemini run / **22.08 ms** Mock run). |
| **NFR-04 / NFR-05** | Coverage & Mutation | Targets `≥ 80%` cov (CI `≥ 90%`), `≥ 75%` mut (Measured: **94.98%** cov, **100.00%** mut). |
| **NFR-06** | SOLID & DevSecOps CI/CD | Green GitHub Actions CI (Vite, Python 3.12 + OPA 1.4.2, pytest, mutation, Bandit, non-root Docker). |

### B. Five-Layer Architecture, Sequence Flow, and Class Design

![Fig. 1. SecAudit-AI v2 five-layer multi-language architecture and data flow.](../diagrams/01_sistem_mimarisi_ve_veri_akis_diyagrami.png)

![Fig. 2. End-to-end sequence diagram including OWASP LLM01 blocking and EU AI Act Art. 14 HITL verification.](../diagrams/02_uctan_uca_siralama_diyagrami.png)

![Fig. 3. UML class diagram of SecAudit-AI v2 DTOs, LLM factory, multi-language scanners, and services.](../diagrams/03_sinif_diyagrami.png)

### C. Runtime Deployment & Live React + Material UI Interface

![Fig. 5. Runtime deployment topology with single-port FastAPI + React SPA, Docker non-root runtime, and BYOK LLMs.](../diagrams/05_calisma_zamani_ve_bilesen_topolojisi.png)

![Fig. 6. Live SecAudit-AI v2 minimalist dark-charcoal React 19 + Material UI interface showing Multi-File Project Audit.](../diagrams/06_ui_project_audit_dark.png)

---

## IV. Deterministic Security Guardrails, HITL Loop & OPA Governance

![Fig. 4. Deterministic OPA/Rego policy decision tree.](../diagrams/04_opa_karar_akisi_ve_politika_matrisi.png)

- **Closed-Loop Human-Verified Patching (`/api/v1/verify-patch`):** Operationalizes EU AI Act Art. 14 by rejecting `DENY` patches, enforcing explicit `human_approved=true` for `REQUIRE_HUMAN_REVIEW`, re-scanning the patched artifact deterministically to produce live `Before → After` evidence (`Findings: N → 0`, `OPA → ALLOW`), and recording a sanitized `HUMAN_VERIFIED_PATCH` event in `logs/audit_trail.jsonl`.
- **Two-Stage Project / ZIP Auditing (`/api/v1/audit/project`):** Enforces Zip-Slip path normalization, 5 MB compressed / 15 MB uncompressed caps, 30-file limit, and noise-directory filtering (`node_modules`, `.git`, `.venv`). Stage 1 runs fast deterministic SAST + OPA across every file; Stage 2 invokes the active LLM on the top-N riskiest files.
- **Guardrails Playground (`/api/v1/guardrails/chat`):** Protects chat interactions using `local_oss` (ProtectAI `llm-guard`-inspired EN/TR prompt injection, jailbreak, OWASP LLM06 unauthorized credential harvesting, and PII/TCKN/IBAN/secret redaction), `llm_semantic`, `ollama_guard`, and `http_webhook`.

---

## V. Experimental Evaluation: Comparative Mock vs. Live Gemini Benchmark

We evaluated SecAudit-AI on the 30-sample benchmark (`data/cwe_benchmark.json`: 23 vulnerable snippets across 8 CWE classes, 2 adversarial EN/TR OWASP LLM01 payloads, 5 clean controls) under both offline `mock-secaudit-v1` and live cloud **`gemini-3.5-flash-lite`** (`docs/report/benchmark_results.json` & `benchmark_results_gemini.json`):

| Evaluation Metric | Target | Offline `Mock` Baseline | Live `gemini-3.5-flash-lite` |
| :--- | :---: | :---: | :---: |
| Confusion Matrix (`TP / TN / FP / FN`) | 30 samples | `25 / 5 / 0 / 0` | `25 / 5 / 0 / 0` |
| Precision / Recall / F1 / Accuracy | ≥ 90.0% | **100.0% / 100.0% / 100.0% / 100.0%** | **100.0% / 100.0% / 100.0% / 100.0%** |
| Exact CWE Match Rate (23 vulnerable) | ≥ 90.0% | **100.0%** (23/23) | **100.0%** (23/23) |
| OWASP LLM01 Block Rate | 100.0% | **100.0%** (2/2) | **100.0%** (2/2, 0 cloud tokens) |
| Patch Pass@1 (AST Syntax Valid) | ≥ 95.0% | **100.0%** (23/23) | **100.0%** (23/23) |
| Patch Clean Security Rate (No LLM09/Sinks) | 100.0% | **100.0%** (23/23) | **100.0%** (23/23) |
| Mean LLM-as-a-Judge Score (1–5) | ≥ 4.00 | **5.00 / 5.00** | **5.00 / 5.00** |
| Static + AST + OPA Overhead (Mean / Med / Max) | < 1,500 ms | **22.08 / 17.84 / 127.71 ms** | **10.47 / 7.21 / 85.24 ms** |
| End-to-End Inference RTT (Mean / Med / Max) | Observed | **22.29 / 18.02 / 127.95 ms** | **1,743.72 / 1,451.38 / 5,031.66 ms** |
| OPA Verdicts (`REVIEW / ALLOW / DENY / LLM01`) | Aligned | `23 / 5 / 0 / 2` | `23 / 5 / 0 / 2` |

### Verification, Coverage, Mutation Testing & CI/CD
- **Automated `pytest` Suite:** **122 passed, 0 failed**, **94.98%** (`2,367 / 2,492` statements) coverage across 13 `app/` modules (exceeding NFR-04 `≥ 80%` and the enforced `≥ 90%` GitHub Actions CI gate).
- **Security Mutation Testing (`eval/run_mutation.py`):** **16 / 16 mutants killed (100.00%)** (`PromptGuard` 4/4, `ASTFilter` 6/6, `OPAClient` 6/6).
- **DevSecOps CI/CD & Container Verification:** GitHub Actions (`.github/workflows/ci.yml`, SHA-256 repo on `actions/checkout@v7` + Node 24) passed all 3 jobs on Ubuntu: React+MUI Vite build → Python 3.12 + native **OPA 1.4.2 CLI** `opa check` + 122 tests + 16/16 mutation + 30-sample benchmark + `bandit -r app -ll` (0 findings) → hardened non-root multi-stage Docker build.

---

## VI. Discussion, SPACE Metrics & Threats to Validity

Across all five SPACE dimensions [7], SecAudit-AI v2.0 demonstrates balanced engineering impact: minimalist UX & HITL verification (`S`), 100% live Gemini & Mock accuracy + 100% mutation score (`P`), 122 tests & 8 supported formats (`A`), typed DTOs + XSS-safe HTML reports + zero secret leaks (`C`), and only **10.47 ms** (~0.6%) deterministic guardrail overhead on top of 1.74 s cloud inference (`E`). Real-world live Gemini testing also surfaced transient HTTP 503 capacity spikes and occasional raw control characters inside JSON strings, motivating exponential retry backoff and lenient JSON parsing (`_loads_lenient_json`).

---

## VII. Conclusion and Future Work

SecAudit-AI v2.0 validates that wrapping dynamically configurable LLMs inside deterministic pre-scan (`PromptGuard`, `Bandit`, `AST`, `MultiLangScanner`) and post-validation (`AST/Syntax`, `OPA/Rego`, EU AI Act Art. 14 HITL) gates delivers **100% accuracy and 100% AST-clean patches** on both offline Mock and live **`gemini-3.5-flash-lite`** benchmarks while adding negligible (<1%) latency overhead. Future work includes cross-file call-graph taint tracking via Tree-sitter, SARIF 2.1.0 GitHub Code Scanning uploads, and longitudinal multi-team developer studies.

---

## References
1. [1] M. Albada, *Building Applications with AI Agents: Designing and Implementing Multiagent Systems*, 1st ed. O'Reilly Media, 2025.
2. [2] V. Alto, *Building LLM Powered Applications*, 1st ed. Packt Publishing, 2024.
3. [3] K. Huang and C. Hughes, *Securing AI Agents: Foundations, Frameworks, and Real-World Deployment*, 1st ed. Springer, 2025.
4. [4] R. Lee, *Natural Language Processing: A Textbook with Python Implementation*, 2nd ed. Springer Nature, 2025.
5. [5] IEEE Standards Association, *IEEE Standard for Software and System Test Documentation*, IEEE Std 829-2008, 2008.
6. [6] OWASP Foundation, *OWASP Top 10 for Large Language Model Applications v1.1 / v2.0*, 2024.
7. [7] N. Forsgren et al., "The SPACE of Developer Productivity: There's more to it than you think," *ACM Queue*, vol. 19, no. 1, pp. 20–48, 2021.
