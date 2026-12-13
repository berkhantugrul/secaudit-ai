# Quantitative SPACE Framework Analysis — SecAudit-AI

**Project:** SecAudit-AI — LLM-Based Static Code Analytics & Zero-Day Vulnerability Scanning (Project #14)  
**Course:** BİL-5XX AI-Assisted Software Applications, Department of Computer Engineering, Ankara University  
**Framework Reference:** N. Forsgren et al., *"The SPACE of Developer Productivity: There's more to it than you think,"* ACM Queue, vol. 19, no. 1, pp. 20–48, 2021 [7].  
**Measurement Baseline:** Python 3.14.4 (Windows), `pytest --cov=app`, `eval/run_mutation.py`, `eval/run_benchmark.py --provider mock` (`docs/report/benchmark_results.json`, `docs/report/mutation_results.json`).

---

## 1. Executive Summary

Following Forsgren et al. [7], evaluating an AI-assisted software security tool solely on throughput (e.g., lines scanned per minute) produces a distorted picture of engineering effectiveness. SecAudit-AI is evaluated across all five balanced **SPACE** dimensions—**S**atisfaction and Well-Being, **P**erformance, **A**ctivity, **C**ommunication and Collaboration, and **E**fficiency and Flow—connecting measured software engineering metrics directly to IEEE Std 830 SRS non-functional requirements (NFR-01 through NFR-06) and regulatory governance (OWASP LLM Top 10 [6], EU AI Act Article 14).

| SPACE Dimension | Primary Indicator | SRS / Target | Measured Value | Status |
| :--- | :--- | :---: | :---: | :---: |
| **S — Satisfaction** | Alert deduplication, PoC + Unified Diff clarity, BYOK freedom, Human-in-the-Loop sign-off | Zero lock-in & EU AI Act Art. 14 | 5 runtime providers, 100% structured DTO + diff, 23/23 critical/high gated | **PASS** |
| **P — Performance** | 30-Sample CWE Benchmark Precision / Recall / F1 / Accuracy | >= 90.0% | **100.0% / 100.0% / 100.0% / 100.0%** (`TP=25, TN=5, FP=0, FN=0`) | **PASS** |
| **P — Performance** | OWASP LLM01 Prompt Injection Block Rate | 100.0% | **100.0%** (`2/2` adversarial attacks blocked pre-LLM) | **PASS** |
| **P — Performance** | Patch Pass@1 (AST Valid) & Clean Security Rate | >= 95.0% / 100% | **100.0%** (`23/23`) / **100.0%** (`23/23`) | **PASS** |
| **P — Performance** | Mean LLM-as-a-Judge Quality Score (1–5 Rubric) | >= 4.00 / 5.00 | **5.00 / 5.00** (deterministic offline rubric) | **PASS** |
| **P — Performance** | Core Code Coverage (NFR-04) & Mutation Score (NFR-05) | >= 80% / >= 75% | **99.11%** (`99%`, `777/784` stmts) / **100.00%** (`16/16` mutants killed) | **PASS** |
| **A — Activity** | Automated Test Suite & Deterministic Security Controls | Comprehensive | **60 passed** (`0` failed, `1.80s`), 5 pipeline layers, 8 PromptGuard rules, 16 mutants | **PASS** |
| **C — Communication** | Structured DTO Compliance (NFR-01) & Secret Isolation (NFR-03) | 100% / 0 leaks | **100%** Pydantic v2 DTO schema compliance; **0** API key leaks (`SecretStr`) | **PASS** |
| **E — Efficiency** | Deterministic Static + AST + OPA Latency (NFR-02) | < 1500 ms | Mean **31.04 ms** · Median **25.65 ms** · Max **175.64 ms** | **PASS** |

---

## 2. Dimension-by-Dimension Quantitative Analysis

### 2.1. S — Satisfaction and Well-Being

Developer burnout in Application Security (AppSec) stems heavily from **SAST alert fatigue**, cryptic rule codes without remediation guidance, and opaque AI tools that force engineers to gamble on unverified patches.

- **Cognitive Load Reduction:** Every vulnerability finding synthesized by SecAudit-AI includes the exact CWE identifier, OWASP Top 10 (2021) category, line number, plain-English root cause, a controlled Proof-of-Concept (PoC) exploit scenario, and a side-by-side plus unified diff (`a/file` -> `b/file`).
- **Signal Deduplication:** `AuditService._deduplicate_findings()` merges overlapping Bandit and AST alerts by `(cwe_id, line_number, rule_id)`, preventing duplicate noise before prompting the LLM or presenting results in the Streamlit Audit Studio.
- **Zero Vendor Lock-In (BYOK Freedom):** Developers switch seamlessly among `gemini`, `openai`, `ollama` (air-gapped local privacy), `openai_compatible`, and offline `mock` at runtime via the Streamlit sidebar or API payload (`AuditRequest.llm_config`).
- **Psychological Safety & Human Agency (EU AI Act Art. 14):** Rather than silently auto-merging high-risk security edits, `policies/security.rego` routes all 23 CRITICAL/HIGH remediations in the benchmark to `REQUIRE_HUMAN_REVIEW`, keeping the developer firmly in command.

### 2.2. P — Performance (Quality, Reliability, and Security Assurance)

In AppSec engineering, *performance* means true vulnerability detection accuracy and defect-free remediation—not raw code volume.

1. **30-Sample CWE/OWASP Benchmark (`docs/report/benchmark_results.json`):**
   - **Dataset Breakdown:** 23 vulnerable Python files across 8 CWE categories (`CWE-89`: 5, `CWE-78`: 3, `CWE-79`: 3, `CWE-22`: 3, `CWE-639`: 3, `CWE-95`: 2, `CWE-502`: 2, `CWE-798`: 2), 2 adversarial OWASP LLM01 indirect prompt injection payloads (`BENCH-24` English, `BENCH-25` Turkish), and 5 clean secure control functions (`BENCH-26`–`BENCH-30`).
   - **Confusion Matrix:** `TP = 25`, `TN = 5`, `FP = 0`, `FN = 0` -> **Precision = 100.0%**, **Recall = 100.0%**, **F1-Score = 100.0%**, **Accuracy = 100.0%**.
   - **Adversarial Defense (OWASP LLM01):** **100.0%** block rate (`2/2` blocked at Layer 1 before any LLM invocation).
   - **Patch Synthesis Quality:** **100.0%** AST syntax Pass@1 (`23/23`), **100.0%** Clean Security Rate (`23/23` free of OWASP LLM09 hallucinated packages and residual dangerous sinks), and **5.00 / 5.00** mean LLM-as-a-Judge rubric score (`detection_accuracy`, `patch_security`, `functional_preservation`, `poc_clarity`).

2. **Code Coverage (`pytest --cov=app --cov-report=term-missing`):**
   - Overall `app/` statement coverage: **99.11%** (reported as **99%**, `777 / 784` statements executed, only `7` missed)—exceeding NFR-04 (`>= 80%`) by **+19.11 percentage points**.
   - Module breakdown: `app/api/main.py` **100%** (40/40), `app/config.py` **100%** (32/32), `app/llm/prompts.py` **100%** (12/12), `app/schemas/audit_dto.py` **100%** (77/77), `app/security/bandit_scanner.py` **100%** (75/75), `app/security/opa_client.py` **100%** (48/48), `app/security/prompt_guard.py` **100%** (29/29), `app/services/audit_service.py` **100%** (68/68), `app/llm/client.py` **98%** (262/266), `app/security/ast_filter.py` **98%** (134/137).

3. **Security Mutation Testing (`docs/report/mutation_results.json`):**
   - **16 / 16 mutants killed (0 survived) = 100.00% Mutation Score**—exceeding NFR-05 (`>= 75%`) by **+25.00 percentage points**:
     - `app/security/prompt_guard.py`: 4/4 killed (`M01`–`M04`).
     - `app/security/ast_filter.py`: 6/6 killed (`M05`–`M10`).
     - `app/security/opa_client.py`: 6/6 killed (`M11`–`M16`).

### 2.3. A — Activity (Engineering Output and Artifact Volume)

Activity metrics capture the tangible verification and architectural surface built to sustain repeatable DevSecOps workflows:

| Engineering Activity Artifact | Measured Count | Verification Scope |
| :--- | :---: | :--- |
| Architectural Pipeline Layers | **5** | PromptGuard -> Bandit+AST -> Dynamic LLM -> AST Filter -> OPA Rego |
| Core Application Python Modules (`app/`) | **10** | 784 executable statements across API, Config, DTOs, LLM, Security, Service |
| Automated Unit & Negative Tests (`tests/`) | **60** | 100% pass rate in **1.80 s** (`0` failures, `0` pytest-asyncio warnings) |
| Security AST Mutation Targets (`eval/run_mutation.py`) | **16** | Operator, boolean, threshold, and policy-gate fault injections |
| PromptGuard Detection Rules (`PI-001`–`PI-008`) | **8** | English/Turkish overrides, OPA bypass, exfiltration, spoofing, zero-width |
| Bandit-to-CWE Mappings + AST CWE Detectors | **21 + 8** | Covers OWASP Top 10 & CWE/SANS Top 25 without code execution |
| AST Output Allowlisted Third-Party Packages (+ stdlib) | **21 + stdlib** | Deterministic defense against OWASP LLM09 hallucinated imports |
| Runtime LLM Providers & Jury Demo Presets | **5 & 7** | Seamless cloud/local/offline execution + interactive Streamlit UI |

### 2.4. C — Communication and Collaboration

Security findings fail when they cannot be shared unambiguously across developers, security analysts, and compliance auditors.

- **Strict Machine-Readable Contracts (NFR-01):** All API boundaries (`AuditRequest`, `LLMConfig`, `StaticFinding`, `VulnerabilityItem`, `LLMAnalysisOutput`, `ASTValidationResult`, `PolicyDecision`, `AuditResponse`) are enforced via Pydantic v2 DTOs (`extra="forbid"` on request inputs), eliminating ad-hoc prose parsing between teams.
- **Explicit Policy Provenance:** Every `PolicyDecision` emits structured `reasons` explicitly citing either OWASP LLM09 (`DENY`), EU AI Act Article 14 (`REQUIRE_HUMAN_REVIEW`), or clean gate passage (`ALLOW`), along with `engine_mode` (`opa-cli` vs. `python-rego-fallback`).
- **PR-Ready Artifacts & Zero-Leakage Audit Trail (NFR-03):** The Streamlit UI exports a sanitized `.json` report and standard unified diff ready for pull-request review, while `AuditService` appends sanitized telemetry to `logs/audit_trail.jsonl`—guaranteeing **0** API key leaks through `pydantic.SecretStr` and error-path redaction (`_redact_secret()`).

### 2.5. E — Efficiency and Flow

Uninterrupted developer flow requires security feedback fast enough to run interactively inside an IDE/browser loop without blocking commits.

- **Sub-Second Deterministic Overhead (NFR-02):** Across the 28 non-blocked benchmark samples, the full deterministic pipeline (PromptGuard + Bandit in-process scan + AST input inspection + AST patch validation + OPA Rego evaluation + unified diff generation) measured:
  - **Mean Latency:** **31.04 ms** (**48.3× faster** than the 1,500 ms NFR-02 budget)
  - **Median Latency:** **25.65 ms** (**58.5× faster** than budget)
  - **Maximum Latency:** **175.64 ms** (first cold `BanditManager` initialization on `BENCH-01`; all subsequent warm audits ran in **22.31 ms – 28.76 ms**)
- **Fail-Fast Token & Time Conservation:** OWASP LLM01 attacks (`BENCH-24`, `BENCH-25`) are rejected synchronously at Layer 1 (`HTTP 400`) in sub-millisecond time, avoiding wasted LLM API cost and network round-trips.
- **Fast Automated CI Regression Feedback:** All **60** unit, negative, and ASGI integration tests execute offline in **1.80 seconds**, keeping inner-loop TDD iteration instantaneous.

---

## 3. Threats to Validity and Future SPACE Tracking

1. **Deterministic Mock vs. Live Cloud LLM Variance:** Current benchmark metrics reflect the deterministic `MockLLMClient` to ensure 100% reproducible academic verification. Under live cloud/local LLMs (`gemini`, `openai`, `ollama`), network latency (typically 1–5 s) and stochastic patch phrasing will vary; however, Layers 1, 2, 4, and 5 preserve identical sub-35 ms deterministic enforcement.
2. **Longitudinal Human Study:** While architectural indicators (deduplication, PoC clarity, human sign-off, unified diffs) serve as strong proxies for Satisfaction and Communication, future work will instrument opt-in developer telemetry (mean time to remediate PR vulnerabilities and Likert-scale satisfaction surveys) in a live multi-team CI deployment.

---

## References

- [5] IEEE Standards Association, *IEEE Standard for Software and System Test Documentation*, IEEE Std 829-2008, 2008.
- [6] OWASP Foundation, *OWASP Top 10 for Large Language Model Applications v1.1 / v2.0*, 2024.
- [7] N. Forsgren et al., "The SPACE of Developer Productivity: There's more to it than you think," *ACM Queue*, vol. 19, no. 1, pp. 20–48, 2021.
