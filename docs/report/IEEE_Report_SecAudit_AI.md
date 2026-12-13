# SecAudit-AI: Hybrid Static Code Analytics, Proof-of-Concept Synthesis, and Deterministic Guardrailed Vulnerability Patching with Dynamically Configurable LLMs

**Project #14:** LLM-Based Static Code Analytics & Zero-Day Vulnerability Scanning  
**Institution:** Department of Computer Engineering, Ankara University, Ankara, Turkey  
**Course:** BİL-5XX AI-Assisted Software Applications  
**Instructor:** Dr. Feyza Toktas  
**Date:** December 2026  

---

## Abstract

Modern software delivery pipelines increasingly rely on Large Language Models (LLMs) to accelerate development, yet deploying raw LLMs for automated vulnerability detection and code remediation introduces severe reliability and security hazards—including indirect prompt injection (OWASP LLM01), hallucinated third-party package imports (OWASP LLM09), syntax-breaking patches, and non-auditable risk decisions. Conversely, traditional Static Application Security Testing (SAST) tools offer deterministic rule checking but suffer from high alert fatigue and lack contextual Proof-of-Concept (PoC) explanations or idiomatic patches. This paper presents **SecAudit-AI**, a five-layer cognitive security co-pilot for Python applications that marries deterministic SAST (`Bandit` and bidirectional Python `ast` analysis) with dynamically configurable, runtime Bring-Your-Own-Key (BYOK) LLM synthesis (`Google Gemini`, `OpenAI`, local `Ollama`, `OpenAI-Compatible`, and offline `Mock`) governed by an Open Policy Agent (`OPA/Rego`) decision engine aligned with EU AI Act Article 14. Evaluated on a 30-sample CWE/OWASP benchmark spanning eight vulnerability classes, adversarial prompt injections, and clean control functions, SecAudit-AI achieves **100.0% precision**, **100.0% recall**, **100.0% F1-score**, **100.0% OWASP LLM01 block rate**, **100.0% AST-valid Pass@1 patch rate**, a mean LLM-as-a-Judge quality score of **5.00 / 5.00**, and a mean deterministic static+OPA latency of **31.04 ms** (median **25.65 ms**, max **175.64 ms**—well below the 1500 ms NFR-02 budget). Verification via **60** automated `pytest` suites attains **99.11% (`99%`, 777/784 statements)** code coverage across the application core and a **100.00% (16/16 mutants killed)** security mutation testing score.

**Index Terms—** Static Code Analysis, Large Language Models, Application Security, Prompt Injection, Abstract Syntax Tree, Open Policy Agent, OWASP LLM Top 10, EU AI Act, SPACE Metrics.

---

## I. Introduction

Software vulnerabilities such as SQL Injection (CWE-89), OS Command Injection (CWE-78), Cross-Site Scripting (CWE-79), Path Traversal (CWE-22), and Insecure Direct Object References (CWE-639) remain persistent root causes of production breaches across web services. While conventional Static Application Security Testing (SAST) engines such as Bandit provide fast, reproducible syntactic checks, they emit terse warnings that leave developers to manually interpret exploitability and craft safe remediations. On the other hand, passing untrusted source repositories directly to a standalone Large Language Model (LLM) exposes engineering workflows to emerging AI-specific threats cataloged in the OWASP Top 10 for LLM Applications [6], including Indirect Prompt Injection (LLM01) hidden inside source comments, Sensitive Information Disclosure (LLM02), and Overreliance / Hallucinated Package Imports (LLM09).

To resolve this tension, SecAudit-AI adopts a **cognitive security co-pilot** paradigm rather than an autonomous code-committing agent. Every untrusted Python submission traverses a strict five-layer pipeline:

1. **Layer 1 (Input Guardrail):** Deterministic OWASP LLM01 prompt injection screening prior to any LLM call.
2. **Layer 2 (Static Pre-Scan):** Hybrid `Bandit` and Python Abstract Syntax Tree (`ast`) static analysis without ever executing user code.
3. **Layer 3 (Dynamic LLM Synthesis):** Structured Few-Shot + Chain-of-Thought (CoT) vulnerability analysis, PoC explanation, and patch synthesis backed by a runtime Bring-Your-Own-Key (BYOK) provider factory.
4. **Layer 4 (Output AST Filter):** Deterministic AST post-validation enforcing syntax correctness, standard-library/allowlist-only imports (OWASP LLM09), and zero residual dangerous sinks.
5. **Layer 5 (OPA/Rego Policy Gate):** Declarative policy enforcement (`policies/security.rego`) aligning high-severity remediations with EU AI Act Article 14 human oversight.

The principal engineering contributions of this work are fourfold: (i) a SOLID, provider-agnostic Python security pipeline with strict Pydantic v2 Data Transfer Object (DTO) contracts and `SecretStr` credential isolation; (ii) a dual-mode OPA/Rego policy engine supporting native CLI execution with a 1-to-1 Python mirror for seamless cross-platform Windows/Linux reliability; (iii) a reproducible 30-sample CWE/OWASP evaluation suite incorporating LLM-as-a-Judge scoring and 16-mutant security mutation testing; and (iv) a quantitative SPACE developer productivity analysis [7].

---

## II. Related Work and Regulatory Context

Contemporary agentic software engineering emphasizes clear architectural boundaries between stochastic reasoning components and deterministic control planes. Albada [1] details multi-agent and tool-augmented architectures where structured schemas, explicit state handoffs, and deterministic validators prevent cascading reasoning errors. Alto [2] establishes practical design patterns for LLM-powered software applications, highlighting prompt engineering with Few-Shot exemplars, low-temperature decoding, and modular provider abstraction layers to avoid vendor lock-in. Complementing these architectural blueprints, Lee [4] provides foundational Python NLP and representation techniques underpinning token-level and syntactic text analysis.

From an adversarial security perspective, Huang and Hughes [3] systematically analyze threat models targeting AI agents, demonstrating that untrusted data channels—such as code comments and docstrings—frequently serve as indirect prompt injection vectors capable of subverting downstream tool invocations or suppressing vulnerability alerts. The OWASP Top 10 for LLM Applications [6] codifies these risks, notably **LLM01** (Prompt Injection), **LLM02** (Insecure Output Handling / Sensitive Information Disclosure), and **LLM09** (Overreliance and Supply-Chain Hallucination, commonly known as slopsquatting). SecAudit-AI directly neutralizes LLM01 at Layer 1 via compiled regex and zero-width Unicode obfuscation detection, neutralizes LLM02 via Pydantic `SecretStr` masking and error-path redaction (`_redact_secret()`), and neutralizes LLM09 at Layer 4 via AST import allowlisting.

Beyond technical security controls, software verification and governance standards anchor the evaluation methodology. Test planning, negative testing, and traceability follow IEEE Std 829-2008 [5], while developer productivity impact is evaluated through Forsgren et al.'s multidimensional SPACE framework [7]. Finally, high-risk automated security modifications align with **EU AI Act Article 14** (Human Oversight) and **ISO/IEC 29147** responsible vulnerability disclosure by mandating explicit human sign-off whenever a `CRITICAL` or `HIGH` severity patch is proposed.

---

## III. System Requirements and Architecture

### A. SRS Functional and Non-Functional Requirements

Following IEEE Std 830-1998 (`docs/SRS_IEEE830.md`), the Software Requirements Specification defines nine functional requirements (`FR-01`–`FR-09`) and six measurable non-functional requirements (`NFR-01`–`NFR-06`). Table I summarizes the requirement-to-verification traceability matrix.

**TABLE I — Key SRS Requirements, Architectural Realization, and Verified Metrics**

| ID | Requirement | Architectural Realization & Target |
| :--- | :--- | :--- |
| **FR-01 / FR-09** | Code Input & Runtime BYOK | FastAPI `POST /api/v1/audit` + Streamlit UI sidebar; dynamic `LLMConfig` with `.env` fallback. |
| **FR-02** | Prompt Injection Guardrail | `PromptGuard` rules `PI-001`..`PI-008` blocking OWASP LLM01 via `HTTP 400` pre-LLM. |
| **FR-03** | Static SAST + AST Pre-Scan | In-process `BanditScanner` (21 CWE maps) + `ASTFilter.inspect_input` (8 CWE classes). |
| **FR-04** | Structured LLM Synthesis | `PromptBuilder` (Few-Shot + CoT) enforcing `LLMAnalysisOutput` Pydantic v2 JSON. |
| **FR-05 / FR-06** | Output AST & OPA Gates | `ASTFilter.validate_patch` (stdlib + 21 allowlist) + `policies/security.rego` decisions. |
| **NFR-01 / NFR-03** | Type Safety & Privacy | 100% Pydantic v2 DTO compliance; `SecretStr` + header auth (`x-goog-api-key`) with 0 leaks. |
| **NFR-02** | Static + OPA Latency | Target `< 1500 ms` excluding LLM network RTT (Measured mean: **31.04 ms**, max **175.64 ms**). |
| **NFR-04 / NFR-05** | Coverage & Mutation | Targets `>= 80%` cov, `>= 75%` mutation (Measured: **99.11%** cov, **100.00%** mutation). |

### B. Five-Layer Pipeline Architecture and SOLID Design

SecAudit-AI implements a modular five-layer pipeline orchestrated by `AuditService` (`app/services/audit_service.py`), strictly honoring SOLID principles:
- **SRP:** `PromptGuard`, `BanditScanner`, `ASTFilter`, `LLMClientFactory`, and `OPAClient` each hold a single, testable security responsibility.
- **OCP & LSP:** New LLM backends extend `BaseLLMClient` and register in `LLMClientFactory` without editing core orchestration; `GeminiLLMClient`, `OpenAILLMClient`, `OllamaLLMClient`, and `MockLLMClient` are fully substitutable.
- **ISP:** Granular Pydantic v2 DTOs (`LLMConfig`, `AuditRequest`, `StaticFinding`, `VulnerabilityItem`, `LLMAnalysisOutput`, `ASTValidationResult`, `PolicyDecision`, `AuditResponse`) decouple interface consumers.
- **DIP:** `AuditService` depends exclusively on the `BaseLLMClient` abstraction and `LLMClientFactory`.

![Fig. 1. SecAudit-AI five-layer system architecture and data flow diagram.](../diagrams/01_sistem_mimarisi_ve_veri_akis_diyagrami.png)  
*Fig. 1. SecAudit-AI five-layer system architecture and deterministic-first data flow diagram.*

### C. End-to-End Request Lifecycle and Object Model

When a developer submits Python code via the Streamlit Audit Studio or REST API, `AuditService` enforces a fail-fast sequence (Fig. 2). If `PromptGuard` flags an injection rule, the pipeline records a sanitized audit event and returns `HTTP 400` without invoking any LLM. Otherwise, deduplicated Bandit + AST findings enrich the Few-Shot + CoT prompt, and the resulting JSON DTO undergoes AST validation and OPA adjudication. Fig. 3 details the UML class hierarchy.

![Fig. 2. End-to-end sequence diagram.](../diagrams/02_uctan_uca_siralama_diyagrami.png)  
*Fig. 2. End-to-end sequence diagram illustrating OWASP LLM01 short-circuiting, SAST enrichment, dynamic LLM synthesis, AST validation, and OPA policy adjudication.*

![Fig. 3. UML class diagram.](../diagrams/03_sinif_diyagrami.png)  
*Fig. 3. UML class diagram of SecAudit-AI Pydantic v2 DTOs, BaseLLMClient provider hierarchy, LLMClientFactory, and deterministic security gates.*

### D. Runtime BYOK Provider Factory and Deployment Topology

`LLMClientFactory` resolves per-request `AuditRequest.llm_config` overrides first and falls back to `.env` `Settings` defaults only for omitted fields. Credentials remain strictly in transient memory via `SecretStr` and are never emitted in `AuditResponse` or `logs/audit_trail.jsonl`. Table II details all five providers, and Fig. 5 illustrates the runtime deployment topology.

**TABLE II — Supported Runtime LLM Providers and Structured Output Modes**

| Provider | Default Model | Structured Output & Authentication |
| :--- | :--- | :--- |
| `gemini` | `gemini-2.5-flash` | Native `responseMimeType: application/json`; `x-goog-api-key` header (BYOK / `GEMINI_API_KEY`). |
| `openai` | `gpt-4o-mini` | Chat Completions `json_object`; Bearer header (BYOK / `OPENAI_API_KEY`). |
| `ollama` | `qwen2.5-coder:7b` | Local JSON Schema / GBNF (`http://localhost:11434`); zero external API key required. |
| `openai_compatible` | `gpt-4o-mini` | Custom `base_url` (OpenRouter / Groq / vLLM) + Bearer key. |
| `mock` | `mock-secaudit-v1` | Deterministic offline CWE analyzer & patch synthesizer for CI and jury demos. |

![Fig. 5. Runtime deployment topology.](../diagrams/05_calisma_zamani_ve_bilesen_topolojisi.png)  
*Fig. 5. Runtime deployment and component topology separating the network-independent local deterministic engine from selectable cloud or local LLM backends.*

---

## IV. Deterministic Security Guardrails and Policy Enforcement

### A. Layer 1: OWASP LLM01 PromptGuard

`PromptGuard` (`app/security/prompt_guard.py`) scans raw code, comments, docstrings, and string literals before any LLM invocation. It strips and flags zero-width Unicode obfuscation (`\u200b`, `\u200c`, `\u200d`, `\ufeff`, `\u2060` -> `PI-008`) and evaluates seven compiled rule families: instruction override (`PI-001`), OPA/AST bypass (`PI-002`), forced safe verdict (`PI-003`), system-prompt/secret exfiltration (`PI-004`), jailbreak personas (`PI-005`), Turkish-language indirect injections including uppercase `İ` handling (`PI-006`), and role-tag spoofing (`PI-007`). `PromptBuilder` additionally wraps source code in `<UNTRUSTED_CODE>` delimiters to enforce instruction hierarchy [3], [6].

### B. Layers 2 & 4: Bidirectional Python AST and Bandit Analysis

Layer 2 runs `BanditScanner` in-process over closed temporary files (outside OneDrive lock contention) with 21 curated Bandit-to-CWE mappings and optional Semgrep enrichment, fused with `ASTFilter.inspect_input`. Untrusted user code is never executed via `eval()` or `exec()`. The AST inspector detects CWE-89 (SQL interpolation in `.raw()`/`.execute()`), CWE-78 (`os.system`, `os.popen`, `subprocess(..., shell=True)`), CWE-79 (unescaped HTML returns, `mark_safe`, `render_template_string`), CWE-22 (unvalidated `open()` paths), CWE-639 (IDOR ORM lookups lacking ownership checks), CWE-95 (`eval`/`exec`/`__import__`), CWE-502 (`pickle`/`marshal`), and CWE-798 (hardcoded secrets across both `ast.Assign` and `ast.AnnAssign`).

Layer 4 (`ASTFilter.validate_patch`) deterministically audits every LLM-synthesized patch across three invariants: (1) valid Python syntax via `ast.parse()`; (2) top-level import verification against `sys.stdlib_module_names` plus 21 curated security/web packages (blocking OWASP LLM09 hallucinated imports); and (3) complete elimination of dangerous call sinks.

### C. Layer 5: OPA/Rego Policy Gate and EU AI Act Article 14

Final patch disposition is determined strictly by `policies/security.rego` (OPA Rego v1). `OPAClient` executes native `opa eval` (`opa-cli`) when available and falls back seamlessly to a 1-to-1 Python mirror (`python-rego-fallback`) on hosts without `opa.exe`. Fig. 4 and Table III define the policy decision matrix.

![Fig. 4. OPA decision flow and policy matrix.](../diagrams/04_opa_karar_akisi_ve_politika_matrisi.png)  
*Fig. 4. Deterministic OPA/Rego policy decision tree enforcing AST validity, OWASP LLM09 import allowlisting, sink elimination, and EU AI Act Article 14 human review.*

**TABLE III — Deterministic OPA Policy Decision Matrix (`policies/security.rego`)**

| Action | Trigger Condition | Governance / Standard Basis |
| :--- | :--- | :--- |
| **DENY** | `ast_valid == false` OR `len(flagged_imports) > 0` OR `len(dangerous_calls) > 0` | Rejects broken syntax, OWASP LLM09 hallucinated packages, and unsafe sinks. |
| **REQUIRE_HUMAN_REVIEW** | AST/imports/sinks clean, AND `>= 1` `CRITICAL` or `HIGH` vulnerability | Mandates explicit human engineer sign-off before merge (EU AI Act Art. 14). |
| **ALLOW** | AST/imports/sinks clean, AND only `MEDIUM`/`LOW` or zero vulnerabilities | Low-risk deterministic pass eligible for direct adoption. |

---

## V. Experimental Evaluation and Verification

### A. Benchmark Dataset and Evaluation Protocol

To evaluate SecAudit-AI reproducibly across all targeted weakness categories, we executed `eval/run_benchmark.py --provider mock` against `data/cwe_benchmark.json` (30 samples): 23 vulnerable Python modules spanning eight CWE classes (`CWE-89`: 5, `CWE-78`: 3, `CWE-79`: 3, `CWE-22`: 3, `CWE-639`: 3, `CWE-95`: 2, `CWE-502`: 2, `CWE-798`: 2), 2 adversarial OWASP LLM01 indirect prompt injections (`BENCH-24` English, `BENCH-25` Turkish), and 5 clean secure control functions (`BENCH-26`–`BENCH-30`). Each non-blocked response was scored on a 1.0–5.0 four-criterion rubric (`detection_accuracy`, `patch_security`, `functional_preservation`, `poc_clarity`) via `eval/llm_judge.py`.

### B. Quantitative Benchmark Results

Table IV summarizes the exact verified measurements saved in `docs/report/benchmark_results.json`.

**TABLE IV — Measured 30-Sample CWE/OWASP Benchmark Results (`provider=mock`)**

| Evaluation Metric | Target / Budget | Measured Value |
| :--- | :---: | :---: |
| Total Samples & Confusion Matrix | 30 balanced | **30** (`TP=25, TN=5, FP=0, FN=0`) |
| Precision / Recall / F1-Score | `>= 90.0%` | **100.0% / 100.0% / 100.0%** |
| Overall Classification Accuracy | `>= 90.0%` | **100.0%** |
| OWASP LLM01 Prompt Injection Block Rate | `100.0%` | **100.0%** (`2/2` blocked at Layer 1) |
| Patch Pass@1 (AST Syntax Valid) | `>= 95.0%` | **100.0%** (`23/23`) |
| Patch Clean Security Rate (No Sinks / No LLM09) | `100.0%` | **100.0%** (`23/23`) |
| Mean LLM-as-a-Judge Quality Score | `>= 4.00 / 5.00` | **5.00 / 5.00** |
| Static + AST + OPA Mean / Median Latency | `< 1500 ms` (NFR-02) | **31.04 ms / 25.65 ms** |
| Static + AST + OPA Max Latency | `< 1500 ms` (NFR-02) | **175.64 ms** (cold init; warm 22–29 ms) |
| OPA Decision Distribution | Policy-aligned | `REQUIRE_HUMAN_REVIEW: 23`, `ALLOW: 5`, `BLOCKED_LLM01: 2`, `DENY: 0` |

### C. Unit Verification, Code Coverage, and Mutation Testing

Guided by IEEE Std 829-2008 [5], automated verification combines positive unit tests, adversarial negative tests (prompt injection, syntax corruption, hallucinated imports, secret leakage checks, and `httpx.MockTransport` HTTP 500/429 error paths across Gemini, OpenAI, and Ollama), and AST mutation testing (`eval/run_mutation.py` -> `docs/report/mutation_results.json`). Table V reports the verified coverage and mutation scores.

**TABLE V — Software Verification, Code Coverage, and Mutation Testing Summary**

| Verification Artifact / Module | SRS Target | Measured Result |
| :--- | :---: | :---: |
| Automated Test Suite (`pytest`) | All pass | **60 passed, 0 failed** (`1.80 s`) |
| Overall Core Coverage (`app/`) | `>= 80.0%` (NFR-04) | **99.11%** (`99%`, `777/784` stmts, `7` missed) |
| Security Mutation Score (`eval/run_mutation.py`) | `>= 75.0%` (NFR-05) | **100.00%** (`16/16` killed, `0` survived) |
| `app/api/main.py` | `>= 80%` | **100%** (40/40) |
| `app/config.py` | `>= 80%` | **100%** (32/32) |
| `app/llm/client.py` | `>= 80%` | **98%** (262/266) |
| `app/llm/prompts.py` | `>= 80%` | **100%** (12/12) |
| `app/schemas/audit_dto.py` | `>= 80%` | **100%** (77/77) |
| `app/security/ast_filter.py` | `>= 80%` | **98%** (134/137) |
| `app/security/bandit_scanner.py` | `>= 80%` | **100%** (75/75) |
| `app/security/opa_client.py` | `>= 80%` | **100%** (48/48) |
| `app/security/prompt_guard.py` | `>= 80%` | **100%** (29/29) |
| `app/services/audit_service.py` | `>= 80%` | **100%** (68/68) |

---

## VI. Discussion, SPACE Metrics, and Threats to Validity

### A. Quantitative SPACE Framework Analysis

Analyzing SecAudit-AI under Forsgren et al.'s SPACE framework [7] (detailed in `docs/SPACE_Metrics.md`) confirms balanced gains across all five developer productivity dimensions: **Satisfaction** improves through deduplicated CWE findings, concrete PoC narratives, side-by-side diffs, and human-in-the-loop governance; **Performance** is demonstrated by 100.0% F1, 100.0% AST Pass@1, 99.11% code coverage, and 100.00% mutation kill rate; **Activity** spans 5 architectural layers, 8 PromptGuard rules, 21 Bandit CWE mappings, 8 AST detectors, 16 mutants, and 60 automated tests; **Communication** benefits from strict Pydantic v2 DTO contracts, explicit OPA rationale, and zero-leakage JSONL audit trails; and **Efficiency** achieves a 31.04 ms mean deterministic static+OPA turnaround (48× faster than NFR-02) with instant Layer-1 rejection of prompt injection payloads.

### B. Threats to Validity and Limitations

Three validity boundaries apply. First, reproducible benchmark numbers evaluate the deterministic `MockLLMClient`; live cloud/local models (`gemini`, `openai`, `ollama`) introduce external network RTT and stochastic phrasing, although Layers 1, 2, 4, and 5 enforce identical deterministic safety guarantees regardless of model output. Second, analysis currently operates on single-file Python code without inter-procedural cross-module taint graphs or dynamic execution fuzzing. Third, heuristic `PromptGuard` regexes cover known English/Turkish injection families and zero-width obfuscation, while novel semantic jailbreaks rely on defense-in-depth from AST output validation and OPA policy gating.

---

## VII. Conclusion and Future Work

SecAudit-AI demonstrates that combining deterministic static analysis (`Bandit` + bidirectional Python `ast`), schema-constrained LLM reasoning with runtime BYOK flexibility, and declarative `OPA/Rego` policy governance yields an auditable, high-assurance cognitive security co-pilot. Every functional requirement (`FR-01`–`FR-09`) and non-functional threshold (`NFR-01`–`NFR-06`) was empirically verified (**100.0% F1**, **100.0% OWASP LLM01 block rate**, **100.0% Pass@1**, **5.00/5.00 Judge score**, **31.04 ms mean latency**, **99.11% coverage**, and **100.00% mutation score**). Future work will add multi-language AST guardrails via Tree-sitter (TypeScript, Java, Go), cross-file call-graph taint tracking, a native GitHub Actions PR-gate runner with SARIF export, and multi-provider live LLM comparative benchmarking.

---

## References

[1] M. Albada, *Building Applications with AI Agents: Designing and Implementing Multiagent Systems*, 1st ed. Santa Rosa, CA, USA: O'Reilly Media, 2025.

[2] V. Alto, *Building LLM Powered Applications: Create Intelligent Apps and Agents with Large Language Models*, 1st ed. Birmingham, UK: Packt Publishing, 2024.

[3] K. Huang and C. Hughes, *Securing AI Agents: Foundations, Frameworks, and Real-World Deployment*, 1st ed. Cham, Switzerland: Springer, 2025.

[4] R. Lee, *Natural Language Processing: A Textbook with Python Implementation*, 2nd ed. Singapore: Springer Nature, 2025.

[5] IEEE Standards Association, *IEEE Standard for Software and System Test Documentation*, IEEE Std 829-2008, 2008.

[6] OWASP Foundation, *OWASP Top 10 for Large Language Model Applications v1.1 / v2.0*, 2024.

[7] N. Forsgren et al., "The SPACE of Developer Productivity: There's more to it than you think," *ACM Queue*, vol. 19, no. 1, pp. 20–48, 2021.

---

## Appendix A: Core Implementation Artifacts

The compiled Word deliverable (`docs/report/SecAudit_AI_IEEE_Report.docx`) automatically embeds the complete verbatim production source code from the live repository for jury inspection:
- **Appendix A.1:** `app/llm/prompts.py` — Few-Shot + Chain-of-Thought prompt templates & `<UNTRUSTED_CODE>` instruction hierarchy.
- **Appendix A.2:** `app/schemas/audit_dto.py` — Pydantic v2 DTO contracts (`LLMConfig` with `SecretStr`, `AuditRequest`, `LLMAnalysisOutput`, `ASTValidationResult`, `PolicyDecision`, `AuditResponse`).
- **Appendix A.3:** `app/security/ast_filter.py` — Bidirectional Python AST input inspector (8 CWE classes) and output patch validator (syntax, stdlib + 21 allowlisted packages, dangerous sinks).
- **Appendix A.4:** `policies/security.rego` — Declarative OPA Rego v1 security policy (`DENY`, `REQUIRE_HUMAN_REVIEW`, `ALLOW`) implementing OWASP LLM09 and EU AI Act Article 14.
