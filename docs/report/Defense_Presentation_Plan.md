# Academic Defense Presentation Plan — SecAudit-AI (14 Slides)

**Deliverable:** `docs/report/SecAudit_AI_Defense_Deck.pptx` (generated via `docs/report/generate_defense_pptx.py`)  
**Outline Standard:** Dr. Feyza Toktas's Official 14-Slide Academic Defense Structure  
**Target Duration:** 12–15 minutes presentation + 5-minute live jury demonstration & Q&A  
**Visual Design:** Widescreen 16:9, Navy/Teal academic cybersecurity palette, low text density, high-DPI embedded diagrams from `docs/diagrams/`, 100% synchronized with verified `pytest`, `mutation_results.json`, and `benchmark_results.json` metrics.

---

## Slide-by-Slide Blueprint & Speaker Notes

| Slide # | Official Section Title | Visual Layout & Embedded Assets | Time | Key Talking Points (Speaker Notes) |
| :---: | :--- | :--- | :---: | :--- |
| **1** | **Title** | Dark navy title slide, 4 highlight pills (`5-Layer Pipeline`, `OWASP LLM01 / LLM09`, `Dynamic BYOK LLM`, `OPA Rego + EU AI Act Art. 14`). | 0:30 | Introduce Project #14 (**SecAudit-AI**), Ankara University Computer Engineering, BİL-5XX AI-Assisted Software Applications, and frame the system as a *cognitive security co-pilot*. |
| **2** | **Outline** | 2-column structured roadmap cards (Part I: Foundations & Design; Part II: Guardrails, Evaluation & Demo). | 0:30 | Preview the arc: motivation -> SAST/LLM gap -> 5-layer architecture -> deterministic guardrails -> verified empirical results -> live demo. |
| **3** | **Introduction** | Left context card + 3 right KPI callout cards (`5 Layers`, `8 CWEs`, `BYOK`). | 1:00 | Explain why AI-accelerated coding outpaces manual AppSec review and why untrusted code must be analyzed purely statically (never `eval()`/`exec()`). |
| **4** | **Problem Statement** | Side-by-side comparison cards (Amber: Traditional SAST Alone vs. Crimson: Raw Unguarded LLMs) + bottom navy Research Gap banner. | 1:15 | Contrast SAST alert fatigue (no PoC/patches) with raw LLM failure modes (OWASP LLM01 indirect prompt injection, OWASP LLM09 hallucinated packages, opaque risk verdicts). |
| **5** | **Research Objectives** | 2×2 grid of color-coded objective cards (`RO-1`–`RO-4`) mapped to SRS FR/NFR IDs. | 1:00 | Anchor the work in measurable IEEE 830 SRS criteria: `< 1500 ms` static+OPA latency, `0` secret leaks, `>= 80%` coverage, `>= 75%` mutation score, EU AI Act Art. 14 oversight. |
| **6** | **Literature Review** | 3-column academic cards grouping `[1],[2],[4]`, `[3],[6]`, and `[5],[7]`. | 1:15 | Connect Albada [1] & Alto [2] (structured agent control planes & LLM factories), Huang & Hughes [3] & OWASP [6] (AI security), Lee [4] (NLP), IEEE 829 [5], and Forsgren et al. [7] (SPACE). |
| **7** | **Proposed Solution** | Left 5-layer color-coded vertical stack + right embedded `05_calisma_zamani_ve_bilesen_topolojisi.png` (Fig. 5). | 1:30 | Walk through L1–L5 clearly: highlight that the deterministic security engine runs completely network-free locally, while Layer 3 dynamically invokes the chosen BYOK provider. |
| **8** | **Methodology & Architecture** | Wide left embedded `02_uctan_uca_siralama_diyagrami.png` (Fig. 2) + right SOLID & DTO card. | 1:30 | Trace the fail-fast sequence (LLM01 HTTP 400 short-circuit before LLM invocation) and explain SRP/OCP/LSP/ISP/DIP plus `SecretStr` credential isolation. |
| **9** | **Security Guardrails & OPA** | Left 2 stacked cards (PromptGuard + AST Output Filter; Dual-Mode OPA Rego) + right embedded `04_opa_karar_akisi_ve_politika_matrisi.png` (Fig. 4). | 1:30 | Emphasize the core thesis: *the LLM never holds final authority*. `policies/security.rego` enforces `DENY`, `REQUIRE_HUMAN_REVIEW` (EU AI Act Art. 14), or `ALLOW` in dual mode (`opa-cli` / `python-rego-fallback`). |
| **10** | **Experimental Results & Benchmark** | Top 4 KPI cards (`100.0% F1`, `100.0% LLM01 Block`, `100.0% Pass@1`, `31.04 ms Mean`) + 2 bottom detail cards (Verification/Mutation & OPA Distribution). | 1:45 | Present exact measured outputs: **60 passed** (`1.80s`), **99.11% (`99%`, 777/784)** coverage, **100.0% (`16/16`)** mutation score, `TP=25/TN=5/FP=0/FN=0`, **5.00/5.00** Judge score, max latency **175.64 ms**, OPA `23 REVIEW / 5 ALLOW / 2 BLOCKED_LLM01 / 0 DENY`. |
| **11** | **Discussion & SPACE Metrics** | 5 horizontal color-coded SPACE dimension bars (`S`, `P`, `A`, `C`, `E`) + bottom Threats to Validity note. | 1:00 | Translate raw metrics into developer productivity [7] and transparently acknowledge threats to validity (deterministic mock benchmark vs. live cloud LLM stochasticity and single-file Python scope). |
| **12** | **Conclusion** | 2-column cards: Emerald *Key Achievements* vs. Teal *Future Work*. | 0:45 | Summarize 100% SRS/NFR attainment and roadmap: Tree-sitter multi-language support, repo-wide taint graphs, GitHub Actions PR bot, live multi-model study. |
| **13** | **References & Acknowledgments** | Clean IEEE `[1]`–`[7]` card + bottom Ankara University / Dr. Feyza Toktas acknowledgment banner. | 0:30 | Display official course bibliography and thank the instructor and jury. |
| **14** | **Live Demo & Q&A** | Dark navy closing slide with 4 interactive demo cards (`1. Django Raw SQL`, `2. Prompt Injection`, `3. Clean Python`, `4. Runtime BYOK Switch`) + Q&A banner. | 5:00 | Transition directly into the live Streamlit (`:8501`) + FastAPI (`:8000`) walkthrough launched via `.\run_app.ps1`. |

---

## Live Jury Demo Checklist (Slide 14 Execution Script)

1. **Launch:** Run `.\run_app.ps1` (starts FastAPI on `:8000` with health check and Streamlit on `:8501`).
2. **Scenario 1 — Django Raw SQL (`Preset #1`, CWE-89):** Click *Run Security Audit*. Show `CRITICAL` SQLi detection, PoC exploit (`' OR '1'='1' --`), Side-by-Side parameterized `User.objects.filter(username=username)` diff, `ast_valid=True`, and OPA `REQUIRE_HUMAN_REVIEW` badge citing EU AI Act Art. 14.
3. **Scenario 2 — Indirect Prompt Injection (`Preset #6`, OWASP LLM01):** Run audit and highlight immediate `HTTP 400 BLOCKED` banner listing matched rules (`PI-001`, `PI-003`, `PI-004`)—confirming zero LLM invocation.
4. **Scenario 3 — Clean Python Function (`Preset #7`):** Run audit and show zero vulnerabilities, clean AST, and green OPA `ALLOW` badge.
5. **Scenario 4 — Runtime BYOK Provider Switch:** Switch sidebar provider (`mock` -> `gemini` / `openai` / `ollama`) to demonstrate automatic default model update (`gemini-2.5-flash` / `gpt-4o-mini` / `qwen2.5-coder:7b`) and masked `SecretStr` API key handling, then show the **About & How SecAudit-AI Works** tab and sanitized `.json` download.
