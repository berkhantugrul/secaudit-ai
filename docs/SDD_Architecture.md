# Yazılım Tasarım Dokümanı (SDD)
**Proje Adı:** SecAudit-AI — LLM Tabanlı Statik Kod Analitiği ve Zafiyet Taraması (Proje #14)  
**Yazar:** Berk Han Tuğrul (`berkhantugrul@outlook.com`)  
**Sürüm:** 2.0 (React+MUI SPA, Çoklu Dil, ZIP Proje Taraması, Guardrails, HITL Doğrulama & Docker/CI)  
**Tarih:** Aralık 2026  

---

## 1. Mimari Tasarım ve SOLID Prensipleri Eşleştirmesi

SecAudit-AI, sorumlulukların net ayrımı, çalışma zamanında değişken LLM bağlanabilirliği ve deterministik güvenlik doğrulaması üzerine kurulu **5 katmanlı bir boru hattı (Pipeline) mimarisi** kullanır.

- **Single Responsibility Principle (SRP):** `PromptGuard` istem enjeksiyonu, `BanditScanner` ve `MultiLangScanner` statik tarama, `ASTFilter` Python AST sözdizimi/paket doğrulaması, `ExternalGuardrailClient` sohbet/PII/LLM06 koruması, `LLMClientFactory` çalışma zamanı LLM üretimi, `OPAClient` politika kararı, `ProjectAuditService` iki aşamalı ZIP taraması ve `report_generator` XSS-güvenli HTML rapor üretimi sorumluluğunu tekil olarak üstlenir.
- **Open/Closed Principle (OCP):** Yeni bir dil kuralı veya yeni bir LLM sağlayıcısı eklemek için `AuditService` çekirdek akışı bozulmaz; yeni adaptör `LLMClientFactory` kayıt mekanizmasına eklenir.
- **Liskov Substitution Principle (LSP):** `GeminiLLMClient`, `OpenAILLMClient`, `OllamaLLMClient` ve `MockLLMClient`, soyut `BaseLLMClient` sözleşmesinin yerine birebir geçer.
- **Interface Segregation Principle (ISP):** `LLMConfig`, `AuditRequest`, `ProjectAuditRequest`, `PatchVerifyRequest`, `GuardrailChatRequest`, `SummarizeRequest`, `HtmlReportRequest` ve karşılık gelen yanıt DTO'ları minimal, katı Pydantic v2 sözleşmeleri olarak ayrılmıştır.
- **Dependency Inversion Principle (DIP):** `AuditService` somut LLM SDK'larına değil, `BaseLLMClient` soyutlamasına ve `LLMClientFactory` üreticisine bağımlıdır.

---

## 2. Sistem Mimarisi ve Veri Akış Diyagramı

```mermaid
flowchart TD
    User["Geliştirici / Güvenlik Analisti"] --> UI["React 19 + Material UI SPA (:8000, EN/TR, Koyu Tema)"]

    subgraph UIPanel["Arayüz Modları ve Dinamik Ayarlar"]
        CodeIn["Tek Dosya veya Çoklu Dosya / ZIP Proje (Py, JS/TS, SQL, Docker, .env, YAML/JSON)"]
        LLMIn["Dinamik BYOK LLM Paneli (Sağlayıcı, Model, SecretStr Key) + Guardrails Test Alanı"]
    end

    UI --> CodeIn
    UI --> LLMIn
    CodeIn -->|"AuditRequest / ProjectAuditRequest"| API["FastAPI Gateway (:8000 /api/v1/*)"]
    LLMIn -->|"llm_config (SecretStr)"| API

    API -->|"Pydantic v2 DTO"| Service["AuditService & ProjectAuditService"]

    subgraph G1["Katman 1-2: Girdi Koruması ve Çoklu Dil Statik Ön Tarama"]
        PG["PromptGuard (OWASP LLM01: PI-001..PI-008)"]
        PG -->|"Enjeksiyon Tespit"| Reject["HTTP 400 / BLOCKED (LLM Çağrısı Yok)"]
        PG -->|"Güvenli"| SAST["Bandit + Python AST / MultiLangScanner (Zip-Slip Korumalı)"]
    end

    Service --> PG

    subgraph AI["Katman 3: Dinamik LLM Sentezi ve Yönetici Özeti"]
        Prompt["PromptBuilder (Dil Duyarlı Few-Shot + CoT)"]
        Factory["LLMClientFactory (Runtime BYOK)"]
        Factory --> LLM["BaseLLMClient (Gemini / OpenAI / Ollama / Compatible / Mock)"]
        Prompt --> LLM
        LLM -->|"Yapılandırılmış JSON"| DTO["LLMAnalysisOutput DTO (Zafiyet + PoC + Yama)"]
    end

    SAST -->|"Kod + SAST Bulguları"| Prompt
    Service -.->|"llm_config + .env"| Factory

    subgraph G2["Katman 4-5: Deterministik Doğrulama, OPA ve HITL"]
        ASTOut["AST / MultiLang Patch Filter (Sözdizimi + OWASP LLM09 Allowlist + Sink)"]
        ASTOut --> OPA["OPAClient / Rego v1 (policies/security.rego)"]
        OPA --> HITL["AB YZ Yasası Md. 14 HITL Doğrulama (/api/v1/verify-patch) & HTML Rapor"]
    end

    DTO --> ASTOut

    HITL -->|"ALLOW / REVIEW / DENY + Before/After + HTML"| Resp["AuditResponse / ProjectAuditResponse"]
    Resp --> UI
```

---

## 3. Uçtan Uca Sıralama Diyagramı (Sequence Diagram)

```mermaid
sequenceDiagram
    actor User as Geliştirici / Analist
    participant UI as React + MUI SPA
    participant API as FastAPI Gateway
    participant Svc as AuditService
    participant PG as PromptGuard
    participant SAST as Bandit/AST + MultiLang
    participant Fac as LLMClientFactory
    participant LLM as BaseLLMClient
    participant OutVal as AST/Syntax Filter
    participant OPA as OPAClient (Rego)

    User->>UI: Kod veya ZIP yükle, LLM ayarlarını seç (EN/TR)
    UI->>API: POST /api/v1/audit (veya /audit/project)
    API->>Svc: run_audit(request)

    Svc->>PG: inspect(code, language)
    alt Prompt Injection Tespit Edildi (OWASP LLM01)
        PG-->>Svc: GuardResult(blocked=true, rules)
        Svc-->>API: PromptInjectionError
        API-->>UI: HTTP 400 Bad Request (BLOCKED)
        UI-->>User: Engelleme uyarısı ve kuralları göster
    else Girdi Güvenli
        PG-->>Svc: GuardResult(blocked=false)
        Svc->>SAST: scan_static(code, filename)
        SAST-->>Svc: StaticFinding listesi ve tespit edilen dil

        Svc->>Fac: create(llm_config, env_defaults)
        Fac-->>Svc: BaseLLMClient (Gemini / OpenAI / Ollama / Mock)

        Svc->>LLM: analyze_and_patch(system_prompt, user_prompt)
        LLM-->>Svc: LLMAnalysisOutput (Yapılandırılmış JSON)

        Svc->>OutVal: validate_patch_output(patched_code, filename)
        OutVal-->>Svc: ASTValidationResult (syntax, allowlist, sinks)

        Svc->>OPA: evaluate(analysis, ast_validation, language)
        OPA-->>Svc: PolicyDecision (ALLOW / REQUIRE_HUMAN_REVIEW / DENY)

        Svc-->>API: AuditResponse (SecretStr hariç)
        API-->>UI: HTTP 200 OK (AuditResponse + Diff)
        UI-->>User: Zafiyetler, PoC, Diff, AI Özet ve HTML Rapor
        User->>UI: İnsan Onayı ver ve Yeniden Doğrula (EU AI Act Md. 14)
        UI->>API: POST /api/v1/verify-patch (human_approved=true)
        API-->>UI: Before/After Doğrulama (Bulgular N->0, OPA->ALLOW)
    end
```

---

## 4. Sınıf Diyagramı (UML Class Diagram)

```mermaid
classDiagram
    direction TB

    class LLMProvider {
        <<enumeration>>
        GEMINI
        OPENAI
        OLLAMA
        OPENAI_COMPATIBLE
        MOCK
    }

    class CodeLanguage {
        <<enumeration>>
        PYTHON
        JAVASCRIPT
        TYPESCRIPT
        SQL
        YAML
        JSON
        DOCKERFILE
        DOTENV
    }

    class DecisionAction {
        <<enumeration>>
        ALLOW
        REQUIRE_HUMAN_REVIEW
        DENY
    }

    class LLMConfig {
        +LLMProvider provider
        +str model
        +SecretStr api_key
        +str base_url
        +float temperature
    }

    class AuditRequest {
        +str filename
        +str code
        +LLMConfig llm_config
        +Language language
        +ScanMode scan_mode
    }

    class AuditResponse {
        +str request_id
        +str detected_language
        +List~StaticFinding~ static_findings
        +LLMAnalysisOutput analysis
        +ASTValidationResult ast_validation
        +PolicyDecision policy_decision
        +str unified_diff
        +float static_latency_ms
    }

    class BaseLLMClient {
        <<interface>>
        +analyze_and_patch(...) LLMAnalysisOutput
        +summarize_audit(...) SummarizeResponse
        +chat_reply(...) str
        +classify_prompt_safety(...) tuple
    }

    class GeminiLLMClient {
        +analyze_and_patch(...) LLMAnalysisOutput
    }

    class OpenAILLMClient {
        +analyze_and_patch(...) LLMAnalysisOutput
    }

    class OllamaLLMClient {
        +analyze_and_patch(...) LLMAnalysisOutput
    }

    class MockLLMClient {
        +analyze_and_patch(...) LLMAnalysisOutput
    }

    class LLMClientFactory {
        +create(config, settings, language) BaseLLMClient
    }

    class PromptGuard {
        +inspect(code, language) GuardResult
    }

    class BanditScanner {
        +scan(code) List~StaticFinding~
    }

    class ASTFilter {
        +inspect_input(code) List~StaticFinding~
        +validate_patch(patched_code) ASTValidationResult
    }

    class MultiLangScanner {
        +scan(code, filename) List~StaticFinding~
        +validate_patch(patched_code, filename) ASTValidationResult
    }

    class ExternalGuardrailClient {
        +scan(prompt, config, language) GuardrailScanResult
    }

    class OPAClient {
        +evaluate(analysis, ast_result, language) PolicyDecision
    }

    class AuditService {
        +run_audit(request) AuditResponse
        +verify_and_apply_patch(request) PatchVerifyResponse
        +summarize_audit(request) SummarizeResponse
        +run_guardrail_chat(request) GuardrailChatResponse
    }

    class ProjectAuditService {
        +run_project_audit(request) ProjectAuditResponse
    }

    AuditRequest *-- LLMConfig
    LLMConfig --> LLMProvider
    AuditResponse --> DecisionAction
    AuditResponse --> CodeLanguage

    BaseLLMClient <|.. GeminiLLMClient
    BaseLLMClient <|.. OpenAILLMClient
    BaseLLMClient <|.. OllamaLLMClient
    BaseLLMClient <|.. MockLLMClient

    LLMClientFactory ..> BaseLLMClient : creates
    ProjectAuditService o-- AuditService
    AuditService o-- PromptGuard
    AuditService o-- BanditScanner
    AuditService o-- ASTFilter
    AuditService o-- MultiLangScanner
    AuditService o-- ExternalGuardrailClient
    AuditService o-- OPAClient
    AuditService o-- LLMClientFactory
```

---

## 5. OPA (Rego) Karar Akışı ve Politika Matrisi

Aşağıdaki deterministik karar ağacı `policies/security.rego` kurallarını temsil eder. LLM çıktısı ne kadar ikna edici olursa olsun nihai karar bu katman tarafından verilir; insan onaylı doğrulama (`/api/v1/verify-patch`) `DENY` kararlarını kesin olarak engeller.

```mermaid
flowchart TD
    Start["OPA Girdisi: AST/MultiLang Validation + VulnerabilityItem Listesi"] --> C1{"ast_valid == false? (Sözdizimi Hatası)"}

    C1 -->|"Evet"| Deny1["DENY: Bozuk Sözdizimi Üretildi (Uygulanamaz)"]
    C1 -->|"Hayır"| C2{"flagged_imports > 0? (Allowlist Dışı Paket - OWASP LLM09)"}

    C2 -->|"Evet"| Deny2["DENY: İzinsiz / Halüsinasyon Paket Engellendi"]
    C2 -->|"Hayır"| C3{"dangerous_calls > 0? (Kalan Kritik/Yüksek Tehlikeli Çağrı)"}

    C3 -->|"Evet"| Deny3["DENY: Güvensiz Yama Tespit Edildi"]
    C3 -->|"Hayır"| C4{"CRITICAL veya HIGH Zafiyet Var mı?"}

    C4 -->|"Evet"| Review["REQUIRE_HUMAN_REVIEW (AB YZ Yasası Md. 14: İnsan Onayı + /verify-patch)"]
    C4 -->|"Hayır"| Allow["ALLOW (Yama Güvenli ve Doğrudan Uygulanabilir)"]
```

| Politika Kararı | Tetikleyici Koşul | Güvenlik / Standart Gerekçesi |
| :--- | :--- | :--- |
| **DENY** | `ast_valid == false` veya `len(flagged_imports) > 0` veya `len(dangerous_calls) > 0` | Sözdizimi bozuk, uydurma paket içeren (OWASP LLM09) veya tehlikeli çağrı barındıran yamanın reddedilmesi (`/verify-patch` ile uygulanması engellenir). |
| **REQUIRE_HUMAN_REVIEW** | AST/Import/Çağrı temiz, ancak bulgularda `CRITICAL` veya `HIGH` seviye zafiyet mevcut | Kritik zafiyet yamalarının otomatik birleştirme öncesi açık insan onayı ve kapalı-döngü yeniden doğrulamadan geçmesi (EU AI Act Madde 14). |
| **ALLOW** | AST geçerli, izinsiz import yok, tehlikeli çağrı yok ve yalnızca `LOW`/`MEDIUM` veya temiz kod | Deterministik tüm kontrollerden geçmiş düşük riskli sonuç. |

---

## 6. Çalışma Zamanı ve Bileşen Topolojisi (Deployment View)

```mermaid
flowchart LR
    Browser["Kullanıcı Tarayıcısı (React 19 + MUI SPA)"] -->|"HTTP :8000 (/ + /api/v1/*)"| FA["FastAPI + Uvicorn + Static SPA (Docker Non-Root)"]

    subgraph LocalEngine["Yerel Deterministik Motor (Ağ Bağımsız)"]
        FA --> PG2["PromptGuard + ExternalGuardrail (local_oss)"]
        FA --> B2["Bandit + Python AST + MultiLangScanner"]
        FA --> OPA2["OPA 1.4.2 CLI / Python Rego Fallback (security.rego)"]
        FA --> REP["XSS-Güvenli HTML5 Rapor Motoru"]
    end

    subgraph RuntimeLLM["Dinamik Seçilebilir LLM & Harici Guardrail Hedefleri"]
        FA -->|"Provider: gemini"| Gem["Google Gemini API (gemini-3.5-flash-lite)"]
        FA -->|"Provider: openai / compatible"| OAI["OpenAI / Compatible API"]
        FA -->|"Provider: ollama / ollama_guard"| Oll["Yerel Ollama (:11434)"]
        FA -->|"Provider: mock"| Mck["Offline Mock Client (CI & Demo)"]
    end
```

---

## 7. Dinamik LLM Yapılandırma Öncelik Sırası & DevOps

1. **İstek İçi Değer (`llm_config`):** React+MUI yan panelinden veya REST API gövdesinden gönderilen alanlar en yüksek önceliğe sahiptir.
2. **Ortam Değişkenleri (`.env`):** Arayüzde boş bırakılan alanlar `.env` dosyasından tamamlanır (`.gitignore` ile asla Git'e eklenmez).
3. **Güvenlik Kuralı (NFR-03):** `api_key` alanı `pydantic.SecretStr` tipindedir; yalnızca bellek içi tutulur, `AuditResponse`, HTML/JSON rapor ve `logs/audit_trail.jsonl` çıktılarında yer almaz.
4. **Konteyner & CI/CD:** Çok aşamalı `Dockerfile` (`node:22-alpine` + `openpolicyagent/opa:1.4.2-static` + `python:3.12-slim`, `USER appuser`) ve GitHub Actions CI/CD (`.github/workflows/ci.yml`: Vite build → Ubuntu/Python 3.12 + OPA 1.4.2 `pytest --cov-fail-under=90` + mutasyon + benchmark + Bandit → Docker build).
