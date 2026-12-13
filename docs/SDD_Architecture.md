# Yazılım Tasarım Dokümanı (SDD)
**Proje Adı:** SecAudit-AI — LLM Tabanlı Statik Kod Analitiği ve Zafiyet Taraması (Proje #14)  
**Sürüm:** 1.1 (Dinamik LLM Yapılandırma ve Tam Diyagram Seti)  
**Tarih:** Aralık 2026  

---

## 1. Mimari Tasarım ve SOLID Prensipleri Eşleştirmesi

SecAudit-AI, sorumlulukların net ayrımı, çalışma zamanında değişken LLM bağlanabilirliği ve deterministik güvenlik doğrulaması üzerine kurulu **5 katmanlı bir boru hattı (Pipeline) mimarisi** kullanır.

- **Single Responsibility Principle (SRP):** `PromptGuard` yalnızca istem enjeksiyonu, `BanditScanner` yalnızca SAST taraması, `ASTFilter` yalnızca sözdizimi/paket doğrulaması, `LLMClientFactory` yalnızca çalışma zamanı LLM istemcisi üretimi, `OPAClient` yalnızca politika kararı verir.
- **Open/Closed Principle (OCP):** Yeni bir CWE kuralı veya yeni bir LLM sağlayıcısı eklemek için `AuditService` çekirdek kodu değiştirilmez; yeni adaptör sınıfı `LLMClientFactory` kayıt tablosuna eklenir.
- **Liskov Substitution Principle (LSP):** `GeminiLLMClient`, `OpenAILLMClient`, `OllamaLLMClient`, `OpenAICompatibleLLMClient` ve test/demo amaçlı `MockLLMClient`, soyut `BaseLLMClient` arayüzünün yerine sorunsuz geçer.
- **Interface Segregation Principle (ISP):** Çalışma zamanı model ayarları (`LLMConfig`), istek (`AuditRequest`), statik bulgu (`StaticFinding`), zafiyet (`VulnerabilityItem`), AST doğrulama (`ASTValidationResult`), politika kararı (`PolicyDecision`) ve nihai yanıt (`AuditResponse`) ayrı, minimal Pydantic v2 DTO'lar olarak ayrılmıştır.
- **Dependency Inversion Principle (DIP):** `AuditService` somut LLM SDK'larına değil, `BaseLLMClient` soyutlamasına ve `LLMClientFactory` üreticisine bağımlıdır (Dependency Injection).

---

## 2. Sistem Mimarisi ve Veri Akış Diyagramı

```mermaid
flowchart TD
    User["Geliştirici / Güvenlik Analisti"] --> UI["Streamlit Web Arayüzü (ui/streamlit_app.py)"]

    subgraph UIPanel["Arayüz Girdileri"]
        CodeIn["Python Kodu / .py Dosyası"]
        LLMIn["Dinamik LLM Paneli: Sağlayıcı, Model, API Key, Base URL"]
    end

    UI --> CodeIn
    UI --> LLMIn
    CodeIn -->|"AuditRequest.code"| API["FastAPI Gateway (POST /api/v1/audit)"]
    LLMIn -->|"llm_config (SecretStr)"| API

    API -->|"Pydantic DTO"| Service["AuditService Orkestratörü (app/services/audit_service.py)"]

    subgraph G1["1. Girdi Güvenliği ve Statik Ön Tarama"]
        PG["PromptGuard (OWASP LLM01 Enjeksiyon Kontrolü)"]
        PG -->|"Enjeksiyon Tespit"| Reject["HTTP 400 / BLOCKED (LLM Çağrısı Yapılmaz)"]
        PG -->|"Güvenli"| BS["BanditScanner (SAST Tarama)"]
        BS --> ASTIn["AST Input Inspector (Tehlikeli Çağrı ve Import Analizi)"]
    end

    Service --> PG

    subgraph AI["2. Dinamik LLM Çözümleme ve Yama Sentezi"]
        Prompt["PromptBuilder (Few-Shot + CoT)"]
        Factory["LLMClientFactory (Runtime Sağlayıcı Seçimi)"]
        Factory --> LLM["BaseLLMClient (Gemini / OpenAI / Ollama / Compatible / Mock)"]
        Prompt --> LLM
        LLM -->|"Yapılandırılmış JSON"| DTO["LLMAnalysisOutput DTO (Zafiyet + PoC + Yama Kodu)"]
    end

    ASTIn -->|"Kod + SAST Bulguları"| Prompt
    Service -.->|"llm_config + .env"| Factory

    subgraph G2["3. Deterministik Çıktı Doğrulama ve Politika"]
        ASTOut["AST Output Filter (Sözdizimi + Allowlist + Tehlikeli Çağrı)"]
        ASTOut --> OPA["OPAClient / Rego Motoru (policies/security.rego)"]
    end

    DTO --> ASTOut

    OPA -->|"ALLOW / REVIEW / DENY"| Resp["AuditResponse DTO (Rapor + PoC + Diff + Karar)"]
    Resp --> UI
```

---

## 3. Uçtan Uca Sıralama Diyagramı (Sequence Diagram)

```mermaid
sequenceDiagram
    actor User as Geliştirici / Analist
    participant UI as Streamlit UI
    participant API as FastAPI Gateway
    participant Svc as AuditService
    participant PG as PromptGuard
    participant SAST as Bandit + AST (Girdi)
    participant Fac as LLMClientFactory
    participant LLM as BaseLLMClient
    participant ASTOut as ASTFilter (Çıktı)
    participant OPA as OPAClient (Rego)

    User->>UI: Kod yükle ve LLM ayarlarını gir (Sağlayıcı, Model, API Key)
    UI->>API: POST /api/v1/audit (AuditRequest + llm_config)
    API->>Svc: run_audit(request)

    Svc->>PG: inspect(request.code)
    alt Prompt Injection Tespit Edildi (OWASP LLM01)
        PG-->>Svc: GuardResult(blocked=true, reason)
        Svc-->>API: PromptInjectionError
        API-->>UI: HTTP 400 Bad Request (BLOCKED)
        UI-->>User: Engelleme uyarısı ve tespit kuralını göster
    else Girdi Güvenli
        PG-->>Svc: GuardResult(blocked=false)
        Svc->>SAST: scan(request.code)
        SAST-->>Svc: StaticFinding listesi ve AST özeti

        Svc->>Fac: create(request.llm_config, env_defaults)
        Fac-->>Svc: Somut BaseLLMClient (Gemini / OpenAI / Ollama / Mock)

        Svc->>LLM: analyze_and_patch(system_prompt, user_prompt)
        LLM-->>Svc: LLMAnalysisOutput (Yapılandırılmış JSON)

        Svc->>ASTOut: validate_patch(output.patched_code)
        ASTOut-->>Svc: ASTValidationResult (syntax_ok, flagged_imports, dangerous_calls)

        Svc->>OPA: evaluate(analysis, ast_validation)
        OPA-->>Svc: PolicyDecision (ALLOW / REQUIRE_HUMAN_REVIEW / DENY)

        Svc-->>API: AuditResponse (API Key maskeli / hariç)
        API-->>UI: HTTP 200 OK (AuditResponse JSON)
        UI-->>User: Zafiyet tablosu, PoC, Görsel Diff ve OPA Kararı göster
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
    }

    class StaticFinding {
        +str tool
        +str rule_id
        +str cwe_id
        +str severity
        +int line_number
        +str message
    }

    class VulnerabilityItem {
        +str cwe_id
        +str owasp_category
        +str severity
        +int line_number
        +str title
        +str explanation
        +str poc_scenario
    }

    class LLMAnalysisOutput {
        +str summary
        +List~VulnerabilityItem~ vulnerabilities
        +str patched_code
        +str patch_explanation
    }

    class ASTValidationResult {
        +bool ast_valid
        +str syntax_error
        +List~str~ imported_modules
        +List~str~ flagged_imports
        +List~str~ dangerous_calls
    }

    class PolicyDecision {
        +DecisionAction action
        +List~str~ reasons
        +bool requires_human_signoff
        +str engine_mode
    }

    class AuditResponse {
        +str request_id
        +str provider_used
        +str model_used
        +List~StaticFinding~ static_findings
        +LLMAnalysisOutput analysis
        +ASTValidationResult ast_validation
        +PolicyDecision policy_decision
        +str unified_diff
        +float static_latency_ms
    }

    class BaseLLMClient {
        <<interface>>
        +analyze_and_patch(system_prompt, user_prompt) LLMAnalysisOutput
        +provider_name() str
    }

    class GeminiLLMClient {
        +analyze_and_patch(system_prompt, user_prompt) LLMAnalysisOutput
    }

    class OpenAILLMClient {
        +analyze_and_patch(system_prompt, user_prompt) LLMAnalysisOutput
    }

    class OllamaLLMClient {
        +analyze_and_patch(system_prompt, user_prompt) LLMAnalysisOutput
    }

    class MockLLMClient {
        +analyze_and_patch(system_prompt, user_prompt) LLMAnalysisOutput
    }

    class LLMClientFactory {
        +create(config, settings) BaseLLMClient
    }

    class PromptGuard {
        +List~str~ blocked_patterns
        +inspect(code) GuardResult
    }

    class BanditScanner {
        +scan(code) List~StaticFinding~
    }

    class ASTFilter {
        +Set~str~ allowed_packages
        +inspect_input(code) List~StaticFinding~
        +validate_patch(patched_code) ASTValidationResult
    }

    class OPAClient {
        +Path policy_path
        +evaluate(analysis, ast_result) PolicyDecision
    }

    class AuditService {
        -PromptGuard prompt_guard
        -BanditScanner bandit_scanner
        -ASTFilter ast_filter
        -OPAClient opa_client
        -LLMClientFactory llm_factory
        +run_audit(request) AuditResponse
    }

    AuditRequest *-- LLMConfig
    LLMConfig --> LLMProvider
    AuditResponse *-- StaticFinding
    AuditResponse *-- LLMAnalysisOutput
    AuditResponse *-- ASTValidationResult
    AuditResponse *-- PolicyDecision
    LLMAnalysisOutput *-- VulnerabilityItem
    PolicyDecision --> DecisionAction

    BaseLLMClient <|.. GeminiLLMClient
    BaseLLMClient <|.. OpenAILLMClient
    BaseLLMClient <|.. OllamaLLMClient
    BaseLLMClient <|.. MockLLMClient

    LLMClientFactory ..> BaseLLMClient : creates
    LLMClientFactory ..> LLMConfig : reads

    AuditService o-- PromptGuard
    AuditService o-- BanditScanner
    AuditService o-- ASTFilter
    AuditService o-- OPAClient
    AuditService o-- LLMClientFactory
    AuditService ..> AuditRequest : consumes
    AuditService ..> AuditResponse : produces
```

---

## 5. OPA (Rego) Karar Akışı ve Politika Matrisi

Aşağıdaki deterministik karar ağacı `policies/security.rego` kurallarını temsil eder. LLM çıktısı ne kadar ikna edici olursa olsun nihai karar bu katman tarafından verilir.

```mermaid
flowchart TD
    Start["OPA Girdisi: ASTValidationResult + VulnerabilityItem Listesi"] --> C1{"ast_valid == false? (Sözdizimi Hatası)"}

    C1 -->|"Evet"| Deny1["DENY: Bozuk Python Kodu Üretildi"]
    C1 -->|"Hayır"| C2{"flagged_imports > 0? (Allowlist Dışı / Uydurma Paket - OWASP LLM09)"}

    C2 -->|"Evet"| Deny2["DENY: İzinsiz veya Hallucinated Paket Engellendi"]
    C2 -->|"Hayır"| C3{"dangerous_calls > 0? (eval / exec / os.system / shell=True)"}

    C3 -->|"Evet"| Deny3["DENY: Güvensiz Yama Tespit Edildi"]
    C3 -->|"Hayır"| C4{"CRITICAL veya HIGH Zafiyet Var mı?"}

    C4 -->|"Evet"| Review["REQUIRE_HUMAN_REVIEW (EU AI Act Madde 14: İnsan Onayı Zorunlu)"]
    C4 -->|"Hayır"| Allow["ALLOW (Yama Güvenli ve Doğrudan Uygulanabilir)"]
```

| Politika Kararı | Tetikleyici Koşul | Güvenlik / Standart Gerekçesi |
| :--- | :--- | :--- |
| **DENY** | `ast_valid == false` veya `len(flagged_imports) > 0` veya `len(dangerous_calls) > 0` | Sözdizimi bozuk, uydurma paket içeren (OWASP LLM09) veya tehlikeli çağrı barındıran yamanın reddedilmesi. |
| **REQUIRE_HUMAN_REVIEW** | AST/Import/Çağrı temiz, ancak bulgularda `CRITICAL` veya `HIGH` seviye zafiyet mevcut | Kritik zafiyet yamalarının otomatik birleştirme öncesi insan gözden geçirmesinden geçmesi (EU AI Act Madde 14). |
| **ALLOW** | AST geçerli, izinsiz import yok, tehlikeli çağrı yok ve yalnızca `LOW`/`MEDIUM` veya temiz kod | Deterministik tüm kontrollerden geçmiş düşük riskli sonuç. |

---

## 6. Çalışma Zamanı ve Bileşen Topolojisi (Deployment View)

```mermaid
flowchart LR
    Browser["Kullanıcı Tarayıcısı"] -->|"HTTP :8501"| ST["Streamlit UI (Kod + Dinamik LLM Formu)"]
    ST -->|"Async HTTP :8000 (POST /api/v1/audit)"| FA["FastAPI + Uvicorn (SecAudit-AI Core)"]

    subgraph LocalEngine["Yerel Deterministik Motor (Ağ Bağımsız)"]
        FA --> PG2["PromptGuard (Regex / Heuristik)"]
        FA --> B2["Bandit + Python AST"]
        FA --> OPA2["OPA CLI / Rego Değerlendirici (policies/security.rego)"]
    end

    subgraph RuntimeLLM["Dinamik Seçilebilir LLM Hedefleri"]
        FA -->|"Provider: gemini"| Gem["Google Gemini API"]
        FA -->|"Provider: openai / compatible"| OAI["OpenAI / Compatible API"]
        FA -->|"Provider: ollama"| Oll["Yerel Ollama (:11434)"]
        FA -->|"Provider: mock"| Mck["Offline Mock Client (Test ve Hızlı Demo)"]
    end
```

---

## 7. Dinamik LLM Yapılandırma Öncelik Sırası

Kullanıcının çalışma zamanında sağlayıcı/model/API anahtarı değiştirebilmesi için aşağıdaki çözümleme sırası uygulanır:

1. **İstek İçi Değer (`AuditRequest.llm_config`):** Streamlit arayüzündeki yan panelden veya API JSON gövdesinden girilen alanlar en yüksek önceliğe sahiptir.
2. **Ortam Değişkenleri (`.env`):** Arayüzde boş bırakılan alanlar (ör. API anahtarı önceden `.env` içine kaydedildiyse) otomatik olarak `.env` dosyasından tamamlanır.
3. **Güvenlik Kuralı:** `api_key` alanı `pydantic.SecretStr` tipindedir; yalnızca ilgili HTTP isteği boyunca bellekte kullanılır, `AuditResponse` içine eklenmez ve loglara maskeli (`***`) yazılır.
