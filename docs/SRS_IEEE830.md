# Yazılım Gereksinim Şartnamesi (SRS)
**Standart:** IEEE Std 830-1998  
**Proje Adı:** SecAudit-AI — LLM Tabanlı Statik Kod Analitiği ve Zafiyet Taraması (Proje #14)  
**Yazar:** Berk Han Tuğrul (`berkhantugrul@outlook.com`)  
**Ders:** BİL-5XX Yapay Zeka Destekli Yazılım Uygulamaları — Ankara Üniversitesi Bilgisayar Mühendisliği  
**Sürüm:** 2.0 (React+MUI SPA, Çoklu Dil, ZIP Proje Taraması, Guardrails Test Alanı, HITL Doğrulama & DevOps)  
**Tarih:** Aralık 2026  

---

## 1. Giriş (Introduction)

### 1.1. Amaç
Bu doküman; Python ve çoklu dil/altyapı kaynak dosyalarındaki (`.py`, `.js/.jsx`, `.ts/.tsx`, `.sql`, `Dockerfile`, `.env`, `.yaml/.yml`, `.json`) güvenlik zafiyetlerini (OWASP Top 10 ve CWE/SANS Top 25) deterministik statik analiz (`Bandit` + Python `ast` + `MultiLangScanner`) ve çalışma zamanında değişken olarak seçilebilen Büyük Dil Modelleri (LLM) ile tespit eden, kontrollü istismar kanıtı (PoC) açıklayan, deterministik süzgeçlerle (`AST` + `OPA Rego`) doğrulanmış yama üreten ve EU AI Act Madde 14 uyumlu insan onaylı kapalı-döngü doğrulama (`Before → After`) sunan **SecAudit-AI** sisteminin fonksiyonel ve fonksiyonel olmayan gereksinimlerini tanımlar.

### 1.2. Kapsam
SecAudit-AI, yazılım geliştirme yaşam döngüsünde (SDLC) insan yazılımcının yerini almak yerine bir **bilişsel güvenlik ortağı (cognitive security co-pilot)** olarak konumlanır. Sistem:
- Tekil dosyaları (`Tek Dosya`) veya çoklu dosya / `.zip` proje arşivlerini (`Proje Tarama`, Zip-Slip korumalı iki aşamalı boru hattı) statik olarak analiz eder.
- Kullanıcının **React + Material UI** yan panelinden veya API üzerinden sağlayıcı (`Gemini`, `OpenAI`, `Ollama`, `OpenAI-Compatible`, `Mock`), model adı, API anahtarı (`SecretStr`), `base_url` ve `temperature` değerlerini çalışma zamanında dinamik olarak tanımlamasına imkân tanır.
- **Hibrit (`hybrid`)** ve **Yalnızca LLM (`llm_only`)** tarama modları ile **İngilizce (`EN`) / Türkçe (`TR`)** tam çift dil desteği sunar.
- Girdi aşamasında dolaylı istem enjeksiyonu (OWASP LLM01) saldırılarını engeller; ek olarak **Guardrails Test Alanı** ile 4 açık kaynak/harici koruma motoru (`local_oss`, `llm_semantic`, `ollama_guard`, `http_webhook`) üzerinden sohbet istem güvenliğini ve PII/sır maskelemeyi canlı test eder.
- Üretilen yamaları sözdizimi/allowlist filtresinden (OWASP LLM09) ve Open Policy Agent (`OPA/Rego`) politika motorundan geçirir; **İnsan Onaylı Yama Doğrulama** (`POST /api/v1/verify-patch`), **AI Yönetici Özeti** (`POST /api/v1/summarize`) ve XSS-güvenli **HTML Rapor** dışa aktarımı sunar.

### 1.3. Tanımlar ve Kısaltmalar
- **AST (Abstract Syntax Tree):** Kaynak kodun sözdizimsel ağaç temsili.
- **BYOK (Bring Your Own Key):** Kullanıcının kendi LLM sağlayıcı anahtarını/modelini çalışma zamanında arayüzden girebilmesi yaklaşımı.
- **CWE (Common Weakness Enumeration):** Yazılım güvenlik zafiyetlerinin standart sınıflandırması.
- **DTO (Data Transfer Object):** Pydantic v2 ile tanımlanan tip güvenli veri aktarım şemaları.
- **HITL (Human-in-the-Loop):** EU AI Act Madde 14 gereği yüksek riskli yamaların insan incelemesi ve açık onayıyla doğrulanıp uygulanması.
- **OPA (Open Policy Agent):** Rego v1 dili ile deterministik erişim ve güvenlik politikası uygulayan motor.
- **PoC (Proof of Concept):** Zafiyetin nasıl istismar edilebileceğini gösteren kontrollü kanıt senaryosu.
- **SAST:** Statik Uygulama Güvenlik Testi (Static Application Security Testing).

### 1.4. Referans Standartlar
- IEEE Std 830-1998 (Software Requirements Specifications) & IEEE Std 829-2008 (Test Documentation)
- OWASP Top 10 (2021) & OWASP Top 10 for LLM Applications (LLM01, LLM02, LLM06, LLM09)
- CWE/SANS Top 25 (CWE-89, CWE-78, CWE-79, CWE-22, CWE-639, CWE-95, CWE-502, CWE-798, CWE-250, CWE-829, CWE-1321)
- ISO/IEC 29147 (Vulnerability Disclosure) & ISO/IEC 25010 (Software Product Quality)
- EU AI Act Madde 14 (İnsan Gözetimi / Human Oversight)

---

## 2. Genel Tanımlama (Overall Description)

### 2.1. Ürün Perspektifi
Sistem; tek port üzerinden (`http://127.0.0.1:8000`) asenkron **FastAPI** tarafından servis edilen minimalist koyu-temalı **React 19 + TypeScript + Material UI v6** tek sayfa uygulamasından (SPA), 5 katmanlı deterministik güvenlik çekirdeğinden (**PromptGuard + Bandit/AST/MultiLangScanner + BYOK LLM Factory + Çıktı Doğrulayıcı + OPA/Rego**), **Guardrails Test Alanı**ndan, **HTML Rapor** motorundan, çok aşamalı sıkılaştırılmış **Docker** paketinden ve **GitHub Actions CI/CD** hattından oluşur.

### 2.2. Kullanıcı Sınıfları ve Özellikleri
1. **Yazılım Geliştirici (Developer):** React+MUI arayüzünde tek dosya veya proje ZIP'i yükler; LLM sağlayıcısını seçer; zafiyet/PoC/diff incelemesi yapar, AB YZ Yasası Md. 14 onayıyla yamayı uygular ve yeniden doğrular.
2. **Güvenlik Analisti / Jüri Değerlendiricisi (Auditor):** Mock ve canlı bulut/yerel LLM sağlayıcılarını karşılaştırır; Guardrails Test Alanı'nda istem enjeksiyonu/PII/kimlik sızıntısı testleri yürütür; tek dosya veya proje HTML raporlarını, OPA kararlarını, `audit_trail.jsonl` izlerini ve benchmark/mutasyon/SPACE metriklerini denetler.

### 2.3. Çalışma Ortamı ve Kısıtlar
- **İşletim Sistemi & Konteyner:** Windows / Linux / macOS; kök yetkisiz çok aşamalı Docker imajı (Node 22 + Python 3.12 + resmi statik OPA 1.4.2).
- **Çalışma Zamanı:** Python 3.10+ (CI: Python 3.12 Ubuntu + gerçek `opa-cli`; yerel: Windows Python 3.14 + `python-rego-fallback`), Node.js 22+.
- **Güvenlik Kısıtı:** Taranan kullanıcı kodları asla `eval()` veya `exec()` ile çalıştırılmaz; ZIP arşivleri Zip-Slip, boyut (5 MB / 15 MB) ve dosya sayısı (30) sınırlarıyla korunur.

---

## 3. Özel Gereksinimler (Specific Requirements)

### 3.1. Fonksiyonel Gereksinimler (FR)

| ID | Gereksinim Adı | Açıklama | Öncelik |
| :--- | :--- | :--- | :---: |
| **FR-01** | Çoklu Dil Kod & Proje Girdisi | Sistem, `POST /api/v1/audit` ve `POST /api/v1/audit/project` üzerinden Python, JS/TS, SQL, Dockerfile, `.env`, YAML ve JSON dosyalarını tekil veya çoklu/`.zip` (Zip-Slip korumalı) olarak kabul etmelidir. | Yüksek |
| **FR-02** | Prompt Injection Koruması | Sistem, LLM çağrısı öncesinde kod/yorum satırlarındaki İngilizce/Türkçe istem enjeksiyonu ve sıfır-genişlik Unicode gizleme kalıplarını (OWASP LLM01) tespit edip `HTTP 400` ile reddetmelidir. | Yüksek |
| **FR-03** | Hibrit Statik Ön Tarama | Sistem, Hibrit modda Python için `Bandit + AST`, diğer biçimler için `MultiLangScanner` çalıştırmalı; `llm_only` derin tarama modunda statik ipuçlarını isteğe bağlı atlayabilmelidir. | Yüksek |
| **FR-04** | LLM Zafiyet, PoC, Yama & Özet | Sistem, Few-Shot + CoT istemleriyle seçili LLM'den çift dilli (`EN/TR`) yapılandırılmış JSON (`LLMAnalysisOutput`) zafiyet, PoC ve yama üretmeli; `POST /api/v1/summarize` ile yönetici özeti sunmalıdır. | Yüksek |
| **FR-05** | Çıktı AST / Sözdizimi & Allowlist | Üretilen yama dili bazında ayrıştırılmalı; sözdizimi hatası, allowlist dışı uydurma paket (OWASP LLM09) veya kalan tehlikeli çağrılar deterministik olarak işaretlenmelidir. | Yüksek |
| **FR-06** | OPA (Rego) & HITL Doğrulama | Nihai çıktı `policies/security.rego` ile `ALLOW` / `REQUIRE_HUMAN_REVIEW` / `DENY` kararlarına bağlanmalı; `POST /api/v1/verify-patch` ile insan onaylı kapalı-döngü (`Before → After`) yeniden doğrulama yapılmalıdır. | Yüksek |
| **FR-07** | Görsel Diff, HTML/JSON Raporlama | React+MUI arayüzü yan-yana/birleşik diff, arındırılmış JSON ve tek dosya / proje geneli XSS-güvenli yazdırılabilir HTML5 rapor (`/api/v1/report/html`, `/api/v1/report/project/html`) sunmalıdır. | Yüksek |
| **FR-08** | Toplu Benchmark & LLM-Judge | Sistem, `data/cwe_benchmark.json` üzerinde hem Mock hem canlı LLM sağlayıcılarıyla (örn. `gemini-3.5-flash-lite`) Precision, Recall, F1, Pass@1, gecikme ve LLM-as-a-Judge skorlarını raporlamalıdır. | Yüksek |
| **FR-09** | Dinamik BYOK LLM & Guardrails Alanı | Arayüz ve API üzerinden çalışma zamanında LLM sağlayıcısı/model/anahtar değiştirilebilmeli; `POST /api/v1/guardrails/chat` ile 4 koruma motoru (`local_oss`, `llm_semantic`, `ollama_guard`, `http_webhook`) canlı test edilebilmelidir. | Yüksek |

### 3.2. Fonksiyonel Olmayan Gereksinimler (NFR)

| ID | Kategori | Gereksinim | Hedef Metrik |
| :--- | :--- | :--- | :--- |
| **NFR-01** | Tip Güvenliği | Tüm API istek/yanıtları (`extra="forbid"`), `LLMConfig` ve LLM çıktıları Pydantic v2 DTO şemalarıyla doğrulanmalıdır. | %100 Şema Uyumu |
| **NFR-02** | Performans | Deterministik statik ön tarama + AST/OPA doğrulaması (LLM ağ gecikmesi hariç) hızlı tamamlanmalıdır. | < 1.5 saniye |
| **NFR-03** | Güvenlik ve Gizlilik | API anahtarları `pydantic.SecretStr` ile yalnızca bellek içi tutulmalı; diske, `logs/audit_trail.jsonl` günlüğüne, HTML/JSON raporlara ve yanıt gövdelerine yazılmamalıdır. | 0 Sızıntı |
| **NFR-04** | Test Edilebilirlik | Çekirdek güvenlik, şema, çoklu dil, proje tarama, HITL doğrulama, raporlama ve API katmanları otomatik testlerle kapsanmalıdır. | ≥ %80 Code Coverage (CI Kapısı: ≥ %90) |
| **NFR-05** | Test Kalitesi | Çekirdek güvenlik kapıları AST mutasyon testinden geçirilerek zayıf doğrulamalar elenmelidir. | ≥ %75 Mutasyon Skoru |
| **NFR-06** | Sürdürülebilirlik & CI/CD | Mimari SOLID uyumlu olmalı; her commit GitHub Actions CI/CD (OPA, pytest, mutasyon, Bandit, Vite build, Docker build) ile otomatik doğrulanmalıdır. | Yeşil CI/CD + SOLID |
