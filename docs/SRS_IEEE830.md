# Yazılım Gereksinim Şartnamesi (SRS)
**Standart:** IEEE Std 830-1998  
**Proje Adı:** SecAudit-AI — LLM Tabanlı Statik Kod Analitiği ve Zafiyet Taraması (Proje #14)  
**Ders:** BİL-5XX Yapay Zeka Destekli Yazılım Uygulamaları  
**Sürüm:** 1.1 (Dinamik LLM Yapılandırma Güncellemesi)  
**Tarih:** Aralık 2026  

---

## 1. Giriş (Introduction)

### 1.1. Amaç
Bu doküman, Python kaynak kodlarındaki güvenlik zafiyetlerini (OWASP Top 10 ve CWE/SANS Top 25) hibrit statik analiz (`Bandit` + Python `ast`) ve çalışma zamanında değişken olarak seçilebilen Büyük Dil Modelleri (LLM) kullanarak tespit eden, istismar kanıtı (PoC) açıklayan ve deterministik güvenlik süzgeçleriyle (AST + OPA Rego) doğrulanmış yama (patch) üreten **SecAudit-AI** sisteminin fonksiyonel ve fonksiyonel olmayan gereksinimlerini tanımlar.

### 1.2. Kapsam
SecAudit-AI, yazılım geliştirme yaşam döngüsünde (SDLC) insan yazılımcının yerini almak yerine bir **bilişsel güvenlik ortağı (cognitive security co-pilot)** olarak konumlanır. Sistem:
- Tekil Python dosyalarını, kod parçacıklarını veya toplu benchmark veri setlerini (Kaggle/CWE) analiz eder.
- Kullanıcının arayüz veya API üzerinden sağlayıcı (`Gemini`, `OpenAI`, `Ollama`, `OpenAI-Compatible`, `Mock`), model adı, API anahtarı ve isteğe bağlı endpoint URL bilgisini çalışma zamanında dinamik olarak tanımlamasına imkân tanır.
- Girdi aşamasında dolaylı istem enjeksiyonu (Indirect Prompt Injection — OWASP LLM01) saldırılarını engeller.
- Yapılandırılmış JSON (Pydantic DTO) çıktısı ile zafiyet raporu, CWE eşleşmesi, PoC senaryosu ve düzeltilmiş kod üretir.
- Üretilen yamaları AST sözdizimi/kütüphane filtresinden ve Open Policy Agent (OPA/Rego) politika motorundan geçirerek deterministik güvenlik kararı üretir.

### 1.3. Tanımlar ve Kısaltmalar
- **AST (Abstract Syntax Tree):** Kaynak kodun sözdizimsel ağaç temsili.
- **CWE (Common Weakness Enumeration):** Yazılım güvenlik zafiyetlerinin standart sınıflandırması.
- **DTO (Data Transfer Object):** Pydantic v2 ile tanımlanan tip güvenli veri aktarım şemaları.
- **OPA (Open Policy Agent):** Rego dili ile deterministik erişim ve güvenlik politikası uygulayan motor.
- **PoC (Proof of Concept):** Zafiyetin nasıl istismar edilebileceğini gösteren kontrollü kanıt senaryosu.
- **SAST:** Statik Uygulama Güvenlik Testi (Static Application Security Testing).
- **BYOK (Bring Your Own Key):** Kullanıcının kendi LLM sağlayıcı anahtarını/modelini çalışma zamanında arayüzden girebilmesi yaklaşımı.

### 1.4. Referans Standartlar
- IEEE Std 830-1998 (Software Requirements Specifications)
- OWASP Top 10 (2021) & OWASP Top 10 for LLM Applications (LLM01, LLM02, LLM09)
- CWE/SANS Top 25 Most Dangerous Software Errors (CWE-89 SQLi, CWE-78 OS Command Injection, CWE-22 Path Traversal, CWE-79 XSS, CWE-798 Hardcoded Credentials)
- ISO/IEC 29147 (Vulnerability Disclosure) & ISO/IEC 25010 (Software Product Quality)
- EU AI Act Madde 14 (İnsan Gözetimi / Human-in-the-Loop)

---

## 2. Genel Tanımlama (Overall Description)

### 2.1. Ürün Perspektifi
Sistem; **Streamlit** tabanlı bir web arayüzü (kod editörü + dinamik LLM yapılandırma paneli), asenkron **FastAPI** arka uç servisi, deterministik güvenlik katmanı (**Prompt Guard + Bandit + AST + OPA**), çalışma zamanında yapılandırılabilir **LLM Factory & Adaptör Katmanı** ve çevrimdışı değerlendirme (**Benchmark + LLM-as-a-Judge**) modüllerinden oluşan bağımsız bir mikro-uygulamadır.

### 2.2. Kullanıcı Sınıfları ve Özellikleri
1. **Yazılım Geliştirici (Developer):** Arayüzden kullanmak istediği LLM sağlayıcısını/modelini ve API bilgisini seçer veya girer; kodunu yapıştırır/yükler; zafiyetleri, PoC açıklamalarını ve güvenli yama (diff) önerilerini görüntüler.
2. **Güvenlik Analisti / Jüri Değerlendiricisi (Auditor):** Farklı LLM sağlayıcılarıyla (ör. Gemini, OpenAI, yerel Ollama veya çevrimdışı Mock) canlı test yapar; OPA politika kararlarını, statik tarama bulgularını, istem/ajan loglarını ve benchmark metriklerini (Precision, Recall, F1, Mutasyon Skoru, SPACE) inceler.

### 2.3. Çalışma Ortamı ve Kısıtlar
- **İşletim Sistemi:** Windows / Linux / macOS
- **Çalışma Zamanı:** Python 3.10+
- **Dinamik LLM Erişimi:** Streamlit yan paneli (sidebar) veya API isteği (`llm_config`) üzerinden çalışma zamanında değiştirilebilir sağlayıcı (`gemini`, `openai`, `ollama`, `openai_compatible`, `mock`), model adı, API anahtarı ve isteğe bağlı `base_url`. Kullanıcı tarafından doldurulmayan alanlarda `.env` varsayılan değerleri devreye girer.
- **Güvenlik Kısıtı:** Taranan kullanıcı kodları kesinlikle `eval()` veya `exec()` ile çalıştırılmaz; tüm analizler statik (AST/Bandit) ve metinsel düzeyde yapılır.

---

## 3. Özel Gereksinimler (Specific Requirements)

### 3.1. Fonksiyonel Gereksinimler (FR)

| ID | Gereksinim Adı | Açıklama | Öncelik |
| :--- | :--- | :--- | :---: |
| **FR-01** | Kod Girdisi Alma | Sistem, REST API (`POST /api/v1/audit`) ve Streamlit arayüzü üzerinden ham Python kodu veya `.py` dosyası kabul etmelidir. | Yüksek |
| **FR-02** | Prompt Injection Koruması | Sistem, LLM çağrısı öncesinde kod/yorum satırlarındaki istem enjeksiyonu kalıplarını (OWASP LLM01) tespit edip reddetmelidir. | Yüksek |
| **FR-03** | Statik Ön Tarama (SAST) | Sistem, `Bandit` ve Python `ast` modülü ile potansiyel CWE zafiyetlerini, tehlikeli fonksiyon çağrılarını (`eval`, `exec`, `pickle`, `subprocess(..., shell=True)`) ve gömülü sırları tespit etmelidir. | Yüksek |
| **FR-04** | LLM Zafiyet & Yama Sentezi | Sistem, statik bulguları CWE bağlamıyla birleştirerek Few-Shot + CoT istemleri aracılığıyla seçili LLM'den yapılandırılmış JSON (Pydantic DTO) formatında zafiyet analizi, PoC ve güvenli yama kodu üretmelidir. | Yüksek |
| **FR-05** | AST Çıktı & Paket Doğrulama | LLM'in ürettiği yama kodu Python `ast` ile ayrıştırılmalı; sözdizimi hatası veya izinli liste (allowlist) / standart kütüphane dışı uydurma paket (OWASP LLM09) içeriyorsa işaretlenmelidir. | Yüksek |
| **FR-06** | OPA (Rego) Politika Denetimi | Nihai analiz ve yama çıktısı `policies/security.rego` kurallarından geçirilerek `ALLOW`, `REQUIRE_HUMAN_REVIEW` veya `DENY` kararı üretilmelidir. | Yüksek |
| **FR-07** | Görsel Diff ve Raporlama | Arayüz; orijinal kod ile yama kodu arasındaki farkı (diff), zafiyet tablosunu, OPA karar gerekçesini ve indirilebilir JSON raporunu göstermelidir. | Orta |
| **FR-08** | Toplu Benchmark & LLM-Judge | Sistem, `data/cwe_benchmark.json` veri seti üzerinde otomatik tarama yapıp Precision, Recall, F1, Pass@1 ve LLM-as-a-Judge skorlarını raporlayabilmelidir. | Yüksek |
| **FR-09** | Dinamik LLM Yapılandırması (BYOK) | Arayüzde ve API isteğinde (`llm_config`) kullanıcının LLM sağlayıcısını (`gemini`, `openai`, `ollama`, `openai_compatible`, `mock`), model adını, maskelenmiş API anahtarını, isteğe bağlı `base_url` ve `temperature` değerlerini çalışma zamanında değişken olarak girebilmesi sağlanmalıdır. Boş bırakılan alanlar `.env` varsayılanlarına düşmelidir. | Yüksek |

### 3.2. Fonksiyonel Olmayan Gereksinimler (NFR)

| ID | Kategori | Gereksinim | Hedef Metrik |
| :--- | :--- | :--- | :--- |
| **NFR-01** | Tip Güvenliği | Tüm API istek/yanıtları, `LLMConfig` ve LLM çıktıları Pydantic v2 DTO şemalarıyla doğrulanmalıdır. | %100 Şema Uyumu |
| **NFR-02** | Performans | Statik ön tarama + AST/OPA doğrulaması (LLM ağ gecikmesi hariç) hızlı tamamlanmalıdır. | < 1.5 saniye |
| **NFR-03** | Güvenlik ve Gizlilik | Hem `.env` hem de çalışma zamanında arayüzden girilen API anahtarları Pydantic `SecretStr` ile korunmalı, yalnızca bellek içi (in-memory) tutulmalı; diske, loglara ve JSON raporlara kesinlikle yazılmamalıdır. | 0 Sızıntı |
| **NFR-04** | Test Edilebilirlik | Çekirdek güvenlik, şema, LLM Factory ve servis katmanları birim ve negatif testlerle kapsanmalıdır. | ≥ %80 Code Coverage |
| **NFR-05** | Test Kalitesi | Güvenlik süzgeçleri mutasyon testinden (`mutmut`) geçirilerek zayıf testler elenmelidir. | ≥ %75 Mutasyon Skoru |
| **NFR-06** | Sürdürülebilirlik | Mimari SOLID prensiplerine uygun, modüler ve yeni LLM sağlayıcılarına açık olmalıdır. | Gevşek Bağlılık (DIP + Factory) |
