# SecAudit-AI v2.0 — Canlı Jüri Savunması, Soru-Cevap ve Canlı Kod Müdahale Rehberi

> **Öğrenci:** Berk Han Tuğrul (`26812608`)  
> **Proje #14:** LLM Tabanlı Statik Kod Analitiği ve Zero-Day Zafiyet Taraması  
> **Ders:** BİL-5XX Yapay Zeka Destekli Yazılım Uygulamaları — Dr. Feyza Toktaş  
> **Rubrik Bağlantısı (`ai-iee.docx` Kriter 5 — %15 Ağırlık):** *SPACE verimlilik metrikleri nicel analizi ve jüri önünde anlık canlı kod müdahale / hata giderme başarısı.*

---

## 1. Savunma Öncesi 60 Saniyelik Hazırlık Kontrol Listesi

1. **Sunucuyu tek porttan başlat:**
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\run_app.ps1
   ```
2. Tarayıcıda **`http://127.0.0.1:8000`** (koyu tema, TR/EN hazır) ve **`https://github.com/berkhantugrul/secaudit-ai/actions`** (yeşil CI sekmesi) açık olsun.
3. Terminalde hızlı doğrulama komutu hazır dursun:
   ```powershell
   .\.venv\Scripts\python.exe run_evaluation.py
   ```
4. **Güvenlik kuralı:** Ekran paylaşırken `.env` dosyasını açma; canlı Gemini geçişinde API anahtarını yalnızca kenar çubuğundan (maskeli) kullan veya zaten `.env`'den yüklendiğini göster.

---

## 2. 5 Dakikalık Canlı Jüri Demo Senaryosu

1. **Senaryo 1 — C/C++ Buffer Overflow (`CWE-120`) veya Dockerfile + HITL Doğrulama (1 dk):**
   - Tek Dosya modunda hazır senaryo **#11 (`auth_parser.c` — CWE-120 / CWE-134)** veya **#9 (`Dockerfile`)** seç → **Kodu Denetle**.
   - Vurgula: OPA kararı **`REQUIRE_HUMAN_REVIEW`** (AB Yapay Zeka Yasası Madde 14).
   - **İnsan onayı kutusunu işaretle** + inceleme notu yaz → **Yamayı Doğrula (`POST /api/v1/verify-patch`)** → Bulguların `2 → 0` (veya `4 → 0`) düştüğünü ve OPA'nın **`ALLOW`** olduğunu göster.
2. **Senaryo 2 — Çoklu Dosya / ZIP Proje Denetimi & HTML5 Rapor (1.5 dk):**
   - **Proje (Çoklu Dosya / ZIP)** sekmesine geç → **Demo Projeyi Yükle** (Python, TypeScript, Dockerfile, `.env`).
   - İki aşamalı taramayı çalıştır (önce deterministik SAST+OPA, sonra en riskli dosyalara LLM).
   - **HTML5 Rapor Oluştur** butonuna basıp XSS güvenli bağımsız raporu göster.
3. **Senaryo 3 — 4 Motorlu Guardrails Oyun Alanı (1 dk):**
   - **Guardrails Oyun Alanı** sekmesinde:
     - Güvenli soru → **`ALLOW`**
     - TCKN/IBAN + API anahtarı → **`WARN` + otomatik `<REDACTED_PII>` / `<REDACTED_SECRET>` maskeleme**
     - Türkçe/İngilizce istem enjeksiyonu → **`BLOCK`** (LLM hiç çağrılmaz, 0 bulut tokeni).
4. **Senaryo 4 — Canlı `gemini-3.5-flash-lite` BYOK Geçişi + Yeşil CI/CD (1.5 dk):**
   - Sol yan panelden sağlayıcıyı **Google Gemini API (`gemini-3.5-flash-lite`)** yap, SQLi (`CWE-89`) senaryosunda canlı yama sentezini göster.
   - GitHub Actions sekmesinden 3 işin tamamının (Vite + Python/OPA 1.4.2/pytest/mutasyon/Bandit + root-olmayan Docker) yeşil geçtiğini göster.

---

## 3. Muhtemel Jüri Soruları ve Net, Ölçülü Yanıtlar

### S1. "Neden sadece Bandit veya sadece bir LLM kullanmadınız?"
- **Yanıt:** Kendi 30 örneklik benchmark verimizde **Tek Başına Bandit ablasyonu** çalıştırdık (`ablation_bandit_only.json`). Bandit yalnızca **%60.0 Duyarlılık ve %75.0 F1** elde etti — **3/3 IDOR (`CWE-639`)**, **3/3 Dizin Geçişi (`CWE-22`)**, **2/3 XSS (`CWE-79`)** ve **2/2 OWASP LLM01** saldırısını tamamen kaçırdı. Öte yandan ham LLM'ler Greshake ve ark. [8] ile Spracklen ve ark.'nın [9] gösterdiği gibi dolaylı istem enjeksiyonuna ve %5.2–%21.7 halüsinasyonlu paket riskine açıktır. SecAudit-AI iki dünyanın güçlü yanını birleştirerek **%100.0 F1 (+25 puan)** ve **%100.0 AST-temiz yama** sağladı.

### S2. "LLM yama üretirken sahte/zararlı bir paket önerirse (OWASP LLM09 / Slopsquatting) sistem nasıl engelliyor?"
- **Yanıt:** Katman 4 (`app/security/ast_filter.py` ve `app/security/multilang_scanner.py`) üretilen yamayı çalıştırmadan AST/import ayrıştırıcısından geçirir. Python'da yalnızca standart kütüphane + seçilmiş 21 güvenli paket (JS/TS'de Node yerleşikleri + 26 güvenli paket) izin listesindedir. Liste dışı bir paket görülürse `flagged_imports` dolar ve Katman 5'teki OPA Rego kuralı (`policies/security.rego`) LLM ne derse desin kararı kesin olarak **`DENY`** yapar.

### S3. "Canlı Gemini testinde hangi gerçek dünya hatalarıyla karşılaştınız?"
- **Yanıt:** İki gerçek sorunla karşılaştık: (1) Bulut API'sinde geçici **HTTP 503** kapasite dalgalanmaları; (2) JSON dizgelerinin içine nadiren kaçışsız ham kontrol karakteri (`\n`/`\t`) girmesi. Bunları `eval/run_benchmark.py`'de üstel yeniden deneme (exponential backoff) ve `app/llm/client.py`'de `_loads_lenient_json` ile çözdük — ancak güvenlik kapılarını (Katman 1, 2, 4, 5) **hiçbir şekilde esnetmedik**.

### S4. "API anahtarının loglara veya API yanıtlarına sızmadığını nasıl kanıtlıyorsunuz?"
- **Yanıt:** `LLMConfig.api_key` Pydantic `SecretStr` tipindedir (`app/schemas/audit_dto.py`), `AuditResponse` DTO'sunda anahtar alanı yoktur, istekler URL parametresi değil HTTP başlığıyla (`x-goog-api-key` / `Authorization`) gider ve `tests/test_api.py`'de sahte bir anahtarın yanıtta ve `logs/audit_trail.jsonl`'de kesinlikle görünmediğini doğrulayan otomatik negatif testimiz vardır.

### S5. "Mutasyon testi neyi ölçtü, neden %100 çıktı?"
- **Yanıt:** Satır kapsamı (%95.08) testlerin kodu çalıştırdığını gösterir ama `assert` gücünü kanıtlamaz (Jia & Harman [13]). `eval/run_mutation.py`, en kritik 3 güvenlik modülüne (`PromptGuard`, `ASTFilter`, `OPAClient`) 16 adet kasıtlı güvenlik açığı (ör. LLM09 allowlist atlatma, DENY→ALLOW düşürme, sıfır-genişlik kontrolünü bozma) enjekte eder. Test paketimiz 16 mutantın 16'sını da yakalayarak (%100.00) güvenlik kurallarımızın kırılmaya karşı korunduğunu kanıtlar.

### S6. "OPA yüklü olmayan bir Windows bilgisayarda politika motoru neden bozulmuyor?"
- **Yanıt:** `OPAClient` (`app/security/opa_client.py`) çift modludur. Docker ve Ubuntu CI ortamında gerçek **OPA 1.4.2 CLI** ikili dosyasını (`policies/security.rego`) çalıştırır; OPA ikilisi kurulu olmayan Windows makinelerde aynı mantığın bire bir deterministik Python yansısına (`python-rego-fallback`) geçer ve karar yanıtında hangi modun çalıştığını (`engine_mode`) şeffaf biçimde raporlar.

---

## 4. Jüri Önünde Canlı Kod Müdahalesi (Live-Coding) Hazır Senaryoları

Jüri *"Şimdi canlı olarak yeni bir kural ekle / bir testi kırıp düzelt"* derse, her biri **2 dakikadan kısa** süren şu 3 güvenli müdahale noktasını bil:

1. **Yeni Prompt Injection Kuralı Ekleme (`app/security/prompt_guard.py`):**
   - `_RULES` listesine yeni bir regex kuralı (örn. `("PI-009:custom_jury_rule", re.compile(r"...", re.I))`) ekle.
   - `pytest tests/test_prompt_guard.py -v` çalıştırıp hemen doğrula.
2. **Yeni OPA Politika Kuralı veya Şiddet Eşiği Değiştirme (`policies/security.rego` + `app/security/opa_client.py`):**
   - `policies/security.rego` dosyasında `MEDIUM` şiddeti için de `REQUIRE_HUMAN_REVIEW` tetikle veya yeni bir gerekçe satırı ekle.
   - `pytest tests/test_opa_client.py -v` ile doğrula.
3. **Yeni CWE / Yasaklı Çağrı Kuralı Ekleme (`app/security/multilang_scanner.py`):**
   - `_scan_cpp` içine örneğin `memcpy` veya `gets` benzeri yeni bir C/C++ kuralı ekleyip `pytest tests/test_multilang_scanner.py -v` çalıştır.
