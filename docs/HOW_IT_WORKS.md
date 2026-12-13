# SecAudit-AI v2.0 Nedir ve Nasıl Çalışır?

> **Proje #14:** LLM Tabanlı Statik Kod Analitiği ve Zero-Day Zafiyet Taraması  
> **Yazar:** Berk Han Tuğrul (Öğrenci No: `26812608` — `berkhantugrul@outlook.com`)  
> **Ders:** Ankara Üniversitesi Bilgisayar Mühendisliği — BİL-5XX Yapay Zeka Destekli Yazılım Uygulamaları (Dr. Feyza Toktaş)  
> **Mimari:** 5 Katmanlı Deterministik-Öncelikli Boru Hattı · 9 Kod & Altyapı Biçimi · Tek Dosya + Çoklu Dosya / ZIP Proje Denetimi · Dinamik BYOK LLM · OPA/Rego + AB Yapay Zeka Yasası Madde 14 HITL · Minimalist Koyu Tema React 19 + Material UI v6 SPA

---

## 1. Proje Nedir?

**SecAudit-AI v2.0**, kaynak kod ve altyapı yapılandırma dosyalarındaki kritik güvenlik zafiyetlerini (OWASP Top 10 ve CWE/SANS Top 25) **kodu kesinlikle çalıştırmadan** (statik olarak) tespit eden, kontrollü istismar kanıtı (**PoC — Proof of Concept**) senaryosunu açıklayan, yönetici özeti (**AI Executive Summary**) üreten ve deterministik güvenlik kapılarından doğrulanmış güvenli yama (**patch + görsel diff + Önce → Sonra HITL doğrulama**) sunan bir **bilişsel güvenlik yardımcı pilotudur (Cognitive Security Co-Pilot)**.

### Desteklenen 9 Kod ve Altyapı Biçimi
1. **Python (`.py`, `.pyw`)** — Bandit + Çift Yönlü Python AST (`CWE-89`, `CWE-78`, `CWE-79`, `CWE-22`, `CWE-639`, `CWE-95`, `CWE-502`, `CWE-798`)
2. **JavaScript (`.js`, `.jsx`, `.mjs`, `.cjs`)** — `MultiLangScanner` (XSS, SQLi, Command Injection, Prototype Pollution `CWE-1321`, OWASP LLM09 paket izin listesi)
3. **TypeScript (`.ts`, `.tsx`, `.mts`, `.cts`)** — `MultiLangScanner` (Express/React XSS, `execSync`, sabit gizli anahtarlar)
4. **C / C++ (`.c`, `.h`, `.cpp`, `.cc`, `.cxx`, `.hpp`)** — `MultiLangScanner` (**Buffer Overflow `CWE-120`** `gets`/`strcpy`/`strcat`/`sprintf`/`scanf("%s")`, **Format String `CWE-134`** `printf(var)`, **Command Injection `CWE-78`** `system`/`popen`)
5. **SQL (`.sql`)** — Dinamik SQL (`EXEC`/`EXECUTE IMMEDIATE`), aşırı yetki (`GRANT ALL`, `TO PUBLIC`), açık parolalar
6. **Dockerfile (`Dockerfile*`)** — `USER root` / root dışı kullanıcı eksikliği (`CWE-250`), `:latest`, `curl|sh` (`CWE-829`), gömülü `ENV`/`ARG` gizli anahtarları
7. **DotEnv (`.env*`)** — Veritabanı bağlantı dizgesi parolaları, API anahtarları (`CWE-798`), `DEBUG=true` / TLS doğrulama kapatma (`CWE-489`)
8. **YAML (`.yaml`, `.yml`)** — `privileged: true`, `runAsUser: 0`, TLS devre dışı, hardcoded sırlar
9. **JSON (`.json`)** — Sözdizimi kontrolü, güvensiz CORS/TLS bayrakları, sabit kodlanmış gizli anahtarlar

---

## 2. Uçtan Uca 5 Katmanlı Mimari Nasıl Çalışır?

```text
[Tek Dosya veya Çoklu Dosya / ZIP Proje + scan_mode (hybrid | llm_only) + TR/EN + BYOK llm_config]
        │
        ▼
Katman 1: PromptGuard (OWASP LLM01: PI-001..PI-008 + Sıfır Genişlikli Unicode)
        │  └─ Enjeksiyon varsa ──► HTTP 400 BLOCKED (LLM çağrılmaz, 0 bulut tokeni!)
        ▼
Katman 2: Çok Dilli Deterministik Statik Ön Tarama
        │  ├─ Python: Bandit (21 CWE) + Input AST (8 CWE)
        │  └─ Diğer 8 Format: MultiLangScanner (JS/TS, C/C++ CWE-120, SQL, Dockerfile, .env, YAML, JSON)
        ▼
Katman 3: Dinamik BYOK LLM Sentezi (Gemini / OpenAI / Ollama / OpenAI-Compatible / Mock)
        │  ├─ Dil farkındalıklı Few-Shot + CoT yapılandırılmış Pydantic v2 JSON
        │  └─ İsteğe bağlı EN/TR AI Yönetici Özeti (POST /api/v1/summarize)
        ▼
Katman 4: Deterministik Çıktı Doğrulayıcı (AST / Sözdizimi + OWASP LLM09 İzin Listesi + Kalıntı Sink)
        ▼
Katman 5: Çift Modlu OPA / Rego v1 Politika Kapısı + AB Yapay Zeka Yasası Md. 14 HITL
        │  ├─ DENY: Bozuk sözdizimi, uydurma paket (LLM09) veya kalıntı tehlikeli çağrı
        │  ├─ REQUIRE_HUMAN_REVIEW: Temiz yama + >=1 CRITICAL/HIGH bulgu (İnsan Onayı Zorunlu)
        │  ├─ ALLOW: Temiz yama, yüksek/kritik bulgu yok
        │  └─ Kapalı Döngü Doğrulama (POST /api/v1/verify-patch): Önce → Sonra yeniden tarama & JSONL kayıt
        ▼
[Minimalist Koyu Tema React 19 + MUI v6 Arayüzü + Görsel Diff + XSS Güvenli HTML5 Rapor Dışa Aktarımı]
```

---

## 3. Öne Çıkan v2.0 Özellikleri

1. **Çoklu Dosya & ZIP Proje Denetimi (`POST /api/v1/audit/project`):**
   - Zip-Slip yol geçişi koruması, 5 MB sıkıştırılmış / 15 MB açılmış / 30 dosya sınırları, `node_modules`/`.git`/`.venv`/ikili dosya filtreleme.
   - **İki Aşamalı Mimari:** Aşama 1 tüm dosyalarda hızlı deterministik SAST + OPA çalıştırır; Aşama 2 yalnızca en riskli ilk `N` dosya için LLM sentezini çağırır.
2. **AB Yapay Zeka Yasası Madde 14 Kapalı Döngü HITL Doğrulaması (`POST /api/v1/verify-patch`):**
   - `REQUIRE_HUMAN_REVIEW` kararlarında geliştirici onay kutusunu işaretleyip isteğe bağlı inceleme notu eklediğinde yama deterministik tarayıcıdan tekrar geçirilir; bulguların `N → 0` düştüğü ve OPA kararının `ALLOW` durumuna geçtiği canlı kanıtlanır ve `logs/audit_trail.jsonl` dosyasına `HUMAN_VERIFIED_PATCH` olarak kaydedilir.
3. **4 Motorlu Guardrails Oyun Alanı (`POST /api/v1/guardrails/chat`):**
   - `local_oss` (EN/TR istem enjeksiyonu, jailbreak, OWASP LLM06 kimlik bilgisi avcılığı, PII/TCKN/IBAN/API anahtarı maskeleme), `llm_semantic`, `ollama_guard` ve `http_webhook`.
4. **Bağımsız XSS-Güvenli HTML5 Raporlama (`/api/v1/report/html` ve `/api/v1/report/project/html`):**
   - Tek dosya ve tüm proje için yazdırmaya uygun, harici bağımlılığı olmayan TR/EN HTML5 rapor önizleme ve indirme.
5. **Üretim Düzeyi DevSecOps (Docker + GitHub Actions CI/CD):**
   - 3 aşamalı root-olmayan (`USER appuser`) `Dockerfile` + `docker-compose.yml` (opsiyonel `--profile ollama`) + yeşil GitHub Actions CI (`frontend-build` → `backend-test-and-security` [OPA 1.4.2 CLI, pytest ≥%90, mutasyon, Bandit] → `docker-image-check`).

---

## 4. Kurulum, Çalıştırma ve Tek Komutla Doğrulama

### Uygulamayı Başlatma (Windows Tek Port `:8000`)
```powershell
powershell -ExecutionPolicy Bypass -File .\run_app.ps1
```
Tarayıcıda **`http://127.0.0.1:8000`** açılır (API dokümantasyonu: `http://127.0.0.1:8000/docs`).

### Docker ile Çalıştırma
```powershell
docker compose up --build
```

### Tek Komutla Tam Değerlendirme (`run_evaluation.py`)
```powershell
.\.venv\Scripts\python.exe run_evaluation.py
```
Bu tek komut sırasıyla:
1. **123 otomatik pytest testini** ve **≥%90 kapsama kapısını** (ölçülen: **%95.08**),
2. **16 mutantlı güvenlik mutasyon testini** (ölçülen: **16/16 = %100.00**),
3. **30 örneklik CWE/OWASP kıyaslama testini** (`docs/report/benchmark_results.json`),
4. **Tek Başına Bandit ablasyonunu** (%60.0 Duyarlılık / %75.0 F1 vs. SecAudit-AI %100.0) ve yüksek çözünürlüklü EN/TR grafikleri (`docs/diagrams/08_*.png`, `09_*.png`) çalıştırıp `docs/report/evaluation_summary.json` dosyasına kaydeder.

Canlı bulut Gemini kıyaslaması için:
```powershell
.\.venv\Scripts\python.exe run_evaluation.py --provider gemini --model gemini-3.5-flash-lite
```

---

## 5. Ölçülen Doğrulanmış Sonuçlar (v2.0)

| Metrik | Tek Başına Bandit (Ablasyon) | SecAudit-AI (Mock) | SecAudit-AI (Canlı `gemini-3.5-flash-lite`) |
| :--- | :---: | :---: | :---: |
| **Kesinlik / Duyarlılık / F1** | %100.0 / %60.0 / %75.0 (10 FN) | **%100.0 / %100.0 / %100.0** | **%100.0 / %100.0 / %100.0** |
| **Tam CWE Eşleşmesi (23 zafiyet)** | %60.9 (14/23) | **%100.0 (23/23)** | **%100.0 (23/23)** |
| **OWASP LLM01 Engelleme** | %0.0 (0/2) | **%100.0 (2/2)** | **%100.0 (2/2 — 0 bulut tokeni)** |
| **Yama Pass@1 (AST Geçerli)** | %0.0 (Yama yok) | **%100.0 (23/23)** | **%100.0 (23/23)** |
| **Ortalama Statik+OPA Ek Yükü** | — | **21.73 ms** | **10.47 ms** (Bulut RTT'nin ~%0.6'sı) |
| **Otomatik Test & Kapsam** | — | **123/123 geçti · %95.08 kapsam** | **16/16 (%100.00) mutasyon skoru** |
