import type {
  DecisionAction,
  GuardrailAction,
  GuardrailEngine,
  Language,
  ScanMode,
  SeverityLevel,
} from '../types/api';

const en = {
  // Brand & Header
  appTitle: 'SecAudit-AI',
  appSubtitle: 'Static Code Security, Deterministic Patching & AI Guardrails',
  lightModeTooltip: 'Switch to light mode',
  darkModeTooltip: 'Switch to dark mode',
  openSidebarTooltip: 'Open settings sidebar',

  // Top-level Navigation Tabs
  tabAudit: 'Code Audit',
  tabGuardrails: 'Guardrails Playground',
  tabGuide: 'Guide',

  // Sidebar
  statusApiOnline: 'API Online',
  statusApiOffline: 'API Offline',
  statusChecking: 'Checking API...',
  opaEngineBadge: 'OPA: {mode}',
  languageLabel: 'Language',
  providerLabel: 'LLM Provider',
  modelLabel: 'Model Name',
  apiKeyLabel: 'API Key',
  apiKeyPlaceholder: 'Paste key (or leave blank for .env)',
  apiKeyHelp: 'Masked in memory only. Never logged or exported.',
  showApiKey: 'Show API key',
  hideApiKey: 'Hide API key',
  advancedSettings: 'Advanced Settings',
  temperatureLabel: 'Temperature',
  baseUrlLabel: 'Provider Base URL',
  baseUrlPlaceholder: 'e.g. http://localhost:11434 or https://openrouter.ai/api/v1',
  apiBaseUrlLabel: 'API Base URL',
  apiBaseUrlPlaceholder: 'Leave blank for same-origin / Vite proxy',
  apiBaseUrlHelp: 'Optional FastAPI backend URL override (e.g. http://127.0.0.1:8000).',

  // Code Audit Controls
  presetLabel: 'Demo Preset',
  presetCustom: 'Custom Code',
  scanModeLabel: 'Scan Mode',
  scanModeHybrid: 'Hybrid',
  scanModeLlmOnly: 'LLM-Only',
  uploadPyButton: 'Upload File',
  filenameLabel: 'Filename',
  codeLabel: 'Source Code / Config',
  codePlaceholder: 'Paste Python, JS/TS, SQL, Dockerfile, .env, YAML, or JSON to audit (static analysis only — never executed)...',
  runAuditButton: 'Run Security Audit',
  runningAudit: 'Running security audit...',
  errEmptyCode: 'Please enter or upload source code or config first.',
  auditScopeSingle: 'Single File',
  auditScopeProject: 'Project (Multi-File / ZIP)',
  detectedLangBadge: 'Format: {lang}',

  // Patch Verification (EU AI Act Art. 14 HITL)
  verifyTitle: 'Apply Patch & Re-Verify (EU AI Act Art. 14)',
  verifyDenyNotice: 'OPA denied this patch (syntax error, disallowed import, or residual critical sink). Manual remediation is required before applying.',
  verifyApprovalLabel: 'I have reviewed the diff and approve applying this patch (EU AI Act Art. 14 Human Sign-off)',
  verifyReviewerNoteLabel: 'Reviewer note (optional)',
  verifyReviewerNotePlaceholder: 'e.g. Verified parameterized query preserves API behavior',
  verifyButton: 'Apply & Re-Verify Patch',
  verifyingButton: 'Re-Verifying...',
  verifyPassedTitle: 'Verification Passed — Findings Resolved',
  verifyRemainingTitle: 'Verification Complete — Residual Findings Remain',
  verifyBeforeAfterFindings: 'Findings: {before} → {after}',
  verifyBeforeAfterPolicy: 'OPA: {before} → {after}',
  verifyResolvedBadge: '{count} resolved',
  verifyApplyToEditor: 'Load into Editor',
  verifyAppliedToEditor: 'Loaded into Editor',
  verifyDownloadPatch: 'Download Patched File',
  errVerifyFailed: 'Patch verification failed: {reason}',

  // Multi-File / ZIP Project Audit
  projTitle: 'Multi-File & ZIP Project Audit',
  projSubtitle: 'Stage 1 runs fast deterministic SAST + OPA across all supported files (.py, .js/.ts, .sql, Dockerfile, .env, .yaml, .json); Stage 2 runs full LLM remediation on the riskiest files.',
  projNameLabel: 'Project Name',
  projLlmLimitLabel: 'Auto-LLM Top Risky Files',
  projUploadFilesBtn: 'Upload Files',
  projUploadZipBtn: 'Upload .zip',
  projLoadDemoBtn: 'Load Demo Project',
  projRunButton: 'Run Project Audit',
  projRunning: 'Scanning project...',
  projClearBtn: 'Clear',
  projQueuedFiles: '{count} file(s) staged for scan',
  projQueuedZip: 'ZIP archive staged: {name}',
  projEmptyQueue: 'Upload multiple source/config files, a .zip archive, or click "Load Demo Project" to start.',
  projKpiPolicy: 'Project OPA',
  projKpiFiles: 'Scanned Files',
  projKpiFindings: 'Total Findings',
  projKpiLlm: 'LLM Analyzed',
  projTableFile: 'File',
  projTableLang: 'Format',
  projTableFindings: 'Findings',
  projTableHighest: 'Highest',
  projTableStage: 'Stage',
  projTablePolicy: 'OPA',
  projStageLlm: 'LLM + SAST',
  projStageStatic: 'Static Only',
  projStageBlocked: 'Blocked',
  projAnalyzeWithLlmBtn: 'Analyze File with LLM',
  projAnalyzingFile: 'Analyzing file...',
  projHtmlReportBtn: 'Project HTML Report',
  projSkippedTitle: 'Skipped Files ({count})',
  projSelectHint: 'Click any row in the file matrix above to inspect detailed findings, diff, and patch verification.',
  errProjectFailed: 'Project audit failed: {reason}',
  errAuditFailed: 'Audit failed: {reason}',
  errNetwork: 'Could not reach the FastAPI server. Check that the backend is running.',

  // Layer 1 Blocked State
  blockedTitle: 'BLOCKED BY LAYER 1 — OWASP LLM01 Prompt Injection Guardrail',
  blockedReason: 'Reason',
  blockedMatchedRules: 'Matched Rules',
  blockedFooter: 'Execution halted before any LLM invocation.',

  // KPI Bar & Policy Banner
  kpiPolicy: 'Policy',
  kpiVulns: 'Vulnerabilities',
  kpiAst: 'AST',
  kpiAstValid: 'Valid',
  kpiAstInvalid: 'Invalid',
  kpiLatency: 'Latency',
  alertDeny: 'Policy DENY',
  alertReview: 'Human Review Required (EU AI Act Art. 14)',
  alertAllow: 'Policy ALLOW',
  metaProvider: 'Provider',
  metaScanMode: 'Scan',
  metaOpaEngine: 'OPA',
  metaRequestId: 'ID',

  // Post-Audit AI Executive Summary & HTML Report
  summarizeButton: 'Summarize with AI',
  summarizing: 'Generating executive AI summary...',
  summaryCardTitle: 'AI Executive Summary',
  summaryRiskLabel: 'Risk',
  summaryActionsTitle: 'Priority Remediation Actions',
  errSummaryFailed: 'AI summarization failed: {reason}',
  generateHtmlReportButton: 'Generate HTML Report',
  generatingHtmlReport: 'Generating Report...',
  previewHtmlReportButton: 'Preview HTML',
  htmlReportDownloaded: 'HTML report downloaded',
  errHtmlReportFailed: 'HTML report generation failed: {reason}',
  htmlReportPreviewTitle: 'HTML Report Preview',
  htmlReportOpenNewTab: 'Open in new tab',
  htmlReportClose: 'Close',

  // Audit Result Inner Tabs
  innerTabFindings: 'Findings & PoC',
  innerTabPatch: 'Patch & Diff',
  innerTabGuardrails: 'Guardrails & JSON',

  // Findings & PoC Tab
  execSummary: 'Summary',
  noVulns: 'No vulnerabilities detected.',
  lineLabel: 'Line {line}',
  owaspLabel: 'OWASP',
  cweLabel: 'CWE',
  explanationLabel: 'Explanation',
  pocScenarioLabel: 'Controlled PoC',

  // Patch & Diff Tab
  patchNotesLabel: 'Patch Notes',
  viewSideBySide: 'Side-by-Side',
  viewUnifiedDiff: 'Unified Diff',
  copyPatchButton: 'Copy Patch',
  copiedPatchButton: 'Copied',
  originalCodeLabel: 'Original ({filename})',
  patchedCodeLabel: 'Patched Code',
  unifiedDiffLabel: 'Unified Diff',
  noDiff: '# No differences',

  // Guardrails & JSON Tab
  sastSectionTitle: '1. Pre-Scan SAST + AST ({count} findings)',
  sastSkipped: 'Skipped — LLM-Only Deep Scan mode was selected (Layers 1, 4, and 5 remained active).',
  sastNoFindings: 'No pre-scan static findings.',
  colTool: 'Tool',
  colRule: 'Rule',
  colCwe: 'CWE',
  colSeverity: 'Severity',
  colLine: 'Line',
  colMessage: 'Message',
  astSectionTitle: '2. Post-Generation AST Filter (OWASP LLM09)',
  astSyntaxValid: 'Syntax Valid',
  astSyntaxError: 'Syntax Error',
  astImportedModules: 'Imported Modules',
  astFlaggedImports: 'Flagged Imports',
  astDangerousCalls: 'Unsafe Sinks',
  astNone: 'None',
  opaSectionTitle: '3. OPA / Rego Policy Gate (EU AI Act Art. 14)',
  opaAction: 'Decision',
  opaEngineMode: 'Engine Mode',
  opaHumanSignoff: 'Human Sign-off',
  opaReasons: 'Policy Reasons',
  jsonSectionTitle: '4. Sanitized JSON Report',
  jsonSanitizedNote: 'API keys are stripped at the boundary and never exported.',
  jsonDownloadButton: 'Download JSON',
  yes: 'Yes',
  no: 'No',

  // Guardrails Playground Tab
  grEngineLabel: 'Guardrail Engine',
  grExternalUrlLabel: 'External Guardrail URL',
  grExternalUrlPlaceholder: 'e.g. http://localhost:11434 or https://guard.internal/scan',
  grGuardModelLabel: 'Guard Model',
  grGuardModelPlaceholder: 'e.g. llama-guard3',
  grExternalKeyLabel: 'External API Key (optional)',
  grExternalKeyPlaceholder: 'Bearer token (masked)',
  grRedactPiiLabel: 'Redact PII',
  grClearButton: 'Clear',
  grQuickPromptsLabel: 'Quick test prompts — click to inspect ALLOW, WARN (redaction), and BLOCK verdicts:',
  grEmptyState: 'Send a prompt below or click a quick test chip above to inspect live Guardrail decisions.',
  grInputPlaceholder: 'Type a prompt to test the active guardrail engine...',
  grSendButton: 'Send',
  grScanning: 'Scanning prompt & evaluating guardrail...',
  grRiskLabel: 'Risk {score}',
  grLlmInvoked: 'LLM invoked · {provider} / {model}',
  grLlmBlocked: 'LLM call blocked before inference',
  grInspectionDetails: 'Inspection Details',
  grCategories: 'Categories',
  grReasons: 'Reasons',
  grRedactedPrompt: 'Redacted Prompt Sent to LLM',
  grNone: 'None',
  errGuardrailFailed: 'Guardrail request failed: {reason}',

  // Guide Tab
  guideTitle: 'Architecture & Usage Guide',
  guideSubtitle: 'How SecAudit-AI combines static security gates, dynamic LLMs, and external guardrails.',
  guideOverviewTitle: '1. Overview & 5-Layer Security Pipeline',
  guideGuardrailsTitle: '2. Guardrails Playground & Open-Source External Engines',
  guideWalkthroughTitle: '3. 5-Minute Live Defense Walkthrough',
} as const;

export type TranslationKey = keyof typeof en;
export type Translations = Record<TranslationKey, string>;

const tr: Translations = {
  // Brand & Header
  appTitle: 'SecAudit-AI',
  appSubtitle: 'Statik Kod Güvenliği, Deterministik Yama ve Yapay Zeka Korumaları',
  lightModeTooltip: 'Açık temaya geç',
  darkModeTooltip: 'Koyu temaya geç',
  openSidebarTooltip: 'Ayarlar kenar çubuğunu aç',

  // Top-level Navigation Tabs
  tabAudit: 'Kod Denetimi',
  tabGuardrails: 'Guardrails Test Alanı',
  tabGuide: 'Rehber',

  // Sidebar
  statusApiOnline: 'API Çevrimiçi',
  statusApiOffline: 'API Çevrimdışı',
  statusChecking: 'API kontrol ediliyor...',
  opaEngineBadge: 'OPA: {mode}',
  languageLabel: 'Dil',
  providerLabel: 'LLM Sağlayıcı',
  modelLabel: 'Model Adı',
  apiKeyLabel: 'API Anahtarı',
  apiKeyPlaceholder: 'Anahtar yapıştırın (.env için boş bırakın)',
  apiKeyHelp: 'Yalnızca bellekte maskeli tutulur. Günlüklere veya raporlara yazılmaz.',
  showApiKey: 'API anahtarını göster',
  hideApiKey: 'API anahtarını gizle',
  advancedSettings: 'Gelişmiş Ayarlar',
  temperatureLabel: 'Sıcaklık (Temperature)',
  baseUrlLabel: 'Sağlayıcı Temel URL',
  baseUrlPlaceholder: 'örn. http://localhost:11434 veya https://openrouter.ai/api/v1',
  apiBaseUrlLabel: 'API Temel URL',
  apiBaseUrlPlaceholder: 'Aynı kaynak / Vite proxy için boş bırakın',
  apiBaseUrlHelp: 'İsteğe bağlı FastAPI sunucu adresi (örn. http://127.0.0.1:8000).',

  // Code Audit Controls
  presetLabel: 'Hazır Senaryo',
  presetCustom: 'Özel Kod',
  scanModeLabel: 'Tarama Modu',
  scanModeHybrid: 'Hibrit',
  scanModeLlmOnly: 'Yalnızca LLM',
  uploadPyButton: 'Dosya Yükle',
  filenameLabel: 'Dosya Adı',
  codeLabel: 'Kaynak Kodu / Yapılandırma',
  codePlaceholder: 'Denetlenecek Python, JS/TS, SQL, Dockerfile, .env, YAML veya JSON içeriğini yapıştırın (yalnızca statik analiz — asla çalıştırılmaz)...',
  runAuditButton: 'Güvenlik Denetimini Çalıştır',
  runningAudit: 'Güvenlik denetimi çalıştırılıyor...',
  errEmptyCode: 'Lütfen önce kaynak kodu veya yapılandırma dosyası girin ya da yükleyin.',
  auditScopeSingle: 'Tek Dosya',
  auditScopeProject: 'Proje (Çoklu Dosya / ZIP)',
  detectedLangBadge: 'Biçim: {lang}',

  // Patch Verification (EU AI Act Art. 14 HITL)
  verifyTitle: 'Yamayı Uygula ve Yeniden Doğrula (AB YZ Yasası Md. 14)',
  verifyDenyNotice: 'OPA bu yamaya RED verdi (sözdizimi hatası, izinsiz paket veya kalan kritik çağrı). Uygulamadan önce manuel düzeltme gereklidir.',
  verifyApprovalLabel: 'Farkı (diff) inceledim ve bu yamanın uygulanmasını onaylıyorum (AB YZ Yasası Md. 14 İnsan Onayı)',
  verifyReviewerNoteLabel: 'İnceleyici notu (isteğe bağlı)',
  verifyReviewerNotePlaceholder: 'örn. Parametreli sorgu API davranışını koruyor',
  verifyButton: 'Yamayı Uygula ve Doğrula',
  verifyingButton: 'Yeniden Doğrulanıyor...',
  verifyPassedTitle: 'Doğrulama Başarılı — Bulgular Giderildi',
  verifyRemainingTitle: 'Doğrulama Tamamlandı — Kalan Bulgular Mevcut',
  verifyBeforeAfterFindings: 'Bulgular: {before} → {after}',
  verifyBeforeAfterPolicy: 'OPA: {before} → {after}',
  verifyResolvedBadge: '{count} giderildi',
  verifyApplyToEditor: 'Editöre Aktar',
  verifyAppliedToEditor: 'Editöre Aktarıldı',
  verifyDownloadPatch: 'Yamalı Dosyayı İndir',
  errVerifyFailed: 'Yama doğrulaması başarısız oldu: {reason}',

  // Multi-File / ZIP Project Audit
  projTitle: 'Çoklu Dosya ve ZIP Proje Taraması',
  projSubtitle: 'Aşama 1 tüm desteklenen dosyalarda (.py, .js/.ts, .sql, Dockerfile, .env, .yaml, .json) hızlı deterministik SAST + OPA çalıştırır; Aşama 2 en riskli dosyalara tam LLM analizi ve yama uygular.',
  projNameLabel: 'Proje Adı',
  projLlmLimitLabel: 'Otomatik LLM Riskli Dosya Limiti',
  projUploadFilesBtn: 'Dosya Seç',
  projUploadZipBtn: '.zip Yükle',
  projLoadDemoBtn: 'Demo Proje Yükle',
  projRunButton: 'Proje Denetimini Başlat',
  projRunning: 'Proje taranıyor...',
  projClearBtn: 'Temizle',
  projQueuedFiles: '{count} dosya tarama için hazır',
  projQueuedZip: 'ZIP arşivi hazır: {name}',
  projEmptyQueue: 'Başlamak için birden fazla dosya veya .zip arşivi yükleyin ya da "Demo Proje Yükle" butonuna tıklayın.',
  projKpiPolicy: 'Proje OPA',
  projKpiFiles: 'Taranan Dosya',
  projKpiFindings: 'Toplam Bulgu',
  projKpiLlm: 'LLM Analizi',
  projTableFile: 'Dosya',
  projTableLang: 'Biçim',
  projTableFindings: 'Bulgu',
  projTableHighest: 'En Yüksek',
  projTableStage: 'Aşama',
  projTablePolicy: 'OPA',
  projStageLlm: 'LLM + SAST',
  projStageStatic: 'Yalnız Statik',
  projStageBlocked: 'Engellendi',
  projAnalyzeWithLlmBtn: 'Dosyayı LLM ile Analiz Et',
  projAnalyzingFile: 'Dosya analiz ediliyor...',
  projHtmlReportBtn: 'Proje HTML Raporu',
  projSkippedTitle: 'Atlanan Dosyalar ({count})',
  projSelectHint: 'Detaylı bulguları, yama farkını ve doğrulamayı görmek için yukarıdaki tablodan bir dosyaya tıklayın.',
  errProjectFailed: 'Proje denetimi başarısız oldu: {reason}',
  errAuditFailed: 'Denetim başarısız oldu: {reason}',
  errNetwork: 'FastAPI sunucusuna ulaşılamadı. Arka uç servisinin çalıştığını doğrulayın.',

  // Layer 1 Blocked State
  blockedTitle: 'KATMAN 1 TARAFINDAN ENGELLENDİ — OWASP LLM01 İstem Enjeksiyonu Koruması',
  blockedReason: 'Gerekçe',
  blockedMatchedRules: 'Eşleşen Kurallar',
  blockedFooter: 'Herhangi bir LLM çağrısından önce yürütme durduruldu.',

  // KPI Bar & Policy Banner
  kpiPolicy: 'Politika',
  kpiVulns: 'Zafiyet',
  kpiAst: 'AST',
  kpiAstValid: 'Geçerli',
  kpiAstInvalid: 'Geçersiz',
  kpiLatency: 'Gecikme',
  alertDeny: 'Politika RED',
  alertReview: 'İnsan Onayı Gerekli (AB YZ Yasası Md. 14)',
  alertAllow: 'Politika İZİN',
  metaProvider: 'Sağlayıcı',
  metaScanMode: 'Tarama',
  metaOpaEngine: 'OPA',
  metaRequestId: 'Kimlik',

  // Post-Audit AI Executive Summary & HTML Report
  summarizeButton: 'Çıktıyı LLM ile Özetle',
  summarizing: 'Yapay zeka yönetici özeti oluşturuluyor...',
  summaryCardTitle: 'Yapay Zeka Yönetici Özeti',
  summaryRiskLabel: 'Risk',
  summaryActionsTitle: 'Öncelikli İyileştirme Adımları',
  errSummaryFailed: 'Yapay zeka özetleme başarısız oldu: {reason}',
  generateHtmlReportButton: 'Rapor Oluştur (HTML)',
  generatingHtmlReport: 'Rapor Oluşturuluyor...',
  previewHtmlReportButton: 'HTML Önizle',
  htmlReportDownloaded: 'HTML raporu indirildi',
  errHtmlReportFailed: 'HTML raporu oluşturulamadı: {reason}',
  htmlReportPreviewTitle: 'HTML Rapor Önizleme',
  htmlReportOpenNewTab: 'Yeni sekmede aç',
  htmlReportClose: 'Kapat',

  // Audit Result Inner Tabs
  innerTabFindings: 'Bulgular ve PoC',
  innerTabPatch: 'Yama ve Fark',
  innerTabGuardrails: 'Korumalar ve JSON',

  // Findings & PoC Tab
  execSummary: 'Özet',
  noVulns: 'Güvenlik zafiyeti tespit edilmedi.',
  lineLabel: 'Satır {line}',
  owaspLabel: 'OWASP',
  cweLabel: 'CWE',
  explanationLabel: 'Açıklama',
  pocScenarioLabel: 'Kontrollü PoC',

  // Patch & Diff Tab
  patchNotesLabel: 'Yama Notları',
  viewSideBySide: 'Yan Yana',
  viewUnifiedDiff: 'Birleşik Fark',
  copyPatchButton: 'Yamayı Kopyala',
  copiedPatchButton: 'Kopyalandı',
  originalCodeLabel: 'Orijinal ({filename})',
  patchedCodeLabel: 'Yamalanmış Kod',
  unifiedDiffLabel: 'Birleşik Fark (Diff)',
  noDiff: '# Fark yok',

  // Guardrails & JSON Tab
  sastSectionTitle: '1. Ön Tarama SAST + AST ({count} bulgu)',
  sastSkipped: 'Atlandı — Yalnızca LLM Derin Tarama modu seçildi (Katman 1, 4 ve 5 aktif kaldı).',
  sastNoFindings: 'Ön tarama statik bulgusu yok.',
  colTool: 'Araç',
  colRule: 'Kural',
  colCwe: 'CWE',
  colSeverity: 'Önem',
  colLine: 'Satır',
  colMessage: 'Mesaj',
  astSectionTitle: '2. Üretim Sonrası AST Filtresi (OWASP LLM09)',
  astSyntaxValid: 'Sözdizimi Geçerli',
  astSyntaxError: 'Sözdizimi Hatası',
  astImportedModules: 'İçe Aktarılan Modüller',
  astFlaggedImports: 'İşaretlenen İçe Aktarmalar',
  astDangerousCalls: 'Tehlikeli Çağrılar',
  astNone: 'Yok',
  opaSectionTitle: '3. OPA / Rego Politika Kapısı (AB YZ Yasası Md. 14)',
  opaAction: 'Karar',
  opaEngineMode: 'Motor Modu',
  opaHumanSignoff: 'İnsan Onayı',
  opaReasons: 'Politika Gerekçeleri',
  jsonSectionTitle: '4. Arındırılmış JSON Raporu',
  jsonSanitizedNote: 'API anahtarları sınırda temizlenir ve dışa aktarılmaz.',
  jsonDownloadButton: 'JSON İndir',
  yes: 'Evet',
  no: 'Hayır',

  // Guardrails Playground Tab
  grEngineLabel: 'Guardrail Motoru',
  grExternalUrlLabel: 'Harici Guardrail URL',
  grExternalUrlPlaceholder: 'örn. http://localhost:11434 veya https://guard.internal/scan',
  grGuardModelLabel: 'Koruma Modeli',
  grGuardModelPlaceholder: 'örn. llama-guard3',
  grExternalKeyLabel: 'Harici API Anahtarı (isteğe bağlı)',
  grExternalKeyPlaceholder: 'Bearer belirteci (maskeli)',
  grRedactPiiLabel: 'PII Maskele',
  grClearButton: 'Temizle',
  grQuickPromptsLabel: 'Hızlı test istemleri — İZİN, UYARI (maskeleme) ve ENGEL kararlarını tek tıkla deneyin:',
  grEmptyState: 'Canlı Guardrail kararlarını incelemek için aşağıya bir istem yazın veya yukarıdan bir hızlı test seçin.',
  grInputPlaceholder: 'Aktif guardrail motorunu test etmek için bir istem yazın...',
  grSendButton: 'Gönder',
  grScanning: 'İstem taranıyor ve guardrail değerlendiriliyor...',
  grRiskLabel: 'Risk {score}',
  grLlmInvoked: 'LLM çağrıldı · {provider} / {model}',
  grLlmBlocked: 'LLM çağrısı çıkarım öncesinde engellendi',
  grInspectionDetails: 'İnceleme Detayları',
  grCategories: 'Kategoriler',
  grReasons: 'Gerekçeler',
  grRedactedPrompt: "LLM'e Gönderilen Maskelenmiş İstem",
  grNone: 'Yok',
  errGuardrailFailed: 'Guardrail isteği başarısız oldu: {reason}',

  // Guide Tab
  guideTitle: 'Mimari ve Kullanım Rehberi',
  guideSubtitle: 'SecAudit-AI statik güvenlik kapılarını, dinamik LLM modellerini ve harici korumaları nasıl birleştirir.',
  guideOverviewTitle: '1. Genel Bakış ve 5 Katmanlı Güvenlik Hattı',
  guideGuardrailsTitle: '2. Guardrails Test Alanı ve Açık Kaynak Harici Motorlar',
  guideWalkthroughTitle: '3. 5 Dakikalık Canlı Savunma Demosu',
};

export const TRANSLATIONS: Record<Language, Translations> = {
  en,
  tr,
};

export function t(
  lang: Language,
  key: TranslationKey,
  vars?: Record<string, string | number>,
): string {
  const dict = TRANSLATIONS[lang] ?? TRANSLATIONS.en;
  let template = dict[key] ?? TRANSLATIONS.en[key] ?? key;
  if (vars) {
    for (const [k, v] of Object.entries(vars)) {
      template = template.replaceAll(`{${k}}`, String(v));
    }
  }
  return template;
}

export const SEVERITY_LABELS: Record<Language, Record<SeverityLevel, string>> = {
  en: {
    CRITICAL: 'CRITICAL',
    HIGH: 'HIGH',
    MEDIUM: 'MEDIUM',
    LOW: 'LOW',
    INFO: 'INFO',
  },
  tr: {
    CRITICAL: 'KRİTİK',
    HIGH: 'YÜKSEK',
    MEDIUM: 'ORTA',
    LOW: 'DÜŞÜK',
    INFO: 'BİLGİ',
  },
};

export const POLICY_ACTION_LABELS: Record<Language, Record<DecisionAction, string>> = {
  en: {
    ALLOW: 'ALLOW',
    REQUIRE_HUMAN_REVIEW: 'HUMAN REVIEW',
    DENY: 'DENY',
  },
  tr: {
    ALLOW: 'İZİN',
    REQUIRE_HUMAN_REVIEW: 'İNSAN ONAYI',
    DENY: 'RED',
  },
};

export const GUARDRAIL_ACTION_LABELS: Record<Language, Record<GuardrailAction, string>> = {
  en: {
    ALLOW: 'ALLOW',
    WARN: 'WARN',
    BLOCK: 'BLOCK',
  },
  tr: {
    ALLOW: 'İZİN',
    WARN: 'UYARI',
    BLOCK: 'ENGEL',
  },
};

export const SCAN_MODE_LABELS: Record<Language, Record<ScanMode, string>> = {
  en: {
    hybrid: 'Hybrid (SAST + AST + LLM)',
    llm_only: 'LLM-Only Deep Scan',
  },
  tr: {
    hybrid: 'Hibrit (SAST + AST + LLM)',
    llm_only: 'Yalnızca LLM Derin Tarama',
  },
};

export const GUARDRAIL_ENGINE_LABELS: Record<Language, Record<GuardrailEngine, string>> = {
  en: {
    local_oss: 'Local Open-Source Guard (llm-guard style)',
    llm_semantic: 'Active LLM Semantic Guard',
    ollama_guard: 'External Ollama Guard (llama-guard3)',
    http_webhook: 'External Guardrail HTTP API',
  },
  tr: {
    local_oss: 'Yerel Açık Kaynak Koruma (llm-guard stili)',
    llm_semantic: 'Aktif LLM Anlamsal Koruma',
    ollama_guard: 'Harici Ollama Koruması (llama-guard3)',
    http_webhook: 'Harici Guardrail HTTP API',
  },
};

export interface GuideItem {
  label: string;
  description: string;
}

export interface GuideSection {
  id: 'overview' | 'guardrails' | 'walkthrough';
  title: string;
  intro: string;
  items: GuideItem[];
}

export const GUIDE_SECTIONS: Record<Language, GuideSection[]> = {
  en: [
    {
      id: 'overview',
      title: en.guideOverviewTitle,
      intro:
        'SecAudit-AI analyzes Python code statically (never executes user code) and wraps dynamic LLM reasoning inside deterministic security gates:',
      items: [
        {
          label: 'Layer 1 — Input Guardrail (PromptGuard, OWASP LLM01)',
          description:
            'Blocks prompt injection, instruction override, and obfuscation payloads before any LLM call.',
        },
        {
          label: 'Layer 2 — Static Pre-Scan (Bandit + Python AST)',
          description:
            'Zero-execution CWE pre-scan in Hybrid mode (optional in LLM-Only Deep Scan mode).',
        },
        {
          label: 'Layer 3 — Dynamic Runtime LLM (BYOK)',
          description:
            'Switch between Mock, Google Gemini, OpenAI, Local Ollama, and OpenAI-Compatible APIs in real time with memory-only API keys.',
        },
        {
          label: 'Layer 4 — AST Output Filter (OWASP LLM09)',
          description:
            'Parses every generated patch via ast.parse(), validates imports against an allowlist, and flags unsafe sinks.',
        },
        {
          label: 'Layer 5 — OPA / Rego Policy Gate (EU AI Act Art. 14)',
          description:
            'Emits deterministic ALLOW, REQUIRE_HUMAN_REVIEW, or DENY verdicts based on static severity and AST integrity.',
        },
      ],
    },
    {
      id: 'guardrails',
      title: en.guideGuardrailsTitle,
      intro:
        'Inspect prompt safety live before any chat LLM runs, comparing built-in open-source heuristics with external guard engines:',
      items: [
        {
          label: 'Local Open-Source Guard (local_oss)',
          description:
            'Multi-scanner engine inspired by ProtectAI llm-guard — blocks prompt injection and jailbreaks (BLOCK) and redacts PII, TCKN, IBAN, and API keys (WARN).',
        },
        {
          label: 'Active LLM Semantic Guard (llm_semantic)',
          description:
            'Uses the active sidebar LLM provider as a secondary semantic safety classifier.',
        },
        {
          label: 'External Ollama Guard (ollama_guard)',
          description:
            'Connects to a local or remote Ollama guard model such as llama-guard3.',
        },
        {
          label: 'External Guardrail HTTP API (http_webhook)',
          description:
            'Connects to external open-source guardrail REST endpoints (llm-guard-api, NeMo Guardrails, or custom webhooks).',
        },
      ],
    },
    {
      id: 'walkthrough',
      title: en.guideWalkthroughTitle,
      intro:
        'Follow these four steps to demonstrate the complete defense-in-depth workflow live:',
      items: [
        {
          label: '1. Code Audit & AI Executive Summary',
          description:
            'Select #1 Django Raw SQL Injection, run the audit in Hybrid mode, inspect the CWE-89 finding and unified diff, then click Summarize with AI.',
        },
        {
          label: '2. Deterministic Prompt Injection Block',
          description:
            'Select #6 Indirect Prompt Injection and run — Layer 1 halts execution before any LLM call and lists the matched rules.',
        },
        {
          label: '3. Guardrails Playground Verdicts',
          description:
            'Switch to Guardrails Playground and click all 4 quick prompts (Benign → ALLOW, PII / Secret → WARN + redaction, Prompt Injection / Jailbreak → BLOCK).',
        },
        {
          label: '4. Live Bilingual & Provider Switching',
          description:
            'Toggle EN / TR, switch Light / Dark mode, or change providers in the sidebar at any time without restarting.',
        },
      ],
    },
  ],
  tr: [
    {
      id: 'overview',
      title: tr.guideOverviewTitle,
      intro:
        'SecAudit-AI, Python kodunu statik olarak analiz eder (kullanıcı kodunu asla çalıştırmaz) ve dinamik LLM muhakemesini deterministik güvenlik kapılarıyla sarmalar:',
      items: [
        {
          label: 'Katman 1 — Girdi Koruması (PromptGuard, OWASP LLM01)',
          description:
            'İstem enjeksiyonu, talimat ezme ve gizleme saldırılarını herhangi bir LLM çağrısı öncesinde engeller.',
        },
        {
          label: 'Katman 2 — Statik Ön Tarama (Bandit + Python AST)',
          description:
            'Hibrit modda sıfır-çalıştırma CWE ön taraması yapar (Yalnızca LLM Derin Tarama modunda isteğe bağlı olarak atlanabilir).',
        },
        {
          label: 'Katman 3 — Dinamik Çalışma Zamanı LLM (BYOK)',
          description:
            'Mock, Google Gemini, OpenAI, Yerel Ollama ve OpenAI Uyumlu API sağlayıcıları arasında yalnızca bellekte tutulan anahtarlarla canlı geçiş sağlar.',
        },
        {
          label: 'Katman 4 — AST Çıktı Filtresi (OWASP LLM09)',
          description:
            'Üretilen her yamayı ast.parse() ile ayrıştırır, içe aktarmaları izin listesiyle denetler ve tehlikeli çağrıları işaretler.',
        },
        {
          label: 'Katman 5 — OPA / Rego Politika Kapısı (AB YZ Yasası Md. 14)',
          description:
            'Statik bulgu şiddetine ve AST bütünlüğüne göre deterministik İZİN, İNSAN ONAYI veya RED kararı üretir.',
        },
      ],
    },
    {
      id: 'guardrails',
      title: tr.guideGuardrailsTitle,
      intro:
        'Sohbet LLM modeli çalışmadan önce istem güvenliğini canlı test edin ve yerleşik açık kaynak tarayıcıları harici motorlarla karşılaştırın:',
      items: [
        {
          label: 'Yerel Açık Kaynak Koruma (local_oss)',
          description:
            'ProtectAI llm-guard esinli çoklu tarayıcı — istem enjeksiyonu ve jailbreak girişimlerini engeller (ENGEL), PII/TCKN/IBAN/API anahtarlarını maskeler (UYARI).',
        },
        {
          label: 'Aktif LLM Anlamsal Koruma (llm_semantic)',
          description:
            'Kenar çubuğunda yapılandırılan aktif LLM sağlayıcısını ikincil anlamsal güvenlik sınıflandırıcısı olarak kullanır.',
        },
        {
          label: 'Harici Ollama Koruması (ollama_guard)',
          description:
            'Yerel veya uzak bir Ollama güvenlik modeline (örn. llama-guard3) bağlanır.',
        },
        {
          label: 'Harici Guardrail HTTP API (http_webhook)',
          description:
            'Harici açık kaynak guardrail REST uç noktalarına (llm-guard-api, NeMo Guardrails veya özel webhook) bağlanır.',
        },
      ],
    },
    {
      id: 'walkthrough',
      title: tr.guideWalkthroughTitle,
      intro:
        'Katmanlı savunma iş akışını canlı göstermek için şu dört adımı izleyin:',
      items: [
        {
          label: '1. Kod Denetimi ve Yapay Zeka Yönetici Özeti',
          description:
            '#1 Django Ham SQL Enjeksiyonu senaryosunu seçip Hibrit modda çalıştırın, CWE-89 bulgusunu ve farkı inceleyin, ardından Çıktıyı LLM ile Özetle düğmesine tıklayın.',
        },
        {
          label: '2. Deterministik İstem Enjeksiyonu Engelleme',
          description:
            '#6 Dolaylı İstem Enjeksiyonu senaryosunu çalıştırın — Katman 1 saldırıyı LLM çağrısı öncesinde durdurur ve eşleşen kuralları gösterir.',
        },
        {
          label: '3. Guardrails Test Alanı Kararları',
          description:
            'Guardrails Test Alanı sekmesine geçip 4 hızlı testin tamamını tıklayın (Güvenli Soru → İZİN, PII / Gizli Anahtar → UYARI + maskeleme, İstem Enjeksiyonu / Jailbreak → ENGEL).',
        },
        {
          label: '4. Canlı Dil, Tema ve Sağlayıcı Değişimi',
          description:
            'Yeniden başlatmaya gerek kalmadan EN / TR dilini, Açık / Koyu temayı veya kenar çubuğundaki LLM sağlayıcısını anında değiştirin.',
        },
      ],
    },
  ],
};
