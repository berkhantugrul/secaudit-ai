/**
 * TypeScript Data Transfer Objects (DTOs) matching
 * `app/schemas/audit_dto.py` and `app/api/main.py`.
 */

export type Language = 'en' | 'tr';

export type LLMProvider =
  | 'gemini'
  | 'openai'
  | 'ollama'
  | 'openai_compatible'
  | 'mock';

export type ScanMode = 'hybrid' | 'llm_only';

export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export type DecisionAction = 'ALLOW' | 'REQUIRE_HUMAN_REVIEW' | 'DENY';

export type GuardrailEngine =
  | 'local_oss'
  | 'ollama_guard'
  | 'http_webhook'
  | 'llm_semantic';

export type GuardrailAction = 'ALLOW' | 'WARN' | 'BLOCK';

export interface LLMConfig {
  provider: LLMProvider;
  model?: string | null;
  api_key?: string | null;
  base_url?: string | null;
  temperature?: number;
}

export interface AuditRequest {
  filename: string;
  code: string;
  llm_config?: LLMConfig | null;
  language?: Language;
  scan_mode?: ScanMode;
}

export interface StaticFinding {
  tool: string;
  rule_id: string;
  cwe_id: string;
  severity: SeverityLevel;
  line_number: number;
  message: string;
}

export interface VulnerabilityItem {
  cwe_id: string;
  owasp_category: string;
  severity: SeverityLevel;
  line_number: number;
  title: string;
  explanation: string;
  poc_scenario: string;
}

export interface LLMAnalysisOutput {
  summary: string;
  vulnerabilities: VulnerabilityItem[];
  patched_code: string;
  patch_explanation: string;
}

export interface ASTValidationResult {
  ast_valid: boolean;
  syntax_error: string | null;
  imported_modules: string[];
  flagged_imports: string[];
  dangerous_calls: string[];
}

export interface PolicyDecision {
  action: DecisionAction;
  reasons: string[];
  requires_human_signoff: boolean;
  engine_mode: string;
}

export interface AuditResponse {
  request_id: string;
  filename: string;
  provider_used: string;
  model_used: string;
  static_findings: StaticFinding[];
  analysis: LLMAnalysisOutput;
  ast_validation: ASTValidationResult;
  policy_decision: PolicyDecision;
  unified_diff: string;
  static_latency_ms: number;
  scan_mode_used: string;
  detected_language?: string;
}

export interface SummarizeRequest {
  filename: string;
  analysis: LLMAnalysisOutput;
  policy_decision: PolicyDecision;
  ast_validation: ASTValidationResult;
  language?: Language;
  llm_config?: LLMConfig | null;
}

export interface SummarizeResponse {
  executive_summary: string;
  risk_level: string;
  priority_actions: string[];
  provider_used: string;
  model_used: string;
}

export interface HtmlReportRequest {
  audit: AuditResponse;
  original_code: string;
  executive_summary?: SummarizeResponse | null;
  language: Language;
}

export interface GuardrailConfig {
  engine: GuardrailEngine;
  external_url?: string | null;
  guard_model?: string | null;
  external_api_key?: string | null;
  redact_pii?: boolean;
}

export interface GuardrailScanResult {
  action: GuardrailAction;
  risk_score: number;
  engine_used: string;
  categories: string[];
  reasons: string[];
  redacted_prompt: string;
  latency_ms: number;
}

export interface GuardrailChatRequest {
  prompt: string;
  language?: Language;
  llm_config?: LLMConfig | null;
  guardrail_config?: GuardrailConfig | null;
}

export interface GuardrailChatResponse {
  request_id: string;
  guardrail: GuardrailScanResult;
  llm_invoked: boolean;
  assistant_reply: string;
  provider_used: string | null;
  model_used: string | null;
}

export interface HealthResponse {
  status: string;
  app: string;
  version: string;
  default_provider: string;
  opa_engine_mode: string;
  semgrep_available: boolean;
}

export interface ProviderMeta {
  id: LLMProvider;
  label: string;
  default_model: string;
  requires_api_key: boolean;
  supports_base_url: boolean;
  default_base_url?: string;
}

export interface DemoPreset {
  id: string;
  label: string;
  label_tr?: string;
  filename: string;
  code: string;
}

export interface GuardrailPreset {
  id: string;
  category: string;
  expected_action: GuardrailAction;
  label: string;
  label_tr?: string;
  prompt: string;
  prompt_tr?: string;
}

export interface ProjectFileInput {
  filename: string;
  code: string;
}

export interface ProjectAuditRequest {
  project_name: string;
  files?: ProjectFileInput[];
  zip_base64?: string | null;
  llm_risky_limit?: number;
  scan_mode?: ScanMode;
  language?: Language;
  llm_config?: LLMConfig | null;
}

export interface ProjectSkippedFile {
  filename: string;
  reason: string;
}

export interface ProjectFileResult {
  filename: string;
  detected_language: string;
  code: string;
  blocked_by_prompt_guard: boolean;
  prompt_guard_reason: string | null;
  static_findings: StaticFinding[];
  finding_count: number;
  highest_severity: string;
  risk_score: number;
  llm_analyzed: boolean;
  audit_result: AuditResponse | null;
  policy_decision: PolicyDecision;
}

export interface ProjectAuditResponse {
  request_id: string;
  project_name: string;
  total_files_submitted: number;
  scanned_files_count: number;
  skipped_files: ProjectSkippedFile[];
  llm_analyzed_count: number;
  prompt_blocked_count: number;
  total_findings_count: number;
  severity_breakdown: Record<string, number>;
  language_breakdown: Record<string, number>;
  overall_policy_decision: PolicyDecision;
  provider_used: string;
  model_used: string;
  total_latency_ms: number;
  files: ProjectFileResult[];
}

export interface ProjectHtmlReportRequest {
  project_audit: ProjectAuditResponse;
  language: Language;
}

export interface DemoProjectPreset {
  project_name: string;
  files: ProjectFileInput[];
}

export interface PatchVerifyRequest {
  filename: string;
  original_code: string;
  patched_code: string;
  original_policy_action: DecisionAction;
  original_finding_count: number;
  human_approved: boolean;
  reviewer_note?: string | null;
  language?: Language;
}

export interface PatchVerifyResponse {
  request_id: string;
  filename: string;
  detected_language: string;
  approved_and_applied: boolean;
  human_approved: boolean;
  reviewer_note: string | null;
  before_finding_count: number;
  after_finding_count: number;
  resolved_finding_count: number;
  before_policy_action: DecisionAction;
  after_policy_action: DecisionAction;
  remaining_findings: StaticFinding[];
  ast_validation: ASTValidationResult;
  policy_decision: PolicyDecision;
  unified_diff: string;
  verification_passed: boolean;
  latency_ms: number;
}
