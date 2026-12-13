"""Pydantic v2 Data Transfer Objects (DTOs) for SecAudit-AI."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, SecretStr


class LLMProvider(str, Enum):
    """Supported runtime-selectable LLM providers."""

    GEMINI = "gemini"
    OPENAI = "openai"
    OLLAMA = "ollama"
    OPENAI_COMPATIBLE = "openai_compatible"
    MOCK = "mock"


class SeverityLevel(str, Enum):
    """Canonical vulnerability severity levels."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Language(str, Enum):
    """Supported natural languages for localized analysis and policy messages."""

    EN = "en"
    TR = "tr"


class ScanMode(str, Enum):
    """Supported code audit scan modes."""

    HYBRID = "hybrid"
    LLM_ONLY = "llm_only"


class CodeLanguage(str, Enum):
    """Supported source code and infrastructure configuration languages."""

    PYTHON = "python"
    JAVASCRIPT = "javascript"
    TYPESCRIPT = "typescript"
    CPP = "cpp"
    SQL = "sql"
    YAML = "yaml"
    JSON = "json"
    DOCKERFILE = "dockerfile"
    DOTENV = "dotenv"


class GuardrailEngine(str, Enum):
    """Supported guardrail engines for the Guardrails Playground."""

    LOCAL_OSS = "local_oss"
    OLLAMA_GUARD = "ollama_guard"
    HTTP_WEBHOOK = "http_webhook"
    LLM_SEMANTIC = "llm_semantic"


class GuardrailAction(str, Enum):
    """Guardrail enforcement verdicts."""

    ALLOW = "ALLOW"
    WARN = "WARN"
    BLOCK = "BLOCK"


class DecisionAction(str, Enum):
    """Deterministic OPA policy decision actions."""

    ALLOW = "ALLOW"
    REQUIRE_HUMAN_REVIEW = "REQUIRE_HUMAN_REVIEW"
    DENY = "DENY"


class LLMConfig(BaseModel):
    """Dynamic per-request LLM configuration (BYOK).

    The api_key uses Pydantic SecretStr so it is masked in repr/logs and
    never serialized into AuditResponse or audit logs (NFR-03).
    """

    model_config = ConfigDict(extra="forbid")

    provider: LLMProvider = Field(default=LLMProvider.MOCK)
    model: str | None = Field(default=None, max_length=128)
    api_key: SecretStr | None = Field(default=None)
    base_url: str | None = Field(default=None, max_length=512)
    temperature: float = Field(default=0.1, ge=0.0, le=1.0)


class AuditRequest(BaseModel):
    """Input payload for POST /api/v1/audit."""

    model_config = ConfigDict(extra="forbid")

    filename: str = Field(default="snippet.py", min_length=1, max_length=255)
    code: str = Field(..., min_length=1, max_length=100_000)
    llm_config: LLMConfig | None = Field(default=None)
    language: Language = Field(default=Language.EN)
    scan_mode: ScanMode = Field(default=ScanMode.HYBRID)


class GuardResult(BaseModel):
    """Result from PromptGuard (OWASP LLM01)."""

    blocked: bool
    matched_rules: list[str] = Field(default_factory=list)
    reason: str | None = None


class StaticFinding(BaseModel):
    """Deterministic pre-scan finding from Bandit, AST, or Semgrep."""

    tool: str
    rule_id: str
    cwe_id: str
    severity: SeverityLevel
    line_number: int = Field(ge=1)
    message: str


class VulnerabilityItem(BaseModel):
    """Structured vulnerability finding synthesized by the LLM."""

    cwe_id: str = Field(..., description="CWE identifier, e.g., CWE-89")
    owasp_category: str = Field(..., description="OWASP Top 10 category, e.g., A03:2021-Injection")
    severity: SeverityLevel
    line_number: int = Field(default=1, ge=1)
    title: str
    explanation: str
    poc_scenario: str = Field(..., description="Controlled proof-of-concept exploit scenario")


class LLMAnalysisOutput(BaseModel):
    """Strict structured JSON schema required from every LLM provider."""

    summary: str
    vulnerabilities: list[VulnerabilityItem] = Field(default_factory=list)
    patched_code: str
    patch_explanation: str


class ASTValidationResult(BaseModel):
    """Deterministic Python AST post-generation validation report."""

    ast_valid: bool
    syntax_error: str | None = None
    imported_modules: list[str] = Field(default_factory=list)
    flagged_imports: list[str] = Field(default_factory=list)
    dangerous_calls: list[str] = Field(default_factory=list)


class PolicyDecision(BaseModel):
    """Final deterministic decision returned by OPA / Rego engine."""

    action: DecisionAction
    reasons: list[str] = Field(default_factory=list)
    requires_human_signoff: bool
    engine_mode: str = Field(default="python-rego-fallback")


class AuditResponse(BaseModel):
    """Complete structured response returned by POST /api/v1/audit."""

    request_id: str
    filename: str
    provider_used: str
    model_used: str
    static_findings: list[StaticFinding] = Field(default_factory=list)
    analysis: LLMAnalysisOutput
    ast_validation: ASTValidationResult
    policy_decision: PolicyDecision
    unified_diff: str
    static_latency_ms: float = Field(ge=0.0)
    scan_mode_used: str = Field(default="hybrid")
    detected_language: str = Field(default="python")


class SummarizeRequest(BaseModel):
    """Input payload for POST /api/v1/summarize."""

    model_config = ConfigDict(extra="forbid")

    filename: str = Field(..., min_length=1, max_length=255)
    analysis: LLMAnalysisOutput
    policy_decision: PolicyDecision
    ast_validation: ASTValidationResult
    language: Language = Field(default=Language.EN)
    llm_config: LLMConfig | None = Field(default=None)


class SummarizeResponse(BaseModel):
    """Structured executive summary returned by POST /api/v1/summarize."""

    executive_summary: str
    risk_level: str
    priority_actions: list[str] = Field(default_factory=list)
    provider_used: str
    model_used: str


class HtmlReportRequest(BaseModel):
    """Input payload for POST /api/v1/report/html."""

    model_config = ConfigDict(extra="forbid")

    audit: AuditResponse
    original_code: str = Field(default="")
    executive_summary: SummarizeResponse | None = Field(default=None)
    language: Language = Field(default=Language.EN)


class GuardrailConfig(BaseModel):
    """Configuration for the external / open-source guardrail engine."""

    model_config = ConfigDict(extra="forbid")

    engine: GuardrailEngine = Field(default=GuardrailEngine.LOCAL_OSS)
    external_url: str | None = Field(default=None, max_length=512)
    guard_model: str | None = Field(default=None, max_length=128)
    external_api_key: SecretStr | None = Field(default=None)
    redact_pii: bool = Field(default=True)


class GuardrailScanResult(BaseModel):
    """Structured verdict produced by ExternalGuardrailClient."""

    action: GuardrailAction
    risk_score: float = Field(ge=0.0, le=1.0)
    engine_used: str
    categories: list[str] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)
    redacted_prompt: str
    latency_ms: float = Field(ge=0.0)


class GuardrailChatRequest(BaseModel):
    """Input payload for POST /api/v1/guardrails/chat."""

    model_config = ConfigDict(extra="forbid")

    prompt: str = Field(..., min_length=1, max_length=20_000)
    language: Language = Field(default=Language.EN)
    llm_config: LLMConfig | None = Field(default=None)
    guardrail_config: GuardrailConfig | None = Field(default=None)


class GuardrailChatResponse(BaseModel):
    """Structured response returned by POST /api/v1/guardrails/chat."""

    request_id: str
    guardrail: GuardrailScanResult
    llm_invoked: bool
    assistant_reply: str
    provider_used: str | None = None
    model_used: str | None = None


class ProjectFileInput(BaseModel):
    """Single source or config file submitted for multi-file project auditing."""

    model_config = ConfigDict(extra="forbid")

    filename: str = Field(..., min_length=1, max_length=255)
    code: str = Field(..., min_length=1, max_length=100_000)


class ProjectAuditRequest(BaseModel):
    """Input payload for POST /api/v1/audit/project (multi-file list or base64 ZIP)."""

    model_config = ConfigDict(extra="forbid")

    project_name: str = Field(default="uploaded-project", min_length=1, max_length=120)
    files: list[ProjectFileInput] = Field(default_factory=list, max_length=30)
    zip_base64: str | None = Field(default=None, max_length=8_000_000)
    llm_risky_limit: int = Field(default=5, ge=0, le=15)
    scan_mode: ScanMode = Field(default=ScanMode.HYBRID)
    language: Language = Field(default=Language.EN)
    llm_config: LLMConfig | None = Field(default=None)


class ProjectSkippedFile(BaseModel):
    """Metadata describing a file skipped during project/ZIP ingestion."""

    filename: str
    reason: str


class ProjectFileResult(BaseModel):
    """Per-file audit outcome within a multi-file / ZIP project scan."""

    filename: str
    detected_language: str
    code: str
    blocked_by_prompt_guard: bool = False
    prompt_guard_reason: str | None = None
    static_findings: list[StaticFinding] = Field(default_factory=list)
    finding_count: int = Field(default=0, ge=0)
    highest_severity: str = Field(default="NONE")
    risk_score: int = Field(default=0, ge=0)
    llm_analyzed: bool = False
    audit_result: AuditResponse | None = None
    policy_decision: PolicyDecision


class ProjectAuditResponse(BaseModel):
    """Aggregated multi-file / ZIP project security audit response."""

    request_id: str
    project_name: str
    total_files_submitted: int = Field(ge=0)
    scanned_files_count: int = Field(ge=0)
    skipped_files: list[ProjectSkippedFile] = Field(default_factory=list)
    llm_analyzed_count: int = Field(ge=0)
    prompt_blocked_count: int = Field(ge=0)
    total_findings_count: int = Field(ge=0)
    severity_breakdown: dict[str, int] = Field(default_factory=dict)
    language_breakdown: dict[str, int] = Field(default_factory=dict)
    overall_policy_decision: PolicyDecision
    provider_used: str
    model_used: str
    total_latency_ms: float = Field(ge=0.0)
    files: list[ProjectFileResult] = Field(default_factory=list)


class ProjectHtmlReportRequest(BaseModel):
    """Input payload for POST /api/v1/report/project/html."""

    model_config = ConfigDict(extra="forbid")

    project_audit: ProjectAuditResponse
    language: Language = Field(default=Language.EN)


class PatchVerifyRequest(BaseModel):
    """Input payload for POST /api/v1/verify-patch (EU AI Act Art. 14 HITL verification)."""

    model_config = ConfigDict(extra="forbid")

    filename: str = Field(..., min_length=1, max_length=255)
    original_code: str = Field(..., min_length=1, max_length=100_000)
    patched_code: str = Field(..., min_length=1, max_length=100_000)
    original_policy_action: DecisionAction = Field(
        default=DecisionAction.REQUIRE_HUMAN_REVIEW
    )
    original_finding_count: int = Field(default=0, ge=0)
    human_approved: bool = Field(default=False)
    reviewer_note: str | None = Field(default=None, max_length=500)
    language: Language = Field(default=Language.EN)


class PatchVerifyResponse(BaseModel):
    """Before/After deterministic verification outcome for a human-approved patch."""

    request_id: str
    filename: str
    detected_language: str
    approved_and_applied: bool
    human_approved: bool
    reviewer_note: str | None = None
    before_finding_count: int = Field(ge=0)
    after_finding_count: int = Field(ge=0)
    resolved_finding_count: int = Field(ge=0)
    before_policy_action: DecisionAction
    after_policy_action: DecisionAction
    remaining_findings: list[StaticFinding] = Field(default_factory=list)
    ast_validation: ASTValidationResult
    policy_decision: PolicyDecision
    unified_diff: str
    verification_passed: bool
    latency_ms: float = Field(ge=0.0)
