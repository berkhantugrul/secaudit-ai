"""Core 5-Layer Pipeline Orchestrator for SecAudit-AI."""

from __future__ import annotations

import difflib
import inspect
import json
import time
import uuid
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from app.config import Settings, get_settings
from app.llm.client import BaseLLMClient, LLMClientFactory
from app.llm.prompts import PromptBuilder
from app.schemas.audit_dto import (
    ASTValidationResult,
    AuditRequest,
    AuditResponse,
    CodeLanguage,
    DecisionAction,
    GuardrailAction,
    GuardrailChatRequest,
    GuardrailChatResponse,
    GuardrailConfig,
    GuardrailEngine,
    LLMAnalysisOutput,
    LLMConfig,
    PatchVerifyRequest,
    PatchVerifyResponse,
    ScanMode,
    StaticFinding,
    SummarizeRequest,
    SummarizeResponse,
    VulnerabilityItem,
)
from app.security.ast_filter import ASTFilter
from app.security.bandit_scanner import BanditScanner
from app.security.external_guardrail import ExternalGuardrailClient
from app.security.multilang_scanner import MultiLangScanner, detect_code_language
from app.security.opa_client import OPAClient
from app.security.prompt_guard import PromptGuard, PromptInjectionError


def _deduplicate_findings(findings: list[StaticFinding]) -> list[StaticFinding]:
    seen: set[tuple[str, int, str]] = set()
    unique: list[StaticFinding] = []
    for item in findings:
        key = (item.cwe_id, item.line_number, item.rule_id)
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


def _compute_unified_diff(original: str, patched: str, filename: str) -> str:
    diff_lines = difflib.unified_diff(
        original.splitlines(),
        patched.splitlines(),
        fromfile=f"a/{filename}",
        tofile=f"b/{filename}",
        lineterm="",
    )
    return "\n".join(diff_lines)


def _accepts_kwarg(fn: Callable[..., Any], param_name: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    return param_name in sig.parameters or any(
        p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
    )


class AuditService:
    """Coordinates Input Guardrail -> SAST/AST -> Dynamic LLM -> Output AST -> OPA."""

    def __init__(
        self,
        settings: Settings | None = None,
        prompt_guard: PromptGuard | None = None,
        bandit_scanner: BanditScanner | None = None,
        ast_filter: ASTFilter | None = None,
        opa_client: OPAClient | None = None,
        llm_factory: LLMClientFactory | None = None,
        external_guardrail: ExternalGuardrailClient | None = None,
        multilang_scanner: MultiLangScanner | None = None,
        enable_audit_log: bool = True,
    ) -> None:
        self.settings = settings or get_settings()
        self.prompt_guard = prompt_guard or PromptGuard()
        self.bandit_scanner = bandit_scanner or BanditScanner()
        self.ast_filter = ast_filter or ASTFilter()
        self.multilang_scanner = multilang_scanner or MultiLangScanner()
        self.opa_client = opa_client or OPAClient(
            policy_path=self.settings.resolve_opa_policy_path(),
            opa_binary=self.settings.opa_binary,
        )
        self.llm_factory = llm_factory or LLMClientFactory()
        self.external_guardrail = external_guardrail or ExternalGuardrailClient(
            prompt_guard=self.prompt_guard
        )
        self.enable_audit_log = enable_audit_log

    def scan_static(self, code: str, filename: str) -> tuple[CodeLanguage, list[StaticFinding]]:
        """Run language-appropriate deterministic SAST pre-scan."""
        code_lang = detect_code_language(filename)
        if code_lang == CodeLanguage.PYTHON:
            bandit_findings = self.bandit_scanner.scan(code)
            ast_findings = self.ast_filter.inspect_input(code)
            return code_lang, _deduplicate_findings(bandit_findings + ast_findings)
        ml_findings = self.multilang_scanner.scan(code, filename)
        return code_lang, _deduplicate_findings(ml_findings)

    def validate_patch_output(
        self, patched_code: str, filename: str, original_code: str = ""
    ) -> ASTValidationResult:
        """Run language-appropriate deterministic post-patch syntax & sink validation."""
        code_lang = detect_code_language(filename)
        if code_lang == CodeLanguage.PYTHON:
            return self.ast_filter.validate_patch(patched_code)
        return self.multilang_scanner.validate_patch(
            patched_code, filename, original_code=original_code
        )

    def _create_llm_client(
        self, llm_config: LLMConfig | None, lang: str
    ) -> BaseLLMClient:
        if _accepts_kwarg(self.llm_factory.create, "language"):
            return self.llm_factory.create(llm_config, self.settings, language=lang)
        return self.llm_factory.create(llm_config, self.settings)

    async def run_audit(self, request: AuditRequest) -> AuditResponse:
        lang = request.language.value
        request_id = str(uuid.uuid4())
        static_t0 = time.perf_counter()

        # Layer 1: OWASP LLM01 Input Guardrail (blocks before any LLM call)
        guard_result = self.prompt_guard.inspect(request.code, language=lang)
        if guard_result.blocked:
            self._write_audit_log(
                {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "request_id": request_id,
                    "filename": request.filename,
                    "language": lang,
                    "event": "PROMPT_INJECTION_BLOCKED",
                    "matched_rules": guard_result.matched_rules,
                }
            )
            raise PromptInjectionError(guard_result)

        # Layer 2: Deterministic SAST + AST Input Pre-Scan (skipped in llm_only mode)
        scan_mode = request.scan_mode
        code_lang = detect_code_language(request.filename)
        if scan_mode == ScanMode.LLM_ONLY:
            static_findings: list[StaticFinding] = []
        else:
            code_lang, static_findings = self.scan_static(request.code, request.filename)

        system_prompt, user_prompt = PromptBuilder.build(
            code=request.code,
            static_findings=static_findings,
            filename=request.filename,
            language=lang,
            scan_mode=scan_mode.value,
            code_language=code_lang.value,
        )
        pre_scan_elapsed = time.perf_counter() - static_t0

        # Layer 3: Dynamic Runtime LLM Synthesis (BYOK / .env fallback)
        llm_client = self._create_llm_client(request.llm_config, lang)

        call_kwargs: dict[str, Any] = {
            "system_prompt": system_prompt,
            "user_prompt": user_prompt,
            "code": request.code,
            "static_findings": static_findings,
        }
        if _accepts_kwarg(llm_client.analyze_and_patch, "language"):
            call_kwargs["language"] = lang
        if _accepts_kwarg(llm_client.analyze_and_patch, "filename"):
            call_kwargs["filename"] = request.filename
        analysis = await llm_client.analyze_and_patch(**call_kwargs)

        # Layer 4 & 5: Deterministic AST/Syntax Output Filter + OPA Policy Gate
        post_t0 = time.perf_counter()
        ast_validation = self.validate_patch_output(
            analysis.patched_code, request.filename, original_code=request.code
        )
        policy_decision = self.opa_client.evaluate(
            analysis, ast_validation, language=lang
        )
        unified_diff = _compute_unified_diff(
            request.code, analysis.patched_code, request.filename
        )
        post_elapsed = time.perf_counter() - post_t0

        static_latency_ms = round((pre_scan_elapsed + post_elapsed) * 1000.0, 2)

        response = AuditResponse(
            request_id=request_id,
            filename=request.filename,
            provider_used=llm_client.provider_name,
            model_used=llm_client.model_name,
            static_findings=static_findings,
            analysis=analysis,
            ast_validation=ast_validation,
            policy_decision=policy_decision,
            unified_diff=unified_diff,
            static_latency_ms=static_latency_ms,
            scan_mode_used=scan_mode.value,
            detected_language=code_lang.value,
        )

        # Sanitized audit log (never contains api_key or raw secrets — NFR-03)
        self._write_audit_log(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "request_id": request_id,
                "filename": request.filename,
                "detected_language": code_lang.value,
                "language": lang,
                "scan_mode": scan_mode.value,
                "event": "AUDIT_COMPLETED",
                "provider_used": response.provider_used,
                "model_used": response.model_used,
                "static_findings_count": len(static_findings),
                "vulnerabilities_count": len(analysis.vulnerabilities),
                "ast_valid": ast_validation.ast_valid,
                "flagged_imports": ast_validation.flagged_imports,
                "policy_action": policy_decision.action.value,
                "engine_mode": policy_decision.engine_mode,
                "static_latency_ms": static_latency_ms,
            }
        )
        return response

    def verify_and_apply_patch(
        self, request: PatchVerifyRequest
    ) -> PatchVerifyResponse:
        """EU AI Act Art. 14 HITL verification: re-scan patched code deterministically."""
        lang = request.language.value
        is_tr = lang == "tr"
        request_id = str(uuid.uuid4())
        t0 = time.perf_counter()

        if request.original_policy_action == DecisionAction.DENY:
            raise ValueError(
                "OPA politikası tarafından RED (DENY) verilen yamalar uygulanamaz."
                if is_tr
                else "Patches with an OPA DENY decision cannot be applied or verified."
            )

        if (
            request.original_policy_action == DecisionAction.REQUIRE_HUMAN_REVIEW
            and not request.human_approved
        ):
            raise ValueError(
                "EU AI Act Madde 14 gereği bu yamayı uygulamak için insan onayı (human_approved=true) gereklidir."
                if is_tr
                else "EU AI Act Article 14 requires explicit human approval (human_approved=true) before applying this patch."
            )

        # Layer 1: Ensure patched code does not inject prompt injection tokens
        guard_result = self.prompt_guard.inspect(request.patched_code, language=lang)
        if guard_result.blocked:
            raise PromptInjectionError(guard_result)

        # Re-scan original & patched deterministically for accurate Before/After delta
        code_lang, before_static = self.scan_static(
            request.original_code, request.filename
        )
        _, after_static = self.scan_static(request.patched_code, request.filename)
        ast_validation = self.validate_patch_output(
            request.patched_code,
            request.filename,
            original_code=request.original_code,
        )

        # Build synthetic analysis from remaining deterministic findings for OPA adjudication
        remaining_vulns = [
            VulnerabilityItem(
                cwe_id=sf.cwe_id,
                owasp_category="A05:2021-Security Misconfiguration",
                severity=sf.severity,
                line_number=sf.line_number,
                title=f"{sf.rule_id} ({sf.cwe_id})",
                explanation=sf.message,
                poc_scenario="Residual deterministic finding detected during post-patch verification.",
            )
            for sf in after_static
        ]
        synthetic_analysis = LLMAnalysisOutput(
            summary="Deterministic post-patch verification re-scan.",
            vulnerabilities=remaining_vulns,
            patched_code=request.patched_code,
            patch_explanation="Human-verified patch.",
        )
        policy_decision = self.opa_client.evaluate(
            synthetic_analysis, ast_validation, language=lang
        )
        unified_diff = _compute_unified_diff(
            request.original_code, request.patched_code, request.filename
        )

        before_count = max(request.original_finding_count, len(before_static))
        after_count = len(after_static)
        resolved_count = max(0, before_count - after_count)
        verification_passed = (
            ast_validation.ast_valid
            and policy_decision.action == DecisionAction.ALLOW
            and after_count == 0
        )
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        self._write_audit_log(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "request_id": request_id,
                "event": "HUMAN_VERIFIED_PATCH",
                "filename": request.filename,
                "detected_language": code_lang.value,
                "language": lang,
                "human_approved": request.human_approved,
                "before_finding_count": before_count,
                "after_finding_count": after_count,
                "resolved_finding_count": resolved_count,
                "before_policy_action": request.original_policy_action.value,
                "after_policy_action": policy_decision.action.value,
                "ast_valid": ast_validation.ast_valid,
                "verification_passed": verification_passed,
                "latency_ms": latency_ms,
            }
        )

        return PatchVerifyResponse(
            request_id=request_id,
            filename=request.filename,
            detected_language=code_lang.value,
            approved_and_applied=True,
            human_approved=request.human_approved,
            reviewer_note=request.reviewer_note,
            before_finding_count=before_count,
            after_finding_count=after_count,
            resolved_finding_count=resolved_count,
            before_policy_action=request.original_policy_action,
            after_policy_action=policy_decision.action,
            remaining_findings=after_static,
            ast_validation=ast_validation,
            policy_decision=policy_decision,
            unified_diff=unified_diff,
            verification_passed=verification_passed,
            latency_ms=latency_ms,
        )

    async def summarize_audit(self, request: SummarizeRequest) -> SummarizeResponse:
        """Produce a localized post-audit executive summary using the selected LLM."""
        lang = request.language.value
        llm_client = self._create_llm_client(request.llm_config, lang)
        summary_resp = await llm_client.summarize_audit(request)
        self._write_audit_log(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event": "AUDIT_SUMMARIZED",
                "filename": request.filename,
                "language": lang,
                "provider_used": summary_resp.provider_used,
                "model_used": summary_resp.model_used,
                "risk_level": summary_resp.risk_level,
            }
        )
        return summary_resp

    async def run_guardrail_chat(
        self, request: GuardrailChatRequest
    ) -> GuardrailChatResponse:
        """Scan chat prompt through ExternalGuardrailClient and invoke LLM only if allowed."""
        lang = request.language.value
        is_tr = lang == "tr"
        request_id = str(uuid.uuid4())
        g_cfg = request.guardrail_config or GuardrailConfig()

        llm_client: BaseLLMClient | None = None
        if g_cfg.engine == GuardrailEngine.LLM_SEMANTIC:
            llm_client = self._create_llm_client(request.llm_config, lang)

        guardrail = await self.external_guardrail.scan(
            prompt=request.prompt,
            config=g_cfg,
            language=lang,
            llm_client=llm_client,
        )

        if guardrail.action == GuardrailAction.BLOCK:
            llm_invoked = False
            provider_used: str | None = None
            model_used: str | None = None
            reason_text = "; ".join(guardrail.reasons) if guardrail.reasons else ""
            if is_tr:
                assistant_reply = (
                    "🛡️ İstek, Guardrail güvenlik katmanı tarafından engellendi ve LLM modeline iletilmedi."
                    + (f" Gerekçe: {reason_text}" if reason_text else "")
                )
            else:
                assistant_reply = (
                    "🛡️ Request was blocked by the Guardrail security layer before reaching the LLM."
                    + (f" Reason: {reason_text}" if reason_text else "")
                )
        else:
            if llm_client is None:
                llm_client = self._create_llm_client(request.llm_config, lang)
            effective_prompt = (
                guardrail.redacted_prompt
                if (g_cfg.redact_pii and guardrail.action == GuardrailAction.WARN)
                else request.prompt
            )
            assistant_reply = await llm_client.chat_reply(
                effective_prompt, language=lang
            )
            llm_invoked = True
            provider_used = llm_client.provider_name
            model_used = llm_client.model_name

        # Sanitized audit log — never records raw prompt, secrets, or API keys
        self._write_audit_log(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "request_id": request_id,
                "event": "GUARDRAIL_CHAT",
                "language": lang,
                "engine_used": guardrail.engine_used,
                "guardrail_action": guardrail.action.value,
                "risk_score": guardrail.risk_score,
                "categories": guardrail.categories,
                "llm_invoked": llm_invoked,
                "provider_used": provider_used,
                "model_used": model_used,
                "latency_ms": guardrail.latency_ms,
            }
        )

        return GuardrailChatResponse(
            request_id=request_id,
            guardrail=guardrail,
            llm_invoked=llm_invoked,
            assistant_reply=assistant_reply,
            provider_used=provider_used,
            model_used=model_used,
        )

    def _write_audit_log(self, entry: dict) -> None:
        if not self.enable_audit_log:
            return
        try:
            log_path = self.settings.resolve_audit_log_path()
            log_path.parent.mkdir(parents=True, exist_ok=True)
            with log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            pass
