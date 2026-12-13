"""Multi-file and ZIP project audit orchestrator for SecAudit-AI.

Implements secure ZIP ingestion (Zip-Slip protection, archive/decompressed size
caps, noise-directory filtering, binary rejection) and an intelligent two-stage
audit pipeline:
  Stage 1: Fast deterministic PromptGuard + SAST/AST + OPA pre-screen on all files.
  Stage 2: Full 5-layer LLM analysis & patching on the top-N riskiest files.
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import io
from pathlib import PurePosixPath
import time
import uuid
import zipfile

from app.schemas.audit_dto import (
    ASTValidationResult,
    AuditRequest,
    DecisionAction,
    LLMAnalysisOutput,
    PolicyDecision,
    ProjectAuditRequest,
    ProjectAuditResponse,
    ProjectFileInput,
    ProjectFileResult,
    ProjectSkippedFile,
    SeverityLevel,
    VulnerabilityItem,
)
from app.security.multilang_scanner import (
    detect_code_language,
    is_supported_project_file,
)
from app.services.audit_service import AuditService

MAX_ZIP_COMPRESSED_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_ZIP_UNCOMPRESSED_BYTES = 15 * 1024 * 1024  # 15 MB
MAX_SINGLE_FILE_BYTES = 100 * 1024  # 100 KB
MAX_PROJECT_FILES = 30

IGNORED_DIRS: frozenset[str] = frozenset(
    {
        "node_modules",
        ".git",
        ".venv",
        "venv",
        "env",
        "dist",
        "build",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".next",
        ".nuxt",
        "coverage",
        "vendor",
        ".idea",
        ".vscode",
    }
)

_SEVERITY_WEIGHTS: dict[SeverityLevel, int] = {
    SeverityLevel.CRITICAL: 40,
    SeverityLevel.HIGH: 20,
    SeverityLevel.MEDIUM: 10,
    SeverityLevel.LOW: 4,
    SeverityLevel.INFO: 1,
}

_SEVERITY_ORDER: tuple[SeverityLevel, ...] = (
    SeverityLevel.CRITICAL,
    SeverityLevel.HIGH,
    SeverityLevel.MEDIUM,
    SeverityLevel.LOW,
    SeverityLevel.INFO,
)


def _normalize_member_path(raw_name: str) -> str | None:
    """Validate and normalize a relative archive/file path against Zip-Slip."""
    if not raw_name or "\x00" in raw_name:
        return None
    normalized = raw_name.replace("\\", "/")
    if normalized.startswith("/") or normalized.startswith("~"):
        return None
    # Reject Windows drive letters (e.g., C:/Windows/...)
    if len(normalized) >= 2 and normalized[1] == ":" and normalized[0].isalpha():
        return None

    parts = [p for p in PurePosixPath(normalized).parts if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        return None
    return "/".join(parts)


def _has_ignored_dir(rel_path: str) -> bool:
    parts = PurePosixPath(rel_path).parts[:-1]
    return any(part in IGNORED_DIRS for part in parts)


def extract_project_files(
    request: ProjectAuditRequest,
) -> tuple[list[ProjectFileInput], list[ProjectSkippedFile], int]:
    """Collect validated project files from direct files[] or base64 ZIP payload."""
    is_tr = request.language.value == "tr"
    collected: list[ProjectFileInput] = []
    skipped: list[ProjectSkippedFile] = []
    total_submitted = 0

    if request.zip_base64:
        raw_b64 = request.zip_base64.strip()
        if "," in raw_b64 and raw_b64.lower().startswith("data:"):
            raw_b64 = raw_b64.split(",", 1)[1]
        try:
            archive_bytes = base64.b64decode(raw_b64, validate=True)
        except Exception as exc:
            raise ValueError(
                "Geçersiz base64 ZIP verisi." if is_tr else "Invalid base64 ZIP payload."
            ) from exc

        if len(archive_bytes) > MAX_ZIP_COMPRESSED_BYTES:
            raise ValueError(
                f"ZIP dosyası {MAX_ZIP_COMPRESSED_BYTES // (1024 * 1024)} MB sınırını aşıyor."
                if is_tr
                else f"ZIP archive exceeds the {MAX_ZIP_COMPRESSED_BYTES // (1024 * 1024)} MB limit."
            )

        try:
            zf = zipfile.ZipFile(io.BytesIO(archive_bytes))
        except zipfile.BadZipFile as exc:
            raise ValueError(
                "Bozuk veya geçersiz ZIP arşivi." if is_tr else "Corrupted or invalid ZIP archive."
            ) from exc

        total_uncompressed = 0
        with zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                total_submitted += 1
                safe_path = _normalize_member_path(info.filename)
                if safe_path is None:
                    raise ValueError(
                        f"Zip-Slip dizin gezinme girişimi engellendi: {info.filename}"
                        if is_tr
                        else f"Zip-Slip path traversal entry blocked: {info.filename}"
                    )

                if _has_ignored_dir(safe_path):
                    skipped.append(
                        ProjectSkippedFile(
                            filename=safe_path,
                            reason="ignored_directory",
                        )
                    )
                    continue

                if not is_supported_project_file(safe_path):
                    skipped.append(
                        ProjectSkippedFile(
                            filename=safe_path,
                            reason="unsupported_extension",
                        )
                    )
                    continue

                if info.file_size > MAX_SINGLE_FILE_BYTES:
                    skipped.append(
                        ProjectSkippedFile(
                            filename=safe_path,
                            reason="file_too_large",
                        )
                    )
                    continue

                total_uncompressed += info.file_size
                if total_uncompressed > MAX_ZIP_UNCOMPRESSED_BYTES:
                    raise ValueError(
                        "Açılmış ZIP boyutu güvenlik sınırını (15 MB) aşıyor."
                        if is_tr
                        else "Decompressed ZIP size exceeds the 15 MB safety limit."
                    )

                if len(collected) >= MAX_PROJECT_FILES:
                    skipped.append(
                        ProjectSkippedFile(
                            filename=safe_path,
                            reason="max_files_limit_reached",
                        )
                    )
                    continue

                raw_content = zf.read(info)
                if b"\x00" in raw_content:
                    skipped.append(
                        ProjectSkippedFile(
                            filename=safe_path,
                            reason="binary_file",
                        )
                    )
                    continue

                text = raw_content.decode("utf-8", errors="replace")
                if not text.strip():
                    skipped.append(
                        ProjectSkippedFile(
                            filename=safe_path,
                            reason="empty_file",
                        )
                    )
                    continue

                collected.append(ProjectFileInput(filename=safe_path, code=text))

    for item in request.files:
        total_submitted += 1
        safe_path = _normalize_member_path(item.filename)
        if safe_path is None:
            raise ValueError(
                f"Güvensiz dosya yolu engellendi: {item.filename}"
                if is_tr
                else f"Unsafe relative file path blocked: {item.filename}"
            )
        if _has_ignored_dir(safe_path):
            skipped.append(ProjectSkippedFile(filename=safe_path, reason="ignored_directory"))
            continue
        if not is_supported_project_file(safe_path):
            skipped.append(ProjectSkippedFile(filename=safe_path, reason="unsupported_extension"))
            continue
        if len(collected) >= MAX_PROJECT_FILES:
            skipped.append(ProjectSkippedFile(filename=safe_path, reason="max_files_limit_reached"))
            continue
        collected.append(ProjectFileInput(filename=safe_path, code=item.code))

    if not collected and total_submitted == 0:
        raise ValueError(
            "Taranacak en az bir dosya veya ZIP arşivi sağlanmalıdır."
            if is_tr
            else "At least one source file or ZIP archive must be provided."
        )

    return collected, skipped, total_submitted


def _compute_file_risk(findings: list) -> tuple[int, str]:
    if not findings:
        return 0, "NONE"
    score = sum(_SEVERITY_WEIGHTS.get(f.severity, 1) for f in findings)
    highest = "INFO"
    for sev in _SEVERITY_ORDER:
        if any(f.severity == sev for f in findings):
            highest = sev.value
            break
    return score, highest


class ProjectAuditService:
    """Two-stage multi-file / ZIP project auditor reusing AuditService primitives."""

    def __init__(self, audit_service: AuditService) -> None:
        self.audit_service = audit_service

    async def run_project_audit(
        self, request: ProjectAuditRequest
    ) -> ProjectAuditResponse:
        lang = request.language.value
        is_tr = lang == "tr"
        request_id = str(uuid.uuid4())
        t0 = time.perf_counter()

        files, skipped, total_submitted = extract_project_files(request)

        # Resolve provider/model metadata up-front (also validates BYOK config early when LLM is requested)
        llm_client = self.audit_service._create_llm_client(request.llm_config, lang)
        provider_used = llm_client.provider_name
        model_used = llm_client.model_name

        # Stage 1: Fast deterministic PromptGuard + SAST/AST + preliminary OPA on every file
        stage1_results: list[ProjectFileResult] = []
        for item in files:
            code_lang = detect_code_language(item.filename)
            guard = self.audit_service.prompt_guard.inspect(item.code, language=lang)
            if guard.blocked:
                denied_policy = PolicyDecision(
                    action=DecisionAction.DENY,
                    reasons=[
                        guard.reason
                        or (
                            "OWASP LLM01: İstem enjeksiyonu tespit edildi."
                            if is_tr
                            else "OWASP LLM01: Prompt injection detected."
                        )
                    ],
                    requires_human_signoff=True,
                    engine_mode="prompt-guard",
                )
                stage1_results.append(
                    ProjectFileResult(
                        filename=item.filename,
                        detected_language=code_lang.value,
                        code=item.code,
                        blocked_by_prompt_guard=True,
                        prompt_guard_reason=guard.reason,
                        static_findings=[],
                        finding_count=1,
                        highest_severity=SeverityLevel.CRITICAL.value,
                        risk_score=100,
                        llm_analyzed=False,
                        audit_result=None,
                        policy_decision=denied_policy,
                    )
                )
                continue

            _, static_findings = self.audit_service.scan_static(item.code, item.filename)
            risk_score, highest_sev = _compute_file_risk(static_findings)

            synthetic_vulns = [
                VulnerabilityItem(
                    cwe_id=sf.cwe_id,
                    owasp_category="A05:2021-Security Misconfiguration",
                    severity=sf.severity,
                    line_number=sf.line_number,
                    title=f"{sf.rule_id} ({sf.cwe_id})",
                    explanation=sf.message,
                    poc_scenario="Deterministic static finding.",
                )
                for sf in static_findings
            ]
            prelim_analysis = LLMAnalysisOutput(
                summary="Stage 1 deterministic pre-scan.",
                vulnerabilities=synthetic_vulns,
                patched_code=item.code,
                patch_explanation="Pending Stage 2 LLM analysis.",
            )
            prelim_ast = ASTValidationResult(ast_valid=True)
            prelim_policy = self.audit_service.opa_client.evaluate(
                prelim_analysis, prelim_ast, language=lang
            )

            stage1_results.append(
                ProjectFileResult(
                    filename=item.filename,
                    detected_language=code_lang.value,
                    code=item.code,
                    blocked_by_prompt_guard=False,
                    static_findings=static_findings,
                    finding_count=len(static_findings),
                    highest_severity=highest_sev,
                    risk_score=risk_score,
                    llm_analyzed=False,
                    audit_result=None,
                    policy_decision=prelim_policy,
                )
            )

        # Sort files by descending risk score so Stage 2 targets the riskiest files first
        stage1_results.sort(key=lambda r: (-r.risk_score, r.filename))

        # Stage 2: Run full 5-layer LLM synthesis & patching on top-N risky files
        llm_count = 0
        for idx, file_res in enumerate(stage1_results):
            if llm_count >= request.llm_risky_limit:
                break
            if file_res.blocked_by_prompt_guard:
                continue
            if file_res.finding_count == 0 and request.scan_mode.value != "llm_only":
                continue

            single_req = AuditRequest(
                filename=file_res.filename,
                code=file_res.code,
                llm_config=request.llm_config,
                language=request.language,
                scan_mode=request.scan_mode,
            )
            audit_resp = await self.audit_service.run_audit(single_req)
            llm_count += 1

            combined_vulns = audit_resp.analysis.vulnerabilities
            effective_count = max(len(file_res.static_findings), len(combined_vulns))
            new_score, new_highest = _compute_file_risk(
                combined_vulns if combined_vulns else file_res.static_findings
            )
            stage1_results[idx] = file_res.model_copy(
                update={
                    "llm_analyzed": True,
                    "audit_result": audit_resp,
                    "policy_decision": audit_resp.policy_decision,
                    "finding_count": effective_count,
                    "highest_severity": new_highest,
                    "risk_score": max(file_res.risk_score, new_score),
                }
            )

        # Re-sort after Stage 2 updates
        stage1_results.sort(key=lambda r: (-r.risk_score, r.filename))

        # Aggregate project metrics
        severity_breakdown: dict[str, int] = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "INFO": 0,
        }
        language_breakdown: dict[str, int] = {}
        total_findings = 0
        prompt_blocked_count = 0

        for fr in stage1_results:
            language_breakdown[fr.detected_language] = (
                language_breakdown.get(fr.detected_language, 0) + 1
            )
            if fr.blocked_by_prompt_guard:
                prompt_blocked_count += 1
                severity_breakdown["CRITICAL"] += 1
                total_findings += 1
                continue
            if fr.audit_result and fr.audit_result.analysis.vulnerabilities:
                for v in fr.audit_result.analysis.vulnerabilities:
                    severity_breakdown[v.severity.value] = (
                        severity_breakdown.get(v.severity.value, 0) + 1
                    )
                    total_findings += 1
            else:
                for sf in fr.static_findings:
                    severity_breakdown[sf.severity.value] = (
                        severity_breakdown.get(sf.severity.value, 0) + 1
                    )
                    total_findings += 1

        # Project-level OPA decision: strictest across all files
        if any(fr.policy_decision.action == DecisionAction.DENY for fr in stage1_results):
            overall_action = DecisionAction.DENY
            overall_reasons = [
                (
                    "Projede en az bir dosya OPA RED (DENY) veya OWASP LLM01 engeli aldı."
                    if is_tr
                    else "One or more project files triggered an OPA DENY or OWASP LLM01 block."
                )
            ]
            overall_signoff = True
        elif any(
            fr.policy_decision.action == DecisionAction.REQUIRE_HUMAN_REVIEW
            for fr in stage1_results
        ):
            overall_action = DecisionAction.REQUIRE_HUMAN_REVIEW
            overall_reasons = [
                (
                    "EU AI Act Madde 14: Projede CRITICAL veya HIGH şiddetli bulgular mevcut; dağıtım öncesi insan onayı gereklidir."
                    if is_tr
                    else "EU AI Act Art. 14: CRITICAL or HIGH severity findings detected across project files; human sign-off required."
                )
            ]
            overall_signoff = True
        else:
            overall_action = DecisionAction.ALLOW
            overall_reasons = [
                (
                    "Taranan tüm proje dosyaları deterministik güvenlik kontrollerinden geçti."
                    if is_tr
                    else "All scanned project files passed deterministic security checks."
                )
            ]
            overall_signoff = False

        overall_policy = PolicyDecision(
            action=overall_action,
            reasons=overall_reasons,
            requires_human_signoff=overall_signoff,
            engine_mode=stage1_results[0].policy_decision.engine_mode
            if stage1_results
            else "python-rego-fallback",
        )

        total_latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        self.audit_service._write_audit_log(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "request_id": request_id,
                "event": "PROJECT_AUDIT_COMPLETED",
                "project_name": request.project_name,
                "language": lang,
                "scanned_files_count": len(stage1_results),
                "skipped_files_count": len(skipped),
                "llm_analyzed_count": llm_count,
                "prompt_blocked_count": prompt_blocked_count,
                "total_findings_count": total_findings,
                "overall_policy_action": overall_policy.action.value,
                "provider_used": provider_used,
                "model_used": model_used,
                "total_latency_ms": total_latency_ms,
            }
        )

        return ProjectAuditResponse(
            request_id=request_id,
            project_name=request.project_name,
            total_files_submitted=total_submitted,
            scanned_files_count=len(stage1_results),
            skipped_files=skipped,
            llm_analyzed_count=llm_count,
            prompt_blocked_count=prompt_blocked_count,
            total_findings_count=total_findings,
            severity_breakdown=severity_breakdown,
            language_breakdown=language_breakdown,
            overall_policy_decision=overall_policy,
            provider_used=provider_used,
            model_used=model_used,
            total_latency_ms=total_latency_ms,
            files=stage1_results,
        )
