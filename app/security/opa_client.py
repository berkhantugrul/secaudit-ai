"""Open Policy Agent (OPA / Rego) Policy Decision Client with Windows fallback."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from app.schemas.audit_dto import (
    ASTValidationResult,
    DecisionAction,
    LLMAnalysisOutput,
    PolicyDecision,
    SeverityLevel,
)


class OPAClient:
    """Evaluates SecAudit-AI security policies defined in `policies/security.rego`.

    Dual-mode execution:
    1. If the `opa` CLI binary is installed on the host, executes `opa eval`
       directly against `policies/security.rego` (`engine_mode="opa-cli"`).
    2. Otherwise evaluates the exact 1-to-1 Rego rule mirror in Python
       (`engine_mode="python-rego-fallback"`), guaranteeing zero breakage on
       Windows machines without an installed `opa.exe`.
    """

    def __init__(self, policy_path: Path, opa_binary: str = "opa") -> None:
        self.policy_path = policy_path
        self.opa_binary = opa_binary

    def _build_opa_input(
        self, analysis: LLMAnalysisOutput, ast_result: ASTValidationResult
    ) -> dict[str, Any]:
        return {
            "ast_validation": ast_result.model_dump(mode="json"),
            "vulnerabilities": [v.model_dump(mode="json") for v in analysis.vulnerabilities],
        }

    def evaluate(
        self,
        analysis: LLMAnalysisOutput,
        ast_result: ASTValidationResult,
        language: str = "en",
    ) -> PolicyDecision:
        payload = self._build_opa_input(analysis, ast_result)

        opa_exe = shutil.which(self.opa_binary)
        if opa_exe and self.policy_path.exists():
            cli_decision = self._evaluate_via_cli(opa_exe, payload)
            if cli_decision is not None:
                return self._localize_decision(
                    cli_decision, analysis, ast_result, language
                )

        decision = self._evaluate_python_mirror(analysis, ast_result)
        return self._localize_decision(decision, analysis, ast_result, language)

    def _evaluate_via_cli(
        self, opa_exe: str, payload: dict[str, Any]
    ) -> PolicyDecision | None:
        try:
            proc = subprocess.run(
                [
                    opa_exe,
                    "eval",
                    "--data",
                    str(self.policy_path),
                    "--stdin-input",
                    "--format",
                    "json",
                    "data.secaudit.policy.decision",
                ],
                input=json.dumps(payload),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                check=False,
            )
            if proc.returncode != 0:
                return None

            parsed = json.loads(proc.stdout)
            value = parsed["result"][0]["expressions"][0]["value"]
            return PolicyDecision(
                action=DecisionAction(value["action"]),
                reasons=list(value.get("reasons", [])),
                requires_human_signoff=bool(value.get("requires_human_signoff", True)),
                engine_mode="opa-cli",
            )
        except Exception:
            return None

    def _evaluate_python_mirror(
        self, analysis: LLMAnalysisOutput, ast_result: ASTValidationResult
    ) -> PolicyDecision:
        deny_reasons: list[str] = []

        if not ast_result.ast_valid:
            deny_reasons.append(
                f"DENY: Synthesized patch failed Python AST syntax validation ({ast_result.syntax_error})."
            )

        if len(ast_result.flagged_imports) > 0:
            deny_reasons.append(
                f"DENY: Disallowed or hallucinated package import detected (OWASP LLM09): {ast_result.flagged_imports}."
            )

        if len(ast_result.dangerous_calls) > 0:
            deny_reasons.append(
                f"DENY: Unsafe sink remains in patched code: {ast_result.dangerous_calls}."
            )

        if deny_reasons:
            return PolicyDecision(
                action=DecisionAction.DENY,
                reasons=sorted(deny_reasons),
                requires_human_signoff=True,
                engine_mode="python-rego-fallback",
            )

        review_reasons: list[str] = []
        for vuln in analysis.vulnerabilities:
            if vuln.severity in {SeverityLevel.CRITICAL, SeverityLevel.HIGH}:
                review_reasons.append(
                    f"REVIEW: {vuln.severity.value} severity vulnerability "
                    f"({vuln.cwe_id} - {vuln.title}) requires human approval (EU AI Act Art. 14)."
                )

        if review_reasons:
            return PolicyDecision(
                action=DecisionAction.REQUIRE_HUMAN_REVIEW,
                reasons=sorted(set(review_reasons)),
                requires_human_signoff=True,
                engine_mode="python-rego-fallback",
            )

        return PolicyDecision(
            action=DecisionAction.ALLOW,
            reasons=[
                "ALLOW: Patch passed AST syntax, allowlist import, dangerous-call, and severity policy gates."
            ],
            requires_human_signoff=False,
            engine_mode="python-rego-fallback",
        )

    @staticmethod
    def _localize_decision(
        decision: PolicyDecision,
        analysis: LLMAnalysisOutput,
        ast_result: ASTValidationResult,
        language: str = "en",
    ) -> PolicyDecision:
        lang = (language.value if hasattr(language, "value") else str(language)).lower()
        if lang != "tr":
            return decision

        if decision.action == DecisionAction.DENY:
            tr_reasons: list[str] = []
            if ast_result.ast_valid is False:
                tr_reasons.append(
                    f"RED: Üretilen yama Python AST sözdizimi doğrulamasından geçemedi ({ast_result.syntax_error})."
                )
            if ast_result.flagged_imports:
                tr_reasons.append(
                    f"RED: İzin verilmeyen veya halüsinasyon kaynaklı paket içe aktarımı tespit edildi (OWASP LLM09): {ast_result.flagged_imports}."
                )
            if ast_result.dangerous_calls:
                tr_reasons.append(
                    f"RED: Yamalanmış kodda tehlikeli çağrı kaldı: {ast_result.dangerous_calls}."
                )
            return decision.model_copy(
                update={"reasons": sorted(tr_reasons) if tr_reasons else decision.reasons}
            )

        if decision.action == DecisionAction.REQUIRE_HUMAN_REVIEW:
            sev_labels = {
                SeverityLevel.CRITICAL: "KRİTİK",
                SeverityLevel.HIGH: "YÜKSEK",
            }
            tr_review: list[str] = []
            for vuln in analysis.vulnerabilities:
                if vuln.severity in sev_labels:
                    tr_review.append(
                        f"İNCELEME: {sev_labels[vuln.severity]} ({vuln.severity.value}) şiddetindeki zafiyet "
                        f"({vuln.cwe_id} - {vuln.title}) insan onayı gerektiriyor (AB Yapay Zekâ Yasası Madde 14 / EU AI Act Art. 14)."
                    )
            return decision.model_copy(
                update={
                    "reasons": sorted(set(tr_review)) if tr_review else decision.reasons
                }
            )

        return decision.model_copy(
            update={
                "reasons": [
                    "İZİN: Yama; AST sözdizimi, izinli paket listesi, tehlikeli çağrı ve şiddet politika kapılarından başarıyla geçti."
                ]
            }
        )
