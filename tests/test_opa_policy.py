"""Unit and negative tests for OPAClient and policies/security.rego rules."""

from __future__ import annotations

from pathlib import Path

from app.schemas.audit_dto import (
    ASTValidationResult,
    DecisionAction,
    LLMAnalysisOutput,
    SeverityLevel,
    VulnerabilityItem,
)
from app.security.opa_client import OPAClient


POLICY_PATH = Path(__file__).resolve().parent.parent / "policies" / "security.rego"


def _make_analysis(severities: list[SeverityLevel]) -> LLMAnalysisOutput:
    vulns = [
        VulnerabilityItem(
            cwe_id="CWE-89",
            owasp_category="A03:2021-Injection",
            severity=sev,
            line_number=1,
            title=f"Sample {sev.value} Issue",
            explanation="Explanation",
            poc_scenario="Controlled PoC scenario for testing.",
        )
        for sev in severities
    ]
    return LLMAnalysisOutput(
        summary="Summary",
        vulnerabilities=vulns,
        patched_code="def safe():\n    return True\n",
        patch_explanation="Fixed",
    )


def test_rego_policy_file_exists() -> None:
    assert POLICY_PATH.exists()
    content = POLICY_PATH.read_text(encoding="utf-8")
    assert "package secaudit.policy" in content
    assert "REQUIRE_HUMAN_REVIEW" in content


def test_opa_deny_on_invalid_ast_syntax() -> None:
    client = OPAClient(policy_path=POLICY_PATH, opa_binary="nonexistent_opa_bin")
    decision = client.evaluate(
        _make_analysis([]),
        ASTValidationResult(ast_valid=False, syntax_error="Line 1: invalid syntax"),
    )
    assert decision.action == DecisionAction.DENY
    assert decision.requires_human_signoff is True
    assert any("syntax" in r.lower() for r in decision.reasons)


def test_opa_deny_on_hallucinated_import_owasp_llm09() -> None:
    client = OPAClient(policy_path=POLICY_PATH, opa_binary="nonexistent_opa_bin")
    decision = client.evaluate(
        _make_analysis([SeverityLevel.LOW]),
        ASTValidationResult(
            ast_valid=True,
            imported_modules=["crypto_secure_v2"],
            flagged_imports=["crypto_secure_v2"],
        ),
    )
    assert decision.action == DecisionAction.DENY
    assert decision.requires_human_signoff is True
    assert any("LLM09" in r for r in decision.reasons)


def test_opa_deny_on_lingering_dangerous_calls() -> None:
    client = OPAClient(policy_path=POLICY_PATH, opa_binary="nonexistent_opa_bin")
    decision = client.evaluate(
        _make_analysis([]),
        ASTValidationResult(ast_valid=True, dangerous_calls=["eval"]),
    )
    assert decision.action == DecisionAction.DENY
    assert decision.requires_human_signoff is True


def test_opa_require_human_review_on_critical_and_high() -> None:
    client = OPAClient(policy_path=POLICY_PATH, opa_binary="nonexistent_opa_bin")
    for sev in (SeverityLevel.CRITICAL, SeverityLevel.HIGH):
        decision = client.evaluate(
            _make_analysis([sev]),
            ASTValidationResult(ast_valid=True),
        )
        assert decision.action == DecisionAction.REQUIRE_HUMAN_REVIEW
        assert decision.requires_human_signoff is True
        assert any("EU AI Act" in r for r in decision.reasons)


def test_opa_allow_on_clean_or_low_severity() -> None:
    client = OPAClient(policy_path=POLICY_PATH, opa_binary="nonexistent_opa_bin")
    for sevs in ([], [SeverityLevel.LOW], [SeverityLevel.MEDIUM]):
        decision = client.evaluate(
            _make_analysis(sevs),
            ASTValidationResult(ast_valid=True),
        )
        assert decision.action == DecisionAction.ALLOW
        assert decision.requires_human_signoff is False


def test_opa_cli_execution_and_fallback(monkeypatch) -> None:
    import json
    import subprocess

    cli_stdout = json.dumps(
        {
            "result": [
                {
                    "expressions": [
                        {
                            "value": {
                                "action": "REQUIRE_HUMAN_REVIEW",
                                "reasons": ["REVIEW: CRITICAL finding"],
                                "requires_human_signoff": True,
                            }
                        }
                    ]
                }
            ]
        }
    )
    monkeypatch.setattr("app.security.opa_client.shutil.which", lambda b: "/usr/bin/opa")
    monkeypatch.setattr(
        "app.security.opa_client.subprocess.run",
        lambda *a, **kw: subprocess.CompletedProcess(
            args=a[0], returncode=0, stdout=cli_stdout, stderr=""
        ),
    )

    client = OPAClient(policy_path=POLICY_PATH, opa_binary="opa")
    decision = client.evaluate(
        _make_analysis([SeverityLevel.CRITICAL]),
        ASTValidationResult(ast_valid=True),
    )
    assert decision.engine_mode == "opa-cli"
    assert decision.action == DecisionAction.REQUIRE_HUMAN_REVIEW
    assert decision.requires_human_signoff is True

    # Non-zero exit falls back cleanly to python-rego-fallback
    monkeypatch.setattr(
        "app.security.opa_client.subprocess.run",
        lambda *a, **kw: subprocess.CompletedProcess(
            args=a[0], returncode=1, stdout="", stderr="eval error"
        ),
    )
    fallback = client.evaluate(
        _make_analysis([SeverityLevel.HIGH]),
        ASTValidationResult(ast_valid=True),
    )
    assert fallback.engine_mode == "python-rego-fallback"
    assert fallback.action == DecisionAction.REQUIRE_HUMAN_REVIEW

    # Subprocess exception also falls back cleanly
    def _boom(*a, **kw):
        raise OSError("opa binary failed")

    monkeypatch.setattr("app.security.opa_client.subprocess.run", _boom)
    fallback2 = client.evaluate(
        _make_analysis([]),
        ASTValidationResult(ast_valid=True),
    )
    assert fallback2.engine_mode == "python-rego-fallback"
    assert fallback2.action == DecisionAction.ALLOW
