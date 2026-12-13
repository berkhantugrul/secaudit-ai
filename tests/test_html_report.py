"""Tests for standalone HTML audit report generation and POST /api/v1/report/html."""

from __future__ import annotations

import html
import re

import httpx
import pytest

from app.api.main import app
from app.schemas.audit_dto import (
    ASTValidationResult,
    AuditResponse,
    DecisionAction,
    HtmlReportRequest,
    Language,
    LLMAnalysisOutput,
    PolicyDecision,
    SeverityLevel,
    StaticFinding,
    SummarizeResponse,
    VulnerabilityItem,
)
from app.services.report_generator import render_html_report, safe_report_filename


@pytest.fixture
async def api_client() -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client


def _make_sample_audit(
    *,
    filename: str = "views_auth.py",
    scan_mode_used: str = "hybrid",
    with_vulns: bool = True,
    with_static: bool = True,
    with_diff: bool = True,
    ast_valid: bool = True,
    syntax_error: str | None = None,
    reasons: list[str] | None = None,
    action: DecisionAction = DecisionAction.REQUIRE_HUMAN_REVIEW,
) -> AuditResponse:
    vulns = (
        [
            VulnerabilityItem(
                cwe_id="CWE-89",
                owasp_category="A03:2021-Injection",
                severity=SeverityLevel.CRITICAL,
                line_number=4,
                title="Django Raw SQL Injection",
                explanation="User-controlled username is interpolated directly into raw SQL.",
                poc_scenario="username = \"' OR '1'='1' --\" bypasses authentication.",
            )
        ]
        if with_vulns
        else []
    )
    static_findings = (
        [
            StaticFinding(
                tool="bandit",
                rule_id="B608",
                cwe_id="CWE-89",
                severity=SeverityLevel.HIGH,
                line_number=4,
                message="Possible SQL injection vector through string-based query construction.",
            )
        ]
        if with_static
        else []
    )
    unified_diff = (
        "--- a/views_auth.py\n"
        "+++ b/views_auth.py\n"
        "@@ -1,4 +1,4 @@\n"
        " def find_user(username: str):\n"
        "-    return User.objects.raw(f\"SELECT * FROM auth_user WHERE username = '{username}'\")\n"
        "+    return User.objects.filter(username=username)\n"
        if with_diff
        else ""
    )
    return AuditResponse(
        request_id="req-html-test-001",
        filename=filename,
        provider_used="mock",
        model_used="mock-secaudit-v1",
        static_findings=static_findings,
        analysis=LLMAnalysisOutput(
            summary="Detected critical raw SQL injection in user lookup.",
            vulnerabilities=vulns,
            patched_code=(
                "from django.contrib.auth.models import User\n\n"
                "def find_user(username: str):\n"
                "    return User.objects.filter(username=username)\n"
            ),
            patch_explanation="Replaced string-formatted raw SQL with parameterized ORM filter.",
        ),
        ast_validation=ASTValidationResult(
            ast_valid=ast_valid,
            syntax_error=syntax_error,
            imported_modules=["django.contrib.auth.models"] if ast_valid else [],
            flagged_imports=[] if ast_valid else ["os"],
            dangerous_calls=[] if ast_valid else ["eval"],
        ),
        policy_decision=PolicyDecision(
            action=action,
            reasons=(
                reasons
                if reasons is not None
                else ["CRITICAL/HIGH findings require mandatory human sign-off (EU AI Act Art. 14)."]
            ),
            requires_human_signoff=action != DecisionAction.ALLOW,
            engine_mode="python-rego-fallback",
        ),
        unified_diff=unified_diff,
        static_latency_ms=14.2,
        scan_mode_used=scan_mode_used,
    )


def _make_summary() -> SummarizeResponse:
    return SummarizeResponse(
        executive_summary="Immediate remediation is required for CWE-89 raw SQL injection.",
        risk_level="CRITICAL",
        priority_actions=[
            "Deploy ORM parameterized query patch immediately.",
            "Add regression unit test for SQL metacharacters.",
        ],
        provider_used="mock",
        model_used="mock-secaudit-v1",
    )


@pytest.mark.asyncio
async def test_html_report_endpoint_english_and_turkish(api_client: httpx.AsyncClient) -> None:
    audit = _make_sample_audit()
    original_code = (
        "from django.contrib.auth.models import User\n\n"
        "def find_user(username: str):\n"
        "    return User.objects.raw(f\"SELECT * FROM auth_user WHERE username = '{username}'\")\n"
    )

    # English report
    resp_en = await api_client.post(
        "/api/v1/report/html",
        json={
            "audit": audit.model_dump(mode="json"),
            "original_code": original_code,
            "executive_summary": _make_summary().model_dump(mode="json"),
            "language": "en",
        },
    )
    assert resp_en.status_code == 200
    assert resp_en.headers["content-type"].lower() == "text/html; charset=utf-8"
    assert (
        resp_en.headers["content-disposition"]
        == 'attachment; filename="secaudit_report_views_auth.html"'
    )
    doc_en = resp_en.text
    assert doc_en.startswith("<!DOCTYPE html>")
    assert '<html lang="en">' in doc_en
    assert "SecAudit-AI Security Audit Report" in doc_en
    assert "views_auth.py" in doc_en
    assert "CWE-89" in doc_en
    assert "Django Raw SQL Injection" in doc_en
    assert "bypasses authentication." in doc_en
    assert "User.objects.filter(username=username)" in doc_en
    assert "diff-add" in doc_en
    assert "diff-del" in doc_en
    assert "diff-hdr" in doc_en
    assert "REQUIRE_HUMAN_REVIEW" in doc_en
    assert "HUMAN REVIEW" in doc_en
    assert 'id="executive-summary"' in doc_en
    assert "AI Executive Summary" in doc_en
    assert "Deploy ORM parameterized query patch immediately." in doc_en

    # Turkish report
    resp_tr = await api_client.post(
        "/api/v1/report/html",
        json={
            "audit": audit.model_dump(mode="json"),
            "original_code": original_code,
            "executive_summary": _make_summary().model_dump(mode="json"),
            "language": "tr",
        },
    )
    assert resp_tr.status_code == 200
    assert resp_tr.headers["content-type"].lower() == "text/html; charset=utf-8"
    assert (
        resp_tr.headers["content-disposition"]
        == 'attachment; filename="secaudit_report_views_auth.html"'
    )
    doc_tr = resp_tr.text
    assert doc_tr.startswith("<!DOCTYPE html>")
    assert '<html lang="tr">' in doc_tr
    assert "SecAudit-AI Güvenlik Denetimi Raporu" in doc_tr
    assert "Yapay Zeka Yönetici Özeti" in doc_tr
    assert "İNSAN ONAYI" in doc_tr
    assert "views_auth.py" in doc_tr
    assert "CWE-89" in doc_tr
    assert "bypasses authentication." in doc_tr
    assert "User.objects.filter(username=username)" in doc_tr
    assert "REQUIRE_HUMAN_REVIEW" in doc_tr


@pytest.mark.asyncio
async def test_html_report_executive_summary_included_vs_omitted(
    api_client: httpx.AsyncClient,
) -> None:
    audit = _make_sample_audit()

    # With executive_summary provided
    resp_with = await api_client.post(
        "/api/v1/report/html",
        json={
            "audit": audit.model_dump(mode="json"),
            "original_code": "",
            "executive_summary": _make_summary().model_dump(mode="json"),
            "language": "en",
        },
    )
    assert resp_with.status_code == 200
    assert 'id="executive-summary"' in resp_with.text
    assert "Immediate remediation is required" in resp_with.text
    assert "Priority Remediation Actions" in resp_with.text

    # With executive_summary=None
    resp_without = await api_client.post(
        "/api/v1/report/html",
        json={
            "audit": audit.model_dump(mode="json"),
            "original_code": "",
            "executive_summary": None,
            "language": "en",
        },
    )
    assert resp_without.status_code == 200
    assert 'id="executive-summary"' not in resp_without.text
    assert "AI Executive Summary" not in resp_without.text
    assert "Original Audited Code" not in resp_without.text


@pytest.mark.asyncio
async def test_html_report_xss_safety_strict_escaping(api_client: httpx.AsyncClient) -> None:
    xss_payload = '<script>alert("xss")</script>'
    escaped_payload = html.escape(xss_payload, quote=True)
    assert escaped_payload == "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;"

    # 1. End-to-end audit of Python code containing an XSS <script> payload
    malicious_code = (
        "def render_banner(user: str) -> str:\n"
        f"    return f'<div>{xss_payload}{{user}}</div>'\n"
    )
    audit_resp = await api_client.post(
        "/api/v1/audit",
        json={
            "filename": "xss_payload.py",
            "code": malicious_code,
            "language": "en",
            "llm_config": {"provider": "mock", "model": "mock-secaudit-v1"},
        },
    )
    assert audit_resp.status_code == 200
    audit_data = audit_resp.json()

    report_resp = await api_client.post(
        "/api/v1/report/html",
        json={
            "audit": audit_data,
            "original_code": malicious_code,
            "executive_summary": {
                "executive_summary": f"Summary with {xss_payload}",
                "risk_level": "HIGH",
                "priority_actions": [f"Escape {xss_payload} properly"],
                "provider_used": "mock",
                "model_used": "mock-secaudit-v1",
            },
            "language": "en",
        },
    )
    assert report_resp.status_code == 200
    html_out = report_resp.text
    assert escaped_payload in html_out
    assert re.search(r"<\s*script\b", html_out, flags=re.IGNORECASE) is None
    assert "</script>" not in html_out.lower()

    # 2. Adversarial escaping across every single untrusted model/SAST/policy field
    adversarial_audit = AuditResponse(
        request_id=f"req-{xss_payload}",
        filename=f"evil_{xss_payload}.py",
        provider_used=f"mock-{xss_payload}",
        model_used=f"model-{xss_payload}",
        static_findings=[
            StaticFinding(
                tool=f"bandit-{xss_payload}",
                rule_id=f"B999-{xss_payload}",
                cwe_id=f"CWE-79-{xss_payload}",
                severity=SeverityLevel.HIGH,
                line_number=2,
                message=f"Found {xss_payload}",
            )
        ],
        analysis=LLMAnalysisOutput(
            summary=f"Summary {xss_payload}",
            vulnerabilities=[
                VulnerabilityItem(
                    cwe_id=f"CWE-79-{xss_payload}",
                    owasp_category=f"A03-{xss_payload}",
                    severity=SeverityLevel.HIGH,
                    line_number=2,
                    title=f"XSS {xss_payload}",
                    explanation=f"Expl {xss_payload}",
                    poc_scenario=f"PoC {xss_payload}",
                )
            ],
            patched_code=f"# Patched {xss_payload}\nx = 1\n",
            patch_explanation=f"Notes {xss_payload}",
        ),
        ast_validation=ASTValidationResult(
            ast_valid=False,
            syntax_error=f"SyntaxError {xss_payload}",
            imported_modules=[f"mod_{xss_payload}"],
            flagged_imports=[f"flag_{xss_payload}"],
            dangerous_calls=[f"call_{xss_payload}"],
        ),
        policy_decision=PolicyDecision(
            action=DecisionAction.DENY,
            reasons=[f"Blocked due to {xss_payload}"],
            requires_human_signoff=True,
            engine_mode=f"opa-{xss_payload}",
        ),
        unified_diff=f"--- a/f.py\n+++ b/f.py\n- {xss_payload}\n+ safe\n",
        static_latency_ms=5.0,
        scan_mode_used="hybrid",
    )
    adv_resp = await api_client.post(
        "/api/v1/report/html",
        json={
            "audit": adversarial_audit.model_dump(mode="json"),
            "original_code": xss_payload,
            "executive_summary": {
                "executive_summary": xss_payload,
                "risk_level": "CRITICAL",
                "priority_actions": [xss_payload],
                "provider_used": xss_payload,
                "model_used": xss_payload,
            },
            "language": "en",
        },
    )
    assert adv_resp.status_code == 200
    assert adv_resp.text.count(escaped_payload) >= 15
    assert re.search(r"<\s*script\b", adv_resp.text, flags=re.IGNORECASE) is None
    assert "</script>" not in adv_resp.text.lower()


@pytest.mark.asyncio
async def test_html_report_filename_sanitization(api_client: httpx.AsyncClient) -> None:
    # Direct unit checks for edge cases
    assert safe_report_filename("../../evil.py") == "secaudit_report_evil.html"
    assert safe_report_filename(r"..\..\Windows\System32\evil.py") == "secaudit_report_evil.html"
    assert safe_report_filename("") == "secaudit_report_audit.html"
    assert safe_report_filename("...///@@@") == "secaudit_report_audit.html"
    assert safe_report_filename("my report (v2)!.py") == "secaudit_report_my_report_v2.html"
    long_name = safe_report_filename("a" * 100 + ".py")
    assert long_name == f"secaudit_report_{'a' * 64}.html"

    # End-to-end API header check with path traversal filename
    audit = _make_sample_audit(filename="../../evil.py")
    resp = await api_client.post(
        "/api/v1/report/html",
        json={
            "audit": audit.model_dump(mode="json"),
            "original_code": "x = 1\n",
            "language": "en",
        },
    )
    assert resp.status_code == 200
    disposition = resp.headers["content-disposition"]
    assert disposition == 'attachment; filename="secaudit_report_evil.html"'
    assert ".." not in disposition
    assert "/" not in disposition
    assert "\\" not in disposition


@pytest.mark.asyncio
async def test_html_report_zero_secret_leakage_nfr03(api_client: httpx.AsyncClient) -> None:
    audit_secret = "SK_LIVE_ZERO_LEAK_AUDIT_KEY_987654321"
    summary_secret = "SK_LIVE_ZERO_LEAK_SUMMARY_KEY_123456789"
    code = "def greet(name: str) -> str:\n    return f'<h1>{name}</h1>'\n"

    audit_resp = await api_client.post(
        "/api/v1/audit",
        json={
            "filename": "greet.py",
            "code": code,
            "language": "en",
            "llm_config": {
                "provider": "mock",
                "model": "mock-secaudit-v1",
                "api_key": audit_secret,
                "temperature": 0.1,
            },
        },
    )
    assert audit_resp.status_code == 200
    audit_body = audit_resp.json()

    summary_resp = await api_client.post(
        "/api/v1/summarize",
        json={
            "filename": audit_body["filename"],
            "analysis": audit_body["analysis"],
            "policy_decision": audit_body["policy_decision"],
            "ast_validation": audit_body["ast_validation"],
            "language": "en",
            "llm_config": {
                "provider": "mock",
                "model": "mock-secaudit-v1",
                "api_key": summary_secret,
            },
        },
    )
    assert summary_resp.status_code == 200
    summary_body = summary_resp.json()

    report_resp = await api_client.post(
        "/api/v1/report/html",
        json={
            "audit": audit_body,
            "original_code": code,
            "executive_summary": summary_body,
            "language": "en",
        },
    )
    assert report_resp.status_code == 200
    assert audit_secret not in report_resp.text
    assert summary_secret not in report_resp.text
    assert "NFR-03 Compliance Notice" in report_resp.text


def test_render_html_report_clean_llm_only_and_invalid_ast_branches() -> None:
    # Clean code, llm_only scan mode, empty diff, empty reasons, empty vulnerabilities
    clean_audit = _make_sample_audit(
        filename="math_utils.py",
        scan_mode_used="llm_only",
        with_vulns=False,
        with_static=False,
        with_diff=False,
        ast_valid=True,
        reasons=[],
        action=DecisionAction.ALLOW,
    )
    html_clean = render_html_report(
        HtmlReportRequest(
            audit=clean_audit,
            original_code="",
            executive_summary=None,
            language=Language.EN,
        )
    )
    assert "LLM-Only Deep Scan" in html_clean
    assert "No vulnerabilities detected." in html_clean
    assert "# No differences" in html_clean
    assert "Skipped — LLM-Only Deep Scan mode was used" in html_clean
    assert "ALLOW" in html_clean

    # Hybrid mode with empty static findings + invalid AST + syntax error
    invalid_ast_audit = _make_sample_audit(
        filename="broken.py",
        scan_mode_used="hybrid",
        with_vulns=False,
        with_static=False,
        with_diff=False,
        ast_valid=False,
        syntax_error="invalid syntax (<string>, line 1)",
        action=DecisionAction.DENY,
    )
    html_invalid = render_html_report(
        HtmlReportRequest(
            audit=invalid_ast_audit,
            original_code="def broken(:\n",
            executive_summary=SummarizeResponse(
                executive_summary="Syntax error blocked automated patch.",
                risk_level="MEDIUM",
                priority_actions=[],
                provider_used="mock",
                model_used="mock-secaudit-v1",
            ),
            language=Language.TR,
        )
    )
    assert "Geçersiz" in html_invalid
    assert "Sözdizimi Hatası" in html_invalid
    assert "Ön tarama statik bulgusu kaydedilmedi." in html_invalid
    assert "RED" in html_invalid
    assert "Öncelikli İyileştirme Adımları" not in html_invalid


@pytest.mark.asyncio
async def test_html_report_rejects_extra_fields(api_client: httpx.AsyncClient) -> None:
    audit = _make_sample_audit()
    resp = await api_client.post(
        "/api/v1/report/html",
        json={
            "audit": audit.model_dump(mode="json"),
            "language": "en",
            "unexpected_field": "forbid-me",
        },
    )
    assert resp.status_code == 422
