"""Standalone, XSS-safe, print-friendly HTML5 audit report generator."""

from __future__ import annotations

from datetime import datetime, timezone
import html
from pathlib import Path
import re

from app.schemas.audit_dto import (
    DecisionAction,
    HtmlReportRequest,
    Language,
    ProjectHtmlReportRequest,
    SeverityLevel,
)

_FILENAME_SAFE_RE = re.compile(r"[^A-Za-z0-9_-]+")

_LABELS: dict[Language, dict[str, str]] = {
    Language.EN: {
        "doc_title": "SecAudit-AI Security Audit Report",
        "subtitle": "Static Code Security Analytics, PoC Synthesis & Deterministic Patching",
        "meta_file": "File",
        "meta_generated": "Generated (UTC)",
        "meta_request_id": "Request ID",
        "meta_provider": "Provider / Model",
        "meta_scan_mode": "Scan Mode",
        "scan_hybrid": "Hybrid (SAST + AST + LLM)",
        "scan_llm_only": "LLM-Only Deep Scan",
        "kpi_policy": "OPA Policy Decision",
        "kpi_vulns": "Vulnerabilities",
        "kpi_ast": "AST Validation",
        "kpi_latency": "Static + OPA Latency",
        "ast_valid": "Valid",
        "ast_invalid": "Invalid",
        "sec_exec_summary": "AI Executive Summary",
        "risk_level": "Risk Level",
        "priority_actions": "Priority Remediation Actions",
        "sec_opa": "OPA / Rego Policy Gate (EU AI Act Art. 14)",
        "opa_decision": "Decision",
        "opa_engine": "Engine Mode",
        "opa_signoff": "Human Sign-off Required",
        "opa_reasons": "Policy Reasons",
        "yes": "Yes",
        "no": "No",
        "sec_vulns": "Detailed Vulnerabilities & Controlled PoC",
        "analysis_summary": "Analysis Summary",
        "no_vulns": "No vulnerabilities detected.",
        "line": "Line",
        "explanation": "Explanation",
        "poc_scenario": "Controlled PoC Scenario",
        "sec_patch": "Remediation Patch & Unified Diff",
        "patch_explanation": "Patch Notes",
        "unified_diff": "Unified Diff",
        "no_diff": "# No differences",
        "patched_code": "Patched Python Code",
        "original_code": "Original Audited Code",
        "sec_guardrails": "Deterministic Guardrails Evidence",
        "sast_heading": "Pre-Scan SAST / AST Findings",
        "sast_empty": "No pre-scan static findings recorded.",
        "sast_skipped": "Skipped — LLM-Only Deep Scan mode was used (Layers 1, 4, and 5 remained active).",
        "col_tool": "Tool",
        "col_rule": "Rule",
        "col_cwe": "CWE",
        "col_severity": "Severity",
        "col_line": "Line",
        "col_message": "Message",
        "ast_heading": "Post-Generation AST Output Filter (OWASP LLM09)",
        "ast_status": "Syntax Status",
        "ast_error": "Syntax Error",
        "ast_imports": "Imported Modules",
        "ast_flagged": "Flagged Imports",
        "ast_dangerous": "Dangerous Calls",
        "none": "None",
        "footer_nfr03": (
            "NFR-03 Compliance Notice: Zero API keys, bearer tokens, or raw secrets are "
            "stored, logged, or included in this standalone SecAudit-AI report."
        ),
    },
    Language.TR: {
        "doc_title": "SecAudit-AI Güvenlik Denetimi Raporu",
        "subtitle": "Statik Kod Güvenliği Analizi, PoC Sentezi ve Deterministik Yama",
        "meta_file": "Dosya",
        "meta_generated": "Oluşturulma (UTC)",
        "meta_request_id": "İstek Kimliği",
        "meta_provider": "Sağlayıcı / Model",
        "meta_scan_mode": "Tarama Modu",
        "scan_hybrid": "Hibrit (SAST + AST + LLM)",
        "scan_llm_only": "Yalnızca LLM Derin Tarama",
        "kpi_policy": "OPA Politika Kararı",
        "kpi_vulns": "Zafiyet Sayısı",
        "kpi_ast": "AST Doğrulaması",
        "kpi_latency": "Statik + OPA Gecikmesi",
        "ast_valid": "Geçerli",
        "ast_invalid": "Geçersiz",
        "sec_exec_summary": "Yapay Zeka Yönetici Özeti",
        "risk_level": "Risk Seviyesi",
        "priority_actions": "Öncelikli İyileştirme Adımları",
        "sec_opa": "OPA / Rego Politika Kapısı (AB YZ Yasası Md. 14)",
        "opa_decision": "Karar",
        "opa_engine": "Motor Modu",
        "opa_signoff": "İnsan Onayı Gerekli",
        "opa_reasons": "Politika Gerekçeleri",
        "yes": "Evet",
        "no": "Hayır",
        "sec_vulns": "Detaylı Zafiyetler ve Kontrollü PoC",
        "analysis_summary": "Analiz Özeti",
        "no_vulns": "Güvenlik zafiyeti tespit edilmedi.",
        "line": "Satır",
        "explanation": "Açıklama",
        "poc_scenario": "Kontrollü PoC Senaryosu",
        "sec_patch": "İyileştirme Yaması ve Birleşik Fark",
        "patch_explanation": "Yama Notları",
        "unified_diff": "Birleşik Fark (Unified Diff)",
        "no_diff": "# Fark yok",
        "patched_code": "Yamalanmış Python Kodu",
        "original_code": "Denetlenen Orijinal Kod",
        "sec_guardrails": "Deterministik Koruma Kanıtları",
        "sast_heading": "Ön Tarama SAST / AST Bulguları",
        "sast_empty": "Ön tarama statik bulgusu kaydedilmedi.",
        "sast_skipped": "Atlandı — Yalnızca LLM Derin Tarama modu kullanıldı (Katman 1, 4 ve 5 aktif kaldı).",
        "col_tool": "Araç",
        "col_rule": "Kural",
        "col_cwe": "CWE",
        "col_severity": "Önem",
        "col_line": "Satır",
        "col_message": "Mesaj",
        "ast_heading": "Üretim Sonrası AST Çıktı Filtresi (OWASP LLM09)",
        "ast_status": "Sözdizimi Durumu",
        "ast_error": "Sözdizimi Hatası",
        "ast_imports": "İçe Aktarılan Modüller",
        "ast_flagged": "İşaretlenen İçe Aktarmalar",
        "ast_dangerous": "Tehlikeli Çağrılar",
        "none": "Yok",
        "footer_nfr03": (
            "NFR-03 Uyumluluk Bildirimi: Bu bağımsız SecAudit-AI raporunda hiçbir API "
            "anahtarı, belirteç veya ham gizli bilgi saklanmaz, günlüğe yazılmaz veya yer almaz."
        ),
    },
}

_POLICY_LABELS: dict[Language, dict[DecisionAction, str]] = {
    Language.EN: {
        DecisionAction.ALLOW: "ALLOW",
        DecisionAction.REQUIRE_HUMAN_REVIEW: "HUMAN REVIEW",
        DecisionAction.DENY: "DENY",
    },
    Language.TR: {
        DecisionAction.ALLOW: "İZİN",
        DecisionAction.REQUIRE_HUMAN_REVIEW: "İNSAN ONAYI",
        DecisionAction.DENY: "RED",
    },
}

_POLICY_TONE: dict[DecisionAction, str] = {
    DecisionAction.ALLOW: "pill-success",
    DecisionAction.REQUIRE_HUMAN_REVIEW: "pill-warning",
    DecisionAction.DENY: "pill-danger",
}

_SEVERITY_TONE: dict[SeverityLevel, str] = {
    SeverityLevel.CRITICAL: "pill-danger",
    SeverityLevel.HIGH: "pill-danger",
    SeverityLevel.MEDIUM: "pill-warning",
    SeverityLevel.LOW: "pill-info",
    SeverityLevel.INFO: "pill-neutral",
}

_RISK_TONE: dict[str, str] = {
    "CRITICAL": "pill-danger",
    "HIGH": "pill-danger",
    "MEDIUM": "pill-warning",
    "LOW": "pill-success",
    "INFO": "pill-info",
}

_STYLESHEET = """
:root {
  --bg: #f8fafc;
  --surface: #ffffff;
  --surface-subtle: #f1f5f9;
  --border: #e2e8f0;
  --text: #0f172a;
  --text-muted: #475569;
  --accent: #1d4ed8;
  --radius: 10px;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 28px 20px 40px;
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  font-size: 14px;
  line-height: 1.55;
  -webkit-font-smoothing: antialiased;
}
.container {
  max-width: 980px;
  margin: 0 auto;
  display: flex;
  flex-direction: column;
  gap: 18px;
}
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 20px 22px;
}
.header-top {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  flex-wrap: wrap;
  gap: 12px;
  border-bottom: 1px solid var(--border);
  padding-bottom: 14px;
  margin-bottom: 14px;
}
h1 {
  margin: 0;
  font-size: 21px;
  font-weight: 700;
  letter-spacing: -0.02em;
}
.subtitle {
  margin: 4px 0 0;
  color: var(--text-muted);
  font-size: 13px;
}
h2 {
  margin: 0 0 12px;
  font-size: 15px;
  font-weight: 600;
  color: var(--text);
  letter-spacing: -0.01em;
}
h3 {
  margin: 14px 0 8px;
  font-size: 13.5px;
  font-weight: 600;
  color: var(--text);
}
.meta-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
  gap: 10px 16px;
}
.meta-item .label {
  display: block;
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--text-muted);
  margin-bottom: 2px;
}
.meta-item .value {
  font-size: 13px;
  font-weight: 500;
  word-break: break-word;
}
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 12px;
}
.kpi-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 14px 16px;
}
.kpi-label {
  font-size: 11.5px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--text-muted);
  margin-bottom: 8px;
}
.kpi-value {
  font-size: 18px;
  font-weight: 700;
}
.pill {
  display: inline-block;
  padding: 2px 9px;
  border-radius: 999px;
  font-size: 11.5px;
  font-weight: 600;
  letter-spacing: 0.02em;
  border: 1px solid transparent;
  vertical-align: middle;
}
.pill-success { background: #ecfdf5; color: #047857; border-color: #a7f3d0; }
.pill-warning { background: #fffbeb; color: #b45309; border-color: #fde68a; }
.pill-danger  { background: #fef2f2; color: #b91c1c; border-color: #fecaca; }
.pill-info    { background: #eff6ff; color: #1d4ed8; border-color: #bfdbfe; }
.pill-neutral { background: #f1f5f9; color: #334155; border-color: #cbd5e1; }
.summary-box {
  background: #f8fafc;
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 12px 14px;
  margin-bottom: 12px;
}
.list {
  margin: 6px 0 0;
  padding-left: 20px;
}
.list li { margin-bottom: 5px; }
.vuln-card {
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 14px 16px;
  margin-top: 12px;
  background: #fcfdff;
  break-inside: avoid;
}
.vuln-header {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-bottom: 8px;
}
.vuln-title {
  font-weight: 600;
  font-size: 14.5px;
  margin-right: auto;
}
.field-label {
  font-size: 11.5px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--text-muted);
  margin: 10px 0 4px;
}
.poc-block {
  background: #f8fafc;
  border-left: 3px solid #94a3b8;
  border-radius: 4px;
  padding: 8px 12px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12.5px;
  white-space: pre-wrap;
  word-break: break-word;
  margin: 0;
}
pre.code-block {
  margin: 6px 0 0;
  padding: 12px 14px;
  background: #0f172a;
  color: #e2e8f0;
  border-radius: 8px;
  overflow-x: auto;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12.5px;
  line-height: 1.5;
  white-space: pre;
}
.diff-block {
  margin: 6px 0 0;
  border: 1px solid var(--border);
  border-radius: 8px;
  overflow-x: auto;
  background: #ffffff;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12.5px;
  line-height: 1.45;
}
.diff-line {
  display: block;
  padding: 1px 12px;
  white-space: pre;
}
.diff-add { background: #ecfdf5; color: #065f46; }
.diff-del { background: #fef2f2; color: #991b1b; }
.diff-hdr { background: #eff6ff; color: #1e40af; font-weight: 600; }
table {
  width: 100%;
  border-collapse: collapse;
  margin-top: 8px;
  font-size: 13px;
}
th, td {
  text-align: left;
  padding: 8px 10px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}
th {
  background: var(--surface-subtle);
  font-size: 11.5px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--text-muted);
}
.kv-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 10px 16px;
  margin-top: 8px;
}
.mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12.5px;
}
.muted { color: var(--text-muted); }
footer {
  text-align: center;
  font-size: 12px;
  color: var(--text-muted);
  padding: 8px 12px;
  border-top: 1px solid var(--border);
}
@media (max-width: 720px) {
  .kpi-grid { grid-template-columns: repeat(2, 1fr); }
}
@media print {
  body { background: #ffffff; padding: 0; font-size: 12px; }
  .card, .kpi-card { break-inside: avoid; box-shadow: none; }
  pre.code-block {
    background: #f8fafc;
    color: #0f172a;
    border: 1px solid #cbd5e1;
    white-space: pre-wrap;
    word-break: break-word;
  }
  .diff-line { white-space: pre-wrap; word-break: break-word; }
}
""".strip()


def _esc(value: object) -> str:
    """Strictly HTML-escape any untrusted or model-generated text."""
    return html.escape(str(value), quote=True)


def safe_report_filename(filename: str) -> str:
    """Sanitize a filename into a safe ASCII report attachment filename."""
    normalized = (filename or "").replace("\\", "/")
    leaf = normalized.rsplit("/", 1)[-1]
    stem = Path(leaf).stem if leaf else ""
    cleaned = _FILENAME_SAFE_RE.sub("_", stem).strip("_-")
    if not cleaned:
        cleaned = "audit"
    return f"secaudit_report_{cleaned[:64]}.html"


def _render_diff_lines(unified_diff: str, empty_label: str) -> str:
    raw = unified_diff.strip("\n")
    if not raw.strip():
        return f'<span class="diff-line muted">{_esc(empty_label)}</span>'
    parts: list[str] = []
    for line in raw.splitlines():
        if line.startswith(("+++", "---", "@@")):
            cls = "diff-line diff-hdr"
        elif line.startswith("+"):
            cls = "diff-line diff-add"
        elif line.startswith("-"):
            cls = "diff-line diff-del"
        else:
            cls = "diff-line"
        parts.append(f'<span class="{cls}">{_esc(line)}</span>')
    return "\n".join(parts)


def _render_chip_list(items: list[str], empty_label: str, tone: str = "pill-neutral") -> str:
    if not items:
        return f'<span class="muted">{_esc(empty_label)}</span>'
    return " ".join(f'<span class="pill {tone} mono">{_esc(item)}</span>' for item in items)


def render_html_report(request: HtmlReportRequest) -> str:
    """Render a standalone, print-friendly, XSS-safe HTML5 audit report."""
    lang = request.language
    labels = _LABELS.get(lang, _LABELS[Language.EN])
    policy_labels = _POLICY_LABELS.get(lang, _POLICY_LABELS[Language.EN])
    audit = request.audit
    analysis = audit.analysis
    policy = audit.policy_decision
    ast_val = audit.ast_validation

    timestamp_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    scan_mode_label = (
        labels["scan_llm_only"] if audit.scan_mode_used == "llm_only" else labels["scan_hybrid"]
    )
    policy_tone = _POLICY_TONE.get(policy.action, "pill-neutral")
    policy_text = policy_labels.get(policy.action, policy.action.value)
    ast_tone = "pill-success" if ast_val.ast_valid else "pill-danger"
    ast_text = labels["ast_valid"] if ast_val.ast_valid else labels["ast_invalid"]
    signoff_text = labels["yes"] if policy.requires_human_signoff else labels["no"]

    # Section 3: Optional AI Executive Summary
    exec_summary_html = ""
    if request.executive_summary is not None:
        es = request.executive_summary
        risk_tone = _RISK_TONE.get(es.risk_level.upper(), "pill-info")
        actions_html = ""
        if es.priority_actions:
            items = "".join(f"<li>{_esc(action)}</li>" for action in es.priority_actions)
            actions_html = (
                f'<div class="field-label">{_esc(labels["priority_actions"])}</div>'
                f'<ul class="list">{items}</ul>'
            )
        exec_summary_html = f"""
    <section class="card" id="executive-summary">
      <div class="vuln-header">
        <h2 style="margin:0; margin-right:auto;">{_esc(labels["sec_exec_summary"])}</h2>
        <span class="pill {risk_tone}">{_esc(labels["risk_level"])}: {_esc(es.risk_level)}</span>
        <span class="pill pill-neutral mono">{_esc(es.provider_used)} / {_esc(es.model_used)}</span>
      </div>
      <p style="margin:8px 0 0;">{_esc(es.executive_summary)}</p>
      {actions_html}
    </section>"""

    # Section 4: OPA / Rego Policy Gate Details
    reasons_items = "".join(f"<li>{_esc(reason)}</li>" for reason in policy.reasons)
    reasons_block = (
        f'<ul class="list">{reasons_items}</ul>'
        if reasons_items
        else f'<p class="muted" style="margin:4px 0 0;">{_esc(labels["none"])}</p>'
    )

    # Section 5: Vulnerabilities & Controlled PoC
    if analysis.vulnerabilities:
        vuln_cards: list[str] = []
        for vuln in analysis.vulnerabilities:
            sev_tone = _SEVERITY_TONE.get(vuln.severity, "pill-neutral")
            vuln_cards.append(
                f"""
      <article class="vuln-card">
        <div class="vuln-header">
          <span class="vuln-title">{_esc(vuln.title)}</span>
          <span class="pill {sev_tone}">{_esc(vuln.severity.value)}</span>
          <span class="pill pill-info mono">{_esc(vuln.cwe_id)}</span>
          <span class="pill pill-neutral">{_esc(vuln.owasp_category)}</span>
          <span class="pill pill-neutral mono">{_esc(labels["line"])} {_esc(vuln.line_number)}</span>
        </div>
        <div class="field-label">{_esc(labels["explanation"])}</div>
        <p style="margin:0;">{_esc(vuln.explanation)}</p>
        <div class="field-label">{_esc(labels["poc_scenario"])}</div>
        <pre class="poc-block">{_esc(vuln.poc_scenario)}</pre>
      </article>"""
            )
        vulns_body = "".join(vuln_cards)
    else:
        vulns_body = f'<div class="summary-box"><span class="pill pill-success">{_esc(labels["no_vulns"])}</span></div>'

    # Section 6: Remediation Patch & Unified Diff (+ Original Code if provided)
    diff_html = _render_diff_lines(audit.unified_diff, labels["no_diff"])
    original_code_html = ""
    if request.original_code:
        original_code_html = (
            f'<h3>{_esc(labels["original_code"])}</h3>'
            f'<pre class="code-block">{_esc(request.original_code)}</pre>'
        )

    # Section 7A: Pre-Scan SAST / AST findings
    if audit.static_findings:
        rows = "".join(
            f"""
          <tr>
            <td class="mono">{_esc(sf.tool)}</td>
            <td class="mono">{_esc(sf.rule_id)}</td>
            <td class="mono">{_esc(sf.cwe_id)}</td>
            <td><span class="pill {_SEVERITY_TONE.get(sf.severity, "pill-neutral")}">{_esc(sf.severity.value)}</span></td>
            <td class="mono">{_esc(sf.line_number)}</td>
            <td>{_esc(sf.message)}</td>
          </tr>"""
            for sf in audit.static_findings
        )
        sast_block = f"""
      <table>
        <thead>
          <tr>
            <th>{_esc(labels["col_tool"])}</th>
            <th>{_esc(labels["col_rule"])}</th>
            <th>{_esc(labels["col_cwe"])}</th>
            <th>{_esc(labels["col_severity"])}</th>
            <th>{_esc(labels["col_line"])}</th>
            <th>{_esc(labels["col_message"])}</th>
          </tr>
        </thead>
        <tbody>{rows}
        </tbody>
      </table>"""
    else:
        empty_msg = (
            labels["sast_skipped"] if audit.scan_mode_used == "llm_only" else labels["sast_empty"]
        )
        sast_block = f'<p class="muted" style="margin:6px 0 0;">{_esc(empty_msg)}</p>'

    # Section 7B: Post-Generation AST Output Filter
    syntax_error_item = ""
    if ast_val.syntax_error:
        syntax_error_item = f"""
        <div class="meta-item">
          <span class="label">{_esc(labels["ast_error"])}</span>
          <span class="value mono">{_esc(ast_val.syntax_error)}</span>
        </div>"""

    return f"""<!DOCTYPE html>
<html lang="{_esc(lang.value)}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{_esc(labels["doc_title"])} — {_esc(audit.filename)}</title>
  <style>
{_STYLESHEET}
  </style>
</head>
<body>
  <main class="container">
    <header class="card">
      <div class="header-top">
        <div>
          <h1>{_esc(labels["doc_title"])}</h1>
          <p class="subtitle">{_esc(labels["subtitle"])}</p>
        </div>
        <span class="pill {policy_tone}">{_esc(policy_text)} ({_esc(policy.action.value)})</span>
      </div>
      <div class="meta-grid">
        <div class="meta-item">
          <span class="label">{_esc(labels["meta_file"])}</span>
          <span class="value mono">{_esc(audit.filename)}</span>
        </div>
        <div class="meta-item">
          <span class="label">{_esc(labels["meta_generated"])}</span>
          <span class="value mono">{_esc(timestamp_utc)}</span>
        </div>
        <div class="meta-item">
          <span class="label">{_esc(labels["meta_request_id"])}</span>
          <span class="value mono">{_esc(audit.request_id)}</span>
        </div>
        <div class="meta-item">
          <span class="label">{_esc(labels["meta_provider"])}</span>
          <span class="value mono">{_esc(audit.provider_used)} / {_esc(audit.model_used)}</span>
        </div>
        <div class="meta-item">
          <span class="label">{_esc(labels["meta_scan_mode"])}</span>
          <span class="value">{_esc(scan_mode_label)}</span>
        </div>
      </div>
    </header>

    <section class="kpi-grid" aria-label="Executive KPIs">
      <div class="kpi-card">
        <div class="kpi-label">{_esc(labels["kpi_policy"])}</div>
        <div class="kpi-value"><span class="pill {policy_tone}">{_esc(policy_text)}</span></div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">{_esc(labels["kpi_vulns"])}</div>
        <div class="kpi-value">{len(analysis.vulnerabilities)}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">{_esc(labels["kpi_ast"])}</div>
        <div class="kpi-value"><span class="pill {ast_tone}">{_esc(ast_text)}</span></div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">{_esc(labels["kpi_latency"])}</div>
        <div class="kpi-value mono">{audit.static_latency_ms:.1f} ms</div>
      </div>
    </section>{exec_summary_html}

    <section class="card" id="opa-policy">
      <h2>{_esc(labels["sec_opa"])}</h2>
      <div class="kv-grid">
        <div class="meta-item">
          <span class="label">{_esc(labels["opa_decision"])}</span>
          <span class="value"><span class="pill {policy_tone}">{_esc(policy.action.value)}</span></span>
        </div>
        <div class="meta-item">
          <span class="label">{_esc(labels["opa_engine"])}</span>
          <span class="value mono">{_esc(policy.engine_mode)}</span>
        </div>
        <div class="meta-item">
          <span class="label">{_esc(labels["opa_signoff"])}</span>
          <span class="value">{_esc(signoff_text)}</span>
        </div>
      </div>
      <div class="field-label">{_esc(labels["opa_reasons"])}</div>
      {reasons_block}
    </section>

    <section class="card" id="vulnerabilities">
      <h2>{_esc(labels["sec_vulns"])}</h2>
      <div class="summary-box">
        <div class="field-label" style="margin-top:0;">{_esc(labels["analysis_summary"])}</div>
        <p style="margin:0;">{_esc(analysis.summary)}</p>
      </div>
      {vulns_body}
    </section>

    <section class="card" id="remediation-patch">
      <h2>{_esc(labels["sec_patch"])}</h2>
      <div class="summary-box">
        <div class="field-label" style="margin-top:0;">{_esc(labels["patch_explanation"])}</div>
        <p style="margin:0;">{_esc(analysis.patch_explanation)}</p>
      </div>
      <h3>{_esc(labels["unified_diff"])}</h3>
      <div class="diff-block">{diff_html}</div>
      <h3>{_esc(labels["patched_code"])}</h3>
      <pre class="code-block">{_esc(analysis.patched_code)}</pre>
      {original_code_html}
    </section>

    <section class="card" id="guardrails-evidence">
      <h2>{_esc(labels["sec_guardrails"])}</h2>
      <h3>{_esc(labels["sast_heading"])} ({len(audit.static_findings)})</h3>
      {sast_block}
      <h3>{_esc(labels["ast_heading"])}</h3>
      <div class="kv-grid">
        <div class="meta-item">
          <span class="label">{_esc(labels["ast_status"])}</span>
          <span class="value"><span class="pill {ast_tone}">{_esc(ast_text)}</span></span>
        </div>{syntax_error_item}
        <div class="meta-item">
          <span class="label">{_esc(labels["ast_imports"])}</span>
          <span class="value">{_render_chip_list(ast_val.imported_modules, labels["none"], "pill-neutral")}</span>
        </div>
        <div class="meta-item">
          <span class="label">{_esc(labels["ast_flagged"])}</span>
          <span class="value">{_render_chip_list(ast_val.flagged_imports, labels["none"], "pill-danger")}</span>
        </div>
        <div class="meta-item">
          <span class="label">{_esc(labels["ast_dangerous"])}</span>
          <span class="value">{_render_chip_list(ast_val.dangerous_calls, labels["none"], "pill-danger")}</span>
        </div>
      </div>
    </section>

    <footer>{_esc(labels["footer_nfr03"])}</footer>
  </main>
</body>
</html>
"""


_PROJECT_LABELS: dict[Language, dict[str, str]] = {
    Language.EN: {
        "doc_title": "SecAudit-AI Project Security Audit Report",
        "subtitle": "Multi-File & Multi-Language Static Analytics, LLM Remediation & OPA Governance",
        "meta_project": "Project",
        "meta_generated": "Generated (UTC)",
        "meta_request_id": "Request ID",
        "meta_provider": "Provider / Model",
        "meta_latency": "Total Latency",
        "kpi_policy": "Project OPA Decision",
        "kpi_files": "Scanned Files",
        "kpi_findings": "Total Findings",
        "kpi_llm": "LLM-Analyzed Files",
        "sec_breakdown": "Severity & Language Breakdown",
        "sev_dist": "Severity Distribution",
        "lang_dist": "Languages Scanned",
        "sec_files": "File Risk Matrix",
        "col_file": "File",
        "col_lang": "Language",
        "col_findings": "Findings",
        "col_highest": "Highest Severity",
        "col_llm": "LLM Stage",
        "col_opa": "OPA Decision",
        "llm_yes": "Analyzed",
        "llm_no": "Static Only",
        "blocked_badge": "PROMPT BLOCKED",
        "sec_details": "Risky File Details & Remediation Diffs",
        "no_risky": "No security findings were detected across the scanned project files.",
        "sec_skipped": "Skipped Files",
        "col_reason": "Skip Reason",
        "unified_diff": "Unified Diff",
        "no_diff": "# No differences",
        "footer_nfr03": _LABELS[Language.EN]["footer_nfr03"],
    },
    Language.TR: {
        "doc_title": "SecAudit-AI Proje Güvenlik Denetimi Raporu",
        "subtitle": "Çoklu Dosya ve Çoklu Dil Statik Analizi, LLM İyileştirme ve OPA Yönetişimi",
        "meta_project": "Proje",
        "meta_generated": "Oluşturulma (UTC)",
        "meta_request_id": "İstek Kimliği",
        "meta_provider": "Sağlayıcı / Model",
        "meta_latency": "Toplam Süre",
        "kpi_policy": "Proje OPA Kararı",
        "kpi_files": "Taranan Dosya",
        "kpi_findings": "Toplam Bulgu",
        "kpi_llm": "LLM Analiz Edilen",
        "sec_breakdown": "Önem Derecesi ve Dil Dağılımı",
        "sev_dist": "Önem Derecesi Dağılımı",
        "lang_dist": "Taranan Diller",
        "sec_files": "Dosya Risk Matrisi",
        "col_file": "Dosya",
        "col_lang": "Dil",
        "col_findings": "Bulgu",
        "col_highest": "En Yüksek Önem",
        "col_llm": "LLM Aşaması",
        "col_opa": "OPA Kararı",
        "llm_yes": "Analiz Edildi",
        "llm_no": "Yalnızca Statik",
        "blocked_badge": "İSTEM ENGELLENDİ",
        "sec_details": "Riskli Dosya Detayları ve Yama Farkları",
        "no_risky": "Taranan proje dosyalarında güvenlik bulgusu tespit edilmedi.",
        "sec_skipped": "Atlanan Dosyalar",
        "col_reason": "Atlama Nedeni",
        "unified_diff": "Birleşik Fark (Unified Diff)",
        "no_diff": "# Fark yok",
        "footer_nfr03": _LABELS[Language.TR]["footer_nfr03"],
    },
}


def safe_project_report_filename(project_name: str) -> str:
    """Sanitize a project name into a safe ASCII HTML report filename."""
    cleaned = _FILENAME_SAFE_RE.sub("_", (project_name or "").strip()).strip("_-")
    if not cleaned:
        cleaned = "project"
    return f"secaudit_project_{cleaned[:64]}.html"


def render_project_html_report(request: ProjectHtmlReportRequest) -> str:
    """Render a standalone, print-friendly, XSS-safe HTML5 multi-file project report."""
    lang = request.language
    labels = _PROJECT_LABELS.get(lang, _PROJECT_LABELS[Language.EN])
    policy_labels = _POLICY_LABELS.get(lang, _POLICY_LABELS[Language.EN])
    proj = request.project_audit
    overall = proj.overall_policy_decision

    timestamp_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    policy_tone = _POLICY_TONE.get(overall.action, "pill-neutral")
    policy_text = policy_labels.get(overall.action, overall.action.value)

    sev_chips = " ".join(
        f'<span class="pill {_RISK_TONE.get(sev, "pill-neutral")}">{_esc(sev)}: {count}</span>'
        for sev, count in proj.severity_breakdown.items()
        if count > 0
    ) or f'<span class="pill pill-success">0</span>'

    lang_chips = " ".join(
        f'<span class="pill pill-info mono">{_esc(lg.upper())}: {cnt}</span>'
        for lg, cnt in sorted(proj.language_breakdown.items())
    ) or '<span class="muted">-</span>'

    matrix_rows: list[str] = []
    detail_cards: list[str] = []

    for fr in proj.files:
        f_tone = _POLICY_TONE.get(fr.policy_decision.action, "pill-neutral")
        f_policy_text = policy_labels.get(
            fr.policy_decision.action, fr.policy_decision.action.value
        )
        sev_tone = _RISK_TONE.get(fr.highest_severity.upper(), "pill-neutral")
        llm_cell = (
            f'<span class="pill pill-danger">{_esc(labels["blocked_badge"])}</span>'
            if fr.blocked_by_prompt_guard
            else (
                f'<span class="pill pill-info">{_esc(labels["llm_yes"])}</span>'
                if fr.llm_analyzed
                else f'<span class="pill pill-neutral">{_esc(labels["llm_no"])}</span>'
            )
        )
        matrix_rows.append(
            f"""
          <tr>
            <td class="mono">{_esc(fr.filename)}</td>
            <td class="mono">{_esc(fr.detected_language.upper())}</td>
            <td class="mono">{fr.finding_count}</td>
            <td><span class="pill {sev_tone}">{_esc(fr.highest_severity)}</span></td>
            <td>{llm_cell}</td>
            <td><span class="pill {f_tone}">{_esc(f_policy_text)}</span></td>
          </tr>"""
        )

        if fr.finding_count > 0 or fr.blocked_by_prompt_guard or fr.audit_result:
            body_parts: list[str] = []
            if fr.blocked_by_prompt_guard:
                body_parts.append(
                    f'<p style="margin:6px 0 0;"><strong>{_esc(labels["blocked_badge"])}:</strong> '
                    f'{_esc(fr.prompt_guard_reason or "")}</p>'
                )
            elif fr.audit_result:
                ar = fr.audit_result
                body_parts.append(f'<p style="margin:6px 0;">{_esc(ar.analysis.summary)}</p>')
                if ar.analysis.vulnerabilities:
                    v_items = "".join(
                        f'<li><span class="pill {_SEVERITY_TONE.get(v.severity, "pill-neutral")}">{_esc(v.severity.value)}</span> '
                        f'<span class="mono">{_esc(v.cwe_id)}</span> (L{_esc(v.line_number)}): '
                        f'<strong>{_esc(v.title)}</strong> — {_esc(v.explanation)}</li>'
                        for v in ar.analysis.vulnerabilities
                    )
                    body_parts.append(f'<ul class="list">{v_items}</ul>')
                if ar.unified_diff.strip():
                    diff_html = _render_diff_lines(ar.unified_diff, labels["no_diff"])
                    body_parts.append(
                        f'<h3>{_esc(labels["unified_diff"])}</h3>'
                        f'<div class="diff-block">{diff_html}</div>'
                    )
            elif fr.static_findings:
                s_items = "".join(
                    f'<li><span class="pill {_SEVERITY_TONE.get(sf.severity, "pill-neutral")}">{_esc(sf.severity.value)}</span> '
                    f'<span class="mono">{_esc(sf.rule_id)} / {_esc(sf.cwe_id)}</span> (L{_esc(sf.line_number)}): '
                    f'{_esc(sf.message)}</li>'
                    for sf in fr.static_findings
                )
                body_parts.append(f'<ul class="list">{s_items}</ul>')

            detail_cards.append(
                f"""
      <article class="vuln-card">
        <div class="vuln-header">
          <span class="vuln-title mono">{_esc(fr.filename)}</span>
          <span class="pill pill-info mono">{_esc(fr.detected_language.upper())}</span>
          <span class="pill {sev_tone}">{_esc(fr.highest_severity)}</span>
          <span class="pill {f_tone}">{_esc(f_policy_text)}</span>
        </div>
        {"".join(body_parts)}
      </article>"""
            )

    details_html = (
        "".join(detail_cards)
        if detail_cards
        else f'<div class="summary-box"><span class="pill pill-success">{_esc(labels["no_risky"])}</span></div>'
    )

    skipped_section = ""
    if proj.skipped_files:
        skip_rows = "".join(
            f'<tr><td class="mono">{_esc(sf.filename)}</td><td class="mono">{_esc(sf.reason)}</td></tr>'
            for sf in proj.skipped_files
        )
        skipped_section = f"""
    <section class="card" id="skipped-files">
      <h2>{_esc(labels["sec_skipped"])} ({len(proj.skipped_files)})</h2>
      <table>
        <thead>
          <tr><th>{_esc(labels["col_file"])}</th><th>{_esc(labels["col_reason"])}</th></tr>
        </thead>
        <tbody>{skip_rows}</tbody>
      </table>
    </section>"""

    return f"""<!DOCTYPE html>
<html lang="{_esc(lang.value)}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{_esc(labels["doc_title"])} — {_esc(proj.project_name)}</title>
  <style>
{_STYLESHEET}
  </style>
</head>
<body>
  <main class="container">
    <header class="card">
      <div class="header-top">
        <div>
          <h1>{_esc(labels["doc_title"])}</h1>
          <p class="subtitle">{_esc(labels["subtitle"])}</p>
        </div>
        <span class="pill {policy_tone}">{_esc(policy_text)} ({_esc(overall.action.value)})</span>
      </div>
      <div class="meta-grid">
        <div class="meta-item">
          <span class="label">{_esc(labels["meta_project"])}</span>
          <span class="value mono">{_esc(proj.project_name)}</span>
        </div>
        <div class="meta-item">
          <span class="label">{_esc(labels["meta_generated"])}</span>
          <span class="value mono">{_esc(timestamp_utc)}</span>
        </div>
        <div class="meta-item">
          <span class="label">{_esc(labels["meta_request_id"])}</span>
          <span class="value mono">{_esc(proj.request_id)}</span>
        </div>
        <div class="meta-item">
          <span class="label">{_esc(labels["meta_provider"])}</span>
          <span class="value mono">{_esc(proj.provider_used)} / {_esc(proj.model_used)}</span>
        </div>
        <div class="meta-item">
          <span class="label">{_esc(labels["meta_latency"])}</span>
          <span class="value mono">{proj.total_latency_ms:.1f} ms</span>
        </div>
      </div>
    </header>

    <section class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">{_esc(labels["kpi_policy"])}</div>
        <div class="kpi-value"><span class="pill {policy_tone}">{_esc(policy_text)}</span></div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">{_esc(labels["kpi_files"])}</div>
        <div class="kpi-value">{proj.scanned_files_count}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">{_esc(labels["kpi_findings"])}</div>
        <div class="kpi-value">{proj.total_findings_count}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">{_esc(labels["kpi_llm"])}</div>
        <div class="kpi-value">{proj.llm_analyzed_count}</div>
      </div>
    </section>

    <section class="card" id="breakdown">
      <h2>{_esc(labels["sec_breakdown"])}</h2>
      <div class="kv-grid">
        <div class="meta-item">
          <span class="label">{_esc(labels["sev_dist"])}</span>
          <span class="value">{sev_chips}</span>
        </div>
        <div class="meta-item">
          <span class="label">{_esc(labels["lang_dist"])}</span>
          <span class="value">{lang_chips}</span>
        </div>
      </div>
    </section>

    <section class="card" id="file-matrix">
      <h2>{_esc(labels["sec_files"])} ({proj.scanned_files_count})</h2>
      <table>
        <thead>
          <tr>
            <th>{_esc(labels["col_file"])}</th>
            <th>{_esc(labels["col_lang"])}</th>
            <th>{_esc(labels["col_findings"])}</th>
            <th>{_esc(labels["col_highest"])}</th>
            <th>{_esc(labels["col_llm"])}</th>
            <th>{_esc(labels["col_opa"])}</th>
          </tr>
        </thead>
        <tbody>{"".join(matrix_rows)}
        </tbody>
      </table>
    </section>

    <section class="card" id="file-details">
      <h2>{_esc(labels["sec_details"])}</h2>
      {details_html}
    </section>{skipped_section}

    <footer>{_esc(labels["footer_nfr03"])}</footer>
  </main>
</body>
</html>
"""
