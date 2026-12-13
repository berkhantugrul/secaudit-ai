"""Static Application Security Testing (SAST) scanner using Bandit + optional Semgrep."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from app.schemas.audit_dto import SeverityLevel, StaticFinding


BANDIT_CWE_MAP: dict[str, str] = {
    "B102": "CWE-95",   # exec_used
    "B104": "CWE-605",  # hardcoded_bind_all_interfaces
    "B105": "CWE-798",  # hardcoded_password_string
    "B106": "CWE-798",  # hardcoded_password_funcarg
    "B107": "CWE-798",  # hardcoded_password_default
    "B108": "CWE-377",  # hardcoded_tmp_directory
    "B301": "CWE-502",  # pickle
    "B303": "CWE-327",  # md5/sha1
    "B307": "CWE-95",   # eval
    "B311": "CWE-330",  # random
    "B324": "CWE-327",  # hashlib insecure hash
    "B501": "CWE-295",  # request_with_no_cert_validation
    "B506": "CWE-20",   # yaml_load
    "B602": "CWE-78",   # subprocess_popen_with_shell_equals_true
    "B603": "CWE-78",   # subprocess_without_shell_equals_true
    "B605": "CWE-78",   # start_process_with_a_shell
    "B607": "CWE-78",   # start_process_with_partial_path
    "B608": "CWE-89",   # hardcoded_sql_expressions
    "B701": "CWE-79",   # jinja2_autoescape_false
    "B702": "CWE-79",   # use_of_mako_templates
    "B703": "CWE-79",   # django_mark_safe
}


def _map_severity(raw: str) -> SeverityLevel:
    upper = (raw or "LOW").upper()
    if upper in {"CRITICAL", "ERROR"}:
        return SeverityLevel.CRITICAL
    if upper == "HIGH":
        return SeverityLevel.HIGH
    if upper in {"MEDIUM", "WARNING"}:
        return SeverityLevel.MEDIUM
    return SeverityLevel.LOW


class BanditScanner:
    """Runs Bandit in-process against a temporary Python file (never executes code).

    Also supports optional Semgrep enrichment if the `semgrep` CLI is installed
    and `enable_semgrep=True`.
    """

    def __init__(self, enable_semgrep: bool = False) -> None:
        self.enable_semgrep = enable_semgrep

    def scan(self, code: str) -> list[StaticFinding]:
        if not code or not code.strip():
            return []
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w", suffix=".py", encoding="utf-8", delete=False
            ) as tmp:
                tmp.write(code)
                tmp_path = Path(tmp.name)

            findings = self._run_bandit(tmp_path)
            if self.enable_semgrep and shutil.which("semgrep"):
                findings.extend(self._run_semgrep(tmp_path))
            return findings
        finally:
            if tmp_path is not None and tmp_path.exists():
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    def _run_bandit(self, target_file: Path) -> list[StaticFinding]:
        try:
            from bandit.core import config as b_config
            from bandit.core import manager as b_manager

            conf = b_config.BanditConfig()
            mgr = b_manager.BanditManager(conf, agg_type="file", quiet=True)
            mgr.discover_files([str(target_file)], recursive=False)
            mgr.run_tests()

            results: list[StaticFinding] = []
            for issue in mgr.get_issue_list():
                test_id = str(getattr(issue, "test_id", "B000"))
                issue_cwe = getattr(issue, "cwe", None)
                mapped_cwe = BANDIT_CWE_MAP.get(test_id)
                if mapped_cwe:
                    cwe_id = mapped_cwe
                elif issue_cwe is not None and getattr(issue_cwe, "id", None):
                    cwe_id = f"CWE-{issue_cwe.id}"
                else:
                    cwe_id = "CWE-20"
                results.append(
                    StaticFinding(
                        tool="bandit",
                        rule_id=test_id,
                        cwe_id=cwe_id,
                        severity=_map_severity(str(getattr(issue, "severity", "LOW"))),
                        line_number=max(1, int(getattr(issue, "lineno", 1) or 1)),
                        message=str(getattr(issue, "text", "Bandit security finding")),
                    )
                )
            return results
        except Exception:
            return []

    def _run_semgrep(self, target_file: Path) -> list[StaticFinding]:
        try:
            proc = subprocess.run(
                ["semgrep", "--config", "auto", "--json", "--quiet", str(target_file)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                check=False,
            )
            payload = json.loads(proc.stdout or "{}")
            results: list[StaticFinding] = []
            for item in payload.get("results", []):
                extra = item.get("extra", {})
                metadata = extra.get("metadata", {})
                raw_cwe = metadata.get("cwe", ["CWE-20"])
                cwe_str = raw_cwe[0] if isinstance(raw_cwe, list) and raw_cwe else str(raw_cwe)
                cwe_code = cwe_str.split(":")[0].strip() if "CWE-" in cwe_str else "CWE-20"
                results.append(
                    StaticFinding(
                        tool="semgrep",
                        rule_id=str(item.get("check_id", "semgrep.rule")),
                        cwe_id=cwe_code,
                        severity=_map_severity(str(extra.get("severity", "MEDIUM"))),
                        line_number=max(1, int(item.get("start", {}).get("line", 1))),
                        message=str(extra.get("message", "Semgrep finding")),
                    )
                )
            return results
        except Exception:
            return []
