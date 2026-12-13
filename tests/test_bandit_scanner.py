"""Unit and negative tests for BanditScanner (in-process Bandit + optional Semgrep)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.schemas.audit_dto import SeverityLevel
from app.security.bandit_scanner import BanditScanner, _map_severity


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("CRITICAL", SeverityLevel.CRITICAL),
        ("error", SeverityLevel.CRITICAL),
        ("HIGH", SeverityLevel.HIGH),
        ("MEDIUM", SeverityLevel.MEDIUM),
        ("WARNING", SeverityLevel.MEDIUM),
        ("LOW", SeverityLevel.LOW),
        ("", SeverityLevel.LOW),
    ],
)
def test_map_severity_variants(raw: str, expected: SeverityLevel) -> None:
    assert _map_severity(raw) == expected


def test_scan_empty_or_whitespace_short_circuits() -> None:
    scanner = BanditScanner()
    assert scanner.scan("") == []
    assert scanner.scan("   \n\t  ") == []


def test_scan_detects_real_bandit_findings_and_maps_cwes() -> None:
    scanner = BanditScanner()
    code = (
        "import os, pickle, hashlib\n"
        "PASSWORD = 'hardcoded_secret_value'\n"
        "def bad(x, blob):\n"
        "    os.system('echo ' + x)\n"
        "    eval(x)\n"
        "    pickle.loads(blob)\n"
        "    return hashlib.md5(b'abc').hexdigest()\n"
    )
    findings = scanner.scan(code)
    assert len(findings) >= 4
    rule_ids = {f.rule_id for f in findings}
    cwes = {f.cwe_id for f in findings}
    assert "B605" in rule_ids
    assert "B307" in rule_ids
    assert "B301" in rule_ids
    assert {"CWE-78", "CWE-95", "CWE-502"}.issubset(cwes)
    assert all(f.tool == "bandit" for f in findings)


def test_scan_clean_code_returns_empty() -> None:
    scanner = BanditScanner()
    code = "def add(a: int, b: int) -> int:\n    return a + b\n"
    assert scanner.scan(code) == []


def test_bandit_unmapped_issue_cwe_fallback_and_exception_resilience(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from bandit.core import manager as b_manager

    fake_issues = [
        SimpleNamespace(
            test_id="B999",
            cwe=SimpleNamespace(id=312),
            severity="MEDIUM",
            lineno=2,
            text="Issue with Bandit CWE id",
        ),
        SimpleNamespace(
            test_id="B998",
            cwe=None,
            severity="LOW",
            lineno=0,
            text="Issue without CWE",
        ),
    ]

    class _FakeManager:
        def __init__(self, *args, **kwargs):
            pass

        def discover_files(self, *args, **kwargs):
            pass

        def run_tests(self):
            pass

        def get_issue_list(self):
            return fake_issues

    monkeypatch.setattr(b_manager, "BanditManager", _FakeManager)
    scanner = BanditScanner()
    res = scanner._run_bandit(tmp_path / "dummy.py")
    assert len(res) == 2
    assert res[0].cwe_id == "CWE-312"
    assert res[1].cwe_id == "CWE-20"
    assert res[1].line_number == 1

    # Exception path must fail safely with []
    class _BrokenManager:
        def __init__(self, *args, **kwargs):
            raise RuntimeError("bandit crash")

    monkeypatch.setattr(b_manager, "BanditManager", _BrokenManager)
    assert scanner._run_bandit(tmp_path / "dummy.py") == []


def test_optional_semgrep_enrichment_and_error_handling(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    semgrep_payload = {
        "results": [
            {
                "check_id": "python.lang.security.audit.sqli",
                "start": {"line": 4},
                "extra": {
                    "severity": "ERROR",
                    "message": "SQL injection sink",
                    "metadata": {"cwe": ["CWE-89: SQL Injection"]},
                },
            },
            {
                "check_id": "python.custom.generic",
                "start": {"line": 7},
                "extra": {
                    "severity": "WARNING",
                    "message": "Generic warning",
                    "metadata": {"cwe": "NoCWE"},
                },
            },
        ]
    }

    monkeypatch.setattr("app.security.bandit_scanner.shutil.which", lambda name: "/usr/bin/semgrep")
    monkeypatch.setattr(
        "app.security.bandit_scanner.subprocess.run",
        lambda *a, **kw: subprocess.CompletedProcess(
            args=a[0], returncode=0, stdout=json.dumps(semgrep_payload), stderr=""
        ),
    )

    scanner = BanditScanner(enable_semgrep=True)
    findings = scanner.scan("x = 1\n")
    semgrep_items = [f for f in findings if f.tool == "semgrep"]
    assert len(semgrep_items) == 2
    assert semgrep_items[0].cwe_id == "CWE-89"
    assert semgrep_items[0].severity == SeverityLevel.CRITICAL
    assert semgrep_items[1].cwe_id == "CWE-20"
    assert semgrep_items[1].severity == SeverityLevel.MEDIUM

    # Semgrep subprocess failure degrades gracefully
    def _boom(*args, **kwargs):
        raise OSError("semgrep unavailable")

    monkeypatch.setattr("app.security.bandit_scanner.subprocess.run", _boom)
    assert scanner._run_semgrep(Path("fake.py")) == []


def test_scan_handles_unlink_oserror_gracefully(monkeypatch: pytest.MonkeyPatch) -> None:
    real_unlink = __import__("os").unlink
    created: list[Path] = []

    def _failing_unlink(path):
        created.append(Path(path))
        raise OSError("simulated Windows file lock")

    monkeypatch.setattr("app.security.bandit_scanner.os.unlink", _failing_unlink)
    scanner = BanditScanner()
    try:
        assert scanner.scan("x = 42\n") == []
    finally:
        for p in created:
            if p.exists():
                real_unlink(p)
