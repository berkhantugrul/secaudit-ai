"""Windows-compatible AST Mutation Testing Runner for SecAudit-AI security modules.

Mirrors `mutmut` semantics (operator, boolean, comparison, and guard mutations)
without requiring POSIX `os.fork()`, while remaining compatible with `[tool.mutmut]`
configuration in `pyproject.toml` for Linux/WSL environments.
"""

from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class MutantSpec:
    mutant_id: str
    rel_path: str
    description: str
    target: str
    replacement: str


MUTANTS: list[MutantSpec] = [
    # PromptGuard mutations
    MutantSpec(
        "M01",
        "app/security/prompt_guard.py",
        "Disable zero-width obfuscation check (!= -> ==)",
        "if len(normalized) != len(code):",
        "if len(normalized) == len(code):",
    ),
    MutantSpec(
        "M02",
        "app/security/prompt_guard.py",
        "Return blocked=False even when rules matched",
        "if matched:\n            return GuardResult(\n                blocked=True,",
        "if matched:\n            return GuardResult(\n                blocked=False,",
    ),
    MutantSpec(
        "M03",
        "app/security/prompt_guard.py",
        "Flip clean verdict to blocked=True",
        "return GuardResult(blocked=False, matched_rules=[], reason=None)",
        "return GuardResult(blocked=True, matched_rules=[], reason=None)",
    ),
    MutantSpec(
        "M04",
        "app/security/prompt_guard.py",
        "Skip regex match check in inspect()",
        "if regex.search(normalized):\n                matched.append(rule_name)",
        "if False and regex.search(normalized):\n                matched.append(rule_name)",
    ),
    # ASTFilter mutations
    MutantSpec(
        "M05",
        "app/security/ast_filter.py",
        "Allow unknown third-party imports in ast.Import (OWASP LLM09 bypass)",
        "if top_pkg not in self.allowed_packages and top_pkg not in flagged:\n                        flagged.append(top_pkg)",
        "if False and top_pkg not in self.allowed_packages and top_pkg not in flagged:\n                        flagged.append(top_pkg)",
    ),
    MutantSpec(
        "M06",
        "app/security/ast_filter.py",
        "Mark syntax errors as ast_valid=True",
        "return ASTValidationResult(\n                ast_valid=False,",
        "return ASTValidationResult(\n                ast_valid=True,",
    ),
    MutantSpec(
        "M07",
        "app/security/ast_filter.py",
        "Ignore shell=True keyword check",
        "and kw.value.value is True",
        "and kw.value.value is False",
    ),
    MutantSpec(
        "M08",
        "app/security/ast_filter.py",
        "Ignore eval/exec dangerous call in validate_patch",
        "if call_name in DANGEROUS_SIMPLE_CALLS:\n                    dangerous.append(call_name)",
        "if False and call_name in DANGEROUS_SIMPLE_CALLS:\n                    dangerous.append(call_name)",
    ),
    MutantSpec(
        "M09",
        "app/security/ast_filter.py",
        "Disable hardcoded secret length threshold (>= 6 -> >= 60)",
        "if len(val) >= 6:",
        "if len(val) >= 60:",
    ),
    MutantSpec(
        "M10",
        "app/security/ast_filter.py",
        "Disable IDOR ownership check condition",
        "if has_direct_lookup and not has_ownership_check:",
        "if has_direct_lookup and has_ownership_check:",
    ),
    # OPAClient policy gate mutations
    MutantSpec(
        "M11",
        "app/security/opa_client.py",
        "Skip AST syntax validity DENY gate",
        "if not ast_result.ast_valid:",
        "if False and not ast_result.ast_valid:",
    ),
    MutantSpec(
        "M12",
        "app/security/opa_client.py",
        "Flip flagged_imports threshold (> 0 -> > 5)",
        "if len(ast_result.flagged_imports) > 0:",
        "if len(ast_result.flagged_imports) > 5:",
    ),
    MutantSpec(
        "M13",
        "app/security/opa_client.py",
        "Flip dangerous_calls threshold (> 0 -> > 5)",
        "if len(ast_result.dangerous_calls) > 0:",
        "if len(ast_result.dangerous_calls) > 5:",
    ),
    MutantSpec(
        "M14",
        "app/security/opa_client.py",
        "Downgrade DENY action to ALLOW",
        "action=DecisionAction.DENY,",
        "action=DecisionAction.ALLOW,",
    ),
    MutantSpec(
        "M15",
        "app/security/opa_client.py",
        "Skip HIGH severity EU AI Act human review",
        "if vuln.severity in {SeverityLevel.CRITICAL, SeverityLevel.HIGH}:",
        "if vuln.severity in {SeverityLevel.CRITICAL}:",
    ),
    MutantSpec(
        "M16",
        "app/security/opa_client.py",
        "Flip requires_human_signoff on ALLOW to True",
        "requires_human_signoff=False,",
        "requires_human_signoff=True,",
    ),
]


def run_pytest(test_targets: list[str]) -> bool:
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", *test_targets],
        cwd=str(ROOT_DIR),
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode == 0


def main() -> int:
    test_targets = [
        "tests/test_prompt_guard.py",
        "tests/test_ast_filter.py",
        "tests/test_opa_policy.py",
    ]
    print("Verifying baseline test suite before mutation...")
    if not run_pytest(test_targets):
        print("Baseline security tests failed; aborting mutation run.", file=sys.stderr)
        return 1

    killed = 0
    survived = 0
    details: list[dict] = []

    for m in MUTANTS:
        file_path = ROOT_DIR / m.rel_path
        original = file_path.read_text(encoding="utf-8")
        if m.target not in original:
            details.append(
                {
                    "id": m.mutant_id,
                    "file": m.rel_path,
                    "description": m.description,
                    "status": "SKIPPED_NO_MATCH",
                }
            )
            continue

        mutated = original.replace(m.target, m.replacement, 1)
        try:
            file_path.write_text(mutated, encoding="utf-8")
            passed = run_pytest(test_targets)
            if not passed:
                killed += 1
                status = "KILLED"
            else:
                survived += 1
                status = "SURVIVED"
            print(f"  [{status}] {m.mutant_id} ({m.rel_path}): {m.description}")
            details.append(
                {
                    "id": m.mutant_id,
                    "file": m.rel_path,
                    "description": m.description,
                    "status": status,
                }
            )
        finally:
            file_path.write_text(original, encoding="utf-8")

    total = killed + survived
    score = round((killed / total) * 100.0, 2) if total else 0.0
    summary = {
        "total_mutants": total,
        "killed": killed,
        "survived": survived,
        "mutation_score_percent": score,
        "target_threshold_percent": 75.0,
        "passed_nfr_05": score >= 75.0,
        "mutants": details,
    }

    out_path = ROOT_DIR / "docs" / "report" / "mutation_results.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print(
        f"\nMutation Testing Complete: {killed}/{total} killed ({score:.2f}%) | "
        f"NFR-05 (>=75%): {'PASS' if score >= 75.0 else 'FAIL'}"
    )
    print(f"Saved report -> {out_path}")
    return 0 if score >= 75.0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
