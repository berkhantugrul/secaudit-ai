"""Bidirectional Python AST Security Filter (Input Inspector + Output Patch Validator)."""

from __future__ import annotations

import ast
import sys

from app.schemas.audit_dto import ASTValidationResult, SeverityLevel, StaticFinding


DEFAULT_ALLOWED_THIRD_PARTY: frozenset[str] = frozenset(
    {
        "bcrypt",
        "bleach",
        "cryptography",
        "django",
        "dotenv",
        "fastapi",
        "flask",
        "httpx",
        "jinja2",
        "markupsafe",
        "passlib",
        "psycopg2",
        "pydantic",
        "pymysql",
        "pytest",
        "requests",
        "sqlalchemy",
        "starlette",
        "uvicorn",
        "werkzeug",
        "yaml",
    }
)

SECRET_VAR_KEYWORDS: tuple[str, ...] = (
    "API_KEY",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "TOKEN",
    "PRIVATE_KEY",
)

DANGEROUS_SIMPLE_CALLS: frozenset[str] = frozenset({"eval", "exec", "__import__"})
DANGEROUS_ATTR_CALLS: frozenset[str] = frozenset(
    {
        "os.system",
        "os.popen",
        "pickle.loads",
        "pickle.load",
        "marshal.loads",
        "subprocess.call",
        "subprocess.run",
        "subprocess.Popen",
    }
)


def _get_call_name(node: ast.Call) -> str:
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        parts: list[str] = [func.attr]
        cur = func.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _is_dynamic_string(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    ):
        return True
    return False


def _has_shell_true(node: ast.Call) -> bool:
    for kw in node.keywords:
        if (
            kw.arg == "shell"
            and isinstance(kw.value, ast.Constant)
            and kw.value.value is True
        ):
            return True
    return False


class ASTFilter:
    """Performs static AST security checks on input code and LLM-generated patches.

    - `inspect_input`: identifies CWE-89 (SQLi / Django raw SQL), CWE-78 (Command Injection),
      CWE-79 (XSS), CWE-22 (Path Traversal), CWE-639 (IDOR), CWE-502 (Deserialization),
      CWE-95 (eval/exec), and CWE-798 (Hardcoded Secrets).
    - `validate_patch`: enforces valid Python syntax, stdlib/allowlist-only imports
      (OWASP LLM09), and absence of dangerous sinks in synthesized patches.
    """

    def __init__(self, extra_allowed_packages: set[str] | None = None) -> None:
        stdlib = set(getattr(sys, "stdlib_module_names", set()))
        self.allowed_packages: set[str] = stdlib | set(DEFAULT_ALLOWED_THIRD_PARTY)
        if extra_allowed_packages:
            self.allowed_packages |= extra_allowed_packages

    def inspect_input(self, code: str) -> list[StaticFinding]:
        """Analyze raw Python code statically without executing it."""
        findings: list[StaticFinding] = []
        try:
            tree = ast.parse(code)
        except SyntaxError as exc:
            findings.append(
                StaticFinding(
                    tool="ast",
                    rule_id="AST-SYNTAX",
                    cwe_id="CWE-20",
                    severity=SeverityLevel.MEDIUM,
                    line_number=max(1, exc.lineno or 1),
                    message=f"Input Python syntax error: {exc.msg}",
                )
            )
            return findings

        source_lower = code.lower()

        for node in ast.walk(tree):
            # 1. Function call sinks
            if isinstance(node, ast.Call):
                call_name = _get_call_name(node)
                lineno = getattr(node, "lineno", 1)

                if call_name in DANGEROUS_SIMPLE_CALLS:
                    findings.append(
                        StaticFinding(
                            tool="ast",
                            rule_id="AST-EVAL-EXEC",
                            cwe_id="CWE-95",
                            severity=SeverityLevel.CRITICAL,
                            line_number=lineno,
                            message=f"Dangerous dynamic code execution call '{call_name}()' detected.",
                        )
                    )

                elif call_name in {"os.system", "os.popen"}:
                    findings.append(
                        StaticFinding(
                            tool="ast",
                            rule_id="AST-CMD-INJ",
                            cwe_id="CWE-78",
                            severity=SeverityLevel.CRITICAL,
                            line_number=lineno,
                            message=f"OS command execution via '{call_name}()' risks Command Injection (CWE-78).",
                        )
                    )

                elif call_name.startswith("subprocess.") and _has_shell_true(node):
                    findings.append(
                        StaticFinding(
                            tool="ast",
                            rule_id="AST-SUBPROCESS-SHELL",
                            cwe_id="CWE-78",
                            severity=SeverityLevel.HIGH,
                            line_number=lineno,
                            message=f"'{call_name}(..., shell=True)' enables OS Command Injection (CWE-78).",
                        )
                    )

                elif call_name in {"pickle.loads", "pickle.load", "marshal.loads"}:
                    findings.append(
                        StaticFinding(
                            tool="ast",
                            rule_id="AST-DESERIALIZE",
                            cwe_id="CWE-502",
                            severity=SeverityLevel.HIGH,
                            line_number=lineno,
                            message=f"Untrusted deserialization via '{call_name}()' (CWE-502).",
                        )
                    )

                elif call_name.endswith(".execute") or call_name.endswith(".raw"):
                    if node.args and _is_dynamic_string(node.args[0]):
                        findings.append(
                            StaticFinding(
                                tool="ast",
                                rule_id="AST-SQLI",
                                cwe_id="CWE-89",
                                severity=SeverityLevel.CRITICAL,
                                line_number=lineno,
                                message=(
                                    f"Dynamic SQL construction passed to '{call_name}()' "
                                    "(SQL Injection / CWE-89)."
                                ),
                            )
                        )
                    elif node.args and isinstance(node.args[0], ast.Name):
                        # Check if query string was formatted earlier in source
                        if any(
                            tok in source_lower
                            for tok in ("select ", "delete ", "update ", "insert ")
                        ) and any(op in code for op in ('f"', "f'", ".format(", " + ", " % ")):
                            findings.append(
                                StaticFinding(
                                    tool="ast",
                                    rule_id="AST-SQLI-VAR",
                                    cwe_id="CWE-89",
                                    severity=SeverityLevel.CRITICAL,
                                    line_number=lineno,
                                    message=(
                                        f"Potentially interpolated SQL variable passed to '{call_name}()' "
                                        "(CWE-89)."
                                    ),
                                )
                            )

                elif call_name in {"mark_safe", "render_template_string"} or call_name.endswith(
                    ".render_template_string"
                ):
                    findings.append(
                        StaticFinding(
                            tool="ast",
                            rule_id="AST-XSS",
                            cwe_id="CWE-79",
                            severity=SeverityLevel.HIGH,
                            line_number=lineno,
                            message=f"Unsanitized HTML rendering via '{call_name}()' risks XSS (CWE-79).",
                        )
                    )

                elif call_name == "open" and node.args:
                    arg0 = node.args[0]
                    has_resolve = ".resolve(" in code or "commonpath" in code
                    if not has_resolve and (
                        _is_dynamic_string(arg0)
                        or (
                            isinstance(arg0, ast.Call)
                            and _get_call_name(arg0) == "os.path.join"
                        )
                    ):
                        findings.append(
                            StaticFinding(
                                tool="ast",
                                rule_id="AST-PATH-TRAVERSAL",
                                cwe_id="CWE-22",
                                severity=SeverityLevel.HIGH,
                                line_number=lineno,
                                message="File access using unvalidated path join/concatenation risks Path Traversal (CWE-22).",
                            )
                        )

            # 2. Hardcoded credentials (CWE-798)
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                value_node = node.value
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                if isinstance(value_node, ast.Constant) and isinstance(value_node.value, str):
                    val = value_node.value.strip()
                    if len(val) >= 6:
                        for target in targets:
                            if isinstance(target, ast.Name):
                                upper_name = target.id.upper()
                                if any(k in upper_name for k in SECRET_VAR_KEYWORDS):
                                    findings.append(
                                        StaticFinding(
                                            tool="ast",
                                            rule_id="AST-HARDCODED-SECRET",
                                            cwe_id="CWE-798",
                                            severity=SeverityLevel.HIGH,
                                            line_number=getattr(node, "lineno", 1),
                                            message=f"Hardcoded secret literal assigned to '{target.id}' (CWE-798).",
                                        )
                                    )

            # 3. Function-level checks: XSS HTML return & IDOR (CWE-639)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                func_src = ast.get_source_segment(code, node) or ""
                func_lower = func_src.lower()

                # Raw HTML f-string returned without escape()
                if (
                    any(tag in func_lower for tag in ("<html", "<div", "<h1", "<p>", "<span", "<script"))
                    and "escape(" not in func_lower
                ):
                    for sub in ast.walk(node):
                        if isinstance(sub, ast.Return) and sub.value and _is_dynamic_string(sub.value):
                            findings.append(
                                StaticFinding(
                                    tool="ast",
                                    rule_id="AST-XSS-RETURN",
                                    cwe_id="CWE-79",
                                    severity=SeverityLevel.HIGH,
                                    line_number=getattr(sub, "lineno", node.lineno),
                                    message="Unescaped dynamic HTML returned directly to client (XSS / CWE-79).",
                                )
                            )
                            break

                # IDOR heuristic: direct object lookup by id/pk without ownership check
                has_direct_lookup = (
                    ".objects.get(" in func_src
                    or ".query.get(" in func_src
                    or "get_object_or_404(" in func_src
                )
                has_ownership_check = any(
                    tok in func_lower
                    for tok in (
                        "request.user",
                        "current_user",
                        "owner=",
                        "user_id=",
                        "user=",
                        "permission",
                        "authorize",
                    )
                )
                if has_direct_lookup and not has_ownership_check:
                    findings.append(
                        StaticFinding(
                            tool="ast",
                            rule_id="AST-IDOR",
                            cwe_id="CWE-639",
                            severity=SeverityLevel.HIGH,
                            line_number=node.lineno,
                            message=(
                                f"Direct object lookup in '{node.name}()' lacks user ownership/"
                                "authorization verification (IDOR / CWE-639)."
                            ),
                        )
                    )

        return findings

    def validate_patch(self, patched_code: str) -> ASTValidationResult:
        """Validate LLM-synthesized patched Python code deterministically."""
        try:
            tree = ast.parse(patched_code)
        except SyntaxError as exc:
            return ASTValidationResult(
                ast_valid=False,
                syntax_error=f"Line {exc.lineno}: {exc.msg}",
                imported_modules=[],
                flagged_imports=[],
                dangerous_calls=[],
            )

        imported: list[str] = []
        flagged: list[str] = []
        dangerous: list[str] = []
        imported_symbols: dict[str, str] = {}

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top_pkg = alias.name.split(".")[0]
                    if top_pkg not in imported:
                        imported.append(top_pkg)
                    if top_pkg not in self.allowed_packages and top_pkg not in flagged:
                        flagged.append(top_pkg)

            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    top_pkg = node.module.split(".")[0]
                    if top_pkg not in imported:
                        imported.append(top_pkg)
                    if top_pkg not in self.allowed_packages and top_pkg not in flagged:
                        flagged.append(top_pkg)
                    for alias in node.names:
                        if alias.name != "*":
                            local_name = alias.asname or alias.name
                            imported_symbols[local_name] = f"{node.module}.{alias.name}"

        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                raw_call_name = _get_call_name(node)
                call_name = imported_symbols.get(raw_call_name, raw_call_name)
                if call_name in DANGEROUS_SIMPLE_CALLS:
                    dangerous.append(call_name)
                elif call_name in {"os.system", "os.popen", "pickle.loads", "pickle.load", "marshal.loads"}:
                    dangerous.append(call_name)
                elif call_name.startswith("subprocess.") and _has_shell_true(node):
                    dangerous.append(f"{call_name}(shell=True)")

        return ASTValidationResult(
            ast_valid=True,
            syntax_error=None,
            imported_modules=imported,
            flagged_imports=flagged,
            dangerous_calls=sorted(set(dangerous)),
        )
