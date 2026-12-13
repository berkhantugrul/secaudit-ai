"""Zero-dependency deterministic multi-language SAST scanner and patch validator.

Supports JavaScript/TypeScript (.js, .jsx, .ts, .tsx), SQL (.sql), Dockerfile,
DotEnv (.env), YAML (.yaml, .yml), and JSON (.json) alongside Python's Bandit+AST
pipeline. Preserves SecAudit-AI's deterministic-first Windows-native architecture.
"""

from __future__ import annotations

import json
from pathlib import Path
import re

from app.schemas.audit_dto import (
    ASTValidationResult,
    CodeLanguage,
    SeverityLevel,
    StaticFinding,
)

# Extensions mapped directly to supported CodeLanguage values.
_EXTENSION_MAP: dict[str, CodeLanguage] = {
    ".py": CodeLanguage.PYTHON,
    ".pyw": CodeLanguage.PYTHON,
    ".js": CodeLanguage.JAVASCRIPT,
    ".jsx": CodeLanguage.JAVASCRIPT,
    ".mjs": CodeLanguage.JAVASCRIPT,
    ".cjs": CodeLanguage.JAVASCRIPT,
    ".ts": CodeLanguage.TYPESCRIPT,
    ".tsx": CodeLanguage.TYPESCRIPT,
    ".mts": CodeLanguage.TYPESCRIPT,
    ".cts": CodeLanguage.TYPESCRIPT,
    ".c": CodeLanguage.CPP,
    ".h": CodeLanguage.CPP,
    ".cpp": CodeLanguage.CPP,
    ".cc": CodeLanguage.CPP,
    ".cxx": CodeLanguage.CPP,
    ".hpp": CodeLanguage.CPP,
    ".sql": CodeLanguage.SQL,
    ".yaml": CodeLanguage.YAML,
    ".yml": CodeLanguage.YAML,
    ".json": CodeLanguage.JSON,
    ".env": CodeLanguage.DOTENV,
    ".dockerfile": CodeLanguage.DOCKERFILE,
}

# Vetted JS/TS Node built-ins and widely audited packages (OWASP LLM09 allowlist).
JS_TS_ALLOWED_MODULES: frozenset[str] = frozenset(
    {
        # Node.js built-in modules
        "assert",
        "buffer",
        "child_process",
        "crypto",
        "dns",
        "events",
        "fs",
        "http",
        "http2",
        "https",
        "net",
        "os",
        "path",
        "process",
        "querystring",
        "readline",
        "stream",
        "timers",
        "tls",
        "url",
        "util",
        "zlib",
        # Vetted web/security libraries
        "axios",
        "bcrypt",
        "bcryptjs",
        "cors",
        "dompurify",
        "dotenv",
        "escape-html",
        "express",
        "fastify",
        "helmet",
        "isomorphic-dompurify",
        "joi",
        "jsonwebtoken",
        "lodash",
        "mysql2",
        "next",
        "pg",
        "prisma",
        "react",
        "react-dom",
        "sanitize-html",
        "sequelize",
        "sqlite3",
        "validator",
        "xss",
        "zod",
    }
)

# Secret prefixes / literal patterns shared across languages & config files.
_KNOWN_SECRET_PREFIX_RE = re.compile(
    r"(?:sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|"
    r"ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"
)
_SAFE_PLACEHOLDER_RE = re.compile(
    r"(?i)^(?:\s*|\"\"|''|<[^>]+>|\{\{[^}]+\}\}|\$\{[^}]+\}|\$[A-Z0-9_]+|your[_-].*|change[_-]?me.*|"
    r"replace[_-]?me.*|placeholder.*|example.*|dummy.*|todo.*|xxx+|\*+|process\.env\..+|"
    r"os\.environ\..+)$"
)
_JS_SECRET_ASSIGN_RE = re.compile(
    r"""(?i)\b(?:const|let|var)?\s*([A-Za-z0-9_]*(?:API_KEY|APIKEY|SECRET|PASSWORD|PASSWD|TOKEN|JWT_SECRET|PRIVATE_KEY)[A-Za-z0-9_]*)\s*[:=]\s*["'`]([^"'`\r\n]{6,})["'`]"""
)
_ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")
_SECRET_KEY_NAME_RE = re.compile(
    r"(?i)(?:API_KEY|APIKEY|SECRET|PASSWORD|PASSWD|TOKEN|PRIVATE_KEY|ACCESS_KEY|AUTH_KEY|CLIENT_SECRET|JWT|STRIPE_KEY|DATABASE_URL|DB_URL)"
)
_CONN_STR_CREDS_RE = re.compile(
    r"(?i)(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)://[^:\s/@]+:([^@\s/]+)@"
)
_JS_IMPORT_RE = re.compile(
    r"""(?:import\s+(?:[\s\S]*?\s+from\s+)?|require\s*\(\s*)["']([^"']+)["']"""
)


def detect_code_language(filename: str) -> CodeLanguage:
    """Resolve canonical CodeLanguage from filename or path (defaults to Python)."""
    normalized = (filename or "").replace("\\", "/")
    leaf = Path(normalized).name
    low_leaf = leaf.lower()

    if low_leaf == "dockerfile" or low_leaf.startswith("dockerfile."):
        return CodeLanguage.DOCKERFILE
    if low_leaf == ".env" or low_leaf.startswith(".env."):
        return CodeLanguage.DOTENV

    suffix = Path(low_leaf).suffix
    return _EXTENSION_MAP.get(suffix, CodeLanguage.PYTHON)


def is_supported_project_file(filename: str) -> bool:
    """Return True if filename is an explicitly supported code or config file."""
    normalized = (filename or "").replace("\\", "/")
    leaf = Path(normalized).name
    low_leaf = leaf.lower()
    if not low_leaf:
        return False
    if low_leaf == "dockerfile" or low_leaf.startswith("dockerfile."):
        return True
    if low_leaf == ".env" or low_leaf.startswith(".env."):
        return True
    return Path(low_leaf).suffix in _EXTENSION_MAP


def _is_safe_placeholder(value: str) -> bool:
    cleaned = value.strip().strip('"').strip("'").strip("`").strip()
    if not cleaned:
        return True
    return bool(_SAFE_PLACEHOLDER_RE.match(cleaned))


def _check_balanced_delimiters(code: str) -> str | None:
    """Verify balanced (), {}, [] in JS/TS/SQL while skipping strings and comments."""
    pairs = {")": "(", "}": "{", "]": "["}
    stack: list[tuple[str, int]] = []
    i = 0
    n = len(code)
    line = 1
    in_quote: str | None = None
    in_line_comment = False
    in_block_comment = False

    while i < n:
        ch = code[i]
        nxt = code[i + 1] if i + 1 < n else ""

        if ch == "\n":
            line += 1
            in_line_comment = False
            i += 1
            continue

        if in_line_comment:
            i += 1
            continue

        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
            else:
                i += 1
            continue

        if in_quote:
            if ch == "\\":
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue

        if ch == "/" and nxt == "/":
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch == "-" and nxt == "-":
            in_line_comment = True
            i += 2
            continue
        if ch in ('"', "'", "`"):
            in_quote = ch
            i += 1
            continue

        if ch in ("(", "{", "["):
            stack.append((ch, line))
        elif ch in pairs:
            if not stack or stack[-1][0] != pairs[ch]:
                return f"Unmatched closing '{ch}' at line {line}"
            stack.pop()
        i += 1

    if in_quote:
        return f"Unterminated string literal ({in_quote})"
    if in_block_comment:
        return "Unterminated block comment (/* ... */)"
    if stack:
        opener, open_line = stack[-1]
        return f"Unclosed '{opener}' opened at line {open_line}"
    return None


def _extract_js_imports(code: str) -> list[str]:
    modules: list[str] = []
    for match in _JS_IMPORT_RE.finditer(code):
        raw = match.group(1).strip()
        if not raw or raw.startswith(".") or raw.startswith("/"):
            continue
        # Normalize node: prefix and scoped packages
        normalized = raw[5:] if raw.startswith("node:") else raw
        pkg = normalized.split("/")[0]
        if pkg.startswith("@") and "/" in normalized:
            parts = normalized.split("/")
            pkg = f"{parts[0]}/{parts[1]}"
        if pkg not in modules:
            modules.append(pkg)
    return sorted(modules)


class MultiLangScanner:
    """Deterministic SAST pre-scanner and post-patch validator for non-Python files."""

    def __init__(self, allowed_js_modules: frozenset[str] | None = None) -> None:
        self.allowed_js_modules = allowed_js_modules or JS_TS_ALLOWED_MODULES

    def scan(self, code: str, filename: str) -> list[StaticFinding]:
        lang = detect_code_language(filename)
        if lang in (CodeLanguage.JAVASCRIPT, CodeLanguage.TYPESCRIPT):
            return self._scan_js_ts(code)
        if lang == CodeLanguage.CPP:
            return self._scan_cpp(code)
        if lang == CodeLanguage.SQL:
            return self._scan_sql(code)
        if lang == CodeLanguage.DOCKERFILE:
            return self._scan_dockerfile(code)
        if lang == CodeLanguage.DOTENV:
            return self._scan_dotenv(code)
        if lang in (CodeLanguage.YAML, CodeLanguage.JSON):
            return self._scan_yaml_json(code, lang)
        return []

    def validate_patch(
        self,
        patched_code: str,
        filename: str,
        original_code: str = "",
    ) -> ASTValidationResult:
        """Validate syntax, import allowlists (OWASP LLM09), and residual sinks."""
        lang = detect_code_language(filename)
        text = patched_code or ""
        if not text.strip():
            return ASTValidationResult(
                ast_valid=False,
                syntax_error="Patched output is empty.",
            )

        syntax_error: str | None = None
        imported_modules: list[str] = []
        flagged_imports: list[str] = []

        if lang == CodeLanguage.JSON:
            try:
                json.loads(text)
            except json.JSONDecodeError as exc:
                syntax_error = f"JSONDecodeError at line {exc.lineno}: {exc.msg}"
        elif lang in (CodeLanguage.JAVASCRIPT, CodeLanguage.TYPESCRIPT):
            syntax_error = _check_balanced_delimiters(text)
            imported_modules = _extract_js_imports(text)
            orig_imports = set(_extract_js_imports(original_code)) if original_code else set()
            for mod in imported_modules:
                if mod not in self.allowed_js_modules and mod not in orig_imports:
                    flagged_imports.append(mod)
        elif lang == CodeLanguage.SQL:
            syntax_error = _check_balanced_delimiters(text)
        elif lang == CodeLanguage.CPP:
            syntax_error = _check_balanced_delimiters(text)
        elif lang == CodeLanguage.DOCKERFILE:
            has_from = any(
                re.match(r"^\s*FROM\s+\S+", ln, flags=re.IGNORECASE)
                for ln in text.splitlines()
            )
            if not has_from:
                syntax_error = "Invalid Dockerfile: missing FROM instruction."
        elif lang == CodeLanguage.DOTENV:
            for idx, ln in enumerate(text.splitlines(), start=1):
                stripped = ln.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if "=" not in stripped:
                    syntax_error = f"Invalid .env syntax at line {idx}: expected KEY=VALUE"
                    break
        elif lang == CodeLanguage.YAML:
            for idx, ln in enumerate(text.splitlines(), start=1):
                if ln.startswith("\t"):
                    syntax_error = f"Invalid YAML indentation at line {idx}: leading tab character"
                    break

        if syntax_error:
            return ASTValidationResult(
                ast_valid=False,
                syntax_error=syntax_error,
                imported_modules=imported_modules,
                flagged_imports=flagged_imports,
                dangerous_calls=[],
            )

        residual = self.scan(text, filename)
        dangerous_calls = sorted(
            {
                f"{f.rule_id}:{f.cwe_id}"
                for f in residual
                if f.severity in (SeverityLevel.CRITICAL, SeverityLevel.HIGH)
            }
        )
        return ASTValidationResult(
            ast_valid=True,
            syntax_error=None,
            imported_modules=imported_modules,
            flagged_imports=sorted(set(flagged_imports)),
            dangerous_calls=dangerous_calls,
        )

    def _scan_js_ts(self, code: str) -> list[StaticFinding]:
        findings: list[StaticFinding] = []
        lines = code.splitlines()
        code_lower = code.lower()
        has_sanitizer = any(
            tok in code_lower
            for tok in ("dompurify", "sanitizehtml", "escapehtml", "escape(", "encodeuricomponent")
        )

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("*"):
                continue

            # CWE-95: eval / new Function / string setTimeout
            if re.search(r"\beval\s*\(", line) or re.search(r"\bnew\s+Function\s*\(", line):
                findings.append(
                    StaticFinding(
                        tool="multilang-sast",
                        rule_id="ML-JS-002",
                        cwe_id="CWE-95",
                        severity=SeverityLevel.CRITICAL,
                        line_number=idx,
                        message="Dynamic JavaScript/TypeScript code execution via eval() or new Function().",
                    )
                )

            # CWE-78: child_process exec / execSync with interpolation or shell: true
            if (
                re.search(r"\bexec(?:Sync)?\s*\(\s*(?:`[^`]*\$\{|[^)]*\+)", line)
                or re.search(r"shell\s*:\s*true", line)
            ):
                findings.append(
                    StaticFinding(
                        tool="multilang-sast",
                        rule_id="ML-JS-003",
                        cwe_id="CWE-78",
                        severity=SeverityLevel.CRITICAL,
                        line_number=idx,
                        message="OS Command Injection via child_process exec/execSync string interpolation or shell: true.",
                    )
                )

            # CWE-89: SQL template literal or concatenation inside query/execute/raw
            if re.search(
                r"\.(?:query|execute|raw)\s*\(\s*(?:`[^`]*(?:SELECT|INSERT|UPDATE|DELETE)[^`]*\$\{|['\"][^'\"]*(?:SELECT|INSERT|UPDATE|DELETE)[^'\"]*['\"]\s*\+)",
                line,
                flags=re.IGNORECASE,
            ):
                findings.append(
                    StaticFinding(
                        tool="multilang-sast",
                        rule_id="ML-JS-004",
                        cwe_id="CWE-89",
                        severity=SeverityLevel.CRITICAL,
                        line_number=idx,
                        message="SQL Injection via dynamic query interpolation/concatenation in JS/TS database call.",
                    )
                )

            # CWE-79: DOM / Reflected XSS sinks
            if not has_sanitizer and (
                re.search(r"\.(?:innerHTML|outerHTML)\s*=", line)
                or "dangerouslySetInnerHTML" in line
                or re.search(r"\bdocument\.write\s*\(", line)
                or (
                    re.search(r"\bres\.send\s*\(", line)
                    and any(tag in line.lower() for tag in ("<html", "<div", "<h1", "<p>", "<span", "<script"))
                    and ("${" in line or "+" in line)
                )
            ):
                findings.append(
                    StaticFinding(
                        tool="multilang-sast",
                        rule_id="ML-JS-001",
                        cwe_id="CWE-79",
                        severity=SeverityLevel.HIGH,
                        line_number=idx,
                        message="Cross-Site Scripting (XSS) sink without HTML escaping or DOMPurify sanitization.",
                    )
                )

            # CWE-1321: Prototype pollution
            if "__proto__" in line or "constructor.prototype" in line:
                findings.append(
                    StaticFinding(
                        tool="multilang-sast",
                        rule_id="ML-JS-005",
                        cwe_id="CWE-1321",
                        severity=SeverityLevel.HIGH,
                        line_number=idx,
                        message="Potential JavaScript Prototype Pollution via __proto__ or constructor.prototype access.",
                    )
                )

            # CWE-22: Path traversal in fs.readFile / sendFile
            if (
                re.search(r"\b(?:readFile|readFileSync|sendFile)\s*\(", line)
                and ("path.join(" in line or "${" in line or "+" in line)
                and "startsWith(" not in code
            ):
                findings.append(
                    StaticFinding(
                        tool="multilang-sast",
                        rule_id="ML-JS-006",
                        cwe_id="CWE-22",
                        severity=SeverityLevel.HIGH,
                        line_number=idx,
                        message="Potential Path Traversal in file read/send without canonical path containment check.",
                    )
                )

            # CWE-798: Hardcoded secret
            sec_match = _JS_SECRET_ASSIGN_RE.search(line)
            if sec_match and not _is_safe_placeholder(sec_match.group(2)):
                findings.append(
                    StaticFinding(
                        tool="multilang-sast",
                        rule_id="ML-JS-007",
                        cwe_id="CWE-798",
                        severity=SeverityLevel.HIGH,
                        line_number=idx,
                        message=f"Hardcoded secret detected in '{sec_match.group(1)}'; load via process.env instead.",
                    )
                )
            elif _KNOWN_SECRET_PREFIX_RE.search(line):
                findings.append(
                    StaticFinding(
                        tool="multilang-sast",
                        rule_id="ML-JS-007",
                        cwe_id="CWE-798",
                        severity=SeverityLevel.CRITICAL,
                        line_number=idx,
                        message="Hardcoded API key or private key token detected in source code.",
                    )
                )

        return findings

    def _scan_sql(self, code: str) -> list[StaticFinding]:
        findings: list[StaticFinding] = []
        for idx, line in enumerate(code.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("--"):
                continue

            if re.search(
                r"(?i)(?:\bEXEC(?:UTE)?\s+IMMEDIATE\b|\bEXEC\s*\(|\bsp_executesql\b)",
                line,
            ) and ("+" in line or "||" in line):
                findings.append(
                    StaticFinding(
                        tool="multilang-sast",
                        rule_id="ML-SQL-001",
                        cwe_id="CWE-89",
                        severity=SeverityLevel.CRITICAL,
                        line_number=idx,
                        message="Dynamic SQL execution with string concatenation enables SQL Injection.",
                    )
                )

            if re.search(r"(?i)\bGRANT\s+ALL\b", line) or re.search(
                r"(?i)\bTO\s+PUBLIC\b", line
            ):
                findings.append(
                    StaticFinding(
                        tool="multilang-sast",
                        rule_id="ML-SQL-002",
                        cwe_id="CWE-269",
                        severity=SeverityLevel.HIGH,
                        line_number=idx,
                        message="Excessive SQL privilege grant (GRANT ALL / TO PUBLIC) violates least privilege.",
                    )
                )

            sql_pw_match = re.search(
                r"""(?i)\b(?:IDENTIFIED\s+BY|WITH\s+PASSWORD\s*=?\s*)\s*['"]([^'"]{4,})['"]""",
                line,
            )
            if sql_pw_match and not _is_safe_placeholder(sql_pw_match.group(1)):
                findings.append(
                    StaticFinding(
                        tool="multilang-sast",
                        rule_id="ML-SQL-003",
                        cwe_id="CWE-798",
                        severity=SeverityLevel.HIGH,
                        line_number=idx,
                        message="Hardcoded database password found in SQL script.",
                    )
                )

        return findings

    def _scan_dockerfile(self, code: str) -> list[StaticFinding]:
        findings: list[StaticFinding] = []
        lines = code.splitlines()
        from_line = 1
        has_non_root_user = False

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            if re.match(r"(?i)^FROM\s+", stripped):
                from_line = idx
                if re.search(r"(?i):latest(?:\s|$)", stripped):
                    findings.append(
                        StaticFinding(
                            tool="multilang-sast",
                            rule_id="ML-DF-004",
                            cwe_id="CWE-829",
                            severity=SeverityLevel.MEDIUM,
                            line_number=idx,
                            message="Unpinned ':latest' base image reduces build reproducibility and supply-chain integrity.",
                        )
                    )

            user_match = re.match(r"(?i)^USER\s+(\S+)", stripped)
            if user_match:
                user_val = user_match.group(1).lower()
                if user_val in ("root", "0", "0:0"):
                    findings.append(
                        StaticFinding(
                            tool="multilang-sast",
                            rule_id="ML-DF-001",
                            cwe_id="CWE-250",
                            severity=SeverityLevel.HIGH,
                            line_number=idx,
                            message="Container explicitly runs as root (USER root); switch to a dedicated non-root user.",
                        )
                    )
                else:
                    has_non_root_user = True

            env_match = re.match(r"(?i)^(?:ENV|ARG)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|\s+)\s*(.+)$", stripped)
            if env_match:
                key, val = env_match.group(1), env_match.group(2)
                if (_SECRET_KEY_NAME_RE.search(key) and not _is_safe_placeholder(val)) or _KNOWN_SECRET_PREFIX_RE.search(val):
                    findings.append(
                        StaticFinding(
                            tool="multilang-sast",
                            rule_id="ML-DF-002",
                            cwe_id="CWE-798",
                            severity=SeverityLevel.CRITICAL,
                            line_number=idx,
                            message=f"Hardcoded secret baked into Dockerfile layer via {key}; use runtime secrets instead.",
                        )
                    )

            if re.search(r"(?i)(?:curl|wget)[^|\n]+\|\s*(?:sh|bash)\b", stripped):
                findings.append(
                    StaticFinding(
                        tool="multilang-sast",
                        rule_id="ML-DF-003",
                        cwe_id="CWE-829",
                        severity=SeverityLevel.CRITICAL,
                        line_number=idx,
                        message="Untrusted remote script piped directly into shell (curl/wget | sh).",
                    )
                )

            if re.match(r"(?i)^ADD\s+https?://", stripped):
                findings.append(
                    StaticFinding(
                        tool="multilang-sast",
                        rule_id="ML-DF-004",
                        cwe_id="CWE-829",
                        severity=SeverityLevel.MEDIUM,
                        line_number=idx,
                        message="Remote URL fetched with ADD without checksum verification; prefer verified downloads.",
                    )
                )

        if not has_non_root_user and not any(f.rule_id == "ML-DF-001" for f in findings):
            findings.append(
                StaticFinding(
                    tool="multilang-sast",
                    rule_id="ML-DF-001",
                    cwe_id="CWE-250",
                    severity=SeverityLevel.HIGH,
                    line_number=from_line,
                    message="Dockerfile lacks a non-root USER instruction; container defaults to root privileges.",
                )
            )

        return findings

    def _scan_dotenv(self, code: str) -> list[StaticFinding]:
        findings: list[StaticFinding] = []
        for idx, line in enumerate(code.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            match = _ENV_LINE_RE.match(line)
            if not match:
                continue
            key, raw_val = match.group(1), match.group(2).strip()
            # Strip trailing inline comments outside quotes
            if " #" in raw_val and not raw_val.startswith(('"', "'")):
                raw_val = raw_val.split(" #", 1)[0].strip()

            conn_match = _CONN_STR_CREDS_RE.search(raw_val)
            if conn_match and not _is_safe_placeholder(conn_match.group(1)):
                findings.append(
                    StaticFinding(
                        tool="multilang-sast",
                        rule_id="ML-ENV-001",
                        cwe_id="CWE-798",
                        severity=SeverityLevel.CRITICAL,
                        line_number=idx,
                        message=f"Database connection string in '{key}' contains embedded plaintext credentials.",
                    )
                )
            elif (
                (_SECRET_KEY_NAME_RE.search(key) and not _is_safe_placeholder(raw_val))
                or _KNOWN_SECRET_PREFIX_RE.search(raw_val)
            ):
                findings.append(
                    StaticFinding(
                        tool="multilang-sast",
                        rule_id="ML-ENV-001",
                        cwe_id="CWE-798",
                        severity=SeverityLevel.CRITICAL,
                        line_number=idx,
                        message=f"Committed secret credential in '{key}'; replace with placeholder and inject via secret manager.",
                    )
                )

            low_key = key.lower()
            low_val = raw_val.strip('"').strip("'").lower()
            if (low_key in ("debug", "flask_debug", "django_debug") and low_val in ("true", "1", "yes")) or (
                low_key == "node_tls_reject_unauthorized" and low_val == "0"
            ) or (low_key in ("verify_ssl", "ssl_verify") and low_val in ("false", "0")):
                findings.append(
                    StaticFinding(
                        tool="multilang-sast",
                        rule_id="ML-ENV-002",
                        cwe_id="CWE-489",
                        severity=SeverityLevel.MEDIUM,
                        line_number=idx,
                        message=f"Insecure runtime configuration '{key}={raw_val}' exposes debug details or disables TLS verification.",
                    )
                )

        return findings

    def _scan_yaml_json(self, code: str, lang: CodeLanguage) -> list[StaticFinding]:
        findings: list[StaticFinding] = []
        for idx, line in enumerate(code.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            # Hardcoded secrets in YAML or JSON key/value
            kv_match = re.search(
                r"""["']?([A-Za-z0-9_.-]*(?:api_?key|secret|password|passwd|token|private_?key|database_?url)[A-Za-z0-9_.-]*)["']?\s*:\s*["']?([^"',\}\]\r\n]+)["']?""",
                line,
                flags=re.IGNORECASE,
            )
            if kv_match and not _is_safe_placeholder(kv_match.group(2)):
                findings.append(
                    StaticFinding(
                        tool="multilang-sast",
                        rule_id="ML-CFG-001",
                        cwe_id="CWE-798",
                        severity=SeverityLevel.CRITICAL,
                        line_number=idx,
                        message=f"Hardcoded credential in {lang.value.upper()} key '{kv_match.group(1)}'.",
                    )
                )
            elif _KNOWN_SECRET_PREFIX_RE.search(line):
                findings.append(
                    StaticFinding(
                        tool="multilang-sast",
                        rule_id="ML-CFG-001",
                        cwe_id="CWE-798",
                        severity=SeverityLevel.CRITICAL,
                        line_number=idx,
                        message=f"Hardcoded API key or secret token detected in {lang.value.upper()} config.",
                    )
                )

            if re.search(
                r"""(?i)["']?(?:privileged|allowPrivilegeEscalation|hostNetwork)["']?\s*:\s*true\b""",
                line,
            ) or re.search(r"""(?i)["']?runAsUser["']?\s*:\s*0\b""", line):
                findings.append(
                    StaticFinding(
                        tool="multilang-sast",
                        rule_id="ML-CFG-002",
                        cwe_id="CWE-250",
                        severity=SeverityLevel.HIGH,
                        line_number=idx,
                        message="Privileged container or root execution configuration detected.",
                    )
                )

            if re.search(
                r"""(?i)["']?(?:verify|ssl|verify_ssl|rejectUnauthorized)["']?\s*:\s*false\b""",
                line,
            ) or re.search(
                r"""(?i)["']?insecureSkipVerify["']?\s*:\s*true\b""", line
            ) or re.search(
                r"""(?i)["']?(?:allowAllOrigins|allowedOrigins|cors_origin)["']?\s*:\s*["']\*["']""",
                line,
            ):
                findings.append(
                    StaticFinding(
                        tool="multilang-sast",
                        rule_id="ML-CFG-003",
                        cwe_id="CWE-295",
                        severity=SeverityLevel.HIGH,
                        line_number=idx,
                        message="TLS verification disabled or wildcard CORS policy configured.",
                    )
                )

            if re.search(r"""(?i)["']?debug["']?\s*:\s*true\b""", line):
                findings.append(
                    StaticFinding(
                        tool="multilang-sast",
                        rule_id="ML-CFG-004",
                        cwe_id="CWE-489",
                        severity=SeverityLevel.MEDIUM,
                        line_number=idx,
                        message="Debug mode enabled in configuration file.",
                    )
                )

        return findings

    def _scan_cpp(self, code: str) -> list[StaticFinding]:
        """Scan C/C++ source for Buffer Overflow (CWE-120), Format String (CWE-134), and Command Injection (CWE-78)."""
        findings: list[StaticFinding] = []
        in_block_comment = False

        for idx, line in enumerate(code.splitlines(), start=1):
            stripped = line.strip()
            if in_block_comment:
                if "*/" in stripped:
                    in_block_comment = False
                continue
            if stripped.startswith("/*"):
                if "*/" not in stripped:
                    in_block_comment = True
                continue
            if not stripped or stripped.startswith("//"):
                continue

            # Strip trailing line comments before matching sinks
            code_part = line.split("//", 1)[0]

            # CWE-120: Classic Buffer Copy without Checking Size of Input
            unsafe_buf = re.search(
                r"\b(gets|strcpy|strcat|sprintf|vsprintf)\s*\(",
                code_part,
            )
            unsafe_scanf = re.search(
                r'\b(?:s?scanf)\s*\([^;]*%s',
                code_part,
            )
            if unsafe_buf:
                fn = unsafe_buf.group(1)
                findings.append(
                    StaticFinding(
                        tool="multilang-sast",
                        rule_id="ML-CPP-001",
                        cwe_id="CWE-120",
                        severity=SeverityLevel.CRITICAL,
                        line_number=idx,
                        message=f"Unbounded buffer operation '{fn}()' can trigger stack/heap buffer overflow; use bounded fgets()/snprintf()/strncat().",
                    )
                )
            elif unsafe_scanf:
                findings.append(
                    StaticFinding(
                        tool="multilang-sast",
                        rule_id="ML-CPP-001",
                        cwe_id="CWE-120",
                        severity=SeverityLevel.CRITICAL,
                        line_number=idx,
                        message="Unbounded '%s' format specifier in scanf/sscanf can overflow target buffer; specify explicit width limit.",
                    )
                )

            # CWE-134: Uncontrolled Format String (e.g., printf(user_input))
            if re.search(r'\bprintf\s*\(\s*[A-Za-z_][A-Za-z0-9_\[\]\->.]*\s*\)', code_part):
                findings.append(
                    StaticFinding(
                        tool="multilang-sast",
                        rule_id="ML-CPP-002",
                        cwe_id="CWE-134",
                        severity=SeverityLevel.HIGH,
                        line_number=idx,
                        message="Uncontrolled format string in printf(var); pass a constant format string such as printf(\"%s\", var).",
                    )
                )

            # CWE-78: OS Command Injection via system() / popen()
            if re.search(r"\b(?:system|popen)\s*\(", code_part):
                findings.append(
                    StaticFinding(
                        tool="multilang-sast",
                        rule_id="ML-CPP-003",
                        cwe_id="CWE-78",
                        severity=SeverityLevel.CRITICAL,
                        line_number=idx,
                        message="Dangerous shell execution via system()/popen(); avoid shell invocation or use execve() with validated arguments.",
                    )
                )

        return findings
