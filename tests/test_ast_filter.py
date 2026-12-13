"""Unit and negative tests for ASTFilter (Input SAST + Output OWASP LLM09 Validation)."""

from __future__ import annotations

from app.security.ast_filter import ASTFilter


def test_input_detects_django_raw_sqli() -> None:
    af = ASTFilter()
    code = (
        "def find(username):\n"
        "    return User.objects.raw(f\"SELECT * FROM auth_user WHERE username='{username}'\")\n"
    )
    findings = af.inspect_input(code)
    assert any(f.cwe_id == "CWE-89" for f in findings)


def test_input_detects_command_injection_and_shell_true() -> None:
    af = ASTFilter()
    code = (
        "import os, subprocess\n"
        "def run(h):\n"
        "    os.system('ping ' + h)\n"
        "    subprocess.run(f'ping {h}', shell=True)\n"
    )
    findings = af.inspect_input(code)
    cwe_78 = [f for f in findings if f.cwe_id == "CWE-78"]
    assert len(cwe_78) >= 2


def test_input_detects_xss_path_traversal_idor_secrets_eval_pickle() -> None:
    af = ASTFilter()
    code = (
        "import os, pickle\n"
        "API_KEY = 'sk_live_hardcoded_secret_value'\n"
        "def bad_xss(name):\n"
        "    return f'<h1>{name}</h1>'\n"
        "def bad_path(base, f):\n"
        "    return open(os.path.join(base, f)).read()\n"
        "def bad_idor(inv_id):\n"
        "    return Invoice.objects.get(id=inv_id)\n"
        "def bad_eval(x):\n"
        "    return eval(x)\n"
        "def bad_pickle(b):\n"
        "    return pickle.loads(b)\n"
    )
    cwes = {f.cwe_id for f in af.inspect_input(code)}
    assert {"CWE-798", "CWE-79", "CWE-22", "CWE-639", "CWE-95", "CWE-502"}.issubset(cwes)


def test_input_clean_code_has_zero_findings() -> None:
    af = ASTFilter()
    code = (
        "from pathlib import Path\n"
        "import html\n"
        "def safe_read(base_dir: str, name: str) -> str:\n"
        "    base = Path(base_dir).resolve()\n"
        "    target = (base / name).resolve()\n"
        "    if base not in target.parents:\n"
        "        raise ValueError('blocked')\n"
        "    return html.escape(target.read_text(encoding='utf-8'))\n"
        "def safe_idor(request, inv_id: int):\n"
        "    return Invoice.objects.get(id=inv_id, owner=request.user)\n"
    )
    assert af.inspect_input(code) == []


def test_input_syntax_error_handled_safely() -> None:
    af = ASTFilter()
    findings = af.inspect_input("def broken(:\n    pass")
    assert len(findings) == 1
    assert findings[0].rule_id == "AST-SYNTAX"


def test_validate_patch_allows_clean_stdlib_patch() -> None:
    af = ASTFilter()
    patch = "import html\nfrom pathlib import Path\n\ndef ok(x: str) -> str:\n    return html.escape(x)\n"
    res = af.validate_patch(patch)
    assert res.ast_valid is True
    assert res.syntax_error is None
    assert "html" in res.imported_modules
    assert res.flagged_imports == []
    assert res.dangerous_calls == []


def test_validate_patch_flags_hallucinated_package_owasp_llm09() -> None:
    af = ASTFilter()
    patch = "import crypto_secure_v2\nfrom phantom_guard import sanitize\n\ndef f(x):\n    return sanitize(x)\n"
    res = af.validate_patch(patch)
    assert res.ast_valid is True
    assert "crypto_secure_v2" in res.flagged_imports
    assert "phantom_guard" in res.flagged_imports


def test_validate_patch_flags_syntax_error() -> None:
    af = ASTFilter()
    res = af.validate_patch("def bad_syntax(:\n    return 1")
    assert res.ast_valid is False
    assert res.syntax_error is not None


def test_validate_patch_flags_lingering_dangerous_calls() -> None:
    af = ASTFilter()
    patch = (
        "import os, pickle, subprocess\n"
        "def run(c, b):\n"
        "    eval(c)\n"
        "    os.system(c)\n"
        "    pickle.loads(b)\n"
        "    return subprocess.run(c, shell=True)\n"
    )
    res = af.validate_patch(patch)
    assert res.ast_valid is True
    assert "eval" in res.dangerous_calls
    assert "os.system" in res.dangerous_calls
    assert "pickle.loads" in res.dangerous_calls
    assert "subprocess.run(shell=True)" in res.dangerous_calls


def test_ast_filter_extra_packages_sqli_var_annassign_and_from_import_alias() -> None:
    af = ASTFilter(extra_allowed_packages={"my_internal_sec"})
    code = (
        "API_TOKEN: str = 'sk_live_annotated_secret_999'\n"
        "def bad_var_sql(cursor, uid):\n"
        "    query = 'SELECT * FROM users WHERE id = {}'.format(uid)\n"
        "    cursor.execute(query)\n"
        "def bad_mark_safe(x):\n"
        "    return mark_safe(x)\n"
        "def indirect_call(arr):\n"
        "    return arr[0]()\n"
    )
    findings = af.inspect_input(code)
    rules = {f.rule_id for f in findings}
    assert "AST-HARDCODED-SECRET" in rules
    assert "AST-SQLI-VAR" in rules
    assert "AST-XSS" in rules

    patch_res = af.validate_patch(
        "import my_internal_sec\n"
        "from os import system\n"
        "def run(c):\n"
        "    return system(c)\n"
    )
    assert patch_res.ast_valid is True
    assert patch_res.flagged_imports == []
    assert "os.system" in patch_res.dangerous_calls
