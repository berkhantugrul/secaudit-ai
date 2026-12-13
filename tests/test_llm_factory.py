"""Tests for LLMClientFactory, dynamic BYOK config, SecretStr masking, httpx clients, and MockLLMClient."""

from __future__ import annotations

import json
import httpx
import pytest
from pydantic import SecretStr

from app.config import Settings
from app.llm.client import (
    GeminiLLMClient,
    LLMClientError,
    LLMClientFactory,
    MockLLMClient,
    OllamaLLMClient,
    OpenAILLMClient,
    _parse_structured_output,
    _redact_secret,
)
from app.schemas.audit_dto import LLMConfig, LLMProvider, SeverityLevel, StaticFinding


SAMPLE_VALID_PAYLOAD = json.dumps(
    {
        "summary": "Detected SQL Injection.",
        "vulnerabilities": [
            {
                "cwe_id": "CWE-89",
                "owasp_category": "A03:2021-Injection",
                "severity": "CRITICAL",
                "line_number": 2,
                "title": "SQL Injection",
                "explanation": "Interpolated query.",
                "poc_scenario": "Passing ' OR '1'='1' bypasses auth.",
            }
        ],
        "patched_code": "def safe(cur, uid):\n    cur.execute('SELECT * FROM users WHERE id = ?', (uid,))\n",
        "patch_explanation": "Parameterized SQL query.",
    }
)


def test_factory_defaults_to_mock_when_config_none() -> None:
    settings = Settings(SECAUDIT_LLM_PROVIDER="mock", SECAUDIT_LLM_MODEL="mock-v1")
    client = LLMClientFactory().create(None, settings)
    assert isinstance(client, MockLLMClient)
    assert client.provider_name == "mock"
    assert client.model_name == "mock-v1"


def test_factory_runtime_byok_overrides_env() -> None:
    settings = Settings(SECAUDIT_LLM_PROVIDER="mock", GEMINI_API_KEY="env-secret-key")
    cfg = LLMConfig(
        provider=LLMProvider.GEMINI,
        model="gemini-2.5-pro",
        api_key=SecretStr("runtime-ui-secret-key"),
        temperature=0.2,
    )
    # SecretStr must never expose plaintext in repr/str
    assert "runtime-ui-secret-key" not in repr(cfg)

    client = LLMClientFactory().create(cfg, settings)
    assert isinstance(client, GeminiLLMClient)
    assert client.provider_name == "gemini"
    assert client.model_name == "gemini-2.5-pro"
    assert client.temperature == 0.2


def test_factory_falls_back_to_env_api_key() -> None:
    settings = Settings(OPENAI_API_KEY="sk-env-fallback-key")
    cfg = LLMConfig(provider=LLMProvider.OPENAI, model="gpt-4o-mini")
    client = LLMClientFactory().create(cfg, settings)
    assert isinstance(client, OpenAILLMClient)
    assert client.provider_name == "openai"


def test_factory_raises_when_cloud_api_key_or_base_url_missing() -> None:
    settings = Settings(
        GEMINI_API_KEY=None,
        OPENAI_API_KEY=None,
        OPENAI_COMPATIBLE_API_KEY=None,
        OPENAI_COMPATIBLE_BASE_URL="",
    )
    factory = LLMClientFactory()
    with pytest.raises(ValueError, match="Gemini API key"):
        factory.create(LLMConfig(provider=LLMProvider.GEMINI), settings)
    with pytest.raises(ValueError, match="OpenAI API key"):
        factory.create(LLMConfig(provider=LLMProvider.OPENAI), settings)
    with pytest.raises(ValueError, match="Base URL is required"):
        factory.create(LLMConfig(provider=LLMProvider.OPENAI_COMPATIBLE), settings)
    with pytest.raises(ValueError, match="API key is required"):
        factory.create(
            LLMConfig(
                provider=LLMProvider.OPENAI_COMPATIBLE,
                base_url="https://openrouter.ai/api/v1",
            ),
            settings,
        )


def test_factory_supports_ollama_and_openai_compatible() -> None:
    settings = Settings(OLLAMA_BASE_URL="http://127.0.0.1:11434")
    factory = LLMClientFactory()

    ollama = factory.create(
        LLMConfig(provider=LLMProvider.OLLAMA, model="qwen2.5-coder:7b"), settings
    )
    assert isinstance(ollama, OllamaLLMClient)
    assert ollama.provider_name == "ollama"

    compat = factory.create(
        LLMConfig(
            provider=LLMProvider.OPENAI_COMPATIBLE,
            model="meta-llama/llama-3.3-70b",
            api_key=SecretStr("or-key"),
            base_url="https://openrouter.ai/api/v1",
        ),
        settings,
    )
    assert isinstance(compat, OpenAILLMClient)
    assert compat.provider_name == "openai_compatible"


def test_parse_structured_output_handles_fences_prose_and_garbage() -> None:
    valid_json = json.dumps(
        {
            "summary": "Clean",
            "vulnerabilities": [],
            "patched_code": "x = 1\n",
            "patch_explanation": "No change",
        }
    )
    parsed = _parse_structured_output(f"```json\n{valid_json}\n```")
    assert parsed.summary == "Clean"

    # Leading/trailing prose around valid JSON object
    parsed_prose = _parse_structured_output(f"Analysis result:\n{valid_json}\nDone.")
    assert parsed_prose.patched_code == "x = 1\n"

    # Invalid JSON inside braces still raises LLMClientError
    with pytest.raises(LLMClientError):
        _parse_structured_output("prefix {not: valid json} suffix")

    with pytest.raises(LLMClientError):
        _parse_structured_output("not valid json at all")

    assert _redact_secret("hello", "") == "hello"
    assert _redact_secret("key=SECRET_123", "SECRET_123") == "key=***"


@pytest.mark.asyncio
async def test_gemini_client_mock_transport_success_and_secret_redaction() -> None:
    captured_headers: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured_headers.update(dict(request.headers))
        assert request.url.path.endswith("/models/gemini-2.5-flash:generateContent")
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {"content": {"parts": [{"text": SAMPLE_VALID_PAYLOAD}]}}
                ]
            },
        )

    client = GeminiLLMClient(
        api_key="AIza_SUPER_SECRET_KEY",
        model="gemini-2.5-flash",
        transport=httpx.MockTransport(handler),
    )
    out = await client.analyze_and_patch("sys", "usr")
    assert captured_headers.get("x-goog-api-key") == "AIza_SUPER_SECRET_KEY"
    assert out.vulnerabilities[0].cwe_id == "CWE-89"

    # HTTP 401 error redacts secret
    err_client = GeminiLLMClient(
        api_key="AIza_SUPER_SECRET_KEY",
        transport=httpx.MockTransport(
            lambda req: httpx.Response(401, text="Invalid key AIza_SUPER_SECRET_KEY")
        ),
    )
    with pytest.raises(LLMClientError) as exc_info:
        await err_client.analyze_and_patch("sys", "usr")
    assert "401" in str(exc_info.value)
    assert "AIza_SUPER_SECRET_KEY" not in str(exc_info.value)

    # Transport exception redacts secret
    def _raise_conn(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("failed with AIza_SUPER_SECRET_KEY")

    conn_client = GeminiLLMClient(
        api_key="AIza_SUPER_SECRET_KEY",
        transport=httpx.MockTransport(_raise_conn),
    )
    with pytest.raises(LLMClientError) as conn_exc:
        await conn_client.analyze_and_patch("sys", "usr")
    assert "AIza_SUPER_SECRET_KEY" not in str(conn_exc.value)


@pytest.mark.asyncio
async def test_openai_client_mock_transport_success_and_errors() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["authorization"] == "Bearer sk-test-secret-999"
        assert request.url.path.endswith("/chat/completions")
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": SAMPLE_VALID_PAYLOAD}}]},
        )

    client = OpenAILLMClient(
        api_key="sk-test-secret-999",
        model="gpt-4o-mini",
        transport=httpx.MockTransport(handler),
    )
    out = await client.analyze_and_patch("sys", "usr")
    assert len(out.vulnerabilities) == 1

    # HTTP 429 error redacts secret
    err_client = OpenAILLMClient(
        api_key="sk-test-secret-999",
        provider_label="openai_compatible",
        transport=httpx.MockTransport(
            lambda req: httpx.Response(429, text="Rate limit for sk-test-secret-999")
        ),
    )
    with pytest.raises(LLMClientError) as exc_info:
        await err_client.analyze_and_patch("sys", "usr")
    assert "429" in str(exc_info.value)
    assert "sk-test-secret-999" not in str(exc_info.value)

    # Unexpected payload error
    bad_client = OpenAILLMClient(
        api_key="sk-test-secret-999",
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"unexpected": []})),
    )
    with pytest.raises(LLMClientError):
        await bad_client.analyze_and_patch("sys", "usr")


@pytest.mark.asyncio
async def test_ollama_client_mock_transport_success_and_errors() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/chat"
        body = json.loads(request.content.decode("utf-8"))
        assert body["stream"] is False
        assert "properties" in body["format"]
        return httpx.Response(
            200,
            json={"message": {"content": SAMPLE_VALID_PAYLOAD}},
        )

    client = OllamaLLMClient(
        model="qwen2.5-coder:7b",
        base_url="http://localhost:11434",
        transport=httpx.MockTransport(handler),
    )
    out = await client.analyze_and_patch("sys", "usr")
    assert out.vulnerabilities[0].cwe_id == "CWE-89"

    # HTTP 500 error
    err_client = OllamaLLMClient(
        transport=httpx.MockTransport(lambda req: httpx.Response(500, text="model not loaded")),
    )
    with pytest.raises(LLMClientError, match="Ollama API error"):
        await err_client.analyze_and_patch("sys", "usr")

    # Connection error
    def _fail(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    conn_client = OllamaLLMClient(transport=httpx.MockTransport(_fail))
    with pytest.raises(LLMClientError, match="Ollama request failed"):
        await conn_client.analyze_and_patch("sys", "usr")


@pytest.mark.asyncio
async def test_mock_llm_client_remediates_all_cwe_categories() -> None:
    client = MockLLMClient()

    def _sf(cwe: str, line: int = 2) -> list[StaticFinding]:
        return [
            StaticFinding(
                tool="ast",
                rule_id=f"AST-{cwe}",
                cwe_id=cwe,
                severity=SeverityLevel.HIGH,
                line_number=line,
                message="finding",
            )
        ]

    # SQLi variants (f-string, concat, .format, %, fallback)
    for snippet in (
        'def f(c, u):\n    c.execute(f"SELECT * FROM users WHERE id = \'{u}\'")\n',
        'def f(c, u):\n    c.execute("SELECT * FROM orders WHERE id = \'" + u + "\'")\n',
        'def f(c, u):\n    c.execute("SELECT * FROM products WHERE name = \'{}\'".format(u))\n',
        'def f(c, u):\n    c.execute("SELECT * FROM users WHERE email = \'%s\'" % u)\n',
        'def f(c, q):\n    c.execute(q)\n',
    ):
        res = await client.analyze_and_patch("", "", code=snippet, static_findings=_sf("CWE-89"))
        assert "?" in res.patched_code

    # Command injection variants (os.system, os.popen, shell=True)
    res_sys = await client.analyze_and_patch(
        "", "", code="import os\ndef f(host):\n    os.system(f'ping {host}')\n", static_findings=_sf("CWE-78")
    )
    assert "shell=False" in res_sys.patched_code

    res_popen = await client.analyze_and_patch(
        "", "", code="import os\ndef f(folder):\n    return os.popen('ls ' + folder).read()\n", static_findings=_sf("CWE-78")
    )
    assert "subprocess.run" in res_popen.patched_code

    res_shell = await client.analyze_and_patch(
        "", "", code="import subprocess\ndef f(host):\n    return subprocess.run(f'ping {host}', shell=True)\n", static_findings=_sf("CWE-78")
    )
    assert "shell=False" in res_shell.patched_code

    # Path traversal (2-arg and 1-arg)
    res_p2 = await client.analyze_and_patch(
        "", "", code="import os\ndef read_log(base_dir: str, fname: str):\n    return open(os.path.join(base_dir, fname)).read()\n", static_findings=_sf("CWE-22")
    )
    assert "def read_log(base_dir: str, fname: str)" in res_p2.patched_code

    res_p1 = await client.analyze_and_patch(
        "", "", code="def read_doc(name: str):\n    return open(f'/var/app/{name}').read()\n", static_findings=_sf("CWE-22")
    )
    assert "def read_doc(name: str)" in res_p1.patched_code

    # IDOR (.objects.get + .query.get)
    res_idor = await client.analyze_and_patch(
        "", "", code="def get_doc(doc_id: int):\n    return Document.query.get(doc_id)\n", static_findings=_sf("CWE-639")
    )
    assert "owner=request.user" in res_idor.patched_code

    # eval/exec, pickle, hardcoded secrets
    res_eval = await client.analyze_and_patch(
        "", "", code="def calc(expr):\n    return eval(expr)\n", static_findings=_sf("CWE-95")
    )
    assert "ast.literal_eval" in res_eval.patched_code

    res_pickle = await client.analyze_and_patch(
        "", "", code="import pickle\ndef load(b):\n    return pickle.loads(b)\n", static_findings=_sf("CWE-502")
    )
    assert "json.loads" in res_pickle.patched_code

    res_secret = await client.analyze_and_patch(
        "", "", code='API_KEY = "super_secret_token"\n', static_findings=_sf("CWE-798")
    )
    assert "os.environ.get" in res_secret.patched_code

    # Duplicate CWE signals deduplicated
    dup = await client.analyze_and_patch(
        "", "", code="def calc(x):\n    return eval(x)\n", static_findings=_sf("CWE-95") + _sf("CWE-95", 3)
    )
    assert len(dup.vulnerabilities) == 1
