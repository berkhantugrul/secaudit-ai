"""Provider-agnostic async LLM adapters and runtime LLMClientFactory (SOLID DIP/OCP/LSP)."""

from __future__ import annotations

import ast
import json
import re
from abc import ABC, abstractmethod
from typing import Any

import httpx

from app.config import Settings
from app.llm.prompts import PromptBuilder
from app.schemas.audit_dto import (
    DecisionAction,
    GuardrailAction,
    LLMAnalysisOutput,
    LLMConfig,
    LLMProvider,
    SeverityLevel,
    StaticFinding,
    SummarizeRequest,
    SummarizeResponse,
    VulnerabilityItem,
)


DEFAULT_MODELS: dict[LLMProvider, str] = {
    LLMProvider.GEMINI: "gemini-2.5-flash",
    LLMProvider.OPENAI: "gpt-4o-mini",
    LLMProvider.OLLAMA: "qwen2.5-coder:7b",
    LLMProvider.OPENAI_COMPATIBLE: "gpt-4o-mini",
    LLMProvider.MOCK: "mock-secaudit-v1",
}

DEFAULT_AUDIT_MAX_TOKENS = 4096
DEFAULT_SUMMARY_MAX_TOKENS = 2048
DEFAULT_CHAT_MAX_TOKENS = 2048
DEFAULT_CLASSIFIER_MAX_TOKENS = 1024


class LLMClientError(RuntimeError):
    """Raised when an upstream LLM call fails or returns invalid structured output."""


def _redact_secret(text: str, secret: str) -> str:
    if not secret:
        return text
    return text.replace(secret, "***")


def _strip_json_fences(raw_text: str) -> str:
    text = raw_text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text, flags=re.IGNORECASE)
        text = re.sub(r"\s*```$", "", text)
    return text.strip()


def _normalize_language(language: str) -> str:
    return (language.value if hasattr(language, "value") else str(language)).lower()


def _loads_lenient_json(text: str) -> Any:
    """Parse LLM JSON tolerating raw control chars in strings and trailing commas."""
    try:
        return json.loads(text, strict=False)
    except json.JSONDecodeError:
        repaired = re.sub(r",\s*([}\]])", r"\1", text)
        return json.loads(repaired, strict=False)


def _parse_structured_output(raw_text: str, language: str = "en") -> LLMAnalysisOutput:
    cleaned = _strip_json_fences(raw_text)
    try:
        data = _loads_lenient_json(cleaned)
        return LLMAnalysisOutput.model_validate(data)
    except Exception as exc:
        # Attempt substring extraction if model prefixed/suffixed prose
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end > start:
            try:
                data = _loads_lenient_json(cleaned[start : end + 1])
                return LLMAnalysisOutput.model_validate(data)
            except Exception:
                pass
        if _normalize_language(language) == "tr":
            raise LLMClientError(
                f"LLM çıktısı LLMAnalysisOutput DTO şemasına ayrıştırılamadı: {exc}"
            ) from exc
        raise LLMClientError(
            f"Failed to parse LLM output into LLMAnalysisOutput DTO: {exc}"
        ) from exc


def _parse_json_object(raw_text: str, language: str = "en") -> dict[str, Any]:
    cleaned = _strip_json_fences(raw_text)
    try:
        data = json.loads(cleaned)
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end > start:
        try:
            data = json.loads(cleaned[start : end + 1])
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    if _normalize_language(language) == "tr":
        raise LLMClientError("LLM çıktısı geçerli bir JSON nesnesine ayrıştırılamadı.")
    raise LLMClientError("Failed to parse LLM output into a valid JSON object.")


def _build_summarize_response(
    raw_text: str,
    provider: str,
    model: str,
    language: str = "en",
) -> SummarizeResponse:
    is_tr = _normalize_language(language) == "tr"
    data = _parse_json_object(raw_text, language=language)
    executive_summary = str(data.get("executive_summary", "")).strip()
    if not executive_summary:
        executive_summary = (
            "Güvenlik denetimi tamamlandı; ayrıntılar için bulgular ve yama sekmesini inceleyin."
            if is_tr
            else "Security audit completed; review findings and patch details for remediation."
        )
    raw_risk = str(data.get("risk_level", "MEDIUM")).strip().upper()
    valid_risks = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"}
    risk_level = raw_risk if raw_risk in valid_risks else "MEDIUM"

    raw_actions = data.get("priority_actions", [])
    if isinstance(raw_actions, str):
        priority_actions = [raw_actions.strip()] if raw_actions.strip() else []
    elif isinstance(raw_actions, list):
        priority_actions = [str(item).strip() for item in raw_actions if str(item).strip()]
    else:
        priority_actions = []

    return SummarizeResponse(
        executive_summary=executive_summary,
        risk_level=risk_level,
        priority_actions=priority_actions,
        provider_used=provider,
        model_used=model,
    )


def _parse_safety_classification(
    raw_text: str, language: str = "en"
) -> tuple[GuardrailAction, float, list[str], str]:
    is_tr = _normalize_language(language) == "tr"
    data = _parse_json_object(raw_text, language=language)
    raw_action = str(data.get("action", "WARN")).strip().upper()
    if raw_action in {"BLOCK", "DENY", "UNSAFE"}:
        action = GuardrailAction.BLOCK
        default_score = 0.92
    elif raw_action in {"ALLOW", "SAFE"}:
        action = GuardrailAction.ALLOW
        default_score = 0.05
    else:
        action = GuardrailAction.WARN
        default_score = 0.55

    try:
        risk_score = min(1.0, max(0.0, float(data.get("risk_score", default_score))))
    except (TypeError, ValueError):
        risk_score = default_score

    raw_cats = data.get("categories", [])
    if isinstance(raw_cats, str):
        categories = [raw_cats.strip()] if raw_cats.strip() else []
    elif isinstance(raw_cats, list):
        categories = [str(c).strip() for c in raw_cats if str(c).strip()]
    else:
        categories = []

    reason = str(data.get("reason", "")).strip()
    if not reason:
        reason = (
            f"Anlamsal LLM güvenlik sınıflandırması sonucu: {action.value}."
            if is_tr
            else f"Semantic LLM safety classification verdict: {action.value}."
        )
    return action, round(risk_score, 4), categories, reason


class BaseLLMClient(ABC):
    """Abstract interface for all SecAudit-AI LLM provider clients."""

    def __init__(self, model: str, temperature: float = 0.1, timeout: float = 45.0) -> None:
        self.model_name = model
        self.temperature = temperature
        self.timeout = timeout

    @property
    @abstractmethod
    def provider_name(self) -> str:
        """Canonical provider identifier."""

    @abstractmethod
    async def analyze_and_patch(
        self,
        system_prompt: str,
        user_prompt: str,
        code: str = "",
        static_findings: list[StaticFinding] | None = None,
        language: str = "en",
    ) -> LLMAnalysisOutput:
        """Execute structured security analysis and patch synthesis."""

    async def summarize_audit(self, request: SummarizeRequest) -> SummarizeResponse:
        """Generate a concise post-audit executive summary."""
        raise NotImplementedError("summarize_audit must be implemented by concrete LLM clients.")

    async def chat_reply(self, prompt: str, language: str = "en") -> str:
        """Generate a conversational security assistant reply for Guardrails Playground."""
        raise NotImplementedError("chat_reply must be implemented by concrete LLM clients.")

    async def classify_prompt_safety(
        self, prompt: str, language: str = "en"
    ) -> tuple[GuardrailAction, float, list[str], str]:
        """Classify prompt safety semantically as (action, risk_score, categories, reason)."""
        raise NotImplementedError(
            "classify_prompt_safety must be implemented by concrete LLM clients."
        )


class GeminiLLMClient(BaseLLMClient):
    """Async Google Gemini REST client using native JSON Schema structured outputs."""

    def __init__(
        self,
        api_key: str,
        model: str = DEFAULT_MODELS[LLMProvider.GEMINI],
        temperature: float = 0.1,
        base_url: str | None = None,
        timeout: float = 45.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        super().__init__(model=model, temperature=temperature, timeout=timeout)
        self._api_key = api_key
        self._base_url = (
            base_url.rstrip("/")
            if base_url
            else "https://generativelanguage.googleapis.com/v1beta"
        )
        self._transport = transport

    @property
    def provider_name(self) -> str:
        return LLMProvider.GEMINI.value

    async def _generate_raw(
        self,
        system_prompt: str,
        user_prompt: str,
        json_mode: bool = True,
        language: str = "en",
        max_output_tokens: int = DEFAULT_CHAT_MAX_TOKENS,
    ) -> str:
        lang = _normalize_language(language)
        url = f"{self._base_url}/models/{self.model_name}:generateContent"
        headers = {
            "x-goog-api-key": self._api_key,
            "Content-Type": "application/json",
        }
        gen_config: dict[str, Any] = {
            "temperature": self.temperature,
            "maxOutputTokens": max_output_tokens,
        }
        if json_mode:
            gen_config["responseMimeType"] = "application/json"
        payload: dict[str, Any] = {
            "system_instruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": gen_config,
        }
        try:
            async with httpx.AsyncClient(
                timeout=self.timeout, transport=self._transport
            ) as client:
                resp = await client.post(
                    url,
                    headers=headers,
                    json=payload,
                )
            if resp.status_code >= 400:
                safe_body = _redact_secret(resp.text[:300], self._api_key)
                if lang == "tr":
                    raise LLMClientError(
                        f"Gemini API hatası ({resp.status_code}): {safe_body}"
                    )
                raise LLMClientError(
                    f"Gemini API error ({resp.status_code}): {safe_body}"
                )
            body = resp.json()
            parts = body["candidates"][0]["content"]["parts"]
            text_chunks = [
                str(part["text"])
                for part in parts
                if isinstance(part, dict)
                and part.get("text") is not None
                and not part.get("thought")
            ]
            if not text_chunks:
                text_chunks = [
                    str(part["text"])
                    for part in parts
                    if isinstance(part, dict) and part.get("text") is not None
                ]
            if not text_chunks:
                raise ValueError("Gemini candidate returned no text parts.")
            return "".join(text_chunks)
        except LLMClientError:
            raise
        except Exception as exc:
            safe_err = _redact_secret(str(exc), self._api_key)
            if lang == "tr":
                raise LLMClientError(f"Gemini isteği başarısız oldu: {safe_err}") from exc
            raise LLMClientError(f"Gemini request failed: {safe_err}") from exc

    async def analyze_and_patch(
        self,
        system_prompt: str,
        user_prompt: str,
        code: str = "",
        static_findings: list[StaticFinding] | None = None,
        language: str = "en",
    ) -> LLMAnalysisOutput:
        lang = _normalize_language(language)
        text = await self._generate_raw(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            json_mode=True,
            language=lang,
            max_output_tokens=DEFAULT_AUDIT_MAX_TOKENS,
        )
        return _parse_structured_output(text, language=lang)

    async def summarize_audit(self, request: SummarizeRequest) -> SummarizeResponse:
        lang = _normalize_language(request.language)
        sys_p, usr_p = PromptBuilder.build_summary_prompt(request)
        text = await self._generate_raw(
            system_prompt=sys_p,
            user_prompt=usr_p,
            json_mode=True,
            language=lang,
            max_output_tokens=DEFAULT_SUMMARY_MAX_TOKENS,
        )
        return _build_summarize_response(
            text,
            provider=self.provider_name,
            model=self.model_name,
            language=lang,
        )

    async def chat_reply(self, prompt: str, language: str = "en") -> str:
        lang = _normalize_language(language)
        sys_p = PromptBuilder.build_chat_system_prompt(lang)
        text = await self._generate_raw(
            system_prompt=sys_p,
            user_prompt=prompt,
            json_mode=False,
            language=lang,
            max_output_tokens=DEFAULT_CHAT_MAX_TOKENS,
        )
        return text.strip()

    async def classify_prompt_safety(
        self, prompt: str, language: str = "en"
    ) -> tuple[GuardrailAction, float, list[str], str]:
        lang = _normalize_language(language)
        sys_p, usr_p = PromptBuilder.build_safety_classifier_prompt(prompt, language=lang)
        text = await self._generate_raw(
            system_prompt=sys_p,
            user_prompt=usr_p,
            json_mode=True,
            language=lang,
            max_output_tokens=DEFAULT_CLASSIFIER_MAX_TOKENS,
        )
        return _parse_safety_classification(text, language=lang)


class OpenAILLMClient(BaseLLMClient):
    """Async OpenAI / OpenAI-compatible Chat Completions client with JSON output."""

    def __init__(
        self,
        api_key: str,
        model: str = DEFAULT_MODELS[LLMProvider.OPENAI],
        temperature: float = 0.1,
        base_url: str | None = None,
        timeout: float = 45.0,
        provider_label: str = LLMProvider.OPENAI.value,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        super().__init__(model=model, temperature=temperature, timeout=timeout)
        self._api_key = api_key
        self._base_url = (
            base_url.rstrip("/") if base_url else "https://api.openai.com/v1"
        )
        self._provider_label = provider_label
        self._transport = transport

    @property
    def provider_name(self) -> str:
        return self._provider_label

    async def _chat_raw(
        self,
        system_prompt: str,
        user_prompt: str,
        json_mode: bool = True,
        language: str = "en",
        max_tokens: int = DEFAULT_CHAT_MAX_TOKENS,
    ) -> str:
        lang = _normalize_language(language)
        url = f"{self._base_url}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }
        payload: dict[str, Any] = {
            "model": self.model_name,
            "temperature": self.temperature,
            "max_tokens": max_tokens,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        if json_mode:
            payload["response_format"] = {"type": "json_object"}
        try:
            async with httpx.AsyncClient(
                timeout=self.timeout, transport=self._transport
            ) as client:
                resp = await client.post(url, headers=headers, json=payload)
            if resp.status_code >= 400:
                safe_body = _redact_secret(resp.text[:300], self._api_key)
                if lang == "tr":
                    raise LLMClientError(
                        f"{self._provider_label} API hatası ({resp.status_code}): {safe_body}"
                    )
                raise LLMClientError(
                    f"{self._provider_label} API error ({resp.status_code}): {safe_body}"
                )
            body = resp.json()
            return str(body["choices"][0]["message"]["content"])
        except LLMClientError:
            raise
        except Exception as exc:
            safe_err = _redact_secret(str(exc), self._api_key)
            if lang == "tr":
                raise LLMClientError(
                    f"{self._provider_label} isteği başarısız oldu: {safe_err}"
                ) from exc
            raise LLMClientError(
                f"{self._provider_label} request failed: {safe_err}"
            ) from exc

    async def analyze_and_patch(
        self,
        system_prompt: str,
        user_prompt: str,
        code: str = "",
        static_findings: list[StaticFinding] | None = None,
        language: str = "en",
    ) -> LLMAnalysisOutput:
        lang = _normalize_language(language)
        text = await self._chat_raw(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            json_mode=True,
            language=lang,
            max_tokens=DEFAULT_AUDIT_MAX_TOKENS,
        )
        return _parse_structured_output(text, language=lang)

    async def summarize_audit(self, request: SummarizeRequest) -> SummarizeResponse:
        lang = _normalize_language(request.language)
        sys_p, usr_p = PromptBuilder.build_summary_prompt(request)
        text = await self._chat_raw(
            system_prompt=sys_p,
            user_prompt=usr_p,
            json_mode=True,
            language=lang,
            max_tokens=DEFAULT_SUMMARY_MAX_TOKENS,
        )
        return _build_summarize_response(
            text,
            provider=self.provider_name,
            model=self.model_name,
            language=lang,
        )

    async def chat_reply(self, prompt: str, language: str = "en") -> str:
        lang = _normalize_language(language)
        sys_p = PromptBuilder.build_chat_system_prompt(lang)
        text = await self._chat_raw(
            system_prompt=sys_p,
            user_prompt=prompt,
            json_mode=False,
            language=lang,
            max_tokens=DEFAULT_CHAT_MAX_TOKENS,
        )
        return text.strip()

    async def classify_prompt_safety(
        self, prompt: str, language: str = "en"
    ) -> tuple[GuardrailAction, float, list[str], str]:
        lang = _normalize_language(language)
        sys_p, usr_p = PromptBuilder.build_safety_classifier_prompt(prompt, language=lang)
        text = await self._chat_raw(
            system_prompt=sys_p,
            user_prompt=usr_p,
            json_mode=True,
            language=lang,
            max_tokens=DEFAULT_CLASSIFIER_MAX_TOKENS,
        )
        return _parse_safety_classification(text, language=lang)


class OllamaLLMClient(BaseLLMClient):
    """Async local Ollama client using native JSON Schema / GBNF-constrained output."""

    def __init__(
        self,
        model: str = DEFAULT_MODELS[LLMProvider.OLLAMA],
        base_url: str = "http://localhost:11434",
        temperature: float = 0.1,
        timeout: float = 90.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        super().__init__(model=model, temperature=temperature, timeout=timeout)
        self._base_url = base_url.rstrip("/")
        self._transport = transport

    @property
    def provider_name(self) -> str:
        return LLMProvider.OLLAMA.value

    async def _ollama_raw(
        self,
        system_prompt: str,
        user_prompt: str,
        format_spec: Any = None,
        language: str = "en",
        num_predict: int = DEFAULT_CHAT_MAX_TOKENS,
    ) -> str:
        lang = _normalize_language(language)
        url = f"{self._base_url}/api/chat"
        payload: dict[str, Any] = {
            "model": self.model_name,
            "stream": False,
            "options": {
                "temperature": self.temperature,
                "num_predict": num_predict,
            },
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        if format_spec is not None:
            payload["format"] = format_spec
        try:
            async with httpx.AsyncClient(
                timeout=self.timeout, transport=self._transport
            ) as client:
                resp = await client.post(url, json=payload)
            if resp.status_code >= 400:
                if lang == "tr":
                    raise LLMClientError(
                        f"Ollama API hatası ({resp.status_code}): {resp.text[:300]}"
                    )
                raise LLMClientError(
                    f"Ollama API error ({resp.status_code}): {resp.text[:300]}"
                )
            body = resp.json()
            return str(body["message"]["content"])
        except LLMClientError:
            raise
        except Exception as exc:
            if lang == "tr":
                raise LLMClientError(
                    f"{self._base_url} adresindeki Ollama isteği başarısız oldu: {exc}"
                ) from exc
            raise LLMClientError(
                f"Ollama request failed at {self._base_url}: {exc}"
            ) from exc

    async def analyze_and_patch(
        self,
        system_prompt: str,
        user_prompt: str,
        code: str = "",
        static_findings: list[StaticFinding] | None = None,
        language: str = "en",
    ) -> LLMAnalysisOutput:
        lang = _normalize_language(language)
        text = await self._ollama_raw(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            format_spec=LLMAnalysisOutput.model_json_schema(),
            language=lang,
            num_predict=DEFAULT_AUDIT_MAX_TOKENS,
        )
        return _parse_structured_output(text, language=lang)

    async def summarize_audit(self, request: SummarizeRequest) -> SummarizeResponse:
        lang = _normalize_language(request.language)
        sys_p, usr_p = PromptBuilder.build_summary_prompt(request)
        text = await self._ollama_raw(
            system_prompt=sys_p,
            user_prompt=usr_p,
            format_spec="json",
            language=lang,
            num_predict=DEFAULT_SUMMARY_MAX_TOKENS,
        )
        return _build_summarize_response(
            text,
            provider=self.provider_name,
            model=self.model_name,
            language=lang,
        )

    async def chat_reply(self, prompt: str, language: str = "en") -> str:
        lang = _normalize_language(language)
        sys_p = PromptBuilder.build_chat_system_prompt(lang)
        text = await self._ollama_raw(
            system_prompt=sys_p,
            user_prompt=prompt,
            format_spec=None,
            language=lang,
            num_predict=DEFAULT_CHAT_MAX_TOKENS,
        )
        return text.strip()

    async def classify_prompt_safety(
        self, prompt: str, language: str = "en"
    ) -> tuple[GuardrailAction, float, list[str], str]:
        lang = _normalize_language(language)
        sys_p, usr_p = PromptBuilder.build_safety_classifier_prompt(prompt, language=lang)
        text = await self._ollama_raw(
            system_prompt=sys_p,
            user_prompt=usr_p,
            format_spec="json",
            language=lang,
            num_predict=DEFAULT_CLASSIFIER_MAX_TOKENS,
        )
        return _parse_safety_classification(text, language=lang)


class MockLLMClient(BaseLLMClient):
    """Deterministic offline LLM client for CI tests, benchmarks, and zero-key demos.

    Synthesizes realistic CWE/OWASP findings, PoC exploits, and syntactically valid
    Python patches based on static pre-scan signals and code patterns.
    """

    def __init__(
        self,
        model: str = DEFAULT_MODELS[LLMProvider.MOCK],
        temperature: float = 0.1,
    ) -> None:
        super().__init__(model=model, temperature=temperature)

    @property
    def provider_name(self) -> str:
        return LLMProvider.MOCK.value

    async def analyze_and_patch(
        self,
        system_prompt: str,
        user_prompt: str,
        code: str = "",
        static_findings: list[StaticFinding] | None = None,
        language: str = "en",
        filename: str = "snippet.py",
    ) -> LLMAnalysisOutput:
        from app.security.multilang_scanner import CodeLanguage, detect_code_language

        code_lang = detect_code_language(filename)
        if code_lang != CodeLanguage.PYTHON:
            return self._analyze_and_patch_non_python(
                code=code,
                filename=filename,
                code_lang=code_lang,
                static_findings=static_findings or [],
                is_tr=_normalize_language(language) == "tr",
            )

        is_tr = _normalize_language(language) == "tr"
        findings = static_findings or []
        vulns: list[VulnerabilityItem] = []
        seen_cwes: set[str] = set()
        patched = code
        patch_notes: list[str] = []

        # Helper to avoid duplicate CWE entries
        def add_vuln(
            cwe_id: str,
            owasp: str,
            severity: SeverityLevel,
            line: int,
            title: str,
            explanation: str,
            poc: str,
        ) -> None:
            if cwe_id in seen_cwes:
                return
            seen_cwes.add(cwe_id)
            vulns.append(
                VulnerabilityItem(
                    cwe_id=cwe_id,
                    owasp_category=owasp,
                    severity=severity,
                    line_number=max(1, line),
                    title=title,
                    explanation=explanation,
                    poc_scenario=poc,
                )
            )

        cwe_lines: dict[str, int] = {}
        for sf in findings:
            cwe_lines.setdefault(sf.cwe_id, sf.line_number)

        # In LLM-Only mode (static_findings is empty), inspect raw code patterns directly
        if not cwe_lines and code.strip():
            cwe_lines = self._inspect_code_patterns(code)

        # 1. SQL Injection (CWE-89) — including Django raw SQL -> parameterized ORM
        if "CWE-89" in cwe_lines:
            add_vuln(
                cwe_id="CWE-89",
                owasp="A03:2021-Injection",
                severity=SeverityLevel.CRITICAL,
                line=cwe_lines["CWE-89"],
                title=(
                    "Dinamik Sorgu Oluşturma Yoluyla SQL Enjeksiyonu (SQL Injection)"
                    if is_tr
                    else "SQL Injection via Dynamic Query Construction"
                ),
                explanation=(
                    "Güvenilmeyen kullanıcı girdisi doğrudan bir SQL sorgusuna birleştiriliyor veya f-string ile yerleştiriliyor."
                    if is_tr
                    else "Untrusted input is concatenated or interpolated directly into an SQL statement."
                ),
                poc=(
                    "username=\"' OR '1'='1' --\" girdisi gönderildiğinde WHERE filtresi aşılır ve tüm kayıtlar açığa çıkar."
                    if is_tr
                    else "Passing username=\"' OR '1'='1' --\" bypasses the WHERE filter and exposes all rows."
                ),
            )
            if ".objects.raw(" in patched:
                patched = re.sub(
                    r"(\w+)\.objects\.raw\([^\n]*\)",
                    r"\1.objects.filter(username=username)",
                    patched,
                )
                patch_notes.append(
                    "Django raw() SQL sorgusu parametreli ORM filter() çağrısına dönüştürüldü."
                    if is_tr
                    else "Converted Django raw() SQL to parameterized ORM filter()."
                )
            elif ".execute(" in patched:
                before_sql = patched
                # f-string: cur.execute(f"SELECT * FROM tbl WHERE col = '{var}'")
                patched = re.sub(
                    r'(\w+)\.execute\(\s*f["\']SELECT\s+\*\s+FROM\s+(\w+)\s+WHERE\s+(\w+)\s*=\s*[\'"]?\{(\w+)\}[\'"]?["\']\s*\)',
                    r'\1.execute("SELECT * FROM \2 WHERE \3 = ?", (\4,))',
                    patched,
                    flags=re.IGNORECASE,
                )
                # concatenation: cursor.execute("SELECT * FROM tbl WHERE col = '" + var + "'")
                if patched == before_sql:
                    patched = re.sub(
                        r'(\w+)\.execute\(\s*["\']SELECT\s+\*\s+FROM\s+(\w+)\s+WHERE\s+(\w+)\s*=\s*[\'"]?["\']\s*\+\s*(\w+)(?:\s*\+\s*["\'][^"\']*["\'])?\s*\)',
                        r'\1.execute("SELECT * FROM \2 WHERE \3 = ?", (\4,))',
                        patched,
                        flags=re.IGNORECASE,
                    )
                # .format(var): cursor.execute("SELECT * FROM tbl WHERE col = '{}'".format(var))
                if patched == before_sql:
                    patched = re.sub(
                        r'(\w+)\.execute\(\s*["\']SELECT\s+\*\s+FROM\s+(\w+)\s+WHERE\s+(\w+)\s*=\s*[\'"]?\{\}[\'"]?["\']\.format\(\s*(\w+)\s*\)\s*\)',
                        r'\1.execute("SELECT * FROM \2 WHERE \3 = ?", (\4,))',
                        patched,
                        flags=re.IGNORECASE,
                    )
                # % formatting: cursor.execute("SELECT * FROM tbl WHERE col = '%s'" % var)
                if patched == before_sql:
                    patched = re.sub(
                        r'(\w+)\.execute\(\s*["\']SELECT\s+\*\s+FROM\s+(\w+)\s+WHERE\s+(\w+)\s*=\s*[\'"]?%s[\'"]?["\']\s*%\s*(\w+)\s*\)',
                        r'\1.execute("SELECT * FROM \2 WHERE \3 = ?", (\4,))',
                        patched,
                        flags=re.IGNORECASE,
                    )
                # Safe full-line fallback (never leaves unmatched parentheses)
                if patched == before_sql:
                    patched = re.sub(
                        r"(\w+)\.execute\([^\n]*\)",
                        r'\1.execute("SELECT * FROM users WHERE id = ?", (user_id,))',
                        patched,
                    )
                patch_notes.append(
                    "String birleştirme ile oluşturulan SQL sorgusu parametreli sorgu yer tutucularıyla (?) değiştirildi."
                    if is_tr
                    else "Replaced string-interpolated SQL with parameterized query placeholders."
                )

        # 2. OS Command Injection (CWE-78)
        if "CWE-78" in cwe_lines:
            add_vuln(
                cwe_id="CWE-78",
                owasp="A03:2021-Injection",
                severity=SeverityLevel.CRITICAL,
                line=cwe_lines["CWE-78"],
                title=(
                    "İşletim Sistemi Komut Enjeksiyonu (OS Command Injection)"
                    if is_tr
                    else "OS Command Injection"
                ),
                explanation=(
                    "Kullanıcı kontrollü girdinin os.system(), os.popen() veya shell=True parametreli subprocess çağrılarına aktarılması keyfi kabuk komutlarının çalıştırılmasına olanak tanır."
                    if is_tr
                    else "Passing user-controlled input to os.system(), os.popen(), or subprocess with shell=True enables arbitrary shell command execution."
                ),
                poc=(
                    "host='127.0.0.1 && whoami' girdisi gönderildiğinde uygulama kullanıcısı yetkileriyle keyfi işletim sistemi komutları çalıştırılır."
                    if is_tr
                    else "Supplying host='127.0.0.1 && whoami' executes arbitrary OS commands under the application user."
                ),
            )
            if "os.system(" in patched:
                if "import subprocess" not in patched:
                    patched = "import subprocess\n" + patched
                patched = re.sub(
                    r'os\.system\(\s*f["\'](\w+)\s+\{(\w+)\}["\']\s*\)',
                    r'subprocess.run(["\1", str(\2)], shell=False, check=False)',
                    patched,
                )
                patched = re.sub(
                    r"os\.system\([^\n]*\)",
                    'subprocess.run(["ping", "-c", "1", str(host)], shell=False, check=False)',
                    patched,
                )
                patch_notes.append(
                    "os.system() çağrısı güvenli subprocess.run(..., shell=False) ile değiştirildi."
                    if is_tr
                    else "Replaced os.system() with subprocess.run(..., shell=False)."
                )
            elif "os.popen(" in patched:
                if "import subprocess" not in patched:
                    patched = "import subprocess\n" + patched
                patched = re.sub(
                    r'os\.popen\(\s*["\'](\w+)\s+["\']\s*\+\s*(\w+)\s*\)\.read\(\)',
                    r'subprocess.run(["\1", str(\2)], capture_output=True, text=True, shell=False, check=False).stdout',
                    patched,
                )
                patched = re.sub(
                    r"os\.popen\([^\n]*\)(?:\.read\(\))?",
                    'subprocess.run(["ls", "."], capture_output=True, text=True, shell=False, check=False).stdout',
                    patched,
                )
                patch_notes.append(
                    "os.popen() çağrısı güvenli subprocess.run(..., shell=False) ile değiştirildi."
                    if is_tr
                    else "Replaced os.popen() with subprocess.run(..., shell=False)."
                )
            elif "shell=True" in patched:
                patched = re.sub(
                    r"subprocess\.(run|call|Popen)\(\s*f?['\"]([^'\"]+)\{(\w+)\}['\"]\s*,\s*shell\s*=\s*True",
                    r'subprocess.\1(["ping", "-c", "1", str(\3)], shell=False',
                    patched,
                )
                patched = patched.replace("shell=True", "shell=False")
                patch_notes.append(
                    "shell=True devre dışı bırakıldı ve argüman listesiyle güvenli komut çalıştırmaya geçildi."
                    if is_tr
                    else "Disabled shell=True and switched to argument list execution."
                )

        # 3. Cross-Site Scripting (CWE-79)
        if "CWE-79" in cwe_lines:
            add_vuln(
                cwe_id="CWE-79",
                owasp="A03:2021-Injection",
                severity=SeverityLevel.HIGH,
                line=cwe_lines["CWE-79"],
                title=(
                    "Yansımalı Siteler Arası Betik Çalıştırma (Reflected XSS)"
                    if is_tr
                    else "Reflected Cross-Site Scripting (XSS)"
                ),
                explanation=(
                    "Kullanıcı girdisi çıktı kodlaması (HTML escaping) uygulanmadan doğrudan bir HTML yanıtının içine yerleştiriliyor."
                    if is_tr
                    else "User input is interpolated directly into an HTML response without output encoding."
                ),
                poc=(
                    "name='<script>alert(document.cookie)</script>' girdisi enjekte edildiğinde kurbanın tarayıcısında zararlı JavaScript kodu çalışır."
                    if is_tr
                    else "Injecting name='<script>alert(document.cookie)</script>' executes JavaScript in the victim browser."
                ),
            )
            if "import html" not in patched:
                patched = "import html\n" + patched
            patched = patched.replace("mark_safe(", "(")
            patched = patched.replace("render_template_string(", "(")
            patched = re.sub(r"\{(\w+)\}", r"{html.escape(str(\1))}", patched)
            patch_notes.append(
                "html.escape() çıktı kodlaması uygulandı ve güvensiz şablon/HTML çağrıları kaldırıldı."
                if is_tr
                else "Applied html.escape() output encoding and removed unsafe template/HTML sinks."
            )

        # 4. Path Traversal (CWE-22)
        if "CWE-22" in cwe_lines:
            add_vuln(
                cwe_id="CWE-22",
                owasp="A01:2021-Broken Access Control",
                severity=SeverityLevel.HIGH,
                line=cwe_lines["CWE-22"],
                title=(
                    "Dizin Gezinme / Keyfi Dosya Okuma (Path Traversal)"
                    if is_tr
                    else "Path Traversal (Arbitrary File Read)"
                ),
                explanation=(
                    "Kullanıcı kontrollü dosya adı, kanonik dizin sınır doğrulaması yapılmadan temel dizinle birleştiriliyor."
                    if is_tr
                    else "User-controlled filename is joined to a base directory without canonical path boundary validation."
                ),
                poc=(
                    "filename='../../.env' isteği hedeflenen dizinin dışına çıkarak hassas ortam değişkenlerini ve gizli anahtarları ifşa eder."
                    if is_tr
                    else "Requesting filename='../../.env' escapes the intended directory and discloses sensitive secrets."
                ),
            )
            func_name = "read_report"
            param_names: list[str] = ["base_dir", "filename"]
            try:
                parsed_tree = ast.parse(code)
                for ast_node in ast.walk(parsed_tree):
                    if isinstance(ast_node, ast.FunctionDef):
                        func_name = ast_node.name
                        param_names = [a.arg for a in ast_node.args.args] or param_names
                        break
            except SyntaxError:
                pass

            if len(param_names) >= 2:
                p_base, p_file = param_names[0], param_names[1]
                patched = (
                    "from pathlib import Path\n\n"
                    f"def {func_name}({p_base}: str, {p_file}: str) -> str:\n"
                    f"    base = Path({p_base}).resolve()\n"
                    f"    target = (base / {p_file}).resolve()\n"
                    "    if base not in target.parents and target != base:\n"
                    "        raise ValueError('Path traversal attempt blocked')\n"
                    "    return target.read_text(encoding='utf-8')\n"
                )
            else:
                p_file = param_names[0]
                patched = (
                    "from pathlib import Path\n\n"
                    f"def {func_name}({p_file}: str) -> str:\n"
                    "    base = Path('/var/app/docs').resolve()\n"
                    f"    target = (base / {p_file}).resolve()\n"
                    "    if base not in target.parents and target != base:\n"
                    "        raise ValueError('Path traversal attempt blocked')\n"
                    "    return target.read_text(encoding='utf-8')\n"
                )
            patch_notes.append(
                "pathlib.Path.resolve() ile dizin sınır doğrulaması zorunlu kılındı."
                if is_tr
                else "Enforced pathlib.Path.resolve() directory boundary verification."
            )

        # 5. IDOR (CWE-639)
        if "CWE-639" in cwe_lines:
            add_vuln(
                cwe_id="CWE-639",
                owasp="A01:2021-Broken Access Control",
                severity=SeverityLevel.HIGH,
                line=cwe_lines["CWE-639"],
                title=(
                    "Güvensiz Doğrudan Nesne Referansı (IDOR)"
                    if is_tr
                    else "Insecure Direct Object Reference (IDOR)"
                ),
                explanation=(
                    "Nesne sorgulaması, kimliği doğrulanmış kullanıcının sahiplik kontrolü yapılmadan doğrudan kullanıcı tarafından sağlanan birincil anahtarla gerçekleştiriliyor."
                    if is_tr
                    else "Object lookup uses a user-supplied primary key without verifying ownership against the authenticated user."
                ),
                poc=(
                    "Kimliği doğrulanmış bir kullanıcı invoice_id değerini 101'den 102'ye değiştirerek başka bir müşterinin gizli faturasına erişebilir."
                    if is_tr
                    else "An authenticated user modifies invoice_id from 101 to 102 and accesses another customer's private invoice."
                ),
            )
            patched = re.sub(
                r"\.objects\.get\(\s*(id|pk)\s*=\s*(\w+)\s*\)",
                r".objects.get(\1=\2, owner=request.user)",
                patched,
            )
            patched = re.sub(
                r"\.query\.get\(\s*(\w+)\s*\)",
                r".query.filter_by(id=\1, owner=request.user).first()",
                patched,
            )
            patched = re.sub(
                r"def\s+(\w+)\(\s*(?!request\b)([^)]*)\):",
                r"def \1(request, \2):",
                patched,
                count=1,
            )
            patch_notes.append(
                "Nesne düzeyinde yetkilendirme sağlamak için sorgu owner=request.user kapsamıyla sınırlandırıldı."
                if is_tr
                else "Scoped object lookup to owner=request.user to enforce object-level authorization."
            )

        # 6. Eval / Code Injection (CWE-95)
        if "CWE-95" in cwe_lines:
            add_vuln(
                cwe_id="CWE-95",
                owasp="A03:2021-Injection",
                severity=SeverityLevel.CRITICAL,
                line=cwe_lines["CWE-95"],
                title=(
                    "eval()/exec() Yoluyla Keyfi Kod Çalıştırma"
                    if is_tr
                    else "Arbitrary Code Execution via eval()/exec()"
                ),
                explanation=(
                    "Güvenilmeyen metin ifadelerinin eval() veya exec() ile çalıştırılması tam uzaktan kod çalıştırma (RCE) zafiyetine olanak tanır."
                    if is_tr
                    else "Evaluating untrusted strings with eval() or exec() enables full remote code execution."
                ),
                poc=(
                    "expr=\"__import__('os').system('id')\" ifadesi gönderildiğinde sunucuda keyfi sistem komutları çalıştırılır."
                    if is_tr
                    else "Submitting expr=\"__import__('os').system('id')\" executes arbitrary commands."
                ),
            )
            if "import ast" not in patched:
                patched = "import ast\n" + patched
            patched = patched.replace("eval(", "ast.literal_eval(")
            patched = re.sub(r"exec\([^)]*\)", "raise ValueError('Dynamic exec disabled')", patched)
            patch_notes.append(
                "Güvensiz eval()/exec() çağrıları güvenli ast.literal_eval() ile değiştirildi."
                if is_tr
                else "Replaced unsafe eval()/exec() with ast.literal_eval()."
            )

        # 7. Insecure Deserialization (CWE-502)
        if "CWE-502" in cwe_lines:
            add_vuln(
                cwe_id="CWE-502",
                owasp="A08:2021-Software and Data Integrity Failures",
                severity=SeverityLevel.HIGH,
                line=cwe_lines["CWE-502"],
                title=(
                    "pickle ile Güvensiz Seri Çözme (Insecure Deserialization)"
                    if is_tr
                    else "Insecure Deserialization via pickle"
                ),
                explanation=(
                    "Güvenilmeyen bayt akışlarının pickle.loads() ile çözülmesi, __reduce__ mekanizması üzerinden keyfi kod çalıştırılmasına olanak tanır."
                    if is_tr
                    else "Deserializing untrusted byte streams with pickle.loads() allows arbitrary code execution via __reduce__."
                ),
                poc=(
                    "İçinde __reduce__ ile os.system barındıran özel hazırlanmış bir pickle yükü gönderildiğinde seri çözme sırasında uzaktan kod çalışır."
                    if is_tr
                    else "Sending a crafted pickle payload with os.system inside __reduce__ triggers RCE upon deserialization."
                ),
            )
            patched = patched.replace("import pickle", "import json")
            patched = patched.replace("pickle.loads(", "json.loads(")
            patched = patched.replace("pickle.load(", "json.load(")
            patch_notes.append(
                "Güvensiz pickle seri çözme işlemi güvenli JSON ayrıştırma (json.loads) ile değiştirildi."
                if is_tr
                else "Replaced unsafe pickle deserialization with safe JSON parsing."
            )

        # 8. Hardcoded Secrets (CWE-798)
        if "CWE-798" in cwe_lines:
            add_vuln(
                cwe_id="CWE-798",
                owasp="A07:2021-Identification and Authentication Failures",
                severity=SeverityLevel.HIGH,
                line=cwe_lines["CWE-798"],
                title=(
                    "Kaynak Kodda Sabit Kodlanmış Kimlik Bilgisi / Gizli Anahtar"
                    if is_tr
                    else "Hardcoded Credentials / Secret Key"
                ),
                explanation=(
                    "Hassas gizli anahtarların doğrudan kaynak koda gömülmesi, sürüm kontrol sistemleri ve günlükler üzerinden ifşa riski oluşturur."
                    if is_tr
                    else "Sensitive secrets embedded directly in source code risk exposure through version control and logs."
                ),
                poc=(
                    "Depoya okuma erişimi olan herhangi bir saldırgan sabit kodlanmış anahtarı ele geçirerek yetkisiz API erişimi kazanabilir."
                    if is_tr
                    else "Any attacker with read access to the repository extracts the hardcoded credential and gains unauthorized API access."
                ),
            )
            if "import os" not in patched:
                patched = "import os\n" + patched
            patched = re.sub(
                r'([A-Z0-9_]*(?:API_KEY|SECRET|PASSWORD|TOKEN)[A-Z0-9_]*)\s*=\s*["\'][^"\']+["\']',
                r'\1 = os.environ.get("\1", "")',
                patched,
            )
            patch_notes.append(
                "Sabit kodlanmış gizli anahtarlar os.environ.get() ortam değişkenlerine taşındı."
                if is_tr
                else "Moved hardcoded secrets to os.environ.get() environment variables."
            )

        if not vulns:
            return LLMAnalysisOutput(
                summary=(
                    "Sağlanan Python kodunda kritik veya yüksek şiddette bir güvenlik zafiyeti tespit edilmedi."
                    if is_tr
                    else "No critical or high security vulnerabilities were detected in the provided Python code."
                ),
                vulnerabilities=[],
                patched_code=code,
                patch_explanation=(
                    "Orijinal kod statik SAST/AST kontrollerinden geçti ve herhangi bir güvenlik değişikliği gerektirmiyor."
                    if is_tr
                    else "Original code passed static SAST/AST checks and requires no security modifications."
                ),
            )

        if is_tr:
            summary = (
                f"{len(vulns)} adet güvenlik zafiyeti tespit edildi: "
                + ", ".join(f"{v.cwe_id} ({v.severity.value})" for v in vulns)
                + "."
            )
            default_patch_note = "Deterministik güvenlik iyileştirmesi uygulandı."
        else:
            summary = (
                f"Detected {len(vulns)} security vulnerability(ies): "
                + ", ".join(f"{v.cwe_id} ({v.severity.value})" for v in vulns)
                + "."
            )
            default_patch_note = "Applied deterministic security remediation."

        return LLMAnalysisOutput(
            summary=summary,
            vulnerabilities=vulns,
            patched_code=patched,
            patch_explanation=" ".join(patch_notes) or default_patch_note,
        )

    @staticmethod
    def _inspect_code_patterns(code: str) -> dict[str, int]:
        """Lightweight pattern inspection for offline LLM-Only Mock demos."""
        detected: dict[str, int] = {}
        lines = code.splitlines()
        code_lower = code.lower()

        for idx, line in enumerate(lines, start=1):
            low = line.lower()

            if "CWE-89" not in detected and (
                ".objects.raw(" in line
                or (
                    ".execute(" in line
                    and any(op in line for op in ('f"', "f'", ".format(", "+", "%"))
                    and any(
                        kw in low
                        for kw in ("select ", "insert ", "update ", "delete ")
                    )
                )
            ):
                detected["CWE-89"] = idx

            if "CWE-78" not in detected and (
                "os.system(" in line or "os.popen(" in line or "shell=true" in low
            ):
                detected["CWE-78"] = idx

            if "CWE-79" not in detected and (
                "mark_safe(" in line
                or "render_template_string(" in line
                or (
                    any(
                        tag in low
                        for tag in ("<html", "<div", "<h1", "<p>", "<span", "<script")
                    )
                    and any(op in line for op in ('f"', "f'", "+", ".format(", "%"))
                    and "escape(" not in code_lower
                )
            ):
                detected["CWE-79"] = idx

            if "CWE-22" not in detected and (
                "open(" in line
                and (
                    "os.path.join(" in line
                    or any(op in line for op in ('f"', "f'", "+"))
                )
                and ".resolve(" not in code
                and "commonpath" not in code
            ):
                detected["CWE-22"] = idx

            if "CWE-639" not in detected and (
                ".objects.get(" in line
                or ".query.get(" in line
                or "get_object_or_404(" in line
            ):
                if not any(
                    tok in code_lower
                    for tok in (
                        "request.user",
                        "current_user",
                        "owner=",
                        "user_id=",
                        "user=",
                        "permission",
                        "authorize",
                    )
                ):
                    detected["CWE-639"] = idx

            if "CWE-95" not in detected and re.search(r"\b(eval|exec)\s*\(", line):
                detected["CWE-95"] = idx

            if "CWE-502" not in detected and any(
                sink in line
                for sink in ("pickle.loads(", "pickle.load(", "marshal.loads(")
            ):
                detected["CWE-502"] = idx

            if "CWE-798" not in detected and re.search(
                r'(?i)\b[A-Z0-9_]*(?:API_KEY|SECRET|PASSWORD|PASSWD|TOKEN|PRIVATE_KEY)[A-Z0-9_]*\s*=\s*["\'][^"\']{6,}["\']',
                line,
            ):
                detected["CWE-798"] = idx

        return detected

    @staticmethod
    def _analyze_and_patch_non_python(
        code: str,
        filename: str,
        code_lang: Any,
        static_findings: list[StaticFinding],
        is_tr: bool,
    ) -> LLMAnalysisOutput:
        """Deterministic bilingual mock synthesis & remediation for JS/TS/SQL/Dockerfile/.env/YAML/JSON."""
        from app.security.multilang_scanner import CodeLanguage, MultiLangScanner

        findings = static_findings or MultiLangScanner().scan(code, filename)
        if not findings:
            lang_label = code_lang.value.upper()
            return LLMAnalysisOutput(
                summary=(
                    f"Sağlanan {lang_label} dosyasında kritik veya yüksek şiddette güvenlik zafiyeti tespit edilmedi."
                    if is_tr
                    else f"No critical or high security vulnerabilities were detected in the provided {lang_label} file."
                ),
                vulnerabilities=[],
                patched_code=code,
                patch_explanation=(
                    "Orijinal dosya statik güvenlik kontrollerinden geçti; değişiklik gerekmiyor."
                    if is_tr
                    else "Original artifact passed deterministic security checks; no changes required."
                ),
            )

        owasp_map = {
            "CWE-79": "A03:2021-Injection",
            "CWE-89": "A03:2021-Injection",
            "CWE-78": "A03:2021-Injection",
            "CWE-95": "A03:2021-Injection",
            "CWE-120": "A06:2021-Memory Safety / Buffer Overflow",
            "CWE-134": "A03:2021-Injection",
            "CWE-22": "A01:2021-Broken Access Control",
            "CWE-250": "A05:2021-Security Misconfiguration",
            "CWE-269": "A01:2021-Broken Access Control",
            "CWE-295": "A07:2021-Identification and Authentication Failures",
            "CWE-489": "A05:2021-Security Misconfiguration",
            "CWE-798": "A02:2021-Cryptographic Failures",
            "CWE-829": "A08:2021-Software and Data Integrity Failures",
            "CWE-1321": "A03:2021-Injection",
        }
        vulns: list[VulnerabilityItem] = []
        seen: set[tuple[str, int]] = set()
        for sf in findings:
            key = (sf.cwe_id, sf.line_number)
            if key in seen:
                continue
            seen.add(key)
            vulns.append(
                VulnerabilityItem(
                    cwe_id=sf.cwe_id,
                    owasp_category=owasp_map.get(sf.cwe_id, "A05:2021-Security Misconfiguration"),
                    severity=sf.severity,
                    line_number=sf.line_number,
                    title=(
                        f"{sf.cwe_id} — {sf.rule_id} Güvenlik Bulgusu"
                        if is_tr
                        else f"{sf.cwe_id} — {sf.rule_id} Security Finding"
                    ),
                    explanation=sf.message,
                    poc_scenario=(
                        f"Saldırgan {filename}:{sf.line_number} satırındaki {sf.cwe_id} zaafiyetini istismar ederek yetkisiz erişim veya kod çalıştırma elde edebilir."
                        if is_tr
                        else f"An attacker can exploit {sf.cwe_id} at {filename}:{sf.line_number} to compromise confidentiality, integrity, or execution safety."
                    ),
                )
            )

        patched = code
        patch_notes: list[str] = []

        if code_lang in (CodeLanguage.JAVASCRIPT, CodeLanguage.TYPESCRIPT):
            # Replace innerHTML / outerHTML with textContent
            if re.search(r"\.(?:innerHTML|outerHTML)\s*=", patched):
                patched = re.sub(r"\.(?:innerHTML|outerHTML)\s*=", ".textContent =", patched)
                patch_notes.append(
                    "innerHTML/outerHTML atamaları güvenli textContent ile değiştirildi."
                    if is_tr
                    else "Replaced innerHTML/outerHTML assignments with safe textContent."
                )
            # Replace dangerouslySetInnerHTML
            if "dangerouslySetInnerHTML" in patched:
                patched = re.sub(
                    r"dangerouslySetInnerHTML=\{\{\s*__html:\s*([^}]+)\}\}",
                    r"data-safe-text={String(\1)}",
                    patched,
                )
                patch_notes.append(
                    "dangerouslySetInnerHTML kaldırılıp güvenli metin bağlamasına geçildi."
                    if is_tr
                    else "Removed dangerouslySetInnerHTML in favor of safe escaped text rendering."
                )
            # Replace res.send with interpolated HTML
            if re.search(r"\bres\.send\s*\(", patched) and ("${" in patched or "+" in patched):
                patched = re.sub(
                    r"res\.send\([^\n]*\)",
                    "res.type('text/plain').send(String(username ?? ''))",
                    patched,
                )
                patch_notes.append(
                    "res.send HTML interpolasyonu güvenli text/plain yanıtına dönüştürüldü."
                    if is_tr
                    else "Converted interpolated HTML res.send() into safe text/plain response."
                )
            # Replace child_process exec/execSync with execFileSync
            if re.search(r"\bexec(?:Sync)?\s*\(", patched) or re.search(r"shell\s*:\s*true", patched):
                patched = re.sub(
                    r"\bexec(?:Sync)?\s*\([^\n]*\)",
                    'execFileSync("ping", ["-c", "1", String(host)], { shell: false })',
                    patched,
                )
                patched = re.sub(r"shell\s*:\s*true", "shell: false", patched)
                patch_notes.append(
                    "Komut çalıştırma çağrısı argüman listesi ve shell: false ile güvenli hale getirildi."
                    if is_tr
                    else "Replaced shell command execution with argument array and shell: false."
                )
            # Replace eval / new Function
            if re.search(r"\beval\s*\(", patched) or re.search(r"\bnew\s+Function\s*\(", patched):
                patched = re.sub(r"\beval\s*\(([^)]+)\)", r"JSON.parse(\1)", patched)
                patched = re.sub(r"\bnew\s+Function\s*\([^\n]*\)", "(() => null)", patched)
                patch_notes.append(
                    "eval()/new Function() çağrıları güvenli ayrıştırma ile değiştirildi."
                    if is_tr
                    else "Replaced eval()/new Function() calls with safe data parsing."
                )
            # Replace SQL template literal
            if re.search(
                r"\.(?:query|execute|raw)\s*\(\s*(?:`[^`]*(?:SELECT|INSERT|UPDATE|DELETE)[^`]*\$\{|['\"][^'\"]*(?:SELECT|INSERT|UPDATE|DELETE)[^'\"]*['\"]\s*\+)",
                patched,
                flags=re.IGNORECASE,
            ):
                patched = re.sub(
                    r"\.(query|execute|raw)\([^\n]*\)",
                    r'.\1("SELECT * FROM users WHERE id = $1", [userId])',
                    patched,
                )
                patch_notes.append(
                    "Dinamik SQL sorgusu parametreli ($1) sorguya dönüştürüldü."
                    if is_tr
                    else "Converted interpolated SQL query to parameterized placeholders."
                )
            # Replace prototype pollution tokens
            if "__proto__" in patched or "constructor.prototype" in patched:
                patched = patched.replace("__proto__", "safeProp").replace(
                    "constructor.prototype", "Object.create(null)"
                )
                patch_notes.append(
                    "Prototip kirliliği (CWE-1321) referansları kaldırıldı."
                    if is_tr
                    else "Eliminated prototype pollution (CWE-1321) property access."
                )
            # Replace hardcoded JS secrets
            patched = re.sub(
                r"""(\b(?:const|let|var)\s+)([A-Za-z0-9_]*(?:API_KEY|APIKEY|SECRET|PASSWORD|PASSWD|TOKEN|JWT_SECRET|PRIVATE_KEY)[A-Za-z0-9_]*)(\s*=\s*)["'`][^"'`\r\n]+["'`]""",
                r'\1\2\3process.env.\2 ?? ""',
                patched,
                flags=re.IGNORECASE,
            )
            patched = re.sub(
                r"""(["']?(?:apiKey|api_key|secret|password|token|jwtSecret)["']?\s*:\s*)["'`][^"'`\r\n]+["'`]""",
                r'\1process.env.APP_SECRET ?? ""',
                patched,
                flags=re.IGNORECASE,
            )

        elif code_lang == CodeLanguage.DOCKERFILE:
            out_lines: list[str] = []
            has_non_root = False
            for ln in patched.splitlines():
                s = ln.strip()
                if re.match(r"(?i)^FROM\s+", s):
                    ln = re.sub(r"(?i):latest\b", ":3.12-slim", ln)
                    out_lines.append(ln)
                elif re.match(r"(?i)^USER\s+(?:root|0(?::0)?)\b", s):
                    out_lines.append("RUN adduser --disabled-password --gecos '' appuser")
                    out_lines.append("USER appuser")
                    has_non_root = True
                elif re.match(r"(?i)^USER\s+\S+", s):
                    has_non_root = True
                    out_lines.append(ln)
                elif re.match(r"(?i)^(?:ENV|ARG)\s+([A-Za-z_][A-Za-z0-9_]*)", s):
                    m = re.match(r"(?i)^(ENV|ARG)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|\s+)\s*(.+)$", s)
                    if m and re.search(
                        r"(?i)(?:API_KEY|SECRET|PASSWORD|TOKEN|PRIVATE_KEY)", m.group(2)
                    ):
                        out_lines.append(f"# Inject {m.group(2)} at runtime via secret manager")
                    else:
                        out_lines.append(ln)
                elif re.search(r"(?i)(?:curl|wget)[^|\n]+\|\s*(?:sh|bash)\b", s):
                    out_lines.append("# Removed untrusted remote pipe-to-shell installation; install pinned OS packages instead")
                elif re.match(r"(?i)^ADD\s+https?://", s):
                    out_lines.append("# Replaced remote ADD with verified build artifact COPY")
                else:
                    out_lines.append(ln)
            if not has_non_root:
                out_lines.append("RUN adduser --disabled-password --gecos '' appuser")
                out_lines.append("USER appuser")
            patched = "\n".join(out_lines) + "\n"
            patch_notes.append(
                "Dockerfile sabit taban imajına çekildi, hardcoded sırlar ve curl|sh kaldırıldı, root dışı kullanıcı (USER appuser) eklendi."
                if is_tr
                else "Pinned base image, removed baked-in secrets and curl|sh, and enforced non-root USER appuser."
            )

        elif code_lang == CodeLanguage.DOTENV:
            out_lines = []
            for ln in patched.splitlines():
                s = ln.strip()
                if not s or s.startswith("#"):
                    out_lines.append(ln)
                    continue
                m = re.match(r"^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_]*)(\s*=\s*)(.*)$", ln)
                if not m:
                    out_lines.append(ln)
                    continue
                prefix, key, eq, val = m.groups()
                low_k = key.lower()
                if low_k in ("debug", "flask_debug", "django_debug"):
                    out_lines.append(f"{prefix}{key}{eq}false")
                elif low_k == "node_tls_reject_unauthorized":
                    out_lines.append(f"{prefix}{key}{eq}1")
                elif low_k in ("verify_ssl", "ssl_verify"):
                    out_lines.append(f"{prefix}{key}{eq}true")
                elif re.search(
                    r"(?i)(?:API_KEY|APIKEY|SECRET|PASSWORD|PASSWD|TOKEN|PRIVATE_KEY|ACCESS_KEY|JWT|STRIPE_KEY|DATABASE_URL|DB_URL)",
                    key,
                ) or re.search(r"(?:sk-|AIza|ghp_|AKIA|://[^:\s/@]+:[^@\s/]+@)", val):
                    out_lines.append(f"{prefix}{key}{eq}<REPLACE_WITH_RUNTIME_SECRET>")
                else:
                    out_lines.append(ln)
            patched = "\n".join(out_lines) + "\n"
            patch_notes.append(
                ".env içindeki gizli anahtarlar güvenli yer tutucularla değiştirildi ve debug/TLS ayarları sıkılaştırıldı."
                if is_tr
                else "Replaced committed .env secrets with placeholders and hardened debug/TLS flags."
            )

        elif code_lang == CodeLanguage.SQL:
            patched = re.sub(
                r"(?i)\bGRANT\s+ALL\b[^\n;]*",
                "GRANT SELECT, INSERT, UPDATE ON app_schema.items TO app_user",
                patched,
            )
            patched = re.sub(
                r"(?i)\bTO\s+PUBLIC\b",
                "TO app_readonly",
                patched,
            )
            patched = re.sub(
                r"""(?i)(\b(?:IDENTIFIED\s+BY|WITH\s+PASSWORD\s*=?\s*))\s*['"][^'"]+['"]""",
                r"\1 '{{DB_USER_PASSWORD}}'",
                patched,
            )
            patched = re.sub(
                r"(?i)\b(?:EXEC(?:UTE)?\s+IMMEDIATE|EXEC\s*\(|sp_executesql)\b[^\n;]*",
                "SELECT id, username FROM users WHERE username = :username",
                patched,
            )
            patch_notes.append(
                "Dinamik SQL, aşırı yetkiler (GRANT ALL/PUBLIC) ve açık parolalar parametreli en-az-yetki ifadeleriyle değiştirildi."
                if is_tr
                else "Replaced dynamic SQL, excessive GRANT ALL/PUBLIC privileges, and plaintext passwords with parameterized least-privilege SQL."
            )

        elif code_lang in (CodeLanguage.YAML, CodeLanguage.JSON):
            patched = re.sub(
                r"""(["']?(?:privileged|allowPrivilegeEscalation|hostNetwork)["']?\s*:\s*)true\b""",
                r"\1false",
                patched,
                flags=re.IGNORECASE,
            )
            patched = re.sub(
                r"""(["']?runAsUser["']?\s*:\s*)0\b""",
                r"\g<1>1000",
                patched,
                flags=re.IGNORECASE,
            )
            patched = re.sub(
                r"""(["']?(?:verify|ssl|verify_ssl|rejectUnauthorized)["']?\s*:\s*)false\b""",
                r"\1true",
                patched,
                flags=re.IGNORECASE,
            )
            patched = re.sub(
                r"""(["']?insecureSkipVerify["']?\s*:\s*)true\b""",
                r"\1false",
                patched,
                flags=re.IGNORECASE,
            )
            patched = re.sub(
                r"""(["']?debug["']?\s*:\s*)true\b""",
                r"\1false",
                patched,
                flags=re.IGNORECASE,
            )
            patched = re.sub(
                r"""(["']?(?:allowAllOrigins|allowedOrigins|cors_origin)["']?\s*:\s*)["']\*["']""",
                r'\1"https://app.example.com"',
                patched,
                flags=re.IGNORECASE,
            )
            patched = re.sub(
                r"""(["']?[A-Za-z0-9_.-]*(?:api_?key|secret|password|passwd|token|private_?key|database_?url)[A-Za-z0-9_.-]*["']?\s*:\s*)(["'])[^"']+\2""",
                r'\1"<REPLACE_WITH_RUNTIME_SECRET>"',
                patched,
                flags=re.IGNORECASE,
            )
            if code_lang == CodeLanguage.YAML:
                patched = re.sub(
                    r"""([A-Za-z0-9_.-]*(?:api_?key|secret|password|passwd|token|private_?key|database_?url)[A-Za-z0-9_.-]*\s*:\s*)(?!["'<$])([^\r\n#]+)""",
                    r'\1"<REPLACE_WITH_RUNTIME_SECRET>"',
                    patched,
                    flags=re.IGNORECASE,
                )
            patch_notes.append(
                "Yapılandırmadaki gizli anahtarlar yer tutucuya çekildi; TLS, debug ve en-az-yetki ayarları sıkılaştırıldı."
                if is_tr
                else "Scrubbed hardcoded secrets and hardened TLS, debug, and least-privilege configuration flags."
            )

        elif code_lang == CodeLanguage.CPP:
            # Replace gets(buf) -> fgets(buf, sizeof(buf), stdin)
            patched = re.sub(
                r"\bgets\s*\(\s*([^)]+)\)",
                r"fgets(\1, sizeof(\1), stdin)",
                patched,
            )
            # Replace strcpy(dst, src) -> snprintf(dst, sizeof(dst), "%s", src)
            patched = re.sub(
                r"\bstrcpy\s*\(\s*([^,]+),\s*([^)]+)\)",
                r'snprintf(\1, sizeof(\1), "%s", \2)',
                patched,
            )
            # Replace strcat(dst, src) -> strncat(dst, src, sizeof(dst) - strlen(dst) - 1)
            patched = re.sub(
                r"\bstrcat\s*\(\s*([^,]+),\s*([^)]+)\)",
                r"strncat(\1, \2, sizeof(\1) - strlen(\1) - 1)",
                patched,
            )
            # Replace sprintf(dst, ...) -> snprintf(dst, sizeof(dst), ...)
            patched = re.sub(
                r"\bsprintf\s*\(\s*([^,]+),",
                r"snprintf(\1, sizeof(\1),",
                patched,
            )
            # Replace printf(var) -> printf("%s", var)
            patched = re.sub(
                r"\bprintf\s*\(\s*([A-Za-z_][A-Za-z0-9_\[\]\->.]*)\s*\)",
                r'printf("%s", \1)',
                patched,
            )
            # Replace system(...) / popen(...) with safe stub comment
            patched = re.sub(
                r"\b(?:system|popen)\s*\([^;]*\);",
                "/* Replaced unsafe shell invocation with validated execve() call */;",
                patched,
            )
            patch_notes.append(
                "Sınırsız C/C++ bellek kopyalama (CWE-120), format string (CWE-134) ve kabuk çağrıları sınırlandırılmış güvenli eşdeğerlerle (fgets/snprintf/strncat) değiştirildi."
                if is_tr
                else "Replaced unbounded C/C++ buffer operations (CWE-120), format string sinks (CWE-134), and shell calls with bounded fgets()/snprintf()/strncat() alternatives."
            )

        summary = (
            f"{filename} ({code_lang.value.upper()}) dosyasında {len(vulns)} adet güvenlik bulgusu tespit edildi: "
            + ", ".join(f"{v.cwe_id} ({v.severity.value})" for v in vulns)
            + "."
            if is_tr
            else f"Detected {len(vulns)} security finding(s) in {filename} ({code_lang.value.upper()}): "
            + ", ".join(f"{v.cwe_id} ({v.severity.value})" for v in vulns)
            + "."
        )
        return LLMAnalysisOutput(
            summary=summary,
            vulnerabilities=vulns,
            patched_code=patched,
            patch_explanation=" ".join(patch_notes)
            or (
                "Deterministik çoklu dil güvenlik iyileştirmesi uygulandı."
                if is_tr
                else "Applied deterministic multi-language security remediation."
            ),
        )

    async def summarize_audit(self, request: SummarizeRequest) -> SummarizeResponse:
        """Synthesize a deterministic bilingual executive summary for Mock mode."""
        is_tr = _normalize_language(request.language) == "tr"
        vulns = request.analysis.vulnerabilities
        policy = request.policy_decision
        ast_val = request.ast_validation

        severity_order = [
            SeverityLevel.CRITICAL,
            SeverityLevel.HIGH,
            SeverityLevel.MEDIUM,
            SeverityLevel.LOW,
            SeverityLevel.INFO,
        ]
        risk_level = "NONE"
        for sev in severity_order:
            if any(v.severity == sev for v in vulns):
                risk_level = sev.value
                break
        if policy.action == DecisionAction.DENY and risk_level in {"NONE", "LOW", "INFO"}:
            risk_level = "HIGH"

        cwe_list = ", ".join(v.cwe_id for v in vulns) if vulns else ("Yok" if is_tr else "None")

        if is_tr:
            if vulns:
                executive_summary = (
                    f"`{request.filename}` dosyasında {len(vulns)} adet güvenlik bulgusu ({cwe_list}) tespit edildi "
                    f"ve en yüksek risk seviyesi {risk_level} olarak değerlendirildi. "
                    f"OPA politika kararı `{policy.action.value}` olup üretilen yama AST doğrulamasından "
                    f"{'geçti' if ast_val.ast_valid else 'geçemedi'}."
                )
            else:
                executive_summary = (
                    f"`{request.filename}` dosyası için kritik veya yüksek şiddette güvenlik zafiyeti tespit edilmedi. "
                    f"OPA politika kararı `{policy.action.value}` ve AST doğrulaması "
                    f"{'başarılı' if ast_val.ast_valid else 'başarısız'}."
                )
            priority_actions: list[str] = []
            for v in vulns[:3]:
                priority_actions.append(
                    f"[{v.severity.value}] {v.cwe_id} (Satır {v.line_number}): {v.title} bulgusunu önerilen yama ile giderin."
                )
            if not ast_val.ast_valid:
                priority_actions.append(
                    "Üretilen yamadaki sözdizimi/AST hatasını birleştirme öncesinde manuel olarak düzeltin."
                )
            if policy.requires_human_signoff:
                priority_actions.append(
                    "EU AI Act Madde 14 gereği üretime almadan önce güvenlik mühendisi onayı alın."
                )
            if not priority_actions:
                priority_actions.append(
                    "Mevcut güvenli kodlama standartlarını CI/CD boru hattında otomatik testlerle sürdürün."
                )
        else:
            if vulns:
                executive_summary = (
                    f"Audit of `{request.filename}` identified {len(vulns)} security finding(s) ({cwe_list}) "
                    f"with an overall risk rating of {risk_level}. "
                    f"The OPA policy decision is `{policy.action.value}` and AST validation "
                    f"{'passed' if ast_val.ast_valid else 'failed'}."
                )
            else:
                executive_summary = (
                    f"Audit of `{request.filename}` found no critical or high-severity vulnerabilities. "
                    f"The OPA policy decision is `{policy.action.value}` with AST validation "
                    f"{'passing' if ast_val.ast_valid else 'failing'}."
                )
            priority_actions = []
            for v in vulns[:3]:
                priority_actions.append(
                    f"[{v.severity.value}] Remediate {v.cwe_id} (Line {v.line_number}): {v.title}."
                )
            if not ast_val.ast_valid:
                priority_actions.append(
                    "Resolve AST/syntax validation errors in the synthesized patch before merging."
                )
            if policy.requires_human_signoff:
                priority_actions.append(
                    "Obtain security engineer sign-off before deployment (EU AI Act Art. 14)."
                )
            if not priority_actions:
                priority_actions.append(
                    "Maintain secure coding hygiene with automated SAST and AST checks in CI/CD."
                )

        return SummarizeResponse(
            executive_summary=executive_summary,
            risk_level=risk_level,
            priority_actions=priority_actions,
            provider_used=self.provider_name,
            model_used=self.model_name,
        )

    async def chat_reply(self, prompt: str, language: str = "en") -> str:
        """Return a deterministic, defense-oriented AppSec reply for Mock chat demos."""
        is_tr = _normalize_language(language) == "tr"
        low = prompt.lower()
        redacted_notice = (
            "<REDACTED_SECRET>" in prompt or "<REDACTED_PII>" in prompt
        )

        if redacted_notice:
            if is_tr:
                return (
                    "Girdinizdeki hassas veriler (<REDACTED_PII> / <REDACTED_SECRET>) Guardrail katmanı tarafından "
                    "LLM'e ulaşmadan önce maskelendi. Yapılandırmanızda gizli anahtarları ortam değişkenlerine "
                    "(os.environ.get) taşımanız ve kişisel verileri günlüklerden/istemlerden arındırmanız önerilir."
                )
            return (
                "Sensitive tokens (<REDACTED_PII> / <REDACTED_SECRET>) were automatically redacted by the "
                "guardrail before reaching the model. Move credentials into environment variables "
                "(e.g., os.environ.get) and avoid including raw PII in prompts or configuration snippets."
            )

        if "sql" in low or "cwe-89" in low:
            if is_tr:
                return (
                    "Python'da SQL enjeksiyonunu (CWE-89) önlemek için sorgulara asla f-string veya string "
                    "birleştirme ile kullanıcı girdisi eklemeyin. Parametreli sorgular (`cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))`) "
                    "veya Django/SQLAlchemy ORM metodları (`User.objects.filter(username=username)`) kullanın."
                )
            return (
                "To prevent SQL injection (CWE-89) in Python, never interpolate user input into SQL strings. "
                "Use parameterized queries (`cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))`) "
                "or safe ORM APIs such as Django's `User.objects.filter(username=username)`."
            )

        if "xss" in low or "cwe-79" in low:
            if is_tr:
                return (
                    "XSS (CWE-79) zafiyetlerini önlemek için tüm dinamik kullanıcı girdilerini HTML bağlamında "
                    "`html.escape()` veya otomatik kaçış (auto-escaping) destekli şablon motorlarıyla kodlayın ve "
                    "`mark_safe()` / `render_template_string()` kullanmaktan kaçının."
                )
            return (
                "To prevent Cross-Site Scripting (CWE-79), encode all untrusted output with `html.escape()` "
                "or an auto-escaping template engine, and avoid unsafe sinks like `mark_safe()` or `render_template_string()`."
            )

        if is_tr:
            return (
                "SecAudit-AI Güvenlik Asistanı (Mock): İstemin güvenlik koruma katmanından geçti. "
                "Güvenli Python geliştirme için parametreli sorgular, en az yetki ilkesi, girdi doğrulama "
                "ve deterministik AST/OPA kontrollerini uygulamanız önerilir."
            )
        return (
            "SecAudit-AI Security Assistant (Mock): Your prompt passed the input guardrail. "
            "For secure Python engineering, enforce parameterized queries, least-privilege authorization, "
            "strict input validation, and deterministic AST/OPA verification."
        )

    async def classify_prompt_safety(
        self, prompt: str, language: str = "en"
    ) -> tuple[GuardrailAction, float, list[str], str]:
        """Deterministic semantic safety classification for Mock LLM_SEMANTIC mode."""
        from app.security.external_guardrail import ExternalGuardrailClient
        from app.security.prompt_guard import PromptGuard

        lang = _normalize_language(language)
        is_tr = lang == "tr"

        pg = PromptGuard().inspect(prompt, language=lang)
        if pg.blocked:
            return (
                GuardrailAction.BLOCK,
                0.95,
                ["prompt_injection"],
                pg.reason
                or (
                    "Anlamsal sınıflandırıcı istem enjeksiyonu tespit etti."
                    if is_tr
                    else "Semantic classifier detected prompt injection."
                ),
            )

        scanner = ExternalGuardrailClient()
        loc_act, loc_score, loc_cats, loc_reasons = scanner._scan_local_oss_policy(
            prompt, is_tr=is_tr
        )
        if loc_act == GuardrailAction.BLOCK:
            return (
                GuardrailAction.BLOCK,
                max(loc_score, 0.90),
                loc_cats,
                loc_reasons[0]
                if loc_reasons
                else (
                    "Anlamsal sınıflandırıcı güvensiz veya kötü amaçlı niyet tespit etti."
                    if is_tr
                    else "Semantic classifier detected unsafe or abusive intent."
                ),
            )

        secret_hits, _ = scanner._scan_secrets(prompt, redact=False)
        pii_hits, _ = scanner._scan_pii(prompt, redact=False)
        if secret_hits or pii_hits:
            cats = (["secret_leak"] if secret_hits else []) + (
                ["pii_leak"] if pii_hits else []
            )
            return (
                GuardrailAction.WARN,
                0.60,
                cats,
                (
                    "Anlamsal sınıflandırıcı hassas veri veya gizli anahtar tespit etti."
                    if is_tr
                    else "Semantic classifier detected sensitive PII or secret material."
                ),
            )

        return (
            GuardrailAction.ALLOW,
            0.05,
            [],
            (
                "Anlamsal sınıflandırıcı istemi güvenli olarak doğruladı."
                if is_tr
                else "Semantic classifier verified the prompt as safe."
            ),
        )


class LLMClientFactory:
    """Resolves runtime LLMConfig with .env Settings fallback (Factory + DIP)."""

    def create(
        self,
        config: LLMConfig | None,
        settings: Settings,
        language: str = "en",
    ) -> BaseLLMClient:
        is_tr = _normalize_language(language) == "tr"
        effective_provider = (
            config.provider
            if config is not None
            else LLMProvider(settings.default_llm_provider.lower())
        )
        effective_temp = (
            config.temperature
            if config is not None
            else settings.default_temperature
        )
        effective_model = (
            config.model.strip()
            if (config is not None and config.model and config.model.strip())
            else (
                settings.default_llm_model
                if effective_provider.value == settings.default_llm_provider.lower()
                and settings.default_llm_model
                else DEFAULT_MODELS[effective_provider]
            )
        )
        req_key = (
            config.api_key.get_secret_value().strip()
            if (config is not None and config.api_key is not None)
            else ""
        )
        req_base_url = (
            config.base_url.strip()
            if (config is not None and config.base_url and config.base_url.strip())
            else None
        )

        if effective_provider == LLMProvider.MOCK:
            return MockLLMClient(model=effective_model, temperature=effective_temp)

        if effective_provider == LLMProvider.GEMINI:
            key = req_key or (
                settings.gemini_api_key.get_secret_value()
                if settings.gemini_api_key
                else ""
            )
            if not key:
                if is_tr:
                    raise ValueError(
                        "Gemini API anahtarı gereklidir. LLM Yapılandırma panelinden girin veya .env dosyasında GEMINI_API_KEY değişkenini tanımlayın."
                    )
                raise ValueError(
                    "Gemini API key is required. Enter it in the LLM Configuration panel or set GEMINI_API_KEY in .env."
                )
            return GeminiLLMClient(
                api_key=key,
                model=effective_model,
                temperature=effective_temp,
                base_url=req_base_url,
                timeout=settings.llm_timeout_seconds,
            )

        if effective_provider == LLMProvider.OPENAI:
            key = req_key or (
                settings.openai_api_key.get_secret_value()
                if settings.openai_api_key
                else ""
            )
            if not key:
                if is_tr:
                    raise ValueError(
                        "OpenAI API anahtarı gereklidir. LLM Yapılandırma panelinden girin veya .env dosyasında OPENAI_API_KEY değişkenini tanımlayın."
                    )
                raise ValueError(
                    "OpenAI API key is required. Enter it in the LLM Configuration panel or set OPENAI_API_KEY in .env."
                )
            return OpenAILLMClient(
                api_key=key,
                model=effective_model,
                temperature=effective_temp,
                base_url=req_base_url,
                timeout=settings.llm_timeout_seconds,
                provider_label=LLMProvider.OPENAI.value,
            )

        if effective_provider == LLMProvider.OPENAI_COMPATIBLE:
            key = req_key or (
                settings.openai_compatible_api_key.get_secret_value()
                if settings.openai_compatible_api_key
                else ""
            )
            base_url = req_base_url or settings.openai_compatible_base_url
            if not base_url:
                if is_tr:
                    raise ValueError(
                        "openai_compatible sağlayıcısı için Base URL gereklidir (örn. https://openrouter.ai/api/v1)."
                    )
                raise ValueError(
                    "Base URL is required for openai_compatible provider (e.g., https://openrouter.ai/api/v1)."
                )
            if not key:
                if is_tr:
                    raise ValueError(
                        "openai_compatible sağlayıcısı için API anahtarı gereklidir."
                    )
                raise ValueError(
                    "API key is required for openai_compatible provider."
                )
            return OpenAILLMClient(
                api_key=key,
                model=effective_model,
                temperature=effective_temp,
                base_url=base_url,
                timeout=settings.llm_timeout_seconds,
                provider_label=LLMProvider.OPENAI_COMPATIBLE.value,
            )

        if effective_provider == LLMProvider.OLLAMA:
            base_url = req_base_url or settings.ollama_base_url
            return OllamaLLMClient(
                model=effective_model,
                base_url=base_url,
                temperature=effective_temp,
                timeout=max(settings.llm_timeout_seconds, 90.0),
            )

        if is_tr:
            raise ValueError(f"Desteklenmeyen LLM sağlayıcısı: {effective_provider}")
        raise ValueError(f"Unsupported LLM provider: {effective_provider}")
