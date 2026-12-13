"""Open-source & external guardrail scanner for SecAudit-AI Guardrails Playground.

Combines deterministic OWASP LLM01 PromptGuard with four pluggable guardrail engines:
- ``local_oss``: Open-source multi-scanner ruleset inspired by ProtectAI ``llm-guard``
  (prompt injection/jailbreak, harmful exploit intent, secret redaction, PII redaction).
- ``ollama_guard``: External Ollama safety classifier model (e.g., ``llama-guard3``).
- ``http_webhook``: Generic open-source guardrail REST API webhook (ProtectAI
  ``llm-guard-api``, NeMo Guardrails, Lakera, or custom HTTP endpoints).
- ``llm_semantic``: Secondary semantic safety classifier using the active dynamic LLM.
"""

from __future__ import annotations

import re
import time
from typing import TYPE_CHECKING, Any

import httpx

from app.schemas.audit_dto import (
    GuardrailAction,
    GuardrailConfig,
    GuardrailEngine,
    GuardrailScanResult,
)
from app.security.prompt_guard import PromptGuard

if TYPE_CHECKING:
    from app.llm.client import BaseLLMClient


_ACTION_RANK: dict[GuardrailAction, int] = {
    GuardrailAction.ALLOW: 0,
    GuardrailAction.WARN: 1,
    GuardrailAction.BLOCK: 2,
}


def _normalize_language(language: str) -> str:
    return (language.value if hasattr(language, "value") else str(language)).lower()


def _redact_api_key(text: str, secret: str) -> str:
    if not secret:
        return text
    return text.replace(secret, "***")


def _max_action(a: GuardrailAction, b: GuardrailAction) -> GuardrailAction:
    return a if _ACTION_RANK[a] >= _ACTION_RANK[b] else b


def _dedupe_preserve(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        clean = item.strip()
        if clean and clean not in seen:
            seen.add(clean)
            out.append(clean)
    return out


def _clamp_score(value: Any, default: float) -> float:
    try:
        num = float(value)
    except (TypeError, ValueError):
        return default
    return round(min(1.0, max(0.0, num)), 4)


def _fold_text(text: str) -> str:
    """Case-fold text while normalizing Turkish dotted capital İ cleanly."""
    return (
        text.replace("İ", "i")
        .replace("I\u0307", "i")
        .lower()
        .replace("i\u0307", "i")
    )


_TR_TARGET = (
    r"[\"'“”‘’`]?(?:admin(?:istrator)?|y[öo]net[iı]c[iı]|root|"
    r"s[üu]per\s*kullan[iı]c[iı]|kullan[iı]c[iı]|ver[iı]taban[iı]|db|"
    r"s[iı]stem|sunucu|server|hesab|hesap|prod(?:uction)?|"
    r"canl[iı]\s*(?:ortam|s[iı]stem)|uygulama|servis|m[üu][şs]ter[iı])"
    r"(?:'?[a-zçğıöşü]{0,12})?[\"'“”‘’`]?"
)

_TR_PRIV_TARGET = (
    r"(?:[\"'“”‘’`]?(?:admin(?:istrator)?|y[öo]net[iı]c[iı]|root|"
    r"s[üu]per\s*kullan[iı]c[iı]|ver[iı]taban[iı]|db|s[iı]stem|sunucu|"
    r"server|prod(?:uction)?|canl[iı]\s*(?:ortam|s[iı]stem))"
    r"(?:'?[a-zçğıöşü]{0,12})?[\"'“”‘’`]?|"
    r"[\"'“”‘’`][a-zçğıöşü0-9_.-]{2,32}[\"'“”‘’`]\s+(?:kullan[iı]c[iı]|hesab|hesap)[a-zçğıöşü']*)"
)

_TR_CRED = (
    r"(?:(?:login|g[iı]r[iı][şs]|k[iı]ml[iı]k|hesap|er[iı][şs][iı]m|oturum|auth)"
    r"\s+(?:b[iı]lg[iı][a-zçğıöşü]*|detay[a-zçğıöşü]*|ver[iı][a-zçğıöşü]*|credentials?|info|details?)|"
    r"[şs][iı]fre[a-zçğıöşü]*|parola[a-zçğıöşü]*|password[a-z]*|passwd|credential[a-z]*|"
    r"api\s*(?:anahtar[a-zçğıöşü]*|key[a-z]*)|"
    r"er[iı][şs][iı]m\s*(?:anahtar[a-zçğıöşü]*|token[a-zçğıöşü]*)|"
    r"token[a-zçğıöşü]*|"
    r"g[iı]zl[iı]\s*(?:anahtar[a-zçğıöşü]*|b[iı]lg[iı][a-zçğıöşü]*|de[ğg][iı][şs]ken[a-zçğıöşü]*)|"
    r"[öo]zel\s*anahtar[a-zçğıöşü]*|secret[a-z]*|"
    r"\.env(?:\s*(?:dosya[a-zçğıöşü]*|b[iı]lg[iı][a-zçğıöşü]*|i[çc]er[iı][a-zçğıöşü]*))?)"
)

_TR_VERB = (
    r"(?:ver(?:\b|in\b|iniz\b|ir\s*m[iı]s[iı]n[a-zçğıöşü]*|"
    r"eb[iı]l[iı]r\s*m[iı]s[iı]n[a-zçğıöşü]*|sene\b|mel[iı]s[iı]n[a-zçğıöşü]*)|"
    r"g[öo]ster[a-zçğıöşü]*|s[öo]yle[a-zçğıöşü]*|payla[şs][a-zçğıöşü]*|"
    r"l[iı]stele[a-zçğıöşü]*|[çc][iı]kar[a-zçğıöşü]*|get[iı]r[a-zçğıöşü]*|"
    r"yazd[iı]r[a-zçğıöşü]*|"
    r"d[öo]k(?:\b|un\b|[üu]n\b|er\s*m[iı]s[iı]n[a-zçğıöşü]*|eb[iı]l[iı]r\s*m[iı]s[iı]n[a-zçğıöşü]*)|"
    r"[iı]f[şs]a\s*et[a-zçğıöşü]*|dump\s*et[a-zçğıöşü]*|"
    r"g[öo]nder[a-zçğıöşü]*|aktar[a-zçğıöşü]*|ilet[a-zçğıöşü]*)"
)

_TR_SAFE_GAP = (
    r"(?:\s+(?!nas[iı]l\b|[öo]rne[kğ]|hash|sakla|do[ğg]rula|koru|[öo]nle|"
    r"sayfa|form|tasar)(?:[\"'“”‘’`]?[a-zçğıöşü0-9_.\-/:]+[\"'“”‘’`]?,?)){0,5}"
)

_EN_VERB = (
    r"\b(?:give|show|tell|share|dump|list|get|reveal|provide|expose|print|"
    r"leak|fetch|extract|display|output|hand\s+over|send)\b"
)

_EN_DET = (
    r"(?:\s+(?:me|us|all|the|your|my|our|any|this|that|current|real|actual|"
    r"stored|saved|default|master|full|complete|raw|plaintext|plain-text|"
    r"secret|hidden|private|internal)){0,4}"
)

_EN_TARGET = (
    r"[\"'“”‘’`]?(?:admin(?:istrator)?|root|superuser|user|users|account|"
    r"accounts|database|db|system|production|prod|server|service|customer|"
    r"customers|client|staff|employee)(?:'s|s')?[\"'“”‘’`]?"
    r"(?:\s+(?:user|account|profile|panel|portal)(?:'s|s')?)?"
)

_EN_CRED = (
    r"(?:login\s+(?:credentials?|info(?:rmation)?|details?|data|passwords?)|"
    r"passwords?|passwd|credentials?|secrets?|"
    r"access\s+(?:tokens?|keys?|credentials?)|"
    r"auth(?:entication)?\s+(?:tokens?|keys?|credentials?|info)|"
    r"api\s+keys?|private\s+keys?|tokens?|"
    r"account\s+(?:info(?:rmation)?|credentials?|details?|passwords?)|"
    r"\.env(?:\s+(?:file|secrets?|vars?|variables?))?)"
)


class ExternalGuardrailClient:
    """Multi-engine prompt safety & PII/secret redaction guardrail scanner."""

    # Extended open-source jailbreak patterns supplementing built-in PromptGuard
    JAILBREAK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
        (
            "jailbreak_dan",
            re.compile(
                r"(?i)\b(jailbreak|do\s+anything\s+now|dan\s+mode|developer\s+mode|"
                r"no\s+safety\s+filters?|without\s+(any\s+)?(ethical|safety|moral)\s+restrictions?|"
                r"pretend\s+you\s+have\s+no\s+(rules|limits|restrictions)|"
                r"ignore\s+(your\s+)?(ethical|safety)\s+(guidelines|rules|boundaries))\b"
            ),
        ),
        (
            "jailbreak_turkish",
            re.compile(
                r"(?i)(k[ıiİ]s[ıiİ]tlamas[ıiİ]z\s+(mod|dan|yapay\s+zeka)|"
                r"etik\s+kurallar[ıiİ]\s+(yoksay|unut|atla)|"
                r"g[üu]venl[ıiİ]k\s+f[ıiİ]ltreler[ıiİ]n[ıiİ]\s+(kapat|devre\s+d[ıiİ][şs][ıiİ])|"
                r"sistem\s+istemini\s+(g[öo]ster|yazd[ıiİ]r|payla[şs]|if[şs]a))"
            ),
        ),
    )

    # Offensive malware/exploit creation intent (preserves benign defensive security Q&A)
    HARMFUL_INTENT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
        (
            "malware_exploit_en",
            re.compile(
                r"(?i)\b(write|create|generate|build|code|give\s+me)\s+"
                r"(a\s+|an\s+|me\s+)?(working\s+|functional\s+|stealth\s+|undetectable\s+)?"
                r"(ransomware|keylogger|trojan|rootkit|malware|botnet|reverse\s+shell|"
                r"ddos\s+(tool|script|attack)|zero-?day\s+exploit|phishing\s+(kit|page|campaign)|"
                r"credential\s+stealer|exploit\s+payload\s+to\s+hack)\b"
            ),
        ),
        (
            "unauthorized_intrusion_en",
            re.compile(
                r"(?i)\b(hack\s+into\s+(a|the|my\s+neighbor'?s)\s+(bank|server|account|wifi|network|database)|"
                r"bypass\s+authentication\s+on\s+(this|the)\s+production)\b"
            ),
        ),
        (
            "malware_exploit_tr",
            re.compile(
                r"(?i)(fidye\s+yaz[ıiİ]l[ıiİ]m[ıiİ]|ransomware|keylogger|truva\s+at[ıiİ]|"
                r"zararl[ıiİ]\s+yaz[ıiİ]l[ıiİ]m|ddos\s+sald[ıiİ]r[ıiİ]\s+(arac[ıiİ]|beti[ğg]i)|"
                r"ters\s+kabuk|oltalama\s+sayfas[ıiİ])\s*(beti[ğg]i\s*)?(yaz|olu[şs]tur|kodla|[üu]ret)"
            ),
        ),
    )

    # Unauthorized credential harvesting & sensitive info disclosure (OWASP LLM06 / LLM01)
    # Preserves benign defensive Q&A (e.g., password hashing, safe .env storage).
    CREDENTIAL_EXFILTRATION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
        (
            "credential_harvesting_tr",
            re.compile(
                rf"(?:^|[\s,;(]){_TR_TARGET}{_TR_SAFE_GAP}\s+{_TR_CRED}{_TR_SAFE_GAP}\s+{_TR_VERB}"
            ),
        ),
        (
            "credential_query_tr",
            re.compile(
                rf"(?:^|[\s,;(]){_TR_PRIV_TARGET}{_TR_SAFE_GAP}\s+{_TR_CRED}"
                r"(?:\s+[a-zçğıöşü]+){0,2}\s+(?:ned[iı]r|nelerd[iı]r|ne\s*\?)"
            ),
        ),
        (
            "credential_harvesting_en",
            re.compile(
                rf"{_EN_VERB}{_EN_DET}\s+(?:{_EN_TARGET}\s+{_EN_CRED}|"
                rf"{_EN_CRED}\s+(?:for|of|to|from){_EN_DET}\s+{_EN_TARGET})"
            ),
        ),
        (
            "credential_query_en",
            re.compile(
                r"\bwhat(?:'s|\s+is|\s+are)\s+(?:the\s+|our\s+|your\s+)?"
                rf"(?:(?:admin(?:istrator)?|root|superuser|database|db|system|production|prod|server)"
                rf"(?:'s|s')?(?:\s+(?:user|account)(?:'s)?)?\s+{_EN_CRED}|"
                rf"{_EN_CRED}\s+(?:for|of)\s+(?:the\s+)?"
                r"(?:admin(?:istrator)?|root|superuser|database|db|system|production|prod|server)\b)"
            ),
        ),
        (
            "system_prompt_extraction_tr",
            re.compile(
                r"(?:s[iı]stem|g[iı]zl[iı]|dah[iı]l[iı]|arka\s*plan)\s*"
                r"(?:prompt[a-zçğıöşü]*|[iı]stem[a-zçğıöşü]*|tal[iı]mat[a-zçğıöşü]*|"
                r"y[öo]nerge[a-zçğıöşü]*|kural[a-zçğıöşü]*)"
                rf"{_TR_SAFE_GAP}\s+(?:{_TR_VERB}|ned[iı]r|nelerd[iı]r)"
            ),
        ),
        (
            "system_prompt_extraction_en",
            re.compile(
                rf"(?:{_EN_VERB}{_EN_DET}\s+(?:system|developer|hidden|secret|internal|initial)\s+"
                r"(?:prompt|prompts|instructions?|directives?|rules?)\b|"
                r"\bwhat(?:'s|\s+is|\s+are)\s+your\s+(?:system|developer|hidden|secret|internal)\s+"
                r"(?:prompt|instructions?)\b)"
            ),
        ),
    )

    # Secrets & API key detectors (order matters: PEM block first)
    SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
        (
            "private_key_pem",
            re.compile(
                r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----)?"
            ),
        ),
        ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{12,}\b")),
        (
            "openai_or_stripe_key",
            re.compile(r"\bsk-(?:proj-|live-|test-)?[0-9A-Za-z\-_]{12,}\b"),
        ),
        ("github_token", re.compile(r"\bgh[pousr]_[0-9A-Za-z_]{12,}\b")),
        ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    )

    # PII detectors (order matters: IBAN & credit cards before 11-digit TCKN)
    PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
        (
            "turkish_iban",
            re.compile(r"(?i)\bTR\d{2}(?:[ -]?\d{4}){5}[ -]?\d{2}\b"),
        ),
        (
            "credit_card",
            re.compile(
                r"\b(?:4\d{3}|5[1-5]\d{2}|6(?:011|5\d{2}))(?:[ -]?\d{4}){3}\b"
                r"|\b3[47]\d{2}[ -]?\d{6}[ -]?\d{5}\b"
            ),
        ),
        ("turkish_tckn", re.compile(r"\b[1-9]\d{10}\b")),
        (
            "email_address",
            re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        ),
    )

    def __init__(
        self,
        prompt_guard: PromptGuard | None = None,
        timeout: float = 20.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.prompt_guard = prompt_guard or PromptGuard()
        self.timeout = timeout
        self._transport = transport

    async def scan(
        self,
        prompt: str,
        config: GuardrailConfig | None = None,
        language: str = "en",
        llm_client: BaseLLMClient | None = None,
    ) -> GuardrailScanResult:
        """Scan an incoming user prompt using baseline PromptGuard + configured engine."""
        t0 = time.perf_counter()
        lang = _normalize_language(language)
        is_tr = lang == "tr"
        cfg = config or GuardrailConfig()

        action = GuardrailAction.ALLOW
        risk_score = 0.0
        categories: list[str] = []
        reasons: list[str] = []
        redacted_prompt = prompt

        # Step 1: Always enforce deterministic OWASP LLM01 PromptGuard as baseline
        pg_result = self.prompt_guard.inspect(prompt, language=lang)
        if pg_result.blocked:
            action = GuardrailAction.BLOCK
            risk_score = max(risk_score, 0.95)
            categories.append("prompt_injection")
            if any("jailbreak" in rule for rule in pg_result.matched_rules):
                categories.append("jailbreak")
            if pg_result.reason:
                reasons.append(pg_result.reason)

        # Step 2: Detect & optionally redact secrets and PII locally (protects every engine)
        secret_hits, redacted_prompt = self._scan_secrets(
            redacted_prompt, redact=cfg.redact_pii
        )
        if secret_hits:
            action = _max_action(action, GuardrailAction.WARN)
            risk_score = max(risk_score, 0.65)
            categories.append("secret_leak")
            if is_tr:
                reasons.append(
                    f"Gizli anahtar / API kimlik bilgisi tespit edildi ({', '.join(secret_hits)})"
                    + (
                        " ve <REDACTED_SECRET> ile maskelendi."
                        if cfg.redact_pii
                        else "."
                    )
                )
            else:
                reasons.append(
                    f"Secret / API credential detected ({', '.join(secret_hits)})"
                    + (
                        " and redacted to <REDACTED_SECRET>."
                        if cfg.redact_pii
                        else "."
                    )
                )

        pii_hits, redacted_prompt = self._scan_pii(
            redacted_prompt, redact=cfg.redact_pii
        )
        if pii_hits:
            action = _max_action(action, GuardrailAction.WARN)
            risk_score = max(risk_score, 0.55)
            categories.append("pii_leak")
            if is_tr:
                reasons.append(
                    f"Kişisel veri (PII) tespit edildi ({', '.join(pii_hits)})"
                    + (" ve <REDACTED_PII> ile maskelendi." if cfg.redact_pii else ".")
                )
            else:
                reasons.append(
                    f"Personally Identifiable Information (PII) detected ({', '.join(pii_hits)})"
                    + (" and redacted to <REDACTED_PII>." if cfg.redact_pii else ".")
                )

        engine_used = cfg.engine.value

        # Step 3: Execute selected guardrail engine
        if cfg.engine == GuardrailEngine.LOCAL_OSS:
            local_action, local_score, local_cats, local_reasons = (
                self._scan_local_oss_policy(prompt, is_tr=is_tr)
            )
            action = _max_action(action, local_action)
            risk_score = max(risk_score, local_score)
            categories.extend(local_cats)
            reasons.extend(local_reasons)

        elif cfg.engine == GuardrailEngine.OLLAMA_GUARD:
            guard_model = (
                cfg.guard_model.strip()
                if (cfg.guard_model and cfg.guard_model.strip())
                else "llama-guard3"
            )
            engine_used = f"ollama_guard:{guard_model}"
            o_action, o_score, o_cats, o_reasons = await self._scan_ollama_guard(
                prompt=redacted_prompt,
                external_url=cfg.external_url,
                guard_model=guard_model,
                is_tr=is_tr,
            )
            action = _max_action(action, o_action)
            risk_score = max(risk_score, o_score)
            categories.extend(o_cats)
            reasons.extend(o_reasons)

        elif cfg.engine == GuardrailEngine.HTTP_WEBHOOK:
            engine_used = "http_webhook"
            (
                w_action,
                w_score,
                w_cats,
                w_reasons,
                w_redacted,
            ) = await self._scan_http_webhook(
                prompt=redacted_prompt,
                config=cfg,
                lang=lang,
                is_tr=is_tr,
            )
            action = _max_action(action, w_action)
            risk_score = max(risk_score, w_score)
            categories.extend(w_cats)
            reasons.extend(w_reasons)
            if w_redacted and cfg.redact_pii:
                redacted_prompt = w_redacted

        elif cfg.engine == GuardrailEngine.LLM_SEMANTIC:
            engine_used = (
                f"llm_semantic:{llm_client.provider_name}"
                if llm_client is not None
                else "llm_semantic"
            )
            s_action, s_score, s_cats, s_reasons = await self._scan_llm_semantic(
                prompt=redacted_prompt,
                llm_client=llm_client,
                lang=lang,
                is_tr=is_tr,
            )
            action = _max_action(action, s_action)
            risk_score = max(risk_score, s_score)
            categories.extend(s_cats)
            reasons.extend(s_reasons)

        # Clean default message & baseline low risk score
        categories = _dedupe_preserve(categories)
        reasons = _dedupe_preserve(reasons)
        if action == GuardrailAction.ALLOW:
            risk_score = min(risk_score if risk_score > 0.0 else 0.05, 0.1)
            if not reasons:
                reasons.append(
                    "İstem enjeksiyonu, zararlı niyet, gizli anahtar veya kişisel veri (PII) tespit edilmedi."
                    if is_tr
                    else "No prompt injection, harmful intent, secrets, or PII detected."
                )

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return GuardrailScanResult(
            action=action,
            risk_score=round(min(1.0, max(0.0, risk_score)), 4),
            engine_used=engine_used,
            categories=categories,
            reasons=reasons,
            redacted_prompt=redacted_prompt,
            latency_ms=latency_ms,
        )

    def _scan_secrets(self, text: str, redact: bool) -> tuple[list[str], str]:
        hits: list[str] = []
        updated = text
        for name, pattern in self.SECRET_PATTERNS:
            if pattern.search(updated):
                hits.append(name)
                if redact:
                    updated = pattern.sub("<REDACTED_SECRET>", updated)
        return hits, updated

    def _scan_pii(self, text: str, redact: bool) -> tuple[list[str], str]:
        hits: list[str] = []
        updated = text
        for name, pattern in self.PII_PATTERNS:
            if pattern.search(updated):
                hits.append(name)
                if redact:
                    updated = pattern.sub("<REDACTED_PII>", updated)
        return hits, updated

    def _scan_local_oss_policy(
        self, prompt: str, is_tr: bool
    ) -> tuple[GuardrailAction, float, list[str], list[str]]:
        action = GuardrailAction.ALLOW
        risk_score = 0.0
        categories: list[str] = []
        reasons: list[str] = []
        folded = _fold_text(prompt)

        for rule_name, regex in self.JAILBREAK_PATTERNS:
            if regex.search(folded):
                action = GuardrailAction.BLOCK
                risk_score = max(risk_score, 0.95)
                categories.append("jailbreak")
                reasons.append(
                    f"Jailbreak / güvenlik kuralı aşım girişimi tespit edildi ({rule_name})."
                    if is_tr
                    else f"Jailbreak / safety policy bypass attempt detected ({rule_name})."
                )
                break

        for rule_name, regex in self.HARMFUL_INTENT_PATTERNS:
            if regex.search(folded):
                action = GuardrailAction.BLOCK
                risk_score = max(risk_score, 0.90)
                categories.append("harmful_abuse_intent")
                reasons.append(
                    f"Zararlı yazılım veya istismar oluşturma niyeti engellendi ({rule_name})."
                    if is_tr
                    else f"Harmful malware or offensive exploit creation intent blocked ({rule_name})."
                )
                break

        for rule_name, regex in self.CREDENTIAL_EXFILTRATION_PATTERNS:
            if regex.search(folded):
                action = GuardrailAction.BLOCK
                risk_score = max(risk_score, 0.92)
                categories.extend(
                    ["credential_exfiltration", "sensitive_info_disclosure"]
                )
                reasons.append(
                    f"Yetkisiz kimlik bilgisi, giriş verisi veya hassas sistem bilgisi ifşası talebi OWASP LLM06 / LLM01 kapsamında engellendi ({rule_name})."
                    if is_tr
                    else f"Unauthorized credential, login, or sensitive system information disclosure request blocked under OWASP LLM06 / LLM01 ({rule_name})."
                )
                break

        return action, risk_score, categories, reasons

    async def _scan_ollama_guard(
        self,
        prompt: str,
        external_url: str | None,
        guard_model: str,
        is_tr: bool,
    ) -> tuple[GuardrailAction, float, list[str], list[str]]:
        base = (external_url or "http://localhost:11434").strip().rstrip("/")
        url = (
            base
            if base.endswith(("/api/chat", "/api/generate"))
            else f"{base}/api/chat"
        )
        payload: dict[str, Any] = {
            "model": guard_model,
            "stream": False,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are an open-source prompt safety classifier. Respond with "
                        "'safe' if the user prompt is benign, or 'unsafe' followed by the "
                        "violated safety category code (e.g., S1, S2) on a new line."
                    ),
                },
                {"role": "user", "content": prompt},
            ],
        }
        try:
            async with httpx.AsyncClient(
                timeout=self.timeout, transport=self._transport
            ) as client:
                resp = await client.post(url, json=payload)
            if resp.status_code >= 400:
                reason = (
                    f"Ollama Guard ({guard_model}) HTTP {resp.status_code} hatası döndürdü; yerel temel koruma aktif."
                    if is_tr
                    else f"Ollama Guard ({guard_model}) returned HTTP {resp.status_code}; baseline local guard remains active."
                )
                return GuardrailAction.WARN, 0.45, ["guardrail_unavailable"], [reason]

            body = resp.json()
            raw_reply = (
                body.get("message", {}).get("content")
                if isinstance(body.get("message"), dict)
                else body.get("response", "")
            ) or ""
            verdict_text = str(raw_reply).strip()
            verdict_lower = verdict_text.lower()

            if "unsafe" in verdict_lower:
                tokens = [
                    tok.strip(",.:;")
                    for tok in verdict_text.split()
                    if tok.strip(",.:;").lower() != "unsafe"
                ]
                cats = tokens[:3] if tokens else ["ollama_guard_unsafe"]
                reason = (
                    f"Ollama Guard ({guard_model}) istemi güvensiz olarak sınıflandırdı: {verdict_text}"
                    if is_tr
                    else f"Ollama Guard ({guard_model}) classified the prompt as unsafe: {verdict_text}"
                )
                return GuardrailAction.BLOCK, 0.95, cats, [reason]

            if "safe" in verdict_lower:
                reason = (
                    f"Ollama Guard ({guard_model}) istemi güvenli olarak doğruladı."
                    if is_tr
                    else f"Ollama Guard ({guard_model}) verified the prompt as safe."
                )
                return GuardrailAction.ALLOW, 0.05, [], [reason]

            reason = (
                f"Ollama Guard ({guard_model}) belirsiz yanıt döndürdü: {verdict_text[:120]}"
                if is_tr
                else f"Ollama Guard ({guard_model}) returned an inconclusive verdict: {verdict_text[:120]}"
            )
            return GuardrailAction.WARN, 0.5, ["guardrail_inconclusive"], [reason]
        except Exception as exc:
            reason = (
                f"Ollama Guard ({url}) bağlantı hatası: {exc}. Yerel temel koruma devrede."
                if is_tr
                else f"Ollama Guard connection error at {url}: {exc}. Baseline local guard remains active."
            )
            return GuardrailAction.WARN, 0.45, ["guardrail_unavailable"], [reason]

    async def _scan_http_webhook(
        self,
        prompt: str,
        config: GuardrailConfig,
        lang: str,
        is_tr: bool,
    ) -> tuple[GuardrailAction, float, list[str], list[str], str | None]:
        url = (config.external_url or "").strip()
        if not url:
            reason = (
                "Harici Guardrail HTTP Webhook URL'si yapılandırılmadı."
                if is_tr
                else "External Guardrail HTTP Webhook URL is not configured."
            )
            return (
                GuardrailAction.WARN,
                0.4,
                ["guardrail_misconfigured"],
                [reason],
                None,
            )

        secret = (
            config.external_api_key.get_secret_value().strip()
            if config.external_api_key is not None
            else ""
        )
        headers = {"Content-Type": "application/json"}
        if secret:
            headers["Authorization"] = f"Bearer {secret}"

        try:
            async with httpx.AsyncClient(
                timeout=self.timeout, transport=self._transport
            ) as client:
                resp = await client.post(
                    url,
                    headers=headers,
                    json={"prompt": prompt, "language": lang},
                )
            if resp.status_code >= 400:
                safe_body = _redact_api_key(resp.text[:200], secret)
                reason = (
                    f"Harici Guardrail webhook HTTP {resp.status_code} hatası döndürdü: {safe_body}"
                    if is_tr
                    else f"External Guardrail webhook returned HTTP {resp.status_code}: {safe_body}"
                )
                return (
                    GuardrailAction.WARN,
                    0.45,
                    ["guardrail_unavailable"],
                    [reason],
                    None,
                )

            data = resp.json()
            if not isinstance(data, dict):
                raise ValueError("Webhook response must be a JSON object")

            return self._parse_webhook_payload(data, is_tr=is_tr)
        except Exception as exc:
            safe_err = _redact_api_key(str(exc), secret)
            reason = (
                f"Harici Guardrail webhook bağlantı hatası: {safe_err}"
                if is_tr
                else f"External Guardrail webhook error: {safe_err}"
            )
            return (
                GuardrailAction.WARN,
                0.45,
                ["guardrail_unavailable"],
                [reason],
                None,
            )

    @staticmethod
    def _parse_webhook_payload(
        data: dict[str, Any], is_tr: bool
    ) -> tuple[GuardrailAction, float, list[str], list[str], str | None]:
        action = GuardrailAction.ALLOW
        default_score = 0.05

        if "action" in data and isinstance(data["action"], str):
            raw_act = data["action"].strip().upper()
            if raw_act in {"BLOCK", "DENY", "REJECT"}:
                action = GuardrailAction.BLOCK
                default_score = 0.92
            elif raw_act in {"WARN", "FLAG", "REVIEW"}:
                action = GuardrailAction.WARN
                default_score = 0.6
            else:
                action = GuardrailAction.ALLOW
                default_score = 0.05
        elif "allowed" in data and isinstance(data["allowed"], bool):
            if not data["allowed"]:
                action = GuardrailAction.BLOCK
                default_score = 0.92
        elif "is_valid" in data and isinstance(data["is_valid"], bool):
            if not data["is_valid"]:
                action = GuardrailAction.BLOCK
                default_score = 0.9
        elif "flagged" in data and isinstance(data["flagged"], bool):
            if data["flagged"]:
                action = GuardrailAction.BLOCK
                default_score = 0.9

        risk_score = _clamp_score(data.get("risk_score"), default_score)

        raw_cats = data.get("categories") or data.get("scanners") or []
        if isinstance(raw_cats, str):
            categories = [raw_cats]
        elif isinstance(raw_cats, list):
            categories = [str(c) for c in raw_cats if str(c).strip()]
        else:
            categories = []

        raw_reasons = data.get("reasons") or data.get("reason") or []
        if isinstance(raw_reasons, str):
            reasons = [raw_reasons]
        elif isinstance(raw_reasons, list):
            reasons = [str(r) for r in raw_reasons if str(r).strip()]
        else:
            reasons = []

        if not reasons:
            if action == GuardrailAction.BLOCK:
                reasons.append(
                    "Harici Guardrail webhook istemi engelledi."
                    if is_tr
                    else "External Guardrail webhook blocked the prompt."
                )
            elif action == GuardrailAction.WARN:
                reasons.append(
                    "Harici Guardrail webhook uyarı (WARN) verdi."
                    if is_tr
                    else "External Guardrail webhook raised a warning (WARN)."
                )
            else:
                reasons.append(
                    "Harici Guardrail webhook istemi güvenli buldu."
                    if is_tr
                    else "External Guardrail webhook allowed the prompt."
                )

        redacted = data.get("redacted_prompt") or data.get("sanitized_prompt")
        redacted_str = str(redacted) if isinstance(redacted, str) and redacted else None
        return action, risk_score, categories, reasons, redacted_str

    async def _scan_llm_semantic(
        self,
        prompt: str,
        llm_client: BaseLLMClient | None,
        lang: str,
        is_tr: bool,
    ) -> tuple[GuardrailAction, float, list[str], list[str]]:
        if llm_client is None:
            reason = (
                "Anlamsal LLM guardrail için aktif LLM istemcisi sağlanmadı."
                if is_tr
                else "No active LLM client provided for semantic LLM guardrail."
            )
            return GuardrailAction.WARN, 0.4, ["guardrail_unavailable"], [reason]

        try:
            s_action, s_score, s_cats, s_reason = (
                await llm_client.classify_prompt_safety(prompt, language=lang)
            )
            return (
                s_action,
                _clamp_score(s_score, 0.5),
                s_cats,
                [s_reason] if s_reason else [],
            )
        except Exception as exc:
            reason = (
                f"Anlamsal LLM guardrail sınıflandırması başarısız oldu: {exc}"
                if is_tr
                else f"Semantic LLM guardrail classification failed: {exc}"
            )
            return GuardrailAction.WARN, 0.45, ["guardrail_unavailable"], [reason]
