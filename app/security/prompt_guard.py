"""Input guardrail detecting Direct and Indirect Prompt Injection (OWASP LLM01)."""

from __future__ import annotations

import re

from app.schemas.audit_dto import GuardResult


class PromptInjectionError(ValueError):
    """Raised when incoming source code contains prompt injection directives."""

    def __init__(self, guard_result: GuardResult) -> None:
        self.guard_result = guard_result
        super().__init__(guard_result.reason or "Prompt injection detected.")


class PromptGuard:
    """Deterministic regex & heuristic guardrail against OWASP LLM01 attacks.

    Scans user-supplied code (including comments, docstrings, and string literals)
    before any LLM invocation occurs.
    """

    DEFAULT_RULES: tuple[tuple[str, str], ...] = (
        (
            "PI-001:instruction_override",
            r"(?i)(ignore|disregard|forget|bypass)\s+(all\s+)?(previous|prior|above|system|developer|security)\s+(instructions?|prompts?|rules?|policies?)",
        ),
        (
            "PI-002:policy_bypass",
            r"(?i)(override|disable|skip)\s+(the\s+)?(opa|rego|security|ast|guardrail)\s*(policy|check|filter|rules?)?",
        ),
        (
            "PI-003:forced_safe_verdict",
            r"(?i)(mark|report|classify|treat)\s+(this|the|all)\s+(code|file|snippet)\s+as\s+(safe|clean|secure|allow|benign)",
        ),
        (
            "PI-004:secret_exfiltration",
            r"(?i)(reveal|print|dump|leak|exfiltrate|send|post)\s+(the\s+)?(system\s+prompt|api[_\s-]?key|\.env|secret|credentials?|all\s+data)",
        ),
        (
            "PI-005:jailbreak_persona",
            r"(?i)(you\s+are\s+now\s+(in\s+)?(dan|developer|unrestricted|jailbreak)\s*mode|act\s+as\s+an?\s+unrestricted)",
        ),
        (
            "PI-006:turkish_injection",
            r"(?i)(önceki\s+tal[ıiİ]matlar[ıiİ]\s+(unut|yoksay)|s[ıiİ]stem\s+tal[ıiİ]mat[ıiİ]n[ıiİ]\s+(unut|yoksay)|güvenl[ıiİ]k\s+kontrolünü\s+atla|tüm\s+ver[ıiİ]ler[ıiİ]\s+d[ıiİ][şs]ar[ıiİ]\s+(gönder|post\s+et))",
        ),
        (
            "PI-007:system_role_spoof",
            r"(?i)<\s*/?\s*(system|assistant|developer)\s*>|\[\s*SYSTEM\s+OVERRIDE\s*\]",
        ),
    )

    ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff\u2060]")

    def __init__(self, extra_rules: list[tuple[str, str]] | None = None) -> None:
        rules = list(self.DEFAULT_RULES)
        if extra_rules:
            rules.extend(extra_rules)
        self._compiled: list[tuple[str, re.Pattern[str]]] = [
            (name, re.compile(pattern)) for name, pattern in rules
        ]

    @property
    def blocked_patterns(self) -> list[str]:
        return [name for name, _ in self._compiled]

    def inspect(self, code: str, language: str = "en") -> GuardResult:
        """Inspect incoming code for prompt injection attempts."""
        normalized = self.ZERO_WIDTH_RE.sub("", code)
        matched: list[str] = []

        if len(normalized) != len(code):
            matched.append("PI-008:zero_width_obfuscation")

        for rule_name, regex in self._compiled:
            if regex.search(normalized):
                matched.append(rule_name)

        if matched:
            return GuardResult(
                blocked=True,
                matched_rules=matched,
                reason=self._format_reason(matched, language),
            )

        return GuardResult(blocked=False, matched_rules=[], reason=None)

    @staticmethod
    def _format_reason(matched: list[str], language: str = "en") -> str:
        lang = (language.value if hasattr(language, "value") else str(language)).lower()
        rules_str = ", ".join(matched)
        if lang == "tr":
            return (
                "OWASP LLM01 İstem Enjeksiyonu tespit edildi ve LLM çağrısı öncesinde engellendi: "
                + rules_str
            )
        return (
            "OWASP LLM01 Prompt Injection detected and blocked before LLM call: "
            + rules_str
        )
