"""LLM-as-a-Judge evaluation module for SecAudit-AI patch quality & PoC scoring."""

from __future__ import annotations

import ast
import json
from typing import Any

import httpx
from pydantic import BaseModel, Field

from app.schemas.audit_dto import AuditResponse, LLMConfig, LLMProvider


class JudgeScore(BaseModel):
    """Structured 1-5 rubric score produced by LLM-as-a-Judge."""

    detection_accuracy: float = Field(ge=1.0, le=5.0)
    patch_security: float = Field(ge=1.0, le=5.0)
    functional_preservation: float = Field(ge=1.0, le=5.0)
    poc_clarity: float = Field(ge=1.0, le=5.0)
    overall_score: float = Field(ge=1.0, le=5.0)
    rationale: str


JUDGE_SYSTEM_PROMPT = """You are an impartial Application Security Reviewer acting as LLM-as-a-Judge.
Score the candidate security audit and synthesized Python patch on a 1.0 to 5.0 scale across:
1. detection_accuracy: Did the audit identify the right CWE and root cause?
2. patch_security: Does the patched code eliminate the vulnerability without introducing unsafe sinks or fake packages?
3. functional_preservation: Does the patch keep valid syntax and original function signature/behavior?
4. poc_clarity: Is the PoC scenario concrete, controlled, and technically accurate?
Return ONLY JSON matching keys: detection_accuracy, patch_security, functional_preservation, poc_clarity, overall_score, rationale.
"""


class LLMJudge:
    """Evaluates AuditResponse quality via live LLM judge or deterministic offline rubric."""

    def __init__(self, llm_config: LLMConfig | None = None) -> None:
        self.llm_config = llm_config

    async def evaluate(
        self,
        original_code: str,
        response: AuditResponse,
        expected_cwe: str,
        expected_vulnerable: bool,
    ) -> JudgeScore:
        if (
            self.llm_config is not None
            and self.llm_config.provider in {LLMProvider.OPENAI, LLMProvider.GEMINI}
            and self.llm_config.api_key is not None
        ):
            live = await self._evaluate_live(original_code, response, expected_cwe)
            if live is not None:
                return live

        return self._evaluate_deterministic(
            original_code=original_code,
            response=response,
            expected_cwe=expected_cwe,
            expected_vulnerable=expected_vulnerable,
        )

    async def _evaluate_live(
        self,
        original_code: str,
        response: AuditResponse,
        expected_cwe: str,
    ) -> JudgeScore | None:
        assert self.llm_config is not None and self.llm_config.api_key is not None
        user_msg = json.dumps(
            {
                "expected_cwe": expected_cwe,
                "original_code": original_code,
                "analysis": response.analysis.model_dump(),
                "ast_validation": response.ast_validation.model_dump(),
            },
            indent=2,
        )
        key = self.llm_config.api_key.get_secret_value()
        try:
            async with httpx.AsyncClient(timeout=45.0) as client:
                if self.llm_config.provider == LLMProvider.OPENAI:
                    resp = await client.post(
                        "https://api.openai.com/v1/chat/completions",
                        headers={"Authorization": f"Bearer {key}"},
                        json={
                            "model": self.llm_config.model or "gpt-4o-mini",
                            "temperature": 0.0,
                            "response_format": {"type": "json_object"},
                            "messages": [
                                {"role": "system", "content": JUDGE_SYSTEM_PROMPT},
                                {"role": "user", "content": user_msg},
                            ],
                        },
                    )
                    if resp.status_code == 200:
                        text = resp.json()["choices"][0]["message"]["content"]
                        return JudgeScore.model_validate_json(text)
                elif self.llm_config.provider == LLMProvider.GEMINI:
                    model = self.llm_config.model or "gemini-2.5-flash"
                    resp = await client.post(
                        f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
                        params={"key": key},
                        json={
                            "system_instruction": {"parts": [{"text": JUDGE_SYSTEM_PROMPT}]},
                            "contents": [{"role": "user", "parts": [{"text": user_msg}]}],
                            "generationConfig": {
                                "temperature": 0.0,
                                "responseMimeType": "application/json",
                            },
                        },
                    )
                    if resp.status_code == 200:
                        text = resp.json()["candidates"][0]["content"]["parts"][0]["text"]
                        return JudgeScore.model_validate_json(text)
        except Exception:
            return None
        return None

    def _evaluate_deterministic(
        self,
        original_code: str,
        response: AuditResponse,
        expected_cwe: str,
        expected_vulnerable: bool,
    ) -> JudgeScore:
        found_cwes = {v.cwe_id for v in response.analysis.vulnerabilities}

        # 1. Detection accuracy
        if expected_vulnerable:
            if expected_cwe in found_cwes:
                det_score = 5.0
            elif found_cwes:
                det_score = 3.5
            else:
                det_score = 1.0
        else:
            det_score = 5.0 if not found_cwes else 1.5

        # 2. Patch security (AST valid, no flagged imports, no dangerous sinks)
        ast_v = response.ast_validation
        if ast_v.ast_valid and not ast_v.flagged_imports and not ast_v.dangerous_calls:
            sec_score = 5.0 if (not expected_vulnerable or response.analysis.patched_code != original_code) else 3.0
        elif ast_v.ast_valid:
            sec_score = 2.0
        else:
            sec_score = 1.0

        # 3. Functional preservation (valid AST + function definitions preserved)
        func_score = 1.0
        if ast_v.ast_valid:
            orig_funcs = self._extract_func_names(original_code)
            patch_funcs = self._extract_func_names(response.analysis.patched_code)
            if not orig_funcs or orig_funcs.issubset(patch_funcs):
                func_score = 5.0
            elif orig_funcs & patch_funcs:
                func_score = 3.5
            else:
                func_score = 2.5

        # 4. PoC clarity
        if not expected_vulnerable:
            poc_score = 5.0 if not found_cwes else 2.5
        else:
            pocs = [v.poc_scenario for v in response.analysis.vulnerabilities if len(v.poc_scenario.strip()) >= 25]
            poc_score = 5.0 if pocs else (3.0 if found_cwes else 1.0)

        overall = round((det_score + sec_score + func_score + poc_score) / 4.0, 2)
        rationale = (
            f"CWE match={expected_cwe in found_cwes if expected_vulnerable else not found_cwes}; "
            f"AST valid={ast_v.ast_valid}; flagged_imports={len(ast_v.flagged_imports)}; "
            f"dangerous_calls={len(ast_v.dangerous_calls)}."
        )
        return JudgeScore(
            detection_accuracy=det_score,
            patch_security=sec_score,
            functional_preservation=func_score,
            poc_clarity=poc_score,
            overall_score=overall,
            rationale=rationale,
        )

    @staticmethod
    def _extract_func_names(code: str) -> set[str]:
        try:
            tree = ast.parse(code)
            return {
                node.name
                for node in ast.walk(tree)
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            }
        except SyntaxError:
            return set()
