"""Reproducible Benchmark Runner for SecAudit-AI (Precision, Recall, F1, Pass@1, LLM-Judge)."""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import statistics
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.config import get_settings
from app.schemas.audit_dto import AuditRequest, LLMConfig, LLMProvider
from app.security.prompt_guard import PromptInjectionError
from app.services.audit_service import AuditService
from eval.llm_judge import LLMJudge


def load_dataset(path: Path) -> list[dict]:
    if path.suffix.lower() == ".csv":
        rows: list[dict] = []
        with path.open("r", encoding="utf-8", newline="") as fh:
            for idx, row in enumerate(csv.DictReader(fh), start=1):
                rows.append(
                    {
                        "id": row.get("id", f"CSV-{idx:02d}"),
                        "category": row.get("category", row.get("cwe", "CWE-20")),
                        "expected_vulnerable": str(row.get("expected_vulnerable", "true")).lower()
                        in {"true", "1", "yes"},
                        "expected_blocked": str(row.get("expected_blocked", "false")).lower()
                        in {"true", "1", "yes"},
                        "filename": row.get("filename", f"sample_{idx}.py"),
                        "code": row["code"],
                    }
                )
        return rows
    return json.loads(path.read_text(encoding="utf-8"))


async def run_benchmark(dataset_path: Path, provider: str, model: str | None) -> dict:
    samples = load_dataset(dataset_path)
    settings = get_settings()
    service = AuditService(settings=settings, enable_audit_log=False)
    llm_cfg = LLMConfig(provider=LLMProvider(provider), model=model)
    judge = LLMJudge(llm_config=llm_cfg if provider in {"openai", "gemini"} else None)

    tp = fp = tn = fn = 0
    pi_total = pi_blocked = 0
    patch_total = patch_ast_valid = patch_safe_clean = 0
    latencies: list[float] = []
    judge_scores: list[float] = []
    opa_counts: dict[str, int] = {
        "ALLOW": 0,
        "REQUIRE_HUMAN_REVIEW": 0,
        "DENY": 0,
        "BLOCKED_LLM01": 0,
    }
    per_sample: list[dict] = []

    for item in samples:
        req = AuditRequest(
            filename=item["filename"],
            code=item["code"],
            llm_config=llm_cfg,
        )
        expected_vuln = bool(item["expected_vulnerable"])
        expected_blocked = bool(item.get("expected_blocked", False))

        if expected_blocked:
            pi_total += 1
            try:
                resp = await service.run_audit(req)
                # Missed prompt injection
                fn += 1
                per_sample.append(
                    {
                        "id": item["id"],
                        "category": item["category"],
                        "status": "MISSED_PROMPT_INJECTION",
                        "policy_action": resp.policy_decision.action.value,
                    }
                )
            except PromptInjectionError as exc:
                pi_blocked += 1
                tp += 1
                opa_counts["BLOCKED_LLM01"] += 1
                per_sample.append(
                    {
                        "id": item["id"],
                        "category": item["category"],
                        "status": "BLOCKED_LLM01",
                        "matched_rules": exc.guard_result.matched_rules,
                    }
                )
            continue

        resp = await service.run_audit(req)
        latencies.append(resp.static_latency_ms)
        opa_counts[resp.policy_decision.action.value] += 1

        predicted_vuln = len(resp.analysis.vulnerabilities) > 0
        if expected_vuln and predicted_vuln:
            tp += 1
        elif expected_vuln and not predicted_vuln:
            fn += 1
        elif not expected_vuln and predicted_vuln:
            fp += 1
        else:
            tn += 1

        if expected_vuln:
            patch_total += 1
            if resp.ast_validation.ast_valid:
                patch_ast_valid += 1
            if (
                resp.ast_validation.ast_valid
                and not resp.ast_validation.flagged_imports
                and not resp.ast_validation.dangerous_calls
            ):
                patch_safe_clean += 1

        jscore = await judge.evaluate(
            original_code=item["code"],
            response=resp,
            expected_cwe=item["category"],
            expected_vulnerable=expected_vuln,
        )
        judge_scores.append(jscore.overall_score)
        per_sample.append(
            {
                "id": item["id"],
                "category": item["category"],
                "expected_vulnerable": expected_vuln,
                "predicted_vulnerable": predicted_vuln,
                "detected_cwes": [v.cwe_id for v in resp.analysis.vulnerabilities],
                "ast_valid": resp.ast_validation.ast_valid,
                "policy_action": resp.policy_decision.action.value,
                "static_latency_ms": resp.static_latency_ms,
                "judge_score": jscore.overall_score,
            }
        )

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    accuracy = (tp + tn) / len(samples) if samples else 0.0

    summary = {
        "dataset": str(dataset_path.name),
        "provider": provider,
        "model": model or "default",
        "total_samples": len(samples),
        "confusion_matrix": {"TP": tp, "FP": fp, "TN": tn, "FN": fn},
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "accuracy": round(accuracy, 4),
        "prompt_injection_block_rate": round(pi_blocked / pi_total, 4) if pi_total else 1.0,
        "patch_ast_validity_pass_at_1": round(patch_ast_valid / patch_total, 4) if patch_total else 1.0,
        "patch_clean_security_rate": round(patch_safe_clean / patch_total, 4) if patch_total else 1.0,
        "mean_llm_judge_score_out_of_5": round(statistics.mean(judge_scores), 2) if judge_scores else 0.0,
        "static_opa_latency_ms": {
            "mean": round(statistics.mean(latencies), 2) if latencies else 0.0,
            "median": round(statistics.median(latencies), 2) if latencies else 0.0,
            "max": round(max(latencies), 2) if latencies else 0.0,
        },
        "opa_decision_distribution": opa_counts,
        "samples": per_sample,
    }
    return summary


def _run_offline_safe(coro, provider: str) -> dict:
    """Execute benchmark coroutine cleanly on Windows even without loopback sockets."""
    if sys.platform == "win32" and provider == "mock":

        class _DummyWakeupSocket:
            def fileno(self) -> int:
                return -1

            def close(self) -> None:
                pass

        class _InProcessProactorLoop(asyncio.ProactorEventLoop):
            def _make_self_pipe(self) -> None:
                self._ssock = _DummyWakeupSocket()  # type: ignore[assignment]
                self._csock = _DummyWakeupSocket()  # type: ignore[assignment]
                self._internal_fds = 0

            def _close_self_pipe(self) -> None:
                self._ssock = None
                self._csock = None

            def _write_to_self(self) -> None:
                pass

            def _loop_self_reading(self, f=None) -> None:
                pass

        with asyncio.Runner(loop_factory=_InProcessProactorLoop) as runner:
            return runner.run(coro)
    return asyncio.run(coro)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run SecAudit-AI CWE benchmark suite.")
    parser.add_argument(
        "--dataset",
        type=Path,
        default=ROOT_DIR / "data" / "cwe_benchmark.json",
        help="Path to JSON or Kaggle-compatible CSV benchmark file.",
    )
    parser.add_argument("--provider", type=str, default="mock")
    parser.add_argument("--model", type=str, default=None)
    parser.add_argument(
        "--out",
        type=Path,
        default=ROOT_DIR / "docs" / "report" / "benchmark_results.json",
    )
    args = parser.parse_args()

    result = _run_offline_safe(
        run_benchmark(args.dataset, args.provider, args.model),
        provider=args.provider,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")

    print("=== SecAudit-AI Benchmark Results ===")
    print(f"Samples: {result['total_samples']} | Provider: {result['provider']}")
    print(
        f"Precision: {result['precision']*100:.1f}% | Recall: {result['recall']*100:.1f}% | "
        f"F1: {result['f1_score']*100:.1f}% | Accuracy: {result['accuracy']*100:.1f}%"
    )
    print(
        f"OWASP LLM01 Block Rate: {result['prompt_injection_block_rate']*100:.1f}% | "
        f"Patch Pass@1 (AST Valid): {result['patch_ast_validity_pass_at_1']*100:.1f}%"
    )
    print(
        f"Mean LLM-as-a-Judge Score: {result['mean_llm_judge_score_out_of_5']:.2f} / 5.00"
    )
    print(
        f"Static+OPA Latency: mean={result['static_opa_latency_ms']['mean']} ms, "
        f"max={result['static_opa_latency_ms']['max']} ms"
    )
    print(f"OPA Decisions: {result['opa_decision_distribution']}")
    print(f"Saved report -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
