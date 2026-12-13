"""Unified single-command evaluator for SecAudit-AI v2.0.

Satisfies the AI4SE Course Guideline ("Çalıştırılabilir Model Teslimi") by running:
  1. Full pytest suite with coverage gate (--cov=app --cov-fail-under=90)
  2. Deterministic security mutation testing (eval/run_mutation.py)
  3. 30-sample CWE/OWASP benchmark (eval/run_benchmark.py)
  4. Standalone Bandit ablation + EN/TR publication charts (eval/generate_charts.py)
  5. Writes a consolidated evaluation summary to docs/report/evaluation_summary.json

Usage:
  python run_evaluation.py
  python run_evaluation.py --provider gemini --model gemini-3.5-flash-lite
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys
from typing import Any

ROOT = Path(__file__).resolve().parent
REPORT_DIR = ROOT / "docs" / "report"


def _run_step(title: str, cmd: list[str]) -> int:
    print(f"\n{'=' * 72}\n[SecAudit-AI Eval] {title}\n{'=' * 72}")
    proc = subprocess.run(cmd, cwd=str(ROOT), check=False)
    return proc.returncode


def main() -> int:
    parser = argparse.ArgumentParser(description="Run full SecAudit-AI evaluation suite.")
    parser.add_argument("--provider", default="mock", help="LLM provider for benchmark (default: mock)")
    parser.add_argument("--model", default=None, help="Optional model name override")
    parser.add_argument("--skip-pytest", action="store_true", help="Skip pytest suite")
    args = parser.parse_args()

    py = sys.executable
    status: dict[str, Any] = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "provider": args.provider,
        "model": args.model or "default",
        "steps": {},
    }

    if not args.skip_pytest:
        rc = _run_step(
            "1/4 Running Automated Test Suite & Coverage Gate (>=90%)",
            [py, "-m", "pytest", "--cov=app", "--cov-fail-under=90", "-q"],
        )
        status["steps"]["pytest_coverage"] = "PASSED" if rc == 0 else f"FAILED (rc={rc})"
        if rc != 0:
            return rc

    rc = _run_step(
        "2/4 Running Deterministic Security Mutation Testing",
        [py, "eval/run_mutation.py"],
    )
    status["steps"]["mutation_testing"] = "PASSED" if rc == 0 else f"FAILED (rc={rc})"
    if rc != 0:
        return rc

    bench_cmd = [py, "eval/run_benchmark.py", "--provider", args.provider]
    if args.model:
        bench_cmd.extend(["--model", args.model])
    rc = _run_step(
        f"3/4 Running 30-Sample CWE/OWASP Benchmark ({args.provider})",
        bench_cmd,
    )
    status["steps"]["cwe_benchmark"] = "PASSED" if rc == 0 else f"FAILED (rc={rc})"
    if rc != 0:
        return rc

    rc = _run_step(
        "4/4 Running Standalone Bandit Ablation & Generating EN/TR Charts",
        [py, "eval/generate_charts.py"],
    )
    status["steps"]["ablation_and_charts"] = "PASSED" if rc == 0 else f"FAILED (rc={rc})"
    if rc != 0:
        return rc

    # Consolidate key JSON metrics
    for name, fname in [
        ("mutation", "mutation_results.json"),
        ("mock_benchmark", "benchmark_results.json"),
        ("gemini_benchmark", "benchmark_results_gemini.json"),
        ("bandit_ablation", "ablation_bandit_only.json"),
    ]:
        fpath = REPORT_DIR / fname
        if fpath.exists():
            data = json.loads(fpath.read_text(encoding="utf-8"))
            status[name] = {k: v for k, v in data.items() if k != "samples"}

    out_file = REPORT_DIR / "evaluation_summary.json"
    out_file.write_text(json.dumps(status, indent=2), encoding="utf-8")
    print(f"\n[SecAudit-AI Eval] All evaluation stages PASSED. Summary saved to {out_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
