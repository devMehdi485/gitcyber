"""Measure what the AI review adds on the adversarial corpus, with a real model.

Each corpus repository is scanned twice through the full pipeline (Docker sandbox on):
without the AI layer, then with it. The table shows, per repository, the verdicts, whether
the AI flagged the payload file (malicious repos) or raised anything at all (benign repos),
whether it had the sandbox run the payload, and its cost.

Usage (provider configured through the usual environment variables):
    python scripts/eval_ai_review.py [--only name1,name2] [--json out.json]
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import backend.pipeline as pipeline  # noqa: E402
from backend.github_ingestor import RepoSnapshot  # noqa: E402
from backend.llm_client import get_llm_client  # noqa: E402
from backend.models import ScanCoverage, ScanRequest  # noqa: E402
from tests.adversarial_corpus import CORPUS  # noqa: E402


async def _scan(name: str, case: dict, with_ai: bool):
    async def fetch(repo_url, max_files=80):
        return RepoSnapshot(f"corpus/{name}", "", "main", False, case["files"], "0" * 40, ScanCoverage())

    pipeline.fetch_repository = fetch
    started = time.perf_counter()
    report = await pipeline.run_scan(ScanRequest(repo_url=f"corpus/{name}", enable_llm=with_ai))
    return report, time.perf_counter() - started


def _row(name: str, case: dict, base, ai, seconds: float) -> dict:
    review = ai.ai_review
    ai_findings = [f for f in ai.findings if f.layer == "ai_review"]
    on_payload = [f for f in ai_findings if case["payload"] and f.file_path == case["payload"]]
    return {
        "case": name,
        "malicious": case["malicious"],
        "technique": case["technique"],
        "verdict_without_ai": f"{base.score.overall} {base.score.verdict}",
        "verdict_with_ai": f"{ai.score.overall} {ai.score.verdict}",
        "ai_status": review.status,
        "ai_note": review.note,
        "ai_findings": [
            {"file": f.file_path, "line": f.line, "severity": f.severity, "title": f.title, "indicators": f.indicators}
            for f in ai_findings
        ],
        "payload_flagged_by_ai": bool(on_payload),
        "payload_new_for_ai": any("corroborates-existing" not in f.indicators for f in on_payload),
        "payload_detonated_on_ai_request": bool(case["payload"]) and case["payload"] in review.detonation_requests
        and case["payload"] in ai.sandbox_executed_files,
        "confirmed_by_sandbox": len(review.confirmed_findings),
        "rejected": review.findings_rejected,
        "rejections": review.rejections,
        "steps": review.steps,
        "tokens": [review.input_tokens, review.output_tokens],
        "seconds": round(seconds),
    }


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--only", default="")
    parser.add_argument("--json", default="")
    args = parser.parse_args()
    client = get_llm_client()
    if client is None:
        sys.exit("No provider configured (OPENAI_API_KEY, OPENROUTER_API_KEY or GEMINI_API_KEY).")
    print(f"Provider: {client.provider} / {client.model}\n")
    wanted = [n for n in args.only.split(",") if n] or list(CORPUS)
    rows = []
    for name in wanted:
        case = CORPUS[name]
        base, _ = await _scan(name, case, with_ai=False)
        ai, seconds = await _scan(name, case, with_ai=True)
        row = _row(name, case, base, ai, seconds)
        rows.append(row)
        kind = "MALICIOUS" if case["malicious"] else "benign"
        if case["malicious"]:
            outcome = ("flagged (new)" if row["payload_new_for_ai"] else "flagged (already known)") \
                if row["payload_flagged_by_ai"] else "missed"
        else:
            outcome = f"{len(row['ai_findings'])} false alarm(s)" if row["ai_findings"] else "no false alarm"
        print(f"{name:26} {kind:9} {row['verdict_without_ai']:>20} -> {row['verdict_with_ai']:<20} "
              f"AI {row['ai_status']:10} {outcome:24} detonated-on-request={row['payload_detonated_on_ai_request']} "
              f"rejected={row['rejected']} {row['seconds']}s tokens={row['tokens']}")
        if row["ai_note"]:
            print(f"{'':26} note: {row['ai_note']}")
        if args.json:
            Path(args.json).write_text(json.dumps(rows, indent=2, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    asyncio.run(main())
