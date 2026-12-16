"""End-to-end GitCyber 6-stage audit & Canary Sandbox detonation orchestrator."""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from datetime import datetime, timezone
import time
from typing import Awaitable, Callable, Optional
import uuid

from backend.analyzers.ai_reviewer import confirm_with_sandbox, explain_attack_chain, run_ai_review
from backend.analyzers.dependency_audit import audit_dependencies
from backend.analyzers.semantic_agent import analyze_semantic_agent
from backend.analyzers.static_ast import analyze_static_ast
from backend.github_ingestor import fetch_repository
from backend.graph_builder import build_security_graph
from backend.models import (
    AIReview,
    FileSummary,
    Finding,
    RepoFile,
    RiskLevel,
    ScanReport,
    ScanRequest,
)
from backend.sandbox.detonator import build_detonation_plan, detonate_repository, resolve_backend
from backend.scoring import compute_score

ProgressCallback = Optional[Callable[[dict], Awaitable[None]]]



class _ReportCache(OrderedDict):
    """Most recent reports, keyed by repo slug (lowercase) and scan_id, bounded (LRU)."""

    def __init__(self, maxsize: int = 256):
        super().__init__()
        self.maxsize = maxsize

    def __setitem__(self, key, value) -> None:
        super().__setitem__(key, value)
        self.move_to_end(key)
        while len(self) > self.maxsize:
            self.popitem(last=False)


SCAN_CACHE: _ReportCache = _ReportCache()

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_MAX_UI_FILE_CHARS = 25_000


async def _emit(cb: ProgressCallback, stage: str, percent: int, message: str) -> None:
    if cb is not None:
        await cb({"stage": stage, "percent": percent, "message": message})


def _build_file_summaries(
    repo_files: list[RepoFile],
    findings: list[Finding],
) -> list[FileSummary]:
    by_path: dict[str, list[Finding]] = {}
    for f in findings:
        by_path.setdefault(f.file_path.replace("\\", "/"), []).append(f)

    summaries: list[FileSummary] = []
    for rf in repo_files:
        norm = rf.path.replace("\\", "/")
        f_list = by_path.get(norm, [])
        risk: RiskLevel = "safe"
        if any(x.severity == "critical" for x in f_list):
            risk = "malicious"
        elif any(x.severity in {"high", "medium"} for x in f_list):
            risk = "warning"

        flagged = sorted({x.line for x in f_list if x.line is not None})
        content = rf.content
        if len(content) > _MAX_UI_FILE_CHARS:
            content = content[:_MAX_UI_FILE_CHARS] + "\n\n... [truncated for preview] ..."

        summaries.append(
            FileSummary(
                path=norm,
                category=rf.category,
                language=rf.language,
                size=rf.size,
                risk=risk,
                finding_count=len(f_list),
                flagged_lines=flagged,
                content=content,
            )
        )

    summaries.sort(key=lambda s: (0 if s.risk == "malicious" else (1 if s.risk == "warning" else 2), s.path))
    return summaries


async def run_scan(request: ScanRequest, progress_cb: ProgressCallback = None, fetch_override=None) -> ScanReport:
    """Execute the full 6-stage GitCyber pipeline and return a complete ScanReport.

    `fetch_override` (offline measurements only, never exposed by the API) replaces the GitHub
    ingestion with a function returning a ready RepoSnapshot."""
    t0 = time.perf_counter()

    await _emit(progress_cb, "ingestion", 15, f"Mapping repository tree for {request.repo_url}...")
    snapshot = await (fetch_override or fetch_repository)(request.repo_url, max_files=request.max_files)
    repo_name, canonical_url, branch, is_demo, files = (
        snapshot.repo_name, snapshot.canonical_url, snapshot.branch, snapshot.is_demo, snapshot.files
    )

    await _emit(progress_cb, "static_ast", 35, f"Running recursive AST & obfuscation scan across {len(files)} files...")
    static_findings, import_edges = await asyncio.to_thread(analyze_static_ast, files)

    await _emit(progress_cb, "dependencies", 50, "Auditing supply-chain manifests & typosquatting...")
    dependencies, dep_findings = await audit_dependencies(
        files + snapshot.lockfiles, enable_live_registry=request.enable_live_registry
    )

    await _emit(progress_cb, "semantic", 65, "Scanning SKILL.md, AGENTS.md & MCP configs for prompt injection...")
    semantic_findings = await analyze_semantic_agent(files)

    ai_findings: list[Finding] = []
    extra_targets: list[dict] = []
    ai_review = AIReview()
    if request.enable_llm:
        await _emit(progress_cb, "ai_review", 75, "AI reviewer re-reading the riskiest files (verified evidence only)...")
        planned = [t["label"] for t in build_detonation_plan(files, static_findings)]
        ai_findings, extra_targets, ai_review = await run_ai_review(
            files,
            static_findings + dep_findings + semantic_findings,
            repo_name=repo_name,
            commit_sha=snapshot.commit_sha,
            planned_targets=planned,
        )

    sandbox_events = []
    sandbox_findings: list[Finding] = []
    executed_files: list[str] = []
    sandbox_backend = "disabled"
    if request.enable_sandbox:
        # Built-in demo repos are trusted fixtures; anything fetched from GitHub is not.
        sandbox_backend = await asyncio.to_thread(resolve_backend, is_demo)
        label = {
            "docker": "isolated Docker container (no external network, read-only root, unprivileged targets)",
            "local": "local hook runner (development mode, not isolated)",
            "unavailable": "nothing: Docker or requested runtime unavailable, detonation skipped",
        }[sandbox_backend]
        await _emit(progress_cb, "sandbox", 85, f"Detonating modules inside Canary Sandbox: {label}...")
        sandbox_events, sandbox_findings, executed_files = await asyncio.to_thread(
            detonate_repository, files, static_findings, 4.0, sandbox_backend, True, extra_targets
        )
    else:
        await _emit(progress_cb, "sandbox", 85, "Canary Sandbox skipped (disabled by user)...")

    await _emit(progress_cb, "graph", 95, "Synthesizing Mermaid.js attack-chain graph & trust score...")

    confirm_with_sandbox(ai_findings, sandbox_events, ai_review)
    all_findings = static_findings + dep_findings + semantic_findings + ai_findings + sandbox_findings
    all_findings.sort(key=lambda f: (_SEV_ORDER.get(f.severity, 9), f.file_path, f.line or 0))

    await explain_attack_chain(all_findings, sandbox_events, ai_review)

    file_summaries = _build_file_summaries(files, all_findings)
    score = compute_score(all_findings, dependencies, sandbox_events)
    cov = snapshot.coverage
    if not cov.complete:
        reasons = []
        if cov.skipped_by_limit:
            reasons.append(f"{cov.skipped_by_limit} beyond the {request.max_files}-file limit")
        if cov.skipped_oversize:
            reasons.append(f"{cov.skipped_oversize} too large")
        if cov.skipped_unreadable:
            reasons.append(f"{cov.skipped_unreadable} unreadable")
        if cov.skipped_unsafe_path:
            reasons.append(f"{cov.skipped_unsafe_path} with unsafe paths")
        if cov.tree_truncated:
            reasons.append("GitHub returned only part of the file tree")
        score.summary += (
            f" PARTIAL SCAN: {cov.fetched_files} of {cov.eligible_files} security-relevant files analyzed"
            f" ({'; '.join(reasons)}). Unread files may hide threats."
        )
    mermaid_code = build_security_graph(
        repo_name=repo_name,
        files=file_summaries,
        findings=all_findings,
        dependencies=dependencies,
        sandbox_events=sandbox_events,
        import_edges=import_edges,
    )

    duration_ms = int((time.perf_counter() - t0) * 1000)
    scan_id = uuid.uuid4().hex[:12]

    stats = {
        "critical": sum(1 for f in all_findings if f.severity == "critical"),
        "high": sum(1 for f in all_findings if f.severity == "high"),
        "medium": sum(1 for f in all_findings if f.severity == "medium"),
        "low": sum(1 for f in all_findings if f.severity == "low"),
        "blocked_syscalls": sum(1 for e in sandbox_events if e.blocked),
        "canary_hits": sum(1 for e in sandbox_events if e.event_type in {"CANARY_ACCESS", "CANARY_EXFIL"}
                           or (e.source == "sinkhole" and e.canary_tokens_hit)),
        "malicious_deps": sum(1 for d in dependencies if d.risk == "malicious"),
    }

    report = ScanReport(
        scan_id=scan_id,
        repo_name=repo_name,
        repo_url=canonical_url,
        branch=branch,
        commit_sha=snapshot.commit_sha,
        is_demo=is_demo,
        scanned_at=datetime.now(timezone.utc).isoformat(),
        duration_ms=duration_ms,
        files_scanned=len(files),
        coverage=snapshot.coverage,
        ai_review=ai_review,
        score=score,
        findings=all_findings,
        dependencies=dependencies,
        sandbox_events=sandbox_events,
        sandbox_executed_files=executed_files,
        sandbox_backend=sandbox_backend,
        mermaid_code=mermaid_code,
        files=file_summaries,
        import_edges=import_edges,
        stats=stats,
    )

    SCAN_CACHE[repo_name.lower()] = report
    SCAN_CACHE[scan_id] = report
    await _emit(progress_cb, "complete", 100, "Audit complete.")
    return report
