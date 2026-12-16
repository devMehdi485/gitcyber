"""Pydantic v2 data models for GitCyber security audits and sandbox detonation."""

from __future__ import annotations

from typing import Literal, Optional
from pydantic import BaseModel, Field

Severity = Literal["critical", "high", "medium", "low", "info"]
Layer = Literal["static_ast", "dependency", "semantic_agent", "canary_sandbox", "ai_review"]
FileCategory = Literal[
    "code",
    "build",
    "dependency",
    "agent_instruction",
    "config",
    "doc",
    "other",
]
RiskLevel = Literal["safe", "warning", "malicious"]
SandboxEventType = Literal[
    "FILE_READ",
    "FILE_WRITE",
    "CANARY_ACCESS",
    "NET_DNS",
    "NET_CONNECT",
    "NET_CAPTURE",
    "HTTP_REQUEST",
    "CANARY_EXFIL",
    "SUBPROCESS_BLOCKED",
    "PROCESS_EXEC",
    "NATIVE_CODE",
    "HOOK_TAMPER",
    "RESOURCE_LIMIT",
    "RUNTIME_ERROR",
]
# "hook": recorded by the in-process Python instrumentation (file:line attribution).
# "kernel": observed by the syscall trace (strace) outside the detonated process.
EventSource = Literal["hook", "kernel", "sinkhole"]
Verdict = Literal["SAFE", "LOW RISK", "SUSPICIOUS", "CRITICAL THREAT"]


class RepoFile(BaseModel):
    """In-memory representation of a fetched repository file."""

    path: str
    content: str
    size: int
    language: str
    category: FileCategory


class Finding(BaseModel):
    """A single security finding emitted by any analysis layer."""

    id: str
    layer: Layer
    severity: Severity
    title: str
    description: str
    file_path: str
    line: Optional[int] = None
    code_snippet: Optional[str] = None
    decoded_payload: Optional[str] = None
    cwe: Optional[str] = None
    indicators: list[str] = Field(default_factory=list)


class DependencyItem(BaseModel):
    """A parsed package dependency and its supply-chain risk assessment."""

    name: str
    version_spec: str
    ecosystem: Literal["pypi", "npm"]
    source_file: str
    line: Optional[int] = None
    risk: RiskLevel = "safe"
    typosquat_of: Optional[str] = None
    edit_distance: Optional[int] = None
    reasons: list[str] = Field(default_factory=list)
    registry_verified: Optional[bool] = None
    version: Optional[str] = None  # exact version installed: pinned, or read from a lockfile
    direct: bool = True  # False: only pulled in through a lockfile (transitive dependency)
    vulnerabilities: list[str] = Field(default_factory=list)  # OSV advisory ids affecting it


class SandboxEvent(BaseModel):
    """A runtime syscall, file, or network event captured in the Canary Sandbox."""

    timestamp: float
    event_type: SandboxEventType
    severity: Severity
    blocked: bool
    file_path: Optional[str] = None
    line: Optional[int] = None
    target: str
    detail: str
    canary_tokens_hit: list[str] = Field(default_factory=list)
    stack: list[str] = Field(default_factory=list)
    source: EventSource = "hook"
    variant: str = "default"
    excerpt: Optional[str] = None
    sni: Optional[str] = None
    # True when the kernel trace saw something the Python instrumentation should have
    # caught but did not: the detonated code bypassed or disabled the hooks.
    evasion: bool = False


class FileSummary(BaseModel):
    """Summary and capped content for the UI repository file inspector."""

    path: str
    category: str
    language: str
    size: int
    risk: RiskLevel = "safe"
    finding_count: int = 0
    flagged_lines: list[int] = Field(default_factory=list)
    content: str


class ScoreBreakdown(BaseModel):
    """Trust score (0-100) and per-layer penalty breakdown."""

    overall: int
    verdict: Verdict
    static_penalty: int
    dependency_penalty: int
    semantic_penalty: int
    sandbox_penalty: int
    ai_penalty: int = 0
    summary: str


AIReviewStatus = Literal["disabled", "no_provider", "completed", "incomplete", "failed"]


class AIReview(BaseModel):
    """What the AI reviewer did. Every count and reason is GitCyber's own, not the model's."""

    status: AIReviewStatus = "disabled"
    provider: Optional[str] = None
    model: Optional[str] = None
    steps: int = 0
    tool_calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    findings_accepted: int = 0
    findings_rejected: int = 0
    # Why proposed findings were discarded (no verbatim evidence, unknown file...).
    rejections: list[str] = Field(default_factory=list)
    # Extra files the reviewer asked the Canary Sandbox to execute (validated).
    detonation_requests: list[str] = Field(default_factory=list)
    # AI findings whose file then misbehaved at runtime in the sandbox.
    confirmed_findings: list[str] = Field(default_factory=list)
    # Model-written narrative, display only: it never affects the score.
    attack_chain: Optional[str] = None
    note: Optional[str] = None


class ScanRequest(BaseModel):
    """Incoming scan request payload."""

    repo_url: str = Field(min_length=1, max_length=300)
    enable_sandbox: bool = True
    enable_live_registry: bool = False
    enable_llm: bool = True
    max_files: int = Field(default=80, ge=1, le=200)


class ScanCoverage(BaseModel):
    """How much of the repository the scan actually read."""

    eligible_files: int = 0  # security-relevant files in the tree
    fetched_files: int = 0
    skipped_by_limit: int = 0  # beyond the request's max_files
    skipped_oversize: int = 0  # larger than the per-file cap
    skipped_unreadable: int = 0  # binary, fetch error, or total size budget exhausted
    skipped_unsafe_path: int = 0  # tree paths that could escape the repository
    tree_truncated: bool = False  # GitHub returned only part of the tree
    complete: bool = True


class ScanReport(BaseModel):
    """Full audit & detonation report returned by GitCyber."""

    scan_id: str
    repo_name: str
    repo_url: str
    branch: str
    commit_sha: Optional[str] = None
    is_demo: bool
    scanned_at: str
    duration_ms: int
    files_scanned: int
    coverage: ScanCoverage = Field(default_factory=ScanCoverage)
    ai_review: AIReview = Field(default_factory=AIReview)
    score: ScoreBreakdown
    findings: list[Finding] = Field(default_factory=list)
    dependencies: list[DependencyItem] = Field(default_factory=list)
    sandbox_events: list[SandboxEvent] = Field(default_factory=list)
    sandbox_executed_files: list[str] = Field(default_factory=list)
    sandbox_backend: Literal["docker", "local", "unavailable", "disabled"] = "disabled"
    mermaid_code: str
    files: list[FileSummary] = Field(default_factory=list)
    import_edges: list[tuple[str, str]] = Field(default_factory=list)
    stats: dict[str, int] = Field(default_factory=dict)


class DemoScenarioMeta(BaseModel):
    """Metadata describing a built-in interactive demo scenario."""

    id: str
    repo_slug: str
    title: str
    subtitle: str
    expected_verdict: Verdict
    tags: list[str] = Field(default_factory=list)
    description_fr: str
    description_en: str
