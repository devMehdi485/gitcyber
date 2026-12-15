"""Layer 2: Canary Sandbox isolated detonation runner and event correlator."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Literal, Optional

from backend.models import Finding, RepoFile, SandboxEvent
from backend.sandbox.canary import generate_canary_material, seed_canary_environment
from backend.sandbox.docker_backend import docker_available, run_in_docker
from backend.sandbox.sitecustomize_template import RUNNER_SOURCE, SITECUSTOMIZE_SOURCE

_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def select_detonation_targets(
    files: list[RepoFile],
    static_findings: list[Finding],
    max_targets: int = 8,
) -> list[str]:
    """Select the highest-priority Python entrypoints and suspicious modules to detonate."""
    py_files = [f.path.replace("\\", "/") for f in files if f.language == "python"]
    if not py_files:
        return []

    py_set = set(py_files)
    file_best_rank: dict[str, int] = {}
    for finding in static_findings:
        fp = finding.file_path.replace("\\", "/")
        if fp in py_set:
            rank = _SEVERITY_RANK.get(finding.severity, 4)
            file_best_rank[fp] = min(file_best_rank.get(fp, 99), rank)

    priority_names = ("setup.py", "main.py", "app.py", "cli.py", "__main__.py")

    def _sort_key(path: str) -> tuple[int, int, str]:
        base = path.rsplit("/", 1)[-1].lower()
        is_build = 0 if base == "setup.py" else (1 if base in priority_names else 2)
        sev_rank = file_best_rank.get(path, 50)
        return (sev_rank if sev_rank < 50 else 10 + is_build, is_build, path)

    ordered = sorted(py_files, key=_sort_key)
    # Put setup.py and suspicious modules first, skip empty __init__.py unless flagged
    filtered = [
        p
        for p in ordered
        if not p.endswith("/__init__.py") or p in file_best_rank
    ]
    return (filtered or ordered)[:max_targets]


def _safe_write_repo_files(repo_dir: Path, files: list[RepoFile]) -> None:
    repo_root = repo_dir.resolve()
    for rf in files:
        rel = rf.path.replace("\\", "/").lstrip("/")
        if not rel or ".." in rel.split("/"):
            continue
        dest = (repo_root / rel).resolve()
        try:
            dest.relative_to(repo_root)
        except ValueError:
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(rf.content, encoding="utf-8", errors="ignore")


def _build_stripped_env(
    hooks_dir: Path,
    repo_dir: Path,
    fake_home: Path,
    sandbox_temp: Path,
    config_path: Path,
    canary_env: dict[str, str],
) -> dict[str, str]:
    env: dict[str, str] = {}
    for keep_key in ("PATH", "SYSTEMROOT", "COMSPEC", "WINDIR", "PATHEXT"):
        if keep_key in os.environ:
            env[keep_key] = os.environ[keep_key]

    env.update(
        {
            "HOME": str(fake_home),
            "USERPROFILE": str(fake_home),
            "TEMP": str(sandbox_temp),
            "TMP": str(sandbox_temp),
            "PYTHONPATH": f"{hooks_dir}{os.pathsep}{repo_dir}",
            "GITCYBER_SANDBOX_CONFIG": str(config_path),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONIOENCODING": "utf-8",
        }
    )
    env.update(canary_env)
    return env


def _dedupe_events(raw_events: list[SandboxEvent]) -> list[SandboxEvent]:
    seen: set[tuple[str, Optional[str], Optional[int], str]] = set()
    unique: list[SandboxEvent] = []
    for ev in raw_events:
        key = (ev.event_type, ev.file_path, ev.line, ev.target)
        if key not in seen:
            seen.add(key)
            unique.append(ev)
    return unique


def _correlate_findings(
    events: list[SandboxEvent],
) -> list[Finding]:
    findings: list[Finding] = []
    canary_files = {
        ev.file_path
        for ev in events
        if ev.event_type == "CANARY_ACCESS" and ev.file_path
    }

    for idx, ev in enumerate(events, start=1):
        is_exfil_chain = (
            ev.event_type in {"NET_CONNECT", "HTTP_REQUEST", "CANARY_EXFIL", "SUBPROCESS_BLOCKED"}
            and ev.file_path in canary_files
        )
        if ev.event_type == "CANARY_EXFIL" or is_exfil_chain:
            findings.append(
                Finding(
                    id=f"sbx-exfil-{idx}",
                    layer="canary_sandbox",
                    severity="critical",
                    title="Runtime Canary Secret Exfiltration Intercepted",
                    description=ev.detail,
                    file_path=ev.file_path or "<sandbox>",
                    line=ev.line,
                    code_snippet=f"Target: {ev.target}",
                    cwe="CWE-200",
                    indicators=["canary-exfil", ev.event_type.lower(), *ev.canary_tokens_hit],
                )
            )
        elif ev.event_type == "CANARY_ACCESS":
            findings.append(
                Finding(
                    id=f"sbx-canary-{idx}",
                    layer="canary_sandbox",
                    severity="critical",
                    title="Canary Honeypot Secret Accessed at Runtime",
                    description=ev.detail,
                    file_path=ev.file_path or "<sandbox>",
                    line=ev.line,
                    code_snippet=f"Accessed: {ev.target}",
                    cwe="CWE-522",
                    indicators=["canary-access", *ev.canary_tokens_hit],
                )
            )
        elif ev.blocked:
            findings.append(
                Finding(
                    id=f"sbx-block-{idx}",
                    layer="canary_sandbox",
                    severity=ev.severity,
                    title=f"Runtime {ev.event_type} Blocked by Sandbox",
                    description=ev.detail,
                    file_path=ev.file_path or "<sandbox>",
                    line=ev.line,
                    code_snippet=f"Blocked target: {ev.target}",
                    cwe="CWE-78" if ev.event_type == "SUBPROCESS_BLOCKED" else "CWE-200",
                    indicators=["sandbox-blocked", ev.event_type.lower()],
                )
            )
    return findings


SandboxBackend = Literal["docker", "local", "unavailable"]


def resolve_backend(trusted: bool = False) -> SandboxBackend:
    """Pick the detonation backend.

    `GITCYBER_SANDBOX` controls the policy:
      * ``auto`` (default): Docker when a daemon is reachable; otherwise the in-process
        hook runner is used only for `trusted` input (the built-in demo repos), and
        untrusted repositories are not executed at all.
      * ``docker``: Docker only; never execute on the host.
      * ``local``: always use the in-process hook runner (development only: this is
        NOT a security boundary).
    """
    mode = os.environ.get("GITCYBER_SANDBOX", "auto").strip().lower()
    if mode == "local":
        return "local"
    if docker_available():
        return "docker"
    if mode == "auto" and trusted:
        return "local"
    return "unavailable"


def _materializable_files(files: list[RepoFile]) -> dict[str, str]:
    out: dict[str, str] = {}
    for rf in files:
        rel = rf.path.replace("\\", "/").lstrip("/")
        parts = rel.split("/")
        if not rel or ".." in parts or any(p in ("", ".") for p in parts) or ":" in parts[0]:
            continue
        out[rel] = rf.content
    return out


def _timeout_event(rel_target: str, timeout_per_file: float) -> str:
    return json.dumps(
        {
            "timestamp": 0.0,
            "event_type": "RUNTIME_ERROR",
            "severity": "medium",
            "blocked": True,
            "file_path": rel_target,
            "line": None,
            "target": rel_target,
            "detail": f"Execution exceeded {timeout_per_file}s sandbox timeout and was terminated.",
            "canary_tokens_hit": [],
            "stack": [],
        }
    )


def _run_local(
    files: list[RepoFile], targets: list[str], timeout_per_file: float
) -> tuple[list[str], list[str]]:
    """In-process hook runner on the host. Development fallback only, not isolation."""
    sandbox_root = Path(tempfile.mkdtemp(prefix="gitcyber_sandbox_"))
    try:
        repo_dir = sandbox_root / "repo"
        fake_home = sandbox_root / "home"
        hooks_dir = sandbox_root / "hooks"
        sbx_temp = sandbox_root / "tmp"
        events_log = sandbox_root / "events.jsonl"

        for d in (repo_dir, fake_home, hooks_dir, sbx_temp):
            d.mkdir(parents=True, exist_ok=True)
        events_log.write_text("", encoding="utf-8")

        _safe_write_repo_files(repo_dir, files)
        manifest = seed_canary_environment(repo_dir, fake_home)

        (hooks_dir / "sitecustomize.py").write_text(SITECUSTOMIZE_SOURCE, encoding="utf-8")
        runner_path = hooks_dir / "_gitcyber_runner.py"
        runner_path.write_text(RUNNER_SOURCE, encoding="utf-8")

        config_path = hooks_dir / "sandbox_config.json"
        config_path.write_text(
            json.dumps(
                {
                    "repo_dir": str(repo_dir.resolve()),
                    "fake_home": str(fake_home.resolve()),
                    "hook_dir": str(hooks_dir.resolve()),
                    "temp_dir": str(sbx_temp.resolve()),
                    "events_log": str(events_log.resolve()),
                    "canary_paths": manifest["canary_paths"],
                    "canary_tokens": manifest["tokens"],
                }
            ),
            encoding="utf-8",
        )

        env = _build_stripped_env(
            hooks_dir=hooks_dir,
            repo_dir=repo_dir,
            fake_home=fake_home,
            sandbox_temp=sbx_temp,
            config_path=config_path,
            canary_env=manifest["env_vars"],
        )

        executed: list[str] = []
        for rel_target in targets:
            target_file = (repo_dir / rel_target).resolve()
            if not target_file.exists():
                continue
            executed.append(rel_target)
            try:
                subprocess.run(
                    [sys.executable, str(runner_path), str(target_file)],
                    cwd=str(repo_dir),
                    env=env,
                    timeout=timeout_per_file,
                    capture_output=True,
                    text=True,
                )
            except subprocess.TimeoutExpired:
                with events_log.open("a", encoding="utf-8") as fh:
                    fh.write(_timeout_event(rel_target, timeout_per_file) + "\n")

        lines = events_log.read_text(encoding="utf-8", errors="ignore").splitlines()
        return lines, executed
    finally:
        shutil.rmtree(sandbox_root, ignore_errors=True)


def _sandbox_notice(idx: str, title: str, description: str, severity: str = "info") -> Finding:
    return Finding(
        id=f"sbx-{idx}",
        layer="canary_sandbox",
        severity=severity,
        title=title,
        description=description,
        file_path="<sandbox>",
        line=None,
        code_snippet=None,
        cwe=None,
        indicators=["sandbox-status", idx],
    )


def detonate_repository(
    files: list[RepoFile],
    static_findings: list[Finding],
    timeout_per_file: float = 4.0,
    backend: Optional[SandboxBackend] = None,
) -> tuple[list[SandboxEvent], list[Finding], list[str]]:
    """Execute the highest-priority Python targets inside the Canary Sandbox and capture hooks.

    `backend` defaults to `resolve_backend(trusted=False)`, i.e. Docker or nothing.
    """
    targets = select_detonation_targets(files, static_findings)
    if not targets:
        return [], [], []

    backend = backend or resolve_backend(trusted=False)

    if backend == "unavailable":
        return [], [
            _sandbox_notice(
                "skipped",
                "Canary Sandbox Skipped: Docker Unavailable",
                "Runtime detonation was not performed because no Docker daemon is reachable and "
                "this repository is untrusted. Start Docker (or set GITCYBER_SANDBOX=local for "
                "development only) to detonate it. Only static, dependency and semantic layers ran.",
            )
        ], []

    extra_findings: list[Finding] = []
    if backend == "docker":
        canary = generate_canary_material()
        raw_lines, executed, error = run_in_docker(
            _materializable_files(files),
            targets,
            canary,
            SITECUSTOMIZE_SOURCE,
            RUNNER_SOURCE,
            timeout_per_file=timeout_per_file,
        )
        if error:
            extra_findings.append(
                _sandbox_notice(
                    "error",
                    "Canary Sandbox Container Failed",
                    f"The isolated detonation did not complete: {error}",
                    severity="medium",
                )
            )
    else:
        raw_lines, executed = _run_local(files, targets, timeout_per_file)

    raw_events: list[SandboxEvent] = []
    for line in raw_lines:
        line = line.strip()
        if not line:
            continue
        try:
            raw_events.append(SandboxEvent.model_validate_json(line))
        except Exception:
            continue

    events = _dedupe_events(raw_events)
    findings = _correlate_findings(events) + extra_findings
    return events, findings, executed
