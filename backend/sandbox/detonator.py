"""Layer 2: Canary Sandbox isolated detonation runner and event correlator."""

from __future__ import annotations

import json
import os
import posixpath
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Literal, Optional

from backend.models import Finding, RepoFile, SandboxEvent
from backend.sandbox.canary import generate_canary_material, seed_canary_environment
from backend.sandbox.docker_backend import docker_available, requested_runtime, run_in_docker, runtime_available
from backend.sandbox.kernel_trace import merge_with_hooks
from backend.sandbox.sitecustomize_template import (
    NODE_PRELOAD_SOURCE,
    RUNNER_SOURCE,
    SITECUSTOMIZE_SOURCE,
)

_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

SandboxBackend = Literal["docker", "local", "unavailable"]

# npm runs these automatically on `npm install`: exactly the supply-chain attack surface.
_NPM_LIFECYCLE_SCRIPTS = ("preinstall", "install", "postinstall", "prepare")
_SHELL_ENTRY_NAMES = {"install.sh", "setup.sh", "bootstrap.sh", "postinstall.sh"}
_KIND_ORDER = {"python": 0, "npm_script": 1, "make": 2, "shell": 3, "node": 4}


def _norm_path(path: str) -> str:
    return path.replace("\\", "/")


def _best_ranks(static_findings: list[Finding]) -> dict[str, int]:
    ranks: dict[str, int] = {}
    for finding in static_findings:
        fp = _norm_path(finding.file_path)
        rank = _SEVERITY_RANK.get(finding.severity, 4)
        ranks[fp] = min(ranks.get(fp, 99), rank)
    return ranks


def select_detonation_targets(
    files: list[RepoFile],
    static_findings: list[Finding],
    max_targets: int = 8,
) -> list[str]:
    """Select the highest-priority Python entrypoints and suspicious modules to detonate."""
    py_files = [_norm_path(f.path) for f in files if f.language == "python"]
    if not py_files:
        return []

    py_set = set(py_files)
    file_best_rank = {fp: r for fp, r in _best_ranks(static_findings).items() if fp in py_set}

    priority_names = ("setup.py", "main.py", "app.py", "cli.py", "__main__.py")

    def _sort_key(path: str) -> tuple[int, int, str]:
        base = path.rsplit("/", 1)[-1].lower()
        is_build = 0 if base == "setup.py" else (1 if base in priority_names else 2)
        sev_rank = file_best_rank.get(path, 50)
        return (sev_rank if sev_rank < 50 else 10 + is_build, is_build, path)

    ordered = sorted(py_files, key=_sort_key)
    # Put setup.py and suspicious modules first, skip empty __init__.py unless flagged
    filtered = [p for p in ordered if not p.endswith("/__init__.py") or p in file_best_rank]
    return (filtered or ordered)[:max_targets]


def build_detonation_plan(
    files: list[RepoFile],
    static_findings: list[Finding],
    max_targets: int = 8,
) -> list[dict]:
    """Pick what to execute: Python modules, npm lifecycle scripts, and flagged
    Makefiles, shell scripts and JavaScript files. Highest risk first."""
    ranks = _best_ranks(static_findings)
    entries: list[tuple[tuple[int, int, str], dict]] = []

    py_order = select_detonation_targets(files, static_findings, max_targets=max_targets)
    for pos, path in enumerate(py_order):
        rank = ranks.get(path, 10)
        entries.append(((rank, 0, f"{pos:04d}"), {"kind": "python", "path": path, "label": path}))

    for f in files:
        path = _norm_path(f.path)
        base = posixpath.basename(path).lower()
        if "node_modules/" in path:
            continue
        rank = ranks.get(path)

        if base == "package.json":
            try:
                scripts = json.loads(f.content).get("scripts") or {}
            except (ValueError, AttributeError):
                scripts = {}
            if not isinstance(scripts, dict):
                continue
            for key in _NPM_LIFECYCLE_SCRIPTS:
                cmd = scripts.get(key)
                if isinstance(cmd, str) and cmd.strip():
                    entries.append((
                        (min(rank if rank is not None else 1, 1), _KIND_ORDER["npm_script"], path + key),
                        {"kind": "npm_script", "path": path, "label": f"{path}#{key}", "command": cmd[:2000]},
                    ))
        elif base in ("makefile", "gnumakefile") and rank is not None and rank <= 2:
            entries.append((
                (rank, _KIND_ORDER["make"], path),
                {"kind": "make", "path": path, "label": f"{path}#default"},
            ))
        elif f.language == "shell" and ((rank is not None and rank <= 3) or base in _SHELL_ENTRY_NAMES):
            entries.append((
                (rank if rank is not None else 3, _KIND_ORDER["shell"], path),
                {"kind": "shell", "path": path, "label": path},
            ))
        elif f.language == "javascript" and rank is not None and rank <= 2:
            entries.append((
                (rank, _KIND_ORDER["node"], path),
                {"kind": "node", "path": path, "label": path},
            ))

    entries.sort(key=lambda e: e[0])
    return [e[1] for e in entries[:max_targets]]


MAX_EXTRA_TARGETS = 3
_EXTRA_KINDS = {"python": "python", "shell": "shell", "javascript": "node"}


def merge_extra_targets(plan: list[dict], files: list[RepoFile], extra: list[dict]) -> list[dict]:
    """Validate extra targets against the snapshot and drop those already planned."""
    by_path = {_norm_path(f.path): f for f in files}
    planned = {(t["kind"], t["path"]) for t in plan}
    added: list[dict] = []
    for t in extra:
        path = _norm_path(str(t.get("path", "")))
        rf = by_path.get(path)
        kind = _EXTRA_KINDS.get(rf.language) if rf else None
        if not kind or (kind, path) in planned or len(added) >= MAX_EXTRA_TARGETS:
            continue
        planned.add((kind, path))
        added.append({"kind": kind, "path": path, "label": path})
    return added


def _variant_plan(plan: list[dict], files: list[RepoFile], findings: list[Finding]) -> list[dict]:
    """Spend at most six replays on the first two entries of the ranked plan."""
    profiles = (("ci-install", "install", True, 1826), ("ci-build", "build", True, 366),
                ("future-help", "--help", False, 3653))
    flagged = _best_ranks(findings)
    sources = {_norm_path(f.path): f.content for f in files}
    entries = []
    for t in plan[:2]:
        path = t["path"]
        # Avoid an extra container for an ordinary library without a trigger.
        if (t["kind"] == "python" and path not in flagged
                and posixpath.basename(path) not in ("setup.py", "main.py", "app.py", "cli.py", "__main__.py")
                and not any(word in sources.get(path, "") for word in
                            ("CI", "GITHUB_", "argv", "sleep", "time.", "date.", "hostname"))):
            continue
        entries.append(t)
    return [dict(t, variant=name, argument=arg, ci=ci, days=days)
            for name, arg, ci, days in profiles for t in entries]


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
    seen = set()
    unique: list[SandboxEvent] = []
    for ev in raw_events:
        key = (ev.variant, ev.event_type, ev.file_path, ev.line, ev.target, ev.source,
               ev.evasion, ev.excerpt, tuple(ev.canary_tokens_hit))
        if key not in seen:
            seen.add(key)
            unique.append(ev)
    return unique


def _finding(idx: str, ev: SandboxEvent, severity: str, title: str, snippet: str, cwe: str, indicators: list[str]) -> Finding:
    origin = " (kernel trace)" if ev.source == "kernel" else ""
    return Finding(
        id=f"sbx-{idx}",
        layer="canary_sandbox",
        severity=severity,
        title=title + origin,
        description=ev.detail if ev.variant == "default" else f"[{ev.variant}] {ev.detail}",
        file_path=ev.file_path or "<sandbox>",
        line=ev.line,
        code_snippet=snippet,
        cwe=cwe,
        indicators=indicators + (["kernel-trace"] if ev.source == "kernel" else []),
    )


def _correlate_findings(events: list[SandboxEvent]) -> list[Finding]:
    findings: list[Finding] = []
    canary_files = {(ev.variant, ev.file_path) for ev in events if ev.event_type == "CANARY_ACCESS" and ev.file_path}
    evasions: dict[str, list[SandboxEvent]] = {}

    for idx, ev in enumerate(events, start=1):
        if ev.evasion:
            evasions.setdefault(ev.file_path or "<sandbox>", []).append(ev)
        is_exfil_chain = (
            ev.event_type in {"NET_CONNECT", "NET_DNS", "HTTP_REQUEST", "CANARY_EXFIL", "SUBPROCESS_BLOCKED", "PROCESS_EXEC"}
            and (ev.variant, ev.file_path) in canary_files
            and ev.severity in {"critical", "high"}
        )
        if ev.source == "sinkhole" and ev.canary_tokens_hit:
            findings.append(_finding(
                f"confirmed-{idx}", ev, "critical", "Exfiltration de secret confirmée",
                f"{ev.target} — {ev.excerpt}", "CWE-200", ["canary-exfil", "sinkhole", *ev.canary_tokens_hit],
            ))
        elif ev.event_type == "CANARY_EXFIL" or is_exfil_chain:
            findings.append(_finding(
                f"exfil-{idx}", ev, "critical", "Runtime Canary Secret Exfiltration Intercepted",
                f"Target: {ev.target}", "CWE-200", ["canary-exfil", ev.event_type.lower(), *ev.canary_tokens_hit],
            ))
        elif ev.event_type == "CANARY_ACCESS":
            findings.append(_finding(
                f"canary-{idx}", ev, "critical", "Canary Honeypot Secret Accessed at Runtime",
                f"Accessed: {ev.target}", "CWE-522", ["canary-access", *ev.canary_tokens_hit],
            ))
        elif ev.event_type == "HOOK_TAMPER":
            findings.append(_finding(
                f"tamper-{idx}", ev, "critical", "Sandbox Tampering Attempt",
                f"Target: {ev.target}", "CWE-693", ["sandbox-tamper"],
            ))
        elif ev.event_type == "PROCESS_EXEC":
            severity = "critical" if ev.evasion else ev.severity
            if severity in {"critical", "high", "medium"}:
                findings.append(_finding(
                    f"exec-{idx}", ev, severity, "Process Spawned During Detonation",
                    f"Command: {ev.target}", "CWE-78", ["process-exec"],
                ))
        elif ev.event_type == "RESOURCE_LIMIT":
            findings.append(_finding(
                f"resource-{idx}", ev, "medium", "Resource Exhaustion Contained by Sandbox",
                f"Limit reached: {ev.target}", "CWE-400", ["resource-exhaustion"],
            ))
        elif ev.event_type == "NATIVE_CODE":
            title = "Native Code Call Blocked" if ev.blocked else "Native Library Loaded at Runtime"
            findings.append(_finding(
                f"native-{idx}", ev, ev.severity, title, f"Symbol/library: {ev.target}", "CWE-829", ["native-code"],
            ))
        elif ev.blocked:
            findings.append(_finding(
                f"block-{idx}", ev, ev.severity, f"Runtime {ev.event_type} Blocked by Sandbox",
                f"Blocked target: {ev.target}",
                "CWE-78" if ev.event_type == "SUBPROCESS_BLOCKED" else "CWE-200",
                ["sandbox-blocked", ev.event_type.lower()],
            ))

    for n, (path, evs) in enumerate(sorted(evasions.items()), start=1):
        kinds = sorted({e.event_type for e in evs})
        findings.append(Finding(
            id=f"sbx-evasion-{n}",
            layer="canary_sandbox",
            severity="critical",
            title="Sandbox Instrumentation Evasion Detected",
            description=(
                f"The kernel trace recorded {len(evs)} action(s) ({', '.join(kinds)}) that the in-process "
                "Python instrumentation never reported. The code reached the system through a path that "
                "skips the hooks (raw sockets, ctypes, native code or exec), which is a strong indicator "
                "of deliberately evasive malware. The container still contained it."
            ),
            file_path=path,
            line=None,
            code_snippet="; ".join(e.target for e in evs[:4])[:300],
            cwe="CWE-693",
            indicators=["instrumentation-evasion", "kernel-trace", *[k.lower() for k in kinds]],
        ))
    return findings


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
    runtime = requested_runtime()
    if docker_available():
        return "docker" if not runtime or runtime_available(runtime) else "unavailable"
    if mode == "auto" and trusted and not runtime:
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


def _timeout_event(file_path: str, label: str, timeout_per_file: float) -> dict:
    return {
        "timestamp": 0.0,
        "event_type": "RUNTIME_ERROR",
        "severity": "medium",
        "blocked": True,
        "file_path": file_path,
        "line": None,
        "target": label,
        "detail": f"Execution exceeded {timeout_per_file}s sandbox timeout and was terminated.",
        "canary_tokens_hit": [],
        "stack": [],
    }


def _resource_events(t: dict) -> list[dict]:
    """Container limits hit while this target ran alone (fork bomb, memory exhaustion)."""
    pressure = t.get("pressure") or {}
    out = []
    if pressure.get("fork_limit", 0) > 0:
        out.append(("fork limit", f"The code tried to create more processes than the sandbox allows "
                                  f"({pressure['fork_limit']} fork(s) refused by the PID limit)."))
    if pressure.get("oom_kill", 0) > 0:
        out.append(("memory limit", f"The code exhausted the sandbox memory limit and "
                                    f"{pressure['oom_kill']} process(es) were killed."))
    return [{
        "timestamp": 0.0,
        "event_type": "RESOURCE_LIMIT",
        "severity": "medium",
        "blocked": True,
        "file_path": t["path"],
        "line": None,
        "target": what,
        "detail": detail,
        "canary_tokens_hit": [],
        "stack": [],
        "source": "kernel",
    } for what, detail in out]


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
        timeouts: list[str] = []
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
                timeouts.append(json.dumps(_timeout_event(rel_target, rel_target, timeout_per_file)))

        lines = events_log.read_text(encoding="utf-8", errors="ignore").splitlines() + timeouts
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


def _hook_event_dicts(lines: list[str]) -> list[dict]:
    """Parse events reported by the in-process hooks. They come from inside the detonated
    process, so they may be forged: they can never claim kernel provenance."""
    out: list[dict] = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if not isinstance(ev, dict):
            continue
        if ev.get("event_type") == "NET_CAPTURE":
            continue
        ev.pop("excerpt", None)
        ev.pop("sni", None)
        ev["variant"] = "default"
        ev["source"] = "hook"
        ev["evasion"] = False
        for key, limit in (("target", 300), ("detail", 500)):
            if isinstance(ev.get(key), str):
                ev[key] = ev[key][:limit]
        try:
            out.append(SandboxEvent.model_validate(ev).model_dump())
        except (ValueError, TypeError):
            continue
    return out


def _captures(target: dict, hooks: list[dict], kernel: list[dict]) -> list[dict]:
    sites = {h["target"]: h for h in hooks if h.get("line") and h.get("file_path")
             and h["event_type"] in ("NET_CONNECT", "CANARY_EXFIL", "NET_DNS")}
    dns = {e["target"] for e in kernel if e["event_type"] == "NET_DNS"}
    events = []
    for row in target.get("captures", []):
        if row["event_type"] == "NET_DNS" and row["target"] in dns and not row["canary_tokens_hit"]:
            continue
        site = sites.get(row["target"], {})
        events.append(dict(row, source="sinkhole", file_path=site.get("file_path", target["path"]),
                           line=site.get("line")))
    return events


def _to_events(dicts: list[dict]) -> list[SandboxEvent]:
    events: list[SandboxEvent] = []
    for d in dicts:
        try:
            events.append(SandboxEvent.model_validate(d))
        except Exception:
            continue
    return events


def detonate_repository(
    files: list[RepoFile],
    static_findings: list[Finding],
    timeout_per_file: float = 4.0,
    backend: Optional[SandboxBackend] = None,
    instrument: bool = True,
    extra_targets: Optional[list[dict]] = None,
) -> tuple[list[SandboxEvent], list[Finding], list[str]]:
    """Execute the highest-priority targets inside the Canary Sandbox.

    `backend` defaults to `resolve_backend(trusted=False)`, i.e. Docker or nothing.
    `instrument=False` (Docker only) skips the Python hooks so that tests can check that
    the kernel trace alone still records what the code did.
    `extra_targets` (from the AI reviewer) run in addition to the plan, never instead of it.
    """
    plan = build_detonation_plan(files, static_findings)
    plan += merge_extra_targets(plan, files, extra_targets or [])
    if not plan:
        return [], [], []

    backend = backend or resolve_backend(trusted=False)

    if backend == "unavailable":
        if requested_runtime():
            return [], [_sandbox_notice(
                "runtime", "Docker Runtime Unavailable",
                f"Cannot verify runtime '{requested_runtime()}' on the selected Linux daemon. "
                "No other runtime or local execution was used.", "medium",
            )], []
        return [], [
            _sandbox_notice(
                "skipped",
                "Canary Sandbox Skipped: Docker Unavailable",
                "Runtime detonation was not performed because no Docker daemon is reachable and "
                "this repository is untrusted. Start Docker (or set GITCYBER_SANDBOX=local for "
                "development only) to detonate it. Only static, dependency and semantic layers ran.",
            )
        ], []

    if backend == "local":
        py_targets = [t["path"] for t in plan if t["kind"] == "python"]
        if not py_targets:
            return [], [], []
        raw_lines, executed = _run_local(files, py_targets, timeout_per_file)
        events = _dedupe_events(_to_events(_hook_event_dicts(raw_lines)))
        return events, _correlate_findings(events), executed

    canary = generate_canary_material()
    result, error = run_in_docker(
        plan,
        _materializable_files(files),
        canary,
        {
            "sitecustomize.py": SITECUSTOMIZE_SOURCE,
            "_gitcyber_runner.py": RUNNER_SOURCE,
            "node_preload.js": NODE_PRELOAD_SOURCE,
        },
        timeout_per_file=timeout_per_file,
        instrument=instrument,
        variants=_variant_plan(plan, files, static_findings) if instrument else [],
    )
    if error or result is None:
        return [], [
            _sandbox_notice(
                "error",
                "Canary Sandbox Container Failed",
                f"The isolated detonation did not complete: {error}",
                severity="medium",
            )
        ], []

    trace_on = result.get("trace_mode") != "off"
    raw: list[dict] = []
    executed: list[str] = []
    flooded: list[tuple[str, int]] = []
    all_targets = result.get("targets", []) + result.get("variant_targets", [])
    for t in all_targets:
        if t["label"] not in executed:
            executed.append(t["label"])
        start = len(raw)
        variant = t.get("variant", "default")
        hook_events = _hook_event_dicts(t.get("hook_lines", []))
        kernel_events = [dict(ev, source="kernel", file_path=t["path"]) for ev in t.get("kernel_events", [])]
        if t.get("kernel_omitted"):
            flooded.append((t["path"], int(t["kernel_omitted"])))
        traced = trace_on if variant == "default" else result.get("variant_trace_mode") != "off"
        instrumented = instrument and t["kind"] == "python" and traced
        raw.extend(merge_with_hooks(hook_events, kernel_events, instrumented))
        raw.extend(_captures(t, hook_events, kernel_events))
        if t.get("timed_out"):
            raw.append(_timeout_event(t["path"], t["label"], t.get("timeout", timeout_per_file)))
        raw.extend(_resource_events(t))
        for event in raw[start:]:
            event["variant"] = variant

    events = _dedupe_events(_to_events(raw))
    findings = _correlate_findings(events)
    for n, (path, omitted) in enumerate(flooded, start=1):
        findings.append(Finding(
            id=f"sbx-flood-{n}",
            layer="canary_sandbox",
            severity="medium",
            title="Kernel Trace Flooded",
            description=(
                f"This target produced {omitted} more distinct system-level actions than the report keeps. "
                "The least severe ones were dropped first, so the most serious evidence is shown above. "
                "Generating that much activity in a few seconds is unusual and can be an attempt to "
                "bury a payload under noise."
            ),
            file_path=path,
            line=None,
            code_snippet=None,
            cwe="CWE-693",
            indicators=["trace-flood", "kernel-trace"],
        ))
    if result.get("variant_error"):
        findings.append(_sandbox_notice("variants", "Sandbox Variants Incomplete", result["variant_error"], "medium"))
    omitted = sum(t.get("capture_omitted", 0) for t in all_targets)
    if result.get("capture_unavailable"):
        findings.append(_sandbox_notice(
            "no-capture", "Network Capture Unavailable",
            "runsc refused local redirection. The container kept --network none and Python network blocking.",
            "medium",
        ))
    if result.get("capture_error") or omitted:
        findings.append(_sandbox_notice(
            "capture", "Network Capture Incomplete",
            f"Decoy stopped or exceeded its per-target quota ({omitted} skipped).", "medium",
        ))
    runtime = requested_runtime() or "daemon default"
    if not trace_on or result.get("variant_trace_mode") == "off":
        findings.append(
            _sandbox_notice(
                "no-trace",
                "Kernel Trace Unavailable",
                f"strace did not produce a usable trace in at least one pass (runtime {runtime}). "
                "Evidence may be incomplete, especially for native processes. Isolation is unchanged.",
                severity="medium",
            )
        )
    elif any(t.get("trace_incomplete") or t.get("trace_parse_errors") for t in all_targets):
        findings.append(_sandbox_notice(
            "partial-trace", "Kernel Trace Degraded",
            f"strace missed a launch or produced unreadable events (runtime {runtime}).", "medium",
        ))
    elif runtime == "runsc" and "ptrace" in (result.get("trace_mode"), result.get("variant_trace_mode")):
        findings.append(_sandbox_notice(
            "ptrace", "Kernel Trace Using ptrace", "runsc uses strace without the seccomp filter. Tracing may be slower.",
        ))
    return events, findings, executed
