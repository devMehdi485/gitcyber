"""Docker-isolated Canary Sandbox backend.

Each scan runs inside a single throw-away container that is locked down at the
kernel level, so blocking no longer depends on the Python monkey-patches:

* ``--network none``                 no network interface besides loopback
* ``--read-only`` + noexec tmpfs     immutable image, writable scratch only in RAM
* ``--cap-drop ALL`` + no-new-privs  no Linux capabilities, no setuid escalation
* ``--user 65534:65534``             runs as ``nobody``
* memory / CPU / PID limits          bounds fork bombs and memory exhaustion
* no bind mounts, no host env        nothing from the host filesystem is visible

Repository files, canary secrets and the runtime hooks are streamed in over
stdin as one JSON bundle. Results come back on stdout framed by a per-run nonce
that only the in-container orchestrator knows, so detonated code cannot easily
forge a result block. The ``sitecustomize.py`` hooks still run inside the
container, but only to *record* evidence (which file and line touched a canary,
which host it tried to reach); the container is what actually stops it.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import time
from typing import Optional

DEFAULT_IMAGE = "python:3.12-slim"
CONTAINER_ROOT = "/sandbox"
_MAX_OUTPUT_BYTES = 8 * 1024 * 1024

_AVAILABILITY_CACHE: dict[str, tuple[float, bool]] = {}
_AVAILABILITY_TTL_S = 30.0


def sandbox_image() -> str:
    return os.environ.get("GITCYBER_SANDBOX_IMAGE", DEFAULT_IMAGE)


def _docker_bin() -> Optional[str]:
    return shutil.which("docker")


def docker_available() -> bool:
    """Return True if a Docker daemon answers (cached for a few seconds)."""
    now = time.monotonic()
    cached = _AVAILABILITY_CACHE.get("docker")
    if cached and now - cached[0] < _AVAILABILITY_TTL_S:
        return cached[1]

    ok = False
    docker = _docker_bin()
    if docker:
        try:
            proc = subprocess.run(
                [docker, "info", "--format", "{{.OSType}}"],
                capture_output=True,
                timeout=8,
            )
            ok = proc.returncode == 0 and proc.stdout.decode(errors="ignore").strip() == "linux"
        except (OSError, subprocess.SubprocessError):
            ok = False
    _AVAILABILITY_CACHE["docker"] = (now, ok)
    return ok


def ensure_image(image: Optional[str] = None, pull_timeout: float = 300.0) -> None:
    """Pull the sandbox image if it is not present locally."""
    docker = _docker_bin()
    if not docker:
        raise RuntimeError("docker CLI not found")
    image = image or sandbox_image()
    probe = subprocess.run([docker, "image", "inspect", image], capture_output=True, timeout=30)
    if probe.returncode == 0:
        return
    pulled = subprocess.run([docker, "pull", image], capture_output=True, timeout=pull_timeout)
    if pulled.returncode != 0:
        raise RuntimeError(f"failed to pull sandbox image {image}: {pulled.stderr.decode(errors='ignore')[:300]}")


# --------------------------------------------------------------------------------------
# In-container orchestrator. Runs with `python -S` so sitecustomize is NOT loaded for it;
# only the child processes that execute repository code get the hooks on PYTHONPATH.
# --------------------------------------------------------------------------------------
BOOTSTRAP_SOURCE = r'''
import json, os, signal, subprocess, sys, time

ROOT = "/sandbox"
REPO = ROOT + "/repo"
HOME = ROOT + "/home"
HOOKS = ROOT + "/hooks"
TMP = ROOT + "/tmp"
EVENTS = ROOT + "/events.jsonl"
MAX_EVENTS_BYTES = 2 * 1024 * 1024


def _write(rel, content):
    dest = os.path.normpath(os.path.join(ROOT, rel))
    if not dest.startswith(ROOT + "/"):
        return
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    with open(dest, "w", encoding="utf-8", errors="ignore") as fh:
        fh.write(content)


def _kill_group(pgid):
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def main():
    bundle = json.loads(sys.stdin.buffer.read().decode("utf-8"))
    # Drop the bundle's file contents from memory references as soon as possible.
    nonce = bundle.pop("nonce")
    timeout = float(bundle.get("timeout_per_file", 4.0))

    for d in (REPO, HOME, HOOKS, TMP):
        os.makedirs(d, exist_ok=True)
    for rel, content in bundle.pop("files").items():
        _write(rel, content)
    open(EVENTS, "w").close()

    cfg = {
        "repo_dir": REPO,
        "fake_home": HOME,
        "hook_dir": HOOKS,
        "temp_dir": TMP,
        "events_log": EVENTS,
        "canary_paths": bundle["canary_paths"],
        "canary_tokens": bundle["canary_tokens"],
    }
    cfg_path = HOOKS + "/sandbox_config.json"
    with open(cfg_path, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh)
    for name in os.listdir(HOOKS):
        os.chmod(os.path.join(HOOKS, name), 0o444)
    os.chmod(HOOKS, 0o555)

    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": HOME,
        "TMPDIR": TMP,
        "LANG": "C.UTF-8",
        "PYTHONPATH": HOOKS + ":" + REPO,
        "GITCYBER_SANDBOX_CONFIG": cfg_path,
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONIOENCODING": "utf-8",
    }
    env.update(bundle.get("env_vars", {}))

    executed = []
    for rel in bundle.get("targets", []):
        target = os.path.normpath(os.path.join(REPO, rel))
        if not target.startswith(REPO + "/") or not os.path.isfile(target):
            continue
        executed.append(rel)
        proc = subprocess.Popen(
            [sys.executable, HOOKS + "/_gitcyber_runner.py", target],
            cwd=REPO,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            with open(EVENTS, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({
                    "timestamp": time.time(),
                    "event_type": "RUNTIME_ERROR",
                    "severity": "medium",
                    "blocked": True,
                    "file_path": rel,
                    "line": None,
                    "target": rel,
                    "detail": "Execution exceeded %ss sandbox timeout and was terminated." % timeout,
                    "canary_tokens_hit": [],
                    "stack": [],
                }) + "\n")
        # Kill anything the target left running in the background before the next one.
        _kill_group(proc.pid)
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass

    with open(EVENTS, "r", encoding="utf-8", errors="ignore") as fh:
        raw = fh.read(MAX_EVENTS_BYTES)
    out = json.dumps({"events": raw.splitlines(), "executed": executed})
    sys.stdout.write("\n" + nonce + ":BEGIN\n" + out + "\n" + nonce + ":END\n")
    sys.stdout.flush()


main()
'''


def build_docker_command(container_name: str, image: str) -> list[str]:
    docker = _docker_bin() or "docker"
    cmd = [
        docker, "run", "--rm", "-i",
        "--name", container_name,
        "--network", "none",
        "--read-only",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--user", "65534:65534",
        "--ipc", "none",
        "--pids-limit", "128",
        "--memory", "512m",
        "--memory-swap", "512m",
        "--cpus", "1",
        "--ulimit", "nofile=256:256",
        "--ulimit", "fsize=33554432",
        "--tmpfs", f"{CONTAINER_ROOT}:rw,noexec,nosuid,nodev,size=96m,mode=1777",
        "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777",
        "--hostname", "sandbox",
        "--label", "gitcyber.sandbox=1",
    ]
    runtime = os.environ.get("GITCYBER_DOCKER_RUNTIME", "").strip()
    if runtime:
        # e.g. "runsc" for gVisor: a user-space kernel between the container and the host.
        cmd += ["--runtime", runtime]
    cmd += [image, "python", "-S", "-c", BOOTSTRAP_SOURCE]
    return cmd


def _force_remove(container_name: str) -> None:
    docker = _docker_bin()
    if not docker:
        return
    try:
        subprocess.run([docker, "rm", "-f", container_name], capture_output=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        pass


def _extract_result(stdout: bytes, nonce: str) -> Optional[dict]:
    text = stdout[-_MAX_OUTPUT_BYTES:].decode("utf-8", errors="ignore")
    begin = f"{nonce}:BEGIN\n"
    end = f"\n{nonce}:END"
    b = text.rfind(begin)
    if b < 0:
        return None
    e = text.find(end, b)
    if e < 0:
        return None
    try:
        return json.loads(text[b + len(begin):e])
    except json.JSONDecodeError:
        return None


def run_in_docker(
    repo_files: dict[str, str],
    targets: list[str],
    canary: dict,
    sitecustomize_source: str,
    runner_source: str,
    timeout_per_file: float = 4.0,
) -> tuple[list[str], list[str], Optional[str]]:
    """Detonate `targets` inside a locked-down container.

    Returns (raw_event_json_lines, executed_targets, error_message_or_None).
    """
    image = sandbox_image()
    ensure_image(image)

    nonce = secrets.token_hex(16)
    files: dict[str, str] = {}
    for rel, content in repo_files.items():
        files[f"repo/{rel}"] = content
    files.update(canary["files"])
    files["hooks/sitecustomize.py"] = sitecustomize_source
    files["hooks/_gitcyber_runner.py"] = runner_source

    bundle = {
        "nonce": nonce,
        "timeout_per_file": timeout_per_file,
        "targets": targets,
        "files": files,
        "env_vars": canary["env_vars"],
        "canary_tokens": canary["tokens"],
        "canary_paths": [f"{CONTAINER_ROOT}/{rel}" for rel in canary["files"]],
    }

    container_name = f"gitcyber-sbx-{secrets.token_hex(6)}"
    cmd = build_docker_command(container_name, image)
    wall_timeout = timeout_per_file * max(1, len(targets)) + 2.5 * len(targets) + 30.0
    try:
        proc = subprocess.run(
            cmd,
            input=json.dumps(bundle).encode("utf-8"),
            capture_output=True,
            timeout=wall_timeout,
        )
    except subprocess.TimeoutExpired:
        return [], [], f"sandbox container exceeded {wall_timeout:.0f}s wall-clock limit and was destroyed"
    finally:
        _force_remove(container_name)

    result = _extract_result(proc.stdout, nonce)
    if result is None:
        err = proc.stderr.decode("utf-8", errors="ignore").strip()[-400:]
        return [], [], f"sandbox container returned no result (exit {proc.returncode}): {err}"
    return list(result.get("events", [])), list(result.get("executed", [])), None
