"""Docker-isolated Canary Sandbox backend.

One throw-away container per scan, locked down at the kernel level:

* ``--network none`` + ``--dns 127.0.0.1``  no route out; DNS queries are still emitted
                                             on loopback so the trace records the names
* ``--read-only`` + noexec tmpfs            immutable image, RAM-only scratch space
* After loopback setup, 3 capabilities       SETUID/SETGID/KILL, used only by the
                                             orchestrator to drop privileges and clean up
* ``no-new-privileges``, memory/CPU/PID caps, no bind mounts, no host environment

Inside, a small orchestrator runs as root and is never handed untrusted code. Each
target runs under its own unprivileged uid (1000 + i, zero capabilities) under ``strace``:

* the syscall trace streams through a root-only FIFO into a parser running in the
  orchestrator, so detonated code can neither read, rewrite, truncate nor fill it, and it
  sees what bypasses the Python hooks (raw sockets, ctypes, exec'd binaries, Node.js, shell);
* the Python hooks report over an inherited pipe that the orchestrator drains, so
  already-reported events cannot be erased;
* leftover processes are killed by uid when a target ends;
* targets run four at a time. If the container hit its PID or memory limit, every target
  is replayed alone (resource starvation must not hide a payload, and the replay tells
  which file caused it); a target that timed out while sharing the CPU is replayed alone.

Repository files, canary secrets and the hooks reach the container over stdin; results
come back on stdout framed by a nonce. The sandbox image is built from a base image
pinned by digest.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Optional

from backend.sandbox.sinkhole import PORT

# Both helpers run inside the isolated container.
_KERNEL_TRACE_SOURCE = Path(__file__).with_name("kernel_trace.py").read_text(encoding="utf-8")
_SINKHOLE_SOURCE = Path(__file__).with_name("sinkhole.py").read_text(encoding="utf-8")

SANDBOX_BASE_IMAGE = (
    "python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
)
SANDBOX_DOCKERFILE = f"""FROM {SANDBOX_BASE_IMAGE}
RUN apt-get update \\
 && apt-get install -y --no-install-recommends strace nodejs make curl netcat-openbsd iproute2 nftables tini \\
 && rm -rf /var/lib/apt/lists/* \\
 && (python -m compileall -q -j 0 /usr/local/lib/python3.12 >/dev/null || true) \\
 && i=0 && for name in runner alex maya sam luca robin max jules; do \\
      useradd --no-create-home --user-group --uid $((1000 + i)) --home-dir /sandbox/home \\
              --shell /bin/sh "$name" || exit 1; i=$((i+1)); \\
    done
LABEL org.gitcyber.sandbox="1"
"""
# The official python images strip every .pyc. With a read-only root filesystem Python
# would then recompile the whole stdlib on every start (~0.3 s per target), so the image
# ships them precompiled. Each target slot has a real account (uid 1000-1007, home on the
# canary home) so that pwd lookups behave as on a developer machine.
SANDBOX_IMAGE_TAG = "gitcyber-sandbox:" + hashlib.sha256(SANDBOX_DOCKERFILE.encode()).hexdigest()[:12]

CONTAINER_ROOT = "/sandbox"
CONTAINER_REPO = CONTAINER_ROOT + "/repo"
SANDBOX_UID = 1000  # target i runs as uid 1000 + i
MAX_DOCKER_TARGETS = 8
_MAX_OUTPUT_BYTES = 16 * 1024 * 1024

_AVAILABILITY_CACHE: dict[str, tuple[float, bool]] = {}
_AVAILABILITY_TTL_S = 30.0
_IMAGE_READY: set[str] = set()
_IMAGE_LOCK = threading.Lock()


def sandbox_image() -> str:
    return os.environ.get("GITCYBER_SANDBOX_IMAGE", SANDBOX_IMAGE_TAG)


def _docker_bin() -> Optional[str]:
    return shutil.which("docker")


def docker_available() -> bool:
    """Return True if a Linux Docker daemon answers (cached for a few seconds)."""
    now = time.monotonic()
    cached = _AVAILABILITY_CACHE.get("docker")
    # A busy daemon can miss one probe: remember failures only briefly.
    if cached and now - cached[0] < (_AVAILABILITY_TTL_S if cached[1] else 5.0):
        return cached[1]

    ok = False
    docker = _docker_bin()
    if docker:
        try:
            proc = subprocess.run(
                [docker, "info", "--format", "{{.OSType}}"],
                capture_output=True,
                timeout=20,
            )
            ok = proc.returncode == 0 and proc.stdout.decode(errors="ignore").strip() == "linux"
        except (OSError, subprocess.SubprocessError):
            ok = False
    _AVAILABILITY_CACHE["docker"] = (now, ok)
    return ok


def requested_runtime() -> str:
    return os.environ.get("GITCYBER_DOCKER_RUNTIME", "").strip()


def runtime_available(runtime: str) -> bool:
    """Query the selected daemon, including remote daemons. A local binary is insufficient."""
    if not runtime:
        return docker_available()
    docker = _docker_bin()
    if not docker:
        return False
    try:
        probe = subprocess.run([docker, "info", "--format", "{{json .Runtimes}}"],
                               capture_output=True, timeout=10)
        names = json.loads(probe.stdout)
        return probe.returncode == 0 and isinstance(names, dict) and runtime in names
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def ensure_image(image: Optional[str] = None, build_timeout: float = 900.0) -> None:
    """Make sure the sandbox image exists locally: build the managed one, pull an override."""
    docker = _docker_bin()
    if not docker:
        raise RuntimeError("docker CLI not found")
    image = image or sandbox_image()
    if image in _IMAGE_READY:
        return
    with _IMAGE_LOCK:
        if image in _IMAGE_READY:
            return
        probe = subprocess.run([docker, "image", "inspect", image], capture_output=True, timeout=30)
        if probe.returncode != 0:
            if image == SANDBOX_IMAGE_TAG:
                built = subprocess.run(
                    [docker, "build", "-q", "-t", image, "-"],
                    input=SANDBOX_DOCKERFILE.encode(),
                    capture_output=True,
                    timeout=build_timeout,
                )
                if built.returncode != 0:
                    raise RuntimeError(
                        f"failed to build sandbox image: {built.stderr.decode(errors='ignore')[-400:]}"
                    )
            else:
                pulled = subprocess.run([docker, "pull", image], capture_output=True, timeout=build_timeout)
                if pulled.returncode != 0:
                    raise RuntimeError(
                        f"failed to pull sandbox image {image}: {pulled.stderr.decode(errors='ignore')[-300:]}"
                    )
        _IMAGE_READY.add(image)


def sandbox_posture() -> dict:
    """What a scan of an untrusted repository would run on, for operators to check."""
    policy = os.environ.get("GITCYBER_SANDBOX", "auto").strip().lower() or "auto"
    runtime = requested_runtime()
    available = docker_available()
    ready = available and (not runtime or runtime_available(runtime))
    docker_host = os.environ.get("DOCKER_HOST", "").strip() or os.environ.get("DOCKER_CONTEXT", "").strip()
    return {
        "policy": policy,
        "docker_available": available,
        "runtime_available": ready,
        "image": sandbox_image(),
        "image_ready": sandbox_image() in _IMAGE_READY,
        "runtime": runtime or "daemon default",
        "docker_host": docker_host or "local daemon",
        "untrusted_execution": (
            "host hooks only (development, not isolated)" if policy == "local"
            else ("docker" if ready else "unavailable")
        ),
    }


def prewarm() -> None:
    """Best effort: build/pull the sandbox image ahead of the first scan."""
    try:
        if docker_available() and runtime_available(requested_runtime()):
            ensure_image()
    except Exception:
        pass


# --------------------------------------------------------------------------------------
# In-container orchestrator. Runs as root with `python -S` (no sitecustomize), receives
# the bundle as the global BUNDLE, and never imports or executes repository code itself.
# --------------------------------------------------------------------------------------
BOOTSTRAP_SOURCE = r'''
import json, os, shutil, signal, socket, subprocess, sys, threading, time

ROOT = "/home" if BUNDLE["variants"] else "/sandbox"
REPO = BUNDLE["repo_dir"]
HOME = BUNDLE["fake_home"]
HOOKS = ROOT + "/hooks"
TMP = ROOT + "/tmp"
PRIV = ROOT + "/private"
BASE_UID = 1000  # target i runs as uid BASE_UID + i
MAX_TARGETS = 8
PARALLEL = 4
CGROUP = "/sys/fs/cgroup"
MAX_HOOK_BYTES = 512 * 1024
TRACE_SET = ("execve,execveat,socket,connect,sendto,sendmsg,sendmmsg,open,openat,openat2,creat,"
             "symlink,symlinkat,link,linkat,rename,renameat,renameat2,chdir,fchdir")


def _inside(base, path):
    return path == base or path.startswith(base + "/")


def _safe_join(base, rel):
    dest = os.path.normpath(os.path.join(base, rel))
    return dest if _inside(base, dest) else None


def _write(rel, content):
    folder, _, path = rel.partition("/")
    base = {"repo": REPO, "home": HOME, "hooks": HOOKS}.get(folder)
    dest = _safe_join(base, path) if base else None
    if dest is None or dest == base:
        return
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    with open(dest, "w", encoding="utf-8", errors="ignore") as fh:
        fh.write(content)


def _chmod_tree(path, dmode, fmode):
    for dirpath, _dirs, files in os.walk(path):
        os.chmod(dirpath, dmode)
        for name in files:
            fp = os.path.join(dirpath, name)
            if not os.path.islink(fp):
                os.chmod(fp, fmode)


def _sandboxed_pids(uid):
    pids = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open("/proc/" + name + "/status") as fh:
                for line in fh:
                    if line.startswith("Uid:"):
                        if str(uid) in line.split()[1:]:
                            pids.append(int(name))
                        break
        except OSError:
            pass
    return pids


def _kill_as_sandbox_user(uid):
    # kill(-1) issued as the target's uid reaches every process it owns in one call.
    try:
        pid = os.fork()
    except OSError:
        return
    if pid == 0:
        try:
            os.setgroups([])
            os.setgid(uid)
            os.setuid(uid)
            for _ in range(3):
                try:
                    os.kill(-1, signal.SIGKILL)
                except OSError:
                    pass
        finally:
            os._exit(0)
    try:
        os.waitpid(pid, 0)
    except OSError:
        pass


def _kill_sandboxed(uid, deadline_s=8.0):
    # Returns once no process of this uid is left, zombies included, so the next target
    # never starts while the previous one's processes still hold the PID limit.
    end = time.monotonic() + deadline_s
    while time.monotonic() < end:
        pids = _sandboxed_pids(uid)
        if not pids:
            return
        for pid in pids:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        _kill_as_sandbox_user(uid)
        time.sleep(0.02)


def _pressure():
    """Container-wide counts of fork attempts refused by the PID limit and OOM kills."""
    out = {}
    for fname, key, name in (("pids.events", "max", "fork_limit"), ("memory.events", "oom_kill", "oom_kill")):
        try:
            with open(CGROUP + "/" + fname) as fh:
                for line in fh:
                    k, _, v = line.partition(" ")
                    if k == key:
                        out[name] = int(v)
        except (OSError, ValueError):
            return None
    return out if len(out) == 2 else None


def _delta(before, after):
    if before is None or after is None:
        return None
    return {k: after[k] - before[k] for k in after}


def _drain(fd, sink):
    total = 0
    while True:
        try:
            chunk = os.read(fd, 65536)
        except OSError:
            break
        if not chunk:
            break
        if total < MAX_HOOK_BYTES:
            sink.append(chunk[: MAX_HOOK_BYTES - total])
        total += len(chunk)
    os.close(fd)


def _probe_strace(dropper):
    if not shutil.which("strace") or not dropper:
        return None
    for extra in (["--seccomp-bpf"], []):
        cmd = ["strace", "-f", "-qq"] + extra + ["-e", "trace=" + TRACE_SET] + dropper + ["/bin/cat", "/etc/hostname"]
        try:
            r = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.PIPE, timeout=4)
            # A runtime can accept the invocation yet yield no usable syscall trace.
            # Immediately after setuid, execve paths can be opaque pointers. Check
            # that a syscall *from the unprivileged program* is decoded instead.
            if r.returncode == 0 and b'openat(AT_FDCWD, "/etc/hostname"' in r.stderr:
                return extra
        except (OSError, subprocess.SubprocessError):
            pass
    return None


def _load_trace_parser(src):
    import types
    mod = types.ModuleType("kernel_trace")
    mod.SANDBOX_LAYOUT = (ROOT, REPO, HOME)
    exec(compile(src, "kernel_trace", "exec"), mod.__dict__)
    return mod.TraceParser


def _read_trace(fifo, parser, stats):
    # Blocks until strace opens the FIFO; strace blocks whenever this reader falls behind,
    # so a target flooding the trace slows itself down instead of losing evidence.
    try:
        with open(fifo, encoding="utf-8", errors="replace", newline="\n") as fh:
            for line in fh:
                try:
                    parser.feed_line(line.rstrip("\n"))
                except Exception:
                    stats["parse_errors"] = stats.get("parse_errors", 0) + 1
    except OSError:
        pass


def _release_reader(fifo):
    # Wakes a reader still blocked in open() when strace never started.
    try:
        os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
    except OSError:
        pass


def _core_command(t):
    kind = t["kind"]
    target = _safe_join(REPO, t["path"])
    if target is None or not os.path.isfile(target):
        return None, None
    here = os.path.dirname(target)
    if kind == "python":
        return [sys.executable, HOOKS + "/_gitcyber_runner.py", target], REPO
    if kind == "node":
        return ["node", target], here
    if kind == "shell":
        # Honor a bash shebang: under sh (dash) bash-only payloads such as /dev/tcp
        # sockets would fail before doing anything, and the script would look harmless.
        with open(target, "rb") as fh:
            first = fh.readline(200)
        wants_bash = target.endswith(".bash") or (first.startswith(b"#!") and b"bash" in first)
        return ["bash" if wants_bash else "sh", target], here
    if kind == "make":
        return ["make", "--no-print-directory", "-f", target], here
    if kind == "npm_script":
        return ["sh", "-c", t["command"]], here
    return None, None


def _apply_variant(t, core, env):
    if "variant" not in t:
        return
    arg = t["argument"]
    if t["kind"] == "npm_script":
        core.extend(["npm", arg])  # sh -c command $0 $1
        env["npm_lifecycle_event"] = t["label"].rsplit("#", 1)[-1]
    else:
        core.append(arg)
    if t["ci"]:
        env.update(CI="true", GITHUB_ACTIONS="true", GITHUB_WORKSPACE=REPO,
                   RUNNER_OS="Linux", GITHUB_REF="refs/heads/main")
    env["GITCYBER_CLOCK_DAYS"] = str(t["days"])


def _start_sinkhole(source, tokens):
    # A private socketpair carries readiness and results. Neither end is passed to
    # strace or to a target. The decoy has no writable log or shared event pipe.
    parent, child = socket.socketpair()
    parent.settimeout(5)
    with child:
        proc = subprocess.Popen(
            [sys.executable, "-I", "-S", "-c", source, str(child.fileno())],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, pass_fds=(child.fileno(),),
            user=65534, group=65534, extra_groups=[],
        )
    with proc.stdin:
        proc.stdin.write(json.dumps(dict(slots=MAX_TARGETS, tokens=tokens,
                                         ipv6=os.getenv("DECOY_V6") == "1")).encode())
    if parent.recv(1) != b"1":
        raise RuntimeError("sinkhole failed to start")
    return parent, proc


def _collect_sinkhole(channel, proc):
    with channel:
        channel.sendall(b"0")
        with channel.makefile("rb") as stream:
            rows = json.loads(stream.read(4 * 1024 * 1024))
    if proc.wait(timeout=2) != 0:
        raise RuntimeError("sinkhole failed")
    return rows


def main():
    b = BUNDLE
    # Refuse to load any repository data if the temporary setup rights remain.
    with open("/proc/self/status") as status:
        for line in status:
            if line.startswith(("CapEff:", "CapPrm:", "CapBnd:")) and int(line.split()[1], 16) & ((1 << 12) | (1 << 8)):
                raise RuntimeError("network setup capabilities still present")
    if b["capture"]:
        channel, service = _start_sinkhole(b.pop("sinkhole_src"), b["canary_tokens"])
    nonce = b.pop("nonce")
    timeout = float(b.get("timeout_per_file", 4.0))
    instrument = bool(b.get("instrument", True))

    os.umask(0o022)
    for d in (REPO, HOME, HOOKS, TMP, PRIV):
        os.makedirs(d, exist_ok=True)
    for rel, content in b.pop("files").items():
        _write(rel, content)

    cfg_path = HOOKS + "/sandbox_config.json"
    with open(cfg_path, "w", encoding="utf-8") as fh:
        json.dump({
            "repo_dir": REPO,
            "fake_home": HOME,
            "hook_dir": HOOKS,
            "temp_dir": TMP,
            "events_log": None,
            "sinkhole": b["capture"],
            "canary_paths": b["canary_paths"],
            "canary_tokens": b["canary_tokens"],
        }, fh)

    # Code and canaries are writable by the sandbox user; hooks and the trace are not.
    # Precompile the hooks as root so each target loads them from bytecode it cannot alter.
    import py_compile
    for name in ("sitecustomize.py", "_gitcyber_runner.py"):
        try:
            py_compile.compile(HOOKS + "/" + name, doraise=True)
        except Exception:
            pass

    _chmod_tree(REPO, 0o777, 0o666)
    _chmod_tree(HOME, 0o777, 0o666)
    _chmod_tree(HOOKS, 0o755, 0o644)
    os.chmod(TMP, 0o1777)
    os.chmod(PRIV, 0o700)

    setpriv = shutil.which("setpriv")
    def dropper_for(uid):
        return [setpriv, "--reuid=%d" % uid, "--regid=%d" % uid, "--clear-groups", "--"] if setpriv else None

    trace_flags = _probe_strace(dropper_for(BASE_UID))
    trace_mode = "off" if trace_flags is None else ("seccomp" if trace_flags else "ptrace")
    TraceParser = _load_trace_parser(b.pop("kernel_trace_src"))
    canary_tokens = b["canary_tokens"]
    if trace_flags is not None:
        # Created before any target runs: a target filling /sandbox cannot prevent them.
        for i in range(min(len(b.get("targets", [])), MAX_TARGETS)):
            os.mkfifo(PRIV + "/t%d" % i, 0o600)

    env_base = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": HOME,
        "TMPDIR": TMP,
        "LANG": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONIOENCODING": "utf-8",
        "PYTHONPATH": (HOOKS + ":" + REPO) if instrument else REPO,
        "GITCYBER_SANDBOX_CONFIG": cfg_path,
        "NODE_OPTIONS": "--require " + HOOKS + "/node_preload.js",
        "npm_config_cache": TMP + "/npm-cache",
    }
    env_base.update(b.get("env_vars", {}))

    def run_target(idx, t):
        # Each target gets its own uid: targets cannot signal, trace or kill one another,
        # and cleanup kills exactly that target's processes.
        uid = BASE_UID + idx
        dropper = dropper_for(uid)
        core, cwd = _core_command(t)
        if core is None:
            return None
        r, w = os.pipe()
        import pwd
        env = dict(env_base)
        env["USER"] = env["LOGNAME"] = pwd.getpwuid(uid).pw_name
        env["PWD"] = cwd
        _apply_variant(t, core, env)
        env["GITCYBER_EVENT_FD"] = str(w)
        extra = {}
        fifo = PRIV + "/t%d" % idx
        parser = TraceParser(file_path=t["path"], canary_tokens=canary_tokens, cwd=cwd)
        stats = {}
        trace_reader = None
        if trace_flags is not None:
            cmd = (["strace", "-f", "-qq", "-x", "-s", "256", "-e", "trace=" + TRACE_SET,
                    "-e", "signal=none", "-o", fifo] + trace_flags + dropper + core)
            trace_reader = threading.Thread(target=_read_trace, args=(fifo, parser, stats), daemon=True)
            trace_reader.start()
        elif dropper:
            cmd = dropper + core
        else:
            cmd = core
            extra = {"user": uid, "group": uid, "extra_groups": []}

        sink = []
        reader = threading.Thread(target=_drain, args=(r, sink), daemon=True)
        try:
            proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    pass_fds=(w,), start_new_session=True, **extra)
        except OSError:
            os.close(w)
            os.close(r)
            if trace_reader is not None:
                _release_reader(fifo)
                trace_reader.join(timeout=5)
            return None
        os.close(w)
        reader.start()

        timed_out = False
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
        _kill_sandboxed(uid)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            proc.wait()
        reader.join(timeout=3)

        if trace_reader is not None:
            trace_reader.join(timeout=10)
            _release_reader(fifo)
            trace_reader.join(timeout=5)

        hook_raw = b"".join(sink).decode("utf-8", errors="ignore")
        return {
            "kind": t["kind"],
            "path": t["path"],
            "label": t["label"],
            "uid": uid,
            "variant": t.get("variant", "default"),
            "timeout": timeout,
            "timed_out": timed_out,
            "hook_lines": hook_raw.splitlines(),
            "kernel_events": list(parser.events),
            "kernel_omitted": parser.omitted,
            "trace_parse_errors": stats.get("parse_errors", 0),
            "trace_incomplete": trace_flags is not None and not parser.saw_exec,
        }

    def run_safely(idx, t):
        # Under PID exhaustion even the orchestrator's own threads can fail to start; the
        # target is then reported missing and the contention check replays it alone.
        try:
            return run_target(idx, t)
        except Exception:
            _kill_sandboxed(BASE_UID + idx)
            return None

    def run_alone(idx, t):
        before = _pressure()
        res = run_safely(idx, t)
        if res is not None:
            res["pressure"] = _delta(before, _pressure())
        return res

    targets = list(enumerate(b.get("targets", [])[:MAX_TARGETS]))
    baseline = _pressure()
    schedule = "parallel" if (baseline is not None and len(targets) > 1) else "sequential"
    replayed = []

    if schedule == "sequential":
        results = [run_alone(i, t) for i, t in targets]
    else:
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=PARALLEL) as pool:
            results = list(pool.map(lambda it: run_safely(*it), targets))
        contention = _delta(baseline, _pressure())
        if contention is None or any(contention.values()):
            # A target exhausted shared PIDs or memory: anything that ran beside it may
            # have failed silently. Replay every target alone; the replay is authoritative.
            replayed = [i for i, _ in targets]
        else:
            # A timeout while sharing the CPU may be starvation: give that target the
            # machine to itself.
            replayed = [i for (i, _), r in zip(targets, results) if r is None or r["timed_out"]]
        for i in replayed:
            results[i] = run_alone(i, targets[i][1])
    results = [r for r in results if r is not None]

    capture_error = False
    try:
        if b["capture"]:
            rows = _collect_sinkhole(channel, service)
            for r in results:
                row = rows[r["uid"] - BASE_UID]
                r["captures"] = row["events"]
                r["capture_omitted"] = row["omitted"]
    except (OSError, ValueError, subprocess.SubprocessError):
        capture_error = True
    out = json.dumps({"capture_error": capture_error, "trace_mode": trace_mode, "schedule": schedule, "replayed": replayed,
                      "targets": results})
    sys.stdout.write("\n" + nonce + ":BEGIN\n" + out + "\n" + nonce + ":END\n")
    sys.stdout.flush()


main()
'''

# Tiny loader passed on the command line; everything else arrives over stdin, which keeps
# the command short and free of quoting issues on Windows.
_LOADER = (
    "import sys,json;b=json.loads(sys.stdin.buffer.read());"
    "exec(compile(b.pop('bootstrap'),'gitcyber-orchestrator','exec'),{'BUNDLE':b,'__name__':'__main__'})"
)


def _network_setup() -> str:
    """PID 1 does not read stdin until the setup capabilities have been discarded.
    Run tini *after* setpriv so even the reaper cannot retain NET_ADMIN or SETPCAP.
    """
    rules = [
        "add table inet decoy",
        "add chain inet decoy guard { type filter hook output priority -110; }",
        "add chain inet decoy divert { type nat hook output priority dstnat; }",
    ]
    for slot in range(MAX_DOCKER_TARGETS):
        owner = f"meta skuid {SANDBOX_UID + slot}"
        # Do not let a client inject datagrams directly into another slot's DNS port.
        rules.append(f"add rule inet decoy guard {owner} udp dport != 53 drop")
        for proto in ("meta l4proto tcp", "udp dport 53"):
            rules.append(f"add rule inet decoy divert {owner} {proto} redirect to :{PORT + slot}")
    return """set -eu
ip route add local default dev lo src 127.0.0.1 || exit 86
if ip -6 addr replace ::1/128 dev lo 2>/dev/null && ip -6 route add local default dev lo src ::1 2>/dev/null; then
    export DECOY_V6=1
fi
nft -f - <<'RULES' || exit 86
""" + "\n".join(rules) + """
RULES
exec setpriv --bounding-set=-net_admin,-setpcap -- /usr/bin/tini -- "$@"
"""


def build_docker_command(container_name: str, image: str, *, variants: bool = False, capture: bool = True) -> list[str]:
    root = "/home" if variants else CONTAINER_ROOT
    host = ("runner-" if variants else "dev-") + secrets.token_hex(4)
    docker = _docker_bin() or "docker"
    cmd = [
        docker, "run", "--rm", "-i",
        "--name", container_name,
        "--network", "none",
        "--dns", "127.0.0.1",
        "--read-only",
        "--user", "0:0",
        "--cap-drop", "ALL",
        "--cap-add", "SETUID",
        "--cap-add", "SETGID",
        "--cap-add", "KILL",
        "--security-opt", "no-new-privileges",
        "--ipc", "none",
        "--pids-limit", "128",
        "--memory", "512m",
        "--memory-swap", "512m",
        "--cpus", "2",
        "--ulimit", "nofile=256:256",
        "--ulimit", "fsize=33554432",
        "--tmpfs", f"{root}:rw,noexec,nosuid,nodev,size=96m,mode=1777",
        "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777",
        "--hostname", host,
        "--label", "gitcyber.sandbox=1",
    ]
    runtime = requested_runtime()
    if runtime:
        # e.g. "runsc" for gVisor: a user-space kernel between the container and the host.
        cmd += ["--runtime", runtime]
    if capture:
        cmd += ["--cap-add", "NET_ADMIN", "--cap-add", "SETPCAP",
                image, "/bin/sh", "-ec", _network_setup(), "setup"]
    else:
        cmd += ["--init", image]
    cmd += ["python", "-I", "-S", "-c", _LOADER]
    return cmd


def _force_remove(container_name: str, timeout: float = 20) -> None:
    docker = _docker_bin()
    if not docker:
        return
    try:
        subprocess.run([docker, "rm", "-f", container_name], capture_output=True, timeout=timeout)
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


def canary_container_paths(canary: dict, repo=CONTAINER_REPO, home="/sandbox/home") -> list[str]:
    roots = {"repo": repo, "home": home}
    return [roots[folder] + "/" + name for folder, name in (p.split("/", 1) for p in canary["files"])]


def run_in_docker(
    plan: list[dict],
    repo_files: dict[str, str],
    canary: dict,
    hook_files: dict[str, str],
    timeout_per_file: float = 4.0,
    instrument: bool = True,
    variants: Optional[list[dict]] = None,
) -> tuple[Optional[dict], Optional[str]]:
    """Detonate the `plan` targets inside a locked-down container.

    `hook_files` maps file names to install in the hooks directory (sitecustomize.py,
    the Python runner, the Node preload). With `instrument=False` the Python hooks are not
    loaded, which is how the tests check that the kernel trace alone still sees everything.

    Returns (result, error). `result` has `trace_mode` and one entry per executed target
    with its raw hook event lines and filtered strace lines keyed by pid.
    """
    runtime = requested_runtime()
    if runtime and not runtime_available(runtime):
        return None, f"Docker runtime '{runtime}' is not advertised by this daemon. No fallback was attempted."
    image = sandbox_image()
    try:
        ensure_image(image)
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        return None, f"Sandbox image unavailable ({type(exc).__name__})."

    args = (image, plan, repo_files, canary, hook_files, timeout_per_file, instrument)
    result, error = _run_container(*args)
    # Only the trusted network setup can exit 86 before the loader reads stdin.
    # Retry in a fresh network-less namespace, keeping the requested runtime.
    if runtime == "runsc" and error == "network setup failed":
        result, error = _run_container(*args, capture=False)
        if result is not None:
            result["capture_unavailable"] = True
    if error or result is None or not variants or not instrument:
        return result, error

    # Rebuild the workspace from the snapshot. A baseline target may have modified
    # files or filled its tmpfs. Reserve two seconds for cleanup of this second run.
    extra, reason = _run_container(image, variants, repo_files, canary, hook_files,
                                   min(2.0, timeout_per_file), True, variants=True,
                                   capture=not result.get("capture_unavailable"))
    if extra is None:
        result["variant_error"] = reason
    else:
        result["variant_targets"] = extra["targets"]
        result["variant_trace_mode"] = extra["trace_mode"]
        result["capture_error"] = result.get("capture_error") or extra.get("capture_error")
        if len(extra["targets"]) != len(variants):
            result["variant_error"] = "Some replay targets did not start."
    return result, None


def _run_container(image, plan, repo_files, canary, hook_files, timeout_per_file, instrument,
                   variants=False, capture=True):
    deadline = time.monotonic() + 15 if variants else None
    home = "/home/runner" if variants else CONTAINER_ROOT + "/home"
    repo = home + "/work/project/project" if variants else CONTAINER_REPO
    nonce = secrets.token_hex(16)
    files: dict[str, str] = {f"repo/{rel}": content for rel, content in repo_files.items()}
    files.update(canary["files"])
    for name, content in hook_files.items():
        files[f"hooks/{name}"] = content

    bundle = {
        "bootstrap": BOOTSTRAP_SOURCE,
        "variants": variants,
        "capture": capture,
        "repo_dir": repo,
        "fake_home": home,
        "nonce": nonce,
        "timeout_per_file": timeout_per_file,
        "instrument": instrument,
        "targets": plan,
        "files": files,
        "env_vars": canary["env_vars"],
        "canary_tokens": canary["tokens"],
        "canary_paths": canary_container_paths(canary, repo, home),
        "kernel_trace_src": _KERNEL_TRACE_SOURCE,
        "sinkhole_src": _SINKHOLE_SOURCE,
    }

    container_name = f"gitcyber-sbx-{secrets.token_hex(6)}"
    cmd = build_docker_command(container_name, image, variants=variants, capture=capture)
    data = json.dumps(bundle).encode("utf-8")
    wall_timeout = (timeout_per_file + 8.0) * max(1, len(plan)) + 40.0
    if deadline:
        wall_timeout = max(0.1, deadline - time.monotonic() - 2.0)
    try:
        proc = subprocess.run(
            cmd,
            input=data,
            capture_output=True,
            timeout=wall_timeout,
        )
    except OSError:
        return None, "Docker CLI could not start the sandbox."
    except subprocess.TimeoutExpired:
        return None, f"sandbox container exceeded {wall_timeout:.0f}s wall-clock limit and was destroyed"
    finally:
        _force_remove(container_name, max(0.1, deadline - time.monotonic()) if deadline else 20)

    if capture and proc.returncode == 86:
        return None, "network setup failed"
    result = _extract_result(proc.stdout, nonce)
    if result is None:
        err = proc.stderr.decode("utf-8", errors="ignore").strip()[-400:]
        return None, f"sandbox container returned no result (exit {proc.returncode}): {err}"
    return result, None
