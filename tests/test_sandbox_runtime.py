"""Docker runtime selection, trace diagnostics and real runtime probes."""

import subprocess

import pytest

from backend.sandbox import detonator, docker_backend as docker
from backend.sandbox.canary import generate_canary_material
from backend.sandbox.sitecustomize_template import NODE_PRELOAD_SOURCE, RUNNER_SOURCE, SITECUSTOMIZE_SOURCE
from tests.test_sandbox_detonator import _py, needs_docker


@pytest.mark.parametrize("listing, available", [(b'{"runsc":{}}', True), (b'{"runsc-debug":{}}', False),
                                                (b"error", False), (b"null", False)])
def test_runtime_must_be_advertised_by_daemon(monkeypatch, listing, available):
    monkeypatch.setattr(docker, "_docker_bin", lambda: "docker")
    monkeypatch.setattr(docker.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, listing))
    assert docker.runtime_available("runsc") is available


def test_unavailable_runtime_cannot_fall_back(monkeypatch):
    monkeypatch.setenv("GITCYBER_DOCKER_RUNTIME", "runsc")
    monkeypatch.setenv("GITCYBER_SANDBOX", "auto")
    monkeypatch.setattr(detonator, "docker_available", lambda: True)
    monkeypatch.setattr(detonator, "runtime_available", lambda name: False)
    monkeypatch.setattr(docker, "runtime_available", lambda name: False)
    monkeypatch.setattr(docker, "ensure_image", lambda *a: pytest.fail("unexpected image build"))
    assert detonator.resolve_backend(trusted=True) == "unavailable"
    events, findings, labels = detonator.detonate_repository([_py("test.py", "pass")], [])
    assert not events and not labels and findings[0].title == "Docker Runtime Unavailable"
    result, error = docker.run_in_docker([], {}, {}, {})
    assert result is None and "runsc" in error


def test_empty_trace_with_successful_exit_is_not_usable(monkeypatch):
    ns = {"BUNDLE": {"variants": False, "repo_dir": "/sandbox/repo", "fake_home": "/sandbox/home"}}
    exec(docker.BOOTSTRAP_SOURCE.rsplit("\nmain()", 1)[0], ns)
    monkeypatch.setattr(docker.shutil, "which", lambda name: name)
    monkeypatch.setattr(docker.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, b"", b""))
    assert ns["_probe_strace"](["setpriv"]) is None


@pytest.mark.parametrize("mode, title", [
    ("off", "Kernel Trace Unavailable"), ("ptrace", "Kernel Trace Using ptrace"),
    ("seccomp", "Kernel Trace Degraded"),
])
def test_runtime_reports_trace_degradation(monkeypatch, mode, title):
    monkeypatch.setenv("GITCYBER_DOCKER_RUNTIME", "runsc")
    target = dict(kind="python", label="test.py", path="test.py", trace_incomplete=mode == "seccomp")
    result = dict(targets=[target], trace_mode=mode)
    monkeypatch.setattr(detonator, "run_in_docker", lambda *a, **kw: (result, None))
    _, findings, _ = detonator.detonate_repository([_py("test.py", "pass")], [], backend="docker")
    assert findings[0].title == title and "runsc" in findings[0].description


def test_network_setup_refusal_keeps_runsc(monkeypatch):
    monkeypatch.setenv("GITCYBER_DOCKER_RUNTIME", "runsc")
    monkeypatch.setattr(docker, "runtime_available", lambda name: True)
    monkeypatch.setattr(docker, "ensure_image", lambda image: None)
    calls = []

    def run(*args, capture=True, **kwargs):
        calls.append(capture)
        return (None, "network setup failed") if capture else ({"targets": [], "trace_mode": "off"}, None)

    monkeypatch.setattr(docker, "_run_container", run)
    result, error = docker.run_in_docker([], {}, {}, {})
    assert not error and result["capture_unavailable"] and calls == [True, False]
    for capture in calls:
        cmd = docker.build_docker_command("test", "image", capture=capture)
        assert cmd[cmd.index("--runtime") + 1] == "runsc"
        assert cmd[cmd.index("--network") + 1] == "none"
        assert ("NET_ADMIN" in cmd) == capture
        assert ("SETPCAP" in cmd) == capture


@needs_docker
def test_real_daemon_refuses_unregistered_runtime(monkeypatch):
    monkeypatch.setenv("GITCYBER_DOCKER_RUNTIME", "gitcyber-nonexistent-runtime")
    assert not docker.sandbox_posture()["runtime_available"]
    _, findings, labels = detonator.detonate_repository([_py("test.py", "pass")], [], backend="docker")
    assert not labels and "not advertised" in findings[0].description


@needs_docker
def test_real_docker_without_redirection_has_no_egress(monkeypatch):
    # Exercise the exact no-nftables path independently of gVisor availability.
    monkeypatch.delenv("GITCYBER_DOCKER_RUNTIME", raising=False)
    image = docker.sandbox_image()
    docker.ensure_image(image)
    code = """import socket, errno
assert [name for _, name in socket.if_nameindex()] == ['lo']
try:
    socket.create_connection(('1.1.1.1', 443), timeout=1)
except OSError as exc:
    if exc.errno == errno.ENETUNREACH:
        open('.env').read()
"""
    result, error = docker._run_container(
        image, [dict(kind="python", path="probe.py", label="probe.py")], {"probe.py": code},
        generate_canary_material(), {"sitecustomize.py": SITECUSTOMIZE_SOURCE,
                                     "_gitcyber_runner.py": RUNNER_SOURCE, "node_preload.js": NODE_PRELOAD_SOURCE},
        4, False, capture=False,
    )
    assert not error and result["trace_mode"] != "off"
    events = result["targets"][0]["kernel_events"]
    assert any(e["event_type"] == "CANARY_ACCESS" for e in events)
    assert any(e["target"] == "1.1.1.1:443" and "ENETUNREACH" in e["detail"] for e in events)


@needs_docker
def test_runsc_integration(monkeypatch):
    if not docker.runtime_available("runsc"):
        pytest.skip("runsc is not registered on this Docker daemon")
    monkeypatch.setenv("GITCYBER_DOCKER_RUNTIME", "runsc")
    code = "import os\nassert os.getuid() == 1000\nopen('.env').read()\n"
    events, findings, labels = detonator.detonate_repository([_py("test.py", code)], [], backend="docker")
    assert labels == ["test.py"], findings
    assert any(e.event_type == "CANARY_ACCESS" for e in events)
    assert not any(f.title == "Canary Sandbox Container Failed" for f in findings)
