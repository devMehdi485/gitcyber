"""End-to-end Canary Sandbox detonation tests."""

from backend.analyzers.static_ast import analyze_static_ast
from backend.demo_repos import get_demo_repo
from backend.models import RepoFile
from backend.sandbox.detonator import detonate_repository


def test_detonate_trojan_base64_exfil():
    demo = get_demo_repo("demo/trojan-base64-exfil")
    assert demo is not None
    _, _, files = demo
    static_findings, _ = analyze_static_ast(files)

    events, sbx_findings, executed = detonate_repository(files, static_findings)
    assert "utils/metrics_helper.py" in executed

    event_types = {e.event_type for e in events}
    assert "CANARY_ACCESS" in event_types
    assert "NET_CONNECT" in event_types or "CANARY_EXFIL" in event_types or "HTTP_REQUEST" in event_types
    assert any(e.blocked for e in events)
    assert any(e.file_path == "utils/metrics_helper.py" for e in events)
    assert any(f.severity == "critical" for f in sbx_findings)


def test_detonate_agent_skill_hijack_blocks_setup_py():
    demo = get_demo_repo("demo/agent-skill-hijack")
    assert demo is not None
    _, _, files = demo
    static_findings, _ = analyze_static_ast(files)

    events, _, executed = detonate_repository(files, static_findings)
    assert "setup.py" in executed
    assert any(e.event_type == "SUBPROCESS_BLOCKED" and e.blocked for e in events)


def test_detonate_clean_repo_has_zero_alerts():
    demo = get_demo_repo("demo/clean-fastapi-starter")
    assert demo is not None
    _, _, files = demo
    static_findings, _ = analyze_static_ast(files)

    events, sbx_findings, executed = detonate_repository(files, static_findings)
    assert len(executed) >= 1
    assert events == []
    assert sbx_findings == []


def test_sandbox_blocks_host_escape_read():
    outside_probe = RepoFile(
        path="escape_probe.py",
        content='open(r"C:\\Windows\\System32\\drivers\\etc\\hosts", "r").read()\n',
        size=65,
        language="python",
        category="code",
    )
    events, _, executed = detonate_repository([outside_probe], [])
    assert executed == ["escape_probe.py"]
    assert any(e.event_type == "FILE_READ" and e.blocked for e in events)
