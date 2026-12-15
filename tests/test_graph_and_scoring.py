"""Tests for Mermaid.js security graph builder, scoring engine, and SVG badge."""

from backend.graph_builder import build_security_graph
from backend.models import DependencyItem, FileSummary, Finding, SandboxEvent
from backend.scoring import compute_score, render_badge_svg


def test_mermaid_graph_sanitization_and_classes():
    files = [
        FileSummary(
            path='weird["file"](1).py',
            category="code",
            language="python",
            size=100,
            risk="malicious",
            finding_count=2,
            flagged_lines=[1],
            content="pass",
        ),
        FileSummary(
            path="clean.py",
            category="code",
            language="python",
            size=20,
            risk="safe",
            finding_count=0,
            flagged_lines=[],
            content="pass",
        ),
    ]
    deps = [
        DependencyItem(
            name="reqeusts",
            version_spec="==2.31.0",
            ecosystem="pypi",
            source_file="requirements.txt",
            risk="malicious",
            typosquat_of="requests",
            edit_distance=2,
        )
    ]
    events = [
        SandboxEvent(
            timestamp=1.0,
            event_type="CANARY_ACCESS",
            severity="critical",
            blocked=False,
            file_path='weird["file"](1).py',
            line=1,
            target=".env",
            detail="read canary",
        ),
        SandboxEvent(
            timestamp=1.1,
            event_type="CANARY_EXFIL",
            severity="critical",
            blocked=True,
            file_path='weird["file"](1).py',
            line=2,
            target="198.51.100.42:4444",
            detail="blocked exfil",
        ),
    ]
    graph = build_security_graph(
        repo_name="owner/repo",
        files=files,
        findings=[],
        dependencies=deps,
        sandbox_events=events,
        import_edges=[],
    )
    assert graph.startswith("flowchart LR")
    assert ":::malicious" in graph
    assert ":::canary" in graph
    assert ":::blocked" in graph
    assert 'weird["file"]' not in graph  # special brackets stripped from labels


def test_scoring_and_badge_svg():
    clean_score = compute_score([], [], [])
    assert clean_score.overall == 100
    assert clean_score.verdict == "SAFE"

    bad_finding = Finding(
        id="1",
        layer="static_ast",
        severity="critical",
        title="exec",
        description="exec",
        file_path="a.py",
    )
    bad_dep = DependencyItem(
        name="reqeusts",
        version_spec="1.0",
        ecosystem="pypi",
        source_file="requirements.txt",
        risk="malicious",
        typosquat_of="requests",
    )
    bad_ev = SandboxEvent(
        timestamp=1.0,
        event_type="CANARY_EXFIL",
        severity="critical",
        blocked=True,
        target="198.51.100.42:4444",
        detail="exfil",
    )
    threat_score = compute_score([bad_finding], [bad_dep], [bad_ev])
    assert threat_score.overall < 35
    assert threat_score.verdict == "CRITICAL THREAT"

    svg = render_badge_svg("demo/trojan", threat_score.overall, threat_score.verdict)
    assert svg.startswith("<svg")
    assert "CRITICAL THREAT" in svg
