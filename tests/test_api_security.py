"""Protections of GitCyber's own API: admission control, CORS, headers, errors, coverage."""

import asyncio

import pytest
from fastapi.testclient import TestClient

import backend.main as main
from backend.demo_repos import get_demo_repo
from backend.github_ingestor import RepoSnapshot
from backend.models import ScanCoverage
from backend.pipeline import SCAN_CACHE, _ReportCache
from backend.security import BADGE_CSP, ScanGate, ScanRejected

client = TestClient(main.app)
FAST = {"enable_sandbox": False, "enable_llm": False}


# --- ScanGate ---------------------------------------------------------------------------

def test_gate_limits_each_client_and_the_whole_server():
    gate = ScanGate(max_active=1, max_queued=1, per_client_active=1, per_client_rate=10)
    gate.admit("a")
    with pytest.raises(ScanRejected) as exc:
        gate.admit("a")  # same client, already one scan in flight
    assert exc.value.status == 429
    gate.admit("b")
    with pytest.raises(ScanRejected) as exc:
        gate.admit("c")  # 1 running + 1 queued: full
    assert exc.value.status == 503


def test_gate_rate_limit_and_window():
    now = [1000.0]
    gate = ScanGate(per_client_active=5, per_client_rate=3, rate_window_s=600, clock=lambda: now[0])

    async def done():
        return "ok"

    async def scenario():
        for _ in range(3):
            assert await gate.run("a", done) == "ok"
        with pytest.raises(ScanRejected) as exc:
            gate.admit("a")
        assert exc.value.status == 429 and 0 < exc.value.retry_after <= 601
        now[0] += 601
        assert await gate.run("a", done) == "ok"

    asyncio.run(scenario())


def test_disconnecting_does_not_free_the_slot_while_the_scan_runs():
    gate = ScanGate(max_active=1, max_queued=0, per_client_active=1, per_client_rate=10)

    async def scenario():
        release = asyncio.Event()

        async def slow():
            await release.wait()
            return "done"

        waiter = asyncio.create_task(gate.run("a", slow))
        await asyncio.sleep(0.01)
        waiter.cancel()  # the HTTP client went away
        with pytest.raises(asyncio.CancelledError):
            await waiter
        assert gate.in_flight == 1
        with pytest.raises(ScanRejected):
            gate.admit("b")  # the container is still running: no new one
        release.set()
        await asyncio.sleep(0.01)
        assert gate.in_flight == 0
        gate.admit("b")

    asyncio.run(scenario())


# --- API ----------------------------------------------------------------------------------

def test_scan_endpoints_refuse_over_limit(monkeypatch):
    monkeypatch.setattr(main, "SCAN_GATE", ScanGate(per_client_rate=1))
    first = client.post("/api/scan", json={"repo_url": "demo/clean-fastapi-starter", **FAST})
    assert first.status_code == 200
    second = client.post("/api/scan", json={"repo_url": "demo/clean-fastapi-starter", **FAST})
    assert second.status_code == 429 and int(second.headers["retry-after"]) > 0
    assert "Scan limit reached" in second.json()["detail"]

    with client.stream("GET", "/api/scan/stream?repo_url=demo/clean-fastapi-starter&enable_sandbox=false") as r:
        body = "".join(r.iter_text())
    assert "event: error" in body and "Scan limit reached" in body and "event: complete" not in body


def test_invalid_requests_are_rejected_cleanly(monkeypatch):
    monkeypatch.setattr(main, "SCAN_GATE", ScanGate())
    assert client.post("/api/scan", json={"repo_url": "a" * 301}).status_code == 422
    r = client.post("/api/scan", json={"repo_url": "acme/..", **FAST})
    assert r.status_code == 400 and "Invalid GitHub repository name" in r.json()["detail"]
    r = client.get("/api/scan/stream", params={"repo_url": "x" * 301})
    assert r.status_code == 422


def test_unexpected_errors_do_not_leak_internals(monkeypatch):
    monkeypatch.setattr(main, "SCAN_GATE", ScanGate())

    async def boom(*_a, **_k):
        raise RuntimeError("secret: /srv/gitcyber/.env token=abc")

    monkeypatch.setattr(main, "run_scan", boom)
    with client.stream("GET", "/api/scan/stream?repo_url=demo/clean-fastapi-starter") as r:
        body = "".join(r.iter_text())
    assert "event: error" in body and "Unexpected scan error" in body
    assert "secret" not in body and "token" not in body


def test_cors_is_closed_to_other_origins():
    evil = {"Origin": "https://evil.example"}
    r = client.get("/api/health", headers=evil)
    assert "access-control-allow-origin" not in r.headers
    pre = client.options("/api/scan", headers={**evil, "Access-Control-Request-Method": "POST"})
    assert "access-control-allow-origin" not in pre.headers


def test_security_headers():
    page = client.get("/")
    csp = page.headers["content-security-policy"]
    script_src = next(d for d in csp.split("; ") if d.startswith("script-src"))
    assert "'unsafe-inline'" not in script_src and "'unsafe-eval'" not in script_src
    assert "frame-ancestors 'none'" in csp and "object-src 'none'" in csp
    assert page.headers["x-content-type-options"] == "nosniff"
    assert page.headers["x-frame-options"] == "DENY"
    assert client.get("/api/health").headers["content-security-policy"] == csp
    badge = client.get("/api/badge/nobody/nothing.svg")
    assert badge.headers["content-security-policy"] == BADGE_CSP


def test_report_cache_is_bounded():
    cache = _ReportCache(maxsize=3)
    for i in range(10):
        cache[f"k{i}"] = i
    assert list(cache) == ["k7", "k8", "k9"]
    assert SCAN_CACHE.maxsize > 0


def test_partial_scans_are_flagged_everywhere(monkeypatch):
    monkeypatch.setattr(main, "SCAN_GATE", ScanGate())
    _, _, files = get_demo_repo("demo/clean-fastapi-starter")
    coverage = ScanCoverage(eligible_files=10, fetched_files=len(files), skipped_by_limit=10 - len(files),
                            tree_truncated=True, complete=False)

    async def fake_fetch(repo_url, max_files=80):
        return RepoSnapshot("acme/partial", "https://github.com/acme/partial", "main", False, files,
                            "0" * 40, coverage)

    monkeypatch.setattr("backend.pipeline.fetch_repository", fake_fetch)
    r = client.post("/api/scan", json={"repo_url": "acme/partial", **FAST})
    assert r.status_code == 200
    data = r.json()
    assert data["coverage"]["complete"] is False and data["commit_sha"] == "0" * 40
    assert f"PARTIAL SCAN: {len(files)} of 10" in data["score"]["summary"]
    assert "only part of the file tree" in data["score"]["summary"]
    assert "(partial)" in client.get("/api/badge/acme/partial.svg").text


def test_page_loads_only_the_pinned_scripts():
    from backend.security import MERMAID_SRI, MERMAID_URL, TAILWIND_URL

    html = client.get("/").text
    assert f'src="{TAILWIND_URL}"' in html
    assert f'src="{MERMAID_URL}"' in html and f'integrity="{MERMAID_SRI}"' in html
    assert html.count("<script") == 3  # the two above + /static/app.js, nothing inline
