"""FastAPI integration tests covering health, demos, scan, SSE streaming, badges, and direct URLs."""

from fastapi.testclient import TestClient

from backend.main import app

client = TestClient(app)


def test_health_and_demos():
    r_health = client.get("/api/health")
    assert r_health.status_code == 200
    assert r_health.json()["status"] == "ok"

    r_demos = client.get("/api/demos")
    assert r_demos.status_code == 200
    demos = r_demos.json()
    assert len(demos) == 4


def test_scan_all_four_demos():
    expected = {
        "demo/trojan-base64-exfil": "CRITICAL THREAT",
        "demo/agent-skill-hijack": "CRITICAL THREAT",
        "demo/supply-chain-backdoor": "CRITICAL THREAT",
        "demo/clean-fastapi-starter": "SAFE",
    }
    for slug, verdict in expected.items():
        resp = client.post("/api/scan", json={"repo_url": slug})
        assert resp.status_code == 200, f"Failed on {slug}: {resp.text}"
        data = resp.json()
        assert data["score"]["verdict"] == verdict
        assert data["mermaid_code"].startswith("flowchart LR")


def test_sse_stream_and_badge_and_direct_url():
    with client.stream("GET", "/api/scan/stream?repo_url=demo/trojan-base64-exfil") as resp:
        assert resp.status_code == 200
        body = "".join(resp.iter_text())
        assert "event: progress" in body
        assert "event: complete" in body
        assert "CRITICAL THREAT" in body

    r_badge = client.get("/api/badge/demo/trojan-base64-exfil.svg")
    assert r_badge.status_code == 200
    assert "image/svg+xml" in r_badge.headers["content-type"]
    assert "<svg" in r_badge.text

    r_home = client.get("/")
    assert r_home.status_code == 200
    assert "GitCyber" in r_home.text

    r_direct = client.get("/demo/trojan-base64-exfil")
    assert r_direct.status_code == 200
    assert "GitCyber" in r_direct.text
