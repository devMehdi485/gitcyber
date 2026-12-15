"""FastAPI application entrypoint for GitCyber."""

from __future__ import annotations

import asyncio
import json
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator

from fastapi import FastAPI, HTTPException, Query, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from backend.demo_repos import DEMO_SCENARIOS, get_demo_repo
from backend.github_ingestor import RepoIngestionError
from backend.models import DemoScenarioMeta, ScanReport, ScanRequest
from backend.pipeline import SCAN_CACHE, run_scan
from backend.sandbox.docker_backend import prewarm as prewarm_sandbox, sandbox_posture
from backend.scoring import render_badge_svg

ROOT_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = ROOT_DIR / "frontend"

@asynccontextmanager
async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
    # Build or pull the sandbox image in the background so the first scan does not wait.
    if os.environ.get("GITCYBER_SKIP_PREWARM") != "1":
        asyncio.get_running_loop().run_in_executor(None, prewarm_sandbox)
    yield


app = FastAPI(
    lifespan=_lifespan,
    title="GitCyber Security Platform",
    description="Instant GitHub Repository Security Audit, Canary Sandbox Detonation & Mermaid.js Threat Visualization",
    version="2.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)



if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


def _sse(event: str, data: dict | str) -> str:
    payload = data if isinstance(data, str) else json.dumps(data)
    return f"event: {event}\ndata: {payload}\n\n"


@app.get("/api/health")
async def health() -> dict:
    """Health check endpoint, including the sandbox's isolation posture."""
    return {
        "status": "ok",
        "service": "GitCyber",
        "version": "2.0.0",
        "sandbox": await asyncio.to_thread(sandbox_posture),
    }


@app.get("/api/demos", response_model=list[DemoScenarioMeta])
async def list_demos() -> list[DemoScenarioMeta]:
    """Return built-in interactive demo scenarios."""
    return DEMO_SCENARIOS


@app.post("/api/scan", response_model=ScanReport)
async def scan_repository(request: ScanRequest) -> ScanReport:
    """Run a full GitCyber audit & Canary Sandbox detonation synchronously."""
    try:
        return await run_scan(request)
    except RepoIngestionError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/scan/stream")
async def stream_scan_repository(
    repo_url: str = Query(..., min_length=1),
    enable_sandbox: bool = Query(True),
    enable_live_registry: bool = Query(False),
    enable_llm: bool = Query(True),
    max_files: int = Query(80, ge=1, le=200),
) -> StreamingResponse:
    """Stream real-time 6-stage audit progress and the final ScanReport over SSE."""
    queue: asyncio.Queue[str | None] = asyncio.Queue()

    async def _progress(evt: dict) -> None:
        await queue.put(_sse("progress", evt))

    async def _runner() -> None:
        try:
            req = ScanRequest(
                repo_url=repo_url,
                enable_sandbox=enable_sandbox,
                enable_live_registry=enable_live_registry,
                enable_llm=enable_llm,
                max_files=max_files,
            )
            report = await run_scan(req, progress_cb=_progress)
            await queue.put(_sse("complete", report.model_dump()))
        except RepoIngestionError as exc:
            await queue.put(_sse("error", {"message": str(exc)}))
        except Exception as exc:
            await queue.put(_sse("error", {"message": f"Unexpected scan error: {exc}"}))
        finally:
            await queue.put(None)

    async def _event_generator() -> AsyncIterator[str]:
        task = asyncio.create_task(_runner())
        try:
            while True:
                chunk = await queue.get()
                if chunk is None:
                    break
                yield chunk
        finally:
            if not task.done():
                task.cancel()

    return StreamingResponse(
        _event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.get("/api/badge/{owner}/{repo}.svg")
async def security_badge(owner: str, repo: str) -> Response:
    """Return a dynamic shields.io-style SVG badge for a scanned repository."""
    slug = f"{owner}/{repo}".lower()
    cached = SCAN_CACHE.get(slug)
    if cached is None and get_demo_repo(slug) is not None:
        cached = await run_scan(ScanRequest(repo_url=slug))

    if cached is not None:
        svg = render_badge_svg(cached.repo_name, cached.score.overall, cached.score.verdict)
    else:
        svg = render_badge_svg(f"{owner}/{repo}", 0, "UNSCANNED")
        svg = svg.replace("0/100 UNSCANNED", "UNSCANNED").replace("#ef4444", "#64748b")

    return Response(
        content=svg,
        media_type="image/svg+xml",
        headers={"Cache-Control": "no-cache, max-age=60"},
    )


@app.get("/favicon.ico")
async def favicon() -> Response:
    return Response(status_code=204)


@app.get("/")
async def index() -> FileResponse:
    return FileResponse(FRONTEND_DIR / "index.html")


@app.get("/{owner}/{repo}")
@app.get("/{owner}/{repo}/{rest:path}")
async def direct_url_mode(owner: str, repo: str, rest: str = "") -> FileResponse:
    """GitDiagram-style URL shortcut: replacing github.com with gitcyber.dev/owner/repo."""
    if owner in {"api", "static", "docs", "redoc"} or owner.startswith("openapi"):
        raise HTTPException(status_code=404, detail="Not found")
    return FileResponse(FRONTEND_DIR / "index.html")
