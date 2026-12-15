"""FastAPI application entrypoint for GitCyber."""

from __future__ import annotations

import asyncio
import json
import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from backend.demo_repos import DEMO_SCENARIOS, get_demo_repo
from backend.github_ingestor import RepoIngestionError
from backend.models import DemoScenarioMeta, ScanReport, ScanRequest
from pydantic import ValidationError
from backend.pipeline import SCAN_CACHE, run_scan
from backend.sandbox.docker_backend import prewarm as prewarm_sandbox, sandbox_posture
from backend.scoring import render_badge_svg
from backend.security import ScanGate, ScanRejected, SecurityHeadersMiddleware, client_id

log = logging.getLogger("gitcyber")

# Admission control for scans (each one fetches a repository and starts a container).
SCAN_GATE = ScanGate.from_env()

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

# The UI is served from the same origin. Cross-origin browser access is closed unless the
# operator lists origins explicitly (badges are <img> embeds and need no CORS).
_cors_origins = [o.strip() for o in os.environ.get("GITCYBER_CORS_ORIGINS", "").split(",") if o.strip()]
if _cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_cors_origins,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type"],
    )
app.add_middleware(SecurityHeadersMiddleware)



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


def _rejection(exc: ScanRejected) -> HTTPException:
    headers = {"Retry-After": str(exc.retry_after)} if exc.retry_after else None
    return HTTPException(status_code=exc.status, detail=exc.message, headers=headers)


@app.post("/api/scan", response_model=ScanReport)
async def scan_repository(scan: ScanRequest, request: Request) -> ScanReport:
    """Run a full GitCyber audit & Canary Sandbox detonation synchronously."""
    try:
        return await SCAN_GATE.run(client_id(request), lambda: run_scan(scan))
    except ScanRejected as exc:
        raise _rejection(exc) from exc
    except RepoIngestionError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


_SSE_HEADERS = {"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"}


def _sse_error(message: str) -> StreamingResponse:
    async def _one() -> AsyncIterator[str]:
        yield _sse("error", {"message": message})

    return StreamingResponse(_one(), media_type="text/event-stream", headers=_SSE_HEADERS)


@app.get("/api/scan/stream")
async def stream_scan_repository(
    request: Request,
    repo_url: str = Query(..., min_length=1, max_length=300),
    enable_sandbox: bool = Query(True),
    enable_live_registry: bool = Query(False),
    enable_llm: bool = Query(True),
    max_files: int = Query(80, ge=1, le=200),
) -> StreamingResponse:
    """Stream real-time 6-stage audit progress and the final ScanReport over SSE.

    Refusals are sent as an `error` event: a browser EventSource cannot read the body of
    a non-200 answer, so the UI would otherwise show nothing useful.
    """
    try:
        scan = ScanRequest(
            repo_url=repo_url,
            enable_sandbox=enable_sandbox,
            enable_live_registry=enable_live_registry,
            enable_llm=enable_llm,
            max_files=max_files,
        )
        client = SCAN_GATE.admit(client_id(request))
    except ValidationError:
        return _sse_error("Invalid scan request.")
    except ScanRejected as exc:
        return _sse_error(exc.message)

    queue: asyncio.Queue[str | None] = asyncio.Queue()

    async def _progress(evt: dict) -> None:
        await queue.put(_sse("progress", evt))

    async def _scan_and_report() -> None:
        try:
            report = await run_scan(scan, progress_cb=_progress)
            await queue.put(_sse("complete", report.model_dump()))
        except RepoIngestionError as exc:
            await queue.put(_sse("error", {"message": str(exc)}))
        except Exception:
            log.exception("scan of %r failed", scan.repo_url)
            await queue.put(_sse("error", {"message": "Unexpected scan error. The incident was logged."}))
        finally:
            await queue.put(None)

    # The scan is its own task from this point: it keeps its slot until it really ends,
    # even if the client disconnects (the container would keep running anyway).
    SCAN_GATE.start(client, _scan_and_report)

    async def _event_generator() -> AsyncIterator[str]:
        while True:
            chunk = await queue.get()
            if chunk is None:
                break
            yield chunk

    return StreamingResponse(_event_generator(), media_type="text/event-stream", headers=_SSE_HEADERS)


@app.get("/api/badge/{owner}/{repo}.svg")
async def security_badge(owner: str, repo: str, request: Request) -> Response:
    """Return a dynamic shields.io-style SVG badge for a scanned repository."""
    slug = f"{owner}/{repo}".lower()
    cached = SCAN_CACHE.get(slug)
    if cached is None and get_demo_repo(slug) is not None:
        try:
            cached = await SCAN_GATE.run(client_id(request), lambda: run_scan(ScanRequest(repo_url=slug)))
        except ScanRejected:
            cached = None

    if cached is not None:
        svg = render_badge_svg(
            cached.repo_name, cached.score.overall, cached.score.verdict, partial=not cached.coverage.complete
        )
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
