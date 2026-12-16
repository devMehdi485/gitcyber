"""Protections for GitCyber's own API: scan admission control and HTTP security headers.

Every scan fetches a repository and starts a sandbox container, so the API must not let a
single client (or everyone together) start them without limit:

* `ScanGate` admits a scan only if the global queue has room, the client has no other scan
  running, and the client is under its rate limit. The slot belongs to the scan task, not
  to the HTTP request: a client that disconnects does not free it while the container still
  runs, so connect-and-drop cannot pile up containers.
* `SecurityHeadersMiddleware` sends a Content-Security-Policy (only the pinned CDN files may
  run as scripts), forbids framing and MIME sniffing, and strips the referrer.
"""

from __future__ import annotations

import asyncio
import os
import time
from collections import deque
from typing import Awaitable, Callable, Optional, TypeVar

from starlette.datastructures import MutableHeaders
from starlette.requests import Request

T = TypeVar("T")

# The only third-party scripts the page may load, pinned to exact files. Mermaid is also
# integrity-checked (SRI) in index.html; the Tailwind CDN sends no CORS header, so SRI cannot
# be used for it: serving it locally is the remaining step.
MERMAID_URL = "https://cdn.jsdelivr.net/npm/mermaid@11.17.2/dist/mermaid.min.js"
MERMAID_SRI = "sha384-EOXBFmc3gx5mb+vn0vPvvGqACToJD24hhacX5Yx+8NUUQrHIle/Qi5Bg9o3zKwW2"
TAILWIND_URL = "https://cdn.tailwindcss.com/3.4.17"

APP_CSP = "; ".join([
    "default-src 'self'",
    f"script-src 'self' {MERMAID_URL} {TAILWIND_URL}",
    # Tailwind's runtime and Mermaid's SVG output both use inline styles.
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com",
    "img-src 'self' data:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
])
# An SVG badge opened directly must not be able to run anything.
BADGE_CSP = "default-src 'none'; style-src 'unsafe-inline'"
_DOCS_PATHS = ("/docs", "/redoc", "/openapi.json")


def _env_int(name: str, default: int) -> int:
    try:
        return max(1, int(os.environ.get(name, default)))
    except ValueError:
        return default


class ScanRejected(Exception):
    """A scan was refused before it started."""

    def __init__(self, status: int, message: str, retry_after: Optional[int] = None):
        super().__init__(message)
        self.status = status
        self.message = message
        self.retry_after = retry_after


class ScanGate:
    """Admission control for scans: global capacity, per-client concurrency and rate."""

    def __init__(
        self,
        *,
        max_active: int = 3,
        max_queued: int = 12,
        per_client_active: int = 1,
        per_client_rate: int = 12,
        rate_window_s: float = 600.0,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.max_active = max_active
        self.max_queued = max_queued
        self.per_client_active = per_client_active
        self.per_client_rate = per_client_rate
        self.rate_window_s = rate_window_s
        self._clock = clock
        self._sem: Optional[asyncio.Semaphore] = None
        self._sem_loop: Optional[asyncio.AbstractEventLoop] = None
        self.in_flight = 0  # admitted scans, running or waiting for a slot
        self._active: dict[str, int] = {}
        self._history: dict[str, deque[float]] = {}

    @classmethod
    def from_env(cls) -> "ScanGate":
        return cls(
            max_active=_env_int("GITCYBER_MAX_ACTIVE_SCANS", 3),
            max_queued=_env_int("GITCYBER_MAX_QUEUED_SCANS", 12),
            per_client_active=_env_int("GITCYBER_CONCURRENT_SCANS_PER_CLIENT", 1),
            per_client_rate=_env_int("GITCYBER_SCANS_PER_CLIENT", 12),
            rate_window_s=float(_env_int("GITCYBER_SCAN_WINDOW_S", 600)),
        )

    def admit(self, client: str) -> str:
        """Reserve a place for `client` or raise ScanRejected. Synchronous: no race."""
        now = self._clock()
        if self.in_flight >= self.max_active + self.max_queued:
            raise ScanRejected(503, "GitCyber is busy: too many scans are in progress. Retry in a minute.", 30)
        if self._active.get(client, 0) >= self.per_client_active:
            raise ScanRejected(429, "A scan from your address is already running. Wait for it to finish.", 10)
        history = self._history.setdefault(client, deque())
        while history and now - history[0] >= self.rate_window_s:
            history.popleft()
        if len(history) >= self.per_client_rate:
            retry = int(self.rate_window_s - (now - history[0])) + 1
            minutes = max(1, round(self.rate_window_s / 60))
            raise ScanRejected(
                429, f"Scan limit reached ({self.per_client_rate} scans per {minutes} min). Retry in {retry}s.", retry
            )
        history.append(now)
        self.in_flight += 1
        self._active[client] = self._active.get(client, 0) + 1
        self._prune(now)
        return client

    def start(self, client: str, factory: Callable[[], Awaitable[T]]) -> "asyncio.Task[T]":
        """Run an admitted scan as its own task; its slot is released when it ends."""
        task = asyncio.ensure_future(self._guarded(client, factory))
        # A scan whose requester left still finishes; don't warn about its unread result.
        task.add_done_callback(lambda t: t.cancelled() or t.exception())
        return task

    async def run(self, client: str, factory: Callable[[], Awaitable[T]]) -> T:
        """Admit, start and await a scan. Cancelling the caller does not cancel the scan."""
        self.admit(client)
        return await asyncio.shield(self.start(client, factory))

    async def _guarded(self, client: str, factory: Callable[[], Awaitable[T]]) -> T:
        try:
            loop = asyncio.get_running_loop()
            if self._sem is None or self._sem_loop is not loop:
                # One server runs one loop; test clients may start a new loop per request.
                self._sem, self._sem_loop = asyncio.Semaphore(self.max_active), loop
            async with self._sem:
                return await factory()
        finally:
            self.in_flight -= 1
            left = self._active.get(client, 1) - 1
            if left > 0:
                self._active[client] = left
            else:
                self._active.pop(client, None)

    def _prune(self, now: float) -> None:
        if len(self._history) < 10_000:
            return
        for key in [k for k, h in self._history.items() if not h or now - h[-1] >= self.rate_window_s]:
            del self._history[key]


def client_id(request: Request) -> str:
    """The address limits apply to. Behind a reverse proxy, set GITCYBER_TRUST_PROXY=1:
    the last X-Forwarded-For entry (the one the proxy itself appended) is then used."""
    if os.environ.get("GITCYBER_TRUST_PROXY", "").strip() == "1":
        forwarded = request.headers.get("x-forwarded-for", "")
        last = forwarded.split(",")[-1].strip()
        if last:
            return last
    return request.client.host if request.client else "unknown"


class SecurityHeadersMiddleware:
    """Pure ASGI middleware (safe with streaming responses such as SSE)."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers.setdefault("X-Content-Type-Options", "nosniff")
                headers.setdefault("Referrer-Policy", "no-referrer")
                if path.startswith("/api/badge/"):
                    headers.setdefault("Content-Security-Policy", BADGE_CSP)
                elif not path.startswith(_DOCS_PATHS):
                    headers.setdefault("Content-Security-Policy", APP_CSP)
                    headers.setdefault("X-Frame-Options", "DENY")
            await send(message)

        await self.app(scope, receive, send_with_headers)
