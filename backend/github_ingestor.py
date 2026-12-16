"""GitHub repository URL parser and concurrent tree/raw file ingestor."""

from __future__ import annotations

import asyncio
import os
import re
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import quote, urlparse

import httpx

from backend.analyzers.lockfiles import LOCKFILE_NAMES
from backend.demo_repos import get_demo_repo
from backend.models import FileCategory, RepoFile, ScanCoverage

MAX_FILE_BYTES = 150_000
MAX_TOTAL_BYTES = 6_000_000  # whole snapshot, all files together
# Lockfiles are only read by the dependency audit (exact versions for the vulnerability lookup),
# never by the code analyzers, and are much larger than source files: their own caps.
MAX_LOCKFILE_BYTES = 4_000_000
MAX_LOCKFILES = 6
MAX_LOCKFILE_TOTAL_BYTES = 12_000_000
MAX_PATH_LEN = 400
INGESTION_TIMEOUT_S = 60.0
GITHUB_API = "https://api.github.com"
GITHUB_RAW = "https://raw.githubusercontent.com"

# GitHub's own rules: owners are 1-39 alphanumerics or single hyphens, repositories use
# [A-Za-z0-9._-]. Anything else never reaches a URL.
_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_REF_RE = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")

_SKIP_DIRS = {
    ".git",
    "node_modules",
    "dist",
    "build",
    "vendor",
    "__pycache__",
    ".venv",
    "venv",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
}

_BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".pdf",
    ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".whl", ".exe", ".dll",
    ".so", ".dylib", ".bin", ".woff", ".woff2", ".ttf", ".eot", ".mp4",
    ".mp3", ".wav", ".pyc", ".pyo", ".db", ".sqlite", ".sqlite3",
}

_EXT_LANG_MAP = {
    ".go": "go",
    ".rs": "rust",
    ".py": "python",
    ".pyw": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".jsx": "javascript",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ps1": "powershell",
    ".json": "json",
    ".toml": "toml",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".md": "markdown",
    ".txt": "text",
    ".cfg": "ini",
    ".ini": "ini",
}


class RepoIngestionError(RuntimeError):
    """Raised when a repository cannot be parsed or fetched."""


def _validate_owner_repo(owner: str, repo: str) -> None:
    if not _OWNER_RE.match(owner):
        raise RepoIngestionError(f"Invalid GitHub owner name '{owner[:60]}'.")
    if repo in {".", ".."} or not _REPO_RE.match(repo):
        raise RepoIngestionError(f"Invalid GitHub repository name '{repo[:100]}'.")


def _validate_ref(ref: str) -> str:
    """Accept branch/tag names made of safe characters only (no '..', '?', '%', spaces...)."""
    bad = (
        not _REF_RE.match(ref)
        or ref.startswith(("/", "-", "."))
        or ref.endswith(("/", ".", ".lock"))
        or "//" in ref
        or ".." in ref
        or "/." in ref
    )
    if bad:
        raise RepoIngestionError(f"Invalid branch or tag name '{ref[:80]}'.")
    return ref


def is_safe_repo_path(path: str) -> bool:
    """A tree path that stays inside the repository once joined to a directory or URL."""
    if not isinstance(path, str) or not path or len(path) > MAX_PATH_LEN:
        return False
    if path.startswith("/") or "\\" in path:
        return False
    if any(ord(c) < 32 or ord(c) == 127 for c in path):
        return False
    return all(part not in ("", ".", "..") for part in path.split("/"))


@dataclass
class RepoSnapshot:
    """Files of one repository at one exact commit, plus how much of it was covered."""

    repo_name: str
    canonical_url: str
    branch: str
    is_demo: bool
    files: list[RepoFile]
    commit_sha: Optional[str] = None
    coverage: ScanCoverage = field(default_factory=ScanCoverage)
    lockfiles: list[RepoFile] = field(default_factory=list)  # for the dependency audit only


def parse_repo_identifier(raw: str) -> tuple[str, str, Optional[str], bool]:
    """Parse a GitHub/GitCyber URL or slug into `(owner, repo, branch, is_demo)`."""
    cleaned = (raw or "").strip()
    if not cleaned:
        raise RepoIngestionError("Repository URL or slug cannot be empty.")

    # Handle direct demo slug like "demo/trojan-base64-exfil"
    if cleaned.lower().startswith("demo/"):
        parts = [p for p in cleaned.split("/") if p]
        if len(parts) >= 2:
            return "demo", parts[1].removesuffix(".git"), None, True

    # Add scheme if missing and looks like domain/owner/repo
    if not re.match(r"^https?://", cleaned, re.IGNORECASE):
        if cleaned.lower().startswith(("github.com/", "www.github.com/", "gitcyber.dev/", "www.gitcyber.dev/")):
            cleaned = "https://" + cleaned
        elif "/" in cleaned and " " not in cleaned:
            parts = [p for p in cleaned.strip("/").split("/") if p]
            if len(parts) >= 2:
                owner, repo = parts[0], parts[1].removesuffix(".git")
                is_demo = owner.lower() == "demo"
                branch = "/".join(parts[3:]) if len(parts) >= 4 and parts[2] == "tree" else None
                if not is_demo:
                    _validate_owner_repo(owner, repo)
                    if branch is not None:
                        _validate_ref(branch)
                return owner, repo, branch, is_demo

    parsed = urlparse(cleaned)
    host = parsed.netloc.lower()
    if host not in {"github.com", "www.github.com", "gitcyber.dev", "www.gitcyber.dev"}:
        raise RepoIngestionError(
            f"Unsupported host '{parsed.netloc}'. Provide a GitHub URL (https://github.com/owner/repo) or a demo slug."
        )

    segments = [s for s in parsed.path.split("/") if s]
    if len(segments) < 2:
        raise RepoIngestionError("URL must include both owner and repository name (owner/repo).")

    owner = segments[0]
    repo = segments[1].removesuffix(".git")
    branch: Optional[str] = None
    if len(segments) >= 4 and segments[2] == "tree":
        branch = "/".join(segments[3:])

    is_demo = owner.lower() == "demo"
    if not is_demo:
        _validate_owner_repo(owner, repo)
        if branch is not None:
            _validate_ref(branch)
    return owner, repo, branch, is_demo


def classify_file(path: str) -> tuple[str, FileCategory]:
    """Classify a repository relative path into `(language, category)`."""
    norm = path.replace("\\", "/")
    lower = norm.lower()
    basename = lower.rsplit("/", 1)[-1]

    if basename in {"skill.md", "agents.md", "claude.md", ".cursorrules", "mcp.json", ".mcp.json"} or any(
        seg in lower for seg in ("/.claude/", "/.cursor/", "/.mcp/")
    ) or lower.startswith((".claude/", ".cursor/", ".mcp/")):
        lang = "json" if basename.endswith(".json") else "markdown"
        return lang, "agent_instruction"

    if basename in {"requirements.txt", "pyproject.toml", "package.json", "pipfile", "poetry.lock"} or (
        basename.startswith("requirements") and basename.endswith(".txt")
    ):
        ext = os.path.splitext(basename)[1]
        return _EXT_LANG_MAP.get(ext, "text"), "dependency"

    if basename in {"setup.py", "setup.cfg", "makefile", "dockerfile", "build.rs"} or lower.startswith(".github/workflows/"):
        if basename == "makefile":
            return "makefile", "build"
        if basename == "dockerfile":
            return "dockerfile", "build"
        ext = os.path.splitext(basename)[1]
        return _EXT_LANG_MAP.get(ext, "text"), "build"

    if basename.endswith(".md") or basename.startswith("readme"):
        return "markdown", "doc"

    ext = os.path.splitext(basename)[1]
    if ext in {".go", ".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".sh", ".bash", ".zsh", ".ps1"}:
        return _EXT_LANG_MAP.get(ext, "text"), "code"

    if ext in {".json", ".toml", ".yml", ".yaml", ".ini", ".cfg", ".env"}:
        return _EXT_LANG_MAP.get(ext, "text"), "config"

    return _EXT_LANG_MAP.get(ext, "text"), "other"


def _is_lockfile_path(path: str) -> bool:
    parts = path.replace("\\", "/").split("/")
    return parts[-1].lower() in LOCKFILE_NAMES and not any(p in _SKIP_DIRS for p in parts[:-1])


def should_fetch_file(path: str, size: int) -> bool:
    """Determine if a repository file is security-relevant and safe in size to fetch."""
    if size > MAX_FILE_BYTES or size < 0:
        return False

    norm = path.replace("\\", "/")
    parts = norm.split("/")
    if any(p in _SKIP_DIRS for p in parts[:-1]):
        return False

    lower = norm.lower()
    basename = lower.rsplit("/", 1)[-1]
    if lower.endswith(".min.js") or lower.endswith(".min.css"):
        return False
    if basename in {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock"}:
        return False

    ext = os.path.splitext(basename)[1]
    if ext in _BINARY_EXTS:
        return False

    _, category = classify_file(norm)
    if category in {"code", "build", "dependency", "agent_instruction", "doc"}:
        return True
    if lower.startswith(".github/workflows/") and ext in {".yml", ".yaml"}:
        return True
    return basename in {".env", ".env.example"}


def _priority_key(entry: dict) -> tuple[int, int, str]:
    path = entry["path"]
    _, category = classify_file(path)
    order = {
        "build": 0,
        "agent_instruction": 1,
        "dependency": 2,
        "code": 3,
        "config": 4,
        "doc": 5,
        "other": 6,
    }
    return (order.get(category, 6), len(path), path)


def plan_fetch(items: list, max_files: int) -> tuple[list[dict], list[dict], ScanCoverage]:
    """Choose which blobs of a tree to read: (source files, lockfiles, coverage so far).

    Shared by the GitHub ingestion and the offline corpus measurement, so both see the same files."""
    coverage = ScanCoverage()
    candidates: list[dict] = []
    lock_candidates: list[dict] = []
    for item in items:
        if not isinstance(item, dict) or item.get("type") != "blob":
            continue
        path, size = item.get("path"), item.get("size", 0)
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            size = 0
        if not is_safe_repo_path(path):
            coverage.skipped_unsafe_path += 1
            continue
        if _is_lockfile_path(path):
            coverage.eligible_files += 1
            if size > MAX_LOCKFILE_BYTES:
                coverage.skipped_oversize += 1
            else:
                lock_candidates.append({"path": path, "size": size})
            continue
        if not should_fetch_file(path, 0):
            continue  # not security-relevant (images, lockfiles, vendored code...)
        coverage.eligible_files += 1
        if size > MAX_FILE_BYTES:
            coverage.skipped_oversize += 1
            continue
        candidates.append({"path": path, "size": size})

    candidates.sort(key=_priority_key)
    coverage.skipped_by_limit = max(0, len(candidates) - max_files)
    candidates = candidates[:max_files]
    lock_candidates.sort(key=lambda c: (c["path"].count("/"), c["path"]))  # root lockfiles first
    coverage.skipped_by_limit += max(0, len(lock_candidates) - MAX_LOCKFILES)
    return candidates, lock_candidates[:MAX_LOCKFILES], coverage


def _api_error(resp: httpx.Response, what: str) -> RepoIngestionError:
    code = resp.status_code
    if code == 404:
        return RepoIngestionError(f"{what} not found on GitHub (404).")
    if code == 401:
        return RepoIngestionError("GitHub rejected the server's credentials (401). Check GITHUB_TOKEN.")
    if code == 429 or (code == 403 and resp.headers.get("x-ratelimit-remaining") == "0"):
        return RepoIngestionError(
            "GitHub API rate limit reached. Set GITHUB_TOKEN or try one of the built-in demo scenarios."
        )
    if code == 403:
        return RepoIngestionError(f"GitHub refused access to {what} (403).")
    return RepoIngestionError(f"GitHub API returned HTTP {code} for {what}.")


def _json_object(resp: httpx.Response, what: str) -> dict:
    try:
        data = resp.json()
    except ValueError as exc:
        raise RepoIngestionError(f"GitHub returned an unreadable response for {what}.") from exc
    if not isinstance(data, dict):
        raise RepoIngestionError(f"GitHub returned an unexpected response for {what}.")
    return data


def _allow_private_repos() -> bool:
    return os.environ.get("GITCYBER_ALLOW_PRIVATE_REPOS", "").strip() == "1"


async def _read_capped(client: httpx.AsyncClient, url: str, limit: int) -> Optional[bytes]:
    """GET `url` and return its body, None if the answer is not 200; raise _TooLarge past `limit`."""
    async with client.stream("GET", url) as resp:
        if resp.status_code != 200:
            return None
        chunks: list[bytes] = []
        total = 0
        async for chunk in resp.aiter_bytes():
            total += len(chunk)
            if total > limit:
                raise _TooLarge()
            chunks.append(chunk)
        return b"".join(chunks)


class _TooLarge(Exception):
    pass


async def fetch_repository(
    repo_input: str,
    max_files: int = 80,
    *,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> RepoSnapshot:
    """Fetch a repository from the built-in demos or from GitHub, pinned to one commit.

    Every name that reaches a GitHub URL is validated, the branch is resolved to a commit
    SHA once and every file is read at that SHA, private repositories are refused unless
    GITCYBER_ALLOW_PRIVATE_REPOS=1, unsafe tree paths are dropped, and sizes are enforced
    on the bytes actually received. `coverage` says how much of the repository was read.
    """
    owner, repo, branch, is_demo = parse_repo_identifier(repo_input)
    slug = f"{owner}/{repo}"

    if is_demo:
        demo = get_demo_repo(slug)
        if not demo:
            raise RepoIngestionError(
                f"Unknown demo scenario '{slug[:80]}'. Try demo/trojan-base64-exfil, "
                "demo/agent-skill-hijack, demo/supply-chain-backdoor, or demo/clean-fastapi-starter."
            )
        demo_name, demo_branch, files = demo
        coverage = ScanCoverage(eligible_files=len(files), fetched_files=len(files))
        return RepoSnapshot(demo_name, f"https://github.com/{demo_name}", demo_branch, True, files,
                            None, coverage)

    try:
        return await asyncio.wait_for(
            _fetch_github(owner, repo, branch, max_files, transport), timeout=INGESTION_TIMEOUT_S
        )
    except asyncio.TimeoutError as exc:
        raise RepoIngestionError(f"Fetching '{slug}' from GitHub took longer than {INGESTION_TIMEOUT_S:.0f}s.") from exc


async def _fetch_github(
    owner: str,
    repo: str,
    branch: Optional[str],
    max_files: int,
    transport: Optional[httpx.AsyncBaseTransport],
) -> RepoSnapshot:
    slug = f"{owner}/{repo}"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "GitCyber-Security-Scanner/2.0",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    timeout = httpx.Timeout(12.0, connect=6.0)

    try:
        async with httpx.AsyncClient(
            headers=headers, timeout=timeout, follow_redirects=True, transport=transport
        ) as client:
            # 1. Repository metadata: canonical name, visibility, default branch.
            meta_resp = await client.get(f"{GITHUB_API}/repos/{slug}")
            if meta_resp.status_code != 200:
                raise _api_error(meta_resp, f"repository '{slug}'")
            meta = _json_object(meta_resp, f"repository '{slug}'")
            if meta.get("private") is not False and not _allow_private_repos():
                # Only scan what is provably public: the server's token must never let an
                # anonymous visitor read a private repository through the report.
                raise RepoIngestionError(
                    f"Repository '{slug}' is private (or its visibility is unknown). GitCyber only scans "
                    "public repositories unless the operator sets GITCYBER_ALLOW_PRIVATE_REPOS=1."
                )
            full_name = meta.get("full_name")
            if isinstance(full_name, str) and full_name.count("/") == 1:
                f_owner, f_repo = full_name.split("/")
                _validate_owner_repo(f_owner, f_repo)
                slug = full_name
            ref = branch or meta.get("default_branch") or "main"
            if not isinstance(ref, str):
                raise RepoIngestionError(f"GitHub returned an unexpected default branch for '{slug}'.")
            _validate_ref(ref)

            # 2. Pin the branch to one commit: every file below is read at that SHA.
            sha_resp = await client.get(
                f"{GITHUB_API}/repos/{slug}/commits/{quote(ref, safe='/')}",
                headers={"Accept": "application/vnd.github.sha"},
            )
            if sha_resp.status_code in (404, 422):
                raise RepoIngestionError(f"Branch or tag '{ref}' not found in '{slug}'.")
            if sha_resp.status_code != 200:
                raise _api_error(sha_resp, f"branch '{ref}' of '{slug}'")
            sha = sha_resp.text.strip()
            if not _SHA_RE.match(sha):
                raise RepoIngestionError(f"GitHub returned an unexpected commit id for '{slug}@{ref}'.")

            # 3. Full tree at that commit.
            tree_resp = await client.get(f"{GITHUB_API}/repos/{slug}/git/trees/{sha}", params={"recursive": "1"})
            if tree_resp.status_code != 200:
                raise _api_error(tree_resp, f"file tree of '{slug}@{sha[:7]}'")
            tree = _json_object(tree_resp, f"file tree of '{slug}'")
            items = tree.get("tree")
            if not isinstance(items, list):
                raise RepoIngestionError(f"GitHub returned an unexpected file tree for '{slug}'.")

            candidates, lock_candidates, coverage = plan_fetch(items, max_files)
            coverage.tree_truncated = bool(tree.get("truncated"))

            semaphore = asyncio.Semaphore(10)
            budget = {"left": MAX_TOTAL_BYTES}

            lock_budget = {"left": MAX_LOCKFILE_TOTAL_BYTES}

            async def _fetch_one(item: dict, lockfile: bool = False) -> Optional[RepoFile]:
                path = item["path"]
                raw_url = f"{GITHUB_RAW}/{slug}/{sha}/{quote(path, safe='/')}"
                cap, pool = (MAX_LOCKFILE_BYTES, lock_budget) if lockfile else (MAX_FILE_BYTES, budget)
                async with semaphore:
                    try:
                        data = await _read_capped(client, raw_url, cap)
                    except _TooLarge:
                        coverage.skipped_oversize += 1
                        return None
                    except httpx.HTTPError:
                        data = None
                if data is None or b"\x00" in data or len(data) > pool["left"]:
                    coverage.skipped_unreadable += 1
                    return None
                pool["left"] -= len(data)
                lang, cat = classify_file(path)
                return RepoFile(
                    path=path,
                    content=data.decode("utf-8", errors="replace"),
                    size=len(data),
                    language=lang,
                    category=cat,
                )

            fetched = await asyncio.gather(*[_fetch_one(c) for c in candidates],
                                           *[_fetch_one(c, lockfile=True) for c in lock_candidates])
            files = [f for f in fetched[:len(candidates)] if f is not None]
            locks = [f for f in fetched[len(candidates):] if f is not None]
            coverage.fetched_files = len(files) + len(locks)
            coverage.complete = not (
                coverage.tree_truncated
                or coverage.skipped_by_limit
                or coverage.skipped_oversize
                or coverage.skipped_unreadable
                or coverage.skipped_unsafe_path
            )
            return RepoSnapshot(slug, f"https://github.com/{slug}", ref, False, files, sha, coverage, locks)
    except RepoIngestionError:
        raise
    except httpx.HTTPError as exc:
        raise RepoIngestionError(
            f"Unable to reach GitHub ({exc.__class__.__name__}). Check network access or try a built-in demo scenario."
        ) from exc
