"""GitHub repository URL parser and concurrent tree/raw file ingestor."""

from __future__ import annotations

import asyncio
import os
import re
from typing import Optional
from urllib.parse import urlparse

import httpx

from backend.demo_repos import get_demo_repo
from backend.models import FileCategory, RepoFile

MAX_FILE_BYTES = 150_000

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
                branch = parts[3] if len(parts) >= 4 and parts[2] == "tree" else None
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

    if basename in {"setup.py", "setup.cfg", "makefile", "dockerfile"} or lower.startswith(".github/workflows/"):
        if basename == "makefile":
            return "makefile", "build"
        if basename == "dockerfile":
            return "dockerfile", "build"
        ext = os.path.splitext(basename)[1]
        return _EXT_LANG_MAP.get(ext, "text"), "build"

    if basename.endswith(".md") or basename.startswith("readme"):
        return "markdown", "doc"

    ext = os.path.splitext(basename)[1]
    if ext in {".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".sh", ".bash", ".zsh", ".ps1"}:
        return _EXT_LANG_MAP.get(ext, "text"), "code"

    if ext in {".json", ".toml", ".yml", ".yaml", ".ini", ".cfg", ".env"}:
        return _EXT_LANG_MAP.get(ext, "text"), "config"

    return _EXT_LANG_MAP.get(ext, "text"), "other"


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


async def fetch_repository(
    repo_input: str,
    max_files: int = 80,
) -> tuple[str, str, str, bool, list[RepoFile]]:
    """Fetch a repository from built-in demos or the GitHub REST + Tree API.

    Returns `(repo_name, canonical_url, branch, is_demo, files)`.
    """
    owner, repo, branch, is_demo = parse_repo_identifier(repo_input)
    slug = f"{owner}/{repo}"

    if is_demo:
        demo = get_demo_repo(slug)
        if not demo:
            raise RepoIngestionError(
                f"Unknown demo scenario '{slug}'. Try demo/trojan-base64-exfil, "
                "demo/agent-skill-hijack, demo/supply-chain-backdoor, or demo/clean-fastapi-starter."
            )
        demo_name, demo_branch, files = demo
        return demo_name, f"https://github.com/{demo_name}", demo_branch, True, files

    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "GitCyber-Security-Scanner/2.0",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"

    canonical_url = f"https://github.com/{slug}"
    timeout = httpx.Timeout(12.0, connect=6.0)

    try:
        async with httpx.AsyncClient(headers=headers, timeout=timeout, follow_redirects=True) as client:
            if not branch:
                repo_resp = await client.get(f"https://api.github.com/repos/{slug}")
                if repo_resp.status_code == 404:
                    raise RepoIngestionError(f"GitHub repository '{slug}' not found (404).")
                if repo_resp.status_code == 403:
                    raise RepoIngestionError(
                        "GitHub API rate limit reached (403). Set GITHUB_TOKEN or test one of the built-in demo scenarios."
                    )
                repo_resp.raise_for_status()
                branch = repo_resp.json().get("default_branch") or "main"

            tree_resp = await client.get(
                f"https://api.github.com/repos/{slug}/git/trees/{branch}",
                params={"recursive": "1"},
            )
            if tree_resp.status_code == 404:
                raise RepoIngestionError(f"Branch '{branch}' not found in '{slug}'.")
            if tree_resp.status_code == 403:
                raise RepoIngestionError(
                    "GitHub API rate limit reached (403). Set GITHUB_TOKEN or test one of the built-in demo scenarios."
                )
            tree_resp.raise_for_status()
            tree_items = tree_resp.json().get("tree", [])

            candidates = [
                item
                for item in tree_items
                if item.get("type") == "blob"
                and should_fetch_file(item.get("path", ""), int(item.get("size", 0)))
            ]
            candidates.sort(key=_priority_key)
            candidates = candidates[:max_files]

            semaphore = asyncio.Semaphore(10)

            async def _fetch_one(item: dict) -> Optional[RepoFile]:
                path = item["path"]
                raw_url = f"https://raw.githubusercontent.com/{slug}/{branch}/{path}"
                async with semaphore:
                    try:
                        r = await client.get(raw_url)
                        if r.status_code != 200:
                            return None
                        text = r.text
                        lang, cat = classify_file(path)
                        return RepoFile(
                            path=path,
                            content=text,
                            size=len(text.encode("utf-8", errors="ignore")),
                            language=lang,
                            category=cat,
                        )
                    except httpx.HTTPError:
                        return None

            fetched = await asyncio.gather(*[_fetch_one(c) for c in candidates])
            files = [f for f in fetched if f is not None]
            return slug, canonical_url, branch, False, files
    except RepoIngestionError:
        raise
    except httpx.HTTPError as exc:
        raise RepoIngestionError(
            f"Unable to reach GitHub API ({exc.__class__.__name__}). Check network access or try a built-in demo scenario."
        ) from exc
