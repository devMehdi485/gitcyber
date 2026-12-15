"""Layer 1B: Supply-chain dependency parser, typosquatting detector, and optional registry check."""

from __future__ import annotations

import asyncio
import json
import re
from typing import Literal, Optional

import httpx
import tomlkit

from backend.models import DependencyItem, Finding, RepoFile

TOP_PYPI_PACKAGES: set[str] = {
    "requests", "urllib3", "numpy", "pandas", "fastapi", "flask", "django",
    "pydantic", "colorama", "cryptography", "beautifulsoup4", "bs4", "pyyaml", "scipy",
    "torch", "tensorflow", "openai", "anthropic", "httpx", "httpx2", "httpcore", "httpcore2",
    "uvicorn", "gunicorn", "setuptools", "wheel", "pip", "pillow", "pytest", "boto3",
    "botocore", "click", "jinja2", "sqlalchemy", "alembic", "celery", "redis", "paramiko",
    "scikit-learn", "matplotlib", "seaborn", "tqdm", "rich", "typer", "aiohttp", "anyio",
    "starlette", "certifi", "charset-normalizer", "idna", "six", "python-dateutil", "pytz",
    "markupsafe", "packaging", "attrs", "jsonschema", "lxml", "openpyxl", "psutil",
    "pyjwt", "passlib", "bcrypt", "python-dotenv", "python-multipart", "orjson",
    "tomlkit", "pymongo", "psycopg2", "asyncpg", "networkx", "sympy", "transformers",
    "huggingface-hub", "langchain", "tiktoken", "playwright", "selenium", "marshmallow",
    "pytest-asyncio", "pytest-cov", "pytest-mock", "black", "ruff", "mypy", "flake8",
    "isort", "coverage", "numba", "polars", "duckdb", "pyarrow", "dask", "ray", "vllm",
    "litellm", "ollama", "mcp", "fastmcp", "gradio", "streamlit", "loguru", "structlog",
    "tenacity", "cachetools", "filelock", "platformdirs", "keyring", "websockets",
    "aiofiles", "uvloop", "watchfiles", "pydantic-settings", "hypothesis", "faker",
    "responses", "respx", "cython", "cffi", "grpcio", "protobuf", "pypdf", "pypdf2", "pymupdf",
}

TOP_NPM_PACKAGES: set[str] = {
    "lodash", "axios", "express", "react", "react-dom", "next", "typescript",
    "chalk", "commander", "dotenv", "jsonwebtoken", "mongoose", "prisma", "zod",
    "vite", "webpack", "eslint", "prettier", "tailwindcss", "openai", "ws", "qs", "cors",
    "uuid", "moment", "dayjs", "date-fns", "rxjs", "jquery", "underscore", "async",
    "debug", "fs-extra", "glob", "minimist", "yargs", "inquirer", "ora", "cheerio",
    "puppeteer", "playwright", "cypress", "jest", "vitest", "mocha", "chai", "supertest",
    "nodemon", "ts-node", "tsx", "body-parser", "cookie-parser", "helmet", "morgan",
    "multer", "bcrypt", "bcryptjs", "passport", "sequelize", "typeorm", "knex",
    "pg", "mysql2", "redis", "ioredis", "socket.io", "graphql", "apollo-server",
    "trpc", "svelte", "vue", "nuxt", "astro", "esbuild", "rollup", "turbo",
    "fastify", "koa", "hono", "redux", "remix", "lucide-react", "recharts", "d3",
    "three", "electron", "sharp", "tsup", "nx", "lerna", "storybook", "husky",
    "lint-staged", "biome", "drizzle-orm", "superjson", "immer", "zustand", "jotai",
    "tanstack", "swr", "formik", "yup", "ajv", "joi", "winston", "pino", "got",
    "undici", "node-fetch", "form-data", "mime-types", "semver", "chokidar", "execa",
    "cross-env", "rimraf", "mkdirp", "tar", "archiver", "adm-zip", "jszip",
    "handlebars", "ejs", "pug", "marked", "markdown-it", "highlight.js", "prismjs",
    "mermaid", "xterm", "ink", "blessed", "boxen", "figlet", "gradient-string",
    "nanoid", "cuid", "ulid",
}

_SUSPICIOUS_URL_RE = re.compile(r"(git\+http://|http://|\.tar\.gz|\.whl|@https?://)", re.IGNORECASE)
_REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*(.*)$")


def _normalize_pkg(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def damerau_levenshtein(a: str, b: str) -> int:
    """Compute Damerau-Levenshtein edit distance (catches adjacent character swaps)."""
    la, lb = len(a), len(b)
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j

    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(
                d[i - 1][j] + 1,      # deletion
                d[i][j - 1] + 1,      # insertion
                d[i - 1][j - 1] + cost,  # substitution
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + cost)  # transposition
    return d[la][lb]


def _check_typosquat(name: str, ecosystem: Literal["pypi", "npm"]) -> tuple[Optional[str], Optional[int]]:
    norm = _normalize_pkg(name)
    # Strip npm scope if any, and skip short <=3-char names to avoid collisions (e.g. qs vs ws)
    if (ecosystem == "npm" and norm.startswith("@") and "/" in norm) or len(norm) <= 3:
        return None, None

    catalog = TOP_PYPI_PACKAGES if ecosystem == "pypi" else TOP_NPM_PACKAGES
    norm_catalog = {_normalize_pkg(p): p for p in catalog}
    if norm in norm_catalog:
        return None, None

    best_target: Optional[str] = None
    best_dist = 99
    max_allowed = 1

    for norm_ref, orig_ref in norm_catalog.items():
        if abs(len(norm) - len(norm_ref)) > max_allowed:
            continue
        dist = damerau_levenshtein(norm, norm_ref)
        if 1 <= dist <= max_allowed and dist < best_dist:
            best_dist = dist
            best_target = orig_ref

    if best_target is not None:
        return best_target, best_dist

    # Check common impersonation prefixes/suffixes (e.g. python-requests, py-colorama)
    for norm_ref, orig_ref in norm_catalog.items():
        if norm in {f"python-{norm_ref}", f"py-{norm_ref}", f"{norm_ref}-py", f"node-{norm_ref}"}:
            return orig_ref, 2

    return None, None


def _parse_requirements_txt(rf: RepoFile) -> list[DependencyItem]:
    items: list[DependencyItem] = []
    for idx, raw_line in enumerate(rf.content.splitlines(), start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "--")):
            continue

        if " @ " in line:
            pkg_part, url_part = line.split(" @ ", 1)
            pkg_name = pkg_part.strip().split("[", 1)[0]
            items.append(
                DependencyItem(
                    name=pkg_name,
                    version_spec=f"@ {url_part.strip()}",
                    ecosystem="pypi",
                    source_file=rf.path,
                    line=idx,
                )
            )
            continue

        if _SUSPICIOUS_URL_RE.search(line) and "==" not in line:
            items.append(
                DependencyItem(
                    name=line[:60],
                    version_spec=line,
                    ecosystem="pypi",
                    source_file=rf.path,
                    line=idx,
                )
            )
            continue

        m = _REQ_LINE_RE.match(line)
        if m:
            items.append(
                DependencyItem(
                    name=m.group(1),
                    version_spec=m.group(2).strip() or "*",
                    ecosystem="pypi",
                    source_file=rf.path,
                    line=idx,
                )
            )
    return items


def _parse_pyproject_toml(rf: RepoFile) -> list[DependencyItem]:
    items: list[DependencyItem] = []
    try:
        doc = tomlkit.parse(rf.content)
    except Exception:
        return items

    lines = rf.content.splitlines()
    raw_specs: list[str] = []

    project = doc.get("project")
    if isinstance(project, dict):
        deps = project.get("dependencies")
        if isinstance(deps, list):
            raw_specs.extend(str(d) for d in deps)
        opt_deps = project.get("optional-dependencies")
        if isinstance(opt_deps, dict):
            for group in opt_deps.values():
                if isinstance(group, list):
                    raw_specs.extend(str(d) for d in group)

    tool = doc.get("tool")
    if isinstance(tool, dict) and isinstance(tool.get("poetry"), dict):
        p_deps = tool["poetry"].get("dependencies")
        if isinstance(p_deps, dict):
            for pkg, ver in p_deps.items():
                if str(pkg).lower() == "python":
                    continue
                raw_specs.append(f"{pkg} {ver}")

    for spec in raw_specs:
        clean = spec.strip()
        if not clean:
            continue
        lineno = next((i for i, ln in enumerate(lines, start=1) if clean.split()[0].split("@")[0].strip() in ln), None)
        if " @ " in clean:
            name_part, url_part = clean.split(" @ ", 1)
            name = name_part.strip().split("[", 1)[0]
            version_spec = f"@ {url_part.strip()}"
        else:
            m = _REQ_LINE_RE.match(clean)
            if not m:
                continue
            name = m.group(1)
            version_spec = m.group(2).strip() or "*"

        items.append(
            DependencyItem(
                name=name,
                version_spec=version_spec,
                ecosystem="pypi",
                source_file=rf.path,
                line=lineno,
            )
        )
    return items


def _parse_package_json(rf: RepoFile) -> list[DependencyItem]:
    items: list[DependencyItem] = []
    try:
        data = json.loads(rf.content)
    except json.JSONDecodeError:
        return items

    lines = rf.content.splitlines()
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for pkg, ver in deps.items():
            lineno = next((i for i, ln in enumerate(lines, start=1) if f'"{pkg}"' in ln), None)
            items.append(
                DependencyItem(
                    name=str(pkg),
                    version_spec=str(ver),
                    ecosystem="npm",
                    source_file=rf.path,
                    line=lineno,
                )
            )
    return items


# Registry naming rules; anything else is never placed in a registry URL.
_PYPI_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,200}[A-Za-z0-9])?$")
_NPM_NAME_RE = re.compile(r"^(?:@[a-z0-9~-][a-z0-9._~-]*/)?[a-z0-9~-][a-z0-9._~-]{0,213}$")


async def _verify_registry(items: list[DependencyItem]) -> None:
    timeout = httpx.Timeout(3.0, connect=2.0)
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            async def _check_one(item: DependencyItem) -> None:
                if item.version_spec.startswith(("@", "http://", "https://", "git+")):
                    return
                name_re = _PYPI_NAME_RE if item.ecosystem == "pypi" else _NPM_NAME_RE
                if not name_re.match(item.name):
                    return
                url = (
                    f"https://pypi.org/pypi/{item.name}/json"
                    if item.ecosystem == "pypi"
                    else f"https://registry.npmjs.org/{item.name}"
                )
                try:
                    resp = await client.get(url)
                    if resp.status_code == 404:
                        item.registry_verified = False
                        item.risk = "malicious"
                        item.reasons.append(f"Package '{item.name}' does not exist on {item.ecosystem.upper()} registry (404)")
                    elif resp.status_code == 200:
                        item.registry_verified = True
                except httpx.HTTPError:
                    item.registry_verified = None

            await asyncio.gather(*[_check_one(it) for it in items[:25]])
    except Exception:
        return


async def audit_dependencies(
    files: list[RepoFile],
    enable_live_registry: bool = False,
) -> tuple[list[DependencyItem], list[Finding]]:
    """Parse manifests, detect typosquatting & untrusted URLs, and emit dependency findings."""
    deps: list[DependencyItem] = []
    for rf in files:
        base = rf.path.replace("\\", "/").lower().rsplit("/", 1)[-1]
        if base == "requirements.txt" or (base.startswith("requirements") and base.endswith(".txt")):
            deps.extend(_parse_requirements_txt(rf))
        elif base == "pyproject.toml":
            deps.extend(_parse_pyproject_toml(rf))
        elif base == "package.json":
            deps.extend(_parse_package_json(rf))

    for item in deps:
        if _SUSPICIOUS_URL_RE.search(item.version_spec) or _SUSPICIOUS_URL_RE.search(item.name):
            item.risk = "malicious"
            item.reasons.append(f"Direct unverified URL/VCS dependency source: {item.version_spec}")

        typo_target, dist = _check_typosquat(item.name, item.ecosystem)
        if typo_target:
            item.typosquat_of = typo_target
            item.edit_distance = dist
            item.risk = "malicious"
            item.reasons.append(
                f"Potential typosquatting of popular {item.ecosystem.upper()} package '{typo_target}' (edit distance={dist})"
            )

    if enable_live_registry and deps:
        await _verify_registry(deps)

    findings: list[Finding] = []
    for idx, item in enumerate(deps, start=1):
        if item.risk == "safe":
            continue
        severity = "critical" if item.typosquat_of or "does not exist" in " ".join(item.reasons) else "high"
        title = (
            f"Typosquatted {item.ecosystem.upper()} package: '{item.name}' -> '{item.typosquat_of}'"
            if item.typosquat_of
            else f"Suspicious dependency source: '{item.name}'"
        )
        findings.append(
            Finding(
                id=f"dep-{idx}-{item.name}",
                layer="dependency",
                severity=severity,
                title=title,
                description="; ".join(item.reasons),
                file_path=item.source_file,
                line=item.line,
                code_snippet=f"{item.name} {item.version_spec}".strip(),
                cwe="CWE-829",
                indicators=["typosquatting" if item.typosquat_of else "untrusted-dependency", item.ecosystem],
            )
        )

    return deps, findings
