"""Layer 1B: supply-chain audit of the dependencies a repository declares and locks.

Offline (always):
* manifests (requirements*.txt, pyproject.toml, package.json) and lockfiles (package-lock.json,
  yarn.lock, pnpm-lock.yaml, poetry.lock, uv.lock, pdm.lock, Pipfile.lock) are parsed; exact
  versions come from pins or lockfiles, transitive packages from lockfiles;
* typosquatting is checked against the ~20 000 most popular PyPI and ~23 000 npm packages
  (`typosquat.py`, graded by the kind of edit);
* direct URL and VCS sources are flagged.

Online (`enable_live_registry`):
* OSV.dev: known vulnerabilities of the exact versions installed, and known malicious packages
  (OpenSSF `MAL-` reports) whatever the version;
* the registry, for the packages outside the popular catalog: whether they exist (a missing name
  is open to dependency confusion), how old they are, install scripts, yanked or deprecated
  versions. An old, steadily released package that looks like a typo is downgraded; a brand new
  one is not.
"""

from __future__ import annotations

import asyncio
import json
import re
from datetime import datetime, timezone
from typing import Optional

import httpx
import tomlkit

from backend.analyzers import lockfiles, osv, typosquat
from backend.models import DependencyItem, Finding, RepoFile

# Names always treated as known (also covered by the bundled catalogs in backend/data).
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
_PYPI_PIN_RE = re.compile(r"^===?\s*([0-9][0-9A-Za-z.+!-]*)$")
_PYPI_BARE_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)*(?:(?:a|b|rc|\.post|\.dev)[0-9]+)*$")
_NPM_PIN_RE = re.compile(r"^=?v?([0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?)$")

LIVE_TIMEOUT_S = 25.0
MAX_REGISTRY_LOOKUPS = 30
MAX_REGISTRY_BYTES = 4_000_000
MAX_VULN_FINDINGS = 40
NEW_PACKAGE_DAYS = 30
ESTABLISHED_DAYS = 365
ESTABLISHED_RELEASES = 5
_SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_INSTALL_SCRIPTS = ("preinstall", "install", "postinstall")


def _catalog(ecosystem: str) -> typosquat.Catalog:
    extra = TOP_PYPI_PACKAGES if ecosystem == "pypi" else TOP_NPM_PACKAGES
    return typosquat.load_catalog(ecosystem, extra=tuple(sorted(extra)))


def _exact_version(item: DependencyItem) -> Optional[str]:
    spec = item.version_spec.strip()
    if item.ecosystem == "pypi":
        m = _PYPI_PIN_RE.match(spec)
        if m and "*" not in m.group(1):
            return m.group(1)
        return spec if _PYPI_BARE_RE.match(spec) else None  # Poetry: "1.2.3" means exactly 1.2.3
    m = _NPM_PIN_RE.match(spec)
    return m.group(1) if m else None


class _Signals:
    """What the audit learned about each dependency, beyond the fields of DependencyItem."""

    def __init__(self) -> None:
        self.severity: dict[int, str] = {}
        self.advisories: dict[int, list[osv.Advisory]] = {}
        self.notes: list[str] = []

    def raise_to(self, item: DependencyItem, severity: str, reason: str, risk: Optional[str] = None) -> None:
        if _SEVERITY_ORDER[severity] > _SEVERITY_ORDER[self.severity.get(id(item), "info")]:
            self.severity[id(item)] = severity
        item.reasons.append(reason)
        if risk == "malicious" or (risk == "warning" and item.risk == "safe"):
            item.risk = risk


def _offline_checks(items: list[DependencyItem], sig: _Signals) -> None:
    for item in items:
        if _SUSPICIOUS_URL_RE.search(item.version_spec) or _SUSPICIOUS_URL_RE.search(item.name):
            sig.raise_to(item, "high", f"Direct unverified URL/VCS dependency source: {item.version_spec}", "malicious")
            continue
        hit = typosquat.check(item.name, item.ecosystem, _catalog(item.ecosystem))
        if hit:
            item.typosquat_of = hit.target
            item.edit_distance = hit.distance
            sig.raise_to(item, hit.severity, f"Possible typosquatting: {hit.reason}",
                         "malicious" if hit.severity == "critical" else "warning")


def _parse_time(value: object) -> Optional[datetime]:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


async def _get_json(client: httpx.AsyncClient, url: str) -> tuple[int, Optional[dict]]:
    async with client.stream("GET", url) as resp:
        if resp.status_code != 200:
            return resp.status_code, None
        body = bytearray()
        async for chunk in resp.aiter_bytes():
            body.extend(chunk)
            if len(body) > MAX_REGISTRY_BYTES:
                return 413, None
    try:
        data = json.loads(body)
    except ValueError:
        return 502, None
    return 200, data if isinstance(data, dict) else None


def _metadata(item: DependencyItem, data: dict) -> tuple[Optional[datetime], int, list[str]]:
    """First publication, number of releases, and notes on the installed version."""
    notes: list[str] = []
    if item.ecosystem == "pypi":
        releases = data.get("releases") if isinstance(data.get("releases"), dict) else {}
        published = [r for r in releases.values() if isinstance(r, list) and r]
        times = [t for files in published for f in files if isinstance(f, dict)
                 for t in [_parse_time(f.get("upload_time_iso_8601"))] if t]
        files = releases.get(item.version) if item.version else None
        if isinstance(files, list) and files and all(isinstance(f, dict) and f.get("yanked") for f in files):
            notes.append(f"version {item.version} was yanked from PyPI")
        return (min(times) if times else None), len(published), notes
    versions = data.get("versions") if isinstance(data.get("versions"), dict) else {}
    created = _parse_time((data.get("time") or {}).get("created")) if isinstance(data.get("time"), dict) else None
    latest = (data.get("dist-tags") or {}).get("latest") if isinstance(data.get("dist-tags"), dict) else None
    manifest = versions.get(item.version or latest or "")
    if isinstance(manifest, dict):
        scripts = manifest.get("scripts") if isinstance(manifest.get("scripts"), dict) else {}
        hooks = [s for s in _INSTALL_SCRIPTS if s in scripts]
        if hooks:
            notes.append(f"runs an install script ({', '.join(hooks)}: {str(scripts[hooks[0]])[:120]})")
        if manifest.get("deprecated"):
            notes.append(f"version {manifest.get('version')} is deprecated: {str(manifest['deprecated'])[:160]}")
    return created, len(versions), notes


async def _registry_checks(items: list[DependencyItem], client: httpx.AsyncClient, sig: _Signals) -> None:
    """Existence, age and install-time behaviour of the packages the catalog knows nothing about."""
    picked: dict[tuple[str, str], list[DependencyItem]] = {}
    ordered = sorted(items, key=lambda d: (not d.typosquat_of, not d.direct))
    for item in ordered:
        if item.version_spec.startswith(("@", "http://", "https://", "git+")):
            continue
        key = (item.ecosystem, typosquat.normalize(item.name, item.ecosystem))
        if key[1] in _catalog(item.ecosystem).rank and not item.typosquat_of:
            continue
        if key in picked:
            picked[key].append(item)
        elif len(picked) < MAX_REGISTRY_LOOKUPS:
            picked[key] = [item]

    semaphore = asyncio.Semaphore(8)
    now = datetime.now(timezone.utc)

    async def check(group: list[DependencyItem]) -> None:
        first = group[0]
        name_re = _PYPI_NAME_RE if first.ecosystem == "pypi" else _NPM_NAME_RE
        if not name_re.match(first.name):
            return
        url = (f"https://pypi.org/pypi/{first.name}/json" if first.ecosystem == "pypi"
               else f"https://registry.npmjs.org/{first.name.replace('/', '%2F')}")
        async with semaphore:
            try:
                status, data = await _get_json(client, url)
            except httpx.HTTPError:
                return
        for item in group:
            if status == 404:
                item.registry_verified = False
                sig.raise_to(item, "critical", f"Package '{item.name}' does not exist on the {item.ecosystem.upper()} "
                             "registry (404): anyone can register the name (dependency confusion)", "malicious")
                continue
            if status != 200 or data is None:
                continue
            item.registry_verified = True
            created, releases, notes = _metadata(item, data)
            age = (now - created).days if created else None
            new = age is not None and age < NEW_PACKAGE_DAYS
            established = age is not None and age >= ESTABLISHED_DAYS and releases >= ESTABLISHED_RELEASES
            if item.typosquat_of and established:
                # Malicious look-alikes are removed within days; years of releases mean a real project.
                sig.severity[id(item)] = "low"
                item.risk = "safe"
                item.reasons.append(f"but published since {created:%Y-%m} with {releases} releases: an established "
                                    "project, not a fresh look-alike")
            elif item.typosquat_of and new:
                sig.raise_to(item, "critical", f"first published {age} day(s) ago, with {releases} release(s)", "malicious")
            elif new:
                sig.raise_to(item, "medium", f"Package first published {age} day(s) ago ({releases} release(s)): "
                             "too recent to have a track record", "warning")
            for note in notes:
                hostile = note.startswith("runs an install script") and (new or item.typosquat_of)
                sig.raise_to(item, "high" if hostile else "low", f"Registry: {note}", "warning" if hostile else None)

    await asyncio.gather(*(check(g) for g in picked.values()))


async def _vulnerability_checks(items: list[DependencyItem], client: httpx.AsyncClient, sig: _Signals) -> None:
    queries = [(d.ecosystem, d.name, d.version) for d in items
               if not d.version_spec.startswith(("@", "http://", "https://", "git+"))]
    try:
        found = await osv.lookup(queries, client)
    except (httpx.HTTPError, ValueError) as exc:
        sig.notes.append(f"OSV.dev could not be reached ({exc.__class__.__name__}): known vulnerabilities "
                         "and known malicious packages were not checked.")
        return
    for item in items:
        advisories = found.get((item.ecosystem, item.name, item.version))
        if not advisories:
            continue
        if item.version is None:
            # Only MAL- reports come back for a range. One covering every version is a fake
            # package; one listing a few is a hijacked release of a real package, which the
            # range may or may not reach: noted, not condemned.
            hijacked = [a for a in advisories if not a.all_versions]
            advisories = [a for a in advisories if a.all_versions]
            for a in hijacked[:2]:
                shown = ", ".join(a.versions[:5]) or "some versions"
                sig.raise_to(item, "low", f"Versions {shown} of {item.name} were reported malicious ({a.id}); "
                             f"the range {item.version_spec} could not be checked without a lockfile")
            if not advisories:
                continue
        sig.advisories[id(item)] = advisories
        item.vulnerabilities = [a.id for a in advisories]
        malicious = [a for a in advisories if a.malicious]
        if malicious:
            sig.raise_to(item, "critical", f"Reported as a malicious package ({malicious[0].id}"
                         + (f": {malicious[0].summary}" if malicious[0].summary else "") + ")", "malicious")


async def _live_checks(items: list[DependencyItem], sig: _Signals, transport) -> None:
    timeout = httpx.Timeout(10.0, connect=4.0)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, transport=transport,
                                 headers={"User-Agent": "GitCyber-dependency-audit"}) as client:
        await asyncio.gather(_vulnerability_checks(items, client, sig), _registry_checks(items, client, sig))


def _vulnerability_finding(idx: int, item: DependencyItem, advisories: list[osv.Advisory]) -> Finding:
    worst = max(advisories, key=lambda a: _SEVERITY_ORDER.get(a.severity, 2))
    lines = []
    for a in sorted(advisories, key=lambda a: -_SEVERITY_ORDER.get(a.severity, 2))[:8]:
        cve = next((x for x in a.aliases if x.startswith("CVE-")), "")
        fix = f", fixed in {', '.join(a.fixed)}" if a.fixed else ""
        lines.append(f"{a.id}{' / ' + cve if cve else ''} ({a.severity}{fix})" + (f": {a.summary}" if a.summary else ""))
    more = f" (+{len(advisories) - 8} more)" if len(advisories) > 8 else ""
    where = "" if item.direct else f" (transitive, locked in {item.source_file})"
    return Finding(
        id=f"dep-vuln-{idx}-{item.name}",
        layer="dependency",
        severity=worst.severity if worst.severity in _SEVERITY_ORDER else "medium",
        title=f"Vulnerable dependency: {item.name} {item.version} ({len(advisories)} known "
              f"advisor{'y' if len(advisories) == 1 else 'ies'})",
        description=f"{item.ecosystem.upper()} package {item.name} {item.version}{where} is affected by: "
                    + "; ".join(lines) + more,
        file_path=item.source_file,
        line=item.line,
        code_snippet=f"{item.name} {item.version_spec}".strip(),
        cwe="CWE-1395",
        indicators=["known-vulnerability", item.ecosystem, *[a.id for a in advisories[:5]]],
    )


async def audit_dependencies(
    files: list[RepoFile],
    enable_live_registry: bool = False,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> tuple[list[DependencyItem], list[Finding]]:
    """Parse manifests and lockfiles, check typosquatting, sources, and (online) advisories and
    registry metadata. Returns the direct dependencies plus any risky transitive ones."""
    direct: list[DependencyItem] = []
    locked: list[lockfiles.LockedPackage] = []
    for rf in files:
        base = rf.path.replace("\\", "/").lower().rsplit("/", 1)[-1]
        if base == "requirements.txt" or (base.startswith("requirements") and base.endswith(".txt")):
            direct.extend(_parse_requirements_txt(rf))
        elif base == "pyproject.toml":
            direct.extend(_parse_pyproject_toml(rf))
        elif base == "package.json":
            direct.extend(_parse_package_json(rf))
        elif lockfiles.is_lockfile(rf.path):
            locked.extend(lockfiles.parse_lockfile(rf))

    lock_versions: dict[tuple[str, str], str] = {}
    for pkg in locked:
        lock_versions.setdefault((pkg.ecosystem, typosquat.normalize(pkg.name, pkg.ecosystem)), pkg.version)
    for item in direct:
        item.version = _exact_version(item) or lock_versions.get(
            (item.ecosystem, typosquat.normalize(item.name, item.ecosystem)))

    declared = {(d.ecosystem, typosquat.normalize(d.name, d.ecosystem)) for d in direct}
    transitive: list[DependencyItem] = []
    seen: set[tuple[str, str, str]] = set()
    for pkg in locked:
        key = (pkg.ecosystem, typosquat.normalize(pkg.name, pkg.ecosystem))
        if key in declared or key + (pkg.version,) in seen:
            continue
        seen.add(key + (pkg.version,))
        transitive.append(DependencyItem(name=pkg.name, version_spec=pkg.version, ecosystem=pkg.ecosystem,
                                         source_file=pkg.source_file, version=pkg.version, direct=False))

    everything = direct + transitive
    sig = _Signals()
    await asyncio.to_thread(_offline_checks, everything, sig)
    if enable_live_registry and everything:
        try:
            await asyncio.wait_for(_live_checks(everything, sig, transport), LIVE_TIMEOUT_S)
        except asyncio.TimeoutError:
            sig.notes.append(f"Online dependency checks stopped after {LIVE_TIMEOUT_S:.0f}s: results are partial.")

    reported = direct + [t for t in transitive if t.risk != "safe" or t.vulnerabilities]
    findings: list[Finding] = []
    for idx, item in enumerate(reported, start=1):
        severity = sig.severity.get(id(item))
        if severity and item.reasons:
            if item.typosquat_of and severity != "low":
                title = f"Typosquatted {item.ecosystem.upper()} package: '{item.name}' -> '{item.typosquat_of}'"
            elif item.typosquat_of:
                title = f"Look-alike of '{item.typosquat_of}', established project: '{item.name}'"
            elif any(v.startswith("MAL-") for v in item.vulnerabilities):
                title = f"Known malicious {item.ecosystem.upper()} package: '{item.name}'"
            elif severity == "low" and "reported malicious" in " ".join(item.reasons):
                title = f"Some releases of '{item.name}' were compromised: pin and lock the version"
            else:
                title = f"Suspicious dependency: '{item.name}'"
            indicators = ["typosquatting" if item.typosquat_of else "untrusted-dependency", item.ecosystem]
            if any(v.startswith("MAL-") for v in item.vulnerabilities):
                indicators.append("known-malicious-package")
            findings.append(Finding(
                id=f"dep-{idx}-{item.name}",
                layer="dependency",
                severity=severity,
                title=title,
                description="; ".join(item.reasons),
                file_path=item.source_file,
                line=item.line,
                code_snippet=f"{item.name} {item.version_spec}".strip(),
                cwe="CWE-506" if "known-malicious-package" in indicators else "CWE-829",
                indicators=indicators,
            ))
    vulnerable = [(i, d) for i, d in enumerate(reported, start=1)
                  if any(not a.malicious for a in sig.advisories.get(id(d), []))]
    vulnerable.sort(key=lambda p: -max(_SEVERITY_ORDER.get(a.severity, 2) for a in sig.advisories[id(p[1])]))
    for idx, item in vulnerable[:MAX_VULN_FINDINGS]:
        findings.append(_vulnerability_finding(idx, item, [a for a in sig.advisories[id(item)] if not a.malicious]))
    if len(vulnerable) > MAX_VULN_FINDINGS:
        sig.notes.append(f"{len(vulnerable) - MAX_VULN_FINDINGS} more vulnerable dependencies are listed in the "
                         "dependency table only.")
    anchor = next((d.source_file for d in reported), "")
    for n, note in enumerate(sig.notes, start=1):
        findings.append(Finding(id=f"dep-note-{n}", layer="dependency", severity="info", file_path=anchor,
                                title="Dependency audit incomplete" if "not" in note or "partial" in note
                                else "Dependency audit note",
                                description=note, indicators=["dependency-audit-coverage"]))
    return reported, findings
