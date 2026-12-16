"""Exact versions from lockfiles: what an install of the repository really pulls in.

Manifests mostly give ranges (`^1.2.0`, `>=2`), which say nothing about which version, and so
which known vulnerabilities, end up installed. Lockfiles pin every package, direct and
transitive. Each parser is tolerant: a malformed or unknown layout yields fewer entries, never
an exception, and the number of entries read per file is bounded.
"""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass
from typing import Literal

from backend.models import RepoFile

LOCKFILE_NAMES = frozenset({
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock",
    "poetry.lock", "uv.lock", "pdm.lock", "pipfile.lock",
})
MAX_ENTRIES = 5000  # per lockfile

_VERSION_RE = re.compile(r"^v?\d+(?:\.\d+)*(?:[-+.]?[0-9A-Za-z][0-9A-Za-z.+-]*)?$")


@dataclass(frozen=True)
class LockedPackage:
    name: str
    version: str
    ecosystem: Literal["pypi", "npm"]
    source_file: str


def is_lockfile(path: str) -> bool:
    return path.replace("\\", "/").lower().rsplit("/", 1)[-1] in LOCKFILE_NAMES


def _ok(name: object, version: object) -> bool:
    return (isinstance(name, str) and isinstance(version, str) and 0 < len(name) <= 214
            and bool(_VERSION_RE.match(version)))


def _npm_lock(rf: RepoFile) -> list[LockedPackage]:
    try:
        data = json.loads(rf.content)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    out: list[LockedPackage] = []
    packages = data.get("packages")
    if isinstance(packages, dict):  # lockfileVersion 2 and 3
        for key, meta in packages.items():
            if not key or not isinstance(meta, dict) or meta.get("link"):
                continue
            name = meta.get("name") or key.rsplit("node_modules/", 1)[-1]
            if _ok(name, meta.get("version")):
                out.append(LockedPackage(name, meta["version"], "npm", rf.path))
            if len(out) >= MAX_ENTRIES:
                break
        return out
    stack = [data.get("dependencies")]  # lockfileVersion 1: nested "dependencies"
    while stack and len(out) < MAX_ENTRIES:
        deps = stack.pop()
        if not isinstance(deps, dict):
            continue
        for name, meta in deps.items():
            if isinstance(meta, dict):
                if _ok(name, meta.get("version")):
                    out.append(LockedPackage(name, meta["version"], "npm", rf.path))
                stack.append(meta.get("dependencies"))
    return out[:MAX_ENTRIES]


_YARN_HEADER_RE = re.compile(r'^"?(@?[^@\s"]+)@')
_YARN_VERSION_RE = re.compile(r'^\s+version:?\s+"?([^"\s]+)"?\s*$')


def _yarn_lock(rf: RepoFile) -> list[LockedPackage]:
    out: list[LockedPackage] = []
    name = None
    for line in rf.content.splitlines():
        if line and not line[0].isspace() and line.rstrip().endswith(":") and not line.startswith("#"):
            m = _YARN_HEADER_RE.match(line)
            name = m.group(1) if m and not line.startswith("__metadata") else None
            continue
        m = _YARN_VERSION_RE.match(line)
        if m and name and _ok(name, m.group(1)):
            out.append(LockedPackage(name, m.group(1), "npm", rf.path))
            name = None
            if len(out) >= MAX_ENTRIES:
                break
    return out


# pnpm v5: "  /name/1.2.3:"; v6: "  /name@1.2.3:"; v9: "  name@1.2.3:" (scoped names keep their "@").
_PNPM_RE = re.compile(r"""^ {2}['"]?/?(@?[^@/\s'"]+(?:/[^@/\s'"]+)?)[@/](\d[^(:'"\s]*)""")


def _pnpm_lock(rf: RepoFile) -> list[LockedPackage]:
    out: list[LockedPackage] = []
    section = ""
    seen = set()
    for line in rf.content.splitlines():
        if line and not line[0].isspace():
            section = line.split(":", 1)[0].strip()
            continue
        if section not in ("packages", "snapshots"):
            continue
        m = _PNPM_RE.match(line)
        if m and (m.group(1), m.group(2)) not in seen and _ok(m.group(1), m.group(2)):
            seen.add((m.group(1), m.group(2)))
            out.append(LockedPackage(m.group(1), m.group(2), "npm", rf.path))
            if len(out) >= MAX_ENTRIES:
                break
    return out


def _strip_trailing_commas(text: str) -> str:
    """bun.lock is JSON with trailing commas: drop a comma that only precedes `}` or `]`."""
    out: list[str] = []
    in_string = escaped = False
    pending = None  # index in `out` of a comma that may be trailing
    for ch in text:
        if in_string:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch in "}]" and pending is not None:
            out[pending] = ""
        if not ch.isspace():
            pending = None
        if ch == '"':
            in_string = True
        elif ch == ",":
            pending = len(out)
        out.append(ch)
    return "".join(out)


def _bun_lock(rf: RepoFile) -> list[LockedPackage]:
    """bun.lock (text format): "packages": {"key": ["name@version", registry, {deps}, integrity]}."""
    try:
        data = json.loads(_strip_trailing_commas(rf.content))
    except ValueError:
        return []
    packages = data.get("packages") if isinstance(data, dict) else None
    out = []
    for entry in packages.values() if isinstance(packages, dict) else ():
        if not isinstance(entry, list) or not entry or not isinstance(entry[0], str):
            continue
        name, _, version = entry[0].rpartition("@")
        if _ok(name, version):  # workspace:, link: and git sources carry no plain version
            out.append(LockedPackage(name, version, "npm", rf.path))
            if len(out) >= MAX_ENTRIES:
                break
    return out


def _toml_lock(rf: RepoFile) -> list[LockedPackage]:
    """poetry.lock, uv.lock and pdm.lock all list `[[package]]` tables with name and version."""
    try:
        data = tomllib.loads(rf.content)
    except (tomllib.TOMLDecodeError, ValueError):
        return []
    out = []
    for pkg in data.get("package", []) if isinstance(data.get("package"), list) else []:
        if isinstance(pkg, dict) and _ok(pkg.get("name"), pkg.get("version")):
            source = pkg.get("source")
            if isinstance(source, dict) and ("editable" in source or "virtual" in source or "path" in source):
                continue  # the project itself or a local path, not something from PyPI
            out.append(LockedPackage(pkg["name"], pkg["version"], "pypi", rf.path))
            if len(out) >= MAX_ENTRIES:
                break
    return out


def _pipfile_lock(rf: RepoFile) -> list[LockedPackage]:
    try:
        data = json.loads(rf.content)
    except ValueError:
        return []
    out = []
    for section in ("default", "develop"):
        deps = data.get(section) if isinstance(data, dict) else None
        for name, meta in (deps.items() if isinstance(deps, dict) else ()):
            version = meta.get("version", "") if isinstance(meta, dict) else ""
            if isinstance(version, str) and version.startswith("==") and _ok(name, version[2:]):
                out.append(LockedPackage(name, version[2:], "pypi", rf.path))
    return out[:MAX_ENTRIES]


_PARSERS = {
    "package-lock.json": _npm_lock, "npm-shrinkwrap.json": _npm_lock, "yarn.lock": _yarn_lock,
    "pnpm-lock.yaml": _pnpm_lock, "bun.lock": _bun_lock, "poetry.lock": _toml_lock, "uv.lock": _toml_lock, "pdm.lock": _toml_lock,
    "pipfile.lock": _pipfile_lock,
}


def parse_lockfile(rf: RepoFile) -> list[LockedPackage]:
    parser = _PARSERS.get(rf.path.replace("\\", "/").lower().rsplit("/", 1)[-1])
    return parser(rf) if parser else []
