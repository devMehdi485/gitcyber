"""Known vulnerabilities and known malicious packages, from the OSV.dev database.

OSV aggregates the GitHub advisories, the PyPI advisory database and the OpenSSF
malicious-packages reports (`MAL-` identifiers). One batch request asks about every package
at once; details are then fetched for a bounded number of advisories.

* With an exact version (pinned, or read from a lockfile): every advisory affecting it.
* Without one (a range such as `^1.2.0`): only `MAL-` reports. A report that covers every
  version (a fake package) condemns the name; one listing a few versions (a hijacked release
  of a real package, as `react-hook-form` 7.73.0) cannot be checked without the version and is
  only noted.
"""

from __future__ import annotations

import asyncio
import math
from dataclasses import dataclass, field
from typing import Optional

import httpx

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{id}"
ECOSYSTEMS = {"pypi": "PyPI", "npm": "npm"}
BATCH_SIZE = 1000
MAX_QUERIES = 3000
MAX_DETAILS = 80

_LABELS = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}


@dataclass
class Advisory:
    id: str
    summary: str = ""
    aliases: list[str] = field(default_factory=list)
    severity: str = "medium"
    fixed: list[str] = field(default_factory=list)
    all_versions: bool = False  # affects every version of the package (no upper bound)
    versions: list[str] = field(default_factory=list)  # explicitly listed affected versions

    @property
    def malicious(self) -> bool:
        return self.id.startswith("MAL-")


# -- CVSS v3 base score (FIRST specification), for advisories without a severity label --------
_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_score(vector: str) -> Optional[float]:
    try:
        parts = dict(p.split(":", 1) for p in vector.split("/")[1:])
        changed = parts["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[parts["PR"]]
        iss = 1 - (1 - _W["C"][parts["C"]]) * (1 - _W["I"][parts["I"]]) * (1 - _W["A"][parts["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
        exploit = 8.22 * _W["AV"][parts["AV"]] * _W["AC"][parts["AC"]] * pr * _W["UI"][parts["UI"]]
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    return _roundup(min(1.08 * (impact + exploit), 10) if changed else min(impact + exploit, 10))


def _severity_of(vuln: dict) -> str:
    label = (vuln.get("database_specific") or {}).get("severity")
    if isinstance(label, str) and label.upper() in _LABELS:
        return _LABELS[label.upper()]
    for sev in vuln.get("severity") or []:
        if isinstance(sev, dict) and str(sev.get("type", "")).startswith("CVSS_V3"):
            score = cvss3_score(str(sev.get("score", "")))
            if score is not None:
                return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
    return "critical" if str(vuln.get("id", "")).startswith("MAL-") else "medium"


def _advisory(vuln: dict, name: str, ecosystem: str) -> Advisory:
    fixed: list[str] = []
    listed: list[str] = []
    all_versions = False
    for affected in vuln.get("affected") or []:
        pkg = affected.get("package") or {} if isinstance(affected, dict) else {}
        if str(pkg.get("name", "")).lower() != name.lower() or pkg.get("ecosystem") != ECOSYSTEMS[ecosystem]:
            continue
        listed.extend(v for v in affected.get("versions") or [] if isinstance(v, str))
        for rng in affected.get("ranges") or []:
            if not isinstance(rng, dict) or rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue  # GIT ranges give commit hashes, not versions to upgrade to
            events = [e for e in rng.get("events") or [] if isinstance(e, dict)]
            if any(e.get("introduced") == "0" for e in events) and not any(
                    k in e for e in events for k in ("fixed", "last_affected", "limit")):
                all_versions = True
            for event in events:
                if isinstance(event.get("fixed"), str) and event["fixed"] not in fixed:
                    fixed.append(event["fixed"])
    return Advisory(
        id=str(vuln.get("id", "")),
        summary=str(vuln.get("summary") or vuln.get("details") or "")[:300].strip(),
        aliases=[a for a in vuln.get("aliases") or [] if isinstance(a, str)][:6],
        severity=_severity_of(vuln),
        fixed=fixed[:5],
        all_versions=all_versions,
        versions=listed[:10],
    )


async def lookup(
    packages: list[tuple[str, str, Optional[str]]],
    client: httpx.AsyncClient,
) -> dict[tuple[str, str, Optional[str]], list[Advisory]]:
    """Advisories for each (ecosystem, name, exact version or None). Raises httpx.HTTPError
    when OSV cannot be reached at all; a partial failure only drops the affected details."""
    keys = list(dict.fromkeys(packages))[:MAX_QUERIES]
    found: dict[tuple[str, str, Optional[str]], list[str]] = {}
    for start in range(0, len(keys), BATCH_SIZE):
        chunk = keys[start:start + BATCH_SIZE]
        queries = []
        for eco, name, version in chunk:
            q: dict = {"package": {"name": name, "ecosystem": ECOSYSTEMS[eco]}}
            if version:
                q["version"] = version
            queries.append(q)
        resp = await client.post(OSV_BATCH, json={"queries": queries})
        resp.raise_for_status()
        results = resp.json().get("results") or []
        for key, result in zip(chunk, results):
            ids = [v.get("id") for v in (result or {}).get("vulns") or [] if isinstance(v, dict) and v.get("id")]
            if key[2] is None:
                ids = [i for i in ids if i.startswith("MAL-")]  # a range: only reports on the name itself
            if ids:
                found[key] = ids

    # Details: malicious-package reports first, then by how many packages share the advisory.
    wanted = sorted({i for ids in found.values() for i in ids}, key=lambda i: (not i.startswith("MAL-"), i))
    details: dict[str, dict] = {}
    semaphore = asyncio.Semaphore(8)

    async def fetch(vid: str) -> None:
        async with semaphore:
            try:
                r = await client.get(OSV_VULN.format(id=vid))
                if r.status_code == 200:
                    details[vid] = r.json()
            except (httpx.HTTPError, ValueError):
                pass

    await asyncio.gather(*(fetch(v) for v in wanted[:MAX_DETAILS]))
    out: dict[tuple[str, str, Optional[str]], list[Advisory]] = {}
    for (eco, name, version), ids in found.items():
        out[(eco, name, version)] = [
            _advisory(details[i], name, eco) if i in details else Advisory(i, severity="critical" if i.startswith("MAL-") else "medium")
            for i in ids
        ]
    return out
