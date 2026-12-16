"""Supply chain: typosquatting against the popular catalogs, lockfiles, OSV and registry checks
(simulated with httpx.MockTransport, nothing leaves the machine)."""

import asyncio
import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from backend.analyzers import typosquat
from backend.analyzers.dependency_audit import audit_dependencies
from backend.analyzers.lockfiles import parse_lockfile
from backend.models import DependencyItem, Finding, RepoFile
from backend.scoring import compute_score


def _rf(path, content):
    return RepoFile(path=path, content=content, size=len(content), language="text", category="dependency")


# -- typosquatting -----------------------------------------------------------------------------

@pytest.mark.parametrize("name, eco, target, severity", [
    ("reqeusts", "pypi", "requests", "critical"),        # swapped letters
    ("aiohhttp", "pypi", "aiohttp", "critical"),         # doubled letter
    ("urlib3", "pypi", "urllib3", "critical"),           # double letter made single (2019 attack)
    ("colourama", "pypi", "colorama", "critical"),       # letter added (2018 attack)
    ("jeIlyfish", "pypi", "jellyfish", "critical"),      # capital I for l (2019 attack)
    ("c0lorama", "pypi", "colorama", "critical"),        # zero for o
    ("rnatplotlib", "pypi", "matplotlib", "critical"),   # rn for m
    ("python-dateutils", "pypi", "python-dateutil", "medium"),  # letter added at the end: as common in real names
    ("axois", "npm", "axios", "critical"),
    ("mongose", "npm", "mongoose", "critical"),          # 2017 campaign
    ("babel-laoder", "npm", "babel-loader", "critical"),
    ("crossenv", "npm", "cross-env", "medium"),          # separator dropped: real attack, but common legitimately
    ("python-requests", "pypi", "requests", "medium"),   # impersonation prefix
    ("express-js", "npm", "express", "medium"),
])
def test_typosquats_are_graded_by_kind_of_edit(name, eco, target, severity):
    hit = typosquat.check(name, eco)
    assert hit is not None and (hit.target, hit.severity) == (target, severity), hit


@pytest.mark.parametrize("name, eco", [
    ("requests", "pypi"), ("Django", "pypi"), ("python_dateutil", "pypi"), ("express", "npm"),
    ("@types/node", "npm"), ("left-pad", "npm"),
    ("@types/chalk", "npm"),        # same npm scope: only DefinitelyTyped publishes there
    ("pyasn", "pypi"),              # a trailing digit dropped: never seen in malicious names
    ("deep-merge", "npm"),          # a separator added: idem
    ("qs", "npm"), ("six", "pypi"), # too short to judge
    ("my-internal-tool", "pypi"),
])
def test_popular_or_unrelated_names_are_not_typosquats(name, eco):
    assert typosquat.check(name, eco) is None


def test_catalogs_are_bundled_and_fast():
    for eco, minimum in (("pypi", 15000), ("npm", 20000)):
        assert len(typosquat.load_catalog(eco).rank) >= minimum
    import time
    start = time.perf_counter()
    for i in range(300):
        typosquat.check(f"some-unknown-package-{i}", "npm")
    assert time.perf_counter() - start < 3.0


# -- lockfiles ---------------------------------------------------------------------------------

def test_lockfiles_give_exact_versions():
    npm_v3 = json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "app"}, "node_modules/lodash": {"version": "4.17.15"},
        "node_modules/@babel/core": {"version": "7.20.0"},
        "node_modules/a/node_modules/lodash": {"version": "3.10.1"},
        "node_modules/local": {"link": True}}})
    npm_v1 = json.dumps({"lockfileVersion": 1, "dependencies": {
        "minimist": {"version": "0.0.8", "dependencies": {"ms": {"version": "2.0.0"}}}}})
    yarn_v1 = ('# yarn lockfile v1\n\n"@babel/core@^7.0.0", "@babel/core@^7.1.0":\n  version "7.2.0"\n'
               '  resolved "https://x"\n\nlodash@^4.17.0:\n  version "4.17.20"\n')
    yarn_berry = '__metadata:\n  version: 6\n\n"lodash@npm:^4.17.0":\n  version: 4.17.21\n  resolution: "x"\n'
    pnpm_v6 = "lockfileVersion: '6.0'\n\npackages:\n\n  /lodash@4.17.21:\n    resolution: {}\n  /@types/node@20.1.0:\n    dev: true\n"
    pnpm_v9 = "lockfileVersion: '9.0'\n\npackages:\n\n  lodash@4.17.19:\n    resolution: {}\n\nsnapshots:\n\n  lodash@4.17.19: {}\n"
    poetry = '[[package]]\nname = "requests"\nversion = "2.19.0"\n\n[[package]]\nname = "app"\nversion = "0.1.0"\nsource = { editable = "." }\n'
    pipfile = json.dumps({"default": {"django": {"version": "==3.2.0"}}, "develop": {"pytest": {"version": "==7.0.0"}}})

    def got(path, content):
        return sorted((p.name, p.version, p.ecosystem) for p in parse_lockfile(_rf(path, content)))

    assert got("package-lock.json", npm_v3) == [("@babel/core", "7.20.0", "npm"), ("lodash", "3.10.1", "npm"),
                                                ("lodash", "4.17.15", "npm")]
    assert got("npm-shrinkwrap.json", npm_v1) == [("minimist", "0.0.8", "npm"), ("ms", "2.0.0", "npm")]
    assert got("yarn.lock", yarn_v1) == [("@babel/core", "7.2.0", "npm"), ("lodash", "4.17.20", "npm")]
    assert got("web/yarn.lock", yarn_berry) == [("lodash", "4.17.21", "npm")]
    assert got("pnpm-lock.yaml", pnpm_v6) == [("@types/node", "20.1.0", "npm"), ("lodash", "4.17.21", "npm")]
    assert got("pnpm-lock.yaml", pnpm_v9) == [("lodash", "4.17.19", "npm")]
    assert got("poetry.lock", poetry) == [("requests", "2.19.0", "pypi")]  # not the project itself
    assert got("uv.lock", poetry) == [("requests", "2.19.0", "pypi")]
    assert got("Pipfile.lock", pipfile) == [("django", "3.2.0", "pypi"), ("pytest", "7.0.0", "pypi")]
    bun = ('{\n  "lockfileVersion": 1,\n  "packages": {\n    "lodash": ["lodash@4.17.21", "", {}, "sha512-x,]"],\n'
           '    "@babel/core": ["@babel/core@7.26.0", "", { "dependencies": { "a": "^1", }, }, "sha"],\n'
           '    "app": ["app@workspace:packages/app"],\n  },\n}\n')
    assert got("bun.lock", bun) == [("@babel/core", "7.26.0", "npm"), ("lodash", "4.17.21", "npm")]
    for broken in ("{", "[[package", "not: [yaml", "\x00\x01"):
        for name in ("package-lock.json", "poetry.lock", "pnpm-lock.yaml", "yarn.lock", "Pipfile.lock", "bun.lock"):
            assert parse_lockfile(_rf(name, broken)) == []


def test_offline_audit_resolves_versions_and_reports_risky_transitive_packages():
    files = [
        _rf("package.json", '{"dependencies":{"lodash":"^4.17.0","express":"4.18.2"}}'),
        _rf("package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {
            "node_modules/lodash": {"version": "4.17.15"}, "node_modules/express": {"version": "4.18.2"},
            "node_modules/debug": {"version": "2.6.9"}, "node_modules/axois": {"version": "1.0.0"}}})),
    ]
    deps, findings = asyncio.run(audit_dependencies(files))
    by = {d.name: d for d in deps}
    assert by["lodash"].version == "4.17.15" and by["express"].version == "4.18.2"
    assert "debug" not in by  # a clean transitive package stays out of the report
    assert by["axois"].direct is False and by["axois"].risk == "malicious" and by["axois"].typosquat_of == "axios"
    assert [f.title for f in findings] == ["Typosquatted NPM package: 'axois' -> 'axios'"]


# -- online checks (simulated OSV and registries) ------------------------------------------------

NOW = datetime.now(timezone.utc)


def _iso(days_ago):
    return (NOW - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _pypi_doc(days_ago, releases):
    return {"info": {}, "releases": {f"0.{i}": [{"upload_time_iso_8601": _iso(days_ago - i)}] for i in range(releases)}}


def _online(handler_overrides=None, osv_down=False, calls=None):
    vulns = {
        "GHSA-lodash": {"id": "GHSA-lodash", "summary": "Prototype pollution", "aliases": ["CVE-2020-8203"],
                        "database_specific": {"severity": "HIGH"},
                        "affected": [{"package": {"name": "lodash", "ecosystem": "npm"},
                                      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.19"}]}]}]},
        "PYSEC-req": {"id": "PYSEC-req", "details": "Credentials leak on redirect",
                      "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
                      "affected": [{"package": {"name": "requests", "ecosystem": "PyPI"},
                                    "ranges": [{"type": "GIT", "events": [{"fixed": "c45d7c49"}]},
                                               {"type": "ECOSYSTEM", "events": [{"fixed": "2.20.0"}]}]}]},
        "MAL-2024-1": {"id": "MAL-2024-1", "summary": "Malicious code in evil-helper (npm)",
                       "affected": [{"package": {"name": "evil-helper", "ecosystem": "npm"},
                                     "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]},
        "MAL-2026-2853": {"id": "MAL-2026-2853", "summary": "Malicious code in react-hook-form (npm)",
                          "affected": [{"package": {"name": "react-hook-form", "ecosystem": "npm"},
                                        "versions": ["7.73.0"]}]},
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append(str(request.url))
        host, path = request.url.host, request.url.path
        if host == "api.osv.dev":
            if osv_down:
                return httpx.Response(503)
            if path == "/v1/querybatch":
                results = []
                for q in json.loads(request.content)["queries"]:
                    key = (q["package"]["name"], q.get("version"))
                    ids = {("lodash", "4.17.15"): ["GHSA-lodash"], ("requests", "2.19.0"): ["PYSEC-req"],
                           ("evil-helper", None): ["MAL-2024-1"], ("express", None): ["GHSA-old-express"],
                           ("react-hook-form", None): ["MAL-2026-2853"]}.get(key, [])
                    results.append({"vulns": [{"id": i} for i in ids]} if ids else {})
                return httpx.Response(200, json={"results": results})
            vid = path.rsplit("/", 1)[-1]
            return httpx.Response(200, json=vulns[vid]) if vid in vulns else httpx.Response(404)
        overrides = handler_overrides or {}
        if (host, path) in overrides:
            code, body = overrides[(host, path)]
            return httpx.Response(code, json=body)
        return httpx.Response(404)

    return httpx.MockTransport(handler)


def test_osv_reports_vulnerable_versions_and_malicious_names():
    files = [
        _rf("requirements.txt", "requests==2.19.0\nflask>=2.0\n"),
        _rf("package.json", '{"dependencies":{"lodash":"^4.17.0","evil-helper":"^1.0.0","express":"^4.0.0",'
                            '"react-hook-form":"^7.0.0"}}'),
        _rf("package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {"node_modules/lodash": {"version": "4.17.15"}}})),
    ]
    overrides = {("registry.npmjs.org", "/evil-helper"): (200, {"versions": {"1.0.0": {}}, "time": {"created": _iso(400)}})}
    deps, findings = asyncio.run(audit_dependencies(files, enable_live_registry=True,
                                                    transport=_online(overrides)))
    by = {d.name: d for d in deps}
    assert by["lodash"].vulnerabilities == ["GHSA-lodash"] and by["requests"].vulnerabilities == ["PYSEC-req"]
    # A version range only takes reports against the name itself, never a version advisory.
    assert by["express"].vulnerabilities == [] and by["flask"].vulnerabilities == []
    assert by["evil-helper"].risk == "malicious"
    # A real package with one hijacked release: a range cannot be checked, so it is noted, not condemned.
    assert by["react-hook-form"].risk == "safe" and by["react-hook-form"].vulnerabilities == []
    hijack = [f for f in findings if "react-hook-form" in f.title]
    assert [f.severity for f in hijack] == ["low"] and "7.73.0" in hijack[0].description

    vuln = {f.title: f for f in findings if "known-vulnerability" in f.indicators}
    lodash = vuln["Vulnerable dependency: lodash 4.17.15 (1 known advisory)"]
    assert lodash.severity == "high" and "CVE-2020-8203" in lodash.description and "fixed in 4.17.19" in lodash.description
    req = vuln["Vulnerable dependency: requests 2.19.0 (1 known advisory)"]
    assert req.severity == "critical" and "fixed in 2.20.0" in req.description and "c45d7c49" not in req.description
    mal = [f for f in findings if "known-malicious-package" in f.indicators]
    assert len(mal) == 1 and mal[0].severity == "critical" and "MAL-2024-1" in mal[0].description


def test_registry_age_confirms_or_clears_a_typosquat():
    files = [_rf("requirements.txt", "reqeusts==1.0\ncolourama\nbrand-new-thing\nghost-internal-pkg\n"),
             _rf("package.json", '{"dependencies":{"fresh-addon":"1.0.0"}}')]
    overrides = {
        ("pypi.org", "/pypi/reqeusts/json"): (200, _pypi_doc(3, 1)),           # 3 days old: confirmed
        ("pypi.org", "/pypi/colourama/json"): (200, _pypi_doc(2000, 12)),      # years of releases: cleared
        ("pypi.org", "/pypi/brand-new-thing/json"): (200, _pypi_doc(5, 2)),
        ("registry.npmjs.org", "/fresh-addon"): (200, {
            "time": {"created": _iso(10)}, "dist-tags": {"latest": "1.0.0"},
            "versions": {"1.0.0": {"version": "1.0.0", "scripts": {"postinstall": "node collect.js"}}}}),
    }
    deps, findings = asyncio.run(audit_dependencies(files, enable_live_registry=True, transport=_online(overrides)))
    by = {d.name: d for d in deps}
    sev = {f.code_snippet.split()[0]: f.severity for f in findings if f.code_snippet}
    assert by["reqeusts"].risk == "malicious" and sev["reqeusts"] == "critical"
    assert "first published 3 day(s) ago" in " ".join(by["reqeusts"].reasons)
    assert by["colourama"].risk == "safe" and sev["colourama"] == "low"
    assert by["brand-new-thing"].risk == "warning" and sev["brand-new-thing"] == "medium"
    assert by["ghost-internal-pkg"].registry_verified is False and sev["ghost-internal-pkg"] == "critical"
    assert by["fresh-addon"].risk == "warning" and sev["fresh-addon"] == "high"
    assert "postinstall: node collect.js" in " ".join(by["fresh-addon"].reasons)


def test_popular_packages_cost_no_registry_request_and_osv_outage_is_reported():
    calls = []
    files = [_rf("requirements.txt", "requests==2.31.0\nnumpy\n")]
    deps, findings = asyncio.run(audit_dependencies(files, enable_live_registry=True,
                                                    transport=_online(osv_down=True, calls=calls)))
    assert not any("pypi.org" in c for c in calls)
    assert all(d.risk == "safe" for d in deps)
    assert [(f.severity, f.title) for f in findings] == [("info", "Dependency audit incomplete")]
    assert "OSV.dev could not be reached" in findings[0].description


def test_hostile_registry_answers_do_not_break_the_audit():
    files = [_rf("requirements.txt", "weird-one\n"), _rf("package.json", '{"dependencies":{"weird-two":"1.0.0"}}')]
    overrides = {("pypi.org", "/pypi/weird-one/json"): (200, ["not", "an", "object"]),
                 ("registry.npmjs.org", "/weird-two"): (200, {"time": "never", "versions": [1, 2], "dist-tags": None})}
    deps, _ = asyncio.run(audit_dependencies(files, enable_live_registry=True, transport=_online(overrides)))
    assert {d.name for d in deps} == {"weird-one", "weird-two"}


def test_vulnerabilities_lower_the_score_a_little_and_only_so_much():
    vuln = [Finding(id=f"v{i}", layer="dependency", severity="critical", title="t", description="d",
                    file_path="package-lock.json", indicators=["known-vulnerability"]) for i in range(20)]
    dep = [DependencyItem(name="x", version_spec="1", ecosystem="npm", source_file="p")]
    assert compute_score(vuln, dep, []).overall == 90
