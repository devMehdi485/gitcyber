"""Regenerate backend/data/{pypi,npm}_top.txt.gz, the popular-package catalogs used by the
typosquatting check.

* PyPI: the most downloaded projects of the last complete month, queried from the public
  PyPI downloads dataset that ClickHouse serves (`pypi.pypi_downloads_per_month`, read-only
  `demo` account). One line per project: `name<TAB>downloads`, most downloaded first.
* npm: the `npm-high-impact` package (MIT, Titus Wormer): packages with 1M+ weekly downloads
  or among the most depended upon. One name per line, most downloaded first.

Run: python scripts/build_package_catalog.py [--pypi-limit 20000]
"""

from __future__ import annotations

import argparse
import gzip
import io
import json
import re
import tarfile
import urllib.request
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "backend" / "data"
CLICKHOUSE = "https://sql-clickhouse.clickhouse.com/?user=demo&default_format=JSONCompact"
NPM_PACKAGE = "https://registry.npmjs.org/npm-high-impact/latest"
PAGE = 10000  # the demo account returns at most 10 000 rows per query
_QUOTED = re.compile(r"^\s*'((?:[^'\\]|\\.)+)',?\s*$")


def _get(url: str, data: bytes | None = None) -> bytes:
    req = urllib.request.Request(url, data=data, headers={"User-Agent": "gitcyber-catalog-builder"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        return resp.read()


def fetch_pypi(limit: int) -> list[tuple[str, int]]:
    rows: list[tuple[str, int]] = []
    for offset in range(0, limit, PAGE):
        query = (
            "SELECT project, SUM(count) AS c FROM pypi.pypi_downloads_per_month "
            "WHERE month = toStartOfMonth(today() - INTERVAL 1 MONTH) "
            f"GROUP BY project ORDER BY c DESC, project LIMIT {min(PAGE, limit - offset)} OFFSET {offset}"
        )
        page = json.loads(_get(CLICKHOUSE, query.encode()))["data"]
        rows.extend((str(name), int(count)) for name, count in page)
        if len(page) < PAGE:
            break
    return rows


def fetch_npm() -> tuple[list[str], str, str]:
    meta = json.loads(_get(NPM_PACKAGE))
    if meta.get("license") != "MIT":
        raise SystemExit(f"npm-high-impact is no longer MIT ({meta.get('license')}): not importing it")
    archive = tarfile.open(fileobj=io.BytesIO(_get(meta["dist"]["tarball"])), mode="r:gz")

    def read(member: str) -> str:
        fh = archive.extractfile(member)
        if fh is None:
            raise SystemExit(f"{member} missing from npm-high-impact {meta['version']}")
        return fh.read().decode("utf-8")

    names: list[str] = []
    for member in ("package/lib/top-download.js", "package/lib/top-dependent.js"):
        for line in read(member).splitlines():
            m = _QUOTED.match(line)
            if m and m.group(1) not in names:
                names.append(m.group(1))
    return names, meta["version"], read("package/license")


def _write_gz(path: Path, lines: list[str]) -> None:
    raw = ("\n".join(lines) + "\n").encode("utf-8")
    with open(path, "wb") as fh, gzip.GzipFile(fileobj=fh, mode="wb", mtime=0, filename="") as gz:
        gz.write(raw)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--pypi-limit", type=int, default=20000)
    args = parser.parse_args()
    DATA.mkdir(parents=True, exist_ok=True)

    pypi = fetch_pypi(args.pypi_limit)
    _write_gz(DATA / "pypi_top.txt.gz", [f"{name}\t{count}" for name, count in pypi])
    npm, version, license_text = fetch_npm()
    _write_gz(DATA / "npm_top.txt.gz", npm)
    (DATA / "LICENSE-npm-high-impact").write_text(license_text, encoding="utf-8", newline="\n")
    print(f"PyPI: {len(pypi)} projects (last: {pypi[-1][0]}, {pypi[-1][1]} downloads/month)")
    print(f"npm: {len(npm)} packages from npm-high-impact {version}")


if __name__ == "__main__":
    main()
