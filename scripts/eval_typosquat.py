"""Measure the typosquatting check on real package names.

Corpora (nothing here is bundled with GitCyber):

* legit long tail: catalog names ranked 10 000-20 000 (PyPI) or 15 000+ (npm), checked against a
  catalog cut at that rank, i.e. real established packages the check does not know about;
* legit local: dependency names declared by the Python distributions and npm packages installed
  on this machine, minus those in the catalog;
* malicious: package names from the OpenSSF malicious-packages repository (GitHub API listing),
  most of which are spam or dependency confusion rather than typosquats.

Run: python scripts/eval_typosquat.py [--node-modules DIR ...] [--examples 15]
"""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import os
import re
import sys
import time
import urllib.request
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.analyzers import typosquat  # noqa: E402

MALICIOUS = "https://api.github.com/repos/ossf/malicious-packages/git/trees/main:osv/malicious/{eco}"
CUT = {"pypi": 10000, "npm": 15000}


def malicious_names(eco: str) -> list[str]:
    req = urllib.request.Request(MALICIOUS.format(eco=eco), headers={"User-Agent": "gitcyber-eval"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        tree = json.load(resp).get("tree", [])
    return [t["path"] for t in tree if t.get("type") == "tree" and not t["path"].startswith("@")]


def local_pypi_names() -> set[str]:
    names = set()
    for dist in importlib.metadata.distributions():
        for req in dist.requires or []:
            names.add(re.split(r"[\s;<>=!~\[(]", req.strip(), maxsplit=1)[0])
    return {n for n in names if n}


def local_npm_names(roots: list[Path]) -> set[str]:
    names: set[str] = set()
    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root):
            if "package.json" not in filenames:
                continue
            try:
                data = json.loads(Path(dirpath, "package.json").read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(data, dict):
                continue
            for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                if isinstance(data.get(section), dict):
                    names.update(k for k in data[section] if isinstance(k, str))
    return names


def evaluate(label: str, names, eco: str, catalog, examples: int) -> None:
    names = sorted({n for n in names if typosquat.normalize(n, eco) not in catalog.rank})
    by_severity: Counter = Counter()
    flagged = []
    start = time.perf_counter()
    for name in names:
        hit = typosquat.check(name, eco, catalog)
        if hit:
            by_severity[hit.severity] += 1
            flagged.append((name, hit))
    per_name_us = 1e6 * (time.perf_counter() - start) / max(1, len(names))
    pct = {sev: f"{by_severity[sev]} ({100.0 * by_severity[sev] / max(1, len(names)):.2f} %)"
           for sev in ("critical", "high", "medium")}
    print(f"{label:<28} {len(names):>6} noms | critical {pct['critical']:<14} high {pct['high']:<14} "
          f"medium {pct['medium']:<14} | {per_name_us:.0f} µs/nom")
    order = {"critical": 0, "high": 1, "medium": 2}
    for name, hit in sorted(flagged, key=lambda f: order[f[1].severity])[:examples]:
        print(f"      {name!r:<32} -> {hit.target!r} ({hit.kind}, {hit.severity})")


def main() -> None:
    parser = argparse.ArgumentParser()
    default_npm = [Path(os.environ.get("APPDATA", ""), "npm", "node_modules")]
    parser.add_argument("--node-modules", nargs="*", type=Path, default=default_npm)
    parser.add_argument("--examples", type=int, default=15)
    args = parser.parse_args()

    for eco in ("pypi", "npm"):
        full = typosquat.load_catalog(eco)
        cut = typosquat.load_catalog(eco, size=CUT[eco])
        all_names = typosquat._read_names(eco)
        print(f"\n== {eco}: catalogue {len(full.rank)} noms, cibles {typosquat.TARGETS[eco]} ==")
        evaluate(f"légitimes, rang {CUT[eco]}+", all_names[CUT[eco]:], eco, cut, args.examples)
        local = local_pypi_names() if eco == "pypi" else local_npm_names(args.node_modules)
        evaluate("légitimes, installés ici", local, eco, full, args.examples)
        evaluate("malveillants (OpenSSF)", malicious_names(eco), eco, full, args.examples)


if __name__ == "__main__":
    main()
