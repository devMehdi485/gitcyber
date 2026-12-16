"""Typosquatting check against the most popular PyPI and npm packages.

A dependency is suspicious when it is *not* itself popular and its name imitates one that is.
How suspicious depends on the kind of edit, measured on real names (scripts/eval_typosquat.py:
legitimate long-tail packages versus the OpenSSF malicious-packages list):

* critical: look-alike characters (`c0lorama`, `jeIlyfish`, `rnatplotlib`), a swapped or doubled
  letter (`reqeusts`, `aiohhttp`), a letter dropped or added inside a long name (`urlib3`);
* high: a substituted letter in a long name, a separator added or dropped (`crossenv`), a letter
  dropped or added inside a short name, two edits from a long and very popular name;
* medium: what legitimate packages do about as often as attackers: a substituted letter in a
  short name (`bunch`/`munch`), a letter or digit added at either end (`fdir2`, `aiostreams`),
  a digit changed, an impersonation prefix or suffix (`python-requests`, `lodash-js`).

"Popular" comes from the bundled catalogs (backend/data, see scripts/build_package_catalog.py):
the 20 000 most downloaded PyPI projects of a month and the ~23 000 npm packages with 1M+
weekly downloads or the most dependents. Any name in them is a real, established package and
never flagged; only the most popular ones are treated as targets worth imitating.

Candidates are found with a deletion index (every string reachable by deleting up to two
characters), so a lookup costs a few hundred dictionary probes instead of a comparison with
every popular name.
"""

from __future__ import annotations

import gzip
import re
from dataclasses import dataclass
from functools import lru_cache
from itertools import combinations
from pathlib import Path
from typing import Literal, Optional

Ecosystem = Literal["pypi", "npm"]

DATA_DIR = Path(__file__).resolve().parent.parent / "data"

# Targets: only names popular enough to be worth imitating. Measured on the long tail of real
# packages and on the OpenSSF malicious-packages names (scripts/eval_typosquat.py).
TARGETS = {"pypi": 5000, "npm": 5000}
MIN_LEN = 4             # shorter names collide by chance (qs/ws, six/sip)
MIN_LEN_ONE_EDIT = 5    # one edit on a 4-letter name is a different word more often than a typo
MIN_LEN_TWO_EDITS = 10  # two edits only count on long names...
TOP_TWO_EDITS = 1000    # ...among the most popular ones
_PREFIXES = ("python-", "python3-", "py-", "py3-", "node-", "js-")
_SUFFIXES = ("-python", "-py", "-py3", "-js", ".js", "-node", "-npm", "-lib", "-sdk", "-dev", "2", "3")

# Look-alike folding: digits and letters that read alike, and letter pairs that render as one.
_FOLD_PAIRS = (("rn", "m"), ("vv", "w"))
_FOLD_CHARS = str.maketrans({"0": "o", "1": "l", "i": "l", "5": "s"})
_SEPARATORS = re.compile(r"[-_.]+")
_SEPARATOR_CHARS = "-_."
LONG = 7  # from this length on, a one-letter change is rarely a different legitimate word


def normalize(name: str, ecosystem: Ecosystem) -> str:
    """Registry identity of a name: PEP 503 for PyPI (case, `-_.` runs), lowercase for npm."""
    name = name.strip().lower()
    return _SEPARATORS.sub("-", name) if ecosystem == "pypi" else name


def skeleton(name: str) -> str:
    """What a name looks like at a glance: look-alike characters folded (separators are kept:
    `babel-generator` and `babel__generator` are different, legitimate packages)."""
    s = name.lower().translate(_FOLD_CHARS)
    for pair, single in _FOLD_PAIRS:
        s = s.replace(pair, single)
    return s


def damerau_levenshtein(a: str, b: str) -> int:
    """Optimal string alignment distance (insert, delete, substitute, swap adjacent)."""
    la, lb = len(a), len(b)
    prev2: list[int] = []
    prev = list(range(lb + 1))
    for i in range(1, la + 1):
        cur = [i] + [0] * lb
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[lb]


def _deletes(word: str, depth: int) -> set[str]:
    out = {word}
    for k in range(1, min(depth, len(word)) + 1):
        for idx in combinations(range(len(word)), k):
            out.add("".join(c for i, c in enumerate(word) if i not in idx))
    return out


@dataclass(frozen=True)
class Catalog:
    ecosystem: Ecosystem
    rank: dict[str, int]                 # normalized name -> popularity rank (0 = most popular)
    display: dict[str, str]              # normalized name -> name as published
    index: dict[str, tuple[str, ...]]    # deletion variant -> target names
    skeletons: dict[str, str]            # skeleton -> most popular target with it


def _read_names(ecosystem: Ecosystem) -> list[str]:
    path = DATA_DIR / f"{ecosystem}_top.txt.gz"
    try:
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            return [line.strip().split("\t", 1)[0] for line in fh if line.strip()]
    except OSError:
        return []


@lru_cache(maxsize=8)
def load_catalog(ecosystem: Ecosystem, targets: Optional[int] = None, size: Optional[int] = None,
                 extra: tuple[str, ...] = ()) -> Catalog:
    """The popular names of an ecosystem (the first `size` of them, for evaluation), `extra` added."""
    names = _read_names(ecosystem)[:size] + list(extra)
    rank: dict[str, int] = {}
    display: dict[str, str] = {}
    for i, name in enumerate(names):
        key = normalize(name, ecosystem)
        if key not in rank:
            rank[key] = i
            display[key] = name
    limit = TARGETS[ecosystem] if targets is None else targets
    index: dict[str, list[str]] = {}
    skeletons: dict[str, str] = {}
    for key, r in rank.items():
        if r >= limit or len(key) < MIN_LEN:
            continue
        depth = 2 if r < TOP_TWO_EDITS and len(key) >= MIN_LEN_TWO_EDITS else 1
        for variant in _deletes(key, depth):
            index.setdefault(variant, []).append(key)
        skeletons.setdefault(skeleton(key), key)
    return Catalog(ecosystem, rank, display, {k: tuple(v) for k, v in index.items()}, skeletons)


@dataclass(frozen=True)
class Typosquat:
    target: str          # the popular package imitated, as published
    kind: str            # what was changed, e.g. "swapped letters", "look-alike characters"
    distance: int        # edit distance to the target (0 for a pure look-alike)
    severity: str        # "critical" | "high" | "medium"

    @property
    def reason(self) -> str:
        return f"imitates the popular package '{self.target}' ({self.kind}, edit distance {self.distance})"


def _one_edit(cand: str, target: str) -> Optional[tuple[str, str]]:
    """Name and severity of the single edit turning `target` into `cand`, or None for the edits
    that real packages make and attackers do not (no malicious example in the measurement)."""
    long_name = len(target) >= LONG
    if len(cand) == len(target):
        diff = [i for i in range(len(cand)) if cand[i] != target[i]]
        if len(diff) == 2:
            return "swapped letters", "critical"
        a, b = cand[diff[0]], target[diff[0]]
        if a.isdigit() or b.isdigit():
            return "digit changed", "medium"
        if a in _SEPARATOR_CHARS or b in _SEPARATOR_CHARS:
            return "separator changed", "high"
        return ("letter substituted", "high") if long_name else ("letter substituted (short name)", "medium")
    longer, shorter = (cand, target) if len(cand) > len(target) else (target, cand)
    i = next((k for k in range(len(shorter)) if longer[k] != shorter[k]), len(shorter))
    c = longer[i]
    verb = "added" if longer is cand else "dropped"
    if c.isdigit():
        if verb == "dropped":
            return None  # pyasn/pyasn1, jinja-cli/jinja2-cli
        return ("digit added", "high") if 0 < i < len(shorter) else ("digit added at an end", "medium")
    if c in _SEPARATOR_CHARS:
        # deep-merge/deepmerge, orderedset/ordered-set: names spelled both ways are common.
        return None if verb == "added" else ("separator dropped", "medium")
    if (i > 0 and longer[i - 1] == c) or (i + 1 < len(longer) and longer[i + 1] == c):
        return ("doubled letter" if verb == "added" else "double letter made single"), "critical"
    if i == 0 or i == len(shorter):
        return f"letter {verb} at an end", "medium"
    if long_name:
        return f"letter {verb}", "critical"
    return ("letter dropped (short name)", "high") if verb == "dropped" else ("letter added (short name)", "medium")


def _same_scope(a: str, b: str) -> bool:
    """npm: only a scope's owner publishes in it, so `@types/chalk` cannot squat `@types/chai`."""
    return a.startswith("@") and "/" in a and a.split("/", 1)[0] == b.split("/", 1)[0]


def check(name: str, ecosystem: Ecosystem, catalog: Optional[Catalog] = None) -> Optional[Typosquat]:
    """Return how `name` imitates a popular package, or None if it does not (or is popular)."""
    cat = catalog or load_catalog(ecosystem)
    key = normalize(name, ecosystem)
    if not key or key in cat.rank or len(key) < MIN_LEN:
        return None

    # Look-alike characters: `jeIlyfish` lowercases to `jeilyfish`, which folds to `jellyfish`.
    target = cat.skeletons.get(skeleton(key))
    if target is not None and target != key and not _same_scope(key, target):
        return Typosquat(cat.display[target], "look-alike characters", damerau_levenshtein(key, target), "critical")

    best: Optional[tuple[int, int, str]] = None
    for variant in _deletes(key, 2 if len(key) >= MIN_LEN_TWO_EDITS - 1 else 1):
        for target in cat.index.get(variant, ()):
            if abs(len(target) - len(key)) > 2 or _same_scope(key, target):
                continue
            dist = damerau_levenshtein(key, target)
            allowed = 1 if len(target) < MIN_LEN_TWO_EDITS or cat.rank[target] >= TOP_TWO_EDITS else 2
            if dist == 1 and len(key) < MIN_LEN_ONE_EDIT:
                continue
            if 1 <= dist <= allowed and (best is None or (dist, cat.rank[target]) < best[:2]):
                best = (dist, cat.rank[target], target)
    if best is not None:
        dist, _, target = best
        edit = _one_edit(key, target) if dist == 1 else ("two edits", "high")
        if edit is not None:
            return Typosquat(cat.display[target], edit[0], dist, edit[1])

    for prefix in _PREFIXES:
        base = key[len(prefix):]
        if key.startswith(prefix) and len(base) >= MIN_LEN and cat.rank.get(base, 1 << 30) < TARGETS[ecosystem]:
            return Typosquat(cat.display[base], f"prefix '{prefix}' added", len(prefix), "medium")
    for suffix in _SUFFIXES:
        base = key[: -len(suffix)]
        if key.endswith(suffix) and len(base) >= MIN_LEN and cat.rank.get(base, 1 << 30) < TARGETS[ecosystem]:
            return Typosquat(cat.display[base], f"suffix '{suffix}' added", len(suffix), "medium")
    return None
