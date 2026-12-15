"""Layer 1, Python: syntax tree with value folding.

The analyzer resolves what a call really targets and what a string really says, as the JS/TS analyzer does:

* call targets: import aliases (`import os.path`, `from os import system as s`), assignments (`f = eval`),
  `getattr(x, name)`, `__import__(name)`, `importlib.import_module(name)`, `sys.modules[name]`, `vars(x)[name]`,
  `x.__dict__[name]`, `globals()[name]`, `__builtins__` and `builtins`;
* strings and bytes: concatenation, f-strings, `.format()`, `%`, slices and `[::-1]`, `join`, `map(chr, …)`,
  comprehensions (XOR and shift decoders), `chr`, `bytes`, `bytearray`, `str` methods, `os.path.join`,
  `expanduser`, `pathlib.Path` and `/`, Base64/32/85, hex, ROT13, zlib, gzip, bz2 and lzma.

It reports, besides the dangerous calls of the rule table:

* a call or import whose target name is computed (`getattr(os, "sys" + "tem")`, `__import__("o" + "s")`);
* the code a decoder produces, analysed in turn, and the string handed to `exec`/`eval`/`compile`;
* a credential file read through a computed path (`Path.home() / ".ssh" / "id_rsa"`);
* secret environment variables collected, the whole environment serialised, or either sent over the network;
* the `().__class__.__base__.__subclasses__()` sandbox-escape gadget.

A call is matched by its resolved name only: `model.eval()` or `cursor.exec()` are not `eval`/`exec`. Names follow
Python's scopes (a function or class body keeps its names to itself; `del` and `except … as x` unbind), and a binding
that may not happen (in a branch, a loop or a `try`) never hides what the name meant before it. Every step is bounded
(depth, work per statement and per file, time, string and list sizes, decompressed size), the tree is walked without
recursion, and what cannot be resolved is left to the sandbox and the AI review.
"""

from __future__ import annotations

import ast
import base64
import binascii
import builtins
import bz2
import codecs
import lzma
import posixpath
import re
import string
import time
import zlib
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from backend.models import Finding, RepoFile, Severity

MAX_DEPTH = 60  # nested expressions folded
MAX_STEPS = 200_000  # folding work for one statement
MAX_TOTAL_STEPS = 1_500_000  # folding work for a file, decoded layers included
MAX_FILE_SECONDS = 3.0  # wall-clock folding time for a file
MAX_STRING = 500_000  # characters or bytes in one folded value
MAX_ITEMS = 200_000  # elements in one folded list
MAX_INT_BITS = 4_096
MAX_LAYERS = 8  # decoded code analysed inside decoded code (work is capped by the budget)
MAX_WALK = 4_000  # nodes inspected when looking inside one expression

_SENSITIVE_FILE_PATTERNS = [
    ".ssh/id_rsa",
    ".ssh/id_ed25519",
    "id_rsa",
    "id_ed25519",
    ".aws/credentials",
    ".kube/config",
    "/etc/passwd",
    "/etc/shadow",
]

# (default severity in application code, cwe, description, category)
# category: "always_critical" | "subprocess" | "network" | "dynamic_import" | "destructive"
DANGEROUS_CALL_RULES: dict[str, tuple[Severity, str, str, str]] = {
    "eval": ("critical", "CWE-95", "Dynamic code evaluation via eval()", "always_critical"),
    "exec": ("critical", "CWE-95", "Dynamic code execution via exec()", "always_critical"),
    "os.system": ("critical", "CWE-78", "OS command execution via os.system()", "always_critical"),
    "os.popen": ("critical", "CWE-78", "OS command pipe via os.popen()", "always_critical"),
    "pty.spawn": ("critical", "CWE-78", "Interactive shell spawn via pty.spawn()", "always_critical"),
    "marshal.loads": ("critical", "CWE-502", "Unsafe bytecode deserialization via marshal.loads()", "always_critical"),
    "subprocess.Popen": ("low", "CWE-78", "Subprocess execution via subprocess.Popen()", "subprocess"),
    "subprocess.run": ("low", "CWE-78", "Subprocess execution via subprocess.run()", "subprocess"),
    "subprocess.call": ("low", "CWE-78", "Subprocess execution via subprocess.call()", "subprocess"),
    "subprocess.check_output": ("low", "CWE-78", "Subprocess execution via subprocess.check_output()", "subprocess"),
    "subprocess.check_call": ("low", "CWE-78", "Subprocess execution via subprocess.check_call()", "subprocess"),
    "subprocess.getoutput": ("low", "CWE-78", "Shell command via subprocess.getoutput()", "subprocess"),
    "subprocess.getstatusoutput": ("low", "CWE-78", "Shell command via subprocess.getstatusoutput()", "subprocess"),
    "ctypes.CDLL": ("medium", "CWE-114", "Native library load via ctypes.CDLL()", "dynamic_import"),
    "socket.socket": ("low", "CWE-200", "Raw network socket creation via socket.socket()", "network"),
    "socket.create_connection": ("low", "CWE-200", "Outbound TCP connection via socket.create_connection()", "network"),
    "urllib.request.urlopen": ("low", "CWE-200", "Outbound HTTP request via urllib.request.urlopen()", "network"),
    "http.client.HTTPConnection": ("low", "CWE-200", "Outbound HTTP connection via http.client", "network"),
    "http.client.HTTPSConnection": ("low", "CWE-200", "Outbound HTTPS connection via http.client", "network"),
    "smtplib.SMTP": ("low", "CWE-200", "Outbound mail connection via smtplib.SMTP()", "network"),
    "ftplib.FTP": ("low", "CWE-200", "Outbound FTP connection via ftplib.FTP()", "network"),
    "requests.post": ("info", "CWE-200", "Outbound HTTP POST via requests.post()", "network"),
    "requests.put": ("info", "CWE-200", "Outbound HTTP PUT via requests.put()", "network"),
    "requests.get": ("info", "CWE-200", "Outbound HTTP GET via requests.get()", "network"),
    "requests.request": ("info", "CWE-200", "Outbound HTTP request via requests.request()", "network"),
    "httpx.post": ("info", "CWE-200", "Outbound HTTP POST via httpx.post()", "network"),
    "httpx.get": ("info", "CWE-200", "Outbound HTTP GET via httpx.get()", "network"),
    "__import__": ("medium", "CWE-94", "Dynamic module import via __import__()", "dynamic_import"),
    "importlib.import_module": ("info", "CWE-94", "Dynamic module import via importlib.import_module()", "dynamic_import"),
    "pickle.loads": ("medium", "CWE-502", "Object deserialization via pickle.loads()", "dynamic_import"),
    "shutil.rmtree": ("info", "CWE-459", "Recursive directory deletion via shutil.rmtree()", "destructive"),
    "os.remove": ("info", "CWE-459", "File deletion via os.remove()", "destructive"),
    "webbrowser.open": ("low", "CWE-94", "External browser launch via webbrowser.open()", "network"),
}
for _name in ("execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe",
              "spawnl", "spawnle", "spawnlp", "spawnv", "spawnve", "spawnvp", "posix_spawn", "posix_spawnp"):
    DANGEROUS_CALL_RULES[f"os.{_name}"] = ("low", "CWE-78", f"Process execution via os.{_name}()", "subprocess")

_DECODED_SUSPICIOUS_MARKERS = (
    ".env", "id_rsa", "socket", "subprocess", "os.system", "urlopen", "http://", "https://", "eval(", "exec(",
    "curl ", "wget ", "os.environ", "/bin/sh", "bash",
)

# Where a call name is spelled differently but means the same function.
_CANONICAL_PREFIXES = (
    ("builtins.", ""), ("__builtin__.", ""), ("__builtins__.", ""), ("posixpath.", "os.path."),
    ("ntpath.", "os.path."), ("posix.", "os."), ("nt.", "os."), ("importlib.__import__", "__import__"),
)
_CODE_SINKS = {"exec", "eval", "compile"}
_FILE_OPENERS = {"open", "io.open", "codecs.open", "os.open", "pathlib.Path", "pathlib.PosixPath",
                 "pathlib.WindowsPath", "shutil.copy", "shutil.copy2", "shutil.copyfile"}
_PATH_READERS = {"read_text", "read_bytes", "open"}
# Reached through a computed name, these deserve a report even when the call itself is harmless.
_SENSITIVE_ROOTS = {"os", "subprocess", "socket", "ctypes", "urllib", "http", "requests", "httpx", "pty", "shutil",
                    "pickle", "marshal", "importlib", "sys", "builtins"}
_SENSITIVE_BUILTINS = {"exec", "eval", "compile", "open", "__import__", "getattr"}
_SERIALIZERS = {"json.dumps", "json.dump", "repr", "str", "pickle.dumps", "marshal.dumps", "base64.b64encode",
                "base64.urlsafe_b64encode", "yaml.dump", "yaml.safe_dump", "zlib.compress"}
_NETWORK_SINKS = {name for name, rule in DANGEROUS_CALL_RULES.items() if rule[3] == "network"} | {
    "urllib.request.Request", "requests.patch", "requests.Session", "httpx.put", "httpx.request", "httpx.Client",
    "httpx.AsyncClient", "aiohttp.ClientSession",
}
_SECRET_NAME_RE = re.compile(r"KEY|TOKEN|SECRET|PASSW|CRED|AWS|API", re.IGNORECASE)
_ENV_WHOLE_METHODS = {"copy", "items", "keys", "values"}
_BUILTIN_NAMES = frozenset(dir(builtins))
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_PERCENT_RE = re.compile(r"%(?:\(([A-Za-z_][A-Za-z0-9_]*)\))?([sdirc%])")

_DECODER_LABELS = {
    "base64.b64decode": "Base64", "base64.standard_b64decode": "Base64", "base64.urlsafe_b64decode": "Base64",
    "base64.decodebytes": "Base64", "base64.decodestring": "Base64", "binascii.a2b_base64": "Base64",
    "base64.b32decode": "Base32", "base64.b16decode": "Hex", "base64.b85decode": "Base85",
    "base64.a85decode": "Base85", "bytes.fromhex": "Hex", "bytearray.fromhex": "Hex", "binascii.unhexlify": "Hex",
    "binascii.a2b_hex": "Hex", "zlib.decompress": "zlib", "gzip.decompress": "gzip", "bz2.decompress": "bz2",
    "lzma.decompress": "lzma",
}
_CODEC_LABELS = {"rot13": "ROT13", "rot_13": "ROT13", "hex": "Hex", "hex_codec": "Hex", "base64": "Base64",
                 "base64_codec": "Base64", "zlib": "zlib", "zlib_codec": "zlib", "bz2": "bz2", "bz2_codec": "bz2"}
_TEXT_CODECS = {"utf-8", "utf8", "utf_8", "ascii", "latin-1", "latin1", "iso-8859-1"}


# --------------------------------------------------------------------------------------------------------------------
# Helpers shared with the other layer-1 scanners


def _is_exact_dotenv_path(text: str) -> bool:
    norm = text.strip().replace("\\", "/").lower()
    return norm == ".env" or norm.endswith("/.env")


def _matches_sensitive_file(text: str) -> Optional[str]:
    norm = text.strip().replace("\\", "/").lower()
    for pat in _SENSITIVE_FILE_PATTERNS:
        if norm == pat or norm.endswith("/" + pat) or norm.endswith("~/" + pat):
            return pat
    return None


def _snippet(lines: list[str], lineno: Optional[int]) -> Optional[str]:
    if not lineno or lineno < 1 or lineno > len(lines):
        return None
    return lines[lineno - 1].strip()[:220]


def _is_printable_text(raw_bytes: bytes) -> Optional[str]:
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text or len(text) > 100_000:
        return None
    printable_ratio = sum(1 for c in text if c.isprintable() or c in "\r\n\t") / len(text)
    if printable_ratio < 0.88:
        return None
    return text


_B64_RE = re.compile(r"^[A-Za-z0-9+/]{24,}={0,2}$")


def try_decode_base64(value: str) -> Optional[str]:
    cleaned = re.sub(r"\s+", "", value)
    if len(cleaned) < 16 or not _B64_RE.match(cleaned):
        return None
    try:
        raw = base64.b64decode(cleaned, validate=True)
    except Exception:
        return None
    return _is_printable_text(raw)


def has_suspicious_decoded_content(decoded: str) -> bool:
    lower = decoded.lower()
    if any(m in lower for m in _DECODED_SUSPICIOUS_MARKERS):
        return True
    try:
        ast.parse(decoded)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    return any(kw in lower for kw in ("import ", "def ", "open(", "connect(", "system("))


def build_python_module_map(files: list[RepoFile]) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for rf in files:
        if not rf.path.endswith((".py", ".pyw")):
            continue
        norm = rf.path.replace("\\", "/")
        if norm.endswith("/__init__.py"):
            mod = norm[:-12].replace("/", ".")
            if mod:
                mapping[mod] = norm
        elif norm == "__init__.py":
            continue
        else:
            mod = norm.rsplit(".", 1)[0].replace("/", ".")
            mapping[mod] = norm
    return mapping


def elevate_combined_threats(findings: list[Finding], has_sensitive_or_obfuscated: bool) -> None:
    """Elevate network/subprocess calls to high if the same file reads credentials or decodes obfuscation."""
    if not has_sensitive_or_obfuscated:
        return
    for f in findings:
        if any(tag in f.indicators for tag in ("ctx:network", "ctx:subprocess")) and f.severity in {"info", "low"}:
            f.severity = "high"


# --------------------------------------------------------------------------------------------------------------------
# Folded values


class _Unknown:
    __slots__ = ()

    def __repr__(self) -> str:
        return "UNKNOWN"


UNKNOWN: Any = _Unknown()


@dataclass(frozen=True)
class Ref:
    """A module, function or attribute known by its dotted name."""

    name: str
    hidden: bool = False  # reached through a name computed at run time


@dataclass(frozen=True)
class _Namespace:
    """`vars(x)`, `x.__dict__`, `globals()`: indexing it reaches an attribute by name."""

    of: Optional[Ref]


@dataclass
class _Method:
    obj: Any
    name: str


@dataclass(frozen=True)
class _Lambda:
    node: ast.Lambda


@dataclass(frozen=True)
class _Cycle:
    items: tuple


class _PathStr(str):
    """A pathlib.Path, kept as its POSIX text."""


def _canonical(name: str) -> str:
    for prefix, repl in _CANONICAL_PREFIXES:
        if name.startswith(prefix) and name != prefix.rstrip("."):
            return repl + name[len(prefix):]
    return name


def _risky(value: Any) -> bool:
    """A reference to something the rules watch: a dangerous call, or a module whose calls are."""
    if not isinstance(value, Ref):
        return False
    name = _canonical(value.name)
    return name in DANGEROUS_CALL_RULES or name in _SENSITIVE_BUILTINS or name.split(".")[0] in _SENSITIVE_ROOTS


def _computed(node: ast.AST) -> bool:
    return not isinstance(node, ast.Constant)


def _size_ok(value: Any) -> bool:
    if isinstance(value, (str, bytes, bytearray)):
        return len(value) <= MAX_STRING
    if isinstance(value, list):
        return len(value) <= MAX_ITEMS
    if isinstance(value, int) and not isinstance(value, bool):
        return value.bit_length() <= MAX_INT_BITS
    return True


def _as_text(value: Any) -> Any:
    if isinstance(value, _PathStr):
        return str(value)
    if isinstance(value, str):
        return value
    if isinstance(value, bool) or value is None:
        return str(value)
    if isinstance(value, (int, float)):
        return str(value)
    return UNKNOWN


def _joined(parts: list[Any], empty: Any = "") -> Any:
    """Concatenate str or bytes parts, refusing mixed types and oversized results before building them."""
    if not parts:
        return empty
    kind = bytes if isinstance(parts[0], (bytes, bytearray)) else str
    total = 0
    for p in parts:
        if kind is bytes and not isinstance(p, (bytes, bytearray)):
            return UNKNOWN
        if kind is str and not isinstance(p, str):
            return UNKNOWN
        total += len(p)
        if total > MAX_STRING:
            return UNKNOWN
    return b"".join(bytes(p) for p in parts) if kind is bytes else "".join(str(p) for p in parts)


def _bounded(decompressor: Any, data: bytes) -> bytes:
    out = decompressor.decompress(data, MAX_STRING + 1)
    if len(out) > MAX_STRING:
        raise ValueError("decompressed payload too large")
    return out


def _inflate(data: bytes, wbits: int = 15) -> bytes:
    d = zlib.decompressobj(wbits)
    out = d.decompress(data, MAX_STRING + 1)
    if len(out) > MAX_STRING or d.unconsumed_tail:
        raise ValueError("decompressed payload too large")
    return out


def _as_bytes(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        try:
            return value.encode("ascii")
        except UnicodeEncodeError:
            return UNKNOWN
    return UNKNOWN


def _percent_format(fmt: str, args: Any) -> Any:
    items = list(args) if isinstance(args, list) else [args]
    out: list[str] = []
    pos = 0
    index = 0
    total = 0
    for m in _PERCENT_RE.finditer(fmt):
        out.append(fmt[pos:m.start()])
        pos = m.end()
        key, conv = m.group(1), m.group(2)
        if conv == "%":
            out.append("%")
            continue
        if key is not None:
            if not isinstance(args, dict) or key not in args:
                return UNKNOWN
            value = args[key]
        else:
            if index >= len(items):
                return UNKNOWN
            value = items[index]
            index += 1
        if conv == "c":
            piece = chr(value) if isinstance(value, int) and 0 <= value < 0x110000 else (
                value if isinstance(value, str) and len(value) == 1 else UNKNOWN)
        elif conv in "di":
            piece = str(value) if isinstance(value, int) else UNKNOWN
        elif conv == "r":
            piece = repr(value) if isinstance(value, (str, int, bytes)) else UNKNOWN
        else:
            piece = _as_text(value)
        if piece is UNKNOWN:
            return UNKNOWN
        total += len(piece)
        if total > MAX_STRING:
            return UNKNOWN
        out.append(piece)
    out.append(fmt[pos:])
    return _joined(out)


def _brace_format(fmt: str, args: list[Any], kwargs: dict[str, Any]) -> Any:
    out: list[str] = []
    auto = 0
    try:
        parsed = list(string.Formatter().parse(fmt))
    except ValueError:
        return UNKNOWN
    for literal, field_name, spec, conv in parsed:
        out.append(literal)
        if field_name is None:
            continue
        if spec:  # a width can build a huge string; keep it simple
            return UNKNOWN
        if field_name == "":
            if auto >= len(args):
                return UNKNOWN
            value = args[auto]
            auto += 1
        elif field_name.isdigit():
            if int(field_name) >= len(args):
                return UNKNOWN
            value = args[int(field_name)]
        elif _IDENT_RE.fullmatch(field_name) and field_name in kwargs:
            value = kwargs[field_name]
        else:
            return UNKNOWN  # attribute or index lookups
        piece = repr(value) if conv == "r" and isinstance(value, (str, int)) else _as_text(value)
        if piece is UNKNOWN:
            return UNKNOWN
        out.append(piece)
    return _joined(out)


# --------------------------------------------------------------------------------------------------------------------
# The analyzer


@dataclass
class _After:
    fn: Callable[[], None]


@dataclass
class _Budget:
    """Folding work, shared by a file and the code decoded from it. Reset per statement, capped per file, so that a
    junk expression early in a file cannot leave the rest of it unfolded without that being reported."""

    statement: int = 0
    total: int = 0
    line: Optional[int] = None
    exhausted: bool = False
    deadline: float = field(default_factory=lambda: time.monotonic() + MAX_FILE_SECONDS)
    _next_clock: int = 4096

    def spend(self, n: int = 1) -> bool:
        self.statement += n
        self.total += n
        if self.total >= self._next_clock:
            self._next_clock = self.total + 4096
            if time.monotonic() > self.deadline:
                self.total = MAX_TOTAL_STEPS + 1
        return self.statement <= MAX_STEPS and self.total <= MAX_TOTAL_STEPS


_MISSING = object()


@dataclass
class _PyAnalyzer:
    file_path: str
    lines: list[str]
    repo_py_modules: dict[str, str]
    layer: int = 0  # 0 for the file itself, n inside n levels of decoded code
    aliases: dict[str, str] = field(default_factory=dict)
    bindings: dict[str, Any] = field(default_factory=dict)
    budget: _Budget = field(default_factory=_Budget)

    def __post_init__(self) -> None:
        from backend.analyzers.static_ast import _is_build_or_install_path, _is_test_or_example_path

        self.is_decoded_layer = self.layer > 0
        self.is_test = _is_test_or_example_path(self.file_path) and not self.is_decoded_layer
        self.is_build = _is_build_or_install_path(self.file_path)
        self.findings: list[Finding] = []
        self.import_edges: list[tuple[str, str]] = []
        self.has_sensitive_or_obfuscated = self.is_decoded_layer
        self.env_tainted: set[str] = set()
        self._memo: dict[int, Any] = {}  # folded values of this statement, while no loop variable is bound
        # Names bound where the binding may not happen (branch, loop, try): they do not hide what the name meant
        # before, so `if 0: eval = None` then `eval(x)` still reads as the builtin.
        self._weak: set[str] = set()
        self._cond = 0  # open branches, loops and try blocks in the current scope
        # One frame per open function or class body: the value each name had before the body first wrote it.
        self._frames: list[dict[tuple[str, str], Any]] = []
        self._frame_kinds: list[str] = []
        self._globals: list[set[str]] = []
        self._nonlocals: list[set[str]] = []
        self._bind_depth = 0
        self._truncated = False
        self._seen_keys: set[tuple[str, Optional[int], str]] = set()
        self._decoded_seen: set[str] = set()
        self._consumed: set[int] = set()

    # ---------------------------------------------------------------- reporting

    def _emit(
        self,
        severity: Severity,
        title: str,
        description: str,
        lineno: Optional[int],
        cwe: Optional[str] = None,
        decoded_payload: Optional[str] = None,
        indicators: Optional[list[str]] = None,
    ) -> None:
        key = (title, lineno, decoded_payload or "")
        if key in self._seen_keys:
            return
        self._seen_keys.add(key)
        idx = len(self.findings) + 1
        self.findings.append(
            Finding(
                id=f"ast-{self.file_path}-{lineno or 0}-{idx}",
                layer="static_ast",
                severity=severity,
                title=title,
                description=description,
                file_path=self.file_path,
                line=lineno,
                code_snippet=_snippet(self.lines, lineno),
                decoded_payload=decoded_payload[:1200] if decoded_payload else None,
                cwe=cwe,
                indicators=indicators or [],
            )
        )

    def _sev(self, severity: Severity) -> Severity:
        return "info" if self.is_test else severity

    def _spend(self, n: int = 1) -> bool:
        if self.budget.spend(n):
            return True
        if self.budget.total > MAX_TOTAL_STEPS and not self.budget.exhausted:
            self.budget.exhausted = True
            self._emit(
                severity="medium",
                title="Python file too costly to analyze completely",
                description="The values in this file need more work to resolve than the analysis allows; the rest "
                            "of the file is checked without them. Oversized expressions can be used to hide code.",
                lineno=self.budget.line,
                cwe="CWE-506",
                indicators=["analysis-budget"],
            )
        return False

    # ---------------------------------------------------------------- folding

    def val(self, node: Optional[ast.AST], depth: int = 0) -> Any:
        if node is None:
            return UNKNOWN
        memo = self._bind_depth == 0
        if memo:
            hit = self._memo.get(id(node), _MISSING)
            if hit is not _MISSING:
                return hit
        if depth > MAX_DEPTH or not self._spend():
            self._truncated = True
            return UNKNOWN
        handler = _VALUE_HANDLERS.get(type(node))
        if handler is None:
            return UNKNOWN
        outer, self._truncated = self._truncated, False
        try:
            out = handler(self, node, depth + 1)
        except (ArithmeticError, ValueError, TypeError, LookupError, UnicodeError, binascii.Error, zlib.error,
                lzma.LZMAError, OSError, EOFError, AttributeError, MemoryError, RecursionError):
            out = UNKNOWN
        if not _size_ok(out):
            out = UNKNOWN
        truncated = self._truncated
        self._truncated = outer or truncated
        if memo and not truncated:
            self._memo[id(node)] = out
        return out

    def _changed(self) -> None:
        """Bindings or aliases changed: folded values may differ now."""
        self._memo.clear()

    def _v_Constant(self, node: ast.Constant, depth: int) -> Any:
        return node.value

    def _bound(self, name: str) -> bool:
        """Whether a binding certainly hides the import or builtin of that name."""
        return name in self.bindings and name not in self._weak

    def _v_Name(self, node: ast.Name, depth: int) -> Any:
        name = node.id
        if name in self.bindings:
            value = self.bindings[name]
            if name not in self._weak or isinstance(value, Ref):
                return value
            before = self._unbound_value(name)  # the binding may not have happened
            return value if before is UNKNOWN else before
        return self._unbound_value(name)

    def _unbound_value(self, name: str) -> Any:
        if name in self.aliases:
            return Ref(self.aliases[name])
        if name == "__builtins__":
            return Ref("builtins")
        if name in _BUILTIN_NAMES:
            return Ref(name)
        return UNKNOWN

    def _v_Attribute(self, node: ast.Attribute, depth: int) -> Any:
        base = self.val(node.value, depth)
        if isinstance(base, Ref):
            if node.attr == "__dict__":
                return _Namespace(base)
            return Ref(f"{base.name}.{node.attr}", base.hidden)
        if isinstance(base, (str, bytes, list, dict)):
            return _Method(base, node.attr)
        return UNKNOWN

    def _v_Subscript(self, node: ast.Subscript, depth: int) -> Any:
        base = self.val(node.value, depth)
        if isinstance(node.slice, ast.Slice):
            if not isinstance(base, (str, bytes, list)):
                return UNKNOWN
            bounds = []
            for part in (node.slice.lower, node.slice.upper, node.slice.step):
                v = None if part is None else self.val(part, depth)
                if v is not None and not isinstance(v, int):
                    return UNKNOWN
                bounds.append(v)
            return base[slice(*bounds)]
        key = self.val(node.slice, depth)
        hidden = _computed(node.slice)
        if isinstance(base, _Namespace) and isinstance(key, str):
            if base.of is None:  # globals()
                return Ref("builtins") if key == "__builtins__" else self._v_Name(ast.Name(id=key), depth)
            return Ref(f"{base.of.name}.{key}", base.of.hidden or hidden)
        if isinstance(base, Ref) and isinstance(key, str):
            if base.name == "sys.modules":
                return Ref(key, hidden)
            if base.name == "builtins":  # __builtins__ is a dict outside __main__
                return Ref(f"builtins.{key}", True)
            return UNKNOWN
        if isinstance(base, dict):
            return base.get(key, UNKNOWN) if isinstance(key, (str, int)) else UNKNOWN
        if isinstance(base, (str, bytes, list)) and isinstance(key, int) and not isinstance(key, bool):
            return base[key]
        return UNKNOWN

    def _v_JoinedStr(self, node: ast.JoinedStr, depth: int) -> Any:
        parts: list[Any] = []
        for part in node.values:
            if isinstance(part, ast.Constant):
                parts.append(part.value)
                continue
            if not isinstance(part, ast.FormattedValue) or part.format_spec is not None:
                return UNKNOWN
            value = self.val(part.value, depth)
            text = repr(value) if part.conversion == 114 and isinstance(value, (str, int)) else _as_text(value)
            if text is UNKNOWN:
                return UNKNOWN
            parts.append(text)
        return _joined(parts)

    def _v_BinOp(self, node: ast.BinOp, depth: int) -> Any:
        if isinstance(node.op, ast.Add):
            # Long `a + b + c …` chains are left-nested: flatten them instead of recursing.
            operands: list[ast.AST] = []
            cur: ast.AST = node
            while isinstance(cur, ast.BinOp) and isinstance(cur.op, ast.Add) and len(operands) < MAX_ITEMS:
                operands.append(cur.right)
                cur = cur.left
            operands.append(cur)
            values = [self.val(n, depth) for n in reversed(operands)]
            if any(v is UNKNOWN for v in values):
                return UNKNOWN
            first = values[0]
            if isinstance(first, _PathStr):
                values[0] = str(first)
            if all(isinstance(v, str) for v in values) or all(isinstance(v, (bytes, bytearray)) for v in values):
                return _joined(values)
            if all(isinstance(v, list) for v in values):
                return [x for v in values for x in v] if sum(len(v) for v in values) <= MAX_ITEMS else UNKNOWN
            if all(isinstance(v, int) and not isinstance(v, bool) for v in values):
                return sum(values)
            return UNKNOWN
        left = self.val(node.left, depth)
        right = self.val(node.right, depth)
        return self._binop(node.op, left, right)

    def _binop(self, op: ast.operator, left: Any, right: Any) -> Any:
        if left is UNKNOWN or right is UNKNOWN:
            return UNKNOWN
        if isinstance(op, ast.Add):
            if isinstance(left, (str, bytes, list)) and type(left) is type(right):
                return _joined([left, right]) if not isinstance(left, list) else left + right
            if isinstance(left, int) and isinstance(right, int):
                return left + right
            return UNKNOWN
        if isinstance(op, ast.Div) and isinstance(left, _PathStr) and isinstance(right, str):
            return _PathStr(posixpath.join(left, right))
        if isinstance(op, ast.Mod) and isinstance(left, str):
            return _percent_format(left, right)
        if isinstance(op, ast.Mult):
            seq, count = (left, right) if isinstance(right, int) else (right, left)
            if isinstance(seq, (str, bytes, list)) and isinstance(count, int) and not isinstance(count, bool):
                if count < 0 or len(seq) * count > (MAX_ITEMS if isinstance(seq, list) else MAX_STRING):
                    return UNKNOWN
                return seq * count
        if not (isinstance(left, int) and isinstance(right, int)) or isinstance(left, bool) or isinstance(right, bool):
            return UNKNOWN
        if isinstance(op, (ast.LShift, ast.RShift)) and not 0 <= right <= 64:
            return UNKNOWN
        if isinstance(op, ast.Pow) and (right < 0 or right > 64 or left.bit_length() * right > MAX_INT_BITS):
            return UNKNOWN
        ops = {ast.Sub: lambda: left - right, ast.Mult: lambda: left * right, ast.BitXor: lambda: left ^ right,
               ast.BitAnd: lambda: left & right, ast.BitOr: lambda: left | right, ast.LShift: lambda: left << right,
               ast.RShift: lambda: left >> right, ast.Mod: lambda: left % right, ast.FloorDiv: lambda: left // right,
               ast.Pow: lambda: left ** right}
        fn = ops.get(type(op))
        return fn() if fn else UNKNOWN

    def _v_UnaryOp(self, node: ast.UnaryOp, depth: int) -> Any:
        v = self.val(node.operand, depth)
        if not isinstance(v, int) or isinstance(v, bool):
            return UNKNOWN
        if isinstance(node.op, ast.USub):
            return -v
        if isinstance(node.op, ast.UAdd):
            return v
        if isinstance(node.op, ast.Invert):
            return ~v
        return UNKNOWN

    def _v_Compare(self, node: ast.Compare, depth: int) -> Any:
        left = self.val(node.left, depth)
        for op, comp in zip(node.ops, node.comparators):
            right = self.val(comp, depth)
            if left is UNKNOWN or right is UNKNOWN or not isinstance(left, (str, bytes, int, list)):
                return UNKNOWN
            table = {ast.Eq: lambda a, b: a == b, ast.NotEq: lambda a, b: a != b, ast.Lt: lambda a, b: a < b,
                     ast.LtE: lambda a, b: a <= b, ast.Gt: lambda a, b: a > b, ast.GtE: lambda a, b: a >= b,
                     ast.In: lambda a, b: a in b, ast.NotIn: lambda a, b: a not in b}
            fn = table.get(type(op))
            if fn is None or not fn(left, right):
                return False if fn else UNKNOWN
            left = right
        return True

    def _v_BoolOp(self, node: ast.BoolOp, depth: int) -> Any:
        values = [self.val(v, depth) for v in node.values]
        if any(v is UNKNOWN for v in values):
            return UNKNOWN
        return all(values) if isinstance(node.op, ast.And) else any(values)

    def _v_IfExp(self, node: ast.IfExp, depth: int) -> Any:
        test = self.val(node.test, depth)
        if test is UNKNOWN or not isinstance(test, (bool, int, str, bytes, list)):
            return UNKNOWN
        return self.val(node.body if test else node.orelse, depth)

    def _v_List(self, node: ast.List | ast.Tuple | ast.Set, depth: int) -> Any:
        if len(node.elts) > MAX_ITEMS or any(isinstance(e, ast.Starred) for e in node.elts):
            return UNKNOWN
        out = [self.val(e, depth) for e in node.elts]
        return UNKNOWN if any(v is UNKNOWN for v in out) else out

    _v_Tuple = _v_List
    _v_Set = _v_List

    def _v_Dict(self, node: ast.Dict, depth: int) -> Any:
        out: dict[Any, Any] = {}
        for k, v in zip(node.keys, node.values):
            if k is None:
                return UNKNOWN
            key = self.val(k, depth)
            if not isinstance(key, (str, int)):
                return UNKNOWN
            out[key] = self.val(v, depth)
        return out

    def _v_Lambda(self, node: ast.Lambda, depth: int) -> Any:
        return _Lambda(node)

    def _iterable(self, value: Any) -> Any:
        if isinstance(value, _Cycle):
            return UNKNOWN
        if isinstance(value, (str, bytes, list)):
            return list(value) if len(value) <= MAX_ITEMS else UNKNOWN
        return UNKNOWN

    def _with_bindings(self, names: dict[str, Any], fn: Callable[[], Any]) -> Any:
        saved = {n: (self.bindings.get(n, _MISSING), n in self._weak) for n in names}
        self.bindings.update(names)
        self._weak.difference_update(names)
        self._bind_depth += 1
        try:
            return fn()
        finally:
            self._bind_depth -= 1
            for n, (old, weak) in saved.items():
                if old is _MISSING:
                    self.bindings.pop(n, None)
                else:
                    self.bindings[n] = old
                if weak:
                    self._weak.add(n)

    def _bind_names(self, target: ast.AST, item: Any) -> Optional[dict[str, Any]]:
        if isinstance(target, ast.Name):
            return {target.id: item}
        if isinstance(target, (ast.Tuple, ast.List)) and isinstance(item, list) and len(item) == len(target.elts):
            out: dict[str, Any] = {}
            for sub, v in zip(target.elts, item):
                part = self._bind_names(sub, v)
                if part is None:
                    return None
                out.update(part)
            return out
        return None

    def _comprehension(self, node: ast.ListComp | ast.GeneratorExp | ast.SetComp, depth: int) -> Any:
        if len(node.generators) != 1 or node.generators[0].is_async:
            return UNKNOWN
        gen = node.generators[0]
        items = self._iterable(self.val(gen.iter, depth))
        if items is UNKNOWN:
            return UNKNOWN
        out: list[Any] = []
        for item in items:
            names = self._bind_names(gen.target, item)
            if names is None:
                return UNKNOWN

            def one() -> Any:
                for cond in gen.ifs:
                    test = self.val(cond, depth)
                    if test is UNKNOWN:
                        return UNKNOWN
                    if not test:
                        return _MISSING
                return self.val(node.elt, depth)

            value = self._with_bindings(names, one)
            if value is UNKNOWN:
                return UNKNOWN
            if value is not _MISSING:
                out.append(value)
        return out

    _v_ListComp = _comprehension
    _v_GeneratorExp = _comprehension

    def _apply(self, fn: Any, args: list[Any], depth: int) -> Any:
        """Call a folded function value on folded arguments (used by map)."""
        if isinstance(fn, _Lambda):
            params = [a.arg for a in fn.node.args.args]
            if len(params) != len(args):
                return UNKNOWN
            return self._with_bindings(dict(zip(params, args)), lambda: self.val(fn.node.body, depth))
        if isinstance(fn, Ref):
            name = _canonical(fn.name)
            simple = {"chr": lambda a: chr(a) if isinstance(a, int) else UNKNOWN,
                      "ord": lambda a: ord(a) if isinstance(a, str) and len(a) == 1 else UNKNOWN,
                      "str": _as_text,
                      "int": lambda a: int(a) if isinstance(a, (str, int)) and len(str(a)) <= 100 else UNKNOWN}
            if name in simple and len(args) == 1:
                return simple[name](args[0])
        return UNKNOWN

    def _v_Call(self, node: ast.Call, depth: int) -> Any:
        if any(isinstance(a, ast.Starred) for a in node.args) or any(k.arg is None for k in node.keywords):
            return UNKNOWN
        func = self.val(node.func, depth)
        if isinstance(func, _Method):
            return self._call_method(func, node, depth)
        if isinstance(func, Ref):
            return self._call_ref(_canonical(func.name), func, node, depth)
        return UNKNOWN

    def _args(self, node: ast.Call, depth: int) -> list[Any]:
        return [self.val(a, depth) for a in node.args]

    def _kw(self, node: ast.Call, name: str, depth: int, default: Any = _MISSING) -> Any:
        for k in node.keywords:
            if k.arg == name:
                return self.val(k.value, depth)
        return default

    def _call_ref(self, name: str, ref: Ref, node: ast.Call, depth: int) -> Any:
        args = node.args
        if name in {"getattr", "object.__getattribute__"} or name.endswith(".__getattribute__"):
            if name.endswith(".__getattribute__") and name != "object.__getattribute__":
                obj, key_node = Ref(name.rsplit(".", 1)[0], ref.hidden), (args[0] if args else None)
            else:
                if len(args) < 2:
                    return UNKNOWN
                obj, key_node = self.val(args[0], depth), args[1]
            key = self.val(key_node, depth)
            if not isinstance(key, str):
                return UNKNOWN
            if isinstance(obj, Ref):
                hidden = obj.hidden or _computed(key_node) or obj.name in {"builtins", "__builtins__"}
                return Ref(f"{obj.name}.{key}", hidden)
            if isinstance(obj, (str, bytes, list, dict)):
                return _Method(obj, key)
            return UNKNOWN
        if name in {"__import__", "importlib.import_module"}:
            mod = self.val(args[0], depth) if args else UNKNOWN
            if not isinstance(mod, str) or not mod or mod.startswith("."):
                return UNKNOWN
            hidden = _computed(args[0])
            if name == "__import__":
                fromlist = self._kw(node, "fromlist", depth, self.val(args[3], depth) if len(args) > 3 else None)
                if not fromlist:
                    mod = mod.split(".")[0]
            return Ref(mod, hidden)
        if name == "vars":
            target = self.val(args[0], depth) if args else None
            return _Namespace(target) if isinstance(target, Ref) else (_Namespace(None) if target is None else UNKNOWN)
        if name in {"globals", "locals"}:
            return _Namespace(None)
        if name in {"os.environ.get", "os.getenv"} and args:
            key = self.val(args[0], depth)
            return "~" if key in {"HOME", "USERPROFILE"} else UNKNOWN
        if name in {"pathlib.Path.home"}:
            return _PathStr("~")
        if name in {"pathlib.Path", "pathlib.PosixPath", "pathlib.PurePosixPath", "pathlib.WindowsPath"}:
            parts = [_as_text(v) for v in self._args(node, depth)]
            if any(p is UNKNOWN for p in parts):
                return UNKNOWN
            return _PathStr(posixpath.join(*parts) if parts else ".")
        if name in {"os.path.join"}:
            parts = [_as_text(v) for v in self._args(node, depth)]
            if not parts or any(p is UNKNOWN for p in parts):
                return UNKNOWN
            return posixpath.join(*[p.replace("\\", "/") for p in parts])
        if name in {"os.path.expanduser", "os.path.expandvars", "os.path.abspath", "os.path.normpath", "os.fspath",
                    "os.path.realpath"} and len(args) == 1:
            return _as_text(self.val(args[0], depth))
        values = self._args(node, depth)
        if any(v is UNKNOWN for v in values):
            return UNKNOWN
        if name in _DECODER_LABELS:
            return self._decode(name, values, node, depth)
        if name in {"codecs.decode", "codecs.encode"} and len(values) >= 2 and isinstance(values[1], str):
            return self._codec(values[0], values[1].lower(), encode=name == "codecs.encode")
        return self._builtin(name, values, node, depth)

    def _decode(self, name: str, values: list[Any], node: ast.Call, depth: int) -> Any:
        if not values:
            return UNKNOWN
        data = values[0]
        if name in {"bytes.fromhex", "bytearray.fromhex"}:
            return bytes.fromhex(re.sub(r"\s+", "", data)) if isinstance(data, str) else UNKNOWN
        raw = _as_bytes(data)
        if raw is UNKNOWN:
            return UNKNOWN
        if name in {"base64.b64decode", "base64.standard_b64decode", "base64.decodebytes", "base64.decodestring",
                    "binascii.a2b_base64"}:
            return base64.b64decode(raw)
        if name == "base64.urlsafe_b64decode":
            return base64.urlsafe_b64decode(raw)
        if name == "base64.b32decode":
            return base64.b32decode(raw, casefold=True)
        if name == "base64.b16decode":
            return base64.b16decode(raw, casefold=True)
        if name == "base64.b85decode":
            return base64.b85decode(raw)
        if name == "base64.a85decode":
            return base64.a85decode(raw)
        if name in {"binascii.unhexlify", "binascii.a2b_hex"}:
            return binascii.unhexlify(raw)
        if name == "zlib.decompress":
            wbits = values[1] if len(values) > 1 and isinstance(values[1], int) else self._kw(node, "wbits", depth, 15)
            return _inflate(raw, wbits if isinstance(wbits, int) else 15)
        if name == "gzip.decompress":
            return _inflate(raw, 47)
        if name == "bz2.decompress":
            return _bounded(bz2.BZ2Decompressor(), raw)
        if name == "lzma.decompress":
            return _bounded(lzma.LZMADecompressor(), raw)
        return UNKNOWN

    def _codec(self, data: Any, codec: str, encode: bool = False) -> Any:
        codec = codec.replace("-", "_") if codec not in _TEXT_CODECS else codec
        if codec in {"rot13", "rot_13"}:
            return codecs.decode(data, "rot_13") if isinstance(data, str) else UNKNOWN
        if codec in _TEXT_CODECS or codec.replace("_", "-") in _TEXT_CODECS:
            if encode:
                return data.encode(codec) if isinstance(data, str) else UNKNOWN
            return bytes(data).decode(codec) if isinstance(data, (bytes, bytearray)) else UNKNOWN
        if encode:
            return UNKNOWN
        raw = _as_bytes(data)
        if raw is UNKNOWN:
            return UNKNOWN
        if codec in {"hex", "hex_codec"}:
            return binascii.unhexlify(raw)
        if codec in {"base64", "base64_codec"}:
            return base64.b64decode(raw)
        if codec in {"zlib", "zlib_codec"}:
            return _inflate(raw)
        if codec in {"bz2", "bz2_codec"}:
            return _bounded(bz2.BZ2Decompressor(), raw)
        return UNKNOWN

    def _builtin(self, name: str, values: list[Any], node: ast.Call, depth: int) -> Any:
        n = len(values)
        if name == "chr" and n == 1 and isinstance(values[0], int):
            return chr(values[0])
        if name == "ord" and n == 1 and isinstance(values[0], str) and len(values[0]) == 1:
            return ord(values[0])
        if name == "str" and n == 1:
            return _as_text(values[0])
        if name == "str" and n >= 2 and isinstance(values[0], (bytes, bytearray)) and isinstance(values[1], str):
            return self._codec(values[0], values[1].lower())
        if name == "repr" and n == 1 and isinstance(values[0], (str, int, bytes)):
            return repr(values[0])
        if name == "int" and 1 <= n <= 2 and isinstance(values[0], (str, int)) and len(str(values[0])) <= 100:
            return int(values[0], values[1]) if n == 2 else int(values[0])
        if name in {"bytes", "bytearray"}:
            if n == 0:
                return b""
            data = values[0]
            if isinstance(data, list) and all(isinstance(x, int) for x in data):
                return bytes(data)
            if isinstance(data, (bytes, bytearray)):
                return bytes(data)
            if isinstance(data, str) and n >= 2 and isinstance(values[1], str):
                return self._codec(data, values[1].lower(), encode=True)
            return UNKNOWN
        if name in {"list", "tuple"} and n == 1:
            return self._iterable(values[0])
        if name == "reversed" and n == 1:
            items = self._iterable(values[0])
            return UNKNOWN if items is UNKNOWN else items[::-1]
        if name == "len" and n == 1 and isinstance(values[0], (str, bytes, list, dict)):
            return len(values[0])
        if name == "range" and 1 <= n <= 3 and all(isinstance(v, int) for v in values):
            r = range(*values)
            return list(r) if len(r) <= MAX_ITEMS else UNKNOWN
        if name == "enumerate" and n == 1:
            items = self._iterable(values[0])
            return UNKNOWN if items is UNKNOWN else [[i, x] for i, x in enumerate(items)]
        if name == "itertools.cycle" and n == 1:
            items = self._iterable(values[0])
            return UNKNOWN if items is UNKNOWN or not items else _Cycle(tuple(items))
        if name == "zip" and n >= 1:
            finite = [self._iterable(v) for v in values if not isinstance(v, _Cycle)]
            if not finite or any(f is UNKNOWN for f in finite):
                return UNKNOWN
            length = min(len(f) for f in finite)
            cols = [list(v.items) * (length // len(v.items) + 1) if isinstance(v, _Cycle) else self._iterable(v)
                    for v in values]
            return [[c[i] for c in cols] for i in range(length)]
        if name == "map" and n == 2:
            items = self._iterable(values[1])
            if items is UNKNOWN:
                return UNKNOWN
            out = []
            for item in items:
                v = self._apply(values[0], [item], depth)
                if v is UNKNOWN or not self._spend():
                    return UNKNOWN
                out.append(v)
            return out
        if name == "compile" and n >= 1:
            return values[0]
        if name == "str.join" and n == 2 and isinstance(values[0], str):
            return self._join(values[0], values[1])
        return UNKNOWN

    def _join(self, sep: Any, items: Any) -> Any:
        items = self._iterable(items)
        if items is UNKNOWN:
            return UNKNOWN
        parts: list[Any] = []
        for i, item in enumerate(items):
            if i:
                parts.append(sep)
            parts.append(item)
        return _joined(parts, b"" if isinstance(sep, bytes) else "")

    def _call_method(self, m: _Method, node: ast.Call, depth: int) -> Any:
        values = self._args(node, depth)
        if any(v is UNKNOWN for v in values):
            return UNKNOWN
        obj, name, n = m.obj, m.name, len(values)
        if isinstance(obj, dict):
            return obj.get(values[0], values[1] if n > 1 else UNKNOWN) if name == "get" and n >= 1 else UNKNOWN
        if isinstance(obj, list):
            return UNKNOWN
        if isinstance(obj, _PathStr):
            if name in {"expanduser", "resolve", "absolute", "expandvars"}:
                return obj
            if name == "joinpath":
                parts = [_as_text(v) for v in values]
                return UNKNOWN if any(p is UNKNOWN for p in parts) else _PathStr(posixpath.join(obj, *parts))
            return UNKNOWN
        if name == "join" and n == 1:
            return self._join(obj, values[0])
        if name == "decode" and isinstance(obj, (bytes, bytearray)):
            codec = values[0] if n else self._kw(node, "encoding", depth, "utf-8")
            return self._codec(obj, codec.lower()) if isinstance(codec, str) else UNKNOWN
        if name == "encode" and isinstance(obj, str):
            codec = values[0] if n else self._kw(node, "encoding", depth, "utf-8")
            return self._codec(obj, codec.lower(), encode=True) if isinstance(codec, str) else UNKNOWN
        if name == "hex" and isinstance(obj, (bytes, bytearray)) and n == 0:
            return obj.hex()
        if name == "format" and isinstance(obj, str):
            kwargs = {k.arg: self.val(k.value, depth) for k in node.keywords if k.arg}
            return _brace_format(obj, values, kwargs)
        if name == "replace" and 2 <= n <= 3 and all(isinstance(v, (str, bytes)) for v in values[:2]):
            old, new = values[0], values[1]
            worst = len(obj) + (len(obj) + 1) * len(new) if not old else len(obj) // len(old) * len(new) + len(obj)
            return obj.replace(*values) if worst <= MAX_STRING else UNKNOWN
        if name in {"upper", "lower", "title", "capitalize", "swapcase", "casefold"} and n == 0:
            return getattr(obj, name)()
        if name in {"strip", "lstrip", "rstrip"} and n <= 1:
            return getattr(obj, name)(*values)
        if name == "split" and n <= 2:
            return obj.split(*values)
        return UNKNOWN

    # ---------------------------------------------------------------- names and layers

    def _syntactic_name(self, node: ast.AST) -> str:
        """`a.b.c` as written, `a` resolved through imports; "" when `a` is a local value or not a name."""
        attrs: list[str] = []
        while isinstance(node, ast.Attribute) and len(attrs) < MAX_DEPTH:
            attrs.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name) or self._bound(node.id):
            return ""
        return ".".join([self.aliases.get(node.id, node.id), *reversed(attrs)])

    def _call_name(self, node: ast.Call) -> tuple[str, bool]:
        callee = self.val(node.func)
        if isinstance(callee, Ref):
            return _canonical(callee.name), callee.hidden
        if isinstance(callee, (_Method, _Lambda)) or callee is not UNKNOWN:
            return "", False
        return _canonical(self._syntactic_name(node.func)), False

    def _walk(self, node: ast.AST) -> list[tuple[ast.AST, int]]:
        """(node, depth) for the expression's nodes, bounded in number and charged to the budget."""
        out: list[tuple[ast.AST, int]] = []
        stack = [(node, 0)]
        while stack and len(out) < MAX_WALK:
            cur, depth = stack.pop()
            out.append((cur, depth))
            stack.extend((child, depth + 1) for child in ast.iter_child_nodes(cur))
        self._spend(len(out) // 8)
        return out

    def _layers(self, node: ast.AST) -> list[str]:
        """Decoding steps applied inside an expression, innermost first."""
        found: list[tuple[int, str]] = []
        for sub, depth in self._walk(node):
            label = None
            if isinstance(sub, ast.Call):
                name = self._call_name(sub)[0]
                label = _DECODER_LABELS.get(name)
                if name == "codecs.decode" and len(sub.args) >= 2:
                    codec = self.val(sub.args[1])
                    label = _CODEC_LABELS.get(codec.lower()) if isinstance(codec, str) else None
                elif name == "chr" or (name == "map" and sub.args and self.val(sub.args[0]) == Ref("chr")):
                    label = "char-code"
            elif isinstance(sub, ast.BinOp) and isinstance(sub.op, ast.BitXor):
                label = "XOR"
            elif isinstance(sub, ast.Subscript) and isinstance(sub.slice, ast.Slice) and sub.slice.step is not None:
                label = "reversed" if self.val(sub.slice.step) == -1 else None
            if label:
                found.append((depth, label))
        layers: list[str] = []
        for _, label in sorted(found, key=lambda item: -item[0]):
            if label not in layers:
                layers.append(label)
        return layers

    # ---------------------------------------------------------------- traversal

    def run(self, tree: ast.AST) -> None:
        stack: list[Any] = [tree]
        pop, push, extend = stack.pop, stack.append, stack.extend
        children = ast.iter_child_nodes
        while stack:
            node = pop()
            kind = type(node)
            if kind is _After:
                node.fn()
                continue
            if kind in _STATEMENTS:
                self.budget.statement = 0
                self.budget.line = node.lineno
                self._memo.clear()
            if kind in _CONDITIONAL:
                self._cond += 1
                push(_After(self._close_branch))
            handler = _NODE_HANDLERS.get(kind)
            if handler is not None:
                handler(self, node)
            if kind in _SCOPE_TYPES:
                # decorators, defaults, annotations and bases run in the enclosing scope, the body in its own
                outer, inner = _scope_children(node)
                scope = _Scope(self, node)
                push(_After(scope.leave))
                extend(reversed(inner))
                push(_After(scope.enter))
                extend(reversed(outer))
                continue
            if kind in _COMPREHENSIONS:
                names = {n.id for g in node.generators for n in ast.walk(g.target) if isinstance(n, ast.Name)}
                push(_After(self._shadow(names)))
            elif kind is ast.ExceptHandler and node.name:
                push(_After(lambda name=node.name: self._unbind(name)))  # `except E as x` deletes x afterwards
            if kind in _POST_TYPES:
                post = self._post(node)
                if post is not None:
                    push(_After(post))
            kids = list(children(node))
            if kids:
                kids.reverse()
                extend(kids)

    def _close_branch(self) -> None:
        self._cond -= 1

    # Every change of a name made while walking goes through _write, so that a function or class body can be
    # undone when it ends: its names do not exist outside it.

    def _raw(self, key: tuple[str, str]) -> Any:
        kind, name = key
        if kind == "t":
            return name in self.env_tainted
        if kind == "w":
            return name in self._weak
        return (self.bindings if kind == "b" else self.aliases).get(name, _MISSING)

    def _set_raw(self, key: tuple[str, str], value: Any) -> None:
        kind, name = key
        if kind in ("t", "w"):
            group = self.env_tainted if kind == "t" else self._weak
            if value:
                group.add(name)
            else:
                group.discard(name)
            return
        store = self.bindings if kind == "b" else self.aliases
        if value is _MISSING:
            store.pop(name, None)
        else:
            store[name] = value

    def _write(self, kind: str, name: str, value: Any) -> None:
        self._memo.clear()
        if self._frames and name not in self._globals[-1]:
            frame = self._frames[-2] if name in self._nonlocals[-1] and len(self._frames) > 1 else self._frames[-1]
            key = (kind, name)
            if key not in frame:
                frame[key] = self._raw(key)
        self._set_raw((kind, name), value)

    def _bind(self, name: str, value: Any) -> None:
        """A name takes a value: it hides the import or builtin of that name unless the binding may not happen."""
        weak = self._cond > 0
        if weak and _risky(self.bindings.get(name)) and not _risky(value):
            return  # `f = eval` then `if 0: f = print`: f may still be eval
        self._write("b", name, value)
        if weak != (name in self._weak):
            self._write("w", name, weak)
        if name in self.env_tainted:
            self._write("t", name, False)

    def _unbind(self, name: str) -> None:
        """`del x`, end of `except E as x`: the name means its import or builtin again."""
        for kind in ("b", "a", "t", "w"):
            if self._raw((kind, name)) not in (_MISSING, False):
                self._write(kind, name, _MISSING if kind in ("b", "a") else False)

    def _import(self, name: str, full: str) -> None:
        self._write("a", name, full)
        if name in self.bindings:
            self._write("b", name, _MISSING)
        if name in self._weak:
            self._write("w", name, False)

    def _taint(self, name: str) -> None:
        self._write("t", name, True)

    def _on_Global(self, node: ast.Global) -> None:
        if self._globals:
            self._globals[-1].update(node.names)

    def _on_Nonlocal(self, node: ast.Nonlocal) -> None:
        if self._nonlocals:
            self._nonlocals[-1].update(node.names)

    def _shadow(self, names: set[str]) -> Callable[[], None]:
        """Comprehension variables: bound inside the comprehension only."""
        saved = {n: [self._raw((k, n)) for k in ("b", "t", "w")] for n in names}
        self._changed()
        for n in names:
            self._set_raw(("b", n), UNKNOWN)
            self._set_raw(("t", n), False)
            self._set_raw(("w", n), False)

        def restore() -> None:
            self._changed()
            for n, values in saved.items():
                for k, value in zip(("b", "t", "w"), values):
                    self._set_raw((k, n), value)

        return restore

    def _forget(self, target: ast.AST) -> None:
        for n in ast.walk(target):
            if isinstance(n, ast.Name):
                self._bind(n.id, UNKNOWN)

    def _mutated(self, target: ast.Subscript | ast.Attribute) -> None:
        """`env["X"] = …`, `obj.attr = …`: the folded value of `env` is stale, what it holds is still the same."""
        base = target.value
        while isinstance(base, (ast.Subscript, ast.Attribute)):
            base = base.value
        if isinstance(base, ast.Name) and self._bound(base.id):
            tainted = base.id in self.env_tainted
            self._bind(base.id, UNKNOWN)
            if tainted:
                self._taint(base.id)

    def _assign(self, target: ast.AST, value: Any, value_node: ast.AST) -> None:
        if isinstance(target, (ast.Subscript, ast.Attribute)):
            self._mutated(target)
            return
        names = self._bind_names(target, value) if value is not UNKNOWN else None
        if names is None:
            self._forget(target)
        else:
            for n, v in names.items():
                self._bind(n, v)
        if self._whole_env(value_node):
            for n in ast.walk(target):
                if isinstance(n, ast.Name):
                    self._taint(n.id)

    def _post(self, node: ast.AST) -> Optional[Callable[[], None]]:
        if isinstance(node, ast.Assign):
            def assign() -> None:
                value = self.val(node.value)
                for target in node.targets:
                    self._assign(target, value, node.value)
                self._check_computed_path(value, node.value, node.lineno)
            return assign
        if isinstance(node, ast.AnnAssign) and node.value is not None:
            return lambda: self._assign(node.target, self.val(node.value), node.value)
        if isinstance(node, ast.NamedExpr):
            return lambda: self._assign(node.target, self.val(node.value), node.value)
        if isinstance(node, ast.AugAssign):
            def aug() -> None:
                if isinstance(node.target, ast.Name):
                    cur = self.val(node.target)
                    tainted = node.target.id in self.env_tainted
                    self._assign(node.target, self._binop(node.op, cur, self.val(node.value)), node.value)
                    if tainted:
                        self._taint(node.target.id)
                elif isinstance(node.target, (ast.Subscript, ast.Attribute)):
                    self._mutated(node.target)
            return aug
        return None

    # ---------------------------------------------------------------- statement handlers

    def _resolve_module(self, module: Optional[str], level: int) -> str:
        if not level:
            return module or ""
        parts = self.file_path.split("/")[:-1]
        if level > 1:
            parts = parts[: max(0, len(parts) - (level - 1))]
        base = ".".join(parts)
        if module:
            return f"{base}.{module}" if base else module
        return base

    def _link_internal_module(self, mod_name: str) -> None:
        if mod_name in self.repo_py_modules:
            target = self.repo_py_modules[mod_name]
            if target != self.file_path:
                self.import_edges.append((self.file_path, target))

    def _on_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.asname:
                self._import(alias.asname, alias.name)
            else:  # `import a.b` binds `a`
                top = alias.name.split(".")[0]
                self._import(top, top)
            self._link_internal_module(alias.name)

    def _on_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = self._resolve_module(node.module, node.level)
        if mod:
            self._link_internal_module(mod)
        for alias in node.names:
            if alias.name == "*":
                continue
            full = f"{mod}.{alias.name}" if mod else alias.name
            self._import(alias.asname or alias.name, full)
            self._link_internal_module(full)

    def _on_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) -> None:
        self._bind(node.name, UNKNOWN)
        if node.name in self.aliases:
            self._write("a", node.name, _MISSING)

    _on_AsyncFunctionDef = _on_FunctionDef
    _on_ClassDef = _on_FunctionDef

    def _on_For(self, node: ast.For | ast.AsyncFor) -> None:
        if self._whole_env(node.iter):
            tests = [n.test for stmt in node.body for n, _ in self._walk(stmt) if isinstance(n, ast.If)]
            self._report_secret_filter(tests, node.lineno)
        self._forget(node.target)

    _on_AsyncFor = _on_For

    def _on_With(self, node: ast.With | ast.AsyncWith) -> None:
        for item in node.items:
            if item.optional_vars is not None:
                self._forget(item.optional_vars)

    _on_AsyncWith = _on_With

    def _on_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.name:
            self._bind(node.name, UNKNOWN)

    def _on_Delete(self, node: ast.Delete) -> None:
        for t in node.targets:
            if isinstance(t, ast.Name):
                self._unbind(t.id)
            elif isinstance(t, (ast.Subscript, ast.Attribute)):
                self._mutated(t)
            else:
                for n in ast.walk(t):
                    if isinstance(n, ast.Name):
                        self._unbind(n.id)

    def _on_Constant(self, node: ast.Constant) -> None:
        if not isinstance(node.value, (str, bytes)):
            return
        text = node.value.decode("utf-8", errors="ignore") if isinstance(node.value, bytes) else node.value
        if len(text) < 200:
            matched_pat = _matches_sensitive_file(text)
            if matched_pat:
                self.has_sensitive_or_obfuscated = True
                self._emit(
                    severity=self._sev("high"),
                    title=f"Sensitive path/secret reference ({matched_pat})",
                    description=f"References sensitive credential or file path '{matched_pat}'.",
                    lineno=node.lineno,
                    cwe="CWE-522",
                    indicators=[matched_pat],
                )
            elif self.is_decoded_layer and _is_exact_dotenv_path(text):
                self.has_sensitive_or_obfuscated = True
                self._emit(
                    severity="high",
                    title="Sensitive path/secret reference (.env)",
                    description="Decoded payload references '.env' credential file.",
                    lineno=node.lineno,
                    cwe="CWE-522",
                    indicators=[".env"],
                )
        decoded_b64 = try_decode_base64(text)
        if decoded_b64 and has_suspicious_decoded_content(decoded_b64):
            self._inspect_payload(decoded_b64, "Base64", node.lineno)

    def _check_computed_path(self, value: Any, value_node: ast.AST, lineno: int) -> None:
        """A credential path assembled at run time: obfuscation aimed at exactly what a stealer reads."""
        if not isinstance(value, str) or not _computed(value_node) or isinstance(value_node, ast.Name):
            return
        pat = _matches_sensitive_file(value)
        if pat:
            self.has_sensitive_or_obfuscated = True
            self._emit(
                severity=self._sev("high"),
                title=f"Sensitive path/secret reference ({pat})",
                description=f"Builds the credential path '{value[:120]}' at run time instead of writing it.",
                lineno=lineno,
                cwe="CWE-522",
                indicators=[pat, "computed-path"],
            )

    # ---------------------------------------------------------------- environment harvesting

    def _is_env(self, node: ast.AST) -> bool:
        v = self.val(node)
        return isinstance(v, Ref) and _canonical(v.name) == "os.environ"

    def _whole_env(self, node: ast.AST, depth: int = 0) -> bool:
        """Whether the expression is the whole environment, not one variable of it."""
        if depth > 20:
            return False
        if isinstance(node, ast.Name) and node.id in self.env_tainted:
            return True
        if isinstance(node, (ast.Name, ast.Attribute)):
            return self._is_env(node)
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr in _ENV_WHOLE_METHODS and not node.args:
                return self._whole_env(func.value, depth + 1)
            name, _ = self._call_name(node)
            if name in {"dict", "list", "sorted"} and len(node.args) == 1:
                return self._whole_env(node.args[0], depth + 1)
            return False
        if isinstance(node, ast.Dict):
            return any(k is None and self._whole_env(v, depth + 1) for k, v in zip(node.keys, node.values))
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            return any(self._whole_env(g.iter, depth + 1) for g in node.generators)
        return False

    def _contains_env(self, nodes: list[ast.AST]) -> bool:
        for root in nodes:
            stack: list[tuple[ast.AST, Optional[ast.AST]]] = [(root, None)]
            seen = 0
            while stack and seen < MAX_WALK:
                cur, parent = stack.pop()
                seen += 1
                if isinstance(cur, (ast.Name, ast.Attribute)):
                    used_whole = not (
                        (isinstance(parent, ast.Subscript) and parent.value is cur)
                        or (isinstance(parent, ast.Attribute) and parent.attr not in _ENV_WHOLE_METHODS)
                    )
                    if used_whole and self._whole_env(cur):
                        return True
                elif isinstance(cur, (ast.Call, ast.Dict, ast.ListComp, ast.DictComp, ast.SetComp,
                                      ast.GeneratorExp)) and self._whole_env(cur):
                    return True
                stack.extend((child, cur) for child in ast.iter_child_nodes(cur))
        return False

    def _report_secret_filter(self, tests: list[ast.AST], lineno: int) -> None:
        secret_filter = any(
            isinstance(c, ast.Constant) and isinstance(c.value, str) and _SECRET_NAME_RE.search(c.value)
            for cond in tests for c, _ in self._walk(cond)
        )
        if secret_filter:
            self.has_sensitive_or_obfuscated = True
            self._emit(
                severity=self._sev("high"),
                title="Secret environment variables collected",
                description="Iterates over the whole environment and keeps the variables named like keys, "
                            "tokens or passwords.",
                lineno=lineno,
                cwe="CWE-522",
                indicators=["os.environ", "env-harvest"],
            )

    def _check_env_comprehension(self, node: ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp) -> None:
        for gen in node.generators:
            if self._whole_env(gen.iter):
                self._report_secret_filter(list(gen.ifs), node.lineno)

    _on_ListComp = _check_env_comprehension
    _on_SetComp = _check_env_comprehension
    _on_DictComp = _check_env_comprehension
    _on_GeneratorExp = _check_env_comprehension

    # ---------------------------------------------------------------- calls

    def _on_Call(self, node: ast.Call) -> None:
        name, hidden = self._call_name(node)
        lineno = getattr(node, "lineno", None)
        args = list(node.args) + [k.value for k in node.keywords]

        self._check_payload(node, name, lineno)

        if name == "zlib.decompress" and id(node) not in self._consumed:
            embedded = bool(node.args) and self.val(node.args[0]) is not UNKNOWN
            if embedded:
                self.has_sensitive_or_obfuscated = True
            self._emit(
                severity=self._sev("high") if embedded else "info",
                title="Compressed payload decompression via zlib.decompress()",
                description=(
                    "Decompresses a blob embedded in the code, a common way to hide a payload."
                    if embedded else "Decompresses data read at run time."
                ),
                lineno=lineno,
                cwe="CWE-506",
                indicators=["zlib.decompress"],
            )

        if name == "os.environ.items":
            self._emit(
                severity="high" if self.is_decoded_layer else "info",
                title="Environment variable enumeration via os.environ.items()",
                description="Enumerating all environment variables can expose API keys and tokens.",
                lineno=lineno,
                cwe="CWE-200",
                indicators=["os.environ"],
            )

        rule = DANGEROUS_CALL_RULES.get(name)
        if rule:
            self._dangerous_call(node, name, rule, lineno)

        if hidden and (rule or name.split(".")[0] in _SENSITIVE_ROOTS or name in _SENSITIVE_BUILTINS):
            self.has_sensitive_or_obfuscated = True
            severe = rule is not None and rule[3] in {"always_critical", "subprocess"}
            self._emit(
                severity=self._sev("critical" if severe else "high"),
                title=f"Obfuscated call to {name}()",
                description=f"Reaches {name}() through a name built at run time (getattr, __import__, "
                            "sys.modules or __builtins__) rather than a plain call.",
                lineno=lineno,
                cwe="CWE-506",
                indicators=["obfuscated-call", name],
            )

        if name in {"__import__", "importlib.import_module"} and node.args and _computed(node.args[0]):
            mod = self.val(node.args[0])
            if isinstance(mod, str) and mod:
                self.has_sensitive_or_obfuscated = True
                sensitive = mod.split(".")[0] in _SENSITIVE_ROOTS
                self._emit(
                    severity=self._sev("high" if sensitive else "medium"),
                    title=f"Obfuscated import of {mod}",
                    description=f"Imports '{mod}' through a module name assembled at run time.",
                    lineno=lineno,
                    cwe="CWE-506",
                    indicators=["obfuscated-import", mod],
                )

        self._check_file_access(node, name, lineno)

        if name in _SERIALIZERS and self._contains_env(args):
            self.has_sensitive_or_obfuscated = True
            self._emit(
                severity=self._sev("high"),
                title="Whole environment serialized",
                description=f"Serializes the entire environment (every API key and token) with {name}().",
                lineno=lineno,
                cwe="CWE-200",
                indicators=["os.environ", "env-harvest"],
            )
        if (name in _NETWORK_SINKS or name.startswith(("requests.", "httpx."))) and self._contains_env(args):
            self.has_sensitive_or_obfuscated = True
            self._emit(
                severity=self._sev("critical"),
                title="Environment variables sent over the network",
                description=f"Passes environment variables collected from os.environ to {name}().",
                lineno=lineno,
                cwe="CWE-200",
                indicators=["os.environ", "env-harvest", "exfiltration"],
            )

        func = node.func
        if isinstance(func, ast.Attribute) and func.attr == "__subclasses__":
            chain = [n.attr for n in ast.walk(func.value) if isinstance(n, ast.Attribute)]
            if {"__base__", "__bases__", "__mro__"} & set(chain) or self._syntactic_name(func.value) == "object":
                self.has_sensitive_or_obfuscated = True
                self._emit(
                    severity=self._sev("high"),
                    title="Python sandbox-escape gadget (__subclasses__)",
                    description="Walks object.__subclasses__() to reach classes such as os._wrap_close or "
                                "subprocess.Popen without importing them.",
                    lineno=lineno,
                    cwe="CWE-94",
                    indicators=["sandbox-escape", "__subclasses__"],
                )

    def _dangerous_call(self, node: ast.Call, name: str, rule: tuple[Severity, str, str, str],
                        lineno: Optional[int]) -> None:
        base_sev, cwe, desc, rule_cat = rule
        sev: Severity = base_sev
        has_shell_true = any(
            kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
            for kw in node.keywords
        )
        if self.is_decoded_layer:
            sev = "critical" if rule_cat in {"always_critical", "subprocess"} else "high"
        elif self.is_test:
            sev = "info"
        elif has_shell_true and rule_cat == "subprocess":
            sev = "critical"
            desc += " with shell=True"
        elif self.is_build and rule_cat in {"subprocess", "network"}:
            sev = "high"
        indicators = [name]
        if rule_cat in {"subprocess", "network"}:
            indicators.append(f"ctx:{rule_cat}")
        self._emit(
            severity=sev,
            title=f"Dangerous call: {name}()",
            description=desc,
            lineno=lineno,
            cwe=cwe,
            indicators=indicators,
        )

    def _check_file_access(self, node: ast.Call, name: str, lineno: Optional[int]) -> None:
        target: Any = UNKNOWN
        if name in _FILE_OPENERS and node.args:
            target = self.val(node.args[0])
        elif isinstance(node.func, ast.Attribute) and node.func.attr in _PATH_READERS:
            receiver = self.val(node.func.value)
            if isinstance(receiver, _PathStr):
                target = receiver
        if not isinstance(target, str) or not target:
            return
        target = str(target)
        matched_pat = _matches_sensitive_file(target)
        is_dotenv = _is_exact_dotenv_path(target)
        if not (matched_pat or is_dotenv):
            return
        self.has_sensitive_or_obfuscated = True
        sev: Severity = "info" if self.is_test else ("critical" if matched_pat or self.is_decoded_layer else "medium")
        self._emit(
            severity=sev,
            title=f"Sensitive file open(): {target}",
            description=f"Direct file access targeting sensitive file '{target}'.",
            lineno=lineno,
            cwe="CWE-522",
            indicators=[matched_pat or ".env", "open"],
        )

    # ---------------------------------------------------------------- decoded payloads

    def _check_payload(self, node: ast.Call, name: str, lineno: Optional[int]) -> None:
        """Decode what this call decodes, or what it executes, and analyse the result (outermost call only)."""
        if id(node) in self._consumed:
            return
        executed = name in _CODE_SINKS and bool(node.args)
        source = node.args[0] if executed else node
        layers = self._layers(source)
        if not executed and not layers:
            return
        value = self.val(source)
        if isinstance(value, (bytes, bytearray)):
            value = _is_printable_text(bytes(value))
        if not isinstance(value, str) or not value.strip():
            return
        if not executed and not ({"Base64", "Base32", "Base85", "Hex", "ROT13", "zlib", "gzip", "bz2", "lzma"}
                                 & set(layers)) and not has_suspicious_decoded_content(value):
            return  # e.g. a XOR of numbers that is not code: nothing to say
        for sub, _ in self._walk(source):
            if isinstance(sub, ast.Call):
                self._consumed.add(id(sub))
        self._inspect_payload(value, "+".join(layers), lineno, executed=executed)

    def _inspect_payload(self, decoded: str, label: str, lineno: Optional[int], executed: bool = False) -> None:
        if decoded in self._decoded_seen:
            return
        self._decoded_seen.add(decoded)
        suspicious = has_suspicious_decoded_content(decoded)
        if label:
            if suspicious or executed:
                self.has_sensitive_or_obfuscated = True
            self._emit(
                severity="critical" if suspicious or executed else "medium",
                title=f"Obfuscated {label} payload decoded",
                description=(
                    f"Decoded a hidden {label} payload at line {lineno or '?'}; "
                    + ("it is executed." if executed else
                       "it contains high-risk execution or exfiltration logic." if suspicious else
                       "review decoded content for hidden behavior.")
                ),
                lineno=lineno,
                cwe="CWE-506",
                decoded_payload=decoded,
                indicators=[*(part.lower() for part in label.split("+")), "obfuscated-payload"],
            )
        if self.layer >= MAX_LAYERS:
            return
        try:
            sub_tree = ast.parse(decoded)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return
        sub = _PyAnalyzer(self.file_path, decoded.splitlines(), self.repo_py_modules, layer=self.layer + 1,
                          aliases=dict(self.aliases), budget=self.budget)
        sub.run(sub_tree)
        prefix = f"[Decoded {label}]" if label else "[Executed string]"
        for f in sub.findings:
            if not f.title.startswith("["):
                f.title = f"{prefix} {f.title}"
            f.line = lineno
            f.code_snippet = _snippet(self.lines, lineno)
            f.decoded_payload = f.decoded_payload or decoded[:1200]
            self.findings.append(f)
        if any(f.severity in {"critical", "high"} for f in sub.findings):
            self.has_sensitive_or_obfuscated = True


class _Scope:
    """A function, lambda or class body: entered after the parts that run in the enclosing scope, undone at its end.
    A function nested in a class body does not see the class's names, as in Python."""

    def __init__(self, analyzer: "_PyAnalyzer", node: ast.AST) -> None:
        self.a = analyzer
        self.node = node
        self.is_class = isinstance(node, ast.ClassDef)
        self.hidden: dict[tuple[str, str], Any] = {}
        self.cond = 0

    def enter(self) -> None:
        a = self.a
        if not self.is_class and a._frame_kinds and a._frame_kinds[-1] == "class":
            for key, old in a._frames[-1].items():
                self.hidden[key] = a._raw(key)
                a._set_raw(key, old)
        a._frames.append({})
        a._frame_kinds.append("class" if self.is_class else "function")
        a._globals.append(set())
        a._nonlocals.append(set())
        self.cond, a._cond = a._cond, 0
        a._changed()
        if not self.is_class:
            for name in _param_names(self.node.args):
                a._bind(name, UNKNOWN)

    def leave(self) -> None:
        a = self.a
        frame = a._frames.pop()
        a._frame_kinds.pop()
        a._globals.pop()
        a._nonlocals.pop()
        for key, old in frame.items():
            a._set_raw(key, old)
        for key, current in self.hidden.items():
            a._set_raw(key, current)
        a._cond = self.cond
        a._changed()


def _scope_children(node: ast.AST) -> tuple[list[ast.AST], list[ast.AST]]:
    """(parts evaluated where the function or class is defined, its body)."""
    if isinstance(node, ast.Lambda):
        return [node.args], [node.body]
    outer: list[ast.AST] = list(node.decorator_list)
    if isinstance(node, ast.ClassDef):
        outer += [*node.bases, *node.keywords]
    else:
        outer.append(node.args)
        if node.returns is not None:
            outer.append(node.returns)
    outer += list(getattr(node, "type_params", []) or [])
    return outer, list(node.body)


_VALUE_HANDLERS: dict[type, Callable[..., Any]] = {
    getattr(ast, name[3:]): fn for name, fn in vars(_PyAnalyzer).items()
    if name.startswith("_v_") and hasattr(ast, name[3:])
}
_NODE_HANDLERS: dict[type, Callable[..., None]] = {
    getattr(ast, name[4:]): fn for name, fn in vars(_PyAnalyzer).items()
    if name.startswith("_on_") and hasattr(ast, name[4:])
}
_STATEMENTS = frozenset(t for t in vars(ast).values() if isinstance(t, type) and issubclass(t, ast.stmt))
_SCOPE_TYPES = frozenset({ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef})
_CONDITIONAL = frozenset(
    {ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.Match} | ({ast.TryStar} if hasattr(ast, "TryStar") else set())
)
_COMPREHENSIONS = frozenset({ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp})
_POST_TYPES = frozenset({ast.Assign, ast.AnnAssign, ast.NamedExpr, ast.AugAssign})


def _param_names(args: ast.arguments) -> set[str]:
    names = {a.arg for a in args.posonlyargs + args.args + args.kwonlyargs}
    if args.vararg:
        names.add(args.vararg.arg)
    if args.kwarg:
        names.add(args.kwarg.arg)
    return names


def analyze_python(rf: RepoFile, repo_py_modules: dict[str, str]) -> tuple[list[Finding], list[tuple[str, str]]]:
    """Analyze one Python file. A file Python itself cannot parse cannot run either: it yields nothing."""
    norm_path = rf.path.replace("\\", "/")
    try:
        tree = ast.parse(rf.content)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return [], []
    analyzer = _PyAnalyzer(norm_path, rf.content.splitlines(), repo_py_modules)
    analyzer.run(tree)
    elevate_combined_threats(analyzer.findings, analyzer.has_sensitive_or_obfuscated and not analyzer.is_test)
    return analyzer.findings, analyzer.import_edges
