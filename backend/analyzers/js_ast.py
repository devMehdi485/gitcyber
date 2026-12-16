"""Layer 1 for JavaScript and TypeScript: a real syntax tree (Tree-sitter) instead of line regexes.

What the tree buys over the old line scanner:
- comments, strings and multi-line calls are told apart for real;
- module bindings are followed (`const r = require(m)`, `import { exec as e } from "node:child_process"`,
  destructuring, re-aliasing), so a call is judged by what it really calls;
- string expressions are folded the way the Python layer does it: concatenation, templates,
  escapes, `[..].join()`, `split("").reverse().join("")`, `String.fromCharCode`, `atob`,
  `Buffer.from(.., "base64" | "hex")`, `path.join(os.homedir(), ..)`, constant variables;
- computed member access (`fs["read" + "FileSync"]`, `globalThis["ev" + "al"]`, `(0, eval)`) resolves
  to the API it reaches, and the obfuscation itself becomes evidence.

The analysis is static and bounded: no code runs, folding stops at a fixed depth and string size,
and anything it cannot resolve is left alone (the sandbox and the AI review take over there).
If Tree-sitter is not installed, `analyze_js_ts` returns None and the caller falls back to the
line scanner.
"""

from __future__ import annotations

import base64
import binascii
import posixpath
import re
import time
import urllib.parse
from typing import Optional, Union

from backend.models import Finding, RepoFile, Severity

try:  # optional dependency: the regex scanner remains the fallback
    import tree_sitter as _ts
    import tree_sitter_javascript as _ts_js
    import tree_sitter_typescript as _ts_ts

    _LANGS = {
        "javascript": _ts.Language(_ts_js.language()),
        "typescript": _ts.Language(_ts_ts.language_typescript()),
        "tsx": _ts.Language(_ts_ts.language_tsx()),
    }
except Exception:  # pragma: no cover - exercised only where the wheels are missing
    _LANGS = {}

MAX_SOURCE_CHARS = 2_000_000
MAX_DEPTH = 40              # expression nesting followed while folding
MAX_STEPS = 500_000         # values and references resolved for a file, decoded layers included
MAX_FILE_SECONDS = 3.0      # wall-clock time for the same
SHALLOW_DEPTH = 2           # nesting still followed past the budget: `eval`, `require("x")`, `child_process.exec`
MAX_STRING = 100_000        # longest folded string kept
MAX_DECODE_LAYERS = 2       # decoded payloads analyzed recursively

Value = Union[str, int, list, bytes]

_SENSITIVE_MODULES = {"child_process", "fs", "net", "http", "https", "http2", "dns", "dgram", "tls", "vm",
                      "os", "worker_threads", "module", "process", "inspector"}
# Modules whose API, reached through computed names, is evidence of hiding something.
_OBF_API_ROOTS = {"child_process", "fs", "fs.promises", "net", "http", "https", "http2", "dns", "dgram", "tls",
                  "vm", "worker_threads", "inspector"}
_API_NAME_RE = re.compile(r"^[A-Za-z_$][\w$]*$")
_FUNCTIONS = {"function_declaration", "function_expression", "function", "arrow_function", "method_definition",
              "generator_function_declaration", "generator_function"}
_CODE_EXEC = {"eval", "Function", "vm.runInNewContext", "vm.runInThisContext", "vm.runInContext",
              "vm.compileFunction", "vm.Script", "vm.SourceTextModule", "process.mainModule._compile",
              "module._compile"}
_CP_METHODS = {"exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync", "fork"}
_FS_READ = {"readFile", "readFileSync", "createReadStream", "open", "openSync", "readFileAsync"}
_NET_ROOTS = {"http", "https", "http2", "net", "tls", "dgram", "dns", "axios", "got", "node-fetch", "undici"}
_NET_GLOBALS = {"fetch", "XMLHttpRequest", "WebSocket", "navigator.sendBeacon"}
_GLOBAL_OBJECTS = {"globalThis", "global", "window", "self"}
_NATIVE = {"process.binding", "process._linkedBinding", "process.dlopen"}
_REQUIRE = {"require", "module.require", "process.mainModule.require", "import"}
_SECRET_BASENAMES = {".env", ".npmrc", ".git-credentials", ".netrc", ".pypirc", "id_rsa", "id_ed25519",
                     "id_ecdsa", "id_dsa", "credentials", "shadow"}
_DOTENV_TEMPLATES = (".example", ".sample", ".template", ".dist", ".defaults")
_LITERAL_SECRET_RE = re.compile(
    r"\.ssh[/\\]+id_(?:rsa|ed25519|ecdsa|dsa)\b|\.aws[/\\]+credentials\b|\.kube[/\\]+config\b|/etc/shadow\b"
)
_SHELL_EXFIL_RE = re.compile(
    r"curl\s|wget\s|bash\s+-c|sh\s+-c|\|\s*(?:sh|bash)\b|/dev/tcp/|\bnc\s|powershell|base64|id_rsa"
    r"|(?:^|[\s'\"/])\.env\b",
    re.IGNORECASE,
)
_B64_RE = re.compile(r"^[A-Za-z0-9+/_-]{24,}={0,2}$")
_HEX_RE = re.compile(r"^(?:[0-9a-fA-F]{2}){12,}$")
_ESCAPE_RE = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u\{([0-9a-fA-F]{1,6})\}|u([0-9a-fA-F]{4})|([0-7]{1,3})|(\r\n|\n|\r)|(.))", re.S)
_SIMPLE_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v"}
_SUSPICIOUS_DECODED = (".env", "id_rsa", ".ssh", "child_process", "require(", "eval(", "exec(", "execSync",
                       "spawn(", "http://", "https://", "curl ", "wget ", "/bin/sh", "bash", "process.env",
                       "socket", "net.connect", "fetch(")


def available() -> bool:
    return bool(_LANGS)


def _grammar(path: str) -> str:
    lower = path.lower()
    if lower.endswith(".tsx"):
        return "tsx"
    if lower.endswith((".ts", ".mts", ".cts")):
        return "typescript"
    return "javascript"


def _unescape(raw: str) -> str:
    def one(m: re.Match) -> str:
        hx, braced, u4, octal, newline, other = m.groups()
        try:
            if hx:
                return chr(int(hx, 16))
            if braced:
                return chr(min(int(braced, 16), 0x10FFFF))
            if u4:
                return chr(int(u4, 16))
            if octal:
                return "\0" if octal == "0" else chr(int(octal, 8))
        except ValueError:
            return ""
        if newline:
            return ""
        return _SIMPLE_ESCAPES.get(other, other)

    return _ESCAPE_RE.sub(one, raw)


def _printable(data: bytes) -> Optional[str]:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text:
        return None
    printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in text)
    return text if printable / len(text) >= 0.9 else None


def _decode_blob(value: str, encoding: str) -> Optional[bytes]:
    try:
        if encoding == "hex":
            return bytes.fromhex(value) if len(value) % 2 == 0 else None
        cleaned = value.strip().replace("-", "+").replace("_", "/")
        return base64.b64decode(cleaned + "=" * (-len(cleaned) % 4), validate=True)
    except (ValueError, binascii.Error):
        return None


def _suspicious(decoded: str) -> bool:
    lower = decoded.lower()
    return any(marker in lower for marker in _SUSPICIOUS_DECODED)


def _secret_target(path: str) -> Optional[str]:
    """The kind of secret a resolved file path points at, if any."""
    norm = path.replace("\\", "/").strip()
    if not norm:
        return None
    base = norm.rstrip("/").rsplit("/", 1)[-1].lower()
    if base == ".env" or (base.startswith(".env.") and not base.endswith(_DOTENV_TEMPLATES)):
        return ".env"
    lower = norm.lower()
    for marker in (".ssh/", ".aws/credentials", ".kube/config", "/etc/shadow", "/etc/passwd"):
        if marker in lower:
            return marker.strip("/")
    if base in _SECRET_BASENAMES - {"credentials", "shadow"}:
        return base
    return None


class _Budget:
    """Work spent resolving one file. Each call node resolves its callee and arguments down to MAX_DEPTH, so a chain
    of 75 000 calls (`f()()()…`, tagged templates, `f(f(f(…)))`) costs 40 times its length: seconds per file. Past
    the budget, nesting is followed SHALLOW_DEPTH levels only and the file is reported as not fully analyzed."""

    def __init__(self) -> None:
        self.steps = 0
        self.deadline = time.monotonic() + MAX_FILE_SECONDS
        self.line: Optional[int] = None  # where the budget ran out


class _Analyzer:
    def __init__(self, rf: RepoFile, source: str, repo_paths: set[str], layer: int = 0,
                 outer_line: Optional[int] = None, outer_lines: Optional[list[str]] = None,
                 budget: Optional[_Budget] = None) -> None:
        self.budget = budget or _Budget()
        self.path = rf.path.replace("\\", "/")
        self.rf = rf
        self.source = source
        self.lines = source.splitlines()
        self.repo_paths = repo_paths
        self.layer = layer
        self.outer_line = outer_line
        self.outer_lines = outer_lines
        self.is_test = _is_test(self.path) and layer == 0
        self.is_build = _is_build(self.path)
        self.consts: dict[str, Value] = {}
        self.aliases: dict[str, tuple[str, bool]] = {}   # local name -> (canonical ref, reached by obfuscation)
        self.findings: list[Finding] = []
        self.edges: list[tuple[str, str]] = []
        self.net_calls: list[tuple[str, int]] = []
        self.cp_calls: list[tuple[str, int, str]] = []
        self.context = layer > 0   # secrets read, env harvested or obfuscation seen in this file
        self._seen: set[tuple[str, int]] = set()
        self._decoded_seen: set[str] = set()
        self._eval_bodies: list[tuple[str, object]] = []  # analyzed after the walk, see finish()
        self.literal_vars: set[str] = set()  # variables holding a plain string literal

    # --- output ------------------------------------------------------------------------------

    def line_of(self, node) -> int:
        return self.outer_line if self.outer_line is not None else node.start_point[0] + 1

    def depth_limit(self, node) -> int:
        """How deep this value or reference may still be followed; counts the step against the budget."""
        budget = self.budget
        budget.steps += 1
        if budget.line is None and (
            budget.steps > MAX_STEPS or (not budget.steps & 4095 and time.monotonic() > budget.deadline)
        ):
            budget.line = self.line_of(node)
        return MAX_DEPTH if budget.line is None else SHALLOW_DEPTH

    def emit(self, severity: Severity, title: str, description: str, node, cwe: str,
             indicators: list[str], decoded: Optional[str] = None) -> None:
        line = self.line_of(node)
        if (title, line) in self._seen:
            return
        self._seen.add((title, line))
        if self.is_test and severity in ("critical", "high", "medium"):
            severity = "info"
        lines = self.outer_lines if self.outer_lines is not None else self.lines
        snippet = lines[line - 1].strip()[:300] if 0 < line <= len(lines) else None
        self.findings.append(Finding(
            id=f"js-{self.path}-{line}-{len(self.findings) + 1}",
            layer="static_ast",
            severity=severity,
            title=title,
            description=description,
            file_path=self.path,
            line=line,
            code_snippet=snippet,
            decoded_payload=decoded[:1200] if decoded else None,
            cwe=cwe,
            indicators=indicators,
        ))

    # --- folding -----------------------------------------------------------------------------

    def text(self, node) -> str:
        return node.text.decode("utf-8", errors="replace")

    def string_value(self, node) -> tuple[str, bool]:
        """Value of a string or template literal, and whether escapes were used to hide letters."""
        parts: list[str] = []
        hidden = False
        for child in node.children:
            if child.type == "string_fragment":
                parts.append(self.text(child))
            elif child.type == "escape_sequence":
                raw = self.text(child)
                decoded = _unescape(raw)
                if raw[:2] in ("\\x", "\\u") and decoded.isalnum():
                    hidden = True
                parts.append(decoded)
            elif child.type == "template_substitution":
                inner = next((c for c in child.named_children), None)
                value = self.value(inner, 1) if inner is not None else None
                if not isinstance(value, (str, int)):
                    return "", hidden  # unresolved substitution: caller treats as unknown
                parts.append(str(value))
        return "".join(parts), hidden

    def value(self, node, depth: int = 0) -> Optional[Value]:
        if node is None or depth > self.depth_limit(node):
            return None
        t = node.type
        if t == "string":
            return self.string_value(node)[0]
        if t == "template_string":
            if any(c.type == "template_substitution" for c in node.children):
                for sub in (c for c in node.children if c.type == "template_substitution"):
                    inner = next(iter(sub.named_children), None)
                    if not isinstance(self.value(inner, depth + 1), (str, int)):
                        return None
            return self.string_value(node)[0]
        if t == "number":
            try:
                return int(self.text(node), 0)
            except ValueError:
                return None
        if t == "identifier":
            name = self.text(node)
            if name in self.consts:
                return self.consts[name]
            return "." if name == "__dirname" else None
        if t in ("parenthesized_expression", "as_expression", "type_assertion", "non_null_expression",
                 "satisfies_expression"):
            inner = [c for c in node.named_children if c.type not in ("type_arguments", "predefined_type",
                                                                    "type_identifier", "generic_type")]
            return self.value(inner[-1], depth + 1) if inner else None
        if t == "sequence_expression":
            return self.value(node.named_children[-1], depth + 1) if node.named_children else None
        if t == "binary_expression":
            return self.binary(node, depth)
        if t == "array":
            items: list = []
            if node.named_child_count > 20_000:
                return None
            for child in node.named_children:
                if child.type == "spread_element":
                    inner = self.value(next(iter(child.named_children), None), depth + 1)
                    if not isinstance(inner, list):
                        return None
                    items.extend(inner)
                    continue
                v = self.value(child, depth + 1)
                if not isinstance(v, (str, int)):
                    return None
                items.append(v)
            return items
        if t == "member_expression":
            ref, _ = self.ref(node, depth + 1)
            if ref in ("process.env.HOME", "process.env.USERPROFILE"):
                return "~"
            return None
        if t == "call_expression":
            return self.call_value(node, depth)
        return None

    def binary(self, node, depth: int) -> Optional[Value]:
        # Flatten left-leaning `a + b + c ...` chains iteratively: no recursion per operand.
        operands = []
        cur = node
        while cur.type == "binary_expression" and self.operator(cur) == "+":
            operands.append(cur.child_by_field_name("right"))
            cur = cur.child_by_field_name("left")
            if len(operands) > 5_000:
                return None
        if not operands:
            left = self.value(node.child_by_field_name("left"), depth + 1)
            right = self.value(node.child_by_field_name("right"), depth + 1)
            op = self.operator(node)
            if isinstance(left, int) and isinstance(right, int):
                return {"^": left ^ right, "-": left - right, "|": left | right, "&": left & right,
                        "*": left * right if abs(left * right) < 1 << 32 else None}.get(op)
            return None
        operands.append(cur)
        values = [self.value(n, depth + 1) for n in reversed(operands)]
        if any(not isinstance(v, (str, int)) for v in values):
            return None
        if all(isinstance(v, int) for v in values):
            return sum(values)
        out = "".join(str(v) for v in values)
        return out if len(out) <= MAX_STRING else None

    def operator(self, node) -> str:
        op = node.child_by_field_name("operator")
        return self.text(op) if op is not None else ""

    def args(self, node, depth: int) -> Optional[list]:
        args_node = node.child_by_field_name("arguments")
        if args_node is None:
            return []
        out: list = []
        for child in args_node.named_children:
            if child.type == "spread_element":
                inner = self.value(next(iter(child.named_children), None), depth + 1)
                if not isinstance(inner, list):
                    return None
                out.extend(inner)
            else:
                out.append(self.value(child, depth + 1))
        return out

    def call_value(self, node, depth: int) -> Optional[Value]:
        fn = node.child_by_field_name("function")
        if fn is None:
            return None
        args = self.args(node, depth)
        if args is None:
            return None
        ref, _ = self.ref(fn, depth + 1)
        if ref in ("String.fromCharCode", "String.fromCodePoint"):
            if all(isinstance(a, int) and 0 <= a <= 0x10FFFF for a in args):
                return "".join(chr(a) for a in args)
            return None
        if ref == "os.homedir":
            return "~"
        if ref in ("path.join", "path.resolve", "path.posix.join", "path.posix.resolve"):
            return posixpath.join(*args) if args and all(isinstance(a, str) for a in args) else None
        if ref == "atob" and len(args) == 1 and isinstance(args[0], str):
            data = _decode_blob(args[0], "base64")
            return data.decode("latin-1") if data is not None else None
        if ref in ("decodeURIComponent", "decodeURI", "unescape") and len(args) == 1 and isinstance(args[0], str):
            return urllib.parse.unquote(args[0])
        if ref == "Buffer.from" and args:
            first = args[0]
            if isinstance(first, list) and all(isinstance(b, int) and 0 <= b < 256 for b in first):
                return bytes(first)
            if isinstance(first, str):
                enc = args[1] if len(args) > 1 else "utf8"
                if enc in ("base64", "base64url", "hex"):
                    return _decode_blob(first, "hex" if enc == "hex" else "base64")
                if enc in ("utf8", "utf-8", "latin1", "binary", "ascii"):
                    return first.encode("utf-8", errors="ignore")
            return None
        if fn.type != "member_expression":
            return None
        receiver = self.value(fn.child_by_field_name("object"), depth + 1)
        method = self.text(fn.child_by_field_name("property"))
        return self.method(receiver, method, args, node, depth)

    def method(self, receiver: Optional[Value], method: str, args: list, node, depth: int) -> Optional[Value]:
        if isinstance(receiver, bytes):
            if method == "toString":
                return receiver.decode("utf-8", errors="replace")
            return None
        if isinstance(receiver, str):
            if method == "split" and len(args) == 1 and isinstance(args[0], str):
                return list(receiver) if args[0] == "" else receiver.split(args[0])
            if method == "concat" and all(isinstance(a, (str, int)) for a in args):
                out = receiver + "".join(str(a) for a in args)
                return out if len(out) <= MAX_STRING else None
            if method in ("toLowerCase", "toUpperCase", "trim") and not args:
                return {"toLowerCase": receiver.lower, "toUpperCase": receiver.upper, "trim": receiver.strip}[method]()
            if method in ("replace", "replaceAll") and len(args) == 2 and all(isinstance(a, str) for a in args):
                return receiver.replace(args[0], args[1], 1 if method == "replace" else -1)
            if method in ("slice", "substring") and 1 <= len(args) <= 2 and all(isinstance(a, int) for a in args):
                return receiver[args[0]: args[1] if len(args) == 2 else None]
            if method == "repeat" and len(args) == 1 and isinstance(args[0], int) and 0 <= args[0] * len(receiver) <= MAX_STRING:
                return receiver * args[0]
            if method == "charCodeAt" and len(args) <= 1:
                i = args[0] if args else 0
                return ord(receiver[i]) if isinstance(i, int) and 0 <= i < len(receiver) else None
            return None
        if isinstance(receiver, list):
            if method == "join" and len(args) <= 1:
                sep = args[0] if args else ","
                if not isinstance(sep, str):
                    return None
                out = sep.join(str(x) for x in receiver)
                return out if len(out) <= MAX_STRING else None
            if method == "reverse" and not args:
                return list(reversed(receiver))
            if method == "concat" and all(isinstance(a, list) for a in args):
                return receiver + [x for a in args for x in a]
            if method == "map" and len(args) == 1:
                return self.map_list(receiver, node, depth)
            return None
        return None

    def map_list(self, items: list, node, depth: int) -> Optional[list]:
        """`.map(String.fromCharCode)` and `.map(c => String.fromCharCode(c ^ K))`-style decoders."""
        args_node = node.child_by_field_name("arguments")
        fn = args_node.named_children[0] if args_node is not None and args_node.named_children else None
        if fn is None:
            return None
        if fn.type == "member_expression" and self.ref(fn, depth + 1)[0] == "String.fromCharCode":
            return [chr(x) for x in items] if all(isinstance(x, int) and 0 <= x <= 0x10FFFF for x in items) else None
        if fn.type != "arrow_function":
            return None
        param = fn.child_by_field_name("parameter")
        if param is None:
            params = fn.child_by_field_name("parameters")
            names = [c for c in (params.named_children if params is not None else []) if c.type in ("identifier", "required_parameter")]
            if len(names) != 1:
                return None
            param = names[0] if names[0].type == "identifier" else names[0].child_by_field_name("pattern")
        body = fn.child_by_field_name("body")
        if param is None or body is None or body.type == "statement_block":
            return None
        name = self.text(param)
        saved = self.consts.get(name, _MISSING)
        out = []
        try:
            for item in items:
                self.consts[name] = item
                v = self.value(body, depth + 1)
                if not isinstance(v, (str, int)):
                    return None
                out.append(v)
        finally:
            if saved is _MISSING:
                self.consts.pop(name, None)
            else:
                self.consts[name] = saved
        return out

    # --- references --------------------------------------------------------------------------

    def ref(self, node, depth: int = 0) -> tuple[Optional[str], bool]:
        """Canonical name of what an expression refers to (`fs.readFileSync`, `child_process.exec`,
        `eval`), and whether it was reached through computed names."""
        if node is None or depth > self.depth_limit(node):
            return None, False
        t = node.type
        if t == "identifier":
            name = self.text(node)
            return self.aliases.get(name, (name, False))
        if t in ("parenthesized_expression", "as_expression", "type_assertion", "non_null_expression",
                 "await_expression", "satisfies_expression"):
            inner = [c for c in node.named_children if c.type not in ("type_arguments", "predefined_type",
                                                                    "type_identifier", "generic_type")]
            return self.ref(inner[-1], depth + 1) if inner else (None, False)
        if t == "sequence_expression":  # (0, eval)(...): an indirect call
            if node.named_children:
                ref, obf = self.ref(node.named_children[-1], depth + 1)
                return ref, obf or ref in _CODE_EXEC
            return None, False
        if t == "member_expression":
            base, obf = self.ref(node.child_by_field_name("object"), depth + 1)
            prop = node.child_by_field_name("property")
            if base is None or prop is None:
                return None, obf
            name = self.text(prop)
            return (name if base in _GLOBAL_OBJECTS else f"{base}.{name}"), obf
        if t == "subscript_expression":
            base, obf = self.ref(node.child_by_field_name("object"), depth + 1)
            key = self.value(node.child_by_field_name("index"), depth + 1)
            if base is None:
                return None, obf
            if not isinstance(key, str):
                return f"{base}.[computed]", True
            return (key if base in _GLOBAL_OBJECTS else f"{base}.{key}"), True
        if t == "call_expression":
            fn = node.child_by_field_name("function")
            fname, fobf = (("import", False) if fn is not None and fn.type == "import" else self.ref(fn, depth + 1))
            if fname in _REQUIRE:
                module, obf = self.module_of(node, depth)
                return (module, obf or fobf) if module else (None, False)
            if fname and fname.endswith("constructor.constructor"):
                return "Function", True
            return None, False
        return None, False

    def module_of(self, call, depth: int) -> tuple[Optional[str], bool]:
        args_node = call.child_by_field_name("arguments")
        first = args_node.named_children[0] if args_node is not None and args_node.named_children else None
        if first is None:
            return None, False
        if first.type == "string":
            name, hidden = self.string_value(first)
            obf = hidden
        elif first.type == "identifier" and self.text(first) in self.literal_vars:
            value = self.consts.get(self.text(first))
            name, obf = (value, False) if isinstance(value, str) else (None, False)
        else:
            value = self.value(first, depth + 1)
            name, obf = (value, True) if isinstance(value, str) else (None, True)
        if not name:
            return None, obf
        return _normalize_module(name), obf

    # --- traversal ---------------------------------------------------------------------------

    def run(self, root) -> None:
        # The parent's type travels with each node: asking Tree-sitter for a node's parent walks
        # down from the root on every call, which made deep trees quadratic.
        stack: list = [(root, "")]
        while stack:
            node, parent_type = stack.pop()
            if parent_type is None:  # end of a function: restore what its parameters shadowed
                self.restore(node)
                continue
            t = node.type
            if t == "comment":
                continue
            if t in _FUNCTIONS:
                saved = self.shadow(node)
                if saved:
                    stack.append((saved, None))
            if t == "variable_declarator":
                self.bind(node.child_by_field_name("name"), node.child_by_field_name("value"))
            elif t == "assignment_expression":
                left = node.child_by_field_name("left")
                if left is not None and left.type == "identifier":
                    self.bind(left, node.child_by_field_name("right"))
            elif t == "import_statement":
                self.on_import(node)
            elif t in ("call_expression", "new_expression"):
                self.on_call(node)
            elif t in ("string", "template_string") and parent_type not in ("import_statement", "export_statement"):
                self.on_literal(node)
            stack.extend((child, t) for child in reversed(node.children))

    def shadow(self, fn) -> list:
        names = []
        single = fn.child_by_field_name("parameter")
        if single is not None and single.type == "identifier":
            names.append(self.text(single))
        params = fn.child_by_field_name("parameters")
        for p in (params.named_children if params is not None else []):
            ident = p if p.type == "identifier" else p.child_by_field_name("pattern") or p.child_by_field_name("left")
            if ident is not None and ident.type == "identifier":
                names.append(self.text(ident))
        saved = []
        for name in names:
            if name in self.aliases or name in self.consts:
                saved.append((name, self.aliases.pop(name, None), self.consts.pop(name, _MISSING)))
        return saved

    def restore(self, saved: list) -> None:
        for name, alias, const in saved:
            if alias is not None:
                self.aliases[name] = alias
            if const is not _MISSING:
                self.consts[name] = const

    def bind(self, name_node, value_node) -> None:
        if name_node is None or value_node is None:
            return
        if name_node.type == "object_pattern":
            base, obf = self.ref(value_node)
            if base is None:
                return
            for child in name_node.named_children:
                if child.type == "shorthand_property_identifier_pattern":
                    prop = self.text(child)
                    self.aliases[prop] = (f"{base}.{prop}", obf)
                elif child.type == "pair_pattern":
                    key, val = child.child_by_field_name("key"), child.child_by_field_name("value")
                    if key is not None and val is not None and val.type == "identifier":
                        self.aliases[self.text(val)] = (f"{base}.{self.text(key).strip(chr(34) + chr(39))}", obf)
            return
        if name_node.type != "identifier":
            return
        name = self.text(name_node)
        # A new value replaces what the name held before (minified code reuses short names).
        self.aliases.pop(name, None)
        self.consts.pop(name, None)
        self.literal_vars.discard(name)
        value = self.value(value_node)
        if value_node.type == "string" and not self.string_value(value_node)[1]:
            self.literal_vars.add(name)
        if value is not None:
            self.consts[name] = value
            if isinstance(value, str):
                self.check_string(value, value_node, computed=value_node.type not in ("string", "template_string"))
        ref, obf = self.ref(value_node)
        if ref and (ref.split(".")[0] in _SENSITIVE_MODULES | _NET_ROOTS | _GLOBAL_OBJECTS
                    or ref in _CODE_EXEC or ref in _REQUIRE or ref in _NATIVE):
            self.aliases[name] = (ref, obf)

    def on_import(self, node) -> None:
        source = node.child_by_field_name("source")
        if source is None:
            return
        module_raw, hidden = self.string_value(source)
        module = _normalize_module(module_raw)
        self.link(module_raw, node)
        for clause in node.named_children:
            if clause.type == "import_require_clause":
                ident = next((c for c in clause.named_children if c.type == "identifier"), None)
                if ident is not None:
                    self.aliases[self.text(ident)] = (module, hidden)
            if clause.type != "import_clause":
                continue
            for part in clause.named_children:
                if part.type == "identifier":
                    self.aliases[self.text(part)] = (module, hidden)
                elif part.type == "namespace_import":
                    ident = next((c for c in part.named_children if c.type == "identifier"), None)
                    if ident is not None:
                        self.aliases[self.text(ident)] = (module, hidden)
                elif part.type == "named_imports":
                    for spec in part.named_children:
                        if spec.type != "import_specifier":
                            continue
                        name = spec.child_by_field_name("name")
                        alias = spec.child_by_field_name("alias") or name
                        if name is not None:
                            self.aliases[self.text(alias)] = (f"{module}.{self.text(name)}", hidden)

    def link(self, module: str, node) -> None:
        """Import edge to another file of the repository, for the graph."""
        if self.layer or not module.startswith("."):
            return
        base = posixpath.dirname(self.path)
        target = posixpath.normpath(posixpath.join(base, module))
        candidates = [target] + [target + ext for ext in (".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx")] + [
            f"{target}/index{ext}" for ext in (".js", ".ts", ".mjs")]
        for cand in candidates:
            if cand in self.repo_paths and cand != self.path:
                self.edges.append((self.path, cand))
                return

    # --- checks ------------------------------------------------------------------------------

    def on_call(self, node) -> None:
        is_new = node.type == "new_expression"
        fn = node.child_by_field_name("constructor" if is_new else "function")
        if fn is None:
            return
        if fn.type == "import":
            name, obf = "import", False
        elif self.constructor_chain(fn):
            name, obf = "Function", True  # [].constructor.constructor is the Function constructor
        else:
            name, obf = self.ref(fn)
        if not name:
            return
        root = name.split(".")[0]
        last = name.rsplit(".", 1)[-1]
        args = self.args(node, 0) or []
        str_args = [a for a in args if isinstance(a, str)]

        if name in _REQUIRE:
            self.on_require(node)
            return
        if name in _CODE_EXEC or ((name in ("setTimeout", "setInterval")) and str_args[:1] and args[0] == str_args[0]):
            # Function(a, b, body) runs its last argument; eval, setTimeout and vm their first.
            pick = args[-1] if name == "Function" and args else (args[0] if args else None)
            body = pick if isinstance(pick, str) else None
            if name == "Function" and body is not None and body.strip().rstrip(";") == "return this":
                return  # the classic globalThis polyfill
            # What runs decides: an indirect reference or a suspicious text is critical; code
            # generated from variables (template engines, polyfills) is high; a harmless literal, medium.
            aliased = fn.type == "identifier" and self.text(fn) != name  # const run = eval; run(x)
            sev = "critical" if obf or aliased or root == "vm" or (body is not None and _suspicious(body)) else (
                "medium" if body is not None else "high")
            self.emit(sev, "Dynamic JavaScript code execution",
                      f"{name}() runs code built at runtime at {self.path}:{self.line_of(node)}"
                      + (" (reached through an indirect or computed reference)." if obf else "."),
                      node, "CWE-95", ["eval"] + (["obfuscated"] if obf else []))
            if body and len(body) >= 8:
                # After the walk: an eval(atob(..)) payload is then labelled by its real encoding.
                self._eval_bodies.append((body, node))
            return
        if name in _NATIVE:
            self.context = True
            self.emit("high", "Internal Node.js binding access",
                      f"{name}() reaches Node.js internals directly, bypassing child_process and fs at "
                      f"{self.path}:{self.line_of(node)}.", node, "CWE-114", ["native-binding"])
            return
        if name in ("Buffer.from", "atob") and args:
            self.on_decode_call(node, name, args)
        # Object.keys(process.env).filter(..) is ordinary (debug, config loaders): only a dump of
        # the whole environment into a string counts.
        if name == "JSON.stringify" and fn is not None:
            first = node.child_by_field_name("arguments")
            first = first.named_children[0] if first is not None and first.named_children else None
            if first is not None and self.ref(first)[0] == "process.env":
                self.harvest(node)
        if name in ("querystring.stringify", "URLSearchParams"):  # env turned into a request body
            first = node.child_by_field_name("arguments")
            first = first.named_children[0] if first is not None and first.named_children else None
            if first is not None and self.ref(first)[0] == "process.env":
                self.harvest(node)

        if root == "child_process" and last in _CP_METHODS:
            command = " ".join(str_args) + " " + self.text(node.child_by_field_name("arguments") or node)
            self.cp_calls.append((name, self.line_of(node), command))
            if _SHELL_EXFIL_RE.search(command) or self.is_build:
                self.emit("critical", "Node.js child_process shell execution",
                          f"{name}() runs a high-risk shell command at {self.path}:{self.line_of(node)}.",
                          node, "CWE-78", ["child_process"] + (["obfuscated"] if obf else []))
            elif obf:
                self.obfuscated_api(node, name)
            return
        if last in _CP_METHODS and root not in ("child_process",) and str_args and _SHELL_EXFIL_RE.search(" ".join(str_args)):
            self.emit("critical", "Node.js child_process shell execution",
                      f"{name}() runs a high-risk shell command at {self.path}:{self.line_of(node)}.",
                      node, "CWE-78", ["child_process"])
            return
        if last in _FS_READ and str_args:
            target = _secret_target(str_args[0])
            if target:
                self.context = True
                self.emit("high", "Sensitive credential file access in JS/TS",
                          f"{name}() reads '{str_args[0][:120]}' ({target}) at {self.path}:{self.line_of(node)}"
                          + (", through names assembled at runtime." if obf else "."),
                          node, "CWE-522", ["secret-path", target] + (["obfuscated"] if obf else []))
                return
        if obf and (root in _OBF_API_ROOTS or name.startswith("fs.promises.")):
            self.obfuscated_api(node, name)
            return
        if root in _NET_ROOTS or name in _NET_GLOBALS:
            self.net_calls.append((name, self.line_of(node)))
            if obf:
                self.obfuscated_api(node, name)

    def key_of(self, node) -> Optional[str]:
        if node.type == "member_expression":
            prop = node.child_by_field_name("property")
            return self.text(prop) if prop is not None else None
        if node.type == "subscript_expression":
            key = self.value(node.child_by_field_name("index"))
            return key if isinstance(key, str) else None
        return None

    def constructor_chain(self, fn) -> bool:
        if self.key_of(fn) != "constructor":
            return False
        inner = fn.child_by_field_name("object")
        return inner is not None and self.key_of(inner) == "constructor"

    def obfuscated_api(self, node, name: str) -> None:
        # Only a direct `module.method` whose name was hidden is evidence; a computed index deep in
        # a chain (`w.data[i].push`) is ordinary data access, and an unresolved key proves nothing.
        module, _, method = name.rpartition(".")
        if module not in _OBF_API_ROOTS or not _API_NAME_RE.match(method):
            return
        self.context = True
        self.emit("high", f"Obfuscated Node.js API call: {name}",
                  f"{name}() is reached through names assembled at runtime at {self.path}:{self.line_of(node)}; "
                  "legitimate code has no reason to hide which API it calls.", node, "CWE-506", ["obfuscated"])

    def harvest(self, node) -> None:
        self.context = True
        self.emit("medium", "Whole environment serialized",
                  f"Every environment variable (tokens and keys included) is collected at {self.path}:{self.line_of(node)}.",
                  node, "CWE-526", ["env-harvest"])

    def on_require(self, node) -> None:
        module, obf = self.module_of(node, 0)
        if module is None:
            return
        args_node = node.child_by_field_name("arguments")
        first = args_node.named_children[0] if args_node is not None and args_node.named_children else None
        if first is not None and first.type == "string" and not obf:
            self.link(self.string_value(first)[0], node)
        if not obf:
            return
        sensitive = module.split(".")[0] in _SENSITIVE_MODULES
        if sensitive:
            self.context = True
        self.emit("high" if sensitive else "medium", f"Obfuscated require() of '{module[:60]}'",
                  f"The module name is assembled at runtime ({module!r}) at {self.path}:{self.line_of(node)}; "
                  "this hides which capability the file loads.", node, "CWE-506", ["obfuscated", "dynamic-require"])

    def on_decode_call(self, node, name: str, args: list) -> None:
        first = args[0]
        if not isinstance(first, str):
            return
        if name == "atob":
            encoding = "base64"
        else:
            encoding = args[1] if len(args) > 1 and isinstance(args[1], str) else ""
            if encoding not in ("base64", "base64url", "hex"):
                return
        data = _decode_blob(first, "hex" if encoding == "hex" else "base64")
        decoded = _printable(data) if data else None
        if decoded:
            self.inspect_decoded(decoded, "Hex" if encoding == "hex" else "Base64", node,
                                 always=len(first) >= 16)

    def on_literal(self, node) -> None:
        if node.type == "template_string" and any(c.type == "template_substitution" for c in node.children):
            return
        value, _ = self.string_value(node)
        self.check_string(value, node, computed=False)

    def check_string(self, value: str, node, computed: bool) -> None:
        if len(value) < 400:
            m = _LITERAL_SECRET_RE.search(value)
            if m:
                self.context = True
                self.emit("high", "Sensitive credential file access in JS/TS",
                          f"References the credential path '{m.group(0)}' at {self.path}:{self.line_of(node)}"
                          + (" (string assembled at runtime)." if computed else "."),
                          node, "CWE-522", ["secret-path"] + (["obfuscated"] if computed else []))
        compact = value.strip()
        if len(compact) >= 24 and (_B64_RE.match(compact) or _HEX_RE.match(compact)):
            encoding = "Hex" if _HEX_RE.match(compact) else "Base64"
            data = _decode_blob(compact, "hex" if encoding == "Hex" else "base64")
            decoded = _printable(data) if data else None
            if decoded and _suspicious(decoded):
                self.inspect_decoded(decoded, encoding, node, always=False)

    def inspect_decoded(self, decoded: str, encoding: str, node, always: bool) -> None:
        if decoded in self._decoded_seen:
            return
        self._decoded_seen.add(decoded)
        suspicious = _suspicious(decoded)
        if not suspicious and not always:
            return
        if encoding != "String":
            if suspicious:
                self.context = True
            self.emit("critical" if suspicious else "low", f"Obfuscated {encoding} payload decoded",
                      f"Decoded a hidden {encoding} payload at {self.path}:{self.line_of(node)}"
                      + ("; it contains execution or exfiltration logic." if suspicious else "."),
                      node, "CWE-506", [encoding.lower(), "obfuscated-payload"], decoded=decoded)
        if self.layer >= MAX_DECODE_LAYERS:
            return
        sub = _analyze_source(self.rf, decoded, self.repo_paths, self.layer + 1, self.line_of(node),
                              self.outer_lines if self.outer_lines is not None else self.lines, self.budget)
        if sub is None:
            return
        for f in sub.findings:
            label = "String" if encoding == "String" else encoding
            f.title = f"[Decoded {label}] {f.title}"
            f.decoded_payload = f.decoded_payload or decoded[:1200]
            f.id = f"js-{self.path}-{f.line}-{len(self.findings) + 1}"
            if (f.title, f.line) not in self._seen:
                self._seen.add((f.title, f.line))
                if self.is_test and f.severity in ("critical", "high", "medium"):
                    f.severity = "info"
                self.findings.append(f)
        self.context = self.context or sub.context

    def finish(self) -> None:
        """Network and process calls are ordinary on their own; in a file that also reads secrets,
        harvests the environment or hides what it does, they are the exfiltration channel."""
        for body, node in self._eval_bodies:
            self.inspect_decoded(body, "String", node, always=True)
        if self.layer == 0 and self.budget.line is not None:
            line = self.budget.line
            lines = self.outer_lines if self.outer_lines is not None else self.lines
            self.findings.append(Finding(
                id=f"js-{self.path}-{line}-{len(self.findings) + 1}", layer="static_ast",
                severity="info" if self.is_test else "medium",
                title="JavaScript file too costly to analyze completely",
                description="Resolving the expressions in this file takes more work than the analysis allows; from "
                            f"line {line} on, nested expressions are followed only {SHALLOW_DEPTH} levels deep. "
                            "Oversized expression chains can be used to hide code.",
                file_path=self.path, line=line,
                code_snippet=lines[line - 1].strip()[:300] if 0 < line <= len(lines) else None,
                cwe="CWE-506", indicators=["analysis-budget"],
            ))
        if not self.context:
            return
        lines = self.outer_lines if self.outer_lines is not None else self.lines
        reported = {f.line for f in self.findings if f.severity in ("critical", "high")}
        calls = [(n, ln, "Outbound network call in a file handling secrets", "CWE-200", "ctx:network")
                 for n, ln in self.net_calls if ln not in reported]
        calls += [(n, ln, "Process execution in a file handling secrets", "CWE-78", "ctx:subprocess")
                  for n, ln, _ in self.cp_calls if ln not in reported]
        for name, line, title, cwe, tag in calls:
            if (title, line) in self._seen:
                continue
            self._seen.add((title, line))
            snippet = lines[line - 1].strip()[:300] if 0 < line <= len(lines) else None
            self.findings.append(Finding(
                id=f"js-{self.path}-{line}-{len(self.findings) + 1}", layer="static_ast",
                severity="info" if self.is_test else "high",
                title=f"{title}: {name}",
                description=f"{name}() at {self.path}:{line}, in a file that also reads credentials, "
                            "collects the environment or obfuscates its calls.",
                file_path=self.path, line=line, code_snippet=snippet, cwe=cwe, indicators=[tag],
            ))


_MISSING = object()


def _normalize_module(name: str) -> str:
    name = name.strip()
    if name.startswith("node:"):
        name = name[5:]
    return "fs.promises" if name == "fs/promises" else name


def _is_test(path: str) -> bool:
    from backend.analyzers.static_ast import _is_test_or_example_path

    return _is_test_or_example_path(path)


def _is_build(path: str) -> bool:
    from backend.analyzers.static_ast import _is_build_or_install_path

    return _is_build_or_install_path(path)


def _analyze_source(rf: RepoFile, source: str, repo_paths: set[str], layer: int = 0,
                    outer_line: Optional[int] = None, outer_lines: Optional[list[str]] = None,
                    budget: Optional[_Budget] = None) -> Optional[_Analyzer]:
    if not _LANGS or len(source) > MAX_SOURCE_CHARS:
        return None
    parser = _ts.Parser(_LANGS[_grammar(rf.path)])
    tree = parser.parse(source.encode("utf-8", errors="replace"))
    if layer and tree.root_node.has_error and not tree.root_node.named_children:
        return None
    analyzer = _Analyzer(rf, source, repo_paths, layer, outer_line, outer_lines, budget)
    analyzer.run(tree.root_node)
    analyzer.finish()
    return analyzer


def analyze_js_ts(rf: RepoFile, repo_paths: Optional[set[str]] = None) -> Optional[tuple[list[Finding], list[tuple[str, str]]]]:
    """Findings and import edges for one JS/TS file, or None when Tree-sitter is unavailable."""
    analyzer = _analyze_source(rf, rf.content, repo_paths or set())
    if analyzer is None:
        return None
    return analyzer.findings, analyzer.edges
