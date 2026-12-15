"""Layer 1: Recursive Python AST, obfuscation decoder, JS/Shell/Build scanner, and import graph."""

from __future__ import annotations

import ast
import base64
import codecs
import json
import re
import zlib
from typing import Optional

from backend.analyzers.js_ast import analyze_js_ts
from backend.analyzers.remote_install import (
    PIPE_TO_SHELL_RE,
    TO_SHELL,
    has_command_separator,
    official_pipe_to_shell,
    strip_shell_comment,
)
from backend.models import Finding, RepoFile, Severity

_B64_RE = re.compile(r"^[A-Za-z0-9+/]{24,}={0,2}$")
_HEX_RE = re.compile(r"^(?:[0-9a-fA-F]{2}){4,}$")

# Explicit private key / credential file paths (never generic env var names like OPENAI_API_KEY)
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

_TEST_SEGMENTS = {
    "tests",
    "test",
    "e2e",
    "smoke",
    "bench",
    "benchmarks",
    "examples",
    "example",
    "fixtures",
    "mocks",
}

_BUILD_BASENAMES = {"setup.py", "makefile", "dockerfile", "package.json", "install.sh"}

# (default_severity_app, cwe, description, category_tag)
# category_tag: "always_critical" | "subprocess" | "network" | "dynamic_import" | "destructive"
_DANGEROUS_CALL_RULES: dict[str, tuple[Severity, str, str, str]] = {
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
    "ctypes.CDLL": ("medium", "CWE-114", "Native library load via ctypes.CDLL()", "dynamic_import"),
    "socket.socket": ("low", "CWE-200", "Raw network socket creation via socket.socket()", "network"),
    "socket.create_connection": ("low", "CWE-200", "Outbound TCP connection via socket.create_connection()", "network"),
    "urllib.request.urlopen": ("low", "CWE-200", "Outbound HTTP request via urllib.request.urlopen()", "network"),
    "requests.post": ("info", "CWE-200", "Outbound HTTP POST via requests.post()", "network"),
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

_DECODED_SUSPICIOUS_MARKERS = (
    ".env",
    "id_rsa",
    "socket",
    "subprocess",
    "os.system",
    "urlopen",
    "http://",
    "https://",
    "eval(",
    "exec(",
    "curl ",
    "wget ",
    "os.environ",
    "/bin/sh",
    "bash",
)


def _is_test_or_example_path(path: str) -> bool:
    norm = path.replace("\\", "/").lower()
    parts = norm.split("/")
    if any(seg in _TEST_SEGMENTS for seg in parts[:-1]):
        return True
    base = parts[-1]
    if base.startswith("test_") or base == "conftest.py":
        return True
    return base.endswith((
        "_test.py",
        ".test.js",
        ".spec.js",
        ".test.ts",
        ".spec.ts",
        ".test.mjs",
        ".spec.mjs",
        ".test.tsx",
        ".spec.tsx",
    ))


def _is_build_or_install_path(path: str) -> bool:
    norm = path.replace("\\", "/").lower()
    base = norm.rsplit("/", 1)[-1]
    if base == "setup.py":
        return norm == "setup.py"
    return base in _BUILD_BASENAMES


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


def _try_decode_base64(value: str) -> Optional[str]:
    cleaned = re.sub(r"\s+", "", value)
    if len(cleaned) < 16 or not _B64_RE.match(cleaned):
        return None
    try:
        raw = base64.b64decode(cleaned, validate=True)
    except Exception:
        return None
    return _is_printable_text(raw)


def _try_decode_hex(value: str) -> Optional[str]:
    cleaned = re.sub(r"\s+", "", value)
    if len(cleaned) < 8 or not _HEX_RE.match(cleaned):
        return None
    try:
        raw = bytes.fromhex(cleaned)
    except Exception:
        return None
    return _is_printable_text(raw)


def _has_suspicious_decoded_content(decoded: str) -> bool:
    lower = decoded.lower()
    if any(m in lower for m in _DECODED_SUSPICIOUS_MARKERS):
        return True
    try:
        ast.parse(decoded)
        return any(kw in lower for kw in ("import ", "def ", "open(", "connect(", "system("))
    except SyntaxError:
        return False


class _PythonASTVisitor(ast.NodeVisitor):
    """AST visitor tracking aliases, string constants, obfuscation, and dangerous calls."""

    def __init__(
        self,
        file_path: str,
        lines: list[str],
        repo_py_modules: dict[str, str],
        is_decoded_layer: bool = False,
    ) -> None:
        self.file_path = file_path
        self.lines = lines
        self.repo_py_modules = repo_py_modules
        self.is_decoded_layer = is_decoded_layer
        self.is_test = _is_test_or_example_path(file_path) and not is_decoded_layer
        self.is_build = _is_build_or_install_path(file_path)
        self.aliases: dict[str, str] = {}
        self.str_vars: dict[str, str] = {}
        self.findings: list[Finding] = []
        self.import_edges: list[tuple[str, str]] = []
        self._seen_keys: set[tuple[str, Optional[int], str]] = set()
        self._decoded_seen: set[str] = set()
        self.has_sensitive_or_obfuscated: bool = is_decoded_layer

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

    def _resolve_expr_str(self, node: ast.AST) -> Optional[str]:
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
            if isinstance(node.value, bytes):
                return node.value.decode("utf-8", errors="ignore")
            return node.value
        if isinstance(node, ast.Name) and node.id in self.str_vars:
            return self.str_vars[node.id]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = self._resolve_expr_str(node.left)
            right = self._resolve_expr_str(node.right)
            if left is not None and right is not None:
                return left + right
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
            step = node.slice.step
            if isinstance(step, ast.UnaryOp) and isinstance(step.op, ast.USub):
                if isinstance(step.operand, ast.Constant) and step.operand.value == 1:
                    inner = self._resolve_expr_str(node.value)
                    if inner is not None:
                        return inner[::-1]
        if isinstance(node, ast.Call):
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "join"
                and len(node.args) == 1
                and isinstance(node.args[0], (ast.List, ast.Tuple))
            ):
                sep = self._resolve_expr_str(node.func.value)
                if sep is not None:
                    chars: list[str] = []
                    for elt in node.args[0].elts:
                        if (
                            isinstance(elt, ast.Call)
                            and isinstance(elt.func, ast.Name)
                            and elt.func.id == "chr"
                            and len(elt.args) == 1
                            and isinstance(elt.args[0], ast.Constant)
                            and isinstance(elt.args[0].value, int)
                        ):
                            chars.append(chr(elt.args[0].value))
                        else:
                            s = self._resolve_expr_str(elt)
                            if s is None:
                                return None
                            chars.append(s)
                    return sep.join(chars)
        return None

    def _resolve_call_name(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self._resolve_call_name(node.value)
            return f"{base}.{node.attr}" if base else node.attr
        return ""

    def _inspect_decoded_payload(self, decoded: str, encoding: str, lineno: Optional[int]) -> None:
        if decoded in self._decoded_seen:
            return
        self._decoded_seen.add(decoded)

        suspicious = _has_suspicious_decoded_content(decoded)
        if suspicious:
            self.has_sensitive_or_obfuscated = True
        severity: Severity = "critical" if suspicious else "medium"
        self._emit(
            severity=severity,
            title=f"Obfuscated {encoding} payload decoded",
            description=(
                f"Decoded a hidden {encoding} payload at line {lineno or '?'}; "
                + (
                    "it contains high-risk execution or exfiltration logic."
                    if suspicious
                    else "review decoded content for hidden behavior."
                )
            ),
            lineno=lineno,
            cwe="CWE-506",
            decoded_payload=decoded,
            indicators=[encoding.lower(), "obfuscated-payload"],
        )

        if not self.is_decoded_layer:
            try:
                sub_tree = ast.parse(decoded)
            except SyntaxError:
                return
            sub_lines = decoded.splitlines()
            sub_visitor = _PythonASTVisitor(
                self.file_path,
                sub_lines,
                self.repo_py_modules,
                is_decoded_layer=True,
            )
            sub_visitor.visit(sub_tree)
            for f in sub_visitor.findings:
                f.title = f"[Decoded {encoding}] {f.title}"
                f.line = lineno
                f.code_snippet = _snippet(self.lines, lineno)
                f.decoded_payload = f.decoded_payload or decoded[:1200]
                self.findings.append(f)

    def _link_internal_module(self, mod_name: str) -> None:
        if mod_name in self.repo_py_modules:
            target = self.repo_py_modules[mod_name]
            if target != self.file_path:
                self.import_edges.append((self.file_path, target))

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            asname = alias.asname or alias.name.split(".")[0]
            self.aliases[asname] = alias.name
            self._link_internal_module(alias.name)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        if mod:
            self._link_internal_module(mod)
        for alias in node.names:
            full = f"{mod}.{alias.name}" if mod else alias.name
            asname = alias.asname or alias.name
            self.aliases[asname] = full
            self._link_internal_module(full)
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        resolved = self._resolve_expr_str(node.value)
        if resolved is not None:
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    self.str_vars[tgt.id] = resolved
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, (str, bytes)):
            text = (
                node.value.decode("utf-8", errors="ignore")
                if isinstance(node.value, bytes)
                else node.value
            )
            if len(text) < 200:
                matched_pat = _matches_sensitive_file(text)
                if matched_pat:
                    self.has_sensitive_or_obfuscated = True
                    self._emit(
                        severity="info" if self.is_test else "high",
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

            decoded_b64 = _try_decode_base64(text)
            if decoded_b64 and _has_suspicious_decoded_content(decoded_b64):
                self._inspect_decoded_payload(decoded_b64, "Base64", node.lineno)

        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        call_name = self._resolve_call_name(node.func)
        lineno = getattr(node, "lineno", None)

        # Check obfuscation decoder calls
        if call_name in {"base64.b64decode", "base64.urlsafe_b64decode"} and node.args:
            arg_str = self._resolve_expr_str(node.args[0])
            if arg_str:
                decoded = _try_decode_base64(arg_str)
                if decoded:
                    self._inspect_decoded_payload(decoded, "Base64", lineno)
        elif call_name == "bytes.fromhex" and node.args:
            arg_str = self._resolve_expr_str(node.args[0])
            if arg_str:
                decoded = _try_decode_hex(arg_str)
                if decoded:
                    self._inspect_decoded_payload(decoded, "Hex", lineno)
        elif call_name == "codecs.decode" and len(node.args) >= 2:
            arg_str = self._resolve_expr_str(node.args[0])
            codec_name = self._resolve_expr_str(node.args[1])
            if arg_str and codec_name in {"rot_13", "rot13"}:
                decoded = codecs.decode(arg_str, "rot_13")
                self._inspect_decoded_payload(decoded, "ROT13", lineno)
        elif call_name == "zlib.decompress":
            self.has_sensitive_or_obfuscated = True
            self._emit(
                severity="high",
                title="Compressed payload decompression via zlib.decompress()",
                description="Decompressing embedded payloads at runtime is commonly used to hide trojans.",
                lineno=lineno,
                cwe="CWE-506",
                indicators=["zlib.decompress"],
            )

        # Bulk os.environ enumeration check
        if call_name == "os.environ.items":
            self._emit(
                severity="high" if self.is_decoded_layer else "info",
                title="Environment variable enumeration via os.environ.items()",
                description="Enumerating all environment variables can expose API keys and tokens.",
                lineno=lineno,
                cwe="CWE-200",
                indicators=["os.environ"],
            )

        # Match dangerous call rules with context-aware severity
        matched = _DANGEROUS_CALL_RULES.get(call_name)
        if not matched:
            for rule_name, rule_val in _DANGEROUS_CALL_RULES.items():
                if call_name.endswith(f".{rule_name}"):
                    matched = rule_val
                    break

        if matched:
            base_sev, cwe, desc, rule_cat = matched
            sev: Severity = base_sev

            has_shell_true = any(
                kw.arg == "shell"
                and isinstance(kw.value, ast.Constant)
                and kw.value.value is True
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

            indicators = [call_name]
            if rule_cat in {"subprocess", "network"}:
                indicators.append(f"ctx:{rule_cat}")

            self._emit(
                severity=sev,
                title=f"Dangerous call: {call_name}()",
                description=desc,
                lineno=lineno,
                cwe=cwe,
                indicators=indicators,
            )

        # Direct open() / Path() on sensitive paths (including exact .env)
        if call_name in {"open", "builtins.open", "io.open", "pathlib.Path", "Path"} and node.args:
            target = self._resolve_expr_str(node.args[0])
            if target:
                matched_pat = _matches_sensitive_file(target)
                is_dotenv = _is_exact_dotenv_path(target)
                if matched_pat or is_dotenv:
                    self.has_sensitive_or_obfuscated = True
                    pat_label = matched_pat or ".env"
                    sev = "info" if self.is_test else ("critical" if matched_pat or self.is_decoded_layer else "medium")
                    self._emit(
                        severity=sev,
                        title=f"Sensitive file open(): {target}",
                        description=f"Direct file access targeting sensitive file '{target}'.",
                        lineno=lineno,
                        cwe="CWE-522",
                        indicators=[pat_label, "open"],
                    )

        self.generic_visit(node)


def _elevate_combined_threats(findings: list[Finding], has_sensitive_or_obfuscated: bool) -> None:
    """Elevate network/subprocess calls to high if the same file reads credentials or decodes obfuscation."""
    if not has_sensitive_or_obfuscated:
        return
    for f in findings:
        if any(tag in f.indicators for tag in ("ctx:network", "ctx:subprocess")) and f.severity in {"info", "low"}:
            f.severity = "high"


def _build_python_module_map(files: list[RepoFile]) -> dict[str, str]:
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


def _scan_js_ts(rf: RepoFile) -> list[Finding]:
    findings: list[Finding] = []
    lines = rf.content.splitlines()
    is_test = _is_test_or_example_path(rf.path)
    is_build = _is_build_or_install_path(rf.path)

    shell_exfil_re = re.compile(
        r"(curl\s|wget\s|bash\s+-c|sh\s+-c|\|\s*(sh|bash)\b|/dev/tcp/|\bnc\s|powershell|base64|id_rsa|['\"](?:\.\/|\.\.\/)*\.env['\"])",
        re.IGNORECASE,
    )
    sensitive_js_re = re.compile(
        r"(?:readFile|readFileSync|createReadStream|open)\s*\([^)]*['\"](?:\.\/|\.\.\/)*\.env['\"]"
        r"|\.ssh/id_rsa|\.ssh/id_ed25519|\.aws/credentials",
        re.IGNORECASE,
    )

    in_block_comment = False
    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        if in_block_comment:
            if "*/" in stripped:
                in_block_comment = False
            continue
        if stripped.startswith("//") or stripped.startswith("*"):
            continue
        if stripped.startswith("/*"):
            if "*/" not in stripped[2:]:
                in_block_comment = True
            continue

        code_line = re.sub(r"(?<!:)//.*$", "", stripped).strip()
        if not code_line:
            continue

        m_b64 = re.search(
            r"Buffer\.from\s*\(\s*['\"]([A-Za-z0-9+/=]{16,})['\"]\s*,\s*['\"]base64['\"]\s*\)",
            code_line,
        )
        if m_b64:
            decoded = _try_decode_base64(m_b64.group(1))
            suspicious = bool(decoded and _has_suspicious_decoded_content(decoded))
            if suspicious or not is_test:
                findings.append(
                    Finding(
                        id=f"js-{rf.path}-{idx}-{len(findings)+1}",
                        layer="static_ast",
                        severity="critical" if suspicious else "low",
                        title="Base64-encoded Buffer.from() payload",
                        description=f"Detected Base64 Buffer.from() payload at {rf.path}:{idx}.",
                        file_path=rf.path,
                        line=idx,
                        code_snippet=code_line[:220],
                        decoded_payload=decoded[:1200] if decoded else None,
                        cwe="CWE-506",
                        indicators=["base64"],
                    )
                )

        if sensitive_js_re.search(code_line):
            findings.append(
                Finding(
                    id=f"js-{rf.path}-{idx}-{len(findings)+1}",
                    layer="static_ast",
                    severity="info" if is_test else "high",
                    title="Sensitive credential file access in JS/TS",
                    description=f"Detected credential file read at {rf.path}:{idx}.",
                    file_path=rf.path,
                    line=idx,
                    code_snippet=code_line[:220],
                    cwe="CWE-522",
                    indicators=["secret-path"],
                )
            )

        if re.search(r"\beval\s*\(|\bnew\s+Function\s*\(", code_line):
            findings.append(
                Finding(
                    id=f"js-{rf.path}-{idx}-{len(findings)+1}",
                    layer="static_ast",
                    severity="info" if is_test else "critical",
                    title="Dynamic JavaScript code execution",
                    description=f"Detected eval() or new Function() at {rf.path}:{idx}.",
                    file_path=rf.path,
                    line=idx,
                    code_snippet=code_line[:220],
                    cwe="CWE-95",
                    indicators=["eval"],
                )
            )

        if re.search(r"\b(?:execSync|exec|spawn|spawnSync)\s*\(", code_line) and not re.match(
            r"^(?:import|export)\b", code_line
        ):
            is_malicious_cmd = bool(shell_exfil_re.search(code_line))
            if is_malicious_cmd or is_build:
                findings.append(
                    Finding(
                        id=f"js-{rf.path}-{idx}-{len(findings)+1}",
                        layer="static_ast",
                        severity="critical",
                        title="Node.js child_process shell execution",
                        description=f"Detected high-risk shell execution at {rf.path}:{idx}.",
                        file_path=rf.path,
                        line=idx,
                        code_snippet=code_line[:220],
                        cwe="CWE-78",
                        indicators=["child_process"],
                    )
                )

    return findings


def _scan_package_json_scripts(rf: RepoFile) -> list[Finding]:
    findings: list[Finding] = []
    try:
        data = json.loads(rf.content)
    except json.JSONDecodeError:
        return findings
    scripts = data.get("scripts")
    if not isinstance(scripts, dict):
        return findings

    lines = rf.content.splitlines()
    suspicious_re = re.compile(
        r"(curl\s|wget\s|\|\s*(sh|bash)\b|node\s+-e|powershell|base64|child_process|\bnc\s|/dev/tcp/)",
        re.IGNORECASE,
    )
    lifecycle_hooks = {"preinstall", "install", "postinstall", "prepare", "prepublish"}

    for script_name, cmd in scripts.items():
        if not isinstance(cmd, str):
            continue
        is_lifecycle = script_name.lower() in lifecycle_hooks
        has_suspicious = bool(suspicious_re.search(cmd))
        if has_suspicious:
            lineno = next(
                (i for i, ln in enumerate(lines, start=1) if f'"{script_name}"' in ln),
                1,
            )
            sev: Severity = "critical" if is_lifecycle else "high"
            findings.append(
                Finding(
                    id=f"pkgscript-{rf.path}-{lineno}",
                    layer="static_ast",
                    severity=sev,
                    title=f"Suspicious npm lifecycle script '{script_name}'",
                    description=f"package.json script '{script_name}' executes: {cmd[:180]}",
                    file_path=rf.path,
                    line=lineno,
                    code_snippet=cmd[:220],
                    cwe="CWE-506",
                    indicators=["npm-lifecycle", script_name],
                )
            )
    return findings


def _scan_shell_or_build(rf: RepoFile) -> list[Finding]:
    findings: list[Finding] = []
    lines = rf.content.splitlines()
    norm_path = rf.path.replace("\\", "/").lower()
    is_workflow = norm_path.startswith(".github/workflows/")

    b64_pipe_re = re.compile(
        r"echo\s+['\"]?([A-Za-z0-9+/=]{16,})['\"]?\s*\|\s*base64\s+(-d|--decode)",
        re.IGNORECASE,
    )
    b64_shell_re = re.compile(r"base64\s+(-d|--decode)\b[^\n]*?" + TO_SHELL, re.IGNORECASE)
    rev_shell_re = re.compile(r"/dev/tcp/|\bnc\s+(-e\s+)?\S+\s+\d+", re.IGNORECASE)
    cred_access_re = re.compile(
        r"(cat|head|tail|less|more|grep|curl|nc|scp|base64)\s+[^\n]*(id_rsa|id_ed25519|\.aws/credentials|(?:^|[\s/'\"])\.env(?:$|[\s'\"]))",
        re.IGNORECASE,
    )

    for idx, raw_line in enumerate(lines, start=1):
        # Rules read the code without its comment: a comment can neither trigger a rule nor, as text, excuse one.
        stripped = strip_shell_comment(raw_line.strip())
        if not stripped:
            continue
        # An echo that only prints (e.g. install instructions) runs nothing; one that chains a command is code.
        if (
            stripped.startswith(("@echo", "echo "))
            and "base64" not in stripped.lower()
            and not has_command_separator(stripped)
        ):
            continue
        if is_workflow and re.match(r"^-?\s*name\s*:", stripped, re.IGNORECASE):
            continue
        # Benign mentions of .env, which only the credential rule would otherwise report.
        mentions_env_safely = "--exclude=" in stripped or ".env.example" in stripped or "process.env" in stripped

        decoded = None
        m_b64 = b64_pipe_re.search(stripped)
        if m_b64:
            decoded = _try_decode_base64(m_b64.group(1))

        if b64_shell_re.search(stripped):
            findings.append(
                Finding(
                    id=f"sh-{rf.path}-{idx}-{len(findings)+1}",
                    layer="static_ast",
                    severity="critical",
                    title="Base64-decoded payload piped to shell",
                    description=f"Detected Base64-decoded payload piped to shell at {rf.path}:{idx}.",
                    file_path=rf.path,
                    line=idx,
                    code_snippet=stripped[:220],
                    decoded_payload=decoded[:1200] if decoded else None,
                    cwe="CWE-506",
                    indicators=["shell-build", "base64"],
                )
            )
        elif rev_shell_re.search(stripped):
            findings.append(
                Finding(
                    id=f"sh-{rf.path}-{idx}-{len(findings)+1}",
                    layer="static_ast",
                    severity="critical",
                    title="Netcat / /dev/tcp reverse shell or exfiltration",
                    description=f"Detected netcat or /dev/tcp network shell at {rf.path}:{idx}.",
                    file_path=rf.path,
                    line=idx,
                    code_snippet=stripped[:220],
                    cwe="CWE-78",
                    indicators=["shell-build"],
                )
            )
        elif PIPE_TO_SHELL_RE.search(stripped):
            # A workflow may install a tool with its official one-liner; the download itself must prove it.
            is_official_ci = is_workflow and official_pipe_to_shell(stripped, rf.content)
            sev: Severity = "low" if is_official_ci else "critical"
            findings.append(
                Finding(
                    id=f"sh-{rf.path}-{idx}-{len(findings)+1}",
                    layer="static_ast",
                    severity=sev,
                    title="Remote script pipe-to-shell (curl/wget | sh)",
                    description=f"Detected remote script pipe-to-shell at {rf.path}:{idx}.",
                    file_path=rf.path,
                    line=idx,
                    code_snippet=stripped[:220],
                    cwe="CWE-829",
                    indicators=["shell-build"],
                )
            )
        elif not mentions_env_safely and cred_access_re.search(stripped):
            findings.append(
                Finding(
                    id=f"sh-{rf.path}-{idx}-{len(findings)+1}",
                    layer="static_ast",
                    severity="high",
                    title="Sensitive credential path accessed in build/shell script",
                    description=f"Detected sensitive credential read in script at {rf.path}:{idx}.",
                    file_path=rf.path,
                    line=idx,
                    code_snippet=stripped[:220],
                    cwe="CWE-522",
                    indicators=["shell-build"],
                )
            )

    return findings


def analyze_static_ast(files: list[RepoFile]) -> tuple[list[Finding], list[tuple[str, str]]]:
    """Run recursive Python AST + obfuscation decoding + JS/Shell/Build analysis across all repo files."""
    findings: list[Finding] = []
    import_edges: list[tuple[str, str]] = []
    py_modules = _build_python_module_map(files)
    repo_paths = {rf.path.replace("\\", "/") for rf in files}

    for rf in files:
        norm_path = rf.path.replace("\\", "/")
        lower_path = norm_path.lower()
        basename = lower_path.rsplit("/", 1)[-1]

        if rf.language == "python":
            try:
                tree = ast.parse(rf.content)
            except SyntaxError:
                continue
            visitor = _PythonASTVisitor(norm_path, rf.content.splitlines(), py_modules)
            visitor.visit(tree)
            _elevate_combined_threats(visitor.findings, visitor.has_sensitive_or_obfuscated)
            findings.extend(visitor.findings)
            import_edges.extend(visitor.import_edges)
        elif rf.language in {"javascript", "typescript"}:
            tree_result = analyze_js_ts(rf, repo_paths)  # syntax tree; None without Tree-sitter
            if tree_result is None:
                findings.extend(_scan_js_ts(rf))
            else:
                findings.extend(tree_result[0])
                import_edges.extend(tree_result[1])
        elif basename == "package.json":
            findings.extend(_scan_package_json_scripts(rf))
        elif rf.language in {"shell", "makefile", "dockerfile"} or (
            lower_path.startswith(".github/workflows/") and lower_path.endswith((".yml", ".yaml"))
        ):
            findings.extend(_scan_shell_or_build(rf))

    seen_edges: set[tuple[str, str]] = set()
    unique_edges: list[tuple[str, str]] = []
    for edge in import_edges:
        if edge not in seen_edges:
            seen_edges.add(edge)
            unique_edges.append(edge)

    return findings, unique_edges
