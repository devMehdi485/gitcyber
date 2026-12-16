"""Layer 1 dispatcher: Python (py_ast), JS/TS (js_ast), npm scripts, shell, build and CI files, import graph."""

from __future__ import annotations

import json
import re

from backend.analyzers.js_ast import analyze_js_ts
from backend.analyzers.native_build import analyze_native_build
from backend.analyzers.py_ast import analyze_python, build_python_module_map
from backend.analyzers.py_ast import has_suspicious_decoded_content as _has_suspicious_decoded_content
from backend.analyzers.py_ast import try_decode_base64 as _try_decode_base64
from backend.analyzers.remote_install import (
    PIPE_TO_SHELL_RE,
    ThenToShell,
    has_command_separator,
    official_pipe_to_shell,
    strip_shell_comment,
)
from backend.models import Finding, RepoFile, Severity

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

def _is_test_or_example_path(path: str) -> bool:
    norm = path.replace("\\", "/").lower()
    parts = norm.split("/")
    if any(seg in _TEST_SEGMENTS for seg in parts[:-1]):
        return True
    base = parts[-1]
    if base.startswith("test_") or base in ("conftest.py", "test.js", "tests.js", "test.mjs", "test.cjs", "test.ts"):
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
    # Only these run when someone installs the package; prepare/prepublish run on git installs
    # and in the package's own folder; the rest (version, build, test...) only for its maintainers.
    install_hooks = {"preinstall", "install", "postinstall"}
    dev_install_hooks = {"prepare", "prepublish"}

    for script_name, cmd in scripts.items():
        if not isinstance(cmd, str):
            continue
        hook = script_name.lower()
        has_suspicious = bool(suspicious_re.search(cmd))
        if has_suspicious:
            lineno = next(
                (i for i, ln in enumerate(lines, start=1) if f'"{script_name}"' in ln),
                1,
            )
            sev: Severity = "critical" if hook in install_hooks else "high" if hook in dev_install_hooks else "low"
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
    b64_shell_re = ThenToShell(r"base64\s+(-d|--decode)\b")
    rev_shell_re = re.compile(r"/dev/tcp/|\bnc\s+(-e\s+)?\S+\s+\d+", re.IGNORECASE)
    # A tool, then a credential file later on the line. Searched as two patterns: one regex `tool\s+[^\n]*target`
    # retries from every tool name and costs the square of the line's length.
    cred_tool_re = re.compile(r"(cat|head|tail|less|more|grep|curl|nc|scp|base64)\s", re.IGNORECASE)
    cred_file_re = re.compile(r"(id_rsa|id_ed25519|\.aws/credentials|(?:^|[\s/'\"])\.env(?:$|[\s'\"]))", re.IGNORECASE)

    def cred_access(line: str) -> bool:
        tool = cred_tool_re.search(line)
        return bool(tool and cred_file_re.search(line, tool.end()))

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
        elif not mentions_env_safely and cred_access(stripped):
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


def _analyze_file(
    rf: RepoFile, py_modules: dict[str, str], repo_paths: set[str]
) -> tuple[list[Finding], list[tuple[str, str]]]:
    lower_path = rf.path.replace("\\", "/").lower()
    basename = lower_path.rsplit("/", 1)[-1]
    if basename == "build.rs" or lower_path.endswith(".go"):
        return analyze_native_build(rf), []
    if rf.language == "python":
        return analyze_python(rf, py_modules)
    if rf.language in {"javascript", "typescript"}:
        tree_result = analyze_js_ts(rf, repo_paths)  # syntax tree; None without Tree-sitter
        return (_scan_js_ts(rf), []) if tree_result is None else tree_result
    if basename == "package.json":
        return _scan_package_json_scripts(rf), []
    if rf.language in {"shell", "makefile", "dockerfile"} or (
        lower_path.startswith(".github/workflows/") and lower_path.endswith((".yml", ".yaml"))
    ):
        return _scan_shell_or_build(rf), []
    return [], []


def _analysis_failure(rf: RepoFile, exc: Exception) -> Finding:
    """A file that breaks the analyzer is reported (and so detonated first), never silently skipped."""
    return Finding(
        id=f"ast-{rf.path}-failure",
        layer="static_ast",
        severity="medium",
        title="File could not be analyzed",
        description=f"Static analysis stopped on this file ({type(exc).__name__}); it was not checked. "
                    "Files built to break analyzers are a known way to hide code.",
        file_path=rf.path.replace("\\", "/"),
        line=None,
        indicators=["analysis-error"],
    )


# Services whose only use in a package is collecting what the code sends out: out-of-band testing
# hosts, request bins, DNS loggers. Chat webhooks are also how stealers report, but bots use them too.
_EXFIL_SERVICE_RE = re.compile(
    r"(?<![\w-])(?<![^/]/)(?:[\w-]+\.)*(?:oast\.(?:fun|pro|live|site|online|me)|interact\.sh|interactsh\.com|"
    r"burpcollaborator\.net|oastify\.com|pipedream\.net|webhook\.site|requestbin\.(?:com|net)|"
    r"canarytokens\.(?:com|org)|dnslog\.(?:cn|link)|ceye\.io|beeceptor\.com|bore\.pub|"
    r"(?:[\w-]+\.)?trycloudflare\.com|ngrok(?:-free)?\.(?:io|app|dev))(?!\.?[\w-])", re.IGNORECASE)
_CHAT_WEBHOOK_RE = re.compile(
    r"discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot", re.IGNORECASE)
_HOOK_FILE_RE = re.compile(r"\b(?:node|python3?|sh|bash)\s+(?:\./)?([\w./-]+\.(?:c?js|mjs|py|sh))\b")


def install_time_paths(files: list[RepoFile]) -> set[str]:
    """Files that run when someone installs the package: setup.py, .pth files, and the scripts
    launched by npm install hooks."""
    out: set[str] = set()
    for rf in files:
        norm = rf.path.replace("\\", "/")
        base = norm.lower().rsplit("/", 1)[-1]
        folder = norm.rsplit("/", 1)[0] + "/" if "/" in norm else ""
        if base == "setup.py" or base.endswith(".pth"):
            out.add(norm)
        elif base == "package.json":
            try:
                scripts = json.loads(rf.content).get("scripts") or {}
            except (json.JSONDecodeError, AttributeError):
                continue
            if not isinstance(scripts, dict):
                continue
            for hook in ("preinstall", "install", "postinstall"):
                cmd = scripts.get(hook)
                if isinstance(cmd, str):
                    out.update(folder + m.group(1).lstrip("./") for m in _HOOK_FILE_RE.finditer(cmd))
    return out


def _exfil_endpoints(rf: RepoFile, install_time: bool) -> list[Finding]:
    findings: list[Finding] = []
    if rf.language not in {"python", "javascript", "typescript", "shell", "json"}:
        return findings
    for n, line in enumerate(rf.content.splitlines()[:20000], start=1):
        service = _EXFIL_SERVICE_RE.search(line[:4000])
        webhook = None if service else _CHAT_WEBHOOK_RE.search(line[:4000])
        if not (service or webhook):
            continue
        if service:
            sev: Severity = "critical" if install_time else "high"
            what = f"{service.group(0)}, a service that only collects what is sent to it"
        else:
            sev = "high" if install_time else "medium"
            what = "a chat webhook, a common drop box for stolen data"
        findings.append(Finding(
            id=f"exfil-{rf.path}-{n}", layer="static_ast", severity=sev,
            title="Data sent to an out-of-band collection endpoint",
            description=f"{rf.path}:{n} contacts {what}" + (", in code that runs at install time." if install_time else "."),
            file_path=rf.path.replace("\\", "/"), line=n, code_snippet=line.strip()[:220], cwe="CWE-200",
            indicators=["exfil-endpoint"] + (["install-time"] if install_time else [])))
        if len(findings) >= 5:
            break
    return findings


def analyze_static_ast(files: list[RepoFile]) -> tuple[list[Finding], list[tuple[str, str]]]:
    """Run recursive Python AST + obfuscation decoding + JS/Shell/Build analysis across all repo files."""
    findings: list[Finding] = []
    import_edges: list[tuple[str, str]] = []
    py_modules = build_python_module_map(files)
    repo_paths = {rf.path.replace("\\", "/") for rf in files}

    install_time = install_time_paths(files)
    for rf in files:
        try:
            file_findings, file_edges = _analyze_file(rf, py_modules, repo_paths)
            file_findings += _exfil_endpoints(rf, rf.path.replace("\\", "/") in install_time)
        except Exception as exc:  # one hostile file must not cost the whole scan its report
            file_findings, file_edges = [_analysis_failure(rf, exc)], []
        findings.extend(file_findings)
        import_edges.extend(file_edges)

    seen_edges: set[tuple[str, str]] = set()
    unique_edges: list[tuple[str, str]] = []
    for edge in import_edges:
        if edge not in seen_edges:
            seen_edges.add(edge)
            unique_edges.append(edge)

    return findings, unique_edges
