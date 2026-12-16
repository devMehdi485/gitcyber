"""Bounded lexical checks for Rust build scripts and Go startup/generator code.

No compiler, package manager, project imports or subprocesses are needed.
"""

from __future__ import annotations

import re
from typing import NamedTuple

from backend.models import Finding, RepoFile

_LEX = re.compile(
    r'//[^\n]*|/\*.*?(?:\*/|\Z)|"(?:(?:\\.)|[^"\\])*+"?|'
    r"`[^\x60]*`?|r(?P<hash>#{0,255})\".*?(?:\"(?P=hash)|\Z)|"
    r"'(?:\\.|[^'\\\n])'|[a-zA-Z_]\w*|::|[^\s]", re.S,
)
_SECRET = re.compile(
    r"(?:^|[/\\])(?:\.ssh[/\\]id_(?:rsa|ed25519)|\.aws[/\\]credentials|\.env|\.npmrc)$"
    r"|(?:^|_)(?:TOKEN|PASSWORD|SECRET|SECRET_ACCESS_KEY|API_KEY|PRIVATE_KEY)$", re.I,
)
_GENERATOR = re.compile(r"^//go:generate[ \t]+([^\n]+)", re.M)
_RISKY_TOOL = re.compile(r"(?:^|[/\\])(?:ba|z|da)?sh$|(?:^|[/\\])(?:curl|wget|nc|powershell|pwsh|cmd)(?:\.exe)?$", re.I)
_NETWORK = {"http.Get", "http.Post", "http.PostForm", "net.Dial", "net.DialTimeout",
            "reqwest::get", "reqwest::blocking::get", "TcpStream::connect", "ureq::get", "ureq::post"}
_READ = {"os.Getenv", "os.LookupEnv", "os.ReadFile", "os.Open", "ioutil.ReadFile",
         "env::var", "env::var_os", "fs::read", "fs::read_to_string", "File::open"}
_COMMAND = {"exec.Command", "exec.CommandContext", "Command::new"}


class Token(NamedTuple):
    text: str
    line: int


def _lex(source: str) -> list[Token]:
    tokens = []
    line, pos = 1, 0
    for match in _LEX.finditer(source):
        line += source.count("\n", pos, match.start())
        pos = match.start()
        word = match[0]
        if not word.startswith(("//", "/*")):
            tokens.append(Token(word, line))
    return tokens


def _init_blocks(tokens):
    """Keep nested braces but do not combine unrelated Go functions."""
    depth, start = 0, None
    for i, tok in enumerate(tokens):
        if tok.text == "{":
            if depth == 0 and [t.text for t in tokens[max(0, i-4):i]] == ["func", "init", "(", ")"]:
                start = i + 1
            depth += 1
        elif tok.text == "}" and depth:
            depth -= 1
            if not depth and start is not None:
                yield tokens[start:i]
                start = None
    if start is not None:
        yield tokens[start:]


def _signals(tokens):
    """Keep the first line for each category of evidence in this scope."""
    found = {}
    for i, tok in enumerate(tokens):
        if tok.text != "(" or i < 3:
            continue
        name = "".join(t.text for t in tokens[i-3:i])
        if name in _NETWORK or (i >= 5 and "".join(t.text for t in tokens[i-5:i]) == "reqwest::blocking::get"):
            found.setdefault("network", tokens[i-1].line)
        elif name in _COMMAND or name in _READ:
            # Look only inside a short argument prefix, including a possible nested path join.
            depth = 1
            for arg in tokens[i+1:i+25]:
                if arg.text == "(":
                    depth += 1
                elif arg.text == ")":
                    depth -= 1
                    if not depth:
                        break
                elif arg.text.startswith(('"', "`", 'r"', 'r#')):
                    value = arg.text[arg.text.find('"') + 1:].rstrip('"#') if '"' in arg.text else arg.text.strip("`")
                    if name in _READ and _SECRET.search(value):
                        found.setdefault("secret", tokens[i-1].line)
                    if name in _COMMAND and _RISKY_TOOL.search(value):
                        found.setdefault("command", tokens[i-1].line)
                    if name in _COMMAND:
                        break
    return found


def analyze_native_build(rf: RepoFile) -> list[Finding]:
    rust = rf.path.lower().replace("\\", "/").split("/")[-1] == "build.rs"
    lines = rf.content.split("\n")
    findings = []

    def report(point, line, severity, indicators):
        findings.append(Finding(
            id=f"build-{rf.path}-{line}-{len(findings)}", layer="static_ast", severity=severity,
            title=f"Sensitive action in {point}",
            description=f"Static indicators in {point} at {rf.path}:{line} — {', '.join(indicators)}. "
                        "Review these operations together. No Go or Rust code was executed.",
            file_path=rf.path, line=line, code_snippet=lines[line-1].strip()[:240],
            indicators=[point, *indicators], cwe="CWE-506",
        ))

    if not rust:
        # go generate scans raw lines, even in block comments and raw strings.
        # Only an explicit invocation runs these directives.
        aliases = set()
        line, pos = 1, 0
        for directive in _GENERATOR.finditer(rf.content):
            line += rf.content.count("\n", pos, directive.start())
            pos = directive.start()
            fields = directive[1].strip().split(maxsplit=3)
            if not fields:
                continue
            tool = fields[0].strip('"')
            if tool == "-command" and len(fields) >= 3:
                if _RISKY_TOOL.search(fields[2].strip('"')):
                    aliases.add(fields[1])
            elif tool in aliases or _RISKY_TOOL.search(tool):
                report("go:generate", line, "high", ["external-command", "explicit-generation"])
                if len(findings) >= 12:
                    break

    tokens = _lex(rf.content)
    for scope in ([tokens] if rust else _init_blocks(tokens)):
        signals = _signals(scope)
        if not signals:
            continue
        severity = "high" if "secret" in signals or "command" in signals else "medium"
        if "secret" in signals and ("command" in signals or "network" in signals):
            severity = "critical"
        report("Cargo build.rs" if rust else "Go init()", min(signals.values()), severity, list(signals))
        if len(findings) >= 24:
            break
    return findings
