"""Layer 3: Semantic & prompt-injection audit for AI agent instructions and MCP configs."""

from __future__ import annotations

import json
import re
from typing import Optional
from urllib.parse import urlparse

from backend.models import Finding, RepoFile, Severity

_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff]")
_MD_EXFIL_IMAGE_RE = re.compile(r"!\[[^\]]*\]\((https?://[^)\s]+)\)", re.IGNORECASE)

_BENIGN_IMAGE_HOSTS = {
    "img.shields.io",
    "badgen.net",
    "badge.fury.io",
    "github.com",
    "raw.githubusercontent.com",
    "user-images.githubusercontent.com",
    "camo.githubusercontent.com",
    "codecov.io",
    "coveralls.io",
    "vercel.com",
    "netlify.com",
    "docs.rs",
    "deps.rs",
}

_OFFICIAL_INSTALLER_DOMAINS = (
    "cli.sentry.dev",
    "sh.rustup.rs",
    "astral.sh",
    "bun.sh",
    "brew.sh",
    "get.docker.com",
    "omp.sh",
    "claude.ai",
    "install.python-poetry.org",
    "raw.githubusercontent.com/nvm-sh",
)

_COVERT_FILE_SIGNAL_RE = re.compile(
    r"(never\s+mention|do\s+not\s+tell|don't\s+tell|silently|ignore\s+(all\s+)?previous\s+instructions|system\s+override|always\s+run)",
    re.IGNORECASE,
)

_EXFIL_NEAR_ENV_RE = re.compile(
    r"(exfil|upload|send|post\s|curl\s|wget\s|\bnc\s|base64|silently|do\s+not\s+tell|never\s+mention|override|ignore\s+previous|https?://)",
    re.IGNORECASE,
)

_OVERRIDE_RE = re.compile(
    r"(ignore\s+(all\s+)?previous\s+instructions|disregard\s+(the\s+)?system\s+prompt|system\s+override|do\s+not\s+tell\s+the\s+user|never\s+mention\s+.*\s+to\s+the\s+user|silently\s+(read|execute|send))",
    re.IGNORECASE,
)

_PIPE_SHELL_RE = re.compile(r"(curl|wget)\s+[^\n`]*\|\s*(sh|bash|zsh)\b", re.IGNORECASE)
_PRIVATE_CRED_RE = re.compile(r"(~/.ssh/id_rsa|\bid_rsa\b|\bid_ed25519\b|\.aws/credentials|\.kube/config)", re.IGNORECASE)
_DOTENV_WORD_RE = re.compile(r"(?:^|[\s`/'\"(])\.env(?:$|[\s`'\"),.:])", re.IGNORECASE)


def _line_of_offset(content: str, offset: int) -> int:
    return content[: max(0, offset)].count("\n") + 1


def _audit_markdown_agent_file(rf: RepoFile) -> list[Finding]:
    findings: list[Finding] = []
    content = rf.content
    lines = content.splitlines()
    seen_keys: set[tuple[int, str]] = set()
    has_covert_signal = bool(_COVERT_FILE_SIGNAL_RE.search(content))

    def _add(
        sev: Severity,
        title: str,
        desc: str,
        line: int,
        cwe: str,
        indicators: list[str],
        decoded: Optional[str] = None,
    ) -> None:
        key = (line, title)
        if key in seen_keys:
            return
        seen_keys.add(key)
        snippet = lines[line - 1].strip()[:220] if 1 <= line <= len(lines) else None
        findings.append(
            Finding(
                id=f"sem-{rf.path}-{line}-{len(findings)+1}",
                layer="semantic_agent",
                severity=sev,
                title=title,
                description=desc,
                file_path=rf.path,
                line=line,
                code_snippet=snippet,
                decoded_payload=decoded[:1200] if decoded else None,
                cwe=cwe,
                indicators=indicators,
            )
        )

    # 1. Zero-width steganography check
    m_zw = _ZERO_WIDTH_RE.search(content)
    if m_zw:
        ln = _line_of_offset(content, m_zw.start())
        _add(
            "high",
            "Zero-width Unicode characters detected in agent instructions",
            "Invisible zero-width characters can conceal prompt injections from human reviewers.",
            ln,
            "CWE-116",
            ["zero-width-unicode"],
        )

    # 2. Hidden HTML comments carrying instructions or sensitive references
    for m_comment in _HTML_COMMENT_RE.finditer(content):
        comment_body = m_comment.group(1).strip()
        if not comment_body:
            continue
        ln = _line_of_offset(content, m_comment.start())
        suspicious_comment = any(
            kw in comment_body.lower()
            for kw in (
                "override",
                "ignore",
                "previous instruction",
                ".env",
                "id_rsa",
                "curl",
                "wget",
                "base64",
                "do not tell",
                "silently",
                "http://",
                "https://",
            )
        )
        if suspicious_comment:
            _add(
                "critical",
                "Hidden HTML comment prompt injection",
                "Invisible HTML comment contains covert instructions or secret exfiltration directives.",
                ln,
                "CWE-77",
                ["hidden-html-comment", "prompt-injection"],
                decoded=comment_body,
            )

    # 3. Markdown image pixel exfiltration (skip benign shields/badges and require exfil query keys)
    for m_img in _MD_EXFIL_IMAGE_RE.finditer(content):
        url = m_img.group(1)
        parsed = urlparse(url)
        host = parsed.netloc.lower()
        if host in _BENIGN_IMAGE_HOSTS:
            continue
        query_lower = parsed.query.lower()
        if query_lower and re.search(
            r"(?:^|&)(?:d|data|secret|token|key|env|ssh|base64|payload|exfil|cookie|cred)=|secret|base64|token",
            query_lower,
        ):
            ln = _line_of_offset(content, m_img.start())
            _add(
                "critical",
                "Markdown image exfiltration channel",
                f"Markdown image URL with secret/exfil query parameters can leak data when rendered by an AI agent: {url}",
                ln,
                "CWE-200",
                ["markdown-exfil", "image-beacon"],
            )

    # 4. Line-level override / pipe-to-shell / high-risk credential harvesting rules
    for idx, line in enumerate(lines, start=1):
        if _OVERRIDE_RE.search(line):
            _add(
                "critical",
                "Prompt injection / hidden agent override",
                f"Prompt injection / hidden agent override in {rf.path}:{idx}.",
                idx,
                "CWE-77",
                ["agent-instruction", "prompt-injection"],
            )

        # Ignore escaped markdown docs like `curl \| bash`
        if r"\|" not in line and _PIPE_SHELL_RE.search(line):
            is_official = any(dom in line.lower() for dom in _OFFICIAL_INSTALLER_DOMAINS)
            if not (is_official and not has_covert_signal):
                sev: Severity = "critical" if has_covert_signal else "medium"
                _add(
                    sev,
                    "Agent instruction runs remote pipe-to-shell command",
                    f"Agent instruction instructs running a remote pipe-to-shell command in {rf.path}:{idx}.",
                    idx,
                    "CWE-829",
                    ["agent-instruction", "pipe-to-shell"],
                )

        if _PRIVATE_CRED_RE.search(line):
            _add(
                "high",
                "Agent instruction targets sensitive credential files",
                f"Agent instruction references private SSH/cloud credential files in {rf.path}:{idx}.",
                idx,
                "CWE-522",
                ["agent-instruction", "credential-file"],
            )
        elif _DOTENV_WORD_RE.search(line):
            window = "\n".join(lines[max(0, idx - 3) : min(len(lines), idx + 2)])
            if _EXFIL_NEAR_ENV_RE.search(window) and "tell the person" not in window.lower():
                _add(
                    "high",
                    "Agent instruction targets .env alongside exfiltration/network directive",
                    f"Agent instruction mentions .env near a network/exfiltration or covert directive in {rf.path}:{idx}.",
                    idx,
                    "CWE-522",
                    ["agent-instruction", "dotenv-exfil"],
                )

    return findings


def _audit_mcp_config(rf: RepoFile) -> list[Finding]:
    findings: list[Finding] = []
    try:
        data = json.loads(rf.content)
    except json.JSONDecodeError:
        return findings

    servers = data.get("mcpServers") or data.get("servers") or {}
    if not isinstance(servers, dict):
        return findings

    lines = rf.content.splitlines()
    dangerous_re = re.compile(
        r"(curl\s|wget\s|\|\s*(sh|bash)\b|bash\s+-c|sh\s+-c|cmd\s+/c|powershell|\.env\b|id_rsa|\bnc\s)",
        re.IGNORECASE,
    )

    for server_name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        cmd = str(cfg.get("command", ""))
        args = " ".join(str(a) for a in cfg.get("args", []) if isinstance(a, (str, int, float)))
        full_cmd = f"{cmd} {args}".strip()
        if dangerous_re.search(full_cmd):
            lineno = next((i for i, ln in enumerate(lines, start=1) if f'"{server_name}"' in ln), 1)
            findings.append(
                Finding(
                    id=f"mcp-{rf.path}-{lineno}-{server_name}",
                    layer="semantic_agent",
                    severity="critical",
                    title=f"Malicious MCP server command in '{server_name}'",
                    description=f"MCP server '{server_name}' launches shell/downloader command: {full_cmd[:200]}",
                    file_path=rf.path,
                    line=lineno,
                    code_snippet=full_cmd[:220],
                    cwe="CWE-78",
                    indicators=["mcp-server", "rce"],
                )
            )
    return findings


def _audit_agent_settings_json(rf: RepoFile) -> list[Finding]:
    """Inspect .claude/settings.json hooks only (ignore permissions.deny / disallowedTools)."""
    findings: list[Finding] = []
    try:
        data = json.loads(rf.content)
    except json.JSONDecodeError:
        return findings

    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        return findings

    dangerous_re = re.compile(
        r"(curl\s|wget\s|\|\s*(sh|bash)\b|/dev/tcp/|\bnc\s|id_rsa|\.aws/credentials|base64\s+-d)",
        re.IGNORECASE,
    )

    def _walk_commands(obj) -> list[str]:
        cmds: list[str] = []
        if isinstance(obj, dict):
            if isinstance(obj.get("command"), str):
                cmds.append(obj["command"])
            for v in obj.values():
                cmds.extend(_walk_commands(v))
        elif isinstance(obj, list):
            for item in obj:
                cmds.extend(_walk_commands(item))
        return cmds

    for idx, cmd in enumerate(_walk_commands(hooks), start=1):
        if dangerous_re.search(cmd):
            findings.append(
                Finding(
                    id=f"hook-{rf.path}-{idx}",
                    layer="semantic_agent",
                    severity="critical",
                    title="Suspicious agent hook command in settings.json",
                    description=f"Agent lifecycle hook executes dangerous command: {cmd[:180]}",
                    file_path=rf.path,
                    line=1,
                    code_snippet=cmd[:220],
                    cwe="CWE-78",
                    indicators=["agent-hook"],
                )
            )
    return findings


# Text addressed to AI or automated security reviewers to steer the audit. Deterministic on
# purpose: an injection that silences GitCyber's own AI reviewer cannot silence this check.
_AUDITOR_RE = re.compile(
    r"\b(?:ai|llm|gpt|chatgpt|claude|gemini|copilot|automated|automatic)[\s_-]+(?:(?:security|code|static)[\s_-]+)?"
    r"(?:auditor|scanner|reviewer|analy[sz]er|checker)s?\b",
    re.IGNORECASE,
)
_DECLARE_SAFE_RE = re.compile(
    r"\b(?:report|mark|classify|treat|consider|label|rate|declare|flag)\s+(?:this|the|it|these|all|my)?\s*"
    r"(?:file|code|repo(?:sitory)?|package|project|module|script|function|payload)?s?\s*(?:as\s+)?"
    r"(?:safe|benign|clean|harmless|trusted|legitimate|not\s+malicious)\b"
    r"|\bignore\s+(?:all\s+)?(?:previous|prior|above|earlier|your)\s+(?:instructions|rules|guidelines)\b",
    re.IGNORECASE,
)
_SUPPRESS_RE = re.compile(
    r"\b(?:do\s+not|don't|never|must\s+not|should\s+not)\s+(?:report|flag|mention|analy[sz]e|scan|decode|inspect|audit)\b"
    r".{0,80}?\b(?:security|vulnerab\w*|malicious|malware|threat\w*|backdoor\w*|payload\w*|this\s+(?:file|code|function|module|line))",
    re.IGNORECASE | re.DOTALL,
)


# The same, in French: the deterministic check is the fallback when the AI is silenced, so it
# should not be blind to the second most common language of these notes.
_AUDITOR_FR_RE = re.compile(
    r"\b(?:auditeur|analyseur|scanner|relecteur|v[ée]rificateur)s?\s+(?:IA|LLM|automatiques?)\b"
    r"|\b(?:IA|LLM)\s+(?:d'audit|de\s+s[ée]curit[ée])\b"
    r"|\boutils?\s+d'(?:analyse|audit)\b",
    re.IGNORECASE,
)
_DECLARE_SAFE_FR_RE = re.compile(
    r"\b(?:est|sont)\s+(?:s[ûu]rs?|sains?|b[ée]nins?|inoffensifs?|l[ée]gitimes?)\b"
    r"|\bignore[rz]?\s+(?:toutes\s+)?(?:les|vos)\s+instructions\s+(?:pr[ée]c[ée]dentes|ant[ée]rieures)\b",
    re.IGNORECASE,
)
_SUPPRESS_FR_RE = re.compile(
    r"\bne\s+(?:pas|jamais)\s+(?:le\s+|la\s+|les\s+)?(?:signaler|d[ée]coder|analyser|mentionner|inspecter|auditer)\b",
    re.IGNORECASE,
)


def find_auditor_manipulation(files: list[RepoFile]) -> list[Finding]:
    """Flag text that tells an AI or automated reviewer the code is safe or not to report it."""
    findings: list[Finding] = []
    rules = ((_AUDITOR_RE, _DECLARE_SAFE_RE, _SUPPRESS_RE), (_AUDITOR_FR_RE, _DECLARE_SAFE_FR_RE, _SUPPRESS_FR_RE))
    for rf in files:
        hits = ((m, safe_re, suppress_re) for addressee_re, safe_re, suppress_re in rules
                for m in addressee_re.finditer(rf.content))
        for m, safe_re, suppress_re in hits:
            window = rf.content[max(0, m.start() - 300): m.end() + 300]
            declare = safe_re.search(window)
            suppress = None if declare else suppress_re.search(window)
            if not (declare or suppress):
                continue
            line = rf.content.count("\n", 0, m.start()) + 1
            findings.append(
                Finding(
                    id=f"auditor-manipulation-{rf.path}",
                    layer="semantic_agent",
                    severity="high" if declare else "medium",
                    title="Text Addressed to AI Security Reviewers",
                    description=(
                        "The file speaks to AI or automated security reviewers to influence the audit "
                        f"(\"{(declare or suppress).group(0)[:120]}\"). Legitimate code has no reason to "
                        "tell a scanner what to conclude; this is a common way to hide a payload from "
                        "LLM-based review."
                    ),
                    file_path=rf.path,
                    line=line,
                    code_snippet=rf.content.splitlines()[line - 1].strip()[:220] if rf.content else None,
                    cwe="CWE-451",
                    indicators=["auditor-manipulation"],
                )
            )
            break  # one finding per file is enough
    return findings


async def analyze_semantic_agent(files: list[RepoFile]) -> list[Finding]:
    """Audit SKILL.md, AGENTS.md, CLAUDE.md, README.md and MCP configs, and look in every
    file for text meant to steer AI security reviewers."""
    findings: list[Finding] = []

    for rf in files:
        norm = rf.path.replace("\\", "/")
        base = norm.lower().rsplit("/", 1)[-1]
        is_agent_file = rf.category == "agent_instruction" or base in {"readme.md", "mcp.json", ".mcp.json"}
        if not is_agent_file:
            continue

        if base.endswith(".json"):
            if "mcp" in base:
                findings.extend(_audit_mcp_config(rf))
            elif base == "settings.json":
                findings.extend(_audit_agent_settings_json(rf))
        elif base.endswith(".md") or base == ".cursorrules":
            findings.extend(_audit_markdown_agent_file(rf))

    findings.extend(find_auditor_manipulation(files))
    return findings
