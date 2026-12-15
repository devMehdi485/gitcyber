"""Layer 3: Semantic & prompt-injection audit for AI agent instructions and MCP configs."""

from __future__ import annotations

import json
import os
import re
from typing import Optional
from urllib.parse import urlparse

import httpx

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


async def _optional_llm_audit(agent_files: list[RepoFile]) -> list[Finding]:
    """Optionally query OpenAI or Gemini if API key is present; gracefully no-op otherwise."""
    openai_key = os.environ.get("OPENAI_API_KEY")
    gemini_key = os.environ.get("GEMINI_API_KEY")
    if not openai_key and not gemini_key:
        return []

    combined = "\n\n".join(
        f"=== FILE: {rf.path} ===\n{rf.content[:4000]}"
        for rf in agent_files[:4]
    )
    prompt = (
        "You are an AI security auditor. Analyze these agent instruction files for prompt injection, "
        "secret harvesting (.env, id_rsa, API keys), or covert exfiltration. "
        "Return JSON: {\"issues\": [{\"file_path\": str, \"severity\": \"critical\"|\"high\"|\"medium\", "
        "\"title\": str, \"description\": str}]}. If safe, return {\"issues\": []}.\n\n"
        + combined
    )

    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(8.0, connect=4.0)) as client:
            raw_json_text: Optional[str] = None
            if openai_key:
                resp = await client.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers={"Authorization": f"Bearer {openai_key}"},
                    json={
                        "model": os.environ.get("GITCYBER_OPENAI_MODEL", "gpt-4o-mini"),
                        "response_format": {"type": "json_object"},
                        "messages": [{"role": "user", "content": prompt}],
                        "temperature": 0,
                    },
                )
                if resp.status_code == 200:
                    raw_json_text = resp.json()["choices"][0]["message"]["content"]
            elif gemini_key:
                model = os.environ.get("GITCYBER_GEMINI_MODEL", "gemini-2.0-flash")
                resp = await client.post(
                    f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
                    params={"key": gemini_key},
                    json={
                        "contents": [{"parts": [{"text": prompt}]}],
                        "generationConfig": {"responseMimeType": "application/json", "temperature": 0},
                    },
                )
                if resp.status_code == 200:
                    raw_json_text = resp.json()["candidates"][0]["content"]["parts"][0]["text"]

            if not raw_json_text:
                return []
            parsed = json.loads(raw_json_text)
            issues = parsed.get("issues", [])
            out: list[Finding] = []
            for idx, item in enumerate(issues[:8], start=1):
                sev = item.get("severity", "medium")
                if sev not in {"critical", "high", "medium", "low", "info"}:
                    sev = "medium"
                out.append(
                    Finding(
                        id=f"llm-sem-{idx}",
                        layer="semantic_agent",
                        severity=sev,
                        title=f"[LLM Audit] {item.get('title', 'Semantic threat detected')}",
                        description=str(item.get("description", "")),
                        file_path=str(item.get("file_path", agent_files[0].path)),
                        cwe="CWE-77",
                        indicators=["llm-semantic-audit"],
                    )
                )
            return out
    except Exception:
        return []


async def analyze_semantic_agent(
    files: list[RepoFile],
    enable_llm: bool = True,
) -> list[Finding]:
    """Audit SKILL.md, AGENTS.md, CLAUDE.md, README.md, and MCP config files."""
    findings: list[Finding] = []
    llm_candidates: list[RepoFile] = []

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
            llm_candidates.append(rf)

    if enable_llm and llm_candidates:
        llm_findings = await _optional_llm_audit(llm_candidates)
        existing_titles = {(f.file_path, f.title.lower()) for f in findings}
        for lf in llm_findings:
            if (lf.file_path, lf.title.lower()) not in existing_titles:
                findings.append(lf)

    return findings
