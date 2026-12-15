"""Regression tests ensuring benign real-world patterns do not trigger false positives."""

import asyncio

import pytest

from backend.analyzers.dependency_audit import audit_dependencies
from backend.analyzers.semantic_agent import analyze_semantic_agent
from backend.analyzers.static_ast import analyze_static_ast
from backend.models import RepoFile
from backend.sandbox.detonator import detonate_repository
from backend.sandbox.docker_backend import docker_available


def test_figma_dotenv_token_check_is_not_flagged():
    files = [
        RepoFile(
            path="skills/figma/SKILL.md",
            content=(
                "`FIGMA_TOKEN` in the shell or the project `.env`. "
                "Check it exists before the first command; if not, tell the person how to make one and stop: "
                "figma.com -> Settings -> Security -> Personal access tokens, read-only File content."
            ),
            size=200,
            language="markdown",
            category="agent_instruction",
        )
    ]
    findings = asyncio.run(analyze_semantic_agent(files, enable_llm=False))
    assert findings == []


def test_shields_badge_and_claude_settings_deny_are_safe():
    files = [
        RepoFile(
            path="README.md",
            content="[![Linux](https://img.shields.io/badge/Linux-download-orange?style=for-the-badge&logo=linux)](doc/linux.md)\n",
            size=120,
            language="markdown",
            category="doc",
        ),
        RepoFile(
            path=".claude/settings.json",
            content='{"permissions":{"deny":["Read(.env)","Read(~/.ssh/id_rsa)"]}}',
            size=70,
            language="json",
            category="agent_instruction",
        ),
    ]
    findings = asyncio.run(analyze_semantic_agent(files, enable_llm=False))
    assert findings == []


def test_js_process_env_and_comment_eval_and_sha256sum_not_flagged():
    files = [
        RepoFile(
            path="vite.config.js",
            content=(
                "// Pure eval helper note\n"
                "import { spawn } from 'node:child_process';\n"
                "const target = process.env.LD_API_TARGET || 'http://127.0.0.1:9000';\n"
            ),
            size=130,
            language="javascript",
            category="code",
        ),
        RepoFile(
            path=".github/workflows/release.yml",
            content='ACTUAL=$(curl -fsSL "${BASE_URL}/${ARCHIVE}" | tee "${ARCHIVE}" | sha256sum | awk \'{print $1}\')\n',
            size=95,
            language="yaml",
            category="build",
        ),
    ]
    findings, _ = analyze_static_ast(files)
    assert all(f.severity in {"low", "info"} for f in findings)


def test_legitimate_dependencies_not_flagged_as_typosquats():
    files = [
        RepoFile(
            path="requirements.txt",
            content="numba==0.62.1\nhttpx2==2.16.0\n",
            size=40,
            language="text",
            category="dependency",
        ),
        RepoFile(
            path="package.json",
            content='{"dependencies":{"qs":"^6.16.0","cypress":"^15.21.1"}}',
            size=60,
            language="json",
            category="dependency",
        ),
    ]
    deps, findings = asyncio.run(audit_dependencies(files, enable_live_registry=False))
    assert all(d.risk == "safe" for d in deps)
    assert findings == []


@pytest.mark.parametrize("backend", [
    "local",
    pytest.param("docker", marks=pytest.mark.skipif(not docker_available(), reason="Docker daemon not reachable")),
])
def test_python_getenv_and_stdlib_platform_probe_in_sandbox(backend):
    files = [
        RepoFile(
            path="app.py",
            content=(
                "import os\n"
                "import platform\n"
                'key = os.getenv("OPENAI_API_KEY")\n'
                'mod = "free_claude_code.config.env_migrations.consolidate"\n'
                "ver = platform.win32_ver()\n"
            ),
            size=140,
            language="python",
            category="code",
        )
    ]
    static_findings, _ = analyze_static_ast(files)
    assert static_findings == []

    events, sbx_findings, executed = detonate_repository(files, static_findings, backend=backend)
    assert executed == ["app.py"]
    assert events == []
    assert sbx_findings == []
