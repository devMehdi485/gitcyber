"""Tests for Layer 1B: Dependency parsing and typosquatting detection."""

import asyncio

from backend.analyzers.dependency_audit import audit_dependencies
from backend.models import RepoFile


def test_typosquatting_and_untrusted_url_detection():
    files = [
        RepoFile(
            path="requirements.txt",
            content="fastapi==0.115.0\nreqeusts==2.31.0\ncolourama==0.4.6\n",
            size=60,
            language="text",
            category="dependency",
        ),
        RepoFile(
            path="pyproject.toml",
            content='[project]\nname="x"\ndependencies=["numppy>=1.26", "bad @ git+http://evil.invalid/pkg.git"]\n',
            size=95,
            language="toml",
            category="dependency",
        ),
        RepoFile(
            path="package.json",
            content='{"dependencies":{"axois":"^1.6.0","express":"^4.19.0"}}',
            size=60,
            language="json",
            category="dependency",
        ),
    ]

    deps, findings = asyncio.run(audit_dependencies(files, enable_live_registry=False))
    by_name = {d.name: d for d in deps}

    assert by_name["fastapi"].risk == "safe"
    assert by_name["express"].risk == "safe"

    assert by_name["reqeusts"].risk == "malicious"
    assert by_name["reqeusts"].typosquat_of == "requests"

    assert by_name["colourama"].risk == "malicious"
    assert by_name["colourama"].typosquat_of == "colorama"

    assert by_name["numppy"].risk == "malicious"
    assert by_name["numppy"].typosquat_of == "numpy"

    assert by_name["axois"].risk == "malicious"
    assert by_name["axois"].typosquat_of == "axios"

    assert by_name["bad"].risk == "malicious"
    assert len(findings) == 5
