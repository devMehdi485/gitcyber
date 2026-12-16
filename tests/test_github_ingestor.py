"""GitHub ingestion against a simulated GitHub: hostile names, paths, sizes and answers."""

import asyncio

import httpx
import pytest

from backend.github_ingestor import RepoIngestionError, fetch_repository, parse_repo_identifier

SHA = "0123456789abcdef0123456789abcdef01234567"
PUBLIC = {"full_name": "acme/tool", "private": False, "default_branch": "main"}


def _fake_github(*, meta=PUBLIC, sha=SHA, tree=None, raw=None, calls=None, status=None):
    """Build a MockTransport serving one repository `acme/tool`."""
    raw = raw or {}
    status = status or {}

    def handler(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append(request)
        host, path = request.url.host, request.url.path
        if path in status:
            code, headers = status[path]
            return httpx.Response(code, headers=headers, json={"message": "nope"})
        if host == "api.github.com":
            if path == "/repos/acme/tool":
                return httpx.Response(200, text=meta) if isinstance(meta, str) else httpx.Response(200, json=meta)
            if path.startswith("/repos/acme/tool/commits/"):
                return httpx.Response(200, text=sha)
            if path == f"/repos/acme/tool/git/trees/{SHA}":
                return httpx.Response(200, json=tree)
        if host == "raw.githubusercontent.com" and path.startswith(f"/acme/tool/{SHA}/"):
            rel = path[len(f"/acme/tool/{SHA}/"):]
            if rel in raw:
                body = raw[rel]
                return httpx.Response(200, content=body if isinstance(body, bytes) else body.encode())
        return httpx.Response(404)

    return httpx.MockTransport(handler)


def _blob(path, size=10):
    return {"path": path, "type": "blob", "size": size}


def _fetch(transport, url="acme/tool", max_files=80):
    return asyncio.run(fetch_repository(url, max_files=max_files, transport=transport))


@pytest.mark.parametrize("bad", [
    "../x",
    "acme/..",
    "acme/tool?per_page=100",
    "acme/tool#frag",
    "-acme/tool",
    "https://github.com/acme/tool/tree/../../users",
    "https://github.com/acme/tool/tree/main%2F..%2Fx",
    "acme/tool/tree/feature branch",
    "https://evil.example/acme/tool",
    "https://github.com.evil.example/acme/tool",
])
def test_hostile_identifiers_never_reach_a_url(bad):
    with pytest.raises(RepoIngestionError):
        parse_repo_identifier(bad)


def test_valid_identifiers_still_parse():
    assert parse_repo_identifier("https://github.com/acme/tool.git") == ("acme", "tool", None, False)
    assert parse_repo_identifier("acme/tool/tree/feature/x-1") == ("acme", "tool", "feature/x-1", False)
    assert parse_repo_identifier("github.com/Acme-Co/my_tool.py") == ("Acme-Co", "my_tool.py", None, False)


@pytest.mark.parametrize("meta", [
    {**PUBLIC, "private": True},
    {"full_name": "acme/tool", "default_branch": "main"},  # visibility unknown: refused too
])
def test_private_repositories_are_refused_by_default(meta, monkeypatch):
    monkeypatch.delenv("GITCYBER_ALLOW_PRIVATE_REPOS", raising=False)
    tree = {"tree": [_blob("setup.py")], "truncated": False}
    with pytest.raises(RepoIngestionError, match="private"):
        _fetch(_fake_github(meta=meta, tree=tree, raw={"setup.py": "x = 1\n"}))

    monkeypatch.setenv("GITCYBER_ALLOW_PRIVATE_REPOS", "1")
    snap = _fetch(_fake_github(meta=meta, tree=tree, raw={"setup.py": "x = 1\n"}))
    assert [f.path for f in snap.files] == ["setup.py"]


def test_files_are_read_at_the_pinned_commit_and_unsafe_paths_dropped():
    calls = []
    tree = {"tree": [
        _blob("setup.py"),
        _blob("src/a#b.py"),
        _blob("docs/README.md"),
        _blob("../evil.py"),
        _blob("/abs.py"),
        _blob("a//b.py"),
        _blob("x\\y.py"),
        _blob("ctrl\x01.py"),
        _blob("node_modules/pkg/index.js"),  # not security-relevant: ignored, not "skipped"
        {"path": "lib", "type": "tree"},
        "not-a-dict",
        {"path": "weird.py", "type": "blob", "size": "big"},
    ], "truncated": False}
    raw = {"setup.py": "x = 1\n", "src/a#b.py": "y = 2\n", "docs/README.md": "# hi\n", "weird.py": "z = 3\n"}
    snap = _fetch(_fake_github(tree=tree, raw=raw, calls=calls))

    assert snap.commit_sha == SHA and snap.branch == "main"
    assert sorted(f.path for f in snap.files) == ["docs/README.md", "setup.py", "src/a#b.py", "weird.py"]
    raw_calls = [c for c in calls if c.url.host == "raw.githubusercontent.com"]
    assert raw_calls and all(f"/{SHA}/" in c.url.path for c in raw_calls)  # never the moving branch
    assert any(c.url.raw_path.endswith(b"/src/a%23b.py") for c in raw_calls)  # '#' is encoded
    assert snap.coverage.skipped_unsafe_path == 5
    assert snap.coverage.complete is False


def test_sizes_are_enforced_on_the_bytes_received():
    tree = {"tree": [_blob("big.py", size=10), _blob("blob.py"), _blob("ok.py"), _blob("huge.py", size=10**7)]}
    raw = {"big.py": "a" * 200_000, "blob.py": b"\x00\x01binary", "ok.py": "ok = True\n"}
    snap = _fetch(_fake_github(tree=tree, raw=raw))
    assert [f.path for f in snap.files] == ["ok.py"]
    cov = snap.coverage
    assert (cov.eligible_files, cov.skipped_oversize, cov.skipped_unreadable) == (4, 2, 1)
    assert cov.complete is False


def test_partial_trees_and_file_limits_are_reported():
    tree = {"tree": [_blob(f"m{i}.py") for i in range(5)], "truncated": True}
    raw = {f"m{i}.py": "x = 1\n" for i in range(5)}
    cov = _fetch(_fake_github(tree=tree, raw=raw), max_files=2).coverage
    assert (cov.eligible_files, cov.fetched_files, cov.skipped_by_limit) == (5, 2, 3)
    assert cov.tree_truncated is True and cov.complete is False


def test_complete_scan_is_marked_complete():
    tree = {"tree": [_blob("main.py")], "truncated": False}
    cov = _fetch(_fake_github(tree=tree, raw={"main.py": "x = 1\n"})).coverage
    assert cov.complete is True and cov.fetched_files == cov.eligible_files == 1


@pytest.mark.parametrize("kwargs, message", [
    ({"meta": "<html>not json</html>"}, "unreadable"),
    ({"meta": ["a", "list"]}, "unexpected"),
    ({"tree": {"tree": "nope"}}, "unexpected file tree"),
    ({"sha": "main; rm -rf /"}, "unexpected commit id"),
    ({"meta": {**PUBLIC, "default_branch": "../../x"}}, "Invalid branch"),
    ({"meta": {**PUBLIC, "full_name": "evil/.."}}, "Invalid GitHub repository name"),
    ({"status": {"/repos/acme/tool": (403, {"x-ratelimit-remaining": "0"})}}, "rate limit"),
    ({"status": {"/repos/acme/tool": (429, {})}}, "rate limit"),
    ({"status": {"/repos/acme/tool": (404, {})}}, "not found"),
    ({"status": {"/repos/acme/tool": (500, {})}}, "HTTP 500"),
    ({"status": {"/repos/acme/tool/commits/main": (422, {})}}, "not found"),
])
def test_hostile_or_broken_github_answers_become_clean_errors(kwargs, message):
    kwargs.setdefault("tree", {"tree": [_blob("setup.py")]})
    with pytest.raises(RepoIngestionError, match=message):
        _fetch(_fake_github(**kwargs))


def test_demo_snapshot_is_complete():
    snap = asyncio.run(fetch_repository("demo/clean-fastapi-starter"))
    assert snap.is_demo and snap.coverage.complete and snap.commit_sha is None


def test_lockfiles_are_fetched_apart_from_the_analyzed_files():
    tree = {"tree": [
        _blob("package.json", 30), _blob("package-lock.json", 900_000), _blob("api/poetry.lock", 50),
        _blob("node_modules/x/package-lock.json", 50), _blob("huge/yarn.lock", 5_000_000),
    ]}
    raw = {"package.json": '{"dependencies":{"lodash":"^4.17.0"}}', "package-lock.json": "x" * 900_000,
           "api/poetry.lock": '[[package]]\nname = "requests"\nversion = "2.19.0"\n'}
    snap = _fetch(_fake_github(tree=tree, raw=raw))
    # Code analyzers never see them; the dependency audit gets them, above the per-file cap.
    assert [f.path for f in snap.files] == ["package.json"]
    assert sorted(f.path for f in snap.lockfiles) == ["api/poetry.lock", "package-lock.json"]
    assert snap.coverage.skipped_oversize == 1 and not snap.coverage.complete  # the 5 MB yarn.lock
