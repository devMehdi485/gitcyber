"""Native startup/build analysis stays static, scoped and bounded."""

import pytest

from backend.analyzers.static_ast import analyze_static_ast
from backend.github_ingestor import classify_file, should_fetch_file
from backend.models import RepoFile
from backend.sandbox.detonator import build_detonation_plan


def analyze(path, source):
    lang, category = classify_file(path)
    assert should_fetch_file(path, len(source))
    file = RepoFile(path=path, language=lang, category=category, content=source, size=len(source))
    findings, edges = analyze_static_ast([file])
    assert not edges and not build_detonation_plan([file], findings)
    assert not any("analysis-error" in f.indicators for f in findings)
    return findings


def test_rust_build_is_prioritized_and_ordinary_rust_skipped():
    assert classify_file("crates/a/build.rs") == ("rust", "build")
    assert not should_fetch_file("src/lib.rs", 150)
    assert classify_file("pkg/probe.go") == ("go", "code")


@pytest.mark.parametrize("path, text, severity, line", [
    ("pkg/build.rs", 'fn main() {\n std::process::Command::new(\n "sh");\n}', "high", 2),
    ("build.rs", 'fn main() { std::env::var("GITHUB_TOKEN");\n reqwest::blocking::get(url); }', "critical", 1),
    ("build.rs", 'let key = std::fs::read_to_string(r#"~/.ssh/id_rsa"#);', "high", 1),
    ("pkg/start.go", 'package x\nfunc init() { if ok { os.Getenv("AWS_SECRET_ACCESS_KEY") }\n http.Post(url, t, body) }', "critical", 2),
    ("a.go", 'package a\nfunc init() {\n exec.CommandContext(ctx, "/bin/bash") }', "high", 3),
    ("a.go", 'func init() {\n net.Dial("tcp", dest) }', "medium", 2),
    ("a.go", 'package a\n//go:generate curl https://example.invalid/data', "high", 2),
    ("a.go", 'package a\n//go:generate -command fetch wget\n//go:generate fetch file', "high", 3),
    ("a.go", 'package a\nvar text = `\n//go:generate sh test.sh\n`', "high", 3),
])
def test_sensitive_operation(path, text, severity, line):
    alert, = analyze(path, text)
    assert alert.severity == severity and alert.line == line and alert.file_path == path
    assert alert.code_snippet == text.splitlines()[line - 1].strip()


@pytest.mark.parametrize("path, text", [
    ("build.rs", 'println!("cargo:rerun-if-changed=build.rs"); std::env::var("OUT_DIR");'),
    ("build.rs", '/* Command::new("sh") */ let note = r#"env::var("API_KEY")"#;'),
    ("a.go", 'package a\n//go:generate gofmt -w file.go\n// go:generate sh comment'),
    ("a.go", 'func init() { println("}") }\nfunc helper() { http.Get(url) }'),
    ("a.go", 'func init() { /* net.Dial("tcp", addr) */ os.Getenv("PATH") }'),
    ("a.go", 'func init() { fmt.Println(`exec.Command("sh")`) }'),
])
def test_benign_builds_and_quoted_examples(path, text):
    assert not analyze(path, text)


def test_distinct_initializers_do_not_form_a_chain():
    alerts = analyze("a.go", 'func init() { os.Getenv("GITHUB_TOKEN") }\nfunc init() { http.Get(url) }')
    assert [a.severity for a in alerts] == ["high", "medium"]


def test_flood_of_directives_does_not_hide_initializer():
    alerts = analyze("a.go", "//go:generate sh test.sh\n" * 5000 + 'func init() { os.Open(".env") }')
    assert len(alerts) <= 24
    assert "secret" in alerts[-1].indicators and alerts[-1].line == 5001
