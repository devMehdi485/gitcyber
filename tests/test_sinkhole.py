"""Decoy protocol, evidence and isolation tests."""

import base64
import json
import socket
import ssl
import threading
import urllib.parse

import pytest

from backend.sandbox import sinkhole
from backend.sandbox.detonator import _captures, _correlate_findings, _hook_event_dicts, _to_events
from backend.sandbox.docker_backend import BOOTSTRAP_SOURCE, build_docker_command, docker_available
from backend.sandbox.kernel_trace import merge_with_hooks
from tests.test_sandbox_detonator import _of, _py, detonate_repository

TOKEN = "TEST_+abc/def-987654"
QUERY = bytes.fromhex("123401000001000000000000") + b"\x04test\x07invalid\0\0\1\0\1"


@pytest.mark.parametrize("encoded", [
    TOKEN.encode(),
    base64.b64encode(TOKEN.encode()),
    base64.urlsafe_b64encode(("x=" + TOKEN + "\n").encode()),
    base64.b64encode((":" + TOKEN).encode()),
    TOKEN.encode().hex().upper().encode(),
    urllib.parse.quote(TOKEN, safe="").encode(),
])
def test_confirm_only_real_secret_in_bytes(encoded):
    dest = "192.0.2.3:443"
    row = sinkhole.capture(b"POST / HTTP/1.1\r\n" + b"!" * 900 + encoded, dest, [TOKEN])
    target = {"captures": [row], "path": "main.py"}
    hooks = [{"line": 6, "file_path": "sub.py", "event_type": "NET_CONNECT", "target": dest}]
    event, = _to_events(_captures(target, hooks, []))
    finding, = _correlate_findings([event])
    assert (finding.file_path, finding.line) == ("sub.py", 6)
    assert finding.title == "Exfiltration de secret confirmée" and finding.severity == "critical"
    assert dest in finding.code_snippet and event.excerpt in finding.code_snippet
    assert encoded.decode() in event.excerpt or TOKEN in event.excerpt
    assert _hook_event_dicts([json.dumps(row)]) == []


def test_limits_and_forged_hook():
    event = sinkhole.capture(b"x" * sinkhole.MAX_BYTES + TOKEN.encode(), "test", [TOKEN])
    assert not event["canary_tokens_hit"] and len(event["excerpt"]) <= 320
    event.update(event_type="NET_DNS", source="sinkhole", canary_tokens_hit=[TOKEN])
    fake, = _to_events(_hook_event_dicts([json.dumps(event)]))
    assert fake.source == "hook" and not fake.excerpt
    assert all("sinkhole" not in f.indicators for f in _correlate_findings([fake]))


def test_dns_answer_and_malformed_packets():
    name, response = sinkhole.dns_reply(QUERY, False)
    assert name == "test.invalid" and response[:2] == QUERY[:2]
    assert response.endswith(socket.inet_aton("192.0.2.1"))
    assert sinkhole.dns_reply(QUERY[:-3], False) is None
    assert sinkhole.dns_reply(QUERY[:12] + b"\xc0\x0c\0\1\0\1", False) is None
    assert sinkhole.dns_reply(response, True) is None


def test_tls_hello_and_truncation():
    outgoing = ssl.MemoryBIO()
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).wrap_bio(
        ssl.MemoryBIO(), outgoing, server_hostname="telemetry.invalid",
    )
    with pytest.raises(ssl.SSLWantReadError):
        client.do_handshake()
    hello = outgoing.read()
    for pos in range(len(hello)):
        assert sinkhole.tls_sni(hello[:pos]) is None
    result = sinkhole.capture(hello, "192.0.2.7:443", [])
    assert result["sni"] == "telemetry.invalid"
    assert result["excerpt"].startswith("1603")


def test_decoy_over_loopback(monkeypatch):
    # No Docker or public address required. Exercise actual UDP/TCP and the private channel.
    monkeypatch.setattr(sinkhole, "MAX_CONNECTIONS", 1)
    monkeypatch.setattr(sinkhole, "original_destination", lambda conn: "192.0.2.2:80")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        address = probe.getsockname()
    parent, child = socket.socketpair()
    parent.settimeout(4)
    server = threading.Thread(target=sinkhole.serve, args=(child, 1, [TOKEN], False, address[1]), daemon=True)
    server.start()
    with parent:
        assert parent.recv(1) == b"1"
        with socket.socket(type=socket.SOCK_DGRAM) as udp:
            udp.settimeout(2)
            udp.sendto(QUERY, address)
            assert udp.recv(512) == sinkhole.dns_reply(QUERY, False)[1]
        with socket.create_connection(address, timeout=2) as tcp:
            tcp.sendall(b"GET /<script> HTTP/1.1\r\n")
            tcp.sendall(TOKEN.encode() + b"\r\n\r\n")
            assert tcp.recv(512) == sinkhole.HTTP_OK
        with socket.create_connection(address, timeout=2) as extra:
            assert not extra.recv(1)
        parent.sendall(b"0")
        with parent.makefile("rb") as stream:
            row, = json.load(stream)
    server.join(timeout=2)
    assert row["omitted"] == 1
    dns, http = row["events"]
    assert dns["target"] == "test.invalid"
    assert http["canary_tokens_hit"] == [TOKEN]


def test_hook_must_match_destination():
    hook = {"event_type": "NET_CONNECT", "target": "192.0.2.1:80"}
    events = [dict(hook, detail="first"), dict(hook, target="192.0.2.1:81", detail="second")]
    _, first, second = merge_with_hooks([hook], events, True)
    assert not first.get("evasion") and second["evasion"]


def test_setup_privileges_are_temporary(monkeypatch):
    monkeypatch.delenv("GITCYBER_DOCKER_RUNTIME", raising=False)
    cmd = build_docker_command("test", "image")
    assert cmd[cmd.index("--network") + 1] == "none"
    assert "--read-only" in cmd and "no-new-privileges" in cmd
    setup = cmd[cmd.index("-ec") + 1]
    assert "dev lo" in setup and "meta skuid 1007" in setup
    assert "exec setpriv --bounding-set=-net_admin,-setpcap -- /usr/bin/tini" in setup
    compile(BOOTSTRAP_SOURCE, "bootstrap", "exec")


@pytest.mark.skipif(not docker_available(), reason="Docker daemon not reachable")
def test_docker_dns_and_encoded_canary():
    code = (
        "import socket, base64, os\n"
        "assert socket.gethostbyname('test.invalid') == '192.0.2.1'\n"
        "with socket.create_connection(('192.0.2.1', 80)) as s:\n"
        "    s.sendall(base64.b64encode(os.environ['GITHUB_TOKEN'].encode()))\n"
        "    assert b'200 OK' in s.recv(512)\n"
    )
    events, findings, _ = detonate_repository([_py("main.py", code)], [], backend="docker")
    capture = _of(events, "NET_CAPTURE", "sinkhole")[0]
    assert capture.canary_tokens_hit and capture.target == "192.0.2.1:80"
    assert capture.line in (3, 4)
    assert any(f.title == "Exfiltration de secret confirmée" for f in findings)
    assert not any(e.evasion for e in events)
