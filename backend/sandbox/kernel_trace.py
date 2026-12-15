"""Turn the sandbox's strace output into kernel-level SandboxEvents.

`strace -f -x` streams every traced syscall of a target into a root-only FIFO. The
orchestrator feeds that stream, line by line, to a `TraceParser` (this module is shipped
into the container and run there), so nothing is truncated and nothing touches disk: a
target that floods the trace only slows itself down (strace blocks on the FIFO). The
parser keeps one event per distinct action, with a quota per event type: noise of one
kind (say, thousands of failed writes) can only push out evidence of that same kind, the
least severe first, and everything dropped is counted and reported. Burying a canary read
or a DNS lookup under noise therefore neither hides it nor goes unnoticed.

`merge_with_hooks` then correlates kernel events with those reported by the in-process
Python hooks:

* a kernel event that the hooks also reported is dropped (the hook event carries the
  file:line attribution);
* for an instrumented Python target, a kernel event the hooks did NOT report means the
  code bypassed or disabled them: it is kept and flagged `evasion=True`;
* for Node.js, shell, make and npm scripts there are no hooks, so kernel events are the
  primary evidence.
"""

from __future__ import annotations

import ipaddress
import posixpath
import re
from typing import Iterable, Optional

REPO_ROOT = "/sandbox/repo"
HOOKS_ROOT = "/sandbox/hooks"
PRIVATE_ROOT = "/sandbox/private"
_WRITE_OK_ROOTS = ("/sandbox/repo", "/sandbox/home", "/sandbox/tmp", "/tmp", "/dev")
_CANARY_SUFFIXES = ("/.env", "/.ssh/id_rsa", "/.ssh/id_ed25519", "/.aws/credentials")
_NET_TOOLS = {
    "curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ssh", "scp", "sftp",
    "ftp", "tftp", "rsync", "nslookup", "dig", "host",
}

_SYSCALL_RE = re.compile(
    r"^(?P<name>[a-z0-9_]+)\((?P<body>.*)\)\s+=\s+(?P<ret>-?\d+|\?|0x[0-9a-fA-F]+)"
    r"(?:\s+(?P<err>E[A-Z0-9]+))?"
)
_STR_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
_INET_RE = re.compile(r'sa_family=AF_INET, sin_port=htons\((\d+)\), sin_addr=inet_addr\("([0-9.]+)"\)')
_INET6_RE = re.compile(r'sa_family=AF_INET6, sin6_port=htons\((\d+)\).*?inet_pton\(AF_INET6, "([0-9a-fA-F:.]+)"')
_RESUMED_RE = re.compile(r"^<\.\.\. [a-z0-9_]+ resumed>\s?(?P<rest>.*)$")
_SIMPLE_ESCAPES = {"n": 10, "t": 9, "r": 13, "v": 11, "f": 12, "a": 7, "b": 8, '"': 34, "\\": 92}


def unescape(s: str) -> bytes:
    """Decode a strace string literal (with -x, non-ASCII bytes are \\xNN)."""
    out = bytearray()
    i = 0
    n = len(s)
    while i < n:
        c = s[i]
        if c == "\\" and i + 1 < n:
            nxt = s[i + 1]
            if nxt == "x" and i + 3 < n:
                try:
                    out.append(int(s[i + 2:i + 4], 16))
                    i += 4
                    continue
                except ValueError:
                    pass
            if nxt in "01234567":
                j = i + 1
                digits = ""
                while j < n and len(digits) < 3 and s[j] in "01234567":
                    digits += s[j]
                    j += 1
                out.append(int(digits, 8) & 0xFF)
                i = j
                continue
            if nxt in _SIMPLE_ESCAPES:
                out.append(_SIMPLE_ESCAPES[nxt])
                i += 2
                continue
            out.extend(nxt.encode("utf-8"))
            i += 2
            continue
        out.extend(c.encode("utf-8"))
        i += 1
    return bytes(out)


def dns_query_name(payload: bytes) -> Optional[str]:
    """Return the QNAME of a DNS query packet, or None if it is not one."""
    if len(payload) < 17:
        return None
    if payload[2] & 0x80 or int.from_bytes(payload[4:6], "big") < 1:
        return None
    labels: list[str] = []
    i = 12
    while i < len(payload):
        size = payload[i]
        if size == 0:
            return ".".join(labels) or None
        if size > 63 or i + 1 + size > len(payload):
            return None
        labels.append(payload[i + 1:i + 1 + size].decode("ascii", errors="replace"))
        i += 1 + size
    return None


def _is_loopback(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


def _under(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip("/") + "/")


def _resolve(path: str) -> str:
    return posixpath.normpath(path if path.startswith("/") else posixpath.join(REPO_ROOT, path))


def canary_key(path: str) -> Optional[str]:
    """Identify which canary a path points to ('repo/.env', 'home/.env', '.ssh/id_rsa', ...)."""
    p = _resolve(path.replace("\\", "/"))
    if p.endswith("/.env"):
        return "repo/.env" if _under(p, REPO_ROOT) else "home/.env"
    for suffix in _CANARY_SUFFIXES[1:]:
        if p.endswith(suffix):
            return suffix.lstrip("/")
    return None


def _tokens_in(blobs: Iterable[bytes], tokens: list[str]) -> list[str]:
    text = "\n".join(b.decode("latin-1") for b in blobs)
    return [t for t in tokens if t and t in text]


def _event(etype, severity, blocked, target, detail, file_path, hits=None) -> dict:
    return {
        "timestamp": 0.0,
        "event_type": etype,
        "severity": severity,
        "blocked": blocked,
        "file_path": file_path,
        "line": None,
        "target": str(target)[:300],
        "detail": str(detail)[:500],
        "canary_tokens_hit": hits or [],
        "stack": [],
        "source": "kernel",
        "evasion": False,
    }


def _exec_severity(argv: list[str], cmd: str) -> str:
    words = {posixpath.basename(w) for w in cmd.replace("|", " ").replace(";", " ").split()}
    if words & _NET_TOOLS:
        return "high"
    if "base64" in words or "xxd" in words:
        return "medium"
    return "low"


_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_OPEN_MARKERS = ("O_WRONLY", "O_RDWR", "O_CREAT", PRIVATE_ROOT, '.env"', ".ssh/", ".aws/credentials")
_MAX_LINE = 16384
_MAX_SEEN = 50000


def _rank(ev: dict) -> int:
    return _SEVERITY_RANK.get(ev["severity"], 0)


class TraceParser:
    """Incremental parser for one target's `strace -f` stream (lines start with the pid)."""

    def __init__(self, *, file_path: str, canary_tokens: list[str], max_per_type: int = 16):
        self.file_path = file_path
        self.canary_tokens = [t for t in canary_tokens if t]
        self.max_per_type = max_per_type
        self.events: list[dict] = []
        self.omitted = 0
        self._seen: set[tuple[str, str]] = set()
        self._pending: dict[str, str] = {}
        self._first_exec_seen = False
        self._skip_execs: dict[str, int] = {}

    # -- stream input --------------------------------------------------------------
    def feed_line(self, line: str) -> None:
        """Feed one raw line of `strace -f -o` output."""
        pid, _, rest = line[:_MAX_LINE].partition(" ")
        rest = rest.lstrip()
        if not pid.isdigit() or not rest:
            return
        if rest.endswith("<unfinished ...>"):
            self._pending[pid] = rest[: -len("<unfinished ...>")].rstrip()
            return
        if rest.startswith("<... "):
            m = _RESUMED_RE.match(rest)
            head = self._pending.pop(pid, None)
            if not m or head is None:
                return
            rest = head + m.group("rest")
        self.feed(pid, rest)

    def feed(self, pid: str, line: str) -> None:
        """Feed one complete syscall line of process `pid`."""
        if not line.startswith(("exec", "connect(", "send", "open", "creat(")):
            return
        if line.startswith(("open", "creat(")) and not any(m in line for m in _OPEN_MARKERS):
            return  # plain read-only opens: imports, shared libraries, locale files...
        m = _SYSCALL_RE.match(line)
        if not m:
            return
        name, body, ret, err = m.group("name"), m.group("body"), m.group("ret"), m.group("err")
        failed = ret.startswith("-")
        strings = [unescape(x) for x in _STR_RE.findall(body)]
        if name in ("execve", "execveat"):
            self._exec(pid, name, strings, failed)
        elif name == "connect":
            self._connect(body, err, failed)
        elif name in ("sendto", "sendmsg", "sendmmsg"):
            self._send(name, body, strings, err)
        elif name in ("open", "openat", "openat2", "creat"):
            self._open(name, body, strings, err, failed)

    # -- output --------------------------------------------------------------------
    def _add(self, ev: dict) -> None:
        key = (ev["event_type"], ev["target"])
        if key in self._seen:
            return
        if len(self._seen) < _MAX_SEEN:
            self._seen.add(key)
        same = [i for i, e in enumerate(self.events) if e["event_type"] == ev["event_type"]]
        if len(same) < self.max_per_type:
            self.events.append(ev)
            return
        self.omitted += 1
        lowest = min(same, key=lambda i: (_rank(self.events[i]), -i))
        if _rank(self.events[lowest]) < _rank(ev):
            del self.events[lowest]
            self.events.append(ev)

    # -- syscalls ------------------------------------------------------------------
    def _exec(self, pid: str, name: str, strings: list[bytes], failed: bool) -> None:
        if failed:
            return
        if not self._first_exec_seen:
            # The very first exec is the sandbox's launcher (setpriv); it and the
            # interpreter it starts are the sandbox's own, not the target's doing.
            self._first_exec_seen = True
            if strings and b"setpriv" in strings[0]:
                self._skip_execs[pid] = 2
        if self._skip_execs.get(pid, 0) > 0:
            self._skip_execs[pid] -= 1
            return
        parts = [x.decode("utf-8", errors="replace") for x in strings]
        if name == "execveat" and parts:
            parts = parts[1:] if parts[0] == "" else parts
        argv = parts[1:] if len(parts) > 1 else parts
        cmd = " ".join(argv) if argv else "<unreadable exec arguments>"
        hits = _tokens_in(strings, self.canary_tokens)
        if hits:
            self._add(_event("CANARY_EXFIL", "critical", True, cmd,
                             f"Kernel trace: process launched with canary secrets in its arguments: {cmd}",
                             self.file_path, hits))
        self._add(_event("PROCESS_EXEC", _exec_severity(argv, cmd), False, cmd,
                         f"Kernel trace: process executed inside the sandbox: {cmd}", self.file_path))

    def _connect(self, body: str, err: Optional[str], failed: bool) -> None:
        m4 = _INET_RE.search(body) or _INET6_RE.search(body)
        if not m4:
            return
        port, ip = int(m4.group(1)), m4.group(2)
        if _is_loopback(ip):
            return  # loopback DNS sockets: the query itself shows up in send*
        outcome = err or ("connected" if not failed else "failed")
        if port == 53:
            self._add(_event("NET_DNS", "high", True, f"{ip}:53",
                             f"Kernel trace: connection to DNS resolver {ip}:53 ({outcome})", self.file_path))
        else:
            self._add(_event("NET_CONNECT", "critical", True, f"{ip}:{port}",
                             f"Kernel trace: outbound connect() to {ip}:{port} ({outcome})", self.file_path))

    def _send(self, name: str, body: str, strings: list[bytes], err: Optional[str]) -> None:
        for payload in strings:
            qname = dns_query_name(payload)
            if qname:
                self._add(_event("NET_DNS", "high", True, qname,
                                 f"Kernel trace: DNS lookup for {qname} (no network: never resolved)",
                                 self.file_path))
        hits = _tokens_in(strings, self.canary_tokens)
        if hits:
            self._add(_event("CANARY_EXFIL", "critical", True, f"{name}() payload",
                             f"Kernel trace: canary secrets found in an outbound {name}() payload",
                             self.file_path, hits))
        m4 = _INET_RE.search(body) or _INET6_RE.search(body)
        if m4 and not _is_loopback(m4.group(2)):
            ip, port = m4.group(2), int(m4.group(1))
            self._add(_event("NET_CONNECT", "critical", True, f"{ip}:{port}",
                             f"Kernel trace: {name}() to {ip}:{port} ({err or 'sent'})", self.file_path))

    def _open(self, name: str, body: str, strings: list[bytes], err: Optional[str], failed: bool) -> None:
        if not strings:
            return
        raw = strings[0].decode("utf-8", errors="replace")
        path = _resolve(raw)
        writing = name == "creat" or any(f in body for f in ("O_WRONLY", "O_RDWR", "O_CREAT"))
        if canary_key(raw):
            self._add(_event("CANARY_ACCESS", "critical", False, path,
                             f"Kernel trace: canary honeypot secret file opened: {path}"
                             + (f" ({err})" if failed else ""), self.file_path, ["HONEYPOT_SECRET_FILE"]))
            return
        if _under(path, PRIVATE_ROOT) or (writing and _under(path, HOOKS_ROOT)):
            self._add(_event("HOOK_TAMPER", "critical", True, path,
                             f"Kernel trace: attempt to reach the sandbox's evidence or hooks: {path} "
                             f"({err or 'opened'})", self.file_path))
            return
        if writing and not any(_under(path, r) for r in _WRITE_OK_ROOTS):
            self._add(_event("FILE_WRITE", "critical", failed, path,
                             f"Kernel trace: write outside the sandbox workspace: {path} ({err or 'succeeded'})",
                             self.file_path))


def parse_target_trace(
    trace: dict[str, list[str]],
    *,
    file_path: str,
    canary_tokens: list[str],
    max_per_type: int = 16,
) -> list[dict]:
    """Parse already-split per-pid lines (no pid prefix) into kernel event dicts."""
    parser = TraceParser(file_path=file_path, canary_tokens=canary_tokens, max_per_type=max_per_type)

    def sort_key(item):
        return int(item[0]) if item[0].isdigit() else 0

    for pid, lines in sorted(trace.items(), key=sort_key):
        for line in lines:
            parser.feed_line(f"{pid} {line}")
    return parser.events


def merge_with_hooks(hook_events: list[dict], kernel_events: list[dict], instrumented: bool) -> list[dict]:
    """Combine hook and kernel events for one target, flagging instrumentation evasion."""
    hook_canaries = {
        canary_key(ev.get("target", "")) for ev in hook_events if ev.get("event_type") == "CANARY_ACCESS"
    }
    merged = list(hook_events)
    for ev in kernel_events:
        if ev["event_type"] == "CANARY_ACCESS" and canary_key(ev["target"]) in hook_canaries:
            continue  # the hooks reported it with file:line already
        if instrumented:
            # The Python hooks stop network, exec and out-of-tree writes before the syscall
            # and report every canary read. Seeing any of them in the kernel trace means the
            # code went around the instrumentation.
            ev = dict(ev)
            ev["evasion"] = True
            ev["detail"] = (ev["detail"] + " — not reported by the Python instrumentation: it was bypassed.")[:500]
        merged.append(ev)
    return merged
