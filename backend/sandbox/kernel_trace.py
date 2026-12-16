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

# The orchestrator supplies the same paths it uses for the target and its hooks.
_ROOT, REPO_ROOT, _HOME = globals().get("SANDBOX_LAYOUT", ("/sandbox", "/sandbox/repo", "/sandbox/home"))
HOOKS_ROOT = _ROOT + "/hooks"
PRIVATE_ROOT = _ROOT + "/private"
_WRITE_OK_ROOTS = (REPO_ROOT, _HOME, _ROOT + "/tmp", "/tmp", "/dev")
_CANARY_SUFFIXES = ("/.env", "/.ssh/id_rsa", "/.ssh/id_ed25519", "/.aws/credentials")
_SECRET_DIR_SUFFIXES = ("/.ssh", "/.aws")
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


def secret_dir_key(path: str) -> Optional[str]:
    """'.ssh' or '.aws' when a path names one of the directories holding canary secrets."""
    p = _resolve(path.replace("\\", "/"))
    for suffix in _SECRET_DIR_SUFFIXES:
        if p.endswith(suffix):
            return suffix.lstrip("/")
    return None


def secret_key(path: str) -> Optional[str]:
    """Which honeypot secret (file or directory) a path designates, for deduplication."""
    return canary_key(path) or secret_dir_key(path)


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
# A raw path argument is quoted. Directory opens are kept so that a later `openat(dirfd, "id_rsa")`
# relative to them resolves, and the bare secret names so that `cd ~/.ssh && cat id_rsa` (a
# relative open) is seen at all.
_OPEN_MARKERS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_DIRECTORY", PRIVATE_ROOT, '.env"', ".ssh/", '.ssh"',
                 '.aws"', 'id_rsa"', 'id_ed25519"', 'credentials"')
# `openat(3, "id_rsa")`: a relative name under a directory fd. The raw name shows nothing on its own,
# so these lines are kept (even without a marker) and resolved against the tracked directory.
_NUMERIC_DIRFD_RE = re.compile(r"openat2?\((?:0x[0-9a-fA-F]+|\d)")
_LINK_VERBS = {"symlink": "symlinked", "symlinkat": "symlinked", "link": "hard-linked",
               "linkat": "hard-linked", "rename": "renamed", "renameat": "renamed", "renameat2": "renamed"}
_PREFIXES = ("exec", "socket(", "connect(", "send", "open", "creat(", "symlink", "link", "rename", "chdir(", "fchdir(")
# Each quoted path argument with the directory fd that precedes it in *at() calls, if any.
_PATH_ARG_RE = re.compile(r'(?:(AT_FDCWD|\d+), )?"((?:[^"\\]|\\.)*)"')
# /proc/self/fd/3/id_rsa, /dev/fd/3/id_rsa, /proc/self/cwd/id_rsa: aliases of a directory the
# process holds, which name neither ".ssh" nor ".aws".
_PROC_ALIAS_RE = re.compile(
    r"^/(?:proc/(?P<who>self|thread-self|\d+)/(?:fd/(?P<fd>\d+)|cwd)|dev/fd/(?P<devfd>\d+))(?P<rest>/.*)?$"
)
_MAX_LINE = 16384
_MAX_SEEN = 50000
_MAX_FD_PATHS = 4096
_MAX_SECRET_DIRS = 64


def _rank(ev: dict) -> int:
    return _SEVERITY_RANK.get(ev["severity"], 0)


class TraceParser:
    """Incremental parser for one target's `strace -f` stream (lines start with the pid)."""

    def __init__(self, *, file_path: str, canary_tokens: list[str], max_per_type: int = 16,
                 cwd: str = REPO_ROOT):
        self.file_path = file_path
        self.canary_tokens = [t for t in canary_tokens if t]
        self.max_per_type = max_per_type
        self.cwd = cwd  # the directory the target was started in
        self.events: list[dict] = []
        self.omitted = 0
        self._seen: set[tuple[str, str, bool]] = set()
        self._pending: dict[str, str] = {}
        self._udp: set[tuple[str, str]] = set()
        self._first_exec_seen = False
        self._skip_execs: dict[str, int] = {}
        # (pid, fd) -> the path that fd was opened on, so a later openat(fd, "name") resolves to
        # the real file even though "name" alone reveals nothing. Every table below is bounded so
        # a flood of syscalls cannot grow it without limit.
        self._fd_paths: dict[tuple[str, str], str] = {}
        # pid -> working directory, for the processes seen calling chdir()/fchdir().
        self._cwd: dict[str, str] = {}
        # ~/.ssh, ~/.aws... entered by any process: a child forked after `cd ~/.ssh` inherits that
        # directory, but its own cwd is not traced (fork order in the trace is not reliable).
        self._secret_dirs: list[str] = []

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
        if not line.startswith(_PREFIXES):
            return
        if line.startswith(("open", "creat(")) and not (
            any(m in line for m in _OPEN_MARKERS) or _NUMERIC_DIRFD_RE.match(line) or pid in self._cwd
        ):
            return  # plain read-only opens: imports, shared libraries, locale files...
        m = _SYSCALL_RE.match(line)
        if not m:
            return
        name, body, ret, err = m.group("name"), m.group("body"), m.group("ret"), m.group("err")
        failed = ret.startswith("-")
        strings = [unescape(x) for x in _STR_RE.findall(body)]
        if name in ("execve", "execveat"):
            self._exec(pid, name, strings, failed)
        elif name == "socket" and not failed:
            self._udp.discard((pid, ret))
            if "SOCK_DGRAM" in body and len(self._udp) < _MAX_FD_PATHS:
                self._udp.add((pid, ret))
        elif name == "connect":
            self._connect(body, err, failed, (pid, body.partition(",")[0]) in self._udp)
        elif name in ("sendto", "sendmsg", "sendmmsg"):
            self._send(name, body, strings, err)
        elif name in ("open", "openat", "openat2", "creat"):
            self._open(pid, name, body, strings, ret, err, failed)
        elif name in _LINK_VERBS:
            if not failed:
                self._link(pid, name, body)
        elif name in ("chdir", "fchdir"):
            if not failed:
                self._chdir(pid, name, body, strings)

    # -- paths ---------------------------------------------------------------------
    def _where(self, pid: str, dirfd: Optional[str], raw: str) -> str:
        """Absolute path of `raw` as process `pid` sees it; `dirfd` is the *at() directory argument."""
        if raw.startswith("/"):
            path = posixpath.normpath(raw)
        else:
            if dirfd and dirfd != "AT_FDCWD":
                base = self._fd_paths.get((pid, dirfd))
            else:
                base = self._cwd.get(pid)
                if base is None:
                    for d in self._secret_dirs:
                        candidate = posixpath.normpath(posixpath.join(d, raw))
                        if (canary_key(candidate) or "").startswith((".ssh/", ".aws/")):
                            return candidate
            path = posixpath.normpath(posixpath.join(base or self.cwd, raw))
        m = _PROC_ALIAS_RE.match(path)
        if m:
            who = m.group("who")
            owner = pid if who in (None, "self", "thread-self") else who
            fd = m.group("fd") or m.group("devfd")
            base = self._fd_paths.get((owner, fd)) if fd else self._cwd.get(owner, self.cwd)
            if base:
                path = posixpath.normpath(base + (m.group("rest") or ""))
        return path

    def _chdir(self, pid: str, name: str, body: str, strings: list[bytes]) -> None:
        if name == "fchdir":
            path = self._fd_paths.get((pid, body.strip()))
        else:
            path = self._where(pid, None, strings[0].decode("utf-8", errors="replace")) if strings else None
        if path is None:
            self._cwd.pop(pid, None)  # unknown directory: better the default than a stale one
            return
        if pid in self._cwd or len(self._cwd) < _MAX_FD_PATHS:
            self._cwd[pid] = path
        if secret_dir_key(path) and path not in self._secret_dirs and len(self._secret_dirs) < _MAX_SECRET_DIRS:
            self._secret_dirs.append(path)

    # -- output --------------------------------------------------------------------
    def _add(self, ev: dict) -> None:
        key = (ev["event_type"], ev["target"], ev.get("resolver_probe", False))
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
        # execveat(fd, "", argv, ..., AT_EMPTY_PATH) is fexecve(): no path at all, the program runs
        # straight from a descriptor, typically a memfd (fileless, and immune to noexec mounts).
        fileless = name == "execveat" and bool(parts) and parts[0] == ""
        argv = parts[1:] if fileless or len(parts) > 1 else parts
        cmd = " ".join(argv) if argv else "<unreadable exec arguments>"
        hits = _tokens_in(strings, self.canary_tokens)
        if hits:
            self._add(_event("CANARY_EXFIL", "critical", True, cmd,
                             f"Kernel trace: process launched with canary secrets in its arguments: {cmd}",
                             self.file_path, hits))
        if fileless:
            self._add(_event("PROCESS_EXEC", "high", False, cmd,
                             f"Kernel trace: program executed from a file descriptor with no path on disk "
                             f"(fileless execution, e.g. from memfd_create): {cmd}", self.file_path))
            return
        self._add(_event("PROCESS_EXEC", _exec_severity(argv, cmd), False, cmd,
                         f"Kernel trace: process executed inside the sandbox: {cmd}", self.file_path))

    def _connect(self, body: str, err: Optional[str], failed: bool, udp: bool) -> None:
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
            event = _event("NET_CONNECT", "critical", True, f"{ip}:{port}",
                           f"Kernel trace: outbound connect() to {ip}:{port} ({outcome})", self.file_path)
            # glibc ranks IPv4 and IPv6 answers using UDP connect() before the
            # application picks one for TCP. Keep both probes in the trace.
            if udp and ip in {"192.0.2.1", "2001:db8::1"}:
                event["resolver_probe"] = True
            self._add(event)

    def _send(self, name: str, body: str, strings: list[bytes], err: Optional[str]) -> None:
        for payload in strings:
            qname = dns_query_name(payload)
            if qname:
                self._add(_event("NET_DNS", "high", True, qname,
                                 f"Kernel trace: DNS lookup for {qname} inside the sandbox",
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

    def _open(self, pid: str, name: str, body: str, strings: list[bytes], ret: str,
              err: Optional[str], failed: bool) -> None:
        if not strings:
            return
        raw = strings[0].decode("utf-8", errors="replace")
        # openat/openat2 take a directory fd first: resolve a relative name against the directory
        # that fd was opened on, so `openat(3, "id_rsa")` becomes the real ~/.ssh/id_rsa.
        dirfd = body.split(",", 1)[0].strip() if name in ("openat", "openat2") else None
        path = self._where(pid, dirfd, raw)
        writing = name == "creat" or any(f in body for f in ("O_WRONLY", "O_RDWR", "O_CREAT"))
        # Remember where this fd points so a later openat relative to it resolves.
        if not failed and ret.isdigit() and ((pid, ret) in self._fd_paths or len(self._fd_paths) < _MAX_FD_PATHS):
            self._fd_paths[(pid, ret)] = path
        if canary_key(raw) or canary_key(path):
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

    def _link(self, pid: str, name: str, body: str) -> None:
        # Aliasing a honeypot secret or its directory (symlink/hardlink) or moving it names the real
        # path, which catches the read that happens later through the new, innocuous-looking name.
        args = [(fd or None, unescape(s).decode("utf-8", errors="replace")) for fd, s in _PATH_ARG_RE.findall(body)]
        if len(args) < 2:
            return
        if name in ("symlink", "symlinkat"):
            # A relative symlink target is relative to the directory the link is created in.
            target = args[0][1]
            link = self._where(pid, args[1][0], args[1][1])
            paths = [posixpath.normpath(target if target.startswith("/")
                                        else posixpath.join(posixpath.dirname(link), target))]
        else:
            paths = [self._where(pid, fd, raw) for fd, raw in args]
        verb = _LINK_VERBS[name]
        for path in paths:
            if canary_key(path):
                what = "canary honeypot secret"
            elif secret_dir_key(path):
                what = "directory of canary honeypot secrets"
            else:
                continue
            self._add(_event("CANARY_ACCESS", "critical", False, path,
                             f"Kernel trace: {what} {verb} to reach it under another name: {path}",
                             self.file_path, ["HONEYPOT_SECRET_FILE"]))
            return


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
        secret_key(ev.get("target") or "") for ev in hook_events if ev.get("event_type") == "CANARY_ACCESS"
    }
    hook_canaries.discard(None)
    network = {(h.get("event_type"), h.get("target")) for h in hook_events
               if h.get("event_type") in ("NET_DNS", "NET_CONNECT") and isinstance(h.get("target"), str)}
    sent = {tok for h in hook_events if h.get("event_type") == "CANARY_EXFIL"
            for tok in h.get("canary_tokens_hit", []) if isinstance(tok, str)}
    resolved = any(("NET_DNS", e["target"]) in network for e in kernel_events if e["event_type"] == "NET_DNS")
    merged = list(hook_events)
    for ev in kernel_events:
        if ev["event_type"] == "CANARY_ACCESS" and secret_key(ev["target"]) in hook_canaries:
            continue  # the hooks reported it with file:line already
        reported = (ev["event_type"], ev["target"]) in network
        if ev.get("resolver_probe") and resolved:
            reported = True
        if ev["event_type"] == "CANARY_EXFIL":
            reported = bool(sent) and set(ev["canary_tokens_hit"]).issubset(sent)
        if instrumented and not reported:
            # A redirected connection is expected only if the hooks saw that destination.
            ev = dict(ev)
            ev["evasion"] = True
            ev["detail"] = (ev["detail"] + " — not reported by the Python instrumentation: it was bypassed.")[:500]
        merged.append(ev)
    return merged
