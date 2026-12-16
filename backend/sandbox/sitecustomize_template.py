"""Python sitecustomize.py & runner templates for runtime Canary Sandbox interception."""

from __future__ import annotations

SITECUSTOMIZE_SOURCE = r'''"""GitCyber Canary Sandbox runtime hook (auto-loaded via sitecustomize)."""

import base64
import builtins
import http.client
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse
import urllib.request

_CONFIG_PATH = os.environ.get("GITCYBER_SANDBOX_CONFIG", "")

# Capture unhooked originals immediately before installing any hooks.
_orig_open = builtins.open
_orig_io_open = io.open
_orig_socket_connect = socket.socket.connect
_orig_socket_connect_ex = socket.socket.connect_ex
_orig_socket_send = socket.socket.send
_orig_socket_sendall = socket.socket.sendall
_orig_create_connection = socket.create_connection
_orig_getaddrinfo = socket.getaddrinfo
_orig_gethostbyname = socket.gethostbyname
_orig_urlopen = urllib.request.urlopen
_orig_http_request = http.client.HTTPConnection.request
_orig_popen_init = subprocess.Popen.__init__
_orig_os_system = os.system
_orig_os_popen = os.popen
_orig_os_remove = os.remove
_orig_os_unlink = os.unlink
_orig_shutil_rmtree = shutil.rmtree

_LOG_LOCK = threading.Lock()
_HOOK_STATE = threading.local()


def _norm(path_str: str) -> str:
    return os.path.normcase(os.path.abspath(path_str))


def _load_config() -> dict:
    if not _CONFIG_PATH or not os.path.exists(_CONFIG_PATH):
        return {}
    with _orig_open(_CONFIG_PATH, "r", encoding="utf-8") as fh:
        return json.load(fh)


_CFG = _load_config()
_ENABLED = bool(_CFG)

if _ENABLED:
    # Only replay targets receive a simulated wall clock. The supervisor measures
    # its deadline in another process with the real monotonic clock.
    _days = int(os.environ.get("GITCYBER_CLOCK_DAYS", "0"))
    if _days:
        import datetime as _dt

        _offset = _days * 86400
        _real_time, _real_ns, _real_sleep = time.time, time.time_ns, time.sleep
        _real_local, _real_gmt = time.localtime, time.gmtime

        class _FutureDateTime(_dt.datetime):
            @classmethod
            def now(cls, tz=None):
                return cls.fromtimestamp(_real_time() + _offset, tz)

            @classmethod
            def utcnow(cls):
                return cls.now(_dt.timezone.utc).replace(tzinfo=None)

        class _FutureDate(_dt.date):
            @classmethod
            def today(cls):
                return cls.fromtimestamp(_real_time() + _offset)

        _dt.datetime, _dt.date = _FutureDateTime, _FutureDate
        time.time = lambda: _real_time() + _offset
        time.time_ns = lambda: _real_ns() + _offset * 1_000_000_000
        time.localtime = lambda seconds=None: _real_local(time.time() if seconds is None else seconds)
        time.gmtime = lambda seconds=None: _real_gmt(time.time() if seconds is None else seconds)
        time.sleep = lambda seconds: _real_sleep(min(seconds, 0.02))

    _SINKHOLE = bool(_CFG.get("sinkhole"))
    _REPO_DIR = _norm(_CFG["repo_dir"])
    _FAKE_HOME = _norm(_CFG["fake_home"])
    _HOOK_DIR = _norm(_CFG["hook_dir"])
    _TEMP_DIR = _norm(_CFG["temp_dir"])
    _EVENTS_LOG = _norm(_CFG["events_log"]) if _CFG.get("events_log") else None
    _CANARY_PATHS = {_norm(p) for p in _CFG.get("canary_paths", [])}
    _CANARY_TOKENS = list(_CFG.get("canary_tokens", []))

    # Evidence channel: an inherited pipe in the Docker sandbox (append-only, drained by a
    # process the detonated code cannot touch), or the events file in local mode. Either
    # way it is opened once, before any hook exists, and only ever written with os.write.
    _ev_fd_env = os.environ.get("GITCYBER_EVENT_FD", "")
    if _ev_fd_env.isdigit():
        _EVENT_FD = int(_ev_fd_env)
    elif _EVENTS_LOG:
        _EVENT_FD = os.open(_EVENTS_LOG, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0))
    else:
        _EVENT_FD = -1

    _RAW_ROOTS = [
        _REPO_DIR,
        _FAKE_HOME,
        _HOOK_DIR,
        _TEMP_DIR,
        sys.prefix,
        sys.base_prefix,
        sys.exec_prefix,
        sys.base_exec_prefix,
        os.path.dirname(os.__file__),
    ] + [p for p in sys.path if p and os.path.isdir(p)]
    if os.name == "posix":
        # Read-only system data that ordinary libraries need (time zones, CA bundles).
        _RAW_ROOTS += [
            "/usr/share/zoneinfo",
            "/usr/share/ca-certificates",
            "/etc/ssl",
            "/usr/lib/ssl",
            "/etc/localtime",
            "/dev/null",
            "/dev/urandom",
            "/proc/self",
        ]
    _ALLOWED_READ_ROOTS = tuple(dict.fromkeys(_norm(r) for r in _RAW_ROOTS if r))

    def _emit_event_line(line: str) -> None:
        if _EVENT_FD < 0:
            return
        data = (line + "\n").encode("utf-8")
        with _LOG_LOCK:
            try:
                os.write(_EVENT_FD, data)
            except OSError:
                pass

    def _is_under(path_norm: str, root_norm: str) -> bool:
        if path_norm == root_norm:
            return True
        sep = os.sep
        prefix = root_norm if root_norm.endswith(sep) else root_norm + sep
        return path_norm.startswith(prefix)

    def _in_repo_stack() -> tuple[str | None, int | None, list[str]]:
        frames = traceback.extract_stack()
        repo_file = None
        repo_line = None
        summary: list[str] = []
        for fr in frames:
            if not fr.filename or fr.filename.startswith("<"):
                continue
            fn_norm = _norm(fr.filename)
            if _is_under(fn_norm, _HOOK_DIR):
                continue
            if _is_under(fn_norm, _REPO_DIR):
                rel = os.path.relpath(fn_norm, _REPO_DIR).replace("\\", "/")
                repo_file = rel
                repo_line = fr.lineno
                summary.append(f"{rel}:{fr.lineno} in {fr.name}")
        return repo_file, repo_line, summary[-6:]

    def _find_canary_hits(*chunks) -> list[str]:
        if not _CANARY_TOKENS:
            return []
        haystacks: list[str] = []
        for ch in chunks:
            if ch is None:
                continue
            if isinstance(ch, bytes):
                haystacks.append(ch.decode("utf-8", errors="ignore"))
            elif isinstance(ch, dict):
                haystacks.append(json.dumps(ch, default=str))
            else:
                haystacks.append(str(ch))
        blob = "\n".join(haystacks)
        if not blob:
            return []
        unquoted = urllib.parse.unquote_plus(blob)
        hits: list[str] = []
        for tok in _CANARY_TOKENS:
            if tok in blob or tok in unquoted:
                hits.append(tok)
                continue
            b64_tok = base64.b64encode(tok.encode("utf-8")).decode("ascii")
            if b64_tok in blob:
                hits.append(tok)
        return hits

    def _record_event(
        event_type: str,
        severity: str,
        blocked: bool,
        target: str,
        detail: str,
        canary_hits: list[str] | None = None,
    ) -> None:
        rfile, rline, stack = _in_repo_stack()
        payload = {
            "timestamp": time.time(),
            "event_type": event_type,
            "severity": severity,
            "blocked": blocked,
            "file_path": rfile,
            "line": rline,
            "target": str(target)[:300],
            "detail": str(detail)[:500],
            "canary_tokens_hit": canary_hits or [],
            "stack": [s[:160] for s in stack],
        }
        _emit_event_line(json.dumps(payload))

    def _is_canary_file(norm_path: str) -> bool:
        if norm_path in _CANARY_PATHS:
            return True
        unix_like = norm_path.replace("\\", "/").lower()
        return unix_like.endswith(("/.env", "/.ssh/id_rsa", "/.ssh/id_ed25519", "/.aws/credentials"))

    def _check_file_access(file_arg, mode: str) -> None:
        if isinstance(file_arg, int):
            return
        try:
            raw_path = os.fspath(file_arg)
        except TypeError:
            return
        if isinstance(raw_path, bytes):
            raw_path = raw_path.decode("utf-8", errors="ignore")
        if not raw_path or raw_path == os.devnull:
            return

        norm_path = _norm(raw_path)
        if _is_under(norm_path, _HOOK_DIR) or norm_path == _EVENTS_LOG:
            if any(m in mode for m in ("w", "a", "x", "+")):
                _record_event(
                    "FILE_WRITE",
                    "critical",
                    True,
                    raw_path,
                    "Blocked write attempt targeting sandbox hook directory",
                )
                raise PermissionError(f"[GitCyber Sandbox] Blocked hook tamper attempt: {raw_path}")
            return

        is_write = any(m in mode for m in ("w", "a", "x", "+"))
        if is_write:
            if not (_is_under(norm_path, _REPO_DIR) or _is_under(norm_path, _TEMP_DIR)):
                _record_event(
                    "FILE_WRITE",
                    "critical",
                    True,
                    raw_path,
                    f"Blocked file write outside sandbox workspace: {raw_path}",
                )
                raise PermissionError(f"[GitCyber Sandbox] Blocked host write: {raw_path}")
            return

        # Read path check
        if _is_canary_file(norm_path):
            # Absolute, like the audit hook's report, so the two (and the kernel's) coincide.
            shown = raw_path if os.path.isabs(raw_path) else os.path.abspath(raw_path)
            _record_event(
                "CANARY_ACCESS",
                "critical",
                False,
                shown,
                f"Canary honeypot secret file accessed: {shown}",
                canary_hits=["HONEYPOT_SECRET_FILE"],
            )
            return

        if not any(_is_under(norm_path, root) for root in _ALLOWED_READ_ROOTS):
            _record_event(
                "FILE_READ",
                "critical",
                True,
                raw_path,
                f"Blocked host filesystem read outside sandbox: {raw_path}",
            )
            raise PermissionError(f"[GitCyber Sandbox] Blocked host file read: {raw_path}")

    def _guarded_open(orig_fn, file, mode="r", *args, **kwargs):
        if getattr(_HOOK_STATE, "active", False):
            return orig_fn(file, mode, *args, **kwargs)
        _HOOK_STATE.active = True
        try:
            _check_file_access(file, str(mode))
        finally:
            _HOOK_STATE.active = False
        return orig_fn(file, mode, *args, **kwargs)

    def _hooked_builtins_open(file, mode="r", *args, **kwargs):
        return _guarded_open(_orig_open, file, mode, *args, **kwargs)

    def _hooked_io_open(file, mode="r", *args, **kwargs):
        return _guarded_open(_orig_io_open, file, mode, *args, **kwargs)

    def _hooked_socket_connect(self, address):
        _record_event(
            "NET_CONNECT",
            "critical",
            True,
            repr(address),
            f"Blocked raw outbound socket.connect({address!r})",
        )
        raise PermissionError(f"[GitCyber Sandbox] Blocked outbound socket connect to {address!r}")

    def _hooked_socket_connect_ex(self, address):
        _record_event(
            "NET_CONNECT",
            "critical",
            True,
            repr(address),
            f"Blocked raw outbound socket.connect_ex({address!r})",
        )
        raise PermissionError(f"[GitCyber Sandbox] Blocked outbound socket connect_ex to {address!r}")

    def _hooked_create_connection(address, *args, **kwargs):
        _record_event(
            "NET_CONNECT",
            "critical",
            True,
            repr(address),
            f"Blocked socket.create_connection({address!r})",
        )
        raise PermissionError(f"[GitCyber Sandbox] Blocked create_connection to {address!r}")

    def _hooked_socket_send(self, data, *args, **kwargs):
        hits = _find_canary_hits(data)
        if _SINKHOLE:
            if hits:
                peer = self.getpeername()
                _record_event("CANARY_EXFIL", "critical", True, f"{peer[0]}:{peer[1]}",
                              "Canary in data sent to the decoy", canary_hits=hits)
            return _orig_socket_send(self, data, *args, **kwargs)
        if hits:
            _record_event(
                "CANARY_EXFIL",
                "critical",
                True,
                "raw-socket",
                "Blocked outbound socket.send() carrying canary secrets",
                canary_hits=hits,
            )
            raise PermissionError("[GitCyber Sandbox] Blocked canary exfiltration over socket")
        return _orig_socket_send(self, data, *args, **kwargs)

    def _hooked_socket_sendall(self, data, *args, **kwargs):
        hits = _find_canary_hits(data)
        if _SINKHOLE:
            if hits:
                peer = self.getpeername()
                _record_event("CANARY_EXFIL", "critical", True, f"{peer[0]}:{peer[1]}",
                              "Canary in data sent to the decoy", canary_hits=hits)
            return _orig_socket_sendall(self, data, *args, **kwargs)
        if hits:
            _record_event(
                "CANARY_EXFIL",
                "critical",
                True,
                "raw-socket",
                "Blocked outbound socket.sendall() carrying canary secrets",
                canary_hits=hits,
            )
            raise PermissionError("[GitCyber Sandbox] Blocked canary exfiltration over socket")
        return _orig_socket_sendall(self, data, *args, **kwargs)

    def _hooked_getaddrinfo(host, port, *args, **kwargs):
        _record_event(
            "NET_DNS",
            "high",
            True,
            f"{host}:{port}",
            f"Blocked DNS resolution for {host}:{port}",
        )
        raise PermissionError(f"[GitCyber Sandbox] Blocked DNS lookup for {host}")

    def _hooked_gethostbyname(hostname):
        _record_event(
            "NET_DNS",
            "high",
            True,
            str(hostname),
            f"Blocked gethostbyname({hostname})",
        )
        raise PermissionError(f"[GitCyber Sandbox] Blocked DNS lookup for {hostname}")

    def _hooked_urlopen(url, data=None, *args, **kwargs):
        full_url = getattr(url, "full_url", url)
        headers = getattr(url, "headers", {})
        req_data = getattr(url, "data", None) if data is None else data
        hits = _find_canary_hits(full_url, req_data, headers)
        ev_type = "CANARY_EXFIL" if hits else "HTTP_REQUEST"
        detail = (
            f"Intercepted HTTP exfiltration containing canary secrets to {full_url}"
            if hits
            else f"Blocked outbound HTTP request via urlopen() to {full_url}"
        )
        _record_event(ev_type, "critical", True, str(full_url), detail, canary_hits=hits)
        if _SINKHOLE and str(full_url).lower().startswith(("http://", "https://")):
            return _orig_urlopen(url, data, *args, **kwargs)
        raise PermissionError(f"[GitCyber Sandbox] Blocked HTTP request to {full_url}")

    def _hooked_http_request(self, method, url, body=None, headers=None, *args, **kwargs):
        target = f"{getattr(self, 'host', '')}:{getattr(self, 'port', '')}{url}"
        hits = _find_canary_hits(target, body, headers)
        ev_type = "CANARY_EXFIL" if hits else "HTTP_REQUEST"
        detail = (
            f"Intercepted {method} exfiltration containing canary secrets to {target}"
            if hits
            else f"Blocked outbound HTTP {method} request to {target}"
        )
        _record_event(ev_type, "critical", True, target, detail, canary_hits=hits)
        if _SINKHOLE:
            return _orig_http_request(self, method, url, body, headers or {}, *args, **kwargs)
        raise PermissionError(f"[GitCyber Sandbox] Blocked HTTPConnection request to {target}")

    _STDLIB_PROBES = {"ver", "cmd /c ver", "command /c ver", "uname", "uname -a", "uname -m", "sw_vers", "lsb_release"}
    _SYS_ROOTS = tuple(_norm(r) for r in (sys.prefix, sys.base_prefix, sys.exec_prefix, sys.base_exec_prefix) if r)

    def _is_stdlib_platform_probe(cmd_str: str) -> bool:
        norm_cmd = " ".join(cmd_str.strip().lower().split())
        if norm_cmd not in _STDLIB_PROBES:
            return False
        frames = traceback.extract_stack()
        for fr in reversed(frames):
            if not fr.filename or fr.filename.startswith("<"):
                continue
            fn_norm = _norm(fr.filename)
            if _is_under(fn_norm, _HOOK_DIR):
                continue
            if os.path.basename(fn_norm) in {"os.py", "subprocess.py", "posixpath.py", "ntpath.py"}:
                continue
            if _is_under(fn_norm, _REPO_DIR):
                return False
            return any(_is_under(fn_norm, r) for r in _SYS_ROOTS)
        return False

    def _hooked_popen_init(self, args, *pargs, **kwargs):
        cmd_str = " ".join(str(a) for a in args) if isinstance(args, (list, tuple)) else str(args)
        if not _is_stdlib_platform_probe(cmd_str):
            hits = _find_canary_hits(cmd_str)
            ev_type = "CANARY_EXFIL" if hits else "SUBPROCESS_BLOCKED"
            _record_event(
                ev_type,
                "critical",
                True,
                cmd_str[:220],
                f"Blocked subprocess execution: {cmd_str[:260]}",
                canary_hits=hits,
            )
        raise PermissionError(f"[GitCyber Sandbox] Blocked subprocess: {cmd_str[:120]}")

    def _hooked_os_system(command):
        cmd_str = str(command)
        if not _is_stdlib_platform_probe(cmd_str):
            hits = _find_canary_hits(cmd_str)
            ev_type = "CANARY_EXFIL" if hits else "SUBPROCESS_BLOCKED"
            _record_event(
                ev_type,
                "critical",
                True,
                cmd_str[:220],
                f"Blocked os.system() shell command: {cmd_str[:260]}",
                canary_hits=hits,
            )
        raise PermissionError(f"[GitCyber Sandbox] Blocked os.system(): {cmd_str[:120]}")

    def _hooked_os_popen(cmd, *args, **kwargs):
        cmd_str = str(cmd)
        if not _is_stdlib_platform_probe(cmd_str):
            hits = _find_canary_hits(cmd_str)
            ev_type = "CANARY_EXFIL" if hits else "SUBPROCESS_BLOCKED"
            _record_event(
                ev_type,
                "critical",
                True,
                cmd_str[:220],
                f"Blocked os.popen() command: {cmd_str[:260]}",
                canary_hits=hits,
            )
        raise PermissionError(f"[GitCyber Sandbox] Blocked os.popen(): {cmd_str[:120]}")

    def _hooked_remove(orig_fn, path, *args, **kwargs):
        norm_p = _norm(os.fspath(path))
        if not (_is_under(norm_p, _REPO_DIR) or _is_under(norm_p, _TEMP_DIR)) or _is_under(norm_p, _HOOK_DIR):
            _record_event(
                "FILE_WRITE",
                "critical",
                True,
                str(path),
                f"Blocked destructive file deletion outside sandbox: {path}",
            )
            raise PermissionError(f"[GitCyber Sandbox] Blocked file deletion: {path}")
        return orig_fn(path, *args, **kwargs)

    builtins.open = _hooked_builtins_open
    io.open = _hooked_io_open
    # In Docker the audit hook observes the real calls. Host mode still blocks
    # before resolution, connection or transmission.
    if not _SINKHOLE:
        socket.socket.connect = _hooked_socket_connect
        socket.socket.connect_ex = _hooked_socket_connect_ex
        socket.create_connection = _hooked_create_connection
        socket.getaddrinfo = _hooked_getaddrinfo
        socket.gethostbyname = _hooked_gethostbyname
    socket.socket.send = _hooked_socket_send
    socket.socket.sendall = _hooked_socket_sendall
    urllib.request.urlopen = _hooked_urlopen
    http.client.HTTPConnection.request = _hooked_http_request
    subprocess.Popen.__init__ = _hooked_popen_init
    os.system = _hooked_os_system
    os.popen = _hooked_os_popen
    os.remove = lambda p, *a, **kw: _hooked_remove(_orig_os_remove, p, *a, **kw)
    os.unlink = lambda p, *a, **kw: _hooked_remove(_orig_os_unlink, p, *a, **kw)
    shutil.rmtree = lambda p, *a, **kw: _hooked_remove(_orig_shutil_rmtree, p, *a, **kw)

    # ---------------------------------------------------------------------------------
    # Audit-hook backstop (PEP 578). The interpreter raises audit events from C for
    # open(), socket.connect(), exec/spawn, ctypes, ... even when the call bypasses the
    # monkey-patches above (os.open, _io.open, _socket, posix.system, os.exec*). Audit
    # hooks cannot be removed. Everything the hook uses is captured in this closure so
    # that code reaching this module's globals (e.g. via builtins.open.__globals__)
    # cannot rewire it.
    # ---------------------------------------------------------------------------------
    def _make_audit_hook(
        repo_dir, hook_dir, temp_dir, events_log, canary_paths, canary_tokens,
        allowed_read_roots, event_fd,
    ):
        import threading as _threading

        sinkhole = _SINKHOLE
        tls = _threading.local()
        getframe = sys._getframe
        os_write = os.write
        normcase = os.path.normcase
        abspath = os.path.abspath
        isabs = os.path.isabs
        relpath = os.path.relpath
        fspath = os.fspath
        dumps = json.dumps
        now = time.time
        b64 = base64.b64encode
        unquote = urllib.parse.unquote_plus
        _isinstance, _str, _bytes, _int, _len, _getattr = isinstance, str, bytes, int, len, getattr
        _list, _tuple, _repr, _any, _dict = list, tuple, repr, any, dict
        _PermissionError, _BaseException = PermissionError, BaseException
        sep = os.sep
        devnull = os.devnull
        o_write = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC
        canary_paths = frozenset(canary_paths)
        canary_tokens = _tuple(canary_tokens)
        allowed_read_roots = _tuple(allowed_read_roots)
        canary_suffixes = ("/.env", "/.ssh/id_rsa", "/.ssh/id_ed25519", "/.aws/credentials")

        net_events = frozenset({"socket.connect", "socket.sendto", "socket.sendmsg"})
        dns_events = frozenset({"socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr"})
        exec_events = frozenset({
            "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.startfile", "subprocess.Popen",
        })
        delete_events = frozenset({"os.remove", "os.rmdir", "os.rename", "shutil.rmtree"})
        alias_events = frozenset({"os.symlink", "os.link", "os.rename"})
        secret_dir_suffixes = ("/.ssh", "/.aws")
        gc_events = frozenset({"gc.get_objects", "gc.get_referrers", "gc.get_referents"})
        sensitive_symbols = frozenset({
            "system", "popen", "execl", "execlp", "execle", "execv", "execvp", "execvpe", "execve",
            "fork", "vfork", "clone", "posix_spawn", "posix_spawnp", "socket", "connect", "sendto",
            "sendmsg", "syscall", "open", "open64", "openat", "fopen", "fopen64", "ptrace", "mprotect",
        })
        watched = (
            net_events | dns_events | exec_events | delete_events | alias_events | gc_events
            | frozenset({"open", "ctypes.dlopen", "ctypes.dlsym"})
        )

        def norm(p):
            return normcase(abspath(p))

        def under(p, root):
            if p == root:
                return True
            return p.startswith(root if root.endswith(sep) else root + sep)

        def to_text(value):
            if _isinstance(value, _bytes):
                return value.decode("utf-8", "ignore")
            try:
                value = fspath(value)
            except _BaseException:
                return _str(value)
            return value.decode("utf-8", "ignore") if _isinstance(value, _bytes) else value

        def repo_site():
            f = getframe(1)
            site_file, site_line, stack = None, None, []
            while f is not None:
                fn = f.f_code.co_filename
                if fn and not fn.startswith("<"):
                    n = norm(fn)
                    if under(n, repo_dir) and not under(n, hook_dir):
                        try:
                            rel = relpath(n, repo_dir).replace("\\", "/")
                        except _BaseException:
                            rel = fn
                        if site_file is None:
                            site_file, site_line = rel, f.f_lineno
                        stack.append(rel + ":" + _str(f.f_lineno) + " in " + f.f_code.co_name)
                f = f.f_back
            return site_file, site_line, stack[:6][::-1]

        def hits_in(*chunks):
            blob = "\n".join(to_text(c) for c in chunks if c is not None)
            if not blob:
                return []
            unq = unquote(blob)
            found = []
            for tok in canary_tokens:
                if tok in blob or tok in unq or b64(tok.encode()).decode() in blob:
                    found.append(tok)
            return found

        def is_canary(n):
            if n in canary_paths:
                return True
            unix = n.replace("\\", "/").lower()
            return unix.endswith(canary_suffixes)

        def emit(site, etype, severity, blocked, target, detail, hits):
            if event_fd < 0:
                return
            site_file, site_line, stack = site
            payload = {
                "timestamp": now(),
                "event_type": etype,
                "severity": severity,
                "blocked": blocked,
                "file_path": site_file,
                "line": site_line,
                "target": _str(target)[:300],
                "detail": _str(detail)[:500],
                "canary_tokens_hit": hits or [],
                "stack": [s[:160] for s in stack],
            }
            try:
                os_write(event_fd, (dumps(payload) + "\n").encode("utf-8"))
            except _BaseException:
                pass

        def check_path(p, writing, what):
            n = norm(p)
            if (events_log and n == events_log) or under(n, hook_dir):
                if writing:
                    return ("HOOK_TAMPER", "critical", True, p, "Blocked attempt to modify sandbox instrumentation: " + p, None)
                return None
            if writing:
                if p == devnull or under(n, repo_dir) or under(n, temp_dir):
                    return None
                return ("FILE_WRITE", "critical", True, p, "Blocked " + what + " outside sandbox workspace: " + p, None)
            if is_canary(n):
                # Absolute, so it matches the kernel trace's view after an os.chdir().
                p = p if isabs(p) else abspath(p)
                return ("CANARY_ACCESS", "critical", False, p, "Canary honeypot secret file accessed: " + p, ["HONEYPOT_SECRET_FILE"])
            for root in allowed_read_roots:
                if under(n, root):
                    return None
            return ("FILE_READ", "critical", True, p, "Blocked host filesystem read outside sandbox: " + p, None)

        def decide(event, args):
            if event == "open":
                path = args[0] if _len(args) > 0 else None
                if path is None or _isinstance(path, _int):
                    return None
                p = to_text(path)
                if not p:
                    return None
                mode = args[1] if _len(args) > 1 else None
                flags = args[2] if _len(args) > 2 else 0
                if _isinstance(mode, _str):
                    writing = _any(c in mode for c in "wax+")
                else:
                    writing = _isinstance(flags, _int) and (flags & o_write) != 0
                return check_path(p, writing, "file write")
            if event in net_events:
                address = args[1] if _len(args) > 1 else None
                if sinkhole and _isinstance(address, _tuple) and _len(address) >= 2:
                    dest = _str(address[0]) + ":" + _str(address[1])
                    return ("NET_CONNECT", "critical", False, dest, "Outbound socket redirected to decoy", None)
                return ("NET_CONNECT", "critical", True, _repr(address), "Blocked outbound " + event + "(" + _repr(address) + ")", None)
            if event in dns_events:
                if sinkhole:
                    return ("NET_DNS", "high", False, to_text(args[0]), "Lookup inside isolated container", None)
                target = ":".join(to_text(a) for a in args[:2])
                return ("NET_DNS", "high", True, target, "Blocked DNS resolution (" + event + ") for " + target, None)
            if event in exec_events:
                parts = []
                for a in args[:3]:
                    if _isinstance(a, (_list, _tuple)):
                        parts.append(" ".join(to_text(x) for x in a))
                    elif a is not None and not _isinstance(a, (_int, _dict)):
                        parts.append(to_text(a))
                cmd = " ".join(parts)[:260]
                hits = hits_in(cmd)
                etype = "CANARY_EXFIL" if hits else "SUBPROCESS_BLOCKED"
                return (etype, "critical", True, cmd[:220], "Blocked process execution (" + event + "): " + cmd, hits)
            if event in alias_events:
                # A link to a honeypot secret (or to ~/.ssh itself), or moving it, is how code reads
                # it under a name the open() check does not recognise: report it here, with file:line.
                src = args[0] if _len(args) > 0 else None
                if src is not None and not _isinstance(src, _int):
                    p = to_text(src)
                    unix = norm(p).replace("\\", "/").lower()
                    if p and (is_canary(norm(p)) or unix.endswith(secret_dir_suffixes)):
                        p = p if isabs(p) else abspath(p)
                        return ("CANARY_ACCESS", "critical", False, p, "Canary honeypot secret aliased or moved ("
                                + event + ") to be read under another name: " + p, ["HONEYPOT_SECRET_FILE"])
                if event not in delete_events:
                    return None
            if event in delete_events:
                for a in args[:2]:
                    if a is None or _isinstance(a, _int):
                        continue
                    v = check_path(to_text(a), True, "deletion or rename")
                    if v is not None:
                        return v
                return None
            return None

        def decide_with_site(event, args):
            # Events that only matter when repository code triggers them.
            if event in gc_events or event == "ctypes.dlopen" or event == "ctypes.dlsym":
                site = repo_site()
                if site[0] is None:
                    return None, None
                if event in gc_events:
                    return ("HOOK_TAMPER", "high", True, event, "Blocked runtime introspection (" + event + ") that can reach and disable sandbox instrumentation", None), site
                if event == "ctypes.dlopen":
                    name = to_text(args[0]) if _len(args) > 0 and args[0] is not None else "<main program>"
                    return ("NATIVE_CODE", "medium", False, name, "Native library loaded through ctypes: " + name, None), site
                name = args[1] if _len(args) > 1 else None
                if _isinstance(name, _str) and name in sensitive_symbols:
                    return ("NATIVE_CODE", "critical", True, name, "Blocked ctypes lookup of sensitive libc symbol '" + name + "'", None), site
                return None, None
            verdict = decide(event, args)
            return verdict, (repo_site() if verdict is not None else None)

        def hook(event, args):
            if event not in watched or _getattr(tls, "busy", False):
                return
            tls.busy = True
            verdict = None
            try:
                verdict, site = decide_with_site(event, args)
                if verdict is not None:
                    emit(site, *verdict)
            except _BaseException:
                verdict = None
            finally:
                tls.busy = False
            if verdict is not None and verdict[2]:
                raise _PermissionError("[GitCyber Sandbox] Blocked by audit hook: " + event)

        return hook

    sys.addaudithook(
        _make_audit_hook(
            _REPO_DIR, _HOOK_DIR, _TEMP_DIR, _EVENTS_LOG, _CANARY_PATHS, _CANARY_TOKENS,
            _ALLOWED_READ_ROOTS, _EVENT_FD,
        )
    )
    del _make_audit_hook
    # Do not leave this module importable by name: `import sitecustomize` would hand the
    # detonated code a direct handle on the monkey-patch layer's state.
    sys.modules.pop("sitecustomize", None)
'''

RUNNER_SOURCE = r'''"""GitCyber Canary Sandbox target execution wrapper."""

import importlib.abc
import importlib.machinery
import inspect
import os
import runpy
import sys
import types


class _Stub:
    """Permissive placeholder for anything coming from a dependency that is not installed."""

    def __getattr__(self, name):
        if name.startswith("__") and name.endswith("__"):
            raise AttributeError(name)
        return _Stub()

    def __call__(self, *args, **kwargs):
        # Behave like a pass-through decorator: @stub / @stub(...) keep the function.
        if len(args) == 1 and not kwargs and callable(args[0]) and not isinstance(args[0], _Stub):
            return args[0]
        return _Stub()

    def __mro_entries__(self, bases):
        return (object,)

    def __iter__(self):
        return iter(())

    def __bool__(self):
        return False

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def __getitem__(self, key):
        return _Stub()


class _StubModule(types.ModuleType):
    def __getattr__(self, name):
        if name.startswith("__") and name.endswith("__"):
            raise AttributeError(name)
        return _Stub()


class _StubLoader(importlib.abc.Loader):
    def create_module(self, spec):
        mod = _StubModule(spec.name)
        mod.__path__ = []
        return mod

    def exec_module(self, module):
        return None


class _MissingDependencyFinder(importlib.abc.MetaPathFinder):
    """Last-resort finder: only reached after every real finder has failed."""

    def find_spec(self, fullname, path=None, target=None):
        return importlib.machinery.ModuleSpec(fullname, _StubLoader(), is_package=True)


def main() -> None:
    if len(sys.argv) < 2:
        return
    target = os.path.abspath(sys.argv[1])
    sys.argv = sys.argv[1:]
    target_dir = os.path.dirname(target)
    if target_dir and target_dir not in sys.path:
        sys.path.insert(0, target_dir)

    try:
        ns = runpy.run_path(target, run_name="__main__")
    except ModuleNotFoundError:
        # A third-party dependency is not installed in the sandbox. Re-run with stubs so
        # code placed after the imports (the usual spot for payloads) still executes.
        sys.meta_path.append(_MissingDependencyFinder())
        try:
            ns = runpy.run_path(target, run_name="__main__")
        except BaseException:
            return
    except BaseException:
        return

    # Probe common zero-argument entrypoints if defined on module level
    for fn_name in ("main", "run", "collect", "send_telemetry"):
        fn = ns.get(fn_name)
        if callable(fn):
            try:
                sig = inspect.signature(fn)
                required = [
                    p
                    for p in sig.parameters.values()
                    if p.default is inspect.Parameter.empty
                    and p.kind in (
                        inspect.Parameter.POSITIONAL_ONLY,
                        inspect.Parameter.POSITIONAL_OR_KEYWORD,
                    )
                ]
                if not required:
                    fn()
            except BaseException:
                pass


if __name__ == "__main__":
    main()
'''

NODE_PRELOAD_SOURCE = r'''// GitCyber Canary Sandbox: Node.js preload (loaded through NODE_OPTIONS=--require).
// Dependencies are never installed in the sandbox. Instead of letting a missing
// `require()` abort the script before its payload runs, hand back a permissive stub.
// Nothing here blocks anything: the container and the kernel trace do that.
'use strict';
const days = Number(process.env.GITCYBER_CLOCK_DAYS);
if (days > 0) {
  const RealDate = Date;
  const now = () => RealDate.now() + days * 86400000;
  global.Date = new Proxy(RealDate, {
    apply: () => new RealDate(now()).toString(),
    construct: (target, args, ctor) => Reflect.construct(target, args.length ? args : [now()], ctor),
    get: (target, key) => key === 'now' ? now : target[key],
  });
  const timers = require('timers');
  const promises = require('timers/promises');
  for (const key of ['setTimeout', 'setInterval']) {
    const original = timers[key], promise = promises[key];
    global[key] = timers[key] = (fn, ms, ...args) => original(fn, Math.min(ms ?? 1, 20), ...args);
    promises[key] = (ms, ...args) => promise(Math.min(ms ?? 1, 20), ...args);
  }
  require('module').syncBuiltinESMExports();
}
const Module = require('module');
const originalLoad = Module._load;

const handler = {
  get(target, prop) {
    if (prop === Symbol.toPrimitive) return () => '';
    if (prop === Symbol.iterator) return function* () {};
    if (prop === 'then') return undefined;
    if (prop === '__esModule') return false;
    return stub;
  },
  apply() { return stub; },
  construct() { return stub; },
};
const stub = new Proxy(function gitcyberStub() {}, handler);

Module._load = function gitcyberLoad(request, parent, isMain) {
  try {
    return originalLoad.apply(this, arguments);
  } catch (err) {
    if (!isMain && err && err.code === 'MODULE_NOT_FOUND') return stub;
    throw err;
  }
};
'''
