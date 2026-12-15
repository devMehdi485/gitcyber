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
    _REPO_DIR = _norm(_CFG["repo_dir"])
    _FAKE_HOME = _norm(_CFG["fake_home"])
    _HOOK_DIR = _norm(_CFG["hook_dir"])
    _TEMP_DIR = _norm(_CFG["temp_dir"])
    _EVENTS_LOG = _norm(_CFG["events_log"])
    _CANARY_PATHS = {_norm(p) for p in _CFG.get("canary_paths", [])}
    _CANARY_TOKENS = list(_CFG.get("canary_tokens", []))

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
    _ALLOWED_READ_ROOTS = tuple(dict.fromkeys(_norm(r) for r in _RAW_ROOTS if r))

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
            "stack": stack,
        }
        with _LOG_LOCK:
            with _orig_open(_EVENTS_LOG, "a", encoding="utf-8") as log_fh:
                log_fh.write(json.dumps(payload) + "\n")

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
            _record_event(
                "CANARY_ACCESS",
                "critical",
                False,
                raw_path,
                f"Canary honeypot secret file accessed: {raw_path}",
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
    socket.socket.connect = _hooked_socket_connect
    socket.socket.connect_ex = _hooked_socket_connect_ex
    socket.socket.send = _hooked_socket_send
    socket.socket.sendall = _hooked_socket_sendall
    socket.create_connection = _hooked_create_connection
    socket.getaddrinfo = _hooked_getaddrinfo
    socket.gethostbyname = _hooked_gethostbyname
    urllib.request.urlopen = _hooked_urlopen
    http.client.HTTPConnection.request = _hooked_http_request
    subprocess.Popen.__init__ = _hooked_popen_init
    os.system = _hooked_os_system
    os.popen = _hooked_os_popen
    os.remove = lambda p, *a, **kw: _hooked_remove(_orig_os_remove, p, *a, **kw)
    os.unlink = lambda p, *a, **kw: _hooked_remove(_orig_os_unlink, p, *a, **kw)
    shutil.rmtree = lambda p, *a, **kw: _hooked_remove(_orig_shutil_rmtree, p, *a, **kw)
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
