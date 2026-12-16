"""Loopback-only DNS and TCP decoy. Runs under a separate uid in the container."""

import base64
import json
import re
import selectors
import socket
import struct
import sys
import time
from urllib.parse import unquote_to_bytes

PORT = 18080
MAX_BYTES = 65536
MAX_CONNECTIONS = 16
MAX_DNS = 32
HTTP_OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"


def dns_reply(query, ipv6):
    """One ordinary question, no compression pointers or upstream resolver."""
    if len(query) < 17 or query[2] & 0xf8 or query[4:6] != b"\0\1":
        return None
    pos, labels = 12, []
    while pos < len(query) and query[pos]:
        size = query[pos]
        if size > 63 or pos + size + 1 > 266:
            return None
        labels.append(query[pos + 1:pos + 1 + size])
        pos += size + 1
    if not labels or pos + 5 > len(query):
        return None
    kind, cls = struct.unpack_from("!HH", query, pos + 1)
    if cls != 1:
        return None
    # Documentation addresses flow through the same redirect as literal public IPs.
    addr = {1: socket.inet_aton("192.0.2.1")}
    if ipv6:
        addr[28] = socket.inet_pton(socket.AF_INET6, "2001:db8::1")
    answer = b""
    if kind in addr:
        answer = struct.pack("!HHHIH", 0xc00c, kind, 1, 30, len(addr[kind])) + addr[kind]
    header = query[:2] + struct.pack("!HHHHH", 0x8180, 1, bool(answer), 0, 0)
    return b".".join(labels).decode("ascii", "replace"), header + query[12:pos + 5] + answer


def tls_sni(data):
    """Read the server_name extension of a complete, single-record ClientHello."""
    def field(buf, pos, width):
        size = int.from_bytes(buf[pos:pos + width], "big")
        start = pos + width
        if start + size > len(buf):
            raise ValueError
        return buf[start:start + size], start + size

    try:
        if data[:2] != b"\x16\x03":
            return None
        record, _ = field(data, 3, 2)
        if record[0] != 1:
            return None
        hello, _ = field(record, 1, 3)
        _, pos = field(hello, 34, 1)  # session id
        _, pos = field(hello, pos, 2)  # cipher suites
        _, pos = field(hello, pos, 1)  # compression methods
        extensions, _ = field(hello, pos, 2)
        pos = 0
        while pos < len(extensions):
            kind = extensions[pos:pos + 2]
            value, pos = field(extensions, pos + 2, 2)
            if kind == b"\0\0":
                names, _ = field(value, 0, 2)
                if names[0] == 0:
                    name, _ = field(names, 1, 2)
                    return name[:253].decode("ascii", "replace")
    except (ValueError, IndexError):
        pass
    return None


def _match(data, token):
    """Return the offset of a literal, hex or Base64 secret, including in an encoded file."""
    for pattern in (token, token.hex().encode(), token.hex().upper().encode()):
        offset = data.find(pattern)
        if offset >= 0:
            return offset
    # A prefix in the encoded blob shifts the token by zero, one or two bytes.
    # Match whole sextets first, then verify the boundary bits on both sides.
    for shift in range(3):
        length = len(token) + shift
        first = (shift * 8 + 5) // 6
        end = (length * 8 + 5) // 6
        for alphabet in (b"+/", b"-_"):
            encoded = base64.b64encode(b"\0" * shift + token, altchars=alphabet)
            core = encoded[first:length * 8 // 6]
            if not core:
                continue
            for found in re.finditer(re.escape(core), data):
                start = found.start() - first
                if start < 0:
                    continue
                chunk = data[start:start + end]
                try:
                    decoded = base64.b64decode(chunk + b"=" * (-len(chunk) % 4),
                                               altchars=alphabet, validate=True)
                except ValueError:
                    continue
                if decoded[shift:] == token:
                    return start
    return -1


def capture(data, target, tokens, protocol="TCP"):
    data = data[:MAX_BYTES]
    sni = None
    if data.startswith(b"\x16\x03"):
        protocol = "TLS"
        sni = tls_sni(data)
    elif b" HTTP/1." in data[:8192]:
        protocol = "HTTP"
    decoded = unquote_to_bytes(data) if b"%" in data else data
    hits = []
    excerpt, pos = data, 0
    for token in tokens:
        match = _match(decoded, token.encode())
        if match >= 0:
            if not hits:
                excerpt, pos = decoded, max(0, match - 80)
            hits.append(token)
    preview = excerpt[pos:pos + 320]
    text = preview.hex() if protocol == "TLS" else preview.decode("utf-8", "replace")
    return {
        "timestamp": time.time(), "source": "sinkhole", "blocked": True,
        "event_type": "NET_DNS" if protocol == "DNS" else "NET_CAPTURE",
        "severity": "critical" if hits else "high",
        "target": target, "canary_tokens_hit": hits, "excerpt": text, "sni": sni,
        "detail": f"{protocol} intercepted inside the sandbox ({len(data)} bytes)"
                  + (f", SNI {sni}" if sni else ""),
    }


def original_destination(conn):
    # Linux SO_ORIGINAL_DST / IP6T_SO_ORIGINAL_DST (before the OUTPUT redirect).
    v6 = conn.family == socket.AF_INET6
    raw = conn.getsockopt(socket.IPPROTO_IPV6 if v6 else socket.IPPROTO_IP, 80, 28 if v6 else 16)
    ip = socket.inet_ntop(conn.family, raw[8:24] if v6 else raw[4:8])
    return f"{ip}:{int.from_bytes(raw[2:4], 'big')}"


def serve(control, slots, tokens, ipv6, port=PORT):
    """Only the parent owns the other end of control. Slot comes from the listening
    socket selected by the kernel using the originating uid, never from a request."""
    poll = selectors.DefaultSelector()
    poll.register(control, selectors.EVENT_READ, ("stop", None))
    rows = [dict(events=[], tcp=0, dns=0, omitted=0) for _ in range(slots)]
    addresses = [(socket.AF_INET, "127.0.0.1")]
    if ipv6:
        addresses.append((socket.AF_INET6, "::1"))
    for slot in range(slots):
        for family, address in addresses:
            for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                listener = socket.socket(family, kind)
                listener.setblocking(False)
                listener.bind((address, port + slot))
                if kind == socket.SOCK_STREAM:
                    listener.listen(32)
                poll.register(listener, selectors.EVENT_READ, ("tcp" if kind == socket.SOCK_STREAM else "dns", slot))

    active = {}

    def finish(conn):
        row, target, buf, _ = active.pop(conn)
        poll.unregister(conn)
        data = bytes(buf)
        try:
            if target.endswith(":53") and len(data) >= 2:
                reply = dns_reply(data[2:], ipv6)
                if reply:
                    name, packet = reply
                    row["events"].append(capture(data[2:], name, tokens, "DNS"))
                    conn.sendall(struct.pack("!H", len(packet)) + packet)
                    return
            row["events"].append(capture(data, target, tokens))
            if data and not data.startswith(b"\x16\x03"):
                conn.sendall(HTTP_OK)
        except OSError:
            pass
        finally:
            conn.close()

    control.sendall(b"1")
    stopping = False
    while not stopping:
        for key, _ in poll.select(0.05):
            sock = key.fileobj
            kind, slot = key.data
            if kind == "stop":
                control.recv(1)
                stopping = True
                continue
            row = rows[slot]
            try:
                if kind == "tcp":
                    conn, _ = sock.accept()
                    if row["tcp"] >= MAX_CONNECTIONS:
                        row["omitted"] += 1
                        conn.close()
                        continue
                    row["tcp"] += 1
                    conn.setblocking(False)
                    try:
                        target = original_destination(conn)
                    except OSError:
                        target = "unknown"
                    active[conn] = (row, target, bytearray(), time.monotonic() + 0.5)
                    poll.register(conn, selectors.EVENT_READ, ("data", slot))
                elif kind == "dns":
                    data, peer = sock.recvfrom(4096)
                    if row["dns"] >= MAX_DNS:
                        row["omitted"] += 1
                        continue
                    reply = dns_reply(data, ipv6)
                    if reply:
                        name, packet = reply
                        row["dns"] += 1
                        row["events"].append(capture(data, name, tokens, "DNS"))
                        sock.sendto(packet, peer)
                else:
                    _, target, buf, _ = active[sock]
                    chunk = sock.recv(MAX_BYTES - len(buf))
                    buf.extend(chunk)
                    done = not chunk or len(buf) >= MAX_BYTES
                    if buf.startswith(b"\x16\x03") and len(buf) >= 5:
                        done |= len(buf) >= 5 + int.from_bytes(buf[3:5], "big")
                    elif target.endswith(":53") and len(buf) >= 2:
                        done |= len(buf) >= 2 + int.from_bytes(buf[:2], "big")
                    if done:
                        finish(sock)
            except OSError:
                if sock in active:
                    finish(sock)
        now = time.monotonic()
        for conn, (_, _, _, deadline) in list(active.items()):
            if stopping or now >= deadline:
                finish(conn)

    for key in list(poll.get_map().values()):
        if key.fileobj is not control:
            key.fileobj.close()
    poll.close()
    control.sendall(json.dumps(rows).encode())
    control.close()


if __name__ == "__main__":
    channel = socket.socket(fileno=int(sys.argv[1]))
    serve(channel, **json.loads(sys.stdin.buffer.read()))
