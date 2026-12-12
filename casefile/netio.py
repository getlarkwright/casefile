"""Low-level network I/O with hard limits.

Every function here has a hard timeout and a size cap. Connections to the
target always go to an IP address we resolved and checked ourselves
(guard.require_public), never to a name the OS resolves behind our back.
"""

from __future__ import annotations

import asyncio
import errno
import json
import re
import socket
import ssl
import time
import unicodedata
import zlib
from dataclasses import dataclass, field

import dns.asyncquery
import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import httpx

from . import USER_AGENT
from . import guard as _guard
from .guard import TargetError, require_public

class LocalTrouble(RuntimeError):
    """This machine could not open a socket (out of open files, buffers or memory).

    That says nothing about the address being checked, so it is never turned into a finding:
    the whole check stops and the caller is told nothing was learned.
    """


_LOCAL = frozenset((errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM))


def local_trouble(exc: BaseException | None) -> bool:
    """True when the error, or the one it was raised from, is this machine running out of room."""
    for _ in range(6):
        if exc is None:
            return False
        if isinstance(exc, OSError) and exc.errno in _LOCAL:
            return True
        exc = exc.__cause__ or exc.__context__
    return False


def _not_ours(exc: BaseException) -> None:
    """Call first in every handler that turns a network error into a finding."""
    if local_trouble(exc):
        raise LocalTrouble("this checker could not open a network socket") from exc


DNS_TIMEOUT = 3.0
CONNECT_TIMEOUT = 4.0
HTTP_TIMEOUT = 8.0
API_TIMEOUT = 6.0
MAX_HEADER_BYTES = 32 * 1024
MAX_BODY_BYTES = 64 * 1024
MAX_API_BYTES = 1024 * 1024


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# ---------------------------------------------------------------- DNS

@dataclass
class DnsAnswer:
    server: str
    rcode: str
    answers: list[tuple[str, str]] = field(default_factory=list)  # (rdtype, value)
    authority_soa: str | None = None
    flags: list[str] = field(default_factory=list)
    error: str | None = None
    ms: int = 0
    at: str = ""

    def values(self, rdtype: str) -> list[str]:
        return [v for t, v in self.answers if t == rdtype]


async def dns_query(name: str, rdtype: str, server: str, *, recursion: bool = True,
                    checking_disabled: bool = False) -> DnsAnswer:
    """One DNS query straight to one server (UDP, TCP if truncated)."""
    require_public(server)
    q = dns.message.make_query(name, rdtype, use_edns=0, payload=1232)
    if not recursion:
        q.flags &= ~dns.flags.RD
    if checking_disabled:
        q.flags |= dns.flags.CD
    started = time.monotonic()
    out = DnsAnswer(server=server, rcode="", at=now_iso())
    try:
        resp, _ = await asyncio.wait_for(
            dns.asyncquery.udp_with_fallback(q, server, timeout=DNS_TIMEOUT),
            DNS_TIMEOUT * 2,
        )
    except (asyncio.TimeoutError, dns.exception.Timeout):
        out.rcode, out.error = "TIMEOUT", "no answer"
    except Exception as exc:  # network unreachable, malformed reply...
        _not_ours(exc)
        out.rcode, out.error = "ERROR", type(exc).__name__
    else:
        out.rcode = dns.rcode.to_text(resp.rcode())
        out.flags = dns.flags.to_text(resp.flags).split()
        for rrset in resp.answer:
            t = dns.rdatatype.to_text(rrset.rdtype)
            for rd in rrset:
                out.answers.append((t, rd.to_text().rstrip(".")))
        for rrset in resp.authority:
            if rrset.rdtype == dns.rdatatype.SOA:
                out.authority_soa = rrset.name.to_text().rstrip(".")
    out.ms = int((time.monotonic() - started) * 1000)
    return out


# ---------------------------------------------------------------- TCP / TLS

@dataclass
class ConnectResult:
    ip: str
    port: int
    state: str          # open | refused | timeout | unreachable | error
    ms: int
    detail: str = ""
    at: str = ""


async def tcp_connect(ip: str, port: int) -> ConnectResult:
    require_public(ip)
    started = time.monotonic()
    at = now_iso()
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), CONNECT_TIMEOUT)
    except asyncio.TimeoutError:
        return ConnectResult(ip, port, "timeout", int((time.monotonic() - started) * 1000), "no reply", at)
    except ConnectionRefusedError:
        return ConnectResult(ip, port, "refused", int((time.monotonic() - started) * 1000), "connection refused", at)
    except OSError as exc:
        _not_ours(exc)
        state = "unreachable" if exc.errno in (101, 113, 65, 51) else "error"
        return ConnectResult(ip, port, state, int((time.monotonic() - started) * 1000), exc.strerror or type(exc).__name__, at)
    ms = int((time.monotonic() - started) * 1000)
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), 1.0)
    except Exception:
        pass
    return ConnectResult(ip, port, "open", ms, "", at)


@dataclass
class TlsResult:
    ok: bool
    ip: str
    version: str = ""
    subject_cn: str = ""
    sans: list[str] = field(default_factory=list)
    issuer: str = ""
    not_after: str = ""
    days_left: int | None = None
    error_kind: str = ""     # expired | hostname | untrusted | self_signed | handshake | timeout | ...
    error: str = ""
    ms: int = 0
    at: str = ""


def _name_of(rdn_seq) -> str:
    parts = {}
    for rdn in rdn_seq or ():
        for k, v in rdn:
            parts[k] = v
    return parts.get("commonName") or parts.get("organizationName") or ""


VERIFY_FAILED = "certificate verify failed"


def classify_verify(msg: str) -> str:
    m = msg.lower()
    if "expired" in m:
        return "expired"
    if "not yet valid" in m:
        return "not_yet_valid"
    if "hostname" in m or "ip address mismatch" in m:
        return "hostname"
    if "self-signed" in m or "self signed" in m:
        return "self_signed"
    if "revoked" in m:
        return "revoked"
    return "untrusted"


async def tls_handshake(host: str, ip: str, port: int = 443) -> TlsResult:
    """Full, verified TLS handshake to ip with SNI=host. Never sends data."""
    require_public(ip)
    ctx = ssl.create_default_context()
    started = time.monotonic()
    res = TlsResult(ok=False, ip=ip, at=now_iso())
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=ctx, server_hostname=host,
                                    ssl_handshake_timeout=CONNECT_TIMEOUT + 2),
            CONNECT_TIMEOUT + 3,
        )
    except ssl.SSLCertVerificationError as exc:
        res.error = exc.verify_message or str(exc)
        res.error_kind = classify_verify(res.error)
    except ssl.SSLError as exc:
        res.error = exc.reason or str(exc)
        res.error_kind = "handshake"
    except asyncio.TimeoutError:
        res.error, res.error_kind = "handshake timed out", "timeout"
    except ConnectionRefusedError:
        res.error, res.error_kind = "connection refused", "refused"
    except OSError as exc:
        _not_ours(exc)
        res.error, res.error_kind = exc.strerror or type(exc).__name__, "network"
    else:
        sslobj = writer.get_extra_info("ssl_object")
        cert = sslobj.getpeercert() if sslobj else {}
        res.ok = True
        res.version = sslobj.version() if sslobj else ""
        res.subject_cn = _name_of(cert.get("subject"))
        res.issuer = _name_of(cert.get("issuer"))
        res.sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"][:20]
        if cert.get("notAfter"):
            exp = ssl.cert_time_to_seconds(cert["notAfter"])
            res.not_after = time.strftime("%Y-%m-%d", time.gmtime(exp))
            res.days_left = int((exp - time.time()) // 86400)
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), 1.0)
        except Exception:
            pass
    res.ms = int((time.monotonic() - started) * 1000)
    return res


# ---------------------------------------------------------------- HTTP to the target

@dataclass
class HttpResult:
    url: str
    ip: str
    status: int | None = None
    reason: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    title: str = ""
    body_sample: str = ""
    body_text: str = ""
    error_kind: str = ""
    error: str = ""
    connect_ms: int | None = None
    ttfb_ms: int | None = None
    total_ms: int | None = None
    at: str = ""
    unfollowed: str = ""        # a redirect we were sent but did not follow (robots.txt only)
    unfollowed_why: str = ""    # "barred": that site's robots.txt closes the page to robots. "unread": we could not tell.
                                # "later": the hosted rule said not now. "not_here": this copy leaves that address alone.


# Bounded on purpose: these run on bytes a stranger's server chose, on the one event loop.
_TITLE = re.compile(rb"<title[^>]{0,200}>(.{0,200}?)</title>", re.I | re.S)
_TAG = re.compile(rb"<[^<>]{1,300}>")
_DROP = frozenset(("Cc", "Cf", "Co", "Cn", "Cs", "Zl", "Zp"))      # control, format, private, unassigned, line breaks
_BLANK = frozenset("\u034f\u115f\u1160\u17b4\u17b5\u3164\uffa0")  # letters and marks that render as nothing


def _shows(ch: str) -> bool:
    """Is this a character a reader can see? Hidden ones can carry text past a person and into a model."""
    o = ord(ch)
    if o < 0x7F:
        return o >= 0x20
    if ch in _BLANK or 0xFE00 <= o <= 0xFE0F or 0x180B <= o <= 0x180F or 0xE0100 <= o <= 0xE01EF:   # variation selectors
        return False
    return unicodedata.category(ch) not in _DROP


def clean(text: object, cap: int) -> str:
    """Text that someone else's server sent, made safe to pass on: one line, no control,
    invisible or direction-changing characters, and never longer than `cap`."""
    raw = "" if text is None else str(text)[: cap * 4 + 200]
    if not (raw.isascii() and raw.isprintable()):
        raw = "".join(ch if _shows(ch) else " " for ch in raw)
    return re.sub(r"\s+", " ", raw).strip()[:cap]


def _dechunk(raw: bytes) -> bytes:
    """Undo HTTP chunked encoding. Tolerates a cut-off body."""
    out, i = b"", 0
    while i < len(raw):
        j = raw.find(b"\r\n", i)
        if j < 0:
            break
        try:
            size = int(raw[i:j].split(b";", 1)[0].strip() or b"x", 16)
        except ValueError:
            break
        if size == 0:
            break
        out += raw[j + 2:j + 2 + size]
        i = j + 2 + size + 2
    return out


def _has_sse_event(data: bytes) -> bool:
    k = data.find(b"data:")
    return k >= 0 and (b"\n\n" in data[k:] or b"\r\n\r\n" in data[k:])


async def http_request_pinned(host: str, ip: str, scheme: str, path: str, *, method: str = "GET",
                              headers: dict[str, str] | None = None, body: bytes | None = None,
                              port: int | None = None, sse_wait: float = 3.0,
                              timeout: float = HTTP_TIMEOUT) -> HttpResult:
    """One HTTP/1.1 request to scheme://host/path, connected to `ip` (already checked).

    Connection: close, no redirects followed here, headers capped at 32 KB and
    body at 64 KB, hard timeout. An event stream is read only until its first
    event (or `sse_wait` seconds), so a stream that stays open is not a timeout.
    """
    require_public(ip)
    port = port or (443 if scheme == "https" else 80)
    default_port = 443 if scheme == "https" else 80
    host_hdr = host if port == default_port else f"{host}:{port}"
    url = f"{scheme}://{host_hdr}{path}"
    res = HttpResult(url=url, ip=ip, at=now_iso())
    started = time.monotonic()
    hdrs = {"Host": host_hdr, "User-Agent": USER_AGENT, "Accept": "text/html,*/*;q=0.8",
            "Accept-Encoding": "identity", "Connection": "close"}
    hdrs.update(headers or {})
    if body is not None:
        hdrs["Content-Length"] = str(len(body))
    for k, v in hdrs.items():
        if "\r" in k or "\n" in k or "\r" in v or "\n" in v:
            raise TargetError("header contains a line break")

    async def run() -> None:
        kwargs = {}
        if scheme == "https":
            kwargs = {"ssl": ssl.create_default_context(), "server_hostname": host,
                      "ssl_handshake_timeout": CONNECT_TIMEOUT + 2}
        reader, writer = await asyncio.open_connection(ip, port, limit=MAX_HEADER_BYTES, **kwargs)
        res.connect_ms = int((time.monotonic() - started) * 1000)
        try:
            req = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
            writer.write(req.encode("ascii", "strict") + (body or b""))
            await writer.drain()
            head = await reader.readuntil(b"\r\n\r\n")
            res.ttfb_ms = int((time.monotonic() - started) * 1000)
            lines = head.decode("iso-8859-1").split("\r\n")
            parts = lines[0].split(" ", 2)
            if len(parts) < 2 or not parts[0].startswith("HTTP/"):
                raise ValueError("not an HTTP response")
            res.status = int(parts[1])
            res.reason = clean(parts[2], 60) if len(parts) > 2 else ""
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    k = k.strip().lower()
                    res.headers[k] = ((res.headers[k] + ", " if k in res.headers else "") + clean(v, 300))[:600]
            ctype = res.headers.get("content-type", "").lower()
            chunked = "chunked" in res.headers.get("transfer-encoding", "").lower()
            clen = res.headers.get("content-length", "")
            raw = b""
            if method == "HEAD" or res.status in (204, 304) or 100 <= res.status < 200:
                pass
            elif "text/event-stream" in ctype:
                deadline = time.monotonic() + sse_wait
                while len(raw) < MAX_BODY_BYTES:
                    left = deadline - time.monotonic()
                    if left <= 0:
                        break
                    try:
                        chunk = await asyncio.wait_for(reader.read(16384), left)
                    except asyncio.TimeoutError:
                        break
                    if not chunk:
                        break
                    raw += chunk
                    if _has_sse_event(_dechunk(raw) if chunked else raw):
                        break
            else:
                want = min(int(clen), MAX_BODY_BYTES) if clen.isdigit() else MAX_BODY_BYTES
                while len(raw) < want:
                    chunk = await reader.read(min(16384, want - len(raw)))
                    if not chunk:
                        break
                    raw += chunk
                    if chunked and raw.endswith(b"0\r\n\r\n"):
                        break
            data = _dechunk(raw) if chunked else raw
            enc = res.headers.get("content-encoding", "").lower()
            if data and ("gzip" in enc or "deflate" in enc):
                try:
                    data = zlib.decompressobj(47).decompress(data, MAX_BODY_BYTES)
                except zlib.error:
                    pass
            res.body_text = data[:MAX_BODY_BYTES].decode("utf-8", "replace")
            m = _TITLE.search(data[:8192])
            if m:
                res.title = clean(m.group(1).decode("utf-8", "replace"), 150)
            res.body_sample = clean(_TAG.sub(b" ", data[:4096]).decode("utf-8", "replace"), 700)
        finally:
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), 1.0)
            except Exception:
                pass

    try:
        await asyncio.wait_for(run(), timeout)
    except asyncio.TimeoutError:
        res.error_kind, res.error = "timeout", f"no complete response within {timeout:.0f}s"
    except ssl.SSLCertVerificationError as exc:
        # Our own verdict on the certificate. The prefix tells it apart from an alert, whose name the server picks.
        res.error_kind, res.error = "tls", VERIFY_FAILED + ": " + clean(exc.verify_message or str(exc), 180)
    except ssl.SSLError as exc:
        res.error_kind, res.error = "tls", clean(exc.reason or str(exc), 200)
    except ConnectionRefusedError:
        res.error_kind, res.error = "refused", "connection refused"
    except asyncio.LimitOverrunError:
        res.error_kind, res.error = "too_big", "response headers larger than 32 KB"
    except asyncio.IncompleteReadError:
        res.error_kind, res.error = "closed", "server closed the connection before sending a full response"
    except (OSError, ValueError, UnicodeError) as exc:
        _not_ours(exc)
        res.error_kind, res.error = "network", clean(exc, 200) or type(exc).__name__
    res.total_ms = int((time.monotonic() - started) * 1000)
    return res


async def http_get_pinned(host: str, ip: str, scheme: str, path: str) -> HttpResult:
    """GET scheme://host/path, connected to `ip` (already checked)."""
    return await http_request_pinned(host, ip, scheme, path)


# ---------------------------------------------------------------- fixed public APIs

_client: httpx.AsyncClient | None = None


def api_client() -> httpx.AsyncClient:
    global _client
    if _client is None:
        _client = httpx.AsyncClient(
            timeout=httpx.Timeout(API_TIMEOUT, connect=4.0),
            follow_redirects=False,
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
            limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
        )
    return _client


async def fetch_json(url: str, *, method: str = "GET", body: dict | None = None,
                     cap: int = MAX_API_BYTES) -> tuple[int, object | None]:
    """Fetch JSON from one of our fixed, well-known APIs. Size-capped."""
    if not url.startswith("https://"):
        raise TargetError("API URLs must be https")
    client = api_client()

    async def run() -> tuple[int, object | None]:
        async with client.stream(method, url, json=body) as resp:
            data = b""
            async for chunk in resp.aiter_bytes():
                data += chunk
                if len(data) > cap:
                    return resp.status_code, None
            try:
                return resp.status_code, json.loads(data) if data else None
            except ValueError:
                return resp.status_code, None

    return await asyncio.wait_for(run(), API_TIMEOUT + 2)


def ip_version(addr: str) -> int:
    return 6 if ":" in addr else 4


def family_available(version: int) -> bool:
    """Can this host open IPv6 connections at all? (Many containers can't.)"""
    if version == 4:
        return True
    if _guard.NO_IPV6:                               # this copy is told to stay on IPv4
        return False
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        try:
            s.connect(("2606:4700:4700::1111", 53))
            return True
        finally:
            s.close()
    except OSError:
        return False
