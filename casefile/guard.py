"""Target validation and abuse limits.

Casefile probes hosts that strangers type in, so every target goes through here
first. Only public hostnames and public IP addresses are allowed, only ports 80
and 443 are ever contacted, and every address we connect to is checked again
right before the connection (so a DNS answer can't point us at a private
network).
"""

from __future__ import annotations

import ipaddress
import re
import os
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

ALLOWED_PORTS = (80, 443)
# Where the host's firewall lets only port 443 out, a plain-http address could never be reached and
# would look "down". With CASEFILE_HTTPS_ONLY=1 such an address is refused with a plain message instead.
HTTPS_ONLY = os.environ.get("CASEFILE_HTTPS_ONLY", "") == "1"

# Names that only make sense inside a private network.
_BLOCKED_SUFFIXES = (
    ".local", ".localhost", ".internal", ".intranet", ".lan", ".home", ".corp",
    ".home.arpa", ".private", ".localdomain", ".test", ".invalid", ".example",
    ".onion", ".arpa",
)
_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")   # underscores exist in real host names


class TargetError(ValueError):
    """The target can't be checked (bad input or not allowed)."""


@dataclass(frozen=True)
class Target:
    host: str            # lower-case hostname (IDNA) or IP literal
    is_ip: bool
    scheme: str          # "https" or "http"
    path: str            # always starts with "/"
    original: str

    @property
    def url(self) -> str:
        host = f"[{self.host}]" if self.is_ip and ":" in self.host else self.host
        return f"{self.scheme}://{host}{self.path}"


# Addresses that look public but can lead somewhere private: IPv6 forms that carry an IPv4
# address inside them (a NAT64 gateway turns 64:ff9b::a9fe:a9fe into 169.254.169.254), old
# site-local space, and one cloud's in-house service address.
_NOT_PUBLIC = tuple(ipaddress.ip_network(n) for n in (
    "64:ff9b::/96", "64:ff9b:1::/48", "::/96", "::ffff:0:0:0/96", "fec0::/10", "2002::/16", "2001::/32",
    "168.63.129.16/32",
))


def is_public_ip(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if any(ip.version == net.version and ip in net for net in _NOT_PUBLIC):
        return False
    return bool(ip.is_global) and not ip.is_multicast


def parse_target(raw: str) -> Target:
    """Turn 'example.com', 'https://example.com/x' or an IP into a Target."""
    if not isinstance(raw, str):
        raise TargetError("target must be text")
    text = raw.strip()
    if not text or len(text) > 300:
        raise TargetError("target is empty or too long")
    if any(c.isspace() for c in text):
        raise TargetError("target can't contain spaces")

    if "://" not in text:
        text = "https://" + text
    try:
        parts = urlsplit(text)
        scheme = (parts.scheme or "https").lower()
        userinfo = bool(parts.username or parts.password)
        hostname = parts.hostname or ""
    except ValueError as exc:                       # "https://[::1", odd Unicode in the host, and the like
        raise TargetError("that is not a valid address") from exc
    if scheme not in ("http", "https"):
        raise TargetError("only http and https targets are supported")
    if userinfo:
        raise TargetError("targets with a username or password are not allowed")
    try:
        port = parts.port
    except ValueError as exc:
        raise TargetError("bad port") from exc
    if port is not None and port not in ALLOWED_PORTS:
        raise TargetError("only ports 80 and 443 are checked")
    if port is not None and (port == 80) != (scheme == "http"):
        scheme = "http" if port == 80 else "https"
    if HTTPS_ONLY and scheme == "http":
        raise TargetError("only https addresses are checked here")

    host = hostname.rstrip(".")
    if not host:
        raise TargetError("no host name in target")
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    if len(path) > 200:
        raise TargetError("path is too long")
    if any(ord(c) < 0x21 or ord(c) == 0x7F for c in path):
        raise TargetError("path has control characters")

    # IP literal?
    try:
        ipaddress.ip_address(host)
        literal = True
    except ValueError:
        literal = False
    if literal:
        if not is_public_ip(host):
            raise TargetError("private, local or reserved addresses are not checked")
        return Target(host=host, is_ip=True, scheme=scheme, path=path, original=raw)

    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise TargetError("host name is not valid") from exc
    labels = host.split(".")
    if len(labels) < 2 or len(host) > 253 or not all(_LABEL.match(lab) for lab in labels):
        raise TargetError("host name is not valid (it needs a dot, like example.com)")
    if labels[-1].isdigit():
        raise TargetError("host name is not valid")
    if host == "localhost" or any(host.endswith(s) or host == s[1:] for s in _BLOCKED_SUFFIXES):
        raise TargetError("private or reserved names are not checked")
    return Target(host=host, is_ip=False, scheme=scheme, path=path, original=raw)


def require_public(addr: str) -> str:
    """Last check before any socket connects."""
    if not is_public_ip(addr):
        raise TargetError(f"refusing to connect to non-public address {addr}")
    return addr


class RateLimiter:
    """Small in-memory token bucket per key, plus one global bucket."""

    def __init__(self, per_key: int, global_limit: int, window_s: float = 60.0) -> None:
        self.per_key = per_key
        self.global_limit = global_limit
        self.window = window_s
        self._hits: dict[str, list[float]] = {}
        self._global: list[float] = []

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self.window
        self._global = [t for t in self._global if t > cutoff]
        hits = [t for t in self._hits.get(key, []) if t > cutoff]
        if len(hits) >= self.per_key or len(self._global) >= self.global_limit:
            self._hits[key] = hits
            return False
        hits.append(now)
        self._hits[key] = hits
        self._global.append(now)
        if len(self._hits) > 5000:  # keep memory bounded
            self._hits = {k: v for k, v in self._hits.items() if v and v[-1] > cutoff}
        return True
