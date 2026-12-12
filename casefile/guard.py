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


def load_stay_out(nets: str, lists: str) -> tuple:
    """Networks this deployment never contacts, on top of everything that is not public.

    `nets` is a comma list of addresses or CIDR blocks (CASEFILE_DENY_NETS), for example the
    server's own public address. `lists` names lists that ship with the code (CASEFILE_DENY), for
    example "oracle-cloud" for a checker hosted on Oracle Cloud, whose terms are strictest about
    its own network. A value that cannot be read stops the start: a typo must not mean "no list".
    """
    out = []
    for part in (p.strip() for p in nets.split(",")):
        if part:
            out.append(ipaddress.ip_network(part))  # strict: "1.2.3.4/24" is a typo, not a wish for the whole block
    for name in _list_names(lists):
        out.extend(_read_list(name))
    return tuple(out)


def _list_names(lists: str) -> list[str]:
    return [n.strip() for n in lists.split(",") if n.strip()]


def _read_list(name: str) -> list:
    if not name.replace("-", "").isalnum() or not name.isascii():
        raise ValueError(f"bad stay-out list name: {name!r}")
    out = []
    with open(os.path.join(os.path.dirname(__file__), "deny", name + ".txt"), encoding="utf-8") as fh:
        for line in fh:
            line = line.split("#", 1)[0].strip()
            if line:
                out.append(ipaddress.ip_network(line))
    return out


def has_v4_only_list(lists: str) -> bool:
    """Is one of the named lists without any IPv6 block?"""
    return any(not any(net.version == 6 for net in _read_list(name)) for name in _list_names(lists))


STAY_OUT = load_stay_out(os.environ.get("CASEFILE_DENY_NETS", ""), os.environ.get("CASEFILE_DENY", ""))
# A stay-out list that names only IPv4 blocks cannot vouch for any IPv6 address (Oracle publishes
# no IPv6 list). So while such a list is set, or when asked (CASEFILE_NO_IPV6=1), IPv6 is not used.
# The test is made list by list: one IPv6 address added by hand (CASEFILE_DENY_NETS) does not make
# a named IPv4-only list complete.
def no_ipv6(asked: str, stay_out: tuple, v4_only_list: bool = False) -> bool:
    return asked == "1" or v4_only_list or (bool(stay_out) and not any(net.version == 6 for net in stay_out))


NO_IPV6 = no_ipv6(os.environ.get("CASEFILE_NO_IPV6", ""), STAY_OUT, has_v4_only_list(os.environ.get("CASEFILE_DENY", "")))


def stays_out_of(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if NO_IPV6 and ip.version == 6:
        return True
    return any(ip.version == net.version and ip in net for net in STAY_OUT)

# Names that only make sense inside a private network.
_BLOCKED_SUFFIXES = (
    ".local", ".localhost", ".internal", ".intranet", ".lan", ".home", ".corp",
    ".home.arpa", ".private", ".localdomain", ".test", ".invalid", ".example",
    ".onion", ".arpa",
)
_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")   # underscores exist in real host names


class TargetError(ValueError):
    """The target can't be checked (bad input or not allowed)."""


class NotHere(TargetError):
    """A real address that THIS copy leaves alone because of its own settings: plain http where only
    https is checked, IPv6 where it is switched off, a network it stays out of. It says nothing about
    the address itself, so a check that meets it must say "not checked", never "down"."""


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
    if "%" in hostname:                             # [2001:db8::1%1], %2, ...: one address, endless spellings
        raise TargetError("host names with a percent sign are not checked")
    try:
        port = parts.port
    except ValueError as exc:
        raise TargetError("bad port") from exc
    if port is not None and port not in ALLOWED_PORTS:
        raise TargetError("only ports 80 and 443 are checked")
    if port is not None and (port == 80) != (scheme == "http"):
        scheme = "http" if port == 80 else "https"
    # Plain http where only https is checked is this copy's own limit. It is said last, after the host
    # has passed every other test: http://localhost/ is a dead address, not one "this copy leaves alone".
    plain_http = HTTPS_ONLY and scheme == "http"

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

    # IP literal? One address has many spellings ([2001:db8::1], [2001:db8:0:0:0:0:0:1], [::ffff:1.2.3.4]).
    # It is kept in one, so that every rule that counts by host counts one host.
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        if not is_public_ip(host):
            raise TargetError("private, local or reserved addresses are not checked")
        if literal.version == 6 and literal.ipv4_mapped is not None:
            literal = literal.ipv4_mapped
        if NO_IPV6 and literal.version == 6:
            raise NotHere("IPv6 addresses are not checked here")
        if stays_out_of(str(literal)):
            raise NotHere("that address is on a network this checker stays out of")
        if plain_http:
            raise NotHere("only https addresses are checked here")
        return Target(host=str(literal), is_ip=True, scheme=scheme, path=path, original=raw)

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
    if plain_http:
        raise NotHere("only https addresses are checked here")
    return Target(host=host, is_ip=False, scheme=scheme, path=path, original=raw)


def require_public(addr: str) -> str:
    """Last check before any socket connects."""
    if not is_public_ip(addr):
        raise TargetError(f"refusing to connect to non-public address {addr}")
    if stays_out_of(addr):
        raise NotHere("that address is on a network this checker stays out of")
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
