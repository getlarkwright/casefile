"""robots.txt, read the way RFC 9309 says to read it.

Python's own urllib.robotparser takes the FIRST rule that matches. The standard
says the LONGEST matching rule wins, and an Allow beats a Disallow of the same
length. The difference matters here: a file that says

    User-agent: *
    Allow: /
    Disallow: /mcp

lets a first-match reader into /mcp and keeps a standards reader out. We want
to stay out whenever a careful crawler would, so this file does it by the book.
No regular expressions are built from the file, so a hostile robots.txt cannot
make the matcher slow.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from urllib.parse import unquote

MAX_LINES = 5000
_TOKEN = re.compile(r"[A-Za-z_-]+")
_PLAIN = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
_HEX = frozenset("0123456789abcdefABCDEF")


def normalize(path: str) -> str:
    """RFC 9309 section 2.2.2: an escaped plain character (%6D for m) compares as that character,
    so /%6dcp cannot slip past 'Disallow: /mcp'. Other escapes compare in upper-case hex."""
    if "%" not in path:
        return path
    out, i, n = [], 0, len(path)
    while i < n:
        c = path[i]
        if c == "%" and i + 2 < n and path[i + 1] in _HEX and path[i + 2] in _HEX:
            ch = chr(int(path[i + 1:i + 3], 16))
            out.append(ch if ch in _PLAIN else "%" + path[i + 1:i + 3].upper())
            i += 3
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _tidy(bare: str) -> str:
    tidy = posixpath.normpath(re.sub(r"/{2,}", "/", bare)) if bare else "/"
    return tidy + "/" if bare.endswith("/") and tidy != "/" else tidy


def _variants(path: str) -> list[str]:
    """The path as written, then every way a server might read it: // and /../ resolved, escapes
    decoded (%2F becomes /, once and twice), a backslash taken as a slash.
    We stay out if a rule closes any one of them: when in doubt, a checker does not go in."""
    p = normalize(path)
    bare, sep, query = p.partition("?")
    readings, decoded = [bare], bare
    for _ in range(2):                              # the server may decode once, a proxy in front once more
        again = unquote(decoded)
        if again == decoded:
            break
        decoded = again
        readings.append(decoded)
    readings += [r.replace("\\", "/") for r in readings if "\\" in r]
    out = [p]
    for r in readings:
        for form in (r, _tidy(r)):
            if form + sep + query not in out:
                out.append(form + sep + query)
    return out


def forms(path: str) -> list[str]:
    """Every way a server might read this path (see _variants)."""
    return _variants(path)


@dataclass
class Rule:
    allow: bool
    pattern: str
    line: int
    raw: str


@dataclass
class Group:
    agents: list[str] = field(default_factory=list)
    rules: list[Rule] = field(default_factory=list)


@dataclass
class Verdict:
    allowed: bool
    rule: str = ""    # the line that decided it, "" when no rule matched
    agent: str = ""   # which group applied: our own name, "*", or "" when none
    line: int = 0


def parse(text: str) -> list[Group]:
    groups: list[Group] = []
    cur: Group | None = None
    last_was_agent = False
    for n, line in enumerate(text.lstrip("﻿").splitlines()[:MAX_LINES], 1):
        line = line.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key, value = key.strip().lower(), value.strip()
        if key == "user-agent":
            if cur is None or not last_was_agent:
                cur = Group()
                groups.append(cur)
            if value == "*":
                cur.agents.append("*")
            else:
                m = _TOKEN.match(value)
                if m:
                    cur.agents.append(m.group(0).lower())
            last_was_agent = True
        elif key in ("allow", "disallow"):
            last_was_agent = False
            if cur is not None and value:      # an empty Disallow restricts nothing
                cur.rules.append(Rule(key == "allow", normalize(value[:500]), n, f"{key.capitalize()}: {value}"[:120]))
        # Any other line (Sitemap, Crawl-delay, Content-Signal) is ignored and does not end a group.
    return groups


def matches(pattern: str, path: str) -> bool:
    """'*' stands for any run of characters, a final '$' pins the end. Linear time."""
    anchored = pattern.endswith("$")
    if anchored:
        pattern = pattern[:-1]
    parts = pattern.split("*")
    if not path.startswith(parts[0]):
        return False
    pos = len(parts[0])
    if len(parts) == 1:
        return pos == len(path) if anchored else True
    for mid in parts[1:-1]:
        i = path.find(mid, pos)
        if i < 0:
            return False
        pos = i + len(mid)
    last = parts[-1]
    if anchored:
        return len(path) - len(last) >= pos and path.endswith(last)
    return path.find(last, pos) >= 0


def check(text: str, agent: str, path: str) -> Verdict:
    """May `agent` fetch `path` (path plus any ?query) under this robots.txt?"""
    groups = parse(text)
    token = agent.lower()
    if any(token in g.agents for g in groups):
        rules, applied = [r for g in groups if token in g.agents for r in g.rules], token
    elif any("*" in g.agents for g in groups):
        rules, applied = [r for g in groups if "*" in g.agents for r in g.rules], "*"
    else:
        return Verdict(True)
    if path == "/robots.txt":
        return Verdict(True, agent=applied)
    first: Rule | None = None
    for n, p in enumerate(_variants(path)):
        best: Rule | None = None
        for r in rules:
            if matches(r.pattern, p):
                if best is None or len(r.pattern) > len(best.pattern) or \
                        (len(r.pattern) == len(best.pattern) and r.allow and not best.allow):
                    best = r
        if best is not None and not best.allow:
            return Verdict(False, best.raw, applied, best.line)
        if n == 0:
            first = best
    if first is None:
        return Verdict(True, agent=applied)
    return Verdict(first.allow, first.raw, applied, first.line)


def kind_of(rule: str, path: str) -> str:
    """Sort a blocking rule into a few plain kinds, for the totals."""
    pattern = rule.split(":", 1)[1].strip() if ":" in rule else rule
    bare = pattern.rstrip("$*")
    if bare in ("/", ""):
        return "everything"                      # Disallow: /
    if bare.rstrip("/") == path.split("?", 1)[0].rstrip("/"):
        return "the tool's own address"          # Disallow: /mcp for a tool at /mcp
    if bare.lower().startswith("/api"):
        return "the whole API folder"            # Disallow: /api/
    return "a folder the tool sits in"
