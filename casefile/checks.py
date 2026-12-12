"""The individual read-only checks. Each returns a plain dict:

{
  "layer": "dns",
  "status": "ok" | "warn" | "fail" | "skip" | "unknown",
  "headline": one plain sentence,
  "evidence": [ {"source": ..., "observed": ..., "at": ...}, ... ],
  "owner": who would fix a problem here (only when status is warn/fail),
  "data": {...}  # structured details for agents
}
"""

from __future__ import annotations

import asyncio
import functools
import json
import re
import time
from datetime import datetime, timezone
from urllib.parse import urljoin

from . import __version__, netio
from .guard import NotHere, Target, TargetError, is_public_ip, parse_target, stays_out_of
from . import robots

RESOLVERS = {"1.1.1.1": "Cloudflare", "8.8.8.8": "Google", "9.9.9.9": "Quad9"}
PRIMARY = "1.1.1.1"


# The hosted page only talks to public resolvers. A command-line run may also ask a domain's own
# name servers (port 53, at addresses the domain itself names), which finds broken delegations.
ASK_NAME_SERVERS = True


def ev(source: str, observed: str, at: str | None = None) -> dict:
    # Evidence often carries words chosen by the checked server. Every piece is made one line and capped here.
    return {"source": netio.clean(source, 200), "observed": netio.clean(observed, 400), "at": at or netio.now_iso()}


def result(layer: str, status: str, headline: str, evidence: list[dict],
           owner: str = "", data: dict | None = None) -> dict:
    return {"layer": layer, "status": status, "headline": netio.clean(headline, 500),
            "evidence": evidence, "owner": netio.clean(owner, 200), "data": data or {}}


def OFF_LIMITS(_target: Target) -> bool:
    """Addresses this checker must never contact. The hosted server replaces this with a test for its own name."""
    return False


def VISIT(_target: Target) -> str:
    """May this check go on to another host, one that a redirect names? Empty means yes; otherwise the
    words say why not. Alone, the checker always may. The hosted server answers with its rules: a host
    is contacted once in ten minutes, whoever asks, and one check is sent on to three other hosts at most."""
    return ""


def quoted(text: object, cap: int) -> str:
    """Someone else's words, marked as theirs: cleaned, capped, and inside quotes they cannot close."""
    return "'" + netio.clean(text, cap).replace("'", "\u2019").replace('"', "\u201d") + "'"


def advisory(layer: str):
    """For checks that read other people's APIs (RDAP, RIPEstat, status pages, probes).
    A surprise in their reply must not sink the whole case: the check says 'unknown' instead."""
    def wrap(fn):
        @functools.wraps(fn)
        async def inner(*args, **kwargs):
            try:
                return await fn(*args, **kwargs)
            except (TargetError, netio.LocalTrouble):
                raise
            except Exception as exc:
                return result(layer, "unknown", f"This check could not be completed ({type(exc).__name__}).", [])
        return inner
    return wrap


# ------------------------------------------------------------------ DNS

async def zone_apex(host: str) -> str | None:
    """Find the zone a name lives in by walking up its own labels.

    A CNAME is skipped, not followed: following it would report the zone of the
    CNAME target (someone else's DNS), not the zone that holds this name.
    """
    labels = host.split(".")
    for i in range(max(0, len(labels) - 7), max(1, len(labels) - 1)):     # at most six lookups, however long the name
        name = ".".join(labels[i:])
        a = await netio.dns_query(name, "SOA", PRIMARY, checking_disabled=True)
        if a.values("SOA") and not a.values("CNAME"):
            return name
        if a.rcode in ("TIMEOUT", "ERROR"):
            return None
    return None


_sems: dict[tuple[int, str], asyncio.Semaphore] = {}


def _sem(name: str, n: int) -> asyncio.Semaphore:
    """A semaphore per event loop, so outside services are never flooded."""
    key = (id(asyncio.get_running_loop()), name)
    if key not in _sems:
        _sems[key] = asyncio.Semaphore(n)
    return _sems[key]


async def resolve_addresses(host: str) -> tuple[list[str], list[str], list[str]]:
    """(public v4, public v6, non-public) addresses for host via the primary resolver."""
    a4, a6 = await asyncio.gather(netio.dns_query(host, "A", PRIMARY),
                                  netio.dns_query(host, "AAAA", PRIMARY))
    v4 = [x for x in a4.values("A")]
    v6 = [x for x in a6.values("AAAA")]
    bad = [x for x in v4 + v6 if not is_public_ip(x)]
    return [x for x in v4 if is_public_ip(x)], [x for x in v6 if is_public_ip(x)], bad


async def here_for(other: Target) -> str:
    """Can this copy contact a host that a redirect named? Asked before the host is marked, logged
    or counted as checked, so that a host nothing is sent to never shows up as checked.

    ""          yes, it has an address this copy contacts
    "none"      it has no public address at all, and DNS said so clearly: the redirect is dead
    "unsure"    no address came back, but DNS gave no clear answer (a timeout, an error): not
                checked this time. A lost answer must never read as a dead tool.
    "not_here"  it has addresses, and this copy leaves all of them alone (IPv6 while that is off,
                or a network it stays out of): not checked, and no fault of the tool
    """
    if other.is_ip:
        return ""                                    # parse_target has already refused such a literal
    v4, v6, _bad = await resolve_addresses(other.host)
    if not (v4 or v6):
        return "none" if await no_address_for_sure(other.host) else "unsure"
    usable = [a for a in v4 + (v6 if netio.family_available(6) else []) if not stays_out_of(a)]
    return "" if usable else "not_here"


async def no_address_for_sure(host: str) -> bool:
    """One resolver gave no public address for this name. Is that the real answer?

    Yes only when all three public resolvers answer both questions cleanly (NOERROR or NXDOMAIN)
    and none of them gives a public address. A timeout, an error or SERVFAIL anywhere means we
    do not know.
    """
    answers = await asyncio.gather(*(netio.dns_query(host, rdtype, server)
                                     for server in RESOLVERS for rdtype in ("A", "AAAA")))
    if any(a.rcode not in ("NOERROR", "NXDOMAIN") for a in answers):
        return False
    return not any(is_public_ip(x) for a in answers for x in a.values("A") + a.values("AAAA"))


async def check_dns(host: str) -> dict:
    """Ask three public resolvers, test DNSSEC, and ask the domain's own name servers."""
    evidence: list[dict] = []
    per: dict[str, dict] = {}

    async def one(server: str) -> None:
        a, aaaa = await asyncio.gather(netio.dns_query(host, "A", server),
                                       netio.dns_query(host, "AAAA", server))
        per[server] = {"a": a, "aaaa": aaaa}

    await asyncio.gather(*(one(s) for s in RESOLVERS))

    rcodes = {s: per[s]["a"].rcode for s in RESOLVERS}
    for s, name in RESOLVERS.items():
        a = per[s]["a"]
        vals = a.values("A")
        cnames = a.values("CNAME")
        shown = ", ".join(vals[:4]) if vals else "no A records"
        extra = f" (via CNAME {' -> '.join(cnames[:3])})" if cnames else ""
        evidence.append(ev(f"{name} resolver {s}", f"A {host}: {a.rcode}, {shown}{extra}, {a.ms} ms", a.at))

    data: dict = {"resolvers": {}, "cname_chain": [], "addresses_v4": [], "addresses_v6": []}
    for s in RESOLVERS:
        a, aaaa = per[s]["a"], per[s]["aaaa"]
        data["resolvers"][s] = {"rcode": a.rcode, "a": a.values("A"), "aaaa": aaaa.values("AAAA"),
                                "ad": "AD" in a.flags, "ms": a.ms}
    prim = per[PRIMARY]
    data["cname_chain"] = prim["a"].values("CNAME")
    v4 = prim["a"].values("A")
    v6 = prim["aaaa"].values("AAAA")
    data["addresses_v4"], data["addresses_v6"] = v4, v6
    data["dnssec_validated"] = "AD" in prim["a"].flags

    # Zone and its name servers.
    apex = await zone_apex(host)
    data["zone"] = apex
    ns_names: list[str] = []
    if apex:
        ns = await netio.dns_query(apex, "NS", PRIMARY, checking_disabled=True)
        ns_names = sorted(set(ns.values("NS")))[:6]
    data["nameservers"] = ns_names

    # DNSSEC: SERVFAIL that goes away with checking disabled = broken signatures.
    dnssec_broken = False
    if all(r == "SERVFAIL" for r in rcodes.values()):
        cd = await netio.dns_query(host, "A", PRIMARY, checking_disabled=True)
        evidence.append(ev("Cloudflare 1.1.1.1 with DNSSEC checking OFF (CD flag)",
                           f"A {host}: {cd.rcode}, {', '.join(cd.values('A')[:4]) or 'no A records'}", cd.at))
        if cd.rcode == "NOERROR" and cd.values("A"):
            dnssec_broken = True
    data["dnssec_broken"] = dnssec_broken

    # Ask the domain's own servers directly (no recursion).
    auth: list[dict] = []

    async def ask_auth(ns_name: str) -> None:
        addr = await netio.dns_query(ns_name, "A", PRIMARY)
        ips = [x for x in addr.values("A") if is_public_ip(x)]
        if not ips:
            auth.append({"ns": ns_name, "ip": None, "state": "no address"})
            return
        r = await netio.dns_query(apex, "SOA", ips[0], recursion=False)
        if r.rcode in ("TIMEOUT", "ERROR"):
            state = "no answer"
        elif r.rcode in ("REFUSED", "SERVFAIL"):
            state = "refused (lame)"
        elif "AA" not in r.flags:
            state = "not authoritative (lame)"
        else:
            state = "authoritative, answers"
        auth.append({"ns": ns_name, "ip": ips[0], "state": state, "rcode": r.rcode, "ms": r.ms})

    if ns_names and ASK_NAME_SERVERS:
        await asyncio.gather(*(ask_auth(n) for n in ns_names[:4]))
        for a in sorted(auth, key=lambda x: x["ns"]):
            evidence.append(ev(f"name server {a['ns']}" + (f" ({a['ip']})" if a["ip"] else ""),
                               f"asked for the {apex} zone: {a['state']}"))
    data["authoritative"] = auth
    lame = [a for a in auth if a["state"] in ("no answer", "refused (lame)", "not authoritative (lame)", "no address")]

    # Verdict.
    owner_dns = "whoever hosts the domain's DNS" + (f" ({ns_names[0].split('.', 1)[-1]})" if ns_names else "")
    if all(r == "NXDOMAIN" for r in rcodes.values()):
        return result("dns", "fail", f"{host} does not exist in DNS (NXDOMAIN from all three resolvers).",
                      evidence, "the domain owner (check spelling, registration and DNS records)", data)
    if dnssec_broken:
        return result("dns", "fail",
                      "DNSSEC is broken: validating resolvers refuse the answer, but it resolves fine with checking off.",
                      evidence, owner_dns + " and the registrar (the DS record and signatures don't match)", data)
    if all(r in ("SERVFAIL", "TIMEOUT", "ERROR") for r in rcodes.values()):
        why = "none of the domain's name servers answered properly" if auth and len(lame) == len(auth) else "the resolvers could not get an answer"
        return result("dns", "fail", f"DNS lookups fail everywhere ({why}).", evidence, owner_dns, data)
    if not v4 and not v6:
        return result("dns", "fail", f"{host} exists but has no A or AAAA records, so browsers have no address to connect to.",
                      evidence, owner_dns, data)
    private = [x for x in v4 + v6 if not is_public_ip(x)]
    if private and len(private) == len(v4 + v6):
        return result("dns", "fail",
                      f"{host} points only to private or reserved addresses ({', '.join(private[:3])}), which nobody on the internet can reach.",
                      evidence, owner_dns, data)
    answer_sets = {frozenset(data["resolvers"][s]["a"]) for s in RESOLVERS if data["resolvers"][s]["rcode"] == "NOERROR"}
    if any(r != "NOERROR" for r in rcodes.values()):
        bad = ", ".join(f"{RESOLVERS[s]} {r}" for s, r in rcodes.items() if r != "NOERROR")
        return result("dns", "warn", f"Some resolvers fail ({bad}) while others answer.", evidence, owner_dns, data)
    if lame and auth:
        return result("dns", "warn",
                      f"{len(lame)} of {len(auth)} name servers for {apex} don't answer properly, so some lookups will be slow or fail.",
                      evidence, owner_dns, data)
    if len(answer_sets) > 1:
        return result("dns", "ok", "Resolvers return different addresses (normal for CDNs and geo-routing).", evidence, "", data)
    return result("dns", "ok", f"{host} resolves the same on all three public resolvers.", evidence, "", data)


# ------------------------------------------------------------------ registration (RDAP)

_bootstrap: dict | None = None
_bootstrap_at = 0.0
_HOLD = {"client hold", "server hold"}
_DEAD = {"redemption period", "pending delete", "pending restore"}


async def _rdap_base(tld: str) -> str | None:
    global _bootstrap, _bootstrap_at
    if _bootstrap is None or time.time() - _bootstrap_at > 86400:
        code, data = await netio.fetch_json("https://data.iana.org/rdap/dns.json")
        if code == 200 and isinstance(data, dict):
            _bootstrap, _bootstrap_at = data, time.time()
    for tlds, urls in (_bootstrap or {}).get("services", []):
        if tld in tlds:
            https = [u for u in urls if u.startswith("https://")]
            return https[0] if https else None
    return None


_reg_cache: dict[str, tuple[float, dict]] = {}


@advisory("registration")
async def check_registration(host: str) -> dict:
    """Registration status of the domain a host belongs to (cached for an hour per domain)."""
    labels = host.split(".")
    keys = [".".join(labels[-2:])] + ([".".join(labels[-3:])] if len(labels) >= 3 else [])
    for k in keys:
        hit = _reg_cache.get(k)
        if hit and time.time() - hit[0] < 3600:
            return hit[1]
    res = await _check_registration(host)
    dom = (res.get("data") or {}).get("domain")
    if dom and res["status"] in ("ok", "warn", "fail"):
        if len(_reg_cache) > 2000:
            _reg_cache.clear()
        _reg_cache[dom] = (time.time(), res)
    return res


async def _check_registration(host: str) -> dict:
    labels = host.split(".")
    candidates = [".".join(labels[-2:])]
    if len(labels) >= 3:
        candidates.append(".".join(labels[-3:]))
    try:
        base = await _rdap_base(labels[-1])
    except Exception as exc:
        return result("registration", "unknown", "Couldn't read the registration record (the RDAP directory did not answer).",
                      [ev("IANA RDAP bootstrap", f"request failed ({type(exc).__name__})")])
    if not base:
        return result("registration", "unknown", f"No public RDAP service is listed for .{labels[-1]}.",
                      [ev("IANA RDAP bootstrap", f"no RDAP server for .{labels[-1]}")])
    if not base.endswith("/"):
        base += "/"
    evidence: list[dict] = []
    for domain in candidates:
        url = f"{base}domain/{domain}"
        try:
            async with _sem("rdap:" + base, 2):
                code, data = await netio.fetch_json(url)
                if code == 429:
                    await asyncio.sleep(3)
                    code, data = await netio.fetch_json(url)
        except Exception as exc:
            evidence.append(ev(f"RDAP {base}", f"{domain}: request failed ({type(exc).__name__})"))
            continue
        if code == 404:
            evidence.append(ev(f"RDAP {base}", f"{domain}: not found"))
            continue
        if code != 200 or not isinstance(data, dict):
            evidence.append(ev(f"RDAP {base}", f"{domain}: HTTP {code}"))
            continue
        statuses = [s.lower() for s in data.get("status", [])]
        events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", []) if isinstance(e, dict)}
        exp = events.get("expiration")
        ns = sorted({(n.get("ldhName") or "").lower().rstrip(".") for n in data.get("nameservers", []) if isinstance(n, dict)} - {""})
        registrar = ""
        for ent in data.get("entities", []) or []:
            if isinstance(ent, dict) and "registrar" in (ent.get("roles") or []):
                for item in (ent.get("vcardArray") or [None, []])[1]:
                    if isinstance(item, list) and item and item[0] == "fn":
                        registrar = str(item[3])
        days_left = None
        if exp:
            try:
                dt = datetime.fromisoformat(exp.replace("Z", "+00:00"))
                days_left = (dt - datetime.now(timezone.utc)).days
            except ValueError:
                pass
        info = f"status {', '.join(statuses) or 'none'}; expires {exp[:10] if exp else 'unknown'}"
        if registrar:
            info += f"; registrar {registrar}"
        evidence.append(ev(f"RDAP {base}", f"{domain}: {info}"))
        if ns:
            evidence.append(ev(f"RDAP {base}", f"{domain}: registry lists name servers {', '.join(ns[:4])}"))
        d = {"domain": domain, "statuses": statuses, "expires": exp, "days_left": days_left,
             "registrar": registrar, "nameservers": ns}
        owner = f"the domain owner, through the registrar{f' ({registrar})' if registrar else ''}"
        if _HOLD & set(statuses):
            return result("registration", "fail",
                          f"{domain} is on HOLD at the registry ({', '.join(sorted(_HOLD & set(statuses)))}), so it is pulled from DNS.",
                          evidence, owner, d)
        if _DEAD & set(statuses) or (days_left is not None and days_left < 0):
            return result("registration", "fail", f"{domain} has expired and is in the deletion cycle.", evidence, owner, d)
        if days_left is not None and days_left <= 14:
            return result("registration", "warn", f"{domain} expires in {days_left} days.", evidence, owner, d)
        return result("registration", "ok", f"{domain} is registered and active"
                      + (f" (expires in {days_left} days)." if days_left is not None else "."), evidence, "", d)
    not_found = bool(evidence) and all("not found" in e["observed"] for e in evidence)
    # Second, independent signal: is the domain delegated in its parent zone at all?
    ns = await netio.dns_query(candidates[0], "NS", PRIMARY, checking_disabled=True)
    delegated = ns.rcode == "NOERROR"
    evidence.append(ev(f"{RESOLVERS[PRIMARY]} resolver {PRIMARY}",
                       f"NS {candidates[0]}: {ns.rcode}" + ("" if delegated else " (the parent zone has no such domain)"), ns.at))
    d = {"domain": candidates[0], "not_found": not_found, "delegated": delegated}
    if not_found and not delegated:
        return result("registration", "fail",
                      f"{candidates[0]} is not registered: the registry has no record of it and the parent zone has no such domain.",
                      evidence, "nobody right now: the name is free for anyone to register", d)
    if not_found:
        return result("registration", "unknown", f"The registry lookup found no record of {candidates[0]}, but DNS still knows the domain.",
                      evidence, "", d)
    return result("registration", "unknown", "Couldn't read the registration record.", evidence, "", d)


# ------------------------------------------------------------------ routing (RIPEstat)

RIPE = "https://stat.ripe.net/data/{}/data.json?resource={}&sourceapp=casefile"


@advisory("routing")
async def check_routing(addresses: list[str], light: bool = False) -> dict:
    if not addresses:
        return result("routing", "skip", "No address to check (DNS gave none).", [])
    evidence: list[dict] = []
    out: list[dict] = []
    worst = "ok"
    headline = ""
    for ip in addresses[:2]:
        try:
            async with _sem("ripe", 6):
                code, po = await netio.fetch_json(RIPE.format("prefix-overview", ip))
        except Exception as exc:
            evidence.append(ev("RIPEstat prefix-overview", f"{ip}: request failed ({type(exc).__name__})"))
            continue
        d = (po or {}).get("data", {}) if isinstance(po, dict) else {}
        announced = bool(d.get("announced"))
        prefix = d.get("resource") or ""
        asns = d.get("asns") or []
        origin = asns[0]["asn"] if asns else None
        holder = asns[0].get("holder", "") if asns else ""
        entry = {"ip": ip, "announced": announced, "prefix": prefix, "origin_asn": origin, "holder": holder}
        if not announced:
            evidence.append(ev("RIPEstat prefix-overview", f"{ip}: NOT announced in BGP (no route on the internet)"))
            entry["status"] = "fail"
            out.append(entry)
            worst = "fail"
            headline = f"{ip} has no BGP route: the network that should carry it isn't announcing it."
            continue
        evidence.append(ev("RIPEstat prefix-overview", f"{ip}: in {prefix}, announced by AS{origin} {holder}"))
        rpki_status = "unknown"
        visibility = None
        if light:
            entry["status"] = "ok"
            out.append(entry)
            continue
        try:
            (c1, rv), (c2, rs) = await asyncio.gather(
                netio.fetch_json(f"https://stat.ripe.net/data/rpki-validation/data.json?resource={origin}&prefix={prefix}&sourceapp=casefile"),
                netio.fetch_json(RIPE.format("routing-status", prefix)),
            )
            rpki_status = ((rv or {}).get("data") or {}).get("status", "unknown") if isinstance(rv, dict) else "unknown"
            vis = ((rs or {}).get("data") or {}).get("visibility", {}) if isinstance(rs, dict) else {}
            fam = vis.get("v6" if ":" in ip else "v4") or {}
            if fam.get("total_ris_peers"):
                visibility = round(100 * fam.get("ris_peers_seeing", 0) / fam["total_ris_peers"])
        except Exception as exc:
            evidence.append(ev("RIPEstat", f"{prefix}: RPKI/visibility lookup failed ({type(exc).__name__})"))
        evidence.append(ev("RIPEstat rpki-validation", f"{prefix} from AS{origin}: RPKI {rpki_status}"))
        if visibility is not None:
            evidence.append(ev("RIPEstat routing-status", f"{prefix}: seen by {visibility}% of RIPE RIS peers"))
        entry.update(rpki=rpki_status, visibility_pct=visibility)
        if rpki_status == "invalid":
            entry["status"] = "warn"
            if worst == "ok":
                worst, headline = "warn", f"{prefix} is RPKI INVALID for AS{origin}, so networks that enforce RPKI drop it."
        elif visibility is not None and visibility < 80:
            entry["status"] = "warn"
            if worst == "ok":
                worst, headline = "warn", f"{prefix} is only seen by {visibility}% of route collectors."
        else:
            entry["status"] = "ok"
        out.append(entry)
    if not out:
        return result("routing", "unknown", "Couldn't reach the routing data service.", evidence)
    if worst == "ok":
        first = out[0]
        headline = f"{first['prefix']} is announced by AS{first['origin_asn']} ({first['holder'][:40]}) and RPKI {first.get('rpki', 'unknown')}."
    owner = "the network operator that owns the IP range" + (f" (AS{out[0]['origin_asn']})" if out[0].get("origin_asn") else "")
    return result("routing", worst, headline, evidence, owner if worst != "ok" else "", {"routes": out})


# ------------------------------------------------------------------ TCP

async def check_connect(addresses: list[str], ports: tuple[int, ...] = (443, 80), need: int = 443) -> dict:
    v4 = [a for a in addresses if netio.ip_version(a) == 4][:2]
    v6 = [a for a in addresses if netio.ip_version(a) == 6][:1]
    targets = v4 + (v6 if v6 and netio.family_available(6) else [])
    if not targets:
        return result("connect", "skip", "No public address to connect to.", [])
    results = await asyncio.gather(*(netio.tcp_connect(ip, p) for ip in targets for p in ports))
    evidence = [ev(f"TCP connect from Casefile", f"{r.ip} port {r.port}: {r.state} ({r.ms} ms){' - ' + r.detail if r.detail and r.state != 'open' else ''}", r.at)
                for r in results]
    data = {"results": [r.__dict__ for r in results]}
    if v6 and not netio.family_available(6):
        data["note"] = "IPv6 addresses exist but this checker has no IPv6 route, so only IPv4 was tested."
    open443 = [r for r in results if r.port == 443 and r.state == "open"]
    open80 = [r for r in results if r.port == 80 and r.state == "open"]
    if not open443 and not open80:
        states = sorted({r.state for r in results})
        how = "refuses connections" if states == ["refused"] else "doesn't answer (packets are dropped or the server is off)"
        return result("connect", "fail", f"The server at {', '.join(targets)} {how} on port{'s' if len(ports) > 1 else ''} {' and '.join(str(p) for p in ports)}.",
                      evidence, "the hosting provider or server operator (server down, firewall, or wrong IP in DNS)", data)
    if need == 80 and open80:
        return result("connect", "ok", f"The server accepts connections on port 80 ({open80[0].ms} ms).", evidence, "", data)
    if need == 80:
        return result("connect", "fail", "Port 80 is closed, though port 443 answers.", evidence,
                      "the server operator (this address is listed as plain http)", data)
    if not open443:
        return result("connect", "fail", "Port 443 (HTTPS) is closed, though port 80 answers.", evidence,
                      "the server operator (HTTPS listener or firewall)", data)
    return result("connect", "ok", f"The server accepts connections on port 443 ({open443[0].ms} ms).", evidence, "", data)


# ------------------------------------------------------------------ TLS

async def check_tls(host: str, ip: str | None) -> dict:
    if not ip:
        return result("tls", "skip", "Skipped: nothing is listening on port 443.", [])
    r = await netio.tls_handshake(host, ip)
    data = {k: v for k, v in r.__dict__.items()}
    if r.ok:
        evidence = [ev(f"TLS handshake to {ip}:443 (SNI {host})",
                       f"{r.version}, certificate for {r.subject_cn or '?'} from {r.issuer or '?'}, valid until {r.not_after} ({r.days_left} days)", r.at)]
        if r.days_left is not None and r.days_left <= 7:
            return result("tls", "warn", f"The certificate expires in {r.days_left} days.", evidence,
                          "the site operator (renew the certificate; check auto-renewal)", data)
        return result("tls", "ok", f"Valid certificate ({r.issuer}), expires in {r.days_left} days.", evidence, "", data)
    evidence = [ev(f"TLS handshake to {ip}:443 (SNI {host})", f"FAILED: {r.error}", r.at)]
    if r.error_kind not in ("expired", "hostname", "self_signed", "untrusted", "not_yet_valid", "revoked", "timeout") and any(
            a in (r.error or "").upper() for a in NO_SITE_ALERTS):
        data["error_kind"] = "no_site"
    return result("tls", "fail", _tls_words(data["error_kind"], host, r.error), evidence, TLS_OWNER, data)


NO_SITE_ALERTS = ("UNRECOGNIZED_NAME", "ALERT_INTERNAL_ERROR", "ALERT_HANDSHAKE_FAILURE")
TLS_OWNER = "the site operator or its CDN/hosting provider (fix or renew the certificate)"
VAGUE_TLS = ("timeout", "network", "refused")        # the probe did not get far enough to see a certificate


def _tls_words(kind: str, host: str, error: str) -> str:
    return {
        "expired": "The HTTPS certificate has EXPIRED, so browsers block the site.",
        "hostname": f"The HTTPS certificate is for a different name, not {host}, so browsers block the site.",
        "self_signed": "The HTTPS certificate is self-signed, so browsers don't trust it.",
        "untrusted": "The HTTPS certificate isn't trusted (unknown issuer or missing intermediate certificate).",
        "not_yet_valid": "The HTTPS certificate isn't valid yet (wrong date on the certificate or server).",
        "revoked": "The HTTPS certificate was revoked.",
        "no_site": "The server has no HTTPS site for this name: it refuses the handshake before showing any certificate.",
        "handshake": "The TLS handshake fails (protocol or configuration error on the server).",
        "timeout": "The TLS handshake times out.",
    }.get(kind, f"TLS fails: {error}")


def tls_from_request(host: str, error: str) -> dict:
    """The certificate finding, read from the error the request itself hit.

    Used when the separate handshake probe could not get through a moment later (a busy or
    rate-limiting host). The request got as far as the handshake, so its error is first-hand."""
    if (error or "").lower().startswith(netio.VERIFY_FAILED):      # we verified the certificate and it failed
        kind = netio.classify_verify(error)
    elif any(a in (error or "").upper() for a in NO_SITE_ALERTS):
        kind = "no_site"
    else:
        kind = "handshake"
    return result("tls", "fail", _tls_words(kind, host, error),
                  [ev(f"the HTTPS request to {host} itself", f"FAILED during the TLS handshake: {error}")],
                  TLS_OWNER, {"ok": False, "error": netio.clean(error, 200), "error_kind": kind, "from_request": True})


# ------------------------------------------------------------------ HTTP (with re-checked redirects)

CDN_HEADERS = [
    ("cf-ray", "Cloudflare"), ("x-vercel-id", "Vercel"), ("x-nf-request-id", "Netlify"),
    ("x-github-request-id", "GitHub Pages"), ("x-amz-cf-id", "Amazon CloudFront"),
    ("x-azure-ref", "Azure Front Door"), ("x-render-origin-server", "Render"), ("fly-request-id", "Fly.io"),
]
CDN_SERVER = [("cloudflare", "Cloudflare"), ("akamaighost", "Akamai"), ("netlify", "Netlify"),
              ("github.com", "GitHub Pages"), ("vercel", "Vercel"), ("google frontend", "Google Cloud"),
              ("gws", "Google"), ("awselb", "AWS load balancer"), ("cloudfront", "Amazon CloudFront")]
CF_ERRORS = {
    520: "Cloudflare got an empty or unknown reply from the site's own server",
    521: "the site's own server refused Cloudflare's connection (web server down)",
    522: "Cloudflare timed out connecting to the site's own server",
    523: "Cloudflare can't route to the site's own server",
    524: "the site's own server took too long to answer Cloudflare",
    525: "TLS between Cloudflare and the site's own server failed",
    526: "the site's own server has an invalid certificate (Cloudflare strict mode)",
    530: "Cloudflare can't reach the site (often a broken tunnel or origin DNS)",
}


def detect_provider(headers: dict[str, str]) -> str:
    for h, name in CDN_HEADERS:
        if h in headers:
            return name
    server = headers.get("server", "").lower()
    for needle, name in CDN_SERVER:
        if needle in server:
            return name
    if "fastly" in headers.get("x-served-by", "").lower() or "x-fastly-request-id" in headers:
        return "Fastly"
    if "vegur" in headers.get("via", "").lower():
        return "Heroku"
    return ""


async def check_http(target: Target, max_redirects: int = 5) -> dict:
    """Fetch the page like a browser would, re-checking every redirect hop."""
    evidence: list[dict] = []
    hops: list[dict] = []
    cur = target
    provider = ""
    final = None
    for _ in range(max_redirects + 1):
        if cur.is_ip:
            ips = [cur.host]
        else:
            v4, v6, bad = await resolve_addresses(cur.host)
            ips = v4 + v6
            if not ips:
                note = f"{cur.host} has no public address" + (f" (only {', '.join(bad[:2])})" if bad else "")
                evidence.append(ev("redirect check", note + "; not followed"))
                hops.append({"url": cur.url, "error": note})
                break
        ip = next((a for a in ips if netio.ip_version(a) == 4), ips[0])
        if netio.ip_version(ip) == 6 and not netio.family_available(6):
            evidence.append(ev("HTTP", f"{cur.host} is IPv6-only and this checker has no IPv6 route"))
            hops.append({"url": cur.url, "error": "ipv6-only"})
            break
        r = await netio.http_get_pinned(cur.host, ip, cur.scheme, cur.path)
        hop = {"url": r.url, "ip": ip, "status": r.status, "error": r.error, "error_kind": r.error_kind,
               "ttfb_ms": r.ttfb_ms, "total_ms": r.total_ms, "title": r.title,
               "server": r.headers.get("server", ""), "location": r.headers.get("location", "")}
        hops.append(hop)
        provider = provider or detect_provider(r.headers)
        if r.status is None:
            evidence.append(ev(f"GET {r.url} via {ip}", f"FAILED: {r.error}", r.at))
            final = r
            break
        evidence.append(ev(f"GET {r.url} via {ip}",
                           f"HTTP {r.status} {r.reason} in {r.ttfb_ms} ms"
                           + (f", server '{hop['server']}'" if hop["server"] else "")
                           + (f", title '{r.title}'" if r.title else ""), r.at))
        final = r
        if r.status in (301, 302, 303, 307, 308) and hop["location"]:
            loc = hop["location"]
            try:
                cur = redirect_target(cur.url, loc)
            except TargetError as exc:
                evidence.append(ev("redirect check", f"redirect to {loc[:120]} not followed: {exc}"))
                break
            continue
        break

    data = {"hops": hops, "provider": provider}
    if final is None:
        return result("http", "fail", "Couldn't make an HTTP request.", evidence, "the site operator", data)
    if final.status is None:
        kind = final.error_kind
        msg = {
            "timeout": "The server accepts the connection but never sends a page (it hangs).",
            "tls": f"HTTPS fails before any page is sent: {final.error}.",
            "refused": "The connection is refused.",
            "closed": "The server hangs up without sending a page.",
        }.get(kind, f"The request fails: {final.error}.")
        return result("http", "fail", msg, evidence, "the site operator or hosting provider", data)
    st = final.status
    data["status"] = st
    if st in CF_ERRORS and provider == "Cloudflare":
        return result("http", "fail", f"HTTP {st}: {CF_ERRORS[st]}. Cloudflare itself is working; the problem is behind it.",
                      evidence, "the site operator (their own server behind Cloudflare)", data)
    if st >= 500:
        who = f"the site's own server behind {provider}" if provider else "the site's server"
        return result("http", "fail", f"The site answers with HTTP {st} (server error): {who} is failing.",
                      evidence, "the site operator", data)
    if st in (401, 403):
        return result("http", "warn", f"The site answers HTTP {st}: it is up, but blocks this request (login, WAF or bot rules).",
                      evidence, "the site operator (access rules)", data)
    if st == 404:
        return result("http", "warn", "The site is up but this page doesn't exist (HTTP 404).", evidence,
                      "the site operator (wrong link or removed page)", data)
    if st >= 400:
        return result("http", "warn", f"The site answers HTTP {st}.", evidence, "the site operator", data)
    if st in (301, 302, 303, 307, 308):
        return result("http", "warn", "Too many redirects, or a redirect we did not follow.", evidence, "the site operator", data)
    return result("http", "ok", f"The page loads: HTTP {st} in {final.ttfb_ms} ms"
                  + (f" (served by {provider})." if provider else "."), evidence, "", data)


# ------------------------------------------------------------------ provider status pages

STATUS_PAGES = {
    "Cloudflare": "https://www.cloudflarestatus.com",
    "GitHub Pages": "https://www.githubstatus.com",
    "Vercel": "https://www.vercel-status.com",
    "Netlify": "https://www.netlifystatus.com",
    "DigitalOcean": "https://status.digitalocean.com",
    "Linode": "https://status.linode.com",
    "Render": "https://status.render.com",
}
NS_PROVIDERS = [("ns.cloudflare.com", "Cloudflare"), ("digitalocean.com", "DigitalOcean"),
                ("linode.com", "Linode"), ("vercel-dns.com", "Vercel"), ("netlify", "Netlify")]


def providers_from(dns_data: dict, http_provider: str) -> list[str]:
    found: list[str] = []
    if http_provider:
        found.append(http_provider)
    for ns in dns_data.get("nameservers", []):
        for needle, name in NS_PROVIDERS:
            if needle in ns and name not in found:
                found.append(name)
    for c in dns_data.get("cname_chain", []):
        for needle, name in (("vercel", "Vercel"), ("netlify", "Netlify"), ("github.io", "GitHub Pages"),
                             ("onrender.com", "Render"), ("cdn.cloudflare.net", "Cloudflare")):
            if needle in c and name not in found:
                found.append(name)
    return found


@advisory("provider")
async def check_provider_status(providers: list[str]) -> dict:
    pages = [(p, STATUS_PAGES[p]) for p in providers if p in STATUS_PAGES]
    if not pages:
        detail = f"no public status feed for {', '.join(providers)}" if providers else "no hosting/CDN provider detected"
        return result("provider", "unknown", f"Provider status not checked ({detail}).", [])
    evidence: list[dict] = []
    data: dict = {"providers": []}
    worst = "ok"
    minor = ""
    head = ""
    for name, base in pages[:3]:
        try:
            (c1, st), (c2, inc) = await asyncio.gather(
                netio.fetch_json(f"{base}/api/v2/status.json"),
                netio.fetch_json(f"{base}/api/v2/incidents/unresolved.json"),
            )
        except Exception as exc:
            evidence.append(ev(f"{name} status page", f"couldn't read ({type(exc).__name__})"))
            continue
        status = (st or {}).get("status", {}) if isinstance(st, dict) else {}
        incidents = (inc or {}).get("incidents", []) if isinstance(inc, dict) else []
        titles = [f"{i.get('name', '')[:90]} ({i.get('status', '')})" for i in incidents[:3]]
        evidence.append(ev(f"{name} status page {base}",
                           f"{status.get('description', 'unknown')}" + (f"; open incidents: {'; '.join(titles)}" if titles else "; no open incidents")))
        data["providers"].append({"name": name, "indicator": status.get("indicator"), "description": status.get("description"),
                                  "incidents": titles})
        if incidents and status.get("indicator") in ("major", "critical") and worst == "ok":
            worst, head = "warn", f"{name} reports a major open incident: {titles[0]}"
        elif incidents and not minor:
            minor = f"{name} has a minor incident open ({titles[0]}). Nothing here points to it."
    if worst == "ok" and minor:
        head = minor
    elif worst == "ok":
        head = "No open incidents at " + ", ".join(p["name"] for p in data["providers"]) + "." if data["providers"] else "Status pages unreachable."
        if not data["providers"]:
            worst = "unknown"
    return result("provider", worst, head, evidence, "the provider (nothing the site owner can fix)" if worst == "warn" else "", data)


# ------------------------------------------------------------------ other regions (Globalping)

REGIONS = ["North America", "Europe", "Asia", "South America", "Oceania"]


@advisory("regions")
async def check_regions(target: Target, path: str = "") -> dict:
    """Ask Globalping probes on five continents for one HEAD request each.

    `path` is what they ask for. The caller gives "/robots.txt" where this checker could not read
    the host's robots.txt itself: that file may always be asked for, the tool's address may not.
    """
    if target.is_ip:
        return result("regions", "skip", "Region check needs a host name.", [])
    asked = (path or target.path.split("?")[0])[:100] or "/"
    body = {
        "type": "http", "target": target.host, "inProgressUpdates": False,
        "locations": [{"magic": r, "limit": 1} for r in REGIONS],
        "measurementOptions": {"protocol": target.scheme.upper(), "request": {"method": "HEAD", "path": asked}},
    }
    try:
        code, created = await netio.fetch_json("https://api.globalping.io/v1/measurements", method="POST", body=body)
    except Exception as exc:
        return result("regions", "unknown", "Couldn't reach the Globalping network.", [ev("Globalping", type(exc).__name__)])
    if code not in (200, 202) or not isinstance(created, dict) or "id" not in created:
        msg = (created or {}).get("error", {}).get("message", f"HTTP {code}") if isinstance(created, dict) else f"HTTP {code}"
        return result("regions", "unknown", f"Globalping didn't run the test ({msg}).", [ev("Globalping", str(msg)[:150])])
    mid = created["id"]
    data = None
    deadline = time.monotonic() + 14
    while time.monotonic() < deadline:
        await asyncio.sleep(1.5)
        try:
            c, data = await netio.fetch_json(f"https://api.globalping.io/v1/measurements/{mid}")
        except Exception:
            continue
        if isinstance(data, dict) and data.get("status") != "in-progress":
            break
    if not isinstance(data, dict):
        return result("regions", "unknown", "Globalping results didn't come back in time.", [])
    evidence: list[dict] = []
    rows = []
    for item in data.get("results", []):
        probe = item.get("probe", {})
        res = item.get("result", {})
        where = f"{probe.get('city', '?')}, {probe.get('country', '?')} ({probe.get('network', '')[:30]})"
        sc = res.get("statusCode")
        ok = bool(sc) and sc < 500
        note = f"HTTP {sc}" if sc else (res.get("rawOutput") or res.get("status") or "failed")[:100]
        t = (res.get("timings") or {}).get("total")
        rows.append({"where": where, "ok": ok, "status": sc, "note": note, "ms": t})
        evidence.append(ev(f"Globalping probe in {where}", note + (f" in {t} ms" if t else "")))
    if not rows:
        return result("regions", "unknown", "No Globalping probes answered.", evidence, "", {"probes": rows})
    good = sum(r["ok"] for r in rows)
    if good == len(rows):
        return result("regions", "ok", f"Reachable from all {len(rows)} test locations worldwide.", evidence, "", {"probes": rows})
    if good == 0:
        return result("regions", "fail", f"Down from all {len(rows)} test locations worldwide, not just from here.",
                      evidence, "the site operator", {"probes": rows})
    bad = [r["where"].split(" (")[0] for r in rows if not r["ok"]]
    return result("regions", "warn", f"Works from {good} of {len(rows)} locations; fails from {', '.join(bad)}.",
                  evidence, "the site's network/CDN (a regional problem)", {"probes": rows})


# ------------------------------------------------------------------ fast DNS (for bulk runs)

async def check_dns_fast(host: str) -> dict:
    """One resolver first. Only when that fails do we run the full DNS check."""
    a4, a6 = await asyncio.gather(netio.dns_query(host, "A", PRIMARY), netio.dns_query(host, "AAAA", PRIMARY))
    v4, v6 = a4.values("A"), a6.values("AAAA")
    if a4.rcode == "NOERROR" and any(is_public_ip(x) for x in v4 + v6):
        shown = ", ".join((v4 + v6)[:3])
        return result("dns", "ok", f"{host} resolves ({shown}).",
                      [ev(f"{RESOLVERS[PRIMARY]} resolver {PRIMARY}", f"A {host}: NOERROR, {shown}, {a4.ms} ms", a4.at)], "",
                      {"resolvers": {PRIMARY: {"rcode": a4.rcode, "a": v4, "aaaa": v6, "ad": "AD" in a4.flags, "ms": a4.ms}},
                       "cname_chain": a4.values("CNAME"), "addresses_v4": v4, "addresses_v6": v6,
                       "nameservers": [], "authoritative": [], "dnssec_broken": False, "fast": True})
    return await check_dns(host)


# ------------------------------------------------------------------ where is it hosted

# (suffix, platform, kind). kind "temporary" = a tunnel or dev preview that was never meant to stay up.
PLATFORM_SUFFIXES = [
    (".trycloudflare.com", "Cloudflare quick tunnel", "temporary"),
    (".ngrok-free.app", "ngrok", "temporary"), (".ngrok-free.dev", "ngrok", "temporary"),
    (".ngrok.app", "ngrok", "temporary"), (".ngrok.io", "ngrok", "temporary"), (".ngrok.dev", "ngrok", "temporary"),
    (".lhr.life", "localhost.run tunnel", "temporary"), (".localhost.run", "localhost.run tunnel", "temporary"),
    (".loca.lt", "localtunnel", "temporary"), (".localtunnel.me", "localtunnel", "temporary"),
    (".serveo.net", "serveo tunnel", "temporary"), (".pinggy.link", "Pinggy tunnel", "temporary"),
    (".pinggy.io", "Pinggy tunnel", "temporary"), (".devtunnels.ms", "Microsoft dev tunnel", "temporary"),
    (".zrok.io", "zrok tunnel", "temporary"), (".ts.net", "Tailscale Funnel", "temporary"),
    (".gradio.live", "Gradio share link", "temporary"), (".app.github.dev", "GitHub Codespaces", "temporary"),
    (".github.dev", "GitHub Codespaces", "temporary"), (".gitpod.io", "Gitpod workspace", "temporary"),
    (".csb.app", "CodeSandbox", "temporary"), (".e2b.app", "E2B sandbox", "temporary"), (".e2b.dev", "E2B sandbox", "temporary"),
    (".vercel.app", "Vercel", "platform"), (".workers.dev", "Cloudflare Workers", "platform"),
    (".pages.dev", "Cloudflare Pages", "platform"), (".herokuapp.com", "Heroku", "platform"),
    (".onrender.com", "Render", "platform"), (".railway.app", "Railway", "platform"), (".fly.dev", "Fly.io", "platform"),
    (".azurewebsites.net", "Azure App Service", "platform"), (".azurecontainerapps.io", "Azure Container Apps", "platform"),
    (".run.app", "Google Cloud Run", "platform"), (".cloudfunctions.net", "Google Cloud Functions", "platform"),
    (".web.app", "Firebase Hosting", "platform"), (".firebaseapp.com", "Firebase Hosting", "platform"),
    (".appspot.com", "Google App Engine", "platform"), (".netlify.app", "Netlify", "platform"),
    (".github.io", "GitHub Pages", "platform"), (".replit.app", "Replit", "platform"), (".repl.co", "Replit", "platform"),
    (".replit.dev", "Replit", "temporary"), (".hf.space", "Hugging Face Spaces", "platform"),
    (".modal.run", "Modal", "platform"), (".deno.dev", "Deno Deploy", "platform"), (".deno.net", "Deno Deploy", "platform"),
    (".supabase.co", "Supabase", "platform"), (".glitch.me", "Glitch", "platform"), (".koyeb.app", "Koyeb", "platform"),
    (".ondigitalocean.app", "DigitalOcean App Platform", "platform"), (".streamlit.app", "Streamlit", "platform"),
    (".amazonaws.com", "AWS", "platform"), (".on.aws", "AWS Lambda", "platform"), (".awsapprunner.com", "AWS App Runner", "platform"),
    (".smithery.ai", "Smithery", "mcp host"), (".pipedream.net", "Pipedream", "mcp host"),
    (".apify.actor", "Apify", "platform"), (".pythonanywhere.com", "PythonAnywhere", "platform"),
]
# Platforms where the public name is picked by the user, so a released name can be claimed by someone else.
CLAIMABLE = {"Heroku", "Vercel", "Netlify", "Render", "Fly.io", "Azure App Service", "Railway", "Replit",
             "Glitch", "Cloudflare Pages", "Deno Deploy", "GitHub Pages", "Koyeb", "Streamlit"}


def platform_of(host: str, cname_chain: list[str] | None = None) -> tuple[str, str]:
    for name in [host] + list(cname_chain or []):
        n = "." + name.lower().rstrip(".")
        for suffix, plat, kind in PLATFORM_SUFFIXES:
            if n.endswith(suffix):
                return plat, kind
    return "", ""


def error_signature(r: "netio.HttpResult") -> tuple[str, str]:
    """Recognise the error pages hosting platforms serve when the app behind a name is gone."""
    h = r.headers
    body = (r.body_text or "")[:4000].lower()
    if "x-vercel-error" in h:
        return "Vercel", f"Vercel reports {quoted(h['x-vercel-error'], 60)}: no deployment serves this address any more"
    if "ngrok-error-code" in h or "err_ngrok_" in body:
        return "ngrok", "the ngrok tunnel is offline (it ran from someone's own computer)"
    if h.get("x-railway-fallback") == "true":
        return "Railway", "Railway has no running app behind this address"
    if "no-server" in h.get("x-render-routing", ""):
        return "Render", "Render has no service behind this address"
    if "no such app" in body and "heroku" in body:
        return "Heroku", "Heroku has no app with this name"
    if "error code: 1033" in body or "error 1033" in body:
        return "Cloudflare Tunnel", "the Cloudflare tunnel behind this address is not connected"
    if "error code: 1016" in body or "error 1016" in body:
        return "Cloudflare", "Cloudflare cannot resolve the origin server's DNS name"
    if "workers_dev_script_not_found" in body or "no workers script was found" in body:
        return "Workers", "Cloudflare has no Worker deployed under this name any more"
    if "this app isn't live yet" in body.replace("&#39;", "'") and "replit" in body:
        return "Replit", "the Replit app behind this address is not deployed"
    if "actor or actor task was not found" in body:
        return "Apify", "Apify has no Actor behind this address (deleted, renamed or made private)"
    if "coming soon: pythonanywhere" in body:
        return "PythonAnywhere", "PythonAnywhere has no web app at this address (never set up, or expired)"
    if "smithery" in body and "shut down" in body:
        return "Smithery", "Smithery's hosted proxy for this tool has shut down"
    if "not found - request id:" in body and len(body) < 400:
        return "Netlify", "Netlify has no site at this address"
    if "there isn't a github pages site here" in body:
        return "GitHub Pages", "GitHub Pages has no site at this address"
    if "404 web site not found" in body or "web app - unavailable" in body:
        return "Azure App Service", "Azure has no running web app at this address"
    if "modal-http" in body and ("stopped" in body or "not found" in body):
        return "Modal", "the Modal app behind this address is stopped"
    if "tunnel" in body and ("not found" in body or "unavailable" in body or "offline" in body) and len(body) < 600:
        return "tunnel", "the tunnel behind this address is not connected"
    return "", ""


# ------------------------------------------------------------------ MCP endpoint handshake

MCP_INIT = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
    "protocolVersion": "2025-06-18", "capabilities": {},
    "clientInfo": {"name": "casefile", "version": __version__}}}).encode("ascii")
MCP_HEADERS = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
ALIVE_CODES = {"alive", "alive_auth", "alive_paywall", "alive_rate_limited", "alive_rpc_error", "alive_sse", "alive_stream"}


def _jsonrpc_from(r: "netio.HttpResult") -> dict | None:
    text = r.body_text or ""
    cands = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")]
    cands.append(text.strip())
    for c in cands:
        if not c or c[0] not in "{[":
            continue
        try:
            obj = json.loads(c)
        except (ValueError, RecursionError):        # 60 KB of "[" is not JSON, it is an attack on the parser
            continue
        if isinstance(obj, list) and obj:
            obj = obj[0]
        # Strict: plenty of ordinary APIs answer {"error": ...}. Only a JSON-RPC 2.0 envelope counts.
        if isinstance(obj, dict) and obj.get("jsonrpc") == "2.0" and ("result" in obj or "error" in obj):
            return obj
    # A long reply (big instructions, inline icons) gets cut at our size cap and no longer parses.
    # If it clearly starts as an initialize result, read it as one.
    head = re.sub(r"\s+", "", text[:400])
    if '{"jsonrpc":"2.0"' in head[:40] and '"result":{' in head and '"protocolVersion"' in text[:4000]:
        m = re.search(r'"serverInfo"\s*:\s*\{[^{}]{0,400}?"name"\s*:\s*"([^"\\]{0,80})"', text[:8000])
        return {"jsonrpc": "2.0", "result": {"serverInfo": {"name": m.group(1) if m else ""}, "cut_off": True}}
    return None


def _judge_mcp(r: "netio.HttpResult") -> tuple[str, str]:
    """(code, plain sentence) for one reply to the MCP initialize request."""
    st = r.status
    if st is None:
        kind = r.error_kind
        if kind == "timeout":
            return "hang", "The server accepts the connection but sends nothing back in time."
        if kind == "tls":
            return "tls", f"HTTPS fails before any reply: {r.error}."
        if kind == "refused":
            return "refused", "The connection is refused."
        if kind == "closed":
            return "closed", "The server hangs up without replying."
        return "network", f"The request fails: {r.error}."
    rpc = _jsonrpc_from(r)
    ctype = r.headers.get("content-type", "").lower()
    body = (r.body_text or "")[:3000].lower()
    result_obj = rpc.get("result") if rpc else None
    error_obj = rpc.get("error") if rpc else None
    if isinstance(result_obj, dict) and st < 300:
        info = result_obj.get("serverInfo")
        name = netio.clean(info.get("name", ""), 60) if isinstance(info, dict) else ""
        return "alive", "The MCP handshake works" + (f" (the server calls itself {quoted(name, 60)})." if name else ".")
    if st == 401 or (st == 403 and "www-authenticate" in r.headers):
        return "alive_auth", f"The endpoint is up and asks for credentials (HTTP {st})."
    if st == 402:
        return "alive_paywall", "The endpoint is up and asks for payment before it answers (HTTP 402)."
    if st == 429:
        return "alive_rate_limited", "The endpoint is up and rate-limits us (HTTP 429)."
    if error_obj is not None and st in (200, 400, 406, 415, 422):
        msg = netio.clean(error_obj.get("message", "") if isinstance(error_obj, dict) else error_obj, 100)
        return "alive_rpc_error", ("An MCP server answers here, with an error to our hello. "
                                   + (f"Its own message, quoted: {quoted(msg, 100)}." if msg else "It gave no message."))
    if st == 403:
        if "cf-mitigated" in r.headers or "just a moment" in body or "attention required" in body or "captcha" in body:
            return "blocked", "A bot wall answers instead of the tool (HTTP 403), so automated clients are turned away."
        return "forbidden", "The server refuses the request (HTTP 403) without asking for credentials."
    plat, meaning = error_signature(r)
    if plat in ("Cloudflare", "Cloudflare Tunnel") and st >= 400:
        return "origin_down", f"HTTP {st}: {meaning}. Cloudflare itself is fine; what sits behind it is not."
    if plat and st >= 400:
        return "platform_gone", f"HTTP {st}: {meaning}."
    if st in CF_ERRORS and detect_provider(r.headers) == "Cloudflare":
        return "origin_down", f"HTTP {st}: {CF_ERRORS[st]}. Cloudflare is fine; the server behind it is not."
    if st in (404, 410):
        return "gone", f"The server answers, but there is no tool at this address (HTTP {st})."
    if st >= 500:
        return "server_error", f"The server answers with an error (HTTP {st})."
    if st == 405:
        return "not_mcp", "The server does not take an MCP hello at this address (HTTP 405), so no MCP tool lives here."
    if st >= 400:
        return "http_4xx", f"The server rejects the MCP hello (HTTP {st})."
    if st in (301, 302, 303, 307, 308):
        return "redirect", f"The address redirects (HTTP {st}) to {quoted(r.headers.get('location', '?'), 120)}."
    if "text/event-stream" in ctype:
        return "alive_stream", "The endpoint opens an event stream, as an MCP server does."
    if "text/html" in ctype or "<html" in body:
        return "not_mcp", "A web page answers here, not an MCP server."
    return "not_mcp", f"Something answers (HTTP {st}), but not with an MCP reply."


async def check_mcp(target: Target, ip: str | None = None, *, deep: bool = True, max_redirects: int = 3,
                    gate=None) -> dict:
    """Say hello to an MCP endpoint the way any client would: one `initialize` request.

    Read-only: no tool is listed or called. Falls back to the older SSE
    transport (a GET that opens an event stream) when the POST is not accepted.

    `gate(target)` is asked before any OTHER address is contacted (a redirect target, the site's
    front page). It returns "" when robots.txt allows it, or a sentence saying why not.
    """
    evidence: list[dict] = []
    hops: list[dict] = []
    cur = target
    code, sentence, final = "network", "Couldn't make the request.", None
    moved, moved_to = False, ""
    for _ in range(max_redirects + 1):
        addr = ip if (ip and cur.host == target.host) else None
        if addr is None:
            if cur.is_ip:
                addr = cur.host
            else:
                v4, v6, bad = await resolve_addresses(cur.host)
                ips = v4 + (v6 if netio.family_available(6) else [])
                if cur.host != target.host:         # a host the redirect named: leave out what this copy leaves alone
                    ips = [a for a in ips if not stays_out_of(a)]
                if not ips:
                    if cur.host != target.host and (v4 or v6):
                        code = "redirect_not_here"
                        sentence = (f"It redirects to {quoted(cur.host, 120)}, and this copy of the checker does not contact "
                                    "any address of that host (IPv6, or a network it stays out of).")
                    elif cur.host != target.host:   # it had an address a moment ago (here_for): this answer was lost
                        code = "redirect_wait"
                        sentence = (f"It redirects to {quoted(cur.host, 120)}. The DNS question about that host got no clear "
                                    "answer this time, so the redirect was not followed.")
                    else:
                        code, sentence = "redirect_dead", f"It redirects to {cur.host}, which has no public address."
                    evidence.append(ev("redirect check", sentence))
                    break
                addr = ips[0]
        sse_first = cur.path.split("?")[0].rstrip("/").endswith("/sse")
        r = None
        if not sse_first:
            r = await netio.http_request_pinned(cur.host, addr, cur.scheme, cur.path, method="POST",
                                                headers=MCP_HEADERS, body=MCP_INIT, timeout=12.0)
            if r.status is None and r.error_kind in SILENT and not hops:
                evidence.append(ev(f"POST {r.url} via {addr} (MCP initialize, first try)", f"FAILED: {r.error}", r.at))
                await asyncio.sleep(2.0)
                r = await netio.http_request_pinned(cur.host, addr, cur.scheme, cur.path, method="POST",
                                                    headers=MCP_HEADERS, body=MCP_INIT, timeout=8.0)
            code, sentence = _judge_mcp(r)
            evidence.append(ev(f"POST {r.url} via {addr} (MCP initialize)",
                               (f"HTTP {r.status} {r.reason}".strip() if r.status else f"FAILED: {r.error}")
                               + (f", {r.headers.get('content-type', '')[:40]}" if r.status else "")
                               + (f", {r.ttfb_ms} ms" if r.ttfb_ms else ""), r.at))
        if sse_first or code in ("gone", "http_4xx", "not_mcp"):
            g = await netio.http_request_pinned(cur.host, addr, cur.scheme, cur.path, method="GET",
                                                headers={"Accept": "text/event-stream"}, sse_wait=2.0)
            is_stream = g.status == 200 and "text/event-stream" in g.headers.get("content-type", "").lower()
            evidence.append(ev(f"GET {g.url} via {addr} (older SSE transport)",
                               (f"HTTP {g.status}, {g.headers.get('content-type', '')[:40]}" if g.status else f"FAILED: {g.error}"), g.at))
            if is_stream:
                r, code, sentence = g, "alive_sse", "The endpoint opens an event stream (the older MCP SSE transport)."
            elif g.status and g.status >= 400 and error_signature(g)[0]:
                # The POST got a bare refusal, but the GET shows the platform's own "nothing here" page.
                r = g
                code, sentence = _judge_mcp(g)
            elif r is None:
                r = g
                code, sentence = _judge_mcp(g)
                if code == "not_mcp" and g.status and g.status < 300:
                    sentence = "Something answers here, but it does not open the event stream an MCP server would."
        final = r
        hops.append({"url": r.url, "ip": addr, "status": r.status, "code": code, "error": r.error,
                     "server": r.headers.get("server", ""), "ttfb_ms": r.ttfb_ms})
        if code == "redirect":
            loc = r.headers.get("location", "")
            try:
                nxt = redirect_target(cur.url, loc)
            except NotHere as exc:                  # this copy's own settings, not a fault of the tool
                code = "redirect_not_here"
                sentence = f"It redirects to an address this copy of the checker does not contact ({exc})."
                break
            except TargetError as exc:
                code, sentence = "redirect_dead", f"It redirects to an address we will not follow ({exc})."
                break
            if OFF_LIMITS(nxt):
                code, sentence = "redirect_dead", "It redirects to this checker's own address, which we do not follow."
                break
            reach = await here_for(nxt) if nxt.host != cur.host else ""
            if reach == "none":
                code, sentence = "redirect_dead", f"It redirects to {quoted(nxt.host, 120)}, which has no public address."
                evidence.append(ev("redirect check", sentence))
                break
            if reach == "unsure":
                code = "redirect_wait"
                sentence = (f"It redirects to {quoted(nxt.host, 120)}. The DNS question about that host got no clear "
                            "answer this time, so the redirect was not followed.")
                break
            if reach == "not_here":
                code = "redirect_not_here"
                sentence = (f"It redirects to {quoted(nxt.host, 120)}, and this copy of the checker does not contact "
                            "any address of that host (IPv6, or a network it stays out of).")
                break
            why_not = VISIT(nxt) if nxt.host != cur.host else ""
            if why_not:
                code = "redirect_wait"
                sentence = f"It redirects to {quoted(nxt.host, 120)}. {why_not}, so the redirect was not followed."
                break
            closed = await gate(nxt) if gate is not None else ""
            if closed:
                code, moved_to = "moved_closed", netio.clean(nxt.url, 300)
                sentence = f"The listed address redirects to {quoted(nxt.url, 200)}. {closed}"
                evidence.append(ev(f"robots.txt at {nxt.host}", closed))
                break
            cur, moved, moved_to = nxt, True, netio.clean(nxt.url, 300)
            continue
        break
    else:
        code, sentence = "redirect_dead", "It redirects in a loop."

    data: dict = {"code": code, "hops": hops, "moved_to": moved_to,
                  "provider": detect_provider(final.headers) if final else "",
                  "status": final.status if final else None, "error": final.error if final else "",
                  "server": final.headers.get("server", "")[:60] if final else "",
                  "body_sample": (final.body_sample or "")[:600] if final else ""}
    if final is not None:
        rpc = _jsonrpc_from(final)
        if rpc and isinstance(rpc.get("result"), dict):
            info = rpc["result"].get("serverInfo")
            info = info if isinstance(info, dict) else {}
            data["server_name"] = str(info.get("name", ""))[:80]
            data["server_version"] = str(info.get("version", ""))[:40]
            data["protocol_version"] = str(rpc["result"].get("protocolVersion", ""))[:20]

    # Is the rest of the site alive? Tells "the whole server is broken" from "only the tool is gone".
    front = Target(host=target.host, is_ip=target.is_ip, scheme=target.scheme, path="/", original=target.original)
    if deep and final is not None and final.status and code in ("gone", "http_4xx", "not_mcp", "server_error") \
            and target.path not in ("", "/") and hops and not (gate is not None and await gate(front)):
        root = await netio.http_request_pinned(target.host, hops[0]["ip"], target.scheme, "/")
        data["site_root_status"] = root.status
        if root.status:
            evidence.append(ev(f"GET {root.url} (the site's front page)",
                               f"HTTP {root.status}" + (f", its title reads {quoted(root.title, 80)}" if root.title else ""), root.at))
            if root.status < 400 and code in ("gone", "not_mcp"):
                sentence += " The site's front page still loads, so the server is fine and only the tool address is gone."

    if code in ("redirect_wait", "redirect_not_here"):
        return result("mcp", "skip", sentence, evidence, "", data)
    if code == "moved_closed":
        return result("mcp", "warn", sentence, evidence, "the tool's publisher (update the listed address)", data)
    if code in ALIVE_CODES and moved:
        return result("mcp", "warn", f"The tool moved: the listed address redirects to {quoted(cur.url, 200)}, where it answers.",
                      evidence, "the tool's publisher (update the listed address)", dict(data, code="moved"))
    if code in ALIVE_CODES:
        return result("mcp", "ok", sentence, evidence, "", data)
    if code in ("blocked", "forbidden"):
        return result("mcp", "warn", sentence, evidence, "the tool's operator (firewall or bot rules)", data)
    return result("mcp", "fail", sentence, evidence, "the tool's operator", data)


# ------------------------------------------------------------------ permission: robots.txt

ROBOT_TOKEN = "Casefile"


def redirect_target(sent_from: str, location: str) -> Target:
    """Where a redirect points, read the way a browser reads it: relative to the address that sent it.

    "Location: login" on https://tool.example.com/mcp means https://tool.example.com/login. It does
    not mean a host called "login". Reading it as a host would send a request to a stranger.
    """
    try:
        joined = urljoin(sent_from, (location or "").strip())
    except ValueError as exc:
        raise TargetError("that is not a valid address") from exc
    if not joined.lower().startswith(("http://", "https://")):
        raise TargetError("only http and https targets are supported")
    return parse_target(joined)


SILENT = ("timeout", "closed", "network")      # no reply at all: worth one more try before we call it


async def fetch_robots(target: Target, ip: str | None) -> "netio.HttpResult | None":
    """Fetch the host's robots.txt. If the host stays silent, try once more before believing it."""
    r = await _fetch_robots_once(target, ip)
    if r is not None and r.status is None and r.error_kind in SILENT:
        await asyncio.sleep(2.0)
        r = await _fetch_robots_once(target, ip)
    return r


async def _fetch_robots_once(target: Target, ip: str | None) -> "netio.HttpResult | None":
    """Fetch the host's robots.txt, following redirects. One fetch serves every address on the host."""
    cur, addr, r, path = target, ip, None, "/robots.txt"
    for _ in range(6):                      # RFC 9309: follow at least five redirects
        if addr is None:
            if cur.is_ip:
                addr = cur.host
            else:
                v4, v6, _bad = await resolve_addresses(cur.host)
                ips = [a for a in v4 + (v6 if netio.family_available(6) else []) if not stays_out_of(a)]
                if not ips:
                    break
                addr = ips[0]
        r = await netio.http_request_pinned(cur.host, addr, cur.scheme, path)
        loc = r.headers.get("location", "")
        if r.status in (301, 302, 303, 307, 308) and loc:
            # RFC 9309 says to follow redirects, also to other hosts. Another robots.txt, or a page on the
            # same host, is followed as it is. A page on some OTHER site is fetched only if that site's own
            # robots.txt lets a robot fetch it:
            #   it does          -> we read the rules there and obey them
            #   it closes it     -> "barred": no robot can read rules there, so this host has published none
            #   we cannot tell   -> "unread": rules we cannot read mean we stay out (they may say "Disallow: /")
            try:
                nxt = redirect_target(urljoin(cur.url, path), loc)
            except NotHere:                         # this copy's own limit, not something the owner did wrong
                r.unfollowed, r.unfollowed_why = netio.clean(loc, 200), "not_here"
                break
            except TargetError:
                r.unfollowed, r.unfollowed_why = netio.clean(loc, 200), "unread"
                break
            if OFF_LIMITS(nxt):
                r.unfollowed, r.unfollowed_why = netio.clean(nxt.url, 200), "unread"
                break
            reach = await here_for(nxt) if nxt.host != cur.host else ""
            if reach:                               # rules on a host with no address, or one this copy leaves alone, cannot be read
                r.unfollowed = netio.clean(nxt.url, 200)
                r.unfollowed_why = {"not_here": "not_here", "unsure": "later"}.get(reach, "unread")
                break
            if nxt.host != cur.host and VISIT(nxt):             # that host had its check a moment ago, or this check went far enough
                r.unfollowed, r.unfollowed_why = netio.clean(nxt.url, 200), "later"
                break
            if nxt.host != cur.host and nxt.path.split("?", 1)[0] != "/robots.txt":
                may = await _may_fetch(nxt)
                if may != "yes":
                    r.unfollowed, r.unfollowed_why = netio.clean(nxt.url, 200), "barred" if may == "no" else "unread"
                    break
            addr = addr if nxt.host == cur.host and nxt.scheme == cur.scheme else None
            cur, path = nxt, nxt.path
            continue
        break
    return r


async def _may_fetch(page: Target) -> str:
    """Does the site this page is on let a robot fetch it? "yes", "no", or "unknown".

    One request for that site's robots.txt, no redirects followed. No robots.txt there (a 4xx) means
    yes. An error, a redirect or no reply means we cannot tell.
    """
    if page.is_ip:
        addr = page.host
    else:
        v4, v6, _bad = await resolve_addresses(page.host)
        ips = [a for a in v4 + (v6 if netio.family_available(6) else []) if not stays_out_of(a)]
        if not ips:
            return "unknown"
        addr = ips[0]
    r = await netio.http_request_pinned(page.host, addr, page.scheme, "/robots.txt")
    if r.status is None or r.status >= 500 or 300 <= r.status < 400:
        return "unknown"
    if r.status != 200:
        return "yes"
    return "yes" if robots.check(r.body_text or "", ROBOT_TOKEN, page.path).allowed else "no"


def judge_robots(target: Target, r: "netio.HttpResult | None") -> dict:
    """Obey robots.txt (RFC 9309) for this one address.

    A 4xx means there are no rules. A rule that disallows the path means we stay
    out. A 5xx or no reply means we must assume we are not allowed, and that
    failed reply is itself the evidence of what is wrong.
    """
    src = f"GET {target.scheme}://{target.host}/robots.txt"
    if r is None or r.status is None:
        err = r.error if r is not None else "no address"
        return result("robots", "unknown", f"Couldn't read robots.txt ({err}).",
                      [ev(src, f"FAILED: {err}", r.at if r is not None else None)], "", {"state": "unreachable"})
    if r.unfollowed and r.unfollowed_why == "barred":
        return result("robots", "ok",
                      "robots.txt redirects to a page that robots are not allowed to fetch, so this host has "
                      "published no rules a robot can read. Checking is allowed.",
                      [ev(src, f"HTTP {r.status}, redirect to {quoted(r.unfollowed, 200)} "
                               "(not fetched: that site's own robots.txt closes the page)", r.at)],
                      "", {"state": "allow", "status": r.status, "wk_allowed": True})
    if r.unfollowed and r.unfollowed_why == "not_here":
        return result("robots", "unknown",
                      "robots.txt redirects to an address this copy of the checker does not contact (plain http, IPv6, "
                      "or a network it stays out of). The rules were not read, so we stay out.",
                      [ev(src, f"HTTP {r.status}, redirect to {quoted(r.unfollowed, 200)} (not followed by this copy)", r.at)],
                      "", {"state": "not_here", "status": r.status})
    if r.unfollowed and r.unfollowed_why == "later":
        return result("robots", "unknown",
                      "robots.txt redirects to another host, and this checker did not go there this time: it contacts "
                      "a host once in ten minutes, follows one check to three other hosts at most, and needs a clear "
                      "DNS answer about the host first. The rules were not read, so we stay out.",
                      [ev(src, f"HTTP {r.status}, redirect to {quoted(r.unfollowed, 200)} (not followed this time)", r.at)],
                      "", {"state": "later", "status": r.status})
    if r.unfollowed:
        return result("robots", "unknown",
                      "robots.txt redirects to a page that a checker may not fetch. "
                      "The rules cannot be read, so we stay out.",
                      [ev(src, f"HTTP {r.status}, redirect to {quoted(r.unfollowed, 200)} (not followed)", r.at)],
                      "the tool's owner (robots.txt)", {"state": "elsewhere", "status": r.status})
    if r.status >= 500:
        return result("robots", "unknown", f"robots.txt could not be read: the server answers HTTP {r.status}.",
                      [ev(src, f"HTTP {r.status}", r.at)], "", {"state": "error", "status": r.status})
    if r.status != 200:
        return result("robots", "ok", f"No robots.txt here (HTTP {r.status}), so checking is allowed.",
                      [ev(src, f"HTTP {r.status}", r.at)], "", {"state": "allow", "status": r.status, "wk_allowed": True})
    v = robots.check(r.body_text or "", ROBOT_TOKEN, target.path)
    v.rule = netio.clean(v.rule, 120).replace("'", "\u2019")       # the server's own line, kept inside our quotes
    data = {"state": "allow" if v.allowed else "disallow", "status": 200, "rule": v.rule, "rule_line": v.line,
            "rule_agent": v.agent, "rule_kind": robots.kind_of(v.rule, target.path) if not v.allowed else ""}
    if not v.allowed:
        return result("robots", "warn",
                      f"robots.txt asks automated checkers to stay away from this address ('{v.rule}'), so we do.",
                      [ev(src, f"HTTP 200; line {v.line}, '{v.rule}' (for User-agent: {v.agent}), covers {target.path}", r.at)],
                      "the tool's owner (robots.txt)", data)
    return result("robots", "ok", "robots.txt allows this check.",
                  [ev(src, "HTTP 200; " + (f"'{v.rule}' allows {target.path}" if v.rule else "no rule covers this address"), r.at)],
                  "", data)


def kept_out(final: str) -> dict:
    return result(final, "warn",
                  "Not contacted: the server is up, but its robots.txt asks automated checkers to stay out.",
                  [], "the tool's owner (robots.txt), or the registry that reads it",
                  {"code": "robots_closed", "status": None, "hops": []})


def rules_unread(final: str) -> dict:
    return result(final, "skip",
                  "Not contacted: its robots.txt redirects to a page a checker may not fetch, so the rules cannot be read and we stay out.",
                  [], "the tool's owner (robots.txt)", {"code": "robots_elsewhere", "status": None, "hops": []})


def rules_not_here(final: str) -> dict:
    return result(final, "skip",
                  "Not contacted: its robots.txt redirects to an address this copy of the checker does not contact. "
                  "The rules were not read, so we stay out.",
                  [], "", {"code": "redirect_not_here", "status": None, "hops": []})


def rules_later(final: str) -> dict:
    return result(final, "skip",
                  "Not contacted: its robots.txt redirects to another host, and this checker did not go there this "
                  "time. The rules were not read, so we stay out.",
                  [], "", {"code": "redirect_wait", "status": None, "hops": []})


def from_robots_failure(final: str, rr: "netio.HttpResult | None") -> dict:
    """The very first request already failed. That failure is the finding."""
    if rr is None:
        return result(final, "fail", "Couldn't make any request.", [], "the tool's operator",
                      {"code": "network", "status": None, "hops": []})
    code, sentence = _judge_mcp(rr)
    if rr.status:
        sentence += " Seen on /robots.txt; the tool address itself was not requested."
    return result(final, "fail", sentence, [], "the tool's operator",
                  {"code": code, "status": rr.status, "error": rr.error,
                   "hops": [{"url": rr.url, "ip": rr.ip, "status": rr.status}],
                   "provider": detect_provider(rr.headers), "server": rr.headers.get("server", "")[:60],
                   "body_sample": (rr.body_sample or "")[:600]})
