"""Run the checks in order and turn them into one case file with a verdict.

The order follows how a call to a tool (or a page load) really works: is the
name registered, does it resolve, is the address routed, does the server accept
connections, does TLS work, does the tool (or page) answer. The first layer
that fails is the cause; everything after it is a symptom.

Two modes: "mcp" says hello to an MCP endpoint, "site" loads a web page.
`fast=True` is for bulk runs: it asks one resolver and sends one request, and
only runs the deeper checks to explain a failure.
"""

from __future__ import annotations

import asyncio
import time

from . import causes, checks, guard, netio
from .guard import Target, is_public_ip, parse_target

LOWER = ["registration", "dns", "routing", "connect", "tls"]
LAYER_NAMES = {
    "registration": "Domain registration", "dns": "DNS", "routing": "Internet routing (BGP)",
    "connect": "Server connection (TCP)", "tls": "HTTPS certificate (TLS)", "http": "Web server (HTTP)",
    "robots": "Permission to check (robots.txt)", "mcp": "Tool endpoint (MCP hello)", "provider": "Hosting/CDN provider status", "regions": "Other regions",
}
SITE_STEPS = {
    "registration": ["Log in to the registrar and check the domain's status and renewal.",
                     "If it is on hold, read the registrar's emails: it is usually an unpaid renewal or an unverified contact email."],
    "dns": ["Open the DNS host's control panel and check the records for this name.",
            "Compare the name servers listed at the registrar with the ones that actually answer."],
    "routing": ["Contact the network or hosting provider that owns the IP range; this can't be fixed from the website side."],
    "connect": ["Check that the server or load balancer is running and that DNS points to the right IP.",
                "Check the firewall or security group allows ports 443 and 80."],
    "tls": ["Renew or re-issue the certificate and make sure it covers this exact host name.",
            "Check why automatic renewal didn't run."],
    "http": ["Look at the web server and application logs for the time in this case file.",
             "If a CDN is in front, check the origin server it forwards to."],
}
METHOD = ("Read-only checks from outside: registry RDAP, public DNS resolvers, "
          "RIPEstat routing data, a TCP connect, a TLS handshake, and one request (an MCP `initialize` hello, or a page "
          "load). No tool is listed or called, and nothing is changed on the target. No AI model takes part in the verdict.")


def _skip(name: str, why: str) -> dict:
    return checks.result(name, "skip", why, [])


def _implied(name: str, why: str) -> dict:
    return checks.result(name, "ok", why, [], "", {"implied": True})


async def _memo(cache: dict | None, key: tuple, factory):
    """Share host-level work between many endpoints on the same host (bulk runs)."""
    if cache is None:
        return await factory()
    fut = cache.get(key)
    if fut is None:
        fut = asyncio.ensure_future(factory())
        cache[key] = fut
    return await asyncio.shield(fut)


def _verdict(layers: dict[str, dict], final: str) -> tuple[str, str | None]:
    """(verdict, cause_layer). First failing layer in causal order wins."""
    order = LOWER + [final]
    for name in order:
        if layers.get(name, {}).get("status") == "fail":
            return "down", name
    regions = layers.get("regions", {})
    if regions.get("status") == "fail":
        return "down", "regions"
    if (layers.get(final, {}).get("data") or {}).get("code") == "robots_closed":
        return "restricted", final
    if layers.get(final, {}).get("status") == "warn":
        return "degraded", final
    if regions.get("status") == "warn":
        return "degraded", "regions"
    if layers.get(final, {}).get("status") == "ok":
        return "up", None
    return "unknown", None


def connect_ports(need: int) -> tuple[int, ...]:
    """The ports the connection check tries. Where only https is checked, port 80 is never touched."""
    return (need,) if guard.HTTPS_ONLY else (443, 80)


def regions_path(L: dict, target: Target) -> str | None:
    """What probes in other regions may ask for; None means they are not asked at all.

    Where robots.txt let this checker in, they ask for the same address. Where robots.txt was never
    reached (the server did not accept our connection, so there was nothing to read), they ask for
    /robots.txt itself: that tells us whether the server answers elsewhere, and it is the one file
    a robot may always ask for. A robots.txt that closes the address, or that could not be read
    for another reason, keeps them out too.
    """
    state = L.get("robots", {}).get("data", {}).get("state")
    if state == "allow":
        return target.path.split("?")[0] or "/"
    return "/robots.txt" if state is None else None



async def investigate(raw_target: str, include_regions: bool = True, mode: str = "site",
                      fast: bool = False, cache: dict | None = None, hello_budget=None) -> dict:
    """Full outside-in investigation of one address. Read-only."""
    rcache: dict = cache if cache is not None else {}       # one robots.txt fetch per host, also inside a single case
    try:
        return await _investigate(raw_target, include_regions, mode, fast, cache, hello_budget, rcache)
    finally:
        if cache is None:                # nothing a single case started may outlive it (a timeout or a hang-up)
            for fut in rcache.values():
                if not fut.done():
                    fut.cancel()


async def _investigate(raw_target: str, include_regions: bool, mode: str, fast: bool,
                       cache: dict | None, hello_budget, rcache: dict) -> dict:
    target: Target = parse_target(raw_target)
    started = time.monotonic()
    final = "mcp" if mode == "mcp" else "http"
    need = 443 if target.scheme == "https" else 80
    L: dict[str, dict] = {}

    # ---- the name: registration and DNS
    if target.is_ip:
        L["registration"] = _skip("registration", "Target is an IP address, so there is no domain to check.")
        L["dns"] = _skip("dns", "Target is an IP address, so there is no DNS to check.")
        addresses, dns_data = [target.host], {}
    else:
        async def name_stage() -> tuple[dict, dict]:
            if not fast:
                return tuple(await asyncio.gather(checks.check_registration(target.host), checks.check_dns(target.host)))
            dns = await checks.check_dns_fast(target.host)
            if dns["status"] != "fail":
                return _skip("registration", "Not checked: the name resolves, so registration is not the problem."), dns
            if checks.platform_of(target.host)[0]:
                return _skip("registration", "Not checked: the name belongs to a hosting platform, not to its own domain."), dns
            return await checks.check_registration(target.host), dns

        L["registration"], L["dns"] = await _memo(cache, ("name", target.host), name_stage)
        dns_data = L["dns"].get("data", {})
        addresses = [a for a in dns_data.get("addresses_v4", []) + dns_data.get("addresses_v6", []) if is_public_ip(a)]

    usable = [a for a in addresses if netio.ip_version(a) == 4] + \
             ([a for a in addresses if netio.ip_version(a) == 6] if netio.family_available(6) else [])
    dns_dead = L["dns"]["status"] == "fail" or L["registration"]["status"] == "fail"

    async def gate(t: Target) -> str:
        """May we contact this other address (a redirect target, the front page)? "" means yes."""
        if checks.OFF_LIMITS(t):
            return "That address belongs to this checker, which does not check itself, so we stopped there."
        rr = await _memo(rcache, ("robots", t.scheme, t.host), lambda: checks.fetch_robots(t, None))
        rd = checks.judge_robots(t, rr)["data"]
        if rd["state"] == "disallow":
            return f"That address is closed to checkers by its robots.txt ('{rd['rule']}'), so we stopped there."
        if rd["state"] in ("error", "unreachable", "elsewhere", "later", "not_here"):
            return "Its robots.txt could not be read, so we must assume we are not allowed, and we stopped there."
        return ""

    async def request(ip: str | None) -> dict:
        if mode == "mcp":
            return await checks.check_mcp(target, ip, deep=not fast, gate=gate)
        return await checks.check_http(target)

    async def explain_connection() -> tuple[dict, dict, dict]:
        """Routing, TCP and TLS, to explain why a request could not even connect."""
        connect = await checks.check_connect(addresses, ports=(need,), need=need)
        if connect["status"] == "fail":
            routing = await checks.check_routing(addresses, light=True)
            return routing, connect, _skip("tls", "Skipped: the server doesn't accept connections.")
        opened = [r["ip"] for r in connect.get("data", {}).get("results", []) if r["state"] == "open"]
        tls = await checks.check_tls(target.host, opened[0]) if need == 443 and not target.is_ip and opened \
            else _skip("tls", "Skipped: this address is plain http.")
        return _skip("routing", "Not checked: the server accepts connections, so routing works."), connect, tls

    L["robots"] = _skip("robots", "Not reached.")

    async def ask_then_request(ip: str | None) -> None:
        """Ask permission first (robots.txt), then make the one real request."""
        rr = await _memo(rcache, ("robots", target.scheme, target.host), lambda: checks.fetch_robots(target, ip))
        robots = checks.judge_robots(target, rr)
        L["robots"] = robots
        state = robots["data"]["state"]
        if state == "disallow":
            L[final] = checks.kept_out(final)
        elif state in ("error", "unreachable"):
            L[final] = checks.from_robots_failure(final, rr)
        elif state == "elsewhere":
            L[final] = checks.rules_unread(final)
        elif state == "later":
            L[final] = checks.rules_later(final)
        elif state == "not_here":
            L[final] = checks.rules_not_here(final)
        elif hello_budget is not None and not hello_budget(target.host):
            L[final] = checks.result(final, "skip", "Not contacted: this run's limit of requests to one host was reached.",
                                     [], "", {"code": "capped", "status": None, "hops": []})
        else:
            L[final] = await request(ip)

    if dns_dead or not usable:
        why = "Skipped: there is no address to test because the name does not resolve." if dns_dead or not addresses \
            else "Skipped: the name only has IPv6 addresses and this checker has no IPv6 route."
        for name in ("routing", "connect", "tls", final):
            L[name] = _skip(name, why)
        if not dns_dead and addresses:                  # it has addresses, and this copy contacts none of them
            L[final] = checks.result(final, "skip", "The name has only IPv6 addresses, and this copy of the checker "
                                     "does not use IPv6.", [], "", {"code": "not_here", "status": None, "hops": []})
    elif fast:
        await ask_then_request(usable[0])
        fd = L[final].get("data", {})
        if fd.get("status") is None and fd.get("code") in ("hang", "refused", "network", "tls", "closed"):
            L["routing"], L["connect"], L["tls"] = await _memo(cache, ("conn", target.host, need), explain_connection)
            if fd.get("code") == "tls" and need == 443:
                # The request itself got as far as the TLS handshake, so the port was open a moment ago.
                # If the follow-up probes then time out (a busy or rate-limiting host), the request's own
                # error is first-hand evidence and the probes' silence is not.
                vague = (L["tls"].get("data") or {}).get("error_kind") in checks.VAGUE_TLS
                if L["connect"]["status"] == "fail":
                    L["routing"] = _skip("routing", "Not checked: the server accepted a connection, so routing works.")
                    L["connect"] = _implied("connect", f"The server accepted the connection on port {need} (the HTTPS handshake started).")
                    L["tls"] = checks.tls_from_request(target.host, fd.get("error", ""))
                elif L["tls"]["status"] == "fail" and vague:
                    L["tls"] = checks.tls_from_request(target.host, fd.get("error", ""))
        else:
            L["routing"] = _skip("routing", "Not checked: the server answered, so routing works.")
            L["connect"] = _implied("connect", f"The server accepted the connection on port {need}.")
            L["tls"] = _implied("tls", "The certificate was accepted (the HTTPS request went through).") if need == 443 \
                else _skip("tls", "Skipped: this address is plain http.")
    else:
        routing, connect = await asyncio.gather(checks.check_routing(addresses),
                                                checks.check_connect(addresses, ports=connect_ports(need), need=need))
        L["routing"], L["connect"] = routing, connect
        opened = [r["ip"] for r in connect.get("data", {}).get("results", []) if r["port"] == need and r["state"] == "open"]
        if connect["status"] == "fail":
            L["tls"] = _skip("tls", "Skipped: the server doesn't accept connections.")
            L[final] = _skip(final, "Skipped: the server doesn't accept connections.")
        else:
            if need == 443 and not target.is_ip and opened:
                L["tls"] = await checks.check_tls(target.host, opened[0])
            else:
                L["tls"] = _skip("tls", "Skipped: no certificate to check (plain http or a bare IP address).")
            if L["tls"]["status"] == "fail":
                L[final] = _skip(final, "Skipped: HTTPS fails, so no request can get through.")
            else:
                await ask_then_request(opened[0] if opened else usable[0])

    # ---- context: provider incidents and other regions (single investigations only)
    if fast:
        L["provider"] = _skip("provider", "Not checked in bulk runs.")
        L["regions"] = _skip("regions", "Not checked in bulk runs.")
    else:
        providers = checks.providers_from(dns_data, L[final].get("data", {}).get("provider", ""))
        extra = [checks.check_provider_status(providers)]
        ask_for = regions_path(L, target)
        not_here = L[final].get("data", {}).get("code") == "not_here"       # we tried nothing, so no one else is asked to
        kept_out = ask_for is None or not_here
        run_regions = include_regions and not target.is_ip and not dns_dead and not kept_out
        if run_regions:
            extra.append(checks.check_regions(target, ask_for))
        done = await asyncio.gather(*extra, return_exceptions=True)
        L["provider"] = done[0] if isinstance(done[0], dict) else checks.result("provider", "unknown", "Provider status check failed.", [])
        if run_regions:
            L["regions"] = done[1] if isinstance(done[1], dict) else checks.result("regions", "unknown", "Region check failed.", [])
        else:
            why = "not requested" if not include_regions else "not useful when the name itself does not resolve" if dns_dead \
                else "this copy of the checker does not contact this name, so no other region was asked either" if not_here \
                else "robots.txt did not let this checker in, so no other region was asked either" if kept_out else "needs a host name"
            L["regions"] = _skip("regions", f"Skipped ({why}).")

    return _write_up(target, L, mode, final, started)


def _write_up(target: Target, L: dict[str, dict], mode: str, final: str, started: float) -> dict:
    verdict, cause_layer = _verdict(L, final)
    cause = causes.classify(L, target.host)
    regions, provider = L["regions"], L["provider"]
    provider_incident = provider["status"] == "warn"
    what = "tool endpoint" if mode == "mcp" else "site"
    name = target.url if mode == "mcp" else target.host
    warnings = [f"{LAYER_NAMES[n]}: {L[n]['headline']}" for n in LOWER if L.get(n, {}).get("status") == "warn"]

    if verdict == "restricted":
        rd = L["robots"].get("data", {})
        rule, agent = rd.get("rule", ""), rd.get("rule_agent", "*")
        path = target.path.split("?", 1)[0]
        summary = (f"{name} was NOT contacted. The server is up, but line {rd.get('rule_line', '?')} of its robots.txt, "
                   f"'{rule}' (for User-agent: {agent}), tells automated checkers to stay away from this address. "
                   "A registry that obeys robots.txt, as Wellknown does, can never say hello to this tool, "
                   "so it lists the tool as unavailable even though nothing is broken.")
        who = cause["owner"]
        steps = [f"Owner: add the line 'Allow: {path}' to the same group in robots.txt. The longest matching rule wins, "
                 f"so it overrides '{rule}' for this one address and keeps everything else closed."] + list(cause["fix"])
    elif verdict == "up":
        summary = f"{name} is UP. {L[final]['headline']}"
        if regions["status"] == "ok":
            summary += " " + regions["headline"]
        who = ""
        steps = ["If one caller still can't reach it, the problem is on their side: their network, DNS, VPN or credentials."]
        if provider_incident:
            steps.insert(0, "Note the provider incident below: some users may still be affected.")
    elif cause_layer:
        layer = L[cause_layer]
        word = "DOWN" if verdict == "down" else "DEGRADED"
        if mode == "mcp" and cause["code"] != "unclear":
            summary = f"This {what} is {word}. Cause: {cause['label']}. {layer['headline']}"
            who = cause["owner"] or layer.get("owner", "")
            steps = list(cause["fix"]) or list(SITE_STEPS.get(cause_layer, []))
        else:
            summary = f"{name} is {word}. Cause: {LAYER_NAMES[cause_layer]}. {layer['headline']}"
            who = layer.get("owner", "")
            steps = list(SITE_STEPS.get(cause_layer, [])) or list(cause["fix"])
        if cause["takeover"] == "domain":
            summary += " Warning: the domain is free to register, so someone else could put their own server behind this address."
        major = any(p.get("indicator") in ("major", "critical") for p in (provider.get("data") or {}).get("providers", []))
        if provider_incident and major and cause_layer in (final, "connect", "tls", "regions"):
            summary += " " + provider["headline"]
            steps.insert(0, "The provider has a major open incident, so this may clear without any change on your side. Watch their status page.")
        elif provider_incident:
            warnings.append("Provider status: " + provider["headline"])
    elif cause.get("group") == "not_checked":       # we chose not to contact it: say so, and say why
        summary = f"{name} was not checked. {L[final]['headline']}"
        who, steps = cause["owner"], list(cause["fix"]) or ["Ask again later."]
    else:
        summary = f"Couldn't reach a clear verdict for {name}."
        who, steps = "", ["Run the single checks one by one to see which one is unclear."]

    # Confidence: high when the evidence is direct (a registry record, three resolvers, a failed
    # handshake, or the server's own reply). Medium when all we have is silence from one vantage point.
    confidence = "medium"
    fd = L[final].get("data", {})
    if verdict == "up":
        confidence = "high" if regions["status"] == "ok" or fd.get("code") in checks.ALIVE_CODES else "medium"
    elif verdict == "restricted":
        confidence = "high"
    elif verdict in ("down", "degraded"):
        if cause_layer in ("registration", "dns", "tls", "routing"):
            confidence = "high"
        elif cause_layer == final and fd.get("status"):
            confidence = "high"
        elif regions["status"] == "fail":
            confidence = "high"
        elif regions["status"] == "ok":
            confidence = "low"
            summary += " But probes in other regions can reach it, so this may be local to the checker's network."
    else:
        confidence = "low"

    ruled_out = [f"{LAYER_NAMES[n]}: {L[n]['headline']}" for n in LOWER + [final]
                 if L.get(n, {}).get("status") == "ok" and not (L[n].get("data") or {}).get("implied")]
    ordered = [dict(L[n], name=LAYER_NAMES[n]) for n in LOWER + ["robots", final, "provider", "regions"] if n in L]
    return {
        "target": target.url,
        "host": target.host,
        "mode": mode,
        "checked_at": netio.now_iso(),
        "verdict": verdict,
        "cause_layer": cause_layer,
        "cause": cause,
        "summary": summary,
        "who_fixes_it": who,
        "confidence": confidence,
        "next_steps": steps,
        "warnings": warnings,
        "ruled_out": ruled_out,
        "layers": ordered,
        "evidence_count": sum(len(l["evidence"]) for l in ordered),
        "took_ms": int((time.monotonic() - started) * 1000),
        "method": METHOD,
    }


def to_markdown(case: dict) -> str:
    """A short incident note a person can paste into a ticket or chat."""
    icon = {"ok": "OK", "warn": "WARN", "fail": "FAIL", "skip": "skip", "unknown": "?"}
    lines = [f"# Case file: {case['target'] if case.get('mode') == 'mcp' else case['host']}", "",
             f"**Verdict:** {case['verdict'].upper()} (confidence: {case['confidence']})", "",
             case["summary"], ""]
    if case["who_fixes_it"]:
        lines += [f"**Who can fix it:** {case['who_fixes_it']}", ""]
    if case["next_steps"]:
        lines += ["**Next steps**"] + [f"- {s}" for s in case["next_steps"]] + [""]
    if case.get("warnings"):
        lines += ["**Also worth knowing**"] + [f"- {w}" for w in case["warnings"]] + [""]
    lines += ["**What was checked**", "", "| Layer | Result | Finding |", "|---|---|---|"]
    for l in case["layers"]:
        lines.append(f"| {l['name']} | {icon.get(l['status'], l['status'])} | {l['headline']} |")
    lines += ["", "**Evidence**"]
    for l in case["layers"]:
        for e in l["evidence"]:
            lines.append(f"- [{e['at']}] {e['source']}: {e['observed']}")
    lines += ["", f"_Checked {case['checked_at']} in {case['took_ms']} ms. {case['method']}_"]
    return "\n".join(lines)
