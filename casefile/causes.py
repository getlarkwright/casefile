"""Name the cause. Turns the layer results into one cause code, a plain label,
the party who has to fix it, and what they should do.

This is plain code on purpose: no model decides anything here. Every label can
be traced back to the evidence lines in the case file.
"""

from __future__ import annotations

from . import checks

GROUPS = {
    "name_gone": "The name no longer exists",
    "dns_broken": "DNS is broken",
    "no_answer": "Nothing answers at the address",
    "certificate": "HTTPS certificate problem",
    "tool_gone": "The server is up, but the tool is gone",
    "server_error": "The server answers with an error",
    "hangs": "It connects, then never replies",
    "blocked": "It is up, but turns automated clients away",
    "moved": "It moved and the listing is stale",
    "kept_out": "It is up, but its robots.txt keeps checkers out",
    "alive": "It answers now",
    "bad_listing": "The listed address is not a real address",
    "not_checked": "Not checked",
    "unclear": "Could not tell",
}

# code -> (group, plain label, who fixes it, what to do)
CAUSES: dict[str, tuple[str, str, str, list[str]]] = {
    "domain_unregistered": ("name_gone", "The domain is not registered any more",
        "Nobody can fix it at this address. The name is free for anyone to register.",
        ["Remove this address from every agent and registry that still lists it.",
         "Treat the name as untrusted: whoever registers it next will receive the calls agents still send there."]),
    "domain_on_hold": ("name_gone", "The domain is expired or on hold at the registry",
        "The domain's owner, through the registrar.",
        ["Renew the domain or clear the hold with the registrar.",
         "Until then, stop calling the tool: nothing at this name can answer."]),
    "tunnel_closed": ("name_gone", "It was a temporary tunnel, and the tunnel has closed",
        "The tool's author.",
        ["This address pointed at someone's own computer through a throwaway tunnel. It needs real hosting.",
         "Registries should not list tunnel addresses as tools."]),
    "platform_name_gone": ("name_gone", "The app's name on the hosting platform no longer exists",
        "The tool's author, on the hosting platform.",
        ["Redeploy the app under this name, or remove the listing."]),
    "dns_record_removed": ("name_gone", "The domain exists, but this host name was removed from DNS",
        "The domain's owner (whoever manages its DNS records).",
        ["Put the DNS record back, or remove the listing if the tool was retired."]),
    "dns_dnssec": ("dns_broken", "DNSSEC is broken, so validating resolvers refuse the answer",
        "The domain's DNS host together with the registrar.",
        ["Make the DS record at the registrar match the keys that sign the zone, or turn DNSSEC off cleanly."]),
    "dns_servfail": ("dns_broken", "The domain's name servers do not answer",
        "Whoever hosts the domain's DNS.",
        ["Check that the name servers listed at the registrar exist and serve this zone."]),
    "dns_no_address": ("dns_broken", "DNS has no address for this name",
        "The domain's owner (DNS records).",
        ["Add the A or AAAA record for this host name."]),
    "dns_private": ("dns_broken", "The name points at a private address nobody outside can reach",
        "The domain's owner (DNS records).",
        ["Point the name at a public address, or keep the tool off public registries."]),
    "no_route": ("no_answer", "The server's IP range is not announced on the internet",
        "The network operator that owns the IP range.",
        ["This cannot be fixed from the tool's side. Contact the hosting or network provider."]),
    "connect_refused": ("no_answer", "The machine is there, but nothing listens on the port",
        "The server's operator.",
        ["Start the service or the load balancer, and check that DNS points at the right machine."]),
    "connect_timeout": ("no_answer", "Nothing answers at the IP address",
        "The server's operator or hosting provider.",
        ["The machine is off, deleted, or behind a firewall. Check the instance and its firewall rules."]),
    "tls_expired": ("certificate", "The HTTPS certificate has expired",
        "The tool's operator.",
        ["Renew the certificate and find out why automatic renewal stopped."]),
    "tls_hostname": ("certificate", "The HTTPS certificate is for a different name",
        "The tool's operator or its hosting platform.",
        ["Issue a certificate that covers this exact host name. On a platform, re-attach the custom domain."]),
    "tls_untrusted": ("certificate", "The HTTPS certificate is not trusted",
        "The tool's operator.",
        ["Install a certificate from a public authority, with the full chain."]),
    "tls_no_site": ("certificate", "The server has no HTTPS site for this name",
        "The tool's operator (the hosting platform or CDN in front no longer serves this name).",
        ["Add the name back on the hosting platform or CDN and wait for its certificate to be issued.",
         "If the tool moved, publish the new address in the listing."]),
    "tls_handshake": ("certificate", "The TLS handshake fails",
        "The tool's operator or its hosting platform.",
        ["Check the TLS settings on the server or on the platform's custom-domain page."]),
    "app_gone": ("tool_gone", "The hosting platform says the app is gone",
        "The tool's author, on the hosting platform.",
        ["Redeploy the app, or remove the listing."]),
    "endpoint_gone": ("tool_gone", "The server is up, but there is no tool at this address",
        "The tool's author.",
        ["The path moved or the tool was removed. Publish the new address or remove the listing."]),
    "not_mcp": ("tool_gone", "Something else answers here, not an MCP tool",
        "The tool's author.",
        ["The address now serves a web page or another service. Publish the tool's real address or remove the listing."]),
    "redirect_dead": ("tool_gone", "The address redirects to somewhere that does not work",
        "The tool's author.",
        ["Fix the redirect or publish the tool's real address."]),
    "rejects_hello": ("unclear", "The server rejects a standard MCP hello",
        "The tool's author.",
        ["The server is up but does not accept the standard first message. It may need a different path or protocol."]),
    "origin_down": ("server_error", "Cloudflare is fine, but the server behind it is down",
        "The tool's operator (the server behind Cloudflare).",
        ["Start the origin server or the tunnel that connects it to Cloudflare."]),
    "server_error": ("server_error", "The server answers with an error",
        "The tool's operator.",
        ["Read the application logs for the time in this case file. The app is crashing or misconfigured."]),
    "hang": ("hangs", "It accepts the connection, then never replies",
        "The tool's operator.",
        ["The app behind the address is asleep, stuck or overloaded. Check it and its cold-start time."]),
    "closed": ("hangs", "It hangs up without replying",
        "The tool's operator.",
        ["The service behind the address drops connections. Check the proxy and the app behind it."]),
    "blocked": ("blocked", "A bot wall answers instead of the tool",
        "The tool's operator (firewall or bot rules).",
        ["Let API clients through on the tool's path. Agents cannot solve a browser challenge."]),
    "forbidden": ("blocked", "The server refuses the request without asking for credentials",
        "The tool's operator.",
        ["Check the access rules. A tool that needs a key should answer 401 with instructions, not a bare 403."]),
    "robots_closed": ("kept_out", "It is up, but its robots.txt tells automated checkers to stay out",
        "The tool's owner (robots.txt), or the registry that lists it.",
        ["Owner: a rule like 'Disallow: /api/' is usually written to keep search engines out of an API. It also keeps out the health checks that tell agents your tool works.",
         "Registry: show this as 'closed to checks by robots.txt', not 'unavailable'. The server answers; it only asked robots to stay out."]),
    "moved_closed": ("moved", "The tool moved, and its new address is closed to checks by robots.txt",
        "The tool's publisher.",
        ["Update the listing to the new address. Many agent clients do not follow redirects on tool calls.",
         "At the new address, robots.txt keeps health checks out. Add an Allow line for the tool there."]),
    "moved": ("moved", "The tool moved, and the listed address only redirects",
        "The tool's publisher.",
        ["Update the listing to the new address. Many agent clients do not follow redirects on tool calls."]),
    "alive": ("alive", "The MCP handshake works", "", []),
    "alive_auth": ("alive", "It is up and asks for credentials", "", []),
    "alive_paywall": ("alive", "It is up and asks for payment first", "", []),
    "alive_rate_limited": ("alive", "It is up and rate-limits callers", "", []),
    "alive_rpc_error": ("alive", "An MCP server answers, with an error to a bare hello", "", []),
    "alive_sse": ("alive", "It is up on the older SSE transport", "", []),
    "alive_stream": ("alive", "It is up and opens an event stream", "", []),
    "site_up": ("alive", "The page loads", "", []),
    "bad_listing": ("bad_listing", "The listed address is not a real address",
        "The tool's publisher (and the registry that accepted the listing).",
        ["The listing holds a placeholder or a malformed address. Publish the real one or remove the listing."]),
    "capped": ("not_checked", "Not checked: this run's limit of requests to one host was reached", "", []),
    "redirect_wait": ("not_checked", "Not checked: it redirects to another host, and this checker did not go there this time", "",
        ["Ask again later, or ask about the address it redirects to."]),
    "redirect_not_here": ("not_checked", "Not checked: it redirects to an address this copy of the checker does not contact", "",
        ["This copy of Casefile leaves some addresses alone (plain http, IPv6, or certain networks). A copy you run yourself can follow the redirect."]),
    "not_here": ("not_checked", "Not checked: this copy of the checker does not contact any of its addresses", "",
        ["This copy of Casefile leaves some addresses alone (IPv6, or certain networks). A copy you run yourself can check it."]),
    "robots_elsewhere": ("not_checked", "Not checked: its robots.txt redirects to a page a checker may not fetch, so its rules cannot be read",
        "The tool's owner (robots.txt).",
        ["Serve robots.txt on the tool's own host, or redirect it to an address that ends in /robots.txt."]),
    "unclear": ("unclear", "Could not tell", "", ["Run the single checks one by one to see which one is unclear."]),
}

_SITE_STEPS = {
    "http": ["Look at the web server and application logs for the time in this case file.",
             "If a CDN is in front, check the origin server it forwards to."],
}


# What a calling agent should do, by kind of cause: (action, plain words).
ADVICE = {
    "alive": ("use", "It works. If your own call still fails, look at your side: credentials, network or the request itself."),
    "kept_out": ("try", "Nothing is known to be broken. You may call it. Registries will keep listing it as unavailable until the owner changes robots.txt."),
    "moved": ("use_new_address", "Call the new address. The old one only redirects."),
    "name_gone": ("replace", "Do not retry. The name is gone and will not come back unless its owner acts. Use a replacement."),
    "tool_gone": ("replace", "Do not retry. The server is there, but the tool is not. Use a replacement."),
    "bad_listing": ("replace", "Do not retry. The listed address was never a real address. Use a replacement."),
    "dns_broken": ("wait", "Retrying now will not help. The operator has to fix DNS. Use a replacement and try again in a few hours."),
    "certificate": ("wait", "Do not switch certificate checks off. The operator has to fix the certificate. Use a replacement until then."),
    "no_answer": ("wait", "The operator has to act. Use a replacement for now and retry later with backoff."),
    "server_error": ("wait", "The operator has to act. Use a replacement for now and retry later with backoff."),
    "hangs": ("wait", "The operator has to act. Use a replacement for now and retry later with backoff."),
    "blocked": ("ask", "The server is up but turns automated callers away. A person has to ask the operator for access."),
    "not_checked": ("unknown", "Not checked, so nothing can be said."),
    "unclear": ("unknown", "Could not tell. Treat it as down and retry later."),
}


def _status(layers: dict, name: str) -> str:
    return (layers.get(name) or {}).get("status", "")


def classify(layers: dict[str, dict], host: str) -> dict:
    """One cause for the whole case. First failing layer in causal order wins."""
    dns = layers.get("dns") or {}
    dd = dns.get("data") or {}
    plat, kind = checks.platform_of(host, dd.get("cname_chain"))
    final = layers.get("mcp") or layers.get("http") or {}
    fd = final.get("data") or {}
    code = "unclear"

    reg = layers.get("registration") or {}
    rd = reg.get("data") or {}
    if _status(layers, "registration") == "fail":
        code = "domain_unregistered" if rd.get("not_found") else "domain_on_hold"
    elif _status(layers, "dns") == "fail":
        rcodes = [v.get("rcode") for v in (dd.get("resolvers") or {}).values()]
        addrs = (dd.get("addresses_v4") or []) + (dd.get("addresses_v6") or [])
        if dd.get("dnssec_broken"):
            code = "dns_dnssec"
        elif rcodes and all(r == "NXDOMAIN" for r in rcodes):
            code = "tunnel_closed" if kind == "temporary" else "platform_name_gone" if plat else "dns_record_removed"
        elif rcodes and all(r in ("SERVFAIL", "TIMEOUT", "ERROR") for r in rcodes):
            code = "dns_servfail"
        elif addrs:
            code = "dns_private"
        else:
            code = "dns_no_address"
    elif _status(layers, "routing") == "fail":
        code = "no_route"
    elif _status(layers, "connect") == "fail":
        states = {r.get("state") for r in ((layers["connect"].get("data") or {}).get("results") or [])}
        code = "connect_refused" if states == {"refused"} else "connect_timeout"
    elif _status(layers, "tls") == "fail":
        k = ((layers["tls"].get("data") or {}).get("error_kind")) or ""
        code = {"expired": "tls_expired", "hostname": "tls_hostname", "self_signed": "tls_untrusted", "no_site": "tls_no_site",
                "untrusted": "tls_untrusted", "revoked": "tls_untrusted", "not_yet_valid": "tls_untrusted"}.get(k, "tls_handshake")
    elif "mcp" in layers:
        c = fd.get("code", "")
        code = {"gone": "endpoint_gone", "platform_gone": "app_gone", "http_4xx": "rejects_hello",
                "network": "closed", "refused": "connect_refused", "tls": "tls_handshake"}.get(c, c)
        if code not in CAUSES:
            code = "unclear"
    elif "http" in layers:
        st = _status(layers, "http")
        code = "site_up" if st == "ok" else "server_error" if st == "fail" else "unclear"

    # A dead throwaway tunnel is the same story whichever layer noticed it first.
    group = CAUSES[code][0]
    if kind == "temporary" and group not in ("alive", "moved", "blocked", "kept_out", "not_checked"):
        code = "tunnel_closed"
    group, label, owner, fix = CAUSES[code]

    takeover = ""
    if code == "domain_unregistered":
        takeover = "domain"
    elif code in ("platform_name_gone", "app_gone") and plat in checks.CLAIMABLE:
        takeover = "platform_name"
    if code in ("platform_name_gone", "app_gone", "tunnel_closed") and plat:
        label = f"{label} ({plat})"

    fix = list(fix)
    if "http" in layers and "mcp" not in layers and group not in ("alive",) and code in ("server_error", "unclear"):
        fix = list(_SITE_STEPS["http"])
        owner = final.get("owner") or owner
    if takeover == "platform_name":
        fix.append(f"The name may be claimable by someone else on {plat}. Until it is redeployed, do not trust what answers there.")
    action, advice = ADVICE.get(group, ADVICE["unclear"])
    if code == "tunnel_closed":
        action, advice = "replace", "Do not retry. A temporary tunnel never comes back at the same address. Use a replacement."
    if takeover:
        advice += " Do not send data to this address even if it starts answering again: the name is free for someone else to take."
    return {"code": code, "group": group, "group_label": GROUPS[group], "label": label, "owner": owner,
            "fix": fix, "takeover": takeover, "platform": plat, "platform_kind": kind,
            "agent_action": action, "agent_advice": advice}
