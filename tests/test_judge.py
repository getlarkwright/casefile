"""Offline: every planted fault in the lab, judged from its reply alone. No network."""
import asyncio

import httpx
import pytest

from casefile import checks, lab, netio
from casefile.causes import CAUSES, classify


def reply(path: str, method: str = "POST") -> netio.HttpResult:
    async def go() -> httpx.Response:
        transport = httpx.ASGITransport(app=lab.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://lab.test") as c:
            return await c.request(method, path, content=checks.MCP_INIT, headers=checks.MCP_HEADERS)
    r = asyncio.run(go())
    return netio.HttpResult(url="http://lab.test" + path, ip="192.0.2.1", status=r.status_code,
                            headers={k.lower(): v for k, v in r.headers.items()}, body_text=r.text)


SINGLE_REPLY = {  # faults whose answer can be read from one reply (the rest need redirects, robots.txt or a timeout)
    "ok": "alive", "auth": "alive_auth", "paywall": "alive_paywall", "rate-limited": "alive_rate_limited",
    "rpc-error": "alive_rpc_error", "gone": "gone", "gone-for-good": "gone", "not-a-tool": "not_mcp",
    "plain-api": "not_mcp", "wrong-method": "not_mcp", "crash": "server_error", "overloaded": "server_error",
    "bad-gateway": "server_error", "forbidden": "forbidden", "moved": "redirect", "moved-to-nowhere": "redirect",
}


@pytest.mark.parametrize("fault,expected", sorted(SINGLE_REPLY.items()))
def test_planted_fault_is_named(fault, expected):
    code, sentence = checks._judge_mcp(reply(f"/{fault}/mcp"))
    assert code == expected, sentence


def test_every_fault_has_a_known_cause():
    for name, (code, _words) in lab.FAULTS.items():
        assert code in CAUSES, name


def test_a_plain_api_error_is_not_mistaken_for_mcp():
    r = netio.HttpResult(url="x", ip="192.0.2.1", status=200, headers={"content-type": "application/json"},
                         body_text='{"error": "unknown route"}')
    assert checks._judge_mcp(r)[0] == "not_mcp"


def test_a_cut_off_hello_reply_still_counts():
    body = '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","serverInfo":{"name":"big","version":"1"},"instructions":"' + "x" * 500
    r = netio.HttpResult(url="x", ip="192.0.2.1", status=200, headers={"content-type": "application/json"}, body_text=body)
    code, sentence = checks._judge_mcp(r)
    assert code == "alive" and "big" in sentence


def test_platform_error_pages():
    def page(status, body, headers=None):
        return netio.HttpResult(url="x", ip="192.0.2.1", status=status, headers=headers or {}, body_text=body)
    assert checks._judge_mcp(page(404, '{"error_code":1042,"error_name":"workers_dev_script_not_found"}'))[0] == "platform_gone"
    assert checks._judge_mcp(page(404, "x", {"x-vercel-error": "DEPLOYMENT_NOT_FOUND"}))[0] == "platform_gone"
    assert checks._judge_mcp(page(530, "error code: 1033"))[0] == "origin_down"
    assert checks._judge_mcp(page(404, "", {"x-railway-fallback": "true"}))[0] == "platform_gone"


def test_first_failing_layer_is_the_cause():
    ok = {"status": "ok", "data": {}}
    layers = {"registration": ok, "dns": ok, "routing": ok, "connect": ok,
              "tls": {"status": "fail", "data": {"error_kind": "expired"}},
              "mcp": {"status": "fail", "data": {"code": "gone"}}}
    assert classify(layers, "tool.example.org")["code"] == "tls_expired"


def test_dead_tunnel_is_one_story_whatever_layer_saw_it():
    ok = {"status": "ok", "data": {}}
    layers = {"registration": ok, "dns": ok, "routing": ok, "connect": ok, "tls": ok,
              "mcp": {"status": "fail", "data": {"code": "server_error"}}}
    c = classify(layers, "quiet-river-1234.trycloudflare.com")
    assert c["code"] == "tunnel_closed" and c["agent_action"] == "replace"


def test_unregistered_domain_warns_about_takeover():
    layers = {"registration": {"status": "fail", "data": {"not_found": True}}}
    c = classify(layers, "gone.example.org")
    assert c["code"] == "domain_unregistered" and c["takeover"] == "domain" and "free for someone else" in c["agent_advice"]
