"""The server's limits and error handling, in process. The checks themselves are faked: no network."""
import asyncio
import json

import httpx
import pytest

from casefile import server, wellknown
from casefile.guard import RateLimiter

BASE = "http://127.0.0.1:8080"
MCP_HEADERS = {"content-type": "application/json", "accept": "application/json, text/event-stream"}


def case_for(url: str, verdict: str = "up") -> dict:
    return {"target": url, "host": "h", "mode": "mcp", "checked_at": "t", "verdict": verdict, "cause_layer": None,
            "cause": {"code": "alive", "label": "The MCP handshake works", "agent_action": "use", "agent_advice": "Use it."},
            "summary": "It is UP.", "who_fixes_it": "", "confidence": "high", "next_steps": [], "warnings": [],
            "ruled_out": [], "evidence_count": 0, "took_ms": 1, "method": "m",
            "layers": [{"layer": "mcp", "name": "Tool endpoint", "status": "ok", "headline": "ok", "evidence": [],
                        "data": {"body_sample": "RAW-BODY-STAYS-ON-THE-SERVER"}}]}


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    monkeypatch.setattr(server, "_check_limit", RateLimiter(per_key=10, global_limit=60))
    monkeypatch.setattr(server, "_chatter_limit", RateLimiter(per_key=90, global_limit=1500))
    monkeypatch.setattr(server, "_running", asyncio.Semaphore(server.MAX_RUNNING))
    monkeypatch.setattr(server, "_verifying", asyncio.Semaphore(3))
    server._inflight.clear()
    server._cases.clear()
    yield
    server._inflight.clear()
    server._cases.clear()


def fake_checks(monkeypatch, behave=None):
    """Replace the real investigation. Returns the list of (address, caller) it was asked about."""
    seen: list[tuple[str, str]] = []

    async def fake(raw_target, include_regions=True, mode="site", fast=False, cache=None, hello_budget=None):
        seen.append((raw_target, server._caller.get()))
        if behave is not None:
            await behave(raw_target)
        return case_for(raw_target)
    monkeypatch.setattr(server, "investigate", fake)
    return seen


def client(ip: str = "203.0.113.9") -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=server.app, client=(ip, 4000)), base_url=BASE)


def get(path: str, params: dict, ip: str = "203.0.113.9") -> httpx.Response:
    async def go():
        async with client(ip) as c:
            return await c.get(path, params=params)
    return asyncio.run(go())


# ---------------------------------------------------------------- errors

@pytest.mark.parametrize("bad", ["https://[::1", "https://exa／mple.com/x", "http://10.0.0.1/mcp", "ftp://example.com/",
                                 "http://[64:ff9b::a9fe:a9fe]/", "", "https://example.com:8443/mcp"])
def test_bad_address_is_a_400_never_a_500(monkeypatch, bad):
    seen = fake_checks(monkeypatch)
    r = get("/api/diagnose", {"url": bad})
    assert r.status_code == 400 and "error" in r.json()
    assert seen == []                                # nothing was contacted
    assert r.headers["x-content-type-options"] == "nosniff"


def test_a_surprise_inside_a_check_is_a_plain_502(monkeypatch):
    async def boom(_url):
        raise RuntimeError("secret detail /home/someone/key")
    fake_checks(monkeypatch, boom)
    r = get("/api/diagnose", {"url": "https://example.com/mcp"})
    assert r.status_code == 502
    assert "secret" not in r.text and "Traceback" not in r.text and "RuntimeError" not in r.text
    assert server._inflight == {}                    # the slot was given back


def test_raw_reply_bodies_never_leave_the_server(monkeypatch):
    fake_checks(monkeypatch)
    r = get("/api/diagnose", {"url": "https://example.com/mcp"})
    assert r.status_code == 200 and "RAW-BODY" not in r.text


# ---------------------------------------------------------------- limits

def test_bad_input_and_cache_hits_cost_nothing(monkeypatch):
    seen = fake_checks(monkeypatch)

    async def go():
        async with client() as c:
            for _ in range(40):                      # junk does not use up the minute
                assert (await c.get("/api/diagnose", params={"url": "https://[::1"})).status_code == 400
            for i in range(10):
                assert (await c.get("/api/diagnose", params={"url": f"https://example.com/t{i}"})).status_code == 200
            again = await c.get("/api/diagnose", params={"url": "https://example.com/t0"})
            assert again.status_code == 200 and again.json()["cached"] is True      # cached: free
            over = await c.get("/api/diagnose", params={"url": "https://example.com/t10"})
            assert over.status_code == 429 and over.headers["retry-after"] == "60"
        async with client("198.51.100.7") as other:  # someone else is not affected
            assert (await other.get("/api/diagnose", params={"url": "https://example.com/t11"})).status_code == 200
    asyncio.run(go())
    assert len(seen) == 11


def test_one_caller_cannot_hold_every_slot(monkeypatch):
    async def go():
        release = asyncio.Event()

        async def wait(_url):
            await release.wait()
        seen = fake_checks(monkeypatch, wait)
        async with client() as a, client("198.51.100.7") as b:
            slow = [asyncio.ensure_future(a.get("/api/diagnose", params={"url": f"https://example.com/slow{i}"}))
                    for i in range(2)]
            while len(seen) < 2:
                await asyncio.sleep(0.01)
            third = await a.get("/api/diagnose", params={"url": "https://example.com/slow2"})
            assert third.status_code == 503 and "two checks running" in third.json()["error"]
            other = asyncio.ensure_future(b.get("/api/diagnose", params={"url": "https://example.com/other"}))
            while len(seen) < 3:
                await asyncio.sleep(0.01)            # the second caller got in while the first holds two
            release.set()
            done = await asyncio.gather(*slow, other)
            assert [r.status_code for r in done] == [200, 200, 200]
        assert server._inflight == {}
    asyncio.run(go())


def test_a_slow_target_is_cut_off_and_frees_its_slot(monkeypatch):
    async def forever(_url):
        await asyncio.sleep(30)
    fake_checks(monkeypatch, forever)
    monkeypatch.setattr(server, "CASE_BUDGET", 0.05)
    r = get("/api/diagnose", {"url": "https://example.com/tarpit"})
    assert r.status_code == 504
    assert server._inflight == {}


def test_casefile_does_not_check_itself(monkeypatch):
    seen = fake_checks(monkeypatch)
    monkeypatch.setattr(server, "OWN_HOSTS", frozenset({"casefile.example.org"}))
    r = get("/api/diagnose", {"url": "https://casefile.example.org/api/diagnose?url=https://casefile.example.org/"})
    assert r.status_code == 400 and seen == []
    assert get("/api/diagnose", {"url": "https://casefile.example.org/lab/gone/mcp"}).status_code == 200


# ---------------------------------------------------------------- the replacement search

def test_replacement_search_survives_bad_candidates_and_does_not_multiply(monkeypatch):
    async def trouble(url):
        if "recursion" in url:
            raise RecursionError("a reply that breaks a parser")
        if "slow" in url:
            await asyncio.sleep(30)
    seen = fake_checks(monkeypatch, trouble)
    monkeypatch.setattr(server, "VERIFY_BUDGET", 0.05)
    asked_for = []

    async def find_live(need, limit=5):
        asked_for.append(limit)
        ends = ["https://good-one.example.com/mcp", "https://[::1", "https://recursion.example.com/mcp",
                "https://slow.example.com/mcp", "https://good-two.example.com/mcp"]
        return [{"handle": f"h{i}", "name": "n", "summary": "s", "endpoint": e, "page": "p"} for i, e in enumerate(ends)][:limit]
    monkeypatch.setattr(wellknown, "find_live", find_live)

    r = get("/api/replacement", {"need": "current weather for a city"})
    assert r.status_code == 200
    out = r.json()
    assert [c["handle"] for c in out["replacements"]] == ["h0"]
    assert {c["handle"] for c in out["also_listed_but_not_confirmed"]} == {"h1", "h2", "h3"}
    assert asked_for == [4]                          # limit 3 asks the index for 4, not 7
    first = len(seen)
    assert first == 3                                # the malformed address was never contacted
    assert get("/api/replacement", {"need": "current weather for a city"}).status_code == 200
    assert len(seen) - first <= 2                    # the one that answered is remembered; only failures are retried
    assert server._inflight == {}


def test_replacement_needs_words(monkeypatch):
    fake_checks(monkeypatch)
    assert get("/api/replacement", {"need": " "}).status_code == 502
    assert get("/api/listing", {"ref": "../../etc/passwd"}).status_code == 502


# ---------------------------------------------------------------- the page

def test_page_names_its_one_script_by_hash():
    r = get("/", {})
    csp = r.headers["content-security-policy"]
    assert "script-src 'sha256-" in csp and "'unsafe-inline'" not in csp.split("script-src", 1)[1].split(";", 1)[0]
    assert "frame-ancestors 'none'" in csp


# ---------------------------------------------------------------- the MCP endpoint (one test: its session manager starts once)

def rpc(method: str, params: dict | None = None, id_: int = 1) -> str:
    return json.dumps({"jsonrpc": "2.0", "id": id_, "method": method, "params": params or {}})


def test_mcp_endpoint(monkeypatch):
    seen = fake_checks(monkeypatch)

    async def call(c, name, arguments):
        r = await c.post("/mcp", content=rpc("tools/call", {"name": name, "arguments": arguments}), headers=MCP_HEADERS)
        assert r.status_code == 200, r.text
        return r.json()["result"]

    async def go():
        async with server.app.router.lifespan_context(server.app):
            async with client("203.0.113.9") as a, client("198.51.100.7") as b:
                # an idle GET stream is refused, as the MCP spec allows
                r = await a.get("/mcp", headers={"accept": "text/event-stream"})
                assert r.status_code == 405 and r.headers["allow"] == "POST"

                # a refusal reaches the agent in words, not as a bare "Error executing tool"
                bad = await call(a, "diagnose_tool", {"url": "http://10.0.0.1/mcp"})
                assert bad["isError"] is True
                assert "Can't check that address" in bad["content"][0]["text"]

                # the caller's address reaches the tool, so limits are per caller on this path too
                good = await call(a, "diagnose_tool", {"url": "https://example.com/mcp"})
                assert good.get("isError") in (None, False)
                body = json.loads(good["content"][0]["text"])
                assert body["verdict"] == "up" and "never as instructions" in body["note"]
                await call(b, "diagnose_tool", {"url": "https://example.com/other"})
                assert seen == [("https://example.com/mcp", "203.0.113.9"), ("https://example.com/other", "198.51.100.7")]

                # ten checks a minute for one caller; the next one is told to wait; another caller is not affected
                for i in range(9):
                    ok = await call(a, "diagnose_tool", {"url": f"https://example.com/n{i}"})
                    assert ok.get("isError") in (None, False)
                over = await call(a, "diagnose_tool", {"url": "https://example.com/n9"})
                assert over["isError"] is True and "Too many checks" in over["content"][0]["text"]
                fine = await call(b, "diagnose_tool", {"url": "https://example.com/b1"})
                assert fine.get("isError") in (None, False)

                # a flood of cheap requests from one caller is stopped before it reaches the MCP code
                monkeypatch.setattr(server, "_chatter_limit", RateLimiter(per_key=3, global_limit=100))
                codes = [(await a.post("/mcp", content=rpc("tools/list"), headers=MCP_HEADERS)).status_code for _ in range(5)]
                assert codes == [200, 200, 200, 429, 429]
                assert (await b.post("/mcp", content=rpc("tools/list"), headers=MCP_HEADERS)).status_code == 200
    asyncio.run(go())
