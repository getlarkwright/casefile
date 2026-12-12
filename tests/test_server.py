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
    server._hello_locks.clear()
    server._hello_failed.clear()
    yield
    server._inflight.clear()
    server._cases.clear()
    server._hello_locks.clear()
    server._hello_failed.clear()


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
            assert third.status_code == 503 and "checks running" in third.json()["error"]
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
    assert {c["handle"] for c in out["also_listed_but_not_confirmed"]} == {"h2", "h3"}
    assert "[::1" not in r.text                      # an address we would never contact is not passed on either
    assert asked_for == [4]                          # limit 3 asks the index for 4, not 7
    first = len(seen)
    assert first == 3                                # the malformed address was never contacted
    assert get("/api/replacement", {"need": "current weather for a city"}).status_code == 200
    assert len(seen) == first                        # answers are remembered, and so are failures, for a minute
    assert server._inflight == {} and server._hello_locks == {}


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


# ---------------------------------------------------------------- second review round

def test_searches_for_the_same_thing_share_their_hellos(monkeypatch):
    async def a_moment(_url):
        await asyncio.sleep(0.05)
    seen = fake_checks(monkeypatch, a_moment)
    monkeypatch.setattr(server, "PER_CALLER_RUNNING", 8)

    async def find_live(need, limit=5):
        return [{"handle": f"h{i}", "name": "n", "summary": "s", "endpoint": f"https://tool{i}.example.com/mcp", "page": "p"}
                for i in range(4)]
    monkeypatch.setattr(wellknown, "find_live", find_live)

    async def go():
        async with client() as c:
            return await asyncio.gather(*(c.get("/api/replacement", params={"need": "current weather for a city"}) for _ in range(6)))
    done = asyncio.run(go())
    assert [r.status_code for r in done] == [200] * 6
    assert sorted(u for u, _caller in seen) == [f"https://tool{i}.example.com/mcp" for i in range(4)]    # 4 hellos, not 24
    assert server._hello_locks == {}


def test_a_cancelled_hello_leaves_its_lock_to_the_ones_waiting(monkeypatch):
    """One search is cancelled mid-hello while a second waits and a third arrives. The second and
    third must still share one hello. Before the fix the lock was dropped and both ran their own."""
    started = []
    gate = asyncio.Event()

    async def fake(raw_target, include_regions=True, mode="site", fast=False, cache=None, hello_budget=None):
        started.append(raw_target)
        if len(started) == 1:
            await asyncio.sleep(30)                 # the first one hangs until it is cancelled
        await gate.wait()
        return case_for(raw_target)
    monkeypatch.setattr(server, "investigate", fake)
    url = "https://tool.example.com/mcp"

    async def go():
        first = asyncio.ensure_future(server._hello(url))
        await asyncio.sleep(0.01)
        second = asyncio.ensure_future(server._hello(url))
        await asyncio.sleep(0.01)
        first.cancel()
        third = asyncio.ensure_future(server._hello(url))        # arrives at the very moment the lock is handed over
        await asyncio.sleep(0.01)
        gate.set()
        return await asyncio.gather(second, third)
    got = asyncio.run(go())
    assert [c["verdict"] for c in got] == [case_for(url)["verdict"]] * 2
    assert len(started) == 2                        # the cancelled one, and one shared by the other two
    assert server._hello_locks == {}


def test_running_out_of_sockets_is_not_held_against_a_candidate(monkeypatch):
    from casefile import netio

    async def fake(raw_target, include_regions=True, mode="site", fast=False, cache=None, hello_budget=None):
        raise netio.LocalTrouble("this checker could not open a network socket")
    monkeypatch.setattr(server, "investigate", fake)
    assert asyncio.run(server._hello("https://tool.example.com/mcp")) is None
    assert server._hello_failed == {} and server._hello_locks == {}
    # and a plain check tells the caller nothing was learned, instead of a verdict
    r = get("/api/diagnose", {"url": "https://tool.example.com/mcp"})
    assert r.status_code == 502 and "Nothing is known about the tool" in r.json()["error"]


@pytest.mark.parametrize("address, name", [
    ("203.0.113.9", "203.0.113.9"), ("203.0.113.9:4431", "203.0.113.9"), ("::ffff:203.0.113.9", "203.0.113.9"),
    ("2001:db8:1:2::1", "2001:db8:1:2::/64"), ("2001:db8:1:2:ffff:ffff:ffff:ffff", "2001:db8:1:2::/64"),
    ("[2001:db8:1:2::9]:443", "2001:db8:1:2::/64"), ("2001:db8:1:3::1", "2001:db8:1:3::/64"), ("fe80::1%eth0", "fe80::/64"),
    ("", "unknown"), ("not an address", "unknown"), ("203.0.113.999", "unknown"), ("a" * 500, "unknown"),
])
def test_callers_are_counted_by_address_or_by_ipv6_block(address, name):
    assert server._bucket(address) == name


def scope(peer, forwarded=None):
    headers = [(b"x-forwarded-for", forwarded.encode())] if forwarded is not None else []
    return {"type": "http", "client": (peer, 4000), "headers": headers}


def test_forwarded_header_is_ignored_unless_the_proxy_is_trusted(monkeypatch):
    monkeypatch.delenv("CASEFILE_TRUST_PROXY", raising=False)
    assert server._caller_of(scope("198.51.100.1", "203.0.113.50")) == "198.51.100.1"
    monkeypatch.setenv("CASEFILE_TRUST_PROXY", "1")
    assert server._caller_of(scope("198.51.100.1", "9.9.9.9, 203.0.113.50")) == "203.0.113.50"      # the last hop, ours
    assert server._caller_of(scope("198.51.100.1", "9.9.9.9, made-up-name-7")) == "unknown"         # junk is one caller
    assert server._caller_of(scope("198.51.100.1")) == "198.51.100.1"


def test_one_ipv6_block_is_one_caller(monkeypatch):
    async def go():
        release = asyncio.Event()

        async def wait(_url):
            await release.wait()
        seen = fake_checks(monkeypatch, wait)
        async with client("2001:db8:1:2::1") as a, client("2001:db8:1:2::2") as b, client("2001:db8:1:2:9::3") as c:
            slow = [asyncio.ensure_future(x.get("/api/diagnose", params={"url": f"https://example.com/slow{i}"}))
                    for i, x in enumerate((a, b))]
            while len(seen) < 2:
                await asyncio.sleep(0.01)
            third = await c.get("/api/diagnose", params={"url": "https://example.com/slow2"})
            assert third.status_code == 503                 # a new address in the same /64 is the same caller
            release.set()
            await asyncio.gather(*slow)
    asyncio.run(go())


def test_limits_from_the_environment_stay_inside_the_server_wide_ones(monkeypatch):
    monkeypatch.setenv("X_TEST_LIMIT", "500")
    assert server._env_int("X_TEST_LIMIT", 2, 1, 8) == 8
    monkeypatch.setenv("X_TEST_LIMIT", "-3")
    assert server._env_int("X_TEST_LIMIT", 2, 1, 8) == 1
    monkeypatch.setenv("X_TEST_LIMIT", "lots")
    assert server._env_int("X_TEST_LIMIT", 2, 1, 8) == 2
    monkeypatch.delenv("X_TEST_LIMIT")
    assert server._env_int("X_TEST_LIMIT", 2, 1, 8) == 2


@pytest.mark.parametrize("path", ["/lab/../api/diagnose?url=https://example.com/", "/lab/%2e%2e/api/summary", "/lab/..%2Fapi/summary",
                                  "/lab//../mcp", "/lab\\..\\api\\summary", "/lab/%252e%252e/api/summary", "/lab", "/"])
def test_no_dressed_up_path_gets_casefile_to_check_itself(monkeypatch, path):
    seen = fake_checks(monkeypatch)
    monkeypatch.setattr(server, "OWN_HOSTS", frozenset({"casefile.example.org"}))
    assert get("/api/diagnose", {"url": "https://casefile.example.org" + path}).status_code == 400
    assert seen == []


def test_a_redirect_cannot_lead_a_check_back_into_casefile(monkeypatch):
    from casefile import checks, netio, triage
    monkeypatch.setattr(server, "OWN_HOSTS", frozenset({"casefile.example.org"}))
    calls = []

    async def dns_fast(host):
        return checks.result("dns", "ok", "resolves", [], "", {"addresses_v4": ["93.184.216.34"], "addresses_v6": [], "resolvers": {}})

    async def resolve(host):
        return ["93.184.216.34"], [], []

    async def fake_request(host, ip, scheme, path, **kw):
        calls.append(f"{kw.get('method', 'GET')} {host}{path}")
        if host == "casefile.example.org":
            raise AssertionError("the checker contacted itself")
        if path == "/robots.txt":
            return netio.HttpResult(url=f"https://{host}{path}", ip=ip, status=404, at="t")
        return netio.HttpResult(url=f"https://{host}{path}", ip=ip, status=307, at="t",
                                headers={"location": "https://casefile.example.org/api/diagnose?url=https://casefile.example.org/"})
    monkeypatch.setattr(checks, "check_dns_fast", dns_fast)
    monkeypatch.setattr(checks, "resolve_addresses", resolve)
    monkeypatch.setattr(netio, "http_request_pinned", fake_request)
    case = asyncio.run(triage.investigate("https://bounce.example.com/mcp", include_regions=False, mode="mcp", fast=True))
    assert case["cause"]["code"] == "redirect_dead"            # and not "closed by robots.txt, add an Allow line"
    assert "Allow" not in json.dumps(case) and "checker's own address" in json.dumps(case)
    assert all("casefile.example.org" not in c for c in calls)
    # ... but its own fault lab may still be reached through a redirect
    assert not server._off_limits(server.parse_target("https://casefile.example.org/lab/ok/mcp"))
    assert server._off_limits(server.parse_target("https://casefile.example.org/robots.txt"))


def test_what_the_proxy_sends_can_be_logged_for_the_person_deploying(monkeypatch, caplog):
    import logging
    monkeypatch.setenv("CASEFILE_LOG_FORWARDED", "1")

    async def go():
        async with client("198.51.100.44") as c:
            return await c.get("/healthz", headers={"x-forwarded-for": "203.0.113.77"})
    with caplog.at_level(logging.INFO, logger="casefile"):
        assert asyncio.run(go()).text == "ok"
    assert any("peer=198.51.100.44" in m and "203.0.113.77" in m for m in caplog.messages)
