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
    # The rules on WHAT is checked are off here and switched on by the tests that are about them.
    monkeypatch.setattr(server, "HOST_GAP", 0.0)
    monkeypatch.setattr(server, "DAY_CHECKS", 100000)
    monkeypatch.setattr(server, "CALLER_DAY", 100000)
    monkeypatch.setattr(server, "UNTIL", None)
    monkeypatch.setattr(server, "LAB_HOSTS", frozenset())
    stores = (server._inflight, server._cases, server._hello_locks, server._hello_failed, server._last, server._going,
              server._by_caller)
    for store in stores:
        store.clear()
    server._day[:] = ["", 0]
    yield
    for store in stores:
        store.clear()
    server._day[:] = ["", 0]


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


# ---------------------------------------------------------------- what is checked: one host, one day, an end date

class Clock:
    def __init__(self) -> None:
        self.mono, self.wall = 5000.0, 1797076800.0

    def tick(self, seconds: float) -> None:
        self.mono += seconds
        self.wall += seconds


@pytest.fixture
def log_lines():
    """What Casefile's own logger wrote during the test."""
    import logging
    got: list[str] = []

    class Keep(logging.Handler):
        def emit(self, record):
            got.append(record.getMessage())
    keep = Keep()
    server.log.addHandler(keep)
    yield got
    server.log.removeHandler(keep)


@pytest.fixture
def rules(monkeypatch):
    """The rules on what is checked, switched on, with clocks the test can move."""
    clock = Clock()
    monkeypatch.setattr(server, "HOST_GAP", 600.0)
    monkeypatch.setattr(server, "_mono", lambda: clock.mono)
    monkeypatch.setattr(server, "_wall", lambda: clock.wall)
    return clock


def test_a_host_gets_one_fresh_check_in_ten_minutes_whoever_asks(monkeypatch, rules):
    seen = fake_checks(monkeypatch)
    first = get("/api/diagnose", {"url": "https://tool.example.com/mcp"}, ip="203.0.113.1")
    assert first.status_code == 200 and "cached" not in first.json()
    again = get("/api/diagnose", {"url": "https://tool.example.com/mcp"}, ip="203.0.113.2")       # someone else, same address
    assert again.status_code == 200 and again.json()["cached"] is True
    assert "once every 10 minutes, whoever asks" in again.json()["stored"]
    deep = get("/api/diagnose", {"url": "https://tool.example.com/mcp", "deep": "1"}, ip="203.0.113.3")
    assert deep.status_code == 200 and deep.json()["cached"] is True                              # no second visit for "deep" either
    other = get("/api/diagnose", {"url": "https://tool.example.com/other"}, ip="203.0.113.4")     # same host, another path
    assert other.status_code == 429 and other.headers["retry-after"] == "600"
    assert "tool.example.com was contacted in the last 10 minutes" in other.json()["error"]
    assert len(seen) == 1

    rules.tick(601)
    later = get("/api/diagnose", {"url": "https://tool.example.com/other"}, ip="203.0.113.4")
    assert later.status_code == 200 and "cached" not in later.json()
    old = get("/api/diagnose", {"url": "https://tool.example.com/mcp"}, ip="203.0.113.5")         # host just taken again:
    assert old.status_code == 200 and old.json()["cached"] is True                                # the earlier result, with its age
    assert "10 minutes ago" in old.json()["stored"]
    assert len(seen) == 2


def test_the_rule_is_per_host_not_per_site(monkeypatch, rules):
    seen = fake_checks(monkeypatch)
    for i, host in enumerate(("a.example.com", "b.example.com", "example.com")):
        assert get("/api/diagnose", {"url": f"https://{host}/mcp"}, ip=f"203.0.113.{i + 1}").status_code == 200
    assert len(seen) == 3


def test_our_own_fault_lab_is_counted_by_address(monkeypatch, rules):
    monkeypatch.setattr(server, "LAB_HOSTS", frozenset({"lab.example.org"}))
    seen = fake_checks(monkeypatch)
    for fault in ("gone", "hang", "bad-json"):
        assert get("/api/diagnose", {"url": f"https://lab.example.org/lab/{fault}/mcp"}).status_code == 200
    again = get("/api/diagnose", {"url": "https://lab.example.org/lab/gone/mcp"})
    assert again.status_code == 200 and again.json()["cached"] is True
    assert len(seen) == 3


def test_the_day_has_a_ceiling_and_then_stored_results_only(monkeypatch, rules):
    monkeypatch.setattr(server, "DAY_CHECKS", 2)
    seen = fake_checks(monkeypatch)
    assert get("/api/diagnose", {"url": "https://one.example.com/mcp"}).status_code == 200
    assert get("/api/diagnose", {"url": "https://two.example.com/mcp"}).status_code == 200
    assert get("/api/limits", {}).json()["fresh_checks"] == "closed"
    third = get("/api/diagnose", {"url": "https://three.example.com/mcp"})
    assert third.status_code == 503 and third.json()["closed"] is True and "fresh checks are used up" in third.json()["error"]
    rules.tick(3000)                                 # well past the ten minutes: still nothing fresh today
    stored = get("/api/diagnose", {"url": "https://one.example.com/mcp"})
    assert stored.status_code == 200 and stored.json()["cached"] is True
    assert "50 minutes ago" in stored.json()["stored"] and "used up" in stored.json()["stored"]
    assert len(seen) == 2

    rules.tick(86400)                                # the next day (UTC)
    assert get("/api/limits", {}).json()["fresh_checks"] == "open"
    assert get("/api/diagnose", {"url": "https://three.example.com/mcp"}).status_code == 200
    assert len(seen) == 3 and server._day[1] == 1


def test_after_the_end_date_nothing_fresh_starts(monkeypatch, rules):
    monkeypatch.setattr(server, "UNTIL", rules.wall + 100)
    seen = fake_checks(monkeypatch)
    asked = []

    async def find_live(need, limit):
        asked.append(need)
        return []
    monkeypatch.setattr(wellknown, "find_live", find_live)

    assert get("/api/diagnose", {"url": "https://one.example.com/mcp"}).status_code == 200
    rules.tick(200)
    late = get("/api/diagnose", {"url": "https://two.example.com/mcp"})
    assert late.status_code == 503 and "Live checks ended on" in late.json()["error"]
    kept = get("/api/diagnose", {"url": "https://one.example.com/mcp"})
    assert kept.status_code == 200 and kept.json()["cached"] is True and "Live checks ended" in kept.json()["stored"]
    search = get("/api/replacement", {"need": "weather for a city"})
    assert search.status_code == 503 and asked == []            # the index is not asked for candidates nobody could confirm
    limits = get("/api/limits", {}).json()
    assert limits["fresh_checks"] == "closed" and limits["until"].endswith("Z")
    assert len(seen) == 1


def test_every_fresh_check_writes_one_log_line(monkeypatch, rules, log_lines):
    fake_checks(monkeypatch)
    get("/api/diagnose", {"url": "https://tool.example.com/mcp"}, ip="203.0.113.77")
    get("/api/diagnose", {"url": "https://tool.example.com/mcp"}, ip="203.0.113.78")              # stored: no visit, no line
    get("/api/diagnose", {"url": "https://tool.example.com/x"}, ip="203.0.113.79")                # refused: no line
    lines = [line for line in log_lines if line.startswith("fresh check")]
    assert lines == ["fresh check: caller=203.0.113.77 target=https://tool.example.com/mcp"]


def test_the_log_line_names_the_caller_our_proxy_saw(monkeypatch):
    monkeypatch.setenv("CASEFILE_TRUST_PROXY", "1")

    def scope(peer, forwarded=None):
        headers = [(b"x-forwarded-for", forwarded.encode())] if forwarded else []
        return {"client": (peer, 1234), "headers": headers}
    assert server._address_of(scope("172.18.0.5", "9.9.9.9, 2001:db8::7")) == "2001:db8::7"       # the whole address, not the /64
    assert server._address_of(scope("172.18.0.5", "9.9.9.9, ::ffff:203.0.113.4")) == "203.0.113.4"
    assert server._address_of(scope("172.18.0.5", "x\nfresh check: caller=1.2.3.4")) == "unknown"  # never free text in the log
    assert server._address_of({"headers": []}) == "unknown"


def test_a_redirect_cannot_lead_a_check_to_a_host_that_was_just_checked(rules):
    import contextvars
    from casefile import checks
    from casefile.guard import parse_target
    assert checks.VISIT is server._visit
    server._take(parse_target("https://busy.example.net/mcp"))            # someone had this host checked a moment ago

    def one_check():
        server._take(parse_target("https://start.example.com/mcp"))
        assert server._visit(parse_target("https://start.example.com/login")) == ""       # its own host
        assert "a few minutes ago" in server._visit(parse_target("https://busy.example.net/mcp"))     # not twice in ten minutes
        assert server._visit(parse_target("https://free.example.org/mcp")) == ""          # free: it now counts as checked
        assert server._visit(parse_target("https://free.example.org/again")) == ""        # this same check may stay there
    contextvars.copy_context().run(one_check)

    with pytest.raises(server.HostWait):                                  # and nobody else gets a fresh check of it now
        server._take(parse_target("https://free.example.org/other"))
    rules.tick(601)
    server._take(parse_target("https://free.example.org/other"))


def test_two_callers_at_the_same_moment_get_one_check_between_them(monkeypatch, rules):
    async def go():
        release = asyncio.Event()

        async def wait(_url):
            await release.wait()
        seen = fake_checks(monkeypatch, wait)
        async with client("203.0.113.1") as a, client("203.0.113.2") as b:
            first = asyncio.ensure_future(a.get("/api/diagnose", params={"url": "https://tool.example.com/mcp"}))
            await asyncio.sleep(0.05)
            same = await b.get("/api/diagnose", params={"url": "https://tool.example.com/mcp"})
            assert same.status_code == 503 and "being checked right now" in same.json()["error"]
            other = await b.get("/api/diagnose", params={"url": "https://tool.example.com/other"})
            assert other.status_code == 429
            release.set()
            assert (await first).status_code == 200
            after = await b.get("/api/diagnose", params={"url": "https://tool.example.com/mcp"})
            assert after.status_code == 200 and after.json()["cached"] is True
        assert len(seen) == 1 and server._going == set()
    asyncio.run(go())


def test_a_check_that_fails_still_counts_for_its_host(monkeypatch, rules):
    async def boom(_url):
        raise RuntimeError("no")
    seen = fake_checks(monkeypatch, boom)
    assert get("/api/diagnose", {"url": "https://tool.example.com/mcp"}).status_code == 502
    assert get("/api/diagnose", {"url": "https://tool.example.com/mcp"}).status_code == 429      # it was contacted: not again so soon
    assert len(seen) == 1 and server._going == set()


def test_a_refused_check_does_not_use_up_the_host(monkeypatch, rules):
    monkeypatch.setattr(server, "_check_limit", RateLimiter(per_key=1, global_limit=60))
    seen = fake_checks(monkeypatch)
    assert get("/api/diagnose", {"url": "https://one.example.com/mcp"}, ip="203.0.113.1").status_code == 200
    assert get("/api/diagnose", {"url": "https://two.example.com/mcp"}, ip="203.0.113.1").status_code == 429     # caller's minute is used up
    assert get("/api/diagnose", {"url": "https://two.example.com/mcp"}, ip="203.0.113.2").status_code == 200     # the host is still free
    assert len(seen) == 2 and server._day[1] == 2


def test_candidates_on_a_host_that_was_just_checked_are_not_contacted(monkeypatch, rules):
    from casefile.guard import parse_target
    seen = fake_checks(monkeypatch)
    server._take(parse_target("https://shared.example.com/someone-else/mcp"))
    got = asyncio.run(server._hello("https://shared.example.com/tool/mcp"))
    assert isinstance(got, str) and got.startswith("Not checked now") and seen == []
    assert server._hello_failed == {}                # a rule said "not now": that is not a failure of the candidate
    shown = asyncio.run(server._verify({"endpoint": "https://shared.example.com/tool/mcp", "handle": "tool"}))
    assert shown["verified"] is False and shown["verdict"] == "not_checked" and "contacted in the last 10 minutes" in shown["answer"]


def test_a_search_reuses_a_diagnosis_made_a_moment_ago(monkeypatch, rules):
    seen = fake_checks(monkeypatch)
    assert get("/api/diagnose", {"url": "https://tool.example.com/mcp"}).status_code == 200
    got = asyncio.run(server._hello("https://tool.example.com/mcp"))
    assert isinstance(got, dict) and got["verdict"] == "up" and len(seen) == 1


def test_an_agent_is_told_in_words_when_checks_are_closed(monkeypatch, rules):
    from mcp.server.mcpserver.exceptions import ToolError
    monkeypatch.setattr(server, "UNTIL", rules.wall - 1)
    fake_checks(monkeypatch)
    with pytest.raises(ToolError, match="Live checks ended on"):
        asyncio.run(server._for_agent(server.diagnose("https://tool.example.com/mcp")))
    with pytest.raises(ToolError, match="Live checks ended on"):
        asyncio.run(server._for_agent(server.find_replacement("weather for a city")))


@pytest.mark.parametrize("text, ok", [("2026-12-20T00:00:00Z", True), ("2026-12-20T00:00:00+00:00", True), ("2026-12-20", True),
                                      ("", None), ("soon", False), ("20/12/2026", False)])
def test_the_end_date_is_read_or_the_server_does_not_start(text, ok):
    if ok is False:
        with pytest.raises(ValueError):
            server._until(text)
    elif ok is None:
        assert server._until(text) is None
    else:
        assert server._until(text) == 1797724800.0              # midnight UTC, 20 December 2026


def test_the_page_can_read_the_rules_it_runs_under(rules):
    r = get("/api/limits", {})
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    assert r.json() == {"fresh_checks": "open", "closed_because": "", "host_gap_minutes": 10, "day_limit": 100000,
                        "caller_day_limit": 100000, "until": None, "user_agent": server.USER_AGENT}


def test_the_owner_of_a_checked_server_can_read_what_casefile_is(monkeypatch, rules):
    monkeypatch.setattr(server, "CONTACT", "abuse@example.org")
    r = get("/bot", {})
    assert r.status_code == 200 and "User-agent: Casefile" in r.text and "Disallow: /" in r.text
    assert "once every 10 minutes" in r.text and server.USER_AGENT in r.text
    assert 'href="mailto:abuse@example.org"' in r.text and "{{" not in r.text
    assert "<script" not in r.text and "default-src 'none'" in r.headers["content-security-policy"]


@pytest.mark.parametrize("contact", ['x"><script>alert(1)</script>@example.org', "javascript:alert(1)", "http://example.org/",
                                     "https://example.org/a b", "a@b", ""])
def test_a_contact_that_is_not_a_plain_address_shows_nothing(monkeypatch, contact):
    monkeypatch.setattr(server, "CONTACT", contact)
    assert server._contact_line() == ""
    assert "script>alert" not in get("/bot", {}).text


def test_the_main_page_says_checks_are_logged_and_how_to_stay_out():
    r = get("/", {})
    assert "Each fresh check is logged: the time, your address and the address you asked about." in r.text
    assert "User-agent: Casefile" in r.text and 'href="/bot"' in r.text


def test_an_address_on_a_network_we_stay_out_of_is_refused_before_anything_is_spent(monkeypatch, rules):
    from casefile import guard
    monkeypatch.setattr(guard, "STAY_OUT", guard.load_stay_out("93.184.216.0/24", ""))
    seen = fake_checks(monkeypatch)
    r = get("/api/diagnose", {"url": "https://93.184.216.34/mcp"})
    assert r.status_code == 400 and "stays out of" in r.json()["error"]
    assert seen == [] and server._day[1] == 0 and server._last == {}


def test_the_host_rule_reaches_into_a_running_check(monkeypatch, rules):
    """The real investigation, on a faked network: the tool redirects to another host."""
    from casefile import checks, netio
    from casefile.guard import parse_target
    calls = []

    async def dns_fast(host):
        return checks.result("dns", "ok", "resolves", [], "", {"addresses_v4": ["93.184.216.34"], "addresses_v6": [], "resolvers": {}})

    async def resolve(host):
        return ["93.184.216.34"], [], []

    async def fake_request(host, ip, scheme, path, **kw):
        calls.append(f"{host}{path}")
        if path == "/robots.txt":
            return netio.HttpResult(url=f"https://{host}{path}", ip=ip, status=404, at="t")
        if host.startswith("tool"):
            return netio.HttpResult(url=f"https://{host}{path}", ip=ip, status=307, at="t",
                                    headers={"location": "https://" + host.replace("tool", "new", 1) + "/mcp"})
        return netio.HttpResult(url=f"https://{host}{path}", ip=ip, status=200, at="t", headers={"content-type": "application/json"},
                                body_text='{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{},'
                                          '"serverInfo":{"name":"x","version":"1"}}}')
    monkeypatch.setattr(checks, "check_dns_fast", dns_fast)
    monkeypatch.setattr(checks, "resolve_addresses", resolve)
    monkeypatch.setattr(netio, "http_request_pinned", fake_request)

    server._take(parse_target("https://new.example.net/elsewhere"))      # someone had the redirect's target checked a moment ago
    stopped = asyncio.run(server._hello("https://tool.example.net/mcp"))
    assert stopped["cause"]["code"] == "redirect_wait" and stopped["verdict"] == "unknown"
    assert not any(c.startswith("new.example.net") for c in calls)       # the busy host got nothing, not even a robots.txt request

    followed = asyncio.run(server._hello("https://tool.example.org/mcp"))                # this one redirects to a free host
    assert followed["cause"]["code"] == "moved" and "new.example.org/mcp" in calls
    with pytest.raises(server.HostWait):                                 # which now counts as checked, for everyone
        server._take(parse_target("https://new.example.org/other"))


def test_no_id_is_used_twice_on_the_page():
    import collections
    import re
    page = (server.WEB / "index.html").read_text(encoding="utf-8")
    twice = [name for name, n in collections.Counter(re.findall(r'\bid="([^"]+)"', page)).items() if n > 1]
    assert twice == []                               # a second "rules" once sent the census list to the wrong place


def test_deep_can_be_switched_off_and_says_so(monkeypatch):
    asked = []

    async def fake(raw_target, include_regions=True, mode="site", fast=False, cache=None, hello_budget=None):
        asked.append(include_regions)
        return case_for(raw_target)
    monkeypatch.setattr(server, "investigate", fake)
    monkeypatch.setattr(server, "DEEP_OK", False)
    r = get("/api/diagnose", {"url": "https://tool.example.com/mcp", "deep": "1"})
    assert r.status_code == 200 and asked == [False]
    assert "does not run the other-regions test" in " ".join(r.json()["warnings"])


# ---------------------------------------------------------------- round 5 of the review

def test_a_check_is_sent_on_to_three_other_hosts_at_most_and_each_one_is_logged_and_counted(rules, log_lines):
    import contextvars
    from casefile.guard import parse_target

    def one_check():
        server._take(parse_target("https://start.example.com/mcp"))
        for i in range(3):
            assert server._visit(parse_target(f"https://hop{i}.example.net/x")) == ""
        assert "three other hosts" in server._visit(parse_target("https://hop3.example.net/x"))
        assert server._visit(parse_target("https://hop1.example.net/again")) == ""       # one it already went to
    contextvars.copy_context().run(one_check)
    lines = [line for line in log_lines if line.startswith("fresh check")]
    assert len(lines) == 4 and lines[0].endswith("target=https://start.example.com/mcp")
    assert lines[2] == "fresh check: caller=local target=https://hop1.example.net/x (a redirect led here)"
    assert server._day[1] == 4 and "hop3.example.net" not in server._last


def test_a_redirect_starts_no_fresh_check_past_the_day_or_the_share(monkeypatch, rules, log_lines):
    """Round 6: with a ceiling of 1 a redirecting check still counted 4."""
    import contextvars
    from casefile.guard import parse_target

    def one_check(limit):
        monkeypatch.setattr(server, limit, 1)
        server._take(parse_target(f"https://start-{limit.lower()}.example.com/mcp"))
        return server._visit(parse_target(f"https://hop-{limit.lower()}.example.net/x"))
    why = contextvars.copy_context().run(one_check, "CALLER_DAY")
    assert "share of today's fresh checks" in why
    assert server._day[1] == 1 and not any("hop-" in host for host in server._last)

    monkeypatch.setattr(server, "CALLER_DAY", 100000)
    server._day[1] = 0
    why = contextvars.copy_context().run(one_check, "DAY_CHECKS")
    assert "starts no fresh check right now" in why
    assert server._day[1] == 1 and not any("hop-" in host for host in server._last)
    assert not any("a redirect led here" in line for line in log_lines)


def test_one_caller_cannot_use_up_everyones_day(monkeypatch, rules):
    monkeypatch.setattr(server, "CALLER_DAY", 2)
    seen = fake_checks(monkeypatch)
    asked = []

    async def find_live(need, limit):
        asked.append(need)
        return []
    monkeypatch.setattr(wellknown, "find_live", find_live)
    me, you = "203.0.113.1", "203.0.113.2"
    assert get("/api/diagnose", {"url": "https://one.example.com/mcp"}, ip=me).status_code == 200
    assert get("/api/diagnose", {"url": "https://two.example.com/mcp"}, ip=me).status_code == 200
    third = get("/api/diagnose", {"url": "https://three.example.com/mcp"}, ip=me)
    assert third.status_code == 429 and "today's share of fresh checks (2 for one caller)" in third.json()["error"]
    assert third.headers["retry-after"] == "43200"               # the test clock stands at noon UTC
    assert get("/api/replacement", {"need": "weather for a city"}, ip=me).status_code == 429 and asked == []
    kept = get("/api/diagnose", {"url": "https://one.example.com/mcp"}, ip=me)
    assert kept.status_code == 200 and kept.json()["cached"] is True
    assert get("/api/limits", {}, ip=me).json()["fresh_checks"] == "closed"
    assert get("/api/limits", {}, ip=you).json()["fresh_checks"] == "open"
    assert get("/api/diagnose", {"url": "https://three.example.com/mcp"}, ip=you).status_code == 200     # nobody else is held up
    assert len(seen) == 3
    rules.tick(86400)
    assert get("/api/diagnose", {"url": "https://four.example.com/mcp"}, ip=me).status_code == 200       # a new day, a new share


def test_a_direct_question_gets_the_hello_a_search_made_a_moment_ago(monkeypatch, rules):
    seen = fake_checks(monkeypatch)
    assert isinstance(asyncio.run(server._hello("https://tool.example.com/mcp")), dict)
    r = get("/api/diagnose", {"url": "https://tool.example.com/mcp"})
    assert r.status_code == 200 and r.json()["cached"] is True and len(seen) == 1


def test_the_log_line_does_not_depend_on_how_the_server_is_started():
    import logging
    assert server.log.level == logging.INFO
    server._log_to_stderr()                                     # asking twice adds nothing
    assert sum(1 for h in server.log.handlers if getattr(h, "casefile", False)) == 1
    assert server.log.propagate is False                        # the MCP SDK's root handler would print each line again


def test_the_about_page_lists_everything_a_check_sends(monkeypatch):
    monkeypatch.setattr(server, "DEEP_OK", True)
    full = get("/bot", {}).text
    assert "a connection and a certificate check on ports 443 and 80" in full and "Globalping" in full and "{{" not in full
    assert "they ask for <code>/robots.txt</code>" in full              # what the probes ask for where robots.txt was never read
    monkeypatch.setattr(server.guard, "HTTPS_ONLY", True)
    assert "a connection and a certificate check on port 443," in get("/bot", {}).text
    monkeypatch.setattr(server, "DEEP_OK", False)
    assert "Globalping" not in get("/bot", {}).text
