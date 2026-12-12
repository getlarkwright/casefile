"""The fault lab served on its own: it answers checks and can do nothing else. No network."""
import asyncio
import subprocess
import sys

import httpx

from casefile import lab, labserver, server

HELLO = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}


def ask(app, method: str, path: str, **kw) -> httpx.Response:
    async def go():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://lab.test") as c:
            return await c.request(method, path, **kw)
    return asyncio.run(go())


def test_front_page_lists_every_planted_fault():
    r = ask(labserver.app, "GET", "/")
    assert r.status_code == 200 and "broken on purpose" in r.text
    for name in lab.FAULTS:
        assert f"/lab/{name}/mcp" in r.text
    assert "default-src 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "<script" not in r.text.lower()


def test_the_lab_answers_the_same_as_inside_the_full_server():
    assert ask(labserver.app, "POST", "/lab/ok/mcp", json=HELLO).json()["result"]["serverInfo"]["name"] == "casefile-fault-lab"
    assert ask(labserver.app, "POST", "/lab/crash/mcp", json=HELLO).status_code == 500
    assert ask(labserver.app, "POST", "/lab/gone/mcp", json=HELLO).status_code == 404
    moved = ask(labserver.app, "POST", "/lab/moved/mcp", json=HELLO)
    assert moved.status_code == 308 and moved.headers["location"] == "/lab/ok/mcp"
    assert len(ask(labserver.app, "GET", "/lab/").json()["faults"]) == len(lab.FAULTS) == 20
    assert ask(labserver.app, "POST", "/lab/no-such-fault/mcp", json=HELLO).status_code == 404


def test_robots_txt_matches_the_full_server():
    own = ask(labserver.app, "GET", "/robots.txt")
    full = ask(server.app, "GET", "/robots.txt")
    assert own.status_code == 200 and own.text == full.text
    assert "Disallow: /lab/kept-out/" in own.text


def test_there_is_no_checker_here():
    assert ask(labserver.app, "GET", "/api/diagnose", params={"url": "https://example.com/mcp"}).status_code == 404
    assert ask(labserver.app, "GET", "/api/replacement", params={"need": "weather"}).status_code == 404
    assert ask(labserver.app, "GET", "/api/summary").status_code == 404
    assert ask(labserver.app, "GET", "/data/summary.json").status_code == 404
    assert ask(labserver.app, "POST", "/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).status_code in (404, 405)
    assert ask(labserver.app, "GET", "/healthz").text == "ok"


def test_it_loads_no_code_that_can_reach_out():
    code = ("import sys, casefile.labserver; "
            "bad = sorted(m for m in sys.modules if m.split('.')[0] in ('httpx', 'dns', 'mcp', 'socket_never') "
            "or m in ('casefile.checks', 'casefile.netio', 'casefile.triage', 'casefile.server', 'casefile.wellknown', 'casefile.guard')); "
            "print(','.join(bad))")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == ""


def test_checker_link_takes_only_a_plain_https_address():
    assert labserver.checker_link(" https://casefile.example.org/ ") == "https://casefile.example.org/"
    assert labserver.checker_link("https://casefile.example.org:8443") == "https://casefile.example.org:8443"
    for bad in ("", "http://casefile.example.org", "javascript:alert(1)", 'https://a.example/"><script>alert(1)</script>',
                "https://a.example/path?x=1", "https://user@a.example/", "//a.example"):
        assert labserver.checker_link(bad) == ""
    page = labserver.front_page('https://a.example/"><script>alert(1)</script>')
    assert "<script" not in page and "a.example" not in page
    assert 'href="https://casefile.example.org/"' in labserver.front_page("https://casefile.example.org/")
