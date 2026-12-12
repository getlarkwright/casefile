"""The fault lab: tool addresses that are broken on purpose, each in one known way.

The evaluation points Casefile at these and checks that it names the fault that
was planted. Every address answers the same way every time, so a run can be
replayed. Nothing here does any work or reaches out anywhere.

    /lab/<fault>/mcp

FAULTS maps each planted fault to the cause code Casefile should report.
"""

from __future__ import annotations

import asyncio
import json

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response, StreamingResponse
from starlette.routing import Route

# fault name -> (expected cause code, what was planted, in plain words)
FAULTS: dict[str, tuple[str, str]] = {
    "ok": ("alive", "A healthy tool. The control: nothing is wrong."),
    "slow": ("alive", "A healthy tool that takes five seconds to answer. Slow is not down."),
    "auth": ("alive_auth", "A healthy tool that asks for credentials (HTTP 401)."),
    "paywall": ("alive_paywall", "A healthy tool that asks for payment first (HTTP 402)."),
    "rate-limited": ("alive_rate_limited", "A healthy tool that rate-limits the caller (HTTP 429)."),
    "rpc-error": ("alive_rpc_error", "An MCP server that answers the hello with a protocol error."),
    "sse-only": ("alive_sse", "A tool that only speaks the older event-stream transport."),
    "gone": ("endpoint_gone", "The server is up but the tool's address returns 404."),
    "gone-for-good": ("endpoint_gone", "The server says the tool was removed for good (HTTP 410)."),
    "not-a-tool": ("not_mcp", "A web page answers at the tool's address."),
    "plain-api": ("not_mcp", "An ordinary JSON API answers with its own error object. It is not an MCP server."),
    "wrong-method": ("not_mcp", "The address does not accept the hello at all (HTTP 405)."),
    "crash": ("server_error", "The tool crashes on every request (HTTP 500)."),
    "overloaded": ("server_error", "The tool is up but refuses work (HTTP 503)."),
    "bad-gateway": ("server_error", "A proxy in front cannot reach the tool (HTTP 502)."),
    "hang": ("hang", "The tool accepts the connection and then never replies."),
    "forbidden": ("forbidden", "The server refuses the caller outright (HTTP 403)."),
    "moved": ("moved", "The tool moved. The listed address only redirects to the new one."),
    "moved-to-nowhere": ("redirect_dead", "The listed address redirects to a place that is gone."),
    "kept-out": ("robots_closed", "A healthy tool whose robots.txt tells checkers to stay out."),
}

# Published by any server that hosts the lab: everything open except the one planted "kept out" address.
ROBOTS_TXT = "User-agent: *\nAllow: /\nDisallow: /lab/kept-out/\n"

_HANGING = asyncio.Semaphore(12)          # never let planted hangs pile up
_SLOW = asyncio.Semaphore(40)             # ... nor the planted slow answers


def _hello_ok() -> JSONResponse:
    return JSONResponse({"jsonrpc": "2.0", "id": 1, "result": {
        "protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
        "serverInfo": {"name": "casefile-fault-lab", "version": "1"}}})


async def fault(request: Request) -> Response:
    name = request.path_params["fault"]
    tail = request.path_params.get("tail", "mcp")
    post = request.method == "POST"

    if name not in FAULTS:
        return PlainTextResponse("No such planted fault.", 404)
    if name in ("ok", "kept-out"):
        return _hello_ok() if post else PlainTextResponse("Method Not Allowed", 405)
    if name == "slow":
        if _SLOW.locked():
            return PlainTextResponse("Too many planted slow answers in flight.", 503)
        async with _SLOW:
            await asyncio.sleep(5)
        return _hello_ok() if post else PlainTextResponse("Method Not Allowed", 405)
    if name == "auth":
        return JSONResponse({"error": "unauthorized"}, 401, headers={"WWW-Authenticate": 'Bearer realm="lab"'})
    if name == "paywall":
        return JSONResponse({"error": "payment required"}, 402)
    if name == "rate-limited":
        return JSONResponse({"error": "slow down"}, 429, headers={"Retry-After": "30"})
    if name == "rpc-error":
        return JSONResponse({"jsonrpc": "2.0", "id": 1, "error": {"code": -32600, "message": "Unsupported protocol version"}}, 400)
    if name == "sse-only":
        if post:
            return PlainTextResponse("Method Not Allowed", 405)

        async def stream():
            yield b"event: endpoint\ndata: /lab/sse-only/messages?session=lab\n\n"
            await asyncio.sleep(2)

        return StreamingResponse(stream(), media_type="text/event-stream", headers={"Cache-Control": "no-store"})
    if name == "gone":
        return JSONResponse({"detail": "Not Found"}, 404)
    if name == "gone-for-good":
        return PlainTextResponse("This tool was removed.", 410)
    if name == "not-a-tool":
        return HTMLResponse("<!doctype html><title>Welcome</title><h1>Welcome to our site</h1><p>Nothing to see here.</p>")
    if name == "plain-api":
        return JSONResponse({"error": "unknown route", "docs": "/docs"})
    if name == "wrong-method":
        return PlainTextResponse("Method Not Allowed", 405, headers={"Allow": "GET"}) if post \
            else HTMLResponse("<!doctype html><title>Docs</title><p>Read the docs.</p>")
    if name == "crash":
        return PlainTextResponse("Internal Server Error", 500)
    if name == "overloaded":
        return PlainTextResponse("Service Unavailable", 503, headers={"Retry-After": "120"})
    if name == "bad-gateway":
        return HTMLResponse("<html><head><title>502 Bad Gateway</title></head><body><center><h1>502 Bad Gateway</h1></center></body></html>", 502)
    if name == "hang":
        if _HANGING.locked():
            return PlainTextResponse("Too many planted hangs in flight.", 503)
        async with _HANGING:
            await asyncio.sleep(40)
        return PlainTextResponse("", 204)
    if name == "forbidden":
        return PlainTextResponse("Forbidden", 403)
    if name == "moved":
        return RedirectResponse(f"/lab/ok/{tail}", 308)
    if name == "moved-to-nowhere":
        return RedirectResponse(f"/lab/gone/{tail}", 308)
    return PlainTextResponse("No such planted fault.", 404)


async def index(_request: Request) -> JSONResponse:
    return JSONResponse({"faults": {k: {"expect": v[0], "planted": v[1], "address": f"/lab/{k}/mcp"} for k, v in FAULTS.items()}},
                        headers={"Cache-Control": "public, max-age=300"})


app = Starlette(routes=[
    Route("/", index),
    Route("/{fault}/{tail}", fault, methods=["GET", "POST"]),
])


def describe() -> str:
    return json.dumps({k: v[0] for k, v in FAULTS.items()}, indent=1)
