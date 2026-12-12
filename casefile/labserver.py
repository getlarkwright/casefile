"""The fault lab on its own: the 20 planted faults and nothing else.

For a host that should only receive checks and never send any. This module
imports no checker code and makes no outbound request, so the box it runs in
can have its outbound network turned off.

    HOST=0.0.0.0 PORT=8080 python -m casefile.labserver

CASEFILE_CHECKER, if set to an https address, is the full Casefile page; the
front page links to it.
"""

from __future__ import annotations

import html
import os
import re

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, PlainTextResponse
from starlette.routing import Mount, Route

from casefile import connection_cap, lab, raise_open_file_limit

ROBOTS_TXT = lab.ROBOTS_TXT          # the same rules the full server publishes

_PLAIN_HTTPS = re.compile(r"https://[A-Za-z0-9.-]{1,200}(?::\d{1,5})?/?")

PAGE_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "public, max-age=300",
}


def checker_link(value: str) -> str:
    """The checker's address, only if it is a plain https address. Anything else is dropped."""
    value = (value or "").strip()
    return value if _PLAIN_HTTPS.fullmatch(value) else ""


def front_page(checker: str = "") -> str:
    rows = "\n".join(
        f"<tr><th><code>/lab/{html.escape(name)}/mcp</code></th><td>{html.escape(words)}</td></tr>"
        for name, (_code, words) in lab.FAULTS.items())
    link = checker_link(checker)
    where = (f'<p>The checker and its results are at <a href="{html.escape(link, quote=True)}">{html.escape(link)}</a>.</p>'
             if link else "")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Casefile fault lab</title>
<style>
body {{ font: 17px/1.55 system-ui, sans-serif; color: #0F2238; background: #EDF1F4; margin: 0; padding: 32px 22px; }}
main {{ max-width: 760px; margin: 0 auto; }}
h1 {{ font: 700 30px/1.15 Georgia, serif; margin: 0 0 12px; }}
table {{ border-collapse: collapse; width: 100%; background: #fff; }}
th, td {{ text-align: left; vertical-align: top; padding: 8px 12px; border-top: 1px solid #C4CEDA; font-weight: 400; }}
code {{ font: 14px ui-monospace, monospace; }}
a {{ color: #1763BD; }}
</style></head><body><main>
<h1>Casefile fault lab</h1>
<p>{len(lab.FAULTS)} tool addresses that are broken on purpose, each in one known way. Casefile's tests point the
checker at them and see if it names the fault that was planted.</p>
<p>This server only answers. It sends no requests of its own.</p>
{where}
<table>
{rows}
</table>
</main></body></html>
"""


async def page(_request: Request) -> HTMLResponse:
    return HTMLResponse(front_page(os.environ.get("CASEFILE_CHECKER", "")), headers=PAGE_HEADERS)


async def healthz(_request: Request) -> PlainTextResponse:
    return PlainTextResponse("ok")


async def robots_txt(_request: Request) -> PlainTextResponse:
    return PlainTextResponse(ROBOTS_TXT)


app = Starlette(routes=[
    Route("/", page),
    Route("/healthz", healthz),
    Route("/robots.txt", robots_txt),
    Mount("/lab", app=lab.app),
])


def main() -> None:
    import uvicorn

    cap = connection_cap(raise_open_file_limit(), spare=100)    # the lab opens no sockets of its own
    uvicorn.run(app, host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "8080")),
                log_level="info", proxy_headers=False, server_header=False,
                limit_concurrency=cap, timeout_keep_alive=5)


if __name__ == "__main__":
    main()
