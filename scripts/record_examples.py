"""Record a few real cases for the page, so it has something to show the moment it opens
and still works if a live check cannot run. Writes casefile/web/examples.json."""
import asyncio, json
from pathlib import Path
from casefile import server

EXAMPLES = [
    ("Linear's tool, listed as unavailable", "listing", "linear-mcp"),
    ("Sentry's tool, listed as unavailable", "listing", "sentry-mcp"),
    ("An expired certificate", "url", "https://expired.badssl.com/mcp"),
    ("A tunnel that closed", "url", "https://casefile-eval-closed-tunnel.trycloudflare.com/mcp"),
    ("An app that was deleted", "url", "https://casefile-eval-no-such-app.vercel.app/mcp"),
    ("A tool that works", "url", "https://wellknown.network/mcp"),
]

async def main():
    out = []
    for title, kind, value in EXAMPLES:
        if kind == "listing":
            r = await server.diagnose_listing(value)
            out.append({"title": title, "address": value, "case": server.public(r["case"]),
                        "listing": r["listing"], "comparison": r["comparison"]})
        else:
            out.append({"title": title, "address": value, "case": server.public(await server.diagnose(value))})
        c = out[-1]["case"]
        print(f"{title:40} {c['verdict']:10} {c['cause']['code']}")
    Path("casefile/web/examples.json").write_text(json.dumps(out, ensure_ascii=False), encoding="utf-8")
    print("bytes", Path("casefile/web/examples.json").stat().st_size)

asyncio.run(main())
