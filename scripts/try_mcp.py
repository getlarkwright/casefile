"""Diagnose a few MCP endpoints and print the short form."""
import asyncio, sys
from casefile.triage import investigate

async def main():
    fast = "--fast" in sys.argv
    for t in [a for a in sys.argv[1:] if not a.startswith("--")]:
        try:
            c = await investigate(t, include_regions=False, mode="mcp", fast=fast)
        except Exception as e:
            print("ERROR", t, type(e).__name__, e); continue
        k = c["cause"]
        print(f"== {t}\n   {c['verdict']} | {k['code']} | {k['group']} | conf {c['confidence']} | {c['took_ms']} ms | platform {k['platform'] or '-'} | takeover {k['takeover'] or '-'}")
        print("   " + c["summary"][:300])
        if c["who_fixes_it"]: print("   WHO: " + c["who_fixes_it"][:160])
        print("   " + " ".join(f"{l['layer']}={l['status']}" for l in c["layers"]))
asyncio.run(main())
