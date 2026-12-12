"""Run fast-mode diagnoses on several addresses at once and print one line each."""
import asyncio, sys
from casefile.triage import investigate
from casefile.guard import TargetError

async def one(u, fast):
    try:
        c = await asyncio.wait_for(investigate(u, include_regions=False, mode="mcp", fast=fast), 90)
        return f"{c['verdict']:10} {c['cause']['code']:22} {c['cause']['group']:12} {c['took_ms']:>6}ms  {u}\n      {c['summary'][:170]}"
    except TargetError as e:
        return f"{'refused':10} {'-':22} {'-':12} {'':>6}    {u}\n      {e}"
    except Exception as e:
        return f"{'error':10} {type(e).__name__:22} {'':12} {'':>6}    {u}"

async def main():
    fast = "--full" not in sys.argv
    urls = [a for a in sys.argv[1:] if not a.startswith("--")]
    for line in await asyncio.gather(*(one(u, fast) for u in urls)):
        print(line)
asyncio.run(main())
