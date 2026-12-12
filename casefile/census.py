"""Bulk run: diagnose many listed tool endpoints and write one compact line per endpoint.

    python -m casefile.census --in data/wellknown/agents.jsonl --out data/census/unavailable.jsonl --status unavailable

Polite by design: one request at a time per host, a cap on endpoints per host,
one resolver query and one MCP hello per endpoint unless something fails.
The run can be stopped and started again; finished endpoints are skipped.
"""

from __future__ import annotations

import argparse
import asyncio
import collections
import json
import random
import time
from urllib.parse import urlsplit

from . import checks
from .guard import TargetError
from .triage import investigate


def load(path: str, statuses: set[str]) -> list[dict]:
    rows, seen = [], set()
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            try:
                r = json.loads(line)
            except ValueError:
                continue
            ep = r.get("endpoint") or ""
            if r.get("status") not in statuses or not ep.startswith(("http://", "https://")):
                continue
            if "mcp" not in (r.get("protocols") or []) or ep in seen:
                continue
            seen.add(ep)
            rows.append(r)
    return rows


def host_of(ep: str) -> str:
    try:
        return (urlsplit(ep).hostname or "").lower()
    except ValueError:
        return ""


def compact(r: dict, case: dict) -> dict:
    layers = {l["layer"]: l for l in case["layers"]}
    fd = (layers.get("mcp") or {}).get("data") or {}
    cause = case["cause"]
    lead = layers.get(case["cause_layer"] or "mcp") or {}
    evidence = [f"{e['source']}: {e['observed']}"[:220] for l in case["layers"] for e in l["evidence"]][:14]
    return {
        "id": r.get("id"), "handle": r.get("handle"), "wk_status": r.get("status"), "endpoint": r.get("endpoint"),
        "host": case["host"], "verdict": case["verdict"], "cause_layer": case["cause_layer"],
        "code": cause["code"], "group": cause["group"], "label": cause["label"], "owner": cause["owner"],
        "takeover": cause["takeover"], "platform": cause["platform"], "platform_kind": cause["platform_kind"],
        "confidence": case["confidence"], "layers": {k: v["status"] for k, v in layers.items()},
        "headline": lead.get("headline", "")[:240], "http_status": fd.get("status"), "server": fd.get("server", ""),
        "provider": fd.get("provider", ""), "body_sample": (fd.get("body_sample") or "")[:500],
        "server_name": fd.get("server_name", ""), "moved_to": fd.get("moved_to", ""),
        "robots": ((layers.get("robots") or {}).get("data") or {}).get("state", ""),
        "robots_rule": ((layers.get("robots") or {}).get("data") or {}).get("rule", ""),
        "robots_kind": ((layers.get("robots") or {}).get("data") or {}).get("rule_kind", ""),
        "robots_agent": ((layers.get("robots") or {}).get("data") or {}).get("rule_agent", ""),
        "evidence": evidence, "took_ms": case["took_ms"], "at": case["checked_at"],
    }


async def run(args: argparse.Namespace) -> None:
    rows = load(args.inp, set(args.status.split(",")))
    done: set[str] = set()
    try:
        with open(args.out, encoding="utf-8") as fh:
            for line in fh:
                try:
                    done.add(json.loads(line)["endpoint"])
                except (ValueError, KeyError):
                    pass
    except FileNotFoundError:
        pass
    random.Random(args.seed).shuffle(rows)
    todo = [r for r in rows if r["endpoint"] not in done]
    if args.limit:
        todo = todo[:max(0, args.limit - len(done))]
    print(f"listed={len(rows)} already_done={len(done)} to_check={len(todo)}", flush=True)

    # The cap counts real requests to a tool address. Reading robots.txt once per host and
    # then staying out costs the host nothing more, so those never hit the cap.
    hellos: collections.Counter = collections.Counter()

    def hello_budget(host: str) -> bool:
        hellos[host] += 1
        return hellos[host] <= args.per_host_cap

    cache: dict = {}
    locks: dict[str, asyncio.Lock] = collections.defaultdict(asyncio.Lock)
    sem = asyncio.Semaphore(args.concurrency)
    tally: collections.Counter = collections.Counter()
    started = time.monotonic()
    n = 0
    out = open(args.out, "a", encoding="utf-8")

    async def one(r: dict) -> None:
        nonlocal n
        ep = r["endpoint"]
        async with locks[host_of(ep)]:
            async with sem:
                try:
                    case = await asyncio.wait_for(
                        investigate(ep, include_regions=False, mode="mcp", fast=True, cache=cache,
                                    hello_budget=hello_budget), 120)
                    rec = compact(r, case)
                except TargetError as exc:
                    bad = "host name is not valid" in str(exc) or "no host name" in str(exc)
                    code = "bad_listing" if bad else "not_checked"
                    rec = {"id": r.get("id"), "handle": r.get("handle"), "wk_status": r.get("status"), "endpoint": ep,
                           "host": host_of(ep), "verdict": "down" if bad else "not_checked", "code": code, "group": code,
                           "label": "The listed address is not a real address" if bad else f"Not checked: {exc}",
                           "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
                except Exception as exc:  # one bad endpoint must not stop the run
                    rec = {"id": r.get("id"), "handle": r.get("handle"), "wk_status": r.get("status"), "endpoint": ep,
                           "host": host_of(ep), "verdict": "error", "code": "checker_error", "group": "checker_error",
                           "label": f"Checker error: {type(exc).__name__}: {str(exc)[:120]}",
                           "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
            await asyncio.sleep(args.host_gap)
        out.write(json.dumps(rec, ensure_ascii=False) + "\n")
        out.flush()
        tally[rec["group"]] += 1
        n += 1
        if n % args.report_every == 0:
            rate = n / max(1.0, time.monotonic() - started)
            print(f"{n}/{len(todo)} {rate:.1f}/s " + " ".join(f"{k}={v}" for k, v in tally.most_common()), flush=True)

    await asyncio.gather(*(one(r) for r in todo))
    out.close()
    print(f"DONE {n} in {int(time.monotonic() - started)}s " + " ".join(f"{k}={v}" for k, v in tally.most_common()), flush=True)


def main() -> None:
    ap = argparse.ArgumentParser(description="Diagnose many listed MCP endpoints.")
    ap.add_argument("--in", dest="inp", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--status", default="unavailable", help="comma list of Wellknown statuses to include")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--seed", type=int, default=48)
    ap.add_argument("--concurrency", type=int, default=30)
    ap.add_argument("--per-host-cap", type=int, default=25)
    ap.add_argument("--host-gap", type=float, default=0.3)
    ap.add_argument("--report-every", type=int, default=250)
    ap.add_argument("--no-name-servers", action="store_true",
                    help="ask only the three public resolvers, never a domain's own name servers (many domains share them)")
    args = ap.parse_args()
    if args.no_name_servers:
        checks.ASK_NAME_SERVERS = False
    asyncio.run(run(args))


if __name__ == "__main__":
    main()
