"""Replay the evaluation: known faults in, named causes out.

    python -m evals.run                                  # public known faults and healthy controls
    python -m evals.run --lab https://your-casefile-host # also the 20 faults planted in the fault lab

Three things are measured, and the misses are printed by name:
  1. Known faults. Each address is broken in one way we know in advance.
     Casefile is right only when it names that exact cause.
  2. Healthy controls. Well-known tools that work. A "down" here is a false alarm.
  3. The baseline. One plain request, the way a simple health check does it:
     2xx means up, anything else means down, and the cause is whatever the
     error text says. It is scored on the easier question only (the right
     family of cause), because it cannot name more than that.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import ssl
import sys
import time
from pathlib import Path

import httpx

from casefile import USER_AGENT, checks, lab
from casefile.causes import CAUSES
from casefile.guard import TargetError
from casefile.triage import investigate

HERE = Path(__file__).parent
STATE = {"alive": "up", "kept_out": "closed", "moved": "moved"}


def state_of(code: str) -> str:
    return STATE.get(CAUSES.get(code, ("unclear",))[0], "down")


async def casefile_says(address: str) -> dict:
    try:
        case = await asyncio.wait_for(investigate(address, include_regions=False, mode="mcp", fast=True), 90)
    except TargetError as exc:
        return {"code": "refused", "state": "down", "summary": str(exc), "robots": "", "took_ms": 0}
    robots = next((l for l in case["layers"] if l["layer"] == "robots"), {})
    return {"code": case["cause"]["code"], "state": state_of(case["cause"]["code"]), "summary": case["summary"][:200],
            "who": case["who_fixes_it"], "robots": (robots.get("data") or {}).get("state", ""), "took_ms": case["took_ms"]}


async def plain_check(address: str) -> dict:
    """The baseline: what a simple health check sees. Returns its up/down call and the family of cause it implies."""
    try:
        async with httpx.AsyncClient(timeout=12, follow_redirects=True, headers={"User-Agent": USER_AGENT}) as c:
            r = await c.post(address, content=checks.MCP_INIT, headers=checks.MCP_HEADERS)
        if r.status_code < 300:
            return {"state": "up", "family": "alive", "saw": f"HTTP {r.status_code}"}
        family = {401: "alive", 402: "alive", 429: "alive", 403: "blocked", 404: "tool_gone", 405: "tool_gone",
                  410: "tool_gone"}.get(r.status_code, "server_error" if r.status_code >= 500 else "unclear")
        return {"state": "down", "family": family, "saw": f"HTTP {r.status_code}"}
    except httpx.ConnectTimeout:
        return {"state": "down", "family": "no_answer", "saw": "connect timeout"}
    except httpx.TimeoutException:
        return {"state": "down", "family": "hangs", "saw": "read timeout"}
    except httpx.ConnectError as exc:
        text = str(exc).lower()
        if isinstance(exc.__cause__, ssl.SSLError) or "certificate" in text or "ssl" in text:
            return {"state": "down", "family": "certificate", "saw": "TLS error"}
        if "name or service" in text or "nodename" in text or "getaddrinfo" in text or "resolution" in text:
            return {"state": "down", "family": "dns", "saw": "name does not resolve"}
        return {"state": "down", "family": "no_answer", "saw": "connection failed"}
    except Exception as exc:
        return {"state": "down", "family": "unclear", "saw": type(exc).__name__}


def family_right(family: str, expect: list[str]) -> bool:
    groups = {CAUSES[c][0] for c in expect}
    if family == "dns":
        return bool(groups & {"name_gone", "dns_broken"})
    return family in groups


async def run(lab_base: str, with_baseline: bool) -> dict:
    key = json.loads((HERE / "answer_key.json").read_text(encoding="utf-8"))
    faults = [dict(f, kind="known fault") for f in key["known_faults"]]
    if lab_base:
        for name, (code, words) in lab.FAULTS.items():
            tail = "sse" if name == "sse-only" else "mcp"
            faults.append({"id": "lab-" + name, "address": f"{lab_base.rstrip('/')}/lab/{name}/{tail}",
                           "expect": [code], "planted": words, "kind": "planted in the lab"})
    controls = key["healthy_controls"]
    gate = asyncio.Semaphore(8)

    async def do_fault(f: dict) -> dict:
        async with gate:
            ours = await casefile_says(f["address"])
            base = await plain_check(f["address"]) if with_baseline and ours["robots"] != "disallow" or \
                (with_baseline and f["kind"] == "planted in the lab") else None
        expect_state = state_of(f["expect"][0])
        out = dict(f, got=ours["code"], right=ours["code"] in f["expect"], state_right=ours["state"] == expect_state,
                   summary=ours["summary"], who=ours.get("who", ""), took_ms=ours["took_ms"])
        if base:
            out.update(baseline_saw=base["saw"], baseline_state_right=base["state"] == expect_state,
                       baseline_family_right=family_right(base["family"], f["expect"]))
        return out

    async def do_control(c: dict) -> dict:
        async with gate:
            ours = await casefile_says(c["address"])
        return dict(c, got=ours["code"], state=ours["state"], false_alarm=ours["state"] == "down", summary=ours["summary"])

    started = time.time()
    fault_rows, control_rows = await asyncio.gather(asyncio.gather(*map(do_fault, faults)),
                                                    asyncio.gather(*map(do_control, controls)))
    based = [r for r in fault_rows if "baseline_saw" in r]
    return {
        "ran_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started)), "seconds": round(time.time() - started, 1),
        "lab": lab_base or None,
        "faults": {"total": len(fault_rows), "cause_right": sum(r["right"] for r in fault_rows),
                   "up_or_down_right": sum(r["state_right"] for r in fault_rows),
                   "missed": [{"id": r["id"], "expected": r["expect"], "got": r["got"]} for r in fault_rows if not r["right"]]},
        "controls": {"total": len(control_rows), "false_alarms": sum(r["false_alarm"] for r in control_rows),
                     "closed_by_robots": sum(r["state"] == "closed" for r in control_rows),
                     "named": [{"id": r["id"], "got": r["got"]} for r in control_rows if r["false_alarm"]]},
        "baseline": {"total": len(based), "up_or_down_right": sum(r["baseline_state_right"] for r in based),
                     "cause_family_right": sum(r["baseline_family_right"] for r in based),
                     "casefile_cause_right_on_same": sum(r["right"] for r in based)} if with_baseline else None,
        "rows": fault_rows, "control_rows": control_rows,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Replay Casefile's evaluation.")
    ap.add_argument("--lab", default="", help="public address of a running Casefile server, to include the fault lab")
    ap.add_argument("--no-baseline", action="store_true")
    ap.add_argument("--out", default=str(HERE / "results.json"))
    a = ap.parse_args()
    res = asyncio.run(run(a.lab, not a.no_baseline))
    Path(a.out).write_text(json.dumps(res, indent=1), encoding="utf-8")

    print(f"{'':4}{'case':28}{'expected':22}{'Casefile said':22}{'plain check saw'}")
    for r in res["rows"]:
        print(f"{'ok' if r['right'] else 'NO':4}{r['id'][:27]:28}{r['expect'][0][:21]:22}{r['got'][:21]:22}{r.get('baseline_saw', '-')}")
    print()
    for r in res["control_rows"]:
        print(f"{'NO' if r['false_alarm'] else 'ok':4}{('control: ' + r['id'])[:27]:28}{'not down':22}{r['got'][:21]:22}")
    f, c, b = res["faults"], res["controls"], res["baseline"]
    print()
    print(f"Known faults: Casefile named the exact cause in {f['cause_right']} of {f['total']} "
          f"(up or down right in {f['up_or_down_right']} of {f['total']}).")
    for m in f["missed"]:
        print(f"  missed {m['id']}: expected {m['expected'][0]}, said {m['got']}")
    print(f"Healthy controls: {c['false_alarms']} false alarms in {c['total']} "
          f"({c['closed_by_robots']} are closed to checks by robots.txt, which is not 'down').")
    if b:
        print(f"Plain check on the same {b['total']} faults: up or down right in {b['up_or_down_right']}, "
              f"right family of cause in {b['cause_family_right']}. It names no owner and no fix.")
    sys.exit(0 if not f["missed"] and not c["false_alarms"] else 1)


if __name__ == "__main__":
    main()
