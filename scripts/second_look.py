"""Look again at every tool the first run called broken, some hours later.

A failure seen once from one place can be a bad minute. This runs the same checks a second
time on the broken ones only, and counts how many are still broken, and for the same reason.

    PYTHONPATH=. python scripts/second_look.py            # run, then summarize
    PYTHONPATH=. python scripts/second_look.py --summary  # only rebuild the summary

Same manners as the first run (one request at a time per host, robots.txt first). It does not
ask any domain's own name servers: the three public resolvers decide, as they did the first time.
"""

from __future__ import annotations

import argparse
import asyncio
import collections
import json
import random
from datetime import datetime, timezone
from pathlib import Path

from casefile import census, checks, stats

D = Path("data/census")
FIRST, INPUT, OUT, SUMMARY = D / "unavailable.jsonl", D / "second_look_all.in.jsonl", D / "second_look_all.jsonl", D / "second_look_all.json"


def bucket(r: dict) -> str:
    return stats.BUCKET_OF.get(r.get("group"), "broken")


def read(path: Path) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def first_broken() -> dict[str, dict]:
    """The first run's broken records, by listed address. One record per address."""
    rows = read(FIRST)
    broken: dict[str, dict] = {}
    for r in rows:
        if bucket(r) == "broken":
            assert r["endpoint"] not in broken, f"listed twice in the first run: {r['endpoint']}"
            broken[r["endpoint"]] = r
    return broken


def when(text: str) -> datetime | None:
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(timezone.utc)
    except (ValueError, AttributeError):
        return None


def summarize() -> dict:
    before = first_broken()
    after = {r["endpoint"]: r for r in read(OUT)}
    seen = [ep for ep in before if ep in after]
    C = collections.Counter
    moved_to = C()
    by_group = collections.defaultdict(C)
    gaps = []
    for ep in seen:
        a, b = before[ep], after[ep]
        now = bucket(b)
        by_group[a["group"]]["looked"] += 1
        if now == "broken":
            by_group[a["group"]]["still_broken"] += 1
            if b.get("group") == a.get("group"):
                by_group[a["group"]]["same_group"] += 1
            if b.get("code") == a.get("code"):
                by_group[a["group"]]["same_code"] += 1
        else:
            moved_to[now] += 1
            by_group[a["group"]]["now_" + now] += 1
        t1, t2 = when(a.get("at", "")), when(b.get("at", ""))
        if t1 and t2:
            gaps.append((t2 - t1).total_seconds() / 3600)
    total = C()
    for counts in by_group.values():
        total.update(counts)
    gaps.sort()
    out = {
        "first_run_broken": len(before), "looked": len(seen), "not_looked": len(before) - len(seen),
        "still_broken": total["still_broken"], "same_group": total["same_group"], "same_code": total["same_code"],
        "now_answers": moved_to["answers"], "now_closed": moved_to["kept_out"], "now_not_checked": moved_to["not_checked"],
        "hours_between": {"shortest": round(gaps[0], 1), "middle": round(gaps[len(gaps) // 2], 1), "longest": round(gaps[-1], 1)} if gaps else {},
        "by_first_group": {g: dict(c) for g, c in sorted(by_group.items(), key=lambda kv: -kv[1]["looked"])},
        "asked_name_servers": False,
    }
    SUMMARY.write_text(json.dumps(out, indent=1), encoding="utf-8")
    return out


def sample(n: int) -> int:
    """A sample of the tools that were broken both times, spread over the kinds of failure,
    for a run from another network. Addresses that are not real addresses are left out."""
    before = first_broken()
    after = {r["endpoint"]: r for r in read(OUT)}
    twice = [r for ep, r in before.items() if ep in after and bucket(after[ep]) == "broken" and r["group"] != "bad_listing"]
    groups = collections.defaultdict(list)
    for r in twice:
        groups[r["group"]].append(r)
    rng, picked = random.Random(48), []
    for g, rows in sorted(groups.items()):
        rng.shuffle(rows)
        picked += rows[:max(5, round(n * len(rows) / len(twice)))]
    with open(D / "vantage_sample.in.jsonl", "w", encoding="utf-8") as fh:
        for r in picked:
            fh.write(json.dumps({"id": r.get("id"), "handle": r.get("handle"), "status": "unavailable",
                                 "endpoint": r["endpoint"], "protocols": ["mcp"], "first_group": r["group"], "first_code": r["code"]}) + "\n")
    print(f"sample: {len(picked)} of {len(twice)} broken both times -> {D / 'vantage_sample.in.jsonl'}",
          dict(collections.Counter(r["group"] for r in picked)))
    return len(picked)


def compare(path: str) -> dict:
    """Results of the same checks run from another network, set beside the first run."""
    before = first_broken()
    there = {r["endpoint"]: r for r in read(Path(path))}
    assert len(there) == len(read(Path(path))), "an address appears twice in the other network's results"
    C = collections.Counter
    total, by_group = C(), collections.defaultdict(C)
    for ep, b in there.items():
        a = before.get(ep)
        if a is None:
            total["not_in_first_run"] += 1
            continue
        g, now = a["group"], bucket(b)
        for c in (total, by_group[g]):
            c["looked"] += 1
            if now == "broken":
                c["still_broken"] += 1
                c["same_group"] += b.get("group") == a.get("group")
                c["same_code"] += b.get("code") == a.get("code")
            else:
                c["now_" + now] += 1
    out = {**dict(total), "by_first_group": {g: dict(c) for g, c in sorted(by_group.items(), key=lambda kv: -kv[1]["looked"])}}
    (D / "vantage_compare.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description="Second look at every tool the first run called broken.")
    ap.add_argument("--summary", action="store_true", help="only rebuild the summary from the finished run")
    ap.add_argument("--sample", type=int, default=0, help="also write a sample of this size for a run from another network")
    ap.add_argument("--compare", default="", help="results file from a run on another network: set it beside the first run")
    a = ap.parse_args()
    if a.sample:
        sample(a.sample)
        return
    if a.compare:
        print(json.dumps(compare(a.compare), indent=1))
        return
    if not a.summary:
        before = first_broken()
        with open(INPUT, "w", encoding="utf-8") as fh:
            for ep, r in before.items():
                fh.write(json.dumps({"id": r.get("id"), "handle": r.get("handle"), "status": "unavailable",
                                     "endpoint": ep, "protocols": ["mcp"]}) + "\n")
        print(f"first run called {len(before)} broken; looking again at all of them", flush=True)
        checks.ASK_NAME_SERVERS = False             # the public resolvers decide; no load on anyone's name servers
        asyncio.run(census.run(argparse.Namespace(
            inp=str(INPUT), out=str(OUT), status="unavailable", limit=0, seed=49,
            concurrency=30, per_host_cap=25, host_gap=0.3, report_every=500)))
    out = summarize()
    print(json.dumps({k: v for k, v in out.items() if k != "by_first_group"}, indent=1))
    for g, c in out["by_first_group"].items():
        print(f"  {g:14} looked {c.get('looked', 0):5}  still broken {c.get('still_broken', 0):5}  same cause {c.get('same_code', 0):5}"
              f"  now answers {c.get('now_answers', 0):3}  now closed {c.get('now_kept_out', 0):3}")


if __name__ == "__main__":
    main()
