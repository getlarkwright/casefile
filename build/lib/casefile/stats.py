"""Turn the bulk run into the numbers the page and the write-up show.

    python -m casefile.stats --census data/census/unavailable.jsonl --index data/wellknown/agents.jsonl \
        --out data/census/summary.json

Only totals leave this file. In particular, names that anyone could register
or claim are counted, never listed.
"""

from __future__ import annotations

import argparse
import collections
import json
import time

from .causes import CAUSES, GROUPS

# Plain words for each outcome, in the order the page shows them.
BUCKETS = [
    ("answers", "It answers a hello right now", ["alive"]),
    ("kept_out", "It is up, but its robots.txt keeps checkers out", ["kept_out"]),
    ("broken", "It is really broken", ["name_gone", "dns_broken", "no_answer", "certificate", "tool_gone",
                                        "server_error", "hangs", "blocked", "moved", "bad_listing", "unclear"]),
    ("not_checked", "We did not check it", ["not_checked", "checker_error"]),
]
BUCKET_OF = {g: key for key, _label, groups in BUCKETS for g in groups}


def _share(n: int, total: int) -> float:
    return round(100.0 * n / total, 1) if total else 0.0


def _table(counter: collections.Counter, total: int, labels: dict | None = None) -> list[dict]:
    return [{"key": k, "label": (labels or {}).get(k, k), "count": v, "share": _share(v, total)}
            for k, v in counter.most_common()]


def load_census(path: str) -> list[dict]:
    rows = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            try:
                rows.append(json.loads(line))
            except ValueError:
                continue
    return rows


def index_counts(path: str) -> dict:
    by_status: collections.Counter = collections.Counter()
    mcp_unavailable = total = 0
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            try:
                r = json.loads(line)
            except ValueError:
                continue
            total += 1
            by_status[r.get("status") or "none"] += 1
            if r.get("status") == "unavailable" and "mcp" in (r.get("protocols") or []):
                mcp_unavailable += 1
    return {"records": total, "by_status": dict(by_status.most_common()), "mcp_unavailable": mcp_unavailable}


def summarize(rows: list[dict], index: dict | None = None) -> dict:
    C = collections.Counter
    checked = [r for r in rows if r.get("group") not in ("not_checked", "checker_error")]
    n = len(checked)
    code_labels = {c: v[1] for c, v in CAUSES.items()}
    owners = {c: v[2] for c, v in CAUSES.items()}

    buckets = C(BUCKET_OF.get(r.get("group"), "broken") for r in rows)
    groups = C(r.get("group") for r in checked)
    codes = C(r.get("code") for r in checked)
    broken = [r for r in checked if BUCKET_OF.get(r.get("group"), "broken") == "broken"]
    nb = len(broken)

    # Who has to act, for the broken ones.
    def who(r: dict) -> str:
        g, code = r.get("group"), r.get("code")
        if code in ("domain_unregistered", "domain_on_hold"):
            return "Whoever owns the domain (renew or re-register it)"
        if code == "tunnel_closed":
            return "The author (a temporary tunnel was listed and has closed)"
        if g in ("name_gone", "dns_broken"):
            return "Whoever runs the tool's DNS"
        if g == "certificate":
            return "The operator (certificate)"
        if g in ("tool_gone", "bad_listing", "moved"):
            return "The author (the listing points at nothing, or at the old place)"
        if g in ("server_error", "hangs", "no_answer"):
            return "The operator (the server itself)"
        if g == "blocked":
            return "The operator (a firewall or bot rule blocks callers)"
        return "Unclear"

    hosts = collections.defaultdict(set)
    for r in checked:
        hosts[BUCKET_OF.get(r.get("group"), "broken")].add(r.get("host"))
    all_hosts = {r.get("host") for r in checked}

    plat = C((r.get("platform") or "own server or unknown") for r in broken)
    temp = sum(1 for r in broken if r.get("platform_kind") == "temporary")
    take = C(r.get("takeover") for r in checked if r.get("takeover"))
    take_hosts = {k: len({r.get("host") for r in checked if r.get("takeover") == k}) for k in take}

    answers = [r for r in checked if r.get("group") == "alive"]
    kept = [r for r in checked if r.get("group") == "kept_out"]
    summary = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "checked_from": min((r.get("at") or "9") for r in rows) if rows else "",
        "checked_to": max((r.get("at") or "") for r in rows) if rows else "",
        "index": index or {},
        "endpoints_checked": n,
        "endpoints_not_checked": len(rows) - n,
        "hosts_checked": len(all_hosts),
        "buckets": [{"key": key, "label": label, "count": buckets.get(key, 0),
                     "share": _share(buckets.get(key, 0), n) if key != "not_checked" else None,
                     "hosts": len(hosts.get(key, ()))}
                    for key, label, _g in BUCKETS],
        "groups": _table(groups, n, GROUPS),
        "codes": [dict(row, owner=owners.get(row["key"], "")) for row in _table(codes, n, code_labels)],
        "broken": {
            "count": nb,
            "by_group": _table(C(r.get("group") for r in broken), nb, GROUPS),
            "by_code": _table(C(r.get("code") for r in broken), nb, code_labels),
            "who_fixes_it": _table(C(who(r) for r in broken), nb),
            "by_platform": _table(plat, nb)[:15],
            "on_temporary_tunnels": {"count": temp, "share": _share(temp, nb)},
        },
        "kept_out": {
            "count": len(kept),
            "note": "The host served its robots.txt, so the server is up. A rule in that file covers the tool's address, so we did not contact the tool.",
            "by_kind": _table(C(r.get("robots_kind") or "other" for r in kept), len(kept)),
            "top_rules": _table(C(r.get("robots_rule") or "" for r in kept), len(kept))[:8],
            "rule_written_for": _table(C("every robot (User-agent: *)" if r.get("robots_agent") == "*" else "this checker by name"
                                         for r in kept), len(kept)),
        },
        "answers": {
            "count": len(answers),
            "by_code": _table(C(r.get("code") for r in answers), len(answers), code_labels),
        },
        # Totals only, on purpose. A list of these would be a shopping list for someone hostile.
        "free_to_take": {
            "note": "Names an outsider could register or claim, and so receive the calls agents still send. Counted, never listed.",
            "endpoints": dict(take), "hosts": take_hosts,
        },
        "took_ms": {
            "median": sorted(r.get("took_ms", 0) for r in checked)[n // 2] if n else 0,
            "p90": sorted(r.get("took_ms", 0) for r in checked)[int(n * 0.9)] if n else 0,
        },
    }
    return summary


def main() -> None:
    ap = argparse.ArgumentParser(description="Summarise a census run.")
    ap.add_argument("--census", required=True)
    ap.add_argument("--index", default="")
    ap.add_argument("--out", default="")
    a = ap.parse_args()
    s = summarize(load_census(a.census), index_counts(a.index) if a.index else None)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(s, fh, indent=1, ensure_ascii=False)
    print(f"checked {s['endpoints_checked']} endpoints on {s['hosts_checked']} hosts")
    for b in s["buckets"]:
        print(f"  {b['count']:>6}  {b['share'] if b['share'] is not None else '-':>5}%  {b['label']}  ({b['hosts']} hosts)")
    print("broken, by cause:")
    for row in s["broken"]["by_code"][:14]:
        print(f"  {row['count']:>6}  {row['share']:>5}%  {row['label']}")
    print("broken, who fixes it:")
    for row in s["broken"]["who_fixes_it"]:
        print(f"  {row['count']:>6}  {row['share']:>5}%  {row['label']}")
    print("kept out, by kind of rule:")
    for row in s["kept_out"]["by_kind"]:
        print(f"  {row['count']:>6}  {row['share']:>5}%  {row['label']}")
    print("free to take (counts only):", s["free_to_take"]["endpoints"], "hosts", s["free_to_take"]["hosts"])


if __name__ == "__main__":
    main()
