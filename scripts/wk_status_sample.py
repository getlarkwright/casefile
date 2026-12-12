"""Fetch Wellknown's own latest check records for a sample of endpoints we diagnosed.

Their raw observation (error text or HTTP status) is an independent answer to
compare our cause against. Stays inside the anonymous rate limit.
"""
import collections, json, random, re, sys, time
import httpx

src, out_path, per_group = sys.argv[1], sys.argv[2], int(sys.argv[3])
rows = [json.loads(l) for l in open(src, encoding="utf-8")]
random.Random(7).shuffle(rows)
by = collections.defaultdict(list)
for r in rows:
    h = r.get("handle") or ""
    if re.fullmatch(r"[A-Za-z0-9._-]{1,120}", h):
        g = r.get("group")
        bucket = g if g in ("alive", "kept_out") else "dead"
        if len(by[bucket]) < per_group:
            by[bucket].append(r)
picked = [r for g in by.values() for r in g]
print("picked", {k: len(v) for k, v in by.items()}, flush=True)
with httpx.Client(timeout=30, headers={"User-Agent": "Casefile/0.1.0", "Accept": "application/json"}) as c, \
        open(out_path, "w", encoding="utf-8") as out:
    for i, r in enumerate(picked):
        url = f"https://wellknown.network/api/v1/agents/{r['handle']}/status?limit=3"
        try:
            resp = c.get(url)
            if resp.status_code in (429, 402):
                time.sleep(45)
                resp = c.get(url)
            d = resp.json() if resp.status_code == 200 else {}
        except Exception as exc:
            d = {}
        obs = [o for o in (d.get("observations") or []) if isinstance(o, dict)][:3]
        out.write(json.dumps({
            "handle": r["handle"], "our_code": r.get("code"), "our_group": r.get("group"), "our_http": r.get("http_status"),
            "wk_status": d.get("status"), "wk_reason": str(d.get("statusReason"))[:120],
            "wk_obs": [{"at": str(o.get("at"))[:20], "kind": str(o.get("kind"))[:30], "ok": o.get("ok"),
                        "http": o.get("httpStatus"), "error": str(o.get("error"))[:100]} for o in obs],
        }) + "\n")
        out.flush()
        time.sleep(2.3)
print("DONE", len(picked), flush=True)
