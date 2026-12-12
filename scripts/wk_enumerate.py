"""Mirror the Wellknown index list (id, status, endpoint) within its published rate limit.

Wellknown's terms allow mirroring through the paged list inside the rate limit
(30 requests a minute without a key). We keep only the fields the census needs
and never the free-text summaries.
"""
import json, sys, time
import httpx

BASE = "https://wellknown.network/api/v1/agents"
OUT = sys.argv[1]
STATE = OUT + ".cursor"
KEEP = ("id", "handle", "name", "kind", "protocols", "status", "statusReason",
        "endpoint", "updatedAt", "firstSeenAt", "claimVerified")

def main() -> None:
    try:
        url = open(STATE).read().strip()
    except FileNotFoundError:
        url = BASE + "?limit=500"
    n = pages = 0
    with httpx.Client(timeout=40, headers={"User-Agent": "Casefile/0.1.0", "Accept": "application/json"}) as c, \
            open(OUT, "a", encoding="utf-8") as out:
        while url:
            if not url.startswith(BASE + "?"):
                print("refusing to follow next url outside the list endpoint", flush=True)
                break
            try:
                r = c.get(url)
            except httpx.HTTPError as exc:
                print("retry after error", type(exc).__name__, flush=True)
                time.sleep(15)
                continue
            if r.status_code in (429, 402, 503):
                print("rate limited or busy", r.status_code, "sleeping 40s", flush=True)
                time.sleep(40)
                continue
            if r.status_code != 200:
                print("stop: HTTP", r.status_code, flush=True)
                break
            d = r.json()
            for a in d.get("agents", []):
                out.write(json.dumps({k: a.get(k) for k in KEEP}, ensure_ascii=False) + "\n")
                n += 1
            out.flush()
            pages += 1
            url = d.get("next") or ""
            open(STATE, "w").write(url)
            if pages % 20 == 0:
                print(f"pages={pages} records={n}", flush=True)
            time.sleep(2.3)
    print(f"DONE pages={pages} records={n}", flush=True)

main()
