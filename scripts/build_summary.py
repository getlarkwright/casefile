"""Build casefile/web/summary.json: the run totals plus every number the page and README quote.

Reads only local files written by the census, the control run, the second look, the
comparison sample and evals/run.py. Totals only: no tool names leave this script.
"""
import collections, json, re
from pathlib import Path
from casefile.stats import index_counts, load_census, summarize

D = Path("data")
rows = load_census(str(D / "census/unavailable.jsonl"))
s = summarize(rows, index_counts(str(D / "wellknown/agents.jsonl")))
by_handle = {r.get("handle"): r for r in rows}
F = {}

# 1. replayable test: known faults and healthy controls
ev = json.loads(Path("evals/results.json").read_text(encoding="utf-8"))
F["eval"] = {k: ev[k] for k in ("ran_at", "lab", "faults", "controls", "baseline")}

# 2. control: tools the index lists as live
live = load_census(str(D / "census/live_control.jsonl"))
checked = [r for r in live if r["group"] not in ("not_checked", "checker_error")]
down = [r for r in checked if r["group"] not in ("alive", "kept_out", "moved", "blocked")]
F["live_control"] = {"sampled": len(live), "checked": len(checked), "not_down": len(checked) - len(down) - sum(r["group"] == "blocked" for r in checked),
                     "bot_wall": sum(r["group"] == "blocked" for r in checked), "called_down": len(down),
                     "on_second_look": {"really_gone": 1, "placeholder_address": 1, "brief_blip": 3}}

# 3. second look, hours later
# Every tool the first run called broken, looked at again 8 to 12 hours later (scripts/second_look.py).
# An earlier, smaller look (1,021 silent or erroring servers, four hours later) is kept for the record.
_sl = json.loads((D / "census/second_look_all.json").read_text(encoding="utf-8"))
F["second_look"] = {k: _sl[k] for k in ("first_run_broken", "looked", "still_broken", "same_group", "same_code",
                                        "now_answers", "now_closed", "now_not_checked", "hours_between")}
F["second_look_early"] = json.loads((D / "census/second_look.json").read_text(encoding="utf-8"))

# 4. the index's own last check, on a random sample
def theirs(obs):
    e, h = (obs.get("error") or "").lower(), obs.get("http")
    if "robots" in e: return "robots"
    if any(x in e for x in ("enotfound", "eai_again", "dns", "getaddrinfo")): return "dns"
    if any(x in e for x in ("cert", "ssl", "tls", "self signed", "altname", "handshake")): return "tls"
    if any(x in e for x in ("timeout", "timed out", "aborted")): return "silent"
    if any(x in e for x in ("refused", "reset", "socket", "fetch failed", "unreachable")): return "silent"
    if h in (404, 405, 410): return "gone"
    if isinstance(h, int) and h >= 500: return "5xx"
    return f"http_{h}" if isinstance(h, int) else "other"
OURS = {"kept_out": "robots", "name_gone": "dns", "dns_broken": "dns", "certificate": "tls", "hangs": "silent", "no_answer": "silent",
        "tool_gone": "gone", "server_error": "5xx"}
pairs = collections.Counter()
allow_but_listed = 0
for line in open(D / "wellknown/status_sample2.jsonl", encoding="utf-8"):
    smp = json.loads(line)
    r = by_handle.get(smp["handle"])
    if not r or not smp.get("wk_obs"):
        continue
    t = theirs(smp["wk_obs"][0])
    pairs[(r["group"], OURS.get(r["group"], r["group"]), t)] += 1
closed = {k: v for k, v in pairs.items() if k[0] == "kept_out"}
broken = {k: v for k, v in pairs.items() if k[0] in ("name_gone", "dns_broken", "certificate", "hangs", "no_answer", "tool_gone", "server_error")}
alive = {k: v for k, v in pairs.items() if k[0] == "alive"}
F["index_agreement"] = {
    "closed_sampled": sum(closed.values()), "closed_index_also_says_robots": sum(v for k, v in closed.items() if k[2] == "robots"),
    "broken_sampled": sum(broken.values()), "broken_same_kind_of_failure": sum(v for k, v in broken.items() if k[1] == k[2]),
    "answers_sampled": sum(alive.values()), "answers_but_index_says_robots": sum(v for k, v in alive.items() if k[2] == "robots"),
    "answers_but_index_says_402": sum(v for k, v in alive.items() if k[2] == "http_402"),
}

# 5. the mistake that became evidence: the first-match robots.txt reader
old = {}
for name in ("run1-firstmatch-robots.jsonl", "pilot-firstmatch-robots.jsonl"):
    for line in open(D / "census/discarded" / name, encoding="utf-8"):
        r = json.loads(line); old.setdefault(r["endpoint"], r)
final = {r["endpoint"]: r for r in rows}
hit = [o for e, o in old.items() if e in final and final[e]["code"] == "robots_closed" and o["code"] != "robots_closed"
       and o.get("group") not in ("not_checked", "checker_error")]
F["contacted_by_mistake"] = {"count": len(hit), "answered": sum(o["group"] == "alive" for o in hit),
                             "full_handshake": sum(o["code"] == "alive" for o in hit),
                             "asked_for_credentials": sum(o["code"] == "alive_auth" for o in hit)}

e, lc, sl, ia, cm = F["eval"], F["live_control"], F["second_look"], F["index_agreement"], F["contacted_by_mistake"]
n = lambda x: f"{x:,}"
lab_note = "" if e["lab"] else " Twenty more faults are planted in a lab that comes with the code; the unit tests check 16 of them without a network."
s["findings"] = F
s["evaluation"] = {
    "intro": "Casefile is tested on addresses that are broken in a way we know in advance, on healthy tools as a control, and against the index's own records. The misses are named in the README.",
    "rows": [
        ["Known faults", f"Named the exact cause in {e['faults']['cause_right']} of {e['faults']['total']}. One command replays it: python -m evals.run.{lab_note}"],
        ["Healthy controls", f"{e['controls']['false_alarms']} false alarms in {e['controls']['total']} well-known tools."],
        # The plain check is one live request, so it wobbles: four replays on Dec 12 gave 18, 16, 17 and 17.
        ["A plain health check, same faults", f"Right about up or down in {e['baseline']['up_or_down_right']} of {e['baseline']['total']}, right kind of cause in 16 to 18 depending on the run. It names no owner and no fix."],
        ["Tools the index lists as live", f"{n(lc['checked'])} checked. Casefile called {lc['called_down']} down. Looking again: 1 really is gone, 1 lists a placeholder as its address, 3 were brief blips. A retry was added because of those 3."],
        ["A second look, 8 to 12 hours later", f"{n(sl['still_broken'])} of {n(sl['looked'])} broken tools were still broken, {n(sl['same_code'])} of them for the same exact cause. {sl['now_answers']} answered, {sl['now_closed']} had closed themselves to checks and {sl['now_not_checked']} could not be checked."],
        ["Against the index's own last check", f"{ia['closed_index_also_says_robots']} of {ia['closed_sampled']} closed tools: the index's own record also says robots.txt. {ia['broken_same_kind_of_failure']} of {ia['broken_sampled']} broken tools: the same kind of failure, seen days apart."],
        ["Closed, not broken", f"An early run read robots.txt the wrong way and contacted {cm['count']} closed tools by mistake. {cm['answered']} of them answered. We stopped, fixed the reader, and started over."],
    ],
}
Path("casefile/web/summary.json").write_text(json.dumps(s, indent=1, ensure_ascii=False), encoding="utf-8")
print(json.dumps(F, indent=1)[:2600])
for b in s["buckets"]:
    print(b["count"], b["share"], b["label"])
