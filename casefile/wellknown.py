"""Thin read-only client for the Wellknown index (https://wellknown.network).

Everything that comes back is someone else's text. It is trimmed, never
executed, and passed on as data.
"""

from __future__ import annotations

import re
import time
from urllib.parse import quote

from . import netio

BASE = "https://wellknown.network/api/v1"
SITE = "https://wellknown.network"
MAX_PER_MINUTE = 20          # their anonymous limit is 30 a minute; we stay well under
TTL = 300.0
_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$")
_calls: list[float] = []
_cache: dict[str, tuple[float, object]] = {}


class WellknownError(Exception):
    """The index could not answer (not found, busy, or our own limit)."""


def _clean(value: object, limit: int) -> str:
    """The index repeats what publishers wrote. Same treatment as text from any other server."""
    return netio.clean(value, limit)


def _spend() -> None:
    now = time.monotonic()
    while _calls and _calls[0] < now - 60:
        _calls.pop(0)
    if len(_calls) >= MAX_PER_MINUTE:
        raise WellknownError("Too many Wellknown lookups this minute. Try again shortly.")
    _calls.append(now)


async def _call(key: str, url: str, *, method: str = "GET", body: dict | None = None) -> object:
    hit = _cache.get(key)
    if hit and hit[0] > time.monotonic():
        return hit[1]
    status, data = 0, None
    for attempt in (1, 2):                      # their resolve call sometimes needs a second try
        _spend()
        try:
            status, data = await netio.fetch_json(url, method=method, body=body)
            break
        except Exception as exc:
            if attempt == 2:
                raise WellknownError(f"Wellknown did not answer ({type(exc).__name__}).") from exc
    if status == 404:
        raise WellknownError("Wellknown has no listing with that handle or id.")
    if status == 429:
        raise WellknownError("Wellknown is rate-limiting us. Try again in a minute.")
    if status != 200 or not isinstance(data, dict):
        raise WellknownError(f"Wellknown answered HTTP {status}.")
    if len(_cache) > 500:
        _cache.clear()
    _cache[key] = (time.monotonic() + TTL, data)
    return data


def valid_ref(ref: str) -> bool:
    return isinstance(ref, str) and bool(_REF.match(ref.strip()))


def normal_ref(ref: object) -> str:
    """A handle, an id, or a listing's page address, as the bare handle or id. No network."""
    ref = str(ref or "").strip()
    if ref.startswith(SITE + "/agents/"):
        ref = ref[len(SITE + "/agents/"):].split("/", 1)[0]
    if not valid_ref(ref):
        raise WellknownError("That does not look like a Wellknown handle or id.")
    return ref


async def get_listing(ref: str) -> dict:
    """One listing by handle ('picale-mcp') or id ('ag_...'), trimmed to what we use."""
    ref = normal_ref(ref)
    d = await _call("agent:" + ref, f"{BASE}/agents/{ref}")
    assert isinstance(d, dict)
    declared, observed = d.get("declared") or {}, d.get("observed") or {}
    endpoints = [_clean(e.get("url"), 300) for e in (declared.get("endpoints") or [])
                 if isinstance(e, dict) and e.get("url")][:5]
    checks = [{"at": _clean(o.get("at"), 30), "kind": _clean(o.get("kind"), 30), "ok": bool(o.get("ok")),
               "http_status": o.get("httpStatus") if isinstance(o.get("httpStatus"), int) else None,
               "error": _clean(o.get("error"), 120)}
              for o in (observed.get("latestObservations") or []) if isinstance(o, dict)][:3]
    handle = _clean(d.get("handle"), 120)
    return {
        "id": _clean(d.get("id"), 40), "handle": handle,
        "name": _clean(declared.get("name"), 100), "summary": _clean(declared.get("summary"), 240),
        "page": f"{SITE}/agents/{handle}" if handle else SITE,
        "endpoints": endpoints,
        "status": _clean(observed.get("status"), 30), "status_reason": _clean(observed.get("statusReason"), 200),
        "last_ok_at": _clean(observed.get("lastOkAt"), 30) if observed.get("lastOkAt") else None,
        "last_checked_at": _clean(observed.get("lastProbedAt"), 30) if observed.get("lastProbedAt") else None,
        "latest_checks": checks,
        "repository": _clean(declared.get("repository"), 200) if declared.get("repository") else None,
    }


async def find_live(need: str, limit: int = 5) -> list[dict]:
    """Ask Wellknown which tools it lists as live for a need. The need text is sent to Wellknown."""
    need = _clean(need, 200)
    if len(need) < 3:
        raise WellknownError("Say what the tool should do, in a few words.")
    limit = max(1, min(int(limit), 10))
    d = await _call(f"search:{limit}:{need.lower()}",
                    f"{BASE}/search?q={quote(need, safe='')}&status=live&limit={limit * 2}")
    assert isinstance(d, dict)
    out = []
    for c in d.get("results") or []:
        if not isinstance(c, dict) or "mcp" not in (c.get("protocols") or []):
            continue
        endpoint = _clean(c.get("primaryEndpointUrl"), 300)
        if not endpoint.startswith(("https://", "http://")):
            continue
        handle = _clean(c.get("handle"), 120)
        out.append({
            "handle": handle, "name": _clean(c.get("name"), 100), "summary": _clean(c.get("summary"), 240),
            "endpoint": endpoint,
            "wellknown_status": _clean(c.get("status"), 30), "wellknown_status_reason": _clean(c.get("statusReason"), 120),
            "page": f"{SITE}/agents/{handle}" if handle else SITE,
        })
        if len(out) >= limit:
            break
    return out
