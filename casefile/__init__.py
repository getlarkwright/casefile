"""Casefile: outside-in outage triage tools for AI agents."""

import os
import re

__version__ = "0.1.0"


def user_agent(about: str) -> str:
    """Who is knocking. A hosted checker adds the page that says what it is and how to keep it out
    (CASEFILE_ABOUT, a plain https address). Anything else in that setting is ignored."""
    about = (about or "").strip()
    if re.fullmatch(r"https://[A-Za-z0-9](?:[A-Za-z0-9.-]{0,98}[A-Za-z0-9])?(?:/[A-Za-z0-9._/-]{0,60})?", about):
        return f"Casefile/{__version__} (+{about})"
    return f"Casefile/{__version__}"


USER_AGENT = user_agent(os.environ.get("CASEFILE_ABOUT", ""))


def raise_open_file_limit(want: int = 65536) -> int:
    """Raise this process's limit on open files (sockets) as far as the system allows, up to `want`.

    Many systems start a process with room for 1024, which is about what the web server alone may
    hold open. A check that cannot open a socket learns nothing, so we ask for more room up front.
    Returns the limit now in force, or -1 where it cannot be read.
    """
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        top = want if hard == resource.RLIM_INFINITY else min(want, hard)
        if soft != resource.RLIM_INFINITY and soft < top:
            resource.setrlimit(resource.RLIMIT_NOFILE, (top, hard))
        return resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    except (ImportError, ValueError, OSError):
        return -1


def connection_cap(room: int, usual: int = 1000, spare: int = 400) -> int:
    """How many connections the web server may hold at once, leaving `spare` open files for the
    checks themselves and for the server's own files. `room` is what raise_open_file_limit returned."""
    if room < 0 or room >= usual + spare:
        return usual
    return max(64, room - spare)
