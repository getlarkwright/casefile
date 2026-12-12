"""The tests are offline. A test that reaches for DNS without saying what DNS answers is a mistake:
it would pass or fail by what the internet says that day. So an unscripted DNS question fails the test."""
import pytest

from casefile import netio


@pytest.fixture(autouse=True)
def no_real_dns(monkeypatch):
    real = netio.dns_query

    async def refuse(name, rdtype, server, **kw):
        netio.require_public(server)                 # the guard still speaks first, as in the real function
        raise AssertionError(f"this test asked real DNS for {name!r} ({rdtype}); script the answer instead")
    monkeypatch.setattr(netio, "dns_query", refuse)
    yield real
