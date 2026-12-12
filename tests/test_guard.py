import pytest

from casefile.guard import RateLimiter, TargetError, parse_target, require_public


@pytest.mark.parametrize("bad", [
    "http://127.0.0.1/mcp", "https://localhost/mcp", "http://169.254.169.254/latest/meta-data", "https://10.1.2.3/",
    "https://[::1]/", "https://192.168.1.1/x", "https://example.com:8443/mcp", "ftp://example.com/", "https://user:pw@example.com/",
    "https://printer.local/", "https://thing.internal/mcp", "", "https://exa mple.com/", "https://example.com/" + "a" * 250,
    "https://0x7f.1/", "https://2130706433/", "https://[fd00::1]/", "https://100.64.0.1/", "https://[::ffff:127.0.0.1]/",
])
def test_addresses_we_refuse(bad):
    with pytest.raises(TargetError):
        parse_target(bad)


def test_addresses_we_accept():
    t = parse_target("example.com/mcp?x=1")
    assert (t.scheme, t.host, t.path) == ("https", "example.com", "/mcp?x=1")
    assert parse_target("http://example.com").scheme == "http"
    assert parse_target("https://8.8.8.8/").is_ip


def test_last_check_before_connecting():
    with pytest.raises(TargetError):
        require_public("10.0.0.5")
    assert require_public("1.1.1.1") == "1.1.1.1"


def test_rate_limit():
    lim = RateLimiter(per_key=2, global_limit=3)
    assert lim.allow("a") and lim.allow("a") and not lim.allow("a")
    assert lim.allow("b") and not lim.allow("c")
