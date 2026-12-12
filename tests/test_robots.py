from casefile.robots import check, kind_of, matches


def ok(text, path="/mcp", agent="Casefile"):
    return check(text, agent, path).allowed


def test_longest_rule_wins_not_first():
    text = "User-agent: *\nAllow: /\nDisallow: /mcp\n"
    v = check(text, "Casefile", "/mcp")
    assert not v.allowed and v.rule == "Disallow: /mcp" and v.agent == "*" and v.line == 3
    assert ok(text, "/docs")


def test_blanket_disallow():
    assert not ok("User-agent: *\nDisallow: /\n")


def test_allow_carves_a_hole():
    text = "User-agent: *\nDisallow: /api/\nAllow: /api/mcp\n"
    assert ok(text, "/api/mcp") and not ok(text, "/api/other")


def test_tie_goes_to_allow():
    assert ok("User-agent: *\nDisallow: /mcp\nAllow: /mcp\n")


def test_empty_disallow_restricts_nothing():
    assert ok("User-agent: *\nDisallow:\n")


def test_own_group_beats_star():
    text = "User-agent: Casefile\nAllow: /\n\nUser-agent: *\nDisallow: /\n"
    assert ok(text) and not ok(text, agent="OtherBot")
    text = "User-agent: *\nAllow: /\n\nUser-agent: casefile\nDisallow: /mcp\n"
    assert not ok(text)


def test_shared_group_and_comments():
    text = "# hi\nUser-agent: GPTBot\nUser-agent: Casefile # us\nSitemap: https://x.example/s.xml\nDisallow: /mcp\n\nUser-agent: *\nAllow: /\n"
    assert not ok(text) and ok(text, agent="SomeoneElse")


def test_wildcards_and_anchor():
    assert matches("/*.json$", "/a/b.json") and not matches("/*.json$", "/a/b.json?x=1")
    assert matches("/api/*/mcp", "/api/v1/mcp") and not matches("/api/*/mcp", "/api/mcp")
    assert matches("/app$", "/app") and not matches("/app$", "/app/x")
    assert matches("/", "/anything") and matches("*", "/x")


def test_no_rules_no_groups_html_junk():
    assert ok("") and ok("<html><body>Not a robots file: nothing</body></html>") and ok("Disallow: /\n")


def test_many_stars_stay_fast():
    assert not matches("/" + "*a" * 200 + "$", "/" + "a" * 199 + "b")


def test_kinds():
    assert kind_of("Disallow: /", "/mcp") == "everything"
    assert kind_of("Disallow: /mcp", "/mcp") == "the tool's own address"
    assert kind_of("Disallow: /api/", "/api/mcp") == "the whole API folder"
    assert kind_of("Disallow: /v1/", "/v1/mcp") == "a folder the tool sits in"
