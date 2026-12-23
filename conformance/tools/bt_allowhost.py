"""P8-10 group 9: the blackhole and `--allow-host` on a page that asks a second host for a stylesheet, a script and a font.

`tests/test_allow_host.py` serves a page on 127.0.0.1 and its assets on `localhost` (or `cdn.test.localhost`) from a second server in
the test process, and calls `cli.main(["shoot", url, ...])`. A font that LOADS needs real font bytes, which a case file (text) cannot carry, so only the DEFAULT-run cases (the font is
blackholed before it is fetched) keep the font; the runs that allow the host use a page of ONE script (an allowed cross-origin stylesheet is a sheet iris cannot read, which is
`unverifiable:hover` by design and not what these cases pin). A case has ONE fixture server, on 127.0.0.1:$FIXTURE_PORT; `localhost`
and `cdn.test.localhost` resolve to the same loopback, so the page builds its asset URLs in script from `location.port`: the same
three resource types reach the blackhole (stylesheet, script, font). What the second server logged in the test (`assets.requests()`)
has no boundary form here; the same fact is `blackholed: []` and a `pass` (the asset loaded) against a populated `blackholed` list.
All need the real browser. Owner P8-32 (`host-policy`: the blackhole and the allow list), as the row names them.
"""
from gen_boundary_cases import case, cli, dup, mcp
from gen_security_cases import closed, opened, tool
from bt_lib import check_text

ENV_B = {"IRIS_CHROME": "$REAL_CHROME"}
RULES = {"stdout.preflight.port": {"rule": "bind", "name": "port"}}


def page(host, font=True, css=True):
    js = "var b='http://%s:'+location.port;" % host
    if css:
        js += "var l=document.createElement('link');l.rel='stylesheet';l.href=b+'/style.css';document.head.appendChild(l);"
    if font:
        js += ("var st=document.createElement('style');st.textContent='@font-face{font-family:Probe;src:url('+b+'/probe.ttf)} "
               "body{font-family:Probe,sans-serif}';document.head.appendChild(st);")
    js += "var s=document.createElement('script');s.src=b+'/lib.js';document.body.appendChild(s);"
    return ("<!doctype html><meta charset=utf-8><title>Two Hosts</title><h1>Two Hosts</h1><p>Body copy that renders whatever happens.</p>"
            "<script>%s</script>" % js)


def fixture(host, font=True, lib=True, css=True):
    files = {"index.html": page(host, font, css), "style.css": "h1 { color: #b00020; }\n", "probe.ttf": "not a font"}
    if lib:
        files["lib.js"] = "window.libLoaded = 1;\n"
    return {"files": files}


def shoot(cid, note, fx, *flags, **kw):
    return cli(cid, "P8-32", ["shoot", "$FIXTURE_URL/index.html", "--json"] + list(flags), note, "host-policy", env=ENV_B,
               needs=["browser"], fixture=fx, expect=dict(RULES), timeout_s=120, **kw)


def _build():
    shoot("bt-ah-default-blackholes-assets", "the default passes and SAYS what the blackhole killed: `blackholed` names `localhost` with the "
          "types it was asked for (script, stylesheet, font), the reason says `--allow-host` and `--allow-all-hosts`, the resolver rule "
          "excludes only 127.0.0.1, and nothing says WIDENED", fixture("localhost"))
    shoot("bt-ah-font-only", "a page whose only second-host request is a font is `pass` with the `blackholed localhost (font)` caveat",
          {"files": {"index.html": "<!doctype html><meta charset=utf-8><title>Font</title><script>var b='http://localhost:'+location.port;"
                                   "var st=document.createElement('style');st.textContent='@font-face{font-family:Probe;src:url('+b+'/probe.ttf)}"
                                   " body{font-family:Probe,sans-serif}';document.head.appendChild(st);</script><h1>Font only</h1><p>text</p>",
                     "probe.ttf": "not a font"}})
    shoot("bt-ah-allow-host-widens", "`--allow-host localhost --allow-internal-hosts` keeps the blackhole, LOADS the assets and names the "
          "widening: `blackholed` empty, WIDENED and `--allow-host: localhost` in the reason, the resolver rule excludes localhost too, "
          "`blackhole` still true (a per-call list is not --allow-all-hosts)", fixture("localhost", font=False, css=False), "--allow-host", "localhost",
          "--allow-internal-hosts")
    shoot("bt-ah-allowed-host-fails", "an allowed host that fails is the PAGE's failure: lib.js 404s on the allowed host and the verdict is "
          "`fail:network` (reachability and accountability widen together)", fixture("localhost", font=False, css=False, lib=False), "--allow-host", "localhost",
          "--allow-internal-hosts")
    shoot("bt-ah-allow-all-hosts-wins", "`--allow-all-hosts` wins and the list is said to be moot: no blackhole, no resolver rule, the reason "
          "says `moot` and `did NOT blackhole`", fixture("localhost", font=False, css=False), "--allow-all-hosts", "--allow-host", "localhost", "--allow-internal-hosts")
    shoot("bt-ah-wildcard-default", "a page that asks `cdn.test.localhost` by default: the blackholed host is named `cdn.test.localhost`",
          fixture("cdn.test.localhost"))
    shoot("bt-ah-wildcard-widened", "`--allow-host '*.test.localhost'` matches the subdomain: nothing blackholed, the assets load, and the "
          "resolver rule says `EXCLUDE *.test.localhost`", fixture("cdn.test.localhost", font=False, css=False), "--allow-host", "*.test.localhost",
          "--allow-internal-hosts")
    cli("bt-ah-no-blackholed-no-clause", "P8-32", ["shoot", "$FIXTURE_URL/index.html", "--json"],
        "the NEGATIVE control: a page that asks nobody else is `pass` with `blackholed: []`, and the reason names neither `blackholed` nor WIDENED",
        "host-policy", env=ENV_B, needs=["browser"], expect=dict(RULES), timeout_s=120,
        fixture={"files": {"index.html": "<!doctype html><meta charset=utf-8><title>Own</title><h1>Own</h1><p>all on one host</p>"}})


def _build2():
    """Batch 5 (P8-10e): the rest of `tests/test_allow_host.py`'s real-binary tests."""
    # the target host is never blackholed, whatever the port: the page asks its OWN host (the fixture has one server, so the same port)
    shoot("bt-ah-target-host-asset-loads", "an asset asked of the TARGET host itself (127.0.0.1) is never blackholed: `blackholed` empty, "
          "the reason names neither `blackholed` nor WIDENED (the test used a second port; a case has one fixture server)",
          {"files": {"index.html": "<!doctype html><meta charset=utf-8><title>Port</title><script>var l=document.createElement('link');"
                                   "l.rel='stylesheet';l.href='http://127.0.0.1:'+location.port+'/style.css';document.head.appendChild(l);</script>"
                                   "<h1>Port</h1><p>text</p>", "style.css": "h1 { color: #b00020; }\n"}})
    nowhere = {"files": {"index.html": "<!doctype html><meta charset=utf-8><title>Nowhere</title>"
                                       "<script src=\"http://no-such-host.invalid/lib.js\"></script><h1>Nowhere</h1><p>text</p>"}}
    shoot("bt-ah-unresolvable-default", "a name that does not resolve is iris's doing under the blackhole: the default run names "
          "`no-such-host.invalid (script)` in `blackholed`", nowhere)
    shoot("bt-ah-unresolvable-all-hosts", "with `--allow-all-hosts` the same unresolvable name is the world's doing: `blackholed` is empty and "
          "the reason does not blame the blackhole", nowhere, "--allow-all-hosts")
    shoot("bt-ah-isolation-widened-public", "a public name on `--allow-host` (no internal opt-in needed) makes the isolation key `widened` "
          "and the reason carries no INTERNAL wording (the other three values are the default, allow-host and allow-all-hosts cases)",
          fixture("localhost"), "--allow-host", "cdn.example.com")
    apex = fixture("test.localhost", font=False, css=False)
    shoot("bt-ah-wildcard-apex-blackholed", "the APEX of a wildcard is not covered (`EXCLUDE *.x` does not match `x`): `--allow-host '*.test.localhost'` "
          "still blackholes `test.localhost`, reported as iris's doing and not as `fail:network`, rule `EXCLUDE *.test.localhost`",
          apex, "--allow-host", "*.test.localhost", "--allow-internal-hosts")
    shoot("bt-ah-wildcard-both-spellings", "listing both `test.localhost` and `*.test.localhost` loads the apex: nothing blackholed and no `fail:`",
          apex, "--allow-host", "test.localhost", "--allow-host", "*.test.localhost", "--allow-internal-hosts")
    punyfx = fixture("xn--strae-oqa.localhost", font=False, css=False)
    shoot("bt-ah-unicode-spelling-refused", "a unicode host (`straße.localhost`) is refused before a browser, and the reason names the `xn--` form",
          punyfx, "--allow-host", "straße.localhost", "--allow-internal-hosts")
    shoot("bt-ah-punycode-spelling-works", "the punycode spelling (`xn--strae-oqa.localhost`) is accepted and the page's asset on it loads: "
          "`blackholed` empty", punyfx, "--allow-host", "xn--strae-oqa.localhost", "--allow-internal-hosts")
    shoot("bt-ah-idna2003-name-is-not-allowed", "the IDNA-2003 spelling (`strasse.localhost`) must not allow the name Chrome keeps as `xn--strae-oqa`: "
          "that host is still blackholed", punyfx, "--allow-host", "strasse.localhost", "--allow-internal-hosts")
    cli("bt-ah-cli-placeholder-sentence", "P8-32", ["shoot", "http://127.0.0.1:9/", "--json", "--allow-host=<not-a-list:dict>"],
        "the CLI gives the MCP door's sentence for a non-list placeholder: `must be a list of hostnames, not dict`, refused before a browser",
        "host-policy")
    lazy = ("<!doctype html><meta charset=utf-8><title>Later</title><div id=r>pending</div><script>var s=document.createElement('script');"
            "s.src='http://localhost:'+location.port+'/lib.js';s.onload=function(){r.textContent='LOADED'};"
            "s.onerror=function(){r.textContent='BLOCKED'};document.body.appendChild(s);</script>")
    mcp("bt-ah-later-call-cannot-widen-a-session", "P8-40",
        [opened("$FIXTURE_URL/index.html", ttl=120), check_text("BLOCKED"),
         tool("iris_observe", {"session": "$sid", "settle": 0, "allow_hosts": ["localhost"], "allow_internal_hosts": True}),
         tool("iris_sessions", {}), closed()],
        "a session opened with the default blackhole stays on it: the localhost script was BLOCKED, a later observe that names `allow_hosts` does "
        "not widen it, and the listing carries no host list", "host-policy", env=ENV_B, session_rules=True, needs=["browser"],
        fixture={"files": {"index.html": lazy, "lib.js": "window.libLoaded = 1;\n"}}, timeout_s=150)


_build()
_build2()

A = "allow_host::TestTwoHostFixture::"
case(A + "the_default_passes_and_says_what_the_blackhole_killed", "bt-ah-default-blackholes-assets")
case(A + "a_font_only_page_is_reported_as_a_font", "bt-ah-font-only")
case(A + "allow_host_keeps_the_blackhole_loads_the_assets_and_names_the_widening", "bt-ah-allow-host-widens")
case(A + "the_widened_run_never_reads_like_the_default", "bt-ah-default-blackholes-assets", "bt-ah-allow-host-widens")
case(A + "an_allowed_host_that_fails_counts_as_the_pages_failure", "bt-ah-allowed-host-fails")
case(A + "allow_all_hosts_wins_and_the_list_is_said_to_be_moot", "bt-ah-allow-all-hosts-wins")
case(A + "a_wildcard_matches_a_subdomain", "bt-ah-wildcard-default", "bt-ah-wildcard-widened")
case(A + "no_blackholed_hosts_means_no_clause", "bt-ah-no-blackholed-no-clause")
AI = "allow_host::TestInternalHostsNeedTheSecondOptIn::"
dup(AI + "with_the_opt_in_it_is_reached_and_said_loudly_in_the_reason_and_a_key", "bt-ah-allow-host-widens",
    note="that case IS this run (`--allow-host localhost --allow-internal-hosts`): isolation `widened-to-internal`, the WIDENED TO INTERNAL HOSTS reason and `blackhole: true` are in its golden")
case(AI + "the_isolation_key_has_four_stable_values_on_a_real_run",
     "bt-ah-default-blackholes-assets", "bt-ah-isolation-widened-public", "bt-ah-allow-all-hosts-wins",
     note="default, widened and off are three runs; the fourth value (`widened-to-internal`) is bt-ah-allow-host-widens")
case(A + "a_request_to_the_target_host_is_not_blackholed", "bt-ah-target-host-asset-loads")
case("allow_host::TestSessionOnTheRealBinary::a_later_call_cannot_widen_a_session", "bt-ah-later-call-cannot-widen-a-session")
case("allow_host::TestAnUnresolvableNameIsOnlyBlackholedWhenIrisBlackholedIt::default_reports_it_and_allow_all_hosts_does_not",
     "bt-ah-unresolvable-default", "bt-ah-unresolvable-all-hosts")
W2 = "allow_host::TestAWildcardCoversSubdomainsOnlyOnTheRealBinary::"
case(W2 + "the_apex_of_a_wildcard_is_blackholed_and_reported_as_iris_doing", "bt-ah-wildcard-apex-blackholed")
case(W2 + "listing_both_spellings_loads_the_apex_and_the_subdomain", "bt-ah-wildcard-both-spellings")
U2 = "allow_host::TestUnicodeNamesOnTheRealBinary::"
case(U2 + "the_unicode_spelling_is_refused_and_the_punycode_spelling_works", "bt-ah-unicode-spelling-refused", "bt-ah-punycode-spelling-works")
case(U2 + "the_idna_2003_spelling_would_have_allowed_somebody_elses_name", "bt-ah-idna2003-name-is-not-allowed")
case("allow_host::TestMcpNonListReasons::the_cli_gives_the_same_sentence_for_a_placeholder", "bt-ah-cli-placeholder-sentence")
