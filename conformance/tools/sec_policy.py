"""P8-09 group 4: host and scheme policy on both faces (SPEC I-1 policy rows, R6 section 5).

Which urls iris opens (http and https by default, `file:` and `view-source:` by flag, `javascript:` never) and which hosts a
page may reach (every host but the target's fails to resolve unless the caller lists it). Refusals are decided before a browser
starts, so the CLI rows here need none; the three blackhole rows load a page that asks for a second host and run in a real browser.

Q-7 (open, the owner's): over MCP a `data:` URL answers `unreachable` ("no host in url") although the CLI help lists `data:` as
allowed. The frozen Python is the oracle: the case records what it does and carries `held_on: "Q-7"`; it is not an intended rule.
"""
from gen_security_cases import ENV_B, ENV_NB, cli, mcp, tool

U = "http://localhost:1/"


def _build():
    for slug, url, what in (
            ("javascript", "javascript:alert(1)", "runs script in the page: never allowed, with or without a flag"),
            ("file", "file:///etc/passwd", "is not a web target: allowable only by flag"),
            ("view-source", "view-source:http://localhost:1/", "is allowable only by flag"),
            ("chrome", "chrome://version", "is not a web target and cannot be allowed"),
            ("ftp", "ftp://example.com/x", "is not a web target and cannot be allowed"),
            ("no-scheme-slashes", "//localhost:1/x", "has no scheme")):
        cli("sec-policy-scheme-%s" % slug, "P8-27", ["shoot", url, "--json"],
            "the target `%s` %s: refused:scheme before any browser starts" % (url, what), "security-policy")
    cli("sec-policy-scheme-javascript-never-allowed", "P8-27", ["shoot", "javascript:alert(1)", "--allow-scheme", "file", "--json"],
        "`--allow-scheme file` does not unlock `javascript:`: it stays refused", "security-policy")
    cli("sec-policy-scheme-allow-unknown", "P8-20", ["shoot", U, "--allow-scheme", "javascript", "--json"],
        "`--allow-scheme javascript` is not a scheme a caller may ask for: refused by the parser (exit 2)", "security-policy",
        parse={"stdout": "text"})
    cli("sec-policy-scheme-env-allows-file", "P8-27", ["shoot", "file:///etc/hostname", "--json"],
        "the `IRIS_ALLOW_SCHEMES=file` environment door unlocks `file:` exactly as the flag does (the case then stops at no-browser, "
        "which shows the scheme was accepted)", "security-policy", env=dict(ENV_NB, IRIS_ALLOW_SCHEMES="file"),
        expect={"stdout.preflight.reason": {"rule": "free-text"}, "stdout.reason": {"rule": "free-text"}})
    for slug, host, why in (
            ("wildcard-all", "*", "it would match every host"),
            ("wildcard-tld", "*.com", "a wildcard over a bare top-level domain"),
            ("ip-literal", "10.0.0.1", "an IP literal"),
            ("link-local", "169.254.169.254", "the link-local (metadata) range"),
            ("metadata-name", "metadata.google.internal", "a cloud instance-metadata name"),
            ("rebinding-service", "a.nip.io", "a DNS-rebinding service"),
            ("shared-suffix", "*.github.io", "a wildcard over a shared public suffix"),
            ("internal-name", "localhost", "an internal name (needs --allow-internal-hosts)")):
        cli("sec-policy-allow-host-%s" % slug, "P8-27", ["shoot", U, "--allow-host", host, "--json"],
            "`--allow-host %s` is refused (%s) before a browser starts: refused:allow-host" % (host, why), "security-policy")
    cli("sec-policy-allow-host-with-allow-all-hosts", "P8-27", ["shoot", U, "--allow-all-hosts", "--allow-host", "cdn.example.com", "--json"],
        "`--allow-all-hosts` and `--allow-host` together: the blanket wins and the answer says the blackhole was off",
        "security-policy", expect={"stdout.preflight.reason": {"rule": "free-text"}, "stdout.reason": {"rule": "free-text"}})
    cli("sec-policy-session-javascript", "P8-34", ["session", "open", "--url", "javascript:alert(1)", "--json"],
        "`session open` refuses `javascript:` as `shoot` does", "security-policy")
    cli("sec-policy-session-allow-host-wildcard", "P8-34", ["session", "open", "--url", U, "--allow-host", "*", "--json"],
        "`session open --allow-host '*'` is refused by the same validator `shoot` uses", "security-policy")

    # --- the blackhole itself, in a real browser: a page that asks for a second host ---------------------------------------
    page = ("<!doctype html><title>two hosts</title><body style=\"background:#fff\"><h1>second host</h1>"
            "<img src=\"http://localhost:$FIXTURE_PORT/pixel.png\" width=8 height=8 alt=\"\">")
    for slug, argv, what in (
            ("blackhole-default", ["shoot", "$FIXTURE_URL/two.html", "--json"],
             "by default every host but the target's fails to resolve: the page's image on `localhost` is blackholed"),
            ("blackhole-off", ["shoot", "$FIXTURE_URL/two.html", "--allow-all-hosts", "--json"],
             "`--allow-all-hosts` lifts the blackhole: the same image resolves (the answer says blackhole false)"),
            ("allow-host-internal", ["shoot", "$FIXTURE_URL/two.html", "--allow-host", "localhost", "--allow-internal-hosts", "--json"],
             "an internal name listed WITH `--allow-internal-hosts` resolves, and the answer says the isolation was widened")):
        cli("sec-policy-%s" % slug, "P8-32", argv, what, "security-policy", env=ENV_B, needs=["browser"],
            fixture={"files": {"two.html": page, "pixel.png": "not an image"}},
            expect={"stdout.preflight.port": {"rule": "bind", "name": "port"}}, timeout_s=120)

    # --- the MCP face --------------------------------------------------------------------------------------------------
    def shoot(slug, note, args, env=None, **kw):
        a = {"url": U}
        a.update(args)
        mcp("sec-policy-mcp-%s" % slug, "P8-40", [tool("iris_shoot", a)], note, "security-policy",
            env=env if env is not None else ENV_NB, **kw)

    shoot("scheme-javascript", "iris_shoot refuses `javascript:`", {"url": "javascript:alert(1)"})
    shoot("scheme-file", "iris_shoot refuses `file:`: over MCP the flag has no door", {"url": "file:///etc/passwd"})
    shoot("allow-hosts-wildcard", "iris_shoot refuses an `allow_hosts` of `*`", {"allow_hosts": ["*"]})
    shoot("allow-hosts-metadata", "iris_shoot refuses a cloud metadata name in `allow_hosts`",
          {"allow_hosts": ["metadata.google.internal"]})
    shoot("allow-hosts-not-a-list", "`allow_hosts` as a bare string instead of a list is refused, never read as one host",
          {"allow_hosts": "cdn.example.com"})
    shoot("allow-internal-without-host", "`allow_internal_hosts` with an internal name missing it is refused",
          {"allow_hosts": ["localhost"]})
    mcp("sec-policy-mcp-open-javascript", "P8-40", [tool("iris_open", {"url": "javascript:alert(1)"})],
        "iris_open refuses `javascript:`", "security-policy", env=ENV_NB)
    mcp("sec-policy-mcp-data-url", "P8-40", [tool("iris_shoot", {"url": "data:text/html,<h1>x</h1>"})],
        "Q-7: over MCP a `data:` URL answers `unreachable` (no host in url) although the CLI help lists `data:` as allowed by "
        "default. This is the frozen Python's answer, recorded as the oracle and not as the intended rule", "security-policy",
        env=ENV_B, needs=["browser"], held_on="Q-7", timeout_s=90)


_build()
