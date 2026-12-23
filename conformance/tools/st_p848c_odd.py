"""P8-48c stage 4 (D-21, D-21b): the cases the odd inputs owe, RECORDED from the frozen Python like every other (C-16: each was handed whole to the Python until this stage).

What the front used to hand over from argv, and now answers, is read by TRUTHINESS in the frozen CLI, and the cases pin what the frozen verb says:

  * an EMPTY `--session`, `--url` or `--repo` is "not given" (`if args.session:`), so `observe`, `measure`, `look`, `baseline` and `session open` fall through to the profile lookup and say `unknown repo None`
    (or `unknown repo ''` for an empty `--repo`), `act --session ""` says it has no record of a session `''`, and a `measure` with no target at all is `refused:target` before any of that;
  * `look` with no target at all is the same `unknown-repo` over `None`;
  * `prove` with NO target, or `--repo ""` alone, has a `url` of `None` in the frozen verb: it skips the target policy, and (with a browser) the baseline is `unreachable` (`no host in url None`), so the run is
    `refused:not-passing` over a `null` url; with no browser it is `unverified` over a `null` url; `prove --url ""` is `refused:scheme` over `""`;
  * an integer past 64 bits is printed back digit for digit (`observe --budget`, `look --grid`) or turned into a float first (`look --at 99999999999999999999,5` is the point `(100000000000000000000, 5)`),
    and a bare `measure --dpr` of that size is launched as written.

What is NOT here, because the frozen Python ends in a TRACEBACK (a traceback cannot be a golden, D-4): `look --repo REPO` that resolves with no `--route` (`profiles.url_for(profile, None)` raises
`AttributeError`) and `learn` of a url `urlsplit` raises on once a browser exists or `--write` is asked (`ValueError: Invalid IPv6 URL`). Each answers a named refusal in the verb's own shape (a Rust test, and an
intended difference in `conformance/ALLOWED-DIFFERENCES.md`); the same url with NO browser IS here, because the browser check comes first and the Python answers it.

The pages are language-neutral HTML in the case's `fixture`.
"""
import gen_security_cases as gsc
from gen_security_cases import ENV_B, ENV_NB

OWNER = "P8-48c"
PAGE = "<!doctype html><meta charset=utf-8><title>t</title><style>body{margin:0;font:16px sans-serif}</style><h1>Dashboard</h1><button>Go</button><a href='/x'>link</a><p>Real content that renders.</p>"
#: the one-shot's own clock and process fields: bound or ranged, never a recorded literal (the P8-35 rules)
OBS = {
    "stdout.session": {"rule": "bind", "name": "session"},
    "stdout.pid": {"rule": "bind", "name": "pid"},
    "stdout.artifact_dir": {"rule": "bind", "name": "dir"},
    "stdout.preflight.port": {"rule": "bind", "name": "port"},
    "stdout**.watched": {"rule": "range", "min": 0, "max": 30},
    "stdout**.stable_for": {"rule": "range", "min": 0, "max": 30},
}
MEAS = {"stdout.preflight.port": {"rule": "bind", "name": "port"}}
BIG = "99999999999999999999"


def no_browser(slug, argv, note, tag):
    gsc.cli("st-p848c-odd-" + slug, OWNER, argv + ["--json"], note, tag, env=ENV_NB)


def real(slug, argv, note, tag, expect, **kw):
    gsc.cli("st-p848c-odd-" + slug, OWNER, argv + ["--json"], note, tag, env=ENV_B, needs=["browser"], fixture={"files": {"page.html": PAGE}}, expect=dict(expect), timeout_s=kw.pop("timeout_s", 240), **kw)


def build():
    # --- an empty target is "not given" (item 8): no browser starts, `unknown-repo` over None, or over '' for an empty repo --------------------------------------------------
    no_browser("act-empty-session-click", ["act", "--session", "", "--verb", "click", "--ref", "e1"],
               "`act --session '' --verb click --ref e1`: an empty session is a session nobody recorded, `no-such-session` naming `''`, exit 1 (the front used to hand it to the Python)", "act")
    no_browser("act-empty-session-steps", ["act", "--session", "", "--steps", "[]"],
               "`act --session '' --steps []`: the same refusal with the verb `steps`, decided before the batch is read", "act")
    for verb, extra in (("observe", []), ("look", []), ("measure", ["--ref", "e1"])):
        for flag in ("--session", "--url"):
            no_browser("%s-empty%s" % (verb, flag[1:]), [verb, flag, ""] + extra,
                       "`%s %s ''%s`: an empty %s is read as not given (`if args.%s:`), so the run falls through to the profile lookup of a repo nobody named: `unknown-repo`, `unknown repo None`, exit 1, no browser"
                       % (verb, flag, " --ref e1" if extra else "", flag[2:], flag[2:]), verb)
        no_browser("%s-empty-repo" % verb, [verb, "--repo", ""] + extra,
                   "`%s --repo ''%s`: an empty repo is the lookup of the name `''`: `unknown-repo`, `unknown repo ''`" % (verb, " --ref e1" if extra else ""), verb)
    no_browser("measure-empty-session-names-no-target", ["measure", "--session", ""],
               "`measure --session ''` with no ref, selector or locator: `refused:target` (`name at least one target`), which `cmd_measure` says BEFORE it reads the session, so an empty session never gets as far as `unknown-repo`", "measure")
    no_browser("look-no-target", ["look"], "`look` with no `--session`, `--url` or `--repo`: `unknown-repo` over None, `unknown repo None` (the front used to hand it to the Python)", "look")
    no_browser("look-unknown-repo-with-no-route", ["look", "--repo", "nosuchrepo"],
               "`look --repo nosuchrepo` with no `--route`: the lookup fails first, so the answer is `unknown-repo`; only a repo that RESOLVES reaches the `url_for(profile, None)` that raises", "look")
    for flag in ("--session", "--url", "--repo"):
        no_browser("baseline-record-empty" + flag[1:], ["baseline", "record", "x", flag, ""],
                   "`baseline record x %s ''`: an empty %s is not a target, so the run is the lookup of a repo nobody named, `unknown-repo`" % (flag, flag[2:]), "baseline")
    no_browser("session-open-empty-url", ["session", "open", "--url", ""], "`session open --url ''`: an empty url is not a target, `unknown-repo` over `unknown repo None`, exit 1, no browser", "session-open")
    no_browser("session-open-empty-repo", ["session", "open", "--repo", ""], "`session open --repo ''`: the lookup of the name `''`, `unknown repo ''`", "session-open")

    # --- `prove` with no target, or an empty one (item 9) ---------------------------------------------------------------------------------------------------------------------
    no_browser("prove-no-target-no-browser", ["prove"], "`prove` with no `--url` and no `--repo` and no browser: the frozen verb's `url` is None, which skips the target policy and reaches the browser check, `unverified` over a `null` url", "prove")
    no_browser("prove-empty-repo-no-browser", ["prove", "--repo", ""], "`prove --repo ''` alone is the same run as no target (`if args.repo:` is false), so it is the same `unverified` over a `null` url", "prove")
    no_browser("prove-empty-url", ["prove", "--url", ""], "`prove --url ''`: an empty url is a url, and the target policy refuses it by name, `refused:scheme` over `''`, with no browser needed", "prove")
    no_browser("prove-state-with-no-target", ["prove", "--state", "cart"],
               "`prove --state cart` with no target: `--state` is a profile concept and there is no profile, so `refused:no-state` over `''`, before the policy and the browser", "prove")
    no_browser("learn-empty-url", ["learn", ""], "`learn ''`: an empty url has no scheme, `refused:scheme`", "learn")
    no_browser("learn-url-urlsplit-raises-no-browser", ["learn", "http://[::1"],
               "`learn http://[::1` with no browser: the browser check comes BEFORE the preflight that parses the url, so the frozen verb answers `unverified` and never reaches the `ValueError` its traceback names", "learn")
    no_browser("learn-url-userinfo-bracket-no-browser", ["learn", "https://a]b@h/"],
               "`learn https://a]b@h/` with no browser: the same order, `unverified` first", "learn")
    real("prove-no-target-with-a-browser", ["prove"],
         "`prove` with no target and a browser: the baseline of a `None` url is `unreachable` (`no host in url None`), so the run is `refused:not-passing` over a `null` url, the baseline's `preflight` says port 80 and no host, exit 1",
         "prove", {}, timeout_s=300)
    real("prove-empty-repo-with-a-browser", ["prove", "--repo", ""],
         "`prove --repo ''` with a browser: the same run as no target, `refused:not-passing` over a `null` url", "prove", {}, timeout_s=300)

    # --- an integer past 64 bits (item 11): the Python's unbounded integer prints back digit for digit ---------------------------------------------------------------------
    real("observe-budget-past-64-bits", ["observe", "--url", "$FIXTURE_URL/page.html", "--settle", "0", "--budget", BIG],
         "`observe --budget %s` on a page: nothing is cut, `observed`, and the `budget` key and the `char budget` of the summary print the number exactly (it is not 9223372036854775807)" % BIG, "observe", OBS)
    real("observe-budget-negative-past-64-bits", ["observe", "--url", "$FIXTURE_URL/page.html", "--settle", "0", "--budget", "-" + BIG],
         "`observe --budget -%s`: every row is cut, `observed-partial`, and the reason names `the char budget of -%s` in full" % (BIG, BIG), "observe", OBS)
    real("look-grid-past-64-bits", ["look", "--url", "$FIXTURE_URL/page.html", "--settle", "0", "--grid", BIG],
         "`look --grid %s`: a grid iris cannot draw, `unverified:no-target` naming the number in full and carrying it as the `grid` key" % BIG, "look", OBS)
    real("look-budget-past-64-bits", ["look", "--url", "$FIXTURE_URL/page.html", "--settle", "0", "--budget", BIG],
         "`look --budget %s`: nothing is cut and the look is `looked` (the budget is not printed back)" % BIG, "look", OBS)
    real("look-at-past-64-bits", ["look", "--url", "$FIXTURE_URL/page.html", "--settle", "0", "--at", BIG + ",5"],
         "`look --at %s,5`: the point is read as the float 1e20 and printed `(100000000000000000000, 5)`, `unverified:offscreen` of the 1280x800 viewport" % BIG, "look", OBS)
    real("measure-nth-past-64-bits", ["measure", "--url", "$FIXTURE_URL/page.html", "--role", "button", "--nth", BIG],
         "`measure --role button --nth %s`: `refused:target`, `nth must be a whole number from 0 to 9999` (the number is not printed back)" % BIG, "measure", MEAS)
    real("measure-dpr-past-64-bits", ["measure", "--url", "$FIXTURE_URL/page.html", "--selector", "h1", "--dpr", BIG],
         "`measure --dpr %s`: a bare int with no range, launched as written (`--force-device-scale-factor=%s`), and the page gives a viewport that is not a layout: `unverified:measure`" % (BIG, BIG), "measure", MEAS)
