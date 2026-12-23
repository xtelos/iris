"""P8-22: the `profile-files` cases of `iris profiles`. A profile file (`~/.config/iris/profiles/<name>.json`) is data a person wrote and
`profiles` lists it, so these seed the files `iris learn --write` and a hand edit leave and read them through the listing `profiles` prints.

The five `learn` refusals that used to carry this tag run a verb the P8-22 flip does not own (`iris learn`, P8-43), so they moved
forward by name (SPEC C-16) to P8-43 with the tag `learn`; what is left here is what P8-22 flips: the READING of a file, whole and refused.
Every case is a CLI `profiles` with no browser. Each file is mode 0600 unless the case is about the mode: iris refuses a file others can
write, and a seeded file would take the caller's umask.
"""
import json

import gen_security_cases as gsc

PD = "$CFG/iris/profiles"


def doc(name, **over):
    out = {"format": 1, "name": name, "port": 39291, "routes": ["/", "/about"]}
    out.update(over)
    return out


def seed(*items, modes=None):
    """`items` are (filename, document-or-raw-text). A dict is JSON, a string is the file's exact text."""
    files, mode = {}, {}
    for filename, body in items:
        path = "%s/%s" % (PD, filename)
        files[path] = {"json": body} if isinstance(body, dict) else body
        mode[path] = "600"
    mode.update(modes or {})
    return {"files": files, "modes": mode}


def build():
    o, t = "P8-22", "profile-files"
    rich = doc("rich", port=43012, routes=["/", "/a", "#h"], canvas_routes=["/a"], settle=3, aliases=[["/", "/a"]],
               ready={"role": "button", "name": "Go", "nth": 1}, ready_by_route={"/a": {"text": "hello"}, "#h": {"role": "link", "name": "Home"}},
               ready_timeout=7, states=[{"name": "open", "route": "/a", "flow": "x.json"}], recur=True, a11y=True)
    gsc.cli("st-pf-rich-file-is-listed-whole", o, ["profiles", "--repo", "rich", "--json"],
            "a file that sets every optional key is listed with its routes, canvas routes, settle (a float), aliases, `ready` and `ready_by_route` (each spec in its own key order) and `ready_timeout`",
            t, state=seed(("rich.json", rich)))
    gsc.cli("st-pf-learn-shaped-file", o, ["profiles", "--repo", "learned", "--json"],
            "the file `iris learn --write` writes (format, name, port, routes, canvas_routes, settle rounded to one place) is read as written: kind `local`, settle 2.5",
            t, state=seed(("learned.json", doc("learned", port=43123, routes=["/", "/about", "#/graph"], canvas_routes=["#/graph"], settle=2.5))))
    gsc.cli("st-pf-list-sorts-local-names-among-the-shipped", o, ["profiles", "--json"],
            "files `alpha`, `demo` and `zeta` are listed in sorted order, each `local` with `shadows: false` (iris ships no profile; the id predates the removal of the shipped rows, which these names were sorted among)",
            t, state=seed(("alpha.json", doc("alpha", port=43021)), ("zeta.json", doc("zeta", port=43022)), ("demo.json", doc("demo", port=43023, routes=["/x"]))))
    gsc.cli("st-pf-file-with-no-routes-has-no-landing", o, ["profiles", "--repo", "bare", "--json"],
            "a file that names no route lists `landing: null` and empty `urls`: nothing is invented for it", t, state=seed(("bare.json", {"format": 1, "name": "bare", "port": 43031})))
    gsc.cli("st-pf-refused-group-writable", o, ["profiles", "--repo", "wide", "--json"],
            "a file others can write (mode 0666) is refused, so `wide` is an unknown repo and the reason names the skipped file and `chmod 600`",
            t, state=seed(("wide.json", doc("wide", port=43041)), modes={"%s/wide.json" % PD: "666"}))
    gsc.cli("st-pf-refused-not-json", o, ["profiles", "--repo", "broken", "--json"],
            "a file that is not JSON is skipped with the decoder's own words (`Expecting property name`), never half-loaded", t, state=seed(("broken.json", "{ not json")))
    gsc.cli("st-pf-refused-duplicate-key", o, ["profiles", "--repo", "dup", "--json"],
            "a repeated key is refused by name: which one wins would depend on the reader", t, state=seed(("dup.json", "{\"format\": 1, \"name\": \"dup\", \"port\": 1, \"port\": 2}")))
    gsc.cli("st-pf-refused-nan", o, ["profiles", "--repo", "nanny", "--json"],
            "a `NaN` number is refused by name (`json.loads` would take it and every comparison with it is false)", t,
            state=seed(("nanny.json", "{\"format\": 1, \"name\": \"nanny\", \"port\": 43051, \"settle\": NaN}")))
    gsc.cli("st-pf-refused-start-key", o, ["profiles", "--repo", "starter", "--json"],
            "a profile file is data: `start` would be a program iris runs, so the file is refused by that key", t,
            state=seed(("starter.json", doc("starter", port=43061, start="npm run dev"))))
    gsc.cli("st-pf-refused-name-mismatch", o, ["profiles", "--repo", "mismatch", "--json"],
            "a file is named for its profile: `mismatch.json` that says `other` is refused", t, state=seed(("mismatch.json", doc("other", port=43081))))
    gsc.cli("st-pf-refused-bad-ready-role", o, ["profiles", "--repo", "badready", "--json"],
            "a `ready` condition with a role iris does not read is refused with the constructor's sentence, so the repo is unknown", t,
            state=seed(("badready.json", doc("badready", port=43091, routes=["/a"], ready={"role": "nonsense", "name": "x"}))))
    gsc.cli("st-pf-refused-file-falls-back-to-the-shipped-profile", o, ["profiles", "--repo", "demo", "--json"],
            "a refused file named `demo` (`recur` is not a bool) leaves NOTHING under it: iris ships no profile to fall back to, so `demo` is an unknown repo and the reason names the skipped file "
            "(the id predates the removal of the shipped profiles, when the shipped one answered)", t,
            state=seed(("demo.json", doc("demo", port=43101, routes=["/x"], recur="yes"))))
    gsc.cli("st-pf-refused-files-are-not-listed", o, ["profiles", "--json"],
            "refused files (not JSON, a typo'd key, a bad name, a bad extension) are not rows of the listing: the one good file and nothing else", t,
            state=seed(("good.json", doc("good", port=43111)), ("junk.json", "{ nope"), ("typo.json", doc("typo", port=43112, colour="red")),
                       ("Bad Name.json", doc("Bad Name", port=43113)), ("readme.txt", "not a profile file")))
