"""P8-45 stage 1: `iris timeline validate` (C-26), RECORDED from the frozen `python3 -m iris.timeline_schema`.

The module is a side entry point, not a verb, so the case key `side: "timeline"` (`conformance/harness/schema.py: SIDE_ENTRIES`) tells the harness to record the golden from the module over the same files
and to hand any other binary `timeline validate FILE...`. The files are drawn from the differential corpus (`rust/crates/iris-ritual/tests/data/timeline-differential.json`, built by
`tests/timeline_port.py` from the frozen validator): the documents that hold the schema, the real sidecars of four takes the frozen recorder made, the planted bad documents that cover the most
rejection sites per byte, the argument shapes that do not print the usage line, and a film whose hash the sidecar names (and one that it does not). The usage lines are NOT cases: the first word
of one names the program (`python3 -m iris.timeline_schema` against `iris timeline validate`), which is the one difference of that line and is held by the differential (a recorded replay and a live pair).
All of it is a validator over files: no browser, no seam, no network.
"""
import base64
import json
import os

import gen_security_cases as gsc

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CORPUS = os.path.join(ROOT, "rust", "crates", "iris-ritual", "tests", "data", "timeline-differential.json")
OWNER = "P8-45"
TAG = "side-timeline"
ENV = {}
#: the planted bad documents: the greedy cover of the corpus' rejection sites by size, plus the byte-level shapes (not JSON, not an object, a lone surrogate, a NaN path, an unhashable mark).
BYTES_ROWS = ["bytes-nan-paths", "bytes-surrogate-key", "bytes-array", "bytes-unhashable-mark-n"]
GOOD_ROWS = ["base:good", "base:kitchen", "base:live", "base:slice-b", "real:a", "real:b", "real:c", "real:e"]
PLANTED_ROWS = [
    "plant:good:file/recorder_span_seconds=3", "plant:good:timeline/steps/1/ran=2", "plant:good:timeline/steps/0=30", "plant:slice-b:timeline/marks/1/track=30",
    "plant:kitchen:file/recorder_span_seconds=3", "plant:good:timeline/steps/1/regions/0=30", "plant:slice-b:timeline/marks/0/n=7", "plant:slice-b:timeline/marks/0/seen=0",
]
#: argument shapes with a film (only the bare no-argument shape prints the usage line, and stays with the differential)
ARG_ROWS = ["args-film-missing-path", "args-film-and-two", "args-film-no-sidecar", "args-film-twice", "args-film-hash-not-text", "args-film-dir", "args-film-matches", "args-film-differs", "args-film-no-hash", "args-film-missing", "args-film-after", "args-missing-file", "args-two-files", "args-empty-path"]


def _slug(ident):
    return "".join(c if c.isalnum() else "-" for c in ident).strip("-").lower()


def _file(row):
    """The seeded content of a corpus row's file: `{"json": doc}` when the text is JSON that survives `json.dumps`, else the raw text (no `$`: the seeder expands those)."""
    text = row["text"]
    try:
        doc = json.loads(text)
        if json.loads(json.dumps(doc, indent=2)) == doc and "NaN" not in text and "Infinity" not in text:
            return {"json": doc}
    except (ValueError, RecursionError):
        pass
    return text


def build():
    with open(CORPUS, encoding="utf-8") as fh:
        rows = {r["id"]: r for r in json.load(fh)["cases"]}
    for ident in GOOD_ROWS + PLANTED_ROWS + BYTES_ROWS:
        row = rows[ident]
        content = _file(row)
        if isinstance(content, str) and "$" in content:
            continue
        verdict = "holds the schema" if row["code"] == 0 else "is refused (exit %d)" % row["code"]
        gsc.cli("st-cli-tl-" + _slug(ident)[:50], OWNER,
                ["timeline", "validate", "$TMP/sidecar.json"],
                "`iris timeline validate` of the corpus document `%s` (%s): the module's own sentences and exit code, byte for byte" % (ident, verdict),
                TAG, env=ENV, parse={"stdout": "text"}, side="timeline", state={"files": {"$TMP/sidecar.json": content}})
    for ident in ARG_ROWS:
        row = rows[ident]
        argv = ["timeline", "validate"] + [{"@FILE@": "$TMP/sidecar.json", "@FILM@": "$TMP/take.mp4", "@NOFILM@": "$TMP/no-film.mp4", "@NOFILE@": "$TMP/nothing-here.json"}.get(a, a)
                                          for a in row["args"]]
        files = {}
        if "text" in row:
            files["$TMP/sidecar.json"] = _file(row)
        if "film_b64" in row:
            files["$TMP/take.mp4"] = {"base64": row["film_b64"]}
        if any(a.startswith("@") and a not in ("@FILE@", "@FILM@", "@NOFILM@", "@NOFILE@") for a in row["args"]):
            continue
        if ident == "args-two-files":
            files["$TMP/sidecar.json"] = files.get("$TMP/sidecar.json", _file(rows["base:good"]))
        gsc.cli("st-cli-tl-" + _slug(ident)[:50], OWNER, argv,
                "`iris timeline validate %s` (the corpus shape `%s`): the film's hash read against the one the sidecar names, a missing file and two files, as the module does" % (" ".join(row["args"]) or "(no argument)", ident),
                TAG, env=ENV, parse={"stdout": "text"}, side="timeline", state={"files": files} if files else {})
