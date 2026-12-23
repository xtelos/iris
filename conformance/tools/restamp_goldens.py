#!/usr/bin/env python3
"""P8-13: carry the goldens' provenance stamp to the tree P8-13 changed, without re-recording them.

    python3 conformance/tools/restamp_goldens.py            # rewrite `recorded_with.iris_tree_sha256` of every golden that has the old one
    python3 conformance/tools/restamp_goldens.py --check    # exit 1 if any golden carries a stamp other than the contract's

A golden's header says which tree it was recorded from (`iris_tree_sha256`, the same measure `conformance/contract/` carries), and
`tests/test_conformance_harness.py` holds every golden to the contract's. D-9 allows two changes under `iris/` (P8-13), so the tree
moved, the contract was regenerated, and the stamp of every golden moved with it. Re-recording 1,400 goldens to move one header line is
not the evidence: the evidence is that a full replay of the NEW tree against the OLD goldens read every case equal except the ones whose
answer legitimately carries the new field (`version` in a registry iris rewrote), and those were re-recorded and read.

What this tool changes, and nothing else: the one header value. It refuses to run unless the tree under it is the one the contract names
(`iris_tree_sha256` of `conformance/contract/cli.json`), writes each file back only if the body is byte-for-byte what `record` writes, and
asserts that `observed`, `case_sha256` and every other header key are untouched. Run it once, after a replay that read the evidence above;
a later change under `iris/` is a D-9 or C-10 change and re-records what it moves.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
from conformance.harness import schema, suite  # noqa: E402

GOLDENS = os.path.join(ROOT, "conformance", "goldens")


def render(doc):
    """The bytes `suite.write_golden` writes."""
    return json.dumps(doc, indent=1, sort_keys=True) + "\n"


def contract_sha():
    with open(os.path.join(schema.CONTRACT_DIR, "cli.json"), encoding="utf-8") as fh:
        return json.load(fh)["meta"]["iris_tree_sha256"]


def golden_paths(root=GOLDENS):
    for dirpath, _dirs, files in os.walk(root):
        for name in sorted(files):
            if name.endswith(".json"):
                yield os.path.join(dirpath, name)


def restamp(path, want, write):
    """The stamp the golden carried if it was not `want` (and rewrite it when `write`), else None."""
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    doc = json.loads(text)
    header = doc.get("recorded_with", {})
    have = header.get("iris_tree_sha256")
    if have == want:
        return None
    if render(doc) != text:
        raise SystemExit("%s is not in the form `record` writes: refusing to rewrite it" % path)
    before = json.dumps({k: v for k, v in doc.items() if k != "recorded_with"}, sort_keys=True)
    kept = json.dumps({k: v for k, v in header.items() if k != "iris_tree_sha256"}, sort_keys=True)
    header["iris_tree_sha256"] = want
    after = json.dumps({k: v for k, v in doc.items() if k != "recorded_with"}, sort_keys=True)
    assert before == after and kept == json.dumps({k: v for k, v in header.items() if k != "iris_tree_sha256"}, sort_keys=True)
    if write:
        tmp = path + ".part"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(render(doc))
        os.replace(tmp, path)
    return have


def main(argv):
    check = "--check" in argv
    want = contract_sha()
    if suite.tree_sha256() != want:
        print("iris/ is not the tree conformance/contract/ names (iris_tree_sha256 differs): regenerate the contract first")
        return 2
    changed = [p for p in golden_paths() if restamp(p, want, write=not check) is not None]
    print("%d golden(s) %s" % (len(changed), "carry another stamp" if check else "restamped"))
    return 1 if check and changed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
