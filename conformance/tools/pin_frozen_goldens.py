"""List the case ids whose committed golden the frozen Python recorded (the cutover harness): `python3 conformance/tools/pin_frozen_goldens.py [--write]`.

`record --oracle rust` refuses these ids (`golden-was-frozen`): deleting a golden does not make its case a new one, and a golden recorded from the Rust is a regression pin, never
parity. The set is written once, from the goldens' own `recorded_with.impl` (no tree needed), and kept in `conformance/contract/frozen-goldens.json`. `--write` only ever adds (a retired
case stays in it), but nothing in THIS tool stops a hand edit from removing an id: what holds the set is the count and SHA-256 pinned in `conformance/tests/test_cutover.py`
(`FROZEN_IDS_COUNT`, `FROZEN_IDS_SHA256`), so removing an id, or deleting a golden together with its id, turns that test red, and moving the pin is a diff for the owner (shrinking the set
turns a parity golden into a quiet pin). Without `--write` the tool exits 1 when the file lacks an id a frozen golden holds.
"""
import glob
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, ROOT)

from conformance.harness import schema, suite  # noqa: E402


def derive():
    ids = set()
    for path in glob.glob(os.path.join(schema.CONFORMANCE, "goldens", "*", "*.json")):
        with open(path, encoding="utf-8") as fh:
            if json.load(fh).get("recorded_with", {}).get("impl") == suite.ORACLE_FROZEN:
                ids.add(os.path.basename(path)[:-5])
    return ids


def main(argv):
    have, now = suite.frozen_ids(), derive()
    if "--write" in argv:
        doc = {"about": "case ids whose golden the frozen Python recorded; see conformance/tools/pin_frozen_goldens.py", "ids": sorted(have | now)}
        with open(suite.FROZEN_GOLDENS, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=1)
            fh.write("\n")
        print("wrote %s (%d ids)" % (suite.FROZEN_GOLDENS, len(doc["ids"])))
        return 0
    missing = sorted(now - have)
    if missing:
        print("conformance/contract/frozen-goldens.json lacks %d id(s), first %s: run `python3 conformance/tools/pin_frozen_goldens.py --write`" % (len(missing), missing[0]))
        return 1
    print("ok: %d ids" % len(have))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
