"""Pin the credited `install.edit` seams of the cases (the cutover harness): `python3 conformance/tools/pin_install_edits.py [--write]`.

`schema.edit_kind_problem` reads a credited seam (`constant`, `cdp-rename`) against the SOURCE of the frozen tree (`iris/*.py`) when a case loads: one module-level
UPPER_CASE number given another, or one `X.call("Domain.command", ...)` renamed `Domain.commandNo`. The frozen tree is going; the check is a fact about an edit and the
source it was recorded against, so it is made ONCE, here, and kept as a pin (`conformance/contract/install-edits.json`: the SHA-256 of the kind and the edit).
The loader accepts a credited edit without the tree only when its pin is in the file.

This tool needs the frozen tree (it is the last thing that reads it: it dies, or moves to the tag, with `iris/`). Without `--write` it prints what the file should hold
and exits 1 when the committed file differs; with it, it rewrites the file. The file holds nothing a reader cannot re-derive from the cases and the tag.
"""
import glob
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, ROOT)

from conformance.harness import schema  # noqa: E402


def derive():
    """`{pin: {"kind": ..., "case": first case id, "file": path}}` for every credited edit, each read against the real source. Raises when one does not hold."""
    pins = {}
    for path in sorted(glob.glob(os.path.join(schema.CONFORMANCE, "cases", "*", "*.json"))):
        with open(path, encoding="utf-8") as fh:
            case = json.load(fh)
        inst = case.get("install") if isinstance(case, dict) else None
        if not inst or not inst.get("edit") or inst.get("kind") not in schema.CREDITED_EDIT_KINDS:
            continue
        why = schema.edit_kind_problem(inst["edit"], inst["kind"], read=schema.real_source)
        if why:
            raise SystemExit("%s: %s" % (case["id"], why))
        pins.setdefault(schema.edit_pin(inst["kind"], inst["edit"]),
                        {"kind": inst["kind"], "case": case["id"], "files": sorted(inst["edit"])})
    return pins


def render(pins):
    return json.dumps({"about": "see conformance/tools/pin_install_edits.py: credited install.edit seams read against the frozen source, pinned by the hash of the kind and the edit",
                       "edits": {k: pins[k] for k in sorted(pins)}}, indent=1, sort_keys=True) + "\n"


def main(argv):
    text = render(derive())
    if "--write" in argv:
        with open(schema.INSTALL_EDITS_PINS, "w", encoding="utf-8") as fh:
            fh.write(text)
        print("wrote %s (%d pins)" % (schema.INSTALL_EDITS_PINS, text.count('"kind"')))
        return 0
    try:
        with open(schema.INSTALL_EDITS_PINS, encoding="utf-8") as fh:
            have = fh.read()
    except OSError:
        have = None
    if have != text:
        print("conformance/contract/install-edits.json is stale: run `python3 conformance/tools/pin_install_edits.py --write`")
        return 1
    print("ok: %d pins" % text.count('"kind"'))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
