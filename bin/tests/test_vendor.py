"""P7-45: the vendored GIF encoder is exactly the file that was reviewed, and everything that says so.

`rust/crates/iris-js/assets/gifenc/gifenc.js` is gifenc 1.0.3 (MIT AND MPL-2.0), byte for byte the upstream build. The pin is:

  1. the FILE (its bytes),
  2. `rust/crates/iris-js/assets/MANIFEST.json` (its entry), judged by `bin/vendor-check`,
  3. the literal in THIS file (`SHA256`, written out below, the place a reviewer sees an edit),
  4. the literals of the Rust loader (`rust/crates/iris-media/src/cut/vendor.rs`, re-hashed at every `--gif` run and pinned
     by `rust/crates/iris-media/tests/vendor_pin.rs`),
  5. the notices beside it.

The negative controls run on a COPY of the asset directory (never the working tree): one flipped byte fails the file pin;
a flipped byte WITH the manifest edited to match passes the gate's own check and still fails the literal here, which is
the point of keeping the hash in more than one place. What the run-time loader answers to each tampering is the Rust
test's (`vendor_pin.rs`).
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from bin.tests.vendor_pin import VENDOR_REL, VendorPin, REPO_ROOT

#: The pin, as LITERALS. They are deliberately not read from the manifest or from the Rust loader: the test
#: that compares a value to itself proves nothing.
SHA256 = "ab1ff6a05a05ddb85f642ae4c3f96d9e69e56fcfc472982172b088344e0fdb59"
SIZE = 22617
LICENSE_MD_SHA256 = "47bc590c39d8ccccfc544875a9faebf44bafa828ef20315b396b5d0629f0cfd6"
COMMIT = "15e2c3e65ed03c977b42fec48de59b05ee9b9f54"

VENDOR = os.path.join(REPO_ROOT, *VENDOR_REL.split("/"))
GIFENC_DIR = os.path.join(VENDOR, "gifenc")

#: What a manifest licence expression may be made of. Anything else (GPL, LGPL, AGPL, NOASSERTION, an
#: unknown id, an exception clause) is a vendoring decision that needs a ruling and a widened list here.
SPDX_ALLOWED = frozenset({"MIT", "MPL-2.0", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC"})


def spdx_ok(expression, allowed=SPDX_ALLOWED):
    """True when `expression` is made only of allowed ids joined by AND / OR (parentheses allowed)."""
    if not isinstance(expression, str) or not expression.strip():
        return False
    tokens = re.findall(r"\(|\)|[A-Za-z0-9.+-]+", expression)
    if "".join(tokens) != re.sub(r"\s+", "", expression):
        return False                       # a character the grammar has no place for
    depth, expect_id = 0, True
    for tok in tokens:
        if tok == "(":
            if not expect_id:
                return False
            depth += 1
        elif tok == ")":
            if expect_id or depth == 0:
                return False
            depth -= 1
        elif tok in ("AND", "OR"):
            if expect_id:
                return False
            expect_id = True
        else:
            if not expect_id or tok not in allowed:
                return False
            expect_id = False
    return depth == 0 and not expect_id


def _copy_vendor(tmp):
    """A throwaway tree holding a copy of the asset directory (the layout bin/vendor-check and `VendorPin` read)."""
    root = os.path.join(tmp, "tree")
    shutil.copytree(VENDOR, os.path.join(root, *VENDOR_REL.split("/")))
    return root


def _flip(path, offset=100):
    with open(path, "rb") as fh:
        data = bytearray(fh.read())
    data[offset] ^= 0x01
    with open(path, "wb") as fh:
        fh.write(bytes(data))


def _vendor_check(root):
    return subprocess.run([sys.executable, os.path.join(REPO_ROOT, "bin", "vendor-check"), root],
                          capture_output=True, text=True, timeout=60)



#: Every token whose presence in the vendored text would mean network, dynamic code, a worker or a way out
#: of the page (P7-45 review I-6 added `Function(`, `.constructor`, `globalThis`, `postMessage`, `setTimeout`,
#: `setInterval` and `__proto__`). A substring scan can be beaten, so this is a re-vendor-time tripwire for a
#: pinned file, not a sandbox: the sandbox is the blackholed scratch Chrome.
FORBIDDEN_APIS = ("fetch(", "XMLHttpRequest", "WebSocket", "Worker", "WebAssembly", "eval", "Function(",
                  "new Function", ".constructor", "import(", "importScripts", "navigator", "document.",
                  "window.", "globalThis", "postMessage", "setTimeout", "setInterval", "__proto__",
                  "sendBeacon", "require(", "process.", "localStorage", "EventSource", "Image(")


def forbidden_apis_in(src):
    return [needle for needle in FORBIDDEN_APIS if needle in src]

class TestGifencIsPinned(VendorPin, unittest.TestCase):
    """The shared P7-01 pin test: file, manifest and the literal below agree, the manifest declares the
    licence, and the gate's own check passes on this tree."""
    PATH = "gifenc/gifenc.js"
    SHA256 = SHA256
    LICENSE = "MIT AND MPL-2.0"

    def test_the_size_is_pinned_as_a_literal_too(self):
        self.assertEqual(os.path.getsize(os.path.join(GIFENC_DIR, "gifenc.js")), SIZE)
        self.assertEqual(self._manifest_entry()["bytes"], SIZE)

    def test_the_manifest_names_where_it_came_from(self):
        e = self._manifest_entry()
        self.assertEqual((e["name"], e["version"]), ("gifenc", "1.0.3"))
        self.assertEqual(e["commit"], COMMIT)
        self.assertEqual(e["tag"], "v1.0.3")
        self.assertIs(e["scratch_only"], True)
        self.assertEqual(e["license_declared"], "MIT")
        self.assertEqual(e["license_concluded"], "MIT AND MPL-2.0")
        urls = " ".join(e["source"])
        self.assertIn(COMMIT, urls)
        self.assertIn("registry.npmjs.org/gifenc/-/gifenc-1.0.3.tgz", urls)
        self.assertIn("pnnquant2.js", e["notice_text"])
        self.assertEqual(e["options_pinned"]["quantize"], {"format": "rgb444"})
        self.assertEqual(e["options_pinned"]["applyPalette"], {"format": "rgb444"})

    def test_the_file_is_unedited_upstream_text(self):
        """No header was prepended (byte identity with upstream is the whole claim): the first and last
        lines are the build's own."""
        with open(os.path.join(GIFENC_DIR, "gifenc.js"), "rb") as fh:
            data = fh.read()
        self.assertTrue(data.startswith(b"var __defProp = Object.defineProperty;\n"))
        self.assertTrue(data.endswith(b"//# sourceMappingURL=gifenc.js.map\n"))
        self.assertNotIn(b"\r", data)

    def test_the_file_uses_no_network_or_dynamic_code_api(self):
        """The auditable surface, asserted: no fetch, XHR, WebSocket, worker, wasm, eval, dynamic import,
        navigator or document access in the vendored text (a re-vendor that grew one needs a new review)."""
        with open(os.path.join(GIFENC_DIR, "gifenc.js"), encoding="utf-8") as fh:
            src = fh.read()
        self.assertEqual(forbidden_apis_in(src), [])

    def test_the_scan_catches_each_dynamic_code_spelling_it_lists(self):
        """P7-45 review I-6: the list once lacked a bare `Function(` and `.constructor`, so
        `Function('...')()` and `[].constructor.constructor('...')()` passed. Each planted spelling is found."""
        planted = ("Function('return 1')()", "new Function('return 1')", "[].constructor.constructor('x')()",
                   "(0, eval)('1')", "globalThis.fetch", "self.postMessage(1)", "setTimeout('x', 1)",
                   "x.__proto__", "fetch('http://x')", "new WebSocket('ws://x')", "new Worker('x')",
                   "import('x')", "document.write('x')", "window.name", "navigator.sendBeacon('x')")
        for text in planted:
            self.assertTrue(forbidden_apis_in("var a = 1;\n" + text + ";\n"), text)
        self.assertEqual(forbidden_apis_in("function nextByte(f) { return f(1); }"), [])


class TestTheNoticesShip(unittest.TestCase):
    def read(self, name):
        with open(os.path.join(GIFENC_DIR, name), encoding="utf-8") as fh:
            return fh.read()

    def test_the_mit_licence_is_verbatim(self):
        with open(os.path.join(GIFENC_DIR, "LICENSE.md"), "rb") as fh:
            self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), LICENSE_MD_SHA256)
        self.assertIn("Copyright (c) 2017 Matt DesLauriers", self.read("LICENSE.md"))

    def test_the_mpl_text_ships(self):
        body = self.read("MPL-2.0.txt")
        self.assertTrue(body.startswith("Mozilla Public License Version 2.0"))
        self.assertGreater(len(body), 15000)

    def test_the_notice_states_both_licences_and_the_source_form(self):
        body = self.read("NOTICE")
        self.assertIn("MIT AND MPL-2.0", body)
        self.assertIn("PnnQuant.js", body)
        self.assertIn(COMMIT, body)
        self.assertIn(SHA256, body)
        self.assertIn("src/pnnquant2.js", body)

    def test_the_notice_credits_the_lzw_encoders_authors_and_says_the_licence_reading_is_not_legal_review(self):
        """P7-45 review I-7. The names are the ones src/lzwEncode.js's own header comment carries at the
        pinned commit (the build output dropped that comment); the licence conclusion is stated to be an
        engineer's reading everywhere it is made."""
        body = " ".join(self.read("NOTICE").split())      # a name may wrap across a line
        for name in ("Kevin Weiner", "Thibault Imbert", "Johan Nordberg", "David Rowley", "Spencer W. Thomas",
                     "Jim McKie", "Steve Davies", "Ken Turkowski", "James A. Woods", "Joe Orost",
                     "Mathieu Henri", "lzwEncode.js"):
            self.assertIn(name, body, name)
        self.assertIn("NOT legal review", body)
        with open(os.path.join(VENDOR, "MANIFEST.json"), encoding="utf-8") as fh:
            entry = [e for e in json.load(fh)["files"] if e["path"] == "gifenc/gifenc.js"][0]
        self.assertIn("not legal review", entry["notice_text"])
        self.assertIn("Johan Nordberg", entry["notice_text"])

    def test_every_file_is_listed_with_an_spdx_licence(self):
        with open(os.path.join(VENDOR, "MANIFEST.json"), encoding="utf-8") as fh:
            files = [e for e in json.load(fh)["files"] if e["path"].startswith("gifenc/")]
        # the directory also holds iris's own in-page scripts (licence `MIT OR Apache-2.0`, the project's); the vendored
        # third-party code is the `gifenc/` directory, and nothing else may join it without a ruling and a widened list here
        self.assertEqual(sorted(e["path"] for e in files),
                         ["gifenc/LICENSE.md", "gifenc/MPL-2.0.txt", "gifenc/NOTICE", "gifenc/gifenc.js"])
        for e in files:
            self.assertTrue(spdx_ok(e["license"]), e)
            for key in ("license_declared", "license_concluded"):
                if key in e:
                    self.assertTrue(spdx_ok(e[key]), (e["path"], key))
        top = [e for e in files if e["path"] == "gifenc/gifenc.js"][0]
        self.assertEqual(top["license"], "MIT AND MPL-2.0")

    def test_the_gitattributes_line_keeps_a_checkout_from_rewriting_the_pin(self):
        with open(os.path.join(REPO_ROOT, ".gitattributes"), encoding="utf-8") as fh:
            self.assertIn("rust/crates/iris-js/assets/** -text", fh.read().split("\n"))


class TestTheSpdxAllowlist(unittest.TestCase):
    def test_allowed_expressions(self):
        for expr in ("MIT", "MPL-2.0", "MIT AND MPL-2.0", "MIT OR Apache-2.0", "(MIT OR ISC) AND BSD-3-Clause",
                     "BSD-2-Clause"):
            self.assertTrue(spdx_ok(expr), expr)

    def test_everything_else_fails(self):
        for expr in ("", "   ", None, 7, "AGPL-3.0", "GPL-3.0-or-later", "LGPL-2.1-or-later", "NOASSERTION",
                     "MIT AND GPL-3.0", "MIT AND", "AND MIT", "MIT MIT", "MIT WITH Classpath-exception-2.0",
                     "MIT AND (MPL-2.0", "MIT)", "mit", "MIT; rm -rf", "SEE LICENSE IN LICENSE"):
            self.assertFalse(spdx_ok(expr), repr(expr))


class TestNegativeControls(unittest.TestCase):
    """Each control is a throwaway copy of the asset directory. They prove the guards BITE."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="iris-test-vendor-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.root = _copy_vendor(self.tmp)
        self.vdir = os.path.join(self.root, *VENDOR_REL.split("/"))
        self.js = os.path.join(self.vdir, "gifenc", "gifenc.js")

    def pin(self):
        class Pin(VendorPin, unittest.TestCase):
            ROOT = self.root
            PATH = "gifenc/gifenc.js"
            SHA256 = SHA256
            LICENSE = "MIT AND MPL-2.0"
        return Pin

    def run_pin(self, name):
        pin = self.pin()(name)
        try:
            getattr(pin, name)()
        except AssertionError:
            return False
        return True

    def _declared_size_is_the_files(self):
        """The manifest's `bytes` for the gifenc entry is the literal SIZE and the size of the copy's file (the pin class has no size test)."""
        with open(os.path.join(self.vdir, "MANIFEST.json"), encoding="utf-8") as fh:
            entry = [e for e in json.load(fh)["files"] if e["path"] == "gifenc/gifenc.js"][0]
        return entry["bytes"] == SIZE == os.path.getsize(self.js)

    def test_the_copy_itself_is_clean(self):
        self.assertEqual(_vendor_check(self.root).returncode, 0)
        self.assertTrue(self.run_pin("test_the_file_on_disk_is_the_pinned_one"))

    def test_one_flipped_byte_fails_the_gate_and_the_literal(self):
        _flip(self.js)
        self.assertEqual(_vendor_check(self.root).returncode, 1)
        self.assertFalse(self.run_pin("test_the_file_on_disk_is_the_pinned_one"))

    def test_a_flipped_byte_with_the_manifest_edited_to_match_still_fails(self):
        _flip(self.js)
        with open(self.js, "rb") as fh:
            new = hashlib.sha256(fh.read()).hexdigest()
        mpath = os.path.join(self.vdir, "MANIFEST.json")
        with open(mpath, encoding="utf-8") as fh:
            doc = json.load(fh)
        for e in doc["files"]:
            if e["path"] == "gifenc/gifenc.js":
                e["sha256"] = new
        with open(mpath, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        # the gate's own check is satisfied: file and manifest agree ...
        self.assertEqual(_vendor_check(self.root).returncode, 0)
        # ... and the independent literal is not
        self.assertFalse(self.run_pin("test_the_file_on_disk_is_the_pinned_one"))
        self.assertFalse(self.run_pin("test_the_manifest_pins_the_same_hash"))

    def test_a_same_size_replacement_is_caught_by_the_hash_not_the_size(self):
        with open(self.js, "rb") as fh:
            data = fh.read()
        with open(self.js, "wb") as fh:
            fh.write(b"x" * len(data))
        self.assertEqual(os.path.getsize(self.js), SIZE)
        self.assertEqual(_vendor_check(self.root).returncode, 1)
        self.assertFalse(self.run_pin("test_the_file_on_disk_is_the_pinned_one"))

    def test_a_truncated_file_fails_the_gate_and_the_size_literal(self):
        with open(self.js, "r+b") as fh:
            fh.truncate(SIZE - 1)
        self.assertEqual(_vendor_check(self.root).returncode, 1)
        self.assertNotEqual(os.path.getsize(self.js), SIZE)

    def test_a_symlink_in_place_of_the_file_fails_the_gate(self):
        real = os.path.join(self.tmp, "elsewhere.js")
        shutil.copy(self.js, real)          # the SAME bytes: only the link is wrong
        os.unlink(self.js)
        os.symlink(real, self.js)
        self.assertEqual(_vendor_check(self.root).returncode, 1)

    def test_a_missing_or_altered_manifest_entry_fails_the_gate_or_the_pin(self):
        mpath = os.path.join(self.vdir, "MANIFEST.json")
        with open(mpath, encoding="utf-8") as fh:
            good = json.load(fh)
        def gif(d):
            return [e for e in d["files"] if e["path"] == "gifenc/gifenc.js"][0]
        for mutate in (lambda d: d["files"].remove(gif(d)),
                       lambda d: gif(d).update({"sha256": "0" * 64})):
            doc = json.loads(json.dumps(good))
            mutate(doc)
            with open(mpath, "w", encoding="utf-8") as fh:
                json.dump(doc, fh)
            self.assertEqual(_vendor_check(self.root).returncode, 1, json.dumps(doc)[:80])
        # the gate judges only path, sha256 and licence presence; the pin's licence test and the size check below are what see these two,
        # and each is RUN on the edited copy (it is clean first, so a red can only come from the edit)
        self.assertTrue(self.run_pin("test_the_manifest_declares_the_licence"))
        self.assertTrue(self._declared_size_is_the_files())
        for mutate, check in ((lambda d: gif(d).update({"license": "MIT"}),
                               lambda: self.run_pin("test_the_manifest_declares_the_licence")),
                              (lambda d: gif(d).update({"bytes": SIZE + 1}),
                               self._declared_size_is_the_files)):
            doc = json.loads(json.dumps(good))
            mutate(doc)
            with open(mpath, "w", encoding="utf-8") as fh:
                json.dump(doc, fh)
            self.assertFalse(check(), json.dumps(doc)[:80])
            with open(mpath, "w", encoding="utf-8") as fh:
                json.dump(good, fh)
        os.unlink(mpath)
        self.assertEqual(_vendor_check(self.root).returncode, 1)

    def test_a_deleted_licence_an_unlisted_file_and_a_foreign_licence_each_fail_the_gate(self):
        os.unlink(os.path.join(self.vdir, "gifenc", "LICENSE.md"))
        self.assertEqual(_vendor_check(self.root).returncode, 1)
        shutil.rmtree(self.tmp + "/tree")
        self.root = _copy_vendor(self.tmp)
        self.vdir = os.path.join(self.root, *VENDOR_REL.split("/"))
        with open(os.path.join(self.vdir, "gifenc", "extra.js"), "w") as fh:
            fh.write("1;\n")
        self.assertEqual(_vendor_check(self.root).returncode, 1)

    def test_a_manifest_licence_outside_the_allowlist_fails_the_licence_test(self):
        for bad in ("AGPL-3.0", "MIT AND GPL-3.0", "NOASSERTION", ""):
            self.assertFalse(spdx_ok(bad), bad)


if __name__ == "__main__":
    unittest.main()
