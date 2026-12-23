"""The project licence is `MIT OR Apache-2.0`, and the files that say so cannot drift quietly.

iris is licensed under either of two licences, at the user's option (the Rust-ecosystem convention):

  1. `LICENSE-APACHE`: the Apache License 2.0, VERBATIM. Its bytes are pinned below as a SHA-256 LITERAL
     (the same care `bin/tests/test_vendor.py` gives the vendored gifenc: a literal in a test file is a visible
     edit in a diff, where a value read back from the file proves nothing). The pin is the canonical text
     that apache.org serves at /licenses/LICENSE-2.0.txt, which Debian's base-files also ships unedited as
     /usr/share/common-licenses/Apache-2.0 (both measured to the same hash on 2026-11-11).
  2. `LICENSE-MIT`: the standard MIT text, with the copyright line below.

The README's "Licence" section names the SPDX expression and the contribution clause, and its "Third-party
code" section keeps the gifenc facts: the project licence does NOT relicense `rust/crates/iris-js/assets/gifenc/`, whose own
`MIT AND MPL-2.0` stands (pinned by `bin/tests/test_vendor.py`).

Not covered, on purpose: SPDX headers in source files (out of scope), and anything about repo visibility.
"""
import hashlib
import os
import re
import unittest

from bin.tests.vendor_pin import REPO_ROOT

#: Literals, deliberately not computed from the files they judge.
APACHE_SHA256 = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"
APACHE_BYTES = 11358
MIT_SHA256 = "4c09423adb850ce1a7d4236b73b2db93312817f33403426e1929dda1140c3a92"
MIT_BYTES = 1068
COPYRIGHT_LINE = "Copyright (c) 2026 Dylan Fodor"
SPDX = "MIT OR Apache-2.0"

EM_DASH = chr(0x2014)


def _path(name):
    return os.path.join(REPO_ROOT, name)


def _bytes(name):
    with open(_path(name), "rb") as fh:
        return fh.read()


def _text(name):
    return _bytes(name).decode("utf-8")


def _readme_section(title):
    """The body of the README's `## <title>` section, up to the next `## ` heading."""
    body = _text("README.md")
    match = re.search(r"^## %s\n(.*?)(?=^## |\Z)" % re.escape(title), body, re.S | re.M)
    return match.group(1) if match else None


class TestTheLicenceFilesExist(unittest.TestCase):
    def test_both_files_are_at_the_top_level_and_are_regular_files(self):
        for name in ("LICENSE-APACHE", "LICENSE-MIT"):
            self.assertTrue(os.path.isfile(_path(name)), name + " is missing")
            self.assertFalse(os.path.islink(_path(name)), name + " must be a real file, not a link")


class TestTheApacheTextIsVerbatim(unittest.TestCase):
    def test_the_sha256_is_the_pinned_literal(self):
        self.assertEqual(hashlib.sha256(_bytes("LICENSE-APACHE")).hexdigest(), APACHE_SHA256)

    def test_the_size_is_pinned_too(self):
        self.assertEqual(len(_bytes("LICENSE-APACHE")), APACHE_BYTES)

    def test_it_is_the_licence_it_claims_to_be(self):
        body = _text("LICENSE-APACHE")
        self.assertIn("Apache License\n                           Version 2.0, January 2004", body)
        self.assertIn("END OF TERMS AND CONDITIONS", body)
        self.assertNotIn("\r", body)


class TestTheMitText(unittest.TestCase):
    def test_the_copyright_line_names_the_holder_and_year(self):
        lines = _text("LICENSE-MIT").split("\n")
        self.assertIn(COPYRIGHT_LINE, lines)

    def test_the_sha256_is_the_pinned_literal(self):
        """The whole text, so a removed right, a dropped disclaimer or an appended restriction is red.
        The two tests around it say what moved when this one fails."""
        data = _bytes("LICENSE-MIT")
        self.assertEqual(hashlib.sha256(data).hexdigest(), MIT_SHA256)
        self.assertEqual(len(data), MIT_BYTES)

    def test_it_is_the_standard_mit_text(self):
        body = " ".join(_text("LICENSE-MIT").split())
        self.assertTrue(body.startswith("MIT License Copyright (c)"), body[:40])
        for phrase in ("Permission is hereby granted, free of charge, to any person obtaining a copy",
                       "The above copyright notice and this permission notice shall be included in all copies "
                       "or substantial portions of the Software.",
                       'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND',
                       "IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES "
                       "OR OTHER LIABILITY"):
            self.assertIn(phrase, body)

    def test_it_carries_no_em_dash(self):
        self.assertNotIn(EM_DASH, _text("LICENSE-MIT"))


class TestTheReadmeStatesTheLicence(unittest.TestCase):
    def test_a_licence_section_names_the_spdx_expression_and_both_files(self):
        section = _readme_section("Licence")
        self.assertIsNotNone(section, "README has no `## Licence` section")
        self.assertIn(SPDX, section)
        self.assertIn("LICENSE-MIT", section)
        self.assertIn("LICENSE-APACHE", section)
        self.assertIn("at your option", section)

    def test_the_contribution_clause_is_there(self):
        section = " ".join((_readme_section("Licence") or "").split())
        self.assertIn("unless you explicitly state otherwise", section.lower())
        self.assertIn("dual licensed as above, without any additional terms or conditions", section)

    def test_the_third_party_section_no_longer_says_the_repo_is_private_or_undistributed(self):
        section = " ".join((_readme_section("Third-party code") or "").split())
        self.assertTrue(section, "README has no `## Third-party code` section")
        for stale in ("are private", "is ever distributed", "if either is ever", "its mirror"):
            self.assertNotIn(stale, section)

    def test_the_third_party_section_keeps_every_gifenc_fact_and_says_it_is_not_relicensed(self):
        section = " ".join((_readme_section("Third-party code") or "").split())
        for fact in ("MIT AND MPL-2.0", "rust/crates/iris-js/assets/gifenc/LICENSE.md", "rust/crates/iris-js/assets/gifenc/MPL-2.0.txt",
                     "NOTICE", "not legal review", "Copyright (c) 2017 Matt DesLauriers",
                     "rust/crates/iris-js/assets/MANIFEST.json"):
            self.assertIn(fact, section)
        self.assertIn("not relicensed", section)

    def test_the_gifenc_carve_out_is_stated_in_the_third_party_section(self):
        """Scoped to the section: the same words elsewhere in the README cannot satisfy it."""
        section = " ".join((_readme_section("Third-party code") or "").split())
        self.assertIn("the project licence above does not apply to `rust/crates/iris-js/assets/gifenc/` "
                      "and gifenc is not relicensed by it.", section)
        self.assertNotIn("does apply", section)

    def test_the_notices_must_travel_sentence_is_in_the_third_party_section(self):
        section = " ".join((_readme_section("Third-party code") or "").split())
        self.assertIn("Wherever iris is distributed (a copy, a mirror, a package), "
                      "these files and notices must travel with it.", section)

    def test_the_third_party_section_has_the_cdp_protocol_row_and_says_where_its_notice_is(self):
        section = " ".join((_readme_section("Third-party code") or "").split())
        for fact in ("ChromeDevTools/devtools-protocol", "BSD-3-Clause", "Copyright 2014 The Chromium Authors",
                     "rust/crates/iris-cdp/protocol/LICENSE", "rust/crates/iris-cdp/protocol/browser_protocol.json",
                     "rust/crates/iris-cdp/protocol/js_protocol.json", "rust/crates/iris-cdp/protocol/PIN.json"):
            self.assertIn(fact, section)

    def test_the_third_party_section_credits_the_unicode_data_of_the_generated_tables(self):
        section = " ".join((_readme_section("Third-party code") or "").split())
        for fact in ("rust/crates/iris-verdict/src/unicode_tables.rs", "rust/crates/iris-script/src/unicode_tables.rs",
                     "rust/crates/iris-ritual/src/nameprep_tables.rs", "Unicode Character Database 13.0.0",
                     "Unicode 3.2.0", "RFC 3454", "Copyright (c) Unicode, Inc."):
            self.assertIn(fact, section)

    def test_the_readme_carries_no_em_dash(self):
        self.assertNotIn(EM_DASH, _text("README.md"))


class TestTheCdpProtocolCarriesItsUpstreamNotice(unittest.TestCase):
    """The protocol JSON is ChromeDevTools/devtools-protocol's, a Chromium BSD-3-Clause work: its notice must stay in the source tree beside it."""

    NOTICE = "rust/crates/iris-cdp/protocol/LICENSE"

    def test_the_notice_sits_beside_both_protocol_files(self):
        for name in ("browser_protocol.json", "js_protocol.json"):
            self.assertTrue(os.path.isfile(os.path.join(REPO_ROOT, "rust/crates/iris-cdp/protocol", name)), name)
        self.assertTrue(os.path.isfile(os.path.join(REPO_ROOT, self.NOTICE)))

    def test_it_is_the_chromium_bsd_text_with_its_three_conditions_and_the_disclaimer(self):
        body = " ".join(_text(self.NOTICE).replace("//", " ").split())
        for phrase in ("Copyright 2014 The Chromium Authors. All rights reserved.",
                       "Redistributions of source code must retain the above copyright notice",
                       "Redistributions in binary form must reproduce the above copyright notice",
                       "Neither the name of Google Inc. nor the names of its contributors may be used to endorse or promote products",
                       'THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"'):
            self.assertIn(phrase, body)

    def test_it_carries_no_em_dash(self):
        self.assertNotIn(EM_DASH, _text(self.NOTICE))


if __name__ == "__main__":
    unittest.main()
