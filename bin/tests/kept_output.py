"""What a failed `bin/gate` may leave behind: the logs a person reads, and nothing else.

The work dir also holds the Rust target (about 16 GB on the real tree), the archived tree and the conformance front
copied out for the replay; kept there, they stayed until a reboot and filled the disk (2026-12-15).

Not a test module (no `test_` prefix), like `bin/tests/rust_stub.py`.
"""
import os
import re
import shutil

LOGS = re.compile(r"^rust-[a-z0-9._-]+\.(log|txt|err|json|xml)$|^replay\.[a-z]+$|^tooling-[a-z]+\.(log|counts)$|^phases\.txt$|^\.kept$")


def check(case, out):
    """The dirs `out` says were kept, each asserted to hold only logs, and removed when the test ends."""
    kept = re.findall(r"suite output kept in (\S+)", out)
    for d in kept:
        case.addCleanup(shutil.rmtree, d, True)
        extra = sorted(n for n in os.listdir(d) if not (LOGS.match(n) and os.path.isfile(os.path.join(d, n))))
        case.assertEqual(extra, [], "a failed gate kept more than its logs in %s:\n%s" % (d, out))
    return kept
