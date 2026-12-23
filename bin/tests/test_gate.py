"""The tests of `bin/gate`: a gate that cannot go red is not a gate.

They run the real `bin/gate` (copied into throwaway git repos that carry the stub Rust workspace and stub contract suite of
`bin/tests/rust_stub.py`) and watch each guard go red. The stub gates run the whole leg, real cargo, real cargo-nextest and
real cargo-deny included, on a workspace of one tiny crate, so each takes a couple of seconds; nothing here reads the
repository's own `rust/` or `conformance/` except the policy files the stub borrows (`rust/deny.toml`,
`rust/rust-toolchain.toml`).

The MCP half of the old file (which tools claim read-only) is `conformance/tests/test_mcp_safety_contract.py`.
"""
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from bin.tests import kept_output, rust_stub

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

#: The fast gate's green: a SAMPLED result is exit 5 and a stamp that does not say `pass`.
FAST_OK = 5


def _executable_lines(src):
    return [ln.strip() for ln in src.splitlines() if ln.strip() and not ln.strip().startswith("#")]


def _unguarded_pipe(src):
    """The piped test line whose exit status is discarded, or None.

    Scans EXECUTABLE lines only, and that is the whole trick. The first version of this check asked `"pipefail" in src`, which
    the comment explaining pipefail satisfies all by itself: deleting the actual `set -o pipefail` left it green. A test for a
    false green that is itself a false green is not an irony worth shipping, so the scan skips comments and looks for a line
    that really runs.
    """
    code = _executable_lines(src)
    piped = [ln for ln in code if ("cargo nextest run" in ln or "cargo test" in ln or "gate_replay.py" in ln) and re.search(r"[^|]\|[^|]", ln)]
    if not piped:
        return None
    guarded = [ln for ln in code if ln.startswith("set -o pipefail") or "PIPESTATUS" in ln]
    return None if guarded else piped[0]


class GateCase(unittest.TestCase):
    """Throwaway gate repos and the helpers every group below shares."""

    def setUp(self):
        # What this box has free is not what these tests are about: the disk floor has its own tests below.
        # The gate runs the browser PIN.json names, found by content under IRIS_GATE_PLAYWRIGHT: every throwaway gate gets a
        # stand-in for ~/.cache/ms-playwright that holds exactly that build (a test about the choice plants its own).
        self.playwright = tempfile.mkdtemp(prefix="iris-gate-playwright-")
        self.addCleanup(shutil.rmtree, self.playwright, True)
        rust_stub.plant_playwright(self.playwright)
        patch = mock.patch.dict(os.environ, {"IRIS_GATE_MIN_FREE_GB": "0", "IRIS_GATE_PLAYWRIGHT": self.playwright})
        patch.start()
        self.addCleanup(patch.stop)

    @staticmethod
    def _root():
        return REPO

    def _gate_path(self):
        return os.path.join(self._root(), "bin", "gate")

    def _gate(self):
        with open(self._gate_path()) as fh:
            return fh.read()

    def _hook_path(self):
        return os.path.join(self._root(), ".githooks", "pre-push")

    def _throwaway_repo(self, files=None, rust=True, fetch_timeout=None, floors=None, cases=None, members=("iris",), edit_gate=None):
        """A committed git repo holding a copy of bin/gate and its helpers plus `files`.

        The Rust leg and the replay never skip, so every throwaway repo carries the stub workspace and stub contract suite of
        `bin/tests/rust_stub.py` (`rust=False` leaves the workspace out, for a test about its absence) and the copy's floors are
        the stub's own, whatever the real gate asks of the real tree (`floors` overrides some, by name).
        `fetch_timeout=N` shortens the bound on the advisory database fetch, for a test that kills the network.
        `edit_gate(src)` returns the gate's text to commit, for a control that mutates the gate.
        """
        d = tempfile.mkdtemp(prefix="iris-gate-test-")
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "bin"))
        for name in ("gate", "vendor-check", "rust-metadata-check", "gate_nextest.py", "gate_replay.py", "gate_tooling.py"):
            shutil.copy2(os.path.join(self._root(), "bin", name), os.path.join(d, "bin", name))
        gp = os.path.join(d, "bin", "gate")
        with open(gp) as fh:
            src = fh.read()
        src = rust_stub.with_floors(src, **(floors or {}))
        if fetch_timeout is not None:
            src = rust_stub.with_fetch_timeout(src, fetch_timeout)
        if edit_gate is not None:
            src = edit_gate(src)
        with open(gp, "w") as fh:
            fh.write(src)
        os.makedirs(os.path.join(d, ".githooks"))
        shutil.copy2(self._hook_path(), os.path.join(d, ".githooks", "pre-push"))
        base = {}
        if rust:
            base.update(rust_stub.files(members=members, cases=cases))
        base.update(files or {})
        for rel, body in base.items():
            path = os.path.join(d, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write(body)
        git = ["git", "-C", d, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
        subprocess.run(git[:3] + ["init", "-q"], check=True)
        subprocess.run(git + ["add", "."], check=True)
        subprocess.run(git + ["commit", "-q", "-m", "x"], check=True)
        return d

    def _guard_repo(self, files=None, **kw):
        return self._throwaway_repo(files, **kw)

    def _private_lock(self):
        """A lock file of this test's own. The suite runs INSIDE a real `bin/gate` that may hold the box's lock, so a
        throwaway gate on the default lock would refuse to start."""
        d = tempfile.mkdtemp(prefix="iris-gate-lock-")
        self.addCleanup(shutil.rmtree, d, True)
        return os.path.join(d, "gate.lock")

    def _run_gate(self, repo, extra_env=None, args=("--fast",)):
        # `--fast` by default: the stub suites here pin the logic every tier shares, and the fast gate is the cheaper run.
        env = dict(os.environ)
        for k in ("PYTHON", "IRIS_CHROME", "IRIS_GATE_REV", "IRIS_GATE_BASE"):
            env.pop(k, None)
        env["IRIS_GATE_LOCK"] = self._private_lock()
        env.update(extra_env or {})
        p = subprocess.run([os.path.join(repo, "bin", "gate")] + list(args), env=env, capture_output=True, text=True, timeout=300)
        out = p.stdout + p.stderr
        # A failing gate keeps its logs for the human, and only that (bin/tests/kept_output.py, which also removes it).
        kept_output.check(self, out)
        return p.returncode, out

    def _assert_not_a_pass(self, out):
        self.assertNotRegex(out, r"iris gate: \S+ pass")

    def _const(self, name):
        m = re.search(r"^%s=(\d+)$" % name, self._gate(), re.M)
        self.assertIsNotNone(m, "bin/gate has no %s= line" % name)
        assert m is not None
        return int(m.group(1))

    def _const_str(self, name):
        m = re.search(r"^%s=(\S+)$" % name, self._gate(), re.M)
        self.assertIsNotNone(m, "bin/gate has no %s= line" % name)
        assert m is not None
        return m.group(1)

    def _git(self, repo, *args):
        return subprocess.run(["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"] + list(args),
                              check=True, capture_output=True, text=True).stdout.strip()

    def _commit(self, repo, files, msg="y"):
        for rel, body in files.items():
            path = os.path.join(repo, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write(body)
        self._git(repo, "add", ".")
        self._git(repo, "commit", "-q", "-m", msg)
        return self._git(repo, "rev-parse", "HEAD")

    # -- a real cargo, and a CARGO_HOME of this test's own --

    def _real_cargo(self):
        """(bin dir of the real cargo and its tools, the real cargo home), or a failure naming what is missing."""
        home = os.environ.get("CARGO_HOME") or os.path.expanduser("~/.cargo")
        found = shutil.which("cargo") or os.path.join(home, "bin", "cargo")
        if not os.path.exists(found):
            self.fail("no cargo on this box: the Rust leg cannot run here, and these tests need the pinned toolchain, cargo-deny and "
                      "cargo-nextest (the pins are in rust/rust-toolchain.toml and bin/gate). They fail instead of skipping because a skip is how a gate passes unseen.")
        return os.path.dirname(found), home

    def _path_without_cargo(self):
        keep = [p for p in os.environ.get("PATH", "").split(os.pathsep) if p and not os.path.exists(os.path.join(p, "cargo"))]
        return os.pathsep.join(keep)

    TOOLS = ("cargo", "rustc", "rustdoc", "cargo-deny", "cargo-nextest")

    def _fake_cargo_home(self, tools=TOOLS, db=True, stamp=None):
        """A CARGO_HOME of this test's own: symlinks to the real `tools`, the real advisory database (so a test does not fetch
        twelve megabytes), and the fetch-success stamp `stamp` seconds old (None: no stamp)."""
        real_bin, real_home = self._real_cargo()
        d = tempfile.mkdtemp(prefix="iris-cargo-home-")
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "bin"))
        for tool in tools:
            os.symlink(os.path.join(real_bin, tool), os.path.join(d, "bin", tool))
        if db:
            os.symlink(os.path.join(real_home, "advisory-dbs"), os.path.join(d, "advisory-dbs"))
        if stamp is not None:
            path = os.path.join(d, "iris-advisory-fetch-ok")
            open(path, "w").close()
            then = time.time() - stamp
            os.utime(path, (then, then))
        return d

    def _no_cargo_env(self, **extra):
        env = {"CARGO_HOME": self._fake_cargo_home(tools=()), "PATH": self._path_without_cargo()}
        env.update(extra)
        return env

    def _home_env(self, home):
        return {"CARGO_HOME": home, "PATH": self._path_without_cargo()}


class TestTheLocalGateCanActuallyFail(GateCase):
    """A gate that cannot go red is not a gate.

    Why it exists: the old test step piped the suite into tee, and a pipeline's exit status is its LAST command's, so without
    pipefail a failing suite exits 0 and the build passes. Measured 2026-08-03: three jobs reported conclusion "success" over
    "FAILED (failures=1, skipped=39)". That is the one failure that hides all the others, and nothing else in the suite can
    notice it: a broken gate looks exactly like a passing one from inside.

    The source scans are the cheap half. The negative controls run the real script against throwaway repos and watch it go red,
    because a scan can only say the words are present, not that the script acts on them.
    """

    def test_the_gate_exists_and_is_executable(self):
        self.assertTrue(os.access(self._gate_path(), os.X_OK), "bin/gate is the only merge gate iris has; it must run")

    def test_no_test_step_swallows_a_failure_through_a_pipe(self):
        src = self._gate()
        lines = _executable_lines(src)
        for word in ("cargo nextest run", "gate_replay.py", "cargo test --doc"):
            self.assertTrue(any(word in ln for ln in lines), "no %r invocation in bin/gate at all" % word)
        piped = _unguarded_pipe(src)
        self.assertIsNone(piped, "the tests are piped into %r, so their exit status is discarded and A RED SUITE PASSES THE GATE" % piped)

    def test_the_pipe_scan_catches_an_unguarded_pipe(self):
        # Negative control for the scan above: it must flag the exact shape of the 2026-08-03 incident, and must not be
        # fooled by a comment or by `||`.
        bad = "# set -o pipefail is what makes this safe\ncargo nextest run --workspace 2>&1 | tee out.txt\n"
        self.assertIsNotNone(_unguarded_pipe(bad))
        self.assertIsNone(_unguarded_pipe("set -o pipefail\n" + bad))
        self.assertIsNone(_unguarded_pipe("cargo nextest run --workspace || exit 1\n"))

    def test_the_floors_the_pins_and_the_three_counts_are_in_the_gate(self):
        code = "\n".join(_executable_lines(self._gate()))
        for name in ("RUST_FLOOR", "RUST_DOC_FLOOR", "REPLAY_FLOOR", "FAST_RUST_FLOOR", "FAST_REPLAY_FLOOR", "TOOLING_BIN_FLOOR", "TOOLING_CONF_FLOOR",
                     "FAST_TOOLING_BIN_FLOOR", "FAST_TOOLING_CONF_FLOOR", "RUST_DENY_VERSION", "RUST_NEXTEST_VERSION"):
            self.assertRegex(code, r"(?m)^%s=\S+$" % name)
        self.assertIn("-ge", code)
        for word in ("gate_nextest.py\" judge", "gate_nextest.py\" partition", "--no-tests fail", "--retries 0", "--no-fail-fast"):
            self.assertIn(word, code)

    def test_no_python_tree_leg_is_left_in_the_gate(self):
        # The Python tree is gone (D-24): nothing in the gate may name its suite, its driver, its floors or its simulation.
        text = self._gate()
        for word in ("compileall", "unittest", "gate_slices", "FULL_FLOOR", "IRIS_TESTS_KEEP_ENV", "iris/vendor", "IRIS_GATE_JOBS",
                     "/nonexistent leg", "sim["):
            self.assertNotIn(word, text)
        self.assertFalse(os.path.exists(os.path.join(self._root(), "bin", "gate_slices.py")), "the slice driver of the Python suite is gone")

    # ---- the tree guards: dependency files anywhere, stray JS, the pinned asset manifest ----
    #
    # Each rule ships with its throwaway-repo control and a positive control, because a rule that refuses everything also
    # "fails" every negative test.

    DEPENDENCY_NAMES = ("pyproject.toml", "setup.py", "setup.cfg", "package.json", "npm-shrinkwrap.json", "go.mod", "go.sum", "Cargo.toml",
                        "Gemfile", "composer.json", "deno.json", "deno.jsonc")
    DEPENDENCY_PATTERNS = ("'*.lock'", "'*.lockb'", "'*-lock.*'", "'*.lock.*'", "'requirements*.txt'", "'Pipfile*'")
    #: Concrete filenames the gate must refuse ANYWHERE in the archived tree, by behaviour.
    DEPENDENCY_FILES = ("requirements.txt", "requirements-dev.txt", "pyproject.toml", "setup.py", "setup.cfg", "package.json", "package-lock.json",
                        "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock", "Pipfile", "Pipfile.lock", "poetry.lock",
                        "uv.lock", "pdm.lock", "Cargo.lock", "Cargo.toml", "Gemfile", "Gemfile.lock", "composer.lock", "composer.json", "go.sum",
                        "go.mod", "deno.lock", "deno.json", "deno.jsonc", "flake.lock", "packages.lock.json", "mix.lock", "Podfile.lock")
    JS_SUFFIXES = (".js", ".mjs", ".cjs", ".wasm")

    def test_the_dependency_file_rule_is_in_the_gate(self):
        code = "\n".join(_executable_lines(self._gate()))
        for name in self.DEPENDENCY_NAMES + self.DEPENDENCY_PATTERNS + self.JS_SUFFIXES:
            self.assertIn(name, code)
        self.assertIn("node_modules", code)

    def test_a_dependency_file_fails_the_gate(self):
        rc, out = self._run_gate(self._guard_repo({"pyproject.toml": "[project]\nname = 'x'\n"}))
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL dependency-file", out)

    def test_a_clean_tree_passes_the_guards(self):
        # The positive control for every guard below.
        rc, out = self._run_gate(self._guard_repo())
        self.assertEqual(rc, FAST_OK, out)
        self.assertRegex(out.strip().splitlines()[-1], r"^iris gate: [0-9a-f]+ fast-sampled rust\[")

    def test_a_package_manifest_or_lockfile_fails_the_gate_anywhere_in_the_tree(self):
        # Every name, at the root and nested: a package.json one directory down used to be a green gate.
        for name in self.DEPENDENCY_FILES:
            for where in (name, "docs/deep/er/" + name, "tools/" + name.upper()):
                with self.subTest(path=where):
                    rc, out = self._run_gate(self._guard_repo({where: "{}\n"}))
                    self.assertEqual(rc, 1, out)
                    self.assertIn("FAIL dependency-file", out)
                    self.assertIn(where, out)
                    self._assert_not_a_pass(out)

    def test_a_node_modules_directory_fails_the_gate_anywhere_in_the_tree(self):
        for where in ("node_modules/x/README", "tools/a/node_modules/pkg/data.txt"):
            with self.subTest(path=where):
                rc, out = self._run_gate(self._guard_repo({where: "x\n"}))
                self.assertEqual(rc, 1, out)
                self.assertIn("FAIL dependency-file", out)
                self.assertIn("node_modules", out)

    def test_a_node_modules_symlink_or_file_fails_the_gate_too(self):
        # `-type d` does not match a symlink, so a tracked link named node_modules (to a directory, to nothing, or a plain file
        # of that name) walked past the guard.
        for label, make in (("a symlink to a directory", lambda d: os.symlink("docs", os.path.join(d, "node_modules"))),
                            ("a dangling symlink", lambda d: os.symlink("nowhere", os.path.join(d, "node_modules"))),
                            ("a nested symlink", lambda d: os.symlink("..", os.path.join(d, "docs", "node_modules"))),
                            ("a plain file", lambda d: open(os.path.join(d, "node_modules"), "w").close())):
            with self.subTest(shape=label):
                repo = self._guard_repo({"docs/a.md": "x\n"})
                make(repo)
                self._commit(repo, {})
                rc, out = self._run_gate(repo)
                self.assertEqual(rc, 1, out)
                self.assertIn("FAIL dependency-file", out)
                self.assertIn("node_modules", out)

    def test_the_lockfile_patterns_do_not_refuse_lookalike_names(self):
        # Positive control: the widened patterns must not turn into "refuse everything".
        rc, out = self._run_gate(self._guard_repo({"docs/blocks.md": "x\n", "tools/clock.py": "X = 1\n", "tools/lockstep.py": "X = 2\n",
                                                   "docs/requirements.md": "r\n", "docs/locksmith.json": "{}\n", "tools/Pipelines.py": "P = 1\n"}))
        self.assertEqual(rc, FAST_OK, out)

    def test_javascript_and_wasm_outside_the_asset_directory_fail_the_gate(self):
        offenders = ["a.js", "docs/a.mjs", "conformance/fixtures/deep/a.cjs", "docs/a.wasm", "A.JS", "iris/vendor/a.js", "vendor/a.js",
                     "rust/crates/other/vendor/a.js"]
        for where in offenders:
            with self.subTest(path=where):
                rc, out = self._run_gate(self._guard_repo({where: "x\n"}))
                self.assertEqual(rc, 1, out)
                self.assertIn("FAIL stray-js", out)
                self.assertIn(where, out)
                self._assert_not_a_pass(out)

    def test_the_old_python_vendor_directory_is_no_exception_any_more(self):
        # `iris/vendor/` was the one JS exception of the deleted tree; a file there is just a stray one now.
        rc, out = self._run_gate(self._guard_repo({"iris/vendor/gifenc.js": "x\n", "iris/vendor/MANIFEST.json": '{"files": []}'}))
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL stray-js", out)

    _JS = "// vendored on purpose\nexport const x = 1;\n"

    @staticmethod
    def _sha(text):
        import hashlib
        return hashlib.sha256(text.encode()).hexdigest()

    def _manifest(self, *entries):
        import json
        return json.dumps({"files": [dict(e) for e in entries]})

    def _entry(self, path, text, license="MIT"):
        return {"path": path, "sha256": self._sha(text), "license": license}

    #: The one directory in the Rust tree where JS may live, behind its own manifest.
    ASSETS = "rust/crates/iris-js/assets"

    def _assets_repo(self, files, manifest, **kw):
        files = dict(files)
        if manifest is not None:
            files[self.ASSETS + "/MANIFEST.json"] = manifest
        return self._guard_repo(files, **kw)

    def _assert_assets_fail(self, files, manifest, wanted):
        rc, out = self._run_gate(self._assets_repo(files, manifest))
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL vendor-provenance", out)
        self.assertIn(self.ASSETS + ": ", out)       # the line says WHICH manifest is meant
        self.assertIn(wanted, out)
        self._assert_not_a_pass(out)
        # Before the Rust leg: a bad asset tree must not get as far as a build.
        self.assertNotIn("phase toolchain", out)

    def test_javascript_in_the_asset_directory_passes_behind_a_good_manifest(self):
        files = {self.ASSETS + "/a.js": self._JS, self.ASSETS + "/sub/b.mjs": self._JS + "// b\n", self.ASSETS + "/NOTICE": "notice\n"}
        manifest = self._manifest(self._entry("a.js", self._JS), self._entry("sub/b.mjs", self._JS + "// b\n"), self._entry("NOTICE", "notice\n"))
        rc, out = self._run_gate(self._assets_repo(files, manifest))
        self.assertEqual(rc, FAST_OK, out)

    def test_an_empty_manifest_over_an_empty_asset_directory_passes(self):
        rc, out = self._run_gate(self._assets_repo({self.ASSETS + "/.keep": ""}, self._manifest()) if False else self._assets_repo({}, self._manifest()))
        self.assertEqual(rc, FAST_OK, out)

    def test_no_asset_directory_means_the_vendor_check_has_nothing_to_say(self):
        rc, out = self._run_gate(self._guard_repo())
        self.assertEqual(rc, FAST_OK, out)
        self.assertNotIn("vendor-provenance", out)

    def test_javascript_in_the_asset_directory_without_a_manifest_fails_the_gate(self):
        self._assert_assets_fail({self.ASSETS + "/a.js": self._JS}, None, "MANIFEST.json: no manifest")

    def test_a_manifest_that_is_not_json_or_not_an_object_fails_the_gate(self):
        for bad in ("{not json", "[]", '{"files": "x"}', '{"nofiles": []}', "null"):
            with self.subTest(manifest=bad):
                self._assert_assets_fail({self.ASSETS + "/a.js": self._JS}, bad, "manifest")

    def test_javascript_in_the_asset_directory_the_manifest_does_not_list_fails_the_gate(self):
        self._assert_assets_fail({self.ASSETS + "/a.js": self._JS, self.ASSETS + "/b.js": self._JS}, self._manifest(self._entry("a.js", self._JS)),
                                 "b.js: not listed")

    def test_a_changed_byte_in_a_pinned_asset_fails_the_gate(self):
        self._assert_assets_fail({self.ASSETS + "/a.js": self._JS + "x"}, self._manifest(self._entry("a.js", self._JS)), "a.js: sha256")

    def test_a_listed_asset_that_is_missing_fails_the_gate(self):
        self._assert_assets_fail({self.ASSETS + "/a.js": self._JS}, self._manifest(self._entry("a.js", self._JS), self._entry("gone.js", "g\n")),
                                 "gone.js: listed but not present")

    def test_an_entry_without_a_licence_fails_the_gate(self):
        for lic in ("", None, 3):
            with self.subTest(license=lic):
                entry = self._entry("a.js", self._JS)
                entry["license"] = lic
                if lic is None:
                    del entry["license"]
                self._assert_assets_fail({self.ASSETS + "/a.js": self._JS}, self._manifest(entry), "license")

    def test_a_malformed_hash_fails_the_gate(self):
        for bad in ("", "abc", "G" * 64, self._sha(self._JS).upper(), self._sha(self._JS) + "0"):
            with self.subTest(sha256=bad):
                entry = self._entry("a.js", self._JS)
                entry["sha256"] = bad
                self._assert_assets_fail({self.ASSETS + "/a.js": self._JS}, self._manifest(entry), "sha256")

    def test_a_manifest_path_that_leaves_the_asset_directory_fails_the_gate(self):
        # `../../bin/gate` exists in the repo and its real hash would match: the path itself is the refusal.
        gate_text = self._gate()
        for bad in ("../../bin/gate", "/etc/hostname", "sub/../../x", "a//b.js", "./a.js", ""):
            with self.subTest(path=bad):
                self._assert_assets_fail({self.ASSETS + "/a.js": self._JS}, self._manifest(self._entry("a.js", self._JS), self._entry(bad, gate_text)), "path")

    def test_a_duplicate_manifest_entry_fails_the_gate(self):
        e = self._entry("a.js", self._JS)
        self._assert_assets_fail({self.ASSETS + "/a.js": self._JS}, self._manifest(e, dict(e)), "duplicate")

    def test_a_symlink_in_the_asset_directory_fails_the_gate(self):
        repo = self._assets_repo({self.ASSETS + "/a.js": self._JS}, self._manifest(self._entry("a.js", self._JS), self._entry("link.js", self._JS)))
        os.symlink("a.js", os.path.join(repo, *self.ASSETS.split("/"), "link.js"))
        self._commit(repo, {})
        rc, out = self._run_gate(repo)
        self.assertEqual(rc, 1, out)
        self.assertTrue("FAIL vendor-provenance" in out or "FAIL dependency-file" in out, out)   # a symlink under rust/ is refused first
        self.assertTrue("link.js" in out)

    def test_the_manifest_may_not_vouch_for_itself(self):
        self._assert_assets_fail({self.ASSETS + "/a.js": self._JS},
                                 self._manifest(self._entry("a.js", self._JS), self._entry("MANIFEST.json", "x")), "MANIFEST.json")

    def test_an_asset_path_that_is_a_file_fails_the_gate(self):
        rc, out = self._run_gate(self._guard_repo({self.ASSETS: "not a dir\n"}))
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL vendor-provenance", out)

    def test_a_tracked_file_the_archive_leaves_out_fails_the_gate(self):
        # The gate judges `git archive`, and `export-ignore` in .gitattributes removes a tracked file from it: a tree marked
        # export-ignore would be invisible to every rule above and the gate would pass over it.
        for attrs, path in ((self.ASSETS + " export-ignore\n", self.ASSETS + "/a.js"), ("*.js export-ignore\n", "docs/a.js"),
                            ("docs export-ignore\n", "docs/package.json")):
            with self.subTest(attrs=attrs):
                rc, out = self._run_gate(self._guard_repo({".gitattributes": attrs, path: "x\n"}))
                self.assertEqual(rc, 1, out)
                self.assertIn("FAIL archive-incomplete", out)
                self.assertIn(path, out)

    def test_the_guards_run_before_anything_is_built(self):
        # A tree that fails a guard AND does not compile reports the guard: the cheap, decisive refusal comes first.
        rc, out = self._run_gate(self._guard_repo({"package.json": "{}", "rust/crates/iris/src/lib.rs": "fn broken( {\n"}))
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL dependency-file", out)
        self.assertNotIn("phase toolchain", out)

    # ---- the Rust tree (P8-01): the one manifest and lockfile exception, and what it still refuses ----

    DEAD_NET = {"HTTPS_PROXY": "http://127.0.0.1:9", "https_proxy": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9",
                "http_proxy": "http://127.0.0.1:9", "ALL_PROXY": "http://127.0.0.1:9", "all_proxy": "http://127.0.0.1:9"}

    def _assert_guard_refuses(self, files, stamp, *wanted, **kw):
        rc, out = self._run_gate(self._guard_repo(files, **kw))
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL %s" % stamp, out)
        for w in wanted:
            self.assertIn(w, out)
        self._assert_not_a_pass(out)
        # The guards run before the Rust leg: nothing was built or counted.
        self.assertNotIn("rust[", out)
        self.assertNotIn("phase toolchain", out)

    def test_the_allowed_rust_layout_passes_the_whole_gate(self):
        # rust/Cargo.toml, member manifests under rust/, and the one rust/Cargo.lock.
        rc, out = self._run_gate(self._guard_repo(members=("iris", "other")))
        self.assertEqual(rc, FAST_OK, out)
        self.assertRegex(out.strip().splitlines()[-1], r"nextest ran=3 of=4 ignored=0 floor=2 doc=1 doc-floor=1\]")

    def test_a_cargo_toml_outside_rust_fails_the_gate(self):
        for where in ("Cargo.toml", "docs/Cargo.toml", "conformance/Cargo.toml", "rustx/Cargo.toml", "rust2/crates/a/Cargo.toml", "RUST/Cargo.toml",
                      "a/rust/Cargo.toml", "crates/iris/Cargo.toml"):
            with self.subTest(path=where):
                self._assert_guard_refuses({where: "[package]\n"}, "dependency-file", where)

    def test_a_second_cargo_lock_fails_the_gate(self):
        for where in ("Cargo.lock", "docs/Cargo.lock", "rust/sub/Cargo.lock", "rust/crates/iris/Cargo.lock", "rust/crates/deep/er/Cargo.lock",
                      "rust/Cargo.lock.bak", "rust/cargo.lock", "rust/CARGO.LOCK"):
            with self.subTest(path=where):
                self._assert_guard_refuses({where: "version = 4\n"}, "dependency-file", where)

    def test_nothing_else_manifest_shaped_is_admitted_under_rust(self):
        # The exception is two names, not a directory: every other manifest or lockfile still fails inside rust/, and so does a
        # `.cargo` (its config can swap the registry or the compiler), and a differently cased `cargo.toml`.
        for where, named in (("rust/package.json", "rust/package.json"), ("rust/yarn.lock", "rust/yarn.lock"),
                             ("rust/pyproject.toml", "rust/pyproject.toml"), ("rust/crates/iris/go.mod", "rust/crates/iris/go.mod"),
                             ("rust/requirements.txt", "rust/requirements.txt"), ("rust/.cargo/config.toml", "rust/.cargo"),
                             ("rust/crates/iris/.cargo/config.toml", "rust/crates/iris/.cargo"), (".cargo/config.toml", "./.cargo"),
                             ("rust/.Cargo/config.toml", "rust/.Cargo"), ("rust/.CARGO/config.toml", "rust/.CARGO"),
                             (".Cargo/config.toml", "./.Cargo"), ("rust/cargo.toml", "rust/cargo.toml"),
                             ("rust/crates/iris/CARGO.TOML", "rust/crates/iris/CARGO.TOML")):
            with self.subTest(path=where):
                self._assert_guard_refuses({where: "x = 1\n"}, "dependency-file", named)

    def test_the_nextest_config_is_not_a_manifest_the_guards_refuse(self):
        # rust/.config/nextest.toml is how the groups are defined; the stub carries one in every positive control above, and
        # the real tree's is judged by the real gate. A second config beside it is just a file.
        rc, out = self._run_gate(self._guard_repo({"rust/.config/other.toml": "x = 1\n"}))
        self.assertEqual(rc, FAST_OK, out)

    def test_a_symlink_under_rust_fails_the_gate(self):
        # cargo follows a symlink, so one could pull a manifest or lockfile in from outside the directory the rule judged; a
        # symlink standing in for rust/Cargo.lock or a member manifest is refused by the same rule.
        for label, link, target in (("lock", "rust/Cargo.lock", "../elsewhere.lock"), ("member", "rust/crates/iris/Cargo.toml", "../../../docs/a.md"),
                                    ("dir", "rust/linked", "../docs"), ("dangling", "rust/crates/dangling", "nowhere")):
            with self.subTest(shape=label):
                repo = self._guard_repo({"docs/a.md": "x\n"})
                path = os.path.join(repo, *link.split("/"))
                if os.path.lexists(path):
                    os.remove(path)
                os.symlink(target, path)
                self._commit(repo, {})
                rc, out = self._run_gate(repo)
                self.assertEqual(rc, 1, out)
                self.assertIn("FAIL dependency-file", out)
                self.assertIn(link, out)

    def test_javascript_beside_the_asset_directory_still_fails_the_gate(self):
        for where in ("rust/a.js", "rust/crates/iris-js/a.js", "rust/crates/iris-js/assets2/a.js", "rust/crates/iris-js/asset/a.mjs",
                      "rust/crates/other/assets/a.cjs", "rust/crates/iris-js/assets.js", "rust/crates/iris-js/src/a.wasm",
                      "docs/rust/crates/iris-js/assets/a.js"):
            with self.subTest(path=where):
                self._assert_guard_refuses({where: "x\n"}, "stray-js", where)

    # -- the leg itself: needs a real cargo, cargo-deny and cargo-nextest, and fails (never skips) without them --

    def test_the_rust_leg_runs_and_its_counts_and_floors_are_in_the_stamp(self):
        rc, out = self._run_gate(self._guard_repo())
        self.assertEqual(rc, FAST_OK, out)
        self.assertRegex(out.strip().splitlines()[-1],
                         r"^iris gate: [0-9a-f]+ fast-sampled rust\[nextest ran=2 of=3 ignored=0 floor=2 doc=1 doc-floor=1\] "
                         r"replay\[sampled=5 of=7 runs=5 equal=5 quarantined=0 different=0 failed=0 floor=5\] "
                         r"tooling\[bin ran=1 floor=1 conformance ran=1 floor=1\] wall=\d+s ")

    def test_with_no_cargo_the_rust_leg_fails_and_does_not_skip(self):
        rc, out = self._run_gate(self._guard_repo(), self._no_cargo_env())
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL rust-cargo-missing", out)
        self.assertIn("no cargo", out)
        self._assert_not_a_pass(out)
        self.assertNotIn("gate-replay", out)          # it stopped before the replay: a Rust failure costs nothing to find

    def test_with_no_cargo_even_a_docs_only_diff_fails_the_gate(self):
        repo, base = self._docs_repo()
        self._commit(repo, {"docs/a.md": "changed\n"})
        rc, out = self._gate_on(repo, base, env=self._no_cargo_env())
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL rust-cargo-missing", out)

    def test_with_no_cargo_deny_the_rust_leg_fails_and_names_the_install(self):
        rc, out = self._run_gate(self._guard_repo(), self._home_env(self._fake_cargo_home(tools=("cargo", "rustc", "rustdoc", "cargo-nextest"))))
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL rust-deny-missing", out)
        self.assertIn("cargo install --locked cargo-deny@", out)
        self._assert_not_a_pass(out)

    def test_a_cargo_deny_that_is_not_the_pinned_version_fails_the_leg(self):
        pinned = "RUST_DENY_VERSION=%s" % self._const_str("RUST_DENY_VERSION")
        repo = self._guard_repo(edit_gate=lambda src: src.replace(pinned, "RUST_DENY_VERSION=0.0.1"))
        rc, out = self._run_gate(repo)
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL rust-deny-missing", out)
        self.assertIn("cargo-deny 0.0.1 is required", out)

    def test_with_no_cargo_nextest_the_rust_leg_fails_and_names_the_install(self):
        rc, out = self._run_gate(self._guard_repo(), self._home_env(self._fake_cargo_home(tools=("cargo", "rustc", "rustdoc", "cargo-deny"))))
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL rust-nextest-missing", out)
        self.assertIn("cargo install --locked cargo-nextest@", out)
        self._assert_not_a_pass(out)
        self.assertNotIn("phase build", out)

    def test_a_cargo_nextest_that_is_not_the_pinned_version_fails_the_leg(self):
        pinned = "RUST_NEXTEST_VERSION=%s" % self._const_str("RUST_NEXTEST_VERSION")
        repo = self._guard_repo(edit_gate=lambda src: src.replace(pinned, "RUST_NEXTEST_VERSION=0.0.1"))
        rc, out = self._run_gate(repo)
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL rust-nextest-missing", out)
        self.assertIn("cargo-nextest 0.0.1 is required", out)
        self.assertNotIn("phase build", out)

    def test_a_toolchain_that_is_not_the_pinned_one_fails_the_leg(self):
        # A pin the box lacks is a named FAIL, never a download that then passes; a moving channel is not a pin.
        for channel, reason in (("1.99.0", "the toolchain is not the pinned 1.99.0"), ("stable", "no exact release"), ("1.100", "no exact release"),
                                ("nightly-2026-01-01", "no exact release")):
            with self.subTest(channel=channel):
                toolchain = rust_stub.files()["rust/rust-toolchain.toml"]
                toolchain = re.sub(r'^channel = ".*"$', 'channel = "%s"' % channel, toolchain, flags=re.M)
                rc, out = self._run_gate(self._guard_repo({"rust/rust-toolchain.toml": toolchain}))
                self.assertEqual(rc, 1, out)
                self.assertIn("FAIL rust-toolchain", out)
                self.assertIn(reason, out)

    def test_a_missing_rust_tree_fails_the_leg_rather_than_skipping_it(self):
        for gone in ("rust/Cargo.toml", "rust/Cargo.lock", "rust/rust-toolchain.toml", "rust/deny.toml", "rust/.config/nextest.toml"):
            with self.subTest(missing=gone):
                repo = self._guard_repo()
                os.remove(os.path.join(repo, *gone.split("/")))
                self._commit(repo, {})
                rc, out = self._run_gate(repo)
                self.assertEqual(rc, 1, out)
                self.assertIn("FAIL rust-missing", out)
                self.assertIn(gone, out)
        rc, out = self._run_gate(self._guard_repo(rust=False))
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL rust-missing", out)

    def test_a_disallowed_licence_fails_cargo_deny_and_so_the_gate_offline(self):
        # D-1. A workspace crate that says GPL fails `cargo deny check licenses`; the licence step needs no database and no
        # network, so a dead proxy changes nothing and the failure is the licence's, not the fetch's.
        for lic in ('"GPL-3.0-only"', '"MIT AND GPL-3.0-or-later"', '"AGPL-3.0-only"', '"MPL-2.0"', '"LicenseRef-proprietary"'):
            with self.subTest(license=lic):
                rc, out = self._run_gate(self._guard_repo({"rust/crates/iris/Cargo.toml": rust_stub.crate_toml("iris", lic)}), self.DEAD_NET)
                self.assertEqual(rc, 1, out)
                self.assertIn("FAIL rust-deny", out)
                self.assertIn("licenses FAILED", out)
                self.assertNotIn("advisory", out)
                self._assert_not_a_pass(out)

    def test_a_crate_with_no_licence_fails_cargo_deny(self):
        rc, out = self._run_gate(self._guard_repo({"rust/crates/iris/Cargo.toml": rust_stub.crate_toml("iris", None)}), self.DEAD_NET)
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL rust-deny", out)
        self.assertIn("unlicensed", out)

    def test_a_permissive_licence_passes_cargo_deny(self):
        # The control for the two above: a dual licence needs only one side in the allow list.
        for lic in ('"MIT"', '"Apache-2.0"', '"MIT OR Apache-2.0"', '"MIT OR GPL-3.0-only"'):
            with self.subTest(license=lic):
                rc, out = self._run_gate(self._guard_repo({"rust/crates/iris/Cargo.toml": rust_stub.crate_toml("iris", lic)}))
                self.assertEqual(rc, FAST_OK, out)

    def test_a_banned_encoder_crate_fails_cargo_deny(self):
        # I-9. A workspace member named like a banned crate stands in for the dependency (offline), because the ban is by name.
        for name in ("gif", "ffmpeg-next", "mp4", "png", "rav1e", "openh264"):
            with self.subTest(crate=name):
                rc, out = self._run_gate(self._guard_repo(members=("iris", name)), self.DEAD_NET)
                self.assertEqual(rc, 1, out)
                self.assertIn("FAIL rust-deny", out)
                self.assertIn("is explicitly banned", out)
                self.assertIn("bans FAILED", out)

    def test_a_failing_rust_test_a_build_error_and_a_stale_lock_each_fail_the_leg(self):
        red_lib = rust_stub.STUB_LIB + '#[test]\nfn red() {\n    assert_eq!(1, 2);\n}\n'
        cases = (("test-free", {"rust/crates/iris/src/lib.rs": red_lib}),
                 ("build", {"rust/crates/iris/src/lib.rs": "fn broken( {\n"}),
                 # a member the lock does not know: `--locked` refuses to rewrite it
                 ("build", {"rust/Cargo.toml": rust_stub.workspace_toml("iris", "unlocked"),
                            "rust/crates/unlocked/Cargo.toml": rust_stub.crate_toml("unlocked", features=False),
                            "rust/crates/unlocked/src/lib.rs": "pub fn x() {}\n"}),
                 ("doctest", {"rust/crates/iris/src/lib.rs": '/// ```\n/// assert_eq!(1, 2);\n/// ```\npub fn two() -> u32 {\n    2\n}\n\n'
                                                              '#[test]\nfn the_stub_runs() {}\n'}))
        for reason, files in cases:
            with self.subTest(reason=reason, files=sorted(files)):
                rc, out = self._run_gate(self._guard_repo(files))
                self.assertEqual(rc, 1, out)
                self.assertIn("FAIL rust-%s" % reason, out)
                self._assert_not_a_pass(out)

    def test_the_rust_floor_counts_tests_that_ran_never_ignored_ones(self):
        # Two `#[ignore]`d tests added to the stub: listed (ignored=2), not run, not counted.
        ignored = ('#[test]\n#[ignore]\nfn skipped_one() {\n    panic!("never runs");\n}\n'
                   '#[test]\n#[ignore]\nfn skipped_two() {\n    panic!("never runs");\n}\n')
        rc, out = self._run_gate(self._guard_repo({"rust/crates/iris/src/lib.rs": rust_stub.STUB_LIB + ignored}))
        self.assertEqual(rc, FAST_OK, out)
        self.assertIn("ignored=2", out)
        self.assertIn("nextest ran=2 of=3", out)
        # And a floor above what ran fails with the count named; at the count it passes.
        rc, out = self._run_gate(self._guard_repo(floors={"fast_rust": 3}))
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL rust-below-floor", out)
        self.assertIn("2 Rust tests ran, below the floor 3", out)
        rc, out = self._run_gate(self._guard_repo(floors={"rust": 4}), args=())
        self.assertEqual(rc, 1, out)
        self.assertIn("3 Rust tests ran, below the floor 4", out)

    def test_the_doctest_floor_is_its_own_count(self):
        rc, out = self._run_gate(self._guard_repo(floors={"doc": 2}))
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL rust-doctest-below-floor", out)
        self.assertIn("1 doctests ran, below the floor 2", out)

    def test_the_rust_floor_is_summed_over_every_test_binary(self):
        # Three crates, one test each, plus an integration test file in one of them: the leg counts all of it.
        files = {"rust/crates/b/tests/it.rs": '#[test]\nfn integration() {}\n'}
        rc, out = self._run_gate(self._guard_repo(files, members=("iris", "b", "c")), args=())
        self.assertEqual(rc, 0, out)
        self.assertIn("nextest ran=6 of=6", out)

    def test_an_advisory_database_that_cannot_be_fetched_fails_the_leg(self):
        # No fetch-success stamp, so the gate must fetch, and the network is dead: a FAIL naming the database, never a pass
        # over whatever copy happens to be on disk (a failed fetch must not count as a fresh one either).
        env = dict(self.DEAD_NET, **self._home_env(self._fake_cargo_home(stamp=None)))
        rc, out = self._run_gate(self._guard_repo(fetch_timeout=8), env)
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL rust-advisory-db", out)
        self.assertIn("could not be fetched", out)
        self._assert_not_a_pass(out)
        self.assertFalse(os.path.exists(os.path.join(env["CARGO_HOME"], "iris-advisory-fetch-ok")), "a failed fetch wrote the success stamp")

    def test_a_fetch_that_succeeded_inside_the_hour_is_not_repeated_but_an_older_one_is(self):
        rc, out = self._run_gate(self._guard_repo(), dict(self.DEAD_NET, **self._home_env(self._fake_cargo_home(stamp=60))))
        self.assertEqual(rc, FAST_OK, out)                # judged offline against the copy fetched a minute ago
        rc, out = self._run_gate(self._guard_repo(fetch_timeout=8), dict(self.DEAD_NET, **self._home_env(self._fake_cargo_home(stamp=2 * 3600))))
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL rust-advisory-db", out)

    def test_a_missing_advisory_database_fails_even_with_a_fresh_stamp(self):
        env = dict(self.DEAD_NET, **self._home_env(self._fake_cargo_home(db=False, stamp=60)))
        rc, out = self._run_gate(self._guard_repo(fetch_timeout=8), env)
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL rust-advisory-db", out)

    # ---- what the leg trusts OUTSIDE the archived tree, and what it admits but never builds ----

    def _logging_wrapper(self, name="wrap"):
        """A script that logs each call and then runs the real compiler. Returns (script, log). A leg that really ignores the
        caller's steering never runs it, so the log stays empty."""
        real_bin, _home = self._real_cargo()
        d = tempfile.mkdtemp(prefix="iris-wrapper-")
        self.addCleanup(shutil.rmtree, d, True)
        log = os.path.join(d, "calls.log")
        script = os.path.join(d, name)
        with open(script, "w") as fh:
            fh.write('#!/bin/sh\necho "$0 $*" >> "%s"\nexec "%s" "$@"\n' % (log, os.path.join(real_bin, "rustc")))
        os.chmod(script, 0o755)
        return script, log

    def _assert_no_calls(self, log):
        calls = open(log).read() if os.path.exists(log) else ""
        self.assertEqual(calls, "", "the wrapper ran, so the leg let the caller's environment steer cargo:\n" + calls[:500])

    def test_the_callers_compiler_wrapper_runner_and_nextest_settings_never_reach_cargo(self):
        # RUSTC, CARGO_BUILD_RUSTC, RUSTC_WRAPPER and friends from the caller's shell would build with another compiler. The
        # leg runs cargo in a constructed environment, so each is ignored: the leg passes AND the logging wrapper is never called.
        # The NEXTEST_* settings (a retry count, a profile, a filter, a config file) are the same kind of steering.
        script, log = self._logging_wrapper()
        steering = {"RUSTC": script, "CARGO_BUILD_RUSTC": script, "RUSTC_WRAPPER": script, "RUSTC_WORKSPACE_WRAPPER": script,
                    "CARGO_BUILD_RUSTC_WRAPPER": script, "RUSTDOC": script, "CARGO_BUILD_RUSTDOC": script,
                    "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER": script, "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER": script,
                    "RUSTFLAGS": "-D warnings --cfg steered", "RUSTDOCFLAGS": "--cfg steered", "CARGO_BUILD_TARGET": "wasm32-unknown-unknown",
                    "CARGO_BUILD_RUSTFLAGS": "--cfg steered", "NEXTEST_RETRIES": "5", "NEXTEST_PROFILE": "default",
                    "NEXTEST_FILTERSET": "test(=nothing)", "NEXTEST_TEST_THREADS": "1"}
        rc, out = self._run_gate(self._guard_repo(), steering)
        self.assertEqual(rc, FAST_OK, out)
        self._assert_no_calls(log)
        self.assertRegex(out.strip().splitlines()[-1], r"nextest ran=2 of=3")

    def test_a_cargo_config_where_cargo_would_read_it_fails_the_leg(self):
        # A config file can set a wrapper, runner, compiler or registry, and no environment filter reaches it. The leg refuses
        # to run with one in CARGO_HOME or in the .cargo/ of any ancestor of the archived rust/ directory.
        script, log = self._logging_wrapper()
        cfg = '[build]\nrustc-wrapper = "%s"\n' % script
        # (a) in an ancestor of the work dir: TMPDIR is <t>/tmp, so <t>/.cargo is an ancestor of <t>/tmp/iris-gate.X/tree/rust
        for fname in ("config.toml", "config"):
            with self.subTest(where="ancestor", file=fname):
                t = tempfile.mkdtemp(prefix="iris-ancestor-")
                self.addCleanup(shutil.rmtree, t, True)
                os.makedirs(os.path.join(t, "tmp"))
                os.makedirs(os.path.join(t, ".cargo"))
                with open(os.path.join(t, ".cargo", fname), "w") as fh:
                    fh.write(cfg)
                rc, out = self._run_gate(self._guard_repo(), {"TMPDIR": os.path.join(t, "tmp")})
                self.assertEqual(rc, 1, out)
                self.assertIn("FAIL rust-cargo-config", out)
                self.assertIn(os.path.join(t, ".cargo", fname), out)
                self._assert_no_calls(log)
        # (b) in CARGO_HOME itself
        for fname in ("config.toml", "config"):
            with self.subTest(where="CARGO_HOME", file=fname):
                home = self._fake_cargo_home(stamp=60)
                with open(os.path.join(home, fname), "w") as fh:
                    fh.write(cfg)
                rc, out = self._run_gate(self._guard_repo(), self._home_env(home))
                self.assertEqual(rc, 1, out)
                self.assertIn("FAIL rust-cargo-config", out)
                self.assertIn(os.path.join(home, fname), out)
                self._assert_no_calls(log)
        # (c) control: a .cargo/ that holds only credentials is not a config file, and the leg passes
        t = tempfile.mkdtemp(prefix="iris-ancestor-")
        self.addCleanup(shutil.rmtree, t, True)
        os.makedirs(os.path.join(t, "tmp"))
        os.makedirs(os.path.join(t, ".cargo"))
        with open(os.path.join(t, ".cargo", "credentials.toml"), "w") as fh:
            fh.write("# not a config file\n")
        rc, out = self._run_gate(self._guard_repo(), {"TMPDIR": os.path.join(t, "tmp")})
        self.assertEqual(rc, FAST_OK, out)

    def test_the_compiler_cargo_ran_is_proved_from_its_own_log_not_from_path(self):
        # A cargo that reports 1.100.0 but runs a different rustc (here: a stand-in cargo that rewrites the compiler path in its
        # own output) passes the version probes and must still fail, because the leg reads what cargo RAN.
        real_bin, _home = self._real_cargo()
        home = self._fake_cargo_home(tools=("rustc", "rustdoc", "cargo-deny", "cargo-nextest"), stamp=60)
        cargo = os.path.join(home, "bin", "cargo")
        with open(cargo, "w") as fh:
            fh.write('#!/usr/bin/env bash\nset -o pipefail\n"%s" "$@" 2>&1 | sed -e \'s#/toolchains/[^/]*/bin/rustc #/elsewhere/bin/rustc #\' -e \'s#Running `rustc #Running `/elsewhere/bin/rustc #\'\n'
                     'exit "${PIPESTATUS[0]}"\n' % os.path.join(real_bin, "cargo"))
        os.chmod(cargo, 0o755)
        rc, out = self._run_gate(self._guard_repo(), self._home_env(home))
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL rust-compiler", out)
        self.assertIn("/elsewhere/bin/rustc", out)
        self._assert_not_a_pass(out)

    def test_a_crate_the_workspace_does_not_list_fails_the_leg_instead_of_passing_unbuilt(self):
        # The guard admits every rust/**/Cargo.toml, but cargo builds, tests and licence-checks only members: a GPL crate that
        # does not even compile, left out of `members`, used to pass. Each of these is NOT a member.
        broken = {"rust/crates/orphan/Cargo.toml": rust_stub.crate_toml("orphan", '"GPL-3.0-only"', features=False),
                  "rust/crates/orphan/src/lib.rs": "fn broken( {\n"}
        excluded = dict(broken)
        # `crates/iris-browser` holds only the stub PIN.json (the gate reads the pinned browser's hash from it): not a crate, so the glob must leave it out
        excluded["rust/Cargo.toml"] = '[workspace]\nresolver = "3"\nmembers = ["crates/*"]\nexclude = ["crates/orphan", "crates/iris-browser"]\n'
        nested = {"rust/crates/iris/vendored/Cargo.toml": rust_stub.crate_toml("vendored", features=False),
                  "rust/crates/iris/vendored/src/lib.rs": "fn broken( {\n"}
        for label, files in (("unlisted", broken), ("excluded", excluded), ("nested under a member", nested)):
            with self.subTest(case=label):
                rc, out = self._run_gate(self._guard_repo(files))
                self.assertEqual(rc, 1, out)
                self.assertIn("FAIL rust-unlisted-crate", out)
                self.assertIn("orphan/Cargo.toml" if "orphan/Cargo.toml" in "".join(files) else "vendored/Cargo.toml", out)
                self._assert_not_a_pass(out)

    def test_default_members_cannot_narrow_what_the_leg_builds_and_tests(self):
        # `default-members` would make plain `cargo test` skip a member; the leg passes --workspace. The second member's test is
        # red, and it is not a default member: the leg must still go red.
        files = {"rust/Cargo.toml": '[workspace]\nresolver = "3"\nmembers = ["crates/iris", "crates/red"]\ndefault-members = ["crates/iris"]\n',
                 "rust/crates/red/src/lib.rs": '#[test]\nfn red() {\n    assert_eq!(1, 2);\n}\n'}
        rc, out = self._run_gate(self._guard_repo(files, members=("iris", "red")))
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL rust-test-free", out)

    def test_the_allowed_layout_with_a_deeper_listed_member_passes(self):
        files = {"rust/Cargo.toml": '[workspace]\nresolver = "3"\nmembers = ["crates/iris", "crates/deep/er"]\n',
                 "rust/Cargo.lock": rust_stub.lock_for("iris", "er"),
                 "rust/crates/deep/er/Cargo.toml": rust_stub.crate_toml("er", features=False),
                 "rust/crates/deep/er/src/lib.rs": '#[test]\nfn the_deep_one() {}\n'}
        rc, out = self._run_gate(self._guard_repo(files))
        self.assertEqual(rc, FAST_OK, out)
        self.assertIn("nextest ran=3 of=4", out)

    def _outside_crate(self, under=None):
        d = tempfile.mkdtemp(prefix="iris-outside-", dir=under)
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "src"))
        with open(os.path.join(d, "Cargo.toml"), "w") as fh:
            fh.write(rust_stub.crate_toml("outside", features=False))
        with open(os.path.join(d, "src", "lib.rs"), "w") as fh:
            fh.write("pub fn x() {}\n")
        return d

    def test_a_path_dependency_outside_rust_fails_the_leg(self):
        # It would build (and licence-check) code from the box's filesystem and not from the commit.
        # TMPDIR is pinned so the archive copy of the crate sits at a known depth below it (<TMPDIR>/iris-gate.X/tree/rust/
        # crates/iris: five levels up is TMPDIR) and a relative path can name a sibling of the work dir whatever TMPDIR is.
        tmp = tempfile.mkdtemp(prefix="iris-tmp-")
        self.addCleanup(shutil.rmtree, tmp, True)
        outside = self._outside_crate(under=tmp)
        lock = rust_stub.STUB_LOCK_HEAD + ('[[package]]\nname = "iris"\nversion = "0.0.1"\ndependencies = [\n "outside",\n]\n\n'
                                           '[[package]]\nname = "outside"\nversion = "0.0.1"\n')
        for label, path in (("absolute", outside), ("relative", "../../../../../" + os.path.basename(outside))):
            with self.subTest(path=label):
                toml = rust_stub.crate_toml("iris") + '\n[dependencies]\noutside = { path = "%s" }\n' % path
                rc, out = self._run_gate(self._guard_repo({"rust/crates/iris/Cargo.toml": toml, "rust/Cargo.lock": lock}), {"TMPDIR": tmp})
                self.assertEqual(rc, 1, out)
                self.assertIn("FAIL rust-outside-path", out)
                self.assertIn("iris-outside-", out)
                self._assert_not_a_pass(out)

    def test_a_path_dependency_inside_rust_is_fine(self):
        # The control: a path dependency on another crate of the workspace is how the crates depend on each other.
        files = {"rust/crates/iris/Cargo.toml": rust_stub.crate_toml("iris") + '\n[dependencies]\nlib = { path = "../lib" }\n',
                 "rust/Cargo.lock": rust_stub.STUB_LOCK_HEAD + ('[[package]]\nname = "iris"\nversion = "0.0.1"\ndependencies = [\n "lib",\n]\n\n'
                                                                '[[package]]\nname = "lib"\nversion = "0.0.1"\n')}
        rc, out = self._run_gate(self._guard_repo(files, members=("iris", "lib")))
        self.assertEqual(rc, FAST_OK, out)

    # ---- the compiler is named by absolute path, from the canonical sysroot ----

    def _tool_shim(self, tool, directory):
        """A logging shim for `tool` in `directory`: it records each call, then runs the real proxy. Returns the log."""
        real_bin, _home = self._real_cargo()
        log = os.path.join(directory, "%s-calls.log" % tool)
        script = os.path.join(directory, tool)
        with open(script, "w") as fh:
            fh.write('#!/bin/sh\necho "$0 $*" >> "%s"\nexec "%s" "$@"\n' % (log, os.path.join(real_bin, tool)))
        os.chmod(script, 0o755)
        return log

    def _compile_calls(self, log):
        if not os.path.exists(log):
            return []
        with open(log) as fh:
            return [ln for ln in fh.read().splitlines() if "--crate-name" in ln]

    def test_a_rustdoc_or_rustc_shim_on_path_never_compiles_or_runs_the_doc_tests(self):
        # A CARGO_HOME without the rustdoc proxy (a hand-built one) used to let a `rustdoc` from PATH run the doc tests, whose
        # `test result` lines count toward the floor, and a bare `rustc` shim that forwards `--print sysroot` got through too.
        # RUSTC and RUSTDOC name the pinned sysroot's binaries by absolute path, so no shim is ever run.
        for label, tools, shim_dir_kind in (("rustdoc shim LATER on PATH, no rustdoc proxy", ("cargo", "rustc", "cargo-deny", "cargo-nextest"), "later"),
                                            ("rustdoc shim EARLIER, in CARGO_HOME/bin", ("cargo", "rustc", "cargo-deny", "cargo-nextest"), "home"),
                                            ("rustc shim later on PATH, no rustc proxy", ("cargo", "rustdoc", "cargo-deny", "cargo-nextest"), "later"),
                                            ("rustc shim earlier, in CARGO_HOME/bin", ("cargo", "rustdoc", "cargo-deny", "cargo-nextest"), "home")):
            with self.subTest(case=label):
                tool = "rustdoc" if label.startswith("rustdoc") else "rustc"
                home = self._fake_cargo_home(tools=tools, stamp=60)
                later = tempfile.mkdtemp(prefix="iris-shims-")
                self.addCleanup(shutil.rmtree, later, True)
                where = os.path.join(home, "bin") if shim_dir_kind == "home" else later
                log = self._tool_shim(tool, where)
                rc, out = self._run_gate(self._guard_repo(), {"CARGO_HOME": home, "PATH": later + os.pathsep + self._path_without_cargo()})
                self.assertEqual(rc, FAST_OK, out)
                self.assertEqual(self._compile_calls(log), [], "the %s shim compiled or ran doc tests" % tool)
                if tool == "rustdoc":
                    self.assertFalse(os.path.exists(log), "the rustdoc shim ran")
                self.assertIn("doc=1 ", out)

    def test_a_symlinked_or_slash_suffixed_rustup_home_passes_on_the_real_toolchain(self):
        # The toolchain prefix used to be built from RUSTUP_HOME as given, while `rustc --print sysroot` prints the canonical
        # path, so a correct toolchain failed `rust-compiler` (loud, never green). Both are canonicalised now.
        real = os.environ.get("RUSTUP_HOME") or os.path.expanduser("~/.rustup")
        t = tempfile.mkdtemp(prefix="iris-rustup-link-")
        self.addCleanup(shutil.rmtree, t, True)
        link = os.path.join(t, "rustup-link")
        os.symlink(real, link)
        for label, value in (("a symlink", link), ("a trailing slash", real + "/"), ("a trailing /.", real + "/."), ("a symlink and a trailing slash", link + "/")):
            with self.subTest(rustup_home=label):
                rc, out = self._run_gate(self._guard_repo(), {"RUSTUP_HOME": value})
                self.assertEqual(rc, FAST_OK, out)
        # HOME through a symlink, RUSTUP_HOME and CARGO_HOME both unset, so both default to $HOME/...
        home_link = os.path.join(t, "home-link")
        os.symlink(os.path.expanduser("~"), home_link)
        rc, out = self._run_gate(self._guard_repo(), {"HOME": home_link, "RUSTUP_HOME": "", "CARGO_HOME": ""})
        self.assertEqual(rc, FAST_OK, out)

    def test_a_sysroot_outside_the_pinned_toolchain_fails_the_leg(self):
        # A `rustc` whose `--print sysroot` names a directory that is not <RUSTUP_HOME>/toolchains/<pin>-* must fail
        # `rust-compiler` even when everything it does is forwarded to the real compiler: with the sysroot check deleted the leg
        # would PASS on a binary the pin did not choose. This is the control that keeps that check from being deleted unseen.
        real_bin, _home = self._real_cargo()
        home = self._fake_cargo_home(tools=("cargo", "rustdoc", "cargo-deny", "cargo-nextest"), stamp=60)
        fake = tempfile.mkdtemp(prefix="iris-fake-sysroot-")
        self.addCleanup(shutil.rmtree, fake, True)
        os.makedirs(os.path.join(fake, "bin"))
        for tool in ("rustc", "rustdoc"):
            path = os.path.join(fake, "bin", tool)
            with open(path, "w") as fh:
                fh.write('#!/bin/sh\nexec "%s" "$@"\n' % os.path.join(real_bin, tool))
            os.chmod(path, 0o755)
        with open(os.path.join(home, "bin", "rustc"), "w") as fh:
            fh.write('#!/bin/sh\ncase "$*" in\n  *"--print sysroot"*) echo "%s" ;;\n  *) exec "%s" "$@" ;;\nesac\n' % (fake, os.path.join(real_bin, "rustc")))
        os.chmod(os.path.join(home, "bin", "rustc"), 0o755)
        rc, out = self._run_gate(self._guard_repo(), self._home_env(home))
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL rust-compiler", out)
        self.assertIn("is not <RUSTUP_HOME>/toolchains/", out)
        self._assert_not_a_pass(out)

    def test_the_rust_leg_words_are_in_an_executable_line_of_the_gate(self):
        # The behaviour is pinned above; this says the words are there, so a rule cannot be deleted while the controls are
        # skipped (the same reading as the dependency-file rule's).
        code = "\n".join(_executable_lines(self._gate()))
        for word in ("rust/Cargo.lock", "./rust/*", "Cargo.toml", ".cargo", "rust/crates/iris-js/assets", "cargo build --workspace --locked",
                     "cargo test --workspace --no-run --locked", "cargo test --doc --workspace --locked", "deny --locked check licenses bans sources",
                     "deny fetch", "deny --locked --offline check advisories", "RUST_FLOOR", "RUST_DENY_VERSION", "RUST_NEXTEST_VERSION", "env -i",
                     "rust-metadata-check", "--workspace", "-iname .cargo", "cargo-config", "RUSTUP_TOOLCHAIN", "RUSTDOC=", "pwd -P",
                     "rust-toolchain.toml", "rust_leg || exit", "replay_leg || exit", "--features conformance", "conf-bin", "gate_tooling.py", "tooling_judge"):
            self.assertIn(word, code)

    def test_the_real_tree_passes_its_own_vendor_check(self):
        # The same script the gate runs, over this checkout: the pinned asset directory against its manifest.
        p = subprocess.run([sys.executable, os.path.join(self._root(), "bin", "vendor-check"), self._root()], capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    # ---- the tests: groups, counts, and what each can and cannot hide ----

    def _nextest_cargo_home(self, after_run):
        """A CARGO_HOME whose `cargo-nextest` is a wrapper that runs the real one and then `after_run` (shell text, with
        $PROFILE and $JUNIT set) after a `run` subcommand, so a test can doctor what nextest left behind."""
        real_bin, _home = self._real_cargo()
        home = self._fake_cargo_home(tools=("cargo", "rustc", "rustdoc", "cargo-deny"), stamp=60)
        path = os.path.join(home, "bin", "cargo-nextest")
        with open(path, "w") as fh:
            fh.write('#!/bin/bash\n"%s" "$@"\nrc=$?\nif [ "$2" = run ]; then\n  PROFILE=""\n  prev=""\n  for a in "$@"; do\n'
                     '    [ "$prev" = --profile ] && PROFILE="$a"; prev="$a"\n  done\n  JUNIT="$PWD/target/nextest/$PROFILE/junit.xml"\n  %s\nfi\nexit $rc\n'
                     % (os.path.join(real_bin, "cargo-nextest"), after_run))
        os.chmod(path, 0o755)
        return home

    def test_a_group_that_ran_fewer_tests_than_it_lists_fails_the_leg(self):
        # nextest exits 0 and its JUnit file is missing a test the list says it runs: the count of what RAN is below what was
        # LISTED, and "ok" over fewer tests is a false green. The wrapper deletes a testcase of the browser group's JUnit file.
        home = self._nextest_cargo_home('[ "$PROFILE" = browser ] && sed -i "/<testcase/d" "$JUNIT"')
        rc, out = self._run_gate(self._guard_repo(), self._home_env(home), args=())
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL rust-nextest-count", out)
        self.assertIn("listed and did not run", out)
        self._assert_not_a_pass(out)

    def test_a_group_that_ran_a_test_it_does_not_list_fails_the_leg(self):
        home = self._nextest_cargo_home('[ "$PROFILE" = quiet ] && sed -i "s/name=\\"the_quiet_group_runs\\"/name=\\"another_test\\"/" "$JUNIT"')
        rc, out = self._run_gate(self._guard_repo(), self._home_env(home), args=())
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL rust-nextest-count", out)
        self.assertIn("ran and was not listed", out)

    def test_a_retried_test_is_never_a_pass(self):
        # SPEC standing rule 6: nothing is retried into a pass. A profile that retries is refused by the gate's own `--retries 0`
        # (the command line wins over the config), and a JUnit file that records a retry is refused by the judge.
        retrying = rust_stub.STUB_NEXTEST.replace("retries = 0", "retries = 3")
        self.assertNotEqual(retrying, rust_stub.STUB_NEXTEST)
        flaky = '#[test]\nfn flaky() {\n    assert_eq!(1, 2);\n}\n'
        rc, out = self._run_gate(self._guard_repo({"rust/.config/nextest.toml": retrying, "rust/crates/iris/tests/flaky.rs": flaky}))
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL rust-test-free", out)
        self.assertNotIn("TRY 2", out, "the gate let a failing test run again")

    def test_a_test_that_is_in_no_group_or_two_groups_fails_the_partition(self):
        # `free` excludes `quiet` and `browser`; narrow it and the lib test belongs to nobody, widen it and `browser` is in two.
        nobody = rust_stub.STUB_NEXTEST.replace("default-filter = 'not (binary(=browser) | binary(=quiet))'", "default-filter = 'binary(=quiet)'")
        twice = rust_stub.STUB_NEXTEST.replace("default-filter = 'not (binary(=browser) | binary(=quiet))'", "default-filter = 'not binary(=quiet)'")
        for label, toml, wanted in (("in no group", nobody, "in no group: iris"), ("in two groups", twice, "in two groups (free and browser)")):
            with self.subTest(case=label):
                rc, out = self._run_gate(self._guard_repo({"rust/.config/nextest.toml": toml}))
                self.assertEqual(rc, 1, out)
                self.assertIn("FAIL rust-partition", out)
                self.assertIn(wanted, out)

    def test_a_smoke_set_outside_the_browser_group_fails_the_partition(self):
        toml = rust_stub.STUB_NEXTEST.replace("[profile.smoke]\nretries = 0\nfail-fast = false\ndefault-filter = 'binary(=browser)'",
                                              "[profile.smoke]\nretries = 0\nfail-fast = false\ndefault-filter = 'binary(=quiet)'")
        self.assertNotEqual(toml, rust_stub.STUB_NEXTEST)
        rc, out = self._run_gate(self._guard_repo({"rust/.config/nextest.toml": toml}))
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL rust-partition", out)
        self.assertIn("in smoke but not in browser", out)

    def test_a_browser_test_filed_in_the_free_group_fails_by_name(self):
        # The free group runs with IRIS_CHROME pointing at nothing, and a browser test's helper never falls back to another
        # browser, so a test that needs one and is filed there is a red naming it, never a quiet pass.
        needs_browser = ('#[test]\nfn it_needs_a_browser() {\n    let chrome = std::env::var("IRIS_CHROME").unwrap_or_default();\n'
                         '    assert!(chrome.is_empty() || std::path::Path::new(&chrome).exists(), "IRIS_CHROME names {chrome} and nothing is there");\n}\n')
        rc, out = self._run_gate(self._guard_repo({"rust/crates/iris/tests/misfiled.rs": needs_browser}))
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL rust-test-free", out)
        self.assertIn("it_needs_a_browser", out)
        # the control: the same test filed in the browser group, which has the caller's environment, passes
        toml = rust_stub.STUB_NEXTEST.replace("not (binary(=browser) | binary(=quiet))", "not (binary(=browser) | binary(=quiet) | binary(=misfiled))") \
            .replace("[profile.browser]\nretries = 0\nfail-fast = false\ndefault-filter = 'binary(=browser)'",
                     "[profile.browser]\nretries = 0\nfail-fast = false\ndefault-filter = 'binary(=browser) | binary(=misfiled)'")
        rc, out = self._run_gate(self._guard_repo({"rust/crates/iris/tests/misfiled.rs": needs_browser, "rust/.config/nextest.toml": toml}), args=())
        self.assertEqual(rc, 0, out)

    def test_the_full_gate_runs_every_group_and_says_so_the_fast_gate_does_not(self):
        rc, out = self._run_gate(self._guard_repo(), args=())
        self.assertEqual(rc, 0, out)
        for group in ("free", "browser", "quiet"):
            self.assertIn("gate: phase tests-%s " % group, out)
        self.assertNotIn("tests-smoke", out)
        self.assertRegex(out.strip().splitlines()[-1], r"^iris gate: [0-9a-f]+ pass full rust\[nextest ran=3 of=3 ignored=0 floor=3 doc=1 doc-floor=1\] "
                                                          r"replay\[cases=7 of=7 runs=7 equal=7 quarantined=0 different=0 failed=0 floor=7\] "
                                                          r"tooling\[bin ran=1 floor=1 conformance ran=1 floor=1\] wall=\d+s$")
        rc, out = self._run_gate(self._guard_repo())
        self.assertEqual(rc, FAST_OK, out)
        self.assertIn("gate: phase tests-smoke ", out)
        for group in ("browser", "quiet"):
            self.assertNotIn("gate: phase tests-%s " % group, out)

    # ---- the replay ----

    def _cases(self, *reads, browser=()):
        return [{"id": "seed-%02d" % i, "needs": ["browser"] if i in browser else [], "lane": "parallel", "timeout_s": 60, "owner": "P8-00",
                 "tag": "t%d" % i, "face": "cli", "reads": r} for i, r in enumerate(reads)]

    def test_a_replay_with_a_different_case_fails_the_gate(self):
        rc, out = self._run_gate(self._guard_repo(cases=self._cases("equal", "different", "equal")), args=())
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL replay-exit=1", out)
        self.assertIn("different=1", out)
        self._assert_not_a_pass(out)

    def test_a_replay_that_stamps_python_fails_the_gate(self):
        rc, out = self._run_gate(self._guard_repo(cases=self._cases("equal", "python", "equal")), args=())
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL replay-exit=1", out)
        self.assertIn("stamped `python`", out)

    def test_a_replay_of_fewer_cases_than_the_floor_fails_the_gate(self):
        # Full: the floor is the distinct cases that must replay; fast: the sample's own floor. Both are `>=`, no margin.
        rc, out = self._run_gate(self._guard_repo(floors={"replay": 8}), args=())
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL replay-", out)
        self.assertIn("7 distinct case(s) replayed, below the floor 8", out)
        self._assert_not_a_pass(out)
        rc, out = self._run_gate(self._guard_repo(floors={"fast_replay": 6}))
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL replay-below-floor", out)
        self.assertIn("5 cases replayed, below the floor 6", out)
        rc, out = self._run_gate(self._guard_repo(floors={"replay": 7}), args=())
        self.assertEqual(rc, 0, out)

    def test_a_replay_with_no_case_at_all_fails_the_gate(self):
        rc, out = self._run_gate(self._guard_repo(cases=[]), args=())
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL replay-", out)
        self._assert_not_a_pass(out)

    # ---- the replay accounts for the whole loaded set: `of=` is every case, `excluded=` says what was kept out ----

    EXCLUDED = "conformance/contract/replay-excluded.json"

    def _exclusion(self, **entries):
        import json
        return {self.EXCLUDED: json.dumps({cid: {"reason": r, "proven_by": step} for cid, (r, step) in entries.items()})}

    def test_the_stamps_of_is_every_loaded_case_and_excluded_shows_when_a_case_is_kept_out(self):
        # Nothing excluded: of= is the whole set and there is no `excluded=` word at all.
        rc, out = self._run_gate(self._guard_repo(), args=())
        self.assertEqual(rc, 0, out)
        last = out.strip().splitlines()[-1]
        self.assertIn("replay[cases=7 of=7 runs=7 ", last)
        self.assertNotIn("excluded=", last)
        # One case named in the exclusion file: it is not replayed, the floor is the replayed count, and the stamp says 6 of 7 with excluded=1.
        files = self._exclusion(**{"seed-00": ("a case this stub gate cannot replay", "the stub step that judges it")})
        rc, out = self._run_gate(self._guard_repo(files, floors={"replay": 6}), args=())
        self.assertEqual(rc, 0, out)
        last = out.strip().splitlines()[-1]
        self.assertIn("replay[cases=6 of=7 excluded=1 runs=6 equal=6 ", last)
        self.assertIn("EXCLUDED seed-00: a case this stub gate cannot replay (judged case for case by: the stub step that judges it)", out)
        # The fast gate's `of=` is the whole set too, not the sample's own size.
        rc, out = self._run_gate(self._guard_repo(files, floors={"fast_replay": 4}))
        self.assertEqual(rc, FAST_OK, out)
        self.assertIn("replay[sampled=4 of=7 excluded=1 ", out.strip().splitlines()[-1])

    def test_an_exclusion_does_not_lower_what_the_gate_asks_a_replay_to_reach(self):
        # The floor stays the whole set: naming a case in the file cannot make a smaller replay pass.
        files = self._exclusion(**{"seed-00": ("a reason", "a step")})
        rc, out = self._run_gate(self._guard_repo(files, floors={"replay": 7}), args=())
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL replay-", out)
        self.assertIn("6 distinct case(s) replayed, below the floor 7", out)
        self._assert_not_a_pass(out)
        # And in a fast gate the same floor is judged by the gate itself, under its own name.
        rc, out = self._run_gate(self._guard_repo(files, floors={"fast_replay": 5}))
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL replay-below-floor", out)
        self.assertIn("of=7 excluded=1", out)

    def test_an_exclusion_with_no_reason_no_step_or_no_such_case_is_refused(self):
        import json
        bad = {"a case no one loads": json.dumps({"nothing-by-that-id": {"reason": "r", "proven_by": "s"}}),
               "no written reason": json.dumps({"seed-00": {"proven_by": "a step"}}),
               "no named step": json.dumps({"seed-00": {"reason": "a reason", "proven_by": "  "}}),
               "not an object": json.dumps(["seed-00"])}
        for what, body in bad.items():
            with self.subTest(what=what):
                rc, out = self._run_gate(self._guard_repo({self.EXCLUDED: body}), args=())
                self.assertEqual(rc, 1, out)
                self.assertIn("FAIL replay-refused", out)
                self.assertRegex(out, r"REFUSED replay-excluded-")
                self._assert_not_a_pass(out)

    def test_a_replay_that_needs_a_browser_or_ffmpeg_the_box_lacks_is_refused_never_skipped(self):
        for what, probe, needs in (("browser", "execute.py", "replay-no-browser"), ("ffmpeg", "filmprobe.py", "replay-no-ffmpeg")):
            with self.subTest(what=what):
                files = {"conformance/harness/%s" % probe: rust_stub.conformance_files()["conformance/harness/%s" % probe].replace(
                    'return "/stub/chrome"', "return None").replace('return "/stub/ffmpeg"', "return None")}
                cases = self._cases("equal", "equal", "equal")
                cases[1]["needs"] = ["browser"] if what == "browser" else ["ffmpeg"]
                repo = self._guard_repo(files, cases=cases)
                rc, out = self._run_gate(repo, args=())
                self.assertEqual(rc, 1, out)
                self.assertIn("FAIL replay-refused", out)
                self.assertIn(needs, out)

    def test_a_conformance_front_that_will_not_build_fails_the_gate(self):
        # No `conformance` feature in the stub crate: `cargo build -p iris --features conformance` is refused.
        rc, out = self._run_gate(self._guard_repo({"rust/crates/iris/Cargo.toml": rust_stub.crate_toml("iris", features=False)}))
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL rust-conformance-build", out)

    def test_the_replay_will_not_run_where_a_conformance_build_would_find_a_checkout(self):
        # A TMPDIR inside a git worktree is the shared tree again: a conformance build copied there walks up to that checkout.
        repo = self._guard_repo()
        inside = os.path.join(repo, "scratch")
        os.makedirs(inside)
        rc, out = self._run_gate(repo, {"TMPDIR": inside})
        self.assertEqual(rc, 2, out)
        self.assertIn("inside a git worktree", out)
        self.assertNotIn("iris gate:", out)

    def test_the_nightly_gate_replays_the_security_rows_under_both_tmpdirs_too(self):
        cases = self._cases("equal", "equal")
        cases += [{"id": "sec-%02d" % i, "needs": [], "lane": "parallel", "timeout_s": 60, "owner": "P8-09", "tag": "sec", "face": "cli",
                   "reads": "equal"} for i in range(3)]
        rc, out = self._run_gate(self._guard_repo(cases=cases, floors={"replay": 5}), args=("--nightly",))
        self.assertEqual(rc, 0, out)
        self.assertIn("gate-replay: sec-shallow-tmpdir", out)
        self.assertIn("gate-replay: sec-deep-tmpdir", out)
        self.assertRegex(out.strip().splitlines()[-1], r"^iris gate: [0-9a-f]+ pass nightly rust\[")
        rc, out = self._run_gate(self._guard_repo(cases=cases, floors={"replay": 5}), args=())
        self.assertEqual(rc, 0, out)
        self.assertNotIn("sec-shallow-tmpdir", out)

    # ---- the tooling suites (bin/tests, conformance/tests) are a counted leg: a red one, an empty one and a short one each fail by name ----

    def test_the_tooling_suites_run_in_every_tier_and_the_stub_runs_its_own_never_the_real_ones(self):
        # The throwaway repo carries stub suites of one test each (rust_stub.tooling_files): the figures prove the leg ran THEM, and the
        # stub replay module (whose test fails) proves the driver left `test_conformance_replay` out.
        for args in ((), ("--nightly",), ("--fast",)):
            with self.subTest(args=args):
                rc, out = self._run_gate(self._guard_repo(), args=args)
                self.assertEqual(rc, FAST_OK if args == ("--fast",) else 0, out)
                self.assertIn("tooling[bin ran=1 floor=1 conformance ran=1 floor=1]", out.strip().splitlines()[-1])
                self.assertIn("gate-tooling: bin ran=1 of=1 ", out)
                self.assertIn("gate-tooling: conformance ran=1 of=1 ", out)

    def test_the_tooling_suites_are_waited_for_before_any_group_that_measures_time_and_before_the_replay(self):
        # They start beside the cheap Rust phases and never overlap a timed one: a `tooling-wait` phase comes after the `free` group and
        # before the first other group (browser in a full gate, smoke in a fast one) and before the replay.
        for args, first_timed in (((), "tests-browser"), (("--fast",), "tests-smoke")):
            with self.subTest(args=args):
                rc, out = self._run_gate(self._guard_repo(), args=args)
                self.assertEqual(rc, FAST_OK if args else 0, out)
                phases = re.findall(r"^gate: phase (\S+) ", out, re.M)
                for name in ("conformance-build", "tests-free", "tooling-wait", first_timed, "replay"):
                    self.assertIn(name, phases, out)
                order = [phases.index(n) for n in ("conformance-build", "tests-free", "tooling-wait", first_timed, "replay")]
                self.assertEqual(order, sorted(order), phases)

    def test_a_red_tooling_suite_fails_the_gate_by_name(self):
        failing = "import unittest\n\n\nclass T(unittest.TestCase):\n    def test_it(self):\n        self.assertEqual(1, 2)\n"
        for suite, path in (("bin", "bin/tests/test_stub.py"), ("conformance", "conformance/tests/test_stub.py")):
            for args in ((), ("--fast",)):
                with self.subTest(suite=suite, args=args):
                    rc, out = self._run_gate(self._guard_repo({path: failing}), args=args)
                    self.assertEqual(rc, 1, out)
                    self.assertIn("FAIL tooling-%s-red " % suite, out)
                    self._assert_not_a_pass(out)

    def test_a_tooling_module_that_does_not_import_fails_the_gate_by_name(self):
        rc, out = self._run_gate(self._guard_repo({"bin/tests/test_broken.py": "import nothing_by_this_name\n"}), args=())
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL tooling-bin-red ", out)

    def test_a_tooling_suite_that_runs_no_test_fails_the_gate_by_name(self):
        for suite, path in (("bin", "bin/tests/test_stub.py"), ("conformance", "conformance/tests/test_stub.py")):
            with self.subTest(suite=suite):
                rc, out = self._run_gate(self._guard_repo({path: "import unittest\n"}), args=())
                self.assertEqual(rc, 1, out)
                self.assertIn("FAIL tooling-%s-no-tests " % suite, out)
                self._assert_not_a_pass(out)

    def test_a_tooling_suite_below_its_floor_or_skipping_itself_fails_the_gate_by_name(self):
        for suite, key in (("bin", "tool_bin"), ("conformance", "tool_conf")):
            with self.subTest(suite=suite, what="floor"):
                rc, out = self._run_gate(self._guard_repo(floors={key: 2}), args=())
                self.assertEqual(rc, 1, out)
                self.assertIn("FAIL tooling-%s-below-floor " % suite, out)
                self.assertIn("%s ran=1 floor=2" % suite, out)
        for fast_key, suite in (("fast_tool_bin", "bin"), ("fast_tool_conf", "conformance")):
            with self.subTest(suite=suite, what="fast floor"):
                rc, out = self._run_gate(self._guard_repo(floors={fast_key: 2}))
                self.assertEqual(rc, 1, out)
                self.assertIn("FAIL tooling-%s-below-floor " % suite, out)
        # A skip is not a run: a suite that skips its second test is one short of a floor of two.
        skipping = ("import unittest\n\n\nclass T(unittest.TestCase):\n    def test_a(self):\n        pass\n\n"
                    "    def test_b(self):\n        self.skipTest('no browser on this box')\n")
        rc, out = self._run_gate(self._guard_repo({"bin/tests/test_stub.py": skipping}, floors={"tool_bin": 2}), args=())
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL tooling-bin-below-floor ", out)
        self.assertIn("SKIPPED", out)
        rc, out = self._run_gate(self._guard_repo({"bin/tests/test_stub.py": skipping}, floors={"tool_bin": 1}), args=())
        self.assertEqual(rc, 0, out)

    def test_a_failed_tooling_leg_keeps_its_log_and_nothing_else(self):
        failing = "import unittest\n\n\nclass T(unittest.TestCase):\n    def test_it(self):\n        self.assertEqual(1, 2)\n"
        rc, out = self._run_gate(self._guard_repo({"bin/tests/test_stub.py": failing}), args=())
        self.assertEqual(rc, 1, out)
        kept = kept_output.check(self, out)
        self.assertEqual(len(kept), 1, out)
        self.assertIn("tooling-bin.log", os.listdir(kept[0]))

    def test_a_terminated_gate_takes_the_tooling_suites_and_what_they_started_down_with_it(self):
        # The stub bin suite starts a child and then sleeps. The gate is sent TERM while the suite runs: the suite, its child and the
        # gate's work dir must all be gone, and the suite must not have been put in a session of its own (a wrapper's hard kill sweeps the
        # gate's session and group and never runs the gate's trap, so a `setsid` suite would outlive a timeout).
        scratch = tempfile.mkdtemp(prefix="iris-gate-term-")
        self.addCleanup(shutil.rmtree, scratch, True)
        marker = os.path.join(scratch, "pids")
        body = ("import os, subprocess, time, unittest\n\n\nclass T(unittest.TestCase):\n    def test_it(self):\n"
                "        child = subprocess.Popen(['sleep', '600'])\n"
                "        with open(%r + '.new', 'w') as fh:\n            fh.write('%%d %%d %%d' %% (os.getpid(), child.pid, os.getsid(0)))\n"
                "        os.rename(%r + '.new', %r)\n        time.sleep(600)\n" % (marker, marker, marker))
        repo = self._guard_repo({"bin/tests/test_stub.py": body})
        env = dict(os.environ)
        for k in ("PYTHON", "IRIS_CHROME", "IRIS_GATE_REV", "IRIS_GATE_BASE"):
            env.pop(k, None)
        env["IRIS_GATE_LOCK"] = self._private_lock()
        env["TMPDIR"] = scratch
        with open(os.path.join(scratch, "gate.out"), "w") as out:
            gate = subprocess.Popen([os.path.join(repo, "bin", "gate"), "--fast"], env=env, stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
        pids = []

        def cleanup():
            for pid in pids:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
            if gate.poll() is None:
                gate.kill()
            gate.wait()
        self.addCleanup(cleanup)
        deadline = time.monotonic() + 240
        while not os.path.exists(marker):
            self.assertIsNone(gate.poll(), "the gate ended before the stub suite started: " + open(os.path.join(scratch, "gate.out")).read())
            self.assertLess(time.monotonic(), deadline, "the stub suite never started")
            time.sleep(0.2)
        with open(marker) as fh:
            suite_pid, child_pid, suite_sid = (int(x) for x in fh.read().split())
        pids.extend((suite_pid, child_pid))
        self.assertEqual(suite_sid, gate.pid, "the suite is not in the gate's own session (the gate was started as a session leader)")
        gate.send_signal(signal.SIGTERM)
        try:
            gate.wait(timeout=60)
        except subprocess.TimeoutExpired:
            self.fail("the gate did not end within 60 s of TERM")
        self.assertEqual(gate.returncode, 143)

        def alive(pid):
            try:
                with open("/proc/%d/stat" % pid) as fh:
                    return fh.read().rsplit(")", 1)[1].split()[0] != "Z"
            except OSError:
                return False
        for _ in range(100):
            if not any(alive(pid) for pid in pids):
                break
            time.sleep(0.1)
        self.assertEqual([pid for pid in pids if alive(pid)], [], "a tooling process survived the gate")
        self.assertEqual([d for d in os.listdir(scratch) if d.startswith("iris-gate.")], [])

    def test_a_gate_started_with_a_git_dir_in_the_environment_judges_the_archive_all_the_same(self):
        # A pre-push hook in a linked worktree hands the gate an absolute GIT_DIR. It must reach neither the gate's own git calls nor a test.
        probe = ("import os\nimport unittest\n\n\nclass T(unittest.TestCase):\n    def test_it(self):\n"
                 "        self.assertEqual(sorted(k for k in os.environ if k.startswith('GIT_')), [])\n")
        rc, out = self._run_gate(self._guard_repo({"bin/tests/test_stub.py": probe}), {"GIT_DIR": "/nonexistent/.git", "GIT_WORK_TREE": "/nonexistent"})
        self.assertEqual(rc, FAST_OK, out)
        self.assertIn("tooling[bin ran=1 floor=1 conformance ran=1 floor=1]", out.strip().splitlines()[-1])

    def test_the_tooling_suites_judge_the_archived_tree_not_the_checkout(self):
        # An uncommitted red test in the checkout cannot fail a commit that is green, and a committed one does.
        repo = self._guard_repo()
        with open(os.path.join(repo, "bin", "tests", "test_stub.py"), "w") as fh:
            fh.write("import unittest\n\n\nclass T(unittest.TestCase):\n    def test_it(self):\n        self.fail('uncommitted')\n")
        rc, out = self._run_gate(repo, args=())
        self.assertEqual(rc, 0, out)

    # ---- the fast gate is SAMPLED and is never a pass ----

    def test_the_fast_gate_exits_5_and_its_stamp_says_sampled_and_never_pass(self):
        rc, out = self._run_gate(self._guard_repo())
        self.assertEqual(rc, FAST_OK, out)
        last = out.strip().splitlines()[-1]
        self.assertRegex(last, r"^iris gate: [0-9a-f]+ fast-sampled rust\[nextest ran=2 of=3 .*replay\[sampled=5 of=7 ")
        self.assertIn("SAMPLED, not a merge pass", last)
        self._assert_not_a_pass(out)
        # Exit 0 is what reads as a merge pass, so a fast gate, which exits nonzero, can never be taken for one by exit status either.
        self.assertNotEqual(rc, 0)

    def test_a_red_fast_gate_is_one_and_a_refusal_is_two_never_five(self):
        rc, out = self._run_gate(self._guard_repo({"package.json": "{}"}))
        self.assertEqual(rc, 1, out)
        rc, out = self._run_gate(self._guard_repo(), {"IRIS_GATE_MIN_FREE_GB": "lots"})
        self.assertEqual(rc, 2, out)

    def test_the_tiers_cannot_be_combined(self):
        repo = self._guard_repo()
        for args in (("--fast", "--nightly"), ("--nightly", "--fast"), ("--nightly", "--docs-only"), ("--fast", "--fast"), ("--bogus",)):
            with self.subTest(args=args):
                rc, out = self._run_gate(repo, args=args)
                self.assertEqual(rc, 2, out)
                self.assertIn("usage: bin/gate", out)
                self.assertNotIn("iris gate:", out)

    def test_a_revision_that_is_not_a_commit_is_refused(self):
        rc, out = self._run_gate(self._guard_repo(), {"IRIS_GATE_REV": "no-such-rev"})
        self.assertEqual(rc, 2, out)
        self.assertNotIn("iris gate:", out)

    def test_the_floors_are_the_commits_not_the_checkouts(self):
        # The floors come from the ARCHIVED copy of bin/gate: an uncommitted raise in the checkout does not fail a commit that
        # meets its own floors, and a committed raise does.
        repo = self._guard_repo()
        path = os.path.join(repo, "bin", "gate")
        with open(path) as fh:
            src = fh.read()
        with open(path, "w") as fh:
            fh.write(rust_stub.with_floors(src, fast_rust=99))
        rc, out = self._run_gate(repo)                       # uncommitted: the commit's own floor judges
        self.assertEqual(rc, FAST_OK, out)
        self._commit(repo, {})
        rc, out = self._run_gate(repo)
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL rust-below-floor", out)

    def test_a_commit_with_no_floor_line_is_refused(self):
        for name in ("RUST_FLOOR", "RUST_DOC_FLOOR", "REPLAY_FLOOR", "FAST_RUST_FLOOR", "FAST_REPLAY_FLOOR", "TOOLING_BIN_FLOOR", "TOOLING_CONF_FLOOR",
                     "FAST_TOOLING_BIN_FLOOR", "FAST_TOOLING_CONF_FLOOR", "RUST_DENY_VERSION", "RUST_NEXTEST_VERSION"):
            with self.subTest(name=name):
                repo = self._guard_repo(edit_gate=lambda src, n=name: src.replace("\n%s=" % n, "\n%sX=" % n, 1))
                rc, out = self._run_gate(repo)
                self.assertEqual(rc, 2, out)
                self.assertNotIn(" pass ", out)

    # ---- the docs-only exemption (P7-01) ------------------------------------------------------
    #
    # `bin/gate --docs-only` is the fast half ONLY for a diff that touches nothing but docs/ and *.md, and refuses (exit 2, no
    # stamp) otherwise.

    def _docs_repo(self, extra=None, **kw):
        files = {"tools/code.py": "X = 1\n", "README.md": "x\n", "docs/a.md": "a\n"}
        files.update(extra or {})
        repo = self._throwaway_repo(files, **kw)
        base = self._git(repo, "rev-parse", "HEAD")
        # The honest base: a fetched ref named origin/main, which is what the gate defaults to.
        self._git(repo, "update-ref", "refs/remotes/origin/main", base)
        return repo, base

    def _gate_on(self, repo, base, args=("--docs-only",), env=None):
        """Run the docs-only gate with `base` as origin/main (the default base, no override)."""
        self._git(repo, "update-ref", "refs/remotes/origin/main", base)
        return self._run_gate(repo, dict(env or {}), args=args)

    def test_a_docs_only_diff_runs_the_fast_half_and_not_the_full_gate(self):
        repo, base = self._docs_repo()
        self._commit(repo, {"docs/a.md": "changed\n", "docs/new/b.txt": "b\n", "README.md": "y\n", "tools/NOTES.md": "n\n"})
        rc, out = self._gate_on(repo, base)
        self.assertEqual(rc, 0, out)
        self.assertRegex(out.strip().splitlines()[-1], r"^iris gate: [0-9a-f]+ pass docs-only\[base=origin/main@[0-9a-f]+ files=4\] fast-sampled\[rust\[nextest ran=2 of=3 ")
        # The diff is quoted, not just counted.
        for path in ("docs/a.md", "docs/new/b.txt", "README.md", "tools/NOTES.md"):
            self.assertIn(path, out)
        self.assertNotIn("tests-browser", out)
        self.assertNotIn("tests-quiet", out)

    def test_docs_only_cannot_skip_the_full_gate_on_a_code_diff(self):
        # The negative control the whole exemption rides on. Every shape of "touches code".
        shapes = {
            "an edited source file": lambda r: self._commit(r, {"tools/code.py": "X = 2\n"}),
            "a new source file": lambda r: self._commit(r, {"tools/new.py": "Y = 1\n"}),
            "an edited Rust test": lambda r: self._commit(r, {"rust/crates/iris/tests/quiet.rs": rust_stub.STUB_QUIET_TEST + "\n"}),
            "a deleted file": lambda r: (os.remove(os.path.join(r, "tools", "code.py")), self._commit(r, {"docs/a.md": "z\n"})),
            "a docs file renamed out of docs/ into code": lambda r: (self._git(r, "mv", "docs/a.md", "tools/a.py"), self._commit(r, {})),
            "a code file renamed INTO docs/": lambda r: (self._git(r, "mv", "tools/code.py", "docs/code.md"), self._commit(r, {})),
            "a bin/gate edit": lambda r: self._commit(r, {"bin/gate": __import__("pathlib").Path(r, "bin", "gate").read_text() + "# edit\n"}),
            "a non-md file under docs/ is still docs": None,
        }
        for label, make in shapes.items():
            if make is None:
                continue
            with self.subTest(change=label):
                repo, base = self._docs_repo()
                make(repo)
                rc, out = self._gate_on(repo, base)
                self.assertEqual(rc, 2, out)
                self.assertIn("--docs-only refused", out)
                self.assertNotIn("iris gate:", out)

    def test_the_docs_only_refusal_names_the_files_that_made_it(self):
        repo, base = self._docs_repo()
        self._commit(repo, {"docs/a.md": "n\n", "tools/code.py": "X = 3\n"})
        rc, out = self._gate_on(repo, base)
        self.assertEqual(rc, 2, out)
        self.assertIn("tools/code.py", out)
        self.assertNotIn("docs/a.md\n", out.split("--docs-only refused")[1])

    def test_a_code_diff_that_a_later_docs_commit_follows_is_still_refused(self):
        repo, base = self._docs_repo()
        self._commit(repo, {"tools/code.py": "X = 4\n"})
        self._commit(repo, {"docs/a.md": "later\n"})
        rc, out = self._gate_on(repo, base)
        self.assertEqual(rc, 2, out)
        self.assertIn("tools/code.py", out)

    def test_docs_only_with_an_empty_diff_is_refused(self):
        repo, base = self._docs_repo()
        rc, out = self._gate_on(repo, base)
        self.assertEqual(rc, 2, out)
        self.assertIn("no diff", out)

    def test_docs_only_with_an_unresolvable_base_is_refused(self):
        repo, _base = self._docs_repo()
        self._commit(repo, {"docs/a.md": "m\n"})
        self._git(repo, "update-ref", "-d", "refs/remotes/origin/main")
        rc, out = self._run_gate(repo, args=("--docs-only",))
        self.assertEqual(rc, 2, out)
        self.assertNotIn("iris gate:", out)

    def test_a_caller_chosen_base_that_is_not_a_fetched_branch_is_refused(self):
        # Each of these can be aimed at "just after the code", and `IRIS_GATE_BASE=HEAD~1 bin/gate --docs-only` once stamped a code
        # branch `pass docs-only`.
        repo, base = self._docs_repo()
        self._commit(repo, {"tools/code.py": "X = 5\n"})
        head = self._git(repo, "rev-parse", "HEAD")
        self._commit(repo, {"docs/a.md": "p\n"})
        self._git(repo, "branch", "local-base", head)
        self._git(repo, "tag", "tag-base", head)
        for bad in ("HEAD~1", head, "local-base", "tag-base", "refs/heads/local-base", "origin/main~0", "origin/main^"):
            with self.subTest(base=bad):
                rc, out = self._gate_on(repo, base, env={"IRIS_GATE_BASE": bad})
                self.assertEqual(rc, 2, out)
                self.assertIn("not a remote-tracking ref", out)
                self.assertNotIn("iris gate:", out)

    def test_a_custom_remote_tracking_base_is_allowed_and_the_stamp_says_so(self):
        repo, base = self._docs_repo()
        mid = self._commit(repo, {"docs/a.md": "q\n"})
        self._git(repo, "update-ref", "refs/remotes/origin/feature", mid)
        self._commit(repo, {"docs/a.md": "r\n"})
        rc, out = self._run_gate(repo, {"IRIS_GATE_BASE": "origin/feature"}, args=("--docs-only",))
        self.assertEqual(rc, 0, out)
        self.assertRegex(out.strip().splitlines()[-1], r"pass docs-only\[base=origin/feature@[0-9a-f]+ custom-base files=1\] ")
        self._git(repo, "update-ref", "refs/remotes/origin/main", base)
        rc, out = self._run_gate(repo, {"IRIS_GATE_BASE": "origin/main"}, args=("--docs-only",))
        self.assertEqual(rc, 0, out)
        self.assertNotIn("custom-base", out)

    def test_docs_only_still_runs_the_fast_half(self):
        # A red Rust test, a dependency file and a stray .js each fail a docs-only run: the exemption drops the full gate and
        # nothing else.
        red_lib = rust_stub.STUB_LIB + '#[test]\nfn red() {\n    assert_eq!(1, 2);\n}\n'
        repo, base = self._docs_repo({"rust/crates/iris/src/lib.rs": red_lib})
        self._commit(repo, {"docs/a.md": "r\n"})
        rc, out = self._gate_on(repo, base)
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL rust-test-free", out)
        repo, base = self._docs_repo()
        self._commit(repo, {"docs/probe/package.json": "{}\n"})
        rc, out = self._gate_on(repo, base)
        self.assertEqual(rc, 1, out)            # under docs/, so exempt from the full gate, not from the guard
        self.assertIn("FAIL dependency-file", out)
        repo, base = self._docs_repo({"docs/probe/a.js": "x\n"})
        self._commit(repo, {"docs/a.md": "u\n"})
        rc, out = self._gate_on(repo, base)
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL stray-js", out)
        repo, base = self._docs_repo({"docs/old/yarn.lock": "x\n"})
        self._commit(repo, {"docs/a.md": "s\n"})
        rc, out = self._gate_on(repo, base)
        self.assertEqual(rc, 1, out)            # inherited from the base, but the guard still runs
        self.assertIn("FAIL dependency-file", out)

    def test_docs_only_judges_the_pushed_rev_not_head(self):
        repo, base = self._docs_repo()
        docs_tip = self._commit(repo, {"docs/a.md": "p\n"})
        self._commit(repo, {"tools/code.py": "X = 5\n"})     # HEAD is a code diff now
        rc, out = self._gate_on(repo, base, env={"IRIS_GATE_REV": docs_tip})
        self.assertEqual(rc, 0, out)
        self.assertIn(docs_tip[:7], out.strip().splitlines()[-1])
        rc, out = self._gate_on(repo, base)                  # HEAD itself: refused
        self.assertEqual(rc, 2, out)

    def test_docs_only_and_fast_together_are_the_docs_only_gate(self):
        repo, base = self._docs_repo()
        self._commit(repo, {"docs/a.md": "t\n"})
        rc, out = self._gate_on(repo, base, args=("--fast", "--docs-only"))
        self.assertEqual(rc, 0, out)
        self.assertIn("pass docs-only[", out)

    # ---- the gate lock (P7-01) ----------------------------------------------------------------
    #
    # Two gates at once is the recorded cause of the already-gone / leaked-browser flakes, so a second `bin/gate` refuses to
    # start. The stub test of the FIRST gate holds until a `release` file exists; a test that finds `started` already there
    # records an `overlap` and passes, so an overlap is visible as a file rather than as a hang.

    def _hold_test(self, hold):
        return ('use std::time::{Duration, Instant};\n#[test]\nfn hold() {\n    let d = std::path::Path::new("%s");\n'
                '    let started = d.join("started");\n    if started.exists() {\n        std::fs::write(d.join("overlap"), "").unwrap();\n        return;\n    }\n'
                '    std::fs::write(&started, "").unwrap();\n    let end = Instant::now() + Duration::from_secs(60);\n'
                '    while Instant::now() < end && !d.join("release").exists() {\n        std::thread::sleep(Duration::from_millis(50));\n    }\n'
                '    std::fs::write(d.join("finished"), "").unwrap();\n}\n' % hold)

    def _hold_dirs(self):
        hold = tempfile.mkdtemp(prefix="iris-gate-hold-")
        tmp = tempfile.mkdtemp(prefix="iris-gate-tmp-")
        self.addCleanup(shutil.rmtree, hold, True)
        self.addCleanup(shutil.rmtree, tmp, True)
        return hold, tmp, os.path.join(hold, "gate.lock")

    def _hold_repo(self, hold, **kw):
        return self._throwaway_repo({"rust/crates/iris/tests/hold.rs": self._hold_test(hold)}, **kw)

    def _start_holder(self, repo, hold, tmp, lock):
        """A gate whose hold test sits until `release`. Torn down by recorded pid and process group."""
        env = dict(os.environ)
        for k in ("PYTHON", "IRIS_CHROME", "IRIS_GATE_REV", "IRIS_GATE_BASE"):
            env.pop(k, None)
        env.update({"IRIS_GATE_LOCK": lock, "TMPDIR": tmp})
        p = subprocess.Popen([os.path.join(repo, "bin", "gate"), "--fast"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True)

        def reap():
            open(os.path.join(hold, "release"), "w").close()
            deadline = time.time() + 15
            while time.time() < deadline and not os.path.exists(os.path.join(hold, "finished")):
                time.sleep(0.05)
            try:
                os.killpg(p.pid, 9)         # our own session, recorded at spawn
            except OSError:
                pass
            p.wait()
        self.addCleanup(reap)
        deadline = time.time() + 120
        while not os.path.exists(os.path.join(hold, "started")):
            self.assertIsNone(p.poll(), "the holder gate died before its hold test started")
            self.assertLess(time.time(), deadline, "the holder's hold test never started")
            time.sleep(0.05)
        return p

    def test_a_second_gate_refuses_to_start_while_one_runs(self):
        hold, tmp, lock = self._hold_dirs()
        repo = self._hold_repo(hold)
        first = self._start_holder(repo, hold, tmp, lock)
        rc, out = self._run_gate(repo, {"IRIS_GATE_LOCK": lock, "TMPDIR": tmp})
        self.assertEqual(rc, 2, out)
        self.assertIn("another bin/gate", out)
        self.assertIn(str(first.pid), out)                  # names the holder
        self.assertNotIn("iris gate:", out)                 # judged nothing
        self.assertFalse(os.path.exists(os.path.join(hold, "overlap")), "the second gate's tests ran while the first held the lock")
        # Released on exit: once the holder finishes, the next gate starts and passes.
        open(os.path.join(hold, "release"), "w").close()
        self.assertEqual(first.wait(timeout=120), FAST_OK)
        rc, out = self._run_gate(repo, {"IRIS_GATE_LOCK": lock, "TMPDIR": tmp})
        self.assertEqual(rc, FAST_OK, out)

    def test_the_lock_is_released_when_the_gate_is_killed(self):
        # SIGKILL runs no trap, so only the kernel can release it, and the tests the dead gate left behind must not be what
        # keeps it held: the lock fd is closed for the long children.
        hold, tmp, lock = self._hold_dirs()
        repo = self._hold_repo(hold)
        first = self._start_holder(repo, hold, tmp, lock)
        os.kill(first.pid, 9)
        first.wait(timeout=30)
        rc, out = self._run_gate(repo, {"IRIS_GATE_LOCK": lock, "TMPDIR": tmp})
        self.assertEqual(rc, FAST_OK, out)
        self.assertNotIn("another bin/gate", out)

    def test_the_lock_control_goes_red_when_the_lock_is_removed(self):
        # The negative control for the two tests above: take `flock -n 9` out of the throwaway's gate and the second gate
        # STARTS, which is the `overlap` file those tests refuse.
        hold, tmp, lock = self._hold_dirs()
        repo = self._hold_repo(hold, edit_gate=lambda src: src.replace("flock -n 9", "true"))
        self._start_holder(repo, hold, tmp, lock)
        rc, out = self._run_gate(repo, {"IRIS_GATE_LOCK": lock, "TMPDIR": tmp})
        self.assertEqual(rc, FAST_OK, out)
        self.assertTrue(os.path.exists(os.path.join(hold, "overlap")))

    def test_the_default_lock_is_a_private_file_under_the_users_cache(self):
        # No IRIS_GATE_LOCK: the lock lives in a 0700 directory of the user's own, never in a world-writable /tmp, and a symlink
        # in its place is refused rather than followed.
        home = tempfile.mkdtemp(prefix="iris-gate-home-")
        self.addCleanup(shutil.rmtree, home, True)
        repo = self._guard_repo()
        # HOME moves, and cargo and rustup find the toolchain through HOME by default (P8-01), so name theirs.
        env = {"IRIS_GATE_LOCK": "", "HOME": home, "XDG_CACHE_HOME": "", "CARGO_HOME": self._real_cargo()[1],
               "RUSTUP_HOME": os.environ.get("RUSTUP_HOME") or os.path.expanduser("~/.rustup")}
        rc, out = self._run_gate(repo, env)
        self.assertEqual(rc, FAST_OK, out)
        import stat
        lockdir = os.path.join(home, ".cache", "iris")
        self.assertTrue(os.path.exists(os.path.join(lockdir, "gate.lock")))
        self.assertEqual(stat.S_IMODE(os.stat(lockdir).st_mode), 0o700)
        os.remove(os.path.join(lockdir, "gate.lock"))
        self.addCleanup(lambda: os.path.exists("/tmp/iris-gate-lock-victim") and os.remove("/tmp/iris-gate-lock-victim"))
        os.symlink("/tmp/iris-gate-lock-victim", os.path.join(lockdir, "gate.lock"))
        rc, out = self._run_gate(repo, env)
        self.assertEqual(rc, 2, out)
        self.assertIn("symlink", out)
        self.assertFalse(os.path.exists("/tmp/iris-gate-lock-victim"))

    def test_the_lock_fd_claim_says_only_what_the_gate_does(self):
        # The gate and its comments said "every child is started with `9>&-`" while only the long ones are. Short
        # static-check children (git, tar, find, vendor-check) inherit fd 9 and let go of it in seconds; the claim is about
        # cargo, nextest and the replay, and the docs-only diff must not open a pager that would hold fd 9 on a tty.
        src = self._gate()
        self.assertNotIn("every child", src.lower())
        code = "\n".join(_executable_lines(src)).replace("\\\n", " ").split("\n")
        for needle in ("cargo nextest run", "gate_replay.py", "cargo test --doc", "cargo build --workspace", "cargo test --workspace --no-run"):
            lines = [ln for ln in code if needle in ln and not ln.startswith("nx=") and "cargo nextest list" not in ln]
            self.assertTrue(lines, needle)
            for ln in lines:
                self.assertIn("9>&-", ln, "%r must not inherit the lock fd" % needle)
        diff_lines = [ln for ln in code if "diff --stat" in ln]
        self.assertTrue(diff_lines)
        for ln in diff_lines:
            self.assertIn("--no-pager", ln)

    # ---- the environment the tests see ---------------------------------------------------------------

    _CLEAN_ENV_TEST = (
        '#[test]\nfn the_caller_steers_nothing() {\n    for (k, _) in std::env::vars() {\n'
        '        let steering = k.starts_with("IRIS_") && k != "IRIS_CHROME" || k.starts_with("XDG_") || k.starts_with("NEXTEST_EXPERIMENTAL");\n'
        '        assert!(!steering, "{k} reached a test");\n    }\n}\n')

    def _caller_env(self):
        return {"IRIS_SESSIONS": "/nonexistent/sessions.json", "IRIS_STATE": "/nonexistent/servers.json", "IRIS_SESSION_CAP": "1",
                "IRIS_BROWSER_SLOTS": "1", "XDG_STATE_HOME": "/nonexistent/state", "XDG_CONFIG_HOME": "/nonexistent/config"}

    def test_no_iris_or_xdg_variable_of_the_callers_reaches_a_test(self):
        # The Rust tests make their own private roots; a registry or session cap in the caller's shell must not decide what they read
        # (`iris-state::env_unicode` reads a state location and a set `IRIS_SESSIONS` answers it before the variable under test).
        repo = self._throwaway_repo({"rust/crates/iris/tests/clean_env.rs": self._CLEAN_ENV_TEST})
        rc, out = self._run_gate(repo, self._caller_env(), args=())
        self.assertEqual(rc, 0, out)
        rc, out = self._run_gate(repo, self._caller_env())
        self.assertEqual(rc, FAST_OK, out)

    def test_the_clean_environment_control_goes_red_when_the_gate_stops_filtering(self):
        # Mutate the throwaway's gate so it hands an `IRIS_*` variable to cargo: the same stub test must then fail, or it measured nothing.
        repo = self._throwaway_repo({"rust/crates/iris/tests/clean_env.rs": self._CLEAN_ENV_TEST},
                                    edit_gate=lambda src: src.replace("CARGO_TERM_COLOR=never)", "CARGO_TERM_COLOR=never IRIS_SESSIONS=/x/y)", 1))
        rc, out = self._run_gate(repo)
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL rust-test-free", out)
        self.assertIn("IRIS_SESSIONS reached a test", out)

    # ---- the pre-push hook ------------------------------------------------------------------------

    def _run_hook(self, repo, stdin):
        env = dict(os.environ)
        for k in ("PYTHON", "IRIS_CHROME", "IRIS_GATE_REV", "IRIS_GATE_BASE"):
            env.pop(k, None)
        env["IRIS_GATE_LOCK"] = self._private_lock()
        p = subprocess.run([os.path.join(repo, ".githooks", "pre-push"), "origin", "x"], input=stdin, cwd=repo, env=env, capture_output=True, text=True,
                           timeout=300)
        out = p.stdout + p.stderr
        for kept in re.findall(r"suite output kept in (\S+)", out):
            self.addCleanup(shutil.rmtree, kept, True)
        return p.returncode, out

    _RED_LIB = rust_stub.STUB_LIB + '#[test]\nfn red() {\n    assert_eq!(1, 2);\n}\n'

    def test_the_hook_ships_executable_and_runs_the_fast_half_only(self):
        self.assertTrue(os.access(self._hook_path(), os.X_OK))
        with open(self._hook_path()) as fh:
            code = "\n".join(_executable_lines(fh.read()))
        self.assertIn('bin/gate" --fast', code)
        self.assertNotIn("--nightly", code)

    def test_the_hook_refuses_a_push_of_a_red_commit(self):
        # The negative control: a hook that cannot say no is not a hook.
        repo = self._guard_repo()
        red = self._commit(repo, {"rust/crates/iris/src/lib.rs": self._RED_LIB})
        rc, out = self._run_hook(repo, "refs/heads/m %s refs/heads/m %s\n" % (red, "0" * 40))
        self.assertNotEqual(rc, 0, out)
        self.assertIn("push refused", out)

    def test_the_hook_accepts_the_fast_gates_sampled_green(self):
        repo = self._guard_repo()
        head = self._commit(repo, {"README": "x\n"})
        rc, out = self._run_hook(repo, "refs/heads/m %s refs/heads/m %s\n" % (head, "0" * 40))
        self.assertEqual(rc, 0, out)
        self.assertIn(" fast-sampled ", out)

    def test_the_hook_does_not_take_a_refusal_for_a_green(self):
        # Exit 2 is a gate that did not run (a lock, the disk floor): nothing was judged, so the push is refused.
        hold, tmp, lock = self._hold_dirs()
        repo = self._hold_repo(hold)
        self._start_holder(repo, hold, tmp, lock)
        head = self._commit(repo, {"README": "x\n"})
        env = dict(os.environ, IRIS_GATE_LOCK=lock, TMPDIR=tmp)
        p = subprocess.run([os.path.join(repo, ".githooks", "pre-push"), "origin", "x"], input="refs/heads/m %s refs/heads/m %s\n" % (head, "0" * 40),
                           cwd=repo, env=env, capture_output=True, text=True, timeout=120)
        self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("refused to run", p.stdout + p.stderr)

    def test_the_hook_judges_the_pushed_commit_not_head(self):
        # Pushing a green commit while standing on a red HEAD must pass, and pushing the red one must be refused: the sha on
        # stdin decides, not what is checked out.
        repo = self._guard_repo()
        green = self._commit(repo, {"README": "x\n"})
        red = self._commit(repo, {"rust/crates/iris/src/lib.rs": self._RED_LIB})
        rc, out = self._run_hook(repo, "refs/heads/m %s refs/heads/m %s\n" % (red, "0" * 40))
        self.assertNotEqual(rc, 0, "a red commit was pushed and passed: " + out)
        rc, out = self._run_hook(repo, "refs/heads/g %s refs/heads/g %s\n" % (green, "0" * 40))
        self.assertEqual(rc, 0, "pushed commit is green, HEAD is red: " + out)

    def test_a_delete_only_push_has_nothing_to_judge(self):
        repo = self._guard_repo({"pyproject.toml": "x = 1\n"})   # the gate would be red
        rc, out = self._run_hook(repo, "(delete) %s refs/heads/m %s\n" % ("0" * 40, "a" * 40))
        self.assertEqual(rc, 0, out)
        self.assertNotIn("bin/gate", out)

    def test_the_hook_judges_the_pushed_commits_floor_not_the_checked_out_one(self):
        # Push an older commit (a floor above what the stub runs, so red) while standing on a later commit that lowered it: the
        # hook runs the checkout's bin/gate, which must still apply the PUSHED commit's floor.
        repo = self._guard_repo()
        path = os.path.join(repo, "bin", "gate")
        with open(path) as fh:
            src = fh.read()
        with open(path, "w") as fh:
            fh.write(rust_stub.with_floors(src, fast_rust=5))
        strict = self._commit(repo, {})
        with open(path, "w") as fh:
            fh.write(src)
        self._commit(repo, {})
        rc, out = self._run_hook(repo, "refs/heads/s %s refs/heads/s %s\n" % (strict, "0" * 40))
        self.assertNotEqual(rc, 0, "a push under its own floor passed: " + out)
        self.assertIn("below the floor 5", out)

    def test_a_push_that_pushes_nothing_is_not_gated(self):
        # git runs pre-push on an up-to-date push too, with an EMPTY stdin (measured). A red HEAD must not refuse it, and it must
        # not cost a gate run.
        repo = self._guard_repo({"pyproject.toml": "x = 1\n"})   # the gate would be red
        rc, out = self._run_hook(repo, "")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("bin/gate", out)

    def test_run_by_hand_from_a_terminal_gates_head(self):
        # The by-hand mode is "stdin is a tty", not "no lines were read".
        import pty
        repo = self._guard_repo({"pyproject.toml": "x = 1\n"})   # red HEAD
        env = dict(os.environ)
        for k in ("PYTHON", "IRIS_CHROME", "IRIS_GATE_REV", "IRIS_GATE_BASE"):
            env.pop(k, None)
        env["IRIS_GATE_LOCK"] = self._private_lock()
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        try:
            p = subprocess.run([os.path.join(repo, ".githooks", "pre-push")], stdin=slave, cwd=repo, env=env, capture_output=True, text=True, timeout=300)
        finally:
            os.close(slave)
        out = p.stdout + p.stderr
        for kept in re.findall(r"suite output kept in (\S+)", out):
            self.addCleanup(shutil.rmtree, kept, True)
        self.assertNotEqual(p.returncode, 0, out)
        self.assertIn("bin/gate --fast on HEAD", out)

    # ---- the disk (2026-12-15: builds filled the drive holding the WSL disk and the box went down) ---------

    def test_every_failed_gate_keeps_its_logs_and_no_build_tree_or_scratch(self):
        red_lib = self._RED_LIB
        cases = (("rust-test-free", {"rust/crates/iris/src/lib.rs": red_lib}, ("--fast",), "rust-test-free.log"),
                 ("rust-build", {"rust/crates/iris/src/lib.rs": "fn broken( {\n"}, ("--fast",), "rust-build.log"),
                 ("replay-exit=1", {"conformance/cases.json": __import__("json").dumps(self._cases("equal", "different"))}, (), "replay.log"),
                 ("rust-partition", {"rust/.config/nextest.toml": rust_stub.STUB_NEXTEST.replace("default-filter = 'not (binary(=browser) | binary(=quiet))'", "default-filter = 'binary(=quiet)'")}, ("--fast",),
                  "rust-partition.log"))
        for reason, files, args, log in cases:
            with self.subTest(reason=reason):
                rc, out = self._run_gate(self._guard_repo(files), args=args)
                self.assertEqual(rc, 1, out)
                self.assertIn("FAIL %s" % reason, out)
                kept = kept_output.check(self, out)
                self.assertEqual(len(kept), 1, out)
                self.assertIn(log, os.listdir(kept[0]))

    def _disk_repo(self, reaper=None):
        """A green throwaway repo and a private TMPDIR. `reaper` is the text of its bin/reap-builds ("real" for this checkout's)."""
        tmp = tempfile.mkdtemp(prefix="iris-gate-tmp-")
        ran = tempfile.mkdtemp(prefix="iris-gate-ran-")
        self.addCleanup(shutil.rmtree, tmp, True)
        self.addCleanup(shutil.rmtree, ran, True)
        body = {"rust/crates/iris/tests/ran.rs": '#[test]\nfn ran() {\n    std::fs::write("%s/ran", "").unwrap();\n}\n' % ran,
                "rust/crates/iris-verdict/README": "names the workspace's crates to the reaper\n"}
        repo = self._throwaway_repo(body)
        if reaper is not None:
            path = os.path.join(repo, "bin", "reap-builds")
            if reaper == "real":
                shutil.copy2(os.path.join(self._root(), "bin", "reap-builds"), path)
            else:
                with open(path, "w") as fh:
                    fh.write(reaper)
        env = {"TMPDIR": tmp, "IRIS_HOST_DRIVE": "", "IRIS_REAP_IDLE_SECONDS": "3600", "IRIS_REAP_LOW_FREE_GB": "0"}
        return repo, tmp, ran, env

    def _fake_df(self, tmp_gib, host_gib):
        """A `df` first on PATH that reports these GiB free for TMPDIR's filesystem and for the host drive."""
        d = tempfile.mkdtemp(prefix="iris-gate-df-")
        self.addCleanup(shutil.rmtree, d, True)
        host = os.path.join(d, "host-drive")
        os.makedirs(host)
        shim = os.path.join(d, "df")
        with open(shim, "w") as fh:
            fh.write('#!/bin/sh\nfor last; do :; done\n'
                     'if [ "$last" = "%s" ]; then free=%d; else free=%d; fi\n'
                     'echo "Filesystem 1024-blocks Used Available Capacity Mounted on"\n'
                     'echo "fake 999999999999 0 $free 0%% $last"\n' % (host, host_gib << 20, tmp_gib << 20))
        os.chmod(shim, 0o755)
        return {"PATH": d + os.pathsep + os.environ["PATH"], "IRIS_HOST_DRIVE": host}, host

    def _assert_refused_for_space(self, rc, out, named, tmp, ran):
        self.assertEqual(rc, 2, out)
        self.assertIn("gate: refusing to start", out)
        self.assertIn(named, out)
        self.assertNotIn("iris gate:", out, "a refusal judges nothing, so it stamps nothing")
        self.assertEqual(os.listdir(ran), [], "the tests ran on a disk under the floor")
        self.assertEqual([n for n in os.listdir(tmp) if n.startswith("iris-gate.")], [], "it wrote before refusing")

    def test_the_gate_refuses_to_start_under_the_floor_and_names_the_filesystem(self):
        repo, tmp, ran, env = self._disk_repo()
        low_tmp, _ = self._fake_df(tmp_gib=5, host_gib=500)
        rc, out = self._run_gate(repo, dict(env, IRIS_GATE_MIN_FREE_GB="40", **low_tmp))
        self._assert_refused_for_space(rc, out, tmp, tmp, ran)

    def test_the_host_drive_of_the_wsl_disk_is_checked_as_well(self):
        # What ran out on 2026-12-15 was C:, while `df /` still showed hundreds of GB free.
        repo, tmp, ran, env = self._disk_repo()
        low_host, host = self._fake_df(tmp_gib=500, host_gib=5)
        rc, out = self._run_gate(repo, dict(env, IRIS_GATE_MIN_FREE_GB="40", **low_host))
        self._assert_refused_for_space(rc, out, host, tmp, ran)

    def test_with_room_on_both_or_no_host_drive_the_gate_runs(self):
        repo, _tmp, _ran, env = self._disk_repo()
        roomy, _ = self._fake_df(tmp_gib=41, host_gib=41)
        rc, out = self._run_gate(repo, dict(env, IRIS_GATE_MIN_FREE_GB="40", **roomy))
        self.assertEqual(rc, FAST_OK, out)
        low_host, _ = self._fake_df(tmp_gib=41, host_gib=1)
        rc, out = self._run_gate(repo, dict(env, IRIS_GATE_MIN_FREE_GB="40", **dict(low_host, IRIS_HOST_DRIVE="/nonexistent")))
        self.assertEqual(rc, FAST_OK, out)

    def test_the_default_floor_applies_when_nothing_sets_one(self):
        repo, tmp, ran, env = self._disk_repo()
        low_tmp, _ = self._fake_df(tmp_gib=1, host_gib=500)
        rc, out = self._run_gate(repo, dict(env, IRIS_GATE_MIN_FREE_GB="", **low_tmp))
        self._assert_refused_for_space(rc, out, tmp, tmp, ran)

    def test_a_floor_that_is_not_a_number_or_a_reading_that_is_not_one_is_refused(self):
        repo, tmp, ran, env = self._disk_repo()
        rc, out = self._run_gate(repo, dict(env, IRIS_GATE_MIN_FREE_GB="lots"))
        self.assertEqual(rc, 2, out)
        self.assertIn("IRIS_GATE_MIN_FREE_GB", out)
        broken, _ = self._fake_df(tmp_gib=500, host_gib=500)
        shim = os.path.join(broken["PATH"].split(os.pathsep)[0], "df")
        with open(shim, "w") as fh:
            fh.write("#!/bin/sh\nexit 1\n")
        rc, out = self._run_gate(repo, dict(env, IRIS_GATE_MIN_FREE_GB="40", **broken))
        self._assert_refused_for_space(rc, out, "could not", tmp, ran)

    def _stale_build(self, tmp):
        target = os.path.join(tmp, "h-r", "rust", "target")
        os.makedirs(os.path.join(target, "debug", "build", "iris-verdict", "0123456789abcdef"))
        with open(os.path.join(target, "CACHEDIR.TAG"), "w") as fh:
            fh.write("Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag created by cargo.\n")
        return target

    def test_the_gate_reaps_before_it_judges_the_free_space(self):
        repo, tmp, _ran, env = self._disk_repo(reaper="real")
        target = self._stale_build(tmp)
        low_tmp, _ = self._fake_df(tmp_gib=5, host_gib=500)
        rc, out = self._run_gate(repo, dict(env, IRIS_GATE_MIN_FREE_GB="40", IRIS_REAP_IDLE_SECONDS="0", **low_tmp))
        self.assertEqual(rc, 2, out)
        self.assertFalse(os.path.exists(target), out)
        self.assertLess(out.index("reap-builds: removed"), out.index("gate: refusing to start"), out)

    def test_a_reaper_that_fails_changes_no_verdict(self):
        broken = "#!/usr/bin/env python3\nraise SystemExit('the reaper is broken')\n"
        repo, _tmp, _ran, env = self._disk_repo(reaper=broken)
        rc, out = self._run_gate(repo, env)
        self.assertEqual(rc, FAST_OK, out)
        self.assertIn(" fast-sampled ", out)
        repo = self._guard_repo({"rust/crates/iris/src/lib.rs": self._RED_LIB})
        with open(os.path.join(repo, "bin", "reap-builds"), "w") as fh:
            fh.write(broken)
        self._commit(repo, {})
        rc, out = self._run_gate(repo, env)
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL rust-test-free", out)

    def test_a_killed_gates_work_dir_is_removed_by_a_later_run_and_a_live_gates_is_not(self):
        hold, tmp, lock = self._hold_dirs()
        repo = self._hold_repo(hold)
        shutil.copy2(os.path.join(self._root(), "bin", "reap-builds"), os.path.join(repo, "bin", "reap-builds"))
        env = {"IRIS_GATE_LOCK": lock, "TMPDIR": tmp, "IRIS_HOST_DRIVE": "", "IRIS_REAP_IDLE_SECONDS": "0", "IRIS_REAP_LOW_FREE_GB": "0"}

        def work_dirs():
            return sorted(n for n in os.listdir(tmp) if n.startswith("iris-gate."))

        with mock.patch.dict(os.environ, env):
            first = self._start_holder(repo, hold, tmp, lock)
        live = work_dirs()
        self.assertEqual(len(live), 1)
        # While it lives, even with no idle age at all.
        p = subprocess.run([sys.executable, os.path.join(repo, "bin", "reap-builds")], env=dict(os.environ, **env), capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertTrue(os.path.isdir(os.path.join(tmp, live[0], "tree")), p.stdout)
        # Killed: no trap runs. Its tests go on until released, and the dir stays while they do.
        os.kill(first.pid, 9)
        first.wait(timeout=30)
        self.assertEqual(work_dirs(), live)
        open(os.path.join(hold, "release"), "w").close()
        deadline = time.time() + 120
        out = ""
        while time.time() < deadline:
            rc, out = self._run_gate(repo, env)
            self.assertEqual(rc, FAST_OK, out)
            if work_dirs() == []:
                break
            time.sleep(0.5)
        self.assertEqual(work_dirs(), [], out)


class TestTheGateRunsTheBrowserThePinNames(GateCase):
    """The gate hands the browser, quiet and smoke groups and the replay ONE browser: the `chromium_headless_shell-*` whose bytes are the
    linux64 `binary_sha256` of `rust/crates/iris-browser/PIN.json` (the stub tree carries a stub PIN.json and `GateCase` plants a stub
    `ms-playwright` that holds the pinned stub build). It used to take whatever the newest Playwright build was, so a build that landed
    beside the pinned one turned sixteen browser tests red at once."""

    PINNED = os.path.join("chromium_headless_shell-1234", "chrome-headless-shell-linux64", "chrome-headless-shell")

    def _plant(self, builds):
        shutil.rmtree(self.playwright)
        os.makedirs(self.playwright)
        rust_stub.plant_playwright(self.playwright, builds)

    def _beside_others(self):
        """The pinned build between an older and a newer one, and a parked newer one: neither the first, the last nor the newest is it."""
        return {"chromium_headless_shell-1000": "an older build\n", "chromium_headless_shell-1234": rust_stub.STUB_PINNED_CHROME,
                "chromium_headless_shell-9999": rust_stub.STUB_NEWER_CHROME, "parked-chromium_headless_shell-1260": rust_stub.STUB_NEWER_CHROME}

    def test_the_pinned_build_is_chosen_when_a_newer_differently_hashed_one_stands_beside_it(self):
        self._plant(self._beside_others())
        rc, out = self._run_gate(self._guard_repo(), args=())
        self.assertEqual(rc, 0, out)
        self.assertIn("gate: browser %s" % os.path.join(self.playwright, self.PINNED), out)
        # all three groups that run a browser and the replay held the pinned bytes: each stub test and the stub replay fail otherwise
        for group in ("browser", "quiet"):
            self.assertIn("gate: phase tests-%s " % group, out)
        self.assertRegex(out.strip().splitlines()[-1], r"^iris gate: [0-9a-f]+ pass full ")

    def test_the_smoke_group_of_the_fast_gate_is_handed_the_pinned_build_too(self):
        self._plant(self._beside_others())
        rc, out = self._run_gate(self._guard_repo())
        self.assertEqual(rc, FAST_OK, out)
        self.assertIn("gate: phase tests-smoke ", out)

    def test_the_build_is_found_by_its_bytes_and_not_by_its_directory_name(self):
        # the pinned bytes sit in the LOWEST-numbered directory and a build with other bytes holds the number a name-based pin would use
        self._plant({"chromium_headless_shell-0001": rust_stub.STUB_PINNED_CHROME, "chromium_headless_shell-1234": rust_stub.STUB_NEWER_CHROME})
        rc, out = self._run_gate(self._guard_repo(), args=())
        self.assertEqual(rc, 0, out)
        self.assertIn("gate: browser %s" % os.path.join(self.playwright, "chromium_headless_shell-0001", "chrome-headless-shell-linux64", "chrome-headless-shell"), out)

    def test_control_the_browser_group_without_the_pin_is_red(self):
        # the old logic: no IRIS_CHROME for the browser, quiet and smoke groups (a control that the stub tests can tell)
        def old(src):
            self.assertIn('chrome_env=(IRIS_CHROME="$gate_chrome")', src)
            return src.replace('chrome_env=(IRIS_CHROME="$gate_chrome")', "chrome_env=()")
        self._plant(self._beside_others())
        rc, out = self._run_gate(self._guard_repo(edit_gate=old), args=())
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL rust-test-browser", out)
        self._assert_not_a_pass(out)

    def test_control_the_replay_without_the_pin_is_red(self):
        def old(src):
            self.assertIn('IRIS_CHROME="$gate_chrome" "$PY" "$root/bin/gate_replay.py"', src)
            return src.replace('IRIS_CHROME="$gate_chrome" "$PY" "$root/bin/gate_replay.py"', '"$PY" "$root/bin/gate_replay.py"')
        self._plant(self._beside_others())
        rc, out = self._run_gate(self._guard_repo(edit_gate=old), args=())
        self.assertEqual(rc, 1, out)
        self.assertRegex(out, r"FAIL replay-")
        self._assert_not_a_pass(out)

    def test_no_build_that_matches_the_pin_is_a_refusal_with_exit_2_and_a_name(self):
        # the pinned bytes exist ONLY in a parked directory, which the gate never reads (and never renames or touches)
        builds = {"chromium_headless_shell-1234": rust_stub.STUB_NEWER_CHROME, "parked-chromium_headless_shell-1260": rust_stub.STUB_PINNED_CHROME}
        self._plant(builds)
        parked = os.path.join(self.playwright, "parked-chromium_headless_shell-1260")
        before = (sorted(os.listdir(self.playwright)), os.stat(parked).st_mtime_ns, os.stat(os.path.join(parked, "chrome-headless-shell-linux64", "chrome-headless-shell")).st_mtime_ns)
        rc, out = self._run_gate(self._guard_repo(), args=())
        self.assertEqual(rc, 2, out)
        self.assertIn("gate: refusing to start: no chrome-headless-shell", out)
        self.assertIn("PIN.json", out)
        self.assertNotIn("iris gate:", out, "a refusal carries no stamp")
        self.assertEqual(before, (sorted(os.listdir(self.playwright)), os.stat(parked).st_mtime_ns,
                                  os.stat(os.path.join(parked, "chrome-headless-shell-linux64", "chrome-headless-shell")).st_mtime_ns), "the parked build was touched")

    def test_a_box_with_no_playwright_directory_at_all_is_a_refusal_with_exit_2(self):
        shutil.rmtree(self.playwright)
        rc, out = self._run_gate(self._guard_repo(), args=())
        self.assertEqual(rc, 2, out)
        self.assertIn("gate: refusing to start: no chrome-headless-shell", out)
        self.assertNotIn("iris gate:", out)

    def test_a_pin_file_with_no_linux64_row_is_a_refusal_with_exit_2(self):
        import json
        pin = json.dumps({"platforms": [{"platform": "mac-arm64", "binary_sha256": "0" * 64}]})
        rc, out = self._run_gate(self._guard_repo({"rust/crates/iris-browser/PIN.json": pin}))
        self.assertEqual(rc, 2, out)
        self.assertIn("cannot read the linux64 binary_sha256", out)
        self.assertIn("gate: refusing to start: no chrome-headless-shell", out)
        self.assertNotIn("iris gate:", out)


if __name__ == "__main__":
    unittest.main()
