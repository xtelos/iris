"""`bin/reap-builds`: build output in throwaway copies and worktrees is removed, and nothing else is.

On 2026-12-15 cargo builds in copies under /tmp filled the Windows drive holding the WSL disk and the box went
down. Every test here runs the script from a FAKE main checkout against a private TMPDIR and HOME, never the
real ones, and every "it is kept" test also has a sibling that IS removed, so a reaper that does nothing fails it.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "bin", "reap-builds")

#: The header cargo writes into CACHEDIR.TAG (measured on cargo 1.100).
CARGO_TAG = ("Signature: 8a477f597d28d172789f06886806bc55\n"
             "# This file is a cache directory tag created by cargo.\n"
             "# For information about cache directory tags see https://bford.info/cachedir/\n")


def _write(path, body=""):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(body)
    return path


def cargo_target(path, member="iris-verdict", layout="build", profile="debug", tag=CARGO_TAG):
    """A directory shaped as cargo leaves one: the tag, a profile with its lock file, and one member's output."""
    _write(os.path.join(path, "CACHEDIR.TAG"), tag)
    _write(os.path.join(path, profile, ".cargo-lock"))
    if layout == "build":           # cargo 1.100: <profile>/build/<package>/<hash>/
        _write(os.path.join(path, profile, "build", member, "0123456789abcdef", "out", "lib.rlib"), "x" * 4096)
    else:                           # older cargo: <profile>/.fingerprint/<package>-<hash>/
        _write(os.path.join(path, profile, ".fingerprint", member + "-0123456789abcdef", "lib"), "x" * 4096)
    return path


class Reaper(unittest.TestCase):
    """The fixture: <box>/main is a checkout with the script in it, <box>/tmp is TMPDIR, <box>/home is HOME."""

    def setUp(self):
        self.box = os.path.realpath(tempfile.mkdtemp(prefix="iris-reap-test-"))
        self.addCleanup(shutil.rmtree, self.box, True)
        self.tmp = os.path.join(self.box, "tmp")
        self.homebox = os.path.realpath(tempfile.mkdtemp(prefix="iris-reap-home-"))     # HOME is never under TMPDIR
        self.addCleanup(shutil.rmtree, self.homebox, True)
        self.home = os.path.join(self.homebox, "home")
        self.main = os.path.join(self.box, "main")
        os.makedirs(self.tmp)
        os.makedirs(self.home)
        os.makedirs(os.path.join(self.main, "bin"))
        for member in ("iris", "iris-verdict", "iris-cdp"):
            _write(os.path.join(self.main, "rust", "crates", member, "Cargo.toml"))
        if os.path.exists(SCRIPT):
            shutil.copy2(SCRIPT, os.path.join(self.main, "bin", "reap-builds"))
        subprocess.run(["git", "-C", self.main, "init", "-q"], check=True)

    def reap(self, idle=0, low_idle=0, low_free_gb=0, tmp=None, script_root=None, extra=None):
        env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "IRIS_REAP_"))}
        env.update({"TMPDIR": tmp or self.tmp, "HOME": self.home, "IRIS_REAP_IDLE_SECONDS": str(idle),
                    "IRIS_REAP_LOW_IDLE_SECONDS": str(low_idle), "IRIS_REAP_LOW_FREE_GB": str(low_free_gb),
                    "IRIS_HOST_DRIVE": ""})
        env.update(extra or {})
        p = subprocess.run([sys.executable, os.path.join(script_root or self.main, "bin", "reap-builds")], env=env,
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return p.stdout + p.stderr

    def copy(self, name="h-r", **kw):
        """A throwaway copy made by hand, `git archive HEAD | tar -x -C /tmp/<name>`, then built."""
        root = os.path.join(self.tmp, name)
        _write(os.path.join(root, "rust", "Cargo.toml"), "[workspace]\n")
        _write(os.path.join(root, "rust", "crates", "iris-verdict", "src", "lib.rs"), "// source\n")
        cargo_target(os.path.join(root, "rust", "target"), **kw)
        return root

    def target(self, root):
        return os.path.join(root, "rust", "target")

    def worktree(self, name):
        root = os.path.join(self.main, ".claude", "worktrees", name)
        _write(os.path.join(root, "src.txt"), "work\n")
        cargo_target(os.path.join(root, "rust", "target"))
        return root

    def held(self, argv, **kw):
        """A process of this test's own, ended by cleanup."""
        p = subprocess.Popen(argv, **kw)

        def end():
            p.kill()
            p.wait()
            if p.stdout:
                p.stdout.close()
        self.addCleanup(end)
        return p


    def lock_unseen(self, cwd, name):
        """Hold an exclusive lock that ONLY the lock itself can tell of: the holder is not dumpable, so /proc
        shows nobody its cwd or fds, and its arguments carry the bare file name."""
        p = self.held([sys.executable, "-c",
                       "import ctypes, fcntl, sys, time\n"
                       "f = open(sys.argv[1]); fcntl.flock(f, fcntl.LOCK_EX)\n"
                       "ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)\n"
                       "print('held', flush=True); time.sleep(60)\n", name], stdout=subprocess.PIPE, cwd=cwd)
        self.assertEqual(p.stdout.readline().strip(), b"held")


class TestWhatIsRemoved(Reaper):
    def test_a_hand_made_copy_loses_its_build_folder_and_keeps_its_sources(self):
        root = self.copy()
        out = self.reap()
        self.assertFalse(os.path.exists(self.target(root)), out)
        self.assertTrue(os.path.isfile(os.path.join(root, "rust", "crates", "iris-verdict", "src", "lib.rs")))
        self.assertTrue(os.path.isfile(os.path.join(root, "rust", "Cargo.toml")))
        self.assertEqual(sorted(os.listdir(os.path.join(root, "rust"))), ["Cargo.toml", "crates"])   # no tombstone
        self.assertIn(self.target(root), out, "it must say what it removed")

    def test_both_cargo_layouts_a_cross_target_and_a_deep_scratch_dir_are_found(self):
        old = self.copy("old", layout="fingerprint")
        cross = os.path.join(self.tmp, "cross-target")
        cargo_target(os.path.join(cross), profile="x86_64-unknown-linux-gnu/debug")
        deep = self.copy("claude-1000/s/abc/scratchpad/copy")
        loose = cargo_target(os.path.join(self.tmp, "h-r-target"))     # CARGO_TARGET_DIR=/tmp/h-r-target
        out = self.reap()
        for path in (self.target(old), cross, self.target(deep), loose):
            with self.subTest(path=path):
                self.assertFalse(os.path.exists(path), out)

    def test_a_worktrees_build_folder_is_removed_and_the_worktree_stays(self):
        wt = self.worktree("agent-1")
        out = self.reap()
        self.assertFalse(os.path.exists(self.target(wt)), out)
        self.assertTrue(os.path.isfile(os.path.join(wt, "src.txt")))

    def test_run_from_a_worktree_it_still_knows_which_checkout_is_the_main_one(self):
        _write(os.path.join(self.main, "f"), "x")
        git = ["git", "-C", self.main, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
        subprocess.run(git + ["add", "f"], check=True)
        subprocess.run(git + ["commit", "-q", "-m", "x"], check=True)
        linked = os.path.join(self.main, ".claude", "worktrees", "linked")
        subprocess.run(git + ["worktree", "add", "-q", linked], check=True)
        os.makedirs(os.path.join(linked, "bin"))
        shutil.copy2(os.path.join(self.main, "bin", "reap-builds"), os.path.join(linked, "bin", "reap-builds"))
        for member in ("iris-verdict",):
            _write(os.path.join(linked, "rust", "crates", member, "Cargo.toml"))
        mine = cargo_target(os.path.join(self.main, "rust", "target"), profile="release")
        other = self.worktree("agent-2")
        out = self.reap(script_root=linked, tmp=self.box)
        self.assertFalse(os.path.exists(self.target(other)), out)
        self.assertTrue(os.path.exists(mine), "the main checkout's build was removed: " + out)

    def test_a_leftover_of_an_interrupted_removal_is_finished(self):
        left = os.path.join(self.tmp, "h-r", "rust", "target.iris-reap-0123abcd")
        _write(os.path.join(left, "debug", "half"), "x")
        out = self.reap(idle=3600)
        self.assertFalse(os.path.exists(left), out)


class TestWhatIsNeverRemoved(Reaper):
    def control(self):
        return self.target(self.copy("control"))

    def assert_kept(self, path, control, out):
        self.assertFalse(os.path.exists(control), "the control was not removed, so this proves nothing: " + out)
        self.assertTrue(os.path.exists(path), out)

    def test_the_main_checkouts_build_even_with_low_space_and_no_idle_age(self):
        mine = cargo_target(os.path.join(self.main, "rust", "target"), profile="release")
        other = cargo_target(os.path.join(self.main, "scratch-target"))
        control = self.control()
        out = self.reap(low_free_gb=10 ** 9, tmp=self.box)     # TMPDIR holds the main checkout
        self.assert_kept(mine, control, out)
        self.assertTrue(os.path.exists(other), out)

    def test_a_build_that_the_installed_iris_is_a_symlink_into(self):
        root = self.copy()
        binary = _write(os.path.join(self.target(root), "release", "iris"), "#!/bin/sh\n")
        os.makedirs(os.path.join(self.home, ".local", "bin"))
        os.symlink(binary, os.path.join(self.home, ".local", "bin", "iris"))
        control = self.control()
        self.assert_kept(binary, control, self.reap())

    def test_another_projects_build_and_a_dir_cargo_did_not_tag(self):
        theirs = cargo_target(os.path.join(self.tmp, "theirs"), member="serde")
        iris_only = cargo_target(os.path.join(self.tmp, "gtk-thing"), member="iris")   # "iris" is a common name
        untagged = cargo_target(os.path.join(self.tmp, "untagged"), tag="Signature: not cargo's\n")
        other_tool = cargo_target(os.path.join(self.tmp, "cache"),
                                  tag="Signature: 8a477f597d28d172789f06886806bc55\n# made by another tool\n")
        no_tag = cargo_target(os.path.join(self.tmp, "no-tag"))
        os.remove(os.path.join(no_tag, "CACHEDIR.TAG"))
        control = self.control()
        out = self.reap()
        for path in (theirs, iris_only, untagged, other_tool, no_tag):
            with self.subTest(path=path):
                self.assert_kept(os.path.join(path, "debug"), control, out)

    def test_symlinked_paths_are_never_followed(self):
        outside = os.path.join(self.box, "outside")
        real = cargo_target(os.path.join(outside, "rust", "target"))
        os.makedirs(os.path.join(self.tmp, "a", "rust"))
        os.symlink(real, os.path.join(self.tmp, "a", "rust", "target"))        # the target is a link
        os.symlink(outside, os.path.join(self.tmp, "b"))                        # the copy is a link
        os.makedirs(os.path.join(self.main, ".claude", "worktrees"))
        os.symlink(outside, os.path.join(self.main, ".claude", "worktrees", "c"))    # the worktree is a link
        control = self.control()
        self.assert_kept(real, control, self.reap())

    def test_a_symlinked_worktrees_folder_is_not_walked(self):
        outside = os.path.join(self.box, "outside")
        real = cargo_target(os.path.join(outside, "w", "rust", "target"))
        os.makedirs(os.path.join(self.main, ".claude"))
        os.symlink(outside, os.path.join(self.main, ".claude", "worktrees"))
        control = self.control()
        self.assert_kept(real, control, self.reap())

    def test_a_home_directory_named_as_tmpdir_is_not_walked(self):
        mine = cargo_target(os.path.join(self.home, "project", "target"))
        wt = self.worktree("agent-1")
        out = self.reap(tmp=self.homebox)     # an ancestor of HOME
        self.assert_kept(mine, self.target(wt), out)
        out = self.reap(tmp=self.home)
        self.assertTrue(os.path.exists(mine), out)

    def test_a_build_folder_a_process_has_its_cwd_in(self):
        inside, checkout, control = self.copy("inside"), self.copy("checkout"), self.control()
        self.held(["sleep", "60"], cwd=os.path.join(self.target(inside), "debug"))
        self.held(["sleep", "60"], cwd=checkout)        # a shell working in the copy, between two builds
        out = self.reap()
        self.assert_kept(self.target(inside), control, out)
        self.assert_kept(self.target(checkout), control, out)

    def test_a_build_folder_a_process_holds_a_file_of(self):
        root, control = self.copy(), self.control()
        with open(os.path.join(self.target(root), "debug", "log"), "w") as log:
            self.held(["sleep", "60"], stdout=log)
        self.assert_kept(self.target(root), control, self.reap())

    def test_a_build_folder_a_binary_is_running_from(self):
        root, control = self.copy(), self.control()
        binary = os.path.join(self.target(root), "debug", "iris")
        shutil.copy2(os.path.realpath(shutil.which("sleep")), binary)
        self.held([binary, "60"])
        self.assert_kept(self.target(root), control, self.reap())

    def test_a_build_folder_a_process_names_in_its_arguments_or_its_cargo_target_dir(self):
        by_arg, by_env, control = self.copy("by-arg"), self.copy("by-env"), self.control()
        self.held([sys.executable, "-c", "import time; time.sleep(60)",
                   "--out-dir=" + os.path.join(self.target(by_arg), "debug")])
        p = self.held([sys.executable, "-c", "print(1, flush=True); import time; time.sleep(60)"],
                      env=dict(os.environ, CARGO_TARGET_DIR=self.target(by_env)), stdout=subprocess.PIPE)
        p.stdout.readline()
        out = self.reap()
        self.assert_kept(self.target(by_arg), control, out)
        self.assert_kept(self.target(by_env), control, out)

    def test_cargos_lock_alone_keeps_a_build_folder(self):
        # The holder is not dumpable, so /proc shows its fds to nobody: only the lock can say it is in use.
        root, control = self.copy(), self.control()
        self.lock_unseen(os.path.join(self.target(root), "debug"), ".cargo-lock")
        self.assert_kept(self.target(root), control, self.reap())


class TestTheIdleAge(Reaper):
    def test_only_a_build_folder_idle_past_the_threshold_is_removed(self):
        old = self.copy("old")
        time.sleep(3)
        fresh = self.copy("fresh")
        out = self.reap(idle=2)
        self.assertFalse(os.path.exists(self.target(old)), out)
        self.assertTrue(os.path.exists(self.target(fresh)), out)

    def test_one_fresh_file_deep_inside_keeps_the_whole_folder(self):
        old, busy = self.copy("old"), self.copy("busy")
        time.sleep(3)
        _write(os.path.join(self.target(busy), "debug", "build", "iris-verdict", "0123456789abcdef", "out", "new"))
        out = self.reap(idle=2)
        self.assertFalse(os.path.exists(self.target(old)), out)
        self.assertTrue(os.path.exists(self.target(busy)), out)

    def test_low_space_drops_the_age_and_not_the_other_rules(self):
        idle, used = self.copy("idle"), self.copy("used")
        self.held(["sleep", "60"], cwd=self.target(used))
        theirs = cargo_target(os.path.join(self.tmp, "theirs"), member="serde")
        out = self.reap(idle=3600, low_idle=0, low_free_gb=0)
        self.assertTrue(os.path.exists(self.target(idle)), "removed although space is not low: " + out)
        out = self.reap(idle=3600, low_idle=0, low_free_gb=10 ** 9)
        self.assertFalse(os.path.exists(self.target(idle)), out)
        self.assertTrue(os.path.exists(self.target(used)), out)
        self.assertTrue(os.path.exists(theirs), out)


class TestGateWorkDirs(Reaper):
    def work(self, name, live=None, kept=False):
        """A gate's work dir as `bin/gate` leaves it when it is killed mid-run."""
        d = os.path.join(self.tmp, name)
        _write(os.path.join(d, "tracked"))
        _write(os.path.join(d, "tree", "README.md"))
        cargo_target(os.path.join(d, "rust-target"))
        if live is not None:
            _write(os.path.join(d, ".live"))
        if kept:
            _write(os.path.join(d, ".kept"))
        return d

    def test_a_killed_gates_work_dir_goes_at_once_and_a_live_ones_stays(self):
        dead = self.work("iris-gate.Dead01", live=False)
        alive = self.work("iris-gate.Live01", live=True)
        self.lock_unseen(alive, ".live")
        out = self.reap(idle=3600, low_free_gb=10 ** 9)
        self.assertFalse(os.path.exists(dead), out)
        self.assertTrue(os.path.exists(os.path.join(alive, "rust-target", "debug")), out)
        self.assertTrue(os.path.exists(os.path.join(alive, "tree", "README.md")), out)
        self.assertIn(dead, out)

    def test_a_dir_a_failed_gate_kept_its_logs_in_stays(self):
        kept = self.work("iris-gate.Kept01", live=False, kept=True)
        dead = self.work("iris-gate.Dead01", live=False)
        out = self.reap()
        self.assertFalse(os.path.exists(dead), out)
        self.assertTrue(os.path.exists(kept), out)

    def test_an_unmarked_dir_from_an_older_gate_goes_only_once_idle_and_unused(self):
        old, used = self.work("iris-gate.Old001"), self.work("iris-gate.Used01")
        self.held(["sleep", "60"], cwd=os.path.join(used, "tree"))
        out = self.reap(idle=3600)
        self.assertTrue(os.path.exists(old), out)
        out = self.reap(idle=0)
        self.assertFalse(os.path.exists(old), out)
        self.assertTrue(os.path.exists(used), out)

    def test_a_dead_gates_dir_an_orphaned_process_still_runs_in_stays(self):
        orphaned = self.work("iris-gate.Orph01", live=False)
        dead = self.work("iris-gate.Dead01", live=False)
        self.held(["sleep", "60"], cwd=os.path.join(orphaned, "tree"))
        out = self.reap()
        self.assertFalse(os.path.exists(dead), out)
        self.assertTrue(os.path.exists(orphaned), out)

    def test_a_nested_work_dir_is_found_and_a_name_alone_is_not_enough(self):
        nested = self.work("outer/iris-gate.Nest01", live=False)
        lookalike = _write(os.path.join(self.tmp, "iris-gate.backup", "notes.txt"), "mine\n")
        other = self.work("iris-gate-test-abc123", live=False)
        link_to = self.work("elsewhere/real", live=False)
        os.symlink(link_to, os.path.join(self.tmp, "iris-gate.Link01"))
        out = self.reap()
        self.assertFalse(os.path.exists(nested), out)
        self.assertTrue(os.path.exists(lookalike), out)
        self.assertTrue(os.path.exists(os.path.join(other, "tree")), out)     # its build folder may go, not it
        self.assertTrue(os.path.exists(os.path.join(link_to, "tree")), out)


class TestAHalfDoneRemoval(unittest.TestCase):
    """A removal cut short (a killed shell) or one that meets a directory it cannot open."""

    ROOT = os.path.dirname(os.path.dirname(SCRIPT))

    def test_git_ignores_the_name_a_removal_gives_a_worktrees_build(self):
        # A scratch repository holding the tree's own `.gitignore`: the tree under test may be a `git archive` copy (the gate's), which is
        # no repository, and `git -C <it>` then exits 128 whatever its ignore file says.
        inside = "rust/target.iris-reap-0123abcd/debug/x"
        scratch = tempfile.mkdtemp(prefix="iris-reap-ignore-")
        self.addCleanup(shutil.rmtree, scratch, True)
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        subprocess.run(["git", "init", "-q", scratch], env=env, check=True)
        shutil.copyfile(os.path.join(self.ROOT, ".gitignore"), os.path.join(scratch, ".gitignore"))
        p = subprocess.run(["git", "-c", "core.excludesFile=/dev/null", "-C", scratch, "check-ignore", "-q", "--no-index", inside], env=env)
        self.assertEqual(p.returncode, 0, inside + " shows as untracked, so `git add -A` would take it")

    def test_a_directory_that_cannot_be_opened_is_reported_not_a_crash(self):
        box = tempfile.mkdtemp(prefix="iris-reap-test-")
        locked = os.path.join(box, "target", "locked")
        os.makedirs(locked)
        os.chmod(locked, 0)

        def cleanup():
            for here, dirs, _ in os.walk(box):
                for d in dirs:
                    os.chmod(os.path.join(here, d), 0o700)
            shutil.rmtree(box)

        self.addCleanup(cleanup)
        script = {"__name__": "reap_builds", "__file__": SCRIPT}
        with open(SCRIPT) as fh:
            exec(compile(fh.read(), SCRIPT, "exec"), script)
        with self.assertRaises(OSError):
            script["remove"](os.path.join(box, "target"))


if __name__ == "__main__":
    unittest.main()
