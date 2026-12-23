"""`bin/sweep-copy`: the /tmp archive copy a mutation sweep runs in (P7-01, runner rule 10).

A sweep mutates source files. In a worktree that is the SHARED tree (a committed mutant survives
`git status`, and a reordering mutant survives in `__pycache__`; docs/gotchas/testing-and-gate.md),
so a sweep runs in a throwaway `git archive` copy of a commit, with PYTHONDONTWRITEBYTECODE=1.
"""
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                      "bin", "sweep-copy")


class TestSweepCopy(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="iris-sweepcopy-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(os.path.join(self.repo, "bin"))
        os.makedirs(os.path.join(self.repo, "iris"))
        shutil.copy2(SCRIPT, os.path.join(self.repo, "bin", "sweep-copy"))
        with open(os.path.join(self.repo, "iris", "m.py"), "w") as fh:
            fh.write("X = 1\n")
        self._git("init", "-q")
        self._git("add", ".")
        self._git("commit", "-q", "-m", "x")
        self.scratch = os.path.join(self.tmp, "scratch")
        os.makedirs(self.scratch)

    def _git(self, *args):
        subprocess.run(["git", "-C", self.repo, "-c", "user.name=t", "-c", "user.email=t@t",
                        "-c", "commit.gpgsign=false"] + list(args), check=True,
                       capture_output=True)

    def _run(self, *args, tmpdir=None):
        env = dict(os.environ, TMPDIR=tmpdir or self.scratch)
        return subprocess.run([os.path.join(self.repo, "bin", "sweep-copy")] + list(args),
                              env=env, capture_output=True, text=True, timeout=60)

    def test_it_makes_a_copy_of_the_committed_tree_outside_the_repo(self):
        # Dirty and untracked state in the checkout must not travel: the copy is the commit.
        with open(os.path.join(self.repo, "iris", "m.py"), "w") as fh:
            fh.write("X = 999  # uncommitted\n")
        with open(os.path.join(self.repo, "scratch.txt"), "w") as fh:
            fh.write("untracked\n")
        os.makedirs(os.path.join(self.repo, "iris", "__pycache__"))
        p = self._run()
        self.assertEqual(p.returncode, 0, p.stderr)
        copy = p.stdout.strip()
        self.assertEqual(os.path.dirname(copy), self.scratch)
        self.assertTrue(os.path.basename(copy).startswith("iris-sweep."))
        self.assertFalse(copy.startswith(self.repo + os.sep))
        with open(os.path.join(copy, "iris", "m.py")) as fh:
            self.assertEqual(fh.read(), "X = 1\n")
        self.assertFalse(os.path.exists(os.path.join(copy, "scratch.txt")))
        self.assertFalse(os.path.exists(os.path.join(copy, "iris", "__pycache__")))
        self.assertEqual(os.listdir(self.scratch), [os.path.basename(copy)])   # no stray tarball
        self.assertIn("PYTHONDONTWRITEBYTECODE=1", p.stderr)

    def test_the_stdout_is_exactly_the_path_so_a_caller_can_capture_it(self):
        p = self._run()
        self.assertEqual(p.stdout.count("\n"), 1)
        self.assertTrue(os.path.isdir(p.stdout.strip()))

    def test_it_takes_a_revision(self):
        self._git("mv", "iris/m.py", "iris/n.py")
        self._git("commit", "-q", "-m", "r")
        p = self._run("HEAD~1")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(os.path.exists(os.path.join(p.stdout.strip(), "iris", "m.py")))
        self.assertEqual(self._run("no-such-rev").returncode, 2)
        self.assertEqual(os.listdir(self.scratch), [os.path.basename(p.stdout.strip())])

    def test_it_refuses_to_put_a_copy_inside_a_git_worktree(self):
        # The point of the rule: a sweep copy inside a checkout is the shared tree again.
        inside = os.path.join(self.repo, "sub")
        os.makedirs(inside)
        p = self._run(tmpdir=inside)
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertEqual(os.listdir(inside), [])

    def test_rm_removes_a_sweep_copy_and_nothing_else(self):
        copy = self._run().stdout.strip()
        self.assertEqual(self._run("--rm", copy).returncode, 0)
        self.assertFalse(os.path.exists(copy))
        # Not a sweep copy by name, not directly under TMPDIR, a symlink: all refused, all kept.
        keep = os.path.join(self.scratch, "keep-me")
        os.makedirs(keep)
        deep = os.path.join(self.scratch, "iris-sweep.x", "inner")
        os.makedirs(deep)
        link = os.path.join(self.scratch, "iris-sweep.link")
        os.symlink(keep, link)
        for victim in (keep, deep, link, self.repo, "/"):
            with self.subTest(victim=victim):
                self.assertEqual(self._run("--rm", victim).returncode, 2)
                self.assertTrue(os.path.exists(victim))

    def _with_reaper(self, text=None):
        """Put a bin/reap-builds beside the script (this checkout's, or `text`) and a finished iris build in a
        throwaway copy under TMPDIR, which it may remove. Never the real TMPDIR."""
        path = os.path.join(self.repo, "bin", "reap-builds")
        if text is None:
            shutil.copy2(os.path.join(os.path.dirname(SCRIPT), "reap-builds"), path)
        else:
            with open(path, "w") as fh:
                fh.write(text)
        os.makedirs(os.path.join(self.repo, "rust", "crates", "iris-verdict"))
        target = os.path.join(self.scratch, "h-r", "rust", "target")
        os.makedirs(os.path.join(target, "debug", "build", "iris-verdict", "0123456789abcdef"))
        with open(os.path.join(target, "CACHEDIR.TAG"), "w") as fh:
            fh.write("Signature: 8a477f597d28d172789f06886806bc55\n"
                     "# This file is a cache directory tag created by cargo.\n")
        return target

    def test_it_reaps_idle_build_folders_first_and_stdout_stays_the_path(self):
        target = self._with_reaper()
        with mock.patch.dict(os.environ, {"IRIS_REAP_IDLE_SECONDS": "0", "IRIS_REAP_LOW_FREE_GB": "0",
                                          "IRIS_HOST_DRIVE": ""}):
            p = self._run()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertFalse(os.path.exists(target), p.stderr)
        self.assertIn("reap-builds: removed", p.stderr)
        self.assertEqual(p.stdout.count("\n"), 1, p.stdout)
        self.assertTrue(os.path.isdir(p.stdout.strip()))

    def test_a_reaper_that_fails_does_not_stop_the_copy(self):
        self._with_reaper("#!/usr/bin/env python3\nraise SystemExit('broken')\n")
        p = self._run()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(os.path.isdir(p.stdout.strip()))


if __name__ == "__main__":
    unittest.main()
