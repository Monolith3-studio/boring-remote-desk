"""The `boring-remote` command on a Mac (ADR 0006, ticket 10), driven the way a person or Claude meets it:
a new login shell, the command by name.

The Desk app writes `~/.local/bin/boring-remote` (a two-line sh script that execs the app binary's
`--headless` mode) on every start of its window or its `--server` agent, so an Update (which restarts
the agent from the new bundle) rewrites it. It never edits a shell startup file: ~/.local/bin is on PATH
where Claude Code's installer put it there, or the person adds it. Here the Target's `--server` (with a
temp HOME) is the start that writes it.
"""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from boring.headless import test_headless as h

BIN = None
WRAPPER = ".local/bin/boring-remote"


def setUpModule():
    global BIN
    if sys.platform != "darwin":
        return
    if h.BIN is None:  # run alone; with test_headless in the same run it's already built
        h.setUpModule()
    BIN = h.BIN


def new_shell(home, command):
    """A fresh login zsh for `home`, as Terminal opens one: PATH from /etc/paths and ~/.zprofile only."""
    env = {"HOME": home, "USER": os.environ.get("USER", ""), "TERM": "dumb", "PATH": "/usr/bin:/bin"}
    return subprocess.run(["/bin/zsh", "-l", "-c", command], env=env, stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, timeout=60, cwd=home)


def wait_for(check, timeout=20):
    deadline = time.time() + timeout
    while not check():
        if time.time() > deadline:
            raise AssertionError("timed out waiting")
        time.sleep(0.2)


@unittest.skipUnless(sys.platform == "darwin", "Mac wrapper; Windows' boring-remote.cmd is ticket 08")
class NewShell(unittest.TestCase):
    """This Mac is both: the Target's own HOME also remembers the Target, as a Controller would."""

    @classmethod
    def setUpClass(cls):
        cls.target = h.Target(headless=True)
        # The PATH line Claude Code's installer (or the person) put in their own .zprofile.
        (pathlib.Path(cls.target.home) / ".zprofile").write_text('export PATH="$HOME/.local/bin:$PATH"\n')
        ctl = h.Controller.__new__(h.Controller)
        ctl.home = cls.target.home
        ctl.remember(cls.target.id, cls.target.salt)
        cls.wrapper = pathlib.Path(cls.target.home) / WRAPPER

    @classmethod
    def tearDownClass(cls):
        cls.target.stop()

    def run_wrapper(self, *args, input=None):
        return subprocess.run([str(self.wrapper), *args], env={**os.environ, "HOME": self.target.home},
                              input=input, stdin=None if input is not None else subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=60, cwd=self.target.home)

    def test_boring_remote_targets_works_from_a_new_shell(self):
        r = new_shell(self.target.home, "boring-remote targets")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(r.stdout.split(), ["-", self.target.id, "online"])

    def test_args_reach_the_command_unchanged(self):
        r = self.run_wrapper("exec", self.target.id, "--", "sh", "-c", 'printf "%s|" "$@"', "sh",
                             "a b", "c'd", '"e"', "$HOME", "*", "")
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "a b|c'd|\"e\"|$HOME|*||", ""))

    def test_exit_codes_pass_through(self):
        self.assertEqual(self.run_wrapper("exec", self.target.id, "--", "sh", "-c", "exit 7").returncode, 7)
        self.assertEqual(self.run_wrapper("exec", "--timeout", "1", self.target.id, "--", "sleep", "9").returncode, 124)
        self.assertEqual(self.run_wrapper("exec", "nobody-saved-this", "--", "true").returncode, 126)
        self.assertEqual(self.run_wrapper("frob").returncode, 2)

    def test_stdin_and_json_pass_through(self):
        r = self.run_wrapper("exec", "--json", self.target.id, "--", "cat", input="piped\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('"stdout":"piped\\n"', r.stdout)


@unittest.skipUnless(sys.platform == "darwin", "Mac wrapper; Windows' boring-remote.cmd is ticket 08")
class EveryStart(unittest.TestCase):
    """What each start of the app does to ~/.local/bin, and that it leaves the shell's startup files
    alone. One `--server` at a time, with no Target running (they would share the app's IPC socket)."""

    def setUp(self):
        self.home = pathlib.Path(tempfile.mkdtemp(prefix="bh-wrap-"))
        self.addCleanup(shutil.rmtree, self.home, True)
        self.wrapper = self.home / WRAPPER

    def start(self, until):
        """Starts the agent on this HOME, waits for `until`, stops it."""
        p = subprocess.Popen([BIN, "--server"], env={**os.environ, "HOME": str(self.home)},
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=self.home)
        try:
            wait_for(until)
            time.sleep(0.5)  # nothing more gets written after the first look
        finally:
            p.terminate()
            p.wait(10)

    def test_each_start_rewrites_the_wrapper_and_writes_no_shell_file(self):
        self.start(self.wrapper.exists)
        first = self.wrapper.read_text()
        self.assertIn(BIN, first)
        self.assertTrue(os.access(self.wrapper, os.X_OK))
        self.wrapper.write_text("#!/bin/sh\nexit 99\n")  # an old or broken one
        self.start(lambda: self.wrapper.read_text() == first)
        self.assertEqual(sorted(p.name for p in self.home.iterdir() if p.name.startswith(".z")), [])

    def test_a_zprofile_is_left_as_it_was(self):
        (self.home / ".zprofile").write_text("export EDITOR=vi")  # no trailing newline
        self.start(self.wrapper.exists)
        self.assertEqual((self.home / ".zprofile").read_text(), "export EDITOR=vi")

    def test_a_shell_that_already_has_local_bin_on_path_is_left_alone(self):
        (self.home / ".zshrc").write_text('export PATH="$HOME/.local/bin:$PATH"\n')
        self.start(self.wrapper.exists)
        self.assertFalse((self.home / ".zprofile").exists())


if __name__ == "__main__":
    unittest.main()
