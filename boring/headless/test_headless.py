"""Headless access (ADR 0006), driven from outside the way a Controller's script would.

A real Desk app `--server` on this machine is the Target, with its own config (password, Direct
Link port, the Headless access switch). A second, temp config is the Controller, holding the
password it "remembered" for that Target. Each test runs `--headless <verb>` and checks only what a
person sees: stdout, stderr and the exit code (spec "Testing Decisions").

The binary comes from build-bin.sh (a rebranded copy of this tree with its own app name, so it never
shares sockets or config with a Boring Remote installed here), or from $BORING_HEADLESS_BIN.
"""
import base64
import hashlib
import ipaddress
import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

HERE = pathlib.Path(__file__).resolve().parent
APP = "BoringRemoteHeadlessTest"  # build-bin.sh's app name
ORG = "io.boringlabs"
PASSWORD = "Headless7test"
BIN = None


def setUpModule():
    global BIN
    if sys.platform != "darwin":
        return  # every class here skips; nothing to build
    BIN = os.environ.get("BORING_HEADLESS_BIN")
    if not BIN:
        r = subprocess.run(["bash", str(HERE / "build-bin.sh")], capture_output=True, text=True)
        if r.returncode:
            raise RuntimeError(f"build-bin.sh failed:\n{r.stderr[-4000:]}")
        BIN = r.stdout.strip().splitlines()[-1]


def prefs(home):
    return pathlib.Path(home) / "Library/Preferences" / f"{ORG}.{APP}"


def toml_str(s):
    return "'" + s + "'"


def lan_address():
    """This machine's own address on its LAN or tailnet: the Direct Link answers only those (ADR 0003)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))  # no packet is sent; this only picks the outgoing interface
        ip = s.getsockname()[0]
    finally:
        s.close()
    addr = ipaddress.ip_address(ip)
    if not (addr.is_private and not addr.is_loopback) and addr not in ipaddress.ip_network("100.64.0.0/10"):
        raise unittest.SkipTest(f"no LAN or tailnet address here (got {ip})")
    return ip


def free_port():
    with socket.socket() as s:
        s.bind(("", 0))
        return s.getsockname()[1]


class Target:
    """A Desk app --server with its own HOME; the password is stored the legacy plain way it reads."""

    def __init__(self, headless):
        self.home = tempfile.mkdtemp(prefix="bh-target-")
        self.port = free_port()
        self.id = f"{lan_address()}:{self.port}"
        d = prefs(self.home)
        d.mkdir(parents=True)
        self.salt = "headlesssalt"
        (d / f"{APP}.toml").write_text(f"password = {toml_str(PASSWORD)}\nsalt = {toml_str(self.salt)}\n")
        options = {"direct-access-port": str(self.port)}
        if headless:
            options["enable-headless"] = "Y"
        (d / f"{APP}2.toml").write_text("[options]\n" + "".join(f"{k} = {toml_str(v)}\n" for k, v in options.items()))
        self.log = open(pathlib.Path(self.home) / "server.log", "w")
        self.proc = subprocess.Popen([BIN, "--server"], env={**os.environ, "HOME": self.home},
                                     stdout=self.log, stderr=subprocess.STDOUT, cwd=self.home)
        deadline = time.time() + 30
        while time.time() < deadline:
            try:
                socket.create_connection((lan_address(), self.port), timeout=1).close()
                return
            except OSError:
                if self.proc.poll() is not None:
                    break
                time.sleep(0.2)
        self.stop()
        raise RuntimeError(f"Target didn't start listening on {self.port}:\n" + self.server_log())

    def server_log(self):
        return (pathlib.Path(self.home) / "server.log").read_text(errors="replace")[-4000:]

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.log.close()
        shutil.rmtree(self.home, ignore_errors=True)


class Controller:
    """A temp Controller config. remember() is what ticking "Remember password" in the GUI leaves."""

    def __init__(self):
        self.home = tempfile.mkdtemp(prefix="bh-ctl-")
        prefs(self.home).mkdir(parents=True)

    def remember(self, target_id, salt):
        peers = prefs(self.home) / "peers"
        peers.mkdir(exist_ok=True)
        name = "base64_" + base64.b64encode(target_id.encode()).decode()
        saved = list(hashlib.sha256((PASSWORD + salt).encode()).digest())
        (peers / f"{name}.toml").write_text(f"password = {saved}\n")

    def headless(self, *args, timeout=60, input=None):
        """Runs a verb; stdin is `input`, or empty (never the test runner's own stdin)."""
        return subprocess.run([BIN, "--headless", *args], env={**os.environ, "HOME": self.home},
                              input=input, stdin=None if input is not None else subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=timeout, cwd=self.home)

    def popen(self, *args, stdin=subprocess.DEVNULL):
        return subprocess.Popen([BIN, "--headless", *args], env={**os.environ, "HOME": self.home},
                                stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                cwd=self.home)

    def close(self):
        shutil.rmtree(self.home, ignore_errors=True)


@unittest.skipUnless(sys.platform == "darwin", "Mac harness; Windows is ticket 08")
class HeadlessOn(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = Target(headless=True)

    @classmethod
    def tearDownClass(cls):
        cls.target.stop()

    def setUp(self):
        self.ctl = Controller()
        self.ctl.remember(self.target.id, self.target.salt)

    def tearDown(self):
        self.ctl.close()

    def exec(self, *cmd):
        return self.ctl.headless("exec", self.target.id, "--", *cmd)

    def test_exec_prints_the_commands_output_and_exits_0(self):
        r = self.exec("echo", "hi")
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "hi\n", ""))

    def test_exec_exits_with_the_commands_own_exit_code(self):
        r = self.exec("sh", "-c", "exit 3")
        self.assertEqual(r.returncode, 3, r.stderr)

    def test_exec_keeps_stderr_and_stdout_apart(self):
        r = self.exec("sh", "-c", "echo out; echo err >&2; echo out2; echo err2 >&2")
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "out\nout2\n", "err\nerr2\n"))

    def test_exec_streams_output_before_the_command_finishes(self):
        p = self.ctl.popen("exec", self.target.id, "--", "sh", "-c", "echo first; sleep 6; echo second")
        try:
            start = time.time()
            first = p.stdout.readline()
            self.assertEqual(first, "first\n")
            self.assertLess(time.time() - start, 5, "first line came only when the command ended")
            self.assertIsNone(p.poll())
            rest, _ = p.communicate(timeout=30)
            self.assertEqual((rest, p.returncode), ("second\n", 0))
        finally:
            p.kill()
            p.communicate()

    def test_piped_stdin_reaches_the_command(self):
        r = self.ctl.headless("exec", self.target.id, "--", "cat", input="x\n")
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "x\n", ""))

    def test_big_piped_stdin_arrives_whole(self):
        data = "".join(f"line {i}\n" for i in range(50000))  # ~600 KB, past any pipe buffer
        r = self.ctl.headless("exec", self.target.id, "--", "wc", "-c", input=data)
        self.assertEqual((r.returncode, r.stdout.split()), (0, [str(len(data))]), r.stderr)

    def test_json_prints_one_result_object(self):
        r = self.ctl.headless("exec", "--json", self.target.id, "--", "sh", "-c", "echo out; echo err >&2; exit 3")
        self.assertEqual(r.returncode, 3, r.stderr)
        self.assertEqual(r.stderr, "")
        self.assertEqual(json.loads(r.stdout),
                         {"stdout": "out\n", "stderr": "err\n", "exit_code": 3, "timed_out": False, "error": None})

    def test_json_timeout_keeps_the_output_so_far(self):
        r = self.ctl.headless("exec", "--json", "--timeout", "1", self.target.id, "--", "sh", "-c", "echo started; sleep 20")
        self.assertEqual(r.returncode, 124, r.stderr)
        result = json.loads(r.stdout)
        self.assertEqual((result["stdout"], result["exit_code"], result["timed_out"]), ("started\n", 124, True))

    def test_json_tells_a_missing_command_from_an_unreachable_target(self):
        missing = json.loads(self.ctl.headless("exec", "--json", self.target.id, "--", "no-such-command-02").stdout)
        self.assertEqual((missing["exit_code"], missing["error"]), (127, None))
        self.assertIn("no-such-command-02", missing["stderr"])
        # A fresh Controller: one that has met the Target widens a dead port on its IP to the
        # Target's known addresses (base::direct_link::widen) and gets through.
        ctl = Controller()
        self.addCleanup(ctl.close)
        dead = f"{lan_address()}:{free_port()}"
        ctl.remember(dead, self.target.salt)
        r = ctl.headless("exec", "--json", dead, "--", "echo", "hi")
        unreachable = json.loads(r.stdout)
        self.assertEqual((r.returncode, unreachable["exit_code"]), (127, 127), r.stdout)
        self.assertIn("reach", unreachable["error"])

    def test_timeout_exits_124_and_kills_the_command_on_the_target(self):
        marker = "37.%d" % (os.getpid() % 10000)  # a sleep only this test runs
        start = time.time()
        r = self.ctl.headless("exec", "--timeout", "2", self.target.id, "--", "sh", "-c", f"sleep {marker}; true")
        self.assertEqual(r.returncode, 124, r.stderr)
        self.assertLess(time.time() - start, 15)
        self.assertIn("timed out", r.stderr)
        time.sleep(0.5)
        left = subprocess.run(["pgrep", "-f", f"sleep {marker}"], capture_output=True, text=True)
        self.assertEqual(left.stdout, "", "the command is still running on the Target")

    def test_no_saved_password_is_refused_126_with_how_to_save_one(self):
        ctl = Controller()
        self.addCleanup(ctl.close)
        r = ctl.headless("exec", self.target.id, "--", "echo", "hi")
        self.assertEqual(r.returncode, 126, r.stderr)
        self.assertEqual(r.stdout, "")
        self.assertIn("remember", r.stderr.lower())

    def test_unreachable_target_exits_127_fast(self):
        dead = f"{lan_address()}:{free_port()}"
        self.ctl.remember(dead, self.target.salt)
        start = time.time()
        r = self.ctl.headless("exec", dead, "--", "echo", "hi")
        self.assertEqual(r.returncode, 127, r.stderr)
        self.assertLess(time.time() - start, 15)


@unittest.skipUnless(sys.platform == "darwin", "Mac harness; Windows is ticket 08")
class HeadlessOff(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = Target(headless=False)

    @classmethod
    def tearDownClass(cls):
        cls.target.stop()

    def test_switch_off_is_refused_125_naming_the_switch(self):
        ctl = Controller()
        self.addCleanup(ctl.close)
        ctl.remember(self.target.id, self.target.salt)
        r = ctl.headless("exec", self.target.id, "--", "echo", "hi")
        self.assertEqual(r.returncode, 125, r.stderr)
        self.assertEqual(r.stdout, "")
        self.assertIn("Headless access", r.stderr)


if __name__ == "__main__":
    unittest.main()
