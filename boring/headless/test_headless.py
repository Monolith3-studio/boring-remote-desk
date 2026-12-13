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
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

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

    def __init__(self, headless, env=None, cwd=None):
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
        # launchd starts the agent with no ZDOTDIR: a login shell then reads this HOME's dot files.
        own = {k: v for k, v in os.environ.items() if k != "ZDOTDIR"}
        self.proc = subprocess.Popen([BIN, "--server"], env={**own, "HOME": self.home, **(env or {})},
                                     stdout=self.log, stderr=subprocess.STDOUT, cwd=cwd or self.home)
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

    def remember_named(self, target_id, salt, alias="", hostname=""):
        """remember() plus the name the app shows for it: the alias, else the hostname it saw."""
        self.remember(target_id, salt)
        peers = prefs(self.home) / "peers"
        with open(peers / f"base64_{base64.b64encode(target_id.encode()).decode()}.toml", "a") as f:
            f.write(f"[options]\nalias = {toml_str(alias)}\n[info]\nhostname = {toml_str(hostname)}\n"
                    "platform = 'Mac OS'\n")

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

    def start(self, *args):
        """A verb that keeps running (tunnel); stdout is a pipe the test reads lines from."""
        return subprocess.Popen([BIN, "--headless", *args], env={**os.environ, "HOME": self.home},
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=self.home)


class WebServer:
    """A small HTTP server on this machine, so on the Target's own localhost too."""
    BODY = b"hello from the Target's localhost"

    def __init__(self, host="127.0.0.1"):
        body = self.BODY

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        self.httpd = ThreadingHTTPServer((host, 0), Handler)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def fetch(port):
    direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with direct.open(f"http://127.0.0.1:{port}/", timeout=20) as r:
        return r.read()


def first_line(proc, timeout=30):
    """The tunnel's first stdout line, or fail with its stderr if it never comes."""
    out = []
    t = threading.Thread(target=lambda: out.append(proc.stdout.readline()), daemon=True)
    t.start()
    t.join(timeout)
    if not out or not out[0]:
        proc.kill()
        raise AssertionError(f"tunnel printed nothing (exit {proc.wait()}): {proc.stderr.read()}")
    return out[0]


def stop(proc):
    """SIGTERM, as a script or the MCP tool stops a background tunnel; its exit code."""
    proc.send_signal(signal.SIGTERM)
    try:
        return proc.wait(10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        raise


def running(marker, timeout=10):
    """Wait until a process whose command line holds `marker` runs on this Mac (the Target); True if it does."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if subprocess.run(["pgrep", "-f", marker], capture_output=True).stdout:
            return True
        time.sleep(0.2)
    return False


def gone(marker, timeout=10):
    """Wait until no process holds `marker`; True once none does."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not subprocess.run(["pgrep", "-f", marker], capture_output=True).stdout:
            return True
        time.sleep(0.2)
    return False


def command_log(target):
    """The Target's Command log (ticket 03): ~/Library/Logs/BoringRemote/commands.log of the user its
    server runs as, so under the test Target's temp HOME."""
    return pathlib.Path(target.home) / "Library/Logs/BoringRemote/commands.log"


def log_lines(target):
    """The Command log's lines, each split into its fields: time, Controller, verb, what, result."""
    path = command_log(target)
    if not path.exists():
        return []
    return [line.split("\t") for line in path.read_text().splitlines()]


def wait_for_lines(target, since, count=1, timeout=10):
    """The lines written after the first `since` ones, once there are at least `count` of them."""
    deadline = time.time() + timeout
    while True:
        new = log_lines(target)[since:]
        if len(new) >= count or time.time() > deadline:
            return new
        time.sleep(0.1)


ISO_TIME = r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$"


def frame(payload):
    """hbb_common's BytesCodec: the length, shifted left 2, little-endian, low bits = header size - 1."""
    n = len(payload)
    for size in range(1, 5):
        if n < 1 << (8 * size - 2):
            return ((n << 2) | (size - 1)).to_bytes(size, "little") + payload
    raise ValueError("frame too big")


def read_frame(sock):
    def exactly(n):
        buf = b""
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise EOFError
            buf += chunk
        return buf
    first = exactly(1)
    size = (first[0] & 3) + 1
    head = first + exactly(size - 1)
    return exactly(int.from_bytes(head, "little") >> 2)


def ipc_path(postfix=""):
    return f"/tmp/{APP}-{os.getuid()}/ipc{postfix}"


def ipc_call(data):
    """One request to the Target's main IPC (what Settings and `--option` use), and its answer."""
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(10)
        s.connect(ipc_path())
        s.sendall(frame(json.dumps(data).encode()))
        return json.loads(read_frame(s))


class FakeConnectionManager:
    """Listens where the Target's connection-manager window does (its `_cm` IPC socket), so the
    Target connects here instead of starting one, and keeps what it is told. A session's window is
    its `Login` message: that is the server's own record of a window to show."""

    def __init__(self):
        self.path = ipc_path("_cm")
        if os.path.exists(self.path):
            os.unlink(self.path)
        self.server = socket.socket(socket.AF_UNIX)
        self.server.bind(self.path)
        self.server.listen()
        self.seen = []
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self._read, args=(conn,), daemon=True).start()

    def _read(self, conn):
        with conn:
            while True:
                try:
                    self.seen.append(json.loads(read_frame(conn)))
                except (EOFError, OSError, ValueError):
                    return

    def logins(self):
        return [d["c"] for d in list(self.seen) if d.get("t") == "Login"]

    def stop(self):
        self.server.close()
        if os.path.exists(self.path):
            os.unlink(self.path)


@unittest.skipUnless(sys.platform == "darwin", "Mac harness; Windows is ticket 08")
class Targets(unittest.TestCase):
    """targets + saved names (ticket 06). The Hosted servers are unreachable in the harness, so an
    address Target's online state comes from its Direct Link answering."""

    @classmethod
    def setUpClass(cls):
        cls.target = Target(headless=True)

    @classmethod
    def tearDownClass(cls):
        cls.target.stop()

    def setUp(self):
        self.ctl = Controller()
        self.addCleanup(self.ctl.close)
        self.ctl.remember_named(self.target.id, self.target.salt, alias="booth")

    def test_targets_lists_the_local_target_online_by_its_saved_name(self):
        r = self.ctl.headless("targets")
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        self.assertEqual([line.split() for line in r.stdout.splitlines()], [["booth", self.target.id, "online"]])

    def test_a_target_that_doesnt_answer_is_listed_offline(self):
        dead = f"{lan_address()}:{free_port()}"
        self.ctl.remember_named(dead, self.target.salt, alias="gone")
        r = self.ctl.headless("targets")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(["gone", dead, "offline"], [line.split() for line in r.stdout.splitlines()])

    def test_targets_json_is_an_array_of_name_id_online(self):
        dead = f"{lan_address()}:{free_port()}"
        self.ctl.remember_named(dead, self.target.salt, hostname="Edit-Bay.local")  # no alias: the hostname
        r = self.ctl.headless("targets", "--json")
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        self.assertEqual(json.loads(r.stdout), [
            {"name": "booth", "id": self.target.id, "online": True},
            {"name": "Edit-Bay.local", "id": dead, "online": False},
        ])

    def test_only_targets_with_a_saved_password_are_listed(self):
        peers = prefs(self.ctl.home) / "peers"
        (peers / "123456789.toml").write_text("[options]\nalias = 'nopass'\n[info]\nplatform = 'Mac OS'\n")
        r = self.ctl.headless("targets", "--json")
        self.assertEqual([t["name"] for t in json.loads(r.stdout)], ["booth"])

    def test_exec_by_saved_name_works_like_by_id(self):
        for target in (self.target.id, "booth", "Booth"):
            r = self.ctl.headless("exec", target, "--", "echo", "hi")
            self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "hi\n", ""), target)

    def test_tunnel_by_saved_name(self):
        web = WebServer()
        self.addCleanup(web.stop)
        proc = self.ctl.start("tunnel", "booth", str(web.port))
        self.addCleanup(proc.communicate)
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        self.assertEqual(fetch(int(first_line(proc))), WebServer.BODY)
        self.assertEqual(stop(proc), 0)

    def test_put_and_get_by_saved_name(self):
        here = pathlib.Path(tempfile.mkdtemp(prefix="bh-files-"))
        self.addCleanup(shutil.rmtree, here, True)
        (here / "note.txt").write_text("by name")
        there = pathlib.Path(self.target.home) / "note-06.txt"
        r = self.ctl.headless("put", "booth", str(here / "note.txt"), str(there), timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.ctl.headless("get", "booth", str(there), str(here / "back.txt"), timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((here / "back.txt").read_text(), "by name")

    def test_unknown_name_names_close_matches_and_points_to_targets(self):
        r = self.ctl.headless("exec", "boot", "--", "echo", "hi")
        self.assertEqual((r.returncode, r.stdout), (126, ""))
        self.assertIn(f"booth ({self.target.id})", r.stderr)
        self.assertIn("boring-remote targets", r.stderr)

    def test_a_name_two_targets_share_lists_both_and_runs_nothing(self):
        dead = f"{lan_address()}:{free_port()}"
        self.ctl.remember_named(dead, self.target.salt, alias="booth")
        r = self.ctl.headless("exec", "booth", "--", "echo", "hi")
        self.assertEqual((r.returncode, r.stdout), (126, ""))
        self.assertIn("more than one", r.stderr)
        self.assertIn(self.target.id, r.stderr)
        self.assertIn(dead, r.stderr)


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

    def test_a_controller_that_goes_away_stops_its_command_on_the_target(self):
        """Ctrl-C, a killed script, a dropped link: the session ends, and so does its command."""
        marker = "41.%d" % (os.getpid() % 10000)
        p = self.ctl.popen("exec", self.target.id, "--", "sh", "-c", "sleep $0", marker)
        # The Controller's own command line holds the marker, never "sleep <marker>".
        self.addCleanup(lambda: subprocess.run(["pkill", "-f", f"sleep {marker}"]))
        try:
            self.assertTrue(running(f"sleep {marker}"), "the command never started")
        finally:
            p.kill()
            p.communicate()
        self.assertTrue(gone(f"sleep {marker}"), "the command outlived its Controller")

    def test_a_reader_that_closes_early_ends_the_exec(self):
        """`exec <t> -- yes | head -1`: once nobody reads, exec ends (and so does `yes` on the Target),
        not at the 10-minute timeout."""
        start = time.time()
        r = subprocess.run(f'"{BIN}" --headless exec {self.target.id} -- yes | head -1', shell=True,
                           env={**os.environ, "HOME": self.ctl.home}, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.stdout, "y\n", r.stderr)
        self.assertLess(time.time() - start, 30)

    def rss_mb(self):
        out = subprocess.run(["ps", "-o", "rss=", "-p", str(self.target.proc.pid)], capture_output=True, text=True)
        return int(out.stdout) / 1024

    def test_output_waits_for_a_controller_that_reads_slowly(self):
        """The command blocks on its own pipe, as on a slow terminal; the Target never queues its
        output faster than the Controller takes it (review S5)."""
        before = self.rss_mb()
        p = self.ctl.popen("exec", self.target.id, "--", "head", "-c", "300000000", "/dev/zero")
        try:
            time.sleep(6)  # nobody reads p's stdout
            grown = self.rss_mb() - before
        finally:
            p.kill()
            p.communicate()
        self.assertLess(grown, 100, f"the Target grew {grown:.0f} MB holding output")

    def test_stdin_the_command_never_reads_is_capped_and_says_so(self):
        """Piped stdin waits on the Target for the command to read it, up to a cap; past it the
        command is stopped with a message, not left to grow the Target's memory (review S5)."""
        start = time.time()
        r = self.ctl.headless("exec", self.target.id, "--", "sleep", "20", input="x" * 80_000_000, timeout=60)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("stdin", r.stderr)
        self.assertLess(time.time() - start, 15)

    def test_no_saved_password_is_refused_126_with_how_to_save_one(self):
        ctl = Controller()
        self.addCleanup(ctl.close)
        r = ctl.headless("exec", self.target.id, "--", "echo", "hi")
        self.assertEqual(r.returncode, 126, r.stderr)
        self.assertEqual(r.stdout, "")
        self.assertIn("remember", r.stderr.lower())

    def tunnel(self, *args):
        proc = self.ctl.start("tunnel", self.target.id, *args)
        self.addCleanup(proc.communicate)  # cleanups run last-first: kill, then close the pipes
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        return proc

    def web(self, host="127.0.0.1"):
        web = WebServer(host)
        self.addCleanup(web.stop)
        return web

    def test_tunnel_reaches_the_targets_localhost_and_sigterm_closes_it_exit_0(self):
        web, lport = self.web(), free_port()
        proc = self.tunnel(str(web.port), str(lport))
        self.assertEqual(first_line(proc).strip(), str(lport))
        self.assertEqual(fetch(lport), WebServer.BODY)
        self.assertEqual(fetch(lport), WebServer.BODY)  # a second connection on the same tunnel
        self.assertEqual(stop(proc), 0, proc.stderr.read())
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", lport), timeout=2).close()

    def test_tunnel_without_lport_prints_the_port_it_picked(self):
        web = self.web()
        proc = self.tunnel(str(web.port))
        lport = int(first_line(proc))
        self.assertEqual(fetch(lport), WebServer.BODY)
        self.assertEqual(stop(proc), 0)

    def test_tunnel_json_prints_one_port_object_then_nothing(self):
        web = self.web()
        proc = self.ctl.start("tunnel", "--json", self.target.id, str(web.port))
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        lport = json.loads(first_line(proc))["port"]
        self.assertEqual(fetch(lport), WebServer.BODY)
        self.assertEqual(stop(proc), 0)
        self.assertEqual(proc.communicate()[0], "", "stdout after the port line")

    def test_tunnel_json_refused_says_why_with_no_port(self):
        other = f"{lan_address()}:{free_port()}"
        r = self.ctl.headless("tunnel", "--json", self.target.id, other)
        self.assertEqual(r.returncode, 125, r.stderr)
        result = json.loads(r.stdout)
        self.assertIsNone(result["port"])
        self.assertIn("localhost", result["error"])
        self.assertIn("localhost", r.stderr)

    def test_tunnel_to_another_host_is_refused_125_and_logged(self):
        web = self.web("0.0.0.0")  # reachable on the LAN address, so only the refusal stops it
        other = f"{lan_address()}:{web.port}"
        r = self.ctl.headless("tunnel", self.target.id, other, str(free_port()))
        self.assertEqual(r.returncode, 125, r.stderr)
        self.assertEqual(r.stdout, "")
        self.assertIn("localhost", r.stderr)
        line = next(l for l in log_lines(self.target) if l[2] == "tunnel" and l[3] == other)
        self.assertTrue(line[4].startswith("refused: "), line)
        self.assertIn("localhost", line[4])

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

    def test_switch_off_with_a_wrong_password_is_a_wrong_password_not_the_switch(self):
        """Only a caller with the password learns the switch is off (review S6): anyone else gets
        the usual wrong-password answer, which counts toward the lockout."""
        ctl = Controller()
        self.addCleanup(ctl.close)
        ctl.remember(self.target.id, "not-the-salt")
        r = ctl.headless("exec", self.target.id, "--", "echo", "hi")
        self.assertEqual(r.returncode, 126, r.stderr)
        self.assertNotIn("Headless access", r.stderr)

    def test_switch_off_refusal_is_in_the_command_log_with_the_reason(self):
        ctl = Controller()
        self.addCleanup(ctl.close)
        ctl.remember(self.target.id, self.target.salt)
        since = len(log_lines(self.target))
        ctl.headless("exec", self.target.id, "--", "echo", "hi")
        [line] = wait_for_lines(self.target, since)
        self.assertRegex(line[0], ISO_TIME)
        self.assertEqual(line[4], "refused: Headless access is off on this Target. Turn it on there: "
                                  "Settings > Security > Advanced > Headless access.")


@unittest.skipUnless(sys.platform == "darwin", "Mac harness; Windows is ticket 08")
class UsersOwnShell(unittest.TestCase):
    """Story 17: `exec <t> -- claude -p ...` finds claude where the user's own login shell does, and
    starts in their home, not in launchd's PATH and the agent's folder. The Target runs from /, as
    the agent does."""

    @classmethod
    def setUpClass(cls):
        cls.target = Target(headless=True, cwd="/")
        cls.home = pathlib.Path(cls.target.home)
        tools = cls.home / "tools"
        tools.mkdir()
        (tools / "br-story-17").write_text("#!/bin/sh\necho found\n")
        (tools / "br-story-17").chmod(0o755)
        (cls.home / ".zprofile").write_text('export PATH="$HOME/tools:$PATH"\n')

    @classmethod
    def tearDownClass(cls):
        cls.target.stop()

    def setUp(self):
        self.ctl = Controller()
        self.addCleanup(self.ctl.close)
        self.ctl.remember(self.target.id, self.target.salt)

    def test_a_command_is_found_on_the_users_login_path(self):
        r = self.ctl.headless("exec", self.target.id, "--", "br-story-17")
        self.assertEqual((r.returncode, r.stdout), (0, "found\n"), r.stderr)

    def test_a_command_starts_in_the_users_home(self):
        r = self.ctl.headless("exec", self.target.id, "--", "pwd", "-P")
        self.assertEqual((r.returncode, r.stdout.strip()), (0, os.path.realpath(self.home)), r.stderr)

    def test_a_relative_remote_path_is_from_the_users_home(self):
        here = pathlib.Path(tempfile.mkdtemp(prefix="bh-files-"))
        self.addCleanup(shutil.rmtree, here, True)
        (here / "rel.txt").write_text("relative")
        r = self.ctl.headless("put", self.target.id, str(here / "rel.txt"), "rel.txt")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.home / "rel.txt").read_text(), "relative")
        r = self.ctl.headless("get", self.target.id, "rel.txt", str(here / "back.txt"))
        self.assertEqual((r.returncode, (here / "back.txt").read_text()), (0, "relative"), r.stderr)


@unittest.skipUnless(sys.platform == "darwin", "Mac harness; Windows is ticket 08")
class NobodyLoggedIn(unittest.TestCase):
    """The test build's BORING_HEADLESS_TEST_NO_USER makes the Target see nobody logged in, as a
    Mac's login window does (its agent runs as root there): every verb is refused at login, so
    nothing runs, moves or tunnels as root (review S1)."""

    @classmethod
    def setUpClass(cls):
        cls.target = Target(headless=True, env={"BORING_HEADLESS_TEST_NO_USER": "1"})

    @classmethod
    def tearDownClass(cls):
        cls.target.stop()

    def setUp(self):
        self.ctl = Controller()
        self.addCleanup(self.ctl.close)
        self.ctl.remember(self.target.id, self.target.salt)

    def refused(self, *args):
        r = self.ctl.headless(*args)
        self.assertEqual((r.returncode, r.stdout), (125, ""), r.stderr)
        self.assertIn("Nobody is logged in", r.stderr)

    def test_exec_get_put_and_tunnel_are_all_refused_125(self):
        here = pathlib.Path(tempfile.mkdtemp(prefix="bh-files-"))
        self.addCleanup(shutil.rmtree, here, True)
        there = pathlib.Path(self.target.home)
        (there / "x.txt").write_text("x")
        self.refused("exec", self.target.id, "--", "echo", "hi")
        self.refused("get", self.target.id, str(there / "x.txt"), str(here / "x.txt"))
        self.assertFalse((here / "x.txt").exists())
        self.refused("put", self.target.id, str(there / "x.txt"), str(there / "y.txt"))
        self.assertFalse((there / "y.txt").exists())
        self.refused("tunnel", self.target.id, str(free_port()))


@unittest.skipUnless(sys.platform == "darwin", "Mac harness; Windows is ticket 08")
class GetPut(unittest.TestCase):
    """get/put (ticket 05). The Target's home is its temp HOME, so `~/...` lands there."""

    @classmethod
    def setUpClass(cls):
        cls.target = Target(headless=True)
        cls.there = pathlib.Path(cls.target.home)

    @classmethod
    def tearDownClass(cls):
        cls.target.stop()

    def setUp(self):
        self.ctl = Controller()
        self.addCleanup(self.ctl.close)
        self.ctl.remember(self.target.id, self.target.salt)
        self.here = pathlib.Path(tempfile.mkdtemp(prefix="bh-files-"))
        self.addCleanup(shutil.rmtree, self.here, True)

    def move(self, verb, *args):
        return self.ctl.headless(verb, self.target.id, *args, timeout=120)

    def test_a_file_put_then_got_back_is_byte_identical(self):
        data = os.urandom(9 * 1024 * 1024 + 17)  # past the flow-control window both ways
        (self.here / "deck.bin").write_bytes(data)
        r = self.move("put", str(self.here / "deck.bin"), str(self.there / "deck.bin"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.there / "deck.bin").read_bytes(), data)
        r = self.move("get", str(self.there / "deck.bin"), str(self.here / "back.bin"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.here / "back.bin").read_bytes(), data)

    def tree(self, root):
        """{relative path: bytes, or None for a folder} under root."""
        return {p.relative_to(root).as_posix(): (None if p.is_dir() else p.read_bytes())
                for p in sorted(root.rglob("*"))}

    def test_a_folder_put_then_got_back_copies_the_tree(self):
        lib = self.here / "Library"
        (lib / "Playlists/Sunday").mkdir(parents=True)
        (lib / "Empty").mkdir()
        (lib / "a.pro").write_bytes(b"slide one")
        (lib / ".hidden").write_bytes(b"dot file")
        (lib / "Playlists/Sunday/b.pro").write_bytes(os.urandom(200_000))
        (lib / "Playlists/zero.txt").write_bytes(b"")
        r = self.move("put", str(lib), str(self.there / "LibCopy"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.tree(self.there / "LibCopy"), self.tree(lib))
        back = self.here / "back"
        back.mkdir()
        r = self.move("get", str(self.there / "LibCopy"), str(back))  # an existing folder: goes inside
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.tree(back / "LibCopy"), self.tree(lib))

    def test_tilde_is_the_logged_in_users_home_on_the_target(self):
        (self.here / "note.txt").write_text("from the Controller")
        r = self.move("put", str(self.here / "note.txt"), "~/tilde-note.txt")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.there / "tilde-note.txt").read_text(), "from the Controller")
        (self.there / "Documents").mkdir(exist_ok=True)
        (self.there / "Documents/log.txt").write_text("from the Target")
        r = self.move("get", "~/Documents/log.txt", str(self.here / "log.txt"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.here / "log.txt").read_text(), "from the Target")

    def test_put_onto_an_existing_file_needs_force(self):
        (self.there / "keep.txt").write_text("old")
        (self.here / "keep.txt").write_text("new")
        r = self.move("put", str(self.here / "keep.txt"), "~/keep.txt")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--force", r.stderr)
        self.assertEqual((self.there / "keep.txt").read_text(), "old")
        r = self.move("put", "--force", str(self.here / "keep.txt"), "~/keep.txt")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.there / "keep.txt").read_text(), "new")

    def test_put_into_an_existing_folder_checks_the_name_it_lands_on(self):
        (self.there / "Inbox").mkdir(exist_ok=True)
        (self.there / "Inbox/bundle.zip").write_text("old")
        (self.here / "bundle.zip").write_text("new")
        r = self.move("put", str(self.here / "bundle.zip"), "~/Inbox")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual((self.there / "Inbox/bundle.zip").read_text(), "old")
        r = self.move("put", str(self.here / "bundle.zip"), "~/Inbox", "--force")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.there / "Inbox/bundle.zip").read_text(), "new")

    def test_each_move_is_in_the_command_log(self):
        (self.here / "one.txt").write_bytes(b"12345")
        since = len(log_lines(self.target))
        r = self.move("put", str(self.here / "one.txt"), "~/logged.txt")
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.move("get", "~/logged.txt", str(self.here / "two.txt"))
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.move("get", "~/not-logged.txt", str(self.here / "three.txt"))
        self.assertEqual(r.returncode, 1, r.stderr)
        lines = wait_for_lines(self.target, since, 8)
        put, got, failed = [l for l in lines if l[2] in ("get", "put")]
        self.assertEqual([put[2], put[4]], ["put", "ok, 5 bytes"])
        self.assertEqual([got[2], got[4]], ["get", "ok, 5 bytes"])
        self.assertTrue(put[3].endswith("/logged.txt") and got[3] == put[3], (put, got))
        self.assertEqual(failed[2], "get")
        self.assertTrue(failed[3].endswith("/not-logged.txt"), failed)
        self.assertTrue(failed[4].startswith("failed: "), failed)

    def test_a_listing_and_each_login_are_in_the_command_log_too(self):
        """Story 38: every headless session, and what it read (review S6)."""
        (self.there / "Listed").mkdir(exist_ok=True)
        (self.there / "Listed/a.txt").write_text("a")
        (self.here / "b.txt").write_text("b")
        since = len(log_lines(self.target))
        r = self.move("put", str(self.here / "b.txt"), "~/Listed")  # an existing folder: listed first
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = wait_for_lines(self.target, since, 4)
        self.assertEqual([l[2:] for l in lines if l[2] == "login"], [["login", "-", "ok"]])
        listed = [l for l in lines if l[2] == "list"]
        self.assertTrue(listed[0][3].endswith("/Listed"), listed)
        self.assertEqual(listed[0][4], "ok, 1 entries")

    def test_a_missing_remote_path_fails_naming_it(self):
        r = self.move("get", "~/not-there.txt", str(self.here / "x"))
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("not-there.txt: no such file or folder", r.stderr)
        self.assertFalse((self.here / "x").exists())

    def move_json(self, verb, *args):
        """`<verb> --json <target> ...` (the MCP tool's order): exit code and the one result object."""
        r = self.ctl.headless(verb, "--json", self.target.id, *args, timeout=120)
        self.assertEqual(r.stderr, "", "--json prints nothing on stderr")
        self.assertEqual(len(r.stdout.splitlines()), 1, r.stdout)
        return r.returncode, json.loads(r.stdout)

    def test_json_put_and_get_print_one_result_line_with_the_bytes_moved(self):
        data = os.urandom(300_000)
        local, remote = str(self.here / "j.bin"), "~/json.bin"
        pathlib.Path(local).write_bytes(data)
        self.assertEqual(self.move_json("put", local, remote),
                         (0, {"ok": True, "bytes": 300_000, "local": local, "remote": remote, "error": None}))
        back = str(self.here / "back.bin")
        self.assertEqual(self.move_json("get", remote, back),
                         (0, {"ok": True, "bytes": 300_000, "local": back, "remote": remote, "error": None}))
        self.assertEqual(pathlib.Path(back).read_bytes(), data)

    def test_json_bytes_of_a_folder_is_every_file_in_it(self):
        lib = self.here / "JsonLib"
        (lib / "sub").mkdir(parents=True)
        (lib / "a").write_bytes(b"x" * 1000)
        (lib / "sub/b").write_bytes(b"y" * 234)
        code, put = self.move_json("put", str(lib), "~/JsonLib")
        self.assertEqual((code, put["ok"], put["bytes"]), (0, True, 1234), put)
        code, got = self.move_json("get", "~/JsonLib", str(self.here / "JsonBack"))
        self.assertEqual((code, got["ok"], got["bytes"]), (0, True, 1234), got)

    def test_json_failed_move_exits_1_with_the_reason_in_error(self):
        local = str(self.here / "missing")
        code, got = self.move_json("get", "~/not-there-json.txt", local)
        self.assertEqual((code, got["ok"], got["bytes"], got["remote"], got["local"]),
                         (1, False, 0, "~/not-there-json.txt", local), got)
        self.assertIn("not-there-json.txt: no such file or folder", got["error"])
        (self.there / "kept.txt").write_text("old")
        (self.here / "kept.txt").write_text("new")
        code, put = self.move_json("put", str(self.here / "kept.txt"), "~/kept.txt")
        self.assertEqual((code, put["ok"], put["bytes"]), (1, False, 0), put)
        self.assertIn("--force", put["error"])
        code, put = self.move_json("put", "--force", str(self.here / "kept.txt"), "~/kept.txt")
        self.assertEqual((code, put["ok"], put["bytes"]), (0, True, 3), put)

    def test_json_unreachable_target_keeps_its_exit_code(self):
        dead = f"{lan_address()}:{free_port()}"
        ctl = Controller()
        self.addCleanup(ctl.close)
        ctl.remember(dead, self.target.salt)
        r = ctl.headless("get", "--json", dead, "~/x", str(self.here / "x"))
        got = json.loads(r.stdout)
        self.assertEqual((r.returncode, got["ok"], got["bytes"]), (127, False, 0), r.stdout)
        self.assertIn("reach", got["error"])


@unittest.skipUnless(sys.platform == "darwin", "Mac harness; Windows is ticket 08")
class QuietAndLogged(unittest.TestCase):
    """Ticket 03: a headless session never asks for the connection-manager window, a screen
    session still does, and every headless session and switch change is in the Command log."""

    @classmethod
    def setUpClass(cls):
        cls.target = Target(headless=True)
        cls.cm = FakeConnectionManager()

    @classmethod
    def tearDownClass(cls):
        cls.cm.stop()
        cls.target.stop()

    def setUp(self):
        self.ctl = Controller()
        self.addCleanup(self.ctl.close)
        self.ctl.remember(self.target.id, self.target.salt)

    def test_a_headless_exec_registers_no_connection_manager_window(self):
        r = self.ctl.headless("exec", self.target.id, "--", "echo", "hi")
        self.assertEqual(r.returncode, 0, r.stderr)
        time.sleep(2)  # what a window would have been told by now
        self.assertEqual(self.cm.logins(), [])
        self.assertEqual(self.cm.seen, [])

    def test_a_headless_tunnel_registers_no_window_and_is_logged_when_open(self):
        web = WebServer()
        self.addCleanup(web.stop)
        since = len(log_lines(self.target))
        proc = self.ctl.start("tunnel", self.target.id, str(web.port))
        self.addCleanup(proc.communicate)
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        self.assertEqual(fetch(int(first_line(proc))), WebServer.BODY)
        self.assertEqual(stop(proc), 0)
        [line] = wait_for_lines(self.target, since)
        self.assertEqual(line[2:], ["tunnel", f"localhost:{web.port}", "opened"])
        self.assertEqual(self.cm.logins(), [])

    def test_a_screen_session_still_registers_the_window(self):
        # The test build's knob (build-bin.sh): this Controller logs in without the headless mark,
        # as the Desk app's own windows do.
        env = {**os.environ, "HOME": self.ctl.home, "BORING_HEADLESS_TEST_SCREEN": "1"}
        since = len(log_lines(self.target))
        subprocess.run([BIN, "--headless", "exec", self.target.id, "--", "echo", "hi"], env=env,
                       capture_output=True, timeout=60, cwd=self.ctl.home)
        deadline = time.time() + 10
        while not self.cm.logins() and time.time() < deadline:
            time.sleep(0.1)
        [login] = self.cm.logins()
        self.assertTrue(login["authorized"], login)
        self.assertEqual(log_lines(self.target)[since:], [])  # not a headless session: not logged
        self.cm.seen.clear()

    def test_an_exec_writes_its_login_its_start_and_its_end(self):
        """A line as it starts, so a command that never ends is still on record (review S6)."""
        since = len(log_lines(self.target))
        r = self.ctl.headless("exec", self.target.id, "--", "sh", "-c", "exit 3")
        self.assertEqual(r.returncode, 3, r.stderr)
        login, started, ended = wait_for_lines(self.target, since, 3)
        self.assertEqual(len(ended), 5, ended)
        self.assertRegex(ended[0], ISO_TIME)
        self.assertRegex(ended[1], r"\S.* \(\S+\)$")  # "<name> (<id>)"
        self.assertEqual([login[2:], started[2:], ended[2:]],
                         [["login", "-", "ok"], ["exec", "sh -c 'exit 3'", "started"],
                          ["exec", "sh -c 'exit 3'", "exit 3"]])
        time.sleep(1)
        self.assertEqual(len(log_lines(self.target)), since + 3)  # not one per message

    def test_a_wrong_saved_password_is_refused_and_logged_as_claimed(self):
        """Before its password checks out, a login's name and ID are only what it says they are."""
        ctl = Controller()
        self.addCleanup(ctl.close)
        ctl.remember(self.target.id, "not-the-salt")
        since = len(log_lines(self.target))
        r = ctl.headless("exec", self.target.id, "--", "echo", "hi")
        self.assertEqual(r.returncode, 126, r.stderr)
        [line] = wait_for_lines(self.target, since)
        self.assertTrue(line[1].endswith(" [claimed]"), line)
        self.assertTrue(line[4].startswith("refused: "), line)
        self.assertIn("password", line[4].lower())

    def test_switching_headless_access_off_and_on_writes_a_line_each(self):
        options = ipc_call({"t": "Options", "c": None})["c"]
        since = len(log_lines(self.target))
        ipc_call({"t": "Options", "c": {**options, "enable-headless": "N"}})
        ipc_call({"t": "Options", "c": {**options, "enable-headless": "Y"}})
        ipc_call({"t": "Options", "c": {**options, "enable-headless": "Y"}})  # no change: no line
        off, on = wait_for_lines(self.target, since, 2)
        self.assertRegex(off[0], ISO_TIME)
        self.assertEqual(off[2:], ["switch", "Headless access", "off"])
        self.assertEqual(on[2:], ["switch", "Headless access", "on"])
        time.sleep(1)
        self.assertEqual(len(log_lines(self.target)), since + 2)


@unittest.skipUnless(sys.platform == "darwin", "Mac harness; Windows is ticket 08")
class ClaimedLines(unittest.TestCase):
    """Logins that never proved themselves cost nothing to send: their lines are capped per minute,
    so a flood can't fill the Command log (review S6). Its own Target: the wrong passwords below
    lock its password logins out."""

    @classmethod
    def setUpClass(cls):
        cls.target = Target(headless=True)

    @classmethod
    def tearDownClass(cls):
        cls.target.stop()

    def test_a_burst_of_refused_logins_writes_five_lines_a_minute(self):
        ctl = Controller()
        self.addCleanup(ctl.close)
        ctl.remember(self.target.id, "not-the-salt")
        if time.time() % 60 > 40:
            time.sleep(61 - time.time() % 60)  # the burst within one minute
        for _ in range(7):
            r = ctl.headless("exec", self.target.id, "--", "echo", "hi")
            self.assertEqual(r.returncode, 126, r.stderr)
        time.sleep(1)
        lines = log_lines(self.target)
        self.assertEqual(len(lines), 5, lines)
        self.assertTrue(all(l[1].endswith(" [claimed]") for l in lines), lines)


class CommandLogFile(unittest.TestCase):
    """src/headless/command_log.rs is std only: its #[test]s (line format, rotation at a small cap)
    run with plain rustc, like file_errors.rs."""

    def test_the_rust_unit_tests_pass(self):
        rustc = shutil.which("rustc")
        if not rustc:
            self.skipTest("no rustc here")
        out = tempfile.mkdtemp(prefix="bh-cl-")
        self.addCleanup(shutil.rmtree, out, True)
        src = HERE.parent.parent / "src/headless/command_log.rs"
        build = subprocess.run([rustc, "--edition", "2021", "--test", str(src), "-o", f"{out}/t"],
                               capture_output=True, text=True)
        self.assertEqual(build.returncode, 0, build.stderr)
        run = subprocess.run([f"{out}/t"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertNotIn("running 0 tests", run.stdout)


class FileErrorWording(unittest.TestCase):
    """src/headless/file_errors.rs is std only: its #[test]s run with plain rustc (the real TCC
    denial needs a Mac Target without Full Disk Access: acceptance, ticket 12)."""

    def test_the_rust_unit_tests_pass(self):
        rustc = shutil.which("rustc")
        if not rustc:
            self.skipTest("no rustc here")
        out = tempfile.mkdtemp(prefix="bh-fe-")
        self.addCleanup(shutil.rmtree, out, True)
        src = HERE.parent.parent / "src/headless/file_errors.rs"
        build = subprocess.run([rustc, "--edition", "2021", "--test", str(src), "-o", f"{out}/t"],
                               capture_output=True, text=True)
        self.assertEqual(build.returncode, 0, build.stderr)
        run = subprocess.run([f"{out}/t"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertNotIn("running 0 tests", run.stdout)


if __name__ == "__main__":
    unittest.main()
