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

    def headless(self, *args, timeout=60):
        return subprocess.run([BIN, "--headless", *args], env={**os.environ, "HOME": self.home},
                              capture_output=True, text=True, timeout=timeout, cwd=self.home)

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

    def test_tunnel_to_another_host_is_refused_125_and_logged(self):
        web = self.web("0.0.0.0")  # reachable on the LAN address, so only the refusal stops it
        other = f"{lan_address()}:{web.port}"
        r = self.ctl.headless("tunnel", self.target.id, other, str(free_port()))
        self.assertEqual(r.returncode, 125, r.stderr)
        self.assertEqual(r.stdout, "")
        self.assertIn("localhost", r.stderr)
        log = (pathlib.Path(self.target.home) / "server.log").read_text(errors="replace")
        self.assertIn(f"headless tunnel refused: {other}", log)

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
