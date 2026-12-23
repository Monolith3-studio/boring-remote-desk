"""Headless access switch (1.9.0 ticket 07), flipped the way Settings flips it.

Settings > Security > Advanced sets `enable-headless` with `bind.mainSetOption`, which hands the
service the whole options map over its IPC socket (`Data::Options`). This test sends that same
message to a running Target, then drives `--headless exec` from a Controller, as a script would.
"""
import json
import os
import pathlib
import socket
import subprocess
import sys
import time
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import test_headless as h  # noqa: E402
from test_headless import Controller, Target, gone, lan_address, running  # noqa: E402


def ipc_path():
    return f"/tmp/{h.APP}-{os.geteuid()}/ipc"


def _frame(payload):
    n = len(payload)
    if n <= 0x3F:
        head = bytes([n << 2])
    elif n <= 0x3FFF:
        head = ((n << 2) | 1).to_bytes(2, "little")
    elif n <= 0x3FFFFF:
        head = ((n << 2) | 2).to_bytes(3, "little")
    else:
        head = ((n << 2) | 3).to_bytes(4, "little")
    return head + payload


def _read_frame(sock):
    first = sock.recv(1)
    if not first:
        raise ConnectionError("IPC closed")
    head = (first[0] & 3) + 1
    raw = first + (sock.recv(head - 1, socket.MSG_WAITALL) if head > 1 else b"")
    n = int.from_bytes(raw, "little") >> 2
    return json.loads(sock.recv(n, socket.MSG_WAITALL))


def ipc_options(update=None):
    """The service's options; with `update`, set them first (what ipc::set_option does)."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5)
        s.connect(ipc_path())
        s.sendall(_frame(json.dumps({"t": "Options", "c": None}).encode()))
        options = _read_frame(s)["c"] or {}
        if update is None:
            return options
        options.update(update)
        s.sendall(_frame(json.dumps({"t": "Options", "c": options}).encode()))
        _read_frame(s)  # Options(None): stored
        return options


def flip(on):
    """Settings' switch: 'Y' on, 'N' off (desktop_setting_page.dart, rebrand HEADLESS_SETTINGS)."""
    ipc_options({"enable-headless": "Y" if on else "N"})


class RestartableTarget(Target):
    def restart(self):
        self.proc.terminate()
        self.proc.wait(10)
        self.proc = subprocess.Popen([h.BIN, "--server"], env={**os.environ, "HOME": self.home},
                                     stdout=self.log, stderr=subprocess.STDOUT, cwd=self.home)
        deadline = time.time() + 30
        while time.time() < deadline:
            try:
                socket.create_connection((lan_address(), self.port), timeout=1).close()
                if os.path.exists(ipc_path()):
                    return
            except OSError:
                pass
            if self.proc.poll() is not None:
                break
            time.sleep(0.2)
        raise RuntimeError("Target didn't come back:\n" + self.server_log())


def setUpModule():
    h.setUpModule()


@unittest.skipUnless(sys.platform == "darwin", "the harness Target runs on a Mac")
class SwitchTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = RestartableTarget(headless=False)
        cls.ctl = Controller()
        cls.ctl.remember(cls.target.id, cls.target.salt)

    @classmethod
    def tearDownClass(cls):
        cls.ctl.close()
        cls.target.stop()

    def exec_echo(self):
        return self.ctl.headless("exec", self.target.id, "--", "echo", "switched")

    def test_a_remote_session_can_flip_it(self):
        """Spec story 2: Jason turns it on (or off) from a screen session on the Target. While any
        session is open the service pins its security options (password_lock::guard_options); this
        switch isn't one of them. approve-mode, which is, shows the session counted."""
        flip(True)
        session = self.ctl.popen("exec", self.target.id, "--", "sleep", "4")
        try:
            time.sleep(2)
            self.assertIsNone(session.poll(), session.stderr.read() if session.poll() is not None else "")
            before = ipc_options().get("approve-mode")
            ipc_options({"enable-headless": "N", "approve-mode": "click" if before != "click" else "password"})
            after = ipc_options()
            self.assertEqual(after.get("approve-mode"), before, "no session counted: the check proves nothing")
            self.assertEqual(after.get("enable-headless"), "N")
        finally:
            session.communicate(timeout=20)
        r = self.exec_echo()
        self.assertEqual(r.returncode, 125, r.stderr)

    def test_switching_it_off_ends_open_sessions_and_their_commands(self):
        """Off means off now, not after the sessions already open end on their own (review S7)."""
        flip(True)
        marker = "42.%d" % (os.getpid() % 10000)
        session = self.ctl.popen("exec", self.target.id, "--", "sh", "-c", "sleep $0", marker)
        # The Controller's own command line holds the marker, never "sleep <marker>".
        self.addCleanup(lambda: subprocess.run(["pkill", "-f", f"sleep {marker}"]))
        try:
            self.assertTrue(running(f"sleep {marker}"), "the command never started")
            flip(False)
            _, err = session.communicate(timeout=10)
        finally:
            session.kill()
            session.communicate()
        self.assertEqual(session.returncode, 125, err)
        self.assertIn("Headless access is off", err)
        self.assertTrue(gone(f"sleep {marker}"), "the command outlived the switch")

    def test_on_lets_exec_in_off_refuses_and_on_survives_a_restart(self):
        r = self.exec_echo()
        self.assertEqual(r.returncode, 125, r.stderr)
        self.assertIn("Headless access is off", r.stderr)

        flip(True)
        self.assertEqual(ipc_options().get("enable-headless"), "Y")
        r = self.exec_echo()
        self.assertEqual((r.returncode, r.stdout), (0, "switched\n"), r.stderr + self.target.server_log())

        flip(False)
        r = self.exec_echo()
        self.assertEqual(r.returncode, 125, r.stderr)

        flip(True)
        self.target.restart()
        r = self.exec_echo()
        self.assertEqual((r.returncode, r.stdout), (0, "switched\n"), r.stderr + self.target.server_log())


if __name__ == "__main__":
    unittest.main()
