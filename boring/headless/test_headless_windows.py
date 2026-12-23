"""Headless access on a Windows Target (ticket 08), run on the Windows build PC.

The checks test_headless.py makes on a Mac, against a Target that runs the way an installed one
does: as SYSTEM. The Target is the test build (build_bin.py) started through a one-off scheduled
task, with its own config folder and ProgramData (the test build's BORING_HEADLESS_TEST_CONFIG and
the environment), so it shares nothing with a Boring Remote installed on the PC. A Controller is the
same binary run by this test, with a config folder of its own.

Needs an elevated shell (the build PC's SSH session is one) and a user logged in at the console:
exec has to come back as that user, never SYSTEM. Commands that need exact output run this
Python, so the console user must be able to start it (on the build PC both are the same user).
"""
import base64
import ctypes
import hashlib
import json
import os
import pathlib
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_headless as h  # noqa: E402
from test_headless import (ISO_TIME, PASSWORD, WebServer, fetch, first_line, free_port,  # noqa: E402
                           lan_address, toml_str)

APP = h.APP
BIN = None
PY = sys.executable
TASK = "BoringHeadlessTest"
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def setUpModule():
    global BIN
    if sys.platform != "win32":
        return  # every class here skips
    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise RuntimeError("run elevated: the test Target starts as SYSTEM through a scheduled task")
    BIN = os.environ.get("BORING_HEADLESS_BIN")
    if not BIN:
        r = subprocess.run([sys.executable, str(HERE / "build_bin.py")], capture_output=True, encoding="utf-8",
                           errors="replace")
        if r.returncode:
            raise RuntimeError(f"build_bin.py failed:\n{r.stderr[-4000:]}")
        BIN = r.stdout.strip().splitlines()[-1]


def powershell(script):
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                       capture_output=True, text=True, errors="replace", creationflags=NO_WINDOW)
    return r.stdout.strip()


def open_dir(prefix):
    """A new temp folder with the access its parent hands down. mkdtemp's is owner-only (Python
    3.12.4+), which shuts out the console user a Windows Target's get/put act as."""
    while True:
        path = pathlib.Path(tempfile.gettempdir()) / f"{prefix}{os.urandom(4).hex()}"
        try:
            path.mkdir()
            return path
        except FileExistsError:
            continue


def console_user():
    """DOMAIN\\user logged in at the console, or "" with nobody there."""
    return powershell("(Get-CimInstance Win32_ComputerSystem).UserName")


def profile_of(user):
    return powershell(
        f"$sid = (New-Object System.Security.Principal.NTAccount('{user}'))"
        ".Translate([System.Security.Principal.SecurityIdentifier]).Value; "
        "(Get-CimInstance Win32_UserProfile -Filter \"SID='$sid'\").LocalPath")


def owner_of(path):
    return powershell(f"(Get-Acl -LiteralPath '{path}').Owner")


def processes_with(marker):
    """Ids of processes whose command line holds `marker` (the query's own line spells it in parts)."""
    a, b = marker[:4], marker[4:]
    out = powershell("Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like "
                     f"('*' + '{a}' + '{b}' + '*') }} | ForEach-Object {{ $_.ProcessId }}")
    return [int(p) for p in out.split()]


def py(code, *args):
    """argv that runs `code` in this Python on the Target."""
    return [PY, "-c", code, *args]


def schtasks(*args):
    return subprocess.run(["schtasks", *args], capture_output=True, text=True, creationflags=NO_WINDOW)


class Target:
    """A Desk app --server running as SYSTEM, like an installed one: a one-off scheduled task runs it
    from run.cmd, which gives it its own config folder and ProgramData (so its Command log is
    <home>\\ProgramData\\BoringRemote\\commands.log). `system=False` runs it as this test's own user
    instead, as a copy someone started by hand would run."""

    def __init__(self, headless, env=None, system=True):
        self.home = open_dir("bh-target-")
        self.config = self.home / "config"
        self.config.mkdir()
        self.program_data = self.home / "ProgramData"
        self.port = free_port()
        self.id = f"{lan_address()}:{self.port}"
        self.salt = "headlesssalt"
        (self.config / f"{APP}.toml").write_text(f"password = {toml_str(PASSWORD)}\nsalt = {toml_str(self.salt)}\n")
        options = {"direct-access-port": str(self.port)}
        if headless:
            options["enable-headless"] = "Y"
        (self.config / f"{APP}2.toml").write_text("[options]\n" + "".join(f"{k} = {toml_str(v)}\n" for k, v in options.items()))
        env = {"BORING_HEADLESS_TEST_CONFIG": str(self.config), "ProgramData": str(self.program_data), **(env or {})}
        run = self.home / "run.cmd"
        run.write_text("@echo off\r\n" + "".join(f'set "{k}={v}"\r\n' for k, v in env.items())
                       + f'"{BIN}" --server > "{self.home / "server.log"}" 2>&1\r\n')
        self.task = f"{TASK}-{self.port}" if system else None
        if system:
            made = schtasks("/Create", "/TN", self.task, "/RU", "SYSTEM", "/SC", "ONCE", "/ST", "00:00",
                            "/TR", str(run), "/F")
            if made.returncode:
                raise RuntimeError(f"schtasks /Create failed: {made.stdout}{made.stderr}")
            schtasks("/Run", "/TN", self.task)
        else:
            self.proc = subprocess.Popen(["cmd", "/d", "/c", str(run)], cwd=self.home, creationflags=NO_WINDOW)
        deadline = time.time() + 60
        while time.time() < deadline:
            try:
                socket.create_connection((lan_address(), self.port), timeout=1).close()
                return
            except OSError:
                time.sleep(0.3)
        log = self.server_log()
        self.stop()
        raise RuntimeError(f"Target didn't start listening on {self.port}:\n{log}")

    def server_log(self):
        try:
            return (self.home / "server.log").read_text(errors="replace")[-4000:]
        except OSError:
            return ""

    def command_log(self):
        return self.program_data / "BoringRemote" / "commands.log"

    def stop(self):
        if self.task:
            schtasks("/End", "/TN", self.task)
        for pid in powershell(
                "Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -eq "
                f"'{BIN}' -and $_.CommandLine -like '*--server*' }} | ForEach-Object {{ $_.ProcessId }}").split():
            subprocess.run(["taskkill", "/F", "/T", "/PID", pid], capture_output=True, creationflags=NO_WINDOW)
        if self.task:
            schtasks("/Delete", "/TN", self.task, "/F")
        for _ in range(20):
            shutil.rmtree(self.home, ignore_errors=True)
            if not self.home.exists():
                break
            time.sleep(0.5)


def log_lines(target):
    path = target.command_log()
    if not path.exists():
        return []
    return [line.split("\t") for line in path.read_text(encoding="utf-8").splitlines()]


def wait_for_lines(target, since, count=1, timeout=10):
    deadline = time.time() + timeout
    while True:
        new = log_lines(target)[since:]
        if len(new) >= count or time.time() > deadline:
            return new
        time.sleep(0.1)


class Result:
    """A finished verb: stdout and stderr as text, with Windows line ends as \\n."""

    def __init__(self, r):
        self.returncode = r.returncode
        self.raw_stdout = r.stdout.decode("utf-8", "replace")
        self.stdout = self.raw_stdout.replace("\r\n", "\n")
        self.stderr = r.stderr.decode("utf-8", "replace").replace("\r\n", "\n")


class Controller:
    """A Controller config folder of its own; remember() is what "Remember password" leaves."""

    def __init__(self):
        self.home = pathlib.Path(tempfile.mkdtemp(prefix="bh-ctl-"))
        self.config = self.home / "config"
        (self.config / "peers").mkdir(parents=True)

    def env(self):
        return {**os.environ, "BORING_HEADLESS_TEST_CONFIG": str(self.config)}

    def peer_file(self, target_id):
        return self.config / "peers" / f"base64_{base64.b64encode(target_id.encode()).decode()}.toml"

    def remember(self, target_id, salt):
        saved = list(hashlib.sha256((PASSWORD + salt).encode()).digest())
        self.peer_file(target_id).write_text(f"password = {saved}\n")

    def remember_named(self, target_id, salt, alias):
        self.remember(target_id, salt)
        with open(self.peer_file(target_id), "a") as f:
            f.write(f"[options]\nalias = {toml_str(alias)}\n[info]\nplatform = 'Windows'\n")

    def headless(self, *args, timeout=60, input=None):
        """Runs a verb; stdin is `input` (bytes or text, sent as is), or empty."""
        data = input.encode() if isinstance(input, str) else input
        r = subprocess.run([BIN, "--headless", *args], env=self.env(), input=data,
                           stdin=None if data is not None else subprocess.DEVNULL,
                           capture_output=True, timeout=timeout, cwd=self.home)
        return Result(r)

    def popen(self, *args):
        return subprocess.Popen([BIN, "--headless", *args], env=self.env(), stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=self.home)

    def start(self, *args):
        """A verb that keeps running (tunnel), in its own process group so Ctrl-Break reaches it."""
        return subprocess.Popen([BIN, "--headless", *args], env=self.env(), stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=self.home,
                                creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)

    def close(self):
        shutil.rmtree(self.home, ignore_errors=True)


def stop(proc):
    """Ctrl-Break, what a script on Windows sends a console process it started; its exit code."""
    proc.send_signal(signal.CTRL_BREAK_EVENT)
    try:
        return proc.wait(10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        raise


class WindowsCase(unittest.TestCase):
    """One SYSTEM Target per class, and a Controller per test that has saved its password."""
    headless = True
    target_env = None
    system = True

    @classmethod
    def setUpClass(cls):
        cls.user = console_user()
        if not cls.user:
            raise RuntimeError("nobody is logged in at this PC's console: exec has no user to run as")
        cls.target = Target(cls.headless, cls.target_env, cls.system)

    @classmethod
    def tearDownClass(cls):
        cls.target.stop()

    def setUp(self):
        self.ctl = Controller()
        self.addCleanup(self.ctl.close)
        self.ctl.remember(self.target.id, self.target.salt)

    def exec(self, *cmd, timeout=60, input=None):
        return self.ctl.headless("exec", self.target.id, "--", *cmd, timeout=timeout, input=input)


@unittest.skipUnless(sys.platform == "win32", "Windows build PC harness")
class WindowsExec(WindowsCase):
    def test_whoami_is_the_console_user_not_system(self):
        r = self.exec("whoami")
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        self.assertEqual(r.stdout.strip().lower(), self.user.lower())
        self.assertNotIn("system", r.stdout.lower())

    def test_a_run_has_the_users_own_environment_and_starts_in_their_profile(self):
        profile = profile_of(self.user)
        r = self.exec("cmd", "/d", "/c", "cd")
        self.assertEqual((r.returncode, r.stdout.strip().lower()), (0, profile.lower()), r.stderr)
        r = self.exec("cmd", "/d", "/c", "echo %USERPROFILE%^|%ProgramData%")
        # The user's environment, not the server's (whose ProgramData is the test's own).
        self.assertEqual(r.stdout.strip().lower(), f"{profile}|C:\\ProgramData".lower())

    def test_exec_prints_the_commands_output_and_exits_0(self):
        r = self.exec("cmd", "/d", "/c", "echo hi")
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "hi\n", ""))

    def test_exec_exits_with_the_commands_own_exit_code(self):
        r = self.exec("cmd", "/d", "/c", "exit 3")
        self.assertEqual(r.returncode, 3, r.stderr)

    def test_exec_keeps_stderr_and_stdout_apart(self):
        r = self.exec(*py("import sys; print('out'); print('err', file=sys.stderr); print('out2'); "
                          "print('err2', file=sys.stderr)"))
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "out\nout2\n", "err\nerr2\n"))

    def test_exec_streams_output_before_the_command_finishes(self):
        p = self.ctl.popen("exec", self.target.id, "--",
                           *py("import time; print('first', flush=True); time.sleep(6); print('second')"))
        try:
            start = time.time()
            self.assertEqual(p.stdout.readline(), "first\n")
            self.assertLess(time.time() - start, 5, "first line came only when the command ended")
            self.assertIsNone(p.poll())
            rest, _ = p.communicate(timeout=30)
            self.assertEqual((rest, p.returncode), ("second\n", 0))
        finally:
            p.kill()
            p.communicate()

    def test_piped_stdin_reaches_the_command(self):
        r = self.exec(*py("import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())"), input=b"x\n")
        self.assertEqual((r.returncode, r.raw_stdout, r.stderr), (0, "x\n", ""))

    def test_big_piped_stdin_arrives_whole(self):
        data = "".join(f"line {i}\n" for i in range(50000)).encode()  # ~600 KB, past any pipe buffer
        r = self.exec(*py("import sys; print(len(sys.stdin.buffer.read()))"), input=data)
        self.assertEqual((r.returncode, r.stdout.split()), (0, [str(len(data))]), r.stderr)

    def test_json_prints_one_result_object(self):
        r = self.ctl.headless("exec", "--json", self.target.id, "--",
                              *py("import sys; sys.stdout.write('out\\n'); sys.stderr.write('err\\n'); sys.exit(3)"))
        self.assertEqual((r.returncode, r.stderr), (3, ""))
        self.assertEqual(json.loads(r.raw_stdout), {"stdout": "out\r\n", "stderr": "err\r\n", "exit_code": 3,
                                                    "timed_out": False, "error": None})

    def test_json_timeout_keeps_the_output_so_far(self):
        r = self.ctl.headless("exec", "--json", "--timeout", "1", self.target.id, "--",
                              *py("import time; print('started', flush=True); time.sleep(20)"))
        self.assertEqual(r.returncode, 124, r.stderr)
        result = json.loads(r.raw_stdout)
        self.assertEqual((result["stdout"], result["exit_code"], result["timed_out"]), ("started\r\n", 124, True))

    def test_json_tells_a_missing_command_from_an_unreachable_target(self):
        missing = json.loads(self.ctl.headless("exec", "--json", self.target.id, "--", "no-such-command-08").raw_stdout)
        self.assertEqual((missing["exit_code"], missing["error"]), (127, None))
        self.assertIn("no-such-command-08", missing["stderr"])
        ctl = Controller()  # one that never met the Target (see test_headless.py)
        self.addCleanup(ctl.close)
        dead = f"{lan_address()}:{free_port()}"
        ctl.remember(dead, self.target.salt)
        r = ctl.headless("exec", "--json", dead, "--", "whoami")
        unreachable = json.loads(r.raw_stdout)
        self.assertEqual((r.returncode, unreachable["exit_code"]), (127, 127), r.raw_stdout)
        self.assertIn("reach", unreachable["error"])

    def test_timeout_exits_124_and_kills_everything_the_command_started(self):
        marker = f"bh08tree{os.getpid()}"
        self.addCleanup(lambda: [subprocess.run(["taskkill", "/F", "/PID", str(p)], capture_output=True)
                                 for p in processes_with(marker)])
        # The command starts a child and exits at once; the child keeps stdout open, so the run
        # lasts until the timeout. Only a kill of the whole tree (its Job) reaches the orphan.
        start = time.time()
        r = self.ctl.headless("exec", "--timeout", "3", self.target.id, "--",
                              *py("import subprocess, sys; subprocess.Popen([sys.executable, '-c', "
                                  "'import time; time.sleep(60)', sys.argv[1]], stdout=sys.stdout)", marker))
        self.assertEqual(r.returncode, 124, r.stderr)
        self.assertLess(time.time() - start, 20)
        self.assertIn("timed out", r.stderr)
        time.sleep(1)
        self.assertEqual(processes_with(marker), [], "the command's child is still running on the Target")

    def test_each_exec_writes_one_line_at_the_programdata_path(self):
        since = len(log_lines(self.target))
        r = self.exec("cmd", "/d", "/c", "exit 3")
        self.assertEqual(r.returncode, 3, r.stderr)
        login, started, line = wait_for_lines(self.target, since, 3)
        self.assertEqual(self.target.command_log(), self.target.program_data / "BoringRemote/commands.log")
        self.assertRegex(line[0], ISO_TIME)
        self.assertRegex(line[1], r"\S.* \(\S+\)$")
        self.assertEqual([login[2:], started[2:], line[2:]],
                         [["login", "-", "ok"], ["exec", "cmd /d /c 'exit 3'", "started"],
                          ["exec", "cmd /d /c 'exit 3'", "exit 3"]])

    def test_the_command_log_folder_is_closed_to_other_users(self):
        """SYSTEM writes there: a folder Users could reach into would let them aim SYSTEM's writes,
        renames and deletes (review S2). Nothing is inherited from ProgramData."""
        r = self.exec("cmd", "/d", "/c", "exit 0")
        self.assertEqual(r.returncode, 0, r.stderr)
        wait_for_lines(self.target, 0)
        folder = self.target.command_log().parent
        out = powershell(f"$a = Get-Acl -LiteralPath '{folder}'; $a.AreAccessRulesProtected; "
                         "$a.Access | ForEach-Object { $_.IdentityReference.Translate("
                         "[System.Security.Principal.SecurityIdentifier]).Value }").split()
        self.assertEqual(out[0], "True", out)
        # SYSTEM, Administrators, OWNER RIGHTS: no Users, Authenticated Users, Everyone.
        self.assertLessEqual(set(out[1:]), {"S-1-5-18", "S-1-5-32-544", "S-1-3-4"}, out)

    def test_no_saved_password_is_refused_126_with_how_to_save_one(self):
        ctl = Controller()
        self.addCleanup(ctl.close)
        r = ctl.headless("exec", self.target.id, "--", "whoami")
        self.assertEqual((r.returncode, r.stdout), (126, ""), r.stderr)
        self.assertIn("remember", r.stderr.lower())

    def test_unreachable_target_exits_127_fast(self):
        dead = f"{lan_address()}:{free_port()}"
        self.ctl.remember(dead, self.target.salt)
        start = time.time()
        r = self.ctl.headless("exec", dead, "--", "whoami")
        self.assertEqual(r.returncode, 127, r.stderr)
        self.assertLess(time.time() - start, 15)


@unittest.skipUnless(sys.platform == "win32", "Windows build PC harness")
class WindowsTunnel(WindowsCase):
    def tunnel(self, *args):
        """`tunnel [--json] <target> args...`."""
        json_flag = [a for a in args[:1] if a == "--json"]
        proc = self.ctl.start("tunnel", *json_flag, self.target.id, *args[len(json_flag):])
        self.addCleanup(proc.communicate)
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        return proc

    def web(self, host="127.0.0.1"):
        web = WebServer(host)
        self.addCleanup(web.stop)
        return web

    def test_tunnel_reaches_the_targets_localhost_and_ctrl_break_closes_it_exit_0(self):
        web, lport = self.web(), free_port()
        proc = self.tunnel(str(web.port), str(lport))
        self.assertEqual(first_line(proc).strip(), str(lport))
        self.assertEqual(fetch(lport), WebServer.BODY)
        self.assertEqual(fetch(lport), WebServer.BODY)
        self.assertEqual(stop(proc), 0, proc.stderr.read())
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", lport), timeout=2).close()

    def test_tunnel_without_lport_prints_the_port_it_picked(self):
        web = self.web()
        proc = self.tunnel(str(web.port))
        self.assertEqual(fetch(int(first_line(proc))), WebServer.BODY)
        self.assertEqual(stop(proc), 0)

    def test_tunnel_json_prints_one_port_object_and_ctrl_break_ends_it(self):
        web = self.web()
        proc = self.tunnel("--json", str(web.port))
        lport = json.loads(first_line(proc))["port"]
        self.assertEqual(fetch(lport), WebServer.BODY)
        self.assertEqual(stop(proc), 0)

    def test_tunnel_to_another_host_is_refused_125_and_logged(self):
        web = self.web("0.0.0.0")
        other = f"{lan_address()}:{web.port}"
        r = self.ctl.headless("tunnel", self.target.id, other, str(free_port()))
        self.assertEqual((r.returncode, r.stdout), (125, ""), r.stderr)
        self.assertIn("localhost", r.stderr)
        line = next(l for l in wait_for_lines(self.target, 0) if l[2] == "tunnel" and l[3] == other)
        self.assertTrue(line[4].startswith("refused: "), line)


@unittest.skipUnless(sys.platform == "win32", "Windows build PC harness")
class WindowsGetPut(WindowsCase):
    """get/put act as the console user: `~` is their profile and SYSTEM's rights don't apply."""

    def setUp(self):
        super().setUp()
        self.here = pathlib.Path(tempfile.mkdtemp(prefix="bh-files-"))
        self.addCleanup(shutil.rmtree, self.here, True)
        self.there = self.target.home / "files"
        self.there.mkdir(exist_ok=True)

    def move(self, verb, *args):
        return self.ctl.headless(verb, self.target.id, *args, timeout=120)

    def tree(self, root):
        return {p.relative_to(root).as_posix(): (None if p.is_dir() else p.read_bytes())
                for p in sorted(root.rglob("*"))}

    def test_a_file_put_then_got_back_is_byte_identical(self):
        data = os.urandom(9 * 1024 * 1024 + 17)
        (self.here / "deck.bin").write_bytes(data)
        r = self.move("put", str(self.here / "deck.bin"), str(self.there / "deck.bin"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.there / "deck.bin").read_bytes(), data)
        r = self.move("get", str(self.there / "deck.bin"), str(self.here / "back.bin"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.here / "back.bin").read_bytes(), data)

    def test_a_folder_put_then_got_back_copies_the_tree(self):
        lib = self.here / "Library"
        (lib / "Playlists/Sunday").mkdir(parents=True)
        (lib / "Empty").mkdir()
        (lib / "a.pro").write_bytes(b"slide one")
        (lib / "Playlists/Sunday/b.pro").write_bytes(os.urandom(200_000))
        (lib / "Playlists/zero.txt").write_bytes(b"")
        r = self.move("put", str(lib), str(self.there / "LibCopy"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.tree(self.there / "LibCopy"), self.tree(lib))
        back = self.here / "back"
        back.mkdir()
        r = self.move("get", str(self.there / "LibCopy"), str(back))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.tree(back / "LibCopy"), self.tree(lib))

    def test_tilde_is_the_console_users_profile(self):
        # Read only: ntuser.ini is in every profile, small, and not held open like ntuser.dat.
        theirs = pathlib.Path(profile_of(self.user)) / "ntuser.ini"
        for path in ("~/ntuser.ini", "~\\ntuser.ini"):
            back = self.here / "ntuser.ini"
            back.unlink(missing_ok=True)
            r = self.move("get", path, str(back))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(back.read_bytes(), theirs.read_bytes(), path)

    def test_a_put_file_belongs_to_the_console_user(self):
        (self.here / "note.txt").write_text("from the Controller")
        r = self.move("put", str(self.here / "note.txt"), str(self.there / "owned.txt"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(owner_of(self.there / "owned.txt").lower(), self.user.lower())

    def test_a_folder_only_system_and_admins_can_open_is_closed_to_get_and_put(self):
        locked = self.there / "locked"
        locked.mkdir()
        (locked / "secret.txt").write_text("SYSTEM can read this")
        # SYSTEM and Administrators only; the console user's token has Administrators deny-only.
        subprocess.run(["icacls", str(locked), "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F",
                        "*S-1-5-32-544:(OI)(CI)F"], check=True, capture_output=True)
        r = self.move("get", str(locked / "secret.txt"), str(self.here / "secret.txt"))
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("denied", r.stderr.lower())
        self.assertFalse((self.here / "secret.txt").exists())
        (self.here / "new.txt").write_text("x")
        r = self.move("put", str(self.here / "new.txt"), str(locked / "new.txt"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("denied", r.stderr.lower())
        self.assertFalse((locked / "new.txt").exists())

    def test_put_onto_an_existing_file_needs_force(self):
        (self.there / "keep.txt").write_text("old")
        (self.here / "keep.txt").write_text("new")
        r = self.move("put", str(self.here / "keep.txt"), str(self.there / "keep.txt"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--force", r.stderr)
        self.assertEqual((self.there / "keep.txt").read_text(), "old")
        r = self.move("put", "--force", str(self.here / "keep.txt"), str(self.there / "keep.txt"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.there / "keep.txt").read_text(), "new")

    def test_each_move_is_in_the_command_log_at_the_programdata_path(self):
        (self.here / "one.txt").write_bytes(b"12345")
        since = len(log_lines(self.target))
        dest = self.there / "logged.txt"
        self.assertEqual(self.move("put", str(self.here / "one.txt"), str(dest)).returncode, 0)
        self.assertEqual(self.move("get", str(dest), str(self.here / "two.txt")).returncode, 0)
        r = self.move("get", str(self.there / "not-logged.txt"), str(self.here / "three.txt"))
        self.assertEqual(r.returncode, 1, r.stderr)
        lines = wait_for_lines(self.target, since, 8)
        put, got, failed = [l for l in lines if l[2] in ("get", "put")]
        self.assertEqual([put[2], put[3], put[4]], ["put", str(dest), "ok, 5 bytes"])
        self.assertEqual([got[2], got[3], got[4]], ["get", str(dest), "ok, 5 bytes"])
        self.assertEqual(failed[2], "get")
        self.assertTrue(failed[4].startswith("failed: "), failed)

    def test_json_put_and_get_print_one_result_line(self):
        data = os.urandom(300_000)
        local, remote = str(self.here / "j.bin"), str(self.there / "json.bin")
        pathlib.Path(local).write_bytes(data)
        r = self.ctl.headless("put", "--json", self.target.id, local, remote, timeout=120)
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        self.assertEqual(json.loads(r.stdout), {"ok": True, "bytes": 300_000, "local": local, "remote": remote,
                                                "error": None})
        back = str(self.here / "back.bin")
        r = self.ctl.headless("get", "--json", self.target.id, remote, back, timeout=120)
        self.assertEqual((r.returncode, json.loads(r.stdout)["bytes"]), (0, 300_000), r.stdout)
        self.assertEqual(pathlib.Path(back).read_bytes(), data)

    def test_a_missing_remote_path_fails_naming_it(self):
        r = self.move("get", "~/not-there-08.txt", str(self.here / "x"))
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("not-there-08.txt: no such file or folder", r.stderr)


@unittest.skipUnless(sys.platform == "win32", "Windows build PC harness")
class WindowsCommandLogLink(WindowsCase):
    """A user can make %ProgramData%\\BoringRemote before the server does. A link there is never
    written through: the session still runs, its line just isn't written (review S2)."""

    def test_a_link_in_place_of_the_folder_is_not_written_through(self):
        elsewhere = open_dir("bh-elsewhere-")
        self.addCleanup(shutil.rmtree, elsewhere, True)
        folder = self.target.command_log().parent
        folder.parent.mkdir(parents=True, exist_ok=True)
        made = subprocess.run(["cmd", "/d", "/c", "mklink", "/J", str(folder), str(elsewhere)],
                              capture_output=True, text=True)
        self.assertEqual(made.returncode, 0, made.stdout + made.stderr)
        r = self.exec("cmd", "/d", "/c", "exit 0")
        self.assertEqual(r.returncode, 0, r.stderr)
        time.sleep(2)
        self.assertEqual(list(elsewhere.iterdir()), [])


@unittest.skipUnless(sys.platform == "win32", "Windows build PC harness")
class WindowsHeadlessOff(WindowsCase):
    headless = False

    def test_switch_off_is_refused_125_naming_the_switch_and_logged(self):
        since = len(log_lines(self.target))
        r = self.exec("whoami")
        self.assertEqual((r.returncode, r.stdout), (125, ""), r.stderr)
        self.assertIn("Headless access", r.stderr)
        [line] = wait_for_lines(self.target, since)
        self.assertTrue(line[4].startswith("refused: Headless access is off"), line)


@unittest.skipUnless(sys.platform == "win32", "Windows build PC harness")
class WindowsNobodyLoggedIn(WindowsCase):
    """The test build's BORING_HEADLESS_TEST_NO_USER makes the Target see no console user, as at
    the sign-in screen after a reboot: every verb is refused at login, so nothing runs, moves or
    tunnels, and nothing as SYSTEM."""
    target_env = {"BORING_HEADLESS_TEST_NO_USER": "1"}

    def test_exec_is_refused_125_asking_for_a_logged_in_user_and_logged(self):
        since = len(log_lines(self.target))
        r = self.exec("whoami")
        self.assertEqual((r.returncode, r.stdout), (125, ""), r.stderr)
        self.assertIn("Nobody is logged in", r.stderr)
        [line] = wait_for_lines(self.target, since)
        self.assertEqual(line[2], "login")
        self.assertTrue(line[4].startswith("refused: Nobody is logged in"), line)

    def test_get_put_and_tunnel_are_refused_too(self):
        here = pathlib.Path(tempfile.mkdtemp(prefix="bh-files-"))
        self.addCleanup(shutil.rmtree, here, True)
        (self.target.home / "x.txt").write_text("x")
        r = self.ctl.headless("get", self.target.id, str(self.target.home / "x.txt"), str(here / "x.txt"))
        self.assertEqual(r.returncode, 125, r.stderr)
        self.assertIn("Nobody is logged in", r.stderr)
        self.assertFalse((here / "x.txt").exists())
        r = self.ctl.headless("put", self.target.id, str(self.target.home / "x.txt"), str(self.target.home / "y.txt"))
        self.assertEqual(r.returncode, 125, r.stderr)
        self.assertIn("Nobody is logged in", r.stderr)
        self.assertFalse((self.target.home / "y.txt").exists())
        r = self.ctl.headless("tunnel", self.target.id, str(free_port()))
        self.assertEqual((r.returncode, r.stdout), (125, ""), r.stderr)


@unittest.skipUnless(sys.platform == "win32", "Windows build PC harness")
class WindowsServerNotSystem(WindowsCase):
    """A server that isn't SYSTEM (a copy someone started by hand) already is a user: it runs
    commands as itself, with the same Job kill."""
    system = False

    def test_exec_runs_as_the_servers_own_user(self):
        whoami = os.path.join(os.environ["SystemRoot"], "System32", "whoami.exe")  # not one on PATH
        me = subprocess.run([whoami], capture_output=True, text=True).stdout.strip()
        r = self.exec(whoami)
        self.assertEqual((r.returncode, r.stdout.strip(), r.stderr), (0, me, ""))

    def test_timeout_kills_everything_the_command_started(self):
        marker = f"bh08self{os.getpid()}"
        self.addCleanup(lambda: [subprocess.run(["taskkill", "/F", "/PID", str(p)], capture_output=True)
                                 for p in processes_with(marker)])
        r = self.ctl.headless("exec", "--timeout", "3", self.target.id, "--",
                              *py("import subprocess, sys; subprocess.Popen([sys.executable, '-c', "
                                  "'import time; time.sleep(60)', sys.argv[1]], stdout=sys.stdout)", marker))
        self.assertEqual(r.returncode, 124, r.stderr)
        time.sleep(1)
        self.assertEqual(processes_with(marker), [])


@unittest.skipUnless(sys.platform == "win32", "Windows build PC harness")
class WindowsTargets(WindowsCase):
    def test_targets_lists_the_local_target_online_and_exec_works_by_its_name(self):
        self.ctl.remember_named(self.target.id, self.target.salt, alias="m1-test")
        r = self.ctl.headless("targets", "--json")
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        self.assertEqual(json.loads(r.stdout), [{"name": "m1-test", "id": self.target.id, "online": True}])
        r = self.ctl.headless("exec", "m1-test", "--", "whoami")
        self.assertEqual((r.returncode, r.stdout.strip().lower()), (0, self.user.lower()), r.stderr)


def gui_subsystem(exe):
    """Marks a copy of the test binary a Windows GUI program, as the release build links it (no
    console of its own: output reaches a caller only through the handles it was given)."""
    with open(exe, "r+b") as f:
        f.seek(0x3C)
        pe = int.from_bytes(f.read(4), "little")
        f.seek(pe + 4 + 20 + 68)  # PE signature, COFF header, then the optional header's Subsystem
        f.write((2).to_bytes(2, "little"))


@unittest.skipUnless(sys.platform == "win32" and (HERE / "boring-remote.cmd").exists(),
                     "Windows build PC harness, with ticket 10's boring-remote.cmd")
class WindowsWrapper(WindowsCase):
    """boring-remote.cmd beside a release-like BoringRemote.exe, run by name from a new cmd the way
    a person or a script on a Windows Controller meets it."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.dir = open_dir("bh-wrapper-")
        shutil.copy2(BIN, cls.dir / "BoringRemote.exe")
        gui_subsystem(cls.dir / "BoringRemote.exe")
        shutil.copy2(HERE / "boring-remote.cmd", cls.dir / "boring-remote.cmd")

    @classmethod
    def tearDownClass(cls):
        super().tearDownClass()
        shutil.rmtree(cls.dir, ignore_errors=True)

    def by_name(self, line, input=None):
        """`line` in a new cmd whose PATH has the wrapper's folder, as the installer leaves it."""
        env = {**self.ctl.env(), "PATH": f"{self.dir};{os.environ['SystemRoot']}\\System32"}
        # A string, so the line reaches cmd as typed (a list would escape its quotes C-style).
        r = subprocess.run(f'cmd /d /s /c "{line}"', env=env, input=input,
                           stdin=None if input is not None else subprocess.DEVNULL,
                           capture_output=True, timeout=60, cwd=self.ctl.home)
        return Result(r)

    def test_exec_by_name_prints_the_console_user(self):
        r = self.by_name(f"boring-remote exec {self.target.id} -- whoami")
        self.assertEqual((r.returncode, r.stdout.strip().lower(), r.stderr), (0, self.user.lower(), ""))

    def test_exit_codes_pass_through(self):
        r = self.by_name(f'boring-remote exec {self.target.id} -- cmd /d /c "exit 7"')
        self.assertEqual(r.returncode, 7, r.stderr)
        r = self.by_name("boring-remote exec no-such-target-08 -- whoami")
        self.assertEqual(r.returncode, 126, r.stderr)

    def test_stdout_stderr_stdin_and_json_reach_the_caller(self):
        code = "import sys; d = sys.stdin.read(); print(d.strip()); print('err', file=sys.stderr)"
        r = self.by_name(f'boring-remote exec {self.target.id} -- "{PY}" -c "{code}"', input=b"piped\n")
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "piped\n", "err\n"))
        r = self.by_name(f'boring-remote exec --json {self.target.id} -- cmd /d /c "exit 3"')
        self.assertEqual((r.returncode, json.loads(r.raw_stdout)["exit_code"]), (3, 3), r.stderr)

    def test_a_tunnel_by_name_ends_when_its_cmd_is_gone(self):
        """The release exe is a GUI program: a console's Ctrl-C never reaches it through the wrapper.
        It ends when what started it is gone, so ending the wrapper's cmd (what a script or the MCP
        holds) ends the tunnel."""
        web, lport = WebServer(), free_port()
        self.addCleanup(web.stop)
        env = {**self.ctl.env(), "PATH": f"{self.dir};{os.environ['SystemRoot']}\\System32"}
        proc = subprocess.Popen(f'cmd /d /s /c "boring-remote tunnel {self.target.id} {web.port} {lport}"', env=env,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                cwd=self.ctl.home)
        tree_kill = ["taskkill", "/F", "/T", "/PID", str(proc.pid)]
        self.addCleanup(proc.communicate)
        self.addCleanup(lambda: subprocess.run(tree_kill, capture_output=True))
        self.assertEqual(first_line(proc).strip(), str(lport))
        self.assertEqual(fetch(lport), WebServer.BODY)
        subprocess.run(["taskkill", "/F", "/PID", str(proc.pid)], capture_output=True)  # cmd only, not its tree
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", lport), timeout=1).close()
                time.sleep(0.5)
            except OSError:
                return
        self.fail("the tunnel outlived the cmd that started it")

    @unittest.expectedFailure
    def test_a_tunnel_by_name_stops_on_ctrl_break(self):
        """Known gap on a Windows Controller (not the Target): the release exe is a GUI program, so a
        console's Ctrl-C or Ctrl-Break never reaches it through the wrapper, and killing the
        wrapper's cmd leaves the tunnel running. Stopping it takes the exe itself (taskkill /T)."""
        web, lport = WebServer(), free_port()
        self.addCleanup(web.stop)
        env = {**self.ctl.env(), "PATH": f"{self.dir};{os.environ['SystemRoot']}\\System32"}
        proc = subprocess.Popen(f'cmd /d /s /c "boring-remote tunnel {self.target.id} {web.port} {lport}"', env=env,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                cwd=self.ctl.home, creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
        tree_kill = ["taskkill", "/F", "/T", "/PID", str(proc.pid)]
        self.addCleanup(proc.communicate)
        self.addCleanup(lambda: proc.poll() is None and subprocess.run(tree_kill, capture_output=True))
        self.assertEqual(first_line(proc).strip(), str(lport))
        self.assertEqual(fetch(lport), WebServer.BODY)
        proc.send_signal(signal.CTRL_BREAK_EVENT)
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            subprocess.run(tree_kill, capture_output=True)
            self.fail("Ctrl-Break didn't stop the tunnel through boring-remote.cmd")
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", lport), timeout=2).close()


class CommandLineFile(unittest.TestCase):
    """src/headless/target/as_user/command_line.rs (what a Windows run starts) is std only: its
    #[test]s run with plain rustc, on any machine."""

    def test_the_rust_unit_tests_pass(self):
        rustc = shutil.which("rustc")
        if not rustc:
            self.skipTest("no rustc here")
        out = tempfile.mkdtemp(prefix="bh-cmdline-")
        self.addCleanup(shutil.rmtree, out, True)
        src = HERE.parent.parent / "src/headless/target/as_user/command_line.rs"
        exe = os.path.join(out, "t.exe" if os.name == "nt" else "t")
        build = subprocess.run([rustc, "--edition", "2021", "--test", str(src), "-o", exe],
                               capture_output=True, text=True)
        self.assertEqual(build.returncode, 0, build.stderr)
        run = subprocess.run([exe], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertNotIn("running 0 tests", run.stdout)


if __name__ == "__main__":
    unittest.main()
