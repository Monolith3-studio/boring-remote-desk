//! The Target side of a headless session: refuse the login while the switch is off, and run each
//! command with plain pipes (no PTY) as the logged-in user, streaming its output back. A Mac's
//! server already is that user; a Windows one acts as the console user (as_user.rs).

use std::{
    collections::HashMap,
    io::{Read, Write},
    sync::{mpsc, Arc, Mutex},
    time::Duration,
};
#[cfg(not(windows))]
use std::process::{Command, Stdio};

use base::message_proto::*;

#[cfg(windows)]
pub mod as_user;
pub mod tunnel;

#[cfg(windows)]
pub use as_user::{console_user as logged_in_user, User};

/// Why this headless login can't go on, or None to let it in. Asked where every login is let in,
/// after its password (rebrand HEADLESS_ADMIT; switching sides too), so a caller without the
/// password learns nothing about the switch, and a wrong password counts toward the lockout.
pub fn refusal(lr: &LoginRequest) -> Option<&'static str> {
    if !lr.boring_headless {
        return None;
    }
    refusal_of(&lr.union, super::enabled(), logged_in_user().is_some())
}

/// A headless session is a command or file move (a file-transfer login) or a tunnel, never a
/// screen, terminal or camera; it needs the switch on and someone logged in to act as.
fn refusal_of(kind: &Option<login_request::Union>, on: bool, someone: bool) -> Option<&'static str> {
    use login_request::Union;
    if !matches!(kind, Some(Union::FileTransfer(_) | Union::PortForward(_))) {
        return Some(super::KIND_ERROR);
    }
    if !on {
        return Some(super::OFF_ERROR);
    }
    (!someone).then_some(super::NO_USER_ERROR)
}

/// Runs `run` on its own thread; every message for the Controller goes through `send`, the
/// HeadlessExit last. `session` is the connection's id: its HeadlessInput reaches this run.
pub fn start(session: i32, run: HeadlessRun, send: impl FnMut(Message) + Send + 'static) {
    let send: Sink = Arc::new(Mutex::new(Box::new(send)));
    let stdin = run.stdin.then(|| {
        let (tx, rx) = mpsc::channel();
        STDINS.lock().unwrap().insert(session, tx);
        rx
    });
    std::thread::spawn(move || {
        let exit = execute_as_user(logged_in_user(), &run.argv, timeout(&run), stdin, &send);
        STDINS.lock().unwrap().remove(&session);
        let mut msg = Message::new();
        msg.set_boring_headless_exit(exit);
        (send.lock().unwrap())(msg);
    });
}

/// Ticket 01's entry, now behind [`start`] in connection.rs (rebrand HEADLESS_SESSION_MESSAGES).
pub fn run(run: HeadlessRun, send: impl FnMut(Message) + Send + 'static) {
    start(-1, run, send);
}

/// A chunk of the Controller's stdin for the run on `session`. Never blocks the connection: a
/// writer thread feeds the command (see [`feed`]).
pub fn input(session: i32, input: HeadlessInput) {
    if let Some(tx) = STDINS.lock().unwrap().get(&session) {
        tx.send(input).ok();
    }
}

lazy_static::lazy_static! {
    /// The stdin of each session's running command, by connection id.
    static ref STDINS: Mutex<HashMap<i32, mpsc::Sender<HeadlessInput>>> = Default::default();
}

/// Where a run's messages go: the stdout and stderr pumps and the exit share it.
type Sink = Arc<Mutex<Box<dyn FnMut(Message) + Send>>>;

/// How long a run may take before it is killed: the Controller's, or [`DEFAULT_TIMEOUT`].
fn timeout(run: &HeadlessRun) -> Duration {
    match run.timeout_secs {
        0 => DEFAULT_TIMEOUT,
        secs => Duration::from_secs(secs.into()),
    }
}

/// The spec's 10 minutes, for a Controller that sends none.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(600);

/// The user this Mac's `--server` runs as: the logged-in one.
#[cfg(not(windows))]
pub struct User;

/// Who headless work acts as, or None. A Mac's server already is the logged-in user, except at the
/// login window, where its agent runs as root: then there is no one, never root.
#[cfg(not(windows))]
pub fn logged_in_user() -> Option<User> {
    let root = unsafe { hbb_common::libc::geteuid() } == 0;
    (!root && !crate::platform::is_prelogin()).then_some(User)
}

/// Runs as the logged-in user. With nobody logged in there is no one to run as, so the run is
/// refused before anything starts.
fn execute_as_user(
    user: Option<User>,
    argv: &[String],
    limit: Duration,
    stdin: Option<mpsc::Receiver<HeadlessInput>>,
    send: &Sink,
) -> HeadlessExit {
    let Some(user) = user else {
        return HeadlessExit {
            refused: super::NO_USER_ERROR.to_owned(),
            ..Default::default()
        };
    };
    execute(&user, argv, limit, stdin, send)
}

#[cfg_attr(not(windows), allow(unused_variables))]
fn execute(
    user: &User,
    argv: &[String],
    limit: Duration,
    stdin: Option<mpsc::Receiver<HeadlessInput>>,
    send: &Sink,
) -> HeadlessExit {
    let Some((program, args)) = argv.split_first() else {
        return HeadlessExit {
            refused: "No command given.".to_owned(),
            ..Default::default()
        };
    };
    #[cfg(not(windows))]
    let spawned = {
        let mut command = Command::new(program);
        // Its own process group, so a timeout kills everything it started, not just the first process.
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(&mut command, 0);
        command
            .args(args)
            .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
    };
    #[cfg(windows)]
    let spawned = as_user::spawn(user, program, args, stdin.is_some());
    let mut child = match spawned {
        Ok(child) => child,
        Err(err) => {
            output(send, true, format!("{program}: {err}\n").into_bytes());
            // What a shell answers for a command it can't run.
            return HeadlessExit {
                code: 127,
                ..Default::default()
            };
        }
    };
    if let (Some(to), Some(from)) = (child.stdin.take(), stdin) {
        feed(from, to);
    }
    let pumps = [
        child.stdout.take().map(|r| pump(r, false, send.clone())),
        child.stderr.take().map(|r| pump(r, true, send.clone())),
    ];
    // The deadline covers the pumps too: a background child can hold stdout open after the
    // command itself has exited.
    let (done, finished) = mpsc::channel::<()>();
    #[cfg(not(windows))]
    let kill = {
        let pid = child.id();
        move || kill_tree(pid)
    };
    #[cfg(windows)]
    let kill = child.killer();
    let watchdog = std::thread::spawn(move || {
        let timed_out = finished.recv_timeout(limit) == Err(mpsc::RecvTimeoutError::Timeout);
        if timed_out {
            kill();
        }
        timed_out
    });
    let status = child.wait();
    for p in pumps.into_iter().flatten() {
        p.join().ok();
    }
    done.send(()).ok();
    let timed_out = watchdog.join().unwrap_or(false);
    match status {
        Ok(_) if timed_out => HeadlessExit {
            code: super::EXIT_TIMEOUT,
            timed_out,
            ..Default::default()
        },
        Ok(status) => HeadlessExit {
            code: exit_code(status),
            ..Default::default()
        },
        Err(err) => HeadlessExit {
            refused: format!("Lost the command: {err}"),
            ..Default::default()
        },
    }
}

/// Writes the Controller's stdin into the command until eof, then closes it. A command that
/// stops reading only stops this thread.
fn feed(from: mpsc::Receiver<HeadlessInput>, mut to: impl Write + Send + 'static) {
    std::thread::spawn(move || {
        for input in from {
            if to.write_all(&input.data).is_err() || input.eof {
                break;
            }
        }
    });
}

fn pump(mut from: impl Read + Send + 'static, stderr: bool, send: Sink) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match from.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => output(&send, stderr, buf[..n].to_vec()),
            }
        }
    })
}

fn output(send: &Sink, stderr: bool, data: Vec<u8>) {
    let mut msg = Message::new();
    msg.set_boring_headless_output(HeadlessOutput {
        stderr,
        data: data.into(),
        ..Default::default()
    });
    (send.lock().unwrap())(msg);
}

/// Kills the command and everything it started: its process group on a Mac (Windows: its Job,
/// as_user.rs).
#[cfg(not(windows))]
fn kill_tree(pid: u32) {
    unsafe {
        // Negative: the whole group, which the command leads (`process_group(0)` above).
        hbb_common::libc::kill(-(pid as i32), hbb_common::libc::SIGKILL);
    }
}

/// The command's own code; killed by a signal is 128 + the signal, as a shell reports it.
fn exit_code(status: std::process::ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return 128 + sig;
        }
    }
    status.code().unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_output() -> Sink {
        Arc::new(Mutex::new(Box::new(|_| {})))
    }

    fn touch(path: &std::path::Path) -> Vec<String> {
        #[cfg(windows)]
        return vec!["cmd".to_owned(), "/d".to_owned(), "/c".to_owned(), format!("type nul > {}", path.display())];
        #[cfg(not(windows))]
        vec!["touch".to_owned(), path.display().to_string()]
    }

    #[cfg(windows)]
    fn this_user() -> User {
        User::Myself
    }

    #[cfg(not(windows))]
    fn this_user() -> User {
        User
    }

    #[test]
    fn a_headless_login_is_a_command_file_move_or_tunnel_only() {
        use login_request::Union;
        let refused = |kind: Option<Union>| refusal_of(&kind, true, true);
        assert_eq!(refused(Some(Union::FileTransfer(Default::default()))), None);
        assert_eq!(refused(Some(Union::PortForward(Default::default()))), None);
        for kind in [None, Some(Union::Terminal(Default::default())), Some(Union::ViewCamera(Default::default()))] {
            assert_eq!(refused(kind), Some(crate::headless::KIND_ERROR));
        }
    }

    #[test]
    fn a_headless_login_needs_the_switch_on_and_someone_logged_in() {
        let ft = Some(login_request::Union::FileTransfer(Default::default()));
        assert_eq!(refusal_of(&ft, false, true), Some(crate::headless::OFF_ERROR));
        assert_eq!(refusal_of(&ft, true, false), Some(crate::headless::NO_USER_ERROR));
    }

    #[test]
    fn nobody_logged_in_is_refused_with_a_planned_reboot_and_never_runs() {
        let dir = tempfile_dir();
        let marker = dir.join("ran");
        let exit = execute_as_user(None, &touch(&marker), DEFAULT_TIMEOUT, None, &no_output());
        assert!(exit.refused.contains("planned reboot"), "{}", exit.refused);
        assert!(!marker.exists(), "the command ran with nobody logged in");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_logged_in_user_runs_the_command() {
        let dir = tempfile_dir();
        let marker = dir.join("ran");
        let exit = execute_as_user(Some(this_user()), &touch(&marker), DEFAULT_TIMEOUT, None, &no_output());
        assert_eq!((exit.refused.as_str(), exit.code), ("", 0));
        assert!(marker.exists());
        std::fs::remove_dir_all(dir).ok();
    }

    fn tempfile_dir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("headless-target-{}-{:?}", std::process::id(), std::thread::current().id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}
