//! The Target side of a headless session: refuse the login while the switch is off, and run each
//! command with plain pipes (no PTY) as the user this server runs as, streaming its output back.

use std::{
    collections::HashMap,
    io::{Read, Write},
    process::{Command, Stdio},
    sync::{mpsc, Arc, Mutex},
    time::Duration,
};

use base::message_proto::*;

pub mod tunnel;

/// Why this login can't be a headless session here, or None to carry on with the usual login.
pub fn refusal(lr: &LoginRequest) -> Option<&'static str> {
    if lr.boring_headless && !super::enabled() {
        super::record::refused(lr, super::OFF_ERROR);
        return Some(super::OFF_ERROR);
    }
    None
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
        let logged_in = !crate::platform::is_prelogin();
        let exit = execute_as_user(logged_in, &run.argv, timeout(&run), stdin, &send);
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

/// Runs as the logged-in user: a Mac's `--server` already is that user (Windows: ticket 08). With
/// nobody logged in there is no one to run as, so the run is refused before anything starts.
fn execute_as_user(
    logged_in: bool,
    argv: &[String],
    limit: Duration,
    stdin: Option<mpsc::Receiver<HeadlessInput>>,
    send: &Sink,
) -> HeadlessExit {
    if !logged_in {
        return HeadlessExit {
            refused: super::NO_USER_ERROR.to_owned(),
            ..Default::default()
        };
    }
    execute(argv, limit, stdin, send)
}

fn execute(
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
    let mut command = Command::new(program);
    // Its own process group, so a timeout kills everything it started, not just the first process.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    let mut child = match command
        .args(args)
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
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
    let pid = child.id();
    let watchdog = std::thread::spawn(move || {
        let timed_out = finished.recv_timeout(limit) == Err(mpsc::RecvTimeoutError::Timeout);
        if timed_out {
            kill_tree(pid);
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
fn feed(from: mpsc::Receiver<HeadlessInput>, mut to: std::process::ChildStdin) {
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

/// Kills the command and everything it started (its process group on a Mac).
fn kill_tree(pid: u32) {
    #[cfg(unix)]
    unsafe {
        // Negative: the whole group, which the command leads (`process_group(0)` above).
        hbb_common::libc::kill(-(pid as i32), hbb_common::libc::SIGKILL);
    }
    #[cfg(windows)]
    {
        // Ticket 08 owns the Windows run; /T takes the child processes as well.
        Command::new("taskkill")
            .args(["/T", "/F", "/PID", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .ok();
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
        vec!["touch".to_owned(), path.display().to_string()]
    }

    #[test]
    fn nobody_logged_in_is_refused_with_a_planned_reboot_and_never_runs() {
        let dir = tempfile_dir();
        let marker = dir.join("ran");
        let exit = execute_as_user(false, &touch(&marker), DEFAULT_TIMEOUT, None, &no_output());
        assert!(exit.refused.contains("planned reboot"), "{}", exit.refused);
        assert!(!marker.exists(), "the command ran with nobody logged in");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_logged_in_user_runs_the_command() {
        let dir = tempfile_dir();
        let marker = dir.join("ran");
        let exit = execute_as_user(true, &touch(&marker), DEFAULT_TIMEOUT, None, &no_output());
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
