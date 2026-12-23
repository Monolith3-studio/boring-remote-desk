//! The Target side of a headless session: who may log in ([`refusal`]), and the session itself
//! ([`Session`]): one command at a time, run with plain pipes (no PTY) as the logged-in user and
//! its output streamed back, plus the session's file moves (files.rs). A Mac's server already is
//! that user; a Windows one acts as the console user (as_user.rs).

use std::{
    collections::VecDeque,
    io::{self, Read, Write},
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc, Arc, Mutex, MutexGuard, PoisonError, Weak,
    },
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

/// One headless connection on the Target, a field of the connection fed by one hook (rebrand
/// HEADLESS_SESSION). It ends with the connection (Ctrl-C on the Controller, a lost link, the
/// switch turned off): a command still running is killed then, with everything it started.
#[derive(Default)]
pub struct Session {
    run: Option<Running>,
    files: super::files::Mover,
}

impl Session {
    /// Whether `msg` is this session's to handle: a command, its stdin or a file move, on a
    /// headless file-transfer login (a tunnel's login carries none of them).
    pub fn wants(lr: &LoginRequest, msg: &Message) -> bool {
        use message::Union;
        lr.boring_headless
            && matches!(lr.union, Some(login_request::Union::FileTransfer(_)))
            && matches!(
                msg.union,
                Some(
                    Union::BoringHeadlessRun(_)
                        | Union::BoringHeadlessInput(_)
                        | Union::FileAction(_)
                        | Union::FileResponse(_)
                )
            )
    }

    /// Takes a message [`Session::wants`]; `send` reaches the Controller.
    pub fn take(&mut self, lr: &LoginRequest, msg: Message, mut send: impl FnMut(Arc<Message>) + Send + 'static) {
        let controller = super::record::controller(lr);
        match msg.union {
            Some(message::Union::BoringHeadlessRun(run)) => {
                if self.run.as_ref().is_some_and(Running::is_on) {
                    let command = super::record::command_line(&run.argv);
                    super::record::write(&controller, "exec", &command, &format!("refused: {BUSY}"));
                    send(Arc::new(exit_message(HeadlessExit {
                        refused: BUSY.to_owned(),
                        ..Default::default()
                    })));
                } else {
                    self.run = Some(start(controller, run, send));
                }
            }
            Some(message::Union::BoringHeadlessInput(input)) => {
                if let Some(run) = &self.run {
                    run.input(input);
                }
            }
            _ => self.files.take(msg, controller, move |m| send(Arc::new(m))),
        }
    }
}

/// The answer to a second command while one runs: a session's stdin has one command to go to.
const BUSY: &str = "This session is already running a command.";

/// A command [`start`] began. Dropping it (the session ended) kills it if it still runs.
struct Running {
    stop: mpsc::Sender<Stop>,
    stdin: Option<Stdin>,
    /// Gone once the run's thread has ended.
    on: Weak<()>,
}

/// The Controller's stdin on its way to the command, and how much of it waits.
struct Stdin {
    tx: mpsc::Sender<HeadlessInput>,
    waiting: Arc<AtomicUsize>,
}

/// How much of the Controller's stdin may wait on the Target for the command to read it. Nothing in
/// the protocol slows a Controller's stdin down, so past this the command is stopped.
const STDIN_WAITING: usize = 64 << 20;


/// Output the connection may hold for the Controller before a pump waits: the command then blocks
/// on its own pipe, as it would writing to a slow terminal.
const OUTPUT_WAITING: usize = 64;

impl Running {
    fn is_on(&self) -> bool {
        self.on.strong_count() > 0
    }

    /// A chunk of the Controller's stdin. Never blocks the connection: a writer thread feeds the
    /// command (see [`feed`]).
    fn input(&self, input: HeadlessInput) {
        let Some(stdin) = &self.stdin else {
            return;
        };
        let n = input.data.len();
        if stdin.waiting.fetch_add(n, Ordering::SeqCst) + n > STDIN_WAITING {
            self.stop.send(Stop::StdinUnread).ok();
            return;
        }
        if stdin.tx.send(input).is_err() {
            // The command closed its stdin: the rest goes nowhere and waits for nothing.
            stdin.waiting.fetch_sub(n, Ordering::SeqCst);
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.send(Stop::SessionEnded).ok();
    }
}

/// What a run's watchdog hears before its timeout.
enum Stop {
    /// The command and its output are done.
    Finished,
    /// The session is gone: kill it.
    SessionEnded,
    /// Its stdin piled up past [`STDIN_WAITING`]: kill it.
    StdinUnread,
}

/// How a run ended, for its HeadlessExit and its Command log line.
#[derive(Clone, Copy, PartialEq)]
enum Ended {
    Itself,
    TimedOut,
    SessionEnded,
    StdinUnread,
}

impl Ended {
    /// Why the Target stopped it, for the Command log; None when it ended or timed out.
    fn stopped(self) -> Option<&'static str> {
        match self {
            Ended::SessionEnded => Some("the session ended"),
            Ended::StdinUnread => Some("its stdin wasn't being read"),
            Ended::Itself | Ended::TimedOut => None,
        }
    }
}

/// Starts `run` on its own thread; every message for the Controller goes through `send`, its
/// HeadlessExit last. Both ends of it go into the Command log.
fn start(controller: String, run: HeadlessRun, send: impl FnMut(Arc<Message>) + Send + 'static) -> Running {
    let send: Sink = Arc::new(Mutex::new(Box::new(send)));
    let (stop, stops) = mpsc::channel();
    let (stdin, feed) = match run.stdin {
        true => {
            let (tx, rx) = mpsc::channel();
            let waiting = Arc::new(AtomicUsize::new(0));
            (Some(Stdin { tx, waiting: waiting.clone() }), Some((rx, waiting)))
        }
        false => (None, None),
    };
    let on = Arc::new(());
    let running = Running {
        stop: stop.clone(),
        stdin,
        on: Arc::downgrade(&on),
    };
    std::thread::spawn(move || {
        let _on = on;
        let watch = Watch { stop, stops };
        let started = |ran: Option<String>| super::record::exec_started(&controller, &run.argv, ran.as_deref());
        let (exit, ended) = execute_as_user(logged_in_user(), &run.argv, timeout(&run), feed, watch, &send, started);
        super::record::exec_ended(&controller, &run.argv, &exit, ended.stopped());
        lock(&send)(Arc::new(exit_message(exit)));
    });
    running
}

fn exit_message(exit: HeadlessExit) -> Message {
    let mut msg = Message::new();
    msg.set_boring_headless_exit(exit);
    msg
}

/// A run's watchdog channel: the run thread says Finished on it, the session's [`Running`] says
/// SessionEnded.
struct Watch {
    stop: mpsc::Sender<Stop>,
    stops: mpsc::Receiver<Stop>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The Controller's stdin for the command, and the count of it still waiting.
type Feed = (mpsc::Receiver<HeadlessInput>, Arc<AtomicUsize>);

/// Where a run's messages go: the stdout and stderr pumps and the exit share it.
type Sink = Arc<Mutex<Box<dyn FnMut(Arc<Message>) + Send>>>;

/// How long a run may take before it is killed: the Controller's, or [`DEFAULT_TIMEOUT`].
fn timeout(run: &HeadlessRun) -> Duration {
    match run.timeout_secs {
        0 => DEFAULT_TIMEOUT,
        secs => Duration::from_secs(secs.into()),
    }
}

/// The spec's 10 minutes, for a Controller that sends none.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(super::DEFAULT_TIMEOUT_SECS as u64);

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
    stdin: Option<Feed>,
    watch: Watch,
    send: &Sink,
    started: impl FnOnce(Option<String>),
) -> (HeadlessExit, Ended) {
    let Some(user) = user else {
        let exit = HeadlessExit {
            refused: super::NO_USER_ERROR.to_owned(),
            ..Default::default()
        };
        return (exit, Ended::Itself);
    };
    execute(&user, argv, limit, stdin, watch, send, started)
}

#[cfg_attr(not(windows), allow(unused_variables))]
fn execute(
    user: &User,
    argv: &[String],
    limit: Duration,
    stdin: Option<Feed>,
    watch: Watch,
    send: &Sink,
    started: impl FnOnce(Option<String>),
) -> (HeadlessExit, Ended) {
    let Some((program, args)) = argv.split_first() else {
        let exit = HeadlessExit {
            refused: "No command given.".to_owned(),
            ..Default::default()
        };
        return (exit, Ended::Itself);
    };
    #[cfg(not(windows))]
    let spawned = {
        let home = hbb_common::config::Config::get_home();
        let mut command = Command::new(program);
        // Its own process group, so a timeout kills everything it started, not just the first process.
        std::os::unix::process::CommandExt::process_group(&mut command, 0);
        command
            .args(args)
            .current_dir(&home)
            .env("PATH", login_path(&home))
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
            let exit = HeadlessExit {
                code: 127,
                ..Default::default()
            };
            return (exit, Ended::Itself);
        }
    };
    // What ran, when it isn't argv as given: a Windows script's cmd.exe line.
    #[cfg(not(windows))]
    started(None);
    #[cfg(windows)]
    started(child.ran.take());
    if let (Some(to), Some(from)) = (child.stdin.take(), stdin) {
        feed(from, to);
    }
    let pumps = [
        child.stdout.take().map(|r| pump(r, false, send.clone())),
        child.stderr.take().map(|r| pump(r, true, send.clone())),
    ];
    // The deadline covers the pumps too: a background child can hold stdout open after the
    // command itself has exited.
    #[cfg(not(windows))]
    let kill = {
        let pid = child.id();
        move || kill_tree(pid)
    };
    #[cfg(windows)]
    let kill = child.killer();
    let Watch { stop, stops } = watch;
    let says = send.clone();
    let watchdog = std::thread::spawn(move || {
        let ended = match stops.recv_timeout(limit) {
            Ok(Stop::Finished) | Err(mpsc::RecvTimeoutError::Disconnected) => return Ended::Itself,
            Ok(Stop::SessionEnded) => Ended::SessionEnded,
            Ok(Stop::StdinUnread) => {
                let why = format!(
                    "{}: stopped: the command wasn't reading its stdin (64 MiB waited on the Target)\n",
                    super::COMMAND
                );
                output(&says, true, why.into_bytes());
                Ended::StdinUnread
            }
            Err(mpsc::RecvTimeoutError::Timeout) => Ended::TimedOut,
        };
        kill();
        ended
    });
    let status = child.wait();
    for p in pumps.into_iter().flatten() {
        p.join().ok();
    }
    stop.send(Stop::Finished).ok();
    let ended = watchdog.join().unwrap_or(Ended::Itself);
    let exit = match status {
        Ok(_) if ended == Ended::TimedOut => HeadlessExit {
            code: super::EXIT_TIMEOUT,
            timed_out: true,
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
    };
    (exit, ended)
}

/// The PATH a new login shell of this user starts with, their ~/.zprofile (Homebrew, ~/.local/bin)
/// included: the agent's own is launchd's short one, where `claude` isn't (spec story 17). A shell
/// that hasn't answered in 5 s is left; then ~/.local/bin goes in front of the agent's PATH.
#[cfg(not(windows))]
fn login_path(home: &std::path::Path) -> std::ffi::OsString {
    let fallback = || {
        let mut path = home.join(".local/bin").into_os_string();
        path.push(":");
        path.push(std::env::var_os("PATH").unwrap_or_default());
        path
    };
    let shell = std::env::var_os("SHELL").filter(|s| !s.is_empty()).unwrap_or_else(|| "/bin/zsh".into());
    let mut ask = Command::new(shell);
    std::os::unix::process::CommandExt::process_group(&mut ask, 0);
    let asked = ask
        .args(["-l", "-c", "echo; exec /usr/bin/printenv PATH"])
        .current_dir(home)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let Ok(shell) = asked else {
        return fallback();
    };
    let pid = shell.id();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || tx.send(shell.wait_with_output()).ok());
    match rx.recv_timeout(Duration::from_secs(5)) {
        // What the profile itself printed comes first; PATH is the last line.
        Ok(Ok(out)) => match String::from_utf8_lossy(&out.stdout).trim_end().rsplit('\n').next() {
            Some(path) if !path.is_empty() => path.into(),
            _ => fallback(),
        },
        _ => {
            kill_tree(pid);
            fallback()
        }
    }
}

/// Writes the Controller's stdin into the command until eof, then closes it. A command that
/// stops reading only stops this thread.
fn feed((from, waiting): Feed, mut to: impl Write + Send + 'static) {
    std::thread::spawn(move || {
        for input in from {
            if to.write_all(&input.data).is_err() || input.eof {
                break;
            }
            waiting.fetch_sub(input.data.len(), Ordering::SeqCst);
        }
    });
}

/// Streams one of the command's outputs to the Controller, at most [`OUTPUT_WAITING`] messages
/// ahead of the connection: one the connection has sent is held by this pump alone again.
fn pump(mut from: impl Read + Send + 'static, stderr: bool, send: Sink) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 32 * 1024];
        let mut waiting = VecDeque::new();
        loop {
            let n = match from.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    let which = if stderr { "stderr" } else { "stdout" };
                    let why = format!("{}: lost the command's {which}: {err}\n", super::COMMAND);
                    output(&send, true, why.into_bytes());
                    break;
                }
            };
            waiting.push_back(output(&send, stderr, buf[..n].to_vec()));
            loop {
                while waiting.front().is_some_and(|m| Arc::strong_count(m) == 1) {
                    waiting.pop_front();
                }
                if waiting.len() < OUTPUT_WAITING {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    })
}

/// Sends one output chunk; the message comes back so a pump can tell when it has gone out.
fn output(send: &Sink, stderr: bool, data: Vec<u8>) -> Arc<Message> {
    let mut msg = Message::new();
    msg.set_boring_headless_output(HeadlessOutput {
        stderr,
        data: data.into(),
        ..Default::default()
    });
    let msg = Arc::new(msg);
    lock(send)(msg.clone());
    msg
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

    fn watch() -> Watch {
        let (stop, stops) = mpsc::channel();
        Watch { stop, stops }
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
        let (exit, _) = execute_as_user(None, &touch(&marker), DEFAULT_TIMEOUT, None, watch(), &no_output(), |_| {});
        assert!(exit.refused.contains("planned reboot"), "{}", exit.refused);
        assert!(!marker.exists(), "the command ran with nobody logged in");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_logged_in_user_runs_the_command() {
        let dir = tempfile_dir();
        let marker = dir.join("ran");
        let (exit, _) = execute_as_user(Some(this_user()), &touch(&marker), DEFAULT_TIMEOUT, None, watch(), &no_output(), |_| {});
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
