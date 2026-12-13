//! The Target side of a headless session: refuse the login while the switch is off, and run each
//! command with plain pipes (no PTY) as the user this server runs as, streaming its output back.

use std::{
    io::Read,
    process::{Command, Stdio},
    sync::{Arc, Mutex},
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
/// HeadlessExit last.
pub fn run(run: HeadlessRun, send: impl FnMut(Message) + Send + 'static) {
    let send: Sink = Arc::new(Mutex::new(Box::new(send)));
    std::thread::spawn(move || {
        let exit = execute(&run.argv, &send);
        let mut msg = Message::new();
        msg.set_boring_headless_exit(exit);
        (send.lock().unwrap())(msg);
    });
}

/// Where a run's messages go: the stdout and stderr pumps and the exit share it.
type Sink = Arc<Mutex<Box<dyn FnMut(Message) + Send>>>;

fn execute(argv: &[String], send: &Sink) -> HeadlessExit {
    let Some((program, args)) = argv.split_first() else {
        return HeadlessExit {
            refused: "No command given.".to_owned(),
            ..Default::default()
        };
    };
    let mut child = match Command::new(program)
        .args(args)
        .stdin(Stdio::null())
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
    let pumps = [
        child.stdout.take().map(|r| pump(r, false, send.clone())),
        child.stderr.take().map(|r| pump(r, true, send.clone())),
    ];
    let status = child.wait();
    for p in pumps.into_iter().flatten() {
        p.join().ok();
    }
    match status {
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
