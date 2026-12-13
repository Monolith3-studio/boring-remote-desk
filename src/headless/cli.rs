//! The Controller side: `--headless <verb> ...`, one function per verb, each returning the exit code.
//!
//! A verb opens one connection with the existing Client + LoginConfigHandler path (Direct Link or
//! Hosted, the Target's pinned key, the signed login) and logs in with the password this Controller
//! saved for that Target. Nothing here prompts: a missing password or a refusal is an exit code.

use std::{
    io::{IsTerminal, Read, Write},
    sync::{Arc, Mutex, PoisonError, RwLock},
};

use crate::{
    client::*,
    headless::{COMMAND, EXIT_AUTH, EXIT_FAILED, EXIT_OFFLINE, EXIT_REFUSED, EXIT_TIMEOUT, PEER_FLAG},
};
use async_trait::async_trait;
use base::message_proto::*;
use hbb_common::{
    config::{LocalConfig, READ_TIMEOUT},
    protobuf::Message as _,
    rendezvous_proto::ConnType,
    timeout, tokio, Stream,
};

mod targets;
mod tunnel;

const USAGE: &str = "exec [--timeout <seconds>] [--json] <target> -- <command> [args...]";

/// Windows starts a main thread with 1 MB of stack, which a debug build's session futures outgrow
/// (a tunnel overflowed it); a Mac's has 8 MB. There a verb runs on a thread with as much.
pub fn main(args: &[String]) -> i32 {
    #[cfg(windows)]
    {
        let args = args.to_vec();
        return match std::thread::Builder::new().stack_size(8 << 20).spawn(move || run(&args)) {
            Ok(verb) => verb.join().unwrap_or(1),
            Err(err) => fail(Failure::new(EXIT_OFFLINE, format!("can't start: {err}"))),
        };
    }
    #[cfg(not(windows))]
    run(args)
}

fn run(args: &[String]) -> i32 {
    let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(err) => return fail(Failure::new(EXIT_OFFLINE, format!("can't start: {err}"))),
    };
    let result = match args.first().map(String::as_str) {
        Some("targets") => match targets::args(&args[1..]) {
            Some(json) => rt.block_on(targets::targets(json)),
            None => usage(targets::USAGE),
        },
        Some("exec") => match exec_args(&args[1..]) {
            Some(run) => rt.block_on(exec(run)),
            None => usage(USAGE),
        },
        Some("get") => match super::transfer::args(&args[1..], false) {
            Some(a) => rt.block_on(super::transfer::get(a)),
            None => usage(super::transfer::GET_USAGE),
        },
        Some("put") => match super::transfer::args(&args[1..], true) {
            Some(a) => rt.block_on(super::transfer::put(a)),
            None => usage(super::transfer::PUT_USAGE),
        },
        Some("tunnel") => match tunnel::args(&args[1..]) {
            Some(a) => rt.block_on(tunnel::tunnel(a)),
            None => usage(tunnel::USAGE),
        },
        _ => usage(USAGE),
    };
    match result {
        Ok(code) => code,
        Err(failure) => fail(failure),
    }
}

/// Why a verb ended without the Target's answer: what to print and the reserved exit code.
pub struct Failure {
    pub(super) code: i32,
    pub(super) message: String,
}

impl Failure {
    pub(super) fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

fn fail(failure: Failure) -> i32 {
    eprintln!("{COMMAND}: {}", failure.message);
    failure.code
}

/// A verb's usage line; `words` is what follows the command's name.
fn usage(words: &str) -> Result<i32, Failure> {
    eprintln!("usage: {COMMAND} {words}");
    Ok(2)
}

/// `exec`'s command line, parsed.
struct Exec {
    target: String,
    argv: Vec<String>,
    timeout_secs: u32,
    json: bool,
}

/// `[--timeout <seconds>] [--json] <target> -- <command...>`; options go before the `--`.
fn exec_args(args: &[String]) -> Option<Exec> {
    let sep = args.iter().position(|a| a == "--")?;
    let argv = args[sep + 1..].to_vec();
    let mut target = None;
    let mut timeout_secs = super::DEFAULT_TIMEOUT_SECS;
    let mut json = false;
    let mut opts = args[..sep].iter();
    while let Some(arg) = opts.next() {
        match arg.as_str() {
            "--timeout" => timeout_secs = opts.next()?.parse().ok().filter(|s| *s > 0)?,
            "--json" => json = true,
            _ if arg.starts_with("--") || target.is_some() => return None,
            _ => target = Some(arg.clone()),
        }
    }
    if argv.is_empty() {
        return None;
    }
    Some(Exec {
        target: target?,
        argv,
        timeout_secs,
        json,
    })
}

/// `exec`: run argv on the Target; its stdout and stderr here as they come, its exit code ours.
/// With `--json`, both are kept and printed in one result object instead, failures included.
async fn exec(run: Exec) -> Result<i32, Failure> {
    if !run.json {
        let target = run.target.clone();
        let ended = run_command(run, None).await?;
        if let Some(secs) = ended.timed_out {
            return Err(Failure::new(
                EXIT_TIMEOUT,
                format!("timed out after {secs}s; the command was killed on {target}"),
            ));
        }
        return Ok(ended.code);
    }
    let mut kept = Kept::default();
    let (code, timed_out, error) = match run_command(run, Some(&mut kept)).await {
        Ok(Ended { code, timed_out }) => (code, timed_out.is_some(), None),
        Err(failure) => (failure.code, false, Some(failure.message)),
    };
    // `error` is set only when the command never ran or never finished: a 127 with no error is the
    // command's own (not found), a 127 with one is an unreachable Target.
    let result = serde_json::json!({
        "stdout": String::from_utf8_lossy(&kept.stdout),
        "stderr": String::from_utf8_lossy(&kept.stderr),
        "exit_code": code,
        "timed_out": timed_out,
        "error": error,
    });
    println!("{result}");
    Ok(code)
}

/// How a command ended on the Target: its exit code, or killed after `timed_out` seconds.
struct Ended {
    code: i32,
    timed_out: Option<u32>,
}

/// `--json`'s copy of the command's output.
#[derive(Default)]
struct Kept {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// Runs the command, its output straight to ours, or into `kept`.
async fn run_command(run: Exec, mut kept: Option<&mut Kept>) -> Result<Ended, Failure> {
    let target = run.target.as_str();
    let mut session = Session::connect(target, ConnType::FILE_TRANSFER).await?;
    // A piped stdin goes to the command; a terminal's never does (nothing to wait for there).
    let mut stdin = (!std::io::stdin().is_terminal()).then(read_stdin);
    let mut msg = Message::new();
    msg.set_boring_headless_run(HeadlessRun {
        argv: run.argv,
        timeout_secs: run.timeout_secs,
        stdin: stdin.is_some(),
        ..Default::default()
    });
    session.send(&msg).await?;
    loop {
        let msg = match stdin.as_mut() {
            Some(chunks) => tokio::select! {
                chunk = chunks.recv() => {
                    let input = match chunk {
                        Some(Ok(input)) => input,
                        None => HeadlessInput { eof: true, ..Default::default() },
                        // Not an end of input: the command would run on a part of it.
                        Some(Err(err)) => return Err(Failure::new(EXIT_FAILED, format!("can't read stdin: {err}"))),
                    };
                    if input.eof {
                        stdin = None;
                    }
                    let mut msg = Message::new();
                    msg.set_boring_headless_input(input);
                    session.send(&msg).await?;
                    continue;
                }
                msg = session.next() => msg?,
            },
            None => session.next().await?,
        };
        match msg.union {
            Some(message::Union::BoringHeadlessOutput(out)) => {
                if let Some(kept) = kept.as_deref_mut() {
                    let to = if out.stderr { &mut kept.stderr } else { &mut kept.stdout };
                    to.extend_from_slice(&out.data);
                } else {
                    // Nobody reading here any more (`| head -1`) ends the exec, and with it the command.
                    let (name, written) = if out.stderr {
                        ("stderr", write_out(std::io::stderr(), &out.data))
                    } else {
                        ("stdout", write_out(std::io::stdout(), &out.data))
                    };
                    written.map_err(|e| Failure::new(EXIT_FAILED, format!("can't write {name}: {e}")))?;
                }
            }
            Some(message::Union::BoringHeadlessExit(exit)) => {
                if !exit.refused.is_empty() {
                    return Err(Failure::new(EXIT_REFUSED, format!("{target}: {}", exit.refused)));
                }
                if exit.timed_out {
                    return Ok(Ended {
                        code: EXIT_TIMEOUT,
                        timed_out: Some(run.timeout_secs),
                    });
                }
                return Ok(Ended {
                    code: exit.code,
                    timed_out: None,
                });
            }
            _ => {}
        }
    }
}

fn write_out(mut to: impl Write, data: &[u8]) -> std::io::Result<()> {
    to.write_all(data)?;
    to.flush()
}

/// This process's stdin as HeadlessInput chunks, the last one `eof`, or the error that stopped the
/// reading. A thread reads it: a pipe that never closes then only leaves that thread waiting.
fn read_stdin() -> tokio::sync::mpsc::UnboundedReceiver<std::io::Result<HeadlessInput>> {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    std::thread::spawn(move || {
        let mut stdin = std::io::stdin().lock();
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let (data, eof) = match stdin.read(&mut buf) {
                Ok(0) => (Vec::new(), true),
                Ok(n) => (buf[..n].to_vec(), false),
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    tx.send(Err(err)).ok();
                    break;
                }
            };
            let input = HeadlessInput {
                data: data.into(),
                eof,
                ..Default::default()
            };
            if tx.send(Ok(input)).is_err() || eof {
                break;
            }
        }
    });
    rx
}

/// One logged-in headless connection to a Target.
pub struct Session {
    stream: Stream,
    target: String,
}

impl Session {
    pub async fn connect(target: &str, conn_type: ConnType) -> Result<Self, Failure> {
        Self::connect_as(Headless::new(target, conn_type), target, conn_type).await
    }

    /// `connect` with a login config the caller filled in first (a tunnel's port forward).
    async fn connect_as(headless: Headless, target: &str, conn_type: ConnType) -> Result<Self, Failure> {
        if headless.lc.read().unwrap().load_config().password.is_empty() {
            return Err(Failure::new(EXIT_AUTH, targets::not_saved(target)));
        }
        // What `target` named (a saved name resolves to its ID in Headless::new); messages keep the
        // name as typed.
        let id = headless.get_id();
        let id = id.as_str();
        let key = crate::get_key(false).await;
        let token = LocalConfig::get_option("access_token");
        let ((mut stream, _direct, pk, _kcp, _stream_type), _) =
            Client::start(id, &key, &token, conn_type, headless.clone())
                .await
                .map_err(|e| Failure::new(EXIT_OFFLINE, format!("can't reach {target}: {e}")))?;
        if !stream.is_secured() && crate::client::boring_is_machine_id(id) {
            return Err(Failure::new(EXIT_REFUSED, crate::client::BORING_UNVERIFIED));
        }
        if stream.is_secured()
            && crate::client::boring_is_machine_id(id)
            && !crate::connect_plan::pin_target(id, pk.as_deref())
        {
            return Err(Failure::new(EXIT_REFUSED, base::direct_link::IDENTITY_CHANGED));
        }
        loop {
            let msg = next(&mut stream, target).await?;
            match msg.union {
                Some(message::Union::Hash(hash)) => {
                    headless.handle_hash("", hash, &mut stream).await;
                    if let Some(said) = headless.said() {
                        return Err(Failure::new(EXIT_AUTH, format!("{target}: {said}")));
                    }
                }
                Some(message::Union::LoginResponse(lr)) => match lr.union {
                    Some(login_response::Union::Error(err)) => return Err(login_error(target, &err)),
                    Some(login_response::Union::PeerInfo(pi)) => {
                        if !serves_headless(&pi) {
                            return Err(Failure::new(
                                EXIT_REFUSED,
                                format!("{target} runs a Desk app without Headless access. Update it to 1.9.0 or later."),
                            ));
                        }
                        return Ok(Self {
                            stream,
                            target: target.to_owned(),
                        });
                    }
                    _ => {}
                },
                Some(message::Union::TestDelay(t)) => handle_test_delay(t, &mut stream).await,
                _ => {}
            }
        }
    }

    pub async fn send(&mut self, msg: &Message) -> Result<(), Failure> {
        self.stream
            .send(msg)
            .await
            .map_err(|e| Failure::new(EXIT_OFFLINE, format!("lost {}: {e}", self.target)))
    }

    /// The next message from the Target, answering its keep-alive probes on the way. The Target
    /// closing the session (Headless access switched off) is a refusal with its reason.
    pub async fn next(&mut self) -> Result<Message, Failure> {
        loop {
            let msg = next(&mut self.stream, &self.target).await?;
            match msg.union {
                Some(message::Union::TestDelay(t)) => handle_test_delay(t, &mut self.stream).await,
                Some(message::Union::Misc(Misc {
                    union: Some(misc::Union::CloseReason(why)),
                    ..
                })) => return Err(Failure::new(EXIT_REFUSED, format!("{}: {why}", self.target))),
                _ => return Ok(msg),
            }
        }
    }
}

async fn next(stream: &mut Stream, target: &str) -> Result<Message, Failure> {
    let lost = |why: String| Failure::new(EXIT_OFFLINE, format!("lost {target}: {why}"));
    match timeout(READ_TIMEOUT, stream.next()).await {
        Err(_) => Err(lost("timed out".to_owned())),
        Ok(Some(Ok(bytes))) => Message::parse_from_bytes(&bytes).map_err(|e| lost(e.to_string())),
        Ok(Some(Err(err))) => Err(lost(err.to_string())),
        Ok(None) => Err(lost("connection closed".to_owned())),
    }
}

fn serves_headless(pi: &PeerInfo) -> bool {
    serde_json::from_str::<serde_json::Value>(&pi.platform_additions)
        .ok()
        .and_then(|v| v.get(PEER_FLAG).and_then(|f| f.as_bool()))
        .unwrap_or(false)
}

fn login_error(target: &str, err: &str) -> Failure {
    let refused = [super::OFF_ERROR, super::NO_USER_ERROR, super::KIND_ERROR, super::target::tunnel::LOCAL_ONLY];
    let code = if refused.contains(&err) {
        EXIT_REFUSED
    } else if err == LOGIN_MSG_OFFLINE {
        EXIT_OFFLINE
    } else {
        // A wrong saved password, a wait for Allow, a lockout: all mean this login can't go on alone.
        EXIT_AUTH
    };
    Failure::new(code, format!("{target}: {err}"))
}

/// The Client's view of a headless session: no window, so anything it would show is kept for
/// the exit message instead.
#[derive(Clone)]
struct Headless {
    lc: Arc<RwLock<LoginConfigHandler>>,
    said: Arc<Mutex<Option<String>>>,
}

impl Headless {
    fn new(target: &str, conn_type: ConnType) -> Self {
        let mut lc = LoginConfigHandler::default();
        // Every verb's Target, by saved name or by ID (ticket 06).
        lc.initialize(targets::id_of(target), conn_type, None, false, None, None, None);
        lc.boring_headless = true;
        Self {
            lc: Arc::new(RwLock::new(lc)),
            said: Default::default(),
        }
    }

    fn said(&self) -> Option<String> {
        self.said.lock().unwrap_or_else(PoisonError::into_inner).take()
    }
}

#[async_trait]
impl Interface for Headless {
    fn send(&self, _data: Data) {}

    fn msgbox(&self, msgtype: &str, title: &str, text: &str, _link: &str) {
        let what = match msgtype {
            "input-password" => "the saved password wasn't sent".to_owned(),
            _ if text.is_empty() => title.to_owned(),
            _ => text.to_owned(),
        };
        *self.said.lock().unwrap_or_else(PoisonError::into_inner) = Some(what);
    }

    fn handle_login_error(&self, err: &str) -> bool {
        *self.said.lock().unwrap_or_else(PoisonError::into_inner) = Some(err.to_owned());
        false
    }

    fn handle_peer_info(&self, _pi: PeerInfo) {}

    fn set_multiple_windows_session(&self, _sessions: Vec<WindowsSession>) {}

    async fn handle_hash(&self, pass: &str, hash: Hash, peer: &mut Stream) -> bool {
        handle_hash(self.lc.clone(), pass, hash, self, peer).await
    }

    async fn handle_login_from_ui(
        &self,
        _os_username: String,
        _os_password: String,
        _password: String,
        _remember: bool,
        _peer: &mut Stream,
    ) {
    }

    async fn handle_test_delay(&self, t: TestDelay, peer: &mut Stream) {
        handle_test_delay(t, peer).await;
    }

    fn get_lch(&self) -> Arc<RwLock<LoginConfigHandler>> {
        self.lc.clone()
    }
}
