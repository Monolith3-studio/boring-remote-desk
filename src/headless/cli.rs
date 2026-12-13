//! The Controller side: `--headless <verb> ...`, one function per verb, each returning the exit code.
//!
//! A verb opens one connection with the existing Client + LoginConfigHandler path (Direct Link or
//! Hosted, the Target's pinned key, the signed login) and logs in with the password this Controller
//! saved for that Target. Nothing here prompts: a missing password or a refusal is an exit code.

use std::{
    io::Write,
    sync::{Arc, Mutex, RwLock},
};

use crate::client::*;
use async_trait::async_trait;
use base::message_proto::*;
use hbb_common::{
    config::{LocalConfig, READ_TIMEOUT},
    protobuf::Message as _,
    rendezvous_proto::ConnType,
    timeout, tokio, Stream,
};

use super::{EXIT_AUTH, EXIT_OFFLINE, EXIT_REFUSED, PEER_FLAG};

mod tunnel;

const USAGE: &str = "usage: boring-remote exec <target> -- <command> [args...]";

pub fn main(args: &[String]) -> i32 {
    let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(err) => return fail(Failure::new(EXIT_OFFLINE, format!("can't start: {err}"))),
    };
    let result = match args.first().map(String::as_str) {
        Some("exec") => match exec_args(&args[1..]) {
            Some((target, argv)) => rt.block_on(exec(target, argv)),
            None => usage(),
        },
        Some("get") => match super::transfer::args(&args[1..]) {
            Some((target, remote, local, false)) => rt.block_on(super::transfer::get(target, remote, local)),
            _ => usage_of(super::transfer::GET_USAGE),
        },
        Some("put") => match super::transfer::args(&args[1..]) {
            Some((target, local, remote, force)) => rt.block_on(super::transfer::put(target, local, remote, force)),
            None => usage_of(super::transfer::PUT_USAGE),
        },
        Some("tunnel") => match tunnel::args(&args[1..]) {
            Some(a) => rt.block_on(tunnel::tunnel(a)),
            None => {
                eprintln!("{}", tunnel::USAGE);
                Ok(2)
            }
        },
        _ => usage(),
    };
    match result {
        Ok(code) => code,
        Err(failure) => fail(failure),
    }
}

/// Why a verb ended without the Target's answer: what to print and the reserved exit code.
pub struct Failure {
    code: i32,
    message: String,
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
    eprintln!("boring-remote: {}", failure.message);
    failure.code
}

fn usage() -> Result<i32, Failure> {
    eprintln!("{USAGE}");
    Ok(2)
}

fn usage_of(line: &str) -> Result<i32, Failure> {
    eprintln!("{line}");
    Ok(2)
}

/// `<target> -- <command...>`.
fn exec_args(args: &[String]) -> Option<(&str, Vec<String>)> {
    let sep = args.iter().position(|a| a == "--")?;
    match (&args[..sep], &args[sep + 1..]) {
        ([target], argv) if !argv.is_empty() => Some((target.as_str(), argv.to_vec())),
        _ => None,
    }
}

/// `exec`: run argv on the Target; its stdout and stderr here as they come, its exit code ours.
async fn exec(target: &str, argv: Vec<String>) -> Result<i32, Failure> {
    let mut session = Session::connect(target, ConnType::FILE_TRANSFER).await?;
    let mut msg = Message::new();
    msg.set_boring_headless_run(HeadlessRun {
        argv,
        ..Default::default()
    });
    session.send(&msg).await?;
    loop {
        match session.next().await?.union {
            Some(message::Union::BoringHeadlessOutput(out)) => {
                if out.stderr {
                    let mut e = std::io::stderr();
                    e.write_all(&out.data).ok();
                    e.flush().ok();
                } else {
                    let mut o = std::io::stdout();
                    o.write_all(&out.data).ok();
                    o.flush().ok();
                }
            }
            Some(message::Union::BoringHeadlessExit(exit)) => {
                if !exit.refused.is_empty() {
                    return Err(Failure::new(EXIT_REFUSED, exit.refused));
                }
                return Ok(exit.code);
            }
            _ => {}
        }
    }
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
            return Err(Failure::new(
                EXIT_AUTH,
                format!(
                    "no saved password for {target}. Connect to it once in the Boring Remote app \
                     with \"Remember password\" ticked, then try again."
                ),
            ));
        }
        let key = crate::get_key(false).await;
        let token = LocalConfig::get_option("access_token");
        let ((mut stream, _direct, pk, _kcp, _stream_type), _) =
            Client::start(target, &key, &token, conn_type, headless.clone())
                .await
                .map_err(|e| Failure::new(EXIT_OFFLINE, format!("can't reach {target}: {e}")))?;
        if !stream.is_secured() && crate::client::boring_is_machine_id(target) {
            return Err(Failure::new(EXIT_REFUSED, crate::client::BORING_UNVERIFIED));
        }
        if stream.is_secured()
            && crate::client::boring_is_machine_id(target)
            && !crate::connect_plan::pin_target(target, pk.as_deref())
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

    /// The next message from the Target, answering its keep-alive probes on the way.
    pub async fn next(&mut self) -> Result<Message, Failure> {
        loop {
            let msg = next(&mut self.stream, &self.target).await?;
            match msg.union {
                Some(message::Union::TestDelay(t)) => handle_test_delay(t, &mut self.stream).await,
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
    let code = if err == super::OFF_ERROR || err == super::target::tunnel::LOCAL_ONLY {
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
        lc.initialize(target.to_owned(), conn_type, None, false, None, None, None);
        lc.boring_headless = true;
        Self {
            lc: Arc::new(RwLock::new(lc)),
            said: Default::default(),
        }
    }

    fn said(&self) -> Option<String> {
        self.said.lock().unwrap().take()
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
        *self.said.lock().unwrap() = Some(what);
    }

    fn handle_login_error(&self, err: &str) -> bool {
        *self.said.lock().unwrap() = Some(err.to_owned());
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
