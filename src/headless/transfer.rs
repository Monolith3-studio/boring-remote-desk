//! The Controller's `get` and `put` (the exchange is in files.rs). Like cp: when the destination is
//! an existing folder the copy goes inside it under its own name; otherwise the destination is the
//! copy. `put` never replaces anything already on the Target without `--force`. With `--json`, one
//! result line on stdout instead of any message: `{"ok", "bytes", "local", "remote", "error"}`.

use std::path::{Path, PathBuf};

use base::{fs, message_proto::*};
use hbb_common::{rendezvous_proto::ConnType, tokio::task::block_in_place};

use super::{
    cli::{Failure, Session},
    files::{self, ALL, STAT, WINDOW},
};

pub const GET_USAGE: &str = "get [--json] <target> <remote path> <local path>";
pub const PUT_USAGE: &str = "put [--json] [--force] <target> <local path> <remote path>";

const JOB: i32 = 1;

/// A get or put's command line.
pub struct Args<'a> {
    target: &'a str,
    from: &'a str,
    to: &'a str,
    force: bool,
    json: bool,
}

/// `[--json] [--force] <target> <from> <to>`, either option anywhere; `--force` only when `force_ok`
/// (put's, never get's).
pub fn args(args: &[String], force_ok: bool) -> Option<Args<'_>> {
    let has = |opt: &str| args.iter().any(|a| a == opt);
    if has("--force") && !force_ok {
        return None;
    }
    let rest: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .filter(|a| !matches!(*a, "--force" | "--json"))
        .collect();
    match rest[..] {
        [target, from, to] => Some(Args {
            target,
            from,
            to,
            force: has("--force"),
            json: has("--json"),
        }),
        _ => None,
    }
}

/// `get <target> <remote> <local>`.
pub async fn get(a: Args<'_>) -> Result<i32, Failure> {
    let mut moved = 0;
    let done = pull(a.target, a.from, a.to, &mut moved).await;
    a.report(done, moved, a.to, a.from)
}

/// `put [--force] <target> <local> <remote>`.
pub async fn put(a: Args<'_>) -> Result<i32, Failure> {
    let mut moved = 0;
    let done = push(a.target, a.from, a.to, a.force, &mut moved).await;
    a.report(done, moved, a.from, a.to)
}

impl Args<'_> {
    /// Without `--json`, the move's own result. With it, that result as one line and its exit code.
    fn report(&self, done: Result<i32, Failure>, bytes: u64, local: &str, remote: &str) -> Result<i32, Failure> {
        if !self.json {
            return done;
        }
        let (code, error) = match done {
            Ok(code) => (code, None),
            Err(failure) => (failure.code, Some(failure.message)),
        };
        let result = serde_json::json!({
            "ok": error.is_none(),
            "bytes": bytes,
            "local": local,
            "remote": remote,
            "error": error,
        });
        println!("{result}");
        Ok(code)
    }
}

/// A file block's size, for the bytes a move reports.
fn block_len(msg: &Message) -> u64 {
    match &msg.union {
        Some(message::Union::FileResponse(fr)) => match &fr.union {
            Some(file_response::Union::Block(b)) => b.data.len() as u64,
            _ => 0,
        },
        _ => 0,
    }
}

fn failed(message: impl Into<String>) -> Failure {
    Failure::new(super::EXIT_FAILED, message)
}

async fn pull(target: &str, remote: &str, local: &str, moved: &mut u64) -> Result<i32, Failure> {
    let mut session = Session::connect(target, ConnType::FILE_TRANSFER).await?;
    session
        .send(&fs::new_send(JOB, fs::JobType::Generic, remote.to_owned(), 0, true))
        .await?;
    let dir = loop {
        if let Some(fr) = response(session.next().await?) {
            match fr.union {
                Some(file_response::Union::Dir(d)) if d.id == JOB => break d,
                Some(file_response::Union::Error(e)) if e.id == JOB => return Err(failed(e.error)),
                _ => {}
            }
        }
    };
    let local = Path::new(local);
    let root = if local.is_dir() {
        let name = files::safe_name(files::base_name(&dir.path))
            .ok_or_else(|| failed(format!("{target} sent {:?}, not a name to copy into {}", dir.path, local.display())))?;
        local.join(name)
    } else {
        local.to_path_buf()
    };
    let mut writer = block_in_place(|| files::Writer::new(&root, &dir.entries)).map_err(failed)?;
    loop {
        let Some(fr) = response(session.next().await?) else {
            continue;
        };
        match fr.union {
            Some(file_response::Union::Block(b)) if b.id == JOB => {
                if let Some(ack) = block_in_place(|| writer.block(&b)).map_err(failed)? {
                    session.send(&ack).await?;
                }
                *moved += b.data.len() as u64;
            }
            Some(file_response::Union::Done(d)) if d.id == JOB => {
                if d.file_num == ALL {
                    return Ok(0);
                }
                block_in_place(|| writer.done(d.file_num)).map_err(failed)?;
            }
            Some(file_response::Union::Error(e)) if e.id == JOB => return Err(failed(e.error)),
            _ => {}
        }
    }
}

async fn push(target: &str, local: &str, remote: &str, force: bool, moved: &mut u64) -> Result<i32, Failure> {
    let from = PathBuf::from(local);
    let mac = cfg!(target_os = "macos");
    let entries = block_in_place(|| files::walk(&from)).map_err(|e| failed(files::explain(local, &e, mac)))?;
    let mut session = Session::connect(target, ConnType::FILE_TRANSFER).await?;
    let mut dest = remote.to_owned();
    let mut there = stat(&mut session, &dest).await?;
    if there.as_ref().is_some_and(|e| !files::is_single_file(e)) {
        let name = std::fs::canonicalize(&from)
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap_or_else(|| files::base_name(local).to_owned());
        dest = format!("{}/{name}", dest.trim_end_matches(['/', '\\']));
        there = stat(&mut session, &dest).await?;
    }
    if there.is_some() && !force {
        return Err(failed(format!(
            "{target}: {dest} is already there. Pass --force to replace it."
        )));
    }
    let total = entries.iter().map(|e| e.size).sum();
    session
        .send(&fs::new_receive(JOB, dest, 0, entries.clone(), total))
        .await?;
    let mut reader = files::Reader::new(JOB, from, entries);
    let (mut sent, mut acked) = (0u32, 0u32);
    while let Some(msg) = block_in_place(|| reader.next()) {
        let msg = msg.map_err(failed)?;
        let block = files::is_block(&msg);
        session.send(&msg).await?;
        if block {
            sent += 1;
            *moved += block_len(&msg);
        }
        while sent.saturating_sub(acked) >= 2 * WINDOW {
            if let Some(n) = put_reply(&mut session).await? {
                acked = n;
            }
        }
    }
    loop {
        if put_reply(&mut session).await?.is_none() {
            return Ok(0);
        }
    }
}

/// The Target's next word on a put: Some(blocks it has) for an ack, None when every file is in place.
async fn put_reply(session: &mut Session) -> Result<Option<u32>, Failure> {
    loop {
        match session.next().await?.union {
            Some(message::Union::FileAction(fa)) => {
                if let Some(file_action::Union::SendConfirm(c)) = fa.union {
                    if c.id == JOB {
                        return Ok(Some(c.offset_blk()));
                    }
                }
            }
            Some(message::Union::FileResponse(fr)) => match fr.union {
                Some(file_response::Union::Done(d)) if d.id == JOB && d.file_num == ALL => return Ok(None),
                Some(file_response::Union::Error(e)) if e.id == JOB => return Err(failed(e.error)),
                _ => {}
            },
            _ => {}
        }
    }
}

/// What's at `path` on the Target: None if nothing.
async fn stat(session: &mut Session, path: &str) -> Result<Option<Vec<FileEntry>>, Failure> {
    let mut msg = Message::new();
    let mut action = FileAction::new();
    action.set_read_dir(ReadDir {
        path: path.to_owned(),
        include_hidden: true,
        ..Default::default()
    });
    msg.set_file_action(action);
    session.send(&msg).await?;
    loop {
        if let Some(fr) = response(session.next().await?) {
            match fr.union {
                Some(file_response::Union::Dir(d)) if d.id == STAT => return Ok(Some(d.entries)),
                Some(file_response::Union::Error(e)) if e.id == STAT => {
                    if files::is_not_found(&e.error) {
                        return Ok(None);
                    }
                    return Err(failed(e.error));
                }
                _ => {}
            }
        }
    }
}

fn response(msg: Message) -> Option<FileResponse> {
    match msg.union {
        Some(message::Union::FileResponse(fr)) => Some(fr),
        _ => None,
    }
}
