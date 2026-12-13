//! The Controller's `get` and `put` (the exchange is in files.rs). Like cp: when the destination is
//! an existing folder the copy goes inside it under its own name; otherwise the destination is the
//! copy. `put` never replaces anything already on the Target without `--force`.

use std::path::{Path, PathBuf};

use base::{fs, message_proto::*};
use hbb_common::{rendezvous_proto::ConnType, tokio::task::block_in_place};

use super::{
    cli::{Failure, Session},
    files::{self, ALL, STAT, WINDOW},
};

pub const GET_USAGE: &str = "usage: boring-remote get <target> <remote path> <local path>";
pub const PUT_USAGE: &str = "usage: boring-remote put [--force] <target> <local path> <remote path>";

/// Why a move failed, after the Target was reached: 1, as cp would.
const FAILED: i32 = 1;
const JOB: i32 = 1;

/// `[--force] <target> <from> <to>` (`--force` anywhere).
pub fn args(args: &[String]) -> Option<(&str, &str, &str, bool)> {
    let force = args.iter().any(|a| a == "--force");
    let rest: Vec<&str> = args.iter().map(String::as_str).filter(|a| *a != "--force").collect();
    match rest[..] {
        [target, from, to] => Some((target, from, to, force)),
        _ => None,
    }
}

fn failed(message: impl Into<String>) -> Failure {
    Failure::new(FAILED, message)
}

pub async fn get(target: &str, remote: &str, local: &str) -> Result<i32, Failure> {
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
        local.join(files::base_name(&dir.path))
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

pub async fn put(target: &str, local: &str, remote: &str, force: bool) -> Result<i32, Failure> {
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
