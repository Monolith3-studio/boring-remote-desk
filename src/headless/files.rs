//! get/put over a headless session, both ends, on upstream's file-transfer messages. The Target
//! side runs in the server process itself, never the connection manager: a headless session starts
//! none (no window on the Target). The exchange is a smaller dialect than a screen session's file
//! transfer (no digests, no resume), with credit-based flow control so a big folder never queues in
//! memory faster than the link drains it:
//!
//! - stat: `ReadDir{path}` -> `Dir{id: STAT, path, entries one level}` (a file lists as one File
//!   entry with an empty name) or `Error{id: STAT}` ending in `file_errors::NOT_FOUND` when it isn't there.
//! - get: `Send{id, path}` -> `Dir{id, resolved path, every folder and file under it}`, then per file
//!   `Block`s and `Done{file_num}`, then `Done{-1}`.
//! - put: `Receive{id, path, files}`, then per file `Block`s and `Done{file_num}`, then `Done{-1}`;
//!   the Target answers `Done{-1}` once every file is in place.
//!
//! The side receiving blocks answers every [`WINDOW`] of them with `SendConfirm{offset_blk: count}`;
//! the sender stays at most two windows ahead. Any failure is `Error{id}` and ends the move.

use std::{
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::mpsc,
};

use base::{fs, message_proto::*};

pub use super::file_errors::{explain, is_not_found};

pub const BLOCK: usize = 64 * 1024;
pub const WINDOW: u32 = 64;
/// The id a stat answer carries (ReadDir has none of its own).
pub const STAT: i32 = -1;
/// `Done{file_num: ALL}`: the whole move, not one file.
pub const ALL: i32 = -1;

pub const ON_MAC: bool = cfg!(target_os = "macos");

/// A remote path on the Target: `~`, `~/...` and a relative path are from `home`, the logged-in
/// user's (the server's own folder means nothing to a Controller).
pub fn on_target(path: &str, home: &Path) -> PathBuf {
    if path == "~" {
        return home.to_path_buf();
    }
    home.join(path.strip_prefix("~/").or_else(|| path.strip_prefix("~\\")).unwrap_or(path))
}

pub fn is_single_file(entries: &[FileEntry]) -> bool {
    matches!(entries, [e] if e.name.is_empty() && is_file(e))
}

fn is_file(e: &FileEntry) -> bool {
    e.entry_type.enum_value() == Ok(FileType::File)
}

/// The last part of a path from either OS.
pub fn base_name(path: &str) -> &str {
    path.trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
}

/// `name` if it is one plain file or folder name a Controller may put under its own folder: what a
/// Target sends as its path's last part is never trusted to stay there (`..`, `C:`).
pub fn safe_name(name: &str) -> Option<&str> {
    let plain = !matches!(name, "" | ".") && !name.contains(['/', '\\']);
    (plain && fs::validate_file_name_no_traversal(name).is_ok()).then_some(name)
}

/// Everything a move of `root` carries: a file is one entry with an empty name; a folder is every
/// folder (so empty ones arrive too) and file under it, named relative to it with `/`. Links are
/// left out, not followed.
pub fn walk(root: &Path) -> std::io::Result<Vec<FileEntry>> {
    let meta = std::fs::metadata(root)?;
    if !meta.is_dir() {
        return Ok(vec![entry(String::new(), FileType::File, meta.len())]);
    }
    let mut entries = Vec::new();
    walk_into(root, "", &mut entries)?;
    Ok(entries)
}

fn walk_into(dir: &Path, prefix: &str, entries: &mut Vec<FileEntry>) -> std::io::Result<()> {
    for item in std::fs::read_dir(dir)? {
        let item = item?;
        let kind = item.file_type()?;
        let name = format!("{prefix}{}", item.file_name().to_string_lossy());
        if kind.is_dir() {
            entries.push(entry(name.clone(), FileType::Dir, 0));
            walk_into(&item.path(), &format!("{name}/"), entries)?;
        } else if kind.is_file() {
            entries.push(entry(name, FileType::File, item.metadata()?.len()));
        }
    }
    Ok(())
}

fn entry(name: String, kind: FileType, size: u64) -> FileEntry {
    FileEntry {
        name,
        entry_type: kind.into(),
        size,
        ..Default::default()
    }
}

/// One level of `path`, for a Controller's "is it there, and is it a folder".
fn stat(path: &Path) -> std::io::Result<Vec<FileEntry>> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_dir() {
        return Ok(vec![entry(String::new(), FileType::File, meta.len())]);
    }
    std::fs::read_dir(path)?
        .map(|item| {
            let item = item?;
            let kind = if item.file_type()?.is_dir() { FileType::Dir } else { FileType::File };
            Ok(entry(item.file_name().to_string_lossy().into_owned(), kind, 0))
        })
        .collect()
}

pub fn ack(id: i32, file_num: i32, received: u32) -> Message {
    let mut confirm = FileTransferSendConfirmRequest {
        id,
        file_num,
        ..Default::default()
    };
    confirm.set_offset_blk(received);
    fs::new_send_confirm(confirm)
}

/// The sending end: a move's Block and Done messages in order, ending with `Done{ALL}`.
pub struct Reader {
    id: i32,
    root: PathBuf,
    entries: Vec<FileEntry>,
    next: usize,
    open: Option<File>,
    buf: Vec<u8>,
    pub bytes: u64,
    finished: bool,
}

impl Reader {
    pub fn new(id: i32, root: PathBuf, entries: Vec<FileEntry>) -> Self {
        Self {
            id,
            root,
            entries,
            next: 0,
            open: None,
            buf: vec![0; BLOCK],
            bytes: 0,
            finished: false,
        }
    }

    /// The next message to send, or None after `Done{ALL}`.
    pub fn next(&mut self) -> Option<Result<Message, String>> {
        while let Some(e) = self.entries.get(self.next) {
            if !is_file(e) {
                self.next += 1;
                continue;
            }
            let path = join(&self.root, &e.name);
            let file_num = self.next as i32;
            let file = match self.open.as_mut() {
                Some(file) => file,
                None => match File::open(&path) {
                    Ok(file) => self.open.insert(file),
                    Err(err) => return Some(Err(explain(&shown(&path), &err, ON_MAC))),
                },
            };
            return Some(match file.read(&mut self.buf) {
                Ok(0) => {
                    self.open = None;
                    self.next += 1;
                    Ok(fs::new_done(self.id, file_num))
                }
                Ok(n) => {
                    self.bytes += n as u64;
                    Ok(fs::new_block(FileTransferBlock {
                        id: self.id,
                        file_num,
                        data: self.buf[..n].to_vec().into(),
                        ..Default::default()
                    }))
                }
                Err(err) => Err(explain(&shown(&path), &err, ON_MAC)),
            });
        }
        if self.finished {
            return None;
        }
        self.finished = true;
        Some(Ok(fs::new_done(self.id, ALL)))
    }
}

pub fn is_block(msg: &Message) -> bool {
    matches!(&msg.union, Some(message::Union::FileResponse(fr))
        if matches!(fr.union, Some(file_response::Union::Block(_))))
}

/// The receiving end: folders made up front, each file written beside its final name and renamed
/// into place when it's complete (an overwrite never leaves half a file). A move that stops part
/// way leaves no partial file behind.
pub struct Writer {
    dests: Vec<PathBuf>,
    open: Option<(i32, File, PathBuf)>,
    pub bytes: u64,
    received: u32,
}

impl Writer {
    pub fn new(root: &Path, entries: &[FileEntry]) -> Result<Self, String> {
        let made = |path: &Path, r: std::io::Result<()>| r.map_err(|e| explain(&shown(path), &e, ON_MAC));
        if !is_single_file(entries) {
            made(root, std::fs::create_dir_all(root))?;
        }
        let mut dests = Vec::with_capacity(entries.len());
        for e in entries {
            let dest = if e.name.is_empty() {
                root.to_path_buf()
            } else {
                fs::join_validated_path(&root.to_path_buf(), &e.name).map_err(|err| err.to_string())?
            };
            if is_file(e) {
                if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
                    made(parent, std::fs::create_dir_all(parent))?;
                }
            } else {
                made(&dest, std::fs::create_dir_all(&dest))?;
            }
            dests.push(dest);
        }
        Ok(Self {
            dests,
            open: None,
            bytes: 0,
            received: 0,
        })
    }

    /// Writes one block; an ack to send back when a window is full.
    pub fn block(&mut self, b: &FileTransferBlock) -> Result<Option<Message>, String> {
        if self.open.as_ref().map(|o| o.0) != Some(b.file_num) {
            self.drop_part();
            let dest = self.dest(b.file_num)?;
            let part = part_path(&dest);
            let file = File::create(&part).map_err(|e| explain(&shown(&dest), &e, ON_MAC))?;
            self.open = Some((b.file_num, file, part));
        }
        if let Some((_, file, part)) = self.open.as_mut() {
            file.write_all(&b.data).map_err(|e| explain(&shown(part), &e, ON_MAC))?;
        }
        self.bytes += b.data.len() as u64;
        self.received += 1;
        Ok((self.received % WINDOW == 0).then(|| ack(b.id, b.file_num, self.received)))
    }

    /// File `file_num` is all here: into place under its own name.
    pub fn done(&mut self, file_num: i32) -> Result<(), String> {
        let dest = self.dest(file_num)?;
        let part = match self.open.take() {
            Some((n, file, part)) if n == file_num => {
                file.sync_all().map_err(|e| explain(&shown(&dest), &e, ON_MAC))?;
                part
            }
            other => {
                // An empty file has no blocks.
                self.open = other;
                self.drop_part();
                let part = part_path(&dest);
                File::create(&part).map_err(|e| explain(&shown(&dest), &e, ON_MAC))?;
                part
            }
        };
        std::fs::rename(&part, &dest).map_err(|e| {
            std::fs::remove_file(&part).ok();
            explain(&shown(&dest), &e, ON_MAC)
        })
    }

    fn dest(&self, file_num: i32) -> Result<PathBuf, String> {
        usize::try_from(file_num)
            .ok()
            .and_then(|n| self.dests.get(n))
            .cloned()
            .ok_or_else(|| format!("no file {file_num} in this move"))
    }

    fn drop_part(&mut self) {
        if let Some((_, _, part)) = self.open.take() {
            std::fs::remove_file(part).ok();
        }
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.drop_part();
    }
}

fn part_path(dest: &Path) -> PathBuf {
    let mut name = dest.as_os_str().to_owned();
    name.push(".boring-part");
    PathBuf::from(name)
}

fn shown(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn join(root: &Path, name: &str) -> PathBuf {
    if name.is_empty() {
        root.to_path_buf()
    } else {
        root.join(name)
    }
}

/// The Target's end, one per headless session: file messages go to a thread of their own, in
/// order, so disk work never holds up the connection. It ends with the connection.
#[derive(Default)]
pub struct Mover {
    tx: Option<mpsc::Sender<Message>>,
}

impl Mover {
    /// `controller` names who asked, for the Command log; `send` reaches that Controller.
    pub fn take(&mut self, msg: Message, controller: String, send: impl FnMut(Message) + Send + 'static) {
        let tx = self.tx.get_or_insert_with(|| {
            let (tx, rx) = mpsc::channel();
            let worker = Worker {
                rx,
                send: Box::new(send),
                controller,
                home: PathBuf::new(),
            };
            std::thread::spawn(move || worker.start());
            tx
        });
        tx.send(msg).ok();
    }
}

struct Worker {
    rx: mpsc::Receiver<Message>,
    send: Box<dyn FnMut(Message) + Send>,
    controller: String,
    /// The logged-in user's home folder, `~`.
    home: PathBuf,
}

impl Worker {
    /// Moves files as the logged-in user: a Mac's server already is that user. A Windows one acts
    /// as the console user on this thread (target/as_user.rs), never as SYSTEM: with nobody logged
    /// in every move is refused.
    fn start(mut self) {
        #[cfg(windows)]
        let _acting = match super::target::as_user::console_user()
            .ok_or_else(|| super::NO_USER_ERROR.to_owned())
            .and_then(|user| super::target::as_user::act_as(&user).map_err(|e| e.to_string()))
        {
            Ok(acting) => {
                self.home = acting.home.clone();
                acting
            }
            Err(why) => return self.refuse(&why),
        };
        // A login with nobody logged in is refused (target::refusal); this never moves as root.
        #[cfg(not(windows))]
        match super::target::logged_in_user() {
            Some(_) => self.home = hbb_common::config::Config::get_home(),
            None => return self.refuse(super::NO_USER_ERROR),
        }
        self.run();
    }

    /// Answers every move with `why`, as a failed one.
    fn refuse(mut self, why: &str) {
        while let Ok(msg) = self.rx.recv() {
            let Some(message::Union::FileAction(fa)) = msg.union else {
                continue;
            };
            match fa.union {
                Some(file_action::Union::ReadDir(_)) => (self.send)(fs::new_error(STAT, why, -1)),
                Some(file_action::Union::Send(s)) => {
                    let path = PathBuf::from(&s.path);
                    self.finish("get", s.id, &path, 0, Err(why.to_owned()));
                }
                Some(file_action::Union::Receive(r)) => {
                    let path = PathBuf::from(&r.path);
                    self.finish("put", r.id, &path, 0, Err(why.to_owned()));
                }
                _ => {}
            }
        }
    }

    fn run(mut self) {
        while let Ok(msg) = self.rx.recv() {
            let Some(message::Union::FileAction(fa)) = msg.union else {
                continue;
            };
            match fa.union {
                Some(file_action::Union::ReadDir(rd)) => {
                    let path = on_target(&rd.path, &self.home);
                    let (answer, said) = match stat(&path) {
                        Ok(entries) => {
                            let answer = format!("ok, {} entries", entries.len());
                            (answer, fs::new_dir(STAT, shown(&path), entries))
                        }
                        Err(err) => {
                            let why = explain(&shown(&path), &err, ON_MAC);
                            (format!("failed: {why}"), fs::new_error(STAT, why, -1))
                        }
                    };
                    (self.send)(said);
                    self.log("list", &path, answer);
                }
                Some(file_action::Union::Send(s)) => self.get(s.id, &s.path),
                Some(file_action::Union::Receive(r)) => self.put(r),
                _ => {}
            }
        }
    }

    fn get(&mut self, id: i32, path: &str) {
        let root = on_target(path, &self.home);
        let mut bytes = 0;
        let result = self.send_tree(id, &root, &mut bytes);
        self.finish("get", id, &root, bytes, result);
    }

    fn send_tree(&mut self, id: i32, root: &Path, bytes: &mut u64) -> Result<(), String> {
        let entries = walk(root).map_err(|e| explain(&shown(root), &e, ON_MAC))?;
        (self.send)(fs::new_dir(id, shown(root), entries.clone()));
        let mut reader = Reader::new(id, root.to_path_buf(), entries);
        let (mut sent, mut acked) = (0u32, 0u32);
        while let Some(msg) = reader.next() {
            let msg = msg?;
            *bytes = reader.bytes;
            let block = is_block(&msg);
            (self.send)(msg);
            if block {
                sent += 1;
            }
            while sent.saturating_sub(acked) >= 2 * WINDOW {
                acked = self.wait_ack(id)?;
            }
        }
        Ok(())
    }

    fn wait_ack(&mut self, id: i32) -> Result<u32, String> {
        loop {
            let msg = self.rx.recv().map_err(|_| "the Controller went away".to_owned())?;
            if let Some(message::Union::FileAction(fa)) = msg.union {
                match fa.union {
                    Some(file_action::Union::SendConfirm(c)) if c.id == id => return Ok(c.offset_blk()),
                    Some(file_action::Union::Cancel(c)) if c.id == id => return Err("cancelled".to_owned()),
                    _ => {}
                }
            }
        }
    }

    fn put(&mut self, r: FileTransferReceiveRequest) {
        let root = on_target(&r.path, &self.home);
        let mut bytes = 0;
        let result = self.receive_tree(&r, &root, &mut bytes);
        self.finish("put", r.id, &root, bytes, result);
    }

    fn receive_tree(&mut self, r: &FileTransferReceiveRequest, root: &Path, bytes: &mut u64) -> Result<(), String> {
        let mut writer = Writer::new(root, &r.files)?;
        loop {
            let msg = self.rx.recv().map_err(|_| "the Controller went away".to_owned())?;
            match msg.union {
                Some(message::Union::FileResponse(fr)) => match fr.union {
                    Some(file_response::Union::Block(b)) if b.id == r.id => {
                        if let Some(ack) = writer.block(&b)? {
                            (self.send)(ack);
                        }
                        *bytes = writer.bytes;
                    }
                    Some(file_response::Union::Done(d)) if d.id == r.id => {
                        if d.file_num == ALL {
                            (self.send)(fs::new_done(r.id, ALL));
                            return Ok(());
                        }
                        writer.done(d.file_num)?;
                    }
                    _ => {}
                },
                Some(message::Union::FileAction(fa)) => {
                    if let Some(file_action::Union::Cancel(c)) = fa.union {
                        if c.id == r.id {
                            return Err("cancelled".to_owned());
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn finish(&mut self, verb: &'static str, id: i32, root: &Path, bytes: u64, result: Result<(), String>) {
        let said = match result {
            Ok(()) => "ok".to_owned(),
            Err(why) => {
                (self.send)(fs::new_error(id, &why, -1));
                format!("failed: {why}")
            }
        };
        self.log(verb, root, format!("{said}, {bytes} bytes"));
    }

    /// The Command log's line for one move or listing (ticket 03).
    fn log(&self, verb: &'static str, path: &Path, result: String) {
        let (controller, path) = (self.controller.clone(), shown(path));
        let write = move || super::record::write(&controller, verb, &path, &result);
        // As the server itself: a Windows move's thread is the user, who can't write the log.
        #[cfg(windows)]
        super::target::as_user::as_server(write);
        #[cfg(not(windows))]
        write();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_the_target_sends_never_leaves_the_local_folder() {
        for path in ["", "/", ".", "..", "/Users/j/..", "C:\\x\\.."] {
            assert_eq!(safe_name(base_name(path)), None, "{path:?}");
        }
        assert_eq!(safe_name(base_name("/Users/j/Deck/")), Some("Deck"));
        assert_eq!(safe_name(base_name("C:\\Users\\j\\deck.pro")), Some("deck.pro"));
    }
}
