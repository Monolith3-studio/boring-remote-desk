//! The Command log (1.9.0, ADR 0006): a plain text file on the Target with one line per headless
//! session and per Headless access switch change. No screen shows it; a programmer reads it.
//!
//! A line is tab-separated: ISO time (UTC), Controller, verb, what (command, path, port), result.
//! Tabs and line breaks inside a field become spaces, so a line is always one record of 5 fields;
//! other control characters are written escaped.
//! The file rotates at 5 MB, keeping 3 old files (`commands.log.1` newest .. `.3` oldest).
//!
//! Only the server's own user (and on Windows Administrators) can reach the folder, and nothing in
//! it is followed: a link where the folder or the log should be is refused, never written through.
//! A Windows server is SYSTEM writing into ProgramData, where any user may create things.
//!
//! Std only, so its tests run with plain `rustc --test` (boring/headless/test_headless.py).

use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

pub const CAP: u64 = 5 * 1024 * 1024;
pub const KEEP: u32 = 3;

/// Where the Target's Command log lives: Mac `~/Library/Logs/BoringRemote/commands.log` of the
/// user the server runs as (from `HOME`), Windows `%ProgramData%\BoringRemote\commands.log`. Both
/// come from the environment, so a test Target with its own HOME (or ProgramData) has its own log.
pub fn path() -> Option<PathBuf> {
    if cfg!(test) {
        // A unit test that reaches a hook never writes to the real log.
        return Some(std::env::temp_dir().join("boring-command-log-test/commands.log"));
    }
    #[cfg(windows)]
    let dir = PathBuf::from(std::env::var_os("ProgramData")?).join("BoringRemote");
    #[cfg(not(windows))]
    let dir = PathBuf::from(std::env::var_os("HOME")?).join("Library/Logs/BoringRemote");
    Some(dir.join("commands.log"))
}

/// Appends one line to the Command log at [`path`].
pub fn append(controller: &str, verb: &str, what: &str, result: &str) -> io::Result<()> {
    let path = path().ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no home folder"))?;
    let line = line(now(), controller, verb, what, result);
    // One writer at a time: sessions run on their own threads.
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    write(&path, &line, CAP)
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// One record, newline included.
pub fn line(secs: u64, controller: &str, verb: &str, what: &str, result: &str) -> String {
    let fields = [controller, verb, what, result].map(field);
    format!("{}\t{}\n", iso_utc(secs), fields.join("\t"))
}

/// Tabs and line breaks become spaces; any other control character (a terminal escape) is written
/// as `\u{1b}`, so reading the log never runs one.
fn field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\t' | '\n' | '\r' => out.push(' '),
            c if c.is_control() => out.extend(c.escape_unicode()),
            c => out.push(c),
        }
    }
    if out.is_empty() {
        "-".to_owned()
    } else {
        out
    }
}

/// Writes `line` at the end of `path`, rotating first when it would pass `cap` bytes.
pub fn write(path: &Path, line: &str, cap: u64) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        private_dir(dir)?;
    }
    let size = fs::symlink_metadata(path).map(|m| m.len()).unwrap_or(0);
    if size > 0 && size + line.len() as u64 > cap {
        rotate(path)?;
    }
    open(path)?.write_all(line.as_bytes())
}

fn not_followed(what: &Path) -> io::Error {
    io::Error::new(io::ErrorKind::Other, format!("{} is a link, not followed", what.display()))
}

#[cfg(unix)]
fn private_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    if fs::symlink_metadata(dir)?.file_type().is_symlink() {
        return Err(not_followed(dir));
    }
    Ok(())
}

#[cfg(unix)]
fn open(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    #[cfg(target_os = "macos")]
    const O_NOFOLLOW: i32 = 0x0100;
    #[cfg(not(target_os = "macos"))]
    const O_NOFOLLOW: i32 = 0o400000;
    OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW)
        .open(path)
}

#[cfg(windows)]
use win::private_dir;

#[cfg(windows)]
fn open(path: &Path) -> io::Result<fs::File> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .custom_flags(win::FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    if file.metadata()?.file_attributes() & win::FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(not_followed(path));
    }
    Ok(file)
}

/// `log` -> `log.1` -> `log.2` -> `log.3`; the old `log.3` is gone.
fn rotate(path: &Path) -> io::Result<()> {
    let old = |n: u32| {
        let mut p = path.as_os_str().to_owned();
        p.push(format!(".{n}"));
        PathBuf::from(p)
    };
    match fs::remove_file(old(KEEP)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    // remove_file and rename act on a link itself, never on what it points at.
    for n in (1..KEEP).rev() {
        if fs::symlink_metadata(old(n)).is_ok() {
            fs::rename(old(n), old(n + 1))?;
        }
    }
    fs::rename(path, old(1))
}

#[cfg(windows)]
mod win {
    //! The folder, closed: SYSTEM, Administrators and its owner (the server's own user when it isn't
    //! SYSTEM), nothing inherited from ProgramData. One that already exists must be a real folder
    //! owned by one of them; a folder a user made, or a link they put there, would let SYSTEM's
    //! writes, renames and deletes land on files of their choosing.

    use std::{
        ffi::c_void,
        fs, io,
        os::windows::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
            io::{AsRawHandle, RawHandle},
        },
        path::Path,
        ptr::null_mut,
    };

    pub const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const READ_CONTROL: u32 = 0x0002_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    const ERROR_ALREADY_EXISTS: i32 = 183;
    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 4;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
    const SE_DACL_PROTECTED: u16 = 0x1000;
    const TOKEN_QUERY: u32 = 8;
    const TOKEN_USER: i32 = 1;
    const WIN_LOCAL_SYSTEM_SID: i32 = 22;
    const WIN_BUILTIN_ADMINISTRATORS_SID: i32 = 26;
    /// Full control for SYSTEM, Administrators and the owner; protected (`P`): nothing inherited.
    const SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)";

    pub fn private_dir(dir: &Path) -> io::Result<()> {
        if let Some(parent) = dir.parent() {
            fs::create_dir_all(parent)?;
        }
        let ours = Local::sddl(SDDL)?;
        let sa = SecurityAttributes {
            length: std::mem::size_of::<SecurityAttributes>() as u32,
            descriptor: ours.0,
            inherit: 0,
        };
        let wide: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
        if unsafe { CreateDirectoryW(wide.as_ptr(), &sa) } != 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_ALREADY_EXISTS) {
            return Err(err);
        }
        let folder = fs::OpenOptions::new()
            .access_mode(READ_CONTROL | WRITE_DAC)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dir)?;
        let attributes = folder.metadata()?.file_attributes();
        if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 || attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
            return Err(super::not_followed(dir));
        }
        let (mut owner, mut descriptor) = (null_mut(), null_mut());
        let found = unsafe {
            GetSecurityInfo(
                folder.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descriptor,
            )
        };
        if found != 0 {
            return Err(io::Error::from_raw_os_error(found as i32));
        }
        let descriptor = Local(descriptor);
        if !trusted(owner)? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} belongs to another user; not used", dir.display()),
            ));
        }
        let (mut control, mut revision) = (0u16, 0u32);
        if unsafe { GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if control & SE_DACL_PROTECTED != 0 {
            return Ok(());
        }
        // A trusted owner's folder that still inherits ProgramData's access: closed the same way.
        let (mut present, mut dacl, mut defaulted) = (0, null_mut(), 0);
        if unsafe { GetSecurityDescriptorDacl(ours.0, &mut present, &mut dacl, &mut defaulted) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let set = unsafe {
            SetSecurityInfo(
                folder.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null_mut(),
            )
        };
        if set != 0 {
            return Err(io::Error::from_raw_os_error(set as i32));
        }
        Ok(())
    }

    /// SYSTEM, Administrators, or this process's own user.
    fn trusted(owner: *mut c_void) -> io::Result<bool> {
        let well_known = |kind| unsafe { IsWellKnownSid(owner, kind) } != 0;
        if well_known(WIN_LOCAL_SYSTEM_SID) || well_known(WIN_BUILTIN_ADMINISTRATORS_SID) {
            return Ok(true);
        }
        let mut token = null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // TOKEN_USER (a SID pointer and attributes) and the SID it points into.
        let mut buf = [0usize; 64];
        let mut len = 0u32;
        let size = std::mem::size_of_val(&buf) as u32;
        let got = unsafe { GetTokenInformation(token, TOKEN_USER, buf.as_mut_ptr().cast(), size, &mut len) };
        let err = io::Error::last_os_error();
        unsafe { CloseHandle(token) };
        if got == 0 {
            return Err(err);
        }
        Ok(unsafe { EqualSid(owner, buf[0] as *mut c_void) } != 0)
    }

    /// Memory Windows handed out with LocalAlloc.
    struct Local(*mut c_void);

    impl Local {
        fn sddl(sddl: &str) -> io::Result<Self> {
            let wide: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
            let mut descriptor = null_mut();
            let made = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide.as_ptr(),
                    SDDL_REVISION_1,
                    &mut descriptor,
                    null_mut(),
                )
            };
            if made == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(descriptor))
        }
    }

    impl Drop for Local {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0) };
            }
        }
    }

    #[repr(C)]
    struct SecurityAttributes {
        length: u32,
        descriptor: *mut c_void,
        inherit: i32,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl: *const u16,
            revision: u32,
            descriptor: *mut *mut c_void,
            size: *mut u32,
        ) -> i32;
        fn GetSecurityInfo(
            handle: RawHandle,
            object: u32,
            info: u32,
            owner: *mut *mut c_void,
            group: *mut *mut c_void,
            dacl: *mut *mut c_void,
            sacl: *mut *mut c_void,
            descriptor: *mut *mut c_void,
        ) -> u32;
        fn SetSecurityInfo(
            handle: RawHandle,
            object: u32,
            info: u32,
            owner: *mut c_void,
            group: *mut c_void,
            dacl: *mut c_void,
            sacl: *mut c_void,
        ) -> u32;
        fn GetSecurityDescriptorControl(descriptor: *mut c_void, control: *mut u16, revision: *mut u32) -> i32;
        fn GetSecurityDescriptorDacl(
            descriptor: *mut c_void,
            present: *mut i32,
            dacl: *mut *mut c_void,
            defaulted: *mut i32,
        ) -> i32;
        fn IsWellKnownSid(sid: *mut c_void, kind: i32) -> i32;
        fn EqualSid(a: *mut c_void, b: *mut c_void) -> i32;
        fn OpenProcessToken(process: RawHandle, access: u32, token: *mut RawHandle) -> i32;
        fn GetTokenInformation(token: RawHandle, class: i32, info: *mut c_void, len: u32, returned: *mut u32) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateDirectoryW(path: *const u16, attributes: *const SecurityAttributes) -> i32;
        fn LocalFree(memory: *mut c_void) -> *mut c_void;
        fn GetCurrentProcess() -> RawHandle;
        fn CloseHandle(handle: RawHandle) -> i32;
    }
}

/// `2026-12-12T17:05:03Z`.
pub fn iso_utc(secs: u64) -> String {
    let (days, rest) = ((secs / 86_400) as i64, secs % 86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("boring-command-log-{name}-{}", std::process::id()));
        fs::remove_dir_all(&dir).ok();
        dir.join("commands.log")
    }

    #[test]
    fn times_are_iso_utc() {
        assert_eq!(iso_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso_utc(1_765_559_103), "2025-12-12T17:05:03Z");
        assert_eq!(iso_utc(951_868_799), "2000-02-29T23:59:59Z");
    }

    #[test]
    fn a_line_is_five_tab_separated_fields() {
        assert_eq!(
            line(0, "Studio (123456789)", "exec", "sh -c 'a\tb\nc'", "exit 3"),
            "1970-01-01T00:00:00Z\tStudio (123456789)\texec\tsh -c 'a b c'\texit 3\n"
        );
        assert_eq!(line(0, "", "switch", "Headless access", "on").split('\t').nth(1), Some("-"));
    }

    #[test]
    fn control_characters_are_written_escaped() {
        // A command or a claimed name can carry terminal escapes; a reader's `cat` must not run them.
        let said = line(0, "x\u{1b}]0;owned\u{7}", "exec", "echo \u{1b}[2J\u{9b}", "exit 0");
        assert_eq!(said, "1970-01-01T00:00:00Z\tx\\u{1b}]0;owned\\u{7}\texec\techo \\u{1b}[2J\\u{9b}\texit 0\n");
    }

    #[test]
    fn lines_are_appended_in_a_new_folder() {
        let path = temp("append");
        write(&path, "one\n", CAP).unwrap();
        write(&path, "two\n", CAP).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "one\ntwo\n");
        fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn it_rotates_at_the_cap_keeping_three_old_files() {
        let path = temp("rotate");
        let dir = path.parent().unwrap().to_owned();
        // A 10-byte cap and 4-byte lines: two lines fit, the third starts a new file.
        for n in 0..12 {
            write(&path, &format!("{n:>3}\n"), 10).unwrap();
        }
        let read = |name: &str| fs::read_to_string(dir.join(name)).unwrap();
        assert_eq!(read("commands.log"), " 10\n 11\n");
        assert_eq!(read("commands.log.1"), "  8\n  9\n");
        assert_eq!(read("commands.log.2"), "  6\n  7\n");
        assert_eq!(read("commands.log.3"), "  4\n  5\n");
        let mut names: Vec<_> = fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        names.sort();
        assert_eq!(names, ["commands.log", "commands.log.1", "commands.log.2", "commands.log.3"]);
        fs::remove_dir_all(dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn only_its_user_can_read_the_log() {
        use std::os::unix::fs::PermissionsExt;
        let path = temp("private");
        write(&path, "one\n", CAP).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(path.parent().unwrap()), mode(&path)), (0o700, 0o600));
        fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[cfg(unix)]
    #[test]
    fn a_link_in_place_of_the_log_is_never_written_through() {
        let path = temp("link");
        let dir = path.parent().unwrap().to_owned();
        fs::create_dir_all(&dir).unwrap();
        let elsewhere = dir.join("elsewhere");
        fs::write(&elsewhere, "theirs\n").unwrap();
        std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
        assert!(write(&path, "one\n", CAP).is_err());
        assert_eq!(fs::read_to_string(&elsewhere).unwrap(), "theirs\n");
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn the_real_cap_is_5_mb_keeping_3() {
        assert_eq!((CAP, KEEP), (5 * 1024 * 1024, 3));
    }
}
