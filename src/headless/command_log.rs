//! The Command log (1.9.0, ADR 0006): a plain text file on the Target with one line per headless
//! session and per Headless access switch change. No screen shows it; a programmer reads it.
//!
//! A line is tab-separated: ISO time (UTC), Controller, verb, what (command, path, port), result.
//! Tabs and line breaks inside a field become spaces, so a line is always one record of 5 fields.
//! The file rotates at 5 MB, keeping 3 old files (`commands.log.1` newest .. `.3` oldest).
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

fn field(s: &str) -> String {
    let s: String = s.chars().map(|c| if matches!(c, '\t' | '\n' | '\r') { ' ' } else { c }).collect();
    if s.is_empty() {
        "-".to_owned()
    } else {
        s
    }
}

/// Writes `line` at the end of `path`, rotating first when it would pass `cap` bytes.
pub fn write(path: &Path, line: &str, cap: u64) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    if size > 0 && size + line.len() as u64 > cap {
        rotate(path)?;
    }
    OpenOptions::new().create(true).append(true).open(path)?.write_all(line.as_bytes())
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
    for n in (1..KEEP).rev() {
        if old(n).exists() {
            fs::rename(old(n), old(n + 1))?;
        }
    }
    fs::rename(path, old(1))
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

    #[test]
    fn the_real_cap_is_5_mb_keeping_3() {
        assert_eq!((CAP, KEEP), (5 * 1024 * 1024, 3));
    }
}
