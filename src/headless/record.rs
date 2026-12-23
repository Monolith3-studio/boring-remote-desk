//! What goes into the Command log, and when (1.9.0, ticket 03). The Target's hooks call these: the
//! rebrand patches HEADLESS_LOG_* in connection.rs and ipc.rs, a run's own thread (target.rs) and a
//! session's file thread (files.rs). A line that can't be written goes to the app log instead; a
//! session never fails over its log line.

use std::{
    sync::{Mutex, PoisonError},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base::message_proto::*;
use hbb_common::throttled_log;

use super::command_log;

/// Who is on the other end: "<name> (<Machine ID>)", as the Controller sent them in its login.
pub fn controller(lr: &LoginRequest) -> String {
    if lr.my_name.is_empty() {
        lr.my_id.clone()
    } else {
        format!("{} ({})", lr.my_name, lr.my_id)
    }
}

pub fn write(controller: &str, verb: &str, what: &str, result: &str) {
    if let Err(err) = command_log::append(controller, verb, what, result) {
        throttled_log!(Duration::from_secs(60), warn, "Command log not written ({verb} {what}): {err}");
    }
}

/// A headless login refused with `why`. Refused before its password checked out (a wrong password,
/// a lockout, a tunnel aimed off this Target), its name and ID are only what it claims and another
/// costs nothing to send: those lines say so and are capped (see [`claimed`]). The refusals asked
/// after the password (target::refusal) are the Controller's own. A screen session's refusals are
/// not headless ones and are not logged here.
pub fn refused(lr: &LoginRequest, why: &str) {
    if !lr.boring_headless {
        return;
    }
    let (verb, what) = match &lr.union {
        Some(login_request::Union::PortForward(pf)) => ("tunnel", format!("{}:{}", pf.host, pf.port)),
        _ => ("login", String::new()),
    };
    let result = format!("refused: {why}");
    if [super::OFF_ERROR, super::NO_USER_ERROR, super::KIND_ERROR].contains(&why) {
        write(&controller(lr), verb, &what, &result);
    } else {
        claimed(lr, verb, &what, &result);
    }
}

/// Lines a login that hasn't proved itself may write per minute.
const CLAIMED_PER_MINUTE: u32 = 5;

/// This minute's claimed lines, and how many were left out since the last one written.
struct Claimed {
    minute: u64,
    written: u32,
    left_out: u64,
}

static CLAIMED: Mutex<Claimed> = Mutex::new(Claimed {
    minute: 0,
    written: 0,
    left_out: 0,
});

/// A line for a login that hasn't proved itself: its Controller marked `[claimed]`, at most
/// [`CLAIMED_PER_MINUTE`] a minute; the next one written counts the ones left out.
fn claimed(lr: &LoginRequest, verb: &str, what: &str, result: &str) {
    let minute = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() / 60);
    let left_out = {
        let mut c = CLAIMED.lock().unwrap_or_else(PoisonError::into_inner);
        if c.minute != minute {
            (c.minute, c.written) = (minute, 0);
        }
        if c.written == CLAIMED_PER_MINUTE {
            c.left_out += 1;
            return;
        }
        c.written += 1;
        std::mem::take(&mut c.left_out)
    };
    let result = match left_out {
        0 => result.to_owned(),
        n => format!("{result} ({n} more refused before this one not logged)"),
    };
    write(&format!("{} [claimed]", controller(lr)), verb, what, &result);
}

/// A headless session's login went through: a tunnel's opening, or a command and file session's
/// start (its commands and moves are logged as they happen).
pub fn opened(lr: &LoginRequest, tunnel_to: &str, authorized: bool) {
    if !authorized {
        return;
    }
    match lr.union {
        Some(login_request::Union::PortForward(_)) => write(&controller(lr), "tunnel", tunnel_to, "opened"),
        _ => write(&controller(lr), "login", "", "ok"),
    }
}

/// A run started: a line now, so one that never ends is on record too. `ran` is what actually
/// started when it isn't argv as given (a Windows script runs through cmd.exe).
pub fn exec_started(controller: &str, argv: &[String], ran: Option<&str>) {
    let result = ran.map_or_else(|| "started".to_owned(), |ran| format!("started: {ran}"));
    write(controller, "exec", &command_line(argv), &result);
}

/// A run's line, written by its own thread as it ends (target.rs).
/// `stopped`: why the Target stopped it, when it did.
pub fn exec_ended(controller: &str, argv: &[String], exit: &HeadlessExit, stopped: Option<&str>) {
    let result = if !exit.refused.is_empty() {
        format!("refused: {}", exit.refused)
    } else if exit.timed_out {
        format!("timed out, exit {}", exit.code)
    } else if let Some(why) = stopped {
        format!("stopped: {why}, exit {}", exit.code)
    } else {
        format!("exit {}", exit.code)
    };
    write(controller, "exec", &command_line(argv), &result);
}

/// argv as a shell would take it back: words with anything unusual in single quotes.
pub fn command_line(argv: &[String]) -> String {
    let plain = |s: &str| {
        !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "-_./=:,+@%~".contains(c))
    };
    argv.iter()
        .map(|a| if plain(a) { a.clone() } else { format!("'{}'", a.replace('\'', r"'\''")) })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Watches the Headless access switch across one settings write: on drop, a change is logged.
/// Held wherever the server takes new options (rebrand HEADLESS_LOG_SWITCH*), so the Settings
/// switch, `--option` and a config sync all count.
pub struct SwitchWatch(bool);

impl SwitchWatch {
    pub fn new() -> Self {
        Self(super::enabled())
    }
}

impl Drop for SwitchWatch {
    fn drop(&mut self) {
        let on = super::enabled();
        if on != self.0 {
            write("", "switch", "Headless access", if on { "on" } else { "off" });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_line_reads_back_as_typed() {
        let argv = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(command_line(&argv(&["sh", "-c", "exit 3"])), "sh -c 'exit 3'");
        assert_eq!(command_line(&argv(&["ls", "~/Documents", ""])), "ls ~/Documents ''");
        assert_eq!(command_line(&argv(&["echo", "it's"])), r"echo 'it'\''s'");
    }
}
