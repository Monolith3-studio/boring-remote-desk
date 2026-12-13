//! What goes into the Command log, and when (1.9.0, ticket 03). The Target's hooks call these: the
//! rebrand patches HEADLESS_LOG_* in connection.rs and ipc.rs, `tunnel::record_refused_tunnel` and
//! `files::log_move`. A line that can't be written goes to the app log instead; a session never
//! fails over its log line.

use std::sync::Mutex;

use base::message_proto::*;
use hbb_common::log;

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
        log::warn!("Command log not written ({controller} {verb} {what}: {result}): {err}");
    }
}

/// A headless login refused with `why` (Headless access off, a wrong password, a lockout...). A
/// screen session's refusals are not headless ones and are not logged here.
pub fn refused(lr: &LoginRequest, why: &str) {
    // A tunnel aimed off this Target is logged where it's caught, with the address it asked for.
    if !lr.boring_headless || why == super::target::tunnel::LOCAL_ONLY {
        return;
    }
    let (verb, what) = match &lr.union {
        Some(login_request::Union::PortForward(pf)) => ("tunnel", format!("{}:{}", pf.host, pf.port)),
        _ => ("login", String::new()),
    };
    write(&controller(lr), verb, &what, &format!("refused: {why}"));
}

/// A headless session's login went through. Only a tunnel has nothing else to log (exec and the
/// moves are logged when they end), so only a tunnel's opening is written.
pub fn opened(lr: &LoginRequest, tunnel_to: &str, authorized: bool) {
    if authorized && matches!(lr.union, Some(login_request::Union::PortForward(_))) {
        write(&controller(lr), "tunnel", tunnel_to, "opened");
    }
}

/// Runs waiting for their HeadlessExit: (session, Controller, command line).
static RUNS: Mutex<Vec<(i32, String, String)>> = Mutex::new(Vec::new());

/// A headless run arrived on `session` (the connection's id); its line is written when it ends.
pub fn exec_started(session: i32, lr: &LoginRequest, run: &HeadlessRun) {
    let mut runs = RUNS.lock().unwrap_or_else(|e| e.into_inner());
    runs.push((session, controller(lr), command_line(&run.argv)));
}

/// `exit` is on its way to the Controller of `session`: one line for that run.
pub fn exec_finished(session: i32, exit: &HeadlessExit) {
    let run = {
        let mut runs = RUNS.lock().unwrap_or_else(|e| e.into_inner());
        let at = runs.iter().position(|(s, ..)| *s == session);
        at.map(|i| runs.remove(i))
    };
    let Some((_, controller, command)) = run else {
        return;
    };
    let result = if !exit.refused.is_empty() {
        format!("refused: {}", exit.refused)
    } else if exit.timed_out {
        format!("timed out, exit {}", exit.code)
    } else {
        format!("exit {}", exit.code)
    };
    write(&controller, "exec", &command, &result);
}

/// argv as a shell would take it back: words with anything unusual in single quotes.
fn command_line(argv: &[String]) -> String {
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
