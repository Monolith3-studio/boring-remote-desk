//! boring-remote (1.9.0, ADR 0006): Headless access. A Controller runs `--headless <verb>` from a
//! script and a Target with the switch on answers it, with no window on either side.
//!
//! `cli` is the Controller (one function per verb), `target` the Target's handler inside its server
//! connection. Both are wired into upstream files by boring/rebrand.py (HEADLESS_* patches).

pub mod cli;
pub mod command_log;
mod file_errors;
pub mod files;
pub mod record;
pub mod target;
mod transfer;
#[cfg(target_os = "macos")]
pub mod wrapper;

use hbb_common::config::Config;

/// The command a Controller types (the Mac wrapper, the Windows .cmd beside the exe), and the name
/// every message and usage line starts with. Renaming it is this line (and boring-remote.cmd's file
/// name, rebrand.HEADLESS_COMMAND).
pub const COMMAND: &str = "boring-remote";

/// The Target's switch. Default off: upstream's `option2bool` reads an unset `enable-*` option as
/// on, so this one is only ever read by [`enabled`].
pub const OPTION_ENABLE_HEADLESS: &str = "enable-headless";

/// Set in PeerInfo's platform additions when a Target serves a headless session. A Target older
/// than 1.9.0 ignores the login's `boring_headless` and would answer as a plain file transfer.
pub const PEER_FLAG: &str = "boring_headless";

/// The Target's answer to a headless login while the switch is off. The Controller prints it.
pub const OFF_ERROR: &str =
    "Headless access is off on this Target. Turn it on there: Settings > Security > Advanced > Headless access.";

/// The Target's answer to a headless login that is neither a command or file move nor a tunnel.
pub const KIND_ERROR: &str = "Headless access runs commands, moves files and opens tunnels, nothing else.";

/// The Target's answer to a run with nobody logged in: there is no user to run as (never root).
pub const NO_USER_ERROR: &str = "Nobody is logged in on this Target, so there is no user to run the command as. \
     Log a user in (a planned reboot with automatic login does it), then try again.";

/// `exec`'s timeout when none is given (spec: 10 minutes).
pub const DEFAULT_TIMEOUT_SECS: u32 = 600;

/// A verb that reached the Target but failed (a move, a tunnel's local port), as cp would.
pub const EXIT_FAILED: i32 = 1;

/// Exit codes the CLI reserves; anything else from `exec` is the command's own.
pub const EXIT_TIMEOUT: i32 = 124;
pub const EXIT_REFUSED: i32 = 125;
pub const EXIT_AUTH: i32 = 126;
pub const EXIT_OFFLINE: i32 = 127;

pub fn enabled() -> bool {
    Config::get_option(OPTION_ENABLE_HEADLESS) == "Y"
}
