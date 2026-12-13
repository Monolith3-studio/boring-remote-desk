//! The `boring-remote` command on a Mac (1.9.0, ADR 0006, ticket 10): `~/.local/bin/boring-remote`,
//! a sh script that execs this app's binary in `--headless` mode. `exec` keeps the arguments, stdin,
//! stdout, stderr and exit code the binary's own.
//!
//! The app writes it on every start of its window or its `--server` agent, as the logged-in user: no
//! admin prompt, and an Update (which restarts the agent from the new bundle) or a moved app rewrites
//! it. `~/.local/bin` is where Claude Code's installer puts `claude`, so a Controller that runs Claude
//! usually has it on PATH; if no zsh startup file mentions it, one line goes at the end of `~/.zprofile`.
//! Windows' counterpart is `boring/headless/boring-remote.cmd`, beside the exe (ticket 08).

use std::{
    fs,
    io::{self, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
};

use hbb_common::log;

pub const NAME: &str = "boring-remote";
const BIN_DIR: &str = ".local/bin";
const ZSH_STARTUP: [&str; 4] = [".zshenv", ".zprofile", ".zshrc", ".zlogin"];
const PATH_LINES: &str =
    "# Added by Boring Remote: puts its boring-remote command (~/.local/bin) on PATH.\n\
                          export PATH=\"$HOME/.local/bin:$PATH\"\n";

/// core_main's hook, for every process: only the window (no `--` verb) and the agent (`--server`)
/// write. Never from a copy that won't stay put (a translocated app, a mounted disk image).
pub fn on_start(args: &[String]) {
    let wanted = match args.first() {
        None => true,
        Some(a) => a == "--server" || !a.starts_with("--"),
    };
    if !wanted {
        return;
    }
    let (Ok(exe), Some(home)) = (std::env::current_exe(), std::env::var_os("HOME")) else {
        return;
    };
    let at = exe.to_string_lossy();
    if at.contains("/AppTranslocation/") || at.starts_with("/Volumes/") || home == "/var/root" {
        return;
    }
    if let Err(e) = install(Path::new(&home), &exe) {
        log::warn!("boring-remote command not written: {e}");
    }
}

/// Writes `<home>/.local/bin/boring-remote` for `exe` (only when it differs) and makes sure a new
/// zsh finds it.
fn install(home: &Path, exe: &Path) -> io::Result<()> {
    let dir = home.join(BIN_DIR);
    fs::create_dir_all(&dir)?;
    let path = dir.join(NAME);
    let text = script(&exe.to_string_lossy());
    if fs::read_to_string(&path).ok().as_deref() != Some(text.as_str()) {
        // The window and the agent can start together: each writes its own file, then renames.
        let tmp = dir.join(format!(".{NAME}.{}", std::process::id()));
        fs::write(&tmp, &text)?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))?;
        fs::rename(&tmp, &path)?;
    }
    on_path(home)
}

fn script(exe: &str) -> String {
    let quoted = exe.replace('\'', r"'\''");
    format!(
        "#!/bin/sh\n\
         # boring-remote: Boring Remote's Headless access. The app rewrites this file on every start.\n\
         exec '{quoted}' --headless \"$@\"\n"
    )
}

/// Adds the PATH line to `~/.zprofile` unless a zsh startup file already mentions `.local/bin`.
fn on_path(home: &Path) -> io::Result<()> {
    let mentions = |f: &str| fs::read_to_string(home.join(f)).is_ok_and(|t| t.contains(BIN_DIR));
    if ZSH_STARTUP.iter().any(|f| mentions(f)) {
        return Ok(());
    }
    let profile = home.join(".zprofile");
    let old = fs::read_to_string(&profile).unwrap_or_default();
    let gap = if old.is_empty() || old.ends_with('\n') {
        ""
    } else {
        "\n"
    };
    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&profile)?
        .write_all(format!("{gap}{PATH_LINES}").as_bytes())
}
