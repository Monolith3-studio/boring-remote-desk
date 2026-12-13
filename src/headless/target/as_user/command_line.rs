//! What a Windows run starts, from its argv: the program the user would get by typing its name, and
//! the one command line CreateProcess takes. Std only, so its tests run with plain `rustc --test`
//! (boring/headless/test_headless_windows.py) on any machine.

use std::{
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
};

/// What can be started: a program, or a script cmd.exe runs.
const RUNNABLE: [&str; 4] = ["exe", "com", "cmd", "bat"];

/// `program` as the user would start it by name: the first match on their PATH, trying each
/// [`RUNNABLE`] extension when it has none of them. A path is taken as given (relative to `home`).
pub fn find(program: &str, path: Option<OsString>, home: Option<&Path>) -> Option<PathBuf> {
    if program.contains(['\\', '/', ':']) {
        let base = match home {
            Some(home) if Path::new(program).is_relative() => home.join(program),
            _ => PathBuf::from(program),
        };
        return tries(base).into_iter().find(|p| p.is_file());
    }
    std::env::split_paths(&path?)
        .flat_map(|dir| tries(dir.join(program)))
        .find(|p| p.is_file())
}

fn tries(base: PathBuf) -> Vec<PathBuf> {
    let runnable = base
        .extension()
        .is_some_and(|e| RUNNABLE.iter().any(|r| e.eq_ignore_ascii_case(r)));
    if runnable {
        return vec![base];
    }
    RUNNABLE
        .iter()
        .map(|ext| {
            let mut p = base.clone().into_os_string();
            p.push(".");
            p.push(ext);
            PathBuf::from(p)
        })
        .collect()
}

/// (application, command line) for CreateProcess. A .cmd or .bat goes through `comspec` (cmd.exe).
pub fn command_line(exe: &Path, args: &[String], comspec: Option<OsString>) -> (OsString, OsString) {
    let mut line = OsString::new();
    quote(&mut line, exe.as_os_str());
    for arg in args {
        line.push(" ");
        quote(&mut line, arg.as_ref());
    }
    let script = exe
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("cmd") || e.eq_ignore_ascii_case("bat"));
    if !script {
        return (exe.into(), line);
    }
    let cmd = comspec.unwrap_or_else(|| "C:\\Windows\\System32\\cmd.exe".into());
    let mut outer = OsString::new();
    quote(&mut outer, &cmd);
    outer.push(" /d /s /c \"");
    outer.push(&line);
    outer.push("\"");
    (cmd, outer)
}

/// One argument, written so the C runtime splits the line back into the same argv.
fn quote(line: &mut OsString, arg: &OsStr) {
    let text = arg.to_string_lossy();
    if !(text.is_empty() || text.contains([' ', '\t', '"'])) {
        line.push(arg);
        return;
    }
    let mut out = String::from("\"");
    let mut backslashes = 0;
    for c in text.chars() {
        if c == '\\' {
            backslashes += 1;
        } else {
            if c == '"' {
                out.extend(std::iter::repeat('\\').take(backslashes + 1));
            }
            backslashes = 0;
        }
        out.push(c);
    }
    out.extend(std::iter::repeat('\\').take(backslashes));
    out.push('"');
    line.push(out);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn split(exe: &str, args: &[&str]) -> (String, String) {
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        let (app, line) = command_line(Path::new(exe), &args, Some("C:\\Windows\\System32\\cmd.exe".into()));
        (app.to_string_lossy().into_owned(), line.to_string_lossy().into_owned())
    }

    #[test]
    fn arguments_come_back_as_the_c_runtime_splits_them() {
        let (app, line) = split("C:\\bin\\a.exe", &["x", "two words", "", "say \"hi\"", "end\\"]);
        assert_eq!(app, "C:\\bin\\a.exe");
        assert_eq!(line, r#"C:\bin\a.exe x "two words" "" "say \"hi\"" end\"#);
        let (_, line) = split("C:\\Program Files\\a.exe", &["C:\\dir with space\\"]);
        assert_eq!(line, r#""C:\Program Files\a.exe" "C:\dir with space\\""#);
    }

    #[test]
    fn a_script_runs_through_cmd() {
        let (app, line) = split("C:\\npm\\claude.CMD", &["-p", "do it"]);
        assert_eq!(app, "C:\\Windows\\System32\\cmd.exe");
        assert_eq!(line, r#"C:\Windows\System32\cmd.exe /d /s /c "C:\npm\claude.CMD -p "do it"""#);
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("headless-find-{}-{name}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_bare_name_is_found_on_path_with_a_runnable_extension() {
        let (a, b) = (scratch("a"), scratch("b"));
        std::fs::write(a.join("tool.txt"), "").unwrap(); // not runnable: skipped
        std::fs::write(b.join("tool.cmd"), "").unwrap();
        std::fs::write(b.join("tool.exe"), "").unwrap();
        let path = std::env::join_paths([&a, &b]).ok();
        assert_eq!(find("tool", path.clone(), None), Some(b.join("tool.exe")));
        assert_eq!(find("tool.cmd", path.clone(), None), Some(b.join("tool.cmd")));
        assert_eq!(find("nothing", path, None), None);
        std::fs::remove_dir_all(a).ok();
        std::fs::remove_dir_all(b).ok();
    }

    #[test]
    fn a_path_is_taken_as_given_and_relative_to_home() {
        let home = scratch("home");
        std::fs::create_dir_all(home.join("bin")).unwrap();
        std::fs::write(home.join("bin/go.exe"), "").unwrap();
        assert_eq!(find("bin/go", None, Some(&home)), Some(home.join("bin/go.exe")));
        let abs = home.join("bin/go.exe");
        assert_eq!(find(abs.to_str().unwrap(), None, None), Some(abs));
        std::fs::remove_dir_all(home).ok();
    }
}
