#!/usr/bin/env python3
"""Builds the Desk app binary the headless harness drives and prints its path: build-bin.sh for a
machine with no bash/rsync (the Windows build PC, ticket 08). Same steps, same test-build patches.

The checkout is copied to $CARGO_TARGET_DIR/boring-headless/<checkout name>/stage, rebranded and
patched there, then synced into .../src by content, so unchanged files keep their mtime and cargo
rebuilds only what moved. No Flutter (core_main's --server and --headless need none).

Test build only, beyond build-bin.sh: BORING_HEADLESS_TEST_CONFIG set gives the process that config
folder (a Windows Target runs as SYSTEM, whose own config folder is outside the build tree);
BORING_HEADLESS_TEST_NO_USER set makes a Windows Target see nobody logged in at the console; and the
Target never runs `taskkill` on a privacy-mode broker it doesn't own.
"""
import filecmp
import os
import pathlib
import re
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
TEST_APP_NAME = "BoringRemoteHeadlessTest"
KEEP = {"src/version.rs", "target"}


def once(path, old, new):
    text = path.read_text(errors="surrogateescape")
    if text.count(old) != 1:
        sys.exit(f"build_bin: {old!r} not found once in {path}")
    path.write_text(text.replace(old, new), errors="surrogateescape")


def patch_test_build(root):
    cfg = root / "libs/hbb_common/src/config.rs"
    text, n = re.subn(r'(pub static ref APP_NAME: RwLock<String> = RwLock::new\(")[^"]*(")',
                      lambda m: m.group(1) + TEST_APP_NAME + m.group(2), cfg.read_text())
    if n != 1:
        sys.exit(f"build_bin: APP_NAME not found once in {cfg}")
    cfg.write_text(text)
    once(cfg, "    pub fn path<P: AsRef<Path>>(p: P) -> PathBuf {\n",
         "    pub fn path<P: AsRef<Path>>(p: P) -> PathBuf {\n"
         '        if let Some(dir) = std::env::var_os("BORING_HEADLESS_TEST_CONFIG") {\n'
         "            return PathBuf::from(dir).join(p);\n"
         "        }\n")
    hosted = 0
    for p in [*(root / "src").rglob("*.rs"), *(root / "libs").rglob("*.rs")]:
        t = p.read_text(errors="surrogateescape")
        if "rs.theboringremote.com" in t:
            p.write_text(t.replace("rs.theboringremote.com", "hosted.boring-headless-test.invalid"),
                         errors="surrogateescape")
            hosted += 1
    if not hosted:
        sys.exit("build_bin: the Hosted servers' name wasn't found to redirect")
    once(root / "src/headless/cli.rs", "lc.boring_headless = true;",
         'lc.boring_headless = std::env::var_os("BORING_HEADLESS_TEST_SCREEN").is_none();')
    once(root / "src/server.rs", "        crate::platform::try_kill_broker();\n", "")
    # Windows: BORING_HEADLESS_TEST_NO_USER set makes the Target see nobody at the console.
    once(root / "src/headless/target/as_user.rs", "pub fn console_user() -> Option<User> {\n",
         "pub fn console_user() -> Option<User> {\n"
         '    if std::env::var_os("BORING_HEADLESS_TEST_NO_USER").is_some() {\n'
         "        return None;\n"
         "    }\n")


def copy_tree(src, dst, rel=""):
    """dst becomes a copy of src (minus .git, the top-level target and build.rs's src/version.rs);
    a file whose bytes are unchanged is left alone, mtime and all."""
    dst.mkdir(parents=True, exist_ok=True)
    names = {p.name for p in src.iterdir() if p.name != ".git" and not (not rel and p.name == "target")}
    for old in dst.iterdir():
        if old.name not in names and f"{rel}{old.name}" not in KEEP:
            shutil.rmtree(old) if old.is_dir() and not old.is_symlink() else old.unlink()
    for name in names:
        s, d = src / name, dst / name
        if s.is_dir():
            if d.exists() and not d.is_dir():
                d.unlink()
            copy_tree(s, d, f"{rel}{name}/")
        elif not (d.is_file() and filecmp.cmp(s, d, shallow=False)):
            if d.is_dir():
                shutil.rmtree(d)
            shutil.copy2(s, d)


def main():
    target_dir = pathlib.Path(os.environ.get("CARGO_TARGET_DIR") or ROOT / "target")
    os.environ["CARGO_TARGET_DIR"] = str(target_dir)
    work = target_dir / "boring-headless" / ROOT.name
    stage, src = work / "stage", work / "src"
    if stage.exists():
        shutil.rmtree(stage)
    copy_tree(ROOT, stage)
    subprocess.run([sys.executable, str(stage / "boring/rebrand.py"), str(stage)], check=True,
                   stdout=subprocess.DEVNULL)
    patch_test_build(stage)
    copy_tree(stage, src)
    env = {**os.environ, "CARGO_PROFILE_DEV_DEBUG": os.environ.get("CARGO_PROFILE_DEV_DEBUG", "0"),
           "CARGO_INCREMENTAL": os.environ.get("CARGO_INCREMENTAL", "0")}
    subprocess.run(["cargo", "build", "--quiet", "--bin", "rustdesk"], cwd=src, env=env, check=True,
                   stdout=sys.stderr)
    print(target_dir / "debug" / ("rustdesk.exe" if os.name == "nt" else "rustdesk"))


if __name__ == "__main__":
    main()
