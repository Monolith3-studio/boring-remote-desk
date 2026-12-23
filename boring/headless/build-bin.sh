#!/usr/bin/env bash
# Builds the Desk app binary the headless harness drives and prints its path.
#
# The rebrand never touches this checkout: the tree is copied, rebranded and built under
# $CARGO_TARGET_DIR/boring-headless/<checkout name>/, one copy per checkout so worktrees sharing a
# target dir don't build each other's code. No Flutter (core_main's --server and --headless need
# none). The copy's app name is changed so the test Target never shares IPC sockets or config with
# a Boring Remote installed on this Mac. Unchanged files keep their mtime, so cargo rebuilds only
# what moved.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
: "${CARGO_TARGET_DIR:=$ROOT/target}"
export CARGO_TARGET_DIR
WORK="$CARGO_TARGET_DIR/boring-headless/$(basename "$ROOT")"
STAGE="$WORK/stage" SRC="$WORK/src"
TEST_APP_NAME=BoringRemoteHeadlessTest
mkdir -p "$STAGE" "$SRC"
rsync -a --delete --exclude .git --exclude /target "$ROOT/" "$STAGE/"
python3 "$STAGE/boring/rebrand.py" "$STAGE" >/dev/null
# The test build never registers with the Hosted servers either: the harness Target would add a
# new Machine ID to them on every run. It is reached by IP only.
python3 - "$STAGE" "$TEST_APP_NAME" <<'PY'
import pathlib, re, sys
root, name = pathlib.Path(sys.argv[1]), sys.argv[2]
cfg = root / "libs/hbb_common/src/config.rs"
text, n = re.subn(r'(pub static ref APP_NAME: RwLock<String> = RwLock::new\(")[^"]*(")',
                  lambda m: m.group(1) + name + m.group(2), cfg.read_text())
if n != 1:
    sys.exit(f"build-bin: APP_NAME not found once in {cfg}")
cfg.write_text(text)
hosted = 0
for p in [*(root / "src").rglob("*.rs"), *(root / "libs").rglob("*.rs")]:
    t = p.read_text(errors="surrogateescape")
    if "rs.theboringremote.com" in t:
        p.write_text(t.replace("rs.theboringremote.com", "hosted.boring-headless-test.invalid"),
                     errors="surrogateescape")
        hosted += 1
if not hosted:
    sys.exit("build-bin: the Hosted servers' name wasn't found to redirect")
# Test build only (ticket 03): BORING_HEADLESS_TEST_SCREEN set makes the CLI log in without the
# headless mark, as the Desk app's own windows do, so the harness can show a normal session still
# gets the connection-manager window. The shipped binary has no such knob.
cli = root / "src/headless/cli.rs"
mark = "lc.boring_headless = true;"
if cli.read_text().count(mark) != 1:
    sys.exit(f"build-bin: {mark!r} not found once in {cli}")
cli.write_text(cli.read_text().replace(
    mark, 'lc.boring_headless = std::env::var_os("BORING_HEADLESS_TEST_SCREEN").is_none();'))
# BORING_HEADLESS_TEST_NO_USER set makes the Target see nobody logged in, as at the login window.
target = root / "src/headless/target.rs"
sig = "fn logged_in_user() -> Option<User> {\n"
if target.read_text().count(sig) != 1:
    sys.exit(f"build-bin: {sig!r} not found once in {target}")
target.write_text(target.read_text().replace(
    sig, sig + '    if std::env::var_os("BORING_HEADLESS_TEST_NO_USER").is_some() {\n        return None;\n    }\n'))
PY
# build.rs writes src/version.rs into the copy; --delete must leave it.
rsync -rlp --checksum --delete --exclude /src/version.rs "$STAGE/" "$SRC/"
. "$ROOT/boring/release/pins.env"
(cd "$SRC" && RUSTUP_TOOLCHAIN="${MAC_RUST_VERSION}" CARGO_PROFILE_DEV_DEBUG="${CARGO_PROFILE_DEV_DEBUG:-0}" \
  CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}" cargo build --quiet --bin rustdesk >&2)
echo "$CARGO_TARGET_DIR/debug/rustdesk"
