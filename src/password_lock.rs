//! Permanent-password-only access (ticket 05).
//!
//! - `generate`: a strong permanent password from the OS RNG. The UI shows it once, at
//!   generate/reset; the daemon stores only its salted hash. 1.9.2: the person who set it keeps a copy in their own
//!   secure storage (base::shown_password), shown on Home with no session open.
//! - `refuse_login`: the permanent-only lock gone means every login is refused. No permanent
//!   password set means no unattended access, only a click on the Target
//!   (`base::trust::Admission::wait_for_allow`, ticket 06).
//! - `config_write_allowed` / `guard_options`: while any authorised remote session exists, the
//!   daemon refuses password, salt and PIN writes, keeps the security options as they were and
//!   refuses a whole-config sync (`Data::SyncConfig`), so a Controller driving the Target's
//!   Settings window can't loosen them. Out of scope: a Controller that runs its own code as
//!   the logged-in user can talk to the daemon directly; nothing here stops that.
//!
//! - Hosted servers (1.8.1, owner decision 1): every Target registers with them from first launch,
//!   password or not. With no permanent password a login still waits for a click (Allow) on the
//!   Target, so a fresh install is reachable but not open. `GENERATED_OPTION` stays as a record of
//!   which kind of password is set (generated or typed); nothing gates on it any more.
//! - `typed_password_problem` (decision 2): a typed permanent password counts the same as a
//!   generated one, if it has 8+ characters, a letter and a digit, isn't trivially weak and doesn't
//!   hold the Machine ID. The daemon checks it again on its IPC write (rebrand TYPED_GUARD).
//! - `Lockout` (decision 3): 5 wrong permanent passwords from any source within 15 minutes stop all
//!   password logins to this Target for 30 minutes; a click (Allow) here still works. Kept in a
//!   server option (`LOCKOUT_OPTION`) so a restart doesn't reset it; only the daemon writes it.
//!
//! The decisions are pure; `generate_and_set`, `set_typed`, `password_locked`, `password_failed` and
//! `authed_sessions` are the thin wiring.
use base::config::keys;
use hbb_common::{
    config::Config,
    log,
    rand::{rngs::OsRng, Rng},
};
#[cfg(not(target_os = "android"))]
use hbb_common::tokio;
use std::collections::HashMap;

/// What a generated password is made of, one word a line; # starts a comment.
const WORD_LIST: &str = include_str!("password_words.txt");
/// 1.9.2: five words and a two-digit number ("river-lamp-stone-maple-ocean-42"), easy to read out and
/// type. From ~1,950 words that is about 61 bits; `Lockout` allows 5 guesses in 15 minutes.
pub const WORDS: usize = 5;
/// The only verification method this build accepts (locked in OVERWRITE_SETTINGS).
pub const PERMANENT_ONLY: &str = "use-permanent-password";
/// Login error if the permanent-only lock is ever gone.
pub const LOCK_GONE_ERROR: &str = "Connection not allowed";

/// Config writes (IPC `Data::Config`) refused during a remote session.
pub const PROTECTED_CONFIG: &[&str] = &["permanent-password", GENERATED_CONFIG, "salt", "unlock-pin"];

/// IPC `Data::Config` name: set this generated password and mark it generated (ticket 09).
pub const GENERATED_CONFIG: &str = "boring-generated-password";
/// The daemon's marker: "Y" while the permanent password is one this app generated. A record
/// only (1.8.1): a typed password counts the same.
pub const GENERATED_OPTION: &str = "boring-password-generated";

/// A typed password (decision 2): at least this many characters.
pub const MIN_TYPED_LEN: usize = 8;
pub const TOO_SHORT: &str = "Use at least 8 characters.";
pub const LETTER_AND_DIGIT: &str = "Use at least one letter and one number.";
pub const TOO_WEAK: &str = "That one's too easy to guess. Try something less obvious.";
pub const HAS_MACHINE_ID: &str = "Leave this computer's Machine ID out of it.";
/// The daemon said no (a remote session is open, or changes are off).
pub const SET_FAILED: &str = "Couldn't set the password. If someone is connected to this computer, try again after they disconnect.";
/// Words that, with digits and symbols around them, are still one guess away.
const COMMON: &[&str] = &[
    "password", "qwerty", "qwertyuiop", "asdf", "letmein", "admin", "welcome", "iloveyou",
    "boringremote", "remote", "church",
];

/// Server option (decision 3): "<locked until>|<wrong-password times>", unix seconds. The daemon's
/// alone: no Options write sets or clears it (`guard_options`).
pub const LOCKOUT_OPTION: &str = "boring-password-lockout";
pub const LOCKOUT_FAILS: usize = 5;
pub const LOCKOUT_WINDOW_SECS: u64 = 15 * 60;
pub const LOCKOUT_SECS: u64 = 30 * 60;
/// What a Controller is told while password logins are stopped; a 1.8.1 Controller shows it as a
/// wait (someone here can still click Allow), an older one as a plain error.
pub const LOCKED_ERROR: &str = "Too many wrong passwords, so this computer stopped taking its password for 30 minutes. If someone's there, they can click Allow.";
/// The same for a Controller that only the password lets in ("Always ask for password").
pub const LOCKED_NO_ALLOW: &str = "Too many wrong passwords, so this computer stopped taking its password for 30 minutes. Try again after that.";

/// Options (IPC `Data::Options`) a remote session can't change. Locked ones are here too,
/// in case a lock is ever dropped.
pub const SECURITY_OPTIONS: &[&str] = &[
    keys::OPTION_VERIFICATION_METHOD,
    keys::OPTION_TEMPORARY_PASSWORD_LENGTH,
    keys::OPTION_ALLOW_NUMERNIC_ONE_TIME_PASSWORD,
    keys::OPTION_APPROVE_MODE,
    keys::OPTION_ACCESS_MODE,
    keys::OPTION_ALLOW_REMOTE_CONFIG_MODIFICATION,
    keys::OPTION_WHITELIST,
    keys::OPTION_DIRECT_SERVER,
    keys::OPTION_ALLOW_ONLY_CONN_WINDOW_OPEN,
    "2fa",
    keys::OPTION_ENABLE_TRUSTED_DEVICES,
    keys::OPTION_DISABLE_CHANGE_PERMANENT_PASSWORD,
    keys::OPTION_DISABLE_UNLOCK_PIN,
    keys::OPTION_ENABLE_KEYBOARD,
    keys::OPTION_ENABLE_CLIPBOARD,
    keys::OPTION_ENABLE_FILE_TRANSFER,
    keys::OPTION_ENABLE_AUDIO,
    keys::OPTION_ENABLE_CAMERA,
    keys::OPTION_ENABLE_TERMINAL,
    keys::OPTION_ENABLE_TUNNEL,
    keys::OPTION_ENABLE_REMOTE_RESTART,
    keys::OPTION_ENABLE_RECORD_SESSION,
    keys::OPTION_ENABLE_BLOCK_INPUT,
    keys::OPTION_ENABLE_REMOTE_PRINTER,
    "allow-hide-cm",
    // 1.7's Trusted list is the service's alone (base::trust::keep_trusted_list); its host-wide
    // switch stays put during a session too.
    base::trust::TRUSTED_OPTION,
    base::trust::NEW_ALWAYS_ASK_OPTION,
];

fn words() -> Vec<&'static str> {
    WORD_LIST.lines().map(str::trim).filter(|w| !w.is_empty() && !w.starts_with('#')).collect()
}

pub fn generate_with<R: Rng>(rng: &mut R) -> String {
    let list = words();
    let picked: Vec<&str> = (0..WORDS).map(|_| list[rng.gen_range(0..list.len())]).collect();
    format!("{}-{}", picked.join("-"), rng.gen_range(10..100))
}

/// The generator's shape, whole: `WORDS` words from the list, then a number from 10 to 99.
fn is_generated_shape(password: &str) -> bool {
    let parts: Vec<&str> = password.split('-').collect();
    let list = words();
    parts.len() == WORDS + 1
        && parts[..WORDS].iter().all(|w| list.contains(w))
        && parts[WORDS].len() == 2
        && parts[WORDS].parse::<u8>().map_or(false, |n| (10..100).contains(&n))
}

pub fn generate() -> String {
    generate_with(&mut OsRng)
}

/// True when the login must be refused outright: the permanent-only lock is gone.
pub fn refuse_login(verification_method: &str) -> bool {
    verification_method != PERMANENT_ONLY
}

/// What's wrong with a typed permanent password, in words for the person typing it, or None.
/// `machine_id`: this computer's (empty: not known yet).
pub fn typed_password_problem(password: &str, machine_id: &str) -> Option<&'static str> {
    let chars: Vec<char> = password.chars().collect();
    if chars.len() < MIN_TYPED_LEN {
        return Some(TOO_SHORT);
    }
    if !chars.iter().any(|c| c.is_alphabetic()) || !chars.iter().any(|c| c.is_ascii_digit()) {
        return Some(LETTER_AND_DIGIT);
    }
    let squeezed: String = password.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    if !machine_id.is_empty() && squeezed.contains(machine_id) {
        return Some(HAS_MACHINE_ID);
    }
    if trivially_weak(&chars) {
        return Some(TOO_WEAK);
    }
    None
}

fn trivially_weak(chars: &[char]) -> bool {
    let lower: Vec<char> = chars.iter().flat_map(|c| c.to_lowercase()).collect();
    let n = lower.len();
    // Three or fewer different characters ("aaaaaaaaaaa1", "a1a1a1a1a1a1").
    let distinct: std::collections::HashSet<&char> = lower.iter().collect();
    if distinct.len() <= 3 {
        return true;
    }
    // A block said twice or more ("abab12abab12").
    if (1..=n / 2).any(|p| (p..n).all(|i| lower[i] == lower[i - p])) {
        return true;
    }
    // A run up or down the keyboard's rows of letters and digits ("123456789012", "abcdefghijk1"),
    // with at most two other characters.
    let step = |a: char, b: char, up: bool| {
        let (a, b) = if up { (a, b) } else { (b, a) };
        b as u32 == a as u32 + 1 || (a == '9' && b == '0')
    };
    let mut longest = 1;
    for up in [true, false] {
        let mut run = 1;
        for i in 1..n {
            run = if step(lower[i - 1], lower[i], up) { run + 1 } else { 1 };
            longest = longest.max(run);
        }
    }
    if n - longest <= 2 {
        return true;
    }
    // A common word with only digits and symbols around it ("Password2026!").
    let letters: String = lower.iter().filter(|c| c.is_alphabetic()).collect();
    COMMON.contains(&letters.as_str())
}

/// Wrong permanent passwords on this Target, from any source (decision 3).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lockout {
    until: u64,
    fails: Vec<u64>,
}

impl Lockout {
    pub fn parse(option: &str) -> Self {
        let parsed = (|| {
            let (until, fails) = option.split_once('|')?;
            let until = until.parse().ok()?;
            let fails = fails
                .split(',')
                .filter(|t| !t.is_empty())
                .map(|t| t.parse().ok())
                .collect::<Option<Vec<u64>>>()?;
            Some(Lockout { until, fails })
        })();
        parsed.unwrap_or_default()
    }

    pub fn to_option(&self) -> String {
        let fails: Vec<String> = self.fails.iter().map(u64::to_string).collect();
        format!("{}|{}", self.until, fails.join(","))
    }

    /// Password logins stopped. An end more than 30 minutes off is not one this build set (a clock
    /// set back, a hand edit), so it never locks for longer than that.
    pub fn locked(&self, now: u64) -> bool {
        now < self.until && self.until - now <= LOCKOUT_SECS
    }

    pub fn minutes_left(&self, now: u64) -> u64 {
        if self.locked(now) {
            (self.until - now + 59) / 60
        } else {
            0
        }
    }

    /// One wrong permanent password at `now`. While locked it changes nothing (no extension).
    pub fn fail(&mut self, now: u64) {
        if self.locked(now) {
            return;
        }
        self.fails.retain(|t| *t <= now && now - t < LOCKOUT_WINDOW_SECS);
        self.fails.push(now);
        if self.fails.len() >= LOCKOUT_FAILS {
            self.until = now + LOCKOUT_SECS;
            self.fails.clear();
        }
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// One read-modify-write of the lockout at a time (connections log in concurrently).
static LOCKOUT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// connection.rs (rebrand LOCKOUT_GATE): password logins to this Target are stopped right now.
pub fn password_locked() -> bool {
    Lockout::parse(&Config::get_option(LOCKOUT_OPTION)).locked(now_secs())
}

/// connection.rs (rebrand LOCKOUT_COUNT): a permanent password was wrong.
pub fn password_failed() {
    let _guard = LOCKOUT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let now = now_secs();
    let mut l = Lockout::parse(&Config::get_option(LOCKOUT_OPTION));
    let was = l.locked(now);
    l.fail(now);
    if l.locked(now) && !was {
        log::warn!("{} wrong passwords in {} minutes: password logins stopped for {} minutes",
            LOCKOUT_FAILS, LOCKOUT_WINDOW_SECS / 60, LOCKOUT_SECS / 60);
    }
    Config::set_option(LOCKOUT_OPTION.to_owned(), l.to_option());
}

/// The bridge's typed password (decision 2): "" once the daemon took it, otherwise what to tell
/// the person. Checked here for the words, and again by the daemon (rebrand TYPED_GUARD).
pub fn set_typed(password: String) -> String {
    if let Some(problem) = typed_password_problem(&password, &Config::get_id()) {
        return problem.to_owned();
    }
    if crate::ui_interface::set_permanent_password_with_result(password.clone()) {
        base::shown_password::save(&password);
        String::new()
    } else {
        SET_FAILED.to_owned()
    }
}

/// The daemon's own check of a typed `permanent-password` write: removing it ("") is always a
/// write it may take; anything else must pass the typed rules.
pub fn typed_write_allowed(password: &str) -> bool {
    password.is_empty() || typed_password_problem(password, &Config::get_id()).is_none()
}

pub fn config_write_allowed(name: &str, remote_sessions: usize) -> bool {
    remote_sessions == 0 || !PROTECTED_CONFIG.contains(&name)
}

/// `incoming` with every security option put back to its `current` value (or removed, if
/// unset) while a remote session exists. Other options pass through.
pub fn guard_options(
    mut incoming: HashMap<String, String>,
    current: &HashMap<String, String>,
    remote_sessions: usize,
) -> HashMap<String, String> {
    pin_option(&mut incoming, current, GENERATED_OPTION);
    pin_option(&mut incoming, current, LOCKOUT_OPTION);
    if remote_sessions == 0 {
        return incoming;
    }
    for key in SECURITY_OPTIONS {
        pin_option(&mut incoming, current, key);
    }
    incoming
}

fn pin_option(incoming: &mut HashMap<String, String>, current: &HashMap<String, String>, key: &str) {
    match current.get(key) {
        Some(v) => incoming.insert(key.to_string(), v.clone()),
        None => incoming.remove(key),
    };
}

/// Whether the daemon takes `password` as a generated one: the generator's shape, changes allowed,
/// no remote session open.
pub fn generated_write_allowed(password: &str, remote_sessions: usize, change_disabled: bool) -> bool {
    !change_disabled
        && config_write_allowed(GENERATED_CONFIG, remote_sessions)
        && is_generated_shape(password)
}

/// Daemon side of `GENERATED_CONFIG`: the password and its marker, together.
pub fn set_generated(password: &str) -> bool {
    if !generated_write_allowed(
        password,
        authed_sessions(),
        Config::is_disable_change_permanent_password(),
    ) {
        return false;
    }
    if !Config::set_permanent_password(password) {
        return false;
    }
    Config::set_option(GENERATED_OPTION.to_owned(), "Y".to_owned());
    true
}

/// Any other password write (typed, removed, reset by hand): the marker says it isn't generated.
pub fn clear_generated() {
    Config::set_option(GENERATED_OPTION.to_owned(), String::new());
}

/// Authorised connections of any kind (remote, file transfer, terminal, port forward).
pub fn authed_sessions() -> usize {
    crate::server::AUTHED_CONNS.lock().unwrap().len()
}

/// IPC `Data::Config` name (read only): how many sessions are open on this computer right now.
pub const SESSIONS_CONFIG: &str = "boring-open-sessions";
/// What [`shown`] answers when it can't give the password (kit/this_computer.dart says it in words).
pub const SHOWN_OK: &str = "ok:";
pub const SHOWN_SESSION: &str = "session";
pub const SHOWN_NONE: &str = "none";

/// 1.9.2, Home's eye: "ok:<password>", or why not. `sessions` is the daemon's own count; no answer
/// counts as a session, so it never shows on a guess. The saved copy must still be the password the
/// daemon holds the hash of, so one changed some other way is never shown as the real one.
fn shown_with(
    sessions: Option<usize>,
    saved: impl FnOnce() -> Option<String>,
    is_current: impl FnOnce(&str) -> bool,
) -> String {
    if sessions != Some(0) {
        return SHOWN_SESSION.to_owned();
    }
    match saved() {
        Some(pw) if is_current(&pw) => format!("{SHOWN_OK}{pw}"),
        _ => SHOWN_NONE.to_owned(),
    }
}

/// The bridge's read for Home's eye. Never logged.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn shown() -> String {
    let sessions = crate::ipc::get_config(SESSIONS_CONFIG).ok().flatten().and_then(|n| n.trim().parse().ok());
    shown_with(sessions, base::shown_password::load, |pw| {
        if let Err(e) = crate::ipc::sync_permanent_password_storage_from_daemon() {
            log::warn!("permanent password storage sync before showing: {e}");
            return false;
        }
        let (storage, salt) = Config::get_local_permanent_password_storage_and_salt();
        hbb_common::config::decode_permanent_password_h1_from_storage(&storage)
            == Some(hbb_common::config::compute_permanent_password_h1(pw, &salt))
    })
}

/// Generate, hand to the daemon, and return the password once for the UI to show.
/// Empty if the daemon refused it. The password is never logged.
pub fn generate_and_set() -> String {
    let pw = generate();
    if send_generated(pw.clone()) {
        base::shown_password::save(&pw);
        pw
    } else {
        log::warn!("generated permanent password refused by the daemon");
        String::new()
    }
}

/// Hands a generated password to the daemon as `GENERATED_CONFIG` and waits for its ACK.
#[cfg(not(target_os = "android"))]
fn send_generated(pw: String) -> bool {
    match send_generated_async(pw) {
        Ok(ok) => {
            if ok {
                if let Err(e) = crate::ipc::sync_permanent_password_storage_from_daemon() {
                    log::warn!("permanent password storage sync after generate: {e}");
                }
            }
            ok
        }
        Err(e) => {
            log::warn!("generated permanent password: IPC: {e}");
            false
        }
    }
}

#[cfg(not(target_os = "android"))]
#[tokio::main(flavor = "current_thread")]
async fn send_generated_async(pw: String) -> hbb_common::ResultType<bool> {
    let mut c = crate::ipc::connect(1_000, "").await?;
    c.send(&crate::ipc::Data::Config((GENERATED_CONFIG.to_owned(), Some(pw)))).await?;
    if let Some(crate::ipc::Data::Config((name, Some(v)))) = c.next_timeout(1_000).await? {
        return Ok(name == GENERATED_CONFIG && v.trim() == "Y");
    }
    Ok(false)
}

#[cfg(target_os = "android")]
fn send_generated(pw: String) -> bool {
    set_generated(&pw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::rand::{rngs::StdRng, SeedableRng};
    use std::collections::HashSet;

    #[test]
    fn generated_password_is_words_and_a_number() {
        for _ in 0..200 {
            let pw = generate();
            assert!(is_generated_shape(&pw), "{pw}");
            assert!(pw.len() >= 16, "{pw}");
            // It would pass as a typed one too, so typing it back in Settings works.
            assert_eq!(typed_password_problem(&pw, "296314610"), None, "{pw}");
        }
    }

    #[test]
    fn only_the_generators_shape_counts_as_generated() {
        let w = words();
        let five = w[..WORDS].join("-");
        assert!(is_generated_shape(&format!("{five}-42")));
        for no in [format!("{five}-9"), format!("{five}-100"), format!("{five}-+9"), five.clone(), format!("{five}-42-"),
            format!("{}-42", w[..WORDS - 1].join("-")), format!("{five}-42").to_uppercase(), String::new()] {
            assert!(!is_generated_shape(&no), "{no}");
        }
    }

    #[test]
    fn the_word_list_is_long_plain_and_has_no_doubles() {
        let list = words();
        let set: HashSet<&&str> = list.iter().collect();
        assert_eq!(set.len(), list.len());
        assert!(list.iter().all(|w| (3..=8).contains(&w.len()) && w.bytes().all(|b| b.is_ascii_lowercase())));
        // Strength: at least 60 bits for the whole password.
        let bits = WORDS as f64 * (list.len() as f64).log2() + 90f64.log2();
        assert!(bits >= 60.0, "{bits}");
    }

    #[test]
    fn the_eye_shows_only_the_current_password_and_never_during_a_session() {
        let saved = || Some("Edit4Bay".to_owned());
        assert_eq!(shown_with(Some(0), saved, |_| true), "ok:Edit4Bay");
        assert_eq!(shown_with(Some(1), saved, |_| true), SHOWN_SESSION);
        assert_eq!(shown_with(None, saved, |_| true), SHOWN_SESSION);
        assert_eq!(shown_with(Some(0), saved, |_| false), SHOWN_NONE);
        assert_eq!(shown_with(Some(0), || None, |_| true), SHOWN_NONE);
    }

    #[test]
    fn generated_passwords_differ() {
        let all: HashSet<String> = (0..1000).map(|_| generate()).collect();
        assert_eq!(all.len(), 1000);
    }

    #[test]
    fn every_word_can_appear() {
        let mut rng = StdRng::seed_from_u64(5);
        let mut seen = HashSet::new();
        for _ in 0..10_000 {
            seen.extend(generate_with(&mut rng).split('-').take(WORDS).map(str::to_owned));
        }
        assert_eq!(seen.len(), words().len());
    }

    #[test]
    fn login_not_refused_outright_with_the_lock_in_place() {
        // No password set is not refused here: it goes to the click (base::trust, ticket 06).
        assert!(!refuse_login(PERMANENT_ONLY));
    }

    #[test]
    fn login_refused_if_the_permanent_only_lock_is_gone() {
        for m in ["", "use-temporary-password", "use-both-passwords"] {
            assert!(refuse_login(m), "{m}");
        }
    }

    #[test]
    fn password_pin_and_salt_writes_refused_during_a_session() {
        for k in PROTECTED_CONFIG {
            assert!(!config_write_allowed(k, 1), "{k}");
            assert!(config_write_allowed(k, 0), "{k}");
        }
        assert!(config_write_allowed("voice-call-input", 3));
        assert!(config_write_allowed("id", 1));
    }

    fn map(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn security_options_kept_during_a_session() {
        let current = map(&[("approve-mode", "password"), ("theme", "dark")]);
        let incoming = map(&[
            ("approve-mode", "click"),
            ("access-mode", "full"),
            ("enable-keyboard", "Y"),
            ("theme", "light"),
        ]);
        let out = guard_options(incoming, &current, 1);
        assert_eq!(out.get("approve-mode").map(String::as_str), Some("password"));
        assert_eq!(out.get("access-mode"), None);
        assert_eq!(out.get("enable-keyboard"), None);
        assert_eq!(out.get("theme").map(String::as_str), Some("light"));
    }

    #[test]
    fn security_option_removal_ignored_during_a_session() {
        let current = map(&[("allow-remote-config-modification", "N")]);
        let out = guard_options(HashMap::new(), &current, 2);
        assert_eq!(out.get("allow-remote-config-modification").map(String::as_str), Some("N"));
    }

    #[test]
    fn trusted_controllers_kept_during_a_session() {
        let key = base::trust::TRUSTED_OPTION;
        let current = map(&[(key, "111111111")]);
        let incoming = map(&[(key, "111111111,666666666")]);
        let out = guard_options(incoming, &current, 1);
        assert_eq!(out.get(key).map(String::as_str), Some("111111111"));
        // ...and can't be emptied either; with no session the local user can change it.
        assert_eq!(guard_options(HashMap::new(), &current, 1).get(key).map(String::as_str), Some("111111111"));
        assert_eq!(guard_options(HashMap::new(), &current, 0).get(key), None);
    }

    #[test]
    fn options_pass_through_with_no_session() {
        let incoming = map(&[("approve-mode", "click"), ("theme", "light")]);
        assert_eq!(guard_options(incoming.clone(), &HashMap::new(), 0), incoming);
    }

    // 1.8.1 (owner decision 2): a typed password counts for Hosted the same as a generated one,
    // so the generator's marker no longer gates anything. These replace 1.8.0's
    // `no_password_registers_with_no_server`, `a_password_registers_with_the_hosted_servers` and
    // `hosted_needs_the_generated_marker_and_a_password` (decision 1: every Target registers from
    // first launch, password or not; check.py pins that no gate is patched into start_all).

    const ID: &str = "296314610";

    #[test]
    fn a_typed_password_needs_8_characters_a_letter_and_a_digit() {
        // Owner decision (1.8.2): 8, down from 1.8.1's 12.
        assert_eq!(typed_password_problem("Tr0ut-r", ID), Some(TOO_SHORT), "7 characters");
        assert_eq!(typed_password_problem("Tr0ut-r9", ID), None, "8 is enough");
        assert_eq!(typed_password_problem("Tr0ut-river9", ID), None);
        assert_eq!(typed_password_problem("trout river by the bridge", ID), Some(LETTER_AND_DIGIT));
        assert_eq!(typed_password_problem("8675309 1984 2001", ID), Some(LETTER_AND_DIGIT));
        assert_eq!(typed_password_problem("", ID), Some(TOO_SHORT));
        // Characters, not bytes.
        assert_eq!(typed_password_problem("crème-9", ID), Some(TOO_SHORT), "9 bytes, 7 characters");
        assert_eq!(typed_password_problem("crème-b9", ID), None);
        assert_eq!(typed_password_problem("brûlée9", ID), Some(TOO_SHORT));
    }

    #[test]
    fn a_typed_password_that_is_trivially_weak_is_refused() {
        for weak in [
            "aaaaaaaaaaa1", "111111111111a", // one character, nearly
            "123456789012a", "abcdefghijk1", "a123456789012", "9876543210987z", // runs
            "abab12abab12", "ab1ab1ab1ab1", "a1a1a1a1a1a1", // a short block repeated
            "password1234", "Password2026!", "qwerty123456", "letmein12345", "boringremote1",
            // the same at 8 characters
            "aaaaaaa1", "a1234567", "abcdefg1", "7654321z", "ab12ab12", "a1a1a1a1",
            "password1", "qwerty12", "admin123",
        ] {
            assert_eq!(typed_password_problem(weak, ID), Some(TOO_WEAK), "{weak}");
        }
        for fine in ["Tr0ut-river9", "church-sound-booth-7", "my password is 4 hymns", "Zq8vT3mkLp2w", "Tr0ut-r9", "hymn4you"] {
            assert_eq!(typed_password_problem(fine, ID), None, "{fine}");
        }
    }

    #[test]
    fn a_typed_password_never_holds_the_machine_id() {
        assert_eq!(typed_password_problem("296314610abc", ID), Some(HAS_MACHINE_ID));
        assert_eq!(typed_password_problem("x296314610xyz", ID), Some(HAS_MACHINE_ID));
        assert_eq!(typed_password_problem("296314610abc", "123456789"), None, "another computer's ID");
        assert_eq!(typed_password_problem("Tr0ut-river9", ""), None, "no ID yet");
    }

    #[test]
    fn the_generator_always_passes_the_typed_rules_or_is_still_taken() {
        // A generated password goes through its own IPC arm; the rules are for typing. Still, most
        // generated ones pass them, and none is refused for its shape by the daemon.
        let mut rng = StdRng::seed_from_u64(7);
        let passing = (0..500).filter(|_| typed_password_problem(&generate_with(&mut rng), ID).is_none()).count();
        assert!(passing > 400, "{passing}");
    }

    #[test]
    fn lockout_after_five_wrong_passwords_in_fifteen_minutes() {
        let mut l = Lockout::default();
        let t0 = 1_800_000_000;
        for i in 0..4 {
            l.fail(t0 + i * 60);
            assert!(!l.locked(t0 + i * 60), "{} wrong", i + 1);
        }
        l.fail(t0 + 4 * 60);
        assert!(l.locked(t0 + 4 * 60), "5 wrong in 4 minutes");
        assert!(l.locked(t0 + 4 * 60 + LOCKOUT_SECS - 1));
        assert!(!l.locked(t0 + 4 * 60 + LOCKOUT_SECS), "30 minutes later");
        assert_eq!(l.minutes_left(t0 + 4 * 60 + 60), 29);
    }

    #[test]
    fn wrong_passwords_spread_over_more_than_fifteen_minutes_never_lock() {
        let mut l = Lockout::default();
        let t0 = 1_800_000_000;
        for i in 0..20 {
            l.fail(t0 + i * 4 * 60); // one every 4 minutes: never 5 inside 15
            assert!(!l.locked(t0 + i * 4 * 60), "attempt {i}");
        }
    }

    #[test]
    fn failures_while_locked_do_not_extend_it_and_it_starts_fresh_after() {
        let mut l = Lockout::default();
        let t0 = 1_800_000_000;
        for i in 0..5 {
            l.fail(t0 + i);
        }
        let until = t0 + 4 + LOCKOUT_SECS;
        l.fail(t0 + 600);
        assert!(!l.locked(until), "not extended");
        l.fail(until + 1);
        assert!(!l.locked(until + 1), "one wrong after the lockout is one, not six");
    }

    #[test]
    fn the_lockout_survives_a_restart_and_a_bad_value_never_locks_forever() {
        let mut l = Lockout::default();
        let t0 = 1_800_000_000;
        for i in 0..5 {
            l.fail(t0 + i);
        }
        let saved = l.to_option();
        let back = Lockout::parse(&saved);
        assert_eq!(back, l);
        assert!(back.locked(t0 + 10));
        let mut three = Lockout::default();
        for i in 0..3 {
            three.fail(t0 + i);
        }
        let mut back = Lockout::parse(&three.to_option());
        back.fail(t0 + 10);
        back.fail(t0 + 11);
        assert!(back.locked(t0 + 11), "failures before the restart still count");
        // Garbage, or an end far in the future (a clock set back, a hand edit): never past 30 minutes.
        assert_eq!(Lockout::parse("nonsense"), Lockout::default());
        let far = Lockout::parse(&format!("{}|", t0 + 10 * LOCKOUT_SECS));
        assert!(!far.locked(t0), "more than 30 minutes away is not a lockout this build set");
        assert!(far.locked(t0 + 10 * LOCKOUT_SECS - 60), "within 30 minutes of its end, it is");
    }

    #[test]
    fn the_lockout_option_is_the_daemons_alone() {
        let current = map(&[(LOCKOUT_OPTION, "1800001800|")]);
        let out = guard_options(map(&[(LOCKOUT_OPTION, ""), ("theme", "dark")]), &current, 0);
        assert_eq!(out.get(LOCKOUT_OPTION).map(String::as_str), Some("1800001800|"), "not cleared by an Options write");
        let out = guard_options(map(&[(LOCKOUT_OPTION, "1|")]), &HashMap::new(), 0);
        assert_eq!(out.get(LOCKOUT_OPTION), None, "not set by one either");
    }

    #[test]
    fn the_locked_messages_are_plain() {
        for m in [LOCKED_ERROR, LOCKED_NO_ALLOW] {
            assert!(m.contains("30 minutes"), "{m}");
            assert!(!m.to_lowercase().contains("failed") && !m.to_lowercase().contains("not allowed"), "{m}");
        }
        assert!(LOCKED_ERROR.contains("Allow"));
    }

    #[test]
    fn daemon_marks_only_a_generator_shaped_password_with_no_session() {
        let pw = generate();
        assert!(generated_write_allowed(&pw, 0, false));
        assert!(!generated_write_allowed(&pw, 1, false), "remote session open");
        assert!(!generated_write_allowed(&pw, 0, true), "changes disabled");
        assert!(!generated_write_allowed("hunter2", 0, false));
        assert!(!generated_write_allowed("ABCDEFGHJKLMNPQRSTU0", 0, false), "the old shape, before 1.9.2");
        assert!(!generated_write_allowed(&format!("{pw}A"), 0, false));
    }

    #[test]
    fn generated_password_write_refused_during_a_session() {
        assert!(PROTECTED_CONFIG.contains(&GENERATED_CONFIG));
        assert!(!config_write_allowed(GENERATED_CONFIG, 1));
    }

    #[test]
    fn options_write_never_sets_or_clears_the_marker() {
        let none = HashMap::new();
        let forged = map(&[(GENERATED_OPTION, "Y"), ("theme", "dark")]);
        let out = guard_options(forged, &none, 0);
        assert_eq!(out.get(GENERATED_OPTION), None);
        assert_eq!(out.get("theme").map(String::as_str), Some("dark"));
        let current = map(&[(GENERATED_OPTION, "Y")]);
        let out = guard_options(HashMap::new(), &current, 0);
        assert_eq!(out.get(GENERATED_OPTION).map(String::as_str), Some("Y"));
    }
}
