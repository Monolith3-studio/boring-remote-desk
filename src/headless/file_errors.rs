//! What a get/put says when a path can't be read or written. Std only, so its tests run with plain
//! `rustc --test` (boring/headless/test_headless.py) instead of a build of the whole app.

use std::io;

/// The tail of the message for a path that isn't there; a Controller's existence check reads it.
pub const NOT_FOUND: &str = "no such file or folder";

/// The fix for a read macOS refused: TCC answers EPERM for Documents, Desktop, Downloads and the
/// like until the reading app has Full Disk Access.
#[cfg_attr(not(unix), allow(dead_code))]
pub const GRANT_FDA: &str = "macOS blocked it. Give the Boring Remote app Full Disk Access on this Target \
     (System Settings > Privacy & Security > Full Disk Access), then try again.";

#[cfg(unix)]
const EPERM: i32 = 1;

/// `mac`: the error came from a Mac, where EPERM on a file is TCC rather than plain permissions.
#[cfg_attr(not(unix), allow(unused_variables))]
pub fn explain(path: &str, err: &io::Error, mac: bool) -> String {
    #[cfg(unix)]
    if mac && err.raw_os_error() == Some(EPERM) {
        return format!("{path}: {GRANT_FDA}");
    }
    if err.kind() == io::ErrorKind::NotFound {
        return format!("{path}: {NOT_FOUND}");
    }
    format!("{path}: {err}")
}

pub fn is_not_found(message: &str) -> bool {
    message.ends_with(NOT_FOUND)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_mac_tcc_denial_says_to_grant_full_disk_access() {
        let denied = io::Error::from_raw_os_error(1); // EPERM: "Operation not permitted"
        let said = explain("/Users/j/Documents/deck.pro", &denied, true);
        assert!(said.starts_with("/Users/j/Documents/deck.pro: "), "{said}");
        assert!(said.contains("Full Disk Access"), "{said}");
        assert!(!said.contains("Operation not permitted"), "{said}");
    }

    #[cfg(unix)]
    #[test]
    fn plain_unix_permissions_stay_a_permission_error() {
        let denied = io::Error::from_raw_os_error(13); // EACCES: a mode bit, not TCC
        let said = explain("/etc/sudoers", &denied, true);
        assert!(!said.contains("Full Disk Access"), "{said}");
        assert!(said.contains("Permission denied"), "{said}");
    }

    #[cfg(unix)]
    #[test]
    fn eperm_off_a_mac_is_not_about_full_disk_access() {
        let said = explain("/x", &io::Error::from_raw_os_error(1), false);
        assert!(!said.contains("Full Disk Access"), "{said}");
    }

    #[test]
    fn a_missing_path_reads_as_not_found() {
        let said = explain("~/nope", &io::Error::from(io::ErrorKind::NotFound), true);
        assert_eq!(said, "~/nope: no such file or folder");
        assert!(is_not_found(&said));
        assert!(!is_not_found("~/x: Permission denied (os error 13)"));
    }
}
