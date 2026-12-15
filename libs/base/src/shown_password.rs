//! boring-remote (1.9.2): the copy of this computer's Unattended Password that Home's eye shows.
//!
//! The service keeps only a salted hash. This copy belongs to the person who set the password, in
//! their own secure storage: the login Keychain on a Mac, DPAPI (bound to their Windows account) on
//! Windows. Best effort: with no copy, Home says to change the password once. Never logged.
//! `src/password_lock.rs` decides when it may be shown.

#[cfg(target_os = "macos")]
mod os {
    use security_framework::passwords::{get_generic_password, set_generic_password};

    const SERVICE: &str = "Boring Remote";
    const ACCOUNT: &str = "password for this Mac";

    pub fn save(password: &str) -> bool {
        match set_generic_password(SERVICE, ACCOUNT, password.as_bytes()) {
            Ok(()) => true,
            Err(e) => {
                hbb_common::log::warn!("password copy not saved: {}", e.code());
                false
            }
        }
    }

    pub fn load() -> Option<String> {
        String::from_utf8(get_generic_password(SERVICE, ACCOUNT).ok()?).ok()
    }
}

#[cfg(target_os = "windows")]
mod os {
    use hbb_common::config::LocalConfig;
    use std::ptr::{null, null_mut};
    use winapi::um::{
        dpapi::{CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN},
        winbase::LocalFree,
        wincrypt::DATA_BLOB,
    };

    /// Local option: the DPAPI blob, in hex.
    const OPTION: &str = "boring-shown-password";

    /// Runs DPAPI over `input`, either way. None if Windows said no.
    fn dpapi(input: &[u8], protect: bool) -> Option<Vec<u8>> {
        let mut data = input.to_vec();
        let mut from = DATA_BLOB { cbData: data.len() as u32, pbData: data.as_mut_ptr() };
        let mut to = DATA_BLOB { cbData: 0, pbData: null_mut() };
        unsafe {
            let ok = if protect {
                CryptProtectData(&mut from, null(), null_mut(), null_mut(), null_mut(), CRYPTPROTECT_UI_FORBIDDEN, &mut to)
            } else {
                CryptUnprotectData(&mut from, null_mut(), null_mut(), null_mut(), null_mut(), CRYPTPROTECT_UI_FORBIDDEN, &mut to)
            };
            if ok == 0 || to.pbData.is_null() {
                return None;
            }
            let out = std::slice::from_raw_parts(to.pbData, to.cbData as usize).to_vec();
            LocalFree(to.pbData as _);
            Some(out)
        }
    }

    pub fn save(password: &str) -> bool {
        let Some(blob) = dpapi(password.as_bytes(), true) else {
            hbb_common::log::warn!("password copy not saved");
            return false;
        };
        LocalConfig::set_option(OPTION.to_owned(), super::to_hex(&blob));
        true
    }

    pub fn load() -> Option<String> {
        let blob = super::from_hex(&LocalConfig::get_option(OPTION))?;
        String::from_utf8(dpapi(&blob, false)?).ok()
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
mod os {
    pub fn save(_: &str) -> bool {
        false
    }
    pub fn load() -> Option<String> {
        None
    }
}

pub use os::{load, save};

#[cfg(any(target_os = "windows", test))]
fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(any(target_os = "windows", test))]
fn from_hex(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || s.len() % 2 != 0 || !s.is_ascii() {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_goes_both_ways_and_refuses_junk() {
        assert_eq!(from_hex(&to_hex(&[0, 9, 255])), Some(vec![0, 9, 255]));
        for bad in ["", "abc", "zz", "é"] {
            assert_eq!(from_hex(bad), None, "{bad}");
        }
    }
}
