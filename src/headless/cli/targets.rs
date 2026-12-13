//! `targets [--json]`: every Target this Controller has a saved password for, by the name the app
//! shows for it, and the saved names every verb accepts in place of a Machine ID or address.
//!
//! A Target's name is its alias, else the hostname it last reported (Mac Home's rule). Online state:
//! a Machine ID asks the Hosted servers (`peer_online::query_online_states`, the app's own query);
//! an address Target (a name or IP the app reaches by Direct Link) is online when its Direct Link
//! port answers a TCP connect.

use std::collections::HashSet;

use hbb_common::{
    config::{PeerConfig, RELAY_PORT},
    futures::future::join_all,
    socket_client::check_port,
    timeout,
    tokio::net::TcpStream,
};

use super::Failure;

pub const USAGE: &str = "targets [--json]";

/// How long an address Target gets to answer before it's listed offline.
const DIRECT_PROBE_MS: u64 = 3_000;

/// A Target this Controller can log in to alone.
struct Saved {
    id: String,
    name: String,
}

/// Every Target with a saved password, by name (any case), then ID.
fn saved() -> Vec<Saved> {
    // PeerConfig::peers would delete a peer file with no platform recorded: load each one instead.
    let mut all: Vec<Saved> = PeerConfig::get_vec_id_modified_time_path(&None)
        .into_iter()
        .filter_map(|(id, _, _)| {
            let config = PeerConfig::load(&id);
            if config.password.is_empty() {
                return None;
            }
            let name = match config.options.get("alias") {
                Some(alias) if !alias.is_empty() => alias.clone(),
                _ => config.info.hostname,
            };
            Some(Saved { id, name })
        })
        .collect();
    all.sort_by_cached_key(|s| (s.name.to_lowercase(), s.id.clone()));
    all
}

/// The ID `target` stands for: itself when a password is saved for it, else the one saved Target
/// with that name (any case). Anything else comes back as typed; the login then stops at the
/// missing password with [`not_saved`].
pub(super) fn id_of(target: &str) -> String {
    if !PeerConfig::load(target).password.is_empty() {
        return target.to_owned();
    }
    let all = saved();
    match named(&all, target)[..] {
        [one] => one.id.clone(),
        _ => target.to_owned(),
    }
}

/// The saved Targets called `name` (any case).
fn named<'a>(all: &'a [Saved], name: &str) -> Vec<&'a Saved> {
    let wanted = name.to_lowercase();
    all.iter().filter(|s| s.name.to_lowercase() == wanted).collect()
}

/// The error for a target with no saved password: the saved names and IDs close to it, and how to
/// see them all or add one.
pub(super) fn not_saved(target: &str) -> String {
    let label = |s: &Saved| if s.name.is_empty() { s.id.clone() } else { format!("{} ({})", s.name, s.id) };
    let all = saved();
    let same = named(&all, target);
    if same.len() > 1 {
        let same: Vec<String> = same.into_iter().map(label).collect();
        return format!("{target} is the name of more than one saved Target: {}. Use its ID.", same.join(", "));
    }
    let near: Vec<String> = all
        .iter()
        .filter(|s| close(target, &s.name) || close(target, &s.id))
        .map(label)
        .collect();
    let hint = if near.is_empty() {
        String::new()
    } else {
        format!(" Did you mean {}?", near.join(", "))
    };
    format!(
        "no saved password for {target}.{hint} `{} targets` lists the saved ones. To add one, connect \
         to it once in the Boring Remote app with \"Remember password\" ticked, then try again.",
        crate::headless::COMMAND
    )
}

/// A typo away, or one inside the other: `boot` ~ `booth`, `fco` ~ `fco-pro`.
fn close(typed: &str, saved: &str) -> bool {
    let (a, b) = (typed.to_lowercase(), saved.to_lowercase());
    if a.is_empty() || b.is_empty() {
        return false;
    }
    let inside = a.chars().count() >= 3 && (b.contains(&a) || a.contains(&b));
    inside || edits(&a, &b) <= 2
}

/// Levenshtein distance.
fn edits(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut diag = row[0];
        row[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let next = (row[j + 1] + 1).min(row[j] + 1).min(diag + usize::from(ca != *cb));
            diag = row[j + 1];
            row[j + 1] = next;
        }
    }
    row[b.len()]
}

pub fn args(args: &[String]) -> Option<bool> {
    match args {
        [] => Some(false),
        [json] if json == "--json" => Some(true),
        _ => None,
    }
}

/// `targets`: one line per Target (`name  id  online|offline`), or a JSON array of
/// `{name, id, online}` with `--json`. A Target with no name has `""` (and `-` in the table).
pub async fn targets(json: bool) -> Result<i32, Failure> {
    let all = saved();
    let online = online(&all).await;
    if json {
        let list: Vec<_> = all
            .iter()
            .map(|s| serde_json::json!({ "name": s.name, "id": s.id, "online": online.contains(&s.id) }))
            .collect();
        println!("{}", serde_json::Value::Array(list));
        return Ok(0);
    }
    if all.is_empty() {
        eprintln!(
            "No saved Targets. Connect to one once in the Boring Remote app with \"Remember password\" ticked."
        );
        return Ok(0);
    }
    let width = |f: fn(&Saved) -> usize| all.iter().map(f).max().unwrap_or(0);
    let (wn, wi) = (width(|s| s.name.chars().count().max(1)), width(|s| s.id.chars().count()));
    for s in &all {
        let name = if s.name.is_empty() { "-" } else { s.name.as_str() };
        let state = if online.contains(&s.id) { "online" } else { "offline" };
        println!("{name:<wn$}  {:<wi$}  {state}", s.id);
    }
    Ok(0)
}

/// The IDs of the Targets that answer now (Hosted query and Direct Link probes run together).
async fn online(all: &[Saved]) -> HashSet<String> {
    let (ids, addresses): (Vec<&Saved>, Vec<&Saved>) =
        all.iter().partition(|s| crate::client::boring_is_machine_id(&s.id));
    let ids: Vec<String> = ids.into_iter().map(|s| s.id.clone()).collect();
    let hosted = async move {
        let mut on = vec![];
        if !ids.is_empty() {
            crate::client::peer_online::query_online_states(ids, |online, _| on = online).await;
        }
        on
    };
    let direct = join_all(addresses.into_iter().map(|s| async move {
        let addr = check_port(&s.id, RELAY_PORT + 1);
        let up = matches!(timeout(DIRECT_PROBE_MS, TcpStream::connect(addr)).await, Ok(Ok(_)));
        up.then(|| s.id.clone())
    }));
    let (hosted, direct) = hbb_common::tokio::join!(hosted, direct);
    hosted.into_iter().chain(direct.into_iter().flatten()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn close_matches_typos_and_parts_but_not_strangers() {
        assert!(close("boot", "booth"));
        assert!(close("BOOTH", "booth"));
        assert!(close("fco", "fco-pro"));
        assert!(close("fco-pr0", "fco-pro"));
        assert!(!close("studio", "booth"));
        assert!(!close("a", "booth"));
        assert!(!close("x", ""));
    }

    #[test]
    fn edits_counts_levenshtein() {
        assert_eq!(edits("kitten", "sitting"), 3);
        assert_eq!(edits("", "abc"), 3);
        assert_eq!(edits("same", "same"), 0);
    }
}
