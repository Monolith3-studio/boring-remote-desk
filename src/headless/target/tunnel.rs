//! The Target side of a headless tunnel: it reaches this machine's own localhost and nothing
//! else (ADR 0006), so a church Mac can't be scripted into a door onto the church network. A
//! screen session's tunnel keeps upstream's behavior.

use base::message_proto::PortForward;

/// The Target's answer to a headless tunnel aimed anywhere but its own localhost.
pub const LOCAL_ONLY: &str =
    "Headless tunnels reach only the Target's own localhost (localhost, 127.0.0.1 or ::1).";

/// Why this port-forward login can't go on, or None. `pf` is the login's target after
/// normalize_port_forward_target (an empty host and RDP are localhost by then).
pub fn refusal(headless: bool, controller: &str, pf: &PortForward) -> Option<&'static str> {
    if !headless || is_local(&pf.host) {
        return None;
    }
    record_refused_tunnel(controller, &format!("{}:{}", pf.host, pf.port));
    Some(LOCAL_ONLY)
}

fn is_local(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || matches!(host, "127.0.0.1" | "::1" | "[::1]")
}

/// Where a refused headless tunnel is recorded: the app log for now, the Command log (ticket 03).
fn record_refused_tunnel(controller: &str, addr: &str) {
    hbb_common::log::warn!("headless tunnel refused: {addr} (Controller {controller}): not this Target's localhost");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pf(host: &str) -> PortForward {
        PortForward {
            host: host.to_owned(),
            port: 80,
            ..Default::default()
        }
    }

    #[test]
    fn a_headless_tunnel_reaches_only_this_targets_loopback() {
        for host in ["localhost", "LocalHost", "127.0.0.1", "::1", "[::1]"] {
            assert_eq!(refusal(true, "c", &pf(host)), None, "{host}");
        }
        for host in ["192.168.1.10", "10.0.0.1", "example.com", "127.0.0.2", "localhost.example.com", "RDP"] {
            assert_eq!(refusal(true, "c", &pf(host)), Some(LOCAL_ONLY), "{host}");
        }
    }

    #[test]
    fn a_screen_session_tunnel_reaches_any_host_as_upstream() {
        for host in ["192.168.1.10", "example.com", "localhost"] {
            assert_eq!(refusal(false, "c", &pf(host)), None, "{host}");
        }
    }
}
