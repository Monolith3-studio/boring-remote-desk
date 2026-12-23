//! `tunnel <target> <rport> [lport]`: the Target's own localhost:<rport> at this machine's
//! localhost:<lport>, until Ctrl-C or SIGTERM. Ready = one stdout line: the port, or `{"port": N}`
//! with `--json` (`{"port": null, "error"}` if it never got there).
//!
//! One headless port-forward login carries every local connection as a channel of the existing
//! multiplexed tunnel (crate::port_forward_mux). If that login ends, the next local connection
//! logs in again. The Target decides what it lets a headless tunnel reach (target/tunnel.rs).

use std::io::Write;

use crate::{
    headless::{
        cli::{Failure, Headless, Session},
        COMMAND, EXIT_FAILED,
    },
    port_forward_mux::{Claim, Tunnel},
};
use hbb_common::{log, rendezvous_proto::ConnType, tokio};

pub const USAGE: &str = "tunnel [--json] <target> <rport> [lport]";

pub struct Args<'a> {
    target: &'a str,
    host: String,
    rport: i32,
    lport: u16,
    json: bool,
}

/// `[--json] <target> <rport> [lport]`. `rport` may name the Target's loopback too (`127.0.0.1:1025`,
/// `[::1]:1025`); no lport, or 0, picks a free one.
pub fn args(args: &[String]) -> Option<Args<'_>> {
    let json = args.first().is_some_and(|a| a == "--json");
    let (target, remote, lport) = match &args[usize::from(json)..] {
        [target, remote] => (target, remote, "0"),
        [target, remote, lport] => (target, remote, lport.as_str()),
        _ => return None,
    };
    let (host, rport) = match remote.rsplit_once(':') {
        Some((host, port)) => (host.to_owned(), port),
        None => ("localhost".to_owned(), remote.as_str()),
    };
    Some(Args {
        target,
        host,
        rport: rport.parse::<u16>().ok().filter(|p| *p != 0)?.into(),
        lport: lport.parse().ok()?,
        json,
    })
}

pub async fn tunnel(a: Args<'_>) -> Result<i32, Failure> {
    let json = a.json;
    let served = serve(a).await;
    if let (true, Err(failure)) = (json, &served) {
        println!("{}", serde_json::json!({ "port": null, "error": failure.message }));
    }
    served
}

/// Listens, logs in, says the port, then carries connections until stopped. Fails only before the port line.
async fn serve(a: Args<'_>) -> Result<i32, Failure> {
    let stop = stopped();
    tokio::pin!(stop);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", a.lport))
        .await
        .map_err(|e| Failure::new(EXIT_FAILED, format!("can't listen on localhost:{}: {e}", a.lport)))?;
    let lport = listener
        .local_addr()
        .map_err(|e| Failure::new(EXIT_FAILED, format!("can't listen: {e}")))?
        .port();
    let tunnel = Tunnel::new();
    tokio::select! {
        _ = &mut stop => return Ok(0),
        opened = open(&tunnel, &a) => opened?,
    }
    if a.json {
        println!("{}", serde_json::json!({ "port": lport }));
    } else {
        println!("{lport}");
    }
    std::io::stdout().flush().ok();
    loop {
        let socket = tokio::select! {
            _ = &mut stop => return Ok(0),
            accepted = listener.accept() => match accepted {
                Ok((socket, _)) => socket,
                Err(e) => {
                    log::trace!("tunnel accept failed: {e}");
                    continue;
                }
            },
        };
        if !matches!(tunnel.claim(), Claim::Muxed(_)) {
            let reopened = tokio::select! {
                _ = &mut stop => return Ok(0),
                opened = open(&tunnel, &a) => opened,
            };
            if let Err(failure) = reopened {
                eprintln!("{COMMAND}: {}", failure.message);
                continue;
            }
        }
        if let Claim::Muxed(handle) = tunnel.claim() {
            if let Err(e) = handle.open(&a.host, a.rport, socket, Vec::new()) {
                eprintln!("{COMMAND}: {e}");
            }
        }
    }
}

/// Logs in as a headless port forward to `host:rport` and hands the session to `tunnel`.
async fn open(tunnel: &Tunnel, a: &Args<'_>) -> Result<(), Failure> {
    let ui = Headless::new(a.target, ConnType::PORT_FORWARD);
    {
        let mut lc = ui.lc.write().unwrap();
        lc.port_forward = (a.host.clone(), a.rport);
        lc.port_forward_multiplex = true;
    }
    let session = Session::connect_as(ui.clone(), a.target, ConnType::PORT_FORWARD).await?;
    tunnel.set_muxed(session.stream, ui);
    Ok(())
}

async fn stopped() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = term.recv() => {}
                _ = ctrl_c() => {}
            }
            return;
        }
    }
    // Windows has no SIGTERM: a script stops a console process it started with Ctrl-Break.
    #[cfg(windows)]
    if let Ok(mut brk) = tokio::signal::windows::ctrl_break() {
        tokio::select! {
            _ = brk.recv() => {}
            _ = ctrl_c() => {}
            _ = parent_gone() => {}
        }
        return;
    }
    ctrl_c().await
}

/// Ctrl-C. One that can't be watched never comes: the tunnel says so and runs until it is ended
/// another way, instead of ending as soon as it starts.
async fn ctrl_c() {
    if let Err(err) = tokio::signal::ctrl_c().await {
        eprintln!("{COMMAND}: Ctrl-C won't stop this tunnel ({err}); end its process instead");
        std::future::pending::<()>().await;
    }
}

/// Windows: the release exe is a GUI program, so a console's Ctrl-C or Ctrl-Break never reaches it
/// through boring-remote.cmd. The tunnel ends when what started it (that cmd.exe, a script) is gone.
#[cfg(windows)]
async fn parent_gone() {
    use hbb_common::sysinfo::{Pid, System};
    let mut sys = System::new();
    sys.refresh_processes();
    let parent = sys.process(Pid::from_u32(std::process::id())).and_then(|me| me.parent());
    // Its start time tells it from a later process that got the same id.
    let Some((parent, born)) = parent.and_then(|p| Some((p, sys.process(p)?.start_time()))) else {
        return std::future::pending().await;
    };
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        if !sys.refresh_process(parent) || sys.process(parent).map(|p| p.start_time()) != Some(born) {
            return;
        }
    }
}
