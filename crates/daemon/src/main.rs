#[cfg(not(target_os = "linux"))]
compile_error!("The netfence daemon only supports Linux so far.");

mod adapter;
mod appnet;
mod docker;
mod engine;
mod firewall;
mod launch;
mod ruleset;
mod server;
mod sys;
mod tunnel;
mod vpn;

use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::mpsc::channel;

use netfence_core::proto::{call, socket_path, Request, Response, Status, TunnelState};

const USAGE: &str = "\
Usage:
  netfence daemon [--allow-user NAME] [--config FILE] [--docker SOCKET] [--docker-desktop]
                              run the enforcement daemon (root); with --docker-desktop it runs in a
                              container, inside the virtual machine of Docker Desktop
  netfence cleanup            remove application namespaces and host rules (root, daemon stopped)
  netfence status             list containers, applications and VPNs
  netfence run APP            run an application in this terminal
  netfence request JSON       send a raw request, for scripting
  netfence relay [--desktop]  pass on requests from standard input, for a window on another machine;
                              with --desktop it may also start applications in this session
";

#[derive(Clone)]
pub struct Options {
    pub allow_user: Option<String>,
    pub config: PathBuf,
    pub docker: PathBuf,
    /// We are in the virtual machine of Docker Desktop, and the user's computer is the one around it.
    pub docker_desktop: bool,
    /// Holds the socket and generated files. Hidden from confined applications.
    pub runtime: PathBuf,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["daemon", rest @ ..] => daemon(rest).map(|()| 0),
        ["cleanup"] => cleanup().map(|()| 0),
        ["status"] => status().map(|()| 0),
        ["run", app] => server::run_attached(app),
        ["request", json] => request(json).map(|()| 0),
        ["relay"] => relay(false).map(|()| 0),
        ["relay", "--desktop"] => relay(true).map(|()| 0),
        ["--version"] => {
            println!("netfence {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        _ => {
            eprint!("{USAGE}");
            Ok(2)
        }
    };
    match result {
        Ok(code) => ExitCode::from(code as u8),
        Err(e) => {
            eprintln!("netfence: {e}");
            ExitCode::FAILURE
        }
    }
}

fn require_root() -> Result<(), String> {
    // SAFETY: plain system call.
    if unsafe { libc::geteuid() } != 0 {
        return Err("this needs root".into());
    }
    Ok(())
}

fn daemon(mut args: &[&str]) -> Result<(), String> {
    let socket = socket_path();
    let mut options = Options {
        allow_user: None,
        config: "/etc/netfence/config.json".into(),
        docker: "/run/docker.sock".into(),
        docker_desktop: false,
        runtime: socket.parent().map(PathBuf::from).unwrap_or_default(),
    };
    while let [flag, rest @ ..] = args {
        if *flag == "--docker-desktop" {
            options.docker_desktop = true;
            args = rest;
            continue;
        }
        let [value, rest @ ..] = rest else { break };
        match *flag {
            "--allow-user" => options.allow_user = Some((*value).into()),
            "--config" => options.config = value.into(),
            "--docker" => options.docker = value.into(),
            _ => return Err(format!("unknown option {flag}\n{USAGE}")),
        }
        args = rest;
    }
    if let [extra, ..] = args {
        return Err(format!("unexpected argument {extra}\n{USAGE}"));
    }
    require_root()?;
    if UnixStream::connect(&socket).is_ok() {
        return Err(format!("another daemon is already listening on {}", socket.display()));
    }
    // The whole directory is hidden from applications, so it must not be a shared one such as /tmp.
    if !options.runtime.ends_with("netfence") {
        return Err("the socket must live in a directory named \"netfence\"".into());
    }
    std::fs::create_dir_all(&options.runtime).map_err(|e| format!("{}: {e}", options.runtime.display()))?;
    for tool in ["nft", "ip"] {
        sys::run(None, tool, &["-V"], None).map_err(|e| format!("{e}. Install nftables and iproute2"))?;
    }
    let (tx, rx) = channel();
    let engine = engine::Engine::new(options.clone(), tx.clone())?;
    std::thread::spawn(move || {
        // A daemon whose engine died must not keep answering as if rules were enforced.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.run(rx)));
        sys::log("the engine stopped unexpectedly");
        std::process::exit(1);
    });
    server::serve(&options, tx)
}

fn cleanup() -> Result<(), String> {
    require_root()?;
    if UnixStream::connect(socket_path()).is_ok() {
        return Err("stop the daemon first".into());
    }
    appnet::cleanup();
    tunnel::destroy_all();
    println!("Removed application namespaces and host rules. Containers shed their rules when they restart.");
    Ok(())
}

fn request(json: &str) -> Result<(), String> {
    let request: Request = serde_json::from_str(json).map_err(|e| format!("bad request: {e}"))?;
    match call(&request)? {
        Response::Text { text } => println!("{text}"),
        response => println!("{}", serde_json::to_string_pretty(&response).map_err(|e| e.to_string())?),
    }
    Ok(())
}

/// One request per line in, one answer per line out. `netfence-gui` runs this over SSH, and
/// from Windows inside WSL, which can show the windows of applications.
fn relay(desktop: bool) -> Result<(), String> {
    use std::io::{BufRead, Write};
    let mut out = std::io::stdout().lock();
    for line in std::io::stdin().lock().lines() {
        let request = serde_json::from_str(&line.map_err(|e| e.to_string())?);
        let answer = match request.map_err(|e| format!("bad request: {e}")) {
            // The environment has to be the one of this session, not of whoever asks.
            Ok(Request::Launch { app, .. }) if desktop => call(&Request::launch(&app)),
            // The desktop it would need is on the other machine.
            Ok(Request::Launch { .. }) => Err("applications can only be started on the server itself".into()),
            Ok(request) => call(&request),
            Err(e) => Err(format!("{e}. The window and the server may have different versions of Netfence")),
        };
        let answer = answer.unwrap_or_else(|message| Response::Error { message });
        let line = serde_json::to_string(&answer).map_err(|e| e.to_string())?;
        // Failing here only means that the other side has left.
        if writeln!(out, "{line}").and_then(|()| out.flush()).is_err() {
            break;
        }
    }
    Ok(())
}

fn status() -> Result<(), String> {
    let Response::State { state } = call(&Request::State)? else { return Err("unexpected answer".into()) };
    if let Some(e) = &state.docker_error {
        eprintln!("{e}");
    }
    let describe = |status: &Status| match status {
        Status::Unmanaged => "not managed".to_string(),
        Status::Waiting => "waiting (not running)".to_string(),
        Status::Enforced => "enforced".to_string(),
        Status::Failed(e) => format!("FAILED: {e}"),
    };
    let policy =
        |id: Option<&String>| id.and_then(|id| state.config.policy(id)).map_or("-".to_string(), |p| p.name.clone());
    println!("{:<12}{:<32}{:<24}STATUS", "KIND", "NAME", "POLICY");
    if let Some(seconds) = state.trial {
        println!("The last change is undone in {seconds} s unless it is kept.");
    }
    for c in &state.containers {
        let name = policy(state.config.containers.get(&c.name));
        println!("{:<12}{:<32}{:<24}{}", "container", c.name, name, describe(&c.enforcement.status));
    }
    for a in &state.config.apps {
        let status = state.apps.get(&a.id).map(|s| describe(&s.enforcement.status)).unwrap_or_default();
        println!("{:<12}{:<32}{:<24}{}", "app", a.id, policy(Some(&a.policy)), status);
    }
    for t in &state.config.tunnels {
        let status = match state.tunnels.get(&t.id) {
            None => "not in use".to_string(),
            Some(TunnelState { error: Some(e), .. }) => format!("FAILED: {e}"),
            Some(TunnelState { handshake: Some(age), .. }) => format!("up, last contact {age} s ago"),
            Some(_) => "up, no contact yet".to_string(),
        };
        println!("{:<12}{:<32}{:<24}{status}", "tunnel", t.id, "-");
    }
    for v in &state.vpns {
        println!("{:<12}{:<32}{:<24}{}, {} devices", "vpn", v.interface, "-", v.kind, v.devices.len());
    }
    Ok(())
}
