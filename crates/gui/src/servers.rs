//! The machines this window can show, and the line to each of them.
//!
//! A server is reached by running `netfence relay` on it over SSH. That needs no open port and no
//! setup beyond a normal login, and it ends by itself when this window is gone. Under Windows the
//! same command runs in a WSL distribution through `wsl.exe`, and on a Mac in the daemon's own
//! container through `docker exec`.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use netfence_core::model::{new_id, valid_id};
use netfence_core::proto::{parse_response, Request, Response};
use serde::{Deserialize, Serialize};

use crate::demo::Demo;

/// Long enough for a slow login. A dead line is noticed earlier, by SSH itself.
const PATIENCE: Duration = Duration::from_secs(25);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Server {
    /// Names the file with the arrangement of its map.
    pub id: String,
    pub name: String,
    /// `[user@]host[:port]`, or a name from the user's SSH configuration.
    pub address: String,
}

#[derive(Default, Serialize, Deserialize)]
pub struct Servers {
    pub list: Vec<Server>,
    /// The one shown last, or nothing for this computer.
    pub last: Option<String>,
}

impl Servers {
    pub fn load(file: &Option<PathBuf>) -> Self {
        let text = file.as_ref().and_then(|f| std::fs::read_to_string(f).ok());
        let mut servers: Servers = text.and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
        let mut seen = BTreeSet::new();
        servers.list.retain(|s| valid_id(&s.id) && ssh_target(&s.address).is_ok() && seen.insert(s.id.clone()));
        servers
    }

    pub fn save(&self, file: &PathBuf) -> Result<(), String> {
        let json = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        file.parent().map_or(Ok(()), std::fs::create_dir_all).map_err(|e| e.to_string())?;
        std::fs::write(file, json).map_err(|e| e.to_string())
    }

    pub fn get(&self, id: &str) -> Option<&Server> {
        self.list.iter().find(|s| s.id == id)
    }

    /// Check what was typed into the form and turn it into a server.
    pub fn parse(&self, id: Option<&str>, name: &str, address: &str) -> Result<Server, String> {
        let (name, address) = (name.trim(), address.trim());
        let (_, host) = ssh_target(address)?;
        if self.list.iter().any(|s| s.address == address && Some(s.id.as_str()) != id) {
            return Err("this server is in the list already".into());
        }
        let name = if name.is_empty() { host.rsplit('@').next().unwrap_or(&host) } else { name };
        let id = id.map_or_else(|| new_id(name, self.list.iter().map(|s| s.id.as_str())), str::to_string);
        Ok(Server { id, name: name.into(), address: address.into() })
    }
}

/// The port, if one is given, and the destination as `ssh` wants it.
fn ssh_target(address: &str) -> Result<(Option<u16>, String), String> {
    let (host, port) = match address.rsplit_once(':') {
        // More colons mean an IPv6 address, which needs brackets next to a port.
        Some((host, port)) if !host.contains(':') || host.ends_with(']') => {
            (host, Some(port.parse().map_err(|_| format!("\"{port}\" is not a port"))?))
        }
        _ => (address, None),
    };
    let host = host.replace(['[', ']'], "");
    let plain = |c: char| c.is_alphanumeric() || "._-@:%+".contains(c);
    // A leading dash would be taken for an option.
    if host.is_empty() || host.starts_with('-') || host.ends_with('@') || host.contains("@-") || !host.chars().all(plain) {
        return Err("enter an address such as you@server.example.com".into());
    }
    Ok((port, host))
}

/// Why something did not work, and what to do about it.
#[derive(Clone, Debug)]
pub struct Trouble {
    pub message: String,
    /// The connection broke, so it is unknown whether the request was carried out.
    pub lost: bool,
    /// Trying again would give the same answer, or get this computer banned for knocking too often.
    pub hopeless: bool,
    /// A command that may help, with a word on where to run it.
    pub remedy: Option<(&'static str, String)>,
}

/// Where requests go.
pub enum Line {
    #[cfg(target_os = "linux")]
    Local,
    Relay(Relay),
    Demo(Box<Demo>),
}

impl Line {
    /// Whether the daemon is in a virtual machine on this computer, and does not see the computer itself.
    #[cfg(target_os = "macos")]
    pub fn is_docker(&self) -> bool {
        matches!(self, Line::Relay(Relay { way: Way::Docker, .. }))
    }

    pub fn call(&mut self, request: &Request) -> Result<Response, Trouble> {
        let refused = |message| Trouble { message, lost: false, hopeless: false, remedy: None };
        match self {
            #[cfg(target_os = "linux")]
            Line::Local => netfence_core::proto::call(request)
                .map_err(|message| Trouble { remedy: daemon_remedy(&message), ..refused(message) }),
            Line::Demo(demo) => demo.call(request).map_err(refused),
            Line::Relay(relay) => relay.call(request),
        }
    }
}

/// How to run a command on the other machine.
enum Way {
    /// With the address.
    Ssh(String),
    /// With the name of the distribution.
    Wsl(String),
    /// In the container that packaging/docker-desktop.sh sets up.
    Docker,
}

/// Where Docker Desktop puts its command line tool. Programs started from the Finder do not get the `PATH` of a
/// terminal, so a plain `docker` is often not found.
fn docker() -> PathBuf {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let home = std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".docker/bin"));
    let usual = ["/usr/local/bin", "/opt/homebrew/bin", "/Applications/Docker.app/Contents/Resources/bin"].map(PathBuf::from);
    let found = std::env::split_paths(&path).chain(usual).chain(home).map(|d| d.join("docker")).find(|p| p.is_file());
    found.unwrap_or_else(|| "docker".into())
}

pub struct Relay {
    way: Way,
    open: Option<Session>,
}

struct Session {
    child: Child,
    input: ChildStdin,
    answers: Receiver<String>,
    /// Arrive once the command has ended.
    complaints: Receiver<String>,
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A command that does not open a console window next to ours under Windows.
fn quiet(program: impl AsRef<std::ffi::OsStr>) -> Command {
    #[allow(unused_mut)]
    let mut command = Command::new(program);
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        std::os::windows::process::CommandExt::creation_flags(&mut command, CREATE_NO_WINDOW);
    }
    command
}

fn wsl() -> Command {
    let mut wsl = quiet("wsl.exe");
    // Its own messages are UTF-16 otherwise.
    wsl.env("WSL_UTF8", "1");
    wsl
}

/// The WSL distributions on this computer, the default one first. Asking does not start any.
#[cfg(windows)]
pub fn distributions() -> Vec<String> {
    let (send, names) = channel();
    thread::spawn(move || {
        let list = wsl().args(["--list", "--quiet"]).stdin(Stdio::null()).output();
        send.send(list.ok().filter(|o| o.status.success()).map(|o| distributions_in(&o.stdout)))
    });
    // A broken WSL can take forever to answer, and servers are still of use then.
    names.recv_timeout(Duration::from_secs(5)).ok().flatten().unwrap_or_default()
}

#[cfg(any(windows, test))]
fn distributions_in(output: &[u8]) -> Vec<String> {
    let text = plain_text(output);
    let names = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('-'));
    // These belong to container engines, and nobody can install anything in them.
    let engines = ["docker-desktop", "rancher-desktop", "podman-"];
    names.filter(|n| !engines.iter().any(|e| n.starts_with(e))).map(str::to_string).collect()
}

/// Old versions of WSL only write UTF-16, which is ASCII with zeros in between for our purposes.
fn plain_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).replace('\0', "")
}

impl Relay {
    pub fn ssh(address: &str) -> Self {
        Relay { way: Way::Ssh(address.into()), open: None }
    }

    pub fn wsl(distribution: &str) -> Self {
        Relay { way: Way::Wsl(distribution.into()), open: None }
    }

    pub fn docker() -> Self {
        Relay { way: Way::Docker, open: None }
    }

    fn command(&self) -> Result<Command, String> {
        let address = match &self.way {
            Way::Ssh(address) => address,
            Way::Wsl(distribution) => {
                let mut wsl = wsl();
                wsl.args(["--distribution", distribution, "--cd", "/", "--exec", "netfence", "relay", "--desktop"]);
                return Ok(wsl);
            }
            Way::Docker => {
                let mut docker = quiet(docker());
                docker.args(["exec", "-i", "netfence", "netfence", "relay"]);
                return Ok(docker);
            }
        };
        let (port, host) = ssh_target(address)?;
        let mut ssh = quiet("ssh");
        // There is no terminal to ask anything in, and nothing of this desktop is lent to the server.
        ssh.args(["-T", "-a", "-x", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ClearAllForwardings=yes"]);
        ssh.args(["-o", "ServerAliveInterval=4", "-o", "ServerAliveCountMax=2"]);
        ssh.args(port.map(|p| format!("-p{p}"))).args(["--", &host, "netfence relay"]);
        Ok(ssh)
    }

    fn connect(&self) -> Result<Session, Trouble> {
        let failed = |message| Trouble { message, lost: false, hopeless: false, remedy: None };
        let name = match self.way {
            Way::Ssh(_) => "SSH",
            Way::Wsl(_) => "WSL",
            Way::Docker => "Docker",
        };
        let mut command = self.command().map_err(failed)?;
        command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn().map_err(|e| failed(format!("{name} could not be started: {e}. Is it installed?")))?;
        let pipes = (child.stdin.take(), child.stdout.take(), child.stderr.take());
        let (Some(input), Some(output), Some(errors)) = pipes else { return Err(failed(format!("{name} could not be started"))) };
        let (answer, answers) = channel();
        let (complain, complaints) = channel();
        // WSL and Docker report some of their own troubles on standard output.
        let aside = (!matches!(self.way, Way::Ssh(_))).then(|| complain.clone());
        thread::spawn(move || {
            for line in BufReader::new(output).split(b'\n').map_while(Result::ok) {
                // Some servers greet with a text first. Answers are always objects.
                let gone = match &aside {
                    _ if line.starts_with(b"{") => answer.send(String::from_utf8_lossy(&line).into_owned()).is_err(),
                    Some(aside) => aside.send(plain_text(&line) + "\n").is_err(),
                    None => false,
                };
                if gone {
                    break;
                }
            }
        });
        thread::spawn(move || {
            let mut text = vec![];
            let _ = errors.take(64 << 10).read_to_end(&mut text);
            complain.send(plain_text(&text))
        });
        Ok(Session { child, input, answers, complaints })
    }

    fn call(&mut self, request: &Request) -> Result<Response, Trouble> {
        let mut session = match self.open.take() {
            Some(session) => session,
            None => self.connect()?,
        };
        let mut line = serde_json::to_string(request).unwrap_or_default();
        line.push('\n');
        let sent = session.input.write_all(line.as_bytes());
        let answer = sent.map_err(|_| RecvTimeoutError::Disconnected).and_then(|()| session.answers.recv_timeout(PATIENCE));
        match answer {
            Ok(line) => {
                self.open = Some(session);
                parse_response(&line).map_err(|message| {
                    let remedy = daemon_remedy(&message);
                    Trouble { message, lost: false, hopeless: false, remedy }
                })
            }
            // Never repeated here: the server may have carried it out and only the answer got lost.
            Err(RecvTimeoutError::Timeout) => {
                Err(Trouble { message: "The server does not answer.".into(), lost: true, hopeless: false, remedy: None })
            }
            Err(RecvTimeoutError::Disconnected) => {
                let next = || session.complaints.recv_timeout(Duration::from_secs(2)).ok();
                let text: String = std::iter::from_fn(next).collect();
                Err(match &self.way {
                    Way::Ssh(address) => explain(&text, address),
                    Way::Wsl(_) => explain_wsl(&text),
                    Way::Docker => explain_docker(&text),
                })
            }
        }
    }
}

fn daemon_remedy(message: &str) -> Option<(&'static str, String)> {
    match () {
        _ if message.contains("is not reachable") => Some(("Start it with:", "sudo systemctl start netfence".into())),
        _ if message.contains("netfence group") => {
            Some(("Join the group, then log in again:", "sudo usermod -aG netfence $USER".into()))
        }
        _ => None,
    }
}

fn explain_wsl(text: &str) -> Trouble {
    let known = |message: &str, remedy| Trouble { message: message.into(), lost: false, hopeless: true, remedy };
    match () {
        _ if text.contains("execvpe(netfence)") => {
            let command = "./dev.sh build --release -p netfence && sudo packaging/install.sh";
            known("Netfence is not installed in this distribution.", Some(("Install it there, from the Netfence folder:", command.into())))
        }
        _ if text.contains("WSL_E_DISTRO_NOT_FOUND") => known("This distribution does not exist any more.", None),
        _ if text.contains("Usage:") => known("This distribution has an older version of Netfence, which has to be updated.", None),
        _ => {
            let last = text.lines().map(str::trim).rfind(|l| !l.is_empty());
            Trouble { message: last.unwrap_or("The connection was closed.").into(), lost: true, hopeless: false, remedy: None }
        }
    }
}

fn explain_docker(text: &str) -> Trouble {
    let known = |message: &str, hopeless, remedy| Trouble { message: message.into(), lost: false, hopeless, remedy };
    let start = Some(("In a terminal:", "docker start netfence".to_string()));
    match () {
        _ if text.contains("No such container") => {
            let command = "packaging/install.sh".to_string();
            known("Netfence is not set up in Docker Desktop yet.", true, Some(("In a terminal, from the Netfence folder:", command)))
        }
        _ if text.contains("is not running") => known("The container that Netfence runs in is stopped.", false, start),
        _ if text.contains("is paused") => {
            known("The container that Netfence runs in is paused.", false, Some(("In a terminal:", "docker unpause netfence".into())))
        }
        _ if text.contains("docker API") || text.contains("docker daemon") => known("Docker Desktop is not running. Start it to go on.", false, None),
        _ if text.contains("executable file not found") => {
            known("The container called \"netfence\" is not the one that Netfence runs in.", true, None)
        }
        _ => {
            let last = text.lines().map(str::trim).rfind(|l| !l.is_empty());
            Trouble { message: last.unwrap_or("The connection was closed.").into(), lost: true, hopeless: false, remedy: None }
        }
    }
}

/// Put SSH's complaints into words that say what to do.
fn explain(text: &str, address: &str) -> Trouble {
    let here = |command: &str| {
        let (port, host) = ssh_target(address).unwrap_or_default();
        Some(("In a terminal on this computer:", match port {
            Some(port) => format!("{command} -p {port} {host}"),
            None => format!("{command} {host}"),
        }))
    };
    let lines = || text.lines().map(str::trim).filter(|l| !l.is_empty());
    let mut hopeless = true;
    let (message, remedy) = match () {
        // No command here on purpose: this is what an attack looks like as well.
        _ if text.contains("IDENTIFICATION HAS CHANGED") => {
            ("The server's identity has changed since the last time. Find out why before you connect again.".into(), None)
        }
        _ if text.contains("Host key verification failed") => {
            ("This computer has never connected to that server. Connect once by hand to confirm its identity.".into(), here("ssh"))
        }
        _ if text.contains("Permission denied") => (
            "The server did not accept the login. Netfence cannot ask for a password, so this takes an SSH key, loaded \
             with ssh-add if it has a passphrase."
                .into(),
            if cfg!(windows) {
                // Windows comes without ssh-copy-id.
                let (port, host) = ssh_target(address).unwrap_or_default();
                let port = port.map(|p| format!("-p {p} ")).unwrap_or_default();
                let add = "mkdir -p -m 700 .ssh && cat >> .ssh/authorized_keys";
                let command = format!("type $env:USERPROFILE\\.ssh\\id_ed25519.pub | ssh {port}{host} \"{add}\"");
                Some(("In PowerShell on this computer, if you have a key:", command))
            } else {
                here("ssh-copy-id")
            },
        ),
        _ if text.contains("not found") && text.contains("netfence") => {
            ("Netfence is not installed on that server.".into(), None)
        }
        // An older version prints how it is used.
        _ if text.contains("Usage:") => ("The server has an older version of Netfence, which has to be updated.".into(), None),
        _ => {
            hopeless = false;
            (lines().last().map_or("The connection was closed.".into(), str::to_string), None)
        }
    };
    Trouble { message, lost: true, hopeless, remedy }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        assert_eq!(ssh_target("me@host.example.com:2222").unwrap(), (Some(2222), "me@host.example.com".into()));
        assert_eq!(ssh_target("nas").unwrap(), (None, "nas".into()));
        assert_eq!(ssh_target("me@[fd00::1]:22").unwrap(), (Some(22), "me@fd00::1".into()));
        assert_eq!(ssh_target("me@fd00::1").unwrap(), (None, "me@fd00::1".into()));
        for bad in ["", "-oProxyCommand=id", "me@-oProxyCommand=id", "me@", "a b", "host;id", "$(id)", "host:ssh"] {
            assert!(ssh_target(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn servers_are_named_and_not_listed_twice() {
        let mut servers = Servers::default();
        let first = servers.parse(None, "", "me@shop.example.com").unwrap();
        assert_eq!(first.name, "shop.example.com");
        assert!(valid_id(&first.id));
        servers.list.push(first.clone());
        assert!(servers.parse(None, "Shop", "me@shop.example.com").is_err());
        let renamed = servers.parse(Some(&first.id), "Shop", "me@shop.example.com").unwrap();
        assert_eq!((renamed.id, renamed.name.as_str()), (first.id, "Shop"));
    }

    #[test]
    fn distributions_are_listed_without_those_of_container_engines() {
        let utf16: Vec<u8> = "Ubuntu-24.04\r\ndocker-desktop\r\n".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(distributions_in(&utf16), ["Ubuntu-24.04"]);
        assert_eq!(distributions_in(b"Debian\npodman-machine-default\nkali-linux\n"), ["Debian", "kali-linux"]);
        assert!(distributions_in(b"").is_empty());
    }

    #[test]
    fn complaints_of_wsl_turn_into_advice() {
        let t = explain_wsl("<3>WSL (46 - Relay) ERROR: CreateProcessCommon:800: execvpe(netfence) failed: No such file or directory\n");
        assert!(t.hopeless && !t.lost && t.remedy.is_some());
        let gone = "There is no distribution with the supplied name.\nError code: Wsl/Service/WSL_E_DISTRO_NOT_FOUND\n";
        assert!(explain_wsl(gone).message.contains("does not exist"));
        assert!(explain_wsl("").lost);
    }

    #[test]
    fn complaints_of_docker_turn_into_advice() {
        let t = explain_docker("Error response from daemon: No such container: netfence\n");
        assert!(t.hopeless && t.remedy.is_some());
        let t = explain_docker("Error response from daemon: container 0123 is not running\n");
        assert_eq!(t.remedy.unwrap().1, "docker start netfence");
        for off in ["Cannot connect to the Docker daemon at unix:///x. Is the docker daemon running?", "failed to connect to the docker API at unix:///x"] {
            let t = explain_docker(off);
            assert!(!t.hopeless && t.message.contains("Docker Desktop is not running"), "{off}");
        }
        assert!(explain_docker("").lost);
    }

    #[test]
    fn complaints_turn_into_advice() {
        let t = explain("Host key verification failed.\n", "me@shop:2222");
        assert_eq!(t.remedy.unwrap().1, "ssh -p 2222 me@shop");
        assert!(explain("@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @\nHost key verification failed.", "a").remedy.is_none());
        assert!(explain("bash: line 1: netfence: command not found", "a").message.contains("not installed"));
        assert_eq!(explain("ssh: connect to host a port 22: Connection refused", "a").message, "ssh: connect to host a port 22: Connection refused");
    }
}
