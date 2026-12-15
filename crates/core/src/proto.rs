//! The daemon protocol: one JSON request line per connection, answered with JSON lines.

use std::collections::BTreeMap;
use std::io::{BufRead, Read};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

pub use crate::model::Target;
use crate::model::{App, Config, Direction, Policy};
use crate::tunnel::Tunnel;

pub const DEFAULT_SOCKET: &str = "/run/netfence/netfence.sock";

pub fn socket_path() -> PathBuf {
    std::env::var_os("NETFENCE_SOCKET").map_or_else(|| DEFAULT_SOCKET.into(), PathBuf::from)
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    State,
    PutPolicy { policy: Policy },
    DeletePolicy { id: String },
    PutApp { app: App },
    DeleteApp { id: String },
    PutTunnel { tunnel: Tunnel },
    DeleteTunnel { id: String },
    /// `policy: null` stops managing the container and removes its rules.
    AssignContainer { name: String, policy: Option<String> },
    /// Change several targets in one step: either all of it takes effect or none.
    Apply { changes: Vec<Change> },
    /// Like `Apply`, but everything goes back to how it was unless `Keep` follows in time. Meant for
    /// machines at a distance, where a mistake could cut off the way to correct it.
    Try { changes: Vec<Change>, seconds: u32 },
    Keep,
    /// Go back right away.
    Revert,
    /// Start an application as the calling user. With `attached`, three file descriptors
    /// (stdin, stdout, stderr) accompany the request and the exit code is reported.
    Launch {
        app: String,
        env: Vec<(String, String)>,
        cwd: Option<String>,
        #[serde(default)]
        attached: bool,
    },
    StopApp { id: String },
    /// The rules currently loaded for a target, as nftables prints them.
    Ruleset { target: Target },
    /// The firewall of the machine itself, whoever set it up.
    Firewall,
}

impl Request {
    /// Start an application in the desktop session that this process belongs to.
    pub fn launch(app: &str) -> Self {
        let text = |s: std::ffi::OsString| s.into_string().ok();
        Request::Launch {
            app: app.into(),
            env: std::env::vars_os().filter_map(|(k, v)| Some((text(k)?, text(v)?))).collect(),
            cwd: std::env::var("HOME").ok(),
            attached: false,
        }
    }
}

/// One target's new policy, as part of `Request::Apply`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Change {
    pub target: Target,
    pub to: Assignment,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Assignment {
    /// Stop managing the target.
    Unfenced,
    Shared { policy: String },
    /// A policy for this target alone. It disappears when the target gets another one.
    Own { policy: Policy },
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum Response {
    Ok,
    Error { message: String },
    State { state: Box<State> },
    Text { text: String },
    Firewall { firewall: Firewall },
    Exited { code: i32 },
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct State {
    pub config: Config,
    pub containers: Vec<ContainerState>,
    pub apps: BTreeMap<String, AppState>,
    /// Set when the Docker API cannot be reached.
    pub docker_error: Option<String>,
    /// Seconds until the last change is undone, unless it is kept.
    #[serde(default)]
    pub trial: Option<u32>,
    /// By id. Only tunnels that are up, which means that something running uses them.
    #[serde(default)]
    pub tunnels: BTreeMap<String, TunnelState>,
    /// VPNs that run on this machine independently of us, such as NetBird.
    #[serde(default)]
    pub vpns: Vec<VpnState>,
    /// The network hardware of this machine. Empty from older daemons, and from one in a virtual machine.
    #[serde(default)]
    pub adapters: Vec<Adapter>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct TunnelState {
    /// Why it does not work.
    pub error: Option<String>,
    /// Seconds since the other side last answered, if it ever did.
    pub handshake: Option<u64>,
    pub received: u64,
    pub sent: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct VpnState {
    pub interface: String,
    /// "NetBird", "Tailscale" or "WireGuard".
    pub kind: String,
    pub address: String,
    /// What it leads to, without a default route.
    pub ranges: Vec<String>,
    /// The other devices in it, where the VPN tells.
    pub devices: Vec<Device>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Device {
    pub name: String,
    pub ip: String,
    /// In the VPN's own words, such as "Connected".
    pub status: String,
}

/// A physical network adapter. Netfence only looks at them.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Adapter {
    /// What the system calls it, such as "eth0".
    pub interface: String,
    /// A name for people, where the system has one, or else the same as `interface`.
    pub name: String,
    /// "Ethernet", "Wi-Fi" or "Other".
    pub kind: String,
    /// Whether there is a cable or a wireless network at the other end.
    pub connected: bool,
    pub mac: String,
    /// With the size of their network, such as "192.168.1.5/24".
    pub addresses: Vec<String>,
    /// The bridge or bond it belongs to, which then holds the addresses.
    pub part_of: Option<String>,
    pub gateway: Option<String>,
    /// Whether connections to the internet leave here. A VPN can take that away from every adapter.
    pub carries_internet: bool,
    /// In Mbit/s.
    pub speed: Option<u32>,
    pub received: u64,
    pub sent: u64,
}

/// The firewall rules of a machine as they are loaded right now, by whatever program. Netfence only looks at them.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Firewall {
    /// In the order the kernel goes through them.
    pub lists: Vec<FirewallList>,
    /// What could not be read.
    pub problems: Vec<String>,
    /// How many rules were left out because there are so many.
    pub omitted: usize,
}

/// Rules that are tried one after the other until one decides. The chains they are spread over are
/// resolved. Where several lists have the same hook, a connection has to get through all of them.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct FirewallList {
    /// "iptables" or "nftables".
    pub program: String,
    pub table: String,
    pub chain: String,
    /// "input", "output", "forward", "prerouting", "postrouting", or "other" for what is not about IP.
    pub hook: String,
    pub priority: i64,
    /// "IPv4", "IPv6", or empty for both.
    pub family: String,
    pub rules: Vec<FirewallRule>,
    /// What happens to everything else.
    pub otherwise: Verdict,
    /// Rules that decide nothing, such as those that write to a log.
    pub passive: usize,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    #[default]
    Allow,
    /// Without an answer to the sender.
    Drop,
    Reject,
    /// Sent on to somewhere else, such as a container.
    Forward,
    /// Gets the address of this machine on the way out.
    Masquerade,
    Other,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct FirewallRule {
    pub verdict: Verdict,
    /// Where `Forward` leads, or what `Other` is.
    pub target: String,
    /// Who set it up, such as "UFW", as far as the names of chains and tables tell.
    pub owner: String,
    pub traffic: Traffic,
    /// "IPv4", "IPv6", or empty for both.
    pub family: String,
    /// Part of any working firewall, such as letting in answers, and of no interest to most people.
    pub routine: bool,
    pub comment: String,
    pub packets: Option<u64>,
    /// The chain it is in.
    pub chain: String,
    /// The rule as the tool for it prints it.
    pub text: String,
}

/// What a firewall rule applies to. Whatever is empty does not matter to the rule.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Traffic {
    /// Addresses, ranges, or "set NAME".
    pub from: Vec<String>,
    /// The same, or `THIS_MACHINE`.
    pub to: Vec<String>,
    /// The interface it arrives on.
    pub input: String,
    /// The interface it leaves through.
    pub output: String,
    pub protocol: String,
    /// Destination ports and ranges.
    pub ports: Vec<String>,
    /// What else has to be true. In words, or else the way the tool for it puts it.
    pub conditions: Vec<String>,
}

pub const THIS_MACHINE: &str = "this machine";

impl std::fmt::Display for Traffic {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let mut parts = vec![];
        let ports = self.ports.join(", ");
        match (self.protocol.as_str(), ports.contains([',', '-'])) {
            ("", _) if ports.is_empty() => {}
            (protocol, _) if ports.is_empty() => parts.push(protocol.to_string()),
            (protocol, many) => {
                parts.push(format!("{protocol} port{} {ports}", if many { "s" } else { "" }).trim().to_string());
            }
        }
        let (from, to) = (self.from.join(", "), self.to.join(", "));
        for (word, value) in [("from", &from), ("to", &to), ("arriving on", &self.input), ("leaving on", &self.output)] {
            if !value.is_empty() {
                parts.push(format!("{word} {value}"));
            }
        }
        let main = parts.join(" ");
        let main = Some(main).filter(|m| !m.is_empty());
        f.write_str(&main.into_iter().chain(self.conditions.iter().cloned()).collect::<Vec<_>>().join(", "))
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct ContainerState {
    pub name: String,
    pub image: String,
    pub running: bool,
    pub network_mode: String,
    pub ips: Vec<String>,
    pub enforcement: Enforcement,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct AppState {
    pub processes: usize,
    pub ip: Option<String>,
    pub last_exit: Option<i32>,
    pub enforcement: Enforcement,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Enforcement {
    pub status: Status,
    /// Things that weaken the policy or keep a rule from matching.
    pub warnings: Vec<String>,
    /// Hit counts: `rule-N`, `default-out`, `default-in`, `dns`.
    pub counters: BTreeMap<String, Counter>,
    pub blocked: Vec<Blocked>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(tag = "state", content = "message", rename_all = "snake_case")]
pub enum Status {
    /// No policy is assigned.
    #[default]
    Unmanaged,
    /// A policy is assigned and will apply as soon as the target runs.
    Waiting,
    Enforced,
    Failed(String),
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq)]
pub struct Counter {
    pub packets: u64,
    pub bytes: u64,
}

/// A destination (outbound) or source (inbound) that was recently refused.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Blocked {
    pub direction: Direction,
    pub ip: String,
    pub protocol: String,
    pub port: u16,
    pub packets: u64,
}

/// Send a request to the daemon on this machine and wait for its first answer.
#[cfg(unix)]
pub fn call(request: &Request) -> Result<Response, String> {
    use std::io::Write;
    let path = socket_path();
    let mut stream = std::os::unix::net::UnixStream::connect(&path).map_err(|e| match e.kind() {
        std::io::ErrorKind::PermissionDenied => {
            format!("no permission to use {}; your user must be in the netfence group", path.display())
        }
        _ => format!("the netfence daemon is not reachable at {} ({e})", path.display()),
    })?;
    let io = |e: std::io::Error| format!("lost the connection to the daemon: {e}");
    stream.set_read_timeout(Some(std::time::Duration::from_secs(20))).map_err(io)?;
    let mut line = serde_json::to_vec(request).map_err(|e| e.to_string())?;
    line.push(b'\n');
    stream.write_all(&line).map_err(io)?;
    read_response(&mut std::io::BufReader::new(stream))
}

pub fn read_response(reader: &mut impl BufRead) -> Result<Response, String> {
    let mut line = String::new();
    reader
        .take(64 << 20)
        .read_line(&mut line)
        .map_err(|e| format!("lost the connection to the daemon: {e}"))?;
    if line.is_empty() {
        return Err("the daemon closed the connection".into());
    }
    parse_response(&line)
}

pub fn parse_response(line: &str) -> Result<Response, String> {
    match serde_json::from_str(line).map_err(|e| format!("unexpected answer from the daemon: {e}"))? {
        Response::Error { message } => Err(message),
        other => Ok(other),
    }
}
