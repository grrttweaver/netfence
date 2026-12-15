//! The platform-neutral rule model. Nothing in here knows about nftables or namespaces, so a
//! future macOS backend can consume the same configuration.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::tunnel::Tunnel;

pub const CONFIG_VERSION: u32 = 1;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Config {
    pub version: u32,
    #[serde(default)]
    pub policies: Vec<Policy>,
    #[serde(default)]
    pub apps: Vec<App>,
    /// Container name -> policy id. Containers that are not listed are never touched.
    #[serde(default)]
    pub containers: BTreeMap<String, String>,
    #[serde(default)]
    pub tunnels: Vec<Tunnel>,
}

impl Default for Config {
    fn default() -> Self {
        let policy = |id: &str, name: &str, outbound, dns, rules| Policy {
            id: id.into(),
            name: name.into(),
            owner: None,
            outbound,
            inbound: Action::Allow,
            dns,
            rules,
        };
        Config {
            version: CONFIG_VERSION,
            policies: vec![
                policy("offline", "Offline", Action::Deny, false, vec![]),
                policy(
                    "local-only",
                    "Local network only",
                    Action::Deny,
                    true,
                    vec![Rule::allow_out(Peer::Private, "Private networks and other containers")],
                ),
                policy(
                    "internet-only",
                    "Internet only",
                    Action::Deny,
                    true,
                    vec![Rule::allow_out(Peer::Internet, "Public addresses only")],
                ),
            ],
            apps: vec![],
            containers: BTreeMap::new(),
            tunnels: vec![],
        }
    }
}

/// Something a policy can apply to.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(tag = "kind", content = "name", rename_all = "lowercase")]
pub enum Target {
    Container(String),
    /// By id.
    App(String),
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Policy {
    pub id: String,
    pub name: String,
    /// Set when the policy belongs to a single target and may not be shared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<Target>,
    /// What happens to outbound traffic no rule matches.
    pub outbound: Action,
    /// What happens to inbound connections no rule matches.
    pub inbound: Action,
    /// Whether the target may query its configured DNS resolvers.
    pub dns: bool,
    /// Evaluated top to bottom; the first match wins.
    #[serde(default)]
    pub rules: Vec<Rule>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Deny,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Outbound,
    Inbound,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Any,
    Tcp,
    Udp,
    Icmp,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Rule {
    #[serde(default = "yes")]
    pub enabled: bool,
    pub action: Action,
    pub direction: Direction,
    pub protocol: Protocol,
    pub peer: Peer,
    /// Outbound: the remote port. Inbound: the target's own port. Empty means every port.
    #[serde(default)]
    pub ports: Ports,
    #[serde(default)]
    pub note: String,
}

fn yes() -> bool {
    true
}

impl Rule {
    pub fn allow_out(peer: Peer, note: &str) -> Self {
        Rule {
            enabled: true,
            action: Action::Allow,
            direction: Direction::Outbound,
            protocol: Protocol::Any,
            peer,
            ports: Ports::default(),
            note: note.into(),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Peer {
    Any,
    /// Every public unicast address.
    Internet,
    /// RFC 1918, CGNAT, link-local and ULA ranges. Docker networks fall in here.
    Private,
    /// Any address of the machine itself.
    Host,
    Container { name: String },
    Cidr { cidr: IpNet },
    Domain { name: String },
    /// Everything a VPN that runs on this machine leads to, by its network interface.
    Vpn { interface: String },
    /// A device in a VPN that runs on this machine, by the name the VPN gives it.
    Device { name: String },
    /// Wherever one of our own tunnels leads, by id. Traffic that uses it is sent through it.
    Tunnel { id: String },
}

/// Inclusive port ranges, written as `80,443,8000-9000`.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(try_from = "String", into = "String")]
pub struct Ports(pub Vec<(u16, u16)>);

impl FromStr for Ports {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let port = |p: &str| match p.trim().parse::<u16>() {
            Ok(n) if n > 0 => Ok(n),
            _ => Err(format!("\"{}\" is not a port (1-65535)", p.trim())),
        };
        let mut ranges = vec![];
        for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let (lo, hi) = match part.split_once('-') {
                Some((a, b)) => (port(a)?, port(b)?),
                None => (port(part)?, port(part)?),
            };
            if lo > hi {
                return Err(format!("port range \"{part}\" is backwards"));
            }
            ranges.push((lo, hi));
        }
        // Merge, because nftables rejects overlapping intervals in a set.
        ranges.sort_unstable();
        let mut merged: Vec<(u16, u16)> = vec![];
        for (lo, hi) in ranges {
            match merged.last_mut() {
                Some(last) if u32::from(lo) <= u32::from(last.1) + 1 => last.1 = last.1.max(hi),
                _ => merged.push((lo, hi)),
            }
        }
        Ok(Ports(merged))
    }
}

impl TryFrom<String> for Ports {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        s.parse()
    }
}

impl From<Ports> for String {
    fn from(p: Ports) -> String {
        p.to_string()
    }
}

impl fmt::Display for Ports {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, (lo, hi)) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            if lo == hi {
                write!(f, "{lo}")?;
            } else {
                write!(f, "{lo}-{hi}")?;
            }
        }
        Ok(())
    }
}

/// A program started inside its own network namespace.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct App {
    pub id: String,
    pub name: String,
    /// Program followed by its arguments.
    pub command: Vec<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    pub policy: String,
    /// Expose the Docker/Podman sockets. Off by default: they allow starting unrestricted containers.
    #[serde(default)]
    pub docker_socket: bool,
    /// Expose D-Bus. Off by default: it allows asking systemd to start unrestricted processes.
    #[serde(default)]
    pub dbus: bool,
}

pub fn valid_id(id: &str) -> bool {
    (1..=40).contains(&id.len())
        && !id.starts_with('-')
        && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn valid_container_name(name: &str) -> bool {
    name.len() >= 2
        && name.len() <= 255
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

pub fn valid_domain(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name.parse::<std::net::IpAddr>().is_err()
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

pub fn valid_interface(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

/// Derive an unused id from a display name.
pub fn new_id<'a>(name: &str, taken: impl Iterator<Item = &'a str>) -> String {
    let mut slug = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c.to_ascii_lowercase());
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
    }
    slug.truncate(30);
    let slug = slug.trim_matches('-');
    let slug = if slug.is_empty() { "item" } else { slug };
    let taken: BTreeSet<&str> = taken.collect();
    if !taken.contains(slug) {
        return slug.to_string();
    }
    (2..).map(|n| format!("{slug}-{n}")).find(|id| !taken.contains(id.as_str())).unwrap()
}

impl Rule {
    pub fn validate(&self) -> Result<(), String> {
        if !self.ports.0.is_empty() && self.protocol == Protocol::Icmp {
            return Err("ICMP has no ports".into());
        }
        match &self.peer {
            Peer::Container { name } if !valid_container_name(name) => {
                Err(format!("\"{name}\" is not a container name"))
            }
            Peer::Domain { name } if !valid_domain(name) => {
                Err(format!("\"{name}\" is not a domain name (wildcards are not supported)"))
            }
            Peer::Domain { .. } if self.direction == Direction::Inbound => {
                Err("domain names only work for outbound rules".into())
            }
            Peer::Device { name } if !valid_domain(name) => Err(format!("\"{name}\" is not a device name")),
            Peer::Vpn { interface } if !valid_interface(interface) => {
                Err(format!("\"{interface}\" is not a network interface"))
            }
            Peer::Tunnel { .. } if self.direction == Direction::Inbound => {
                Err("tunnels only carry outgoing connections".into())
            }
            _ => Ok(()),
        }
    }

    /// The tunnel this rule sends traffic through.
    pub fn tunnel(&self) -> Option<&str> {
        match &self.peer {
            Peer::Tunnel { id } if self.enabled && self.action == Action::Allow => Some(id),
            _ => None,
        }
    }
}

impl Policy {
    pub fn validate(&self) -> Result<(), String> {
        if !valid_id(&self.id) {
            return Err(format!("invalid policy id \"{}\"", self.id));
        }
        if self.name.trim().is_empty() {
            return Err("the policy needs a name".into());
        }
        for (i, rule) in self.rules.iter().enumerate() {
            rule.validate().map_err(|e| format!("rule {}: {e}", i + 1))?;
        }
        Ok(())
    }
}

impl App {
    pub fn validate(&self) -> Result<(), String> {
        if !valid_id(&self.id) {
            return Err(format!("invalid application id \"{}\"", self.id));
        }
        if self.name.trim().is_empty() {
            return Err("the application needs a name".into());
        }
        if self.command.first().is_none_or(|c| c.is_empty()) {
            return Err("the application needs a command".into());
        }
        if self.command.iter().chain(&self.cwd).any(|s| s.contains('\0')) {
            return Err("the command contains a NUL byte".into());
        }
        Ok(())
    }
}

impl Config {
    pub fn policy(&self, id: &str) -> Option<&Policy> {
        self.policies.iter().find(|p| p.id == id)
    }

    pub fn app(&self, id: &str) -> Option<&App> {
        self.apps.iter().find(|a| a.id == id)
    }

    /// A copy that may leave the daemon.
    pub fn without_secrets(&self) -> Config {
        let mut config = self.clone();
        config.tunnels.iter_mut().for_each(Tunnel::forget_secrets);
        config
    }

    pub fn tunnel(&self, id: &str) -> Option<&Tunnel> {
        self.tunnels.iter().find(|t| t.id == id)
    }

    /// Every target that has a policy, with the policy's id.
    pub fn assignments(&self) -> impl Iterator<Item = (Target, &str)> {
        let containers = self.containers.iter().map(|(c, p)| (Target::Container(c.clone()), p.as_str()));
        containers.chain(self.apps.iter().map(|a| (Target::App(a.id.clone()), a.policy.as_str())))
    }

    pub fn policy_of(&self, target: &Target) -> Option<&Policy> {
        let id = match target {
            Target::Container(name) => self.containers.get(name)?,
            Target::App(id) => &self.app(id)?.policy,
        };
        self.policy(id)
    }

    /// Names of everything that uses a policy.
    pub fn users_of(&self, policy: &str) -> Vec<String> {
        let apps = self.apps.iter().filter(|a| a.policy == policy).map(|a| a.name.clone());
        let containers = self.containers.iter().filter(|(_, p)| *p == policy).map(|(c, _)| c.clone());
        containers.chain(apps).collect()
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.version != CONFIG_VERSION {
            return Err(format!("unsupported configuration version {}", self.version));
        }
        let mut seen = BTreeSet::new();
        for t in &self.tunnels {
            t.validate().map_err(|e| format!("tunnel \"{}\": {e}", t.name))?;
            if !seen.insert(&t.id) {
                return Err(format!("duplicate tunnel id \"{}\"", t.id));
            }
        }
        let mut seen = BTreeSet::new();
        for p in &self.policies {
            p.validate().map_err(|e| format!("policy \"{}\": {e}", p.name))?;
            for rule in &p.rules {
                if matches!(&rule.peer, Peer::Tunnel { id } if self.tunnel(id).is_none()) {
                    return Err(format!("policy \"{}\" uses a tunnel that does not exist", p.name));
                }
            }
            if !seen.insert(&p.id) {
                return Err(format!("duplicate policy id \"{}\"", p.id));
            }
        }
        let mut seen = BTreeSet::new();
        for a in &self.apps {
            a.validate().map_err(|e| format!("application \"{}\": {e}", a.name))?;
            if !seen.insert(&a.id) {
                return Err(format!("duplicate application id \"{}\"", a.id));
            }
            if self.policy(&a.policy).is_none() {
                return Err(format!("application \"{}\" uses a policy that does not exist", a.name));
            }
        }
        for (c, p) in &self.containers {
            if !valid_container_name(c) {
                return Err(format!("\"{c}\" is not a container name"));
            }
            if self.policy(p).is_none() {
                return Err(format!("container \"{c}\" uses a policy that does not exist"));
            }
        }
        for (target, id) in self.assignments() {
            let owner = self.policy(id).and_then(|p| p.owner.as_ref());
            if owner.is_some_and(|owner| *owner != target) {
                return Err(format!("policy \"{id}\" belongs to another target"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_parse_merge_and_print() {
        assert_eq!("443, 80,8000-9000,8500-9100".parse::<Ports>().unwrap().to_string(), "80,443,8000-9100");
        assert_eq!("65535,65534".parse::<Ports>().unwrap().to_string(), "65534-65535");
        assert_eq!("".parse::<Ports>().unwrap(), Ports::default());
        for bad in ["0", "65536", "9-1", "http", "1-2-3"] {
            assert!(bad.parse::<Ports>().is_err(), "{bad}");
        }
    }

    #[test]
    fn names_cannot_smuggle_ruleset_syntax() {
        assert!(valid_domain("api.example.com"));
        for bad in ["a.com; flush ruleset", "a.com\n", "*.example.com", "localhost", "1.2.3.4", "a..b", ""] {
            assert!(!valid_domain(bad), "{bad:?}");
        }
        assert!(valid_container_name("my_app-web.1"));
        for bad in ["x", "-rm", "a b", "a\"b", "../x"] {
            assert!(!valid_container_name(bad), "{bad:?}");
        }
        for bad in ["", "-x", "A", "a/b", "a b"] {
            assert!(!valid_id(bad), "{bad:?}");
        }
    }

    #[test]
    fn ids_are_unique_and_valid() {
        assert_eq!(new_id("My App!", std::iter::empty()), "my-app");
        assert_eq!(new_id("My App", ["my-app", "my-app-2"].into_iter()), "my-app-3");
        assert_eq!(new_id("日本", std::iter::empty()), "item");
    }

    #[test]
    fn default_config_is_valid_and_round_trips() {
        let c = Config::default();
        c.validate().unwrap();
        let json = serde_json::to_string(&c).unwrap();
        assert_eq!(serde_json::from_str::<Config>(&json).unwrap(), c);
    }

    #[test]
    fn dangling_policy_is_rejected() {
        let mut c = Config::default();
        c.containers.insert("web".into(), "nope".into());
        assert!(c.validate().is_err());
    }
}
