//! Editable copies of policies and applications. Text fields hold whatever was typed and are only
//! parsed on demand, so half-finished input is never lost or rejected mid-keystroke.

use netfence_core::model::{Action, App, Direction, Peer, Policy, Protocol, Rule};
use netfence_core::shlex;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PeerKind {
    Any,
    Internet,
    Private,
    Host,
    Container,
    Cidr,
    Domain,
    Tunnel,
    Vpn,
    Device,
}

impl PeerKind {
    pub const ALL: [PeerKind; 10] = [
        PeerKind::Any,
        PeerKind::Internet,
        PeerKind::Private,
        PeerKind::Host,
        PeerKind::Container,
        PeerKind::Cidr,
        PeerKind::Domain,
        PeerKind::Tunnel,
        PeerKind::Vpn,
        PeerKind::Device,
    ];

    pub fn label(self) -> &'static str {
        match self {
            PeerKind::Any => "Anywhere",
            PeerKind::Internet => "Internet",
            PeerKind::Private => "Private networks",
            PeerKind::Host => "This machine",
            PeerKind::Container => "Container",
            PeerKind::Cidr => "Address or range",
            PeerKind::Domain => "Domain name",
            PeerKind::Tunnel => "WireGuard tunnel",
            PeerKind::Vpn => "VPN",
            PeerKind::Device => "VPN device",
        }
    }

    /// The placeholder for the value this kind needs, if any.
    pub fn hint(self) -> Option<&'static str> {
        match self {
            PeerKind::Container => Some("container name"),
            PeerKind::Cidr => Some("10.0.0.0/8"),
            PeerKind::Domain => Some("api.example.com"),
            PeerKind::Tunnel => Some("Choose one"),
            PeerKind::Vpn => Some("wt0"),
            PeerKind::Device => Some("nas.netbird.cloud"),
            _ => None,
        }
    }
}

#[derive(Clone)]
pub struct RuleDraft {
    pub enabled: bool,
    pub action: Action,
    pub direction: Direction,
    pub protocol: Protocol,
    pub kind: PeerKind,
    pub peer: String,
    pub ports: String,
    pub note: String,
}

impl RuleDraft {
    pub fn new() -> Self {
        RuleDraft {
            enabled: true,
            action: Action::Allow,
            direction: Direction::Outbound,
            protocol: Protocol::Tcp,
            kind: PeerKind::Internet,
            peer: String::new(),
            ports: String::new(),
            note: String::new(),
        }
    }

    pub fn from_rule(rule: &Rule) -> Self {
        let (kind, peer) = match &rule.peer {
            Peer::Any => (PeerKind::Any, String::new()),
            Peer::Internet => (PeerKind::Internet, String::new()),
            Peer::Private => (PeerKind::Private, String::new()),
            Peer::Host => (PeerKind::Host, String::new()),
            Peer::Container { name } => (PeerKind::Container, name.clone()),
            Peer::Cidr { cidr } if cidr.prefix_len() == cidr.max_prefix_len() => {
                (PeerKind::Cidr, cidr.addr().to_string())
            }
            Peer::Cidr { cidr } => (PeerKind::Cidr, cidr.to_string()),
            Peer::Domain { name } => (PeerKind::Domain, name.clone()),
            Peer::Tunnel { id } => (PeerKind::Tunnel, id.clone()),
            Peer::Vpn { interface } => (PeerKind::Vpn, interface.clone()),
            Peer::Device { name } => (PeerKind::Device, name.clone()),
        };
        RuleDraft {
            enabled: rule.enabled,
            action: rule.action,
            direction: rule.direction,
            protocol: rule.protocol,
            kind,
            peer,
            ports: rule.ports.to_string(),
            note: rule.note.clone(),
        }
    }

    pub fn parse(&self) -> Result<Rule, String> {
        let text = self.peer.trim();
        let name = text.to_string();
        let peer = match self.kind {
            PeerKind::Any => Peer::Any,
            PeerKind::Internet => Peer::Internet,
            PeerKind::Private => Peer::Private,
            PeerKind::Host => Peer::Host,
            PeerKind::Container => Peer::Container { name },
            PeerKind::Domain => Peer::Domain { name: name.to_ascii_lowercase() },
            PeerKind::Tunnel if name.is_empty() => return Err("choose a tunnel".into()),
            PeerKind::Tunnel => Peer::Tunnel { id: name },
            PeerKind::Vpn => Peer::Vpn { interface: name },
            PeerKind::Device => Peer::Device { name: name.to_ascii_lowercase() },
            PeerKind::Cidr => {
                let address = text.parse::<std::net::IpAddr>().ok().map(Into::into);
                let cidr = address.or_else(|| text.parse().ok());
                Peer::Cidr { cidr: cidr.ok_or(format!("\"{text}\" is not an IP address or range"))? }
            }
        };
        let rule = Rule {
            enabled: self.enabled,
            action: self.action,
            direction: self.direction,
            protocol: self.protocol,
            peer,
            ports: self.ports.parse()?,
            note: self.note.trim().into(),
        };
        rule.validate()?;
        Ok(rule)
    }
}

#[derive(Clone)]
pub struct PolicyDraft {
    pub id: String,
    pub name: String,
    pub outbound: Action,
    pub inbound: Action,
    pub dns: bool,
    pub rules: Vec<RuleDraft>,
}

impl PolicyDraft {
    pub fn parse(&self) -> Result<Policy, String> {
        let mut rules = vec![];
        for (i, rule) in self.rules.iter().enumerate() {
            rules.push(rule.parse().map_err(|e| format!("Rule {}: {e}", i + 1))?);
        }
        let policy = Policy {
            id: self.id.clone(),
            name: self.name.trim().into(),
            owner: None,
            outbound: self.outbound,
            inbound: self.inbound,
            dns: self.dns,
            rules,
        };
        policy.validate()?;
        Ok(policy)
    }
}

impl From<&Policy> for PolicyDraft {
    fn from(p: &Policy) -> Self {
        PolicyDraft {
            id: p.id.clone(),
            name: p.name.clone(),
            outbound: p.outbound,
            inbound: p.inbound,
            dns: p.dns,
            rules: p.rules.iter().map(RuleDraft::from_rule).collect(),
        }
    }
}

#[derive(Clone)]
pub struct AppDraft {
    pub id: String,
    pub name: String,
    pub command: String,
    pub cwd: String,
    pub policy: String,
    pub docker_socket: bool,
    pub dbus: bool,
}

impl AppDraft {
    pub fn parse(&self) -> Result<App, String> {
        let cwd = self.cwd.trim();
        let app = App {
            id: self.id.clone(),
            name: self.name.trim().into(),
            command: shlex::split(&self.command).ok_or("the command has an unclosed quote")?,
            cwd: (!cwd.is_empty()).then(|| cwd.into()),
            policy: self.policy.clone(),
            docker_socket: self.docker_socket,
            dbus: self.dbus,
        };
        app.validate()?;
        Ok(app)
    }
}

impl From<&App> for AppDraft {
    fn from(a: &App) -> Self {
        AppDraft {
            id: a.id.clone(),
            name: a.name.clone(),
            command: shlex::try_join(a.command.iter().map(String::as_str)).unwrap_or_default(),
            cwd: a.cwd.clone().unwrap_or_default(),
            policy: a.policy.clone(),
            docker_socket: a.docker_socket,
            dbus: a.dbus,
        }
    }
}

/// A draft next to the saved version it started from.
pub struct Edited<D, S> {
    pub draft: D,
    /// `None` until the item has been saved for the first time.
    base: Option<S>,
}

impl<D: for<'a> From<&'a S>, S: Clone + PartialEq> Edited<D, S> {
    pub fn unsaved(draft: D) -> Self {
        Edited { draft, base: None }
    }

    pub fn of(saved: &S) -> Self {
        Edited { draft: saved.into(), base: Some(saved.clone()) }
    }

    pub fn is_new(&self) -> bool {
        self.base.is_none()
    }

    pub fn is_dirty(&self, parsed: &Result<S, String>) -> bool {
        parsed.is_err() || self.base.as_ref() != parsed.as_ref().ok()
    }

    /// Follow changes made elsewhere, unless they would overwrite edits in progress.
    pub fn sync(&mut self, saved: &S, parsed: &Result<S, String>) {
        if self.base.as_ref() == Some(saved) {
            return;
        }
        if !self.is_dirty(parsed) {
            self.draft = saved.into();
        }
        self.base = Some(saved.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netfence_core::model::Config;

    #[test]
    fn drafts_round_trip() {
        for p in Config::default().policies {
            assert_eq!(PolicyDraft::from(&p).parse().unwrap(), p);
        }
        let mut rule = RuleDraft::new();
        rule.kind = PeerKind::Cidr;
        rule.peer = " 1.2.3.4 ".into();
        let parsed = rule.parse().unwrap();
        assert_eq!(serde_peer(&parsed), "1.2.3.4/32");
        assert_eq!(RuleDraft::from_rule(&parsed).peer, "1.2.3.4");
        rule.peer = "nonsense".into();
        assert!(rule.parse().is_err());
    }

    fn serde_peer(rule: &Rule) -> String {
        match &rule.peer {
            Peer::Cidr { cidr } => cidr.to_string(),
            _ => panic!(),
        }
    }

    #[test]
    fn commands_keep_their_quoting() {
        let app = App {
            id: "a".into(),
            name: "a".into(),
            command: vec!["sh".into(), "-c".into(), "echo 'a b'".into()],
            cwd: None,
            policy: "p".into(),
            docker_socket: false,
            dbus: false,
        };
        assert_eq!(AppDraft::from(&app).parse().unwrap(), app);
    }

    #[test]
    fn unfinished_new_items_count_as_unsaved() {
        let mut draft = PolicyDraft::from(&Config::default().policies[0]);
        draft.name.clear();
        let edited: Edited<PolicyDraft, Policy> = Edited::unsaved(draft);
        assert!(edited.is_dirty(&edited.draft.parse()));
    }

    #[test]
    fn sync_keeps_edits_in_progress() {
        let saved = Config::default().policies.remove(0);
        let mut edited: Edited<PolicyDraft, Policy> = Edited::of(&saved);
        let mut elsewhere = saved.clone();
        elsewhere.dns = !saved.dns;
        let parsed = edited.draft.parse();
        edited.sync(&elsewhere, &parsed);
        assert_eq!(edited.draft.dns, elsewhere.dns);

        edited.draft.name = "Mine".into();
        let parsed = edited.draft.parse();
        edited.sync(&saved, &parsed);
        assert_eq!(edited.draft.name, "Mine");
        assert!(edited.is_dirty(&edited.draft.parse()));
    }
}
