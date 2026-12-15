//! The firewall that a machine has anyway: a page with all of its rules, and the part of it that fits on the map.
//! It can only be looked at.

use std::collections::BTreeMap;

use eframe::egui::{self, Color32, Label, Margin, RichText, ScrollArea, Ui};
use netfence_core::model::Peer;
use netfence_core::proto::{Firewall, FirewallList, FirewallRule, State, Verdict, THIS_MACHINE};

use crate::graph::{Link, Node};
use crate::theme::{semibold, Theme};
use crate::widgets::{self, notice, section};

/// More would hide the rest of the map.
const MAX_WIRES: usize = 24;

// ---- In words ---------------------------------------------------------------------------------

pub fn color(verdict: Verdict, t: &Theme) -> Color32 {
    match verdict {
        Verdict::Allow | Verdict::Forward => t.good,
        Verdict::Drop | Verdict::Reject => t.bad,
        Verdict::Masquerade | Verdict::Other => t.muted,
    }
}

/// A rule as a sentence, such as "Allow TCP port 22 from 10.0.0.0/8".
pub fn sentence(rule: &FirewallRule, state: &State) -> String {
    let mut traffic = rule.traffic.clone();
    let mut rest = String::new();
    if rule.verdict == Verdict::Forward {
        // Where it was going matters less than where it ends up, which belongs right behind the port.
        rest = std::mem::take(&mut traffic.conditions).iter().map(|c| format!(", {c}")).collect();
        traffic.to.retain(|to| to != THIS_MACHINE);
    }
    let text = traffic.to_string();
    let plain = traffic.protocol.is_empty() && traffic.ports.is_empty();
    let bare = plain && text == traffic.conditions.join(", ");
    let what = match () {
        _ if text.is_empty() => "everything".into(),
        // These already say what they are about, such as "answers on open connections".
        _ if bare && ["answers", "packets", "ports"].iter().any(|w| text.starts_with(w)) => text,
        _ if bare => format!("everything, {text}"),
        _ if plain => format!("everything {text}"),
        _ => text,
    };
    let text = match rule.verdict {
        Verdict::Allow => format!("Allow {what}"),
        Verdict::Drop => format!("Drop {what}"),
        Verdict::Reject => format!("Reject {what}"),
        Verdict::Forward => match container_at(&rule.target, state) {
            Some(name) => format!("Forward {what} to {name} ({}){rest}", rule.target),
            None => format!("Forward {what} to {}{rest}", rule.target),
        },
        Verdict::Masquerade => format!("Hide the sender of {what}"),
        Verdict::Other => format!("{}: {what}", rule.target),
    };
    if rule.family.is_empty() { text } else { format!("{text} ({})", rule.family) }
}

/// The container behind an address with or without a port.
fn container_at<'a>(target: &str, state: &'a State) -> Option<&'a str> {
    let ip = target.parse::<std::net::SocketAddr>().map(|a| a.ip()).or_else(|_| target.parse()).ok()?.to_string();
    state.containers.iter().find(|c| c.ips.contains(&ip)).map(|c| c.name.as_str())
}

/// Whether a list is about who may connect, and not about changing addresses.
fn is_filter(list: &FirewallList) -> bool {
    let decides = |v: Verdict| matches!(v, Verdict::Drop | Verdict::Reject);
    let translates = |r: &FirewallRule| matches!(r.verdict, Verdict::Forward | Verdict::Masquerade);
    decides(list.otherwise) || (!list.rules.is_empty() && !list.rules.iter().all(translates))
}

fn otherwise(list: &FirewallList) -> &'static str {
    match list.otherwise {
        _ if !is_filter(list) => "Everything else goes on as it is",
        Verdict::Drop => "Drop everything else",
        Verdict::Reject => "Reject everything else",
        _ => "Allow everything else",
    }
}

/// What happens to connections in a direction that no rule mentions.
pub fn fallback(firewall: &Firewall, hook: &str) -> &'static str {
    let mut lists = firewall.lists.iter().filter(|l| l.hook == hook);
    if lists.any(|l| matches!(l.otherwise, Verdict::Drop | Verdict::Reject)) { "Blocked unless allowed" } else { "Allowed unless blocked" }
}

// ---- On the map -------------------------------------------------------------------------------

/// Firewall rules between the same two nodes.
#[derive(Clone, Debug)]
pub struct Drawn {
    pub link: Link,
    pub rules: Vec<FirewallRule>,
}

impl Drawn {
    pub fn label(&self) -> String {
        let label = |r: &FirewallRule| format!("{} {}", r.traffic.protocol, r.traffic.ports.join(", ")).trim().to_string();
        let mut labels: Vec<String> = self.rules.iter().map(label).filter(|l| !l.is_empty()).collect();
        labels.dedup();
        let owner = self.rules.first().map_or("", |r| &r.owner);
        match labels.split_first() {
            None => owner.to_string(),
            Some((first, [])) => format!("{owner}: {first}"),
            Some((first, more)) => format!("{owner}: {first} +{}", more.len()),
        }
    }

    pub fn color(&self, t: &Theme) -> Color32 {
        let blocks = |r: &FirewallRule| matches!(r.verdict, Verdict::Drop | Verdict::Reject);
        match self.rules.iter().filter(|r| blocks(r)).count() {
            0 => t.good,
            n if n == self.rules.len() => t.bad,
            _ => t.warning,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Layer {
    pub wires: Vec<Drawn>,
    /// How many rules say more than a wire can.
    pub left_out: usize,
    pub inbound: &'static str,
    pub outbound: &'static str,
}

pub fn layer(firewall: &Firewall, state: &State) -> Layer {
    let mut layer = Layer { inbound: fallback(firewall, "input"), outbound: fallback(firewall, "output"), ..Default::default() };
    for list in &firewall.lists {
        for rule in list.rules.iter().filter(|r| !r.routine && r.verdict != Verdict::Masquerade) {
            let repeated = match rule.verdict {
                // The same once more, for connections that this machine makes to itself.
                Verdict::Forward => list.hook == "output",
                // Follows from the ports that Docker forwards.
                _ => list.hook == "forward" && rule.owner == "Docker",
            };
            if repeated {
                continue;
            }
            let links = links(&list.hook, rule, state).unwrap_or_default();
            let known = |link: &Link| layer.wires.iter().position(|w| w.link == *link);
            if links.is_empty() || layer.wires.len() + links.iter().filter(|l| known(l).is_none()).count() > MAX_WIRES {
                layer.left_out += 1;
                continue;
            }
            for link in links {
                match layer.wires.iter_mut().find(|w| w.link == link) {
                    Some(wire) => wire.rules.push(rule.clone()),
                    None => layer.wires.push(Drawn { link, rules: vec![rule.clone()] }),
                }
            }
        }
    }
    layer
}

/// The wires that say the same as a rule, or `None` if wires cannot say it.
fn links(hook: &str, rule: &FirewallRule, state: &State) -> Option<Vec<Link>> {
    let traffic = &rule.traffic;
    let place = |address: &String| place(address, state);
    let end = |addresses: &[String], interface: &str| -> Option<Vec<Node>> {
        match addresses {
            [] if state.vpns.iter().any(|v| v.interface == interface) => {
                Some(vec![Node::Peer(Peer::Vpn { interface: interface.into() })])
            }
            [] => Some(vec![Node::Peer(Peer::Any)]),
            some => some.iter().map(place).collect(),
        }
    };
    let host = || vec![Node::Peer(Peer::Host)];
    let (from, to) = match (hook, rule.verdict) {
        ("prerouting", Verdict::Forward) => {
            // Docker leaves out its own bridge, which makes no difference to anyone else.
            if traffic.conditions.iter().any(|c| !c.starts_with("not arriving on ")) {
                return None;
            }
            let ip = rule.target.parse::<std::net::SocketAddr>().map(|a| a.ip().to_string()).unwrap_or(rule.target.clone());
            (end(&traffic.from, &traffic.input)?, vec![place(&ip)?])
        }
        (_, Verdict::Forward | Verdict::Masquerade | Verdict::Other) => return None,
        _ if !traffic.conditions.is_empty() => return None,
        ("input", _) if traffic.to.iter().all(|to| place(to) == Some(Node::Peer(Peer::Host))) => {
            (end(&traffic.from, &traffic.input)?, host())
        }
        ("output", _) if traffic.from.iter().all(|from| place(from) == Some(Node::Peer(Peer::Host))) => {
            (host(), end(&traffic.to, &traffic.output)?)
        }
        ("forward", _) if !(traffic.from.is_empty() && traffic.to.is_empty()) => {
            (end(&traffic.from, &traffic.input)?, end(&traffic.to, &traffic.output)?)
        }
        _ => return None,
    };
    let pairs = from.iter().flat_map(|from| to.iter().map(|to| Link { from: from.clone(), to: to.clone() }));
    Some(pairs.filter(|l| l.from != l.to).collect())
}

fn place(address: &String, state: &State) -> Option<Node> {
    if let Some(name) = container_at(address, state) {
        return Some(Node::container(name));
    }
    let mut own = state.adapters.iter().flat_map(|a| &a.addresses).filter_map(|a| a.split('/').next());
    if address == THIS_MACHINE || own.any(|a| a == address) {
        return Some(Node::Peer(Peer::Host));
    }
    let cidr = address.parse::<std::net::IpAddr>().ok().map(Into::into).or_else(|| address.parse().ok())?;
    Some(Node::Peer(Peer::Cidr { cidr }))
}

// ---- The page ---------------------------------------------------------------------------------

#[derive(Default)]
pub struct Page {
    /// Only show the rules of this program.
    owner: Option<String>,
    routine: bool,
    /// The rule that is shown in full, by list and position.
    open: Option<(usize, usize)>,
}

const DIRECTIONS: [(&str, &str, &str); 6] = [
    ("prerouting", "On arrival", "Before it is clear where a connection goes. Ports are forwarded here."),
    ("input", "Into this machine", "Connections to services on the machine itself."),
    ("forward", "Through this machine", "Connections of containers, virtual machines and devices that use this machine as their router."),
    ("output", "Out of this machine", "Connections that programs on the machine open."),
    ("postrouting", "On departure", "The last step, where private addresses are hidden."),
    ("other", "Below IP", "Rules for bridges and single network cards."),
];

impl Page {
    pub fn show(&mut self, ui: &mut Ui, known: &Option<Result<Firewall, String>>, state: &State) {
        let t = Theme::of(ui);
        let frame = egui::Frame::new().fill(t.canvas).inner_margin(Margin::symmetric(28, 20));
        let firewall = match known {
            Some(Ok(firewall)) => firewall,
            other => {
                egui::CentralPanel::default().frame(frame).show(ui, |ui| match other {
                    Some(Err(e)) => {
                        ui.heading("The firewall could not be read");
                        ui.label(e);
                    }
                    _ => drop(ui.spinner()),
                });
                return;
            }
        };
        let side = egui::Frame::new().fill(t.card).inner_margin(Margin::same(14));
        egui::Panel::left("firewall").exact_size(264.0).resizable(false).frame(side).show(ui, |ui| self.side(ui, firewall, &t));
        egui::CentralPanel::default().frame(frame).show(ui, |ui| {
            ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                ui.set_max_width(900.0);
                self.lists(ui, firewall, state, &t);
            });
        });
    }

    fn side(&mut self, ui: &mut Ui, firewall: &Firewall, t: &Theme) {
        section(ui, "Set up by", None);
        // Programs that only have routine rules are still worth knowing about.
        let mut owners: BTreeMap<&str, usize> = BTreeMap::new();
        for rule in firewall.lists.iter().flat_map(|l| &l.rules) {
            *owners.entry(&rule.owner).or_default() += usize::from(self.routine || !rule.routine);
        }
        let count = |n: usize| match n {
            0 => "Only routine rules".to_string(),
            1 => "1 rule".to_string(),
            n => format!("{n} rules"),
        };
        if widgets::nav_row(ui, self.owner.is_none(), "Everyone", &count(owners.values().sum())) {
            (self.owner, self.open) = (None, None);
        }
        for (owner, n) in owners {
            if widgets::nav_row(ui, self.owner.as_deref() == Some(owner), owner, &count(n)) {
                (self.owner, self.open) = (Some(owner.into()), None);
            }
        }
        ui.add_space(10.0);
        let help = "What every firewall needs to work, such as letting in the answers to your own connections.";
        ui.checkbox(&mut self.routine, "Show routine rules").on_hover_text(help);
        ui.add_space(10.0);
        let text = "Netfence only shows these rules. Change them with the program that set them up.";
        ui.label(RichText::new(text).color(t.muted).small());
    }

    fn lists(&mut self, ui: &mut Ui, firewall: &Firewall, state: &State, t: &Theme) {
        for problem in &firewall.problems {
            notice(ui, t.warning, problem);
        }
        if firewall.omitted > 0 {
            notice(ui, t.warning, &format!("{} more rules are not shown.", firewall.omitted));
        }
        if firewall.lists.is_empty() {
            ui.heading("No firewall");
            ui.label("No rules are loaded on this machine. Every connection is allowed, except where Netfence fences something in.");
            return;
        }
        for (hook, title, help) in DIRECTIONS {
            let lists = firewall.lists.iter().enumerate().filter(|(_, l)| l.hook == hook);
            let lists: Vec<(usize, &FirewallList)> = lists.filter(|(_, l)| self.concerns(l)).collect();
            if lists.is_empty() {
                continue;
            }
            ui.add_space(6.0);
            ui.heading(title);
            ui.label(RichText::new(help).color(t.muted));
            if firewall.lists.iter().filter(|l| l.hook == hook && is_filter(l)).count() > 1 {
                ui.label(RichText::new("There are several lists. A connection has to get through every one of them.").color(t.warning));
            }
            for (i, list) in lists {
                self.list(ui, i, list, state, t);
            }
            ui.add_space(14.0);
        }
    }

    fn visible(&self, rule: &FirewallRule) -> bool {
        (self.routine || !rule.routine) && self.owner.as_ref().is_none_or(|o| *o == rule.owner)
    }

    fn concerns(&self, list: &FirewallList) -> bool {
        let strict = matches!(list.otherwise, Verdict::Drop | Verdict::Reject);
        list.rules.iter().any(|r| self.visible(r)) || (strict && self.owner.as_ref().is_none_or(|o| list.rules.iter().any(|r| r.owner == *o)))
    }

    fn list(&mut self, ui: &mut Ui, index: usize, list: &FirewallList, state: &State, t: &Theme) {
        ui.add_space(8.0);
        let frame = egui::Frame::new().fill(t.card).stroke(egui::Stroke::new(1.0, t.border)).corner_radius(10);
        frame.inner_margin(Margin::symmetric(12, 10)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            let only = if list.family.is_empty() { String::new() } else { format!(", {} only", list.family) };
            let name = format!("{}, table {}, chain {}{only}", list.program, list.table, list.chain);
            ui.label(RichText::new(name).color(t.muted).small());
            for (n, rule) in list.rules.iter().enumerate() {
                if !self.visible(rule) {
                    continue;
                }
                let packets = match rule.packets {
                    Some(0) => ", not used yet".to_string(),
                    Some(1) => ", 1 packet".to_string(),
                    Some(n) => format!(", {n} packets"),
                    None => String::new(),
                };
                let here = Some((index, n));
                // No need to repeat what is true for the whole list.
                let family = if rule.family == list.family { String::new() } else { rule.family.clone() };
                let text = sentence(&FirewallRule { family, ..rule.clone() }, state);
                if widgets::row(ui, color(rule.verdict, t), &text, &format!("{}{packets}", rule.owner)) {
                    self.open = if self.open == here { None } else { here };
                }
                if self.open == here {
                    details(ui, rule, state, t);
                }
            }
            let hidden = list.rules.iter().filter(|r| !self.visible(r)).count();
            if hidden > 0 {
                let text = if hidden == 1 { "1 rule is hidden".to_string() } else { format!("{hidden} rules are hidden") };
                ui.horizontal(|ui| {
                    ui.add_space(20.0);
                    ui.label(RichText::new(text).color(t.muted).small());
                });
            }
            let dot = if is_filter(list) { color(list.otherwise, t) } else { t.muted };
            ui.horizontal(|ui| {
                ui.add_space(4.0);
                widgets::dot(ui, dot);
                ui.label(RichText::new(otherwise(list)).font(semibold(13.0)));
            });
        });
    }
}

/// A rule in full, with the way the tool for it puts it.
pub fn details(ui: &mut Ui, rule: &FirewallRule, state: &State, t: &Theme) {
    egui::Frame::new().inner_margin(Margin { left: 20, right: 8, top: 0, bottom: 8 }).show(ui, |ui| {
        ui.add(Label::new(sentence(rule, state)).wrap());
        if !rule.comment.is_empty() {
            ui.add(Label::new(RichText::new(format!("Comment: {}", rule.comment)).color(t.muted)).wrap());
        }
        ui.label(RichText::new(format!("In chain {}:", rule.chain)).color(t.muted).small());
        ui.add(Label::new(RichText::new(&rule.text).monospace().size(11.5)).wrap().selectable(true));
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use netfence_core::proto::{Adapter, ContainerState, Traffic, VpnState};

    fn state() -> State {
        State {
            containers: vec![ContainerState { name: "web".into(), ips: vec!["172.17.0.2".into()], ..Default::default() }],
            adapters: vec![Adapter { interface: "eth0".into(), addresses: vec!["192.168.1.5/24".into()], ..Default::default() }],
            vpns: vec![VpnState { interface: "wt0".into(), ..Default::default() }],
            ..Default::default()
        }
    }

    fn rule(verdict: Verdict, from: &[&str], to: &[&str], port: &str) -> FirewallRule {
        let list = |all: &[&str]| all.iter().map(|s| s.to_string()).collect();
        let traffic = Traffic { from: list(from), to: list(to), protocol: "TCP".into(), ports: vec![port.into()], ..Default::default() };
        FirewallRule { verdict, traffic, owner: "UFW".into(), ..Default::default() }
    }

    fn drawn(hook: &str, rules: Vec<FirewallRule>) -> Layer {
        let list = FirewallList { hook: hook.into(), rules, ..Default::default() };
        layer(&Firewall { lists: vec![list], ..Default::default() }, &state())
    }

    fn ends(layer: &Layer) -> Vec<(String, String)> {
        let title = |n: &Node| n.title(&Default::default());
        layer.wires.iter().map(|w| (title(&w.link.from), title(&w.link.to))).collect()
    }

    fn pair(a: &str, b: &str) -> (String, String) {
        (a.into(), b.into())
    }

    #[test]
    fn rules_become_wires_to_and_from_the_machine() {
        let both = ["10.0.0.0/8", "172.17.0.2"];
        let layer = drawn("input", vec![
            rule(Verdict::Allow, &[], &[], "22"),
            rule(Verdict::Allow, &[], &["192.168.1.5"], "443"),
            rule(Verdict::Drop, &both, &[], "25"),
        ]);
        assert_eq!(ends(&layer), [pair("Anywhere", "This machine"), pair("10.0.0.0/8", "This machine"), pair("web", "This machine")]);
        assert_eq!((layer.wires[0].label().as_str(), layer.left_out), ("UFW: TCP 22 +1", 0));
        assert_eq!(ends(&drawn("output", vec![rule(Verdict::Drop, &[], &["10.9.0.0/16"], "1")])), [pair("This machine", "10.9.0.0/16")]);
        let mut vpn = rule(Verdict::Allow, &[], &[], "22");
        vpn.traffic.input = "wt0".into();
        assert_eq!(ends(&drawn("input", vec![vpn])), [pair("NetBird", "This machine")]);
    }

    #[test]
    fn a_published_port_leads_to_its_container() {
        let mut published = rule(Verdict::Forward, &[], &[THIS_MACHINE], "8080");
        (published.target, published.traffic.conditions) = ("172.17.0.2:80".into(), vec!["not arriving on docker0".into()]);
        assert_eq!(ends(&drawn("prerouting", vec![published.clone()])), [pair("Anywhere", "web")]);
        assert!(drawn("output", vec![published.clone()]).wires.is_empty());
        let text = "Forward TCP port 8080 to web (172.17.0.2:80), not arriving on docker0";
        assert_eq!(sentence(&published, &state()), text);
    }

    #[test]
    fn what_a_wire_cannot_say_is_counted_and_not_drawn() {
        let mut limited = rule(Verdict::Reject, &[], &[], "22");
        limited.traffic.conditions.push("6 or more attempts within 30 s".into());
        let routine = FirewallRule { routine: true, ..rule(Verdict::Allow, &[], &[], "1") };
        let layer = drawn("input", vec![limited, routine, rule(Verdict::Drop, &["set blocklist"], &[], "1")]);
        assert_eq!((layer.wires.len(), layer.left_out), (0, 2));
        let many: Vec<String> = (0..100).map(|i| format!("10.0.0.{i}")).collect();
        let layer = drawn("input", many.iter().map(|ip| rule(Verdict::Drop, &[ip], &[], "1")).collect());
        assert_eq!((layer.wires.len(), layer.left_out), (MAX_WIRES, 100 - MAX_WIRES));
    }

    #[test]
    fn sentences_read_like_sentences() {
        let with = |traffic| FirewallRule { traffic, ..Default::default() };
        let say = |traffic| sentence(&with(traffic), &state());
        assert_eq!(say(Traffic::default()), "Allow everything");
        assert_eq!(say(Traffic { input: "lo".into(), ..Default::default() }), "Allow everything arriving on lo");
        let condition = |c: &str| Traffic { conditions: vec![c.into()], ..Default::default() };
        assert_eq!(say(condition("answers on open connections")), "Allow answers on open connections");
        assert_eq!(say(condition("unless to this machine")), "Allow everything, unless to this machine");
    }
}
