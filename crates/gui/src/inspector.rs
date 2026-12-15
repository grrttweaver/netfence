//! The card on the right of the map with everything about the selected node or wire.

use eframe::egui::{self, Align2, Order, Pos2, Rect, RichText, ScrollArea, TextEdit, Ui};
use netfence_core::model::{Action, Direction, Peer, Policy, Protocol, Target};
use netfence_core::tunnel::Tunnel;
use netfence_core::proto::{AppState, Assignment, Blocked, Enforcement, State, Status, Verdict};

use crate::canvas::{enforcement, floating, tunnel_status, Editor, Selection, INSPECTOR_WIDTH};
use crate::firewall;
use crate::graph::{Link, Node, RuleRef};
use crate::theme::{icon, semibold, Theme};
use crate::widgets::{self, choice, combo, notice, section};

/// Things only the surrounding window can do.
pub enum Ask {
    EditApp(String),
    DeleteApp(String),
    EditTunnel(String),
    DeleteTunnel(String),
    Start(String),
    Stop(String),
    EditRules(Target),
    Ruleset(Target),
    /// Show every rule of the machine's own firewall.
    Firewall,
}

/// The last ruleset fetched from the daemon.
pub type Ruleset = Option<(Target, Result<String, String>)>;

pub fn show(ui: &Ui, area: Rect, editor: &mut Editor, state: &State, ruleset: &Ruleset) -> Option<Ask> {
    let t = Theme::of(ui);
    let wire = match &editor.selection {
        Selection::None => return None,
        Selection::Nodes(nodes) if nodes.len() != 1 => return None,
        Selection::Nodes(_) => None,
        Selection::Wire(link) | Selection::Firewall(link) => Some(link.clone()),
    };
    let node = match &editor.selection {
        Selection::Nodes(nodes) => nodes.first().cloned(),
        _ => None,
    };
    let mut ask = None;
    egui::Area::new(egui::Id::unique("inspector"))
        .order(Order::Middle)
        .pivot(Align2::RIGHT_TOP)
        .fixed_pos(area.right_top() + egui::vec2(-16.0, 16.0))
        .show(ui.ctx(), |ui| {
            floating(&t).inner_margin(egui::Margin::same(16)).show(ui, |ui| {
                ui.set_width(INSPECTOR_WIDTH - 32.0);
                // The minimum lets the card grow with its content, which the area around it limits.
                let height = area.height() - 66.0;
                ScrollArea::vertical().max_height(height).min_scrolled_height(height).show(ui, |ui| {
                    if let (Some(link), Selection::Firewall(_)) = (&wire, &editor.selection) {
                        ask = firewall_card(ui, editor, state, &link.clone(), &t);
                    } else if let Some(link) = wire {
                        wire_card(ui, editor, &link, &t);
                    } else if let Some(node) = node {
                        ask = match &node {
                            Node::Target(target) => target_card(ui, editor, state, target, ruleset, &t),
                            Node::Peer(Peer::Tunnel { id }) => tunnel_card(ui, editor, state, &node, id, &t),
                            Node::Peer(peer) => {
                                peer_card(ui, editor, state, &node, peer, &t);
                                None
                            }
                            Node::Adapter(interface) => {
                                adapter_card(ui, state, &node, interface, &t);
                                None
                            }
                        };
                    }
                });
            });
        });
    ask
}

fn header(ui: &mut Ui, node: &Node, title: &str, detail: &str, t: &Theme) {
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(egui::Vec2::splat(38.0), egui::Sense::hover());
        ui.painter().rect_filled(rect, 10, t.tint(node).gamma_multiply(0.16));
        icon(ui.painter(), node, rect.center(), 22.0, t.tint(node));
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 1.0;
            ui.add(egui::Label::new(RichText::new(title).font(semibold(15.5))).truncate());
            ui.add(egui::Label::new(RichText::new(detail).color(t.muted).small()).truncate());
        });
    });
    ui.add_space(4.0);
}

// ---- Wires ------------------------------------------------------------------------------------

fn wire_card(ui: &mut Ui, editor: &mut Editor, link: &Link, t: &Theme) {
    let Some(wire) = editor.graph.wires().into_iter().find(|w| w.link == *link) else {
        editor.selection = Selection::None;
        return;
    };
    let (from, to) = (link.from.title(&editor.graph.saved), link.to.title(&editor.graph.saved));
    ui.label(RichText::new(format!("{from}  →  {to}")).font(semibold(15.5)));
    if let Some(text) = editor.graph.obstacle(&wire) {
        notice(ui, t.warning, &text);
    }

    let starts_here = |r: &&RuleRef| Node::Target(r.target.clone()) == link.from;
    let (outbound, inbound): (Vec<&RuleRef>, Vec<&RuleRef>) = wire.rules.iter().partition(starts_here);
    let matter = |r: &&RuleRef| {
        editor.graph.rule(r).map(|r| (r.enabled, r.action, r.protocol, r.ports.clone(), r.note.clone()))
    };
    // Usually both ends carry the same rules, and then it is one thing to edit.
    let same = outbound.iter().map(matter).eq(inbound.iter().map(matter));
    if same {
        let pairs: Vec<Vec<&RuleRef>> = outbound.iter().zip(&inbound).map(|(a, b)| vec![*a, *b]).collect();
        rule_forms(ui, editor, &pairs, t);
        ui.label(RichText::new(format!("Opens both ends: out of {from} and into {to}.")).color(t.muted).small());
    } else {
        let both = !outbound.is_empty() && !inbound.is_empty();
        for (rules, title) in [(outbound, format!("{from} may open")), (inbound, format!("{to} accepts"))] {
            if rules.is_empty() {
                continue;
            }
            if both {
                section(ui, &title, None);
            }
            let alone: Vec<Vec<&RuleRef>> = rules.into_iter().map(|r| vec![r]).collect();
            rule_forms(ui, editor, &alone, t);
        }
    }
    ui.add_space(10.0);
    if ui.button(RichText::new("Remove wire").color(t.bad)).clicked() {
        editor.disconnect(link);
    }
}

/// What the machine's own firewall has to say between two nodes.
fn firewall_card(ui: &mut Ui, editor: &mut Editor, state: &State, link: &Link, t: &Theme) -> Option<Ask> {
    let drawn = editor.layer.as_ref().and_then(|l| l.wires.iter().find(|w| w.link == *link));
    let (Some(drawn), Some(layer)) = (drawn, &editor.layer) else {
        editor.selection = Selection::None;
        return None;
    };
    let (from, to) = (link.from.title(&editor.graph.saved), link.to.title(&editor.graph.saved));
    ui.label(RichText::new(format!("{from}  →  {to}")).font(semibold(15.5)));
    let mut owners: Vec<&str> = drawn.rules.iter().map(|r| r.owner.as_str()).collect();
    owners.dedup();
    ui.label(RichText::new(format!("Set up by {}", owners.join(", "))).color(t.muted).small());
    ui.add_space(6.0);
    for (i, rule) in drawn.rules.iter().enumerate() {
        if i > 0 {
            ui.separator();
        }
        ui.horizontal_top(|ui| {
            widgets::dot(ui, firewall::color(rule.verdict, t));
            ui.add(egui::Label::new(firewall::sentence(rule, state)).wrap());
        });
        ui.add(egui::Label::new(RichText::new(&rule.text).monospace().size(11.5).color(t.muted)).wrap().selectable(true));
    }
    ui.add_space(6.0);
    let host = Node::Peer(Peer::Host);
    if drawn.rules.iter().any(|r| r.verdict == Verdict::Forward) {
        let text = "Forwarded ports never reach the machine itself, so rules for connections into this machine do not apply to them.";
        notice(ui, t.warning, text);
    } else if link.to == host {
        ui.label(format!("Other connections into this machine: {}.", layer.inbound.to_lowercase()));
    } else if link.from == host {
        ui.label(format!("Other connections out of this machine: {}.", layer.outbound.to_lowercase()));
    }
    ui.add_space(10.0);
    ui.button("Show all rules").clicked().then_some(Ask::Firewall)
}

/// One form per entry. The rules within an entry are kept the same.
fn rule_forms(ui: &mut Ui, editor: &mut Editor, entries: &[Vec<&RuleRef>], t: &Theme) {
    ui.add_space(6.0);
    for (i, rules) in entries.iter().enumerate() {
        if i > 0 {
            ui.separator();
        }
        rule_form(ui, editor, rules, i == 0, t);
    }
    ui.add_space(4.0);
    if ui.button("Add another rule").clicked() {
        editor.checkpoint("");
        for r in entries.last().into_iter().flatten() {
            let Some(mut rule) = editor.graph.rule(r).cloned() else { continue };
            (rule.protocol, rule.ports) = (Protocol::Tcp, Default::default());
            rule.note.clear();
            // Below the others, so that it cannot change what they decide.
            editor.graph.edit(&r.target, |p| p.rules.insert((r.index + 1).min(p.rules.len()), rule));
        }
    }
}

fn rule_form(ui: &mut Ui, editor: &mut Editor, rules: &[&RuleRef], first: bool, t: &Theme) {
    let r = rules[0];
    let Some(rule) = editor.graph.rule(r).cloned() else { return };
    let tag = format!("rule {:?} {}", r.target, r.index);
    let mut next = rule.clone();
    let mut error = None;
    ui.push_id(&tag, |ui| {
        egui::Grid::new("rule").num_columns(2).spacing([14.0, 8.0]).show(ui, |ui| {
            ui.label("Traffic");
            choice(ui, &mut next.action, &[(Action::Allow, "Allow"), (Action::Deny, "Block")]);
            ui.end_row();
            ui.label("Protocol");
            let protocols =
                [(Protocol::Any, "Any"), (Protocol::Tcp, "TCP"), (Protocol::Udp, "UDP"), (Protocol::Icmp, "ICMP")];
            combo(ui, "protocol", 120.0, &mut next.protocol, &protocols);
            ui.end_row();
            if next.protocol == Protocol::Icmp {
                next.ports = Default::default();
            } else {
                ui.label("Ports");
                // Keep what is being typed, such as "80," on the way to "80,443".
                let id = ui.scope_id().with("ports");
                let typing = ui.memory(|m| m.has_focus(id));
                let typed = ui.data(|d| d.get_temp::<String>(id)).filter(|_| typing);
                let mut text = typed.unwrap_or_else(|| rule.ports.to_string());
                let field = TextEdit::singleline(&mut text).id(id).hint_text("All, or 80,443,8000-9000");
                let response = ui.add_sized([190.0, 28.0], field);
                // A card that just opened does not keep the focus in its first frames.
                if first && ui.input(|i| i.time) < editor.focus_ports {
                    response.request_focus();
                }
                match text.parse() {
                    Ok(ports) => next.ports = ports,
                    Err(e) => error = Some(e),
                }
                ui.data_mut(|d| d.insert_temp(id, text));
                ui.end_row();
            }
            ui.label("Note");
            ui.add_sized([190.0, 28.0], TextEdit::singleline(&mut next.note));
            ui.end_row();
            ui.label("In use");
            ui.checkbox(&mut next.enabled, "");
            ui.end_row();
        });
    });
    if let Some(e) = error {
        ui.label(RichText::new(e).color(t.bad));
    }
    if next != rule {
        editor.checkpoint(&tag);
        for r in rules {
            editor.graph.edit_rule(r, |rule| {
                (rule.enabled, rule.action, rule.protocol) = (next.enabled, next.action, next.protocol);
                (rule.ports, rule.note) = (next.ports.clone(), next.note.clone());
            });
        }
    }
}

// ---- Places outside ---------------------------------------------------------------------------

fn peer_card(ui: &mut Ui, editor: &mut Editor, state: &State, node: &Node, peer: &Peer, t: &Theme) {
    let detail = match peer {
        Peer::Internet => "Every public address",
        Peer::Private => "Your LAN, other containers and VPN ranges",
        Peer::Host => "Anything listening on the machine itself",
        Peer::Any => "Every address, public or private",
        Peer::Domain { .. } => "The addresses this name resolves to",
        Peer::Vpn { interface } => interface,
        Peer::Device { name } => name,
        _ => "Address",
    };
    header(ui, node, &node.title(&editor.graph.saved), detail, t);
    if matches!(peer, Peer::Domain { .. }) {
        notice(ui, t.muted, "Looked up every minute. Other sites on the same address can be reached too.");
    }
    match peer {
        Peer::Vpn { interface } => vpn_details(ui, editor, state, interface, t),
        Peer::Device { name } => {
            let device = state.vpns.iter().flat_map(|v| &v.devices).find(|d| d.name == *name);
            match device {
                Some(d) => facts(ui, &[("Address", d.ip.clone()), ("Status", d.status.clone())], t),
                None => notice(ui, t.warning, "No VPN on this machine knows this device at the moment."),
            }
        }
        _ => {}
    }
    if let (Peer::Host, true, Some(layer)) = (peer, editor.firewall, &editor.layer) {
        facts(ui, &[("Incoming", layer.inbound.into()), ("Outgoing", layer.outbound.into())], t);
        ui.label(RichText::new("What the machine's own firewall does with connections that no rule mentions.").color(t.muted).small());
    }
    places_wires(ui, editor, node, t);
    ui.add_space(10.0);
    if editor.is_guest(node) {
        ui.label(RichText::new("It is here because the machine's own firewall mentions it.").color(t.muted).small());
    } else if ui.button(RichText::new("Remove from map").color(t.bad)).clicked() {
        editor.remove_peer(node);
    }
}

fn places_wires(ui: &mut Ui, editor: &mut Editor, node: &Node, t: &Theme) {
    section(ui, "Connections", None);
    let wires: Vec<_> = editor.graph.wires().into_iter().filter(|w| w.link.from == *node || w.link.to == *node).collect();
    let layer = editor.layer.as_ref().filter(|_| editor.firewall);
    let theirs: Vec<_> = layer.into_iter().flat_map(|l| &l.wires).filter(|w| w.link.from == *node || w.link.to == *node).cloned().collect();
    if wires.is_empty() && theirs.is_empty() {
        ui.label(RichText::new("None yet. Drag a wire here from a container.").color(t.muted));
    }
    for wire in wires {
        let other = if wire.link.to == *node { &wire.link.from } else { &wire.link.to };
        let text = if wire.link.to == *node { "From" } else { "To" };
        let title = other.title(&editor.graph.saved);
        if widgets::row(ui, t.good, &format!("{text} {title}"), "") {
            editor.selection = Selection::Wire(wire.link);
        }
    }
    for wire in theirs {
        let (text, other) = if wire.link.to == *node { ("From", &wire.link.from) } else { ("To", &wire.link.to) };
        if widgets::row(ui, wire.color(t), &format!("{text} {}", other.title(&editor.graph.saved)), &wire.label()) {
            editor.selection = Selection::Firewall(wire.link);
        }
    }
}

/// Names and values in two columns.
fn facts(ui: &mut Ui, facts: &[(&str, String)], t: &Theme) {
    ui.scope(|ui| {
        ui.spacing_mut().interact_size.y = 18.0;
        for (name, value) in facts.iter().filter(|(_, v)| !v.is_empty()) {
            ui.horizontal_top(|ui| {
                let start = ui.cursor().left();
                ui.label(RichText::new(*name).color(t.muted));
                ui.add_space((start + 104.0 - ui.cursor().left()).max(0.0));
                ui.add(egui::Label::new(value).wrap());
            });
        }
    });
}

fn vpn_details(ui: &mut Ui, editor: &mut Editor, state: &State, interface: &str, t: &Theme) {
    let Some(vpn) = state.vpns.iter().find(|v| v.interface == interface) else {
        notice(ui, t.warning, "This VPN is not connected, so rules about it have no effect right now.");
        return;
    };
    facts(ui, &[("This machine", vpn.address.clone()), ("Leads to", vpn.ranges.join(", "))], t);
    if vpn.devices.is_empty() {
        return;
    }
    section(ui, "Devices", None);
    ui.label(RichText::new("Click one to put it on the map and wire to it alone.").color(t.muted).small());
    for device in &vpn.devices {
        let color = if device.status == "Connected" { t.good } else { t.muted };
        if widgets::row(ui, color, &device.name, "") {
            let node = Node::Peer(Peer::Device { name: device.name.clone() });
            let here = Node::Peer(Peer::Vpn { interface: interface.into() });
            let near = editor.pos.get(&here).copied().unwrap_or_default() + egui::vec2(0.0, 96.0);
            editor.checkpoint("");
            editor.add_node(node.clone(), near);
            editor.select(node);
        }
    }
}

fn adapter_card(ui: &mut Ui, state: &State, node: &Node, interface: &str, t: &Theme) {
    let Some(a) = state.adapters.iter().find(|a| a.interface == interface) else { return };
    header(ui, node, &a.name, &format!("{} adapter", a.kind).replace("Other", "Network"), t);
    let speed = a.speed.map(|s| if s >= 1000 { format!("{} Gbit/s", s as f32 / 1000.0) } else { format!("{s} Mbit/s") });
    let known = [
        ("Status", if a.connected { "Connected" } else { "Not connected" }.into()),
        ("Interface", a.interface.clone()),
        ("Part of", a.part_of.clone().unwrap_or_default()),
        ("Addresses", a.addresses.join("\n")),
        ("Gateway", a.gateway.clone().unwrap_or_default()),
        ("Speed", speed.unwrap_or_default()),
        ("Hardware", a.mac.clone()),
        ("Traffic", format!("{} in, {} out", size(a.received), size(a.sent))),
    ];
    facts(ui, &known, t);
    ui.add_space(6.0);
    let text = match () {
        _ if a.carries_internet => "Connections to the internet leave here.",
        _ if !a.connected => "Nothing can leave here at the moment.",
        _ if state.adapters.iter().any(|other| other.carries_internet) => "Connections to the internet leave through another adapter.",
        _ if a.gateway.is_some() => "Connections to the internet go into a VPN or another virtual network first.",
        _ => "It leads to its own network only.",
    };
    ui.label(text);
    ui.label(RichText::new("Netfence only shows adapters. Rules cannot refer to them yet.").color(t.muted).small());
}

fn tunnel_card(ui: &mut Ui, editor: &mut Editor, state: &State, node: &Node, id: &str, t: &Theme) -> Option<Ask> {
    // Just added, and not confirmed by the daemon yet.
    let tunnel = state.config.tunnel(id)?;
    let (status, _) = tunnel_status(state, id, t);
    header(ui, node, &tunnel.name, &format!("WireGuard tunnel   {status}"), t);
    let mut ask = None;
    ui.horizontal(|ui| {
        if ui.button("Edit").clicked() {
            ask = Some(Ask::EditTunnel(id.into()));
        }
        let idle = !editor.graph.uses(&Peer::Tunnel { id: id.into() });
        let delete = ui.add_enabled(idle, egui::Button::new(RichText::new("Delete").color(t.bad)));
        if delete.on_disabled_hover_text("Remove its wires and apply that first").clicked() {
            ask = Some(Ask::DeleteTunnel(id.into()));
        }
    });
    ui.add_space(4.0);
    let live = state.tunnels.get(id);
    if let Some(e) = live.and_then(|s| s.error.as_ref()) {
        notice(ui, t.bad, &format!("Traffic for this tunnel is blocked: {e}"));
    }
    let mut known = tunnel_facts(tunnel);
    if let Some(s) = live {
        let ago = match s.handshake {
            None => "Never".into(),
            Some(age @ 0..=119) => format!("{age} seconds ago"),
            Some(age @ 120..=7199) => format!("{} minutes ago", age / 60),
            Some(age) => format!("{} hours ago", age / 3600),
        };
        known.push(("Last contact", ago));
        known.push(("Traffic", format!("{} in, {} out", size(s.received), size(s.sent))));
    }
    facts(ui, &known, t);
    ui.add_space(2.0);
    let text = if tunnel.carries_everything() {
        "What you wire to it reaches everything through the tunnel, except its own Docker networks. If the tunnel \
         fails, that traffic is blocked."
    } else {
        "What you wire to it reaches these ranges through the tunnel. If the tunnel fails, they are blocked."
    };
    ui.label(RichText::new(text).color(t.muted).small());
    places_wires(ui, editor, node, t);
    ask
}

pub fn tunnel_facts(tunnel: &Tunnel) -> Vec<(&'static str, String)> {
    let servers: Vec<&str> = tunnel.peers.iter().filter_map(|p| p.endpoint.as_deref()).collect();
    let routes: Vec<String> = tunnel.routes().iter().map(ToString::to_string).collect();
    let resolver = tunnel.resolver().map(|ip| ip.to_string());
    vec![
        ("Server", servers.join(", ")),
        ("Carries", if tunnel.carries_everything() { "Everything".into() } else { routes.join(", ") }),
        ("DNS", resolver.unwrap_or_else(|| "None, so names are looked up outside of it".into())),
    ]
}

fn size(bytes: u64) -> String {
    match bytes {
        0..1_000 => format!("{bytes} B"),
        1_000..1_000_000 => format!("{} kB", bytes / 1_000),
        1_000_000..1_000_000_000 => format!("{:.1} MB", bytes as f64 / 1e6),
        _ => format!("{:.1} GB", bytes as f64 / 1e9),
    }
}

// ---- Containers and applications --------------------------------------------------------------

fn target_card(
    ui: &mut Ui,
    editor: &mut Editor,
    state: &State,
    target: &Target,
    ruleset: &Ruleset,
    t: &Theme,
) -> Option<Ask> {
    let node = Node::Target(target.clone());
    let title = node.title(&editor.graph.saved);
    let app = match target {
        Target::App(id) => Some(state.apps.get(id).cloned().unwrap_or_default()),
        Target::Container(_) => None,
    };
    let detail = match (target, &app) {
        (Target::Container(name), _) => match state.containers.iter().find(|c| c.name == *name) {
            Some(c) => [c.image.clone(), c.ips.join(", ")].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join("   "),
            None => "This container does not exist yet".into(),
        },
        (_, Some(app)) => app_summary(app),
        _ => String::new(),
    };
    header(ui, &node, &title, &detail, t);

    let mut ask = None;
    if let (Target::App(id), Some(app)) = (target, &app) {
        let running = app.processes > 0;
        ui.horizontal(|ui| {
            let staged = editor.graph.staged.contains_key(target);
            let start = ui.add_enabled(!staged && !editor.remote, widgets::primary(t, if running { "Start another" } else { "Start" }));
            let why = if editor.remote {
                format!("Its windows would open over there. Start it on the server with: netfence run {id}")
            } else {
                "Apply your changes first".into()
            };
            if start.on_disabled_hover_text(why).clicked() {
                ask = Some(Ask::Start(id.clone()));
            }
            if running && ui.button("Stop").clicked() {
                ask = Some(Ask::Stop(id.clone()));
            }
            if ui.button("Edit").clicked() {
                ask = Some(Ask::EditApp(id.clone()));
            }
            if !running && ui.button(RichText::new("Delete").color(t.bad)).clicked() {
                ask = Some(Ask::DeleteApp(id.clone()));
            }
        });
        ui.add_space(4.0);
    }

    let status = enforcement(state, target).cloned().unwrap_or_default();
    status_notices(ui, editor, target, &status, t);

    policy_picker(ui, editor, target, &title);
    let Some(policy) = editor.graph.policy(target).cloned() else { return ask };
    let shared_with: Vec<String> =
        editor.graph.saved.users_of(&policy.id).into_iter().filter(|n| *n != title).collect();
    if policy.owner.is_none() && !shared_with.is_empty() {
        let text = format!("Shared with {}. Changes made here only affect {title}.", shared_with.join(", "));
        ui.label(RichText::new(text).color(t.muted).small());
    }
    defaults(ui, editor, target, &policy);

    if section(ui, "Connections", Some("Edit as list")) {
        ask = Some(Ask::EditRules(target.clone()));
    }
    connections(ui, editor, target, &policy, &status, t);
    blocked(ui, editor, state, target, &status.blocked, t);

    if status.status == Status::Enforced {
        ui.add_space(8.0);
        egui::CollapsingHeader::new("Loaded nftables rules").id_salt(target).show(ui, |ui| {
            let loaded = ruleset.as_ref().filter(|(of, _)| of == target).map(|(_, r)| r);
            if ui.button(if loaded.is_some() { "Refresh" } else { "Show" }).clicked() {
                ask = Some(Ask::Ruleset(target.clone()));
            }
            match loaded {
                Some(Ok(text)) => {
                    ScrollArea::horizontal().show(ui, |ui| {
                        ui.add(TextEdit::multiline(&mut text.as_str()).code_editor().desired_width(700.0));
                    });
                }
                Some(Err(e)) => notice(ui, t.bad, e),
                None => {}
            }
        });
    }
    ask
}

fn status_notices(ui: &mut Ui, editor: &Editor, target: &Target, e: &Enforcement, t: &Theme) {
    if editor.graph.staged.contains_key(target) {
        notice(ui, t.accent, "These changes take effect when you apply them.");
    }
    match &e.status {
        Status::Unmanaged if editor.graph.policy(target).is_none() => {
            notice(ui, t.warning, "Nothing is restricted. Draw a wire to fence it in, or pick rules below.")
        }
        Status::Failed(message) => notice(ui, t.bad, &format!("The rules are not enforced. {message}")),
        _ => {}
    }
    for warning in &e.warnings {
        notice(ui, t.warning, warning);
    }
}

/// Where the target's rules come from: nowhere, its own wires, or a shared policy.
fn policy_picker(ui: &mut Ui, editor: &mut Editor, target: &Target, title: &str) {
    ui.add_space(4.0);
    let current = editor.graph.policy(target).map(|p| (p.owner.is_some(), p.id.clone(), p.name.clone()));
    let label = match &current {
        None => "Unrestricted",
        Some((true, ..)) => "Its own wires",
        Some((_, _, name)) => name,
    };
    let mut pick = None;
    ui.horizontal(|ui| {
        ui.label("Rules");
        egui::ComboBox::from_id_salt("rules").selected_text(label).width(210.0).show_ui(ui, |ui| {
            if matches!(target, Target::Container(_)) && ui.selectable_label(current.is_none(), "Unrestricted").clicked() {
                pick = Some(Assignment::Unfenced);
            }
            let own = matches!(current, Some((true, ..)));
            if ui.selectable_label(own, "Its own wires").clicked() && !own {
                editor.checkpoint("");
                editor.graph.edit(target, |_| {});
            }
            ui.separator();
            for p in editor.graph.saved.policies.iter().filter(|p| p.owner.is_none()) {
                let here = current.as_ref().is_some_and(|(_, id, _)| *id == p.id);
                if ui.selectable_label(here, &p.name).on_hover_text(format!("Use this shared policy for {title}")).clicked() {
                    pick = Some(Assignment::Shared { policy: p.id.clone() });
                }
            }
        });
    });
    if let Some(to) = pick {
        editor.checkpoint("");
        editor.graph.stage(target, to);
    }
}

fn defaults(ui: &mut Ui, editor: &mut Editor, target: &Target, policy: &Policy) {
    let mut next = policy.clone();
    egui::Grid::new("defaults").num_columns(2).spacing([8.0, 7.0]).show(ui, |ui| {
        let options = [(Action::Allow, "Allow"), (Action::Deny, "Block")];
        ui.label("Other outbound traffic");
        choice(ui, &mut next.outbound, &options);
        ui.end_row();
        ui.label("Other inbound connections");
        choice(ui, &mut next.inbound, &options);
        ui.end_row();
        ui.label("DNS lookups");
        choice(ui, &mut next.dns, &[(true, "Allow"), (false, "Block")]);
        ui.end_row();
    });
    if next != *policy {
        editor.checkpoint("");
        editor.graph.edit(target, |p| (p.outbound, p.inbound, p.dns) = (next.outbound, next.inbound, next.dns));
    }
}

fn connections(ui: &mut Ui, editor: &mut Editor, target: &Target, policy: &Policy, e: &Enforcement, t: &Theme) {
    if policy.rules.is_empty() {
        ui.label(RichText::new("None. Drag from the dot on its right edge to draw one.").color(t.muted));
    }
    let staged = editor.graph.staged.contains_key(target);
    for (i, rule) in policy.rules.iter().enumerate() {
        let (here, there) = (Node::Target(target.clone()), Node::of(&rule.peer));
        let title = there.title(&editor.graph.saved);
        let (way, link) = match rule.direction {
            Direction::Outbound => ("To", Link { from: here, to: there }),
            Direction::Inbound => ("From", Link { from: there, to: here }),
        };
        let mut text = format!("{way} {title}");
        if !rule.ports.0.is_empty() {
            text += &format!(" : {}", rule.ports);
        }
        let packets = e.counters.get(&format!("rule-{i}")).map(|c| c.packets).filter(|_| !staged);
        let color = match rule.action {
            _ if !rule.enabled => t.muted,
            Action::Allow => t.good,
            Action::Deny => t.bad,
        };
        if widgets::row(ui, color, &text, &packets.map_or(String::new(), compact)) {
            editor.selection = Selection::Wire(link);
        }
    }
}

fn blocked(ui: &mut Ui, editor: &mut Editor, state: &State, target: &Target, blocked: &[Blocked], t: &Theme) {
    if blocked.is_empty() {
        return;
    }
    section(ui, "Recently blocked", None);
    for b in blocked.iter().take(30) {
        let owner = state.containers.iter().find(|c| c.ips.contains(&b.ip));
        let device = state.vpns.iter().flat_map(|v| &v.devices).find(|d| d.ip == b.ip);
        let peer = match (owner, device, b.ip.parse::<std::net::IpAddr>()) {
            (Some(c), ..) => Node::container(&c.name),
            (_, Some(d), _) => Node::Peer(Peer::Device { name: d.name.clone() }),
            (_, _, Ok(ip)) => Node::Peer(Peer::Cidr { cidr: ip.into() }),
            _ => continue,
        };
        let way = if b.direction == Direction::Outbound { "To" } else { "From" };
        ui.horizontal(|ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Allow").on_hover_text("Draw a wire for this. Nothing changes until you apply it.").clicked() {
                    let here = Node::Target(target.clone());
                    let link = match b.direction {
                        Direction::Outbound => Link { from: here.clone(), to: peer.clone() },
                        Direction::Inbound => Link { from: peer.clone(), to: here.clone() },
                    };
                    let protocol = if b.protocol == "udp" { Protocol::Udp } else { Protocol::Tcp };
                    editor.connect(link, protocol, &b.port.to_string());
                    let near: Pos2 = editor.node_beside(&here);
                    editor.add_node(peer.clone(), near);
                }
                let text = format!("{way} {} : {}", peer.title(&editor.graph.saved), b.port);
                let label = egui::Label::new(text).truncate();
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    widgets::dot(ui, t.bad);
                    ui.add(label).on_hover_text(format!("{}, {} packets", b.protocol, b.packets));
                });
            });
        });
    }
}

fn app_summary(a: &AppState) -> String {
    match (a.processes, &a.ip, a.last_exit) {
        (0, _, Some(0)) => "Finished".into(),
        (0, _, Some(code)) => format!("Ended with exit code {code}"),
        (0, _, None) => "Not running".into(),
        (_, Some(ip), _) => format!("Running, reachable here at {ip}"),
        _ => "Running".into(),
    }
}

fn compact(packets: u64) -> String {
    match packets {
        0..10_000 => format!("{packets} packets"),
        10_000..10_000_000 => format!("{}k packets", packets / 1000),
        _ => format!("{}M packets", packets / 1_000_000),
    }
}
