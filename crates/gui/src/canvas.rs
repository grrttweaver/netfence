//! The map: draws nodes and wires, and turns mouse gestures into edits of the graph.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use eframe::egui::{
    self, pos2, vec2, Align2, Color32, CornerRadius, CursorIcon, Frame, Key, Margin, Modifiers, Order, Painter, Pos2,
    Rect, RichText, Sense, Shape, Stroke, StrokeKind, Ui, Vec2,
};
use netfence_core::model::{valid_domain, Action, Peer, Protocol, Target};
use netfence_core::proto::{Assignment, Enforcement, State, Status, VpnState};

use crate::adapters::main_address;
use crate::firewall::{Drawn, Layer};
use crate::graph::{arrange, Graph, Hint, Link, Node, Wire, CARD, GRID};
use crate::theme::{icon, line_text, regular, semibold, Theme};

const CARD_SIZE: Vec2 = vec2(CARD[0], CARD[1]);
const ZOOM: std::ops::RangeInclusive<f32> = 0.3..=2.0;
const PALETTE_WIDTH: f32 = 188.0;
pub const INSPECTOR_WIDTH: f32 = 336.0;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Side {
    In,
    Out,
}

#[derive(Clone, PartialEq)]
enum Hit {
    Port(Node, Side),
    Node(Node),
    Wire(Link),
    /// The button that removes a wire.
    Cut(Link),
    /// A wire of the machine's own firewall.
    Firewall(Link),
}

#[derive(Clone)]
enum Drag {
    Pan,
    /// Nodes with their distance from the pointer.
    Nodes(Vec<(Node, Vec2)>),
    Wire(Node, Side),
    Select(Pos2),
    Palette(Item),
}

/// What the palette offers. Some need a value first, which the picker asks for.
#[derive(Clone, PartialEq)]
enum Item {
    Peer(Peer),
    Domain,
    Address,
    Vpn,
    Tunnel,
    App,
}

#[derive(Clone, PartialEq, Default)]
pub enum Selection {
    #[default]
    None,
    Nodes(BTreeSet<Node>),
    Wire(Link),
    /// A wire of the machine's own firewall, which can only be looked at.
    Firewall(Link),
}

/// The searchable list that opens where a wire or a palette item is dropped.
struct Picker {
    at: Pos2,
    /// The loose end of a wire.
    pending: Option<(Node, Side)>,
    query: String,
    hint: &'static str,
    opened: bool,
}

struct Toast {
    hint: Hint,
    until: f64,
}

#[derive(Clone)]
struct Snapshot {
    staged: BTreeMap<Target, Assignment>,
    pos: BTreeMap<Node, Pos2>,
}

/// Things only the surrounding window can do.
pub enum Ask {
    NewApp(Pos2),
    NewTunnel(Pos2),
    /// Show every rule of the machine's own firewall.
    Firewall,
}

struct Card {
    title: String,
    detail: String,
    color: Color32,
    blocked: usize,
    dim: bool,
}

#[derive(Default)]
pub struct Editor {
    pub graph: Graph,
    pub pos: BTreeMap<Node, Pos2>,
    /// What the picker offers besides the nodes on the map.
    pub vpns: Vec<VpnState>,
    /// Another machine's map. Its applications cannot use this desktop.
    pub remote: bool,
    /// The map of a virtual machine that only runs containers: no applications, and no VPNs of its own.
    pub containers_only: bool,
    pub selection: Selection,
    /// Whether to show the machine's own firewall as well.
    pub firewall: bool,
    /// What there is to show of it, once it is known.
    pub layer: Option<Layer>,
    /// Places that are only on the map because the firewall mentions them.
    guests: BTreeSet<Node>,
    /// Set whenever positions change, so that the window saves them.
    pub moved: bool,
    /// Until then, the inspector puts the cursor into the ports field of a wire just drawn.
    pub focus_ports: f64,
    /// The selection that the map last made room for.
    seen: Selection,
    shown: HashMap<Node, Pos2>,
    born: HashMap<Node, f64>,
    offset: Vec2,
    zoom: f32,
    goal: Option<(Vec2, f32)>,
    fit: bool,
    drag: Option<Drag>,
    picker: Option<Picker>,
    toast: Option<Toast>,
    undo: Vec<Snapshot>,
    redo: Vec<Snapshot>,
    last_edit: Option<(String, f64)>,
    now: f64,
    packets: HashMap<(Target, usize), u64>,
    flowing: HashMap<Link, f64>,
}

impl Editor {
    pub fn new(pos: BTreeMap<Node, Pos2>) -> Self {
        Editor { pos, zoom: 1.0, fit: true, ..Default::default() }
    }

    // ---- Editing ----------------------------------------------------------------------------

    /// Remember the present state for undo. Edits with the same tag in quick succession, such as
    /// typing, count as one.
    pub fn checkpoint(&mut self, tag: &str) {
        let again = self.last_edit.as_ref().is_some_and(|(t, at)| !tag.is_empty() && t == tag && self.now - at < 1.5);
        self.last_edit = Some((tag.into(), self.now));
        if !again {
            self.undo.push(self.snapshot());
            self.undo.drain(..self.undo.len().saturating_sub(100));
            self.redo.clear();
        }
    }

    fn snapshot(&self) -> Snapshot {
        Snapshot { staged: self.graph.staged.clone(), pos: self.arrangement() }
    }

    /// Where the nodes are that are there to stay.
    pub fn arrangement(&self) -> BTreeMap<Node, Pos2> {
        self.pos.iter().filter(|(n, _)| !self.guests.contains(n)).map(|(n, p)| (n.clone(), *p)).collect()
    }

    fn step(&mut self, back: bool) {
        let here = self.snapshot();
        let (from, to) = if back { (&mut self.undo, &mut self.redo) } else { (&mut self.redo, &mut self.undo) };
        let Some(there) = from.pop() else { return };
        to.push(here);
        let guests: Vec<_> = self.guests.iter().filter_map(|n| Some((n.clone(), *self.pos.get(n)?))).collect();
        (self.graph.staged, self.pos) = (there.staged, there.pos);
        for (node, at) in guests {
            self.pos.entry(node).or_insert(at);
        }
        self.last_edit = None;
        self.toast = None;
        self.moved = true;
    }

    pub fn discard(&mut self) {
        self.checkpoint("");
        self.graph.staged.clear();
        self.toast = None;
    }

    /// Saved policies changed underneath, so older snapshots no longer mean what they did.
    pub fn applied(&mut self) {
        self.toast = None;
        self.undo.clear();
        self.redo.clear();
    }

    pub fn connect(&mut self, link: Link, protocol: Protocol, ports: &str) {
        let exists = self.graph.wires().iter().any(|w| w.link == link);
        if !exists || !ports.is_empty() {
            self.checkpoint("");
            let hint = self.graph.connect(&link, protocol, ports);
            self.toast = hint.map(|hint| Toast { hint, until: self.now + 8.0 });
            self.focus_ports = if ports.is_empty() { self.now + 0.25 } else { 0.0 };
        }
        self.selection = Selection::Wire(link);
    }

    pub fn disconnect(&mut self, link: &Link) {
        self.checkpoint("");
        self.graph.disconnect(link);
        if self.selection == Selection::Wire(link.clone()) {
            self.selection = Selection::None;
        }
        self.toast = None;
    }

    pub fn select(&mut self, node: Node) {
        self.selection = Selection::Nodes([node].into());
    }

    /// Add a node next to others, or move the existing one there.
    pub fn add_node(&mut self, node: Node, near: Pos2) {
        if !self.pos.contains_key(&node) {
            let spot = self.free_spot(near);
            self.pos.insert(node, spot);
            self.moved = true;
        }
    }

    pub fn node_beside(&self, node: &Node) -> Pos2 {
        self.pos.get(node).copied().unwrap_or_default() + vec2(CARD_SIZE.x + 120.0, 0.0)
    }

    fn remove_selected(&mut self) {
        match std::mem::take(&mut self.selection) {
            Selection::None => {}
            Selection::Wire(link) => self.disconnect(&link),
            Selection::Firewall(link) => {
                self.selection = Selection::Firewall(link);
                self.say("This belongs to the machine's own firewall, which Netfence only shows.");
            }
            Selection::Nodes(nodes) => {
                let peers: Vec<Node> = nodes.into_iter().filter(|n| is_place(n) && !self.guests.contains(n)).collect();
                if peers.is_empty() {
                    let text = "This stays on the map while it exists. Only wires that you drew can be deleted.".into();
                    self.toast = Some(Toast { hint: Hint { text, block_rest: None }, until: self.now + 5.0 });
                    return;
                }
                self.checkpoint("");
                for node in peers {
                    self.drop_peer(&node);
                }
            }
        }
    }

    fn drop_peer(&mut self, node: &Node) {
        let links: Vec<Link> = self.graph.wires().into_iter().map(|w| w.link).collect();
        for link in links.iter().filter(|l| l.from == *node || l.to == *node) {
            self.graph.disconnect(link);
        }
        self.pos.remove(node);
        self.moved = true;
    }

    pub fn remove_peer(&mut self, node: &Node) {
        self.checkpoint("");
        self.drop_peer(node);
        self.selection = Selection::None;
    }

    fn tidy(&mut self, nodes: &BTreeSet<Node>, wires: &[Wire]) {
        self.pos = arrange(nodes, wires).into_iter().map(|(n, [x, y])| (n, pos2(x, y))).collect();
        self.moved = true;
        self.fit = true;
    }

    fn free_spot(&self, near: Pos2) -> Pos2 {
        let near = snap(near);
        let taken = |p: Pos2| {
            let rect = Rect::from_min_size(p, CARD_SIZE).expand(GRID / 2.0);
            self.pos.values().any(|q| rect.intersects(Rect::from_min_size(*q, CARD_SIZE)))
        };
        let mut spots: Vec<Vec2> = (-12..=12).flat_map(|x| (-12..=12).map(move |y| vec2(x as f32, y as f32))).collect();
        spots.sort_by(|a, b| a.length_sq().total_cmp(&b.length_sq()));
        let step = vec2(GRID * 4.0, GRID * 2.0);
        spots.into_iter().map(|s| near + s * step).find(|p| !taken(*p)).unwrap_or(near)
    }

    // ---- Keeping up with the daemon ---------------------------------------------------------

    /// Light up wires whose rules matched since the last look.
    pub fn observe(&mut self, state: &State, time: f64) {
        for wire in self.graph.wires() {
            let mut active = false;
            for r in wire.rules.iter().filter(|r| !self.graph.staged.contains_key(&r.target)) {
                let counters = enforcement(state, &r.target).map(|e| &e.counters);
                let packets = counters.and_then(|c| c.get(&format!("rule-{}", r.index))).map_or(0, |c| c.packets);
                let before = self.packets.insert((r.target.clone(), r.index), packets);
                active |= before.is_some_and(|before| packets > before);
            }
            if active {
                self.flowing.insert(wire.link, time + 2.2);
            }
        }
        self.flowing.retain(|_, until| *until > time);
    }

    fn nodes(&self, state: &State, wires: &[Wire]) -> BTreeSet<Node> {
        let mut nodes: BTreeSet<Node> = state.containers.iter().map(|c| Node::container(&c.name)).collect();
        nodes.extend(self.graph.saved.apps.iter().map(|a| Node::Target(Target::App(a.id.clone()))));
        nodes.extend(wires.iter().flat_map(|w| [w.link.from.clone(), w.link.to.clone()]));
        nodes.extend(self.graph.saved.tunnels.iter().map(|t| Node::Peer(Peer::Tunnel { id: t.id.clone() })));
        nodes.extend(self.pos.keys().filter(|n| is_place(n) && !self.guests.contains(n)).cloned());
        // Most machines have adapters that nobody ever uses. One that was connected stays, so that it can be
        // seen to have lost its connection.
        let adapters = state.adapters.iter().map(|a| (a, Node::Adapter(a.interface.clone())));
        nodes.extend(adapters.filter(|(a, node)| a.connected || self.pos.contains_key(node)).map(|(_, node)| node));
        nodes
    }

    /// The wires of the firewall, as far as both ends are there.
    fn drawn(&self) -> &[Drawn] {
        self.layer.as_ref().filter(|_| self.firewall).map_or(&[], |l| &l.wires)
    }

    /// Let in the places that the firewall mentions, and see off those that it does not mention any more.
    fn welcome(&mut self, nodes: &mut BTreeSet<Node>) {
        let ends = self.drawn().iter().flat_map(|w| [w.link.from.clone(), w.link.to.clone()]);
        let guests: BTreeSet<Node> = ends.filter(|n| !nodes.contains(n)).collect();
        for gone in self.guests.difference(&guests).filter(|n| !nodes.contains(n)) {
            self.pos.remove(gone);
        }
        // One that got a wire of its own is there to stay now.
        self.moved |= self.guests.iter().any(|n| nodes.contains(n));
        nodes.extend(guests.iter().cloned());
        self.guests = guests;
    }

    pub fn is_guest(&self, node: &Node) -> bool {
        self.guests.contains(node)
    }

    fn card(&self, node: &Node, state: &State, t: &Theme) -> Card {
        let title = node.title(&self.graph.saved);
        let colored = |detail: String, color| Card { title: title.clone(), detail, color, blocked: 0, dim: color == t.muted };
        let plain = |detail: &str| Card { title: title.clone(), detail: detail.into(), color: t.muted, blocked: 0, dim: false };
        let target = match node {
            Node::Peer(Peer::Internet) => return plain("Any public address"),
            Node::Peer(Peer::Private) => return plain("LAN and containers"),
            Node::Peer(Peer::Host) => return plain("Local services"),
            Node::Peer(Peer::Any) => return plain("Every address"),
            Node::Peer(Peer::Domain { .. }) => return plain("Domain name"),
            Node::Peer(Peer::Tunnel { id }) => {
                let (text, color) = tunnel_status(state, id, t);
                return colored(text, color);
            }
            Node::Peer(Peer::Vpn { interface }) => {
                return match state.vpns.iter().find(|v| v.interface == *interface) {
                    Some(v) if v.kind == title => colored("Connected".into(), t.good),
                    Some(v) => colored(format!("{}, {}", v.kind, v.address), t.good),
                    None => colored("Not connected".into(), t.warning),
                };
            }
            Node::Peer(Peer::Device { name }) => {
                return match state.vpns.iter().flat_map(|v| v.devices.iter().map(move |d| (v, d))).find(|(_, d)| d.name == *name) {
                    Some((v, d)) if d.status == "Connected" => colored(format!("{} device", v.kind), t.good),
                    Some((_, d)) => colored(d.status.clone(), t.muted),
                    None => colored("Unknown to your VPNs".into(), t.warning),
                };
            }
            Node::Peer(_) => return plain("Address"),
            Node::Adapter(interface) => {
                let Some(a) = state.adapters.iter().find(|a| a.interface == *interface) else {
                    return colored("Not connected".into(), t.muted);
                };
                let detail = match main_address(a) {
                    _ if !a.connected => "Not connected".into(),
                    // Names such as "wlp4s0" do not tell what it is.
                    Some(ip) if a.name == a.interface && a.kind != "Other" => format!("{}, {ip}", a.kind),
                    Some(ip) => ip.into(),
                    None => "Connected, no address".into(),
                };
                let color = if a.connected { t.good } else { t.muted };
                return Card { title: a.name.clone(), ..colored(detail, color) };
            }
            Node::Target(target) => target,
        };
        let (exists, running) = match target {
            Target::Container(name) => {
                let c = state.containers.iter().find(|c| c.name == *name);
                (c.is_some_and(|c| !c.image.is_empty()), c.is_some_and(|c| c.running))
            }
            Target::App(id) => (true, state.apps.get(id).is_some_and(|a| a.processes > 0)),
        };
        let e = enforcement(state, target);
        let failed = e.is_some_and(|e| matches!(e.status, Status::Failed(_)));
        let (detail, color) = match () {
            _ if self.graph.staged.contains_key(target) => ("Not applied yet", t.accent),
            _ if !exists => ("Does not exist yet", t.muted),
            _ if failed => ("Not enforced", t.bad),
            _ if !running => (if matches!(target, Target::App(_)) { "Not running" } else { "Stopped" }, t.muted),
            _ if self.graph.policy(target).is_none() => ("Unrestricted", t.warning),
            _ => ("Fenced", t.good),
        };
        Card { title, detail: detail.into(), color, blocked: e.map_or(0, |e| e.blocked.len()), dim: !running }
    }

    // ---- Geometry ---------------------------------------------------------------------------

    pub fn middle(&self, area: Rect) -> Pos2 {
        self.to_world(area, area.center())
    }

    fn to_world(&self, area: Rect, p: Pos2) -> Pos2 {
        ((p - area.min - self.offset) / self.zoom).to_pos2()
    }

    fn to_screen(&self, area: Rect, p: Pos2) -> Pos2 {
        area.min + self.offset + p.to_vec2() * self.zoom
    }

    fn rect(&self, area: Rect, node: &Node) -> Option<Rect> {
        let p = self.shown.get(node).or(self.pos.get(node))?;
        Some(Rect::from_min_size(self.to_screen(area, *p), CARD_SIZE * self.zoom))
    }

    fn port(&self, area: Rect, node: &Node, side: Side) -> Option<Pos2> {
        let rect = self.rect(area, node)?;
        Some(if side == Side::In { rect.left_center() } else { rect.right_center() })
    }

    /// The line a wire follows, as points on the screen.
    fn path(&self, area: Rect, link: &Link) -> Option<Vec<Pos2>> {
        Some(self.curve(area, self.port(area, &link.from, Side::Out)?, self.port(area, &link.to, Side::In)?))
    }

    fn curve(&self, area: Rect, a: Pos2, b: Pos2) -> Vec<Pos2> {
        let z = self.zoom;
        let dx = b.x - a.x;
        if dx > 24.0 * z {
            return self.steer(area, a, b);
        }
        // A wire that runs back goes around the nodes in between, above or below them.
        let turn = 34.0 * z;
        let (left, right) = (b.x - turn, a.x + turn);
        let (mut top, mut bottom) = (a.y.min(b.y), a.y.max(b.y));
        for rect in self.pos.keys().filter_map(|n| self.rect(area, n)).filter(|r| r.right() > left && r.left() < right) {
            (top, bottom) = (top.min(rect.top()), bottom.max(rect.bottom()));
        }
        // Wires that end at different heights get lanes of their own.
        let gap = 30.0 * z + ((b.y - top) / CARD_SIZE.y * 4.0).rem_euclid(22.0 * z);
        let above = a.y + b.y - 2.0 * top <= 2.0 * bottom - a.y - b.y;
        let lane = if above { top - gap } else { bottom + gap };
        let corners = [a, pos2(right, a.y), pos2(right, lane), pos2(left, lane), pos2(left, b.y), b];
        rounded(&corners, 26.0 * z)
    }

    /// A wire that runs forward, led above or below the nodes in its way.
    fn steer(&self, area: Rect, a: Pos2, b: Pos2) -> Vec<Pos2> {
        let z = self.zoom;
        let carried = |n: &Node| matches!(&self.drag, Some(Drag::Nodes(group)) if group.iter().any(|(m, _)| m == n));
        // Wires do not jump out of the way of a card that is only passing by.
        let mut cards: Vec<Rect> = self.pos.keys().filter(|n| !carried(n)).filter_map(|n| self.rect(area, n)).collect();
        cards.retain(|r| !r.expand(2.0).contains(a) && !r.expand(2.0).contains(b));
        let all = cards.clone();
        let mut via = vec![a, b];
        loop {
            let bends = via.windows(2).flat_map(|s| {
                let reach = ((s[1].x - s[0].x) * 0.5).max(1.0);
                sample([s[0], s[0] + vec2(reach, 0.0), s[1] - vec2(reach, 0.0), s[1]], 32)
            });
            let path: Vec<Pos2> = bends.collect();
            let hit = path.iter().find_map(|p| cards.iter().position(|r| r.expand(5.0 * z).contains(*p)));
            let Some(i) = hit else { return path };
            // Every card is dealt with once, so this ends.
            let card = cards.swap_remove(i);
            let (left, right) = (card.left() - 6.0 * z, card.right() + 6.0 * z);
            let next = via.partition_point(|p| p.x < left);
            if via.get(next).is_none_or(|p| p.x <= right) || left - via[next - 1].x < 12.0 * z {
                continue;
            }
            // The side with the least climbing, all the way from one end to the other.
            let climb = |y: f32| (y - via[next - 1].y).abs() + (via[next].y - y).abs();
            // Wires that share a gap keep apart: those on their way up run above those going down.
            let lean = ((b.y - a.y) * 0.05).clamp(-7.0 * z, 7.0 * z);
            let mut ways = [card.top() - 16.0 * z + lean, card.bottom() + 16.0 * z + lean];
            ways.sort_by(|p, q| climb(*p).total_cmp(&climb(*q)));
            let free = |y: &f32| !all.iter().any(|r| r.expand(4.0 * z).contains(pos2(card.center().x, *y)));
            let y = ways.into_iter().find(free).unwrap_or(ways[0]);
            via.splice(next..next, [pos2(left, y), pos2(right, y)]);
        }
    }

    fn zoom_at(&mut self, area: Rect, at: Pos2, factor: f32) {
        let zoom = (self.zoom * factor).clamp(*ZOOM.start(), *ZOOM.end());
        let at = at - area.min;
        self.offset = at - (at - self.offset) * (zoom / self.zoom);
        self.zoom = zoom;
        self.goal = None;
    }

    fn fit_goal(&self, area: Rect, nodes: &BTreeSet<Node>) -> Option<(Vec2, f32)> {
        let rects = nodes.iter().filter_map(|n| self.pos.get(n)).map(|p| Rect::from_min_size(*p, CARD_SIZE));
        let bounds = rects.reduce(|a, b| a.union(b))?;
        let left = PALETTE_WIDTH + 72.0;
        let room = Rect::from_min_max(pos2(left, 32.0), pos2(area.width() - 64.0, area.height() - 72.0));
        let zoom = (room.width() / bounds.width()).min(room.height() / bounds.height()).clamp(*ZOOM.start(), 1.0);
        Some((room.center().to_vec2() - bounds.center().to_vec2() * zoom, zoom))
    }

    /// Like `path`. Keeps off a wire of ours between the same nodes.
    fn firewall_path(&self, area: Rect, link: &Link, wires: &[Wire]) -> Option<Vec<Pos2>> {
        let mut path = self.path(area, link)?;
        if wires.iter().any(|w| w.link == *link) {
            path.iter_mut().for_each(|p| p.y += 14.0 * self.zoom);
        }
        Some(path)
    }

    fn hit(&self, area: Rect, at: Pos2, nodes: &BTreeSet<Node>, wires: &[Wire]) -> Option<Hit> {
        let reach = (17.0 * self.zoom).max(12.0);
        for node in nodes {
            for side in [Side::Out, Side::In] {
                if has_port(node, side) && self.port(area, node, side).is_some_and(|p| p.distance(at) < reach) {
                    return Some(Hit::Port(node.clone(), side));
                }
            }
        }
        if let Some(node) = self.stacked(nodes).into_iter().rev().find(|n| self.rect(area, n).is_some_and(|r| r.contains(at))) {
            return Some(Hit::Node(node.clone()));
        }
        let near = |w: &&Wire| {
            let Some(path) = self.path(area, &w.link) else { return None };
            if at.distance(cut_button(&path)) < 11.0 {
                return Some((0.0, Hit::Cut(w.link.clone())));
            }
            let gap = path.windows(2).map(|s| distance_to_segment(at, s[0], s[1])).fold(f32::MAX, f32::min);
            let on_chip = at.distance(middle(&path)) < 18.0;
            (gap < 9.0 || on_chip).then(|| (gap, Hit::Wire(w.link.clone())))
        };
        let mut hits: Vec<(f32, Hit)> = wires.iter().filter_map(|w| near(&w)).collect();
        for drawn in self.drawn() {
            let Some(path) = self.firewall_path(area, &drawn.link, wires) else { continue };
            let gap = path.windows(2).map(|s| distance_to_segment(at, s[0], s[1])).fold(f32::MAX, f32::min);
            if gap < 9.0 || at.distance(middle(&path)) < 18.0 {
                hits.push((gap, Hit::Firewall(drawn.link.clone())));
            }
        }
        hits.sort_by(|a, b| a.0.total_cmp(&b.0));
        // The button only exists on the wire being pointed at.
        match hits.first() {
            Some((_, Hit::Cut(link))) if self.hot_wire(link) => Some(Hit::Cut(link.clone())),
            Some((_, Hit::Cut(_))) => hits.get(1).map(|h| h.1.clone()),
            other => other.map(|h| h.1.clone()),
        }
    }

    /// The nodes from back to front, with the selected ones on top.
    fn stacked<'a>(&self, nodes: &'a BTreeSet<Node>) -> Vec<&'a Node> {
        let mut order: Vec<&Node> = nodes.iter().collect();
        order.sort_by_key(|n| matches!(&self.selection, Selection::Nodes(s) if s.contains(*n)));
        order
    }

    /// Slide the map aside when the inspector would open on top of what was just selected.
    fn make_room(&mut self, area: Rect) {
        if self.drag.is_some() || self.selection == self.seen {
            return;
        }
        self.seen = self.selection.clone();
        let spot = match &self.selection {
            Selection::Nodes(nodes) if nodes.len() == 1 => nodes.first().and_then(|n| self.rect(area, n)).map(|r| r.right()),
            Selection::Wire(link) | Selection::Firewall(link) => self.rect(area, &link.to).map(|r| r.right()),
            _ => None,
        };
        let edge = area.right() - INSPECTOR_WIDTH - 48.0;
        if let Some(right) = spot.filter(|right| *right > edge) {
            self.goal = Some((self.offset - vec2(right - edge, 0.0), self.zoom));
        }
    }

    fn hot_wire(&self, link: &Link) -> bool {
        self.selection == Selection::Wire(link.clone())
    }

    /// Where a wire in hand would end: the node under the pointer, whether it fits, and its port.
    fn drop_target(&self, area: Rect, at: Pos2, from: &Node, side: Side, nodes: &BTreeSet<Node>) -> Option<(Link, Pos2)> {
        let other = if side == Side::Out { Side::In } else { Side::Out };
        let reach = 28.0 * self.zoom.max(0.6);
        let node = self.stacked(nodes).into_iter().rev().find(|n| *n != from && self.rect(area, n).is_some_and(|r| r.expand(reach).contains(at)))?;
        Some((link_between(from, side, node), self.port(area, node, other)?))
    }

    // ---- The canvas -------------------------------------------------------------------------

    pub fn show(&mut self, ui: &mut Ui, state: &State) -> Option<Ask> {
        let t = Theme::of(ui);
        let area = ui.available_rect_before_wrap();
        let response = ui.interact(area, ui.scope_id().with("canvas"), Sense::click_and_drag());
        ui.advance_cursor_after_rect(area);
        let (time, dt) = ui.input(|i| (i.time, i.stable_dt.min(0.05)));
        self.now = time;

        let wires = self.graph.wires();
        // For the arrangement it makes no difference whose wires they are.
        let mut all_wires = wires.clone();
        all_wires.extend(self.drawn().iter().map(|w| Wire { link: w.link.clone(), rules: vec![] }));
        let mut nodes = self.nodes(state, &wires);
        self.welcome(&mut nodes);
        self.place_new(&nodes, &all_wires);
        // Once more, because an empty map has just got its first places.
        let mut nodes = self.nodes(state, &wires);
        self.welcome(&mut nodes);

        let pointer = ui.input(|i| i.pointer.latest_pos());
        let over = response.contains_pointer();
        let hover = pointer.filter(|_| over && self.drag.is_none()).and_then(|p| self.hit(area, p, &nodes, &wires));
        self.gestures(ui, &response, area, &nodes, &wires, hover.as_ref());
        self.keys(ui, area, &nodes);
        self.make_room(area);
        self.animate(ui, area, &nodes, dt);

        let painter = ui.painter_at(area);
        self.paint_background(&painter, area, &t);
        let hovered_node = match &hover {
            Some(Hit::Node(n) | Hit::Port(n, _)) => Some(n.clone()),
            _ => None,
        };
        for wire in &wires {
            let pointed = matches!(&hover, Some(Hit::Wire(l) | Hit::Cut(l)) if *l == wire.link);
            let beside = hovered_node.as_ref().is_some_and(|n| wire.link.from == *n || wire.link.to == *n);
            self.paint_wire(&painter, area, wire, pointed, beside, &t);
        }
        for drawn in self.drawn() {
            let pointed = matches!(&hover, Some(Hit::Firewall(l)) if *l == drawn.link);
            self.paint_firewall(&painter, area, drawn, &wires, pointed, &t);
        }
        for wire in &wires {
            self.paint_label(&painter, area, wire, &t);
        }
        for drawn in self.drawn() {
            let Some(path) = self.firewall_path(area, &drawn.link, &wires) else { continue };
            self.paint_chip(&painter, middle(&path), drawn.label(), drawn.color(&t), &t);
        }
        let mut held = None;
        if let (Some(Drag::Wire(from, side)), Some(at)) = (&self.drag, pointer) {
            held = Some((from.clone(), *side, at));
        }
        for node in self.stacked(&nodes) {
            let hovered = hovered_node.as_ref() == Some(node);
            let fits = held.as_ref().map(|(from, side, _)| {
                from == node || self.graph.can_connect(&link_between(from, *side, node)).is_ok()
            });
            self.paint_node(ui, &painter, area, node, &self.card(node, state, &t), hovered, fits, &all_wires, &t);
        }
        if let Some((from, side, at)) = held {
            self.paint_held_wire(ui, &painter, area, &from, side, at, &nodes, &t);
        }
        if let (Some(Drag::Select(start)), Some(at)) = (&self.drag, pointer) {
            let rect = Rect::from_two_pos(self.to_screen(area, *start), at);
            let stroke = Stroke::new(1.0, t.accent);
            painter.rect(rect, CornerRadius::same(4), t.accent.gamma_multiply(0.1), stroke, StrokeKind::Inside);
        }
        if state.containers.is_empty() && self.graph.saved.apps.is_empty() {
            let text = if self.containers_only {
                "There are no containers yet. They show up here once they are created."
            } else {
                "No containers are running. Drag an application onto the map to start."
            };
            painter.text(area.center_top() + vec2(0.0, 48.0), Align2::CENTER_CENTER, text, regular(14.0), t.muted);
        }

        self.cursor(ui, hover.as_ref(), over);
        let mut ask = self.palette(ui, area, &t);
        ask = self.controls(ui, area, &nodes, &all_wires, &t).or(ask);
        self.toast(ui, area, &t);
        ask = self.picker(ui, area, &nodes, &t).or(ask);
        ask
    }

    fn place_new(&mut self, nodes: &BTreeSet<Node>, wires: &[Wire]) {
        if self.pos.is_empty() {
            // The places most people will want to connect to.
            let mut all = nodes.clone();
            all.extend([Peer::Internet, Peer::Private].map(Node::Peer));
            self.tidy(&all, wires);
        }
        self.seat_guests();
        for node in nodes {
            if self.pos.contains_key(node) {
                continue;
            }
            let link = wires.iter().find(|w| w.link.to == *node || w.link.from == *node).map(|w| &w.link);
            let step = vec2(CARD_SIZE.x + 120.0, 0.0);
            let near = match link {
                Some(l) if l.to == *node => self.pos.get(&l.from).map(|p| *p + step),
                Some(l) => self.pos.get(&l.to).map(|p| *p - step),
                None => None,
            };
            // Newcomers without a wire queue up below the first column.
            let below = || {
                let left = self.pos.values().map(|p| p.x).fold(f32::MAX, f32::min);
                let bottom = self.pos.values().filter(|p| p.x < left + 1.0).map(|p| p.y).fold(f32::MIN, f32::max);
                pos2(left, bottom + GRID * 4.0)
            };
            self.add_node(node.clone(), near.unwrap_or_else(below));
        }
    }

    /// Guests go to the left of the map: first those that connect to the machine, then the machine itself.
    fn seat_guests(&mut self) {
        let settled = self.arrangement();
        let left = settled.values().map(|p| p.x).fold(f32::MAX, f32::min);
        let top = settled.values().map(|p| p.y).fold(f32::MAX, f32::min);
        if settled.is_empty() || self.guests.iter().all(|n| self.pos.contains_key(n)) {
            return;
        }
        let step = vec2(CARD_SIZE.x + 120.0, 0.0);
        let host = Node::Peer(Peer::Host);
        let middle = self.pos.get(&host).copied().unwrap_or(pos2(left, top) - step);
        let sources: BTreeSet<Node> = self.drawn().iter().map(|w| w.link.from.clone()).collect();
        for node in self.guests.clone() {
            let near = match () {
                _ if node == host => middle,
                _ if sources.contains(&node) => middle - step,
                _ => middle + step - vec2(0.0, GRID * 4.0),
            };
            self.add_node(node, near);
        }
    }

    fn gestures(
        &mut self,
        ui: &Ui,
        response: &egui::Response,
        area: Rect,
        nodes: &BTreeSet<Node>,
        wires: &[Wire],
        hover: Option<&Hit>,
    ) {
        let (press, at, modifiers) = ui.input(|i| (i.pointer.press_origin(), i.pointer.latest_pos(), i.modifiers));
        if response.contains_pointer() {
            let (scroll, zoom) = ui.input(|i| (i.smooth_scroll_delta(), i.zoom_delta()));
            if let (true, Some(at)) = (zoom != 1.0, at) {
                self.zoom_at(area, at, zoom);
            } else if scroll != Vec2::ZERO {
                self.offset += scroll;
                self.goal = None;
            }
        }

        if response.drag_started() {
            let origin = press.or(at).unwrap_or_default();
            let primary = ui.input(|i| i.pointer.primary_down());
            let hit = self.hit(area, origin, nodes, wires).filter(|_| primary);
            self.drag = Some(match hit {
                Some(Hit::Port(node, side)) => Drag::Wire(node, side),
                Some(Hit::Node(node)) => {
                    let group = match &self.selection {
                        Selection::Nodes(s) if s.contains(&node) => s.clone(),
                        _ => [node.clone()].into(),
                    };
                    self.selection = Selection::Nodes(group.clone());
                    self.checkpoint("");
                    self.goal = None;
                    let origin = self.to_world(area, origin);
                    Drag::Nodes(group.into_iter().filter_map(|n| Some((n.clone(), *self.pos.get(&n)? - origin))).collect())
                }
                _ if primary && modifiers.shift => Drag::Select(self.to_world(area, origin)),
                _ => Drag::Pan,
            });
        }

        let world = at.map(|p| self.to_world(area, p));
        match (&self.drag, world) {
            (Some(Drag::Pan), _) if response.dragged() => {
                self.offset += response.drag_delta();
                self.goal = None;
            }
            (Some(Drag::Nodes(group)), Some(world)) => {
                for (node, grip) in group.clone() {
                    self.pos.insert(node.clone(), world + grip);
                    self.shown.insert(node, world + grip);
                }
            }
            (Some(Drag::Select(start)), Some(world)) => {
                let area = Rect::from_two_pos(*start, world);
                let inside = |n: &&Node| self.pos.get(n).is_some_and(|p| area.intersects(Rect::from_min_size(*p, CARD_SIZE)));
                let chosen: BTreeSet<Node> = nodes.iter().filter(inside).cloned().collect();
                self.selection = if chosen.is_empty() { Selection::None } else { Selection::Nodes(chosen) };
            }
            _ => {}
        }

        if response.drag_stopped() {
            match self.drag.take() {
                Some(Drag::Nodes(group)) => {
                    for (node, _) in group {
                        // The card glides from where it was let go to the grid.
                        if let Some(p) = self.pos.get_mut(&node) {
                            *p = snap(*p);
                        }
                    }
                    self.moved = true;
                }
                Some(Drag::Wire(from, side)) => {
                    let at = at.unwrap_or_default();
                    match self.drop_target(area, at, &from, side, nodes) {
                        Some((link, _)) => match self.graph.can_connect(&link) {
                            Ok(()) => self.connect(link, Protocol::Any, ""),
                            Err(why) => self.say(why),
                        },
                        None if area.contains(at) => self.open_picker(at, Some((from, side)), PICK_ANY),
                        None => {}
                    }
                }
                _ => {}
            }
        }

        if response.clicked() {
            match hover {
                Some(Hit::Cut(link)) => self.disconnect(link),
                Some(Hit::Wire(link)) => self.selection = Selection::Wire(link.clone()),
                Some(Hit::Firewall(link)) => self.selection = Selection::Firewall(link.clone()),
                Some(Hit::Node(node) | Hit::Port(node, _)) => match &mut self.selection {
                    Selection::Nodes(chosen) if modifiers.shift => {
                        if !chosen.remove(node) {
                            chosen.insert(node.clone());
                        }
                    }
                    _ => self.select(node.clone()),
                },
                None => self.selection = Selection::None,
            }
        }
        if (response.double_clicked() || response.secondary_clicked()) && hover.is_none() {
            self.open_picker(at.unwrap_or_default(), None, PICK_ANY);
        }
    }

    fn keys(&mut self, ui: &Ui, area: Rect, nodes: &BTreeSet<Node>) {
        // Keys belong to a text field or dialog while one is in use.
        if ui.memory(|m| m.focused().is_some() || m.top_modal_layer().is_some()) || self.picker.is_some() {
            return;
        }
        let pressed = |modifiers, key| ui.input_mut(|i| i.consume_key(modifiers, key));
        if pressed(Modifiers::COMMAND | Modifiers::SHIFT, Key::Z) || pressed(Modifiers::COMMAND, Key::Y) {
            self.step(false);
        }
        if pressed(Modifiers::COMMAND, Key::Z) {
            self.step(true);
        }
        if pressed(Modifiers::COMMAND, Key::A) {
            self.selection = Selection::Nodes(nodes.clone());
        }
        if pressed(Modifiers::NONE, Key::Delete) || pressed(Modifiers::NONE, Key::Backspace) {
            self.remove_selected();
        }
        if pressed(Modifiers::NONE, Key::Escape) {
            self.selection = Selection::None;
            self.drag = None;
        }
        if pressed(Modifiers::NONE, Key::Num1) {
            self.goal = self.fit_goal(area, nodes);
        }
    }

    fn animate(&mut self, ui: &Ui, area: Rect, nodes: &BTreeSet<Node>, dt: f32) {
        if std::mem::take(&mut self.fit) {
            let first = self.shown.is_empty();
            self.goal = self.fit_goal(area, nodes);
            if let (true, Some((offset, zoom))) = (first, self.goal.take_if(|_| first)) {
                (self.offset, self.zoom) = (offset, zoom);
            }
        }
        let ease = 1.0 - (-14.0 * dt).exp();
        let mut busy = !self.flowing.is_empty() || self.drag.is_some();
        if let Some((offset, zoom)) = self.goal {
            self.offset += (offset - self.offset) * ease;
            self.zoom += (zoom - self.zoom) * ease;
            busy = true;
            if (offset - self.offset).length() < 0.5 && (zoom - self.zoom).abs() < 0.002 {
                (self.offset, self.zoom) = (offset, zoom);
                self.goal = None;
            }
        }
        for node in nodes {
            let Some(goal) = self.pos.get(node).copied() else { continue };
            self.born.entry(node.clone()).or_insert(self.now);
            let shown = self.shown.entry(node.clone()).or_insert(goal);
            if shown.distance(goal) < 0.3 {
                *shown = goal;
            } else {
                *shown += (goal - *shown) * ease;
                busy = true;
            }
        }
        self.shown.retain(|n, _| nodes.contains(n));
        self.born.retain(|n, _| nodes.contains(n));
        busy |= self.born.values().any(|at| self.now - at < 0.3);
        if busy {
            ui.ctx().request_repaint();
        }
    }

    fn cursor(&self, ui: &Ui, hover: Option<&Hit>, over: bool) {
        let icon = match (&self.drag, hover) {
            (Some(Drag::Pan | Drag::Nodes(_) | Drag::Palette(_)), _) => CursorIcon::Grabbing,
            (Some(Drag::Wire(..) | Drag::Select(_)), _) | (None, Some(Hit::Port(..))) => CursorIcon::Crosshair,
            (None, Some(Hit::Node(_))) => CursorIcon::Grab,
            (None, Some(Hit::Wire(_) | Hit::Cut(_) | Hit::Firewall(_))) => CursorIcon::PointingHand,
            (None, None) => return,
        };
        if over || self.drag.is_some() {
            ui.ctx().set_cursor_icon(icon);
        }
    }

    // ---- Painting ---------------------------------------------------------------------------

    fn font(&self, size: f32) -> f32 {
        // Half steps keep the glyph cache small while zooming.
        (size * self.zoom * 2.0).round().max(8.0) / 2.0
    }

    fn paint_background(&self, painter: &Painter, area: Rect, t: &Theme) {
        painter.rect_filled(area, 0, t.canvas);
        let mut step = GRID * self.zoom;
        while step < 16.0 {
            step *= 2.0;
        }
        let size = (1.1 * self.zoom).clamp(0.8, 1.6);
        let start = vec2(self.offset.x.rem_euclid(step), self.offset.y.rem_euclid(step));
        for column in 0..=(area.width() / step) as usize {
            for row in 0..=(area.height() / step) as usize {
                let at = area.min + start + vec2(column as f32, row as f32) * step;
                painter.circle_filled(at, size, t.dots);
            }
        }
    }

    fn wire_color(&self, wire: &Wire, t: &Theme) -> Color32 {
        let active: Vec<_> = wire.rules.iter().filter_map(|r| self.graph.rule(r)).filter(|r| r.enabled).collect();
        match () {
            _ if active.is_empty() => t.muted,
            _ if active.iter().all(|r| r.action == Action::Deny) => t.bad,
            _ if active.iter().any(|r| r.action == Action::Deny) || self.graph.obstacle(wire).is_some() => t.warning,
            _ => t.good,
        }
    }

    fn paint_wire(&self, painter: &Painter, area: Rect, wire: &Wire, pointed: bool, beside: bool, t: &Theme) {
        let Some(path) = self.path(area, &wire.link) else { return };
        let color = self.wire_color(wire, t);
        let idle = !wire.rules.iter().filter_map(|r| self.graph.rule(r)).any(|r| r.enabled);
        let selected = self.hot_wire(&wire.link);
        let points = path.clone();
        let width = (2.0 * self.zoom).clamp(1.2, 3.0);
        if selected || pointed {
            painter.add(Shape::line(points.clone(), Stroke::new(width + 7.0, color.gamma_multiply(0.22))));
        }
        let strength = if selected || pointed || beside { 1.0 } else { 0.72 };
        let line = Stroke::new(width + if selected { 0.6 } else { 0.0 }, color.gamma_multiply(strength));
        if wire.rules.iter().any(|r| self.graph.is_new(r)) || idle {
            painter.extend(Shape::dashed_line(&points, line, 8.0 * self.zoom, 6.0 * self.zoom));
        } else {
            painter.add(Shape::line(points, line));
        }

        if let Some(until) = self.flowing.get(&wire.link) {
            let fade = ((until - self.now) as f32 * 2.0).clamp(0.0, 1.0);
            let length = length(&path);
            let count = (length / (90.0 * self.zoom)).ceil().clamp(2.0, 24.0) as i32;
            for i in 0..count {
                let k = ((self.now * 130.0) as f32 * self.zoom / length + i as f32 / count as f32).rem_euclid(1.0);
                let alpha = fade * (k * std::f32::consts::PI).sin().powf(0.4);
                let at = along(&path, k);
                painter.circle_filled(at, 7.0 * self.zoom, color.gamma_multiply(0.2 * alpha));
                painter.circle_filled(at, 3.2 * self.zoom, color.lerp_to_gamma(t.text, 0.4).gamma_multiply(alpha));
            }
        }

    }

    /// Dotted, because no one drew it and no one can take it away here.
    fn paint_firewall(&self, painter: &Painter, area: Rect, drawn: &Drawn, wires: &[Wire], pointed: bool, t: &Theme) {
        let Some(path) = self.firewall_path(area, &drawn.link, wires) else { return };
        let color = drawn.color(t);
        let hot = pointed || self.selection == Selection::Firewall(drawn.link.clone());
        let width = (2.0 * self.zoom).clamp(1.2, 3.0);
        if hot {
            painter.add(Shape::line(path.clone(), Stroke::new(width + 7.0, color.gamma_multiply(0.22))));
        }
        let color = color.gamma_multiply(if hot { 1.0 } else { 0.72 });
        painter.extend(Shape::dotted_line(&path, color, (6.0 * self.zoom).max(3.5), width * 0.75));
    }

    /// What a wire carries, drawn after all wires so that none runs across it.
    fn paint_label(&self, painter: &Painter, area: Rect, wire: &Wire, t: &Theme) {
        let Some(path) = self.path(area, &wire.link) else { return };
        let rules: Vec<_> = wire.rules.iter().filter_map(|r| self.graph.rule(r)).collect();
        let color = self.wire_color(wire, t);
        let mid = middle(&path);
        let label = wire_label(&rules);
        self.paint_chip(painter, mid, label, color, t);
        if self.hot_wire(&wire.link) {
            let at = cut_button(&path);
            painter.circle(at, 10.0, t.bad, Stroke::new(2.0, t.canvas));
            let cross = Stroke::new(1.6, t.canvas);
            for (x, y) in [(3.3, 3.3), (3.3, -3.3)] {
                painter.line_segment([at - vec2(x, y), at + vec2(x, y)], cross);
            }
        }
    }

    fn paint_chip(&self, painter: &Painter, at: Pos2, label: String, color: Color32, t: &Theme) {
        if label.is_empty() || self.zoom <= 0.45 {
            return;
        }
        let galley = painter.layout_no_wrap(label, semibold(self.font(11.0)), color);
        let chip = Rect::from_center_size(at, galley.size() + vec2(14.0, 7.0) * self.zoom);
        let round = CornerRadius::same((chip.height() / 2.0) as u8);
        painter.rect(chip, round, t.card, Stroke::new(1.0, color.gamma_multiply(0.55)), StrokeKind::Inside);
        painter.galley(chip.center() - galley.size() / 2.0, galley, color);
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_node(
        &self,
        ui: &Ui,
        painter: &Painter,
        area: Rect,
        node: &Node,
        card: &Card,
        hovered: bool,
        fits: Option<bool>,
        wires: &[Wire],
        t: &Theme,
    ) {
        let Some(rect) = self.rect(area, node) else { return };
        if !area.expand(40.0).intersects(rect) {
            return;
        }
        let z = self.zoom;
        let carried = matches!(&self.drag, Some(Drag::Nodes(group)) if group.iter().any(|(n, _)| n == node));
        let id = egui::Id::unique(("node", node));
        let lift = ui.ctx().animate_bool_with_time(id, hovered || carried, 0.14) * if carried { 1.6 } else { 1.0 };
        let age = ((self.now - self.born.get(node).copied().unwrap_or(0.0)) / 0.22).clamp(0.0, 1.0) as f32;
        let grown = 1.0 - (1.0 - age).powi(3);
        let rect = Rect::from_center_size(rect.center(), rect.size() * (0.85 + 0.15 * grown));
        let opacity = grown * if fits == Some(false) { 0.35 } else { 1.0 };
        let mut painter = painter.clone();
        painter.multiply_opacity(opacity);

        let round = CornerRadius::same((14.0 * z) as u8);
        painter.add(t.shadow(lift).as_shape(rect, round));
        let selected = matches!(&self.selection, Selection::Nodes(s) if s.contains(node));
        let border = match () {
            _ if selected => Stroke::new(2.0, t.accent),
            _ => Stroke::new(1.0, t.border.lerp_to_gamma(t.muted, lift.min(1.0))),
        };
        if selected {
            painter.rect_filled(rect.expand(4.0), CornerRadius::same((17.0 * z) as u8), t.accent.gamma_multiply(0.18));
        }
        painter.rect(rect, round, t.card, border, StrokeKind::Inside);

        let tint = if card.dim { t.muted } else { t.tint(node) };
        let tile = Rect::from_center_size(rect.left_center() + vec2(36.0 * z, 0.0), Vec2::splat(40.0 * z));
        painter.rect_filled(tile, CornerRadius::same((10.0 * z) as u8), tint.gamma_multiply(0.16));
        icon(&painter, node, tile.center(), 23.0 * z, tint);

        let left = rect.left_center() + vec2(66.0 * z, 0.0);
        let room = rect.right() - left.x - 16.0 * z;
        let color = if card.dim { t.text.gamma_multiply(0.75) } else { t.text };
        line_text(&painter, left - vec2(0.0, 9.5 * z), &card.title, semibold(self.font(13.5)), color, room);
        let mut detail = left + vec2(0.0, 10.5 * z);
        let has_status = matches!(node, Node::Target(_) | Node::Adapter(_) | Node::Peer(Peer::Tunnel { .. } | Peer::Vpn { .. } | Peer::Device { .. }));
        if has_status {
            painter.circle_filled(detail + vec2(3.5 * z, 0.0), 3.5 * z, card.color);
            detail.x += 12.0 * z;
        }
        let color = if card.color == t.good { t.muted } else { card.color };
        line_text(&painter, detail, &card.detail, regular(self.font(11.5)), color, rect.right() - detail.x - 14.0 * z);

        for side in [Side::In, Side::Out] {
            if !has_port(node, side) {
                continue;
            }
            let used = wires.iter().any(|w| if side == Side::In { w.link.to == *node } else { w.link.from == *node });
            let wanted = match &self.drag {
                Some(Drag::Wire(from, held)) => from != node && *held != side && fits == Some(true),
                _ => hovered,
            };
            let at = if side == Side::In { rect.left_center() } else { rect.right_center() };
            let grow = ui.ctx().animate_bool_with_time(id.with(side == Side::In), wanted, 0.12);
            let radius = (5.0 + 2.5 * grow) * z;
            let fill = if wanted { t.accent } else if used { t.muted } else { t.card };
            let ring = if wanted { t.accent } else { t.muted };
            painter.circle(at, radius + 2.0 * z, t.canvas, Stroke::NONE);
            painter.circle(at, radius, fill, Stroke::new(1.6 * z, ring));
        }

        if card.blocked > 0 {
            let text = painter.layout_no_wrap(format!("{} blocked", card.blocked), semibold(self.font(10.5)), t.canvas);
            let size = text.size() + vec2(13.0, 6.0) * z;
            let badge = Rect::from_center_size(rect.right_top() - vec2(size.x / 2.0 - 6.0 * z, 0.0), size);
            let round = CornerRadius::same((size.y / 2.0) as u8);
            painter.rect(badge, round, t.bad, Stroke::new(2.0, t.canvas), StrokeKind::Outside);
            painter.galley(badge.center() - text.size() / 2.0, text, t.canvas);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_held_wire(
        &self,
        ui: &Ui,
        painter: &Painter,
        area: Rect,
        from: &Node,
        side: Side,
        at: Pos2,
        nodes: &BTreeSet<Node>,
        t: &Theme,
    ) {
        let Some(start) = self.port(area, from, side) else { return };
        let target = self.drop_target(area, at, from, side, nodes);
        let verdict = target.as_ref().map(|(link, _)| self.graph.can_connect(link));
        let (end, color) = match (&target, &verdict) {
            (Some((_, port)), Some(Ok(()))) => (*port, t.accent),
            (Some(_), _) => (at, t.bad),
            _ => (at, t.accent),
        };
        let path = if side == Side::Out { self.curve(area, start, end) } else { self.curve(area, end, start) };
        let points = path;
        painter.add(Shape::line(points.clone(), Stroke::new(9.0 * self.zoom, color.gamma_multiply(0.2))));
        painter.add(Shape::line(points, Stroke::new(2.4 * self.zoom, color)));
        painter.circle(end, 6.5 * self.zoom, color, Stroke::new(2.0, t.canvas));
        let text = match verdict {
            Some(Err(why)) => why,
            Some(Ok(())) => return,
            None => "Drop on a node, or anywhere to choose",
        };
        let layer = egui::LayerId::new(Order::Tooltip, egui::Id::unique("held wire"));
        let painter = ui.ctx().layer_painter(layer);
        let galley = painter.layout_no_wrap(text.into(), regular(12.5), t.text);
        let rect = Rect::from_min_size(at + vec2(16.0, 14.0), galley.size() + vec2(18.0, 11.0));
        painter.rect(rect, CornerRadius::same(7), t.raised, Stroke::new(1.0, t.border), StrokeKind::Inside);
        painter.galley(rect.min + vec2(9.0, 5.5), galley, t.text);
    }

    // ---- Things floating above the canvas ---------------------------------------------------

    fn palette(&mut self, ui: &Ui, area: Rect, t: &Theme) -> Option<Ask> {
        let mut items: Vec<(&str, &str, Item, Node)> = vec![
            ("Internet", "Any public address", Item::Peer(Peer::Internet), Node::Peer(Peer::Internet)),
            ("Domain name", "Such as api.example.com", Item::Domain, Node::Peer(Peer::Domain { name: String::new() })),
            ("Address or range", "Such as 10.0.0.0/8", Item::Address, Node::Peer(Peer::Cidr { cidr: Default::default() })),
            ("Private networks", "Your LAN and containers", Item::Peer(Peer::Private), Node::Peer(Peer::Private)),
            ("This machine", "Services on the machine itself", Item::Peer(Peer::Host), Node::Peer(Peer::Host)),
            ("Anywhere", "Every address", Item::Peer(Peer::Any), Node::Peer(Peer::Any)),
            ("VPN", "NetBird, or another VPN on this machine", Item::Vpn, Node::Peer(Peer::Vpn { interface: String::new() })),
            ("WireGuard tunnel", "Add one from its .conf file", Item::Tunnel, Node::Peer(Peer::Tunnel { id: String::new() })),
            ("Application", "Run it behind a fence", Item::App, Node::Target(Target::App(String::new()))),
        ];
        items.retain(|(_, _, item, _)| !(self.containers_only && matches!(item, Item::App | Item::Vpn)));
        let mut clicked = None;
        egui::Area::new(egui::Id::unique("palette")).order(Order::Middle).fixed_pos(area.min + vec2(16.0, 16.0)).show(ui.ctx(), |ui| {
            floating(t).show(ui, |ui| {
                ui.set_width(PALETTE_WIDTH - 20.0);
                ui.spacing_mut().item_spacing.y = 3.0;
                ui.label(RichText::new("Drag onto the map").font(semibold(12.5)).color(t.muted));
                ui.add_space(3.0);
                for (title, detail, item, node) in &items {
                    let (rect, response) =
                        ui.allocate_exact_size(vec2(ui.available_width(), 38.0), Sense::click_and_drag());
                    let response = response.on_hover_text(*detail).on_hover_cursor(CursorIcon::Grab);
                    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, *title));
                    if response.hovered() {
                        ui.painter().rect_filled(rect, CornerRadius::same(8), t.raised);
                    }
                    let tile = Rect::from_center_size(rect.left_center() + vec2(19.0, 0.0), Vec2::splat(28.0));
                    ui.painter().rect_filled(tile, CornerRadius::same(7), t.tint(node).gamma_multiply(0.16));
                    icon(ui.painter(), node, tile.center(), 16.0, t.tint(node));
                    let at = rect.left_center() + vec2(43.0, 0.0);
                    line_text(ui.painter(), at, title, regular(13.0), t.text, rect.right() - at.x);
                    if response.drag_started() {
                        self.drag = Some(Drag::Palette(item.clone()));
                    }
                    if response.clicked() {
                        clicked = Some(item.clone());
                    }
                }
            });
        });
        if let Some(item) = clicked {
            return self.place_item(item, area, area.center());
        }

        let Some(Drag::Palette(item)) = self.drag.clone() else { return None };
        let at = ui.input(|i| i.pointer.latest_pos())?;
        let (title, detail, _, node) = items.iter().find(|i| i.2 == item)?;
        let layer = egui::LayerId::new(Order::Tooltip, egui::Id::unique("carried item"));
        let painter = ui.ctx().layer_painter(layer);
        let z = self.zoom;
        let rect = Rect::from_center_size(at, CARD_SIZE * z);
        let round = CornerRadius::same((14.0 * z) as u8);
        painter.add(t.shadow(1.6).as_shape(rect, round));
        painter.rect(rect, round, t.card, Stroke::new(2.0, t.accent), StrokeKind::Inside);
        let tile = Rect::from_center_size(rect.left_center() + vec2(36.0 * z, 0.0), Vec2::splat(40.0 * z));
        painter.rect_filled(tile, CornerRadius::same((10.0 * z) as u8), t.tint(node).gamma_multiply(0.16));
        icon(&painter, node, tile.center(), 23.0 * z, t.tint(node));
        let left = rect.left_center() + vec2(66.0 * z, 0.0);
        line_text(&painter, left - vec2(0.0, 9.5 * z), title, semibold(self.font(13.5)), t.text, 140.0 * z);
        line_text(&painter, left + vec2(0.0, 10.5 * z), detail, regular(self.font(11.5)), t.muted, 140.0 * z);

        if ui.input(|i| i.pointer.any_released()) {
            self.drag = None;
            let palette = Rect::from_min_size(area.min, vec2(PALETTE_WIDTH + 24.0, 440.0));
            if area.contains(at) && !palette.contains(at) {
                return self.place_item(item, area, at);
            }
        }
        None
    }

    fn place_item(&mut self, item: Item, area: Rect, at: Pos2) -> Option<Ask> {
        let world = self.to_world(area, at) - CARD_SIZE / 2.0;
        match item {
            Item::Peer(peer) => {
                let node = Node::Peer(peer);
                self.checkpoint("");
                // There is only one of each, so an existing node moves here.
                self.pos.remove(&node);
                self.guests.remove(&node);
                self.add_node(node.clone(), world);
                self.select(node);
            }
            Item::Domain => self.open_picker(at, None, "Type a domain name"),
            Item::Address => self.open_picker(at, None, "Type an address or range"),
            Item::Vpn => self.open_picker(at, None, PICK_VPN),
            Item::Tunnel => return Some(Ask::NewTunnel(world)),
            Item::App => return Some(Ask::NewApp(world)),
        }
        None
    }

    fn open_picker(&mut self, at: Pos2, pending: Option<(Node, Side)>, hint: &'static str) {
        self.toast = None;
        self.picker = Some(Picker { at, pending, query: String::new(), hint, opened: false });
    }

    fn picker(&mut self, ui: &Ui, area: Rect, nodes: &BTreeSet<Node>, t: &Theme) -> Option<Ask> {
        let mut picker = self.picker.take()?;
        let just_opened = !std::mem::replace(&mut picker.opened, true);
        let choices = self.choices(&picker, nodes);
        let mut chosen = None;
        let shown = egui::Area::new(egui::Id::unique("picker"))
            .order(Order::Foreground)
            // Placed for its full height, so that it stays put while the list gets shorter.
            .fixed_pos(pos2(picker.at.x + 6.0, (picker.at.y - 18.0).min(area.bottom() - 340.0)))
            .constrain_to(area.shrink(8.0))
            .show(ui.ctx(), |ui| {
                floating(t).show(ui, |ui| {
                    ui.set_width(264.0);
                    let search = egui::TextEdit::singleline(&mut picker.query).hint_text(picker.hint);
                    let search = ui.add_sized([264.0, 32.0], search.margin(Margin::symmetric(10, 7)));
                    if just_opened {
                        search.request_focus();
                    }
                    let enter = ui.input(|i| i.key_pressed(Key::Enter));
                    ui.add_space(2.0);
                    egui::ScrollArea::vertical().max_height(268.0).show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        for (i, (node, title, detail)) in choices.iter().enumerate() {
                            let (rect, response) =
                                ui.allocate_exact_size(vec2(ui.available_width(), 42.0), Sense::click());
                            // Enter takes the first entry, so show which one that is.
                            if response.hovered() || (i == 0 && !picker.query.is_empty()) {
                                ui.painter().rect_filled(rect, CornerRadius::same(8), t.raised);
                            }
                            icon(ui.painter(), node, rect.left_center() + vec2(20.0, 0.0), 19.0, t.tint(node));
                            let at = rect.left_center() + vec2(42.0, 0.0);
                            let width = rect.right() - at.x - 6.0;
                            line_text(ui.painter(), at - vec2(0.0, 8.0), title, regular(13.0), t.text, width);
                            line_text(ui.painter(), at + vec2(0.0, 9.0), detail, regular(11.0), t.muted, width);
                            if response.clicked() || (enter && i == 0) {
                                chosen = Some(node.clone());
                            }
                        }
                        if choices.is_empty() && picker.hint == PICK_VPN {
                            let help = "No VPN found. NetBird, Tailscale and WireGuard networks show up here while \
                                        they are connected on this machine.";
                            ui.label(RichText::new(help).color(t.muted));
                        } else if choices.is_empty() {
                            let help = "Type a full domain such as api.example.com, or an address such as 10.0.0.0/8.";
                            ui.label(RichText::new(help).color(t.muted));
                        }
                    });
                });
            });
        if let Some(node) = chosen {
            let world = self.to_world(area, picker.at) - vec2(0.0, CARD_SIZE.y / 2.0);
            if node == Node::Target(Target::App(String::new())) {
                return Some(Ask::NewApp(world));
            }
            if node == Node::Peer(Peer::Tunnel { id: String::new() }) {
                return Some(Ask::NewTunnel(world));
            }
            match picker.pending {
                Some((from, side)) => {
                    let world = if side == Side::In { world - vec2(CARD_SIZE.x, 0.0) } else { world };
                    let link = link_between(&from, side, &node);
                    self.connect(link, Protocol::Any, "");
                    self.add_node(node, world);
                }
                None => {
                    self.checkpoint("");
                    self.guests.remove(&node);
                    self.add_node(node.clone(), world - vec2(CARD_SIZE.x / 2.0, 0.0));
                    self.select(node);
                }
            }
            return None;
        }
        let elsewhere = !just_opened
            && ui.input(|i| i.pointer.any_pressed() && i.pointer.latest_pos().is_some_and(|p| !shown.response.rect.contains(p)));
        if !elsewhere && !ui.input(|i| i.key_pressed(Key::Escape)) {
            self.picker = Some(picker);
        }
        None
    }

    fn choices(&self, picker: &Picker, nodes: &BTreeSet<Node>) -> Vec<(Node, String, String)> {
        let query = picker.query.trim().to_lowercase();
        let mut all: Vec<(Node, String, String)> = vec![];
        if picker.hint != PICK_VPN && valid_domain(&query) {
            all.push((Node::Peer(Peer::Domain { name: query.clone() }), query.clone(), "Domain name".into()));
        }
        let address = query.parse::<std::net::IpAddr>().ok().map(Into::into).or_else(|| query.parse().ok());
        if let Some(cidr) = address {
            let node = Node::Peer(Peer::Cidr { cidr });
            all.push((node.clone(), node.title(&self.graph.saved), "Address".into()));
        }
        let typed = all.len();
        let mut known: BTreeSet<Node> = [Peer::Internet, Peer::Private, Peer::Host, Peer::Any].map(Node::Peer).into();
        let vpns = self.vpns.iter().flat_map(|v| {
            let network = Node::Peer(Peer::Vpn { interface: v.interface.clone() });
            let devices = v.devices.iter().map(move |d| (Node::Peer(Peer::Device { name: d.name.clone() }), v.kind.clone()));
            [(network, v.kind.clone())].into_iter().chain(devices)
        });
        let vpns: BTreeMap<Node, String> = vpns.collect();
        if picker.pending.is_some() {
            known.extend(nodes.iter().chain(vpns.keys()).cloned());
        } else if picker.hint == PICK_ANY {
            known.extend(vpns.keys().cloned());
            known.insert(Node::Peer(Peer::Tunnel { id: String::new() }));
            if !self.containers_only {
                known.insert(Node::Target(Target::App(String::new())));
            }
        } else if picker.hint == PICK_VPN {
            known = vpns.keys().cloned().collect();
        } else {
            // Asked for one particular thing, which has to be typed.
            known.clear();
        }
        for node in known {
            let detail = match &node {
                Node::Target(Target::Container(_)) => "Container",
                Node::Target(Target::App(id)) if id.is_empty() => "Run a program behind a fence",
                Node::Target(Target::App(_)) => "Application",
                Node::Peer(Peer::Internet) => "Any public address",
                Node::Peer(Peer::Private) => "Your LAN and containers",
                Node::Peer(Peer::Host) => "Services on the machine itself",
                Node::Peer(Peer::Any) => "Every address",
                Node::Peer(Peer::Domain { .. }) => "Domain name",
                Node::Peer(Peer::Vpn { .. }) => "Every device in this VPN",
                Node::Peer(Peer::Tunnel { id }) if id.is_empty() => "Add one from its .conf file",
                Node::Peer(Peer::Tunnel { .. }) => "WireGuard tunnel",
                Node::Peer(Peer::Device { name }) => name,
                Node::Peer(_) => "Address",
                Node::Adapter(_) => "Network adapter",
            };
            let detail = match vpns.get(&node) {
                Some(kind) if matches!(node, Node::Peer(Peer::Device { .. })) => format!("{kind}: {detail}"),
                _ => detail.to_string(),
            };
            let title = match &node {
                Node::Peer(Peer::Tunnel { id }) if id.is_empty() => "New WireGuard tunnel".into(),
                Node::Target(Target::App(id)) if id.is_empty() => "New application".into(),
                node => node.title(&self.graph.saved),
            };
            all.push((node, title, detail));
        }
        let fits = |node: &Node| match &picker.pending {
            Some((from, side)) => self.graph.can_connect(&link_between(from, *side, node)).is_ok(),
            None => true,
        };
        let mut seen = BTreeSet::new();
        let matching = all.into_iter().enumerate().filter(|(i, (node, title, _))| {
            (*i < typed || title.to_lowercase().contains(&query)) && fits(node) && seen.insert(node.clone())
        });
        let mut choices: Vec<_> = matching.map(|(_, choice)| choice).collect();
        // Destinations first: containers on the map are easier to reach by dropping on them.
        let known = typed.min(choices.len());
        choices[known..].sort_by_key(|(n, ..)| matches!(n, Node::Target(_)));
        choices
    }

    fn controls(&mut self, ui: &Ui, area: Rect, nodes: &BTreeSet<Node>, wires: &[Wire], t: &Theme) -> Option<Ask> {
        let mut ask = None;
        let corner = area.left_bottom() + vec2(16.0, -16.0);
        let area_id = egui::Area::new(egui::Id::unique("controls")).order(Order::Middle).pivot(Align2::LEFT_BOTTOM);
        area_id.fixed_pos(corner).show(ui.ctx(), |ui| {
            floating(t).inner_margin(Margin::same(5)).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 2.0;
                    let mut button = |text: &str, help: &str, on: bool| {
                        ui.add_enabled(on, egui::Button::new(text).frame_when_inactive(false)).on_hover_text(help).clicked()
                    };
                    let key = if cfg!(target_os = "macos") { "Cmd" } else { "Ctrl" };
                    if button("−", &format!("Zoom out ({key} and wheel)"), true) {
                        self.zoom_at(area, area.center(), 1.0 / 1.2);
                    }
                    if button(&format!("{:.0}%", self.zoom * 100.0), "Back to 100%", true) {
                        self.zoom_at(area, area.center(), 1.0 / self.zoom);
                    }
                    if button("+", &format!("Zoom in ({key} and wheel)"), true) {
                        self.zoom_at(area, area.center(), 1.2);
                    }
                    if button("Fit", "Show everything (1)", true) {
                        self.goal = self.fit_goal(area, nodes);
                    }
                    if button("Tidy up", "Arrange the nodes from left to right", true) {
                        self.checkpoint("");
                        self.tidy(nodes, wires);
                    }
                    if button("Undo", &format!("Undo ({key}+Z)"), !self.undo.is_empty()) {
                        self.step(true);
                    }
                    if button("Redo", &format!("Redo ({key}+Shift+Z)"), !self.redo.is_empty()) {
                        self.step(false);
                    }
                    if self.containers_only {
                        return;
                    }
                    let toggle = egui::Button::new("Firewall").frame_when_inactive(self.firewall).selected(self.firewall);
                    let help = "Also show what the machine's own firewall allows and blocks, such as UFW";
                    if ui.add(toggle).on_hover_text(help).clicked() {
                        self.show_firewall(!self.firewall);
                    }
                    let left_out = self.layer.as_ref().filter(|_| self.firewall).map_or(0, |l| l.left_out);
                    if left_out > 0 {
                        let text = if left_out == 1 { "1 rule not drawn".into() } else { format!("{left_out} rules not drawn") };
                        let button = egui::Button::new(RichText::new(text).color(t.muted)).frame_when_inactive(false);
                        if ui.add(button).on_hover_text("See all of them on the Firewall page").clicked() {
                            ask = Some(Ask::Firewall);
                        }
                    }
                });
            });
        });
        ask
    }

    pub fn show_firewall(&mut self, on: bool) {
        self.firewall = on;
        self.layer = None;
        if matches!(self.selection, Selection::Firewall(_)) {
            self.selection = Selection::None;
        }
    }

    /// The firewall as it is now. Makes room for it the first time.
    pub fn set_layer(&mut self, layer: Layer) {
        self.fit |= self.layer.is_none();
        self.layer = Some(layer);
    }

    /// Say something that did not follow from what the user just did. The map may not have been on
    /// screen for a while, so its own clock is no help.
    pub fn announce(&mut self, text: &str, time: f64) {
        self.toast = Some(Toast { hint: Hint { text: text.into(), block_rest: None }, until: time + 12.0 });
    }

    fn say(&mut self, text: &str) {
        self.toast = Some(Toast { hint: Hint { text: text.into(), block_rest: None }, until: self.now + 4.0 });
    }

    fn toast(&mut self, ui: &Ui, area: Rect, t: &Theme) {
        let Some(toast) = &self.toast else { return };
        let left = toast.until - self.now;
        if left <= 0.0 {
            self.toast = None;
            return;
        }
        ui.ctx().request_repaint_after(std::time::Duration::from_millis(250));
        let hint = toast.hint.clone();
        let at = area.center_bottom() + vec2(0.0, -72.0);
        let area = egui::Area::new(egui::Id::unique("toast")).order(Order::Foreground).pivot(Align2::CENTER_BOTTOM);
        area.fixed_pos(at).show(ui.ctx(), |ui| {
            floating(t).fill(t.raised).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(&hint.text);
                    if let Some((target, direction)) = &hint.block_rest {
                        if ui.button("Block the rest").clicked() {
                            self.checkpoint("");
                            self.graph.edit(target, |p| match direction {
                                netfence_core::model::Direction::Outbound => p.outbound = Action::Deny,
                                netfence_core::model::Direction::Inbound => p.inbound = Action::Deny,
                            });
                            self.toast = None;
                        }
                    }
                });
            });
        });
    }
}

/// Places outside, which are on the map because someone put them there.
fn is_place(node: &Node) -> bool {
    matches!(node, Node::Peer(peer) if !matches!(peer, Peer::Tunnel { .. }))
}

/// How a tunnel is doing, in a few words.
pub fn tunnel_status(state: &State, id: &str, t: &Theme) -> (String, Color32) {
    match state.tunnels.get(id) {
        None => ("Not in use".into(), t.muted),
        Some(s) if s.error.is_some() => ("Not working".into(), t.bad),
        Some(s) => match s.handshake {
            // WireGuard renews contact every two minutes while there is traffic.
            Some(0..=180) => ("Connected".into(), t.good),
            Some(_) => ("Idle".into(), t.muted),
            None => ("No contact yet".into(), t.warning),
        },
    }
}

const PICK_VPN: &str = "Search your VPNs and their devices";
const PICK_ANY: &str = "Search, or type a domain or address";

pub fn floating(t: &Theme) -> Frame {
    Frame::new()
        .fill(t.card)
        .stroke(Stroke::new(1.0, t.border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(10))
        .shadow(t.shadow(0.6))
}

pub fn enforcement<'a>(state: &'a State, target: &Target) -> Option<&'a Enforcement> {
    match target {
        Target::Container(name) => state.containers.iter().find(|c| c.name == *name).map(|c| &c.enforcement),
        Target::App(id) => state.apps.get(id).map(|a| &a.enforcement),
    }
}

/// Traffic cannot be traced back to a name, and nothing comes in through tunnels, so these have
/// nothing to drag a wire from.
fn has_port(node: &Node, side: Side) -> bool {
    !matches!(node, Node::Adapter(_)) && (side == Side::In || !matches!(node, Node::Peer(Peer::Domain { .. } | Peer::Tunnel { .. })))
}

fn link_between(held: &Node, side: Side, other: &Node) -> Link {
    match side {
        Side::Out => Link { from: held.clone(), to: other.clone() },
        Side::In => Link { from: other.clone(), to: held.clone() },
    }
}

/// What a wire carries, unless that is everything.
fn wire_label(rules: &[&netfence_core::model::Rule]) -> String {
    let label = |r: &&netfence_core::model::Rule| {
        let protocol = match r.protocol {
            Protocol::Any => "",
            Protocol::Tcp => "TCP",
            Protocol::Udp => "UDP",
            Protocol::Icmp => "ICMP",
        };
        let text = [protocol, &r.ports.to_string().replace(',', ", ")].join(" ");
        text.trim().to_string()
    };
    // The far end often repeats the rule; the more specific text describes what gets through.
    let labels: BTreeSet<String> = rules.iter().filter(|r| r.enabled).map(label).filter(|l| !l.is_empty()).collect();
    let mut labels = labels.into_iter();
    match (labels.next(), labels.count()) {
        (None, _) => String::new(),
        (Some(first), 0) => first,
        (Some(first), more) => format!("{first} +{more}"),
    }
}

fn snap(p: Pos2) -> Pos2 {
    pos2((p.x / GRID).round() * GRID, (p.y / GRID).round() * GRID)
}

fn sample(p: [Pos2; 4], steps: usize) -> Vec<Pos2> {
    let at = |i: usize| {
        let t = i as f32 / steps as f32;
        let u = 1.0 - t;
        let w = [u * u * u, 3.0 * u * u * t, 3.0 * u * t * t, t * t * t];
        (p[0].to_vec2() * w[0] + p[1].to_vec2() * w[1] + p[2].to_vec2() * w[2] + p[3].to_vec2() * w[3]).to_pos2()
    };
    (0..=steps).map(at).collect()
}

/// A line through these corners, with the corners rounded off.
fn rounded(corners: &[Pos2], radius: f32) -> Vec<Pos2> {
    let mut line = vec![corners[0]];
    for c in corners.windows(3) {
        let cut = |to: Pos2| {
            let side = to - c[1];
            c[1] + side.normalized() * radius.min(side.length() / 2.0)
        };
        let (start, end) = (cut(c[0]), cut(c[2]));
        line.extend(sample([start, start.lerp(c[1], 0.6), end.lerp(c[1], 0.6), end], 10));
    }
    line.extend(corners.last());
    line
}

fn length(path: &[Pos2]) -> f32 {
    path.windows(2).map(|s| s[0].distance(s[1])).sum::<f32>().max(1.0)
}

/// The point at this share of the way along a path.
fn along(path: &[Pos2], share: f32) -> Pos2 {
    let mut left = length(path) * share;
    for s in path.windows(2) {
        let step = s[0].distance(s[1]);
        if left <= step && step > 0.0 {
            return s[0].lerp(s[1], left / step);
        }
        left -= step;
    }
    path.last().copied().unwrap_or_default()
}

fn middle(path: &[Pos2]) -> Pos2 {
    along(path, 0.5)
}

fn cut_button(path: &[Pos2]) -> Pos2 {
    middle(path) + vec2(0.0, -24.0)
}

fn distance_to_segment(p: Pos2, a: Pos2, b: Pos2) -> f32 {
    let ab = b - a;
    let t = if ab.length_sq() > 0.0 { ((p - a).dot(ab) / ab.length_sq()).clamp(0.0, 1.0) } else { 0.0 };
    p.distance(a + ab * t)
}
