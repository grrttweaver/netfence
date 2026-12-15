//! What the map means: nodes, the wires between them, and edits that wait for "Apply".
//!
//! A wire is nothing more than rules in the policies at its ends. Outbound rules belong to the node
//! the wire starts from, inbound rules to the node it ends at. Nothing in here draws.

use std::collections::{BTreeMap, BTreeSet};

use netfence_core::model::{new_id, Action, Config, Direction, Peer, Policy, Protocol, Rule, Target};
use netfence_core::proto::{Assignment, Change};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Node {
    Target(Target),
    /// Any peer but a container, which is always a `Target`.
    Peer(Peer),
    /// A physical network adapter, by its interface. Only there to be looked at: no rule refers to one.
    Adapter(String),
}

impl Node {
    pub fn of(peer: &Peer) -> Self {
        match peer {
            Peer::Container { name } => Node::Target(Target::Container(name.clone())),
            other => Node::Peer(other.clone()),
        }
    }

    pub fn container(name: &str) -> Self {
        Node::Target(Target::Container(name.into()))
    }

    /// How a rule refers to this node. Applications cannot be the far end of a rule.
    fn as_peer(&self) -> Option<Peer> {
        match self {
            Node::Target(Target::Container(name)) => Some(Peer::Container { name: name.clone() }),
            Node::Target(Target::App(_)) | Node::Adapter(_) => None,
            Node::Peer(peer) => Some(peer.clone()),
        }
    }

    pub fn title(&self, config: &Config) -> String {
        match self {
            Node::Target(Target::Container(name)) => name.clone(),
            Node::Target(Target::App(id)) => config.app(id).map_or(id, |a| &a.name).clone(),
            Node::Peer(Peer::Any) => "Anywhere".into(),
            Node::Peer(Peer::Internet) => "Internet".into(),
            Node::Peer(Peer::Private) => "Private networks".into(),
            Node::Peer(Peer::Host) => "This machine".into(),
            Node::Peer(Peer::Cidr { cidr }) if cidr.prefix_len() == cidr.max_prefix_len() => cidr.addr().to_string(),
            Node::Peer(Peer::Cidr { cidr }) => cidr.to_string(),
            Node::Peer(Peer::Domain { name } | Peer::Container { name }) => name.clone(),
            Node::Peer(Peer::Vpn { interface }) => match interface.as_str() {
                "wt0" => "NetBird".into(),
                "tailscale0" => "Tailscale".into(),
                other => other.into(),
            },
            // The rest of the name is the same for all devices.
            Node::Peer(Peer::Device { name }) => name.split('.').next().unwrap_or(name).into(),
            Node::Peer(Peer::Tunnel { id }) => config.tunnel(id).map_or(id, |t| &t.name).clone(),
            Node::Adapter(interface) => interface.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Link {
    pub from: Node,
    pub to: Node,
}

/// A rule, by the target whose policy holds it and its position there.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RuleRef {
    pub target: Target,
    pub index: usize,
}

#[derive(Clone, Debug)]
pub struct Wire {
    pub link: Link,
    pub rules: Vec<RuleRef>,
}

/// Something the user should know about the edit they just made, with a follow-up they may want.
#[derive(Clone, Debug, PartialEq)]
pub struct Hint {
    pub text: String,
    pub block_rest: Option<(Target, Direction)>,
}

/// The saved configuration with unapplied edits on top.
#[derive(Clone, Default)]
pub struct Graph {
    pub saved: Config,
    pub staged: BTreeMap<Target, Assignment>,
    /// Containers without a network of their own, which cannot be fenced.
    pub host_network: BTreeSet<String>,
}

impl Graph {
    /// The policy a target has once everything is applied.
    pub fn policy(&self, target: &Target) -> Option<&Policy> {
        match self.staged.get(target) {
            Some(Assignment::Unfenced) => None,
            Some(Assignment::Shared { policy }) => self.saved.policy(policy),
            Some(Assignment::Own { policy }) => Some(policy),
            None => self.saved.policy_of(target),
        }
    }

    pub fn rule(&self, r: &RuleRef) -> Option<&Rule> {
        self.policy(&r.target)?.rules.get(r.index)
    }

    /// Whether a rule is not in force yet.
    pub fn is_new(&self, r: &RuleRef) -> bool {
        self.staged.contains_key(&r.target)
            && self.rule(r).is_some_and(|rule| !self.saved.policy_of(&r.target).is_some_and(|p| p.rules.contains(rule)))
    }

    pub fn changes(&self) -> Vec<Change> {
        self.staged.iter().map(|(target, to)| Change { target: target.clone(), to: to.clone() }).collect()
    }

    /// Plan a new policy for a target, or drop the plan if it matches what is in force.
    pub fn stage(&mut self, target: &Target, to: Assignment) {
        let saved = self.saved.policy_of(target);
        let same = match (&to, saved) {
            (Assignment::Unfenced, saved) => saved.is_none(),
            (Assignment::Shared { policy }, Some(saved)) => saved.id == *policy,
            (Assignment::Own { policy }, Some(saved)) => same_effect(policy, saved),
            _ => false,
        };
        if same {
            self.staged.remove(target);
        } else {
            self.staged.insert(target.clone(), to);
        }
    }

    /// Drop plans that have come true in some other way.
    pub fn settle(&mut self) {
        for (target, to) in self.staged.clone() {
            self.stage(&target, to);
        }
    }

    /// Plan changes again that the daemon has undone. Returns whether there were any.
    pub fn restage(&mut self, changes: Vec<Change>) -> bool {
        let mut undone = false;
        for change in changes {
            if !self.staged.contains_key(&change.target) {
                self.stage(&change.target, change.to);
            }
            undone |= self.staged.contains_key(&change.target);
        }
        undone
    }

    /// Edit a target's own policy. A shared policy is copied first, so nobody else is affected; a
    /// target without one starts out closed except for DNS and inbound connections.
    pub fn edit(&mut self, target: &Target, edit: impl FnOnce(&mut Policy)) {
        let mut policy = match self.policy(target) {
            Some(policy) => policy.clone(),
            None => Policy {
                id: String::new(),
                name: String::new(),
                owner: None,
                outbound: Action::Deny,
                inbound: Action::Allow,
                dns: true,
                rules: vec![],
            },
        };
        if policy.owner.as_ref() != Some(target) {
            let name = Node::Target(target.clone()).title(&self.saved);
            let staged = self.staged.values().filter_map(|a| match a {
                Assignment::Own { policy } => Some(policy.id.as_str()),
                _ => None,
            });
            policy.id = new_id(&format!("own-{name}"), self.saved.policies.iter().map(|p| p.id.as_str()).chain(staged));
            policy.name = name;
            policy.owner = Some(target.clone());
        }
        edit(&mut policy);
        self.stage(target, Assignment::Own { policy });
    }

    pub fn edit_rule(&mut self, r: &RuleRef, edit: impl FnOnce(&mut Rule)) {
        self.edit(&r.target, |p| {
            if let Some(rule) = p.rules.get_mut(r.index) {
                edit(rule);
            }
        });
    }

    fn targets(&self) -> BTreeSet<Target> {
        self.saved.assignments().map(|(t, _)| t).chain(self.staged.keys().cloned()).collect()
    }

    pub fn wires(&self) -> Vec<Wire> {
        let mut wires: BTreeMap<Link, Vec<RuleRef>> = BTreeMap::new();
        for target in self.targets() {
            for (index, rule) in self.policy(&target).into_iter().flat_map(|p| p.rules.iter().enumerate()) {
                let (here, there) = (Node::Target(target.clone()), Node::of(&rule.peer));
                if here == there {
                    continue;
                }
                let link = match rule.direction {
                    Direction::Outbound => Link { from: here, to: there },
                    Direction::Inbound => Link { from: there, to: here },
                };
                wires.entry(link).or_default().push(RuleRef { target: target.clone(), index });
            }
        }
        wires.into_iter().map(|(link, rules)| Wire { link, rules }).collect()
    }

    /// Why two nodes cannot be wired, phrased for the person holding the wire.
    pub fn can_connect(&self, link: &Link) -> Result<(), &'static str> {
        use Target::{App, Container};
        let on_host = |n: &Node| matches!(n, Node::Target(Container(name)) if self.host_network.contains(name));
        if on_host(&link.from) || on_host(&link.to) {
            return Err("This container shares the machine's own network and cannot be fenced");
        }
        match (&link.from, &link.to) {
            (a, b) if a == b => Err("A node cannot be connected to itself"),
            (Node::Adapter(_), _) | (_, Node::Adapter(_)) => Err("Adapters are only shown. Rules cannot refer to them yet"),
            (Node::Peer(_), Node::Peer(_)) => Err("One end has to be a container or an application"),
            (Node::Peer(Peer::Tunnel { .. }), _) => Err("Tunnels only carry outgoing connections"),
            (Node::Peer(Peer::Domain { .. }), _) => Err("Domain names only work as a destination"),
            (Node::Peer(Peer::Host), Node::Target(App(_))) => Ok(()),
            (Node::Peer(_), Node::Target(App(_))) => Err("Only this machine can connect to an application"),
            (Node::Target(Container(_)), Node::Target(App(_))) => Err("Containers cannot connect to an application"),
            (Node::Target(App(_)), Node::Target(App(_))) => Err("Applications cannot connect to each other"),
            _ => Ok(()),
        }
    }

    /// Allow the traffic a wire stands for, at every end that would otherwise refuse it.
    pub fn connect(&mut self, link: &Link, protocol: Protocol, ports: &str) -> Option<Hint> {
        if self.can_connect(link).is_err() {
            return None;
        }
        let title = |graph: &Graph, t: &Target| Node::Target(t.clone()).title(&graph.saved);
        let rule = |direction, peer| Rule {
            enabled: true,
            action: Action::Allow,
            direction,
            protocol,
            peer,
            ports: ports.parse().unwrap_or_default(),
            note: String::new(),
        };
        let mut hint = None;

        if let (Node::Target(from), Some(peer)) = (&link.from, link.to.as_peer()) {
            let name = title(self, from);
            match self.policy(from).map(|p| p.outbound) {
                None => {
                    let text = format!("{name} gets a fence. It will only reach what you connect it to.");
                    hint = Some(Hint { text, block_rest: None });
                }
                Some(Action::Allow) => {
                    let text = match &peer {
                        Peer::Tunnel { .. } => format!("What does not fit the tunnel still leaves {name} directly."),
                        _ => format!("{name} may already connect to anything."),
                    };
                    hint = Some(Hint { text, block_rest: Some((from.clone(), Direction::Outbound)) });
                }
                Some(Action::Deny) => {}
            }
            let needs_dns = matches!(peer, Peer::Internet | Peer::Any | Peer::Domain { .. } | Peer::Tunnel { .. });
            self.edit(from, |p| {
                p.dns |= needs_dns;
                // First, because an existing rule may be what refuses this.
                p.rules.insert(0, rule(Direction::Outbound, peer));
            });
        }

        let Node::Target(to) = &link.to else { return hint };
        let name = title(self, to);
        match &link.from {
            Node::Peer(peer) => {
                if self.policy(to).is_none_or(|p| p.inbound == Action::Allow) {
                    let text = format!("{name} accepts connections from anywhere.");
                    hint = Some(Hint { text, block_rest: Some((to.clone(), Direction::Inbound)) });
                }
                self.edit(to, |p| p.rules.insert(0, rule(Direction::Inbound, peer.clone())));
            }
            Node::Target(Target::Container(_)) => {
                let peer = link.from.as_peer()?;
                if self.policy(to).is_some_and(|p| !permits(p, Direction::Inbound, &peer)) {
                    self.edit(to, |p| p.rules.insert(0, rule(Direction::Inbound, peer)));
                }
            }
            // To a container, applications look like the machine they run on.
            Node::Target(Target::App(_)) => {
                if self.policy(to).is_some_and(|p| !permits(p, Direction::Inbound, &Peer::Host)) {
                    let text = format!("{name} also has to accept This machine, where applications come from.");
                    hint = Some(Hint { text, block_rest: None });
                }
            }
            Node::Adapter(_) => {}
        }
        hint
    }

    /// Whether any rule refers to this place, saved or not.
    pub fn uses(&self, peer: &Peer) -> bool {
        let staged = self.staged.values().filter_map(|a| match a {
            Assignment::Own { policy } => Some(policy),
            _ => None,
        });
        self.saved.policies.iter().chain(staged).any(|p| p.rules.iter().any(|r| r.peer == *peer))
    }

    pub fn disconnect(&mut self, link: &Link) {
        let Some(wire) = self.wires().into_iter().find(|w| w.link == *link) else { return };
        let mut by_target: BTreeMap<Target, BTreeSet<usize>> = BTreeMap::new();
        for r in wire.rules {
            by_target.entry(r.target).or_default().insert(r.index);
        }
        for (target, indexes) in by_target {
            self.edit(&target, |p| {
                let mut index = 0;
                p.rules.retain(|_| {
                    index += 1;
                    !indexes.contains(&(index - 1))
                });
            });
        }
    }

    /// Why an allowed wire still does not work: the far end has its own say.
    pub fn obstacle(&self, wire: &Wire) -> Option<String> {
        let (Node::Target(from), Node::Target(to)) = (&wire.link.from, &wire.link.to) else { return None };
        let allows = |owner: &Target| {
            let mut rules = wire.rules.iter().filter(|r| r.target == *owner).filter_map(|r| self.rule(r));
            rules.any(|r| r.enabled && r.action == Action::Allow)
        };
        let sender = if matches!(from, Target::App(_)) { Peer::Host } else { wire.link.from.as_peer()? };
        let refuses = |owner: &Target, direction, peer: &Peer| {
            self.policy(owner).is_some_and(|p| !permits(p, direction, peer))
        };
        let name = |t: &Target| Node::Target(t.clone()).title(&self.saved);
        if allows(from) && refuses(to, Direction::Inbound, &sender) {
            return Some(format!("{} does not accept this connection.", name(to)));
        }
        if allows(to) && refuses(from, Direction::Outbound, &wire.link.to.as_peer()?) {
            return Some(format!("{} may not open this connection.", name(from)));
        }
        None
    }
}

fn same_effect(a: &Policy, b: &Policy) -> bool {
    (a.outbound, a.inbound, a.dns, &a.rules) == (b.outbound, b.inbound, b.dns, &b.rules)
}

/// Whether a policy lets at least some traffic with a peer through. Ports are not considered.
fn permits(policy: &Policy, direction: Direction, peer: &Peer) -> bool {
    let covers = |rule: &Peer| match rule {
        Peer::Any => true,
        Peer::Private => {
            matches!(peer, Peer::Container { .. } | Peer::Host | Peer::Private | Peer::Vpn { .. } | Peer::Device { .. })
        },
        other => other == peer,
    };
    let mut rules = policy.rules.iter().filter(|r| r.enabled && r.direction == direction && covers(&r.peer));
    let default = if direction == Direction::Outbound { policy.outbound } else { policy.inbound };
    // A block on some ports leaves the others to later rules.
    let first = rules.find(|r| r.action == Action::Allow || (r.ports.0.is_empty() && r.protocol == Protocol::Any));
    first.map_or(default, |r| r.action) == Action::Allow
}

// ---- Arranging --------------------------------------------------------------------------------

pub const CARD: [f32; 2] = [216.0, 64.0];
pub const GRID: f32 = 24.0;
const COLUMN: f32 = 336.0;
const ROW: f32 = 96.0;

/// Positions that read from left to right: callers, what they call, and the world outside.
pub fn arrange(nodes: &BTreeSet<Node>, wires: &[Wire]) -> BTreeMap<Node, [f32; 2]> {
    let links: Vec<&Link> =
        wires.iter().map(|w| &w.link).filter(|l| nodes.contains(&l.from) && nodes.contains(&l.to)).collect();
    let is_target = |n: &Node| matches!(n, Node::Target(_));

    // Longest path between targets. The bound ends it if they call each other in a circle.
    let mut rank: BTreeMap<&Node, usize> = nodes.iter().filter(|n| is_target(n)).map(|n| (n, 0)).collect();
    for _ in 0..rank.len().min(12) {
        for l in links.iter().filter(|l| is_target(&l.from) && is_target(&l.to)) {
            let next = (rank[&l.from] + 1).min(rank.len() - 1);
            if rank[&l.to] < next && rank[&l.from] < rank.len() - 1 {
                rank.insert(&l.to, next);
            }
        }
    }
    let last = rank.values().max().map_or(0, |r| r + 1);
    let only_source =
        |n: &Node| links.iter().any(|l| l.from == *n) && !links.iter().any(|l| l.to == *n) && !is_target(n);

    let column_of = |n: &Node| match rank.get(n) {
        Some(r) => r + 1,
        None if only_source(n) => 0,
        None => last + 1,
    };
    let mut columns: BTreeMap<usize, Vec<Spot>> = BTreeMap::new();
    for n in nodes {
        columns.entry(column_of(n)).or_default().push(Spot::Node(n));
    }
    // A wire that skips a column gets a lane there, so that it does not pass behind a node.
    let mut steps: Vec<(Spot, Spot)> = vec![];
    for (i, l) in links.iter().enumerate() {
        let mut from = Spot::Node(&l.from);
        for column in column_of(&l.from) + 1..column_of(&l.to) {
            if let Some(spots) = columns.get_mut(&column) {
                spots.push(Spot::Lane(i, column));
                steps.push((from, Spot::Lane(i, column)));
                from = Spot::Lane(i, column);
            }
        }
        steps.push((from, Spot::Node(&l.to)));
    }

    let mut y: BTreeMap<Spot, f32> = BTreeMap::new();
    for column in columns.values() {
        stack(column, 0.0, &mut y);
    }
    // Pull everything towards the average height of its neighbours, which untangles most wires.
    for _ in 0..12 {
        for column in columns.values_mut() {
            let mut order: Vec<(Option<f32>, Spot)> = column
                .iter()
                .map(|spot| {
                    let near = steps.iter().filter_map(|(a, b)| match () {
                        _ if a == spot => Some(y[b]),
                        _ if b == spot => Some(y[a]),
                        _ => None,
                    });
                    (average(near), *spot)
                })
                .collect();
            // Nodes without wires go below the others.
            order.sort_by(|a, b| a.0.unwrap_or(f32::MAX).total_cmp(&b.0.unwrap_or(f32::MAX)));
            *column = order.iter().map(|(_, spot)| *spot).collect();
            stack(column, 0.0, &mut y);
            let pulled = order.iter().filter_map(|(height, spot)| Some((*height)? - y[spot]));
            let shift = average(pulled).unwrap_or(0.0);
            stack(column, shift, &mut y);
        }
    }

    let mut result = BTreeMap::new();
    for (i, column) in columns.values().enumerate() {
        for spot in column {
            if let Spot::Node(n) = spot {
                result.insert((*n).clone(), [i as f32 * COLUMN, (y[spot] * ROW / GRID).round() * GRID]);
            }
        }
    }
    result
}

/// What takes up room in a column.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Spot<'a> {
    Node(&'a Node),
    /// Where the wire with this number passes through this column.
    Lane(usize, usize),
}

/// Place a column's contents below each other, centred on a height. One row is 1.
fn stack<'a>(column: &[Spot<'a>], middle: f32, y: &mut BTreeMap<Spot<'a>, f32>) {
    let height = |spot: &Spot| if matches!(spot, Spot::Node(_)) { 1.0 } else { 0.5 };
    let mut top = middle - column.iter().map(height).sum::<f32>() / 2.0;
    for spot in column {
        y.insert(*spot, top + height(spot) / 2.0);
        top += height(spot);
    }
}

fn average(values: impl Iterator<Item = f32>) -> Option<f32> {
    let (sum, count) = values.fold((0.0, 0), |(sum, count), v| (sum + v, count + 1));
    (count > 0).then(|| sum / count as f32)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(name: &str) -> Target {
        Target::Container(name.into())
    }

    fn link(from: Node, to: Node) -> Link {
        Link { from, to }
    }

    fn applied(graph: &Graph) -> Config {
        let mut config = graph.saved.clone();
        config.update(netfence_core::proto::Request::Apply { changes: graph.changes() }).unwrap();
        config
    }

    #[test]
    fn first_wire_fences_a_container_and_can_be_applied() {
        let mut g = Graph::default();
        let l = link(Node::container("web"), Node::Peer(Peer::Internet));
        let hint = g.connect(&l, Protocol::Tcp, "443").unwrap();
        assert!(hint.text.contains("fence"));
        let config = applied(&g);
        let policy = config.policy_of(&c("web")).unwrap();
        assert_eq!((policy.outbound, policy.rules.len()), (Action::Deny, 1));
        assert_eq!(policy.owner, Some(c("web")));
    }

    #[test]
    fn editing_a_shared_policy_never_touches_its_other_users() {
        let mut g = Graph::default();
        for name in ["web", "db"] {
            g.saved.containers.insert(name.into(), "offline".into());
        }
        g.connect(&link(Node::container("web"), Node::Peer(Peer::Internet)), Protocol::Any, "");
        let config = applied(&g);
        assert_eq!(config.containers["db"], "offline");
        assert!(config.policy("offline").unwrap().rules.is_empty());
        assert!(config.policy_of(&c("web")).unwrap().dns, "reaching the internet needs names");
    }

    #[test]
    fn what_was_undone_can_be_applied_again() {
        let mut g = Graph::default();
        g.connect(&link(Node::container("web"), Node::Peer(Peer::Internet)), Protocol::Any, "");
        let (changes, kept) = (g.changes(), applied(&g));
        g.staged.clear();
        assert!(g.clone().restage(changes.clone()));
        g.saved = kept;
        assert!(!g.restage(changes.clone()), "kept changes are nothing to plan");
        g.staged.insert(c("web"), changes[0].to.clone());
        g.settle();
        assert!(g.staged.is_empty());
    }

    #[test]
    fn tunnels_are_only_ever_a_destination() {
        let mut g = Graph::default();
        let tunnel = Peer::Tunnel { id: "home".into() };
        let l = link(Node::container("web"), Node::Peer(tunnel.clone()));
        assert!(g.can_connect(&link(l.to.clone(), l.from.clone())).is_err());
        g.connect(&l, Protocol::Any, "");
        assert!(g.policy(&c("web")).unwrap().dns && g.uses(&tunnel));
        // The daemon would not know where to send this.
        assert!(g.saved.clone().update(netfence_core::proto::Request::Apply { changes: g.changes() }).is_err());
        g.disconnect(&l);
        assert!(!g.uses(&tunnel));
    }

    #[test]
    fn vpn_devices_go_by_their_own_name_and_work_both_ways() {
        let mut g = Graph::default();
        let nas = Node::Peer(Peer::Device { name: "nas.netbird.cloud".into() });
        assert_eq!(nas.title(&g.saved), "nas");
        g.connect(&link(nas.clone(), Node::container("web")), Protocol::Tcp, "80");
        g.connect(&link(Node::container("web"), nas), Protocol::Tcp, "22");
        assert_eq!(applied(&g).policy_of(&c("web")).unwrap().rules.len(), 2);
    }

    #[test]
    fn both_ends_open_when_the_receiver_is_closed() {
        let mut g = Graph::default();
        g.edit(&c("db"), |p| p.inbound = Action::Deny);
        let l = link(Node::container("web"), Node::container("db"));
        g.connect(&l, Protocol::Tcp, "5432");
        let wires = g.wires();
        assert_eq!((wires.len(), wires[0].rules.len()), (1, 2));
        assert_eq!(g.obstacle(&wires[0]), None);
        g.disconnect(&l);
        assert!(g.wires().is_empty());
    }

    #[test]
    fn a_receiver_that_refuses_is_pointed_out() {
        let mut g = Graph::default();
        g.connect(&link(Node::container("web"), Node::container("db")), Protocol::Any, "");
        g.edit(&c("db"), |p| p.inbound = Action::Deny);
        assert!(g.obstacle(&g.wires()[0]).unwrap().contains("db"));
    }

    #[test]
    fn undoing_an_edit_by_hand_leaves_nothing_to_apply() {
        let mut g = Graph::default();
        g.saved.containers.insert("web".into(), "offline".into());
        g.edit(&c("web"), |p| p.inbound = Action::Deny);
        assert_eq!(g.changes().len(), 1);
        g.edit(&c("web"), |p| p.inbound = Action::Allow);
        assert!(g.changes().is_empty());
        g.stage(&c("other"), Assignment::Unfenced);
        assert!(g.changes().is_empty());
    }

    #[test]
    fn impossible_wires_are_refused() {
        let g = Graph { host_network: ["vpn".to_string()].into(), ..Default::default() };
        let vpn = link(Node::container("vpn"), Node::container("web"));
        assert!(g.can_connect(&vpn).is_err());
        let app = Node::Target(Target::App("a".into()));
        let domain = Node::Peer(Peer::Domain { name: "a.com".into() });
        let internet = Node::Peer(Peer::Internet);
        for (from, to) in [
            (internet.clone(), domain.clone()),
            (domain.clone(), Node::container("web")),
            (Node::container("web"), app.clone()),
            (internet, app.clone()),
            (app.clone(), app.clone()),
        ] {
            assert!(g.can_connect(&link(from, to)).is_err());
        }
        assert!(g.can_connect(&link(Node::Peer(Peer::Host), app.clone())).is_ok());
        assert!(g.can_connect(&link(app, domain)).is_ok());
    }

    #[test]
    fn arranging_flows_left_to_right_without_overlaps_even_in_circles() {
        let mut g = Graph::default();
        let names = ["a", "b", "c", "d"];
        for (from, to) in [("a", "b"), ("b", "c"), ("c", "a")] {
            g.connect(&link(Node::container(from), Node::container(to)), Protocol::Any, "");
        }
        let mut nodes: BTreeSet<Node> = names.iter().map(|n| Node::container(n)).collect();
        nodes.insert(Node::Peer(Peer::Internet));
        let circle = arrange(&nodes, &g.wires());
        assert_eq!(circle.len(), 5);

        g.disconnect(&link(Node::container("c"), Node::container("a")));
        let p = arrange(&nodes, &g.wires());
        let x = |n: &str| p[&Node::container(n)][0];
        assert!(x("a") < x("b") && x("b") < x("c") && x("c") < p[&Node::Peer(Peer::Internet)][0]);
        for layout in [circle, p] {
            let spots: BTreeSet<String> = layout.values().map(|p| format!("{p:?}")).collect();
            assert_eq!(spots.len(), layout.len());
        }
    }

    #[test]
    fn adapters_take_no_wires() {
        let (g, adapter) = (Graph::default(), Node::Adapter("eth0".into()));
        for link in [Link { from: Node::container("web"), to: adapter.clone() }, Link { from: adapter.clone(), to: Node::container("web") }] {
            assert!(g.can_connect(&link).is_err());
        }
        // Positions are saved by node, so this is what older maps will contain.
        assert_eq!(serde_json::to_string(&adapter).unwrap(), r#"{"adapter":"eth0"}"#);
    }
}
