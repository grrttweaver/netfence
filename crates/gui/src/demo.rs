//! A pretend daemon for `netfence-gui --demo`: made-up containers and traffic, nothing is enforced.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use netfence_core::model::{Action, App, Config, Direction, Peer, Policy, Rule, Target};
use netfence_core::proto::{
    Adapter, AppState, Blocked, ContainerState, Counter, Device, Enforcement, Firewall, FirewallList, FirewallRule, Request, Response,
    State, Status, Traffic, TunnelState, Verdict, VpnState, THIS_MACHINE,
};
use netfence_core::tunnel::Tunnel;

type Container = (&'static str, &'static str, bool, &'static str);

pub struct Demo {
    config: Config,
    containers: &'static [Container],
    /// What to go back to, and when.
    trial: Option<(Config, Instant)>,
    running: BTreeSet<String>,
    counters: BTreeMap<(Target, String), Counter>,
    tick: u64,
}

const TUNNEL: &str = "[Interface]
PrivateKey = YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.64.0.2/32
DNS = 10.64.0.1
[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
AllowedIPs = 0.0.0.0/0
Endpoint = oslo.vpn.example.com:51820";

const CONTAINERS: &[Container] = &[
    ("shop-web", "nginx:1.29", true, "172.18.0.2"),
    ("shop-api", "shop/api:latest", true, "172.18.0.3"),
    ("shop-db", "postgres:16-alpine", true, "172.18.0.4"),
    ("redis", "redis:7-alpine", true, "172.18.0.5"),
    ("mailer", "shop/mailer:latest", true, "172.18.0.6"),
    ("grafana", "grafana/grafana", true, "172.18.0.7"),
    ("backup", "restic/restic", false, ""),
    ("crawler", "shop/crawler:latest", true, "172.18.0.8"),
    ("node-exporter", "prom/node-exporter", true, ""),
];

const SERVER: &[Container] = &[
    ("caddy", "caddy:2", true, "172.20.0.2"),
    ("app", "shop/app:4.2", true, "172.20.0.3"),
    ("postgres", "postgres:16-alpine", true, "172.20.0.4"),
    ("worker", "shop/app:4.2", true, "172.20.0.5"),
    ("offsite-backup", "restic/restic", true, "172.20.0.6"),
];

fn own(config: &mut Config, name: &str, inbound: Action, rules: Vec<(Direction, Peer, &str)>) {
    let rules = rules.into_iter().map(|(direction, peer, ports)| Rule {
        direction,
        ports: ports.parse().unwrap_or_default(),
        protocol: netfence_core::model::Protocol::Tcp,
        ..Rule::allow_out(peer, "")
    });
    config.policies.push(Policy {
        id: format!("own-{name}"),
        name: name.into(),
        owner: Some(Target::Container(name.into())),
        outbound: Action::Deny,
        inbound,
        dns: true,
        rules: rules.collect(),
    });
    config.containers.insert(name.into(), format!("own-{name}"));
}

impl Demo {
    pub fn new() -> Self {
        let mut config = Config::default();
        let container = |name: &str| Peer::Container { name: name.into() };
        let c = &mut config;
        use Direction::{Inbound, Outbound};
        own(c, "shop-web", Action::Deny, vec![(Inbound, Peer::Internet, "80,443"), (Outbound, container("shop-api"), "8080")]);
        own(
            c,
            "shop-api",
            Action::Allow,
            vec![
                (Outbound, container("shop-db"), "5432"),
                (Outbound, container("redis"), "6379"),
                (Outbound, Peer::Domain { name: "api.stripe.com".into() }, "443"),
            ],
        );
        own(c, "shop-db", Action::Deny, vec![(Inbound, container("shop-api"), "5432")]);
        own(c, "grafana", Action::Allow, vec![(Outbound, Peer::Device { name: "nas.netbird.cloud".into() }, "9100")]);
        own(c, "crawler", Action::Deny, vec![(Outbound, Peer::Tunnel { id: "oslo".into() }, "80,443")]);
        if let Ok((tunnel, _)) = Tunnel::parse("oslo", "Oslo VPN", TUNNEL) {
            config.tunnels.push(tunnel);
        }
        config.containers.insert("redis".into(), "offline".into());
        config.containers.insert("node-exporter".into(), "offline".into());
        config.apps.push(App {
            id: "browser".into(),
            name: "Firefox".into(),
            command: vec!["firefox".into(), "--private-window".into()],
            cwd: None,
            policy: "internet-only".into(),
            docker_socket: false,
            dbus: false,
        });
        Demo::with(config, CONTAINERS, ["browser".to_string()].into())
    }

    /// A second machine, to show how servers work.
    pub fn server() -> Self {
        use Direction::{Inbound, Outbound};
        let mut config = Config::default();
        let container = |name: &str| Peer::Container { name: name.into() };
        let c = &mut config;
        own(c, "caddy", Action::Deny, vec![(Inbound, Peer::Internet, "80,443"), (Outbound, container("app"), "3000")]);
        own(c, "app", Action::Allow, vec![(Outbound, container("postgres"), "5432")]);
        own(c, "offsite-backup", Action::Deny, vec![(Outbound, Peer::Device { name: "nas.netbird.cloud".into() }, "22")]);
        Demo::with(config, SERVER, BTreeSet::new())
    }

    fn with(config: Config, containers: &'static [Container], running: BTreeSet<String>) -> Self {
        Demo { config, containers, trial: None, running, counters: BTreeMap::new(), tick: 0 }
    }

    pub fn call(&mut self, request: &Request) -> Result<Response, String> {
        match request.clone() {
            Request::State => return Ok(Response::State { state: Box::new(self.state()) }),
            Request::Ruleset { .. } => {
                return Ok(Response::Text { text: "# The demo does not load any rules.\n".into() });
            }
            Request::Firewall => return Ok(Response::Firewall { firewall: self.firewall() }),
            Request::Launch { app, .. } => drop(self.running.insert(app)),
            Request::StopApp { id } => drop(self.running.remove(&id)),
            Request::Keep => self.trial = None,
            Request::Revert => self.revert(),
            _ if self.trial.is_some() => return Err("the last change still has to be kept or undone first".into()),
            change => {
                let seconds = if let Request::Try { seconds, .. } = change { Some(seconds) } else { None };
                let mut next = self.config.clone();
                next.update(change)?;
                let before = std::mem::replace(&mut self.config, next);
                self.trial = seconds.map(|s| (before, Instant::now() + Duration::from_secs(s.into())));
                self.counters.clear();
            }
        }
        Ok(Response::Ok)
    }

    /// UFW and Docker, the way they usually meet on one machine.
    fn firewall(&self) -> Firewall {
        let list = |hook: &str, table: &str, chain: &str, otherwise, rules| FirewallList {
            program: "iptables".into(),
            table: table.into(),
            chain: chain.into(),
            hook: hook.into(),
            rules,
            otherwise,
            ..Default::default()
        };
        let rule = |verdict, from: &str, to: &str, protocol: &str, port: &str, packets: u64| {
            let some = |s: &str| if s.is_empty() { vec![] } else { vec![s.to_string()] };
            let option = |name: &str, value: &str| if value.is_empty() { String::new() } else { format!(" {name} {value}") };
            let lower = protocol.to_lowercase();
            let checks = [option("-s", from), option("-d", to), option("-p", &lower), option("--dport", port)].concat();
            let (chain, target) = match verdict {
                Verdict::Allow => ("ufw-user-input", "ACCEPT"),
                _ => ("ufw-user-output", "DROP"),
            };
            FirewallRule {
                verdict,
                owner: "UFW".into(),
                traffic: Traffic { from: some(from), to: some(to), protocol: protocol.into(), ports: some(port), ..Default::default() },
                packets: Some(packets),
                chain: chain.into(),
                text: format!("-A {chain}{checks} -j {target}"),
                ..Default::default()
            }
        };
        let routine = |condition: &str, input: &str, text: &str| FirewallRule {
            owner: "UFW".into(),
            routine: true,
            traffic: Traffic {
                input: input.into(),
                conditions: Some(condition.to_string()).filter(|c| !c.is_empty()).into_iter().collect(),
                ..Default::default()
            },
            packets: Some(18_220),
            chain: "ufw-before-input".into(),
            text: format!("-A ufw-before-input {text} -j ACCEPT"),
            ..Default::default()
        };
        let (_, _, _, web) = self.containers[0];
        let published = |port: &str| FirewallRule {
            verdict: Verdict::Forward,
            target: format!("{web}:{port}"),
            owner: "Docker".into(),
            chain: "DOCKER".into(),
            text: format!("-A DOCKER ! -i br-5b2f1c90aa17 -p tcp -m tcp --dport {port} -j DNAT --to-destination {web}:{port}"),
            traffic: Traffic {
                to: vec![THIS_MACHINE.into()],
                conditions: vec!["not arriving on br-5b2f1c90aa17".into()],
                protocol: "TCP".into(),
                ports: vec![port.into()],
                ..Default::default()
            },
            family: "IPv4".into(),
            packets: Some(5_120 + self.tick),
            ..Default::default()
        };
        let limited = FirewallRule {
            verdict: Verdict::Reject,
            traffic: Traffic {
                protocol: "TCP".into(),
                ports: vec!["2222".into()],
                conditions: vec!["6 or more attempts within 30 s".into()],
                ..Default::default()
            },
            chain: "ufw-user-limit".into(),
            text: "-A ufw-user-limit -j REJECT --reject-with icmp-port-unreachable".into(),
            ..rule(Verdict::Allow, "", "", "TCP", "2222", 0)
        };
        let input = vec![
            routine("", "lo", "-i lo"),
            routine("answers on open connections", "", "-m conntrack --ctstate RELATED,ESTABLISHED"),
            rule(Verdict::Allow, "", "", "TCP", "22", 214),
            rule(Verdict::Allow, "192.168.1.0/24", "", "TCP", "9100", 3_801),
            limited,
            rule(Verdict::Allow, "", "", "TCP", "2222", 12),
        ];
        let lists = vec![
            FirewallList { family: "IPv4".into(), ..list("prerouting", "nat", "PREROUTING", Verdict::Allow, vec![published("80"), published("443")]) },
            list("input", "filter", "INPUT", Verdict::Drop, input),
            list("output", "filter", "OUTPUT", Verdict::Allow, vec![rule(Verdict::Drop, "", "10.9.0.0/16", "", "", 0)]),
        ];
        Firewall { lists, ..Default::default() }
    }

    fn revert(&mut self) {
        if let Some((before, _)) = self.trial.take() {
            self.config = before;
            self.counters.clear();
        }
    }

    fn enforcement(&mut self, target: Target, running: bool) -> Enforcement {
        let Some(policy) = self.config.policy_of(&target).cloned() else { return Enforcement::default() };
        if target == Target::Container("node-exporter".into()) {
            let message = "It shares the host's network, so a policy would firewall the whole machine.".into();
            return Enforcement { status: Status::Failed(message), ..Default::default() };
        }
        if !running {
            return Enforcement { status: Status::Waiting, ..Default::default() };
        }
        // Traffic comes in bursts, so that wires light up now and then.
        for (i, rule) in policy.rules.iter().enumerate().filter(|(_, r)| r.enabled && r.action == Action::Allow) {
            let mix = i as u64 * 3 + rule.ports.0.first().map_or(0, |p| u64::from(p.0));
            if (self.tick + mix) % 5 < 2 {
                let counter = self.counters.entry((target.clone(), format!("rule-{i}"))).or_default();
                counter.packets += 7 + mix % 11;
                counter.bytes += 4200;
            }
        }
        let counters = self.counters.iter().filter(|((t, _), _)| *t == target).map(|((_, k), c)| (k.clone(), *c));
        let mut blocked = vec![];
        let reaches_internet = policy.rules.iter().any(|r| matches!(r.peer, Peer::Internet | Peer::Any));
        if target == Target::Container("shop-api".into()) && policy.outbound == Action::Deny && !reaches_internet {
            let seen = |ip: &str| policy.rules.iter().any(|r| matches!(&r.peer, Peer::Cidr { cidr } if cidr.addr().to_string() == ip));
            for (ip, port) in [("34.120.14.9", 443), ("172.18.0.6", 25)] {
                let mailer = port == 25 && policy.rules.iter().any(|r| matches!(&r.peer, Peer::Container { name } if name == "mailer"));
                if !seen(ip) && !mailer {
                    blocked.push(Blocked {
                        direction: Direction::Outbound,
                        ip: ip.into(),
                        protocol: "tcp".into(),
                        port,
                        packets: 2 + self.tick / 4,
                    });
                }
            }
        }
        Enforcement { status: Status::Enforced, warnings: vec![], counters: counters.collect(), blocked }
    }

    fn state(&mut self) -> State {
        self.tick += 1;
        if self.trial.as_ref().is_some_and(|(_, until)| Instant::now() >= *until) {
            self.revert();
        }
        let trial = self.trial.as_ref().map(|(_, until)| (*until - Instant::now()).as_secs_f32().ceil() as u32);
        let list = self.containers;
        let containers = list.iter().map(|&(name, image, running, ip)| ContainerState {
            name: name.into(),
            image: image.into(),
            running,
            network_mode: if name == "node-exporter" { "host" } else { "shop_default" }.into(),
            ips: if ip.is_empty() { vec![] } else { vec![ip.into()] },
            enforcement: self.enforcement(Target::Container(name.into()), running),
        });
        let containers = containers.collect();
        let apps: Vec<String> = self.config.apps.iter().map(|a| a.id.clone()).collect();
        let apps = apps.into_iter().map(|id| {
            let running = self.running.contains(&id);
            let state = AppState {
                processes: usize::from(running) * 4,
                ip: running.then(|| "10.213.0.2".into()),
                last_exit: None,
                enforcement: self.enforcement(Target::App(id.clone()), running),
            };
            (id, state)
        });
        let apps = apps.collect();
        let used = self.config.tunnels.iter().filter(|t| {
            self.config.policies.iter().any(|p| p.rules.iter().any(|r| r.tunnel() == Some(&t.id)))
        });
        let tunnels = used.map(|t| {
            let (received, sent) = (self.tick * 48_211 + 1_240_000, self.tick * 3_904 + 96_000);
            (t.id.clone(), TunnelState { error: None, handshake: Some(self.tick * 3 / 2 % 120), received, sent })
        });
        let device = |name: &str, ip: &str, status: &str| Device {
            name: format!("{name}.netbird.cloud"),
            ip: ip.into(),
            status: status.into(),
        };
        let netbird = VpnState {
            interface: "wt0".into(),
            kind: "NetBird".into(),
            address: "100.92.0.1".into(),
            ranges: vec!["10.20.0.0/24".into(), "100.92.0.0/16".into()],
            devices: vec![
                device("laptop", "100.92.0.12", "Connected"),
                device("nas", "100.92.0.7", "Connected"),
                device("office-printer", "100.92.0.31", "Connecting"),
            ],
        };
        let ethernet = Adapter {
            interface: "enp5s0".into(),
            name: "enp5s0".into(),
            kind: "Ethernet".into(),
            connected: true,
            mac: "02:42:9c:1e:50:07".into(),
            addresses: vec!["192.168.1.20/24".into()],
            gateway: Some("192.168.1.1".into()),
            carries_internet: true,
            speed: Some(2500),
            received: self.tick * 310_211 + 18_240_000_000,
            sent: self.tick * 41_904 + 2_096_000_000,
            ..Default::default()
        };
        let wifi = Adapter {
            interface: "wlp4s0".into(),
            name: "wlp4s0".into(),
            kind: "Wi-Fi".into(),
            connected: true,
            mac: "02:42:9c:1e:50:08".into(),
            addresses: vec!["192.168.8.31/24".into()],
            received: 48_000_000,
            sent: 3_100_000,
            ..Default::default()
        };
        State {
            config: self.config.without_secrets(),
            adapters: vec![ethernet, wifi],
            tunnels: tunnels.collect(),
            vpns: vec![netbird],
            containers,
            trial,
            apps,
            docker_error: None,
        }
    }
}
