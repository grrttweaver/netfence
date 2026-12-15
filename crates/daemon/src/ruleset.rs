//! Turns a policy into an nftables table that lives *inside* the target's network namespace.
//!
//! Only replies are accepted on the strength of connection tracking. Packets travelling in the
//! original direction are always checked against the rules, so tightening a policy also cuts
//! connections that are already open.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::net::IpAddr;

use ipnet::IpNet;
use netfence_core::model::{Action, Direction, Peer, Policy, Protocol, Rule};
use netfence_core::proto::{Blocked, Counter};
use serde_json::Value;

use crate::tunnel::{interface, DIRECT_MARK, IF_PREFIX as TUNNELS};

pub const TABLE: &str = "netfence";

const PRIVATE4: &str = "10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16";
const PRIVATE6: &str = "fc00::/7, fe80::/10";
const SPECIAL4: &str = "0.0.0.0/8, 127.0.0.0/8, 224.0.0.0/3";
const SPECIAL6: &str = "::/127, ff00::/8";
/// Docker's embedded resolver, reachable over loopback on user-defined networks.
/// Marks connections that Docker's embedded resolver may answer although a tunnel is in use.
const PLAIN_MARK: &str = "0x6e67";
const DOCKER_DNS: &str = "127.0.0.11";

/// Facts about the machine that symbolic peers resolve to.
#[derive(Default, Clone, Debug)]
pub struct Facts {
    pub resolvers: BTreeSet<IpAddr>,
    pub host: BTreeSet<IpAddr>,
    pub containers: BTreeMap<String, Vec<IpAddr>>,
    /// VPN interface -> what it leads to.
    pub vpns: BTreeMap<String, Vec<IpNet>>,
    /// VPN device name -> address.
    pub devices: BTreeMap<String, IpAddr>,
    /// The DNS server of the tunnel that this target uses, which replaces its usual ones.
    pub tunnel_dns: Option<IpAddr>,
}

pub struct Rendered {
    pub script: String,
    pub warnings: Vec<String>,
}

pub fn render(policy: &Policy, facts: &Facts) -> Rendered {
    let mut warnings = vec![];
    let mut out = String::new();
    // "add, delete, define" in one transaction replaces the table atomically, whether or not it existed.
    let _ = write!(out, "table inet {TABLE}\ndelete table inet {TABLE}\ntable inet {TABLE} {{\n");

    for (dir, family) in [("out", "4"), ("out", "6"), ("in", "4"), ("in", "6")] {
        let _ = write!(
            out,
            "  set blocked_{dir}{family} {{\n    type ipv{family}_addr . inet_proto . inet_service\n    \
             size 256\n    flags dynamic,timeout\n    timeout 10m\n    counter\n  }}\n"
        );
    }
    for (i, rule) in policy.rules.iter().enumerate() {
        if rule.enabled && matches!(rule.peer, Peer::Domain { .. }) {
            for family in ["4", "6"] {
                let _ = write!(out, "  set {} {{\n    type ipv{family}_addr\n  }}\n", domain_set(i, family));
            }
        }
    }

    // Outbound refusals are rejected so programs fail fast; inbound ones are dropped silently. TCP gets
    // a reset, because an ICMP error that arrives during connect() only counts after a one second retry.
    for (dir, addr, verdict) in
        [("out", "daddr", "meta l4proto tcp reject with tcp reset\n    reject with icmpx type admin-prohibited"), ("in", "saddr", "drop")]
    {
        let _ = write!(
            out,
            "  chain refuse_{dir} {{\n    \
             meta l4proto {{ tcp, udp }} update @blocked_{dir}4 {{ ip {addr} . meta l4proto . th dport }}\n    \
             meta l4proto {{ tcp, udp }} update @blocked_{dir}6 {{ ip6 {addr} . meta l4proto . th dport }}\n    \
             {verdict}\n  }}\n"
        );
    }

    if policy.rules.iter().any(|r| r.tunnel().is_some()) {
        render_tunnel_support(&mut out, facts);
    }

    for direction in [Direction::Outbound, Direction::Inbound] {
        let (name, hook, interface, default) = match direction {
            Direction::Outbound => ("out", "output", "oifname", policy.outbound),
            Direction::Inbound => ("in", "input", "iifname", policy.inbound),
        };
        // The chain policy is the safety net; the last rule normally decides first.
        let fallback = if default == Action::Allow { "accept" } else { "drop" };
        let _ = write!(
            out,
            "  chain {name} {{\n    type filter hook {hook} priority 10; policy {fallback};\n"
        );
        if direction == Direction::Outbound && !policy.dns {
            let _ = writeln!(out, "    ip daddr {DOCKER_DNS} counter goto refuse_out comment \"dns\"");
        }
        let _ = write!(
            out,
            "    {interface} \"lo\" accept\n    \
             ct direction reply ct state established accept\n    \
             ct state related meta l4proto {{ icmp, ipv6-icmp }} accept\n    \
             icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert }} accept\n"
        );
        if direction == Direction::Outbound {
            match facts.tunnel_dns {
                Some(ip) => render_dns(&mut out, policy.dns, &[ip].into()),
                None => render_dns(&mut out, policy.dns, &facts.resolvers),
            }
        }
        for (i, rule) in policy.rules.iter().enumerate() {
            if rule.enabled && rule.direction == direction {
                render_rule(&mut out, i, rule, facts, &mut warnings);
            }
        }
        let _ = writeln!(out, "    counter {} comment \"default-{name}\"\n  }}", verdict(default, direction));
    }
    out.push_str("}\n");
    Rendered { script: out, warnings }
}

/// What it takes to live with two ways out. Runs before the filter chains.
fn render_tunnel_support(out: &mut String, facts: &Facts) {
    // Answers leave the way the question came in, or published ports would stop working.
    let _ = write!(
        out,
        "  chain arrive {{\n    type filter hook prerouting priority mangle;\n    \
         iifname != {{ \"lo\", \"{TUNNELS}*\" }} ct state new ct mark set {DIRECT_MARK}\n  }}\n  \
         chain route {{\n    type route hook output priority mangle;\n    \
         ct direction reply ct mark {DIRECT_MARK} meta mark set {DIRECT_MARK}\n"
    );
    let servers: Vec<String> =
        facts.resolvers.iter().filter(|ip| ip.is_ipv4() && !ip.is_loopback()).map(IpAddr::to_string).collect();
    let questions = format!("ip daddr {{ {} }} meta l4proto {{ tcp, udp }} th dport 53", servers.join(", "));
    match facts.tunnel_dns {
        Some(IpAddr::V4(dns)) => {
            out.push_str("  }\n");
            render_docker_names(out);
            let _ = write!(
                out,
                "  chain resolve {{\n    type nat hook output priority dstnat - 1;\n    \
                 ip daddr {DOCKER_DNS} meta l4proto {{ tcp, udp }} th dport 53 ct mark != {PLAIN_MARK} dnat ip to {dns}\n"
            );
            if !servers.is_empty() {
                let _ = writeln!(out, "    {questions} dnat ip to {dns}");
            }
        }
        // The tunnel has no server to offer, and the usual one cannot be reached through it.
        None if !servers.is_empty() => {
            let _ = writeln!(out, "    {questions} meta mark set {DIRECT_MARK}");
        }
        _ => {}
    }
    // The source address was picked before the detour.
    let _ = write!(
        out,
        "  }}\n  chain leave {{\n    type nat hook postrouting priority srcnat;\n    oifname \"{TUNNELS}*\" masquerade\n    \
         meta mark {DIRECT_MARK} ct direction original masquerade\n  }}\n"
    );
}

/// Docker's embedded resolver knows the other containers, but passes everything else on from the host,
/// where no tunnel applies. So it only gets to see names without a dot, which is what containers are
/// called. These rules recognise such a question: one label, then the end of the name.
fn render_docker_names(out: &mut String) {
    // The name starts after the UDP header and the 12 bytes of the DNS header.
    const NAME: usize = (8 + 12) * 8;
    let _ = write!(
        out,
        "  chain plain {{\n    ct state new ct mark set {PLAIN_MARK}\n  }}\n  chain question {{\n"
    );
    for length in 1..=63 {
        let _ = writeln!(out, "    @th,{NAME},8 {length} @th,{},8 0 goto plain", NAME + 8 * (length + 1));
    }
    // A socket that asked Docker before cannot be redirected any more.
    let _ = write!(
        out,
        "    ct mark {PLAIN_MARK} reject\n  }}\n  chain names {{\n    type filter hook output priority mangle;\n    \
         ip daddr {DOCKER_DNS} udp dport 53 jump question\n  }}\n"
    );
}

fn verdict(action: Action, direction: Direction) -> &'static str {
    match (action, direction) {
        (Action::Allow, _) => "accept",
        (Action::Deny, Direction::Outbound) => "goto refuse_out",
        (Action::Deny, Direction::Inbound) => "goto refuse_in",
    }
}

fn render_dns(out: &mut String, allowed: bool, resolvers: &BTreeSet<IpAddr>) {
    const DNS: &str = "meta l4proto { tcp, udp } th dport 53 counter";
    if !allowed {
        let _ = writeln!(out, "    {DNS} goto refuse_out comment \"dns\"");
        return;
    }
    for m in address_matches("daddr", resolvers.iter()) {
        let _ = writeln!(out, "    {m} {DNS} accept comment \"dns\"");
    }
}

fn render_rule(out: &mut String, index: usize, rule: &Rule, facts: &Facts, warnings: &mut Vec<String>) {
    let field = if rule.direction == Direction::Outbound { "daddr" } else { "saddr" };
    let peers = match &rule.peer {
        Peer::Any => vec![String::new()],
        Peer::Internet => vec![
            format!("ip {field} != {{ {PRIVATE4}, {SPECIAL4} }}"),
            format!("ip6 {field} != {{ {PRIVATE6}, {SPECIAL6} }}"),
        ],
        Peer::Private => {
            vec![format!("ip {field} {{ {PRIVATE4} }}"), format!("ip6 {field} {{ {PRIVATE6} }}")]
        }
        Peer::Host => address_matches(field, facts.host.iter()),
        Peer::Cidr { cidr } => {
            let family = if cidr.addr().is_ipv4() { "ip" } else { "ip6" };
            vec![format!("{family} {field} {}", cidr.trunc())]
        }
        Peer::Domain { .. } => {
            vec![format!("ip {field} @{}", domain_set(index, "4")), format!("ip6 {field} @{}", domain_set(index, "6"))]
        }
        Peer::Container { name } => {
            let ips = facts.containers.get(name).map(Vec::as_slice).unwrap_or_default();
            if ips.is_empty() {
                warnings.push(format!(
                    "Rule {} has no effect right now: container \"{name}\" is not running or has no address.",
                    index + 1
                ));
            }
            address_matches(field, ips.iter())
        }
        Peer::Device { name } => {
            let ip = facts.devices.get(name);
            if ip.is_none() {
                warnings.push(format!("Rule {} has no effect right now: no VPN knows \"{name}\".", index + 1));
            }
            address_matches(field, ip.into_iter())
        }
        Peer::Vpn { interface } => {
            let ranges = facts.vpns.get(interface).map(Vec::as_slice).unwrap_or_default();
            if ranges.is_empty() {
                warnings.push(format!("Rule {} has no effect right now: the VPN \"{interface}\" is down.", index + 1));
            }
            address_matches(field, IpNet::aggregate(&ranges.to_vec()).iter())
        }
        Peer::Tunnel { id } => vec![format!("oifname \"{}\"", interface(id))],
    };
    let ports = if rule.ports.0.is_empty() {
        String::new()
    } else {
        format!(" th dport {{ {} }}", rule.ports.to_string().replace(',', ", "))
    };
    let protocol = match rule.protocol {
        Protocol::Any if ports.is_empty() => "",
        Protocol::Any => "meta l4proto { tcp, udp }",
        Protocol::Tcp => "meta l4proto tcp",
        Protocol::Udp => "meta l4proto udp",
        Protocol::Icmp => "meta l4proto { icmp, ipv6-icmp }",
    };
    let verdict = verdict(rule.action, rule.direction);
    for peer in peers {
        let _ = writeln!(out, "    {peer} {protocol}{ports} counter {verdict} comment \"rule-{index}\"");
    }
}

fn address_matches<'a, T: ToString + 'a>(field: &str, ips: impl Iterator<Item = &'a T>) -> Vec<String> {
    let (v6, v4): (BTreeSet<String>, BTreeSet<String>) = ips.map(T::to_string).partition(|ip| ip.contains(':'));
    [("ip", v4), ("ip6", v6)]
        .into_iter()
        .filter(|(_, ips)| !ips.is_empty())
        .map(|(family, ips)| {
            let list: Vec<String> = ips.into_iter().collect();
            format!("{family} {field} {{ {} }}", list.join(", "))
        })
        .collect()
}

fn domain_set(rule: usize, family: &str) -> String {
    format!("domain_{rule}_v{family}")
}

/// The set elements domain rules need, given what each name has resolved to so far.
pub fn domain_elements(policy: &Policy, resolved: &BTreeMap<String, BTreeSet<IpAddr>>) -> BTreeSet<(String, IpAddr)> {
    let mut elements = BTreeSet::new();
    for (i, rule) in policy.rules.iter().enumerate().filter(|(_, r)| r.enabled) {
        if let Peer::Domain { name } = &rule.peer {
            for ip in resolved.get(name).into_iter().flatten() {
                elements.insert((domain_set(i, if ip.is_ipv4() { "4" } else { "6" }), *ip));
            }
        }
    }
    elements
}

pub fn add_elements<'a>(elements: impl Iterator<Item = &'a (String, IpAddr)>) -> String {
    elements.fold(String::new(), |mut script, (set, ip)| {
        let _ = writeln!(script, "add element inet {TABLE} {set} {{ {ip} }}");
        script
    })
}

/// Extract hit counts and recently refused peers from `nft -j list table`.
pub fn parse_stats(json: &str) -> Result<(BTreeMap<String, Counter>, Vec<Blocked>), String> {
    let root: Value = serde_json::from_str(json).map_err(|e| format!("unreadable nft output: {e}"))?;
    let mut counters: BTreeMap<String, Counter> = BTreeMap::new();
    let mut blocked = vec![];
    for item in root["nftables"].as_array().into_iter().flatten() {
        if let Some(rule) = item.get("rule") {
            let Some(comment) = rule["comment"].as_str() else { continue };
            for counter in rule["expr"].as_array().into_iter().flatten().filter_map(|e| e.get("counter")) {
                let total = counters.entry(comment.to_string()).or_default();
                total.packets += counter["packets"].as_u64().unwrap_or(0);
                total.bytes += counter["bytes"].as_u64().unwrap_or(0);
            }
        } else if let Some(set) = item.get("set") {
            let direction = match set["name"].as_str().unwrap_or("") {
                "blocked_out4" | "blocked_out6" => Direction::Outbound,
                "blocked_in4" | "blocked_in6" => Direction::Inbound,
                _ => continue,
            };
            for elem in set["elem"].as_array().into_iter().flatten().map(|e| &e["elem"]) {
                let [ip, protocol, port] = elem["val"]["concat"].as_array().map(Vec::as_slice).unwrap_or(&[]) else {
                    continue;
                };
                let (Some(ip), Some(port)) = (ip.as_str(), port.as_u64()) else { continue };
                blocked.push(Blocked {
                    direction,
                    ip: ip.to_string(),
                    protocol: match (protocol.as_str(), protocol.as_u64()) {
                        (Some(name), _) => name.to_string(),
                        (_, Some(17)) => "udp".into(),
                        _ => "tcp".into(),
                    },
                    port: port as u16,
                    packets: elem["counter"]["packets"].as_u64().unwrap_or(0),
                });
            }
        }
    }
    // Not by hit count: rows with buttons must not trade places while someone is aiming at them.
    blocked.sort_by(|a, b| (&a.ip, a.port, &a.protocol).cmp(&(&b.ip, b.port, &b.protocol)));
    Ok((counters, blocked))
}

#[cfg(test)]
mod tests {
    use super::*;
    use netfence_core::model::Config;

    fn policy(rules: Vec<Rule>) -> Policy {
        Policy {
            id: "p".into(),
            name: "p".into(),
            owner: None,
            outbound: Action::Deny,
            inbound: Action::Deny,
            dns: true,
            rules,
        }
    }

    #[test]
    fn rules_keep_their_order_and_precede_the_default() {
        let mut deny = Rule::allow_out(Peer::Cidr { cidr: "10.1.2.3/8".parse().unwrap() }, "");
        deny.action = Action::Deny;
        let mut allow = Rule::allow_out(Peer::Any, "");
        allow.protocol = Protocol::Tcp;
        allow.ports = "443,8000-8010".parse().unwrap();
        let s = render(&policy(vec![deny, allow]), &Facts::default()).script;
        let at = |needle: &str| s.find(needle).unwrap_or_else(|| panic!("{needle} missing in\n{s}"));
        assert!(at("ip daddr 10.0.0.0/8  counter goto refuse_out comment \"rule-0\"")
            < at("meta l4proto tcp th dport { 443, 8000-8010 } counter accept comment \"rule-1\""));
        assert!(at("comment \"rule-1\"") < at("goto refuse_out comment \"default-out\""));
    }

    #[test]
    fn disabled_rules_and_unresolvable_peers_emit_nothing() {
        let mut off = Rule::allow_out(Peer::Any, "");
        off.enabled = false;
        let gone = Rule::allow_out(Peer::Container { name: "db".into() }, "");
        let r = render(&policy(vec![off, gone]), &Facts::default());
        assert!(!r.script.contains("rule-"));
        assert_eq!(r.warnings.len(), 1);
    }

    #[test]
    fn dns_off_also_closes_the_embedded_resolver_before_loopback() {
        let mut p = policy(vec![]);
        p.dns = false;
        let s = render(&p, &Facts::default()).script;
        assert!(s.find(DOCKER_DNS).unwrap() < s.find("oifname \"lo\" accept").unwrap());
        assert!(s.contains("th dport 53 counter goto refuse_out"));
    }

    #[test]
    fn domain_elements_follow_rule_index_and_family() {
        let p = policy(vec![Rule::allow_out(Peer::Any, ""), Rule::allow_out(Peer::Domain { name: "a.com".into() }, "")]);
        let ips: BTreeSet<IpAddr> = ["1.1.1.1".parse().unwrap(), "2606:4700::1".parse().unwrap()].into();
        let e = domain_elements(&p, &[("a.com".to_string(), ips)].into());
        let script = add_elements(e.iter());
        assert!(script.contains("domain_1_v4 { 1.1.1.1 }") && script.contains("domain_1_v6 { 2606:4700::1 }"));
    }

    #[test]
    fn tunnels_match_by_interface_and_bring_their_dns() {
        let p = policy(vec![Rule::allow_out(Peer::Tunnel { id: "home".into() }, "")]);
        let mut facts = Facts { resolvers: ["192.168.1.1".parse().unwrap()].into(), ..Default::default() };
        let direct = render(&p, &facts).script;
        assert!(direct.contains("ip daddr { 192.168.1.1 } meta l4proto { tcp, udp } th dport 53 meta mark set"));
        facts.tunnel_dns = Some("10.64.0.1".parse().unwrap());
        let s = render(&p, &facts).script;
        assert!(s.contains(&format!("oifname \"{}\"  counter accept", interface("home"))));
        assert!(s.contains("th dport 53 dnat ip to 10.64.0.1") && s.contains("ip daddr { 10.64.0.1 } meta l4proto"));
        assert!(!render(&policy(vec![]), &facts).script.contains("nat hook"));
    }

    #[test]
    fn vpn_ranges_never_overlap() {
        let p = policy(vec![Rule::allow_out(Peer::Vpn { interface: "wt0".into() }, "")]);
        let ranges = ["100.92.0.0/16", "100.92.0.7/32", "10.1.0.0/24"].map(|r| r.parse().unwrap()).to_vec();
        let s = render(&p, &Facts { vpns: [("wt0".to_string(), ranges)].into(), ..Default::default() }).script;
        assert!(s.contains("ip daddr { 10.1.0.0/24, 100.92.0.0/16 }"), "{s}");
        assert_eq!(render(&p, &Facts::default()).warnings.len(), 1);
    }

    #[test]
    fn default_policies_render() {
        for p in Config::default().policies {
            assert!(render(&p, &Facts::default()).script.ends_with("}\n"));
        }
    }
}
