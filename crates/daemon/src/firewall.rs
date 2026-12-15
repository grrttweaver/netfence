//! Reads the firewall rules of this machine, whoever loaded them, and works out what they mean. They are never changed.
//!
//! What iptables manages is read with `iptables-save`: `nft` sees those tables too, but leaves out most
//! of what their rules check. Everything else comes from `nft`. Anything without a meaning we know
//! is passed on in the words of the tool, so that no rule looks broader than it is.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use netfence_core::proto::{Firewall, FirewallList, FirewallRule, Traffic, Verdict, THIS_MACHINE};
use serde_json::Value;

use crate::sys::{log, run};

/// Enough for anything a person would read through.
const MAX_RULES: usize = 2000;
/// Chains can refer to each other so often that following them would take forever.
const MAX_STEPS: usize = 50_000;
const MAX_DEPTH: usize = 32;

const ANSWERS: &str = "answers on open connections";
const INVALID: &str = "packets that belong to no connection";
const FORWARDED: &str = "ports that are forwarded";
const NEIGHBOURS: &str = "IPv6 neighbour discovery";

#[derive(Clone, Debug, Default, PartialEq)]
enum Then {
    /// It only counts, logs or marks.
    #[default]
    Nothing,
    Decide(Verdict, String),
    Jump(String),
    /// Like a jump, but without coming back.
    Goto(String),
    Return,
}

#[derive(Clone, Debug, Default)]
struct Rule {
    traffic: Traffic,
    then: Then,
    family: String,
    comment: String,
    packets: Option<u64>,
    text: String,
}

#[derive(Debug, Default)]
struct Chain {
    /// Hook, priority and policy, for those that the kernel itself calls.
    base: Option<(String, i64, Verdict)>,
    rules: Vec<Rule>,
}

#[derive(Debug, Default)]
struct Table {
    program: &'static str,
    name: String,
    family: &'static str,
    chains: BTreeMap<String, Chain>,
}

pub fn read() -> Result<Firewall, String> {
    let json = run(None, "nft", &["-j", "-t", "list", "ruleset"], None)?;
    let json: Value = serde_json::from_str(&json).map_err(|e| format!("unreadable nft output: {e}"))?;
    // The JSON has no readable form of the rules. Both know them by their handles.
    let text = run(None, "nft", &["-a", "-t", "list", "ruleset"], None).unwrap_or_default();
    let mut problems = vec![];
    let mut tables = vec![];
    let mut theirs = BTreeSet::new();
    for (family, program, names) in [("ip", "iptables", "ip_tables_names"), ("ip6", "ip6tables", "ip6_tables_names")] {
        let version = run(None, &format!("{program}-save"), &["--version"], None).unwrap_or_default();
        let save = |flavor: &str, plain: bool| {
            let exact = run(None, &format!("{program}-{flavor}-save"), &["-c"], None);
            if plain { exact.or_else(|_| run(None, &format!("{program}-save"), &["-c"], None)) } else { exact }
        };
        let mut take = |saved: Result<String, String>, what: &str| match saved {
            Ok(text) => {
                let found = parse_iptables(&text, family);
                let names: Vec<String> = found.iter().map(|t| t.name.clone()).collect();
                tables.extend(found);
                names
            }
            Err(e) => {
                log(e);
                problems.push(format!("The {what} rules could not be read in full, because {program}-save does not work here."));
                vec![]
            }
        };
        // Asking is only safe for what exists: the tools may load kernel modules for the rest.
        let shared = items(&json, "table").any(|t| t["family"] == family && t["name"].as_str().is_some_and(is_iptables));
        if shared {
            let names = take(save("nft", version.contains("nf_tables")), program);
            theirs.extend(names.into_iter().map(|name| (family.to_string(), name)));
        }
        if fs::read_to_string(format!("/proc/net/{names}")).is_ok_and(|names| !names.trim().is_empty()) {
            take(save("legacy", !version.contains("nf_tables")), &format!("older {program}"));
        }
    }
    tables.extend(parse_nft(&json, &text, &theirs));
    let mut firewall = explain(&tables);
    firewall.problems = problems;
    Ok(firewall)
}

fn is_iptables(table: &str) -> bool {
    ["filter", "nat", "mangle", "raw", "security"].contains(&table)
}

// ---- iptables ---------------------------------------------------------------------------------

/// The output of `iptables-save -c`, or of `ip6tables-save -c`.
fn parse_iptables(text: &str, family: &str) -> Vec<Table> {
    let mut tables: Vec<Table> = vec![];
    for line in text.lines() {
        if let Some(name) = line.strip_prefix('*') {
            let family = if family == "ip" { "IPv4" } else { "IPv6" };
            tables.push(Table { program: "iptables", name: name.into(), family, ..Default::default() });
            continue;
        }
        let Some(table) = tables.last_mut() else { continue };
        if let Some(rest) = line.strip_prefix(':') {
            let mut words = rest.split_whitespace();
            let (Some(chain), Some(policy)) = (words.next(), words.next()) else { continue };
            let priority = match (table.name.as_str(), chain) {
                ("raw", _) => -300,
                ("mangle", _) => -150,
                ("nat", "PREROUTING" | "OUTPUT") => -100,
                ("nat", _) => 100,
                ("security", _) => 50,
                _ => 0,
            };
            let verdict = if policy == "DROP" { Verdict::Drop } else { Verdict::Allow };
            let base = (policy != "-").then(|| (chain.to_lowercase(), priority, verdict));
            table.chains.insert(chain.into(), Chain { base, rules: vec![] });
            continue;
        }
        let (count, rule) = match line.strip_prefix('[').and_then(|l| l.split_once("] ")) {
            Some((count, rule)) => (count.split(':').next().and_then(|n| n.parse().ok()), rule),
            None => (None, line),
        };
        let words = split(rule);
        if let [add, chain, rest @ ..] = &words[..] {
            if add == "-A" {
                let rule = Rule { packets: count, text: rule.into(), ..iptables_rule(rest) };
                table.chains.entry(chain.clone()).or_default().rules.push(rule);
            }
        }
    }
    tables
}

/// Words the way a shell sees them, with quotes resolved.
fn split(line: &str) -> Vec<String> {
    let mut words = vec![];
    let mut word: Option<String> = None;
    let mut quoted = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                quoted = !quoted;
                word.get_or_insert_default();
            }
            '\\' => word.get_or_insert_default().extend(chars.next()),
            c if c.is_whitespace() && !quoted => words.extend(word.take()),
            c => word.get_or_insert_default().push(c),
        }
    }
    words.extend(word);
    words
}

fn iptables_rule(words: &[String]) -> Rule {
    let mut rule = Rule::default();
    let t = &mut rule.traffic;
    let (mut seconds, mut hits) = (String::new(), None);
    let mut not = false;
    let mut module = "";
    let mut i = 0;
    while let Some(word) = words.get(i).map(String::as_str) {
        i += 1;
        if word == "!" {
            not = true;
            continue;
        }
        let option = |w: &&String| !w.starts_with('-') && *w != "!";
        // A comment may look like anything.
        let count = if word == "--comment" { 1 } else { words[i..].iter().take_while(option).count() };
        let values = &words[i..(i + count).min(words.len())];
        i += count;
        let value = values.join(" ");
        let list = || value.split(',').map(tidy).filter(|v| !v.is_empty()).collect::<Vec<_>>();
        let no = if std::mem::take(&mut not) { "not " } else { "" };
        let plain = no.is_empty();
        match word {
            "-s" | "--src-range" if plain => t.from = list(),
            "-d" | "--dst-range" if plain => t.to = list(),
            "-s" | "--src-range" => t.conditions.push(format!("not from {}", tidy(&value))),
            "-d" | "--dst-range" => t.conditions.push(format!("not to {}", tidy(&value))),
            "-i" if plain => t.input = value.replace('+', "*"),
            "-o" if plain => t.output = value.replace('+', "*"),
            "-i" => t.conditions.push(format!("not arriving on {}", value.replace('+', "*"))),
            "-o" => t.conditions.push(format!("not leaving on {}", value.replace('+', "*"))),
            "-p" if plain => t.protocol = protocol(&value),
            "-p" => t.conditions.push(format!("not {}", protocol(&value))),
            "-m" => {
                module = values.first().map_or("", String::as_str);
                // Checks without any options, which would otherwise go unnoticed.
                let alone = words.get(i).is_none_or(|next| ["-m", "-j", "-g"].contains(&next.as_str()));
                if alone && !["tcp", "udp"].contains(&module) {
                    t.conditions.push(format!("-m {module}"));
                }
            }
            "--dport" | "--dports" if plain => t.ports = value.split(',').map(|p| p.replace(':', "-")).collect(),
            "--dport" | "--dports" => t.conditions.push(format!("not port {}", value.replace(':', "-"))),
            "--sport" | "--sports" => t.conditions.push(format!("{no}from port {}", value.replace(':', "-"))),
            "--ctstate" | "--state" => t.conditions.extend(states(value.split(','), plain)),
            "--dst-type" if plain && value == "LOCAL" => t.to = vec![THIS_MACHINE.into()],
            "--dst-type" => t.conditions.push(format!("{no}to a {} address", value.to_lowercase())),
            "--src-type" => t.conditions.push(format!("{no}from a {} address", value.to_lowercase())),
            "--match-set" => {
                let name = format!("set {}", values.first().map_or("", String::as_str));
                match values.get(1).map(String::as_str) {
                    Some("src") if plain => t.from = vec![name],
                    Some("dst") if plain => t.to = vec![name],
                    Some("src") => t.conditions.push(format!("not from {name}")),
                    Some("dst") => t.conditions.push(format!("not to {name}")),
                    other => t.conditions.push(format!("{no}in {name} by {}", other.unwrap_or_default())),
                }
            }
            "--icmp-type" | "--icmpv6-type" => t.conditions.push(format!("{no}{}", icmp(&value, word == "--icmpv6-type"))),
            "--limit" => t.conditions.push(format!("at most {}", value.replace('/', " per "))),
            "--limit-burst" => {}
            "--comment" => rule.comment = value,
            "--seconds" if module == "recent" => seconds = value,
            "--hitcount" if module == "recent" => hits = Some(value),
            // Says where the list is kept, not what is checked. The check itself is below.
            "--set" | "--name" | "--mask" | "--rsource" | "--rdest" if module == "recent" => {}
            "--update" | "--rcheck" if module == "recent" && plain && words.iter().any(|w| w == "--hitcount") => {}
            "-j" | "-g" => {
                rule.then = iptables_target(word, values, &words[i..]);
                break;
            }
            _ => t.conditions.push(format!("{}{word} {value}", if plain { "" } else { "! " }).trim().into()),
        }
    }
    if let Some(hits) = hits {
        let time = if seconds.is_empty() { String::new() } else { format!(" within {seconds} s") };
        rule.traffic.conditions.push(format!("{hits} or more attempts{time}"));
    }
    rule
}

fn iptables_target(word: &str, name: &[String], options: &[String]) -> Then {
    let name = name.first().map_or("", String::as_str);
    let option = |key: &str| options.iter().position(|o| o == key).and_then(|i| options.get(i + 1)).cloned();
    match name {
        _ if word == "-g" => Then::Goto(name.into()),
        "ACCEPT" => Then::Decide(Verdict::Allow, String::new()),
        "DROP" => Then::Decide(Verdict::Drop, String::new()),
        "REJECT" => Then::Decide(Verdict::Reject, String::new()),
        "RETURN" => Then::Return,
        "DNAT" => Then::Decide(Verdict::Forward, option("--to-destination").unwrap_or_default()),
        "REDIRECT" => {
            let port = option("--to-ports").map(|p| format!("port {p} of ")).unwrap_or_default();
            Then::Decide(Verdict::Forward, format!("{port}{THIS_MACHINE}"))
        }
        "MASQUERADE" | "SNAT" => Then::Decide(Verdict::Masquerade, option("--to-source").unwrap_or_default()),
        "NFQUEUE" | "QUEUE" => Then::Decide(Verdict::Other, "Left to a program to decide".into()),
        "TPROXY" => Then::Decide(Verdict::Other, "Handed to a proxy".into()),
        // Either a chain, or something like LOG that decides nothing. There is no chain for those.
        name => Then::Jump(name.into()),
    }
}

// ---- Common vocabulary ------------------------------------------------------------------------

/// Nothing for "every address", and single addresses without the size of their network.
fn tidy(address: &str) -> String {
    if matches!(address, "0.0.0.0/0" | "::/0") {
        return String::new();
    }
    let single = address.strip_suffix("/32").filter(|a| !a.contains(':')).or(address.strip_suffix("/128"));
    single.unwrap_or(address).into()
}

fn protocol(name: &str) -> String {
    match name {
        "all" | "0" => String::new(),
        "icmp" | "icmpv6" | "ipv6-icmp" | "icmp6" => "ICMP".into(),
        other => other.to_uppercase(),
    }
}

fn states<'a>(states: impl Iterator<Item = &'a str>, plain: bool) -> Option<String> {
    let states: Vec<String> = states.map(str::to_lowercase).collect();
    let only = |known: &[&str]| states.iter().all(|s| known.contains(&s.as_str()));
    match () {
        _ if !plain => Some(format!("not {}", states.join(" or "))),
        // Every connection starts out new, so this says nothing about which ones are meant.
        _ if states.iter().any(|s| s == "new") => None,
        _ if only(&["established", "related"]) => Some(ANSWERS.into()),
        _ if only(&["invalid"]) => Some(INVALID.into()),
        _ if only(&["dnat"]) => Some(FORWARDED.into()),
        _ => Some(states.join(" or ")),
    }
}

/// By number, as iptables has it, or by name, as nftables does.
fn icmp(kind: &str, v6: bool) -> String {
    match kind {
        "echo-request" => "ping".into(),
        "8" if !v6 => "ping".into(),
        "128" if v6 => "ping".into(),
        "133" | "134" | "135" | "136" | "137" if v6 => NEIGHBOURS.into(),
        _ if kind.split(", ").all(|k| k.starts_with("nd-")) => NEIGHBOURS.into(),
        _ => format!("type {kind}"),
    }
}

// ---- nftables ---------------------------------------------------------------------------------

fn items<'a>(json: &'a Value, kind: &'a str) -> impl Iterator<Item = &'a Value> {
    json["nftables"].as_array().into_iter().flatten().filter_map(move |item| item.get(kind))
}

fn parse_nft(json: &Value, text: &str, skip: &BTreeSet<(String, String)>) -> Vec<Table> {
    let key = |item: &Value, name: &str| {
        let part = |field: &str| item[field].as_str().unwrap_or_default().to_string();
        (part("family"), part(name))
    };
    let mut tables: BTreeMap<(String, String), Table> = BTreeMap::new();
    for item in items(json, "table") {
        let key = key(item, "name");
        if skip.contains(&key) {
            continue;
        }
        let family = match key.0.as_str() {
            "ip" => "IPv4",
            "ip6" => "IPv6",
            _ => "",
        };
        tables.insert(key.clone(), Table { program: "nftables", name: key.1, family, ..Default::default() });
    }
    for item in items(json, "chain") {
        let key = key(item, "table");
        let Some(table) = tables.get_mut(&key) else { continue };
        let base = item["hook"].as_str().map(|hook| {
            let hook = if matches!(key.0.as_str(), "ip" | "ip6" | "inet") { hook } else { "other" };
            let policy = if item["policy"] == "drop" { Verdict::Drop } else { Verdict::Allow };
            (hook.to_string(), item["prio"].as_i64().unwrap_or(0), policy)
        });
        let name = item["name"].as_str().unwrap_or_default().to_string();
        table.chains.insert(name, Chain { base, rules: vec![] });
    }
    let texts = rule_texts(text);
    for item in items(json, "rule") {
        let key = key(item, "table");
        let Some(table) = tables.get_mut(&key) else { continue };
        let Some(chain) = item["chain"].as_str().and_then(|c| table.chains.get_mut(c)) else { continue };
        let handle = item["handle"].as_u64().unwrap_or(0);
        let text = texts.get(&(key.0, key.1, handle)).cloned().unwrap_or_else(|| item["expr"].to_string());
        for rule in nft_rule(&item["expr"]) {
            let comment = item["comment"].as_str().unwrap_or_default().into();
            chain.rules.push(Rule { text: text.clone(), comment, ..rule });
        }
    }
    tables.into_values().collect()
}

/// The lines of `nft -a list ruleset` by family, table and handle.
fn rule_texts(text: &str) -> BTreeMap<(String, String, u64), String> {
    let mut texts = BTreeMap::new();
    let mut table = (String::new(), String::new());
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("table ") {
            let mut words = rest.split_whitespace();
            table = (words.next().unwrap_or_default().into(), words.next().unwrap_or_default().into());
        } else if let Some((rule, handle)) = line.rsplit_once(" # handle ") {
            if let Ok(handle) = handle.trim().parse() {
                texts.insert((table.0.clone(), table.1.clone(), handle), rule.trim().to_string());
            }
        }
    }
    texts
}

/// Usually one, but a verdict map stands for a rule per entry.
fn nft_rule(expr: &Value) -> Vec<Rule> {
    let mut rule = Rule::default();
    let mut cases: Vec<Rule> = vec![];
    for statement in expr.as_array().into_iter().flatten() {
        let Some((kind, body)) = statement.as_object().and_then(|o| o.iter().next()) else { continue };
        match kind.as_str() {
            "match" => {
                let op = body["op"].as_str().unwrap_or_default();
                nft_match(&mut rule, op, &body["left"], &body["right"]);
            }
            "counter" => rule.packets = body["packets"].as_u64(),
            "limit" => {
                let word = if body["inv"] == true { "more than" } else { "at most" };
                let per = body["per"].as_str().unwrap_or("second");
                rule.traffic.conditions.push(format!("{word} {} per {per}", body["rate"]));
            }
            "vmap" => match body["data"]["set"].as_array() {
                Some(entries) => {
                    for entry in entries {
                        let mut case = rule.clone();
                        nft_match(&mut case, "==", &body["key"], &entry[0]);
                        case.then = nft_verdict(&entry[1]).unwrap_or_default();
                        cases.push(case);
                    }
                }
                None => rule.then = Then::Decide(Verdict::Other, "Depends on a table of verdicts".into()),
            },
            "log" | "comment" | "mangle" | "notrack" | "flow" => {}
            _ => match nft_verdict(statement) {
                Some(then) => rule.then = then,
                // May well narrow down what the rule applies to.
                None => {
                    let name = body["name"].as_str().map(|n| format!(" {n}")).unwrap_or_default();
                    rule.traffic.conditions.push(format!("{kind}{name}"));
                }
            },
        }
    }
    // What none of the cases fit goes on to the next rule.
    if cases.is_empty() { vec![rule] } else { cases }
}

fn nft_verdict(statement: &Value) -> Option<Then> {
    let (kind, body) = statement.as_object()?.iter().next()?;
    let target = || body["target"].as_str().unwrap_or_default().to_string();
    let place = || {
        let address = values(&body["addr"]).join(", ");
        match values(&body["port"]).join(", ") {
            port if port.is_empty() => address,
            port if address.is_empty() => format!("port {port} of {THIS_MACHINE}"),
            port if address.contains(':') => format!("[{address}]:{port}"),
            port => format!("{address}:{port}"),
        }
    };
    Some(match kind.as_str() {
        "accept" => Then::Decide(Verdict::Allow, String::new()),
        "drop" => Then::Decide(Verdict::Drop, String::new()),
        "reject" => Then::Decide(Verdict::Reject, String::new()),
        "jump" => Then::Jump(target()),
        "goto" => Then::Goto(target()),
        "return" => Then::Return,
        "continue" => Then::Nothing,
        "dnat" => Then::Decide(Verdict::Forward, place()),
        "redirect" => Then::Decide(Verdict::Forward, Some(place()).filter(|p| !p.is_empty()).unwrap_or(THIS_MACHINE.into())),
        "masquerade" => Then::Decide(Verdict::Masquerade, String::new()),
        "snat" => Then::Decide(Verdict::Masquerade, place()),
        "queue" => Then::Decide(Verdict::Other, "Left to a program to decide".into()),
        "tproxy" => Then::Decide(Verdict::Other, "Handed to a proxy".into()),
        _ => return None,
    })
}

/// The values on one side of a comparison, in words.
fn values(value: &Value) -> Vec<String> {
    let pair = |v: &Value| [&v[0], &v[1]].map(|v| values(v).join(" ")).join("-");
    match value {
        Value::Null => vec![],
        Value::Array(all) => all.iter().flat_map(values).collect(),
        Value::String(s) => vec![s.strip_prefix('@').map_or_else(|| s.clone(), |name| format!("set {name}"))],
        Value::Object(o) => match o.iter().next() {
            Some((kind, v)) => match kind.as_str() {
                "set" => values(v),
                "range" => vec![pair(v)],
                "prefix" => vec![format!("{}/{}", v["addr"].as_str().unwrap_or_default(), v["len"])],
                "elem" => values(&v["val"]),
                "concat" => vec![v.as_array().into_iter().flatten().flat_map(values).collect::<Vec<_>>().join(" and ")],
                _ => vec![value.to_string()],
            },
            None => vec![],
        },
        other => vec![other.to_string()],
    }
}

fn nft_match(rule: &mut Rule, op: &str, left: &Value, right: &Value) {
    let t = &mut rule.traffic;
    let (kind, what) = left.as_object().and_then(|o| o.iter().next()).map_or(("", &Value::Null), |(k, v)| (k.as_str(), v));
    let field = what["field"].as_str().or(what["key"].as_str()).or(what["result"].as_str()).unwrap_or_default();
    let layer = what["protocol"].as_str().unwrap_or_default();
    let found: Vec<String> = values(right).iter().map(|v| tidy(v)).filter(|v| !v.is_empty()).collect();
    let text = found.join(", ");
    let (plain, no) = match op {
        "==" | "in" => (true, ""),
        "!=" => (false, "not "),
        _ => {
            let name = [layer, if layer.is_empty() { kind } else { "" }, field].join(" ");
            t.conditions.push(format!("{} {op} {text}", name.split_whitespace().collect::<Vec<_>>().join(" ")));
            return;
        }
    };
    if matches!((kind, field), ("payload", "dport" | "sport")) && ["tcp", "udp", "sctp", "dccp"].contains(&layer) {
        t.protocol = protocol(layer);
    }
    match (kind, layer, field) {
        ("payload", "ip" | "ip6", "saddr") if plain => t.from = found,
        ("payload", "ip" | "ip6", "daddr") if plain => t.to = found,
        ("payload", "ip" | "ip6", "saddr") => t.conditions.push(format!("not from {text}")),
        ("payload", "ip" | "ip6", "daddr") => t.conditions.push(format!("not to {text}")),
        ("payload", _, "dport") if plain => t.ports = found,
        ("payload", _, "dport") => t.conditions.push(format!("not port {text}")),
        ("payload", _, "sport") => t.conditions.push(format!("{no}from port {text}")),
        ("payload", "ip", "protocol") | ("payload", "ip6", "nexthdr") | ("meta", _, "l4proto") => {
            let names: BTreeSet<String> = found.iter().map(|p| protocol(p)).collect();
            let names = names.into_iter().collect::<Vec<_>>().join(" and ");
            if plain { t.protocol = names } else { t.conditions.push(format!("not {names}")) }
        }
        ("payload", "icmp" | "icmpv6", "type") => {
            t.protocol = "ICMP".into();
            t.conditions.push(format!("{no}{}", icmp(&text, layer == "icmpv6")));
        }
        ("meta", _, "iif" | "iifname") if plain => t.input = text,
        ("meta", _, "oif" | "oifname") if plain => t.output = text,
        ("meta", _, "iif" | "iifname") => t.conditions.push(format!("not arriving on {text}")),
        ("meta", _, "oif" | "oifname") => t.conditions.push(format!("not leaving on {text}")),
        ("meta", _, "nfproto") if plain && found.len() == 1 => {
            rule.family = if text == "ipv4" { "IPv4" } else { "IPv6" }.into();
        }
        ("ct", _, "state" | "status") => t.conditions.extend(states(found.iter().map(String::as_str), plain)),
        ("fib", _, "type") if what["flags"] == serde_json::json!(["daddr"]) => match text.as_str() {
            "local" if plain => t.to = vec![THIS_MACHINE.into()],
            _ => t.conditions.push(format!("{no}to a {text} address")),
        },
        ("fib", _, "oif") if text == "false" => t.conditions.push("no way back to the sender".into()),
        _ => {
            let name = match kind {
                "payload" => format!("{layer} {field}"),
                "meta" | "ct" | "fib" => format!("{kind} {field}"),
                _ => left.to_string(),
            };
            t.conditions.push(format!("{no}{name} {text}"));
        }
    }
}

// ---- What it comes to -------------------------------------------------------------------------

struct Walk<'a> {
    table: &'a Table,
    list: FirewallList,
    /// Set once something decides about everything that is left.
    closed: bool,
    steps: usize,
}

fn explain(tables: &[Table]) -> Firewall {
    let mut firewall = Firewall::default();
    for table in tables {
        for (name, chain) in &table.chains {
            let Some((hook, priority, policy)) = &chain.base else { continue };
            let list = FirewallList {
                program: table.program.into(),
                table: table.name.clone(),
                chain: name.clone(),
                hook: hook.clone(),
                priority: *priority,
                family: table.family.into(),
                otherwise: *policy,
                ..Default::default()
            };
            let mut walk = Walk { table, list, closed: false, steps: 0 };
            walk.chain(name, &mut vec![], &Traffic::default());
            if walk.steps > MAX_STEPS {
                firewall.problems.push(format!("{} {} is too large to show in full.", table.name, name));
            }
            match firewall.lists.iter_mut().find(|l| is_twin(l, &walk.list)) {
                Some(twin) => merge(twin, walk.list),
                None => firewall.lists.push(walk.list),
            }
        }
    }
    firewall.lists.retain(|l| !l.rules.is_empty() || l.otherwise != Verdict::Allow);
    firewall.lists.sort_by_key(|l| l.priority);
    let mut room = MAX_RULES;
    for list in &mut firewall.lists {
        firewall.omitted += list.rules.len().saturating_sub(room);
        list.rules.truncate(room);
        room -= list.rules.len();
    }
    firewall
}

impl Walk<'_> {
    /// Go through a chain the way a packet would that fits `so_far`. Returns whether none gets past it.
    fn chain(&mut self, name: &str, path: &mut Vec<String>, so_far: &Traffic) -> bool {
        let Some(chain) = self.table.chains.get(name).filter(|_| path.len() < MAX_DEPTH) else {
            self.list.passive += 1;
            return false;
        };
        path.push(name.into());
        let mut here = so_far.clone();
        // Whether anything left early, towards the rules after the one that led here.
        let mut leaks = false;
        let mut sealed = false;
        for (i, rule) in chain.rules.iter().enumerate() {
            self.steps += 1;
            if self.closed || self.steps > MAX_STEPS {
                break;
            }
            let always = rule.traffic == Traffic::default() && rule.family.is_empty();
            let traffic = narrow(&here, &rule.traffic);
            match &rule.then {
                Then::Nothing => self.list.passive += 1,
                Then::Decide(verdict, target) => {
                    self.decide(*verdict, target, traffic, rule, path);
                    if always {
                        sealed = !leaks;
                        break;
                    }
                }
                Then::Jump(to) => {
                    if self.chain(to, path, &traffic) && always {
                        sealed = !leaks;
                        break;
                    }
                }
                Then::Goto(to) => {
                    // "eth0 goes there" in front of "everything goes there" makes no difference.
                    if chain.rules.get(i + 1).is_some_and(|next| next.then == rule.then && next.traffic == Traffic::default()) {
                        continue;
                    }
                    let all = self.chain(to, path, &traffic);
                    if always {
                        sealed = all && !leaks;
                        break;
                    }
                    if !all {
                        leaks = true;
                        here.conditions.push(unless(rule));
                    }
                }
                Then::Return => {
                    if always {
                        break;
                    }
                    leaks = true;
                    here.conditions.push(unless(rule));
                }
            }
        }
        path.pop();
        sealed
    }

    fn decide(&mut self, verdict: Verdict, target: &str, traffic: Traffic, rule: &Rule, path: &[String]) {
        let decides_access = matches!(verdict, Verdict::Allow | Verdict::Drop | Verdict::Reject);
        if decides_access && traffic == Traffic::default() && rule.family.is_empty() {
            self.list.otherwise = verdict;
            self.closed = true;
            return;
        }
        let owner = owner(self.table, path, &traffic);
        self.list.rules.push(FirewallRule {
            verdict,
            target: target.into(),
            routine: is_routine(owner, &self.table.name, path, &traffic, verdict),
            owner: owner.into(),
            family: if rule.family.is_empty() { self.table.family.into() } else { rule.family.clone() },
            comment: rule.comment.clone(),
            packets: rule.packets,
            chain: path.last().cloned().unwrap_or_default(),
            text: rule.text.clone(),
            traffic,
        });
    }
}

fn unless(rule: &Rule) -> String {
    let parts = [rule.family.clone(), rule.traffic.to_string()];
    format!("unless {}", parts.iter().filter(|p| !p.is_empty()).cloned().collect::<Vec<_>>().join(" "))
}

/// What fits both. Where the two name different things, the one further out becomes a condition.
fn narrow(outer: &Traffic, inner: &Traffic) -> Traffic {
    let mut both = inner.clone();
    let mut conditions = outer.conditions.clone();
    let mut list = |outer: &Vec<String>, inner: &mut Vec<String>, word: &str| {
        if inner.is_empty() {
            *inner = outer.clone();
        } else if !outer.is_empty() && outer != inner {
            conditions.push(format!("{word} {}", outer.join(", ")));
        }
    };
    list(&outer.from, &mut both.from, "from");
    list(&outer.to, &mut both.to, "to");
    list(&outer.ports, &mut both.ports, "port");
    let mut one = |outer: &String, inner: &mut String, word: &str| {
        if inner.is_empty() {
            *inner = outer.clone();
        } else if !outer.is_empty() && outer != inner {
            conditions.push(format!("{word}{outer}"));
        }
    };
    one(&outer.input, &mut both.input, "arriving on ");
    one(&outer.output, &mut both.output, "leaving on ");
    one(&outer.protocol, &mut both.protocol, "");
    for condition in &inner.conditions {
        if !conditions.contains(condition) {
            conditions.push(condition.clone());
        }
    }
    both.conditions = conditions;
    both
}

/// The program behind a rule, by the names that it gives its chains and tables.
fn owner(table: &Table, path: &[String], traffic: &Traffic) -> &'static str {
    const CHAINS: [(&str, &str); 14] = [
        ("ufw", "UFW"),
        ("DOCKER", "Docker"),
        ("f2b-", "fail2ban"),
        ("KUBE-", "Kubernetes"),
        ("cali-", "Calico"),
        ("CILIUM", "Cilium"),
        ("FLANNEL", "Flannel"),
        ("LIBVIRT", "libvirt"),
        ("NETAVARK", "Podman"),
        ("CNI-", "Podman or Kubernetes"),
        ("CROWDSEC", "CrowdSec"),
        ("NETBIRD", "NetBird"),
        ("ts-", "Tailscale"),
        ("sshguard", "SSHGuard"),
    ];
    const TABLES: [(&str, &str); 11] = [
        ("firewalld", "firewalld"),
        ("docker", "Docker"),
        ("netfence", "Netfence"),
        ("netbird", "NetBird"),
        ("f2b", "fail2ban"),
        ("crowdsec", "CrowdSec"),
        ("libvirt", "libvirt"),
        ("netavark", "Podman"),
        ("lxd", "LXD"),
        ("incus", "Incus"),
        ("sshguard", "SSHGuard"),
    ];
    let named = |name: &str, known: &[(&str, &'static str)]| {
        known.iter().find(|(start, _)| name.starts_with(start)).map(|(_, owner)| *owner)
    };
    // Docker's own rules often only say which bridge is not meant.
    let excluded = traffic.conditions.iter().filter_map(|c| c.strip_prefix("not leaving on ").or(c.strip_prefix("not arriving on ")));
    let interfaces: Vec<&str> = [traffic.input.as_str(), &traffic.output].into_iter().chain(excluded).collect();
    if interfaces.iter().any(|i| i.starts_with("nfv")) {
        return "Netfence";
    }
    let bridge = |name: &str| {
        let id = name.strip_prefix("br-").unwrap_or_default();
        name.starts_with("docker") || (id.len() == 12 && id.chars().all(|c| c.is_ascii_hexdigit()))
    };
    let chain = path.iter().rev().find_map(|chain| named(chain, &CHAINS));
    chain
        .or_else(|| named(&table.name, &TABLES).filter(|_| table.program == "nftables"))
        .or_else(|| interfaces.iter().any(|i| bridge(i)).then_some("Docker"))
        .unwrap_or(table.program)
}

fn is_routine(owner: &str, table: &str, path: &[String], traffic: &Traffic, verdict: Verdict) -> bool {
    let known = [ANSWERS, INVALID, FORWARDED, NEIGHBOURS];
    let housekeeping = traffic.conditions.iter().any(|c| known.contains(&c.as_str()));
    // A container that reaches itself by way of the host.
    let hairpin = verdict == Verdict::Masquerade && !traffic.from.is_empty() && traffic.from == traffic.to;
    let generated = match owner {
        // What people ask UFW for ends up in these, and nothing else does.
        "UFW" => !path.iter().any(|c| c.starts_with("ufw-user-") || c.starts_with("ufw6-user-")),
        "firewalld" => {
            let zone = |c: &String| ["_IN_", "_FWD_", "_OUT_", "nat_P"].iter().any(|part| c.contains(part));
            !path.iter().any(zone) || path.iter().any(|c| c.contains("policy_allow-host-ipv6"))
        }
        // Keeps others from reaching around the ports it forwards, with a rule for every container.
        "Docker" => table == "raw",
        _ => false,
    };
    traffic.input == "lo" || traffic.output == "lo" || housekeeping || hairpin || generated
}

/// iptables keeps IPv4 and IPv6 apart, although most rules are there for both.
fn is_twin(a: &FirewallList, b: &FirewallList) -> bool {
    let key = |l: &FirewallList| (l.program.clone(), l.table.clone(), l.chain.clone(), l.otherwise);
    a.program == "iptables" && a.family == "IPv4" && b.family == "IPv6" && key(a) == key(b)
}

/// Both lists in one, with the order of each kept.
fn merge(into: &mut FirewallList, other: FirewallList) {
    let key = |r: &FirewallRule| {
        let bare = FirewallRule { text: String::new(), packets: None, family: String::new(), ..r.clone() };
        FirewallRule { chain: r.chain.replacen("ufw6-", "ufw-", 1), ..bare }
    };
    let mut next = 0;
    for rule in other.rules {
        match into.rules[next..].iter().position(|r| key(r) == key(&rule)) {
            Some(i) => {
                let same = &mut into.rules[next + i];
                same.family = String::new();
                same.packets = same.packets.zip(rule.packets).map(|(a, b)| a + b);
                next += i + 1;
            }
            None => {
                into.rules.insert(next, rule);
                next += 1;
            }
        }
    }
    into.family = String::new();
}

#[cfg(test)]
mod tests {
    use super::*;

    const UFW: &str = r#"*filter
:INPUT DROP [0:0]
:OUTPUT ACCEPT [0:0]
:ufw-before-input - [0:0]
:ufw-not-local - [0:0]
:ufw-user-input - [0:0]
:ufw-user-limit - [0:0]
:ufw-user-limit-accept - [0:0]
[0:0] -A INPUT -j ufw-before-input
[3:180] -A ufw-before-input -i lo -j ACCEPT
[0:0] -A ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
[0:0] -A ufw-before-input -m limit --limit 3/min -j LOG --log-prefix "[UFW -j BLOCK] "
[0:0] -A ufw-before-input -j ufw-not-local
[0:0] -A ufw-before-input -j ufw-user-input
[0:0] -A ufw-not-local -m addrtype --dst-type LOCAL -j RETURN
[0:0] -A ufw-not-local -m addrtype --dst-type MULTICAST -j RETURN
[0:0] -A ufw-not-local -j DROP
[7:420] -A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT
[0:0] -A ufw-user-input -s 192.168.1.0/24 -p tcp -m tcp --dport 5432 -j ACCEPT
[0:0] -A ufw-user-input -i eth0 -p tcp -m tcp --dport 443 -m conntrack --ctstate NEW -m recent --set --name DEFAULT --mask 255.255.255.255 --rsource
[0:0] -A ufw-user-input -i eth0 -p tcp -m tcp --dport 443 -m conntrack --ctstate NEW -m recent --update --seconds 30 --hitcount 6 --name DEFAULT --mask 255.255.255.255 --rsource -j ufw-user-limit
[0:0] -A ufw-user-input -i eth0 -p tcp -m tcp --dport 443 -j ufw-user-limit-accept
[0:0] -A ufw-user-input -p udp -m multiport --dports 6000:6007 -j ACCEPT
[0:0] -A ufw-user-limit -j REJECT --reject-with icmp-port-unreachable
[0:0] -A ufw-user-limit-accept -j ACCEPT
COMMIT
"#;

    fn describe(rules: &[FirewallRule], routine: bool) -> Vec<String> {
        let chosen = rules.iter().filter(|r| r.routine == routine);
        chosen.map(|r| format!("{:?} {} {}", r.verdict, r.traffic, r.target).trim().to_string()).collect()
    }

    fn list<'a>(firewall: &'a Firewall, hook: &str) -> &'a FirewallList {
        firewall.lists.iter().find(|l| l.hook == hook).unwrap()
    }

    #[test]
    fn ufw_comes_down_to_what_was_asked_for() {
        let firewall = explain(&parse_iptables(UFW, "ip"));
        assert_eq!(firewall.lists.len(), 1, "an empty list that allows everything says nothing");
        let input = list(&firewall, "input");
        assert_eq!((input.otherwise, input.family.as_str()), (Verdict::Drop, "IPv4"));
        let wanted = [
            "Allow TCP port 22",
            "Allow TCP port 5432 from 192.168.1.0/24",
            "Reject TCP port 443 arriving on eth0, 6 or more attempts within 30 s",
            "Allow TCP port 443 arriving on eth0",
            "Allow UDP ports 6000-6007",
        ];
        assert_eq!(describe(&input.rules, false), wanted);
        assert!(input.rules.iter().all(|r| r.owner == "UFW"));
        let ssh = input.rules.iter().find(|r| r.traffic.ports == ["22"]).unwrap();
        assert_eq!((ssh.packets, ssh.text.as_str()), (Some(7), "-A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT"));
    }

    #[test]
    fn leaving_a_chain_early_is_an_exception_to_the_rest_of_it() {
        let firewall = explain(&parse_iptables(UFW, "ip"));
        let routine = describe(&list(&firewall, "input").rules, true);
        let wanted = "Drop unless to this machine, unless to a multicast address";
        assert_eq!(routine, ["Allow arriving on lo", &format!("Allow {ANSWERS}"), wanted]);
    }

    #[test]
    fn rules_for_both_kinds_of_addresses_are_shown_once() {
        let v6 = UFW.replace("ufw-", "ufw6-").replace("192.168.1.0/24", "fd00::/64");
        let tables: Vec<Table> = parse_iptables(UFW, "ip").into_iter().chain(parse_iptables(&v6, "ip6")).collect();
        let firewall = explain(&tables);
        let input = list(&firewall, "input");
        assert_eq!((firewall.lists.len(), input.family.as_str()), (1, ""));
        let families = |port: &str| -> Vec<(&str, Option<u64>)> {
            let rules = input.rules.iter().filter(|r| r.traffic.ports == [port]);
            rules.map(|r| (r.family.as_str(), r.packets)).collect()
        };
        assert_eq!(families("22"), [("", Some(14))]);
        assert_eq!(families("5432").iter().map(|f| f.0).collect::<BTreeSet<_>>(), ["IPv4", "IPv6"].into());
    }

    #[test]
    fn docker_publishes_ports() {
        let nat = "*nat\n:PREROUTING ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n:DOCKER - [0:0]\n\
            -A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER\n\
            -A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE\n\
            -A DOCKER ! -i docker0 -p tcp -m tcp --dport 8080 -j DNAT --to-destination 172.17.0.2:80\nCOMMIT\n";
        let firewall = explain(&parse_iptables(nat, "ip"));
        let published = &list(&firewall, "prerouting").rules[0];
        assert_eq!((published.verdict, published.target.as_str(), published.owner.as_str()), (Verdict::Forward, "172.17.0.2:80", "Docker"));
        assert_eq!(published.traffic.to_string(), "TCP port 8080 to this machine, not arriving on docker0");
        let hidden = &list(&firewall, "postrouting").rules[0];
        assert_eq!((hidden.verdict, hidden.owner.as_str()), (Verdict::Masquerade, "Docker"));
    }

    #[test]
    fn unknown_checks_are_never_dropped() {
        let rule = |text: &str| iptables_rule(&split(text)).traffic.to_string();
        assert_eq!(rule("-p tcp -m tcp --tcp-flags SYN,RST SYN -j DROP"), "TCP, --tcp-flags SYN,RST SYN");
        assert_eq!(rule("-m owner ! --uid-owner 1000 -j DROP"), "! --uid-owner 1000");
        assert_eq!(rule("-m socket -j DROP"), "-m socket");
        assert_eq!(rule("-m set ! --match-set office src -j DROP"), "not from set office");
        let named = iptables_rule(&split(r#"-m comment --comment "-j ACCEPT, \"really\"" -j DROP"#));
        assert_eq!((named.comment.as_str(), named.then), ("-j ACCEPT, \"really\"", Then::Decide(Verdict::Drop, String::new())));
        let strange = serde_json::json!([{"xt": {"type": "match", "name": "recent"}}, {"accept": null}]);
        assert_eq!(nft_rule(&strange)[0].traffic.to_string(), "xt recent");
    }

    fn nft(chains: Value) -> Firewall {
        let mut all = vec![serde_json::json!({"table": {"family": "inet", "name": "mine", "handle": 1}})];
        all.extend(chains.as_array().unwrap().iter().cloned());
        explain(&parse_nft(&serde_json::json!({ "nftables": all }), "table inet mine { # handle 1\n\t\ttcp dport 22 accept # handle 9\n", &BTreeSet::new()))
    }

    fn rule(chain: &str, handle: u32, expr: Value) -> Value {
        serde_json::json!({"rule": {"family": "inet", "table": "mine", "chain": chain, "handle": handle, "expr": expr}})
    }

    #[test]
    fn nftables_rules_are_understood() {
        use serde_json::json;
        let equals = |left: Value, right: Value| json!({"match": {"op": "==", "left": left, "right": right}});
        let payload = |protocol: &str, field: &str| json!({"payload": {"protocol": protocol, "field": field}});
        let firewall = nft(json!([
            {"chain": {"family": "inet", "table": "mine", "name": "in", "handle": 2, "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}},
            {"chain": {"family": "inet", "table": "mine", "name": "web", "handle": 3}},
            rule("in", 8, json!([{"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": ["established", "related"]}}, {"accept": null}])),
            rule("in", 9, json!([equals(payload("tcp", "dport"), json!(22)), {"counter": {"packets": 4, "bytes": 1}}, {"accept": null}])),
            rule("in", 10, json!([equals(payload("ip", "saddr"), json!({"set": ["10.0.0.1", {"prefix": {"addr": "10.3.0.0", "len": 24}}]})),
                equals(payload("udp", "dport"), json!(53)), {"accept": null}])),
            rule("in", 11, json!([equals(payload("ip", "saddr"), json!("@office")), {"drop": null}])),
            rule("in", 12, json!([{"vmap": {"key": payload("tcp", "dport"), "data": {"set": [[80, {"jump": {"target": "web"}}], [{"range": [90, 99]}, {"drop": null}]]}}}])),
            rule("in", 13, json!([{"reject": {"type": "icmpx", "expr": "admin-prohibited"}}])),
            rule("in", 14, json!([equals(payload("tcp", "dport"), json!(1)), {"accept": null}])),
            rule("web", 15, json!([equals(json!({"meta": {"key": "iifname"}}), json!("eth0")), {"accept": null}])),
        ]));
        let input = list(&firewall, "input");
        let wanted = [
            "Allow TCP port 22",
            "Allow UDP port 53 from 10.0.0.1, 10.3.0.0/24",
            "Drop from set office",
            "Allow TCP port 80 arriving on eth0",
            "Drop TCP ports 90-99",
        ];
        assert_eq!(describe(&input.rules, false), wanted);
        assert_eq!(input.otherwise, Verdict::Reject, "what comes after a rule for everything is never reached");
        assert_eq!((input.rules[1].text.as_str(), input.rules[1].packets), ("tcp dport 22 accept", Some(4)));
    }

    #[test]
    fn chains_that_call_each_other_come_to_an_end() {
        let around = "*filter\n:INPUT ACCEPT [0:0]\n:a - [0:0]\n:b - [0:0]\n-A INPUT -j a\n-A a -j b\n-A a -j b\n-A b -j a\n-A b -j a\nCOMMIT\n";
        assert_eq!(explain(&parse_iptables(around, "ip")).problems.len(), 1);
    }
}
