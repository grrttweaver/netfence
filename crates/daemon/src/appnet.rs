//! Network plumbing for applications: one namespace per application, joined to the host by a
//! veth pair and masqueraded out.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use crate::sys::{self, ip, log, NetNs};

const NS_PREFIX: &str = "netfence-";
/// Host side interface names. Interface names are limited to 15 characters.
const IF_PREFIX: &str = "nfv";
const HOST_TABLE: &str = "netfence_host";
const SLOTS: u16 = 16384;

/// Each slot is a /30 inside 10.213.0.0/16: `.1` is the host, `.2` the application.
pub fn addresses(slot: u16) -> (Ipv4Addr, Ipv4Addr) {
    let base = u32::from(Ipv4Addr::new(10, 213, 0, 0)) + u32::from(slot) * 4;
    (Ipv4Addr::from(base + 1), Ipv4Addr::from(base + 2))
}

fn slot_of(app_ip: Ipv4Addr) -> Option<u16> {
    let offset = u32::from(app_ip).checked_sub(u32::from(Ipv4Addr::new(10, 213, 0, 2)))?;
    (offset % 4 == 0 && offset / 4 < u32::from(SLOTS)).then_some((offset / 4) as u16)
}

pub fn ns_path(app: &str) -> PathBuf {
    format!("/run/netns/{NS_PREFIX}{app}").into()
}

pub fn is_app_interface(name: &str) -> bool {
    name.strip_prefix(IF_PREFIX).is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Namespaces left by an earlier daemon, which keep working while it is away.
pub fn existing() -> BTreeMap<String, u16> {
    let mut found = BTreeMap::new();
    for entry in fs::read_dir("/run/netns").into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(app) = name.strip_prefix(NS_PREFIX) else { continue };
        let slot = ip(&["-n", &name, "-j", "addr", "show", "dev", "eth0"])
            .and_then(|json| sys::parse_addresses(&json))
            .ok()
            .and_then(|links| {
                links.into_values().flatten().find_map(|ip| match ip {
                    IpAddr::V4(v4) => slot_of(v4),
                    IpAddr::V6(_) => None,
                })
            });
        match slot {
            Some(slot) => drop(found.insert(app.to_string(), slot)),
            // Half-built: creation was interrupted.
            None => destroy(app),
        }
    }
    found
}

pub fn free_slot(used: &BTreeSet<u16>) -> Option<u16> {
    (0..SLOTS).find(|s| !used.contains(s))
}

/// Create the namespace. `load_rules` runs before the link exists, so nothing can slip out unfiltered.
pub fn create(app: &str, slot: u16, load_rules: impl FnOnce(&NetNs) -> Result<(), String>) -> Result<NetNs, String> {
    let ns = format!("{NS_PREFIX}{app}");
    let host_if = format!("{IF_PREFIX}{slot}");
    let (gateway, address) = addresses(slot);
    let build = || -> Result<NetNs, String> {
        prepare_host()?;
        ip(&["netns", "add", &ns])?;
        let handle = NetNs::open(ns_path(app)).map_err(|e| format!("cannot open namespace {ns}: {e}"))?;
        load_rules(&handle)?;
        ip(&["link", "add", &host_if, "type", "veth", "peer", "name", "eth0", "netns", &ns])?;
        ip(&["addr", "add", &format!("{gateway}/30"), "dev", &host_if])?;
        ip(&["link", "set", &host_if, "up"])?;
        ip(&["-n", &ns, "addr", "add", &format!("{address}/30"), "dev", "eth0"])?;
        ip(&["-n", &ns, "link", "set", "lo", "up"])?;
        ip(&["-n", &ns, "link", "set", "eth0", "up"])?;
        ip(&["-n", &ns, "route", "add", "default", "via", &gateway.to_string()])?;
        Ok(handle)
    };
    build().inspect_err(|_| {
        if ns_path(app).exists() {
            destroy(app);
        }
    })
}

/// Deleting the namespace also deletes both ends of the veth pair.
pub fn destroy(app: &str) {
    if let Err(e) = ip(&["netns", "del", &format!("{NS_PREFIX}{app}")]) {
        log(e);
    }
}

/// Forwarding, masquerading and, next to Docker or a closed FORWARD chain, the exceptions that let it work.
fn prepare_host() -> Result<(), String> {
    const FORWARD: &str = "/proc/sys/net/ipv4/ip_forward";
    if fs::read_to_string(FORWARD).is_ok_and(|v| v.trim() == "0") {
        log("enabling net.ipv4.ip_forward so applications can reach the network");
        fs::write(FORWARD, "1").map_err(|e| format!("cannot enable IP forwarding: {e}"))?;
    }
    let script = format!(
        "table inet {HOST_TABLE}\ndelete table inet {HOST_TABLE}\ntable inet {HOST_TABLE} {{\n  \
         chain postrouting {{\n    type nat hook postrouting priority srcnat;\n    \
         ip saddr 10.213.0.0/16 oifname != \"{IF_PREFIX}*\" masquerade\n  }}\n  \
         chain forward {{\n    type filter hook forward priority filter; policy accept;\n    \
         oifname \"{IF_PREFIX}*\" ct state established,related accept\n    \
         oifname \"{IF_PREFIX}*\" drop\n  }}\n}}\n"
    );
    sys::nft_load(None, &script)?;
    for (table, chain, rule) in iptables_exceptions() {
        let args = |op| [vec!["-w", "-t", table, op, chain], rule.clone()].concat();
        if sys::run(None, "iptables", &args("-C"), None).is_err() {
            sys::run(None, "iptables", &args("-I"), None)?;
        }
    }
    Ok(())
}

/// nftables cannot overrule a drop made by another table, so these have to live in iptables.
fn iptables_exceptions() -> Vec<(&'static str, &'static str, Vec<&'static str>)> {
    let list = |chain: &str| sys::run(None, "iptables", &["-w", "-S", chain], None);
    let docker = list("DOCKER-USER").is_ok();
    let chain = if docker {
        "DOCKER-USER"
    } else if list("FORWARD").is_ok_and(|rules| rules.contains("-P FORWARD DROP")) {
        "FORWARD"
    } else {
        return vec![];
    };
    let mut rules = vec![
        ("filter", chain, vec!["-i", "nfv+", "-j", "ACCEPT"]),
        ("filter", chain, vec!["-o", "nfv+", "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"]),
    ];
    if docker {
        // Docker drops packets sent straight to a container address from other interfaces.
        rules.push(("raw", "PREROUTING", vec!["-i", "nfv+", "-j", "ACCEPT"]));
    }
    rules
}

/// Undo `prepare_host` and remove every application namespace.
pub fn cleanup() {
    for app in existing().keys() {
        destroy(app);
    }
    for (table, chain, rule) in iptables_exceptions() {
        let _ = sys::run(None, "iptables", &[vec!["-w", "-t", table, "-D", chain], rule].concat(), None);
    }
    let _ = sys::run(None, "nft", &["delete", "table", "inet", HOST_TABLE], None);
}

/// Resolvers an application can actually reach. Loopback stubs such as systemd-resolved's live in
/// the host's namespace, so fall through to the upstream servers behind them.
pub fn resolvers() -> BTreeSet<IpAddr> {
    for path in ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf", "/run/NetworkManager/no-stub-resolv.conf"] {
        let mut servers = sys::parse_resolv_conf(&fs::read_to_string(path).unwrap_or_default());
        servers.retain(|ip| ip.is_ipv4() && !ip.is_loopback());
        if !servers.is_empty() {
            return servers;
        }
    }
    BTreeSet::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_map_to_addresses_and_back() {
        for slot in [0, 1, 63, 64, SLOTS - 1] {
            let (gateway, app) = addresses(slot);
            assert_eq!(slot_of(app), Some(slot));
            assert_eq!(slot_of(gateway), None);
        }
        assert_eq!(addresses(SLOTS - 1).1, Ipv4Addr::new(10, 213, 255, 254));
        assert_eq!(slot_of(Ipv4Addr::new(10, 0, 0, 2)), None);
    }

    #[test]
    fn only_our_interfaces_match() {
        assert!(is_app_interface("nfv12"));
        assert!(!is_app_interface("nfv") && !is_app_interface("nfvx") && !is_app_interface("eth0"));
    }
}
