//! Runs WireGuard tunnels and leads containers and applications through them.
//!
//! Every tunnel lives in a namespace of its own whose only way out is the tunnel. Targets are joined
//! to it by a veth pair. One key can therefore serve several targets, it never enters a container,
//! and when the tunnel is down there is no other way for the traffic to go.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{SystemTime, UNIX_EPOCH};

use ipnet::IpNet;
use netfence_core::model::{Config, Policy};
use netfence_core::proto::TunnelState;
use netfence_core::tunnel::{split_endpoint, Tunnel};

use crate::sys::{self, ip, log, NetNs, NsId};

const NS_PREFIX: &str = "nftun-";
/// The target's side of the pair. The rules recognise tunnels by it.
pub const IF_PREFIX: &str = "nfw";
/// WireGuard keeps its outer socket in the namespace it was created in, so it starts on the host.
const NEWBORN: &str = "nfw-new";
const DEFAULT_MTU: u16 = 1420;
const SLOTS: u16 = 16384;

/// Holds the routes that lead into tunnels, so that a target's own routing table stays as it is.
const TABLE: &str = "7441";
/// Looks at the target's specific routes first: its Docker networks stay directly connected.
const PREF_LOCAL: &str = "7440";
const PREF_TUNNEL: &str = "7441";
/// Marks traffic that has to bypass tunnels, such as answers to connections from outside.
pub const DIRECT_MARK: &str = "0x6e66";

/// The interface a tunnel appears as in every namespace that uses it.
pub fn interface(id: &str) -> String {
    let hash = id.bytes().fold(0x811c_9dc5_u32, |h, b| (h ^ u32::from(b)).wrapping_mul(0x0100_0193));
    format!("{IF_PREFIX}{hash:08x}")
}

/// Each slot is a /30 inside 10.214.0.0/16: `.1` is the tunnel's side, `.2` the target's.
fn addresses(slot: u16) -> (Ipv4Addr, Ipv4Addr) {
    let base = u32::from(Ipv4Addr::new(10, 214, 0, 0)) + u32::from(slot) * 4;
    (Ipv4Addr::from(base + 1), Ipv4Addr::from(base + 2))
}

/// The tunnels a policy sends traffic through, most important first.
pub fn wanted<'a>(config: &'a Config, policy: &Policy) -> Vec<&'a Tunnel> {
    let mut found: Vec<&Tunnel> = vec![];
    for tunnel in policy.rules.iter().filter_map(|r| r.tunnel()).filter_map(|id| config.tunnel(id)) {
        if !found.iter().any(|t| t.id == tunnel.id) {
            found.push(tunnel);
        }
    }
    found
}

struct Running {
    ns: NetNs,
    tunnel: Tunnel,
    /// What WireGuard was last told.
    conf: String,
}

#[derive(Default)]
struct Attached {
    tunnels: Vec<String>,
    slots: BTreeMap<String, u16>,
}

#[derive(Default)]
pub struct Tunnels {
    running: BTreeMap<String, Running>,
    errors: BTreeMap<String, String>,
    attached: BTreeMap<NsId, Attached>,
    /// Namespaces that were looked after since the last sweep.
    seen: BTreeSet<NsId>,
}

impl Tunnels {
    /// Start afresh. Targets of an earlier daemon stay cut off until they are attached again.
    pub fn new() -> Self {
        destroy_all();
        Tunnels::default()
    }

    /// Lead a namespace through exactly these tunnels. Returns what does not work.
    pub fn attach(&mut self, ns: &NetNs, wanted: &[&Tunnel], endpoints: &BTreeMap<String, IpAddr>) -> Vec<String> {
        self.seen.insert(ns.id);
        let mut problems = vec![];
        for t in wanted {
            match self.ensure(t, endpoints) {
                Ok(()) => drop(self.errors.remove(&t.id)),
                Err(e) => {
                    problems.push(format!("The tunnel \"{}\" does not work, so its traffic is blocked: {e}", t.name));
                    self.errors.insert(t.id.clone(), e);
                }
            }
        }
        if let Err(e) = self.join(ns, wanted) {
            problems.push(format!("Not connected to its tunnels, so their traffic is blocked: {e}"));
        }
        problems
    }

    fn join(&mut self, ns: &NetNs, wanted: &[&Tunnel]) -> Result<(), String> {
        let inside = |args: &[&str]| sys::run(Some(ns), "ip", args, None);
        let ids: Vec<String> = wanted.iter().map(|t| t.id.clone()).collect();
        let usable: Vec<&&Tunnel> = wanted.iter().filter(|t| self.running.contains_key(&t.id)).collect();
        if let Some(a) = self.attached.get(&ns.id).filter(|a| a.tunnels == ids && a.slots.len() == usable.len()) {
            let present = if ids.is_empty() { String::new() } else { inside(&["-o", "link", "show"])? };
            if a.slots.keys().all(|id| present.contains(&format!("{}@", interface(id)))) {
                return Ok(());
            }
        }
        let old = self.attached.remove(&ns.id).unwrap_or_default();
        self.unplug(&old);
        // Nothing to find the first time, and then these fail.
        for pref in [PREF_LOCAL, PREF_TUNNEL] {
            let _ = inside(&["rule", "del", "pref", pref]);
            let _ = inside(&["-6", "rule", "del", "pref", pref]);
        }
        let _ = inside(&["route", "flush", "table", TABLE]);
        if wanted.is_empty() {
            self.attached.insert(ns.id, Attached::default());
            return Ok(());
        }

        // First the dead ends, which take over whenever a tunnel is gone.
        for route in wanted.iter().flat_map(|t| t.routes()) {
            inside(&["route", "replace", "unreachable", &route.to_string(), "table", TABLE, "metric", "9999"])?;
        }
        inside(&["rule", "add", "pref", PREF_LOCAL, "table", "main", "suppress_prefixlength", "0"])?;
        inside(&["rule", "add", "pref", PREF_TUNNEL, "not", "fwmark", DIRECT_MARK, "table", TABLE])?;
        // Tunnels carry no IPv6. One that takes everything must not leave that as a way around it.
        if wanted.iter().any(|t| t.carries_everything()) && fs::exists("/proc/net/if_inet6").unwrap_or(false) {
            inside(&["-6", "rule", "add", "pref", PREF_LOCAL, "table", "main", "suppress_prefixlength", "0"])?;
            inside(&["-6", "rule", "add", "pref", PREF_TUNNEL, "not", "fwmark", DIRECT_MARK, "type", "unreachable"])?;
        }
        // Strict reverse path checks would drop connections from outside, whose answers are marked.
        sys::run(Some(ns), "sh", &["-c", "echo 2 >/proc/sys/net/ipv4/conf/all/rp_filter"], None)?;

        let mut attached = Attached { tunnels: ids, ..Default::default() };
        let mut plugged = Ok(());
        for (metric, t) in usable.iter().enumerate() {
            let used: BTreeSet<u16> = self.attached.values().chain([&attached]).flat_map(|a| a.slots.values().copied()).collect();
            let Some(slot) = (0..SLOTS).find(|s| !used.contains(s)) else {
                plugged = Err("too many connections to tunnels".to_string());
                break;
            };
            attached.slots.insert(t.id.clone(), slot);
            plugged = plug(ns, t, slot, metric + 1);
            if plugged.is_err() {
                // Forgotten here, so that the next round tries again.
                self.unplug(&attached);
                attached = Attached::default();
                break;
            }
        }
        if plugged.is_ok() {
            self.attached.insert(ns.id, attached);
        }
        plugged
    }

    fn unplug(&self, old: &Attached) {
        for (id, slot) in old.slots.iter().filter(|(id, _)| self.running.contains_key(*id)) {
            // Usually gone along with the target.
            let _ = ip(&["-n", &format!("{NS_PREFIX}{id}"), "link", "del", &format!("t{slot}")]);
        }
    }

    /// Let go of namespaces that were not attached since the last sweep, and of unused tunnels.
    pub fn sweep(&mut self) {
        let seen = std::mem::take(&mut self.seen);
        let gone: Vec<NsId> = self.attached.keys().filter(|id| !seen.contains(id)).copied().collect();
        for id in gone {
            if let Some(old) = self.attached.remove(&id) {
                self.unplug(&old);
            }
        }
        let used: BTreeSet<&String> = self.attached.values().flat_map(|a| &a.tunnels).collect();
        self.errors.retain(|id, _| used.contains(id));
        let idle: Vec<String> = self.running.keys().filter(|id| !used.contains(id)).cloned().collect();
        for id in idle {
            self.stop(&id);
        }
    }

    fn stop(&mut self, id: &str) {
        if self.running.remove(id).is_some() {
            destroy(&format!("{NS_PREFIX}{id}"));
            log(format!("tunnel {id}: down"));
        }
        // The pairs went with it. Whoever used it has to be attached again.
        for a in self.attached.values_mut() {
            a.slots.remove(id);
        }
    }

    fn ensure(&mut self, t: &Tunnel, endpoints: &BTreeMap<String, IpAddr>) -> Result<(), String> {
        let conf = render(t, endpoints);
        let shape = |t: &Tunnel| (t.addresses.clone(), t.mtu, t.routes());
        match self.running.get_mut(&t.id) {
            Some(r) if shape(&r.tunnel) == shape(t) => {
                if r.conf != conf {
                    sys::run(Some(&r.ns), "wg", &["syncconf", "wg0", "/dev/stdin"], Some(&conf))?;
                    (r.conf, r.tunnel) = (conf, t.clone());
                }
            }
            _ => {
                self.stop(&t.id);
                let ns = start(t, &conf).inspect_err(|_| destroy(&format!("{NS_PREFIX}{}", t.id)))?;
                self.running.insert(t.id.clone(), Running { ns, tunnel: t.clone(), conf });
                log(format!("tunnel {}: up", t.id));
            }
        }
        match t.peers.iter().filter_map(|p| split_endpoint(p.endpoint.as_ref()?)).find(|(h, _)| resolve(h, endpoints).is_none()) {
            Some((host, _)) => Err(format!("{host} has not resolved yet")),
            None => Ok(()),
        }
    }

    pub fn states(&mut self) -> BTreeMap<String, TunnelState> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let mut states = BTreeMap::new();
        let mut broken = vec![];
        for (id, r) in &self.running {
            let mut state = match sys::run(Some(&r.ns), "wg", &["show", "wg0", "dump"], None) {
                Ok(dump) => parse_dump(&dump, now),
                Err(e) => {
                    broken.push(id.clone());
                    TunnelState { error: Some(e), ..Default::default() }
                }
            };
            state.error = state.error.or_else(|| self.errors.get(id).cloned());
            states.insert(id.clone(), state);
        }
        for (id, e) in &self.errors {
            let failed = || TunnelState { error: Some(e.clone()), ..Default::default() };
            states.entry(id.clone()).or_insert_with(failed);
        }
        // Built anew the next time round.
        broken.iter().for_each(|id| self.stop(id));
        states
    }
}

fn resolve(host: &str, endpoints: &BTreeMap<String, IpAddr>) -> Option<IpAddr> {
    host.parse().ok().or_else(|| endpoints.get(host).copied())
}

/// The configuration in the form `wg setconf` takes. Everything in it has been validated.
fn render(t: &Tunnel, endpoints: &BTreeMap<String, IpAddr>) -> String {
    let mut conf = format!("[Interface]\nPrivateKey = {}\n", t.private_key);
    for p in &t.peers {
        let ranges: Vec<String> = p.allowed_ips.iter().filter(|r| r.addr().is_ipv4()).map(IpNet::to_string).collect();
        conf += &format!("[Peer]\nPublicKey = {}\nAllowedIPs = {}\n", p.public_key, ranges.join(", "));
        if let Some(key) = &p.preshared_key {
            conf += &format!("PresharedKey = {key}\n");
        }
        if let Some((host, port)) = p.endpoint.as_ref().and_then(|e| split_endpoint(e)) {
            if let Some(ip) = resolve(host, endpoints) {
                conf += &format!("Endpoint = {}\n", std::net::SocketAddr::new(ip, port));
            }
        }
        if let Some(seconds) = p.keepalive {
            conf += &format!("PersistentKeepalive = {seconds}\n");
        }
    }
    conf
}

fn start(t: &Tunnel, conf: &str) -> Result<NetNs, String> {
    let ns = format!("{NS_PREFIX}{}", t.id);
    if fs::exists(format!("/run/netns/{ns}")).unwrap_or(false) {
        destroy(&ns);
    }
    ip(&["netns", "add", &ns])?;
    let handle = NetNs::open(format!("/run/netns/{ns}")).map_err(|e| format!("cannot open namespace {ns}: {e}"))?;
    let _ = ip(&["link", "del", NEWBORN]);
    ip(&["link", "add", NEWBORN, "type", "wireguard"])
        .map_err(|e| format!("this kernel has no WireGuard support ({e})"))?;
    let moved = sys::run(None, "wg", &["setconf", NEWBORN, "/dev/stdin"], Some(conf))
        .map_err(|e| if e.starts_with("cannot run") { "install wireguard-tools first".into() } else { e })
        .and_then(|_| ip(&["link", "set", NEWBORN, "netns", &ns, "name", "wg0"]));
    if let Err(e) = moved {
        let _ = ip(&["link", "del", NEWBORN]);
        return Err(e);
    }
    // Out through the tunnel or not at all, and nothing from the other end gets in.
    sys::nft_load(
        Some(&handle),
        "table inet tunnel {\n  \
           chain forward {\n    type filter hook forward priority filter; policy drop;\n    \
             ct direction reply ct state established,related accept\n    oifname \"wg0\" accept\n  }\n  \
           chain input {\n    type filter hook input priority filter; policy drop;\n    \
             ct state established,related accept\n  }\n  \
           chain postrouting {\n    type nat hook postrouting priority srcnat;\n    oifname \"wg0\" masquerade\n  }\n}\n",
    )?;
    sys::run(Some(&handle), "sh", &["-c", "echo 1 >/proc/sys/net/ipv4/ip_forward"], None)?;
    for address in t.addresses.iter().filter(|a| a.addr().is_ipv4()) {
        ip(&["-n", &ns, "addr", "add", &address.to_string(), "dev", "wg0"])?;
    }
    ip(&["-n", &ns, "link", "set", "wg0", "mtu", &t.mtu.unwrap_or(DEFAULT_MTU).to_string(), "up"])?;
    for route in t.routes() {
        ip(&["-n", &ns, "route", "replace", &route.to_string(), "dev", "wg0"])?;
    }
    Ok(handle)
}

fn plug(target: &NetNs, t: &Tunnel, slot: u16, metric: usize) -> Result<(), String> {
    let ns = format!("{NS_PREFIX}{}", t.id);
    let (near, far) = (interface(&t.id), format!("t{slot}"));
    let (gateway, address) = addresses(slot);
    let mtu = t.mtu.unwrap_or(DEFAULT_MTU).to_string();
    let path = format!("/proc/{}/fd/{}", std::process::id(), target.raw_fd());
    ip(&[
        "link", "add", &far, "mtu", &mtu, "netns", &ns, "type", "veth", "peer", "name", &near, "mtu", &mtu, "netns", &path,
    ])?;
    ip(&["-n", &ns, "addr", "add", &format!("{gateway}/30"), "dev", &far])?;
    ip(&["-n", &ns, "link", "set", &far, "up"])?;
    let inside = |args: &[&str]| sys::run(Some(target), "ip", args, None);
    inside(&["addr", "add", &format!("{address}/30"), "dev", &near])?;
    inside(&["link", "set", &near, "up"])?;
    // Questions to Docker's resolver start from a loopback address before they are redirected.
    let allow = format!("echo 1 >/proc/sys/net/ipv4/conf/{near}/route_localnet");
    sys::run(Some(target), "sh", &["-c", &allow], None)?;
    for route in t.routes() {
        let (gateway, metric) = (gateway.to_string(), metric.to_string());
        inside(&["route", "replace", &route.to_string(), "via", &gateway, "dev", &near, "table", TABLE, "metric", &metric])?;
    }
    Ok(())
}

fn destroy(ns: &str) {
    if fs::exists(format!("/run/netns/{ns}")).unwrap_or(false) {
        if let Err(e) = ip(&["netns", "del", ns]) {
            log(e);
        }
    }
}

pub fn destroy_all() {
    for entry in fs::read_dir("/run/netns").into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(NS_PREFIX) {
            destroy(&name);
        }
    }
}

/// `wg show <interface> dump`: the interface first, then one line per peer.
fn parse_dump(dump: &str, now: u64) -> TunnelState {
    let mut state = TunnelState::default();
    for line in dump.lines().skip(1) {
        let column = |i| line.split('\t').nth(i).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        if column(4) > 0 {
            let age = now.saturating_sub(column(4));
            state.handshake = Some(state.handshake.map_or(age, |other| other.min(age)));
        }
        state.received += column(5);
        state.sent += column(6);
    }
    state
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interface_names_fit_and_differ() {
        let names = ["home", "work", "a-very-long-tunnel-name-from-somewhere"].map(interface);
        assert!(names.iter().all(|n| n.len() <= 15 && n.starts_with(IF_PREFIX)));
        assert!(names[0] != names[1] && names[0] == interface("home"));
    }

    #[test]
    fn dump_is_summed_up_over_peers() {
        let dump = "key\tkey\t51820\toff\nA\t(none)\t1.2.3.4:5\t0.0.0.0/0\t90\t100\t20\toff\nB\t(none)\t(none)\t10.0.0.0/8\t0\t1\t2\t25\n";
        let s = parse_dump(dump, 100);
        assert_eq!((s.handshake, s.received, s.sent), (Some(10), 101, 22));
        assert_eq!(parse_dump("key\tkey\t1\toff\n", 100).handshake, None);
    }
}
