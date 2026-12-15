//! Looks at the physical network adapters of this machine. They are never changed.

use std::fs;
use std::path::Path;

use netfence_core::proto::Adapter;
use serde_json::Value;

use crate::sys::ip;

/// Addresses on the internet to ask the routing table about. Nothing is sent there.
const SOMEWHERE: [(&str, &str); 2] = [("-4", "1.1.1.1"), ("-6", "2606:4700:4700::1111")];

pub fn detect() -> Result<Vec<Adapter>, String> {
    let links = parse(&ip(&["-j", "addr", "show"])?)?;
    // Includes the rules that VPNs use to get ahead of the main routing table.
    let way_out = SOMEWHERE.iter().find_map(|(family, to)| {
        parse(&ip(&[family, "-j", "route", "get", to]).ok()?).ok().filter(|route| route[0]["dev"].is_string())
    });
    let mut gateways: Vec<Value> = ["-4", "-6"]
        .iter()
        .filter_map(|family| parse(&ip(&[family, "-j", "route", "show", "default"]).ok()?).ok())
        .collect();
    let leaves_by = way_out.as_ref().and_then(|route| route[0]["dev"].as_str()).map(str::to_string);
    // Knows the gateway even if it is in another routing table than the main one.
    gateways.extend(way_out);
    let mut found = adapters(&links, &gateways, leaves_by.as_deref(), |name| {
        // Only hardware has a device behind it. Bridges, tunnels and the like do not.
        Path::new("/sys/class/net").join(name).join("device").exists()
    });
    for a in &mut found {
        let dir = Path::new("/sys/class/net").join(&a.interface);
        let read = |file: &str| fs::read_to_string(dir.join(file)).ok().map(|t| t.trim().to_string());
        a.kind = match read("type").as_deref() {
            _ if dir.join("wireless").exists() || dir.join("phy80211").exists() => "Wi-Fi",
            Some("1") => "Ethernet",
            _ => "Other",
        }
        .into();
        // Reads as -1, or not at all, where it is unknown.
        a.speed = read("speed").and_then(|s| s.parse().ok()).filter(|s| a.connected && *s > 0);
        let count = |file| read(file).and_then(|n| n.parse().ok()).unwrap_or(0);
        (a.received, a.sent) = (count("statistics/rx_bytes"), count("statistics/tx_bytes"));
    }
    Ok(found)
}

fn parse(json: &str) -> Result<Value, String> {
    serde_json::from_str(json).map_err(|e| format!("unreadable ip output: {e}"))
}

fn adapters(links: &Value, gateways: &[Value], way_out: Option<&str>, physical: impl Fn(&str) -> bool) -> Vec<Adapter> {
    let links: Vec<&Value> = links.as_array().into_iter().flatten().collect();
    let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let hardware = links.iter().filter(|l| l["ifname"].as_str().is_some_and(&physical));
    let describe = |link: &&Value| {
        let interface = text(&link["ifname"]);
        let part_of = link["master"].as_str().map(str::to_string);
        // In a bridge or bond, that is what has the addresses and routes.
        let holder = part_of.clone().unwrap_or_else(|| interface.clone());
        let own = links.iter().filter(|l| [&interface, &holder].iter().any(|n| l["ifname"] == n.as_str()));
        let addresses = own.flat_map(|l| l["addr_info"].as_array().into_iter().flatten());
        // Every adapter has a link-local address, which says nothing.
        let addresses = addresses.filter(|a| a["scope"] != "link" || a["family"] == "inet");
        let gateway = gateways.iter().flat_map(|g| g.as_array().into_iter().flatten());
        let gateway = gateway.filter(|r| r["dev"] == holder.as_str()).find_map(|r| r["gateway"].as_str());
        Adapter {
            name: interface.clone(),
            connected: link["flags"].as_array().into_iter().flatten().any(|f| f == "LOWER_UP"),
            mac: text(&link["address"]),
            addresses: addresses.filter_map(|a| Some(format!("{}/{}", a["local"].as_str()?, a["prefixlen"]))).collect(),
            gateway: gateway.map(str::to_string),
            carries_internet: way_out == Some(holder.as_str()),
            part_of,
            interface,
            ..Default::default()
        }
    };
    let mut found: Vec<Adapter> = hardware.map(describe).collect();
    found.sort_by(|a, b| a.interface.cmp(&b.interface));
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn links() -> Value {
        json!([
            {"ifname": "lo", "flags": ["LOOPBACK", "UP", "LOWER_UP"], "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8, "scope": "host"}]},
            {"ifname": "wlan0", "flags": ["BROADCAST", "UP"], "address": "02:00:00:00:00:02", "addr_info": []},
            {"ifname": "eth0", "flags": ["BROADCAST", "UP", "LOWER_UP"], "address": "02:00:00:00:00:01", "addr_info": [
                {"family": "inet", "local": "192.168.1.5", "prefixlen": 24, "scope": "global"},
                {"family": "inet6", "local": "fe80::1", "prefixlen": 64, "scope": "link"}]},
            {"ifname": "eth1", "flags": ["BROADCAST", "UP", "LOWER_UP"], "address": "02:00:00:00:00:03", "master": "br0", "addr_info": []},
            {"ifname": "br0", "flags": ["BROADCAST", "UP", "LOWER_UP"], "addr_info": [{"family": "inet", "local": "10.0.0.2", "prefixlen": 24, "scope": "global"}]},
            {"ifname": "docker0", "flags": ["BROADCAST", "UP"], "addr_info": []}
        ])
    }
    fn hardware(name: &str) -> bool {
        ["eth0", "eth1", "wlan0"].contains(&name)
    }

    #[test]
    fn only_hardware_is_listed() {
        let gateways = [json!([{"dst": "default", "gateway": "192.168.1.1", "dev": "eth0"}]), json!([])];
        let found = adapters(&links(), &gateways, Some("eth0"), hardware);
        assert_eq!(found.iter().map(|a| a.interface.as_str()).collect::<Vec<_>>(), ["eth0", "eth1", "wlan0"]);
        assert_eq!(found[0].addresses, ["192.168.1.5/24"]);
        assert_eq!(found[0].gateway.as_deref(), Some("192.168.1.1"));
        assert!(found[0].connected && found[0].carries_internet);
        assert!(!found[2].connected && !found[2].carries_internet);
    }

    #[test]
    fn a_bridge_speaks_for_its_adapters() {
        let found = adapters(&links(), &[json!([{"gateway": "10.0.0.1", "dev": "br0"}])], Some("br0"), hardware);
        assert_eq!((found[1].part_of.as_deref(), &found[1].addresses[..]), (Some("br0"), &["10.0.0.2/24".to_string()][..]));
        assert!(found[1].carries_internet && found[1].gateway.as_deref() == Some("10.0.0.1"));
        assert!(!found[0].carries_internet);
    }

    #[test]
    fn a_vpn_takes_the_internet_away_from_all_of_them() {
        let gateways = [json!([{"gateway": "192.168.1.1", "dev": "eth0"}])];
        let found = adapters(&links(), &gateways, Some("wg0"), hardware);
        assert!(found.iter().all(|a| !a.carries_internet) && found[0].gateway.is_some());
    }
}
