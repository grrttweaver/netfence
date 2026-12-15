//! Finds VPNs that run on this machine on their own: NetBird, Tailscale, wg-quick and others.
//! They are only looked at, never changed.

use std::net::IpAddr;

use ipnet::IpNet;
use netfence_core::proto::{Device, VpnState};
use serde_json::Value;

use crate::sys::{self, ip};
use crate::{appnet, tunnel};

/// What the NetBird client reports about itself.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Netbird {
    address: Option<IpAddr>,
    devices: Vec<Device>,
}

/// Ask the NetBird client, which may take a moment. `None` without NetBird or while logged out.
pub fn netbird() -> Option<Netbird> {
    parse_netbird(&sys::run(None, "netbird", &["status", "--json"], None).ok()?)
}

fn parse_netbird(json: &str) -> Option<Netbird> {
    let root: Value = serde_json::from_str(json).ok()?;
    let address = |v: &Value| v.as_str()?.split('/').next()?.parse::<IpAddr>().ok();
    let mut devices: Vec<Device> = root["peers"]["details"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| {
            Some(Device {
                name: p["fqdn"].as_str().filter(|n| !n.is_empty())?.to_ascii_lowercase(),
                ip: address(&p["netbirdIp"])?.to_string(),
                status: p["status"].as_str().unwrap_or_default().into(),
            })
        })
        .collect();
    devices.sort_by(|a, b| a.name.cmp(&b.name));
    Some(Netbird { address: address(&root["netbirdIp"]), devices })
}

pub fn detect(netbird: Option<&Netbird>) -> Result<Vec<VpnState>, String> {
    let links: Value = serde_json::from_str(&ip(&["-j", "-d", "link", "show", "up"])?).map_err(|e| e.to_string())?;
    let addresses = sys::interface_addresses()?;
    let mut found = vec![];
    for link in links.as_array().into_iter().flatten() {
        let (Some(name), info) = (link["ifname"].as_str(), &link["linkinfo"]) else { continue };
        let kind = info["info_kind"].as_str().unwrap_or_default();
        let point_to_point = kind == "tun" && info["info_data"]["type"] == "tun";
        if !(kind == "wireguard" || point_to_point) || appnet::is_app_interface(name) || name.starts_with(tunnel::IF_PREFIX) {
            continue;
        }
        let own = addresses.get(name).map(Vec::as_slice).unwrap_or_default();
        let of_netbird = netbird.filter(|n| n.address.is_some_and(|a| own.contains(&a)));
        let mut ranges = vec![];
        for family in ["-4", "-6"] {
            let routes = ip(&[family, "-j", "route", "show", "table", "all", "dev", name]).unwrap_or_default();
            ranges.extend(parse_routes(&routes));
        }
        found.push(VpnState {
            interface: name.into(),
            kind: match () {
                _ if of_netbird.is_some() || name.starts_with("wt") => "NetBird",
                _ if name.starts_with("tailscale") => "Tailscale",
                _ if kind == "wireguard" => "WireGuard",
                _ => "VPN",
            }
            .into(),
            address: own.iter().find(|a| a.is_ipv4()).or(own.first()).map(IpAddr::to_string).unwrap_or_default(),
            ranges: IpNet::aggregate(&ranges).iter().map(IpNet::to_string).collect(),
            devices: of_netbird.map(|n| n.devices.clone()).unwrap_or_default(),
        });
    }
    Ok(found)
}

/// Where routes lead, without default routes: those say which way everything else goes, not what
/// belongs to the VPN.
fn parse_routes(json: &str) -> Vec<IpNet> {
    let root: Value = serde_json::from_str(json).unwrap_or_default();
    let routes = root.as_array().into_iter().flatten().filter(|r| r.get("type").is_none_or(|t| t == "unicast"));
    let nets = routes.filter_map(|r| {
        let dst = r["dst"].as_str()?;
        dst.parse::<IpNet>().ok().or_else(|| dst.parse::<IpAddr>().ok().map(Into::into))
    });
    // Two /1 routes are a default route in disguise.
    nets.filter(|n| n.prefix_len() > 1)
        .filter(|n| match n.addr() {
            IpAddr::V4(ip) => !ip.is_multicast(),
            IpAddr::V6(ip) => !ip.is_multicast() && !ip.is_unicast_link_local(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netbird_status_is_understood() {
        let json = r#"{"peers":{"total":2,"connected":1,"details":[
            {"fqdn":"Nas.netbird.cloud","netbirdIp":"100.92.0.7","status":"Connected","latency":1200},
            {"fqdn":"","netbirdIp":"100.92.0.8","status":"Idle"}]},
            "netbirdIp":"100.92.0.1/16","fqdn":"me.netbird.cloud","networks":[]}"#;
        let n = parse_netbird(json).unwrap();
        assert_eq!(n.address.unwrap().to_string(), "100.92.0.1");
        let nas = Device { name: "nas.netbird.cloud".into(), ip: "100.92.0.7".into(), status: "Connected".into() };
        assert_eq!(n.devices, [nas]);
        assert_eq!(parse_netbird("Daemon status: NeedsLogin"), None);
    }

    #[test]
    fn default_routes_are_left_out() {
        let json = r#"[{"dst":"default"},{"dst":"0.0.0.0/1"},{"dst":"10.8.0.0/24"},{"dst":"10.9.0.1"},
            {"type":"local","dst":"10.8.0.2"},{"type":"multicast","dst":"ff00::/8"},{"dst":"fe80::/64"}]"#;
        let got: Vec<String> = parse_routes(json).iter().map(IpNet::to_string).collect();
        assert_eq!(got, ["10.8.0.0/24", "10.9.0.1/32"]);
    }
}
