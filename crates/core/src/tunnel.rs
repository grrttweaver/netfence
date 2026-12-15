//! WireGuard tunnels, read from the configuration files that VPN providers and `wg-quick` use.

use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::model::{valid_domain, valid_id};

#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub struct Tunnel {
    pub id: String,
    pub name: String,
    /// Empty in everything the daemon hands out. Sent back empty, it means "as before".
    #[serde(default)]
    pub private_key: String,
    pub addresses: Vec<IpNet>,
    #[serde(default)]
    pub dns: Vec<IpAddr>,
    #[serde(default)]
    pub mtu: Option<u16>,
    pub peers: Vec<TunnelPeer>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub struct TunnelPeer {
    pub public_key: String,
    #[serde(default)]
    pub preshared_key: Option<String>,
    /// `host:port`, with IPv6 addresses in brackets.
    #[serde(default)]
    pub endpoint: Option<String>,
    pub allowed_ips: Vec<IpNet>,
    #[serde(default)]
    pub keepalive: Option<u16>,
}

// Not derived, so that keys cannot end up in a log.
impl std::fmt::Debug for Tunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Tunnel({})", self.id)
    }
}

/// 32 bytes in base64.
fn valid_key(key: &str) -> bool {
    let Some(body) = key.strip_suffix('=').filter(|_| key.len() == 44) else { return false };
    // The last character only carries four bits, so its lower two are zero.
    body.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
        && body.ends_with(|c| "AEIMQUYcgkosw048".contains(c))
}

/// Split `host:port`. The host is an address or a domain name.
pub fn split_endpoint(endpoint: &str) -> Option<(&str, u16)> {
    let (host, port) = endpoint.rsplit_once(':')?;
    let bare = host.strip_prefix('[').and_then(|h| h.strip_suffix(']'));
    let valid = match bare {
        Some(v6) => v6.parse::<std::net::Ipv6Addr>().is_ok(),
        None => host.parse::<std::net::Ipv4Addr>().is_ok() || valid_domain(host),
    };
    let port = port.parse::<u16>().ok().filter(|p| *p > 0)?;
    valid.then_some((bare.unwrap_or(host), port))
}

impl Tunnel {
    /// Read a `.conf` file. Also returns the settings in it that are not used.
    pub fn parse(id: &str, name: &str, text: &str) -> Result<(Self, Vec<String>), String> {
        let mut t = Tunnel {
            id: id.into(),
            name: name.trim().into(),
            private_key: String::new(),
            addresses: vec![],
            dns: vec![],
            mtu: None,
            peers: vec![],
        };
        let mut unused = vec![];
        let mut section = String::new();
        for line in text.trim_start_matches('\u{feff}').lines() {
            let line = line.split('#').next().unwrap_or_default().trim();
            if line.is_empty() {
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                section = name.trim().to_ascii_lowercase();
                match section.as_str() {
                    "interface" => {}
                    "peer" => t.peers.push(TunnelPeer {
                        public_key: String::new(),
                        preshared_key: None,
                        endpoint: None,
                        allowed_ips: vec![],
                        keepalive: None,
                    }),
                    _ => return Err(format!("[{name}] does not belong in a WireGuard configuration")),
                }
                continue;
            }
            let (key, value) = line.split_once('=').ok_or("this is not a WireGuard configuration")?;
            let (key, value) = (key.trim(), value.trim());
            let list = || value.split(',').map(str::trim).filter(|v| !v.is_empty());
            let range = |v: &str| {
                let parsed = v.parse::<IpNet>().ok().or_else(|| v.parse::<IpAddr>().ok().map(Into::into));
                parsed.ok_or(format!("{key}: \"{v}\" is not an address"))
            };
            let number = || value.parse::<u16>().map_err(|_| format!("{key}: \"{value}\" is not a valid number"));
            match (section.as_str(), key.to_ascii_lowercase().as_str(), t.peers.last_mut()) {
                ("interface", "privatekey", _) => t.private_key = value.into(),
                ("interface", "address", _) => t.addresses.extend(list().map(range).collect::<Result<Vec<_>, _>>()?),
                // wg-quick also allows search domains here, which have no use in a tunnel.
                ("interface", "dns", _) => t.dns.extend(list().filter_map(|v| v.parse::<IpAddr>().ok())),
                ("interface", "mtu", _) => t.mtu = Some(number()?),
                ("peer", "publickey", Some(p)) => p.public_key = value.into(),
                ("peer", "presharedkey", Some(p)) => p.preshared_key = Some(value.into()),
                ("peer", "endpoint", Some(p)) => p.endpoint = Some(value.into()),
                ("peer", "allowedips", Some(p)) => {
                    p.allowed_ips.extend(list().map(range).collect::<Result<Vec<_>, _>>()?);
                }
                ("peer", "persistentkeepalive", Some(p)) => {
                    p.keepalive = if value.eq_ignore_ascii_case("off") { None } else { Some(number()?) };
                }
                // Among them PostUp and friends, which would run commands as root.
                _ => unused.push(key.to_string()),
            }
        }
        if t.private_key.is_empty() {
            return Err("there is no PrivateKey in it".into());
        }
        t.validate()?;
        Ok((t, unused))
    }

    pub fn validate(&self) -> Result<(), String> {
        if !valid_id(&self.id) {
            return Err(format!("invalid tunnel id \"{}\"", self.id));
        }
        if self.name.trim().is_empty() {
            return Err("the tunnel needs a name".into());
        }
        let keys = self.peers.iter().flat_map(|p| [Some(&p.public_key), p.preshared_key.as_ref()]).flatten();
        if !std::iter::once(&self.private_key).chain(keys).all(|k| valid_key(k)) {
            return Err("a key is missing or damaged".into());
        }
        if !self.addresses.iter().any(|a| a.addr().is_ipv4()) {
            return Err("it needs an IPv4 Address".into());
        }
        if self.mtu.is_some_and(|mtu| mtu < 576) {
            return Err("the MTU is too small".into());
        }
        if self.peers.is_empty() {
            return Err("it has no [Peer]".into());
        }
        for p in &self.peers {
            if let Some(e) = p.endpoint.as_ref().filter(|e| split_endpoint(e).is_none()) {
                return Err(format!("\"{e}\" is not an endpoint such as vpn.example.com:51820"));
            }
        }
        if self.routes().is_empty() {
            return Err("its AllowedIPs contain no IPv4 range, so nothing would use it".into());
        }
        Ok(())
    }

    /// The ranges that travel through it. Only IPv4 is carried.
    pub fn routes(&self) -> Vec<IpNet> {
        let mut routes: Vec<IpNet> = self.peers.iter().flat_map(|p| &p.allowed_ips).map(IpNet::trunc).collect();
        routes.retain(|r| r.addr().is_ipv4());
        routes.sort_unstable();
        routes.dedup();
        routes
    }

    pub fn carries_everything(&self) -> bool {
        self.routes().iter().any(|r| r.prefix_len() == 0)
    }

    /// The DNS server to use for programs in the tunnel, if it can be reached through it.
    pub fn resolver(&self) -> Option<IpAddr> {
        let routes = self.routes();
        self.dns.iter().copied().find(|ip| routes.iter().any(|r| r.contains(ip)))
    }

    /// Take over the secrets of an earlier version if this one came back without them.
    pub fn restore_secrets(&mut self, old: &Tunnel) {
        if !self.private_key.is_empty() {
            return;
        }
        self.private_key = old.private_key.clone();
        for p in &mut self.peers {
            let before = old.peers.iter().find(|o| o.public_key == p.public_key);
            p.preshared_key = before.and_then(|o| o.preshared_key.clone());
        }
    }

    pub fn forget_secrets(&mut self) {
        self.private_key.clear();
        self.peers.iter_mut().for_each(|p| p.preshared_key = None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";

    fn conf(extra: &str) -> String {
        format!(
            "\u{feff}[Interface]\nPrivateKey = {KEY}\nAddress = 10.64.1.2/32,fc00::2/128 # mine\nDNS = 10.64.0.1, lan\n{extra}\n\
             [Peer]\npublickey={KEY}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = vpn.example.com:51820\nPersistentKeepalive = 25\n"
        )
    }

    #[test]
    fn reads_a_provider_file_and_names_what_it_ignores() {
        let (t, unused) = Tunnel::parse("vpn", "VPN", &conf("PostUp = rm -rf /\nMTU = 1380")).unwrap();
        assert_eq!((t.addresses.len(), t.mtu, t.peers[0].keepalive), (2, Some(1380), Some(25)));
        assert_eq!(t.resolver().unwrap().to_string(), "10.64.0.1");
        assert!(t.carries_everything());
        assert_eq!(unused, ["PostUp"]);
    }

    #[test]
    fn damaged_files_are_refused() {
        for (from, to) in [
            (KEY, "short"),
            ("vpn.example.com:51820", "vpn.example.com"),
            ("vpn.example.com:51820", "a b\nListenPort=1:5"),
            ("10.64.1.2/32,", ""),
            ("0.0.0.0/0, ", ""),
            ("[Peer]", "[Pear]"),
            ("MTU = 1400", "MTU = big"),
        ] {
            assert!(Tunnel::parse("vpn", "VPN", &conf("MTU = 1400").replace(from, to)).is_err(), "{from} -> {to}");
        }
        assert!(Tunnel::parse("vpn", "VPN", "hello").is_err());
    }

    #[test]
    fn secrets_are_left_out_and_put_back() {
        let (t, _) = Tunnel::parse("vpn", "VPN", &conf("")).unwrap();
        let mut sent = t.clone();
        sent.forget_secrets();
        assert!(!serde_json::to_string(&sent).unwrap().contains("PrivateKey") && sent.private_key.is_empty());
        assert_eq!(format!("{t:?}"), "Tunnel(vpn)");
        sent.restore_secrets(&t);
        assert_eq!(sent, t);
    }

    #[test]
    fn endpoints() {
        assert_eq!(split_endpoint("[2001:db8::1]:51820"), Some(("2001:db8::1", 51820)));
        assert_eq!(split_endpoint("1.2.3.4:1"), Some(("1.2.3.4", 1)));
        for bad in ["2001:db8::1:51820x", "a.com:0", "a.com", ":1", "a b.com:1"] {
            assert!(split_endpoint(bad).is_none(), "{bad}");
        }
    }
}
