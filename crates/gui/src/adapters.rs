//! The physical network adapters of this Mac. The daemon cannot see them from inside Docker Desktop's virtual
//! machine, so the window looks for itself, which takes no special rights. They are never changed.

use std::net::IpAddr;

use netfence_core::proto::Adapter;

#[cfg(target_os = "macos")]
pub fn detect() -> Vec<Adapter> {
    let run = |program: &str, args: &[&str]| {
        let out = std::process::Command::new(program).args(args).stdin(std::process::Stdio::null()).output();
        out.map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default()
    };
    // Only asks the routing table. Nothing is sent to that address.
    let way_out = run("/sbin/route", &["-n", "get", "1.1.1.1"]);
    adapters(
        &run("/usr/sbin/networksetup", &["-listallhardwareports"]),
        &run("/sbin/ifconfig", &["-a"]),
        &run("/usr/sbin/netstat", &["-rn", "-f", "inet"]),
        &run("/usr/sbin/netstat", &["-ibn"]),
        &way_out,
    )
}

#[cfg(any(target_os = "macos", test))]
fn adapters(ports: &str, interfaces: &str, routes: &str, traffic: &str, way_out: &str) -> Vec<Adapter> {
    let mut found = std::collections::BTreeMap::<String, Adapter>::new();
    let mut name = "";
    for line in ports.lines() {
        if let Some(port) = line.strip_prefix("Hardware Port: ") {
            name = port;
        } else if let Some(device) = line.strip_prefix("Device: ").filter(|d| d.starts_with("en")) {
            // Everything else in this list, such as the Thunderbolt bridge, is made of these.
            let kind = if name == "Wi-Fi" { "Wi-Fi" } else { "Ethernet" };
            let adapter = Adapter { interface: device.into(), name: name.into(), kind: kind.into(), ..Default::default() };
            found.insert(device.into(), adapter);
        }
    }

    let mut current = String::new();
    for line in interfaces.lines() {
        if !line.starts_with(char::is_whitespace) {
            current = line.split(':').next().unwrap_or_default().into();
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        if let ["member:", member, ..] = words[..] {
            if let Some(a) = found.get_mut(member) {
                a.part_of = Some(current.clone());
            }
        }
        let Some(a) = found.get_mut(&current) else { continue };
        match words[..] {
            ["ether", mac, ..] => a.mac = mac.into(),
            ["status:", status, ..] => a.connected = status == "active",
            ["media:", ..] => a.speed = speed(line),
            ["inet", ip, "netmask", mask, ..] => {
                let mask = u32::from_str_radix(mask.trim_start_matches("0x"), 16).unwrap_or(u32::MAX);
                a.addresses.insert(0, format!("{ip}/{}", mask.count_ones()));
            }
            // Every adapter has a link-local address, which says nothing.
            ["inet6", ip, "prefixlen", size, ..] if !ip.starts_with("fe80:") => a.addresses.push(format!("{ip}/{size}")),
            _ => {}
        }
    }

    for line in routes.lines() {
        if let ["default", gateway, _, device, ..] = line.split_whitespace().collect::<Vec<_>>()[..] {
            if let (Some(a), Ok(_)) = (found.get_mut(device), gateway.parse::<std::net::Ipv4Addr>()) {
                a.gateway.get_or_insert(gateway.into());
            }
        }
    }
    for line in traffic.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        // The address is missing for some, so count from the end.
        if let ([device, _, link, ..], [.., received, _, _, sent, _]) = (&words[..], &words[..]) {
            if let Some(a) = found.get_mut(*device).filter(|_| link.starts_with("<Link#")) {
                (a.received, a.sent) = (received.parse().unwrap_or(0), sent.parse().unwrap_or(0));
            }
        }
    }
    let way_out = way_out.lines().find_map(|l| l.trim().strip_prefix("interface: "));
    for a in found.values_mut() {
        a.carries_internet = way_out.is_some_and(|w| w == a.interface || Some(w) == a.part_of.as_deref());
    }
    found.into_values().collect()
}

/// From a line such as `media: autoselect (1000baseT <full-duplex>)`.
#[cfg(any(target_os = "macos", test))]
fn speed(media: &str) -> Option<u32> {
    let (_, kind) = media.split_once('(')?;
    let kind = kind.to_ascii_lowercase();
    let (number, _) = kind.split_once("base")?;
    match number.strip_suffix("g") {
        Some(g) => Some((g.parse::<f32>().ok()? * 1000.0) as u32),
        None => number.parse().ok(),
    }
}

/// The address to show where there is room for one only, without the size of its network.
pub fn main_address(adapter: &Adapter) -> Option<&str> {
    let mut ips = adapter.addresses.iter().filter_map(|a| a.split('/').next());
    let first = ips.clone().next();
    ips.find(|ip| matches!(ip.parse(), Ok(IpAddr::V4(_)))).or(first)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PORTS: &str = "\nHardware Port: AX88179A\nDevice: en8\nEthernet Address: 02:00:00:00:00:08\n
Hardware Port: Thunderbolt Bridge\nDevice: bridge0\nEthernet Address: 02:00:00:00:00:40\n
Hardware Port: Wi-Fi\nDevice: en0\nEthernet Address: 02:00:00:00:00:00\n
Hardware Port: Thunderbolt 1\nDevice: en1\nEthernet Address: 02:00:00:00:00:01\n\nVLAN Configurations\n===================\n";
    const INTERFACES: &str = "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
en8: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether 02:00:00:00:00:08
\tinet6 fe80::18b1:935e%en8 prefixlen 64 secured scopeid 0xd
\tinet6 fd04::a5c9 prefixlen 64 autoconf secured
\tinet 192.168.0.161 netmask 0xffffff00 broadcast 192.168.0.255
\tmedia: autoselect (1000baseT <full-duplex>)
\tstatus: active
en0: flags=8863<UP> mtu 1500
\tether 02:00:00:00:00:aa
\tinet 10.10.100.100 netmask 0xffffff00 broadcast 10.10.100.255
\tmedia: autoselect
\tstatus: active
en1: flags=8963<UP> mtu 1500
\tmedia: autoselect <full-duplex>
\tstatus: inactive
bridge0: flags=8863<UP> mtu 1500
\tmember: en1 flags=3<LEARNING,DISCOVER>
\tstatus: inactive
utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280
\tinet 192.168.2.6 --> 192.168.2.6 netmask 0xffffff00
";
    const ROUTES: &str = "Destination        Gateway            Flags               Netif Expire
default            link#30            UCSg                utun4
default            192.168.0.1        UGScIg                en8
default            10.10.100.254      UGScIg                en0
";
    const TRAFFIC: &str = "Name       Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll
en8        1500  <Link#13>   02:00:00:00:00:08   984308     5  983905680   446975     0  121591962     0
en8        1500  192.168.0     192.168.0.161      984308     -  1   446975     -  2     -
";

    #[test]
    fn this_is_what_a_mac_reports() {
        let found = adapters(PORTS, INTERFACES, ROUTES, TRAFFIC, "   route to: 1.1.1.1\n  interface: en8\n");
        assert_eq!(found.iter().map(|a| a.name.as_str()).collect::<Vec<_>>(), ["Wi-Fi", "Thunderbolt 1", "AX88179A"]);
        let usb = &found[2];
        assert_eq!(usb.addresses, ["192.168.0.161/24", "fd04::a5c9/64"]);
        assert_eq!((usb.speed, usb.gateway.as_deref()), (Some(1000), Some("192.168.0.1")));
        assert_eq!((usb.received, usb.sent), (983905680, 121591962));
        assert!(usb.connected && usb.carries_internet);
        assert_eq!((found[0].kind.as_str(), found[0].mac.as_str()), ("Wi-Fi", "02:00:00:00:00:aa"));
        assert!(!found[1].connected && found[1].part_of.as_deref() == Some("bridge0"));
    }

    #[test]
    fn a_vpn_takes_the_internet_away_from_all_of_them() {
        let found = adapters(PORTS, INTERFACES, ROUTES, TRAFFIC, "  interface: utun4\n");
        assert!(found.iter().all(|a| !a.carries_internet));
        assert_eq!(found[0].gateway.as_deref(), Some("10.10.100.254"));
        assert!(adapters("", "", "", "", "").is_empty());
    }

    #[test]
    fn speeds_and_short_addresses() {
        assert_eq!(speed("media: autoselect (2500Base-T <full-duplex>)"), Some(2500));
        assert_eq!(speed("media: autoselect (10Gbase-T <full-duplex>)"), Some(10_000));
        assert_eq!(speed("media: autoselect (none)"), None);
        let a = Adapter { addresses: vec!["fd04::1/64".into(), "10.0.0.2/8".into()], ..Default::default() };
        assert_eq!(main_address(&a), Some("10.0.0.2"));
    }
}
