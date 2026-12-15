//! Thin wrappers over namespaces, /proc and the `ip` and `nft` tools.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::Value;

/// Device and inode, which identify a live namespace.
pub type NsId = (u64, u64);

pub struct NetNs {
    file: File,
    pub id: NsId,
}

impl NetNs {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let file = File::open(path)?;
        let meta = file.metadata()?;
        Ok(NetNs { id: (meta.dev(), meta.ino()), file })
    }

    pub fn raw_fd(&self) -> i32 {
        self.file.as_raw_fd()
    }
}

pub fn ns_id(path: impl AsRef<Path>) -> io::Result<NsId> {
    let meta = fs::metadata(path)?;
    Ok((meta.dev(), meta.ino()))
}

/// Run a tool, optionally inside a network namespace, and return its stdout.
pub fn run(ns: Option<&NetNs>, program: &str, args: &[&str], stdin: Option<&str>) -> Result<String, String> {
    let mut command = Command::new(program);
    command.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    command.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() });
    if let Some(ns) = ns {
        let fd = ns.raw_fd();
        // SAFETY: setns is async-signal-safe and the descriptor outlives the spawn below.
        unsafe {
            command.pre_exec(move || match libc::setns(fd, libc::CLONE_NEWNET) {
                0 => Ok(()),
                _ => Err(io::Error::last_os_error()),
            });
        }
    }
    let mut child = command.spawn().map_err(|e| format!("cannot run {program}: {e}"))?;
    if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
        // A tool that exits early closes the pipe; its stderr explains why, so ignore EPIPE.
        let _ = pipe.write_all(text.as_bytes());
    }
    let out = child.wait_with_output().map_err(|e| format!("{program}: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("{program} {}: {}", args.join(" "), stderr.trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn ip(args: &[&str]) -> Result<String, String> {
    run(None, "ip", args, None)
}

pub fn nft_load(ns: Option<&NetNs>, script: &str) -> Result<(), String> {
    run(ns, "nft", &["-f", "-"], Some(script)).map(drop)
}

/// Interface name -> addresses, for the namespace the daemon runs in.
pub fn interface_addresses() -> Result<BTreeMap<String, Vec<IpAddr>>, String> {
    parse_addresses(&ip(&["-j", "addr", "show"])?)
}

pub fn parse_addresses(json: &str) -> Result<BTreeMap<String, Vec<IpAddr>>, String> {
    let root: Value = serde_json::from_str(json).map_err(|e| format!("unreadable ip output: {e}"))?;
    let mut result = BTreeMap::new();
    for link in root.as_array().into_iter().flatten() {
        let Some(name) = link["ifname"].as_str() else { continue };
        let ips = link["addr_info"].as_array().into_iter().flatten();
        let ips = ips.filter_map(|a| a["local"].as_str()?.parse().ok()).collect();
        result.insert(name.to_string(), ips);
    }
    Ok(result)
}

/// Applications run in a PID namespace of their own: the launch helper stays outside it and its
/// init is process 1 inside. Unlike a process name, an application cannot forge that.
fn is_helper(status: &str) -> bool {
    let pids = status.lines().find_map(|l| l.strip_prefix("NSpid:")).unwrap_or("");
    matches!(pids.split_whitespace().collect::<Vec<_>>()[..], [_] | [_, "1"])
}

/// Processes grouped by network namespace, without the helpers we leave next to applications.
pub fn processes_by_netns() -> BTreeMap<NsId, Vec<i32>> {
    let mut result: BTreeMap<NsId, Vec<i32>> = BTreeMap::new();
    for entry in fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse::<i32>().ok()) else { continue };
        if fs::read_to_string(entry.path().join("status")).is_ok_and(|s| is_helper(&s)) {
            continue;
        }
        if let Ok(id) = ns_id(entry.path().join("ns/net")) {
            result.entry(id).or_default().push(pid);
        }
    }
    result
}

/// `nameserver` entries, plus the upstream servers Docker records for its embedded resolver.
pub fn parse_resolv_conf(text: &str) -> BTreeSet<IpAddr> {
    let mut servers = BTreeSet::new();
    for line in text.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("nameserver") {
            servers.extend(rest.trim().split('%').next().and_then(|ip| ip.parse::<IpAddr>().ok()));
        } else if let Some((_, rest)) = line.split_once("ExtServers: [") {
            // `host(1.2.3.4)` entries are queried from the host's namespace and need no rule.
            servers.extend(rest.trim_end_matches(']').split_whitespace().filter_map(|ip| ip.parse::<IpAddr>().ok()));
        }
    }
    servers
}

pub fn log(message: impl AsRef<str>) {
    eprintln!("netfence: {}", message.as_ref());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers_are_told_apart_from_applications() {
        for (nspid, helper) in [("900", true), ("901\t1", true), ("902\t2", false), ("903\t7\t1", false)] {
            assert_eq!(is_helper(&format!("Name:\tx\nNSpid:\t{nspid}\nThreads:\t1\n")), helper, "{nspid}");
        }
    }

    #[test]
    fn resolv_conf_variants() {
        let text = "# c\nnameserver 127.0.0.11\nnameserver fe80::1%eth0\noptions ndots:0\n\
                    # ExtServers: [host(127.0.0.53) 8.8.8.8]\n";
        let got: Vec<String> = parse_resolv_conf(text).iter().map(|i| i.to_string()).collect();
        assert_eq!(got, ["8.8.8.8", "127.0.0.11", "fe80::1"]);
    }
}
