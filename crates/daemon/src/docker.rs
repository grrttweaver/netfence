//! A minimal Docker Engine API client. HTTP/1.0 keeps responses unchunked, so no HTTP library is needed.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::IpAddr;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;

/// Marks the container that a daemon runs in itself, which does not belong on the map.
const OWN_LABEL: &str = "app.netfence.daemon";

#[derive(Clone)]
pub struct Docker {
    socket: PathBuf,
}

#[derive(Clone, Debug)]
pub struct Container {
    pub id: String,
    pub name: String,
    pub image: String,
    pub running: bool,
    pub network_mode: String,
    pub ips: Vec<IpAddr>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Details {
    pub pid: i32,
    pub started_at: String,
    pub resolv_conf: String,
    pub net_admin: bool,
    pub net_raw: bool,
}

impl Docker {
    pub fn new(socket: impl AsRef<Path>) -> Self {
        Docker { socket: socket.as_ref().to_path_buf() }
    }

    fn get(&self, path: &str, timeout: Option<Duration>) -> Result<BufReader<UnixStream>, String> {
        let fail = |e: std::io::Error| format!("Docker is not reachable at {}: {e}", self.socket.display());
        let mut stream = UnixStream::connect(&self.socket).map_err(fail)?;
        stream.set_read_timeout(timeout).map_err(fail)?;
        write!(stream, "GET {path} HTTP/1.0\r\nHost: docker\r\n\r\n").map_err(fail)?;
        let mut reader = BufReader::new(stream);
        let mut status = String::new();
        reader.read_line(&mut status).map_err(fail)?;
        loop {
            let mut header = String::new();
            if reader.read_line(&mut header).map_err(fail)? == 0 || header.trim().is_empty() {
                break;
            }
        }
        match status.split_whitespace().nth(1) {
            Some("200") => Ok(reader),
            _ => Err(format!("Docker refused {path}: {}", status.trim())),
        }
    }

    fn get_json(&self, path: &str) -> Result<Value, String> {
        let mut body = String::new();
        let mut reader = self.get(path, Some(Duration::from_secs(10)))?;
        reader.read_to_string(&mut body).map_err(|e| format!("Docker stopped answering: {e}"))?;
        serde_json::from_str(&body).map_err(|e| format!("unreadable Docker answer: {e}"))
    }

    pub fn containers(&self) -> Result<Vec<Container>, String> {
        let list = self.get_json("/containers/json?all=1")?;
        let mut result: Vec<Container> = list.as_array().into_iter().flatten().filter_map(parse_container).collect();
        result.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(result)
    }

    /// `None` when the container is not running.
    pub fn inspect(&self, id: &str) -> Result<Option<Details>, String> {
        let v = self.get_json(&format!("/containers/{id}/json"))?;
        let pid = v["State"]["Pid"].as_i64().unwrap_or(0) as i32;
        if pid <= 0 || v["State"]["Running"].as_bool() != Some(true) {
            return Ok(None);
        }
        let host = &v["HostConfig"];
        let lists = |key: &str, cap: &str| {
            host[key].as_array().into_iter().flatten().filter_map(Value::as_str).any(|c| {
                let c = c.to_ascii_uppercase();
                c == "ALL" || c.trim_start_matches("CAP_") == cap
            })
        };
        let privileged = host["Privileged"].as_bool() == Some(true);
        Ok(Some(Details {
            pid,
            started_at: v["State"]["StartedAt"].as_str().unwrap_or("").into(),
            resolv_conf: v["ResolvConfPath"].as_str().unwrap_or("").into(),
            net_admin: privileged || lists("CapAdd", "NET_ADMIN"),
            net_raw: privileged || lists("CapAdd", "NET_RAW") || !lists("CapDrop", "NET_RAW"),
        }))
    }

    /// Call `on_event` whenever containers start, stop or change networks. Returns when the stream ends.
    pub fn watch(&self, mut on_event: impl FnMut()) -> Result<(), String> {
        // {"type":["container","network"],"event":[...]}; health checks would otherwise flood the stream.
        let path = "/events?filters=%7B%22type%22%3A%5B%22container%22%2C%22network%22%5D%2C%22event%22%3A%5B\
                    %22start%22%2C%22die%22%2C%22destroy%22%2C%22rename%22%2C%22connect%22%2C%22disconnect%22%5D%7D";
        let mut reader = self.get(path, None)?;
        on_event();
        let mut line = String::new();
        while reader.read_line(&mut line).map_err(|e| e.to_string())? > 0 {
            on_event();
            line.clear();
        }
        Ok(())
    }
}

fn parse_container(c: &Value) -> Option<Container> {
    if !c["Labels"][OWN_LABEL].is_null() {
        return None;
    }
    // Legacy links add names such as "/web/db"; the real one has a single slash.
    let names = c["Names"].as_array()?.iter().filter_map(Value::as_str);
    let name = names.map(|n| n.trim_start_matches('/')).find(|n| !n.contains('/'))?;
    let networks = c["NetworkSettings"]["Networks"].as_object();
    let ips = networks.into_iter().flat_map(|n| n.values()).flat_map(|n| [&n["IPAddress"], &n["GlobalIPv6Address"]]);
    Some(Container {
        id: c["Id"].as_str()?.into(),
        name: name.into(),
        image: c["Image"].as_str().unwrap_or("").into(),
        running: matches!(c["State"].as_str(), Some("running" | "paused")),
        network_mode: c["HostConfig"]["NetworkMode"].as_str().unwrap_or("").into(),
        ips: ips.filter_map(|ip| ip.as_str()?.parse().ok()).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_daemon_leaves_its_own_container_out() {
        let container = |labels| serde_json::json!({"Id": "1", "Names": ["/a/b", "/web"], "State": "running", "Labels": labels});
        assert_eq!(parse_container(&container(serde_json::json!({"x": "y"}))).unwrap().name, "web");
        assert!(parse_container(&container(serde_json::json!({OWN_LABEL: ""}))).is_none());
    }
}
