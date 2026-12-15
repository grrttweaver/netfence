//! Owns the configuration and keeps every namespace in line with it. Runs on a single thread;
//! everything else talks to it through a channel.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::net::{IpAddr, ToSocketAddrs};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

use netfence_core::model::{Config, Peer, Policy};
use netfence_core::tunnel::split_endpoint;
use netfence_core::proto::{ContainerState, Enforcement, Request, Response, State, Status, Target};

use crate::docker::{Container, Details, Docker};
use crate::launch::{self, Caller, Launch};
use crate::ruleset::{self, Facts, TABLE};
use crate::sys::{self, log, NetNs, NsId};
use crate::tunnel::{self, Tunnels};
use crate::vpn::{self, Netbird};
use crate::{adapter, appnet, Options};

/// How often to check for drift: briskly while someone is watching, lazily otherwise.
const TICK_WATCHED: Duration = Duration::from_secs(2);
const TICK_IDLE: Duration = Duration::from_secs(15);
const DOMAIN_REFRESH: Duration = Duration::from_secs(60);
const NETBIRD_REFRESH: Duration = Duration::from_secs(10);
const KILL_AFTER: Duration = Duration::from_secs(3);

const HOST_NETWORK: &str = "It shares the host's network, so a policy would firewall the whole machine.";

/// What Docker Desktop calls the computer it runs on, as seen from inside its virtual machine.
const DESKTOP_HOST: [&str; 2] = ["host.docker.internal", "gateway.docker.internal"];

const NAMES_OUTSIDE: &str = "Names are looked up outside the tunnel, so your usual DNS server sees them.";

pub enum Msg {
    Request(Request, Sender<Response>),
    Launch { app: String, caller: Caller, launch: Launch, reply: Sender<Result<Child, String>> },
    Exited { app: String, code: i32 },
    Resolved(BTreeMap<String, BTreeSet<IpAddr>>),
    DockerChanged,
    Netbird(Option<Netbird>),
}

/// What is currently loaded in one namespace.
struct Applied {
    /// Identifies the namespace's lifetime; inode numbers alone are reused.
    key: String,
    script: String,
    elements: BTreeSet<(String, IpAddr)>,
}

struct ContainerRuntime {
    applied: Applied,
    resolvers: BTreeSet<IpAddr>,
}

struct AppRuntime {
    slot: u16,
    ns: NetNs,
    applied: Option<Applied>,
    stopping: Option<Instant>,
}

/// A change that is in force but not confirmed yet. It is not saved either, so that it does not
/// survive a restart.
struct Trial {
    previous: Config,
    until: Instant,
}

pub struct Engine {
    config: Config,
    trial: Option<Trial>,
    options: Options,
    docker: Docker,
    tx: Sender<Msg>,
    host_ns: Vec<NsId>,
    containers: BTreeMap<String, ContainerRuntime>,
    apps: BTreeMap<String, AppRuntime>,
    resolved: BTreeMap<String, BTreeSet<IpAddr>>,
    /// Where the servers of tunnels are right now.
    endpoints: BTreeMap<String, IpAddr>,
    tunnels: Tunnels,
    netbird: Option<Netbird>,
    /// Whether containers were checked for rules that an earlier daemon left behind.
    inherited: bool,
    resolving: bool,
    resolved_at: Option<Instant>,
    reconciled: Instant,
    /// Last known state. It outlives an application's namespace so refusals can still be reviewed.
    state: State,
}

impl Engine {
    pub fn new(options: Options, tx: Sender<Msg>) -> Result<Self, String> {
        let config = load_config(&options.config)?;
        let host_ns = ["/proc/self/ns/net", "/proc/1/ns/net"].iter().filter_map(|p| sys::ns_id(p).ok()).collect();
        let mut apps = BTreeMap::new();
        for (id, slot) in appnet::existing() {
            match NetNs::open(appnet::ns_path(&id)) {
                Ok(ns) => drop(apps.insert(id, AppRuntime { slot, ns, applied: None, stopping: None })),
                Err(e) => log(format!("cannot reopen the namespace of {id}: {e}")),
            }
        }
        Ok(Engine {
            docker: Docker::new(&options.docker),
            config,
            trial: None,
            options,
            tx,
            host_ns,
            containers: BTreeMap::new(),
            apps,
            resolved: BTreeMap::new(),
            endpoints: BTreeMap::new(),
            tunnels: Tunnels::new(),
            netbird: None,
            inherited: false,
            resolving: false,
            resolved_at: None,
            reconciled: Instant::now(),
            state: State::default(),
        })
    }

    pub fn run(mut self, rx: Receiver<Msg>) {
        let docker = self.docker.clone();
        let tx = self.tx.clone();
        thread::spawn(move || loop {
            let mut connected = true;
            let _ = docker.watch(|| connected = tx.send(Msg::DockerChanged).is_ok());
            if !connected {
                return;
            }
            thread::sleep(Duration::from_secs(5));
        });

        let tx = self.tx.clone();
        thread::spawn(move || {
            let mut last = None;
            loop {
                let status = vpn::netbird();
                if status != last && tx.send(Msg::Netbird(status.clone())).is_err() {
                    return;
                }
                last = status;
                thread::sleep(NETBIRD_REFRESH);
            }
        });

        self.reconcile();
        let mut watched_until = Instant::now();
        loop {
            if self.trial.as_ref().is_some_and(|t| Instant::now() >= t.until) {
                log("the last change was not confirmed in time");
                self.revert();
            }
            let stopping = self.apps.values().any(|a| a.stopping.is_some());
            let watched = stopping || Instant::now() < watched_until;
            let tick = if watched { TICK_WATCHED } else { TICK_IDLE };
            let left = self.trial.as_ref().map_or(tick, |t| t.until.saturating_duration_since(Instant::now()));
            match rx.recv_timeout(tick.min(left)) {
                Ok(Msg::Request(Request::State, reply)) => {
                    // Frequent polling would otherwise keep the timeout below from ever firing.
                    if self.reconciled.elapsed() >= TICK_WATCHED {
                        self.reconcile();
                    }
                    watched_until = Instant::now() + Duration::from_secs(10);
                    let left = |t: &Trial| t.until.saturating_duration_since(Instant::now()).as_secs_f32().ceil() as u32;
                    let trial = self.trial.as_ref().map(left);
                    let state = State { config: self.config.without_secrets(), trial, ..self.state.clone() };
                    let _ = reply.send(Response::State { state: Box::new(state) });
                }
                Ok(Msg::Request(request, reply)) => {
                    let response = self.handle(request).unwrap_or_else(|message| Response::Error { message });
                    let _ = reply.send(response);
                }
                Ok(Msg::Launch { app, caller, launch, reply }) => {
                    let _ = reply.send(self.launch(&app, &caller, launch));
                    self.reconcile();
                }
                Ok(Msg::Exited { app, code }) => {
                    if self.config.app(&app).is_some() {
                        self.state.apps.entry(app).or_default().last_exit = Some(code);
                    }
                    self.reconcile();
                }
                Ok(Msg::Resolved(answers)) => {
                    // Keep earlier answers: names behind load balancers rotate through addresses.
                    for (name, ips) in answers {
                        // A tunnel needs the one address that is right at the moment.
                        if let Some(first) = ips.iter().find(|ip| ip.is_ipv4()).or(ips.first()) {
                            self.endpoints.entry(name.clone()).and_modify(|ip| if !ips.contains(ip) { *ip = *first }).or_insert(*first);
                        }
                        self.resolved.entry(name).or_default().extend(ips);
                    }
                    self.resolving = false;
                    self.resolved_at = Some(Instant::now());
                    self.reconcile();
                }
                Ok(Msg::Netbird(status)) => {
                    self.netbird = status;
                    self.reconcile();
                }
                Ok(Msg::DockerChanged) | Err(RecvTimeoutError::Timeout) => self.reconcile(),
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }

    /// Go back to the configuration before the change on trial.
    fn revert(&mut self) {
        if let Some(trial) = self.trial.take() {
            self.config = trial.previous;
            log("the last change is undone");
            self.reconcile();
        }
    }

    fn handle(&mut self, request: Request) -> Result<Response, String> {
        let deleted = match request {
            Request::StopApp { id } => {
                let app = self.apps.get_mut(&id).ok_or("the application is not running")?;
                signal(&app.ns, libc::SIGTERM);
                app.stopping = Some(Instant::now());
                return Ok(Response::Ok);
            }
            Request::Ruleset { target } => return self.ruleset(&target).map(|text| Response::Text { text }),
            Request::Keep => {
                if self.trial.is_none() {
                    return Err("there is nothing left to keep; the change was undone already".into());
                }
                save_config(&self.options.config, &self.config)?;
                self.trial = None;
                return Ok(Response::Ok);
            }
            Request::Revert => {
                self.revert();
                return Ok(Response::Ok);
            }
            _ if self.trial.is_some() => {
                return Err("the last change still has to be kept or undone first".into());
            }
            Request::DeleteApp { ref id } if self.apps.contains_key(id) => {
                return Err("stop the application before deleting it".into());
            }
            Request::DeleteApp { ref id } => Some(id.clone()),
            _ => None,
        };
        let trial = match request {
            Request::Try { seconds, .. } => Some(Duration::from_secs(seconds.clamp(3, 600).into())),
            _ => None,
        };
        let mut next = self.config.clone();
        next.update(request)?;
        if trial.is_none() {
            save_config(&self.options.config, &next)?;
        }
        let previous = std::mem::replace(&mut self.config, next);
        self.trial = trial.map(|time| Trial { previous, until: Instant::now() + time });
        if let Some(id) = deleted {
            self.state.apps.remove(&id);
        }
        self.reconcile();
        Ok(Response::Ok)
    }

    fn ruleset(&self, target: &Target) -> Result<String, String> {
        const NOT_LOADED: &str = "no rules are loaded because the target is not running or not managed";
        let list = |ns: &NetNs| sys::run(Some(ns), "nft", &["list", "table", "inet", TABLE], None);
        match target {
            Target::App(id) => list(&self.apps.get(id).ok_or(NOT_LOADED)?.ns),
            Target::Container(name) => {
                if !self.containers.contains_key(name) {
                    return Err(NOT_LOADED.into());
                }
                let all = self.docker.containers()?;
                let container = all.iter().find(|c| &c.name == name).ok_or("the container is gone")?;
                list(&self.open_container(container)?.ok_or(NOT_LOADED)?.1)
            }
        }
    }

    /// What is known about this machine, apart from its containers.
    fn facts(&self) -> Facts {
        let mut facts = Facts { host: host_addresses(), ..vpn_facts(&self.state) };
        if self.options.docker_desktop {
            facts.host.extend(DESKTOP_HOST.iter().filter_map(|name| self.resolved.get(*name)).flatten());
        }
        facts
    }

    /// Bring every namespace in line with the configuration.
    fn reconcile(&mut self) {
        let list = match self.docker.containers() {
            Ok(list) => {
                self.state.docker_error = None;
                Some(list)
            }
            Err(e) => {
                self.state.docker_error = Some(e);
                None
            }
        };
        self.state.vpns = vpn::detect(self.netbird.as_ref()).unwrap_or_else(|e| {
            log(e);
            vec![]
        });
        // Those of Docker Desktop's virtual machine would only be mistaken for the ones of the computer around it.
        if !self.options.docker_desktop {
            self.state.adapters = adapter::detect().unwrap_or_else(|e| {
                log(e);
                vec![]
            });
        }
        let mut facts = self.facts();
        for c in list.iter().flatten().filter(|c| c.running) {
            facts.containers.insert(c.name.clone(), c.ips.clone());
        }
        if let Some(list) = &list {
            self.reconcile_containers(list, &mut facts);
            self.inherited = true;
        }
        self.reconcile_apps(&facts);
        if list.is_some() {
            self.tunnels.sweep();
        }
        self.state.tunnels = self.tunnels.states();
        self.refresh_domains();
        self.reconciled = Instant::now();
    }

    fn reconcile_containers(&mut self, list: &[Container], facts: &mut Facts) {
        let mut states = vec![];
        // Containers can share a namespace (`--network container:x`); only one policy can win there.
        let mut owners: BTreeMap<NsId, (String, String)> = BTreeMap::new();
        for c in list {
            let mut state = ContainerState {
                name: c.name.clone(),
                image: c.image.clone(),
                running: c.running,
                network_mode: c.network_mode.clone(),
                ips: c.ips.iter().map(|ip| ip.to_string()).collect(),
                enforcement: Enforcement::default(),
            };
            match self.config.containers.get(&c.name).and_then(|id| self.config.policy(id)).cloned() {
                Some(policy) => {
                    state.enforcement = self.enforce_container(c, &policy, facts, &mut owners).unwrap_or_else(|e| {
                        Enforcement { status: Status::Failed(e), ..Default::default() }
                    });
                    let known = self.state.containers.iter().find(|old| old.name == c.name);
                    if known.map(|old| &old.enforcement.status) != Some(&state.enforcement.status) {
                        log(format!("container {}: {:?}", c.name, state.enforcement.status));
                    }
                }
                None if self.containers.contains_key(&c.name) => match self.release_container(c) {
                    Ok(()) => drop(self.containers.remove(&c.name)),
                    Err(e) => state.enforcement.status = Status::Failed(format!("Cannot remove the old rules: {e}")),
                },
                None if !self.inherited && c.running && self.has_rules(c) => {
                    if let Err(e) = self.release_container(c) {
                        state.enforcement.status = Status::Failed(format!("Cannot remove the old rules: {e}"));
                    }
                }
                None => {}
            }
            states.push(state);
        }
        for (name, _) in self.config.containers.iter().filter(|(n, _)| !list.iter().any(|c| &c.name == *n)) {
            let warning = "No container with this name exists. The policy applies once one is created.".to_string();
            let enforcement = Enforcement { status: Status::Waiting, warnings: vec![warning], ..Default::default() };
            states.push(ContainerState { name: name.clone(), enforcement, ..Default::default() });
        }
        self.containers.retain(|name, _| list.iter().any(|c| c.running && &c.name == name));
        self.state.containers = states;
    }

    /// Open a running container's namespace, or `None` when it is not running.
    fn open_container(&self, c: &Container) -> Result<Option<(Details, NetNs)>, String> {
        let Some(details) = self.docker.inspect(&c.id)? else { return Ok(None) };
        let ns = NetNs::open(format!("/proc/{}/ns/net", details.pid));
        // With an engine on another machine the process id is meaningless here, and could even match
        // an unrelated process. The control group proves that we opened the right one.
        let cgroup = fs::read_to_string(format!("/proc/{}/cgroup", details.pid)).unwrap_or_default();
        let ns = ns.ok().filter(|_| cgroup.contains(&c.id)).ok_or(
            "Its process was not found on this machine. Docker Desktop and remote engines run containers in \
             another machine, where this daemon cannot reach them.",
        )?;
        if self.host_ns.contains(&ns.id) {
            return Err(HOST_NETWORK.into());
        }
        Ok(Some((details, ns)))
    }

    fn enforce_container(
        &mut self,
        c: &Container,
        policy: &Policy,
        facts: &mut Facts,
        owners: &mut BTreeMap<NsId, (String, String)>,
    ) -> Result<Enforcement, String> {
        if c.network_mode == "host" {
            return Err(HOST_NETWORK.into());
        }
        let waiting = Enforcement { status: Status::Waiting, ..Default::default() };
        if !c.running {
            return Ok(waiting);
        }
        let Some((details, ns)) = self.open_container(c)? else { return Ok(waiting) };
        if let Some((owner, other)) = owners.get(&ns.id) {
            if *other != policy.id {
                return Err(format!("It shares a network with \"{owner}\", which has a different policy."));
            }
        }
        owners.insert(ns.id, (c.name.clone(), policy.id.clone()));

        let key = format!("{} {} {:?}", c.id, details.started_at, ns.id);
        let previous = self.containers.remove(&c.name).filter(|r| r.applied.key == key);
        // Read once per start: the container can write to this file and must not widen its own policy.
        let resolvers = match &previous {
            Some(p) => p.resolvers.clone(),
            None => sys::parse_resolv_conf(&read_of_docker(&details.resolv_conf).unwrap_or_default()),
        };
        facts.resolvers = resolvers.clone();
        let tunnels = tunnel::wanted(&self.config, policy);
        facts.tunnel_dns = tunnels.iter().find_map(|t| t.resolver());
        // Before the rules, so that nothing they allow can leave any other way.
        let problems = self.tunnels.attach(&ns, &tunnels, &self.endpoints);
        let result = enforce(&ns, &key, policy, facts, &self.resolved, previous.map(|p| p.applied));
        let (applied, result) = match result {
            Ok((applied, enforcement)) => (applied, Ok(enforcement)),
            // Remember the namespace anyway, so that unassigning the policy still cleans it up.
            Err(e) => (Applied { key, script: String::new(), elements: BTreeSet::new() }, Err(e)),
        };
        self.containers.insert(c.name.clone(), ContainerRuntime { applied, resolvers });
        let mut enforcement = result?;
        enforcement.warnings.extend(problems);
        if policy.dns && tunnels.iter().any(|t| t.carries_everything()) && facts.tunnel_dns.is_none() {
            enforcement.warnings.push(NAMES_OUTSIDE.into());
        }
        if details.net_admin {
            enforcement.warnings.push(
                "This container is privileged or has NET_ADMIN, so a process inside it can delete these rules.".into(),
            );
        } else if details.net_raw {
            enforcement.warnings.push(
                "This container has NET_RAW (Docker's default). Root inside it could bypass the rules with raw \
                 packets. Add cap_drop: NET_RAW if you do not trust it."
                    .into(),
            );
        }
        Ok(enforcement)
    }

    fn has_rules(&self, c: &Container) -> bool {
        let Ok(Some((_, ns))) = self.open_container(c) else { return false };
        sys::run(Some(&ns), "nft", &["list", "table", "inet", TABLE], None).is_ok()
    }

    fn release_container(&mut self, c: &Container) -> Result<(), String> {
        if !c.running {
            return Ok(());
        }
        let Some((_, ns)) = self.open_container(c)? else { return Ok(()) };
        self.tunnels.attach(&ns, &[], &self.endpoints);
        sys::nft_load(Some(&ns), &format!("table inet {TABLE}\ndelete table inet {TABLE}\n"))
    }

    fn reconcile_apps(&mut self, facts: &Facts) {
        let mut processes = sys::processes_by_netns();
        for (id, mut runtime) in std::mem::take(&mut self.apps) {
            let count = processes.remove(&runtime.ns.id).map_or(0, |p| p.len());
            let policy = self.config.app(&id).and_then(|a| self.config.policy(&a.policy)).cloned();
            let mut enforcement = Enforcement::default();
            if let Some(policy) = policy {
                let tunnels = tunnel::wanted(&self.config, &policy);
                let mut facts = app_facts(facts, runtime.slot);
                facts.tunnel_dns = tunnels.iter().find_map(|t| t.resolver());
                let key = format!("{:?}", runtime.ns.id);
                let problems = self.tunnels.attach(&runtime.ns, &tunnels, &self.endpoints);
                match enforce(&runtime.ns, &key, &policy, &facts, &self.resolved, runtime.applied.take()) {
                    Ok((applied, loaded)) => {
                        runtime.applied = Some(applied);
                        enforcement = loaded;
                        enforcement.warnings.extend(problems);
                        let everything = tunnels.iter().any(|t| t.carries_everything());
                        if policy.dns && everything && facts.tunnel_dns.is_none() {
                            enforcement.warnings.push(NAMES_OUTSIDE.into());
                        }
                        if policy.dns && facts.resolvers.is_empty() {
                            enforcement.warnings.push(
                                "This machine has no DNS server that is reachable from a namespace, so names will \
                                 not resolve."
                                    .into(),
                            );
                        }
                    }
                    Err(e) => {
                        enforcement.status = Status::Failed(e);
                    }
                }
            }
            let state = self.state.apps.entry(id.clone()).or_default();
            if state.enforcement.status != enforcement.status {
                log(format!("application {id}: {:?}", enforcement.status));
            }
            state.processes = count;
            state.enforcement = enforcement;
            if count == 0 {
                state.ip = None;
                state.enforcement.status = Status::Waiting;
                appnet::destroy(&id);
                continue;
            }
            state.ip = Some(appnet::addresses(runtime.slot).1.to_string());
            if runtime.stopping.is_some_and(|since| since.elapsed() > KILL_AFTER) {
                signal(&runtime.ns, libc::SIGKILL);
            }
            self.apps.insert(id, runtime);
        }
        for app in &self.config.apps {
            let state = self.state.apps.entry(app.id.clone()).or_default();
            if state.enforcement.status == Status::Unmanaged {
                state.enforcement.status = Status::Waiting;
            }
        }
    }

    fn launch(&mut self, id: &str, caller: &Caller, launch: Launch) -> Result<Child, String> {
        if caller.uid == 0 {
            return Err("start applications as a regular user; root could simply remove its own rules".into());
        }
        let app = self.config.app(id).ok_or_else(|| format!("there is no application \"{id}\""))?.clone();
        let policy = self.config.policy(&app.policy).ok_or("its policy does not exist")?.clone();
        if !self.apps.contains_key(id) {
            let used = self.apps.values().map(|a| a.slot).collect();
            let slot = appnet::free_slot(&used).ok_or("too many applications are running")?;
            let tunnels = tunnel::wanted(&self.config, &policy);
            let mut facts = self.facts();
            facts.tunnel_dns = tunnels.iter().find_map(|t| t.resolver());
            for c in self.state.containers.iter().filter(|c| c.running) {
                facts.containers.insert(c.name.clone(), c.ips.iter().filter_map(|ip| ip.parse().ok()).collect());
            }
            let facts = app_facts(&facts, slot);
            let resolved = &self.resolved;
            let mut applied = None;
            let ns = appnet::create(id, slot, |ns| {
                applied = Some(enforce(ns, &format!("{:?}", ns.id), &policy, &facts, resolved, None)?.0);
                Ok(())
            })?;
            // Before the program starts, so that its first connection already takes the tunnel.
            self.tunnels.attach(&ns, &tunnels, &self.endpoints);
            self.apps.insert(id.to_string(), AppRuntime { slot, ns, applied, stopping: None });
        }
        let runtime = self.apps.get_mut(id).ok_or("the namespace is gone")?;
        runtime.stopping = None;
        self.state.apps.entry(id.to_string()).or_default().last_exit = None;
        let resolvers: Vec<IpAddr> = appnet::resolvers().into_iter().collect();
        launch::spawn(&app, &runtime.ns, caller, launch, &self.options.runtime, &resolvers)
    }

    fn refresh_domains(&mut self) {
        let mut wanted = BTreeSet::new();
        if self.options.docker_desktop {
            wanted.extend(DESKTOP_HOST.map(str::to_string));
        }
        for rule in self.config.policies.iter().flat_map(|p| &p.rules).filter(|r| r.enabled) {
            if let Peer::Domain { name } = &rule.peer {
                wanted.insert(name.clone());
            }
            for peer in rule.tunnel().and_then(|id| self.config.tunnel(id)).into_iter().flat_map(|t| &t.peers) {
                let host = peer.endpoint.as_ref().and_then(|e| split_endpoint(e)).map(|(host, _)| host);
                wanted.extend(host.filter(|h| h.parse::<IpAddr>().is_err()).map(str::to_string));
            }
        }
        self.endpoints.retain(|name, _| wanted.contains(name));
        self.resolved.retain(|name, _| wanted.contains(name));
        let stale = self.resolved_at.is_none_or(|at| at.elapsed() > DOMAIN_REFRESH);
        let missing = wanted.iter().any(|name| !self.resolved.contains_key(name));
        if wanted.is_empty() || self.resolving || !(stale || missing) {
            return;
        }
        self.resolving = true;
        let tx = self.tx.clone();
        thread::spawn(move || {
            let resolve = |name: String| {
                let ips = (name.as_str(), 0).to_socket_addrs().map(|a| a.map(|a| a.ip()).collect()).unwrap_or_default();
                (name, ips)
            };
            let _ = tx.send(Msg::Resolved(wanted.into_iter().map(resolve).collect()));
        });
    }
}

/// Read one of Docker's own files. From inside a container they are only found the way process 1 sees them.
fn read_of_docker(path: &str) -> std::io::Result<String> {
    fs::read_to_string(path).or_else(|e| fs::read_to_string(format!("/proc/1/root{path}")).map_err(|_| e))
}

/// VPN networks and devices as rules refer to them.
fn vpn_facts(state: &State) -> Facts {
    let mut facts = Facts::default();
    for vpn in &state.vpns {
        facts.vpns.insert(vpn.interface.clone(), vpn.ranges.iter().filter_map(|r| r.parse().ok()).collect());
        facts.devices.extend(vpn.devices.iter().filter_map(|d| Some((d.name.clone(), d.ip.parse().ok()?))));
    }
    facts
}

/// Every address of this machine, apart from loopback and our own application links.
fn host_addresses() -> BTreeSet<IpAddr> {
    let interfaces = sys::interface_addresses().unwrap_or_else(|e| {
        log(e);
        BTreeMap::new()
    });
    let ips = interfaces.into_iter().filter(|(name, _)| !appnet::is_app_interface(name)).flat_map(|(_, ips)| ips);
    ips.filter(|ip| match ip {
        IpAddr::V4(v4) => !v4.is_loopback(),
        IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unicast_link_local(),
    })
    .collect()
}

/// The facts as one application sees them: its own gateway is the host too.
fn app_facts(facts: &Facts, slot: u16) -> Facts {
    let mut facts = facts.clone();
    facts.resolvers = appnet::resolvers();
    facts.host.insert(appnet::addresses(slot).0.into());
    facts
}

/// Load what changed, then read the counters back, which doubles as the check that the rules are still there.
fn enforce(
    ns: &NetNs,
    key: &str,
    policy: &Policy,
    facts: &Facts,
    resolved: &BTreeMap<String, BTreeSet<IpAddr>>,
    previous: Option<Applied>,
) -> Result<(Applied, Enforcement), String> {
    let rendered = ruleset::render(policy, facts);
    let elements = ruleset::domain_elements(policy, resolved);
    let stats = || sys::run(Some(ns), "nft", &["-j", "list", "table", "inet", TABLE], None);
    let load = || sys::nft_load(Some(ns), &format!("{}{}", rendered.script, ruleset::add_elements(elements.iter())));

    let mut warnings = rendered.warnings.clone();
    let json = match previous.filter(|p| p.key == key && p.script == rendered.script) {
        // Only add addresses to live rules, so that the counters survive.
        Some(p) => match stats() {
            Ok(json) => {
                let added = ruleset::add_elements(elements.difference(&p.elements));
                if !added.is_empty() {
                    sys::nft_load(Some(ns), &added)?;
                }
                json
            }
            Err(_) => {
                log("rules disappeared from a namespace; restoring them");
                warnings.push("Something removed the rules; they have been restored.".into());
                load()?;
                stats()?
            }
        },
        None => {
            load()?;
            stats()?
        }
    };
    for (i, rule) in policy.rules.iter().enumerate().filter(|(_, r)| r.enabled) {
        if let Peer::Domain { name } = &rule.peer {
            if resolved.get(name).is_none_or(|ips| ips.is_empty()) {
                warnings.push(format!("Rule {} has no effect yet: \"{name}\" has not resolved.", i + 1));
            }
        }
    }
    let (counters, blocked) = ruleset::parse_stats(&json)?;
    let enforcement = Enforcement { status: Status::Enforced, warnings, counters, blocked };
    Ok((Applied { key: key.into(), script: rendered.script, elements }, enforcement))
}

fn signal(ns: &NetNs, signal: i32) {
    for pid in sys::processes_by_netns().remove(&ns.id).unwrap_or_default() {
        // SAFETY: plain system call.
        unsafe { libc::kill(pid, signal) };
    }
}

fn load_config(path: &Path) -> Result<Config, String> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let config = Config::default();
            save_config(path, &config)?;
            return Ok(config);
        }
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    let config: Config = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    config.validate().map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(config)
}

/// Write to a temporary file and rename it, so a crash never leaves half a configuration.
fn save_config(path: &Path, config: &Config) -> Result<(), String> {
    let write = || -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let temporary: PathBuf = path.with_extension("json.new");
        let mut file =
            fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&temporary)?;
        file.write_all(&serde_json::to_vec_pretty(config)?)?;
        file.sync_all()?;
        fs::rename(&temporary, path)
    };
    write().map_err(|e| format!("cannot save {}: {e}", path.display()))
}
