#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod adapters;
mod canvas;
mod demo;
mod draft;
mod firewall;
mod graph;
mod inspector;
mod policies;
mod servers;
mod theme;
mod widgets;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::thread;
use std::time::Duration;

use canvas::Editor;
use draft::{AppDraft, PolicyDraft};
use eframe::egui::{self, pos2, Align, Layout, Margin, Pos2, RichText, TextEdit, Ui};
use graph::Node;
use inspector::{Ask, Ruleset};
use netfence_core::model::{new_id, App, Peer, Target};
use netfence_core::tunnel::Tunnel;
use netfence_core::proto::{Change, Firewall, Request, Response, State};
use policies::Policies;
use servers::{Line, Relay, Server, Servers, Trouble};
use theme::{semibold, Theme};
use widgets::{field, notice, primary};

const REFRESH: Duration = Duration::from_millis(1500);
/// Looking at the adapters of a Mac takes a few commands.
#[cfg(target_os = "macos")]
const ADAPTER_REFRESH: Duration = Duration::from_secs(5);
/// The machine's own firewall rarely changes, and is only read while someone looks at it.
const FIREWALL_REFRESH: f64 = 10.0;
/// How long a server waits for word that a change is fine before it goes back.
const TRIAL_SECONDS: u32 = 30;
/// Without news for this long, what is on the screen may no longer be true.
const STALE: f64 = 5.0;

fn main() -> eframe::Result {
    let demo = match std::env::args().nth(1).as_deref() {
        None => false,
        Some("--demo") => true,
        Some(_) => {
            eprintln!("Usage: netfence-gui [--demo]\n  --demo  try the window with made-up containers; nothing is enforced");
            std::process::exit(2);
        }
    };
    let icon = if cfg!(target_os = "macos") {
        // The one of the app bundle, which has the margins that are usual there.
        egui::IconData::default()
    } else {
        eframe::icon_data::from_png_bytes(include_bytes!("../icon.png")).unwrap_or_default()
    };
    let viewport = egui::ViewportBuilder::default()
        .with_title(if demo { "Netfence (demo)" } else { "Netfence" })
        .with_app_id("netfence")
        .with_inner_size([1360.0, 840.0])
        .with_min_inner_size([960.0, 560.0])
        .with_icon(icon);
    let options = eframe::NativeOptions { viewport, ..Default::default() };
    let result = eframe::run_native("netfence", options, Box::new(move |cc| Ok(Box::new(Gui::new(cc, demo)))));
    #[cfg(windows)]
    if let Err(e) = &result {
        message_box(&format!("The window could not be opened: {e}\n\nAn update of the graphics driver may help."));
    }
    result
}

/// Without a console there is no other place to say why nothing happens.
#[cfg(windows)]
fn message_box(text: &str) {
    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(window: *mut std::ffi::c_void, text: *const u16, title: *const u16, kind: u32) -> i32;
    }
    const ICON_ERROR: u32 = 0x10;
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (text, title) = (wide(text), wide("Netfence"));
    // SAFETY: both strings end in a zero and outlive the call.
    unsafe { MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), ICON_ERROR) };
}

enum Event {
    State(Result<Box<State>, Trouble>),
    /// The outcome of a request, with the changes it applied, if any.
    Done(Result<(), Trouble>, Option<Vec<Change>>),
    Ruleset(Target, Result<String, String>),
    Firewall(Result<Firewall, String>),
}

/// All traffic with one daemon happens here, so a slow answer never freezes the window.
fn worker(mut line: Line, requests: Receiver<Request>, events: Sender<Event>, ctx: egui::Context) {
    let mut failures = 0;
    #[cfg(target_os = "macos")]
    let mut adapters: Option<(std::time::Instant, Vec<netfence_core::proto::Adapter>)> = None;
    loop {
        let state = line.call(&Request::State).and_then(|r| match r {
            #[cfg(target_os = "macos")]
            Response::State { mut state } if line.is_docker() => {
                let fresh = adapters.take().filter(|(at, _)| at.elapsed() < ADAPTER_REFRESH);
                let (at, found) = fresh.unwrap_or_else(|| (std::time::Instant::now(), adapters::detect()));
                state.adapters = found.clone();
                adapters = Some((at, found));
                Ok(state)
            }
            Response::State { state } => Ok(state),
            _ => Err(Trouble { message: "unexpected answer from the daemon".into(), lost: false, hopeless: false, remedy: None }),
        });
        failures = if state.is_ok() { 0 } else { failures + 1 };
        let hopeless = state.as_ref().is_err_and(|e| e.hopeless);
        if events.send(Event::State(state)).is_err() {
            return;
        }
        ctx.request_repaint();
        let request = match () {
            _ if hopeless => requests.recv().map_err(|_| RecvTimeoutError::Disconnected),
            // Do not hammer a server that is in trouble.
            _ if matches!(line, Line::Relay(_)) => requests.recv_timeout(REFRESH * failures.clamp(1, 6)),
            _ => requests.recv_timeout(REFRESH),
        };
        let request = match request {
            Ok(Request::State) | Err(RecvTimeoutError::Timeout) => continue,
            Ok(request) => request,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        let result = line.call(&request);
        let event = match (request, result) {
            (Request::Ruleset { target }, Ok(Response::Text { text })) => Event::Ruleset(target, Ok(text)),
            (Request::Ruleset { target }, Err(e)) => Event::Ruleset(target, Err(e.message)),
            (Request::Firewall, Ok(Response::Firewall { firewall })) => Event::Firewall(Ok(firewall)),
            (Request::Firewall, Err(e)) if e.message.contains("unknown variant") => {
                Event::Firewall(Err("The Netfence on this machine is too old for that. Update it to see the firewall.".into()))
            }
            (Request::Firewall, Err(e)) => Event::Firewall(Err(e.message)),
            (Request::Apply { changes } | Request::Try { changes, .. }, result) => {
                Event::Done(result.map(drop), Some(changes))
            }
            (_, result) => Event::Done(result.map(drop), None),
        };
        if events.send(event).is_err() {
            return;
        }
    }
}

/// Where the arrangement of the maps and the list of servers are kept.
fn config_dir() -> Option<PathBuf> {
    let config = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from);
    #[cfg(windows)]
    let config = config.or_else(|| std::env::var_os("APPDATA").map(PathBuf::from));
    #[cfg(target_os = "macos")]
    let config = config.or_else(|| Some(PathBuf::from(std::env::var_os("HOME")?).join("Library/Application Support")));
    let config = config.or_else(|| Some(PathBuf::from(std::env::var_os("HOME")?).join(".config")))?;
    Some(config.join("netfence"))
}

fn load_map(file: &Option<PathBuf>) -> BTreeMap<Node, Pos2> {
    let text = file.as_ref().and_then(|f| std::fs::read_to_string(f).ok());
    // A damaged file only costs the arrangement, which is rebuilt.
    let nodes: Vec<(Node, [f32; 2])> = text.and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
    nodes.into_iter().map(|(n, [x, y])| (n, pos2(x, y))).collect()
}

fn save_map(file: &PathBuf, map: &BTreeMap<Node, Pos2>) -> Result<(), String> {
    let nodes: Vec<(&Node, [f32; 2])> = map.iter().map(|(n, p)| (n, [p.x, p.y])).collect();
    let json = serde_json::to_vec(&nodes).map_err(|e| e.to_string())?;
    file.parent().map_or(Ok(()), std::fs::create_dir_all).map_err(|e| e.to_string())?;
    std::fs::write(file, json).map_err(|e| e.to_string())
}

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Map,
    Firewall,
    Policies,
}

enum Dialog {
    App { draft: AppDraft, new: Option<Pos2> },
    Rules { target: Target, draft: PolicyDraft },
    Tunnel(TunnelDraft),
}

struct TunnelDraft {
    name: String,
    /// The text of a .conf file. May stay empty for a tunnel that exists already.
    conf: String,
    saved: Option<Tunnel>,
    at: Pos2,
}

/// A machine with a daemon.
#[derive(Clone)]
enum Place {
    Here,
    /// The containers of Docker Desktop on this computer. No rule can cut us off from them either.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    Docker,
    /// A WSL distribution on this computer. No rule can cut us off from it.
    #[cfg_attr(not(windows), allow(dead_code))]
    Wsl(String),
    Server(Server),
}

impl Place {
    /// What this computer has to offer without being told: itself under Linux, its Linux
    /// distributions under Windows, and the containers of Docker Desktop on a Mac.
    fn local(demo: bool) -> Vec<Place> {
        if demo || cfg!(target_os = "linux") {
            return vec![Place::Here];
        }
        #[cfg(windows)]
        return servers::distributions().into_iter().map(Place::Wsl).collect();
        #[cfg(target_os = "macos")]
        return vec![Place::Docker];
        #[cfg(not(any(windows, target_os = "macos")))]
        vec![]
    }

    /// Ids of servers have no dots in them.
    fn id(&self) -> String {
        match self {
            Place::Here | Place::Docker => String::new(),
            Place::Wsl(distribution) => format!("wsl.{distribution}"),
            Place::Server(server) => server.id.clone(),
        }
    }

    fn name(&self) -> &str {
        match self {
            Place::Here | Place::Docker => "This computer",
            Place::Wsl(distribution) => distribution,
            Place::Server(server) => &server.name,
        }
    }

    fn details(&self) -> &str {
        match self {
            Place::Here => "",
            Place::Docker => "Containers of Docker Desktop",
            Place::Wsl(_) => "WSL on this computer",
            Place::Server(server) => &server.address,
        }
    }

    /// Whether a mistake could cut off the way to correct it.
    fn distant(&self) -> bool {
        matches!(self, Place::Server(_))
    }
}

/// What is known and planned about one machine.
struct Session {
    place: Place,
    page: Page,
    state: Option<State>,
    /// When the state last arrived.
    heard: f64,
    /// Why the daemon cannot be reached.
    offline: Option<Trouble>,
    /// When the server undoes the last change, unless it is kept.
    trial: Option<f64>,
    trying: Option<Vec<Change>>,
    error: Option<String>,
    editor: Editor,
    policies: Policies,
    /// The firewall of the machine itself, once someone has asked for it.
    firewall: Option<Result<Firewall, String>>,
    /// When it was last asked for.
    firewall_asked: Option<f64>,
    firewall_page: firewall::Page,
    dialog: Option<Dialog>,
    ruleset: Ruleset,
    applied: Option<Vec<Change>>,
    map_file: Option<PathBuf>,
    requests: Sender<Request>,
    events: Receiver<Event>,
}

impl Session {
    fn new(ctx: &egui::Context, line: Line, place: Place, map_file: Option<PathBuf>) -> Self {
        let (requests, request_rx) = channel();
        let (event_tx, events) = channel();
        let repaint = ctx.clone();
        thread::spawn(move || worker(line, request_rx, event_tx, repaint));
        let mut editor = Editor::new(load_map(&map_file));
        editor.remote = place.distant();
        editor.containers_only = matches!(place, Place::Docker);
        Session {
            place,
            page: Page::Map,
            state: None,
            heard: 0.0,
            offline: None,
            trial: None,
            trying: None,
            error: None,
            editor,
            policies: Policies::default(),
            firewall: None,
            firewall_asked: None,
            firewall_page: Default::default(),
            dialog: None,
            ruleset: None,
            applied: None,
            map_file,
            requests,
            events,
        }
    }

    /// Put the planned changes in force. A server goes back by itself unless it hears from us again.
    fn apply(&mut self, changes: Vec<Change>) {
        self.send(if self.place.distant() {
            Request::Try { changes, seconds: TRIAL_SECONDS }
        } else {
            Request::Apply { changes }
        });
    }

    fn send(&mut self, request: Request) {
        self.error = None;
        let _ = self.requests.send(request);
    }

    fn receive(&mut self, time: f64) {
        while let Ok(event) = self.events.try_recv() {
            match event {
                Event::State(Ok(state)) => {
                    self.offline = None;
                    self.heard = time;
                    self.trial = state.trial.map(|seconds| time + f64::from(seconds));
                    self.policies.adopt(&state.config);
                    let graph = &mut self.editor.graph;
                    graph.saved = state.config.clone();
                    graph.host_network = state.containers.iter().filter(|c| c.network_mode == "host").map(|c| c.name.clone()).collect();
                    // The plans that just took effect are now part of the saved state. Anything
                    // edited in the meantime stays.
                    if let Some(applied) = self.applied.take() {
                        graph.staged.retain(|target, to| !applied.iter().any(|c| c.target == *target && c.to == *to));
                        self.editor.applied();
                    }
                    self.editor.graph.settle();
                    if self.trial.is_none() {
                        let changes = self.trying.take().unwrap_or_default();
                        if self.editor.graph.restage(changes) {
                            self.error = None;
                            let text = "The change was undone. It is still planned here, so you can adjust it and apply it again.";
                            self.editor.announce(text, time);
                        }
                    }
                    self.editor.observe(&state, time);
                    self.editor.vpns = state.vpns.clone();
                    self.state = Some(*state);
                }
                Event::State(Err(e)) => self.offline = Some(e),
                Event::Done(Ok(()), applied) => {
                    if self.place.distant() && applied.is_some() {
                        self.trying = applied.clone();
                    }
                    self.applied = applied;
                }
                Event::Done(Err(e), Some(changes)) if e.lost && self.place.distant() => {
                    self.trying = Some(changes);
                    self.error = Some(format!(
                        "the connection broke while the change was applied. If the change is the reason, the server \
                         undoes it within {TRIAL_SECONDS} seconds."
                    ));
                }
                Event::Done(Err(e), _) => self.error = Some(e.message),
                Event::Ruleset(target, result) => self.ruleset = Some((target, result)),
                Event::Firewall(result) => {
                    if let (Err(e), true) = (&result, self.editor.firewall) {
                        self.editor.show_firewall(false);
                        self.editor.announce(e, time);
                    }
                    self.firewall = Some(result);
                    self.editor.layer = self.editor.layer.take().and_then(|_| self.layer());
                }
            }
        }
    }

    fn layer(&self) -> Option<firewall::Layer> {
        Some(firewall::layer(self.firewall.as_ref()?.as_ref().ok()?, self.state.as_ref()?))
    }

    /// Keep the machine's own firewall up to date while it is on the screen.
    fn watch_firewall(&mut self, ui: &Ui) {
        if self.page != Page::Firewall && !(self.page == Page::Map && self.editor.firewall) {
            return;
        }
        let time = ui.input(|i| i.time);
        if self.firewall_asked.is_none_or(|at| time - at > FIREWALL_REFRESH) {
            self.firewall_asked = Some(time);
            let _ = self.requests.send(Request::Firewall);
        }
        if self.editor.firewall && self.editor.layer.is_none() {
            if let Some(layer) = self.layer() {
                self.editor.set_layer(layer);
            }
        }
    }

    // ---- Top bar ----------------------------------------------------------------------------

    /// The page, and what there is to do about changes.
    fn bar(&mut self, ui: &mut Ui, demo: bool, t: &Theme) {
        if self.offline.is_some() || self.state.is_none() {
            return;
        }
        let mut pages = vec![(Page::Map, "Map"), (Page::Firewall, "Firewall"), (Page::Policies, "Shared policies")];
        // The one of Docker Desktop's virtual machine would only be mistaken for the one of the Mac.
        pages.retain(|(page, _)| *page != Page::Firewall || !matches!(self.place, Place::Docker));
        widgets::choice(ui, &mut self.page, &pages);
        if demo {
            ui.add_space(8.0);
            ui.label(RichText::new("Demo, nothing is enforced").color(t.warning));
        }
        if let Some(e) = self.state.as_ref().and_then(|s| s.docker_error.as_ref()) {
            ui.add_space(8.0);
            if e.contains("No such file") {
                let help = "Only applications can be fenced in here. Docker Desktop keeps its containers in a virtual \
                            machine of its own, where Netfence cannot get at them. It takes a Docker Engine in this system.";
                ui.label(RichText::new("No Docker here").color(t.muted)).on_hover_text(help);
            } else {
                ui.label(RichText::new("Docker is not reachable").color(t.warning)).on_hover_text(e);
            }
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let big = egui::vec2(0.0, 32.0);
            let time = ui.input(|i| i.time);
            if let Some(until) = self.trial {
                ui.ctx().request_repaint_after(Duration::from_millis(250));
                let fresh = time - self.heard < STALE;
                // Out of the way of a double click on "Apply", which would confirm without a look.
                if ui.add_enabled(fresh, egui::Button::new("Undo now").min_size(big)).clicked() {
                    self.send(Request::Revert);
                }
                if ui.add_enabled(fresh, primary(t, "Keep changes").min_size(big)).clicked() {
                    self.send(Request::Keep);
                }
                let left = (until - time).ceil().max(0.0);
                let text = if fresh {
                    RichText::new(format!("Still connected. Undone in {left} s unless you keep it.")).color(t.text)
                } else {
                    RichText::new("No answer. The server undoes the change by itself.").color(t.warning)
                };
                ui.label(text);
                return;
            }
            let changes = self.editor.graph.changes();
            if changes.is_empty() {
                ui.label(RichText::new("Everything is applied").color(t.muted));
                return;
            }
            let count = changes.len();
            let text = if count == 1 { "Apply 1 change".to_string() } else { format!("Apply {count} changes") };
            let names: Vec<String> =
                changes.iter().map(|c| Node::Target(c.target.clone()).title(&self.editor.graph.saved)).collect();
            let button = ui.add(primary(t, &text).min_size(big));
            let help = format!("New rules for {}. Takes effect at once, including on open connections.", names.join(", "));
            if button.on_hover_text(help).clicked() {
                self.apply(changes);
            }
            if ui.add(egui::Button::new("Discard").min_size(big)).clicked() {
                self.editor.discard();
            }
        });
    }

    /// Shown in place of the map while there is no daemon to show.
    fn no_answer(&mut self, ui: &mut Ui, trouble: &Trouble, t: &Theme) {
        ui.add_space(100.0);
        ui.vertical_centered(|ui| {
            ui.set_max_width(560.0);
            ui.heading(match &self.place {
                Place::Here | Place::Docker => "The netfence daemon is not answering".into(),
                place if trouble.lost => format!("No connection to {}", place.name()),
                Place::Wsl(distribution) => format!("Netfence is not answering in {distribution}"),
                Place::Server(server) => format!("Netfence is not answering on {}", server.name),
            });
            ui.add_space(4.0);
            ui.label(&trouble.message);
            if let Some((intro, command)) = &trouble.remedy {
                ui.add_space(12.0);
                ui.label(*intro);
                ui.add(egui::Label::new(RichText::new(command).monospace()).selectable(true));
            }
            ui.add_space(12.0);
            if self.trying.is_some() {
                let text = "Your last change was not confirmed, so the server undoes it by itself.";
                ui.label(RichText::new(text).color(t.warning));
            } else if !trouble.hopeless && !matches!(self.place, Place::Docker) {
                ui.label(RichText::new("Rules that are already loaded stay in force.").color(t.muted));
            }
            if trouble.hopeless {
                ui.add_space(12.0);
                if ui.add(primary(t, "Try again")).clicked() {
                    // Back to the spinner until there is an answer.
                    self.offline = None;
                    self.state = None;
                    self.send(Request::State);
                }
            } else if !matches!(self.place, Place::Here) {
                ui.label(RichText::new("Trying again every few seconds.").color(t.muted));
            } else {
                ui.label(RichText::new("To manage another machine, pick or add a server in the menu above.").color(t.muted));
            }
        });
    }

    fn body(&mut self, ui: &mut Ui, t: &Theme) {
        if let Some(trouble) = self.offline.clone() {
            let frame = egui::Frame::new().fill(t.card).inner_margin(Margin::same(24));
            egui::CentralPanel::default().frame(frame).show(ui, |ui| self.no_answer(ui, &trouble, t));
            return;
        }
        let Some(state) = self.state.clone() else {
            egui::CentralPanel::default().show(ui, |ui| {
                ui.add_space(160.0);
                ui.vertical_centered(|ui| {
                    ui.spinner();
                    if !matches!(self.place, Place::Here) {
                        ui.label(RichText::new(format!("Connecting to {}", self.place.name())).color(t.muted));
                    }
                });
            });
            return;
        };
        if let Some(e) = self.error.clone() {
            let frame = egui::Frame::new().fill(t.card).inner_margin(Margin::symmetric(18, 8));
            egui::Panel::bottom("error").frame(frame).show(ui, |ui| {
                ui.horizontal(|ui| {
                    widgets::dot(ui, t.bad);
                    ui.label(format!("That did not work: {e}"));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("Dismiss").clicked() {
                            self.error = None;
                        }
                    });
                });
            });
        }
        self.watch_firewall(ui);
        match self.page {
            Page::Firewall => self.firewall_page.show(ui, &self.firewall, &state),
            Page::Map => {
                let frame = egui::Frame::new().fill(t.canvas);
                egui::CentralPanel::default().frame(frame).show(ui, |ui| self.map(ui, &state));
            }
            Page::Policies => {
                if let Some(request) = self.policies.show(ui, &state) {
                    self.send(request);
                }
            }
        }
        self.dialog(ui, &state, t);
    }

    // ---- Map --------------------------------------------------------------------------------

    fn map(&mut self, ui: &mut Ui, state: &State) {
        let area = ui.available_rect_before_wrap();
        let asked = self.editor.show(ui, state);
        self.take_dropped_file(ui, self.editor.middle(area));
        if let Some(canvas::Ask::Firewall) = asked {
            self.page = Page::Firewall;
        }
        if let Some(canvas::Ask::NewTunnel(at)) = asked {
            self.dialog = Some(Dialog::Tunnel(TunnelDraft { name: String::new(), conf: String::new(), saved: None, at }));
        }
        if let Some(canvas::Ask::NewApp(at)) = asked {
            let draft = AppDraft {
                // Follows from the name once there is one.
                id: "app".into(),
                name: String::new(),
                command: String::new(),
                cwd: String::new(),
                policy: "offline".into(),
                docker_socket: false,
                dbus: false,
            };
            self.dialog = Some(Dialog::App { draft, new: Some(at) });
        }
        match inspector::show(ui, area, &mut self.editor, state, &self.ruleset) {
            None => {}
            Some(Ask::EditApp(id)) => {
                if let Some(app) = state.config.app(&id) {
                    self.dialog = Some(Dialog::App { draft: app.into(), new: None });
                }
            }
            Some(Ask::EditRules(target)) => {
                if let Some(policy) = self.editor.graph.policy(&target) {
                    self.dialog = Some(Dialog::Rules { draft: policy.into(), target });
                }
            }
            Some(Ask::EditTunnel(id)) => {
                if let Some(tunnel) = state.config.tunnel(&id).cloned() {
                    let name = tunnel.name.clone();
                    self.dialog = Some(Dialog::Tunnel(TunnelDraft { name, conf: String::new(), saved: Some(tunnel), at: Pos2::ZERO }));
                }
            }
            Some(Ask::DeleteTunnel(id)) => {
                self.editor.pos.remove(&Node::Peer(Peer::Tunnel { id: id.clone() }));
                self.editor.selection = canvas::Selection::None;
                // Going back to wires that lead there would not work any more.
                self.editor.applied();
                self.send(Request::DeleteTunnel { id });
            }
            Some(Ask::DeleteApp(id)) => {
                let target = Target::App(id.clone());
                self.editor.graph.staged.remove(&target);
                self.editor.pos.remove(&Node::Target(target));
                self.editor.selection = canvas::Selection::None;
                self.send(Request::DeleteApp { id });
            }
            Some(Ask::Start(id)) => self.send(match self.place {
                Place::Here => Request::launch(&id),
                // The other side fills in its own environment. Ours means nothing there.
                _ => Request::Launch { app: id, env: vec![], cwd: None, attached: false },
            }),
            Some(Ask::Stop(id)) => self.send(Request::StopApp { id }),
            Some(Ask::Firewall) => self.page = Page::Firewall,
            Some(Ask::Ruleset(target)) => self.send(Request::Ruleset { target }),
        }
        // Wait for the end of a drag before writing the arrangement down.
        if self.editor.moved && !ui.input(|i| i.pointer.any_down()) {
            self.editor.moved = false;
            if let Some(Err(e)) = self.map_file.as_ref().map(|f| save_map(f, &self.editor.arrangement())) {
                self.error = Some(format!("the arrangement of the map could not be saved: {e}"));
                self.map_file = None;
            }
        }
    }

    /// A .conf file dropped on the window becomes a tunnel, or fills in the open form.
    fn take_dropped_file(&mut self, ui: &Ui, at: Pos2) {
        let Some(file) = ui.input_mut(|i| i.raw.dropped_files.pop()) else { return };
        if !matches!(self.dialog, None | Some(Dialog::Tunnel(_))) {
            return;
        }
        let path = file.path();
        let small = std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() < 64 * 1024);
        let text = if small { std::fs::read_to_string(path).map_err(|e| e.to_string()) } else { Err("it is no .conf file".into()) };
        match text {
            Ok(conf) => {
                let name = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                match &mut self.dialog {
                    Some(Dialog::Tunnel(draft)) => {
                        draft.conf = conf;
                        if draft.name.is_empty() {
                            draft.name = name;
                        }
                    }
                    _ => self.dialog = Some(Dialog::Tunnel(TunnelDraft { name, conf, saved: None, at })),
                }
            }
            Err(e) => self.error = Some(format!("{} could not be read: {e}", path.display())),
        }
    }

    // ---- Dialogs ----------------------------------------------------------------------------

    fn dialog(&mut self, ui: &Ui, state: &State, t: &Theme) {
        let Some(mut dialog) = self.dialog.take() else { return };
        let mut open = true;
        let frame = canvas::floating(t).inner_margin(Margin::same(22));
        egui::Modal::new(egui::Id::unique("dialog")).frame(frame).show(ui.ctx(), |ui| match &mut dialog {
            Dialog::App { draft, new } => {
                ui.set_width(460.0);
                let saved = app_form(ui, draft, new.is_some(), t);
                if let Some(result) = saved {
                    open = false;
                    if let Some(mut app) = result {
                        if new.is_some() {
                            app.id = new_id(&app.name, state.config.apps.iter().map(|a| a.id.as_str()));
                        }
                        let node = Node::Target(Target::App(app.id.clone()));
                        if let Some(at) = new {
                            self.editor.add_node(node.clone(), *at);
                            self.editor.select(node);
                        }
                        self.send(Request::PutApp { app });
                    }
                }
            }
            Dialog::Tunnel(draft) => {
                ui.set_width(520.0);
                if let Some(result) = tunnel_form(ui, draft, &state.config.tunnels, t) {
                    open = false;
                    if let Some(tunnel) = result {
                        if draft.saved.is_none() {
                            let node = Node::Peer(Peer::Tunnel { id: tunnel.id.clone() });
                            self.editor.add_node(node.clone(), draft.at);
                            self.editor.select(node);
                        }
                        self.send(Request::PutTunnel { tunnel });
                    }
                }
            }
            Dialog::Rules { target, draft } => {
                ui.set_width(1010.0);
                ui.heading(format!("Rules for {}", Node::Target(target.clone()).title(&state.config)));
                ui.add_space(8.0);
                policies::policy_form(ui, draft, state, t);
                let parsed = draft.parse();
                ui.add_space(14.0);
                if let Err(e) = &parsed {
                    ui.label(RichText::new(e).color(t.bad));
                }
                ui.horizontal(|ui| {
                    if ui.add_enabled(parsed.is_ok(), primary(t, "Done")).clicked() {
                        open = false;
                        if let Ok(new) = &parsed {
                            self.editor.checkpoint("");
                            self.editor.graph.edit(target, |p| {
                                (p.outbound, p.inbound, p.dns) = (new.outbound, new.inbound, new.dns);
                                p.rules = new.rules.clone();
                            });
                        }
                    }
                    if ui.button("Cancel").clicked() {
                        open = false;
                    }
                    ui.label(RichText::new("Takes effect when you apply it.").color(t.muted));
                });
            }
        });
        // Only Escape closes it: a stray click should not cost what was typed.
        if open && !ui.input(|i| i.key_pressed(egui::Key::Escape)) {
            self.dialog = Some(dialog);
        }
    }
}

/// Returns `Some` when the form is finished: with the application if it is to be saved.
fn app_form(ui: &mut Ui, draft: &mut AppDraft, new: bool, t: &Theme) -> Option<Option<App>> {
    ui.heading(if new { "New application" } else { "Edit application" });
    ui.add_space(8.0);
    egui::Grid::new("app").num_columns(2).spacing([16.0, 10.0]).show(ui, |ui| {
        ui.label("Name");
        let name = field(ui, &mut draft.name, "Firefox", 320.0);
        if new && ui.memory(|m| m.focused().is_none()) {
            name.request_focus();
        }
        ui.end_row();
        ui.label("Command");
        let command = TextEdit::singleline(&mut draft.command).hint_text("firefox --private-window");
        ui.add_sized([320.0, 28.0], command.font(egui::TextStyle::Monospace));
        ui.end_row();
        ui.label("Working folder");
        field(ui, &mut draft.cwd, "Your home folder", 320.0);
        ui.end_row();
        ui.label("Also let it use");
        ui.vertical(|ui| {
            ui.checkbox(&mut draft.dbus, "Desktop services (D-Bus)");
            ui.checkbox(&mut draft.docker_socket, "Docker and Podman");
        });
        ui.end_row();
    });
    if draft.dbus || draft.docker_socket {
        notice(ui, t.warning, "With this access, the program can start others that stay outside the fence.");
    }
    if new {
        ui.label(RichText::new("It starts out offline. Draw wires to let it reach things.").color(t.muted));
    }
    let parsed = draft.parse();
    ui.add_space(10.0);
    let mut result = None;
    ui.horizontal(|ui| {
        let save = ui.add_enabled(parsed.is_ok(), primary(t, if new { "Add to map" } else { "Save" }));
        let why = parsed.as_ref().err().cloned().unwrap_or_default();
        let enter = parsed.is_ok() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if save.on_disabled_hover_text(why).clicked() || enter {
            result = Some(parsed.ok());
        }
        if ui.button("Cancel").clicked() {
            result = Some(None);
        }
    });
    result
}

/// Like `app_form`, for a tunnel.
fn tunnel_form(ui: &mut Ui, draft: &mut TunnelDraft, others: &[Tunnel], t: &Theme) -> Option<Option<Tunnel>> {
    ui.heading(if draft.saved.is_some() { "Edit tunnel" } else { "New WireGuard tunnel" });
    ui.add_space(8.0);
    ui.label("Name");
    let name = field(ui, &mut draft.name, "Office", 520.0);
    if draft.saved.is_none() && ui.memory(|m| m.focused().is_none()) {
        name.request_focus();
    }
    ui.add_space(6.0);
    ui.label(match draft.saved {
        Some(_) => "New configuration, if it should change",
        None => "Configuration: paste the text of the .conf file, or drop the file here",
    });
    egui::ScrollArea::vertical().max_height(210.0).show(ui, |ui| {
        let hint = "[Interface]\nPrivateKey = ...\nAddress = 10.64.0.2/32\n\n[Peer]\nPublicKey = ...\nEndpoint = vpn.example.com:51820";
        let edit = TextEdit::multiline(&mut draft.conf).hint_text(hint).font(egui::TextStyle::Monospace);
        ui.add(edit.desired_rows(9).desired_width(f32::INFINITY));
    });
    let name = if draft.name.trim().is_empty() { "Tunnel" } else { draft.name.trim() };
    let parsed = match &draft.saved {
        // The daemon keeps the keys it has when none are sent.
        Some(saved) if draft.conf.trim().is_empty() => Ok((Tunnel { name: name.into(), ..saved.clone() }, vec![])),
        Some(saved) => Tunnel::parse(&saved.id, name, &draft.conf),
        None => Tunnel::parse(&new_id(name, others.iter().map(|o| o.id.as_str())), name, &draft.conf),
    };
    ui.add_space(4.0);
    match &parsed {
        Ok((tunnel, unused)) => {
            for (title, value) in inspector::tunnel_facts(tunnel).iter().filter(|(_, v)| !v.is_empty()) {
                ui.label(RichText::new(format!("{title}: {value}")).color(t.muted));
            }
            if !unused.is_empty() {
                notice(ui, t.warning, &format!("These settings are not used: {}.", unused.join(", ")));
            }
        }
        Err(e) if !draft.conf.trim().is_empty() => drop(ui.label(RichText::new(format!("Cannot be used yet: {e}.")).color(t.bad))),
        Err(_) => drop(ui.label(RichText::new("The private key stays with the daemon. Containers never see it.").color(t.muted))),
    }
    ui.add_space(10.0);
    let mut result = None;
    ui.horizontal(|ui| {
        let save = primary(t, if draft.saved.is_some() { "Save" } else { "Add to map" });
        if ui.add_enabled(parsed.is_ok(), save).clicked() {
            result = Some(parsed.ok().map(|(tunnel, _)| tunnel));
        }
        if ui.button("Cancel").clicked() {
            result = Some(None);
        }
    });
    result
}

// ---- The window -------------------------------------------------------------------------------

#[derive(Default)]
struct ServerForm {
    /// The server being edited, if it is not a new one.
    id: Option<String>,
    name: String,
    address: String,
}

struct Gui {
    demo: bool,
    /// `None` in the demo, which leaves no traces.
    config_dir: Option<PathBuf>,
    local: Vec<Place>,
    servers: Servers,
    /// By the id of the place. Opened when first shown, and then kept, so
    /// that planned changes survive a look at another machine.
    sessions: BTreeMap<String, Session>,
    /// The one on the screen. Without a session if there is nothing to show at all.
    current: String,
    form: Option<ServerForm>,
    /// Why the list of servers could not be saved.
    unsaved: Option<String>,
}

impl Gui {
    fn new(cc: &eframe::CreationContext<'_>, demo: bool) -> Self {
        theme::install(&cc.egui_ctx);
        let config_dir = config_dir().filter(|_| !demo);
        let mut servers = Servers::load(&config_dir.as_ref().map(|d| d.join("servers.json")));
        if demo {
            let server = Server { id: "shop".into(), name: "Shop server".into(), address: "you@shop.example.com".into() };
            servers.list.push(server);
        }
        let mut gui = Gui {
            demo,
            config_dir,
            local: Place::local(demo),
            servers,
            sessions: BTreeMap::new(),
            current: String::new(),
            form: None,
            unsaved: None,
        };
        match gui.servers.last.clone().filter(|id| gui.places().iter().any(|p| p.id() == *id)) {
            Some(last) => gui.open(&cc.egui_ctx, last),
            None => gui.open_first(&cc.egui_ctx),
        }
        gui
    }

    fn places(&self) -> Vec<Place> {
        self.local.iter().cloned().chain(self.servers.list.iter().cloned().map(Place::Server)).collect()
    }

    fn open_first(&mut self, ctx: &egui::Context) {
        let first = self.places().first().map(Place::id);
        self.open(ctx, first.unwrap_or_default());
    }

    fn open(&mut self, ctx: &egui::Context, id: String) {
        if let Some(place) = self.places().into_iter().find(|p| p.id() == id) {
            let map = if id.is_empty() { "map.json".into() } else { format!("map-{id}.json") };
            let map_file = self.config_dir.as_ref().map(|d| d.join(map));
            self.sessions.entry(id.clone()).or_insert_with(|| {
                let line = match &place {
                    Place::Server(_) if self.demo => Line::Demo(Box::new(demo::Demo::server())),
                    #[cfg(target_os = "linux")]
                    Place::Here if !self.demo => Line::Local,
                    Place::Here => Line::Demo(Box::new(demo::Demo::new())),
                    Place::Docker => Line::Relay(Relay::docker()),
                    Place::Wsl(distribution) => Line::Relay(Relay::wsl(distribution)),
                    Place::Server(server) => Line::Relay(Relay::ssh(&server.address)),
                };
                Session::new(ctx, line, place, map_file)
            });
        }
        self.current = id;
        let last = Some(self.current.clone()).filter(|id| !id.is_empty());
        if self.servers.last != last {
            self.servers.last = last;
            self.save_servers();
        }
    }

    fn save_servers(&mut self) {
        let file = self.config_dir.as_ref().map(|d| d.join("servers.json"));
        self.unsaved = file.and_then(|f| self.servers.save(&f).err());
    }

    fn server_picker(&mut self, ui: &mut Ui, t: &Theme) {
        let places = self.places();
        let name = places.iter().find(|p| p.id() == self.current).map_or("No machine", |p| p.name());
        let (mut go, mut form) = (None, None);
        egui::ComboBox::from_id_salt("server").selected_text(name).width(170.0).show_ui(ui, |ui| ui.with_layout(Layout::top_down_justified(Align::LEFT), |ui| {
            for place in &places {
                let (id, details) = (place.id(), place.details());
                let entry = ui.selectable_label(id == self.current, place.name());
                let color = match self.sessions.get(&id) {
                    Some(s) if s.offline.is_some() => t.bad,
                    Some(s) if s.state.is_some() => t.good,
                    _ => t.border,
                };
                ui.painter().circle_filled(entry.rect.right_center() - egui::vec2(12.0, 0.0), 3.5, color);
                let entry = if details.is_empty() { entry } else { entry.on_hover_text(details) };
                if entry.clicked() {
                    go = Some(id);
                }
            }
            ui.separator();
            if ui.selectable_label(false, "Add a server").clicked() {
                form = Some(ServerForm::default());
            }
            if let Some(s) = self.servers.get(&self.current) {
                if ui.selectable_label(false, format!("Edit {}", s.name)).clicked() {
                    form = Some(ServerForm { id: Some(s.id.clone()), name: s.name.clone(), address: s.address.clone() });
                }
            }
        }));
        if let Some(id) = go {
            self.open(ui.ctx(), id);
        }
        self.form = form.or(self.form.take());
        if let Some(e) = &self.unsaved {
            ui.label(RichText::new("The list of servers was not saved").color(t.warning)).on_hover_text(e);
        }
    }

    fn server_form(&mut self, ui: &Ui, t: &Theme) {
        let Some(mut form) = self.form.take() else { return };
        let mut open = true;
        let frame = canvas::floating(t).inner_margin(Margin::same(22));
        egui::Modal::new(egui::Id::unique("server form")).frame(frame).show(ui.ctx(), |ui| {
            ui.set_width(440.0);
            ui.heading(if form.id.is_some() { "Edit server" } else { "Add a server" });
            ui.add_space(8.0);
            egui::Grid::new("server").num_columns(2).spacing([16.0, 10.0]).show(ui, |ui| {
                ui.label("Address");
                let address = field(ui, &mut form.address, "you@server.example.com", 340.0);
                if form.id.is_none() && ui.memory(|m| m.focused().is_none()) {
                    address.request_focus();
                }
                ui.end_row();
                ui.label("Name");
                field(ui, &mut form.name, "Optional", 340.0);
                ui.end_row();
            });
            ui.add_space(4.0);
            let help = "Connects with SSH and your own key, and opens no port. Names from your SSH configuration work \
                        too. Netfence has to be installed on the server.";
            ui.label(RichText::new(help).color(t.muted));
            let parsed = self.servers.parse(form.id.as_deref(), &form.name, &form.address);
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                let save = ui.add_enabled(parsed.is_ok(), primary(t, if form.id.is_some() { "Save" } else { "Connect" }));
                let why = parsed.as_ref().err().cloned().unwrap_or_default();
                let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                let save = save.on_disabled_hover_text(why).clicked() || enter;
                if let (true, Ok(server)) = (save, parsed) {
                    open = false;
                    let id = server.id.clone();
                    let moved = self.servers.get(&id).is_none_or(|s| s.address != server.address);
                    match self.servers.list.iter_mut().find(|s| s.id == id) {
                        Some(slot) => *slot = server.clone(),
                        None => self.servers.list.push(server.clone()),
                    }
                    if moved {
                        // Another address is another machine.
                        self.sessions.remove(&id);
                    } else if let Some(session) = self.sessions.get_mut(&id) {
                        session.place = Place::Server(server);
                    }
                    self.save_servers();
                    self.open(ui.ctx(), id);
                }
                if ui.button("Cancel").clicked() {
                    open = false;
                }
                if let Some(id) = &form.id {
                    let remove = ui.button(RichText::new("Remove from list").color(t.bad));
                    if remove.on_hover_text("Nothing changes on the server itself").clicked() {
                        open = false;
                        self.servers.list.retain(|s| s.id != *id);
                        self.sessions.remove(id);
                        self.save_servers();
                        self.open_first(ui.ctx());
                    }
                }
            });
        });
        if open && !ui.input(|i| i.key_pressed(egui::Key::Escape)) {
            self.form = Some(form);
        }
    }
}

impl eframe::App for Gui {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let time = ui.input(|i| i.time);
        self.sessions.values_mut().for_each(|s| s.receive(time));
        let t = Theme::of(ui);
        let bar = egui::Frame::new().fill(t.card).inner_margin(Margin::symmetric(18, 8));
        egui::Panel::top("top").exact_size(54.0).frame(bar).show(ui, |ui| {
            ui.horizontal_centered(|ui| {
                ui.label(RichText::new("Netfence").font(semibold(16.0)));
                ui.add_space(8.0);
                self.server_picker(ui, &t);
                ui.add_space(4.0);
                if let Some(session) = self.sessions.get_mut(&self.current) {
                    session.bar(ui, self.demo, &t);
                }
            });
        });
        if let Some(session) = self.sessions.get_mut(&self.current) {
            session.body(ui, &t);
        } else {
            let frame = egui::Frame::new().fill(t.card).inner_margin(Margin::same(24));
            egui::CentralPanel::default().frame(frame).show(ui, |ui| {
                ui.add_space(100.0);
                ui.vertical_centered(|ui| {
                    ui.set_max_width(560.0);
                    ui.heading("Nothing to manage yet");
                    ui.add_space(4.0);
                    ui.label(if cfg!(windows) {
                        "No WSL distribution was found on this computer. Install one and open this window again, or connect to a server."
                    } else {
                        "Netfence manages Linux machines. Connect to a server that has it installed."
                    });
                    ui.add_space(12.0);
                    if ui.add(primary(&t, "Add a server")).clicked() {
                        self.form = Some(ServerForm::default());
                    }
                });
            });
        }
        self.server_form(ui, &t);
    }
}
