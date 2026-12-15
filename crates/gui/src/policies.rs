//! Rules as a list: the page for shared policies, and the dialog for a single node's rules.

use eframe::egui::{self, RichText, ScrollArea, Ui};
use netfence_core::model::{new_id, Action, Config, Direction, Policy, Protocol};
use netfence_core::proto::{Request, State};

use std::collections::BTreeMap;

use crate::draft::{Edited, PeerKind, PolicyDraft, RuleDraft};
use crate::theme::Theme;
use crate::widgets::{self, choice, combo, field, icon_button, section, Icon};

#[derive(Default)]
pub struct Policies {
    drafts: BTreeMap<String, Edited<PolicyDraft, Policy>>,
    selected: Option<String>,
}

impl Policies {
    /// Take over what the daemon has, without losing edits in progress.
    pub fn adopt(&mut self, config: &Config) {
        for p in config.policies.iter().filter(|p| p.owner.is_none()) {
            let edited = self.drafts.entry(p.id.clone()).or_insert_with(|| Edited::of(p));
            let parsed = edited.draft.parse();
            edited.sync(p, &parsed);
        }
        self.drafts.retain(|id, e| e.is_new() || config.policy(id).is_some());
    }

    fn add(&mut self, config: &Config) {
        let taken = self.drafts.keys().chain(config.policies.iter().map(|p| &p.id));
        let id = new_id("policy", taken.map(String::as_str));
        let draft = PolicyDraft {
            id: id.clone(),
            name: "New policy".into(),
            outbound: Action::Deny,
            inbound: Action::Allow,
            dns: true,
            rules: vec![],
        };
        self.drafts.insert(id.clone(), Edited::unsaved(draft));
        self.selected = Some(id);
    }

    pub fn show(&mut self, ui: &mut Ui, state: &State) -> Option<Request> {
        let t = Theme::of(ui);
        let side = egui::Frame::new().fill(t.card).inner_margin(egui::Margin::same(14));
        egui::Panel::left("policies").exact_size(264.0).resizable(false).frame(side).show(ui, |ui| {
            if section(ui, "Shared policies", Some("New")) {
                self.add(&state.config);
            }
            for (id, edited) in &self.drafts {
                let detail = match state.config.users_of(id).len() {
                    _ if edited.is_dirty(&edited.draft.parse()) => "Unsaved changes".to_string(),
                    0 => "Not in use".to_string(),
                    1 => "Used by 1".to_string(),
                    n => format!("Used by {n}"),
                };
                if widgets::nav_row(ui, self.selected.as_ref() == Some(id), &edited.draft.name, &detail) {
                    self.selected = Some(id.clone());
                }
            }
        });
        let mut request = None;
        let frame = egui::Frame::new().fill(t.canvas).inner_margin(egui::Margin::symmetric(28, 20));
        egui::CentralPanel::default().frame(frame).show(ui, |ui| {
            ScrollArea::both().auto_shrink(false).show(ui, |ui| match self.selected.clone() {
                Some(id) if self.drafts.contains_key(&id) => request = self.editor(ui, state, &id, &t),
                _ => {
                    ui.heading("Shared policies");
                    ui.label("Rules that several containers or applications can use. Choose one to edit it.");
                }
            });
        });
        request
    }

    fn editor(&mut self, ui: &mut Ui, state: &State, id: &str, t: &Theme) -> Option<Request> {
        let edited = self.drafts.get_mut(id)?;
        let users = state.config.users_of(id);
        let draft = &mut edited.draft;
        ui.heading(if draft.name.trim().is_empty() { "Policy" } else { &draft.name });
        let usage = if users.is_empty() { "Not in use".into() } else { format!("Applies to {}", users.join(", ")) };
        ui.label(RichText::new(usage).color(t.muted));
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            ui.label("Name");
            field(ui, &mut draft.name, "", 300.0);
        });
        policy_form(ui, draft, state, t);

        let parsed = edited.draft.parse();
        let dirty = edited.is_dirty(&parsed);
        ui.add_space(16.0);
        if let (true, Err(e)) = (dirty, &parsed) {
            ui.label(RichText::new(e).color(t.bad));
        }
        let mut request = None;
        ui.horizontal(|ui| {
            if dirty {
                if ui.add_enabled(parsed.is_ok(), widgets::primary(t, "Save")).clicked() {
                    request = parsed.ok().map(|policy| Request::PutPolicy { policy });
                }
                if ui.button("Discard").clicked() {
                    match state.config.policy(id) {
                        Some(policy) => drop(self.drafts.insert(id.into(), Edited::of(policy))),
                        None => drop(self.drafts.remove(id)),
                    }
                }
            }
            let saved = state.config.policy(id).is_some();
            let delete = ui.add_enabled(users.is_empty(), egui::Button::new("Delete"));
            if saved && delete.on_disabled_hover_text("It is still in use").clicked() {
                request = Some(Request::DeletePolicy { id: id.into() });
            }
        });
        if dirty && !users.is_empty() {
            ui.label(RichText::new("Saving takes effect at once, including on open connections.").color(t.muted));
        }
        request
    }
}

/// The defaults and the rule list of a policy.
pub fn policy_form(ui: &mut Ui, draft: &mut PolicyDraft, state: &State, t: &Theme) {
    egui::Grid::new("policy").num_columns(2).spacing([16.0, 8.0]).show(ui, |ui| {
        let options = [(Action::Allow, "Allow"), (Action::Deny, "Block")];
        ui.label("Other outbound traffic");
        choice(ui, &mut draft.outbound, &options);
        ui.end_row();
        ui.label("Other inbound connections");
        choice(ui, &mut draft.inbound, &options);
        ui.end_row();
        ui.label("DNS lookups");
        choice(ui, &mut draft.dns, &[(true, "Allow"), (false, "Block")]);
        ui.end_row();
    });
    if section(ui, "Rules", Some("Add rule")) {
        draft.rules.push(RuleDraft::new());
    }
    if draft.rules.is_empty() {
        ui.label(RichText::new("No rules. Only the settings above apply.").color(t.muted));
    } else {
        ui.label(RichText::new("Checked from top to bottom. The first match decides.").color(t.muted));
        ui.add_space(4.0);
        rule_table(ui, &mut draft.rules, state, t);
    }
}

fn rule_table(ui: &mut Ui, rules: &mut Vec<RuleDraft>, state: &State, t: &Theme) {
    let count = rules.len();
    let mut swap = None;
    let mut remove = None;
    egui::Grid::new("rules").num_columns(9).spacing([8.0, 8.0]).show(ui, |ui| {
        for title in ["", "Action", "Direction", "Protocol", "Where", "", "Ports", "Note", ""] {
            ui.label(RichText::new(title).color(t.muted).small());
        }
        ui.end_row();
        for (i, rule) in rules.iter_mut().enumerate() {
            ui.push_id(i, |ui| ui.checkbox(&mut rule.enabled, "").on_hover_text("Use this rule"));
            let actions = [(Action::Allow, "Allow"), (Action::Deny, "Block")];
            combo(ui, ("action", i), 80.0, &mut rule.action, &actions);
            let directions = [(Direction::Outbound, "Outbound"), (Direction::Inbound, "Inbound")];
            combo(ui, ("direction", i), 106.0, &mut rule.direction, &directions);
            let protocols =
                [(Protocol::Any, "Any"), (Protocol::Tcp, "TCP"), (Protocol::Udp, "UDP"), (Protocol::Icmp, "ICMP")];
            combo(ui, ("protocol", i), 74.0, &mut rule.protocol, &protocols);
            combo(ui, ("kind", i), 150.0, &mut rule.kind, &PeerKind::ALL.map(|k| (k, k.label())));
            match rule.kind.hint() {
                Some(hint) if rule.kind == PeerKind::Tunnel => {
                    let name = state.config.tunnel(&rule.peer).map_or(hint, |t| &t.name);
                    egui::ComboBox::from_id_salt(("tunnel", i)).selected_text(name).width(150.0).show_ui(ui, |ui| {
                        for tunnel in &state.config.tunnels {
                            ui.selectable_value(&mut rule.peer, tunnel.id.clone(), &tunnel.name);
                        }
                    });
                }
                Some(hint) => {
                    let response = field(ui, &mut rule.peer, hint, 150.0);
                    let known: Vec<&String> = match rule.kind {
                        PeerKind::Container => state.containers.iter().map(|c| &c.name).collect(),
                        PeerKind::Vpn => state.vpns.iter().map(|v| &v.interface).collect(),
                        PeerKind::Device => state.vpns.iter().flat_map(|v| &v.devices).map(|d| &d.name).collect(),
                        _ => vec![],
                    };
                    if !known.is_empty() {
                        egui::Popup::menu(&response).show(|ui| {
                            for name in known {
                                if ui.button(name).clicked() {
                                    rule.peer = name.clone();
                                }
                            }
                        });
                    }
                }
                None => drop(ui.label("")),
            }
            ui.add_enabled_ui(rule.protocol != Protocol::Icmp, |ui| {
                field(ui, &mut rule.ports, "All", 90.0).on_hover_text(match rule.direction {
                    Direction::Outbound => "Remote ports, such as 80,443,8000-9000",
                    Direction::Inbound => "Its own ports, such as 80,443,8000-9000",
                })
            });
            field(ui, &mut rule.note, "", 110.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                if icon_button(ui, Icon::Up, "Move up", i > 0) {
                    swap = Some((i, i - 1));
                }
                if icon_button(ui, Icon::Down, "Move down", i + 1 < count) {
                    swap = Some((i, i + 1));
                }
                if icon_button(ui, Icon::Remove, "Delete rule", true) {
                    remove = Some(i);
                }
            });
            ui.end_row();
        }
    });
    if let Some((a, b)) = swap {
        rules.swap(a, b);
    }
    if let Some(i) = remove {
        rules.remove(i);
    }
}
