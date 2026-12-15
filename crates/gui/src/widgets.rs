//! The few widgets egui does not have.

use eframe::egui::{
    self, vec2, Align, Button, Color32, CornerRadius, Frame, Layout, Margin, Response, RichText, Sense, Stroke, Ui,
};

use crate::theme::{line_text, regular, semibold, Theme};

pub fn primary(t: &Theme, text: &str) -> Button<'static> {
    Button::new(RichText::new(text).font(semibold(13.5)).color(t.on_accent)).fill(t.accent).stroke(Stroke::NONE)
}

pub fn dot(ui: &mut Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(vec2(10.0, 18.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), 3.5, color);
}

/// A section title with an optional button on the right. Returns whether it was clicked.
pub fn section(ui: &mut Ui, title: &str, button: Option<&str>) -> bool {
    ui.add_space(10.0);
    let mut clicked = false;
    ui.horizontal(|ui| {
        ui.label(RichText::new(title).font(semibold(13.5)));
        if let Some(button) = button {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| clicked = ui.button(button).clicked());
        }
    });
    clicked
}

/// A tinted block of status text.
pub fn notice(ui: &mut Ui, color: Color32, text: &str) {
    let frame = Frame::new().fill(color.gamma_multiply(0.13)).corner_radius(8).inner_margin(Margin::symmetric(10, 8));
    frame.show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_top(|ui| {
            dot(ui, color);
            ui.add(egui::Label::new(text).wrap());
        });
    });
}

/// A clickable line with a dot, and a smaller remark on the right.
pub fn row(ui: &mut Ui, color: Color32, title: &str, remark: &str) -> bool {
    let t = Theme::of(ui);
    let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), 28.0), Sense::click());
    if response.hovered() || response.has_focus() {
        ui.painter().rect_filled(rect, CornerRadius::same(7), t.raised);
    }
    ui.painter().circle_filled(rect.left_center() + vec2(9.0, 0.0), 3.5, color);
    let remark = ui.painter().layout_no_wrap(remark.into(), regular(11.5), t.muted);
    let width = rect.width() - 36.0 - remark.size().x;
    line_text(ui.painter(), rect.left_center() + vec2(20.0, 0.0), title, regular(13.0), t.text, width);
    let at = rect.right_center() - vec2(remark.size().x + 6.0, remark.size().y / 2.0);
    ui.painter().galley(at, remark, t.muted);
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, title));
    response.on_hover_cursor(egui::CursorIcon::PointingHand).clicked()
}

/// A two-line entry in a side list. Returns whether it was clicked.
pub fn nav_row(ui: &mut Ui, selected: bool, title: &str, detail: &str) -> bool {
    let t = Theme::of(ui);
    let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), 46.0), Sense::click());
    let fill = match () {
        _ if selected => t.accent.gamma_multiply(0.2),
        _ if response.hovered() || response.has_focus() => t.raised,
        _ => Color32::TRANSPARENT,
    };
    ui.painter().rect_filled(rect, CornerRadius::same(8), fill);
    let at = rect.left_center() + vec2(12.0, 0.0);
    let width = rect.width() - 24.0;
    line_text(ui.painter(), at - vec2(0.0, 9.0), title, regular(13.5), t.text, width);
    line_text(ui.painter(), at + vec2(0.0, 9.0), detail, regular(11.5), t.muted, width);
    response.widget_info(|| egui::WidgetInfo::selected(egui::Role::Button, true, selected, title));
    response.clicked()
}

/// Mutually exclusive options in one pill.
pub fn choice<T: PartialEq + Copy>(ui: &mut Ui, value: &mut T, options: &[(T, &str)]) {
    let t = Theme::of(ui);
    Frame::new().fill(t.field).stroke(Stroke::new(1.0, t.border)).corner_radius(8).inner_margin(Margin::same(2)).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            ui.spacing_mut().interact_size.y = 22.0;
            for (option, label) in options {
                let on = value == option;
                let text = RichText::new(*label).color(if on { t.text } else { t.muted });
                let fill = if on { t.raised } else { Color32::TRANSPARENT };
                let button = Button::new(text).fill(fill).stroke(Stroke::NONE).min_size(vec2(56.0, 22.0));
                if ui.add(button).clicked() {
                    *value = *option;
                }
            }
        });
    });
}

pub fn combo<T: PartialEq + Copy>(
    ui: &mut Ui,
    id: impl std::hash::Hash + std::fmt::Debug,
    width: f32,
    value: &mut T,
    options: &[(T, &'static str)],
) {
    let selected = options.iter().find(|(v, _)| v == value).map_or("", |(_, label)| label);
    egui::ComboBox::from_id_salt(id).selected_text(selected).width(width).show_ui(ui, |ui| {
        for (option, label) in options {
            ui.selectable_value(value, *option, *label);
        }
    });
}

/// A single-line field of a fixed width, which a grid would otherwise squeeze.
pub fn field(ui: &mut Ui, text: &mut String, hint: &str, width: f32) -> Response {
    ui.add_sized([width, ui.spacing().interact_size.y], egui::TextEdit::singleline(text).hint_text(hint.to_string()))
}

#[derive(Clone, Copy)]
pub enum Icon {
    Up,
    Down,
    Remove,
}

pub fn icon_button(ui: &mut Ui, icon: Icon, label: &str, enabled: bool) -> bool {
    let response = ui.add_enabled(enabled, Button::new("").min_size(vec2(28.0, 28.0)));
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, label));
    let color = if enabled { ui.visuals().text_color() } else { ui.visuals().text_color().gamma_multiply(0.3) };
    let stroke = Stroke::new(1.6, color);
    let at = |x: f32, y: f32| response.rect.center() + vec2(x, y);
    let lines = match icon {
        Icon::Up => [[at(-4.5, 2.5), at(0.0, -2.5)], [at(0.0, -2.5), at(4.5, 2.5)]],
        Icon::Down => [[at(-4.5, -2.5), at(0.0, 2.5)], [at(0.0, 2.5), at(4.5, -2.5)]],
        Icon::Remove => [[at(-4.0, -4.0), at(4.0, 4.0)], [at(-4.0, 4.0), at(4.0, -4.0)]],
    };
    for line in lines {
        ui.painter().line_segment(line, stroke);
    }
    response.on_hover_text(label).clicked()
}
