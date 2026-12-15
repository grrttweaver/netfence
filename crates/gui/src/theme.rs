//! Colours, type and icons.

use std::sync::Arc;

use eframe::egui::{
    self, pos2, vec2, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Painter, Pos2, Rect,
    Shadow, Shape, Stroke, StrokeKind, TextStyle, Ui,
};
use netfence_core::model::{Peer, Target};

use crate::graph::Node;

#[derive(Clone, Copy)]
pub struct Theme {
    pub canvas: Color32,
    pub dots: Color32,
    pub card: Color32,
    pub raised: Color32,
    pub field: Color32,
    pub border: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub accent: Color32,
    pub on_accent: Color32,
    pub good: Color32,
    pub warning: Color32,
    pub bad: Color32,
    pub blue: Color32,
    pub violet: Color32,
    pub teal: Color32,
    pub rose: Color32,
    pub shadow: Color32,
}

const DARK: Theme = Theme {
    canvas: Color32::from_rgb(21, 23, 28),
    dots: Color32::from_rgb(46, 50, 60),
    card: Color32::from_rgb(32, 35, 43),
    raised: Color32::from_rgb(45, 49, 60),
    field: Color32::from_rgb(22, 24, 30),
    border: Color32::from_rgb(56, 61, 74),
    text: Color32::from_rgb(233, 235, 241),
    muted: Color32::from_rgb(156, 163, 177),
    accent: Color32::from_rgb(255, 133, 92),
    on_accent: Color32::from_rgb(38, 14, 4),
    good: Color32::from_rgb(82, 201, 143),
    warning: Color32::from_rgb(233, 181, 84),
    bad: Color32::from_rgb(243, 113, 113),
    blue: Color32::from_rgb(98, 168, 255),
    violet: Color32::from_rgb(186, 148, 247),
    teal: Color32::from_rgb(75, 199, 201),
    rose: Color32::from_rgb(244, 143, 187),
    shadow: Color32::from_black_alpha(96),
};

const LIGHT: Theme = Theme {
    canvas: Color32::from_rgb(244, 245, 248),
    dots: Color32::from_rgb(208, 212, 221),
    card: Color32::from_rgb(255, 255, 255),
    raised: Color32::from_rgb(236, 238, 243),
    field: Color32::from_rgb(246, 247, 250),
    border: Color32::from_rgb(219, 223, 231),
    text: Color32::from_rgb(28, 31, 38),
    muted: Color32::from_rgb(97, 104, 118),
    accent: Color32::from_rgb(199, 74, 24),
    on_accent: Color32::WHITE,
    good: Color32::from_rgb(20, 128, 76),
    warning: Color32::from_rgb(158, 100, 0),
    bad: Color32::from_rgb(200, 48, 48),
    blue: Color32::from_rgb(32, 104, 204),
    violet: Color32::from_rgb(122, 74, 200),
    teal: Color32::from_rgb(12, 124, 128),
    rose: Color32::from_rgb(184, 44, 108),
    shadow: Color32::from_black_alpha(28),
};

impl Theme {
    pub fn of(ui: &Ui) -> Self {
        if ui.visuals().dark_mode { DARK } else { LIGHT }
    }

    pub fn shadow(&self, lift: f32) -> Shadow {
        let y = 3.0 + 5.0 * lift;
        Shadow { offset: [0, y as i8], blur: (12.0 + 14.0 * lift) as u8, spread: 0, color: self.shadow }
    }

    pub fn tint(&self, node: &Node) -> Color32 {
        match node {
            Node::Target(Target::Container(_)) => self.blue,
            Node::Target(Target::App(_)) => self.violet,
            Node::Peer(Peer::Private | Peer::Host) => self.warning,
            Node::Adapter(_) => self.good,
            Node::Peer(Peer::Tunnel { .. } | Peer::Vpn { .. } | Peer::Device { .. }) => self.rose,
            Node::Peer(_) => self.teal,
        }
    }
}

const SEMIBOLD: &str = "semibold";

pub fn semibold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name(SEMIBOLD.into()))
}

pub fn regular(size: f32) -> FontId {
    FontId::new(size, FontFamily::Proportional)
}

pub fn install(ctx: &egui::Context) {
    // Follows the desktop unless told otherwise.
    match std::env::var("NETFENCE_THEME").as_deref() {
        Ok("light") => ctx.set_theme(egui::Theme::Light),
        Ok("dark") => ctx.set_theme(egui::Theme::Dark),
        _ => {}
    }

    let mut fonts = FontDefinitions::default();
    let mut add = |name: &str, bytes: &'static [u8]| {
        fonts.font_data.insert(name.into(), Arc::new(FontData::from_static(bytes)));
    };
    add("inter", include_bytes!("../fonts/Inter-Regular.otf"));
    add(SEMIBOLD, include_bytes!("../fonts/Inter-SemiBold.otf"));
    // The bundled fonts stay behind Inter for the characters it lacks.
    let fallback = fonts.families[&FontFamily::Proportional].clone();
    let with = |first: &str| [vec![first.to_string()], fallback.clone()].concat();
    fonts.families.insert(FontFamily::Proportional, with("inter"));
    fonts.families.insert(FontFamily::Name(SEMIBOLD.into()), with(SEMIBOLD));
    ctx.set_fonts(fonts);

    ctx.all_styles_mut(|style| {
        let t = if style.visuals.dark_mode { DARK } else { LIGHT };
        style.text_styles.insert(TextStyle::Heading, semibold(18.0));
        style.text_styles.insert(TextStyle::Body, regular(13.5));
        style.text_styles.insert(TextStyle::Button, regular(13.5));
        style.text_styles.insert(TextStyle::Small, regular(12.0));
        style.text_styles.insert(TextStyle::Monospace, FontId::new(12.5, FontFamily::Monospace));
        style.spacing.item_spacing = vec2(8.0, 7.0);
        style.spacing.button_padding = vec2(11.0, 5.0);
        style.spacing.interact_size.y = 28.0;
        style.spacing.menu_margin = egui::Margin::same(6);

        let v = &mut style.visuals;
        v.panel_fill = t.card;
        v.window_fill = t.card;
        v.window_stroke = Stroke::new(1.0, t.border);
        v.window_corner_radius = CornerRadius::same(12);
        v.menu_corner_radius = CornerRadius::same(10);
        v.popup_shadow = t.shadow(1.0);
        v.window_shadow = t.shadow(1.0);
        v.extreme_bg_color = t.field;
        v.text_edit_bg_color = Some(t.field);
        v.faint_bg_color = t.field;
        v.selection.bg_fill = t.accent.gamma_multiply(0.28);
        v.selection.stroke = Stroke::new(1.0, t.text);
        v.hyperlink_color = t.accent;
        for (widget, fill, border) in [
            (&mut v.widgets.noninteractive, t.card, t.border),
            (&mut v.widgets.inactive, t.raised, t.border),
            (&mut v.widgets.hovered, t.raised.lerp_to_gamma(t.text, 0.08), t.muted),
            (&mut v.widgets.active, t.raised.lerp_to_gamma(t.text, 0.14), t.accent),
            (&mut v.widgets.open, t.raised, t.muted),
        ] {
            widget.bg_fill = fill;
            widget.weak_bg_fill = fill;
            widget.bg_stroke = Stroke::new(1.0, border);
            widget.fg_stroke = Stroke::new(1.2, t.text);
            widget.corner_radius = CornerRadius::same(7);
            widget.expansion = 0.0;
        }
    });
}

/// A node's icon, drawn as strokes so that it stays sharp at every zoom level.
pub fn icon(painter: &Painter, node: &Node, center: Pos2, size: f32, color: Color32) {
    let s = size / 24.0;
    let at = |x: f32, y: f32| center + vec2(x, y) * s;
    let stroke = Stroke::new((1.7 * s).max(1.0), color);
    let line = |points: &[(f32, f32)]| {
        painter.add(Shape::line(points.iter().map(|(x, y)| at(*x, *y)).collect(), stroke));
    };
    let frame = |x0, y0, x1, y1, r: f32| {
        let rect = Rect::from_min_max(at(x0, y0), at(x1, y1));
        painter.rect_stroke(rect, CornerRadius::same((r * s) as u8), stroke, StrokeKind::Middle);
    };
    match node {
        Node::Target(Target::Container(_)) => {
            line(&[(0.0, -9.5), (8.5, -4.75), (8.5, 4.75), (0.0, 9.5), (-8.5, 4.75), (-8.5, -4.75), (0.0, -9.5)]);
            line(&[(-8.5, -4.75), (0.0, 0.0), (8.5, -4.75)]);
            line(&[(0.0, 0.0), (0.0, 9.5)]);
        }
        Node::Target(Target::App(_)) => {
            frame(-9.5, -8.0, 9.5, 8.0, 3.0);
            line(&[(-9.5, -3.0), (9.5, -3.0)]);
            painter.circle_filled(at(-6.2, -5.5), 1.1 * s, color);
            painter.circle_filled(at(-2.8, -5.5), 1.1 * s, color);
        }
        Node::Peer(Peer::Internet) => {
            painter.circle_stroke(center, 9.0 * s, stroke);
            line(&[(-9.0, 0.0), (9.0, 0.0)]);
            let arc = |sign: f32| {
                let points = (0..=16).map(|i| {
                    let a = std::f32::consts::PI * i as f32 / 16.0;
                    (sign * 4.2 * a.sin(), -9.0 * a.cos())
                });
                line(&points.collect::<Vec<_>>());
            };
            arc(1.0);
            arc(-1.0);
        }
        Node::Peer(Peer::Private) => {
            frame(-3.2, -9.0, 3.2, -3.4, 1.5);
            frame(-10.0, 3.4, -3.6, 9.0, 1.5);
            frame(3.6, 3.4, 10.0, 9.0, 1.5);
            line(&[(0.0, -3.4), (0.0, 0.0)]);
            line(&[(-6.8, 3.4), (-6.8, 0.0), (6.8, 0.0), (6.8, 3.4)]);
        }
        Node::Peer(Peer::Host) => {
            frame(-9.5, -8.0, 9.5, 4.5, 2.0);
            line(&[(0.0, 4.5), (0.0, 8.5)]);
            line(&[(-4.5, 8.5), (4.5, 8.5)]);
        }
        // A network socket, with its contacts above and the plug's latch below.
        Node::Adapter(_) => {
            frame(-9.0, -8.0, 9.0, 8.5, 2.5);
            line(&[(-5.5, 4.5), (-5.5, -1.0), (5.5, -1.0), (5.5, 4.5), (-5.5, 4.5)]);
            for x in [-3.6, 0.0, 3.6] {
                line(&[(x, -5.0), (x, -1.0)]);
            }
        }
        Node::Peer(Peer::Any) => {
            for (x, y) in [(0.0, 9.0), (7.8, 4.5), (7.8, -4.5)] {
                line(&[(-x, -y), (x, y)]);
            }
        }
        Node::Peer(Peer::Tunnel { .. }) => {
            let side = [(0.0, -9.5), (4.2, -7.6), (8.2, -6.8), (8.0, 0.5), (5.6, 5.2), (0.0, 9.5)];
            line(&side);
            line(&side.map(|(x, y)| (-x, y)));
            painter.circle_stroke(at(0.0, -1.6), 2.2 * s, stroke);
            line(&[(0.0, 0.6), (0.0, 4.0)]);
        }
        Node::Peer(Peer::Vpn { .. }) => {
            let corners = [(0.0, -6.6), (7.2, 5.8), (-7.2, 5.8)];
            for (i, a) in corners.iter().enumerate() {
                let b = corners[(i + 1) % 3];
                // The lines stop at the circles.
                let on = |k: f32| (a.0 + (b.0 - a.0) * k, a.1 + (b.1 - a.1) * k);
                line(&[on(0.2), on(0.8)]);
                painter.circle_stroke(at(a.0, a.1), 2.8 * s, stroke);
            }
        }
        Node::Peer(Peer::Device { .. }) => {
            frame(-7.5, -7.0, 7.5, 3.5, 1.5);
            line(&[(-10.5, 7.0), (10.5, 7.0)]);
        }
        Node::Peer(peer) => {
            let text = if matches!(peer, Peer::Cidr { .. }) { "IP" } else { "www" };
            let size = if text == "IP" { 14.0 } else { 10.0 };
            painter.text(center, egui::Align2::CENTER_CENTER, text, semibold(size * s), color);
        }
    }
}

/// Text on one line, cut off with an ellipsis. `pos` is its left edge and vertical centre.
pub fn line_text(painter: &Painter, pos: Pos2, text: &str, font: FontId, color: Color32, width: f32) {
    let mut job = egui::text::LayoutJob::simple_singleline(text.into(), font, color);
    job.wrap = egui::text::TextWrapping::truncate_at_width(width.max(1.0));
    let galley = painter.layout_job(job);
    painter.galley(pos2(pos.x, pos.y - galley.size().y / 2.0), galley, color);
}
