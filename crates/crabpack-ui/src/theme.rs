use egui::{Color32, CornerRadius, Stroke, Style, Visuals};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThemeKind {
    Midnight,
    Light,
    Obsidian,
}

impl ThemeKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Midnight => "Midnight Slate",
            Self::Light => "Nordic Light",
            Self::Obsidian => "Obsidian Contrast",
        }
    }
}

pub struct Palette {
    pub bg_panel: Color32,
    pub bg_elevated: Color32,
    pub bg_row_alt: Color32,
    pub bg_selected: Color32,
    pub text_selected: Color32,
    pub accent: Color32,
    pub accent_soft: Color32,
    pub text_primary: Color32,
    pub text_muted: Color32,
    pub border: Color32,
    pub success: Color32,
    pub warning: Color32,
    pub danger: Color32,
}

pub fn palette(kind: ThemeKind) -> Palette {
    match kind {
        ThemeKind::Midnight => Palette {
            bg_panel: Color32::from_rgb(18, 21, 28),
            bg_elevated: Color32::from_rgb(26, 31, 41),
            bg_row_alt: Color32::from_rgb(22, 26, 34),
            bg_selected: Color32::from_rgba_unmultiplied(59, 130, 246, 95),
            text_selected: Color32::WHITE,
            accent: Color32::from_rgb(59, 130, 246),
            accent_soft: Color32::from_rgba_unmultiplied(59, 130, 246, 32),
            text_primary: Color32::from_rgb(232, 237, 245),
            text_muted: Color32::from_rgb(142, 154, 174),
            border: Color32::from_rgb(44, 52, 68),
            success: Color32::from_rgb(52, 211, 153),
            warning: Color32::from_rgb(251, 191, 36),
            danger: Color32::from_rgb(248, 113, 113),
        },
        ThemeKind::Light => Palette {
            bg_panel: Color32::from_rgb(244, 246, 250),
            bg_elevated: Color32::from_rgb(255, 255, 255),
            bg_row_alt: Color32::from_rgb(238, 241, 247),
            bg_selected: Color32::from_rgba_unmultiplied(37, 99, 235, 55),
            text_selected: Color32::from_rgb(15, 23, 42),
            accent: Color32::from_rgb(37, 99, 235),
            accent_soft: Color32::from_rgba_unmultiplied(37, 99, 235, 22),
            text_primary: Color32::from_rgb(24, 30, 41),
            text_muted: Color32::from_rgb(94, 106, 126),
            border: Color32::from_rgb(214, 220, 230),
            success: Color32::from_rgb(16, 163, 108),
            warning: Color32::from_rgb(202, 138, 4),
            danger: Color32::from_rgb(220, 38, 38),
        },
        ThemeKind::Obsidian => Palette {
            bg_panel: Color32::from_rgb(10, 10, 13),
            bg_elevated: Color32::from_rgb(20, 20, 26),
            bg_row_alt: Color32::from_rgb(15, 15, 20),
            bg_selected: Color32::from_rgba_unmultiplied(249, 115, 22, 95),
            text_selected: Color32::WHITE,
            accent: Color32::from_rgb(249, 115, 22),
            accent_soft: Color32::from_rgba_unmultiplied(249, 115, 22, 32),
            text_primary: Color32::from_rgb(245, 245, 247),
            text_muted: Color32::from_rgb(160, 160, 175),
            border: Color32::from_rgb(48, 48, 58),
            success: Color32::from_rgb(74, 222, 128),
            warning: Color32::from_rgb(250, 204, 21),
            danger: Color32::from_rgb(248, 113, 113),
        },
    }
}

pub fn apply_theme(ctx: &egui::Context, kind: ThemeKind, eco_mode: bool) {
    let p = palette(kind);
    let mut style = Style::default();
    let mut visuals = match kind {
        ThemeKind::Light => Visuals::light(),
        ThemeKind::Midnight | ThemeKind::Obsidian => Visuals::dark(),
    };

    visuals.panel_fill = p.bg_panel;
    visuals.window_fill = p.bg_elevated;
    visuals.extreme_bg_color = p.bg_panel;
    visuals.faint_bg_color = p.bg_row_alt;
    visuals.selection.bg_fill = p.bg_selected;
    visuals.selection.stroke = Stroke::new(1.0, p.text_selected);
    visuals.widgets.noninteractive.bg_fill = p.bg_elevated;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text_primary);
    visuals.widgets.inactive.bg_fill = p.bg_elevated;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, p.border);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, p.text_primary);
    visuals.widgets.hovered.bg_fill = p.accent_soft;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, p.accent);
    visuals.widgets.active.bg_fill = p.accent;
    visuals.window_corner_radius = CornerRadius::same(8);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(5);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(5);
    visuals.widgets.active.corner_radius = CornerRadius::same(5);
    visuals.window_shadow = egui::epaint::Shadow::NONE;
    visuals.popup_shadow = egui::epaint::Shadow::NONE;

    style.visuals = visuals;
    // Prevent file/dir table labels from turning the mouse cursor into an I-beam text cursor.
    style.interaction.selectable_labels = false;
    // Zero animation time in eco_mode eliminates extra frames on low-spec GPUs/CPUs.
    style.animation_time = if eco_mode { 0.0 } else { 0.08 };
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    ctx.set_theme(match kind {
        ThemeKind::Light => egui::Theme::Light,
        ThemeKind::Midnight | ThemeKind::Obsidian => egui::Theme::Dark,
    });
    ctx.all_styles_mut(|s| *s = style.clone());
}
