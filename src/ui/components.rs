use crate::audit::RegistryEntry;
use crate::ui::{
    icons::{Icon, paint_icon},
    theme::{Palette, TEXT_RAISE, font_body, font_mono, font_semibold},
};
use eframe::egui::{
    self, Align2, Color32, CornerRadius, CursorIcon, FontFamily, FontId, Galley, Pos2, Rect, Response,
    RichText, Sense, Stroke, Vec2, WidgetInfo, WidgetType, pos2,
    text::{LayoutJob, TextWrapping},
};
use std::sync::Arc;

/// Horizontal space `vertical_split_divider` takes, including the spacing egui adds around it.
const DIVIDER_WIDTH: f32 = 17.0;
const ROW_GAP: f32 = 2.0;

/// Fixed-height horizontal row that centers every child vertically.
pub fn hrow(ui: &mut egui::Ui, height: f32, add_contents: impl FnOnce(&mut egui::Ui)) {
    let w = ui.available_width();
    ui.allocate_ui_with_layout(
        Vec2::new(w, height),
        egui::Layout::left_to_right(egui::Align::Center),
        add_contents,
    );
}

/// Widths of the list and detail columns around a `vertical_split_divider`.
pub fn split_widths(ui: &egui::Ui, list_fraction: f32, list_range: (f32, f32)) -> (f32, f32) {
    let total = ui.available_width();
    let list = (total * list_fraction).clamp(list_range.0, list_range.1);
    let divider = DIVIDER_WIDTH + 2.0 * ui.spacing().item_spacing.x;
    (list, (total - list - divider).max(300.0))
}

/// Two texts of different sizes on one baseline, the first one centered in the row.
pub fn baseline_pair(ui: &mut egui::Ui, first: Arc<Galley>, second: Arc<Galley>, gap: f32) {
    let size = Vec2::new(
        first.size().x + gap + second.size().x,
        first.size().y.max(second.size().y),
    );
    let (rect, response) = ui.allocate_exact_size(size, Sense::hover());
    let text = format!("{} {}", first.text(), second.text());
    let drop = (font_size(&first) - font_size(&second)) * CAP_HEIGHT * 0.5;
    let left = rect.left_center();
    let second_at = left + Vec2::new(first.size().x + gap, drop);
    paint_left_center(ui, left, first);
    paint_left_center(ui, second_at, second);
    response.widget_info(|| WidgetInfo::labeled(WidgetType::Label, true, &text));
}

/// Height of capital letters as a fraction of the font size, in Segoe UI.
const CAP_HEIGHT: f32 = 0.7;

fn font_size(galley: &Galley) -> f32 {
    galley
        .job
        .sections
        .first()
        .map_or(0.0, |section| section.format.font_id.size)
}

/// Single line of text cut with an ellipsis at `max_width`, measured with the real font.
pub fn elided(
    ui: &egui::Ui,
    text: &str,
    font: FontId,
    color: Color32,
    max_width: f32,
) -> Arc<Galley> {
    let mut job = LayoutJob::simple_singleline(text.to_owned(), font, color);
    job.wrap = TextWrapping {
        max_width: max_width.max(0.0),
        max_rows: 1,
        break_anywhere: true,
        overflow_character: Some('…'),
    };
    ui.painter().layout_job(job)
}

/// Like `elided`, but keeps both ends of the text: the end of a path is what identifies it.
pub fn elided_path(
    ui: &egui::Ui,
    path: &str,
    font: FontId,
    color: Color32,
    max_width: f32,
) -> Arc<Galley> {
    let glyph = ui
        .fonts_mut(|fonts| fonts.glyph_width(&font, '0'))
        .max(1.0);
    let max_chars = (max_width / glyph).floor() as usize;
    elided(ui, &truncate_middle(path, max_chars), font, color, max_width)
}

pub fn truncate_middle(text: &str, max_chars: usize) -> String {
    let max_chars = max_chars.max(10);
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= max_chars {
        return text.to_owned();
    }
    let head = max_chars / 2 - 2;
    let tail = max_chars - head - 1;
    let left: String = chars[..head].iter().collect();
    let right: String = chars[chars.len() - tail..].iter().collect();
    format!("{left}…{right}")
}

/// Vertical position at which the capital letters of `galley` are centered on `center_y`.
///
/// The box of a line is not symmetric around its letters, so centering the box leaves text
/// visibly low in buttons and cards.
fn letters_centered_y(ui: &egui::Ui, galley: &Galley, center_y: f32) -> f32 {
    let Some(baseline) = galley
        .rows
        .first()
        .and_then(|row| row.glyphs.first().map(|glyph| row.pos.y + glyph.pos.y))
    else {
        return center_y - galley.size().y * 0.5;
    };
    let size = font_size(galley);
    let raise = match galley.job.sections.first() {
        Some(s) if s.format.font_id.family != FontFamily::Monospace => TEXT_RAISE,
        _ => 0.0,
    };
    let pixels = ui.ctx().pixels_per_point();
    ((center_y + size * CAP_HEIGHT * 0.5 + raise - baseline) * pixels).floor() / pixels
}

pub fn paint_left_center(ui: &egui::Ui, pos: Pos2, galley: Arc<Galley>) {
    let y = letters_centered_y(ui, &galley, pos.y);
    ui.painter()
        .galley(pos2(pos.x, y), galley, Color32::PLACEHOLDER);
}

/// Outline for keyboard users, drawn on every custom widget that can receive focus.
pub fn focus_ring(ui: &egui::Ui, response: &Response, rect: Rect, radius: u8) {
    if response.has_focus() {
        ui.painter().rect_stroke(
            rect,
            CornerRadius::same(radius),
            Stroke::new(2.0_f32, ui.visuals().selection.stroke.color),
            egui::StrokeKind::Inside,
        );
    }
}

fn clickable(enabled: bool) -> Sense {
    if enabled {
        Sense::click()
    } else {
        Sense::hover()
    }
}

/// Pointer cursor, focus ring and the name screen readers announce.
pub fn finish_button(
    ui: &egui::Ui,
    response: Response,
    rect: Rect,
    radius: u8,
    enabled: bool,
    label: &str,
) -> Response {
    focus_ring(ui, &response, rect, radius);
    response.widget_info(|| WidgetInfo::labeled(WidgetType::Button, enabled, label));
    if enabled {
        response.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        response
    }
}

pub struct ToastState {
    pub message: String,
    pub is_error: bool,
    pub undo_label: Option<String>,
    pub expires_at: std::time::Instant,
}

pub fn nav_rail_item(
    ui: &mut egui::Ui,
    p: &Palette,
    icon: Icon,
    label: &str,
    badge_count: Option<usize>,
    active: bool,
) -> Response {
    let desired = Vec2::new(ui.available_width(), 38.0);
    let (rect, response) = ui.allocate_exact_size(desired, Sense::click());

    let bg = if active {
        p.surface_active
    } else if response.hovered() {
        p.surface_hover
    } else {
        Color32::TRANSPARENT
    };
    ui.painter().rect_filled(rect, CornerRadius::same(7), bg);

    let text_color = if active || response.hovered() {
        p.text_primary
    } else {
        p.text_secondary
    };
    let icon_rect =
        Rect::from_center_size(pos2(rect.left() + 18.0, rect.center().y), Vec2::splat(16.0));
    paint_icon(ui.painter(), icon_rect, icon, text_color);

    let font = if active {
        font_semibold(13.0)
    } else {
        font_body(13.0)
    };
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font, text_color);
    paint_left_center(ui, pos2(rect.left() + 36.0, rect.center().y), galley);

    if let Some(count) = badge_count.filter(|&count| count > 0) {
        let text = if count > 999 {
            "999+".into()
        } else {
            count.to_string()
        };
        let galley = ui
            .painter()
            .layout_no_wrap(text, font_body(12.0), p.text_muted);
        let x = rect.right() - 10.0 - galley.size().x;
        paint_left_center(ui, pos2(x, rect.center().y), galley);
    }

    focus_ring(ui, &response, rect, 7);
    response.widget_info(|| {
        WidgetInfo::selected(WidgetType::SelectableLabel, true, active, label)
    });
    response.on_hover_cursor(CursorIcon::PointingHand)
}

struct ButtonColors {
    idle: Color32,
    hover: Color32,
    border: Color32,
    text: Color32,
}

pub fn primary_button(
    ui: &mut egui::Ui,
    p: &Palette,
    icon: Option<Icon>,
    label: &str,
    enabled: bool,
) -> Response {
    let colors = if enabled {
        ButtonColors {
            idle: p.primary_bg,
            hover: p.primary_hover,
            border: Color32::TRANSPARENT,
            text: p.primary_ink,
        }
    } else {
        ButtonColors {
            idle: p.surface_hover,
            hover: p.surface_hover,
            border: p.divider,
            text: p.text_muted,
        }
    };
    button(ui, icon, label, enabled, colors, 32.0)
}

pub fn secondary_button(
    ui: &mut egui::Ui,
    p: &Palette,
    icon: Option<Icon>,
    label: &str,
    enabled: bool,
) -> Response {
    let colors = ButtonColors {
        idle: p.surface,
        hover: p.surface_hover,
        border: p.border,
        text: p.text_primary,
    };
    button(ui, icon, label, enabled, colors, 32.0)
}

/// For places with little height, such as the status bar.
pub fn small_button(ui: &mut egui::Ui, p: &Palette, label: &str) -> Response {
    let colors = ButtonColors {
        idle: p.surface,
        hover: p.surface_hover,
        border: p.border,
        text: p.text_primary,
    };
    button(ui, None, label, true, colors, 22.0)
}

pub fn danger_button(
    ui: &mut egui::Ui,
    p: &Palette,
    icon: Option<Icon>,
    label: &str,
    enabled: bool,
    solid: bool,
) -> Response {
    if solid {
        let colors = ButtonColors {
            idle: p.danger_solid,
            hover: p.danger_solid_hover,
            border: Color32::TRANSPARENT,
            text: Color32::WHITE,
        };
        return button(ui, icon, label, enabled, colors, 34.0);
    }
    let tint = |alpha| {
        Color32::from_rgba_unmultiplied(p.danger.r(), p.danger.g(), p.danger.b(), alpha)
    };
    let colors = ButtonColors {
        idle: p.danger_soft,
        hover: tint(44),
        border: tint(70),
        text: p.danger,
    };
    button(ui, icon, label, enabled, colors, 32.0)
}

fn button(
    ui: &mut egui::Ui,
    icon: Option<Icon>,
    label: &str,
    enabled: bool,
    colors: ButtonColors,
    height: f32,
) -> Response {
    let fg = if enabled {
        colors.text
    } else {
        colors.text.linear_multiply(0.55)
    };
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font_semibold(13.0), fg);
    let icon_space = if icon.is_some() { 20.0 } else { 0.0 };
    let width = galley.size().x + icon_space + 26.0;
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, height), clickable(enabled));

    let bg = if !enabled {
        colors.idle.linear_multiply(0.55)
    } else if response.hovered() {
        colors.hover
    } else {
        colors.idle
    };
    ui.painter().rect(
        rect,
        CornerRadius::same(8),
        bg,
        Stroke::new(1.0_f32, colors.border),
        egui::StrokeKind::Inside,
    );

    let mut x = rect.left() + 13.0;
    if let Some(icon) = icon {
        let icon_rect = Rect::from_center_size(pos2(x + 7.0, rect.center().y), Vec2::splat(14.0));
        paint_icon(ui.painter(), icon_rect, icon, fg);
        x += 20.0;
    }
    paint_left_center(ui, pos2(x, rect.center().y), galley);
    finish_button(ui, response, rect, 8, enabled, label)
}

/// One entry of a menu; the caller closes the menu when it is clicked.
pub fn menu_item(ui: &mut egui::Ui, icon: Option<Icon>, label: &str, color: Color32, hover: Color32) -> bool {
    let (rect, item) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 30.0), Sense::click());
    if item.hovered() {
        ui.painter().rect_filled(rect, CornerRadius::same(6), hover);
    }
    if let Some(icon) = icon {
        let at = Rect::from_center_size(pos2(rect.left() + 15.0, rect.center().y), Vec2::splat(13.0));
        paint_icon(ui.painter(), at, icon, color);
    }
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font_body(13.0), color);
    paint_left_center(ui, pos2(rect.left() + 30.0, rect.center().y), galley);
    finish_button(ui, item, rect, 6, true, label).clicked()
}

/// Button that opens a menu to pick one of `items`.
pub fn dropdown<T: PartialEq + Copy>(
    ui: &mut egui::Ui,
    p: &Palette,
    icon: Icon,
    tooltip: &str,
    current: &mut T,
    items: &[(T, &str)],
) {
    let label = items
        .iter()
        .find(|(value, _)| value == current)
        .map_or("", |(_, label)| label);
    let response = secondary_button(ui, p, Some(icon), label, true);
    egui::Popup::menu(&response).show(|ui| {
        ui.set_width(170.0);
        ui.spacing_mut().item_spacing.y = 2.0;
        for &(value, label) in items {
            let icon = (value == *current).then_some(Icon::Check);
            if menu_item(ui, icon, label, p.text_primary, p.surface_hover) {
                *current = value;
            }
        }
    });
    response.on_hover_text(tooltip);
}

pub fn icon_button(
    ui: &mut egui::Ui,
    p: &Palette,
    icon: Icon,
    tooltip: &str,
    enabled: bool,
) -> Response {
    sized_icon_button(ui, p, icon, tooltip, enabled, 28.0)
}

fn sized_icon_button(
    ui: &mut egui::Ui,
    p: &Palette,
    icon: Icon,
    tooltip: &str,
    enabled: bool,
    size: f32,
) -> Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(size), clickable(enabled));
    let hovered = enabled && response.hovered();
    if hovered {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(7), p.surface_hover);
    }
    let fg = if !enabled {
        p.text_muted.linear_multiply(0.5)
    } else if hovered {
        p.text_primary
    } else {
        p.text_secondary
    };
    let icon_rect = Rect::from_center_size(rect.center(), Vec2::splat(16.0));
    paint_icon(ui.painter(), icon_rect, icon, fg);
    finish_button(ui, response, rect, 7, enabled, tooltip).on_hover_text(tooltip)
}

fn paint_checkbox(ui: &egui::Ui, p: &Palette, rect: Rect, checked: bool, hovered: bool) {
    let (bg, border) = if checked {
        (p.primary_bg, p.primary_bg)
    } else if hovered {
        (p.surface_hover, p.text_muted)
    } else {
        (p.input_bg, p.border_strong)
    };
    ui.painter().rect(
        rect,
        CornerRadius::same(4),
        bg,
        Stroke::new(1.0_f32, border),
        egui::StrokeKind::Inside,
    );
    if checked {
        paint_icon(
            ui.painter(),
            rect.shrink(3.0),
            Icon::Check,
            p.primary_ink,
        );
    }
}

/// Checkbox whose label is part of the click target.
pub fn checkbox(ui: &mut egui::Ui, p: &Palette, checked: &mut bool, label: &str) -> Response {
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font_body(12.0), p.text_secondary);
    let width = 24.0 + galley.size().x + 4.0;
    let (rect, mut response) = ui.allocate_exact_size(Vec2::new(width, 24.0), Sense::click());
    if response.clicked() {
        *checked = !*checked;
        response.mark_changed();
    }
    let box_rect =
        Rect::from_center_size(pos2(rect.left() + 9.0, rect.center().y), Vec2::splat(16.0));
    paint_checkbox(ui, p, box_rect, *checked, response.hovered());
    paint_left_center(ui, pos2(rect.left() + 24.0, rect.center().y), galley);
    focus_ring(ui, &response, rect, 5);
    response.widget_info(|| WidgetInfo::selected(WidgetType::Checkbox, true, *checked, label));
    response.on_hover_cursor(CursorIcon::PointingHand)
}

pub struct ListRow<'a> {
    pub title: &'a str,
    pub title_right: Option<(String, Color32)>,
    /// Pill next to the right edge of the title line: text, foreground, background.
    pub badge: Option<(&'a str, Color32, Color32)>,
    pub meta: String,
    /// The meta line is a path: monospace, with both ends kept when it does not fit.
    pub meta_is_path: bool,
    pub meta_right: Option<String>,
    pub checked: Option<bool>,
    pub active: bool,
}

pub struct ListRowResponse {
    pub clicked: bool,
    pub checkbox_clicked: bool,
}

pub const LIST_ROW_HEIGHT: f32 = 52.0;

impl ListRow<'_> {
    pub fn show(self, ui: &mut egui::Ui, p: &Palette) -> ListRowResponse {
        let width = ui.available_width().max(120.0);
        let (rect, response) =
            ui.allocate_exact_size(Vec2::new(width, LIST_ROW_HEIGHT), Sense::click());

        let bg = if self.active {
            p.surface_active
        } else if response.hovered() {
            p.surface_hover
        } else {
            Color32::TRANSPARENT
        };
        ui.painter().rect_filled(rect, CornerRadius::same(7), bg);

        let mut left = rect.left() + 12.0;
        let mut checkbox_clicked = false;
        if let Some(checked) = self.checked {
            let box_rect = Rect::from_center_size(
                pos2(rect.left() + 18.0, rect.center().y),
                Vec2::splat(16.0),
            );
            // The whole left edge toggles the checkbox: a 16 px target is too easy to miss.
            let hit = Rect::from_min_max(rect.min, pos2(rect.left() + 34.0, rect.bottom()));
            let hit_response = ui
                .interact(hit, response.id.with("checkbox"), Sense::click())
                .on_hover_cursor(CursorIcon::PointingHand);
            paint_checkbox(ui, p, box_rect, checked, hit_response.hovered());
            focus_ring(ui, &hit_response, hit.shrink(6.0), 5);
            hit_response.widget_info(|| {
                WidgetInfo::selected(WidgetType::Checkbox, true, checked, self.title)
            });
            checkbox_clicked = hit_response.clicked();
            left = rect.left() + 38.0;
        }

        let right = rect.right() - 12.0;
        let top_y = rect.top() + 17.0;
        let bottom_y = rect.bottom() - 16.0;

        let mut title_right = right;
        if let Some((text, color)) = self.title_right {
            let galley = ui
                .painter()
                .layout_no_wrap(text, font_body(12.0), color);
            title_right -= galley.size().x;
            paint_left_center(ui, pos2(title_right, top_y), galley);
            title_right -= 8.0;
        }
        if let Some((text, fg, bg)) = self.badge {
            let galley = ui
                .painter()
                .layout_no_wrap(text.to_owned(), font_semibold(11.0), fg);
            let pill_width = galley.size().x + 12.0;
            let pill = Rect::from_min_size(
                pos2(title_right - pill_width, top_y - 9.0),
                Vec2::new(pill_width, 18.0),
            );
            ui.painter().rect_filled(pill, CornerRadius::same(5), bg);
            paint_left_center(ui, pos2(pill.left() + 6.0, top_y), galley);
            title_right = pill.left() - 8.0;
        }
        let title = elided(
            ui,
            self.title,
            font_semibold(13.0),
            p.text_primary,
            title_right - left,
        );
        let title_cut = title.elided;
        paint_left_center(ui, pos2(left, top_y), title);

        let mut meta_right = right;
        if let Some(text) = self.meta_right.filter(|text| !text.is_empty()) {
            let galley = ui
                .painter()
                .layout_no_wrap(text, font_body(11.0), p.text_muted);
            meta_right -= galley.size().x;
            paint_left_center(ui, pos2(meta_right, bottom_y), galley);
            meta_right -= 8.0;
        }
        let meta_width = meta_right - left;
        let meta = if self.meta_is_path {
            elided_path(ui, &self.meta, font_mono(11.0), p.text_muted, meta_width)
        } else {
            elided(ui, &self.meta, font_body(12.0), p.text_muted, meta_width)
        };
        paint_left_center(ui, pos2(left, bottom_y), meta);

        focus_ring(ui, &response, rect, 7);
        response.widget_info(|| {
            WidgetInfo::selected(WidgetType::SelectableLabel, true, self.active, self.title)
        });
        let clicked = response.clicked();
        let response = response.on_hover_cursor(CursorIcon::PointingHand);
        if title_cut {
            response.on_hover_text(self.title);
        }
        ListRowResponse {
            clicked,
            checkbox_clicked,
        }
    }
}

/// Scroll area that only lays out the visible rows. `add_row` receives the row position.
pub fn virtual_rows(
    ui: &mut egui::Ui,
    id: &str,
    row_height: f32,
    count: usize,
    max_height: f32,
    mut add_row: impl FnMut(&mut egui::Ui, usize),
) {
    ui.scope(|ui| {
        // `show_rows` derives every offset from this spacing, so it has to be set out here.
        ui.spacing_mut().item_spacing.y = ROW_GAP;
        egui::ScrollArea::vertical()
            .id_salt(id)
            .auto_shrink([false, false])
            .max_height(max_height)
            .show_rows(ui, row_height, count, |ui, range| {
                for pos in range {
                    add_row(ui, pos);
                }
            });
    });
}

pub fn segmented_tabs<T: PartialEq + Copy>(
    ui: &mut egui::Ui,
    p: &Palette,
    current: &mut T,
    items: &[(T, &str)],
) {
    const PAD: f32 = 3.0;
    const GAP: f32 = 2.0;
    const SEGMENT_HEIGHT: f32 = 26.0;

    let measured: Vec<_> = items
        .iter()
        .map(|&(value, label)| {
            let active = *current == value;
            let galley = ui.painter().layout_no_wrap(
                label.to_owned(),
                font_semibold(13.0),
                if active {
                    p.text_primary
                } else {
                    p.text_secondary
                },
            );
            (value, label, active, galley)
        })
        .collect();
    let width = measured
        .iter()
        .map(|(.., galley)| galley.size().x + 22.0 + GAP)
        .sum::<f32>()
        - GAP
        + PAD * 2.0;

    let (outer, _) =
        ui.allocate_exact_size(Vec2::new(width, SEGMENT_HEIGHT + PAD * 2.0), Sense::hover());
    ui.painter().rect(
        outer,
        CornerRadius::same(8),
        p.input_bg,
        Stroke::new(1.0_f32, p.border),
        egui::StrokeKind::Inside,
    );

    let base_id = ui.id().with("segmented-tabs");
    let mut x = outer.left() + PAD;
    for (idx, (value, label, active, galley)) in measured.into_iter().enumerate() {
        let segment_width = galley.size().x + 22.0;
        let segment = Rect::from_min_size(
            pos2(x, outer.top() + PAD),
            Vec2::new(segment_width, SEGMENT_HEIGHT),
        );
        x += segment_width + GAP;
        let response = ui.interact(segment, base_id.with(idx), Sense::click());
        if active {
            ui.painter().rect(
                segment,
                CornerRadius::same(6),
                p.surface_active,
                Stroke::new(1.0_f32, p.border_strong),
                egui::StrokeKind::Inside,
            );
        } else if response.hovered() {
            ui.painter()
                .rect_filled(segment, CornerRadius::same(6), p.surface_hover);
        }
        paint_left_center(ui, pos2(segment.left() + 11.0, segment.center().y), galley);
        focus_ring(ui, &response, segment, 6);
        response.widget_info(|| {
            WidgetInfo::selected(WidgetType::SelectableLabel, true, active, label)
        });
        if response
            .on_hover_cursor(CursorIcon::PointingHand)
            .clicked()
        {
            *current = value;
        }
    }
}

pub fn filter_pill(
    ui: &mut egui::Ui,
    p: &Palette,
    label: &str,
    count: usize,
    active: bool,
) -> bool {
    let fg = if active {
        p.text_primary
    } else {
        p.text_secondary
    };
    let label_galley = ui.painter().layout_no_wrap(
        label.to_owned(),
        if active {
            font_semibold(12.0)
        } else {
            font_body(12.0)
        },
        fg,
    );
    let count_galley =
        ui.painter()
            .layout_no_wrap(crate::ui::thousands(count), font_body(11.0), p.text_muted);
    let label_width = label_galley.size().x;
    let width = label_width + 6.0 + count_galley.size().x + 18.0;
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, 26.0), Sense::click());

    let (bg, border) = if active {
        (p.surface_active, p.border_strong)
    } else if response.hovered() {
        (p.surface_hover, p.border)
    } else {
        (Color32::TRANSPARENT, p.border)
    };
    ui.painter().rect(
        rect,
        CornerRadius::same(6),
        bg,
        Stroke::new(1.0_f32, border),
        egui::StrokeKind::Inside,
    );
    let x = rect.left() + 9.0;
    paint_left_center(ui, pos2(x, rect.center().y), label_galley);
    paint_left_center(
        ui,
        pos2(x + label_width + 6.0, rect.center().y),
        count_galley,
    );
    focus_ring(ui, &response, rect, 6);
    response.widget_info(|| {
        WidgetInfo::selected(WidgetType::SelectableLabel, true, active, label)
    });
    response
        .on_hover_cursor(CursorIcon::PointingHand)
        .clicked()
}

pub fn semantic_badge(
    ui: &mut egui::Ui,
    icon: Option<Icon>,
    text: &str,
    fg: Color32,
    bg: Color32,
) -> Response {
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_owned(), font_semibold(11.0), fg);
    let icon_width = if icon.is_some() { 16.0 } else { 0.0 };
    let (rect, response) = ui.allocate_exact_size(
        Vec2::new(galley.size().x + icon_width + 14.0, 22.0),
        Sense::hover(),
    );
    ui.painter().rect_filled(rect, CornerRadius::same(6), bg);
    let mut x = rect.left() + 7.0;
    if let Some(icon) = icon {
        let icon_rect = Rect::from_center_size(pos2(x + 6.0, rect.center().y), Vec2::splat(12.0));
        paint_icon(ui.painter(), icon_rect, icon, fg);
        x += icon_width;
    }
    paint_left_center(ui, pos2(x, rect.center().y), galley);
    response.widget_info(|| WidgetInfo::labeled(WidgetType::Label, true, text));
    response
}

pub fn drive_badge(ui: &mut egui::Ui, p: &Palette, drive: &str) {
    semantic_badge(ui, None, drive, p.text_secondary, p.surface_hover);
}

pub fn location_badge(ui: &mut egui::Ui, p: &Palette, location: &str) {
    semantic_badge(ui, None, location, p.text_secondary, p.surface_hover);
}

pub fn search_input(
    ui: &mut egui::Ui,
    p: &Palette,
    text: &mut String,
    hint: &str,
    id: egui::Id,
    request_focus: bool,
) -> Response {
    let focused = ui.memory(|memory| memory.has_focus(id));
    let stroke = if focused {
        Stroke::new(1.5_f32, p.accent)
    } else {
        Stroke::new(1.0_f32, p.border_strong)
    };
    egui::Frame::new()
        .fill(p.input_bg)
        .stroke(stroke)
        .corner_radius(8)
        .inner_margin(egui::Margin::symmetric(10, 5))
        .show(ui, |ui| {
            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), 22.0),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    let (icon_rect, _) = ui.allocate_exact_size(Vec2::splat(14.0), Sense::hover());
                    paint_icon(ui.painter(), icon_rect, Icon::Search, p.text_muted);

                    let clear_width = if text.is_empty() { 0.0 } else { 30.0 };
                    let response = ui.add(
                        egui::TextEdit::singleline(text)
                            .id(id)
                            .frame(false)
                            .margin(egui::Margin::symmetric(2, 0))
                            .hint_text(RichText::new(hint).color(p.text_muted))
                            .desired_width((ui.available_width() - clear_width).max(40.0)),
                    );
                    if request_focus {
                        response.request_focus();
                    }
                    if !text.is_empty() {
                        let (rect, clear) =
                            ui.allocate_exact_size(Vec2::splat(18.0), Sense::click());
                        let color = if clear.hovered() {
                            p.text_primary
                        } else {
                            p.text_muted
                        };
                        paint_icon(ui.painter(), rect.shrink(3.0), Icon::Close, color);
                        if finish_button(ui, clear, rect, 5, true, "Limpar texto").clicked() {
                            text.clear();
                            response.request_focus();
                        }
                    }
                    response
                },
            )
            .inner
        })
        .inner
}

pub fn storage_bar(ui: &mut egui::Ui, p: &Palette, fraction: f32, color: Color32, height: f32) {
    let desired = Vec2::new(ui.available_width().max(40.0), height);
    let (rect, _) = ui.allocate_exact_size(desired, Sense::hover());
    let radius = CornerRadius::same((height * 0.5).ceil() as u8);
    ui.painter().rect_filled(rect, radius, p.border);
    let fraction = fraction.clamp(0.0, 1.0);
    if fraction > 0.004 {
        let width = (rect.width() * fraction).max(height).min(rect.width());
        ui.painter().rect_filled(
            Rect::from_min_size(rect.min, Vec2::new(width, height)),
            radius,
            color,
        );
    }
}

/// Hairline between the list and detail columns. Use with `split_widths`.
pub fn vertical_split_divider(ui: &mut egui::Ui, p: &Palette, height: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(DIVIDER_WIDTH, height), Sense::hover());
    ui.painter().line_segment(
        [
            pos2(rect.center().x, rect.top() + 2.0),
            pos2(rect.center().x, rect.bottom() - 2.0),
        ],
        Stroke::new(1.0_f32, p.divider),
    );
}

/// Path on one line with a copy button and, optionally, one to open it in Explorer.
/// Returns `(copied, open_clicked)`.
pub fn path_row(
    ui: &mut egui::Ui,
    p: &Palette,
    full_path: &str,
    show_open: bool,
) -> (bool, bool) {
    let mut copied = false;
    let mut open_clicked = false;
    hrow(ui, 26.0, |ui| {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            if show_open {
                open_clicked = icon_button(
                    ui,
                    p,
                    Icon::FolderOpen,
                    "Abrir no Explorador de Arquivos",
                    true,
                )
                .clicked();
            }
            copied = icon_button(ui, p, Icon::Copy, "Copiar caminho", true).clicked();
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                let galley = elided_path(
                    ui,
                    full_path,
                    font_mono(12.0),
                    p.text_secondary,
                    ui.available_width() - 8.0,
                );
                ui.label(galley).on_hover_text(full_path);
            });
        });
    });
    if copied {
        ui.ctx().copy_text(full_path.to_owned());
    }
    (copied, open_clicked)
}

/// Full-width strip of metrics separated by hairlines.
pub fn stat_strip(ui: &mut egui::Ui, p: &Palette, items: &[(&str, String, Option<Color32>)]) {
    if items.is_empty() {
        return;
    }
    let (rect, _) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 60.0), Sense::hover());
    ui.painter().rect(
        rect,
        CornerRadius::same(10),
        p.surface,
        Stroke::new(1.0_f32, p.border),
        egui::StrokeKind::Inside,
    );

    let cell_width = rect.width() / items.len() as f32;
    for (idx, (label, value, accent)) in items.iter().enumerate() {
        let left = rect.left() + cell_width * idx as f32;
        if idx > 0 {
            ui.painter().line_segment(
                [
                    pos2(left, rect.top() + 12.0),
                    pos2(left, rect.bottom() - 12.0),
                ],
                Stroke::new(1.0_f32, p.border),
            );
        }
        let label = elided(
            ui,
            label,
            font_body(12.0),
            p.text_muted,
            cell_width - 24.0,
        );
        paint_left_center(ui, pos2(left + 14.0, rect.top() + 18.0), label);
        let value = elided(
            ui,
            value,
            font_semibold(17.0),
            accent.unwrap_or(p.text_primary),
            cell_width - 24.0,
        );
        paint_left_center(ui, pos2(left + 14.0, rect.bottom() - 20.0), value);
    }
}

/// Read-only list of Registry references. Returns true when a key was copied.
pub fn registry_rows<'a>(
    ui: &mut egui::Ui,
    p: &Palette,
    id: &str,
    count: usize,
    max_height: f32,
    entry: impl Fn(usize) -> &'a RegistryEntry,
) -> bool {
    let mut copied = false;
    let rows_height = count as f32 * (28.0 + ROW_GAP);
    virtual_rows(ui, id, 28.0, count, max_height.min(rows_height), |ui, pos| {
        let entry = entry(pos);
        let text = if entry.value_name.is_empty() {
            entry.path.clone()
        } else {
            format!("{}  →  {}", entry.path, entry.value_name)
        };
        hrow(ui, 28.0, |ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add_space(8.0);
                if icon_button(ui, p, Icon::Copy, "Copiar a chave", true).clicked() {
                    ui.ctx().copy_text(entry.path.clone());
                    copied = true;
                }
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    let galley = elided_path(
                        ui,
                        &text,
                        font_mono(12.0),
                        p.text_primary,
                        ui.available_width(),
                    );
                    ui.label(galley).on_hover_text(&text);
                });
            });
        });
    });
    copied
}

pub struct Step<'a> {
    pub number: usize,
    pub title: &'a str,
    pub detail: &'a str,
    pub done: bool,
    /// The step the user should take now.
    pub next: bool,
    pub enabled: bool,
}

impl Step<'_> {
    pub fn show(&self, ui: &mut egui::Ui, p: &Palette) -> Response {
        let (rect, response) = ui.allocate_exact_size(
            Vec2::new(ui.available_width(), 52.0),
            clickable(self.enabled),
        );
        let hovered = self.enabled && response.hovered();
        let highlight = self.next && self.enabled;
        let (bg, border, title, detail) = if highlight {
            let bg = if hovered {
                p.primary_hover
            } else {
                p.primary_bg
            };
            (bg, Color32::TRANSPARENT, p.primary_ink, p.primary_ink)
        } else {
            let bg = if hovered { p.surface_hover } else { p.input_bg };
            let text = if self.enabled || self.done {
                p.text_primary
            } else {
                p.text_muted
            };
            (bg, p.border, text, p.text_muted)
        };
        ui.painter().rect(
            rect,
            CornerRadius::same(8),
            bg,
            Stroke::new(1.0_f32, border),
            egui::StrokeKind::Inside,
        );

        let badge = pos2(rect.left() + 20.0, rect.center().y);
        if self.done {
            ui.painter().circle_filled(badge, 10.0, p.accent);
            paint_icon(
                ui.painter(),
                Rect::from_center_size(badge, Vec2::splat(12.0)),
                Icon::Check,
                p.accent_ink,
            );
        } else {
            ui.painter()
                .circle_stroke(badge, 10.0, Stroke::new(1.0_f32, title));
            let number =
                ui.painter()
                    .layout_no_wrap(self.number.to_string(), font_semibold(12.0), title);
            paint_left_center(ui, pos2(badge.x - number.size().x * 0.5, badge.y), number);
        }

        let left = rect.left() + 38.0;
        let width = rect.right() - 8.0 - left;
        let title = elided(ui, self.title, font_semibold(13.0), title, width);
        paint_left_center(ui, pos2(left, rect.top() + 17.0), title);
        let detail = elided(ui, self.detail, font_body(12.0), detail, width);
        paint_left_center(ui, pos2(left, rect.bottom() - 16.0), detail);
        finish_button(ui, response, rect, 8, self.enabled, self.title)
            .on_hover_text(self.detail)
    }
}

/// Whether Windows is set to show animations (Settings > Accessibility > Visual effects).
fn animations_enabled() -> bool {
    use windows::{
        Win32::UI::WindowsAndMessaging::{
            SPI_GETCLIENTAREAANIMATION, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, SystemParametersInfoW,
        },
        core::BOOL,
    };
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        let mut on = BOOL(1);
        let read = unsafe {
            SystemParametersInfoW(
                SPI_GETCLIENTAREAANIMATION,
                0,
                Some((&raw mut on).cast()),
                SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
            )
        };
        read.is_err() || on.as_bool()
    })
}

/// One line about work in progress, or its outcome. The moving parts are a few lines and one small
/// gradient, drawn only while `running`.
pub fn activity_line(
    ui: &mut egui::Ui,
    p: &Palette,
    running: bool,
    icon: Icon,
    color: Color32,
    text: &str,
    detail: &str,
) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 30.0), Sense::hover());
    let painter = ui.painter();
    let glyph = Rect::from_center_size(
        pos2(rect.left() + 9.0, rect.center().y - 2.0),
        Vec2::splat(15.0),
    );
    let moves = running && animations_enabled();
    let time = if moves { ui.input(|i| i.time) } else { 0.4 };
    if running {
        paint_sweep(painter, glyph, time, p);
        paint_glide(painter, rect, time, p);
    } else {
        paint_icon(painter, glyph, icon, color);
    }
    let detail = painter.layout_no_wrap(detail.to_owned(), font_body(12.0), p.text_muted);
    let left = rect.left() + 26.0;
    let detail_left = rect.right() - detail.size().x;
    let text = elided(ui, text, font_body(13.0), p.text_secondary, detail_left - 12.0 - left);
    paint_left_center(ui, pos2(left, glyph.center().y), text);
    paint_left_center(ui, pos2(detail_left, glyph.center().y), detail);
    // Without focus only the progress messages redraw it, about ten times per second.
    if moves && ui.is_rect_visible(rect) && ui.input(|i| i.focused) {
        ui.ctx().request_repaint_after(std::time::Duration::from_millis(16));
    }
}

/// Radar sweep: a ring with a bright head and a fading tail.
fn paint_sweep(painter: &egui::Painter, rect: Rect, time: f64, p: &Palette) {
    const SEGMENTS: usize = 18;
    let (center, radius) = (rect.center(), rect.width() * 0.5);
    painter.circle_stroke(center, radius, Stroke::new(1.5_f32, p.border));
    let head = ((time * 0.9).fract() as f32) * std::f32::consts::TAU;
    let at = |back: usize| {
        let angle = head - back as f32 * 0.17;
        pos2(center.x + radius * angle.cos(), center.y + radius * angle.sin())
    };
    for i in 0..SEGMENTS {
        let strength = 1.0 - i as f32 / SEGMENTS as f32;
        let stroke = Stroke::new(2.0_f32, p.accent.gamma_multiply(strength * strength));
        painter.line_segment([at(i), at(i + 1)], stroke);
    }
    painter.circle_filled(at(0), 1.9, p.accent);
}

/// Soft light gliding back and forth along the bottom of `rect`.
fn paint_glide(painter: &egui::Painter, rect: Rect, time: f64, p: &Palette) {
    let track = Rect::from_min_max(pos2(rect.left(), rect.bottom() - 2.0), rect.right_bottom());
    painter.rect_filled(track, CornerRadius::same(1), p.border);
    let half = track.width() * 0.16;
    let eased = 0.5 - 0.5 * ((time * 2.4).cos() as f32);
    let x = egui::lerp(track.left() - half * 0.5..=track.right() + half * 0.5, eased);
    let mut mesh = egui::Mesh::default();
    for (offset, color) in [(-half, Color32::TRANSPARENT), (0.0, p.accent), (half, Color32::TRANSPARENT)] {
        mesh.colored_vertex(pos2(x + offset, track.top()), color);
        mesh.colored_vertex(pos2(x + offset, track.bottom()), color);
    }
    for i in [0, 2] {
        mesh.add_triangle(i, i + 1, i + 2);
        mesh.add_triangle(i + 1, i + 3, i + 2);
    }
    painter.with_clip_rect(track.intersect(painter.clip_rect())).add(mesh);
}

/// Centered title and explanation for screens without content yet.
pub fn empty_state(ui: &mut egui::Ui, p: &Palette, icon: Icon, title: &str, detail: &str) {
    ui.add_space((ui.available_height() * 0.32).max(24.0));
    ui.vertical_centered(|ui| {
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(30.0), Sense::hover());
        paint_icon(ui.painter(), rect, icon, p.text_muted);
        ui.add_space(6.0);
        ui.label(
            RichText::new(title)
                .font(font_semibold(15.0))
                .color(p.text_primary),
        );
        if !detail.is_empty() {
            ui.set_max_width(460.0);
            ui.label(
                RichText::new(detail)
                    .font(font_body(13.0))
                    .color(p.text_secondary),
            );
        }
    });
}

/// Floating notification in the bottom-right corner. Returns `(undo_clicked, dismiss_clicked)`.
pub fn toast_overlay(ctx: &egui::Context, p: &Palette, toast: &ToastState) -> (bool, bool) {
    let mut undo = false;
    let mut dismiss = false;
    egui::Area::new(egui::Id::new("rastro-toast"))
        .anchor(Align2::RIGHT_BOTTOM, Vec2::new(-22.0, -44.0))
        .order(egui::Order::Foreground)
        .show(ctx, |ui| {
            egui::Frame::new()
                .fill(p.surface_raised)
                .stroke(Stroke::new(
                    1.0_f32,
                    if toast.is_error {
                        p.danger
                    } else {
                        p.border_strong
                    },
                ))
                .corner_radius(10)
                .shadow(egui::Shadow {
                    offset: [0, 4],
                    blur: 18,
                    spread: 0,
                    color: Color32::from_black_alpha(70),
                })
                .inner_margin(egui::Margin::symmetric(14, 10))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.set_min_height(32.0);
                        let (icon_rect, _) =
                            ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                        let (icon, color) = if toast.is_error {
                            (Icon::AlertTriangle, p.danger)
                        } else {
                            (Icon::Check, p.accent)
                        };
                        paint_icon(ui.painter(), icon_rect, icon, color);
                        let message = ui.painter().layout(
                            toast.message.clone(),
                            font_body(13.0),
                            p.text_primary,
                            380.0,
                        );
                        ui.label(message);
                        if let Some(undo_text) = &toast.undo_label {
                            ui.add_space(4.0);
                            undo = secondary_button(ui, p, Some(Icon::Undo), undo_text, true)
                                .clicked();
                        }
                        dismiss = icon_button(ui, p, Icon::Close, "Fechar", true).clicked();
                    });
                });
        });
    (undo, dismiss)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn middle_truncation_keeps_both_ends_and_never_exceeds_the_limit() {
        assert_eq!(truncate_middle("curto", 10), "curto");
        let text = r"C:\Usuários\Exemplo\AppData\Local\Programa\cache.bin";
        for limit in [0, 10, 11, 25, 40] {
            let cut = truncate_middle(text, limit);
            assert_eq!(cut.chars().count(), limit.max(10));
            assert!(cut.starts_with('C') && cut.contains('…') && cut.ends_with(".bin"));
        }
    }
}
