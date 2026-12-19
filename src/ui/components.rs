use crate::audit::RegistryEntry;
use crate::ui::{
    icons::{Icon, paint_icon},
    motion::{self, mix},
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

/// Light themes draw raised controls in white; dark ones in a lighter gray.
pub fn is_light(p: &Palette) -> bool {
    p.canvas.r() > 128
}

/// Card for a section of a screen: white (or graphite) on the canvas, hairline edge, faint shadow.
pub fn card(p: &Palette, margin: egui::Margin) -> egui::Frame {
    egui::Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(12))
        .shadow(p.card_shadow())
        .inner_margin(margin)
}

/// Color of the selected entry in the side bar, a step darker (or lighter) than the bar.
pub fn rail_selection(p: &Palette) -> Color32 {
    mix(p.rail, p.text_primary, 0.08)
}

pub const NAV_ITEM_HEIGHT: f32 = 36.0;

/// Entry of the side bar: a monochrome icon and the label. The selection behind it is painted by
/// the caller, so it can glide between entries.
pub fn nav_rail_item(
    ui: &mut egui::Ui,
    p: &Palette,
    icon: Icon,
    label: &str,
    badge_count: Option<usize>,
    active: bool,
) -> Response {
    let desired = Vec2::new(ui.available_width(), NAV_ITEM_HEIGHT);
    let (rect, response) = ui.allocate_exact_size(desired, Sense::click());

    let hover = motion::hover(ui.ctx(), response.id, response.hovered() && !active);
    if hover > 0.0 {
        ui.painter().rect_filled(
            rect,
            CornerRadius::same(8),
            mix(Color32::TRANSPARENT, p.surface_hover, hover),
        );
    }

    let text_color = if active {
        p.text_primary
    } else {
        mix(p.text_secondary, p.text_primary, hover)
    };
    let icon_rect =
        Rect::from_center_size(pos2(rect.left() + 19.0, rect.center().y), Vec2::splat(17.0));
    paint_icon(ui.painter(), icon_rect, icon, text_color);
    let font = if active {
        font_semibold(13.0)
    } else {
        font_body(13.0)
    };
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font, text_color);
    paint_left_center(ui, pos2(rect.left() + 38.0, rect.center().y), galley);

    if let Some(count) = badge_count.filter(|&count| count > 0) {
        let text = if count > 999 {
            "999+".into()
        } else {
            count.to_string()
        };
        let color = if active { p.text_secondary } else { p.text_muted };
        let galley = ui.painter().layout_no_wrap(text, font_body(12.0), color);
        let x = rect.right() - 10.0 - galley.size().x;
        paint_left_center(ui, pos2(x, rect.center().y), galley);
    }

    focus_ring(ui, &response, rect, 8);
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

/// Chevron for collapsible sections that turns from › to ⌄ as the section opens, like the
/// disclosure arrows of macOS. Pass it to `CollapsingHeader::icon`.
pub fn disclosure_icon(ui: &mut egui::Ui, openness: f32, response: &Response) {
    let color = ui
        .visuals()
        .override_text_color
        .unwrap_or_else(|| ui.visuals().text_color())
        .gamma_multiply(if response.hovered() { 0.85 } else { 0.55 });
    let center = response.rect.center();
    let size = 4.0;
    let (sin, cos) = (openness * std::f32::consts::FRAC_PI_2).sin_cos();
    let turn = |x: f32, y: f32| center + Vec2::new(x * cos - y * sin, x * sin + y * cos) * size;
    let points = vec![turn(-0.5, -1.0), turn(0.5, 0.0), turn(-0.5, 1.0)];
    ui.painter()
        .add(egui::Shape::line(points, Stroke::new(1.5_f32, color)));
}

/// Text in the accent color that acts like a link, for secondary actions such as "show all".
pub fn link_button(ui: &mut egui::Ui, p: &Palette, label: &str) -> Response {
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font_semibold(12.5), p.accent);
    let (rect, response) =
        ui.allocate_exact_size(Vec2::new(galley.size().x + 4.0, 24.0), Sense::click());
    let hover = motion::hover(ui.ctx(), response.id, response.hovered());
    let galley = if hover > 0.0 {
        ui.painter().layout_no_wrap(
            label.to_owned(),
            font_semibold(12.5),
            mix(p.accent, p.text_primary, 0.35 * hover),
        )
    } else {
        galley
    };
    paint_left_center(ui, pos2(rect.left() + 2.0, rect.center().y), galley);
    finish_button(ui, response, rect, 5, true, label)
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

    let bg = if enabled {
        let hover = motion::hover(ui.ctx(), response.id, response.hovered());
        let press = motion::toggle(
            ui.ctx(),
            response.id.with("press"),
            response.is_pointer_button_down_on(),
            0.08,
        );
        mix(mix(colors.idle, colors.hover, hover), colors.text, press * 0.1)
    } else {
        colors.idle.linear_multiply(0.55)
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
    let t = motion::hover(ui.ctx(), item.id, item.hovered());
    if t > 0.0 {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(7), mix(Color32::TRANSPARENT, hover, t));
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
    let hover = motion::hover(ui.ctx(), response.id, enabled && response.hovered());
    if hover > 0.0 {
        ui.painter().rect_filled(
            rect,
            CornerRadius::same(7),
            mix(Color32::TRANSPARENT, p.surface_hover, hover),
        );
    }
    let fg = if enabled {
        mix(p.text_secondary, p.text_primary, hover)
    } else {
        p.text_muted.linear_multiply(0.5)
    };
    let icon_rect = Rect::from_center_size(rect.center(), Vec2::splat(16.0));
    paint_icon(ui.painter(), icon_rect, icon, fg);
    finish_button(ui, response, rect, 7, enabled, tooltip).on_hover_text(tooltip)
}

/// Checkbox square; the fill and the check fade in.
pub fn paint_checkbox(
    ui: &egui::Ui,
    p: &Palette,
    id: egui::Id,
    rect: Rect,
    checked: bool,
    hovered: bool,
) {
    let id = id.with("checkbox");
    let on = motion::toggle(ui.ctx(), id, checked, motion::FAST);
    let idle_border = if hovered { p.text_muted } else { p.border_strong };
    let idle_bg = if hovered { p.surface_hover } else { p.input_bg };
    ui.painter().rect(
        rect,
        CornerRadius::same(5),
        mix(idle_bg, p.primary_bg, on),
        Stroke::new(1.0_f32, mix(idle_border, p.primary_bg, on)),
        egui::StrokeKind::Inside,
    );
    if on > 0.0 {
        paint_icon(
            ui.painter(),
            rect.shrink(3.0 + 2.0 * (1.0 - on)),
            Icon::Check,
            p.primary_ink.gamma_multiply(on),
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
    paint_checkbox(ui, p, response.id, box_rect, *checked, response.hovered());
    paint_left_center(ui, pos2(rect.left() + 24.0, rect.center().y), galley);
    focus_ring(ui, &response, rect, 5);
    response.widget_info(|| WidgetInfo::selected(WidgetType::Checkbox, true, *checked, label));
    response.on_hover_cursor(CursorIcon::PointingHand)
}

/// Switch in the style of macOS: a white knob that glides over a track that fills with color.
pub fn toggle_switch(
    ui: &mut egui::Ui,
    p: &Palette,
    checked: bool,
    active_fill: Color32,
    label: &str,
) -> Response {
    const KNOB: f32 = 9.0;
    const INSET: f32 = 3.0;
    let (slot, response) = ui.allocate_exact_size(Vec2::new(40.0, 24.0), Sense::click());
    // Whole physical pixels for the track, so the knob's center is exactly its center.
    let ppp = ui.ctx().pixels_per_point();
    let snap = |v: f32| (v * ppp).round() / ppp;
    let rect = Rect::from_min_size(pos2(snap(slot.min.x), snap(slot.min.y)), slot.size());
    let on = motion::toggle(ui.ctx(), response.id.with("switch"), checked, motion::MEDIUM);
    let hover = motion::hover(ui.ctx(), response.id, response.hovered());
    let track_off = mix(p.surface, p.text_primary, 0.14 + 0.05 * hover);
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(12), mix(track_off, active_fill, on));
    let travel = rect.width() - 2.0 * (KNOB + INSET);
    let knob = pos2(rect.left() + KNOB + INSET + travel * on, rect.center().y);
    // An even halo, not one offset downward: that reads as a knob sitting too high.
    painter.circle_filled(knob, KNOB + 1.0, Color32::from_black_alpha(22));
    painter.circle_filled(knob, KNOB, Color32::WHITE);
    focus_ring(ui, &response, rect, 12);
    response.widget_info(|| WidgetInfo::selected(WidgetType::Checkbox, true, checked, label));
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

        // Rows of a scrolled list trade places, so only hover animates; a fading selection
        // would flicker while scrolling.
        let hover = motion::hover(ui.ctx(), response.id, response.hovered());
        let bg = if self.active {
            p.surface_active
        } else {
            mix(Color32::TRANSPARENT, p.surface_hover, hover)
        };
        if bg.a() > 0 {
            ui.painter().rect_filled(rect, CornerRadius::same(9), bg);
        }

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
            // Keyed by the row's content, not its slot, so a checked box does not replay its
            // animation each time scrolling moves the row to another slot.
            let check_id = egui::Id::new(("list-row-check", self.title, &self.meta));
            paint_checkbox(ui, p, check_id, box_rect, checked, hit_response.hovered());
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

    let (outer, outer_response) =
        ui.allocate_exact_size(Vec2::new(width, SEGMENT_HEIGHT + PAD * 2.0), Sense::hover());
    // Track and a raised thumb that glides to the chosen segment, as in macOS.
    let track = mix(p.surface, p.text_primary, 0.07);
    ui.painter()
        .rect_filled(outer, CornerRadius::same(9), track);

    let base_id = outer_response.id.with("segmented-tabs");
    let mut segments = Vec::with_capacity(measured.len());
    let mut x = outer.left() + PAD;
    for (.., galley) in &measured {
        let segment_width = galley.size().x + 22.0;
        segments.push(Rect::from_min_size(
            pos2(x, outer.top() + PAD),
            Vec2::new(segment_width, SEGMENT_HEIGHT),
        ));
        x += segment_width + GAP;
    }
    if let Some(target) = measured
        .iter()
        .position(|(_, _, active, _)| *active)
        .map(|idx| segments[idx])
    {
        // Offsets from the track, so moving the whole control (a resize) does not animate.
        let ctx = ui.ctx();
        let left = motion::glide(ctx, base_id.with("x"), target.left() - outer.left(), motion::MEDIUM);
        let w = motion::glide(ctx, base_id.with("w"), target.width(), motion::MEDIUM);
        let thumb = Rect::from_min_size(pos2(outer.left() + left, target.top()), Vec2::new(w, target.height()));
        let fill = if is_light(p) {
            p.surface_raised
        } else {
            mix(track, p.text_primary, 0.16)
        };
        ui.painter().rect_filled(
            thumb.translate(Vec2::new(0.0, 0.6)).expand(0.4),
            CornerRadius::same(7),
            Color32::from_black_alpha(if is_light(p) { 22 } else { 60 }),
        );
        ui.painter().rect_filled(thumb, CornerRadius::same(7), fill);
    }

    for (idx, ((value, label, active, galley), segment)) in
        measured.into_iter().zip(segments).enumerate()
    {
        let response = ui.interact(segment, base_id.with(idx), Sense::click());
        let galley = if active {
            galley
        } else {
            let hover = motion::hover(ui.ctx(), response.id, response.hovered());
            ui.painter().layout_no_wrap(
                label.to_owned(),
                font_semibold(13.0),
                mix(p.text_secondary, p.text_primary, hover),
            )
        };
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

    let hover = motion::hover(ui.ctx(), response.id, response.hovered() && !active);
    let (bg, border) = if active {
        (p.surface_active, p.border_strong)
    } else {
        (mix(Color32::TRANSPARENT, p.surface_hover, hover), p.border)
    };
    ui.painter().rect(
        rect,
        CornerRadius::same(13),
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
    ui.painter().rect_filled(rect, CornerRadius::same(11), bg);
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
    let focus = motion::toggle(ui.ctx(), id.with("focus"), focused, motion::FAST);
    let stroke = Stroke::new(1.0 + 0.5 * focus, mix(p.border_strong, p.accent, focus));
    let shown = egui::Frame::new()
        .fill(p.input_bg)
        .stroke(stroke)
        .corner_radius(9)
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
        });
    if focus > 0.0 {
        // Soft halo around the focused field, like the macOS focus ring.
        ui.painter().rect_stroke(
            shown.response.rect.expand(1.5),
            CornerRadius::same(11),
            Stroke::new(3.0_f32, p.accent.gamma_multiply(0.22 * focus)),
            egui::StrokeKind::Outside,
        );
    }
    shown.inner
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
    ui.painter().add(p.card_shadow().as_shape(rect, CornerRadius::same(12)));
    ui.painter().rect(
        rect,
        CornerRadius::same(12),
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
        let tooltip = if entry.state.is_empty() {
            format!(
                "{}\n{} · {}",
                text,
                if entry.confirmed { "Confirmada" } else { "Revisar" },
                entry.reason
            )
        } else {
            format!(
                "{}\n{} ({}) · {}",
                text,
                if entry.confirmed { "Confirmada" } else { "Revisar" },
                entry.state,
                entry.reason
            )
        };
        hrow(ui, 28.0, |ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add_space(8.0);
                if icon_button(ui, p, Icon::Copy, "Copiar a chave", true).clicked() {
                    ui.ctx().copy_text(entry.path.clone());
                    copied = true;
                }
                let (badge_label, fg, bg) = if entry.confirmed {
                    ("Confirmada", p.accent, p.accent_soft)
                } else {
                    ("Revisar", p.warn, p.warn_soft)
                };
                semantic_badge(ui, None, badge_label, fg, bg).on_hover_text(&entry.reason);
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    let text_color = if entry.confirmed {
                        p.text_primary
                    } else {
                        p.text_secondary
                    };
                    let galley = elided_path(
                        ui,
                        &text,
                        font_mono(12.0),
                        text_color,
                        ui.available_width(),
                    );
                    ui.label(galley).on_hover_text(&tooltip);
                });
            });
        });
    });
    copied
}

/// One line about work in progress, or its outcome. While `running` it shows a small spinner and,
/// under the text, a slim progress bar whose segment slides back and forth, as macOS does for work
/// of unknown length. Both are drawn only while something runs.
pub fn activity_line(
    ui: &mut egui::Ui,
    p: &Palette,
    running: bool,
    icon: Icon,
    color: Color32,
    text: &str,
    detail: &str,
) {
    let height = if running { 40.0 } else { 30.0 };
    let (rect, _) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), height), Sense::hover());
    let painter = ui.painter();
    let line_y = rect.top() + 14.0;
    let glyph = Rect::from_center_size(pos2(rect.left() + 9.0, line_y), Vec2::splat(15.0));
    let moves = running && motion::enabled();
    let time = if moves { ui.input(|i| i.time) } else { 0.4 };
    if running {
        paint_spinner(painter, glyph.shrink(1.0), time, p.text_secondary);
    } else {
        paint_icon(painter, glyph, icon, color);
    }
    let detail = painter.layout_no_wrap(detail.to_owned(), font_body(12.0), p.text_muted);
    let left = rect.left() + 26.0;
    let detail_left = rect.right() - detail.size().x;
    let text = elided(ui, text, font_body(13.0), p.text_secondary, detail_left - 12.0 - left);
    paint_left_center(ui, pos2(left, line_y), text);
    paint_left_center(ui, pos2(detail_left, line_y), detail);
    if running {
        let track = Rect::from_min_max(
            pos2(left, rect.bottom() - 9.0),
            pos2(rect.right(), rect.bottom() - 6.0),
        );
        paint_progress_track(painter, track, time, p);
    }
    // Without focus only the progress messages redraw it, about ten times per second.
    if moves && ui.is_rect_visible(rect) && ui.input(|i| i.focused) {
        ui.ctx().request_repaint_after(std::time::Duration::from_millis(16));
    }
}

/// Arc that spins and breathes, like the macOS activity indicator reduced to one stroke.
fn paint_spinner(painter: &egui::Painter, rect: Rect, time: f64, color: Color32) {
    const STEPS: usize = 24;
    let (center, radius) = (rect.center(), rect.width() * 0.5);
    painter.circle_stroke(center, radius, Stroke::new(1.6_f32, color.gamma_multiply(0.18)));
    let start = (time * 1.4).fract() as f32 * std::f32::consts::TAU;
    let sweep = 1.2 + 0.9 * ((time * 2.0).sin() as f32 + 1.0) * 0.5;
    let points = (0..=STEPS)
        .map(|i| {
            let angle = start + sweep * i as f32 / STEPS as f32;
            pos2(center.x + radius * angle.cos(), center.y + radius * angle.sin())
        })
        .collect();
    painter.add(egui::Shape::line(points, Stroke::new(1.6_f32, color)));
}

/// Slim rounded track with a segment that eases from one end to the other.
fn paint_progress_track(painter: &egui::Painter, track: Rect, time: f64, p: &Palette) {
    let radius = CornerRadius::same(2);
    painter.rect_filled(track, radius, p.text_primary.gamma_multiply(0.08));
    let width = (track.width() * 0.28).max(24.0);
    let phase = (time * 0.55).fract() as f32;
    // Out and back, slowing at each end.
    let t = if phase < 0.5 { phase * 2.0 } else { 2.0 - phase * 2.0 };
    let eased = t * t * (3.0 - 2.0 * t);
    let x = egui::lerp(track.left()..=track.right() - width, eased);
    painter.rect_filled(
        Rect::from_min_size(pos2(x, track.top()), Vec2::new(width, track.height())),
        radius,
        p.accent,
    );
}

/// Centered title and explanation for screens without content yet.
pub fn empty_state(ui: &mut egui::Ui, p: &Palette, icon: Icon, title: &str, detail: &str) {
    ui.add_space((ui.available_height() * 0.3).max(24.0));
    ui.vertical_centered(|ui| {
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(56.0), Sense::hover());
        ui.painter()
            .circle_filled(rect.center(), 28.0, mix(p.canvas, p.text_primary, 0.06));
        paint_icon(
            ui.painter(),
            Rect::from_center_size(rect.center(), Vec2::splat(26.0)),
            icon,
            p.text_secondary,
        );
        ui.add_space(10.0);
        ui.label(
            RichText::new(title)
                .font(font_semibold(15.0))
                .color(p.text_primary),
        );
        if !detail.is_empty() {
            ui.add_space(2.0);
            // A narrow centered column: a long explanation reads as a short paragraph instead of
            // one line across the whole window.
            let width = ui.available_width().min(480.0);
            ui.allocate_ui_with_layout(
                Vec2::new(width, 0.0),
                egui::Layout::top_down(egui::Align::Center),
                |ui| {
                    ui.set_width(width);
                    ui.add(
                        egui::Label::new(
                            RichText::new(detail)
                                .font(font_body(13.0))
                                .color(p.text_secondary),
                        )
                        .wrap(),
                    );
                },
            );
        }
    });
}

/// Floating notification in the bottom-right corner. Returns `(undo_clicked, dismiss_clicked)`.
pub fn toast_overlay(ctx: &egui::Context, p: &Palette, toast: &ToastState) -> (bool, bool) {
    let mut undo = false;
    let mut dismiss = false;
    // Each new message rises into place and fades in.
    let shown = motion::appear(
        ctx,
        egui::Id::new(("toast", &toast.message, toast.expires_at)),
        motion::APPEAR,
    );
    egui::Area::new(egui::Id::new("rastro-toast"))
        .anchor(Align2::RIGHT_BOTTOM, Vec2::new(-22.0, -44.0 + 16.0 * (1.0 - shown)))
        .order(egui::Order::Foreground)
        .show(ctx, |ui| {
            ui.multiply_opacity(shown);
            egui::Frame::new()
                .fill(p.surface_raised)
                .stroke(Stroke::new(
                    1.0_f32,
                    if toast.is_error { p.danger } else { p.border },
                ))
                .corner_radius(14)
                .shadow(p.float_shadow())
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
