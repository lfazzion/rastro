use eframe::{
    egui::{self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, Shadow, Stroke, TextStyle, Vec2},
    epaint::text::{FontInsert, FontPriority, InsertFontFamily},
};
use std::{path::PathBuf, sync::Arc};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ThemeMode {
    Dark,
    Light,
}

#[derive(Clone, Copy, Debug)]
pub struct Palette {
    pub canvas: Color32,
    pub rail: Color32,
    pub surface: Color32,
    pub surface_hover: Color32,
    pub surface_active: Color32,
    pub surface_raised: Color32,
    pub input_bg: Color32,
    pub border: Color32,
    pub border_strong: Color32,
    pub divider: Color32,
    pub text_primary: Color32,
    pub text_secondary: Color32,
    pub text_muted: Color32,
    pub primary_bg: Color32,
    pub primary_hover: Color32,
    pub primary_ink: Color32,
    pub accent: Color32,
    pub accent_soft: Color32,
    pub warn: Color32,
    pub warn_soft: Color32,
    pub danger: Color32,
    pub danger_solid: Color32,
    pub danger_solid_hover: Color32,
    pub danger_soft: Color32,
    pub info: Color32,
    pub info_soft: Color32,
    pub backdrop: Color32,
    pub shadow: Color32,
    /// Track of a switch that is on, and of one that turns on something risky. Brighter than
    /// the text colors: a white knob sits on them, as on macOS.
    pub switch_on: Color32,
    pub switch_danger: Color32,
}

impl Palette {
    pub fn for_mode(mode: ThemeMode) -> Self {
        match mode {
            ThemeMode::Dark => Self::dark(),
            ThemeMode::Light => Self::light(),
        }
    }

    /// Graphite neutrals in the spirit of macOS dark mode: surfaces get lighter as they come
    /// forward, edges are hairlines and color is kept for meaning.
    pub fn dark() -> Self {
        Self {
            canvas: Color32::from_rgb(23, 23, 25),
            rail: Color32::from_rgb(29, 29, 32),
            surface: Color32::from_rgb(33, 33, 36),
            surface_hover: Color32::from_rgb(43, 43, 47),
            surface_active: Color32::from_rgb(48, 48, 52),
            surface_raised: Color32::from_rgb(38, 38, 41),
            input_bg: Color32::from_rgb(28, 28, 31),
            border: Color32::from_rgb(52, 52, 57),
            border_strong: Color32::from_rgb(118, 118, 126),
            divider: Color32::from_rgb(42, 42, 46),
            text_primary: Color32::from_rgb(245, 245, 247),
            text_secondary: Color32::from_rgb(196, 196, 204),
            text_muted: Color32::from_rgb(166, 166, 174),
            primary_bg: Color32::from_rgb(242, 242, 245),
            primary_hover: Color32::from_rgb(255, 255, 255),
            primary_ink: Color32::from_rgb(23, 23, 25),
            accent: Color32::from_rgb(45, 212, 161),
            accent_soft: Color32::from_rgba_unmultiplied(45, 212, 161, 22),
            warn: Color32::from_rgb(240, 178, 72),
            warn_soft: Color32::from_rgba_unmultiplied(240, 178, 72, 22),
            danger: Color32::from_rgb(248, 122, 132),
            danger_solid: Color32::from_rgb(196, 43, 60),
            danger_solid_hover: Color32::from_rgb(176, 34, 50),
            danger_soft: Color32::from_rgba_unmultiplied(240, 102, 114, 20),
            info: Color32::from_rgb(138, 160, 252),
            info_soft: Color32::from_rgba_unmultiplied(138, 160, 252, 20),
            backdrop: Color32::from_rgba_unmultiplied(0, 0, 0, 140),
            shadow: Color32::from_black_alpha(96),
            switch_on: Color32::from_rgb(30, 166, 118),
            switch_danger: Color32::from_rgb(222, 56, 48),
        }
    }

    /// Soft grays in the spirit of macOS light mode: white cards on a light gray canvas.
    pub fn light() -> Self {
        Self {
            canvas: Color32::from_rgb(245, 245, 247),
            rail: Color32::from_rgb(236, 236, 240),
            surface: Color32::from_rgb(255, 255, 255),
            surface_hover: Color32::from_rgb(237, 237, 241),
            surface_active: Color32::from_rgb(228, 228, 233),
            surface_raised: Color32::from_rgb(255, 255, 255),
            input_bg: Color32::from_rgb(255, 255, 255),
            border: Color32::from_rgb(224, 224, 229),
            border_strong: Color32::from_rgb(138, 138, 145),
            divider: Color32::from_rgb(232, 232, 236),
            text_primary: Color32::from_rgb(29, 29, 31),
            text_secondary: Color32::from_rgb(66, 66, 72),
            text_muted: Color32::from_rgb(99, 99, 106),
            primary_bg: Color32::from_rgb(29, 29, 31),
            primary_hover: Color32::from_rgb(60, 60, 66),
            primary_ink: Color32::from_rgb(255, 255, 255),
            accent: Color32::from_rgb(8, 110, 80),
            accent_soft: Color32::from_rgba_unmultiplied(13, 148, 108, 18),
            warn: Color32::from_rgb(138, 76, 4),
            warn_soft: Color32::from_rgba_unmultiplied(217, 119, 6, 20),
            danger: Color32::from_rgb(178, 24, 46),
            danger_solid: Color32::from_rgb(196, 32, 54),
            danger_solid_hover: Color32::from_rgb(170, 24, 44),
            danger_soft: Color32::from_rgba_unmultiplied(214, 40, 62, 16),
            info: Color32::from_rgb(64, 71, 200),
            info_soft: Color32::from_rgba_unmultiplied(79, 86, 224, 18),
            backdrop: Color32::from_rgba_unmultiplied(18, 18, 24, 72),
            shadow: Color32::from_black_alpha(26),
            switch_on: Color32::from_rgb(30, 184, 132),
            switch_danger: Color32::from_rgb(255, 59, 48),
        }
    }

    /// Shadow under cards: barely there, it only lifts them off the canvas.
    pub fn card_shadow(&self) -> Shadow {
        Shadow {
            offset: [0, 1],
            blur: 4,
            spread: 0,
            color: self.shadow.gamma_multiply(0.6),
        }
    }

    /// Shadow under dialogs, menus and notifications.
    pub fn float_shadow(&self) -> Shadow {
        Shadow {
            offset: [0, 10],
            blur: 36,
            spread: 0,
            color: self.shadow,
        }
    }
}

pub fn font_body(size: f32) -> FontId {
    FontId::proportional(size)
}

pub fn font_semibold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("semibold".into()))
}

pub fn font_mono(size: f32) -> FontId {
    FontId::monospace(size)
}

fn fonts_dir() -> PathBuf {
    std::env::var_os("WINDIR")
        .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from)
        .join("Fonts")
}

/// How far Segoe UI is raised. It leaves more room above the letters than below them, so text
/// centered by its box would look low beside icons and inside buttons.
pub const TEXT_RAISE: f32 = 1.0;

fn segoe(bytes: Vec<u8>) -> Arc<FontData> {
    let mut font = FontData::from_owned(bytes);
    font.tweak.y_offset = -TEXT_RAISE;
    font.into()
}

fn load_first_font(
    fonts_dir: &std::path::Path,
    candidates: &[(&str, &str, bool)],
) -> Option<(String, Arc<FontData>)> {
    for &(file, key, raise_segoe) in candidates {
        if let Ok(bytes) = std::fs::read(fonts_dir.join(file)) {
            let data = if raise_segoe {
                segoe(bytes)
            } else {
                FontData::from_owned(bytes).into()
            };
            return Some((key.to_owned(), data));
        }
    }
    None
}

/// Last resort for a Windows without its usual fonts: egui cannot start without any.
fn any_font(fonts_dir: &std::path::Path) -> Option<(String, Arc<FontData>)> {
    let found = std::fs::read_dir(fonts_dir).ok()?.flatten().find_map(|entry| {
        let path = entry.path();
        let usable = path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("ttf"));
        usable.then(|| std::fs::read(path).ok()).flatten()
    })?;
    Some(("any_regular".into(), FontData::from_owned(found).into()))
}

/// Loads native Windows Segoe UI, Segoe UI Semibold, and Consolas directly from `%WINDIR%\Fonts`
/// with resilient Windows system font fallbacks (no bundled `default_fonts` bloat in the binary).
pub fn configure_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let fonts_dir = fonts_dir();

    let mut prop_stack = Vec::new();
    if let Some((key, data)) = load_first_font(
        &fonts_dir,
        &[
            ("segoeui.ttf", "segoe_regular", true),
            ("arial.ttf", "arial_regular", false),
            ("tahoma.ttf", "tahoma_regular", false),
            ("verdana.ttf", "verdana_regular", false),
            ("calibri.ttf", "calibri_regular", false),
        ],
    )
    .or_else(|| any_font(&fonts_dir))
    {
        fonts.font_data.insert(key.clone(), data);
        prop_stack.push(key);
    }
    if let Some(existing) = fonts.families.get_mut(&FontFamily::Proportional) {
        for name in prop_stack.iter().rev() {
            if !existing.contains(name) {
                existing.insert(0, name.clone());
            }
        }
    } else {
        fonts
            .families
            .insert(FontFamily::Proportional, prop_stack.clone());
    }

    let mut semibold_stack = Vec::new();
    if let Some((key, data)) = load_first_font(
        &fonts_dir,
        &[
            ("seguisb.ttf", "segoe_semibold", true),
            ("segoeuib.ttf", "segoe_bold", true),
            ("arialbd.ttf", "arial_bold", false),
            ("tahomabd.ttf", "tahoma_bold", false),
        ],
    ) {
        fonts.font_data.insert(key.clone(), data);
        semibold_stack.push(key);
    }
    if let Some(default_prop) = fonts.families.get(&FontFamily::Proportional) {
        for name in default_prop {
            if !semibold_stack.contains(name) {
                semibold_stack.push(name.clone());
            }
        }
    }
    fonts
        .families
        .insert(FontFamily::Name("semibold".into()), semibold_stack);

    let mut mono_stack = Vec::new();
    if let Some((key, data)) = load_first_font(
        &fonts_dir,
        &[
            ("consola.ttf", "consolas", false),
            ("lucon.ttf", "lucida_console", false),
            ("cour.ttf", "courier_new", false),
        ],
    ) {
        fonts.font_data.insert(key.clone(), data);
        mono_stack.push(key);
    }
    if let Some(default_prop) = fonts.families.get(&FontFamily::Proportional) {
        for name in default_prop {
            if !mono_stack.contains(name) {
                mono_stack.push(name.clone());
            }
        }
    }
    if let Some(existing) = fonts.families.get_mut(&FontFamily::Monospace) {
        for name in mono_stack.iter().rev() {
            if !existing.contains(name) {
                existing.insert(0, name.clone());
            }
        }
    } else {
        fonts.families.insert(FontFamily::Monospace, mono_stack);
    }

    ctx.set_fonts(fonts);
}

/// Segoe UI has no East Asian characters. These large system fonts are loaded only when a name
/// on screen needs them.
#[derive(Default)]
pub struct EastAsianFonts {
    ideographs: bool,
    hangul: bool,
}

impl EastAsianFonts {
    pub fn ensure<'a>(&mut self, ctx: &egui::Context, texts: impl Iterator<Item = &'a str>) {
        for text in texts {
            for c in text.chars().filter(|c| !c.is_ascii()) {
                let (loaded, file) = match c {
                    '\u{3040}'..='\u{30FF}' | '\u{3400}'..='\u{9FFF}' | '\u{FF00}'..='\u{FFEF}' => {
                        (&mut self.ideographs, "msyh.ttc")
                    }
                    '\u{1100}'..='\u{11FF}' | '\u{AC00}'..='\u{D7AF}' => {
                        (&mut self.hangul, "malgun.ttf")
                    }
                    _ => continue,
                };
                if !std::mem::replace(loaded, true)
                    && let Ok(bytes) = std::fs::read(fonts_dir().join(file))
                {
                    let families = [
                        FontFamily::Proportional,
                        FontFamily::Monospace,
                        FontFamily::Name("semibold".into()),
                    ];
                    ctx.add_font(FontInsert::new(
                        file,
                        FontData::from_owned(bytes),
                        families
                            .into_iter()
                            .map(|family| InsertFontFamily {
                                family,
                                priority: FontPriority::Lowest,
                            })
                            .collect(),
                    ));
                }
            }
        }
    }
}

pub fn apply_theme(ctx: &egui::Context, mode: ThemeMode) -> Palette {
    let p = Palette::for_mode(mode);

    let mut visuals = match mode {
        ThemeMode::Dark => egui::Visuals::dark(),
        ThemeMode::Light => egui::Visuals::light(),
    };

    visuals.panel_fill = p.canvas;
    visuals.window_fill = p.surface_raised;
    visuals.faint_bg_color = p.surface;
    visuals.extreme_bg_color = p.input_bg;
    visuals.override_text_color = Some(p.text_primary);
    visuals.hyperlink_color = p.accent;
    visuals.warn_fg_color = p.warn;
    visuals.error_fg_color = p.danger;

    visuals.window_corner_radius = CornerRadius::same(16);
    visuals.window_stroke = Stroke::new(1.0_f32, p.border);
    visuals.menu_corner_radius = CornerRadius::same(12);
    visuals.window_shadow = p.float_shadow();
    visuals.popup_shadow = Shadow {
        offset: [0, 6],
        blur: 22,
        spread: 0,
        color: p.shadow,
    };

    visuals.selection.bg_fill = p.accent_soft;
    visuals.selection.stroke = Stroke::new(1.0_f32, p.accent);

    visuals.widgets.noninteractive.bg_fill = p.surface;
    visuals.widgets.noninteractive.weak_bg_fill = p.surface;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text_secondary);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(8);

    visuals.widgets.inactive.bg_fill = p.surface;
    visuals.widgets.inactive.weak_bg_fill = p.surface;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.border);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(8);

    visuals.widgets.hovered.bg_fill = p.surface_hover;
    visuals.widgets.hovered.weak_bg_fill = p.surface_hover;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.border_strong);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(8);
    visuals.widgets.hovered.expansion = 0.0;

    visuals.widgets.active.bg_fill = p.surface_active;
    visuals.widgets.active.weak_bg_fill = p.surface_active;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, p.accent);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
    visuals.widgets.active.corner_radius = CornerRadius::same(8);
    visuals.widgets.active.expansion = 0.0;

    visuals.widgets.open.bg_fill = p.surface_hover;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0_f32, p.border_strong);
    visuals.widgets.open.corner_radius = CornerRadius::same(8);

    let mut style = (*ctx.style()).clone();
    style.visuals = visuals;
    style.spacing.item_spacing = Vec2::new(8.0, 8.0);
    style.spacing.button_padding = Vec2::new(12.0, 7.0);
    style.spacing.window_margin = Margin::same(20);
    style.spacing.scroll.bar_width = 6.0;
    style.spacing.scroll.bar_inner_margin = 4.0;
    style.spacing.scroll.floating = true;
    // Keeps the bar beside the content instead of over it.
    style.spacing.scroll.floating_allocated_width = 10.0;
    style.interaction.tooltip_delay = 0.35;
    // Fades of menus, dialogs and tooltips; none when Windows is set to show no animations.
    style.animation_time = if crate::ui::motion::enabled() { 0.16 } else { 0.0 };

    style
        .text_styles
        .insert(TextStyle::Heading, font_semibold(20.0));
    style.text_styles.insert(TextStyle::Body, font_body(13.5));
    style
        .text_styles
        .insert(TextStyle::Button, font_semibold(13.0));
    style.text_styles.insert(TextStyle::Small, font_body(11.5));
    style
        .text_styles
        .insert(TextStyle::Monospace, font_mono(12.0));

    // egui keeps one style per theme and picks the one that matches Windows. Menus and popups
    // draw with that style, so with Windows light and Rastro dark they came out light with
    // light text. Both slots get this style, and egui follows Rastro's choice, not Windows'.
    let style = std::sync::Arc::new(style);
    ctx.set_style_of(egui::Theme::Dark, style.clone());
    ctx.set_style_of(egui::Theme::Light, style);
    ctx.set_theme(match mode {
        ThemeMode::Dark => egui::Theme::Dark,
        ThemeMode::Light => egui::Theme::Light,
    });

    let sys_theme = match mode {
        ThemeMode::Dark => egui::SystemTheme::Dark,
        ThemeMode::Light => egui::SystemTheme::Light,
    };
    ctx.send_viewport_cmd(egui::ViewportCommand::SetTheme(sys_theme));

    p
}

#[cfg(test)]
mod tests {
    use super::*;

    fn luminance(c: Color32) -> f32 {
        let channel = |v: u8| {
            let v = f32::from(v) / 255.0;
            if v <= 0.04045 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * channel(c.r()) + 0.7152 * channel(c.g()) + 0.0722 * channel(c.b())
    }

    fn contrast(a: Color32, b: Color32) -> f32 {
        let (a, b) = (luminance(a), luminance(b));
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }

    /// WCAG 2.2 AA: 4.5:1 for text, 3:1 for the outline of controls.
    #[test]
    fn both_themes_meet_wcag_aa_contrast() {
        for mode in [ThemeMode::Dark, ThemeMode::Light] {
            let p = Palette::for_mode(mode);
            let surfaces = [
                p.canvas,
                p.rail,
                p.surface,
                p.surface_raised,
                p.surface_hover,
                p.surface_active,
                p.input_bg,
            ];
            for bg in surfaces {
                for (name, fg) in [
                    ("text_primary", p.text_primary),
                    ("text_secondary", p.text_secondary),
                    ("text_muted", p.text_muted),
                ] {
                    let ratio = contrast(fg, bg);
                    assert!(ratio >= 4.5, "{mode:?} {name} on {bg:?}: {ratio:.2}");
                }
            }
            for bg in [p.canvas, p.surface, p.surface_raised, p.surface_active] {
                for soft in [
                    (p.accent, p.accent_soft),
                    (p.warn, p.warn_soft),
                    (p.danger, p.danger_soft),
                    (p.info, p.info_soft),
                ] {
                    let ratio = contrast(soft.0, bg.blend(soft.1));
                    assert!(ratio >= 4.5, "{mode:?} {soft:?} on {bg:?}: {ratio:.2}");
                }
            }
            for bg in [p.canvas, p.surface, p.input_bg] {
                let ratio = contrast(p.border_strong, bg);
                assert!(ratio >= 3.0, "{mode:?} border on {bg:?}: {ratio:.2}");
            }
            for (fg, bg) in [
                (p.primary_ink, p.primary_bg),
                (p.primary_ink, p.primary_hover),
                (Color32::WHITE, p.danger_solid),
                (Color32::WHITE, p.danger_solid_hover),
            ] {
                let ratio = contrast(fg, bg);
                assert!(ratio >= 4.5, "{mode:?} {fg:?} on {bg:?}: {ratio:.2}");
            }
        }
    }

    /// Menus and popups take egui's style for its current theme. With Windows light and Rastro
    /// dark they came out with egui's default light fill under Rastro's light text.
    #[test]
    fn menus_use_the_chosen_theme_whatever_the_windows_theme() {
        for mode in [ThemeMode::Dark, ThemeMode::Light] {
            let ctx = egui::Context::default();
            let p = apply_theme(&ctx, mode);
            for windows in [egui::Theme::Dark, egui::Theme::Light] {
                let style = ctx.options(|o| match windows {
                    egui::Theme::Dark => o.dark_style.clone(),
                    egui::Theme::Light => o.light_style.clone(),
                });
                assert_eq!(style.visuals.window_fill, p.surface_raised, "{mode:?} on {windows:?}");
                assert_eq!(style.visuals.override_text_color, Some(p.text_primary));
            }
            let chosen = match mode {
                ThemeMode::Dark => egui::ThemePreference::Dark,
                ThemeMode::Light => egui::ThemePreference::Light,
            };
            assert_eq!(ctx.options(|o| o.theme_preference), chosen);
        }
    }

    #[test]
    fn configure_fonts_populates_all_windows_families() {
        let dir = fonts_dir();
        assert!(
            load_first_font(
                &dir,
                &[
                    ("segoeui.ttf", "segoe_regular", true),
                    ("arial.ttf", "arial_regular", false),
                    ("tahoma.ttf", "tahoma_regular", false),
                ],
            )
            .is_some(),
            "Windows system proportional font must exist"
        );
        assert!(
            load_first_font(
                &dir,
                &[
                    ("consola.ttf", "consolas", false),
                    ("lucon.ttf", "lucida_console", false),
                    ("cour.ttf", "courier_new", false),
                ],
            )
            .is_some(),
            "Windows system monospace font must exist"
        );
        assert!(any_font(&dir).is_some());

        let ctx = egui::Context::default();
        configure_fonts(&ctx);
        let _ = ctx.run(egui::RawInput::default(), |_| {});
        ctx.fonts_mut(|fonts| {
            for font in [font_body(13.0), font_semibold(13.0), font_mono(13.0)] {
                assert!(
                    fonts.has_glyphs(&font, "ÁÇÃÕÉÍÚáçãõéíúº·…–—›≈<+%\u{201c}\u{201d}"),
                    "{font:?}"
                );
            }
        });
    }
}
