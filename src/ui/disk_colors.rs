//! Colors of the disk map. They come from one lightness and chroma per theme, in OKLCH, so that no
//! block looks more important than another because of its color and text stays readable on all.

use crate::{
    disk_map::FileCategory,
    ui::{DiskColorMode, theme::ThemeMode},
};
use eframe::egui::Color32;

/// Hue and lightness offset. The offsets separate neighbors that color blindness brings together.
const HUES: [(f32, f32); 8] = [
    (255.0, 0.00),
    (60.0, -0.04),
    (185.0, -0.04),
    (95.0, 0.02),
    (355.0, 0.04),
    (145.0, -0.04),
    (300.0, -0.04),
    (25.0, 0.00),
];

/// Main and secondary text drawn on the blocks.
pub fn inks(mode: ThemeMode) -> (Color32, Color32) {
    match mode {
        ThemeMode::Dark => (
            Color32::from_rgb(246, 248, 252),
            Color32::from_rgb(222, 227, 236),
        ),
        ThemeMode::Light => (
            Color32::from_rgb(16, 20, 28),
            Color32::from_rgb(44, 50, 62),
        ),
    }
}

/// Color of an item. `group` is its position in the open folder: the largest ones get a hue and
/// the others share a neutral tone, since repeating hues would suggest a relation.
pub fn item(mode: ThemeMode, colors: DiskColorMode, group: usize, kind: FileCategory) -> Color32 {
    let slot = match colors {
        DiskColorMode::ByFolder => Some(group),
        DiskColorMode::ByCategory => match kind {
            FileCategory::GameData => Some(0),
            FileCategory::Program => Some(6),
            FileCategory::Media => Some(4),
            FileCategory::Archive => Some(1),
            FileCategory::Document => Some(5),
            FileCategory::Other => None,
        },
    };
    let (hue, offset, chroma) = match slot.and_then(|slot| HUES.get(slot)) {
        Some(&(hue, offset)) => (hue, offset, 0.092),
        None => (265.0, 0.0, 0.016),
    };
    match mode {
        ThemeMode::Dark => oklch(0.46 + offset, chroma, hue),
        ThemeMode::Light => oklch(0.83 + offset, chroma, hue),
    }
}

/// Frame of a folder whose content is drawn inside it.
pub fn container(mode: ThemeMode, colors: DiskColorMode, group: usize, depth: u8) -> Color32 {
    let step = f32::from(depth.min(4));
    let hue = match colors {
        DiskColorMode::ByFolder => HUES.get(group),
        DiskColorMode::ByCategory => None,
    };
    let (hue, chroma) = hue.map_or((265.0, 0.012), |&(hue, _)| (hue, 0.038));
    match mode {
        ThemeMode::Dark => oklch(0.25 + 0.022 * step, chroma, hue),
        ThemeMode::Light => oklch(0.955 - 0.018 * step, chroma * 0.75, hue),
    }
}

/// Block that sums up what is too small to draw.
pub fn rest(mode: ThemeMode) -> Color32 {
    match mode {
        ThemeMode::Dark => oklch(0.33, 0.010, 265.0),
        ThemeMode::Light => oklch(0.885, 0.008, 265.0),
    }
}

/// OKLCH to sRGB. `hue` in degrees.
fn oklch(lightness: f32, chroma: f32, hue: f32) -> Color32 {
    let (sin, cos) = hue.to_radians().sin_cos();
    let (a, b) = (chroma * cos, chroma * sin);
    let l = (lightness + 0.396_337_78 * a + 0.215_803_76 * b).powi(3);
    let m = (lightness - 0.105_561_35 * a - 0.063_854_17 * b).powi(3);
    let s = (lightness - 0.089_484_18 * a - 1.291_485_5 * b).powi(3);
    let channel = |linear: f32| {
        let v = linear.clamp(0.0, 1.0);
        let v = if v <= 0.003_130_8 {
            12.92 * v
        } else {
            1.055 * v.powf(1.0 / 2.4) - 0.055
        };
        (v * 255.0).round() as u8
    };
    Color32::from_rgb(
        channel(4.076_741_7 * l - 3.307_711_6 * m + 0.230_969_94 * s),
        channel(-1.268_438 * l + 2.609_757_4 * m - 0.341_319_4 * s),
        channel(-0.004_196_086 * l - 0.703_418_6 * m + 1.707_614_7 * s),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const MODES: [ThemeMode; 2] = [ThemeMode::Dark, ThemeMode::Light];
    const COLORS: [DiskColorMode; 2] = [DiskColorMode::ByFolder, DiskColorMode::ByCategory];

    fn linear(c: Color32) -> [f32; 3] {
        [c.r(), c.g(), c.b()].map(|v| {
            let v = f32::from(v) / 255.0;
            if v <= 0.040_45 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        })
    }

    fn contrast(a: Color32, b: Color32) -> f32 {
        let luminance = |c| {
            let [r, g, b] = linear(c);
            0.2126 * r + 0.7152 * g + 0.0722 * b
        };
        let (a, b) = (luminance(a), luminance(b));
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }

    fn oklab([r, g, b]: [f32; 3]) -> [f32; 3] {
        let l = (0.412_221_47 * r + 0.536_332_55 * g + 0.051_445_995 * b).cbrt();
        let m = (0.211_903_5 * r + 0.680_699_5 * g + 0.107_396_96 * b).cbrt();
        let s = (0.088_302_46 * r + 0.281_718_85 * g + 0.629_978_7 * b).cbrt();
        [
            0.210_454_26 * l + 0.793_617_8 * m - 0.004_072_047 * s,
            1.977_998_5 * l - 2.428_592_2 * m + 0.450_593_7 * s,
            0.025_904_037 * l + 0.782_771_77 * m - 0.808_675_77 * s,
        ]
    }

    /// Distance in OKLab ×100, after simulating a full protanopia or deuteranopia (Machado 2009).
    fn distance(a: Color32, b: Color32, vision: Option<[[f32; 3]; 3]>) -> f32 {
        let see = |c| {
            let rgb = linear(c);
            let seen = vision.map_or(rgb, |m| {
                m.map(|row| (row[0] * rgb[0] + row[1] * rgb[1] + row[2] * rgb[2]).clamp(0.0, 1.0))
            });
            oklab(seen)
        };
        let (a, b) = (see(a), see(b));
        (0..3).map(|i| (a[i] - b[i]).powi(2)).sum::<f32>().sqrt() * 100.0
    }

    #[test]
    fn text_is_readable_on_every_block() {
        for mode in MODES {
            let (ink, soft) = inks(mode);
            for colors in COLORS {
                for group in 0..10 {
                    for kind in FileCategory::ALL {
                        let fill = item(mode, colors, group, kind);
                        assert!(contrast(ink, fill) >= 4.5, "{mode:?} {colors:?} {group} {kind:?}");
                        assert!(contrast(soft, fill) >= 4.5, "{mode:?} {colors:?} {group} {kind:?}");
                    }
                    for depth in 0..6 {
                        let fill = container(mode, colors, group, depth);
                        assert!(contrast(soft, fill) >= 4.5, "{mode:?} {colors:?} {group} {depth}");
                    }
                }
            }
        }
    }

    #[test]
    fn neighbor_colors_differ_even_with_color_blindness() {
        const PROTANOPIA: [[f32; 3]; 3] = [
            [0.152_286, 1.052_583, -0.204_868],
            [0.114_503, 0.786_281, 0.099_216],
            [-0.003_882, -0.048_116, 1.051_998],
        ];
        const DEUTERANOPIA: [[f32; 3]; 3] = [
            [0.367_322, 0.860_646, -0.227_968],
            [0.280_085, 0.672_501, 0.047_413],
            [-0.011_820, 0.042_940, 0.968_881],
        ];
        for mode in MODES {
            for group in 1..HUES.len() {
                let of = |g| item(mode, DiskColorMode::ByFolder, g, FileCategory::Other);
                let (a, b) = (of(group - 1), of(group));
                assert!(distance(a, b, None) >= 10.0, "{mode:?} {group}");
                for vision in [PROTANOPIA, DEUTERANOPIA] {
                    let d = distance(a, b, Some(vision));
                    assert!(d >= 8.0, "{mode:?} {group}: {d}");
                }
            }
        }
    }
}
