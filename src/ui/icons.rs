use crate::ui::theme::Palette;
use eframe::egui::{self, Color32, CornerRadius, Pos2, Rect, Stroke, Vec2, pos2};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Icon {
    Radar,
    Package,
    History,
    Search,
    Refresh,
    Trash,
    FolderOpen,
    EyeOff,
    Copy,
    Registry,
    ShieldCheck,
    AlertTriangle,
    Save,
    File,
    Folder,
    Sun,
    Moon,
    Check,
    Close,
    Download,
    Undo,
    ExternalLink,
    Sort,
    HardDrive,
    ArrowUp,
    ArrowLeft,
    ChevronRight,
    ChevronDown,
    More,
    Settings,
    Map,
}

/// Icon shown in the title bar and in the taskbar.
pub fn build_window_icon() -> egui::IconData {
    const SIZE: usize = 64;
    egui::IconData {
        rgba: crate::logo::rgba(SIZE),
        width: SIZE as u32,
        height: SIZE as u32,
    }
}

/// Paints the Rastro emblem inside a square rect.
pub fn paint_brand_emblem(painter: &egui::Painter, rect: Rect, p: &Palette) {
    let radius = rect.width() * 0.27;
    let bg = Color32::from_rgb(16, 21, 31);
    painter.rect_filled(rect, CornerRadius::same(radius as u8), bg);
    painter.rect_stroke(
        rect,
        CornerRadius::same(radius as u8),
        Stroke::new(
            1.0_f32,
            Color32::from_rgba_unmultiplied(p.accent.r(), p.accent.g(), p.accent.b(), 70),
        ),
        egui::StrokeKind::Inside,
    );

    let c = rect.center();
    let r = rect.width() * 0.29;
    // Soft ambient glow
    painter.circle_filled(
        c,
        r * 1.15,
        Color32::from_rgba_unmultiplied(p.accent.r(), p.accent.g(), p.accent.b(), 26),
    );
    // Faint radar guide ring
    painter.circle_stroke(
        c,
        r,
        Stroke::new(
            (rect.width() * 0.035).max(1.0),
            Color32::from_rgba_unmultiplied(p.accent.r(), p.accent.g(), p.accent.b(), 72),
        ),
    );
    // Luminous sweeping arc
    let steps = 18;
    let start_a = -2.35_f32;
    let end_a = 0.42_f32;
    let mut prev = pos2(c.x + r * start_a.cos(), c.y + r * start_a.sin());
    for i in 1..=steps {
        let t = i as f32 / steps as f32;
        let a = start_a + (end_a - start_a) * t;
        let next = pos2(c.x + r * a.cos(), c.y + r * a.sin());
        let alpha = (60.0 + 195.0 * t) as u8;
        let col = Color32::from_rgba_unmultiplied(52, 224, 168, alpha);
        let w = (rect.width() * (0.045 + 0.045 * t)).max(1.3);
        painter.line_segment([prev, next], Stroke::new(w, col));
        prev = next;
    }
    // Beacon dot + center pivot
    let head = pos2(c.x + r * end_a.cos(), c.y + r * end_a.sin());
    painter.circle_filled(
        head,
        (rect.width() * 0.085).max(2.0),
        Color32::from_rgb(228, 255, 245),
    );
    painter.circle_filled(c, (rect.width() * 0.065).max(1.6), p.accent);
}

/// Allocates a square icon widget and paints the icon in it.
pub fn draw_icon(ui: &mut egui::Ui, icon: Icon, size: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
    paint_icon(ui.painter(), rect, icon, color);
}

/// Paints an icon whose shapes use coordinates from 0 to 1. The square is aligned to whole
/// pixels, otherwise thin strokes look blurred.
pub fn paint_icon(painter: &egui::Painter, rect: Rect, icon: Icon, color: Color32) {
    let ppp = painter.ctx().pixels_per_point();
    let snap = |v: f32| (v * ppp).round() / ppp;
    let s = snap(rect.width().min(rect.height()));
    let origin = pos2(snap(rect.center().x - s * 0.5), snap(rect.center().y - s * 0.5));
    let pt = |x: f32, y: f32| -> Pos2 { pos2(origin.x + x * s, origin.y + y * s) };
    let width = (s * 0.088).clamp(1.2, 2.4);
    let stroke = Stroke::new(width, color);

    let dot = |x: f32, y: f32, radius: f32| {
        painter.circle_filled(pt(x, y), radius, color);
    };
    // Round ends and corners: without them, strokes this thin end in jagged steps.
    let poly = |points: &[(f32, f32)]| {
        painter.line(points.iter().map(|&(x, y)| pt(x, y)).collect(), stroke);
        for &(x, y) in points {
            dot(x, y, width * 0.46);
        }
    };
    let arc = |cx: f32, cy: f32, radius: f32, from: f32, to: f32| {
        const STEPS: usize = 28;
        let points = (0..=STEPS)
            .map(|i| {
                let angle = (from + (to - from) * i as f32 / STEPS as f32).to_radians();
                pt(cx + radius * angle.cos(), cy + radius * angle.sin())
            })
            .collect();
        painter.line(points, stroke);
    };
    let ring = |x: f32, y: f32, radius: f32| {
        painter.circle_stroke(pt(x, y), s * radius, stroke);
    };
    let frame = |x0: f32, y0: f32, x1: f32, y1: f32, radius: f32| {
        painter.rect_stroke(
            Rect::from_min_max(pt(x0, y0), pt(x1, y1)),
            CornerRadius::same((s * radius).round() as u8),
            stroke,
            egui::StrokeKind::Middle,
        );
    };

    match icon {
        Icon::Radar => {
            // Corners of a viewfinder around a magnifying glass.
            poly(&[(0.10, 0.28), (0.10, 0.10), (0.28, 0.10)]);
            poly(&[(0.72, 0.10), (0.90, 0.10), (0.90, 0.28)]);
            poly(&[(0.10, 0.72), (0.10, 0.90), (0.28, 0.90)]);
            poly(&[(0.72, 0.90), (0.90, 0.90), (0.90, 0.72)]);
            ring(0.47, 0.47, 0.18);
            poly(&[(0.61, 0.61), (0.73, 0.73)]);
        }
        Icon::Package => {
            poly(&[
                (0.50, 0.07),
                (0.88, 0.28),
                (0.88, 0.72),
                (0.50, 0.93),
                (0.12, 0.72),
                (0.12, 0.28),
                (0.50, 0.07),
            ]);
            poly(&[(0.12, 0.28), (0.50, 0.49), (0.88, 0.28)]);
            poly(&[(0.50, 0.49), (0.50, 0.93)]);
        }
        Icon::History => {
            arc(0.52, 0.50, 0.39, -152.0, 152.0);
            poly(&[(0.10, 0.12), (0.10, 0.34), (0.32, 0.34)]);
            poly(&[(0.52, 0.27), (0.52, 0.52), (0.68, 0.61)]);
        }
        Icon::Search => {
            ring(0.44, 0.44, 0.32);
            poly(&[(0.67, 0.67), (0.91, 0.91)]);
        }
        Icon::Refresh => {
            arc(0.50, 0.50, 0.38, 0.0, 318.0);
            poly(&[(0.88, 0.10), (0.88, 0.33), (0.65, 0.33)]);
        }
        Icon::Trash => {
            poly(&[(0.10, 0.24), (0.90, 0.24)]);
            poly(&[(0.35, 0.24), (0.35, 0.08), (0.65, 0.08), (0.65, 0.24)]);
            poly(&[(0.20, 0.24), (0.25, 0.92), (0.75, 0.92), (0.80, 0.24)]);
            // At small sizes inner lines would fill the bin.
            if s * ppp >= 20.0 {
                poly(&[(0.41, 0.43), (0.41, 0.73)]);
                poly(&[(0.59, 0.43), (0.59, 0.73)]);
            }
        }
        Icon::FolderOpen => {
            poly(&[
                (0.07, 0.83),
                (0.07, 0.17),
                (0.36, 0.17),
                (0.45, 0.29),
                (0.82, 0.29),
                (0.82, 0.44),
            ]);
            poly(&[
                (0.07, 0.83),
                (0.23, 0.44),
                (0.95, 0.44),
                (0.80, 0.83),
                (0.07, 0.83),
            ]);
        }
        Icon::Folder => poly(&[
            (0.08, 0.17),
            (0.37, 0.17),
            (0.46, 0.29),
            (0.92, 0.29),
            (0.92, 0.83),
            (0.08, 0.83),
            (0.08, 0.17),
        ]),
        Icon::File => {
            poly(&[
                (0.18, 0.08),
                (0.57, 0.08),
                (0.82, 0.33),
                (0.82, 0.92),
                (0.18, 0.92),
                (0.18, 0.08),
            ]);
            poly(&[(0.57, 0.08), (0.57, 0.33), (0.82, 0.33)]);
        }
        Icon::EyeOff => {
            // Eyelids with a gap where the slash crosses them.
            poly(&[(0.34, 0.26), (0.50, 0.22), (0.70, 0.28), (0.86, 0.41), (0.94, 0.51)]);
            poly(&[(0.94, 0.51), (0.87, 0.61), (0.79, 0.68)]);
            poly(&[(0.22, 0.33), (0.13, 0.41), (0.06, 0.51)]);
            poly(&[(0.06, 0.51), (0.14, 0.62), (0.30, 0.74), (0.50, 0.79), (0.62, 0.77)]);
            poly(&[(0.12, 0.10), (0.88, 0.90)]);
        }
        Icon::Copy => {
            frame(0.35, 0.35, 0.92, 0.92, 0.12);
            poly(&[(0.22, 0.65), (0.08, 0.65), (0.08, 0.08), (0.65, 0.08), (0.65, 0.22)]);
        }
        Icon::Registry => {
            // Stacked cubes, like the Registry Editor's own icon. The tops are tinted so each
            // block reads as a cube even where there is no room for every edge.
            let r = 0.215_f32;
            let half_width = r * 0.866;
            let top_face = color.gamma_multiply(0.34);
            let edge = Stroke::new(width * 0.92, color);
            let all_edges = s * ppp >= 18.0;
            for (cx, cy) in [
                (0.5, 0.339),
                (0.5 - half_width, 0.339 + 1.5 * r),
                (0.5 + half_width, 0.339 + 1.5 * r),
            ] {
                let corner = |k: usize| {
                    let (sin, cos) = (-90.0_f32 + 60.0 * k as f32).to_radians().sin_cos();
                    pt(cx + r * cos, cy + r * sin)
                };
                let center = pt(cx, cy);
                painter.add(egui::Shape::convex_polygon(
                    vec![corner(0), corner(1), center, corner(5)],
                    top_face,
                    Stroke::NONE,
                ));
                painter.add(egui::Shape::closed_line((0..6).map(corner).collect(), edge));
                painter.line_segment([center, corner(3)], edge);
                if all_edges {
                    painter.line_segment([center, corner(1)], edge);
                    painter.line_segment([center, corner(5)], edge);
                }
            }
        }
        Icon::ShieldCheck => {
            poly(&[
                (0.50, 0.07),
                (0.87, 0.21),
                (0.87, 0.50),
                (0.75, 0.75),
                (0.50, 0.93),
                (0.25, 0.75),
                (0.13, 0.50),
                (0.13, 0.21),
                (0.50, 0.07),
            ]);
            poly(&[(0.33, 0.50), (0.45, 0.62), (0.67, 0.38)]);
        }
        Icon::AlertTriangle => {
            poly(&[(0.50, 0.10), (0.94, 0.87), (0.06, 0.87), (0.50, 0.10)]);
            poly(&[(0.50, 0.40), (0.50, 0.58)]);
            dot(0.50, 0.73, width * 0.62);
        }
        Icon::Save => {
            poly(&[
                (0.10, 0.10),
                (0.70, 0.10),
                (0.90, 0.30),
                (0.90, 0.90),
                (0.10, 0.90),
                (0.10, 0.10),
            ]);
            poly(&[(0.30, 0.10), (0.30, 0.34), (0.62, 0.34)]);
            poly(&[(0.28, 0.90), (0.28, 0.58), (0.72, 0.58), (0.72, 0.90)]);
        }
        Icon::Sun => {
            ring(0.50, 0.50, 0.19);
            for angle in (0..360).step_by(45) {
                let (sin, cos) = (angle as f32).to_radians().sin_cos();
                poly(&[
                    (0.5 + 0.36 * cos, 0.5 + 0.36 * sin),
                    (0.5 + 0.45 * cos, 0.5 + 0.45 * sin),
                ]);
            }
        }
        Icon::Moon => {
            // Outer disc from tip to tip, then back along the disc that cuts it.
            arc(0.48, 0.52, 0.40, 10.0, 260.0);
            arc(0.69, 0.31, 0.308, 211.4, 58.6);
        }
        Icon::Check => poly(&[(0.12, 0.52), (0.38, 0.78), (0.88, 0.24)]),
        Icon::Close => {
            poly(&[(0.18, 0.18), (0.82, 0.82)]);
            poly(&[(0.82, 0.18), (0.18, 0.82)]);
        }
        Icon::Download => {
            poly(&[(0.50, 0.08), (0.50, 0.62)]);
            poly(&[(0.27, 0.40), (0.50, 0.63), (0.73, 0.40)]);
            poly(&[(0.10, 0.66), (0.10, 0.90), (0.90, 0.90), (0.90, 0.66)]);
        }
        Icon::Undo => {
            poly(&[(0.33, 0.14), (0.09, 0.38), (0.33, 0.62)]);
            poly(&[(0.09, 0.38), (0.66, 0.38)]);
            arc(0.66, 0.62, 0.24, -90.0, 90.0);
            poly(&[(0.66, 0.86), (0.42, 0.86)]);
        }
        Icon::ExternalLink => {
            poly(&[(0.60, 0.10), (0.90, 0.10), (0.90, 0.40)]);
            poly(&[(0.44, 0.56), (0.90, 0.10)]);
            poly(&[
                (0.75, 0.57),
                (0.75, 0.90),
                (0.10, 0.90),
                (0.10, 0.25),
                (0.43, 0.25),
            ]);
        }
        Icon::Sort => {
            poly(&[(0.10, 0.23), (0.90, 0.23)]);
            poly(&[(0.23, 0.50), (0.77, 0.50)]);
            poly(&[(0.37, 0.77), (0.63, 0.77)]);
        }
        Icon::HardDrive => {
            frame(0.10, 0.54, 0.90, 0.88, 0.12);
            poly(&[(0.12, 0.56), (0.24, 0.16), (0.76, 0.16), (0.88, 0.56)]);
            dot(0.74, 0.71, width * 0.65);
            poly(&[(0.24, 0.71), (0.48, 0.71)]);
        }
        Icon::More => {
            for x in [0.18, 0.50, 0.82] {
                dot(x, 0.50, width * 0.8);
            }
        }
        Icon::Settings => {
            // One outline for the eight teeth and the rim, so the joins stay clean, and a hub.
            let (outer, inner) = (0.46_f32, 0.335_f32);
            let mut outline = Vec::with_capacity(8 * 5);
            for tooth in 0..8 {
                let a = tooth as f32 * 45.0 - 90.0;
                for (radius, angle) in [
                    (inner, a - 12.5),
                    (outer, a - 7.0),
                    (outer, a + 7.0),
                    (inner, a + 12.5),
                    (inner, a + 22.5),
                ] {
                    let (sin, cos) = angle.to_radians().sin_cos();
                    outline.push(pt(0.5 + radius * cos, 0.5 + radius * sin));
                }
            }
            painter.add(egui::Shape::closed_line(outline, stroke));
            ring(0.50, 0.50, 0.135);
        }
        Icon::Map => {
            // A small treemap: the disk map's own shape.
            frame(0.10, 0.14, 0.90, 0.86, 0.14);
            poly(&[(0.54, 0.14), (0.54, 0.86)]);
            poly(&[(0.10, 0.58), (0.54, 0.58)]);
            poly(&[(0.54, 0.44), (0.90, 0.44)]);
        }
        Icon::ArrowUp => {
            poly(&[(0.50, 0.86), (0.50, 0.16)]);
            poly(&[(0.22, 0.44), (0.50, 0.16), (0.78, 0.44)]);
        }
        Icon::ArrowLeft => {
            poly(&[(0.86, 0.50), (0.16, 0.50)]);
            poly(&[(0.44, 0.22), (0.16, 0.50), (0.44, 0.78)]);
        }
        Icon::ChevronRight => poly(&[(0.32, 0.12), (0.70, 0.50), (0.32, 0.88)]),
        Icon::ChevronDown => poly(&[(0.12, 0.32), (0.50, 0.70), (0.88, 0.32)]),
    }
}
