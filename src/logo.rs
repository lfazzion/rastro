//! The Rastro emblem, drawn in code. Shared by `build.rs` (icon of the executable) and by the
//! window icon.

/// Square RGBA image, top row first, with 2×2 supersampling.
pub fn rgba(size: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(size * size * 4);
    for y in 0..size {
        for x in 0..size {
            let mut acc = [0.0_f32; 4];
            for sy in [0.25, 0.75] {
                for sx in [0.25, 0.75] {
                    let u = (x as f32 + sx) / size as f32 * 2.0 - 1.0;
                    let v = (y as f32 + sy) / size as f32 * 2.0 - 1.0;
                    for (sum, channel) in acc.iter_mut().zip(sample(u, v)) {
                        *sum += channel;
                    }
                }
            }
            out.extend(acc.map(|c| (c * 0.25).clamp(0.0, 255.0) as u8));
        }
    }
    out
}

/// Colour at (u, v), both from -1 to 1.
fn sample(u: f32, v: f32) -> [f32; 4] {
    // Signed distance to the rounded tile
    let half = 0.88_f32;
    let radius = 0.34_f32;
    let qx = (u.abs() - (half - radius)).max(0.0);
    let qy = (v.abs() - (half - radius)).max(0.0);
    let sdf = (qx * qx + qy * qy).sqrt() - radius;

    let aa = 0.045_f32;
    let tile_alpha = ((aa - sdf) / (2.0 * aa)).clamp(0.0, 1.0);
    if tile_alpha <= 0.001 {
        return [0.0, 0.0, 0.0, 0.0];
    }

    // Subtle deep slate-blue gradient
    let t_bg = ((v + 1.0) * 0.5).clamp(0.0, 1.0);
    let mut r = 18.0 * (1.0 - t_bg) + 10.0 * t_bg;
    let mut g = 23.0 * (1.0 - t_bg) + 13.0 * t_bg;
    let mut b = 33.0 * (1.0 - t_bg) + 20.0 * t_bg;

    // Subtle radial green glow behind the emblem
    let dist_center = (u * u + v * v).sqrt();
    let glow = (1.0 - (dist_center / 0.95).clamp(0.0, 1.0)).powf(2.2) * 0.24;
    r += 42.0 * glow;
    g += 205.0 * glow;
    b += 150.0 * glow;

    // Rim highlight inside border
    if sdf > -0.055 {
        let rim = ((sdf + 0.055) / 0.055).clamp(0.0, 1.0) * 0.22;
        r += 110.0 * rim;
        g += 155.0 * rim;
        b += 160.0 * rim;
    }

    // Concentric subtle radar ring
    let ring_d = (dist_center - 0.52).abs();
    let ring = ((0.032 - ring_d) / 0.032).clamp(0.0, 1.0) * 0.28;
    r = r * (1.0 - ring) + 52.0 * ring;
    g = g * (1.0 - ring) + 211.0 * ring;
    b = b * (1.0 - ring) + 153.0 * ring;

    // Sweeping luminous crescent arc (the "Rastro" trace)
    let angle = v.atan2(u); // -PI..PI
    let arc_dist = (dist_center - 0.48).abs();
    // Arc from -2.25 rad to +0.55 rad
    let in_arc = angle > -2.35 && angle < 0.45;
    if in_arc {
        let sweep_t = ((angle + 2.35) / 2.80).clamp(0.0, 1.0);
        let thickness = 0.045 + 0.065 * sweep_t;
        let arc_alpha = ((thickness - arc_dist) / 0.035).clamp(0.0, 1.0) * (0.20 + 0.80 * sweep_t);
        let ar = 38.0 * (1.0 - sweep_t) + 110.0 * sweep_t;
        let ag = 198.0 * (1.0 - sweep_t) + 245.0 * sweep_t;
        let ab = 162.0 * (1.0 - sweep_t) + 205.0 * sweep_t;
        r = r * (1.0 - arc_alpha) + ar * arc_alpha;
        g = g * (1.0 - arc_alpha) + ag * arc_alpha;
        b = b * (1.0 - arc_alpha) + ab * arc_alpha;
    }

    // Inner tracking core + sweeping beacon dot at arc head (angle = 0.42, r = 0.48)
    let head_x = 0.48 * 0.42_f32.cos();
    let head_y = 0.48 * 0.42_f32.sin();
    let head_d = ((u - head_x).powi(2) + (v - head_y).powi(2)).sqrt();
    let head_a = ((0.13 - head_d) / 0.04).clamp(0.0, 1.0);
    r = r * (1.0 - head_a) + 230.0 * head_a;
    g = g * (1.0 - head_a) + 255.0 * head_a;
    b = b * (1.0 - head_a) + 244.0 * head_a;

    // Subtle center pivot dot
    let pivot_a = ((0.10 - dist_center) / 0.035).clamp(0.0, 1.0);
    r = r * (1.0 - pivot_a) + 52.0 * pivot_a;
    g = g * (1.0 - pivot_a) + 211.0 * pivot_a;
    b = b * (1.0 - pivot_a) + 153.0 * pivot_a;

    [r, g, b, tile_alpha * 255.0]
}
