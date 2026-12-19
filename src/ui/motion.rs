//! Short, cheap animations. egui only repaints while one is running, so an idle window stays idle.
//! Every helper jumps straight to the end when Windows is set to show no animations.

use eframe::egui::{self, Color32, Id, emath::easing};

/// Hover and press feedback.
pub const FAST: f32 = 0.12;
/// Things that move: selection indicators, switches.
pub const MEDIUM: f32 = 0.22;
/// Things that appear: dialogs, notifications, a new screen.
pub const APPEAR: f32 = 0.24;

/// Whether Windows is set to show animations (Settings > Accessibility > Visual effects).
pub fn enabled() -> bool {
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

fn duration(seconds: f32) -> f32 {
    if enabled() { seconds } else { 0.0 }
}

/// 0 → 1 while `on` holds, eased; for hover, focus and pressed states.
pub fn toggle(ctx: &egui::Context, id: Id, on: bool, seconds: f32) -> f32 {
    ctx.animate_bool_with_time_and_easing(id, on, duration(seconds), easing::cubic_out)
}

pub fn hover(ctx: &egui::Context, id: Id, hovered: bool) -> f32 {
    toggle(ctx, id.with("hover"), hovered, FAST)
}

#[derive(Clone, Copy)]
struct Tween {
    from: f32,
    to: f32,
    start: f64,
}

/// Value that glides to `target` whenever it changes, easing out. The first value is not animated.
pub fn glide(ctx: &egui::Context, id: Id, target: f32, seconds: f32) -> f32 {
    let seconds = duration(seconds);
    let now = ctx.input(|i| i.time);
    let id = id.with("glide");
    let mut tween = ctx.data(|d| d.get_temp::<Tween>(id)).unwrap_or(Tween {
        from: target,
        to: target,
        start: now,
    });
    let progress = |tween: &Tween| {
        if seconds <= 0.0 {
            1.0
        } else {
            ((now - tween.start) as f32 / seconds).clamp(0.0, 1.0)
        }
    };
    if (tween.to - target).abs() > f32::EPSILON {
        let current = egui::lerp(tween.from..=tween.to, easing::cubic_out(progress(&tween)));
        tween = Tween {
            from: current,
            to: target,
            start: now,
        };
    }
    ctx.data_mut(|d| d.insert_temp(id, tween));
    let t = progress(&tween);
    if t < 1.0 {
        ctx.request_repaint();
    }
    egui::lerp(tween.from..=tween.to, easing::cubic_out(t))
}

#[derive(Clone, Copy)]
struct Appearance {
    start: f64,
    last_pass: u64,
}

/// 0 → 1 (eased) over `seconds` after the thing named `id` starts being shown. Call it on every
/// pass the thing is visible; skipping one pass starts it over the next time.
pub fn appear(ctx: &egui::Context, id: Id, seconds: f32) -> f32 {
    let seconds = duration(seconds);
    let now = ctx.input(|i| i.time);
    let pass = ctx.cumulative_pass_nr();
    let id = id.with("appear");
    let mut state = ctx.data(|d| d.get_temp::<Appearance>(id));
    let fresh = state.is_none_or(|s| s.last_pass + 1 < pass);
    if fresh {
        state = Some(Appearance {
            start: now,
            last_pass: pass,
        });
    }
    let mut state = state.unwrap_or(Appearance {
        start: now,
        last_pass: pass,
    });
    state.last_pass = pass;
    ctx.data_mut(|d| d.insert_temp(id, state));
    if seconds <= 0.0 {
        return 1.0;
    }
    let t = ((now - state.start) as f32 / seconds).clamp(0.0, 1.0);
    if t < 1.0 {
        ctx.request_repaint();
    }
    easing::cubic_out(t)
}

/// Straight blend between two colors, alpha included.
pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    if t <= 0.0 {
        return a;
    }
    if t >= 1.0 {
        return b;
    }
    let channel = |x: u8, y: u8| (f32::from(x) + (f32::from(y) - f32::from(x)) * t).round() as u8;
    Color32::from_rgba_premultiplied(
        channel(a.r(), b.r()),
        channel(a.g(), b.g()),
        channel(a.b(), b.b()),
        channel(a.a(), b.a()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mix_reaches_both_ends_and_blends_between() {
        let a = Color32::from_rgb(0, 0, 0);
        let b = Color32::from_rgb(200, 100, 50);
        assert_eq!(mix(a, b, 0.0), a);
        assert_eq!(mix(a, b, 1.0), b);
        assert_eq!(mix(a, b, 0.5), Color32::from_rgb(100, 50, 25));
        assert_eq!(mix(Color32::TRANSPARENT, b, 0.5).a(), 128);
    }
}
