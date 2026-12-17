#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod audit;
mod cleanup;
mod disk_map;
mod logo;
mod orphans;
mod sizes;
mod ui;

use eframe::egui;
use windows::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};
use windows_core::{HSTRING, w};

/// The app has no console, so without this a failure would be silent.
fn show_fatal_error(message: &str) {
    unsafe {
        MessageBoxW(
            None,
            &HSTRING::from(message),
            w!("Rastro"),
            MB_OK | MB_ICONERROR,
        );
    }
}

fn main() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        default_hook(info);
        show_fatal_error(&format!(
            "O Rastro encontrou um erro interno e precisa ser fechado.\n\nDetalhe técnico: {info}"
        ));
    }));

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1180.0, 740.0])
            .with_min_inner_size([920.0, 620.0])
            .with_icon(ui::icons::build_window_icon()),
        ..Default::default()
    };
    let result = eframe::run_native(
        "Rastro",
        options,
        Box::new(|cc| Ok(Box::new(ui::Rastro::new(cc)))),
    );
    if let Err(error) = result {
        show_fatal_error(&format!(
            "O Rastro não conseguiu abrir a janela.\n\nAtualize o driver da placa de vídeo e tente de novo. O Rastro precisa de OpenGL 2.0 ou mais recente.\n\nDetalhe técnico: {error}"
        ));
        std::process::exit(1);
    }
}
