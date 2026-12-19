// A console program, not a windows one: PowerShell does not wait for windows programs nor keep
// their output, which agents need. `console.rs` keeps the console out of sight.

mod audit;
mod cleanup;
mod catalog;
mod cli;
mod console;
mod data_dir;
mod disk_map;
mod logo;
mod orphans;
mod reg_helper;
mod registry;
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
    // Early dispatch for on-demand elevated HKLM helper before initializing any UI or GPU state.
    if let Some(pipe_name) = reg_helper::parse_helper_arg() {
        console::release_own_console();
        let code = reg_helper::run_elevated_helper(&pipe_name);
        std::process::exit(code);
    }

    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let relaunched = match cli::parse(&args) {
        cli::Launch::Run(command, options) => std::process::exit(cli::run(&command, &options)),
        cli::Launch::Window { relaunched } => relaunched,
    };
    // Debug builds stay in the terminal that started them, to show what the app prints.
    if !cfg!(debug_assertions) {
        if !relaunched && console::someone_waits() && console::relaunch_window(cli::WINDOW_ARG) {
            return;
        }
        console::release_own_console();
    }

    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        default_hook(info);
        show_fatal_error(&format!(
            "O Rastro encontrou um erro interno e precisa ser fechado.\n\nDetalhe técnico: {info}"
        ));
    }));

    let (saved_size, _) = ui::load_window_prefs();
    // Do NOT combine `with_inner_size` and `with_maximized(true)` on `ViewportBuilder`: on Windows,
    // winit/eframe applies the inner size after setting `WS_MAXIMIZE`, producing a normal-sized
    // window stuck at (-8, -8) with a Restore button. Instead, `Rastro::update` sends
    // `ViewportCommand::Maximized(true)` after the window is created normally with its restore rect.
    let viewport = egui::ViewportBuilder::default()
        .with_inner_size(saved_size.unwrap_or([1180.0, 740.0]))
        .with_min_inner_size([920.0, 620.0])
        .with_icon(ui::icons::build_window_icon());
    let options = eframe::NativeOptions {
        viewport,
        persist_window: false,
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
