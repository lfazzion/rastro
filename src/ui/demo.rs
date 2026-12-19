//! Example data and a scripted camera for the screenshots of the page and the README. Built only
//! with `--features demo`, never in the published executable.
//!
//! `RASTRO_SHOT=roteiro.txt rastro.exe` fills the window with the data below and runs the script,
//! one command per line: `theme light|dark`, `tab sobras|desinstalar|registro|disco|historico`,
//! `nav PATH`, `toggle PATH`, `select PATH` (Disco), `origin KEY` (Registro), `confirm`, `close`,
//! `status TEXT`, `wait FRAMES`, `shot FILE.bmp`. The window closes at the end.

use super::*;
use crate::{
    audit::{FileEntry, RegistryEntry},
    orphans::{OrphanFolder, PreviewEntry},
    registry::{DeadRegistryItem, RegistryAuditReport, RegistryHive, RegistryTargetKind},
};

const DAY: u64 = 86_400;
const MB: u64 = 1 << 20;
const USER: &str = r"C:\Users\Ana";

pub struct Shot {
    lines: std::collections::VecDeque<String>,
    wait: u32,
    pending: Option<String>,
}

impl Shot {
    pub fn load() -> Option<Self> {
        let text = std::fs::read_to_string(std::env::var_os("RASTRO_SHOT")?).ok()?;
        Some(Self {
            lines: text
                .lines()
                .map(|l| l.trim().to_owned())
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .collect(),
            wait: 40,
            pending: None,
        })
    }
}

impl Rastro {
    pub fn shot_tick(&mut self, ctx: &egui::Context) {
        let Some(mut s) = self.shot.take() else {
            return;
        };
        ctx.request_repaint();
        let image = ctx.input(|i| {
            i.raw.events.iter().find_map(|e| match e {
                egui::Event::Screenshot { image, .. } => Some(image.clone()),
                _ => None,
            })
        });
        if let (Some(image), Some(name)) = (image, s.pending.clone()) {
            save(&image, &name);
            s.pending = None;
        } else if s.pending.is_none() {
            if s.wait > 0 {
                s.wait -= 1;
            } else if let Some(line) = s.lines.pop_front() {
                let (cmd, arg) = line.split_once(' ').unwrap_or((&line, ""));
                let node = |data: &AppData| {
                    data.disk_tree
                        .as_ref()
                        .and_then(|t| t.find_path(Path::new(arg)))
                        .unwrap_or_else(|| panic!("no mapa: {arg}"))
                };
                match cmd {
                    "wait" => s.wait = arg.parse().unwrap_or(10),
                    "theme" => {
                        if (arg == "dark") != (self.data.theme_mode == ThemeMode::Dark) {
                            self.apply_actions(vec![UiAction::ToggleTheme], ctx);
                        }
                    }
                    // Set directly: switching tabs the usual way reads the real computer.
                    "tab" => {
                        self.data.tab = match arg {
                            "desinstalar" => Tab::Uninstall,
                            "registro" => Tab::Registry,
                            "disco" => Tab::DiskMap,
                            "historico" => Tab::History,
                            _ => Tab::Orphans,
                        };
                    }
                    "nav" => {
                        let id = node(&self.data);
                        self.apply_actions(vec![UiAction::DiskNavigate(id)], ctx);
                    }
                    "toggle" => {
                        let id = node(&self.data);
                        self.apply_actions(vec![UiAction::DiskToggle(id)], ctx);
                    }
                    "select" => {
                        let id = node(&self.data);
                        self.apply_actions(vec![UiAction::DiskSelect(Some(id))], ctx);
                    }
                    "origin" => {
                        self.apply_actions(vec![UiAction::SelectRegistryOrigin(arg.into())], ctx);
                    }
                    "status" => self.data.status = arg.into(),
                    "confirm" => {
                        if let Some(report) = &self.data.orphan_report {
                            for g in &report.groups[..2] {
                                for f in &g.folders {
                                    self.data.selected_orphan_folders.insert(f.path.clone());
                                }
                            }
                        }
                        self.data.confirmation = Some(batch(&self.data));
                    }
                    "close" => {
                        self.data.confirmation = None;
                        self.data.selected_orphan_folders.clear();
                    }
                    "shot" => {
                        s.pending = Some(arg.into());
                        ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
                    }
                    other => panic!("comando desconhecido: {other}"),
                }
                if s.wait == 0 && cmd != "shot" {
                    s.wait = 5;
                }
            } else {
                std::process::exit(0);
            }
        }
        self.shot = Some(s);
    }
}

/// A 32-bit BMP: no image library needed; the page script turns it into PNG.
fn save(image: &egui::ColorImage, name: &str) {
    let [w, h] = image.size;
    let size = (w * h * 4) as u32;
    let mut out = b"BM".to_vec();
    for v in [size + 54, 0, 54, 40, w as u32] {
        out.extend(v.to_le_bytes());
    }
    out.extend((-(h as i32)).to_le_bytes());
    out.extend([1, 0, 32, 0]);
    for v in [0u32, size, 2835, 2835, 0, 0] {
        out.extend(v.to_le_bytes());
    }
    for p in &image.pixels {
        out.extend([p.b(), p.g(), p.r(), 255]);
    }
    std::fs::write(name, out).expect("salvar captura");
}

fn folder(path: &str, label: &str, age: u64, saves: usize, preview: &[(&str, bool, u64, usize)]) -> OrphanFolder {
    OrphanFolder {
        path: PathBuf::from(format!(r"{USER}\{path}")),
        location_label: label.into(),
        bytes: preview.iter().map(|p| p.2).sum(),
        files: preview.iter().map(|p| p.3).sum(),
        saves,
        has_exe: false,
        last_modified: audit::now() - age * DAY,
        preview: preview
            .iter()
            .map(|p| PreviewEntry {
                name: p.0.into(),
                is_dir: p.1,
                bytes: p.2,
                files: p.3,
                has_saves: saves > 0 && p.0.starts_with("worlds"),
            })
            .collect(),
        maybe_installed: false,
    }
}

fn group(name: &str, folders: Vec<OrphanFolder>, review: Option<&str>) -> OrphanGroup {
    OrphanGroup {
        key: audit::normalized(name),
        display_name: name.into(),
        total_bytes: folders.iter().map(|f| f.bytes).sum(),
        total_files: folders.iter().map(|f| f.files).sum(),
        total_saves: folders.iter().map(|f| f.saves).sum(),
        has_exe: false,
        last_modified: folders.iter().map(|f| f.last_modified).max().unwrap_or(0),
        confidence: if review.is_some() {
            Confidence::Review
        } else {
            Confidence::Likely
        },
        reason: review
            .unwrap_or("Nenhum programa instalado corresponde a esta pasta.")
            .into(),
        vendor_container: None,
        folders,
    }
}

fn report() -> OrphanReport {
    let groups = vec![
        group("Slack", vec![
            folder(r"AppData\Local\slack", "AppData\\Local", 94, 0, &[("app-4.39.95", true, 624 * MB, 188), ("packages", true, 214 * MB, 4), ("Update.exe", false, 2 * MB, 1), ("app.ico", false, 290_000, 1)]),
            folder(r"AppData\Roaming\Slack", "AppData\\Roaming", 94, 0, &[("Cache", true, 412 * MB, 2914), ("IndexedDB", true, 96 * MB, 61), ("logs", true, 18 * MB, 42)]),
        ], None),
        group("Valheim", vec![folder(r"AppData\LocalLow\IronGate\Valheim", "AppData\\LocalLow", 212, 14, &[("worlds_local", true, 218 * MB, 11), ("characters_local", true, 3 * MB, 3), ("Player.log", false, 2 * MB, 1)])], Some("Contém saves ou replays. Revise antes de remover.")),
        group("Notion", vec![folder(r"AppData\Roaming\Notion", "AppData\\Roaming", 48, 0, &[("Partitions", true, 131 * MB, 97), ("Cache", true, 54 * MB, 310)])], None),
        group("Deezer", vec![folder(r"AppData\Roaming\deezer-desktop", "AppData\\Roaming", 3, 0, &[("Cache", true, 96 * MB, 840), ("Preferences", false, 3 * MB, 1)])], Some("Modificada nos últimos 7 dias. Confirme que o programa não está mais em uso.")),
        group("Zoom", vec![folder(r"AppData\Roaming\Zoom", "AppData\\Roaming", 330, 0, &[("bin", true, 61 * MB, 214)])], None),
        group("TeamViewer", vec![folder(r"AppData\Roaming\TeamViewer", "AppData\\Roaming", 158, 0, &[("Connections", true, 12 * MB, 52)])], None),
        group("FileZilla", vec![folder(r"AppData\Roaming\FileZilla", "AppData\\Roaming", 420, 0, &[("layout.xml", false, 4 * MB, 6)])], None),
        group("Evernote", vec![folder(r"AppData\Local\Evernote", "AppData\\Local", 501, 0, &[])], None),
    ];
    OrphanReport {
        groups,
        stale_programs: vec![Program {
            name: "Audacity".into(),
            publisher: "Audacity Team".into(),
            version: "3.7.1".into(),
            location: r"C:\Program Files\Audacity".into(),
            key: "Audacity".into(),
            registry_path: r"HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\Audacity_is1".into(),
            stale: true,
            ..Default::default()
        }],
        broken_shortcuts: vec![],
        scanned_roots: 6,
        skipped_installed: 84,
        skipped_system: 47,
        skipped_ignored: 2,
        ignored_groups: vec![],
        deferred_ignored: vec![],
        issues: vec![],
    }
}

fn program(name: &str, publisher: &str, version: &str) -> Program {
    Program {
        name: name.into(),
        publisher: publisher.into(),
        version: version.into(),
        location: format!(r"C:\Program Files\{name}"),
        key: audit::normalized(name),
        uninstall_string: "x".into(),
        drive: "C:".into(),
        ..Default::default()
    }
}

/// Puts the example data in place of what the window would read from the computer.
pub fn fill(data: &mut AppData) {
    let now = audit::now();
    let mut removed = program("Spotify", "Spotify AB", "1.2.66");
    removed.location = format!(r"{USER}\AppData\Local\Spotify");
    data.ignored = ["antigolauncher", "meuprojeto"].map(String::from).into();
    data.apps = vec![
        program("7-Zip", "Igor Pavlov", "24.09"),
        program("Blender", "Blender Foundation", "4.4.3"),
        program("Discord", "Discord Inc.", "1.0.9188"),
        program("GIMP", "The GIMP Team", "3.0.4"),
        program("Inkscape", "Inkscape", "1.4.2"),
        program("LibreOffice", "The Document Foundation", "25.2.4"),
        program("Mozilla Firefox", "Mozilla", "142.0"),
        program("OBS Studio", "OBS Project", "31.0.3"),
        program("VLC media player", "VideoLAN", "3.0.21"),
    ];
    data.apps[2].location = format!(r"{USER}\AppData\Local\Discord");
    for (app, mb) in data.apps.iter().zip([5, 1190, 640, 1240, 530, 780, 262, 455, 185]) {
        data.program_sizes.insert(
            sizes::folder_key(app),
            Some(Size {
                bytes: mb * MB + 300_000,
                approximate: false,
            }),
        );
    }
    data.program_sizes_rev += 1;
    data.apps_rev += 1;
    data.apps_loading = false;

    let report = report();
    data.selected_orphan = report.groups.first().map(|g| g.key.clone());
    data.orphan_report = Some(report);
    data.orphan_rev += 1;
    data.status = "Varredura concluída: 8 grupos, 1,90 GB".into();

    let summary = |program: &Program, phase: &str, age: u64, files: usize, bytes: u64| InventorySummary {
        path: PathBuf::from(format!(r"C:\demo\{}-{phase}.json", program.key)),
        program: program.clone(),
        phase: phase.into(),
        timestamp: now - age,
        files,
        bytes,
    };
    data.history = vec![
        summary(&removed, "Depois", 60 * 12, 148, 412 * MB),
        summary(&removed, "Antes", 60 * 41, 2310, 3120 * MB),
        summary(&program("Krita", "Krita Foundation", "5.2.6"), "Antes", 9 * DAY, 1204, 740 * MB),
        summary(&program("Skype", "Skype Technologies", "8.138"), "Depois", 31 * DAY, 6, 2 * MB),
        summary(&program("Skype", "Skype Technologies", "8.138"), "Antes", 31 * DAY + 900, 384, 96 * MB),
    ];
    data.history_rev += 1;
    data.selected_program = Some(removed.clone());
    data.baseline = data.history.get(1).cloned();
    let mut files = Vec::new();
    for i in 0..148u64 {
        let (dir, name, state) = match i % 5 {
            0 => ("Storage", format!("{:08x}.file", (i + 7) * 739_391), "Permaneceu"),
            1 => ("Browser\\Cache", format!("f_{i:06x}"), "Permaneceu"),
            2 => ("Data", format!("{:08x}.file", i * 517_907), "Modificado"),
            3 => ("Storage", format!("{:08x}.file", i * 901_133), "Permaneceu"),
            _ => ("logs", format!("spotify-{i:03}.log"), "Encontrado depois"),
        };
        files.push(FileEntry {
            path: format!(r"{USER}\AppData\Local\Spotify\{dir}\{name}"),
            bytes: (i * 7919 % 37 + 1) * 161_000,
            modified: now - (i % 60) * DAY,
            state: state.into(),
            evidence: "Nome do programa no caminho".into(),
            other_programs: if i == 7 { vec!["OBS Studio".into()] } else { vec![] },
        });
    }
    let snapshot = Snapshot {
        schema: 2,
        program: removed,
        phase: "Depois".into(),
        timestamp: now - 60 * 12,
        terms: vec![],
        internal_names: vec![],
        direct_paths: vec![],
        files,
        registry: (0..6)
            .map(|i| RegistryEntry {
                path: format!(r"HKCU\Software\Spotify\Perfil{i}"),
                value_name: "Pasta".into(),
                reason: "Nome do programa".into(),
                confirmed: true,
                state: String::new(),
            })
            .collect(),
        issues: vec![],
        removed_files: 2162,
        registered: false,
        examined: 248_310,
    };
    data.result = Some(Arc::new(snapshot));
    data.result_path = data.history.first().map(|h| h.path.clone());
    data.result_rev += 1;

    data.registry_report = Some(registry());
    data.registry_rev += 1;
    data.registry_selected_origin = Some("spotify".into());
    disk(data);
}

fn registry() -> RegistryAuditReport {
    use RegistryCategory as C;
    use RegistryHive::{Hkcu, Hklm};
    let roaming = format!(r"{USER}\AppData\Roaming");
    let rows: Vec<(RegistryHive, RegistryCategory, &str, String, String, &str, String)> = vec![
        (Hkcu, C::Startup, r"Software\Microsoft\Windows\CurrentVersion\Run", "Spotify".into(), format!(r"{roaming}\Spotify\Spotify.exe"), "Spotify", "Entrada de inicialização \"Spotify\" aponta para arquivo ausente".into()),
        (Hkcu, C::Uninstall, r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Spotify", String::new(), format!(r"{roaming}\Spotify"), "Spotify", "Pasta de instalação e desinstalador ausentes em disco fixo".into()),
        (Hkcu, C::ComFileTypes, r"Software\Classes\Applications\Spotify.exe", String::new(), format!(r"{roaming}\Spotify\Spotify.exe"), "Spotify", "Associação de aplicativo (\"Spotify.exe\") aponta para executável ausente".into()),
        (Hkcu, C::PathCaches, r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache", format!(r"{roaming}\Spotify\Spotify.exe.FriendlyAppName"), format!(r"{roaming}\Spotify\Spotify.exe"), "Spotify", "Entrada MuiCache para executável removido".into()),
        (Hkcu, C::PathCaches, r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache", format!(r"{roaming}\Spotify\Spotify.exe.ApplicationCompany"), format!(r"{roaming}\Spotify\Spotify.exe"), "Spotify", "Entrada MuiCache para executável removido".into()),
        (Hklm, C::Uninstall, r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Audacity_is1", String::new(), r"C:\Program Files\Audacity".into(), "Audacity", "Pasta de instalação e desinstalador ausentes em disco fixo".into()),
        (Hklm, C::ComFileTypes, r"Software\Classes\Audacity.Project\shell\open\command", String::new(), r"C:\Program Files\Audacity\Audacity.exe".into(), "Audacity", "Associação de aplicativo (\"Audacity.exe\") aponta para executável ausente".into()),
        (Hklm, C::FirewallServices, r"SYSTEM\CurrentControlSet\Services\TeamViewer", String::new(), r"C:\Program Files\TeamViewer\TeamViewer_Service.exe".into(), "TeamViewer", "Serviço Win32 (\"TeamViewer\") aponta para executável ausente".into()),
        (Hkcu, C::AppPathsShared, r"Software\Microsoft\Windows\CurrentVersion\App Paths\Zoom.exe", String::new(), format!(r"{roaming}\Zoom\bin\Zoom.exe"), "Zoom", "Atalho App Paths (\"Zoom.exe\") aponta para executável ausente".into()),
        (Hkcu, C::PathCaches, r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache", format!(r"{roaming}\Zoom\bin\Zoom.exe.FriendlyAppName"), format!(r"{roaming}\Zoom\bin\Zoom.exe"), "Zoom", "Entrada MuiCache para executável removido".into()),
        (Hkcu, C::ContextMenu, r"Software\Classes\Directory\shell\FileZilla\command", String::new(), r"C:\Program Files\FileZilla FTP Client\filezilla.exe".into(), "FileZilla", "Comando de menu de contexto (\"Abrir no FileZilla\") aponta para executável ausente".into()),
        (Hkcu, C::PathCaches, r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers", r"C:\Program Files (x86)\Steam\steamapps\common\Valheim\valheim.exe".into(), r"C:\Program Files (x86)\Steam\steamapps\common\Valheim\valheim.exe".into(), "Valheim", "Configuração AppCompatFlags para executável removido".into()),
        (Hkcu, C::ContextMenu, r"Software\Classes\*\shell\ShareWithSkype\command", String::new(), r"C:\Program Files\Microsoft\Skype for Desktop\Skype.exe".into(), "Skype", "Comando de menu de contexto (\"Compartilhar com o Skype\") aponta para executável ausente".into()),
        (Hkcu, C::PathCaches, r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store", r"C:\Program Files\Microsoft\Skype for Desktop\Skype.exe".into(), r"C:\Program Files\Microsoft\Skype for Desktop\Skype.exe".into(), "Skype", "Histórico Compatibility Assistant para executável removido".into()),
    ];
    let items = rows
        .into_iter()
        .map(|(hive, category, subkey, value_name, missing_target, origin, reason)| {
            let target_kind = if value_name.is_empty() {
                RegistryTargetKind::WholeKey
            } else {
                RegistryTargetKind::SingleValue(value_name.clone())
            };
            DeadRegistryItem {
                id: format!("{}|{}|{}", hive.prefix(), subkey.to_lowercase(), value_name.to_lowercase()),
                hive,
                category,
                path: format!(r"{}\{subkey}", hive.prefix()),
                subkey: subkey.into(),
                value_name,
                target_kind,
                missing_target,
                origin_key: audit::normalized(origin),
                origin_name: origin.into(),
                reason,
                safe_to_clean_hkcu: hive == Hkcu,
                safe_to_clean_hklm: hive == Hklm,
            }
        })
        .collect();
    RegistryAuditReport {
        items,
        skipped_removable: 0,
        skipped_excluded: 12,
        skipped_ignored: 0,
        elapsed_ms: 840,
    }
}

fn batch(data: &AppData) -> PreparedBatch {
    let Some(report) = data.orphan_report.as_ref() else {
        return PreparedBatch {
            targets: vec![],
            skipped_errors: vec![],
            total_bytes: 0,
            total_files: 0,
            total_saves: 0,
        };
    };
    let targets: Vec<_> = report.groups[..2]
        .iter()
        .flat_map(|g| &g.folders)
        .map(|f| {
            CleanupTarget::OrphanFolder(cleanup::Plan {
                path: f.path.clone(),
                bytes: f.bytes,
                files: f.files,
                saves: f.saves,
                fingerprint: 0,
                owner: None,
            })
        })
        .collect();
    PreparedBatch {
        total_bytes: targets.iter().map(|t| t.plan().bytes).sum(),
        total_files: targets.iter().map(|t| t.plan().files).sum(),
        total_saves: targets.iter().map(|t| t.plan().saves).sum(),
        targets,
        skipped_errors: vec![(
            PathBuf::from(format!(r"{USER}\AppData\Local\Discord")),
            "A pasta parece estar ligada ao programa instalado Discord. Operação bloqueada.".into(),
        )],
    }
}

/// Folder, name pattern (`{}` = number), files, total in MB.
const DISK: &[(&str, &str, usize, u64)] = &[
    (r"Program Files (x86)\Steam\steamapps\common\Baldurs Gate 3\Data", "Textures_{}.pak", 34, 88_000),
    (r"Program Files (x86)\Steam\steamapps\common\Baldurs Gate 3\Data\Localization", "Voice_{}.pak", 8, 14_200),
    (r"Program Files (x86)\Steam\steamapps\common\Baldurs Gate 3\bin", "bg3_{}.dll", 120, 900),
    (r"Program Files (x86)\Steam\steamapps\common\ELDEN RING\Game", "Data{}.bdt", 9, 46_000),
    (r"Program Files (x86)\Steam\steamapps\common\ELDEN RING\Game\sd", "sound_{}.bnk", 40, 4_800),
    (r"Program Files (x86)\Steam\steamapps\common\Hades II\Content", "asset_{}.pkg", 60, 9_400),
    (r"Program Files (x86)\Steam\steamapps\common\Stardew Valley\Content", "map_{}.xnb", 900, 640),
    (r"Program Files (x86)\Steam\steamui", "ui_{}.js", 800, 420),
    (r"Program Files (x86)\Steam\package", "steam_{}.zip", 24, 510),
    (r"Program Files (x86)\Microsoft\Edge\Application", "msedge_{}.dll", 260, 1_900),
    (r"Users\Ana\Videos\OBS", "2026-11-{} 20-14-08.mkv", 14, 58_000),
    (r"Users\Ana\Videos\Viagem", "GX01{}.MP4", 22, 21_400),
    (r"Users\Ana\Pictures\2024", "IMG_{}.CR3", 640, 9_100),
    (r"Users\Ana\Pictures\2025", "IMG_{}.CR3", 810, 12_300),
    (r"Users\Ana\Pictures\2026", "IMG_{}.CR3", 520, 7_900),
    (r"Users\Ana\Downloads", "arquivo-{}.zip", 46, 9_800),
    (r"Users\Ana\Downloads", "ubuntu-26.04-desktop-{}.iso", 1, 6_100),
    (r"Users\Ana\Documents\Faculdade", "Aula {}.pdf", 320, 2_300),
    (r"Users\Ana\Documents\Projetos Blender", "cena-{}.blend", 38, 6_700),
    (r"Users\Ana\Music", "{}.flac", 410, 8_600),
    (r"Users\Ana\AppData\Local\Discord\app-1.0.9188", "parte_{}.dll", 160, 640),
    (r"Users\Ana\AppData\Local\slack\app-4.39.95", "parte_{}.dll", 188, 624),
    (r"Users\Ana\AppData\Local\slack\packages", "slack-{}.nupkg", 4, 214),
    (r"Users\Ana\AppData\Local\Mozilla\Firefox\Profiles\cache2", "entry_{}", 2100, 1_100),
    (r"Users\Ana\AppData\Local\NVIDIA\DXCache", "cache_{}.bin", 300, 3_400),
    (r"Users\Ana\AppData\Local\Temp", "tmp{}.tmp", 1400, 4_900),
    (r"Users\Ana\AppData\Local\Microsoft\Windows", "dados_{}.db", 600, 1_700),
    (r"Users\Ana\AppData\Local\Packages", "pacote_{}.dat", 700, 2_800),
    (r"Users\Ana\AppData\Roaming\Slack\Cache", "f_{}", 2000, 526),
    (r"Users\Ana\AppData\Roaming\discord\Cache", "f_{}", 1500, 690),
    (r"Users\Ana\AppData\Roaming\Notion", "f_{}", 407, 185),
    (r"Users\Ana\AppData\Roaming\Zoom\bin", "zoom_{}.dll", 214, 61),
    (r"Users\Ana\AppData\LocalLow\IronGate\Valheim", "mundo_{}.db", 15, 223),
    (r"Users\Public\Documents", "leia-{}.txt", 3, 1),
    (r"Windows\WinSxS", "componente_{}.dll", 2600, 11_800),
    (r"Windows\System32", "sistema_{}.dll", 2400, 8_200),
    (r"Windows\System32\DriverStore\FileRepository", "driver_{}.sys", 900, 4_600),
    (r"Windows\Installer", "{}.msi", 130, 2_900),
    (r"Windows\SysWOW64", "sistema_{}.dll", 1700, 1_900),
    (r"Windows\Fonts", "fonte_{}.ttf", 340, 370),
    (r"Program Files\Blender", "blender_{}.dll", 900, 1_190),
    (r"Program Files\GIMP", "gimp_{}.dll", 800, 1_240),
    (r"Program Files\LibreOffice", "office_{}.dll", 900, 780),
    (r"Program Files\Inkscape", "ink_{}.dll", 500, 530),
    (r"Program Files\OBS Studio", "obs_{}.dll", 400, 455),
    (r"Program Files\Mozilla Firefox", "ff_{}.dll", 90, 262),
    (r"Program Files\VLC media player", "vlc_{}.dll", 380, 185),
    (r"Program Files\WindowsApps", "app_{}.appx", 400, 3_900),
    (r"Program Files\7-Zip", "7z_{}.dll", 12, 5),
    (r"ProgramData\Package Cache", "instalador_{}.msi", 60, 2_100),
    (r"ProgramData\NVIDIA Corporation", "nv_{}.bin", 80, 1_300),
];

fn disk(data: &mut AppData) {
    let mut files: Vec<(String, u64)> = vec![
        ("pagefile.sys".into(), 8_192 * MB),
        ("hiberfil.sys".into(), 6_550 * MB),
        ("swapfile.sys".into(), 16 * MB),
    ];
    for &(folder, name, count, mb) in DISK {
        // Sizes fall slowly, as in real folders.
        let weight = |i: usize| 1.0 / (i as f64 + 3.0).powf(0.7) * (0.8 + (i * 7919 % 41) as f64 / 100.0);
        let sum: f64 = (0..count).map(weight).sum();
        for i in 0..count {
            let name = name.replace("{}", &format!("{:02}", i + 1));
            files.push((format!(r"{folder}\{name}"), (weight(i) / sum * (mb * MB) as f64) as u64));
        }
    }
    let files: Vec<(&str, u64)> = files.iter().map(|(p, b)| (p.as_str(), *b)).collect();
    let mut tree = disk_map::tree_of("C:", &files);
    tree.root_path = r"C:\".into();
    let used = tree.node(0).map_or(0, |n| n.bytes) + 6_200 * MB;
    tree.volume_used_bytes = Some(used);
    tree.denied_dirs = 84;
    tree.scanned_at = audit::now() - 60;
    let drive = |letter: &str, name: &str, total: u64, used: u64| DriveInfo {
        root: format!("{letter}\\"),
        label: letter.into(),
        volume_name: name.into(),
        total_bytes: total,
        free_bytes: total - used,
        used_bytes: used,
        is_removable: false,
    };
    data.disk_drives = vec![
        drive("C:", "Windows", 476 * 1024 * MB, used),
        drive("D:", "Backup", 931 * 1024 * MB, 846 * 1024 * MB),
    ];
    data.saved_map_timestamps.insert(r"C:\".into(), tree.scanned_at);
    data.disk_tree = Some(Arc::new(tree));
    data.disk_rev += 1;
}
