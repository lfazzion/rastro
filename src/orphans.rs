use crate::audit::{self, Program, RegistryEntry};
use crate::cleanup;
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    env, fs,
    os::windows::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::UNIX_EPOCH,
};
use walkdir::WalkDir;
use winreg::{RegKey, enums::*};

const FILE_ATTRIBUTE_SYSTEM: u32 = 0x4;
const PREVIEW_LIMIT: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Confidence {
    Likely,
    Review,
}

#[derive(Clone, Debug)]
pub struct PreviewEntry {
    pub name: String,
    pub is_dir: bool,
    pub bytes: u64,
    pub files: usize,
    pub has_saves: bool,
}

#[derive(Clone, Debug)]
pub struct OrphanFolder {
    pub path: PathBuf,
    pub location_label: String,
    pub bytes: u64,
    pub files: usize,
    pub saves: usize,
    pub has_exe: bool,
    pub last_modified: u64,
    pub preview: Vec<PreviewEntry>,
    pub maybe_installed: bool,
}

#[derive(Clone, Debug)]
pub struct OrphanGroup {
    pub key: String,
    pub display_name: String,
    pub folders: Vec<OrphanFolder>,
    pub total_bytes: u64,
    pub total_files: usize,
    pub total_saves: usize,
    pub has_exe: bool,
    pub last_modified: u64,
    pub confidence: Confidence,
    pub reason: String,
}

impl OrphanGroup {
    fn refresh_totals(&mut self) {
        self.total_bytes = self.folders.iter().map(|f| f.bytes).sum();
        self.total_files = self.folders.iter().map(|f| f.files).sum();
        self.total_saves = self.folders.iter().map(|f| f.saves).sum();
        self.has_exe = self.folders.iter().any(|f| f.has_exe);
        self.last_modified = self
            .folders
            .iter()
            .map(|f| f.last_modified)
            .max()
            .unwrap_or(0);
    }
}

#[derive(Clone, Debug)]
pub struct OrphanReport {
    pub groups: Vec<OrphanGroup>,
    pub stale_programs: Vec<Program>,
    pub scanned_roots: usize,
    pub skipped_installed: usize,
    pub skipped_system: usize,
    pub skipped_ignored: usize,
    pub issues: Vec<String>,
}

impl OrphanReport {
    /// Drops the folders that no longer qualify, keeping group totals consistent.
    pub fn retain_folders(&mut self, keep: impl Fn(&OrphanFolder) -> bool) {
        for group in &mut self.groups {
            let before = group.folders.len();
            group.folders.retain(&keep);
            if group.folders.len() != before {
                group.refresh_totals();
            }
        }
        self.groups.retain(|g| !g.folders.is_empty());
    }
}

#[derive(Clone, Debug)]
pub struct NameSearchResult {
    pub query: String,
    pub folders: Vec<OrphanFolder>,
    pub loose_files: Vec<LooseFile>,
    pub registry: Vec<RegistryEntry>,
    pub issues: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct LooseFile {
    pub path: PathBuf,
    pub bytes: u64,
    pub last_modified: u64,
}

/// Strictly OS, hardware/driver, and core runtime folders that should never be
/// flagged automatically as orphaned leftovers. Third-party apps (Adobe, Riot,
/// Unity, etc.) are matched dynamically against actually installed software.
pub fn is_protected_folder(raw_name: &str) -> bool {
    let trimmed = raw_name.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('.')
        || trimmed.starts_with('{')
        || trimmed.starts_with('$')
    {
        return true;
    }
    let n = audit::normalized(trimmed);
    if n.len() < 3 {
        return true;
    }

    const PROTECTED_PREFIXES: &[&str] = &[
        "microsoft",
        "windows",
        "visualstudio",
        "nvidia",
        "amd",
        "regid199106",
        "packagemanagement",
    ];
    if PROTECTED_PREFIXES.iter().any(|p| n.starts_with(p)) || is_intel_folder(trimmed) {
        return true;
    }

    const PROTECTED: &[&str] = &[
        // Windows internals & caches
        "packages",
        "temp",
        "tmp",
        "comms",
        "connecteddevicesplatform",
        "d3dscache",
        "diagnostics",
        "elevateddiagnostics",
        "history",
        "inetcache",
        "inetcookies",
        "low",
        "locallow",
        "peerdistrepub",
        "placeholdertilelogofolder",
        "publishers",
        "startmenu",
        "speech",
        "toastnotificationmanagercompat",
        "virtualstore",
        "webcache",
        "winrt",
        "crashdumps",
        "fontcache",
        "iconcache",
        "identitycrl",
        "applicationdata",
        "appdata",
        "common",
        "commonfiles",
        "packagecache",
        "programs",
        "templates",
        "themes",
        "desktop",
        "downloads",
        "documents",
        "onedrive",
        "assembly",
        "cryptneturlcache",
        "dbg",
        "default",
        "public",
        "usoshared",
        "usoprivate",
        "softwaredistribution",
        "ssh",
        "whesvc",
        "nefcon",
        "setup",
        "squirreltemp",
        "squirrel",
        "velopack",
        "cache",
        "caches",
        "logs",
        "backup",
        "backups",
        "savedgames",
        "mygames",
        "favorites",
        "links",
        "music",
        "pictures",
        "videos",
        // Hardware & drivers
        "ati",
        "realtek",
        "dell",
        "hp",
        "hewlettpackard",
        "lenovo",
        "asus",
        "asustek",
        "gigabyte",
        "msi",
        "vulkan",
        "khronos",
        "directx",
        "opengl",
        "comgr",
        // Shared runtimes / SDKs / Rastro itself
        "cef",
        "cefsharp",
        "electron",
        "dotnet",
        "nuget",
        "npm",
        "npmcache",
        "yarn",
        "pnpm",
        "pip",
        "python",
        "cargo",
        "rustup",
        "node",
        "nodejs",
        "rastro",
        "crashreportclient",
        "easyanticheat",
        "battleye",
        "unrealengine",
        "redengine",
        "modio",
        "packer",
        "packercrashcanary",
        "steamworksshared",
        "steamcontrollerconfigs",
    ];
    PROTECTED.contains(&n.as_str())
}

/// "Intel", "Intel Corporation" or "IntelGraphics", but not unrelated names such as "IntelliJ".
fn is_intel_folder(name: &str) -> bool {
    let lower = name.to_lowercase();
    lower.strip_prefix("intel").is_some_and(|rest| {
        !rest.starts_with(char::is_alphanumeric)
            || ["graphics", "driver", "arc"]
                .iter()
                .any(|known| rest.starts_with(known))
    })
}

/// Strip common auxiliary suffixes like `-updater`, `-hook`, `-data`, `_components`, `.setup`.
fn strip_aux_suffix(raw: &str) -> String {
    let mut s = raw.trim().to_lowercase();
    for suffix in [
        "-app-updater",
        "-updater",
        "_updater",
        " updater",
        "-hook",
        "_hook",
        "-data",
        "_data",
        "-3p",
        "-ux",
        "_components",
        "-components",
        ".setup",
        " setup",
        "-setup",
        "_setup",
        "-cache",
        "_cache",
    ] {
        if let Some(stripped) = s.strip_suffix(suffix)
            && stripped.len() >= 3
        {
            s = stripped.to_owned();
        }
    }
    s
}

/// Extract candidate normalized tokens from a folder name, including reverse-DNS
/// segments (e.g. `dev.stormix.deadlock-mod-manager` -> `deadlockmodmanager`)
/// and suffix-stripped variants (e.g. `vortex-updater` -> `vortex`).
fn folder_variants(raw_folder_name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let base = audit::normalized(raw_folder_name);
    if !base.is_empty() {
        out.push(base);
    }
    let stripped = audit::normalized(&strip_aux_suffix(raw_folder_name));
    if stripped.len() >= 3 && !out.contains(&stripped) {
        out.push(stripped);
    }
    // Strip trailing UUID/hash suffix like `Mozilla-1de4eec8-...`
    if let Some((prefix, rest)) = raw_folder_name.split_once('-')
        && rest.len() >= 12
        && prefix.len() >= 4
    {
        let p = audit::normalized(prefix);
        if p.len() >= 4 && !out.contains(&p) {
            out.push(p);
        }
    }
    // Reverse-DNS bundle IDs like com.epicgames.eglv2 or dev.stormix.deadlock-mod-manager
    let lower = raw_folder_name.to_lowercase();
    if lower.starts_with("com.")
        || lower.starts_with("dev.")
        || lower.starts_with("org.")
        || lower.starts_with("io.")
        || lower.starts_with("net.")
        || lower.starts_with("app.")
    {
        for part in raw_folder_name.split('.').skip(1) {
            let p = audit::normalized(&strip_aux_suffix(part));
            if p.len() >= 4
                && !matches!(p.as_str(), "setup" | "client" | "desktop" | "windows")
                && !out.contains(&p)
            {
                out.push(p);
            }
        }
    }
    out
}

/// Extracts a clean executable or directory path from Windows Registry values such as
/// `DisplayIcon` (`"C:\App\app.exe",0`) or `UninstallString` (`"C:\App\unins000.exe" /SILENT`).
pub fn extract_command_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = if let Some(after_quote) = trimmed.strip_prefix('"') {
        after_quote.split('"').next().unwrap_or("").trim()
    } else {
        let end = audit::executable_end(
            trimmed,
            &[".exe", ".ico", ".dll", ".bat", ".cmd", ".msi"],
        );
        match end {
            Some(end) => &trimmed[..end],
            None => trimmed.split(',').next().unwrap_or(trimmed).trim(),
        }
    };

    if candidate.is_empty() {
        return None;
    }
    let expanded = audit::expand_env(candidate);
    let lower_name = Path::new(&expanded)
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_lowercase)
        .unwrap_or_default();
    if matches!(
        lower_name.as_str(),
        "msiexec.exe"
            | "rundll32.exe"
            | "cmd.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "regsvr32.exe"
            | "control.exe"
            | "explorer.exe"
            | "wscript.exe"
            | "cscript.exe"
    ) {
        return None;
    }
    Some(audit::clean_path_str(&expanded))
}

fn is_generic_game_subdir(name: &str) -> bool {
    let n = audit::normalized(name);
    if n.starts_with("saved") || n.starts_with("webcache") || n.starts_with("cache") {
        return true;
    }
    matches!(
        n.as_str(),
        "engine"
            | "binaries"
            | "content"
            | "data"
            | "saved"
            | "logs"
            | "config"
            | "plugins"
            | "redist"
            | "commonredist"
            | "directx"
            | "vcredist"
            | "support"
            | "docs"
            | "mods"
            | "assets"
            | "resources"
            | "locales"
            | "win64"
            | "win32"
            | "x64"
            | "x86"
            | "shaders"
            | "movies"
            | "audio"
            | "sound"
            | "video"
            | "installers"
            | "easyanticheat"
            | "battleye"
            | "steam"
            | "steamcloud"
            | "savegames"
            | "savedata"
            | "userdata"
            | "persistentdownloaddir"
            | "crashreportclient"
    )
}

/// Platform, launcher, and shared runtime names that should never claim ownership
/// of an arbitrary app folder just because a child directory embeds the name
/// (e.g. `AppData\Local\JOGO2\Saved_Steam` must not be attributed to Steam).
fn is_shared_platform_name(norm_app: &str) -> bool {
    matches!(
        norm_app,
        "steam"
            | "epic"
            | "epicgames"
            | "epicgameslauncher"
            | "gog"
            | "goggalaxy"
            | "xbox"
            | "xboxapp"
            | "origin"
            | "eaapp"
            | "ubisoft"
            | "uplay"
            | "ubisoftconnect"
            | "battlenet"
            | "windows"
            | "microsoft"
            | "directx"
            | "vulkan"
            | "unity"
            | "unreal"
            | "chrome"
            | "chromium"
            | "firefox"
            | "edge"
            | "electron"
            | "discord"
            | "overwolf"
    )
}

#[derive(Default)]
pub struct InstalledFootprint {
    pub exact_tokens: HashSet<String>,
    pub app_names: Vec<String>,
    pub publishers: Vec<String>,
    pub installed_paths: Vec<String>,
}

impl InstalledFootprint {
    pub fn collect(apps: &[Program]) -> Self {
        let mut fp = Self::default();
        let mut stale_keys = HashSet::new();
        for app in apps {
            if app.stale {
                stale_keys.insert(app.key.to_lowercase());
                continue;
            }
            fp.add_name(&app.name);
            fp.add_publisher(&app.publisher);
            fp.add_token(&app.key);
            fp.add_installed_path(&app.location);
        }
        fp.collect_uninstall_extra_fields(&stale_keys);
        fp.collect_appx_packages();
        fp.collect_program_dirs();
        fp.collect_start_menu_shortcuts();
        fp.collect_path_env_dirs();
        fp.collect_command_line_tools();
        fp.collect_steam_installed();
        fp.collect_epic_installed();
        fp.collect_gog_installed();
        fp.collect_xbox_installed();
        fp.collect_ubisoft_installed();
        fp.collect_ea_installed();
        fp.collect_battlenet_installed();
        fp.collect_unity_hub_projects();
        fp
    }

    #[cfg(test)]
    pub fn from_programs_only(apps: &[Program]) -> Self {
        let mut fp = Self::default();
        for app in apps {
            fp.add_name(&app.name);
            fp.add_publisher(&app.publisher);
            fp.add_token(&app.key);
            fp.add_installed_path(&app.location);
        }
        fp
    }

    fn add_token(&mut self, raw: &str) {
        let n = audit::normalized(raw);
        if n.len() >= 3 {
            self.exact_tokens.insert(n);
        }
    }

    fn add_name(&mut self, raw: &str) {
        let n = audit::normalized(raw);
        if n.len() >= 3 {
            self.exact_tokens.insert(n.clone());
            self.app_names.push(n);
        }
        if let Some(before_paren) = raw.split('(').next() {
            let bp = audit::normalized(before_paren);
            if bp.len() >= 4 {
                self.exact_tokens.insert(bp.clone());
                self.app_names.push(bp);
            }
        }
        // Strip trailing version numbers (e.g. "LocalSend versão 1.18.2", "Unity 6000.3.25f1")
        let first_word = raw.split_whitespace().next().unwrap_or("");
        let fw = audit::normalized(first_word);
        if fw.len() >= 5
            && !matches!(
                fw.as_str(),
                "microsoft"
                    | "windows"
                    | "project"
                    | "super"
                    | "universal"
                    | "application"
                    | "visual"
                    | "runtime"
                    | "driver"
                    | "update"
                    | "server"
                    | "client"
                    | "player"
                    | "studio"
                    | "system"
                    | "gaming"
                    | "launcher"
                    | "helper"
                    | "service"
                    | "installer"
                    | "manager"
                    | "media"
                    | "audio"
                    | "video"
                    | "tools"
                    | "common"
                    | "desktop"
                    | "mobile"
                    | "viewer"
                    | "editor"
                    | "reader"
            )
        {
            self.exact_tokens.insert(fw.clone());
            if fw.len() >= 7 {
                self.app_names.push(fw);
            }
        }
        let stripped = audit::normalized(&strip_aux_suffix(raw));
        if stripped.len() >= 4 {
            self.exact_tokens.insert(stripped.clone());
            self.app_names.push(stripped);
        }
    }

    fn add_publisher(&mut self, raw: &str) {
        let n = audit::normalized(raw);
        if n.len() >= 4 {
            self.exact_tokens.insert(n.clone());
            self.publishers.push(n);
        }
        let cleaned = raw
            .replace("Inc.", "")
            .replace("Inc", "")
            .replace("LLC", "")
            .replace("Ltd.", "")
            .replace("Ltd", "")
            .replace("Corp.", "")
            .replace("Corporation", "")
            .replace("GmbH", "")
            .replace("Co.", "")
            .replace("Technologies", "")
            .replace("Software", "")
            .replace("ApS", "");
        let cn = audit::normalized(&cleaned);
        if cn.len() >= 4 {
            self.exact_tokens.insert(cn.clone());
            self.publishers.push(cn);
        }
    }

    fn add_installed_path(&mut self, raw_path: &str) {
        let Some(cleaned) = extract_command_path(raw_path) else {
            return;
        };
        if Path::new(&cleaned).is_absolute() {
            self.installed_paths.push(cleaned.clone());
        }
        let path = Path::new(&cleaned);
        if let Some(stem) = path.file_stem().and_then(|s| s.to_str())
            && !matches!(
                audit::normalized(stem).as_str(),
                "uninstall" | "uninstaller" | "unins000" | "setup" | "update" | "updater" | "launcher"
            )
        {
            self.add_token(stem);
        }
        if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
            let norm_name = audit::normalized(name);
            if !matches!(
                norm_name.as_str(),
                "uninstallexe" | "unins000exe" | "updateexe" | "setupexe"
            ) {
                self.add_token(name);
                let alpha_prefix: String =
                    name.chars().take_while(|c| c.is_alphabetic()).collect();
                if alpha_prefix.len() >= 6
                    && !matches!(
                        alpha_prefix.to_lowercase().as_str(),
                        "uninstall" | "uninstaller" | "update" | "updater" | "launcher"
                    )
                {
                    self.add_token(&alpha_prefix);
                }
            }
        }
        if let Some(parent_name) = path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            && !is_protected_folder(parent_name)
            && !is_generic_game_subdir(parent_name)
        {
            self.add_token(parent_name);
        }
    }

    fn add_game_dir_tokens(&mut self, game_dir: &Path) {
        if !game_dir.is_dir() {
            return;
        }
        self.add_installed_path(&game_dir.to_string_lossy());
        if let Ok(children) = fs::read_dir(game_dir) {
            for child in children.flatten() {
                let cp = child.path();
                if cp.is_dir() {
                    if let Some(sub) = cp.file_name().and_then(|s| s.to_str())
                        && sub.len() >= 5
                        && !is_generic_game_subdir(sub)
                        && !is_protected_folder(sub)
                    {
                        self.add_token(sub);
                    }
                } else if cp
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
                    && let Some(stem) = cp.file_stem().and_then(|s| s.to_str())
                    && stem.len() >= 5
                {
                    self.add_token(stem);
                }
            }
        }
    }

    fn collect_uninstall_extra_fields(&mut self, stale_keys: &HashSet<String>) {
        for (hive, flags) in [
            (HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY),
            (HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY),
            (HKEY_CURRENT_USER, KEY_WOW64_64KEY),
            (HKEY_CURRENT_USER, KEY_WOW64_32KEY),
        ] {
            let base = "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall";
            let Ok(root) = RegKey::predef(hive).open_subkey_with_flags(base, KEY_READ | flags)
            else {
                continue;
            };
            for name in root.enum_keys().flatten() {
                if stale_keys.contains(&name.to_lowercase()) {
                    continue;
                }
                let Ok(key) = root.open_subkey_with_flags(&name, KEY_READ | flags) else {
                    continue;
                };
                if let Ok(icon) = key.get_value::<String, _>("DisplayIcon")
                    && let Some(p) = extract_command_path(&icon)
                    && Path::new(&p).parent().is_some_and(Path::is_dir)
                {
                    self.add_installed_path(&p);
                }
                if let Ok(uninst) = key.get_value::<String, _>("UninstallString")
                    && let Some(p) = extract_command_path(&uninst)
                    && Path::new(&p).parent().is_some_and(Path::is_dir)
                {
                    self.add_installed_path(&p);
                }
            }
        }
    }

    fn collect_appx_packages(&mut self) {
        let base = "Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\Repository\\Packages";
        let Ok(root) = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(base, KEY_READ)
        else {
            return;
        };
        for pkg in root.enum_keys().flatten() {
            let prefix = pkg.split('_').next().unwrap_or(&pkg);
            self.add_token(prefix);
            for part in prefix.split('.') {
                if part.len() >= 5 {
                    self.add_token(part);
                }
            }
        }
    }

    fn collect_program_dirs(&mut self) {
        let mut dirs = Vec::new();
        for var in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Some(p) = env::var_os(var) {
                dirs.push(PathBuf::from(p));
            }
        }
        if let Some(p) = env::var_os("LOCALAPPDATA") {
            dirs.push(PathBuf::from(p).join("Programs"));
        }
        if let Some(p) = env::var_os("USERPROFILE") {
            dirs.push(PathBuf::from(p).join("scoop").join("apps"));
        }
        for dir in dirs {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                if entry.file_type().is_ok_and(|ft| ft.is_dir())
                    && let Some(name) = entry.file_name().to_str()
                {
                    self.add_name(name);
                }
            }
        }
    }

    fn collect_start_menu_shortcuts(&mut self) {
        let mut menus = Vec::new();
        if let Some(p) = env::var_os("APPDATA") {
            menus.push(
                PathBuf::from(p)
                    .join("Microsoft")
                    .join("Windows")
                    .join("Start Menu")
                    .join("Programs"),
            );
        }
        if let Some(p) = env::var_os("ProgramData") {
            menus.push(
                PathBuf::from(p)
                    .join("Microsoft")
                    .join("Windows")
                    .join("Start Menu")
                    .join("Programs"),
            );
        }

        // Initialize COM once on this worker thread to validate `.lnk` shortcut targets
        // so stale/broken shortcuts from uninstalled apps don't hide real leftovers.
        let _com = audit::ComApartment::enter();

        for menu in menus {
            if !menu.is_dir() {
                continue;
            }
            for entry in WalkDir::new(&menu)
                .max_depth(3)
                .follow_links(false)
                .into_iter()
                .flatten()
            {
                let path = entry.path();
                if !path
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("lnk"))
                {
                    continue;
                }
                let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                let lower_stem = stem.to_lowercase();
                if lower_stem.contains("uninstall") || lower_stem.contains("desinstal") {
                    continue;
                }
                match resolve_lnk_target(path) {
                    LnkResolution::Valid(target) => {
                        self.add_name(stem);
                        self.add_installed_path(&target);
                    }
                    LnkResolution::Broken => {
                        // Stale Start Menu shortcut pointing to a deleted executable — ignore!
                    }
                    LnkResolution::NoFile => {
                        // UWP/AppX/MSI advertised shortcut without a Win32 path — keep safely.
                        self.add_name(stem);
                    }
                }
            }
        }
    }

    fn collect_path_env_dirs(&mut self) {
        let Some(path_var) = env::var_os("PATH") else {
            return;
        };
        for dir in env::split_paths(&path_var) {
            if !dir.is_dir() {
                continue;
            }
            for ancestor in dir.ancestors().take(2) {
                if let Some(name) = ancestor.file_name().and_then(|s| s.to_str()) {
                    let n = audit::normalized(name);
                    if n.len() >= 4
                        && !matches!(
                            n.as_str(),
                            "bin"
                                | "cmd"
                                | "usr"
                                | "sbin"
                                | "scripts"
                                | "tools"
                                | "system32"
                                | "windows"
                                | "users"
                        )
                        && !is_protected_folder(name)
                    {
                        self.add_token(name);
                    }
                }
            }
        }
    }

    /// Command-line tools rarely register an uninstaller, so their data folders would look orphaned.
    fn collect_command_line_tools(&mut self) {
        let under = |var: &str, parts: &[&str]| {
            env::var_os(var).map(|base| {
                let mut path = PathBuf::from(base);
                path.extend(parts);
                path
            })
        };
        let executables = [
            under("USERPROFILE", &[".local", "bin"]),
            under("USERPROFILE", &[".cargo", "bin"]),
            under("USERPROFILE", &[".bun", "bin"]),
            under("USERPROFILE", &["go", "bin"]),
            under("USERPROFILE", &[".dotnet", "tools"]),
            under("APPDATA", &["npm"]),
            under("LOCALAPPDATA", &["Microsoft", "WinGet", "Links"]),
            under("ProgramData", &["chocolatey", "bin"]),
        ];
        for dir in executables.into_iter().flatten() {
            for path in child_paths(&dir) {
                let is_command = path.extension().is_some_and(|ext| {
                    ["exe", "cmd", "bat"]
                        .iter()
                        .any(|known| ext.eq_ignore_ascii_case(known))
                });
                if is_command && let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    self.add_name(stem);
                }
            }
        }

        let packages = [
            under("APPDATA", &["npm", "node_modules"]),
            under("LOCALAPPDATA", &["Microsoft", "WinGet", "Packages"]),
            under("ProgramData", &["chocolatey", "lib"]),
            under("USERPROFILE", &["pipx", "venvs"]),
        ];
        for dir in packages.into_iter().flatten() {
            for path in child_paths(&dir) {
                let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if name.starts_with('@') {
                    for scoped in child_paths(&path) {
                        if let Some(name) = scoped.file_name().and_then(|s| s.to_str()) {
                            self.add_name(name);
                        }
                    }
                    continue;
                }
                // WinGet folders look like `Publisher.App_Microsoft.Winget.Source_8wekyb3d8bbwe`.
                let id = name.split("_Microsoft.Winget").next().unwrap_or(name);
                self.add_name(id.rsplit('.').next().unwrap_or(id));
                self.add_name(id);
            }
        }
    }

    fn collect_steam_installed(&mut self) {
        for lib in audit::steam_library_roots() {
            let steamapps = lib.join("steamapps");
            let common = steamapps.join("common");
            let Ok(entries) = fs::read_dir(&steamapps) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let fname = entry.file_name().to_string_lossy().to_lowercase();
                if !fname.starts_with("appmanifest_") || !fname.ends_with(".acf") {
                    continue;
                }
                let Ok(text) = fs::read_to_string(&path) else {
                    continue;
                };
                if let Some(name) = extract_acf_field(&text, "name") {
                    self.add_name(&name);
                }
                if let Some(installdir) = extract_acf_field(&text, "installdir") {
                    self.add_name(&installdir);
                    let game_dir = common.join(&installdir);
                    self.add_game_dir_tokens(&game_dir);
                }
            }
        }
    }

    fn collect_epic_installed(&mut self) {
        // 1. Legacy Epic Games Launcher manifests (ProgramData\Epic\EpicGamesLauncher\Data\Manifests\*.item)
        if let Some(pd) = env::var_os("ProgramData") {
            let manifests = PathBuf::from(&pd)
                .join("Epic")
                .join("EpicGamesLauncher")
                .join("Data")
                .join("Manifests");
            if let Ok(entries) = fs::read_dir(&manifests) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path
                        .extension()
                        .is_some_and(|e| e.eq_ignore_ascii_case("item"))
                        && let Ok(data) = fs::read(&path)
                        && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&data)
                    {
                        let install_loc = val.get("InstallLocation").and_then(|v| v.as_str());
                        if install_loc.is_some_and(|d| !Path::new(d).is_dir()) {
                            continue;
                        }
                        if let Some(dir) = install_loc {
                            self.add_game_dir_tokens(Path::new(dir));
                        }
                        for field in ["DisplayName", "AppName", "MainGameAppName"] {
                            if let Some(s) = val.get(field).and_then(|v| v.as_str()) {
                                self.add_name(s);
                            }
                        }
                    }
                }
            }
        }

        // 2. Epic Games Launcher v2 (LocalAppData\com.epicgames.eglv2\installations.jsonl)
        if let Some(local) = env::var_os("LOCALAPPDATA") {
            let jsonl = PathBuf::from(local)
                .join("com.epicgames.eglv2")
                .join("installations.jsonl");
            if let Ok(text) = fs::read_to_string(&jsonl) {
                for line in text.lines() {
                    let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
                        continue;
                    };
                    let Some(dir) = val.get("dir").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    let dir_path = Path::new(dir);
                    if !dir_path.is_dir() {
                        continue;
                    }
                    self.add_game_dir_tokens(dir_path);
                    if let Some(artifact) = val.get("artifactId").and_then(|v| v.as_str()) {
                        self.add_name(artifact);
                    }
                    if let Some(launch) = val.get("launchExecutable").and_then(|v| v.as_str())
                        && let Some(first_seg) = launch.split(['/', '\\']).next()
                        && first_seg.len() >= 4
                        && !is_generic_game_subdir(first_seg)
                    {
                        self.add_token(first_seg);
                    }
                }
            }
        }
    }

    fn collect_gog_installed(&mut self) {
        for flags in [KEY_WOW64_32KEY, KEY_WOW64_64KEY] {
            let Ok(root) = RegKey::predef(HKEY_LOCAL_MACHINE)
                .open_subkey_with_flags("SOFTWARE\\GOG.com\\Games", KEY_READ | flags)
            else {
                continue;
            };
            for sub in root.enum_keys().flatten() {
                let Ok(key) = root.open_subkey_with_flags(&sub, KEY_READ | flags) else {
                    continue;
                };
                let path_str = key.get_value::<String, _>("path").unwrap_or_default();
                let dir = Path::new(path_str.trim());
                if !path_str.trim().is_empty() && !dir.is_dir() {
                    continue;
                }
                if let Ok(name) = key.get_value::<String, _>("gameName") {
                    self.add_name(&name);
                }
                if dir.is_dir() {
                    self.add_game_dir_tokens(dir);
                }
            }
        }
    }

    fn collect_xbox_installed(&mut self) {
        let mut xbox_roots = Vec::new();
        for drive in b'C'..=b'Z' {
            let root = PathBuf::from(format!("{}:\\", drive as char));
            if !root.is_dir() {
                continue;
            }
            let gaming_root = root.join(".GamingRoot");
            if let Ok(bytes) = fs::read(&gaming_root)
                && let Some(folder) = parse_gaming_root_folder(&bytes)
            {
                xbox_roots.push(root.join(folder));
            }
            let default_dir = root.join("XboxGames");
            if default_dir.is_dir() {
                xbox_roots.push(default_dir);
            }
        }
        let mut seen = HashSet::new();
        for dir in xbox_roots {
            if !dir.is_dir() || !seen.insert(dir.to_string_lossy().to_lowercase()) {
                continue;
            }
            if let Ok(entries) = fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    let game_dir = entry.path();
                    if !game_dir.is_dir() {
                        continue;
                    }
                    if let Some(name) = game_dir.file_name().and_then(|s| s.to_str()) {
                        self.add_name(name);
                    }
                    self.add_game_dir_tokens(&game_dir);
                    let content = game_dir.join("Content");
                    if content.is_dir() {
                        self.add_game_dir_tokens(&content);
                    }
                }
            }
        }
    }

    fn collect_ubisoft_installed(&mut self) {
        for flags in [KEY_WOW64_32KEY, KEY_WOW64_64KEY] {
            let Ok(root) = RegKey::predef(HKEY_LOCAL_MACHINE)
                .open_subkey_with_flags("SOFTWARE\\Ubisoft\\Launcher\\Installs", KEY_READ | flags)
            else {
                continue;
            };
            for sub in root.enum_keys().flatten() {
                let Ok(key) = root.open_subkey_with_flags(&sub, KEY_READ | flags) else {
                    continue;
                };
                if let Ok(dir_str) = key.get_value::<String, _>("InstallDir") {
                    let dir = Path::new(dir_str.trim());
                    if dir.is_dir() {
                        if let Some(name) = dir.file_name().and_then(|s| s.to_str()) {
                            self.add_name(name);
                        }
                        self.add_game_dir_tokens(dir);
                    }
                }
            }
        }
    }

    fn collect_ea_installed(&mut self) {
        for flags in [KEY_WOW64_32KEY, KEY_WOW64_64KEY] {
            let Ok(root) = RegKey::predef(HKEY_LOCAL_MACHINE)
                .open_subkey_with_flags("SOFTWARE\\Electronic Arts", KEY_READ | flags)
            else {
                continue;
            };
            for sub in root.enum_keys().flatten() {
                let Ok(key) = root.open_subkey_with_flags(&sub, KEY_READ | flags) else {
                    continue;
                };
                let dir_str = key
                    .get_value::<String, _>("Install Dir")
                    .or_else(|_| key.get_value::<String, _>("InstallDir"))
                    .unwrap_or_default();
                let dir = Path::new(dir_str.trim());
                if !dir_str.trim().is_empty() && dir.is_dir() {
                    self.add_name(&sub);
                    self.add_game_dir_tokens(dir);
                }
            }
        }
    }

    fn collect_battlenet_installed(&mut self) {
        for flags in [KEY_WOW64_32KEY, KEY_WOW64_64KEY] {
            let Ok(root) = RegKey::predef(HKEY_LOCAL_MACHINE)
                .open_subkey_with_flags("SOFTWARE\\Blizzard Entertainment", KEY_READ | flags)
            else {
                continue;
            };
            for sub in root.enum_keys().flatten() {
                let Ok(key) = root.open_subkey_with_flags(&sub, KEY_READ | flags) else {
                    continue;
                };
                let dir_str = key
                    .get_value::<String, _>("InstallPath")
                    .unwrap_or_default();
                let dir = Path::new(dir_str.trim());
                if !dir_str.trim().is_empty() && dir.is_dir() {
                    self.add_name(&sub);
                    self.add_game_dir_tokens(dir);
                }
            }
        }
    }

    /// Reads active Unity Hub development projects (`%APPDATA%\UnityHub\projects-v1.json`)
    /// whose project directory still exists on disk, so local `AppData\LocalLow\<Company>\<Project>`
    /// folders under active development are protected without hiding uninstalled Unity games.
    fn collect_unity_hub_projects(&mut self) {
        let Some(appdata) = env::var_os("APPDATA") else {
            return;
        };
        let path = PathBuf::from(appdata)
            .join("UnityHub")
            .join("projects-v1.json");
        let Ok(text) = fs::read_to_string(&path) else {
            return;
        };
        for (proj_dir, name) in parse_unity_hub_projects(&text) {
            if Path::new(&proj_dir).is_dir() {
                self.add_name(&name);
            }
        }
    }

    pub fn owns_folder(&self, folder_path: &Path, raw_folder_name: &str) -> bool {
        // 1. Direct path containment: if any installed app's location/icon/uninstaller
        // lives inside this folder (e.g. AppData\Local\imput\Helium\Application inside `imput`),
        // this folder is 100% owned by an installed app.
        let folder_str = folder_path.to_string_lossy();
        if self
            .installed_paths
            .iter()
            .any(|p| audit::inside(p, &folder_str))
        {
            return true;
        }
        if self.matches_folder(raw_folder_name) {
            return true;
        }
        // 2. Vendor/Studio wrapper folders (e.g. ESTUDIO\EstudioData\com.estudio.jogo2global)
        // within depth 2 matching an installed app name.
        for entry in WalkDir::new(folder_path)
            .min_depth(1)
            .max_depth(2)
            .follow_links(false)
            .into_iter()
            .flatten()
        {
            if !entry.file_type().is_dir() {
                continue;
            }
            if let Some(sub_name) = entry.file_name().to_str()
                && !is_generic_game_subdir(sub_name)
                && !is_protected_folder(sub_name)
                && self.matches_installed_app_name(sub_name)
            {
                return true;
            }
        }
        false
    }

    fn matches_installed_app_name(&self, raw_name: &str) -> bool {
        let variants = folder_variants(raw_name);
        for v in &variants {
            if v.len() < 5 {
                continue;
            }
            if self.app_names.iter().any(|app| {
                app.len() >= 5
                    && !is_shared_platform_name(app)
                    && (app == v || v.contains(app.as_str()))
            }) {
                return true;
            }
        }
        false
    }

    pub fn matches_folder(&self, raw_folder_name: &str) -> bool {
        let variants = folder_variants(raw_folder_name);
        if variants.is_empty() {
            return true;
        }
        for v in &variants {
            if is_protected_folder(v) || self.exact_tokens.contains(v) {
                return true;
            }
            if v.len() >= 5 {
                if self.app_names.iter().any(|app| {
                    app.contains(v.as_str()) || (app.len() >= 5 && v.contains(app.as_str()))
                }) {
                    return true;
                }
                if self.publishers.iter().any(|pub_name| {
                    pub_name.contains(v.as_str())
                        || (pub_name.len() >= 5 && v.contains(pub_name.as_str()))
                }) {
                    return true;
                }
            }
        }
        false
    }
}

enum LnkResolution {
    Valid(String),
    Broken,
    NoFile,
}

fn resolve_lnk_target(lnk_path: &Path) -> LnkResolution {
    use windows::{
        Win32::{
            System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance, IPersistFile, STGM_READ},
            UI::Shell::{IShellLinkW, SLGP_RAWPATH, ShellLink},
        },
        core::{Interface, PCWSTR},
    };
    unsafe {
        let Ok(link): Result<IShellLinkW, _> =
            CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)
        else {
            return LnkResolution::NoFile;
        };
        let Ok(persist): Result<IPersistFile, _> = link.cast() else {
            return LnkResolution::NoFile;
        };
        let wide: Vec<u16> = lnk_path.as_os_str().encode_wide().chain(Some(0)).collect();
        if persist.Load(PCWSTR(wide.as_ptr()), STGM_READ).is_err() {
            return LnkResolution::NoFile;
        }
        let mut buf = [0u16; 1024];
        if link
            .GetPath(&mut buf, std::ptr::null_mut(), SLGP_RAWPATH.0 as u32)
            .is_err()
        {
            return LnkResolution::NoFile;
        }
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        if len == 0 {
            return LnkResolution::NoFile;
        }
        let raw_target = String::from_utf16_lossy(&buf[..len]);
        let expanded = audit::expand_env(raw_target.trim());
        if expanded.is_empty() {
            return LnkResolution::NoFile;
        }
        if Path::new(&expanded).exists() {
            LnkResolution::Valid(expanded)
        } else {
            LnkResolution::Broken
        }
    }
}

/// Parses active project `(path, name)` pairs from `%APPDATA%\UnityHub\projects-v1.json`.
pub fn parse_unity_hub_projects(json_text: &str) -> Vec<(String, String)> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(json_text) else {
        return Vec::new();
    };
    let Some(data) = val.get("data").and_then(|d| d.as_object()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (key_path, entry) in data {
        let proj_path = entry
            .get("path")
            .and_then(|v| v.as_str())
            .unwrap_or(key_path.as_str());
        for field in ["title", "projectName"] {
            if let Some(name) = entry.get(field).and_then(|v| v.as_str())
                && !name.trim().is_empty()
            {
                out.push((proj_path.to_owned(), name.trim().to_owned()));
            }
        }
        if let Some(folder_name) = Path::new(proj_path).file_name().and_then(|n| n.to_str())
            && !folder_name.trim().is_empty()
        {
            out.push((proj_path.to_owned(), folder_name.trim().to_owned()));
        }
    }
    out
}

/// Parses Microsoft's `.GamingRoot` marker file (`RGBX\x01\x00\x00\x00` + UTF-16LE folder name).
pub fn parse_gaming_root_folder(bytes: &[u8]) -> Option<String> {
    if bytes.len() <= 8 || &bytes[0..4] != b"RGBX" {
        return None;
    }
    let words: Vec<u16> = bytes[8..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&b| u16::from_le_bytes(b))
        .take_while(|&w| w != 0)
        .collect();
    let folder = String::from_utf16_lossy(&words);
    let trimmed = folder.trim().trim_matches(['\\', '/']);
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

pub fn orphan_scan_roots() -> Vec<(String, PathBuf)> {
    let mut roots = Vec::new();
    if let Some(p) = env::var_os("APPDATA") {
        roots.push(("AppData\\Roaming".into(), PathBuf::from(p)));
    }
    if let Some(p) = env::var_os("LOCALAPPDATA") {
        roots.push(("AppData\\Local".into(), PathBuf::from(p)));
    }
    if let Some(p) = audit::known_folder(&windows::Win32::UI::Shell::FOLDERID_LocalAppDataLow) {
        roots.push(("AppData\\LocalLow".into(), p));
    } else if let Some(p) = env::var_os("USERPROFILE") {
        roots.push((
            "AppData\\LocalLow".into(),
            PathBuf::from(p).join("AppData").join("LocalLow"),
        ));
    }
    if let Some(p) = env::var_os("ProgramData") {
        roots.push(("ProgramData".into(), PathBuf::from(p)));
    }
    if let Some(docs) = audit::known_folder(&windows::Win32::UI::Shell::FOLDERID_Documents) {
        roots.push(("Documentos\\My Games".into(), docs.join("My Games")));
    } else if let Some(p) = env::var_os("USERPROFILE") {
        roots.push((
            "Documentos\\My Games".into(),
            PathBuf::from(p).join("Documents").join("My Games"),
        ));
    }
    if let Some(sg) = audit::known_folder(&windows::Win32::UI::Shell::FOLDERID_SavedGames) {
        roots.push(("Saved Games".into(), sg));
    } else if let Some(p) = env::var_os("USERPROFILE") {
        roots.push(("Saved Games".into(), PathBuf::from(p).join("Saved Games")));
    }

    for lib in audit::steam_library_roots() {
        let common = lib.join("steamapps").join("common");
        if common.is_dir() {
            roots.push(("Steam\\common".into(), common));
        }
    }

    let mut seen = HashSet::new();
    roots.retain(|(_, p)| {
        p.is_dir() && seen.insert(audit::clean_path_str(&p.to_string_lossy()).to_lowercase())
    });
    roots
}

fn extract_acf_field(text: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(&needle) {
            let value = rest.trim().trim_matches('"').replace("\\\\", "\\");
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    None
}

fn child_paths(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir)
        .map(|entries| entries.flatten().map(|e| e.path()).collect())
        .unwrap_or_default()
}

/// Folders touched this recently may belong to a program that is still in use.
const RECENT_USE_SECONDS: u64 = 7 * 24 * 60 * 60;

fn classify(saves: usize, has_exe: bool, last_modified: u64, now: u64) -> (Confidence, String) {
    if saves > 0 {
        (
            Confidence::Review,
            "Contém saves ou replays. Revise antes de remover.".into(),
        )
    } else if has_exe {
        (
            Confidence::Review,
            "Contém um executável. Pode ser um programa portátil ainda em uso.".into(),
        )
    } else if last_modified.saturating_add(RECENT_USE_SECONDS) > now {
        (
            Confidence::Review,
            "Modificada nos últimos 7 dias. Confirme que o programa não está mais em uso.".into(),
        )
    } else {
        (
            Confidence::Likely,
            "Nenhum programa instalado corresponde a esta pasta.".into(),
        )
    }
}

struct MeasuredFolder {
    bytes: u64,
    files: usize,
    saves: usize,
    has_exe: bool,
    last_modified: u64,
    preview: Vec<PreviewEntry>,
}

fn filetime_to_unix_secs(low: u32, high: u32) -> u64 {
    const WINDOWS_TO_UNIX_EPOCH_100NS: u64 = 116_444_736_000_000_000;
    let ticks = (u64::from(high) << 32) | u64::from(low);
    ticks.saturating_sub(WINDOWS_TO_UNIX_EPOCH_100NS) / 10_000_000
}

fn is_save_dir_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "savegames" | "saves" | "savedata" | "datastorage" | "demos" | "replays"
    )
}

fn is_save_file_name(name: &str) -> bool {
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| {
            e.eq_ignore_ascii_case("sav")
                || e.eq_ignore_ascii_case("save")
                || e.eq_ignore_ascii_case("replay")
        })
}

/// Measures a folder in one native `FindFirstFileExW` (`FindExInfoBasic` +
/// `FIND_FIRST_EX_LARGE_FETCH`) pass with zero per-file `PathBuf` or `HashMap` allocations,
/// computing size, file/save counts, portable `.exe` detection (depth <= 2),
/// and a preview with the 8 largest files/subfolders inside.
fn measure_folder(
    path: &Path,
    detect_portable_exe: bool,
    cancel: &AtomicBool,
    issues: &mut Vec<String>,
) -> Result<MeasuredFolder, String> {
    use crate::sizes;
    use windows::{
        Win32::{
            Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE},
            Storage::FileSystem::{
                FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FIND_FIRST_EX_LARGE_FETCH,
                FindClose, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW, FindNextFileW,
                WIN32_FIND_DATAW,
            },
        },
        core::PCWSTR,
    };

    let mut bytes = 0u64;
    let mut files = 0usize;
    let mut saves = 0usize;
    let mut has_exe = false;
    let mut latest = fs::symlink_metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);

    // Direct children indexed directly from the traversal stack (no HashMap / strip_prefix).
    let mut top_buckets: Vec<PreviewEntry> = Vec::new();
    let root_wide = sizes::to_extended_wide(&path.to_string_lossy());
    let root_in_save = cleanup::is_game_save(path);
    let mut stack: Vec<(Vec<u16>, usize, bool, Option<usize>)> =
        vec![(root_wide, 0, root_in_save, None)];
    let mut pattern: Vec<u16> = Vec::with_capacity(280);
    let mut find_data = WIN32_FIND_DATAW::default();

    while let Some((dir_wide, dir_depth, in_save_dir, bucket_idx)) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            return Err("Varredura cancelada.".into());
        }
        pattern.clear();
        pattern.extend_from_slice(&dir_wide);
        if pattern.last().copied() != Some(b'\\' as u16) {
            pattern.push(b'\\' as u16);
        }
        pattern.push(b'*' as u16);
        pattern.push(0);

        let handle = unsafe {
            FindFirstFileExW(
                PCWSTR(pattern.as_ptr()),
                FindExInfoBasic,
                (&raw mut find_data).cast(),
                FindExSearchNameMatch,
                None,
                FIND_FIRST_EX_LARGE_FETCH,
            )
        };
        let handle = match handle {
            Ok(h) if h != INVALID_HANDLE_VALUE => h,
            Ok(_) => continue,
            Err(err) => {
                let code = err.code().0 as u32 & 0xFFFF;
                if code != ERROR_FILE_NOT_FOUND.0
                    && code != ERROR_NO_MORE_FILES.0
                    && issues.len() < 30
                {
                    issues.push(format!("Não foi possível ler subpasta em {}", path.display()));
                }
                continue;
            }
        };

        let entry_depth = dir_depth + 1;
        let mut ticks = 0u32;
        loop {
            ticks = ticks.wrapping_add(1);
            if ticks.is_multiple_of(128) && cancel.load(Ordering::Relaxed) {
                unsafe {
                    let _ = FindClose(handle);
                }
                return Err("Varredura cancelada.".into());
            }
            if !sizes::is_dot_entry(&find_data.cFileName) {
                let attrs = find_data.dwFileAttributes;
                let is_reparse = attrs & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0;
                let reparse_tag = if is_reparse { find_data.dwReserved0 } else { 0 };
                let unsafe_reparse = is_reparse && !cleanup::is_cloud_reparse_tag(reparse_tag);

                if !unsafe_reparse {
                    let mtime = filetime_to_unix_secs(
                        find_data.ftLastWriteTime.dwLowDateTime,
                        find_data.ftLastWriteTime.dwHighDateTime,
                    );
                    latest = latest.max(mtime);

                    let is_dir = attrs & FILE_ATTRIBUTE_DIRECTORY.0 != 0;
                    let name_len = find_data
                        .cFileName
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(find_data.cFileName.len());
                    let name_slice = &find_data.cFileName[..name_len];
                    let entry_name = String::from_utf16_lossy(name_slice);

                    let active_bucket = if entry_depth == 1 {
                        let idx = top_buckets.len();
                        top_buckets.push(PreviewEntry {
                            name: entry_name.clone(),
                            is_dir,
                            bytes: 0,
                            files: 0,
                            has_saves: false,
                        });
                        Some(idx)
                    } else {
                        bucket_idx
                    };

                    if is_dir {
                        let mut child_wide = Vec::with_capacity(dir_wide.len() + 1 + name_len);
                        child_wide.extend_from_slice(&dir_wide);
                        if child_wide.last().copied() != Some(b'\\' as u16) {
                            child_wide.push(b'\\' as u16);
                        }
                        child_wide.extend_from_slice(name_slice);
                        let child_in_save = in_save_dir || is_save_dir_name(&entry_name);
                        stack.push((child_wide, entry_depth, child_in_save, active_bucket));
                    } else {
                        let file_len = if sizes::is_cloud_only_placeholder(attrs, reparse_tag) {
                            0
                        } else {
                            (u64::from(find_data.nFileSizeHigh) << 32)
                                | u64::from(find_data.nFileSizeLow)
                        };
                        let is_save = in_save_dir || is_save_file_name(&entry_name);
                        bytes = bytes.saturating_add(file_len);
                        files += 1;
                        if is_save {
                            saves += 1;
                        }
                        if detect_portable_exe
                            && !has_exe
                            && entry_depth <= 2
                            && Path::new(&entry_name)
                                .extension()
                                .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
                        {
                            has_exe = true;
                        }
                        if let Some(idx) = active_bucket {
                            let bucket = &mut top_buckets[idx];
                            bucket.bytes = bucket.bytes.saturating_add(file_len);
                            bucket.files += 1;
                            if is_save {
                                bucket.has_saves = true;
                            }
                        }
                    }
                }
            }
            if unsafe { FindNextFileW(handle, &mut find_data) }.is_err() {
                break;
            }
        }
        unsafe {
            let _ = FindClose(handle);
        }
    }

    top_buckets.sort_by(|a, b| {
        b.bytes
            .cmp(&a.bytes)
            .then_with(|| b.files.cmp(&a.files))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    top_buckets.truncate(PREVIEW_LIMIT);

    Ok(MeasuredFolder {
        bytes,
        files,
        saves,
        has_exe,
        last_modified: latest,
        preview: top_buckets,
    })
}

pub fn scan_orphans(
    apps: &[Program],
    ignored: &BTreeSet<String>,
    cancel: Arc<AtomicBool>,
    progress: impl Fn(String),
    exclude: &Path,
) -> Result<OrphanReport, String> {
    progress("Mapeando programas, atalhos, Store, Steam, Epic, GOG e Xbox…".into());
    let footprint = InstalledFootprint::collect(apps);
    let roots = orphan_scan_roots();
    let stale_programs: Vec<Program> = apps.iter().filter(|a| a.stale).cloned().collect();
    let mut report =
        scan_orphans_at_roots(&roots, &footprint, ignored, &cancel, &progress, exclude)?;
    collect_orphan_steam_shadercaches(
        &mut report,
        &stale_programs,
        ignored,
        &cancel,
        &progress,
        exclude,
    )?;
    report.stale_programs = stale_programs;
    Ok(report)
}

/// Scans `<SteamLibrary>\steamapps\shadercache\<appid>` for numeric AppIDs that have no
/// installed `appmanifest_<appid>.acf`, resolving human-readable game titles from stale
/// Uninstall entries or `HKCU\Software\Valve\Steam\Apps\<appid>\Name`.
fn collect_orphan_steam_shadercaches(
    report: &mut OrphanReport,
    stale_programs: &[Program],
    ignored: &BTreeSet<String>,
    cancel: &AtomicBool,
    progress: &impl Fn(String),
    exclude: &Path,
) -> Result<(), String> {
    let installed_ids = audit::installed_steam_app_ids();
    let exclude_str = exclude.to_string_lossy().into_owned();
    let mut added_any = false;

    for lib in audit::steam_library_roots() {
        let sc_root = lib.join("steamapps").join("shadercache");
        if !sc_root.is_dir() {
            continue;
        }
        report.scanned_roots += 1;
        progress(format!("Verificando Steam\\shadercache ({})…", lib.display()));
        let Ok(entries) = fs::read_dir(&sc_root) else {
            continue;
        };
        for entry in entries.flatten() {
            if cancel.load(Ordering::Relaxed) {
                return Err("Varredura cancelada.".into());
            }
            let path = entry.path();
            if audit::inside(&path.to_string_lossy(), &exclude_str) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.is_dir()
                || meta.file_type().is_symlink()
                || cleanup::is_unsafe_reparse(&path, meta.file_attributes())
            {
                continue;
            }
            let app_id = entry.file_name().to_string_lossy().into_owned();
            if app_id.is_empty() || !app_id.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            if installed_ids.contains(&app_id) {
                report.skipped_installed += 1;
                continue;
            }
            let display_name = stale_programs
                .iter()
                .find(|p| audit::steam_app_id(&p.key) == Some(app_id.as_str()))
                .map(|p| p.name.clone())
                .or_else(|| audit::steam_app_display_name(&app_id))
                .unwrap_or_else(|| format!("Steam App {app_id}"));
            let key = audit::normalized(&display_name);
            if ignored.contains(&key) || ignored.contains(&app_id) {
                report.skipped_ignored += 1;
                continue;
            }
            let measured = measure_folder(&path, false, cancel, &mut report.issues)?;
            let folder = OrphanFolder {
                path,
                location_label: "Steam\\shadercache".into(),
                bytes: measured.bytes,
                files: measured.files,
                saves: measured.saves,
                has_exe: false,
                last_modified: measured.last_modified,
                preview: measured.preview,
                maybe_installed: false,
            };
            if let Some(existing) = report.groups.iter_mut().find(|g| g.key == key) {
                existing.folders.push(folder);
                existing.folders.sort_by_key(|a| std::cmp::Reverse(a.bytes));
                existing.refresh_totals();
            } else {
                report.groups.push(OrphanGroup {
                    key,
                    display_name,
                    total_bytes: folder.bytes,
                    total_files: folder.files,
                    total_saves: folder.saves,
                    has_exe: false,
                    last_modified: folder.last_modified,
                    confidence: Confidence::Likely,
                    reason: "Cache de shaders da Steam sem o jogo instalado.".into(),
                    folders: vec![folder],
                });
            }
            added_any = true;
        }
    }
    if added_any {
        report
            .groups
            .sort_by_key(|a| std::cmp::Reverse(a.total_bytes));
    }
    Ok(())
}

pub fn scan_orphans_at_roots(
    roots: &[(String, PathBuf)],
    footprint: &InstalledFootprint,
    ignored: &BTreeSet<String>,
    cancel: &AtomicBool,
    progress: impl Fn(String),
    exclude: &Path,
) -> Result<OrphanReport, String> {
    let mut grouped: BTreeMap<String, (String, Vec<OrphanFolder>)> = BTreeMap::new();
    let mut skipped_installed = 0usize;
    let mut skipped_system = 0usize;
    let mut skipped_ignored = 0usize;
    let mut issues = Vec::new();
    let exclude_str = exclude.to_string_lossy().into_owned();

    for (label, root) in roots {
        if cancel.load(Ordering::Relaxed) {
            return Err("Varredura cancelada.".into());
        }
        progress(format!("Verificando {label}…"));
        let Ok(entries) = fs::read_dir(root) else {
            issues.push(format!("Não foi possível abrir {}", root.display()));
            continue;
        };
        let check_portable_exe = label == "AppData\\Local" || label == "AppData\\Roaming";
        for entry in entries.flatten() {
            if cancel.load(Ordering::Relaxed) {
                return Err("Varredura cancelada.".into());
            }
            let path = entry.path();
            if audit::inside(&path.to_string_lossy(), &exclude_str) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.is_dir() {
                continue;
            }
            let attrs = meta.file_attributes();
            if meta.file_type().is_symlink()
                || cleanup::is_unsafe_reparse(&path, attrs)
                || attrs & FILE_ATTRIBUTE_SYSTEM != 0
            {
                skipped_system += 1;
                continue;
            }
            let folder_name = entry.file_name().to_string_lossy().into_owned();
            if is_protected_folder(&folder_name) {
                skipped_system += 1;
                continue;
            }
            let key = audit::normalized(&strip_aux_suffix(&folder_name));
            if ignored.contains(&key) || ignored.contains(&audit::normalized(&folder_name)) {
                skipped_ignored += 1;
                continue;
            }
            if footprint.owns_folder(&path, &folder_name) {
                skipped_installed += 1;
                continue;
            }
            let measured = measure_folder(&path, check_portable_exe, cancel, &mut issues)?;
            let folder = OrphanFolder {
                path,
                location_label: label.clone(),
                bytes: measured.bytes,
                files: measured.files,
                saves: measured.saves,
                has_exe: measured.has_exe,
                last_modified: measured.last_modified,
                preview: measured.preview,
                maybe_installed: false,
            };
            grouped
                .entry(key)
                .and_modify(|(_, list)| list.push(folder.clone()))
                .or_insert_with(|| (folder_name, vec![folder]));
        }
    }

    let mut groups: Vec<OrphanGroup> = grouped
        .into_iter()
        .map(|(key, (display_name, mut folders))| {
            folders.sort_by_key(|a| std::cmp::Reverse(a.bytes));
            let total_bytes = folders.iter().map(|f| f.bytes).sum();
            let total_files = folders.iter().map(|f| f.files).sum();
            let total_saves = folders.iter().map(|f| f.saves).sum();
            let has_exe = folders.iter().any(|f| f.has_exe);
            let last_modified = folders.iter().map(|f| f.last_modified).max().unwrap_or(0);
            let (confidence, reason) =
                classify(total_saves, has_exe, last_modified, audit::now());
            OrphanGroup {
                key,
                display_name,
                folders,
                total_bytes,
                total_files,
                total_saves,
                has_exe,
                last_modified,
                confidence,
                reason,
            }
        })
        .collect();

    groups.sort_by_key(|a| std::cmp::Reverse(a.total_bytes));

    Ok(OrphanReport {
        groups,
        stale_programs: Vec::new(),
        scanned_roots: roots.len(),
        skipped_installed,
        skipped_system,
        skipped_ignored,
        issues,
    })
}

/// Direct search by name for an app that was already uninstalled (no prior snapshot needed).
pub fn search_by_name(
    query: &str,
    include_registry: bool,
    apps: &[Program],
    cancel: Arc<AtomicBool>,
    progress: impl Fn(String),
    exclude: &Path,
) -> Result<NameSearchResult, String> {
    let needle = audit::normalized(query);
    if needle.len() < 3 {
        return Err("Digite pelo menos 3 caracteres para buscar sobras por nome.".into());
    }
    let footprint = InstalledFootprint::collect(apps);
    let exclude_str = exclude.to_string_lossy().into_owned();

    let mut roots = orphan_scan_roots();
    for (label, var) in [
        ("Program Files", "ProgramFiles"),
        ("Program Files (x86)", "ProgramFiles(x86)"),
    ] {
        if let Some(p) = env::var_os(var) {
            let pb = PathBuf::from(p);
            if pb.is_dir() {
                roots.push((label.into(), pb));
            }
        }
    }
    if let Some(desktop) = audit::known_folder(&windows::Win32::UI::Shell::FOLDERID_Desktop) {
        roots.push(("Área de Trabalho".into(), desktop));
    } else if let Some(p) = env::var_os("USERPROFILE") {
        let desktop = PathBuf::from(&p).join("Desktop");
        if desktop.is_dir() {
            roots.push(("Área de Trabalho".into(), desktop));
        }
    }
    if let Some(downloads) = audit::known_folder(&windows::Win32::UI::Shell::FOLDERID_Downloads) {
        roots.push(("Downloads".into(), downloads));
    }
    if let Some(docs) = audit::known_folder(&windows::Win32::UI::Shell::FOLDERID_Documents) {
        roots.push(("Documentos".into(), docs));
    }
    let mut seen_roots = HashSet::new();
    roots.retain(|(_, p)| {
        p.is_dir() && seen_roots.insert(audit::clean_path_str(&p.to_string_lossy()).to_lowercase())
    });

    let mut folders = Vec::new();
    let mut loose_files = Vec::new();
    let mut issues = Vec::new();
    let mut seen_folders = HashSet::new();
    let mut seen_files = HashSet::new();

    for (label, root) in &roots {
        if cancel.load(Ordering::Relaxed) {
            return Err("Busca cancelada.".into());
        }
        progress(format!("Procurando \"{query}\" em {label}…"));
        let Ok(entries) = fs::read_dir(root) else {
            continue;
        };
        for entry in entries.flatten() {
            if cancel.load(Ordering::Relaxed) {
                return Err("Busca cancelada.".into());
            }
            let path = entry.path();
            if audit::inside(&path.to_string_lossy(), &exclude_str) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let norm = audit::normalized(&name);
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink()
                || cleanup::is_unsafe_reparse(&path, meta.file_attributes())
            {
                continue;
            }
            if meta.is_dir() {
                if norm.contains(&needle) && !is_protected_folder(&name) {
                    if seen_folders.insert(path.to_string_lossy().to_lowercase()) {
                        let measured = measure_folder(&path, false, &cancel, &mut issues)?;
                        let maybe_installed = footprint.owns_folder(&path, &name);
                        folders.push(OrphanFolder {
                            path,
                            location_label: label.clone(),
                            bytes: measured.bytes,
                            files: measured.files,
                            saves: measured.saves,
                            has_exe: measured.has_exe,
                            last_modified: measured.last_modified,
                            preview: measured.preview,
                            maybe_installed,
                        });
                    }
                } else if let Ok(sub_entries) = fs::read_dir(&path) {
                    for sub in sub_entries.flatten() {
                        if cancel.load(Ordering::Relaxed) {
                            return Err("Busca cancelada.".into());
                        }
                        let sub_path = sub.path();
                        if audit::inside(&sub_path.to_string_lossy(), &exclude_str) {
                            continue;
                        }
                        let sub_name = sub.file_name().to_string_lossy().into_owned();
                        if !audit::normalized(&sub_name).contains(&needle) {
                            continue;
                        }
                        let Ok(sm) = fs::symlink_metadata(&sub_path) else {
                            continue;
                        };
                        if sm.file_type().is_symlink()
                            || cleanup::is_unsafe_reparse(&sub_path, sm.file_attributes())
                        {
                            continue;
                        }
                        if sm.is_dir()
                            && !is_protected_folder(&sub_name)
                            && seen_folders.insert(sub_path.to_string_lossy().to_lowercase())
                        {
                            let measured = measure_folder(&sub_path, false, &cancel, &mut issues)?;
                            let maybe_installed = footprint.owns_folder(&sub_path, &sub_name);
                            folders.push(OrphanFolder {
                                path: sub_path,
                                location_label: label.clone(),
                                bytes: measured.bytes,
                                files: measured.files,
                                saves: measured.saves,
                                has_exe: measured.has_exe,
                                last_modified: measured.last_modified,
                                preview: measured.preview,
                                maybe_installed,
                            });
                        } else if sm.is_file()
                            && seen_files.insert(sub_path.to_string_lossy().to_lowercase())
                        {
                            let last_modified = sm
                                .modified()
                                .ok()
                                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                                .map(|d| d.as_secs())
                                .unwrap_or(0);
                            loose_files.push(LooseFile {
                                path: sub_path,
                                bytes: sm.len(),
                                last_modified,
                            });
                        }
                    }
                }
            } else if meta.is_file()
                && norm.contains(&needle)
                && seen_files.insert(path.to_string_lossy().to_lowercase())
            {
                let last_modified = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                loose_files.push(LooseFile {
                    path,
                    bytes: meta.len(),
                    last_modified,
                });
            }
        }
    }

    folders.sort_by_key(|a| std::cmp::Reverse(a.bytes));
    loose_files.sort_by_key(|a| std::cmp::Reverse(a.bytes));

    let registry = if include_registry && needle.len() >= 4 {
        progress("Procurando referências no Registro do usuário…".into());
        audit::scan_registry(&[needle], &cancel, &mut issues)?
    } else {
        Vec::new()
    };

    Ok(NameSearchResult {
        query: query.trim().to_owned(),
        folders,
        loose_files,
        registry,
        issues,
    })
}

pub fn load_ignored(dados_dir: &Path) -> BTreeSet<String> {
    let path = dados_dir.join("ignorados.json");
    fs::read(&path)
        .ok()
        .and_then(|data| serde_json::from_slice::<Vec<String>>(&data).ok())
        .map(|list| list.into_iter().collect())
        .unwrap_or_default()
}

pub fn save_ignored(dados_dir: &Path, ignored: &BTreeSet<String>) -> Result<(), String> {
    fs::create_dir_all(dados_dir).map_err(|e| e.to_string())?;
    let list: Vec<&String> = ignored.iter().collect();
    let json = serde_json::to_vec_pretty(&list).map_err(|e| e.to_string())?;
    audit::write_atomic(&dados_dir.join("ignorados.json"), &json).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_folders_only_cover_os_hardware_and_core_runtimes() {
        assert!(is_protected_folder("Microsoft"));
        assert!(is_protected_folder("Microsoft DevDiv"));
        assert!(is_protected_folder("AMDInstallManager"));
        assert!(is_protected_folder("SoftwareDistribution"));
        assert!(is_protected_folder(".vscode"));
        assert!(is_protected_folder("{1234-ABCD}"));
        assert!(is_protected_folder("Rastro"));
        assert!(!is_protected_folder("Adobe"));
        assert!(!is_protected_folder("FortniteGame"));
        assert!(!is_protected_folder("Voicemod"));
        assert!(!is_protected_folder("Embark"));
    }

    #[test]
    fn intel_protection_does_not_hide_unrelated_names() {
        for name in ["Intel", "Intel Corporation", "Intel_Logs", "IntelGraphicsProfiles"] {
            assert!(is_protected_folder(name), "{name}");
        }
        for name in ["IntelliJ IDEA", "IntelliJIdea2024.1", "Intellivision"] {
            assert!(!is_protected_folder(name), "{name}");
        }
        assert!(is_protected_folder("PackageManagement"));
    }

    #[test]
    fn recent_activity_saves_and_executables_require_review() {
        let now = 100 * RECENT_USE_SECONDS;
        let old = now - RECENT_USE_SECONDS;
        assert_eq!(classify(0, false, old, now).0, Confidence::Likely);
        assert_eq!(classify(0, false, old + 1, now).0, Confidence::Review);
        assert_eq!(classify(0, false, now + 500, now).0, Confidence::Review);
        assert_eq!(classify(1, false, old, now).0, Confidence::Review);
        assert_eq!(classify(0, true, old, now).0, Confidence::Review);
    }

    #[test]
    fn command_path_survives_letters_that_change_size_in_lowercase() {
        assert_eq!(
            extract_command_path(r"C:\İİİ\ação\app.exe,0"),
            Some(r"C:\İİİ\ação\app.exe".into())
        );
        assert_eq!(
            extract_command_path(r"C:\Jogos, SA\app.exe --x"),
            Some(r"C:\Jogos, SA\app.exe".into())
        );
    }

    #[test]
    fn command_path_parser_strips_flags_icons_and_skips_system_helpers() {
        assert_eq!(
            extract_command_path(r#""C:\Program Files\App\unins000.exe" /SILENT /NORESTART"#),
            Some(r"C:\Program Files\App\unins000.exe".into())
        );
        assert_eq!(
            extract_command_path(r"C:\Program Files\My App\app.exe,0"),
            Some(r"C:\Program Files\My App\app.exe".into())
        );
        assert_eq!(
            extract_command_path(r"C:\Tools\Foo\uninstall.exe --quiet"),
            Some(r"C:\Tools\Foo\uninstall.exe".into())
        );
        assert_eq!(extract_command_path(r"MsiExec.exe /X{1234-5678}"), None);
        assert_eq!(extract_command_path(r"rundll32.exe shell32.dll,Open"), None);
    }

    #[test]
    fn gaming_root_binary_parser_reads_xbox_folder() {
        let mut bytes = b"RGBX\x01\x00\x00\x00".to_vec();
        for w in "XboxGames\\\0".encode_utf16() {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        assert_eq!(
            parse_gaming_root_folder(&bytes),
            Some("XboxGames".to_owned())
        );
        assert_eq!(parse_gaming_root_folder(b"NOPE123456"), None);
    }

    #[test]
    fn footprint_matches_installed_variants_reverse_dns_and_path_containment() {
        let apps = vec![
            Program {
                name: "OBS Studio".into(),
                publisher: "OBS Project".into(),
                key: "OBS Studio".into(),
                ..Default::default()
            },
            Program {
                name: "Deadlock Mod Manager".into(),
                key: "deadlock".into(),
                ..Default::default()
            },
            Program {
                name: "Helium".into(),
                location: r"C:\Users\Test\AppData\Local\imput\Helium\Application".into(),
                key: "helium".into(),
                ..Default::default()
            },
            Program {
                name: "Mozilla Firefox (x64 pt-BR)".into(),
                publisher: "Mozilla".into(),
                key: "firefox".into(),
                ..Default::default()
            },
            Program {
                name: "Studio Audio Driver".into(),
                key: "audiodrv".into(),
                ..Default::default()
            },
        ];
        let fp = InstalledFootprint::from_programs_only(&apps);
        assert!(fp.matches_folder("obs-studio"));
        assert!(fp.matches_folder("obs-studio-hook"));
        assert!(fp.matches_folder("dev.stormix.deadlock-mod-manager"));
        assert!(fp.matches_folder("Mozilla-1de4eec8-1241-4177-a864-e594e8d1fb38"));
        assert!(fp.owns_folder(Path::new(r"C:\Users\Test\AppData\Local\imput"), "imput"));
        assert!(!fp.matches_folder("FortniteGame"));
        assert!(!fp.matches_folder("Voicemod"));
        // Generic first word "Studio" from "Studio Audio Driver" should NOT falsely swallow unrelated folders
        assert!(!fp.exact_tokens.contains("studio"));
    }

    #[test]
    fn saved_steam_subfolder_does_not_attribute_uninstalled_game_to_steam() {
        let base = crate::audit::test_dir().join(format!(
            "rastro-saved-steam-{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let game_dir = base.join("JOGO2");
        fs::create_dir_all(game_dir.join("Saved_Steam\\SaveGames")).unwrap();
        fs::create_dir_all(game_dir.join("Saved_Steam\\webcache_4430")).unwrap();
        let vendor_dir = base.join("ESTUDIO");
        fs::create_dir_all(vendor_dir.join("EstudioData\\com.estudio.activegame")).unwrap();

        let apps = vec![
            Program {
                name: "Steam".into(),
                key: "Steam".into(),
                ..Default::default()
            },
            Program {
                name: "ActiveGame".into(),
                key: "activegame".into(),
                ..Default::default()
            },
        ];
        let fp = InstalledFootprint::from_programs_only(&apps);

        // Uninstalled game with `Saved_Steam` child must NOT be claimed by Steam
        assert!(!fp.owns_folder(&game_dir, "JOGO2"));
        // Vendor wrapper with genuinely installed child `com.estudio.activegame` STILL stays protected
        assert!(fp.owns_folder(&vendor_dir, "ESTUDIO"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn unity_hub_projects_parser_extracts_active_dev_projects() {
        let sample = r#"{"schema_version":"v1","data":{"D:\\Unity\\Projects\\Vale Norte":{"title":"Vale Norte","path":"D:\\Unity\\Projects\\Vale Norte","projectName":"Vale Norte"}}}"#;
        let parsed = parse_unity_hub_projects(sample);
        assert!(parsed.iter().any(|(p, n)| p == r"D:\Unity\Projects\Vale Norte" && n == "Vale Norte"));
        assert!(parse_unity_hub_projects("{invalid").is_empty());
    }

    #[test]
    fn scans_and_groups_orphans_with_preview_and_portable_detection() {
        let base = env::var_os("RASTRO_TEST_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(crate::audit::test_dir)
            .join(format!(
                "rastro-orphans-{}",
                std::time::SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
        let local = base.join("Local");
        let roaming = base.join("Roaming");

        // Orphan present in both Local and Roaming -> should group together as Likely with preview
        fs::create_dir_all(local.join("GhostApp\\Shaders")).unwrap();
        fs::write(local.join("GhostApp\\Shaders\\blob.bin"), vec![0u8; 100]).unwrap();
        fs::write(local.join("GhostApp\\readme.txt"), vec![0u8; 20]).unwrap();
        fs::create_dir_all(roaming.join("GhostApp")).unwrap();
        fs::write(roaming.join("GhostApp\\config.json"), vec![0u8; 40]).unwrap();

        // Unregistered app with .exe in AppData\Local -> shown as Review
        fs::create_dir_all(local.join("PortableTool")).unwrap();
        fs::write(local.join("PortableTool\\tool.exe"), b"MZ").unwrap();

        // Installed app -> skipped
        fs::create_dir_all(local.join("ActiveApp")).unwrap();
        fs::write(local.join("ActiveApp\\data.db"), b"ok").unwrap();

        // System folder -> skipped
        fs::create_dir_all(local.join("Microsoft")).unwrap();
        fs::write(local.join("Microsoft\\sys.dat"), b"sys").unwrap();

        // Ignored folder -> skipped
        fs::create_dir_all(local.join("MyIgnoredTool")).unwrap();
        fs::write(local.join("MyIgnoredTool\\tool.ini"), b"1").unwrap();

        let apps = vec![Program {
            name: "ActiveApp".into(),
            key: "active".into(),
            ..Default::default()
        }];
        let fp = InstalledFootprint::from_programs_only(&apps);
        let mut ignored = BTreeSet::new();
        ignored.insert(audit::normalized("MyIgnoredTool"));

        let roots = vec![
            ("AppData\\Local".into(), local),
            ("AppData\\Roaming".into(), roaming),
        ];
        let report = scan_orphans_at_roots(
            &roots,
            &fp,
            &ignored,
            &AtomicBool::new(false),
            |_| {},
            &base.join("exclude"),
        )
        .unwrap();

        assert_eq!(report.groups.len(), 2);
        assert_eq!(report.groups[0].display_name, "GhostApp");
        // Just created by this test, so it counts as recently used.
        assert_eq!(report.groups[0].confidence, Confidence::Review);
        assert_eq!(report.groups[0].total_bytes, 160);
        // Top preview entry in Local\GhostApp should be `Shaders` (100 B, is_dir=true)
        assert_eq!(report.groups[0].folders[0].preview[0].name, "Shaders");
        assert!(report.groups[0].folders[0].preview[0].is_dir);
        assert_eq!(report.groups[0].folders[0].preview[0].bytes, 100);
        assert_eq!(report.groups[1].display_name, "PortableTool");
        assert_eq!(report.groups[1].confidence, Confidence::Review);
        assert!(report.groups[1].has_exe);
        assert_eq!(report.skipped_installed, 1);
        assert_eq!(report.skipped_system, 1);
        assert_eq!(report.skipped_ignored, 1);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn empty_orphan_folders_have_empty_preview_and_search_validates_query_length() {
        let base = crate::audit::test_dir().join(format!(
            "rastro-empty-{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let local = base.join("Local");
        fs::create_dir_all(local.join("EmptyLeftover")).unwrap();
        let fp = InstalledFootprint::from_programs_only(&[]);
        let report = scan_orphans_at_roots(
            &[("AppData\\Local".into(), local)],
            &fp,
            &BTreeSet::new(),
            &AtomicBool::new(false),
            |_| {},
            &base.join("exclude"),
        )
        .unwrap();
        assert_eq!(report.groups.len(), 1);
        assert_eq!(report.groups[0].total_bytes, 0);
        assert_eq!(report.groups[0].total_files, 0);
        assert!(report.groups[0].folders[0].preview.is_empty());

        // Queries shorter than 3 normalized characters must fail cleanly
        let short_err = search_by_name(
            "ab",
            false,
            &[],
            Arc::new(AtomicBool::new(false)),
            |_| {},
            &base,
        );
        assert!(short_err.is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn ignore_list_roundtrip() {
        let base = crate::audit::test_dir().join(format!(
            "rastro-ignore-{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut set = BTreeSet::new();
        set.insert("portabletool".into());
        save_ignored(&base, &set).unwrap();
        let loaded = load_ignored(&base);
        assert_eq!(loaded, set);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    #[ignore]
    fn live_diagnostic() {
        let apps = audit::installed();
        let report = scan_orphans(
            &apps,
            &BTreeSet::new(),
            Arc::new(AtomicBool::new(false)),
            |_| {},
            Path::new(env!("CARGO_MANIFEST_DIR")),
        )
        .unwrap();
        println!(
            "TOTAL GROUPS: {} | stale_uninstall={} | skipped_installed={} skipped_system={}",
            report.groups.len(),
            report.stale_programs.len(),
            report.skipped_installed,
            report.skipped_system
        );
        for sp in &report.stale_programs {
            println!("  STALE REGISTRY: {} ({})", sp.name, sp.location);
        }
        for g in &report.groups {
            println!(
                "{:<35} | {:>10} | {:?} | exe={} saves={} | {:?}",
                g.display_name,
                audit::bytes(g.total_bytes),
                g.confidence,
                g.has_exe,
                g.total_saves,
                g.folders
                    .iter()
                    .map(|f| f.location_label.as_str())
                    .collect::<Vec<_>>()
            );
        }
    }
}
