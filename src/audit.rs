use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    env, fs,
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, UNIX_EPOCH},
};
use walkdir::WalkDir;
use winreg::{RegKey, enums::*};

const MAX_REGISTRY_DEPTH: usize = 16;
const MAX_REPORTED_ISSUES: usize = 30;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Program {
    pub name: String,
    pub publisher: String,
    pub version: String,
    pub location: String,
    pub key: String,
    pub registry_path: String,
    #[serde(default)]
    pub uninstall_string: String,
    #[serde(default)]
    pub quiet_uninstall_string: String,
    #[serde(default)]
    pub drive: String,
    #[serde(default)]
    pub system_component: bool,
    #[serde(default)]
    pub stale: bool,
    /// Size informed by the installer, often outdated. Not part of the saved analyses.
    #[serde(skip)]
    pub estimated_bytes: u64,
    /// Measurable target used only for disk-size display when `location` must remain empty
    /// (for example a single `.sdb` file or a Steam client root whose `steamapps` holds games).
    #[serde(skip)]
    pub size_target: String,
    /// Other folders that may be in use by the program, such as a Steam game left in two
    /// libraries: never removed while it is installed.
    #[serde(skip)]
    pub other_locations: Vec<String>,
}

impl Program {
    /// Every folder of the program: `location` and `other_locations`.
    pub fn folders(&self) -> impl Iterator<Item = &str> {
        std::iter::once(&self.location)
            .chain(&self.other_locations)
            .map(String::as_str)
            .filter(|folder| !folder.trim().is_empty())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FileEntry {
    pub path: String,
    pub bytes: u64,
    pub modified: u64,
    pub state: String,
    pub evidence: String,
    pub other_programs: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegistryEntry {
    pub path: String,
    pub value_name: String,
    pub reason: String,
    /// True when backed by deterministic proof (install path, MSI GUID, COM server in install
    /// folder, MSIX PackageFamilyName, Uninstall key, or exact app/publisher root key).
    #[serde(default)]
    pub confirmed: bool,
    /// Before/After comparison state (`"Permaneceu"`, `"Encontrado depois"`, `"Inventariado"`).
    #[serde(default)]
    pub state: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Snapshot {
    pub schema: u32,
    pub program: Program,
    pub phase: String,
    pub timestamp: u64,
    pub terms: Vec<String>,
    #[serde(default)]
    pub internal_names: Vec<String>,
    pub direct_paths: Vec<String>,
    pub files: Vec<FileEntry>,
    pub registry: Vec<RegistryEntry>,
    pub issues: Vec<String>,
    pub removed_files: usize,
    pub registered: bool,
    pub examined: usize,
}

pub struct ScanRequest {
    pub program: Program,
    pub baseline: Option<Snapshot>,
    pub terms: Vec<String>,
    pub extra: Vec<String>,
    pub include_registry: bool,
    pub exclude: PathBuf,
    /// Runs with few threads and lets every other program go first.
    pub background: bool,
    /// Recent disk maps: the user folders they cover are searched in memory instead of on disk.
    /// Only for the analysis before a removal; the one after must see the disk as it is now.
    pub maps: Vec<Arc<crate::disk_map::DiskTree>>,
    /// The installed programs, when the caller has a list it keeps current; otherwise it is
    /// built again. Only before a removal, for the same reason as `maps`.
    pub programs: Option<Vec<Program>>,
}

/// Windows serves this thread last for processor, disk and memory. There is no way back, so only
/// threads created for one job may call it.
pub fn use_background_priority() {
    use windows::Win32::System::Threading::{
        GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN,
    };
    unsafe {
        let _ = SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN);
    }
}

/// Waits until `folders` are gone or stop changing: an uninstaller may remove its Registry entry
/// before it finishes deleting files.
pub fn wait_until_settled(folders: &[String], cancel: &AtomicBool) {
    wait_until_settled_every(folders, cancel, Duration::from_millis(1500));
}

fn wait_until_settled_every(folders: &[String], cancel: &AtomicBool, pause: Duration) {
    let folders = roots_without_overlap(
        folders
            .iter()
            .filter(|f| useful_direct(f))
            .map(PathBuf::from)
            .collect(),
    );
    let mut last = None;
    for _ in 0..80 {
        std::thread::sleep(pause);
        let current = folders
            .iter()
            .flat_map(|folder| {
                WalkDir::new(folder)
                    .follow_links(false)
                    .follow_root_links(false)
            })
            .take_while(|_| !cancel.load(Ordering::Relaxed))
            .filter_map(Result::ok)
            .fold((0u64, 0u64), |(count, bytes), e| {
                (count + 1, bytes + e.metadata().map_or(0, |m| m.len()))
            });
        if cancel.load(Ordering::Relaxed) || current.0 == 0 || last == Some(current) {
            return;
        }
        last = Some(current);
    }
}

pub fn normalized(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

pub fn clean_path_str(path: &str) -> String {
    let trimmed = path.trim();
    let without_verbatim = if let Some(rest) = trimmed.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        trimmed.to_owned()
    };
    let slashes = without_verbatim.replace('/', "\\");
    if slashes.len() == 3 && slashes.as_bytes()[1] == b':' && slashes.ends_with('\\') {
        slashes
    } else {
        slashes.trim_end_matches('\\').to_owned()
    }
}

fn lower_path(path: &str) -> String {
    clean_path_str(path).to_lowercase()
}

/// Folder prefix normalized once, so checking many paths against it costs no allocation.
struct PathPrefix(String);

impl PathPrefix {
    fn new(root: &str) -> Self {
        Self(lower_path(root).trim_end_matches('\\').to_owned())
    }

    /// `lower` must come from [`lower_path`].
    fn contains(&self, lower: &str) -> bool {
        !self.0.is_empty()
            && lower
                .strip_prefix(self.0.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('\\'))
    }
}

pub fn inside(path: &str, root: &str) -> bool {
    PathPrefix::new(root).contains(&lower_path(path))
}

/// Expands `%VAR%` references the way Windows does for `REG_EXPAND_SZ`; unknown names stay as is.
pub fn expand_env(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find('%') {
        let (before, tail) = rest.split_at(start);
        out.push_str(before);
        let Some(end) = tail[1..].find('%') else {
            rest = tail;
            break;
        };
        match env::var(&tail[1..=end]) {
            Ok(value) if end > 0 => {
                out.push_str(&value);
                rest = &tail[end + 2..];
            }
            _ => {
                out.push('%');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Expands `%VAR%` references with 32-bit WOW64 awareness: when reading 32-bit registry views,
/// `%ProgramFiles%` and `%CommonProgramFiles%` resolve to their `(x86)` equivalents first.
pub fn expand_env_32(raw: &str) -> String {
    if !raw.contains('%') {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find('%') {
        let (before, tail) = rest.split_at(start);
        out.push_str(before);
        let Some(end) = tail[1..].find('%') else {
            rest = tail;
            break;
        };
        let var = &tail[1..=end];
        let resolved = if var.eq_ignore_ascii_case("ProgramFiles") {
            env::var("ProgramFiles(x86)").or_else(|_| env::var(var))
        } else if var.eq_ignore_ascii_case("CommonProgramFiles") {
            env::var("CommonProgramFiles(x86)").or_else(|_| env::var(var))
        } else {
            env::var(var)
        };
        match resolved {
            Ok(value) if end > 0 => {
                out.push_str(&value);
                rest = &tail[end + 2..];
            }
            _ => {
                out.push('%');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// End offset of the executable extension followed by a separator or the end of the text.
/// Ignores extension-like substrings inside directory segments (e.g. `Node.js Tools\app.exe`).
/// ASCII-only comparison keeps offsets valid for the original string whatever the language.
pub fn executable_end(text: &str, extensions: &[&str]) -> Option<usize> {
    let lower = text.to_ascii_lowercase();
    let mut ends: Vec<usize> = extensions
        .iter()
        .flat_map(|ext| lower.match_indices(ext).map(|(pos, m)| pos + m.len()))
        .filter(|&end| {
            lower
                .as_bytes()
                .get(end)
                .is_none_or(|b| b.is_ascii_whitespace() || matches!(b, b',' | b'"'))
        })
        .collect();
    ends.sort_unstable();
    ends.dedup();

    for (i, &end) in ends.iter().enumerate() {
        let next_is_ws = lower.as_bytes().get(end).is_some_and(u8::is_ascii_whitespace);
        if next_is_ws {
            let after = lower[end..].trim_start();
            let starts_like_arg = after.is_empty()
                || after.starts_with('-')
                || after.starts_with('/')
                || after.starts_with('"')
                || after.starts_with('%')
                || after.starts_with(r"\\")
                || (after.len() >= 3
                    && after.as_bytes()[0].is_ascii_alphabetic()
                    && after.as_bytes()[1] == b':'
                    && after.as_bytes()[2] == b'\\');
            if !starts_like_arg
                && ends[i + 1..]
                    .iter()
                    .any(|&later| lower[end..later].contains('\\'))
            {
                // Mid-directory match (e.g. `C:\Program Files\Node.js Tools\app.exe`).
                continue;
            }
        }
        return Some(end);
    }
    ends.first().copied()
}

/// True only when Windows confirms the folder is gone. Access denied is not proof of absence.
fn confirmed_missing(path: &Path) -> bool {
    matches!(path.try_exists(), Ok(false))
}

/// Extracts the uppercase Windows drive label (e.g. `"C:"`, `"D:"`) from an absolute path.
pub fn drive_label(path: &Path) -> Option<String> {
    let cleaned = clean_path_str(&path.to_string_lossy());
    let bytes = cleaned.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()))
    } else {
        None
    }
}

/// Looks up a Steam game's cached display name from `HKCU\Software\Valve\Steam\Apps\<app_id>`.
pub fn steam_app_display_name(app_id: &str) -> Option<String> {
    let subkey = format!("Software\\Valve\\Steam\\Apps\\{app_id}");
    let key = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(&subkey, KEY_READ)
        .ok()?;
    let name = key.get_value::<String, _>("Name").ok()?;
    let trimmed = name.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn drive_root_exists(path: &Path) -> bool {
    path.ancestors().last().is_some_and(Path::is_dir)
}

/// Extracts a top-level quoted `"key" "value"` field from a Valve ACF/VDF manifest.
pub(crate) fn extract_acf_field(text: &str, key: &str) -> Option<String> {
    let mut depth = 0usize;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "{" {
            depth += 1;
            continue;
        }
        if trimmed == "}" {
            depth = depth.saturating_sub(1);
            continue;
        }
        if depth > 1 {
            continue;
        }
        let Some(after_open) = trimmed.strip_prefix('"') else {
            continue;
        };
        let Some((field, rest)) = after_open.split_once('"') else {
            continue;
        };
        if !field.eq_ignore_ascii_case(key) {
            continue;
        }
        if let Some(value) = rest.trim_start().strip_prefix('"').and_then(acf_value)
            && !value.trim().is_empty()
        {
            return Some(value);
        }
    }
    None
}

/// The text up to the closing quote, without the escapes; `None` when the quote is missing.
fn acf_value(text: &str) -> Option<String> {
    let mut value = String::new();
    let mut chars = text.chars();
    loop {
        match chars.next()? {
            '"' => return Some(value),
            '\\' => match chars.next()? {
                c @ ('\\' | '"') => value.push(c),
                c => value.extend(['\\', c]),
            },
            c => value.push(c),
        }
    }
}

fn steam_manifest_install_dir(steamapps: &Path, acf_text: &str) -> Option<String> {
    let installdir = extract_acf_field(acf_text, "installdir")?;
    let rel = Path::new(installdir.trim());
    let mut has_component = false;
    for comp in rel.components() {
        if !matches!(comp, std::path::Component::Normal(_)) {
            return None;
        }
        has_component = true;
    }
    if !has_component {
        return None;
    }
    let dir = steamapps.join("common").join(rel);
    let cleaned = clean_path_str(&dir.to_string_lossy());
    (useful_direct(&cleaned) && dir.is_dir()).then_some(cleaned)
}

/// An `appmanifest_<id>.acf`: a game Steam has in one of its libraries.
struct SteamManifest {
    id: String,
    name: String,
    /// Existing `steamapps\common\<installdir>` folder; `None` when it is gone or cannot be read.
    folder: Option<String>,
    fully_installed: bool,
    updated: u64,
}

fn steam_manifests_in(libs: &[PathBuf]) -> Vec<SteamManifest> {
    const FULLY_INSTALLED: u64 = 4;
    let mut manifests = Vec::new();
    for lib in libs {
        let steamapps = lib.join("steamapps");
        let Ok(entries) = fs::read_dir(&steamapps) else {
            continue;
        };
        for entry in entries.flatten() {
            let fname = entry.file_name().to_string_lossy().to_lowercase();
            if let Some(rest) = fname.strip_prefix("appmanifest_")
                && let Some(id) = rest.strip_suffix(".acf")
                && !id.is_empty()
                && id.chars().all(|c| c.is_ascii_digit())
            {
                let text = fs::read_to_string(entry.path()).unwrap_or_default();
                let number = |key| extract_acf_field(&text, key).and_then(|v| v.trim().parse::<u64>().ok());
                manifests.push(SteamManifest {
                    id: id.to_owned(),
                    name: extract_acf_field(&text, "name").unwrap_or_else(|| format!("o jogo {id}")),
                    folder: steam_manifest_install_dir(&steamapps, &text),
                    fully_installed: number("StateFlags").is_some_and(|flags| flags & FULLY_INSTALLED != 0),
                    updated: number("LastUpdated").unwrap_or(0),
                });
            }
        }
    }
    manifests
}

/// The game Steam still has in the folder `path`, inside it or around it, read now: some, such as
/// `Steamworks Shared`, have no uninstall entry, so no `Program` protects them.
pub fn steam_game_at(path: &str) -> Option<String> {
    // The folders above `common` are protected by themselves.
    if !lower_path(path).contains(r"\steamapps\common\") {
        return None;
    }
    steam_game_in(path, &steam_library_roots())
}

fn steam_game_in(path: &str, libs: &[PathBuf]) -> Option<String> {
    steam_manifests_in(libs)
        .into_iter()
        .find(|m| m.folder.as_ref().is_some_and(|f| inside(f, path) || inside(path, f)))
        .map(|m| m.name)
}

/// Existing folders of each Steam app ID, and whether the game is fully installed there. A game can
/// have a manifest in more than one library, one of them left behind: the fully installed and most
/// recently updated comes first.
fn steam_folders_by_id(manifests: Vec<SteamManifest>) -> HashMap<String, Vec<(String, bool)>> {
    let mut manifests = manifests;
    manifests.sort_by_key(|m| std::cmp::Reverse((m.fully_installed, m.updated)));
    let mut folders: HashMap<String, Vec<(String, bool)>> = HashMap::new();
    for manifest in manifests {
        let known = folders.entry(manifest.id).or_default();
        known.extend(manifest.folder.map(|folder| (folder, manifest.fully_installed)));
    }
    folders
}

/// Where a Steam game is, by its manifests: the folder to use instead of `InstallLocation`, if any,
/// and the others that may be in use. `InstallLocation` stays when a manifest confirms it, or when
/// it exists and no other place has the game complete. It is empty before the first launch and
/// outdated after the game moves to another library, where the old folder may still exist with mods
/// or saves.
fn steam_manifest_folders(
    key: &str,
    raw_location: &str,
    folders_by_id: &HashMap<String, Vec<(String, bool)>>,
) -> (Option<String>, Vec<String>) {
    let folders = steam_app_id(key).and_then(|id| folders_by_id.get(id));
    let Some((best, complete)) = folders.and_then(|f| f.first()) else {
        return (None, Vec::new());
    };
    let raw = clean_path_str(raw_location);
    let raw_exists = useful_direct(&raw) && !confirmed_missing(Path::new(&raw));
    let is_raw = |folder: &str| lower_path(folder) == lower_path(&raw);
    let confirmed = folders.into_iter().flatten().any(|(folder, _)| is_raw(folder));
    let keep_raw = confirmed || (raw_exists && !complete);
    let mut others: Vec<String> = folders
        .into_iter()
        .flatten()
        .map(|(folder, _)| folder)
        .filter(|folder| if keep_raw { !is_raw(folder) } else { *folder != best })
        .cloned()
        .collect();
    if keep_raw {
        return (None, others);
    }
    if raw_exists {
        others.push(raw);
    }
    (Some(best.clone()), others)
}

/// Joins the entries of one program found in more than one place of the Registry, keeping every
/// folder any of them had.
fn merge_repeated(apps: &mut Vec<Program>) {
    // HKCU shows up in both registry views: identical entries must be adjacent for `dedup_by`.
    apps.sort_by_cached_key(|a| (a.name.to_lowercase(), a.key.clone(), a.location.clone()));
    apps.dedup_by(|extra, kept| {
        let same = extra.name == kept.name && extra.key == kept.key && extra.location == kept.location;
        if same {
            for folder in std::mem::take(&mut extra.other_locations) {
                if !kept.other_locations.contains(&folder) {
                    kept.other_locations.push(folder);
                }
            }
        }
        same
    });
}

pub fn installed_steam_app_ids() -> HashSet<String> {
    steam_manifests_in(&steam_library_roots())
        .into_iter()
        .map(|manifest| manifest.id)
        .collect()
}

/// Returns true if a packed 32-char MSI product GUID is currently registered in Windows Installer
/// (machine-wide, per-user, or any SID under `Installer\UserData`).
fn is_msi_product_registered(packed: &str) -> bool {
    if packed.len() != 32 {
        return false;
    }
    if RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(
            format!(r"SOFTWARE\Classes\Installer\Products\{packed}"),
            KEY_READ | KEY_WOW64_64KEY,
        )
        .is_ok()
    {
        return true;
    }
    if RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(
            format!(r"Software\Microsoft\Installer\Products\{packed}"),
            KEY_READ,
        )
        .is_ok()
    {
        return true;
    }
    if let Ok(ud) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData",
        KEY_READ | KEY_WOW64_64KEY,
    ) {
        for sid in ud.enum_keys().flatten() {
            if ud
                .open_subkey_with_flags(
                    format!(r"{sid}\Products\{packed}"),
                    KEY_READ | KEY_WOW64_64KEY,
                )
                .is_ok()
            {
                return true;
            }
        }
    }
    false
}

/// Returns true if `DisplayIcon` points to a real third-party application file (outside Windows,
/// Windows Installer cache, and Steam's shared icon cache) that still exists on disk.
pub fn display_icon_target_exists(display_icon: &str) -> bool {
    let Some(icon_clean) = extract_icon_path(display_icon) else {
        return false;
    };
    let path = Path::new(&icon_clean);
    if !path.is_absolute()
        || is_windows_system_path(&icon_clean)
        || is_installer_cache_path(&icon_clean)
    {
        return false;
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if matches!(
        name.as_str(),
        "msiexec.exe" | "rundll32.exe" | "cmd.exe" | "steam.exe"
    ) {
        return false;
    }
    drive_root_exists(path) && !confirmed_missing(path)
}

/// Detects leftover/ghost entries in the Windows `Uninstall` registry whose installation
/// directory (and Steam manifest or local uninstaller binary / MSI product) no longer exist on disk.
/// Conservative when an external drive root is disconnected (`!drive_root_exists`).
pub fn is_stale_uninstall_entry(
    key: &str,
    location: &str,
    uninstall_string: &str,
    steam_manifests: &HashSet<String>,
    has_steam_libs: bool,
) -> bool {
    let loc_trimmed = location.trim().trim_matches('"');
    let loc_path = Path::new(loc_trimmed);
    let loc_missing = !loc_trimmed.is_empty()
        && loc_path.is_absolute()
        && drive_root_exists(loc_path)
        && confirmed_missing(loc_path);

    if let Some(app_id) = steam_app_id(key) {
        if has_steam_libs && !steam_manifests.contains(app_id) {
            if loc_trimmed.is_empty() {
                return !has_offline_steam_library();
            }
            return loc_missing;
        }
        return false;
    }

    if !loc_missing {
        return false;
    }
    // For non-Steam apps with a missing InstallLocation, also verify the uninstaller binary
    // or Windows Installer MSI product registration is gone before marking stale.
    if let Some((exe, _)) = parse_uninstall_command(uninstall_string) {
        let exe_path = Path::new(&exe);
        let lower_name = exe_path
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_lowercase)
            .unwrap_or_default();
        if lower_name == "msiexec.exe" {
            if let Some(packed) = extract_msi_compressed_guid(key, uninstall_string)
                && is_msi_product_registered(&packed)
            {
                return false;
            }
        } else if exe_path.is_absolute()
            && !matches!(lower_name.as_str(), "rundll32.exe" | "cmd.exe")
            && drive_root_exists(exe_path)
            && !confirmed_missing(exe_path)
        {
            return false;
        }
    }
    true
}

fn is_installer_cache_path(path: &str) -> bool {
    let lower = lower_path(path);
    lower.contains(r"\programdata\package cache")
        || lower.contains(r"\windows\installer")
        || lower.contains(r"\appdata\local\temp")
        || lower.contains(r"\steam\steam\games\")
        || lower.contains(r"\program files\windowsapps")
}

fn is_shared_msi_dir(path: &str) -> bool {
    let lower = lower_path(path);
    lower.contains(r"\common files\microsoft shared")
        || lower.contains(r"\windows kits\")
        || lower.ends_with(r"\windows kits")
}

fn extract_icon_path(display_icon: &str) -> Option<String> {
    let trimmed = display_icon.trim();
    if trimmed.is_empty() {
        return None;
    }
    let raw = if let Some(after_quote) = trimmed.strip_prefix('"') {
        after_quote.split('"').next().unwrap_or("").trim()
    } else {
        trimmed.split(',').next().unwrap_or("").trim()
    };
    let cleaned = clean_path_str(raw.trim_matches('"'));
    (!cleaned.is_empty()).then_some(cleaned)
}

/// Extracts a single target file from Windows tool uninstall commands such as
/// `C:\WINDOWS\system32\sdbinst.exe -u "C:\WINDOWS\AppPatch\CustomSDB\{...}.sdb"`.
pub fn extract_single_file_uninstall_target(uninstall_string: &str) -> Option<String> {
    let (exe, args) = parse_uninstall_command(uninstall_string)?;
    let name = Path::new(&exe)
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if name != "sdbinst.exe" {
        return None;
    }
    let candidate = if let Some(start) = args.find('"')
        && let Some(end) = args[start + 1..].find('"')
    {
        args[start + 1..start + 1 + end].trim()
    } else {
        args.split_whitespace()
            .find(|tok| Path::new(tok).is_absolute())?
    };
    let cleaned = clean_path_str(candidate);
    (Path::new(&cleaned).is_absolute() && !cleaned.is_empty()).then_some(cleaned)
}

/// Infers a dedicated install folder from an executable/icon path when `InstallLocation` is empty.
/// Skips system binaries and installer caches, and climbs one level out of auxiliary subdirectories
/// (e.g. `uninstall`, `bin`, `Editor`) when the parent is still a valid app-specific directory.
pub fn infer_folder_from_exe(exe_path: &str) -> Option<String> {
    let cleaned = clean_path_str(exe_path);
    let path = Path::new(&cleaned);
    if !path.is_absolute() || is_windows_system_path(&cleaned) || is_installer_cache_path(&cleaned) {
        return None;
    }
    let lower = cleaned.to_lowercase();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if matches!(
        file_name.as_str(),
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
            | "sdbinst.exe"
    ) || lower.ends_with(r"\steam\steam.exe")
    {
        return None;
    }
    let mut dir = path.parent()?;
    if let Some(sub) = dir.file_name().and_then(|n| n.to_str())
        && matches!(
            sub.to_ascii_lowercase().as_str(),
            "uninstall"
                | "uninst"
                | "uninstaller"
                | "bin"
                | "bin64"
                | "bin32"
                | "editor"
                | "qt_dependencies"
        )
        && let Some(parent) = dir.parent()
        && useful_direct(&parent.to_string_lossy())
    {
        dir = parent;
    }
    let dir_str = clean_path_str(&dir.to_string_lossy());
    useful_direct(&dir_str).then_some(dir_str)
}

fn resolve_program_location(location: &str, display_icon: &str, uninstall_string: &str) -> String {
    let cleaned = clean_path_str(location);
    if !cleaned.is_empty() {
        return cleaned;
    }
    if let Some(icon) = extract_icon_path(display_icon)
        && let Some(dir) = infer_folder_from_exe(&icon)
        && Path::new(&dir).is_dir()
    {
        return dir;
    }
    if let Some((exe, _)) = parse_uninstall_command(uninstall_string)
        && let Some(dir) = infer_folder_from_exe(&exe)
        && Path::new(&dir).is_dir()
    {
        return dir;
    }
    String::new()
}

/// Converts a standard `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` GUID into the 32-character
/// uppercase compressed identifier used under Windows Installer's `UserData\...\Components`.
pub fn compress_msi_guid(guid: &str) -> Option<String> {
    let inner = guid.trim().strip_prefix('{')?.strip_suffix('}')?;
    let parts: Vec<&str> = inner.split('-').collect();
    if parts.len() != 5 {
        return None;
    }
    let expected = [8, 4, 4, 4, 12];
    for (part, &len) in parts.iter().zip(&expected) {
        if part.len() != len || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
    }
    let mut out = String::with_capacity(32);
    for &part in &parts[..3] {
        for c in part.chars().rev() {
            out.push(c.to_ascii_uppercase());
        }
    }
    for &part in &parts[3..] {
        for &[a, b] in part.as_bytes().as_chunks::<2>().0 {
            out.push((b as char).to_ascii_uppercase());
            out.push((a as char).to_ascii_uppercase());
        }
    }
    Some(out)
}

fn extract_msi_compressed_guid(key: &str, uninstall_string: &str) -> Option<String> {
    if let Some(id) = compress_msi_guid(key) {
        return Some(id);
    }
    let lower = uninstall_string.to_ascii_lowercase();
    if !lower.contains("msiexec") {
        return None;
    }
    let start = uninstall_string.find('{')?;
    let end = uninstall_string[start..].find('}')?;
    compress_msi_guid(&uninstall_string[start..=start + end])
}

fn deepest_common_dir(paths: &[PathBuf]) -> Option<PathBuf> {
    let first = paths.first()?;
    let mut common: Vec<_> = first.components().collect();
    for path in &paths[1..] {
        let comps: Vec<_> = path.components().collect();
        let shared = common
            .iter()
            .zip(&comps)
            .take_while(|(a, b)| a.as_os_str().eq_ignore_ascii_case(b.as_os_str()))
            .count();
        common.truncate(shared);
        if common.is_empty() {
            return None;
        }
    }
    let mut out = PathBuf::new();
    for comp in common {
        out.push(comp.as_os_str());
    }
    Some(out)
}

fn climb_msi_subdir(dir: &Path) -> PathBuf {
    if let Some(sub) = dir.file_name().and_then(|n| n.to_str())
        && matches!(
            sub.to_ascii_lowercase().as_str(),
            "x64" | "x86" | "win64" | "win32" | "bin" | "bin64" | "bin32" | "drivers" | "service"
        )
        && let Some(parent) = dir.parent()
        && useful_direct(&parent.to_string_lossy())
        && parent.is_dir()
    {
        return parent.to_path_buf();
    }
    dir.to_path_buf()
}

fn choose_msi_install_dir(dirs: &[PathBuf]) -> Option<String> {
    if dirs.is_empty() {
        return None;
    }
    // Group by the shallowest `useful_direct` ancestor (e.g. `C:\Program Files\Tailscale` vs
    // `C:\ProgramData\Tailscale`) so auxiliary ProgramData files do not collapse the common root to `C:\`.
    let mut buckets: HashMap<String, Vec<PathBuf>> = HashMap::new();
    for dir in dirs {
        let mut anchor = dir.as_path();
        while let Some(parent) = anchor.parent() {
            if useful_direct(&parent.to_string_lossy()) {
                anchor = parent;
            } else {
                break;
            }
        }
        let key = lower_path(&anchor.to_string_lossy());
        buckets.entry(key).or_default().push(dir.clone());
    }
    let mut best: Option<(u8, usize, String)> = None;
    for (anchor_key, group) in buckets {
        let Some(common) = deepest_common_dir(&group) else {
            continue;
        };
        let climbed = climb_msi_subdir(&common);
        let cleaned = clean_path_str(&climbed.to_string_lossy());
        if !useful_direct(&cleaned) || !Path::new(&cleaned).is_dir() {
            continue;
        }
        // Prefer Program Files / Programs install roots over ProgramData or AppData caches.
        let tier = if anchor_key.contains(r"\program files") || anchor_key.contains(r"\programs\") {
            2
        } else if !anchor_key.contains(r"\programdata\") && !anchor_key.contains(r"\appdata\") {
            1
        } else {
            0
        };
        let score = (tier, group.len());
        if best
            .as_ref()
            .is_none_or(|(bt, bc, _)| score > (*bt, *bc))
        {
            best = Some((tier, group.len(), cleaned));
        }
    }
    best.map(|(_, _, path)| path)
}

/// Discovered `(location, drive, component_bytes, child_msi_count)` for MSI products and WiX Burn
/// bundles that leave `InstallLocation` empty. Cached in memory per program key so refreshes are instant.
#[derive(Clone, Debug)]
pub struct MsiEnrichment {
    pub key: String,
    pub location: String,
    pub drive: String,
    /// Exact byte total measured on disk across Windows Installer component keypaths when no
    /// dedicated install folder exists (e.g. WiX Burn bundles like Windows SDK / .NET Runtime,
    /// or redistributables installed into shared system folders).
    pub component_bytes: Option<u64>,
    /// Number of child MSI subcomponents owned by a WiX Burn bundle (0 for standalone MSIs).
    pub child_msi_count: usize,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct MsiCachedEntry {
    location: String,
    drive: String,
    component_bytes: Option<u64>,
    child_msi_count: usize,
    component_files: Vec<String>,
    child_guids: Vec<(String, String)>,
}

const MSI_CACHE_VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
struct DiskMsiCache {
    version: u32,
    fingerprint: u64,
    /// When it was written; older files, without it, count as expired.
    #[serde(default)]
    saved_at: u64,
    entries: HashMap<String, MsiCachedEntry>,
}

static MSI_CACHE: OnceLock<Mutex<HashMap<String, MsiCachedEntry>>> = OnceLock::new();
static MSI_CACHE_DIRTY: AtomicBool = AtomicBool::new(false);

fn msi_cache_fingerprint() -> u64 {
    use crate::catalog::hash_subkeys;
    use std::{
        collections::hash_map::DefaultHasher,
        hash::{Hash, Hasher},
    };
    use windows::Win32::System::Registry::{
        HKEY_CURRENT_USER as WIN_HKCU, HKEY_LOCAL_MACHINE as WIN_HKLM,
        KEY_WOW64_64KEY as WIN_WOW64_64, REG_SAM_FLAGS,
    };

    let mut hash = DefaultHasher::new();
    crate::catalog::fingerprint(&[]).hash(&mut hash);

    if let Ok(user_data) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData",
        KEY_READ | KEY_WOW64_64KEY,
    ) {
        let mut sids: Vec<String> = user_data.enum_keys().flatten().collect();
        sids.sort();
        for sid in sids {
            sid.hash(&mut hash);
            let products = format!(
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\{sid}\Products"
            );
            hash_subkeys(&mut hash, WIN_HKLM, &products, WIN_WOW64_64);
        }
    }
    hash_subkeys(
        &mut hash,
        WIN_HKLM,
        r"SOFTWARE\Classes\Installer\Dependencies",
        WIN_WOW64_64,
    );
    hash_subkeys(
        &mut hash,
        WIN_HKCU,
        r"Software\Classes\Installer\Dependencies",
        REG_SAM_FLAGS(0),
    );
    hash.finish()
}

/// A saved cache older than this is not trusted: Windows Installer sizes change with updates
/// that do not touch the registrations the fingerprint reads.
const MSI_CACHE_MAX_AGE: u64 = 7 * 86_400;

/// Loads persisted Windows Installer enrichments from `dados\msi_cache.json` when still valid
/// for the current machine catalog and MSI product registry state, unless `refresh`. Returns the
/// fingerprint taken now, before anything is resolved: `save_msi_cache` must stamp the cache with
/// the state it was built from, not with a state that changed meanwhile.
pub fn load_msi_cache(dados: &Path, refresh: bool) -> u64 {
    let fingerprint = msi_cache_fingerprint();
    let cache = MSI_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if refresh || !cache.lock().unwrap_or_else(|e| e.into_inner()).is_empty() {
        return fingerprint;
    }
    let path = dados.join("msi_cache.json");
    let Some(disk) = fs::read(&path)
        .ok()
        .and_then(|raw| serde_json::from_slice::<DiskMsiCache>(&raw).ok())
    else {
        return fingerprint;
    };
    if disk.version != MSI_CACHE_VERSION
        || disk.fingerprint != fingerprint
        || now().saturating_sub(disk.saved_at) > MSI_CACHE_MAX_AGE
    {
        return fingerprint;
    }
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if guard.is_empty() {
        for (k, v) in disk.entries {
            guard.entry(k).or_insert(v);
        }
    }
    fingerprint
}

/// Persists the in-memory Windows Installer enrichment cache to `dados\msi_cache.json`, stamped
/// with `fingerprint` from `load_msi_cache`. Skips rewriting when nothing changed.
pub fn save_msi_cache(dados: &Path, fingerprint: u64) {
    let path = dados.join("msi_cache.json");
    if !MSI_CACHE_DIRTY.load(Ordering::Relaxed) && path.is_file() {
        return;
    }
    let Some(cache) = MSI_CACHE.get() else {
        return;
    };
    let entries = cache.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if entries.is_empty() {
        return;
    }
    let disk = DiskMsiCache {
        version: MSI_CACHE_VERSION,
        fingerprint,
        saved_at: now(),
        entries,
    };
    let Ok(bytes) = serde_json::to_vec(&disk) else {
        return;
    };
    if fs::create_dir_all(dados).is_ok() && write_atomic(&path, &bytes).is_ok() {
        MSI_CACHE_DIRTY.store(false, Ordering::Relaxed);
    }
}

/// Extracts a `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` GUID from an Uninstall key or a
/// `Package Cache\{GUID}\...` Burn bundle path.
fn extract_bundle_guid(key: &str, uninstall_string: &str) -> Option<String> {
    let trimmed = key.trim();
    if compress_msi_guid(trimmed).is_some() {
        return Some(trimmed.to_ascii_lowercase());
    }
    let lower = uninstall_string.to_ascii_lowercase();
    let marker = r"\package cache\";
    let pos = lower.find(marker)?;
    let rest = &uninstall_string[pos + marker.len()..];
    let end = rest.find('\\').unwrap_or(rest.len());
    let candidate = rest[..end].trim();
    compress_msi_guid(candidate).map(|_| candidate.to_ascii_lowercase())
}

/// True when a Windows Installer component is also registered to a client outside `owned`: another
/// product, or the all-zero client that marks a permanent component. Uninstalling the owner
/// leaves such a file in place, so it must never be attributed to it.
fn msi_component_shared(clients: &[&str], owned: &HashSet<String>) -> bool {
    clients.iter().any(|client| !owned.contains(*client))
}

/// True when a Burn child package is also a dependency of something other than `parent`: a
/// provider key that is not a bundle GUID (Visual Studio and other installers), or another bundle
/// that is still installed. Uninstalling `parent` leaves such a package in place.
fn burn_child_shared(
    dependents: &[String],
    parent: &str,
    bundle_installed: &mut impl FnMut(&str) -> bool,
) -> bool {
    dependents
        .iter()
        .any(|d| d != parent && (compress_msi_guid(d).is_none() || bundle_installed(d)))
}

/// A Burn bundle is installed while its `Uninstall\{GUID}` entry exists (either view, either hive).
fn is_bundle_registered(bundle_guid: &str) -> bool {
    let sub = format!(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{bundle_guid}");
    [
        (HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY),
        (HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY),
        (HKEY_CURRENT_USER, 0),
    ]
    .into_iter()
    .any(|(hive, view)| {
        RegKey::predef(hive)
            .open_subkey_with_flags(&sub, KEY_READ | view)
            .is_ok()
    })
}

/// Maps lowercased Burn bundle `{GUID}` -> deduplicated `(raw_child_guid, packed_32char_guid)` list
/// from both `HKLM\SOFTWARE\Classes\Installer\Dependencies` and `HKCU\Software\Classes\Installer\Dependencies`.
/// Children that another installed bundle or installer also depends on are left out: they stay
/// installed when the bundle is removed.
fn build_burn_children_map() -> HashMap<String, Vec<(String, String)>> {
    let mut map: HashMap<String, Vec<(String, String)>> = HashMap::new();
    let mut installed_cache: HashMap<String, bool> = HashMap::new();
    let mut bundle_installed = |guid: &str| {
        *installed_cache
            .entry(guid.to_owned())
            .or_insert_with(|| is_bundle_registered(guid))
    };
    for (predef, subkey, flags) in [
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Classes\Installer\Dependencies",
            KEY_READ | KEY_WOW64_64KEY,
        ),
        (
            HKEY_CURRENT_USER,
            r"Software\Classes\Installer\Dependencies",
            KEY_READ,
        ),
    ] {
        let Ok(dep_root) = RegKey::predef(predef).open_subkey_with_flags(subkey, flags) else {
            continue;
        };
        for sub_name in dep_root.enum_keys().flatten() {
            let Ok(sub_key) = dep_root.open_subkey_with_flags(&sub_name, flags) else {
                continue;
            };
            let default_val = sub_key.get_value::<String, _>("").unwrap_or_default();
            let raw_child = if compress_msi_guid(&default_val).is_some() {
                default_val.trim().to_owned()
            } else if compress_msi_guid(&sub_name).is_some() {
                sub_name.trim().to_owned()
            } else {
                continue;
            };
            let Some(packed) = compress_msi_guid(&raw_child) else {
                continue;
            };
            let Ok(deps) = sub_key.open_subkey_with_flags("Dependents", flags) else {
                continue;
            };
            let raw_child_lower = raw_child.to_ascii_lowercase();
            let dependents: Vec<String> = deps
                .enum_keys()
                .flatten()
                .map(|name| name.trim().to_ascii_lowercase())
                .filter(|name| !name.is_empty() && *name != raw_child_lower)
                .collect();
            for parent_lower in &dependents {
                if compress_msi_guid(parent_lower).is_none()
                    || burn_child_shared(&dependents, parent_lower, &mut bundle_installed)
                {
                    continue;
                }
                let entry = map.entry(parent_lower.clone()).or_default();
                if !entry.iter().any(|(_, p)| p == &packed) {
                    entry.push((raw_child.clone(), packed.clone()));
                }
            }
        }
    }
    map
}

/// Measures the exact byte total across unique existing file paths, using up to 4 threads when
/// there are many files (e.g. Windows SDK with ~9,300 component keypaths).
fn measure_existing_files_bytes(paths: &[String], cancel: &AtomicBool) -> (Vec<String>, u64) {
    if paths.is_empty() {
        return (Vec::new(), 0);
    }
    let stat_chunk = |slice: &[String]| -> (Vec<String>, u64) {
        let mut kept = Vec::new();
        let mut total = 0u64;
        for p in slice {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            if let Ok(meta) = fs::symlink_metadata(p)
                && meta.is_file()
            {
                total = total.saturating_add(meta.len());
                kept.push(p.clone());
            }
        }
        (kept, total)
    };
    if paths.len() < 256 {
        return stat_chunk(paths);
    }
    let workers = 4usize.min(paths.len());
    let chunk_size = paths.len().div_ceil(workers);
    let mut existing = Vec::with_capacity(paths.len());
    let mut total = 0u64;
    std::thread::scope(|s| {
        let handles: Vec<_> = paths
            .chunks(chunk_size)
            .map(|chunk| s.spawn(move || stat_chunk(chunk)))
            .collect();
        for h in handles {
            if let Ok((kept, bytes)) = h.join() {
                existing.extend(kept);
                total = total.saturating_add(bytes);
            }
        }
    });
    (existing, total)
}

/// Collects any bootstrapper files inside `C:\ProgramData\Package Cache\{bundle_guid}` when an
/// uninstall command points there, so preview size and audit inventory agree to the byte.
fn package_cache_bootstrapper_files(uninstall_string: &str) -> Vec<String> {
    if !is_installer_cache_path(uninstall_string) {
        return Vec::new();
    }
    let Some((exe, _)) = parse_uninstall_command(uninstall_string) else {
        return Vec::new();
    };
    let Some(dir) = Path::new(&exe).parent() else {
        return Vec::new();
    };
    if !is_installer_cache_path(&dir.to_string_lossy()) || !dir.is_dir() {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files = Vec::new();
    for entry in entries.flatten() {
        if entry.file_type().is_ok_and(|ft| ft.is_file()) {
            files.push(clean_path_str(&entry.path().to_string_lossy()));
        }
    }
    files
}

/// Uses Windows Installer's readable `Installer\Dependencies` + `UserData\...\Components` indexes
/// to recover missing drives, real install directories, and exact component sizes/file lists for
/// both standalone MSI products and composite WiX Burn bundles (Windows SDK, .NET Runtime, VC++).
/// Intended to run on a background-priority thread.
pub fn resolve_msi_enrichments(
    apps: &[Program],
    force_refresh: bool,
    cancel: &AtomicBool,
) -> Vec<MsiEnrichment> {
    let cache = MSI_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if force_refresh {
        cache.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    struct PendingSlot {
        app_indices: Vec<usize>,
        cache_key: String,
        is_burn: bool,
        uninstall_string: String,
        child_guids: Vec<(String, String)>,
        drives: HashMap<String, usize>,
        dirs: Vec<PathBuf>,
        win_files: usize,
        raw_files: Vec<String>,
    }

    let mut out = Vec::new();
    let mut pending_slots: Vec<PendingSlot> = Vec::new();
    let mut slot_by_key: HashMap<String, usize> = HashMap::new();
    let mut burn_map: Option<HashMap<String, Vec<(String, String)>>> = None;

    {
        let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        for (idx, app) in apps.iter().enumerate() {
            if app.stale || !app.location.is_empty() || !app.size_target.is_empty() {
                continue;
            }
            if app.key.is_empty() {
                continue;
            }
            let cache_key = app.key.to_ascii_lowercase();
            if let Some(cached) = guard.get(&cache_key) {
                let loc = if !cached.location.is_empty() && Path::new(&cached.location).is_dir() {
                    cached.location.clone()
                } else {
                    String::new()
                };
                let drv = if app.drive.is_empty() {
                    cached.drive.clone()
                } else {
                    String::new()
                };
                if !loc.is_empty()
                    || !drv.is_empty()
                    || cached.component_bytes.is_some()
                    || cached.child_msi_count > 0
                {
                    out.push(MsiEnrichment {
                        key: app.key.clone(),
                        location: loc,
                        drive: drv,
                        component_bytes: cached.component_bytes,
                        child_msi_count: cached.child_msi_count,
                    });
                }
                continue;
            }

            if let Some(&slot_idx) = slot_by_key.get(&cache_key) {
                pending_slots[slot_idx].app_indices.push(idx);
                continue;
            }

            let bundle_guid = extract_bundle_guid(&app.key, &app.uninstall_string);
            let is_cache_uninst = is_installer_cache_path(&app.uninstall_string);
            let mut child_guids = Vec::new();
            let mut is_burn = false;

            if let Some(ref bg) = bundle_guid
                && (is_cache_uninst || compress_msi_guid(&app.key).is_some())
            {
                let bmap = burn_map.get_or_insert_with(build_burn_children_map);
                if let Some(children) = bmap.get(bg)
                    && !children.is_empty()
                {
                    child_guids = children.clone();
                    is_burn = true;
                }
            }

            if !is_burn {
                if is_cache_uninst {
                    continue;
                }
                let Some(packed) = extract_msi_compressed_guid(&app.key, &app.uninstall_string)
                else {
                    continue;
                };
                child_guids.push((app.key.clone(), packed));
            }

            let slot_idx = pending_slots.len();
            slot_by_key.insert(cache_key.clone(), slot_idx);
            pending_slots.push(PendingSlot {
                app_indices: vec![idx],
                cache_key,
                is_burn,
                uninstall_string: app.uninstall_string.clone(),
                child_guids,
                drives: HashMap::new(),
                dirs: Vec::new(),
                win_files: 0,
                raw_files: Vec::new(),
            });
        }
    }

    if pending_slots.is_empty() || cancel.load(Ordering::Relaxed) {
        return out;
    }

    let mut wanted_packed: HashMap<String, Vec<usize>> = HashMap::new();
    for (slot_idx, slot) in pending_slots.iter().enumerate() {
        for (_, packed) in &slot.child_guids {
            wanted_packed
                .entry(packed.clone())
                .or_default()
                .push(slot_idx);
        }
    }
    // Product codes each slot owns (one MSI, or every child of a Burn bundle).
    let slot_owned: Vec<HashSet<String>> = pending_slots
        .iter()
        .map(|slot| slot.child_guids.iter().map(|(_, p)| p.clone()).collect())
        .collect();

    if let Ok(user_data) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData",
        KEY_READ | KEY_WOW64_64KEY,
    ) {
        for sid in user_data.enum_keys().flatten() {
            if cancel.load(Ordering::Relaxed) {
                return out;
            }
            let Ok(components) = user_data.open_subkey_with_flags(
                format!(r"{sid}\Components"),
                KEY_READ | KEY_WOW64_64KEY,
            ) else {
                continue;
            };
            for comp_name in components.enum_keys().flatten() {
                if cancel.load(Ordering::Relaxed) {
                    return out;
                }
                let Ok(comp_key) =
                    components.open_subkey_with_flags(&comp_name, KEY_READ | KEY_WOW64_64KEY)
                else {
                    continue;
                };
                // Every value name is the packed code of a product that uses this component.
                let entries: Vec<(String, winreg::RegValue)> = comp_key
                    .enum_values()
                    .flatten()
                    .filter(|(name, _)| name.len() == 32)
                    .map(|(name, val)| (name.to_ascii_uppercase(), val))
                    .collect();
                if !entries.iter().any(|(name, _)| wanted_packed.contains_key(name)) {
                    continue;
                }
                let clients: Vec<&str> = entries.iter().map(|(name, _)| name.as_str()).collect();
                for (upper, val) in &entries {
                    let Some(subscribers) = wanted_packed.get(upper) else {
                        continue;
                    };
                    if !matches!(val.vtype, REG_SZ | REG_EXPAND_SZ) {
                        continue;
                    }
                    let Some(raw) = decode_reg_utf16_segments(&val.bytes, false).into_iter().next()
                    else {
                        continue;
                    };
                    let b = raw.as_bytes();
                    // Skip MSI registry keypaths (`00:\`, `01:\`, `02:\`, `20:\`, `22:\`).
                    if b.len() < 4 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
                        continue;
                    }
                    // MSI prefixes non-keypath file entries with `?` after `:\` (e.g. `C:\?WINDOWS\...`).
                    let cleaned_raw = if b[3] == b'?' {
                        format!("{}{}", &raw[..3], &raw[4..])
                    } else {
                        raw
                    };
                    let is_dir_entry = cleaned_raw.ends_with('\\');
                    let cleaned = clean_path_str(&cleaned_raw);
                    let path = Path::new(&cleaned);
                    let Some(drv) = drive_label(path) else {
                        continue;
                    };
                    let is_win = is_windows_system_path(&cleaned);
                    let candidate_dir = if !is_win
                        && !is_installer_cache_path(&cleaned)
                        && !is_shared_msi_dir(&cleaned)
                    {
                        let d = if is_dir_entry && path.is_dir() {
                            Some(path.to_path_buf())
                        } else {
                            path.parent().map(Path::to_path_buf)
                        };
                        d.filter(|d| useful_direct(&d.to_string_lossy()) && d.is_dir())
                    } else {
                        None
                    };
                    for &slot_idx in subscribers {
                        let slot = &mut pending_slots[slot_idx];
                        *slot.drives.entry(drv.clone()).or_insert(0) += 1;
                        // Shared with another product (or permanent): it stays after this
                        // uninstall, so neither the file nor its folder belongs to this program.
                        if msi_component_shared(&clients, &slot_owned[slot_idx]) {
                            continue;
                        }
                        if !is_dir_entry {
                            slot.raw_files.push(cleaned.clone());
                        }
                        if !slot.is_burn {
                            if is_win {
                                slot.win_files += 1;
                            } else if let Some(ref d) = candidate_dir {
                                slot.dirs.push(d.clone());
                            }
                        }
                    }
                }
            }
        }
    }

    if cancel.load(Ordering::Relaxed) {
        return out;
    }

    let other_app_locs: Vec<String> = apps
        .iter()
        .filter(|a| !a.stale && !a.location.trim().is_empty())
        .map(|a| clean_path_str(&a.location))
        .collect();

    let mut finalized: Vec<(String, Vec<usize>, MsiCachedEntry)> =
        Vec::with_capacity(pending_slots.len());
    for mut slot in pending_slots {
        if cancel.load(Ordering::Relaxed) {
            return out;
        }
        // Only standalone non-Burn MSIs with a dedicated folder outside Windows/shared roots
        // receive a `location`. Reject any candidate directory that strictly contains another
        // installed app (shared vendor root like `C:\Program Files\Adobe`).
        let resolved_loc = if !slot.is_burn && !slot.dirs.is_empty() && slot.dirs.len() >= slot.win_files
        {
            choose_msi_install_dir(&slot.dirs)
                .filter(|cand| {
                    let cand_low = lower_path(cand);
                    !other_app_locs.iter().any(|other| {
                        let other_low = lower_path(other);
                        other_low != cand_low && inside(other, cand)
                    })
                })
                .unwrap_or_default()
        } else {
            String::new()
        };
        let resolved_drv = if !resolved_loc.is_empty() {
            drive_label(Path::new(&resolved_loc)).unwrap_or_default()
        } else {
            slot.drives
                .iter()
                .max_by_key(|(_, c)| *c)
                .map(|(d, _)| d.clone())
                .unwrap_or_default()
        };

        let mut component_files = Vec::new();
        let mut component_bytes = None;
        if resolved_loc.is_empty() {
            if slot.is_burn {
                slot.raw_files
                    .extend(package_cache_bootstrapper_files(&slot.uninstall_string));
            }
            let mut seen_lower: HashSet<String> = HashSet::with_capacity(slot.raw_files.len());
            let mut unique_paths = Vec::with_capacity(slot.raw_files.len());
            for p in slot.raw_files {
                let low = p.to_lowercase();
                if seen_lower.insert(low) {
                    unique_paths.push(p);
                }
            }
            let (existing, bytes) = measure_existing_files_bytes(&unique_paths, cancel);
            if cancel.load(Ordering::Relaxed) {
                return out;
            }
            if !existing.is_empty() {
                component_files = existing;
                component_bytes = Some(bytes);
            }
        }

        let child_msi_count = if slot.is_burn {
            slot.child_guids.len()
        } else {
            0
        };
        finalized.push((
            slot.cache_key,
            slot.app_indices,
            MsiCachedEntry {
                location: resolved_loc,
                drive: resolved_drv,
                component_bytes,
                child_msi_count,
                component_files,
                child_guids: if slot.is_burn {
                    slot.child_guids
                } else {
                    Vec::new()
                },
            },
        ));
    }

    if cancel.load(Ordering::Relaxed) {
        return out;
    }

    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if !finalized.is_empty() {
        MSI_CACHE_DIRTY.store(true, Ordering::Relaxed);
    }
    for (cache_key, indices, entry) in finalized {
        let loc = entry.location.clone();
        let drv = entry.drive.clone();
        let comp_bytes = entry.component_bytes;
        let child_count = entry.child_msi_count;
        guard.insert(cache_key, entry);
        for idx in indices {
            let app = &apps[idx];
            let out_loc = if app.location.is_empty() {
                loc.clone()
            } else {
                String::new()
            };
            let out_drv = if app.drive.is_empty() {
                drv.clone()
            } else {
                String::new()
            };
            if !out_loc.is_empty()
                || !out_drv.is_empty()
                || comp_bytes.is_some()
                || child_count > 0
            {
                out.push(MsiEnrichment {
                    key: app.key.clone(),
                    location: out_loc,
                    drive: out_drv,
                    component_bytes: comp_bytes,
                    child_msi_count: child_count,
                });
            }
        }
    }
    out
}

/// Returns the cached (or on-demand resolved) Windows Installer component file paths for an MSI or
/// WiX Burn bundle that does not have a dedicated install directory.
fn msi_component_files_for_program(program: &Program, cancel: &AtomicBool) -> Vec<String> {
    if program.key.is_empty() || !program.location.is_empty() || !program.size_target.is_empty() {
        return Vec::new();
    }
    let cache = MSI_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let cache_key = program.key.to_ascii_lowercase();
    if let Some(entry) = cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&cache_key)
    {
        return entry.component_files.clone();
    }
    let _ = resolve_msi_enrichments(std::slice::from_ref(program), false, cancel);
    cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&cache_key)
        .map(|e| e.component_files.clone())
        .unwrap_or_default()
}

/// Returns the Burn child MSI `(raw_guid, packed_32char_guid)` list for a composite bundle.
fn burn_child_guids_for_program(program: &Program) -> Vec<(String, String)> {
    if program.key.is_empty() {
        return Vec::new();
    }
    let cache = MSI_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let cache_key = program.key.to_ascii_lowercase();
    if let Some(entry) = cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&cache_key)
    {
        return entry.child_guids.clone();
    }
    let Some(bg) = extract_bundle_guid(&program.key, &program.uninstall_string) else {
        return Vec::new();
    };
    if !is_installer_cache_path(&program.uninstall_string) && compress_msi_guid(&program.key).is_none()
    {
        return Vec::new();
    }
    build_burn_children_map().remove(&bg).unwrap_or_default()
}

/// Resolves the installation drive (`"C:"`, `"D:"`, etc.) from `InstallLocation`,
/// falling back to `DisplayIcon`, `UninstallString`, and known single-file uninstall targets
/// (ignoring Windows system binaries and Steam's shared icon cache so every drive badge
/// reflects the real install volume).
pub fn resolve_program_drive(location: &str, display_icon: &str, uninstall_string: &str) -> String {
    if !location.trim().is_empty()
        && let Some(d) = drive_label(Path::new(location))
    {
        return d;
    }
    if let Some(icon_clean) = extract_icon_path(display_icon) {
        let lower = icon_clean.to_lowercase();
        if !is_windows_system_path(&icon_clean)
            && !lower.contains(r"\steam\steam\games\")
            && let Some(d) = drive_label(Path::new(&icon_clean))
        {
            return d;
        }
    }
    if let Some((exe, _)) = parse_uninstall_command(uninstall_string) {
        let lower = exe.to_lowercase();
        let name = Path::new(&exe)
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_lowercase)
            .unwrap_or_default();
        if !is_windows_system_path(&exe)
            && !matches!(
                name.as_str(),
                "msiexec.exe" | "rundll32.exe" | "cmd.exe" | "steam.exe"
            )
            && !lower.ends_with(r"\steam\steam.exe")
            && let Some(d) = drive_label(Path::new(&exe))
        {
            return d;
        }
    }
    if let Some(target_file) = extract_single_file_uninstall_target(uninstall_string)
        && let Some(d) = drive_label(Path::new(&target_file))
    {
        return d;
    }
    String::new()
}

fn is_steam_client_root(dir: &str, steam_roots: &[PathBuf]) -> bool {
    let lower = lower_path(dir);
    steam_roots
        .iter()
        .any(|root| lower_path(&root.to_string_lossy()) == lower)
}

fn resolve_size_target(
    location: &str,
    display_icon: &str,
    uninstall_string: &str,
    steam_roots: &[PathBuf],
) -> String {
    if !location.is_empty() {
        return String::new();
    }
    if let Some(target_file) = extract_single_file_uninstall_target(uninstall_string)
        && Path::new(&target_file).is_file()
    {
        return target_file;
    }
    // The Steam client lives inside a protected Steam library root (`useful_direct == false` so
    // cleanup never deletes the whole library). Expose it only as a size target.
    for candidate in [
        extract_icon_path(display_icon),
        parse_uninstall_command(uninstall_string).map(|(exe, _)| exe),
    ]
    .into_iter()
    .flatten()
    {
        let cleaned = clean_path_str(&candidate);
        let path = Path::new(&cleaned);
        let is_steam_exe = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("steam.exe"));
        if !is_steam_exe
            && let Some(parent) = path.parent()
            && parent.is_dir()
        {
            let parent_str = clean_path_str(&parent.to_string_lossy());
            if is_steam_client_root(&parent_str, steam_roots) {
                return parent_str;
            }
        }
    }
    String::new()
}

pub fn installed() -> Vec<Program> {
    let mut inferred = Vec::new();
    let steam_installs = steam_install_roots();
    let steam_libs = steam_library_roots();
    let has_steam_libs = !steam_libs.is_empty();
    let steam_manifest_dirs = steam_folders_by_id(steam_manifests_in(&steam_libs));
    let steam_manifests: HashSet<String> = steam_manifest_dirs.keys().cloned().collect();
    let mut apps = Vec::new();
    for (hive, hive_name, flags) in [
        (HKEY_LOCAL_MACHINE, "HKLM", KEY_WOW64_64KEY),
        (HKEY_LOCAL_MACHINE, "HKLM", KEY_WOW64_32KEY),
        (HKEY_CURRENT_USER, "HKCU", KEY_WOW64_64KEY),
        (HKEY_CURRENT_USER, "HKCU", KEY_WOW64_32KEY),
    ] {
        let base = "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall";
        let Ok(root) = RegKey::predef(hive).open_subkey_with_flags(base, KEY_READ | flags) else {
            continue;
        };
        for name in root.enum_keys().flatten() {
            let Ok(key) = root.open_subkey_with_flags(&name, KEY_READ | flags) else {
                continue;
            };
            let Ok(display) = key.get_value::<String, _>("DisplayName") else {
                continue;
            };
            if display.trim().is_empty() {
                continue;
            }
            let expand_view = |raw: &str| -> String {
                if flags == KEY_WOW64_32KEY {
                    let p32 = expand_env_32(raw);
                    let p64 = expand_env(raw);
                    if p32 != p64
                        && matches!(Path::new(&p32).try_exists(), Ok(false))
                        && !matches!(Path::new(&p64).try_exists(), Ok(false))
                    {
                        p64
                    } else {
                        p32
                    }
                } else {
                    expand_env(raw)
                }
            };
            let raw_location = key
                .get_value::<String, _>("InstallLocation")
                .unwrap_or_default();
            let raw_location = expand_view(raw_location.trim().trim_matches('"'));
            let uninstall_string = key
                .get_value::<String, _>("UninstallString")
                .unwrap_or_default();
            let uninstall_string = expand_view(uninstall_string.trim());
            let quiet_uninstall_string = key
                .get_value::<String, _>("QuietUninstallString")
                .unwrap_or_default();
            let quiet_uninstall_string = expand_view(quiet_uninstall_string.trim());
            let effective_uninstall = if uninstall_string.is_empty() {
                quiet_uninstall_string.as_str()
            } else {
                uninstall_string.as_str()
            };
            let display_icon = key
                .get_value::<String, _>("DisplayIcon")
                .unwrap_or_default();
            let display_icon = expand_view(&display_icon);
            let system_component = key
                .get_value::<u32, _>("SystemComponent")
                .is_ok_and(|v| v != 0)
                || key.get_value::<String, _>("ParentKeyName").is_ok();
            let stale = !system_component
                && !display_icon_target_exists(&display_icon)
                && is_stale_uninstall_entry(
                    &name,
                    &raw_location,
                    effective_uninstall,
                    &steam_manifests,
                    has_steam_libs,
                );
            let raw_location_empty = clean_path_str(&raw_location).is_empty();
            let (manifest_location, other_locations) = if stale {
                (None, Vec::new())
            } else {
                steam_manifest_folders(&name, &raw_location, &steam_manifest_dirs)
            };
            let from_manifest = manifest_location.is_some();
            let location = if stale {
                raw_location
            } else if let Some(dir) = manifest_location {
                dir
            } else {
                resolve_program_location(&raw_location, &display_icon, effective_uninstall)
            };
            let size_target = if stale {
                String::new()
            } else {
                resolve_size_target(&location, &display_icon, effective_uninstall, &steam_installs)
            };
            if !stale && raw_location_empty && !from_manifest && !location.is_empty() {
                inferred.push(apps.len());
            }
            let drive = resolve_program_drive(&location, &display_icon, effective_uninstall);
            let reg_base = if hive == HKEY_LOCAL_MACHINE && flags == KEY_WOW64_32KEY {
                "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall"
            } else if hive == HKEY_LOCAL_MACHINE {
                "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall"
            } else {
                base
            };
            apps.push(Program {
                name: display.trim().to_owned(),
                publisher: key
                    .get_value::<String, _>("Publisher")
                    .unwrap_or_default()
                    .trim()
                    .to_owned(),
                version: key
                    .get_value::<String, _>("DisplayVersion")
                    .unwrap_or_default()
                    .trim()
                    .to_owned(),
                location,
                key: name.clone(),
                registry_path: format!("{hive_name}\\{reg_base}\\{name} [{flags}]"),
                uninstall_string,
                quiet_uninstall_string,
                drive,
                system_component,
                stale,
                estimated_bytes: key
                    .get_value::<u32, _>("EstimatedSize")
                    .map_or(0, |kib| u64::from(kib) * 1024),
                size_target,
                other_locations,
            });
        }
    }
    discard_shared_inferred_folders(&mut apps, &inferred);
    apps.extend(collect_epic_programs(&apps));
    apps.extend(collect_msix_programs(&apps));
    apps.extend(collect_local_programs(&apps));
    promote_named_parent_locations(&mut apps);
    merge_repeated(&mut apps);
    apps
}

/// Promotes `InstallLocation` one level up when an installer registers a dedicated subfolder
/// (e.g. `C:\Project Jade\Launcher` or `...\Helium\Application`) whose parent folder matches
/// the exact program name and contains no other installed program.
fn promote_named_parent_locations(apps: &mut [Program]) {
    promote_named_parent_locations_if(apps, |parent_str| {
        useful_direct(parent_str)
            && !is_installer_cache_path(parent_str)
            && !is_windows_system_path(parent_str)
            && Path::new(parent_str).is_dir()
    });
}

fn promote_named_parent_locations_if(apps: &mut [Program], allow_parent: impl Fn(&str) -> bool) {
    let snapshot: Vec<(String, String, String, bool)> = apps
        .iter()
        .map(|a| {
            (
                a.key.clone(),
                a.name.clone(),
                lower_path(&a.location),
                a.stale,
            )
        })
        .collect();
    for (idx, app) in apps.iter_mut().enumerate() {
        if app.stale || app.location.is_empty() {
            continue;
        }
        let loc = Path::new(&app.location);
        let Some(sub) = loc.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !matches!(
            sub.to_ascii_lowercase().as_str(),
            "launcher" | "bin" | "bin64" | "bin32" | "live" | "client" | "app" | "application"
        ) {
            continue;
        }
        let Some(parent) = loc.parent() else {
            continue;
        };
        let parent_str = clean_path_str(&parent.to_string_lossy());
        if !allow_parent(&parent_str) {
            continue;
        }
        let Some(parent_name) = parent.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let pnorm = normalized(parent_name);
        if pnorm.len() < 5 || (pnorm != normalized(&app.name) && pnorm != base_name(app)) {
            continue;
        }
        let has_other_app = snapshot.iter().enumerate().any(|(other_idx, (ok, on, ol, os))| {
            other_idx != idx
                && !*os
                && !ol.is_empty()
                && ok != &app.key
                && !on.eq_ignore_ascii_case(&app.name)
                && inside(ol, &parent_str)
        });
        if !has_other_app {
            app.location = parent_str;
        }
    }
}

/// A folder guessed from an icon or uninstaller may belong to somebody else: a launcher that removes
/// several games, or a browser that removes its web apps. Keeping it would list the files and the
/// size of another program, so the guess is dropped when a declared folder is the same or inside it,
/// and when several programs reach the same guess, except for the one the folder is named after.
fn discard_shared_inferred_folders(apps: &mut [Program], inferred: &[usize]) {
    let folders: Vec<String> = apps.iter().map(|a| lower_path(&a.location)).collect();
    let guessed: HashSet<usize> = inferred.iter().copied().collect();
    for &idx in inferred {
        let folder = &folders[idx];
        let folder_name = normalized(folder.rsplit('\\').next().unwrap_or(""));
        let name = normalized(&apps[idx].name);
        let own = folder_name.len() >= 3 && (name.contains(&folder_name) || folder_name.contains(&name));
        let shared = apps.iter().enumerate().any(|(other, app)| {
            other != idx
                && !app.stale
                && !app.system_component
                && !folders[other].is_empty()
                && app.name != apps[idx].name
                && if guessed.contains(&other) {
                    !own && folders[other] == *folder
                } else {
                    inside(&folders[other], folder)
                }
        });
        if shared {
            apps[idx].location.clear();
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct EpicInstall {
    id: String,
    name: String,
    dir: String,
    version: String,
}

fn clean_epic_version(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some((_, after_release)) = trimmed.split_once("+Release-") {
        let core = after_release
            .split("-CL-")
            .next()
            .unwrap_or(after_release)
            .split("-Windows")
            .next()
            .unwrap_or(after_release)
            .trim();
        if !core.is_empty() {
            return core.to_owned();
        }
    }
    trimmed.to_owned()
}

fn parse_epic_v2_jsonl(text: &str) -> Vec<EpicInstall> {
    let mut latest: HashMap<String, EpicInstall> = HashMap::new();
    for line in text.lines() {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let Some(install_id) = val.get("installationId").and_then(|v| v.as_str()) else {
            continue;
        };
        let removed = val.get("deleted").and_then(|v| v.as_bool()).unwrap_or(false)
            || val.get("removed").and_then(|v| v.as_bool()).unwrap_or(false)
            || val
                .get("uninstalled")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
        if removed {
            latest.remove(install_id);
            continue;
        }
        let Some(dir_raw) = val.get("dir").and_then(|v| v.as_str()) else {
            continue;
        };
        let dir = clean_path_str(dir_raw);
        if dir.is_empty() {
            continue;
        }
        let artifact = val
            .get("artifactId")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let folder_name = Path::new(&dir)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .trim();
        let folder_generic = matches!(
            folder_name.to_ascii_lowercase().as_str(),
            "" | "game" | "app" | "bin" | "content"
        );
        let name = if !folder_generic {
            folder_name.to_owned()
        } else if !artifact.is_empty() {
            artifact.to_owned()
        } else {
            continue;
        };
        let version = val
            .get("version")
            .and_then(|v| v.as_str())
            .map(clean_epic_version)
            .unwrap_or_default();
        let id = if !artifact.is_empty() {
            artifact.to_owned()
        } else {
            install_id.to_owned()
        };
        latest.insert(
            install_id.to_owned(),
            EpicInstall {
                id,
                name,
                dir,
                version,
            },
        );
    }
    latest.into_values().collect()
}

/// Discovers installed Epic Games Launcher v1 (`Manifests\*.item`) and v2 (`installations.jsonl`)
/// titles, which Epic does not register in the Windows `Uninstall` Registry key.
fn collect_epic_programs(existing: &[Program]) -> Vec<Program> {
    let mut seen_locs: HashSet<String> = existing
        .iter()
        .filter(|p| !p.stale && !p.location.is_empty())
        .map(|p| lower_path(&p.location))
        .collect();
    let mut found = Vec::new();
    let mut push_epic = |id: String, name: String, dir: String, version: String| {
        let loc_key = lower_path(&dir);
        if loc_key.is_empty()
            || !Path::new(&dir).is_dir()
            || !useful_direct(&dir)
            || !seen_locs.insert(loc_key)
        {
            return;
        }
        let drive = drive_label(Path::new(&dir)).unwrap_or_default();
        found.push(Program {
            name,
            publisher: "Epic Games".into(),
            version,
            location: dir,
            key: format!("Epic App {id}"),
            registry_path: String::new(),
            uninstall_string: "com.epicgames.launcher://library".into(),
            quiet_uninstall_string: String::new(),
            drive,
            system_component: false,
            stale: false,
            estimated_bytes: 0,
            size_target: String::new(),
            other_locations: Vec::new(),
        });
    };

    // 1. Legacy Epic Games Launcher v1 manifests
    if let Some(pd) = env::var_os("ProgramData") {
        let manifests = PathBuf::from(pd)
            .join("Epic")
            .join("EpicGamesLauncher")
            .join("Data")
            .join("Manifests");
        if let Ok(entries) = fs::read_dir(&manifests) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("item"))
                {
                    continue;
                }
                let Ok(data) = fs::read(&path) else {
                    continue;
                };
                let Ok(val) = serde_json::from_slice::<serde_json::Value>(&data) else {
                    continue;
                };
                if val
                    .get("bIsIncompleteInstall")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    continue;
                }
                let app_name = val
                    .get("AppName")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                let main_app = val
                    .get("MainGameAppName")
                    .and_then(|v| v.as_str())
                    .unwrap_or(app_name)
                    .trim();
                // Skip DLC / add-on manifests that belong to a separate main game.
                if !main_app.is_empty() && !app_name.is_empty() && main_app != app_name {
                    continue;
                }
                let Some(loc_raw) = val.get("InstallLocation").and_then(|v| v.as_str()) else {
                    continue;
                };
                let loc = clean_path_str(loc_raw);
                let name = val
                    .get("DisplayName")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(app_name);
                if name.is_empty() {
                    continue;
                }
                let version = val
                    .get("AppVersionString")
                    .and_then(|v| v.as_str())
                    .map(clean_epic_version)
                    .unwrap_or_default();
                let id = if !app_name.is_empty() {
                    app_name.to_owned()
                } else {
                    name.to_owned()
                };
                push_epic(id, name.to_owned(), loc, version);
            }
        }
    }

    // 2. Epic Games Launcher v2 (`%LOCALAPPDATA%\com.epicgames.eglv2\installations.jsonl`)
    if let Some(local) = env::var_os("LOCALAPPDATA") {
        let jsonl = PathBuf::from(local)
            .join("com.epicgames.eglv2")
            .join("installations.jsonl");
        if let Ok(text) = fs::read_to_string(&jsonl) {
            for item in parse_epic_v2_jsonl(&text) {
                push_epic(item.id, item.name, item.dir, item.version);
            }
        }
    }

    found
}

/// Extracts the PackageFamilyName from an MSIX program key (`"MSIX:<FamilyName>"`).
pub fn msix_package_family(key: &str) -> Option<&str> {
    key.strip_prefix("MSIX:").filter(|s| !s.is_empty())
}

pub fn msix_app_data_dirs(family: &str) -> Vec<String> {
    let mut dirs = Vec::new();
    if let Some(local) = env::var_os("LOCALAPPDATA") {
        let pkg_dir = PathBuf::from(local).join("Packages").join(family);
        if pkg_dir.is_dir() {
            dirs.push(clean_path_str(&pkg_dir.to_string_lossy()));
        }
    }
    dirs
}

/// Resolves Windows indirect resource strings (`@{PkgFullName?ms-resource:...}` or `ms-resource:...`)
/// using native `SHLoadIndirectString` without spawning PowerShell or requiring admin rights.
fn resolve_indirect_string(full_name: &str, raw: &str) -> Option<String> {
    use windows::{Win32::UI::Shell::SHLoadIndirectString, core::PCWSTR};
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if !trimmed.starts_with("@{") && !trimmed.starts_with("ms-resource:") {
        return Some(trimmed.to_owned());
    }
    let query = if trimmed.starts_with("@{") {
        trimmed.to_owned()
    } else if !full_name.is_empty() {
        format!("@{{{full_name}?{trimmed}}}")
    } else {
        return None;
    };
    let wide: Vec<u16> = query.encode_utf16().chain(Some(0)).collect();
    let mut out = [0u16; 512];
    unsafe {
        if SHLoadIndirectString(PCWSTR(wide.as_ptr()), &mut out, None).is_err() {
            return None;
        }
    }
    let len = out.iter().position(|&c| c == 0).unwrap_or(out.len());
    let resolved = String::from_utf16_lossy(&out[..len]).trim().to_owned();
    if resolved.is_empty() || resolved.starts_with("@{") || resolved.starts_with("ms-resource:") {
        None
    } else {
        Some(resolved)
    }
}

/// Classifies Microsoft Store / MSIX infrastructure, codecs, extensions, language packs, and
/// Windows shell components so they stay under "Componentes" rather than cluttering user apps.
fn is_msix_system_component(pkg_name: &str, display_name: &str) -> bool {
    let p = pkg_name.to_ascii_lowercase();
    let d = display_name.to_ascii_lowercase();
    if p.starts_with("microsoftwindows.")
        || p.starts_with("windows.")
        || p.contains("primaryruntime")
        || p.contains("platformruntime")
        || p.contains("languageexperiencepack")
        || p.contains(".handwriting.")
        || p.contains("vclibs")
        || p.contains("ui.xaml")
        || p.ends_with("-rsxcm")
        || p.contains("contextmenu")
        || d.contains("msix helper")
        || d.ends_with(" runtime")
    {
        return true;
    }
    if p.starts_with("microsoft.") {
        if p.ends_with("extension")
            || p.ends_with("extensions")
            || p.contains("speech")
            || p.contains("brokerplugin")
            || p.contains("webviewhost")
            || p.contains("devtoolsclient")
        {
            return true;
        }
        return matches!(
            p.as_str(),
            "microsoft.desktopappinstaller"
                | "microsoft.sechealthui"
                | "microsoft.storepurchaseapp"
                | "microsoft.windowsstore"
                | "microsoft.startexperiencesapp"
                | "microsoft.gamingservices"
                | "microsoft.xboxidentityprovider"
                | "microsoft.xboxgamecallableui"
                | "microsoft.applicationcompatibilityenhancements"
                | "microsoft.winget.source"
                | "microsoft.services.store.engagement"
                | "microsoft.asynctextservice"
                | "microsoft.bioenrollment"
                | "microsoft.creddialoghost"
                | "microsoft.ecapp"
                | "microsoft.lockapp"
                | "microsoft.accountscontrol"
                | "microsoft.cloudexperiencehost"
                | "microsoft.contentdeliverymanager"
                | "microsoft.parentalcontrols"
                | "microsoft.peopleexperiencehost"
                | "microsoft.edge.gameassist"
        );
    }
    false
}

/// Checks whether an MSIX package duplicates an already-discovered Win32 Registry program
/// (for example `LocalSend MSIX Helper` alongside Win32 `LocalSend`, or `Microsoft.MicrosoftEdge.Stable`).
fn is_duplicate_msix(
    pkg_name: &str,
    display_name: &str,
    install_path: &str,
    existing_locs: &HashSet<String>,
    existing_names: &HashSet<String>,
) -> bool {
    let loc_key = lower_path(install_path);
    if !loc_key.is_empty() && existing_locs.contains(&loc_key) {
        return true;
    }
    let norm_disp = normalized(display_name);
    if !norm_disp.is_empty() && existing_names.contains(&norm_disp) {
        return true;
    }
    let lower_disp = display_name.to_ascii_lowercase();
    for suffix in [
        " msix helper",
        " shell extension",
        " context menu",
        " helper",
    ] {
        if let Some(prefix) = lower_disp.strip_suffix(suffix) {
            let norm_prefix = normalized(prefix);
            if norm_prefix.len() >= 4 && existing_names.contains(&norm_prefix) {
                return true;
            }
        }
    }
    if lower_disp.contains("helper") || lower_disp.contains("extension") {
        let first_seg = normalized(pkg_name.split('.').next().unwrap_or(""));
        if first_seg.len() >= 5 && existing_names.contains(&first_seg) {
            return true;
        }
    }
    false
}

fn msix_registry_root_folder(full_name: &str) -> Option<String> {
    if full_name.is_empty() {
        return None;
    }
    let path = format!(
        r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages\{full_name}"
    );
    RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(&path, KEY_READ)
        .ok()?
        .get_value::<String, _>("PackageRootFolder")
        .ok()
        .filter(|s| !s.trim().is_empty())
}

fn clean_msix_fallback_name(pkg_name: &str) -> String {
    let raw = pkg_name
        .split('.')
        .next_back()
        .filter(|s| s.len() >= 3 && !s.eq_ignore_ascii_case("app"))
        .unwrap_or_else(|| pkg_name.split('.').next().unwrap_or(pkg_name));
    raw.trim().to_owned()
}

/// Discovers Microsoft Store / MSIX packages installed for the current user via native WinRT
/// `PackageManager::FindPackagesForUser` without admin rights or PowerShell.
fn collect_msix_programs(existing: &[Program]) -> Vec<Program> {
    use windows::{
        ApplicationModel::PackageSignatureKind,
        Management::Deployment::PackageManager,
        core::HSTRING,
    };

    let _com = ComApartment::enter();
    let Ok(pm) = PackageManager::new() else {
        return Vec::new();
    };
    let Ok(packages) = pm.FindPackagesByUserSecurityId(&HSTRING::new()) else {
        return Vec::new();
    };

    let mut existing_locs: HashSet<String> = HashSet::new();
    let mut existing_names: HashSet<String> = HashSet::new();
    for p in existing.iter().filter(|p| !p.stale) {
        if !p.location.is_empty() {
            existing_locs.insert(lower_path(&p.location));
        }
        if !p.size_target.is_empty() {
            existing_locs.insert(lower_path(&p.size_target));
        }
        let n = normalized(&p.name);
        if !n.is_empty() {
            existing_names.insert(n);
        }
        let b = base_name(p);
        if !b.is_empty() {
            existing_names.insert(b);
        }
    }

    // Keyed by lowercase PackageFamilyName so side-by-side versions collapse to one entry.
    type PackageVersionTuple = (u16, u16, u16, u16);
    let mut by_family: HashMap<String, (PackageVersionTuple, Program)> = HashMap::new();
    for package in packages {
        if package.IsFramework().unwrap_or(false)
            || package.IsResourcePackage().unwrap_or(false)
            || package.IsOptional().unwrap_or(false)
            || package
                .SignatureKind()
                .is_ok_and(|k| k == PackageSignatureKind::System)
        {
            continue;
        }
        let Ok(id) = package.Id() else {
            continue;
        };
        let pkg_name = id.Name().ok().map(|s| s.to_string()).unwrap_or_default();
        let family_name = id
            .FamilyName()
            .ok()
            .map(|s| s.to_string())
            .unwrap_or_default();
        let full_name = id
            .FullName()
            .ok()
            .map(|s| s.to_string())
            .unwrap_or_default();
        if pkg_name.is_empty() || family_name.is_empty() {
            continue;
        }
        let raw_install = package
            .InstalledPath()
            .ok()
            .map(|s| s.to_string())
            .filter(|s| !s.trim().is_empty())
            .or_else(|| msix_registry_root_folder(&full_name))
            .unwrap_or_default();
        let install_path = clean_path_str(&raw_install);
        if install_path.is_empty()
            || is_windows_system_path(&install_path)
            || !Path::new(&install_path).is_dir()
        {
            continue;
        }

        let raw_display = package
            .DisplayName()
            .ok()
            .map(|s| s.to_string())
            .unwrap_or_default();
        let display_name = resolve_indirect_string(&full_name, &raw_display)
            .unwrap_or_else(|| clean_msix_fallback_name(&pkg_name));
        if display_name.is_empty() {
            continue;
        }
        if is_duplicate_msix(
            &pkg_name,
            &display_name,
            &install_path,
            &existing_locs,
            &existing_names,
        ) {
            continue;
        }

        let raw_publisher = package
            .PublisherDisplayName()
            .ok()
            .map(|s| s.to_string())
            .unwrap_or_default();
        let publisher = resolve_indirect_string(&full_name, &raw_publisher).unwrap_or_default();

        let (ver_tuple, version) = package
            .Id()
            .and_then(|i| i.Version())
            .map(|v| {
                (
                    (v.Major, v.Minor, v.Build, v.Revision),
                    format!("{}.{}.{}.{}", v.Major, v.Minor, v.Build, v.Revision),
                )
            })
            .unwrap_or(((0, 0, 0, 0), String::new()));

        let drive = drive_label(Path::new(&install_path)).unwrap_or_default();
        // Packages inside `C:\Program Files\WindowsApps` are owned by TrustedInstaller, so keep
        // `location` empty (never target them for direct Recycle Bin cleanup) and expose the path
        // only as `size_target` for accurate disk-size measurement. External installs (e.g.
        // `D:\XboxGames\<Game>`) can use `location` normally when `useful_direct` permits.
        let (location, size_target) =
            if !is_installer_cache_path(&install_path) && useful_direct(&install_path) {
                (install_path, String::new())
            } else {
                (String::new(), install_path)
            };

        let system_component = is_msix_system_component(&pkg_name, &display_name);
        let program = Program {
            name: display_name,
            publisher,
            version,
            location,
            key: format!("MSIX:{family_name}"),
            registry_path: String::new(),
            uninstall_string: String::new(),
            quiet_uninstall_string: String::new(),
            drive,
            system_component,
            stale: false,
            estimated_bytes: 0,
            size_target,
            other_locations: Vec::new(),
        };

        let fam_key = family_name.to_ascii_lowercase();
        let replace = by_family
            .get(&fam_key)
            .is_none_or(|(prev_ver, _)| ver_tuple > *prev_ver);
        if replace {
            by_family.insert(fam_key, (ver_tuple, program));
        }
    }

    by_family.into_values().map(|(_, p)| p).collect()
}

/// Derives a friendly program name from an uninstaller executable inside `%LOCALAPPDATA%\Programs`
/// (e.g. `Uninstall Twinkle Tray.exe` -> `"Twinkle Tray"`), falling back to a sibling `.exe` or
/// humanized folder name.
fn infer_local_program_name(
    folder_name: &str,
    uninstaller_name: &str,
    sibling_exes: &[String],
) -> String {
    let stem = Path::new(uninstaller_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .trim();
    let lower = stem.to_ascii_lowercase();
    for prefix in [
        "uninstall ",
        "uninstall-",
        "uninstall_",
        "uninstaller ",
        "uninstaller-",
        "uninstaller_",
    ] {
        if lower.starts_with(prefix) {
            let rest = stem[prefix.len()..].trim();
            if rest.len() >= 2 {
                return rest.to_owned();
            }
        }
    }
    if sibling_exes.len() == 1
        && let Some(exe_stem) = Path::new(&sibling_exes[0])
            .file_stem()
            .and_then(|s| s.to_str())
        && exe_stem.trim().len() >= 2
    {
        return exe_stem.trim().to_owned();
    }
    let spaced = folder_name.replace(['-', '_'], " ");
    spaced
        .split_whitespace()
        .map(|w| {
            let mut chars = w.chars();
            match chars.next() {
                Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn find_direct_uninstaller(dir: &Path) -> Option<(PathBuf, String, Vec<String>)> {
    let entries = fs::read_dir(dir).ok()?;
    let mut uninstaller: Option<(PathBuf, String)> = None;
    let mut other_exes = Vec::new();
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() {
            continue;
        }
        let fname = entry.file_name().to_string_lossy().into_owned();
        if !fname.to_ascii_lowercase().ends_with(".exe") {
            continue;
        }
        let lower = fname.to_ascii_lowercase();
        if lower.contains("unins") {
            if uninstaller.is_none() || lower.starts_with("uninstall") {
                uninstaller = Some((entry.path(), fname));
            }
        } else if !matches!(
            lower.as_str(),
            "update.exe" | "updater.exe" | "squirrel.exe" | "elevate.exe" | "crashpad_handler.exe"
        ) {
            other_exes.push(fname);
        }
    }
    uninstaller.map(|(path, name)| (path, name, other_exes))
}

/// Discovers per-user apps installed under `%LOCALAPPDATA%\Programs` that carry a real uninstaller
/// executable (e.g. `Uninstall Twinkle Tray.exe`) but lack a Windows Registry `Uninstall` key.
fn collect_local_programs(existing: &[Program]) -> Vec<Program> {
    let Some(local) = env::var_os("LOCALAPPDATA") else {
        return Vec::new();
    };
    let programs_root = PathBuf::from(local).join("Programs");
    collect_local_programs_in(&programs_root, existing)
}

fn collect_local_programs_in(programs_root: &Path, existing: &[Program]) -> Vec<Program> {
    if !programs_root.is_dir() {
        return Vec::new();
    }
    let existing_locs: Vec<String> = existing
        .iter()
        .filter(|p| !p.stale)
        .flat_map(|p| [&p.location, &p.size_target])
        .filter(|s| !s.is_empty())
        .map(|s| clean_path_str(s))
        .collect();
    let existing_names: HashSet<String> = existing
        .iter()
        .filter(|p| !p.stale)
        .flat_map(|p| [normalized(&p.name), base_name(p)])
        .filter(|s| !s.is_empty())
        .collect();

    let covered_by_existing = |dir_str: &str| -> bool {
        existing_locs
            .iter()
            .any(|loc| inside(dir_str, loc) || inside(loc, dir_str))
    };

    let mut found = Vec::new();
    let mut seen_dirs = HashSet::new();
    let mut inspect_dir = |dir: &Path| -> bool {
        let dir_str = clean_path_str(&dir.to_string_lossy());
        if !useful_direct(&dir_str) || covered_by_existing(&dir_str) {
            return false;
        }
        let Some((uninst_path, uninst_name, other_exes)) = find_direct_uninstaller(dir) else {
            return false;
        };
        let folder_name = dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .trim();
        let display_name = infer_local_program_name(folder_name, &uninst_name, &other_exes);
        let norm_name = normalized(&display_name);
        if display_name.is_empty()
            || existing_names.contains(&norm_name)
            || !seen_dirs.insert(dir_str.to_lowercase())
        {
            return false;
        }
        // The vendor folder is part of the key: two vendors may use the same folder name.
        let relative = dir
            .strip_prefix(programs_root)
            .ok()
            .and_then(Path::to_str)
            .unwrap_or(folder_name);
        let drive = drive_label(dir).unwrap_or_default();
        let uninst_clean = clean_path_str(&uninst_path.to_string_lossy());
        found.push(Program {
            name: display_name,
            publisher: String::new(),
            version: String::new(),
            location: dir_str,
            key: format!("LocalProgram:{}", normalized(relative)),
            registry_path: String::new(),
            uninstall_string: format!("\"{uninst_clean}\""),
            quiet_uninstall_string: String::new(),
            drive,
            system_component: false,
            stale: false,
            estimated_bytes: 0,
            size_target: String::new(),
            other_locations: Vec::new(),
        });
        true
    };

    let Ok(entries) = fs::read_dir(programs_root) else {
        return found;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            continue;
        }
        let path_str = clean_path_str(&path.to_string_lossy());
        if covered_by_existing(&path_str) {
            continue;
        }
        if inspect_dir(&path) {
            continue;
        }
        // Check one vendor level deeper (e.g. `Programs\Vendor\App\Uninstall*.exe`).
        if let Ok(sub_entries) = fs::read_dir(&path) {
            for sub in sub_entries.flatten() {
                if sub.file_type().is_ok_and(|ft| ft.is_dir()) {
                    let _ = inspect_dir(&sub.path());
                }
            }
        }
    }
    found
}

/// Discovers Steam installation directories from Windows Registry (HKCU/HKLM) and standard fallback.
pub fn steam_install_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Ok(key) = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(
        "Software\\Valve\\Steam",
        KEY_READ,
    ) && let Ok(path) = key.get_value::<String, _>("SteamPath")
        && !path.trim().is_empty()
    {
        roots.push(PathBuf::from(path.replace('/', "\\")));
    }
    for flags in [KEY_WOW64_32KEY, KEY_WOW64_64KEY] {
        if let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags("SOFTWARE\\Valve\\Steam", KEY_READ | flags)
            && let Ok(path) = key.get_value::<String, _>("InstallPath")
            && !path.trim().is_empty()
        {
            roots.push(PathBuf::from(path.replace('/', "\\")));
        }
    }
    if let Some(pf86) = env::var_os("ProgramFiles(x86)") {
        roots.push(PathBuf::from(pf86).join("Steam"));
    }
    let mut seen = HashSet::new();
    roots.retain(|p| p.is_dir() && seen.insert(clean_path_str(&p.to_string_lossy()).to_lowercase()));
    roots
}

/// Returns true if any Steam library listed in `libraryfolders.vdf` resides on a disconnected or
/// unmounted drive so Steam games without an `InstallLocation` are not falsely marked as ghosts.
pub fn has_offline_steam_library() -> bool {
    for steam in steam_install_roots() {
        let vdf = steam.join("steamapps").join("libraryfolders.vdf");
        let Ok(text) = fs::read_to_string(&vdf) else {
            continue;
        };
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("\"path\"") {
                let value = rest.trim().trim_matches('"').replace("\\\\", "\\");
                if value.is_empty() {
                    continue;
                }
                let path = Path::new(&value);
                if path.is_absolute() && !path.is_dir() && !drive_root_exists(path) {
                    return true;
                }
            }
        }
    }
    false
}

/// Discovers all Steam library roots (main Steam install + every library listed in libraryfolders.vdf).
pub fn steam_library_roots() -> Vec<PathBuf> {
    let mut library_roots = Vec::new();
    for steam in steam_install_roots() {
        library_roots.push(steam.clone());
        let vdf = steam.join("steamapps").join("libraryfolders.vdf");
        if let Ok(text) = fs::read_to_string(&vdf) {
            for line in text.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("\"path\"") {
                    let value = rest.trim().trim_matches('"').replace("\\\\", "\\");
                    if !value.is_empty() {
                        library_roots.push(PathBuf::from(value));
                    }
                }
            }
        }
    }
    let mut seen = HashSet::new();
    library_roots.retain(|p| {
        p.is_dir() && seen.insert(clean_path_str(&p.to_string_lossy()).to_lowercase())
    });
    library_roots
}

fn common_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for name in ["APPDATA", "LOCALAPPDATA", "ProgramData"] {
        if let Some(p) = env::var_os(name) {
            roots.push(PathBuf::from(p));
        }
    }
    if let Some(local) = env::var_os("LOCALAPPDATA") {
        let vstore = PathBuf::from(local).join("VirtualStore");
        if vstore.is_dir() {
            roots.push(vstore);
        }
    }
    if let Some(low) = known_folder(&windows::Win32::UI::Shell::FOLDERID_LocalAppDataLow) {
        roots.push(low);
    } else if let Some(p) = env::var_os("USERPROFILE") {
        roots.push(PathBuf::from(p).join("AppData").join("LocalLow"));
    }
    if let Some(downloads) = known_folder(&windows::Win32::UI::Shell::FOLDERID_Downloads) {
        roots.push(downloads);
    }
    if let Some(desktop) = known_folder(&windows::Win32::UI::Shell::FOLDERID_Desktop) {
        roots.push(desktop);
    }
    if let Some(p) = env::var_os("USERPROFILE") {
        for part in ["Downloads", "Desktop"] {
            roots.push(PathBuf::from(&p).join(part));
        }
    }
    roots.extend(game_data_roots(
        known_folder(&windows::Win32::UI::Shell::FOLDERID_Documents),
        known_folder(&windows::Win32::UI::Shell::FOLDERID_SavedGames),
        env::var_os("USERPROFILE").map(PathBuf::from),
    ));
    if let Some(public) = env::var_os("PUBLIC") {
        roots.push(PathBuf::from(public).join("Desktop"));
    }
    for steam in steam_install_roots() {
        for part in ["appcache", "userdata"] {
            roots.push(steam.join(part));
        }
    }
    roots
}

pub fn known_folder(id: &windows::core::GUID) -> Option<PathBuf> {
    use windows::Win32::{
        System::Com::CoTaskMemFree,
        UI::Shell::{KF_FLAG_DEFAULT, SHGetKnownFolderPath},
    };
    unsafe {
        let raw = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None).ok()?;
        let value = raw.to_string().ok();
        CoTaskMemFree(Some(raw.0.cast()));
        value.filter(|s| !s.is_empty()).map(PathBuf::from)
    }
}

fn game_data_roots(
    documents: Option<PathBuf>,
    saved_games: Option<PathBuf>,
    profile: Option<PathBuf>,
) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(documents) = documents {
        roots.push(documents.join("My Games"));
    }
    if let Some(saved_games) = saved_games {
        roots.push(saved_games);
    }
    if let Some(profile) = profile {
        roots.push(profile.join("Documents").join("My Games"));
        roots.push(profile.join("Saved Games"));
    }
    let mut seen = HashSet::new();
    roots.retain(|p| seen.insert(clean_path_str(&p.to_string_lossy()).to_lowercase()));
    roots
}

/// Returns cached system, user-profile, and store library root directories that must never be
/// targeted directly (neither themselves nor any ancestor of them).
pub fn protected_root_paths() -> &'static [String] {
    static CACHE: OnceLock<Vec<String>> = OnceLock::new();
    CACHE.get_or_init(|| {
        let mut protected = Vec::new();
        for var in [
            "USERPROFILE",
            "APPDATA",
            "LOCALAPPDATA",
            "ProgramData",
            "ProgramFiles",
            "ProgramFiles(x86)",
            "CommonProgramFiles",
            "CommonProgramFiles(x86)",
            "PUBLIC",
            "OneDrive",
            "OneDriveConsumer",
            "OneDriveCommercial",
        ] {
            if let Ok(val) = env::var(var)
                && !val.trim().is_empty()
            {
                protected.push(val);
            }
        }
        if let Ok(profile) = env::var("USERPROFILE") {
            let pb = PathBuf::from(&profile);
            for sub in [
                "AppData",
                "AppData\\LocalLow",
                "AppData\\Local\\Programs",
                "AppData\\Local\\Temp",
                "Desktop",
                "Documents",
                "Documents\\My Games",
                "Downloads",
                "Pictures",
                "Music",
                "Videos",
                "Saved Games",
                "OneDrive",
            ] {
                protected.push(pb.join(sub).to_string_lossy().into_owned());
            }
        }
        for folder_id in [
            &windows::Win32::UI::Shell::FOLDERID_Desktop,
            &windows::Win32::UI::Shell::FOLDERID_Documents,
            &windows::Win32::UI::Shell::FOLDERID_Downloads,
            &windows::Win32::UI::Shell::FOLDERID_Pictures,
            &windows::Win32::UI::Shell::FOLDERID_Music,
            &windows::Win32::UI::Shell::FOLDERID_Videos,
            &windows::Win32::UI::Shell::FOLDERID_SavedGames,
            &windows::Win32::UI::Shell::FOLDERID_LocalAppDataLow,
            &windows::Win32::UI::Shell::FOLDERID_Programs,
            &windows::Win32::UI::Shell::FOLDERID_CommonPrograms,
        ] {
            if let Some(p) = known_folder(folder_id) {
                protected.push(p.to_string_lossy().into_owned());
            }
        }
        if let Some(docs) = known_folder(&windows::Win32::UI::Shell::FOLDERID_Documents) {
            protected.push(docs.join("My Games").to_string_lossy().into_owned());
        }
        for lib in steam_library_roots() {
            protected.push(lib.to_string_lossy().into_owned());
            let steamapps = lib.join("steamapps");
            protected.push(steamapps.to_string_lossy().into_owned());
            protected.push(steamapps.join("common").to_string_lossy().into_owned());
        }
        if let Ok(pf) = env::var("ProgramFiles") {
            protected.push(
                PathBuf::from(pf)
                    .join("Epic Games")
                    .to_string_lossy()
                    .into_owned(),
            );
        }
        protected.push(r"C:\Users".into());
        protected.push(r"C:\Users\Public".into());
        protected
    })
}

pub fn is_windows_system_path(path: &str) -> bool {
    let cleaned = clean_path_str(path);
    for var in ["WINDIR", "SystemRoot"] {
        if let Ok(win) = env::var(var)
            && inside(&cleaned, &win)
        {
            return true;
        }
    }
    inside(&cleaned, r"C:\Windows")
}

pub fn useful_direct(path: &str) -> bool {
    let cleaned = clean_path_str(path);
    if cleaned.is_empty() || !Path::new(&cleaned).is_absolute() {
        return false;
    }
    if cleaned.len() <= 3 {
        return false;
    }
    if is_windows_system_path(&cleaned) {
        return false;
    }
    let lower = cleaned.to_lowercase();
    if lower.ends_with(r"\steamapps")
        || lower.ends_with(r"\steamapps\common")
        || lower.ends_with(r"\steamapps\shadercache")
        || lower.ends_with(r"\epic games")
        || lower.ends_with(r"\xboxgames")
        || lower.ends_with(r"\my games")
        || lower.ends_with(r"\saved games")
        || lower.ends_with(r"\start menu")
        || lower.ends_with(r"\start menu\programs")
    {
        return false;
    }
    !protected_root_paths()
        .iter()
        .any(|p| inside(p, &cleaned))
}

fn matches_terms(path: &str, terms: &[String]) -> bool {
    let n = normalized(path);
    terms.iter().any(|t| t.len() >= 5 && n.contains(t))
}

// Require two executable locations: a root launcher and the same executable
// below its identically named project directory. Publisher names are not aliases.
fn infer_internal_names(location: &str, paths: &[PathBuf]) -> Vec<String> {
    if !useful_direct(location) {
        return vec![];
    }
    let root = Path::new(location);
    let mut names = Vec::new();
    for path in paths {
        if path.parent() != Some(root)
            || !path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
        {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let key = normalized(stem);
        if key.len() < 6
            || [
                "launcher",
                "launchgame",
                "bootstrap",
                "bootstrapper",
                "uninstall",
                "uninstaller",
                "setup",
                "install",
                "installer",
                "engine",
                "client",
                "game",
                "shipping",
                "win64",
                "windows",
                "crashreportclient",
                "steam",
                "embark",
            ]
            .contains(&key.as_str())
        {
            continue;
        }
        let exe_name = format!("{stem}.exe");
        if paths.iter().any(|nested| {
            let Ok(relative) = nested.strip_prefix(root) else {
                return false;
            };
            relative.components().count() >= 3
                && relative
                    .components()
                    .next()
                    .is_some_and(|c| c.as_os_str().eq_ignore_ascii_case(stem))
                && nested
                    .file_name()
                    .is_some_and(|n| n.eq_ignore_ascii_case(&exe_name))
        }) {
            names.push(stem.to_owned());
        }
    }
    names.sort_by_key(|s| normalized(s));
    names.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    names
}

fn roots_without_overlap(mut roots: Vec<PathBuf>) -> Vec<PathBuf> {
    roots.retain(|p| p.is_dir());
    roots.sort_by_key(|p| p.as_os_str().len());
    let mut chosen: Vec<PathBuf> = Vec::new();
    for root in roots {
        if !chosen
            .iter()
            .any(|r| inside(&root.to_string_lossy(), &r.to_string_lossy()))
        {
            chosen.push(root);
        }
    }
    chosen
}

/// "Bússola Mapas" for "Bússola Mapas 2.41.1" and the version that was taken off. `None` when the name
/// has no version at the end or too little is left of it.
fn split_version<'a>(name: &'a str, version: &str) -> Option<(String, &'a str)> {
    let mut words: Vec<&str> = name.split_whitespace().collect();
    let mut found = None;
    while let Some(word) = words.last() {
        let word = word.trim_matches(|c: char| "()[],-".contains(c));
        let number = word.trim_start_matches(['v', 'V']);
        let is_version = number.starts_with(|c: char| c.is_ascii_digit())
            && (word == version
                || (number.contains('.')
                    && number.chars().all(|c| c.is_ascii_alphanumeric() || c == '.')));
        let is_filler = matches!(
            word.to_lowercase().as_str(),
            "" | "v" | "version" | "versão" | "x64" | "x86" | "64-bit" | "32-bit"
        );
        if is_version {
            found = Some(word);
        } else if !is_filler {
            break;
        }
        words.pop();
    }
    let base = words.join(" ");
    found.filter(|_| normalized(&base).len() >= 5).map(|v| (base, v))
}

/// Name without the version, normalized. Many installers put the version in the name.
pub fn base_name(program: &Program) -> String {
    let base = split_version(&program.name, &program.version);
    normalized(base.as_ref().map_or(&program.name, |(base, _)| base))
}

/// Whether both entries are the same program, even after an update that changed its name.
pub fn same_program(a: &Program, b: &Program) -> bool {
    a.key == b.key && (a.name == b.name || base_name(a) == base_name(b))
}

/// Name to look for in folders, or `None` when a folder with it could belong to something else:
/// another program of the same family, or another version installed side by side.
fn folder_name(program: &Program, apps: &[Program]) -> Option<String> {
    let (base, version) = split_version(&program.name, &program.version)?;
    let base = normalized(&base);
    let side_by_side = normalized(&program.key).contains(&normalized(version));
    (!side_by_side && relative(program, &base, apps).is_none()).then_some(base)
}

/// Another installed program whose name also starts with `base`.
pub fn relative<'a>(program: &Program, base: &str, apps: &'a [Program]) -> Option<&'a Program> {
    apps.iter()
        .find(|a| !a.stale && !same_program(a, program) && normalized(&a.name).starts_with(base))
}

/// Whether `path` is named exactly `base`, or is the folder where its updater keeps downloads.
pub fn is_named(path: &Path, base: &str) -> bool {
    path.file_name().is_some_and(|name| {
        let name = normalized(&name.to_string_lossy());
        name.strip_prefix(base)
            .is_some_and(|rest| rest.is_empty() || rest == "updater")
    })
}

/// Folders and shortcuts named `base` directly inside `roots` or inside the publisher's folder.
fn find_named(base: &str, publisher: &str, roots: &[PathBuf]) -> Vec<String> {
    let publisher = normalized(publisher);
    let list = |folder: &Path| -> Vec<(PathBuf, bool)> {
        let entries = fs::read_dir(folder).into_iter().flatten().flatten();
        entries
            .filter_map(|e| e.file_type().ok().map(|kind| (e.path(), kind)))
            .filter(|(_, kind)| !kind.is_symlink())
            .map(|(path, kind)| (path, kind.is_dir()))
            .collect()
    };
    let mut found = Vec::new();
    for root in roots {
        let mut entries = list(root);
        let of_publisher = entries.iter().find(|(path, is_dir)| {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            *is_dir && !publisher.is_empty() && normalized(&name) == publisher
        });
        if let Some((folder, _)) = of_publisher {
            entries.extend(list(folder));
        }
        for (path, is_dir) in entries {
            let shortcut = !is_dir
                && path.extension().is_some_and(|e| e.eq_ignore_ascii_case("lnk"))
                && is_named(&path.with_extension(""), base);
            if shortcut || (is_dir && is_named(&path, base)) {
                found.push(path.to_string_lossy().into_owned());
            }
        }
    }
    found
}

/// Where programs keep their folders and shortcuts.
fn named_folder_roots() -> Vec<PathBuf> {
    use windows::Win32::UI::Shell::{
        FOLDERID_CommonPrograms, FOLDERID_Desktop, FOLDERID_LocalAppData, FOLDERID_LocalAppDataLow,
        FOLDERID_ProgramData, FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, FOLDERID_Programs,
        FOLDERID_PublicDesktop, FOLDERID_RoamingAppData, FOLDERID_UserProgramFiles,
    };
    let mut roots: Vec<PathBuf> = [
        FOLDERID_RoamingAppData,
        FOLDERID_LocalAppData,
        FOLDERID_LocalAppDataLow,
        FOLDERID_UserProgramFiles,
        FOLDERID_ProgramData,
        FOLDERID_ProgramFiles,
        FOLDERID_ProgramFilesX86,
        FOLDERID_Programs,
        FOLDERID_CommonPrograms,
        FOLDERID_Desktop,
        FOLDERID_PublicDesktop,
    ]
    .iter()
    .filter_map(known_folder)
    .collect();
    if let Some(appdata) = env::var_os("APPDATA") {
        let quick_launch = PathBuf::from(appdata)
            .join("Microsoft")
            .join("Internet Explorer")
            .join("Quick Launch");
        if quick_launch.is_dir() {
            roots.push(quick_launch);
        }
    }
    roots
}

pub fn file_state(
    old: Option<&FileEntry>,
    now_bytes: u64,
    modified: u64,
    has_baseline: bool,
) -> String {
    match old {
        Some(f) if f.bytes == now_bytes && f.modified == modified => "Permaneceu".into(),
        Some(_) => "Modificado".into(),
        None if has_baseline => "Encontrado depois".into(),
        None => "Inventariado".into(),
    }
}

/// Browser data folders: skipped during Before/After scans unless the audited program is that
/// browser, so caches of visited sites never show up as leftovers of the program.
const BROWSER_MARKERS: &[(&str, &str)] = &[
    (r"\mozilla\firefox\profiles", "firefox"),
    (r"\google\chrome\user data", "chrome"),
    (r"\microsoft\edge\user data", "edge"),
    (r"\bravesoftware\brave-browser\user data", "brave"),
    (r"\opera software\", "opera"),
    (r"\vivaldi\user data", "vivaldi"),
    (r"\zen\profiles", "zen"),
];

struct FoundFile {
    path: String,
    lower: String,
    bytes: u64,
    modified: u64,
}

/// Everything the directory walk compares against, normalized once up front.
struct ScanMatcher {
    excluded: PathPrefix,
    direct: Vec<PathPrefix>,
    terms: Vec<String>,
    /// Internal names already wrapped as `\name\`, ready for whole-component matching.
    internal: Vec<(String, String)>,
    foreign_browsers: Vec<&'static str>,
}

impl ScanMatcher {
    fn new(
        program: &Program,
        exclude: &Path,
        direct: &[String],
        terms: &[String],
        internal_names: &[String],
    ) -> Self {
        let norm_program = normalized(&program.name);
        Self {
            excluded: PathPrefix::new(&exclude.to_string_lossy()),
            direct: direct.iter().map(|p| PathPrefix::new(p)).collect(),
            terms: terms.to_vec(),
            internal: internal_names
                .iter()
                .map(|n| (format!("\\{}\\", n.to_lowercase()), n.clone()))
                .collect(),
            foreign_browsers: BROWSER_MARKERS
                .iter()
                .filter(|(_, browser)| !norm_program.contains(browser))
                .map(|(marker, _)| *marker)
                .collect(),
        }
    }

    fn skips(&self, lower: &str) -> bool {
        self.excluded.contains(lower) || self.foreign_browsers.iter().any(|m| lower.contains(m))
    }

    fn is_direct(&self, lower: &str) -> bool {
        self.direct.iter().any(|d| d.contains(lower))
    }

    fn internal_name(&self, lower: &str) -> Option<&str> {
        self.internal
            .iter()
            .find(|(component, _)| lower.contains(component.as_str()))
            .map(|(_, name)| name.as_str())
    }

    /// `root_len` is the length of the scanned root: what lies above it (such as the Windows user
    /// name) says nothing about the program and must not match its name.
    fn matches(&self, lower: &str, root_len: usize) -> bool {
        self.is_direct(lower)
            || self.internal_name(lower).is_some()
            || matches_terms(lower.get(root_len..).unwrap_or(lower), &self.terms)
    }

    /// `matches`, with `normalized` of the part below the root already at hand.
    fn matches_normalized(&self, lower: &str, below_root: &str) -> bool {
        self.is_direct(lower)
            || self.internal_name(lower).is_some()
            || self.terms.iter().any(|t| t.len() >= 5 && below_root.contains(t.as_str()))
    }
}

/// Work-sharing queue of folders: every thread takes one and gives back its subfolders.
struct FolderQueue {
    state: Mutex<(Vec<(PathBuf, usize)>, usize)>,
    changed: Condvar,
}

impl FolderQueue {
    fn new(roots: Vec<(PathBuf, usize)>) -> Self {
        Self {
            state: Mutex::new((roots, 0)),
            changed: Condvar::new(),
        }
    }

    fn next(&self) -> Option<(PathBuf, usize)> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(folder) = state.0.pop() {
                state.1 += 1;
                return Some(folder);
            }
            if state.1 == 0 {
                return None;
            }
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(|e| e.into_inner());
        }
    }

    fn finish(&self, children: Vec<(PathBuf, usize)>) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.0.extend(children);
        state.1 -= 1;
        self.changed.notify_all();
    }
}

#[derive(Default)]
struct WalkOutcome {
    files: Vec<FoundFile>,
    issues: Vec<String>,
    denied: usize,
}

fn unix_seconds(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs())
}

fn walk_folder(
    folder: &Path,
    root_len: usize,
    matcher: &ScanMatcher,
    examined: &AtomicUsize,
    out: &mut WalkOutcome,
) -> Vec<(PathBuf, usize)> {
    let mut children = Vec::new();
    let mut report = |e: std::io::Error| {
        out.denied += 1;
        if out.issues.len() < MAX_REPORTED_ISSUES {
            out.issues.push(format!("{}: {e}", folder.display()));
        }
    };
    let entries = match fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(e) => {
            report(e);
            return children;
        }
    };
    let mut seen_here = 0usize;
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                report(e);
                continue;
            }
        };
        // On Windows both the type and the metadata come from the directory listing itself.
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_symlink() {
            continue;
        }
        let path = entry.path();
        let text = path.to_string_lossy();
        let lower = text.to_lowercase();
        if matcher.skips(&lower) {
            continue;
        }
        if kind.is_dir() {
            children.push((path, root_len));
            continue;
        }
        seen_here += 1;
        if matcher.matches(&lower, root_len)
            && let Ok(meta) = entry.metadata()
        {
            out.files.push(FoundFile {
                path: text.into_owned(),
                lower,
                bytes: meta.len(),
                modified: unix_seconds(&meta),
            });
        }
    }
    examined.fetch_add(seen_here, Ordering::Relaxed);
    children
}

/// Collects files inside a read-only `size_target` (single `.sdb` file, `WindowsApps` package
/// directory, or Steam client root excluding game libraries) without adding it to deletable roots.
fn collect_size_target_files(
    target: &str,
    excluded: &PathPrefix,
    cancel: &AtomicBool,
) -> Vec<FoundFile> {
    let cleaned = clean_path_str(target);
    if cleaned.is_empty() || cancel.load(Ordering::Relaxed) {
        return Vec::new();
    }
    let path = Path::new(&cleaned);
    let Ok(root_meta) = fs::symlink_metadata(path) else {
        return Vec::new();
    };
    if root_meta.file_type().is_symlink() {
        return Vec::new();
    }
    if root_meta.is_file() {
        let lower = cleaned.to_lowercase();
        if excluded.contains(&lower) {
            return Vec::new();
        }
        return vec![FoundFile {
            path: cleaned,
            lower,
            bytes: root_meta.len(),
            modified: unix_seconds(&root_meta),
        }];
    }
    if !root_meta.is_dir() {
        return Vec::new();
    }

    let mut skip_dirs: Vec<String> = Vec::new();
    if path.join("steamapps").is_dir() {
        let low_root = cleaned.to_lowercase();
        skip_dirs.push(format!("{low_root}\\steamapps\\common"));
        skip_dirs.push(format!("{low_root}\\steamapps\\shadercache"));
        skip_dirs.push(format!("{low_root}\\steamapps\\downloading"));
        skip_dirs.push(format!("{low_root}\\steamapps\\workshop"));
    }

    let mut out = Vec::new();
    let iter = WalkDir::new(path)
        .follow_links(false)
        .follow_root_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            if e.path_is_symlink() {
                return false;
            }
            let low = e.path().to_string_lossy().to_lowercase();
            if excluded.contains(&low) {
                return false;
            }
            if e.file_type().is_dir() && skip_dirs.iter().any(|s| s == &low) {
                return false;
            }
            true
        });
    for entry in iter.flatten() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        if !entry.file_type().is_file() || entry.path_is_symlink() {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let text = clean_path_str(&entry.path().to_string_lossy());
        let lower = text.to_lowercase();
        if excluded.contains(&lower) {
            continue;
        }
        out.push(FoundFile {
            path: text,
            lower,
            bytes: meta.len(),
            modified: unix_seconds(&meta),
        });
    }
    out
}

/// `walk_roots` in memory, for the roots a recent disk map covers: only the files that match are
/// looked up on the disk, for their exact size and date. Returned to be walked on disk, with the
/// length of their root: roots no map has, and folders where the map may differ from the disk:
/// - a program's own folders, even inside AppData: they change when the program is installed or
///   updated, which may be after the map was read;
/// - `Microsoft\WindowsApps`, whose Microsoft Store command aliases the map leaves out, as it
///   leaves out every link;
/// - folders deeper than any real one, so a damaged map cannot exhaust the stack.
fn walk_maps(
    roots: Vec<PathBuf>,
    maps: &[Arc<crate::disk_map::DiskTree>],
    matcher: &ScanMatcher,
    cancel: &AtomicBool,
) -> (WalkOutcome, usize, Vec<(PathBuf, usize)>) {
    let mut out = WalkOutcome::default();
    let mut examined = 0usize;
    let mut on_disk = Vec::new();
    for root in roots {
        let text = root.to_string_lossy().into_owned();
        let lower = text.to_lowercase();
        let root_len = lower.len();
        let mapped = if matcher.is_direct(&lower) {
            None
        } else {
            maps.iter()
                .filter(|t| inside(&text, &t.root_path.to_string_lossy()))
                .filter_map(|t| {
                    let id = t.find_path(&root)?;
                    t.node(id).is_some_and(|n| n.is_dir()).then_some((t, id))
                })
                .max_by_key(|(t, _)| t.scanned_at)
        };
        let Some((tree, id)) = mapped else {
            on_disk.push((root, root_len));
            continue;
        };
        if matcher.skips(&lower) {
            continue;
        }
        let mut walk = MapWalk {
            tree,
            matcher,
            cancel,
            root_len,
            depth: 0,
            path: text,
            lower,
            below_root: String::new(),
            out: &mut out,
            examined: &mut examined,
            on_disk: &mut on_disk,
        };
        walk.folder(id);
    }
    (out, examined, on_disk)
}

/// Deeper than any folder Windows can open by its full path.
const MAX_MAP_DEPTH: usize = 256;

/// One root of `walk_maps`. The path being looked at grows and shrinks in buffers, so the hundreds
/// of thousands of items of a user folder cost no new text each.
struct MapWalk<'a> {
    tree: &'a crate::disk_map::DiskTree,
    matcher: &'a ScanMatcher,
    cancel: &'a AtomicBool,
    root_len: usize,
    depth: usize,
    path: String,
    /// `path` in lowercase, as `walk_folder` compares it.
    lower: String,
    /// `normalized` of the part of `lower` below the root, as `matches` computes it.
    below_root: String,
    out: &'a mut WalkOutcome,
    examined: &'a mut usize,
    on_disk: &'a mut Vec<(PathBuf, usize)>,
}

impl MapWalk<'_> {
    /// Whether the folder now in `path` must be read on disk instead.
    fn needs_disk(&self) -> bool {
        self.depth >= MAX_MAP_DEPTH || self.lower.ends_with(r"\microsoft\windowsapps")
    }

    fn folder(&mut self, dir: crate::disk_map::NodeId) {
        if self.cancel.load(Ordering::Relaxed) {
            return;
        }
        if self.tree.node(dir).is_some_and(|n| n.is_dir() && n.partial())
            && !self
                .tree
                .children_of(dir)
                .iter()
                .any(|&c| self.tree.node(c).is_some_and(|n| n.is_dir() && n.partial()))
        {
            self.out.denied += 1;
        }
        for &child in self.tree.children_of(dir) {
            let Some(node) = self.tree.node(child) else {
                continue;
            };
            let lengths = (self.path.len(), self.lower.len(), self.below_root.len());
            if !self.path.ends_with('\\') {
                self.path.push('\\');
                self.lower.push('\\');
            }
            let name = self.tree.node_name(child);
            self.path.push_str(name);
            if name.is_ascii() {
                self.lower.extend(name.bytes().map(|b| char::from(b.to_ascii_lowercase())));
                self.below_root.extend(
                    name.bytes()
                        .filter(u8::is_ascii_alphanumeric)
                        .map(|b| char::from(b.to_ascii_lowercase())),
                );
            } else {
                let lowered = name.to_lowercase();
                self.below_root.extend(
                    lowered
                        .chars()
                        .filter(|c| c.is_alphanumeric())
                        .flat_map(char::to_lowercase),
                );
                self.lower.push_str(&lowered);
            }
            if !self.matcher.skips(&self.lower) {
                if node.is_dir() {
                    // Direct folders are added explicitly after `walk_maps` so folders created
                    // after the map snapshot are also walked on disk.
                    if !self.matcher.is_direct(&self.lower) {
                        if self.needs_disk() {
                            self.on_disk.push((PathBuf::from(&self.path), self.root_len));
                        } else {
                            self.depth += 1;
                            self.folder(child);
                            self.depth -= 1;
                        }
                    }
                } else {
                    *self.examined += 1;
                    if self.matcher.matches_normalized(&self.lower, &self.below_root)
                        && let Ok(meta) = fs::symlink_metadata(&self.path)
                        && meta.is_file()
                    {
                        self.out.files.push(FoundFile {
                            path: self.path.clone(),
                            lower: self.lower.clone(),
                            bytes: meta.len(),
                            modified: unix_seconds(&meta),
                        });
                    }
                }
            }
            self.path.truncate(lengths.0);
            self.lower.truncate(lengths.1);
            self.below_root.truncate(lengths.2);
        }
    }
}

fn dedup_scan_roots(mut roots: Vec<(PathBuf, usize)>) -> Vec<(PathBuf, usize)> {
    roots.retain(|(p, _)| p.is_dir());
    roots.sort_by_key(|(p, _)| lower_path(&p.to_string_lossy()).len());
    let mut chosen: Vec<(PathBuf, usize)> = Vec::new();
    let mut prefixes: Vec<PathPrefix> = Vec::new();
    for (root, root_len) in roots {
        let lower = lower_path(&root.to_string_lossy());
        if !prefixes.iter().any(|p| p.contains(&lower)) {
            prefixes.push(PathPrefix(lower.trim_end_matches('\\').to_owned()));
            chosen.push((root, root_len));
        }
    }
    chosen
}

/// `roots` come with the length of the root they belong to (see `ScanMatcher::matches`).
fn walk_roots(
    roots: Vec<(PathBuf, usize)>,
    matcher: &ScanMatcher,
    background: bool,
    cancel: &AtomicBool,
    progress: &impl Fn(String),
) -> Result<(WalkOutcome, usize), String> {
    let queue = FolderQueue::new(
        roots
            .into_iter()
            .filter(|(r, _)| {
                let lower = r.to_string_lossy().to_lowercase();
                !matcher.skips(&lower)
                    && fs::symlink_metadata(r).is_ok_and(|m| !m.file_type().is_symlink())
            })
            .collect(),
    );
    let examined = AtomicUsize::new(0);
    let cores = std::thread::available_parallelism().map_or(4, |n| n.get());
    let workers = if background {
        (cores / 4).clamp(1, 4)
    } else {
        cores.clamp(2, 8)
    };
    let mut merged = WalkOutcome::default();

    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    if background {
                        use_background_priority();
                    }
                    let mut out = WalkOutcome::default();
                    while let Some((folder, root_len)) = queue.next() {
                        let children = if cancel.load(Ordering::Relaxed) {
                            Vec::new()
                        } else {
                            walk_folder(&folder, root_len, matcher, &examined, &mut out)
                        };
                        queue.finish(children);
                    }
                    out
                })
            })
            .collect();
        while !handles.iter().all(|h| h.is_finished()) {
            std::thread::sleep(Duration::from_millis(100));
            let count = examined.load(Ordering::Relaxed);
            if count > 0 {
                progress(format!("{} arquivos examinados", thousands(count)));
            }
        }
        for handle in handles {
            if let Ok(part) = handle.join() {
                merged.files.extend(part.files);
                merged.denied += part.denied;
                merged.issues.extend(part.issues);
            }
        }
    });
    if cancel.load(Ordering::Relaxed) {
        return Err("Análise cancelada. Nenhuma exclusão foi feita.".into());
    }
    merged.issues.truncate(MAX_REPORTED_ISSUES);
    Ok((merged, examined.into_inner()))
}

pub fn scan(
    req: ScanRequest,
    cancel: Arc<AtomicBool>,
    progress: impl Fn(String),
) -> Result<Snapshot, String> {
    scan_at_roots(req, cancel, progress, common_roots())
}

fn scan_at_roots(
    req: ScanRequest,
    cancel: Arc<AtomicBool>,
    progress: impl Fn(String),
    roots: Vec<PathBuf>,
) -> Result<Snapshot, String> {
    let ScanRequest {
        program,
        baseline,
        mut terms,
        extra,
        include_registry,
        exclude,
        background,
        maps,
        programs,
    } = req;
    let apps = programs.unwrap_or_else(installed);
    let registered = apps
        .iter()
        .any(|p| !p.stale && same_program(p, &program));
    let mut executable_paths: Vec<PathBuf> = baseline
        .as_ref()
        .map(|b| b.files.iter().map(|f| PathBuf::from(&f.path)).collect())
        .unwrap_or_default();
    if useful_direct(&program.location) {
        executable_paths.extend(
            WalkDir::new(&program.location)
                .max_depth(7)
                .follow_links(false)
                .follow_root_links(false)
                .into_iter()
                .take_while(|_| !cancel.load(Ordering::Relaxed))
                .filter_map(Result::ok)
                .filter(|e| {
                    e.file_type().is_file()
                        && !e.path_is_symlink()
                        && e.path()
                            .extension()
                            .is_some_and(|x| x.eq_ignore_ascii_case("exe"))
                })
                .map(walkdir::DirEntry::into_path),
        );
    }
    let mut internal_names = infer_internal_names(&program.location, &executable_paths);
    if let Some(b) = &baseline {
        internal_names.extend(b.internal_names.clone());
    }
    internal_names.sort();
    internal_names.dedup();
    terms.push(program.name.clone());
    if let Some(family) = msix_package_family(&program.key) {
        terms.push(family.to_owned());
    } else if !program.key.is_empty() && !program.key.starts_with("LocalProgram:") {
        terms.push(program.key.clone());
    }
    let mut direct = extra;
    direct.extend(program.folders().map(str::to_owned));
    if let Some(app_id) = steam_app_id(&program.key) {
        direct.extend(steam_app_extra_dirs(app_id));
    }
    if let Some(family) = msix_package_family(&program.key) {
        direct.extend(msix_app_data_dirs(family));
    }
    if let Some(b) = &baseline {
        terms.extend(b.terms.clone());
        direct.extend(b.direct_paths.clone());
    }
    if let Some(base) = folder_name(&program, &apps) {
        direct.extend(find_named(&base, &program.publisher, &named_folder_roots()));
    } else if baseline.is_some() && split_version(&program.name, &program.version).is_some() {
        // Another program took over the name since the first analysis, for example a new version.
        let base = base_name(&program);
        direct.retain(|d| program.folders().any(|own| own == d) || !is_named(Path::new(d), &base));
    }
    terms.retain(|s| normalized(s).len() >= 5);
    terms.sort();
    terms.dedup();
    let mut issues: Vec<_> = direct
        .iter()
        .filter(|p| !useful_direct(p))
        .map(|p| format!("Pasta ampla ou inválida ignorada: {p}"))
        .collect();
    direct.retain(|p| useful_direct(p));
    direct.sort();
    direct.dedup();
    let normalized_terms: Vec<_> = terms.iter().map(|s| normalized(s)).collect();
    let direct_dirs: Vec<PathBuf> = direct.iter().map(PathBuf::from).collect();

    progress(if include_registry {
        "Examinando pastas e Registro em paralelo…".into()
    } else {
        "Examinando pastas do usuário e do programa…".into()
    });
    let matcher = ScanMatcher::new(&program, &exclude, &direct, &normalized_terms, &internal_names);
    let mut reg_terms = normalized_terms.clone();
    for name in &internal_names {
        let n = normalized(name);
        if n.len() >= 5 && !reg_terms.contains(&n) {
            reg_terms.push(n);
        }
    }
    // User folders a recent map covers are searched in memory; the rest is walked on disk.
    let (mapped, mapped_examined, mut scan_roots) =
        walk_maps(roots_without_overlap(roots), &maps, &matcher, &cancel);
    for dir in direct_dirs {
        let root_len = lower_path(&dir.to_string_lossy()).len();
        scan_roots.push((dir, root_len));
    }
    let scan_roots = dedup_scan_roots(scan_roots);
    let size_target_for_scan = if program.location.is_empty() && !program.size_target.is_empty() {
        Some(program.size_target.clone())
    } else {
        None
    };
    let fetch_msi_components = program.location.is_empty() && program.size_target.is_empty();
    let (walk_res, reg_res, reg_issues, extra_size_files, msi_comp_paths) =
        std::thread::scope(|s| {
            let reg_handle = include_registry.then(|| {
                s.spawn(|| {
                    let mut r_issues = Vec::new();
                    let res = scan_registry_for_program(
                        &program,
                        &direct,
                        &executable_paths,
                        &terms,
                        &reg_terms,
                        &apps,
                        baseline.as_ref(),
                        &cancel,
                        &mut r_issues,
                    );
                    (res, r_issues)
                })
            });
            let aux_handle = (size_target_for_scan.is_some() || fetch_msi_components).then(|| {
                s.spawn(|| {
                    let sz_files = size_target_for_scan
                        .as_deref()
                        .map(|t| collect_size_target_files(t, &matcher.excluded, &cancel))
                        .unwrap_or_default();
                    let msi_paths = if fetch_msi_components {
                        msi_component_files_for_program(&program, &cancel)
                    } else {
                        Vec::new()
                    };
                    (sz_files, msi_paths)
                })
            });
            let walk_res = walk_roots(scan_roots, &matcher, background, &cancel, &progress);
            let (reg_res, reg_issues) = match reg_handle {
                Some(h) => match h.join() {
                    Ok((res, r_issues)) => (res, r_issues),
                    Err(_) => (Ok(Vec::new()), Vec::new()),
                },
                None => (Ok(Vec::new()), Vec::new()),
            };
            let (sz_files, msi_paths) = match aux_handle {
                Some(h) => h.join().unwrap_or_default(),
                None => (Vec::new(), Vec::new()),
            };
            (walk_res, reg_res, reg_issues, sz_files, msi_paths)
        });
    let (mut walked, mut examined) = walk_res?;
    walked.files.extend(mapped.files);
    walked.denied += mapped.denied;
    examined += mapped_examined;
    let registry = reg_res?;
    issues.extend(walked.issues);
    issues.extend(reg_issues);

    // Files named explicitly, from read-only size_targets (WindowsApps/Steam/.sdb), from Windows
    // Installer component keypaths (Burn bundles / system-dir MSIs), or known from the baseline.
    let mut found = walked.files;
    let mut seen: HashSet<String> = found.iter().map(|f| f.lower.clone()).collect();
    let mut size_target_set: HashSet<String> = HashSet::new();
    let mut msi_component_set: HashSet<String> = HashSet::new();

    for f in extra_size_files {
        examined += 1;
        if !matcher.excluded.contains(&f.lower) && seen.insert(f.lower.clone()) {
            size_target_set.insert(f.lower.clone());
            found.push(f);
        }
    }
    for path in msi_comp_paths {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let lower = path.to_lowercase();
        if matcher.excluded.contains(&lower) || seen.contains(&lower) {
            continue;
        }
        examined += 1;
        if let Ok(meta) = fs::symlink_metadata(&path)
            && meta.is_file()
        {
            msi_component_set.insert(lower.clone());
            found.push(FoundFile {
                path,
                lower: lower.clone(),
                bytes: meta.len(),
                modified: unix_seconds(&meta),
            });
            seen.insert(lower);
        }
    }

    let known = direct
        .iter()
        .chain(baseline.iter().flat_map(|b| b.files.iter().map(|f| &f.path)));
    for path in known {
        let lower = path.to_lowercase();
        if matcher.excluded.contains(&lower) || seen.contains(&lower) {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(path)
            && meta.is_file()
        {
            found.push(FoundFile {
                path: path.clone(),
                lower: lower.clone(),
                bytes: meta.len(),
                modified: unix_seconds(&meta),
            });
            seen.insert(lower);
        }
    }

    let other_apps: Vec<(&Program, PathPrefix)> = apps
        .iter()
        .filter(|a| !a.stale && a.key != program.key && useful_direct(&a.location))
        .map(|a| (a, PathPrefix::new(&a.location)))
        .collect();
    // Which installed programs also use each internal name (touches the disk once per pair).
    let shared_names: HashMap<&str, Vec<&str>> = internal_names
        .iter()
        .map(|name| {
            let users = other_apps
                .iter()
                .filter(|(a, _)| shares_internal_name(a, name))
                .map(|(a, _)| a.name.as_str())
                .collect();
            (name.as_str(), users)
        })
        .collect();
    let old: HashMap<_, _> = baseline
        .as_ref()
        .map(|b| b.files.iter().map(|f| (f.path.to_lowercase(), f)).collect())
        .unwrap_or_default();

    let mut files = Vec::with_capacity(found.len());
    for f in found {
        let internal = matcher.internal_name(&f.lower);
        let mut others: Vec<String> = other_apps
            .iter()
            .filter(|(_, location)| location.contains(&f.lower))
            .map(|(a, _)| a.name.clone())
            .collect();
        for name in internal
            .and_then(|n| shared_names.get(n))
            .into_iter()
            .flatten()
        {
            if !others.iter().any(|o| o == name) {
                others.push((*name).to_owned());
            }
        }
        let evidence = if !others.is_empty() {
            "Possível uso por outro programa".to_owned()
        } else if msi_component_set.contains(&f.lower) {
            "Componente instalado pelo pacote (Windows Installer)".to_owned()
        } else if size_target_set.contains(&f.lower) {
            if f.lower.contains(r"\windowsapps\") {
                "Pacote da Microsoft Store (gerenciado pelo Windows)".to_owned()
            } else if f.lower.contains(r"\steam\") {
                "Cliente Steam (biblioteca de jogos preservada)".to_owned()
            } else {
                "Arquivo principal do aplicativo".to_owned()
            }
        } else if f.lower.contains("\\steam\\userdata\\") {
            "Dados pessoais / sincronização Steam".to_owned()
        } else if matcher.is_direct(&f.lower) {
            "Pasta associada ao aplicativo".to_owned()
        } else if let Some(name) = internal {
            format!(
                "Nome interno {name}: executável na raiz e na pasta do projeto; revisar uso compartilhado"
            )
        } else {
            "Correspondência por nome ou identificador".to_owned()
        };
        let state = file_state(
            old.get(&f.lower).copied(),
            f.bytes,
            f.modified,
            baseline.is_some(),
        );
        files.push(FileEntry {
            path: f.path,
            bytes: f.bytes,
            modified: f.modified,
            state,
            evidence,
            other_programs: others,
        });
    }
    files.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));
    let removed_files = baseline
        .as_ref()
        .map(|b| {
            b.files
                .iter()
                .filter(|f| confirmed_missing(Path::new(&f.path)))
                .count()
        })
        .unwrap_or(0);
    if walked.denied > 0 {
        issues.insert(
            0,
            format!(
                "{} caminhos não puderam ser examinados. A cobertura é parcial.",
                walked.denied
            ),
        );
    }
    Ok(Snapshot {
        schema: 2,
        program,
        phase: if baseline.is_some() {
            "Depois"
        } else {
            "Antes"
        }
        .into(),
        timestamp: now(),
        terms,
        internal_names,
        direct_paths: direct,
        files,
        registry,
        issues,
        removed_files,
        registered,
        examined,
    })
}

pub fn steam_app_id(uninstall_key: &str) -> Option<&str> {
    let rest = uninstall_key.trim().strip_prefix("Steam App ")?.trim();
    if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
        Some(rest)
    } else {
        None
    }
}

fn steam_app_extra_dirs(app_id: &str) -> Vec<String> {
    let mut dirs = Vec::new();
    for steam in steam_install_roots() {
        let userdata = steam.join("userdata");
        if let Ok(users) = fs::read_dir(&userdata) {
            for user in users.flatten() {
                let candidate = user.path().join(app_id);
                if candidate.is_dir() {
                    dirs.push(candidate.to_string_lossy().into_owned());
                }
            }
        }
    }
    for lib in steam_library_roots() {
        let shadercache = lib.join("steamapps").join("shadercache").join(app_id);
        if shadercache.is_dir() {
            dirs.push(shadercache.to_string_lossy().into_owned());
        }
    }
    dirs
}

pub fn shares_internal_name(program: &Program, name: &str) -> bool {
    let root = Path::new(&program.location);
    !program.location.is_empty()
        && root.join(format!("{name}.exe")).is_file()
        && root.join(name).is_dir()
}

pub fn decode_reg_utf16_segments(bytes: &[u8], is_multi_sz: bool) -> Vec<String> {
    let words: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&b| u16::from_le_bytes(b))
        .collect();
    if is_multi_sz {
        words
            .split(|&w| w == 0)
            .filter(|chunk| !chunk.is_empty())
            .map(String::from_utf16_lossy)
            .collect()
    } else {
        let trimmed = match words.iter().position(|&w| w == 0) {
            Some(pos) => &words[..pos],
            None => &words[..],
        };
        let s = String::from_utf16_lossy(trimmed);
        if s.is_empty() { vec![] } else { vec![s] }
    }
}

/// Generic software/OS vocabulary that must never match Registry keys or values on its own.
pub fn is_generic_registry_term(norm: &str) -> bool {
    norm.len() < 4
        || matches!(
            norm,
            "app"
                | "application"
                | "applications"
                | "audio"
                | "backup"
                | "base"
                | "beta"
                | "browser"
                | "build"
                | "cache"
                | "client"
                | "cloud"
                | "code"
                | "common"
                | "config"
                | "console"
                | "control"
                | "core"
                | "data"
                | "database"
                | "default"
                | "desktop"
                | "device"
                | "display"
                | "docs"
                | "document"
                | "download"
                | "downloads"
                | "driver"
                | "drivers"
                | "edition"
                | "editor"
                | "engine"
                | "enterprise"
                | "express"
                | "file"
                | "files"
                | "font"
                | "fonts"
                | "free"
                | "game"
                | "games"
                | "global"
                | "graphics"
                | "help"
                | "helper"
                | "home"
                | "host"
                | "icon"
                | "image"
                | "install"
                | "installer"
                | "internet"
                | "java"
                | "launcher"
                | "library"
                | "license"
                | "lite"
                | "live"
                | "local"
                | "login"
                | "logs"
                | "mail"
                | "main"
                | "manager"
                | "media"
                | "memory"
                | "microsoft"
                | "mini"
                | "mobile"
                | "module"
                | "monitor"
                | "music"
                | "network"
                | "office"
                | "online"
                | "open"
                | "pack"
                | "package"
                | "panel"
                | "patch"
                | "photo"
                | "platform"
                | "play"
                | "player"
                | "plugin"
                | "plugins"
                | "plus"
                | "portable"
                | "power"
                | "premium"
                | "print"
                | "printer"
                | "product"
                | "professional"
                | "profile"
                | "profiles"
                | "program"
                | "programs"
                | "project"
                | "reader"
                | "registry"
                | "release"
                | "remote"
                | "report"
                | "resource"
                | "runtime"
                | "safe"
                | "save"
                | "scan"
                | "screen"
                | "script"
                | "search"
                | "security"
                | "server"
                | "service"
                | "services"
                | "settings"
                | "setup"
                | "share"
                | "shared"
                | "shell"
                | "simple"
                | "smart"
                | "software"
                | "sound"
                | "source"
                | "standard"
                | "start"
                | "startup"
                | "storage"
                | "store"
                | "studio"
                | "suite"
                | "support"
                | "sync"
                | "system"
                | "task"
                | "tasks"
                | "temp"
                | "template"
                | "test"
                | "text"
                | "theme"
                | "time"
                | "tool"
                | "tools"
                | "tray"
                | "ultimate"
                | "uninstall"
                | "uninstaller"
                | "universal"
                | "update"
                | "updater"
                | "user"
                | "users"
                | "utility"
                | "version"
                | "video"
                | "viewer"
                | "virtual"
                | "visual"
                | "voice"
                | "win32"
                | "win64"
                | "windows"
                | "wizard"
                | "work"
                | "workspace"
        )
}

/// Critical Windows Registry subtrees that must never be reported as program leftovers.
pub fn is_protected_registry_path(full_path: &str) -> bool {
    let lower = full_path.to_ascii_lowercase();
    const BLOCKED: &[&str] = &[
        r"\system\currentcontrolset\control\backuprestore",
        r"\system\currentcontrolset\services\vss",
        r"\system\currentcontrolset\services\volsnap",
        r"\system\currentcontrolset\services\swprv",
        r"\system\currentcontrolset\services\sppsvc",
        r"\system\currentcontrolset\services\clipsvc",
        r"\system\currentcontrolset\services\tcpip",
        r"\system\currentcontrolset\services\rpcss",
        r"\system\currentcontrolset\services\winmgmt",
        r"\system\currentcontrolset\services\trustedinstaller",
        r"\microsoft\windows nt\currentversion\systemrestore",
        r"\microsoft\windows nt\currentversion\softwareprotectionplatform",
        r"\microsoft\windows\currentversion\sidebyside",
        r"\microsoft\windows\currentversion\internet settings\zonemap",
        r"\microsoft\windows\currentversion\explorer\mountpoints2",
        r"\microsoft\cryptography",
        r"\microsoft\systemcertificates",
        r"\microsoft\windows defender",
        r"\policies\microsoft\windows",
    ];
    BLOCKED.iter().any(|marker| lower.contains(marker))
}

/// Case-insensitive word-boundary search: matches `needle` inside `haystack` only when both
/// neighbors are non-alphanumeric (preventing e.g. `"bit"` from matching `"64bit"` or `"orbit"`).
pub fn contains_word_boundary(haystack: &str, needle: &str) -> bool {
    let needle_trimmed = needle.trim();
    if needle_trimmed.chars().count() < 4 {
        return false;
    }
    let h = haystack.to_lowercase();
    let n = needle_trimmed.to_lowercase();
    let mut start = 0usize;
    while let Some(rel) = h[start..].find(&n) {
        let pos = start + rel;
        let end = pos + n.len();
        let before_ok = h[..pos]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_alphanumeric());
        let after_ok = h[end..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_alphanumeric());
        if before_ok && after_ok {
            return true;
        }
        start = pos + h[pos..].chars().next().map_or(1, char::len_utf8);
    }
    false
}

fn is_generic_exe_name(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "setup.exe"
            | "install.exe"
            | "installer.exe"
            | "uninstall.exe"
            | "uninstaller.exe"
            | "unins000.exe"
            | "unins001.exe"
            | "update.exe"
            | "updater.exe"
            | "launcher.exe"
            | "bootstrap.exe"
            | "bootstrapper.exe"
            | "helper.exe"
            | "elevate.exe"
            | "crashreporter.exe"
            | "crashreportclient.exe"
            | "crashpad_handler.exe"
            | "createdump.exe"
            | "notification_helper.exe"
            | "vc_redist.x64.exe"
            | "vc_redist.x86.exe"
            | "dxsetup.exe"
            | "msiexec.exe"
            | "rundll32.exe"
            | "cmd.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "regsvr32.exe"
            | "explorer.exe"
    )
}

/// Checks whether a Registry string value (including `REG_EXPAND_SZ`, quoted commands,
/// `FirewallRules` `App=...` fields, or kernel `\??\...` service paths) references one of
/// `prefixes`, while avoiding false attribution when a deeper `other_prefixes` path owns it.
fn text_references_install_prefix(
    raw: &str,
    prefixes: &[PathPrefix],
    other_prefixes: &[PathPrefix],
) -> bool {
    if prefixes.is_empty() || raw.trim().is_empty() {
        return false;
    }
    let expanded = expand_env(raw);
    let cleaned = expanded
        .replace('/', "\\")
        .to_lowercase();
    let mut best_match_len = 0usize;
    for prefix in prefixes {
        if prefix.0.len() < 4 {
            continue;
        }
        let mut search = 0usize;
        while let Some(rel) = cleaned[search..].find(&prefix.0) {
            let pos = search + rel;
            let end = pos + prefix.0.len();
            let before_ok = pos == 0
                || matches!(
                    cleaned.as_bytes()[pos - 1],
                    b'"' | b'\'' | b' ' | b'=' | b'|' | b';' | b'(' | b'\\' | b','
                );
            let after_ok = cleaned.as_bytes().get(end).is_none_or(|b| {
                matches!(
                    b,
                    b'\\' | b'"' | b'\'' | b' ' | b',' | b';' | b'|' | b')' | b'\0'
                )
            });
            if before_ok && after_ok {
                best_match_len = best_match_len.max(prefix.0.len());
                break;
            }
            search = pos + 1;
        }
    }
    if best_match_len == 0 {
        return false;
    }
    // If another currently installed app owns a strictly deeper path mentioned in the same string,
    // do not claim it for this program.
    !other_prefixes.iter().any(|other| {
        other.0.len() > best_match_len && cleaned.contains(&other.0)
    })
}

fn read_reg_string(key: &RegKey, name: &str) -> Option<String> {
    let raw = key.get_raw_value(name).ok()?;
    let is_multi = raw.vtype == REG_MULTI_SZ;
    if !matches!(raw.vtype, REG_SZ | REG_EXPAND_SZ | REG_MULTI_SZ) {
        return None;
    }
    let joined = decode_reg_utf16_segments(&raw.bytes, is_multi).join("\n");
    (!joined.trim().is_empty()).then_some(joined)
}

fn reg_value_segments(value: &winreg::RegValue) -> Vec<String> {
    match value.vtype {
        REG_SZ | REG_EXPAND_SZ => decode_reg_utf16_segments(&value.bytes, false),
        REG_MULTI_SZ => decode_reg_utf16_segments(&value.bytes, true),
        _ => Vec::new(),
    }
}

struct RegistryCollector {
    entries: Vec<RegistryEntry>,
    index: HashMap<(String, String), usize>,
    denied: usize,
    depth_limited: usize,
}

impl RegistryCollector {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
            index: HashMap::new(),
            denied: 0,
            depth_limited: 0,
        }
    }

    fn push(&mut self, path: String, value_name: String, reason: String, confirmed: bool) {
        if is_protected_registry_path(&path) {
            return;
        }
        let key = (path.to_lowercase(), value_name.to_lowercase());
        if let Some(&pos) = self.index.get(&key) {
            // Upgrade heuristic match to confirmed when a deterministic anchor also proves ownership.
            if confirmed && !self.entries[pos].confirmed {
                self.entries[pos].confirmed = true;
                self.entries[pos].reason = reason;
            }
            return;
        }
        let pos = self.entries.len();
        self.index.insert(key, pos);
        self.entries.push(RegistryEntry {
            path,
            value_name,
            reason,
            confirmed,
            state: String::new(),
        });
    }

    fn merge(&mut self, other: Self) {
        self.denied += other.denied;
        self.depth_limited += other.depth_limited;
        for entry in other.entries {
            self.push(entry.path, entry.value_name, entry.reason, entry.confirmed);
        }
    }
}

fn matches_filtered_terms(text: &str, raw_terms: &[String], norm_terms: &[String]) -> bool {
    if raw_terms.iter().any(|t| contains_word_boundary(text, t)) {
        return true;
    }
    let norm = normalized(text);
    norm_terms
        .iter()
        .any(|t| t.len() >= 5 && !is_generic_registry_term(t) && norm.contains(t))
}

fn extract_raw_msi_guid(key: &str, uninstall_string: &str) -> Option<String> {
    if compress_msi_guid(key).is_some() {
        return Some(key.trim().to_ascii_uppercase());
    }
    if uninstall_string.to_ascii_lowercase().contains("msiexec")
        && let Some(start) = uninstall_string.find('{')
        && let Some(end) = uninstall_string[start..].find('}')
    {
        let candidate = &uninstall_string[start..=start + end];
        if compress_msi_guid(candidate).is_some() {
            return Some(candidate.to_ascii_uppercase());
        }
    }
    None
}

fn publisher_norms(publisher: &str) -> Vec<String> {
    let mut out = Vec::new();
    let full = normalized(publisher);
    if full.len() >= 4 && !is_generic_registry_term(&full) {
        out.push(full);
    }
    let cleaned = publisher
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
        .replace("Software", "");
    let cn = normalized(&cleaned);
    if cn.len() >= 4 && !is_generic_registry_term(&cn) && !out.contains(&cn) {
        out.push(cn);
    }
    out
}

/// Multi-hive, read-only Registry analyzer anchored by deterministic ownership proofs
/// (install path, MSI packed GUID, MSIX PackageFamilyName, COM server graph, Services,
/// SharedDLLs, App Paths, Startup/Run, Firewall, AppCompat, and Software root keys).
#[allow(clippy::too_many_arguments)]
fn scan_registry_for_program(
    program: &Program,
    direct_paths: &[String],
    executable_paths: &[PathBuf],
    raw_terms: &[String],
    norm_terms: &[String],
    all_apps: &[Program],
    baseline: Option<&Snapshot>,
    cancel: &AtomicBool,
    issues: &mut Vec<String>,
) -> Result<Vec<RegistryEntry>, String> {
    let mut col = RegistryCollector::new();

    // 1. Build deterministic anchors (install paths, executables, MSI GUID, MSIX family).
    let mut install_prefixes: Vec<PathPrefix> = Vec::new();
    let mut push_prefix = |raw: &str| {
        if useful_direct(raw) {
            let p = PathPrefix::new(raw);
            if p.0.len() >= 6 && !install_prefixes.iter().any(|x| x.0 == p.0) {
                install_prefixes.push(p);
            }
        }
    };
    push_prefix(&program.location);
    for d in direct_paths {
        let low = d.to_ascii_lowercase();
        if low.contains(r"\program files")
            || low.contains(r"\appdata\local\programs\")
            || low.contains(r"\steamapps\common\")
        {
            push_prefix(d);
        }
    }

    let other_prefixes: Vec<PathPrefix> = all_apps
        .iter()
        .filter(|a| !a.stale && !same_program(a, program) && useful_direct(&a.location))
        .map(|a| PathPrefix::new(&a.location))
        .collect();
    let other_app_norms: HashSet<String> = all_apps
        .iter()
        .filter(|a| !a.stale && !same_program(a, program))
        .flat_map(|a| [normalized(&a.name), base_name(a)])
        .filter(|n| n.len() >= 4)
        .collect();

    let mut exe_names: Vec<String> = Vec::new();
    let mut add_exe = |path: &Path| {
        if let Some(fname) = path.file_name().and_then(|n| n.to_str()) {
            let low = fname.to_ascii_lowercase();
            if low.ends_with(".exe")
                && low.len() >= 6
                && !is_generic_exe_name(&low)
                && !exe_names.contains(&low)
            {
                exe_names.push(low);
            }
        }
    };
    for exe in executable_paths {
        if useful_direct(&program.location) && inside(&exe.to_string_lossy(), &program.location) {
            add_exe(exe);
        }
    }
    if let Some((exe, _)) = parse_uninstall_command(&program.uninstall_string) {
        add_exe(Path::new(&exe));
    }
    exe_names.truncate(16);

    let msi_packed = extract_msi_compressed_guid(&program.key, &program.uninstall_string);
    let msi_raw = extract_raw_msi_guid(&program.key, &program.uninstall_string);
    let msix_family = msix_package_family(&program.key).map(str::to_owned);

    let mut exact_app_norms: Vec<String> = Vec::new();
    for candidate in [normalized(&program.name), base_name(program)] {
        if candidate.len() >= 4
            && !is_generic_registry_term(&candidate)
            && !other_app_norms.contains(&candidate)
            && !exact_app_norms.contains(&candidate)
        {
            exact_app_norms.push(candidate);
        }
    }
    let pub_norms = publisher_norms(&program.publisher);

    let filtered_raw_terms: Vec<String> = raw_terms
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| {
            let n = normalized(s);
            n.len() >= 4 && !is_generic_registry_term(&n)
        })
        .collect();
    let filtered_norm_terms: Vec<String> = norm_terms
        .iter()
        .filter(|n| n.len() >= 5 && !is_generic_registry_term(n))
        .cloned()
        .collect();

    let check_cancel = || -> Result<(), String> {
        if cancel.load(Ordering::Relaxed) {
            Err("Análise cancelada.".into())
        } else {
            Ok(())
        }
    };

    // --- Phase 1: Uninstall & ARPCache (Confirmed) ---
    check_cancel()?;
    for (hive, hive_label, flags, sub_prefix) in [
        (HKEY_CURRENT_USER, "HKCU", KEY_WOW64_64KEY, "Software"),
        (HKEY_LOCAL_MACHINE, "HKLM", KEY_WOW64_64KEY, "SOFTWARE"),
        (
            HKEY_LOCAL_MACHINE,
            "HKLM",
            KEY_WOW64_32KEY,
            "SOFTWARE\\WOW6432Node",
        ),
    ] {
        let uninst_base = "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall";
        if let Ok(root) = RegKey::predef(hive).open_subkey_with_flags(uninst_base, KEY_READ | flags)
        {
            if !program.key.is_empty()
                && !program.key.starts_with("MSIX:")
                && !program.key.starts_with("Epic:")
                && !program.key.starts_with("Epic App ")
                && !program.key.starts_with("LocalProgram:")
                && root
                    .open_subkey_with_flags(&program.key, KEY_READ | flags)
                    .is_ok()
            {
                col.push(
                    format!(
                        "{hive_label}\\{sub_prefix}\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{}",
                        program.key
                    ),
                    String::new(),
                    "Chave oficial de desinstalação (Uninstall)".into(),
                    true,
                );
            }
            if !install_prefixes.is_empty() {
                for sub in root.enum_keys().flatten() {
                    if let Ok(k) = root.open_subkey_with_flags(&sub, KEY_READ | flags) {
                        let points = ["InstallLocation", "UninstallString", "DisplayIcon"]
                            .iter()
                            .filter_map(|v| read_reg_string(&k, v))
                            .any(|s| {
                                text_references_install_prefix(&s, &install_prefixes, &other_prefixes)
                            });
                        if points {
                            col.push(
                                format!(
                                    "{hive_label}\\{sub_prefix}\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{sub}"
                                ),
                                String::new(),
                                "Chave Uninstall aponta para a pasta de instalação".into(),
                                true,
                            );
                        }
                    }
                }
            }
        }
        if !program.key.is_empty() {
            let arp = format!(
                "Software\\Microsoft\\Windows\\CurrentVersion\\App Management\\ARPCache\\{}",
                program.key
            );
            if RegKey::predef(hive)
                .open_subkey_with_flags(&arp, KEY_READ | flags)
                .is_ok()
            {
                col.push(
                    format!(
                        "{hive_label}\\{sub_prefix}\\Microsoft\\Windows\\CurrentVersion\\App Management\\ARPCache\\{}",
                        program.key
                    ),
                    String::new(),
                    "Cache ARPCache da entrada de desinstalação".into(),
                    true,
                );
            }
        }
    }

    // --- Phase 2: Windows Installer MSI Packed GUID & Burn Child MSIs (Confirmed) ---
    check_cancel()?;
    let burn_children = burn_child_guids_for_program(program);
    if !burn_children.is_empty() {
        for (raw_child, packed_child) in &burn_children {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            for (flags, sub_prefix) in [
                (KEY_WOW64_64KEY, "SOFTWARE"),
                (KEY_WOW64_32KEY, "SOFTWARE\\WOW6432Node"),
            ] {
                let uninst_sub = format!(
                    "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{raw_child}"
                );
                if RegKey::predef(HKEY_LOCAL_MACHINE)
                    .open_subkey_with_flags(&uninst_sub, KEY_READ | flags)
                    .is_ok()
                {
                    col.push(
                        format!(
                            "HKLM\\{sub_prefix}\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{raw_child}"
                        ),
                        String::new(),
                        "Subcomponente MSI do pacote composto".into(),
                        true,
                    );
                }
            }
            if let Ok(ud) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData",
                KEY_READ | KEY_WOW64_64KEY,
            ) {
                for sid in ud.enum_keys().flatten() {
                    let ud_prod = format!(
                        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\{sid}\Products\{packed_child}"
                    );
                    if ud
                        .open_subkey_with_flags(
                            format!(r"{sid}\Products\{packed_child}"),
                            KEY_READ | KEY_WOW64_64KEY,
                        )
                        .is_ok()
                    {
                        col.push(
                            format!("HKLM\\{ud_prod}"),
                            String::new(),
                            "Subcomponente MSI em Installer\\UserData".into(),
                            true,
                        );
                    }
                }
            }
        }
    }
    if let Some(packed) = &msi_packed {
        let mut msi_targets = vec![
            (
                HKEY_LOCAL_MACHINE,
                "HKLM",
                format!("SOFTWARE\\Classes\\Installer\\Products\\{packed}"),
                "Produto Windows Installer (GUID MSI)",
            ),
            (
                HKEY_LOCAL_MACHINE,
                "HKLM",
                format!("SOFTWARE\\Classes\\Installer\\Features\\{packed}"),
                "Recursos Windows Installer (GUID MSI)",
            ),
            (
                HKEY_CURRENT_USER,
                "HKCU",
                format!("Software\\Microsoft\\Installer\\Products\\{packed}"),
                "Produto Windows Installer do usuário (GUID MSI)",
            ),
            (
                HKEY_CURRENT_USER,
                "HKCU",
                format!("Software\\Microsoft\\Installer\\Features\\{packed}"),
                "Recursos Windows Installer do usuário (GUID MSI)",
            ),
        ];
        if let Ok(ud) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData",
            KEY_READ | KEY_WOW64_64KEY,
        ) {
            for sid in ud.enum_keys().flatten() {
                msi_targets.push((
                    HKEY_LOCAL_MACHINE,
                    "HKLM",
                    format!(
                        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\{sid}\Products\{packed}"
                    ),
                    "Metadados MSI UserData (GUID MSI)",
                ));
            }
        }
        for (hive, label, sub, reason) in msi_targets {
            if RegKey::predef(hive)
                .open_subkey_with_flags(&sub, KEY_READ | KEY_WOW64_64KEY)
                .is_ok()
            {
                col.push(format!("{label}\\{sub}"), String::new(), reason.into(), true);
            }
        }
        for (hive, label, sub) in [
            (
                HKEY_LOCAL_MACHINE,
                "HKLM",
                "SOFTWARE\\Classes\\Installer\\UpgradeCodes",
            ),
            (
                HKEY_LOCAL_MACHINE,
                "HKLM",
                "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\UpgradeCodes",
            ),
            (
                HKEY_CURRENT_USER,
                "HKCU",
                "Software\\Microsoft\\Installer\\UpgradeCodes",
            ),
        ] {
            if let Ok(root) =
                RegKey::predef(hive).open_subkey_with_flags(sub, KEY_READ | KEY_WOW64_64KEY)
            {
                for code in root.enum_keys().flatten() {
                    if let Ok(k) = root.open_subkey_with_flags(&code, KEY_READ | KEY_WOW64_64KEY)
                        && k.get_raw_value(packed).is_ok()
                    {
                        col.push(
                            format!("{label}\\{sub}\\{code}"),
                            packed.clone(),
                            "Código de atualização MSI (UpgradeCode)".into(),
                            true,
                        );
                    }
                }
            }
        }
    }
    if !install_prefixes.is_empty()
        && let Ok(folders_key) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\Folders",
            KEY_READ | KEY_WOW64_64KEY,
        )
    {
        for (val_name, _) in folders_key.enum_values().flatten() {
            if text_references_install_prefix(&val_name, &install_prefixes, &other_prefixes) {
                col.push(
                    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\Folders".into(),
                    val_name,
                    "Pasta registrada pelo Windows Installer".into(),
                    true,
                );
            }
        }
    }

    // --- Phase 3: MSIX / Microsoft Store AppModel (Confirmed) ---
    check_cancel()?;
    if let Some(family) = &msix_family {
        let fam_low = family.to_ascii_lowercase();
        let pkg_prefix = family.split('_').next().unwrap_or(family).to_ascii_lowercase();
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        for (sub, reason) in [
            (
                "Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\Repository\\Packages",
                "Pacote MSIX registrado (AppModel)",
            ),
            (
                "Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\SystemAppData",
                "Dados de aplicativo MSIX (SystemAppData)",
            ),
            (
                "Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppContainer\\Storage",
                "Contêiner isolado MSIX (AppContainer)",
            ),
        ] {
            if let Ok(root) = hkcu.open_subkey_with_flags(sub, KEY_READ) {
                for key_name in root.enum_keys().flatten() {
                    let kl = key_name.to_ascii_lowercase();
                    if kl == fam_low || (pkg_prefix.len() >= 6 && kl.starts_with(&pkg_prefix)) {
                        col.push(
                            format!("HKCU\\{sub}\\{key_name}"),
                            String::new(),
                            reason.into(),
                            true,
                        );
                    }
                }
            }
        }
        let toasts_sub = "Software\\Microsoft\\Windows\\CurrentVersion\\ApplicationAssociationToasts";
        if let Ok(k) = hkcu.open_subkey_with_flags(toasts_sub, KEY_READ) {
            for (vname, _) in k.enum_values().flatten() {
                if vname.to_ascii_lowercase().contains(&fam_low) {
                    col.push(
                        format!("HKCU\\{toasts_sub}"),
                        vname,
                        "Associação de protocolo/arquivo MSIX".into(),
                        true,
                    );
                }
            }
        }
    }

    // --- Phase 4: Path-Anchored Windows Integration Keys (Run, App Paths, SharedDLLs, Services, Firewall, AppCompat, MUICache, Tasks) ---
    check_cancel()?;
    for (hive, label, flags, sw) in [
        (HKEY_CURRENT_USER, "HKCU", KEY_WOW64_64KEY, "Software"),
        (HKEY_LOCAL_MACHINE, "HKLM", KEY_WOW64_64KEY, "SOFTWARE"),
        (
            HKEY_LOCAL_MACHINE,
            "HKLM",
            KEY_WOW64_32KEY,
            "SOFTWARE\\WOW6432Node",
        ),
    ] {
        let root_hive = RegKey::predef(hive);
        // 4a. Startup Run / RunOnce / Policies\Explorer\Run
        for (rel_sub, display_sub) in [
            (
                "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                format!("{label}\\{sw}\\Microsoft\\Windows\\CurrentVersion\\Run"),
            ),
            (
                "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
                format!("{label}\\{sw}\\Microsoft\\Windows\\CurrentVersion\\RunOnce"),
            ),
            (
                "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
                format!("{label}\\{sw}\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run"),
            ),
        ] {
            if let Ok(k) = root_hive.open_subkey_with_flags(rel_sub, KEY_READ | flags) {
                for (vname, val) in k.enum_values().flatten() {
                    let segs = reg_value_segments(&val);
                    if segs.iter().any(|s| {
                        text_references_install_prefix(s, &install_prefixes, &other_prefixes)
                    }) {
                        col.push(
                            display_sub.clone(),
                            vname,
                            "Inicialização automática aponta para a pasta do programa".into(),
                            true,
                        );
                    } else if matches_filtered_terms(&vname, &filtered_raw_terms, &filtered_norm_terms)
                    {
                        col.push(
                            display_sub.clone(),
                            vname,
                            "Entrada de inicialização com nome relacionado".into(),
                            false,
                        );
                    }
                }
            }
        }

        // 4b. App Paths
        let ap_rel = "Software\\Microsoft\\Windows\\CurrentVersion\\App Paths";
        if let Ok(ap) = root_hive.open_subkey_with_flags(ap_rel, KEY_READ | flags) {
            for sub in ap.enum_keys().flatten() {
                let sub_low = sub.to_ascii_lowercase();
                let Ok(k) = ap.open_subkey_with_flags(&sub, KEY_READ | flags) else {
                    continue;
                };
                let by_path = ["", "Path"]
                    .iter()
                    .filter_map(|v| read_reg_string(&k, v))
                    .any(|s| {
                        text_references_install_prefix(&s, &install_prefixes, &other_prefixes)
                    });
                let by_exe = exe_names.contains(&sub_low);
                if by_path || by_exe {
                    col.push(
                        format!("{label}\\{sw}\\Microsoft\\Windows\\CurrentVersion\\App Paths\\{sub}"),
                        String::new(),
                        if by_path {
                            "App Paths aponta para o executável do programa".into()
                        } else {
                            "App Paths corresponde ao executável do programa".into()
                        },
                        true,
                    );
                }
            }
        }

        // 4c. SharedDLLs (HKLM only)
        if hive == HKEY_LOCAL_MACHINE && !install_prefixes.is_empty() {
            let sdll_rel = "Software\\Microsoft\\Windows\\CurrentVersion\\SharedDLLs";
            if let Ok(k) = root_hive.open_subkey_with_flags(sdll_rel, KEY_READ | flags) {
                for (vname, _) in k.enum_values().flatten() {
                    if text_references_install_prefix(&vname, &install_prefixes, &other_prefixes) {
                        col.push(
                            format!("{label}\\{sw}\\Microsoft\\Windows\\CurrentVersion\\SharedDLLs"),
                            vname,
                            "DLL compartilhada registrada na pasta do programa".into(),
                            true,
                        );
                    }
                }
            }
        }

        // 4d. RegisteredApplications
        if let Ok(k) = root_hive.open_subkey_with_flags("Software\\RegisteredApplications", KEY_READ | flags) {
            for (vname, val) in k.enum_values().flatten() {
                let segs = reg_value_segments(&val);
                let exact = exact_app_norms.contains(&normalized(&vname));
                if exact
                    || matches_filtered_terms(&vname, &filtered_raw_terms, &filtered_norm_terms)
                    || segs
                        .iter()
                        .any(|s| matches_filtered_terms(s, &filtered_raw_terms, &filtered_norm_terms))
                {
                    col.push(
                        format!("{label}\\{sw}\\RegisteredApplications"),
                        vname,
                        "Aplicativo registrado para associações padrão".into(),
                        exact,
                    );
                }
            }
        }
    }

    // 4e. AppCompatFlags & MUICache (path-anchored -> 100% Confirmed)
    if !install_prefixes.is_empty() {
        for (hive, label, sub, reason) in [
            (
                HKEY_CURRENT_USER,
                "HKCU",
                "Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers",
                "Configuração de compatibilidade para executável do programa",
            ),
            (
                HKEY_LOCAL_MACHINE,
                "HKLM",
                "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers",
                "Configuração de compatibilidade (máquina) para o programa",
            ),
            (
                HKEY_CURRENT_USER,
                "HKCU",
                "Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store",
                "Histórico do Assistente de Compatibilidade para o programa",
            ),
            (
                HKEY_CURRENT_USER,
                "HKCU",
                "Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Persisted",
                "Registro persistente de compatibilidade do programa",
            ),
            (
                HKEY_CURRENT_USER,
                "HKCU",
                "Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache",
                "Cache de rótulo do Shell (MuiCache) apontando para o programa",
            ),
        ] {
            if let Ok(k) = RegKey::predef(hive).open_subkey_with_flags(sub, KEY_READ) {
                for (vname, _) in k.enum_values().flatten() {
                    if text_references_install_prefix(&vname, &install_prefixes, &other_prefixes) {
                        col.push(format!("{label}\\{sub}"), vname, reason.into(), true);
                    }
                }
            }
        }
    }

    // 4f. Windows Services + Eventlog + Firewall Rules (HKLM\SYSTEM\CurrentControlSet\Services)
    check_cancel()?;
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    if let Ok(services) = hklm.open_subkey_with_flags(
        "SYSTEM\\CurrentControlSet\\Services",
        KEY_READ | KEY_WOW64_64KEY,
    ) {
        let mut confirmed_services: Vec<String> = Vec::new();
        for svc_name in services.enum_keys().flatten() {
            if cancel.load(Ordering::Relaxed) {
                return Err("Análise cancelada.".into());
            }
            let full = format!("HKLM\\SYSTEM\\CurrentControlSet\\Services\\{svc_name}");
            if is_protected_registry_path(&full) {
                continue;
            }
            let Ok(svc_key) = services.open_subkey_with_flags(&svc_name, KEY_READ | KEY_WOW64_64KEY)
            else {
                continue;
            };
            let image_path = read_reg_string(&svc_key, "ImagePath").unwrap_or_default();
            if text_references_install_prefix(&image_path, &install_prefixes, &other_prefixes) {
                col.push(
                    full,
                    String::new(),
                    "Serviço do Windows cujo ImagePath aponta para a pasta do programa".into(),
                    true,
                );
                confirmed_services.push(svc_name);
            } else if exact_app_norms.contains(&normalized(&svc_name)) {
                col.push(
                    full,
                    String::new(),
                    "Serviço do Windows com nome correspondente ao aplicativo".into(),
                    false,
                );
            }
        }
        for svc_name in confirmed_services {
            for log_kind in ["Application", "System"] {
                let ev_sub = format!("SYSTEM\\CurrentControlSet\\Services\\Eventlog\\{log_kind}\\{svc_name}");
                if hklm
                    .open_subkey_with_flags(&ev_sub, KEY_READ | KEY_WOW64_64KEY)
                    .is_ok()
                {
                    col.push(
                        format!("HKLM\\{ev_sub}"),
                        String::new(),
                        "Origem de eventos do serviço confirmado".into(),
                        true,
                    );
                }
            }
        }
    }
    if !install_prefixes.is_empty() {
        let fw_sub = "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules";
        if let Ok(fw) = hklm.open_subkey_with_flags(fw_sub, KEY_READ | KEY_WOW64_64KEY) {
            for (vname, val) in fw.enum_values().flatten() {
                let segs = reg_value_segments(&val);
                if segs.iter().any(|s| {
                    text_references_install_prefix(s, &install_prefixes, &other_prefixes)
                }) {
                    col.push(
                        format!("HKLM\\{fw_sub}"),
                        vname,
                        "Regra de Firewall do Windows apontando para o programa".into(),
                        true,
                    );
                }
            }
        }
    }

    // 4g. Scheduled Tasks (Schedule\TaskCache\Tree, depth <= 3)
    check_cancel()?;
    let task_tree_sub = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree";
    if let Ok(tree_root) = hklm.open_subkey_with_flags(task_tree_sub, KEY_READ | KEY_WOW64_64KEY) {
        let mut stack = vec![(String::new(), tree_root, 0usize)];
        while let Some((rel, key, depth)) = stack.pop() {
            if cancel.load(Ordering::Relaxed) {
                return Err("Análise cancelada.".into());
            }
            for sub in key.enum_keys().flatten() {
                if sub.eq_ignore_ascii_case("Microsoft") && depth == 0 {
                    continue;
                }
                let next_rel = if rel.is_empty() {
                    sub.clone()
                } else {
                    format!("{rel}\\{sub}")
                };
                let full_path = format!("HKLM\\{task_tree_sub}\\{next_rel}");
                let sub_norm = normalized(&sub);
                let matched_exact = exact_app_norms.contains(&sub_norm);
                let matched_term =
                    matches_filtered_terms(&sub, &filtered_raw_terms, &filtered_norm_terms);
                if matched_exact || matched_term {
                    let task_id = key
                        .open_subkey_with_flags(&sub, KEY_READ | KEY_WOW64_64KEY)
                        .ok()
                        .and_then(|k| read_reg_string(&k, "Id"));
                    col.push(
                        full_path,
                        String::new(),
                        "Tarefa agendada relacionada ao programa".into(),
                        matched_exact,
                    );
                    if let Some(id) = task_id {
                        let task_path = format!(
                            "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tasks\\{id}"
                        );
                        if hklm
                            .open_subkey_with_flags(&task_path, KEY_READ | KEY_WOW64_64KEY)
                            .is_ok()
                        {
                            col.push(
                                format!("HKLM\\{task_path}"),
                                String::new(),
                                "Definição da tarefa agendada vinculada".into(),
                                matched_exact,
                            );
                        }
                    }
                } else if depth < 2
                    && let Ok(child_key) =
                        key.open_subkey_with_flags(&sub, KEY_READ | KEY_WOW64_64KEY)
                {
                    stack.push((next_rel, child_key, depth + 1));
                }
            }
        }
    }

    // --- Phase 5: Deterministic COM / Classes Graph Walk (Confirmed) ---
    check_cancel()?;
    let mut confirmed_prog_ids: Vec<String> = Vec::new();
    if !install_prefixes.is_empty() {
        let mut confirmed_appids: Vec<(winreg::HKEY, &str, &str, String)> = Vec::new();
        let mut confirmed_typelibs: Vec<(winreg::HKEY, &str, &str, String)> = Vec::new();
        for (hive, label, classes_root) in [
            (HKEY_CURRENT_USER, "HKCU", "Software\\Classes"),
            (HKEY_LOCAL_MACHINE, "HKLM", "SOFTWARE\\Classes"),
            (HKEY_LOCAL_MACHINE, "HKLM", "SOFTWARE\\Classes\\WOW6432Node"),
        ] {
            let clsid_path = format!("{classes_root}\\CLSID");
            let Ok(clsid_root) = RegKey::predef(hive)
                .open_subkey_with_flags(&clsid_path, KEY_READ | KEY_WOW64_64KEY)
            else {
                continue;
            };
            for clsid in clsid_root.enum_keys().flatten() {
                if cancel.load(Ordering::Relaxed) {
                    return Err("Análise cancelada.".into());
                }
                if !clsid.starts_with('{') {
                    continue;
                }
                let Ok(ck) = clsid_root.open_subkey_with_flags(&clsid, KEY_READ | KEY_WOW64_64KEY)
                else {
                    continue;
                };
                let mut matched_server = None;
                for server_sub in [
                    "InprocServer32",
                    "LocalServer32",
                    "DefaultIcon",
                    "ToolboxBitmap32",
                ] {
                    if let Ok(sk) = ck.open_subkey_with_flags(server_sub, KEY_READ | KEY_WOW64_64KEY)
                        && let Some(val) = read_reg_string(&sk, "")
                        && text_references_install_prefix(&val, &install_prefixes, &other_prefixes)
                    {
                        matched_server = Some(server_sub);
                        break;
                    }
                }
                if let Some(server_sub) = matched_server {
                    col.push(
                        format!("{label}\\{clsid_path}\\{clsid}"),
                        String::new(),
                        format!("Servidor COM ({server_sub}) aponta para a pasta do programa"),
                        true,
                    );
                    if let Some(appid) = read_reg_string(&ck, "AppID")
                        && appid.starts_with('{')
                    {
                        confirmed_appids.push((hive, label, classes_root, appid));
                    }
                    if let Ok(tl) = ck.open_subkey_with_flags("TypeLib", KEY_READ | KEY_WOW64_64KEY)
                        && let Some(tl_id) = read_reg_string(&tl, "")
                        && tl_id.starts_with('{')
                    {
                        confirmed_typelibs.push((hive, label, classes_root, tl_id));
                    }
                    for pid_sub in ["ProgID", "VersionIndependentProgID"] {
                        if let Ok(pk) =
                            ck.open_subkey_with_flags(pid_sub, KEY_READ | KEY_WOW64_64KEY)
                            && let Some(prog_id) = read_reg_string(&pk, "")
                        {
                            let trimmed = prog_id.trim();
                            if !trimmed.is_empty() && !trimmed.contains('\\') {
                                if RegKey::predef(hive)
                                    .open_subkey_with_flags(
                                        format!("{classes_root}\\{trimmed}"),
                                        KEY_READ | KEY_WOW64_64KEY,
                                    )
                                    .is_ok()
                                {
                                    col.push(
                                        format!("{label}\\{classes_root}\\{trimmed}"),
                                        String::new(),
                                        format!("ProgID vinculado ao servidor COM {clsid}"),
                                        true,
                                    );
                                }
                                if !confirmed_prog_ids
                                    .iter()
                                    .any(|p| p.eq_ignore_ascii_case(trimmed))
                                {
                                    confirmed_prog_ids.push(trimmed.to_owned());
                                }
                            }
                        }
                    }
                }
            }
        }
        for (hive, label, classes_root, appid) in confirmed_appids {
            let sub = format!("{classes_root}\\AppID\\{appid}");
            if RegKey::predef(hive)
                .open_subkey_with_flags(&sub, KEY_READ | KEY_WOW64_64KEY)
                .is_ok()
            {
                col.push(
                    format!("{label}\\{sub}"),
                    String::new(),
                    "AppID vinculado a servidor COM confirmado".into(),
                    true,
                );
            }
        }
        for (hive, label, classes_root, tl_id) in confirmed_typelibs {
            let sub = format!("{classes_root}\\TypeLib\\{tl_id}");
            if RegKey::predef(hive)
                .open_subkey_with_flags(&sub, KEY_READ | KEY_WOW64_64KEY)
                .is_ok()
            {
                col.push(
                    format!("{label}\\{sub}"),
                    String::new(),
                    "TypeLib vinculada a servidor COM confirmado".into(),
                    true,
                );
            }
        }
    }

    // 5b. Classes\Applications\<exe> and Explorer\FileExts for confirmed exe / ProgIDs
    for (hive, label, classes_root) in [
        (HKEY_CURRENT_USER, "HKCU", "Software\\Classes"),
        (HKEY_LOCAL_MACHINE, "HKLM", "SOFTWARE\\Classes"),
    ] {
        for exe in &exe_names {
            let sub = format!("{classes_root}\\Applications\\{exe}");
            if let Ok(app_key) = RegKey::predef(hive)
                .open_subkey_with_flags(&sub, KEY_READ | KEY_WOW64_64KEY)
            {
                let cmd_matches = app_key
                    .open_subkey_with_flags("shell\\open\\command", KEY_READ | KEY_WOW64_64KEY)
                    .ok()
                    .and_then(|k| read_reg_string(&k, ""))
                    .is_some_and(|cmd| {
                        text_references_install_prefix(&cmd, &install_prefixes, &other_prefixes)
                    });
                col.push(
                    format!("{label}\\{sub}"),
                    String::new(),
                    if cmd_matches {
                        "Associação Applications\\exe aponta para a pasta do programa".into()
                    } else {
                        "Associação Applications corresponde ao executável do programa".into()
                    },
                    cmd_matches || install_prefixes.is_empty(),
                );
            }
        }
    }

    if !confirmed_prog_ids.is_empty() || !exe_names.is_empty() {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let exts_sub = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts";
        if let Ok(exts) = hkcu.open_subkey_with_flags(exts_sub, KEY_READ) {
            for ext in exts.enum_keys().flatten() {
                if !ext.starts_with('.') {
                    continue;
                }
                if !confirmed_prog_ids.is_empty()
                    && let Ok(owp) =
                        exts.open_subkey_with_flags(format!("{ext}\\OpenWithProgids"), KEY_READ)
                {
                    for (vname, _) in owp.enum_values().flatten() {
                        if confirmed_prog_ids
                            .iter()
                            .any(|pid| pid.eq_ignore_ascii_case(&vname))
                        {
                            col.push(
                                format!("HKCU\\{exts_sub}\\{ext}\\OpenWithProgids"),
                                vname,
                                "Extensão associada a ProgID confirmado do programa".into(),
                                true,
                            );
                        }
                    }
                }
                if !exe_names.is_empty()
                    && let Ok(owl) =
                        exts.open_subkey_with_flags(format!("{ext}\\OpenWithList"), KEY_READ)
                {
                    for (vname, val) in owl.enum_values().flatten() {
                        let segs = reg_value_segments(&val);
                        if segs
                            .iter()
                            .any(|s| exe_names.contains(&s.trim().to_ascii_lowercase()))
                        {
                            col.push(
                                format!("HKCU\\{exts_sub}\\{ext}\\OpenWithList"),
                                vname,
                                "Menu \"Abrir com\" referencia executável do programa".into(),
                                true,
                            );
                        }
                    }
                }
            }
        }
    }

    // --- Phase 6: Structured HKCU\Software & HKLM\SOFTWARE (64 & 32) Walk ---
    check_cancel()?;
    let scan_software_tree = |hive: winreg::HKEY,
                              hive_label: &str,
                              base_sub: &str,
                              display_base: &str,
                              flags: u32,
                              max_depth: usize,
                              skip_top: &[&str],
                              col: &mut RegistryCollector|
     -> Result<(), String> {
        let root_hive = RegKey::predef(hive);
        let mut pending: Vec<(String, String, usize, bool)> =
            vec![(base_sub.to_owned(), display_base.to_owned(), 0, false)];
        while let Some((sub_path, disp_path, depth, under_publisher)) = pending.pop() {
            if cancel.load(Ordering::Relaxed) {
                return Err("Análise cancelada.".into());
            }
            let Ok(key) = root_hive.open_subkey_with_flags(&sub_path, KEY_READ | flags) else {
                col.denied += 1;
                continue;
            };
            let full_path = format!("{hive_label}\\{disp_path}");
            if is_protected_registry_path(&full_path) {
                continue;
            }
            let seg_name = disp_path.rsplit('\\').next().unwrap_or("");
            let seg_norm = normalized(seg_name);

            // Check key-level ownership (skip root Software itself at depth 0).
            if depth > 0 {
                let is_exact_app = exact_app_norms.contains(&seg_norm);
                let is_msi_guid = msi_raw
                    .as_deref()
                    .is_some_and(|g| seg_name.eq_ignore_ascii_case(g));
                if is_msi_guid {
                    col.push(
                        full_path,
                        String::new(),
                        "Chave corresponde ao GUID MSI do programa".into(),
                        true,
                    );
                    continue;
                }
                if is_exact_app && (depth == 1 || (depth == 2 && under_publisher)) {
                    col.push(
                        full_path,
                        String::new(),
                        if under_publisher {
                            "Chave do fabricante e aplicativo no Registro".into()
                        } else {
                            "Chave principal do aplicativo no Registro".into()
                        },
                        true,
                    );
                    // Stop recursing into children of an already-confirmed owning root key
                    // (matching Revo's tree model and preventing hundreds of redundant child rows).
                    continue;
                }
                if matches_filtered_terms(seg_name, &filtered_raw_terms, &filtered_norm_terms)
                    && !other_app_norms.contains(&seg_norm)
                {
                    col.push(
                        full_path,
                        String::new(),
                        "Nome da chave corresponde ao aplicativo".into(),
                        false,
                    );
                    continue;
                }
            }

            // Inspect values inside container/non-matching keys.
            if depth > 0 {
                for (name, value) in key.enum_values().flatten() {
                    let segs = reg_value_segments(&value);
                    let path_anchor = text_references_install_prefix(
                        &name,
                        &install_prefixes,
                        &other_prefixes,
                    ) || segs.iter().any(|s| {
                        text_references_install_prefix(s, &install_prefixes, &other_prefixes)
                    });
                    if path_anchor {
                        col.push(
                            full_path.clone(),
                            name,
                            "Valor aponta para o caminho de instalação do programa".into(),
                            true,
                        );
                    } else if matches_filtered_terms(
                        &name,
                        &filtered_raw_terms,
                        &filtered_norm_terms,
                    ) || segs.iter().any(|s| {
                        matches_filtered_terms(s, &filtered_raw_terms, &filtered_norm_terms)
                    }) {
                        col.push(
                            full_path.clone(),
                            name,
                            "Nome ou texto do valor corresponde ao aplicativo".into(),
                            false,
                        );
                    }
                }
            }

            if depth >= max_depth {
                col.depth_limited += 1;
                continue;
            }
            for sub in key.enum_keys().flatten() {
                if depth == 0 && skip_top.iter().any(|s| sub.eq_ignore_ascii_case(s)) {
                    continue;
                }
                let next_pub = depth == 0 && pub_norms.contains(&normalized(&sub));
                pending.push((
                    format!("{sub_path}\\{sub}"),
                    format!("{disp_path}\\{sub}"),
                    depth + 1,
                    next_pub,
                ));
            }
        }
        Ok(())
    };

    let (res_cu, res_lm64, res_lm32) = std::thread::scope(|scope| {
        let scan_ref = &scan_software_tree;
        let h_cu = scope.spawn(|| {
            let mut local = RegistryCollector::new();
            scan_ref(
                HKEY_CURRENT_USER,
                "HKCU",
                "Software",
                "Software",
                KEY_WOW64_64KEY,
                MAX_REGISTRY_DEPTH,
                &["Classes"],
                &mut local,
            )
            .map(|()| local)
        });
        let h_lm64 = scope.spawn(|| {
            let mut local = RegistryCollector::new();
            scan_ref(
                HKEY_LOCAL_MACHINE,
                "HKLM",
                "SOFTWARE",
                "SOFTWARE",
                KEY_WOW64_64KEY,
                4,
                &[
                    "Classes",
                    "Microsoft",
                    "WOW6432Node",
                    "Policies",
                    "Clients",
                    "RegisteredApplications",
                    "ODBC",
                ],
                &mut local,
            )
            .map(|()| local)
        });
        let h_lm32 = scope.spawn(|| {
            let mut local = RegistryCollector::new();
            scan_ref(
                HKEY_LOCAL_MACHINE,
                "HKLM",
                "SOFTWARE",
                "SOFTWARE\\WOW6432Node",
                KEY_WOW64_32KEY,
                4,
                &[
                    "Classes",
                    "Microsoft",
                    "Policies",
                    "Clients",
                    "RegisteredApplications",
                    "ODBC",
                ],
                &mut local,
            )
            .map(|()| local)
        });
        (
            h_cu.join().unwrap_or_else(|_| Ok(RegistryCollector::new())),
            h_lm64.join().unwrap_or_else(|_| Ok(RegistryCollector::new())),
            h_lm32.join().unwrap_or_else(|_| Ok(RegistryCollector::new())),
        )
    });
    col.merge(res_cu?);
    col.merge(res_lm64?);
    col.merge(res_lm32?);

    // --- Phase 7: Before/After Registry Diff & Ordering ---
    let baseline_keys: HashSet<(String, String)> = baseline
        .map(|b| {
            b.registry
                .iter()
                .map(|r| (r.path.to_lowercase(), r.value_name.to_lowercase()))
                .collect()
        })
        .unwrap_or_default();
    let has_baseline = baseline.is_some();
    for entry in &mut col.entries {
        let k = (entry.path.to_lowercase(), entry.value_name.to_lowercase());
        entry.state = if !has_baseline {
            "Inventariado".into()
        } else if baseline_keys.contains(&k) {
            "Permaneceu".into()
        } else {
            "Encontrado depois".into()
        };
    }

    col.entries.sort_by(|a, b| {
        b.confirmed
            .cmp(&a.confirmed)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.value_name.cmp(&b.value_name))
    });

    if col.denied > 0 {
        issues.push(format!(
            "Registro: {} chaves sem acesso. Não houve tentativa de elevar permissões.",
            col.denied
        ));
    }
    if col.depth_limited > 0 {
        issues.push(format!(
            "Registro: {} ramificações atingiram o limite de profundidade.",
            col.depth_limited
        ));
    }
    Ok(col.entries)
}

/// Term-only read-only Registry scan used by Name Search (without a program baseline).
pub fn scan_registry(
    terms: &[String],
    cancel: &AtomicBool,
    issues: &mut Vec<String>,
) -> Result<Vec<RegistryEntry>, String> {
    let filtered_norm: Vec<String> = terms
        .iter()
        .map(|t| normalized(t))
        .filter(|n| n.len() >= 4 && !is_generic_registry_term(n))
        .collect();
    let filtered_raw: Vec<String> = terms
        .iter()
        .map(|t| t.trim().to_owned())
        .filter(|t| {
            let n = normalized(t);
            n.len() >= 4 && !is_generic_registry_term(&n)
        })
        .collect();
    if filtered_norm.is_empty() {
        return Ok(Vec::new());
    }
    if cancel.load(Ordering::Relaxed) {
        return Err("Análise cancelada.".into());
    }

    let mut col = RegistryCollector::new();
    for (hive, label, base_sub, disp_base, flags, max_depth, skip_top) in [
        (
            HKEY_CURRENT_USER,
            "HKCU",
            "Software",
            "Software",
            KEY_WOW64_64KEY,
            MAX_REGISTRY_DEPTH,
            &["Classes"][..],
        ),
        (
            HKEY_LOCAL_MACHINE,
            "HKLM",
            "SOFTWARE",
            "SOFTWARE",
            KEY_WOW64_64KEY,
            4,
            &[
                "Classes",
                "Microsoft",
                "WOW6432Node",
                "Policies",
                "Clients",
                "RegisteredApplications",
                "ODBC",
            ][..],
        ),
        (
            HKEY_LOCAL_MACHINE,
            "HKLM",
            "SOFTWARE",
            "SOFTWARE\\WOW6432Node",
            KEY_WOW64_32KEY,
            4,
            &[
                "Classes",
                "Microsoft",
                "Policies",
                "Clients",
                "RegisteredApplications",
                "ODBC",
            ][..],
        ),
    ] {
        let root_hive = RegKey::predef(hive);
        let mut pending = vec![(base_sub.to_owned(), disp_base.to_owned(), 0usize)];
        while let Some((path, disp, depth)) = pending.pop() {
            if cancel.load(Ordering::Relaxed) {
                return Err("Análise cancelada.".into());
            }
            let Ok(key) = root_hive.open_subkey_with_flags(&path, KEY_READ | flags) else {
                col.denied += 1;
                continue;
            };
            let full_path = format!("{label}\\{disp}");
            if is_protected_registry_path(&full_path) {
                continue;
            }
            let seg = disp.rsplit('\\').next().unwrap_or("");
            if depth > 0 && matches_filtered_terms(seg, &filtered_raw, &filtered_norm) {
                let exact = depth == 1 && filtered_norm.contains(&normalized(seg));
                col.push(
                    full_path,
                    String::new(),
                    if exact {
                        "Chave principal corresponde exatamente ao termo buscado".into()
                    } else {
                        "Nome da chave corresponde ao termo buscado".into()
                    },
                    exact,
                );
                continue;
            }
            if depth > 0 {
                for (name, value) in key.enum_values().flatten() {
                    let segs = reg_value_segments(&value);
                    let matched = matches_filtered_terms(&name, &filtered_raw, &filtered_norm)
                        || segs
                            .iter()
                            .any(|s| matches_filtered_terms(s, &filtered_raw, &filtered_norm));
                    if matched {
                        col.push(
                            full_path.clone(),
                            name,
                            "Nome ou texto do valor corresponde ao termo buscado".into(),
                            false,
                        );
                    }
                }
            }
            if depth >= max_depth {
                col.depth_limited += 1;
                continue;
            }
            for sub in key.enum_keys().flatten() {
                if depth == 0 && skip_top.iter().any(|s| sub.eq_ignore_ascii_case(s)) {
                    continue;
                }
                pending.push((format!("{path}\\{sub}"), format!("{disp}\\{sub}"), depth + 1));
            }
        }
    }

    col.entries.sort_by(|a, b| {
        b.confirmed
            .cmp(&a.confirmed)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.value_name.cmp(&b.value_name))
    });
    if col.denied > 0 {
        issues.push(format!(
            "Registro: {} chaves sem acesso. Não houve tentativa de elevar permissões.",
            col.denied
        ));
    }
    if col.depth_limited > 0 {
        issues.push(format!(
            "Registro: {} ramificações atingiram o limite de profundidade.",
            col.depth_limited
        ));
    }
    Ok(col.entries)
}

fn expand_reg_hive_prefix(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("HKCU\\") {
        format!("HKEY_CURRENT_USER\\{rest}")
    } else if let Some(rest) = path.strip_prefix("HKLM\\") {
        format!("HKEY_LOCAL_MACHINE\\{rest}")
    } else if let Some(rest) = path.strip_prefix("HKCR\\") {
        format!("HKEY_CLASSES_ROOT\\{rest}")
    } else {
        path.to_owned()
    }
}

/// Generates a safe, reviewable `.reg`-style inspection report (keys are commented by default
/// so double-clicking cannot accidentally alter the Windows Registry).
///
/// Key and value names may legally contain line breaks: they are flattened so a crafted name can
/// never escape its comment and become an active `.reg` instruction.
pub fn format_registry_export(entries: &[RegistryEntry], title: &str) -> String {
    let one_line = |s: &str| s.replace(|c: char| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'), " ");
    let title = one_line(title);
    let mut out = String::new();
    out.push_str("Windows Registry Editor Version 5.00\r\n\r\n");
    out.push_str(&format!(
        "; Relatorio de referencias no Registro gerado pelo Rastro — {title}\r\n"
    ));
    out.push_str(&format!("; Gerado em: {}\r\n", format_date(now())));
    out.push_str("; AVISO DE SEGURANCA: linhas comentadas com ';' apenas para revisao no regedit.\r\n");
    out.push_str("; O Rastro nunca altera nem exclui chaves do Registro automaticamente.\r\n\r\n");
    for entry in entries {
        let reg_path = expand_reg_hive_prefix(&one_line(&entry.path));
        let level = if entry.confirmed { "Confirmada" } else { "Revisar" };
        let state_tag = if entry.state.is_empty() {
            String::new()
        } else {
            format!(" | {}", one_line(&entry.state))
        };
        out.push_str(&format!("; [{reg_path}]\r\n"));
        if !entry.value_name.is_empty() {
            out.push_str(&format!(
                ";   [{level}{state_tag}] Valor: \"{}\" — {}\r\n",
                one_line(&entry.value_name),
                one_line(&entry.reason)
            ));
        } else {
            out.push_str(&format!(
                ";   [{level}{state_tag}] Motivo: {}\r\n",
                one_line(&entry.reason)
            ));
        }
    }
    out
}

/// Encodes the report as UTF-16LE with BOM, the encoding `regedit` and Notepad expect for `.reg` v5.
pub fn registry_export_bytes(text: &str) -> Vec<u8> {
    std::iter::once(0xFEFFu16)
        .chain(text.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// Writes through a temporary file so a crash or full disk never leaves a truncated document.
pub fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(format!(".{}-{seq}.tmp", std::process::id()));
    let tmp = path.with_file_name(name);
    if let Err(err) = fs::write(&tmp, data) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn format_age(ts: u64) -> String {
    if ts == 0 {
        return "data desconhecida".into();
    }
    let current = now();
    if current <= ts {
        return "agora".into();
    }
    let diff = current - ts;
    let days = diff / 86_400;
    if days == 0 {
        let hours = diff / 3_600;
        if hours == 0 {
            "há poucos minutos".into()
        } else if hours == 1 {
            "há 1 hora".into()
        } else {
            format!("há {hours} horas")
        }
    } else if days == 1 {
        "ontem".into()
    } else if days < 30 {
        format!("há {days} dias")
    } else if days < 365 {
        let months = days / 30;
        if months == 1 {
            "há 1 mês".into()
        } else {
            format!("há {months} meses")
        }
    } else {
        let years = days / 365;
        if years == 1 {
            "há 1 ano".into()
        } else {
            format!("há {years} anos")
        }
    }
}

fn unix_to_local_systemtime(ts: u64) -> Option<(u16, u16, u16, u16, u16)> {
    use windows::Win32::{
        Foundation::{FILETIME, SYSTEMTIME},
        System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime},
    };
    const WINDOWS_EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
    let ft_ticks = ts.checked_mul(10_000_000)?.checked_add(WINDOWS_EPOCH_DIFF_100NS)?;
    let ft = FILETIME {
        dwLowDateTime: (ft_ticks & 0xFFFF_FFFF) as u32,
        dwHighDateTime: (ft_ticks >> 32) as u32,
    };
    let mut utc = SYSTEMTIME::default();
    let mut local = SYSTEMTIME::default();
    unsafe {
        FileTimeToSystemTime(&ft, &mut utc).ok()?;
        SystemTimeToTzSpecificLocalTime(None, &utc, &mut local).ok()?;
    }
    Some((local.wDay, local.wMonth, local.wYear, local.wHour, local.wMinute))
}

fn format_date_utc(ts: u64) -> String {
    let secs_in_day = 86_400u64;
    let z = (ts / secs_in_day) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    let rem = ts % secs_in_day;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    format!("{d:02}/{m:02}/{y:04} {hh:02}:{mm:02} UTC")
}

/// Formats a Unix timestamp in Windows local timezone (with historical DST support).
pub fn format_date(ts: u64) -> String {
    if ts == 0 {
        return "—".into();
    }
    if let Some((d, m, y, hh, mm)) = unix_to_local_systemtime(ts) {
        format!("{d:02}/{m:02}/{y:04} {hh:02}:{mm:02}")
    } else {
        format_date_utc(ts)
    }
}

/// Splits a Windows `UninstallString` into `(executable_or_uri, arguments)` safely
/// without invoking `cmd.exe` (preventing shell command injection).
pub fn parse_uninstall_command(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(after_quote) = trimmed.strip_prefix('"') {
        let end = after_quote.find('"')?;
        let exe = after_quote[..end].trim();
        let args = after_quote[end + 1..].trim();
        if exe.is_empty() {
            return None;
        }
        return Some((exe.to_owned(), args.to_owned()));
    }
    // URI schemes such as `steam://uninstall/3393110`
    if trimmed.contains("://") && !trimmed.starts_with("http://") && !trimmed.starts_with("https://")
    {
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let uri = parts.next()?.trim();
        let args = parts.next().unwrap_or("").trim();
        return Some((uri.to_owned(), args.to_owned()));
    }
    // Unquoted path (handles spaces, as in `C:\Program Files\...`)
    if let Some(end) = executable_end(trimmed, &[".exe", ".msi", ".bat", ".cmd"]) {
        let exe = trimmed[..end].trim();
        if !exe.is_empty() {
            return Some((exe.to_owned(), trimmed[end..].trim().to_owned()));
        }
    }
    // Fallback: first whitespace-delimited token
    let mut parts = trimmed.splitn(2, char::is_whitespace);
    let exe = parts.next()?.trim();
    let args = parts.next().unwrap_or("").trim();
    if exe.is_empty() {
        None
    } else {
        Some((exe.to_owned(), args.to_owned()))
    }
}

/// Absolute path of a tool that ships with Windows. Launching these by bare name would let a file
/// with the same name placed next to Rastro (for example in Downloads) run in their place.
pub fn system_tool(name: &str) -> PathBuf {
    let windows = env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    if name.eq_ignore_ascii_case("explorer.exe") {
        windows.join(name)
    } else {
        windows.join("System32").join(name)
    }
}

/// Resolves what will actually be executed: Windows tools by absolute path, everything else only
/// when it is a URI or an absolute path.
fn resolve_uninstaller(exe: &str) -> Result<String, String> {
    if exe.contains("://") {
        return Ok(exe.to_owned());
    }
    let path = Path::new(exe);
    if path.is_absolute() {
        return if confirmed_missing(path) {
            Err("O desinstalador registrado não existe mais no disco. Use \"Apps do Windows\".".into())
        } else {
            Ok(exe.to_owned())
        };
    }
    let name = exe.to_ascii_lowercase();
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    if matches!(name, "msiexec" | "rundll32" | "cmd") {
        return Ok(system_tool(&format!("{name}.exe"))
            .to_string_lossy()
            .into_owned());
    }
    Err("O comando de desinstalação registrado não informa o caminho completo. Use \"Apps do Windows\".".into())
}

/// The official uninstaller while it runs. Its handle is kept, not its number: Windows may give the
/// number of a finished process to another one.
pub struct UninstallerProcess(windows::Win32::Foundation::HANDLE);

impl UninstallerProcess {
    pub fn id(&self) -> u32 {
        unsafe { windows::Win32::System::Threading::GetProcessId(self.0) }
    }

    pub fn is_running(&self) -> bool {
        use windows::Win32::{Foundation::WAIT_TIMEOUT, System::Threading::WaitForSingleObject};
        unsafe { WaitForSingleObject(self.0, 0) == WAIT_TIMEOUT }
    }
}

impl Drop for UninstallerProcess {
    fn drop(&mut self) {
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

/// Launches the official interactive uninstaller registered by the program via `ShellExecuteExW`
/// using the standard `"open"` verb (never silent uninstall, never forced silent elevation). Returns
/// the process, when Windows gives one, to follow it.
pub fn launch_uninstaller_process(program: &Program) -> Result<Option<UninstallerProcess>, String> {
    use windows::{
        Win32::UI::{
            Shell::{SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW},
            WindowsAndMessaging::SW_SHOWNORMAL,
        },
        core::{HSTRING, PCWSTR, w},
    };
    let (exe, args) = parse_uninstall_command(&program.uninstall_string).ok_or_else(|| {
        "Este programa não expõe um comando de desinstalação direto. Use \"Apps do Windows\"."
            .to_owned()
    })?;
    let exe = resolve_uninstaller(&exe)?;
    let folder = Path::new(&exe)
        .parent()
        .filter(|p| p.is_absolute())
        .map(|p| HSTRING::from(p.as_os_str()));
    let exe = HSTRING::from(exe);
    let params = (!args.is_empty()).then(|| HSTRING::from(args));
    // Shell extensions may need COM on the calling thread.
    let _com = ComApartment::enter();
    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        // `NOASYNC`: the command line may end right after, before the shell is done launching.
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: w!("open"),
        lpFile: PCWSTR(exe.as_ptr()),
        lpParameters: params
            .as_ref()
            .map_or(PCWSTR::null(), |p| PCWSTR(p.as_ptr())),
        lpDirectory: folder
            .as_ref()
            .map_or(PCWSTR::null(), |f| PCWSTR(f.as_ptr())),
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };
    if let Err(err) = unsafe { ShellExecuteExW(&mut sei) } {
        return Err(format!(
            "Não foi possível abrir o desinstalador oficial ({err}). Tente pelo botão \"Apps do Windows\"."
        ));
    }
    Ok((!sei.hProcess.is_invalid() && !sei.hProcess.0.is_null()).then(|| UninstallerProcess(sei.hProcess)))
}

/// Launches the official interactive uninstaller registered by the program via `ShellExecuteExW`
/// using the standard `"open"` verb (never silent uninstall, never forced silent elevation).
pub fn launch_uninstaller(program: &Program) -> Result<(), String> {
    launch_uninstaller_process(program).map(drop)
}

/// Balanced COM apartment for the current thread. `RPC_E_CHANGED_MODE` means another apartment is
/// already active: COM is usable, but this guard must not uninitialize it.
pub struct ComApartment(bool);

impl ComApartment {
    pub fn enter() -> Self {
        use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx};
        Self(unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }.is_ok())
    }
}

impl Drop for ComApartment {
    fn drop(&mut self) {
        if self.0 {
            unsafe { windows::Win32::System::Com::CoUninitialize() };
        }
    }
}

/// "1.248.310".
pub fn thousands(value: usize) -> String {
    let digits = value.to_string();
    let mut out = String::new();
    for (idx, digit) in digits.chars().enumerate() {
        if idx > 0 && (digits.len() - idx).is_multiple_of(3) {
            out.push('.');
        }
        out.push(digit);
    }
    out
}

/// "1 pasta", "2.914 pastas".
pub fn count_of(count: usize, one: &str, many: &str) -> String {
    format!("{} {}", thousands(count), if count == 1 { one } else { many })
}

/// Formats byte counts using Windows Explorer / Steam binary multiples (1024-based)
/// so reported sizes match what the user sees in Windows Properties and Steam.
pub fn bytes(value: u64) -> String {
    let mut scaled = value as f64;
    let mut unit = "B";
    for next in ["KB", "MB", "GB", "TB"] {
        if scaled < if unit == "B" { 1024.0 } else { 999.5 } {
            break;
        }
        scaled /= 1024.0;
        unit = next;
    }
    if unit == "B" {
        return format!("{value} B");
    }
    let decimals = match scaled {
        v if v < 10.0 => 2,
        v if v < 100.0 => 1,
        _ => 0,
    };
    format!("{scaled:.decimals$} {unit}").replace('.', ",")
}

fn escape_md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace(['\r', '\n'], " ")
}

/// Maps a saved inventory path (`.json.gz` or legacy `.json`) to its paired Markdown report.
pub fn report_md_path(snapshot_path: &Path) -> PathBuf {
    if let Some(fname) = snapshot_path.file_name().and_then(|n| n.to_str()) {
        let lower = fname.to_ascii_lowercase();
        if lower.ends_with(".json.gz") {
            let stem = &fname[..fname.len() - ".json.gz".len()];
            return snapshot_path.with_file_name(format!("{stem}.md"));
        }
    }
    snapshot_path.with_extension("md")
}

/// Far above any real inventory. A damaged or forged file must not fill the memory when expanded.
const MAX_SNAPSHOT_BYTES: u64 = 512 * 1024 * 1024;

fn read_snapshot_json_bytes(path: &Path) -> Result<Vec<u8>, std::io::Error> {
    let raw = fs::read(path)?;
    if raw.starts_with(&[0x1f, 0x8b]) {
        gunzip(&raw, MAX_SNAPSHOT_BYTES)
    } else {
        Ok(raw)
    }
}

fn gunzip(raw: &[u8], limit: u64) -> Result<Vec<u8>, std::io::Error> {
    use std::io::Read;
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(raw)
        .take(limit + 1)
        .read_to_end(&mut out)?;
    if out.len() as u64 > limit {
        return Err(std::io::ErrorKind::FileTooLarge.into());
    }
    Ok(out)
}

fn is_snapshot_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| {
            let lower = name.to_ascii_lowercase();
            lower.ends_with(".json.gz") || lower.ends_with(".json")
        })
}

pub fn render_markdown_report(snapshot: &Snapshot) -> String {
    let mut md = format!(
        "# {} — {}\n\nData: {} · Arquivos candidatos: {} / {}. Referências no Registro: {}.\n\nNenhuma exclusão foi executada automaticamente. Correspondência não comprova propriedade ou segurança para apagar.\n\n| Arquivo | Tamanho | Estado | Evidência |\n|---|---:|---|---|\n",
        snapshot.program.name,
        snapshot.phase,
        format_date(snapshot.timestamp),
        snapshot.files.len(),
        bytes(snapshot.files.iter().map(|f| f.bytes).sum()),
        snapshot.registry.len()
    );
    for f in &snapshot.files {
        md.push_str(&format!(
            "| `{}` | {} | {} | {} |\n",
            escape_md_cell(&f.path),
            bytes(f.bytes),
            escape_md_cell(&f.state),
            escape_md_cell(&f.evidence)
        ));
    }
    md.push_str("\n## Referências no Registro\n\n");
    for r in &snapshot.registry {
        let tag = if r.confirmed { "Confirmada" } else { "Revisar" };
        let state = if r.state.is_empty() {
            String::new()
        } else {
            format!(" · {}", escape_md_cell(&r.state))
        };
        md.push_str(&format!(
            "- **[{tag}{state}]** `{}` → `{}`: {}\n",
            escape_md_cell(&r.path),
            escape_md_cell(&r.value_name),
            escape_md_cell(&r.reason)
        ));
    }
    md.push_str("\n## Limites\n\nBusca por âncoras determinísticas (caminho de instalação, GUID MSI, PackageFamilyName MSIX, grafo COM, Serviços, App Paths, SharedDLLs, Run/RunOnce, Firewall e AppCompat), correspondência por nome e inventário anterior; não há rastreamento em tempo real da instalação por driver de kernel. O Registro é examinado em modo estritamente somente leitura (HKCU e HKLM, sem elevar privilégios). Todas as exclusões solicitadas pelo usuário passam exclusivamente pela Lixeira do Windows.\n\n");
    for issue in &snapshot.issues {
        md.push_str(&format!("- {issue}\n"));
    }
    md
}

pub fn ensure_markdown_report(snapshot_path: &Path) -> Result<PathBuf, String> {
    let md_path = report_md_path(snapshot_path);
    if md_path.is_file() {
        return Ok(md_path);
    }
    let snapshot = load_snapshot(snapshot_path)?;
    write_atomic(&md_path, render_markdown_report(&snapshot).as_bytes())
        .map_err(|e| e.to_string())?;
    Ok(md_path)
}

pub fn save(snapshot: &Snapshot, folder: &Path) -> Result<PathBuf, String> {
    use std::io::Write;
    fs::create_dir_all(folder).map_err(|e| e.to_string())?;
    let mut name_slug = normalized(&snapshot.program.name);
    if name_slug.is_empty() {
        name_slug = "programa".into();
    }
    let stem = format!("{name_slug}-{}-{}", snapshot.phase, snapshot.timestamp);
    let json_gz = folder.join(format!("{stem}.json.gz"));
    let json = serde_json::to_vec(snapshot).map_err(|e| e.to_string())?;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&json).map_err(|e| e.to_string())?;
    let compressed = encoder.finish().map_err(|e| e.to_string())?;
    write_atomic(&json_gz, &compressed).map_err(|e| e.to_string())?;
    Ok(json_gz)
}

/// What the history list needs to know about a saved inventory. The file itself can have tens of
/// thousands of entries, so it is only loaded in full when the user opens it.
#[derive(Clone, Debug)]
pub struct InventorySummary {
    pub path: PathBuf,
    pub program: Program,
    pub phase: String,
    pub timestamp: u64,
    pub files: usize,
    pub bytes: u64,
}

impl InventorySummary {
    pub fn of(path: PathBuf, snapshot: &Snapshot) -> Self {
        Self {
            path,
            program: snapshot.program.clone(),
            phase: snapshot.phase.clone(),
            timestamp: snapshot.timestamp,
            files: snapshot.files.len(),
            bytes: snapshot.files.iter().map(|f| f.bytes).sum(),
        }
    }
}

pub fn history(folder: &Path) -> Vec<InventorySummary> {
    #[derive(Deserialize)]
    struct SizeOnly {
        bytes: u64,
    }
    #[derive(Deserialize)]
    struct Header {
        schema: u32,
        program: Program,
        phase: String,
        timestamp: u64,
        files: Vec<SizeOnly>,
    }

    let mut list = Vec::new();
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        let path = entry.path();
        if !is_snapshot_file(&path) {
            continue;
        }
        if let Ok(data) = read_snapshot_json_bytes(&path)
            && let Ok(header) = serde_json::from_slice::<Header>(&data)
            && header.schema == 2
        {
            list.push(InventorySummary {
                path,
                program: header.program,
                phase: header.phase,
                timestamp: header.timestamp,
                files: header.files.len(),
                bytes: header.files.iter().map(|f| f.bytes).sum(),
            });
        }
    }
    list.sort_by_key(|a| std::cmp::Reverse(a.timestamp));
    list
}

pub fn load_snapshot(path: &Path) -> Result<Snapshot, String> {
    let data = read_snapshot_json_bytes(path)
        .map_err(|e| format!("Não foi possível abrir o inventário: {e}"))?;
    serde_json::from_slice::<Snapshot>(&data)
        .ok()
        .filter(|s| s.schema == 2)
        .ok_or_else(|| "O inventário está danificado ou é de um formato não suportado.".into())
}

/// Temporary folder by its full name: `TEMP` may hold a short one, such as `RUNNER~1`, and the
/// cleanup refuses paths that resolve to another name.
#[cfg(test)]
pub fn test_dir() -> PathBuf {
    let dir = env::temp_dir().canonicalize().unwrap();
    PathBuf::from(clean_path_str(&dir.to_string_lossy()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_names_require_matching_launcher_and_project_executable() {
        let location = r"D:\SteamLibrary\common\Vale Norte";
        let paths = vec![
            PathBuf::from(format!(r"{location}\PioneerGame.exe")),
            PathBuf::from(format!(
                r"{location}\PioneerGame\Binaries\Win64\PioneerGame.exe"
            )),
        ];
        assert_eq!(infer_internal_names(location, &paths), vec!["PioneerGame"]);
        assert!(infer_internal_names(location, &paths[..1]).is_empty());
        let matcher = ScanMatcher::new(
            &Program::default(),
            Path::new(r"C:\nada"),
            &[],
            &[],
            &["PioneerGame".into()],
        );
        assert!(
            matcher
                .internal_name(r"c:\local\pioneergamebackup\slot.sav")
                .is_none()
        );
        assert!(
            matcher
                .internal_name(r"c:\local\pioneergame\slot.sav")
                .is_some()
        );
        let generic: Vec<_> = paths
            .iter()
            .map(|p| PathBuf::from(p.to_string_lossy().replace("PioneerGame", "Launcher")))
            .collect();
        assert!(infer_internal_names(location, &generic).is_empty());
        assert!(infer_internal_names("D:\\", &paths).is_empty());
    }

    #[test]
    fn old_baseline_recovers_alias_after_installation_is_gone() {
        let base = env::var_os("RASTRO_TEST_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(test_dir)
            .join(format!(
                "alias-{}",
                std::time::SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
        let local = base.join("Local");
        let slot = local.join("PioneerGame/Saved/SaveGames/slot.sav");
        fs::create_dir_all(slot.parent().unwrap()).unwrap();
        fs::write(&slot, b"save").unwrap();
        let location = base.join("Steam/Vale Norte");
        let program = Program {
            name: "VALE Norte fixture".into(),
            location: location.to_string_lossy().into_owned(),
            key: "alias-fixture".into(),
            ..Default::default()
        };
        let old_json = serde_json::json!({
            "schema": 2,
            "program": program,
            "phase": "Antes",
            "timestamp": 0,
            "terms": [],
            "direct_paths": [],
            "registry": [],
            "issues": [],
            "removed_files": 0,
            "registered": false,
            "examined": 2,
            "files": (["PioneerGame.exe", "PioneerGame/Binaries/Win64/PioneerGame.exe"].iter().map(|p| FileEntry {
                path: location.join(p).to_string_lossy().into_owned(),
                bytes: 1,
                modified: 0,
                state: String::new(),
                evidence: String::new(),
                other_programs: vec![]
            }).collect::<Vec<_>>())
        });
        let baseline: Snapshot = serde_json::from_value(old_json).unwrap();
        assert!(baseline.internal_names.is_empty());
        let result = scan_at_roots(
            ScanRequest {
                program: baseline.program.clone(),
                baseline: Some(baseline),
                terms: vec![],
                extra: vec![],
                include_registry: false,
                background: false,
                maps: Vec::new(),
                programs: None,
                exclude: base.join("exclude"),
            },
            Arc::new(AtomicBool::new(false)),
            |_| {},
            vec![local],
        )
        .unwrap();
        assert_eq!(result.internal_names, vec!["PioneerGame"]);
        assert_eq!(result.files.len(), 1);
        assert!(
            result.files[0]
                .evidence
                .contains("Nome interno PioneerGame")
        );
        let plan =
            crate::cleanup::prepare(slot.ancestors().nth(3).unwrap(), &result, &[]).unwrap();
        assert_eq!(plan.saves, 1);
        assert_eq!(plan.bytes, 4);
        let serialized = serde_json::to_vec(&result).unwrap();
        let restored: Snapshot = serde_json::from_slice(&serialized).unwrap();
        assert_eq!(restored.internal_names, result.internal_names);
        let other_root = base.join("OtherGame");
        fs::create_dir_all(other_root.join("PioneerGame")).unwrap();
        fs::write(other_root.join("PioneerGame.exe"), b"exe").unwrap();
        let other = Program {
            name: "Other game".into(),
            key: "other".into(),
            location: other_root.to_string_lossy().into_owned(),
            ..Default::default()
        };
        assert!(shares_internal_name(&other, "PioneerGame"));
        assert!(
            crate::cleanup::prepare(slot.ancestors().nth(3).unwrap(), &result, &[other])
                .unwrap_err()
                .contains("também é usado")
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn includes_redirected_documents_and_profile_fallback() {
        let roots = game_data_roots(
            Some(PathBuf::from(r"D:\OneDrive\Documentos")),
            Some(PathBuf::from(r"D:\Saved Games")),
            Some(PathBuf::from(r"C:\Users\Example")),
        );
        assert!(roots.contains(&PathBuf::from(r"D:\OneDrive\Documentos\My Games")));
        assert!(roots.contains(&PathBuf::from(r"C:\Users\Example\Documents\My Games")));
        assert!(roots.contains(&PathBuf::from(r"D:\Saved Games")));
        assert!(roots.iter().any(|r| inside(
            r"D:\OneDrive\Documentos\My Games\Rocket League\TAGame\SaveData\slot.sav",
            &r.to_string_lossy()
        )));
    }

    #[test]
    fn deduplicates_default_game_folders() {
        let roots = game_data_roots(
            Some(PathBuf::from(r"C:\Users\Example\Documents")),
            Some(PathBuf::from(r"C:\Users\Example\Saved Games")),
            Some(PathBuf::from(r"C:\Users\Example")),
        );
        assert_eq!(roots.len(), 2);
    }

    #[test]
    fn scans_game_data_without_extra_paths_and_reuses_old_baseline() {
        let base = env::var_os("RASTRO_TEST_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| test_dir().join("rastro-tests"));
        let unique = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let run_dir = base.join(unique.to_string());
        let documents = run_dir.join("OneDrive").join("Documentos");
        let game = documents
            .join("My Games")
            .join("Rocket League")
            .join("TAGame");
        fs::create_dir_all(game.join("SaveData")).unwrap();
        fs::create_dir_all(game.join("Demos")).unwrap();
        fs::write(game.join("SaveData/account.bin"), b"save").unwrap();
        fs::write(game.join("Demos/match.replay"), b"replay").unwrap();
        let baseline = Snapshot {
            schema: 2,
            program: Program {
                name: "Rocket League".into(),
                key: "fixture-rocket".into(),
                ..Default::default()
            },
            phase: "Antes".into(),
            timestamp: 0,
            terms: vec![],
            internal_names: vec![],
            direct_paths: vec![],
            files: vec![],
            registry: vec![],
            issues: vec![],
            removed_files: 0,
            registered: false,
            examined: 0,
        };
        let roots = game_data_roots(Some(documents), None, None);
        let result = scan_at_roots(
            ScanRequest {
                program: baseline.program.clone(),
                baseline: Some(baseline),
                terms: vec![],
                extra: vec![],
                include_registry: false,
                background: false,
                maps: Vec::new(),
                programs: None,
                exclude: run_dir.join("excluded"),
            },
            Arc::new(AtomicBool::new(false)),
            |_| {},
            roots,
        )
        .unwrap();
        assert_eq!(result.files.len(), 2);
        assert_eq!(result.files.iter().map(|f| f.bytes).sum::<u64>(), 10);
        assert!(result.files.iter().all(|f| f.state == "Encontrado depois"));
        assert_eq!(result.phase, "Depois");
        let _ = fs::remove_dir_all(&run_dir);
    }

    #[test]
    fn boundaries_prevent_similar_directory_ownership() {
        assert!(inside("D:\\Game\\data\\x", "D:\\Game"));
        assert!(inside(r"\\?\D:\Game\data\x", r"D:\Game\"));
        assert!(!inside("D:\\GameOther\\x", "D:\\Game"));
        assert!(!inside("D:\\file", ""));
    }

    #[test]
    fn normalize_registered_marks() {
        assert_eq!(
            normalized("PlayStation® Accessories"),
            normalized("PlayStationAccessories")
        );
    }

    #[test]
    fn unchanged_vs_modified() {
        let f = FileEntry {
            path: "x".into(),
            bytes: 4,
            modified: 9,
            state: String::new(),
            evidence: String::new(),
            other_programs: vec![],
        };
        assert_eq!(file_state(Some(&f), 4, 9, true), "Permaneceu");
        assert_eq!(file_state(Some(&f), 5, 9, true), "Modificado");
        assert_eq!(file_state(None, 1, 1, true), "Encontrado depois");
    }

    #[test]
    fn reject_broad_and_critical_paths() {
        assert!(!useful_direct("C:\\"));
        assert!(!useful_direct("relative"));
        assert!(!useful_direct(r"C:\Windows"));
        assert!(!useful_direct(r"C:\Windows\System32"));
        assert!(!useful_direct(r"C:\Users"));
        assert!(!useful_direct(r"D:\SteamLibrary\steamapps"));
        assert!(!useful_direct(r"D:\SteamLibrary\steamapps\common"));
        assert!(!useful_direct(r"D:\Epic Games"));
        assert!(!useful_direct(r"E:\XboxGames"));
        assert!(!useful_direct(r"D:\OneDrive\Documentos\My Games"));
        assert!(!useful_direct(r"D:\Saved Games"));
        if let Ok(profile) = env::var("USERPROFILE") {
            assert!(!useful_direct(&format!(r"{profile}\Desktop")));
            assert!(!useful_direct(&format!(r"{profile}\Documents")));
            assert!(!useful_direct(&format!(r"{profile}\Downloads")));
            assert!(!useful_direct(&format!(r"{profile}\AppData")));
            assert!(!useful_direct(&format!(r"{profile}\AppData\LocalLow")));
        }
        assert!(useful_direct(
            "D:\\SteamLibrary\\steamapps\\common\\Example"
        ));
    }

    #[test]
    fn utf16_reg_decoding_strips_nulls_and_splits_multi_sz() {
        let sz: Vec<u8> = "Overwolf\0\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(decode_reg_utf16_segments(&sz, false), vec!["Overwolf"]);

        let multi: Vec<u8> = "Alpha\0Beta\0\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let segs = decode_reg_utf16_segments(&multi, true);
        assert_eq!(segs, vec!["Alpha", "Beta"]);
        // Ensuring segments do not falsely merge across null boundaries
        assert!(!segs.iter().any(|s| normalized(s).contains("alphabeta")));
    }

    #[test]
    fn local_date_formats_cleanly() {
        assert_eq!(format_date(0), "—");
        let formatted = format_date(1_700_000_000);
        assert!(formatted.contains('/') && formatted.contains(':'));
    }

    #[test]
    fn snapshot_report_roundtrip_and_symbol_only_name() {
        let folder = env::var_os("RASTRO_TEST_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| test_dir().join("rastro-tests-roundtrip"));
        let s = Snapshot {
            schema: 2,
            program: Program {
                name: "+++".into(),
                ..Default::default()
            },
            phase: "Antes".into(),
            timestamp: now(),
            terms: vec!["Example".into()],
            internal_names: vec![],
            direct_paths: vec![],
            files: vec![],
            registry: vec![RegistryEntry {
                path: r"HKCU\Software\Example".into(),
                value_name: "Dir".into(),
                reason: "Teste".into(),
                confirmed: true,
                state: "Inventariado".into(),
            }],
            issues: vec!["Coverage test".into()],
            removed_files: 0,
            registered: false,
            examined: 9,
        };
        let path = save(&s, &folder).expect("save snapshot");
        let fname = path.file_name().unwrap().to_string_lossy();
        assert!(fname.starts_with("programa-Antes-") && fname.ends_with(".json.gz"));
        let raw_disk = fs::read(&path).unwrap();
        assert!(raw_disk.starts_with(&[0x1f, 0x8b]), "snapshot should be gzip-compressed");
        let loaded = load_snapshot(&path).unwrap();
        assert_eq!(loaded.program.name, s.program.name);
        assert_eq!(loaded.examined, 9);
        assert!(
            !report_md_path(&path).exists(),
            "save() must not eagerly generate the Markdown report"
        );
        let md_path = ensure_markdown_report(&path).expect("ensure markdown report");
        assert_eq!(md_path, report_md_path(&path));
        assert!(md_path.is_file());
        let md_text = fs::read_to_string(&md_path).unwrap();
        assert!(md_text.contains("# +++ — Antes"));
        assert!(md_text.contains(r"HKCU\Software\Example"));
        assert!(md_text.contains("- Coverage test"));
        assert_eq!(ensure_markdown_report(&path).unwrap(), md_path);
        // Legacy uncompressed `.json` snapshots must remain readable.
        let legacy_path = folder.join("legado-Antes-100.json");
        let mut legacy = s.clone();
        legacy.timestamp = 100;
        legacy.program.name = "Legado".into();
        fs::write(&legacy_path, serde_json::to_vec(&legacy).unwrap()).unwrap();
        assert_eq!(load_snapshot(&legacy_path).unwrap().program.name, "Legado");
        assert_eq!(
            report_md_path(&legacy_path),
            folder.join("legado-Antes-100.md")
        );
        fs::write(folder.join("quebrado.json"), b"{\"schema\": 2").unwrap();
        fs::write(folder.join("antigo.json"), b"{\"schema\": 1}").unwrap();
        assert!(load_snapshot(&folder.join("quebrado.json")).is_err());
        let list = history(&folder);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].program.name, s.program.name);
        assert_eq!((list[0].files, list[0].bytes), (0, 0));
        assert_eq!(list[0].path, path);
        assert_eq!(list[1].program.name, "Legado");
        let reg_txt = format_registry_export(&s.registry, "Example");
        assert!(reg_txt.contains("HKEY_CURRENT_USER\\Software\\Example"));
        assert!(
            reg_txt
                .lines()
                .skip(1)
                .filter(|l| !l.trim().is_empty())
                .all(|l| l.starts_with(';')),
            "All exported .reg inspection lines must be commented for safety"
        );
        let _ = fs::remove_dir_all(&folder);
    }

    #[test]
    fn clean_path_handles_verbatim_unc_and_drive_roots() {
        assert_eq!(clean_path_str(r"C:\"), r"C:\");
        assert_eq!(clean_path_str(r"\\?\C:\Users\Test\Foo\"), r"C:\Users\Test\Foo");
        assert_eq!(clean_path_str(r"\\?\UNC\server\share\dir/"), r"\\server\share\dir");
        assert_eq!(clean_path_str("D:/Games/OldGame/"), r"D:\Games\OldGame");
    }

    #[test]
    fn scan_registry_handles_empty_terms_and_immediate_cancel() {
        let mut issues = Vec::new();
        assert!(
            scan_registry(&[], &AtomicBool::new(false), &mut issues)
                .unwrap()
                .is_empty()
        );
        let err = scan_registry(&["overwolf".into()], &AtomicBool::new(true), &mut issues);
        assert!(err.is_err());
    }

    #[test]
    fn uninstall_command_parser_handles_steam_msi_and_unquoted_paths() {
        assert_eq!(
            parse_uninstall_command(
                r#""C:\Program Files (x86)\Steam\steam.exe" steam://uninstall/3393110"#
            ),
            Some((
                r"C:\Program Files (x86)\Steam\steam.exe".into(),
                "steam://uninstall/3393110".into()
            ))
        );
        assert_eq!(
            parse_uninstall_command(r"MsiExec.exe /X{1234-ABCD}"),
            Some(("MsiExec.exe".into(), "/X{1234-ABCD}".into()))
        );
        assert_eq!(
            parse_uninstall_command(r"C:\Program Files\My App\unins000.exe /SILENT"),
            Some((r"C:\Program Files\My App\unins000.exe".into(), "/SILENT".into()))
        );
        assert_eq!(parse_uninstall_command("   "), None);
    }

    #[test]
    fn bytes_uses_windows_binary_scale() {
        assert_eq!(bytes(512), "512 B");
        assert_eq!(bytes(1024), "1,00 KB");
        assert_eq!(bytes(1024 * 1024), "1,00 MB");
        assert_eq!(bytes(526 * 1024 * 1024), "526 MB");
        assert_eq!(bytes(1017 * 1024 * 1024), "0,99 GB");
        assert_eq!(bytes(88_258_380_761), "82,2 GB");
        assert_eq!(steam_app_id("Steam App 3393110"), Some("3393110"));
        assert_eq!(steam_app_id("Steam App abc"), None);
        assert_eq!(steam_app_id("NotSteam"), None);
        assert_eq!(drive_label(Path::new(r"d:\SteamLibrary\foo")), Some("D:".into()));
        assert_eq!(drive_label(Path::new(r"\\?\c:\Users\a")), Some("C:".into()));
        assert_eq!(drive_label(Path::new("relative\\path")), None);
        assert_eq!(
            resolve_program_drive("", r"D:\Unity\Editors\6000\Editor\Unity.exe,0", ""),
            "D:"
        );
        assert_eq!(
            resolve_program_drive("", "", r#""C:\Program Files\MSI Afterburner\uninstall.exe""#),
            "C:"
        );
        assert_eq!(
            resolve_program_drive("", "", r"MsiExec.exe /X{1234-5678}"),
            ""
        );
        assert!(!useful_direct(r"D:\SteamLibrary\steamapps\shadercache"));
    }

    #[test]
    fn skips_unrelated_browser_profiles_unless_auditing_that_browser() {
        let skips = |name: &str, path: &str| {
            let program = Program {
                name: name.into(),
                ..Default::default()
            };
            ScanMatcher::new(&program, Path::new(r"C:\nada"), &[], &[], &[])
                .skips(&path.to_lowercase())
        };
        let firefox = r"C:\Users\Exemplo\AppData\Roaming\Mozilla\Firefox\Profiles\abc.default\storage";
        assert!(skips("JOGO 2", firefox));
        assert!(!skips("Mozilla Firefox (x64 pt-BR)", firefox));
        let chrome = r"C:\Users\Exemplo\AppData\Local\Google\Chrome\User Data\Default\Cache";
        assert!(skips("JOGO 2", chrome));
        assert!(!skips("Google Chrome", chrome));
    }

    #[test]
    fn windows_user_name_never_matches_the_program_name() {
        let matcher = ScanMatcher::new(
            &Program::default(),
            Path::new(r"C:\nada"),
            &[],
            &["spotify".into()],
            &[],
        );
        let root = r"c:\users\spotify\appdata\local";
        assert!(!matcher.matches(&format!(r"{root}\outro\cache.bin"), root.len()));
        assert!(matcher.matches(&format!(r"{root}\spotify\cache.bin"), root.len()));
    }

    fn named(name: &str, version: &str, key: &str) -> Program {
        Program {
            name: name.into(),
            version: version.into(),
            key: key.into(),
            ..Default::default()
        }
    }

    #[test]
    fn version_is_taken_off_the_name_only_when_it_is_one() {
        let base = |name, version| split_version(name, version).map(|(base, _)| base);
        assert_eq!(base("Bússola Mapas 2.41.1", "2.41.1").as_deref(), Some("Bússola Mapas"));
        assert_eq!(base("LocalSend versão 1.18.2", "1.18.2").as_deref(), Some("LocalSend"));
        assert_eq!(base("Estúdio - v3.2 (x64)", "").as_deref(), Some("Estúdio"));
        assert_eq!(base("Unity 6000.3.25f1", "").as_deref(), Some("Unity"));
        assert_eq!(base("Cyberpunk 2077", "1.0"), None);
        assert_eq!(base("Forza Horizon 6", ""), None);
        assert_eq!(base("Mozilla Firefox (x64 pt-BR)", "157.0"), None);
        assert_eq!(base("GIMP 2.10.38", "2.10.38"), None);
    }

    #[test]
    fn folder_name_is_refused_when_it_may_belong_to_something_else() {
        let app = named("Bússola Mapas 2.41.1", "2.41.1", "{guid}");
        let updated = named("Bússola Mapas 2.42.0", "2.42.0", "{guid}");
        let other = named("Bússola Mapas IDE", "1.0", "{outro}");
        assert!(same_program(&app, &updated));
        assert!(!same_program(&app, &other));
        assert_eq!(
            folder_name(&app, &[app.clone(), updated]).as_deref(),
            Some("bússolamapas")
        );
        assert_eq!(folder_name(&app, &[app.clone(), other]), None);
        let unity = named("Unity 6000.3.25f1", "6000.3.25f1", "Unity 6000.3.25f1");
        assert_eq!(folder_name(&unity, std::slice::from_ref(&unity)), None);
    }

    #[test]
    fn named_folders_need_the_exact_name_and_a_direct_place() {
        let dir = test_dir().join(format!("rastro-nomes-{}", std::process::id()));
        for folder in [
            "Vale Norte",
            "vale-norte-updater",
            "Vale Norte Mods",
            r"Fabricante\Vale Norte",
            r"Outro\Vale Norte",
        ] {
            fs::create_dir_all(dir.join(folder)).unwrap();
        }
        for file in ["Vale Norte.lnk", "Vale Norte.txt", "Vale Norte 2.lnk"] {
            fs::write(dir.join(file), b"1").unwrap();
        }
        let mut found: Vec<_> = find_named("valenorte", "Fabricante", std::slice::from_ref(&dir))
            .iter()
            .map(|p| p[dir.to_string_lossy().len() + 1..].to_owned())
            .collect();
        found.sort();
        assert_eq!(
            found,
            [
                r"Fabricante\Vale Norte",
                "Vale Norte",
                "Vale Norte.lnk",
                "vale-norte-updater"
            ]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn waits_for_the_uninstaller_to_finish_deleting() {
        let dir = test_dir().join(format!("rastro-espera-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let files: Vec<_> = (0..6).map(|i| dir.join(format!("{i}.bin"))).collect();
        for file in &files {
            fs::write(file, b"123").unwrap();
        }
        let pause = Duration::from_millis(80);
        let folder = dir.to_string_lossy().into_owned();
        let go = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for file in &files[..5] {
                    fs::remove_file(file).unwrap();
                    std::thread::sleep(pause / 2);
                }
                go.store(true, Ordering::Relaxed);
            });
            let folders = [String::new(), folder.clone()];
            wait_until_settled_every(&folders, &AtomicBool::new(false), pause);
            assert!(go.load(Ordering::Relaxed), "não esperou a remoção terminar");
        });
        assert!(files[5].exists());

        fs::remove_dir_all(&dir).unwrap();
        // Gone, unknown or cancelled: a single pause.
        for (folder, cancel) in [(folder.as_str(), false), ("", false), (folder.as_str(), true)] {
            let start = std::time::Instant::now();
            wait_until_settled_every(&[folder.to_owned()], &AtomicBool::new(cancel), pause);
            assert!(start.elapsed() < pause * 3);
        }
    }

    #[test]
    fn parallel_walk_finds_every_match_once_and_honours_cancel_and_exclusions() {
        let base = test_dir().join(format!(
            "rastro-walk-{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        for a in 0..12 {
            for b in 0..6 {
                let dir = base.join(format!("pasta{a}")).join(format!("FixtureApp{b}"));
                fs::create_dir_all(&dir).unwrap();
                fs::write(dir.join("dados.bin"), b"123").unwrap();
                fs::write(base.join(format!("pasta{a}")).join("outro.bin"), b"1").unwrap();
            }
        }
        let matcher = ScanMatcher::new(
            &Program::default(),
            &base.join("pasta0"),
            &[],
            &["fixtureapp".into()],
            &[],
        );
        let cancel = AtomicBool::new(false);
        let (out, examined) = walk_roots(vec![(base.clone(), base.to_string_lossy().len())], &matcher, false, &cancel, &|_| {}).unwrap();
        let unique: HashSet<_> = out.files.iter().map(|f| &f.lower).collect();
        assert_eq!((out.files.len(), unique.len()), (66, 66));
        assert_eq!(examined, 66 + 11);
        cancel.store(true, Ordering::Relaxed);
        assert!(walk_roots(vec![(base.clone(), base.to_string_lossy().len())], &matcher, true, &cancel, &|_| {}).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn command_parsing_survives_letters_that_change_size_in_lowercase() {
        // 'İ' grows from 2 to 3 bytes in lowercase, which used to shift every offset after it.
        assert_eq!(
            parse_uninstall_command(r"C:\İİİ\ação\unins.exe /S"),
            Some((r"C:\İİİ\ação\unins.exe".into(), "/S".into()))
        );
        assert_eq!(
            parse_uninstall_command(r"C:\App.exe.old\remover.exe /S"),
            Some((r"C:\App.exe.old\remover.exe".into(), "/S".into()))
        );
        assert_eq!(
            parse_uninstall_command(r"C:\App\un.bat C:\App\x.exe"),
            Some((r"C:\App\un.bat".into(), r"C:\App\x.exe".into()))
        );
    }

    #[test]
    fn env_expansion_matches_windows_rules() {
        let root = env::var("SystemRoot").unwrap();
        assert_eq!(expand_env(r"%SystemRoot%\x.exe"), format!(r"{root}\x.exe"));
        assert_eq!(expand_env(r"C:\100%\%NAO_EXISTE_RASTRO%\a"), r"C:\100%\%NAO_EXISTE_RASTRO%\a");
        assert_eq!(expand_env("%%"), "%%");
        assert_eq!(expand_env("sem variável"), "sem variável");
    }

    #[test]
    fn uninstaller_never_resolves_bare_names_near_the_app() {
        let msi = resolve_uninstaller("MsiExec.exe").unwrap().to_lowercase();
        assert!(msi.ends_with(r"\system32\msiexec.exe") && Path::new(&msi).is_absolute());
        assert!(resolve_uninstaller("rundll32").is_ok());
        assert!(resolve_uninstaller("steam://uninstall/10").is_ok());
        assert!(resolve_uninstaller("uninstall.exe").is_err());
        assert!(resolve_uninstaller(r"C:\NaoExisteRastro\unins000.exe").is_err());
    }

    #[test]
    fn registry_export_cannot_be_escaped_by_crafted_names() {
        let entries = [
            RegistryEntry {
                path: "HKCU\\Software\\App\r\n[-HKEY_CURRENT_USER\\Software]".into(),
                value_name: "a\n\"b\"=\"c\"".into(),
                reason: "Teste".into(),
                confirmed: true,
                state: "Permaneceu".into(),
            },
            RegistryEntry {
                path: r"HKLM\SOFTWARE\Example".into(),
                value_name: String::new(),
                reason: "Chave principal".into(),
                confirmed: false,
                state: String::new(),
            },
        ];
        let text = format_registry_export(&entries, "x\r\n[-HKEY_CURRENT_USER]");
        assert!(text.contains("HKEY_LOCAL_MACHINE\\SOFTWARE\\Example"));
        assert!(text.contains("[Confirmada | Permaneceu]"));
        assert!(text.contains("[Revisar]"));
        assert!(
            text.lines()
                .skip(1)
                .filter(|l| !l.trim().is_empty())
                .all(|l| l.starts_with(';'))
        );
        assert_eq!(&registry_export_bytes(&text)[..4], &[0xFF, 0xFE, b'W', 0]);
    }

    #[test]
    fn stale_uninstall_detection_catches_ghost_steam_entries_and_respects_disconnected_drives() {
        let manifests: HashSet<String> = ["3393110".to_owned()].into_iter().collect();
        // Steam app without manifest and with missing folder on C:\ -> stale ghost entry!
        assert!(is_stale_uninstall_entry(
            "Steam App 1361210",
            r"C:\NonExistentSteamLib\Warhammer 40,000 DARKTIDE",
            r#""C:\Program Files (x86)\Steam\steam.exe" steam://uninstall/1361210"#,
            &manifests,
            true
        ));
        // Installed Steam app with manifest -> NOT stale
        assert!(!is_stale_uninstall_entry(
            "Steam App 3393110",
            r"C:\NonExistentButManifestPresent",
            r#""C:\Program Files (x86)\Steam\steam.exe" steam://uninstall/3393110"#,
            &manifests,
            true
        ));
        // App on a disconnected drive letter Z:\ -> conservative, NOT marked stale
        assert!(!is_stale_uninstall_entry(
            "MyExternalApp",
            r"Z:\PortableApps\Tool",
            "",
            &manifests,
            true
        ));
    }

    #[test]
    fn steam_manifest_resolves_missing_install_location() {
        let root = env::temp_dir().join(format!(
            "rastro-steam-manifest-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let steamapps = root.join("steamapps");
        let game_dir = steamapps
            .join("common")
            .join("Counter-Strike Global Offensive");
        fs::create_dir_all(&game_dir).unwrap();
        let acf = r#""AppState"
{
	"appid"		"730"
	"name"		"Counter-Strike 2"
	"installdir"		"Counter-Strike Global Offensive"
	"LastPlayed"		"0"
	"InstalledDepots"
	{
		"732"
		{
			"installdir"		"NestedShouldBeIgnored"
		}
	}
}"#;
        fs::write(steamapps.join("appmanifest_730.acf"), acf).unwrap();
        fs::write(
            steamapps.join("appmanifest_999.acf"),
            "\"AppState\"\n{\n\t\"installdir\"\t\"..\\..\\escape\"\n}\n",
        )
        .unwrap();

        let manifests = steam_folders_by_id(steam_manifests_in(std::slice::from_ref(&root)));
        let expected = clean_path_str(&game_dir.to_string_lossy());
        assert_eq!(manifests.get("730"), Some(&vec![(expected.clone(), false)]));
        assert_eq!(manifests.get("999"), Some(&Vec::new()));

        // Empty InstallLocation (game downloaded and never launched) resolves from manifest.
        let resolve = |key: &str, raw: &str| steam_manifest_folders(key, raw, &manifests);
        assert_eq!(resolve("Steam App 730", ""), (Some(expected.clone()), Vec::new()));
        // Missing/stale InstallLocation (e.g. moved across libraries) also falls back to manifest.
        let missing = root.join("OldLocation");
        assert_eq!(
            resolve("Steam App 730", &missing.to_string_lossy()),
            (Some(expected.clone()), Vec::new())
        );
        // Confirmed InstallLocation is kept as-is, whatever its case.
        assert_eq!(resolve("Steam App 730", &expected.to_uppercase()), (None, Vec::new()));
        // Non-Steam keys never use Steam manifests.
        assert_eq!(resolve("OtherApp", ""), (None, Vec::new()));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_steam_game_in_two_places_uses_the_installed_one_and_keeps_both() {
        let root = test_dir().join(format!("rastro-steam-two-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let library = |name: &str, manifest: Option<(u32, u64)>| -> (PathBuf, String) {
            let lib = root.join(name);
            let game = lib.join("steamapps").join("common").join("Jogo");
            fs::create_dir_all(&game).unwrap();
            if let Some((flags, updated)) = manifest {
                fs::write(
                    lib.join("steamapps").join("appmanifest_10.acf"),
                    format!(
                        "\"AppState\"\n{{\n\t\"StateFlags\"\t\t\"{flags}\"\n\t\"installdir\"\t\t\"Jogo\"\n\t\"LastUpdated\"\t\t\"{updated}\"\n}}\n"
                    ),
                )
                .unwrap();
            }
            (lib, clean_path_str(&game.to_string_lossy()))
        };
        // Moved from `antiga`, where mods stayed; `parcial` has a manifest left behind.
        let (old_lib, old) = library("antiga", None);
        let (partial_lib, partial) = library("parcial", Some((2, 900)));
        let (older_lib, older) = library("anterior", Some((4, 100)));
        let (new_lib, new) = library("nova", Some((4, 500)));
        let manifests = steam_folders_by_id(steam_manifests_in(&[old_lib, partial_lib.clone(), older_lib, new_lib]));
        assert_eq!(
            manifests["10"],
            [(new.clone(), true), (older.clone(), true), (partial.clone(), false)]
        );
        // An incomplete copy does not take the place of a folder that exists, but is kept too.
        let only_partial = steam_folders_by_id(steam_manifests_in(std::slice::from_ref(&partial_lib)));
        assert_eq!(
            steam_manifest_folders("Steam App 10", &old, &only_partial),
            (None, vec![partial.clone()])
        );
        // With no program in the Registry, the manifest alone says the folder is in use.
        let libs = [partial_lib];
        assert!(steam_game_in(&partial, &libs).is_some());
        assert!(steam_game_in(&format!(r"{partial}\dados\a.pak"), &libs).is_some());
        assert!(steam_game_in(&old, &libs).is_none());
        assert!(steam_game_in(&format!("{partial} 2"), &libs).is_none());

        let (location, others) = steam_manifest_folders("Steam App 10", &old, &manifests);
        assert_eq!(location.as_ref(), Some(&new));
        assert_eq!(others, [older.clone(), partial.clone(), old.clone()]);
        let (location, others) = steam_manifest_folders("Steam App 10", &older, &manifests);
        assert_eq!((location, others), (None, vec![new.clone(), partial.clone()]));

        // A second entry of the same game, in another part of the Registry, keeps its folders.
        let entry = |others: &[&String]| Program {
            name: "Jogo".into(),
            key: "Steam App 10".into(),
            location: new.clone(),
            other_locations: others.iter().map(|&o| o.clone()).collect(),
            ..Program::default()
        };
        let mut twice = vec![entry(&[&older]), entry(&[&older, &old])];
        merge_repeated(&mut twice);
        assert_eq!(twice.len(), 1);
        assert_eq!(twice[0].other_locations, [older.clone(), old.clone()]);

        // None of them can be removed while the game is installed.
        let app = Program {
            name: "Jogo".into(),
            key: "Steam App 10".into(),
            location: new.clone(),
            other_locations: vec![older.clone(), partial.clone(), old.clone()],
            ..Program::default()
        };
        for folder in [&new, &older, &partial, &old] {
            let path = Path::new(folder);
            let refused = crate::cleanup::prepare_orphan(path, std::slice::from_ref(&app)).err().unwrap();
            assert!(refused.contains("programa instalado Jogo"), "{folder}: {refused}");
            assert!(crate::cleanup::prepare_orphan(path, &[]).is_ok(), "{folder}");
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn acf_values_end_at_their_closing_quote() {
        let field = |line: &str| extract_acf_field(&format!("\"AppState\"\n{{\n{line}\n}}"), "installdir");
        assert_eq!(field(r#""installdir""Jogo""#).as_deref(), Some("Jogo"));
        assert_eq!(field(r#"	"installdir"		"Jogo"  // nota"#).as_deref(), Some("Jogo"));
        assert_eq!(field(r#""installdir" "A \"B\" C\\D""#).as_deref(), Some(r#"A "B" C\D"#));
        assert_eq!(field(r#""installdir" "Jogo"#), None);
        assert_eq!(field(r#""installdir" """#), None);
    }

    #[test]
    fn infers_install_folders_safely_and_skips_caches() {
        assert_eq!(
            infer_folder_from_exe(r"C:\Program Files (x86)\MSI Afterburner\uninstall.exe")
                .as_deref(),
            Some(r"C:\Program Files (x86)\MSI Afterburner")
        );
        assert_eq!(
            infer_folder_from_exe(r"D:\Unity\Editors\6000.3.25f1\Editor\Unity.exe").as_deref(),
            Some(r"D:\Unity\Editors\6000.3.25f1")
        );
        assert_eq!(
            infer_folder_from_exe(r"C:\Program Files\Mozilla Firefox\uninstall\helper.exe")
                .as_deref(),
            Some(r"C:\Program Files\Mozilla Firefox")
        );
        // Installer caches, Windows binaries, and steam.exe must never be treated as app roots.
        assert_eq!(
            infer_folder_from_exe(
                r"C:\ProgramData\Package Cache\{6b2575e2-0248-44c3-93f3-2eba040331ed}\runtime.exe"
            ),
            None
        );
        assert_eq!(
            infer_folder_from_exe(r"C:\Program Files (x86)\Steam\steam.exe"),
            None
        );
        assert_eq!(
            infer_folder_from_exe(r"C:\Windows\System32\msiexec.exe"),
            None
        );
    }

    #[test]
    fn msi_guid_compression_and_single_file_sdb_target() {
        assert_eq!(
            compress_msi_guid("{5D2228F9-D69B-4112-A370-2EFCF83E41FE}").as_deref(),
            Some("9F8222D5B96D21143A07E2CF8FE314EF")
        );
        assert_eq!(
            compress_msi_guid("{A2BC252A-49A2-528F-BF7F-D8AEC3FA3537}").as_deref(),
            Some("A252CB2A2A94F825FBF78DEA3CAF5373")
        );
        assert_eq!(compress_msi_guid("not-a-guid"), None);

        let sdb_cmd = r#"C:\WINDOWS\system32\sdbinst.exe -u "C:\WINDOWS\AppPatch\CustomSDB\{22221111-1111-1111-1111-111111111111}.sdb""#;
        assert_eq!(
            extract_single_file_uninstall_target(sdb_cmd).as_deref(),
            Some(r"C:\WINDOWS\AppPatch\CustomSDB\{22221111-1111-1111-1111-111111111111}.sdb")
        );
        assert_eq!(resolve_program_drive("", "", sdb_cmd), "C:");

        assert_eq!(
            deepest_common_dir(&[
                PathBuf::from(r"C:\Program Files\OpenRGB\platforms"),
                PathBuf::from(r"C:\Program Files\OpenRGB\imageformats"),
            ]),
            Some(PathBuf::from(r"C:\Program Files\OpenRGB"))
        );
    }

    #[test]
    fn epic_v2_jsonl_replays_updates_and_removals() {
        assert_eq!(
            clean_epic_version("++Fortnite+Release-44.00-CL-61384392-Windows"),
            "44.00"
        );
        assert_eq!(clean_epic_version("1.5.2"), "1.5.2");

        let sample = concat!(
            r#"{"version":1,"entries":3}"#, "\n",
            r#"{"installationId":"AAA","dir":"C:\\Users\\Ex\\Epic Games\\Fortnite","artifactId":"Fortnite","version":"++Fortnite+Release-43.00-CL-1-Windows"}"#, "\n",
            r#"{"installationId":"AAA","dir":"C:\\Users\\Ex\\Epic Games\\Fortnite","artifactId":"Fortnite","version":"++Fortnite+Release-44.00-CL-2-Windows"}"#, "\n",
            r#"{"installationId":"BBB","dir":"D:\\Epic Games\\Rocket League","artifactId":"Sugar","version":"2.40"}"#, "\n",
            r#"{"installationId":"BBB","deleted":true}"#, "\n"
        );
        let parsed = parse_epic_v2_jsonl(sample);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, "Fortnite");
        assert_eq!(parsed[0].id, "Fortnite");
        assert_eq!(parsed[0].version, "44.00");
        assert_eq!(parsed[0].dir, r"C:\Users\Ex\Epic Games\Fortnite");
    }

    #[test]
    fn classifies_and_deduplicates_msix_packages() {
        assert!(!is_msix_system_component("SpotifyAB.SpotifyMusic", "Spotify"));
        assert!(!is_msix_system_component("Claude", "Claude"));
        assert!(!is_msix_system_component("OpenAI.Codex", "ChatGPT"));
        assert!(!is_msix_system_component("UnityTechnologies.UnityHub", "Unity Hub"));
        assert!(!is_msix_system_component("Microsoft.Paint", "Paint"));
        assert!(is_msix_system_component(
            "Microsoft.HEVCVideoExtension",
            "Extensões de Vídeo HEVC"
        ));
        assert!(is_msix_system_component(
            "MicrosoftWindows.Client.WebExperience",
            "Windows Web Experience Pack"
        ));
        assert!(is_msix_system_component(
            "OpenAI.CodexPrimaryRuntime.v26",
            "Codex Primary Runtime"
        ));
        assert!(is_msix_system_component(
            "Microsoft.DesktopAppInstaller",
            "Instalador de Aplicativo"
        ));

        let locs: HashSet<String> = [lower_path(r"C:\Program Files\LocalSend")].into_iter().collect();
        let names: HashSet<String> = [normalized("LocalSend"), normalized("Microsoft Edge")]
            .into_iter()
            .collect();
        assert!(is_duplicate_msix(
            "LocalSend.App",
            "LocalSend MSIX Helper",
            r"C:\Program Files\WindowsApps\LocalSend.App_1.18.2.0_x64__abc",
            &locs,
            &names,
        ));
        assert!(is_duplicate_msix(
            "Microsoft.MicrosoftEdge.Stable",
            "Microsoft Edge",
            r"C:\Program Files\WindowsApps\Microsoft.MicrosoftEdge.Stable_1.0",
            &locs,
            &names,
        ));
        assert!(!is_duplicate_msix(
            "SpotifyAB.SpotifyMusic",
            "Spotify",
            r"C:\Program Files\WindowsApps\SpotifyAB.SpotifyMusic_1.0",
            &locs,
            &names,
        ));
    }

    #[test]
    fn discovers_unregistered_local_programs_with_uninstaller() {
        let base = test_dir().join(format!(
            "rastro-local-progs-{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let twinkle = base.join("twinkle-tray");
        let registered = base.join("antigravity");
        let portable_only = base.join("random-tool");
        let vendor_sys = base.join("CD Projekt Red").join("REDlauncher");
        fs::create_dir_all(&twinkle).unwrap();
        fs::create_dir_all(&registered).unwrap();
        fs::create_dir_all(&portable_only).unwrap();
        fs::create_dir_all(&vendor_sys).unwrap();
        fs::write(twinkle.join("Twinkle Tray.exe"), b"bin").unwrap();
        fs::write(twinkle.join("Uninstall Twinkle Tray.exe"), b"uninst").unwrap();
        fs::write(registered.join("Uninstall Antigravity.exe"), b"uninst").unwrap();
        fs::write(portable_only.join("tool.exe"), b"bin").unwrap();
        fs::write(vendor_sys.join("unins000.exe"), b"uninst").unwrap();

        let existing = vec![
            Program {
                name: "Antigravity".into(),
                location: registered.to_string_lossy().into_owned(),
                ..Default::default()
            },
            Program {
                name: "REDlauncher".into(),
                location: vendor_sys.to_string_lossy().into_owned(),
                system_component: true,
                ..Default::default()
            },
        ];

        let found = collect_local_programs_in(&base, &existing);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "Twinkle Tray");
        assert!(found[0].uninstall_string.contains("Uninstall Twinkle Tray.exe"));
        assert_eq!(found[0].key, "LocalProgram:twinkletray");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn same_folder_name_from_two_vendors_gives_two_programs() {
        let base = test_dir().join(format!("rastro-vendors-{}", std::process::id()));
        for vendor in ["Alfa", "Beta"] {
            let dir = base.join(vendor).join("Studio");
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join(format!("{vendor} Studio.exe")), b"bin").unwrap();
            fs::write(dir.join(format!("Uninstall {vendor} Studio.exe")), b"bin").unwrap();
        }
        let found = collect_local_programs_in(&base, &[]);
        let keys: HashSet<_> = found.iter().map(|p| p.key.as_str()).collect();
        assert_eq!(found.len(), 2);
        assert_eq!(keys.len(), 2, "{keys:?}");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn guessed_folder_never_belongs_to_another_program() {
        let program = |name: &str, location: &str| Program {
            name: name.into(),
            location: location.into(),
            ..Default::default()
        };
        let mut apps = vec![
            // Declared by the installer.
            program("Navegador", r"C:\Navegador\Application"),
            program("Jogo Declarado", r"D:\Jogos\Loja\jogo"),
            // Guessed from the icon or uninstaller.
            program("Aplicativo Web", r"C:\Navegador\Application"),
            program("Jogo Remoto", r"D:\Jogos\Loja"),
            program("Lancador", r"C:\Lancador"),
            program("Outro Jogo", r"C:\Lancador"),
            program("Sozinho", r"C:\Sozinho"),
        ];
        discard_shared_inferred_folders(&mut apps, &[2, 3, 4, 5, 6]);
        let kept: Vec<_> = apps
            .iter()
            .filter(|a| !a.location.is_empty())
            .map(|a| a.name.as_str())
            .collect();
        assert_eq!(kept, ["Navegador", "Jogo Declarado", "Lancador", "Sozinho"]);
    }

    #[test]
    fn damaged_or_oversized_gzip_is_refused() {
        use std::io::Write;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(&[b' '; 10_000]).unwrap();
        let packed = encoder.finish().unwrap();
        assert_eq!(gunzip(&packed, 10_000).unwrap().len(), 10_000);
        assert!(gunzip(&packed, 9_999).is_err());
        assert!(gunzip(&packed[..packed.len() / 2], 10_000).is_err());
    }

    #[test]
    fn registry_certainty_stoplist_boundaries_guards_and_path_anchors() {
        assert!(is_generic_registry_term("update"));
        assert!(is_generic_registry_term("client"));
        assert!(is_generic_registry_term("windows"));
        assert!(is_generic_registry_term("abc"));
        assert!(!is_generic_registry_term("obsidian"));
        assert!(!is_generic_registry_term("overwolf"));

        assert!(is_protected_registry_path(
            r"HKLM\SYSTEM\CurrentControlSet\Services\VSS\Settings"
        ));
        assert!(is_protected_registry_path(
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform"
        ));
        assert!(is_protected_registry_path(
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2"
        ));
        assert!(!is_protected_registry_path(r"HKCU\Software\Obsidian"));

        assert!(contains_word_boundary(r"C:\Tools\GIMP-2.10\gimp.exe", "gimp"));
        assert!(!contains_word_boundary("64bit_orbit_engine", "orbit_missing"));
        assert!(!contains_word_boundary("SuperObsidianTool", "obsidian"));
        assert!(contains_word_boundary("Super Obsidian Tool", "obsidian"));

        let target = vec![PathPrefix::new(r"C:\Program Files\Acme")];
        let deeper_other = vec![PathPrefix::new(r"C:\Program Files\Acme\Companion")];
        assert!(text_references_install_prefix(
            r#""C:\Program Files\Acme\shell.dll",0"#,
            &target,
            &deeper_other
        ));
        assert!(text_references_install_prefix(
            r"v2.31|Action=Allow|Active=TRUE|Dir=In|App=C:\Program Files\Acme\acme.exe|Name=Acme|",
            &target,
            &deeper_other
        ));
        // Deeper path belonging to another installed sibling must NOT be claimed.
        assert!(!text_references_install_prefix(
            r"C:\Program Files\Acme\Companion\comp.exe",
            &target,
            &deeper_other
        ));
        assert!(!text_references_install_prefix(
            r"C:\Program Files\AcmeOther\app.exe",
            &target,
            &deeper_other
        ));

        let mut col = RegistryCollector::new();
        col.push(
            r"HKLM\SYSTEM\CurrentControlSet\Services\VSS".into(),
            String::new(),
            "blocked".into(),
            true,
        );
        assert!(col.entries.is_empty());
        col.push(
            r"HKCU\Software\Acme".into(),
            "Path".into(),
            "heuristica".into(),
            false,
        );
        col.push(
            r"hkcu\software\acme".into(),
            "path".into(),
            "ancora".into(),
            true,
        );
        assert_eq!(col.entries.len(), 1);
        assert!(col.entries[0].confirmed);
        assert_eq!(col.entries[0].reason, "ancora");
    }

    #[test]
    #[ignore]
    fn live_registry_certainty_diagnostic() {
        let apps = installed();
        let target = apps
            .iter()
            .find(|a| {
                !a.stale
                    && !a.system_component
                    && useful_direct(&a.location)
                    && Path::new(&a.location).is_dir()
                    && !a.key.starts_with("Steam App ")
            })
            .expect("need an installed desktop program");
        let t0 = std::time::Instant::now();
        let mut issues = Vec::new();
        let terms = vec![target.name.clone()];
        let norm_terms = vec![normalized(&target.name)];
        let entries = scan_registry_for_program(
            target,
            std::slice::from_ref(&target.location),
            &[],
            &terms,
            &norm_terms,
            &apps,
            None,
            &AtomicBool::new(false),
            &mut issues,
        )
        .unwrap();
        let ms = t0.elapsed().as_millis();
        let confirmed = entries.iter().filter(|e| e.confirmed).count();
        println!(
            "REG SCAN '{}' ({}) in {}ms -> {} total ({} confirmadas, {} revisar)",
            target.name,
            target.location,
            ms,
            entries.len(),
            confirmed,
            entries.len() - confirmed
        );
        for e in entries.iter().take(20) {
            println!(
                "  [{}] {} | val='{}' | {}",
                if e.confirmed { "OK" } else { "??" },
                e.path,
                e.value_name,
                e.reason
            );
        }
    }

    #[test]
    fn bundle_guid_parent_promotion_and_size_target_collection_are_strict() {
        // 1. Bundle GUID extraction from key and Package Cache uninstall path
        assert_eq!(
            extract_bundle_guid(
                "{45E335F3-C807-43B8-9ED1-43666CFCF939}",
                ""
            ),
            Some("{45e335f3-c807-43b8-9ed1-43666cfcf939}".into())
        );
        assert_eq!(
            extract_bundle_guid(
                "CustomKey",
                r#""C:\ProgramData\Package Cache\{606b692c-f1ce-431c-a36b-8904b772ffc0}\setup.exe" /uninstall"#
            ),
            Some("{606b692c-f1ce-431c-a36b-8904b772ffc0}".into())
        );
        assert_eq!(extract_bundle_guid("NotAGuid", r"C:\Apps\Foo\uninst.exe"), None);

        // 2. Named parent promotion promotes matching launcher dir, never sibling/mismatched dirs
        let root = test_dir().join(format!(
            "rastro-promote-test-{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let jade_parent = root.join("Project Jade");
        let jade_launcher = jade_parent.join("Launcher");
        let shared_parent = root.join("SharedSuite");
        let shared_bin = shared_parent.join("Bin64");
        let shared_sibling = shared_parent.join("OtherTool");
        let mismatch_parent = root.join("CIM");
        let mismatch_bin = mismatch_parent.join("BIN64");
        fs::create_dir_all(&jade_launcher).unwrap();
        fs::create_dir_all(&shared_bin).unwrap();
        fs::create_dir_all(&shared_sibling).unwrap();
        fs::create_dir_all(&mismatch_bin).unwrap();

        let mut apps = vec![
            Program {
                name: "Project Jade".into(),
                key: "jade".into(),
                location: jade_launcher.to_string_lossy().into_owned(),
                ..Default::default()
            },
            Program {
                name: "SharedSuite".into(),
                key: "shared1".into(),
                location: shared_bin.to_string_lossy().into_owned(),
                ..Default::default()
            },
            Program {
                name: "OtherTool".into(),
                key: "shared2".into(),
                location: shared_sibling.to_string_lossy().into_owned(),
                ..Default::default()
            },
            Program {
                name: "AMD Software".into(),
                key: "amd".into(),
                location: mismatch_bin.to_string_lossy().into_owned(),
                ..Default::default()
            },
        ];
        promote_named_parent_locations_if(&mut apps, |p| useful_direct(p) && Path::new(p).is_dir());
        assert_eq!(apps[0].location, clean_path_str(&jade_parent.to_string_lossy()));
        assert_eq!(apps[1].location, shared_bin.to_string_lossy());
        assert_eq!(apps[3].location, mismatch_bin.to_string_lossy());

        // 3. collect_size_target_files handles single files and excludes Steam game libraries
        let single_file = root.join("custom.sdb");
        fs::write(&single_file, b"sdb-bytes").unwrap();
        let no_excl = PathPrefix::new(r"C:\__rastro_no_exclude__");
        let single_res = collect_size_target_files(
            &single_file.to_string_lossy(),
            &no_excl,
            &AtomicBool::new(false),
        );
        assert_eq!(single_res.len(), 1);
        assert_eq!(single_res[0].bytes, 9);

        let fake_steam = root.join("FakeSteam");
        fs::create_dir_all(fake_steam.join("steamapps\\common\\BigGame")).unwrap();
        fs::create_dir_all(fake_steam.join("steamapps\\shadercache")).unwrap();
        fs::create_dir_all(fake_steam.join("bin")).unwrap();
        fs::write(fake_steam.join("steam.exe"), b"client").unwrap();
        fs::write(fake_steam.join("bin\\ui.dll"), b"ui").unwrap();
        fs::write(fake_steam.join("steamapps\\common\\BigGame\\pak.bin"), b"1234567890").unwrap();
        fs::write(fake_steam.join("steamapps\\shadercache\\s.bin"), b"cache").unwrap();
        let steam_res = collect_size_target_files(
            &fake_steam.to_string_lossy(),
            &no_excl,
            &AtomicBool::new(false),
        );
        assert_eq!(steam_res.len(), 2);
        assert!(!steam_res.iter().any(|f| f.lower.contains("biggame")));
        assert!(!steam_res.iter().any(|f| f.lower.contains("shadercache")));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    #[ignore]
    fn live_preview_vs_audit_discrepancy_diagnostic() {
        let mut apps = installed();
        let enriched = resolve_msi_enrichments(&apps, true, &AtomicBool::new(false));
        let mut measured = std::collections::BTreeMap::new();
        for item in &enriched {
            for app in apps.iter_mut().filter(|a| a.key == item.key) {
                if app.location.is_empty() && !item.location.is_empty() {
                    app.location = item.location.clone();
                }
                if app.drive.is_empty() && !item.drive.is_empty() {
                    app.drive = item.drive.clone();
                }
            }
            if let Some(b) = item.component_bytes {
                measured.insert(
                    format!("msi:{}", item.key.to_lowercase()),
                    Some(crate::sizes::Size {
                        bytes: b,
                        approximate: false,
                    }),
                );
            }
        }
        let folders = crate::sizes::pending(&apps, &std::collections::BTreeMap::<String, ()>::new());
        crate::sizes::measure(folders, &apps, &AtomicBool::new(false), true, |k, v| {
            measured.insert(k, v);
        });

        let targets = [
            "Windows Software Development Kit",
            "Microsoft Windows Desktop Runtime - 9",
            "Microsoft Visual C++ v14 Redistributable (x64)",
            "ChatGPT",
            "Claude",
            "Spotify",
            "Unity Hub",
            "Steam",
            "Project Jade",
            "AMD Software",
            "Helium",
            "Tailscale",
            "OpenRGB",
            "Microsoft Edge",
            "Discord",
            "Microsoft Windows Application Compatibility",
            "Windows SDK AddOn",
            "Battle.net",
            "Vortex",
            "Riot Client",
            "Teamfight Tactics",
            "NVIDIA PhysX",
        ];
        println!(
            "{:<44} | {:>12} | {:>12} | {:>6} | {:>4} | Location / SizeTarget",
            "Program", "Preview", "AuditScan", "Files", "Reg"
        );
        println!("{}", "-".repeat(120));
        for needle in targets {
            let Some(app) = apps.iter().find(|a| !a.stale && !a.system_component && a.name.contains(needle)) else {
                continue;
            };
            let fk = crate::sizes::folder_key(app);
            let mk = crate::sizes::msi_size_key(app);
            let prev_size = (!fk.is_empty())
                .then(|| measured.get(&fk).copied().flatten())
                .flatten()
                .or_else(|| (!mk.is_empty()).then(|| measured.get(&mk).copied().flatten()).flatten())
                .or_else(|| {
                    (app.estimated_bytes > 0).then_some(crate::sizes::Size {
                        bytes: app.estimated_bytes,
                        approximate: true,
                    })
                });
            let prev_str = match prev_size {
                Some(s) if s.approximate => format!("≈ {}", bytes(s.bytes)),
                Some(s) => bytes(s.bytes),
                None => "-".into(),
            };
            let snap = scan(
                ScanRequest {
                    program: app.clone(),
                    baseline: None,
                    terms: Vec::new(),
                    extra: Vec::new(),
                    include_registry: true,
                    exclude: PathBuf::from(r"C:\__nonexistent_dados__"),
                    background: false,
                    maps: Vec::new(),
                    programs: None,
                },
                Arc::new(AtomicBool::new(false)),
                |_| {},
            )
            .unwrap();
            let audit_bytes: u64 = snap.files.iter().map(|f| f.bytes).sum();
            let loc_info = if !app.location.is_empty() {
                format!("loc={}", app.location)
            } else if !app.size_target.is_empty() {
                format!("sz={}", app.size_target)
            } else {
                "(empty)".into()
            };
            println!(
                "{:<44} | {:>12} | {:>12} | {:>6} | {:>4} | {}",
                app.name.chars().take(44).collect::<String>(),
                prev_str,
                bytes(audit_bytes),
                snap.files.len(),
                snap.registry.len(),
                loc_info
            );
        }
    }

    #[test]
    fn executable_end_ignores_extension_like_folder_names() {
        let exts = &[".exe", ".dll", ".js", ".cmd"];
        let cmd1 = r"C:\Program Files\Node.js Tools\app.exe --silent";
        let end1 = executable_end(cmd1, exts).unwrap();
        assert_eq!(&cmd1[..end1], r"C:\Program Files\Node.js Tools\app.exe");

        let cmd2 = r"C:\Apps\runner.exe C:\Other\helper.exe";
        let end2 = executable_end(cmd2, exts).unwrap();
        assert_eq!(&cmd2[..end2], r"C:\Apps\runner.exe");

        let cmd3 = r"C:\Program Files\Node.js Tools\sub\run.exe sub\arg.txt";
        let end3 = executable_end(cmd3, exts).unwrap();
        assert_eq!(&cmd3[..end3], r"C:\Program Files\Node.js Tools\sub\run.exe");
    }

    #[test]
    fn shared_msi_components_and_burn_children_are_not_attributed_to_the_target() {
        let target = compress_msi_guid("{5D2228F9-D69B-4112-A370-2EFCF83E41FE}").unwrap();
        let sibling = compress_msi_guid("{A2BC252A-49A2-528F-BF7F-D8AEC3FA3537}").unwrap();
        let other_product = "0123456789ABCDEF0123456789ABCDEF";
        let permanent = "00000000000000000000000000000000";

        // Only the product being uninstalled uses the component: it is attributed.
        let owned: HashSet<String> = [target.clone()].into();
        assert!(!msi_component_shared(&[target.as_str()], &owned));
        // Another installed product, or the permanent-component marker, also holds it.
        assert!(msi_component_shared(&[target.as_str(), other_product], &owned));
        assert!(msi_component_shared(&[target.as_str(), permanent], &owned));
        // Components shared only among the children of the same Burn bundle stay attributed.
        let bundle_owned: HashSet<String> = [target.clone(), sibling.clone()].into();
        assert!(!msi_component_shared(&[target.as_str(), sibling.as_str()], &bundle_owned));
        assert!(msi_component_shared(
            &[target.as_str(), sibling.as_str(), other_product],
            &bundle_owned
        ));

        let parent = "{11111111-2222-3333-4444-555555555555}".to_owned();
        let other = "{66666666-7777-8888-9999-000000000000}".to_owned();
        let mut installed = |_: &str| true;
        let mut gone = |_: &str| false;
        // The bundle being removed is the only dependent.
        assert!(!burn_child_shared(std::slice::from_ref(&parent), &parent, &mut installed));
        // Another installed bundle depends on the same package: it stays.
        assert!(burn_child_shared(&[parent.clone(), other.clone()], &parent, &mut installed));
        // A leftover dependent entry of a bundle that is no longer installed does not count.
        assert!(!burn_child_shared(&[parent.clone(), other.clone()], &parent, &mut gone));
        // A non-bundle provider (e.g. an IDE installer) keeps it too.
        assert!(burn_child_shared(
            &[parent.clone(), "vs.microsoft.vc.runtime".to_owned()],
            &parent,
            &mut gone
        ));
    }

    #[test]
    fn searching_a_map_finds_what_searching_the_disk_finds() {
        let base = test_dir().join(format!("analise-mapa-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let user = base.join("AppData");
        for (file, body) in [
            (r"Roaming\Pássaro Azul\config.ini", "a"),
            (r"Roaming\Pássaro Azul\logs\hoje.log", "bb"),
            (r"Local\Cache\Pássaro Azul crash.dmp", "ccc"),
            (r"Local\Outro\nada.txt", "d"),
            (r"Local\Google\Chrome\User Data\Default\Pássaro Azul.txt", "e"),
        ] {
            let path = user.join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, body).unwrap();
        }
        let location = user.join(r"Local\Programs\PA");
        fs::create_dir_all(&location).unwrap();
        fs::write(location.join("pa.exe"), "f").unwrap();
        let none = AtomicBool::new(false);
        let map = Arc::new(crate::disk_map::scan_disk(&user, &none, &none, |_| {}).unwrap());
        // Updated after the map was read: the program's own folder must come from the disk.
        fs::write(location.join("novo.dll"), "gg").unwrap();
        let program = Program {
            name: "Pássaro Azul".into(),
            key: "passaro-azul-teste".into(),
            location: location.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let run = |maps: Vec<Arc<crate::disk_map::DiskTree>>| {
            let request = ScanRequest {
                program: program.clone(),
                baseline: None,
                terms: vec![],
                extra: vec![],
                include_registry: false,
                exclude: base.join("dados"),
                background: false,
                maps,
                programs: Some(Vec::new()),
            };
            let snapshot =
                scan_at_roots(request, Arc::new(AtomicBool::new(false)), |_| {}, vec![user.clone()])
                    .unwrap();
            let mut files: Vec<(String, u64, u64)> = snapshot
                .files
                .into_iter()
                .map(|f| (f.path, f.bytes, f.modified))
                .collect();
            files.sort();
            files
        };
        let on_disk = run(Vec::new());
        let in_map = run(vec![map]);
        let _ = fs::remove_dir_all(&base);

        // Three by name (the browser folder of another program is skipped) and two in its folder.
        assert_eq!(on_disk.len(), 5, "{on_disk:?}");
        assert!(on_disk.iter().any(|(path, ..)| path.ends_with("novo.dll")));
        assert_eq!(in_map, on_disk);
    }

    #[test]
    fn searching_a_map_discovers_direct_folder_created_after_map() {
        let base = test_dir().join(format!("analise-mapa-novo-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let local = base.join("AppData").join("Local");
        fs::create_dir_all(local.join("Outro")).unwrap();
        fs::write(local.join("Outro").join("nada.txt"), "x").unwrap();

        let none = AtomicBool::new(false);
        let map = Arc::new(crate::disk_map::scan_disk(&local, &none, &none, |_| {}).unwrap());

        // Created after the map snapshot was taken: must still be walked on disk.
        let new_app = local.join("NewApp");
        fs::create_dir_all(new_app.join("data")).unwrap();
        fs::write(new_app.join("app.exe"), "bin").unwrap();
        fs::write(new_app.join("data").join("settings.json"), "cfg").unwrap();

        let program = Program {
            name: "NewApp".into(),
            key: "newapp-teste".into(),
            location: new_app.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let run = |maps: Vec<Arc<crate::disk_map::DiskTree>>| {
            let request = ScanRequest {
                program: program.clone(),
                baseline: None,
                terms: vec![],
                extra: vec![],
                include_registry: false,
                exclude: base.join("dados"),
                background: false,
                maps,
                programs: Some(Vec::new()),
            };
            let snapshot = scan_at_roots(
                request,
                Arc::new(AtomicBool::new(false)),
                |_| {},
                vec![local.clone()],
            )
            .unwrap();
            let mut files: Vec<(String, u64, u64)> = snapshot
                .files
                .into_iter()
                .map(|f| (f.path, f.bytes, f.modified))
                .collect();
            files.sort();
            files
        };
        let on_disk = run(Vec::new());
        let in_map = run(vec![map]);
        let _ = fs::remove_dir_all(&base);

        assert_eq!(on_disk.len(), 2, "{on_disk:?}");
        assert!(in_map.iter().any(|(path, ..)| path.ends_with("app.exe")));
        assert!(in_map.iter().any(|(path, ..)| path.ends_with("settings.json")));
        assert_eq!(in_map, on_disk);
    }
}
