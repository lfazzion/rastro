use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    env, fs,
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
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

/// End offset of the first `.exe`-like extension followed by a separator or the end of the text.
/// ASCII-only comparison keeps offsets valid for the original string whatever the language.
pub fn executable_end(text: &str, extensions: &[&str]) -> Option<usize> {
    let lower = text.to_ascii_lowercase();
    extensions
        .iter()
        .flat_map(|ext| lower.match_indices(ext).map(|(pos, m)| pos + m.len()))
        .filter(|&end| {
            lower
                .as_bytes()
                .get(end)
                .is_none_or(|b| b.is_ascii_whitespace() || matches!(b, b',' | b'"'))
        })
        .min()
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

pub fn installed_steam_app_ids() -> HashSet<String> {
    let mut ids = HashSet::new();
    for lib in steam_library_roots() {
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
                ids.insert(id.to_owned());
            }
        }
    }
    ids
}

/// Detects leftover/ghost entries in the Windows `Uninstall` registry whose installation
/// directory (and Steam manifest or local uninstaller binary) no longer exist on disk.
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
            // If InstallLocation is empty or confirmed missing on a connected drive, it's a ghost entry.
            return loc_trimmed.is_empty() || loc_missing;
        }
        return false;
    }

    if !loc_missing {
        return false;
    }
    // For non-Steam apps with a missing InstallLocation, also verify the uninstaller binary
    // (if it points to a local file on a connected drive) is missing before marking stale.
    if let Some((exe, _)) = parse_uninstall_command(uninstall_string) {
        let exe_path = Path::new(&exe);
        let lower_name = exe_path
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_lowercase)
            .unwrap_or_default();
        if exe_path.is_absolute()
            && !matches!(lower_name.as_str(), "msiexec.exe" | "rundll32.exe" | "cmd.exe")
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

/// Discovered `(location, drive)` for MSI products that leave `InstallLocation` empty.
/// Results are cached in memory per compressed product GUID so refreshes are instant.
#[derive(Clone, Debug)]
pub struct MsiEnrichment {
    pub key: String,
    pub location: String,
    pub drive: String,
}

static MSI_CACHE: OnceLock<Mutex<HashMap<String, (String, String)>>> = OnceLock::new();

/// Uses Windows Installer's readable `UserData\...\Components` index to recover missing drives
/// and real install directories for MSI products. Intended to run on a background-priority thread.
pub fn resolve_msi_enrichments(
    apps: &[Program],
    force_refresh: bool,
    cancel: &AtomicBool,
) -> Vec<MsiEnrichment> {
    let cache = MSI_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if force_refresh {
        cache.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    let mut out = Vec::new();
    let mut uncached: HashMap<String, Vec<usize>> = HashMap::new();
    {
        let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        for (idx, app) in apps.iter().enumerate() {
            if app.stale || (!app.location.is_empty() && !app.drive.is_empty()) {
                continue;
            }
            if is_installer_cache_path(&app.uninstall_string) {
                continue;
            }
            let Some(compressed) = extract_msi_compressed_guid(&app.key, &app.uninstall_string)
            else {
                continue;
            };
            if let Some((cached_loc, cached_drv)) = guard.get(&compressed) {
                let loc = if app.location.is_empty()
                    && !cached_loc.is_empty()
                    && Path::new(cached_loc).is_dir()
                {
                    cached_loc.clone()
                } else {
                    String::new()
                };
                let drv = if app.drive.is_empty() {
                    cached_drv.clone()
                } else {
                    String::new()
                };
                if !loc.is_empty() || !drv.is_empty() {
                    out.push(MsiEnrichment {
                        key: app.key.clone(),
                        location: loc,
                        drive: drv,
                    });
                }
            } else {
                uncached.entry(compressed).or_default().push(idx);
            }
        }
    }
    if uncached.is_empty() || cancel.load(Ordering::Relaxed) {
        return out;
    }

    let mut drives: HashMap<String, HashMap<String, usize>> = HashMap::new();
    let mut dirs: HashMap<String, Vec<PathBuf>> = HashMap::new();
    let mut win_counts: HashMap<String, usize> = HashMap::new();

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
                for (val_name, val) in comp_key.enum_values().flatten() {
                    if val_name.len() != 32 {
                        continue;
                    }
                    let upper = val_name.to_ascii_uppercase();
                    if !uncached.contains_key(&upper) {
                        continue;
                    }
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
                    let cleaned = clean_path_str(&cleaned_raw);
                    let path = Path::new(&cleaned);
                    let Some(drv) = drive_label(path) else {
                        continue;
                    };
                    *drives
                        .entry(upper.clone())
                        .or_default()
                        .entry(drv)
                        .or_insert(0) += 1;
                    if is_windows_system_path(&cleaned) {
                        *win_counts.entry(upper).or_insert(0) += 1;
                    } else if !is_installer_cache_path(&cleaned) && !is_shared_msi_dir(&cleaned) {
                        let dir = if cleaned_raw.ends_with('\\') && path.is_dir() {
                            Some(path.to_path_buf())
                        } else {
                            path.parent().map(Path::to_path_buf)
                        };
                        if let Some(d) =
                            dir.filter(|d| useful_direct(&d.to_string_lossy()) && d.is_dir())
                        {
                            dirs.entry(upper).or_default().push(d);
                        }
                    }
                }
            }
        }
    }

    if cancel.load(Ordering::Relaxed) {
        return out;
    }

    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    for (compressed, indices) in uncached {
        let win_files = win_counts.get(&compressed).copied().unwrap_or(0);
        let cands = dirs.get(&compressed);
        let app_files = cands.map_or(0, Vec::len);
        // Redistributables whose bulk lives in `C:\Windows\System32` should keep `EstimatedSize`
        // rather than measuring a tiny auxiliary folder outside Windows.
        let resolved_loc = if app_files > 0 && app_files >= win_files {
            cands
                .and_then(|list| choose_msi_install_dir(list))
                .unwrap_or_default()
        } else {
            String::new()
        };
        let resolved_drv = if !resolved_loc.is_empty() {
            drive_label(Path::new(&resolved_loc)).unwrap_or_default()
        } else {
            drives
                .get(&compressed)
                .and_then(|counts| counts.iter().max_by_key(|(_, c)| *c))
                .map(|(d, _)| d.clone())
                .unwrap_or_default()
        };
        guard.insert(compressed, (resolved_loc.clone(), resolved_drv.clone()));
        for idx in indices {
            let app = &apps[idx];
            let loc = if app.location.is_empty() {
                resolved_loc.clone()
            } else {
                String::new()
            };
            let drv = if app.drive.is_empty() {
                resolved_drv.clone()
            } else {
                String::new()
            };
            if !loc.is_empty() || !drv.is_empty() {
                out.push(MsiEnrichment {
                    key: app.key.clone(),
                    location: loc,
                    drive: drv,
                });
            }
        }
    }
    out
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
    let steam_manifests = installed_steam_app_ids();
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
            let raw_location = key
                .get_value::<String, _>("InstallLocation")
                .unwrap_or_default();
            let raw_location = expand_env(raw_location.trim().trim_matches('"'));
            let uninstall_string = key
                .get_value::<String, _>("UninstallString")
                .unwrap_or_default();
            let uninstall_string = expand_env(uninstall_string.trim());
            let display_icon = key
                .get_value::<String, _>("DisplayIcon")
                .unwrap_or_default();
            let display_icon = expand_env(&display_icon);
            let system_component = key
                .get_value::<u32, _>("SystemComponent")
                .is_ok_and(|v| v != 0)
                || key.get_value::<String, _>("ParentKeyName").is_ok();
            let stale = !system_component
                && is_stale_uninstall_entry(
                    &name,
                    &raw_location,
                    &uninstall_string,
                    &steam_manifests,
                    has_steam_libs,
                );
            let raw_location_empty = clean_path_str(&raw_location).is_empty();
            let location = if stale {
                raw_location
            } else {
                resolve_program_location(&raw_location, &display_icon, &uninstall_string)
            };
            let size_target = if stale {
                String::new()
            } else {
                resolve_size_target(&location, &display_icon, &uninstall_string, &steam_installs)
            };
            if !stale && raw_location_empty && !location.is_empty() {
                inferred.push(apps.len());
            }
            let drive = resolve_program_drive(&location, &display_icon, &uninstall_string);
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
                registry_path: format!("{hive_name}\\{base}\\{name} [{flags}]"),
                uninstall_string,
                drive,
                system_component,
                stale,
                estimated_bytes: key
                    .get_value::<u32, _>("EstimatedSize")
                    .map_or(0, |kib| u64::from(kib) * 1024),
                size_target,
            });
        }
    }
    discard_shared_inferred_folders(&mut apps, &inferred);
    apps.extend(collect_epic_programs(&apps));
    apps.extend(collect_msix_programs(&apps));
    apps.extend(collect_local_programs(&apps));
    // HKCU shows up in both registry views: identical entries must be adjacent for `dedup_by`.
    apps.sort_by_cached_key(|a| (a.name.to_lowercase(), a.key.clone(), a.location.clone()));
    apps.dedup_by(|a, b| a.name == b.name && a.key == b.key && a.location == b.location);
    apps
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
            drive,
            system_component: false,
            stale: false,
            estimated_bytes: 0,
            size_target: String::new(),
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
            drive,
            system_component,
            stale: false,
            estimated_bytes: 0,
            size_target,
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
            drive,
            system_component: false,
            stale: false,
            estimated_bytes: 0,
            size_target: String::new(),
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
    [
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
    .collect()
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

fn walk_roots(
    roots: Vec<PathBuf>,
    matcher: &ScanMatcher,
    background: bool,
    cancel: &AtomicBool,
    progress: &impl Fn(String),
) -> Result<(WalkOutcome, usize), String> {
    let queue = FolderQueue::new(
        roots
            .into_iter()
            .filter(|r| {
                let lower = r.to_string_lossy().to_lowercase();
                !matcher.skips(&lower)
                    && fs::symlink_metadata(r).is_ok_and(|m| !m.file_type().is_symlink())
            })
            .map(|r| {
                let len = r.to_string_lossy().to_lowercase().len();
                (r, len)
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
    mut roots: Vec<PathBuf>,
) -> Result<Snapshot, String> {
    let ScanRequest {
        program,
        baseline,
        mut terms,
        extra,
        include_registry,
        exclude,
        background,
    } = req;
    let apps = installed();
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
    if !program.location.is_empty() {
        direct.push(program.location.clone());
    }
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
        direct.retain(|d| *d == program.location || !is_named(Path::new(d), &base));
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
    roots.extend(direct.iter().map(PathBuf::from));

    progress("Examinando pastas do usuário e do programa…".into());
    let matcher = ScanMatcher::new(&program, &exclude, &direct, &normalized_terms, &internal_names);
    let (walked, examined) =
        walk_roots(roots_without_overlap(roots), &matcher, background, &cancel, &progress)?;
    issues.extend(walked.issues);

    // Files named explicitly or known from the baseline may live outside the scanned roots.
    let mut found = walked.files;
    let mut seen: HashSet<String> = found.iter().map(|f| f.lower.clone()).collect();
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
    let registry = if include_registry {
        progress("Procurando referências no Registro do usuário…".into());
        let mut reg_terms = normalized_terms.clone();
        for name in &internal_names {
            let n = normalized(name);
            if n.len() >= 5 && !reg_terms.contains(&n) {
                reg_terms.push(n);
            }
        }
        scan_registry(&reg_terms, &cancel, &mut issues)?
    } else {
        Vec::new()
    };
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

pub fn scan_registry(
    terms: &[String],
    cancel: &AtomicBool,
    issues: &mut Vec<String>,
) -> Result<Vec<RegistryEntry>, String> {
    if terms.is_empty() {
        return Ok(Vec::new());
    }
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let mut pending = vec![("Software".to_owned(), 0usize)];
    let mut found = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut denied = 0usize;
    let mut depth_limited = 0usize;

    while let Some((path, depth)) = pending.pop() {
        if cancel.load(Ordering::Relaxed) {
            return Err("Análise cancelada.".into());
        }
        let Ok(key) = hkcu.open_subkey_with_flags(&path, KEY_READ) else {
            denied += 1;
            continue;
        };
        let full_path = format!("HKCU\\{path}");
        if matches_terms(&path, terms) {
            let dedup_key = (full_path.to_lowercase(), String::new());
            if seen.insert(dedup_key) {
                found.push(RegistryEntry {
                    path: full_path.clone(),
                    value_name: String::new(),
                    reason: "Nome da chave corresponde ao aplicativo".into(),
                });
            }
        }
        for (name, value) in key.enum_values().flatten() {
            let is_multi = value.vtype == REG_MULTI_SZ;
            let textual = matches!(value.vtype, REG_SZ | REG_EXPAND_SZ | REG_MULTI_SZ);
            let value_matched = matches_terms(&name, terms)
                || (textual
                    && decode_reg_utf16_segments(&value.bytes, is_multi)
                        .iter()
                        .any(|seg| matches_terms(seg, terms)));
            if value_matched {
                let dedup_key = (full_path.to_lowercase(), name.to_lowercase());
                if seen.insert(dedup_key) {
                    found.push(RegistryEntry {
                        path: full_path.clone(),
                        value_name: name,
                        reason: "Nome ou texto do valor corresponde ao aplicativo".into(),
                    });
                }
            }
        }
        if depth >= MAX_REGISTRY_DEPTH {
            depth_limited += 1;
            continue;
        }
        for sub in key.enum_keys().flatten() {
            pending.push((format!("{path}\\{sub}"), depth + 1));
        }
    }
    found.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.value_name.cmp(&b.value_name)));
    if denied > 0 {
        issues.push(format!(
            "Registro: {denied} chaves sem acesso. Não houve tentativa de elevar permissões."
        ));
    }
    if depth_limited > 0 {
        issues.push(format!(
            "Registro: {depth_limited} ramificações atingiram o limite de profundidade ({MAX_REGISTRY_DEPTH})."
        ));
    }
    Ok(found)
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
        let reg_path = one_line(&entry.path).replacen("HKCU\\", "HKEY_CURRENT_USER\\", 1);
        out.push_str(&format!("; [{reg_path}]\r\n"));
        if !entry.value_name.is_empty() {
            out.push_str(&format!(";   Valor: \"{}\" — {}\r\n", one_line(&entry.value_name), entry.reason));
        } else {
            out.push_str(&format!(";   Motivo: {}\r\n", entry.reason));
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
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(".tmp");
    let tmp = path.with_file_name(name);
    fs::write(&tmp, data)?;
    fs::rename(&tmp, path)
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

/// Launches the official interactive uninstaller registered by the program via `ShellExecuteW`
/// using the standard `"open"` verb (never silent uninstall, never forced silent elevation).
pub fn launch_uninstaller(program: &Program) -> Result<(), String> {
    use windows::{
        Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL},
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
    let args = HSTRING::from(args);

    // Shell extensions may need COM on the calling thread.
    let _com = ComApartment::enter();
    let res = unsafe {
        ShellExecuteW(
            None,
            w!("open"),
            &exe,
            &args,
            folder
                .as_ref()
                .map_or(PCWSTR::null(), |f| PCWSTR(f.as_ptr())),
            SW_SHOWNORMAL,
        )
    };
    let code = res.0 as isize;
    if code <= 32 {
        return Err(format!(
            "Não foi possível abrir o desinstalador oficial (código {code}). Tente pelo botão \"Apps do Windows\"."
        ));
    }
    Ok(())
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
        md.push_str(&format!(
            "- `{}` → `{}`: {}\n",
            r.path, r.value_name, r.reason
        ));
    }
    md.push_str("\n## Limites\n\nBusca por nome/caminho e inventário anterior; não há rastreamento em tempo real da instalação, análise completa de dependências ou garantia de cobertura total. Tamanhos são lógicos, não espaço alocado em disco. O Registro examinado para referências é HKCU\\Software (até 16 níveis); o inventário de programas também consulta HKLM. Todas as exclusões solicitadas pelo usuário passam exclusivamente pela Lixeira do Windows.\n\n");
    for issue in &snapshot.issues {
        md.push_str(&format!("- {issue}\n"));
    }
    fs::write(folder.join(format!("{stem}.md")), md).map_err(|e| e.to_string())?;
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
        assert!(report_md_path(&path).is_file());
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
        let (out, examined) = walk_roots(vec![base.clone()], &matcher, false, &cancel, &|_| {}).unwrap();
        let unique: HashSet<_> = out.files.iter().map(|f| &f.lower).collect();
        assert_eq!((out.files.len(), unique.len()), (66, 66));
        assert_eq!(examined, 66 + 11);
        cancel.store(true, Ordering::Relaxed);
        assert!(walk_roots(vec![base.clone()], &matcher, true, &cancel, &|_| {}).is_err());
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
        let entries = [RegistryEntry {
            path: "HKCU\\Software\\App\r\n[-HKEY_CURRENT_USER\\Software]".into(),
            value_name: "a\n\"b\"=\"c\"".into(),
            reason: "Teste".into(),
        }];
        let text = format_registry_export(&entries, "x\r\n[-HKEY_CURRENT_USER]");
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
}
