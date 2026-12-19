use crate::audit::{self, Program, RegistryEntry};
use crate::cleanup;
use crate::disk_map::{DiskNode, DiskTree, NodeId};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    env, fs,
    os::windows::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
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
    /// Publisher folder this group was found inside (`<Vendor>\<App>`). Such a group is never
    /// rated better than `Review`, also after its totals are recomputed.
    pub vendor_container: Option<String>,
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
        let (conf, reason) = classify_group(
            self.total_saves,
            self.has_exe,
            self.last_modified,
            self.vendor_container.as_deref(),
            audit::now(),
        );
        self.confidence = conf;
        self.reason = reason;
    }
}

#[derive(Clone, Debug)]
pub struct DeferredIgnored {
    pub path: PathBuf,
    pub location_label: String,
    pub key: String,
    pub display_name: String,
    pub detect_portable_exe: bool,
    pub vendor_container: Option<String>,
    pub is_steam_shadercache: bool,
}

#[derive(Clone, Debug)]
pub struct OrphanReport {
    pub groups: Vec<OrphanGroup>,
    pub stale_programs: Vec<Program>,
    /// Start Menu `.lnk` shortcuts whose target executable no longer exists on a connected drive.
    pub broken_shortcuts: Vec<PathBuf>,
    pub scanned_roots: usize,
    pub skipped_installed: usize,
    pub skipped_system: usize,
    pub skipped_ignored: usize,
    /// Groups ignored interactively during the current session, kept out of `groups` so undoing
    /// restores them immediately without re-measuring. Never offered for removal while here.
    pub ignored_groups: Vec<OrphanGroup>,
    /// Folders already ignored before the scan, recorded with zero disk measurement and lazily
    /// measured only if the user later un-ignores them.
    pub deferred_ignored: Vec<DeferredIgnored>,
    pub issues: Vec<String>,
}

impl OrphanReport {
    /// Drops the folders that no longer qualify, keeping group totals consistent.
    pub fn retain_folders(&mut self, keep: impl Fn(&OrphanFolder) -> bool) {
        for groups in [&mut self.groups, &mut self.ignored_groups] {
            for group in groups.iter_mut() {
                let before = group.folders.len();
                group.folders.retain(&keep);
                if group.folders.len() != before {
                    group.refresh_totals();
                }
            }
            groups.retain(|g| !g.folders.is_empty());
        }
    }

    /// Moves back to `groups` the ignored groups that `ignored` no longer covers, lazily
    /// measuring any deferred ignored folders from the last scan. Returns how many groups were
    /// restored.
    #[cfg(test)]
    pub fn restore_ignored(&mut self, ignored: &BTreeSet<String>) -> usize {
        self.restore_ignored_with_maps(ignored, &[])
    }

    /// Whether no longer ignoring `ignored` would bring back folders the scan left unmeasured.
    /// Measuring them takes a walk of the disk: the window starts a scan instead of freezing.
    pub fn restore_needs_measuring(&self, ignored: &BTreeSet<String>) -> bool {
        self.deferred_ignored
            .iter()
            .any(|d| !is_deferred_ignored(d, ignored))
    }

    /// Like [`Self::restore_ignored`], reusing fresh [`DiskTree`] maps when measuring deferred
    /// ignored folders. Measures on the calling thread: a window checks
    /// [`Self::restore_needs_measuring`] first.
    pub fn restore_ignored_with_maps(
        &mut self,
        ignored: &BTreeSet<String>,
        maps: &[&DiskTree],
    ) -> usize {
        let (back, still): (Vec<_>, Vec<_>) = std::mem::take(&mut self.ignored_groups)
            .into_iter()
            .partition(|g| !is_ignored(g, ignored));
        self.ignored_groups = still;
        let moved_from_groups = back.len();
        self.skipped_ignored = self
            .skipped_ignored
            .saturating_sub(back.iter().map(|g| g.folders.len()).sum());
        for group in back {
            self.offer(group);
        }

        let (to_restore, still_deferred): (Vec<_>, Vec<_>) =
            std::mem::take(&mut self.deferred_ignored)
                .into_iter()
                .partition(|d| !is_deferred_ignored(d, ignored));
        self.deferred_ignored = still_deferred;
        if to_restore.is_empty() {
            return moved_from_groups;
        }
        self.skipped_ignored = self.skipped_ignored.saturating_sub(to_restore.len());

        let live: Vec<DeferredIgnored> = to_restore
            .into_iter()
            .filter(|d| {
                fs::symlink_metadata(&d.path).is_ok_and(|meta| {
                    meta.is_dir()
                        && !meta.file_type().is_symlink()
                        && !cleanup::is_unsafe_reparse(&d.path, meta.file_attributes())
                })
            })
            .collect();
        if live.is_empty() {
            return moved_from_groups;
        }

        let never_cancel = AtomicBool::new(false);
        let measure_inputs: Vec<(PathBuf, bool)> = live
            .iter()
            .map(|d| (d.path.clone(), d.detect_portable_exe))
            .collect();
        let Ok(measured_all) =
            measure_candidates_parallel(&measure_inputs, maps, &never_cancel, &mut self.issues)
        else {
            return moved_from_groups;
        };

        struct PendingDeferred {
            display_name: String,
            vendor_container: Option<String>,
            all_shadercache: bool,
            folders: Vec<OrphanFolder>,
        }
        let mut grouped: BTreeMap<String, PendingDeferred> = BTreeMap::new();
        for (item, measured) in live.into_iter().zip(measured_all) {
            let folder = OrphanFolder {
                path: item.path,
                location_label: item.location_label,
                bytes: measured.bytes,
                files: measured.files,
                saves: measured.saves,
                has_exe: !item.is_steam_shadercache && measured.has_exe,
                last_modified: measured.last_modified,
                preview: measured.preview,
                maybe_installed: false,
            };
            grouped
                .entry(item.key)
                .and_modify(|pending| {
                    if pending.vendor_container.is_none() {
                        pending.vendor_container.clone_from(&item.vendor_container);
                    }
                    pending.all_shadercache &= item.is_steam_shadercache;
                    pending.folders.push(folder.clone());
                })
                .or_insert_with(|| PendingDeferred {
                    display_name: item.display_name,
                    vendor_container: item.vendor_container,
                    all_shadercache: item.is_steam_shadercache,
                    folders: vec![folder],
                });
        }

        let now_ts = audit::now();
        let mut moved_from_deferred = 0usize;
        for (key, mut pending) in grouped {
            pending.folders.sort_by_key(|a| std::cmp::Reverse(a.bytes));
            let total_bytes = pending.folders.iter().map(|f| f.bytes).sum();
            let total_files = pending.folders.iter().map(|f| f.files).sum();
            let total_saves = pending.folders.iter().map(|f| f.saves).sum();
            let has_exe = pending.folders.iter().any(|f| f.has_exe);
            let last_modified = pending
                .folders
                .iter()
                .map(|f| f.last_modified)
                .max()
                .unwrap_or(0);
            let (confidence, reason) = if pending.all_shadercache {
                (
                    Confidence::Likely,
                    "Cache de shaders da Steam sem o jogo instalado.".into(),
                )
            } else {
                classify_group(
                    total_saves,
                    has_exe,
                    last_modified,
                    pending.vendor_container.as_deref(),
                    now_ts,
                )
            };
            self.offer(OrphanGroup {
                key,
                display_name: pending.display_name,
                folders: pending.folders,
                total_bytes,
                total_files,
                total_saves,
                has_exe,
                last_modified,
                confidence,
                reason,
                vendor_container: pending.vendor_container,
            });
            moved_from_deferred += 1;
        }

        moved_from_groups + moved_from_deferred
    }

    /// Puts `group` among those offered, joined with one of the same name if there is one: some of
    /// its folders may have been ignored by their own name and others not.
    pub fn offer(&mut self, group: OrphanGroup) {
        merge_group(&mut self.groups, group);
        self.groups.sort_by_key(|g| std::cmp::Reverse(g.total_bytes));
    }

    /// Moves every offered group named `key` to `ignored_groups`, joined in one, and returns it.
    pub fn ignore(&mut self, key: &str) -> Option<OrphanGroup> {
        let (gone, kept): (Vec<_>, Vec<_>) =
            std::mem::take(&mut self.groups).into_iter().partition(|g| g.key == key);
        self.groups = kept;
        let mut gone = gone.into_iter();
        let mut joined = gone.next()?;
        for group in gone {
            merge_folders(&mut joined, group);
        }
        self.skipped_ignored += joined.folders.len();
        merge_group(&mut self.ignored_groups, joined.clone());
        Some(joined)
    }
}

fn merge_group(groups: &mut Vec<OrphanGroup>, group: OrphanGroup) {
    match groups.iter_mut().find(|g| g.key == group.key) {
        Some(existing) => merge_folders(existing, group),
        None => groups.push(group),
    }
}

fn merge_folders(into: &mut OrphanGroup, from: OrphanGroup) {
    for folder in from.folders {
        if !into.folders.iter().any(|f| f.path == folder.path) {
            into.folders.push(folder);
        }
    }
    if into.vendor_container.is_none() {
        into.vendor_container = from.vendor_container;
    }
    into.folders.sort_by_key(|f| std::cmp::Reverse(f.bytes));
    into.refresh_totals();
}

/// The rule of the scan: a folder is ignored by its key or by its own name.
fn is_ignored(group: &OrphanGroup, ignored: &BTreeSet<String>) -> bool {
    ignored.contains(&group.key)
        || group.folders.iter().any(|f| {
            f.path.file_name().is_some_and(|name| {
                let name = name.to_string_lossy();
                ignored.contains(&audit::normalized(&name))
                    || ignored.contains(&audit::normalized(&strip_aux_suffix(&name)))
            })
        })
}

fn is_deferred_ignored(item: &DeferredIgnored, ignored: &BTreeSet<String>) -> bool {
    ignored.contains(&item.key)
        || ignored.contains(&audit::normalized(&item.display_name))
        || item.path.file_name().is_some_and(|name| {
            let name = name.to_string_lossy();
            ignored.contains(&audit::normalized(&name))
                || ignored.contains(&audit::normalized(&strip_aux_suffix(&name)))
        })
}

#[derive(Clone, Debug)]
pub struct NameSearchResult {
    pub query: String,
    pub folders: Vec<OrphanFolder>,
    pub loose_files: Vec<LooseFile>,
    pub registry: Vec<RegistryEntry>,
    pub registry_searched: bool,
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
    pub broken_shortcuts: Vec<PathBuf>,
    /// Normalized names of programs known to be gone: stale uninstall entries, Steam titles
    /// marked uninstalled, removed Epic installs. The only evidence that lets a subfolder of a
    /// publisher with installed programs be offered as a leftover.
    pub dead_app_names: HashSet<String>,
}

impl InstalledFootprint {
    pub fn collect(apps: &[Program]) -> Self {
        let mut fp = Self::default();
        let mut stale_keys = HashSet::new();
        for app in apps {
            if app.stale {
                stale_keys.insert(app.key.to_lowercase());
                fp.add_dead_name(&app.name);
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
        fp.collect_steam_uninstalled();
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
            if app.stale {
                fp.add_dead_name(&app.name);
                continue;
            }
            fp.add_name(&app.name);
            fp.add_publisher(&app.publisher);
            fp.add_token(&app.key);
            fp.add_installed_path(&app.location);
        }
        fp
    }

    /// Records a program that is known to be uninstalled. Only full names are kept (never a
    /// first word), so a dead "Pyre" cannot vouch for a "PyreSync" folder.
    fn add_dead_name(&mut self, raw: &str) {
        for candidate in [
            raw,
            raw.split('(').next().unwrap_or(raw),
            &strip_aux_suffix(raw),
        ] {
            let n = audit::normalized(candidate);
            if n.len() >= 4 {
                self.dead_app_names.insert(n);
            }
        }
    }

    /// Positive evidence that the program behind `raw_folder_name` was uninstalled: the folder
    /// name is exactly the name of a dead program and of no installed one.
    fn matches_dead_app_name(&self, raw_folder_name: &str) -> bool {
        folder_variants(raw_folder_name).iter().any(|v| {
            v.len() >= 4 && self.dead_app_names.contains(v) && !self.exact_tokens.contains(v)
        })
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
                    | "services"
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
                    | "component"
                    | "components"
                    | "control"
                    | "security"
                    | "computer"
                    | "administrative"
                    | "configuration"
                    | "config"
                    | "command"
                    | "developer"
                    | "documentation"
                    | "memory"
                    | "performance"
                    | "print"
                    | "readme"
                    | "registry"
                    | "release"
                    | "report"
                    | "resource"
                    | "sample"
                    | "samples"
                    | "software"
                    | "standard"
                    | "network"
                    | "storage"
                    | "backup"
                    | "setup"
                    | "local"
                    | "shared"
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
            let local = PathBuf::from(p);
            dirs.push(local.join("Programs"));
        }
        if let Some(p) = env::var_os("USERPROFILE") {
            let home = PathBuf::from(p);
            dirs.push(home.join("scoop").join("apps"));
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
                .filter_entry(|e| {
                    if e.depth() == 0 || !e.file_type().is_dir() {
                        return true;
                    }
                    let Some(name) = e.file_name().to_str() else {
                        return true;
                    };
                    !matches!(
                        name.to_ascii_lowercase().as_str(),
                        "administrative tools"
                            | "windows administrative tools"
                            | "system tools"
                            | "windows system"
                            | "accessories"
                            | "windows accessories"
                            | "accessibility"
                            | "windows ease of access"
                            | "maintenance"
                            | "windows powershell"
                            | "ferramentas administrativas"
                            | "acessórios do windows"
                            | "sistema do windows"
                    )
                })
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
                if lower_stem.contains("uninstall")
                    || lower_stem.contains("desinstal")
                    || lower_stem.starts_with("documentation")
                    || lower_stem.starts_with("release notes")
                    || lower_stem == "readme"
                {
                    continue;
                }
                match resolve_lnk_target(path) {
                    LnkResolution::Valid(target) => {
                        if audit::is_windows_system_path(&target) {
                            continue;
                        }
                        self.add_name(stem);
                        self.add_installed_path(&target);
                    }
                    LnkResolution::Broken(target) => {
                        // Stale Start Menu shortcut pointing to a deleted executable on a connected
                        // fixed drive — do not let it mask real leftovers, and record it for review.
                        if is_path_on_connected_fixed_drive(&target) {
                            self.broken_shortcuts.push(path.to_path_buf());
                        }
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
            under("LOCALAPPDATA", &["pipx", "pipx", "venvs"]),
            under("APPDATA", &["uv", "tools"]),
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

    /// Steam keeps `HKCU\Software\Valve\Steam\Apps\<id>` for titles it has known, with
    /// `Installed` = 0 once a title is uninstalled. A title without a manifest in any library
    /// and explicitly marked uninstalled is evidence that its data folders are leftovers.
    fn collect_steam_uninstalled(&mut self) {
        let Ok(apps) = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags(r"Software\Valve\Steam\Apps", KEY_READ)
        else {
            return;
        };
        let installed = audit::installed_steam_app_ids();
        for id in apps.enum_keys().flatten() {
            if installed.contains(&id) {
                continue;
            }
            let Ok(key) = apps.open_subkey_with_flags(&id, KEY_READ) else {
                continue;
            };
            // A missing flag proves nothing (e.g. a library on a disconnected drive).
            if key.get_value::<u32, _>("Installed").ok() != Some(0) {
                continue;
            }
            if let Ok(name) = key.get_value::<String, _>("Name") {
                self.add_dead_name(&name);
            }
        }
    }

    /// Names that identify an Epic install that is gone: its install folder and launch folder.
    fn add_dead_epic_entry(&mut self, entry: &EpicV2FootprintEntry) {
        if let Some(leaf) = Path::new(&entry.dir).file_name().and_then(|s| s.to_str()) {
            self.add_dead_name(leaf);
        }
        if let Some(first_seg) = entry.launch_executable.split(['/', '\\']).next()
            && first_seg.len() >= 4
            && !is_generic_game_subdir(first_seg)
        {
            self.add_dead_name(first_seg);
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
                            // Gone from a drive that is connected: the game was removed.
                            if install_loc.is_some_and(is_path_on_connected_fixed_drive) {
                                for field in ["DisplayName", "AppName", "MainGameAppName"] {
                                    if let Some(s) = val.get(field).and_then(|v| v.as_str()) {
                                        self.add_dead_name(s);
                                    }
                                }
                            }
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
        // Replays append-only events so uninstalled/deleted games do not hide real leftovers.
        if let Some(local) = env::var_os("LOCALAPPDATA") {
            let jsonl = PathBuf::from(local)
                .join("com.epicgames.eglv2")
                .join("installations.jsonl");
            if let Ok(text) = fs::read_to_string(&jsonl) {
                let (live, removed) = replay_epic_v2(&text);
                for entry in &removed {
                    self.add_dead_epic_entry(entry);
                }
                for entry in live {
                    let dir_path = Path::new(&entry.dir);
                    if !dir_path.is_dir() {
                        if is_path_on_connected_fixed_drive(&entry.dir) {
                            self.add_dead_epic_entry(&entry);
                        }
                        continue;
                    }
                    self.add_game_dir_tokens(dir_path);
                    if !entry.artifact_id.is_empty() {
                        self.add_name(&entry.artifact_id);
                    }
                    if let Some(first_seg) = entry.launch_executable.split(['/', '\\']).next()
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
        // 2. Vendor/Studio wrapper folders (e.g. ESTUDIO\EstudioData\com.estudio.jogo2global
        // or AppData\LocalLow\Expedire\Pituna) within depth 2 matching an installed app name.
        // Never drill inside reverse-DNS single-app folders (`com.foo.bar`) or Chromium/WebView2
        // internal cache directories (`EBWebView`, `Crashpad`, `User Data`, etc.).
        let lower_root = raw_folder_name.to_ascii_lowercase();
        let is_rdns_single_app = lower_root.starts_with("com.")
            || lower_root.starts_with("dev.")
            || lower_root.starts_with("org.")
            || lower_root.starts_with("io.")
            || lower_root.starts_with("net.")
            || lower_root.starts_with("app.");
        if !is_rdns_single_app {
            for entry in WalkDir::new(folder_path)
                .min_depth(1)
                .max_depth(2)
                .follow_links(false)
                .into_iter()
                .filter_entry(|e| {
                    if e.depth() == 0 {
                        return true;
                    }
                    if !e.file_type().is_dir() {
                        return false;
                    }
                    let Some(name) = e.file_name().to_str() else {
                        return false;
                    };
                    !matches!(
                        audit::normalized(name).as_str(),
                        "ebwebview"
                            | "webview2"
                            | "crashpad"
                            | "userdata"
                            | "codecache"
                            | "gpucache"
                            | "grshadercache"
                            | "shadercache"
                            | "localstorage"
                            | "indexeddb"
                            | "sessionstorage"
                            | "blobstorage"
                            | "network"
                            | "dictionaries"
                            | "widevinecdm"
                            | "componentcrxcache"
                            | "extensionscrxcache"
                    )
                })
                .flatten()
            {
                if !entry.file_type().is_dir() {
                    continue;
                }
                if let Some(sub_name) = entry.file_name().to_str()
                    && !is_generic_game_subdir(sub_name)
                    && !is_protected_folder(sub_name)
                    && !is_vendor_internal_subdir(sub_name)
                    && self.matches_installed_app_name(sub_name)
                {
                    return true;
                }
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

    /// True when `raw_folder_name` matches a known publisher/vendor wrapper (not a single app's
    /// own install folder, reverse-DNS bundle ID, or browser vendor) so depth-2 sibling apps can
    /// be inspected safely.
    fn is_multi_app_vendor_container(&self, folder_path: &Path, raw_folder_name: &str) -> bool {
        let lower_raw = raw_folder_name.to_ascii_lowercase();
        if lower_raw.starts_with("com.")
            || lower_raw.starts_with("dev.")
            || lower_raw.starts_with("org.")
            || lower_raw.starts_with("io.")
            || lower_raw.starts_with("net.")
            || lower_raw.starts_with("app.")
        {
            return false;
        }
        let folder_str = folder_path.to_string_lossy();
        if self
            .installed_paths
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&folder_str))
        {
            return false;
        }
        let norm = audit::normalized(raw_folder_name);
        if norm.len() < 4
            || matches!(
                norm.as_str(),
                "google"
                    | "mozilla"
                    | "bravesoftware"
                    | "operasoftware"
                    | "vivaldi"
                    | "zen"
                    | "chromium"
                    | "microsoft"
                    | "windows"
            )
        {
            return false;
        }
        // If an installed app directly bears this folder name (or is contained in it),
        // it is an app folder rather than a multi-app vendor container.
        if self
            .app_names
            .iter()
            .any(|app| app == &norm || (app.len() >= 5 && norm.contains(app.as_str())))
        {
            return false;
        }
        // Require an exact normalized publisher match so app-specific folders never qualify.
        self.publishers.iter().any(|pub_name| pub_name == &norm)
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
    Broken(String),
    NoFile,
}

#[derive(Debug, PartialEq, Eq)]
struct EpicV2FootprintEntry {
    dir: String,
    artifact_id: String,
    launch_executable: String,
}

/// Replays Epic Games Launcher v2 `installations.jsonl`, discarding entries marked
/// `deleted`, `removed`, or `uninstalled`.
#[cfg(test)]
fn parse_epic_v2_footprint(text: &str) -> Vec<EpicV2FootprintEntry> {
    replay_epic_v2(text).0
}

/// Replays Epic Games Launcher v2 `installations.jsonl` into `(live, removed)` installs. A
/// removed install keeps its last known data; it leaves the list if it is installed again.
fn replay_epic_v2(text: &str) -> (Vec<EpicV2FootprintEntry>, Vec<EpicV2FootprintEntry>) {
    let mut latest: HashMap<String, EpicV2FootprintEntry> = HashMap::new();
    let mut removed_entries: HashMap<String, EpicV2FootprintEntry> = HashMap::new();
    let mut fallback_idx = 0usize;
    for line in text.lines() {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let key = val
            .get("installationId")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .unwrap_or_else(|| {
                fallback_idx += 1;
                format!("__anon_{fallback_idx}")
            });
        let removed = val.get("deleted").and_then(|v| v.as_bool()).unwrap_or(false)
            || val.get("removed").and_then(|v| v.as_bool()).unwrap_or(false)
            || val
                .get("uninstalled")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
        if removed {
            if let Some(gone) = latest.remove(&key) {
                removed_entries.insert(key, gone);
            }
            continue;
        }
        let Some(dir) = val.get("dir").and_then(|v| v.as_str()) else {
            continue;
        };
        removed_entries.remove(&key);
        latest.insert(
            key,
            EpicV2FootprintEntry {
                dir: audit::clean_path_str(dir),
                artifact_id: val
                    .get("artifactId")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
                launch_executable: val
                    .get("launchExecutable")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
            },
        );
    }
    (
        latest.into_values().collect(),
        removed_entries.into_values().collect(),
    )
}

/// Subfolders that belong to vendor-wide infrastructure or an app's internal layout and must
/// never be flagged as standalone orphaned apps during depth-2 vendor container scans.
fn is_vendor_internal_subdir(name: &str) -> bool {
    if is_protected_folder(name) || is_generic_game_subdir(name) {
        return true;
    }
    let n = audit::normalized(name);
    if n.len() < 4
        || n.starts_with("dawn")
        || n.starts_with("gpu")
        || n.starts_with("crash")
        || n.starts_with("temp")
        || n.starts_with("log")
        || n.starts_with("cache")
        || n.starts_with("shader")
        || n.starts_with("update")
    {
        return true;
    }
    matches!(
        n.as_str(),
        "common"
            | "shared"
            | "runtime"
            | "runtimes"
            | "telemetry"
            | "settings"
            | "profile"
            | "profiles"
            | "default"
            | "extensions"
            | "packages"
            | "licenses"
            | "license"
            | "fonts"
            | "tools"
            | "webview"
            | "ebwebview"
            | "dxcache"
            | "grshadercache"
            | "blobstorage"
            | "indexeddb"
            | "localstorage"
            | "sessionstorage"
            | "network"
            | "serviceworker"
            | "codecache"
            | "storage"
            | "metadata"
            | "manifests"
            | "components"
            | "services"
            | "client"
            | "launcher"
            | "account"
            | "accounts"
            | "cloud"
            | "sync"
            | "analytics"
            | "metrics"
            | "feedback"
            | "reports"
            | "dumps"
            | "staging"
            | "downloads"
            // Shared multi-app suite infrastructure (Adobe, JetBrains, Autodesk, Razer)
            | "oobe"
            | "cameraraw"
            | "uxp"
            | "cep"
            | "color"
            | "typesupport"
            | "linguistics"
            | "dynamiclinkmediaserver"
            | "ptx"
            | "toolbox"
            | "consentoptions"
            | "permanentdeviceid"
            | "adlm"
            | "genuineservice"
            | "webdeploy"
            | "synapse3"
            | "razercentral"
            | "gamemanager"
    )
}

fn is_path_on_connected_fixed_drive(path: &str) -> bool {
    use windows::{Win32::Storage::FileSystem::GetDriveTypeW, core::HSTRING};
    const DRIVE_FIXED: u32 = 3;
    let cleaned = audit::clean_path_str(path);
    let b = cleaned.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return false;
    }
    let root = format!("{}:\\", (b[0] as char).to_ascii_uppercase());
    let root_h = HSTRING::from(&root);
    let is_fixed = unsafe { GetDriveTypeW(&root_h) == DRIVE_FIXED };
    is_fixed && matches!(Path::new(&root).try_exists(), Ok(true))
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
        if expanded.is_empty() || expanded.contains('%') {
            return LnkResolution::NoFile;
        }
        if !matches!(Path::new(&expanded).try_exists(), Ok(false)) {
            return LnkResolution::Valid(expanded);
        }
        // Check 32-bit / 64-bit Program Files mirror before calling a shortcut broken.
        let lower = expanded.to_ascii_lowercase();
        let mirror = if let Some(pos) = lower.find(r"\program files\") {
            Some(format!(
                r"{}\Program Files (x86)\{}",
                &expanded[..pos],
                &expanded[pos + r"\program files\".len()..]
            ))
        } else {
            lower.find(r"\program files (x86)\").map(|pos| {
                format!(
                    r"{}\Program Files\{}",
                    &expanded[..pos],
                    &expanded[pos + r"\program files (x86)\".len()..]
                )
            })
        };
        if let Some(m) = mirror
            && !matches!(Path::new(&m).try_exists(), Ok(false))
        {
            return LnkResolution::Valid(m);
        }
        LnkResolution::Broken(expanded)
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

/// `classify`, plus the rule that a subfolder found inside a publisher's folder always asks for
/// review: the publisher still has a program installed.
fn classify_group(
    saves: usize,
    has_exe: bool,
    last_modified: u64,
    vendor_container: Option<&str>,
    now: u64,
) -> (Confidence, String) {
    let (confidence, reason) = classify(saves, has_exe, last_modified, now);
    match vendor_container {
        Some(vendor) if confidence == Confidence::Likely => (
            Confidence::Review,
            format!(
                "Programa desinstalado, mas a pasta fica dentro da pasta do fabricante \"{vendor}\", que ainda tem programas instalados. Revise antes de remover."
            ),
        ),
        _ => (confidence, reason),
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

fn meta_mtime_secs(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Attempts to measure `path` from the freshest complete [`DiskTree`] in `maps` instead of
/// walking the full subtree on disk. Returns `None` if no complete map covers `path`, if
/// `path` is missing or an unsafe reparse point, or if a quick freshness check sees entries
/// modified or changed after `tree.scanned_at`.
fn measure_folder_from_maps(
    path: &Path,
    maps: &[&DiskTree],
    detect_portable_exe: bool,
) -> Option<MeasuredFolder> {
    if maps.is_empty() {
        return None;
    }
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_dir()
        || meta.file_type().is_symlink()
        || cleanup::is_unsafe_reparse(path, meta.file_attributes())
    {
        return None;
    }

    let target_str = audit::clean_path_str(&path.to_string_lossy());
    let (tree, root_id) = maps
        .iter()
        .copied()
        .filter(|t| audit::inside(&target_str, &t.root_path.to_string_lossy()))
        .filter_map(|t| {
            let id = t.find_path(path)?;
            let node = t.node(id)?;
            (node.is_dir() && !node.partial()).then_some((t, id))
        })
        .max_by_key(|(t, _)| t.scanned_at)?;
    let root_node = tree.node(root_id)?;

    let mut latest = meta_mtime_secs(&meta);
    // The scan started before it finished: anything newer than its start may be missing.
    let read_from = tree.scanned_at.saturating_sub(tree.elapsed_ms / 1000);
    if latest > read_from {
        return None;
    }

    // Shallow depth-1 check: detect added/removed/modified direct children and capture depth-1 mtime.
    let entries = fs::read_dir(path).ok()?;
    let mut disk_d1_count = 0usize;
    for entry in entries {
        let entry = entry.ok()?;
        let entry_path = entry.path();
        // From the folder listing itself: no extra call per entry.
        let em = entry.metadata().ok()?;
        if em.file_type().is_symlink()
            || cleanup::is_unsafe_reparse(&entry_path, em.file_attributes())
        {
            continue;
        }
        disk_d1_count += 1;
        let mtime = meta_mtime_secs(&em);
        if mtime > read_from {
            return None;
        }
        latest = latest.max(mtime);
    }
    let top_children = tree.children_of(root_id);
    if disk_d1_count != top_children.len() {
        return None;
    }

    let root_in_save = cleanup::is_game_save(path);
    let mut top_buckets: Vec<PreviewEntry> = Vec::with_capacity(top_children.len());
    let mut saves = 0usize;
    let mut has_exe = false;
    let check_all_deep_mtimes = root_node.files <= 32 && root_node.dirs() <= 32;
    let mut extra_stat_ids: Vec<NodeId> = Vec::new();
    let mut stack: Vec<(NodeId, usize, bool, usize)> = Vec::new();

    for &cid in top_children {
        let Some(cnode) = tree.node(cid) else {
            continue;
        };
        let cname = tree.node_name(cid);
        let is_dir = cnode.is_dir();
        let bucket_idx = top_buckets.len();
        top_buckets.push(PreviewEntry {
            name: cname.to_owned(),
            is_dir,
            bytes: cnode.bytes,
            files: cnode.files as usize,
            has_saves: false,
        });
        if is_dir {
            let child_in_save = root_in_save || is_save_dir_name(cname);
            stack.push((cid, 1, child_in_save, bucket_idx));
        } else {
            let is_save = root_in_save || is_save_file_name(cname);
            if is_save {
                saves += 1;
                top_buckets[bucket_idx].has_saves = true;
            }
            if detect_portable_exe
                && !has_exe
                && Path::new(cname)
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
            {
                has_exe = true;
            }
        }
    }

    while let Some((dir_id, dir_depth, in_save_dir, bucket_idx)) = stack.pop() {
        let entry_depth = dir_depth + 1;
        if in_save_dir
            && !(detect_portable_exe && !has_exe && entry_depth <= 2)
            && !check_all_deep_mtimes
        {
            if let Some(fcount) = tree.node(dir_id).map(|n| n.files as usize)
                && fcount > 0
            {
                saves += fcount;
                top_buckets[bucket_idx].has_saves = true;
            }
            continue;
        }
        for &cid in tree.children_of(dir_id) {
            let Some(cnode) = tree.node(cid) else {
                continue;
            };
            let cname = tree.node_name(cid);
            if cnode.is_dir() {
                if check_all_deep_mtimes {
                    extra_stat_ids.push(cid);
                }
                let child_in_save = in_save_dir || is_save_dir_name(cname);
                stack.push((cid, entry_depth, child_in_save, bucket_idx));
            } else {
                if check_all_deep_mtimes {
                    extra_stat_ids.push(cid);
                }
                let is_save = in_save_dir || is_save_file_name(cname);
                if is_save {
                    saves += 1;
                    top_buckets[bucket_idx].has_saves = true;
                }
                if detect_portable_exe
                    && !has_exe
                    && entry_depth <= 2
                    && Path::new(cname)
                        .extension()
                        .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
                {
                    has_exe = true;
                }
            }
        }
    }

    if !check_all_deep_mtimes {
        // Sample the largest deep files and largest depth-2 subdirectories to detect
        // post-scan edits or recent activity without walking large subtrees on disk.
        for (fid, _) in tree.largest_files(root_id, PREVIEW_LIMIT, "") {
            if tree.node(fid).and_then(DiskNode::parent) != Some(root_id) {
                extra_stat_ids.push(fid);
            }
        }
        let mut sampled_d2_dirs = 0usize;
        'outer: for &cid in top_children {
            let Some(cnode) = tree.node(cid) else {
                continue;
            };
            if !cnode.is_dir() {
                continue;
            }
            let mut per_dir = 0usize;
            for &gcid in tree.children_of(cid) {
                if tree.node(gcid).is_some_and(DiskNode::is_dir) {
                    extra_stat_ids.push(gcid);
                    per_dir += 1;
                    sampled_d2_dirs += 1;
                    if sampled_d2_dirs >= 16 {
                        break 'outer;
                    }
                    if per_dir >= 4 {
                        break;
                    }
                }
            }
        }
    }

    for id in extra_stat_ids {
        let entry_path = tree.full_path(id);
        let em = fs::symlink_metadata(&entry_path).ok()?;
        if em.file_type().is_symlink()
            || cleanup::is_unsafe_reparse(&entry_path, em.file_attributes())
        {
            return None;
        }
        let mtime = meta_mtime_secs(&em);
        if mtime > read_from {
            return None;
        }
        latest = latest.max(mtime);
    }

    top_buckets.sort_by(|a, b| {
        b.bytes
            .cmp(&a.bytes)
            .then_with(|| b.files.cmp(&a.files))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    top_buckets.truncate(PREVIEW_LIMIT);

    // The map keeps no dates, and in a large folder only some were looked up. When nothing else
    // asks for a review, the date alone decides between "provável" and "revisar: uso recente",
    // the safety net for a portable program still in use: then only the disk can answer.
    if !check_all_deep_mtimes
        && saves == 0
        && !has_exe
        && latest.saturating_add(RECENT_USE_SECONDS) <= audit::now()
    {
        return None;
    }

    Some(MeasuredFolder {
        bytes: root_node.bytes,
        files: root_node.files as usize,
        saves,
        has_exe,
        last_modified: latest,
        preview: top_buckets,
    })
}

fn measure_folder_with_maps(
    path: &Path,
    detect_portable_exe: bool,
    maps: &[&DiskTree],
    cancel: &AtomicBool,
    issues: &mut Vec<String>,
) -> Result<MeasuredFolder, String> {
    if cancel.load(Ordering::Relaxed) {
        return Err("Varredura cancelada.".into());
    }
    if let Some(measured) = measure_folder_from_maps(path, maps, detect_portable_exe) {
        return Ok(measured);
    }
    measure_folder(path, detect_portable_exe, cancel, issues)
}

#[cfg(test)]
pub fn scan_orphans(
    apps: &[Program],
    ignored: &BTreeSet<String>,
    cancel: Arc<AtomicBool>,
    progress: impl Fn(String),
    exclude: &Path,
) -> Result<OrphanReport, String> {
    progress("Mapeando programas, atalhos, Store, Steam, Epic, GOG e Xbox…".into());
    let footprint = InstalledFootprint::collect(apps);
    scan_orphans_with(apps, &footprint, ignored, cancel, progress, exclude)
}

/// `scan_orphans` with the footprint of `apps` already collected, so the window can keep it for
/// the name search.
#[cfg(test)]
pub fn scan_orphans_with(
    apps: &[Program],
    footprint: &InstalledFootprint,
    ignored: &BTreeSet<String>,
    cancel: Arc<AtomicBool>,
    progress: impl Fn(String),
    exclude: &Path,
) -> Result<OrphanReport, String> {
    scan_orphans_with_maps(apps, footprint, ignored, &[], cancel, progress, exclude)
}

/// Scans orphan folders reusing fresh [`DiskTree`] maps when measuring candidate folders.
pub fn scan_orphans_with_maps(
    apps: &[Program],
    footprint: &InstalledFootprint,
    ignored: &BTreeSet<String>,
    maps: &[&DiskTree],
    cancel: Arc<AtomicBool>,
    progress: impl Fn(String),
    exclude: &Path,
) -> Result<OrphanReport, String> {
    scan_orphans_with_inner(apps, footprint, ignored, maps, cancel, progress, exclude, true)
}

/// Scans orphan folders for the command line: skips collecting deferred ignored entries since the
/// CLI does not offer interactive un-ignoring of groups, and reuses fresh [`DiskTree`] maps.
pub fn scan_orphans_for_cli_with_maps(
    apps: &[Program],
    ignored: &BTreeSet<String>,
    maps: &[&DiskTree],
    cancel: Arc<AtomicBool>,
    progress: impl Fn(String),
    exclude: &Path,
) -> Result<OrphanReport, String> {
    progress("Mapeando programas, atalhos, Store, Steam, Epic, GOG e Xbox…".into());
    let footprint = InstalledFootprint::collect(apps);
    scan_orphans_with_inner(apps, &footprint, ignored, maps, cancel, progress, exclude, false)
}

#[allow(clippy::too_many_arguments)]
fn scan_orphans_with_inner(
    apps: &[Program],
    footprint: &InstalledFootprint,
    ignored: &BTreeSet<String>,
    maps: &[&DiskTree],
    cancel: Arc<AtomicBool>,
    progress: impl Fn(String),
    exclude: &Path,
    collect_ignored: bool,
) -> Result<OrphanReport, String> {
    let roots = orphan_scan_roots();
    let stale_programs: Vec<Program> = apps.iter().filter(|a| a.stale).cloned().collect();
    let mut report = scan_orphans_at_roots_inner(
        &roots,
        footprint,
        ignored,
        maps,
        &cancel,
        &progress,
        exclude,
        collect_ignored,
    )?;
    report.broken_shortcuts = footprint.broken_shortcuts.clone();
    collect_orphan_steam_shadercaches(
        &mut report,
        &stale_programs,
        ignored,
        maps,
        &cancel,
        &progress,
        exclude,
        collect_ignored,
    )?;
    report.stale_programs = stale_programs;
    Ok(report)
}

/// Scans `<SteamLibrary>\steamapps\shadercache\<appid>` for numeric AppIDs that have no
/// installed `appmanifest_<appid>.acf`, resolving human-readable game titles from stale
/// Uninstall entries or `HKCU\Software\Valve\Steam\Apps\<appid>\Name`.
#[allow(clippy::too_many_arguments)]
fn collect_orphan_steam_shadercaches(
    report: &mut OrphanReport,
    stale_programs: &[Program],
    ignored: &BTreeSet<String>,
    maps: &[&DiskTree],
    cancel: &AtomicBool,
    progress: &impl Fn(String),
    exclude: &Path,
    collect_ignored: bool,
) -> Result<(), String> {
    let installed_ids = audit::installed_steam_app_ids();
    let exclude_str = exclude.to_string_lossy().into_owned();
    let mut candidates: Vec<(PathBuf, String, String)> = Vec::new();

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
            let is_ignored = ignored.contains(&key) || ignored.contains(&app_id);
            if is_ignored {
                report.skipped_ignored += 1;
                if collect_ignored {
                    report.deferred_ignored.push(DeferredIgnored {
                        path,
                        location_label: "Steam\\shadercache".into(),
                        key,
                        display_name,
                        detect_portable_exe: false,
                        vendor_container: None,
                        is_steam_shadercache: true,
                    });
                }
                continue;
            }
            candidates.push((path, key, display_name));
        }
    }

    if candidates.is_empty() {
        return Ok(());
    }

    let measured_list = measure_candidates_parallel(
        &candidates
            .iter()
            .map(|(p, _, _)| (p.clone(), false))
            .collect::<Vec<_>>(),
        maps,
        cancel,
        &mut report.issues,
    )?;

    for ((path, key, display_name), measured) in candidates.into_iter().zip(measured_list) {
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
                vendor_container: None,
            });
        }
    }
    report
        .groups
        .sort_by_key(|a| std::cmp::Reverse(a.total_bytes));
    Ok(())
}

/// Measures a batch of candidate folders in parallel on background-priority worker threads,
/// preserving exact candidate order.
fn measure_candidates_parallel(
    items: &[(PathBuf, bool)],
    maps: &[&DiskTree],
    cancel: &AtomicBool,
    issues: &mut Vec<String>,
) -> Result<Vec<MeasuredFolder>, String> {
    if items.is_empty() {
        return Ok(Vec::new());
    }
    let cores = std::thread::available_parallelism().map_or(4, |n| n.get());
    let workers = (cores / 2).clamp(2, 4).min(items.len());
    if workers <= 1 {
        let mut out = Vec::with_capacity(items.len());
        for (path, detect_exe) in items {
            out.push(measure_folder_with_maps(
                path,
                *detect_exe,
                maps,
                cancel,
                issues,
            )?);
        }
        return Ok(out);
    }

    let next_idx = AtomicUsize::new(0);
    let results: Mutex<Vec<Option<MeasuredFolder>>> =
        Mutex::new((0..items.len()).map(|_| None).collect());
    let shared_issues: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let cancelled = AtomicBool::new(false);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            let next_idx = &next_idx;
            let results = &results;
            let shared_issues = &shared_issues;
            let cancelled = &cancelled;
            scope.spawn(move || {
                audit::use_background_priority();
                let mut local_issues = Vec::new();
                loop {
                    if cancel.load(Ordering::Relaxed) || cancelled.load(Ordering::Relaxed) {
                        break;
                    }
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some((path, detect_exe)) = items.get(idx) else {
                        break;
                    };
                    match measure_folder_with_maps(
                        path,
                        *detect_exe,
                        maps,
                        cancel,
                        &mut local_issues,
                    ) {
                        Ok(measured) => {
                            let mut guard = results.lock().unwrap_or_else(|e| e.into_inner());
                            guard[idx] = Some(measured);
                        }
                        Err(_) => {
                            cancelled.store(true, Ordering::Relaxed);
                            break;
                        }
                    }
                }
                if !local_issues.is_empty() {
                    let mut guard = shared_issues.lock().unwrap_or_else(|e| e.into_inner());
                    guard.extend(local_issues);
                }
            });
        }
    });

    let mut extra_issues = shared_issues.into_inner().unwrap_or_else(|e| e.into_inner());
    let room = 30usize.saturating_sub(issues.len());
    extra_issues.truncate(room);
    issues.extend(extra_issues);

    if cancel.load(Ordering::Relaxed) || cancelled.load(Ordering::Relaxed) {
        return Err("Varredura cancelada.".into());
    }
    let slots = results.into_inner().unwrap_or_else(|e| e.into_inner());
    slots
        .into_iter()
        .map(|slot| slot.ok_or_else(|| "Varredura cancelada.".to_owned()))
        .collect()
}

struct OrphanCandidate {
    path: PathBuf,
    location_label: String,
    key: String,
    display_name: String,
    detect_portable_exe: bool,
    vendor_container: Option<String>,
}

#[cfg(test)]
pub fn scan_orphans_at_roots(
    roots: &[(String, PathBuf)],
    footprint: &InstalledFootprint,
    ignored: &BTreeSet<String>,
    cancel: &AtomicBool,
    progress: impl Fn(String),
    exclude: &Path,
) -> Result<OrphanReport, String> {
    scan_orphans_at_roots_inner(roots, footprint, ignored, &[], cancel, progress, exclude, true)
}

#[allow(clippy::too_many_arguments)]
fn scan_orphans_at_roots_inner(
    roots: &[(String, PathBuf)],
    footprint: &InstalledFootprint,
    ignored: &BTreeSet<String>,
    maps: &[&DiskTree],
    cancel: &AtomicBool,
    progress: impl Fn(String),
    exclude: &Path,
    collect_ignored: bool,
) -> Result<OrphanReport, String> {
    let mut skipped_installed = 0usize;
    let mut skipped_system = 0usize;
    let mut skipped_ignored = 0usize;
    let mut issues = Vec::new();
    let exclude_str = exclude.to_string_lossy().into_owned();
    let mut candidates: Vec<OrphanCandidate> = Vec::new();
    let mut deferred_ignored: Vec<DeferredIgnored> = Vec::new();

    for (label, root) in roots {
        if cancel.load(Ordering::Relaxed) {
            return Err("Varredura cancelada.".into());
        }
        progress(format!("Verificando {label}…"));
        let Ok(entries) = fs::read_dir(root) else {
            issues.push(format!("Não foi possível abrir {}", root.display()));
            continue;
        };
        let check_portable_exe = matches!(
            label.as_str(),
            "AppData\\Local" | "AppData\\Roaming" | "AppData\\LocalLow" | "ProgramData"
        );
        let allow_vendor_drill = check_portable_exe;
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
            let is_ignored =
                ignored.contains(&key) || ignored.contains(&audit::normalized(&folder_name));
            if footprint.owns_folder(&path, &folder_name) {
                skipped_installed += 1;
                // An ignored publisher folder hides what is inside it too.
                if is_ignored {
                    continue;
                }
                // Depth-2 vendor container check: e.g. `AppData\LocalLow\<Publisher>\<DeadApp>`
                // (Unity's `Company\Product` layout). The publisher still has a program
                // installed, so its folder is in use (shared settings, sync, licensing):
                // a subfolder is offered only with positive evidence that its own program was
                // uninstalled (stale uninstall entry, Steam title marked uninstalled, removed
                // Epic install).
                if allow_vendor_drill
                    && footprint.is_multi_app_vendor_container(&path, &folder_name)
                    && let Ok(sub_entries) = fs::read_dir(&path)
                {
                    let mut sub_dirs: Vec<(PathBuf, String)> = Vec::new();
                    for sub in sub_entries.flatten() {
                        let sub_path = sub.path();
                        if audit::inside(&sub_path.to_string_lossy(), &exclude_str) {
                            continue;
                        }
                        let Ok(sm) = fs::symlink_metadata(&sub_path) else {
                            continue;
                        };
                        if !sm.is_dir() {
                            continue;
                        }
                        let sattrs = sm.file_attributes();
                        if sm.file_type().is_symlink()
                            || cleanup::is_unsafe_reparse(&sub_path, sattrs)
                            || sattrs & FILE_ATTRIBUTE_SYSTEM != 0
                        {
                            continue;
                        }
                        let sub_name = sub.file_name().to_string_lossy().into_owned();
                        if !is_vendor_internal_subdir(&sub_name)
                            && !footprint.owns_folder(&sub_path, &sub_name)
                            && footprint.matches_dead_app_name(&sub_name)
                        {
                            sub_dirs.push((sub_path, sub_name));
                        }
                    }
                    for (sub_path, sub_name) in sub_dirs {
                        let sub_key = audit::normalized(&strip_aux_suffix(&sub_name));
                        if sub_key.len() < 4 {
                            continue;
                        }
                        let sub_ignored = ignored.contains(&sub_key)
                            || ignored.contains(&audit::normalized(&sub_name));
                        if sub_ignored {
                            skipped_ignored += 1;
                            if collect_ignored {
                                deferred_ignored.push(DeferredIgnored {
                                    path: sub_path,
                                    location_label: format!("{label}\\{folder_name}"),
                                    key: sub_key,
                                    display_name: sub_name,
                                    detect_portable_exe: true,
                                    vendor_container: Some(folder_name.clone()),
                                    is_steam_shadercache: false,
                                });
                            }
                            continue;
                        }
                        candidates.push(OrphanCandidate {
                            path: sub_path,
                            location_label: format!("{label}\\{folder_name}"),
                            key: sub_key,
                            display_name: sub_name,
                            detect_portable_exe: true,
                            vendor_container: Some(folder_name.clone()),
                        });
                    }
                }
                continue;
            }
            if is_ignored {
                skipped_ignored += 1;
                if collect_ignored {
                    deferred_ignored.push(DeferredIgnored {
                        path,
                        location_label: label.clone(),
                        key,
                        display_name: folder_name,
                        detect_portable_exe: check_portable_exe,
                        vendor_container: None,
                        is_steam_shadercache: false,
                    });
                }
                continue;
            }
            candidates.push(OrphanCandidate {
                path,
                location_label: label.clone(),
                key,
                display_name: folder_name,
                detect_portable_exe: check_portable_exe,
                vendor_container: None,
            });
        }
    }

    if !candidates.is_empty() {
        progress(format!(
            "Medindo {} pastas candidatas em paralelo…",
            candidates.len()
        ));
    }
    let measure_inputs: Vec<(PathBuf, bool)> = candidates
        .iter()
        .map(|c| (c.path.clone(), c.detect_portable_exe))
        .collect();
    let measured_all = measure_candidates_parallel(&measure_inputs, maps, cancel, &mut issues)?;

    type Pending = (String, Option<String>, Vec<OrphanFolder>);
    let mut grouped: BTreeMap<String, Pending> = BTreeMap::new();
    for (cand, measured) in candidates.into_iter().zip(measured_all) {
        let folder = OrphanFolder {
            path: cand.path,
            location_label: cand.location_label,
            bytes: measured.bytes,
            files: measured.files,
            saves: measured.saves,
            has_exe: measured.has_exe,
            last_modified: measured.last_modified,
            preview: measured.preview,
            maybe_installed: false,
        };
        grouped
            .entry(cand.key)
            .and_modify(|(_, vendor, list)| {
                if vendor.is_none() {
                    *vendor = cand.vendor_container.clone();
                }
                list.push(folder.clone());
            })
            .or_insert_with(|| (cand.display_name, cand.vendor_container, vec![folder]));
    }

    let now_ts = audit::now();
    let mut groups: Vec<OrphanGroup> = Vec::new();
    for (key, (display_name, vendor_container, mut folders)) in grouped {
        folders.sort_by_key(|a| std::cmp::Reverse(a.bytes));
        let total_bytes = folders.iter().map(|f| f.bytes).sum();
        let total_files = folders.iter().map(|f| f.files).sum();
        let total_saves = folders.iter().map(|f| f.saves).sum();
        let has_exe = folders.iter().any(|f| f.has_exe);
        let last_modified = folders.iter().map(|f| f.last_modified).max().unwrap_or(0);
        let (confidence, reason) = classify_group(
            total_saves,
            has_exe,
            last_modified,
            vendor_container.as_deref(),
            now_ts,
        );
        groups.push(OrphanGroup {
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
            vendor_container,
        });
    }

    groups.sort_by_key(|a| std::cmp::Reverse(a.total_bytes));

    Ok(OrphanReport {
        groups,
        stale_programs: Vec::new(),
        broken_shortcuts: Vec::new(),
        scanned_roots: roots.len(),
        skipped_installed,
        skipped_system,
        skipped_ignored,
        ignored_groups: Vec::new(),
        deferred_ignored,
        issues,
    })
}

/// Direct search by name for an app that was already uninstalled (no prior snapshot needed).
/// `footprint` only marks the folders that may belong to an installed program; removing one is
/// checked again against a fresh list.
pub fn search_by_name(
    query: &str,
    include_registry: bool,
    footprint: &InstalledFootprint,
    cancel: Arc<AtomicBool>,
    progress: impl Fn(String),
    exclude: &Path,
) -> Result<NameSearchResult, String> {
    let needle = audit::normalized(query);
    if needle.len() < 3 {
        return Err("Digite pelo menos 3 caracteres para buscar sobras por nome.".into());
    }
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
        registry_searched: include_registry,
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

        // H8.1: Shared multi-app vendor infrastructure subfolders are never flagged as orphans.
        for sub in ["OOBE", "CameraRaw", "UXP", "Toolbox", "ADLM", "Synapse3", "Razer Central"] {
            assert!(is_vendor_internal_subdir(sub), "{sub} should be protected");
        }

        // L1: refresh_totals re-classifies when the save-containing folder is removed.
        let mut group = OrphanGroup {
            key: "test".into(),
            display_name: "Test".into(),
            folders: vec![
                OrphanFolder {
                    path: PathBuf::from(r"C:\Temp\a"),
                    location_label: "AppData\\Local".into(),
                    bytes: 100,
                    files: 1,
                    saves: 0,
                    has_exe: false,
                    last_modified: 0,
                    preview: vec![],
                    maybe_installed: false,
                },
                OrphanFolder {
                    path: PathBuf::from(r"C:\Temp\saves"),
                    location_label: "AppData\\Roaming".into(),
                    bytes: 200,
                    files: 1,
                    saves: 2,
                    has_exe: false,
                    last_modified: 0,
                    preview: vec![],
                    maybe_installed: false,
                },
            ],
            total_bytes: 300,
            total_files: 2,
            total_saves: 2,
            has_exe: false,
            last_modified: 0,
            confidence: Confidence::Review,
            reason: "Contém saves".into(),
            vendor_container: None,
        };
        let mut vendor_group = group.clone();
        group.folders.pop();
        group.refresh_totals();
        assert_eq!(group.total_saves, 0);
        assert_eq!(group.confidence, Confidence::Likely);

        // A subfolder of a publisher's folder stays in Review when its totals are recomputed
        // (e.g. after the folder with saves is cleaned).
        vendor_group.vendor_container = Some("Supergiant Studio".into());
        vendor_group.folders.pop();
        vendor_group.refresh_totals();
        assert_eq!(vendor_group.total_saves, 0);
        assert_eq!(vendor_group.confidence, Confidence::Review);
        assert!(vendor_group.reason.contains("Supergiant Studio"));
        let mut report = OrphanReport {
            groups: vec![vendor_group],
            stale_programs: Vec::new(),
            broken_shortcuts: Vec::new(),
            scanned_roots: 1,
            skipped_installed: 0,
            skipped_system: 0,
            skipped_ignored: 0,
            ignored_groups: Vec::new(),
            deferred_ignored: Vec::new(),
            issues: Vec::new(),
        };
        let mut cleaned = report.groups[0].folders[0].clone();
        cleaned.bytes = 999;
        report.groups[0].folders.push(cleaned);
        report.retain_folders(|f| f.bytes != 999);
        assert_eq!(report.groups[0].total_bytes, 100);
        assert_eq!(report.groups[0].confidence, Confidence::Review);

        // An ignored group waits apart and comes back without a new scan.
        let ignored_group = report.groups.remove(0);
        let key = ignored_group.key.clone();
        report.ignored_groups.push(ignored_group);
        report.skipped_ignored = 1;
        let still: BTreeSet<String> = [key.clone()].into();
        assert_eq!(report.restore_ignored(&still), 0);
        assert!(report.groups.is_empty());
        assert_eq!(report.restore_ignored(&BTreeSet::new()), 1);
        assert_eq!(report.groups[0].key, key);
        assert!(report.ignored_groups.is_empty());
        assert_eq!(report.skipped_ignored, 0);

        // A name split between ignored and offered folders comes back as one group, and is
        // ignored whole: no twin stays offered.
        let mut twin = report.groups[0].clone();
        twin.folders[0].path = PathBuf::from(r"C:\Temp\gemeo");
        report.ignored_groups.push(twin);
        report.restore_ignored(&BTreeSet::new());
        assert_eq!(report.groups.len(), 1);
        assert_eq!(report.groups[0].folders.len(), 2);
        let ignored = report.ignore(&key).unwrap();
        assert!(report.groups.is_empty());
        assert_eq!(ignored.folders.len(), 2);
        assert_eq!(report.skipped_ignored, 2);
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
            &InstalledFootprint::default(),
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
    fn epic_v2_footprint_replays_deletions_and_vendor_drill_finds_sibling_orphans() {
        let sample = concat!(
            r#"{"installationId":"A","dir":"C:\\Games\\Alpha","artifactId":"AlphaArt","launchExecutable":"Alpha/Alpha.exe"}"#, "\n",
            r#"{"installationId":"B","dir":"C:\\Games\\Beta","artifactId":"BetaArt"}"#, "\n",
            r#"{"installationId":"B","deleted":true}"#, "\n",
        );
        let entries = parse_epic_v2_footprint(sample);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].artifact_id, "AlphaArt");

        let base = crate::audit::test_dir().join(format!(
            "rastro-vendor-{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let locallow = base.join("LocalLow");
        let vendor = locallow.join("Supergiant Studio");
        fs::create_dir_all(vendor.join("Hades")).unwrap();
        fs::create_dir_all(vendor.join("PyreOld")).unwrap();
        fs::create_dir_all(vendor.join("Cache")).unwrap();
        fs::write(vendor.join("PyreOld").join("config.ini"), b"old").unwrap();
        // Publisher-wide service folder (like `Adobe\CoreSync`): no program of that name was
        // ever uninstalled, so it must never be offered while the publisher has installs.
        fs::create_dir_all(vendor.join("CoreSync")).unwrap();
        fs::write(vendor.join("CoreSync").join("sync.db"), b"live").unwrap();

        // Reverse-DNS app folders (like `com.epicgames.eglv2`) must NEVER be drilled as vendor containers.
        let rdns = locallow.join("com.supergiantstudio.launcher");
        fs::create_dir_all(rdns.join("Cache")).unwrap();
        fs::create_dir_all(rdns.join("images")).unwrap();
        fs::write(rdns.join("images").join("thumb.png"), b"img").unwrap();

        let hades = Program {
            name: "Hades".into(),
            publisher: "Supergiant Studio".into(),
            key: "Steam App 1145360".into(),
            location: base.join("Install").join("Hades").to_string_lossy().into_owned(),
            ..Default::default()
        };
        let scan = |fp: &InstalledFootprint| {
            scan_orphans_at_roots(
                &[("AppData\\LocalLow".into(), locallow.clone())],
                fp,
                &BTreeSet::new(),
                &AtomicBool::new(false),
                |_| {},
                &base.join("exclude"),
            )
            .unwrap()
        };

        // No evidence that any program of this publisher was uninstalled: nothing is offered.
        let report = scan(&InstalledFootprint::from_programs_only(std::slice::from_ref(&hades)));
        assert!(report.groups.is_empty(), "{:?}", report.groups);

        // A stale uninstall entry proves `PyreOld` is gone (Unity `Company\Product` layout);
        // `CoreSync` still has no evidence and stays untouched.
        let stale_pyre = Program {
            name: "PyreOld".into(),
            publisher: "Supergiant Studio".into(),
            stale: true,
            ..Default::default()
        };
        let report = scan(&InstalledFootprint::from_programs_only(&[hades.clone(), stale_pyre]));
        assert_eq!(report.groups.len(), 1);
        assert_eq!(report.groups[0].display_name, "PyreOld");
        assert_eq!(report.groups[0].confidence, Confidence::Review);
        assert_eq!(
            report.groups[0].vendor_container.as_deref(),
            Some("Supergiant Studio")
        );
        assert_eq!(
            report.groups[0].folders[0].location_label,
            "AppData\\LocalLow\\Supergiant Studio"
        );

        // An uninstalled Steam/Epic title is evidence too, but only by its exact name.
        let mut fp = InstalledFootprint::from_programs_only(std::slice::from_ref(&hades));
        fp.add_dead_name("Pyre");
        assert!(scan(&fp).groups.is_empty());
        fp.add_dead_name("Pyre Old");
        assert_eq!(scan(&fp).groups.len(), 1);

        // Removed Epic installs are remembered with their last known folder.
        let (live, removed) = replay_epic_v2(concat!(
            r#"{"installationId":"P","dir":"D:\\Epic\\PyreOld","launchExecutable":"PyreOld/Pyre.exe"}"#, "\n",
            r#"{"installationId":"P","deleted":true}"#, "\n",
            r#"{"installationId":"Q","dir":"D:\\Epic\\Back","artifactId":"Back"}"#, "\n",
            r#"{"installationId":"Q","deleted":true}"#, "\n",
            r#"{"installationId":"Q","dir":"D:\\Epic\\Back","artifactId":"Back"}"#, "\n",
        ));
        assert_eq!(live.len(), 1);
        assert_eq!(removed.len(), 1);
        let mut fp = InstalledFootprint::from_programs_only(std::slice::from_ref(&hades));
        fp.add_dead_epic_entry(&removed[0]);
        assert_eq!(scan(&fp).groups[0].display_name, "PyreOld");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn rdns_webview_leftover_and_generic_shortcut_words_do_not_hide_orphans() {
        let base = env::var_os("RASTRO_TEST_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(crate::audit::test_dir)
            .join(format!(
                "rastro-orphans-webview-{}",
                std::time::SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
        let dead_app = base.join("com.example.deadtool.setup");
        fs::create_dir_all(dead_app.join("EBWebView\\AutoLaunchProtocolsComponent")).unwrap();
        let active_vendor = base.join("MyStudio");
        fs::create_dir_all(active_vendor.join("ActiveGame")).unwrap();

        let mut fp = InstalledFootprint::from_programs_only(&[Program {
            name: "ActiveGame".into(),
            publisher: "MyStudio".into(),
            key: "active".into(),
            ..Default::default()
        }]);
        // Simulates a built-in Start Menu shortcut like "Component Services".
        fp.add_name("Component Services");

        assert!(
            !fp.app_names.iter().any(|a| a == "component"),
            "generic first word 'component' must never pollute app_names"
        );
        assert!(
            !fp.owns_folder(&dead_app, "com.example.deadtool.setup"),
            "reverse-DNS WebView2 leftover must not be swallowed by depth-2 Chromium subdirs"
        );
        assert!(
            fp.owns_folder(&active_vendor, "MyStudio"),
            "legitimate vendor wrapper containing ActiveGame must still be protected"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn skipped_ignored_tracks_only_unowned_folders_and_cli_skips_measuring_ignored() {
        let base = crate::audit::test_dir().join(format!(
            "rastro-ignored-count-{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let local = base.join("Local");
        fs::create_dir_all(local.join("ActiveApp")).unwrap();
        fs::write(local.join("ActiveApp\\live.dat"), b"live").unwrap();
        fs::create_dir_all(local.join("IgnoredGhost")).unwrap();
        fs::write(local.join("IgnoredGhost\\old.dat"), b"old").unwrap();

        let apps = vec![Program {
            name: "ActiveApp".into(),
            key: "active".into(),
            ..Default::default()
        }];
        let fp = InstalledFootprint::from_programs_only(&apps);
        let ignored: BTreeSet<String> = [
            audit::normalized("ActiveApp"),
            audit::normalized("IgnoredGhost"),
        ]
        .into();
        let roots = vec![("AppData\\Local".into(), local)];

        let mut gui_report = scan_orphans_at_roots(
            &roots,
            &fp,
            &ignored,
            &AtomicBool::new(false),
            |_| {},
            &base.join("exclude"),
        )
        .unwrap();
        assert_eq!(gui_report.skipped_installed, 1);
        assert_eq!(gui_report.skipped_ignored, 1);
        assert!(gui_report.ignored_groups.is_empty());
        assert_eq!(gui_report.deferred_ignored.len(), 1);
        assert_eq!(gui_report.deferred_ignored[0].display_name, "IgnoredGhost");
        assert_eq!(gui_report.restore_ignored(&BTreeSet::new()), 1);
        assert!(gui_report.deferred_ignored.is_empty());
        assert_eq!(gui_report.groups.len(), 1);
        assert_eq!(gui_report.groups[0].display_name, "IgnoredGhost");
        assert_eq!(gui_report.groups[0].total_bytes, 3);
        assert_eq!(gui_report.groups[0].total_files, 1);
        assert_eq!(gui_report.skipped_ignored, 0);

        let cli_report = scan_orphans_at_roots_inner(
            &roots,
            &fp,
            &ignored,
            &[],
            &AtomicBool::new(false),
            |_| {},
            &base.join("exclude"),
            false,
        )
        .unwrap();
        assert_eq!(cli_report.skipped_installed, 1);
        assert_eq!(cli_report.skipped_ignored, 1);
        assert!(cli_report.groups.is_empty());
        assert!(cli_report.ignored_groups.is_empty());
        assert!(cli_report.deferred_ignored.is_empty());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn lazy_ignored_folders_defer_measurement_until_restored() {
        let base = crate::audit::test_dir().join(format!(
            "rastro-deferred-ignored-{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let local = base.join("Local");
        let roaming = base.join("Roaming");
        fs::create_dir_all(local.join("IgnoredMulti")).unwrap();
        fs::write(local.join("IgnoredMulti\\a.bin"), vec![1u8; 100]).unwrap();
        fs::create_dir_all(roaming.join("IgnoredMulti")).unwrap();
        fs::write(roaming.join("IgnoredMulti\\b.bin"), vec![2u8; 50]).unwrap();
        fs::create_dir_all(local.join("StillIgnored")).unwrap();
        fs::write(local.join("StillIgnored\\c.bin"), vec![3u8; 25]).unwrap();
        fs::create_dir_all(local.join("VanishedIgnored")).unwrap();
        fs::write(local.join("VanishedIgnored\\gone.bin"), vec![4u8; 10]).unwrap();

        let fp = InstalledFootprint::from_programs_only(&[]);
        let ignored: BTreeSet<String> = [
            audit::normalized("IgnoredMulti"),
            audit::normalized("StillIgnored"),
            audit::normalized("VanishedIgnored"),
        ]
        .into();
        let roots = vec![
            ("AppData\\Local".into(), local.clone()),
            ("AppData\\Roaming".into(), roaming),
        ];

        let mut report = scan_orphans_at_roots(
            &roots,
            &fp,
            &ignored,
            &AtomicBool::new(false),
            |_| {},
            &base.join("exclude"),
        )
        .unwrap();
        assert!(report.groups.is_empty());
        assert!(report.ignored_groups.is_empty());
        assert_eq!(report.deferred_ignored.len(), 4);
        assert_eq!(report.skipped_ignored, 4);

        // Remove `VanishedIgnored` before restoring so missing deferred folders are skipped cleanly.
        fs::remove_dir_all(local.join("VanishedIgnored")).unwrap();

        let still_ignored: BTreeSet<String> = [audit::normalized("StillIgnored")].into();
        assert_eq!(report.restore_ignored(&still_ignored), 1);
        assert_eq!(report.groups.len(), 1);
        assert_eq!(report.groups[0].display_name, "IgnoredMulti");
        assert_eq!(report.groups[0].folders.len(), 2);
        assert_eq!(report.groups[0].total_bytes, 150);
        assert_eq!(report.groups[0].total_files, 2);
        assert_eq!(report.deferred_ignored.len(), 1);
        assert_eq!(report.skipped_ignored, 1);

        assert_eq!(report.restore_ignored(&BTreeSet::new()), 1);
        assert_eq!(report.groups.len(), 2);
        assert!(report.deferred_ignored.is_empty());
        assert_eq!(report.skipped_ignored, 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn scan_orphans_with_disk_tree_map_matches_disk_scan_and_detects_stale_maps() {
        let base = crate::audit::test_dir().join(format!(
            "rastro-orphans-map-{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let local = base.join("Local");
        let roaming = base.join("Roaming");

        // Folder with save subdir, save extensions, empty subdir, and multiple preview buckets.
        fs::create_dir_all(local.join("GhostGame\\SaveGames")).unwrap();
        fs::write(local.join("GhostGame\\SaveGames\\slot1.bin"), vec![0u8; 120]).unwrap();
        fs::write(local.join("GhostGame\\SaveGames\\slot2.sav"), vec![0u8; 80]).unwrap();
        fs::create_dir_all(local.join("GhostGame\\Data")).unwrap();
        fs::write(local.join("GhostGame\\Data\\match.replay"), vec![0u8; 45]).unwrap();
        fs::create_dir_all(local.join("GhostGame\\Shaders")).unwrap();
        fs::write(local.join("GhostGame\\Shaders\\big.pak"), vec![0u8; 500]).unwrap();
        fs::create_dir_all(local.join("GhostGame\\EmptySub")).unwrap();
        fs::write(local.join("GhostGame\\readme.txt"), vec![0u8; 30]).unwrap();
        fs::create_dir_all(roaming.join("GhostGame")).unwrap();
        fs::write(roaming.join("GhostGame\\config.json"), vec![0u8; 40]).unwrap();

        // Depth-2 executable -> `has_exe == true`; depth-3 executable only -> `has_exe == false`.
        fs::create_dir_all(local.join("PortableApp\\bin")).unwrap();
        fs::write(local.join("PortableApp\\bin\\app.exe"), vec![0u8; 64]).unwrap();
        fs::create_dir_all(local.join("DeepExeOnly\\a\\b")).unwrap();
        fs::write(local.join("DeepExeOnly\\a\\b\\deep.exe"), vec![0u8; 24]).unwrap();

        // Larger folder (> 32 files) exercising the sampled-mtime + save-dir shortcut branch.
        fs::create_dir_all(local.join("ManyFiles\\SubA")).unwrap();
        fs::create_dir_all(local.join("ManyFiles\\SubB\\SaveGames")).unwrap();
        for i in 0..20usize {
            fs::write(
                local.join(format!("ManyFiles\\SubA\\f_{i:02}.dat")),
                vec![0u8; 16 + i],
            )
            .unwrap();
            fs::write(
                local.join(format!("ManyFiles\\SubB\\SaveGames\\s_{i:02}.bin")),
                vec![0u8; 20 + i],
            )
            .unwrap();
        }
        fs::write(local.join("ManyFiles\\root.txt"), vec![0u8; 12]).unwrap();

        let idle = AtomicBool::new(false);
        let tree = crate::disk_map::scan_disk(&base, &idle, &idle, |_| {}).unwrap();

        // Verify the DiskTree fast path actually hits for both small and >32-file folders.
        assert!(measure_folder_from_maps(&local.join("GhostGame"), &[&tree], true).is_some());
        assert!(measure_folder_from_maps(&local.join("ManyFiles"), &[&tree], true).is_some());

        let fp = InstalledFootprint::from_programs_only(&[]);
        let roots = vec![
            ("AppData\\Local".into(), local.clone()),
            ("AppData\\Roaming".into(), roaming),
        ];
        let exclude = base.join("exclude");
        let without_map = scan_orphans_at_roots_inner(
            &roots,
            &fp,
            &BTreeSet::new(),
            &[],
            &idle,
            |_| {},
            &exclude,
            true,
        )
        .unwrap();
        let with_map = scan_orphans_at_roots_inner(
            &roots,
            &fp,
            &BTreeSet::new(),
            &[&tree],
            &idle,
            |_| {},
            &exclude,
            true,
        )
        .unwrap();

        assert_eq!(with_map.groups.len(), without_map.groups.len());
        for (a, b) in with_map.groups.iter().zip(&without_map.groups) {
            assert_eq!(a.key, b.key);
            assert_eq!(a.display_name, b.display_name);
            assert_eq!(a.total_bytes, b.total_bytes);
            assert_eq!(a.total_files, b.total_files);
            assert_eq!(a.total_saves, b.total_saves);
            assert_eq!(a.has_exe, b.has_exe);
            assert_eq!(a.folders.len(), b.folders.len());
            for (fa, fb) in a.folders.iter().zip(&b.folders) {
                assert_eq!(fa.path, fb.path);
                assert_eq!(fa.bytes, fb.bytes);
                assert_eq!(fa.files, fb.files);
                assert_eq!(fa.saves, fb.saves);
                assert_eq!(fa.has_exe, fb.has_exe);
                assert_eq!(fa.preview.len(), fb.preview.len());
                for (pa, pb) in fa.preview.iter().zip(&fb.preview) {
                    assert_eq!(pa.name, pb.name);
                    assert_eq!(pa.is_dir, pb.is_dir);
                    assert_eq!(pa.bytes, pb.bytes);
                    assert_eq!(pa.files, pb.files);
                    assert_eq!(pa.has_saves, pb.has_saves);
                }
            }
        }

        // Stale timestamp forces fallback to disk measurement.
        let mut stale_tree = tree.clone();
        stale_tree.scanned_at = tree.scanned_at.saturating_sub(3600);
        assert!(measure_folder_from_maps(&local.join("GhostGame"), &[&stale_tree], true).is_none());

        // Adding a depth-1 file after the map was captured invalidates the map and falls back cleanly.
        fs::write(local.join("GhostGame\\added_later.bin"), vec![0u8; 77]).unwrap();
        assert!(measure_folder_from_maps(&local.join("GhostGame"), &[&tree], true).is_none());
        let after_edit = scan_orphans_at_roots_inner(
            &roots,
            &fp,
            &BTreeSet::new(),
            &[&tree],
            &idle,
            |_| {},
            &exclude,
            true,
        )
        .unwrap();
        let ghost = after_edit
            .groups
            .iter()
            .find(|g| g.display_name == "GhostGame")
            .unwrap();
        assert_eq!(ghost.total_bytes, 120 + 80 + 45 + 500 + 30 + 40 + 77);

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
            "TOTAL GROUPS: {} | stale_uninstall={} | broken_lnk={} | skipped_installed={} skipped_system={}",
            report.groups.len(),
            report.stale_programs.len(),
            report.broken_shortcuts.len(),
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

    #[test]
    fn a_map_never_hides_recent_use_in_a_large_folder() {
        use std::time::{Duration, SystemTime};
        let base = audit::test_dir().join(format!("sobra-uso-recente-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let folder = base.join("AppAntigo");
        let deep = folder.join("a").join("b").join("c");
        fs::create_dir_all(&deep).unwrap();
        let month_ago = SystemTime::now() - Duration::from_secs(30 * 86_400);
        let set = |path: &Path, when: SystemTime| {
            fs::File::options().write(true).open(path).unwrap().set_modified(when).unwrap();
        };
        // More than 32 files: the map path only samples dates.
        for i in 0..40 {
            let file = folder.join(format!("dado-{i}.bin"));
            fs::write(&file, b"x").unwrap();
            set(&file, month_ago);
        }
        let recent = deep.join("perfil.dat");
        fs::write(&recent, b"y").unwrap();
        set(&recent, SystemTime::now() - Duration::from_secs(2 * 86_400));

        let none = AtomicBool::new(false);
        let map = crate::disk_map::scan_disk(&base, &none, &none, |_| {}).unwrap();
        let mut issues = Vec::new();
        let on_disk = measure_folder_with_maps(&folder, false, &[], &none, &mut issues).unwrap();
        let mapped = measure_folder_with_maps(&folder, false, &[&map], &none, &mut issues).unwrap();
        let _ = fs::remove_dir_all(&base);

        let now = audit::now();
        let label = |m: &MeasuredFolder| classify(m.saves, m.has_exe, m.last_modified, now).0;
        assert_eq!(label(&on_disk), Confidence::Review, "the deep file was used 2 days ago");
        assert_eq!(label(&mapped), label(&on_disk));
        assert_eq!(mapped.last_modified, on_disk.last_modified);
    }
}
