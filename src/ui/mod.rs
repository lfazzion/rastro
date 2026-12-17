pub mod components;
pub mod disk_colors;
pub mod disk_map_view;
pub mod disk_place;
pub mod history_view;
pub mod icons;
pub mod modals;
pub mod orphans_view;
pub mod theme;
pub mod uninstall_view;

use crate::{
    audit::{self, InventorySummary, Program, Snapshot},
    cleanup,
    disk_map::{self, DiskScanProgress, DiskTree, DriveInfo, FileCategory, NodeId, TreemapTile},
    orphans::{self, Confidence, NameSearchResult, OrphanGroup, OrphanReport},
    sizes::{self, Size},
    ui::{
        components::{ToastState, icon_button, nav_rail_item, toast_overlay},
        disk_place::{DiskPlace, DiskRow},
        icons::{Icon, paint_brand_emblem},
        theme::{Palette, ThemeMode, apply_theme, configure_fonts, font_body, font_semibold},
    },
};
use eframe::egui::{self, RichText, Vec2};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

static LOG_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tab {
    Orphans,
    Uninstall,
    DiskMap,
    History,
}

/// What the list of the Disco tab shows about the open folder.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DiskListMode {
    Content,
    LargestFiles,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DiskColorMode {
    ByFolder,
    ByCategory,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OrphansSubmode {
    AutoScan,
    NameSearch,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NameSearchSection {
    Folders,
    Files,
    Registry,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OrphanCategoryFilter {
    All,
    WithData,
    Empty,
    Review,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProgramSort {
    NameAsc,
    SizeDesc,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OrphanSort {
    SizeDesc,
    NameAsc,
    RecentDesc,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FileStateFilter {
    All,
    Remained,
    Modified,
    AfterOnly,
}

impl FileStateFilter {
    pub fn matches(self, state: &str) -> bool {
        match self {
            Self::All => true,
            Self::Remained => state == "Permaneceu",
            Self::Modified => state == "Modificado",
            Self::AfterOnly => state == "Encontrado depois",
        }
    }
}

#[derive(Clone)]
pub enum CleanupItemSpec {
    SnapshotRoot(PathBuf, Arc<Snapshot>),
    SnapshotFile(PathBuf, Arc<Snapshot>),
    OrphanFolder(PathBuf),
    SingleFile(PathBuf),
}

impl CleanupItemSpec {
    pub fn path(&self) -> &Path {
        match self {
            Self::SnapshotRoot(p, _)
            | Self::SnapshotFile(p, _)
            | Self::OrphanFolder(p)
            | Self::SingleFile(p) => p,
        }
    }

    fn is_file(&self) -> bool {
        matches!(self, Self::SnapshotFile(..) | Self::SingleFile(_))
    }
}

pub enum CleanupTarget {
    SnapshotRoot(cleanup::Plan, Arc<Snapshot>),
    OrphanFolder(cleanup::Plan),
    SingleFile(cleanup::Plan),
}

impl CleanupTarget {
    pub fn plan(&self) -> &cleanup::Plan {
        match self {
            Self::SnapshotRoot(p, _) | Self::OrphanFolder(p) | Self::SingleFile(p) => p,
        }
    }
    pub fn is_file(&self) -> bool {
        matches!(self, Self::SingleFile(_))
    }
}

pub struct PreparedBatch {
    pub targets: Vec<CleanupTarget>,
    pub skipped_errors: Vec<(PathBuf, String)>,
    pub total_bytes: u64,
    pub total_files: usize,
    pub total_saves: usize,
}

pub struct BatchRecycleSummary {
    pub recycled: Vec<(PathBuf, bool, u64)>,
    pub failed: Vec<(PathBuf, String)>,
}

pub struct PendingInventoryDelete {
    pub json_path: PathBuf,
    pub program_name: String,
    pub phase: String,
    pub timestamp: u64,
}

pub enum UiAction {
    SwitchTab(Tab),
    ToggleTheme,
    StartOrphanScan,
    StartNameSearch,
    CancelScan,
    RefreshPrograms,
    ReloadHistory,
    OpenPath(PathBuf),
    Uninstall,
    OpenWindowsApps,
    SaveAnalysis,
    OpenDadosFolder,
    SelectOrphanGroup(String),
    ToggleSelectOrphanFolder(PathBuf),
    SelectAllVisibleOrphans(bool),
    SelectGroupFolders(String, bool),
    ClearOrphanSelection,
    IgnoreOrphan(String),
    UndoLastIgnore,
    RestoreIgnored(String),
    RestoreAllIgnored,
    OpenIgnoredModal,
    CloseIgnoredModal,
    OpenStaleModal,
    CloseStaleModal,
    ToggleSelectNameFolder(PathBuf),
    SelectAllNameFolders(bool),
    ToggleSelectLooseFile(PathBuf),
    SelectAllNameFiles(bool),
    ClearNameSearchSelection,
    SelectProgram(usize),
    BeginAudit(AuditPhase),
    SelectHistoryItem(usize),
    ContinueComparisonFromHistory(usize),
    RequestDeleteInventory(usize),
    ConfirmDeleteInventory,
    CancelDeleteInventory,
    SelectFileIndex(Option<usize>),
    ToggleSelectSnapshotRoot(PathBuf),
    SelectAllSnapshotRoots(bool),
    ToggleSelectSnapshotFile(PathBuf),
    SelectAllVisibleSnapshotFiles(bool),
    ClearSnapshotSelection,
    PrepareCleanup(Vec<CleanupItemSpec>),
    ConfirmCleanup,
    DismissCleanupModal,
    ExportRegistry { title: String, is_name_search: bool, copy_only: bool },
    SelectDisk(PathBuf),
    ScanDisk(PathBuf),
    CancelDiskScan,
    PickDiskFolder,
    ToggleAutoScanDisks,
    DiskNavigate(NodeId),
    DiskBack,
    DiskSelect(Option<NodeId>),
    /// Shows or hides the content of a folder in the list.
    DiskToggle(NodeId),
    ShowToast(String, bool),
    DismissToast,
}

enum Event {
    Programs(Vec<Program>),
    /// One more program folder measured, or `None` when the job ended.
    ProgramSize(u64, Option<(String, Option<Size>)>),
    /// Drives and install folders recovered in background from Windows Installer components.
    MsiEnriched(u64, Vec<audit::MsiEnrichment>),
    DrivesLoaded(Vec<DriveInfo>),
    DiskFolderPicked(Option<PathBuf>),
    DiskScanProgress(u64, DiskScanProgress),
    DiskScanFinished(u64, Result<DiskTree, String>),
    History { list: Vec<InventorySummary>, announce: bool },
    SnapshotLoaded(u64, PathBuf, Result<Arc<Snapshot>, String>),
    Progress(u64, String),
    AuditProgress(u64, String),
    AuditFinished(u64, Box<Result<(Snapshot, Option<PathBuf>), String>>),
    AnalysisSaved(u64, Result<PathBuf, String>),
    OrphansFinished(u64, Result<OrphanReport, String>),
    NameSearchFinished(u64, Result<NameSearchResult, String>),
    Prepared(u64, Result<PreparedBatch, String>),
    Cleaned(u64, BatchRecycleSummary),
    InventoryDeleted(u64, Result<(PathBuf, String), String>),
    UninstallerLaunched(Result<String, String>),
}

/// Analyses run on their own track: they never interrupt a search for leftovers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AuditPhase {
    /// Notes what the program has, as soon as it is selected.
    Before,
    /// Compares with those notes once the program is gone.
    After,
}

/// How long the list of programs is checked after the uninstaller opens. Later removals are still
/// noticed when the window gets the focus.
const UNINSTALL_WATCH: Duration = Duration::from_secs(15 * 60);

pub struct CachedDisk {
    pub tree: Arc<DiskTree>,
    pub place: DiskPlace,
    pub filter: String,
    pub last_used: u64,
}

const MAX_CACHED_DISKS: usize = 6;
const DISK_LARGEST_FILES: usize = 300;

fn disk_cache_key(path: &Path) -> String {
    audit::clean_path_str(&path.to_string_lossy()).to_lowercase()
}

/// Application data. The views only read it and answer with actions.
pub struct AppData {
    pub tab: Tab,
    pub theme_mode: ThemeMode,
    pub apps: Vec<Program>,
    pub apps_rev: u64,
    pub apps_loading: bool,
    /// By `sizes::folder_key`; `None` for folders that cannot be measured.
    pub program_sizes: BTreeMap<String, Option<Size>>,
    /// Changes when a measurement ends, so that the list is not reordered under the pointer.
    pub program_sizes_rev: u64,
    pub history: Vec<InventorySummary>,
    pub history_rev: u64,
    pub ignored: BTreeSet<String>,
    pub last_ignored: Option<(String, OrphanGroup)>,

    // Orphans state
    pub orphan_report: Option<OrphanReport>,
    pub orphan_rev: u64,
    pub selected_orphan: Option<String>,
    pub selected_orphan_folders: BTreeSet<PathBuf>,
    pub name_search_result: Option<NameSearchResult>,
    pub name_search_rev: u64,
    pub selected_name_folders: BTreeSet<PathBuf>,
    pub selected_name_files: BTreeSet<PathBuf>,

    // Uninstall & Snapshot viewer state
    pub selected_program: Option<Program>,
    pub watching_uninstall: Option<(Program, Instant)>,
    /// Saved analysis from before the removal.
    pub baseline: Option<InventorySummary>,
    /// Analysis made now, kept in memory and only saved when it becomes useful.
    pub fresh: Option<Arc<Snapshot>>,
    pub auditing: Option<AuditPhase>,
    pub audit_progress: String,
    pub audit_failed: bool,
    /// The uninstaller opens as soon as the analysis ends.
    pub uninstall_queued: bool,
    pub result: Option<Arc<Snapshot>>,
    pub result_path: Option<PathBuf>,
    pub result_rev: u64,
    pub selected_file: Option<usize>,
    pub selected_snapshot_roots: BTreeSet<PathBuf>,
    pub selected_snapshot_files: BTreeSet<PathBuf>,

    // Disk Map state
    pub auto_scan_disks: bool,
    pub disk_drives: Vec<DriveInfo>,
    pub disk_tree: Option<Arc<DiskTree>>,
    pub disk_cache: BTreeMap<String, CachedDisk>,
    pub disk_cache_tick: u64,
    pub disk_rev: u64,
    pub disk_scan_target: Option<PathBuf>,
    pub disk_scan_busy: bool,
    pub disk_scan_background: bool,
    pub disk_scan_progress: Option<DiskScanProgress>,
    pub disk_place: DiskPlace,
    /// Changes when folders are expanded or collapsed in the list.
    pub disk_list_rev: u64,

    // Modals & status
    pub show_ignored_modal: bool,
    pub show_stale_modal: bool,
    pub confirmation: Option<PreparedBatch>,
    pub pending_inventory_delete: Option<PendingInventoryDelete>,
    pub scan_busy: bool,
    pub cleanup_busy: bool,
    pub status: String,
    pub error: Option<String>,
    pub toast: Option<ToastState>,
    pub dados: PathBuf,
}

impl AppData {
    pub fn busy(&self) -> bool {
        self.scan_busy || self.cleanup_busy || self.verifying()
    }

    pub fn modal_open(&self) -> bool {
        self.confirmation.is_some()
            || self.show_ignored_modal
            || self.show_stale_modal
            || self.pending_inventory_delete.is_some()
    }

    pub fn verifying(&self) -> bool {
        self.auditing == Some(AuditPhase::After)
    }

    /// Whether there is something to compare with after the removal.
    pub fn has_baseline(&self) -> bool {
        self.fresh.is_some() || self.baseline.is_some()
    }

    /// The analysis made now, unless it is already in the history.
    fn unsaved_analysis(&self) -> Option<Arc<Snapshot>> {
        self.fresh
            .clone()
            .filter(|f| !self.baseline.as_ref().is_some_and(|b| b.timestamp == f.timestamp))
    }

    /// Whether a new removal can be prepared now.
    pub fn can_clean(&self) -> bool {
        !self.busy() && self.confirmation.is_none()
    }

    /// Measured size or, for programs that do not inform their folder, the installer's estimate.
    /// `None` while the measurement is pending.
    pub fn size_of(&self, program: &Program) -> Option<Size> {
        let key = sizes::folder_key(program);
        if !key.is_empty() {
            match self.program_sizes.get(&key) {
                Some(Some(size)) => return Some(*size),
                Some(None) => {}
                None => return None,
            }
        }
        (program.estimated_bytes > 0).then_some(Size {
            bytes: program.estimated_bytes,
            approximate: true,
        })
    }

    pub fn is_installed(&self, program: &Program) -> bool {
        self.apps
            .iter()
            .any(|a| !a.stale && audit::same_program(a, program))
    }

    pub fn is_disk_cached(&self, root: &str) -> bool {
        let key = audit::clean_path_str(root).to_lowercase();
        self.disk_cache.contains_key(&key)
            || self
                .disk_tree
                .as_ref()
                .is_some_and(|t| disk_cache_key(&t.root_path) == key)
    }

    pub fn is_disk_scanning(&self, root: &str) -> bool {
        self.disk_scan_busy
            && self
                .disk_scan_target
                .as_ref()
                .is_some_and(|t| disk_cache_key(t) == audit::clean_path_str(root).to_lowercase())
    }

    /// Whether the Disco tab shows the progress instead of the map. Reading again the drive on
    /// screen keeps the current map in place until the new one is ready.
    pub fn disk_scan_blocking(&self) -> bool {
        self.disk_scan_busy
            && self.disk_tree.as_ref().is_none_or(|tree| {
                !self.disk_scan_background && !self.is_disk_scanning(&tree.root_path.to_string_lossy())
            })
    }

    /// Installed program whose folder is `path` or contains it. The deepest folder wins.
    pub fn program_at(&self, path: &str) -> Option<usize> {
        const STORE_DATA: &str = r"\appdata\local\packages\";
        let lower = path.to_lowercase();
        if let Some((_, rest)) = lower.split_once(STORE_DATA.trim_end_matches('\\')) {
            let family = rest.trim_start_matches('\\').split('\\').next()?;
            return self.apps.iter().position(|a| {
                audit::msix_package_family(&a.key).is_some_and(|f| f.eq_ignore_ascii_case(family))
            });
        }
        self.apps
            .iter()
            .enumerate()
            .filter(|(_, a)| !a.stale && !a.location.is_empty())
            .filter(|(_, a)| audit::inside(path, &a.location))
            .max_by_key(|(_, a)| (a.location.len(), !a.system_component))
            .map(|(idx, _)| idx)
    }

    /// Number of installed programs inside `path`.
    pub fn programs_inside(&self, path: &str) -> usize {
        self.apps
            .iter()
            .filter(|a| !a.stale && !a.location.is_empty() && audit::inside(&a.location, path))
            .count()
    }
}

/// "1 pasta", "2.914 pastas".
pub fn count_of(count: usize, one: &str, many: &str) -> String {
    format!("{} {}", thousands(count), if count == 1 { one } else { many })
}

pub use audit::thousands;

/// Small mutable UI input buffers edited directly by widgets without touching `AppData`.
pub struct UiInputs {
    pub orphans_submode: OrphansSubmode,
    pub orphan_filter: String,
    pub orphan_cat: OrphanCategoryFilter,
    pub orphan_drive_filter: Option<String>,
    pub orphan_sort: OrphanSort,
    pub name_query: String,
    pub name_search_registry: bool,
    pub name_search_section: NameSearchSection,
    pub selected_name_folder: Option<PathBuf>,
    pub program_search: String,
    pub program_drive_filter: Option<String>,
    pub show_system_components: bool,
    pub program_sort: ProgramSort,
    pub history_search: String,
    pub file_search: String,
    pub file_state_filter: FileStateFilter,
    pub reg_search: String,
    pub extra_paths: String,
    pub extra_terms: String,
    pub include_registry: bool,
    pub ignored_search: String,
    pub accept_saves: bool,
    pub focus_search: bool,
    pub disk_filter: String,
    pub disk_color_mode: DiskColorMode,
    pub disk_list_mode: DiskListMode,
    pub disk_hovered: Option<NodeId>,
}

/// Pre-computed filtered/sorted index caches so 30,000+ rows stay locked at 60+ FPS.
#[derive(Default)]
pub struct ViewCaches {
    orphan_key: (u64, String, u8, u8, Option<String>),
    pub orphan_indices: Vec<usize>,
    pub orphan_counts: [usize; 4],
    drive_stats_rev: u64,
    /// Per-drive breakdown: `(drive_label, total_bytes, group_count)` sorted alphabetically (`C:`, `D:`, ...).
    pub drive_breakdown: Vec<(String, u64, usize)>,

    apps_key: (u64, u64, String, bool, Option<String>),
    apps_sort: Option<ProgramSort>,
    pub app_indices: Vec<usize>,
    pub app_drives: Vec<(String, usize)>,
    pub user_app_count: usize,
    pub system_app_count: usize,

    history_key: (u64, String),
    pub history_indices: Vec<usize>,

    files_key: (u64, String, u8),
    pub file_indices: Vec<usize>,
    pub visible_eligible_files: usize,
    result_stats_rev: u64,
    pub result_total_bytes: u64,
    pub file_state_counts: [usize; 3],

    reg_key: (u64, String),
    pub reg_indices: Vec<usize>,

    roots_rev: u64,
    pub snapshot_roots: Vec<(PathBuf, usize, u64)>,

    disk_rows_key: (u64, u64, bool, String),
    pub disk_rows: Vec<DiskRow>,
    /// Changes when the list of the Disco tab shows other items.
    disk_rows_rev: u64,
    pub treemap_cache_key: (u64, NodeId, i32, i32),
    pub treemap_tiles: Vec<TreemapTile>,
    /// Changes when other blocks come on screen.
    pub treemap_rev: u64,
    pub kinds_key: (u64, NodeId),
    /// File types inside the folder on screen, largest first.
    pub kinds: Vec<(FileCategory, u64)>,
}

impl ViewCaches {
    pub fn refresh(&mut self, data: &AppData, inputs: &UiInputs) {
        // 0. Per-drive breakdown for Sobras summary bar
        if self.drive_stats_rev != data.orphan_rev {
            self.drive_stats_rev = data.orphan_rev;
            self.drive_breakdown.clear();
            if let Some(report) = &data.orphan_report {
                let mut map: BTreeMap<String, (u64, usize)> =
                    BTreeMap::new();
                for g in &report.groups {
                    let mut seen_drives = BTreeSet::new();
                    for f in &g.folders {
                        let drv = audit::drive_label(&f.path).unwrap_or_else(|| "?".into());
                        let entry = map.entry(drv.clone()).or_insert((0, 0));
                        entry.0 += f.bytes;
                        if seen_drives.insert(drv) {
                            entry.1 += 1;
                        }
                    }
                }
                self.drive_breakdown = map
                    .into_iter()
                    .map(|(drv, (bytes, groups))| (drv, bytes, groups))
                    .collect();
            }
        }

        // 1. Orphan groups filter + sort cache
        let o_key = (
            data.orphan_rev,
            inputs.orphan_filter.clone(),
            inputs.orphan_cat as u8,
            inputs.orphan_sort as u8,
            inputs.orphan_drive_filter.clone(),
        );
        if self.orphan_key != o_key {
            self.orphan_key = o_key;
            self.orphan_indices.clear();
            self.orphan_counts = [0; 4];
            if let Some(report) = &data.orphan_report {
                let needle = audit::normalized(&inputs.orphan_filter);
                for (idx, g) in report.groups.iter().enumerate() {
                    if let Some(drv_filter) = &inputs.orphan_drive_filter {
                        let in_drive = g.folders.iter().any(|f| {
                            audit::drive_label(&f.path)
                                .is_some_and(|d| d.eq_ignore_ascii_case(drv_filter))
                        });
                        if !in_drive {
                            continue;
                        }
                    }
                    let matches_text = needle.is_empty()
                        || g.key.contains(&needle)
                        || audit::normalized(&g.display_name).contains(&needle)
                        || g.folders
                            .iter()
                            .any(|f| f.location_label.to_lowercase().contains(&needle));
                    if !matches_text {
                        continue;
                    }
                    self.orphan_counts[0] += 1;
                    if g.total_bytes > 0 {
                        self.orphan_counts[1] += 1;
                    } else {
                        self.orphan_counts[2] += 1;
                    }
                    if g.confidence == Confidence::Review {
                        self.orphan_counts[3] += 1;
                    }

                    let passes_cat = match inputs.orphan_cat {
                        OrphanCategoryFilter::All => true,
                        OrphanCategoryFilter::WithData => g.total_bytes > 0,
                        OrphanCategoryFilter::Empty => g.total_bytes == 0,
                        OrphanCategoryFilter::Review => g.confidence == Confidence::Review,
                    };
                    if passes_cat {
                        self.orphan_indices.push(idx);
                    }
                }
                match inputs.orphan_sort {
                    OrphanSort::SizeDesc => self.orphan_indices.sort_by(|&a, &b| {
                        report.groups[b]
                            .total_bytes
                            .cmp(&report.groups[a].total_bytes)
                            .then_with(|| {
                                report.groups[a]
                                    .display_name
                                    .to_lowercase()
                                    .cmp(&report.groups[b].display_name.to_lowercase())
                            })
                    }),
                    OrphanSort::NameAsc => self.orphan_indices.sort_by(|&a, &b| {
                        report.groups[a]
                            .display_name
                            .to_lowercase()
                            .cmp(&report.groups[b].display_name.to_lowercase())
                    }),
                    OrphanSort::RecentDesc => self.orphan_indices.sort_by(|&a, &b| {
                        report.groups[b]
                            .last_modified
                            .cmp(&report.groups[a].last_modified)
                            .then_with(|| {
                                report.groups[b]
                                    .total_bytes
                                    .cmp(&report.groups[a].total_bytes)
                            })
                    }),
                }
            }
        }

        // 2. Installed programs filter cache (hiding stale ghost entries & Windows SystemComponent=1 by default)
        let a_key = (
            data.apps_rev,
            data.program_sizes_rev,
            inputs.program_search.clone(),
            inputs.show_system_components,
            inputs.program_drive_filter.clone(),
        );
        if self.apps_key != a_key || self.apps_sort != Some(inputs.program_sort) {
            self.apps_key = a_key;
            self.apps_sort = Some(inputs.program_sort);
            self.app_indices.clear();
            self.app_drives.clear();
            self.user_app_count = 0;
            self.system_app_count = 0;
            let mut drv_counts: BTreeMap<String, usize> = BTreeMap::new();
            let needle = audit::normalized(&inputs.program_search);
            for (idx, p) in data.apps.iter().enumerate() {
                if p.stale {
                    continue;
                }
                if p.system_component {
                    self.system_app_count += 1;
                    if !inputs.show_system_components {
                        continue;
                    }
                } else {
                    self.user_app_count += 1;
                }
                if !p.drive.is_empty() {
                    *drv_counts.entry(p.drive.clone()).or_insert(0) += 1;
                }
                if let Some(drv_f) = &inputs.program_drive_filter
                    && !p.drive.eq_ignore_ascii_case(drv_f)
                {
                    continue;
                }
                if needle.is_empty()
                    || audit::normalized(&p.name).contains(&needle)
                    || audit::normalized(&p.publisher).contains(&needle)
                    || audit::msix_package_family(&p.key)
                        .is_some_and(|fam| audit::normalized(fam).contains(&needle))
                {
                    self.app_indices.push(idx);
                }
            }
            // `data.apps` is already in name order, which the stable sort keeps for equal sizes.
            if inputs.program_sort == ProgramSort::SizeDesc {
                self.app_indices.sort_by_cached_key(|&idx| {
                    std::cmp::Reverse(data.size_of(&data.apps[idx]).map_or(0, |s| s.bytes))
                });
            }
            self.app_drives = drv_counts.into_iter().collect();
        }

        // 3. History filter cache
        let h_key = (data.history_rev, inputs.history_search.clone());
        if self.history_key != h_key {
            self.history_key = h_key;
            self.history_indices.clear();
            let needle = audit::normalized(&inputs.history_search);
            for (idx, s) in data.history.iter().enumerate() {
                if needle.is_empty()
                    || audit::normalized(&s.program.name).contains(&needle)
                    || audit::normalized(&s.phase).contains(&needle)
                {
                    self.history_indices.push(idx);
                }
            }
        }

        // 4. Snapshot totals, counts by state and filtered files
        if self.result_stats_rev != data.result_rev {
            self.result_stats_rev = data.result_rev;
            self.result_total_bytes = 0;
            self.file_state_counts = [0; 3];
            if let Some(s) = &data.result {
                for f in &s.files {
                    self.result_total_bytes += f.bytes;
                    match f.state.as_str() {
                        "Permaneceu" => self.file_state_counts[0] += 1,
                        "Modificado" => self.file_state_counts[1] += 1,
                        "Encontrado depois" => self.file_state_counts[2] += 1,
                        _ => {}
                    }
                }
            }
        }
        let f_key = (
            data.result_rev,
            inputs.file_search.clone(),
            inputs.file_state_filter as u8,
        );
        if self.files_key != f_key {
            self.files_key = f_key;
            self.file_indices.clear();
            self.visible_eligible_files = 0;
            if let Some(s) = &data.result {
                let needle = inputs.file_search.to_lowercase();
                for (idx, f) in s.files.iter().enumerate() {
                    if !inputs.file_state_filter.matches(&f.state) {
                        continue;
                    }
                    if !needle.is_empty() && !f.path.to_lowercase().contains(&needle) {
                        continue;
                    }
                    if f.other_programs.is_empty() {
                        self.visible_eligible_files += 1;
                    }
                    self.file_indices.push(idx);
                }
            }
        }

        // 5. Snapshot registry filter cache
        let r_key = (data.result_rev, inputs.reg_search.clone());
        if self.reg_key != r_key {
            self.reg_key = r_key;
            self.reg_indices.clear();
            if let Some(s) = &data.result {
                let needle = inputs.reg_search.to_lowercase();
                for (idx, r) in s.registry.iter().enumerate() {
                    if needle.is_empty()
                        || r.path.to_lowercase().contains(&needle)
                        || r.value_name.to_lowercase().contains(&needle)
                    {
                        self.reg_indices.push(idx);
                    }
                }
            }
        }

        // 6. Snapshot root folders (cached so disk `is_dir()` is never called per frame)
        if self.roots_rev != data.result_rev {
            self.roots_rev = data.result_rev;
            self.snapshot_roots.clear();
            if let Some(s) = &data.result
                && s.phase == "Depois"
            {
                for root in cleanup::roots(s) {
                    let root_str = root.to_string_lossy();
                    let mut count = 0usize;
                    let mut bytes = 0u64;
                    for f in &s.files {
                        if audit::inside(&f.path, &root_str) {
                            count += 1;
                            bytes += f.bytes;
                        }
                    }
                    self.snapshot_roots.push((root, count, bytes));
                }
            }
        }

        // 7. Rows of the Disco tab
        let largest = inputs.disk_list_mode == DiskListMode::LargestFiles;
        let key = (data.disk_rev, data.disk_list_rev, largest, inputs.disk_filter.clone());
        if self.disk_rows_key != key {
            self.disk_rows_key = key;
            self.disk_rows_rev += 1;
            self.disk_rows = data.disk_tree.as_ref().map_or_else(Vec::new, |tree| {
                let needle = inputs.disk_filter.trim();
                if largest {
                    tree.largest_files(data.disk_place.folder, DISK_LARGEST_FILES, needle)
                        .into_iter()
                        .map(|(id, group)| DiskRow { id, group, depth: 0 })
                        .collect()
                } else {
                    data.disk_place.rows(tree, needle)
                }
            });
        }
    }
}

pub struct Rastro {
    data: AppData,
    inputs: UiInputs,
    caches: ViewCaches,
    palette: Palette,
    scan_job_id: u64,
    audit_job_id: u64,
    audit_cancel: Arc<AtomicBool>,
    cleanup_job_id: u64,
    load_job_id: u64,
    sizes_job_id: u64,
    /// The user asked for fresh numbers, so known sizes are measured again.
    sizes_outdated: bool,
    sizes_cancel: Arc<AtomicBool>,
    disk_job_id: u64,
    disk_cancel: Arc<AtomicBool>,
    /// Set while a disk scan should give way to everything else; cleared when the user waits for it.
    disk_gentle: Arc<AtomicBool>,
    /// Sent to the Recycle Bin during a disk scan, which may have read them before.
    recycled_during_disk_scan: Vec<PathBuf>,
    /// Avoids waking the GPU during silent background disk pre-scans on other tabs.
    disk_progress_visible: Arc<AtomicBool>,
    disk_preload_queue: VecDeque<PathBuf>,
    initial_orphans_done: bool,
    initial_sizes_done: bool,
    startup_disk_preload_started: bool,
    cancel: Arc<AtomicBool>,
    tx: mpsc::Sender<Event>,
    rx: mpsc::Receiver<Event>,
    last_watch_poll: Instant,
    east_asian_fonts: theme::EastAsianFonts,
    names_rev: [u64; 8],
}

/// Portable when a `dados` folder sits next to the executable; otherwise the per-user data folder,
/// so running the app straight from Downloads does not scatter files there.
fn resolve_data_dir() -> PathBuf {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."));
    // `target\release` and `target\debug` use the project folder.
    let project_root = exe_dir
        .parent()
        .and_then(Path::parent)
        .filter(|root| root.join("Cargo.toml").is_file());
    for base in [Some(exe_dir.as_path()), project_root].into_iter().flatten() {
        let portable = base.join("dados");
        if portable.is_dir() && is_writable(&portable) {
            return portable;
        }
    }
    std::env::var_os("LOCALAPPDATA")
        .map(|local| PathBuf::from(local).join("Rastro"))
        .unwrap_or_else(|| exe_dir.join("dados"))
}

fn is_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".teste-{}", std::process::id()));
    let ok = std::fs::write(&probe, b"").is_ok();
    let _ = std::fs::remove_file(&probe);
    ok
}

fn windows_theme() -> ThemeMode {
    let light = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER)
        .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
        .and_then(|key| key.get_value::<u32, _>("AppsUseLightTheme"));
    if light.is_ok_and(|value| value != 0) {
        ThemeMode::Light
    } else {
        ThemeMode::Dark
    }
}

fn default_true() -> bool {
    true
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Preferences {
    tema: Option<String>,
    #[serde(default = "default_true")]
    mapear_discos_ao_abrir: bool,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            tema: None,
            mapear_discos_ao_abrir: true,
        }
    }
}

impl Preferences {
    fn load(dados: &Path) -> Self {
        std::fs::read(dados.join("preferencias.json"))
            .ok()
            .and_then(|data| serde_json::from_slice(&data).ok())
            .unwrap_or_default()
    }

    fn theme(&self) -> ThemeMode {
        match self.tema.as_deref() {
            Some("claro") => ThemeMode::Light,
            Some("escuro") => ThemeMode::Dark,
            _ => windows_theme(),
        }
    }
}

fn save_preferences(dados: &Path, mode: ThemeMode, auto_scan_disks: bool) -> std::io::Result<()> {
    let tema = match mode {
        ThemeMode::Light => "claro",
        ThemeMode::Dark => "escuro",
    };
    std::fs::create_dir_all(dados)?;
    let data = serde_json::to_vec_pretty(&Preferences {
        tema: Some(tema.into()),
        mapear_discos_ao_abrir: auto_scan_disks,
    })?;
    audit::write_atomic(&dados.join("preferencias.json"), &data)
}

pub fn open_windows_apps() {
    let _ = std::process::Command::new(audit::system_tool("explorer.exe"))
        .arg("ms-settings:appsfeatures")
        .spawn();
}

fn open_in_explorer(path: &Path) {
    let _ = std::process::Command::new(audit::system_tool("explorer.exe"))
        .arg(path)
        .spawn();
}

impl Rastro {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        configure_fonts(&cc.egui_ctx);
        let dados = resolve_data_dir();
        let prefs = Preferences::load(&dados);
        let theme_mode = prefs.theme();
        let auto_scan_disks = prefs.mapear_discos_ao_abrir;
        let palette = apply_theme(&cc.egui_ctx, theme_mode);
        let (tx, rx) = mpsc::channel();
        let ignored = orphans::load_ignored(&dados);

        let mut app = Self {
            data: AppData {
                tab: Tab::Orphans,
                theme_mode,
                apps: Vec::new(),
                apps_rev: 1,
                apps_loading: true,
                program_sizes: BTreeMap::new(),
                program_sizes_rev: 0,
                history: Vec::new(),
                history_rev: 1,
                ignored,
                last_ignored: None,
                orphan_report: None,
                orphan_rev: 1,
                selected_orphan: None,
                selected_orphan_folders: BTreeSet::new(),
                name_search_result: None,
                name_search_rev: 1,
                selected_name_folders: BTreeSet::new(),
                selected_name_files: BTreeSet::new(),
                selected_program: None,
                watching_uninstall: None,
                baseline: None,
                fresh: None,
                auditing: None,
                audit_progress: String::new(),
                audit_failed: false,
                uninstall_queued: false,
                result: None,
                result_path: None,
                result_rev: 1,
                selected_file: None,
                selected_snapshot_roots: BTreeSet::new(),
                selected_snapshot_files: BTreeSet::new(),
                auto_scan_disks,
                disk_drives: Vec::new(),
                disk_tree: None,
                disk_cache: BTreeMap::new(),
                disk_cache_tick: 0,
                disk_rev: 1,
                disk_scan_target: None,
                disk_scan_busy: false,
                disk_scan_background: false,
                disk_scan_progress: None,
                disk_place: DiskPlace::default(),
                disk_list_rev: 0,
                show_ignored_modal: false,
                show_stale_modal: false,
                confirmation: None,
                pending_inventory_delete: None,
                scan_busy: false,
                cleanup_busy: false,
                status: "Mapeando programas instalados…".into(),
                error: None,
                toast: None,
                dados,
            },
            inputs: UiInputs {
                orphans_submode: OrphansSubmode::AutoScan,
                orphan_filter: String::new(),
                orphan_cat: OrphanCategoryFilter::All,
                orphan_drive_filter: None,
                orphan_sort: OrphanSort::SizeDesc,
                program_sort: ProgramSort::NameAsc,
                name_query: String::new(),
                name_search_registry: false,
                name_search_section: NameSearchSection::Folders,
                selected_name_folder: None,
                program_search: String::new(),
                program_drive_filter: None,
                show_system_components: false,
                history_search: String::new(),
                file_search: String::new(),
                file_state_filter: FileStateFilter::All,
                reg_search: String::new(),
                extra_paths: String::new(),
                extra_terms: String::new(),
                include_registry: true,
                ignored_search: String::new(),
                accept_saves: false,
                focus_search: false,
                disk_filter: String::new(),
                disk_color_mode: DiskColorMode::ByFolder,
                disk_list_mode: DiskListMode::Content,
                disk_hovered: None,
            },
            caches: ViewCaches::default(),
            palette,
            scan_job_id: 0,
            audit_job_id: 0,
            audit_cancel: Default::default(),
            cleanup_job_id: 0,
            load_job_id: 0,
            sizes_job_id: 0,
            sizes_outdated: false,
            sizes_cancel: Default::default(),
            disk_job_id: 0,
            disk_cancel: Default::default(),
            disk_gentle: Default::default(),
            recycled_during_disk_scan: Vec::new(),
            disk_progress_visible: Arc::new(AtomicBool::new(false)),
            disk_preload_queue: VecDeque::new(),
            initial_orphans_done: false,
            initial_sizes_done: false,
            startup_disk_preload_started: false,
            cancel: Arc::new(AtomicBool::new(false)),
            tx,
            rx,
            last_watch_poll: Instant::now(),
            east_asian_fonts: Default::default(),
            names_rev: [0; 8],
        };
        app.reload_history(&cc.egui_ctx, false);
        app.refresh_drives(&cc.egui_ctx);
        // Also delivers the list of installed programs.
        app.start_orphan_scan(&cc.egui_ctx);
        app
    }

    /// Runs `work` off the UI thread and delivers the event it returns.
    fn run(
        &self,
        ctx: &egui::Context,
        work: impl FnOnce(&mpsc::Sender<Event>) -> Event + Send + 'static,
    ) {
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        thread::spawn(move || {
            let event = work(&tx);
            let _ = tx.send(event);
            ctx.request_repaint();
        });
    }

    fn refresh_programs(&mut self, ctx: &egui::Context) {
        if !self.data.apps_loading {
            self.data.apps_loading = true;
            self.run(ctx, |_| Event::Programs(audit::installed()));
        }
    }

    /// Measures the programs not measured yet. Starts with the app, so the sizes are usually ready
    /// when the user opens the Desinstalar screen.
    fn measure_programs(&mut self, ctx: &egui::Context) {
        let outdated = std::mem::take(&mut self.sizes_outdated);
        let mut folders = if outdated {
            sizes::pending(&self.data.apps, &BTreeMap::<String, ()>::new())
        } else {
            sizes::pending(&self.data.apps, &self.data.program_sizes)
        };
        let needs_msi = self
            .data
            .apps
            .iter()
            .any(|p| !p.stale && (p.location.is_empty() || p.drive.is_empty()));
        if folders.is_empty() && !needs_msi {
            self.initial_sizes_done = true;
            self.maybe_start_disk_preload(ctx);
            return;
        }
        self.sizes_cancel.store(true, Ordering::Relaxed);
        self.sizes_cancel = Arc::new(AtomicBool::new(false));
        self.sizes_job_id += 1;
        let job_id = self.sizes_job_id;
        let cancel = self.sizes_cancel.clone();
        let mut apps = self.data.apps.clone();
        let known_sizes: BTreeSet<String> = if outdated {
            BTreeSet::new()
        } else {
            self.data.program_sizes.keys().cloned().collect()
        };
        let refresh = ctx.clone();
        self.run(ctx, move |tx| {
            audit::use_background_priority();
            if needs_msi {
                let enriched = audit::resolve_msi_enrichments(&apps, outdated, &cancel);
                if !cancel.load(Ordering::Relaxed) && !enriched.is_empty() {
                    for item in &enriched {
                        for app in apps.iter_mut().filter(|a| a.key == item.key) {
                            if app.location.is_empty() && !item.location.is_empty() {
                                app.location = item.location.clone();
                            }
                            if app.drive.is_empty() && !item.drive.is_empty() {
                                app.drive = item.drive.clone();
                            }
                        }
                        if !item.location.is_empty() {
                            let key = audit::clean_path_str(&item.location).to_lowercase();
                            if !known_sizes.contains(&key) {
                                folders.insert(key);
                            }
                        }
                    }
                    let _ = tx.send(Event::MsiEnriched(job_id, enriched));
                    refresh.request_repaint();
                }
            }
            if !folders.is_empty() && !cancel.load(Ordering::Relaxed) {
                sizes::measure(folders, &apps, &cancel, |folder, size| {
                    let _ = tx.send(Event::ProgramSize(job_id, Some((folder, size))));
                    refresh.request_repaint();
                });
            }
            Event::ProgramSize(job_id, None)
        });
    }

    fn reload_history(&self, ctx: &egui::Context, announce: bool) {
        let folder = self.data.dados.join("auditorias");
        self.run(ctx, move |_| Event::History {
            list: audit::history(&folder),
            announce,
        });
    }

    fn refresh_drives(&self, ctx: &egui::Context) {
        self.run(ctx, |_| Event::DrivesLoaded(disk_map::list_drives()));
    }

    fn stash_active_disk(&mut self) {
        let Some(tree) = self.data.disk_tree.take() else {
            return;
        };
        let key = disk_cache_key(&tree.root_path);
        self.data.disk_cache_tick += 1;
        let tick = self.data.disk_cache_tick;
        self.data.disk_cache.insert(
            key,
            CachedDisk {
                tree,
                place: std::mem::take(&mut self.data.disk_place),
                filter: self.inputs.disk_filter.clone(),
                last_used: tick,
            },
        );
        self.trim_disk_cache();
    }

    fn trim_disk_cache(&mut self) {
        while self.data.disk_cache.len() > MAX_CACHED_DISKS {
            let oldest = self
                .data
                .disk_cache
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(k, _)| k.clone());
            let Some(victim) = oldest else {
                break;
            };
            self.data.disk_cache.remove(&victim);
        }
    }

    fn maybe_start_disk_preload(&mut self, ctx: &egui::Context) {
        if self.startup_disk_preload_started
            || !self.data.auto_scan_disks
            || !self.initial_orphans_done
            || !self.initial_sizes_done
            || self.data.disk_drives.is_empty()
        {
            return;
        }
        self.startup_disk_preload_started = true;
        self.queue_fixed_drives_preload(ctx);
    }

    fn queue_fixed_drives_preload(&mut self, ctx: &egui::Context) {
        for drive in &self.data.disk_drives {
            if drive.is_removable {
                continue;
            }
            if self.data.is_disk_cached(&drive.root) || self.data.is_disk_scanning(&drive.root) {
                continue;
            }
            let path = PathBuf::from(&drive.root);
            let key = disk_cache_key(&path);
            if !self
                .disk_preload_queue
                .iter()
                .any(|p| disk_cache_key(p) == key)
            {
                self.disk_preload_queue.push_back(path);
            }
        }
        self.start_next_preload(ctx);
    }

    fn start_next_preload(&mut self, ctx: &egui::Context) {
        if !self.data.auto_scan_disks || self.data.disk_scan_busy {
            return;
        }
        while let Some(next) = self.disk_preload_queue.pop_front() {
            let root_str = next.to_string_lossy();
            if self.data.is_disk_cached(&root_str) {
                continue;
            }
            self.start_disk_scan(next, true, ctx);
            break;
        }
    }

    fn select_or_scan_disk(&mut self, root: PathBuf, ctx: &egui::Context) {
        let key = disk_cache_key(&root);
        let shown = self
            .data
            .disk_tree
            .as_ref()
            .is_some_and(|t| disk_cache_key(&t.root_path) == key);
        if shown || self.data.disk_cache.contains_key(&key) {
            // The map is ready: whatever is being read goes on without hiding it.
            self.data.disk_scan_background = self.data.disk_scan_busy;
        }
        if shown {
            return;
        }
        // If this exact drive is already being pre-scanned in background, promote it to foreground
        // instead of restarting from scratch.
        if self.data.disk_scan_busy
            && self.data.disk_scan_background
            && self
                .data
                .disk_scan_target
                .as_ref()
                .is_some_and(|t| disk_cache_key(t) == key)
        {
            self.data.disk_scan_background = false;
            self.disk_gentle.store(false, Ordering::Relaxed);
            self.data.status = format!("Mapeando {}…", root.display());
            return;
        }
        if let Some(cached) = self.data.disk_cache.remove(&key) {
            self.stash_active_disk();
            let bytes = cached.tree.node(0).map_or(0, |n| n.bytes);
            let files = cached.tree.node(0).map_or(0, |n| n.files as usize);
            if !self.data.disk_scan_busy {
                self.data.disk_scan_target = Some(cached.tree.root_path.clone());
            }
            self.data.disk_tree = Some(cached.tree);
            self.data.disk_place = cached.place;
            self.inputs.disk_filter = cached.filter;
            self.data.disk_rev += 1;
            self.data.status = format!(
                "{} em {}, em {}",
                audit::bytes(bytes),
                count_of(files, "arquivo", "arquivos"),
                root.to_string_lossy().trim_end_matches('\\'),
            );
            return;
        }
        self.start_disk_scan(root, false, ctx);
    }

    fn start_disk_scan(&mut self, root: PathBuf, background: bool, ctx: &egui::Context) {
        // If a different drive was pre-scanning in background, put it back in the queue so it
        // finishes after the user's chosen drive.
        if self.data.disk_scan_busy
            && self.data.disk_scan_background
            && let Some(prev) = self.data.disk_scan_target.clone()
            && self.data.auto_scan_disks
        {
            let prev_key = disk_cache_key(&prev);
            if !self
                .disk_preload_queue
                .iter()
                .any(|p| disk_cache_key(p) == prev_key)
            {
                self.disk_preload_queue.push_front(prev);
            }
        }
        let key = disk_cache_key(&root);
        self.disk_preload_queue
            .retain(|p| disk_cache_key(p) != key);

        self.disk_cancel.store(true, Ordering::Relaxed);
        self.disk_job_id += 1;
        let job_id = self.disk_job_id;
        let cancel = Arc::new(AtomicBool::new(false));
        self.disk_cancel = cancel.clone();
        let gentle = Arc::new(AtomicBool::new(background));
        self.disk_gentle = Arc::clone(&gentle);
        self.recycled_during_disk_scan.clear();

        self.data.disk_scan_target = Some(root.clone());
        self.data.disk_scan_busy = true;
        self.data.disk_scan_background = background;
        self.data.disk_scan_progress = None;
        if !background {
            self.data.error = None;
            self.data.status = format!("Mapeando {}…", root.display());
        }

        let show_progress = !background || self.data.tab == Tab::DiskMap;
        self.disk_progress_visible
            .store(show_progress, Ordering::Relaxed);
        let progress_visible = Arc::clone(&self.disk_progress_visible);
        let refresh = ctx.clone();
        self.run(ctx, move |tx| {
            let result = disk_map::scan_disk(&root, &gentle, &cancel, |prog| {
                if progress_visible.load(Ordering::Relaxed) {
                    let _ = tx.send(Event::DiskScanProgress(job_id, prog));
                    refresh.request_repaint();
                }
            });
            Event::DiskScanFinished(job_id, result)
        });
    }

    fn load_missing_fonts(&mut self, ctx: &egui::Context) {
        let d = &self.data;
        let rev = [
            d.apps_rev,
            d.history_rev,
            d.orphan_rev,
            d.name_search_rev,
            d.result_rev,
            d.disk_rev,
            self.caches.treemap_rev,
            self.caches.disk_rows_rev,
        ];
        if std::mem::replace(&mut self.names_rev, rev) == rev {
            return;
        }
        let apps = d.apps.iter().flat_map(|a| [&a.name, &a.publisher]);
        let history = d.history.iter().map(|h| &h.program.name);
        let groups = d.orphan_report.iter().flat_map(|r| &r.groups);
        let found = d.name_search_result.iter().flat_map(|r| &r.folders);
        let folders = groups
            .clone()
            .flat_map(|g| &g.folders)
            .chain(found)
            .flat_map(|f| f.preview.iter().map(|e| e.name.as_str()).chain(f.path.to_str()));
        let files = d.result.iter().flat_map(|s| &s.files).map(|f| &f.path);
        let disk_names = d.disk_tree.iter().flat_map(|t| {
            let tiles = self.caches.treemap_tiles.iter().filter_map(|tile| tile.node_id);
            let rows = self.caches.disk_rows.iter().map(|row| row.id);
            tiles.chain(rows).map(|id| t.node_name(id))
        });
        let names = apps
            .chain(history)
            .chain(groups.map(|g| &g.display_name))
            .chain(files)
            .map(String::as_str);
        self.east_asian_fonts
            .ensure(ctx, names.chain(folders).chain(disk_names));
    }

    fn latest_baseline(&self, program: &Program) -> Option<InventorySummary> {
        self.data
            .history
            .iter()
            .find(|s| {
                s.phase == "Antes" && audit::same_program(&s.program, program)
            })
            .cloned()
    }

    fn persist_ignored(&mut self) {
        if let Err(e) = orphans::save_ignored(&self.data.dados, &self.data.ignored) {
            self.show_toast(
                format!("Não foi possível salvar a lista de ignorados: {e}"),
                true,
                None,
            );
        }
    }

    fn show_toast(&mut self, msg: impl Into<String>, is_error: bool, undo: Option<String>) {
        self.data.toast = Some(ToastState {
            message: msg.into(),
            is_error,
            undo_label: undo,
            expires_at: Instant::now() + Duration::from_secs(if is_error { 14 } else { 6 }),
        });
    }

    fn next_scan_job(&mut self) -> (u64, Arc<AtomicBool>) {
        self.cancel.store(true, Ordering::Relaxed);
        self.scan_job_id += 1;
        self.cancel = Arc::new(AtomicBool::new(false));
        (self.scan_job_id, self.cancel.clone())
    }

    fn cancel_audit(&mut self) {
        self.audit_cancel.store(true, Ordering::Relaxed);
        self.audit_job_id += 1;
        self.data.auditing = None;
        self.data.audit_progress.clear();
        self.data.uninstall_queued = false;
    }

    fn select_program(&mut self, p: Program) {
        self.load_job_id += 1;
        self.cancel_audit();
        self.data.fresh = None;
        self.data.audit_failed = false;
        // They describe the previous program.
        self.inputs.extra_terms.clear();
        self.inputs.extra_paths.clear();
        self.data.baseline = self.latest_baseline(&p);
        self.data.selected_program = Some(p);
        self.data.result = None;
        self.data.result_path = None;
        self.data.result_rev += 1;
        self.data.selected_file = None;
        self.data.selected_snapshot_roots.clear();
        self.data.selected_snapshot_files.clear();
        self.inputs.file_search.clear();
        self.inputs.reg_search.clear();
        self.inputs.file_state_filter = FileStateFilter::All;
        self.data.error = None;
    }

    fn start_orphan_scan(&mut self, ctx: &egui::Context) {
        let (job_id, cancel) = self.next_scan_job();
        let ignored = self.data.ignored.clone();
        let dados = self.data.dados.clone();
        let refresh = ctx.clone();

        self.data.scan_busy = true;
        self.data.error = None;
        self.inputs.orphans_submode = OrphansSubmode::AutoScan;
        self.data.status = "Procurando sobras…".into();

        self.run(ctx, move |tx| {
            // A fresh list every time: a program installed a minute ago must not look orphaned.
            let apps = audit::installed();
            let _ = tx.send(Event::Programs(apps.clone()));
            let report = orphans::scan_orphans(
                &apps,
                &ignored,
                cancel,
                |msg| {
                    let _ = tx.send(Event::Progress(job_id, msg));
                    refresh.request_repaint();
                },
                &dados,
            );
            Event::OrphansFinished(job_id, report)
        });
    }

    fn start_name_search(&mut self, ctx: &egui::Context) {
        let query = self.inputs.name_query.trim().to_owned();
        if query.is_empty() {
            return;
        }
        let (job_id, cancel) = self.next_scan_job();
        let include_registry = self.inputs.name_search_registry;
        let dados = self.data.dados.clone();
        let refresh = ctx.clone();

        self.data.scan_busy = true;
        self.data.error = None;
        self.data.selected_name_folders.clear();
        self.data.selected_name_files.clear();
        self.data.status = format!("Procurando por \"{query}\"…");

        self.run(ctx, move |tx| {
            let apps = audit::installed();
            let result = orphans::search_by_name(
                &query,
                include_registry,
                &apps,
                cancel,
                |msg| {
                    let _ = tx.send(Event::Progress(job_id, msg));
                    refresh.request_repaint();
                },
                &dados,
            );
            Event::NameSearchFinished(job_id, result)
        });
    }

    /// `wait` gives the uninstaller time to finish deleting files.
    fn begin_audit(&mut self, phase: AuditPhase, wait: bool, ctx: &egui::Context) {
        let Some(program) = self.data.selected_program.clone() else {
            return;
        };
        let after = phase == AuditPhase::After;
        if after && !self.data.has_baseline() {
            return;
        }
        self.cancel_audit();
        let job_id = self.audit_job_id;
        let cancel = Arc::new(AtomicBool::new(false));
        self.audit_cancel = cancel.clone();

        let unsaved = self.data.unsaved_analysis().filter(|_| after);
        let fresh = self.data.fresh.clone().filter(|_| after);
        let saved = self.data.baseline.clone().filter(|_| after);
        let lines = |text: &str| {
            text.lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        };
        let terms = lines(&self.inputs.extra_terms);
        let extra = lines(&self.inputs.extra_paths);
        let include_registry = self.inputs.include_registry;
        let dados = self.data.dados.clone();
        let refresh = ctx.clone();

        self.data.auditing = Some(phase);
        self.data.audit_failed = false;
        self.data.error = None;
        self.data.result = None;
        self.data.result_path = None;
        self.data.result_rev += 1;
        self.data.selected_file = None;
        self.data.selected_snapshot_roots.clear();
        self.data.selected_snapshot_files.clear();
        if after {
            self.data.status = format!("Procurando o que {} deixou…", program.name);
        } else {
            self.data.fresh = None;
        }

        self.run(ctx, move |tx| {
            let folder = dados.join("auditorias");
            let work = || {
                if after {
                    if let Some(unsaved) = &unsaved {
                        audit::save(unsaved, &folder)?;
                    }
                } else {
                    audit::use_background_priority();
                    // Skims through the list without starting an analysis for every click.
                    thread::sleep(Duration::from_millis(250));
                    if cancel.load(Ordering::Relaxed) {
                        return Err("Análise cancelada.".into());
                    }
                }
                let baseline = match (fresh, saved) {
                    (Some(fresh), _) => Some(Snapshot::clone(&fresh)),
                    (None, Some(saved)) => Some(audit::load_snapshot(&saved.path)?),
                    (None, None) => None,
                };
                if wait && let Some(baseline) = &baseline {
                    let mut folders = baseline.direct_paths.clone();
                    folders.push(program.location.clone());
                    audit::wait_until_settled(&folders, &cancel);
                }
                let req = audit::ScanRequest {
                    program,
                    baseline,
                    terms,
                    extra,
                    include_registry,
                    exclude: dados.clone(),
                    background: !after,
                };
                let snapshot = audit::scan(req, cancel, |message| {
                    let _ = tx.send(Event::AuditProgress(job_id, message));
                    refresh.request_repaint();
                })?;
                let path = if after {
                    Some(audit::save(&snapshot, &folder)?)
                } else {
                    None
                };
                Ok((snapshot, path))
            };
            Event::AuditFinished(job_id, Box::new(work()))
        });
    }

    /// Opens the uninstaller, but never before the analysis is done and saved.
    fn uninstall_selected(&mut self, ctx: &egui::Context) {
        let running = self.data.auditing == Some(AuditPhase::Before);
        if self.data.fresh.is_none() && !self.data.audit_failed {
            if !running {
                self.begin_audit(AuditPhase::Before, false, ctx);
            }
            self.data.uninstall_queued = true;
            return;
        }
        self.launch_uninstaller(false, ctx);
    }

    fn launch_uninstaller(&mut self, windows_settings: bool, ctx: &egui::Context) {
        self.data.uninstall_queued = false;
        let selected = self.data.selected_program.as_ref();
        // Only commands currently in the Registry are executed, never one read from a saved
        // inventory file.
        let target = selected.and_then(|p| {
            self.data
                .apps
                .iter()
                .find(|a| !a.stale && audit::same_program(a, p))
                .cloned()
        });
        let Some(target) = target else {
            if windows_settings {
                open_windows_apps();
            } else {
                self.show_toast("Este programa não está mais instalado.", true, None);
            }
            return;
        };
        self.data.watching_uninstall = Some((target.clone(), Instant::now() + UNINSTALL_WATCH));
        self.last_watch_poll = Instant::now();
        let job_id = self.audit_job_id;
        let unsaved = self.data.unsaved_analysis();
        let folder = self.data.dados.join("auditorias");
        self.run(ctx, move |tx| {
            if let Some(unsaved) = unsaved {
                let _ = tx.send(Event::AnalysisSaved(job_id, audit::save(&unsaved, &folder)));
            }
            let answer = if windows_settings || target.uninstall_string.is_empty() {
                open_windows_apps();
                Ok(())
            } else {
                audit::launch_uninstaller(&target)
            };
            Event::UninstallerLaunched(answer.map(|()| target.name))
        });
    }

    fn prepare_cleanup_batch(&mut self, specs: Vec<CleanupItemSpec>, ctx: &egui::Context) {
        if specs.is_empty() || self.data.cleanup_busy {
            return;
        }
        self.cleanup_job_id += 1;
        let job_id = self.cleanup_job_id;
        self.data.cleanup_busy = true;
        self.data.error = None;
        self.data.status = "Validando integridade e segurança antes de enviar à Lixeira…".into();

        self.run(ctx, move |_| {
            let apps = audit::installed();
            let mut seen = BTreeSet::new();
            let mut dir_paths: Vec<String> = Vec::new();
            let mut targets = Vec::new();
            let mut skipped_errors = Vec::new();

            // Folders first so any selected child files inside an already-selected folder are skipped cleanly.
            let mut ordered = specs;
            ordered.sort_by_key(CleanupItemSpec::is_file);

            for spec in ordered {
                let norm_path = audit::clean_path_str(&spec.path().to_string_lossy()).to_lowercase();
                if !seen.insert(norm_path.clone()) {
                    continue;
                }
                if spec.is_file()
                    && dir_paths.iter().any(|d| audit::inside(&norm_path, d))
                {
                    continue;
                }
                let res = match spec {
                    CleanupItemSpec::SnapshotRoot(path, snapshot) => {
                        let p_str = norm_path.clone();
                        cleanup::prepare(&path, &snapshot, &apps).map(|plan| {
                            dir_paths.push(p_str);
                            CleanupTarget::SnapshotRoot(plan, snapshot)
                        })
                    }
                    CleanupItemSpec::SnapshotFile(path, snapshot) => {
                        cleanup::prepare_file(&path, Some(&snapshot.program), &apps)
                            .map(CleanupTarget::SingleFile)
                    }
                    CleanupItemSpec::OrphanFolder(path) => {
                        let p_str = norm_path.clone();
                        cleanup::prepare_orphan(&path, &apps).map(|plan| {
                            dir_paths.push(p_str);
                            CleanupTarget::OrphanFolder(plan)
                        })
                    }
                    CleanupItemSpec::SingleFile(path) => {
                        cleanup::prepare_file(&path, None, &apps).map(CleanupTarget::SingleFile)
                    }
                };
                match res {
                    Ok(t) => targets.push(t),
                    Err(e) => {
                        skipped_errors.push((PathBuf::from(norm_path), e));
                    }
                }
            }

            let out = if targets.is_empty() {
                let first_err = skipped_errors
                    .into_iter()
                    .next()
                    .map(|(_, e)| e)
                    .unwrap_or_else(|| "Nenhum item válido encontrado para limpeza.".into());
                Err(first_err)
            } else {
                let total_bytes = targets.iter().map(|t| t.plan().bytes).sum();
                let total_files = targets.iter().map(|t| t.plan().files).sum();
                let total_saves = targets.iter().map(|t| t.plan().saves).sum();
                Ok(PreparedBatch {
                    targets,
                    skipped_errors,
                    total_bytes,
                    total_files,
                    total_saves,
                })
            };

            Event::Prepared(job_id, out)
        });
    }

    fn execute_confirmed_cleanup(&mut self, ctx: &egui::Context) {
        let Some(batch) = self.data.confirmation.take() else {
            return;
        };
        self.cleanup_job_id += 1;
        let job_id = self.cleanup_job_id;
        self.data.cleanup_busy = true;
        self.data.error = None;
        self.data.status = format!("Enviando {} item(ns) para a Lixeira…", batch.targets.len());

        let dados = self.data.dados.clone();

        self.run(ctx, move |_| {
            let apps = audit::installed();
            let mut recycled = Vec::new();
            let mut failed = Vec::new();
            for target in batch.targets {
                let is_file = target.is_file();
                let path = target.plan().path.clone();
                let bytes = target.plan().bytes;
                let res = match target {
                    CleanupTarget::SnapshotRoot(plan, snapshot) => {
                        cleanup::recycle(&plan, &snapshot, &apps)
                    }
                    CleanupTarget::OrphanFolder(plan) => cleanup::recycle_orphan(&plan, &apps),
                    CleanupTarget::SingleFile(plan) => cleanup::recycle_file(&plan, &apps),
                };
                match res {
                    Ok(()) => recycled.push((path, is_file, bytes)),
                    Err(e) => failed.push((path, e)),
                }
            }

            if !recycled.is_empty() {
                let _ = std::fs::create_dir_all(&dados);
                let ts = audit::now();
                let seq = LOG_COUNTER.fetch_add(1, Ordering::Relaxed);
                let payload = if recycled.len() == 1 {
                    let (ref p, is_file, bytes) = recycled[0];
                    serde_json::json!({
                        "action": "recycle",
                        "kind": if is_file { "file" } else { "folder" },
                        "path": p,
                        "bytes": bytes,
                        "timestamp": ts
                    })
                } else {
                    let items: Vec<_> = recycled
                        .iter()
                        .map(|(p, is_file, bytes)| {
                            serde_json::json!({
                                "kind": if *is_file { "file" } else { "folder" },
                                "path": p,
                                "bytes": bytes,
                            })
                        })
                        .collect();
                    serde_json::json!({
                        "action": "recycle_batch",
                        "count": items.len(),
                        "items": items,
                        "timestamp": ts
                    })
                };
                let _ = audit::write_atomic(
                    &dados.join(format!("limpeza-{ts}-{seq}.json")),
                    &serde_json::to_vec_pretty(&payload).unwrap_or_default(),
                );
            }

            Event::Cleaned(job_id, BatchRecycleSummary { recycled, failed })
        });
    }

    fn execute_inventory_delete(&mut self, ctx: &egui::Context) {
        let Some(pending) = self.data.pending_inventory_delete.take() else {
            return;
        };
        self.cleanup_job_id += 1;
        let job_id = self.cleanup_job_id;
        self.data.cleanup_busy = true;
        self.data.status = "Enviando inventário salvo para a Lixeira…".into();

        self.run(ctx, move |_| {
            let recycle = |path: &Path| {
                cleanup::prepare_file(path, None, &[])
                    .and_then(|plan| cleanup::recycle_file(&plan, &[]))
            };
            let md_path = audit::report_md_path(&pending.json_path);
            let result = recycle(&pending.json_path).and_then(|()| {
                if md_path.is_file() {
                    recycle(&md_path)
                } else {
                    Ok(())
                }
            });
            Event::InventoryDeleted(
                job_id,
                result.map(|()| (pending.json_path, pending.program_name)),
            )
        });
    }

    fn process_events(&mut self, ctx: &egui::Context) {
        while let Ok(event) = self.rx.try_recv() {
            match event {
                Event::Programs(mut apps) => {
                    self.data.apps_loading = false;
                    // What the Windows Installer already told stays until it is asked again.
                    for app in apps.iter_mut().filter(|a| a.location.is_empty() || a.drive.is_empty()) {
                        if let Some(old) = self.data.apps.iter().find(|o| o.key == app.key) {
                            if app.location.is_empty() && Path::new(&old.location).is_dir() {
                                app.location.clone_from(&old.location);
                            }
                            if app.drive.is_empty() {
                                app.drive.clone_from(&old.drive);
                            }
                        }
                    }
                    let current =
                        |p: &Program| apps.iter().find(|a| !a.stale && audit::same_program(a, p));
                    // An update may have changed the name, which includes the version.
                    if let Some(selected) = &mut self.data.selected_program
                        && let Some(now) = current(selected)
                        && now.name != selected.name
                    {
                        *selected = now.clone();
                    }
                    let watched = self
                        .data
                        .watching_uninstall
                        .take_if(|(program, _)| current(program).is_none())
                        .map(|(program, _)| program.name);
                    let selected = self
                        .data
                        .selected_program
                        .as_ref()
                        .filter(|p| self.data.is_installed(p) && current(p).is_none())
                        .map(|p| p.name.clone());
                    let active_count = apps.iter().filter(|a| !a.stale && !a.system_component).count();
                    self.data.apps = apps;
                    self.data.apps_rev += 1;
                    if let Some(name) = selected {
                        if self.data.has_baseline() {
                            self.begin_audit(AuditPhase::After, true, ctx);
                        } else {
                            self.cancel_audit();
                            self.show_toast(
                                format!("{name} foi desinstalado. Veja em Sobras o que ficou."),
                                false,
                                None,
                            );
                        }
                    } else if let Some(name) = watched {
                        self.show_toast(
                            format!(
                                "{name} foi desinstalado. Abra a análise dele no Histórico para ver as sobras."
                            ),
                            false,
                            None,
                        );
                    } else if self.sizes_outdated && !self.data.busy() {
                        self.data.status = format!("{active_count} programas instalados mapeados");
                    }
                    self.measure_programs(ctx);
                }
                Event::ProgramSize(job_id, measured) => {
                    if job_id != self.sizes_job_id {
                        continue;
                    }
                    if let Some((folder, size)) = measured {
                        self.data.program_sizes.insert(folder, size);
                    } else {
                        self.data.program_sizes_rev += 1;
                        self.initial_sizes_done = true;
                        self.maybe_start_disk_preload(ctx);
                    }
                }
                Event::MsiEnriched(job_id, items) => {
                    if job_id != self.sizes_job_id {
                        continue;
                    }
                    let mut changed = false;
                    for item in items {
                        for app in self.data.apps.iter_mut().filter(|a| a.key == item.key) {
                            if app.location.is_empty() && !item.location.is_empty() {
                                app.location = item.location.clone();
                                changed = true;
                            }
                            if app.drive.is_empty() && !item.drive.is_empty() {
                                app.drive = item.drive.clone();
                                changed = true;
                            }
                        }
                        if let Some(sel) = &mut self.data.selected_program
                            && sel.key == item.key
                        {
                            if sel.location.is_empty() && !item.location.is_empty() {
                                sel.location = item.location.clone();
                            }
                            if sel.drive.is_empty() && !item.drive.is_empty() {
                                sel.drive = item.drive.clone();
                            }
                        }
                    }
                    if changed {
                        self.data.apps_rev += 1;
                    }
                }
                Event::DrivesLoaded(drives) => {
                    self.data.disk_drives = drives;
                    self.maybe_start_disk_preload(ctx);
                }
                Event::DiskFolderPicked(picked) => {
                    if let Some(path) = picked {
                        self.start_disk_scan(path, false, ctx);
                    }
                }
                Event::DiskScanProgress(job_id, prog) => {
                    if job_id == self.disk_job_id {
                        self.data.disk_scan_progress = Some(prog);
                    }
                }
                Event::DiskScanFinished(job_id, answer) => {
                    if job_id != self.disk_job_id {
                        continue;
                    }
                    let was_background = self.data.disk_scan_background;
                    self.data.disk_scan_busy = false;
                    self.data.disk_scan_background = false;
                    self.data.disk_scan_progress = None;
                    match answer {
                        Ok(mut tree) => {
                            for path in self.recycled_during_disk_scan.drain(..) {
                                if !path.exists()
                                    && let Some(id) = tree.find_path(&path)
                                {
                                    tree.detach_node(id);
                                }
                            }
                            let bytes = tree.node(0).map_or(0, |n| n.bytes);
                            let files = tree.node(0).map_or(0, |n| n.files as usize);
                            let secs = format!("{:.1} s", tree.elapsed_ms as f64 / 1000.0).replace('.', ",");
                            let key = disk_cache_key(&tree.root_path);
                            if was_background
                                && self
                                    .data
                                    .disk_tree
                                    .as_ref()
                                    .is_some_and(|t| disk_cache_key(&t.root_path) != key)
                            {
                                // User already has another drive on screen: cache silently.
                                let root = tree.root_path.display();
                                if self.data.status == format!("Mapeando {root}…") {
                                    self.data.status = format!("Mapa de {root} pronto");
                                }
                                self.data.disk_cache_tick += 1;
                                self.data.disk_cache.insert(
                                    key,
                                    CachedDisk {
                                        tree: Arc::new(tree),
                                        place: DiskPlace::default(),
                                        filter: String::new(),
                                        last_used: self.data.disk_cache_tick,
                                    },
                                );
                                self.trim_disk_cache();
                            } else {
                                if !was_background {
                                    self.data.status = format!(
                                        "Mapa pronto: {} em {} ({secs})",
                                        audit::bytes(bytes),
                                        count_of(files, "arquivo", "arquivos"),
                                    );
                                }
                                if self
                                    .data
                                    .disk_tree
                                    .as_ref()
                                    .is_some_and(|t| disk_cache_key(&t.root_path) != key)
                                {
                                    self.stash_active_disk();
                                }
                                self.data.disk_cache.remove(&key);
                                // Reading the same drive again keeps the user in the same folder.
                                let old = self.data.disk_tree.take();
                                let same_folder = self.data.disk_place.follow(|id| {
                                    let old = old.as_ref()?;
                                    let is_dir = old.node(id)?.is_dir();
                                    tree.find_path(&old.full_path(id))
                                        .filter(|&id| tree.node(id).is_some_and(|n| n.is_dir() == is_dir))
                                });
                                if !same_folder {
                                    self.inputs.disk_filter.clear();
                                }
                                self.data.disk_tree = Some(Arc::new(tree));
                                self.data.disk_rev += 1;
                            }
                            if !was_background {
                                self.refresh_drives(ctx);
                            }
                            self.start_next_preload(ctx);
                        }
                        Err(e) => {
                            if !was_background {
                                self.data.status = "Análise de disco interrompida".into();
                                if !e.to_lowercase().contains("cancelada") {
                                    self.data.error = Some(e.clone());
                                    self.show_toast(e, true, None);
                                }
                            }
                            self.start_next_preload(ctx);
                        }
                    }
                }
                Event::History { list, announce } => {
                    self.data.history = list;
                    self.data.history_rev += 1;
                    let still_saved = self
                        .data
                        .baseline
                        .as_ref()
                        .is_some_and(|b| self.data.history.iter().any(|h| h.path == b.path));
                    if !still_saved {
                        self.data.baseline = self
                            .data
                            .selected_program
                            .as_ref()
                            .and_then(|p| self.latest_baseline(p));
                    }
                    if announce {
                        self.show_toast("Histórico atualizado.", false, None);
                    }
                }
                Event::SnapshotLoaded(job_id, path, answer) => {
                    if job_id != self.load_job_id {
                        continue;
                    }
                    match answer {
                        Ok(snapshot) => {
                            self.data.result = Some(snapshot);
                            self.data.result_path = Some(path);
                            self.data.result_rev += 1;
                        }
                        Err(e) => self.show_toast(e, true, None),
                    }
                }
                Event::Progress(job_id, msg) => {
                    if job_id == self.scan_job_id {
                        self.data.status = msg;
                    }
                }
                Event::OrphansFinished(job_id, answer) => {
                    if job_id != self.scan_job_id {
                        continue;
                    }
                    self.data.scan_busy = false;
                    match answer {
                        Ok(mut report) => {
                            // The user may have ignored or removed items while this was running.
                            report.groups.retain(|g| !self.data.ignored.contains(&g.key));
                            report.retain_folders(|f| f.path.exists());
                            let total = report.groups.len();
                            let bytes: u64 = report.groups.iter().map(|g| g.total_bytes).sum();
                            self.data.selected_orphan =
                                report.groups.first().map(|g| g.key.clone());
                            self.data.selected_orphan_folders.clear();
                            self.data.status = match total {
                                0 => "Varredura concluída. Nenhuma sobra encontrada.".into(),
                                1 => format!("Varredura concluída: 1 grupo, {}", audit::bytes(bytes)),
                                _ => format!(
                                    "Varredura concluída: {total} grupos, {}",
                                    audit::bytes(bytes)
                                ),
                            };
                            self.data.orphan_report = Some(report);
                            self.data.orphan_rev += 1;
                        }
                        Err(e) => {
                            self.data.status = "Varredura interrompida".into();
                            if !e.to_lowercase().contains("cancelada") {
                                self.data.error = Some(e.clone());
                                self.show_toast(e, true, None);
                            }
                        }
                    }
                    self.initial_orphans_done = true;
                    self.maybe_start_disk_preload(ctx);
                }
                Event::NameSearchFinished(job_id, answer) => {
                    if job_id != self.scan_job_id {
                        continue;
                    }
                    self.data.scan_busy = false;
                    match answer {
                        Ok(res) => {
                            self.data.status = format!(
                                "Busca por \"{}\" · {} pastas, {} arquivos, {} chaves",
                                res.query,
                                res.folders.len(),
                                res.loose_files.len(),
                                res.registry.len()
                            );
                            self.inputs.selected_name_folder =
                                res.folders.first().map(|f| f.path.clone());
                            self.inputs.name_search_section = if !res.folders.is_empty() {
                                NameSearchSection::Folders
                            } else if !res.loose_files.is_empty() {
                                NameSearchSection::Files
                            } else if !res.registry.is_empty() {
                                NameSearchSection::Registry
                            } else {
                                NameSearchSection::Folders
                            };
                            self.data.name_search_result = Some(res);
                            self.data.name_search_rev += 1;
                        }
                        Err(e) => {
                            self.data.status = "Busca interrompida".into();
                            if !e.to_lowercase().contains("cancelada") {
                                self.data.error = Some(e.clone());
                                self.show_toast(e, true, None);
                            }
                        }
                    }
                }
                Event::AuditProgress(job_id, msg) => {
                    if job_id == self.audit_job_id {
                        self.data.audit_progress = msg;
                    }
                }
                Event::AuditFinished(job_id, answer) => {
                    if job_id != self.audit_job_id {
                        continue;
                    }
                    let phase = self.data.auditing.take();
                    self.data.audit_progress.clear();
                    let queued = std::mem::take(&mut self.data.uninstall_queued);
                    match *answer {
                        Ok((snapshot, path)) => {
                            let name = &snapshot.program.name;
                            let count = snapshot.files.len();
                            let files = count_of(count, "arquivo", "arquivos");
                            let after = phase == Some(AuditPhase::After);
                            let msg = match (after, count) {
                                (false, _) => format!("{name}: {files} na análise"),
                                (true, 0) => format!("{name} não deixou arquivos"),
                                (true, 1) => format!("{name}: 1 arquivo ficou para trás"),
                                (true, _) => format!("{name}: {files} ficaram para trás"),
                            };
                            self.data.status = msg.clone();
                            let snapshot = Arc::new(snapshot);
                            self.data.result = Some(snapshot.clone());
                            self.data.result_path = path;
                            self.data.result_rev += 1;
                            if after {
                                self.data.fresh = None;
                                self.show_toast(msg, false, None);
                                if !ctx.input(|i| i.focused) {
                                    ctx.send_viewport_cmd(
                                        egui::ViewportCommand::RequestUserAttention(
                                            egui::UserAttentionType::Informational,
                                        ),
                                    );
                                }
                                self.reload_history(ctx, false);
                                self.refresh_programs(ctx);
                            } else {
                                self.data.fresh = Some(snapshot);
                                if queued {
                                    self.launch_uninstaller(false, ctx);
                                }
                            }
                        }
                        Err(e) => {
                            self.data.status = "Análise interrompida".into();
                            self.data.audit_failed = phase == Some(AuditPhase::Before);
                            if !e.to_lowercase().contains("cancelada") {
                                self.data.error = Some(e.clone());
                                self.show_toast(e, true, None);
                            }
                        }
                    }
                }
                Event::AnalysisSaved(job_id, answer) => match answer {
                    Ok(path) => {
                        if job_id == self.audit_job_id
                            && let Some(fresh) = &self.data.fresh
                        {
                            self.data.baseline = Some(InventorySummary::of(path.clone(), fresh));
                            self.data.result_path = Some(path);
                        }
                        self.reload_history(ctx, false);
                    }
                    Err(e) => {
                        let msg = format!("Não foi possível salvar a análise: {e}");
                        self.data.error = Some(msg.clone());
                        self.show_toast(msg, true, None);
                    }
                },
                Event::Prepared(job_id, answer) => {
                    if job_id != self.cleanup_job_id {
                        continue;
                    }
                    self.data.cleanup_busy = false;
                    match answer {
                        Ok(batch) => {
                            self.data.confirmation = Some(batch);
                            self.inputs.accept_saves = false;
                            self.data.status = "Revise os itens antes de enviar à Lixeira.".into();
                        }
                        Err(e) => {
                            self.data.error = Some(e.clone());
                            self.data.status = "Nenhum item foi alterado.".into();
                            self.show_toast(e, true, None);
                        }
                    }
                }
                Event::Cleaned(job_id, summary) => {
                    if job_id != self.cleanup_job_id {
                        continue;
                    }
                    self.data.cleanup_busy = false;
                    let total_freed: u64 = summary.recycled.iter().map(|(_, _, b)| *b).sum();
                    let recycled_count = summary.recycled.len();

                    for (path, is_file, _) in &summary.recycled {
                        let path_str = path.to_string_lossy();
                        // Remove from snapshot result
                        if let Some(s) = self.data.result.as_mut().map(Arc::make_mut) {
                            let before = s.files.len();
                            if *is_file {
                                s.files.retain(|f| !f.path.eq_ignore_ascii_case(&path_str));
                            } else {
                                s.files.retain(|f| !audit::inside(&f.path, &path_str));
                            }
                            s.removed_files += before - s.files.len();
                        }
                        // Remove from orphan report
                        if let Some(report) = self.data.orphan_report.as_mut() {
                            report.retain_folders(|f| &f.path != path);
                            if let Some(sel) = &self.data.selected_orphan
                                && !report.groups.iter().any(|g| &g.key == sel)
                            {
                                self.data.selected_orphan =
                                    report.groups.first().map(|g| g.key.clone());
                            }
                        }
                        // Remove from name search result
                        if let Some(res) = self.data.name_search_result.as_mut() {
                            res.folders.retain(|f| &f.path != path);
                            res.loose_files.retain(|f| &f.path != path);
                            if self.inputs.selected_name_folder.as_ref() == Some(path) {
                                self.inputs.selected_name_folder =
                                    res.folders.first().map(|f| f.path.clone());
                            }
                        }
                        self.data.selected_orphan_folders.remove(path);
                        self.data.selected_name_folders.remove(path);
                        self.data.selected_name_files.remove(path);
                        self.data.selected_snapshot_roots.remove(path);
                        self.data.selected_snapshot_files.remove(path);
                        // Prune from active Disk Map tree and any cached disk trees in place.
                        if self.data.disk_scan_busy {
                            self.recycled_during_disk_scan.push(path.clone());
                        }
                        if let Some(tree) = self.data.disk_tree.as_mut()
                            && let Some(nid) = tree.find_path(path)
                            && Arc::make_mut(tree).detach_node(nid)
                        {
                            self.data
                                .disk_place
                                .follow(|id| tree.is_attached(id).then_some(id));
                            self.data.disk_rev += 1;
                        }
                        for cached in self.data.disk_cache.values_mut() {
                            if cached.tree.find_path(path).is_some() {
                                let tree = Arc::make_mut(&mut cached.tree);
                                if let Some(nid) = tree.find_path(path)
                                    && tree.detach_node(nid)
                                {
                                    cached
                                        .place
                                        .follow(|id| tree.is_attached(id).then_some(id));
                                }
                            }
                        }
                    }

                    if recycled_count > 0 {
                        self.data.orphan_rev += 1;
                        self.data.result_rev += 1;
                        self.data.name_search_rev += 1;
                        self.data.selected_file = None;
                        self.refresh_drives(ctx);
                    }

                    if summary.failed.is_empty() && recycled_count > 0 {
                        let msg = format!(
                            "{recycled_count} {} à Lixeira ({})",
                            if recycled_count == 1 {
                                "item enviado"
                            } else {
                                "itens enviados"
                            },
                            audit::bytes(total_freed)
                        );
                        self.data.status =
                            format!("{msg}. O espaço será liberado ao esvaziar a Lixeira.");
                        self.show_toast(msg, false, None);
                    } else if !summary.failed.is_empty() {
                        let first_err = summary.failed[0].1.clone();
                        let msg = if recycled_count > 0 {
                            format!(
                                "{recycled_count} enviado(s), mas {} falhou: {first_err}",
                                summary.failed.len()
                            )
                        } else {
                            first_err
                        };
                        self.data.error = Some(msg.clone());
                        self.data.status =
                            "Nem todos os itens puderam ser enviados à Lixeira.".into();
                        self.show_toast(msg, true, None);
                    }
                }
                Event::InventoryDeleted(job_id, answer) => {
                    if job_id != self.cleanup_job_id {
                        continue;
                    }
                    self.data.cleanup_busy = false;
                    match answer {
                        Ok((path, name)) => {
                            self.reload_history(ctx, false);
                            if self.data.result_path.as_deref() == Some(path.as_path()) {
                                self.data.result = None;
                                self.data.result_path = None;
                                self.data.result_rev += 1;
                                self.data.selected_file = None;
                            }
                            let msg = format!("Inventário de {name} enviado à Lixeira.");
                            self.data.status = msg.clone();
                            self.show_toast(msg, false, None);
                        }
                        Err(e) => {
                            self.data.error = Some(e.clone());
                            self.show_toast(e, true, None);
                        }
                    }
                }
                Event::UninstallerLaunched(answer) => match answer {
                    Ok(name) => {
                        let msg = format!(
                            "Desinstalação de {name} aberta. As sobras aparecem aqui ao terminar."
                        );
                        self.data.status = msg.clone();
                        self.show_toast(msg, false, None);
                    }
                    Err(e) => {
                        self.data.watching_uninstall = None;
                        self.data.error = Some(e.clone());
                        self.show_toast(e, true, None);
                    }
                },
            }
        }
    }

    fn apply_actions(&mut self, actions: Vec<UiAction>, ctx: &egui::Context) {
        for action in actions {
            match action {
                UiAction::SwitchTab(tab) => {
                    self.data.tab = tab;
                    self.data.error = None;
                    if tab == Tab::DiskMap && !self.data.disk_scan_busy {
                        self.refresh_drives(ctx);
                    } else if tab == Tab::Uninstall {
                        self.refresh_programs(ctx);
                    }
                }
                UiAction::ToggleTheme => {
                    self.data.theme_mode = match self.data.theme_mode {
                        ThemeMode::Dark => ThemeMode::Light,
                        ThemeMode::Light => ThemeMode::Dark,
                    };
                    self.palette = apply_theme(ctx, self.data.theme_mode);
                    if let Err(e) = save_preferences(
                        &self.data.dados,
                        self.data.theme_mode,
                        self.data.auto_scan_disks,
                    ) {
                        self.show_toast(
                            format!("Não foi possível salvar as preferências: {e}"),
                            true,
                            None,
                        );
                    }
                }
                UiAction::StartOrphanScan => self.start_orphan_scan(ctx),
                UiAction::StartNameSearch => self.start_name_search(ctx),
                UiAction::CancelScan => {
                    self.cancel.store(true, Ordering::Relaxed);
                    if self.data.verifying() {
                        self.audit_cancel.store(true, Ordering::Relaxed);
                    }
                    self.data.status = "Cancelando…".into();
                }
                UiAction::RefreshPrograms => {
                    self.data.status = "Atualizando a lista de programas…".into();
                    self.sizes_outdated = true;
                    self.refresh_programs(ctx);
                }
                UiAction::ReloadHistory => self.reload_history(ctx, true),
                UiAction::OpenPath(path) => {
                    if path.exists() {
                        open_in_explorer(&path);
                    } else {
                        self.show_toast("Este item não existe mais no disco.", true, None);
                    }
                }
                UiAction::Uninstall => self.uninstall_selected(ctx),
                UiAction::OpenWindowsApps => self.launch_uninstaller(true, ctx),
                UiAction::SaveAnalysis => {
                    if let Some(unsaved) = self.data.unsaved_analysis() {
                        let job_id = self.audit_job_id;
                        let folder = self.data.dados.join("auditorias");
                        self.run(ctx, move |_| {
                            Event::AnalysisSaved(job_id, audit::save(&unsaved, &folder))
                        });
                    }
                }
                UiAction::OpenDadosFolder => {
                    let _ = std::fs::create_dir_all(&self.data.dados);
                    open_in_explorer(&self.data.dados);
                }
                UiAction::SelectOrphanGroup(key) => {
                    self.data.selected_orphan = Some(key);
                }
                UiAction::ToggleSelectOrphanFolder(path) => {
                    if !self.data.selected_orphan_folders.remove(&path) {
                        self.data.selected_orphan_folders.insert(path);
                    }
                }
                UiAction::SelectAllVisibleOrphans(select) => {
                    if let Some(report) = &self.data.orphan_report {
                        for &idx in &self.caches.orphan_indices {
                            if let Some(group) = report.groups.get(idx) {
                                for folder in &group.folders {
                                    if select {
                                        self.data.selected_orphan_folders.insert(folder.path.clone());
                                    } else {
                                        self.data.selected_orphan_folders.remove(&folder.path);
                                    }
                                }
                            }
                        }
                    }
                }
                UiAction::SelectGroupFolders(key, select) => {
                    if let Some(report) = &self.data.orphan_report
                        && let Some(group) = report.groups.iter().find(|g| g.key == key)
                    {
                        for folder in &group.folders {
                            if select {
                                self.data.selected_orphan_folders.insert(folder.path.clone());
                            } else {
                                self.data.selected_orphan_folders.remove(&folder.path);
                            }
                        }
                    }
                }
                UiAction::ClearOrphanSelection => {
                    self.data.selected_orphan_folders.clear();
                }
                UiAction::IgnoreOrphan(key) => {
                    let mut removed_group = None;
                    if let Some(report) = self.data.orphan_report.as_mut()
                        && let Some(pos) = report.groups.iter().position(|g| g.key == key)
                    {
                        let g = report.groups.remove(pos);
                        for f in &g.folders {
                            self.data.selected_orphan_folders.remove(&f.path);
                        }
                        removed_group = Some(g);
                        report.skipped_ignored += 1;
                    }
                    self.data.ignored.insert(key.clone());
                    if self.data.selected_orphan.as_deref() == Some(key.as_str()) {
                        self.data.selected_orphan = self
                            .data
                            .orphan_report
                            .as_ref()
                            .and_then(|r| r.groups.first().map(|g| g.key.clone()));
                    }
                    let label = removed_group
                        .as_ref()
                        .map(|g| g.display_name.clone())
                        .unwrap_or_else(|| key.clone());
                    if let Some(g) = removed_group {
                        self.data.last_ignored = Some((key, g));
                    }
                    self.data.orphan_rev += 1;
                    self.show_toast(
                        format!("\"{label}\" adicionado aos ignorados"),
                        false,
                        Some("Desfazer".into()),
                    );
                    self.persist_ignored();
                }
                UiAction::UndoLastIgnore => {
                    if let Some((key, group)) = self.data.last_ignored.take() {
                        self.data.ignored.remove(&key);
                        let display = group.display_name.clone();
                        if let Some(report) = self.data.orphan_report.as_mut() {
                            report.skipped_ignored = report.skipped_ignored.saturating_sub(1);
                            report.groups.push(group);
                            report.groups.sort_by_key(|a| std::cmp::Reverse(a.total_bytes));
                        }
                        self.data.selected_orphan = Some(key);
                        self.data.orphan_rev += 1;
                        self.show_toast(format!("\"{display}\" voltou para a lista."), false, None);
                        self.persist_ignored();
                    }
                }
                UiAction::RestoreIgnored(key) => {
                    self.data.ignored.remove(&key);
                    if self.data.ignored.is_empty() {
                        self.data.show_ignored_modal = false;
                    }
                    self.show_toast(format!("\"{key}\" não está mais ignorado."), false, None);
                    self.persist_ignored();
                    self.start_orphan_scan(ctx);
                }
                UiAction::RestoreAllIgnored => {
                    self.data.ignored.clear();
                    self.data.show_ignored_modal = false;
                    self.show_toast("A lista de ignorados foi esvaziada.", false, None);
                    self.persist_ignored();
                    self.start_orphan_scan(ctx);
                }
                UiAction::OpenIgnoredModal => {
                    self.inputs.ignored_search.clear();
                    self.data.show_ignored_modal = true;
                }
                UiAction::CloseIgnoredModal => {
                    self.data.show_ignored_modal = false;
                }
                UiAction::OpenStaleModal => {
                    self.data.show_stale_modal = true;
                }
                UiAction::CloseStaleModal => {
                    self.data.show_stale_modal = false;
                }
                UiAction::ToggleSelectNameFolder(path) => {
                    if !self.data.selected_name_folders.remove(&path) {
                        self.data.selected_name_folders.insert(path);
                    }
                }
                UiAction::SelectAllNameFolders(select) => {
                    if let Some(res) = &self.data.name_search_result {
                        for f in &res.folders {
                            if select {
                                self.data.selected_name_folders.insert(f.path.clone());
                            } else {
                                self.data.selected_name_folders.remove(&f.path);
                            }
                        }
                    }
                }
                UiAction::ToggleSelectLooseFile(path) => {
                    if !self.data.selected_name_files.remove(&path) {
                        self.data.selected_name_files.insert(path);
                    }
                }
                UiAction::SelectAllNameFiles(select) => {
                    if let Some(res) = &self.data.name_search_result {
                        for f in &res.loose_files {
                            if select {
                                self.data.selected_name_files.insert(f.path.clone());
                            } else {
                                self.data.selected_name_files.remove(&f.path);
                            }
                        }
                    }
                }
                UiAction::ClearNameSearchSelection => {
                    self.data.selected_name_folders.clear();
                    self.data.selected_name_files.clear();
                }
                UiAction::SelectProgram(idx) => {
                    let same = |p: &Program| {
                        self.data
                            .selected_program
                            .as_ref()
                            .is_some_and(|s| audit::same_program(s, p))
                    };
                    let known = self.data.fresh.is_some() || self.data.auditing.is_some();
                    if let Some(p) = self.data.apps.get(idx).cloned()
                        && !(known && same(&p))
                    {
                        self.select_program(p);
                        self.begin_audit(AuditPhase::Before, false, ctx);
                    }
                }
                UiAction::BeginAudit(phase) => self.begin_audit(phase, false, ctx),
                UiAction::SelectHistoryItem(idx) => {
                    if let Some(item) = self.data.history.get(idx).cloned() {
                        self.select_program(item.program.clone());
                        if item.phase == "Antes" {
                            self.data.baseline = Some(item.clone());
                        }
                        let job_id = self.load_job_id;
                        self.run(ctx, move |_| {
                            let answer = audit::load_snapshot(&item.path).map(Arc::new);
                            Event::SnapshotLoaded(job_id, item.path, answer)
                        });
                    }
                }
                UiAction::ContinueComparisonFromHistory(idx) => {
                    if let Some(item) = self.data.history.get(idx).cloned() {
                        self.select_program(item.program.clone());
                        if item.phase == "Antes" {
                            self.data.baseline = Some(item);
                        }
                        self.data.tab = Tab::Uninstall;
                    }
                }
                UiAction::RequestDeleteInventory(idx) => {
                    if let Some(item) = self.data.history.get(idx) {
                        self.data.pending_inventory_delete = Some(PendingInventoryDelete {
                            json_path: item.path.clone(),
                            program_name: item.program.name.clone(),
                            phase: item.phase.clone(),
                            timestamp: item.timestamp,
                        });
                    }
                }
                UiAction::ConfirmDeleteInventory => self.execute_inventory_delete(ctx),
                UiAction::CancelDeleteInventory => {
                    self.data.pending_inventory_delete = None;
                }
                UiAction::SelectFileIndex(idx) => {
                    self.data.selected_file = idx;
                }
                UiAction::ToggleSelectSnapshotRoot(path) => {
                    if !self.data.selected_snapshot_roots.remove(&path) {
                        self.data.selected_snapshot_roots.insert(path);
                    }
                }
                UiAction::SelectAllSnapshotRoots(select) => {
                    for (root, _, _) in &self.caches.snapshot_roots {
                        if select {
                            self.data.selected_snapshot_roots.insert(root.clone());
                        } else {
                            self.data.selected_snapshot_roots.remove(root);
                        }
                    }
                }
                UiAction::ToggleSelectSnapshotFile(path) => {
                    if !self.data.selected_snapshot_files.remove(&path) {
                        self.data.selected_snapshot_files.insert(path);
                    }
                }
                UiAction::SelectAllVisibleSnapshotFiles(select) => {
                    if let Some(s) = &self.data.result {
                        for &idx in &self.caches.file_indices {
                            if let Some(f) = s.files.get(idx)
                                && f.other_programs.is_empty()
                            {
                                let path = PathBuf::from(&f.path);
                                if select {
                                    self.data.selected_snapshot_files.insert(path);
                                } else {
                                    self.data.selected_snapshot_files.remove(&path);
                                }
                            }
                        }
                    }
                }
                UiAction::ClearSnapshotSelection => {
                    self.data.selected_snapshot_roots.clear();
                    self.data.selected_snapshot_files.clear();
                }
                UiAction::PrepareCleanup(specs) => self.prepare_cleanup_batch(specs, ctx),
                UiAction::ConfirmCleanup => self.execute_confirmed_cleanup(ctx),
                UiAction::DismissCleanupModal => {
                    self.data.confirmation = None;
                    self.data.status = "Operação cancelada. Nenhum item foi alterado.".into();
                }
                UiAction::ExportRegistry {
                    title,
                    is_name_search,
                    copy_only,
                } => {
                    let entries = if is_name_search {
                        self.data
                            .name_search_result
                            .as_ref()
                            .map(|r| r.registry.as_slice())
                            .unwrap_or(&[])
                    } else {
                        self.data
                            .result
                            .as_ref()
                            .map(|s| s.registry.as_slice())
                            .unwrap_or(&[])
                    };
                    if entries.is_empty() {
                        continue;
                    }
                    let text = audit::format_registry_export(entries, &title);
                    if copy_only {
                        ctx.copy_text(text);
                        self.show_toast(
                            format!(
                                "{} referência(s) do Registro copiadas para revisão.",
                                entries.len()
                            ),
                            false,
                            None,
                        );
                    } else {
                        let dados = self.data.dados.clone();
                        let _ = std::fs::create_dir_all(&dados);
                        let mut slug = audit::normalized(&title);
                        if slug.is_empty() {
                            slug = "registro".into();
                        }
                        let file_path = dados.join(format!("registro-{slug}-{}.reg", audit::now()));
                        match std::fs::write(&file_path, audit::registry_export_bytes(&text)) {
                            Ok(()) => {
                                self.show_toast(
                                    format!(
                                        "Relatório salvo: {}",
                                        file_path
                                            .file_name()
                                            .unwrap_or_default()
                                            .to_string_lossy()
                                    ),
                                    false,
                                    None,
                                );
                                open_in_explorer(&dados);
                            }
                            Err(e) => self.show_toast(format!("Erro ao exportar: {e}"), true, None),
                        }
                    }
                }
                UiAction::SelectDisk(path) => self.select_or_scan_disk(path, ctx),
                UiAction::ScanDisk(path) => self.start_disk_scan(path, false, ctx),
                UiAction::CancelDiskScan => {
                    self.disk_preload_queue.clear();
                    self.disk_cancel.store(true, Ordering::Relaxed);
                    self.data.status = "Cancelando análise de disco…".into();
                }
                UiAction::PickDiskFolder => {
                    self.run(ctx, |_| Event::DiskFolderPicked(disk_map::pick_folder()));
                }
                UiAction::ToggleAutoScanDisks => {
                    self.data.auto_scan_disks = !self.data.auto_scan_disks;
                    if let Err(e) = save_preferences(
                        &self.data.dados,
                        self.data.theme_mode,
                        self.data.auto_scan_disks,
                    ) {
                        self.show_toast(
                            format!("Não foi possível salvar as preferências: {e}"),
                            true,
                            None,
                        );
                    }
                    if self.data.auto_scan_disks {
                        self.queue_fixed_drives_preload(ctx);
                    } else {
                        self.disk_preload_queue.clear();
                        if self.data.disk_scan_busy && self.data.disk_scan_background {
                            self.disk_cancel.store(true, Ordering::Relaxed);
                        }
                    }
                }
                UiAction::DiskNavigate(nid) => {
                    if let Some(tree) = &self.data.disk_tree
                        && tree.node(nid).is_some_and(disk_map::DiskNode::is_dir)
                    {
                        self.data.disk_place.open(nid);
                        self.inputs.disk_filter.clear();
                        self.data.disk_rev += 1;
                    }
                }
                UiAction::DiskBack => {
                    if self.data.disk_place.go_back() {
                        self.inputs.disk_filter.clear();
                        self.data.disk_rev += 1;
                    }
                }
                UiAction::DiskSelect(nid) => {
                    self.data.disk_place.selected = nid;
                }
                UiAction::DiskToggle(nid) => {
                    self.data.disk_place.toggle(nid);
                    self.data.disk_list_rev += 1;
                }
                UiAction::ShowToast(msg, is_err) => self.show_toast(msg, is_err, None),
                UiAction::DismissToast => self.data.toast = None,
            }
        }
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context, actions: &mut Vec<UiAction>) {
        let modal_open = self.data.modal_open();

        ctx.input(|i| {
            if i.key_pressed(egui::Key::Escape) {
                if self.data.confirmation.is_some() {
                    actions.push(UiAction::DismissCleanupModal);
                } else if self.data.pending_inventory_delete.is_some() {
                    actions.push(UiAction::CancelDeleteInventory);
                } else if self.data.show_stale_modal {
                    actions.push(UiAction::CloseStaleModal);
                } else if self.data.show_ignored_modal {
                    actions.push(UiAction::CloseIgnoredModal);
                } else if self.data.toast.is_some() {
                    actions.push(UiAction::DismissToast);
                } else if self.data.tab == Tab::DiskMap {
                    actions.push(UiAction::DiskSelect(None));
                }
            }
            if !modal_open && i.modifiers.ctrl && i.key_pressed(egui::Key::F) {
                self.inputs.focus_search = true;
            }
            if !modal_open && i.key_pressed(egui::Key::F5) && !self.data.scan_busy {
                match self.data.tab {
                    Tab::Orphans => match self.inputs.orphans_submode {
                        OrphansSubmode::AutoScan => actions.push(UiAction::StartOrphanScan),
                        OrphansSubmode::NameSearch if !self.inputs.name_query.trim().is_empty() => {
                            actions.push(UiAction::StartNameSearch);
                        }
                        OrphansSubmode::NameSearch => {}
                    },
                    Tab::Uninstall => actions.push(UiAction::RefreshPrograms),
                    Tab::DiskMap => {
                        if !self.data.disk_scan_busy || self.data.disk_scan_background {
                            if let Some(root) = self.data.disk_tree.as_ref().map(|t| t.root_path.clone()) {
                                actions.push(UiAction::ScanDisk(root));
                            } else {
                                self.refresh_drives(ctx);
                            }
                        }
                    }
                    Tab::History => actions.push(UiAction::ReloadHistory),
                }
            }
        });
    }

    fn render_nav_rail(&self, ctx: &egui::Context, actions: &mut Vec<UiAction>) {
        let p = &self.palette;
        let orphan_count = self.data.orphan_report.as_ref().map(|r| r.groups.len());
        let history_count = Some(self.data.history.len());
        let win_w = ctx.content_rect().width();
        let rail_w = if win_w < 1040.0 { 186.0 } else { 214.0 };

        egui::SidePanel::left("nav-rail")
            .exact_width(rail_w)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(p.rail)
                    .inner_margin(egui::Margin::symmetric(14, 16)),
            )
            .show(ctx, |ui| {
                let (hdr_rect, _) =
                    ui.allocate_exact_size(Vec2::new(ui.available_width(), 32.0), egui::Sense::hover());
                let emblem_rect = egui::Rect::from_min_size(
                    egui::pos2(hdr_rect.left(), hdr_rect.center().y - 15.0),
                    Vec2::splat(30.0),
                );
                paint_brand_emblem(ui.painter(), emblem_rect, p);

                let name_galley = ui.painter().layout_no_wrap(
                    "Rastro".to_owned(),
                    font_semibold(18.0),
                    p.text_primary,
                );
                let ver_galley = ui.painter().layout_no_wrap(
                    concat!("v", env!("CARGO_PKG_VERSION")).to_owned(),
                    font_body(11.0),
                    p.text_muted,
                );
                let name_rect = hdr_rect.with_min_x(emblem_rect.right() + 10.0);
                ui.scope_builder(egui::UiBuilder::new().max_rect(name_rect), |ui| {
                    ui.horizontal_centered(|ui| {
                        components::baseline_pair(ui, name_galley, ver_galley, 6.0);
                    });
                });

                ui.add_space(18.0);

                if nav_rail_item(
                    ui,
                    p,
                    Icon::Radar,
                    "Sobras",
                    orphan_count,
                    self.data.tab == Tab::Orphans,
                )
                .clicked()
                {
                    actions.push(UiAction::SwitchTab(Tab::Orphans));
                }
                ui.add_space(2.0);
                if nav_rail_item(
                    ui,
                    p,
                    Icon::Package,
                    "Desinstalar",
                    None,
                    self.data.tab == Tab::Uninstall,
                )
                .clicked()
                {
                    actions.push(UiAction::SwitchTab(Tab::Uninstall));
                }
                ui.add_space(2.0);
                if nav_rail_item(
                    ui,
                    p,
                    Icon::HardDrive,
                    "Disco",
                    None,
                    self.data.tab == Tab::DiskMap,
                )
                .clicked()
                {
                    actions.push(UiAction::SwitchTab(Tab::DiskMap));
                }
                ui.add_space(2.0);
                if nav_rail_item(
                    ui,
                    p,
                    Icon::History,
                    "Histórico",
                    history_count,
                    self.data.tab == Tab::History,
                )
                .clicked()
                {
                    actions.push(UiAction::SwitchTab(Tab::History));
                }

                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    ui.spacing_mut().item_spacing.y = 6.0;

                    ui.horizontal(|ui| {
                        let (theme_icon, theme_tip) = match self.data.theme_mode {
                            ThemeMode::Dark => (Icon::Sun, "Tema claro"),
                            ThemeMode::Light => (Icon::Moon, "Tema escuro"),
                        };
                        if icon_button(ui, p, theme_icon, theme_tip, true).clicked() {
                            actions.push(UiAction::ToggleTheme);
                        }
                        if icon_button(ui, p, Icon::FolderOpen, "Abrir a pasta de dados do Rastro", true)
                            .clicked()
                        {
                            actions.push(UiAction::OpenDadosFolder);
                        }
                    });

                    let apps_msg = if self.data.apps_loading {
                        "Carregando programas…".into()
                    } else {
                        count_of(
                            self.caches.user_app_count,
                            "programa instalado",
                            "programas instalados",
                        )
                    };
                    ui.label(
                        RichText::new(apps_msg)
                            .font(font_body(11.0))
                            .color(p.text_muted),
                    );
                });
            });
    }

    fn render_status_bar(&self, ctx: &egui::Context, actions: &mut Vec<UiAction>) {
        let p = &self.palette;
        let busy = self.data.busy();
        egui::TopBottomPanel::bottom("status-bar")
            .exact_height(32.0)
            .frame(
                egui::Frame::new()
                    .fill(p.rail)
                    .inner_margin(egui::Margin::symmetric(16, 5)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    if busy || (self.data.disk_scan_busy && !self.data.disk_scan_background) {
                        ui.add(egui::Spinner::new().size(13.0).color(p.accent));
                    } else {
                        let (dot_r, _) = ui.allocate_exact_size(Vec2::splat(8.0), egui::Sense::hover());
                        ui.painter().circle_filled(
                            dot_r.center(),
                            3.2,
                            if self.data.error.is_some() {
                                p.danger
                            } else {
                                p.accent
                            },
                        );
                    }
                    ui.label(
                        RichText::new(&self.data.status)
                            .font(font_body(12.0))
                            .color(p.text_secondary),
                    );
                    if busy
                        && !self.data.cleanup_busy
                        && components::small_button(ui, p, "Cancelar").clicked()
                    {
                        actions.push(UiAction::CancelScan);
                    }
                });
            });
    }
}

impl eframe::App for Rastro {
    fn clear_color(&self, _: &egui::Visuals) -> [f32; 4] {
        self.palette.canvas.to_normalized_gamma_f32()
    }

    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        self.process_events(ctx);
        self.load_missing_fonts(ctx);

        // Auto-expire toast notifications
        if let Some(toast) = &self.data.toast {
            if Instant::now() >= toast.expires_at {
                self.data.toast = None;
            } else {
                ctx.request_repaint_after(Duration::from_millis(250));
            }
        }

        let mut actions = Vec::new();

        self.handle_shortcuts(ctx, &mut actions);
        let rows_rev = self.caches.disk_rows_rev;
        self.caches.refresh(&self.data, &self.inputs);
        if self.caches.disk_rows_rev != rows_rev {
            // Names now in the list may need a font that is not loaded yet.
            ctx.request_repaint();
        }

        self.render_nav_rail(ctx, &mut actions);
        self.render_status_bar(ctx, &mut actions);

        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(self.palette.canvas)
                    .inner_margin(egui::Margin::symmetric(24, 20)),
            )
            .show(ctx, |ui| match self.data.tab {
                Tab::Orphans => orphans_view::render(
                    ui,
                    &self.data,
                    &mut self.inputs,
                    &self.caches,
                    &self.palette,
                    &mut actions,
                ),
                Tab::Uninstall => uninstall_view::render(
                    ui,
                    &self.data,
                    &mut self.inputs,
                    &self.caches,
                    &self.palette,
                    &mut actions,
                ),
                Tab::DiskMap => disk_map_view::render(
                    ui,
                    &self.data,
                    &mut self.inputs,
                    &mut self.caches,
                    &self.palette,
                    &mut actions,
                ),
                Tab::History => history_view::render(
                    ui,
                    &self.data,
                    &mut self.inputs,
                    &self.caches,
                    &self.palette,
                    &mut actions,
                ),
            });

        // Clear one-shot focus request after views consumed it
        self.inputs.focus_search = false;

        modals::render_all(ctx, &self.data, &mut self.inputs, &self.palette, &mut actions);

        if let Some(toast) = &self.data.toast {
            let (undo, dismiss) = toast_overlay(ctx, &self.palette, toast);
            if undo {
                // Dismiss first: undoing shows its own confirmation toast.
                actions.push(UiAction::DismissToast);
                actions.push(UiAction::UndoLastIgnore);
            } else if dismiss {
                actions.push(UiAction::DismissToast);
            }
        }

        self.apply_actions(actions, ctx);

        // Notices programs removed outside Rastro as soon as the user comes back.
        let came_back = ctx.input(|i| i.events.contains(&egui::Event::WindowFocused(true)));
        if came_back && self.data.tab == Tab::Uninstall {
            self.refresh_programs(ctx);
        }

        // Lightweight background watch while user completes official uninstall
        if let Some((_, deadline)) = &self.data.watching_uninstall {
            if Instant::now() >= *deadline {
                self.data.watching_uninstall = None;
            } else {
                if !self.data.apps_loading
                    && self.last_watch_poll.elapsed() >= Duration::from_millis(2500)
                {
                    self.last_watch_poll = Instant::now();
                    self.refresh_programs(ctx);
                }
                ctx.request_repaint_after(Duration::from_millis(750));
            }
        }

        let show_disk_progress = self.data.disk_scan_busy
            && (!self.data.disk_scan_background || self.data.tab == Tab::DiskMap);
        self.disk_progress_visible
            .store(show_disk_progress, Ordering::Relaxed);
        if self.data.busy() || self.data.apps_loading || show_disk_progress {
            ctx.request_repaint_after(Duration::from_millis(120));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_use_brazilian_grouping_and_plurals() {
        assert_eq!(thousands(0), "0");
        assert_eq!(thousands(999), "999");
        assert_eq!(thousands(1_000), "1.000");
        assert_eq!(thousands(1_248_310), "1.248.310");
        assert_eq!(count_of(1, "pasta", "pastas"), "1 pasta");
        assert_eq!(count_of(0, "pasta", "pastas"), "0 pastas");
    }

    #[test]
    fn unknown_or_damaged_preferences_follow_the_windows_theme() {
        let theme = |tema: Option<&str>| {
            Preferences {
                tema: tema.map(Into::into),
                ..Default::default()
            }
            .theme()
        };
        assert_eq!(theme(Some("claro")), ThemeMode::Light);
        assert_eq!(theme(Some("escuro")), ThemeMode::Dark);
        assert_eq!(theme(Some("roxo")), windows_theme());
        assert_eq!(theme(None), windows_theme());
        // Legacy preferencias.json without `mapear_discos_ao_abrir` defaults to true.
        let legacy: Preferences = serde_json::from_str(r#"{"tema":"escuro"}"#).unwrap();
        assert!(legacy.mapear_discos_ao_abrir);
    }
}
