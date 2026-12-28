pub mod components;
pub mod disk_colors;
pub mod disk_map_view;
pub mod disk_place;
#[cfg(feature = "demo")]
mod demo;
pub mod history_view;
pub mod icons;
pub mod modals;
pub mod motion;
pub mod orphans_view;
pub mod registry_view;
pub mod theme;
pub mod uninstall_view;

use crate::{
    audit::{self, InventorySummary, Program, RegistryEntry, Snapshot},
    catalog,
    cleanup,
    disk_map::{
        saved,
        self, DiskScanProgress, DiskTree, DriveInfo, DuplicateReport, DuplicateScope, FileCategory,
        NodeId, TreemapTile,
    },
    orphans::{self, Confidence, NameSearchResult, OrphanGroup, OrphanReport},
    registry::{
        self, CleanRegistryResult, DeadRegistryItem, RegistryAuditReport, RegistryBackupSummary,
        RegistryCategory, RegistryHive, RegistryOrphanCorrelation, RegistryOriginGroup,
        RestoreSummary,
    },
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
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};


#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tab {
    Orphans,
    Uninstall,
    Registry,
    DiskMap,
    History,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RegistrySubmode {
    DeadRefs,
    NameLookup,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RegistryGroupMode {
    ByOrigin,
    ByCategory,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RegistryHiveFilter {
    All,
    HkcuOnly,
    HklmOnly,
}

pub struct PendingRegistryClean {
    pub items: Vec<DeadRegistryItem>,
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
pub enum DiskViewMode {
    Map,
    Duplicates,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ToastUndoKind {
    IgnoreOrphan,
    RegistryBackup,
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
    pub recycled: Vec<(PathBuf, bool, u64, cleanup::DeleteDisposition)>,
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
    OpenSettingsModal,
    CloseSettingsModal,
    TogglePermanentDelete,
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
    OpenProjectPage,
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
    // Registry tab actions
    StartRegistryScan,
    CancelRegistryScan,
    StartRegistryLookup,
    CancelRegistryLookup,
    SelectRegistryOrigin(String),
    SelectRegistryCategory(RegistryCategory),
    ToggleSelectRegistryItem(String),
    SelectRegistryItems(Vec<String>, bool),
    ClearRegistrySelection,
    RequestCleanRegistryHkcu(Vec<String>),
    ConfirmCleanRegistryHkcu,
    DismissCleanRegistryModal,
    IgnoreRegistryItem(String),
    RestoreIgnoredRegistryItem(String),
    RestoreAllIgnoredRegistry,
    OpenRegistryBackupsModal,
    CloseRegistryBackupsModal,
    RestoreRegistryBackup(PathBuf),
    OpenRegistryBackupsFolder,
    OpenRegistryIgnoredModal,
    CloseRegistryIgnoredModal,
    ExportDeadRegistry { title: String, item_ids: Option<Vec<String>>, copy_only: bool },
    ExportRegistryLookup { copy_only: bool },
    JumpToRegistryForOrigin(String),
    JumpToOrphanGroup(String),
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
    ToggleDuplicateDrive(PathBuf),
    SelectAllDuplicateDrives,
    StartDuplicateScan,
    CancelDuplicateScan,
    ToggleSelectDuplicate(PathBuf),
    ToggleExpandDuplicateGroup(String),
    SelectRedundantDuplicates,
    ClearDuplicateSelection,
    JumpToDiskPath(PathBuf),
    UndoLastRegistryClean,
    ShowToast(String, bool),
    DismissToast,
}

enum Event {
    /// The list and the `catalog::fingerprint` taken just before it was built.
    Programs(Vec<Program>, u64),
    /// An automatic check found the list as it was.
    ProgramsUnchanged,
    /// One more program folder measured, or `None` when the job ended.
    ProgramSize(u64, Option<(String, Option<Size>)>),
    /// Drives and install folders recovered in background from Windows Installer components.
    MsiEnriched(u64, Vec<audit::MsiEnrichment>),
    DrivesLoaded(Vec<DriveInfo>),
    DiskFolderPicked(Option<PathBuf>),
    DiskScanProgress(u64, DiskScanProgress),
    /// `true` when the map was opened from a saved file instead of read from the disk.
    DiskScanFinished(u64, Result<DiskTree, String>, bool),
    /// Programs, shortcuts and launchers collected for a scan, with the `catalog::fingerprint`
    /// they match.
    FootprintReady(u64, Arc<orphans::InstalledFootprint>),
    /// Read time of the newest saved map of each place, read off the UI thread.
    SavedMapTimestamps(BTreeMap<String, u64>),
    /// The Markdown report of an analysis, written on demand, to be opened.
    ReportReady(Result<PathBuf, String>),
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
    InventoryDeleted(u64, Result<(PathBuf, String, cleanup::DeleteDisposition), String>),
    UninstallerLaunched(Result<String, String>),
    RegistryProgress(u64, String),
    RegistryScanFinished(u64, Result<RegistryAuditReport, String>),
    RegistryLookupFinished(u64, String, Result<Vec<RegistryEntry>, String>),
    RegistryCleaned(u64, Result<CleanRegistryResult, String>),
    RegistryRestored(Result<RestoreSummary, String>),
    DuplicateStage(u64, String),
    DuplicateProgress(u64, usize, usize),
    DuplicatesFinished(u64, Result<DuplicateReport, String>, Vec<(Arc<DiskTree>, bool)>),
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

fn read_saved_map_timestamps(dados: &Path) -> BTreeMap<String, u64> {
    let mut timestamps = BTreeMap::new();
    for s in saved::list(&saved::folder(dados)) {
        // `saved::list` returns newest first, so keep the newest timestamp per root.
        timestamps
            .entry(disk_cache_key(&s.root))
            .or_insert(s.scanned_at);
    }
    timestamps
}

/// Application data. The views only read it and answer with actions.
pub struct AppData {
    pub tab: Tab,
    pub theme_mode: ThemeMode,
    pub apps: Vec<Program>,
    pub apps_rev: u64,
    pub apps_loading: bool,
    /// By `sizes::folder_key` (or `sizes::msi_size_key` for Burn/MSI components); `None` if unmeasurable.
    pub program_sizes: BTreeMap<String, Option<Size>>,
    /// Changes when a measurement ends, so that the list is not reordered under the pointer.
    pub program_sizes_rev: u64,
    /// Number of child MSI subcomponents per WiX Burn bundle key (e.g. Windows SDK, .NET Runtime).
    pub bundle_child_counts: BTreeMap<String, usize>,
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

    // Registry tab state
    pub registry_report: Option<RegistryAuditReport>,
    pub registry_rev: u64,
    pub registry_scan_busy: bool,
    pub registry_mutate_busy: bool,
    pub registry_silent: bool,
    pub registry_progress: String,
    pub registry_selected_origin: Option<String>,
    pub registry_selected_category: RegistryCategory,
    pub selected_registry_ids: BTreeSet<String>,
    pub registry_ignored: BTreeSet<String>,
    pub registry_backups: Vec<RegistryBackupSummary>,
    pub registry_lookup_results: Option<(String, Vec<RegistryEntry>)>,
    pub registry_lookup_busy: bool,
    pub pending_registry_clean: Option<PendingRegistryClean>,
    pub show_registry_backups_modal: bool,
    pub show_registry_ignored_modal: bool,

    // Disk Map state
    pub auto_scan_disks: bool,
    pub disk_drives: Vec<DriveInfo>,
    pub disk_tree: Option<Arc<DiskTree>>,
    pub disk_cache: BTreeMap<String, CachedDisk>,
    /// `disk_cache_key(&root) -> scanned_at` read from `.mapa` headers without loading trees into RAM.
    pub saved_map_timestamps: BTreeMap<String, u64>,
    pub disk_cache_tick: u64,
    pub disk_rev: u64,
    pub disk_scan_target: Option<PathBuf>,
    pub disk_scan_busy: bool,
    pub disk_scan_background: bool,
    pub disk_scan_progress: Option<DiskScanProgress>,
    pub disk_place: DiskPlace,
    /// Changes when folders are expanded or collapsed in the list.
    pub disk_list_rev: u64,
    pub disk_duplicates: Option<DuplicateReport>,
    pub dup_selected_roots: BTreeSet<String>,
    pub disk_dup_busy: bool,
    pub disk_dup_stage: String,
    pub disk_dup_progress: (usize, usize),
    pub selected_duplicate_files: BTreeSet<PathBuf>,
    pub expanded_dup_groups: BTreeSet<String>,
    pub last_registry_backup: Option<PathBuf>,

    // Modals & status
    pub permanent_delete: bool,
    pub show_settings_modal: bool,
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
            || self.pending_registry_clean.is_some()
            || self.show_settings_modal
            || self.show_registry_backups_modal
            || self.show_registry_ignored_modal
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

    /// Measured size or, for programs without a dedicated folder, exact MSI/Burn component size
    /// before falling back to the installer's estimate. `None` while folder measurement is pending.
    pub fn size_of(&self, program: &Program) -> Option<Size> {
        sizes::size_of(program, &self.program_sizes)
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
            || self
                .saved_map_timestamps
                .get(&key)
                .is_some_and(|&ts| audit::now().saturating_sub(ts) < saved::FRESH)
    }

    /// The maps in memory read less than `saved::FRESH` ago, newest first.
    pub fn fresh_maps(&self) -> Vec<Arc<DiskTree>> {
        let now = audit::now();
        let mut maps: Vec<Arc<DiskTree>> = self
            .disk_tree
            .iter()
            .chain(self.disk_cache.values().map(|c| &c.tree))
            .filter(|t| now.saturating_sub(t.scanned_at) < saved::FRESH)
            .cloned()
            .collect();
        maps.sort_by_key(|t| std::cmp::Reverse(t.scanned_at));
        maps
    }

    /// Whether the map of `root` in memory (or saved on disk when not loaded yet) was read less
    /// than `saved::FRESH` ago.
    pub fn is_disk_fresh(&self, root: &str) -> bool {
        let key = audit::clean_path_str(root).to_lowercase();
        let now = audit::now();
        let tree = self
            .disk_tree
            .as_ref()
            .filter(|t| disk_cache_key(&t.root_path) == key)
            .or_else(|| self.disk_cache.get(&key).map(|c| &c.tree));
        if let Some(t) = tree {
            now.saturating_sub(t.scanned_at) < saved::FRESH
        } else {
            self.saved_map_timestamps
                .get(&key)
                .is_some_and(|&ts| now.saturating_sub(ts) < saved::FRESH)
        }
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
            .filter(|(_, a)| !a.stale)
            .flat_map(|(idx, a)| a.folders().map(move |folder| (idx, a, folder)))
            .filter(|(_, _, folder)| audit::inside(path, folder))
            .max_by_key(|(_, a, folder)| (folder.len(), !a.system_component))
            .map(|(idx, ..)| idx)
    }

    /// Number of installed programs inside `path`.
    pub fn programs_inside(&self, path: &str) -> usize {
        self.apps
            .iter()
            .filter(|a| !a.stale && a.folders().any(|folder| audit::inside(folder, path)))
            .count()
    }
}

pub use audit::{count_of, thousands};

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
    pub disk_view_mode: DiskViewMode,
    pub disk_list_mode: DiskListMode,
    pub disk_hovered: Option<NodeId>,
    pub disk_dup_min_mb: u64,
    pub disk_dup_include_technical: bool,
    pub disk_dup_filter: String,
    // Registry tab inputs
    pub registry_submode: RegistrySubmode,
    pub registry_group_mode: RegistryGroupMode,
    pub registry_hive_filter: RegistryHiveFilter,
    pub registry_filter: String,
    pub registry_lookup_query: String,
    pub registry_ignored_search: String,
    /// Settings asks once more before turning on permanent deletion.
    pub confirm_permanent_delete: bool,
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

    // Registry & Sobras<->Registro correlation caches
    reg_groups_rev: u64,
    pub reg_origin_groups: Vec<RegistryOriginGroup>,
    reg_filtered_origins_key: (u64, String, u8),
    pub reg_filtered_origin_indices: Vec<usize>,
    correlation_key: (u64, u64),
    pub correlation: RegistryOrphanCorrelation,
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
                    if f.other_programs.is_empty()
                        && cleanup::protected_reason(&f.path, false).is_none()
                    {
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

        // 8. Registry origin groups & filtered list
        if self.reg_groups_rev != data.registry_rev {
            self.reg_groups_rev = data.registry_rev;
            self.reg_origin_groups = data
                .registry_report
                .as_ref()
                .map(RegistryAuditReport::group_by_origin)
                .unwrap_or_default();
        }
        let ro_key = (
            data.registry_rev,
            inputs.registry_filter.clone(),
            inputs.registry_hive_filter as u8,
        );
        if self.reg_filtered_origins_key != ro_key {
            self.reg_filtered_origins_key = ro_key;
            self.reg_filtered_origin_indices.clear();
            if let Some(report) = &data.registry_report {
                let needle = inputs.registry_filter.trim().to_lowercase();
                for (idx, group) in self.reg_origin_groups.iter().enumerate() {
                    let has_hive_match = group.item_indices.iter().any(|&i| {
                        report.items.get(i).is_some_and(|item| match inputs.registry_hive_filter {
                            RegistryHiveFilter::All => true,
                            RegistryHiveFilter::HkcuOnly => item.hive == RegistryHive::Hkcu,
                            RegistryHiveFilter::HklmOnly => item.hive == RegistryHive::Hklm,
                        })
                    });
                    if !has_hive_match {
                        continue;
                    }
                    let matches_text = needle.is_empty()
                        || group.origin_name.to_lowercase().contains(&needle)
                        || group.item_indices.iter().any(|&i| {
                            report.items.get(i).is_some_and(|item| {
                                item.path.to_lowercase().contains(&needle)
                                    || item.value_name.to_lowercase().contains(&needle)
                                    || item.missing_target.to_lowercase().contains(&needle)
                            })
                        });
                    if matches_text {
                        self.reg_filtered_origin_indices.push(idx);
                    }
                }
            }
        }

        // 9. Unified Sobras <-> Registro correlation
        let corr_key = (data.orphan_rev, data.registry_rev);
        if self.correlation_key != corr_key {
            self.correlation_key = corr_key;
            self.correlation = match (&data.orphan_report, &data.registry_report) {
                (Some(orphans), Some(reg)) => registry::correlate_orphans_and_registry(orphans, reg),
                _ => RegistryOrphanCorrelation::default(),
            };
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
    sizes_busy: bool,
    /// The user asked for fresh numbers, so known sizes are measured again.
    sizes_outdated: bool,
    sizes_cancel: Arc<AtomicBool>,
    disk_job_id: u64,
    disk_cancel: Arc<AtomicBool>,
    registry_job_id: u64,
    registry_cancel: Arc<AtomicBool>,
    registry_lookup_job_id: u64,
    registry_lookup_cancel: Arc<AtomicBool>,
    dup_job_id: u64,
    dup_cancel: Arc<AtomicBool>,
    dup_drives_initialized: bool,
    pending_dup_folder: Option<PathBuf>,
    theme_explicit: bool,
    toast_undo_kind: Option<ToastUndoKind>,
    last_window_size: Option<[f32; 2]>,
    last_window_maximized: bool,
    /// Deferred maximize applied on the first rendered frame so Windows keeps a valid normal restore rect.
    pending_maximize: bool,
    last_saved_sorts: (OrphanSort, ProgramSort),
    /// Set while a disk scan should give way to everything else; cleared when the user waits for it.
    disk_gentle: Arc<AtomicBool>,
    /// Removed during a disk scan, which may have read them before: `(path, permanent)`.
    recycled_during_disk_scan: Vec<(PathBuf, bool)>,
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
    /// `catalog::fingerprint` when `data.apps` was built: automatic checks skip a list that did
    /// not change.
    programs_fingerprint: Option<u64>,
    /// Writes every new or changed disk map to `dados\mapas`, for the next session and the
    /// command line.
    map_saver: saved::Saver,
    /// Removal records (`limpeza-*.json`) already accounted for, and whether those of earlier
    /// sessions were noted.
    seen_removal_logs: BTreeSet<std::ffi::OsString>,
    removal_logs_noted: bool,
    /// What the last scan for leftovers collected, reused by the name search while the
    /// `catalog::fingerprint` stays the same.
    footprint: Option<(u64, Arc<orphans::InstalledFootprint>)>,
    east_asian_fonts: theme::EastAsianFonts,
    names_rev: [u64; 8],
    #[cfg(feature = "demo")]
    shot: Option<demo::Shot>,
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
    #[serde(default, alias = "permitir_exclusao_permanente")]
    exclusao_permanente: bool,
    #[serde(default)]
    ordem_sobras: Option<String>,
    #[serde(default)]
    ordem_programas: Option<String>,
    #[serde(default)]
    janela_largura: Option<f32>,
    #[serde(default)]
    janela_altura: Option<f32>,
    #[serde(default)]
    janela_maximizada: bool,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            tema: None,
            mapear_discos_ao_abrir: true,
            exclusao_permanente: false,
            ordem_sobras: None,
            ordem_programas: None,
            janela_largura: None,
            janela_altura: None,
            janela_maximizada: false,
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

    fn orphan_sort(&self) -> OrphanSort {
        match self.ordem_sobras.as_deref() {
            Some("nome") => OrphanSort::NameAsc,
            Some("recentes") => OrphanSort::RecentDesc,
            _ => OrphanSort::SizeDesc,
        }
    }

    fn program_sort(&self) -> ProgramSort {
        match self.ordem_programas.as_deref() {
            Some("tamanho") => ProgramSort::SizeDesc,
            _ => ProgramSort::NameAsc,
        }
    }
}

fn valid_window_size(w: Option<f32>, h: Option<f32>) -> Option<[f32; 2]> {
    match (w, h) {
        (Some(w), Some(h)) if (920.0..=7680.0).contains(&w) && (620.0..=4320.0).contains(&h) => {
            Some([w, h])
        }
        _ => None,
    }
}

pub fn load_window_prefs() -> (Option<[f32; 2]>, bool) {
    let prefs = Preferences::load(&crate::data_dir::resolve());
    (
        valid_window_size(prefs.janela_largura, prefs.janela_altura),
        prefs.janela_maximizada,
    )
}

#[allow(clippy::too_many_arguments)]
fn save_preferences(
    dados: &Path,
    mode: Option<ThemeMode>,
    auto_scan_disks: bool,
    permanent_delete: bool,
    orphan_sort: OrphanSort,
    program_sort: ProgramSort,
    window_size: Option<[f32; 2]>,
    window_maximized: bool,
) -> std::io::Result<()> {
    let tema = mode.map(|m| match m {
        ThemeMode::Light => "claro".to_owned(),
        ThemeMode::Dark => "escuro".to_owned(),
    });
    let ordem_sobras = match orphan_sort {
        OrphanSort::SizeDesc => "tamanho",
        OrphanSort::NameAsc => "nome",
        OrphanSort::RecentDesc => "recentes",
    };
    let ordem_programas = match program_sort {
        ProgramSort::NameAsc => "nome",
        ProgramSort::SizeDesc => "tamanho",
    };
    std::fs::create_dir_all(dados)?;
    let data = serde_json::to_vec_pretty(&Preferences {
        tema,
        mapear_discos_ao_abrir: auto_scan_disks,
        exclusao_permanente: permanent_delete,
        ordem_sobras: Some(ordem_sobras.into()),
        ordem_programas: Some(ordem_programas.into()),
        janela_largura: window_size.map(|s| s[0]),
        janela_altura: window_size.map(|s| s[1]),
        janela_maximizada: window_maximized,
    })?;
    audit::write_atomic(&dados.join("preferencias.json"), &data)
}

/// The project's page on GitHub, linked from the author's name in Settings.
pub const PROJECT_PAGE: &str = "https://github.com/lfazzion/rastro";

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
        let dados = crate::data_dir::resolve();
        let prefs = Preferences::load(&dados);
        let theme_explicit = matches!(prefs.tema.as_deref(), Some("claro" | "escuro"));
        let theme_mode = prefs.theme();
        let auto_scan_disks = prefs.mapear_discos_ao_abrir;
        let permanent_delete = prefs.exclusao_permanente;
        let saved_orphan_sort = prefs.orphan_sort();
        let saved_program_sort = prefs.program_sort();
        let saved_window_size = valid_window_size(prefs.janela_largura, prefs.janela_altura);
        let saved_window_maximized = prefs.janela_maximizada;
        let palette = apply_theme(&cc.egui_ctx, theme_mode);
        let (tx, rx) = mpsc::channel();
        let ignored = orphans::load_ignored(&dados);
        let registry_ignored = registry::load_ignored_registry(&dados);
        let registry_backups = registry::list_backups(&dados);
        let saved_map_timestamps = read_saved_map_timestamps(&dados);

        let map_saver = saved::Saver::new(dados.clone());
        let mut app = Self {
            data: AppData {
                tab: Tab::Orphans,
                theme_mode,
                apps: Vec::new(),
                apps_rev: 1,
                apps_loading: true,
                program_sizes: BTreeMap::new(),
                program_sizes_rev: 0,
                bundle_child_counts: BTreeMap::new(),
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
                registry_report: None,
                registry_rev: 1,
                registry_scan_busy: false,
                registry_mutate_busy: false,
                registry_silent: false,
                registry_progress: String::new(),
                registry_selected_origin: None,
                registry_selected_category: RegistryCategory::PathCaches,
                selected_registry_ids: BTreeSet::new(),
                registry_ignored,
                registry_backups,
                registry_lookup_results: None,
                registry_lookup_busy: false,
                pending_registry_clean: None,
                show_registry_backups_modal: false,
                show_registry_ignored_modal: false,
                auto_scan_disks,
                disk_drives: Vec::new(),
                disk_tree: None,
                disk_cache: BTreeMap::new(),
                saved_map_timestamps,
                disk_cache_tick: 0,
                disk_rev: 1,
                disk_scan_target: None,
                disk_scan_busy: false,
                disk_scan_background: false,
                disk_scan_progress: None,
                disk_place: DiskPlace::default(),
                disk_list_rev: 0,
                disk_duplicates: None,
                dup_selected_roots: BTreeSet::new(),
                disk_dup_busy: false,
                disk_dup_stage: String::new(),
                disk_dup_progress: (0, 0),
                selected_duplicate_files: BTreeSet::new(),
                expanded_dup_groups: BTreeSet::new(),
                last_registry_backup: None,
                permanent_delete,
                show_settings_modal: false,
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
                orphan_sort: saved_orphan_sort,
                program_sort: saved_program_sort,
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
                disk_view_mode: DiskViewMode::Map,
                disk_list_mode: DiskListMode::Content,
                disk_hovered: None,
                disk_dup_min_mb: 1,
                disk_dup_include_technical: false,
                disk_dup_filter: String::new(),
                registry_submode: RegistrySubmode::DeadRefs,
                registry_group_mode: RegistryGroupMode::ByOrigin,
                registry_hive_filter: RegistryHiveFilter::All,
                registry_filter: String::new(),
                registry_lookup_query: String::new(),
                registry_ignored_search: String::new(),
                confirm_permanent_delete: false,
            },
            caches: ViewCaches::default(),
            palette,
            scan_job_id: 0,
            audit_job_id: 0,
            audit_cancel: Default::default(),
            cleanup_job_id: 0,
            load_job_id: 0,
            sizes_job_id: 0,
            sizes_busy: false,
            sizes_outdated: false,
            sizes_cancel: Default::default(),
            disk_job_id: 0,
            disk_cancel: Default::default(),
            registry_job_id: 0,
            registry_cancel: Default::default(),
            registry_lookup_job_id: 0,
            registry_lookup_cancel: Default::default(),
            dup_job_id: 0,
            dup_cancel: Default::default(),
            dup_drives_initialized: false,
            pending_dup_folder: None,
            theme_explicit,
            toast_undo_kind: None,
            last_window_size: saved_window_size,
            last_window_maximized: saved_window_maximized,
            pending_maximize: saved_window_maximized,
            last_saved_sorts: (saved_orphan_sort, saved_program_sort),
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
            programs_fingerprint: None,
            map_saver,
            seen_removal_logs: BTreeSet::new(),
            removal_logs_noted: false,
            footprint: None,
            east_asian_fonts: Default::default(),
            names_rev: [0; 8],
            #[cfg(feature = "demo")]
            shot: demo::Shot::load(),
        };
        #[cfg(feature = "demo")]
        if app.shot.is_some() {
            app.startup_disk_preload_started = true;
            demo::fill(&mut app.data);
            return app;
        }
        app.reload_history(&cc.egui_ctx, false);
        app.refresh_drives(&cc.egui_ctx);
        app.notice_removals_elsewhere(&cc.egui_ctx);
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

    /// Builds the list of programs again. Unless `force`, first checks whether anything changed;
    /// the program being removed and the selected one are watched closely, since their uninstaller
    /// may leave the Uninstall entry behind.
    fn refresh_programs(&mut self, ctx: &egui::Context, force: bool) {
        if self.data.apps_loading {
            return;
        }
        self.data.apps_loading = true;
        let known = self.programs_fingerprint.filter(|_| !force);
        let watched: Vec<String> = self
            .data
            .watching_uninstall
            .iter()
            .map(|(program, _)| program)
            .chain(&self.data.selected_program)
            .flat_map(|p| {
                let uninstaller = audit::parse_uninstall_command(&p.uninstall_string).map(|(exe, _)| exe);
                [Some(p.location.clone()), uninstaller].into_iter().flatten()
            })
            .collect();
        self.run(ctx, move |_| {
            let watched: Vec<&str> = watched.iter().map(String::as_str).collect();
            let fingerprint = catalog::fingerprint(&watched);
            if known == Some(fingerprint) {
                Event::ProgramsUnchanged
            } else {
                Event::Programs(audit::installed(), fingerprint)
            }
        });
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
        self.sizes_busy = true;
        let job_id = self.sizes_job_id;
        let cancel = self.sizes_cancel.clone();
        let mut apps = self.data.apps.clone();
        let known_sizes: BTreeSet<String> = if outdated {
            BTreeSet::new()
        } else {
            self.data.program_sizes.keys().cloned().collect()
        };
        let maps = if outdated {
            Vec::new()
        } else {
            self.data.fresh_maps()
        };
        let dados = self.data.dados.clone();
        let refresh = ctx.clone();
        self.run(ctx, move |tx| {
            audit::use_background_priority();
            // Folders a recent map has are measured in it, without walking the disk. Maps in
            // memory go first; saved ones are opened only if needed, shared with other jobs.
            let from_maps = |folders: &mut BTreeSet<String>, apps: &[Program]| {
                if outdated || folders.is_empty() || cancel.load(Ordering::Relaxed) {
                    return;
                }
                let mut opened: Vec<Arc<DiskTree>> = maps.clone();
                let now = audit::now();
                for candidate in saved::list(&saved::folder(&dados)) {
                    let root = candidate.root.to_string_lossy().into_owned();
                    if now.saturating_sub(candidate.scanned_at) >= saved::FRESH
                        || opened.iter().any(|t| disk_cache_key(&t.root_path) == disk_cache_key(&candidate.root))
                        || !folders.iter().any(|f| audit::inside(f, &root))
                    {
                        continue;
                    }
                    if let Ok(tree) = saved::load_shared(&candidate) {
                        opened.push(tree);
                    }
                }
                let refs: Vec<&DiskTree> = opened.iter().map(Arc::as_ref).collect();
                let known = sizes::measure_from_maps(folders, apps, &refs);
                if !known.is_empty() && !cancel.load(Ordering::Relaxed) {
                    for (key, size) in known {
                        folders.remove(&key);
                        let _ = tx.send(Event::ProgramSize(job_id, Some((key, size))));
                    }
                    refresh.request_repaint();
                }
            };
            // Before Windows Installer, which may take seconds when its cache is out of date.
            from_maps(&mut folders, &apps);
            if needs_msi && !cancel.load(Ordering::Relaxed) {
                let fingerprint = audit::load_msi_cache(&dados, outdated);
                let enriched = audit::resolve_msi_enrichments(&apps, outdated, &cancel);
                if !cancel.load(Ordering::Relaxed) {
                    audit::save_msi_cache(&dados, fingerprint);
                    if !enriched.is_empty() {
                        let mut revealed = BTreeSet::new();
                        for item in &enriched {
                            sizes::apply_enrichment(&mut apps, item);
                            if !item.location.is_empty() {
                                let key = audit::clean_path_str(&item.location).to_lowercase();
                                if !known_sizes.contains(&key) {
                                    revealed.insert(key);
                                }
                            }
                        }
                        let _ = tx.send(Event::MsiEnriched(job_id, enriched));
                        refresh.request_repaint();
                        // Only the folders Windows Installer revealed go through the maps again.
                        from_maps(&mut revealed, &apps);
                        folders.extend(revealed);
                    }
                }
            }
            if !folders.is_empty() && !cancel.load(Ordering::Relaxed) {
                sizes::measure(folders, &apps, &cancel, true, |folder, size| {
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
            let is_drive = self
                .data
                .disk_drives
                .iter()
                .any(|d| disk_cache_key(Path::new(&d.root)) == victim);
            if !is_drive {
                self.data.dup_selected_roots.remove(&victim);
            }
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
            if self.data.is_disk_fresh(&drive.root) || self.data.is_disk_scanning(&drive.root) {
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
            if self.data.is_disk_fresh(&root_str) {
                continue;
            }
            self.start_disk_scan(next, true, true, ctx);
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
            let cached_scanned_at = cached.tree.scanned_at;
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
            // An old map (or one superseded by a newer fresh map on disk) stays on screen while
            // the newer map is opened or the disk is read again, quietly.
            let newer_saved_on_disk = self
                .data
                .saved_map_timestamps
                .get(&key)
                .is_some_and(|&ts| {
                    ts > cached_scanned_at && audit::now().saturating_sub(ts) < saved::FRESH
                });
            if !self.data.disk_scan_busy
                && (!self.data.is_disk_fresh(&root.to_string_lossy()) || newer_saved_on_disk)
            {
                self.start_disk_scan(root, true, true, ctx);
            }
            return;
        }
        self.start_disk_scan(root, false, true, ctx);
    }

    /// Reads the saved maps' headers on a worker: the command line may have saved new ones.
    fn refresh_saved_map_timestamps(&self, ctx: &egui::Context) {
        let dados = self.data.dados.clone();
        self.run(ctx, move |_| Event::SavedMapTimestamps(read_saved_map_timestamps(&dados)));
    }

    /// `reuse`: a map of `root` saved less than `saved::FRESH` ago (and newer than any map already
    /// in memory for `root`) is opened instead of reading the disk. The Refresh button does not reuse.
    fn start_disk_scan(&mut self, root: PathBuf, background: bool, reuse: bool, ctx: &egui::Context) {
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
        let dados = self.data.dados.clone();
        let min_scanned_at = self.cached_tree_for(&key).map_or(0, |t| t.scanned_at);
        self.run(ctx, move |tx| {
            if reuse
                && let Some(found) = saved::find_exact(&dados, &root, u64::MAX)
                && found.scanned_at > min_scanned_at
                && let Ok(tree) = saved::load(&found)
            {
                return Event::DiskScanFinished(job_id, Ok(tree), true);
            }
            let hint = saved::capacity_hint(&dados, &root);
            let result = disk_map::scan_disk_with_hint(&root, hint, &gentle, &cancel, |prog| {
                if progress_visible.load(Ordering::Relaxed) {
                    let _ = tx.send(Event::DiskScanProgress(job_id, prog));
                    refresh.request_repaint();
                }
            });
            Event::DiskScanFinished(job_id, result, false)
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

    fn persist_registry_ignored(&mut self) {
        if let Err(e) =
            registry::save_ignored_registry(&self.data.dados, &self.data.registry_ignored)
        {
            self.show_toast(
                format!("Não foi possível salvar ignorados do Registro: {e}"),
                true,
                None,
            );
        }
    }

    fn start_registry_scan(&mut self, ctx: &egui::Context, silent: bool) {
        self.registry_cancel.store(true, Ordering::Relaxed);
        self.registry_job_id += 1;
        let job_id = self.registry_job_id;
        let cancel = Arc::new(AtomicBool::new(false));
        self.registry_cancel = cancel.clone();

        let apps = self.data.apps.clone();
        let ignored = self.data.registry_ignored.clone();
        let refresh = ctx.clone();

        self.data.registry_scan_busy = true;
        self.data.registry_silent = silent;
        self.data.registry_progress = "Iniciando análise do Registro…".into();
        if !silent {
            self.data.error = None;
            self.data.status = "Analisando referências mortas no Registro…".into();
        }

        self.run(ctx, move |tx| {
            let apps = if apps.is_empty() {
                audit::installed()
            } else {
                apps
            };
            let report = registry::scan_dead_references(&apps, &ignored, &cancel, |step, i, n| {
                let msg = format!("[{i}/{n}] {step}");
                let _ = tx.send(Event::RegistryProgress(job_id, msg));
                refresh.request_repaint();
            });
            Event::RegistryScanFinished(job_id, report)
        });
    }

    fn start_registry_lookup(&mut self, ctx: &egui::Context) {
        let query = self.inputs.registry_lookup_query.trim().to_owned();
        if query.chars().count() < 3 {
            return;
        }
        self.registry_lookup_cancel.store(true, Ordering::Relaxed);
        self.registry_lookup_job_id += 1;
        let job_id = self.registry_lookup_job_id;
        let cancel = Arc::new(AtomicBool::new(false));
        self.registry_lookup_cancel = cancel.clone();
        self.data.registry_lookup_busy = true;
        self.data.status = format!("Consultando \"{query}\" no Registro…");

        self.run(ctx, move |_| {
            let mut issues = Vec::new();
            let terms = vec![query.clone()];
            let entries = audit::scan_registry(&terms, &cancel, &mut issues);
            Event::RegistryLookupFinished(job_id, query, entries)
        });
    }

    fn execute_clean_registry_hkcu(&mut self, ctx: &egui::Context) {
        let Some(pending) = self.data.pending_registry_clean.take() else {
            return;
        };
        let dados = self.data.dados.clone();
        let job_id = self.registry_job_id;
        self.data.registry_mutate_busy = true;
        self.data.registry_silent = false;
        let has_hklm = pending
            .items
            .iter()
            .any(|i| i.hive == RegistryHive::Hklm);
        self.data.status = if has_hklm {
            format!(
                "Salvando backup e limpando {} (aguardando permissão de Administrador)…",
                count_of(pending.items.len(), "referência", "referências")
            )
        } else {
            format!(
                "Salvando backup e limpando {} em HKCU…",
                count_of(pending.items.len(), "referência", "referências")
            )
        };

        self.run(ctx, move |_| {
            let res = registry::clean_registry_items(&pending.items, &dados);
            Event::RegistryCleaned(job_id, res)
        });
    }

    fn restore_registry_backup(&mut self, json_path: PathBuf, ctx: &egui::Context) {
        self.data.registry_mutate_busy = true;
        self.data.registry_silent = false;
        self.data.status = "Restaurando backup do Registro…".into();
        self.run(ctx, move |_| {
            Event::RegistryRestored(registry::restore_backup(&json_path))
        });
    }

    fn persist_preferences(&self) -> std::io::Result<()> {
        save_preferences(
            &self.data.dados,
            self.theme_explicit.then_some(self.data.theme_mode),
            self.data.auto_scan_disks,
            self.data.permanent_delete,
            self.inputs.orphan_sort,
            self.inputs.program_sort,
            self.last_window_size,
            self.last_window_maximized,
        )
    }

    /// All drives and custom mapped folders currently known to the Disco tab, in display order.
    fn all_disk_roots(&self) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = self
            .data
            .disk_drives
            .iter()
            .map(|d| PathBuf::from(&d.root))
            .collect();
        let mut seen: BTreeSet<String> = out.iter().map(|p| disk_cache_key(p)).collect();
        for tree in self
            .data
            .disk_tree
            .iter()
            .chain(self.data.disk_cache.values().map(|c| &c.tree))
        {
            let key = disk_cache_key(&tree.root_path);
            if seen.insert(key) {
                out.push(tree.root_path.clone());
            }
        }
        out
    }

    fn cached_tree_for(&self, key: &str) -> Option<Arc<DiskTree>> {
        if let Some(tree) = &self.data.disk_tree
            && disk_cache_key(&tree.root_path) == key
        {
            return Some(Arc::clone(tree));
        }
        self.data.disk_cache.get(key).map(|c| Arc::clone(&c.tree))
    }

    fn start_duplicate_scan(&mut self, ctx: &egui::Context) {
        let selected_roots: Vec<PathBuf> = self
            .all_disk_roots()
            .into_iter()
            .filter(|p| self.data.dup_selected_roots.contains(&disk_cache_key(p)))
            .collect();
        if selected_roots.is_empty() {
            self.show_toast(
                "Selecione ao menos um disco acima para procurar duplicados.",
                true,
                None,
            );
            return;
        }

        let mut ready_trees: Vec<Arc<DiskTree>> = Vec::new();
        let mut missing_roots: Vec<PathBuf> = Vec::new();
        for root in &selected_roots {
            let key = disk_cache_key(root);
            if let Some(tree) = self.cached_tree_for(&key) {
                ready_trees.push(tree);
            } else {
                missing_roots.push(root.clone());
            }
        }
        // Cancel overlapping background disk preload for the same drive so two full scans don't race.
        if !missing_roots.is_empty()
            && self.data.disk_scan_busy
            && self.data.disk_scan_background
            && let Some(target) = self.data.disk_scan_target.as_ref()
            && missing_roots
                .iter()
                .any(|m| disk_cache_key(m) == disk_cache_key(target))
        {
            self.disk_cancel.store(true, Ordering::Relaxed);
            self.disk_job_id += 1;
            self.data.disk_scan_busy = false;
            self.data.disk_scan_background = false;
            self.data.disk_scan_progress = None;
        }

        self.dup_cancel.store(true, Ordering::Relaxed);
        self.dup_job_id += 1;
        let job_id = self.dup_job_id;
        let cancel = Arc::new(AtomicBool::new(false));
        self.dup_cancel = cancel.clone();

        let min_bytes = self.inputs.disk_dup_min_mb.max(1) * 1024 * 1024;
        let scope = if self.inputs.disk_dup_include_technical {
            DuplicateScope::IncludeTechnical
        } else {
            DuplicateScope::PersonalFiles
        };
        let installed_roots: Vec<String> = self
            .data
            .apps
            .iter()
            .filter(|a| !a.stale)
            .flat_map(|a| a.folders().map(str::to_owned))
            .collect();
        let refresh = ctx.clone();

        let roots_desc: Vec<String> = selected_roots
            .iter()
            .map(|p| p.to_string_lossy().trim_end_matches('\\').to_owned())
            .collect();
        let first_stage = if let Some(first_missing) = missing_roots.first() {
            format!("Mapeando {}…", first_missing.display())
        } else {
            "Comparando tamanhos e hardlinks NTFS…".to_owned()
        };

        self.data.disk_dup_busy = true;
        self.data.disk_dup_stage = first_stage;
        self.data.disk_dup_progress = (0, 0);
        self.data.selected_duplicate_files.clear();
        self.data.expanded_dup_groups.clear();
        self.data.status = format!(
            "Procurando arquivos duplicados (>= {} MB) em {}…",
            self.inputs.disk_dup_min_mb.max(1),
            roots_desc.join(", ")
        );

        let dados = self.data.dados.clone();
        self.run(ctx, move |tx| {
            audit::use_background_priority();
            let mut all_trees = ready_trees;
            let mut newly_scanned = Vec::new();
            let gentle = AtomicBool::new(false);
            for root in missing_roots {
                if cancel.load(Ordering::Relaxed) {
                    return Event::DuplicatesFinished(
                        job_id,
                        Err("Busca de duplicados cancelada.".into()),
                        newly_scanned,
                    );
                }
                if let Some(found) = saved::find_exact(&dados, &root, saved::FRESH)
                    && let Ok(arc) = saved::load_shared(&found)
                {
                    all_trees.push(Arc::clone(&arc));
                    newly_scanned.push((arc, false));
                    continue;
                }
                let root_label = root.to_string_lossy().trim_end_matches('\\').to_owned();
                let _ = tx.send(Event::DuplicateStage(
                    job_id,
                    format!("Mapeando {root_label}…"),
                ));
                refresh.request_repaint();
                let last_tick = std::sync::Mutex::new(Instant::now());
                let hint = saved::capacity_hint(&dados, &root);
                match disk_map::scan_disk_with_hint(&root, hint, &gentle, &cancel, |prog| {
                    if let Ok(mut last) = last_tick.lock()
                        && last.elapsed() >= Duration::from_millis(200)
                    {
                        *last = Instant::now();
                        let _ = tx.send(Event::DuplicateStage(
                            job_id,
                            format!(
                                "Mapeando {root_label} ({})…",
                                count_of(prog.files as usize, "arquivo", "arquivos")
                            ),
                        ));
                        refresh.request_repaint();
                    }
                }) {
                    Ok(tree) => {
                        let arc = Arc::new(tree);
                        all_trees.push(Arc::clone(&arc));
                        newly_scanned.push((arc, true));
                    }
                    Err(e) => {
                        return Event::DuplicatesFinished(job_id, Err(e), newly_scanned);
                    }
                }
            }
            let _ = tx.send(Event::DuplicateStage(
                job_id,
                "Comparando tamanhos e hardlinks NTFS…".into(),
            ));
            refresh.request_repaint();

            let refs: Vec<&DiskTree> = all_trees.iter().map(Arc::as_ref).collect();
            let res = disk_map::find_duplicates_across(
                &refs,
                min_bytes,
                scope,
                &installed_roots,
                &cancel,
                |done, total| {
                    let _ = tx.send(Event::DuplicateProgress(job_id, done, total));
                    refresh.request_repaint();
                },
            );
            Event::DuplicatesFinished(job_id, res, newly_scanned)
        });
    }

    fn show_toast(&mut self, msg: impl Into<String>, is_error: bool, undo: Option<String>) {
        if undo.is_none() {
            self.toast_undo_kind = None;
        }
        self.data.toast = Some(ToastState {
            message: msg.into(),
            is_error,
            undo_label: undo,
            expires_at: Instant::now() + Duration::from_secs(if is_error { 14 } else { 8 }),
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

    /// Restores groups no longer ignored, lazily measuring any deferred ignored folders from the
    /// last scan (reusing open fresh disk maps when available). Scans only when none of them were
    /// in the current report.
    fn restore_ignored_groups(&mut self, ctx: &egui::Context) {
        // Folders the scan left unmeasured would be walked here, on the window's thread: a scan
        // in the background measures them instead.
        if self
            .data
            .orphan_report
            .as_ref()
            .is_some_and(|report| report.restore_needs_measuring(&self.data.ignored))
        {
            self.start_orphan_scan(ctx);
            return;
        }
        let ignored = &self.data.ignored;
        let moved = self
            .data
            .orphan_report
            .as_mut()
            .map_or(0, |report| report.restore_ignored_with_maps(ignored, &[]));
        if moved > 0 {
            self.data.orphan_rev += 1;
        } else {
            self.start_orphan_scan(ctx);
        }
    }

    fn start_orphan_scan(&mut self, ctx: &egui::Context) {
        let (job_id, cancel) = self.next_scan_job();
        let ignored = self.data.ignored.clone();
        let dados = self.data.dados.clone();
        let in_memory_maps = self.data.fresh_maps();
        let refresh = ctx.clone();

        self.data.scan_busy = true;
        self.data.error = None;
        self.inputs.orphans_submode = OrphansSubmode::AutoScan;
        self.data.status = "Procurando sobras…".into();

        self.run(ctx, move |tx| {
            // A fresh list every time: a program installed a minute ago must not look orphaned.
            let fingerprint = catalog::fingerprint(&[]);
            let apps = audit::installed();
            let _ = tx.send(Event::Programs(apps.clone(), fingerprint));
            let _ = tx.send(Event::Progress(
                job_id,
                "Mapeando programas, atalhos, Store, Steam, Epic, GOG e Xbox…".into(),
            ));
            let footprint = Arc::new(orphans::InstalledFootprint::collect(&apps));
            let _ = tx.send(Event::FootprintReady(fingerprint, Arc::clone(&footprint)));
            // Temporarily load fresh saved drive map(s) covering orphan roots not already open in
            // memory; dropped as soon as this worker returns so idle RAM stays flat.
            let mut needed_drives: BTreeSet<String> = [
                "SystemDrive",
                "LOCALAPPDATA",
                "APPDATA",
                "ProgramData",
                "USERPROFILE",
            ]
            .into_iter()
            .filter_map(std::env::var_os)
            .filter_map(|p| audit::drive_label(Path::new(&p)))
            .collect();
            for (_, root) in orphans::orphan_scan_roots() {
                if let Some(drv) = audit::drive_label(&root) {
                    needed_drives.insert(drv);
                }
            }
            if needed_drives.is_empty() {
                needed_drives.insert("C:".into());
            }
            let covered_drives: BTreeSet<String> = in_memory_maps
                .iter()
                .filter(|t| saved::is_drive(&t.root_path))
                .filter_map(|t| audit::drive_label(&t.root_path))
                .collect();
            needed_drives.retain(|drv| !covered_drives.contains(drv));
            let mut temp_maps: Vec<Arc<DiskTree>> = Vec::new();
            if !needed_drives.is_empty() && !cancel.load(Ordering::Relaxed) {
                let now = audit::now();
                for s in saved::list(&saved::folder(&dados)) {
                    if needed_drives.is_empty() || cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    if now.saturating_sub(s.scanned_at) >= saved::FRESH
                        || !saved::is_drive(&s.root)
                    {
                        continue;
                    }
                    let Some(drv) = audit::drive_label(&s.root) else {
                        continue;
                    };
                    if !needed_drives.contains(&drv) {
                        continue;
                    }
                    if let Ok(tree) = saved::load_shared(&s) {
                        needed_drives.remove(&drv);
                        temp_maps.push(tree);
                    }
                }
            }
            let map_refs: Vec<&DiskTree> = in_memory_maps
                .iter()
                .map(Arc::as_ref)
                .chain(temp_maps.iter().map(Arc::as_ref))
                .collect();
            let report = orphans::scan_orphans_with_maps(
                &apps,
                &footprint,
                &ignored,
                &map_refs,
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

        let known = self.footprint.clone();
        self.run(ctx, move |tx| {
            // The programs, shortcuts and launchers of the last scan, unless something changed.
            let fingerprint = catalog::fingerprint(&[]);
            let footprint = match known {
                Some((at, footprint)) if at == fingerprint => footprint,
                _ => {
                    let footprint = Arc::new(orphans::InstalledFootprint::collect(&audit::installed()));
                    let _ = tx.send(Event::FootprintReady(fingerprint, Arc::clone(&footprint)));
                    footprint
                }
            };
            let result = orphans::search_by_name(
                &query,
                include_registry,
                &footprint,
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
        // Before a removal the user folders are searched in a recent map; after it, on the disk.
        let maps = if after { Vec::new() } else { self.data.fresh_maps() };
        // The list kept current by this window, except after a removal, which must see it anew.
        let programs = (!after && !self.data.apps.is_empty()).then(|| self.data.apps.clone());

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
                let mut maps = maps;
                if !after {
                    // Load fresh saved map(s) covering user/system roots on demand so "Antes"
                    // stays fast even when the Disco tab was never opened; dropped after `scan`.
                    let mut probe_roots: Vec<PathBuf> =
                        ["USERPROFILE", "LOCALAPPDATA", "APPDATA", "ProgramData"]
                            .into_iter()
                            .filter_map(std::env::var_os)
                            .map(PathBuf::from)
                            .collect();
                    if probe_roots.is_empty() {
                        probe_roots.push(PathBuf::from(r"C:\"));
                    }
                    let mut loaded_files = BTreeSet::new();
                    for probe in probe_roots {
                        if cancel.load(Ordering::Relaxed) {
                            return Err("Análise cancelada.".into());
                        }
                        let probe_str = probe.to_string_lossy();
                        if maps
                            .iter()
                            .any(|t| audit::inside(&probe_str, &t.root_path.to_string_lossy()))
                        {
                            continue;
                        }
                        if let Some(found) = saved::find(&dados, &probe, saved::FRESH)
                            && loaded_files.insert(found.file.clone())
                            && let Ok(tree) = saved::load_shared(&found)
                        {
                            maps.push(tree);
                        }
                    }
                    maps.sort_by_key(|t| std::cmp::Reverse(t.scanned_at));
                }
                let req = audit::ScanRequest {
                    program,
                    baseline,
                    terms,
                    extra,
                    include_registry,
                    exclude: dados.clone(),
                    background: !after,
                    maps,
                    programs,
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
        self.data.status = if self.data.permanent_delete {
            "Validando integridade e segurança antes de excluir permanentemente…".into()
        } else {
            "Validando integridade e segurança antes de enviar à Lixeira…".into()
        };

        self.run(ctx, move |_| {
            let apps = audit::installed();
            let mut seen = BTreeSet::new();
            let mut dir_paths: Vec<String> = Vec::new();
            let mut targets = Vec::new();
            let mut skipped_errors = Vec::new();

            // Folders first (shortest path first) so nested child folders and files inside an
            // already-selected parent folder are skipped cleanly without double-counting.
            let mut ordered = specs;
            ordered.sort_by_key(|s| (s.is_file(), s.path().as_os_str().len()));

            for spec in ordered {
                let norm_path = audit::clean_path_str(&spec.path().to_string_lossy()).to_lowercase();
                if !seen.insert(norm_path.clone()) {
                    continue;
                }
                if dir_paths.iter().any(|d| audit::inside(&norm_path, d)) {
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
        let permanent = self.data.permanent_delete;
        self.data.cleanup_busy = true;
        self.data.error = None;
        self.data.status = if permanent {
            format!(
                "Excluindo {} item(ns) permanentemente…",
                batch.targets.len()
            )
        } else {
            format!("Enviando {} item(ns) para a Lixeira…", batch.targets.len())
        };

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
                        cleanup::recycle(&plan, &snapshot, &apps, permanent)
                    }
                    CleanupTarget::OrphanFolder(plan) => {
                        cleanup::recycle_orphan(&plan, &apps, permanent)
                    }
                    CleanupTarget::SingleFile(plan) => {
                        cleanup::recycle_file(&plan, &apps, permanent)
                    }
                };
                match res {
                    Ok(disposition) => recycled.push((path, is_file, bytes, disposition)),
                    Err(e) => failed.push((path, e)),
                }
            }

            cleanup::record_removals(&dados, &recycled, "janela");
            Event::Cleaned(job_id, BatchRecycleSummary { recycled, failed })
        });
    }

    fn execute_inventory_delete(&mut self, ctx: &egui::Context) {
        let Some(pending) = self.data.pending_inventory_delete.take() else {
            return;
        };
        self.cleanup_job_id += 1;
        let job_id = self.cleanup_job_id;
        let permanent = self.data.permanent_delete;
        self.data.cleanup_busy = true;
        self.data.status = if permanent {
            "Excluindo inventário salvo permanentemente…".into()
        } else {
            "Enviando inventário salvo para a Lixeira…".into()
        };

        self.run(ctx, move |_| {
            let remove = |path: &Path| {
                cleanup::prepare_file(path, None, &[])
                    .and_then(|plan| cleanup::recycle_file(&plan, &[], permanent))
            };
            let md_path = audit::report_md_path(&pending.json_path);
            let result = remove(&pending.json_path).and_then(|d1| {
                if md_path.is_file() {
                    remove(&md_path).map(|d2| {
                        if d1 == cleanup::DeleteDisposition::DeletedPermanently
                            || d2 == cleanup::DeleteDisposition::DeletedPermanently
                        {
                            cleanup::DeleteDisposition::DeletedPermanently
                        } else {
                            cleanup::DeleteDisposition::Recycled
                        }
                    })
                } else {
                    Ok(d1)
                }
            });
            Event::InventoryDeleted(
                job_id,
                result.map(|disp| (pending.json_path, pending.program_name, disp)),
            )
        });
    }

    /// Takes removed items out of every list, selection and disk map in memory, whoever removed
    /// them: this window or the command line.
    fn forget_removed(&mut self, removed: &[cleanup::Removed], ctx: &egui::Context) {
        let mut removed_files_set = std::collections::HashSet::new();
        let mut removed_dirs_vec = Vec::new();
        for (path, is_file, _, disp) in removed {
            let permanent = *disp == cleanup::DeleteDisposition::DeletedPermanently;
            let path_str = path.to_string_lossy();
            let cleaned_lower = audit::clean_path_str(&path_str).to_lowercase();
            if *is_file {
                removed_files_set.insert(cleaned_lower.clone());
            } else {
                removed_dirs_vec.push(audit::clean_path_str(&path_str));
            }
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
                report.retain_folders(|f| {
                    if *is_file {
                        !audit::clean_path_str(&f.path.to_string_lossy())
                            .eq_ignore_ascii_case(&cleaned_lower)
                    } else {
                        !audit::inside(&f.path.to_string_lossy(), &path_str)
                    }
                });
                if let Some(sel) = &self.data.selected_orphan
                    && !report.groups.iter().any(|g| &g.key == sel)
                {
                    self.data.selected_orphan =
                        report.groups.first().map(|g| g.key.clone());
                }
            }
            // Remove from name search result
            if let Some(res) = self.data.name_search_result.as_mut() {
                if *is_file {
                    res.loose_files.retain(|f| {
                        !audit::clean_path_str(&f.path.to_string_lossy())
                            .eq_ignore_ascii_case(&cleaned_lower)
                    });
                } else {
                    res.folders
                        .retain(|f| !audit::inside(&f.path.to_string_lossy(), &path_str));
                    res.loose_files
                        .retain(|f| !audit::inside(&f.path.to_string_lossy(), &path_str));
                }
                if self.inputs.selected_name_folder.as_ref().is_some_and(|sel| {
                    !res.folders.iter().any(|f| &f.path == sel)
                }) {
                    self.inputs.selected_name_folder =
                        res.folders.first().map(|f| f.path.clone());
                }
            }
            let matches_removed = |candidate: &Path| -> bool {
                let c_str = candidate.to_string_lossy();
                if *is_file {
                    audit::clean_path_str(&c_str).eq_ignore_ascii_case(&cleaned_lower)
                } else {
                    audit::inside(&c_str, &path_str)
                }
            };
            self.data.selected_orphan_folders.retain(|p| !matches_removed(p));
            self.data.selected_name_folders.retain(|p| !matches_removed(p));
            self.data.selected_name_files.retain(|p| !matches_removed(p));
            self.data.selected_snapshot_roots.retain(|p| !matches_removed(p));
            self.data.selected_snapshot_files.retain(|p| !matches_removed(p));
            self.data.selected_duplicate_files.retain(|p| !matches_removed(p));
            // Prune from active Disk Map tree and any cached disk trees in place.
            if self.data.disk_scan_busy {
                self.recycled_during_disk_scan.push((path.clone(), permanent));
            }
            if !*is_file {
                // Evict any custom mapped root that was deleted itself (or lies inside a deleted dir).
                let active_evicted = self.data.disk_tree.as_ref().is_some_and(|t| {
                    audit::inside(&t.root_path.to_string_lossy(), &path_str)
                });
                if active_evicted
                    && let Some(evicted) = self.data.disk_tree.take()
                {
                    let evicted_key = disk_cache_key(&evicted.root_path);
                    self.data.dup_selected_roots.remove(&evicted_key);
                    self.data.saved_map_timestamps.remove(&evicted_key);
                    self.data.disk_place = DiskPlace::default();
                    self.data.disk_rev += 1;
                }
                let evicted_keys: Vec<String> = self
                    .data
                    .disk_cache
                    .iter()
                    .filter(|(_, c)| {
                        audit::inside(&c.tree.root_path.to_string_lossy(), &path_str)
                    })
                    .map(|(k, _)| k.clone())
                    .collect();
                for k in evicted_keys {
                    self.data.disk_cache.remove(&k);
                    self.data.dup_selected_roots.remove(&k);
                    self.data.saved_map_timestamps.remove(&k);
                }
                self.data
                    .saved_map_timestamps
                    .retain(|k, _| !audit::inside(k, &path_str));
            }
            if let Some(tree) = self.data.disk_tree.as_mut()
                && let Some(nid) = tree.find_path(path)
                && Arc::make_mut(tree).detach_node(nid, permanent)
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
                        && tree.detach_node(nid, permanent)
                    {
                        cached
                            .place
                            .follow(|id| tree.is_attached(id).then_some(id));
                    }
                }
            }
        }

        if !removed.is_empty() {
            let removed_paths: Vec<String> = removed
                .iter()
                .map(|(path, ..)| path.to_string_lossy().into_owned())
                .collect();
            let before_sizes = self.data.program_sizes.len();
            self.data.program_sizes.retain(|k, _| {
                !removed_paths
                    .iter()
                    .any(|p_str| audit::inside(p_str, k) || audit::inside(k, p_str))
            });
            if self.data.program_sizes.len() != before_sizes {
                self.data.program_sizes_rev += 1;
                if self.data.tab == Tab::Uninstall {
                    self.measure_programs(ctx);
                }
            }
            if let Some(dups) = self.data.disk_duplicates.as_mut() {
                dups.remove_paths(&removed_files_set, &removed_dirs_vec);
                // CRITICAL: Prune selected_duplicate_files to ONLY paths still inside surviving
                // duplicate groups so the lone remaining copy of a dissolved group is never deleted.
                let surviving: std::collections::HashSet<&PathBuf> = dups
                    .groups
                    .iter()
                    .flat_map(|g| g.files.iter().map(|(_, p)| p))
                    .collect();
                self.data
                    .selected_duplicate_files
                    .retain(|p| surviving.contains(p));
            }
            self.data.orphan_rev += 1;
            self.data.result_rev += 1;
            self.data.name_search_rev += 1;
            self.data.selected_file = None;
            self.refresh_drives(ctx);
            // What pointed into the removed items is now a dead reference: the Registro screen
            // shows it without waiting for the user to analyze again (about half a second, quietly).
            if self.data.registry_report.is_some()
                && !self.data.registry_scan_busy
                && !self.data.registry_mutate_busy
            {
                self.start_registry_scan(ctx, true);
            }
        }
    }

    /// Removals made by the command line while this window was open, read from their records when
    /// the window gets the focus back: its lists stop showing what went to the Recycle Bin.
    /// The first call, at startup, only notes the records that already exist.
    fn notice_removals_elsewhere(&mut self, ctx: &egui::Context) {
        let startup = !std::mem::replace(&mut self.removal_logs_noted, true);
        let Ok(entries) = std::fs::read_dir(&self.data.dados) else {
            return;
        };
        let mut removed: Vec<cleanup::Removed> = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let is_removal_log = {
                let text = name.to_string_lossy();
                // `.json` only: `limpeza-x.json.tmp` is a record still being written, which will be
                // read under its final name.
                text.starts_with("limpeza-") && text.ends_with(".json")
            };
            if !is_removal_log || self.seen_removal_logs.contains(&name) {
                continue;
            }
            if startup {
                self.seen_removal_logs.insert(name);
                continue;
            }
            // A file that cannot be read now (antivirus, another process) is tried again next
            // time; one that reads but is not a record never will be, so it is not read again.
            let Ok(data) = std::fs::read(entry.path()) else {
                continue;
            };
            self.seen_removal_logs.insert(name);
            let data = data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&data);
            let Ok(log) = serde_json::from_slice::<serde_json::Value>(data) else {
                continue;
            };
            if log["origem"] == "janela" {
                continue;
            }
            for item in log["items"].as_array().into_iter().flatten() {
                let Some(path) = item["path"].as_str().or_else(|| item.as_str()) else {
                    continue;
                };
                let disposition = if item["disposition"] == "permanent" {
                    cleanup::DeleteDisposition::DeletedPermanently
                } else {
                    cleanup::DeleteDisposition::Recycled
                };
                let bytes = item["bytes"].as_u64().unwrap_or(0);
                removed.push((PathBuf::from(path), item["kind"] == "file", bytes, disposition));
            }
        }
        if removed.is_empty() {
            return;
        }
        let count = removed.len();
        self.forget_removed(&removed, ctx);
        self.show_toast(
            format!(
                "{} pela linha de comando; as listas foram atualizadas.",
                count_of(count, "item foi removido", "itens foram removidos")
            ),
            false,
            None,
        );
    }

    fn process_events(&mut self, ctx: &egui::Context) {
        while let Ok(event) = self.rx.try_recv() {
            match event {
                Event::ProgramsUnchanged => {
                    self.data.apps_loading = false;
                    if !self.sizes_busy
                        && !sizes::pending(&self.data.apps, &self.data.program_sizes).is_empty()
                    {
                        self.measure_programs(ctx);
                    }
                }
                Event::FootprintReady(at, footprint) => self.footprint = Some((at, footprint)),
                Event::ReportReady(answer) => match answer {
                    Ok(md_path) => open_in_explorer(&md_path),
                    Err(e) => {
                        let msg = format!("Não foi possível gerar o relatório: {e}");
                        self.data.error = Some(msg.clone());
                        self.show_toast(msg, true, None);
                    }
                },
                Event::SavedMapTimestamps(read) => {
                    // Never older than what this window already knows from its own scans.
                    for (key, at) in read {
                        let newest = self.data.saved_map_timestamps.entry(key).or_default();
                        *newest = (*newest).max(at);
                    }
                }
                Event::Programs(mut apps, fingerprint) => {
                    self.data.apps_loading = false;
                    self.programs_fingerprint = Some(fingerprint);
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
                        self.sizes_busy = false;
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
                    let mut sizes_changed = false;
                    let mut selected_gained_data = false;
                    for item in items {
                        changed |= sizes::apply_enrichment(&mut self.data.apps, &item);
                        if item.child_msi_count > 0 {
                            self.data
                                .bundle_child_counts
                                .insert(item.key.clone(), item.child_msi_count);
                            changed = true;
                        }
                        let mut msi_is_new = false;
                        if let Some((msi_key, size)) = sizes::enrichment_size(&item) {
                            msi_is_new = !self.data.program_sizes.contains_key(&msi_key);
                            self.data.program_sizes.insert(msi_key, Some(size));
                            sizes_changed = true;
                        }
                        if let Some(sel) = &mut self.data.selected_program
                            && sel.key == item.key
                        {
                            if sel.location.is_empty() && !item.location.is_empty() {
                                sel.location = item.location.clone();
                                selected_gained_data = true;
                            }
                            if sel.drive.is_empty() && !item.drive.is_empty() {
                                sel.drive = item.drive.clone();
                            }
                            if msi_is_new {
                                selected_gained_data = true;
                            }
                        }
                    }
                    if changed {
                        self.data.apps_rev += 1;
                    }
                    if sizes_changed {
                        self.data.program_sizes_rev += 1;
                    }
                    if selected_gained_data
                        && self.data.tab == Tab::Uninstall
                        && !self.data.uninstall_queued
                        && self.data.watching_uninstall.is_none()
                        && self
                            .data
                            .selected_program
                            .as_ref()
                            .is_some_and(|p| self.data.is_installed(p))
                        && self.data.auditing != Some(AuditPhase::After)
                        && self.data.result.as_ref().is_none_or(|r| r.phase != "Depois")
                    {
                        self.begin_audit(AuditPhase::Before, false, ctx);
                    }
                }
                Event::DrivesLoaded(drives) => {
                    self.data.disk_drives = drives;
                    if !self.dup_drives_initialized && !self.data.disk_drives.is_empty() {
                        let fixed: Vec<String> = self
                            .data
                            .disk_drives
                            .iter()
                            .filter(|d| !d.is_removable)
                            .map(|d| disk_cache_key(&PathBuf::from(&d.root)))
                            .collect();
                        if fixed.is_empty() {
                            for d in &self.data.disk_drives {
                                self.data
                                    .dup_selected_roots
                                    .insert(disk_cache_key(&PathBuf::from(&d.root)));
                            }
                        } else {
                            for key in fixed {
                                self.data.dup_selected_roots.insert(key);
                            }
                        }
                        self.dup_drives_initialized = true;
                    } else if self.dup_drives_initialized {
                        let valid: BTreeSet<String> = self
                            .all_disk_roots()
                            .into_iter()
                            .map(|p| disk_cache_key(&p))
                            .collect();
                        self.data.dup_selected_roots.retain(|k| valid.contains(k));
                    }
                    self.maybe_start_disk_preload(ctx);
                }
                Event::DiskFolderPicked(picked) => {
                    if let Some(path) = picked {
                        if self.inputs.disk_view_mode == DiskViewMode::Duplicates {
                            self.pending_dup_folder = Some(path.clone());
                        } else {
                            self.pending_dup_folder = None;
                        }
                        // A folder already in memory and recent opens as it is.
                        if self.data.is_disk_fresh(&path.to_string_lossy()) {
                            self.select_or_scan_disk(path, ctx);
                        } else {
                            self.start_disk_scan(path, false, true, ctx);
                        }
                    }
                }
                Event::DiskScanProgress(job_id, prog) => {
                    if job_id == self.disk_job_id {
                        self.data.disk_scan_progress = Some(prog);
                    }
                }
                Event::DiskScanFinished(job_id, answer, reused) => {
                    if job_id != self.disk_job_id {
                        continue;
                    }
                    // Catch CLI removals that happened while this scan ran so `forget_removed`
                    // appends them to `recycled_during_disk_scan` before `disk_scan_busy` clears.
                    if answer.is_ok() {
                        self.notice_removals_elsewhere(ctx);
                    }
                    let was_background = self.data.disk_scan_background;
                    self.data.disk_scan_busy = false;
                    self.data.disk_scan_background = false;
                    self.data.disk_scan_progress = None;
                    match answer {
                        Ok(mut tree) => {
                            let mut changed = !reused;
                            for (path, permanent) in self.recycled_during_disk_scan.drain(..) {
                                if !path.exists()
                                    && let Some(id) = tree.find_path(&path)
                                {
                                    changed |= tree.detach_node(id, permanent);
                                }
                            }
                            let tree = Arc::new(tree);
                            let key = disk_cache_key(&tree.root_path);
                            if changed {
                                self.map_saver.save(Arc::clone(&tree));
                            }
                            // An old saved map is shown at once and read again quietly below.
                            let stale_root = (reused
                                && audit::now().saturating_sub(tree.scanned_at) >= saved::FRESH)
                                .then(|| tree.root_path.clone());
                            let newest = self.data.saved_map_timestamps.entry(key.clone()).or_default();
                            *newest = (*newest).max(tree.scanned_at);
                            let bytes = tree.node(0).map_or(0, |n| n.bytes);
                            let files = tree.node(0).map_or(0, |n| n.files as usize);
                            let secs = if reused {
                                format!("mapa salvo {}", audit::format_age(tree.scanned_at))
                            } else {
                                format!("{:.1} s", tree.elapsed_ms as f64 / 1000.0).replace('.', ",")
                            };
                            if self
                                .pending_dup_folder
                                .as_ref()
                                .is_some_and(|p| disk_cache_key(p) == key)
                            {
                                self.pending_dup_folder = None;
                                self.data.dup_selected_roots.insert(key.clone());
                            }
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
                                        tree,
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
                                self.data.disk_tree = Some(tree);
                                self.data.disk_rev += 1;
                            }
                            if !was_background {
                                self.refresh_drives(ctx);
                            }
                            if let Some(root) = stale_root {
                                self.start_disk_scan(root, true, false, ctx);
                            } else {
                                self.start_next_preload(ctx);
                            }
                        }
                        Err(e) => {
                            if !was_background {
                                self.pending_dup_folder = None;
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
                            // The user may have ignored, stopped ignoring or removed items while
                            // this was running.
                            let newly_ignored: Vec<String> = report
                                .groups
                                .iter()
                                .filter(|g| self.data.ignored.contains(&g.key))
                                .map(|g| g.key.clone())
                                .collect();
                            for key in newly_ignored {
                                report.ignore(&key);
                            }
                            // Folders un-ignored meanwhile that this scan left unmeasured are
                            // measured by another scan, never on the window's thread.
                            let rescan = report.restore_needs_measuring(&self.data.ignored);
                            if !rescan {
                                report.restore_ignored_with_maps(&self.data.ignored, &[]);
                            }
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
                            if rescan {
                                self.start_orphan_scan(ctx);
                            }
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
                    if self.data.registry_report.is_none()
                        && !self.data.registry_scan_busy
                        && !self.data.registry_mutate_busy
                    {
                        self.start_registry_scan(ctx, true);
                    }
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
                                self.refresh_programs(ctx, false);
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
                            // Close any other secondary modal so two modals never stack over each other.
                            self.data.show_settings_modal = false;
                            self.data.show_ignored_modal = false;
                            self.data.show_stale_modal = false;
                            self.data.show_registry_backups_modal = false;
                            self.data.show_registry_ignored_modal = false;
                            self.data.pending_registry_clean = None;
                            self.data.pending_inventory_delete = None;
                            self.data.confirmation = Some(batch);
                            self.inputs.accept_saves = false;
                            self.data.status = if self.data.permanent_delete {
                                "Atenção: revise os itens antes da exclusão permanente.".into()
                            } else {
                                "Revise os itens antes de enviar à Lixeira.".into()
                            };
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
                    let total_freed: u64 = summary.recycled.iter().map(|(_, _, b, _)| *b).sum();
                    let removed_count = summary.recycled.len();
                    let permanent_count = summary
                        .recycled
                        .iter()
                        .filter(|(_, _, _, d)| {
                            *d == cleanup::DeleteDisposition::DeletedPermanently
                        })
                        .count();
                    let recycled_only_count = removed_count.saturating_sub(permanent_count);
                    // Saved maps, including those not open here, stop showing what was removed.
                    if !summary.recycled.is_empty() {
                        self.map_saver.forget(
                            summary
                                .recycled
                                .iter()
                                .map(|(path, _, _, disp)| {
                                    (
                                        path.clone(),
                                        *disp == cleanup::DeleteDisposition::DeletedPermanently,
                                    )
                                })
                                .collect(),
                        );
                    }

                    self.forget_removed(&summary.recycled, ctx);

                    if summary.failed.is_empty() && removed_count > 0 {
                        let size_str = audit::bytes(total_freed);
                        let (msg, status_suffix) = match (recycled_only_count, permanent_count) {
                            (r, 0) => (
                                format!(
                                    "{r} {} à Lixeira ({size_str})",
                                    if r == 1 {
                                        "item enviado"
                                    } else {
                                        "itens enviados"
                                    },
                                ),
                                "O espaço será liberado ao esvaziar a Lixeira.",
                            ),
                            (0, p) => (
                                format!(
                                    "{p} {} permanentemente ({size_str})",
                                    if p == 1 {
                                        "item excluído"
                                    } else {
                                        "itens excluídos"
                                    },
                                ),
                                "Espaço liberado imediatamente.",
                            ),
                            (r, p) => (
                                format!(
                                    "{r} enviado(s) à Lixeira e {p} excluído(s) permanentemente ({size_str})"
                                ),
                                "Os itens permanentes já liberaram espaço; os demais estão na Lixeira.",
                            ),
                        };
                        self.data.status = format!("{msg}. {status_suffix}");
                        self.show_toast(msg, false, None);
                    } else if !summary.failed.is_empty() {
                        let first_err = summary.failed[0].1.clone();
                        let msg = if removed_count > 0 {
                            format!(
                                "{removed_count} removido(s), mas {} falhou: {first_err}",
                                summary.failed.len()
                            )
                        } else {
                            first_err
                        };
                        self.data.error = Some(msg.clone());
                        self.data.status = if self.data.permanent_delete {
                            "Nem todos os itens puderam ser excluídos permanentemente.".into()
                        } else {
                            "Nem todos os itens puderam ser enviados à Lixeira.".into()
                        };
                        self.show_toast(msg, true, None);
                    }
                }
                Event::InventoryDeleted(job_id, answer) => {
                    if job_id != self.cleanup_job_id {
                        continue;
                    }
                    self.data.cleanup_busy = false;
                    match answer {
                        Ok((path, name, disp)) => {
                            self.reload_history(ctx, false);
                            if self.data.result_path.as_deref() == Some(path.as_path()) {
                                self.data.result = None;
                                self.data.result_path = None;
                                self.data.result_rev += 1;
                                self.data.selected_file = None;
                            }
                            let msg = match disp {
                                cleanup::DeleteDisposition::Recycled => {
                                    format!("Inventário de {name} enviado à Lixeira.")
                                }
                                cleanup::DeleteDisposition::DeletedPermanently => {
                                    format!("Inventário de {name} excluído permanentemente.")
                                }
                            };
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
                Event::RegistryProgress(job_id, msg) => {
                    if job_id == self.registry_job_id {
                        self.data.registry_progress = msg.clone();
                        if !self.data.registry_silent {
                            self.data.status = msg;
                        }
                    }
                }
                Event::RegistryScanFinished(job_id, answer) => {
                    if job_id != self.registry_job_id {
                        continue;
                    }
                    let silent = self.data.registry_silent;
                    self.data.registry_scan_busy = false;
                    self.data.registry_silent = false;
                    self.data.registry_progress.clear();
                    match answer {
                        Ok(report) => {
                            let total = report.items.len();
                            let hkcu = report.hkcu_cleanable_count();
                            let hklm_clean = report.hklm_cleanable_count();
                            let groups = report.group_by_origin();
                            if self.data.registry_selected_origin.as_ref().is_none_or(|sel| {
                                !groups.iter().any(|g| &g.origin_key == sel)
                            }) {
                                self.data.registry_selected_origin =
                                    groups.first().map(|g| g.origin_key.clone());
                            }
                            if report.count_by_category(self.data.registry_selected_category) == 0
                                && let Some(&first_cat) = RegistryCategory::ALL
                                    .iter()
                                    .find(|&&c| report.count_by_category(c) > 0)
                            {
                                self.data.registry_selected_category = first_cat;
                            }
                            self.data.selected_registry_ids.retain(|id| {
                                report
                                    .items
                                    .iter()
                                    .any(|i| &i.id == id && i.can_clean())
                            });
                            self.data.registry_report = Some(report);
                            self.data.registry_rev += 1;
                            if !silent {
                                self.data.status = if hklm_clean > 0 {
                                    format!(
                                        "Registro analisado: {} ({} em HKCU · {} em HKLM com Admin)",
                                        count_of(total, "referência morta", "referências mortas"),
                                        audit::thousands(hkcu),
                                        audit::thousands(hklm_clean)
                                    )
                                } else {
                                    format!(
                                        "Registro analisado: {} ({} em HKCU limpáveis)",
                                        count_of(total, "referência morta", "referências mortas"),
                                        audit::thousands(hkcu)
                                    )
                                };
                            }
                        }
                        Err(e) => {
                            if !silent {
                                self.data.status = "Análise do Registro interrompida".into();
                                if !e.to_lowercase().contains("cancelada") {
                                    self.data.error = Some(e.clone());
                                    self.show_toast(e, true, None);
                                }
                            }
                        }
                    }
                }
                Event::RegistryLookupFinished(job_id, query, answer) => {
                    if job_id != self.registry_lookup_job_id {
                        continue;
                    }
                    self.data.registry_lookup_busy = false;
                    match answer {
                        Ok(entries) => {
                            self.data.status = format!(
                                "Consulta \"{}\": {}",
                                query,
                                count_of(
                                    entries.len(),
                                    "referência encontrada",
                                    "referências encontradas"
                                )
                            );
                            self.data.registry_lookup_results = Some((query, entries));
                        }
                        Err(e) => {
                            self.data.status = "Consulta interrompida".into();
                            if !e.to_lowercase().contains("cancelada") {
                                self.data.error = Some(e.clone());
                                self.show_toast(e, true, None);
                            }
                        }
                    }
                }
                Event::RegistryCleaned(_job_id, answer) => {
                    self.data.registry_mutate_busy = false;
                    self.data.registry_backups = registry::list_backups(&self.data.dados);
                    match answer {
                        Ok(res) => {
                            let removed_set: BTreeSet<&str> =
                                res.removed_ids.iter().map(String::as_str).collect();
                            if let Some(report) = self.data.registry_report.as_mut() {
                                report.retain_items(|i| !removed_set.contains(i.id.as_str()));
                                let groups = report.group_by_origin();
                                if self.data.registry_selected_origin.as_ref().is_some_and(|sel| {
                                    !groups.iter().any(|g| &g.origin_key == sel)
                                }) {
                                    self.data.registry_selected_origin =
                                        groups.first().map(|g| g.origin_key.clone());
                                }
                            }
                            for id in &res.removed_ids {
                                self.data.selected_registry_ids.remove(id);
                            }
                            self.data.registry_rev += 1;
                            let reg_name = res
                                .backup_reg
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("backup.reg");
                            let msg = if res.hklm_unconfirmed > 0 && !res.failed.is_empty() {
                                // The first failure explains that the system part is unconfirmed.
                                if res.removed_ids.is_empty() {
                                    res.failed[0].1.clone()
                                } else {
                                    format!(
                                        "{} · {}",
                                        count_of(
                                            res.removed_ids.len(),
                                            "referência limpa",
                                            "referências limpas"
                                        ),
                                        res.failed[0].1
                                    )
                                }
                            } else if res.removed_ids.is_empty() && !res.failed.is_empty() {
                                format!(
                                    "Nenhum item foi removido ({}): {}",
                                    count_of(res.failed.len(), "falha", "falhas"),
                                    res.failed[0].1
                                )
                            } else if res.uac_cancelled_hklm > 0 {
                                format!(
                                    "{} do usuário · {} do sistema mantidas (UAC cancelado) · Backup: {reg_name}",
                                    count_of(
                                        res.removed_ids.len(),
                                        "referência limpa",
                                        "referências limpas"
                                    ),
                                    res.uac_cancelled_hklm
                                )
                            } else if res.failed.is_empty() {
                                format!(
                                    "{} · Backup salvo ({}, {reg_name})",
                                    count_of(
                                        res.removed_ids.len(),
                                        "referência limpa",
                                        "referências limpas"
                                    ),
                                    count_of(res.backed_up_values, "valor", "valores")
                                )
                            } else {
                                format!(
                                    "{}, {} (backup salvo em {reg_name}): {}",
                                    count_of(res.removed_ids.len(), "limpa", "limpas"),
                                    count_of(res.failed.len(), "falha", "falhas"),
                                    res.failed[0].1
                                )
                            };
                            self.data.status = msg.clone();
                            // A backup kept for an unconfirmed system cleanup can be undone too.
                            if !res.removed_ids.is_empty() || res.hklm_unconfirmed > 0 {
                                self.data.last_registry_backup = Some(res.backup_json);
                                self.toast_undo_kind = Some(ToastUndoKind::RegistryBackup);
                                self.show_toast(
                                    msg,
                                    !res.failed.is_empty(),
                                    Some("Desfazer".into()),
                                );
                            } else {
                                self.data.last_registry_backup = None;
                                self.data.error = Some(msg.clone());
                                self.show_toast(msg, true, None);
                            }
                        }
                        Err(e) => {
                            let cancelled = e.to_lowercase().contains("cancelada");
                            if !cancelled {
                                self.data.error = Some(e.clone());
                            }
                            self.data.status = if cancelled {
                                "Limpeza no Registro cancelada sem alterações.".into()
                            } else {
                                "Não foi possível concluir a limpeza no Registro.".into()
                            };
                            self.show_toast(e, !cancelled, None);
                        }
                    }
                }
                Event::RegistryRestored(answer) => {
                    self.data.registry_mutate_busy = false;
                    self.data.registry_backups = registry::list_backups(&self.data.dados);
                    match answer {
                        Ok(summary) => {
                            let scope = if summary.restored_hklm {
                                "no Registro (com Admin)"
                            } else {
                                "em HKCU"
                            };
                            let mut msg = format!(
                                "Backup {} restaurado {scope} ({}, {}).",
                                summary.backup_name,
                                count_of(summary.keys_restored, "chave", "chaves"),
                                count_of(summary.values_restored, "valor", "valores")
                            );
                            if summary.skipped > 0 {
                                msg.push_str(&format!(
                                    " {}, sem sobrescrever.",
                                    count_of(
                                        summary.skipped,
                                        "item que já existia foi mantido",
                                        "itens que já existiam foram mantidos"
                                    )
                                ));
                            }
                            self.data.status = msg.clone();
                            self.show_toast(msg, false, None);
                            self.start_registry_scan(ctx, true);
                        }
                        Err(e) => {
                            self.data.error = Some(e.clone());
                            self.show_toast(e, true, None);
                        }
                    }
                }
                Event::DuplicateStage(job_id, stage) => {
                    if job_id == self.dup_job_id {
                        self.data.disk_dup_stage = stage;
                    }
                }
                Event::DuplicateProgress(job_id, done, total) => {
                    if job_id == self.dup_job_id {
                        self.data.disk_dup_progress = (done, total);
                    }
                }
                Event::DuplicatesFinished(job_id, answer, newly_scanned) => {
                    if job_id != self.dup_job_id {
                        continue;
                    }
                    // Cache any drives that were mapped on demand during the duplicate scan.
                    for (tree, freshly_scanned) in newly_scanned {
                        let key = disk_cache_key(&tree.root_path);
                        if freshly_scanned {
                            self.map_saver.save(Arc::clone(&tree));
                        }
                        let newest = self.data.saved_map_timestamps.entry(key.clone()).or_default();
                        *newest = (*newest).max(tree.scanned_at);
                        let is_active = self
                            .data
                            .disk_tree
                            .as_ref()
                            .is_some_and(|t| disk_cache_key(&t.root_path) == key);
                        if self.data.disk_tree.is_none() {
                            self.data.disk_tree = Some(tree);
                            self.data.disk_rev += 1;
                        } else if !is_active {
                            self.data.disk_cache_tick += 1;
                            self.data.disk_cache.insert(
                                key,
                                CachedDisk {
                                    tree,
                                    place: DiskPlace::default(),
                                    filter: String::new(),
                                    last_used: self.data.disk_cache_tick,
                                },
                            );
                            self.trim_disk_cache();
                        }
                    }
                    self.data.disk_dup_busy = false;
                    self.data.disk_dup_stage.clear();
                    self.data.disk_dup_progress = (0, 0);
                    match answer {
                        Ok(report) => {
                            let msg = format!(
                                "Duplicados: {} ({} recuperáveis · {} ms)",
                                count_of(report.groups.len(), "grupo", "grupos"),
                                audit::bytes(report.total_reclaimable_bytes),
                                report.elapsed_ms
                            );
                            self.data.status = msg;
                            self.data.disk_duplicates = Some(report);
                        }
                        Err(e) => {
                            self.data.status = "Busca de duplicados interrompida".into();
                            if !e.to_lowercase().contains("cancelada") {
                                self.data.error = Some(e.clone());
                                self.show_toast(e, true, None);
                            }
                        }
                    }
                }
            }
        }
    }

    fn apply_actions(&mut self, actions: Vec<UiAction>, ctx: &egui::Context) {
        for action in actions {
            match action {
                UiAction::SwitchTab(tab) => {
                    self.data.tab = tab;
                    self.data.error = None;
                    if tab == Tab::DiskMap {
                        self.refresh_saved_map_timestamps(ctx);
                        if !self.data.disk_scan_busy {
                            self.refresh_drives(ctx);
                        }
                    } else if tab == Tab::Uninstall {
                        // Restore Desinstalar's active snapshot if the user inspected a different entry in Histórico.
                        if let Some(sel) = &self.data.selected_program
                            && self
                                .data
                                .result
                                .as_ref()
                                .is_some_and(|r| !audit::same_program(&r.program, sel))
                        {
                            self.data.result = self.data.fresh.clone();
                            self.data.result_path = self
                                .data
                                .baseline
                                .as_ref()
                                .filter(|b| {
                                    self.data
                                        .fresh
                                        .as_ref()
                                        .is_some_and(|f| f.timestamp == b.timestamp)
                                })
                                .map(|b| b.path.clone());
                            self.data.result_rev += 1;
                            self.data.selected_file = None;
                            self.data.selected_snapshot_roots.clear();
                            self.data.selected_snapshot_files.clear();
                        }
                        self.refresh_programs(ctx, false);
                    } else if tab == Tab::Registry {
                        if self.data.registry_scan_busy {
                            self.data.registry_silent = false;
                        } else if self.data.registry_report.is_none()
                            && !self.data.registry_mutate_busy
                        {
                            self.start_registry_scan(ctx, false);
                        }
                    } else if tab == Tab::History {
                        self.reload_history(ctx, false);
                    }
                }
                UiAction::ToggleTheme => {
                    self.theme_explicit = true;
                    self.data.theme_mode = match self.data.theme_mode {
                        ThemeMode::Dark => ThemeMode::Light,
                        ThemeMode::Light => ThemeMode::Dark,
                    };
                    self.palette = apply_theme(ctx, self.data.theme_mode);
                    if let Err(e) = self.persist_preferences() {
                        self.show_toast(
                            format!("Não foi possível salvar as preferências: {e}"),
                            true,
                            None,
                        );
                    }
                }
                UiAction::OpenSettingsModal => {
                    self.data.show_settings_modal = true;
                    self.inputs.confirm_permanent_delete = false;
                }
                UiAction::CloseSettingsModal => {
                    self.data.show_settings_modal = false;
                    self.inputs.confirm_permanent_delete = false;
                }
                UiAction::TogglePermanentDelete => {
                    self.inputs.confirm_permanent_delete = false;
                    self.data.permanent_delete = !self.data.permanent_delete;
                    if let Err(e) = self.persist_preferences() {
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
                    self.refresh_programs(ctx, true);
                }
                UiAction::ReloadHistory => self.reload_history(ctx, true),
                UiAction::OpenPath(path) => {
                    if path == self.data.dados.join("auditorias") {
                        let _ = std::fs::create_dir_all(&path);
                    }
                    if path.exists() {
                        open_in_explorer(&path);
                    } else if path
                        .extension()
                        .is_some_and(|e| e.eq_ignore_ascii_case("md"))
                        && let Some(snap) = [
                            path.with_extension("json.gz"),
                            path.with_extension("json"),
                        ]
                        .into_iter()
                        .find(|p| p.is_file())
                    {
                        // Written on a worker: a large analysis takes a moment to render.
                        self.run(ctx, move |_| {
                            Event::ReportReady(audit::ensure_markdown_report(&snap))
                        });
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
                UiAction::OpenProjectPage => {
                    // A fixed address; Explorer hands it to the default browser.
                    let _ = std::process::Command::new(audit::system_tool("explorer.exe"))
                        .arg(PROJECT_PAGE)
                        .spawn();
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
                    // Kept apart, so no longer ignoring it needs no new scan.
                    if let Some(report) = self.data.orphan_report.as_mut()
                        && let Some(g) = report.ignore(&key)
                    {
                        for f in &g.folders {
                            self.data.selected_orphan_folders.remove(&f.path);
                        }
                        removed_group = Some(g);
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
                    self.toast_undo_kind = Some(ToastUndoKind::IgnoreOrphan);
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
                        let mut rescan = false;
                        if let Some(report) = self.data.orphan_report.as_mut() {
                            if report.restore_needs_measuring(&self.data.ignored) {
                                // Shown at once as it was; a scan in the background measures
                                // the folders of the same name the last scan skipped.
                                report.offer(group);
                                rescan = true;
                            } else if report.restore_ignored_with_maps(&self.data.ignored, &[]) == 0 {
                                // A scan since then no longer has it apart: shown as it was.
                                report.offer(group);
                            }
                        }
                        if rescan {
                            self.start_orphan_scan(ctx);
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
                    self.restore_ignored_groups(ctx);
                }
                UiAction::RestoreAllIgnored => {
                    self.data.ignored.clear();
                    self.data.show_ignored_modal = false;
                    self.show_toast("A lista de ignorados foi esvaziada.", false, None);
                    self.persist_ignored();
                    self.restore_ignored_groups(ctx);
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
                        // Load into the history viewer without wiping Desinstalar's active selection/audit.
                        self.load_job_id += 1;
                        self.data.selected_file = None;
                        self.data.selected_snapshot_roots.clear();
                        self.data.selected_snapshot_files.clear();
                        self.inputs.file_search.clear();
                        self.inputs.reg_search.clear();
                        self.inputs.file_state_filter = FileStateFilter::All;
                        self.data.error = None;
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
                                && cleanup::protected_reason(&f.path, false).is_none()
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
                        match audit::write_atomic(&file_path, &audit::registry_export_bytes(&text)) {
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
                UiAction::StartRegistryScan => self.start_registry_scan(ctx, false),
                UiAction::CancelRegistryScan => {
                    self.registry_cancel.store(true, Ordering::Relaxed);
                    self.data.status = "Cancelando análise do Registro…".into();
                }
                UiAction::StartRegistryLookup => self.start_registry_lookup(ctx),
                UiAction::CancelRegistryLookup => {
                    self.registry_lookup_cancel.store(true, Ordering::Relaxed);
                    self.data.status = "Cancelando consulta no Registro…".into();
                }
                UiAction::SelectRegistryOrigin(key) => {
                    self.data.registry_selected_origin = Some(key);
                }
                UiAction::SelectRegistryCategory(cat) => {
                    self.data.registry_selected_category = cat;
                }
                UiAction::ToggleSelectRegistryItem(id) => {
                    if !self.data.selected_registry_ids.remove(&id) {
                        self.data.selected_registry_ids.insert(id);
                    }
                }
                UiAction::SelectRegistryItems(ids, select) => {
                    for id in ids {
                        if select {
                            self.data.selected_registry_ids.insert(id);
                        } else {
                            self.data.selected_registry_ids.remove(&id);
                        }
                    }
                }
                UiAction::ClearRegistrySelection => {
                    self.data.selected_registry_ids.clear();
                }
                UiAction::RequestCleanRegistryHkcu(ids) => {
                    if let Some(report) = &self.data.registry_report {
                        let id_set: BTreeSet<&str> = ids.iter().map(String::as_str).collect();
                        let items: Vec<DeadRegistryItem> = report
                            .items
                            .iter()
                            .filter(|i| i.can_clean() && id_set.contains(i.id.as_str()))
                            .cloned()
                            .collect();
                        if items.is_empty() {
                            self.show_toast(
                                "Nenhum item limpável selecionado (alertas IFEO exigem revisão manual).",
                                true,
                                None,
                            );
                        } else {
                            self.data.pending_registry_clean = Some(PendingRegistryClean { items });
                        }
                    }
                }
                UiAction::ConfirmCleanRegistryHkcu => self.execute_clean_registry_hkcu(ctx),
                UiAction::DismissCleanRegistryModal => {
                    self.data.pending_registry_clean = None;
                }
                UiAction::IgnoreRegistryItem(id) => {
                    if let Some(report) = self.data.registry_report.as_mut() {
                        report.retain_items(|i| i.id != id);
                        report.skipped_ignored += 1;
                    }
                    self.data.selected_registry_ids.remove(&id);
                    self.data.registry_ignored.insert(id);
                    self.data.registry_rev += 1;
                    self.persist_registry_ignored();
                    self.show_toast("Entrada ignorada nas próximas análises.", false, None);
                }
                UiAction::RestoreIgnoredRegistryItem(id) => {
                    if self.data.registry_mutate_busy {
                        continue;
                    }
                    self.data.registry_ignored.remove(&id);
                    if self.data.registry_ignored.is_empty() {
                        self.data.show_registry_ignored_modal = false;
                    }
                    self.persist_registry_ignored();
                    self.show_toast("Entrada restaurada para futuras análises.", false, None);
                    self.start_registry_scan(ctx, true);
                }
                UiAction::RestoreAllIgnoredRegistry => {
                    if self.data.registry_mutate_busy {
                        continue;
                    }
                    self.data.registry_ignored.clear();
                    self.data.show_registry_ignored_modal = false;
                    self.persist_registry_ignored();
                    self.show_toast("Lista de ignorados do Registro esvaziada.", false, None);
                    self.start_registry_scan(ctx, true);
                }
                UiAction::OpenRegistryBackupsModal => {
                    self.data.registry_backups = registry::list_backups(&self.data.dados);
                    self.data.show_registry_backups_modal = true;
                }
                UiAction::CloseRegistryBackupsModal => {
                    self.data.show_registry_backups_modal = false;
                }
                UiAction::RestoreRegistryBackup(path) => {
                    self.restore_registry_backup(path, ctx);
                }
                UiAction::OpenRegistryBackupsFolder => {
                    let dir = registry::backups_dir(&self.data.dados);
                    let _ = std::fs::create_dir_all(&dir);
                    open_in_explorer(&dir);
                }
                UiAction::OpenRegistryIgnoredModal => {
                    self.inputs.registry_ignored_search.clear();
                    self.data.show_registry_ignored_modal = true;
                }
                UiAction::CloseRegistryIgnoredModal => {
                    self.data.show_registry_ignored_modal = false;
                }
                UiAction::ExportDeadRegistry {
                    title,
                    item_ids,
                    copy_only,
                } => {
                    let Some(report) = &self.data.registry_report else {
                        continue;
                    };
                    let subset: Vec<&DeadRegistryItem> = if let Some(ids) = &item_ids {
                        let set: BTreeSet<&str> = ids.iter().map(String::as_str).collect();
                        report
                            .items
                            .iter()
                            .filter(|i| set.contains(i.id.as_str()))
                            .collect()
                    } else {
                        report.items.iter().collect()
                    };
                    if subset.is_empty() {
                        continue;
                    }
                    let text = registry::format_dead_items_reg_export(&subset, &title);
                    if copy_only {
                        ctx.copy_text(text);
                        self.show_toast(
                            format!("{} referência(s) copiadas para revisão.", subset.len()),
                            false,
                            None,
                        );
                    } else {
                        let dados = self.data.dados.clone();
                        let _ = std::fs::create_dir_all(&dados);
                        let mut slug = audit::normalized(&title);
                        if slug.is_empty() {
                            slug = "referencias-mortas".into();
                        }
                        let file_path = dados.join(format!("registro-{slug}-{}.reg", audit::now()));
                        match audit::write_atomic(&file_path, &audit::registry_export_bytes(&text)) {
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
                UiAction::ExportRegistryLookup { copy_only } => {
                    let Some((query, entries)) = &self.data.registry_lookup_results else {
                        continue;
                    };
                    if entries.is_empty() {
                        continue;
                    }
                    let text = audit::format_registry_export(entries, query);
                    if copy_only {
                        ctx.copy_text(text);
                        self.show_toast(
                            format!("{} referência(s) copiadas para revisão.", entries.len()),
                            false,
                            None,
                        );
                    } else {
                        let dados = self.data.dados.clone();
                        let _ = std::fs::create_dir_all(&dados);
                        let mut slug = audit::normalized(query);
                        if slug.is_empty() {
                            slug = "consulta".into();
                        }
                        let file_path = dados.join(format!("registro-{slug}-{}.reg", audit::now()));
                        match audit::write_atomic(&file_path, &audit::registry_export_bytes(&text)) {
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
                UiAction::JumpToRegistryForOrigin(origin_key) => {
                    self.data.tab = Tab::Registry;
                    self.inputs.registry_submode = RegistrySubmode::DeadRefs;
                    self.inputs.registry_group_mode = RegistryGroupMode::ByOrigin;
                    self.inputs.registry_hive_filter = RegistryHiveFilter::All;
                    self.inputs.registry_filter.clear();
                    self.data.registry_selected_origin = Some(origin_key);
                }
                UiAction::JumpToOrphanGroup(group_key) => {
                    self.data.tab = Tab::Orphans;
                    self.inputs.orphans_submode = OrphansSubmode::AutoScan;
                    self.inputs.orphan_cat = OrphanCategoryFilter::All;
                    self.inputs.orphan_drive_filter = None;
                    self.inputs.orphan_filter.clear();
                    self.data.selected_orphan = Some(group_key);
                }
                UiAction::SelectDisk(path) => self.select_or_scan_disk(path, ctx),
                UiAction::ScanDisk(path) => self.start_disk_scan(path, false, false, ctx),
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
                    if let Err(e) = self.persist_preferences() {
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
                UiAction::ToggleDuplicateDrive(path) => {
                    let key = disk_cache_key(&path);
                    if !self.data.dup_selected_roots.remove(&key) {
                        self.data.dup_selected_roots.insert(key);
                    }
                }
                UiAction::SelectAllDuplicateDrives => {
                    let roots = self.all_disk_roots();
                    for root in roots {
                        self.data.dup_selected_roots.insert(disk_cache_key(&root));
                    }
                }
                UiAction::StartDuplicateScan => self.start_duplicate_scan(ctx),
                UiAction::CancelDuplicateScan => {
                    self.dup_cancel.store(true, Ordering::Relaxed);
                    self.data.status = "Cancelando busca de duplicados…".into();
                }
                UiAction::ToggleSelectDuplicate(path) => {
                    if !self.data.selected_duplicate_files.remove(&path) {
                        self.data.selected_duplicate_files.insert(path);
                    }
                }
                UiAction::ToggleExpandDuplicateGroup(hash_prefix) => {
                    if !self.data.expanded_dup_groups.remove(&hash_prefix) {
                        self.data.expanded_dup_groups.insert(hash_prefix);
                    }
                }
                UiAction::SelectRedundantDuplicates => {
                    if let Some(report) = &self.data.disk_duplicates {
                        let needle = self.inputs.disk_dup_filter.trim().to_lowercase();
                        self.data.selected_duplicate_files.clear();
                        for group in &report.groups {
                            if !needle.is_empty()
                                && !group.files.iter().any(|(_, p)| {
                                    p.to_string_lossy().to_lowercase().contains(&needle)
                                })
                            {
                                continue;
                            }
                            for (_, path) in group.files.iter().skip(1) {
                                self.data.selected_duplicate_files.insert(path.clone());
                            }
                        }
                    }
                }
                UiAction::ClearDuplicateSelection => {
                    self.data.selected_duplicate_files.clear();
                }
                UiAction::JumpToDiskPath(path) => {
                    // Find which tree (active or cached) contains `path`; swap it in if cached.
                    let active_nid = self.data.disk_tree.as_ref().and_then(|t| t.find_path(&path));
                    let target_nid = if active_nid.is_some() {
                        active_nid
                    } else {
                        let cached_key = self
                            .data
                            .disk_cache
                            .iter()
                            .find_map(|(k, c)| c.tree.find_path(&path).map(|_| k.clone()));
                        if let Some(key) = cached_key
                            && let Some(cached) = self.data.disk_cache.remove(&key)
                        {
                            self.stash_active_disk();
                            let found = cached.tree.find_path(&path);
                            self.data.disk_tree = Some(cached.tree);
                            self.data.disk_place = cached.place;
                            found
                        } else {
                            None
                        }
                    };
                    if let Some(nid) = target_nid
                        && let Some(tree) = &self.data.disk_tree
                        && let Some(node) = tree.node(nid)
                    {
                        self.data.disk_scan_background = self.data.disk_scan_busy;
                        let target_folder = if node.is_dir() {
                            nid
                        } else {
                            node.parent().unwrap_or(0)
                        };
                        self.inputs.disk_view_mode = DiskViewMode::Map;
                        self.data.disk_place.open(target_folder);
                        self.data.disk_place.selected = Some(nid);
                        self.inputs.disk_filter.clear();
                        self.data.disk_rev += 1;
                    } else {
                        self.show_toast(
                            "O mapa dessa unidade não está mais em cache. Mapeie o disco para abrir no mapa.",
                            true,
                            None,
                        );
                    }
                }
                UiAction::UndoLastRegistryClean => {
                    if !self.data.registry_mutate_busy
                        && let Some(backup_json) = self.data.last_registry_backup.take()
                    {
                        self.restore_registry_backup(backup_json, ctx);
                    }
                }
                UiAction::ShowToast(msg, is_err) => self.show_toast(msg, is_err, None),
                UiAction::DismissToast => {
                    self.data.toast = None;
                    self.toast_undo_kind = None;
                }
            }
        }
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context, actions: &mut Vec<UiAction>) {
        if egui::Popup::is_any_open(ctx) {
            return;
        }
        let modal_open = self.data.modal_open();
        let keyboard_free = !modal_open && !ctx.wants_keyboard_input();

        ctx.input(|i| {
            if i.key_pressed(egui::Key::Escape) {
                if self.data.confirmation.is_some() {
                    actions.push(UiAction::DismissCleanupModal);
                } else if self.data.pending_registry_clean.is_some() {
                    actions.push(UiAction::DismissCleanRegistryModal);
                } else if self.data.pending_inventory_delete.is_some() {
                    actions.push(UiAction::CancelDeleteInventory);
                } else if self.data.show_settings_modal {
                    actions.push(UiAction::CloseSettingsModal);
                } else if self.data.show_registry_backups_modal {
                    actions.push(UiAction::CloseRegistryBackupsModal);
                } else if self.data.show_registry_ignored_modal {
                    actions.push(UiAction::CloseRegistryIgnoredModal);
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
            // Arrow Up/Down navigation across primary lists when no text field is focused.
            let step: isize = if keyboard_free {
                if i.key_pressed(egui::Key::ArrowDown) {
                    1
                } else if i.key_pressed(egui::Key::ArrowUp) {
                    -1
                } else {
                    0
                }
            } else {
                0
            };
            if step != 0 {
                let next_index = |cur: Option<usize>, len: usize| -> usize {
                    match cur {
                        Some(idx) => (idx as isize + step).clamp(0, (len - 1) as isize) as usize,
                        None if step > 0 => 0,
                        None => len - 1,
                    }
                };
                match self.data.tab {
                    Tab::Orphans if self.inputs.orphans_submode == OrphansSubmode::AutoScan => {
                        if let Some(report) = &self.data.orphan_report
                            && !self.caches.orphan_indices.is_empty()
                        {
                            let cur = self.data.selected_orphan.as_deref().and_then(|sel| {
                                self.caches.orphan_indices.iter().position(|&idx| {
                                    report.groups.get(idx).is_some_and(|g| g.key == sel)
                                })
                            });
                            let next = next_index(cur, self.caches.orphan_indices.len());
                            if let Some(g) = report.groups.get(self.caches.orphan_indices[next]) {
                                actions.push(UiAction::SelectOrphanGroup(g.key.clone()));
                            }
                        }
                    }
                    Tab::Uninstall
                        if !self.caches.app_indices.is_empty() && !self.data.verifying() =>
                    {
                        let cur = self.data.selected_program.as_ref().and_then(|sel| {
                            self.caches.app_indices.iter().position(|&idx| {
                                self.data
                                    .apps
                                    .get(idx)
                                    .is_some_and(|a| audit::same_program(a, sel))
                            })
                        });
                        let next = next_index(cur, self.caches.app_indices.len());
                        actions.push(UiAction::SelectProgram(self.caches.app_indices[next]));
                    }
                    Tab::Registry if self.inputs.registry_submode == RegistrySubmode::DeadRefs => {
                        match self.inputs.registry_group_mode {
                            RegistryGroupMode::ByOrigin
                                if !self.caches.reg_filtered_origin_indices.is_empty() =>
                            {
                                let cur =
                                    self.data.registry_selected_origin.as_deref().and_then(|sel| {
                                        self.caches.reg_filtered_origin_indices.iter().position(
                                            |&idx| {
                                                self.caches
                                                    .reg_origin_groups
                                                    .get(idx)
                                                    .is_some_and(|g| g.origin_key == sel)
                                            },
                                        )
                                    });
                                let next =
                                    next_index(cur, self.caches.reg_filtered_origin_indices.len());
                                if let Some(g) = self
                                    .caches
                                    .reg_origin_groups
                                    .get(self.caches.reg_filtered_origin_indices[next])
                                {
                                    actions.push(UiAction::SelectRegistryOrigin(
                                        g.origin_key.clone(),
                                    ));
                                }
                            }
                            RegistryGroupMode::ByCategory => {
                                let cur = RegistryCategory::ALL
                                    .iter()
                                    .position(|&c| c == self.data.registry_selected_category);
                                let next = next_index(cur, RegistryCategory::ALL.len());
                                actions.push(UiAction::SelectRegistryCategory(
                                    RegistryCategory::ALL[next],
                                ));
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
            if !modal_open && i.key_pressed(egui::Key::F5) && !self.data.scan_busy {
                match self.data.tab {
                    Tab::Orphans => match self.inputs.orphans_submode {
                        OrphansSubmode::AutoScan => actions.push(UiAction::StartOrphanScan),
                        OrphansSubmode::NameSearch
                            if audit::normalized(&self.inputs.name_query).len() >= 3 =>
                        {
                            actions.push(UiAction::StartNameSearch);
                        }
                        OrphansSubmode::NameSearch => {}
                    },
                    Tab::Uninstall => actions.push(UiAction::RefreshPrograms),
                    Tab::Registry => match self.inputs.registry_submode {
                        RegistrySubmode::DeadRefs
                            if !self.data.registry_scan_busy
                                && !self.data.registry_mutate_busy
                                && !self.data.cleanup_busy =>
                        {
                            actions.push(UiAction::StartRegistryScan);
                        }
                        RegistrySubmode::NameLookup
                            if !self.data.registry_lookup_busy
                                && self.inputs.registry_lookup_query.trim().chars().count()
                                    >= 3 =>
                        {
                            actions.push(UiAction::StartRegistryLookup);
                        }
                        _ => {}
                    },
                    Tab::DiskMap => match self.inputs.disk_view_mode {
                        DiskViewMode::Duplicates => {
                            if !self.data.disk_dup_busy && !self.data.cleanup_busy {
                                actions.push(UiAction::StartDuplicateScan);
                            }
                        }
                        DiskViewMode::Map => {
                            if !self.data.disk_scan_busy || self.data.disk_scan_background {
                                if let Some(root) =
                                    self.data.disk_tree.as_ref().map(|t| t.root_path.clone())
                                {
                                    actions.push(UiAction::ScanDisk(root));
                                } else {
                                    self.refresh_drives(ctx);
                                }
                            }
                        }
                    },
                    Tab::History => actions.push(UiAction::ReloadHistory),
                }
            }
        });
    }

    fn render_nav_rail(&self, ctx: &egui::Context, actions: &mut Vec<UiAction>) {
        let p = &self.palette;
        let orphan_count = self.data.orphan_report.as_ref().map(|r| r.groups.len());
        let registry_count = self.data.registry_report.as_ref().map(|r| r.items.len());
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

                let entries = [
                    (Tab::Orphans, Icon::Radar, "Sobras", orphan_count),
                    (Tab::Uninstall, Icon::Package, "Desinstalar", None),
                    (Tab::Registry, Icon::Registry, "Registro", registry_count),
                    (Tab::DiskMap, Icon::HardDrive, "Disco", None),
                    (Tab::History, Icon::History, "Histórico", history_count),
                ];
                // The selection is painted under the entries once their places are known, and
                // glides from the previous entry to the new one.
                let selection = ui.painter().add(egui::Shape::Noop);
                let first_top = ui.cursor().top();
                let mut active_rect = None;
                for (idx, (tab, icon, label, count)) in entries.into_iter().enumerate() {
                    if idx > 0 {
                        ui.add_space(2.0);
                    }
                    let active = self.data.tab == tab;
                    let response = nav_rail_item(ui, p, icon, label, count, active);
                    if active {
                        active_rect = Some(response.rect);
                    }
                    if response.clicked() {
                        actions.push(UiAction::SwitchTab(tab));
                    }
                }
                if let Some(rect) = active_rect {
                    let offset = motion::glide(
                        ctx,
                        egui::Id::new("nav-selection"),
                        rect.top() - first_top,
                        motion::MEDIUM,
                    );
                    let pill = rect.translate(Vec2::new(0.0, first_top + offset - rect.top()));
                    ui.painter().set(
                        selection,
                        egui::Shape::rect_filled(
                            pill,
                            egui::CornerRadius::same(8),
                            components::rail_selection(p),
                        ),
                    );
                }

                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    ui.spacing_mut().item_spacing.y = 6.0;

                    ui.horizontal(|ui| {
                        if icon_button(ui, p, Icon::Settings, "Configurações", true).clicked() {
                            actions.push(UiAction::OpenSettingsModal);
                        }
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
                    if busy
                        || (self.data.registry_scan_busy && !self.data.registry_silent)
                        || self.data.registry_mutate_busy
                        || self.data.registry_lookup_busy
                        || self.data.disk_dup_busy
                        || (self.data.disk_scan_busy && !self.data.disk_scan_background)
                    {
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

    /// The example screens are photographed without the real mouse over them.
    #[cfg(feature = "demo")]
    fn raw_input_hook(&mut self, _: &egui::Context, raw: &mut egui::RawInput) {
        if self.shot.is_some() {
            raw.events.retain(|e| {
                !matches!(
                    e,
                    egui::Event::PointerMoved(_)
                        | egui::Event::PointerButton { .. }
                        | egui::Event::MouseWheel { .. }
                        | egui::Event::MouseMoved(_)
                )
            });
            raw.events.push(egui::Event::PointerGone);
        }
    }

    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        self.process_events(ctx);
        #[cfg(feature = "demo")]
        self.shot_tick(ctx);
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
            .show(ctx, |ui| {
                // Switching sections swaps the content at once, as macOS sidebars do; only the
                // selection in the side bar moves.
                match self.data.tab {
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
                Tab::Registry => registry_view::render(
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
                }
            });

        // Clear one-shot focus request after views consumed it
        self.inputs.focus_search = false;

        modals::render_all(ctx, &self.data, &mut self.inputs, &self.palette, &mut actions);

        if !self.data.modal_open()
            && let Some(toast) = &self.data.toast
        {
            let (undo, dismiss) = toast_overlay(ctx, &self.palette, toast);
            if undo {
                let kind = self.toast_undo_kind;
                // Dismiss first: undoing shows its own confirmation toast.
                actions.push(UiAction::DismissToast);
                match kind {
                    Some(ToastUndoKind::RegistryBackup) => {
                        actions.push(UiAction::UndoLastRegistryClean);
                    }
                    _ => actions.push(UiAction::UndoLastIgnore),
                }
            } else if dismiss {
                actions.push(UiAction::DismissToast);
            }
        }

        // Apply deferred maximize once the window exists with its normal restore rect.
        if self.pending_maximize {
            let ready = ctx.input(|i| i.viewport().inner_rect.is_some());
            if ready {
                self.pending_maximize = false;
                ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(true));
            }
        } else {
            // Track window size/maximized state and persist sort-order changes cleanly.
            ctx.input(|i| {
                let vp = i.viewport();
                let minimized = vp.minimized.unwrap_or(false);
                if !minimized {
                    self.last_window_maximized = vp.maximized.unwrap_or(false);
                    if !self.last_window_maximized
                        && let Some(rect) = vp.inner_rect
                    {
                        let sz = rect.size();
                        if sz.x >= 920.0 && sz.y >= 620.0 {
                            self.last_window_size = Some([sz.x.round(), sz.y.round()]);
                        }
                    }
                }
            });
        }
        let cur_sorts = (self.inputs.orphan_sort, self.inputs.program_sort);
        if cur_sorts != self.last_saved_sorts {
            self.last_saved_sorts = cur_sorts;
            let _ = self.persist_preferences();
        }

        self.apply_actions(actions, ctx);

        // Notices programs, removals, maps and audits changed outside Rastro as soon as the user comes back.
        let came_back = ctx.input(|i| i.events.contains(&egui::Event::WindowFocused(true)));
        // The example screens never read the computer.
        #[cfg(feature = "demo")]
        let came_back = came_back && self.shot.is_none();
        if came_back {
            if self.data.tab == Tab::Uninstall {
                self.refresh_programs(ctx, false);
            }
            self.notice_removals_elsewhere(ctx);
            self.refresh_saved_map_timestamps(ctx);
            // Every saved analysis is decompressed to list them: only when the History screen is
            // open. Switching to it reloads anyway.
            if self.data.tab == Tab::History && !self.data.busy() {
                self.reload_history(ctx, false);
            }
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
                    self.refresh_programs(ctx, false);
                }
                ctx.request_repaint_after(Duration::from_millis(750));
            }
        }

        let show_disk_progress = self.data.disk_scan_busy
            && (!self.data.disk_scan_background || self.data.tab == Tab::DiskMap);
        self.disk_progress_visible
            .store(show_disk_progress, Ordering::Relaxed);
        if self.data.busy()
            || self.data.apps_loading
            || self.data.registry_scan_busy
            || self.data.registry_mutate_busy
            || self.data.registry_lookup_busy
            || self.data.disk_dup_busy
            || show_disk_progress
        {
            ctx.request_repaint_after(Duration::from_millis(120));
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        let _ = self.persist_preferences();
        self.map_saver.flush(Duration::from_secs(5));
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
        // Legacy preferencias.json without new fields keeps safe defaults.
        let legacy: Preferences = serde_json::from_str(r#"{"tema":"escuro"}"#).unwrap();
        assert!(legacy.mapear_discos_ao_abrir);
        assert!(!legacy.exclusao_permanente);
        // Backwards-compatible alias from earlier build.
        let alias: Preferences =
            serde_json::from_str(r#"{"permitir_exclusao_permanente":true}"#).unwrap();
        assert!(alias.exclusao_permanente);
    }

    #[test]
    fn permanent_delete_preference_defaults_off_and_roundtrips() {
        let dir = audit::test_dir().join(format!(
            "rastro-prefs-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!Preferences::load(&dir).exclusao_permanente);

        save_preferences(
            &dir,
            Some(ThemeMode::Dark),
            false,
            true,
            OrphanSort::SizeDesc,
            ProgramSort::NameAsc,
            Some([1280.0, 800.0]),
            false,
        )
        .unwrap();
        let loaded = Preferences::load(&dir);
        assert!(loaded.exclusao_permanente);
        assert!(!loaded.mapear_discos_ao_abrir);
        assert_eq!(loaded.theme(), ThemeMode::Dark);

        save_preferences(
            &dir,
            Some(ThemeMode::Light),
            true,
            false,
            OrphanSort::NameAsc,
            ProgramSort::SizeDesc,
            None,
            true,
        )
        .unwrap();
        let loaded = Preferences::load(&dir);
        assert!(!loaded.exclusao_permanente);
        assert!(loaded.mapear_discos_ao_abrir);
        assert_eq!(loaded.theme(), ThemeMode::Light);

        // `None` theme preserves follow-Windows behavior on exit.
        save_preferences(
            &dir,
            None,
            true,
            false,
            OrphanSort::SizeDesc,
            ProgramSort::NameAsc,
            Some([3440.0, 1440.0]),
            false,
        )
        .unwrap();
        let loaded = Preferences::load(&dir);
        assert!(loaded.tema.is_none());
        assert_eq!(
            valid_window_size(loaded.janela_largura, loaded.janela_altura),
            Some([3440.0, 1440.0])
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
