use crate::audit::{self, Program};
use crate::orphans::OrphanReport;
use crate::reg_helper::{self, ElevateError, HelperRequest, HelperResponse, HklmCleanTarget};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Instant,
};
use windows::Win32::Storage::FileSystem::GetDriveTypeW;
use windows_core::HSTRING;
use winreg::{RegKey, RegValue, enums::*};

const DRIVE_FIXED: u32 = 3;
const MAX_BACKUP_DEPTH: usize = 16;
const BACKUP_SCHEMA: u32 = 1;

static BACKUP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RegistryHive {
    Hkcu,
    Hklm,
}

impl RegistryHive {
    pub fn prefix(self) -> &'static str {
        match self {
            Self::Hkcu => "HKCU",
            Self::Hklm => "HKLM",
        }
    }

    pub fn full_name(self) -> &'static str {
        match self {
            Self::Hkcu => "HKEY_CURRENT_USER",
            Self::Hklm => "HKEY_LOCAL_MACHINE",
        }
    }

    pub fn can_clean(self) -> bool {
        matches!(self, Self::Hkcu)
    }

    fn root_key(self) -> RegKey {
        match self {
            Self::Hkcu => RegKey::predef(HKEY_CURRENT_USER),
            Self::Hklm => RegKey::predef(HKEY_LOCAL_MACHINE),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RegistryCategory {
    SecurityIfeo,
    Uninstall,
    ContextMenu,
    Startup,
    AppPathsShared,
    ComFileTypes,
    FirewallServices,
    PathCaches,
}

impl RegistryCategory {
    pub const ALL: &'static [Self] = &[
        Self::SecurityIfeo,
        Self::Uninstall,
        Self::ContextMenu,
        Self::Startup,
        Self::AppPathsShared,
        Self::ComFileTypes,
        Self::FirewallServices,
        Self::PathCaches,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::SecurityIfeo => "Alerta de segurança (IFEO)",
            Self::Uninstall => "Desinstaladores fantasmas",
            Self::ContextMenu => "Menu de contexto quebrado",
            Self::Startup => "Inicialização morta",
            Self::AppPathsShared => "App Paths e SharedDLLs",
            Self::ComFileTypes => "COM e tipos de arquivo",
            Self::FirewallServices => "Firewall e serviços",
            Self::PathCaches => "Caches de caminhos mortos",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::SecurityIfeo => {
                "Entradas de depuração (IFEO) que redirecionam ou bloqueiam a execução de programas."
            }
            Self::Uninstall => {
                "Programas listados no Painel de Controle cuja pasta e desinstalador já não existem."
            }
            Self::ContextMenu => {
                "Atalhos do clique direito do Windows Explorer apontando para programas ou DLLs ausentes."
            }
            Self::Startup => {
                "Entradas de inicialização (Run / RunOnce) que apontam para executáveis inexistentes."
            }
            Self::AppPathsShared => {
                "Atalhos de comando (App Paths) e contadores SharedDLLs cujo arquivo foi removido."
            }
            Self::ComFileTypes => {
                "Servidores COM (CLSID) e associações de aplicativos com caminho absoluto ausente."
            }
            Self::FirewallServices => {
                "Regras de Firewall e serviços Win32 de terceiros com executável ausente no disco."
            }
            Self::PathCaches => {
                "Entradas em MuiCache, AppCompatFlags e Compatibility Assistant para arquivos removidos."
            }
        }
    }

    pub fn is_security_alert(self) -> bool {
        matches!(self, Self::SecurityIfeo)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RegistryTargetKind {
    WholeKey,
    SingleValue(String),
}

#[derive(Clone, Debug)]
pub struct DeadRegistryItem {
    pub id: String,
    pub hive: RegistryHive,
    pub category: RegistryCategory,
    /// Full display path starting with `HKCU\...` or `HKLM\...`.
    pub path: String,
    /// Subkey path relative to the hive root (no `HKCU\` or `HKLM\` prefix).
    pub subkey: String,
    /// Empty for `WholeKey`; exact registry value name for `SingleValue`.
    pub value_name: String,
    pub target_kind: RegistryTargetKind,
    /// Missing file/folder path or IFEO debugger target that proved the entry is dead/suspicious.
    pub missing_target: String,
    /// Normalized key for "Por programa / origem" grouping and `Sobras <-> Registro` correlation.
    pub origin_key: String,
    /// Human-readable origin/program name.
    pub origin_name: String,
    /// Deterministic explanation shown to the user.
    pub reason: String,
    /// True only for verified non-protected HKCU entries that can be backed up and cleaned without Admin.
    pub safe_to_clean_hkcu: bool,
    /// True for verified non-protected HKLM dead-reference entries eligible for on-demand Admin cleanup.
    pub safe_to_clean_hklm: bool,
}

impl DeadRegistryItem {
    pub fn can_clean(&self) -> bool {
        self.safe_to_clean_hkcu || self.safe_to_clean_hklm
    }
}

#[derive(Clone, Debug)]
pub struct RegistryOriginGroup {
    pub origin_key: String,
    pub origin_name: String,
    pub item_indices: Vec<usize>,
    pub hkcu_cleanable_count: usize,
    pub hklm_cleanable_count: usize,
    pub hklm_readonly_count: usize,
    pub has_security_alert: bool,
}

impl RegistryOriginGroup {
    pub fn total_cleanable(&self) -> usize {
        self.hkcu_cleanable_count + self.hklm_cleanable_count
    }
}

#[derive(Clone, Debug)]
pub struct RegistryAuditReport {
    pub items: Vec<DeadRegistryItem>,
    pub skipped_removable: usize,
    pub skipped_excluded: usize,
    pub skipped_ignored: usize,
    pub elapsed_ms: u64,
}

impl RegistryAuditReport {
    pub fn hkcu_cleanable_count(&self) -> usize {
        self.items.iter().filter(|i| i.safe_to_clean_hkcu).count()
    }

    pub fn hklm_count(&self) -> usize {
        self.items
            .iter()
            .filter(|i| i.hive == RegistryHive::Hklm)
            .count()
    }

    pub fn hklm_cleanable_count(&self) -> usize {
        self.items.iter().filter(|i| i.safe_to_clean_hklm).count()
    }

    pub fn security_alert_count(&self) -> usize {
        self.items
            .iter()
            .filter(|i| i.category.is_security_alert())
            .count()
    }

    pub fn count_by_category(&self, cat: RegistryCategory) -> usize {
        self.items.iter().filter(|i| i.category == cat).count()
    }

    pub fn group_by_origin(&self) -> Vec<RegistryOriginGroup> {
        let mut map: BTreeMap<String, RegistryOriginGroup> = BTreeMap::new();
        for (idx, item) in self.items.iter().enumerate() {
            let entry = map
                .entry(item.origin_key.clone())
                .or_insert_with(|| RegistryOriginGroup {
                    origin_key: item.origin_key.clone(),
                    origin_name: item.origin_name.clone(),
                    item_indices: Vec::new(),
                    hkcu_cleanable_count: 0,
                    hklm_cleanable_count: 0,
                    hklm_readonly_count: 0,
                    has_security_alert: false,
                });
            // Prefer a prettier/mixed-case display name if available.
            if entry.origin_name.chars().all(|c| !c.is_uppercase())
                && item.origin_name.chars().any(char::is_uppercase)
            {
                entry.origin_name = item.origin_name.clone();
            }
            entry.item_indices.push(idx);
            if item.safe_to_clean_hkcu {
                entry.hkcu_cleanable_count += 1;
            } else if item.safe_to_clean_hklm {
                entry.hklm_cleanable_count += 1;
            } else if item.hive == RegistryHive::Hklm {
                entry.hklm_readonly_count += 1;
            }
            if item.category.is_security_alert() {
                entry.has_security_alert = true;
            }
        }
        let mut groups: Vec<RegistryOriginGroup> = map.into_values().collect();
        groups.sort_by(|a, b| {
            b.has_security_alert
                .cmp(&a.has_security_alert)
                .then_with(|| b.total_cleanable().cmp(&a.total_cleanable()))
                .then_with(|| b.item_indices.len().cmp(&a.item_indices.len()))
                .then_with(|| {
                    a.origin_name
                        .to_lowercase()
                        .cmp(&b.origin_name.to_lowercase())
                })
        });
        groups
    }

    pub fn retain_items(&mut self, keep: impl Fn(&DeadRegistryItem) -> bool) {
        self.items.retain(keep);
    }
}

#[derive(Clone, Debug, Default)]
pub struct RegistryOrphanCorrelation {
    /// Orphan group key -> count of correlated dead Registry items.
    pub orphan_to_reg_count: BTreeMap<String, usize>,
    /// Orphan group key -> primary Registry `origin_key` for direct jump.
    pub orphan_to_reg_origin: BTreeMap<String, String>,
    /// Registry `origin_key` -> `(orphan_group_key, folder_count, total_bytes)`.
    pub reg_origin_to_orphan: BTreeMap<String, (String, usize, u64)>,
}

/// Cross-links disk orphan groups with dead Registry entries by physical path containment
/// and normalized program/origin keys.
pub fn correlate_orphans_and_registry(
    orphans: &OrphanReport,
    reg: &RegistryAuditReport,
) -> RegistryOrphanCorrelation {
    let mut out = RegistryOrphanCorrelation::default();
    if orphans.groups.is_empty() || reg.items.is_empty() {
        return out;
    }

    let group_paths: Vec<(String, Vec<String>, usize, u64)> = orphans
        .groups
        .iter()
        .map(|g| {
            let paths = g
                .folders
                .iter()
                .map(|f| audit::clean_path_str(&f.path.to_string_lossy()))
                .collect();
            (g.key.clone(), paths, g.folders.len(), g.total_bytes)
        })
        .collect();

    let mut orphan_origin_votes: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();

    for item in &reg.items {
        let target_clean = audit::clean_path_str(&item.missing_target);
        let has_path = target_clean.len() > 3 && Path::new(&target_clean).is_absolute();
        let origin_usable = item.origin_key.len() >= 4
            && !audit::is_generic_registry_term(&item.origin_key)
            && item.origin_key != "arquivostemporarios"
            && item.origin_key != "outros";

        for (g_key, g_paths, folder_count, total_bytes) in &group_paths {
            let matched_by_key = origin_usable && item.origin_key == *g_key;
            let matched_by_path = has_path
                && g_paths.iter().any(|gp| {
                    audit::inside(&target_clean, gp)
                        || (audit::useful_direct(&target_clean) && audit::inside(gp, &target_clean))
                });

            if matched_by_key || matched_by_path {
                *out.orphan_to_reg_count.entry(g_key.clone()).or_insert(0) += 1;
                *orphan_origin_votes
                    .entry(g_key.clone())
                    .or_default()
                    .entry(item.origin_key.clone())
                    .or_insert(0) += 1;
                out.reg_origin_to_orphan
                    .entry(item.origin_key.clone())
                    .or_insert_with(|| (g_key.clone(), *folder_count, *total_bytes));
            }
        }
    }

    for (g_key, votes) in orphan_origin_votes {
        if let Some((best_origin, _)) = votes.into_iter().max_by_key(|(_, c)| *c) {
            out.orphan_to_reg_origin.insert(g_key, best_origin);
        }
    }

    out
}

// ---------------------------------------------------------------------------
// Backup, Safe HKCU Cleanup & 1-Click Native Rust Restore
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SavedValue {
    pub name: String,
    pub vtype: u32,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SavedKeyNode {
    pub hive: String,
    pub subkey: String,
    pub whole_key: bool,
    pub values: Vec<SavedValue>,
    /// The deletion of this key was not confirmed complete (it failed midway, or the elevated
    /// helper never answered). Restoring fills in only what is missing instead of skipping the
    /// key because it still exists.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub partial: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegistryBackup {
    pub schema: u32,
    pub created_at: u64,
    pub description: String,
    pub reg_file_name: String,
    pub items_requested: usize,
    #[serde(default)]
    pub restored_at: Option<u64>,
    /// Id of the elevated helper's admin-only copy of the HKLM part. HKLM is restored only from
    /// that copy; the `HKLM` nodes in this user-writable file are informative.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hklm_backup_id: Option<String>,
    pub nodes: Vec<SavedKeyNode>,
}

#[derive(Clone, Debug)]
pub struct RegistryBackupSummary {
    pub json_path: PathBuf,
    pub reg_path: PathBuf,
    pub created_at: u64,
    pub description: String,
    pub keys_count: usize,
    pub values_count: usize,
    pub restored_at: Option<u64>,
    pub has_hklm: bool,
}

#[derive(Clone, Debug)]
pub struct CleanRegistryResult {
    pub removed_ids: Vec<String>,
    pub failed: Vec<(String, String)>,
    pub backup_json: PathBuf,
    pub backup_reg: PathBuf,
    pub backed_up_values: usize,
    pub uac_cancelled_hklm: usize,
    /// HKLM items sent to the elevated helper whose outcome could not be confirmed (no answer).
    /// Their snapshots stay in the backup.
    pub hklm_unconfirmed: usize,
}

#[derive(Clone, Debug)]
pub struct RestoreSummary {
    pub keys_restored: usize,
    pub values_restored: usize,
    /// Keys and values not restored because they exist now (newer data is never overwritten).
    pub skipped: usize,
    pub backup_name: String,
    pub restored_hklm: bool,
}

/// Counts produced by [`apply_restore_nodes`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RestoreCounts {
    pub keys_restored: usize,
    pub values_restored: usize,
    pub skipped: usize,
}

/// Same nodes, marked as possibly half-deleted.
pub(crate) fn as_partial(nodes: &[SavedKeyNode]) -> Vec<SavedKeyNode> {
    nodes
        .iter()
        .cloned()
        .map(|mut node| {
            node.partial = true;
            node
        })
        .collect()
}

/// `...\CLSID\{GUID}` prefix of a subkey (any hive or view), if it lies under one.
fn clsid_root_of(subkey: &str) -> Option<String> {
    let segs: Vec<&str> = subkey.split('\\').filter(|s| !s.is_empty()).collect();
    let pos = segs
        .windows(2)
        .position(|w| w[0].eq_ignore_ascii_case("clsid") && w[1].starts_with('{'))?;
    Some(segs[..pos + 2].join("\\"))
}

fn is_same_or_under(lower_path: &str, lower_root: &str) -> bool {
    lower_path == lower_root
        || lower_path
            .strip_prefix(lower_root)
            .is_some_and(|rest| rest.starts_with('\\'))
}

/// Writes backup nodes under `root` without ever overwriting data that exists now:
/// - a whole key that exists (and was not left half-deleted) is skipped with its whole subtree,
///   because it holds newer data, e.g. from a reinstall;
/// - nothing is written under a `CLSID\{GUID}` that exists, so a registered COM class is never
///   extended or redirected;
/// - inside keys that are written, values that exist are skipped.
///
/// Existence is decided before the first write, so node order cannot change the result.
pub(crate) fn apply_restore_nodes(
    root: &RegKey,
    hive_label: &str,
    nodes: &[SavedKeyNode],
    view_flags: u32,
) -> Result<RestoreCounts, String> {
    let exists = |sub: &str| root.open_subkey_with_flags(sub, KEY_READ | view_flags).is_ok();
    let mut skipped_roots: Vec<String> = Vec::new();
    for node in nodes {
        let trimmed = node.subkey.trim().trim_matches('\\');
        if let Some(clsid_root) = clsid_root_of(trimmed)
            && exists(&clsid_root)
        {
            skipped_roots.push(clsid_root.to_ascii_lowercase());
        }
        if node.whole_key && !node.partial && exists(trimmed) {
            skipped_roots.push(trimmed.to_ascii_lowercase());
        }
    }

    let mut counts = RestoreCounts::default();
    for node in nodes {
        let trimmed = node.subkey.trim().trim_matches('\\');
        if trimmed.is_empty() {
            return Err(format!("Subchave {hive_label} vazia recusada na restauração."));
        }
        let lower = trimmed.to_ascii_lowercase();
        if skipped_roots.iter().any(|r| is_same_or_under(&lower, r)) {
            counts.skipped += if node.whole_key { 1 } else { node.values.len() };
            continue;
        }
        let (key, disposition) = root
            .create_subkey_with_flags(trimmed, KEY_READ | KEY_SET_VALUE | view_flags)
            .map_err(|e| format!("Falha ao recriar {hive_label}\\{trimmed}: {e}"))?;
        if disposition == REG_CREATED_NEW_KEY {
            counts.keys_restored += 1;
        }
        for val in &node.values {
            if key.get_raw_value(&val.name).is_ok() {
                counts.skipped += 1;
                continue;
            }
            let rv = RegValue {
                bytes: val.bytes.clone(),
                vtype: u32_to_reg_type(val.vtype),
            };
            key.set_raw_value(&val.name, &rv).map_err(|e| {
                format!(
                    "Falha ao restaurar valor \"{}\" em {hive_label}\\{trimmed}: {e}",
                    val.name
                )
            })?;
            counts.values_restored += 1;
        }
    }
    Ok(counts)
}

pub fn backups_dir(dados_dir: &Path) -> PathBuf {
    dados_dir.join("backups-registro")
}

pub fn load_ignored_registry(dados_dir: &Path) -> BTreeSet<String> {
    let path = dados_dir.join("registro-ignorados.json");
    fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<BTreeSet<String>>(&bytes).ok())
        .unwrap_or_default()
}

pub fn save_ignored_registry(dados_dir: &Path, ignored: &BTreeSet<String>) -> Result<(), String> {
    fs::create_dir_all(dados_dir).map_err(|e| e.to_string())?;
    let json = serde_json::to_vec_pretty(ignored).map_err(|e| e.to_string())?;
    audit::write_atomic(&dados_dir.join("registro-ignorados.json"), &json)
        .map_err(|e| e.to_string())
}

fn reg_type_to_u32(t: RegType) -> u32 {
    match t {
        RegType::REG_NONE => 0,
        RegType::REG_SZ => 1,
        RegType::REG_EXPAND_SZ => 2,
        RegType::REG_BINARY => 3,
        RegType::REG_DWORD => 4,
        RegType::REG_DWORD_BIG_ENDIAN => 5,
        RegType::REG_LINK => 6,
        RegType::REG_MULTI_SZ => 7,
        RegType::REG_RESOURCE_LIST => 8,
        RegType::REG_FULL_RESOURCE_DESCRIPTOR => 9,
        RegType::REG_RESOURCE_REQUIREMENTS_LIST => 10,
        RegType::REG_QWORD => 11,
    }
}

pub(crate) fn u32_to_reg_type(code: u32) -> RegType {
    match code {
        0 => RegType::REG_NONE,
        1 => RegType::REG_SZ,
        2 => RegType::REG_EXPAND_SZ,
        3 => RegType::REG_BINARY,
        4 => RegType::REG_DWORD,
        5 => RegType::REG_DWORD_BIG_ENDIAN,
        6 => RegType::REG_LINK,
        7 => RegType::REG_MULTI_SZ,
        8 => RegType::REG_RESOURCE_LIST,
        9 => RegType::REG_FULL_RESOURCE_DESCRIPTOR,
        10 => RegType::REG_RESOURCE_REQUIREMENTS_LIST,
        11 => RegType::REG_QWORD,
        _ => RegType::REG_BINARY,
    }
}

fn snapshot_key_recursive(
    root: &RegKey,
    hive_label: &str,
    subkey: &str,
    depth: usize,
    allow_access_denied_children: bool,
    out: &mut Vec<SavedKeyNode>,
) -> Result<(), String> {
    if depth > MAX_BACKUP_DEPTH {
        return Err(format!(
            "Profundidade excessiva ao salvar backup de {hive_label}\\{subkey} (>{MAX_BACKUP_DEPTH}). Operação cancelada para evitar perda de dados."
        ));
    }
    let flags = if hive_label.eq_ignore_ascii_case("HKLM") {
        KEY_READ | KEY_WOW64_64KEY
    } else {
        KEY_READ
    };
    let key = match root.open_subkey_with_flags(subkey, flags) {
        Ok(k) => k,
        Err(e) if allow_access_denied_children && depth > 0 && e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Ok(());
        }
        Err(e) => return Err(format!("Não foi possível ler {hive_label}\\{subkey}: {e}")),
    };

    let mut values = Vec::new();
    for res in key.enum_values() {
        let (name, val) =
            res.map_err(|e| format!("Erro ao ler valor em {hive_label}\\{subkey}: {e}"))?;
        values.push(SavedValue {
            name,
            vtype: reg_type_to_u32(val.vtype),
            bytes: val.bytes,
        });
    }

    out.push(SavedKeyNode {
        hive: hive_label.to_owned(),
        subkey: subkey.to_owned(),
        whole_key: true,
        values,
        partial: false,
    });

    for child_res in key.enum_keys() {
        let child =
            child_res.map_err(|e| format!("Erro ao enumerar {hive_label}\\{subkey}: {e}"))?;
        let child_subkey = format!("{subkey}\\{child}");
        snapshot_key_recursive(
            root,
            hive_label,
            &child_subkey,
            depth + 1,
            allow_access_denied_children,
            out,
        )?;
    }
    Ok(())
}

/// Captures a complete elevated HKLM snapshot right before deletion (including subkeys such as
/// `Services\*\Security` that standard users cannot read).
pub(crate) fn snapshot_hklm_target_elevated(
    subkey: &str,
    target_kind: &RegistryTargetKind,
) -> Result<Vec<SavedKeyNode>, String> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut nodes = Vec::new();
    match target_kind {
        RegistryTargetKind::WholeKey => {
            snapshot_key_recursive(&hklm, "HKLM", subkey, 0, false, &mut nodes)?;
        }
        RegistryTargetKind::SingleValue(val_name) => {
            let key = hklm
                .open_subkey_with_flags(subkey, KEY_READ | KEY_WOW64_64KEY)
                .map_err(|e| format!("Não foi possível ler HKLM\\{subkey}: {e}"))?;
            let val = key
                .get_raw_value(val_name)
                .map_err(|e| format!("Valor \"{val_name}\" não encontrado em HKLM\\{subkey}: {e}"))?;
            nodes.push(SavedKeyNode {
                hive: "HKLM".to_owned(),
                subkey: subkey.to_owned(),
                whole_key: false,
                values: vec![SavedValue {
                    name: val_name.clone(),
                    vtype: reg_type_to_u32(val.vtype),
                    bytes: val.bytes,
                }],
                partial: false,
            });
        }
    }
    Ok(nodes)
}

fn escape_reg_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str(r"\\"),
            '"' => out.push_str(r#"\""#),
            '\r' => out.push_str(r"\r"),
            '\n' => out.push_str(r"\n"),
            other => out.push(other),
        }
    }
    out
}

fn is_lossless_reg_sz_bytes(text: &str, bytes: &[u8]) -> bool {
    let mut expected: Vec<u8> = text
        .encode_utf16()
        .chain(std::iter::once(0u16))
        .flat_map(u16::to_le_bytes)
        .collect();
    if bytes == expected {
        return true;
    }
    // Some legacy keys omit trailing NUL.
    expected.truncate(expected.len().saturating_sub(2));
    bytes == expected
}

fn format_hex_bytes(prefix: &str, bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return prefix.to_owned();
    }
    let mut out = String::with_capacity(prefix.len() + bytes.len() * 3 + 16);
    out.push_str(prefix);
    let mut col = prefix.len();
    for (idx, b) in bytes.iter().enumerate() {
        if idx > 0 {
            out.push(',');
            col += 1;
            if col >= 76 {
                out.push_str("\\\r\n  ");
                col = 2;
            }
        }
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
        col += 2;
    }
    out
}

/// Formats a complete, valid Windows Registry Editor Version 5.00 `.reg` backup that can be
/// restored natively by Rastro OR double-clicked in Windows Explorer (`regedit`).
pub fn format_backup_reg(backup: &RegistryBackup) -> String {
    let has_hklm = backup.nodes.iter().any(|n| n.hive.eq_ignore_ascii_case("HKLM"));
    let scope_label = if has_hklm { "HKCU / HKLM" } else { "HKCU" };
    let mut out = String::new();
    out.push_str("Windows Registry Editor Version 5.00\r\n\r\n");
    out.push_str(&format!(
        "; Backup automatico do Registro ({scope_label}) criado pelo Rastro em {}\r\n",
        audit::format_date(backup.created_at)
    ));
    out.push_str(&format!("; Descricao: {}\r\n", backup.description));
    out.push_str("; Voce pode restaurar este backup com 1 clique no Rastro (aba Registro -> Backups) ou abrindo este arquivo no regedit.\r\n\r\n");

    for node in &backup.nodes {
        let hive_full = if node.hive.eq_ignore_ascii_case("HKCU") {
            "HKEY_CURRENT_USER"
        } else if node.hive.eq_ignore_ascii_case("HKLM") {
            "HKEY_LOCAL_MACHINE"
        } else {
            continue;
        };
        if node.partial {
            out.push_str(
                "; Atencao: a remocao desta chave nao foi confirmada por completo; parte dela pode ainda existir.\r\n",
            );
        }
        out.push_str(&format!("[{hive_full}\\{}]\r\n", node.subkey));
        for val in &node.values {
            let lhs = if val.name.is_empty() {
                "@".to_owned()
            } else {
                format!("\"{}\"", escape_reg_string(&val.name))
            };
            let rhs = match val.vtype {
                1 => {
                    // REG_SZ: emit quoted string ONLY when single-line UTF-16LE roundtrips losslessly.
                    let segs = audit::decode_reg_utf16_segments(&val.bytes, false);
                    let text = segs.first().map(String::as_str).unwrap_or("");
                    if !text.contains('\r')
                        && !text.contains('\n')
                        && is_lossless_reg_sz_bytes(text, &val.bytes)
                    {
                        format!("\"{}\"", escape_reg_string(text))
                    } else {
                        format_hex_bytes("hex(1):", &val.bytes)
                    }
                }
                4 if val.bytes.len() == 4 => {
                    let v = u32::from_le_bytes([
                        val.bytes[0],
                        val.bytes[1],
                        val.bytes[2],
                        val.bytes[3],
                    ]);
                    format!("dword:{v:08x}")
                }
                3 => format_hex_bytes("hex:", &val.bytes),
                code => format_hex_bytes(&format!("hex({code:x}):"), &val.bytes),
            };
            out.push_str(&format!("{lhs}={rhs}\r\n"));
        }
        out.push_str("\r\n");
    }
    out
}

/// Generates a safe commented `.reg` inspection report for dead references (especially HKLM read-only).
pub fn format_dead_items_reg_export(items: &[&DeadRegistryItem], title: &str) -> String {
    let one_line = |s: &str| {
        s.replace(
            |c: char| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'),
            " ",
        )
    };
    let mut out = String::new();
    out.push_str("Windows Registry Editor Version 5.00\r\n\r\n");
    out.push_str(&format!(
        "; Relatorio de referencias mortas no Registro gerado pelo Rastro — {}\r\n",
        one_line(title)
    ));
    out.push_str(&format!("; Gerado em: {}\r\n", audit::format_date(audit::now())));
    out.push_str(
        "; AVISO: linhas comentadas com ';' apenas para revisao no regedit (especialmente entradas HKLM).\r\n\r\n",
    );
    for item in items {
        let full = format!("{}\\{}", item.hive.full_name(), one_line(&item.subkey));
        out.push_str(&format!("; [{full}]\r\n"));
        let scope = if item.safe_to_clean_hkcu {
            "HKCU limpavel"
        } else if item.safe_to_clean_hklm {
            "HKLM limpavel (Admin)"
        } else {
            "Somente consulta"
        };
        if !item.value_name.is_empty() {
            out.push_str(&format!(
                ";   [{} | {}] Valor: \"{}\" — {}\r\n",
                item.category.label(),
                scope,
                one_line(&item.value_name),
                one_line(&item.reason)
            ));
        } else {
            out.push_str(&format!(
                ";   [{} | {}] {}\r\n",
                item.category.label(),
                scope,
                one_line(&item.reason)
            ));
        }
        if !item.missing_target.is_empty() {
            out.push_str(&format!(
                ";   Alvo ausente: {}\r\n",
                one_line(&item.missing_target)
            ));
        }
    }
    out
}

/// Strict subkey allowlist for on-demand elevated `HKLM` cleanup, enforced BOTH in the UI
/// before requesting UAC AND independently inside the elevated helper process.
/// Never allows IFEO security keys, `SECURITY`/`SAM`, kernel drivers, or protected OS paths.
pub(crate) fn is_allowed_hklm_clean_target(
    subkey: &str,
    value_name: &str,
    target_kind: &RegistryTargetKind,
    missing_target: &str,
) -> Result<(), String> {
    let trimmed = subkey.trim().trim_matches('\\');
    if trimmed.is_empty() {
        return Err("Subchave HKLM vazia recusada.".to_owned());
    }
    let full = format!("HKLM\\{trimmed}");
    if audit::is_protected_registry_path(&full)
        || is_excluded_registry_item(&full, value_name, missing_target)
    {
        return Err(format!("Item protegido recusado em HKLM: {full}"));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("image file execution options") {
        return Err(format!(
            "Entradas IFEO exigem revisão manual e nunca são removidas automaticamente: {full}"
        ));
    }

    let ok = match target_kind {
        RegistryTargetKind::SingleValue(val) => {
            if val.trim().is_empty() {
                return Err(format!("Nome de valor vazio recusado em {full}"));
            }
            matches!(
                lower.as_str(),
                r"software\microsoft\windows\currentversion\run"
                    | r"software\microsoft\windows\currentversion\runonce"
                    | r"software\wow6432node\microsoft\windows\currentversion\run"
                    | r"software\wow6432node\microsoft\windows\currentversion\runonce"
                    | r"software\microsoft\windows\currentversion\shareddlls"
                    | r"software\wow6432node\microsoft\windows\currentversion\shareddlls"
                    | r"system\currentcontrolset\services\sharedaccess\parameters\firewallpolicy\firewallrules"
                    | r"software\microsoft\windows nt\currentversion\appcompatflags\layers"
            )
        }
        RegistryTargetKind::WholeKey => {
            let direct_child_of = |prefix: &str| -> Option<&str> {
                let rest = lower.strip_prefix(prefix)?;
                (!rest.is_empty() && !rest.contains('\\')).then_some(rest)
            };
            if direct_child_of(r"software\microsoft\windows\currentversion\uninstall\").is_some()
                || direct_child_of(r"software\wow6432node\microsoft\windows\currentversion\uninstall\").is_some()
                || direct_child_of(r"software\microsoft\windows\currentversion\app paths\").is_some()
                || direct_child_of(r"software\classes\applications\").is_some()
                || direct_child_of(r"software\classes\*\shell\").is_some()
                || direct_child_of(r"software\classes\directory\shell\").is_some()
                || direct_child_of(r"software\classes\directory\background\shell\").is_some()
                || direct_child_of(r"software\classes\folder\shell\").is_some()
                || direct_child_of(r"software\classes\drive\shell\").is_some()
                || direct_child_of(r"software\classes\allfilesystemobjects\shell\").is_some()
                || direct_child_of(r"software\classes\*\shellex\contextmenuhandlers\").is_some()
                || direct_child_of(r"software\classes\directory\shellex\contextmenuhandlers\").is_some()
                || direct_child_of(r"software\classes\directory\background\shellex\contextmenuhandlers\").is_some()
                || direct_child_of(r"software\classes\folder\shellex\contextmenuhandlers\").is_some()
                || direct_child_of(r"software\classes\drive\shellex\contextmenuhandlers\").is_some()
                || direct_child_of(r"software\classes\allfilesystemobjects\shellex\contextmenuhandlers\").is_some()
            {
                true
            } else if let Some(clsid) = direct_child_of(r"software\classes\clsid\")
                .or_else(|| direct_child_of(r"software\classes\wow6432node\clsid\"))
            {
                clsid.starts_with('{') && clsid.ends_with('}') && clsid.len() >= 10
            } else if direct_child_of(r"system\currentcontrolset\services\").is_some() {
                // Re-verify live Service Type is user-mode Win32 only (NEVER kernel/fs drivers).
                let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
                match hklm.open_subkey_with_flags(trimmed, KEY_READ | KEY_WOW64_64KEY) {
                    Ok(svc) => {
                        let svc_type: u32 = svc.get_value("Type").unwrap_or(0);
                        matches!(svc_type, 0x10 | 0x20 | 0x110 | 0x120)
                    }
                    Err(_) => false,
                }
            } else {
                false
            }
        }
    };

    if !ok {
        return Err(format!(
            "Chave HKLM fora da lista estrita de limpeza segura: {full}"
        ));
    }
    Ok(())
}

/// Strict subkey allowlist for elevated `HKLM` backup restoration (`C1` LPE defense).
/// Allows ONLY the exact cleanable HKLM subtrees and explicitly blocks `ControlSet00*`,
/// `IFEO`, `Policies`, `Winlogon`, `Lsa`, `SAM`, `SECURITY`, and arbitrary HKLM paths.
pub(crate) fn is_allowed_hklm_restore_node(node: &SavedKeyNode) -> Result<(), String> {
    let trimmed = node.subkey.trim().trim_matches('\\');
    if trimmed.is_empty() {
        return Err("Subchave HKLM vazia recusada na restauração.".to_owned());
    }
    let full = format!("HKLM\\{trimmed}");
    if audit::is_protected_registry_path(&full) || is_excluded_registry_item(&full, "", "") {
        return Err(format!("Subchave protegida recusada na restauração: {full}"));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("image file execution options")
        || lower.starts_with(r"system\controlset")
        || lower.contains(r"\policies\")
        || lower.contains(r"\winlogon")
        || lower.contains(r"\control\lsa")
    {
        return Err(format!("Subchave sensível recusada na restauração: {full}"));
    }
    if node.values.iter().any(|v| v.vtype == 6) {
        return Err(format!(
            "Valor REG_LINK recusado na restauração de {full}."
        ));
    }
    // Same rule as cleanup: only user-mode Win32 services, never a kernel or file system driver.
    if let Some(svc) = lower.strip_prefix(r"system\currentcontrolset\services\")
        && !svc.is_empty()
        && !svc.contains('\\')
        && let Some(svc_type) = node.values.iter().find(|v| v.name.eq_ignore_ascii_case("Type"))
    {
        let user_mode = svc_type.vtype == 4
            && svc_type.bytes.len() == 4
            && matches!(
                u32::from_le_bytes([
                    svc_type.bytes[0],
                    svc_type.bytes[1],
                    svc_type.bytes[2],
                    svc_type.bytes[3],
                ]),
                0x10 | 0x20 | 0x110 | 0x120
            );
        if !user_mode {
            return Err(format!(
                "Somente serviços comuns podem ser restaurados; drivers são recusados: {full}"
            ));
        }
    }

    let in_value_container = matches!(
        lower.as_str(),
        r"software\microsoft\windows\currentversion\run"
            | r"software\microsoft\windows\currentversion\runonce"
            | r"software\wow6432node\microsoft\windows\currentversion\run"
            | r"software\wow6432node\microsoft\windows\currentversion\runonce"
            | r"software\microsoft\windows\currentversion\shareddlls"
            | r"software\wow6432node\microsoft\windows\currentversion\shareddlls"
            | r"system\currentcontrolset\services\sharedaccess\parameters\firewallpolicy\firewallrules"
            | r"software\microsoft\windows nt\currentversion\appcompatflags\layers"
    );
    if !node.whole_key {
        if in_value_container {
            return Ok(());
        }
        return Err(format!(
            "Chave de valor HKLM fora da lista estrita de restauração: {full}"
        ));
    }

    let under_child = |prefix: &str| -> Option<&str> {
        let rest = lower.strip_prefix(prefix)?;
        let first = rest.split('\\').next().unwrap_or("");
        (!first.is_empty()).then_some(first)
    };
    let ok = under_child(r"software\microsoft\windows\currentversion\uninstall\").is_some()
        || under_child(r"software\wow6432node\microsoft\windows\currentversion\uninstall\").is_some()
        || under_child(r"software\microsoft\windows\currentversion\app paths\").is_some()
        || under_child(r"software\classes\applications\").is_some()
        || under_child(r"software\classes\*\shell\").is_some()
        || under_child(r"software\classes\directory\shell\").is_some()
        || under_child(r"software\classes\directory\background\shell\").is_some()
        || under_child(r"software\classes\folder\shell\").is_some()
        || under_child(r"software\classes\drive\shell\").is_some()
        || under_child(r"software\classes\allfilesystemobjects\shell\").is_some()
        || under_child(r"software\classes\*\shellex\contextmenuhandlers\").is_some()
        || under_child(r"software\classes\directory\shellex\contextmenuhandlers\").is_some()
        || under_child(r"software\classes\directory\background\shellex\contextmenuhandlers\").is_some()
        || under_child(r"software\classes\folder\shellex\contextmenuhandlers\").is_some()
        || under_child(r"software\classes\drive\shellex\contextmenuhandlers\").is_some()
        || under_child(r"software\classes\allfilesystemobjects\shellex\contextmenuhandlers\").is_some()
        || under_child(r"software\classes\clsid\")
            .or_else(|| under_child(r"software\classes\wow6432node\clsid\"))
            .is_some_and(|c| c.starts_with('{') && c.ends_with('}') && c.len() >= 10)
        || under_child(r"system\currentcontrolset\services\").is_some_and(|svc| {
            !matches!(
                svc,
                "sharedaccess"
                    | "mpssvc"
                    | "windefend"
                    | "wuauserv"
                    | "trustedinstaller"
                    | "bits"
                    | "cryptsvc"
                    | "rpcss"
                    | "samss"
                    | "eventlog"
                    | "bthserv"
            )
        });

    if !ok {
        return Err(format!(
            "Subchave HKLM fora da lista estrita de restauração segura: {full}"
        ));
    }
    Ok(())
}

/// Independent live Registry + on-disk re-verification executed inside the elevated helper before
/// mutating `HKLM`: opens `HKLM\<subkey>` live, re-reads its current value(s), and confirms the
/// live target is STILL absent on a connected fixed drive (prevents TOCTOU deletion of updated
/// or reinstalled apps and prevents arbitrary allowlist deletion via forged `missing_target`).
pub(crate) fn reverify_hklm_live_target(
    subkey: &str,
    target_kind: &RegistryTargetKind,
    expected_missing: &str,
) -> Result<(), String> {
    let trimmed = subkey.trim().trim_matches('\\');
    let lower = trimmed.to_ascii_lowercase();
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let key = hklm
        .open_subkey_with_flags(trimmed, KEY_READ | KEY_WOW64_64KEY)
        .map_err(|e| format!("Não foi possível reabrir HKLM\\{trimmed}: {e}"))?;
    let drives = DriveStatusCache::detect();
    let wow64_32 = lower.contains("wow6432node");

    let verify_missing_path = |raw_path: &str, allow_exe: bool| -> Result<(), String> {
        let cleaned = audit::clean_path_str(raw_path);
        if cleaned.is_empty() {
            return Err(format!("Caminho alvo vazio em HKLM\\{trimmed}."));
        }
        match check_path_missing_ex(&drives, &cleaned, wow64_32, allow_exe) {
            MissingCheck::MissingOnFixed(_) => Ok(()),
            MissingCheck::Exists => Err(format!(
                "O arquivo \"{cleaned}\" agora existe no disco — remoção em HKLM\\{trimmed} cancelada."
            )),
            MissingCheck::RemovableOrDisconnected => Err(format!(
                "A unidade de \"{cleaned}\" é removível ou está desconectada — HKLM\\{trimmed} preservado."
            )),
            MissingCheck::NotLocalOrSkipped => Err(format!(
                "Caminho \"{cleaned}\" protegido ou não-local — HKLM\\{trimmed} preservado."
            )),
        }
    };

    match target_kind {
        RegistryTargetKind::SingleValue(val_name) => {
            if lower
                == r"system\currentcontrolset\services\sharedaccess\parameters\firewallpolicy\firewallrules"
            {
                let raw: String = key.get_value(val_name).map_err(|e| {
                    format!("Regra de Firewall \"{val_name}\" não existe mais: {e}")
                })?;
                let app_raw = parse_firewall_rule_field(&raw, "App")
                    .ok_or_else(|| format!("Regra \"{val_name}\" não possui campo App=."))?;
                let target = extract_raw_file_path(app_raw, false)
                    .ok_or_else(|| format!("Caminho inválido na regra \"{val_name}\"."))?;
                verify_missing_path(&target, false)?;
            } else if lower.ends_with(r"\shareddlls") || lower.ends_with(r"\appcompatflags\layers") {
                key.get_raw_value(val_name)
                    .map_err(|e| format!("Valor \"{val_name}\" não existe mais em HKLM\\{trimmed}: {e}"))?;
                let target = extract_raw_file_path(val_name, wow64_32)
                    .ok_or_else(|| format!("Caminho inválido em \"{val_name}\"."))?;
                verify_missing_path(&target, false)?;
            } else {
                // Run / RunOnce
                let raw = key
                    .get_raw_value(val_name)
                    .map_err(|e| format!("Valor \"{val_name}\" não existe mais em HKLM\\{trimmed}: {e}"))?;
                let segs = audit::decode_reg_utf16_segments(&raw.bytes, false);
                let cmd = segs
                    .first()
                    .ok_or_else(|| format!("Valor \"{val_name}\" vazio em HKLM\\{trimmed}."))?;
                let target = extract_target_path_with_view(cmd, wow64_32)
                    .ok_or_else(|| format!("Caminho não resolvido em \"{val_name}\"."))?;
                verify_missing_path(&target, true)?;
            }
        }
        RegistryTargetKind::WholeKey => {
            if lower.contains(r"\currentversion\uninstall\") {
                let key_name = trimmed.rsplit('\\').next().unwrap_or("");
                let location_raw: String = key.get_value("InstallLocation").unwrap_or_default();
                let uninst_raw: String = key.get_value("UninstallString").unwrap_or_default();
                let quiet_raw: String = key.get_value("QuietUninstallString").unwrap_or_default();
                let icon_raw: String = key.get_value("DisplayIcon").unwrap_or_default();
                let location = expand_env_with_view(location_raw.trim().trim_matches('"'), wow64_32);
                let eff_raw = if uninst_raw.trim().is_empty() {
                    quiet_raw.as_str()
                } else {
                    uninst_raw.as_str()
                };
                let effective = expand_env_with_view(eff_raw, wow64_32);
                let display_icon = expand_env_with_view(&icon_raw, wow64_32);
                let steam_manifests = audit::installed_steam_app_ids();
                let has_steam_libs = !audit::steam_library_roots().is_empty();
                if audit::display_icon_target_exists(&display_icon)
                    || !audit::is_stale_uninstall_entry(
                        key_name,
                        &location,
                        &effective,
                        &steam_manifests,
                        has_steam_libs,
                    )
                {
                    return Err(format!(
                        "A entrada HKLM\\{trimmed} não é mais considerada fantasma — remoção cancelada."
                    ));
                }
                let loc_clean = audit::clean_path_str(&location);
                if !loc_clean.is_empty() {
                    verify_missing_path(&loc_clean, false)?;
                } else if audit::steam_app_id(key_name).is_some() {
                    if audit::has_offline_steam_library() {
                        return Err(
                            "Uma biblioteca Steam está desconectada — cadastro Steam preservado."
                                .to_owned(),
                        );
                    }
                } else {
                    return Err(format!(
                        "Não foi possível confirmar ausência em disco para HKLM\\{trimmed}."
                    ));
                }
            } else if lower.contains(r"\app paths\") {
                let raw: String = key
                    .get_value("")
                    .map_err(|e| format!("App Paths sem valor padrão em HKLM\\{trimmed}: {e}"))?;
                let target = extract_target_path_with_view(&raw, wow64_32)
                    .ok_or_else(|| format!("Caminho inválido em HKLM\\{trimmed}."))?;
                verify_missing_path(&target, true)?;
            } else if lower.starts_with(r"system\currentcontrolset\services\") {
                let svc_type: u32 = key.get_value("Type").unwrap_or(0);
                if !matches!(svc_type, 0x10 | 0x20 | 0x110 | 0x120) {
                    return Err(format!(
                        "Serviço HKLM\\{trimmed} não é Win32 em modo usuário — recusado."
                    ));
                }
                let raw: String = key
                    .get_value("ImagePath")
                    .map_err(|e| format!("Serviço sem ImagePath em HKLM\\{trimmed}: {e}"))?;
                let target = extract_target_path_with_view(&raw, false)
                    .ok_or_else(|| format!("ImagePath inválido em HKLM\\{trimmed}."))?;
                verify_missing_path(&target, true)?;
            } else if lower.contains(r"\clsid\") {
                if clsid_has_protected_metadata(&key) {
                    return Err(format!(
                        "CLSID HKLM\\{trimmed} possui metadados COM/MSI/.NET protegidos."
                    ));
                }
                let mut any_missing = false;
                for server_sub in ["InprocServer32", "LocalServer32"] {
                    let Ok(srv) = key.open_subkey_with_flags(server_sub, KEY_READ | KEY_WOW64_64KEY)
                    else {
                        continue;
                    };
                    if clsid_server_is_managed_or_advertised(&srv, server_sub) {
                        return Err(format!(
                            "CLSID HKLM\\{trimmed} é gerenciado (.NET/MSI) — preservado."
                        ));
                    }
                    let Ok(raw_srv) = srv.get_value::<String, _>("") else {
                        continue;
                    };
                    let Some(target) = extract_target_path_with_view(&raw_srv, wow64_32) else {
                        return Err(format!(
                            "Servidor COM em HKLM\\{trimmed}\\{server_sub} não pôde ser comprovado ausente."
                        ));
                    };
                    verify_missing_path(&target, true)?;
                    any_missing = true;
                }
                if !any_missing {
                    return Err(format!(
                        "Nenhum servidor COM ausente confirmado ao vivo em HKLM\\{trimmed}."
                    ));
                }
            } else if lower.contains(r"\shellex\contextmenuhandlers\") {
                let leaf = trimmed.rsplit('\\').next().unwrap_or("");
                let def: String = key.get_value("").unwrap_or_default();
                let clsid = if def.trim().starts_with('{') {
                    def.trim().to_owned()
                } else if leaf.starts_with('{') && leaf.ends_with('}') {
                    leaf.to_owned()
                } else {
                    return Err(format!("Handler sem CLSID em HKLM\\{trimmed}."));
                };
                let servers = resolve_clsid_servers_for_hive(RegistryHive::Hklm, &clsid);
                if servers.is_empty() {
                    return Err(format!("CLSID {clsid} não resolvido ao vivo para HKLM\\{trimmed}."));
                }
                for (raw_srv, is_32) in servers {
                    let target = extract_target_path_with_view(&raw_srv, is_32)
                        .ok_or_else(|| format!("Servidor COM não resolvido para {clsid}."))?;
                    let cleaned = audit::clean_path_str(&target);
                    match check_path_missing_ex(&drives, &cleaned, is_32, true) {
                        MissingCheck::MissingOnFixed(_) => {}
                        _ => {
                            return Err(format!(
                                "Extensão {clsid} possui servidor ativo ou protegido — HKLM\\{trimmed} preservado."
                            ));
                        }
                    }
                }
            } else if lower.contains(r"\classes\applications\") {
                if key.get_value::<String, _>("IsHostApp").is_ok()
                    || key.get_value::<String, _>("AppUserModelID").is_ok()
                {
                    return Err(format!("Aplicativo de sistema/host em HKLM\\{trimmed} — preservado."));
                }
                let shell_key = key
                    .open_subkey_with_flags("shell", KEY_READ | KEY_WOW64_64KEY)
                    .map_err(|e| format!("Subchave shell ausente em HKLM\\{trimmed}: {e}"))?;
                let mut any_missing = false;
                for verb in shell_key.enum_keys().flatten() {
                    let Ok(verb_key) = shell_key.open_subkey_with_flags(&verb, KEY_READ | KEY_WOW64_64KEY) else {
                        continue;
                    };
                    if verb_key.get_value::<String, _>("ExplorerCommandHandler").is_ok() {
                        return Err(format!("Verbo COM em HKLM\\{trimmed}\\shell\\{verb} — preservado."));
                    }
                    let Ok(cmd_key) = verb_key.open_subkey_with_flags("command", KEY_READ | KEY_WOW64_64KEY) else {
                        continue;
                    };
                    if cmd_key.get_value::<String, _>("DelegateExecute").is_ok() {
                        return Err(format!("Verbo com DelegateExecute em HKLM\\{trimmed}\\shell\\{verb} — preservado."));
                    }
                    let Ok(cmd) = cmd_key.get_value::<String, _>("") else {
                        continue;
                    };
                    if cmd.trim().is_empty() {
                        continue;
                    }
                    let target = extract_target_path_with_view(&cmd, wow64_32)
                        .ok_or_else(|| format!("Caminho de comando inválido em HKLM\\{trimmed}\\shell\\{verb}."))?;
                    verify_missing_path(&target, true)?;
                    any_missing = true;
                }
                if !any_missing {
                    return Err(format!("Nenhum comando ausente confirmado em HKLM\\{trimmed}."));
                }
            } else if lower.contains(r"\shell\") {
                if key.get_value::<String, _>("ExplorerCommandHandler").is_ok() {
                    return Err(format!(
                        "Verbo com ExplorerCommandHandler em HKLM\\{trimmed} — preservado."
                    ));
                }
                let cmd_key = key
                    .open_subkey_with_flags("command", KEY_READ | KEY_WOW64_64KEY)
                    .map_err(|e| format!("Comando ausente em HKLM\\{trimmed}: {e}"))?;
                if cmd_key.get_value::<String, _>("DelegateExecute").is_ok() {
                    return Err(format!(
                        "Verbo com DelegateExecute em HKLM\\{trimmed} — preservado."
                    ));
                }
                let cmd: String = cmd_key
                    .get_value("")
                    .map_err(|e| format!("Valor padrão de comando ausente em HKLM\\{trimmed}: {e}"))?;
                let target = extract_target_path_with_view(&cmd, wow64_32)
                    .ok_or_else(|| format!("Caminho de comando inválido em HKLM\\{trimmed}."))?;
                verify_missing_path(&target, true)?;
            } else {
                verify_missing_path(expected_missing, false)?;
            }
        }
    }
    Ok(())
}

/// Validates that a key/value is strictly allowed for non-admin HKCU cleanup.
fn validate_cleanable_hkcu(item: &DeadRegistryItem) -> Result<(), String> {
    if item.hive != RegistryHive::Hkcu || !item.safe_to_clean_hkcu {
        return Err(format!(
            "Item não permitido para limpeza automática (somente HKCU verificado): {}",
            item.path
        ));
    }
    if item.category.is_security_alert() {
        return Err(format!(
            "Alertas de segurança exigem revisão manual: {}",
            item.path
        ));
    }
    if item.subkey.trim().is_empty() {
        return Err("Subchave HKCU vazia recusada.".to_owned());
    }
    if is_excluded_registry_item(&item.path, &item.value_name, &item.missing_target) {
        return Err(format!(
            "Item protegido pelo guardião de segurança do Rastro: {}",
            item.path
        ));
    }
    // Never allow deleting top-level HKCU container keys as WholeKey.
    if matches!(item.target_kind, RegistryTargetKind::WholeKey) {
        let depth = item.subkey.split('\\').filter(|s| !s.is_empty()).count();
        if depth < 3 {
            return Err(format!(
                "Chave HKCU muito ampla recusada para exclusão inteira: {}",
                item.path
            ));
        }
    }
    Ok(())
}

/// Backs up ALL selected HKCU entries atomically (`.json` + `.reg` UTF-16LE) BEFORE removing a
/// single value or key. Strictly rejects `HKLM` (used by HKCU-only callers and safety tests).
#[cfg(test)]
pub fn clean_hkcu_items(
    items: &[DeadRegistryItem],
    dados_dir: &Path,
) -> Result<CleanRegistryResult, String> {
    if items.is_empty() {
        return Err("Nenhum item HKCU selecionado para limpeza.".to_owned());
    }
    for item in items {
        validate_cleanable_hkcu(item)?;
    }
    clean_registry_items(items, dados_dir)
}

/// What the HKLM part of a cleanup changed, folded from the elevated helper's answer.
#[derive(Debug, Default)]
struct HklmFold {
    removed_ids: Vec<String>,
    /// Snapshots that must stay in the backup: removed keys, plus keys that may be half-deleted
    /// or whose fate is unknown (marked partial).
    kept_nodes: Vec<SavedKeyNode>,
    /// Items kept in the backup although their removal was not confirmed.
    partial_items: usize,
    failed: Vec<(String, String)>,
    uac_cancelled: usize,
    /// Items sent to the helper with no answer back: nothing about them can be assumed.
    unconfirmed: usize,
    /// Set when the helper provably changed nothing (UAC declined, failure before the request
    /// was sent, refusal before any change); holds the reason.
    untouched: Option<String>,
}

fn fold_hklm_answer(
    answer: Result<HelperResponse, ElevateError>,
    sent: &[(&DeadRegistryItem, Vec<SavedKeyNode>)],
) -> HklmFold {
    let mut fold = HklmFold::default();
    let unknown_reason = match answer {
        Ok(HelperResponse::CleanResult {
            removed_ids,
            removed_nodes,
            partial_nodes,
            failed,
        }) => {
            fold.partial_items = sent
                .iter()
                .filter(|(item, _)| {
                    partial_nodes
                        .iter()
                        .any(|n| n.subkey.eq_ignore_ascii_case(&item.subkey))
                })
                .count();
            fold.removed_ids = removed_ids;
            fold.kept_nodes = removed_nodes;
            fold.kept_nodes.extend(partial_nodes);
            fold.failed = failed;
            return fold;
        }
        Ok(HelperResponse::Error(msg)) | Err(ElevateError::Failed(msg)) => {
            fold.untouched = Some(msg);
            return fold;
        }
        Err(ElevateError::Cancelled) => {
            fold.uac_cancelled = sent.len();
            fold.untouched = Some(
                "Elevação cancelada pelo usuário. Nenhuma alteração foi feita no Registro."
                    .to_owned(),
            );
            return fold;
        }
        Ok(_) => "Resposta inesperada do processo auxiliar elevado.".to_owned(),
        Err(ElevateError::OutcomeUnknown(msg)) => msg,
    };
    // The request reached the helper and no usable answer came back: every HKLM snapshot stays
    // in the backup, marked partial, so an undo restores whatever was actually deleted.
    fold.unconfirmed = sent.len();
    fold.partial_items = sent.len();
    for (_, nodes) in sent {
        fold.kept_nodes.extend(as_partial(nodes));
    }
    fold.failed.push((
        "HKLM (Admin)".to_owned(),
        format!(
            "Não foi possível confirmar a limpeza das chaves do sistema: {unknown_reason} O backup foi mantido para que você possa desfazer."
        ),
    ));
    fold
}

/// Backs up ALL selected items (`HKCU` and/or safe `HKLM`) atomically BEFORE any mutation.
/// Cleans `HKCU` directly in-process (zero UAC), and when `HKLM` items are included, launches
/// the on-demand SOTA elevated helper (`ShellExecuteExW("runas")` + in-memory Named Pipe IPC).
pub fn clean_registry_items(
    items: &[DeadRegistryItem],
    dados_dir: &Path,
) -> Result<CleanRegistryResult, String> {
    if items.is_empty() {
        return Err("Nenhum item selecionado para limpeza.".to_owned());
    }

    for item in items {
        match item.hive {
            RegistryHive::Hkcu => validate_cleanable_hkcu(item)?,
            RegistryHive::Hklm => {
                if !item.safe_to_clean_hklm || item.category.is_security_alert() {
                    return Err(format!(
                        "Item HKLM não permitido para limpeza automática: {}",
                        item.path
                    ));
                }
                is_allowed_hklm_clean_target(
                    &item.subkey,
                    &item.value_name,
                    &item.target_kind,
                    &item.missing_target,
                )?;
            }
        }
    }

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut pre_nodes: Vec<SavedKeyNode> = Vec::new();
    let mut existing_hkcu: Vec<(&DeadRegistryItem, Vec<SavedKeyNode>)> = Vec::new();
    let mut existing_hklm: Vec<(&DeadRegistryItem, Vec<SavedKeyNode>)> = Vec::new();

    // Phase 1: Snapshot every existing item BEFORE mutating anything.
    // HKCU is snapshotted completely here; HKLM is snapshotted best-effort here (skipping
    // Admin-only child subkeys like `Services\*\Security`) and re-snapshotted completely inside
    // the elevated helper right before each HKLM deletion.
    for item in items {
        let (root, hive_label, allow_denied_children) = match item.hive {
            RegistryHive::Hkcu => (&hkcu, "HKCU", false),
            RegistryHive::Hklm => (&hklm, "HKLM", true),
        };
        let open_flags = if item.hive == RegistryHive::Hklm {
            KEY_READ | KEY_WOW64_64KEY
        } else {
            KEY_READ
        };
        let mut item_nodes = Vec::new();
        let existed = match &item.target_kind {
            RegistryTargetKind::WholeKey => {
                if root.open_subkey_with_flags(&item.subkey, open_flags).is_err() {
                    false
                } else {
                    snapshot_key_recursive(
                        root,
                        hive_label,
                        &item.subkey,
                        0,
                        allow_denied_children,
                        &mut item_nodes,
                    )?;
                    true
                }
            }
            RegistryTargetKind::SingleValue(val_name) => {
                if let Ok(key) = root.open_subkey_with_flags(&item.subkey, open_flags)
                    && let Ok(val) = key.get_raw_value(val_name)
                {
                    item_nodes.push(SavedKeyNode {
                        hive: hive_label.to_owned(),
                        subkey: item.subkey.clone(),
                        whole_key: false,
                        values: vec![SavedValue {
                            name: val_name.clone(),
                            vtype: reg_type_to_u32(val.vtype),
                            bytes: val.bytes,
                        }],
                        partial: false,
                    });
                    true
                } else {
                    false
                }
            }
        };
        if existed {
            pre_nodes.extend(item_nodes.iter().cloned());
            match item.hive {
                RegistryHive::Hkcu => existing_hkcu.push((item, item_nodes)),
                RegistryHive::Hklm => existing_hklm.push((item, item_nodes)),
            }
        }
    }

    let total_existing = existing_hkcu.len() + existing_hklm.len();
    if total_existing == 0 {
        return Err(
            "Os itens selecionados já não existem no Registro (nada foi alterado).".to_owned(),
        );
    }

    // The elevated helper keeps its own admin-only copy of every HKLM snapshot under this id;
    // it is recorded in the backup before the helper runs, so an undo works even if the helper
    // never answers.
    let hklm_backup_id = if existing_hklm.is_empty() {
        None
    } else {
        Some(reg_helper::new_hklm_backup_id()?)
    };

    // Phase 2: Write atomic pre-mutation backup (.json + .reg UTF-16LE) BEFORE touching the Registry or requesting UAC.
    let dir = backups_dir(dados_dir);
    fs::create_dir_all(&dir)
        .map_err(|e| format!("Não foi possível criar a pasta de backups do Registro: {e}"))?;

    let ts = audit::now();
    let seq = BACKUP_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = format!("backup-registro-{ts}-{seq}");
    let reg_file_name = format!("{base}.reg");
    let json_path = dir.join(format!("{base}.json"));
    let reg_path = dir.join(&reg_file_name);

    let write_backup_files = |nodes: Vec<SavedKeyNode>, count: usize| -> Result<(usize, RegistryBackup), String> {
        let has_hkcu = nodes.iter().any(|n| n.hive.eq_ignore_ascii_case("HKCU"));
        let has_hklm = nodes.iter().any(|n| n.hive.eq_ignore_ascii_case("HKLM"));
        let scope_desc = match (has_hkcu, has_hklm) {
            (true, false) => "em HKCU",
            (false, true) => "em HKLM (Admin)",
            (true, true) => "em HKCU e HKLM (Admin)",
            (false, false) => "",
        };
        let backed_up_values: usize = nodes.iter().map(|n| n.values.len()).sum();
        let backup = RegistryBackup {
            schema: BACKUP_SCHEMA,
            created_at: ts,
            description: format!(
                "Limpeza segura {scope_desc} ({count} {})",
                if count == 1 {
                    "referência morta"
                } else {
                    "referências mortas"
                }
            ),
            reg_file_name: reg_file_name.clone(),
            items_requested: count,
            restored_at: None,
            hklm_backup_id: if has_hklm {
                hklm_backup_id.clone()
            } else {
                None
            },
            nodes,
        };
        let reg_text = format_backup_reg(&backup);
        let reg_bytes = audit::registry_export_bytes(&reg_text);
        audit::write_atomic(&reg_path, &reg_bytes)
            .map_err(|e| format!("Falha ao salvar backup .reg antes da limpeza (abortado): {e}"))?;
        let json_bytes = serde_json::to_vec_pretty(&backup)
            .map_err(|e| format!("Falha ao serializar backup JSON (abortado): {e}"))?;
        audit::write_atomic(&json_path, &json_bytes)
            .map_err(|e| format!("Falha ao salvar backup JSON antes da limpeza (abortado): {e}"))?;
        Ok((backed_up_values, backup))
    };

    let (mut backed_up_values, _) = write_backup_files(pre_nodes, total_existing)?;
    let discard_backup = || {
        let _ = fs::remove_file(&json_path);
        let _ = fs::remove_file(&reg_path);
    };

    // Phase 3: Apply deletions to HKCU directly (zero UAC) with symlink + TOCTOU guards.
    let mut removed_ids = Vec::with_capacity(total_existing);
    // Everything that may be gone from the Registry now: removed items, plus keys whose deletion
    // failed midway or whose outcome is unknown (marked partial).
    let mut kept_nodes: Vec<SavedKeyNode> = Vec::new();
    let mut failed = Vec::new();
    let mut uac_cancelled_hklm = 0usize;
    let mut hklm_unconfirmed = 0usize;
    // Items kept in the backup although not confirmed removed (half-deleted or unknown).
    let mut partial_items = 0usize;
    let drives_now = DriveStatusCache::detect();

    for (item, item_nodes) in &existing_hkcu {
        if let Err(reason) = reg_helper::verify_no_hkcu_registry_symlink(&item.subkey) {
            failed.push((item.path.clone(), reason));
            continue;
        }
        if matches!(item.target_kind, RegistryTargetKind::WholeKey)
            && let Err(reason) = reg_helper::verify_no_descendant_registry_symlink(false, &item.subkey, 0)
        {
            failed.push((item.path.clone(), reason));
            continue;
        }
        let cleaned_target = audit::clean_path_str(&item.missing_target);
        if !cleaned_target.is_empty()
            && !matches!(
                check_path_missing_ex(&drives_now, &cleaned_target, false, true),
                MissingCheck::MissingOnFixed(_)
            )
        {
            failed.push((
                item.path.clone(),
                format!("Alvo \"{cleaned_target}\" existe ou unidade indisponível — HKCU preservado."),
            ));
            continue;
        }
        match &item.target_kind {
            RegistryTargetKind::WholeKey => match hkcu.delete_subkey_all(&item.subkey) {
                Ok(()) => {
                    removed_ids.push(item.id.clone());
                    kept_nodes.extend(item_nodes.iter().cloned());
                }
                Err(err) => {
                    // `RegDeleteTree` may have removed part of the tree before failing.
                    kept_nodes.extend(as_partial(item_nodes));
                    partial_items += 1;
                    failed.push((
                        item.path.clone(),
                        format!(
                            "{err} Parte da chave pode já ter sido removida; a cópia completa ficou no backup."
                        ),
                    ));
                }
            },
            RegistryTargetKind::SingleValue(val_name) => match hkcu
                .open_subkey_with_flags(&item.subkey, KEY_SET_VALUE)
                .and_then(|k| k.delete_value(val_name))
            {
                Ok(()) => {
                    removed_ids.push(item.id.clone());
                    kept_nodes.extend(item_nodes.iter().cloned());
                }
                Err(err) => failed.push((item.path.clone(), err.to_string())),
            },
        }
    }

    // Phase 4: Apply HKLM deletions via on-demand elevated helper over overlapped Named Pipe IPC.
    // Once the request may have reached the helper, the backup is never deleted or pruned of
    // HKLM items whose fate is unknown.
    if let Some(backup_id) = hklm_backup_id.clone() {
        let targets: Vec<HklmCleanTarget> = existing_hklm
            .iter()
            .map(|(i, _)| HklmCleanTarget {
                id: i.id.clone(),
                path: i.path.clone(),
                subkey: i.subkey.clone(),
                value_name: i.value_name.clone(),
                target_kind: i.target_kind.clone(),
                missing_target: i.missing_target.clone(),
            })
            .collect();
        let request = HelperRequest::CleanHklm {
            backup_id,
            items: targets,
        };
        let fold = fold_hklm_answer(
            reg_helper::execute_elevated_request(&request),
            &existing_hklm,
        );
        if let Some(reason) = fold.untouched {
            if existing_hkcu.is_empty() {
                discard_backup();
                return Err(reason);
            }
            if fold.uac_cancelled == 0 {
                failed.push(("HKLM (Admin)".to_owned(), reason));
            }
        }
        uac_cancelled_hklm = fold.uac_cancelled;
        hklm_unconfirmed = fold.unconfirmed;
        partial_items += fold.partial_items;
        removed_ids.extend(fold.removed_ids);
        kept_nodes.extend(fold.kept_nodes);
        if fold.unconfirmed > 0 {
            // Shown first: it is the one thing the user has to know about this cleanup.
            failed.splice(0..0, fold.failed);
        } else {
            failed.extend(fold.failed);
        }
    }

    // Phase 5: Rewrite the backup to hold only what may be gone from the Registry now (never
    // HKLM keys left untouched after a UAC cancel or a known failure), and delete it only when
    // provably nothing changed.
    if removed_ids.is_empty() && kept_nodes.is_empty() {
        discard_backup();
        backed_up_values = 0;
    } else {
        let count = removed_ids.len() + partial_items;
        if let Ok((final_vals, _)) = write_backup_files(kept_nodes, count) {
            backed_up_values = final_vals;
        }
    }

    Ok(CleanRegistryResult {
        removed_ids,
        failed,
        backup_json: json_path,
        backup_reg: reg_path,
        backed_up_values,
        uac_cancelled_hklm,
        hklm_unconfirmed,
    })
}

/// Lists all saved Registry backups (`HKCU` and `HKLM`) newest-first.
pub fn list_backups(dados_dir: &Path) -> Vec<RegistryBackupSummary> {
    let dir = backups_dir(dados_dir);
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        let Ok(backup) = serde_json::from_slice::<RegistryBackup>(&bytes) else {
            continue;
        };
        let keys_count = backup.nodes.len();
        let values_count = backup.nodes.iter().map(|n| n.values.len()).sum();
        let has_hklm = backup
            .nodes
            .iter()
            .any(|n| n.hive.eq_ignore_ascii_case("HKLM"));
        let reg_path = dir.join(&backup.reg_file_name);
        out.push(RegistryBackupSummary {
            json_path: path,
            reg_path,
            created_at: backup.created_at,
            description: backup.description,
            keys_count,
            values_count,
            restored_at: backup.restored_at,
            has_hklm,
        });
    }
    out.sort_by_key(|a| std::cmp::Reverse(a.created_at));
    out
}

/// Restores a previously saved Registry backup natively in Rust via `winreg`.
/// `HKCU` nodes restore in-process with zero UAC. The `HKLM` part is restored by the elevated
/// helper from its own admin-only copy (`hklm_backup_id`); the HKLM nodes in this user-writable
/// JSON are never sent to it. Nothing that exists now is overwritten, in either hive.
pub fn restore_backup(backup_json_path: &Path) -> Result<RestoreSummary, String> {
    let bytes =
        fs::read(backup_json_path).map_err(|e| format!("Não foi possível abrir o backup: {e}"))?;
    let mut backup: RegistryBackup = serde_json::from_slice(&bytes)
        .map_err(|e| format!("Arquivo de backup inválido ou corrompido: {e}"))?;
    if backup.schema != BACKUP_SCHEMA {
        return Err(format!("Versão de backup não suportada: {}", backup.schema));
    }

    let mut hkcu_nodes = Vec::new();
    let mut has_hklm = false;
    for node in &backup.nodes {
        for val in &node.values {
            if val.vtype == 6 {
                return Err(format!(
                    "Valor REG_LINK recusado na restauração de {}\\{}.",
                    node.hive, node.subkey
                ));
            }
        }
        if node.hive.eq_ignore_ascii_case("HKCU") {
            let full = format!("HKCU\\{}", node.subkey);
            if node.subkey.trim().is_empty()
                || audit::is_protected_registry_path(&full)
                || is_excluded_registry_item(&full, "", "")
            {
                return Err(format!("Subchave protegida no backup: {full}"));
            }
            reg_helper::verify_no_hkcu_registry_symlink(&node.subkey)?;
            hkcu_nodes.push(node.clone());
        } else if node.hive.eq_ignore_ascii_case("HKLM") {
            has_hklm = true;
        } else {
            return Err(format!(
                "Backup contém hive não suportado ({}) — restauração recusada.",
                node.hive
            ));
        }
    }

    let hklm_backup_id = if has_hklm {
        let id = backup
            .hklm_backup_id
            .as_deref()
            .filter(|id| reg_helper::is_valid_hklm_backup_id(id))
            .ok_or_else(|| {
                "Este backup não tem a cópia protegida das chaves do sistema (HKLM), por isso o Rastro não as restaura. Se precisar delas, abra o arquivo .reg do backup no Editor do Registro."
                    .to_owned()
            })?;
        Some(id.to_owned())
    } else {
        None
    };

    let mut keys_restored = 0usize;
    let mut values_restored = 0usize;
    let mut skipped = 0usize;
    let mut restored_hklm = false;

    if let Some(backup_id) = hklm_backup_id {
        match reg_helper::execute_elevated_request(&HelperRequest::RestoreHklm { backup_id }) {
            Ok(HelperResponse::RestoreResult {
                keys_restored: k,
                values_restored: v,
                skipped: s,
            }) => {
                keys_restored += k;
                values_restored += v;
                skipped += s;
                restored_hklm = true;
            }
            Ok(HelperResponse::Error(msg)) => return Err(msg),
            Ok(_) => {
                return Err("Resposta inesperada do processo auxiliar elevado.".to_owned());
            }
            Err(ElevateError::Cancelled) => {
                return Err(
                    "Elevação cancelada pelo usuário. Nenhuma chave HKLM foi restaurada."
                        .to_owned(),
                );
            }
            Err(ElevateError::Failed(msg)) => return Err(msg),
            Err(ElevateError::OutcomeUnknown(msg)) => {
                return Err(format!(
                    "{msg} Parte das chaves do sistema (HKLM) pode já ter sido restaurada."
                ));
            }
        }
    }

    if !hkcu_nodes.is_empty() {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let counts = apply_restore_nodes(&hkcu, "HKCU", &hkcu_nodes, 0)?;
        keys_restored += counts.keys_restored;
        values_restored += counts.values_restored;
        skipped += counts.skipped;
    }

    backup.restored_at = Some(audit::now());
    if let Ok(updated) = serde_json::to_vec_pretty(&backup) {
        let _ = audit::write_atomic(backup_json_path, &updated);
    }

    let backup_name = backup_json_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("backup")
        .to_owned();

    Ok(RestoreSummary {
        keys_restored,
        values_restored,
        skipped,
        backup_name,
        restored_hklm,
    })
}

// ---------------------------------------------------------------------------
// Drive & Path Validation Engine (Fixed-drive verified, Zero False Positives)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DriveKind {
    FixedConnected,
    RemovableOrOther,
}

#[derive(Clone, Copy)]
struct DriveStatusCache {
    drives: [DriveKind; 26],
}

impl DriveStatusCache {
    fn detect() -> Self {
        let mut drives = [DriveKind::RemovableOrOther; 26];
        for idx in 0..26u8 {
            let letter = (b'A' + idx) as char;
            let root = format!("{letter}:\\");
            let root_h = HSTRING::from(&root);
            let kind = unsafe { GetDriveTypeW(&root_h) };
            if kind == DRIVE_FIXED && matches!(Path::new(&root).try_exists(), Ok(true)) {
                drives[idx as usize] = DriveKind::FixedConnected;
            }
        }
        Self { drives }
    }

    #[cfg(test)]
    fn with_fixed_letters(letters: &[char]) -> Self {
        let mut drives = [DriveKind::RemovableOrOther; 26];
        for &c in letters {
            let up = c.to_ascii_uppercase();
            if up.is_ascii_uppercase() {
                drives[(up as u8 - b'A') as usize] = DriveKind::FixedConnected;
            }
        }
        Self { drives }
    }

    fn status_for_path(&self, path: &str) -> Option<DriveKind> {
        let b = path.as_bytes();
        if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/') {
            let idx = (b[0].to_ascii_uppercase() - b'A') as usize;
            Some(self.drives[idx])
        } else {
            None
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MissingCheck {
    MissingOnFixed(String),
    Exists,
    RemovableOrDisconnected,
    NotLocalOrSkipped,
}

const TARGET_EXTENSIONS: &[&str] = &[
    ".exe", ".dll", ".ocx", ".cpl", ".sys", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".msc",
    ".scr", ".ico", ".tlb", ".olb", ".ax", ".drv", ".mui", ".jar", ".lnk",
];

/// Expands `%VAR%` references with 32-bit WOW64 awareness: inside `WOW6432Node` keys,
/// `%ProgramFiles%` and `%CommonProgramFiles%` resolve to their `(x86)` equivalents first.
pub fn expand_env_with_view(raw: &str, wow64_32: bool) -> String {
    if !wow64_32 || !raw.contains('%') {
        return audit::expand_env(raw);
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
            std::env::var("ProgramFiles(x86)").or_else(|_| std::env::var(var))
        } else if var.eq_ignore_ascii_case("CommonProgramFiles") {
            std::env::var("CommonProgramFiles(x86)").or_else(|_| std::env::var(var))
        } else {
            std::env::var(var)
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

fn normalize_expanded_prefix(raw: &str, wow64_32: bool) -> Option<String> {
    let mut expanded = expand_env_with_view(raw, wow64_32);
    if let Some(rest) = expanded.strip_prefix(r"\??\") {
        expanded = rest.to_owned();
    }
    let lower_exp = expanded.to_ascii_lowercase();
    if lower_exp.starts_with(r"\systemroot\") {
        let win = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
        expanded = format!("{win}\\{}", &expanded[r"\systemroot\".len()..]);
    } else if lower_exp.starts_with(r"system32\") || lower_exp.starts_with(r"syswow64\") {
        return None;
    }
    // Skip UNC network paths (\\server\share) — never flag offline network shares.
    if expanded.starts_with(r"\\") && !expanded.starts_with(r"\\?\") {
        return None;
    }
    Some(expanded)
}

fn validate_local_target_path(candidate: &str) -> Option<String> {
    // Reject unexpanded %VAR% inside the extracted path itself (e.g. unknown custom %FOO%\app.exe).
    if candidate.contains('%') {
        return None;
    }
    let cleaned = audit::clean_path_str(candidate.trim().trim_matches('"'));
    let b = cleaned.as_bytes();
    if b.len() <= 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return None;
    }
    // Reject paths containing wildcards or illegal path chars (`<`, `>`, `|`, `?`, `*`).
    if cleaned[2..]
        .bytes()
        .any(|ch| matches!(ch, b'*' | b'?' | b'<' | b'>' | b'|' | b'"'))
    {
        return None;
    }
    Some(cleaned)
}

/// Extracts a literal local file path from Registry value names or single-path fields
/// (`SharedDLLs`, `MuiCache`, `AppCompatFlags\Layers`, `Compatibility Assistant`, Firewall `App=`).
/// Never truncates on `" -"` / `" /"` / `,digits` so folders like `"My App - Pro\font.ttf"` stay intact.
pub fn extract_raw_file_path(raw: &str, wow64_32: bool) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("@{")
        || trimmed.starts_with("ms-")
        || trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("file://")
        || trimmed.starts_with("SIGN.")
        || trimmed.starts_with('$')
        || trimmed.starts_with('^')
    {
        return None;
    }
    let unquoted = trimmed.trim_matches('"').trim();
    if unquoted.is_empty() {
        return None;
    }
    let expanded = normalize_expanded_prefix(unquoted, wow64_32)?;
    validate_local_target_path(&expanded)
}

/// Extracts a clean absolute local path from Registry command lines or icon strings,
/// extracting the executable token BEFORE checking for `%` so shell placeholders (`"%1"`, `"%V"`)
/// do not break `ContextMenu` or `Applications` parsing.
pub fn extract_target_path_with_view(raw: &str, wow64_32: bool) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Skip MSIX/PRI indirect resource strings, URIs, and AppCompat metadata markers.
    if trimmed.starts_with("@{")
        || trimmed.starts_with("ms-")
        || trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("file://")
        || trimmed.starts_with("SIGN.")
        || trimmed.starts_with('$')
        || trimmed.starts_with('^')
    {
        return None;
    }

    // Strip leading RunOnce modifiers (`!`, `*`) or indirect MUI resource prefix `@`.
    let stripped = trimmed.trim_start_matches(['!', '*', '@']).trim();
    if stripped.is_empty() {
        return None;
    }

    let expanded = normalize_expanded_prefix(stripped, wow64_32)?;

    let candidate = if let Some(after_quote) = expanded.strip_prefix('"') {
        let end = after_quote.find('"').unwrap_or(after_quote.len());
        after_quote[..end].trim().to_owned()
    } else if let Some(end) = audit::executable_end(&expanded, TARGET_EXTENSIONS) {
        expanded[..end].trim().to_owned()
    } else {
        // Strip trailing icon index `,0` or `,-101` if present.
        let before_comma = match expanded.rfind(',') {
            Some(pos)
                if expanded[pos + 1..]
                    .trim()
                    .trim_start_matches('-')
                    .chars()
                    .all(|c| c.is_ascii_digit())
                    && !expanded[pos + 1..].trim().is_empty() =>
            {
                &expanded[..pos]
            }
            _ => expanded.as_str(),
        };
        // Cut before command-line flags (` /arg`, ` -arg`) or shell placeholders (` %1`, ` %V`).
        let cut = before_comma
            .find(" /")
            .into_iter()
            .chain(before_comma.find(" -"))
            .chain(before_comma.find(" %"))
            .min()
            .unwrap_or(before_comma.len());
        before_comma[..cut].trim().to_owned()
    };

    validate_local_target_path(&candidate)
}

/// Extracts a clean absolute local path from Registry command lines, icon strings, or raw values.
pub fn extract_target_path(raw: &str) -> Option<String> {
    extract_target_path_with_view(raw, false)
}

/// Returns true if a local path belongs to Windows, Store apps, Office shared runtimes,
/// or other OS-managed locations that must never be flagged as dead third-party leftovers.
pub fn is_protected_target_path(path: &str) -> bool {
    if audit::is_windows_system_path(path) {
        return true;
    }
    let lower = audit::clean_path_str(path).to_lowercase();
    const PROTECTED_SUBSTRS: &[&str] = &[
        r"\program files\windowsapps\",
        r"\program files\modifiablewindowsapps\",
        r"\program files\windows defender",
        r"\program files\windows mail",
        r"\program files\windows media player",
        r"\program files\windows nt",
        r"\program files\windows photo viewer",
        r"\program files\windows portable devices",
        r"\program files\windows sidebar",
        r"\program files\windows security",
        r"\program files\internet explorer",
        r"\program files\microsoft\edge",
        r"\program files (x86)\microsoft\edge",
        r"\appdata\local\microsoft\edge",
        r"\program files\microsoft office",
        r"\program files (x86)\microsoft office",
        r"\program files\common files\microsoft shared",
        r"\program files (x86)\common files\microsoft shared",
        r"\program files\common files\system",
        r"\program files (x86)\common files\system",
        r"\program files (x86)\windows kits",
        r"\program files\windows kits",
        r"\program files (x86)\reference assemblies",
        r"\program files\reference assemblies",
        r"\program files\dotnet",
        r"\program files (x86)\dotnet",
        r"\programdata\package cache",
        r"\microsoft onedrive",
        r"\microsoft\onedrive",
        r"\programdata\microsoft\windows",
        r"\programdata\microsoft\windows defender",
        r"\appdata\local\microsoft\windowsapps\",
        r"\appdata\local\packages\",
        r"\microsoft.net\",
        r"\winsxs\",
        "mscoree.dll",
    ];
    if PROTECTED_SUBSTRS.iter().any(|m| lower.contains(m)) {
        return true;
    }

    // Never flag Windows host executables even if referenced via unusual paths.
    let file_name = Path::new(&lower)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    matches!(
        file_name,
        "rundll32.exe"
            | "regsvr32.exe"
            | "cmd.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "wscript.exe"
            | "cscript.exe"
            | "msiexec.exe"
            | "svchost.exe"
            | "explorer.exe"
            | "dllhost.exe"
            | "conhost.exe"
            | "mmc.exe"
            | "mshta.exe"
            | "mscoree.dll"
            | "ole32.dll"
            | "oleaut32.dll"
            | "combase.dll"
            | "actxprxy.dll"
            | "shell32.dll"
            | "shdocvw.dll"
    )
}

/// Critical modern Windows 10/11 Registry exclusions (Store/UWP, WinRT, .NET COM, Shell `.lnk`,
/// VirtualStore, Office, Windows Defender, and core OS subtrees).
pub fn is_excluded_registry_item(full_path: &str, value_name: &str, target: &str) -> bool {
    if audit::is_protected_registry_path(full_path) {
        return true;
    }
    let path_l = full_path.to_ascii_lowercase();
    let val_l = value_name.to_ascii_lowercase();
    let target_l = target.to_ascii_lowercase();

    // Modern Windows 10/11 UWP/Store & WinRT registrations never use classic Win32 disk paths.
    if path_l.contains(r"\classes\appx")
        || path_l.contains(r"\activatableclasses\")
        || path_l.contains(r"\virtualstore\")
        || path_l.contains(r"\microsoft\office")
        || path_l.contains(r"\microsoft\windows defender")
        || path_l.contains(r"\microsoft\windows\currentversion\explorer\shelliconoverlayidentifiers")
        || path_l.contains(r"\classes\lnkfile")
        || path_l.contains(r"\classes\drive\shell\cmd")
        || path_l.contains(r"\classes\unknown\shell\opendlg")
        || path_l.contains("{00021401-0000-0000-c000-000000000046}")
    {
        return true;
    }

    if val_l.starts_with("@{") || target_l.contains("mscoree.dll") {
        return true;
    }

    false
}

fn swap_program_files_view(cleaned_path: &str) -> Option<String> {
    let lower = cleaned_path.to_ascii_lowercase();
    if let Some(pos) = lower.find(r"\program files (x86)\") {
        let prefix = &cleaned_path[..pos];
        let rest = &cleaned_path[pos + r"\program files (x86)\".len()..];
        return Some(format!(r"{prefix}\Program Files\{rest}"));
    }
    if let Some(pos) = lower.find(r"\program files\") {
        let prefix = &cleaned_path[..pos];
        let rest = &cleaned_path[pos + r"\program files\".len()..];
        return Some(format!(r"{prefix}\Program Files (x86)\{rest}"));
    }
    None
}

fn path_exists_conservative(path: &str) -> bool {
    // Access denied (`Err`) or `Ok(true)` is treated conservatively as existing.
    !matches!(Path::new(path).try_exists(), Ok(false))
}

fn check_path_missing_ex(
    drives: &DriveStatusCache,
    cleaned_path: &str,
    wow64_32: bool,
    allow_exe_suffix: bool,
) -> MissingCheck {
    if is_protected_target_path(cleaned_path) {
        return MissingCheck::NotLocalOrSkipped;
    }
    let Some(drive_kind) = drives.status_for_path(cleaned_path) else {
        return MissingCheck::NotLocalOrSkipped;
    };
    if drive_kind != DriveKind::FixedConnected {
        return MissingCheck::RemovableOrDisconnected;
    }
    if path_exists_conservative(cleaned_path) {
        return MissingCheck::Exists;
    }
    if allow_exe_suffix && !cleaned_path.to_ascii_lowercase().ends_with(".exe") {
        let with_exe = format!("{cleaned_path}.exe");
        if is_protected_target_path(&with_exe) {
            return MissingCheck::NotLocalOrSkipped;
        }
        if path_exists_conservative(&with_exe) {
            return MissingCheck::Exists;
        }
    }
    if wow64_32
        && let Some(mirror) = swap_program_files_view(cleaned_path)
    {
        if is_protected_target_path(&mirror) {
            return MissingCheck::NotLocalOrSkipped;
        }
        if path_exists_conservative(&mirror) {
            return MissingCheck::Exists;
        }
        if allow_exe_suffix && !mirror.to_ascii_lowercase().ends_with(".exe") {
            let mirror_exe = format!("{mirror}.exe");
            if is_protected_target_path(&mirror_exe) {
                return MissingCheck::NotLocalOrSkipped;
            }
            if path_exists_conservative(&mirror_exe) {
                return MissingCheck::Exists;
            }
        }
    }
    MissingCheck::MissingOnFixed(cleaned_path.to_owned())
}

#[cfg(test)]
fn check_path_missing(drives: &DriveStatusCache, cleaned_path: &str) -> MissingCheck {
    check_path_missing_ex(drives, cleaned_path, false, false)
}

/// Infers a clean `(origin_key, origin_name)` from a missing path or explicit app name so
/// findings group naturally by dead program and correlate directly with `OrphanGroup`.
pub fn infer_origin(explicit_name: Option<&str>, missing_target: &str) -> (String, String) {
    if let Some(name) = explicit_name {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            let key = audit::normalized(trimmed);
            if key.len() >= 2 {
                return (key, trimmed.to_owned());
            }
        }
    }

    let cleaned = audit::clean_path_str(missing_target);
    let parts: Vec<&str> = cleaned.split('\\').filter(|s| !s.is_empty()).collect();

    // Detect Temp paths cleanly so hundreds of dead installer temps stay grouped together.
    let lower_full = cleaned.to_ascii_lowercase();
    if lower_full.contains(r"\appdata\local\temp\") || lower_full.contains(r"\windows\temp\") {
        return (
            "arquivostemporarios".to_owned(),
            "Arquivos temporários".to_owned(),
        );
    }

    // Walk segments after well-known container roots to pick the program folder name.
    if parts.len() >= 3 {
        let mut idx = 1; // skip drive e.g. "C:"
        while idx < parts.len().saturating_sub(1) {
            let seg_l = parts[idx].to_ascii_lowercase();
            if matches!(
                seg_l.as_str(),
                "program files"
                    | "program files (x86)"
                    | "programdata"
                    | "games"
                    | "jogos"
                    | "steamlibrary"
                    | "steamapps"
                    | "common"
                    | "epic games"
                    | "programs"
                    | "applications"
                    | "apps"
                    | "portable"
                    | "tools"
            ) {
                idx += 1;
                continue;
            }
            if seg_l == "users" && idx + 1 < parts.len().saturating_sub(1) {
                idx += 2; // skip Users\<username>
                continue;
            }
            if seg_l == "appdata" && idx + 1 < parts.len().saturating_sub(1) {
                idx += 2; // skip AppData\Local|Roaming|LocalLow
                continue;
            }
            if seg_l == "steam"
                && parts
                    .get(idx + 1)
                    .is_some_and(|next| next.eq_ignore_ascii_case("steamapps"))
            {
                idx += 1;
                continue;
            }
            if seg_l == "microsoft" && idx + 1 < parts.len().saturating_sub(1) {
                let combined = format!("Microsoft {}", parts[idx + 1].trim());
                let norm = audit::normalized(&combined);
                if norm.len() >= 2 {
                    return (norm, combined);
                }
            }
            if matches!(seg_l.as_str(), "downloads" | "desktop" | "documents") {
                // For loose installers in Downloads/Desktop, group by executable stem.
                break;
            }
            let folder = parts[idx].trim();
            let norm = audit::normalized(folder);
            if norm.len() >= 2 {
                return (norm, folder.to_owned());
            }
            idx += 1;
        }
    }

    // Fallback: file stem of the target binary.
    if let Some(stem) = Path::new(&cleaned).file_stem().and_then(|s| s.to_str()) {
        let norm = audit::normalized(stem);
        if norm.len() >= 2 {
            return (norm, stem.to_owned());
        }
    }

    ("outros".to_owned(), "Outros".to_owned())
}

// ---------------------------------------------------------------------------
// 8-Rule High-Precision Dead Reference Scanner
// ---------------------------------------------------------------------------

struct ScanCtx<'a> {
    drives: DriveStatusCache,
    ignored: &'a BTreeSet<String>,
    installed_roots: &'a [String],
    exists_cache: HashMap<String, bool>,
    seen_ids: HashSet<String>,
    items: Vec<DeadRegistryItem>,
    skipped_removable: usize,
    skipped_excluded: usize,
    skipped_ignored: usize,
}

impl<'a> ScanCtx<'a> {
    fn new(
        drives: DriveStatusCache,
        ignored: &'a BTreeSet<String>,
        installed_roots: &'a [String],
    ) -> Self {
        Self {
            drives,
            ignored,
            installed_roots,
            exists_cache: HashMap::new(),
            seen_ids: HashSet::new(),
            items: Vec::new(),
            skipped_removable: 0,
            skipped_excluded: 0,
            skipped_ignored: 0,
        }
    }

    /// Returns true if `path` resides inside a currently installed program's folder.
    /// Prevents removing COM/CLSID, ContextMenu, SharedDLLs, or Service registrations when an
    /// active app upgrades and reorganizes an internal subfolder (e.g. OBS VirtualCam).
    fn inside_installed_program(&self, path: &str) -> bool {
        if self.installed_roots.is_empty() || path.is_empty() {
            return false;
        }
        let cleaned = audit::clean_path_str(path);
        self.installed_roots
            .iter()
            .any(|root| audit::inside(&cleaned, root))
    }

    fn cached_exists(&mut self, path: &str) -> bool {
        let key = path.to_lowercase();
        if let Some(&cached) = self.exists_cache.get(&key) {
            cached
        } else {
            let ex = path_exists_conservative(path);
            self.exists_cache.insert(key, ex);
            ex
        }
    }

    /// Cached version of `check_path_missing_ex` avoiding redundant filesystem lookups when the
    /// same missing `.exe`/`.dll` appears across MuiCache, AppCompat, Firewall, or CLSID entries.
    fn check_missing_ex(
        &mut self,
        cleaned_path: &str,
        wow64_32: bool,
        allow_exe_suffix: bool,
    ) -> MissingCheck {
        if is_protected_target_path(cleaned_path) {
            return MissingCheck::NotLocalOrSkipped;
        }
        let Some(drive_kind) = self.drives.status_for_path(cleaned_path) else {
            return MissingCheck::NotLocalOrSkipped;
        };
        if drive_kind != DriveKind::FixedConnected {
            return MissingCheck::RemovableOrDisconnected;
        }
        if self.cached_exists(cleaned_path) {
            return MissingCheck::Exists;
        }
        if allow_exe_suffix && !cleaned_path.to_ascii_lowercase().ends_with(".exe") {
            let with_exe = format!("{cleaned_path}.exe");
            if is_protected_target_path(&with_exe) {
                return MissingCheck::NotLocalOrSkipped;
            }
            if self.cached_exists(&with_exe) {
                return MissingCheck::Exists;
            }
        }
        if wow64_32
            && let Some(mirror) = swap_program_files_view(cleaned_path)
        {
            if is_protected_target_path(&mirror) {
                return MissingCheck::NotLocalOrSkipped;
            }
            if self.cached_exists(&mirror) {
                return MissingCheck::Exists;
            }
            if allow_exe_suffix && !mirror.to_ascii_lowercase().ends_with(".exe") {
                let mirror_exe = format!("{mirror}.exe");
                if is_protected_target_path(&mirror_exe) {
                    return MissingCheck::NotLocalOrSkipped;
                }
                if self.cached_exists(&mirror_exe) {
                    return MissingCheck::Exists;
                }
            }
        }
        MissingCheck::MissingOnFixed(cleaned_path.to_owned())
    }

    #[allow(clippy::too_many_arguments)]
    fn push_item(
        &mut self,
        hive: RegistryHive,
        category: RegistryCategory,
        subkey: String,
        target_kind: RegistryTargetKind,
        missing_target: String,
        explicit_origin: Option<&str>,
        reason: String,
    ) {
        let value_name = match &target_kind {
            RegistryTargetKind::WholeKey => String::new(),
            RegistryTargetKind::SingleValue(v) => v.clone(),
        };
        let path = format!("{}\\{}", hive.prefix(), subkey);

        if is_excluded_registry_item(&path, &value_name, &missing_target) {
            self.skipped_excluded += 1;
            return;
        }

        // Never flag COM/CLSID, ContextMenu, AppPaths/SharedDLLs, or Firewall/Services entries
        // whose missing target belongs to a currently installed program's directory.
        if matches!(
            category,
            RegistryCategory::ComFileTypes
                | RegistryCategory::ContextMenu
                | RegistryCategory::AppPathsShared
                | RegistryCategory::FirewallServices
        ) && self.inside_installed_program(&missing_target)
        {
            self.skipped_excluded += 1;
            return;
        }

        let id = format!(
            "{}|{}|{}",
            hive.prefix(),
            subkey.to_ascii_lowercase(),
            value_name.to_ascii_lowercase()
        );
        if self.ignored.contains(&id) {
            self.skipped_ignored += 1;
            return;
        }
        if !self.seen_ids.insert(id.clone()) {
            return;
        }

        let (origin_key, origin_name) = infer_origin(explicit_origin, &missing_target);
        let depth_ok = match &target_kind {
            RegistryTargetKind::WholeKey => subkey.split('\\').filter(|s| !s.is_empty()).count() >= 3,
            RegistryTargetKind::SingleValue(_) => !subkey.is_empty(),
        };
        let safe_to_clean_hkcu =
            hive.can_clean() && !category.is_security_alert() && depth_ok;
        let safe_to_clean_hklm = hive == RegistryHive::Hklm
            && !category.is_security_alert()
            && depth_ok
            && is_allowed_hklm_clean_target(&subkey, &value_name, &target_kind, &missing_target)
                .is_ok();

        self.items.push(DeadRegistryItem {
            id,
            hive,
            category,
            path,
            subkey,
            value_name,
            target_kind,
            missing_target,
            origin_key,
            origin_name,
            reason,
            safe_to_clean_hkcu,
            safe_to_clean_hklm,
        });
    }
}

/// Scans all 8 deterministic Registry dead-reference categories in parallel across HKCU + HKLM.
pub fn scan_dead_references(
    apps: &[Program],
    ignored: &BTreeSet<String>,
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(&str, usize, usize),
) -> Result<RegistryAuditReport, String> {
    let started = Instant::now();
    let drives = DriveStatusCache::detect();
    let installed_roots: Vec<String> = apps
        .iter()
        .filter(|a| !a.stale && !a.location.trim().is_empty())
        .map(|a| audit::clean_path_str(&a.location))
        .filter(|loc| audit::useful_direct(loc))
        .collect();
    let total_steps = 4;
    on_progress("Analisando HKCU e HKLM em paralelo...", 1, total_steps);

    let (w1, w2, w3, w4) = std::thread::scope(|scope| {
        let roots = installed_roots.as_slice();
        let h1 = scope.spawn(|| {
            let mut ctx = ScanCtx::new(drives, ignored, roots);
            scan_clsid_root(&mut ctx, RegistryHive::Hklm, r"SOFTWARE\Classes\CLSID", cancel);
            ctx
        });
        let h2 = scope.spawn(|| {
            let mut ctx = ScanCtx::new(drives, ignored, roots);
            scan_clsid_root(
                &mut ctx,
                RegistryHive::Hklm,
                r"SOFTWARE\Classes\WOW6432Node\CLSID",
                cancel,
            );
            scan_clsid_root(&mut ctx, RegistryHive::Hkcu, r"Software\Classes\CLSID", cancel);
            scan_applications_rule(&mut ctx, cancel);
            ctx
        });
        let h3 = scope.spawn(|| {
            let mut ctx = ScanCtx::new(drives, ignored, roots);
            scan_firewall_and_services_rule(&mut ctx, cancel);
            scan_app_paths_and_shared_dlls_rule(&mut ctx, cancel);
            scan_ifeo_security_rule(&mut ctx, cancel);
            ctx
        });
        let h4 = scope.spawn(|| {
            let mut ctx = ScanCtx::new(drives, ignored, roots);
            scan_uninstall_rule(&mut ctx, apps, cancel);
            scan_context_menu_rule(&mut ctx, cancel);
            scan_startup_rule(&mut ctx, cancel);
            scan_path_caches_rule(&mut ctx, cancel);
            ctx
        });
        (
            h1.join()
                .unwrap_or_else(|_| ScanCtx::new(drives, ignored, roots)),
            h2.join()
                .unwrap_or_else(|_| ScanCtx::new(drives, ignored, roots)),
            h3.join()
                .unwrap_or_else(|_| ScanCtx::new(drives, ignored, roots)),
            h4.join()
                .unwrap_or_else(|_| ScanCtx::new(drives, ignored, roots)),
        )
    });

    if cancel.load(Ordering::Relaxed) {
        return Err("Análise do Registro cancelada.".to_owned());
    }
    on_progress("Consolidando resultados do Registro...", 4, total_steps);

    let mut seen_ids = HashSet::new();
    let mut items = Vec::with_capacity(
        w1.items.len() + w2.items.len() + w3.items.len() + w4.items.len(),
    );
    let mut skipped_removable = 0usize;
    let mut skipped_excluded = 0usize;
    let mut skipped_ignored = 0usize;
    for part in [w1, w2, w3, w4] {
        skipped_removable += part.skipped_removable;
        skipped_excluded += part.skipped_excluded;
        skipped_ignored += part.skipped_ignored;
        for item in part.items {
            if seen_ids.insert(item.id.clone()) {
                items.push(item);
            }
        }
    }

    // Stable deterministic order: security alerts first, then HKCU cleanable, then category, then path.
    items.sort_by(|a, b| {
        b.category
            .is_security_alert()
            .cmp(&a.category.is_security_alert())
            .then_with(|| b.safe_to_clean_hkcu.cmp(&a.safe_to_clean_hkcu))
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.origin_name.to_lowercase().cmp(&b.origin_name.to_lowercase()))
            .then_with(|| a.path.to_lowercase().cmp(&b.path.to_lowercase()))
            .then_with(|| a.value_name.to_lowercase().cmp(&b.value_name.to_lowercase()))
    });

    Ok(RegistryAuditReport {
        items,
        skipped_removable,
        skipped_excluded,
        skipped_ignored,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

// --- Rule 1: Ghost Uninstall Entries ---

fn parse_uninstall_registry_path(registry_path: &str) -> Option<(RegistryHive, String, bool)> {
    let raw = registry_path.trim();
    if raw.is_empty() {
        return None;
    }
    let (without_flags, flag_wow64_32) = if let Some((head, tail)) = raw.rsplit_once(" [")
        && let Some(num_str) = tail.strip_suffix(']')
        && let Ok(flags) = num_str.parse::<u32>()
    {
        (head.trim(), flags == KEY_WOW64_32KEY)
    } else {
        (raw, false)
    };

    let (hive_part, subkey_part) = without_flags.split_once('\\')?;
    let subkey_trimmed = subkey_part.trim().trim_matches('\\');
    if subkey_trimmed.is_empty() {
        return None;
    }
    let hive = match hive_part.trim().to_ascii_uppercase().as_str() {
        "HKCU" | "HKEY_CURRENT_USER" => RegistryHive::Hkcu,
        "HKLM" | "HKEY_LOCAL_MACHINE" => RegistryHive::Hklm,
        _ => return None,
    };

    let lower = subkey_trimmed.to_ascii_lowercase();
    let has_wow64 = lower.contains("wow6432node");
    let wow64_32 = match hive {
        RegistryHive::Hklm => has_wow64 || flag_wow64_32,
        RegistryHive::Hkcu => has_wow64,
    };

    let canonical_subkey = match hive {
        RegistryHive::Hklm => {
            const UNINST_64: &str = r"software\microsoft\windows\currentversion\uninstall\";
            const UNINST_32: &str =
                r"software\wow6432node\microsoft\windows\currentversion\uninstall\";
            if lower.starts_with(UNINST_32) {
                let key_part = &subkey_trimmed[UNINST_32.len()..];
                format!(
                    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\{key_part}"
                )
            } else if lower.starts_with(UNINST_64) {
                let key_part = &subkey_trimmed[UNINST_64.len()..];
                if wow64_32 {
                    format!(
                        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\{key_part}"
                    )
                } else {
                    format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{key_part}")
                }
            } else {
                subkey_trimmed.to_owned()
            }
        }
        RegistryHive::Hkcu => subkey_trimmed.to_owned(),
    };

    Some((hive, canonical_subkey, wow64_32))
}

fn scan_uninstall_rule(ctx: &mut ScanCtx<'_>, apps: &[Program], cancel: &AtomicBool) {
    let mut offline_steam_lib: Option<bool> = None;

    for app in apps
        .iter()
        .filter(|a| a.stale && !a.system_component && !a.registry_path.is_empty())
    {
        if cancel.load(Ordering::Relaxed) {
            return;
        }
        let display_name = app.name.trim();
        if display_name.is_empty() {
            continue;
        }
        let Some((hive, full_subkey, wow64_32)) =
            parse_uninstall_registry_path(&app.registry_path)
        else {
            continue;
        };

        let key_name = if app.key.is_empty() {
            full_subkey.rsplit('\\').next().unwrap_or("")
        } else {
            app.key.as_str()
        };
        let is_steam = audit::steam_app_id(key_name).is_some();

        // Double-check fixed connected drive if InstallLocation is present.
        let expanded_loc = expand_env_with_view(app.location.trim().trim_matches('"'), wow64_32);
        let loc_clean = audit::clean_path_str(&expanded_loc);
        let target = if !loc_clean.is_empty() {
            match ctx.check_missing_ex(&loc_clean, wow64_32, false) {
                MissingCheck::MissingOnFixed(p) => p,
                MissingCheck::RemovableOrDisconnected => {
                    ctx.skipped_removable += 1;
                    continue;
                }
                MissingCheck::Exists | MissingCheck::NotLocalOrSkipped => continue,
            }
        } else if is_steam {
            let has_offline =
                *offline_steam_lib.get_or_insert_with(audit::has_offline_steam_library);
            if has_offline {
                ctx.skipped_removable += 1;
                continue;
            }
            format!("Steam AppID {key_name} (manifesto ausente)")
        } else {
            continue;
        };

        let reason = if is_steam {
            "Jogo Steam sem manifesto instalado e pasta de instalação ausente".to_owned()
        } else {
            "Pasta de instalação e desinstalador ausentes em disco fixo".to_owned()
        };

        ctx.push_item(
            hive,
            RegistryCategory::Uninstall,
            full_subkey,
            RegistryTargetKind::WholeKey,
            target,
            Some(display_name),
            reason,
        );
    }
}

// --- Rule 2: Broken Context Menu Entries ---

/// Returns true if a CLSID key carries COM redirection, surrogate/DCOM (`AppID`),
/// in-process handler, or UWP/AppX metadata that must never be deleted as a simple dead file path.
fn clsid_has_protected_metadata(clsid_key: &RegKey) -> bool {
    if clsid_key.open_subkey_with_flags("TreatAs", KEY_READ).is_ok()
        || clsid_key
            .open_subkey_with_flags("AutoTreatAs", KEY_READ)
            .is_ok()
        || clsid_key
            .open_subkey_with_flags("InprocHandler32", KEY_READ)
            .is_ok()
        || clsid_key
            .open_subkey_with_flags("InprocHandler", KEY_READ)
            .is_ok()
        || clsid_key.get_value::<String, _>("AppID").is_ok()
    {
        return true;
    }
    for sub in ["ProgID", "VersionIndependentProgID"] {
        if let Ok(pk) = clsid_key.open_subkey_with_flags(sub, KEY_READ)
            && let Ok(progid) = pk.get_value::<String, _>("")
            && progid.to_ascii_lowercase().starts_with("appx")
        {
            return true;
        }
    }
    false
}

/// Returns true if an `InprocServer32` / `LocalServer32` subkey represents a managed `.NET`
/// COM interop registration (including versioned subkeys) or an MSI/Darwin advertised descriptor.
fn clsid_server_is_managed_or_advertised(srv: &RegKey, server_sub: &str) -> bool {
    if srv.get_value::<String, _>("Assembly").is_ok()
        || srv.get_value::<String, _>("RuntimeVersion").is_ok()
        || srv.get_value::<String, _>("CodeBase").is_ok()
        || srv.get_value::<String, _>("Class").is_ok()
        // MSI Darwin advertised COM descriptor stores REG_MULTI_SZ under value named `InprocServer32`/`LocalServer32`.
        || srv.get_raw_value(server_sub).is_ok()
    {
        return true;
    }
    for child in srv.enum_keys().flatten() {
        if let Ok(ck) = srv.open_subkey_with_flags(&child, KEY_READ)
            && (ck.get_value::<String, _>("Assembly").is_ok()
                || ck.get_value::<String, _>("RuntimeVersion").is_ok()
                || ck.get_value::<String, _>("CodeBase").is_ok()
                || ck.get_value::<String, _>("Class").is_ok())
        {
            return true;
        }
    }
    false
}

/// Resolves all candidate `(raw_server, wow64_32)` strings for a CLSID referenced by a
/// `ContextMenuHandlers` entry in `hive`.
/// - For `HKLM`, inspects ONLY `HKLM` (64-bit + canonical 32-bit `Classes\WOW6432Node\CLSID`)
///   so a stale per-user HKCU CLSID can never poison a live machine-wide HKLM handler.
/// - For `HKCU`, inspects `HKCU` AND `HKLM` so a per-user handler pointing to a live HKLM CLSID
///   is never flagged.
/// - Returns empty (fail-closed / skip) if any matching CLSID has protected metadata or
///   managed/advertised server registrations.
fn resolve_clsid_servers_for_hive(hive: RegistryHive, clsid: &str) -> Vec<(String, bool)> {
    let trimmed = clsid.trim();
    if !(trimmed.starts_with('{') && trimmed.ends_with('}')) {
        return Vec::new();
    }
    let mut lookups: Vec<(winreg::HKEY, u32, String, bool)> = Vec::new();
    if hive == RegistryHive::Hkcu {
        lookups.push((
            HKEY_CURRENT_USER,
            KEY_READ,
            format!(r"Software\Classes\CLSID\{trimmed}"),
            false,
        ));
        lookups.push((
            HKEY_CURRENT_USER,
            KEY_READ,
            format!(r"Software\Classes\WOW6432Node\CLSID\{trimmed}"),
            true,
        ));
    }
    lookups.push((
        HKEY_LOCAL_MACHINE,
        KEY_READ | KEY_WOW64_64KEY,
        format!(r"SOFTWARE\Classes\CLSID\{trimmed}"),
        false,
    ));
    lookups.push((
        HKEY_LOCAL_MACHINE,
        KEY_READ | KEY_WOW64_64KEY,
        format!(r"SOFTWARE\Classes\WOW6432Node\CLSID\{trimmed}"),
        true,
    ));

    let mut out = Vec::new();
    for (predef, flags, path, wow64_32) in lookups {
        let Ok(clsid_key) = RegKey::predef(predef).open_subkey_with_flags(&path, flags) else {
            continue;
        };
        if clsid_has_protected_metadata(&clsid_key) {
            return Vec::new();
        }
        for server_sub in ["InprocServer32", "LocalServer32"] {
            let Ok(srv) = clsid_key.open_subkey_with_flags(server_sub, flags) else {
                continue;
            };
            if clsid_server_is_managed_or_advertised(&srv, server_sub) {
                return Vec::new();
            }
            if let Ok(default_val) = srv.get_value::<String, _>("")
                && !default_val.trim().is_empty()
            {
                out.push((default_val, wow64_32));
            }
        }
    }
    out
}

fn is_builtin_shell_verb(verb: &str) -> bool {
    matches!(
        verb.to_ascii_lowercase().as_str(),
        "open"
            | "opennewprocess"
            | "opennewtab"
            | "explore"
            | "find"
            | "print"
            | "printto"
            | "properties"
            | "runas"
            | "runasuser"
            | "cmd"
            | "powershell"
            | "windowsterminal"
            | "pintohome"
            | "pintostartscreen"
            | "edit"
            | "play"
            | "preview"
            | "opendlg"
            | "updateencryptionsettings"
            | "manage"
            | "mount"
            | "eject"
            | "format"
    )
}

fn scan_context_menu_rule(ctx: &mut ScanCtx<'_>, cancel: &AtomicBool) {
    const HIVE_BASES: &[(RegistryHive, &str)] = &[
        (RegistryHive::Hkcu, r"Software\Classes"),
        (RegistryHive::Hklm, r"SOFTWARE\Classes"),
    ];
    const SHELL_ROOTS: &[&str] = &[
        "*",
        "Directory",
        r"Directory\Background",
        "Folder",
        "Drive",
        "AllFilesystemObjects",
    ];

    for &(hive, classes_base) in HIVE_BASES {
        for &shell_root in SHELL_ROOTS {
            if cancel.load(Ordering::Relaxed) {
                return;
            }

            let open_flags = if hive == RegistryHive::Hklm {
                KEY_READ | KEY_WOW64_64KEY
            } else {
                KEY_READ
            };

            // 2a. shell\<verb>\command
            let shell_sub = format!("{classes_base}\\{shell_root}\\shell");
            if let Ok(shell_key) = hive.root_key().open_subkey_with_flags(&shell_sub, open_flags) {
                for verb in shell_key.enum_keys().flatten() {
                    if is_builtin_shell_verb(&verb) {
                        continue;
                    }
                    let Ok(verb_key) = shell_key.open_subkey_with_flags(&verb, open_flags) else {
                        continue;
                    };
                    // Skip verbs handled via COM/UWP DelegateExecute or ExplorerCommandHandler.
                    if verb_key
                        .get_value::<String, _>("ExplorerCommandHandler")
                        .is_ok()
                    {
                        continue;
                    }
                    let Ok(cmd_key) = verb_key.open_subkey_with_flags("command", open_flags) else {
                        continue;
                    };
                    if cmd_key.get_value::<String, _>("DelegateExecute").is_ok() {
                        continue;
                    }
                    let Ok(cmd) = cmd_key.get_value::<String, _>("") else {
                        continue;
                    };
                    let Some(target) = extract_target_path_with_view(&cmd, false) else {
                        continue;
                    };
                    match ctx.check_missing_ex(&target, false, true) {
                        MissingCheck::MissingOnFixed(missing) => {
                            let label: String = verb_key
                                .get_value("")
                                .or_else(|_| verb_key.get_value("MUIVerb"))
                                .unwrap_or_default();
                            let label_clean = label.trim().trim_start_matches('@');
                            let explicit = (!label_clean.is_empty() && !label_clean.contains('\\'))
                                .then_some(label_clean);
                            ctx.push_item(
                                hive,
                                RegistryCategory::ContextMenu,
                                format!("{shell_sub}\\{verb}"),
                                RegistryTargetKind::WholeKey,
                                missing,
                                explicit,
                                format!("Comando de menu de contexto (\"{verb}\") aponta para executável ausente"),
                            );
                        }
                        MissingCheck::RemovableOrDisconnected => ctx.skipped_removable += 1,
                        MissingCheck::Exists | MissingCheck::NotLocalOrSkipped => {}
                    }
                }
            }

            // 2b. shellex\ContextMenuHandlers\<handler>
            let handlers_sub = format!(
                "{classes_base}\\{shell_root}\\shellex\\ContextMenuHandlers"
            );
            if let Ok(handlers_key) = hive
                .root_key()
                .open_subkey_with_flags(&handlers_sub, open_flags)
            {
                for handler in handlers_key.enum_keys().flatten() {
                    let Ok(h_key) = handlers_key.open_subkey_with_flags(&handler, open_flags) else {
                        continue;
                    };
                    let default_val: String = h_key.get_value("").unwrap_or_default();
                    let clsid = if default_val.trim().starts_with('{') {
                        default_val.trim().to_owned()
                    } else if handler.starts_with('{') && handler.ends_with('}') {
                        handler.clone()
                    } else {
                        continue;
                    };
                    let servers = resolve_clsid_servers_for_hive(hive, &clsid);
                    if servers.is_empty() {
                        continue;
                    }
                    let mut first_missing: Option<String> = None;
                    let mut all_missing = true;
                    for (raw_server, wow64_32) in servers {
                        let Some(target) = extract_target_path_with_view(&raw_server, wow64_32) else {
                            all_missing = false;
                            break;
                        };
                        match ctx.check_missing_ex(&target, wow64_32, true) {
                            MissingCheck::MissingOnFixed(missing) => {
                                if first_missing.is_none() {
                                    first_missing = Some(missing);
                                }
                            }
                            MissingCheck::RemovableOrDisconnected => {
                                ctx.skipped_removable += 1;
                                all_missing = false;
                                break;
                            }
                            MissingCheck::Exists | MissingCheck::NotLocalOrSkipped => {
                                all_missing = false;
                                break;
                            }
                        }
                    }
                    if all_missing
                        && let Some(missing) = first_missing
                    {
                        let explicit = (!handler.starts_with('{')).then_some(handler.as_str());
                        ctx.push_item(
                            hive,
                            RegistryCategory::ContextMenu,
                            format!("{handlers_sub}\\{handler}"),
                            RegistryTargetKind::WholeKey,
                            missing,
                            explicit,
                            format!(
                                "Extensão de menu de contexto (CLSID {clsid}) aponta para DLL ausente"
                            ),
                        );
                    }
                }
            }
        }
    }
}

// --- Rule 3: Dead Startup Entries ---

fn scan_startup_rule(ctx: &mut ScanCtx<'_>, cancel: &AtomicBool) {
    const RUN_KEYS: &[(RegistryHive, &str)] = &[
        (
            RegistryHive::Hkcu,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            RegistryHive::Hkcu,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
        (
            RegistryHive::Hkcu,
            r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        ),
        (
            RegistryHive::Hklm,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            RegistryHive::Hklm,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
        (
            RegistryHive::Hklm,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            RegistryHive::Hklm,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
        (
            RegistryHive::Hklm,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        ),
    ];

    for &(hive, subkey) in RUN_KEYS {
        if cancel.load(Ordering::Relaxed) {
            return;
        }
        let wow64_32 = subkey.to_ascii_lowercase().contains("wow6432node");
        let open_flags = if hive == RegistryHive::Hklm {
            KEY_READ | KEY_WOW64_64KEY
        } else {
            KEY_READ
        };
        let Ok(key) = hive.root_key().open_subkey_with_flags(subkey, open_flags) else {
            continue;
        };
        for (val_name, val) in key.enum_values().flatten() {
            if val_name.is_empty() {
                continue;
            }
            if !matches!(val.vtype, RegType::REG_SZ | RegType::REG_EXPAND_SZ) {
                continue;
            }
            let segs = audit::decode_reg_utf16_segments(&val.bytes, false);
            let Some(cmd) = segs.first() else {
                continue;
            };
            let Some(target) = extract_target_path_with_view(cmd, wow64_32) else {
                continue;
            };
            match ctx.check_missing_ex(&target, wow64_32, true) {
                MissingCheck::MissingOnFixed(missing) => {
                    ctx.push_item(
                        hive,
                        RegistryCategory::Startup,
                        subkey.to_owned(),
                        RegistryTargetKind::SingleValue(val_name.clone()),
                        missing,
                        None,
                        format!(
                            "Entrada de inicialização \"{val_name}\" aponta para arquivo ausente"
                        ),
                    );
                }
                MissingCheck::RemovableOrDisconnected => ctx.skipped_removable += 1,
                MissingCheck::Exists | MissingCheck::NotLocalOrSkipped => {}
            }
        }
    }
}

// --- Rule 4: App Paths & SharedDLLs ---

fn scan_app_paths_and_shared_dlls_rule(ctx: &mut ScanCtx<'_>, cancel: &AtomicBool) {
    const APP_PATHS: &[(RegistryHive, &str)] = &[
        (
            RegistryHive::Hkcu,
            r"Software\Microsoft\Windows\CurrentVersion\App Paths",
        ),
        (
            RegistryHive::Hklm,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
        ),
    ];

    for &(hive, root_subkey) in APP_PATHS {
        if cancel.load(Ordering::Relaxed) {
            return;
        }
        let open_flags = if hive == RegistryHive::Hklm {
            KEY_READ | KEY_WOW64_64KEY
        } else {
            KEY_READ
        };
        let Ok(root) = hive.root_key().open_subkey_with_flags(root_subkey, open_flags) else {
            continue;
        };
        for app_exe in root.enum_keys().flatten() {
            let Ok(sub) = root.open_subkey_with_flags(&app_exe, open_flags) else {
                continue;
            };
            let Ok(raw_path) = sub.get_value::<String, _>("") else {
                continue;
            };
            let Some(target) = extract_target_path_with_view(&raw_path, false) else {
                continue;
            };
            match ctx.check_missing_ex(&target, false, true) {
                MissingCheck::MissingOnFixed(missing) => {
                    ctx.push_item(
                        hive,
                        RegistryCategory::AppPathsShared,
                        format!("{root_subkey}\\{app_exe}"),
                        RegistryTargetKind::WholeKey,
                        missing,
                        None,
                        format!("Atalho App Paths (\"{app_exe}\") aponta para executável ausente"),
                    );
                }
                MissingCheck::RemovableOrDisconnected => ctx.skipped_removable += 1,
                MissingCheck::Exists | MissingCheck::NotLocalOrSkipped => {}
            }
        }
    }

    const SHARED_DLLS: &[(RegistryHive, &str)] = &[
        (
            RegistryHive::Hklm,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs",
        ),
        (
            RegistryHive::Hklm,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\SharedDLLs",
        ),
    ];

    for &(hive, subkey) in SHARED_DLLS {
        if cancel.load(Ordering::Relaxed) {
            return;
        }
        let wow64_32 = subkey.to_ascii_lowercase().contains("wow6432node");
        let Ok(key) = hive
            .root_key()
            .open_subkey_with_flags(subkey, KEY_READ | KEY_WOW64_64KEY)
        else {
            continue;
        };
        for (val_name, _) in key.enum_values().flatten() {
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            let Some(target) = extract_raw_file_path(&val_name, wow64_32) else {
                continue;
            };
            match ctx.check_missing_ex(&target, wow64_32, false) {
                MissingCheck::MissingOnFixed(missing) => {
                    ctx.push_item(
                        hive,
                        RegistryCategory::AppPathsShared,
                        subkey.to_owned(),
                        RegistryTargetKind::SingleValue(val_name),
                        missing,
                        None,
                        "Referência SharedDLLs para arquivo ausente em disco fixo".to_owned(),
                    );
                }
                MissingCheck::RemovableOrDisconnected => ctx.skipped_removable += 1,
                MissingCheck::Exists | MissingCheck::NotLocalOrSkipped => {}
            }
        }
    }
}

// --- Rule 5: COM (CLSID) & Applications ---

fn scan_applications_rule(ctx: &mut ScanCtx<'_>, cancel: &AtomicBool) {
    // 5a. Classes\Applications\<exe>\shell\open\command
    const APP_ROOTS: &[(RegistryHive, &str)] = &[
        (RegistryHive::Hkcu, r"Software\Classes\Applications"),
        (RegistryHive::Hklm, r"SOFTWARE\Classes\Applications"),
    ];

    for &(hive, root_subkey) in APP_ROOTS {
        if cancel.load(Ordering::Relaxed) {
            return;
        }
        let open_flags = if hive == RegistryHive::Hklm {
            KEY_READ | KEY_WOW64_64KEY
        } else {
            KEY_READ
        };
        let Ok(root) = hive.root_key().open_subkey_with_flags(root_subkey, open_flags) else {
            continue;
        };
        for app_name in root.enum_keys().flatten() {
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            let Ok(app_key) = root.open_subkey_with_flags(&app_name, open_flags) else {
                continue;
            };
            if app_key.get_value::<String, _>("IsHostApp").is_ok()
                || app_key.get_value::<String, _>("AppUserModelID").is_ok()
            {
                continue;
            }
            let Ok(shell_key) = app_key.open_subkey_with_flags("shell", open_flags) else {
                continue;
            };
            let mut first_missing: Option<String> = None;
            let mut all_verbs_missing = true;
            for verb in shell_key.enum_keys().flatten() {
                let Ok(verb_key) = shell_key.open_subkey_with_flags(&verb, open_flags) else {
                    continue;
                };
                if verb_key
                    .get_value::<String, _>("ExplorerCommandHandler")
                    .is_ok()
                {
                    all_verbs_missing = false;
                    break;
                }
                let Ok(cmd_key) = verb_key.open_subkey_with_flags("command", open_flags) else {
                    continue;
                };
                if cmd_key.get_value::<String, _>("DelegateExecute").is_ok() {
                    all_verbs_missing = false;
                    break;
                }
                let Ok(cmd) = cmd_key.get_value::<String, _>("") else {
                    continue;
                };
                if cmd.trim().is_empty() {
                    continue;
                }
                let Some(target) = extract_target_path_with_view(&cmd, false) else {
                    all_verbs_missing = false;
                    break;
                };
                match ctx.check_missing_ex(&target, false, true) {
                    MissingCheck::MissingOnFixed(missing) => {
                        if first_missing.is_none() {
                            first_missing = Some(missing);
                        }
                    }
                    MissingCheck::RemovableOrDisconnected => {
                        ctx.skipped_removable += 1;
                        all_verbs_missing = false;
                        break;
                    }
                    MissingCheck::Exists | MissingCheck::NotLocalOrSkipped => {
                        all_verbs_missing = false;
                        break;
                    }
                }
            }
            if all_verbs_missing
                && let Some(missing) = first_missing
            {
                ctx.push_item(
                    hive,
                    RegistryCategory::ComFileTypes,
                    format!("{root_subkey}\\{app_name}"),
                    RegistryTargetKind::WholeKey,
                    missing,
                    None,
                    format!(
                        "Associação de aplicativo (\"{app_name}\") aponta para executável ausente"
                    ),
                );
            }
        }
    }
}

fn scan_clsid_root(
    ctx: &mut ScanCtx<'_>,
    hive: RegistryHive,
    root_subkey: &str,
    cancel: &AtomicBool,
) {
    if cancel.load(Ordering::Relaxed) {
        return;
    }
    let wow64_32 = root_subkey.to_ascii_lowercase().contains("wow6432node");
    let open_flags = if hive == RegistryHive::Hklm {
        KEY_READ | KEY_WOW64_64KEY
    } else {
        KEY_READ
    };
    let Ok(root) = hive.root_key().open_subkey_with_flags(root_subkey, open_flags) else {
        return;
    };
    for clsid in root.enum_keys().flatten() {
        if cancel.load(Ordering::Relaxed) {
            return;
        }
        if !(clsid.starts_with('{') && clsid.ends_with('}')) {
            continue;
        }
        let Ok(clsid_key) = root.open_subkey_with_flags(&clsid, open_flags) else {
            continue;
        };
        if clsid_has_protected_metadata(&clsid_key) {
            continue;
        }

        let mut missing_found: Option<(String, &str)> = None;
        for server_sub in ["InprocServer32", "LocalServer32"] {
            let Ok(srv) = clsid_key.open_subkey_with_flags(server_sub, open_flags) else {
                continue;
            };
            // Skip .NET COM interop classes (including versioned subkeys) and MSI Darwin descriptors.
            if clsid_server_is_managed_or_advertised(&srv, server_sub) {
                missing_found = None;
                break;
            }
            let Ok(raw_srv) = srv.get_value::<String, _>("") else {
                continue;
            };
            if raw_srv.trim().is_empty() {
                continue;
            }
            // Fail-closed: if ANY server cannot be proven missing, preserve the entire CLSID.
            let Some(target) = extract_target_path_with_view(&raw_srv, wow64_32) else {
                missing_found = None;
                break;
            };
            match ctx.check_missing_ex(&target, wow64_32, true) {
                MissingCheck::MissingOnFixed(missing) => {
                    missing_found = Some((missing, server_sub));
                }
                MissingCheck::Exists | MissingCheck::NotLocalOrSkipped => {
                    // Valid, protected, or non-local server exists -> preserve CLSID.
                    missing_found = None;
                    break;
                }
                MissingCheck::RemovableOrDisconnected => {
                    ctx.skipped_removable += 1;
                    missing_found = None;
                    break;
                }
            }
        }

        if let Some((missing, server_sub)) = missing_found {
            ctx.push_item(
                hive,
                RegistryCategory::ComFileTypes,
                format!("{root_subkey}\\{clsid}"),
                RegistryTargetKind::WholeKey,
                missing,
                None,
                format!("Servidor COM {clsid} ({server_sub}) aponta para arquivo ausente"),
            );
        }
    }
}

// --- Rule 6: Firewall Rules & User-Mode Third-Party Services ---

fn parse_firewall_rule_field<'a>(rule: &'a str, key: &str) -> Option<&'a str> {
    for part in rule.split('|') {
        if let Some((k, v)) = part.split_once('=')
            && k.eq_ignore_ascii_case(key)
        {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn scan_firewall_and_services_rule(ctx: &mut ScanCtx<'_>, cancel: &AtomicBool) {
    // 6a. Windows Firewall rules referencing missing non-system executables.
    const FW_SUBKEY: &str =
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";
    if let Ok(fw_key) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(FW_SUBKEY, KEY_READ)
    {
        for (val_name, val) in fw_key.enum_values().flatten() {
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            if !matches!(val.vtype, RegType::REG_SZ | RegType::REG_EXPAND_SZ) {
                continue;
            }
            let segs = audit::decode_reg_utf16_segments(&val.bytes, false);
            let Some(rule_str) = segs.first() else {
                continue;
            };
            let Some(app_raw) = parse_firewall_rule_field(rule_str, "App") else {
                continue;
            };
            if app_raw.eq_ignore_ascii_case("System") {
                continue;
            }
            let Some(target) = extract_raw_file_path(app_raw, false) else {
                continue;
            };
            match ctx.check_missing_ex(&target, false, false) {
                MissingCheck::MissingOnFixed(missing) => {
                    let rule_name = parse_firewall_rule_field(rule_str, "Name")
                        .filter(|n| !n.starts_with('@'));
                    let label = rule_name.unwrap_or(&val_name);
                    ctx.push_item(
                        RegistryHive::Hklm,
                        RegistryCategory::FirewallServices,
                        FW_SUBKEY.to_owned(),
                        RegistryTargetKind::SingleValue(val_name.clone()),
                        missing,
                        rule_name,
                        format!("Regra de Firewall (\"{label}\") aponta para executável ausente"),
                    );
                }
                MissingCheck::RemovableOrDisconnected => ctx.skipped_removable += 1,
                MissingCheck::Exists | MissingCheck::NotLocalOrSkipped => {}
            }
        }
    }

    // 6b. Win32 third-party Services with dead ImagePath (never kernel/filesystem drivers).
    const SVC_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Services";
    if let Ok(svc_root) =
        RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(SVC_SUBKEY, KEY_READ)
    {
        for svc_name in svc_root.enum_keys().flatten() {
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            let Ok(svc_key) = svc_root.open_subkey_with_flags(&svc_name, KEY_READ) else {
                continue;
            };
            let svc_type: u32 = svc_key.get_value("Type").unwrap_or(0);
            // Strictly user-mode Win32 services (OWN_PROCESS = 0x10, SHARE_PROCESS = 0x20, + optional INTERACTIVE 0x100).
            if !matches!(svc_type, 0x10 | 0x20 | 0x110 | 0x120) {
                continue;
            }
            let Ok(img_raw) = svc_key.get_value::<String, _>("ImagePath") else {
                continue;
            };
            let Some(target) = extract_target_path_with_view(&img_raw, false) else {
                continue;
            };
            match ctx.check_missing_ex(&target, false, true) {
                MissingCheck::MissingOnFixed(missing) => {
                    let display: String = svc_key.get_value("DisplayName").unwrap_or_default();
                    let explicit = (!display.trim().is_empty() && !display.trim().starts_with('@'))
                        .then_some(display.trim());
                    ctx.push_item(
                        RegistryHive::Hklm,
                        RegistryCategory::FirewallServices,
                        format!("{SVC_SUBKEY}\\{svc_name}"),
                        RegistryTargetKind::WholeKey,
                        missing,
                        explicit,
                        format!("Serviço Win32 (\"{svc_name}\") aponta para executável ausente"),
                    );
                }
                MissingCheck::RemovableOrDisconnected => ctx.skipped_removable += 1,
                MissingCheck::Exists | MissingCheck::NotLocalOrSkipped => {}
            }
        }
    }
}

// --- Rule 7: Dead Path Caches (MuiCache, AppCompatFlags, Compatibility Assistant) ---
// NOTE: `HKLM\...\Installer\Folders` is intentionally NOT touched — it is Windows Installer's
// internal tracking database and mutating it can break repair/upgrade of active MSI packages.

fn strip_muicache_suffix(name: &str) -> &str {
    for suffix in [".FriendlyAppName", ".ApplicationCompany"] {
        if let Some(stripped) = name.strip_suffix(suffix) {
            return stripped;
        }
    }
    name
}

fn scan_path_caches_rule(ctx: &mut ScanCtx<'_>, cancel: &AtomicBool) {
    const CACHE_KEYS: &[(RegistryHive, &str, &str, bool)] = &[
        (
            RegistryHive::Hkcu,
            r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
            "Entrada MuiCache para executável removido",
            true,
        ),
        (
            RegistryHive::Hkcu,
            r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers",
            "Configuração AppCompatFlags para executável removido",
            false,
        ),
        (
            RegistryHive::Hkcu,
            r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store",
            "Histórico Compatibility Assistant para executável removido",
            false,
        ),
        (
            RegistryHive::Hkcu,
            r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Persisted",
            "Entrada Compatibility Assistant (Persisted) para executável removido",
            false,
        ),
        (
            RegistryHive::Hklm,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers",
            "Configuração AppCompatFlags (sistema) para executável removido",
            false,
        ),
    ];

    for &(hive, subkey, reason, is_muicache) in CACHE_KEYS {
        if cancel.load(Ordering::Relaxed) {
            return;
        }
        let Ok(key) = hive.root_key().open_subkey_with_flags(subkey, KEY_READ) else {
            continue;
        };
        for (val_name, _) in key.enum_values().flatten() {
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            if val_name.is_empty() || val_name.eq_ignore_ascii_case("LangID") {
                continue;
            }
            let raw_path = if is_muicache {
                strip_muicache_suffix(&val_name)
            } else {
                val_name.as_str()
            };
            let Some(target) = extract_raw_file_path(raw_path, false) else {
                continue;
            };
            match ctx.check_missing_ex(&target, false, false) {
                MissingCheck::MissingOnFixed(missing) => {
                    ctx.push_item(
                        hive,
                        RegistryCategory::PathCaches,
                        subkey.to_owned(),
                        RegistryTargetKind::SingleValue(val_name),
                        missing,
                        None,
                        reason.to_owned(),
                    );
                }
                MissingCheck::RemovableOrDisconnected => ctx.skipped_removable += 1,
                MissingCheck::Exists | MissingCheck::NotLocalOrSkipped => {}
            }
        }
    }
}

// --- Rule 8: IFEO Security Alert ---

fn is_known_benign_debugger(path_or_cmd: &str) -> bool {
    let trimmed = path_or_cmd.trim();
    if trimmed.is_empty() {
        return false;
    }
    let exe_token = if let Some(p) = extract_target_path(trimmed) {
        p
    } else if let Some(after_quote) = trimmed.strip_prefix('"') {
        after_quote
            .split('"')
            .next()
            .unwrap_or("")
            .trim()
            .to_owned()
    } else {
        trimmed
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim()
            .to_owned()
    };
    let file_name = Path::new(&exe_token)
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let stem = file_name.strip_suffix(".exe").unwrap_or(&file_name);
    matches!(
        stem,
        "vsjitdebugger"
            | "ntsd"
            | "windbg"
            | "windbgx"
            | "cdb"
            | "kd"
            | "procexp"
            | "procexp64"
            | "procmon"
            | "procmon64"
            | "processhacker"
            | "systeminformer"
            | "drwtsn32"
            | "dwwin"
    )
}

fn scan_ifeo_security_rule(ctx: &mut ScanCtx<'_>, cancel: &AtomicBool) {
    const IFEO_ROOTS: &[&str] = &[
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
    ];

    for &root_subkey in IFEO_ROOTS {
        if cancel.load(Ordering::Relaxed) {
            return;
        }
        let Ok(root) =
            RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(root_subkey, KEY_READ)
        else {
            continue;
        };
        for exe_name in root.enum_keys().flatten() {
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            if exe_name.eq_ignore_ascii_case("Your Image File Name Here without a path") {
                continue;
            }
            let Ok(sub) = root.open_subkey_with_flags(&exe_name, KEY_READ) else {
                continue;
            };
            let Ok(debugger) = sub.get_value::<String, _>("Debugger") else {
                continue;
            };
            let dbg_trimmed = debugger.trim();
            if dbg_trimmed.is_empty() {
                continue;
            }

            let target_opt = extract_target_path(dbg_trimmed);
            let target_missing = target_opt
                .as_deref()
                .map(|t| ctx.check_missing_ex(t, false, true));

            let reason = match target_missing {
                Some(MissingCheck::MissingOnFixed(ref missing)) => Some((
                    missing.clone(),
                    format!(
                        "Debugger IFEO aponta para arquivo ausente — impede \"{exe_name}\" de abrir"
                    ),
                )),
                Some(MissingCheck::RemovableOrDisconnected) => {
                    ctx.skipped_removable += 1;
                    None
                }
                _ if is_known_benign_debugger(dbg_trimmed) => None,
                _ => Some((
                    dbg_trimmed.to_owned(),
                    format!(
                        "Redirecionamento IFEO ativo: \"{exe_name}\" redirecionado para \"{dbg_trimmed}\""
                    ),
                )),
            };

            if let Some((target_display, reason_text)) = reason {
                let stem = Path::new(&exe_name)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&exe_name);
                ctx.push_item(
                    RegistryHive::Hklm,
                    RegistryCategory::SecurityIfeo,
                    format!("{root_subkey}\\{exe_name}"),
                    RegistryTargetKind::SingleValue("Debugger".to_owned()),
                    target_display,
                    Some(stem),
                    reason_text,
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::orphans::{Confidence, OrphanFolder, OrphanGroup};

    #[test]
    fn extracts_paths_from_registry_commands_and_icons() {
        assert_eq!(
            extract_target_path(r#""C:\Program Files\Acme\app.exe" --silent"#).as_deref(),
            Some(r"C:\Program Files\Acme\app.exe")
        );
        assert_eq!(
            extract_target_path(r#"@C:\Tools\Cool\shell.dll,-101"#).as_deref(),
            Some(r"C:\Tools\Cool\shell.dll")
        );
        assert_eq!(
            extract_target_path(r#"!C:\Apps\Updater\run.exe /bg"#).as_deref(),
            Some(r"C:\Apps\Updater\run.exe")
        );
        assert_eq!(
            extract_target_path(r#"C:\Apps\MyApp\icon.ico,0"#).as_deref(),
            Some(r"C:\Apps\MyApp\icon.ico")
        );
        assert_eq!(
            extract_target_path(r"@{Microsoft.WindowsTerminal_1.0\Resources\App}"),
            None
        );
        assert_eq!(extract_target_path(r"\\fileserver\share\tool.exe"), None);
        assert_eq!(extract_target_path(r"https://example.com/app"), None);
        assert_eq!(extract_target_path(r"SIGN.MEDIA=1234 C:\foo.exe"), None);
    }

    #[test]
    fn exclusions_guard_modern_windows_store_winrt_dotnet_and_shell() {
        assert!(is_excluded_registry_item(
            r"HKCU\Software\Classes\AppX12345\Shell\open\command",
            "",
            r"C:\Program Files\WindowsApps\Foo\app.exe"
        ));
        assert!(is_excluded_registry_item(
            r"HKLM\SOFTWARE\Classes\ActivatableClasses\Package\Foo",
            "",
            ""
        ));
        assert!(is_excluded_registry_item(
            r"HKLM\SOFTWARE\Classes\CLSID\{00021401-0000-0000-C000-000000000046}",
            "",
            ""
        ));
        assert!(is_excluded_registry_item(
            r"HKCU\Software\Classes\CLSID\{11111111-1111-1111-1111-111111111111}",
            "",
            r"C:\Windows\System32\mscoree.dll"
        ));
        assert!(is_excluded_registry_item(
            r"HKLM\SYSTEM\CurrentControlSet\Services\VSS",
            "",
            ""
        ));
        assert!(is_excluded_registry_item(
            r"HKCU\Software\Classes\VirtualStore\MACHINE\SOFTWARE\Acme",
            "",
            ""
        ));
        assert!(!is_excluded_registry_item(
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "DeadApp",
            r"C:\Apps\DeadApp\dead.exe"
        ));
    }

    #[test]
    fn removable_or_disconnected_drive_is_never_flagged_missing() {
        let cache = DriveStatusCache::with_fixed_letters(&['C']);
        // Q: is not in fixed connected drives -> RemovableOrDisconnected, never MissingOnFixed!
        assert_eq!(
            check_path_missing(&cache, r"Q:\Games\MissingGame\game.exe"),
            MissingCheck::RemovableOrDisconnected
        );
        // System path is always skipped.
        assert_eq!(
            check_path_missing(&cache, r"C:\Windows\System32\definitely_not_here_xyz.dll"),
            MissingCheck::NotLocalOrSkipped
        );
        // Non-existent path on connected fixed C: drive IS confirmed missing.
        assert_eq!(
            check_path_missing(&cache, r"C:\__rastro_nonexistent_test_dir_98765__\app.exe"),
            MissingCheck::MissingOnFixed(
                r"C:\__rastro_nonexistent_test_dir_98765__\app.exe".to_owned()
            )
        );
    }

    #[test]
    fn infers_origin_and_correlates_with_orphan_groups() {
        let (key, name) = infer_origin(
            None,
            r"C:\Users\alice\AppData\Local\AcmeStudio\bin\acme.exe",
        );
        assert_eq!(key, "acmestudio");
        assert_eq!(name, "AcmeStudio");

        let (temp_key, temp_name) =
            infer_origin(None, r"C:\Users\alice\AppData\Local\Temp\is-123\setup.exe");
        assert_eq!(temp_key, "arquivostemporarios");
        assert_eq!(temp_name, "Arquivos temporários");

        let orphans = OrphanReport {
            groups: vec![OrphanGroup {
                key: "acmestudio".to_owned(),
                display_name: "AcmeStudio".to_owned(),
                folders: vec![OrphanFolder {
                    path: PathBuf::from(r"C:\Users\alice\AppData\Local\AcmeStudio"),
                    location_label: "AppData\\Local".to_owned(),
                    bytes: 42_000_000,
                    files: 12,
                    saves: 0,
                    has_exe: false,
                    last_modified: 0,
                    preview: Vec::new(),
                    maybe_installed: false,
                }],
                total_bytes: 42_000_000,
                total_files: 12,
                total_saves: 0,
                has_exe: false,
                last_modified: 0,
                confidence: Confidence::Likely,
                reason: "Sem programa correspondente".to_owned(),
                vendor_container: None,
            }],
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

        let reg = RegistryAuditReport {
            items: vec![
                DeadRegistryItem {
                    id: "hkcu|run|acme".to_owned(),
                    hive: RegistryHive::Hkcu,
                    category: RegistryCategory::Startup,
                    path: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".to_owned(),
                    subkey: r"Software\Microsoft\Windows\CurrentVersion\Run".to_owned(),
                    value_name: "Acme".to_owned(),
                    target_kind: RegistryTargetKind::SingleValue("Acme".to_owned()),
                    missing_target: r"C:\Users\alice\AppData\Local\AcmeStudio\bin\acme.exe"
                        .to_owned(),
                    origin_key: "acmestudio".to_owned(),
                    origin_name: "AcmeStudio".to_owned(),
                    reason: "Executável ausente".to_owned(),
                    safe_to_clean_hkcu: true,
                    safe_to_clean_hklm: false,
                },
                DeadRegistryItem {
                    id: "hklm|fw|acme".to_owned(),
                    hive: RegistryHive::Hklm,
                    category: RegistryCategory::FirewallServices,
                    path: r"HKLM\SYSTEM\...\FirewallRules".to_owned(),
                    subkey: r"SYSTEM\...\FirewallRules".to_owned(),
                    value_name: "{1}".to_owned(),
                    target_kind: RegistryTargetKind::SingleValue("{1}".to_owned()),
                    missing_target: r"C:\Program Files\AcmeStudio\acme.exe".to_owned(),
                    origin_key: "acmestudio".to_owned(),
                    origin_name: "AcmeStudio".to_owned(),
                    reason: "Regra morta".to_owned(),
                    safe_to_clean_hkcu: false,
                    safe_to_clean_hklm: true,
                },
            ],
            skipped_removable: 0,
            skipped_excluded: 0,
            skipped_ignored: 0,
            elapsed_ms: 10,
        };

        let corr = correlate_orphans_and_registry(&orphans, &reg);
        assert_eq!(corr.orphan_to_reg_count.get("acmestudio"), Some(&2));
        assert_eq!(
            corr.orphan_to_reg_origin.get("acmestudio").map(String::as_str),
            Some("acmestudio")
        );
        assert_eq!(
            corr.reg_origin_to_orphan.get("acmestudio"),
            Some(&("acmestudio".to_owned(), 1, 42_000_000))
        );
    }

    #[test]
    fn refuses_hklm_and_protected_items_in_clean_hkcu() {
        let dir = audit::test_dir().join(format!("rastro-reg-refuse-{}", std::process::id()));
        let hklm_item = DeadRegistryItem {
            id: "hklm|test|1".to_owned(),
            hive: RegistryHive::Hklm,
            category: RegistryCategory::Startup,
            path: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_owned(),
            subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_owned(),
            value_name: "Fake".to_owned(),
            target_kind: RegistryTargetKind::SingleValue("Fake".to_owned()),
            missing_target: r"C:\Missing\fake.exe".to_owned(),
            origin_key: "missing".to_owned(),
            origin_name: "Missing".to_owned(),
            reason: "Teste".to_owned(),
            safe_to_clean_hkcu: false,
            safe_to_clean_hklm: true,
        };
        assert!(clean_hkcu_items(&[hklm_item], &dir).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[ignore = "cria e apaga uma chave de teste no HKCU real; rode com --ignored"]
    fn end_to_end_hkcu_backup_clean_and_lossless_restore() {
        let pid = std::process::id();
        let base_sub = format!(r"Software\RastroUnitTest_{pid}\Sandbox");
        let child_sub = format!(r"{base_sub}\DeadWholeKey");
        let nested_sub = format!(r"{child_sub}\Nested");
        let shared_sub = format!(r"{base_sub}\SharedContainer");
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);

        // Ensure clean slate.
        let _ = hkcu.delete_subkey_all(format!(r"Software\RastroUnitTest_{pid}"));

        // Seed test keys & multiple value types (REG_SZ, REG_DWORD, REG_BINARY).
        let (child_key, _) = hkcu.create_subkey(&child_sub).unwrap();
        child_key.set_value("", &"C:\\Missing\\app.exe").unwrap();
        child_key.set_value("Count", &42u32).unwrap();
        let (nested_key, _) = hkcu.create_subkey(&nested_sub).unwrap();
        let bin_val = RegValue {
            bytes: vec![0xDE, 0xAD, 0xBE, 0xEF],
            vtype: RegType::REG_BINARY,
        };
        nested_key.set_raw_value("Blob", &bin_val).unwrap();

        let (shared_key, _) = hkcu.create_subkey(&shared_sub).unwrap();
        shared_key
            .set_value("DeadValue", &"C:\\Missing\\dead.exe")
            .unwrap();
        shared_key
            .set_value("AliveValue", &"C:\\Keep\\alive.exe")
            .unwrap();

        let items = vec![
            DeadRegistryItem {
                id: "hkcu|test|whole".to_owned(),
                hive: RegistryHive::Hkcu,
                category: RegistryCategory::AppPathsShared,
                path: format!("HKCU\\{child_sub}"),
                subkey: child_sub.clone(),
                value_name: String::new(),
                target_kind: RegistryTargetKind::WholeKey,
                missing_target: r"C:\Missing\app.exe".to_owned(),
                origin_key: "missing".to_owned(),
                origin_name: "Missing".to_owned(),
                reason: "Teste chave inteira".to_owned(),
                safe_to_clean_hkcu: true,
                safe_to_clean_hklm: false,
            },
            DeadRegistryItem {
                id: "hkcu|test|val".to_owned(),
                hive: RegistryHive::Hkcu,
                category: RegistryCategory::PathCaches,
                path: format!("HKCU\\{shared_sub}"),
                subkey: shared_sub.clone(),
                value_name: "DeadValue".to_owned(),
                target_kind: RegistryTargetKind::SingleValue("DeadValue".to_owned()),
                missing_target: r"C:\Missing\dead.exe".to_owned(),
                origin_key: "missing".to_owned(),
                origin_name: "Missing".to_owned(),
                reason: "Teste valor único".to_owned(),
                safe_to_clean_hkcu: true,
                safe_to_clean_hklm: false,
            },
        ];

        let dir = audit::test_dir().join(format!("rastro-reg-e2e-{pid}"));
        let _ = fs::remove_dir_all(&dir);
        let res = clean_hkcu_items(&items, &dir).expect("clean_hkcu_items should succeed");
        assert_eq!(res.removed_ids.len(), 2);
        assert!(res.failed.is_empty());
        assert!(res.backup_json.exists());
        assert!(res.backup_reg.exists());

        // Verify deletions happened accurately without touching sibling AliveValue!
        assert!(hkcu.open_subkey(&child_sub).is_err());
        let shared_after = hkcu.open_subkey(&shared_sub).unwrap();
        assert!(shared_after.get_value::<String, _>("DeadValue").is_err());
        assert_eq!(
            shared_after.get_value::<String, _>("AliveValue").unwrap(),
            r"C:\Keep\alive.exe"
        );

        // Verify .reg backup starts with UTF-16LE BOM.
        let reg_bytes = fs::read(&res.backup_reg).unwrap();
        assert_eq!(&reg_bytes[..2], &[0xFF, 0xFE]);

        // Verify list_backups finds it.
        let backups = list_backups(&dir);
        assert_eq!(backups.len(), 1);
        assert!(backups[0].restored_at.is_none());

        // Restore with 1 click!
        let restored = restore_backup(&res.backup_json).expect("restore_backup should succeed");
        // The shared container still existed, so only the deleted key and its child are new.
        assert_eq!(restored.keys_restored, 2);
        assert_eq!(restored.values_restored, 4);
        assert_eq!(restored.skipped, 0);

        // Verify every key, subkey, string, DWORD, and binary value returned identically!
        let child_restored = hkcu.open_subkey(&child_sub).unwrap();
        assert_eq!(
            child_restored.get_value::<String, _>("").unwrap(),
            r"C:\Missing\app.exe"
        );
        assert_eq!(child_restored.get_value::<u32, _>("Count").unwrap(), 42);
        let nested_restored = hkcu.open_subkey(&nested_sub).unwrap();
        let blob_restored = nested_restored.get_raw_value("Blob").unwrap();
        assert_eq!(blob_restored.vtype, RegType::REG_BINARY);
        assert_eq!(blob_restored.bytes, vec![0xDE, 0xAD, 0xBE, 0xEF]);
        let shared_restored = hkcu.open_subkey(&shared_sub).unwrap();
        assert_eq!(
            shared_restored
                .get_value::<String, _>("DeadValue")
                .unwrap(),
            r"C:\Missing\dead.exe"
        );

        // A second restore finds everything in place and overwrites nothing, even data that
        // changed in the meantime.
        hkcu.open_subkey_with_flags(&child_sub, KEY_SET_VALUE)
            .unwrap()
            .set_value("Count", &7u32)
            .unwrap();
        let again = restore_backup(&res.backup_json).expect("second restore should succeed");
        assert_eq!(again.keys_restored, 0);
        assert_eq!(again.values_restored, 0);
        // Whole key + its child (skipped with it) + the single value that exists again.
        assert_eq!(again.skipped, 3);
        assert_eq!(child_restored.get_value::<u32, _>("Count").unwrap(), 7);

        // Cleanup test artifacts in HKCU and temp dir.
        let _ = hkcu.delete_subkey_all(format!(r"Software\RastroUnitTest_{pid}"));
        let _ = fs::remove_dir_all(&dir);
    }

    fn hkcu_node(subkey: &str, whole_key: bool, partial: bool, values: &[(&str, u32)]) -> SavedKeyNode {
        SavedKeyNode {
            hive: "HKCU".into(),
            subkey: subkey.into(),
            whole_key,
            values: values
                .iter()
                .map(|(name, v)| SavedValue {
                    name: (*name).into(),
                    vtype: 4,
                    bytes: v.to_le_bytes().to_vec(),
                })
                .collect(),
            partial,
        }
    }

    #[test]
    fn restore_never_overwrites_newer_keys_values_or_existing_com_classes() {
        let pid = std::process::id();
        let base = format!(r"Software\RastroUnitTestRestore_{pid}");
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let _ = hkcu.delete_subkey_all(&base);

        // A key that came back (e.g. reinstalled) with newer data.
        let reinstalled = format!(r"{base}\Uninstall\Reinstalled");
        let (k, _) = hkcu.create_subkey(&reinstalled).unwrap();
        k.set_value("Version", &2u32).unwrap();
        // A key whose deletion stopped halfway: one value is still there.
        let half = format!(r"{base}\Uninstall\HalfDeleted");
        let (k, _) = hkcu.create_subkey(&half).unwrap();
        k.set_value("Kept", &1u32).unwrap();
        // A registered COM class; the backup would add a server to it.
        let clsid = format!(r"{base}\Classes\CLSID\{{11111111-2222-3333-4444-555555555555}}");
        let (k, _) = hkcu.create_subkey(&clsid).unwrap();
        k.set_value("", &"Real class").unwrap();
        // A shared container holding a value that changed since the backup.
        let run = format!(r"{base}\Run");
        let (k, _) = hkcu.create_subkey(&run).unwrap();
        k.set_value("Changed", &9u32).unwrap();

        let nodes = vec![
            hkcu_node(&reinstalled, true, false, &[("Version", 1), ("OldOnly", 1)]),
            hkcu_node(&format!(r"{reinstalled}\Child"), true, false, &[("A", 1)]),
            hkcu_node(&half, true, true, &[("Kept", 5), ("Lost", 6)]),
            hkcu_node(&format!(r"{half}\Sub"), true, true, &[("B", 2)]),
            hkcu_node(&format!(r"{clsid}\InprocServer32"), true, true, &[("ThreadingModel", 1)]),
            hkcu_node(&run, false, false, &[("Changed", 1), ("Gone", 3)]),
            hkcu_node(&format!(r"{base}\Uninstall\Deleted"), true, false, &[("X", 4)]),
        ];
        let counts = apply_restore_nodes(&hkcu, "HKCU", &nodes, 0).unwrap();

        // Newer data untouched: the reinstalled key, its would-be child, the COM class, `Changed`.
        let k = hkcu.open_subkey(&reinstalled).unwrap();
        assert_eq!(k.get_value::<u32, _>("Version").unwrap(), 2);
        assert!(k.get_raw_value("OldOnly").is_err());
        assert!(hkcu.open_subkey(format!(r"{reinstalled}\Child")).is_err());
        assert!(hkcu.open_subkey(format!(r"{clsid}\InprocServer32")).is_err());
        let k = hkcu.open_subkey(&run).unwrap();
        assert_eq!(k.get_value::<u32, _>("Changed").unwrap(), 9);
        assert_eq!(k.get_value::<u32, _>("Gone").unwrap(), 3);
        // The half-deleted key is completed without touching what survived.
        let k = hkcu.open_subkey(&half).unwrap();
        assert_eq!(k.get_value::<u32, _>("Kept").unwrap(), 1);
        assert_eq!(k.get_value::<u32, _>("Lost").unwrap(), 6);
        assert_eq!(
            hkcu.open_subkey(format!(r"{half}\Sub")).unwrap().get_value::<u32, _>("B").unwrap(),
            2
        );
        // A key that is really gone comes back.
        assert_eq!(
            hkcu.open_subkey(format!(r"{base}\Uninstall\Deleted"))
                .unwrap()
                .get_value::<u32, _>("X")
                .unwrap(),
            4
        );

        assert_eq!(
            counts,
            RestoreCounts {
                // HalfDeleted\Sub and Deleted.
                keys_restored: 2,
                // Lost, B, Gone, X.
                values_restored: 4,
                // Reinstalled, its Child, the CLSID server, Kept, Changed.
                skipped: 5,
            }
        );
        let _ = hkcu.delete_subkey_all(&base);
    }

    fn dead_hklm_item(subkey: &str) -> DeadRegistryItem {
        DeadRegistryItem {
            id: format!("hklm|{subkey}"),
            hive: RegistryHive::Hklm,
            category: RegistryCategory::Uninstall,
            path: format!(r"HKLM\{subkey}"),
            subkey: subkey.to_owned(),
            value_name: String::new(),
            target_kind: RegistryTargetKind::WholeKey,
            missing_target: r"C:\Missing\app.exe".to_owned(),
            origin_key: "missing".to_owned(),
            origin_name: "Missing".to_owned(),
            reason: "Teste".to_owned(),
            safe_to_clean_hkcu: false,
            safe_to_clean_hklm: true,
        }
    }

    fn hklm_node(subkey: &str, partial: bool) -> SavedKeyNode {
        SavedKeyNode {
            hive: "HKLM".into(),
            subkey: subkey.into(),
            whole_key: true,
            values: vec![SavedValue {
                name: "DisplayName".into(),
                vtype: 1,
                bytes: vec![0x41, 0, 0, 0],
            }],
            partial,
        }
    }

    #[test]
    fn hklm_answer_lost_after_launch_keeps_every_snapshot_in_the_backup() {
        let a = dead_hklm_item(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\DeadA");
        let b = dead_hklm_item(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\DeadB");
        let sent = vec![
            (&a, vec![hklm_node(&a.subkey, false)]),
            (&b, vec![hklm_node(&b.subkey, false), hklm_node(&format!(r"{}\Sub", b.subkey), false)]),
        ];

        // Broken pipe or helper crash after the request was sent: nothing can be assumed.
        for answer in [
            Err(ElevateError::OutcomeUnknown("Canal elevado encerrou.".into())),
            Ok(HelperResponse::RestoreResult {
                keys_restored: 0,
                values_restored: 0,
                skipped: 0,
            }),
        ] {
            let fold = fold_hklm_answer(answer, &sent);
            assert!(fold.untouched.is_none());
            assert_eq!(fold.unconfirmed, 2);
            assert_eq!(fold.partial_items, 2);
            assert!(fold.removed_ids.is_empty());
            assert_eq!(fold.kept_nodes.len(), 3);
            assert!(fold.kept_nodes.iter().all(|n| n.partial));
            assert_eq!(fold.failed.len(), 1);
            assert!(fold.failed[0].1.contains("backup foi mantido"));
        }

        // Provably untouched: UAC declined, or a failure before the request was sent.
        let fold = fold_hklm_answer(Err(ElevateError::Cancelled), &sent);
        assert_eq!(fold.uac_cancelled, 2);
        assert!(fold.untouched.is_some() && fold.kept_nodes.is_empty());
        let fold = fold_hklm_answer(Err(ElevateError::Failed("antes".into())), &sent);
        assert_eq!(fold.untouched.as_deref(), Some("antes"));
        assert!(fold.kept_nodes.is_empty() && fold.unconfirmed == 0);

        // Answered: removed keys and half-deleted keys stay, untouched ones are dropped.
        let fold = fold_hklm_answer(
            Ok(HelperResponse::CleanResult {
                removed_ids: vec![a.id.clone()],
                removed_nodes: vec![hklm_node(&a.subkey, false)],
                partial_nodes: vec![hklm_node(&b.subkey, true)],
                failed: vec![(b.path.clone(), "interrompida".into())],
            }),
            &sent,
        );
        assert_eq!(fold.removed_ids, vec![a.id.clone()]);
        assert_eq!(fold.partial_items, 1);
        assert_eq!(fold.kept_nodes.len(), 2);
        assert!(fold.kept_nodes[1].partial);
        assert_eq!(fold.unconfirmed, 0);
    }

    #[test]
    fn hklm_part_of_a_backup_is_restored_only_from_the_protected_copy() {
        let dir = audit::test_dir().join(format!("rastro-reg-noid-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut node = hklm_node(r"SYSTEM\CurrentControlSet\Services\EvilSvc", false);
        node.values.push(SavedValue {
            name: "ImagePath".into(),
            vtype: 2,
            bytes: "C:\\Users\\Public\\evil.exe\0"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect(),
        });
        let forged = |id: Option<&str>| RegistryBackup {
            schema: BACKUP_SCHEMA,
            created_at: 1,
            description: "Forjado".into(),
            reg_file_name: "x.reg".into(),
            items_requested: 1,
            restored_at: None,
            hklm_backup_id: id.map(str::to_owned),
            nodes: vec![node.clone()],
        };
        // Without a well-formed id of the helper's own copy, nothing is restored and no
        // elevation is requested.
        for id in [None, Some(r"..\..\Run"), Some("not-hex")] {
            let path = dir.join("forjado.json");
            fs::write(&path, serde_json::to_vec(&forged(id)).unwrap()).unwrap();
            let err = restore_backup(&path).unwrap_err();
            assert!(err.contains("cópia protegida"), "{err}");
        }
        let _ = fs::remove_dir_all(&dir);

        // Kernel and file system drivers are never restored, even from the protected copy.
        let mut driver = hklm_node(r"SYSTEM\CurrentControlSet\Services\DeadSvc", false);
        driver.values = vec![SavedValue {
            name: "Type".into(),
            vtype: 4,
            bytes: 1u32.to_le_bytes().to_vec(),
        }];
        assert!(is_allowed_hklm_restore_node(&driver).is_err());
        driver.values[0].bytes = 2u32.to_le_bytes().to_vec();
        assert!(is_allowed_hklm_restore_node(&driver).is_err());
        driver.values[0].bytes = 0x10u32.to_le_bytes().to_vec();
        assert!(is_allowed_hklm_restore_node(&driver).is_ok());
    }

    #[test]
    fn hklm_allowlist_guards_protected_keys_and_backup_formats_both_hives() {
        // Allowed HKLM dead-reference targets:
        assert!(is_allowed_hklm_clean_target(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Steam App 1361210",
            "",
            &RegistryTargetKind::WholeKey,
            r"D:\SteamLibrary\steamapps\common\Darktide"
        ).is_ok());
        assert!(is_allowed_hklm_clean_target(
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules",
            "{dead-rule-guid}",
            &RegistryTargetKind::SingleValue("{dead-rule-guid}".into()),
            r"D:\Games\RocketLeague\RocketLeague.exe"
        ).is_ok());
        assert!(is_allowed_hklm_clean_target(
            r"SOFTWARE\Classes\CLSID\{11111111-2222-3333-4444-555555555555}",
            "",
            &RegistryTargetKind::WholeKey,
            r"C:\Apps\DeadTool\ext.dll"
        ).is_ok());
        assert!(is_allowed_hklm_clean_target(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            "DeadApp",
            &RegistryTargetKind::SingleValue("DeadApp".into()),
            r"C:\Apps\DeadApp\app.exe"
        ).is_ok());

        // Strictly forbidden HKLM targets (IFEO, parent container, SAM/SECURITY, kernel, protected):
        assert!(is_allowed_hklm_clean_target(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe",
            "Debugger",
            &RegistryTargetKind::SingleValue("Debugger".into()),
            r"C:\Bad\dbg.exe"
        ).is_err());
        assert!(is_allowed_hklm_clean_target(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            "",
            &RegistryTargetKind::WholeKey,
            r"C:\Missing\app.exe"
        ).is_err());
        assert!(is_allowed_hklm_clean_target(
            r"SECURITY\Policy",
            "",
            &RegistryTargetKind::WholeKey,
            r"C:\Missing\app.exe"
        ).is_err());
        assert!(is_allowed_hklm_clean_target(
            r"SYSTEM\CurrentControlSet\Control\Session Manager",
            "BootExecute",
            &RegistryTargetKind::SingleValue("BootExecute".into()),
            r"C:\Missing\app.exe"
        ).is_err());
        assert!(is_allowed_hklm_clean_target(
            r"SOFTWARE\Classes\CLSID\{00021401-0000-0000-C000-000000000046}",
            "",
            &RegistryTargetKind::WholeKey,
            r"C:\Missing\lnk.dll"
        ).is_err());

        // Backup formatter writes both HKCU and HKLM valid .reg blocks.
        let backup = RegistryBackup {
            schema: BACKUP_SCHEMA,
            created_at: 1_700_000_000,
            description: "Teste misto".into(),
            reg_file_name: "test.reg".into(),
            items_requested: 2,
            restored_at: None,
            hklm_backup_id: None,
            nodes: vec![
                SavedKeyNode {
                    hive: "HKCU".into(),
                    subkey: r"Software\Acme".into(),
                    whole_key: false,
                    values: vec![SavedValue {
                        name: "A".into(),
                        vtype: 4,
                        bytes: 1u32.to_le_bytes().to_vec(),
                    }],
                    partial: false,
                },
                SavedKeyNode {
                    hive: "HKLM".into(),
                    subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\DeadGame".into(),
                    whole_key: true,
                    values: vec![SavedValue {
                        name: "Count".into(),
                        vtype: 4,
                        bytes: 7u32.to_le_bytes().to_vec(),
                    }],
                    partial: false,
                },
            ],
        };
        let reg_txt = format_backup_reg(&backup);
        assert!(reg_txt.contains("[HKEY_CURRENT_USER\\Software\\Acme]"));
        assert!(reg_txt.contains(
            "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\DeadGame]"
        ));
    }

    #[test]
    fn installer_folders_edge_components_and_active_installed_apps_are_protected() {
        // Windows Installer internal metadata (`Installer\Folders`) must NEVER be in HKLM allowlist.
        assert!(
            is_allowed_hklm_clean_target(
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\Folders",
                r"C:\AMD\Chipset_Software\Binaries\PCI Driver\",
                &RegistryTargetKind::SingleValue(
                    r"C:\AMD\Chipset_Software\Binaries\PCI Driver\".into()
                ),
                r"C:\AMD\Chipset_Software\Binaries\PCI Driver",
            )
            .is_err()
        );

        // OS-managed Microsoft Edge / EdgeUpdate / EdgeWebView must be protected.
        assert!(is_protected_target_path(
            r"C:\Program Files (x86)\Microsoft\EdgeUpdate\1.3.327.25\psmachine_64.dll"
        ));
        assert!(is_protected_target_path(
            r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\157.0.4341.60\msedgewebview2.exe"
        ));
        assert!(is_protected_target_path(
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
        ));

        // COM/CLSID pointing inside a currently installed program's folder must be skipped.
        let ignored = BTreeSet::new();
        let installed_roots = vec![r"C:\Program Files (x86)\Steam\steamapps\common\OBS Studio".to_owned()];
        let mut ctx = ScanCtx::new(
            DriveStatusCache::with_fixed_letters(&['C']),
            &ignored,
            &installed_roots,
        );
        ctx.push_item(
            RegistryHive::Hklm,
            RegistryCategory::ComFileTypes,
            r"SOFTWARE\Classes\CLSID\{A3FCE0F5-3493-419F-958A-ABA1250EC20B}".into(),
            RegistryTargetKind::WholeKey,
            r"C:\Program Files (x86)\Steam\steamapps\common\OBS Studio\data\obs-plugins\win-dshow\obs-virtualcam-module64.dll".into(),
            None,
            "OBS VirtualCam".into(),
        );
        assert!(ctx.items.is_empty());
        assert_eq!(ctx.skipped_excluded, 1);
    }

    #[test]
    fn adversarial_regression_hklm_restore_allowlist_canonical_paths_and_parsers() {
        // C1: HKLM restore allowlist MUST block arbitrary SYSTEM/Winlogon/IFEO/Policies/ControlSet001/REG_LINK.
        let mk = |subkey: &str, whole_key: bool, vtype: u32| SavedKeyNode {
            hive: "HKLM".into(),
            subkey: subkey.into(),
            whole_key,
            values: vec![SavedValue {
                name: "Val".into(),
                vtype,
                bytes: vec![0, 0],
            }],
            partial: false,
        };
        assert!(is_allowed_hklm_restore_node(&mk(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe",
            false,
            1
        )).is_err());
        assert!(is_allowed_hklm_restore_node(&mk(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
            false,
            1
        )).is_err());
        assert!(is_allowed_hklm_restore_node(&mk(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            false,
            4
        )).is_err());
        assert!(is_allowed_hklm_restore_node(&mk(
            r"SYSTEM\ControlSet001\Services\EvilSvc",
            true,
            1
        )).is_err());
        assert!(is_allowed_hklm_restore_node(&mk(
            r"SYSTEM\CurrentControlSet\Control\Lsa",
            false,
            1
        )).is_err());
        assert!(is_allowed_hklm_restore_node(&mk(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\DeadApp",
            true,
            6 // REG_LINK must be rejected!
        )).is_err());
        // Valid canonical allowlisted restore nodes pass:
        assert!(is_allowed_hklm_restore_node(&mk(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\DeadApp",
            true,
            1
        )).is_ok());
        assert!(is_allowed_hklm_restore_node(&mk(
            r"SOFTWARE\Classes\WOW6432Node\CLSID\{11111111-2222-3333-4444-555555555555}",
            true,
            1
        )).is_ok());
        assert!(is_allowed_hklm_restore_node(&mk(
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules",
            false,
            1
        )).is_ok());

        // H1: Canonical WOW6432Node CLSID & AllFilesystemObjects allowed; symlinked WOW6432Node paths blocked.
        assert!(is_allowed_hklm_clean_target(
            r"SOFTWARE\Classes\WOW6432Node\CLSID\{11111111-2222-3333-4444-555555555555}",
            "",
            &RegistryTargetKind::WholeKey,
            r"C:\Missing\ext32.dll"
        ).is_ok());
        assert!(is_allowed_hklm_clean_target(
            r"SOFTWARE\Classes\AllFilesystemObjects\shell\DeadVerb",
            "",
            &RegistryTargetKind::WholeKey,
            r"C:\Missing\tool.exe"
        ).is_ok());
        assert!(is_allowed_hklm_clean_target(
            r"SOFTWARE\WOW6432Node\Classes\CLSID\{11111111-2222-3333-4444-555555555555}",
            "",
            &RegistryTargetKind::WholeKey,
            r"C:\Missing\ext32.dll"
        ).is_err());
        assert!(is_allowed_hklm_clean_target(
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths\dead.exe",
            "",
            &RegistryTargetKind::WholeKey,
            r"C:\Missing\dead.exe"
        ).is_err());

        // H2: Raw file path extraction preserves dashes/slashes/commas in folder names;
        // command-line extraction handles shell placeholders (`"%1"`, `%V`) cleanly!
        assert_eq!(
            extract_raw_file_path(r"C:\Apps\My App - Pro\font.ttf", false).as_deref(),
            Some(r"C:\Apps\My App - Pro\font.ttf")
        );
        assert_eq!(
            extract_raw_file_path(r"C:\Tools\Guide, 2026\manual.chm", false).as_deref(),
            Some(r"C:\Tools\Guide, 2026\manual.chm")
        );
        assert_eq!(
            extract_target_path(r#""C:\Missing\Editor\edit.exe" "%1""#).as_deref(),
            Some(r"C:\Missing\Editor\edit.exe")
        );
        assert_eq!(
            extract_target_path(r#"C:\Missing\Tool\open.exe %V"#).as_deref(),
            Some(r"C:\Missing\Tool\open.exe")
        );
        // Unknown %VAR% INSIDE the executable path itself is still safely rejected:
        assert_eq!(extract_target_path(r#"%RASTRO_UNKNOWN_VAR_XYZ%\app.exe "%1""#), None);

        // M2: Benign IFEO debugger matching requires exact executable filename, never substring.
        assert!(is_known_benign_debugger(r#""C:\Windows\System32\vsjitdebugger.exe" -p %ld"#));
        assert!(is_known_benign_debugger(r"ntsd.exe -g"));
        assert!(!is_known_benign_debugger(r"C:\Malware\backd.exe"));
        assert!(!is_known_benign_debugger(r"C:\Evil\payload.exe --ntsd.exe"));
        assert!(!is_known_benign_debugger(r"C:\Evil\kd.exe\malware.exe"));
    }

    #[test]
    fn scan_uninstall_rule_reuses_stale_programs_across_hives_and_wow64_views() {
        assert_eq!(
            parse_uninstall_registry_path(
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\GhostApp [256]"
            ),
            Some((
                RegistryHive::Hkcu,
                r"Software\Microsoft\Windows\CurrentVersion\Uninstall\GhostApp".to_owned(),
                false,
            ))
        );
        assert_eq!(
            parse_uninstall_registry_path(
                r"HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\Legacy32 [512]"
            ),
            Some((
                RegistryHive::Hklm,
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Legacy32"
                    .to_owned(),
                true,
            ))
        );
        assert_eq!(
            parse_uninstall_registry_path(
                r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Canonical32"
            ),
            Some((
                RegistryHive::Hklm,
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Canonical32"
                    .to_owned(),
                true,
            ))
        );

        let apps = vec![
            Program {
                name: "Ghost User App".into(),
                key: "GhostUserApp".into(),
                location: r"C:\__rastro_nonexistent_ghost_user_98765__".into(),
                registry_path:
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\GhostUserApp [256]"
                        .into(),
                stale: true,
                ..Default::default()
            },
            Program {
                name: "Ghost 32bit App".into(),
                key: "Ghost32App".into(),
                location: r"C:\__rastro_nonexistent_ghost_32_98765__".into(),
                registry_path:
                    r"HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\Ghost32App [512]"
                        .into(),
                stale: true,
                ..Default::default()
            },
            Program {
                name: "Removable Ghost".into(),
                key: "RemovableGhost".into(),
                location: r"Q:\Games\MissingOnOfflineDrive".into(),
                registry_path:
                    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\RemovableGhost [256]"
                        .into(),
                stale: true,
                ..Default::default()
            },
            Program {
                name: "Healthy App".into(),
                key: "HealthyApp".into(),
                location: r"C:\__rastro_nonexistent_healthy_98765__".into(),
                registry_path:
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\HealthyApp [256]"
                        .into(),
                stale: false,
                ..Default::default()
            },
            Program {
                name: "Sys Component".into(),
                key: "SysComp".into(),
                location: r"C:\__rastro_nonexistent_sys_98765__".into(),
                registry_path:
                    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SysComp [256]"
                        .into(),
                stale: true,
                system_component: true,
                ..Default::default()
            },
        ];

        let ignored = BTreeSet::new();
        let mut ctx = ScanCtx::new(
            DriveStatusCache::with_fixed_letters(&['C']),
            &ignored,
            &[],
        );
        scan_uninstall_rule(&mut ctx, &apps, &AtomicBool::new(false));

        assert_eq!(ctx.items.len(), 2);
        assert_eq!(ctx.skipped_removable, 1);

        let hkcu_item = ctx
            .items
            .iter()
            .find(|i| i.hive == RegistryHive::Hkcu)
            .expect("expected HKCU stale item");
        assert_eq!(hkcu_item.category, RegistryCategory::Uninstall);
        assert_eq!(
            hkcu_item.subkey,
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall\GhostUserApp"
        );
        assert!(hkcu_item.safe_to_clean_hkcu);
        assert!(!hkcu_item.safe_to_clean_hklm);
        assert_eq!(hkcu_item.origin_name, "Ghost User App");

        let hklm_item = ctx
            .items
            .iter()
            .find(|i| i.hive == RegistryHive::Hklm)
            .expect("expected HKLM stale item");
        assert_eq!(hklm_item.category, RegistryCategory::Uninstall);
        assert_eq!(
            hklm_item.subkey,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Ghost32App"
        );
        assert!(!hklm_item.safe_to_clean_hkcu);
        assert!(hklm_item.safe_to_clean_hklm);
        assert_eq!(hklm_item.origin_name, "Ghost 32bit App");
    }

    #[test]
    #[ignore]
    fn live_dead_registry_diagnostic() {
        let cancel = AtomicBool::new(false);
        let ignored = BTreeSet::new();
        let apps = audit::installed();
        let report = scan_dead_references(&apps, &ignored, &cancel, |step, i, total| {
            println!("[{i}/{total}] {step}");
        })
        .expect("live registry scan failed");

        println!(
            "\n=== LIVE REGISTRY DIAGNOSTIC ===\nTotal: {} | HKCU limpavel: {} | HKLM consulta: {} | IFEO alertas: {} | Skipped removable: {} | Skipped excluded: {} | Tempo: {} ms",
            report.items.len(),
            report.hkcu_cleanable_count(),
            report.hklm_count(),
            report.security_alert_count(),
            report.skipped_removable,
            report.skipped_excluded,
            report.elapsed_ms
        );
        for cat in RegistryCategory::ALL {
            let count = report.count_by_category(*cat);
            if count > 0 {
                println!("  - {:30}: {count}", cat.label());
            }
        }
        println!("\nTop 15 grupos por origem:");
        for g in report.group_by_origin().iter().take(15) {
            println!(
                "  * {:32} total={:<4} hkcu={:<3} hklm={:<3} sec={}",
                g.origin_name,
                g.item_indices.len(),
                g.hkcu_cleanable_count,
                g.hklm_readonly_count,
                g.has_security_alert
            );
        }
        println!("\n=== TODOS OS ITENS HKLM ({}) ===", report.hklm_count());
        for it in report.items.iter().filter(|i| i.hive == RegistryHive::Hklm) {
            println!(
                "  [{:?}] clean={} | {} | val='{}' | target='{}' | origin='{}'",
                it.category, it.safe_to_clean_hklm, it.path, it.value_name, it.missing_target, it.origin_name
            );
        }
        println!("\n=== BREAKDOWN POR SUBCHAVE HKCU ===");
        let mut hkcu_by_subkey: BTreeMap<String, usize> = BTreeMap::new();
        for it in report.items.iter().filter(|i| i.hive == RegistryHive::Hkcu) {
            let bucket = if it.value_name.is_empty() {
                it.subkey
                    .rsplit_once('\\')
                    .map(|(p, _)| format!("{p}\\*"))
                    .unwrap_or_else(|| it.subkey.clone())
            } else {
                it.subkey.clone()
            };
            *hkcu_by_subkey.entry(bucket).or_default() += 1;
        }
        for (k, v) in &hkcu_by_subkey {
            println!("  {:80} : {v}", k);
        }
        println!("\n=== TODOS OS ITENS HKCU FORA DE MUICACHE / COMPAT ASSISTANT ===");
        for it in report.items.iter().filter(|i| {
            i.hive == RegistryHive::Hkcu
                && !i.subkey.to_ascii_lowercase().contains("muicache")
                && !i.subkey.to_ascii_lowercase().contains("compatibility assistant")
        }) {
            println!(
                "  [{:?}] clean={} | {} | val='{}' | target='{}' | origin='{}'",
                it.category, it.safe_to_clean_hkcu, it.path, it.value_name, it.missing_target, it.origin_name
            );
        }
    }
}
