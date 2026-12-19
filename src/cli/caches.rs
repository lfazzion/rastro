//! `caches`: how much the safe caches (Temp, GPU shaders, developer caches, crash dumps, browser
//! caches), the Recycle Bin and Downloads hold, and how to send each to the Recycle Bin. Nothing is
//! removed here. Reuses fresh saved disk maps, so the answer takes a fraction of a second.

use super::{
    Options,
    output::{self, Align, CliError, Progress},
};
use crate::{
    audit::{self, count_of},
    cleanup, data_dir,
    disk_map::{DiskTree, NodeId, saved},
    sizes,
};
use serde_json::{Map, Value, json};
use std::{
    cmp::Reverse,
    collections::{BTreeSet, HashSet},
    env, fs,
    os::windows::fs::MetadataExt,
    path::{Path, PathBuf},
};
use windows::{
    Win32::{
        Foundation::INVALID_HANDLE_VALUE,
        Storage::FileSystem::{
            FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FIND_FIRST_EX_LARGE_FETCH,
            FindClose, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW, FindNextFileW,
            WIN32_FIND_DATAW,
        },
        UI::Shell::{FOLDERID_Downloads, SHQUERYRBINFO, SHQueryRecycleBinW},
    },
    core::PCWSTR,
};

const LARGE_DOWNLOAD_BYTES: u64 = 100 * 1024 * 1024;

/// Removals go to the Recycle Bin, which keeps their space until emptied by the user.
const SPACE_NOTE: &str = "O espaço só é liberado quando a Lixeira é esvaziada.";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Safety {
    Safe,
    RecycleBin,
    Review,
}

impl Safety {
    fn as_str(self) -> &'static str {
        match self {
            Self::Safe => "seguro",
            Self::RecycleBin => "lixeira",
            Self::Review => "revisar",
        }
    }
}

struct Candidate {
    category: &'static str,
    safety: Safety,
    path: PathBuf,
    count_large: bool,
}

struct CacheItem {
    category: String,
    safety: Safety,
    bytes: u64,
    files: u64,
    path: Option<PathBuf>,
    removal: Removal,
    large_files: Option<usize>,
}

/// How the command line can send an item to the Recycle Bin.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Removal {
    /// Review first, or not by the Rastro (the Recycle Bin itself).
    No,
    /// `remover CAMINHO`.
    Folder,
    /// `remover --conteudo CAMINHO`: the folder belongs to Windows (Temp), what is inside does not.
    Contents,
}

impl Removal {
    fn as_str(self) -> Option<&'static str> {
        match self {
            Self::No => None,
            Self::Folder => Some("pasta"),
            Self::Contents => Some("conteudo"),
        }
    }
}

#[derive(Default)]
struct Collector {
    out: Vec<Candidate>,
    seen: HashSet<String>,
}

impl Collector {
    fn push(
        &mut self,
        category: &'static str,
        safety: Safety,
        raw: PathBuf,
        require_readable: bool,
        count_large: bool,
    ) {
        let Ok(meta) = fs::symlink_metadata(&raw) else {
            return;
        };
        if !meta.is_dir()
            || meta.file_type().is_symlink()
            || cleanup::is_unsafe_reparse(&raw, meta.file_attributes())
        {
            return;
        }
        if require_readable && fs::read_dir(&raw).is_err() {
            return;
        }
        let resolved = fs::canonicalize(&raw)
            .ok()
            .map(|p| PathBuf::from(audit::clean_path_str(&p.to_string_lossy())))
            .unwrap_or_else(|| PathBuf::from(audit::clean_path_str(&raw.to_string_lossy())));
        let key = audit::clean_path_str(&resolved.to_string_lossy()).to_lowercase();
        if key.is_empty() || !self.seen.insert(key) {
            return;
        }
        self.out.push(Candidate {
            category,
            safety,
            path: resolved,
            count_large,
        });
    }

    fn push_chromium_profile(&mut self, profile_dir: &Path) {
        // Only cache leaf subdirs (never profile roots, cookies, or user data).
        // Measuring `Cache` already covers `Cache\Cache_Data` without double-counting.
        for leaf in ["Cache", "Code Cache", "GPUCache"] {
            self.push(
                "Cache de navegadores",
                Safety::Safe,
                profile_dir.join(leaf),
                false,
                false,
            );
        }
    }

    fn collect_chromium_root(&mut self, root: &Path) {
        let Ok(meta) = fs::symlink_metadata(root) else {
            return;
        };
        if !meta.is_dir()
            || meta.file_type().is_symlink()
            || cleanup::is_unsafe_reparse(root, meta.file_attributes())
        {
            return;
        }
        let default_dir = root.join("Default");
        if default_dir.is_dir() {
            self.push_chromium_profile(&default_dir);
        }
        let Ok(entries) = fs::read_dir(root) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if is_chromium_profile_dir_name(name_str) {
                let prof_path = entry.path();
                if fs::symlink_metadata(&prof_path).is_ok_and(|m| {
                    m.is_dir()
                        && !m.file_type().is_symlink()
                        && !cleanup::is_unsafe_reparse(&prof_path, m.file_attributes())
                }) {
                    self.push_chromium_profile(&prof_path);
                }
            }
        }
    }
}

fn is_chromium_profile_dir_name(name: &str) -> bool {
    name.as_bytes()
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"profile "))
}

fn collect_candidates() -> Vec<Candidate> {
    let mut col = Collector::default();

    let local = env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let roaming = env::var_os("APPDATA").map(PathBuf::from);
    let profile = env::var_os("USERPROFILE").map(PathBuf::from);

    // 1. User Temp
    let user_temp = env::var_os("TEMP")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| local.as_ref().map(|d| d.join("Temp")));
    if let Some(p) = user_temp {
        col.push("Temp do usuário", Safety::Safe, p, false, false);
    }

    // 2. Windows Temp (only if readable without elevation)
    if let Some(sysroot) = env::var_os("SystemRoot").or_else(|| env::var_os("WINDIR")) {
        col.push(
            "Temp do Windows",
            Safety::Safe,
            PathBuf::from(sysroot).join("Temp"),
            true,
            false,
        );
    }

    // 3. GPU shader caches
    if let Some(local) = &local {
        for rel in [
            r"AMD\DxCache",
            r"AMD\GLCache",
            r"AMD\DxcCache",
            r"NVIDIA\DXCache",
            r"NVIDIA\GLCache",
            "D3DSCache",
            r"Intel\ShaderCache",
        ] {
            col.push("Cache de shaders", Safety::Safe, local.join(rel), false, false);
        }
    }

    // 4. Developer caches
    if let Some(local) = &local {
        for rel in [
            "npm-cache",
            r"pip\cache",
            r"Yarn\Cache",
            "pnpm-store",
            r"uv\cache",
            "go-build",
        ] {
            col.push(
                "Caches de desenvolvimento",
                Safety::Safe,
                local.join(rel),
                false,
                false,
            );
        }
    }
    if let Some(roaming) = &roaming {
        col.push(
            "Caches de desenvolvimento",
            Safety::Safe,
            roaming.join("npm-cache"),
            false,
            false,
        );
    }
    if let Some(profile) = &profile {
        for rel in [
            r".nuget\packages",
            r".cargo\registry\cache",
            r".gradle\caches",
        ] {
            col.push(
                "Caches de desenvolvimento",
                Safety::Safe,
                profile.join(rel),
                false,
                false,
            );
        }
    }

    // 5. Crash dumps
    if let Some(local) = &local {
        col.push("Crash dumps", Safety::Safe, local.join("CrashDumps"), false, false);
    }

    // 6. Browser caches (strictly cache leaf subdirs only)
    if let Some(local) = &local {
        for rel in [
            r"Google\Chrome\User Data",
            r"Microsoft\Edge\User Data",
            r"BraveSoftware\Brave-Browser\User Data",
            r"Vivaldi\User Data",
        ] {
            col.collect_chromium_root(&local.join(rel));
        }

        // Opera keeps HTTP cache under LocalAppData as well as Roaming.
        let opera_local = local.join(r"Opera Software\Opera Stable");
        if opera_local.is_dir() {
            col.push_chromium_profile(&opera_local);
            col.collect_chromium_root(&opera_local);
        }

        // Firefox profiles: only `cache2`.
        let ff_profiles = local.join(r"Mozilla\Firefox\Profiles");
        if let Ok(entries) = fs::read_dir(&ff_profiles) {
            for entry in entries.flatten() {
                let prof_path = entry.path();
                if fs::symlink_metadata(&prof_path).is_ok_and(|m| {
                    m.is_dir()
                        && !m.file_type().is_symlink()
                        && !cleanup::is_unsafe_reparse(&prof_path, m.file_attributes())
                }) {
                    col.push(
                        "Cache de navegadores",
                        Safety::Safe,
                        prof_path.join("cache2"),
                        false,
                        false,
                    );
                }
            }
        }
    }
    if let Some(roaming) = &roaming {
        let opera_roaming = roaming.join(r"Opera Software\Opera Stable");
        if opera_roaming.is_dir() {
            col.push_chromium_profile(&opera_roaming);
            col.collect_chromium_root(&opera_roaming);
        }
    }

    // 7. Downloads (review before removing)
    let downloads = audit::known_folder(&FOLDERID_Downloads)
        .or_else(|| profile.as_ref().map(|d| d.join("Downloads")));
    if let Some(p) = downloads {
        col.push("Downloads", Safety::Review, p, false, true);
    }

    col.out
}

fn query_recycle_bin() -> (u64, u64) {
    let mut info = SHQUERYRBINFO {
        cbSize: std::mem::size_of::<SHQUERYRBINFO>() as u32,
        ..Default::default()
    };
    if unsafe { SHQueryRecycleBinW(PCWSTR::null(), &mut info) }.is_ok() {
        (info.i64Size.max(0) as u64, info.i64NumItems.max(0) as u64)
    } else {
        (0, 0)
    }
}

fn count_large_files_in_tree(tree: &DiskTree, root_id: NodeId, min_bytes: u64) -> usize {
    let mut count = 0usize;
    let mut stack = vec![root_id];
    while let Some(cur) = stack.pop() {
        let Some(node) = tree.node(cur) else {
            continue;
        };
        if node.bytes < min_bytes {
            continue;
        }
        if node.is_dir() {
            stack.extend(tree.children_of(cur));
        } else {
            count += 1;
        }
    }
    count
}

fn measure_from_maps(
    path: &Path,
    maps: &[DiskTree],
    count_large: bool,
) -> Option<(u64, u64, Option<usize>)> {
    if maps.is_empty() {
        return None;
    }
    let clean = audit::clean_path_str(&path.to_string_lossy());
    let (tree, id) = maps
        .iter()
        .filter(|t| audit::inside(&clean, &t.root_path.to_string_lossy()))
        .filter_map(|t| {
            let id = t.find_path(path)?;
            let node = t.node(id)?;
            (node.is_dir() && !node.partial()).then_some((t, id))
        })
        .max_by_key(|(t, _)| t.scanned_at)?;
    let node = tree.node(id)?;
    let large = count_large.then(|| count_large_files_in_tree(tree, id, LARGE_DOWNLOAD_BYTES));
    Some((node.bytes, u64::from(node.files), large))
}

fn measure_folder_disk(path: &Path, large_threshold: Option<u64>) -> (u64, u64, usize) {
    let mut bytes = 0u64;
    let mut files = 0u64;
    let mut large_files = 0usize;

    let root_wide = sizes::to_extended_wide(&path.to_string_lossy());
    let mut stack: Vec<Vec<u16>> = vec![root_wide];
    let mut pattern: Vec<u16> = Vec::with_capacity(280);
    let mut find_data = WIN32_FIND_DATAW::default();

    while let Some(dir_wide) = stack.pop() {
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
            _ => continue,
        };

        loop {
            if !sizes::is_dot_entry(&find_data.cFileName) {
                let attrs = find_data.dwFileAttributes;
                let is_reparse = attrs & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0;
                let reparse_tag = if is_reparse { find_data.dwReserved0 } else { 0 };
                let unsafe_reparse = is_reparse && !cleanup::is_cloud_reparse_tag(reparse_tag);

                if !unsafe_reparse {
                    if attrs & FILE_ATTRIBUTE_DIRECTORY.0 != 0 {
                        let name_len = find_data
                            .cFileName
                            .iter()
                            .position(|&c| c == 0)
                            .unwrap_or(find_data.cFileName.len());
                        let mut child_wide = Vec::with_capacity(dir_wide.len() + 1 + name_len);
                        child_wide.extend_from_slice(&dir_wide);
                        if child_wide.last().copied() != Some(b'\\' as u16) {
                            child_wide.push(b'\\' as u16);
                        }
                        child_wide.extend_from_slice(&find_data.cFileName[..name_len]);
                        stack.push(child_wide);
                    } else {
                        let file_bytes = if sizes::is_cloud_only_placeholder(attrs, reparse_tag) {
                            0
                        } else {
                            (u64::from(find_data.nFileSizeHigh) << 32)
                                | u64::from(find_data.nFileSizeLow)
                        };
                        bytes = bytes.saturating_add(file_bytes);
                        files = files.saturating_add(1);
                        if large_threshold.is_some_and(|min| file_bytes >= min) {
                            large_files += 1;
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

    (bytes, files, large_files)
}

fn shown(limit: usize, total: usize) -> usize {
    if limit == 0 { total } else { limit.min(total) }
}

pub fn caches(options: &Options) -> Result<String, CliError> {
    let dados = data_dir::resolve_read_only();
    let mut progress = Progress::new();
    progress.say("Medindo caches, Lixeira e Downloads…");

    let candidates = collect_candidates();
    let needed_drives: BTreeSet<String> = candidates
        .iter()
        .filter_map(|c| audit::drive_label(&c.path))
        .collect();

    let oldest = audit::now().saturating_sub(options.max_age_or(saved::FRESH));
    let mut loaded_maps: Vec<DiskTree> = Vec::new();
    let mut oldest_map_at: Option<u64> = None;
    for s in saved::list(&saved::folder(&dados)) {
        if !saved::is_drive(&s.root) || s.scanned_at < oldest {
            continue;
        }
        if !audit::drive_label(&s.root).is_some_and(|d| needed_drives.contains(&d)) {
            continue;
        }
        if let Ok(tree) = saved::load(&s) {
            oldest_map_at = Some(oldest_map_at.map_or(s.scanned_at, |cur| cur.min(s.scanned_at)));
            loaded_maps.push(tree);
        }
    }

    let mut items: Vec<CacheItem> = Vec::new();
    for cand in candidates {
        let (bytes, files, large_files) =
            if let Some(found) = measure_from_maps(&cand.path, &loaded_maps, cand.count_large) {
                found
            } else {
                let threshold = cand.count_large.then_some(LARGE_DOWNLOAD_BYTES);
                let (b, f, large) = measure_folder_disk(&cand.path, threshold);
                (b, f, cand.count_large.then_some(large))
            };
        if bytes == 0 {
            continue;
        }
        let removal = match cand.safety {
            Safety::Safe if cleanup::protected_reason(&cand.path.to_string_lossy(), true).is_none() => {
                Removal::Folder
            }
            Safety::Safe => Removal::Contents,
            _ => Removal::No,
        };
        items.push(CacheItem {
            category: cand.category.to_owned(),
            safety: cand.safety,
            bytes,
            files,
            path: Some(cand.path),
            removal,
            large_files,
        });
    }

    let (bin_bytes, bin_items) = query_recycle_bin();
    if bin_bytes > 0 || bin_items > 0 {
        items.push(CacheItem {
            category: "Lixeira do Windows".into(),
            safety: Safety::RecycleBin,
            bytes: bin_bytes,
            files: bin_items,
            path: None,
            removal: Removal::No,
            large_files: None,
        });
    }

    progress.clear();

    items.sort_by_key(|item| {
        (
            Reverse(item.bytes),
            item.category.to_lowercase(),
            item.path
                .as_ref()
                .map(|p| p.to_string_lossy().to_lowercase())
                .unwrap_or_default(),
        )
    });

    let total_bytes: u64 = items.iter().map(|i| i.bytes).sum();
    let safe_bytes: u64 = items
        .iter()
        .filter(|i| i.safety == Safety::Safe)
        .map(|i| i.bytes)
        .sum();
    let count = shown(options.limit_or(20), items.len());

    if options.json {
        let json_items: Vec<Value> = items[..count]
            .iter()
            .map(|item| {
                let mut m = Map::new();
                m.insert("categoria".into(), json!(item.category));
                m.insert("seguranca".into(), json!(item.safety.as_str()));
                m.insert("bytes".into(), json!(item.bytes));
                m.insert("arquivos".into(), json!(item.files));
                if let Some(path) = &item.path
                    && !path.as_os_str().is_empty()
                {
                    m.insert("caminho".into(), json!(path));
                }
                if let Some(how) = item.removal.as_str() {
                    m.insert("remocao".into(), json!(how));
                }
                if let Some(large) = item.large_files
                    && large > 0
                {
                    m.insert("arquivos_grandes".into(), json!(large));
                }
                Value::Object(m)
            })
            .collect();
        let mut out = Map::new();
        out.insert("total_bytes".into(), json!(total_bytes));
        out.insert("bytes_seguros".into(), json!(safe_bytes));
        out.insert("lixeira_bytes".into(), json!(bin_bytes));
        out.insert("lixeira_itens".into(), json!(bin_items));
        out.insert("total".into(), json!(items.len()));
        out.insert("mostrados".into(), json!(count));
        if let Some(ts) = oldest_map_at {
            out.insert("mapa_salvo_em".into(), json!(ts));
        }
        out.insert("itens".into(), Value::Array(json_items));
        out.insert("nota".into(), json!(SPACE_NOTE));
        return Ok(output::json(&Value::Object(out)));
    }

    let bin_note = if bin_bytes > 0 || bin_items > 0 {
        format!(
            "Lixeira: {} ({})",
            audit::bytes(bin_bytes),
            count_of(usize::try_from(bin_items).unwrap_or(usize::MAX), "item", "itens")
        )
    } else {
        "Lixeira vazia".into()
    };
    let mut text = format!(
        "Caches e áreas temporárias: {} no total ({} seguros; {bin_note}).\n",
        audit::bytes(total_bytes),
        audit::bytes(safe_bytes),
    );
    let rows: Vec<Vec<String>> = items[..count]
        .iter()
        .map(|item| {
            let category = match item.large_files {
                Some(n) if n > 0 => format!(
                    "{} ({} >= 100 MB)",
                    item.category,
                    count_of(n, "arquivo", "arquivos")
                ),
                _ => item.category.clone(),
            };
            let path = item
                .path
                .as_ref()
                .map_or_else(|| "—".into(), |p| p.display().to_string());
            let safety = match item.removal {
                Removal::Contents => "seguro (conteúdo)".to_owned(),
                _ => item.safety.as_str().to_owned(),
            };
            vec![
                audit::bytes(item.bytes),
                safety,
                category,
                path,
            ]
        })
        .collect();
    if !rows.is_empty() {
        text.push_str(&output::table(
            &[
                ("tamanho", Align::Right),
                ("segurança", Align::Left),
                ("categoria", Align::Left),
                ("caminho", Align::Left),
            ],
            &rows,
        ));
    }
    text.push_str(&output::more(items.len() - count));
    text.push_str("Nada foi removido.");
    if items.iter().any(|i| i.removal == Removal::Folder) {
        text.push_str(" Para a Lixeira: Rastro.exe remover CAMINHO.");
    }
    if items.iter().any(|i| i.removal == Removal::Contents) {
        text.push_str(" Pastas marcadas (conteúdo): Rastro.exe remover --conteudo CAMINHO.");
    }
    text.push_str(&format!("\n{SPACE_NOTE}\n"));
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chromium_profile_matcher_handles_utf8_and_only_collects_cache_leaves() {
        assert!(is_chromium_profile_dir_name("Profile 1"));
        assert!(is_chromium_profile_dir_name("profile 2"));
        assert!(!is_chromium_profile_dir_name("Default"));
        // Multi-byte UTF-8 around byte offset 8 must never panic.
        assert!(!is_chromium_profile_dir_name("Área de Trabalho"));
        assert!(!is_chromium_profile_dir_name("Usuários1"));

        let root = std::env::temp_dir().join(format!(
            "rastro-caches-test-{}-{}",
            std::process::id(),
            audit::now()
        ));
        let default_prof = root.join("Default");
        let prof1 = root.join("Profile 1");
        fs::create_dir_all(default_prof.join(r"Cache\Cache_Data")).unwrap();
        fs::create_dir_all(default_prof.join("Code Cache")).unwrap();
        fs::create_dir_all(default_prof.join("Cookies")).unwrap();
        fs::create_dir_all(prof1.join("GPUCache")).unwrap();
        fs::write(default_prof.join(r"Cache\Cache_Data\data_0"), b"123456").unwrap();

        let mut col = Collector::default();
        col.collect_chromium_root(&root);
        let names: Vec<String> = col
            .out
            .iter()
            .filter_map(|c| c.path.file_name().map(|n| n.to_string_lossy().into_owned()))
            .collect();
        assert_eq!(names.len(), 3, "{names:?}");
        assert!(names.iter().any(|n| n == "Cache"));
        assert!(names.iter().any(|n| n == "Code Cache"));
        assert!(names.iter().any(|n| n == "GPUCache"));
        assert!(!names.iter().any(|n| n == "Cache_Data" || n == "Cookies"));

        let (bytes, files, _) = measure_folder_disk(&default_prof.join("Cache"), None);
        assert_eq!((bytes, files), (6, 1));

        let _ = fs::remove_dir_all(&root);
    }
}
