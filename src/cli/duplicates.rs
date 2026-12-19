//! `duplicados`: files with identical content, as the Duplicados view of the Disco screen finds
//! them. Uses the saved maps of the folders when recent; compares sizes, skips NTFS hardlinks and
//! confirms each group by its full SHA-256 before showing it.

use super::{
    Options,
    commands::{obtain_map, resolve_folder},
    output::{self, Align, CliError, Progress},
    remove,
};
use crate::{
    audit::{self, count_of},
    disk_map::{self, DiskTree, DuplicateScope, NodeId},
};
use serde_json::json;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Mutex, atomic::AtomicBool},
};

pub fn duplicates(folders: &[PathBuf], options: &Options) -> (String, i32) {
    match duplicates_inner(folders, options) {
        Ok(result) => result,
        Err(err) => {
            if options.json {
                (err.into_json(), 1)
            } else {
                (err.message, 1)
            }
        }
    }
}

fn duplicates_inner(folders: &[PathBuf], options: &Options) -> Result<(String, i32), CliError> {
    // Like the window: the fixed drives when no folder is given.
    let mut raw_roots: Vec<PathBuf> = if folders.is_empty() {
        disk_map::list_drives()
            .into_iter()
            .filter(|d| !d.is_removable)
            .map(|d| PathBuf::from(d.root))
            .collect()
    } else {
        folders.iter().map(|f| resolve_folder(f)).collect::<Result<_, _>>()?
    };
    // Drop exact duplicates and subfolders already contained in another requested folder.
    raw_roots.sort_by_key(|p| (p.as_os_str().len(), p.to_string_lossy().to_lowercase()));
    let mut roots: Vec<PathBuf> = Vec::new();
    for root in raw_roots {
        let text = root.to_string_lossy();
        if !roots
            .iter()
            .any(|existing| audit::inside(&text, &existing.to_string_lossy()))
        {
            roots.push(root);
        }
    }

    // Load each covering map at most once: multiple subfolders on `C:` share one `C.mapa`.
    let mut trees: Vec<DiskTree> = Vec::new();
    let mut target_specs: Vec<(usize, NodeId)> = Vec::new();
    for root in &roots {
        let root_str = root.to_string_lossy();
        if let Some((idx, node_id)) = trees.iter().enumerate().find_map(|(i, t)| {
            audit::inside(&root_str, &t.root_path.to_string_lossy())
                .then(|| t.find_path(root).map(|id| (i, id)))
                .flatten()
        }) {
            target_specs.push((idx, node_id));
            continue;
        }
        let (tree, _) = obtain_map(root, options, false)?;
        let node_id = tree
            .find_path(root)
            .ok_or_else(|| format!("\"{}\" não está no mapa.", root.display()))?;
        let idx = trees.len();
        trees.push(tree);
        target_specs.push((idx, node_id));
    }
    let targets: Vec<(&DiskTree, NodeId)> = target_specs
        .iter()
        .map(|&(idx, node_id)| (&trees[idx], node_id))
        .collect();

    let installed_roots: Vec<String> = audit::installed()
        .into_iter()
        .filter(|a| !a.stale && !a.location.trim().is_empty())
        .map(|a| a.location)
        .collect();
    let scope = if options.technical {
        DuplicateScope::IncludeTechnical
    } else {
        DuplicateScope::PersonalFiles
    };
    let progress = Mutex::new(Progress::new());
    let min_bytes = options.min_mb.unwrap_or(1).max(1).saturating_mul(1024 * 1024);
    let report = disk_map::find_duplicates_in(
        &targets,
        min_bytes,
        scope,
        &installed_roots,
        &AtomicBool::new(false),
        |done, total| {
            if let Ok(mut progress) = progress.lock() {
                progress.say(&format!("Comparando conteúdo: {done} de {total} grupos…"));
            }
        },
    )?;
    if let Ok(mut progress) = progress.lock() {
        progress.clear();
    }

    let limit = options.limit_or(10);
    let shown = if limit == 0 {
        report.groups.len()
    } else {
        limit.min(report.groups.len())
    };

    if options.prepare_remove {
        let mut candidates: Vec<PathBuf> = Vec::new();
        let mut keeps: BTreeMap<String, PathBuf> = BTreeMap::new();
        for g in &report.groups[..shown] {
            let keep_idx = disk_map::recommended_keep_index(&g.files);
            let kept = &g.files[keep_idx].1;
            for (i, (_, path)) in g.files.iter().enumerate() {
                if i != keep_idx {
                    candidates.push(path.clone());
                    let key = audit::clean_path_str(&path.to_string_lossy()).to_lowercase();
                    keeps.insert(key, kept.clone());
                }
            }
        }
        if candidates.is_empty() {
            if options.json {
                let answer = if options.dry_run {
                    json!({
                        "plano": null,
                        "so_verificar": true,
                        "bytes": 0,
                        "itens": [],
                        "recusados": [],
                    })
                } else {
                    json!({
                        "plano": null,
                        "bytes": 0,
                        "itens": [],
                        "recusados": [],
                    })
                };
                return Ok((output::json(&answer), 0));
            }
            return Ok(("Nenhum arquivo duplicado encontrado para preparar remoção.\n".into(), 0));
        }
        return Ok(remove::plan_keeping(&candidates, &keeps, options));
    }

    let places = roots
        .iter()
        .map(|r| r.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    if options.json {
        let groups: Vec<_> = report.groups[..shown]
            .iter()
            .map(|g| {
                let keep_idx = disk_map::recommended_keep_index(&g.files);
                let keep_path = g.files[keep_idx].1.as_path();
                let remove_candidates: Vec<&Path> = g
                    .files
                    .iter()
                    .enumerate()
                    .filter(|&(i, _)| i != keep_idx)
                    .map(|(_, (_, p))| p.as_path())
                    .collect();
                let all_files: Vec<&Path> = g.files.iter().map(|(_, p)| p.as_path()).collect();
                json!({
                    "bytes_cada": g.size,
                    "libera": g.reclaimable_bytes,
                    "manter": keep_path,
                    "candidatos_remocao": remove_candidates,
                    "arquivos": all_files,
                })
            })
            .collect();
        return Ok((
            output::json(&json!({
                "pastas": roots,
                "minimo_bytes": report.min_bytes,
                "total_grupos": report.groups.len(),
                "mostrados": shown,
                "libera": report.total_reclaimable_bytes,
                "grupos": groups,
            })),
            0,
        ));
    }
    let mut text = format!(
        "{} em {places}; {} a liberar mantendo uma cópia de cada.\n",
        count_of(report.groups.len(), "grupo de arquivos iguais", "grupos de arquivos iguais"),
        audit::bytes(report.total_reclaimable_bytes),
    );
    let rows: Vec<Vec<String>> = report.groups[..shown]
        .iter()
        .map(|g| {
            let keep_idx = disk_map::recommended_keep_index(&g.files);
            let keep = g.files[keep_idx].1.display();
            let candidates: Vec<String> = g
                .files
                .iter()
                .enumerate()
                .filter(|&(i, _)| i != keep_idx)
                .take(2)
                .map(|(_, (_, p))| p.display().to_string())
                .collect();
            let total_candidates = g.files.len().saturating_sub(1);
            let extra = total_candidates.saturating_sub(candidates.len());
            let mut listing = format!("manter: {keep}");
            for c in &candidates {
                listing.push_str(" | ");
                listing.push_str(c);
            }
            if extra > 0 {
                listing.push_str(&format!(" (+{})", count_of(extra, "cópia", "cópias")));
            }
            vec![
                audit::bytes(g.size),
                g.files.len().to_string(),
                audit::bytes(g.reclaimable_bytes),
                listing,
            ]
        })
        .collect();
    if !rows.is_empty() {
        text.push_str(&output::table(
            &[
                ("tamanho", Align::Right),
                ("cópias", Align::Right),
                ("libera", Align::Right),
                ("arquivos", Align::Left),
            ],
            &rows,
        ));
    }
    text.push_str(&output::more(report.groups.len() - shown));
    if scope == DuplicateScope::PersonalFiles {
        text.push_str("Só arquivos pessoais (fotos, vídeos, documentos, compactados); --tecnicos inclui pastas de programas e AppData.\n");
    }
    if !report.groups.is_empty() {
        text.push_str("Nada foi removido. Para preparar a remoção das cópias extras mantendo a recomendada: Rastro.exe duplicados --preparar-remocao (ou Rastro.exe remover CAMINHO...).\n");
    }
    Ok((text, 0))
}
