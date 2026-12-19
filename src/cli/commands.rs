//! The commands that only look: what the Desinstalar, Sobras and Disco screens show, as text or
//! JSON. They remove nothing, but may save in `dados` what they read (disk maps, sizes of Windows
//! Installer programs), as the window does. They call the same functions, so both agree.

use super::{
    DEFAULT_DISK_MAX_AGE, Options, Order,
    output::{self, Align, CliError, Progress},
};
use crate::{
    audit::{self, Program, thousands},
    data_dir,
    disk_map::{self, DiskTree, NodeId, saved},
    orphans::{self, Confidence, OrphanGroup},
    sizes::{self, Size},
};
use serde_json::{Map, Value, json};
use std::{
    cell::RefCell,
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    io::IsTerminal,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
};

/// Rows to show out of `total`; `limit` 0 shows all.
fn shown(limit: usize, total: usize) -> usize {
    if limit == 0 { total } else { limit.min(total) }
}

fn size_text(size: Option<Size>) -> String {
    match size {
        Some(size) if size.approximate => format!("~{}", audit::bytes(size.bytes)),
        Some(size) => audit::bytes(size.bytes),
        None => "?".into(),
    }
}

fn percent(part: u64, whole: u64) -> String {
    match (part * 100).checked_div(whole) {
        Some(0) if part > 0 => "<1%".into(),
        Some(value) => format!("{value}%"),
        None => String::new(),
    }
}

fn program_drives(programs: &[Program]) -> BTreeSet<String> {
    let mut drives = BTreeSet::new();
    let mut any_unknown = false;
    for p in programs {
        let mut found = false;
        for text in [&p.drive, &p.location, &p.size_target] {
            if let Some(d) = audit::drive_label(Path::new(text)) {
                drives.insert(d);
                found = true;
            }
        }
        if !found {
            any_unknown = true;
        }
    }
    if any_unknown {
        let sys = std::env::var("SystemDrive")
            .ok()
            .and_then(|s| audit::drive_label(Path::new(&s)))
            .unwrap_or_else(|| "C:".into());
        drives.insert(sys);
    }
    drives
}

pub fn programs(options: &Options) -> Result<String, CliError> {
    let mut progress = Progress::new();
    progress.say("Lendo os programas instalados…");
    let apps = audit::installed();

    let needle = options.search.as_deref().unwrap_or("").trim();
    let found = |p: &&Program| {
        disk_map::contains_text(&p.name, needle) || disk_map::contains_text(&p.publisher, needle)
    };
    let hidden_system = apps
        .iter()
        .filter(|p| !p.stale && p.system_component && !options.system)
        .filter(found)
        .count();
    let mut filtered: Vec<Program> = apps
        .iter()
        .filter(|p| !p.stale && (options.system || !p.system_component))
        .filter(found)
        .cloned()
        .collect();

    let (sizes, oldest_map_at) = if options.fast || filtered.is_empty() {
        (BTreeMap::new(), None)
    } else {
        let dados = data_dir::resolve();
        let (maps, oldest_map_at) = if options.refresh {
            (Vec::new(), None)
        } else {
            // Drives mapped recently answer without reading the folders again; only load drives
            // actually referenced by the filtered programs.
            let oldest = audit::now().saturating_sub(options.max_age_or(saved::FRESH));
            let needed = program_drives(&filtered);
            let mut loaded = Vec::new();
            let mut oldest_used: Option<u64> = None;
            for s in saved::list(&saved::folder(&dados)) {
                if !saved::is_drive(&s.root) || s.scanned_at < oldest {
                    continue;
                }
                let Some(drive) = audit::drive_label(&s.root) else {
                    continue;
                };
                if !needed.contains(&drive) {
                    continue;
                }
                if let Ok(tree) = saved::load(&s) {
                    oldest_used = Some(oldest_used.map_or(s.scanned_at, |cur| cur.min(s.scanned_at)));
                    loaded.push(tree);
                }
            }
            (loaded, oldest_used)
        };
        let map_refs: Vec<&DiskTree> = maps.iter().collect();
        progress.say("Medindo as pastas dos programas…");
        let measured = sizes::measure_subset(
            &mut filtered,
            &apps,
            &map_refs,
            Some(dados.as_path()),
            options.refresh,
            &AtomicBool::new(false),
        );
        (measured, oldest_map_at)
    };
    progress.clear();

    let size_of = |p: &Program| {
        if options.fast {
            (p.estimated_bytes > 0).then_some(Size {
                bytes: p.estimated_bytes,
                approximate: true,
            })
        } else {
            sizes::size_of(p, &sizes)
        }
    };
    let mut list: Vec<(&Program, Option<Size>)> = filtered.iter().map(|p| (p, size_of(p))).collect();
    match options.order {
        Order::Size => list.sort_by_cached_key(|(p, size)| {
            (Reverse(size.map_or(0, |s| s.bytes)), p.name.to_lowercase())
        }),
        Order::Name => list.sort_by_cached_key(|(p, _)| p.name.to_lowercase()),
    }
    let total_bytes: u64 = list.iter().filter_map(|(_, s)| s.map(|s| s.bytes)).sum();
    let count = shown(options.limit_or(20), list.len());

    if options.json {
        let items: Vec<Value> = list[..count]
            .iter()
            .map(|(p, size)| {
                let mut m = Map::new();
                m.insert("nome".into(), json!(p.name));
                if !p.version.is_empty() {
                    m.insert("versao".into(), json!(p.version));
                }
                if !p.publisher.is_empty() {
                    m.insert("editor".into(), json!(p.publisher));
                }
                if !p.location.is_empty() {
                    m.insert("pasta".into(), json!(p.location));
                }
                if !p.drive.is_empty() {
                    m.insert("unidade".into(), json!(p.drive));
                }
                if let Some(s) = size {
                    m.insert("bytes".into(), json!(s.bytes));
                    if s.approximate {
                        m.insert("aproximado".into(), json!(true));
                    }
                }
                if p.system_component {
                    m.insert("sistema".into(), json!(true));
                }
                m.insert(
                    "tem_desinstalador".into(),
                    json!(!p.uninstall_string.trim().is_empty()),
                );
                if !p.quiet_uninstall_string.trim().is_empty() {
                    m.insert("tem_desinstalador_silencioso".into(), json!(true));
                }
                m.insert("chave".into(), json!(p.key));
                Value::Object(m)
            })
            .collect();
        let mut out = Map::new();
        out.insert("total".into(), json!(list.len()));
        out.insert("mostrados".into(), json!(count));
        out.insert("bytes".into(), json!(total_bytes));
        if let Some(ts) = oldest_map_at {
            out.insert("mapa_salvo_em".into(), json!(ts));
        }
        out.insert("programas".into(), Value::Array(items));
        return Ok(output::json(&Value::Object(out)));
    }

    let what = if needle.is_empty() {
        String::new()
    } else {
        format!(" com \"{needle}\"")
    };
    let mut text = format!(
        "{}{what}, {} no total",
        audit::count_of(list.len(), "programa", "programas"),
        audit::bytes(total_bytes)
    );
    if list.iter().any(|(_, s)| s.is_some_and(|s| s.approximate)) {
        text.push_str(" (~ = tamanho informado pelo instalador)");
    }
    text.push_str(".\n");
    let rows: Vec<Vec<String>> = list[..count]
        .iter()
        .map(|(p, size)| {
            let folder = if p.location.is_empty() { "—" } else { &p.location };
            vec![size_text(*size), p.name.clone(), p.version.clone(), folder.to_owned()]
        })
        .collect();
    if !rows.is_empty() {
        text.push_str(&output::table(
            &[
                ("tamanho", Align::Right),
                ("nome", Align::Left),
                ("versão", Align::Left),
                ("pasta", Align::Left),
            ],
            &rows,
        ));
    }
    text.push_str(&output::more(list.len() - count));
    if hidden_system > 0 {
        text.push_str(&format!(
            "{} de fora; --sistema mostra.\n",
            audit::count_of(
                hidden_system,
                "componente do Windows ficou",
                "componentes do Windows ficaram",
            ),
        ));
    }
    Ok(text)
}

/// "provável" or why the group asks for a look first, in a couple of words.
fn verdict(group: &OrphanGroup) -> &'static str {
    match group.confidence {
        Confidence::Likely => "provável",
        Confidence::Review if group.total_saves > 0 => "revisar: saves",
        Confidence::Review if group.has_exe => "revisar: executável",
        Confidence::Review if group.vendor_container.is_some() => "revisar: editor instalado",
        Confidence::Review => "revisar: uso recente",
    }
}

pub fn leftovers(options: &Options) -> Result<String, CliError> {
    let dados = data_dir::resolve_read_only();
    let ignored = orphans::load_ignored(&dados);
    let progress = RefCell::new(Progress::new());
    progress.borrow_mut().say("Lendo os programas instalados…");
    let apps = audit::installed();

    let loaded_maps: Vec<DiskTree> = if options.refresh {
        Vec::new()
    } else {
        let mut needed_drives: BTreeSet<String> = orphans::orphan_scan_roots()
            .into_iter()
            .filter_map(|(_, p)| audit::drive_label(&p))
            .collect();
        for var in ["APPDATA", "LOCALAPPDATA", "ProgramData", "USERPROFILE"] {
            if let Some(p) = std::env::var_os(var)
                && let Some(d) = audit::drive_label(Path::new(&p))
            {
                needed_drives.insert(d);
            }
        }
        for lib in audit::steam_library_roots() {
            if let Some(d) = audit::drive_label(&lib) {
                needed_drives.insert(d);
            }
        }
        let oldest = audit::now().saturating_sub(options.max_age_or(saved::FRESH));
        saved::list(&saved::folder(&dados))
            .iter()
            .filter(|s| saved::is_drive(&s.root) && s.scanned_at >= oldest)
            .filter(|s| audit::drive_label(&s.root).is_some_and(|d| needed_drives.contains(&d)))
            .filter_map(|s| saved::load(s).ok())
            .collect()
    };
    let map_refs: Vec<&DiskTree> = loaded_maps.iter().collect();

    let report = orphans::scan_orphans_for_cli_with_maps(
        &apps,
        &ignored,
        &map_refs,
        Arc::new(AtomicBool::new(false)),
        |message| progress.borrow_mut().say(&message),
        &dados,
    )?;
    progress.borrow_mut().clear();

    let mut groups: Vec<&OrphanGroup> = report.groups.iter().collect();
    groups.sort_by_key(|g| Reverse(g.total_bytes));
    let total_bytes: u64 = groups.iter().map(|g| g.total_bytes).sum();
    let folders: usize = groups.iter().map(|g| g.folders.len()).sum();
    let review = groups.iter().filter(|g| g.confidence == Confidence::Review).count();
    let count = shown(options.limit_or(20), groups.len());

    if options.json {
        let items: Vec<Value> = groups[..count]
            .iter()
            .map(|g| {
                let folders: Vec<Value> = g
                    .folders
                    .iter()
                    .map(|f| {
                        let mut fm = Map::new();
                        fm.insert("caminho".into(), json!(f.path));
                        fm.insert("local".into(), json!(f.location_label));
                        fm.insert("bytes".into(), json!(f.bytes));
                        fm.insert("arquivos".into(), json!(f.files));
                        if f.saves > 0 {
                            fm.insert("saves".into(), json!(f.saves));
                        }
                        if f.has_exe {
                            fm.insert("executavel".into(), json!(true));
                        }
                        fm.insert("modificada".into(), json!(f.last_modified));
                        if f.maybe_installed {
                            fm.insert("talvez_instalado".into(), json!(true));
                        }
                        Value::Object(fm)
                    })
                    .collect();
                let mut gm = Map::new();
                gm.insert("nome".into(), json!(g.display_name));
                gm.insert("chave".into(), json!(g.key));
                gm.insert("bytes".into(), json!(g.total_bytes));
                gm.insert("arquivos".into(), json!(g.total_files));
                if g.total_saves > 0 {
                    gm.insert("saves".into(), json!(g.total_saves));
                }
                gm.insert(
                    "avaliacao".into(),
                    json!(if g.confidence == Confidence::Likely { "provavel" } else { "revisar" }),
                );
                if !g.reason.is_empty() {
                    gm.insert("motivo".into(), json!(g.reason));
                }
                gm.insert("pastas".into(), Value::Array(folders));
                Value::Object(gm)
            })
            .collect();
        let stale: Vec<&str> = report.stale_programs.iter().map(|p| p.name.as_str()).collect();
        return Ok(output::json(&json!({
            "total": groups.len(),
            "mostrados": count,
            "bytes": total_bytes,
            "grupos": items,
            "ignorados": report.skipped_ignored,
            "atalhos_quebrados": report.broken_shortcuts,
            "programas_sem_pasta": stale,
        })));
    }

    let mut text = format!(
        "{}, {} em {}; {} antes de remover.\n",
        audit::count_of(groups.len(), "grupo de sobras", "grupos de sobras"),
        audit::bytes(total_bytes),
        audit::count_of(folders, "pasta", "pastas"),
        audit::count_of(review, "pede revisão", "pedem revisão"),
    );
    let rows: Vec<Vec<String>> = groups[..count]
        .iter()
        .map(|g| {
            let place = match g.folders.as_slice() {
                [] => String::new(),
                [one] => one.path.display().to_string(),
                [first, second] => format!("{} ; {}", first.path.display(), second.path.display()),
                [first, rest @ ..] => format!(
                    "{} (+{})",
                    first.path.display(),
                    audit::count_of(rest.len(), "pasta", "pastas")
                ),
            };
            vec![
                audit::bytes(g.total_bytes),
                verdict(g).into(),
                g.display_name.clone(),
                place,
            ]
        })
        .collect();
    if !rows.is_empty() {
        text.push_str(&output::table(
            &[
                ("tamanho", Align::Right),
                ("avaliação", Align::Left),
                ("nome", Align::Left),
                ("pasta", Align::Left),
            ],
            &rows,
        ));
    }
    text.push_str(&output::more(groups.len() - count));
    if !report.broken_shortcuts.is_empty() {
        text.push_str(&format!(
            "{}.\n",
            audit::count_of(
                report.broken_shortcuts.len(),
                "atalho do menu Iniciar aponta para um programa que não existe mais",
                "atalhos do menu Iniciar apontam para programas que não existem mais",
            )
        ));
    }
    if !report.stale_programs.is_empty() {
        let names: Vec<&str> = report
            .stale_programs
            .iter()
            .take(5)
            .map(|p| p.name.as_str())
            .collect();
        let extra = report.stale_programs.len().saturating_sub(names.len());
        let suffix = if extra > 0 {
            format!(" (+{extra})")
        } else {
            String::new()
        };
        text.push_str(&format!(
            "{}: {}{suffix}.\n",
            audit::count_of(
                report.stale_programs.len(),
                "programa consta como instalado, mas a pasta dele não existe mais",
                "programas constam como instalados, mas a pasta deles não existe mais",
            ),
            names.join(", "),
        ));
    }
    if report.skipped_ignored > 0 {
        text.push_str(&format!(
            "{}.\n",
            audit::count_of(
                report.skipped_ignored,
                "pasta que você mandou ignorar ficou de fora",
                "pastas que você mandou ignorar ficaram de fora",
            )
        ));
    }
    text.push_str("Nada foi removido. Para remover: Rastro.exe remover CAMINHO...; --json mostra todas as pastas.\n");
    Ok(text)
}

pub fn disk(path: Option<&Path>, options: &Options) -> Result<String, CliError> {
    let has_search = options.search.is_some() || !options.exts.is_empty() || options.min_mb.is_some();
    let Some(path) = path else {
        if has_search || options.files || options.kinds {
            return Err(CliError::new(
                "uso_invalido",
                "Informe a pasta ou unidade para filtrar: Rastro.exe disco C:\\ ...",
            ));
        }
        let dados_ro = data_dir::resolve_read_only();
        return Ok(drives(&dados_ro, options));
    };
    let target = resolve_folder(path)?;
    let (tree, saved_at) = obtain_map(&target, options, false)?;
    let node_id = tree
        .find_path(&target)
        .ok_or_else(|| format!("\"{}\" não está no mapa.", target.display()))?;
    let Some(node) = tree.node(node_id).copied() else {
        return Err("Mapa sem a pasta pedida.".into());
    };
    let whole_drive = node_id == 0 && target.parent().is_none();
    let only_extras = options.files || options.kinds || has_search;
    let limit = options.limit_or(20);
    let file_limit = if limit == 0 { 1_000 } else { limit };
    let search_results = has_search.then(|| {
        let needle = options.search.as_deref().unwrap_or("").trim();
        let min_bytes = options.min_mb.unwrap_or(0).saturating_mul(1024 * 1024);
        let mut found = tree.search_files(
            node_id,
            needle,
            &options.exts,
            min_bytes,
            file_limit.saturating_add(1),
        );
        let truncated = found.len() > file_limit;
        if truncated {
            found.truncate(file_limit);
        }
        (found, truncated)
    });

    if options.json {
        let mut obj = serde_json::Map::new();
        obj.insert("pasta".into(), json!(target));
        obj.insert("bytes".into(), json!(node.bytes));
        obj.insert("arquivos".into(), json!(node.files));
        obj.insert("pastas".into(), json!(node.dirs()));
        obj.insert("incompleto".into(), json!(node.partial()));
        obj.insert(
            "mapa".into(),
            json!({
                "raiz": tree.root_path,
                "lido_em": tree.scanned_at,
                "salvo": saved_at.is_some(),
            }),
        );
        if whole_drive {
            obj.insert("fora_do_alcance".into(), json!(tree.unaccounted_bytes()));
        }
        if !only_extras {
            obj.insert("itens".into(), json_items(&tree, node_id, options, 1));
        }
        let mut any_truncated = false;
        if options.files {
            let mut found = tree.largest_files(node_id, file_limit.saturating_add(1), "");
            if found.len() > file_limit {
                found.truncate(file_limit);
                any_truncated = true;
            }
            let files: Vec<Value> = found
                .into_iter()
                .filter_map(|(id, _)| {
                    let bytes = tree.node(id)?.bytes;
                    Some(json!({"caminho": tree.full_path(id), "bytes": bytes}))
                })
                .collect();
            obj.insert("maiores_arquivos".into(), Value::Array(files));
        }
        if let Some((found, truncated)) = search_results {
            any_truncated |= truncated;
            let files: Vec<Value> = found
                .into_iter()
                .map(|(id, bytes)| json!({"caminho": tree.full_path(id), "bytes": bytes}))
                .collect();
            obj.insert("busca_arquivos".into(), Value::Array(files));
        }
        if options.kinds {
            let kinds: Vec<Value> = tree
                .bytes_by_kind(node_id)
                .into_iter()
                .map(|(kind, bytes)| json!({"tipo": kind.label(), "bytes": bytes}))
                .collect();
            obj.insert("tipos".into(), Value::Array(kinds));
        }
        if any_truncated {
            obj.insert("truncado".into(), json!(true));
        }
        return Ok(output::json(&Value::Object(obj)));
    }

    let when = match saved_at {
        Some(at) => format!(
            "mapa salvo {}; --atualizar lê de novo",
            output::age(audit::now().saturating_sub(at))
        ),
        None => format!("lido agora em {:.1} s", tree.elapsed_ms as f64 / 1000.0).replace('.', ","),
    };
    let mut text = format!(
        "{}: {} em {} e {} ({when}).\n",
        target.display(),
        audit::bytes(node.bytes),
        audit::count_of(node.files as usize, "arquivo", "arquivos"),
        audit::count_of(node.dirs() as usize, "pasta", "pastas"),
    );
    // Same threshold and words as the Disco screen.
    let missing = tree.unaccounted_bytes();
    if whole_drive && missing >= 64 * 1024 * 1024 {
        if tree.denied_dirs == 0 {
            text.push_str(&format!(
                "Mais {} fora do mapa: áreas reservadas do sistema.\n",
                audit::bytes(missing),
            ));
        } else {
            text.push_str(&format!(
                "Mais {} fora do mapa: áreas reservadas do sistema e {} que o Rastro não pode ler sem permissão de administrador.\n",
                audit::bytes(missing),
                audit::count_of(tree.denied_dirs, "pasta", "pastas"),
            ));
        }
    } else if node.partial() {
        text.push_str("Algumas pastas não puderam ser lidas sem permissão de administrador; o total pode ser maior.\n");
    }
    if !only_extras {
        let mut rows = Vec::new();
        list_children(&tree, node_id, node.bytes, options, 0, &mut rows);
        if !rows.is_empty() {
            text.push_str(&output::table(
                &[
                    ("tamanho", Align::Right),
                    ("%", Align::Right),
                    ("arquivos", Align::Right),
                    ("nome", Align::Left),
                ],
                &rows,
            ));
        }
    }
    if options.files {
        let full_paths = !std::io::stdout().is_terminal();
        let mut found = tree.largest_files(node_id, file_limit.saturating_add(1), "");
        let truncated = found.len() > file_limit;
        if truncated {
            found.truncate(file_limit);
        }
        let rows: Vec<Vec<String>> = found
            .into_iter()
            .filter_map(|(id, _)| {
                let bytes = tree.node(id)?.bytes;
                let full = tree.full_path(id);
                let shown = if full_paths {
                    full.display().to_string()
                } else {
                    full.strip_prefix(&target).unwrap_or(&full).display().to_string()
                };
                Some(vec![audit::bytes(bytes), shown])
            })
            .collect();
        text.push_str(&format!("Maiores arquivos em {}:\n", target.display()));
        if !rows.is_empty() {
            text.push_str(&output::table(&[("tamanho", Align::Right), ("arquivo", Align::Left)], &rows));
        }
        if truncated {
            text.push_str("Lista limitada; aumente --limite para ver mais.\n");
        }
    }
    if let Some((found, truncated)) = search_results {
        let total_bytes: u64 = found.iter().map(|(_, b)| *b).sum();
        text.push_str(&format!(
            "Arquivos encontrados em {}: {} ({}).\n",
            target.display(),
            audit::count_of(found.len(), "arquivo", "arquivos"),
            audit::bytes(total_bytes),
        ));
        let rows: Vec<Vec<String>> = found
            .into_iter()
            .map(|(id, bytes)| vec![audit::bytes(bytes), tree.full_path(id).display().to_string()])
            .collect();
        if !rows.is_empty() {
            text.push_str(&output::table(&[("tamanho", Align::Right), ("caminho", Align::Left)], &rows));
        }
        if truncated {
            text.push_str("Lista limitada; aumente --limite para ver mais.\n");
        }
    }
    if options.kinds {
        let rows: Vec<Vec<String>> = tree
            .bytes_by_kind(node_id)
            .into_iter()
            .map(|(kind, bytes)| vec![audit::bytes(bytes), percent(bytes, node.bytes), kind.label().into()])
            .collect();
        text.push_str(&output::table(
            &[("tamanho", Align::Right), ("%", Align::Right), ("tipo", Align::Left)],
            &rows,
        ));
    }
    Ok(text)
}

/// The folder asked for, absolute and clean. `C:` alone means the drive, not its current folder.
pub(super) fn resolve_folder(path: &Path) -> Result<PathBuf, String> {
    let raw = path.to_string_lossy();
    let raw = raw.trim().trim_matches('"');
    let raw = if raw.len() == 2 && raw.ends_with(':') {
        format!("{raw}\\")
    } else {
        raw.to_owned()
    };
    let absolute = std::path::absolute(&raw).map_err(|e| format!("Caminho inválido: {e}"))?;
    let clean = PathBuf::from(audit::clean_path_str(&absolute.to_string_lossy()));
    if clean.is_dir() {
        Ok(clean)
    } else {
        Err(format!("A pasta \"{}\" não existe ou não pode ser aberta.", clean.display()))
    }
}

/// A saved map that covers `target`, or a new one, which is saved for the next question.
/// `exact`: only a map of `target` itself will do, not of a folder above it.
pub(super) fn obtain_map(
    target: &Path,
    options: &Options,
    exact: bool,
) -> Result<(DiskTree, Option<u64>), String> {
    let dados_ro = data_dir::resolve_read_only();
    let progress = RefCell::new(Progress::new());
    let max_age = options.max_age_or(DEFAULT_DISK_MAX_AGE);
    if !options.refresh
        && let Some(found) = if exact {
            saved::find_exact(&dados_ro, target, max_age)
        } else {
            saved::find(&dados_ro, target, max_age)
        }
    {
        progress.borrow_mut().say("Abrindo o mapa salvo…");
        if let Ok(tree) = saved::load(&found)
            && tree.find_path(target).is_some()
        {
            return Ok((tree, Some(found.scanned_at)));
        }
    }
    let hint = saved::capacity_hint(&dados_ro, target);
    let label = target.display().to_string();
    progress.borrow_mut().say(&format!("Mapeando {label}…"));
    let tree = disk_map::scan_disk_with_hint(
        target,
        hint,
        &AtomicBool::new(false),
        &AtomicBool::new(false),
        |p| {
            progress.borrow_mut().say(&format!(
                "Mapeando {label}… {} arquivos, {}",
                thousands(p.files as usize),
                audit::bytes(p.bytes)
            ));
        },
    )?;
    progress.borrow_mut().say("Salvando o mapa…");
    let dados_rw = data_dir::resolve();
    let _ = saved::save(&tree, &dados_rw);
    Ok((tree, None))
}

/// Children of `id`, largest first, indented by level, with one row for those left out.
fn list_children(
    tree: &DiskTree,
    id: NodeId,
    whole: u64,
    options: &Options,
    level: usize,
    rows: &mut Vec<Vec<String>>,
) {
    let children = tree.children_of(id);
    let count = shown(options.limit_or(20), children.len());
    let indent = "  ".repeat(level);
    for &child in &children[..count] {
        let Some(node) = tree.node(child) else {
            continue;
        };
        let (files, name) = if node.is_dir() {
            (thousands(node.files as usize), format!("{indent}{}\\", tree.node_name(child)))
        } else {
            (String::new(), format!("{indent}{}", tree.node_name(child)))
        };
        rows.push(vec![audit::bytes(node.bytes), percent(node.bytes, whole), files, name]);
        if node.is_dir() && level + 1 < options.depth {
            list_children(tree, child, whole, options, level + 1, rows);
        }
    }
    let rest = &children[count..];
    if !rest.is_empty() {
        let bytes: u64 = rest.iter().filter_map(|&c| tree.node(c)).map(|n| n.bytes).sum();
        rows.push(vec![
            audit::bytes(bytes),
            percent(bytes, whole),
            String::new(),
            format!("{indent}(mais {} itens)", thousands(rest.len())),
        ]);
    }
}

fn json_items(tree: &DiskTree, id: NodeId, options: &Options, level: usize) -> Value {
    let children = tree.children_of(id);
    let count = shown(options.limit_or(20), children.len());
    let mut items: Vec<Value> = children[..count]
        .iter()
        .filter_map(|&child| {
            let node = tree.node(child)?;
            // The name is the end of the path; a folder is told by its file count.
            let mut item = json!({
                "caminho": tree.full_path(child),
                "bytes": node.bytes,
            });
            if node.is_dir() {
                item["arquivos"] = json!(node.files);
                if level < options.depth {
                    item["itens"] = json_items(tree, child, options, level + 1);
                }
            }
            Some(item)
        })
        .collect();
    let rest = &children[count..];
    if !rest.is_empty() {
        let bytes: u64 = rest.iter().filter_map(|&c| tree.node(c)).map(|n| n.bytes).sum();
        items.push(json!({"mais_itens": rest.len(), "bytes": bytes}));
    }
    Value::Array(items)
}

fn drives(dados: &Path, options: &Options) -> String {
    let maps = saved::list(&saved::folder(dados));
    let saved_at = |root: &str| {
        maps.iter()
            .find(|s| s.root.to_string_lossy().eq_ignore_ascii_case(root))
            .map(|s| s.scanned_at)
    };
    let drives = disk_map::list_drives();
    if options.json {
        let items: Vec<Value> = drives
            .iter()
            .map(|d| {
                json!({
                    "unidade": d.root,
                    "nome": d.volume_name,
                    "usado": d.used_bytes,
                    "livre": d.free_bytes,
                    "total": d.total_bytes,
                    "removivel": d.is_removable,
                    "mapa_salvo_em": saved_at(&d.root),
                })
            })
            .collect();
        return output::json(&json!({"unidades": items}));
    }
    let now = audit::now();
    let rows: Vec<Vec<String>> = drives
        .iter()
        .map(|d| {
            vec![
                d.root.clone(),
                d.volume_name.clone(),
                audit::bytes(d.used_bytes),
                audit::bytes(d.free_bytes),
                audit::bytes(d.total_bytes),
                saved_at(&d.root).map_or_else(|| "—".into(), |at| output::age(now.saturating_sub(at))),
            ]
        })
        .collect();
    let mut text = output::table(
        &[
            ("unidade", Align::Left),
            ("nome", Align::Left),
            ("usado", Align::Right),
            ("livre", Align::Right),
            ("total", Align::Right),
            ("mapa salvo", Align::Left),
        ],
        &rows,
    );
    text.push_str("Rastro.exe disco C:\\ mostra o que ocupa espaço na unidade.\n");
    text
}

/// One-call overview for agents and terminals: drives, installed program counts and the 5 largest,
/// plus counts of removals and saved audits. Never walks the disk: sizes come from the saved maps,
/// of any age unless `--max-idade` says otherwise (an old map is far closer than what installers
/// declare), and otherwise from the installer's estimate, marked as such.
pub fn summary(options: &Options) -> Result<String, CliError> {
    let dados = data_dir::resolve_read_only();
    let now = audit::now();
    let oldest = now.saturating_sub(options.max_age_or(u64::MAX));
    let saved_maps = saved::list(&saved::folder(&dados));
    let drive_list = disk_map::list_drives();
    let apps = audit::installed();

    let visible: Vec<&Program> = apps
        .iter()
        .filter(|p| !p.stale && !p.system_component)
        .collect();
    let system_count = apps
        .iter()
        .filter(|p| !p.stale && p.system_component)
        .count();

    let needed_drives: BTreeSet<String> = visible
        .iter()
        .flat_map(|p| [&p.drive, &p.location, &p.size_target])
        .filter_map(|t| audit::drive_label(Path::new(t)))
        .collect();
    let loaded_maps: Vec<DiskTree> = saved_maps
        .iter()
        .filter(|s| saved::is_drive(&s.root) && s.scanned_at >= oldest)
        .filter(|s| audit::drive_label(&s.root).is_some_and(|d| needed_drives.contains(&d)))
        .filter_map(|s| saved::load(s).ok())
        .collect();
    let map_refs: Vec<&DiskTree> = loaded_maps.iter().collect();

    let map_sizes = if map_refs.is_empty() {
        BTreeMap::new()
    } else {
        let folders: BTreeSet<String> = visible
            .iter()
            .copied()
            .map(sizes::folder_key)
            .filter(|k| !k.is_empty())
            .collect();
        sizes::measure_from_maps(&folders, &apps, &map_refs)
    };

    let size_of = |p: &Program| -> Option<Size> {
        let key = sizes::folder_key(p);
        if !key.is_empty()
            && let Some(Some(size)) = map_sizes.get(&key)
        {
            return Some(*size);
        }
        (p.estimated_bytes > 0).then_some(Size {
            bytes: p.estimated_bytes,
            approximate: true,
        })
    };

    let mut ranked: Vec<(&Program, Option<Size>)> =
        visible.iter().map(|&p| (p, size_of(p))).collect();
    ranked.sort_by_cached_key(|(p, size)| {
        (Reverse(size.map_or(0, |s| s.bytes)), p.name.to_lowercase())
    });

    let cleanups_count = super::history::count_cleanups(&dados);
    let audits_count = audit::history(&dados.join("auditorias")).len();

    let saved_at = |root: &str| {
        saved_maps
            .iter()
            .find(|s| s.root.to_string_lossy().eq_ignore_ascii_case(root))
            .map(|s| s.scanned_at)
    };

    if options.json {
        let drive_items: Vec<Value> = drive_list
            .iter()
            .map(|d| {
                let map_at = saved_at(&d.root);
                let mut drive = json!({
                    "unidade": d.root,
                    "nome": d.volume_name,
                    "livre": d.free_bytes,
                    "total": d.total_bytes,
                    "mapa_idade_seg": map_at.map(|at| now.saturating_sub(at)),
                });
                if d.is_removable {
                    drive["removivel"] = json!(true);
                }
                drive
            })
            .collect();
        let top: Vec<Value> = ranked
            .iter()
            .take(5)
            .map(|(p, size)| {
                let mut program = json!({
                    "nome": p.name,
                    "bytes": size.map(|s| s.bytes),
                    "chave": p.key,
                });
                // Only when it applies: what the installer declares, not measured.
                if size.is_some_and(|s| s.approximate) {
                    program["estimativa_do_instalador"] = json!(true);
                }
                program
            })
            .collect();
        return Ok(output::json(&json!({
            "unidades": drive_items,
            "programas_instalados": visible.len(),
            "componentes_sistema": system_count,
            "maiores_programas": top,
            "remocoes_registradas": cleanups_count,
            "auditorias_salvas": audits_count,
        })));
    }

    let drive_rows: Vec<Vec<String>> = drive_list
        .iter()
        .map(|d| {
            vec![
                d.root.clone(),
                d.volume_name.clone(),
                audit::bytes(d.used_bytes),
                audit::bytes(d.free_bytes),
                audit::bytes(d.total_bytes),
                saved_at(&d.root).map_or_else(|| "—".into(), |at| output::age(now.saturating_sub(at))),
            ]
        })
        .collect();
    let mut text = String::new();
    if !drive_rows.is_empty() {
        text.push_str(&output::table(
            &[
                ("unidade", Align::Left),
                ("nome", Align::Left),
                ("usado", Align::Right),
                ("livre", Align::Right),
                ("total", Align::Right),
                ("mapa salvo", Align::Left),
            ],
            &drive_rows,
        ));
    }
    text.push_str(&format!(
        "Programas: {} (+{} componentes do Windows).\n",
        audit::count_of(visible.len(), "instalado", "instalados"),
        thousands(system_count),
    ));
    let top_rows: Vec<Vec<String>> = ranked
        .iter()
        .take(5)
        .map(|(p, size)| vec![size_text(*size), p.name.clone(), p.drive.clone()])
        .collect();
    if !top_rows.is_empty() {
        text.push_str(&output::table(
            &[
                ("tamanho", Align::Right),
                ("maiores programas", Align::Left),
                ("unidade", Align::Left),
            ],
            &top_rows,
        ));
        if ranked.iter().take(5).any(|(_, size)| size.is_some_and(|s| s.approximate)) {
            text.push_str("~ = estimativa do instalador, sem mapa da unidade. Para medir: Rastro.exe programas\n");
        }
    }
    text.push_str(&format!(
        "Histórico: {} e {}.\n",
        audit::count_of(cleanups_count, "remoção registrada", "remoções registradas"),
        audit::count_of(audits_count, "auditoria salva", "auditorias salvas"),
    ));
    Ok(text)
}
