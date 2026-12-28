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
    disk_map::{self, DiskNode, DiskTree, NodeId, saved},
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

/// Without folders, the drives. One folder answers with its own object in JSON; several, with one
/// object for each in `resultados`, in the order asked.
pub fn disk(paths: &[PathBuf], options: &Options) -> Result<String, CliError> {
    if paths.is_empty() {
        if options.files || options.kinds || searches(options) {
            return Err(CliError::new(
                "uso_invalido",
                "Informe a pasta ou unidade para filtrar: Rastro.exe disco C:\\ ...",
            ));
        }
        let dados_ro = data_dir::resolve_read_only();
        return Ok(drives(&dados_ro, options));
    }
    let targets = paths.iter().map(|p| resolve_folder(p)).collect::<Result<Vec<_>, _>>()?;
    let (maps, places) = obtain_maps(&targets, options)?;
    let mut answers = Vec::with_capacity(targets.len());
    for (target, &(map, id)) in targets.iter().zip(&places) {
        let (tree, saved_at) = &maps[map];
        let Some(node) = tree.node(id).copied() else {
            return Err("Mapa sem a pasta pedida.".into());
        };
        answers.push(DiskAnswer {
            target,
            tree,
            saved_at: *saved_at,
            id,
            node,
            whole_drive: id == 0 && target.parent().is_none(),
            // The folder's content gives way to what was asked instead of it, unless a depth was
            // asked too.
            content: options.depth.is_some() || !(options.files || options.kinds || searches(options)),
            found: search(tree, id, options),
        });
    }
    if options.json {
        let mut values: Vec<Value> = answers.iter().map(|a| a.json(options)).collect();
        return Ok(output::json(&if values.len() == 1 {
            values.remove(0)
        } else {
            json!({"resultados": values})
        }));
    }
    let texts: Vec<String> = answers.iter().map(|a| a.text(options)).collect();
    Ok(texts.join("\n"))
}

fn searches(options: &Options) -> bool {
    options.search.is_some()
        || !options.exts.is_empty()
        || !options.folder_names.is_empty()
        || options.min_mb.is_some()
        || options.older_than_days.is_some()
}

/// Day of the last change; empty when unknown.
fn day(tree: &DiskTree, id: NodeId) -> String {
    tree.modified(id)
        .map(audit::format_date)
        .and_then(|date| date.split(' ').next().map(str::to_owned))
        .unwrap_or_default()
}

/// What a search found: the largest items, up to the limit, and the totals of all of them.
struct Found {
    items: Vec<(NodeId, u64)>,
    folders: bool,
    total: usize,
    bytes: u64,
}

fn search(tree: &DiskTree, id: NodeId, options: &Options) -> Option<Found> {
    if !searches(options) {
        return None;
    }
    let min_bytes = options.min_mb.unwrap_or(0).saturating_mul(1024 * 1024);
    let before = options
        .older_than_days
        .map(|days| audit::now().saturating_sub(days.saturating_mul(86_400)));
    let folders = !options.folder_names.is_empty();
    let mut items = if folders {
        tree.search_folders(id, &options.folder_names, min_bytes, before)
    } else {
        let needle = options.search.as_deref().unwrap_or("").trim();
        tree.search_files(id, needle, &options.exts, min_bytes, before)
    };
    let total = items.len();
    let bytes = items.iter().map(|(_, bytes)| bytes).sum();
    items.truncate(shown(options.limit_or(20), total));
    Some(Found {
        items,
        folders,
        total,
        bytes,
    })
}

/// The largest files below `id`, up to the limit, and whether others were left out.
fn largest_files(tree: &DiskTree, id: NodeId, options: &Options) -> (Vec<(NodeId, u64)>, bool) {
    let limit = match options.limit_or(20) {
        0 => usize::MAX,
        limit => limit,
    };
    let mut files: Vec<(NodeId, u64)> = tree
        .largest_files(id, limit.saturating_add(1), "")
        .into_iter()
        .filter_map(|(file, _)| Some((file, tree.node(file)?.bytes)))
        .collect();
    let truncated = files.len() > limit;
    files.truncate(limit);
    (files, truncated)
}

/// One folder of `disco`, already found in its map.
struct DiskAnswer<'a> {
    target: &'a Path,
    tree: &'a DiskTree,
    saved_at: Option<u64>,
    id: NodeId,
    node: DiskNode,
    whole_drive: bool,
    /// Whether to list what is inside the folder.
    content: bool,
    found: Option<Found>,
}

impl DiskAnswer<'_> {
    fn json(&self, options: &Options) -> Value {
        let tree = self.tree;
        let describe = |&(id, bytes): &(NodeId, u64)| {
            json!({"caminho": tree.full_path(id), "bytes": bytes, "modificada": tree.modified(id)})
        };
        let mut obj = Map::new();
        obj.insert("pasta".into(), json!(self.target));
        obj.insert("bytes".into(), json!(self.node.bytes));
        obj.insert("arquivos".into(), json!(self.node.files));
        obj.insert("pastas".into(), json!(self.node.dirs()));
        obj.insert("modificada".into(), json!(tree.modified(self.id)));
        obj.insert("incompleto".into(), json!(self.node.partial()));
        obj.insert(
            "mapa".into(),
            json!({
                "raiz": tree.root_path,
                "lido_em": tree.scanned_at,
                "salvo": self.saved_at.is_some(),
            }),
        );
        if self.whole_drive {
            obj.insert("fora_do_alcance".into(), json!(tree.unaccounted_bytes()));
        }
        if self.content {
            obj.insert("itens".into(), json_items(tree, self.id, options, 1));
        }
        let mut any_truncated = false;
        if options.files {
            let (files, truncated) = largest_files(tree, self.id, options);
            any_truncated |= truncated;
            obj.insert("maiores_arquivos".into(), files.iter().map(describe).collect());
        }
        if let Some(found) = &self.found {
            any_truncated |= found.total > found.items.len();
            let items: Vec<Value> = found
                .items
                .iter()
                .map(|item| {
                    let mut value = describe(item);
                    if found.folders {
                        value["arquivos"] = json!(tree.node(item.0).map_or(0, |n| n.files));
                    }
                    value
                })
                .collect();
            let name = if found.folders { "busca_pastas" } else { "busca_arquivos" };
            obj.insert(name.into(), Value::Array(items));
            obj.insert("total_encontrados".into(), json!(found.total));
            obj.insert("bytes_encontrados".into(), json!(found.bytes));
        }
        if options.kinds {
            let kinds: Vec<Value> = tree
                .bytes_by_kind(self.id)
                .into_iter()
                .map(|(kind, bytes)| json!({"tipo": kind.label(), "bytes": bytes}))
                .collect();
            obj.insert("tipos".into(), Value::Array(kinds));
        }
        if any_truncated {
            obj.insert("truncado".into(), json!(true));
        }
        Value::Object(obj)
    }

    fn text(&self, options: &Options) -> String {
        let (tree, node, target) = (self.tree, &self.node, self.target);
        let when = match self.saved_at {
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
        if self.whole_drive && missing >= 64 * 1024 * 1024 {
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
        if self.content {
            let mut rows = Vec::new();
            list_children(tree, self.id, node.bytes, options, 0, &mut rows);
            if !rows.is_empty() {
                text.push_str(&output::table(
                    &[
                        ("tamanho", Align::Right),
                        ("%", Align::Right),
                        ("arquivos", Align::Right),
                        ("modificada", Align::Right),
                        ("nome", Align::Left),
                    ],
                    &rows,
                ));
            }
        }
        if options.files {
            let full_paths = !std::io::stdout().is_terminal();
            let (files, truncated) = largest_files(tree, self.id, options);
            let rows: Vec<Vec<String>> = files
                .into_iter()
                .map(|(id, bytes)| {
                    let full = tree.full_path(id);
                    let shown = if full_paths {
                        full.display().to_string()
                    } else {
                        full.strip_prefix(target).unwrap_or(&full).display().to_string()
                    };
                    vec![audit::bytes(bytes), day(tree, id), shown]
                })
                .collect();
            text.push_str(&format!("Maiores arquivos em {}:\n", target.display()));
            if !rows.is_empty() {
                text.push_str(&output::table(&[("tamanho", Align::Right), ("modificada", Align::Right), ("arquivo", Align::Left)],
                    &rows,
                ));
            }
            if truncated {
                text.push_str("Lista limitada; aumente --limite para ver mais.\n");
            }
        }
        if let Some(found) = &self.found {
            text.push_str(&self.found_text(found));
        }
        if options.kinds {
            let rows: Vec<Vec<String>> = tree
                .bytes_by_kind(self.id)
                .into_iter()
                .map(|(kind, bytes)| vec![audit::bytes(bytes), percent(bytes, node.bytes), kind.label().into()])
                .collect();
            text.push_str(&output::table(
                &[("tamanho", Align::Right), ("%", Align::Right), ("tipo", Align::Left)],
                &rows,
            ));
        }
        text
    }

    /// The totals are of everything found; a list cut by the limit says so on the same line.
    fn found_text(&self, found: &Found) -> String {
        let (title, count) = if found.folders {
            ("Pastas encontradas", audit::count_of(found.total, "pasta", "pastas"))
        } else {
            ("Arquivos encontrados", audit::count_of(found.total, "arquivo", "arquivos"))
        };
        let cut = match found.items.len() {
            shown if shown == found.total => String::new(),
            1 => format!("; mostrando {} maior", if found.folders { "a" } else { "o" }),
            shown => format!(
                "; mostrando {} {} maiores",
                if found.folders { "as" } else { "os" },
                thousands(shown)
            ),
        };
        let mut text = format!(
            "{title} em {}: {count} ({}){cut}.\n",
            self.target.display(),
            audit::bytes(found.bytes),
        );
        if found.items.is_empty() {
            return text;
        }
        let mut headers = vec![
            ("tamanho", Align::Right),
            ("modificada", Align::Right),
            ("caminho", Align::Left),
        ];
        if found.folders {
            headers.insert(1, ("arquivos", Align::Right));
        }
        let rows: Vec<Vec<String>> = found
            .items
            .iter()
            .map(|&(id, bytes)| {
                let mut row = vec![
                    audit::bytes(bytes),
                    day(self.tree, id),
                    self.tree.full_path(id).display().to_string(),
                ];
                if found.folders {
                    let files = self.tree.node(id).map_or(0, |n| n.files);
                    row.insert(1, thousands(files as usize));
                }
                row
            })
            .collect();
        text.push_str(&output::table(&headers, &rows));
        text
    }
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

/// A map and, when it was saved, the date it was read.
pub(super) type ObtainedMap = (DiskTree, Option<u64>);

/// Which of the maps, and which folder in it.
pub(super) type MapPlace = (usize, NodeId);

/// The maps that cover `targets` and, for each target, which map and which folder in it. Folders
/// of the same map share it: several on `C:` open `C.mapa` once. A folder with a newer map saved
/// uses that one, as it would if asked alone.
pub(super) fn obtain_maps(
    targets: &[PathBuf],
    options: &Options,
) -> Result<(Vec<ObtainedMap>, Vec<MapPlace>), String> {
    let mut maps: Vec<ObtainedMap> = Vec::new();
    let mut places = Vec::with_capacity(targets.len());
    let dados = data_dir::resolve_read_only();
    let max_age = options.max_age_or(DEFAULT_DISK_MAX_AGE);
    for target in targets {
        let known = maps
            .iter()
            .enumerate()
            .filter_map(|(index, (tree, _))| Some((index, tree.find_path(target)?)))
            .max_by_key(|&(index, _)| maps[index].0.scanned_at);
        if let Some(place) = known
            && (options.refresh
                || saved::find(&dados, target, max_age)
                    .is_none_or(|newest| newest.scanned_at <= maps[place.0].0.scanned_at))
        {
            places.push(place);
            continue;
        }
        let map = obtain_map(target, options, false)?;
        let id = map
            .0
            .find_path(target)
            .ok_or_else(|| format!("\"{}\" não está no mapa.", target.display()))?;
        places.push((maps.len(), id));
        maps.push(map);
    }
    Ok((maps, places))
}

/// A saved map that covers `target`, or a new one, which is saved for the next question.
/// `exact`: only a map of `target` itself will do, not of a folder above it.
pub(super) fn obtain_map(
    target: &Path,
    options: &Options,
    exact: bool,
) -> Result<ObtainedMap, String> {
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
        rows.push(vec![
            audit::bytes(node.bytes),
            percent(node.bytes, whole),
            files,
            day(tree, child),
            name,
        ]);
        if node.is_dir() && level + 1 < options.levels() {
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
                "modificada": tree.modified(child),
            });
            if node.is_dir() {
                item["arquivos"] = json!(node.files);
                if level < options.levels() {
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
