//! The Desinstalar screen from the command line, in steps an agent can follow without waiting:
//! `analisar` shows what a program has; `desinstalar` saves that analysis and opens the official
//! uninstaller, whose window the user answers; `desinstalar --conferir` compares, once it is gone,
//! and lists what was left behind, ready for `remover`.

use super::{
    Options,
    output::{self, Align, CliError, Progress},
};
use crate::{
    audit::{self, InventorySummary, Program, RegistryEntry, ScanRequest, Snapshot, count_of},
    cleanup, data_dir,
    disk_map::{DiskTree, saved},
};
use serde_json::{Map, Value, json};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};

/// The installed program selected by `--chave`, exact name, or unique substring match.
fn find_program(name: &str, key: Option<&str>, apps: &[Program]) -> Result<Program, CliError> {
    let installed: Vec<&Program> = apps.iter().filter(|a| !a.stale).collect();
    if let Some(key) = key.map(str::trim).filter(|k| !k.is_empty()) {
        if let Some(exact) = installed.iter().find(|a| a.key.eq_ignore_ascii_case(key)) {
            return Ok((*exact).clone());
        }
        return Err(CliError::new(
            "nao_encontrado",
            format!(
                "Nenhum programa instalado com a chave \"{key}\". Veja as chaves com Rastro.exe programas --json."
            ),
        ));
    }
    let trimmed = name.trim();
    let exact: Vec<&&Program> = installed
        .iter()
        .filter(|a| a.name.eq_ignore_ascii_case(trimmed))
        .collect();
    match exact.as_slice() {
        [] => {}
        [one] => return Ok((**one).clone()),
        many => {
            let names: Vec<&str> = many.iter().take(10).map(|a| a.name.as_str()).collect();
            let candidates: Vec<_> = many
                .iter()
                .take(10)
                .map(|a| json!({"nome": a.name, "chave": a.key, "versao": a.version}))
                .collect();
            return Err(CliError::with_extra(
                "ambiguo",
                format!(
                    "Mais de um programa com o nome \"{trimmed}\": {}. Use --chave para escolher um.",
                    names.join("; ")
                ),
                json!({"candidatos": candidates}),
            ));
        }
    }
    let needle = audit::normalized(trimmed);
    if needle.len() < 3 {
        return Err(CliError::new(
            "termo_curto",
            "Diga pelo menos 3 letras do nome do programa.",
        ));
    }
    let found: Vec<&&Program> = installed
        .iter()
        .filter(|a| audit::normalized(&a.name).contains(&needle))
        .collect();
    match found.as_slice() {
        [one] => Ok((**one).clone()),
        [] => Err(CliError::new(
            "nao_encontrado",
            format!(
                "Nenhum programa instalado com \"{trimmed}\". Veja os nomes com Rastro.exe programas --busca TEXTO."
            ),
        )),
        many => {
            let names: Vec<&str> = many.iter().take(10).map(|a| a.name.as_str()).collect();
            let candidates: Vec<_> = many
                .iter()
                .take(10)
                .map(|a| json!({"nome": a.name, "chave": a.key, "versao": a.version}))
                .collect();
            Err(CliError::with_extra(
                "ambiguo",
                format!(
                    "Mais de um programa com \"{trimmed}\": {}. Use o nome completo, entre aspas, ou --chave.",
                    names.join("; ")
                ),
                json!({"candidatos": candidates}),
            ))
        }
    }
}

/// Drives that `audit::scan` will search for `program`: its own drive plus common user folders.
fn drives_needed_for(program: &Program) -> BTreeSet<String> {
    let mut drives = BTreeSet::new();
    let mut add = |p: &Path| {
        if let Some(d) = audit::drive_label(p) {
            drives.insert(d);
        }
    };
    for text in [&program.drive, &program.location, &program.size_target] {
        if !text.is_empty() {
            add(Path::new(text));
        }
    }
    for name in ["APPDATA", "LOCALAPPDATA", "ProgramData", "USERPROFILE", "PUBLIC"] {
        if let Some(p) = std::env::var_os(name) {
            add(Path::new(&p));
        }
    }
    for id in [
        &windows::Win32::UI::Shell::FOLDERID_LocalAppDataLow,
        &windows::Win32::UI::Shell::FOLDERID_Downloads,
        &windows::Win32::UI::Shell::FOLDERID_Desktop,
        &windows::Win32::UI::Shell::FOLDERID_Documents,
        &windows::Win32::UI::Shell::FOLDERID_SavedGames,
    ] {
        if let Some(p) = audit::known_folder(id) {
            add(&p);
        }
    }
    if audit::steam_app_id(&program.key).is_some() {
        for steam in audit::steam_install_roots() {
            add(&steam);
        }
    }
    drives
}

/// Recent saved drive maps restricted to `drives_needed`: user folders are searched in memory,
/// without wasting time loading maps for unrelated drives. Returns the loaded maps and the oldest
/// `scanned_at` timestamp among them.
fn fresh_maps(
    dados: &Path,
    drives_needed: &BTreeSet<String>,
    options: &Options,
) -> (Vec<Arc<DiskTree>>, Option<u64>) {
    if options.refresh {
        return (Vec::new(), None);
    }
    let oldest = audit::now().saturating_sub(options.max_age_or(saved::FRESH));
    let mut loaded = Vec::new();
    let mut oldest_used: Option<u64> = None;
    for s in saved::list(&saved::folder(dados)) {
        if !saved::is_drive(&s.root) || s.scanned_at < oldest {
            continue;
        }
        if !audit::drive_label(&s.root).is_some_and(|d| drives_needed.contains(&d)) {
            continue;
        }
        if let Ok(tree) = saved::load(&s) {
            oldest_used = Some(oldest_used.map_or(s.scanned_at, |cur| cur.min(s.scanned_at)));
            loaded.push(Arc::new(tree));
        }
    }
    (loaded, oldest_used)
}

fn run_scan(request: ScanRequest) -> Result<Snapshot, String> {
    let progress = RefCell::new(Progress::new());
    let snapshot = audit::scan(request, Arc::new(AtomicBool::new(false)), |message| {
        progress.borrow_mut().say(&message);
    });
    progress.borrow_mut().clear();
    snapshot
}

fn before(
    program: Program,
    apps: Vec<Program>,
    dados: &Path,
    options: &Options,
) -> Result<(Snapshot, Option<u64>), String> {
    let drives_needed = drives_needed_for(&program);
    let (maps, oldest_map_at) = fresh_maps(dados, &drives_needed, options);
    let snapshot = run_scan(ScanRequest {
        program,
        baseline: None,
        terms: Vec::new(),
        extra: Vec::new(),
        include_registry: true,
        exclude: dados.to_path_buf(),
        background: false,
        maps,
        programs: Some(apps),
    })?;
    Ok((snapshot, oldest_map_at))
}

fn registry_json(entries: &[RegistryEntry]) -> Vec<serde_json::Value> {
    entries
        .iter()
        .map(|r| {
            json!({
                "caminho": r.path,
                "valor": r.value_name,
                "confirmado": r.confirmed,
            })
        })
        .collect()
}

/// The folders where `snapshot` found files, largest first: the known folders of the program, and
/// for files elsewhere, their own folder.
fn folders_of(snapshot: &Snapshot) -> Vec<(String, u64, usize)> {
    let mut folders: BTreeMap<String, (String, u64, usize)> = BTreeMap::new();
    for file in &snapshot.files {
        let place = snapshot
            .direct_paths
            .iter()
            .filter(|d| audit::inside(&file.path, d))
            .max_by_key(|d| d.len())
            .cloned()
            .or_else(|| Path::new(&file.path).parent().map(|p| p.display().to_string()))
            .unwrap_or_default();
        let entry = folders
            .entry(place.to_lowercase())
            .or_insert_with(|| (place, 0, 0));
        entry.1 += file.bytes;
        entry.2 += 1;
    }
    let mut folders: Vec<_> = folders.into_values().collect();
    folders.sort_by_key(|(_, bytes, _)| std::cmp::Reverse(*bytes));
    folders
}

fn folder_table(folders: &[(String, u64, usize)], limit: usize) -> String {
    let shown = if limit == 0 { folders.len() } else { limit.min(folders.len()) };
    let rows: Vec<Vec<String>> = folders[..shown]
        .iter()
        .map(|(path, bytes, files)| vec![audit::bytes(*bytes), audit::thousands(*files), path.clone()])
        .collect();
    let mut text = String::new();
    if !rows.is_empty() {
        text.push_str(&output::table(
            &[("tamanho", Align::Right), ("arquivos", Align::Right), ("pasta", Align::Left)],
            &rows,
        ));
    }
    text.push_str(&output::more(folders.len() - shown));
    text
}

/// `analisar PROGRAMA`: what the program has on disk and in the Registry. Saves nothing.
pub fn analyze(name: &str, options: &Options) -> Result<String, CliError> {
    let dados = data_dir::resolve_read_only();
    let apps = audit::installed();
    let program = find_program(name, options.key.as_deref(), &apps)?;
    let (snapshot, oldest_map_at) = before(program, apps, &dados, options)?;
    let bytes: u64 = snapshot.files.iter().map(|f| f.bytes).sum();
    let folders = folders_of(&snapshot);
    if options.json {
        let folders: Vec<_> = folders
            .iter()
            .map(|(path, bytes, files)| json!({"pasta": path, "bytes": bytes, "arquivos": files}))
            .collect();
        let mut out = Map::new();
        out.insert("programa".into(), json!(snapshot.program.name));
        out.insert("versao".into(), json!(snapshot.program.version));
        out.insert("chave".into(), json!(snapshot.program.key));
        out.insert("bytes".into(), json!(bytes));
        out.insert("arquivos".into(), json!(snapshot.files.len()));
        if let Some(ts) = oldest_map_at {
            out.insert("mapa_salvo_em".into(), json!(ts));
        }
        if !snapshot.program.quiet_uninstall_string.trim().is_empty() {
            out.insert("tem_desinstalador_silencioso".into(), json!(true));
        }
        out.insert("pastas".into(), Value::Array(folders));
        out.insert("registro".into(), Value::Array(registry_json(&snapshot.registry)));
        return Ok(output::json(&Value::Object(out)));
    }
    let mut text = format!(
        "{}: {} em {}; {} no Registro.\n",
        snapshot.program.name,
        audit::bytes(bytes),
        count_of(snapshot.files.len(), "arquivo", "arquivos"),
        count_of(snapshot.registry.len(), "entrada", "entradas"),
    );
    text.push_str(&folder_table(&folders, options.limit_or(20)));
    text.push_str(&format!(
        "Para desinstalar e ver depois o que ficou: Rastro.exe desinstalar \"{}\"\n",
        snapshot.program.name
    ));
    Ok(text)
}

/// `desinstalar PROGRAMA`: saves the analysis before, as the window does, and opens the official
/// uninstaller. Returns at once unless `--aguardar` is set, in which case it waits until the
/// program disappears (up to `--timeout`, default 300 s) and runs the post-uninstall check.
pub fn uninstall(name: &str, options: &Options) -> Result<String, CliError> {
    let dados = data_dir::resolve();
    let apps = audit::installed();
    let program = find_program(name, options.key.as_deref(), &apps)?;
    if program.uninstall_string.trim().is_empty() {
        return Err(CliError::new(
            "sem_desinstalador",
            format!(
                "{} não informa um desinstalador. Remova pelo Configurações do Windows > Aplicativos.",
                program.name
            ),
        ));
    }
    let (snapshot, _) = before(program.clone(), apps, &dados, options)?;
    let folder = dados.join("auditorias");
    let saved_at = audit::save(&snapshot, &folder)?;
    let uninstaller = audit::launch_uninstaller_process(&program)?;
    let pid = uninstaller.as_ref().map(audit::UninstallerProcess::id);
    let check_cmd = format!("Rastro.exe desinstalar \"{}\" --conferir", program.name);

    if options.wait {
        let timeout_secs = options.timeout_secs.unwrap_or(300);
        let deadline = Instant::now() + Duration::from_secs(timeout_secs);
        let mut progress = Progress::new();
        progress.say(&format!(
            "Aguardando a desinstalação de {} (até {} s)…",
            program.name, timeout_secs
        ));
        let mut gone = false;
        // The full list (~150 ms) is read again only when the cheap fingerprint of the installed
        // programs changes.
        let mut last_fingerprint = None;
        loop {
            let fingerprint = crate::catalog::fingerprint(&[]);
            if last_fingerprint.replace(fingerprint) != Some(fingerprint)
                && !audit::installed()
                    .iter()
                    .any(|a| !a.stale && audit::same_program(a, &program))
            {
                gone = true;
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            std::thread::sleep(remaining.min(Duration::from_secs(1)));
        }
        if !gone {
            progress.clear();
            return Err(CliError::with_extra(
                "tempo_esgotado",
                format!(
                    "Tempo esgotado ({timeout_secs} s) aguardando a desinstalação de {}. Quando terminar, rode: {check_cmd}",
                    program.name
                ),
                json!({
                    "programa": program.name,
                    "chave": program.key,
                    "pid": pid,
                    "conferir": check_cmd,
                }),
            ));
        }
        // The program left the list; its uninstaller may still be deleting files.
        if let Some(process) = &uninstaller {
            let pid_deadline = deadline.min(Instant::now() + Duration::from_secs(10));
            while process.is_running() && Instant::now() < pid_deadline {
                let remaining = pid_deadline.saturating_duration_since(Instant::now());
                std::thread::sleep(remaining.min(Duration::from_millis(500)));
            }
        }
        progress.clear();
        let current_apps = audit::installed();
        return finish_post_uninstall(snapshot, current_apps, &dados, &folder, options);
    }

    if options.json {
        let mut out = Map::new();
        out.insert("programa".into(), json!(program.name));
        out.insert("chave".into(), json!(program.key));
        out.insert("analise_antes".into(), json!(saved_at));
        out.insert("desinstalador_aberto".into(), json!(true));
        if let Some(pid) = pid {
            out.insert("pid".into(), json!(pid));
        }
        if !program.quiet_uninstall_string.trim().is_empty() {
            out.insert("tem_desinstalador_silencioso".into(), json!(true));
        }
        out.insert("conferir".into(), json!(check_cmd));
        return Ok(output::json(&Value::Object(out)));
    }
    Ok(format!(
        "Análise de {} salva ({} arquivos) e desinstalador oficial aberto: responda a janela dele.\nQuando terminar: {check_cmd}\n",
        program.name,
        audit::thousands(snapshot.files.len()),
    ))
}

fn find_baseline(
    name: &str,
    key: Option<&str>,
    folder: &Path,
) -> Result<InventorySummary, CliError> {
    let befores: Vec<InventorySummary> = audit::history(folder)
        .into_iter()
        .filter(|s| s.phase == "Antes")
        .collect();
    if let Some(key) = key.map(str::trim).filter(|k| !k.is_empty()) {
        return befores
            .into_iter()
            .filter(|s| s.program.key.eq_ignore_ascii_case(key))
            .max_by_key(|s| s.timestamp)
            .ok_or_else(|| {
                CliError::new(
                    "sem_analise",
                    format!(
                        "Nenhuma análise antes da remoção para a chave \"{key}\". Use Rastro.exe desinstalar --chave \"{key}\" primeiro."
                    ),
                )
            });
    }
    let trimmed = name.trim();
    if let Some(exact) = befores
        .iter()
        .filter(|s| s.program.name.eq_ignore_ascii_case(trimmed))
        .max_by_key(|s| s.timestamp)
    {
        return Ok(exact.clone());
    }
    let needle = audit::normalized(trimmed);
    if needle.len() < 3 {
        return Err(CliError::new(
            "termo_curto",
            "Diga pelo menos 3 letras do nome do programa.",
        ));
    }
    let mut by_name: BTreeMap<String, &InventorySummary> = BTreeMap::new();
    for s in befores
        .iter()
        .filter(|s| audit::normalized(&s.program.name).contains(&needle))
    {
        let k = s.program.name.to_lowercase();
        by_name
            .entry(k)
            .and_modify(|cur| {
                if s.timestamp > cur.timestamp {
                    *cur = s;
                }
            })
            .or_insert(s);
    }
    let mut list: Vec<&InventorySummary> = by_name.into_values().collect();
    list.sort_by_key(|s| std::cmp::Reverse(s.timestamp));
    match list.as_slice() {
        [] => Err(CliError::new(
            "sem_analise",
            format!(
                "Nenhuma análise de \"{trimmed}\" antes da remoção. Use Rastro.exe desinstalar \"{trimmed}\" primeiro."
            ),
        )),
        [one] => Ok((*one).clone()),
        many => {
            let names: Vec<&str> = many.iter().take(10).map(|s| s.program.name.as_str()).collect();
            let candidates: Vec<_> = many
                .iter()
                .take(10)
                .map(|s| json!({"nome": s.program.name, "chave": s.program.key, "versao": s.program.version}))
                .collect();
            Err(CliError::with_extra(
                "ambiguo",
                format!(
                    "Mais de uma análise antes da remoção combina com \"{trimmed}\": {}. Use o nome completo, entre aspas, ou --chave.",
                    names.join("; ")
                ),
                json!({"candidatos": candidates}),
            ))
        }
    }
}

/// `desinstalar PROGRAMA --conferir`: once the program is gone, compares with the analysis saved
/// before and lists the folders left behind. Exit code 1 while it is still installed.
pub fn check(name: &str, options: &Options) -> (String, i32) {
    match check_inner(name, options) {
        Ok(text) => (text, 0),
        Err(err) => {
            if options.json {
                (err.into_json(), 1)
            } else {
                (err.message, 1)
            }
        }
    }
}

fn check_inner(name: &str, options: &Options) -> Result<String, CliError> {
    let dados = data_dir::resolve();
    let folder = dados.join("auditorias");
    let baseline = find_baseline(name, options.key.as_deref(), &folder)?;
    let apps = audit::installed();
    if apps.iter().any(|a| !a.stale && audit::same_program(a, &baseline.program)) {
        return Err(CliError::new(
            "ainda_instalado",
            format!(
                "{} ainda está instalado. Termine o desinstalador e confira de novo.",
                baseline.program.name
            ),
        ));
    }
    let before = audit::load_snapshot(&baseline.path)?;
    finish_post_uninstall(before, apps, &dados, &folder, options)
}

fn finish_post_uninstall(
    before: Snapshot,
    apps: Vec<Program>,
    dados: &Path,
    folder: &Path,
    options: &Options,
) -> Result<String, CliError> {
    let program = before.program.clone();
    let mut watched = before.direct_paths.clone();
    watched.push(program.location.clone());
    audit::wait_until_settled(&watched, &AtomicBool::new(false));
    let after = run_scan(ScanRequest {
        program,
        baseline: Some(before),
        terms: Vec::new(),
        extra: Vec::new(),
        include_registry: true,
        exclude: dados.to_path_buf(),
        background: false,
        maps: Vec::new(),
        programs: Some(apps),
    })?;
    let saved_at = audit::save(&after, folder)?;
    let roots: Vec<PathBuf> = cleanup::roots(&after);
    let in_roots = |path: &str| roots.iter().any(|r| audit::inside(path, &r.to_string_lossy()));
    let root_sizes: Vec<(String, u64, usize)> = roots
        .iter()
        .map(|r| {
            let text = r.display().to_string();
            let files: Vec<_> = after.files.iter().filter(|f| audit::inside(&f.path, &text)).collect();
            (text, files.iter().map(|f| f.bytes).sum(), files.len())
        })
        .collect();
    let loose: Vec<&audit::FileEntry> = after.files.iter().filter(|f| !in_roots(&f.path)).collect();
    let bytes: u64 = after.files.iter().map(|f| f.bytes).sum();

    if options.json {
        let roots: Vec<_> = root_sizes
            .iter()
            .map(|(path, bytes, files)| json!({"pasta": path, "bytes": bytes, "arquivos": files}))
            .collect();
        let loose: Vec<_> = loose.iter().map(|f| json!({"caminho": f.path, "bytes": f.bytes})).collect();
        return Ok(output::json(&json!({
            "programa": after.program.name,
            "chave": after.program.key,
            "analise_depois": saved_at,
            "bytes": bytes,
            "pastas": roots,
            "arquivos_soltos": loose,
            "registro": registry_json(&after.registry),
        })));
    }
    let mut text = format!(
        "{} foi desinstalado e deixou {} em {}; {} no Registro.\n",
        after.program.name,
        audit::bytes(bytes),
        count_of(after.files.len(), "arquivo", "arquivos"),
        count_of(after.registry.len(), "entrada", "entradas"),
    );
    text.push_str(&folder_table(&root_sizes, options.limit_or(20)));
    if !loose.is_empty() {
        text.push_str(&format!(
            "{} fora dessas pastas; --json lista cada um.\n",
            count_of(loose.len(), "arquivo solto", "arquivos soltos")
        ));
    }
    if !roots.is_empty() {
        let quoted: Vec<String> = roots.iter().map(|r| format!("\"{}\"", r.display())).collect();
        text.push_str(&format!(
            "Para enviar à Lixeira: Rastro.exe remover --depois \"{}\" {}\n",
            after.program.name,
            quoted.join(" ")
        ));
    }
    Ok(text)
}
