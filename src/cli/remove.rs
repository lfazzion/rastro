//! Removal in two steps, for scripts and agents. `remover CAMINHO...` runs the same checks as the
//! window and saves a plan; `remover --confirmar ID` runs them all again, refuses anything that
//! changed, and sends the rest to the Recycle Bin. Never deletes permanently, whatever the
//! window's preference says, and a plan can be used only once, within 15 minutes.

use super::{
    Options,
    output::{self, Align, CliError, Progress},
};
use crate::{
    audit::{self, Program, Snapshot, count_of},
    cleanup::{self, DeleteDisposition, Plan, Removed},
    data_dir,
    disk_map::saved,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::BTreeMap,
    fs,
    io,
    path::{Path, PathBuf},
};

pub(super) const LIFETIME: u64 = 15 * 60;

#[derive(Serialize, Deserialize)]
struct SavedPlan {
    id: String,
    created_at: u64,
    items: Vec<Item>,
}

#[derive(Serialize, Deserialize)]
struct Item {
    path: PathBuf,
    file: bool,
    bytes: u64,
    files: usize,
    saves: usize,
    /// What the folder or file looked like when planned; any change refuses the removal.
    fingerprint: u64,
    /// Program whose after-uninstall audit listed this item: it must still be uninstalled on confirmation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner: Option<Program>,
    /// The after-uninstall audit that chose this folder: confirmation runs its checks again (the
    /// folder must still be one of that program's roots), not those of an unknown leftover.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    after_audit: Option<PathBuf>,
    /// For an extra copy from `duplicados`: the copy kept and its size. It must still be there,
    /// unchanged, on confirmation, or the last copy would go.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    keep: Option<(PathBuf, u64)>,
}

pub(super) fn plans(dados: &Path) -> PathBuf {
    dados.join("planos")
}

/// The after-uninstall audit named by `target` (a file, or a program), with the file it came from.
fn resolve_after_audit(target: &str, dados_ro: &Path) -> Result<(Snapshot, PathBuf), CliError> {
    let load = |path: &Path| {
        audit::load_snapshot(path)
            .map(|snapshot| (snapshot, path.to_path_buf()))
            .map_err(|msg| CliError::new("sem_analise", msg))
    };
    let trimmed = target.trim().trim_matches('"').trim();
    let candidate_path = Path::new(trimmed);
    if candidate_path.is_file() {
        let absolute = std::path::absolute(candidate_path).unwrap_or_else(|_| candidate_path.to_path_buf());
        let (snapshot, file) = load(&absolute)?;
        if snapshot.phase != "Depois" {
            return Err(CliError::new(
                "sem_analise",
                format!(
                    "A auditoria \"{}\" é da fase \"{}\", não \"Depois\". Execute desinstalar --conferir primeiro.",
                    candidate_path.display(),
                    snapshot.phase
                ),
            ));
        }
        return Ok((snapshot, file));
    }

    let folder = dados_ro.join("auditorias");
    let afters: Vec<audit::InventorySummary> = audit::history(&folder)
        .into_iter()
        .filter(|s| s.phase == "Depois")
        .collect();

    if let Some(by_file) = afters
        .iter()
        .filter(|s| {
            s.path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case(trimmed))
        })
        .max_by_key(|s| s.timestamp)
    {
        return load(&by_file.path);
    }

    if let Some(exact) = afters
        .iter()
        .filter(|s| s.program.name.eq_ignore_ascii_case(trimmed))
        .max_by_key(|s| s.timestamp)
    {
        return load(&exact.path);
    }

    let needle = audit::normalized(trimmed);
    if needle.len() < 3 {
        return Err(CliError::new(
            "sem_analise",
            format!(
                "Nenhuma auditoria Depois encontrada para \"{trimmed}\". Informe o caminho do arquivo ou pelo menos 3 letras do nome do programa."
            ),
        ));
    }

    let mut by_name: BTreeMap<String, &audit::InventorySummary> = BTreeMap::new();
    for s in afters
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
    let mut list: Vec<&audit::InventorySummary> = by_name.into_values().collect();
    list.sort_by_key(|s| std::cmp::Reverse(s.timestamp));
    match list.as_slice() {
        [] => Err(CliError::new(
            "sem_analise",
            format!(
                "Nenhuma auditoria Depois encontrada para \"{trimmed}\". Execute Rastro.exe desinstalar \"{trimmed}\" --conferir primeiro."
            ),
        )),
        [one] => load(&one.path),
        many => {
            let names: Vec<&str> = many.iter().take(10).map(|s| s.program.name.as_str()).collect();
            let candidates: Vec<_> = many
                .iter()
                .take(10)
                .map(|s| {
                    json!({
                        "nome": s.program.name,
                        "chave": s.program.key,
                        "versao": s.program.version,
                        "arquivo": s.path,
                    })
                })
                .collect();
            Err(CliError::with_extra(
                "ambiguo",
                format!(
                    "Mais de uma auditoria Depois combina com \"{trimmed}\": {}. Use o nome completo ou o caminho do arquivo.",
                    names.join("; ")
                ),
                json!({"candidatos": candidates}),
            ))
        }
    }
}

fn sort_and_dedup_paths(wanted: &mut Vec<PathBuf>) {
    // Folders first, shortest first, then case-insensitive path so equal paths are always adjacent.
    wanted.sort_by_key(|p| {
        (
            p.is_file(),
            p.as_os_str().len(),
            p.to_string_lossy().to_lowercase(),
        )
    });
    wanted.dedup_by(|a, b| a.as_os_str().eq_ignore_ascii_case(b.as_os_str()));
}

fn items_table(items: &[&Item]) -> String {
    let rows: Vec<Vec<String>> = items
        .iter()
        .map(|i| {
            let saves = if i.saves > 0 { i.saves.to_string() } else { String::new() };
            vec![
                audit::bytes(i.bytes),
                audit::thousands(i.files),
                saves,
                i.path.display().to_string(),
            ]
        })
        .collect();
    output::table(
        &[
            ("tamanho", Align::Right),
            ("arquivos", Align::Right),
            ("saves", Align::Right),
            ("caminho", Align::Left),
        ],
        &rows,
    )
}

fn items_json(items: &[&Item]) -> Vec<serde_json::Value> {
    items
        .iter()
        .map(|i| {
            json!({
                "caminho": i.path,
                "pasta": !i.file,
                "bytes": i.bytes,
                "arquivos": i.files,
                "saves": i.saves,
            })
        })
        .collect()
}

/// Checks `paths` and saves a plan for those that may go to the Recycle Bin (or only validates
/// them when `--so-verificar` is set).
pub fn plan(paths: &[PathBuf], options: &Options) -> (String, i32) {
    plan_keeping(paths, &BTreeMap::new(), options)
}

/// Like [`plan`], for extra copies of duplicate files: `keeps` gives, for each extra copy (its
/// path in lowercase), the copy that stays.
pub fn plan_keeping(
    paths: &[PathBuf],
    keeps: &BTreeMap<String, PathBuf>,
    options: &Options,
) -> (String, i32) {
    let mut input_paths: Vec<PathBuf> = paths.to_vec();
    if options.stdin {
        match read_stdin_paths() {
            Ok(paths) => input_paths.extend(paths),
            Err(err) => {
                let code = if err.code == "uso_invalido" { 2 } else { 1 };
                return if options.json {
                    (err.into_json(), code)
                } else {
                    (err.message, code)
                };
            }
        }
    }
    if input_paths.is_empty() {
        let msg = "Nenhum caminho informado. Passe CAMINHO... ou envie linhas via --stdin.";
        return if options.json {
            (output::json_error("uso_invalido", msg, None), 2)
        } else {
            (msg.into(), 2)
        };
    }
    let mut refused: Vec<(PathBuf, String)> = Vec::new();
    // `--conteudo`: what is inside each folder, each item checked on its own. For folders that
    // belong to Windows, such as Temp, whose content does not.
    if options.contents {
        let mut inside = Vec::new();
        for folder in &input_paths {
            match fs::read_dir(folder) {
                Ok(entries) => inside.extend(entries.flatten().map(|e| e.path())),
                Err(e) => refused.push((folder.clone(), format!("não é uma pasta legível: {e}"))),
            }
        }
        if inside.is_empty() && refused.is_empty() {
            return if options.json {
                (output::json(&json!({"plano": null, "itens": [], "recusados": []})), 0)
            } else {
                ("A pasta está vazia. Nada a fazer.\n".into(), 0)
            };
        }
        input_paths = inside;
    }

    let dados_ro = data_dir::resolve_read_only();
    let after_context: Option<(Snapshot, Vec<PathBuf>, PathBuf)> =
        if let Some(target) = &options.after_audit {
        match resolve_after_audit(target, &dados_ro) {
            Ok((snapshot, file)) => {
                let audit_roots = cleanup::roots(&snapshot);
                Some((snapshot, audit_roots, file))
            }
            Err(err) => {
                return if options.json {
                    (err.into_json(), 1)
                } else {
                    (err.message, 1)
                };
            }
        }
    } else {
        None
    };

    let mut progress = Progress::new();
    progress.say("Lendo os programas instalados…");
    // A fresh list: a program installed a minute ago must not lose its folder.
    let apps = audit::installed();
    progress.say("Conferindo cada item…");

    let mut wanted: Vec<PathBuf> = Vec::new();
    for raw in &input_paths {
        match std::path::absolute(raw) {
            Ok(path) => wanted.push(PathBuf::from(audit::clean_path_str(&path.to_string_lossy()))),
            Err(e) => refused.push((raw.clone(), format!("caminho inválido: {e}"))),
        }
    }
    sort_and_dedup_paths(&mut wanted);

    let mut items: Vec<Item> = Vec::new();
    for path in wanted {
        let text = path.to_string_lossy();
        if items.iter().any(|i| !i.file && audit::inside(&text, &i.path.to_string_lossy())) {
            continue;
        }
        let is_file = path.is_file();
        let keep = match keeps.get(&text.to_lowercase()) {
            None => None,
            Some(kept) => match fs::metadata(kept) {
                Ok(meta) if meta.is_file() => Some((kept.clone(), meta.len())),
                _ => {
                    let reason = format!("a cópia mantida não existe mais: {}", kept.display());
                    refused.push((path, reason));
                    continue;
                }
            },
        };
        let mut from_audit = None;
        let checked: Result<Plan, String> = if path.is_dir() {
            if let Some((snapshot, audit_roots, audit_file)) = &after_context
                && let Some(matched_root) = audit_roots
                    .iter()
                    .find(|r| r.as_os_str().eq_ignore_ascii_case(path.as_os_str()))
            {
                from_audit = Some(audit_file.clone());
                cleanup::prepare(matched_root, snapshot, &apps).map(|mut p| {
                    p.owner = Some(snapshot.program.clone());
                    p
                })
            } else {
                cleanup::prepare_orphan(&path, &apps)
            }
        } else if is_file {
            let file_owner = after_context.as_ref().and_then(|(snapshot, ..)| {
                snapshot
                    .files
                    .iter()
                    .any(|f| audit::clean_path_str(&f.path).eq_ignore_ascii_case(&text))
                    .then_some(&snapshot.program)
            });
            cleanup::prepare_file(&path, file_owner, &apps)
        } else {
            Err("não existe".into())
        };
        match checked {
            Ok(plan) if plan.saves > 0 && !options.include_saves => refused.push((
                path,
                format!(
                    "tem {}; use --incluir-saves se tiver certeza",
                    count_of(plan.saves, "save de jogo", "saves de jogo")
                ),
            )),
            Ok(plan) => items.push(Item {
                file: is_file,
                path: plan.path,
                bytes: plan.bytes,
                files: plan.files,
                saves: plan.saves,
                fingerprint: plan.fingerprint,
                owner: plan.owner,
                after_audit: from_audit,
                keep,
            }),
            Err(reason) => refused.push((path, reason)),
        }
    }
    progress.clear();

    // Long plans (`--conteudo` of Temp) show their largest items; the plan holds them all.
    let limit = if keeps.is_empty() { options.limit_or(20) } else { 0 };
    let cap = |len: usize| if limit == 0 { len } else { limit.min(len) };
    let mut largest: Vec<&Item> = items.iter().collect();
    largest.sort_by_key(|i| std::cmp::Reverse(i.bytes));
    largest.truncate(cap(items.len()));
    let hidden_items = items.len() - largest.len();
    let hidden_refused = refused.len() - cap(refused.len());
    refused.truncate(cap(refused.len()));

    let refused_json: Vec<_> = refused
        .iter()
        .map(|(path, reason)| json!({"caminho": path, "motivo": reason}))
        .collect();
    if items.is_empty() {
        if options.json {
            let answer = json!({"plano": null, "itens": [], "recusados": refused_json});
            let msg = "Nada pode ser removido: todos os itens foram recusados.";
            return (output::json_failure(answer, "nada_removivel", msg), 1);
        }
        return (
            format!(
                "Nada pode ser removido.\n{}{}",
                refused_table(&refused),
                output::more(hidden_refused)
            ),
            1,
        );
    }

    let total: u64 = items.iter().map(|i| i.bytes).sum();
    if options.dry_run {
        if options.json {
            let answer = json!({
                "plano": null,
                "so_verificar": true,
                "bytes": total,
                "total_itens": largest.len() + hidden_items,
                "itens": items_json(&largest),
                "recusados": refused_json,
            });
            return (output::json(&answer), 0);
        }
        let files: usize = items.iter().map(|i| i.files).sum();
        let mut text = format!(
            "Verificação: {}, {} em {}, podem ir para a Lixeira.\n",
            count_of(items.len(), "item", "itens"),
            audit::bytes(total),
            count_of(files, "arquivo", "arquivos"),
        );
        text.push_str(&items_table(&largest));
        text.push_str(&output::more(hidden_items));
        if !refused.is_empty() {
            text.push_str("Recusados:\n");
            text.push_str(&refused_table(&refused));
            text.push_str(&output::more(hidden_refused));
        }
        text.push_str("Nada foi removido e nenhum plano foi salvo (--so-verificar).\n");
        return (text, 0);
    }

    let (shown_json, shown_table) = if options.json {
        (items_json(&largest), String::new())
    } else {
        (Vec::new(), items_table(&largest))
    };
    let dados = data_dir::resolve();
    let now = audit::now();
    let id = new_id();
    let saved_plan = SavedPlan {
        id: id.clone(),
        created_at: now,
        items,
    };
    let dir = plans(&dados);
    forget_expired(&dir);
    let written = fs::create_dir_all(&dir).and_then(|()| {
        let data = serde_json::to_vec_pretty(&saved_plan).map_err(std::io::Error::other)?;
        audit::write_atomic(&dir.join(format!("{id}.json")), &data)
    });
    if let Err(e) = written {
        let msg = format!("Não foi possível salvar o plano: {e}");
        return if options.json {
            (output::json_error("erro_gravacao", &msg, None), 1)
        } else {
            (msg, 1)
        };
    }

    if options.json {
        let answer = json!({
            "plano": id,
            "expira_em": now + LIFETIME,
            "bytes": total,
            "total_itens": saved_plan.items.len(),
            "itens": shown_json,
            "recusados": refused_json,
            "confirmar": format!("Rastro.exe remover --confirmar {id}"),
        });
        return (output::json(&answer), 0);
    }
    let files: usize = saved_plan.items.iter().map(|i| i.files).sum();
    let mut text = format!(
        "Plano {id}: {}, {} em {}, para a Lixeira.\n",
        count_of(saved_plan.items.len(), "item", "itens"),
        audit::bytes(total),
        count_of(files, "arquivo", "arquivos"),
    );
    text.push_str(&shown_table);
    text.push_str(&output::more(hidden_items));
    if !refused.is_empty() {
        text.push_str("Recusados:\n");
        text.push_str(&refused_table(&refused));
        text.push_str(&output::more(hidden_refused));
    }
    text.push_str(&format!(
        "Nada foi removido ainda. Para confirmar em até 15 min: Rastro.exe remover --confirmar {id}\n"
    ));
    (text, 0)
}

/// Sends the items of plan `id` to the Recycle Bin. Exit code 0 when all went, 3 when only some
/// did, 1 when none did.
pub fn confirm(id: &str, options: &Options) -> (String, i32) {
    let dados = data_dir::resolve();
    let dir = plans(&dados);
    let valid = id.len() == 8 && id.chars().all(|c| c.is_ascii_hexdigit());
    let file = dir.join(format!("{}.json", id.to_ascii_lowercase()));
    let Some(saved_plan) = valid
        .then(|| fs::read(&file).ok())
        .flatten()
        .and_then(|data| serde_json::from_slice::<SavedPlan>(&data).ok())
    else {
        let msg = format!(
            "Plano {id} não encontrado ou já usado. Prepare outro com Rastro.exe remover CAMINHO."
        );
        return if options.json {
            (output::json_error("plano_invalido", &msg, None), 1)
        } else {
            (msg, 1)
        };
    };
    // Used once: removed before anything else, so a second confirmation cannot repeat it. If it
    // cannot be removed, another confirmation could run it again: nothing is done.
    if let Err(e) = fs::remove_file(&file) {
        let msg = format!("Não foi possível marcar o plano {id} como usado ({e}); nada foi removido.");
        return if options.json {
            (output::json_error("erro_plano", &msg, None), 1)
        } else {
            (msg, 1)
        };
    }
    if audit::now().saturating_sub(saved_plan.created_at) > LIFETIME {
        let msg = "O plano passou de 15 minutos. Prepare outro: o disco pode ter mudado.";
        return if options.json {
            (output::json_error("plano_expirado", msg, None), 1)
        } else {
            (msg.into(), 1)
        };
    }

    let mut progress = Progress::new();
    progress.say("Lendo os programas instalados…");
    let apps = audit::installed();
    let mut removed: Vec<Removed> = Vec::new();
    let mut failed: Vec<(PathBuf, String)> = Vec::new();
    let mut audits: BTreeMap<PathBuf, Result<Snapshot, String>> = BTreeMap::new();
    for item in saved_plan.items {
        progress.say(&format!("Enviando {} para a Lixeira…", item.path.display()));
        let plan = Plan {
            path: item.path.clone(),
            bytes: item.bytes,
            files: item.files,
            saves: item.saves,
            fingerprint: item.fingerprint,
            owner: item.owner,
        };
        // `false`: the Recycle Bin always, never a permanent deletion.
        let kept_intact = item.keep.as_ref().filter(|(kept, bytes)| {
            fs::metadata(kept).is_ok_and(|m| m.is_file() && m.len() == *bytes)
        });
        let result = if item.keep.is_some() && kept_intact.is_none() {
            Err("A cópia mantida não existe mais ou mudou: esta seria a última cópia.".into())
        } else if item.file {
            cleanup::recycle_file(&plan, &apps, false)
        } else if let Some(file) = &item.after_audit {
            // Chosen from an after-uninstall audit: the same checks as when it was planned.
            match audits
                .entry(file.clone())
                .or_insert_with(|| audit::load_snapshot(file))
            {
                Ok(snapshot) => cleanup::recycle(&plan, snapshot, &apps, false),
                Err(_) => Err("A auditoria usada no plano não pode mais ser lida.".into()),
            }
        } else if let Some(owner) = &plan.owner
            && apps.iter().any(|a| !a.stale && audit::same_program(a, owner))
        {
            Err("O aplicativo ainda está instalado. Desinstale e verifique as sobras antes de limpar.".into())
        } else {
            cleanup::recycle_orphan(&plan, &apps, false)
        };
        match result {
            Ok(disposition) => removed.push((item.path, item.file, item.bytes, disposition)),
            Err(reason) => failed.push((item.path, reason)),
        }
    }
    progress.say("Atualizando os mapas salvos…");
    cleanup::record_removals(&dados, &removed, "linha de comando");
    let paths: Vec<(PathBuf, bool)> = removed
        .iter()
        .map(|(path, _, _, d)| (path.clone(), *d == DeleteDisposition::DeletedPermanently))
        .collect();
    saved::forget_removed(&dados, &paths);
    progress.clear();

    let code = match (removed.is_empty(), failed.is_empty()) {
        (_, true) => 0,
        (false, false) => 3,
        (true, false) => 1,
    };
    let freed: u64 = removed.iter().map(|(_, _, bytes, _)| bytes).sum();
    if options.json {
        let removed: Vec<_> = removed
            .iter()
            .map(|(path, _, bytes, d)| {
                json!({"caminho": path, "bytes": bytes, "lixeira": *d == DeleteDisposition::Recycled})
            })
            .collect();
        let failed: Vec<_> = failed
            .iter()
            .map(|(path, reason)| json!({"caminho": path, "motivo": reason}))
            .collect();
        let answer = json!({"removidos": removed, "bytes": freed, "falharam": failed});
        let text = match code {
            0 => output::json(&answer),
            3 => output::json_failure(answer, "parcial", "Parte do plano não foi removida."),
            _ => output::json_failure(answer, "nada_removido", "Nenhum item do plano foi removido."),
        };
        return (text, code);
    }
    let mut text = format!(
        "{} para a Lixeira ({}).\n",
        count_of(removed.len(), "item enviado", "itens enviados"),
        audit::bytes(freed),
    );
    if !failed.is_empty() {
        text.push_str("Não removidos:\n");
        text.push_str(&refused_table(&failed));
    }
    if !removed.is_empty() {
        text.push_str(
            "Para desfazer, restaure pela Lixeira do Windows. O espaço só é liberado ao esvaziá-la.\n",
        );
    }
    (text, code)
}

/// The paths sent to `remover --stdin`, one per line.
fn read_stdin_paths() -> Result<Vec<PathBuf>, CliError> {
    use std::io::{IsTerminal, Read};
    let stdin = io::stdin();
    // Typed at the keyboard, the command would wait for an end that never comes.
    if stdin.is_terminal() {
        return Err(CliError::new(
            "uso_invalido",
            "--stdin lê os caminhos enviados por outro comando: ... | Rastro.exe remover --stdin",
        ));
    }
    let mut bytes = Vec::new();
    stdin.lock().read_to_end(&mut bytes).map_err(|e| {
        CliError::new(
            "erro_leitura",
            format!("Não foi possível ler os caminhos da entrada padrão: {e}"),
        )
    })?;
    let text = decode_piped(&bytes);
    // No Windows path has `?`: the sender replaced accents before they arrived, as Windows
    // PowerShell 5.1 does with its default `$OutputEncoding`.
    if text.contains('?') {
        return Err(CliError::new(
            "uso_invalido",
            "Os caminhos chegaram com ? no lugar de acentos. No Windows PowerShell, rode antes: $OutputEncoding = [Text.UTF8Encoding]::new($false); ou passe os caminhos como argumentos.",
        ));
    }
    Ok(text
        .lines()
        .map(|line| super::path_arg(line.trim()))
        .filter(|path| !path.as_os_str().is_empty())
        .collect())
}

/// Text from a pipe: UTF-8 (PowerShell 7 and most tools), UTF-16 with its mark, or else the
/// console's code page, which Windows PowerShell 5.1 and `cmd` use.
fn decode_piped(bytes: &[u8]) -> String {
    use windows::Win32::{
        Globalization::{GetACP, GetOEMCP, MULTI_BYTE_TO_WIDE_CHAR_FLAGS, MultiByteToWideChar},
        System::Console::GetConsoleCP,
    };
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
        return String::from_utf16_lossy(&units);
    }
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    if let Ok(text) = std::str::from_utf8(bytes) {
        return text.to_owned();
    }
    // UTF-8 was just tried: a console set to it (`chcp 65001`) says nothing about these bytes, so
    // the system's own code pages, and in the end Windows-1252, which reads every byte.
    const UTF8: u32 = 65_001;
    let code_page = [unsafe { GetConsoleCP() }, unsafe { GetOEMCP() }, unsafe { GetACP() }]
        .into_iter()
        .find(|&cp| cp != 0 && cp != UTF8)
        .unwrap_or(1_252);
    let flags = MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0);
    let len = unsafe { MultiByteToWideChar(code_page, flags, bytes, None) };
    if len <= 0 {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let mut wide = vec![0u16; len as usize];
    let written = unsafe { MultiByteToWideChar(code_page, flags, bytes, Some(&mut wide)) };
    wide.truncate(written.max(0) as usize);
    String::from_utf16_lossy(&wide)
}

fn refused_table(rows: &[(PathBuf, String)]) -> String {
    let rows: Vec<Vec<String>> = rows
        .iter()
        .map(|(path, reason)| vec![path.display().to_string(), reason.clone()])
        .collect();
    output::table(&[("caminho", Align::Left), ("motivo", Align::Left)], &rows)
}

/// Eight hexadecimal digits, different for every plan.
pub(super) fn new_id() -> String {
    use std::hash::{BuildHasher, RandomState};
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let hash = RandomState::new().hash_one((nanos, std::process::id()));
    format!("{:08x}", hash as u32)
}

fn is_removal_plan_file(path: &Path) -> bool {
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        && path
            .file_stem()
            .and_then(|s| s.to_str())
            .is_some_and(|stem| stem.len() == 8 && stem.chars().all(|c| c.is_ascii_hexdigit()))
}

fn forget_expired(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let now = audit::now();
    // Only removal plans (`<8hex>.json`): leave `.tmp` files and `reg-<8hex>.json` plans alone.
    let plans = entries
        .flatten()
        .filter(|e| is_removal_plan_file(&e.path()));
    for entry in plans {
        // Do not delete on transient read failures (e.g. another process locking the file).
        let Ok(data) = fs::read(entry.path()) else {
            continue;
        };
        let expired = match serde_json::from_slice::<SavedPlan>(&data) {
            Ok(plan) => now.saturating_sub(plan.created_at) > LIFETIME,
            Err(_) => true,
        };
        if expired {
            let _ = fs::remove_file(entry.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_ids_are_short_and_differ() {
        let (a, b) = (new_id(), new_id());
        assert_eq!(a.len(), 8);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn duplicate_same_length_paths_are_deduplicated_case_insensitively() {
        let mut paths = vec![
            PathBuf::from(r"C:\tmp\a.txt"),
            PathBuf::from(r"C:\tmp\b.txt"),
            PathBuf::from(r"C:\TMP\A.TXT"),
            PathBuf::from(r"C:\tmp\c.txt"),
            PathBuf::from(r"c:\tmp\b.txt"),
        ];
        sort_and_dedup_paths(&mut paths);
        assert_eq!(paths.len(), 3);
        let lower: Vec<String> = paths
            .iter()
            .map(|p| p.to_string_lossy().to_lowercase())
            .collect();
        assert_eq!(lower, vec![r"c:\tmp\a.txt", r"c:\tmp\b.txt", r"c:\tmp\c.txt"]);
    }

    #[test]
    fn an_unknown_or_malformed_plan_removes_nothing_and_returns_valid_json() {
        let options = Options::default();
        assert_eq!(confirm("00000000", &options).1, 1);
        assert_eq!(confirm(r"..\..\x", &options).1, 1);

        let json_options = Options {
            json: true,
            ..Options::default()
        };
        for id in ["00000000", r"..\..\x"] {
            let (text, code) = confirm(id, &json_options);
            assert_eq!(code, 1);
            assert!(text.is_ascii(), "{text}");
            let val: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(val["versao_esquema"], output::SCHEMA_VERSION);
            assert_eq!(val["codigo"], "plano_invalido");
            assert!(val["erro"].as_str().is_some_and(|s| !s.is_empty()));
        }
    }

    #[test]
    fn forget_expired_ignores_registry_plans_and_legacy_plan_deserializes_without_owner() {
        let dir = std::env::temp_dir().join(format!(
            "rastro-remove-plan-test-{}-{}",
            std::process::id(),
            audit::now()
        ));
        let _ = fs::create_dir_all(&dir);
        let reg_plan = dir.join("reg-0a1b2c3d.json");
        fs::write(&reg_plan, br#"{"id":"0a1b2c3d","created_at":9999999999,"items":[]}"#).unwrap();

        forget_expired(&dir);
        assert!(reg_plan.is_file(), "forget_expired must not delete reg-*.json plans");
        let _ = fs::remove_dir_all(&dir);

        let legacy = br#"{"id":"deadbeef","created_at":123,"items":[{"path":"C:\\A","file":false,"bytes":1,"files":1,"saves":0,"fingerprint":9}]}"#;
        let parsed: SavedPlan = serde_json::from_slice(legacy).unwrap();
        assert_eq!(parsed.items.len(), 1);
        assert!(parsed.items[0].owner.is_none());
    }

    #[test]
    fn piped_paths_are_read_in_any_encoding_windows_sends() {
        let utf8 = "C:\\Jogos\\Ação\r\nC:\\Temp\\x\n";
        assert_eq!(decode_piped(utf8.as_bytes()), utf8);
        let mut bom = vec![0xEF, 0xBB, 0xBF];
        bom.extend_from_slice(utf8.as_bytes());
        assert_eq!(decode_piped(&bom), utf8);
        let mut utf16 = vec![0xFF, 0xFE];
        utf16.extend(utf8.encode_utf16().flat_map(u16::to_le_bytes));
        assert_eq!(decode_piped(&utf16), utf8);
        // Not UTF-8: read with the console's code page, never dropped.
        let legacy = decode_piped(b"C:\\Jogos\\A\xe7\xc6o\r\n");
        assert!(legacy.starts_with("C:\\Jogos\\A") && legacy.ends_with("o\r\n"));
        assert!(!legacy.contains('\u{FFFD}'));
    }

    #[test]
    fn a_planned_copy_keeps_its_kept_copy() {
        let item: Item = serde_json::from_value(serde_json::json!({
            "path": "C:\\a\\b.bin", "file": true, "bytes": 1, "files": 1, "saves": 0,
            "fingerprint": 7, "keep": ["C:\\a\\c.bin", 1],
        }))
        .unwrap();
        assert_eq!(item.keep, Some((PathBuf::from("C:\\a\\c.bin"), 1)));
        assert!(item.after_audit.is_none());
    }
}
