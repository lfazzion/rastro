//! `registro`: what the Registro screen shows. Entries whose program or file no longer exists,
//! grouped by the program they came from, or, with `--busca`, every entry that mentions a name.
//! Also supports safe two-step HKCU-only cleanup (`--limpar-hkcu` -> `--confirmar-registro ID`)
//! with automatic `.reg` + `.json` backup before deletion; HKLM cleanup remains in the window.

use super::{
    Options,
    output::{self, Align, CliError, Progress},
    remove::{LIFETIME, new_id, plans},
};
use crate::{
    audit::{self, count_of},
    data_dir, disk_map,
    registry::{self, DeadRegistryItem, RegistryHive, RegistryTargetKind},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    fs,
    path::Path,
    sync::atomic::AtomicBool,
};

#[derive(Serialize, Deserialize)]
struct SavedRegistryPlan {
    id: String,
    created_at: u64,
    items: Vec<PlannedRegistryItem>,
}

#[derive(Serialize, Deserialize)]
struct PlannedRegistryItem {
    path: String,
    value_name: String,
    origin: String,
    category: String,
    /// What made the entry dead when planned: a different target on confirmation means the
    /// entry was rewritten meanwhile, and it is left alone.
    target_kind: RegistryTargetKind,
    missing_target: String,
}

fn shown_count(limit: usize, total: usize) -> usize {
    if limit == 0 { total } else { limit.min(total) }
}

pub fn registry(options: &Options) -> Result<String, CliError> {
    match options.search.as_deref().map(str::trim) {
        Some(query) => lookup(query, options),
        None => dead_references(options),
    }
}

fn dead_references(options: &Options) -> Result<String, CliError> {
    let dados = data_dir::resolve_read_only();
    let ignored = registry::load_ignored_registry(&dados);
    let progress = RefCell::new(Progress::new());
    progress.borrow_mut().say("Lendo os programas instalados…");
    let apps = audit::installed();
    let mut report =
        registry::scan_dead_references(&apps, &ignored, &AtomicBool::new(false), |step, _, _| {
            progress.borrow_mut().say(step);
        })?;
    progress.borrow_mut().clear();

    if let Some(origin) = options.origin.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        report.retain_items(|i| {
            disk_map::contains_text(&i.origin_name, origin)
                || disk_map::contains_text(&i.origin_key, origin)
        });
    }

    let limit = options.limit_or(20);
    let groups = report.group_by_origin();
    let shown = shown_count(limit, groups.len());
    let item_count = shown_count(limit, report.items.len());
    if options.json {
        let origens: Vec<_> = groups[..shown]
            .iter()
            .map(|g| {
                json!({
                    "origem": g.origin_name,
                    "itens": g.item_indices.len(),
                    "limpaveis": g.total_cleanable(),
                })
            })
            .collect();
        let items: Vec<_> = report.items[..item_count]
            .iter()
            .map(|i| {
                json!({
                    "caminho": i.path,
                    "valor": i.value_name,
                    "categoria": i.category.label(),
                    "alvo_ausente": i.missing_target,
                    "origem": i.origin_name,
                    "motivo": i.reason,
                    "limpavel_sem_admin": i.safe_to_clean_hkcu,
                    "limpavel_com_admin": i.safe_to_clean_hklm,
                })
            })
            .collect();
        return Ok(output::json(&json!({
            "total": report.items.len(),
            "mostrados": item_count,
            "limpaveis_sem_admin": report.hkcu_cleanable_count(),
            "limpaveis_com_admin": report.hklm_cleanable_count(),
            "ignorados": report.skipped_ignored,
            "origens": origens,
            "itens": items,
        })));
    }

    let mut text = format!(
        "{} no Registro: {} sem administrador, {} com administrador.\n",
        count_of(report.items.len(), "referência morta", "referências mortas"),
        count_of(report.hkcu_cleanable_count(), "pode ser limpa", "podem ser limpas"),
        audit::thousands(report.hklm_cleanable_count()),
    );
    let alerts = report.security_alert_count();
    if alerts > 0 {
        text.push_str(&format!(
            "Atenção: {} de depuração (IFEO) redirecionam ou bloqueiam programas.\n",
            count_of(alerts, "entrada", "entradas")
        ));
    }
    let rows: Vec<Vec<String>> = groups[..shown]
        .iter()
        .map(|g| {
            let first = &report.items[g.item_indices[0]];
            vec![
                audit::thousands(g.item_indices.len()),
                audit::thousands(g.total_cleanable()),
                g.origin_name.clone(),
                first.category.label().to_owned(),
            ]
        })
        .collect();
    if !rows.is_empty() {
        text.push_str(&output::table(
            &[
                ("itens", Align::Right),
                ("limpáveis", Align::Right),
                ("origem", Align::Left),
                ("tipo do primeiro", Align::Left),
            ],
            &rows,
        ));
    }
    text.push_str(&output::more(groups.len() - shown));
    text.push_str(
        "Nada foi alterado. Para limpar entradas HKCU com backup automático: Rastro.exe registro --limpar-hkcu; HKLM exige a tela Registro.\n",
    );
    Ok(text)
}

fn lookup(query: &str, options: &Options) -> Result<String, CliError> {
    if query.chars().count() < 3 {
        return Err(CliError::new(
            "termo_curto",
            "--busca precisa de pelo menos 3 letras.",
        ));
    }
    let mut progress = Progress::new();
    progress.say(&format!("Procurando \"{query}\" no Registro…"));
    let mut issues = Vec::new();
    let entries = audit::scan_registry(&[query.to_owned()], &AtomicBool::new(false), &mut issues)?;
    progress.clear();
    let shown = shown_count(options.limit_or(20), entries.len());
    if options.json {
        let items: Vec<_> = entries[..shown]
            .iter()
            .map(|e| json!({"caminho": e.path, "valor": e.value_name, "motivo": e.reason, "confirmado": e.confirmed}))
            .collect();
        return Ok(output::json(&json!({
            "busca": query,
            "total": entries.len(),
            "mostrados": shown,
            "itens": items,
        })));
    }
    let mut text = format!(
        "{} com \"{query}\" no Registro.\n",
        count_of(entries.len(), "entrada", "entradas")
    );
    let rows: Vec<Vec<String>> = entries[..shown]
        .iter()
        .map(|e| {
            let value = if e.value_name.is_empty() { "(chave)" } else { &e.value_name };
            vec![e.path.clone(), value.to_owned()]
        })
        .collect();
    if !rows.is_empty() {
        text.push_str(&output::table(&[("caminho", Align::Left), ("valor", Align::Left)], &rows));
    }
    text.push_str(&output::more(entries.len() - shown));
    Ok(text)
}

fn hkcu_items_json(items: &[&DeadRegistryItem]) -> Vec<serde_json::Value> {
    items
        .iter()
        .map(|i| {
            json!({
                "caminho": i.path,
                "valor": i.value_name,
                "origem": i.origin_name,
                "categoria": i.category.label(),
                "alvo_ausente": i.missing_target,
            })
        })
        .collect()
}

fn hkcu_items_table(items: &[&DeadRegistryItem]) -> String {
    let rows: Vec<Vec<String>> = items
        .iter()
        .map(|i| {
            let value = if i.value_name.is_empty() { "(chave)" } else { &i.value_name };
            vec![
                i.origin_name.clone(),
                i.category.label().to_owned(),
                i.path.clone(),
                value.to_owned(),
            ]
        })
        .collect();
    output::table(
        &[
            ("origem", Align::Left),
            ("categoria", Align::Left),
            ("caminho", Align::Left),
            ("valor", Align::Left),
        ],
        &rows,
    )
}

fn is_safe_hkcu_item(item: &DeadRegistryItem) -> bool {
    item.hive == RegistryHive::Hkcu
        && item.safe_to_clean_hkcu
        && !item.category.is_security_alert()
}

/// Step 1 of HKCU-only Registry cleanup: scans live dead references, keeps ONLY verified
/// non-admin HKCU entries (never HKLM), and saves a one-time 15-minute plan (unless
/// `--so-verificar` is set).
pub fn plan_hkcu(options: &Options) -> (String, i32) {
    let dados_ro = data_dir::resolve_read_only();
    let ignored = registry::load_ignored_registry(&dados_ro);
    let progress = RefCell::new(Progress::new());
    progress.borrow_mut().say("Lendo os programas instalados…");
    let apps = audit::installed();
    let report = match registry::scan_dead_references(
        &apps,
        &ignored,
        &AtomicBool::new(false),
        |step, _, _| progress.borrow_mut().say(step),
    ) {
        Ok(report) => report,
        Err(msg) => {
            progress.borrow_mut().clear();
            return if options.json {
                (output::json_error("erro", &msg, None), 1)
            } else {
                (msg, 1)
            };
        }
    };
    progress.borrow_mut().clear();

    let origin_filter = options
        .origin
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let cleanable: Vec<&DeadRegistryItem> = report
        .items
        .iter()
        .filter(|i| {
            is_safe_hkcu_item(i)
                && origin_filter.is_none_or(|needle| {
                    disk_map::contains_text(&i.origin_name, needle)
                        || disk_map::contains_text(&i.origin_key, needle)
                })
        })
        .collect();

    // Nothing to clean is an answer, not a failure: code 0 and no plan, as in every command.
    if cleanable.is_empty() {
        if options.json {
            return (
                output::json(&json!({"plano": null, "total": 0, "itens": []})),
                0,
            );
        }
        return (
            "Nenhuma referência morta HKCU elegível para limpeza automática. Nada a fazer.\n".into(),
            0,
        );
    }

    let total = cleanable.len();
    let shown = shown_count(options.limit_or(20), total);

    if options.dry_run {
        if options.json {
            return (
                output::json(&json!({
                    "plano": null,
                    "so_verificar": true,
                    "total": total,
                    "mostrados": shown,
                    "itens": hkcu_items_json(&cleanable[..shown]),
                })),
                0,
            );
        }
        let mut text = format!(
            "Verificação HKCU: {} elegíveis para limpeza com backup automático.\n",
            count_of(total, "referência morta", "referências mortas"),
        );
        text.push_str(&hkcu_items_table(&cleanable[..shown]));
        text.push_str(&output::more(total - shown));
        text.push_str("Nada foi alterado e nenhum plano foi salvo (--so-verificar).\n");
        return (text, 0);
    }

    let dados = data_dir::resolve();
    let now = audit::now();
    let id = new_id();
    let saved_plan = SavedRegistryPlan {
        id: id.clone(),
        created_at: now,
        // Only what was shown: a plan never cleans entries nobody saw. `--limite 0` shows all.
        items: cleanable[..shown]
            .iter()
            .map(|i| PlannedRegistryItem {
                path: i.path.clone(),
                value_name: i.value_name.clone(),
                origin: i.origin_name.clone(),
                category: i.category.label().to_owned(),
                target_kind: i.target_kind.clone(),
                missing_target: i.missing_target.clone(),
            })
            .collect(),
    };
    let dir = plans(&dados);
    forget_expired_reg_plans(&dir);
    let written = fs::create_dir_all(&dir).and_then(|()| {
        let data = serde_json::to_vec_pretty(&saved_plan).map_err(std::io::Error::other)?;
        audit::write_atomic(&dir.join(format!("reg-{id}.json")), &data)
    });
    if let Err(e) = written {
        let msg = format!("Não foi possível salvar o plano do Registro: {e}");
        return if options.json {
            (output::json_error("erro_gravacao", &msg, None), 1)
        } else {
            (msg, 1)
        };
    }

    let backups = dados.join("backups-registro");
    let confirm_cmd = format!("Rastro.exe registro --confirmar-registro {id}");
    if options.json {
        return (
            output::json(&json!({
                "plano": id,
                "expira_em": now + LIFETIME,
                "total": total,
                "mostrados": shown,
                "itens": hkcu_items_json(&cleanable[..shown]),
                "confirmar": confirm_cmd,
                "pasta_backups": backups,
            })),
            0,
        );
    }
    let mut text = format!(
        "Plano de Registro {id}: {} HKCU (backup automático antes em {}).\n",
        count_of(shown, "referência morta", "referências mortas"),
        backups.display(),
    );
    text.push_str(&hkcu_items_table(&cleanable[..shown]));
    if total > shown {
        text.push_str(&format!(
            "Outras {} ficam fora deste plano; use --limite 0 para incluir todas.\n",
            total - shown
        ));
    }
    text.push_str(&format!(
        "Nada foi alterado ainda. Para confirmar em até 15 min: {confirm_cmd}\n"
    ));
    (text, 0)
}

/// Step 2 of HKCU-only Registry cleanup: atomically consumes the one-time plan, re-scans live
/// dead references to prevent TOCTOU, backs up to `dados\backups-registro\` (`.reg` + `.json`),
/// and cleans only verified HKCU items. Exit codes: 0 all cleaned, 3 partial, 1 none cleaned.
pub fn confirm_hkcu(id: &str, options: &Options) -> (String, i32) {
    let dados = data_dir::resolve();
    let dir = plans(&dados);
    let valid = id.len() == 8 && id.chars().all(|c| c.is_ascii_hexdigit());
    let file = dir.join(format!("reg-{}.json", id.to_ascii_lowercase()));
    let Some(saved_plan) = valid
        .then(|| fs::read(&file).ok())
        .flatten()
        .and_then(|data| serde_json::from_slice::<SavedRegistryPlan>(&data).ok())
    else {
        let msg = format!(
            "Plano de Registro {id} não encontrado ou já usado. Prepare outro com Rastro.exe registro --limpar-hkcu."
        );
        return if options.json {
            (output::json_error("plano_invalido", &msg, None), 1)
        } else {
            (msg, 1)
        };
    };
    // One-time use: remove plan file BEFORE any registry mutation.
    if let Err(e) = fs::remove_file(&file) {
        let msg = format!(
            "Não foi possível marcar o plano de Registro {id} como usado ({e}); nada foi alterado."
        );
        return if options.json {
            (output::json_error("erro_plano", &msg, None), 1)
        } else {
            (msg, 1)
        };
    }
    if audit::now().saturating_sub(saved_plan.created_at) > LIFETIME {
        let msg = "O plano de Registro passou de 15 minutos. Prepare outro: o Registro pode ter mudado.";
        return if options.json {
            (output::json_error("plano_expirado", msg, None), 1)
        } else {
            (msg.into(), 1)
        };
    }

    let ignored = registry::load_ignored_registry(&dados);
    let progress = RefCell::new(Progress::new());
    progress.borrow_mut().say("Revalidando referências HKCU no Registro…");
    let apps = audit::installed();
    let report = match registry::scan_dead_references(
        &apps,
        &ignored,
        &AtomicBool::new(false),
        |step, _, _| progress.borrow_mut().say(step),
    ) {
        Ok(report) => report,
        Err(msg) => {
            progress.borrow_mut().clear();
            return if options.json {
                (output::json_error("erro", &msg, None), 1)
            } else {
                (msg, 1)
            };
        }
    };

    let fresh_hkcu: HashMap<(String, String), &DeadRegistryItem> = report
        .items
        .iter()
        .filter(|i| is_safe_hkcu_item(i))
        .map(|i| ((i.path.to_lowercase(), i.value_name.to_lowercase()), i))
        .collect();

    let mut seen_keys = HashSet::new();
    let mut matched: Vec<DeadRegistryItem> = Vec::new();
    let mut ignored_changed: Vec<(String, String, String)> = Vec::new();
    for planned in saved_plan.items {
        let key = (planned.path.to_lowercase(), planned.value_name.to_lowercase());
        if !seen_keys.insert(key.clone()) {
            continue;
        }
        if let Some(&live) = fresh_hkcu.get(&key) {
            // Still dead, but pointing somewhere else: rewritten since the plan, so not what the
            // user approved.
            if live.target_kind != planned.target_kind
                || !live
                    .missing_target
                    .eq_ignore_ascii_case(&planned.missing_target)
            {
                ignored_changed.push((
                    planned.path,
                    planned.value_name,
                    "mudou desde o plano".into(),
                ));
                continue;
            }
            matched.push(live.clone());
        } else {
            ignored_changed.push((
                planned.path,
                planned.value_name,
                "não é mais morta ou elegível para limpeza HKCU".into(),
            ));
        }
    }

    let ignored_json: Vec<_> = ignored_changed
        .iter()
        .map(|(path, val, reason)| json!({"caminho": path, "valor": val, "motivo": reason}))
        .collect();

    if matched.is_empty() {
        progress.borrow_mut().clear();
        let msg = "Nenhum item do plano continua elegível para limpeza HKCU; nada foi alterado.";
        return if options.json {
            (
                output::json_error(
                    "nada_limpavel",
                    msg,
                    Some(json!({"ignorados_alterados": ignored_json})),
                ),
                1,
            )
        } else {
            (format!("{msg}\n"), 1)
        };
    }

    // Defense-in-depth: strictly reject any non-HKCU item before mutation (never touches HKLM / UAC).
    if matched.iter().any(|i| !is_safe_hkcu_item(i)) {
        progress.borrow_mut().clear();
        let msg = "Item fora do escopo HKCU seguro recusado; nada foi alterado.";
        return if options.json {
            (output::json_error("recusado", msg, None), 1)
        } else {
            (format!("{msg}\n"), 1)
        };
    }

    progress
        .borrow_mut()
        .say("Salvando backup e limpando entradas HKCU…");
    let result = registry::clean_registry_items(&matched, &dados);
    progress.borrow_mut().clear();

    let res = match result {
        Ok(res) => res,
        Err(msg) => {
            return if options.json {
                (output::json_error("erro_limpeza", &msg, None), 1)
            } else {
                (msg, 1)
            };
        }
    };

    let removed_count = res.removed_ids.len();
    let code = match (
        removed_count == 0,
        res.failed.is_empty() && ignored_changed.is_empty(),
    ) {
        (true, _) => 1,
        (false, true) => 0,
        (false, false) => 3,
    };

    if options.json {
        let failed_json: Vec<_> = res
            .failed
            .iter()
            .map(|(path, reason)| json!({"caminho": path, "motivo": reason}))
            .collect();
        let mut answer = json!({
            "removidos": removed_count,
            "falharam": failed_json,
            "ignorados_alterados": ignored_json,
        });
        if removed_count > 0 {
            answer["backup_reg"] = json!(res.backup_reg);
            answer["backup_json"] = json!(res.backup_json);
            answer["valores_salvos"] = json!(res.backed_up_values);
        }
        let text = match code {
            0 => output::json(&answer),
            3 => output::json_failure(answer, "parcial", "Parte do plano não foi limpa."),
            _ => output::json_failure(answer, "nada_limpo", "Nenhuma referência foi limpa."),
        };
        return (text, code);
    }

    let mut text = if removed_count > 0 {
        format!(
            "{} HKCU do Registro (backup salvo em {}).\n",
            count_of(removed_count, "referência limpa", "referências limpas"),
            res.backup_reg.display(),
        )
    } else {
        "Nenhuma referência HKCU foi limpa.\n".to_owned()
    };
    if !ignored_changed.is_empty() {
        text.push_str(&format!(
            "{} deixados como estavam: não estão mais mortos ou mudaram desde o plano.\n",
            count_of(ignored_changed.len(), "item", "itens")
        ));
    }
    if !res.failed.is_empty() {
        text.push_str("Não limpos:\n");
        let rows: Vec<Vec<String>> = res
            .failed
            .iter()
            .map(|(path, reason)| vec![path.clone(), reason.clone()])
            .collect();
        text.push_str(&output::table(
            &[("caminho", Align::Left), ("motivo", Align::Left)],
            &rows,
        ));
    }
    if removed_count > 0 {
        text.push_str("Para restaurar, use a tela Registro > Backups ou abra o arquivo .reg salvo.\n");
    }
    (text, code)
}

fn is_reg_plan_file(path: &Path) -> bool {
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        && path
            .file_stem()
            .and_then(|s| s.to_str())
            .and_then(|stem| stem.strip_prefix("reg-"))
            .is_some_and(|id| id.len() == 8 && id.chars().all(|c| c.is_ascii_hexdigit()))
}

fn forget_expired_reg_plans(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let now = audit::now();
    let files = entries.flatten().filter(|e| is_reg_plan_file(&e.path()));
    for entry in files {
        let Ok(data) = fs::read(entry.path()) else {
            continue;
        };
        let expired = match serde_json::from_slice::<SavedRegistryPlan>(&data) {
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
    fn unknown_or_malformed_registry_plan_changes_nothing_and_returns_valid_json() {
        let options = Options::default();
        assert_eq!(confirm_hkcu("00000000", &options).1, 1);
        assert_eq!(confirm_hkcu(r"..\..\x", &options).1, 1);

        let json_options = Options {
            json: true,
            ..Options::default()
        };
        for id in ["00000000", r"..\..\x"] {
            let (text, code) = confirm_hkcu(id, &json_options);
            assert_eq!(code, 1);
            assert!(text.is_ascii(), "{text}");
            let val: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(val["versao_esquema"], output::SCHEMA_VERSION);
            assert_eq!(val["codigo"], "plano_invalido");
            assert!(val["erro"].as_str().is_some_and(|s| !s.is_empty()));
        }
    }

    #[test]
    fn forget_expired_reg_plans_only_touches_expired_reg_plans() {
        let dir = std::env::temp_dir().join(format!(
            "rastro-reg-plan-test-{}-{}",
            std::process::id(),
            audit::now()
        ));
        let _ = fs::create_dir_all(&dir);
        let remove_plan = dir.join("0a1b2c3d.json");
        let fresh_reg = dir.join("reg-11223344.json");
        let expired_reg = dir.join("reg-aabbccdd.json");
        let now = audit::now();

        fs::write(&remove_plan, br#"{"id":"0a1b2c3d","created_at":0,"items":[]}"#).unwrap();
        fs::write(
            &fresh_reg,
            format!(r#"{{"id":"11223344","created_at":{now},"items":[]}}"#),
        )
        .unwrap();
        fs::write(
            &expired_reg,
            br#"{"id":"aabbccdd","created_at":1,"items":[]}"#,
        )
        .unwrap();

        forget_expired_reg_plans(&dir);

        assert!(remove_plan.is_file(), "must not touch removal plans");
        assert!(fresh_reg.is_file(), "must keep fresh registry plans");
        assert!(!expired_reg.exists(), "must remove expired registry plans");
        let _ = fs::remove_dir_all(&dir);
    }
}
