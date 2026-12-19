//! `historico`: recent removals (`dados\limpeza-*.json`) and saved uninstall audits
//! (`dados\auditorias\`), newest first.

use super::{
    Options,
    output::{self, Align, CliError},
};
use crate::{
    audit::{self, count_of},
    data_dir,
};
use serde_json::{Value, json};
use std::{
    cmp::Reverse,
    fs,
    path::{Path, PathBuf},
};

struct CleanupItem {
    path: String,
    bytes: u64,
}

struct CleanupRecord {
    file: PathBuf,
    timestamp: u64,
    origin: String,
    action: String,
    bytes: u64,
    items: Vec<CleanupItem>,
}

fn is_cleanup_log(name: &str) -> bool {
    name.starts_with("limpeza-") && name.ends_with(".json")
}

/// Fast count of `limpeza-*.json` logs in `dados` without parsing their contents.
pub(super) fn count_cleanups(dados: &Path) -> usize {
    let Ok(entries) = fs::read_dir(dados) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|e| is_cleanup_log(&e.file_name().to_string_lossy()))
        .count()
}

fn parse_cleanup_item(val: &Value) -> Option<CleanupItem> {
    if let Some(path) = val.as_str() {
        return Some(CleanupItem {
            path: path.to_owned(),
            bytes: 0,
        });
    }
    let path = val["path"].as_str()?.to_owned();
    Some(CleanupItem {
        path,
        bytes: val["bytes"].as_u64().unwrap_or(0),
    })
}

fn list_cleanups(dados: &Path) -> Vec<CleanupRecord> {
    let Ok(entries) = fs::read_dir(dados) else {
        return Vec::new();
    };
    let mut records = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !is_cleanup_log(&name) {
            continue;
        }
        let path = entry.path();
        let Ok(data) = fs::read(&path) else {
            continue;
        };
        let data = data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&data);
        let Ok(log) = serde_json::from_slice::<Value>(data) else {
            continue;
        };
        let fallback_ts = name
            .strip_prefix("limpeza-")
            .and_then(|rest| rest.split(['-', '.']).next())
            .and_then(|t| t.parse::<u64>().ok())
            .unwrap_or(0);
        let timestamp = log["timestamp"].as_u64().unwrap_or(fallback_ts);
        let origin = log["origem"].as_str().unwrap_or("").to_owned();
        let action = log["action"].as_str().unwrap_or("").to_owned();
        let items: Vec<CleanupItem> = match log["items"].as_array() {
            Some(arr) => arr.iter().filter_map(parse_cleanup_item).collect(),
            None => parse_cleanup_item(&log).into_iter().collect(),
        };
        let bytes: u64 = items.iter().map(|i| i.bytes).sum();
        records.push(CleanupRecord {
            file: path,
            timestamp,
            origin,
            action,
            bytes,
            items,
        });
    }
    records.sort_by_key(|r| Reverse(r.timestamp));
    records
}

fn shown(limit: usize, total: usize) -> usize {
    if limit == 0 { total } else { limit.min(total) }
}

pub fn history(options: &Options) -> Result<String, CliError> {
    let dados = data_dir::resolve_read_only();
    let cleanups = list_cleanups(&dados);
    let audits = audit::history(&dados.join("auditorias"));
    let limit = options.limit_or(20);
    let rem_shown = shown(limit, cleanups.len());
    let aud_shown = shown(limit, audits.len());

    if options.json {
        let remocoes: Vec<Value> = cleanups[..rem_shown]
            .iter()
            .map(|r| {
                // A count and the first paths: a large removal would cost thousands of tokens.
                // The full list is in `arquivo`.
                let first: Vec<&str> = r.items.iter().take(3).map(|i| i.path.as_str()).collect();
                json!({
                    "timestamp": r.timestamp,
                    "origem": r.origin,
                    "acao": r.action,
                    "bytes": r.bytes,
                    "itens": r.items.len(),
                    "primeiros": first,
                    "arquivo": r.file,
                })
            })
            .collect();
        let auditorias: Vec<Value> = audits[..aud_shown]
            .iter()
            .map(|a| {
                json!({
                    "programa": a.program.name,
                    "versao": a.program.version,
                    "chave": a.program.key,
                    "fase": a.phase,
                    "timestamp": a.timestamp,
                    "arquivos": a.files,
                    "bytes": a.bytes,
                    "arquivo": a.path,
                })
            })
            .collect();
        return Ok(output::json(&json!({
            "total_remocoes": cleanups.len(),
            "total_auditorias": audits.len(),
            "remocoes": remocoes,
            "auditorias": auditorias,
        })));
    }

    if cleanups.is_empty() && audits.is_empty() {
        return Ok("Nenhuma remoção ou auditoria registrada ainda.\n".into());
    }

    let mut text = format!(
        "Histórico: {} e {}.\n",
        count_of(cleanups.len(), "remoção registrada", "remoções registradas"),
        count_of(audits.len(), "auditoria salva", "auditorias salvas"),
    );

    if !cleanups.is_empty() {
        text.push_str("Remoções:\n");
        let rows: Vec<Vec<String>> = cleanups[..rem_shown]
            .iter()
            .map(|r| {
                let first = r.items.first().map_or("—", |i| i.path.as_str());
                let place = match r.items.len() {
                    0 | 1 => first.to_owned(),
                    n => format!("{first} (+{})", n - 1),
                };
                let origin = if r.origin.is_empty() { "—" } else { &r.origin };
                vec![
                    audit::format_date(r.timestamp),
                    audit::thousands(r.items.len()),
                    audit::bytes(r.bytes),
                    origin.to_owned(),
                    place,
                ]
            })
            .collect();
        text.push_str(&output::table(
            &[
                ("data", Align::Left),
                ("itens", Align::Right),
                ("tamanho", Align::Right),
                ("origem", Align::Left),
                ("caminho", Align::Left),
            ],
            &rows,
        ));
        text.push_str(&output::more(cleanups.len() - rem_shown));
    }

    if !audits.is_empty() {
        text.push_str("Auditorias:\n");
        let rows: Vec<Vec<String>> = audits[..aud_shown]
            .iter()
            .map(|a| {
                vec![
                    audit::format_date(a.timestamp),
                    a.phase.clone(),
                    audit::bytes(a.bytes),
                    audit::thousands(a.files),
                    a.program.name.clone(),
                ]
            })
            .collect();
        text.push_str(&output::table(
            &[
                ("data", Align::Left),
                ("fase", Align::Left),
                ("tamanho", Align::Right),
                ("arquivos", Align::Right),
                ("programa", Align::Left),
            ],
            &rows,
        ));
        text.push_str(&output::more(audits.len() - aud_shown));
    }

    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_legacy_bom_and_string_item_cleanup_logs() {
        let dir = std::env::temp_dir().join(format!(
            "rastro-history-test-{}-{}",
            std::process::id(),
            audit::now()
        ));
        let _ = fs::create_dir_all(&dir);
        let file = dir.join("limpeza-1797432700-legacy.json");
        let mut content = vec![0xEF, 0xBB, 0xBF];
        content.extend_from_slice(
            br#"{"count":2,"timestamp":1797432700,"action":"recycle_batch","items":["C:\\App\\One","C:\\App\\Two"]}"#,
        );
        fs::write(&file, content).unwrap();

        let records = list_cleanups(&dir);
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(records.len(), 1);
        assert_eq!(records[0].timestamp, 1797432700);
        assert_eq!(records[0].items.len(), 2);
        assert_eq!(records[0].items[0].path, r"C:\App\One");
        assert_eq!(records[0].items[1].path, r"C:\App\Two");
    }
}
