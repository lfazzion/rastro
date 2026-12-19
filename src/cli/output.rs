//! How answers are written: aligned columns for reading, compact JSON for programs, progress only
//! where a person is watching.

use std::io::{self, IsTerminal, Write};

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone)]
pub struct CliError {
    pub code: &'static str,
    pub message: String,
    pub extra: Option<serde_json::Value>,
}

impl CliError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            extra: None,
        }
    }

    pub fn with_extra(
        code: &'static str,
        message: impl Into<String>,
        extra: serde_json::Value,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            extra: Some(extra),
        }
    }

    pub fn into_json(self) -> String {
        json_error(self.code, &self.message, self.extra)
    }
}

impl From<String> for CliError {
    fn from(message: String) -> Self {
        Self::new("erro", message)
    }
}

impl From<&str> for CliError {
    fn from(message: &str) -> Self {
        Self::new("erro", message)
    }
}

pub fn print(text: &str) {
    let mut out = io::stdout().lock();
    // A reader that stops early (`| Select-Object -First 3`) is not an error.
    let _ = out.write_all(text.as_bytes()).and_then(|()| out.flush());
}

pub fn error(text: &str) {
    let mut err = io::stderr().lock();
    let _ = writeln!(err, "{text}");
}

/// Messages while the answer is being prepared, on one line that rewrites itself. Only in a
/// terminal: an agent reading the output would pay for every message.
pub struct Progress {
    shown: bool,
    width: usize,
}

impl Progress {
    pub fn new() -> Self {
        Self {
            shown: io::stderr().is_terminal(),
            width: 0,
        }
    }

    pub fn say(&mut self, text: &str) {
        if !self.shown {
            return;
        }
        let width = text.chars().count();
        let pad = self.width.saturating_sub(width);
        self.width = width;
        let mut err = io::stderr().lock();
        let _ = write!(err, "\r{text}{}", " ".repeat(pad));
        let _ = err.flush();
    }

    pub fn clear(&mut self) {
        if self.shown && self.width > 0 {
            let mut err = io::stderr().lock();
            let _ = write!(err, "\r{}\r", " ".repeat(self.width));
            let _ = err.flush();
            self.width = 0;
        }
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        self.clear();
    }
}

#[derive(Clone, Copy)]
pub enum Align {
    Left,
    Right,
}

/// Aligned columns when writing to an interactive terminal, or compact tab-separated values when
/// piped to a script or agent (zero space-padding).
pub fn table(headers: &[(&str, Align)], rows: &[Vec<String>]) -> String {
    if io::stdout().is_terminal() {
        table_aligned(headers, rows)
    } else {
        table_tsv(headers, rows)
    }
}

/// Columns separated by two spaces, with a header in capitals. The last column is not padded,
/// so long paths cost no trailing spaces.
pub fn table_aligned(headers: &[(&str, Align)], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = headers.iter().map(|(h, _)| h.chars().count()).collect();
    for row in rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let mut out = String::new();
    let header: Vec<String> = headers.iter().map(|(h, _)| h.to_uppercase()).collect();
    for line in std::iter::once(&header).chain(rows) {
        let last = line.len().saturating_sub(1);
        for (col, cell) in line.iter().enumerate() {
            let pad = widths[col].saturating_sub(cell.chars().count());
            let align = headers.get(col).map_or(Align::Left, |(_, a)| *a);
            if col > 0 {
                out.push_str("  ");
            }
            match align {
                Align::Right => {
                    out.push_str(&" ".repeat(pad));
                    out.push_str(cell);
                }
                Align::Left if col == last => out.push_str(cell),
                Align::Left => {
                    out.push_str(cell);
                    out.push_str(&" ".repeat(pad));
                }
            }
        }
        out.push('\n');
    }
    out
}

/// Tab-separated columns with uppercase headers and no space-padding, for piped output.
pub fn table_tsv(headers: &[(&str, Align)], rows: &[Vec<String>]) -> String {
    let mut out = String::new();
    for (col, (h, _)) in headers.iter().enumerate() {
        if col > 0 {
            out.push('\t');
        }
        out.push_str(&h.to_uppercase());
    }
    out.push('\n');
    for row in rows {
        for (col, cell) in row.iter().enumerate() {
            if col > 0 {
                out.push('\t');
            }
            if cell.contains(['\t', '\r', '\n']) {
                out.push_str(&cell.replace(['\t', '\r', '\n'], " "));
            } else {
                out.push_str(cell);
            }
        }
        out.push('\n');
    }
    out
}

/// Compact JSON with every character outside ASCII written as `\uXXXX`, so accents survive any
/// code page: Windows PowerShell reads the output of programs as code page 850 by default.
/// Every top-level object automatically includes `"versao_esquema"`.
pub fn json(value: &serde_json::Value) -> String {
    use serde::Serialize;
    let owned;
    let value = match value {
        serde_json::Value::Object(map) if !map.contains_key("versao_esquema") => {
            let mut map = map.clone();
            map.insert("versao_esquema".into(), serde_json::json!(SCHEMA_VERSION));
            owned = serde_json::Value::Object(map);
            &owned
        }
        _ => value,
    };
    let mut buf = Vec::new();
    let mut ser = serde_json::Serializer::with_formatter(&mut buf, AsciiFormatter);
    let _ = value.serialize(&mut ser);
    buf.push(b'\n');
    String::from_utf8(buf).unwrap_or_default()
}

/// Structured ASCII-escaped JSON error with `"versao_esquema"`, `"erro"`, `"codigo"`, and any
/// extra top-level object fields (such as `"candidatos"`).
pub fn json_error(code: &str, message: &str, extra: Option<serde_json::Value>) -> String {
    let mut map = serde_json::Map::new();
    if let Some(serde_json::Value::Object(extra_map)) = extra {
        for (k, v) in extra_map {
            map.insert(k, v);
        }
    }
    map.insert("versao_esquema".into(), serde_json::json!(SCHEMA_VERSION));
    map.insert("erro".into(), serde_json::Value::String(message.to_owned()));
    map.insert("codigo".into(), serde_json::Value::String(code.to_owned()));
    json(&serde_json::Value::Object(map))
}

/// The answer of a command that ends with a code other than 0 but has data to show (what was
/// refused, what went in part): the data plus `codigo` and `erro`, like every failure, so a
/// program checks one field whatever the command.
pub fn json_failure(value: serde_json::Value, code: &str, message: &str) -> String {
    json_error(code, message, Some(value))
}

struct AsciiFormatter;

impl serde_json::ser::Formatter for AsciiFormatter {
    fn write_string_fragment<W: ?Sized + Write>(&mut self, writer: &mut W, fragment: &str) -> io::Result<()> {
        let mut start = 0;
        for (at, ch) in fragment.char_indices() {
            if ch.is_ascii() {
                continue;
            }
            writer.write_all(&fragment.as_bytes()[start..at])?;
            let mut units = [0u16; 2];
            for unit in ch.encode_utf16(&mut units) {
                write!(writer, "\\u{unit:04x}")?;
            }
            start = at + ch.len_utf8();
        }
        writer.write_all(&fragment.as_bytes()[start..])
    }
}

/// "agora", "há 4 min", "há 2 h", "há 3 dias": exact enough to decide whether to read again.
pub fn age(seconds: u64) -> String {
    match seconds {
        0..60 => "agora".into(),
        60..3_600 => format!("há {} min", seconds / 60),
        3_600..86_400 => format!("há {} h", seconds / 3_600),
        _ => format!("há {} dias", seconds / 86_400),
    }
}

/// "… e mais 12. Use --limite 0 para ver todos." when rows were left out.
pub fn more(hidden: usize) -> String {
    if hidden == 0 {
        String::new()
    } else {
        format!("… e mais {}. Use --limite 0 para ver todos.\n", crate::audit::thousands(hidden))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_keeps_accents_in_ascii() {
        let text = json(&serde_json::json!({"nome": "Configurações \"novas\" 🎮", "n": 1}));
        assert!(text.is_ascii(), "{text}");
        let back: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(back["nome"], "Configurações \"novas\" 🎮");
        assert_eq!(back["versao_esquema"], SCHEMA_VERSION);
    }

    #[test]
    fn json_error_includes_schema_code_message_and_extra() {
        let text = json_error(
            "ambiguo",
            "Mais de um programa com \"Ação\".",
            Some(serde_json::json!({"candidatos": ["Ação 1", "Ação 2"]})),
        );
        assert!(text.is_ascii(), "{text}");
        let back: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(back["versao_esquema"], SCHEMA_VERSION);
        assert_eq!(back["codigo"], "ambiguo");
        assert_eq!(back["erro"], "Mais de um programa com \"Ação\".");
        assert_eq!(back["candidatos"], serde_json::json!(["Ação 1", "Ação 2"]));
    }

    #[test]
    fn columns_line_up_and_the_last_one_is_not_padded() {
        let text = table_aligned(
            &[("tamanho", Align::Right), ("nome", Align::Left), ("pasta", Align::Left)],
            &[
                vec!["1,2 GB".into(), "Ação".into(), r"C:\A".into()],
                vec!["10 KB".into(), "Steam".into(), r"D:\Jogos\Steam".into()],
            ],
        );
        assert_eq!(
            text,
            "TAMANHO  NOME   PASTA\n 1,2 GB  Ação   C:\\A\n  10 KB  Steam  D:\\Jogos\\Steam\n"
        );
    }

    #[test]
    fn tsv_table_uses_tabs_without_padding() {
        let text = table_tsv(
            &[("tamanho", Align::Right), ("nome", Align::Left), ("pasta", Align::Left)],
            &[
                vec!["1,2 GB".into(), "Ação".into(), r"C:\A".into()],
                vec!["10 KB".into(), "Steam".into(), r"D:\Jogos\Steam".into()],
            ],
        );
        assert_eq!(
            text,
            "TAMANHO\tNOME\tPASTA\n1,2 GB\tAção\tC:\\A\n10 KB\tSteam\tD:\\Jogos\\Steam\n"
        );
    }

    #[test]
    fn ages_are_short() {
        assert_eq!(age(5), "agora");
        assert_eq!(age(240), "há 4 min");
        assert_eq!(age(7_300), "há 2 h");
        assert_eq!(age(200_000), "há 2 dias");
    }

    #[test]
    fn every_failure_carries_code_and_message() {
        let text = json_failure(serde_json::json!({"recusados": []}), "nada_removivel", "Nada.");
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["codigo"], "nada_removivel");
        assert_eq!(value["erro"], "Nada.");
        assert!(value["recusados"].is_array());
        assert_eq!(value["versao_esquema"], SCHEMA_VERSION);
    }
}
