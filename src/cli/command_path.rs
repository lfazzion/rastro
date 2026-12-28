//! `instalar-comando`: a copy of the program in a fixed folder of the user, in the user's `PATH`,
//! so any terminal or agent calls just `rastro`. Only on request, and `--desfazer` takes it back.

use super::{
    Options,
    output::{self, CliError},
};
use crate::{audit, data_dir};
use serde_json::json;
use std::{
    env, fs, io,
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
};
use winreg::{RegKey, RegValue, enums::*};

const EXE: &str = "Rastro.exe";

pub fn install(options: &Options) -> Result<String, CliError> {
    let folder = folder()?;
    let exe = folder.join(EXE);
    let current = env::current_exe().map_err(|e| format!("Não achei o Rastro em execução: {e}"))?;
    if !same_file(&current, &exe) {
        copy_program(&current, &exe).map_err(|e| {
            format!(
                "Não foi possível copiar para \"{}\": {e}. Se o Rastro dessa pasta estiver aberto, feche-o e tente de novo.",
                exe.display()
            )
        })?;
    }
    let changed = change_path(&environment()?, &folder, true)?;
    if changed {
        announce_change();
    }
    // A portable copy or a build uses its own `dados`; the command uses the user's folder.
    let other_data = data_dir::resolve();
    let user_data = folder.parent().unwrap_or(&folder);
    let other_data = (!same_file(&other_data, user_data)).then_some(other_data);
    if options.json {
        return Ok(output::json(&json!({
            "programa": exe,
            "path_alterado": changed,
            "dados": user_data,
        })));
    }
    let mut text = format!("Pronto: \"{}\".\n", exe.display());
    text.push_str(if changed {
        "A pasta entrou no PATH do seu usuário. Abra um terminal novo e use: rastro resumo\n"
    } else {
        "A pasta já estava no PATH do seu usuário. Use: rastro resumo\n"
    });
    if let Some(other) = other_data {
        text.push_str(&format!(
            "O comando guarda os dados em \"{}\"; este Rastro usa \"{}\".\n",
            user_data.display(),
            other.display()
        ));
    }
    text.push_str("Ao trocar de versão, repita este comando. Para desfazer: instalar-comando --desfazer\n");
    Ok(text)
}

pub fn uninstall(options: &Options) -> Result<String, CliError> {
    let folder = folder()?;
    let exe = folder.join(EXE);
    let changed = change_path(&environment()?, &folder, false)?;
    if changed {
        announce_change();
    }
    // Windows does not delete a program that is running, this one included.
    let kept = match fs::remove_file(&exe) {
        Ok(()) => {
            // Only when empty: anything else there is not ours.
            let _ = fs::remove_dir(&folder);
            None
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => Some(e),
    };
    if options.json {
        return Ok(output::json(&json!({
            "programa": exe,
            "path_alterado": changed,
            "programa_apagado": kept.is_none(),
        })));
    }
    let mut text = String::from(if changed {
        "A pasta saiu do PATH do seu usuário.\n"
    } else {
        "A pasta não estava no PATH do seu usuário.\n"
    });
    if let Some(e) = kept {
        text.push_str(&format!(
            "Não foi possível apagar \"{}\": {e}. Se o Rastro estiver aberto, feche-o e apague o arquivo.\n",
            exe.display()
        ));
    }
    Ok(text)
}

/// Beside the user's data, which `data_dir` finds from there. In a `bin` of its own, so the `PATH`
/// does not hold the folder of the data.
fn folder() -> Result<PathBuf, String> {
    env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .filter(|local| local.is_absolute())
        .map(|local| local.join("Rastro").join("bin"))
        .ok_or_else(|| "O Windows não informou a pasta de dados do usuário (LOCALAPPDATA).".into())
}

fn environment() -> Result<RegKey, String> {
    RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags("Environment", KEY_READ | KEY_SET_VALUE)
        .map_err(|e| format!("Não foi possível abrir o PATH do usuário: {e}"))
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

/// Through a temporary file, so an interrupted copy never leaves half a program.
fn copy_program(from: &Path, to: &Path) -> io::Result<()> {
    if let Some(folder) = to.parent() {
        fs::create_dir_all(folder)?;
    }
    let tmp = to.with_extension(format!("{}.tmp", std::process::id()));
    let copied = fs::copy(from, &tmp).and_then(|_| fs::rename(&tmp, to));
    if copied.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    copied
}

/// Adds `folder` to the `Path` value of `key`, or takes it out, and says whether it changed. The
/// other entries and the type of the value, which decides if `%NAMES%` expand, stay as they are.
fn change_path(key: &RegKey, folder: &Path, add: bool) -> Result<bool, String> {
    let (text, kind) = match key.get_raw_value("Path") {
        Ok(value) if matches!(value.vtype, REG_SZ | REG_EXPAND_SZ) => {
            let text = exact_text(&value.bytes)
                .ok_or("O PATH do usuário tem caracteres inválidos; nada foi alterado.")?;
            (text, value.vtype)
        }
        Ok(_) => return Err("O PATH do usuário não é um texto; nada foi alterado.".into()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (String::new(), REG_EXPAND_SZ),
        Err(e) => return Err(format!("Não foi possível ler o PATH do usuário: {e}")),
    };
    let Some(new) = edited_path(&text, &folder.to_string_lossy(), add) else {
        return Ok(false);
    };
    let bytes: Vec<u8> = new.encode_utf16().chain(Some(0)).flat_map(u16::to_le_bytes).collect();
    let value = RegValue {
        bytes,
        vtype: kind,
    };
    key.set_raw_value("Path", &value)
        .map_err(|e| format!("Não foi possível alterar o PATH do usuário: {e}"))?;
    Ok(true)
}

/// The text of a Registry value, without the nulls that end it. `None` when it would not be written
/// back the same: other entries of the `PATH` must never change.
fn exact_text(bytes: &[u8]) -> Option<String> {
    let (units, []) = bytes.as_chunks::<2>() else {
        return None;
    };
    let units: Vec<u16> = units.iter().map(|&unit| u16::from_le_bytes(unit)).collect();
    let text = String::from_utf16(&units).ok()?;
    let text = text.trim_end_matches('\0');
    (!text.contains('\0')).then(|| text.to_owned())
}

/// `path` with `folder` added at the end or taken out; `None` when there is nothing to change.
fn edited_path(path: &str, folder: &str, add: bool) -> Option<String> {
    let is_folder = |entry: &str| {
        audit::clean_path_str(&audit::expand_env(entry.trim().trim_matches('"')))
            .eq_ignore_ascii_case(&audit::clean_path_str(folder))
    };
    let present = path.split(';').any(is_folder);
    if present == add {
        return None;
    }
    if !add {
        return Some(path.split(';').filter(|e| !is_folder(e)).collect::<Vec<_>>().join(";"));
    }
    let separator = if path.is_empty() || path.ends_with(';') { "" } else { ";" };
    Some(format!("{path}{separator}{folder}"))
}

/// Tells Explorer the variables changed, so terminals opened from now on have the new `PATH`.
fn announce_change() {
    use windows::Win32::{
        Foundation::{LPARAM, WPARAM},
        UI::WindowsAndMessaging::{HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE},
    };
    let name: Vec<u16> = std::ffi::OsStr::new("Environment").encode_wide().chain(Some(0)).collect();
    unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            WPARAM(0),
            LPARAM(name.as_ptr() as isize),
            SMTO_ABORTIFHUNG,
            1_000,
            None,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_gains_and_loses_only_our_folder() {
        let ours = r"C:\Users\Ana\AppData\Local\Rastro\bin";
        assert_eq!(edited_path("", ours, true).unwrap(), ours);
        assert_eq!(edited_path(r"C:\A;%X%\b", ours, true).unwrap(), format!(r"C:\A;%X%\b;{ours}"));
        assert_eq!(edited_path(r"C:\A;", ours, true).unwrap(), format!(r"C:\A;{ours}"));
        let with_it = format!(r"C:\A;{}\;C:\B;;", ours.to_uppercase());
        assert_eq!(edited_path(&with_it, ours, true), None);
        assert_eq!(edited_path(&with_it, ours, false).unwrap(), r"C:\A;C:\B;;");
        assert_eq!(edited_path(r"C:\A;C:\B", ours, false), None);
    }

    #[test]
    fn path_keeps_its_type_and_a_strange_value_is_left_alone() {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let name = format!(r"Software\RastroUnitTest_path_{}", std::process::id());
        let _ = hkcu.delete_subkey_all(&name);
        let (key, _) = hkcu.create_subkey(&name).unwrap();
        let folder = Path::new(r"C:\Teste\Ação\bin");

        assert!(change_path(&key, folder, true).unwrap());
        assert!(!change_path(&key, folder, true).unwrap(), "already there");
        assert_eq!(key.get_raw_value("Path").unwrap().vtype, REG_EXPAND_SZ);
        assert_eq!(key.get_value::<String, _>("Path").unwrap(), r"C:\Teste\Ação\bin");

        key.set_value("Path", &r"C:\A").unwrap();
        assert!(change_path(&key, folder, true).unwrap());
        assert_eq!(key.get_raw_value("Path").unwrap().vtype, REG_SZ);
        assert!(change_path(&key, folder, false).unwrap());
        assert_eq!(key.get_value::<String, _>("Path").unwrap(), r"C:\A");

        // A null in the middle and half of a pair: neither could be written back the same.
        for units in [&[0x41, 0, 0x42, 0][..], &[0x41, 0xD800, 0x3B, 0][..]] {
            let bytes: Vec<u8> = units.iter().copied().flat_map(u16::to_le_bytes).collect();
            let broken = RegValue {
                bytes: bytes.clone(),
                vtype: REG_SZ,
            };
            key.set_raw_value("Path", &broken).unwrap();
            assert!(change_path(&key, folder, true).is_err());
            assert_eq!(key.get_raw_value("Path").unwrap().bytes, bytes);
        }

        key.set_value("Path", &7u32).unwrap();
        assert!(change_path(&key, folder, true).is_err());
        assert_eq!(key.get_value::<u32, _>("Path").unwrap(), 7);
        hkcu.delete_subkey_all(&name).unwrap();
    }

    #[test]
    fn the_program_is_copied_over_an_older_one() {
        let base = audit::test_dir().join(format!("rastro-comando-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let from = base.join("novo.exe");
        let to = base.join("bin").join(EXE);
        fs::write(&from, b"1").unwrap();
        copy_program(&from, &to).unwrap();
        fs::write(&from, b"2").unwrap();
        copy_program(&from, &to).unwrap();
        assert_eq!(fs::read(&to).unwrap(), b"2");
        assert_eq!(fs::read_dir(base.join("bin")).unwrap().count(), 1, "no temporary file left");
        fs::remove_dir_all(&base).unwrap();
    }
}
