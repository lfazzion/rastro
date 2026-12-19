//! Tells whether the list of installed programs may have changed, without building it again.
//! `audit::installed` reads every Uninstall entry, the Microsoft Store and the game launchers (about
//! 150 ms); this reads only the dates Windows keeps of the places they write to (a few ms), so the
//! window can check often while an uninstaller runs.
//!
//! What it does not notice is a program folder deleted by hand: the list keeps the program, which
//! only protects more. Scans for leftovers and removals still build the list from scratch.

use std::{
    collections::hash_map::DefaultHasher,
    env, fs,
    hash::{Hash, Hasher},
    path::{Path, PathBuf},
    time::SystemTime,
};
use windows::{
    Win32::{
        Foundation::{ERROR_SUCCESS, FILETIME},
        System::Registry::{
            HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY,
            KEY_WOW64_64KEY, REG_SAM_FLAGS, RegCloseKey, RegEnumKeyExW, RegOpenKeyExW,
        },
    },
    core::{HSTRING, PWSTR},
};

const UNINSTALL: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";
/// One subkey per Microsoft Store package registered for the user.
const STORE_PACKAGES: &str =
    r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";

/// Changes whenever a program is installed, removed or updated through the Registry, the
/// Microsoft Store, Steam, Epic Games or `%LOCALAPPDATA%\Programs`, and when any of `watched`
/// appears or disappears (the folder or uninstaller of a program being removed).
pub fn fingerprint(watched: &[&str]) -> u64 {
    let mut hash = DefaultHasher::new();
    for (hive, view) in [
        (HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY),
        (HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY),
        (HKEY_CURRENT_USER, KEY_WOW64_64KEY),
        (HKEY_CURRENT_USER, KEY_WOW64_32KEY),
    ] {
        hash_subkeys(&mut hash, hive, UNINSTALL, view);
    }
    hash_subkeys(&mut hash, HKEY_CURRENT_USER, STORE_PACKAGES, REG_SAM_FLAGS(0));
    for folder in launcher_folders() {
        hash_entries(&mut hash, &folder);
    }
    for file in launcher_files() {
        hash_modified(&mut hash, &file);
    }
    for path in watched.iter().filter(|p| !p.trim().is_empty()) {
        Path::new(path.trim().trim_matches('"')).exists().hash(&mut hash);
    }
    hash.finish()
}

/// Names and last write times of the subkeys: an entry added, removed or edited changes it.
pub(crate) fn hash_subkeys(hash: &mut DefaultHasher, hive: HKEY, path: &str, view: REG_SAM_FLAGS) {
    let mut key = HKEY::default();
    let opened =
        unsafe { RegOpenKeyExW(hive, &HSTRING::from(path), None, KEY_READ | view, &mut key) };
    opened.0.hash(hash);
    if opened != ERROR_SUCCESS {
        return;
    }
    let mut name = [0u16; 256];
    for index in 0.. {
        let mut len = name.len() as u32;
        let mut written = FILETIME::default();
        let status = unsafe {
            RegEnumKeyExW(
                key,
                index,
                Some(PWSTR(name.as_mut_ptr())),
                &mut len,
                None,
                None,
                None,
                Some(&mut written),
            )
        };
        if status != ERROR_SUCCESS {
            // `ERROR_NO_MORE_ITEMS`, or a name too long for any real entry.
            status.0.hash(hash);
            break;
        }
        name[..len as usize].hash(hash);
        (written.dwHighDateTime, written.dwLowDateTime).hash(hash);
    }
    unsafe {
        let _ = RegCloseKey(key);
    }
}

/// Folders where a game or a portable program appears as a new entry when installed.
fn launcher_folders() -> Vec<PathBuf> {
    let mut folders: Vec<PathBuf> = crate::audit::steam_library_roots()
        .into_iter()
        .map(|library| library.join("steamapps"))
        .collect();
    if let Some(data) = env::var_os("ProgramData") {
        let data = PathBuf::from(data);
        folders.push(data.join(r"Epic\EpicGamesLauncher\Data\Manifests"));
        // Start Menu shortcuts mark folders as possibly in use, in the name search.
        folders.push(data.join(r"Microsoft\Windows\Start Menu\Programs"));
    }
    if let Some(roaming) = env::var_os("APPDATA") {
        folders.push(PathBuf::from(roaming).join(r"Microsoft\Windows\Start Menu\Programs"));
    }
    if let Some(local) = env::var_os("LOCALAPPDATA") {
        folders.push(PathBuf::from(local).join("Programs"));
    }
    folders
}

fn launcher_files() -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = crate::audit::steam_install_roots()
        .into_iter()
        .map(|steam| steam.join(r"steamapps\libraryfolders.vdf"))
        .collect();
    if let Some(local) = env::var_os("LOCALAPPDATA") {
        files.push(PathBuf::from(local).join(r"com.epicgames.eglv2\installations.jsonl"));
    }
    files
}

/// Names and dates of the entries of `folder`, without going inside them.
fn hash_entries(hash: &mut DefaultHasher, folder: &Path) {
    hash_modified(hash, folder);
    let Ok(entries) = fs::read_dir(folder) else {
        return;
    };
    let mut seen: Vec<(std::ffi::OsString, Option<SystemTime>)> = entries
        .flatten()
        .map(|e| (e.file_name(), e.metadata().ok().and_then(|m| m.modified().ok())))
        .collect();
    seen.sort();
    seen.hash(hash);
}

fn hash_modified(hash: &mut DefaultHasher, path: &Path) {
    fs::metadata(path)
        .ok()
        .map(|m| (m.len(), m.modified().ok()))
        .hash(hash);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stays_the_same_until_something_changes() {
        assert_eq!(fingerprint(&[]), fingerprint(&[]));

        let dir = crate::audit::test_dir().join(format!("catalogo-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let watched = dir.to_string_lossy().into_owned();
        let before = fingerprint(&[&watched]);
        fs::create_dir_all(&dir).unwrap();
        let after = fingerprint(&[&watched]);
        let _ = fs::remove_dir_all(&dir);
        assert_ne!(before, after, "a watched folder that appears must change it");
        assert_eq!(before, fingerprint(&[&watched]));
    }

    #[test]
    fn a_new_entry_in_a_launcher_folder_changes_it() {
        let dir = crate::audit::test_dir().join(format!("catalogo-pasta-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let read = |dir: &Path| {
            let mut hash = DefaultHasher::new();
            hash_entries(&mut hash, dir);
            hash.finish()
        };
        let before = read(&dir);
        fs::write(dir.join("appmanifest_10.acf"), b"x").unwrap();
        let after = read(&dir);
        let _ = fs::remove_dir_all(&dir);
        assert_ne!(before, after);
    }
}
