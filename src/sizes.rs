//! Disk space of installed programs, measured in the background.

use crate::audit::{self, Program};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};
use walkdir::WalkDir;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Size {
    pub bytes: u64,
    /// Some files could not be read, or the number came from the installer.
    pub approximate: bool,
}

/// Identifies the folder of a program. Empty when the program does not inform one.
pub fn folder_key(program: &Program) -> String {
    audit::clean_path_str(&program.location).to_lowercase()
}

/// Folders of `programs` that can be measured and are not in `known` yet.
pub fn pending<T>(programs: &[Program], known: &BTreeMap<String, T>) -> BTreeSet<String> {
    programs
        .iter()
        .filter(|p| !p.stale)
        .map(folder_key)
        .filter(|key| !key.is_empty() && !known.contains_key(key))
        .collect()
}

/// Measures each folder and calls `done` as soon as it finishes; `None` means the folder cannot
/// be measured. Only file listings are read, never contents, and Windows serves other programs
/// first: this thread gets background priority for processor, disk and memory.
pub fn measure(
    folders: BTreeSet<String>,
    programs: &[Program],
    cancel: &AtomicBool,
    mut done: impl FnMut(String, Option<Size>),
) {
    audit::use_background_priority();
    let all: BTreeSet<String> = programs
        .iter()
        .filter(|p| !p.stale)
        .map(folder_key)
        .filter(|key| !key.is_empty())
        .collect();
    for folder in folders {
        // Broad folders, such as a whole game library, do not belong to one program.
        let size = if audit::useful_direct(&folder) {
            folder_size(&folder, &all, cancel)
        } else {
            None
        };
        if cancel.load(Ordering::Relaxed) {
            return;
        }
        done(folder, size);
    }
}

/// Leaves out folders of other programs installed inside this one and never follows links.
fn folder_size(folder: &str, all: &BTreeSet<String>, cancel: &AtomicBool) -> Option<Size> {
    if !Path::new(folder).is_dir() {
        return None;
    }
    let prefix = format!("{folder}\\");
    let nested: BTreeSet<&str> = all
        .range(prefix.clone()..)
        .take_while(|other| other.starts_with(&prefix))
        .map(String::as_str)
        .collect();
    let mut size = Size {
        bytes: 0,
        approximate: false,
    };
    let walk = WalkDir::new(folder)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| {
            nested.is_empty()
                || !entry.file_type().is_dir()
                || !nested.contains(entry.path().to_string_lossy().to_lowercase().as_str())
        });
    for entry in walk {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        match entry.and_then(|e| e.metadata()) {
            Ok(meta) if meta.is_file() => size.bytes += meta.len(),
            Ok(_) => {}
            Err(_) => size.approximate = true,
        }
    }
    (size.bytes > 0).then_some(size)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf};

    fn program(location: &Path) -> Program {
        Program {
            location: location.to_string_lossy().into_owned(),
            ..Default::default()
        }
    }

    fn scratch_dir(tag: &str) -> PathBuf {
        let dir = crate::audit::test_dir().join(format!("rastro-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir.canonicalize().unwrap()
    }

    fn run(
        folders: BTreeSet<String>,
        programs: &[Program],
        cancel: bool,
    ) -> BTreeMap<String, Option<Size>> {
        let (folders, programs) = (folders, programs.to_vec());
        // A thread of its own, because `measure` lowers the priority of the current one.
        std::thread::spawn(move || {
            let mut found = BTreeMap::new();
            measure(folders, &programs, &AtomicBool::new(cancel), |key, size| {
                found.insert(key, size);
            });
            found
        })
        .join()
        .unwrap()
    }

    #[test]
    fn nested_programs_are_counted_once() {
        let dir = scratch_dir("tamanhos");
        let outer = dir.join("Loja");
        let inner = outer.join("jogos").join("Vale Norte");
        fs::create_dir_all(&inner).unwrap();
        fs::write(outer.join("loja.exe"), [0; 100]).unwrap();
        fs::write(inner.join("jogo.exe"), [0; 4000]).unwrap();
        let mut programs = vec![program(&outer), program(&inner), program(Path::new(""))];
        programs.push(program(&dir.join("nao-existe")));

        let folders = pending(&programs, &BTreeMap::<String, ()>::new());
        assert_eq!(folders.len(), 3);
        let found = run(folders, &programs, false);
        let bytes = |p: &Program| found[&folder_key(p)].map(|s| s.bytes);
        assert_eq!(bytes(&programs[0]), Some(100));
        assert_eq!(bytes(&programs[1]), Some(4000));
        assert_eq!(bytes(&programs[3]), None);
        assert!(pending(&programs, &found).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn broad_folders_and_cancelled_jobs_give_no_number() {
        let windows = PathBuf::from(std::env::var_os("WINDIR").unwrap());
        let programs = [program(&windows), program(Path::new(r"C:\"))];
        let folders = pending(&programs, &BTreeMap::<String, ()>::new());
        assert!(run(folders.clone(), &programs, false).values().all(Option::is_none));
        assert!(run(folders, &programs, true).is_empty());
    }
}
