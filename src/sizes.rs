//! Disk space of installed programs, measured in the background.

use crate::{
    audit::{self, Program},
    cleanup,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::windows::ffi::OsStrExt,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};
use windows::{
    Win32::{
        Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE},
        Storage::FileSystem::{
            FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FIND_FIRST_EX_LARGE_FETCH,
            FindClose, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW, FindNextFileW,
            WIN32_FIND_DATAW,
        },
    },
    core::PCWSTR,
};

/// OneDrive / Cloud Files On-Demand attribute: file data resides only in the cloud (0 bytes local).
pub const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
/// Cloud placeholder attribute set on unhydrated files.
pub const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Size {
    pub bytes: u64,
    /// Some files could not be read, or the number came from the installer.
    pub approximate: bool,
}

/// Identifies the measurable disk target of a program (install folder, or fallback size target).
/// Empty when the program does not inform one.
pub fn folder_key(program: &Program) -> String {
    if !program.location.is_empty() {
        audit::clean_path_str(&program.location).to_lowercase()
    } else if !program.size_target.is_empty() {
        audit::clean_path_str(&program.size_target).to_lowercase()
    } else {
        String::new()
    }
}

/// Targets of `programs` that can be measured and are not in `known` yet.
pub fn pending<T>(programs: &[Program], known: &BTreeMap<String, T>) -> BTreeSet<String> {
    programs
        .iter()
        .filter(|p| !p.stale)
        .map(folder_key)
        .filter(|key| !key.is_empty() && !known.contains_key(key))
        .collect()
}

/// Returns true when a file is a cloud-only OneDrive/Cloud Files placeholder taking 0 bytes locally.
pub fn is_cloud_only_placeholder(attrs: u32, reparse_tag: u32) -> bool {
    attrs & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
        && cleanup::is_cloud_reparse_tag(reparse_tag)
        && attrs & (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_RECALL_ON_OPEN) != 0
}

/// Encodes an absolute Windows path as a `\\?\` extended-length UTF-16 prefix (without trailing NUL),
/// avoiding MAX_PATH (260 char) failures and skipping repeated Win32 path normalization.
pub fn to_extended_wide(path: &str) -> Vec<u16> {
    let cleaned = audit::clean_path_str(path);
    let extended = if cleaned.starts_with(r"\\?\") {
        cleaned
    } else if let Some(unc) = cleaned.strip_prefix(r"\\") {
        format!(r"\\?\UNC\{unc}")
    } else {
        format!(r"\\?\{cleaned}")
    };
    Path::new(&extended).as_os_str().encode_wide().collect()
}

/// True when `c_file_name` is `.` or `..`.
pub fn is_dot_entry(name: &[u16]) -> bool {
    name[0] == b'.' as u16
        && (name[1] == 0 || (name[1] == b'.' as u16 && name[2] == 0))
}

/// Measures each target and calls `done` as soon as it finishes; `None` means the target cannot
/// be measured. Only file listings are read via `FindFirstFileExW` (`FindExInfoBasic` +
/// `FIND_FIRST_EX_LARGE_FETCH`), never file contents, and Windows serves other programs first:
/// this thread gets background priority for processor, disk and memory.
pub fn measure(
    folders: BTreeSet<String>,
    programs: &[Program],
    cancel: &AtomicBool,
    mut done: impl FnMut(String, Option<Size>),
) {
    audit::use_background_priority();
    let mut all_dirs: BTreeSet<String> = programs
        .iter()
        .filter(|p| !p.stale && !p.location.is_empty())
        .map(|p| audit::clean_path_str(&p.location).to_lowercase())
        .filter(|key| !key.is_empty())
        .collect();
    let size_targets: BTreeSet<String> = programs
        .iter()
        .filter(|p| !p.stale && p.location.is_empty() && !p.size_target.is_empty())
        .map(|p| audit::clean_path_str(&p.size_target).to_lowercase())
        .filter(|key| !key.is_empty())
        .collect();
    // Exclude Steam game libraries when measuring the Steam client root itself.
    for target in &size_targets {
        if Path::new(target).join("steamapps").is_dir() {
            all_dirs.insert(format!("{target}\\steamapps\\common"));
            all_dirs.insert(format!("{target}\\steamapps\\shadercache"));
            all_dirs.insert(format!("{target}\\steamapps\\downloading"));
        }
    }

    for target in folders {
        let size = if size_targets.contains(&target) {
            let p = Path::new(&target);
            if p.is_file() {
                single_file_size(&target)
            } else if p.is_dir() {
                folder_size(&target, &all_dirs, cancel)
            } else {
                None
            }
        } else if audit::useful_direct(&target) {
            // Broad folders, such as a whole game library, do not belong to one program.
            folder_size(&target, &all_dirs, cancel)
        } else {
            None
        };
        if cancel.load(Ordering::Relaxed) {
            return;
        }
        done(target, size);
    }
}

fn single_file_size(path: &str) -> Option<Size> {
    let meta = fs::symlink_metadata(path).ok()?;
    (meta.is_file() && meta.len() > 0).then_some(Size {
        bytes: meta.len(),
        approximate: false,
    })
}

/// Leaves out folders of other programs installed inside this one, never follows links or NTFS
/// junctions, and ignores unhydrated cloud-only OneDrive placeholders.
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

    // Stack holds (extended UTF-16 directory path, optional lowercase UTF-8 path for nested exclusion).
    let root_wide = to_extended_wide(folder);
    let root_lower = if nested.is_empty() {
        String::new()
    } else {
        folder.to_owned()
    };
    let mut stack: Vec<(Vec<u16>, String)> = vec![(root_wide, root_lower)];
    let mut pattern: Vec<u16> = Vec::with_capacity(260);
    let mut find_data = WIN32_FIND_DATAW::default();

    while let Some((dir_wide, dir_lower)) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        pattern.clear();
        pattern.extend_from_slice(&dir_wide);
        if pattern.last().copied() != Some(b'\\' as u16) {
            pattern.push(b'\\' as u16);
        }
        pattern.push(b'*' as u16);
        pattern.push(0);

        let handle = unsafe {
            FindFirstFileExW(
                PCWSTR(pattern.as_ptr()),
                FindExInfoBasic,
                (&raw mut find_data).cast(),
                FindExSearchNameMatch,
                None,
                FIND_FIRST_EX_LARGE_FETCH,
            )
        };
        let handle = match handle {
            Ok(h) if h != INVALID_HANDLE_VALUE => h,
            Ok(_) => {
                size.approximate = true;
                continue;
            }
            Err(err) => {
                let code = err.code().0 as u32 & 0xFFFF;
                if code != ERROR_FILE_NOT_FOUND.0 && code != ERROR_NO_MORE_FILES.0 {
                    size.approximate = true;
                }
                continue;
            }
        };

        loop {
            if cancel.load(Ordering::Relaxed) {
                unsafe {
                    let _ = FindClose(handle);
                }
                return None;
            }
            if !is_dot_entry(&find_data.cFileName) {
                let attrs = find_data.dwFileAttributes;
                let is_reparse = attrs & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0;
                let reparse_tag = if is_reparse { find_data.dwReserved0 } else { 0 };
                let unsafe_reparse = is_reparse && !cleanup::is_cloud_reparse_tag(reparse_tag);

                if !unsafe_reparse {
                    if attrs & FILE_ATTRIBUTE_DIRECTORY.0 != 0 {
                        let name_len = find_data
                            .cFileName
                            .iter()
                            .position(|&c| c == 0)
                            .unwrap_or(find_data.cFileName.len());
                        let name_slice = &find_data.cFileName[..name_len];

                        let child_lower = if nested.is_empty() {
                            String::new()
                        } else {
                            let child_name = String::from_utf16_lossy(name_slice).to_lowercase();
                            format!("{dir_lower}\\{child_name}")
                        };
                        if nested.is_empty() || !nested.contains(child_lower.as_str()) {
                            let mut child_wide = Vec::with_capacity(dir_wide.len() + 1 + name_len);
                            child_wide.extend_from_slice(&dir_wide);
                            if child_wide.last().copied() != Some(b'\\' as u16) {
                                child_wide.push(b'\\' as u16);
                            }
                            child_wide.extend_from_slice(name_slice);
                            stack.push((child_wide, child_lower));
                        }
                    } else if is_cloud_only_placeholder(attrs, reparse_tag) {
                        size.approximate = true;
                    } else {
                        let file_bytes =
                            (u64::from(find_data.nFileSizeHigh) << 32) | u64::from(find_data.nFileSizeLow);
                        size.bytes = size.bytes.saturating_add(file_bytes);
                    }
                }
            }
            if unsafe { FindNextFileW(handle, &mut find_data) }.is_err() {
                break;
            }
        }
        unsafe {
            let _ = FindClose(handle);
        }
    }

    (size.bytes > 0).then_some(size)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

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

    #[test]
    fn measures_single_file_program_targets() {
        let dir = scratch_dir("arquivo-unico");
        let sdb = dir.join("compat.sdb");
        fs::write(&sdb, [7u8; 3072]).unwrap();
        let prog = Program {
            name: "Compat DB".into(),
            size_target: sdb.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let folders = pending(std::slice::from_ref(&prog), &BTreeMap::<String, ()>::new());
        assert_eq!(folders.len(), 1);
        let found = run(folders, std::slice::from_ref(&prog), false);
        assert_eq!(
            found[&folder_key(&prog)],
            Some(Size {
                bytes: 3072,
                approximate: false
            })
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_cloud_only_placeholders() {
        let attrs = FILE_ATTRIBUTE_REPARSE_POINT.0 | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
        assert!(is_cloud_only_placeholder(attrs, 0x9000_001A));
        // Symlink / junction with recall bit is not a cloud placeholder.
        assert!(!is_cloud_only_placeholder(attrs, 0xA000_0003));
        // Hydrated local OneDrive file has reparse point without recall bits.
        assert!(!is_cloud_only_placeholder(FILE_ATTRIBUTE_REPARSE_POINT.0, 0x9000_001A));
    }

    #[test]
    #[ignore]
    fn live_program_sizes() {
        let t0 = std::time::Instant::now();
        let mut apps = audit::installed();
        let installed_ms = t0.elapsed().as_millis();

        let t_msi = std::time::Instant::now();
        let enriched = audit::resolve_msi_enrichments(&apps, true, &AtomicBool::new(false));
        let msi_ms = t_msi.elapsed().as_millis();
        for item in &enriched {
            for app in apps.iter_mut().filter(|a| a.key == item.key) {
                if app.location.is_empty() && !item.location.is_empty() {
                    app.location = item.location.clone();
                }
                if app.drive.is_empty() && !item.drive.is_empty() {
                    app.drive = item.drive.clone();
                }
            }
        }
        let t_msi2 = std::time::Instant::now();
        let _cached = audit::resolve_msi_enrichments(&apps, false, &AtomicBool::new(false));
        let msi_cached_ms = t_msi2.elapsed().as_millis();

        let folders = pending(&apps, &BTreeMap::<String, ()>::new());
        let t1 = std::time::Instant::now();
        let found = run(folders, &apps, false);
        let measure_ms = t1.elapsed().as_millis();

        let visible: Vec<_> = apps
            .iter()
            .filter(|a| !a.stale && !a.system_component)
            .collect();
        let mut missing_drive = 0usize;
        let mut missing_size = 0usize;
        for p in &visible {
            let key = folder_key(p);
            let measured = (!key.is_empty()).then(|| found.get(&key).copied().flatten()).flatten();
            let size = measured.or_else(|| {
                (p.estimated_bytes > 0).then_some(Size {
                    bytes: p.estimated_bytes,
                    approximate: true,
                })
            });
            if p.drive.is_empty() {
                missing_drive += 1;
            }
            if size.is_none() {
                missing_size += 1;
            }
            let size_str = match size {
                Some(s) if s.approximate => format!("≈ {}", audit::bytes(s.bytes)),
                Some(s) => audit::bytes(s.bytes),
                None => "(sem tamanho)".into(),
            };
            let target = if !p.location.is_empty() {
                &p.location
            } else {
                &p.size_target
            };
            println!(
                "{:<52} | {:>14} | {:>2} | {}",
                p.name.chars().take(52).collect::<String>(),
                size_str,
                p.drive,
                target
            );
        }
        println!(
            "--- visible={} missing_drive={} missing_size={} | installed={}ms msi={}ms msi_cached={}ms measure={}ms ---",
            visible.len(),
            missing_drive,
            missing_size,
            installed_ms,
            msi_ms,
            msi_cached_ms,
            measure_ms
        );
    }
}
