//! Where analyses, ignored items, preferences and saved disk maps live. The window and the command
//! line use the same folder, so an agent sees what the user sees.

use std::{
    path::{Path, PathBuf},
    sync::OnceLock,
};

static RESOLVED: OnceLock<PathBuf> = OnceLock::new();

/// Portable when a `dados` folder sits next to the executable; otherwise the per-user data folder,
/// so running the app straight from Downloads does not scatter files there.
pub fn resolve() -> PathBuf {
    RESOLVED.get_or_init(resolve_uncached).clone()
}

/// The same folder as [`resolve`], always: reading from one folder and writing plans or records
/// to another would hide from an agent what the user sees. `resolve` writes nothing either.
pub fn resolve_read_only() -> PathBuf {
    resolve()
}

fn candidate_bases() -> (PathBuf, Option<PathBuf>) {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."));
    // `target\release` and `target\debug` use the project folder.
    let project_root = exe_dir
        .parent()
        .and_then(Path::parent)
        .filter(|root| root.join("Cargo.toml").is_file())
        .map(Path::to_path_buf);
    (exe_dir, project_root)
}

fn resolve_uncached() -> PathBuf {
    let (exe_dir, project_root) = candidate_bases();
    resolve_with_candidates(&exe_dir, project_root.as_deref(), is_writable)
}

fn resolve_with_candidates(
    exe_dir: &Path,
    project_root: Option<&Path>,
    can_use: impl Fn(&Path) -> bool,
) -> PathBuf {
    for base in [Some(exe_dir), project_root].into_iter().flatten() {
        let portable = base.join("dados");
        if portable.is_dir() && can_use(&portable) {
            return portable;
        }
    }
    std::env::var_os("LOCALAPPDATA")
        .map(|local| PathBuf::from(local).join("Rastro"))
        .unwrap_or_else(|| exe_dir.join("dados"))
}

/// Whether this user may create files in `dir`, asked to Windows without creating any: a folder
/// opened with the right to add files. The read-only attribute says nothing on folders, and a
/// probe file would be a write on every command.
fn is_writable(dir: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows::{
        Win32::{
            Foundation::CloseHandle,
            Storage::FileSystem::{
                CreateFileW, FILE_ADD_FILE, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE,
                FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
            },
        },
        core::PCWSTR,
    };
    let wide: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            FILE_ADD_FILE.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
    };
    match handle {
        Ok(handle) => {
            let _ = unsafe { CloseHandle(handle) };
            true
        }
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::UNIX_EPOCH;

    #[test]
    fn resolve_read_only_does_not_create_probe_files() {
        let unique = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = crate::audit::test_dir().join(format!("rastro-data-dir-ro-{unique}"));
        let portable = base.join("dados");
        fs::create_dir_all(&portable).unwrap();

        let resolved = resolve_with_candidates(&base, None, is_writable);
        assert_eq!(resolved, portable);
        let entries: Vec<_> = fs::read_dir(&portable)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            entries.is_empty(),
            "resolve_read_only must not create any probe files in dados: {entries:?}"
        );

        let empty_base = base.join("sem-dados");
        fs::create_dir_all(&empty_base).unwrap();
        let fallback = resolve_with_candidates(&empty_base, None, is_writable);
        assert!(!empty_base.join("dados").exists());
        assert!(!fallback.as_os_str().is_empty());

        let public_dir = resolve_read_only();
        assert!(!public_dir.as_os_str().is_empty());
        if public_dir.is_dir() {
            assert!(
                !fs::read_dir(&public_dir)
                    .unwrap()
                    .flatten()
                    .any(|e| e.file_name().to_string_lossy().starts_with(".teste-"))
            );
        }

        let _ = fs::remove_dir_all(&base);
    }
}
