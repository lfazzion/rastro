use crate::audit::{self, Program, Snapshot};
use std::{
    cell::Cell,
    collections::{BTreeSet, hash_map::DefaultHasher},
    fs,
    hash::{Hash, Hasher},
    os::windows::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
    rc::Rc,
    time::UNIX_EPOCH,
};
use walkdir::WalkDir;
use windows::{
    Win32::{
        Foundation::{E_ABORT, ERROR_MORE_DATA, ERROR_SUCCESS, INVALID_HANDLE_VALUE},
        Storage::FileSystem::{FindClose, FindFirstFileW, WIN32_FIND_DATAW},
        System::{
            Com::*,
            RestartManager::{
                CCH_RM_SESSION_KEY, RM_PROCESS_INFO, RmEndSession, RmGetList, RmRegisterResources,
                RmStartSession,
            },
        },
        UI::Shell::*,
    },
    core::{HRESULT, PCWSTR, PWSTR, Ref, implement},
};

pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const IO_REPARSE_TAG_CLOUD_BASE: u32 = 0x9000_001A;
const IO_REPARSE_TAG_CLOUD_MASK: u32 = 0x0000_F000;
const IO_REPARSE_TAG_ONEDRIVE: u32 = 0x8000_0021;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeleteDisposition {
    /// Sent safely to the Windows Recycle Bin.
    Recycled,
    /// Deleted permanently and irreversibly without using the Recycle Bin.
    DeletedPermanently,
}

/// One removed item: where it was, whether it was a file, its size and where it went.
pub type Removed = (PathBuf, bool, u64, DeleteDisposition);

/// Writes `limpeza-*.json` in `dados`: what was removed, how, and who asked (`origin`: the window
/// or the command line), so any removal can be traced later.
pub fn record_removals(dados: &Path, removed: &[Removed], origin: &str) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQUENCE: AtomicU64 = AtomicU64::new(1);
    if removed.is_empty() {
        return;
    }
    let disposition = |d: DeleteDisposition| match d {
        DeleteDisposition::Recycled => "recycle",
        DeleteDisposition::DeletedPermanently => "permanent",
    };
    let items: Vec<serde_json::Value> = removed
        .iter()
        .map(|(path, is_file, bytes, d)| {
            serde_json::json!({
                "kind": if *is_file { "file" } else { "folder" },
                "disposition": disposition(*d),
                "path": path,
                "bytes": bytes,
            })
        })
        .collect();
    let any_permanent = removed.iter().any(|(.., d)| *d == DeleteDisposition::DeletedPermanently);
    let ts = audit::now();
    let payload = serde_json::json!({
        "action": if any_permanent { "cleanup_batch" } else { "recycle_batch" },
        "origem": origin,
        "count": items.len(),
        "items": items,
        "timestamp": ts,
    });
    // The process id keeps the window and a command removing in the same second apart.
    let name = format!(
        "limpeza-{ts}-{}-{}.json",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    );
    let _ = fs::create_dir_all(dados);
    let _ = audit::write_atomic(&dados.join(name), &serde_json::to_vec_pretty(&payload).unwrap_or_default());
}

#[derive(Clone, Debug)]
pub struct Plan {
    pub path: PathBuf,
    pub bytes: u64,
    pub files: usize,
    pub saves: usize,
    pub fingerprint: u64,
    /// Program whose inventory listed this file: it must be gone before the file may be removed.
    pub owner: Option<Program>,
}

pub fn named_root(path: &Path, name: &str) -> Option<PathBuf> {
    let name = audit::normalized(name);
    if name.len() < 5 {
        return None;
    }
    path.parent()?
        .ancestors()
        .filter(|p| {
            p.file_name()
                .is_some_and(|n| audit::normalized(&n.to_string_lossy()) == name)
        })
        .last()
        .map(Path::to_path_buf)
}

pub fn roots(s: &Snapshot) -> Vec<PathBuf> {
    if s.phase != "Depois" {
        return vec![];
    }
    let roots: BTreeSet<_> = s
        .files
        .iter()
        .flat_map(|f| {
            std::iter::once(&s.program.name)
                .chain(s.internal_names.iter())
                .filter_map(move |name| named_root(Path::new(&f.path), name))
        })
        .chain(unversioned_roots(s))
        .collect();
    roots
        .into_iter()
        .filter(|p| p.is_dir() && protected_reason(&p.to_string_lossy(), true).is_none())
        .collect()
}

/// Folders the analysis found by the name without the version.
fn unversioned_roots(s: &Snapshot) -> impl Iterator<Item = PathBuf> {
    let base = audit::base_name(&s.program);
    s.direct_paths
        .iter()
        .map(PathBuf::from)
        .filter(move |p| audit::is_named(p, &base))
        .filter(|p| s.files.iter().any(|f| Path::new(&f.path).starts_with(p)))
}

pub fn is_game_save(path: &Path) -> bool {
    path.components().any(|c| {
        matches!(
            c.as_os_str().to_string_lossy().to_lowercase().as_str(),
            "savegames" | "saves" | "savedata" | "datastorage" | "demos" | "replays"
        )
    }) || path.extension().is_some_and(|e| {
        matches!(
            e.to_string_lossy().to_lowercase().as_str(),
            "sav" | "save" | "replay"
        )
    })
}

/// Returns true only for Microsoft Cloud Files On-Demand / OneDrive placeholder reparse tags.
/// Symlinks (0xA000000C), NTFS junctions/mount points (0xA0000003), AppExecLinks (0x8000001B),
/// and any unknown tags return false and remain strictly blocked.
pub fn is_cloud_reparse_tag(tag: u32) -> bool {
    (tag & !IO_REPARSE_TAG_CLOUD_MASK) == IO_REPARSE_TAG_CLOUD_BASE
        || tag == IO_REPARSE_TAG_ONEDRIVE
}

fn to_find_wide(path: &Path) -> Vec<u16> {
    let cleaned = audit::clean_path_str(&path.to_string_lossy());
    let wide_str = if cleaned.len() >= 240 && !cleaned.starts_with(r"\\?\") {
        if let Some(unc) = cleaned.strip_prefix(r"\\") {
            format!(r"\\?\UNC\{unc}")
        } else {
            format!(r"\\?\{cleaned}")
        }
    } else {
        cleaned
    };
    Path::new(&wide_str)
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect()
}

/// Inspects a Windows reparse tag safely without following links or opening target contents.
pub fn reparse_tag(path: &Path) -> Option<u32> {
    let wide = to_find_wide(path);
    let mut data = WIN32_FIND_DATAW::default();
    unsafe {
        let handle = FindFirstFileW(PCWSTR(wide.as_ptr()), &mut data).ok()?;
        if handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let _ = FindClose(handle);
    }
    if data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        Some(data.dwReserved0)
    } else {
        None
    }
}

/// Returns true when a file/folder has `FILE_ATTRIBUTE_REPARSE_POINT` and is NOT a verified
/// OneDrive / Cloud Files On-Demand placeholder.
pub fn is_unsafe_reparse(path: &Path, attrs: u32) -> bool {
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        return false;
    }
    match reparse_tag(path) {
        Some(tag) => !is_cloud_reparse_tag(tag),
        None => true,
    }
}

fn reject_reparse(path: &Path) -> Result<(), String> {
    for ancestor in path.ancestors() {
        let meta = fs::symlink_metadata(ancestor)
            .map_err(|e| format!("Não foi possível validar {}: {e}", ancestor.display()))?;
        if meta.file_type().is_symlink() || is_unsafe_reparse(ancestor, meta.file_attributes()) {
            return Err(
                "A pasta ou um ancestral é um link simbólico ou junção NTFS. Abra pelo Explorador para revisar."
                    .into(),
            );
        }
    }
    Ok(())
}

fn verify_canonical_matches(path: &Path) -> Result<(), String> {
    let canonical = path.canonicalize().map_err(|e| {
        format!(
            "Não foi possível resolver o caminho canônico de {}: {e}",
            path.display()
        )
    })?;
    let canon_clean = audit::clean_path_str(&canonical.to_string_lossy());
    let expected_clean = audit::clean_path_str(&path.to_string_lossy());
    if canon_clean.to_lowercase() != expected_clean.to_lowercase() {
        return Err(
            "O caminho resolvido difere do item exibido (possível link ou redirecionamento). Operação bloqueada."
                .into(),
        );
    }
    Ok(())
}

fn inspect_directory(path: &Path) -> Result<Plan, String> {
    reject_reparse(path)?;
    verify_canonical_matches(path)?;
    let mut rows = Vec::new();
    let mut bytes = 0;
    let mut files = 0;
    let mut saves = 0;
    for entry in WalkDir::new(path)
        .follow_links(false)
        .follow_root_links(false)
    {
        let entry = entry.map_err(|e| format!("Não foi possível conferir todo o conteúdo: {e}"))?;
        let meta = entry
            .metadata()
            .or_else(|_| fs::symlink_metadata(entry.path()))
            .map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink()
            || is_unsafe_reparse(entry.path(), meta.file_attributes())
        {
            return Err(
                "Há um link simbólico ou junção NTFS dentro da pasta. Revise pelo Explorador."
                    .into(),
            );
        }
        // NTFS refreshes the date of a subfolder in its parent's listing with a delay, often only
        // when this walk opens it. Comparing it would report changes that never happened; files
        // added, removed or renamed already change the list of paths.
        let modified = meta
            .modified()
            .ok()
            .filter(|_| !meta.is_dir())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let len = if meta.is_dir() { 0 } else { meta.len() };
        rows.push((entry.path().to_path_buf(), len, modified));
        if meta.is_file() {
            bytes += meta.len();
            files += 1;
            if is_game_save(entry.path()) {
                saves += 1;
            }
        }
    }
    rows.sort();
    let mut hash = DefaultHasher::new();
    rows.hash(&mut hash);
    Ok(Plan {
        path: path.into(),
        bytes,
        files,
        saves,
        fingerprint: hash.finish(),
        owner: None,
    })
}

fn reject_if_installed(program: &Program, apps: &[Program]) -> Result<(), String> {
    if apps
        .iter()
        .any(|a| !a.stale && audit::same_program(a, program))
    {
        return Err(
            "O aplicativo ainda está instalado. Desinstale e verifique as sobras antes de limpar."
                .into(),
        );
    }
    Ok(())
}

/// Steam says what it has installed even without an entry in the list of programs.
fn reject_steam_game(path: &str) -> Result<(), String> {
    match audit::steam_game_at(path) {
        Some(game) => Err(format!(
            "A Steam ainda tem {game} nesta pasta. Desinstale pela Steam. Operação bloqueada."
        )),
        None => Ok(()),
    }
}

pub fn prepare(path: &Path, s: &Snapshot, apps: &[Program]) -> Result<Plan, String> {
    if s.phase != "Depois" {
        return Err("A limpeza só está disponível depois da desinstalação.".into());
    }
    if !path.is_absolute() || !path.is_dir() || !roots(s).iter().any(|r| r == path) {
        return Err("A pasta não corresponde a uma raiz específica deste aplicativo.".into());
    }
    if let Some(reason) = protected_reason(&path.to_string_lossy(), true) {
        return Err(reason.into());
    }
    reject_steam_game(&path.to_string_lossy())?;
    reject_if_installed(&s.program, apps)?;
    let named = path
        .file_name()
        .map(|n| audit::normalized(&n.to_string_lossy()))
        .unwrap_or_default();
    let base = audit::base_name(&s.program);
    if named != audit::normalized(&s.program.name)
        && audit::is_named(path, &base)
        && let Some(other) = audit::relative(&s.program, &base, apps)
    {
        return Err(format!(
            "A pasta pode ser usada por {}. Revise pelo Explorador.",
            other.name
        ));
    }
    if named != audit::normalized(&s.program.name)
        && !s
            .internal_names
            .iter()
            .any(|n| named == audit::normalized(n))
        && !unversioned_roots(s).any(|r| r == path)
    {
        return Err("O nome da pasta não corresponde ao aplicativo.".into());
    }
    for other in apps
        .iter()
        .filter(|a| !a.stale && a.key != s.program.key)
    {
        if s.internal_names
            .iter()
            .any(|n| named == audit::normalized(n) && audit::shares_internal_name(other, n))
        {
            return Err(format!(
                "O nome interno também é usado por {}. Limpeza bloqueada.",
                other.name
            ));
        }
        let path = path.to_string_lossy();
        if other
            .folders()
            .any(|folder| audit::inside(folder, &path) || audit::inside(&path, folder))
        {
            return Err(format!(
                "A pasta pode ser usada por {}. Revise pelo Explorador.",
                other.name
            ));
        }
    }
    inspect_directory(path)
}

/// Identifies processes currently holding an open handle to `path` (or files inside `path` when
/// it is a folder) using Windows Restart Manager (`RstrtMgr.DLL`), which works without admin rights.
pub fn find_locking_processes(path: &Path) -> Vec<(String, u32)> {
    const MAX_FILES_TO_PROBE: usize = 64;
    let mut wide_paths: Vec<Vec<u16>> = Vec::new();
    if path.is_file() {
        wide_paths.push(shell_parsing_path(path));
    } else if path.is_dir() {
        for entry in WalkDir::new(path)
            .max_depth(4)
            .follow_links(false)
            .follow_root_links(false)
            .into_iter()
            .flatten()
        {
            if entry.file_type().is_file() {
                wide_paths.push(shell_parsing_path(entry.path()));
                if wide_paths.len() >= MAX_FILES_TO_PROBE {
                    break;
                }
            }
        }
    }
    if wide_paths.is_empty() {
        return Vec::new();
    }

    struct RmSession(u32);
    impl Drop for RmSession {
        fn drop(&mut self) {
            unsafe {
                let _ = RmEndSession(self.0);
            }
        }
    }

    let mut handle = 0u32;
    let mut session_key = [0u16; (CCH_RM_SESSION_KEY as usize) + 1];
    let started = unsafe { RmStartSession(&mut handle, Some(0), PWSTR(session_key.as_mut_ptr())) };
    if started != ERROR_SUCCESS {
        return Vec::new();
    }
    let _session = RmSession(handle);

    let ptrs: Vec<PCWSTR> = wide_paths.iter().map(|w| PCWSTR(w.as_ptr())).collect();
    let reg = unsafe { RmRegisterResources(handle, Some(&ptrs), None, None) };
    if reg != ERROR_SUCCESS {
        return Vec::new();
    }

    let mut needed = 0u32;
    let mut count = 0u32;
    let mut reasons = 0u32;
    let first = unsafe { RmGetList(handle, &mut needed, &mut count, None, &mut reasons) };
    if first != ERROR_MORE_DATA || needed == 0 {
        return Vec::new();
    }

    let mut buf = vec![RM_PROCESS_INFO::default(); needed as usize];
    count = needed;
    let second = unsafe {
        RmGetList(
            handle,
            &mut needed,
            &mut count,
            Some(buf.as_mut_ptr()),
            &mut reasons,
        )
    };
    if second != ERROR_SUCCESS {
        return Vec::new();
    }

    let mut seen_pids = BTreeSet::new();
    let mut out = Vec::new();
    for info in buf.into_iter().take(count as usize) {
        let pid = info.Process.dwProcessId;
        if !seen_pids.insert(pid) {
            continue;
        }
        let len = info
            .strAppName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(info.strAppName.len());
        let name = String::from_utf16_lossy(&info.strAppName[..len])
            .trim()
            .to_owned();
        let display = if name.is_empty() {
            format!("PID {pid}")
        } else {
            name
        };
        out.push((display, pid));
    }
    out
}

fn format_locking_processes(procs: &[(String, u32)]) -> Option<String> {
    if procs.is_empty() {
        return None;
    }
    let shown: Vec<String> = procs
        .iter()
        .take(4)
        .map(|(name, pid)| format!("{name} (PID {pid})"))
        .collect();
    let extra = if procs.len() > 4 {
        format!(" e mais {}", procs.len() - 4)
    } else {
        String::new()
    };
    Some(format!(
        "Em uso por: {}{extra}. Feche o processo e tente novamente.",
        shown.join(", ")
    ))
}

const ACCESS_DENIED: &str = "Acesso negado pelo Windows. O Rastro não eleva privilégios silenciosamente; revise a pasta pelo Explorador.";
const NOT_FOUND: &str = "O item não foi encontrado (pode já ter sido movido ou removido).";

fn locked_message(path: &Path) -> String {
    if let Some(detail) = format_locking_processes(&find_locking_processes(path)) {
        format!("O item está bloqueado. {detail}")
    } else {
        "O item está em uso ou bloqueado por outro processo. Feche o aplicativo relacionado e tente novamente."
            .into()
    }
}

fn friendly_shell_error(err: &windows::core::Error, path: &Path, permanent: bool) -> String {
    use windows::Win32::UI::Shell::{
        COPYENGINE_E_ACCESS_DENIED_SRC, COPYENGINE_E_ACCESSDENIED_READONLY,
        COPYENGINE_E_NET_DISCONNECT_SRC, COPYENGINE_E_PATH_NOT_FOUND_SRC,
        COPYENGINE_E_RECYCLE_BIN_NOT_FOUND, COPYENGINE_E_RECYCLE_FORCE_NUKE,
        COPYENGINE_E_RECYCLE_PATH_TOO_LONG, COPYENGINE_E_RECYCLE_SIZE_TOO_BIG,
        COPYENGINE_E_REQUIRES_ELEVATION, COPYENGINE_E_SHARING_VIOLATION_SRC,
    };
    let code = err.code();
    // Only the real Recycle Bin errors suggest permanent deletion; a drive that went away or a
    // locked file must never push the user toward the irreversible mode.
    if [COPYENGINE_E_RECYCLE_FORCE_NUKE, COPYENGINE_E_RECYCLE_BIN_NOT_FOUND].contains(&code) {
        return NO_RECYCLE_BIN.into();
    }
    if code == COPYENGINE_E_RECYCLE_SIZE_TOO_BIG {
        return "O item excede o limite configurado da Lixeira do Windows. Nada foi excluído. Para excluir sem Lixeira, ative \"Exclusão permanente\" em Configurações."
            .into();
    }
    if code == COPYENGINE_E_RECYCLE_PATH_TOO_LONG {
        return "O caminho é longo demais para a Lixeira do Windows. Nada foi excluído.".into();
    }
    if code == COPYENGINE_E_SHARING_VIOLATION_SRC {
        return locked_message(path);
    }
    if [
        COPYENGINE_E_ACCESS_DENIED_SRC,
        COPYENGINE_E_ACCESSDENIED_READONLY,
        COPYENGINE_E_REQUIRES_ELEVATION,
    ]
    .contains(&code)
    {
        return ACCESS_DENIED.into();
    }
    if code == COPYENGINE_E_PATH_NOT_FOUND_SRC {
        return NOT_FOUND.into();
    }
    if code == COPYENGINE_E_NET_DISCONNECT_SRC {
        return "A unidade ou o local de rede deixou de responder. Nada foi excluído; confira a conexão e tente de novo."
            .into();
    }
    match code.0 as u32 {
        0x8007_0020 | 0x8007_0021 => locked_message(path),
        0x8007_0005 => ACCESS_DENIED.into(),
        0x8007_0002 | 0x8007_0003 => NOT_FOUND.into(),
        _ if permanent => format!("Não foi possível excluir permanentemente: {err}"),
        _ => format!("Não foi possível enviar à Lixeira: {err}"),
    }
}

fn shell_parsing_path(path: &Path) -> Vec<u16> {
    let cleaned = audit::clean_path_str(&path.to_string_lossy());
    // SHCreateItemFromParsingName handles normal paths cleanly without `\\?\`,
    // and with the embedded longPathAware manifest handles long paths (> 260 chars) as well.
    Path::new(&cleaned)
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect()
}

#[derive(Default)]
struct DeleteOutcome {
    /// The shell was about to delete permanently and the operation was aborted.
    refused: Cell<bool>,
    /// The item reached the Recycle Bin (the shell reports the item created there).
    recycled: Cell<bool>,
    /// Per-item HRESULT reported by PostDeleteItem, if invoked.
    post_result: Cell<Option<HRESULT>>,
}

/// Guarantees the "Recycle Bin only" promise. Without it, volumes that have no Recycle Bin (network
/// shares, some removable drives) or a disabled one make the shell delete for good.
#[implement(IFileOperationProgressSink)]
struct RecycleOnly(Rc<DeleteOutcome>);

#[allow(non_snake_case)]
impl IFileOperationProgressSink_Impl for RecycleOnly_Impl {
    fn PreDeleteItem(&self, flags: u32, _: Ref<IShellItem>) -> windows::core::Result<()> {
        if flags & TSF_DELETE_RECYCLE_IF_POSSIBLE.0 as u32 == 0 {
            self.0.refused.set(true);
            return Err(E_ABORT.into());
        }
        Ok(())
    }
    fn PostDeleteItem(
        &self,
        _: u32,
        _: Ref<IShellItem>,
        result: HRESULT,
        created: Ref<IShellItem>,
    ) -> windows::core::Result<()> {
        self.0.post_result.set(Some(result));
        if result.is_ok() && !created.is_null() {
            self.0.recycled.set(true);
        }
        Ok(())
    }
    fn StartOperations(&self) -> windows::core::Result<()> {
        Ok(())
    }
    fn FinishOperations(&self, _: HRESULT) -> windows::core::Result<()> {
        Ok(())
    }
    fn PreRenameItem(&self, _: u32, _: Ref<IShellItem>, _: &PCWSTR) -> windows::core::Result<()> {
        Ok(())
    }
    fn PostRenameItem(
        &self,
        _: u32,
        _: Ref<IShellItem>,
        _: &PCWSTR,
        _: HRESULT,
        _: Ref<IShellItem>,
    ) -> windows::core::Result<()> {
        Ok(())
    }
    fn PreMoveItem(
        &self,
        _: u32,
        _: Ref<IShellItem>,
        _: Ref<IShellItem>,
        _: &PCWSTR,
    ) -> windows::core::Result<()> {
        Ok(())
    }
    fn PostMoveItem(
        &self,
        _: u32,
        _: Ref<IShellItem>,
        _: Ref<IShellItem>,
        _: &PCWSTR,
        _: HRESULT,
        _: Ref<IShellItem>,
    ) -> windows::core::Result<()> {
        Ok(())
    }
    fn PreCopyItem(
        &self,
        _: u32,
        _: Ref<IShellItem>,
        _: Ref<IShellItem>,
        _: &PCWSTR,
    ) -> windows::core::Result<()> {
        Ok(())
    }
    fn PostCopyItem(
        &self,
        _: u32,
        _: Ref<IShellItem>,
        _: Ref<IShellItem>,
        _: &PCWSTR,
        _: HRESULT,
        _: Ref<IShellItem>,
    ) -> windows::core::Result<()> {
        Ok(())
    }
    fn PreNewItem(&self, _: u32, _: Ref<IShellItem>, _: &PCWSTR) -> windows::core::Result<()> {
        Ok(())
    }
    fn PostNewItem(
        &self,
        _: u32,
        _: Ref<IShellItem>,
        _: &PCWSTR,
        _: &PCWSTR,
        _: u32,
        _: HRESULT,
        _: Ref<IShellItem>,
    ) -> windows::core::Result<()> {
        Ok(())
    }
    fn UpdateProgress(&self, _: u32, _: u32) -> windows::core::Result<()> {
        Ok(())
    }
    fn ResetTimer(&self) -> windows::core::Result<()> {
        Ok(())
    }
    fn PauseTimer(&self) -> windows::core::Result<()> {
        Ok(())
    }
    fn ResumeTimer(&self) -> windows::core::Result<()> {
        Ok(())
    }
}

const NO_RECYCLE_BIN: &str = "Este local não tem Lixeira disponível (unidade de rede, removível ou Lixeira desativada). Nada foi excluído. Para excluir sem Lixeira, ative \"Ativar exclusão permanente\" em Configurações.";

fn send_to_recycle_bin(path: &Path) -> Result<(), String> {
    // Runs on a dedicated worker thread. Never deletes permanently on its own.
    let outcome = Rc::new(DeleteOutcome::default());
    let _com = audit::ComApartment::enter();
    let performed = unsafe {
        let op: IFileOperation = CoCreateInstance(&FileOperation, None, CLSCTX_INPROC_SERVER)
            .map_err(|e| e.to_string())?;
        op.SetOperationFlags(
            FOF_NO_UI | FOFX_RECYCLEONDELETE | FOFX_EARLYFAILURE | FOF_WANTNUKEWARNING,
        )
        .map_err(|e| e.to_string())?;
        let wide = shell_parsing_path(path);
        let item: IShellItem = SHCreateItemFromParsingName(PCWSTR(wide.as_ptr()), None)
            .map_err(|e| friendly_shell_error(&e, path, false))?;
        let sink: IFileOperationProgressSink = RecycleOnly(outcome.clone()).into();
        op.DeleteItem(&item, &sink)
            .map_err(|e| friendly_shell_error(&e, path, false))?;
        op.PerformOperations()
            .and_then(|()| op.GetAnyOperationsAborted())
    };
    if outcome.refused.get() {
        return Err(NO_RECYCLE_BIN.into());
    }
    let post_hr = outcome.post_result.get();
    let aborted = performed
        .map_err(|e| friendly_shell_error(&e, path, false))?
        .as_bool();
    if aborted {
        if let Some(hr) = post_hr
            && hr.is_err()
        {
            let err = windows::core::Error::from(hr);
            return Err(friendly_shell_error(&err, path, false));
        }
        if let Some(detail) = format_locking_processes(&find_locking_processes(path)) {
            return Err(format!(
                "O Windows interrompeu a operação. {detail} Nenhuma exclusão permanente foi solicitada."
            ));
        }
        return Err(
            "O Windows interrompeu o envio à Lixeira (Lixeira desativada ou limite excedido). Nenhuma exclusão permanente foi solicitada. Para excluir sem Lixeira, ative \"Ativar exclusão permanente\" em Configurações."
                .into(),
        );
    }
    if !matches!(fs::symlink_metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
        if let Some(detail) = format_locking_processes(&find_locking_processes(path)) {
            return Err(format!(
                "O Windows não removeu o item completamente. {detail}"
            ));
        }
        return Err(
            "O Windows não removeu o item completamente (pode haver um arquivo travado). Confira a pasta e a Lixeira."
                .into(),
        );
    }
    if !outcome.recycled.get() {
        return Err(
            "O item saiu da pasta, mas o Windows não confirmou a chegada à Lixeira. Confira a Lixeira antes de continuar."
                .into(),
        );
    }
    Ok(())
}

/// Captures per-item `PostDeleteItem` HRESULT during permanent deletion so locked/access-denied
/// errors are never lost when `PerformOperations()` returns `S_OK` with `aborted == true`.
#[implement(IFileOperationProgressSink)]
struct PermanentProgress(Rc<DeleteOutcome>);

#[allow(non_snake_case)]
impl IFileOperationProgressSink_Impl for PermanentProgress_Impl {
    fn PreDeleteItem(&self, _: u32, _: Ref<IShellItem>) -> windows::core::Result<()> {
        Ok(())
    }
    fn PostDeleteItem(
        &self,
        _: u32,
        _: Ref<IShellItem>,
        result: HRESULT,
        _: Ref<IShellItem>,
    ) -> windows::core::Result<()> {
        self.0.post_result.set(Some(result));
        Ok(())
    }
    fn StartOperations(&self) -> windows::core::Result<()> { Ok(()) }
    fn FinishOperations(&self, _: HRESULT) -> windows::core::Result<()> { Ok(()) }
    fn PreRenameItem(&self, _: u32, _: Ref<IShellItem>, _: &PCWSTR) -> windows::core::Result<()> { Ok(()) }
    fn PostRenameItem(&self, _: u32, _: Ref<IShellItem>, _: &PCWSTR, _: HRESULT, _: Ref<IShellItem>) -> windows::core::Result<()> { Ok(()) }
    fn PreMoveItem(&self, _: u32, _: Ref<IShellItem>, _: Ref<IShellItem>, _: &PCWSTR) -> windows::core::Result<()> { Ok(()) }
    fn PostMoveItem(&self, _: u32, _: Ref<IShellItem>, _: Ref<IShellItem>, _: &PCWSTR, _: HRESULT, _: Ref<IShellItem>) -> windows::core::Result<()> { Ok(()) }
    fn PreCopyItem(&self, _: u32, _: Ref<IShellItem>, _: Ref<IShellItem>, _: &PCWSTR) -> windows::core::Result<()> { Ok(()) }
    fn PostCopyItem(&self, _: u32, _: Ref<IShellItem>, _: Ref<IShellItem>, _: &PCWSTR, _: HRESULT, _: Ref<IShellItem>) -> windows::core::Result<()> { Ok(()) }
    fn PreNewItem(&self, _: u32, _: Ref<IShellItem>, _: &PCWSTR) -> windows::core::Result<()> { Ok(()) }
    fn PostNewItem(&self, _: u32, _: Ref<IShellItem>, _: &PCWSTR, _: &PCWSTR, _: u32, _: HRESULT, _: Ref<IShellItem>) -> windows::core::Result<()> { Ok(()) }
    fn UpdateProgress(&self, _: u32, _: u32) -> windows::core::Result<()> { Ok(()) }
    fn ResetTimer(&self) -> windows::core::Result<()> { Ok(()) }
    fn PauseTimer(&self) -> windows::core::Result<()> { Ok(()) }
    fn ResumeTimer(&self) -> windows::core::Result<()> { Ok(()) }
}

/// A permanent folder deletion that fails partway has already erased part of the content, with
/// no Recycle Bin to bring it back: the message must say so.
fn with_partial_folder_note(msg: String) -> String {
    let msg = msg.trim_end();
    let sep = if msg.ends_with(['.', '!', '?']) { " " } else { ". " };
    format!(
        "{msg}{sep}Parte do conteúdo da pasta pode já ter sido excluída permanentemente; confira o que restou."
    )
}

/// Permanently deletes an item without touching the Recycle Bin. Only called after all safety
/// guards (`prepare*`, fingerprint check) passed AND the user explicitly enabled permanent
/// deletion in Settings.
fn delete_permanently(path: &Path) -> Result<(), String> {
    let was_dir = fs::symlink_metadata(path).is_ok_and(|m| m.is_dir());
    // Errors before `PerformOperations` leave everything in place; after it, a folder may be
    // half gone.
    delete_permanently_inner(path).map_err(|(msg, started)| {
        if started && was_dir {
            with_partial_folder_note(msg)
        } else {
            msg
        }
    })
}

/// `Err((message, started))`: `started` is true once Windows began deleting.
fn delete_permanently_inner(path: &Path) -> Result<(), (String, bool)> {
    let not_started = |msg: String| (msg, false);
    let started = |msg: String| (msg, true);
    let outcome = Rc::new(DeleteOutcome::default());
    let _com = audit::ComApartment::enter();
    let performed = unsafe {
        let op: IFileOperation = CoCreateInstance(&FileOperation, None, CLSCTX_INPROC_SERVER)
            .map_err(|e| not_started(e.to_string()))?;
        // Deliberately omit FOFX_RECYCLEONDELETE and FOF_ALLOWUNDO so Windows deletes permanently
        // regardless of whether the Recycle Bin is enabled or disabled.
        op.SetOperationFlags(FOF_NO_UI | FOFX_EARLYFAILURE)
            .map_err(|e| not_started(e.to_string()))?;
        let wide = shell_parsing_path(path);
        let item: IShellItem = SHCreateItemFromParsingName(PCWSTR(wide.as_ptr()), None)
            .map_err(|e| not_started(friendly_shell_error(&e, path, true)))?;
        let sink: IFileOperationProgressSink = PermanentProgress(outcome.clone()).into();
        op.DeleteItem(&item, &sink)
            .map_err(|e| not_started(friendly_shell_error(&e, path, true)))?;
        op.PerformOperations()
            .and_then(|()| op.GetAnyOperationsAborted())
    };
    if performed
        .map_err(|e| started(friendly_shell_error(&e, path, true)))?
        .as_bool()
    {
        if let Some(hr) = outcome.post_result.get()
            && hr.is_err()
        {
            let err = windows::core::Error::from(hr);
            return Err(started(friendly_shell_error(&err, path, true)));
        }
        if let Some(detail) = format_locking_processes(&find_locking_processes(path)) {
            return Err(started(format!(
                "O Windows interrompeu a exclusão permanente. {detail}"
            )));
        }
        return Err(started(
            "O Windows interrompeu a exclusão permanente (por exemplo, arquivo em uso ou sem permissão)."
                .into(),
        ));
    }
    if !matches!(fs::symlink_metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
        if let Some(detail) = format_locking_processes(&find_locking_processes(path)) {
            return Err(started(format!(
                "O Windows não excluiu o item completamente. {detail}"
            )));
        }
        return Err(started(
            "O Windows não excluiu o item completamente (pode haver um arquivo travado). Confira a pasta."
                .into(),
        ));
    }
    Ok(())
}

fn delete_item(path: &Path, permanent_delete: bool) -> Result<DeleteDisposition, String> {
    if permanent_delete {
        delete_permanently(path)?;
        Ok(DeleteDisposition::DeletedPermanently)
    } else {
        send_to_recycle_bin(path)?;
        Ok(DeleteDisposition::Recycled)
    }
}

/// Why an item must never be sent to the Recycle Bin, whatever screen asks for it. The Disco
/// screen lists the whole drive, so this has to cover what the leftover search never offers.
pub fn protected_reason(path: &str, is_dir: bool) -> Option<&'static str> {
    const SYSTEM: &str = "Pertence ao Windows e não pode ser removido pelo Rastro.";
    const STORE: &str = "Pertence à Microsoft Store. Remova o aplicativo pelo Windows.";
    const INSTALLERS: &str = "Guarda instaladores que o Windows usa para reparar e remover programas.";
    const ROOT: &str = "Pasta essencial do usuário, do sistema ou de uma biblioteca de jogos.";

    if audit::is_windows_system_path(path) {
        return Some(SYSTEM);
    }
    if is_dir && !audit::useful_direct(path) {
        return Some(ROOT);
    }
    let lower = audit::clean_path_str(path).to_lowercase();
    // Normalize UNC paths (`\\server\share\rest`) so `top` and root checks cannot be bypassed via `\\localhost\c$\...`.
    let parts: Vec<&str> = if let Some(rest) = lower.strip_prefix(r"\\") {
        let segments: Vec<&str> = rest.split('\\').filter(|s| !s.is_empty()).collect();
        // `\\server` or `\\server\share` is the root of a whole share, like `C:\`.
        if segments.len() <= 2 {
            return Some(ROOT);
        }
        segments.into_iter().skip(2).collect()
    } else {
        lower.split('\\').filter(|s| !s.is_empty()).skip(1).collect()
    };
    let top = parts.first().copied().unwrap_or_default();
    if top == "$recycle.bin" {
        return Some("Já está na Lixeira. Esvazie a Lixeira pelo Windows para liberar o espaço.");
    }
    if top.starts_with('$')
        || matches!(
            top,
            "windows"
                | "windows.old"
                | "system volume information"
                | "recovery"
                | "boot"
                | "efi"
                | "config.msi"
                | "documents and settings"
                | "msocache"
                | "perflogs"
                | "wpsystem"
        )
    {
        return Some(SYSTEM);
    }
    if parts.contains(&"windowsapps") {
        return Some(STORE);
    }
    let name = parts.last().copied().unwrap_or_default();
    if !is_dir {
        let boot_file = parts.len() == 1
            && matches!(
                name,
                "pagefile.sys" | "hiberfil.sys" | "swapfile.sys" | "bootmgr" | "bootnxt" | "bootsect.bak"
            );
        // Registry hives of the user, kept next to personal files.
        let hive = name.starts_with("ntuser.") || name.starts_with("usrclass.dat");
        if boot_file || hive {
            return Some(SYSTEM);
        }
    }
    // Same folders as on the system drive, left on other drives by games or an older Windows.
    let essential = match parts.len() {
        1 => matches!(top, "program files" | "program files (x86)" | "programdata" | "users"),
        2 => top == "users",
        _ => false,
    };
    if is_dir && essential {
        return Some(ROOT);
    }
    // Containment checks (both directories and files inside) for core Windows/Microsoft components.
    const PROTECTED_CONTAINERS: &[&str] = &[
        r"\program files\windows kits",
        r"\program files (x86)\windows kits",
        r"\program files\dotnet",
        r"\program files (x86)\dotnet",
        r"\program files\common files\microsoft shared",
        r"\program files (x86)\common files\microsoft shared",
        r"\program files\common files\system",
        r"\program files (x86)\common files\system",
        r"\program files\windows defender",
        r"\program files (x86)\windows defender",
        r"\program files\windows security",
        r"\program files\windows nt",
        r"\program files (x86)\windows nt",
        r"\program files\windows media player",
        r"\program files (x86)\windows media player",
        r"\program files\windows mail",
        r"\program files\windows photo viewer",
        r"\program files\windows portable devices",
        r"\program files\windows sidebar",
        r"\program files\internet explorer",
        r"\program files (x86)\internet explorer",
        r"\program files\reference assemblies",
        r"\program files (x86)\reference assemblies",
    ];
    if PROTECTED_CONTAINERS.iter().any(|base| {
        lower
            .find(base)
            .is_some_and(|idx| matches!(lower.as_bytes().get(idx + base.len()), None | Some(b'\\')))
    }) {
        return Some(SYSTEM);
    }
    if lower.contains(r"\programdata\package cache") {
        return Some(INSTALLERS);
    }
    if lower.ends_with(r"\appdata\local\packages") || lower.contains(r"\programdata\packages") {
        return Some(STORE);
    }
    // Protect built-in Windows/Microsoft Store system packages under AppData\Local\Packages
    // (StartMenuExperienceHost, ShellExperienceHost, Windows.Search, SecHealthUI, Client.CBS, etc.).
    if let Some((_, rest)) = lower.split_once(r"\appdata\local\packages\") {
        let pkg = rest.split('\\').next().unwrap_or("");
        if pkg.starts_with("microsoft.")
            || pkg.starts_with("microsoftwindows.")
            || pkg.starts_with("windows.")
            || pkg.starts_with("c5e2524a-ea46-4f67-841f-6a9465d9d515_")
            || pkg.starts_with("1527c705-839a-4832-9118-54d4bd6a0c89_")
            || pkg.starts_with("e2a4f912-2574-4a75-9bb0-0d023378592b_")
            || pkg.starts_with("f46d4000-fd22-4db4-ac8e-4e1ddde828fe_")
        {
            return Some(STORE);
        }
    }
    // Shortcuts and crash reports of removed programs are real leftovers inside these folders.
    let leftovers = [r"\start menu\", r"\recent\", r"\wer\"].iter().any(|part| lower.contains(part));
    let microsoft = [r"\appdata\local\", r"\appdata\roaming\", r"\appdata\locallow\"]
        .iter()
        .any(|base| {
            lower.split_once(base).is_some_and(|(_, rest)| {
                rest == "microsoft"
                    || ["windows", "credentials", "protect", "crypto", "vault", "systemcertificates"]
                        .iter()
                        .any(|f| audit::inside(rest, &format!(r"microsoft\{f}")))
            })
        });
    if !leftovers && (microsoft || lower.contains(r"\programdata\microsoft")) {
        return Some(SYSTEM);
    }
    None
}

/// Folders an installed program is known to use: its own and, for Store apps, their data.
fn installed_folders(app: &Program) -> Vec<String> {
    let mut folders = audit::msix_package_family(&app.key)
        .map(audit::msix_app_data_dirs)
        .unwrap_or_default();
    folders.extend(app.folders().map(str::to_owned));
    folders
}

/// Returns true if `path` belongs to `app` (either via `installed_folders` or via read-only
/// `size_target`, such as Steam client files/userdata while still allowing uninstalled games
/// under `Steam\steamapps\common\<game>`).
fn conflicts_with_installed_app(path_str: &str, is_dir: bool, app: &Program) -> bool {
    if installed_folders(app).iter().any(|f| {
        if is_dir {
            audit::inside(f, path_str) || audit::inside(path_str, f)
        } else {
            audit::useful_direct(f) && audit::inside(path_str, f)
        }
    }) {
        return true;
    }
    let st = app.size_target.trim();
    if !st.is_empty() {
        let st_clean = audit::clean_path_str(st);
        if st_clean.len() <= 3 {
            return false;
        }
        let st_lower = st_clean.to_lowercase();
        let is_steam_client = st_lower.ends_with(r"\steam");
        let in_steam_game_area = || {
            let p_lower = audit::clean_path_str(path_str).to_lowercase();
            [
                r"\steamapps\common\",
                r"\steamapps\shadercache\",
                r"\steamapps\downloading\",
                r"\steamapps\workshop\",
            ]
            .iter()
            .any(|sub| p_lower.contains(sub))
        };
        if is_dir {
            if audit::inside(&st_clean, path_str) {
                return true;
            }
            if audit::inside(path_str, &st_clean) {
                return !is_steam_client || !in_steam_game_area();
            }
        } else if audit::inside(path_str, &st_clean) {
            return !is_steam_client || !in_steam_game_area();
        }
    }
    false
}

pub fn prepare_orphan(path: &Path, apps: &[Program]) -> Result<Plan, String> {
    if !path.is_absolute() || !path.is_dir() {
        return Err("A pasta selecionada não existe mais ou não é um diretório válido.".into());
    }
    let path_str = path.to_string_lossy();
    if let Some(reason) = protected_reason(&path_str, true) {
        return Err(reason.into());
    }
    reject_steam_game(&path_str)?;
    for app in apps.iter().filter(|a| !a.stale) {
        if conflicts_with_installed_app(&path_str, true, app) {
            return Err(format!(
                "A pasta parece estar ligada ao programa instalado {}. Operação bloqueada.",
                app.name
            ));
        }
    }
    inspect_directory(path)
}

pub fn recycle_orphan(
    plan: &Plan,
    apps: &[Program],
    allow_permanent: bool,
) -> Result<DeleteDisposition, String> {
    let fresh = prepare_orphan(&plan.path, apps)?;
    if fresh.fingerprint != plan.fingerprint {
        return Err(
            "A pasta mudou desde a confirmação. Revise o conteúdo e tente novamente.".into(),
        );
    }
    delete_item(&plan.path, allow_permanent)
}

/// `owner` is the program whose inventory listed the file, when there is one.
pub fn prepare_file(
    path: &Path,
    owner: Option<&Program>,
    apps: &[Program],
) -> Result<Plan, String> {
    if !path.is_absolute() || !path.is_file() {
        return Err("O arquivo não existe mais ou não é um arquivo válido.".into());
    }
    let path_str = path.to_string_lossy();
    if let Some(reason) = protected_reason(&path_str, false) {
        return Err(reason.into());
    }
    reject_steam_game(&path_str)?;
    if let Some(program) = owner {
        reject_if_installed(program, apps)?;
    }
    if let Some(app) = apps
        .iter()
        .filter(|a| !a.stale)
        .find(|a| conflicts_with_installed_app(&path_str, false, a))
    {
        return Err(format!(
            "O arquivo pertence à pasta do programa instalado {}. Operação bloqueada.",
            app.name
        ));
    }
    reject_reparse(path)?;
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err("Links simbólicos não são removidos automaticamente.".into());
    }
    verify_canonical_matches(path)?;
    let modified = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let mut hash = DefaultHasher::new();
    (path.to_path_buf(), meta.len(), modified).hash(&mut hash);
    Ok(Plan {
        path: path.into(),
        bytes: meta.len(),
        files: 1,
        saves: usize::from(is_game_save(path)),
        fingerprint: hash.finish(),
        owner: owner.cloned(),
    })
}

pub fn recycle_file(
    plan: &Plan,
    apps: &[Program],
    allow_permanent: bool,
) -> Result<DeleteDisposition, String> {
    let fresh = prepare_file(&plan.path, plan.owner.as_ref(), apps)?;
    if fresh.fingerprint != plan.fingerprint {
        return Err(
            "O arquivo mudou desde a confirmação. Revise e tente novamente.".into(),
        );
    }
    delete_item(&plan.path, allow_permanent)
}

pub fn recycle(
    plan: &Plan,
    s: &Snapshot,
    apps: &[Program],
    allow_permanent: bool,
) -> Result<DeleteDisposition, String> {
    let fresh = prepare(&plan.path, s, apps)?;
    if fresh.fingerprint != plan.fingerprint {
        return Err(
            "A pasta mudou desde a confirmação. Revise o conteúdo e tente novamente.".into(),
        );
    }
    delete_item(&plan.path, allow_permanent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_is_outermost_exact_game_name() {
        assert_eq!(
            named_root(
                Path::new(
                    r"D:\SteamLibrary\steamapps\common\BeastOfReincarnation\BeastOfReincarnation\Binaries\x.dll"
                ),
                "Beast of Reincarnation"
            ),
            Some(PathBuf::from(
                r"D:\SteamLibrary\steamapps\common\BeastOfReincarnation"
            ))
        );
    }

    #[test]
    fn generic_accessories_and_partial_names_are_not_roots() {
        assert!(
            named_root(
                Path::new(r"C:\ProgramData\Accessories\x.lnk"),
                "PlayStation Accessories"
            )
            .is_none()
        );
        assert!(
            named_root(
                Path::new(r"D:\BeastOfReincarnationBackup\x"),
                "Beast of Reincarnation"
            )
            .is_none()
        );
    }

    #[test]
    fn save_detection() {
        assert!(is_game_save(Path::new(
            r"C:\Rocket League\TAGame\SaveData\account.bin"
        )));
        assert!(is_game_save(Path::new(
            r"C:\Rocket League\TAGame\Demos\match.replay"
        )));
        assert!(is_game_save(Path::new(r"C:\Game\Saved\SaveGames\meta.bin")));
        assert!(is_game_save(Path::new(r"C:\Game\slot.sav")));
        assert!(!is_game_save(Path::new(r"C:\Game\Binaries\winmm.dll")));
    }

    #[test]
    fn cloud_reparse_tag_distinguishes_onedrive_from_symlinks_and_junctions() {
        // Cloud Files On-Demand tags (IO_REPARSE_TAG_CLOUD..CLOUD_F) + OneDrive
        assert!(is_cloud_reparse_tag(0x9000_001A));
        assert!(is_cloud_reparse_tag(0x9000_101A));
        assert!(is_cloud_reparse_tag(0x9000_F01A));
        assert!(is_cloud_reparse_tag(0x8000_0021));
        // NTFS Junction / Mount point (0xA0000003) -> MUST NOT be treated as safe cloud
        assert!(!is_cloud_reparse_tag(0xA000_0003));
        // NTFS Symlink (0xA000000C) -> MUST NOT be treated as safe cloud
        assert!(!is_cloud_reparse_tag(0xA000_000C));
        // AppExecLink (0x8000001B) -> MUST NOT be treated as safe cloud
        assert!(!is_cloud_reparse_tag(0x8000_001B));
    }

    #[test]
    fn prepare_counts_saves_and_rejects_active_or_shared_folders() {
        let base = std::env::var_os("RASTRO_TEST_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(crate::audit::test_dir);
        let unique = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let folder = base.join(unique.to_string()).join("RastroCleanupFixture");
        fs::create_dir_all(folder.join("SaveGames")).unwrap();
        fs::write(folder.join("data.bin"), [1, 2, 3]).unwrap();
        fs::write(folder.join("SaveGames/slot.sav"), b"save").unwrap();
        let program = Program {
            name: "RastroCleanupFixture".into(),
            key: "fixture".into(),
            location: folder.to_string_lossy().into(),
            ..Default::default()
        };
        let mut snapshot = Snapshot {
            schema: 2,
            program: program.clone(),
            phase: "Depois".into(),
            timestamp: 0,
            terms: vec![],
            internal_names: vec![],
            direct_paths: vec![],
            files: vec![audit::FileEntry {
                path: folder.join("data.bin").to_string_lossy().into(),
                bytes: 3,
                modified: 0,
                state: String::new(),
                evidence: String::new(),
                other_programs: vec![],
            }],
            registry: vec![],
            issues: vec![],
            removed_files: 0,
            registered: false,
            examined: 0,
        };
        let plan = prepare(&folder, &snapshot, &[]).unwrap();
        assert_eq!(plan.files, 2);
        assert_eq!(plan.bytes, 7);
        assert_eq!(plan.saves, 1);
        assert!(prepare(&folder, &snapshot, std::slice::from_ref(&program)).is_err());
        let mut shared = program.clone();
        shared.key = "other".into();
        shared.name = "Another app".into();
        assert!(prepare(&folder, &snapshot, &[shared]).is_err());
        fs::write(folder.join("added.bin"), b"new").unwrap();
        assert_ne!(
            prepare(&folder, &snapshot, &[]).unwrap().fingerprint,
            plan.fingerprint
        );
        snapshot.phase = "Antes".into();
        assert!(prepare(&folder, &snapshot, &[]).is_err());
        let _ = fs::remove_dir_all(folder.parent().unwrap());
    }

    #[test]
    fn folder_named_without_the_version_needs_the_analysis_and_no_other_version() {
        let root = crate::audit::test_dir().join(format!("rastro-versao-{}", std::process::id()));
        let folder = root.join("Vale Norte");
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("jogo.exe"), b"123").unwrap();
        let app = |name: &str, key: &str| Program {
            name: name.into(),
            key: key.into(),
            ..Default::default()
        };
        let mut snapshot: Snapshot = serde_json::from_value(serde_json::json!({
            "schema": 2,
            "program": app("Vale Norte 1.2.0", "{a}"),
            "phase": "Depois",
            "timestamp": 0,
            "terms": [],
            "direct_paths": [folder],
            "files": [{
                "path": folder.join("jogo.exe"), "bytes": 3, "modified": 0,
                "state": "", "evidence": "", "other_programs": []
            }],
            "registry": [], "issues": [], "removed_files": 0, "registered": false, "examined": 1
        }))
        .unwrap();
        assert!(prepare(&folder, &snapshot, &[app("Outro", "{b}")]).is_ok());
        // Updated in place, or another version installed separately.
        assert!(prepare(&folder, &snapshot, &[app("Vale Norte 1.3.0", "{a}")]).is_err());
        assert!(prepare(&folder, &snapshot, &[app("Vale Norte 2.0", "{c}")]).is_err());
        snapshot.direct_paths.clear();
        assert!(prepare(&folder, &snapshot, &[]).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn prepare_orphan_validates_unicode_trailing_slash_and_rejects_critical_dirs() {
        let base = std::env::var_os("RASTRO_TEST_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(crate::audit::test_dir);
        let unique = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = base.join(format!("orphan-clean-{unique}"));
        let folder = root.join("AçãoJogoÓrfão");
        fs::create_dir_all(&folder).unwrap();
        let file = folder.join("cache_ação.dat");
        fs::write(&file, b"12345").unwrap();

        let plan = prepare_orphan(&folder, &[]).unwrap();
        assert_eq!(plan.files, 1);
        assert_eq!(plan.bytes, 5);
        assert_eq!(plan.saves, 0);

        // Path with trailing backslash and verbatim prefix must still validate cleanly
        let with_slash = PathBuf::from(format!("{}\\", folder.display()));
        assert!(prepare_orphan(&with_slash, &[]).is_ok());

        let file_plan = prepare_file(&file, None, &[]).unwrap();
        assert_eq!(file_plan.files, 1);
        assert_eq!(file_plan.bytes, 5);

        // Must reject if owned by an installed app
        let app = Program {
            name: "InstalledApp".into(),
            location: folder.to_string_lossy().into(),
            ..Default::default()
        };
        assert!(prepare_orphan(&folder, &[app]).is_err());
        assert!(prepare_orphan(Path::new(r"C:\Windows"), &[]).is_err());
        assert!(prepare_orphan(Path::new(r"C:\Users"), &[]).is_err());
        if let Ok(profile) = std::env::var("USERPROFILE") {
            let desktop = PathBuf::from(&profile).join("Desktop");
            if desktop.is_dir() {
                assert!(prepare_orphan(&desktop, &[]).is_err());
            }
            let docs = PathBuf::from(&profile).join("Documents");
            if docs.is_dir() {
                assert!(prepare_orphan(&docs, &[]).is_err());
            }
            let appdata = PathBuf::from(&profile).join("AppData");
            if appdata.is_dir() {
                assert!(prepare_orphan(&appdata, &[]).is_err());
            }
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn canonical_and_reparse_rejects_junction_when_present() {
        let base = crate::audit::test_dir().join(format!(
            "rastro-junction-{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let real_target = base.join("RealTarget");
        let junction = base.join("FakeOrphanJunction");
        let nested_parent = base.join("ParentWithNestedJunction");
        let nested_junction = nested_parent.join("InnerLink");
        fs::create_dir_all(&real_target).unwrap();
        fs::create_dir_all(&nested_parent).unwrap();
        fs::write(real_target.join("precious.txt"), b"keep").unwrap();

        // Create an NTFS junction using cmd /C mklink /J (works without admin rights on Windows)
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction.to_string_lossy(),
                &real_target.to_string_lossy(),
            ])
            .output();
        if status.is_ok_and(|o| o.status.success()) && junction.exists() {
            let err = prepare_orphan(&junction, &[]).unwrap_err();
            assert!(
                err.contains("link") || err.contains("junção") || err.contains("redirecionamento"),
                "Unexpected error: {err}"
            );
            let _ = std::process::Command::new("cmd")
                .args(["/C", "rmdir", &junction.to_string_lossy()])
                .output();
        }
        // Also verify a junction NESTED inside a normal orphan directory is strictly rejected
        let status_nested = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &nested_junction.to_string_lossy(),
                &real_target.to_string_lossy(),
            ])
            .output();
        if status_nested.is_ok_and(|o| o.status.success()) && nested_junction.exists() {
            let err = prepare_orphan(&nested_parent, &[]).unwrap_err();
            assert!(
                err.contains("link") || err.contains("junção"),
                "Unexpected nested junction error: {err}"
            );
            let _ = std::process::Command::new("cmd")
                .args(["/C", "rmdir", &nested_junction.to_string_lossy()])
                .output();
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn prepare_file_rejects_windows_system_paths_and_nonexistent() {
        assert!(prepare_file(Path::new(r"C:\Windows\explorer.exe"), None, &[]).is_err());
        assert!(prepare_file(Path::new(r"C:\NonExistentRastroFile12345.tmp"), None, &[]).is_err());
        assert!(prepare_file(Path::new("relative.txt"), None, &[]).is_err());
    }

    fn scratch_dir(tag: &str) -> PathBuf {
        let unique = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = crate::audit::test_dir().join(format!("rastro-{tag}-{unique}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn fingerprint_follows_content_and_ignores_folder_dates() {
        let dir = scratch_dir("conteudo");
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("sub/a.txt"), b"conteudo").unwrap();
        let before = inspect_directory(&dir).unwrap().fingerprint;

        fs::write(dir.join("sub/temporario"), b"").unwrap();
        assert_ne!(inspect_directory(&dir).unwrap().fingerprint, before);
        fs::remove_file(dir.join("sub/temporario")).unwrap();
        assert_eq!(inspect_directory(&dir).unwrap().fingerprint, before);

        fs::write(dir.join("sub/a.txt"), b"outro texto").unwrap();
        assert_ne!(inspect_directory(&dir).unwrap().fingerprint, before);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn files_of_installed_programs_are_blocked() {
        let dir = scratch_dir("owner");
        let file = dir.join("config.ini");
        fs::write(&file, b"x").unwrap();
        let program = Program {
            name: "Fixture".into(),
            key: "fixture".into(),
            ..Default::default()
        };
        // Listed by the inventory of a program that is still installed.
        assert!(prepare_file(&file, Some(&program), std::slice::from_ref(&program)).is_err());
        assert!(prepare_file(&file, Some(&program), &[]).is_ok());
        // Lives inside the folder of any other installed program.
        let host = Program {
            name: "Host".into(),
            key: "host".into(),
            location: dir.to_string_lossy().into(),
            ..Default::default()
        };
        assert!(prepare_file(&file, None, std::slice::from_ref(&host)).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sink_refuses_deletions_that_would_bypass_the_recycle_bin() {
        let outcome = Rc::new(DeleteOutcome::default());
        let sink: IFileOperationProgressSink = RecycleOnly(outcome.clone()).into();
        unsafe {
            assert!(sink.PreDeleteItem(TSF_DELETE_RECYCLE_IF_POSSIBLE.0 as u32, None).is_ok());
            assert!(!outcome.refused.get());
            assert!(sink.PreDeleteItem(0, None).is_err());
        }
        assert!(outcome.refused.get());
        assert!(!outcome.recycled.get());
    }

    /// Uses the real Recycle Bin: `cargo test recycle_bin -- --ignored`.
    #[test]
    #[ignore]
    fn recycle_bin_receives_folder_and_network_share_is_refused() {
        let dir = scratch_dir("lixeira");
        let folder = dir.join("PastaÓrfã");
        fs::create_dir_all(folder.join("sub")).unwrap();
        fs::write(folder.join("sub/a.txt"), b"conteudo").unwrap();
        let plan = prepare_orphan(&folder, &[]).unwrap();
        assert_eq!(
            recycle_orphan(&plan, &[], false).unwrap(),
            DeleteDisposition::Recycled
        );
        assert!(!folder.exists());

        // Same disk through its network path: no Recycle Bin there, so nothing may be deleted
        // when permanent deletion is disabled.
        let keep = dir.join("manter.txt");
        fs::write(&keep, b"importante").unwrap();
        let text = keep.to_string_lossy();
        let share = PathBuf::from(format!(r"\\localhost\{}${}", &text[..1], &text[2..]));
        if share.is_file() {
            assert_eq!(delete_item(&share, false).unwrap_err(), NO_RECYCLE_BIN);
            assert!(keep.is_file());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn system_folders_are_protected_wherever_they_come_from() {
        let folders = [
            r"C:\Windows",
            r"C:\Windows\System32",
            r"D:\Windows\WinSxS",
            r"C:\Program Files",
            r"C:\Program Files\WindowsApps",
            r"C:\Program Files\WindowsApps\Example_1.0_x64__abc",
            r"D:\WindowsApps",
            r"D:\Program Files (x86)",
            r"D:\Users",
            r"D:\Users\ana",
            r"D:\SteamLibrary\steamapps\common",
            r"C:\$Recycle.Bin",
            r"D:\$RECYCLE.BIN\S-1-5-21",
            r"C:\System Volume Information",
            r"C:\Recovery",
            r"C:\ProgramData",
            r"C:\ProgramData\Package Cache",
            r"C:\ProgramData\Package Cache\{0000}",
            r"C:\ProgramData\Microsoft",
            r"C:\ProgramData\Microsoft\Windows",
            r"C:\Users\ana\AppData\Local\Packages",
            r"C:\Users\ana\AppData\Local\Microsoft",
            r"C:\Users\ana\AppData\Roaming\Microsoft\Windows",
            r"C:\Users\ana\AppData\Roaming\Microsoft\Credentials",
            r"C:\Users\ana\AppData\Roaming\Microsoft\Protect\S-1-5-21",
            r"c:\users\ana\appdata\local\MICROSOFT\Vault",
        ];
        for path in folders {
            assert!(protected_reason(path, true).is_some(), "{path}");
        }
        let files = [
            r"C:\Windows\explorer.exe",
            r"C:\pagefile.sys",
            r"C:\hiberfil.sys",
            r"C:\swapfile.sys",
            r"C:\Users\ana\NTUSER.DAT",
            r"C:\Users\ana\ntuser.dat.LOG1",
            r"C:\Users\ana\AppData\Local\Microsoft\Windows\UsrClass.dat",
            r"C:\Users\ana\AppData\Roaming\Microsoft\Credentials\ABCDEF",
            r"C:\ProgramData\Package Cache\{0000}\setup.msi",
            r"C:\Program Files\WindowsApps\Example_1.0_x64__abc\app.exe",
            r"C:\$Recycle.Bin\S-1-5-21\$R000.zip",
        ];
        for path in files {
            assert!(protected_reason(path, false).is_some(), "{path}");
        }
    }

    #[test]
    fn leftovers_and_personal_items_are_not_protected() {
        let folders = [
            r"D:\SteamLibrary\steamapps\common\Example Game",
            r"C:\Program Files\Example",
            r"C:\ProgramData\Example",
            r"C:\Users\ana\AppData\Local\Example",
            r"C:\Users\ana\AppData\Local\Packages\Example_abc",
            r"C:\Users\ana\Documents\Projeto",
            r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Example",
            r"C:\Users\ana\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Example",
            r"C:\ProgramData\Microsoft\Windows\WER\ReportArchive\AppCrash_example.exe",
            r"D:\Windows Backup",
        ];
        for path in folders {
            assert_eq!(protected_reason(path, true), None, "{path}");
        }
        let files = [
            r"C:\Users\ana\Downloads\video.mp4",
            r"D:\pagefile.sys.txt",
            r"D:\copia\pagefile.sys",
            r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Example.lnk",
        ];
        for path in files {
            assert_eq!(protected_reason(path, false), None, "{path}");
        }
    }

    #[test]
    fn restart_manager_identifies_process_locking_a_file() {
        use std::os::windows::fs::OpenOptionsExt;
        let base = audit::test_dir().join(format!(
            "rastro-rm-{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&base).unwrap();
        let locked = base.join("travado.dat");
        let _guard = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .share_mode(0)
            .open(&locked)
            .unwrap();
        let procs = find_locking_processes(&locked);
        let my_pid = std::process::id();
        assert!(
            procs.iter().any(|&(_, pid)| pid == my_pid),
            "expected current PID {my_pid} in Restart Manager output: {procs:?}"
        );
        let msg = format_locking_processes(&procs).unwrap();
        assert!(msg.contains(&format!("PID {my_pid}")));
        drop(_guard);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn shared_sdk_and_runtime_roots_are_protected() {
        for dir in [
            r"C:\Program Files (x86)\Windows Kits",
            r"C:\Program Files (x86)\Windows Kits\10",
            r"C:\Program Files\dotnet",
            r"C:\Program Files\dotnet\shared",
            r"C:\Program Files\Common Files\Microsoft Shared",
            r"C:\Program Files\WindowsApps\OpenAI.Codex_1.0",
            r"C:\ProgramData\Package Cache\{45e335f3-c807-43b8-9ed1-43666cfcf939}",
        ] {
            assert!(
                protected_reason(dir, true).is_some(),
                "expected shared/system dir to be protected: {dir}"
            );
        }
    }

    #[test]
    fn permanent_delete_bypasses_recycle_bin_directly_for_files_and_readonly_folders() {
        // Real permanent delete directly through `recycle_file` / `recycle_orphan` with `true`:
        // deletes permanently without touching the Recycle Bin, even on drives with Recycle Bin on.
        let dir = scratch_dir("perm-del");
        let file = dir.join("avulso.dat");
        fs::write(&file, b"dados temporarios").unwrap();
        let file_plan = prepare_file(&file, None, &[]).unwrap();
        assert_eq!(
            recycle_file(&file_plan, &[], true).unwrap(),
            DeleteDisposition::DeletedPermanently
        );
        assert!(!file.exists());

        let folder = dir.join("PastaComReadOnly");
        fs::create_dir_all(folder.join("sub")).unwrap();
        let ro = folder.join("sub/travado_ro.txt");
        fs::write(&ro, b"somente leitura").unwrap();
        let mut perms = fs::metadata(&ro).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&ro, perms).unwrap();
        let dir_plan = prepare_orphan(&folder, &[]).unwrap();
        assert_eq!(
            recycle_orphan(&dir_plan, &[], true).unwrap(),
            DeleteDisposition::DeletedPermanently
        );
        assert!(!folder.exists());

        // If admin share is accessible (a path with no Recycle Bin), prove permanent=false
        // blocks deletion and permanent=true deletes permanently.
        let share_target = dir.join("sem_lixeira.txt");
        fs::write(&share_target, b"teste").unwrap();
        let text = share_target.to_string_lossy().into_owned();
        let share = PathBuf::from(format!(r"\\localhost\{}${}", &text[..1], &text[2..]));
        if share.is_file() {
            assert_eq!(delete_item(&share, false).unwrap_err(), NO_RECYCLE_BIN);
            assert!(share_target.is_file());
            assert_eq!(
                delete_item(&share, true).unwrap(),
                DeleteDisposition::DeletedPermanently
            );
            assert!(!share_target.exists());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn protected_paths_block_system_msix_dotnet_kits_defender_unc_and_steam_client_size_target() {
        // C3: System MSIX packages under AppData\Local\Packages must be blocked for both dirs and files.
        assert!(
            protected_reason(
                r"C:\Users\alice\AppData\Local\Packages\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy",
                true
            )
            .is_some()
        );
        assert!(
            protected_reason(
                r"C:\Users\alice\AppData\Local\Packages\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\LocalState\data.db",
                false
            )
            .is_some()
        );
        // C3: Core OS/runtime subtrees under Program Files must be protected for both dirs and files.
        assert!(protected_reason(r"C:\Program Files\dotnet\dotnet.exe", false).is_some());
        assert!(protected_reason(r"C:\Program Files (x86)\Windows Kits\10\Include\a.h", false).is_some());
        assert!(protected_reason(r"C:\Program Files\Windows Defender\MsMpEng.exe", false).is_some());
        assert!(
            protected_reason(r"C:\Program Files\Common Files\Microsoft Shared\ink\tab.dll", false)
                .is_some()
        );
        // C3: UNC administrative share pointing to Windows must be caught by UNC normalization.
        assert!(protected_reason(r"\\localhost\c$\Windows\System32\cmd.exe", false).is_some());
        assert!(protected_reason(r"\\127.0.0.1\C$\Program Files\dotnet\host.dll", false).is_some());
        // The root of a whole share is a root, like `C:\`, whatever the caller says it is.
        for root in [
            r"\\server\share",
            r"\\server\share\",
            r"\\nas\Backups",
            r"\\server",
            r"\\?\UNC\server\share",
            r"//server/share",
        ] {
            assert!(protected_reason(root, true).is_some(), "{root}");
            assert!(protected_reason(root, false).is_some(), "{root}");
        }
        assert_eq!(protected_reason(r"\\server\share\Projeto antigo", true), None);

        // A permanent folder deletion that stopped partway says part of it may already be gone.
        for msg in ["O Windows interrompeu a exclusão permanente.", "Acesso negado"] {
            let noted = with_partial_folder_note(msg.to_owned());
            assert!(noted.starts_with(msg.trim_end_matches('.')), "{noted}");
            assert!(noted.contains("pode já ter sido excluída"), "{noted}");
            assert!(!noted.contains(".."), "{noted}");
        }

        // C3: Steam client `size_target` protects Steam\userdata and Steam\steam.exe while still
        // allowing uninstalled games inside steamapps\common|shadercache|downloading|workshop.
        let steam_app = Program {
            name: "Steam".into(),
            key: "Steam".into(),
            location: String::new(),
            size_target: r"C:\Program Files (x86)\Steam".into(),
            ..Default::default()
        };
        let apps = [steam_app];
        assert!(conflicts_with_installed_app(
            r"C:\Program Files (x86)\Steam\userdata\12345",
            true,
            &apps[0]
        ));
        assert!(conflicts_with_installed_app(
            r"C:\Program Files (x86)\Steam\steam.exe",
            false,
            &apps[0]
        ));
        assert!(!conflicts_with_installed_app(
            r"C:\Program Files (x86)\Steam\steamapps\common\UninstalledGame",
            true,
            &apps[0]
        ));
        assert!(!conflicts_with_installed_app(
            r"C:\Program Files (x86)\Steam\steamapps\workshop\content\12345",
            true,
            &apps[0]
        ));
    }
}
