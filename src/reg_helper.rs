//! On-demand elevated helper for `HKLM` Registry cleaning and lossless restoration.
//!
//! Architecture (Windows 10 + Windows 11 classic UAC + Windows 11 Administrator Protection):
//! - Main Rastro UI stays strictly `asInvoker` (never requests UAC on startup).
//! - All backups (`.reg` + `.json`) and all `HKCU` mutations stay in the unelevated user process
//!   so user profile paths and `HKCU` always refer to the logged-in user (even under Windows 11
//!   Administrator Protection / Shadow Admin profile isolation).
//! - When `HKLM` mutation is requested, the UI creates a single-instance overlapped in-memory Named
//!   Pipe with a cryptographic 128-bit name, `PIPE_REJECT_REMOTE_CLIENTS`,
//!   `FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED`, and an explicit SDDL DACL granting
//!   access only to `SYSTEM`, `BUILTIN\Administrators`, and the current user's SID.
//! - The UI spawns `rastro.exe --reg-helper <pipe>` via `ShellExecuteExW("runas")` with
//!   `SEE_MASK_NOCLOSEPROCESS`, uses overlapped I/O + `WaitForMultipleObjects` watching the child
//!   process (zero connect/read deadlock), authenticates the connecting client's exact PID with
//!   `GetNamedPipeClientProcessId`, and transfers the plan + result purely in memory.
//! - Inside the elevated helper:
//!   - PE header enforces `/DEPENDENTLOADFLAG:0x800` (pre-`main()` System32-only static DLL load),
//!     plus `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`.
//!   - Connects to the pipe with `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS` (blocks token
//!     impersonation) and verifies `GetNamedPipeServerProcessId` image path == `current_exe()`.
//!   - Re-validates every `HKLM` clean AND restore target against strict subkey allowlists,
//!     `verify_no_registry_symlink` + recursive child symlink check (`REG_OPTION_OPEN_LINK`),
//!     live Registry re-read + fixed-drive missing-target check, and snapshots HKLM nodes with
//!     elevated privileges right before deletion.
//!   - Every HKLM snapshot is written by the helper itself, BEFORE the deletion, into
//!     `HKLM\SOFTWARE\Rastro\BackupsRegistro\<id>`, which standard users can read but never write.
//!     Restoring HKLM only ever reads that copy (by backup id); node data coming from the
//!     user-writable backup JSON is never written to HKLM.

use crate::audit;
use crate::registry::{
    RegistryTargetKind, SavedKeyNode, apply_restore_nodes, as_partial,
    is_allowed_hklm_clean_target, is_allowed_hklm_restore_node, reverify_hklm_live_target,
    snapshot_hklm_target_elevated,
};
use serde::{Deserialize, Serialize};
use std::{ffi::OsStr, os::windows::ffi::OsStrExt, sync::OnceLock};
use windows::{
    Win32::{
        Foundation::{
            CloseHandle, ERROR_CANCELLED, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, GetLastError,
            HANDLE, HLOCAL, HWND, INVALID_HANDLE_VALUE, LocalFree, WAIT_OBJECT_0,
        },
        Security::{
            GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
            TOKEN_USER, TokenUser,
        },
        Storage::FileSystem::{
            CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_FIRST_PIPE_INSTANCE,
            FILE_FLAG_OVERLAPPED, FILE_FLAGS_AND_ATTRIBUTES, FILE_GENERIC_READ,
            FILE_GENERIC_WRITE, FILE_SHARE_NONE, FlushFileBuffers, OPEN_EXISTING,
            PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
        },
        System::{
            IO::{GetOverlappedResult, OVERLAPPED},
            Threading::{
                CreateEventW, GetCurrentProcess, GetExitCodeProcess, GetProcessId, OpenProcess,
                OpenProcessToken, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
                QueryFullProcessImageNameW, WaitForMultipleObjects, WaitForSingleObject,
            },
        },
        UI::{
            Shell::{
                SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
            },
            WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId, SW_HIDE},
        },
    },
    core::{PCWSTR, PWSTR, w},
};
use winreg::{RegKey, RegValue, enums::*};

pub const HELPER_ARG_FLAG: &str = "--reg-helper";
const MAX_IPC_BYTES: usize = 16 * 1024 * 1024;
const PIPE_BUFFER_BYTES: u32 = 64 * 1024;
const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
const PIPE_WAIT: u32 = 0x0000_0000;
const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
const SECURITY_SQOS_PRESENT_U32: u32 = 0x0010_0000;
const SECURITY_ANONYMOUS_U32: u32 = 0x0000_0000;
const SDDL_REVISION_1: u32 = 1;
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
const REG_OPTION_OPEN_LINK: u32 = 0x0000_0008;
const REG_LINK_TYPE: u32 = 6;
const HKEY_LOCAL_MACHINE_RAW: isize = 0x8000_0002u32 as isize;
const HKEY_CURRENT_USER_RAW: isize = 0x8000_0001u32 as isize;
const ERROR_SUCCESS_U32: u32 = 0;
const ERROR_ACCESS_DENIED_U32: u32 = 5;
const ERROR_NO_MORE_ITEMS_U32: u32 = 259;
const MAX_SYMLINK_CHECK_DEPTH: usize = 16;
const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
const IPC_CONNECT_TIMEOUT_MS: u32 = 30_000;
const IPC_IO_TIMEOUT_MS: u32 = 60_000;
/// The answer is awaited for as long as the elevated process lives: deleting many keys can take
/// longer than any fixed timeout, and giving up early would leave the outcome unknown.
const IPC_WAIT_WHILE_HELPER_RUNS: u32 = u32::MAX;
/// Admin-only copy of every HKLM snapshot, written by the elevated helper.
pub(crate) const HKLM_BACKUP_STORE: &str = r"SOFTWARE\Rastro\BackupsRegistro";
const HKLM_STORE_ITEM_PREFIX: &str = "item-";

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateNamedPipeW(
        lpname: *const u16,
        dwopenmode: u32,
        dwpipemode: u32,
        nmaxinstances: u32,
        noutbuffersize: u32,
        ninbuffersize: u32,
        ndefaulttimeout: u32,
        lpsecurityattributes: *const SECURITY_ATTRIBUTES,
    ) -> HANDLE;
    fn ConnectNamedPipe(hnamedpipe: HANDLE, lpoverlapped: *mut OVERLAPPED) -> i32;
    fn DisconnectNamedPipe(hnamedpipe: HANDLE) -> i32;
    fn GetNamedPipeClientProcessId(pipe: HANDLE, clientprocessid: *mut u32) -> i32;
    fn GetNamedPipeServerProcessId(pipe: HANDLE, serverprocessid: *mut u32) -> i32;
    fn SetDefaultDllDirectories(directoryflags: u32) -> i32;
    fn CancelIoEx(hfile: HANDLE, lpoverlapped: *const OVERLAPPED) -> i32;
    fn ResetEvent(hevent: HANDLE) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn ConvertSidToStringSidW(sid: *const core::ffi::c_void, stringsid: *mut *mut u16) -> i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        stringsecuritydescriptor: *const u16,
        stringrevision: u32,
        securitydescriptor: *mut *mut core::ffi::c_void,
        securitydescriptorsize: *mut u32,
    ) -> i32;
    fn RegOpenKeyExW(
        hkey: isize,
        lpsubkey: *const u16,
        uloptions: u32,
        samdesired: u32,
        phkresult: *mut isize,
    ) -> u32;
    fn RegQueryValueExW(
        hkey: isize,
        lpvaluename: *const u16,
        lpreserved: *const u32,
        lptype: *mut u32,
        lpdata: *mut u8,
        lpcbdata: *mut u32,
    ) -> u32;
    fn RegEnumKeyExW(
        hkey: isize,
        dwindex: u32,
        lpname: *mut u16,
        lpcchname: *mut u32,
        lpreserved: *const u32,
        lpclass: *mut u16,
        lpcchclass: *mut u32,
        lpftlastwritetime: *mut core::ffi::c_void,
    ) -> u32;
    fn RegDeleteTreeW(hkey: isize, lpsubkey: *const u16) -> u32;
    fn RegCloseKey(hkey: isize) -> u32;
}

#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptGenRandom(
        halgorithm: *mut core::ffi::c_void,
        pbbuffer: *mut u8,
        cbbuffer: u32,
        dwflags: u32,
    ) -> i32;
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HklmCleanTarget {
    pub id: String,
    pub path: String,
    pub subkey: String,
    pub value_name: String,
    pub target_kind: RegistryTargetKind,
    pub missing_target: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum HelperRequest {
    /// `backup_id` names the admin-only snapshot entry the helper creates for this cleanup.
    CleanHklm {
        backup_id: String,
        items: Vec<HklmCleanTarget>,
    },
    /// Restores ONLY from the helper's own admin-only snapshot entry, never from client data.
    RestoreHklm { backup_id: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum HelperResponse {
    CleanResult {
        removed_ids: Vec<String>,
        removed_nodes: Vec<SavedKeyNode>,
        /// Snapshots of whole keys whose deletion failed midway: part of the tree may be gone.
        #[serde(default)]
        partial_nodes: Vec<SavedKeyNode>,
        failed: Vec<(String, String)>,
    },
    RestoreResult {
        keys_restored: usize,
        values_restored: usize,
        /// Keys and values left untouched because they exist now (newer data wins).
        #[serde(default)]
        skipped: usize,
    },
    Error(String),
}

#[derive(Clone, Debug)]
pub enum ElevateError {
    /// The user declined the UAC prompt: the helper never ran.
    Cancelled,
    /// Failed before any request reached the helper: nothing was changed.
    Failed(String),
    /// The request was sent but no answer came back (broken pipe, helper crash): the helper may
    /// have changed the Registry, so nothing about the outcome can be assumed.
    OutcomeUnknown(String),
}

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

fn to_wide_z(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Parses `--reg-helper <pipe_name>` early in `main()` before initializing any UI or GPU context.
pub fn parse_helper_arg() -> Option<String> {
    // `args_os`: `args` panics on an argument that is not valid Unicode, and this runs before the
    // panic hook exists, so the app would vanish without a word.
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        if arg == HELPER_ARG_FLAG {
            let pipe = args.next()?.into_string().ok()?;
            if pipe.starts_with(r"\\.\pipe\RastroRegHelper-") && pipe.len() <= 96 {
                return Some(pipe);
            }
            return None;
        }
    }
    None
}

fn random_hex_128() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        return Err(format!("Falha ao gerar identificador aleatório (0x{status:08x})."));
    }
    let mut hex = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

fn random_pipe_name() -> Result<String, String> {
    Ok(format!(r"\\.\pipe\RastroRegHelper-{}", random_hex_128()?))
}

/// New random identifier for the helper's admin-only snapshot of one cleanup.
pub fn new_hklm_backup_id() -> Result<String, String> {
    random_hex_128()
}

/// Exactly 32 lowercase hex digits, so the id can never smuggle a `\` into a Registry path.
pub fn is_valid_hklm_backup_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn hklm_store_entry_path(backup_id: &str) -> String {
    format!(r"{HKLM_BACKUP_STORE}\{backup_id}")
}

fn current_user_sid_string() -> Result<String, String> {
    let mut token = HANDLE::default();
    unsafe {
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)
            .map_err(|e| format!("Não foi possível consultar token do usuário: {e}"))?;
    }
    let _token_guard = OwnedHandle(token);

    let mut needed = 0u32;
    let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut needed) };
    if needed == 0 {
        return Err("Falha ao determinar o tamanho do SID do usuário.".to_owned());
    }
    let mut buf = vec![0u8; needed as usize];
    unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            needed,
            &mut needed,
        )
        .map_err(|e| format!("Não foi possível ler SID do usuário: {e}"))?;
    }
    let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    let mut sid_ptr: *mut u16 = std::ptr::null_mut();
    let ok = unsafe { ConvertSidToStringSidW(token_user.User.Sid.0, &mut sid_ptr) };
    if ok == 0 || sid_ptr.is_null() {
        return Err("Falha ao formatar SID do usuário.".to_owned());
    }
    let sid_str = unsafe {
        let mut len = 0usize;
        while *sid_ptr.add(len) != 0 {
            len += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(sid_ptr, len));
        let _ = LocalFree(Some(HLOCAL(sid_ptr.cast())));
        s
    };
    Ok(sid_str)
}

/// Builds an explicit SDDL string granting Named Pipe access strictly to:
/// - `SY` (`NT AUTHORITY\SYSTEM`)
/// - `BA` (`BUILTIN\Administrators` — covers BOTH classic UAC and Windows 11 Shadow Admin!)
/// - `<user_sid>` (the launching unelevated user)
fn build_pipe_sddl(user_sid: &str) -> String {
    format!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{user_sid})")
}

fn create_secure_pipe_server(pipe_name: &str) -> Result<OwnedHandle, String> {
    let user_sid = current_user_sid_string()?;
    let sddl = build_pipe_sddl(&user_sid);
    let sddl_w = to_wide_z(&sddl);
    let mut sd_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd_ptr,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd_ptr.is_null() {
        return Err("Falha ao criar descritor de segurança para o canal elevado.".to_owned());
    }

    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: PSECURITY_DESCRIPTOR(sd_ptr).0,
        bInheritHandle: false.into(),
    };

    let pipe_w = to_wide_z(pipe_name);
    let handle = unsafe {
        CreateNamedPipeW(
            pipe_w.as_ptr(),
            PIPE_ACCESS_DUPLEX.0 | FILE_FLAG_FIRST_PIPE_INSTANCE.0 | FILE_FLAG_OVERLAPPED.0,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            PIPE_BUFFER_BYTES,
            PIPE_BUFFER_BYTES,
            15_000,
            &sa,
        )
    };
    unsafe {
        let _ = LocalFree(Some(HLOCAL(sd_ptr)));
    }
    if handle == INVALID_HANDLE_VALUE || handle.is_invalid() {
        let err = unsafe { GetLastError().0 };
        return Err(format!("Falha ao abrir canal IPC seguro (erro {err})."));
    }
    Ok(OwnedHandle(handle))
}

fn create_manual_event() -> Result<OwnedHandle, String> {
    let ev = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
        .map_err(|e| format!("Falha ao criar evento de sincronização IPC: {e}"))?;
    Ok(OwnedHandle(ev))
}

fn wait_overlapped(
    pipe: HANDLE,
    ov: &mut OVERLAPPED,
    event: HANDLE,
    watch_proc: Option<HANDLE>,
    timeout_ms: u32,
    op_label: &str,
) -> Result<u32, String> {
    let wait_res = if let Some(proc_h) = watch_proc {
        let handles = [event, proc_h];
        unsafe { WaitForMultipleObjects(&handles, false, timeout_ms) }
    } else {
        unsafe { WaitForSingleObject(event, timeout_ms) }
    };

    if wait_res != WAIT_OBJECT_0 {
        // Cancel pending I/O and drain completion before `ov` leaves the stack!
        unsafe {
            let _ = CancelIoEx(pipe, ov);
            let mut dummy = 0u32;
            let _ = GetOverlappedResult(pipe, ov, &mut dummy, true);
        }
        return if watch_proc.is_some() && wait_res.0 == WAIT_OBJECT_0.0 + 1 {
            Err(format!(
                "O processo auxiliar elevado encerrou antes de concluir ({op_label})."
            ))
        } else {
            Err(format!("Tempo esgotado na comunicação segura ({op_label})."))
        };
    }

    let mut transferred = 0u32;
    unsafe { GetOverlappedResult(pipe, ov, &mut transferred, false) }
        .map_err(|e| format!("Falha na operação IPC ({op_label}): {e}"))?;
    Ok(transferred)
}

fn connect_pipe_overlapped(
    pipe: HANDLE,
    event: HANDLE,
    watch_proc: Option<HANDLE>,
    timeout_ms: u32,
) -> Result<(), String> {
    unsafe {
        let _ = ResetEvent(event);
    }
    let mut ov = OVERLAPPED {
        hEvent: event,
        ..Default::default()
    };
    let ok = unsafe { ConnectNamedPipe(pipe, &mut ov) };
    if ok != 0 {
        return Ok(());
    }
    let err = unsafe { GetLastError() };
    if err == ERROR_PIPE_CONNECTED {
        return Ok(());
    }
    if err == ERROR_IO_PENDING {
        let _ = wait_overlapped(pipe, &mut ov, event, watch_proc, timeout_ms, "conexão")?;
        return Ok(());
    }
    Err(format!(
        "O processo auxiliar elevado não se conectou ao canal seguro (erro {}).",
        err.0
    ))
}

fn write_all_overlapped(
    pipe: HANDLE,
    event: HANDLE,
    watch_proc: Option<HANDLE>,
    mut data: &[u8],
) -> Result<(), String> {
    while !data.is_empty() {
        let chunk_len = data.len().min(64 * 1024);
        unsafe {
            let _ = ResetEvent(event);
        }
        let mut ov = OVERLAPPED {
            hEvent: event,
            ..Default::default()
        };
        let mut written = 0u32;
        let res = unsafe { WriteFile(pipe, Some(&data[..chunk_len]), Some(&mut written), Some(&mut ov)) };
        let n = match res {
            Ok(()) => written,
            Err(_e) if unsafe { GetLastError() } == ERROR_IO_PENDING => {
                wait_overlapped(pipe, &mut ov, event, watch_proc, IPC_IO_TIMEOUT_MS, "escrita")?
            }
            Err(e) => return Err(format!("Falha ao escrever no canal elevado: {e}")),
        };
        if n == 0 {
            return Err("Canal elevado fechado inesperadamente durante escrita.".to_owned());
        }
        data = &data[n as usize..];
    }
    Ok(())
}

fn read_exact_overlapped(
    pipe: HANDLE,
    event: HANDLE,
    watch_proc: Option<HANDLE>,
    timeout_ms: u32,
    buf: &mut [u8],
) -> Result<(), String> {
    // Waiting without a deadline is only allowed while a live process handle can end the wait.
    let timeout_ms = if watch_proc.is_none() && timeout_ms == IPC_WAIT_WHILE_HELPER_RUNS {
        IPC_IO_TIMEOUT_MS
    } else {
        timeout_ms
    };
    let mut offset = 0usize;
    while offset < buf.len() {
        let chunk_len = (buf.len() - offset).min(64 * 1024);
        unsafe {
            let _ = ResetEvent(event);
        }
        let mut ov = OVERLAPPED {
            hEvent: event,
            ..Default::default()
        };
        let mut read = 0u32;
        let res = unsafe {
            ReadFile(
                pipe,
                Some(&mut buf[offset..offset + chunk_len]),
                Some(&mut read),
                Some(&mut ov),
            )
        };
        let n = match res {
            Ok(()) => read,
            Err(_e) if unsafe { GetLastError() } == ERROR_IO_PENDING => {
                wait_overlapped(pipe, &mut ov, event, watch_proc, timeout_ms, "leitura")?
            }
            Err(e) => return Err(format!("Falha ao ler resposta do canal elevado: {e}")),
        };
        if n == 0 {
            return Err("Canal elevado encerrou antes de concluir a resposta.".to_owned());
        }
        offset += n as usize;
    }
    Ok(())
}

fn send_framed_overlapped<T: Serialize>(
    pipe: HANDLE,
    event: HANDLE,
    watch_proc: Option<HANDLE>,
    msg: &T,
) -> Result<(), String> {
    let payload =
        serde_json::to_vec(msg).map_err(|e| format!("Falha ao serializar plano elevado: {e}"))?;
    if payload.len() > MAX_IPC_BYTES {
        return Err("Plano excede o limite máximo seguro de IPC.".to_owned());
    }
    let len_bytes = (payload.len() as u32).to_le_bytes();
    write_all_overlapped(pipe, event, watch_proc, &len_bytes)?;
    write_all_overlapped(pipe, event, watch_proc, &payload)?;
    unsafe {
        let _ = FlushFileBuffers(pipe);
    }
    Ok(())
}

fn recv_framed_overlapped<T: for<'de> Deserialize<'de>>(
    pipe: HANDLE,
    event: HANDLE,
    watch_proc: Option<HANDLE>,
    timeout_ms: u32,
) -> Result<T, String> {
    let mut len_buf = [0u8; 4];
    read_exact_overlapped(pipe, event, watch_proc, timeout_ms, &mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_IPC_BYTES {
        return Err(format!("Tamanho de mensagem IPC inválido ({len} bytes)."));
    }
    let mut payload = vec![0u8; len];
    read_exact_overlapped(pipe, event, watch_proc, timeout_ms, &mut payload)?;
    serde_json::from_slice(&payload).map_err(|e| format!("Resposta IPC inválida: {e}"))
}

fn process_image_path(pid: u32) -> Option<String> {
    let proc_h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let _guard = OwnedHandle(proc_h);
    let mut buf = vec![0u16; 1024];
    let mut size = buf.len() as u32;
    unsafe {
        QueryFullProcessImageNameW(proc_h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut size)
            .ok()?;
    }
    Some(String::from_utf16_lossy(&buf[..size as usize]))
}

fn verified_own_foreground_hwnd() -> HWND {
    let fg = unsafe { GetForegroundWindow() };
    if fg.0.is_null() {
        return HWND::default();
    }
    let mut pid = 0u32;
    unsafe {
        let _ = GetWindowThreadProcessId(fg, Some(&mut pid));
    }
    if pid == std::process::id() {
        fg
    } else {
        HWND::default()
    }
}

/// Executes a single privileged `HKLM` request by launching `rastro.exe --reg-helper <pipe>`
/// via `ShellExecuteExW("runas")` and authenticating the elevated child PID over an overlapped
/// in-memory Named Pipe.
pub fn execute_elevated_request(request: &HelperRequest) -> Result<HelperResponse, ElevateError> {
    let _com = audit::ComApartment::enter();
    let pipe_name = random_pipe_name().map_err(ElevateError::Failed)?;
    let pipe = create_secure_pipe_server(&pipe_name).map_err(ElevateError::Failed)?;
    let io_event = create_manual_event().map_err(ElevateError::Failed)?;

    let exe_path = std::env::current_exe().map_err(|e| {
        ElevateError::Failed(format!("Não foi possível localizar o executável do Rastro: {e}"))
    })?;
    let exe_w = to_wide_z(&exe_path.to_string_lossy());
    let params_w = to_wide_z(&format!("{HELPER_ARG_FLAG} \"{pipe_name}\""));
    let parent_hwnd = verified_own_foreground_hwnd();

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        hwnd: parent_hwnd,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(exe_w.as_ptr()),
        lpParameters: PCWSTR(params_w.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };

    if let Err(err) = unsafe { ShellExecuteExW(&mut sei) } {
        let code = unsafe { GetLastError() };
        if code == ERROR_CANCELLED || (err.code().0 as u32 & 0xFFFF) == ERROR_CANCELLED.0 {
            return Err(ElevateError::Cancelled);
        }
        return Err(ElevateError::Failed(format!(
            "Não foi possível solicitar elevação de Administrador: {err}"
        )));
    }

    let child_proc = OwnedHandle(sei.hProcess);
    if child_proc.0.is_invalid() || child_proc.0.0.is_null() {
        return Err(ElevateError::Failed(
            "Processo auxiliar elevado não retornou identificador válido.".to_owned(),
        ));
    }
    let expected_pid = unsafe { GetProcessId(child_proc.0) };
    if expected_pid == 0 {
        return Err(ElevateError::Failed(
            "Não foi possível obter o PID do processo auxiliar elevado.".to_owned(),
        ));
    }

    connect_pipe_overlapped(
        pipe.0,
        io_event.0,
        Some(child_proc.0),
        IPC_CONNECT_TIMEOUT_MS,
    )
    .map_err(ElevateError::Failed)?;

    // Authenticate the exact PID of the connected pipe client BEFORE sending any command!
    let mut actual_pid = 0u32;
    let pid_ok = unsafe { GetNamedPipeClientProcessId(pipe.0, &mut actual_pid) };
    if pid_ok == 0 || actual_pid != expected_pid {
        unsafe {
            let _ = DisconnectNamedPipe(pipe.0);
        }
        return Err(ElevateError::Failed(
            "Conexão rejeitada: processo conectado ao canal não corresponde ao auxiliar elevado."
                .to_owned(),
        ));
    }

    // From here on the helper may act on the request, so a failure no longer proves that nothing
    // changed. The answer is awaited for as long as the helper process is alive.
    let io_res = send_framed_overlapped(pipe.0, io_event.0, Some(child_proc.0), request)
        .and_then(|()| {
            recv_framed_overlapped::<HelperResponse>(
                pipe.0,
                io_event.0,
                Some(child_proc.0),
                IPC_WAIT_WHILE_HELPER_RUNS,
            )
        });

    unsafe {
        let _ = DisconnectNamedPipe(pipe.0);
    }
    let wait_res = unsafe { WaitForSingleObject(child_proc.0, 10_000) };

    let response = io_res.map_err(ElevateError::OutcomeUnknown)?;
    if wait_res == WAIT_OBJECT_0 {
        let mut exit_code = 0u32;
        let _ = unsafe { GetExitCodeProcess(child_proc.0, &mut exit_code) };
        if exit_code != 0
            && let HelperResponse::Error(msg) = response
        {
            // The helper answers with `Error` only before it touches the Registry (cleanup) or
            // says so in the message itself (restore).
            return Err(ElevateError::Failed(msg));
        }
    }
    Ok(response)
}

fn read_symlink_target_if_link(hkey: isize) -> Result<Option<String>, u32> {
    let sym_val_w = to_wide_z("SymbolicLinkValue");
    let mut val_type = 0u32;
    let mut cb_data = 0u32;
    let q = unsafe {
        RegQueryValueExW(
            hkey,
            sym_val_w.as_ptr(),
            std::ptr::null(),
            &mut val_type,
            std::ptr::null_mut(),
            &mut cb_data,
        )
    };
    if q != ERROR_SUCCESS_U32 || val_type != REG_LINK_TYPE {
        return Ok(None);
    }
    let mut buf = vec![0u8; cb_data.min(4096) as usize];
    let mut cb = buf.len() as u32;
    let q2 = unsafe {
        RegQueryValueExW(
            hkey,
            sym_val_w.as_ptr(),
            std::ptr::null(),
            &mut val_type,
            buf.as_mut_ptr(),
            &mut cb,
        )
    };
    if q2 != ERROR_SUCCESS_U32 {
        return Ok(Some(String::new()));
    }
    let segs = audit::decode_reg_utf16_segments(&buf[..cb as usize], false);
    Ok(Some(segs.into_iter().next().unwrap_or_default()))
}

fn is_builtin_current_control_set_symlink(prefix: &str, target: &str) -> bool {
    if !prefix.eq_ignore_ascii_case(r"SYSTEM\CurrentControlSet") {
        return false;
    }
    let lower = target.trim().to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix(r"\registry\machine\system\controlset") else {
        return false;
    };
    rest.len() == 3 && rest.bytes().all(|b| b.is_ascii_digit())
}

/// `HKCU\Software\Classes` is a link the profile service creates to the user's own classes hive,
/// `\REGISTRY\USER\<SID>_Classes`. Only that exact target, for the SID of this process, is
/// accepted; any other target is still treated as a planted link.
fn is_current_user_classes_link(prefix: &str, target: &str, user_sid: &str) -> bool {
    if user_sid.is_empty() || !prefix.eq_ignore_ascii_case(r"Software\Classes") {
        return false;
    }
    let expected = format!(r"\registry\user\{user_sid}_classes");
    target.trim().trim_end_matches('\0').eq_ignore_ascii_case(&expected)
}

fn cached_current_user_sid() -> &'static str {
    static SID: OnceLock<String> = OnceLock::new();
    SID.get_or_init(|| current_user_sid_string().unwrap_or_default())
}

/// Checks every prefix of `<hive>\<subkey>` using `REG_OPTION_OPEN_LINK` to ensure no unexpected
/// component along the path is a Registry symbolic link (`REG_LINK` / `SymbolicLinkValue`).
/// Allows ONLY the built-in Windows links `HKLM\SYSTEM\CurrentControlSet -> ControlSetNNN` and
/// `HKCU\Software\Classes -> <current user SID>_Classes`.
fn verify_no_registry_symlink_in_hive(root_hkey: isize, hive_name: &str, subkey: &str) -> Result<(), String> {
    let trimmed = subkey.trim().trim_matches('\\');
    if trimmed.is_empty() {
        return Err(format!("Subchave {hive_name} vazia recusada."));
    }
    let is_hklm = root_hkey == HKEY_LOCAL_MACHINE_RAW;
    let is_hkcu = root_hkey == HKEY_CURRENT_USER_RAW;
    let mut prefix = String::with_capacity(trimmed.len());
    for (idx, seg) in trimmed.split('\\').filter(|s| !s.is_empty()).enumerate() {
        if idx > 0 {
            prefix.push('\\');
        }
        prefix.push_str(seg);
        let sub_w = to_wide_z(&prefix);
        let mut hkey: isize = 0;
        let status = unsafe {
            RegOpenKeyExW(
                root_hkey,
                sub_w.as_ptr(),
                REG_OPTION_OPEN_LINK,
                KEY_QUERY_VALUE | KEY_WOW64_64KEY,
                &mut hkey,
            )
        };
        if status == ERROR_ACCESS_DENIED_U32 {
            return Err(format!(
                "Acesso negado ao verificar links simbólicos em {hive_name}\\{prefix}. Operação bloqueada."
            ));
        }
        if status == ERROR_SUCCESS_U32 && hkey != 0 {
            let link_target = read_symlink_target_if_link(hkey).unwrap_or(None);
            unsafe {
                let _ = RegCloseKey(hkey);
            }
            if let Some(target) = link_target {
                if is_hklm && is_builtin_current_control_set_symlink(&prefix, &target) {
                    continue;
                }
                if is_hkcu
                    && is_current_user_classes_link(&prefix, &target, cached_current_user_sid())
                {
                    continue;
                }
                return Err(format!(
                    "Link simbólico detectado em {hive_name}\\{prefix}. Operação bloqueada por segurança."
                ));
            }
        }
    }
    Ok(())
}

pub fn verify_no_registry_symlink(subkey: &str) -> Result<(), String> {
    verify_no_registry_symlink_in_hive(HKEY_LOCAL_MACHINE_RAW, "HKLM", subkey)
}

pub fn verify_no_hkcu_registry_symlink(subkey: &str) -> Result<(), String> {
    verify_no_registry_symlink_in_hive(HKEY_CURRENT_USER_RAW, "HKCU", subkey)
}

/// Recursively inspects child subkeys beneath a `WholeKey` deletion target using
/// `REG_OPTION_OPEN_LINK` so `RegDeleteTreeW` can never follow a hidden nested symlink.
pub fn verify_no_descendant_registry_symlink(
    is_hklm: bool,
    subkey: &str,
    depth: usize,
) -> Result<(), String> {
    if depth > MAX_SYMLINK_CHECK_DEPTH {
        return Err(format!(
            "Profundidade excessiva ao validar subchaves em {subkey}. Operação bloqueada."
        ));
    }
    let root_hkey = if is_hklm {
        HKEY_LOCAL_MACHINE_RAW
    } else {
        HKEY_CURRENT_USER_RAW
    };
    let hive_name = if is_hklm { "HKLM" } else { "HKCU" };
    let trimmed = subkey.trim().trim_matches('\\');
    let sub_w = to_wide_z(trimmed);
    let mut hkey: isize = 0;
    let status = unsafe {
        RegOpenKeyExW(
            root_hkey,
            sub_w.as_ptr(),
            REG_OPTION_OPEN_LINK,
            KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS | KEY_WOW64_64KEY,
            &mut hkey,
        )
    };
    if status == ERROR_ACCESS_DENIED_U32 {
        return Err(format!(
            "Acesso negado ao validar subchaves em {hive_name}\\{trimmed}."
        ));
    }
    if status != ERROR_SUCCESS_U32 || hkey == 0 {
        return Ok(());
    }
    let is_link = read_symlink_target_if_link(hkey).unwrap_or(None).is_some();
    if is_link {
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        return Err(format!(
            "Link simbólico detectado em subchave {hive_name}\\{trimmed}. Operação bloqueada."
        ));
    }
    let mut children = Vec::new();
    let mut idx = 0u32;
    let mut name_buf = [0u16; 512];
    loop {
        let mut name_len = name_buf.len() as u32;
        let res = unsafe {
            RegEnumKeyExW(
                hkey,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if res == ERROR_NO_MORE_ITEMS_U32 {
            break;
        }
        if res != ERROR_SUCCESS_U32 {
            unsafe {
                let _ = RegCloseKey(hkey);
            }
            return Err(format!(
                "Falha ao enumerar subchaves de {hive_name}\\{trimmed} (erro {res})."
            ));
        }
        children.push(String::from_utf16_lossy(&name_buf[..name_len as usize]));
        idx += 1;
    }
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    for child in children {
        verify_no_descendant_registry_symlink(is_hklm, &format!("{trimmed}\\{child}"), depth + 1)?;
    }
    Ok(())
}

/// Why a whole-key deletion failed: before anything was touched, or partway through the tree.
enum TreeDeleteError {
    NotStarted(String),
    Interrupted(String),
}

/// Deletes a `WholeKey` subkey in the 64-bit Registry view by opening its parent with
/// `KEY_WOW64_64KEY` and calling `RegDeleteTreeW` on the leaf name.
fn delete_subkey_tree_64(root_hkey: isize, subkey: &str) -> Result<(), TreeDeleteError> {
    let trimmed = subkey.trim().trim_matches('\\');
    let Some((parent, leaf)) = trimmed.rsplit_once('\\') else {
        return Err(TreeDeleteError::NotStarted(format!(
            "Subchave muito rasa recusada para exclusão: {trimmed}"
        )));
    };
    if parent.is_empty() || leaf.is_empty() {
        return Err(TreeDeleteError::NotStarted(format!(
            "Subchave inválida recusada para exclusão: {trimmed}"
        )));
    }
    let parent_w = to_wide_z(parent);
    let leaf_w = to_wide_z(leaf);
    let mut parent_h: isize = 0;
    const STANDARD_DELETE: u32 = 0x0001_0000;
    let open_res = unsafe {
        RegOpenKeyExW(
            root_hkey,
            parent_w.as_ptr(),
            0,
            STANDARD_DELETE | KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            &mut parent_h,
        )
    };
    if open_res != ERROR_SUCCESS_U32 || parent_h == 0 {
        return Err(TreeDeleteError::NotStarted(format!(
            "Não foi possível abrir a chave pai (erro {open_res})."
        )));
    }
    let del_res = unsafe { RegDeleteTreeW(parent_h, leaf_w.as_ptr()) };
    unsafe {
        let _ = RegCloseKey(parent_h);
    }
    if del_res != ERROR_SUCCESS_U32 {
        return Err(TreeDeleteError::Interrupted(format!(
            "Falha ao remover subchave (erro {del_res})."
        )));
    }
    Ok(())
}

/// Creates the admin-only snapshot entry for one cleanup. An id that already exists is refused,
/// so a request can never append to or overwrite an earlier snapshot.
fn create_hklm_store_entry(backup_id: &str) -> Result<RegKey, String> {
    if !is_valid_hklm_backup_id(backup_id) {
        return Err("Identificador de backup inválido recusado. Nada foi alterado.".to_owned());
    }
    verify_no_registry_symlink(HKLM_BACKUP_STORE)?;
    let path = hklm_store_entry_path(backup_id);
    let (key, disposition) = RegKey::predef(HKEY_LOCAL_MACHINE)
        .create_subkey_with_flags(&path, KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY)
        .map_err(|e| {
            format!("Não foi possível criar a cópia protegida do backup (nada foi alterado): {e}")
        })?;
    if disposition != REG_CREATED_NEW_KEY {
        return Err("Este identificador de backup já foi usado. Nada foi alterado.".to_owned());
    }
    key.set_value("CreatedAt", &audit::now()).map_err(|e| {
        format!("Não foi possível gravar a cópia protegida do backup (nada foi alterado): {e}")
    })?;
    Ok(key)
}

fn store_item_name(index: usize) -> String {
    format!("{HKLM_STORE_ITEM_PREFIX}{index:04}")
}

fn store_put_item(store: &RegKey, index: usize, nodes: &[SavedKeyNode]) -> Result<(), String> {
    let bytes = serde_json::to_vec(nodes)
        .map_err(|e| format!("Falha ao preparar a cópia protegida (nada foi removido): {e}"))?;
    store
        .set_raw_value(store_item_name(index), &RegValue { bytes, vtype: REG_BINARY })
        .map_err(|e| format!("Falha ao gravar a cópia protegida (nada foi removido): {e}"))
}

/// Reads every snapshot the helper stored for `backup_id`, in the order they were taken.
/// `Ok(None)`: there is no entry. Since every snapshot is stored before its deletion (and an
/// entry left empty is removed), that means the helper deleted nothing under this id.
fn load_hklm_store_entry(backup_id: &str) -> Result<Option<Vec<SavedKeyNode>>, String> {
    if !is_valid_hklm_backup_id(backup_id) {
        return Err("Identificador de backup inválido recusado.".to_owned());
    }
    let path = hklm_store_entry_path(backup_id);
    verify_no_registry_symlink(&path)?;
    let key = match RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(&path, KEY_READ | KEY_WOW64_64KEY)
    {
        Ok(key) => key,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("Falha ao abrir a cópia protegida do backup: {e}")),
    };
    let mut items: Vec<(String, Vec<SavedKeyNode>)> = Vec::new();
    for res in key.enum_values() {
        let (name, val) =
            res.map_err(|e| format!("Falha ao ler a cópia protegida do backup: {e}"))?;
        if !name.starts_with(HKLM_STORE_ITEM_PREFIX) {
            continue;
        }
        if val.vtype != REG_BINARY {
            return Err("Cópia protegida do backup em formato inesperado.".to_owned());
        }
        let nodes: Vec<SavedKeyNode> = serde_json::from_slice(&val.bytes)
            .map_err(|e| format!("Cópia protegida do backup ilegível: {e}"))?;
        items.push((name, nodes));
    }
    items.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(Some(items.into_iter().flat_map(|(_, nodes)| nodes).collect()))
}

/// Entrypoint when invoked as `rastro.exe --reg-helper <pipe_name>` with Administrator privileges.
/// Touches `HKLM` only (the cleanup targets and its own snapshot store); never writes to user
/// profile folders or `HKCU`.
pub fn run_elevated_helper(pipe_name: &str) -> i32 {
    // Harden dynamic DLL search order immediately on elevated startup (static imports already
    // hardened pre-main via `/DEPENDENTLOADFLAG:0x800` in `build.rs`).
    unsafe {
        let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }

    let pipe_w = to_wide_z(pipe_name);
    let handle = unsafe {
        CreateFileW(
            PCWSTR(pipe_w.as_ptr()),
            (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
            FILE_SHARE_NONE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(
                FILE_ATTRIBUTE_NORMAL.0
                    | FILE_FLAG_OVERLAPPED.0
                    | SECURITY_SQOS_PRESENT_U32
                    | SECURITY_ANONYMOUS_U32,
            ),
            None,
        )
    };
    let Ok(raw_handle) = handle else {
        return 2;
    };
    let pipe = OwnedHandle(raw_handle);

    // Authenticate pipe server executable identity BEFORE reading any privileged command!
    let mut server_pid = 0u32;
    let srv_ok = unsafe { GetNamedPipeServerProcessId(pipe.0, &mut server_pid) };
    let own_exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.canonicalize().ok())
        .map(|p| audit::clean_path_str(&p.to_string_lossy()).to_lowercase());
    let server_exe = (srv_ok != 0 && server_pid != 0)
        .then(|| process_image_path(server_pid))
        .flatten()
        .and_then(|p| std::path::Path::new(&p).canonicalize().ok())
        .map(|p| audit::clean_path_str(&p.to_string_lossy()).to_lowercase());
    if own_exe.is_none() || own_exe != server_exe {
        return 5;
    }

    let Ok(io_event) = create_manual_event() else {
        return 6;
    };

    let req: HelperRequest =
        match recv_framed_overlapped(pipe.0, io_event.0, None, IPC_IO_TIMEOUT_MS) {
            Ok(r) => r,
            Err(err) => {
                let _ =
                    send_framed_overlapped(pipe.0, io_event.0, None, &HelperResponse::Error(err));
                return 3;
            }
        };

    let response = match req {
        HelperRequest::CleanHklm { backup_id, items } => execute_clean_hklm(&backup_id, &items),
        HelperRequest::RestoreHklm { backup_id } => execute_restore_hklm(&backup_id),
    };

    let ok = !matches!(response, HelperResponse::Error(_));
    let _ = send_framed_overlapped(pipe.0, io_event.0, None, &response);
    if ok { 0 } else { 4 }
}

fn execute_clean_hklm(backup_id: &str, items: &[HklmCleanTarget]) -> HelperResponse {
    if items.is_empty() {
        return HelperResponse::Error("Nenhum item HKLM enviado ao auxiliar.".to_owned());
    }
    // Nothing is deleted unless its snapshot can first be kept where standard users cannot write.
    // Every `Error` answer below this point is returned before the Registry is touched.
    let store = match create_hklm_store_entry(backup_id) {
        Ok(key) => key,
        Err(reason) => return HelperResponse::Error(reason),
    };
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut removed_ids = Vec::with_capacity(items.len());
    let mut removed_nodes = Vec::new();
    let mut partial_nodes = Vec::new();
    let mut failed = Vec::new();
    let mut stored_items = 0usize;

    for (index, item) in items.iter().enumerate() {
        let trimmed = item.subkey.trim().trim_matches('\\');
        if let RegistryTargetKind::SingleValue(val_name) = &item.target_kind
            && val_name != &item.value_name
        {
            failed.push((
                item.path.clone(),
                "Inconsistência no nome do valor HKLM recusada.".to_owned(),
            ));
            continue;
        }
        // 1. Strict allowlist & exclusion validation inside the elevated process.
        if let Err(reason) = is_allowed_hklm_clean_target(
            trimmed,
            &item.value_name,
            &item.target_kind,
            &item.missing_target,
        ) {
            failed.push((item.path.clone(), reason));
            continue;
        }
        // 2. Defend against registry symbolic links along the path AND beneath WholeKey targets.
        if let Err(reason) = verify_no_registry_symlink(trimmed) {
            failed.push((item.path.clone(), reason));
            continue;
        }
        if matches!(item.target_kind, RegistryTargetKind::WholeKey)
            && let Err(reason) = verify_no_descendant_registry_symlink(true, trimmed, 0)
        {
            failed.push((item.path.clone(), reason));
            continue;
        }
        // 3. Re-read live Registry value(s) AND re-verify on disk that the target is still dead.
        if let Err(reason) = reverify_hklm_live_target(trimmed, &item.target_kind, &item.missing_target) {
            failed.push((item.path.clone(), reason));
            continue;
        }
        // 4. Take a full elevated snapshot BEFORE mutating (covers protected subkeys like Services\*\Security).
        let snap_nodes = match snapshot_hklm_target_elevated(trimmed, &item.target_kind) {
            Ok(nodes) => nodes,
            Err(reason) => {
                failed.push((item.path.clone(), reason));
                continue;
            }
        };
        // 5. Write-ahead: the snapshot reaches the admin-only copy BEFORE the deletion and stays
        // marked partial until the deletion is confirmed, so even a crash mid-delete restores.
        let pending = as_partial(&snap_nodes);
        if let Err(reason) = store_put_item(&store, index, &pending) {
            failed.push((item.path.clone(), reason));
            continue;
        }
        stored_items += 1;

        let res = match &item.target_kind {
            RegistryTargetKind::WholeKey => delete_subkey_tree_64(HKEY_LOCAL_MACHINE_RAW, trimmed),
            RegistryTargetKind::SingleValue(val_name) => hklm
                .open_subkey_with_flags(trimmed, KEY_SET_VALUE | KEY_WOW64_64KEY)
                .and_then(|k| k.delete_value(val_name))
                .map_err(|e| TreeDeleteError::NotStarted(e.to_string())),
        };
        match res {
            Ok(()) => {
                // Best effort: if this rewrite fails the copy simply stays marked partial.
                let _ = store_put_item(&store, index, &snap_nodes);
                removed_ids.push(item.id.clone());
                removed_nodes.extend(snap_nodes);
            }
            Err(TreeDeleteError::Interrupted(err)) => {
                partial_nodes.extend(pending);
                failed.push((
                    item.path.clone(),
                    format!(
                        "{err} Parte da chave pode já ter sido removida; a cópia completa ficou no backup."
                    ),
                ));
            }
            Err(TreeDeleteError::NotStarted(err)) => {
                if store.delete_value(store_item_name(index)).is_ok() {
                    stored_items -= 1;
                }
                failed.push((item.path.clone(), err));
            }
        }
    }

    if stored_items == 0 {
        drop(store);
        let _ = hklm
            .delete_subkey_with_flags(hklm_store_entry_path(backup_id), KEY_WOW64_64KEY);
    }

    HelperResponse::CleanResult {
        removed_ids,
        removed_nodes,
        partial_nodes,
        failed,
    }
}

/// Restores HKLM from the helper's own admin-only copy, never from data sent by the client.
/// Keys and values that exist now are left alone (see `apply_restore_nodes`).
fn execute_restore_hklm(backup_id: &str) -> HelperResponse {
    let nodes = match load_hklm_store_entry(backup_id) {
        // Nothing was deleted under this id (e.g. the cleanup request never reached the helper),
        // so the system part has nothing to bring back.
        Ok(None) => {
            return HelperResponse::RestoreResult {
                keys_restored: 0,
                values_restored: 0,
                skipped: 0,
            };
        }
        Ok(Some(nodes)) => nodes,
        Err(reason) => return HelperResponse::Error(reason),
    };
    // Defense in depth: the copy is admin-only, but every node still has to pass the same rules
    // before anything is written.
    for node in &nodes {
        if !node.hive.eq_ignore_ascii_case("HKLM") {
            return HelperResponse::Error(format!(
                "Auxiliar elevado recusa hive fora de HKLM ({}).",
                node.hive
            ));
        }
        if let Err(reason) = is_allowed_hklm_restore_node(node) {
            return HelperResponse::Error(reason);
        }
        if let Err(reason) = verify_no_registry_symlink(node.subkey.trim().trim_matches('\\')) {
            return HelperResponse::Error(reason);
        }
    }

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    match apply_restore_nodes(&hklm, "HKLM", &nodes, KEY_WOW64_64KEY) {
        Ok(counts) => HelperResponse::RestoreResult {
            keys_restored: counts.keys_restored,
            values_restored: counts.values_restored,
            skipped: counts.skipped,
        },
        Err(reason) => HelperResponse::Error(format!(
            "{reason} Parte das chaves do sistema pode já ter sido restaurada."
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_pipe_and_sddl_include_system_admins_and_current_user() {
        let p1 = random_pipe_name().unwrap();
        let p2 = random_pipe_name().unwrap();
        assert!(p1.starts_with(r"\\.\pipe\RastroRegHelper-"));
        assert_eq!(p1.len(), r"\\.\pipe\RastroRegHelper-".len() + 32);
        assert_ne!(p1, p2);

        let sid = current_user_sid_string().unwrap();
        assert!(sid.starts_with("S-1-5-"), "unexpected user SID: {sid}");
        let sddl = build_pipe_sddl(&sid);
        assert!(sddl.contains("(A;;GA;;;SY)"));
        assert!(sddl.contains("(A;;GA;;;BA)"));
        assert!(sddl.contains(&format!("(A;;GA;;;{sid})")));
        assert!(!sddl.contains("WD"), "SDDL must never grant access to Everyone (WD)");
    }

    #[test]
    fn verify_no_registry_symlink_handles_builtin_ccs_and_blocks_wow64_classes_symlink() {
        assert!(verify_no_registry_symlink("").is_err());
        assert!(
            verify_no_registry_symlink(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")
                .is_ok()
        );
        // Built-in Windows kernel symlink SYSTEM\CurrentControlSet -> ControlSet001 MUST succeed
        // so Firewall rules & Services work cleanly!
        assert!(
            verify_no_registry_symlink(
                r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
            )
            .is_ok()
        );
        // Canonical non-symlink 32-bit CLSID path MUST succeed.
        assert!(verify_no_registry_symlink(r"SOFTWARE\Classes\WOW6432Node\CLSID").is_ok());
        // Symlinked WOW6432Node\Classes path MUST be rejected (we scan canonical path instead).
        assert!(verify_no_registry_symlink(r"SOFTWARE\WOW6432Node\Classes\CLSID").is_err());
    }

    #[test]
    fn in_memory_secure_named_pipe_roundtrips_framed_request_and_response() {
        let pipe_name = random_pipe_name().unwrap();
        let server = create_secure_pipe_server(&pipe_name).unwrap();
        let srv_event = create_manual_event().unwrap();

        let client_name = pipe_name.clone();
        let client_thread = std::thread::spawn(move || {
            let pipe_w = to_wide_z(&client_name);
            let h = unsafe {
                CreateFileW(
                    PCWSTR(pipe_w.as_ptr()),
                    (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAGS_AND_ATTRIBUTES(
                        FILE_ATTRIBUTE_NORMAL.0
                            | FILE_FLAG_OVERLAPPED.0
                            | SECURITY_SQOS_PRESENT_U32
                            | SECURITY_ANONYMOUS_U32,
                    ),
                    None,
                )
            }
            .expect("client connect failed");
            let client = OwnedHandle(h);
            let cli_event = create_manual_event().unwrap();
            let req: HelperRequest =
                recv_framed_overlapped(client.0, cli_event.0, None, IPC_IO_TIMEOUT_MS).unwrap();
            let count = match req {
                HelperRequest::CleanHklm { items, .. } => items.len(),
                HelperRequest::RestoreHklm { .. } => 0,
            };
            send_framed_overlapped(
                client.0,
                cli_event.0,
                None,
                &HelperResponse::RestoreResult {
                    keys_restored: count,
                    values_restored: count * 2,
                    skipped: 3,
                },
            )
            .unwrap();
        });

        connect_pipe_overlapped(server.0, srv_event.0, None, 5_000).unwrap();

        let mut client_pid = 0u32;
        assert_ne!(unsafe { GetNamedPipeClientProcessId(server.0, &mut client_pid) }, 0);
        assert_eq!(client_pid, std::process::id());

        let sample = HelperRequest::CleanHklm {
            backup_id: new_hklm_backup_id().unwrap(),
            items: vec![HklmCleanTarget {
                id: "fixture".into(),
                path: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Fixture".into(),
                subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Fixture".into(),
                value_name: String::new(),
                target_kind: RegistryTargetKind::WholeKey,
                missing_target: r"C:\Missing\fixture.exe".into(),
            }],
        };
        send_framed_overlapped(server.0, srv_event.0, None, &sample).unwrap();
        let resp: HelperResponse =
            recv_framed_overlapped(server.0, srv_event.0, None, IPC_IO_TIMEOUT_MS).unwrap();
        unsafe {
            let _ = DisconnectNamedPipe(server.0);
        }
        client_thread.join().unwrap();

        match resp {
            HelperResponse::RestoreResult {
                keys_restored,
                values_restored,
                skipped,
            } => {
                assert_eq!(keys_restored, 1);
                assert_eq!(values_restored, 2);
                assert_eq!(skipped, 3);
            }
            other => panic!("unexpected IPC response: {other:?}"),
        }
    }

    #[test]
    fn hklm_restore_request_carries_only_a_validated_backup_id() {
        // The restore request has no room for Registry data from the user-writable backup JSON:
        // the helper reads its own admin-only copy.
        let id = new_hklm_backup_id().unwrap();
        assert!(is_valid_hklm_backup_id(&id));
        assert_ne!(id, new_hklm_backup_id().unwrap());
        let json = serde_json::to_string(&HelperRequest::RestoreHklm {
            backup_id: id.clone(),
        })
        .unwrap();
        assert!(!json.contains("nodes"), "{json}");
        assert_eq!(
            hklm_store_entry_path(&id),
            format!(r"SOFTWARE\Rastro\BackupsRegistro\{id}")
        );

        // Anything that could escape the store key, or name a different one, is refused.
        for bad in [
            "",
            "0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcdef0",
            "0123456789ABCDEF0123456789ABCDEF",
            r"..\..\Microsoft\Windows\Run\0000",
            r"0123456789abcdef\123456789abcdef",
            "0123456789abcdef 123456789abcdef",
        ] {
            assert!(!is_valid_hklm_backup_id(bad), "{bad:?} must be refused");
        }
        assert!(create_hklm_store_entry(r"..\Evil").is_err());
        assert!(load_hklm_store_entry(r"..\Evil").is_err());

        // Responses from before `partial_nodes` / `skipped` existed still parse.
        let old: HelperResponse = serde_json::from_str(
            r#"{"CleanResult":{"removed_ids":[],"removed_nodes":[],"failed":[]}}"#,
        )
        .unwrap();
        assert!(matches!(
            old,
            HelperResponse::CleanResult { ref partial_nodes, .. } if partial_nodes.is_empty()
        ));
    }

    #[test]
    fn hkcu_classes_link_is_accepted_only_for_the_current_user_hive() {
        let sid = "S-1-5-21-1000-2000-3000-1001";
        let target = format!(r"\REGISTRY\USER\{sid}_Classes");
        assert!(is_current_user_classes_link(r"Software\Classes", &target, sid));
        assert!(is_current_user_classes_link(r"SOFTWARE\CLASSES", &target.to_lowercase(), sid));
        // Another user's hive, the user's main hive, a different key or an unknown SID: refused.
        assert!(!is_current_user_classes_link(
            r"Software\Classes",
            r"\REGISTRY\USER\S-1-5-21-9-9-9-500_Classes",
            sid
        ));
        assert!(!is_current_user_classes_link(
            r"Software\Classes",
            &format!(r"\REGISTRY\USER\{sid}"),
            sid
        ));
        assert!(!is_current_user_classes_link(r"Software\Classes\CLSID", &target, sid));
        assert!(!is_current_user_classes_link(r"Software\Classes", &target, ""));
        assert!(!is_current_user_classes_link(
            r"Software\Classes",
            r"\REGISTRY\MACHINE\SOFTWARE\Classes",
            sid
        ));

        // Read-only check on the real HKCU: `Software\Classes` is that very link, and it is the
        // exempted one.
        let sub_w = to_wide_z(r"Software\Classes");
        let mut hkey: isize = 0;
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER_RAW,
                sub_w.as_ptr(),
                REG_OPTION_OPEN_LINK,
                KEY_QUERY_VALUE,
                &mut hkey,
            )
        };
        if status == ERROR_SUCCESS_U32 {
            let link = read_symlink_target_if_link(hkey).unwrap_or(None);
            unsafe {
                let _ = RegCloseKey(hkey);
            }
            if let Some(real_target) = link {
                assert!(
                    is_current_user_classes_link(
                        r"Software\Classes",
                        &real_target,
                        cached_current_user_sid()
                    ),
                    "{real_target}"
                );
            }
        }
        // ...so the MuiCache / CLSID / context-menu items that the scan marks as cleanable are
        // no longer refused as "Link simbólico detectado".
        assert!(verify_no_hkcu_registry_symlink(r"Software\Classes\CLSID").is_ok());
        assert!(
            verify_no_hkcu_registry_symlink(
                r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache"
            )
            .is_ok()
        );
        assert!(verify_no_hkcu_registry_symlink(r"Software\Microsoft\Windows\CurrentVersion\Run").is_ok());
    }
}
