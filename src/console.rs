//! The executable is a console program, so terminals and agents wait for it and read what it
//! prints. Its manifest asks Windows 11 24H2 and later not to open a console when it is started
//! from Explorer; older versions still open one, which `release_own_console` closes at once.

use std::os::windows::ffi::OsStrExt;
use windows::{
    Win32::{
        Foundation::CloseHandle,
        Storage::FileSystem::{FILE_TYPE_DISK, FILE_TYPE_PIPE, GetFileType},
        System::{
            Console::{
                FreeConsole, GetConsoleProcessList, GetStdHandle,
                STD_ERROR_HANDLE, STD_HANDLE, STD_OUTPUT_HANDLE,
            },
            Threading::{
                CREATE_BREAKAWAY_FROM_JOB, CREATE_NEW_PROCESS_GROUP, CreateProcessW,
                DETACHED_PROCESS, PROCESS_INFORMATION, STARTUPINFOW,
            },
        },
    },
    core::{PCWSTR, PWSTR},
};

/// Processes attached to this process's console: 0 without one, 1 when Windows opened it just
/// for this process, more when it belongs to the terminal that started it.
fn console_process_count() -> u32 {
    let mut ids = [0u32; 4];
    unsafe { GetConsoleProcessList(&mut ids) }
}

/// Leaves a console Windows opened just for this process (a double-click on Windows older than
/// 11 24H2): with no one else attached, its window closes. A console shared with a terminal is
/// left alone: it is the user's. Its window is never hidden: in Windows Terminal it may be a tab
/// in a window that also holds the user's other tabs.
pub fn release_own_console() {
    if console_process_count() == 1 {
        let _ = unsafe { FreeConsole() };
    }
}

fn redirected(id: STD_HANDLE) -> bool {
    unsafe { GetStdHandle(id) }.is_ok_and(|handle| {
        !handle.is_invalid() && matches!(unsafe { GetFileType(handle) }, FILE_TYPE_PIPE | FILE_TYPE_DISK)
    })
}

/// Whether a terminal or another program waits for this process to end: it shares the console,
/// or it reads the output.
pub fn someone_waits() -> bool {
    console_process_count() > 1 || redirected(STD_OUTPUT_HANDLE) || redirected(STD_ERROR_HANDLE)
}

/// Opens the window in a process of its own, so whoever started this one gets control back instead
/// of waiting for the window to close. The window inherits no handle: one end of a pipe that reads
/// this process's output would keep the reader waiting until the window closes. Leaves the job
/// object when allowed, because some terminals and agents end every process of a command.
pub fn relaunch_window(window_arg: &str) -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let exe_w: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let line = format!("\"{}\" {window_arg}", exe.display());
    let base = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP;
    [base | CREATE_BREAKAWAY_FROM_JOB, base].into_iter().any(|flags| {
        // `CreateProcessW` may write to the command line, so each attempt gets its own copy.
        let mut line_w: Vec<u16> = line.encode_utf16().chain(Some(0)).collect();
        let startup = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            ..Default::default()
        };
        let mut info = PROCESS_INFORMATION::default();
        let started = unsafe {
            CreateProcessW(
                PCWSTR(exe_w.as_ptr()),
                Some(PWSTR(line_w.as_mut_ptr())),
                None,
                None,
                false,
                flags,
                None,
                PCWSTR::null(),
                &startup,
                &mut info,
            )
        };
        if started.is_ok() {
            unsafe {
                let _ = CloseHandle(info.hThread);
                let _ = CloseHandle(info.hProcess);
            }
        }
        started.is_ok()
    })
}
