use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs::File;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::AsRawHandle;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, DUPLICATE_SAME_ACCESS, HANDLE, INVALID_HANDLE_VALUE, MAX_PATH,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileType, GetFinalPathNameByHandleW, FILE_TYPE_DISK, VOLUME_NAME_DOS,
};
use windows_sys::Win32::System::Console::{
    GetConsoleMode, GetStdHandle, SetConsoleCtrlHandler, SetConsoleMode, SetConsoleOutputCP,
    SetConsoleTitleW, ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardSequenceNumber, OpenClipboard,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, Process32FirstW, Process32NextW,
    MODULEENTRY32W, PROCESSENTRY32W, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Memory::{GlobalLock, GlobalUnlock};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, TerminateProcess,
    PROCESS_DUP_HANDLE, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
};

const CF_UNICODETEXT: u32 = 13;
const SYSTEM_EXTENDED_HANDLE_INFORMATION: u32 = 64;
const STATUS_INFO_LENGTH_MISMATCH: i32 = -1073741820i32; // 0xC0000004
const MIB_TCP_STATE_ESTAB: u32 = 5;

#[link(name = "ntdll")]
extern "system" {
    fn NtQuerySystemInformation(
        system_information_class: u32,
        system_information: *mut core::ffi::c_void,
        system_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SystemHandleTableEntryInfoEx {
    object: *mut core::ffi::c_void,
    unique_process_id: usize,
    handle_value: usize,
    granted_access: u32,
    creator_back_trace_index: u16,
    object_type_index: u16,
    handle_attributes: u32,
    reserved: u32,
}

#[repr(C)]
struct SystemHandleInformationEx {
    number_of_handles: usize,
    reserved: usize,
    handles: [SystemHandleTableEntryInfoEx; 1],
}

#[derive(Debug, Clone)]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub exe_path: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct ModuleInfo {
    pub name: String,
    pub path: String,
}

#[derive(Debug, Clone)]
pub struct TcpConnectionInfo {
    pub pid: u32,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
}

static mut CTRL_RUNNING_PTR: *const AtomicBool = std::ptr::null();

unsafe extern "system" fn console_ctrl_handler(_ctrl_type: u32) -> i32 {
    if !CTRL_RUNNING_PTR.is_null() {
        (*CTRL_RUNNING_PTR).store(false, Ordering::SeqCst);
    }
    1
}

pub fn install_ctrl_c_handler(running: &'static AtomicBool) {
    unsafe {
        CTRL_RUNNING_PTR = running as *const AtomicBool;
        let _ = SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
    }
}

pub fn enable_console_ansi_and_utf8() {
    unsafe {
        let _ = SetConsoleOutputCP(65001);
        let handle = GetStdHandle(STD_OUTPUT_HANDLE);
        if handle != INVALID_HANDLE_VALUE && !handle.is_null() {
            let mut mode: u32 = 0;
            if GetConsoleMode(handle, &mut mode) != 0 {
                let _ = SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
            }
        }
    }
}

pub fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut TOKEN_ELEVATION as *mut core::ffi::c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        let _ = CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

pub fn set_console_title(title: &str) {
    let wide: Vec<u16> = OsString::from(title)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let _ = SetConsoleTitleW(wide.as_ptr());
    }
}

pub fn set_random_stealth_title(titles: &[&str]) {
    if titles.is_empty() {
        return;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as usize)
        .unwrap_or(0);
    let idx = (nanos ^ (std::process::id() as usize)) % titles.len();
    set_console_title(titles[idx]);
}

fn utf16_z_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    OsString::from_wide(&buf[..len])
        .to_string_lossy()
        .into_owned()
}

pub fn query_process_image_path(pid: u32) -> Option<PathBuf> {
    if pid <= 4 {
        return None;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size);
        let _ = CloseHandle(handle);
        if ok != 0 && size > 0 {
            let s = OsString::from_wide(&buf[..size as usize]);
            Some(PathBuf::from(s))
        } else {
            None
        }
    }
}

pub fn enumerate_processes(resolve_paths: bool) -> Vec<ProcessInfo> {
    let mut out = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return out;
        }
        let mut pe: PROCESSENTRY32W = std::mem::zeroed();
        pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        if Process32FirstW(snap, &mut pe) != 0 {
            loop {
                let name = utf16_z_to_string(&pe.szExeFile);
                let exe_path = if resolve_paths {
                    query_process_image_path(pe.th32ProcessID)
                } else {
                    None
                };
                out.push(ProcessInfo {
                    pid: pe.th32ProcessID,
                    parent_pid: pe.th32ParentProcessID,
                    name,
                    exe_path,
                });
                if Process32NextW(snap, &mut pe) == 0 {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    out
}

pub fn get_parent_pid(pid: u32) -> Option<u32> {
    enumerate_processes(false)
        .into_iter()
        .find(|p| p.pid == pid)
        .map(|p| p.parent_pid)
}

pub fn enumerate_modules(pid: u32) -> Vec<ModuleInfo> {
    let mut out = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return out;
        }
        let mut me: MODULEENTRY32W = std::mem::zeroed();
        me.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;

        if Module32FirstW(snap, &mut me) != 0 {
            loop {
                let name = utf16_z_to_string(&me.szModule);
                let path = utf16_z_to_string(&me.szExePath);
                if !name.is_empty() {
                    out.push(ModuleInfo { name, path });
                }
                if Module32NextW(snap, &mut me) == 0 {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    out
}

pub fn terminate_process(pid: u32) -> Result<(), u32> {
    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(windows_sys::Win32::Foundation::GetLastError());
        }
        let ok = TerminateProcess(handle, 1);
        let err = if ok == 0 {
            windows_sys::Win32::Foundation::GetLastError()
        } else {
            0
        };
        let _ = CloseHandle(handle);
        if ok != 0 {
            Ok(())
        } else {
            Err(err)
        }
    }
}

fn normalize_dos_path(raw: String) -> String {
    if let Some(stripped) = raw.strip_prefix("\\\\?\\UNC\\") {
        format!("\\\\{}", stripped)
    } else if let Some(stripped) = raw.strip_prefix("\\\\?\\") {
        stripped.to_string()
    } else {
        raw
    }
}

/// Enumerates open disk file handles for target PIDs using NtQuerySystemInformation(SystemExtendedHandleInformation).
/// Only PIDs present in `candidate_pids` are duplicated and inspected.
pub fn enumerate_open_files_for_pids(candidate_pids: &HashSet<u32>) -> HashMap<u32, Vec<String>> {
    let mut result: HashMap<u32, Vec<String>> = HashMap::new();
    if candidate_pids.is_empty() {
        return result;
    }

    // Open our own executable temporarily so we can identify the exact kernel ObjectTypeIndex for "File".
    let probe_file = std::env::current_exe().ok().and_then(|p| File::open(p).ok());
    let Some(probe_file) = probe_file else {
        return result;
    };
    let probe_handle = probe_file.as_raw_handle() as usize;
    let self_pid = std::process::id() as usize;

    let mut buf_size: usize = 512 * 1024;
    let mut buffer: Vec<u8> = vec![0u8; buf_size];

    let status = loop {
        let mut ret_len: u32 = 0;
        let st = unsafe {
            NtQuerySystemInformation(
                SYSTEM_EXTENDED_HANDLE_INFORMATION,
                buffer.as_mut_ptr() as *mut core::ffi::c_void,
                buffer.len() as u32,
                &mut ret_len,
            )
        };
        if st == STATUS_INFO_LENGTH_MISMATCH {
            buf_size = (ret_len as usize).max(buf_size * 2) + 65536;
            if buf_size > 64 * 1024 * 1024 {
                return result;
            }
            buffer.resize(buf_size, 0);
            continue;
        }
        break st;
    };

    if status < 0 || buffer.len() < std::mem::size_of::<SystemHandleInformationEx>() {
        return result;
    }

    let info_ptr = buffer.as_ptr() as *const SystemHandleInformationEx;
    let count = unsafe { (*info_ptr).number_of_handles };
    let header_size = std::mem::offset_of!(SystemHandleInformationEx, handles);
    let entry_size = std::mem::size_of::<SystemHandleTableEntryInfoEx>();
    let max_entries = (buffer.len().saturating_sub(header_size)) / entry_size;
    let safe_count = count.min(max_entries);

    let entries = unsafe { std::slice::from_raw_parts((*info_ptr).handles.as_ptr(), safe_count) };

    let Some(file_type_index) = entries
        .iter()
        .find(|e| e.unique_process_id == self_pid && e.handle_value == probe_handle)
        .map(|e| e.object_type_index)
    else {
        return result;
    };

    drop(probe_file);

    // Cache opened process handles with PROCESS_DUP_HANDLE during this snapshot pass.
    let mut proc_handles: HashMap<u32, HANDLE> = HashMap::new();
    let current_proc = unsafe { GetCurrentProcess() };
    let mut path_buf = vec![0u16; MAX_PATH as usize * 4];

    for entry in entries {
        if entry.object_type_index != file_type_index {
            continue;
        }
        let pid = entry.unique_process_id as u32;
        if pid <= 4 || pid as usize == self_pid || !candidate_pids.contains(&pid) {
            continue;
        }
        // Skip access masks commonly associated with synchronous named pipes that can block queries.
        if matches!(
            entry.granted_access,
            0x0012_019F | 0x001A_019F | 0x0012_0189 | 0x0016_019F | 0x0010_0000
        ) {
            continue;
        }

        let h_proc = match proc_handles.get(&pid) {
            Some(&h) => h,
            None => {
                let h = unsafe { OpenProcess(PROCESS_DUP_HANDLE, 0, pid) };
                proc_handles.insert(pid, h);
                h
            }
        };

        if h_proc.is_null() || h_proc == INVALID_HANDLE_VALUE {
            continue;
        }

        unsafe {
            let mut dup: HANDLE = std::ptr::null_mut();
            let dup_ok = DuplicateHandle(
                h_proc,
                entry.handle_value as HANDLE,
                current_proc,
                &mut dup,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            );
            if dup_ok == 0 || dup.is_null() || dup == INVALID_HANDLE_VALUE {
                continue;
            }

            if GetFileType(dup) == FILE_TYPE_DISK {
                let len = GetFinalPathNameByHandleW(
                    dup,
                    path_buf.as_mut_ptr(),
                    path_buf.len() as u32,
                    VOLUME_NAME_DOS,
                );
                if len > 0 && (len as usize) < path_buf.len() {
                    let s = OsString::from_wide(&path_buf[..len as usize])
                        .to_string_lossy()
                        .into_owned();
                    result.entry(pid).or_default().push(normalize_dos_path(s));
                }
            }
            let _ = CloseHandle(dup);
        }
    }

    for (_, h) in proc_handles {
        if !h.is_null() && h != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = CloseHandle(h);
            }
        }
    }

    result
}

pub fn get_established_tcp_connections() -> Vec<TcpConnectionInfo> {
    let mut conns = Vec::new();
    collect_tcp_v4(&mut conns);
    collect_tcp_v6(&mut conns);
    conns
}

fn collect_tcp_v4(out: &mut Vec<TcpConnectionInfo>) {
    unsafe {
        let mut size: u32 = 0;
        let _ = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if size == 0 {
            return;
        }
        let mut buf = vec![0u8; size as usize];
        let res = GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut core::ffi::c_void,
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if res != 0 {
            return;
        }
        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
        for row in rows {
            let row: &MIB_TCPROW_OWNER_PID = row;
            if row.dwState == MIB_TCP_STATE_ESTAB && row.dwRemotePort != 0 {
                let ip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
                let port = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);
                out.push(TcpConnectionInfo {
                    pid: row.dwOwningPid,
                    remote_ip: IpAddr::V4(ip),
                    remote_port: port,
                });
            }
        }
    }
}

fn collect_tcp_v6(out: &mut Vec<TcpConnectionInfo>) {
    unsafe {
        let mut size: u32 = 0;
        let _ = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if size == 0 {
            return;
        }
        let mut buf = vec![0u8; size as usize];
        let res = GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut core::ffi::c_void,
            &mut size,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if res != 0 {
            return;
        }
        let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
        for row in rows {
            let row: &MIB_TCP6ROW_OWNER_PID = row;
            if row.dwState == MIB_TCP_STATE_ESTAB && row.dwRemotePort != 0 {
                let ip = Ipv6Addr::from(row.ucRemoteAddr);
                let port = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);
                out.push(TcpConnectionInfo {
                    pid: row.dwOwningPid,
                    remote_ip: IpAddr::V6(ip),
                    remote_port: port,
                });
            }
        }
    }
}

pub fn clipboard_sequence_number() -> u32 {
    unsafe { GetClipboardSequenceNumber() }
}

pub fn read_clipboard_unicode_text() -> Option<String> {
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return None;
        }
        let mut text = None;
        let handle = GetClipboardData(CF_UNICODETEXT);
        if !handle.is_null() {
            let ptr = GlobalLock(handle) as *const u16;
            if !ptr.is_null() {
                let mut len = 0usize;
                while *ptr.add(len) != 0 && len < 1_048_576 {
                    len += 1;
                }
                let slice = std::slice::from_raw_parts(ptr, len);
                text = Some(OsString::from_wide(slice).to_string_lossy().into_owned());
                let _ = GlobalUnlock(handle);
            }
        }
        let _ = CloseClipboard();
        text
    }
}

pub fn clear_clipboard() -> bool {
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return false;
        }
        let ok = EmptyClipboard() != 0;
        let _ = CloseClipboard();
        ok
    }
}
