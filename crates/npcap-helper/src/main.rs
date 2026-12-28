//! `NpcapHelper.exe` ported from `packetWin7/Helper/NpcapHelper/NpcapHelper.cpp`.
//!
//! Serves `HelperProtocol.h` v1 requests over a local-only named pipe
//! (`PIPE_REJECT_REMOTE_CLIENTS`) to open `\Device\NPCAP\*` handles on behalf
//! of non-elevated `Packet.dll` callers and duplicate them into the client
//! process via `DuplicateHandle`.

use npcap_common::helper::is_valid_pipe_name_part;
#[cfg(windows)]
use npcap_common::helper::{NpcapHelperRequest, NpcapHelperResponse, PIPE_PREFIX};

#[cfg(windows)]
mod server {
    use super::*;
    use core::ffi::c_void;
    use core::mem::size_of;
    use core::ptr;

    type HANDLE = *mut c_void;
    type BOOL = i32;
    type DWORD = u32;

    const INVALID_HANDLE_VALUE: HANDLE = (-1isize) as HANDLE;
    const PIPE_ACCESS_DUPLEX: DWORD = 0x0000_0003;
    const FILE_FLAG_FIRST_PIPE_INSTANCE: DWORD = 0x0008_0000;
    const PIPE_TYPE_MESSAGE: DWORD = 0x0000_0004;
    const PIPE_READMODE_MESSAGE: DWORD = 0x0000_0002;
    const PIPE_WAIT: DWORD = 0x0000_0000;
    const PIPE_REJECT_REMOTE_CLIENTS: DWORD = 0x0000_0008;
    const PIPE_UNLIMITED_INSTANCES: DWORD = 255;

    const GENERIC_READ: DWORD = 0x8000_0000;
    const GENERIC_WRITE: DWORD = 0x4000_0000;
    const FILE_SHARE_READ: DWORD = 0x0000_0001;
    const FILE_SHARE_WRITE: DWORD = 0x0000_0002;
    const OPEN_EXISTING: DWORD = 3;
    const FILE_ATTRIBUTE_NORMAL: DWORD = 0x0000_0080;

    const PROCESS_DUP_HANDLE: DWORD = 0x0040;
    const DUPLICATE_SAME_ACCESS: DWORD = 0x0000_0002;

    const ERROR_PIPE_CONNECTED: DWORD = 535;
    const ERROR_BROKEN_PIPE: DWORD = 109;
    const ERROR_INVALID_PARAMETER: DWORD = 87;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateNamedPipeW(
            name: *const u16,
            open_mode: DWORD,
            pipe_mode: DWORD,
            max_instances: DWORD,
            out_buf_size: DWORD,
            in_buf_size: DWORD,
            default_timeout: DWORD,
            security_attrs: *mut c_void,
        ) -> HANDLE;
        fn ConnectNamedPipe(pipe: HANDLE, overlapped: *mut c_void) -> BOOL;
        fn DisconnectNamedPipe(pipe: HANDLE) -> BOOL;
        fn GetNamedPipeClientProcessId(pipe: HANDLE, client_pid: *mut DWORD) -> BOOL;
        fn OpenProcess(desired_access: DWORD, inherit_handle: BOOL, process_id: DWORD) -> HANDLE;
        fn GetCurrentProcess() -> HANDLE;
        fn DuplicateHandle(
            source_process: HANDLE,
            source_handle: HANDLE,
            target_process: HANDLE,
            target_handle: *mut HANDLE,
            desired_access: DWORD,
            inherit_handle: BOOL,
            options: DWORD,
        ) -> BOOL;
        fn ReadFile(
            file: HANDLE,
            buf: *mut c_void,
            to_read: DWORD,
            read: *mut DWORD,
            overlapped: *mut c_void,
        ) -> BOOL;
        fn WriteFile(
            file: HANDLE,
            buf: *const c_void,
            to_write: DWORD,
            written: *mut DWORD,
            overlapped: *mut c_void,
        ) -> BOOL;
        fn CreateFileW(
            name: *const u16,
            access: DWORD,
            share: DWORD,
            sa: *mut c_void,
            disp: DWORD,
            flags: DWORD,
            tmpl: HANDLE,
        ) -> HANDLE;
        fn CloseHandle(h: HANDLE) -> BOOL;
        fn GetLastError() -> DWORD;
    }

    /// Open a `\Device\NPCAP*` handle and duplicate it into `client_proc`.
    unsafe fn open_and_duplicate(dev_utf16: &[u16], client_proc: HANDLE) -> NpcapHelperResponse {
        let mut path: Vec<u16> = dev_utf16.to_vec();
        path.push(0);

        let dev_h = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null_mut(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        if dev_h == INVALID_HANDLE_VALUE {
            return NpcapHelperResponse::new(unsafe { GetLastError() }, 0);
        }

        let mut dup_h: HANDLE = ptr::null_mut();
        let ok = unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                dev_h,
                client_proc,
                &mut dup_h,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        };
        let err = if ok != 0 { 0 } else { unsafe { GetLastError() } };
        unsafe { CloseHandle(dev_h) };

        if err != 0 {
            NpcapHelperResponse::new(err, 0)
        } else {
            NpcapHelperResponse::new(0, dup_h as usize as u64)
        }
    }

    pub fn run_pipe_server(pipe_suffix: &str) -> Result<(), String> {
        let full = format!("{}{}", PIPE_PREFIX, pipe_suffix);
        let wname: Vec<u16> = full.encode_utf16().chain(core::iter::once(0)).collect();
        let h_pipe = unsafe {
            CreateNamedPipeW(
                wname.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                size_of::<NpcapHelperResponse>() as DWORD,
                size_of::<NpcapHelperRequest>() as DWORD,
                0,
                ptr::null_mut(),
            )
        };
        if h_pipe == INVALID_HANDLE_VALUE {
            return Err(format!("CreateNamedPipeW failed: {}", unsafe {
                GetLastError()
            }));
        }

        let connected = unsafe {
            ConnectNamedPipe(h_pipe, ptr::null_mut()) != 0
                || GetLastError() == ERROR_PIPE_CONNECTED
        };
        if connected {
            let mut client_pid: DWORD = 0;
            if unsafe { GetNamedPipeClientProcessId(h_pipe, &mut client_pid) } == 0 {
                unsafe {
                    DisconnectNamedPipe(h_pipe);
                    CloseHandle(h_pipe);
                }
                return Err("GetNamedPipeClientProcessId failed".to_string());
            }
            let client_proc = unsafe { OpenProcess(PROCESS_DUP_HANDLE, 0, client_pid) };
            if client_proc.is_null() {
                unsafe {
                    DisconnectNamedPipe(h_pipe);
                    CloseHandle(h_pipe);
                }
                return Err(format!("OpenProcess(PID {}) failed: {}", client_pid, unsafe {
                    GetLastError()
                }));
            }

            loop {
                let mut req = NpcapHelperRequest::default();
                let mut nread: DWORD = 0;
                let ok = unsafe {
                    ReadFile(
                        h_pipe,
                        (&mut req as *mut NpcapHelperRequest).cast(),
                        size_of::<NpcapHelperRequest>() as DWORD,
                        &mut nread,
                        ptr::null_mut(),
                    ) != 0
                };
                if !ok {
                    let err = unsafe { GetLastError() };
                    if err == ERROR_BROKEN_PIPE {
                        break;
                    }
                    break;
                }
                let resp = if nread as usize == size_of::<NpcapHelperRequest>() {
                    if let Some(dev_utf16) = req.device_name_utf16() {
                        unsafe { open_and_duplicate(dev_utf16, client_proc) }
                    } else {
                        NpcapHelperResponse::new(ERROR_INVALID_PARAMETER, 0)
                    }
                } else {
                    NpcapHelperResponse::new(ERROR_INVALID_PARAMETER, 0)
                };
                let mut nwritten: DWORD = 0;
                unsafe {
                    WriteFile(
                        h_pipe,
                        (&resp as *const NpcapHelperResponse).cast(),
                        size_of::<NpcapHelperResponse>() as DWORD,
                        &mut nwritten,
                        ptr::null_mut(),
                    );
                }
            }
            unsafe {
                CloseHandle(client_proc);
                DisconnectNamedPipe(h_pipe);
            }
        }
        unsafe { CloseHandle(h_pipe) };
        Ok(())
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 || args[1] == "-h" || args[1] == "--help" {
        println!("NpcapHelper (npcap-rust) - Privileged device handle helper");
        println!("Usage: NpcapHelper <pipe-name-suffix>");
        return;
    }
    let suffix = &args[1];
    if !is_valid_pipe_name_part(suffix) {
        eprintln!("Error: invalid pipe name suffix: {}", suffix);
        std::process::exit(1);
    }
    #[cfg(windows)]
    {
        if let Err(e) = server::run_pipe_server(suffix) {
            eprintln!("Error: {}", e);
            std::process::exit(1);
        }
    }
    #[cfg(not(windows))]
    {
        eprintln!(
            "NpcapHelper named-pipe server requires Windows 11 (validated pipe suffix: {})",
            suffix
        );
        std::process::exit(1);
    }
}
