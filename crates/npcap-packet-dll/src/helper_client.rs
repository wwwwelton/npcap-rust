//! Client-side `NpcapHelper.exe` named-pipe fallback for `PacketOpenAdapter`
//! when `CreateFileW` returns `ERROR_ACCESS_DENIED` (Admin-only mode).

use npcap_common::helper::{
    NpcapHelperRequest, NpcapHelperResponse, NPCAP_HELPER_DEVICE_NAME_MAX,
    NPCAP_HELPER_PROTOCOL_VERSION, NPCAP_HELPER_REQUEST_OP_HANDLE,
};

#[cfg(windows)]
use core::mem::size_of;
#[cfg(windows)]
use core::ptr;

#[cfg(windows)]
use crate::win32::{
    to_wide_nul, CloseHandle, CreateFileW, GetLastError, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL,
    GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, OPEN_EXISTING,
};

/// Build a validated `NpcapHelperRequest` for the given device path.
pub fn build_request(device_path: &str) -> Option<NpcapHelperRequest> {
    let encoded: Vec<u16> = device_path.encode_utf16().collect();
    if encoded.is_empty() || encoded.len() >= NPCAP_HELPER_DEVICE_NAME_MAX {
        return None;
    }
    let mut req = NpcapHelperRequest {
        version: NPCAP_HELPER_PROTOCOL_VERSION,
        operation: NPCAP_HELPER_REQUEST_OP_HANDLE,
        request_size: core::mem::size_of::<NpcapHelperRequest>() as u32,
        device_name: [0u16; NPCAP_HELPER_DEVICE_NAME_MAX],
    };
    req.device_name[..encoded.len()].copy_from_slice(&encoded);
    Some(req)
}

/// Request a duplicated device handle from a running `NpcapHelper` pipe server.
#[cfg(windows)]
pub fn request_handle_via_helper(pipe_suffix: &str, device_path: &str) -> Option<HANDLE> {
    let req = build_request(device_path)?;
    let pipe_path = format!(r"\\.\pipe\{}", pipe_suffix);
    let wpipe = to_wide_nul(&pipe_path);

    let h_pipe = unsafe {
        CreateFileW(
            wpipe.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            ptr::null_mut(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if h_pipe == INVALID_HANDLE_VALUE {
        return None;
    }

    let mut written: u32 = 0;
    let ok_w = unsafe {
        WriteFile(
            h_pipe,
            (&req as *const NpcapHelperRequest).cast(),
            size_of::<NpcapHelperRequest>() as u32,
            &mut written,
            ptr::null_mut(),
        ) != 0
    };
    if !ok_w || written as usize != size_of::<NpcapHelperRequest>() {
        unsafe { CloseHandle(h_pipe) };
        return None;
    }

    let mut resp = NpcapHelperResponse::default();
    let mut nread: u32 = 0;
    let ok_r = unsafe {
        ReadFile(
            h_pipe,
            (&mut resp as *mut NpcapHelperResponse).cast(),
            size_of::<NpcapHelperResponse>() as u32,
            &mut nread,
            ptr::null_mut(),
        ) != 0
    };
    let _ = unsafe { GetLastError() };
    unsafe { CloseHandle(h_pipe) };

    if ok_r
        && nread as usize == size_of::<NpcapHelperResponse>()
        && resp.version == NPCAP_HELPER_PROTOCOL_VERSION
        && resp.status == 0
        && resp.handle != 0
    {
        Some((resp.handle as usize) as HANDLE)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_helper_request() {
        let req = build_request(r"\\.\NPCAP_{1234}").unwrap();
        let name = String::from_utf16(req.device_name_utf16().unwrap()).unwrap();
        assert_eq!(name, r"\\.\NPCAP_{1234}");
        assert!(build_request("").is_none());
    }
}
