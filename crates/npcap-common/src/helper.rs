//! Wire protocol for `NpcapHelper.exe` named pipe IPC (`HelperProtocol.h`).

use core::mem::size_of;

pub const NPCAP_HELPER_PROTOCOL_VERSION: u32 = 1;
pub const NPCAP_HELPER_REQUEST_OP_HANDLE: u32 = 1;
pub const NPCAP_HELPER_DEVICE_NAME_MAX: usize = 260;

pub const PIPE_PREFIX: &str = r"\\.\pipe\";
pub const MAX_PIPE_NAME_LEN: usize = 256;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct NpcapHelperRequest {
    pub version: u32,
    pub operation: u32,
    pub request_size: u32,
    pub device_name: [u16; NPCAP_HELPER_DEVICE_NAME_MAX],
}

const _: () = assert!(size_of::<NpcapHelperRequest>() == 12 + 260 * 2);

impl Default for NpcapHelperRequest {
    fn default() -> Self {
        Self {
            version: NPCAP_HELPER_PROTOCOL_VERSION,
            operation: NPCAP_HELPER_REQUEST_OP_HANDLE,
            request_size: size_of::<Self>() as u32,
            device_name: [0u16; NPCAP_HELPER_DEVICE_NAME_MAX],
        }
    }
}

impl NpcapHelperRequest {
    /// Validate header fields and return the NUL-terminated UTF-16 slice without trailing zero.
    pub fn device_name_utf16(&self) -> Option<&[u16]> {
        if self.version != NPCAP_HELPER_PROTOCOL_VERSION
            || self.operation != NPCAP_HELPER_REQUEST_OP_HANDLE
            || (self.request_size as usize) != size_of::<Self>()
        {
            return None;
        }
        let end = self.device_name.iter().position(|&c| c == 0)?;
        Some(&self.device_name[..end])
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct NpcapHelperResponse {
    pub version: u32,
    pub response_size: u32,
    pub status: u32,
    pub handle: u64,
}

const _: () = assert!(size_of::<NpcapHelperResponse>() == 24);

impl NpcapHelperResponse {
    #[inline]
    pub const fn new(status: u32, handle: u64) -> Self {
        Self {
            version: NPCAP_HELPER_PROTOCOL_VERSION,
            response_size: size_of::<Self>() as u32,
            status,
            handle,
        }
    }
}

/// Validate that a caller-supplied pipe name suffix contains no path separators
/// and fits within `MAX_PIPE_NAME_LEN`.
pub fn is_valid_pipe_name_part(name: &str) -> bool {
    !name.is_empty()
        && name.len() < MAX_PIPE_NAME_LEN - PIPE_PREFIX.len()
        && !name.contains('\\')
        && !name.contains('/')
}
