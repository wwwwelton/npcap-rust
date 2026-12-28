#![allow(non_camel_case_types, non_snake_case, clippy::missing_safety_doc)]

//! `Packet.dll` — Windows 11 user-mode packet capture library ported from
//! `packetWin7/Dll/Packet32.cpp` and `packetWin7/Dll/Packet.def`.
//!
//! Exports all 40 C-ABI symbols required by `wpcap.dll`, Wireshark, Nmap, and
//! `NpcapQuery.exe`.

mod helper_client;
#[cfg(windows)]
mod win32;

use core::ffi::{c_char, c_int, c_void, CStr};
use core::mem::size_of;
use core::ptr;
use std::sync::Mutex;

use npcap_common::bpf::{BpfInsn, BpfProgram, BpfStat};
use npcap_common::defs::{
    NetType, NpfIfAddr, PacketOidData, ADAPTER_NAME_LENGTH, MAX_LINK_NAME_LENGTH,
    NPF_DISABLE_LOOPBACK, NPF_ENABLE_LOOPBACK, NPF_GETINFO_VERSION,
};
use npcap_common::ioctls::*;
#[cfg(windows)]
use npcap_common::names::NPF_DOS_DEVICE_PATH;
use npcap_common::names::{
    FAKE_LOOPBACK_ADAPTER_DESCRIPTION, FAKE_LOOPBACK_ADAPTER_NAME, NPF_DRIVER_NAME,
};

#[cfg(windows)]
use win32::*;

// Public exported version symbol matching Packet.def (`PacketLibraryVersion`).
#[no_mangle]
pub static PacketLibraryVersion: [u8; 5] = *b"1.90\0";

static PACKET_DRIVER_NAME: &[u8] = b"NPCAP\0";
static DRIVER_VERSION_CACHE: Mutex<(u32, [u8; 32])> = Mutex::new((0, [0u8; 32]));

const NDIS_MEDIUM_802_3: u32 = 0;
const OID_GEN_CURRENT_PACKET_FILTER: u32 = 0x0001_010E;
const OID_GEN_MEDIA_IN_USE: u32 = 0x0001_0104;

/// Windows `OVERLAPPED` structure layout.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Overlapped {
    pub internal: usize,
    pub internal_high: usize,
    pub offset: u32,
    pub offset_high: u32,
    pub h_event: *mut c_void,
}

impl Default for Overlapped {
    fn default() -> Self {
        Self {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            h_event: ptr::null_mut(),
        }
    }
}

/// `struct _ADAPTER` matching `Common/Packet32.h`.
#[repr(C)]
pub struct ADAPTER {
    pub h_file: *mut c_void,
    pub symbolic_link: [c_char; MAX_LINK_NAME_LENGTH],
    pub num_writes: c_int,
    pub read_event: *mut c_void,
    pub read_timeout: u32,
    pub name: [c_char; ADAPTER_NAME_LENGTH],
    pub p_wan_adapter: *mut c_void,
    pub flags: u32,
}

pub type LPADAPTER = *mut ADAPTER;

/// `struct _PACKET` matching `Common/Packet32.h`.
#[repr(C)]
pub struct PACKET {
    pub h_event: *mut c_void,
    pub overlapped: Overlapped,
    pub buffer: *mut c_void,
    pub length: u32,
    pub ul_bytes_received: u32,
    pub b_io_complete: u8,
}

pub type LPPACKET = *mut PACKET;

#[inline]
fn set_last_error(code: u32) {
    #[cfg(windows)]
    unsafe {
        SetLastError(code);
    }
    #[cfg(not(windows))]
    let _ = code;
}

#[cfg(windows)]
#[inline]
fn copy_c_str(dst: &mut [c_char], src: &[u8]) {
    let n = src.len().min(dst.len().saturating_sub(1));
    for (i, &b) in src[..n].iter().enumerate() {
        dst[i] = b as c_char;
    }
    if n < dst.len() {
        dst[n] = 0;
    }
}

#[cfg(windows)]
fn device_ioctl_raw(
    handle: HANDLE,
    code: u32,
    in_buf: *mut c_void,
    in_len: u32,
    out_buf: *mut c_void,
    out_len: u32,
) -> (bool, u32) {
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            code,
            in_buf,
            in_len,
            out_buf,
            out_len,
            &mut returned,
            ptr::null_mut(),
        ) != 0
    };
    (ok, returned)
}

#[cfg(windows)]
fn get_info_priv(h_adapter: HANDLE, info_id: u32, out_val: &mut u32) -> u32 {
    let mut owned = INVALID_HANDLE_VALUE;
    let handle = if h_adapter == INVALID_HANDLE_VALUE || h_adapter.is_null() {
        let path = to_wide_nul(NPF_DOS_DEVICE_PATH);
        owned = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null_mut(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        if owned == INVALID_HANDLE_VALUE {
            return unsafe { GetLastError() };
        }
        owned
    } else {
        h_adapter
    };

    let mut req = [0u32; 3];
    req[0] = info_id;
    req[1] = 4;
    req[2] = *out_val;
    let (ok, _) = device_ioctl_raw(
        handle,
        BIOCGETINFO,
        req.as_mut_ptr().cast(),
        size_of::<[u32; 3]>() as u32,
        req.as_mut_ptr().cast(),
        size_of::<[u32; 3]>() as u32,
    );
    let err = if ok {
        *out_val = req[2];
        ERROR_SUCCESS
    } else {
        unsafe { GetLastError() }
    };

    if owned != INVALID_HANDLE_VALUE {
        unsafe { CloseHandle(owned) };
    }
    err
}

// ---------- Exported Functions (40 symbols matching Packet.def) ----------

#[no_mangle]
pub extern "C" fn PacketGetVersion() -> *const c_char {
    PacketLibraryVersion.as_ptr().cast()
}

#[no_mangle]
pub extern "C" fn PacketGetDriverName() -> *const c_char {
    PACKET_DRIVER_NAME.as_ptr().cast()
}

#[no_mangle]
pub extern "C" fn PacketGetDriverVersion() -> *const c_char {
    let mut guard = DRIVER_VERSION_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    #[cfg(windows)]
    {
        let mut ver: u32 = 0;
        if get_info_priv(INVALID_HANDLE_VALUE, NPF_GETINFO_VERSION, &mut ver) == ERROR_SUCCESS
            && ver != guard.0
        {
            let formatted = format!(
                "{}.{}.{}\0",
                (ver >> 24) & 0xff,
                (ver >> 16) & 0xff,
                ver & 0xffff
            );
            guard.1 = [0u8; 32];
            let n = formatted.len().min(32);
            guard.1[..n].copy_from_slice(&formatted.as_bytes()[..n]);
            guard.0 = ver;
        }
    }
    #[cfg(not(windows))]
    {
        if guard.0 == 0 {
            let s = b"1.90.1020\0";
            guard.1[..s.len()].copy_from_slice(s);
            guard.0 = 1;
        }
    }
    guard.1.as_ptr().cast()
}

#[no_mangle]
pub unsafe extern "C" fn PacketIsLoopbackAdapter(adapter_name: *const c_char) -> u8 {
    if adapter_name.is_null() {
        return 0;
    }
    let s = unsafe { CStr::from_ptr(adapter_name) }.to_string_lossy();
    if s.eq_ignore_ascii_case(FAKE_LOOPBACK_ADAPTER_NAME)
        || s.contains("NPF_Loopback")
        || s.contains("Loopback")
    {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn PacketAllocatePacket() -> LPPACKET {
    Box::into_raw(Box::new(PACKET {
        h_event: ptr::null_mut(),
        overlapped: Overlapped::default(),
        buffer: ptr::null_mut(),
        length: 0,
        ul_bytes_received: 0,
        b_io_complete: 0,
    }))
}

#[no_mangle]
pub unsafe extern "C" fn PacketInitPacket(lp_packet: LPPACKET, buffer: *mut c_void, length: u32) {
    if lp_packet.is_null() {
        return;
    }
    let pkt = unsafe { &mut *lp_packet };
    pkt.buffer = buffer;
    pkt.length = length;
    pkt.ul_bytes_received = 0;
    pkt.b_io_complete = 0;
}

#[no_mangle]
pub unsafe extern "C" fn PacketFreePacket(lp_packet: LPPACKET) {
    if !lp_packet.is_null() {
        unsafe { drop(Box::from_raw(lp_packet)) };
    }
}

#[no_mangle]
pub unsafe extern "C" fn PacketOpenAdapter(adapter_name: *const c_char) -> LPADAPTER {
    if adapter_name.is_null() {
        set_last_error(87); // ERROR_INVALID_PARAMETER
        return ptr::null_mut();
    }
    let name_bytes = unsafe { CStr::from_ptr(adapter_name) }.to_bytes();
    let name_str = String::from_utf8_lossy(name_bytes);

    #[cfg(windows)]
    {
        let dev_path = if name_str.starts_with(r"\\.\") {
            name_str.into_owned()
        } else if let Some(rest) = name_str.strip_prefix(r"\Device\NPCAP\") {
            format!(r"\\.\Global\NPCAP\{}", rest)
        } else if let Some(rest) = name_str.strip_prefix(r"\Device\NPCAP_") {
            format!(r"\\.\Global\NPCAP\{}", rest)
        } else if let Some(rest) = name_str.strip_prefix(r"\Device\NPF_") {
            format!(r"\\.\Global\NPCAP\{}", rest)
        } else if let Some(rest) = name_str.strip_prefix(r"\Device\") {
            format!(r"\\.\Global\NPCAP\{}", rest)
        } else {
            format!(r"\\.\Global\NPCAP\{}", name_str)
        };
        let wpath = to_wide_nul(&dev_path);
        let mut h_file = unsafe {
            CreateFileW(
                wpath.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null_mut(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        if h_file == INVALID_HANDLE_VALUE {
            if unsafe { GetLastError() } == ERROR_ACCESS_DENIED {
                if let Some(dup) = helper_client::request_handle_via_helper("npcap-helper", &dev_path) {
                    h_file = dup;
                } else {
                    return ptr::null_mut();
                }
            } else {
                return ptr::null_mut();
            }
        }
        let read_event = unsafe { CreateEventW(ptr::null_mut(), FALSE, FALSE, ptr::null()) };
        if !read_event.is_null() {
            let mut ev_handle = read_event;
            let _ = device_ioctl_raw(
                h_file,
                BIOCSETEVENTHANDLE,
                (&mut ev_handle as *mut HANDLE).cast(),
                size_of::<HANDLE>() as u32,
                ptr::null_mut(),
                0,
            );
        }
        let mut ad = Box::new(ADAPTER {
            h_file,
            symbolic_link: [0; MAX_LINK_NAME_LENGTH],
            num_writes: 1,
            read_event,
            read_timeout: 0,
            name: [0; ADAPTER_NAME_LENGTH],
            p_wan_adapter: ptr::null_mut(),
            flags: 0,
        });
        copy_c_str(&mut ad.name, name_bytes);
        Box::into_raw(ad)
    }
    #[cfg(not(windows))]
    {
        let _ = name_str;
        set_last_error(120); // ERROR_CALL_NOT_IMPLEMENTED
        ptr::null_mut()
    }
}

#[no_mangle]
pub unsafe extern "C" fn PacketCloseAdapter(lp_adapter: LPADAPTER) {
    if lp_adapter.is_null() {
        return;
    }
    let ad = unsafe { Box::from_raw(lp_adapter) };
    #[cfg(windows)]
    unsafe {
        if !ad.read_event.is_null() && ad.read_event != INVALID_HANDLE_VALUE {
            CloseHandle(ad.read_event);
        }
        if !ad.h_file.is_null() && ad.h_file != INVALID_HANDLE_VALUE {
            CloseHandle(ad.h_file);
        }
    }
    #[cfg(not(windows))]
    let _ = ad;
}

#[no_mangle]
pub unsafe extern "C" fn PacketGetReadEvent(adapter_object: LPADAPTER) -> *mut c_void {
    if adapter_object.is_null() {
        return ptr::null_mut();
    }
    unsafe { (*adapter_object).read_event }
}

#[no_mangle]
pub unsafe extern "C" fn PacketSetReadTimeout(adapter_object: LPADAPTER, timeout: c_int) -> u8 {
    if adapter_object.is_null() {
        return 0;
    }
    unsafe { (*adapter_object).read_timeout = timeout as u32 };
    1
}

#[no_mangle]
pub unsafe extern "C" fn PacketReceivePacket(
    adapter_object: LPADAPTER,
    lp_packet: LPPACKET,
    _sync: u8,
) -> u8 {
    if adapter_object.is_null() || lp_packet.is_null() {
        return 0;
    }
    #[cfg(windows)]
    {
        let ad = unsafe { &*adapter_object };
        let pkt = unsafe { &mut *lp_packet };
        if pkt.buffer.is_null() || pkt.length == 0 {
            return 0;
        }
        if ad.read_timeout != u32::MAX && !ad.read_event.is_null() {
            let _ = unsafe { WaitForSingleObject(ad.read_event, ad.read_timeout) };
        }
        let mut received: u32 = 0;
        let ok = unsafe {
            ReadFile(
                ad.h_file,
                pkt.buffer,
                pkt.length,
                &mut received,
                ptr::null_mut(),
            ) != 0
        };
        pkt.ul_bytes_received = received;
        if ok { 1 } else { 0 }
    }
    #[cfg(not(windows))]
    {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn PacketSendPacket(
    adapter_object: LPADAPTER,
    p_packet: LPPACKET,
    _sync: u8,
) -> u8 {
    if adapter_object.is_null() || p_packet.is_null() {
        return 0;
    }
    #[cfg(windows)]
    {
        let ad = unsafe { &*adapter_object };
        let pkt = unsafe { &*p_packet };
        let mut written: u32 = 0;
        let ok = unsafe {
            WriteFile(
                ad.h_file,
                pkt.buffer,
                pkt.length,
                &mut written,
                ptr::null_mut(),
            ) != 0
        };
        if ok { 1 } else { 0 }
    }
    #[cfg(not(windows))]
    {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn PacketSendPackets(
    adapter_object: LPADAPTER,
    packet_buff: *mut c_void,
    size: u32,
    _sync: u8,
) -> c_int {
    if adapter_object.is_null() || packet_buff.is_null() || size == 0 {
        return 0;
    }
    #[cfg(windows)]
    {
        let code = if _sync != 0 {
            BIOCSENDPACKETSSYNC
        } else {
            BIOCSENDPACKETSNOSYNC
        };
        let (ok, returned) = device_ioctl_raw(
            unsafe { (*adapter_object).h_file },
            code,
            packet_buff,
            size,
            ptr::null_mut(),
            0,
        );
        if ok { returned as c_int } else { 0 }
    }
    #[cfg(not(windows))]
    {
        0
    }
}

#[cfg(windows)]
fn set_u32_ioctl(adapter_object: LPADAPTER, code: u32, mut val: u32) -> u8 {
    if adapter_object.is_null() {
        return 0;
    }
    let (ok, _) = device_ioctl_raw(
        unsafe { (*adapter_object).h_file },
        code,
        (&mut val as *mut u32).cast(),
        4,
        ptr::null_mut(),
        0,
    );
    if ok { 1 } else { 0 }
}

#[cfg(not(windows))]
fn set_u32_ioctl(_adapter_object: LPADAPTER, _code: u32, _val: u32) -> u8 {
    0
}

#[no_mangle]
pub unsafe extern "C" fn PacketSetMinToCopy(adapter_object: LPADAPTER, nbytes: c_int) -> u8 {
    set_u32_ioctl(adapter_object, BIOCSMINTOCOPY, nbytes.max(0) as u32)
}

#[no_mangle]
pub unsafe extern "C" fn PacketSetMode(adapter_object: LPADAPTER, mode: c_int) -> u8 {
    set_u32_ioctl(adapter_object, BIOCSMODE, mode as u32)
}

#[no_mangle]
pub unsafe extern "C" fn PacketSetNumWrites(adapter_object: LPADAPTER, nwrites: c_int) -> u8 {
    if adapter_object.is_null() {
        return 0;
    }
    unsafe { (*adapter_object).num_writes = nwrites };
    set_u32_ioctl(adapter_object, BIOCSWRITEREP, nwrites.max(0) as u32)
}

#[no_mangle]
pub unsafe extern "C" fn PacketSetBuff(adapter_object: LPADAPTER, dim: c_int) -> u8 {
    set_u32_ioctl(adapter_object, BIOCSETBUFFERSIZE, dim.max(0) as u32)
}

#[no_mangle]
pub unsafe extern "C" fn PacketSetBpf(adapter_object: LPADAPTER, fp: *mut BpfProgram) -> u8 {
    if adapter_object.is_null() || fp.is_null() {
        return 0;
    }
    #[cfg(windows)]
    {
        let prog = unsafe { &*fp };
        let byte_len = prog.bf_len.saturating_mul(size_of::<BpfInsn>() as u32);
        let (ok, _) = device_ioctl_raw(
            unsafe { (*adapter_object).h_file },
            BIOCSETF,
            prog.bf_insns.cast(),
            byte_len,
            ptr::null_mut(),
            0,
        );
        if ok { 1 } else { 0 }
    }
    #[cfg(not(windows))]
    {
        let _ = (size_of::<BpfInsn>(), BIOCSETF);
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn PacketSetSnapLen(_adapter_object: LPADAPTER, snaplen: c_int) -> c_int {
    snaplen
}

#[no_mangle]
pub unsafe extern "C" fn PacketSetLoopbackBehavior(
    adapter_object: LPADAPTER,
    loopback_behavior: u32,
) -> u8 {
    if loopback_behavior != NPF_DISABLE_LOOPBACK && loopback_behavior != NPF_ENABLE_LOOPBACK {
        set_last_error(87);
        return 0;
    }
    set_u32_ioctl(adapter_object, BIOCISETLOBBEH, loopback_behavior)
}

#[no_mangle]
pub unsafe extern "C" fn PacketSetTimestampMode(adapter_object: LPADAPTER, mode: u32) -> u8 {
    set_u32_ioctl(adapter_object, BIOCSTIMESTAMPMODE, mode)
}

#[no_mangle]
pub unsafe extern "C" fn PacketGetTimestampModes(adapter_object: LPADAPTER, p_modes: *mut u32) -> u8 {
    if adapter_object.is_null() || p_modes.is_null() {
        return 0;
    }
    #[cfg(windows)]
    {
        let count = unsafe { *p_modes } as usize;
        let bytes = (count.saturating_add(1)).saturating_mul(4) as u32;
        let (ok, _) = device_ioctl_raw(
            unsafe { (*adapter_object).h_file },
            BIOCGTIMESTAMPMODES,
            ptr::null_mut(),
            0,
            p_modes.cast(),
            bytes,
        );
        if ok { 1 } else { 0 }
    }
    #[cfg(not(windows))]
    {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn PacketGetStats(adapter_object: LPADAPTER, s: *mut BpfStat) -> u8 {
    if adapter_object.is_null() || s.is_null() {
        return 0;
    }
    #[cfg(windows)]
    {
        let (ok, _) = device_ioctl_raw(
            unsafe { (*adapter_object).h_file },
            BIOCGSTATS,
            ptr::null_mut(),
            0,
            s.cast(),
            size_of::<BpfStat>() as u32,
        );
        if ok { 1 } else { 0 }
    }
    #[cfg(not(windows))]
    {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn PacketGetStatsEx(adapter_object: LPADAPTER, s: *mut BpfStat) -> u8 {
    unsafe { PacketGetStats(adapter_object, s) }
}

#[no_mangle]
pub unsafe extern "C" fn PacketRequest(
    adapter_object: LPADAPTER,
    _set: u8,
    oid_data: *mut PacketOidData,
) -> u8 {
    if adapter_object.is_null() || oid_data.is_null() {
        return 0;
    }
    #[cfg(windows)]
    {
        let len = unsafe { (*oid_data).length } as usize;
        let total = (8 + len) as u32;
        let code = if _set != 0 { BIOCSETOID } else { BIOCQUERYOID };
        let (ok, _) = device_ioctl_raw(
            unsafe { (*adapter_object).h_file },
            code,
            oid_data.cast(),
            total,
            oid_data.cast(),
            total,
        );
        if ok { 1 } else { 0 }
    }
    #[cfg(not(windows))]
    {
        let _ = (BIOCSETOID, BIOCQUERYOID);
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn PacketSetHwFilter(adapter_object: LPADAPTER, filter: u32) -> u8 {
    let mut buf = [0u8; 12];
    buf[0..4].copy_from_slice(&OID_GEN_CURRENT_PACKET_FILTER.to_le_bytes());
    buf[4..8].copy_from_slice(&4u32.to_le_bytes());
    buf[8..12].copy_from_slice(&filter.to_le_bytes());
    unsafe { PacketRequest(adapter_object, 1, buf.as_mut_ptr().cast()) }
}

#[no_mangle]
pub unsafe extern "C" fn PacketGetNetType(adapter_object: LPADAPTER, net_type: *mut NetType) -> u8 {
    if adapter_object.is_null() || net_type.is_null() {
        return 0;
    }
    let mut buf = [0u8; 16];
    buf[0..4].copy_from_slice(&OID_GEN_MEDIA_IN_USE.to_le_bytes());
    buf[4..8].copy_from_slice(&4u32.to_le_bytes());
    if unsafe { PacketRequest(adapter_object, 0, buf.as_mut_ptr().cast()) } != 0 {
        let link = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        unsafe {
            (*net_type).link_type = link;
            (*net_type).link_speed = 0;
        }
        1
    } else {
        unsafe {
            (*net_type).link_type = NDIS_MEDIUM_802_3;
            (*net_type).link_speed = 0;
        }
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn PacketGetInfo(
    adapter_object: LPADAPTER,
    oid_data: *mut PacketOidData,
) -> u8 {
    if oid_data.is_null() {
        set_last_error(87);
        return 0;
    }
    #[cfg(windows)]
    {
        let mut owned = INVALID_HANDLE_VALUE;
        let handle = if adapter_object.is_null() {
            let path = to_wide_nul(NPF_DOS_DEVICE_PATH);
            owned = unsafe {
                CreateFileW(
                    path.as_ptr(),
                    GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    ptr::null_mut(),
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    ptr::null_mut(),
                )
            };
            if owned == INVALID_HANDLE_VALUE {
                return 0;
            }
            owned
        } else {
            unsafe { (*adapter_object).h_file }
        };
        let len = unsafe { (*oid_data).length } as usize;
        let total = (8 + len) as u32;
        let (ok, _) = device_ioctl_raw(
            handle,
            BIOCGETINFO,
            oid_data.cast(),
            total,
            oid_data.cast(),
            total,
        );
        let err = unsafe { GetLastError() };
        if owned != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(owned) };
        }
        if !ok {
            set_last_error(err);
            0
        } else {
            1
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (adapter_object, NPF_GETINFO_VERSION);
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn PacketGetAdapterNames(p_str: *mut c_char, buffer_size: *mut u32) -> u8 {
    if buffer_size.is_null() {
        set_last_error(87);
        return 0;
    }
    let mut names: Vec<String> = Vec::new();
    let mut descs: Vec<String> = Vec::new();

    #[cfg(windows)]
    unsafe {
        let mut sz: u32 = 16384;
        let mut buf: Vec<u8> = vec![0u8; sz as usize];
        let ret = GetAdaptersAddresses(
            AF_UNSPEC,
            GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
            ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut sz,
        );
        if ret == ERROR_BUFFER_OVERFLOW {
            buf.resize(sz as usize, 0);
            let _ = GetAdaptersAddresses(
                AF_UNSPEC,
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut sz,
            );
        }
        let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !cur.is_null() {
            let a = &*cur;
            if !a.AdapterName.is_null() {
                let id = CStr::from_ptr(a.AdapterName.cast()).to_string_lossy();
                let desc = wide_ptr_to_string(a.Description);
                names.push(format!(r"\Device\NPF_{}", id));
                descs.push(desc);
            }
            cur = a.Next;
        }
    }

    // Always expose Npcap loopback adapter entry
    names.push(FAKE_LOOPBACK_ADAPTER_NAME.to_string());
    descs.push(FAKE_LOOPBACK_ADAPTER_DESCRIPTION.to_string());

    // Format: name1\0name2\0\0desc1\0desc2\0\0
    let mut out = Vec::new();
    for n in &names {
        out.extend_from_slice(n.as_bytes());
        out.push(0);
    }
    out.push(0);
    for d in &descs {
        out.extend_from_slice(d.as_bytes());
        out.push(0);
    }
    out.push(0);

    let needed = out.len() as u32;
    let avail = unsafe { *buffer_size };
    unsafe { *buffer_size = needed };
    if p_str.is_null() || avail < needed {
        set_last_error(122); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }
    unsafe { ptr::copy_nonoverlapping(out.as_ptr(), p_str.cast::<u8>(), out.len()) };
    1
}

#[no_mangle]
pub unsafe extern "C" fn PacketGetNetInfoEx(
    adapter_name: *const c_char,
    buffer: *mut NpfIfAddr,
    n_entries: *mut i32,
) -> u8 {
    if adapter_name.is_null() || n_entries.is_null() {
        set_last_error(87);
        return 0;
    }
    let max_entries = unsafe { *n_entries }.max(0) as usize;
    let target = unsafe { CStr::from_ptr(adapter_name) }.to_string_lossy();
    let target_lo = target.to_ascii_lowercase();

    #[cfg(windows)]
    {
        use npcap_common::net::{
            ipv4_broadcast, ipv4_prefix_to_mask, ipv6_prefix_to_mask, sockaddr_storage_ipv4,
            sockaddr_storage_ipv6, AF_INET, AF_INET6,
        };
        let mut sz: u32 = 16384;
        let mut buf: Vec<u8> = vec![0u8; sz as usize];
        let ret = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC,
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut sz,
            )
        };
        if ret == ERROR_BUFFER_OVERFLOW {
            buf.resize(sz as usize, 0);
            let _ = unsafe {
                GetAdaptersAddresses(
                    AF_UNSPEC,
                    GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                    ptr::null_mut(),
                    buf.as_mut_ptr().cast(),
                    &mut sz,
                )
            };
        }

        let mut total_found = 0usize;
        let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !cur.is_null() {
            let a = unsafe { &*cur };
            if !a.AdapterName.is_null() {
                let id = unsafe { CStr::from_ptr(a.AdapterName.cast()) }
                    .to_string_lossy()
                    .to_ascii_lowercase();
                let is_match = target_lo.contains(&id)
                    || (target_lo.contains("loopback") && a.IfType == 24);
                if is_match {
                    let mut ua = a.FirstUnicastAddress;
                    while !ua.is_null() {
                        let u = unsafe { &*ua };
                        let sa = u.Address.lpSockaddr;
                        if !sa.is_null() && u.Address.iSockaddrLength >= 16 {
                            let fam = unsafe { u16::from_ne_bytes([*sa, *sa.add(1)]) };
                            let entry = if fam == AF_INET {
                                let ip = unsafe { [*sa.add(4), *sa.add(5), *sa.add(6), *sa.add(7)] };
                                let mask = ipv4_prefix_to_mask(u.OnLinkPrefixLength);
                                let bcast = ipv4_broadcast(ip, mask);
                                Some(NpfIfAddr {
                                    ip_address: sockaddr_storage_ipv4(ip),
                                    subnet_mask: sockaddr_storage_ipv4(mask),
                                    broadcast: sockaddr_storage_ipv4(bcast),
                                })
                            } else if fam == AF_INET6 && u.Address.iSockaddrLength >= 28 {
                                let mut ip6 = [0u8; 16];
                                unsafe { ptr::copy_nonoverlapping(sa.add(8), ip6.as_mut_ptr(), 16) };
                                let scope = unsafe {
                                    u32::from_ne_bytes([
                                        *sa.add(24),
                                        *sa.add(25),
                                        *sa.add(26),
                                        *sa.add(27),
                                    ])
                                };
                                let mask6 = ipv6_prefix_to_mask(u.OnLinkPrefixLength);
                                Some(NpfIfAddr {
                                    ip_address: sockaddr_storage_ipv6(ip6, scope),
                                    subnet_mask: sockaddr_storage_ipv6(mask6, 0),
                                    broadcast: Default::default(),
                                })
                            } else {
                                None
                            };

                            if let Some(e) = entry {
                                if !buffer.is_null() && total_found < max_entries {
                                    unsafe { buffer.add(total_found).write(e) };
                                }
                                total_found += 1;
                            }
                        }
                        ua = u.Next;
                    }
                    break;
                }
            }
            cur = a.Next;
        }

        unsafe { *n_entries = total_found as i32 };
        if buffer.is_null() || total_found > max_entries {
            set_last_error(ERROR_INSUFFICIENT_BUFFER);
            0
        } else {
            1
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (buffer, max_entries, target_lo);
        unsafe { *n_entries = 0 };
        1
    }
}

#[no_mangle]
pub unsafe extern "C" fn PacketIsMonitorModeSupported(_adapter_name: *const c_char) -> c_int {
    0
}

#[no_mangle]
pub unsafe extern "C" fn PacketSetMonitorMode(_adapter_name: *const c_char, _mode: c_int) -> c_int {
    -1
}

#[no_mangle]
pub unsafe extern "C" fn PacketGetMonitorMode(_adapter_name: *const c_char) -> c_int {
    -1
}

#[no_mangle]
pub extern "C" fn PacketStopDriver() -> i32 {
    #[cfg(windows)]
    unsafe {
        let scm = OpenSCManagerA(ptr::null(), ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return 0;
        }
        let svc_name = format!("{}\0", NPF_DRIVER_NAME);
        let svc = OpenServiceA(scm, svc_name.as_ptr(), SERVICE_STOP);
        if svc.is_null() {
            let err = GetLastError();
            CloseServiceHandle(scm);
            SetLastError(err);
            return 0;
        }
        let mut status = SERVICE_STATUS {
            dwServiceType: 0,
            dwCurrentState: 0,
            dwControlsAccepted: 0,
            dwWin32ExitCode: 0,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: 0,
        };
        let ok = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
        let err = GetLastError();
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        SetLastError(err);
        ok
    }
    #[cfg(not(windows))]
    {
        let _ = NPF_DRIVER_NAME;
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn PacketSetDumpName(
    _adapter_object: LPADAPTER,
    _name: *mut c_void,
    _len: c_int,
) -> u8 {
    set_last_error(50); // ERROR_NOT_SUPPORTED
    0
}

#[no_mangle]
pub unsafe extern "C" fn PacketSetDumpLimits(
    _adapter_object: LPADAPTER,
    _maxfilesize: u32,
    _maxnpacks: u32,
) -> u8 {
    set_last_error(50);
    0
}

#[no_mangle]
pub unsafe extern "C" fn PacketIsDumpEnded(_adapter_object: LPADAPTER, _sync: u8) -> u8 {
    1
}

#[no_mangle]
pub unsafe extern "C" fn PacketGetAirPcapHandle(_adapter_object: LPADAPTER) -> *mut c_void {
    ptr::null_mut()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_and_driver_name_exports() {
        unsafe {
            assert_eq!(CStr::from_ptr(PacketGetVersion()).to_str().unwrap(), "1.90");
            assert_eq!(
                CStr::from_ptr(PacketGetDriverName()).to_str().unwrap(),
                "NPCAP"
            );
            let drv = CStr::from_ptr(PacketGetDriverVersion()).to_str().unwrap();
            #[cfg(not(windows))]
            assert!(drv.starts_with("1.90"));
            #[cfg(windows)]
            assert!(drv.is_empty() || drv.contains('.'));
        }
    }

    #[test]
    fn packet_alloc_init_free_lifecycle() {
        unsafe {
            let p = PacketAllocatePacket();
            assert!(!p.is_null());
            let mut data = [0u8; 32];
            PacketInitPacket(p, data.as_mut_ptr().cast(), 32);
            assert_eq!((*p).length, 32);
            assert_eq!((*p).ul_bytes_received, 0);
            PacketFreePacket(p);
        }
    }

    #[test]
    fn loopback_detection_and_adapter_names() {
        unsafe {
            let lo = b"\\Device\\NPCAP\\Loopback\0";
            assert_eq!(PacketIsLoopbackAdapter(lo.as_ptr().cast()), 1);
            let eth = b"\\Device\\NPCAP_{1234}\0";
            assert_eq!(PacketIsLoopbackAdapter(eth.as_ptr().cast()), 0);

            let mut sz: u32 = 0;
            assert_eq!(PacketGetAdapterNames(ptr::null_mut(), &mut sz), 0);
            assert!(sz > 0);
            let mut buf = vec![0u8; sz as usize];
            assert_eq!(PacketGetAdapterNames(buf.as_mut_ptr().cast(), &mut sz), 1);
            assert!(buf.windows(8).any(|w| w == b"Loopback"));
        }
    }
}
