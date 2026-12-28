#![no_std]
#![allow(non_snake_case, non_camel_case_types)]

//! `npcap.sys` — Windows 11 NDIS 6.x Lightweight Filter (LWF) & WFP loopback
//! packet capture driver converted from `packetWin7/npf/npf/*.c` to Rust.
//!
//! Features:
//! - `DriverEntry` / `npf_unload` with registry config loading (`DltNull`, `Dot11Support`,
//!   `LoopbackSupport`, `AdminOnly`, `TimestampMode`)
//! - `WdmlibIoCreateDeviceSecure` creating `\Device\NPCAP` + `\DosDevices\NPCAP`
//! - NDIS 6.x LWF registration and per-adapter `FilterModule` tracking (GUID + media type)
//! - `npf_create` adapter binding by GUID or `Loopback` from `FILE_OBJECT.FileName`
//! - Zero-copy BPF validation & execution over `MDL`/`NET_BUFFER` chains with 802.1Q VLAN metadata
//! - `NPF_Read` supporting `MODE_CAPT`, `MODE_STAT`, and `MODE_NANO` timestamps
//! - Real synchronous OID forwarding (`BIOCQUERYOID` / `BIOCSETOID`) via `NdisFOidRequest`
//! - Real packet injection (`npf_write`, `BIOCSENDPACKETSNOSYNC`, `BIOCSENDPACKETSSYNC`)
//!   with `nwrites` repetitions and safe NBL/MDL/buffer reclamation in `npf_send_complete_ex`
//! - Active PID tracking (`BIOCGETPIDS`) and `NPF_GETINFO_MODDBG` diagnostics
//! - WFP loopback injection handle lifecycle

extern crate alloc;

mod alloc_km;
mod loopback;
mod mdl;
mod wdk;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::mem::size_of;
use core::panic::PanicInfo;
use core::ptr;
use core::slice;

use npcap_common::bpf::{
    bpf_filter, bpf_validate, BpfInsn, BpfStat, VlanMetadata, BPF_MAXINSNS, NPCAP_AD_MAX,
};
use npcap_common::defs::{
    build_loopback_header, parse_vlan_tag, TimeVal, BPF_HDR_SIZE, DEFAULT_TIMESTAMPMODE,
    ETHER_HDR_LEN, MODE_NANO, MODE_SENDTORX, MODE_SENDTORX_CLEAR, MODE_STAT,
    NPF_CONFIG_ADMINONLY, NPF_CONFIG_DLTNULL, NPF_CONFIG_INJECT, NPF_CONFIG_LOOPBACK,
    NPF_CONFIG_TESTMODE, NPF_CONFIG_WIFI, NPF_DISABLE_LOOPBACK, NPF_DRIVER_VERSION_ULONG,
    NPF_ENABLE_LOOPBACK, NPF_GETINFO_BPFEXT, NPF_GETINFO_CONFIG, NPF_GETINFO_MODDBG,
    NPF_GETINFO_MODES, NPF_GETINFO_STATS, NPF_GETINFO_VERSION, NPF_MAX_BUFFER_SIZE,
    NPF_MODDBG_BITS, NPF_MODDBG_LA_HIGHER, NPF_MODDBG_LA_MY, NPF_MODDBG_MAXFRAME,
    NPF_MODDBG_NUMOPENS, NPF_MODDBG_PF_HIGHER, NPF_MODDBG_PF_MY, NPF_MODDBG_PF_SUPPORTED,
    NPF_STATSINFO_DPCTIMES, NPF_STATSINFO_RECVTIMES, NPF_STATSINFO_SENDTIMES, SUPPORTED_MODES,
    TIMESTAMPMODE_QUERYSYSTEMTIME, TIMESTAMPMODE_QUERYSYSTEMTIME_PRECISE,
};
use npcap_common::ioctls::*;
use npcap_common::names::GUID_CLASS_NPF;
use npcap_common::net::{
    eq_ignore_ascii_case_utf16, extract_guid_utf16, is_loopback_name_utf16, DumpPacketIter,
};
use npcap_common::queue::{write_bpf_packet, CaptureCounters};
use npcap_common::time::{
    time_synchronize, timestamp_mode_supported, timeval_from_perf_count, timeval_from_system_time,
    SUPPORTED_TIMESTAMP_MODES,
};

use alloc_km::KernelAllocator;
use loopback::WfpLoopbackState;
use mdl::{copy_nb_to_slice, NetBufferReader};
use wdk::*;

#[global_allocator]
static ALLOCATOR: KernelAllocator = KernelAllocator;

// Required MSVC CRT / SEH linker symbols for #![no_std] panic=abort kernel drivers.
#[no_mangle]
pub static _fltused: i32 = 0;

#[no_mangle]
pub extern "C" fn __CxxFrameHandler3() -> i32 {
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe { KeBugCheckEx(MANUALLY_INITIATED_CRASH, 0x4E50_4350, 0, 0, 0) }
}

const OPEN_SIGNATURE: u32 = u32::from_le_bytes(*b"OFNP");
const TX_MAGIC: usize = 0x4E50_5458; // "NPTX" marker in NBL ProtocolReserved[0]
const INTERNAL_OID_MAGIC: usize = 0x4E50_4F49; // "NPOI" marker in OID SourceReserved[1]
const CLONE_OID_MAGIC: usize = 0x4E50_434F; // "NPCO" marker in OID SourceReserved[1]

struct CapturedPacket {
    tstamp: TimeVal,
    orig_len: u32,
    data: Vec<u8>,
}

struct PendingOid {
    event: KEvent,
    status: NDIS_STATUS,
}

struct TxContext {
    mdl: *mut Mdl,
    buf_ptr: *mut u8,
    buf_len: usize,
    buf_cap: usize,
}

struct OpenInstance {
    signature: u32,
    lock: KSPIN_LOCK,
    filt_mod: *mut FilterModule,
    read_event: *mut KEvent,
    bpf_program: Vec<BpfInsn>,
    queue: VecDeque<CapturedPacket>,
    counters: CaptureCounters,
    nwrites: u32,
    mode_capt: bool,
    send_to_rx: bool,
    nano: bool,
    skip_sent_packets: bool,
    timestamp_mode: u32,
    start: TimeVal,
    user_pid: u32,
}

impl OpenInstance {
    fn new(default_ts_mode: u32, user_pid: u32) -> Self {
        let mut lock = 0usize;
        unsafe { KeInitializeSpinLock(&mut lock) };
        Self {
            signature: OPEN_SIGNATURE,
            lock,
            filt_mod: ptr::null_mut(),
            read_event: ptr::null_mut(),
            bpf_program: Vec::new(),
            queue: VecDeque::new(),
            counters: CaptureCounters::new(0),
            nwrites: 1,
            mode_capt: true,
            send_to_rx: false,
            nano: false,
            skip_sent_packets: false,
            timestamp_mode: default_ts_mode,
            start: TimeVal::default(),
            user_pid,
        }
    }

    fn current_timestamp(&mut self, perf_freq: i64) -> TimeVal {
        let mut st = LargeInteger::default();
        unsafe {
            KeQuerySystemTimePrecise(&mut st);
        }
        match self.timestamp_mode {
            TIMESTAMPMODE_QUERYSYSTEMTIME | TIMESTAMPMODE_QUERYSYSTEMTIME_PRECISE => {
                timeval_from_system_time(st.quad_part, self.nano)
            }
            _ => {
                let pc = unsafe { KeQueryPerformanceCounter(ptr::null_mut()) };
                time_synchronize(&mut self.start, pc.quad_part, perf_freq, st.quad_part);
                timeval_from_perf_count(self.start, pc.quad_part, perf_freq, self.nano)
            }
        }
    }

    fn clear_event(&self) {
        if !self.read_event.is_null() {
            unsafe { KeClearEvent(self.read_event) };
        }
    }

    fn signal_event(&self) {
        if !self.read_event.is_null() {
            unsafe { KeSetEvent(self.read_event, IO_NO_INCREMENT as i32, FALSE) };
        }
    }
}

struct FilterModule {
    adapter_handle: NDIS_HANDLE,
    nbl_pool: NDIS_HANDLE,
    adapter_name: Vec<u16>,
    media_type: u32,
    is_wifi: bool,
    is_loopback: bool,
    paused: bool,
    max_frame_size: u32,
    packet_filter_supported: u32,
    packet_filter_my: u32,
    packet_filter_higher: u32,
    opens_lock: KSPIN_LOCK,
    opens: Vec<*mut OpenInstance>,
    time_in_send: [u16; 2],
    time_in_recv: [u16; 2],
    time_at_dpc: [u16; 2],
}

impl FilterModule {
    fn new(
        adapter_handle: NDIS_HANDLE,
        nbl_pool: NDIS_HANDLE,
        adapter_name: Vec<u16>,
        media_type: u32,
        is_wifi: bool,
    ) -> Self {
        let mut opens_lock = 0usize;
        unsafe { KeInitializeSpinLock(&mut opens_lock) };
        let is_loopback = is_loopback_name_utf16(&adapter_name);
        Self {
            adapter_handle,
            nbl_pool,
            adapter_name,
            media_type,
            is_wifi,
            is_loopback,
            paused: true,
            max_frame_size: 1514,
            packet_filter_supported: 0,
            packet_filter_my: 0,
            packet_filter_higher: 0,
            opens_lock,
            opens: Vec::new(),
            time_in_send: [0; 2],
            time_in_recv: [0; 2],
            time_at_dpc: [0; 2],
        }
    }
}

struct DriverExtension {
    device_object: *mut DeviceObject,
    filter_driver_handle: NDIS_HANDLE,
    filter_driver_handle_wifi: NDIS_HANDLE,
    ndis_version: u32,
    perf_freq: i64,
    global_lock: KSPIN_LOCK,
    modules: Vec<*mut FilterModule>,
    all_opens: Vec<*mut OpenInstance>,
    wfp: WfpLoopbackState,
    loopback_support: bool,
    admin_only: bool,
    dlt_null: bool,
    dot11_support: bool,
    test_mode: bool,
    timestamp_mode: u32,
}

static mut G_EXT: *mut DriverExtension = ptr::null_mut();

#[inline]
unsafe fn ext() -> Option<&'static mut DriverExtension> {
    unsafe { G_EXT.as_mut() }
}

unsafe fn query_reg_dword(path: *const u16, name: *const u16) -> u32 {
    let mut val: u32 = 0;
    let mut table = [
        RtlQueryRegistryTable {
            query_routine: ptr::null_mut(),
            flags: RTL_QUERY_REGISTRY_DIRECT,
            name: name as *mut u16,
            entry_context: (&mut val as *mut u32).cast(),
            default_type: REG_DWORD,
            default_data: (&mut val as *mut u32).cast(),
            default_length: size_of::<u32>() as u32,
        },
        RtlQueryRegistryTable {
            query_routine: ptr::null_mut(),
            flags: 0,
            name: ptr::null_mut(),
            entry_context: ptr::null_mut(),
            default_type: 0,
            default_data: ptr::null_mut(),
            default_length: 0,
        },
    ];
    let _ = unsafe {
        RtlQueryRegistryValuesEx(
            RTL_REGISTRY_ABSOLUTE,
            path,
            table.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    val
}

fn load_registry_config(reg_path: *const UnicodeString, ext: &mut DriverExtension) {
    if reg_path.is_null() {
        return;
    }
    let up = unsafe { &*reg_path };
    if up.buffer.is_null() || up.length == 0 {
        return;
    }
    let suffix = wch!("\\Parameters");
    let base_len = (up.length / 2) as usize;
    let mut full = Vec::with_capacity(base_len + suffix.len());
    let base_slice = unsafe { slice::from_raw_parts(up.buffer, base_len) };
    full.extend_from_slice(base_slice);
    full.extend_from_slice(suffix);

    if unsafe { RtlCheckRegistryKey(RTL_REGISTRY_ABSOLUTE, full.as_ptr()) } >= 0 {
        ext.dlt_null = unsafe { query_reg_dword(full.as_ptr(), wch!("DltNull").as_ptr()) } != 0;
        ext.dot11_support =
            unsafe { query_reg_dword(full.as_ptr(), wch!("Dot11Support").as_ptr()) } != 0;
        ext.loopback_support =
            unsafe { query_reg_dword(full.as_ptr(), wch!("LoopbackSupport").as_ptr()) } != 0;
        ext.admin_only =
            unsafe { query_reg_dword(full.as_ptr(), wch!("AdminOnly").as_ptr()) } != 0;
        let ts = unsafe { query_reg_dword(full.as_ptr(), wch!("TimestampMode").as_ptr()) };
        if timestamp_mode_supported(ts) {
            ext.timestamp_mode = ts;
        }
    }
}

fn build_lwf_characteristics(ndis_version: u32, is_wifi: bool) -> NdisFilterDriverCharacteristics {
    let (revision, size) = if ndis_version >= NDIS_RUNTIME_VERSION_680 {
        (
            NDIS_FILTER_CHARACTERISTICS_REVISION_3,
            NDIS_SIZEOF_FILTER_DRIVER_CHARACTERISTICS_REVISION_3,
        )
    } else {
        (
            NDIS_FILTER_CHARACTERISTICS_REVISION_2,
            NDIS_SIZEOF_FILTER_DRIVER_CHARACTERISTICS_REVISION_2,
        )
    };

    let (friendly, unique, service) = if is_wifi {
        (
            UnicodeString::from_static_nul(wch!("Npcap Packet Driver (NPCAP) (WiFi version)")),
            UnicodeString::from_static_nul(wch!("{7daf2ac8-e9f6-4765-a842-f1f5d2501351}")),
            UnicodeString::from_static_nul(wch!("npcap_wifi")),
        )
    } else {
        (
            UnicodeString::from_static_nul(wch!("Npcap Packet Driver (NPCAP)")),
            UnicodeString::from_static_nul(wch!("{7daf2ac8-e9f6-4765-a842-f1f5d2501341}")),
            UnicodeString::from_static_nul(wch!("npcap")),
        )
    };

    NdisFilterDriverCharacteristics {
        header: NdisObjectHeader {
            obj_type: NDIS_OBJECT_TYPE_FILTER_DRIVER_CHARACTERISTICS,
            revision,
            size,
        },
        major_ndis_version: ((ndis_version >> 16) & 0xff) as u8,
        minor_ndis_version: (ndis_version & 0xff) as u8,
        major_driver_version: npcap_common::defs::WINPCAP_MINOR as u8,
        minor_driver_version: npcap_common::defs::WINPCAP_REV as u8,
        flags: 0,
        friendly_name: friendly,
        unique_name: unique,
        service_name: service,
        set_options_handler: ptr::null_mut(),
        set_filter_module_options_handler: ptr::null_mut(),
        attach_handler: Some(npf_attach_adapter),
        detach_handler: Some(npf_detach_adapter),
        restart_handler: Some(npf_restart),
        pause_handler: Some(npf_pause),
        send_nbl_handler: Some(npf_send_ex),
        send_nbl_complete_handler: Some(npf_send_complete_ex),
        cancel_send_nbl_handler: ptr::null_mut(),
        receive_nbl_handler: Some(npf_tap_ex),
        return_nbl_handler: Some(npf_return_ex),
        oid_request_handler: Some(npf_oid_request),
        oid_request_complete_handler: Some(npf_oid_request_complete),
        cancel_oid_request_handler: ptr::null_mut(),
        device_pnp_event_notify_handler: ptr::null_mut(),
        net_pnp_event_handler: ptr::null_mut(),
        status_handler: ptr::null_mut(),
        direct_oid_request_handler: ptr::null_mut(),
        direct_oid_request_complete_handler: ptr::null_mut(),
        cancel_direct_oid_request_handler: ptr::null_mut(),
        sync_oid_request_handler: ptr::null_mut(),
        sync_oid_request_complete_handler: ptr::null_mut(),
    }
}

/// Find a matching attached `FilterModule` by adapter GUID or loopback flag.
unsafe fn find_filter_module(ext: &mut DriverExtension, file_name: &[u16]) -> *mut FilterModule {
    if file_name.is_empty() {
        return ptr::null_mut();
    }
    let want_loopback = is_loopback_name_utf16(file_name);
    let want_guid = extract_guid_utf16(file_name);

    let irql = unsafe { KeAcquireSpinLockRaiseToDpc(&mut ext.global_lock) };
    let mut found = ptr::null_mut();
    for &fm_ptr in &ext.modules {
        if fm_ptr.is_null() {
            continue;
        }
        let fm = unsafe { &*fm_ptr };
        if want_loopback && fm.is_loopback {
            found = fm_ptr;
            break;
        }
        if let (Some(wg), Some(hg)) = (want_guid, extract_guid_utf16(&fm.adapter_name)) {
            if eq_ignore_ascii_case_utf16(wg, hg) {
                found = fm_ptr;
                break;
            }
        }
    }
    unsafe { KeReleaseSpinLock(&mut ext.global_lock, irql) };
    found
}

/// Tap incoming/outgoing NBLs through all attached `OpenInstance` BPF filters.
unsafe fn tap_nbls(filt_mod: &mut FilterModule, nbls: *mut NetBufferList, is_send: bool) {
    let ext = match unsafe { ext() } {
        Some(e) => e,
        None => return,
    };

    let irql = unsafe { KeAcquireSpinLockRaiseToDpc(&mut filt_mod.opens_lock) };
    let mut nbl = nbls;
    while !nbl.is_null() {
        let mut nb = unsafe { nbl_first_nb(nbl) };
        while !nb.is_null() {
            let wire_len = unsafe { nb_data_length(nb) };
            for &open_ptr in &filt_mod.opens {
                if open_ptr.is_null() {
                    continue;
                }
                let open = unsafe { &mut *open_ptr };
                if is_send && open.skip_sent_packets {
                    continue;
                }
                let o_irql = unsafe { KeAcquireSpinLockRaiseToDpc(&mut open.lock) };
                open.counters.received = open.counters.received.wrapping_add(1);

                // Extract 802.1Q VLAN tag from header bytes if present for BPF extensions.
                let mut hdr_probe = [0u8; 18];
                let probe_n = unsafe { copy_nb_to_slice(nb, &mut hdr_probe) };
                let vlan_meta = if let Some((pcp, dei, vid, _inner)) = parse_vlan_tag(&hdr_probe[..probe_n]) {
                    VlanMetadata {
                        present: true,
                        user_priority: pcp,
                        canonical_format_id: dei,
                        vlan_id: vid,
                    }
                } else {
                    VlanMetadata::default()
                };

                let reader = unsafe { NetBufferReader::new(nb, vlan_meta) };
                let cap_req = if open.bpf_program.is_empty() {
                    wire_len
                } else {
                    bpf_filter(&open.bpf_program, &reader)
                };

                if cap_req > 0 {
                    if !open.mode_capt {
                        open.counters.record_stat(wire_len);
                    } else if open.counters.size > 0 {
                        let cap_len = cap_req.min(wire_len);
                        if open.counters.try_reserve(cap_len) {
                            let mut data = Vec::new();
                            if data.try_reserve_exact(cap_len as usize).is_ok() {
                                data.resize(cap_len as usize, 0);
                                let copied = unsafe { copy_nb_to_slice(nb, &mut data) };
                                data.truncate(copied);
                                let ts = open.current_timestamp(ext.perf_freq);
                                open.queue.push_back(CapturedPacket {
                                    tstamp: ts,
                                    orig_len: wire_len,
                                    data,
                                });
                                if open.counters.should_signal_read() {
                                    open.signal_event();
                                }
                            } else {
                                open.counters.release(cap_len);
                                open.counters.resource_dropped =
                                    open.counters.resource_dropped.wrapping_add(1);
                            }
                        }
                    }
                }
                unsafe { KeReleaseSpinLock(&mut open.lock, o_irql) };
            }
            nb = unsafe { nb_next(nb) };
        }
        nbl = unsafe { nbl_next(nbl) };
    }
    unsafe { KeReleaseSpinLock(&mut filt_mod.opens_lock, irql) };

    let mut _lh = [0u8; ETHER_HDR_LEN];
    let _ = build_loopback_header(true, ext.dlt_null, &mut _lh);
}

/// Transmit a single raw packet frame through `FilterModule::nbl_pool`.
unsafe fn send_single_frame(fm: &FilterModule, payload: &[u8]) -> NTSTATUS {
    if fm.paused || fm.nbl_pool.is_null() || payload.is_empty() {
        return STATUS_INVALID_DEVICE_REQUEST;
    }

    let mut owned = Vec::new();
    if owned.try_reserve_exact(payload.len()).is_err() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    owned.extend_from_slice(payload);
    let buf_len = owned.len();
    let buf_cap = owned.capacity();
    let buf_ptr = owned.as_mut_ptr();
    core::mem::forget(owned);

    let mdl = unsafe { IoAllocateMdl(buf_ptr.cast(), buf_len as u32, FALSE, FALSE, ptr::null_mut()) };
    if mdl.is_null() {
        unsafe { drop(Vec::from_raw_parts(buf_ptr, buf_len, buf_cap)) };
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    unsafe { MmBuildMdlForNonPagedPool(mdl) };

    let nbl = unsafe {
        NdisAllocateNetBufferAndNetBufferList(fm.nbl_pool, 0, 0, mdl, 0, buf_len)
    };
    if nbl.is_null() {
        unsafe {
            IoFreeMdl(mdl);
            drop(Vec::from_raw_parts(buf_ptr, buf_len, buf_cap));
        }
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    let ctx = Box::into_raw(Box::new(TxContext {
        mdl,
        buf_ptr,
        buf_len,
        buf_cap,
    }));
    unsafe {
        nbl_set_source_handle(nbl, fm.adapter_handle);
        nbl_protocol_reserved_set(nbl, 0, TX_MAGIC as PVOID);
        nbl_protocol_reserved_set(nbl, 1, ctx.cast());
        NdisFSendNetBufferLists(fm.adapter_handle, nbl, 0, 0);
    }
    STATUS_SUCCESS
}

/// Forward an OID query or set synchronously to the underlying miniport.
unsafe fn do_internal_oid_request(
    fm: &FilterModule,
    is_set: bool,
    oid: u32,
    buf_ptr: PVOID,
    buf_len: u32,
) -> (NDIS_STATUS, u32) {
    if fm.paused || fm.adapter_handle.is_null() {
        return (NDIS_STATUS_ADAPTER_REMOVED, 0);
    }
    let mut pending = Box::new(PendingOid {
        event: unsafe { core::mem::zeroed() },
        status: NDIS_STATUS_FAILURE,
    });
    unsafe { KeInitializeEvent(&mut pending.event, NOTIFICATION_EVENT, FALSE) };
    let pending_ptr = (&mut *pending as *mut PendingOid).cast::<core::ffi::c_void>();

    let mut req = NdisOidRequestBuf::zeroed();
    let req_type = if is_set {
        NDIS_REQUEST_SET_INFORMATION
    } else {
        NDIS_REQUEST_QUERY_INFORMATION
    };
    unsafe { req.init(req_type, oid, buf_ptr, buf_len, pending_ptr, INTERNAL_OID_MAGIC) };

    let mut st = unsafe { NdisFOidRequest(fm.adapter_handle, req.raw.as_mut_ptr().cast()) };
    if st == NDIS_STATUS_PENDING {
        unsafe {
            KeWaitForSingleObject(
                (&mut pending.event as *mut KEvent).cast(),
                0,
                0,
                FALSE,
                ptr::null(),
            );
        }
        st = pending.status;
    }
    let processed = unsafe { req.bytes_processed() }.max(unsafe { req.bytes_needed() }.min(buf_len));
    (st, processed)
}

// ---------- NDIS 6.x LWF Callbacks ----------

unsafe extern "system" fn npf_attach_adapter(
    ndis_filter_handle: NDIS_HANDLE,
    _filter_driver_context: NDIS_HANDLE,
    attach_parameters: PVOID,
) -> NDIS_STATUS {
    let ext = match unsafe { ext() } {
        Some(e) => e,
        None => return NDIS_STATUS_FAILURE,
    };

    let mut adapter_name = Vec::new();
    let mut media_type = 0u32;
    if !attach_parameters.is_null() {
        let name_ptr = unsafe { attach_filter_module_guid_name(attach_parameters) };
        if !name_ptr.is_null() {
            let us = unsafe { &*name_ptr };
            if !us.buffer.is_null() && us.length > 0 {
                let s = unsafe { slice::from_raw_parts(us.buffer, (us.length / 2) as usize) };
                if adapter_name.try_reserve_exact(s.len()).is_ok() {
                    adapter_name.extend_from_slice(s);
                }
            }
        }
        media_type = unsafe { attach_media_type(attach_parameters) };
    }

    let pool_params = NetBufferListPoolParameters {
        header: NdisObjectHeader {
            obj_type: NDIS_OBJECT_TYPE_DEFAULT,
            revision: NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1,
            size: size_of::<NetBufferListPoolParameters>() as u16,
        },
        protocol_id: NDIS_PROTOCOL_ID_DEFAULT,
        f_allocate_net_buffer: TRUE,
        context_size: 0,
        pool_tag: NPF_PACKET_DATA_TAG,
        data_size: 0,
    };
    let nbl_pool = unsafe { NdisAllocateNetBufferListPool(ndis_filter_handle, &pool_params) };

    let fm = Box::into_raw(Box::new(FilterModule::new(
        ndis_filter_handle,
        nbl_pool,
        adapter_name,
        media_type,
        false,
    )));

    #[repr(C)]
    struct NdisFilterAttributes {
        header: NdisObjectHeader,
        flags: u32,
    }
    let attrs = NdisFilterAttributes {
        header: NdisObjectHeader {
            obj_type: 0x8D,
            revision: 1,
            size: size_of::<NdisFilterAttributes>() as u16,
        },
        flags: 0,
    };
    let status = unsafe {
        NdisFSetAttributes(
            ndis_filter_handle,
            fm.cast(),
            (&attrs as *const NdisFilterAttributes as *mut NdisFilterAttributes).cast(),
        )
    };
    if status != NDIS_STATUS_SUCCESS {
        if !nbl_pool.is_null() {
            unsafe { NdisFreeNetBufferListPool(nbl_pool) };
        }
        unsafe { drop(Box::from_raw(fm)) };
        return status;
    }

    let irql = unsafe { KeAcquireSpinLockRaiseToDpc(&mut ext.global_lock) };
    ext.modules.push(fm);
    unsafe { KeReleaseSpinLock(&mut ext.global_lock, irql) };
    NDIS_STATUS_SUCCESS
}

unsafe extern "system" fn npf_detach_adapter(filter_module_context: NDIS_HANDLE) {
    if filter_module_context.is_null() {
        return;
    }
    let fm_ptr = filter_module_context.cast::<FilterModule>();
    if let Some(ext) = unsafe { ext() } {
        let irql = unsafe { KeAcquireSpinLockRaiseToDpc(&mut ext.global_lock) };
        ext.modules.retain(|&m| m != fm_ptr);
        unsafe { KeReleaseSpinLock(&mut ext.global_lock, irql) };
    }
    let fm = unsafe { &mut *fm_ptr };
    let irql = unsafe { KeAcquireSpinLockRaiseToDpc(&mut fm.opens_lock) };
    for &open_ptr in &fm.opens {
        if !open_ptr.is_null() {
            unsafe { (*open_ptr).filt_mod = ptr::null_mut() };
        }
    }
    fm.opens.clear();
    unsafe { KeReleaseSpinLock(&mut fm.opens_lock, irql) };

    if !fm.nbl_pool.is_null() {
        unsafe { NdisFreeNetBufferListPool(fm.nbl_pool) };
    }
    unsafe { drop(Box::from_raw(fm_ptr)) };
}

unsafe extern "system" fn npf_restart(
    filter_module_context: NDIS_HANDLE,
    _restart_parameters: PVOID,
) -> NDIS_STATUS {
    if !filter_module_context.is_null() {
        unsafe { (*filter_module_context.cast::<FilterModule>()).paused = false };
    }
    NDIS_STATUS_SUCCESS
}

unsafe extern "system" fn npf_pause(
    filter_module_context: NDIS_HANDLE,
    _pause_parameters: PVOID,
) -> NDIS_STATUS {
    if !filter_module_context.is_null() {
        unsafe { (*filter_module_context.cast::<FilterModule>()).paused = true };
    }
    NDIS_STATUS_SUCCESS
}

unsafe extern "system" fn npf_send_ex(
    filter_module_context: NDIS_HANDLE,
    nbls: *mut NetBufferList,
    port_number: ULONG,
    send_flags: ULONG,
) {
    let fm = unsafe { &mut *filter_module_context.cast::<FilterModule>() };
    unsafe {
        tap_nbls(fm, nbls, true);
        NdisFSendNetBufferLists(fm.adapter_handle, nbls, port_number, send_flags);
    }
}

unsafe extern "system" fn npf_send_complete_ex(
    filter_module_context: NDIS_HANDLE,
    nbls: *mut NetBufferList,
    send_complete_flags: ULONG,
) {
    let fm = unsafe { &*filter_module_context.cast::<FilterModule>() };
    let mut cur = nbls;
    let mut pass_head: *mut NetBufferList = ptr::null_mut();
    let mut pass_tail: *mut NetBufferList = ptr::null_mut();

    while !cur.is_null() {
        let next = unsafe { nbl_next(cur) };
        let magic = unsafe { nbl_protocol_reserved_get(cur, 0) } as usize;
        if magic == TX_MAGIC && unsafe { nbl_source_handle(cur) } == fm.adapter_handle {
            let ctx_ptr = unsafe { nbl_protocol_reserved_get(cur, 1) } as *mut TxContext;
            unsafe {
                nbl_protocol_reserved_set(cur, 0, ptr::null_mut());
                nbl_protocol_reserved_set(cur, 1, ptr::null_mut());
                NdisFreeNetBufferList(cur);
            }
            if !ctx_ptr.is_null() {
                let ctx = unsafe { Box::from_raw(ctx_ptr) };
                unsafe {
                    if !ctx.mdl.is_null() {
                        IoFreeMdl(ctx.mdl);
                    }
                    drop(Vec::from_raw_parts(ctx.buf_ptr, ctx.buf_len, ctx.buf_cap));
                }
            }
        } else {
            unsafe { (cur as *mut *mut NetBufferList).write(ptr::null_mut()) };
            if pass_head.is_null() {
                pass_head = cur;
            } else {
                unsafe { (pass_tail as *mut *mut NetBufferList).write(cur) };
            }
            pass_tail = cur;
        }
        cur = next;
    }

    if !pass_head.is_null() {
        unsafe { NdisFSendNetBufferListsComplete(fm.adapter_handle, pass_head, send_complete_flags) };
    }
}

unsafe extern "system" fn npf_tap_ex(
    filter_module_context: NDIS_HANDLE,
    nbls: *mut NetBufferList,
    port_number: ULONG,
    number_of_nbls: ULONG,
    receive_flags: ULONG,
) {
    let fm = unsafe { &mut *filter_module_context.cast::<FilterModule>() };
    unsafe {
        tap_nbls(fm, nbls, false);
        NdisFIndicateReceiveNetBufferLists(
            fm.adapter_handle,
            nbls,
            port_number,
            number_of_nbls,
            receive_flags,
        );
    }
}

unsafe extern "system" fn npf_return_ex(
    filter_module_context: NDIS_HANDLE,
    nbls: *mut NetBufferList,
    return_flags: ULONG,
) {
    let fm = unsafe { &*filter_module_context.cast::<FilterModule>() };
    unsafe { NdisFReturnNetBufferLists(fm.adapter_handle, nbls, return_flags) };
}

unsafe extern "system" fn npf_oid_request(
    filter_module_context: NDIS_HANDLE,
    oid_request: *mut NdisOidRequest,
) -> NDIS_STATUS {
    let fm = unsafe { &*filter_module_context.cast::<FilterModule>() };
    let mut cloned: *mut NdisOidRequest = ptr::null_mut();
    let alloc_st = unsafe {
        NdisAllocateCloneOidRequest(
            fm.adapter_handle,
            oid_request,
            NDIS_CLONE_OID_TAG,
            &mut cloned,
        )
    };
    if alloc_st != NDIS_STATUS_SUCCESS || cloned.is_null() {
        return alloc_st;
    }
    unsafe {
        oid_source_reserved_set(cloned, 0, oid_request as usize);
        oid_source_reserved_set(cloned, 1, CLONE_OID_MAGIC);
        oid_set_request_id(cloned, oid_request_id(oid_request));
    }
    let st = unsafe { NdisFOidRequest(fm.adapter_handle, cloned) };
    if st != NDIS_STATUS_PENDING {
        unsafe { npf_oid_request_complete(filter_module_context, cloned, st) };
        return NDIS_STATUS_PENDING;
    }
    NDIS_STATUS_PENDING
}

unsafe extern "system" fn npf_oid_request_complete(
    filter_module_context: NDIS_HANDLE,
    oid_request: *mut NdisOidRequest,
    status: NDIS_STATUS,
) {
    if oid_request.is_null() {
        return;
    }
    let tag = unsafe { oid_source_reserved_get(oid_request, 1) };
    if tag == INTERNAL_OID_MAGIC {
        let ctx_ptr = unsafe { oid_source_reserved_get(oid_request, 0) } as *mut PendingOid;
        if !ctx_ptr.is_null() {
            let pending = unsafe { &mut *ctx_ptr };
            pending.status = status;
            unsafe { KeSetEvent(&mut pending.event, IO_NO_INCREMENT as i32, FALSE) };
        }
        return;
    }
    if tag == CLONE_OID_MAGIC {
        let orig = unsafe { oid_source_reserved_get(oid_request, 0) } as *mut NdisOidRequest;
        let fm = unsafe { &*filter_module_context.cast::<FilterModule>() };
        if !orig.is_null() {
            unsafe { oid_copy_completion(orig, oid_request) };
        }
        unsafe {
            oid_source_reserved_set(oid_request, 0, 0);
            oid_source_reserved_set(oid_request, 1, 0);
            NdisFreeCloneOidRequest(fm.adapter_handle, oid_request);
        }
        if !orig.is_null() {
            unsafe { NdisFOidRequestComplete(fm.adapter_handle, orig, status) };
        }
    }
}

// ---------- IRP Dispatch Helpers ----------

#[inline]
unsafe fn complete_irp(irp: *mut Irp, status: NTSTATUS, info: ULONG_PTR) -> NTSTATUS {
    unsafe {
        irp_set_io_status(irp, status, info);
        IofCompleteRequest(irp, IO_NO_INCREMENT);
    }
    status
}

#[inline]
unsafe fn get_open(irp: *mut Irp) -> Option<&'static mut OpenInstance> {
    let sp = unsafe { irp_current_stack(irp) };
    let fo = unsafe { stack_file_object(sp) };
    if fo.is_null() {
        return None;
    }
    let ctx = unsafe { file_object_fs_context(fo) } as *mut OpenInstance;
    if ctx.is_null() {
        return None;
    }
    let open = unsafe { &mut *ctx };
    if open.signature != OPEN_SIGNATURE {
        return None;
    }
    Some(open)
}

unsafe extern "system" fn npf_create(_dev: *mut DeviceObject, irp: *mut Irp) -> NTSTATUS {
    let ext = match unsafe { ext() } {
        Some(e) => e,
        None => return unsafe { complete_irp(irp, STATUS_INSUFFICIENT_RESOURCES, 0) },
    };
    let sp = unsafe { irp_current_stack(irp) };
    let fo = unsafe { stack_file_object(sp) };
    if fo.is_null() {
        return unsafe { complete_irp(irp, STATUS_INVALID_PARAMETER, 0) };
    }

    let pid = unsafe { PsGetCurrentProcessId() } as usize as u32;
    let open = Box::into_raw(Box::new(OpenInstance::new(ext.timestamp_mode, pid)));

    let fn_ptr = unsafe { file_object_file_name(fo) };
    if !fn_ptr.is_null() {
        let us = unsafe { &*fn_ptr };
        if !us.buffer.is_null() && us.length > 0 {
            let name_slice = unsafe { slice::from_raw_parts(us.buffer, (us.length / 2) as usize) };
            let fm_ptr = unsafe { find_filter_module(ext, name_slice) };
            if !fm_ptr.is_null() {
                let fm = unsafe { &mut *fm_ptr };
                let irql = unsafe { KeAcquireSpinLockRaiseToDpc(&mut fm.opens_lock) };
                fm.opens.push(open);
                unsafe { (*open).filt_mod = fm_ptr };
                unsafe { KeReleaseSpinLock(&mut fm.opens_lock, irql) };
            }
        }
    }

    let irql = unsafe { KeAcquireSpinLockRaiseToDpc(&mut ext.global_lock) };
    ext.all_opens.push(open);
    unsafe { KeReleaseSpinLock(&mut ext.global_lock, irql) };
    unsafe { file_object_set_fs_context(fo, open.cast()) };
    unsafe { complete_irp(irp, STATUS_SUCCESS, 0) }
}

unsafe extern "system" fn npf_cleanup(_dev: *mut DeviceObject, irp: *mut Irp) -> NTSTATUS {
    if let Some(open) = unsafe { get_open(irp) } {
        open.signal_event();
    }
    unsafe { complete_irp(irp, STATUS_SUCCESS, 0) }
}

unsafe extern "system" fn npf_close(_dev: *mut DeviceObject, irp: *mut Irp) -> NTSTATUS {
    let sp = unsafe { irp_current_stack(irp) };
    let fo = unsafe { stack_file_object(sp) };
    if let Some(open) = unsafe { get_open(irp) } {
        let open_ptr = open as *mut OpenInstance;
        if let Some(ext) = unsafe { ext() } {
            let irql = unsafe { KeAcquireSpinLockRaiseToDpc(&mut ext.global_lock) };
            ext.all_opens.retain(|&o| o != open_ptr);
            unsafe { KeReleaseSpinLock(&mut ext.global_lock, irql) };
        }
        if !open.filt_mod.is_null() {
            let fm = unsafe { &mut *open.filt_mod };
            let irql = unsafe { KeAcquireSpinLockRaiseToDpc(&mut fm.opens_lock) };
            fm.opens.retain(|&o| o != open_ptr);
            unsafe { KeReleaseSpinLock(&mut fm.opens_lock, irql) };
        }
        if !open.read_event.is_null() {
            unsafe { ObfDereferenceObject(open.read_event.cast()) };
            open.read_event = ptr::null_mut();
        }
        unsafe {
            file_object_set_fs_context(fo, ptr::null_mut());
            drop(Box::from_raw(open_ptr));
        }
    }
    unsafe { complete_irp(irp, STATUS_SUCCESS, 0) }
}

unsafe extern "system" fn npf_read(_dev: *mut DeviceObject, irp: *mut Irp) -> NTSTATUS {
    let open = match unsafe { get_open(irp) } {
        Some(o) => o,
        None => return unsafe { complete_irp(irp, STATUS_INVALID_HANDLE, 0) },
    };
    let sp = unsafe { irp_current_stack(irp) };
    let available = unsafe { stack_read_len(sp) } as usize;
    let mdl = unsafe { irp_mdl_address(irp) };
    if mdl.is_null() {
        return unsafe { complete_irp(irp, STATUS_INSUFFICIENT_RESOURCES, 0) };
    }
    let dst_ptr = unsafe { mm_get_system_address_for_mdl_safe(mdl) };
    if dst_ptr.is_null() {
        return unsafe { complete_irp(irp, STATUS_INSUFFICIENT_RESOURCES, 0) };
    }
    let dst = unsafe { slice::from_raw_parts_mut(dst_ptr, available) };
    let perf_freq = unsafe { ext().map(|e| e.perf_freq).unwrap_or(1) };

    let irql = unsafe { KeAcquireSpinLockRaiseToDpc(&mut open.lock) };
    open.clear_event();

    if !open.mode_capt {
        let needed = BPF_HDR_SIZE + 2 * size_of::<i64>();
        if available < needed {
            unsafe { KeReleaseSpinLock(&mut open.lock, irql) };
            return unsafe { complete_irp(irp, STATUS_BUFFER_TOO_SMALL, needed) };
        }
        let (pkts, bytes) = open.counters.take_stats();
        let mut payload = [0u8; 16];
        payload[0..8].copy_from_slice(&pkts.to_le_bytes());
        payload[8..16].copy_from_slice(&bytes.to_le_bytes());
        let ts = open.current_timestamp(perf_freq);
        let written = write_bpf_packet(dst, ts, &payload, 16).unwrap_or(0);
        unsafe { KeReleaseSpinLock(&mut open.lock, irql) };
        return unsafe { complete_irp(irp, STATUS_SUCCESS, written) };
    }

    if open.counters.size == 0 {
        unsafe { KeReleaseSpinLock(&mut open.lock, irql) };
        return unsafe { complete_irp(irp, STATUS_UNSUCCESSFUL, 0) };
    }

    let mut copied = 0usize;
    while available > copied + BPF_HDR_SIZE {
        let pkt = match open.queue.pop_front() {
            Some(p) => p,
            None => break,
        };
        let obj_size = BPF_HDR_SIZE + pkt.data.len();
        if obj_size > available - copied && copied > 0 {
            open.queue.push_front(pkt);
            break;
        }
        if let Some(n) = write_bpf_packet(&mut dst[copied..], pkt.tstamp, &pkt.data, pkt.orig_len) {
            open.counters.release(pkt.data.len() as u32);
            copied += n;
        } else {
            break;
        }
    }
    unsafe { KeReleaseSpinLock(&mut open.lock, irql) };
    unsafe { complete_irp(irp, STATUS_SUCCESS, copied) }
}

unsafe extern "system" fn npf_write(_dev: *mut DeviceObject, irp: *mut Irp) -> NTSTATUS {
    let open = match unsafe { get_open(irp) } {
        Some(o) => o,
        None => return unsafe { complete_irp(irp, STATUS_INVALID_HANDLE, 0) },
    };
    let fm = match unsafe { open.filt_mod.as_ref() } {
        Some(f) => f,
        None => return unsafe { complete_irp(irp, STATUS_INVALID_DEVICE_REQUEST, 0) },
    };
    let sp = unsafe { irp_current_stack(irp) };
    let len = unsafe { stack_write_len(sp) } as usize;
    let mdl = unsafe { irp_mdl_address(irp) };
    if mdl.is_null() || len == 0 {
        return unsafe { complete_irp(irp, STATUS_INVALID_PARAMETER, 0) };
    }
    let src_ptr = unsafe { mm_get_system_address_for_mdl_safe(mdl) };
    if src_ptr.is_null() {
        return unsafe { complete_irp(irp, STATUS_INSUFFICIENT_RESOURCES, 0) };
    }
    let frame = unsafe { slice::from_raw_parts(src_ptr, len) };

    let repeats = open.nwrites.max(1);
    for _ in 0..repeats {
        let st = unsafe { send_single_frame(fm, frame) };
        if st < 0 {
            return unsafe { complete_irp(irp, st, 0) };
        }
    }
    unsafe { complete_irp(irp, STATUS_SUCCESS, len) }
}

unsafe extern "system" fn npf_io_control(_dev: *mut DeviceObject, irp: *mut Irp) -> NTSTATUS {
    let open = match unsafe { get_open(irp) } {
        Some(o) => o,
        None => return unsafe { complete_irp(irp, STATUS_INVALID_HANDLE, 0) },
    };
    if unsafe { irp_is_cancelled(irp) } {
        return unsafe { complete_irp(irp, STATUS_CANCELLED, 0) };
    }
    let sp = unsafe { irp_current_stack(irp) };
    let (in_len, out_len, code) = unsafe { stack_dic(sp) };
    let sys_buf = unsafe { irp_system_buffer(irp) };

    if method_from_ctl_code(code) != METHOD_BUFFERED || sys_buf.is_null() || in_len + out_len == 0 {
        return unsafe { complete_irp(irp, STATUS_INVALID_PARAMETER, 0) };
    }

    let mut info: ULONG_PTR = 0;
    let status = match code {
        BIOCSENDPACKETSSYNC | BIOCSENDPACKETSNOSYNC => {
            if let Some(fm) = unsafe { open.filt_mod.as_ref() } {
                let buf = unsafe { slice::from_raw_parts(sys_buf as *const u8, in_len as usize) };
                let mut sent_bytes = 0usize;
                let mut st = STATUS_SUCCESS;
                for (_hdr, payload) in DumpPacketIter::new(buf) {
                    let s = unsafe { send_single_frame(fm, payload) };
                    if s < 0 {
                        st = s;
                        break;
                    }
                    sent_bytes += payload.len();
                }
                info = sent_bytes;
                st
            } else {
                STATUS_INVALID_DEVICE_REQUEST
            }
        }
        BIOCSETOID | BIOCQUERYOID => {
            let is_set = code == BIOCSETOID;
            if let Some(fm) = unsafe { open.filt_mod.as_ref() } {
                if in_len < 12 || (!is_set && out_len < 12) {
                    STATUS_BUFFER_TOO_SMALL
                } else {
                    let hdr = unsafe { slice::from_raw_parts_mut(sys_buf as *mut u32, 2) };
                    let oid = hdr[0];
                    let data_len = hdr[1];
                    let max_len = (if is_set { in_len } else { out_len }).saturating_sub(8);
                    if data_len > max_len {
                        STATUS_BUFFER_TOO_SMALL
                    } else {
                        let data_ptr = unsafe { (sys_buf as *mut u8).add(8) }.cast();
                        let (nst, processed) =
                            unsafe { do_internal_oid_request(fm, is_set, oid, data_ptr, data_len) };
                        if nst == NDIS_STATUS_SUCCESS {
                            hdr[1] = processed;
                            info = 8 + processed as usize;
                            STATUS_SUCCESS
                        } else {
                            nst
                        }
                    }
                }
            } else {
                STATUS_INVALID_DEVICE_REQUEST
            }
        }
        BIOCSETBUFFERSIZE => {
            if in_len < 4 {
                STATUS_BUFFER_TOO_SMALL
            } else {
                let dim = unsafe { *(sys_buf as *const u32) };
                if dim > NPF_MAX_BUFFER_SIZE {
                    STATUS_INVALID_PARAMETER
                } else {
                    let irql = unsafe { KeAcquireSpinLockRaiseToDpc(&mut open.lock) };
                    open.queue.clear();
                    open.counters.set_buffer_size(dim);
                    unsafe { KeReleaseSpinLock(&mut open.lock, irql) };
                    info = 4;
                    STATUS_SUCCESS
                }
            }
        }
        BIOCSMODE => {
            if in_len < 4 {
                STATUS_BUFFER_TOO_SMALL
            } else {
                let mode = unsafe { *(sys_buf as *const u32) };
                if mode & !SUPPORTED_MODES != 0 {
                    STATUS_INVALID_PARAMETER
                } else {
                    let irql = unsafe { KeAcquireSpinLockRaiseToDpc(&mut open.lock) };
                    open.mode_capt = (mode & MODE_STAT) == 0;
                    if mode & MODE_SENDTORX != 0 {
                        open.send_to_rx = true;
                    }
                    if mode & MODE_SENDTORX_CLEAR != 0 {
                        open.send_to_rx = false;
                    }
                    open.nano = (mode & MODE_NANO) != 0;
                    open.queue.clear();
                    open.counters.reset_contents();
                    unsafe { KeReleaseSpinLock(&mut open.lock, irql) };
                    info = 4;
                    STATUS_SUCCESS
                }
            }
        }
        BIOCSWRITEREP => {
            if in_len < 4 {
                STATUS_BUFFER_TOO_SMALL
            } else {
                open.nwrites = unsafe { *(sys_buf as *const u32) };
                info = 4;
                STATUS_SUCCESS
            }
        }
        BIOCSMINTOCOPY => {
            if in_len < 4 {
                STATUS_BUFFER_TOO_SMALL
            } else {
                open.counters.min_to_copy = unsafe { *(sys_buf as *const u32) };
                info = 4;
                STATUS_SUCCESS
            }
        }
        BIOCISETLOBBEH => {
            if in_len < 4 {
                STATUS_BUFFER_TOO_SMALL
            } else {
                let beh = unsafe { *(sys_buf as *const u32) };
                match beh {
                    NPF_DISABLE_LOOPBACK => {
                        open.skip_sent_packets = true;
                        info = 4;
                        STATUS_SUCCESS
                    }
                    NPF_ENABLE_LOOPBACK => {
                        open.skip_sent_packets = false;
                        info = 4;
                        STATUS_SUCCESS
                    }
                    _ => STATUS_INVALID_PARAMETER,
                }
            }
        }
        BIOCSETF => {
            let insn_sz = size_of::<BpfInsn>();
            if in_len == 0 {
                let irql = unsafe { KeAcquireSpinLockRaiseToDpc(&mut open.lock) };
                open.bpf_program.clear();
                open.queue.clear();
                open.counters.reset_contents();
                unsafe { KeReleaseSpinLock(&mut open.lock, irql) };
                STATUS_SUCCESS
            } else if (in_len as usize) % insn_sz != 0
                || (in_len as usize) / insn_sz > BPF_MAXINSNS
            {
                STATUS_INVALID_PARAMETER
            } else {
                let count = (in_len as usize) / insn_sz;
                let insns = unsafe { slice::from_raw_parts(sys_buf as *const BpfInsn, count) };
                if !bpf_validate(insns) {
                    STATUS_INVALID_PARAMETER
                } else {
                    let mut owned = Vec::new();
                    if owned.try_reserve_exact(count).is_ok() {
                        owned.extend_from_slice(insns);
                        let irql = unsafe { KeAcquireSpinLockRaiseToDpc(&mut open.lock) };
                        open.bpf_program = owned;
                        open.queue.clear();
                        open.counters.reset_contents();
                        unsafe { KeReleaseSpinLock(&mut open.lock, irql) };
                        info = in_len as usize;
                        STATUS_SUCCESS
                    } else {
                        STATUS_INSUFFICIENT_RESOURCES
                    }
                }
            }
        }
        BIOCGSTATS => {
            if out_len < size_of::<BpfStat>() as u32 {
                STATUS_BUFFER_TOO_SMALL
            } else {
                let irql = unsafe { KeAcquireSpinLockRaiseToDpc(&mut open.lock) };
                let stat = BpfStat {
                    bs_recv: open.counters.received,
                    bs_drop: open.counters.dropped,
                    ps_ifdrop: 0,
                    bs_capt: open.counters.accepted,
                };
                unsafe { KeReleaseSpinLock(&mut open.lock, irql) };
                unsafe { *(sys_buf as *mut BpfStat) = stat };
                info = size_of::<BpfStat>();
                STATUS_SUCCESS
            }
        }
        BIOCSETEVENTHANDLE => {
            let is_wow64 = unsafe { IoIs32bitProcess(irp) } != 0;
            let expected = if is_wow64 { 4 } else { size_of::<HANDLE>() as u32 };
            if in_len < expected {
                STATUS_BUFFER_TOO_SMALL
            } else {
                let raw_handle: HANDLE = if is_wow64 {
                    (unsafe { *(sys_buf as *const u32) } as usize) as HANDLE
                } else {
                    unsafe { *(sys_buf as *const HANDLE) }
                };
                let mut event_obj: PVOID = ptr::null_mut();
                let st = unsafe {
                    ObReferenceObjectByHandle(
                        raw_handle,
                        EVENT_MODIFY_STATE,
                        ExEventObjectType,
                        irp_requestor_mode(irp),
                        &mut event_obj,
                        ptr::null_mut(),
                    )
                };
                if st >= 0 {
                    if !open.read_event.is_null() {
                        unsafe { ObfDereferenceObject(open.read_event.cast()) };
                    }
                    open.read_event = event_obj.cast();
                    info = expected as usize;
                    STATUS_SUCCESS
                } else {
                    st
                }
            }
        }
        BIOCSTIMESTAMPMODE => {
            if in_len < 4 {
                STATUS_BUFFER_TOO_SMALL
            } else {
                let mode = unsafe { *(sys_buf as *const u32) };
                if timestamp_mode_supported(mode) {
                    open.timestamp_mode = mode;
                    info = 4;
                    STATUS_SUCCESS
                } else {
                    STATUS_NOT_SUPPORTED
                }
            }
        }
        BIOCGTIMESTAMPMODES => {
            let needed = (1 + SUPPORTED_TIMESTAMP_MODES.len()) * 4;
            if (out_len as usize) < needed {
                STATUS_BUFFER_TOO_SMALL
            } else {
                let out = unsafe {
                    slice::from_raw_parts_mut(sys_buf as *mut u32, 1 + SUPPORTED_TIMESTAMP_MODES.len())
                };
                out[0] = SUPPORTED_TIMESTAMP_MODES.len() as u32;
                out[1..].copy_from_slice(&SUPPORTED_TIMESTAMP_MODES);
                info = needed;
                STATUS_SUCCESS
            }
        }
        BIOCGETINFO => handle_get_info(open, sys_buf, in_len, out_len, &mut info),
        BIOCGETPIDS => {
            if (out_len as usize) < 4 {
                STATUS_BUFFER_TOO_SMALL
            } else if let Some(ext) = unsafe { ext() } {
                let max_pids = ((out_len as usize) / 4).saturating_sub(1);
                let out = unsafe { slice::from_raw_parts_mut(sys_buf as *mut u32, max_pids + 1) };
                let irql = unsafe { KeAcquireSpinLockRaiseToDpc(&mut ext.global_lock) };
                let mut count = 0usize;
                for &op in &ext.all_opens {
                    if op.is_null() || count >= max_pids {
                        continue;
                    }
                    let pid = unsafe { (*op).user_pid };
                    if pid != 0 && !out[1..1 + count].contains(&pid) {
                        out[1 + count] = pid;
                        count += 1;
                    }
                }
                unsafe { KeReleaseSpinLock(&mut ext.global_lock, irql) };
                out[0] = count as u32;
                info = (1 + count) * 4;
                STATUS_SUCCESS
            } else {
                STATUS_UNSUCCESSFUL
            }
        }
        _ => STATUS_INVALID_DEVICE_REQUEST,
    };

    unsafe { complete_irp(irp, status, info) }
}

fn handle_get_info(
    open: &OpenInstance,
    sys_buf: PVOID,
    in_len: u32,
    out_len: u32,
    info: &mut ULONG_PTR,
) -> NTSTATUS {
    if in_len < 12 || out_len < 12 {
        return STATUS_BUFFER_TOO_SMALL;
    }
    let words = unsafe { slice::from_raw_parts_mut(sys_buf as *mut u32, 3) };
    let id = words[0];
    let data_len = words[1] as usize;
    if 8 + data_len > out_len as usize || data_len < 4 {
        return STATUS_BUFFER_TOO_SMALL;
    }
    let ext = match unsafe { ext() } {
        Some(e) => e,
        None => return STATUS_UNSUCCESSFUL,
    };
    let data_ptr = unsafe { (sys_buf as *mut u8).add(8) };

    match id {
        NPF_GETINFO_VERSION => {
            unsafe { *(data_ptr as *mut u32) = NPF_DRIVER_VERSION_ULONG };
            *info = 12;
            STATUS_SUCCESS
        }
        NPF_GETINFO_CONFIG => {
            let mut cfg = NPF_CONFIG_INJECT;
            if ext.admin_only {
                cfg |= NPF_CONFIG_ADMINONLY;
            }
            if ext.dlt_null {
                cfg |= NPF_CONFIG_DLTNULL;
            }
            if ext.dot11_support {
                cfg |= NPF_CONFIG_WIFI;
            }
            if ext.loopback_support {
                cfg |= NPF_CONFIG_LOOPBACK;
            }
            if ext.test_mode {
                cfg |= NPF_CONFIG_TESTMODE;
            }
            unsafe { *(data_ptr as *mut u32) = cfg };
            *info = 12;
            STATUS_SUCCESS
        }
        NPF_GETINFO_BPFEXT => {
            unsafe { *(data_ptr as *mut u32) = NPCAP_AD_MAX as u32 };
            *info = 12;
            STATUS_SUCCESS
        }
        NPF_GETINFO_MODES => {
            unsafe { *(data_ptr as *mut u32) = SUPPORTED_MODES };
            *info = 12;
            STATUS_SUCCESS
        }
        NPF_GETINFO_STATS => {
            let sub = unsafe { *(data_ptr as *const u32) };
            let out = unsafe { slice::from_raw_parts_mut(data_ptr as *mut u16, 2) };
            if let Some(fm) = unsafe { open.filt_mod.as_ref() } {
                match sub {
                    NPF_STATSINFO_RECVTIMES => out.copy_from_slice(&fm.time_in_recv),
                    NPF_STATSINFO_SENDTIMES => out.copy_from_slice(&fm.time_in_send),
                    NPF_STATSINFO_DPCTIMES => out.copy_from_slice(&fm.time_at_dpc),
                    _ => return STATUS_INVALID_PARAMETER,
                }
            } else {
                out.copy_from_slice(&[0, 0]);
            }
            *info = 12;
            STATUS_SUCCESS
        }
        NPF_GETINFO_MODDBG => {
            let sub = unsafe { *(data_ptr as *const u32) };
            let fm = match unsafe { open.filt_mod.as_ref() } {
                Some(f) => f,
                None => return STATUS_INVALID_DEVICE_REQUEST,
            };
            let val = match sub {
                NPF_MODDBG_PF_SUPPORTED => fm.packet_filter_supported,
                NPF_MODDBG_PF_MY => fm.packet_filter_my,
                NPF_MODDBG_PF_HIGHER => fm.packet_filter_higher,
                NPF_MODDBG_LA_MY | NPF_MODDBG_LA_HIGHER => 0,
                NPF_MODDBG_BITS => {
                    (fm.is_loopback as u32)
                        | ((fm.is_wifi as u32) << 1)
                        | ((fm.paused as u32) << 2)
                        | (fm.media_type << 8)
                }
                NPF_MODDBG_MAXFRAME => fm.max_frame_size,
                NPF_MODDBG_NUMOPENS => fm.opens.len() as u32,
                _ => return STATUS_INVALID_PARAMETER,
            };
            unsafe { *(data_ptr as *mut u32) = val };
            *info = 12;
            STATUS_SUCCESS
        }
        _ => STATUS_INVALID_PARAMETER,
    }
}

// ---------- DriverEntry & Unload ----------

unsafe fn record_entry_diag(step: u32, status: NTSTATUS) {
    let path = wch!("\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\npcap\\Parameters");
    let mut s = step;
    let mut st = status as u32;
    let _ = unsafe {
        RtlWriteRegistryValue(
            RTL_REGISTRY_ABSOLUTE,
            path.as_ptr(),
            wch!("LastEntryStep").as_ptr(),
            REG_DWORD,
            (&mut s as *mut u32).cast(),
            size_of::<u32>() as u32,
        )
    };
    let _ = unsafe {
        RtlWriteRegistryValue(
            RTL_REGISTRY_ABSOLUTE,
            path.as_ptr(),
            wch!("LastEntryStatus").as_ptr(),
            REG_DWORD,
            (&mut st as *mut u32).cast(),
            size_of::<u32>() as u32,
        )
    };
}

#[no_mangle]
pub unsafe extern "system" fn DriverEntry(
    driver_object: *mut DriverObject,
    registry_path: *const UnicodeString,
) -> NTSTATUS {
    let mut freq = LargeInteger::default();
    let _ = unsafe { KeQueryPerformanceCounter(&mut freq) };

    let mut global_lock = 0usize;
    unsafe { KeInitializeSpinLock(&mut global_lock) };

    let mut ndis_ver = unsafe { NdisGetVersion() };
    unsafe { record_entry_diag(1, ndis_ver as NTSTATUS) };
    if ndis_ver < NDIS_RUNTIME_VERSION_620 {
        return NDIS_STATUS_BAD_VERSION;
    }
    if ndis_ver > NDIS_RUNTIME_VERSION_685 {
        ndis_ver = NDIS_RUNTIME_VERSION_685;
    }

    let mut drv_ext = Box::new(DriverExtension {
        device_object: ptr::null_mut(),
        filter_driver_handle: ptr::null_mut(),
        filter_driver_handle_wifi: ptr::null_mut(),
        ndis_version: ndis_ver,
        perf_freq: freq.quad_part.max(1),
        global_lock,
        modules: Vec::new(),
        all_opens: Vec::new(),
        wfp: WfpLoopbackState::new(),
        loopback_support: true,
        admin_only: false,
        dlt_null: true,
        dot11_support: false,
        test_mode: false,
        timestamp_mode: DEFAULT_TIMESTAMPMODE,
    });

    load_registry_config(registry_path, &mut drv_ext);

    let dev_name = UnicodeString::from_static_nul(wch!("\\Device\\NPCAP"));
    let sym_name = UnicodeString::from_static_nul(wch!("\\DosDevices\\NPCAP"));
    let sddl = UnicodeString::from_static_nul(wch!("D:P(A;;GA;;;SY)(A;;GA;;;BA)"));
    let class_guid = Guid::from_tuple((
        u32::from_le_bytes([
            GUID_CLASS_NPF[0],
            GUID_CLASS_NPF[1],
            GUID_CLASS_NPF[2],
            GUID_CLASS_NPF[3],
        ]),
        u16::from_le_bytes([GUID_CLASS_NPF[4], GUID_CLASS_NPF[5]]),
        u16::from_le_bytes([GUID_CLASS_NPF[6], GUID_CLASS_NPF[7]]),
        [
            GUID_CLASS_NPF[8],
            GUID_CLASS_NPF[9],
            GUID_CLASS_NPF[10],
            GUID_CLASS_NPF[11],
            GUID_CLASS_NPF[12],
            GUID_CLASS_NPF[13],
            GUID_CLASS_NPF[14],
            GUID_CLASS_NPF[15],
        ],
    ));

    let mut dev_obj: *mut DeviceObject = ptr::null_mut();
    let status = unsafe {
        IoCreateDeviceSecure(
            driver_object,
            0,
            &dev_name,
            wdk::FILE_DEVICE_TRANSPORT,
            FILE_DEVICE_SECURE_OPEN,
            FALSE,
            &sddl,
            &class_guid,
            &mut dev_obj,
        )
    };
    unsafe { record_entry_diag(2, status) };
    if status < 0 {
        return status;
    }

    unsafe { device_object_or_flags(dev_obj, DO_DIRECT_IO) };

    let sym_status = unsafe { IoCreateSymbolicLink(&sym_name, &dev_name) };
    unsafe { record_entry_diag(3, sym_status) };
    if sym_status < 0 {
        unsafe { IoDeleteDevice(dev_obj) };
        return sym_status;
    }
    drv_ext.device_object = dev_obj;

    unsafe {
        set_driver_unload(driver_object, Some(npf_unload));
        set_major_function(driver_object, IRP_MJ_CREATE, Some(npf_create));
        set_major_function(driver_object, IRP_MJ_CLOSE, Some(npf_close));
        set_major_function(driver_object, IRP_MJ_CLEANUP, Some(npf_cleanup));
        set_major_function(driver_object, IRP_MJ_READ, Some(npf_read));
        set_major_function(driver_object, IRP_MJ_WRITE, Some(npf_write));
        set_major_function(driver_object, IRP_MJ_DEVICE_CONTROL, Some(npf_io_control));
    }

    // Publish global extension before NdisFRegisterFilterDriver because NDIS
    // may invoke Attach synchronously before registration returns.
    let ext_ptr = Box::into_raw(drv_ext);
    unsafe { G_EXT = ext_ptr };
    let drv_ext = unsafe { &mut *ext_ptr };

    let fchars = build_lwf_characteristics(drv_ext.ndis_version, false);
    let mut filter_handle: NDIS_HANDLE = ptr::null_mut();
    let reg_st = unsafe {
        NdisFRegisterFilterDriver(
            driver_object,
            ext_ptr.cast(),
            &fchars,
            &mut filter_handle,
        )
    };
    unsafe { record_entry_diag(4, reg_st) };
    if reg_st != NDIS_STATUS_SUCCESS {
        unsafe {
            G_EXT = ptr::null_mut();
            drop(Box::from_raw(ext_ptr));
            IoDeleteSymbolicLink(&sym_name);
            IoDeleteDevice(dev_obj);
        }
        return reg_st;
    }
    drv_ext.filter_driver_handle = filter_handle;

    if drv_ext.dot11_support {
        let fchars_wifi = build_lwf_characteristics(drv_ext.ndis_version, true);
        let mut wifi_handle: NDIS_HANDLE = ptr::null_mut();
        if unsafe {
            NdisFRegisterFilterDriver(
                driver_object,
                ext_ptr.cast(),
                &fchars_wifi,
                &mut wifi_handle,
            )
        } == NDIS_STATUS_SUCCESS
        {
            drv_ext.filter_driver_handle_wifi = wifi_handle;
        }
    }

    if drv_ext.loopback_support {
        let wfp_st = unsafe { drv_ext.wfp.init(dev_obj) };
        unsafe { record_entry_diag(5, wfp_st) };
    }

    unsafe { record_entry_diag(6, STATUS_SUCCESS) };
    STATUS_SUCCESS
}

/// Invoked from WFP inbound IPv4/IPv6 loopback callouts to tap loopback NBLs
/// into any open handle bound to `\Device\NPCAP\Loopback`.
pub(crate) unsafe fn on_loopback_nbl(is_ipv4: bool, nbl: *mut NetBufferList) {
    let ext = match unsafe { ext() } {
        Some(e) => e,
        None => return,
    };
    let mut hdr_buf = [0u8; ETHER_HDR_LEN];
    let hdr_len = build_loopback_header(is_ipv4, ext.dlt_null, &mut hdr_buf);

    let irql = unsafe { KeAcquireSpinLockRaiseToDpc(&mut ext.global_lock) };
    for &open_ptr in &ext.all_opens {
        if open_ptr.is_null() {
            continue;
        }
        let open = unsafe { &mut *open_ptr };
        if let Some(fm) = unsafe { open.filt_mod.as_ref() } {
            if !fm.is_loopback {
                continue;
            }
        } else {
            continue;
        }

        let mut nb = unsafe { nbl_first_nb(nbl) };
        while !nb.is_null() {
            let ip_len = unsafe { nb_data_length(nb) } as usize;
            let total = hdr_len + ip_len;
            let o_irql = unsafe { KeAcquireSpinLockRaiseToDpc(&mut open.lock) };
            open.counters.received = open.counters.received.wrapping_add(1);
            if !open.mode_capt {
                open.counters.record_stat(total as u32);
            } else if open.counters.size > 0 && open.counters.try_reserve(total as u32) {
                let mut pkt = Vec::new();
                if pkt.try_reserve_exact(total).is_ok() {
                    pkt.extend_from_slice(&hdr_buf[..hdr_len]);
                    pkt.resize(total, 0);
                    let copied = unsafe { copy_nb_to_slice(nb, &mut pkt[hdr_len..]) };
                    pkt.truncate(hdr_len + copied);
                    let ts = open.current_timestamp(ext.perf_freq);
                    open.queue.push_back(CapturedPacket {
                        tstamp: ts,
                        orig_len: pkt.len() as u32,
                        data: pkt,
                    });
                    if open.counters.should_signal_read() {
                        open.signal_event();
                    }
                } else {
                    open.counters.release(total as u32);
                    open.counters.resource_dropped = open.counters.resource_dropped.wrapping_add(1);
                }
            }
            unsafe { KeReleaseSpinLock(&mut open.lock, o_irql) };
            nb = unsafe { nb_next(nb) };
        }
    }
    unsafe { KeReleaseSpinLock(&mut ext.global_lock, irql) };
}

unsafe extern "system" fn npf_unload(_driver_object: *mut DriverObject) {
    let ext_ptr = unsafe { G_EXT };
    if ext_ptr.is_null() {
        return;
    }
    unsafe { G_EXT = ptr::null_mut() };
    let mut ext = unsafe { Box::from_raw(ext_ptr) };

    unsafe { ext.wfp.teardown() };
    if !ext.filter_driver_handle_wifi.is_null() {
        unsafe { NdisFDeregisterFilterDriver(ext.filter_driver_handle_wifi) };
    }
    if !ext.filter_driver_handle.is_null() {
        unsafe { NdisFDeregisterFilterDriver(ext.filter_driver_handle) };
    }
    let sym_name = UnicodeString::from_static_nul(wch!("\\DosDevices\\NPCAP"));
    unsafe { IoDeleteSymbolicLink(&sym_name) };
    if !ext.device_object.is_null() {
        unsafe { IoDeleteDevice(ext.device_object) };
    }
}
