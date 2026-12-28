#![allow(non_camel_case_types, non_snake_case, clippy::missing_safety_doc)]

//! `wpcap.dll` — Windows 11 `libpcap` C-ABI library layered on top of
//! `npcap-packet-dll` (`Packet.dll`).
//!
//! Exports standard libpcap/Npcap entry points used by Questlog.gg, Nmap,
//! Wireshark, Scapy, and Rust `pcap` bindings.

mod compiler;

use core::ffi::{c_char, c_int, c_uchar, c_uint, c_void, CStr};
use core::mem::size_of;
use core::ptr;
use std::ffi::CString;
use std::sync::atomic::{AtomicBool, Ordering};

use npcap_common::bpf::{BpfInsn, BpfProgram, BpfStat};
use npcap_common::defs::{
    BpfHdr, NetType, NpfIfAddr, SockAddrStorage, TimeVal, MODE_CAPT, MODE_NANO, MODE_STAT,
};
use npcap_common::net::{AF_INET, AF_INET6};
use packet::{
    PacketAllocatePacket, PacketCloseAdapter, PacketFreePacket, PacketGetAdapterNames,
    PacketGetNetInfoEx, PacketGetNetType, PacketGetReadEvent, PacketGetStats, PacketInitPacket,
    PacketIsLoopbackAdapter, PacketOpenAdapter, PacketReceivePacket, PacketSendPacket,
    PacketSetBpf, PacketSetBuff, PacketSetHwFilter, PacketSetMinToCopy, PacketSetMode,
    PacketSetReadTimeout, PacketSetSnapLen, LPADAPTER, LPPACKET,
};

pub const PCAP_ERRBUF_SIZE: usize = 256;
pub const DLT_NULL: c_int = 0;
pub const DLT_EN10MB: c_int = 1;
pub const DLT_IEEE802_11: c_int = 105;
pub const DLT_IEEE802_11_RADIO: c_int = 127;
pub const PCAP_IF_LOOPBACK: u32 = 0x0000_0001;
pub const PCAP_IF_UP: u32 = 0x0000_0002;
pub const PCAP_IF_RUNNING: u32 = 0x0000_0004;
pub const NDIS_PACKET_TYPE_PROMISCUOUS: u32 = 0x0020;
pub const NDIS_PACKET_TYPE_ALL_LOCAL: u32 = 0x0080;

pub const PCAP_TSTAMP_PRECISION_MICRO: c_int = 0;
pub const PCAP_TSTAMP_PRECISION_NANO: c_int = 1;

static LIB_VERSION: &[u8] = b"libpcap version 1.10.5 (npcap-rust 1.90)\0";

#[repr(C)]
pub struct pcap_pkthdr {
    pub ts: TimeVal,
    pub caplen: u32,
    pub len: u32,
}

#[repr(C)]
pub struct pcap_stat {
    pub ps_recv: c_uint,
    pub ps_drop: c_uint,
    pub ps_ifdrop: c_uint,
    pub ps_capt: c_uint,
    pub ps_sent: c_uint,
    pub ps_netdrop: c_uint,
}

#[repr(C)]
pub struct pcap_addr {
    pub next: *mut pcap_addr,
    pub addr: *mut SockAddrStorage,
    pub netmask: *mut SockAddrStorage,
    pub broadaddr: *mut SockAddrStorage,
    pub dstaddr: *mut SockAddrStorage,
}

#[repr(C)]
pub struct pcap_if {
    pub next: *mut pcap_if,
    pub name: *mut c_char,
    pub description: *mut c_char,
    pub addresses: *mut pcap_addr,
    pub flags: u32,
}

pub type pcap_handler = Option<
    unsafe extern "C" fn(user: *mut c_uchar, h: *const pcap_pkthdr, bytes: *const c_uchar),
>;

pub struct pcap_t {
    device: String,
    adapter: LPADAPTER,
    packet: LPPACKET,
    recv_buf: Vec<u8>,
    buf_pos: usize,
    buf_valid: usize,
    snaplen: c_int,
    promisc: c_int,
    timeout_ms: c_int,
    buffer_size: c_int,
    immediate: bool,
    rfmon: bool,
    tstamp_precision: c_int,
    dlt: c_int,
    activated: bool,
    nonblock: bool,
    break_loop: AtomicBool,
    last_hdr: pcap_pkthdr,
    last_err: [u8; PCAP_ERRBUF_SIZE],
}

impl pcap_t {
    fn new(device: String) -> Self {
        Self {
            device,
            adapter: ptr::null_mut(),
            packet: ptr::null_mut(),
            recv_buf: vec![0u8; 256 * 1024],
            buf_pos: 0,
            buf_valid: 0,
            snaplen: 262_144,
            promisc: 0,
            timeout_ms: 1000,
            buffer_size: 1024 * 1024,
            immediate: false,
            rfmon: false,
            tstamp_precision: PCAP_TSTAMP_PRECISION_MICRO,
            dlt: DLT_EN10MB,
            activated: false,
            nonblock: false,
            break_loop: AtomicBool::new(false),
            last_hdr: pcap_pkthdr {
                ts: TimeVal::default(),
                caplen: 0,
                len: 0,
            },
            last_err: [0u8; PCAP_ERRBUF_SIZE],
        }
    }

    fn set_err(&mut self, msg: &str) {
        self.last_err = [0u8; PCAP_ERRBUF_SIZE];
        let b = msg.as_bytes();
        let n = b.len().min(PCAP_ERRBUF_SIZE - 1);
        self.last_err[..n].copy_from_slice(&b[..n]);
    }

    fn activate_inner(&mut self) -> c_int {
        if self.activated {
            return -4; // PCAP_ERROR_ACTIVATED
        }
        let cname = match CString::new(self.device.as_str()) {
            Ok(c) => c,
            Err(_) => {
                self.set_err("invalid device name");
                return -1;
            }
        };
        let ad = unsafe { PacketOpenAdapter(cname.as_ptr()) };
        if ad.is_null() {
            self.set_err("failed to open adapter via Packet.dll (is npcap.sys loaded?)");
            return -1;
        }
        self.adapter = ad;
        unsafe {
            PacketSetBuff(ad, self.buffer_size);
            PacketSetSnapLen(ad, self.snaplen);
            PacketSetReadTimeout(ad, if self.immediate { 0 } else { self.timeout_ms });
            if self.immediate {
                PacketSetMinToCopy(ad, 0);
            } else {
                PacketSetMinToCopy(ad, 16000);
            }
            if self.tstamp_precision == PCAP_TSTAMP_PRECISION_NANO {
                PacketSetMode(ad, (MODE_CAPT | MODE_NANO) as c_int);
            }
            if self.promisc != 0 {
                PacketSetHwFilter(ad, NDIS_PACKET_TYPE_PROMISCUOUS);
            } else {
                PacketSetHwFilter(ad, NDIS_PACKET_TYPE_ALL_LOCAL);
            }
            let mut nt = NetType::default();
            if PacketGetNetType(ad, &mut nt) != 0 {
                self.dlt = match nt.link_type as i32 {
                    -1 => DLT_NULL,
                    -4 => DLT_IEEE802_11,
                    -5 => DLT_IEEE802_11_RADIO,
                    _ => DLT_EN10MB,
                };
            } else if PacketIsLoopbackAdapter(cname.as_ptr()) != 0 {
                self.dlt = DLT_NULL;
            }
            self.packet = PacketAllocatePacket();
            if !self.packet.is_null() {
                PacketInitPacket(
                    self.packet,
                    self.recv_buf.as_mut_ptr().cast(),
                    self.recv_buf.len() as u32,
                );
            }
        }
        self.activated = true;
        0
    }
}

unsafe fn write_errbuf(errbuf: *mut c_char, msg: &str) {
    if errbuf.is_null() {
        return;
    }
    let b = msg.as_bytes();
    let n = b.len().min(PCAP_ERRBUF_SIZE - 1);
    unsafe {
        ptr::copy_nonoverlapping(b.as_ptr(), errbuf.cast::<u8>(), n);
        *errbuf.add(n) = 0;
    }
}

unsafe fn alloc_cstr(s: &str) -> *mut c_char {
    CString::new(s)
        .map(CString::into_raw)
        .unwrap_or(ptr::null_mut())
}

// ---------- Core libpcap / wpcap.dll exports ----------

#[no_mangle]
pub extern "C" fn pcap_lib_version() -> *const c_char {
    LIB_VERSION.as_ptr().cast()
}

#[no_mangle]
pub unsafe extern "C" fn pcap_init(_opts: c_uint, _errbuf: *mut c_char) -> c_int {
    0
}

#[no_mangle]
pub unsafe extern "C" fn pcap_findalldevs(
    alldevsp: *mut *mut pcap_if,
    errbuf: *mut c_char,
) -> c_int {
    if alldevsp.is_null() {
        unsafe { write_errbuf(errbuf, "alldevsp is NULL") };
        return -1;
    }
    unsafe { *alldevsp = ptr::null_mut() };

    let mut len: u32 = 0;
    unsafe { PacketGetAdapterNames(ptr::null_mut(), &mut len) };
    if len == 0 {
        return 0;
    }
    let mut buf = vec![0u8; len as usize];
    if unsafe { PacketGetAdapterNames(buf.as_mut_ptr().cast(), &mut len) } == 0 {
        unsafe { write_errbuf(errbuf, "PacketGetAdapterNames failed") };
        return -1;
    }

    let mut desc_idx = 0usize;
    while desc_idx + 1 < buf.len() && !(buf[desc_idx] == 0 && buf[desc_idx + 1] == 0) {
        desc_idx += 1;
    }
    desc_idx = (desc_idx + 2).min(buf.len());

    let mut head: *mut pcap_if = ptr::null_mut();
    let mut tail: *mut pcap_if = ptr::null_mut();
    let mut name_idx = 0usize;

    while name_idx < buf.len() && buf[name_idx] != 0 {
        let name_c = unsafe { CStr::from_ptr(buf[name_idx..].as_ptr().cast()) };
        let desc_c = if desc_idx < buf.len() {
            unsafe { CStr::from_ptr(buf[desc_idx..].as_ptr().cast()) }
        } else {
            c""
        };
        let is_lo = unsafe { PacketIsLoopbackAdapter(name_c.as_ptr()) } != 0;

        // Collect addresses via PacketGetNetInfoEx
        let mut addrs_raw = [NpfIfAddr::default(); 16];
        let mut n_entries: i32 = 16;
        let mut addr_head: *mut pcap_addr = ptr::null_mut();
        let mut addr_tail: *mut pcap_addr = ptr::null_mut();
        if unsafe { PacketGetNetInfoEx(name_c.as_ptr(), addrs_raw.as_mut_ptr(), &mut n_entries) }
            != 0
        {
            for entry in addrs_raw.iter().take(n_entries.max(0) as usize) {
                let sa = Box::into_raw(Box::new(entry.ip_address));
                let nm = Box::into_raw(Box::new(entry.subnet_mask));
                let bc = if entry.broadcast.ss_family != 0 {
                    Box::into_raw(Box::new(entry.broadcast))
                } else {
                    ptr::null_mut()
                };
                let pa = Box::into_raw(Box::new(pcap_addr {
                    next: ptr::null_mut(),
                    addr: sa,
                    netmask: nm,
                    broadaddr: bc,
                    dstaddr: ptr::null_mut(),
                }));
                if addr_head.is_null() {
                    addr_head = pa;
                } else {
                    unsafe { (*addr_tail).next = pa };
                }
                addr_tail = pa;
            }
        }

        let dev_name = name_c.to_string_lossy();
        let dev_desc = desc_c.to_string_lossy();
        let node = Box::into_raw(Box::new(pcap_if {
            next: ptr::null_mut(),
            name: unsafe { alloc_cstr(&dev_name) },
            description: unsafe { alloc_cstr(&dev_desc) },
            addresses: addr_head,
            flags: PCAP_IF_UP | PCAP_IF_RUNNING | if is_lo { PCAP_IF_LOOPBACK } else { 0 },
        }));
        if head.is_null() {
            head = node;
        } else {
            unsafe { (*tail).next = node };
        }
        tail = node;

        name_idx += name_c.to_bytes_with_nul().len();
        desc_idx += desc_c.to_bytes_with_nul().len();
    }

    unsafe { *alldevsp = head };
    0
}

#[no_mangle]
pub unsafe extern "C" fn pcap_findalldevs_ex(
    _source: *const c_char,
    _auth: *mut c_void,
    alldevs: *mut *mut pcap_if,
    errbuf: *mut c_char,
) -> c_int {
    unsafe { pcap_findalldevs(alldevs, errbuf) }
}

#[no_mangle]
pub unsafe extern "C" fn pcap_freealldevs(mut alldevs: *mut pcap_if) {
    while !alldevs.is_null() {
        let dev = unsafe { Box::from_raw(alldevs) };
        alldevs = dev.next;
        unsafe {
            if !dev.name.is_null() {
                drop(CString::from_raw(dev.name));
            }
            if !dev.description.is_null() {
                drop(CString::from_raw(dev.description));
            }
            let mut a = dev.addresses;
            while !a.is_null() {
                let pa = Box::from_raw(a);
                a = pa.next;
                if !pa.addr.is_null() {
                    drop(Box::from_raw(pa.addr));
                }
                if !pa.netmask.is_null() {
                    drop(Box::from_raw(pa.netmask));
                }
                if !pa.broadaddr.is_null() {
                    drop(Box::from_raw(pa.broadaddr));
                }
                if !pa.dstaddr.is_null() {
                    drop(Box::from_raw(pa.dstaddr));
                }
            }
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn pcap_create(source: *const c_char, errbuf: *mut c_char) -> *mut pcap_t {
    if source.is_null() {
        unsafe { write_errbuf(errbuf, "source is NULL") };
        return ptr::null_mut();
    }
    let dev = unsafe { CStr::from_ptr(source) }.to_string_lossy().into_owned();
    Box::into_raw(Box::new(pcap_t::new(dev)))
}

#[no_mangle]
pub unsafe extern "C" fn pcap_set_snaplen(p: *mut pcap_t, snaplen: c_int) -> c_int {
    if p.is_null() { return -1; }
    unsafe { (*p).snaplen = snaplen };
    0
}

#[no_mangle]
pub unsafe extern "C" fn pcap_set_promisc(p: *mut pcap_t, promisc: c_int) -> c_int {
    if p.is_null() { return -1; }
    unsafe { (*p).promisc = promisc };
    0
}

#[no_mangle]
pub unsafe extern "C" fn pcap_set_timeout(p: *mut pcap_t, to_ms: c_int) -> c_int {
    if p.is_null() { return -1; }
    unsafe { (*p).timeout_ms = to_ms };
    0
}

#[no_mangle]
pub unsafe extern "C" fn pcap_set_buffer_size(p: *mut pcap_t, buffer_size: c_int) -> c_int {
    if p.is_null() { return -1; }
    unsafe { (*p).buffer_size = buffer_size };
    0
}

#[no_mangle]
pub unsafe extern "C" fn pcap_set_immediate_mode(p: *mut pcap_t, immediate: c_int) -> c_int {
    if p.is_null() { return -1; }
    unsafe { (*p).immediate = immediate != 0 };
    0
}

#[no_mangle]
pub unsafe extern "C" fn pcap_set_rfmon(p: *mut pcap_t, rfmon: c_int) -> c_int {
    if p.is_null() { return -1; }
    unsafe { (*p).rfmon = rfmon != 0 };
    0
}

#[no_mangle]
pub unsafe extern "C" fn pcap_can_set_rfmon(_p: *mut pcap_t) -> c_int {
    0
}

#[no_mangle]
pub unsafe extern "C" fn pcap_set_tstamp_type(_p: *mut pcap_t, _tstamp_type: c_int) -> c_int {
    0
}

#[no_mangle]
pub unsafe extern "C" fn pcap_set_tstamp_precision(p: *mut pcap_t, precision: c_int) -> c_int {
    if p.is_null() { return -1; }
    unsafe { (*p).tstamp_precision = precision };
    0
}

#[no_mangle]
pub unsafe extern "C" fn pcap_get_tstamp_precision(p: *mut pcap_t) -> c_int {
    if p.is_null() { PCAP_TSTAMP_PRECISION_MICRO } else { unsafe { (*p).tstamp_precision } }
}

#[no_mangle]
pub unsafe extern "C" fn pcap_activate(p: *mut pcap_t) -> c_int {
    if p.is_null() { return -1; }
    unsafe { (*p).activate_inner() }
}

#[no_mangle]
pub unsafe extern "C" fn pcap_open_live(
    device: *const c_char,
    snaplen: c_int,
    promisc: c_int,
    to_ms: c_int,
    errbuf: *mut c_char,
) -> *mut pcap_t {
    let p = unsafe { pcap_create(device, errbuf) };
    if p.is_null() {
        return ptr::null_mut();
    }
    unsafe {
        (*p).snaplen = snaplen;
        (*p).promisc = promisc;
        (*p).timeout_ms = to_ms;
        if (*p).activate_inner() != 0 {
            let msg = CStr::from_ptr((*p).last_err.as_ptr().cast())
                .to_string_lossy()
                .into_owned();
            write_errbuf(errbuf, &msg);
            pcap_close(p);
            return ptr::null_mut();
        }
    }
    p
}

#[no_mangle]
pub unsafe extern "C" fn pcap_open(
    source: *const c_char,
    snaplen: c_int,
    flags: c_int,
    read_timeout: c_int,
    _auth: *mut c_void,
    errbuf: *mut c_char,
) -> *mut pcap_t {
    unsafe { pcap_open_live(source, snaplen, flags & 1, read_timeout, errbuf) }
}

#[no_mangle]
pub unsafe extern "C" fn pcap_close(p: *mut pcap_t) {
    if p.is_null() {
        return;
    }
    let handle = unsafe { Box::from_raw(p) };
    unsafe {
        if !handle.packet.is_null() {
            PacketFreePacket(handle.packet);
        }
        if !handle.adapter.is_null() {
            PacketCloseAdapter(handle.adapter);
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn pcap_compile(
    p: *mut pcap_t,
    fp: *mut BpfProgram,
    str_ptr: *const c_char,
    _optimize: c_int,
    _netmask: u32,
) -> c_int {
    if fp.is_null() {
        return -1;
    }
    let expr = if str_ptr.is_null() {
        ""
    } else {
        unsafe { CStr::from_ptr(str_ptr) }.to_str().unwrap_or("")
    };
    let snaplen = if p.is_null() { 65535 } else { unsafe { (*p).snaplen.max(0) as u32 } };
    let dlt = if p.is_null() { DLT_EN10MB } else { unsafe { (*p).dlt } };
    match compiler::compile_filter_dlt(expr, snaplen, dlt) {
        Ok(insns) => {
            let len = insns.len() as u32;
            let boxed = insns.into_boxed_slice();
            let raw = Box::into_raw(boxed) as *mut BpfInsn;
            unsafe {
                (*fp).bf_len = len;
                (*fp).bf_insns = raw;
            }
            0
        }
        Err(msg) => {
            if !p.is_null() {
                unsafe { (*p).set_err(&msg) };
            }
            -1
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn pcap_freecode(fp: *mut BpfProgram) {
    if fp.is_null() {
        return;
    }
    let prog = unsafe { &mut *fp };
    if !prog.bf_insns.is_null() && prog.bf_len > 0 {
        unsafe {
            let slice = core::slice::from_raw_parts_mut(prog.bf_insns, prog.bf_len as usize);
            drop(Box::from_raw(slice));
        }
    }
    prog.bf_insns = ptr::null_mut();
    prog.bf_len = 0;
}

#[no_mangle]
pub unsafe extern "C" fn pcap_setfilter(p: *mut pcap_t, fp: *mut BpfProgram) -> c_int {
    if p.is_null() || fp.is_null() {
        return -1;
    }
    let handle = unsafe { &mut *p };
    if handle.adapter.is_null() {
        handle.set_err("adapter not open");
        return -1;
    }
    if unsafe { PacketSetBpf(handle.adapter, fp) } != 0 {
        0
    } else {
        handle.set_err("PacketSetBpf failed");
        -1
    }
}

#[no_mangle]
pub unsafe extern "C" fn pcap_next_ex(
    p: *mut pcap_t,
    pkt_header: *mut *mut pcap_pkthdr,
    pkt_data: *mut *const c_uchar,
) -> c_int {
    if p.is_null() || pkt_header.is_null() || pkt_data.is_null() {
        return -1;
    }
    let h = unsafe { &mut *p };
    if h.break_loop.swap(false, Ordering::AcqRel) {
        return -2;
    }
    if h.adapter.is_null() || h.packet.is_null() {
        h.set_err("adapter not activated");
        return -1;
    }

    if h.buf_pos >= h.buf_valid {
        unsafe {
            PacketInitPacket(h.packet, h.recv_buf.as_mut_ptr().cast(), h.recv_buf.len() as u32);
            if PacketReceivePacket(h.adapter, h.packet, 1) == 0 {
                h.set_err("PacketReceivePacket failed");
                return -1;
            }
            h.buf_valid = (*h.packet).ul_bytes_received as usize;
            h.buf_pos = 0;
        }
        if h.buf_valid == 0 {
            return 0; // timeout
        }
    }

    let hdr_sz = size_of::<BpfHdr>();
    if h.buf_pos + hdr_sz > h.buf_valid {
        h.buf_pos = h.buf_valid;
        return 0;
    }
    let mut bh = BpfHdr::default();
    unsafe {
        ptr::copy_nonoverlapping(
            h.recv_buf.as_ptr().add(h.buf_pos),
            (&mut bh as *mut BpfHdr).cast::<u8>(),
            hdr_sz,
        );
    }
    let data_start = h.buf_pos + bh.bh_hdrlen as usize;
    let data_end = data_start + bh.bh_caplen as usize;
    if data_end > h.buf_valid {
        h.buf_pos = h.buf_valid;
        return 0;
    }

    h.last_hdr = pcap_pkthdr {
        ts: bh.bh_tstamp,
        caplen: bh.bh_caplen,
        len: bh.bh_datalen,
    };
    let next_pos = npcap_common::defs::packet_wordalign(data_end);
    h.buf_pos = next_pos;

    unsafe {
        *pkt_header = &mut h.last_hdr;
        *pkt_data = h.recv_buf.as_ptr().add(data_start);
    }
    1
}

#[no_mangle]
pub unsafe extern "C" fn pcap_next(p: *mut pcap_t, h: *mut pcap_pkthdr) -> *const c_uchar {
    let mut hdr_ptr: *mut pcap_pkthdr = ptr::null_mut();
    let mut data_ptr: *const c_uchar = ptr::null();
    if unsafe { pcap_next_ex(p, &mut hdr_ptr, &mut data_ptr) } == 1 {
        if !h.is_null() && !hdr_ptr.is_null() {
            unsafe { *h = ptr::read(hdr_ptr) };
        }
        data_ptr
    } else {
        ptr::null()
    }
}

#[no_mangle]
pub unsafe extern "C" fn pcap_dispatch(
    p: *mut pcap_t,
    cnt: c_int,
    callback: pcap_handler,
    user: *mut c_uchar,
) -> c_int {
    if p.is_null() || callback.is_none() {
        return -1;
    }
    let cb = callback.unwrap();
    let mut count = 0i32;
    loop {
        if cnt > 0 && count >= cnt {
            break;
        }
        let mut hdr_ptr: *mut pcap_pkthdr = ptr::null_mut();
        let mut data_ptr: *const c_uchar = ptr::null();
        match unsafe { pcap_next_ex(p, &mut hdr_ptr, &mut data_ptr) } {
            1 => {
                unsafe { cb(user, hdr_ptr, data_ptr) };
                count += 1;
            }
            0 => break,
            -2 => return -2,
            _ => return -1,
        }
    }
    count
}

#[no_mangle]
pub unsafe extern "C" fn pcap_loop(
    p: *mut pcap_t,
    cnt: c_int,
    callback: pcap_handler,
    user: *mut c_uchar,
) -> c_int {
    if p.is_null() || callback.is_none() {
        return -1;
    }
    let cb = callback.unwrap();
    let mut count = 0i32;
    loop {
        if cnt > 0 && count >= cnt {
            return 0;
        }
        let mut hdr_ptr: *mut pcap_pkthdr = ptr::null_mut();
        let mut data_ptr: *const c_uchar = ptr::null();
        match unsafe { pcap_next_ex(p, &mut hdr_ptr, &mut data_ptr) } {
            1 => {
                unsafe { cb(user, hdr_ptr, data_ptr) };
                count += 1;
            }
            0 => continue,
            -2 => return -2,
            _ => return -1,
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn pcap_breakloop(p: *mut pcap_t) {
    if !p.is_null() {
        unsafe { (*p).break_loop.store(true, Ordering::Release) };
    }
}

#[no_mangle]
pub unsafe extern "C" fn pcap_sendpacket(
    p: *mut pcap_t,
    buf: *const c_uchar,
    size: c_int,
) -> c_int {
    if p.is_null() || buf.is_null() || size <= 0 {
        return -1;
    }
    let h = unsafe { &mut *p };
    if h.adapter.is_null() {
        return -1;
    }
    unsafe {
        let pkt = PacketAllocatePacket();
        if pkt.is_null() {
            return -1;
        }
        PacketInitPacket(pkt, buf as *mut c_void, size as u32);
        let ok = PacketSendPacket(h.adapter, pkt, 1);
        PacketFreePacket(pkt);
        if ok != 0 { 0 } else { -1 }
    }
}

#[no_mangle]
pub unsafe extern "C" fn pcap_inject(p: *mut pcap_t, buf: *const c_void, size: usize) -> c_int {
    if unsafe { pcap_sendpacket(p, buf.cast(), size as c_int) } == 0 {
        size as c_int
    } else {
        -1
    }
}

#[no_mangle]
pub unsafe extern "C" fn pcap_stats(p: *mut pcap_t, ps: *mut pcap_stat) -> c_int {
    if p.is_null() || ps.is_null() {
        return -1;
    }
    let mut s = BpfStat::default();
    if unsafe { PacketGetStats((*p).adapter, &mut s) } == 0 {
        return -1;
    }
    unsafe {
        (*ps).ps_recv = s.bs_recv;
        (*ps).ps_drop = s.bs_drop;
        (*ps).ps_ifdrop = s.ps_ifdrop;
        (*ps).ps_capt = s.bs_capt;
        (*ps).ps_sent = 0;
        (*ps).ps_netdrop = 0;
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn pcap_datalink(p: *mut pcap_t) -> c_int {
    if p.is_null() { -1 } else { unsafe { (*p).dlt } }
}

#[no_mangle]
pub unsafe extern "C" fn pcap_set_datalink(p: *mut pcap_t, dlt: c_int) -> c_int {
    if p.is_null() { return -1; }
    unsafe { (*p).dlt = dlt };
    0
}

#[no_mangle]
pub unsafe extern "C" fn pcap_snapshot(p: *mut pcap_t) -> c_int {
    if p.is_null() { -1 } else { unsafe { (*p).snaplen } }
}

#[no_mangle]
pub unsafe extern "C" fn pcap_is_swapped(_p: *mut pcap_t) -> c_int { 0 }

#[no_mangle]
pub unsafe extern "C" fn pcap_major_version(_p: *mut pcap_t) -> c_int { 2 }

#[no_mangle]
pub unsafe extern "C" fn pcap_minor_version(_p: *mut pcap_t) -> c_int { 4 }

#[no_mangle]
pub unsafe extern "C" fn pcap_geterr(p: *mut pcap_t) -> *mut c_char {
    if p.is_null() {
        ptr::null_mut()
    } else {
        unsafe { (*p).last_err.as_mut_ptr().cast() }
    }
}

#[no_mangle]
pub unsafe extern "C" fn pcap_statustostr(error: c_int) -> *const c_char {
    match error {
        0 => c"No error".as_ptr(),
        -1 => c"Generic error".as_ptr(),
        -2 => c"Loop terminated by pcap_breakloop".as_ptr(),
        -4 => c"Operation cannot be performed on an activated handle".as_ptr(),
        _ => c"Unknown pcap status".as_ptr(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn pcap_setnonblock(
    p: *mut pcap_t,
    nonblock: c_int,
    _errbuf: *mut c_char,
) -> c_int {
    if p.is_null() { return -1; }
    unsafe {
        (*p).nonblock = nonblock != 0;
        if !(*p).adapter.is_null() {
            PacketSetReadTimeout((*p).adapter, if (*p).nonblock { -1 } else { (*p).timeout_ms });
        }
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn pcap_getnonblock(p: *mut pcap_t, _errbuf: *mut c_char) -> c_int {
    if p.is_null() { -1 } else { unsafe { (*p).nonblock as c_int } }
}

#[no_mangle]
pub unsafe extern "C" fn pcap_setdirection(_p: *mut pcap_t, _d: c_int) -> c_int { 0 }

#[no_mangle]
pub unsafe extern "C" fn pcap_getevent(p: *mut pcap_t) -> *mut c_void {
    if p.is_null() || unsafe { (*p).adapter.is_null() } {
        ptr::null_mut()
    } else {
        unsafe { PacketGetReadEvent((*p).adapter) }
    }
}

#[no_mangle]
pub unsafe extern "C" fn pcap_setmintocopy(p: *mut pcap_t, size: c_int) -> c_int {
    if p.is_null() || unsafe { (*p).adapter.is_null() } { return -1; }
    if unsafe { PacketSetMinToCopy((*p).adapter, size) } != 0 { 0 } else { -1 }
}

#[no_mangle]
pub unsafe extern "C" fn pcap_setmode(p: *mut pcap_t, mode: c_int) -> c_int {
    if p.is_null() || unsafe { (*p).adapter.is_null() } { return -1; }
    let m = if mode == 1 { MODE_STAT } else { MODE_CAPT };
    if unsafe { PacketSetMode((*p).adapter, m as c_int) } != 0 { 0 } else { -1 }
}

#[no_mangle]
pub unsafe extern "C" fn pcap_setbuff(p: *mut pcap_t, dim: c_int) -> c_int {
    if p.is_null() || unsafe { (*p).adapter.is_null() } { return -1; }
    if unsafe { PacketSetBuff((*p).adapter, dim) } != 0 { 0 } else { -1 }
}

#[no_mangle]
pub unsafe extern "C" fn pcap_lookupnet(
    device: *const c_char,
    netp: *mut u32,
    maskp: *mut u32,
    errbuf: *mut c_char,
) -> c_int {
    if device.is_null() || netp.is_null() || maskp.is_null() {
        unsafe { write_errbuf(errbuf, "NULL argument") };
        return -1;
    }
    let mut addrs = [NpfIfAddr::default(); 8];
    let mut n = 8i32;
    if unsafe { PacketGetNetInfoEx(device, addrs.as_mut_ptr(), &mut n) } != 0 {
        for a in addrs.iter().take(n.max(0) as usize) {
            if a.ip_address.ss_family == AF_INET {
                let ip = u32::from_ne_bytes(a.ip_address.__pad1[2..6].try_into().unwrap());
                let mask = u32::from_ne_bytes(a.subnet_mask.__pad1[2..6].try_into().unwrap());
                unsafe {
                    *netp = ip & mask;
                    *maskp = mask;
                }
                return 0;
            }
        }
    }
    let _ = AF_INET6;
    unsafe {
        *netp = 0;
        *maskp = 0;
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn pcap_lookupdev(errbuf: *mut c_char) -> *mut c_char {
    static mut FIRST_DEV: [u8; 256] = [0u8; 256];
    let mut devs: *mut pcap_if = ptr::null_mut();
    if unsafe { pcap_findalldevs(&mut devs, errbuf) } != 0 || devs.is_null() {
        return ptr::null_mut();
    }
    unsafe {
        if !(*devs).name.is_null() {
            let b = CStr::from_ptr((*devs).name).to_bytes();
            let n = b.len().min(255);
            FIRST_DEV = [0u8; 256];
            FIRST_DEV[..n].copy_from_slice(&b[..n]);
        }
        pcap_freealldevs(devs);
        ptr::addr_of_mut!(FIRST_DEV).cast()
    }
}

#[no_mangle]
pub unsafe extern "C" fn pcap_offline_filter(
    fp: *const BpfProgram,
    h: *const pcap_pkthdr,
    pkt: *const c_uchar,
) -> c_int {
    if fp.is_null() || h.is_null() || pkt.is_null() {
        return 0;
    }
    let prog = unsafe { &*fp };
    if prog.bf_insns.is_null() || prog.bf_len == 0 {
        return 1;
    }
    let insns = unsafe { core::slice::from_raw_parts(prog.bf_insns, prog.bf_len as usize) };
    let data = unsafe { core::slice::from_raw_parts(pkt, (*h).caplen as usize) };
    npcap_common::bpf::bpf_filter_slice(insns, data) as c_int
}

#[no_mangle]
pub unsafe extern "C" fn pcap_list_datalinks(p: *mut pcap_t, dlt_buf: *mut *mut c_int) -> c_int {
    if p.is_null() || dlt_buf.is_null() {
        return -1;
    }
    let dlt = unsafe { (*p).dlt };
    let boxed = Box::into_raw(Box::new([dlt])) as *mut c_int;
    unsafe { *dlt_buf = boxed };
    1
}

#[no_mangle]
pub unsafe extern "C" fn pcap_free_datalinks(dlt_list: *mut c_int) {
    if !dlt_list.is_null() {
        unsafe { drop(Box::from_raw(dlt_list as *mut [c_int; 1])) };
    }
}

#[no_mangle]
pub unsafe extern "C" fn pcap_datalink_val_to_name(dlt: c_int) -> *const c_char {
    match dlt {
        DLT_NULL => c"NULL".as_ptr(),
        DLT_EN10MB => c"EN10MB".as_ptr(),
        DLT_IEEE802_11 => c"IEEE802_11".as_ptr(),
        DLT_IEEE802_11_RADIO => c"IEEE802_11_RADIO".as_ptr(),
        _ => ptr::null(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn pcap_datalink_name_to_val(name: *const c_char) -> c_int {
    if name.is_null() {
        return -1;
    }
    match unsafe { CStr::from_ptr(name) }.to_str().unwrap_or("").to_ascii_uppercase().as_str() {
        "NULL" => DLT_NULL,
        "EN10MB" => DLT_EN10MB,
        "IEEE802_11" => DLT_IEEE802_11,
        "IEEE802_11_RADIO" => DLT_IEEE802_11_RADIO,
        _ => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn pcap_datalink_val_to_description(dlt: c_int) -> *const c_char {
    match dlt {
        DLT_NULL => c"BSD loopback".as_ptr(),
        DLT_EN10MB => c"Ethernet".as_ptr(),
        DLT_IEEE802_11 => c"802.11".as_ptr(),
        DLT_IEEE802_11_RADIO => c"802.11 plus radiotap header".as_ptr(),
        _ => ptr::null(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn pcap_open_dead(linktype: c_int, snaplen: c_int) -> *mut pcap_t {
    let mut h = pcap_t::new(String::new());
    h.dlt = linktype;
    h.snaplen = snaplen;
    Box::into_raw(Box::new(h))
}

#[no_mangle]
pub unsafe extern "C" fn pcap_open_offline(_fname: *const c_char, errbuf: *mut c_char) -> *mut pcap_t {
    unsafe { write_errbuf(errbuf, "offline capture not implemented") };
    ptr::null_mut()
}

#[no_mangle]
pub unsafe extern "C" fn pcap_set_protocol_linux(_p: *mut pcap_t, _protocol: c_int) -> c_int { 0 }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_and_findalldevs_work() {
        unsafe {
            assert!(CStr::from_ptr(pcap_lib_version())
                .to_str()
                .unwrap()
                .contains("npcap-rust"));

            let mut devs: *mut pcap_if = ptr::null_mut();
            let mut err = [0 as c_char; PCAP_ERRBUF_SIZE];
            assert_eq!(pcap_findalldevs(&mut devs, err.as_mut_ptr()), 0);
            assert!(!devs.is_null());
            pcap_freealldevs(devs);
        }
    }

    #[test]
    fn compile_and_freecode_lifecycle() {
        unsafe {
            let p = pcap_open_dead(DLT_EN10MB, 2048);
            let mut fp = BpfProgram {
                bf_len: 0,
                bf_insns: ptr::null_mut(),
            };
            assert_eq!(pcap_compile(p, &mut fp, c"tcp port 10000".as_ptr(), 1, 0), 0);
            assert!(fp.bf_len > 0);
            pcap_freecode(&mut fp);
            assert_eq!(fp.bf_len, 0);
            pcap_close(p);
        }
    }
}
