//! `NpcapQuery.exe` ported from `packetWin7/NpcapQuery/NpcapQuery.c`.

use core::ffi::CStr;
use core::ptr;
use std::net::{Ipv4Addr, Ipv6Addr};

use npcap_common::defs::{
    NpfIfAddr, PacketOidData, SockAddrStorage, NPF_GETINFO_BPFEXT, NPF_GETINFO_CONFIG,
    NPF_GETINFO_MODES, NPF_GETINFO_STATS, NPF_GETINFO_VERSION, NPF_STATSINFO_DPCTIMES,
    NPF_STATSINFO_RECVTIMES, NPF_STATSINFO_SENDTIMES,
};
use npcap_common::net::{AF_INET, AF_INET6};
use packet::{
    PacketCloseAdapter, PacketGetAdapterNames, PacketGetDriverVersion, PacketGetInfo,
    PacketGetNetInfoEx, PacketGetVersion, PacketIsLoopbackAdapter, PacketOpenAdapter,
};

fn query_info_u32(info_id: u32, sub: u32) -> Option<u32> {
    let mut buf = [0u8; 12];
    buf[0..4].copy_from_slice(&info_id.to_le_bytes());
    buf[4..8].copy_from_slice(&4u32.to_le_bytes());
    buf[8..12].copy_from_slice(&sub.to_le_bytes());
    let ok = unsafe { PacketGetInfo(ptr::null_mut(), buf.as_mut_ptr().cast::<PacketOidData>()) };
    if ok != 0 {
        Some(u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]))
    } else {
        None
    }
}

fn format_sockaddr(sa: &SockAddrStorage) -> Option<String> {
    match sa.ss_family {
        AF_INET => {
            let b = &sa.__pad1[2..6];
            Some(Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string())
        }
        AF_INET6 => {
            let raw = unsafe {
                core::slice::from_raw_parts((sa as *const SockAddrStorage).cast::<u8>(), 28)
            };
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&raw[8..24]);
            Some(Ipv6Addr::from(bytes).to_string())
        }
        _ => None,
    }
}

fn main() {
    let lib_ver = unsafe { CStr::from_ptr(PacketGetVersion()) }.to_string_lossy();
    let drv_ver = unsafe { CStr::from_ptr(PacketGetDriverVersion()) }.to_string_lossy();

    println!("Packet.dll test application (npcap-rust).");
    println!("Library version: {}", lib_ver);
    println!("Driver version: {}", drv_ver);

    for (label, id) in [
        ("NPF_GETINFO_VERSION", NPF_GETINFO_VERSION),
        ("NPF_GETINFO_CONFIG", NPF_GETINFO_CONFIG),
        ("NPF_GETINFO_BPFEXT", NPF_GETINFO_BPFEXT),
        ("NPF_GETINFO_MODES", NPF_GETINFO_MODES),
    ] {
        match query_info_u32(id, 0) {
            Some(v) => println!("{}: {:08x}", label, v),
            None => println!("{}: unavailable (driver not loaded)", label),
        }
    }

    for (label, sub) in [
        ("NPF_STATSINFO_RECVTIMES", NPF_STATSINFO_RECVTIMES),
        ("NPF_STATSINFO_SENDTIMES", NPF_STATSINFO_SENDTIMES),
        ("NPF_STATSINFO_DPCTIMES", NPF_STATSINFO_DPCTIMES),
    ] {
        if let Some(raw) = query_info_u32(NPF_GETINFO_STATS, sub) {
            let a = (raw & 0xffff) as u16;
            let b = (raw >> 16) as u16;
            println!("{}: {}, {}", label, a, b);
        }
    }

    println!("Adapters installed:");
    let mut len: u32 = 0;
    unsafe { PacketGetAdapterNames(ptr::null_mut(), &mut len) };
    if len == 0 {
        println!("  (none)");
        return;
    }
    let mut buf = vec![0u8; len as usize];
    if unsafe { PacketGetAdapterNames(buf.as_mut_ptr().cast(), &mut len) } == 0 {
        eprintln!("PacketGetAdapterNames failed");
        return;
    }

    let mut desc_idx = 0usize;
    while desc_idx + 1 < buf.len() && !(buf[desc_idx] == 0 && buf[desc_idx + 1] == 0) {
        desc_idx += 1;
    }
    desc_idx = (desc_idx + 2).min(buf.len());

    let mut name_idx = 0usize;
    while name_idx < buf.len() && buf[name_idx] != 0 {
        let name_c = unsafe { CStr::from_ptr(buf[name_idx..].as_ptr().cast()) };
        let desc_c = if desc_idx < buf.len() {
            unsafe { CStr::from_ptr(buf[desc_idx..].as_ptr().cast()) }
        } else {
            c""
        };
        println!(
            "{} ({})",
            name_c.to_string_lossy(),
            desc_c.to_string_lossy()
        );

        let mut addrs = [NpfIfAddr::default(); 16];
        let mut n_entries: i32 = addrs.len() as i32;
        if unsafe { PacketGetNetInfoEx(name_c.as_ptr(), addrs.as_mut_ptr(), &mut n_entries) } != 0 {
            for entry in addrs.iter().take(n_entries.max(0) as usize) {
                if let Some(ip) = format_sockaddr(&entry.ip_address) {
                    let mask = format_sockaddr(&entry.subnet_mask).unwrap_or_default();
                    let bcast = format_sockaddr(&entry.broadcast);
                    if let Some(bc) = bcast {
                        println!("    addr: {} mask: {} bcast: {}", ip, mask, bc);
                    } else {
                        println!("    addr: {} mask: {}", ip, mask);
                    }
                }
            }
        }

        if unsafe { PacketIsLoopbackAdapter(name_c.as_ptr()) } == 0 {
            let dev = unsafe { PacketOpenAdapter(name_c.as_ptr()) };
            if !dev.is_null() {
                unsafe { PacketCloseAdapter(dev) };
            }
        }
        name_idx += name_c.to_bytes_with_nul().len();
        desc_idx += desc_c.to_bytes_with_nul().len();
    }
}
