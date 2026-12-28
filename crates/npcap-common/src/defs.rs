//! Constants and `#[repr(C)]` ABI structures from `Common/npcap-defs.h`,
//! `Common/Packet32.h`, and `packetWin7/npf/npf/Packet.h`.

use core::mem::size_of;

pub const WINPCAP_MAJOR: u32 = 5;
pub const WINPCAP_MINOR: u32 = 1;
pub const WINPCAP_REV: u32 = 90;
pub const WINPCAP_BUILD: u32 = 1020;
pub const WINPCAP_VER_STRING: &str = "1.90";
pub const NPCAP_SDK_VERSION: &str = "1.17";

/// Driver version encoded in `MMmmbbbb` format returned by `NPF_GETINFO_VERSION`.
pub const NPF_DRIVER_VERSION_ULONG: u32 = (1 << 24) | (90 << 16) | WINPCAP_BUILD;

/// Working modes (`PacketSetMode` / `BIOCSMODE`).
pub const PACKET_MODE_CAPT: u32 = 0x0;
pub const PACKET_MODE_STAT: u32 = 0x1;
pub const PACKET_MODE_MON: u32 = 0x2;
pub const PACKET_MODE_DUMP: u32 = 0x10;
pub const PACKET_MODE_STAT_DUMP: u32 = PACKET_MODE_DUMP | PACKET_MODE_STAT;
pub const PACKET_MODE_SENDTORX: u32 = 1 << 8;
pub const PACKET_MODE_SENDTORX_CLEAR: u32 = 1 << 9;
pub const PACKET_MODE_NANO: u32 = 1 << 10;

pub const MODE_CAPT: u32 = PACKET_MODE_CAPT;
pub const MODE_STAT: u32 = PACKET_MODE_STAT;
pub const MODE_MON: u32 = PACKET_MODE_MON;
pub const MODE_DUMP: u32 = PACKET_MODE_DUMP;
pub const MODE_SENDTORX: u32 = PACKET_MODE_SENDTORX;
pub const MODE_SENDTORX_CLEAR: u32 = PACKET_MODE_SENDTORX_CLEAR;
pub const MODE_NANO: u32 = PACKET_MODE_NANO;

pub const SUPPORTED_MODES: u32 =
    MODE_CAPT | MODE_STAT | MODE_SENDTORX | MODE_SENDTORX_CLEAR | MODE_NANO;

/// Loopback behaviors (`PacketSetLoopbackBehavior` / `BIOCISETLOBBEH`).
pub const NPF_DISABLE_LOOPBACK: u32 = 1;
pub const NPF_ENABLE_LOOPBACK: u32 = 2;

/// Timestamp modes (`time_calls.h` / `Packet32.h`).
pub const TIMESTAMPMODE_SINGLE_SYNCHRONIZATION: u32 = 0;
pub const TIMESTAMPMODE_SYNCHRONIZATION_ON_CPU_WITH_FIXUP: u32 = 1;
pub const TIMESTAMPMODE_QUERYSYSTEMTIME: u32 = 2;
pub const TIMESTAMPMODE_RDTSC: u32 = 3;
pub const TIMESTAMPMODE_QUERYSYSTEMTIME_PRECISE: u32 = 4;
pub const TIMESTAMPMODE_SYNCHRONIZATION_ON_CPU_NO_FIXUP: u32 = 99;
pub const TIMESTAMPMODE_UNSET: u32 = u32::MAX;
pub const DEFAULT_TIMESTAMPMODE: u32 = TIMESTAMPMODE_SINGLE_SYNCHRONIZATION;

/// Alignment constants (`Packet_ALIGNMENT` = `sizeof(int)` = 4).
pub const PACKET_ALIGNMENT: usize = size_of::<i32>();

#[inline]
pub const fn packet_wordalign(x: usize) -> usize {
    (x + (PACKET_ALIGNMENT - 1)) & !(PACKET_ALIGNMENT - 1)
}

/// Custom link types (negative values where NDIS has no direct equivalent).
pub const NDIS_MEDIUM_NULL: i32 = -1;
pub const NDIS_MEDIUM_CHDLC: i32 = -2;
pub const NDIS_MEDIUM_PPP_SERIAL: i32 = -3;
pub const NDIS_MEDIUM_BARE_80211: i32 = -4;
pub const NDIS_MEDIUM_RADIO_80211: i32 = -5;
pub const NDIS_MEDIUM_PPI: i32 = -6;

pub const NPF_LOOPBACK_INTERFACE_MTU: u32 = 65536;
pub const NPF_MAX_BUFFER_SIZE: u32 = 0x4000_0000;
pub const MAX_LINK_NAME_LENGTH: usize = 64;
pub const ADAPTER_NAME_LENGTH: usize = 256 + 12;
pub const ADAPTER_DESC_LENGTH: usize = 128;
pub const MAX_MAC_ADDR_LENGTH: usize = 8;
pub const MAX_NETWORK_ADDRESSES: usize = 16;
pub const NMAX_PACKET: usize = 65535;
pub const IMMEDIATE: u32 = 1;

/// Info IDs for `PacketGetInfo` / `BIOCGETINFO`.
pub const NPF_GETINFO_VERSION: u32 = 0x0000_0001;
pub const NPF_GETINFO_CONFIG: u32 = 0x0000_0002;
pub const NPF_CONFIG_OEM: u32 = 0x01;
pub const NPF_CONFIG_INJECT: u32 = 0x02;
pub const NPF_CONFIG_ADMINONLY: u32 = 0x04;
pub const NPF_CONFIG_DLTNULL: u32 = 0x08;
pub const NPF_CONFIG_WIFI: u32 = 0x10;
pub const NPF_CONFIG_LOOPBACK: u32 = 0x20;
pub const NPF_CONFIG_TESTMODE: u32 = 0x40;
pub const NPF_GETINFO_BPFEXT: u32 = 0x0000_0003;
pub const NPF_GETINFO_MODES: u32 = 0x0000_0004;
pub const NPF_GETINFO_STATS: u32 = 0x0000_0005;
pub const NPF_STATSINFO_RECVTIMES: u32 = 0x0000_0001;
pub const NPF_STATSINFO_SENDTIMES: u32 = 0x0000_0002;
pub const NPF_STATSINFO_DPCTIMES: u32 = 0x0000_0003;
pub const NPF_GETINFO_MODDBG: u32 = 0x0000_0006;
pub const NPF_MODDBG_PF_SUPPORTED: u32 = 0x0000_0001;
pub const NPF_MODDBG_PF_MY: u32 = 0x0000_0002;
pub const NPF_MODDBG_PF_HIGHER: u32 = 0x0000_0003;
pub const NPF_MODDBG_LA_MY: u32 = 0x0000_0004;
pub const NPF_MODDBG_LA_HIGHER: u32 = 0x0000_0005;
pub const NPF_MODDBG_BITS: u32 = 0x0000_0006;
pub const NPF_MODDBG_MAXFRAME: u32 = 0x0000_0007;
pub const NPF_MODDBG_NUMOPENS: u32 = 0x0000_0008;

/// Adapter info flags (`INFO_FLAG_*`).
pub const INFO_FLAG_NDIS_ADAPTER: u32 = 0;
pub const INFO_FLAG_NDISWAN_ADAPTER: u32 = 1;
pub const INFO_FLAG_DAG_CARD: u32 = 2;
pub const INFO_FLAG_DAG_FILE: u32 = 6;
pub const INFO_FLAG_DONT_EXPORT: u32 = 8;
pub const INFO_FLAG_AIRPCAP_CARD: u32 = 16;
pub const INFO_FLAG_NPFIM_DEVICE: u32 = 32;
pub const INFO_FLAG_MASK_NOT_NPF: u32 = 0xff;
pub const INFO_FLAG_NPCAP_LOOPBACK: u32 = 0x100;
pub const INFO_FLAG_NPCAP_DOT11: u32 = 0x200;

/// Ethernet / Loopback framing constants.
pub const ETHER_ADDR_LEN: usize = 6;
pub const ETHER_HDR_LEN: usize = 14;
pub const VLAN_HDR_LEN: usize = 4;
pub const ETHERTYPE_IP: u16 = 0x0800;
pub const ETHERTYPE_VLAN: u16 = 0x8100;
pub const ETHERTYPE_IPV6: u16 = 0x86DD;

pub const DLT_NULL_HDR_LEN: usize = 4;
pub const DLTNULLTYPE_IP: u32 = 2;
pub const DLTNULLTYPE_IPV6: u32 = 24;

/// Windows `struct _PACKET_OID_DATA` (`sizeof == 12`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct PacketOidData {
    pub oid: u32,
    pub length: u32,
    pub data: [u8; 1],
}

const _: () = assert!(size_of::<PacketOidData>() == 12);

#[inline]
pub const fn packet_oid_data_length(data_len: usize) -> usize {
    8 + data_len
}

/// Windows `struct timeval` (both fields are 32-bit `long` on LLP64 Windows!).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TimeVal {
    pub tv_sec: i32,
    pub tv_usec: i32,
}

const _: () = assert!(size_of::<TimeVal>() == 8);

/// Windows `struct bpf_hdr` (`sizeof == 18`, naturally aligned to 20 with padding).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BpfHdr {
    pub bh_tstamp: TimeVal,
    pub bh_caplen: u32,
    pub bh_datalen: u32,
    pub bh_hdrlen: u16,
}

pub const BPF_HDR_SIZE: usize = size_of::<BpfHdr>();

/// Windows `struct dump_bpf_hdr` (`sizeof == 16`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DumpBpfHdr {
    pub ts: TimeVal,
    pub caplen: u32,
    pub len: u32,
}

const _: () = assert!(size_of::<DumpBpfHdr>() == 16);

/// Windows `NetType` structure returned by `PacketGetNetType`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetType {
    pub link_type: u32,
    pub link_speed: u64,
}

/// Windows `SOCKADDR_STORAGE` (128 bytes, 8-byte aligned).
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy)]
pub struct SockAddrStorage {
    pub ss_family: u16,
    pub __pad1: [u8; 6],
    pub __align: i64,
    pub __pad2: [u8; 112],
}

impl Default for SockAddrStorage {
    fn default() -> Self {
        Self {
            ss_family: 0,
            __pad1: [0; 6],
            __align: 0,
            __pad2: [0; 112],
        }
    }
}

const _: () = assert!(size_of::<SockAddrStorage>() == 128);

/// Windows `npf_if_addr` structure returned by `PacketGetNetInfoEx`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct NpfIfAddr {
    pub ip_address: SockAddrStorage,
    pub subnet_mask: SockAddrStorage,
    pub broadcast: SockAddrStorage,
}

const _: () = assert!(size_of::<NpfIfAddr>() == 384);

/// Build a DLT_NULL (4 bytes LE) or synthetic Ethernet (14 bytes) loopback header.
#[inline]
pub fn build_loopback_header(is_ipv4: bool, dlt_null: bool, out: &mut [u8; ETHER_HDR_LEN]) -> usize {
    *out = [0u8; ETHER_HDR_LEN];
    if dlt_null {
        let null_type = if is_ipv4 {
            DLTNULLTYPE_IP
        } else {
            DLTNULLTYPE_IPV6
        };
        out[0..4].copy_from_slice(&null_type.to_le_bytes());
        DLT_NULL_HDR_LEN
    } else {
        let etype = if is_ipv4 {
            ETHERTYPE_IP
        } else {
            ETHERTYPE_IPV6
        };
        out[12..14].copy_from_slice(&etype.to_be_bytes());
        ETHER_HDR_LEN
    }
}

/// Ethernet header with 802.1Q VLAN tag (18 bytes).
#[repr(C, packed)]
#[derive(Debug, Clone, Copy, Default)]
pub struct EtherVlanHeader {
    pub dst: [u8; ETHER_ADDR_LEN],
    pub src: [u8; ETHER_ADDR_LEN],
    pub tpid: u16,
    pub tci: u16,
    pub inner_type: u16,
}

const _: () = assert!(size_of::<EtherVlanHeader>() == ETHER_HDR_LEN + VLAN_HDR_LEN);

/// Extract 802.1Q metadata from a raw Ethernet frame if present (`tpid == 0x8100`).
pub fn parse_vlan_tag(frame: &[u8]) -> Option<(u8, u8, u16, u16)> {
    if frame.len() < ETHER_HDR_LEN + VLAN_HDR_LEN {
        return None;
    }
    let tpid = u16::from_be_bytes([frame[12], frame[13]]);
    if tpid != ETHERTYPE_VLAN {
        return None;
    }
    let tci = u16::from_be_bytes([frame[14], frame[15]]);
    let inner = u16::from_be_bytes([frame[16], frame[17]]);
    let pcp = ((tci >> 13) & 0x7) as u8;
    let dei = ((tci >> 12) & 0x1) as u8;
    let vid = tci & 0x0fff;
    Some((pcp, dei, vid, inner))
}
