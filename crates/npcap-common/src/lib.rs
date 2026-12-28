#![no_std]
#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals)]

//! Shared `#![no_std]` types, constants, IOCTLs, BPF VM/validator, timestamp
//! conversion, capture queue state, and helper IPC protocol matching Npcap 1.90
//! (`Common/`, `packetWin7/npf/npf/`, and `packetWin7/Helper/NpcapHelper/`).

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod bpf;
pub mod defs;
pub mod helper;
pub mod ioctls;
pub mod names;
pub mod net;
pub mod queue;
pub mod radiotap;
pub mod time;

pub use bpf::{
    bpf_filter, bpf_filter_slice, bpf_validate, BpfInsn, BpfProgram, BpfStat, PacketReader,
    VlanMetadata, BPF_MAXINSNS, BPF_MEMWORDS, NPCAP_AD_MAX, NPCAP_AD_OFF, NPCAP_AD_VLAN_TAG,
    NPCAP_AD_VLAN_TAG_PRESENT,
};
pub use defs::*;
pub use ioctls::*;
pub use names::*;
pub use time::*;
