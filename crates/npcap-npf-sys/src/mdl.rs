//! `PacketReader` implementation over Windows kernel `NET_BUFFER` MDL chains.
//! Enables running `npcap_common::bpf::bpf_filter` zero-copy directly on NDIS packets!

use npcap_common::bpf::{PacketReader, VlanMetadata};

use crate::wdk::{
    mdl_byte_count, mdl_next, mm_get_system_address_for_mdl_safe, nb_current_mdl,
    nb_current_mdl_offset, nb_data_length, Mdl, NetBuffer,
};

pub struct NetBufferReader {
    first_mdl: *mut Mdl,
    base_offset: u32,
    wire_len: u32,
    vlan: VlanMetadata,
}

impl NetBufferReader {
    #[inline]
    pub unsafe fn new(nb: *mut NetBuffer, vlan: VlanMetadata) -> Self {
        Self {
            first_mdl: unsafe { nb_current_mdl(nb) },
            base_offset: unsafe { nb_current_mdl_offset(nb) },
            wire_len: unsafe { nb_data_length(nb) },
            vlan,
        }
    }
}

impl PacketReader for NetBufferReader {
    #[inline]
    fn wire_len(&self) -> u32 {
        self.wire_len
    }

    fn read_u8(&self, offset: u32) -> Option<u8> {
        let mut remaining = self.base_offset.checked_add(offset)?;
        let mut mdl = self.first_mdl;
        while !mdl.is_null() {
            let count = unsafe { mdl_byte_count(mdl) };
            if remaining < count {
                let va = unsafe { mm_get_system_address_for_mdl_safe(mdl) };
                if va.is_null() {
                    return None;
                }
                return Some(unsafe { *va.add(remaining as usize) });
            }
            remaining -= count;
            mdl = unsafe { mdl_next(mdl) };
        }
        None
    }

    #[inline]
    fn vlan(&self) -> VlanMetadata {
        self.vlan
    }
}

/// Copy up to `dst.len()` bytes from a `NET_BUFFER` MDL chain into a contiguous buffer.
pub unsafe fn copy_nb_to_slice(nb: *mut NetBuffer, dst: &mut [u8]) -> usize {
    let mut mdl = unsafe { nb_current_mdl(nb) };
    let mut mdl_off = unsafe { nb_current_mdl_offset(nb) } as usize;
    let total_len = (unsafe { nb_data_length(nb) } as usize).min(dst.len());
    let mut written = 0usize;

    while !mdl.is_null() && written < total_len {
        let count = unsafe { mdl_byte_count(mdl) } as usize;
        if mdl_off >= count {
            mdl_off -= count;
            mdl = unsafe { mdl_next(mdl) };
            continue;
        }
        let va = unsafe { mm_get_system_address_for_mdl_safe(mdl) };
        if va.is_null() {
            break;
        }
        let avail = count - mdl_off;
        let to_copy = avail.min(total_len - written);
        unsafe {
            core::ptr::copy_nonoverlapping(
                va.add(mdl_off),
                dst.as_mut_ptr().add(written),
                to_copy,
            );
        }
        written += to_copy;
        mdl_off = 0;
        mdl = unsafe { mdl_next(mdl) };
    }
    written
}
