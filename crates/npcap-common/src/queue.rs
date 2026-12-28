//! Capture buffer accounting & packet framing logic shared by the kernel
//! driver (`npcap.sys`) and unit tests.

use crate::defs::{packet_wordalign, BpfHdr, TimeVal, BPF_HDR_SIZE, NPF_MAX_BUFFER_SIZE};

/// Statistics and space accounting for a single `OPEN_INSTANCE`.
#[derive(Debug, Clone, Copy)]
pub struct CaptureCounters {
    pub size: u32,
    pub free: u32,
    pub min_to_copy: u32,
    pub received: u32,
    pub accepted: u32,
    pub dropped: u32,
    pub resource_dropped: u32,
    pub stat_packets: i64,
    pub stat_bytes: i64,
}

impl Default for CaptureCounters {
    fn default() -> Self {
        Self::new(0)
    }
}

impl CaptureCounters {
    #[inline]
    pub const fn new(size: u32) -> Self {
        Self {
            size,
            free: size,
            min_to_copy: 0,
            received: 0,
            accepted: 0,
            dropped: 0,
            resource_dropped: 0,
            stat_packets: 0,
            stat_bytes: 0,
        }
    }

    #[inline]
    pub fn set_buffer_size(&mut self, new_size: u32) -> bool {
        if new_size > NPF_MAX_BUFFER_SIZE {
            return false;
        }
        self.size = new_size;
        self.free = new_size;
        true
    }

    #[inline]
    pub fn reset_contents(&mut self) {
        self.free = self.size;
    }

    #[inline]
    pub const fn used(&self) -> u32 {
        self.size.saturating_sub(self.free)
    }

    /// Try to reserve space for a captured packet of `cap_len` bytes (plus `bpf_hdr`).
    pub fn try_reserve(&mut self, cap_len: u32) -> bool {
        let needed = match (BPF_HDR_SIZE as u32).checked_add(cap_len) {
            Some(v) => v,
            None => {
                self.dropped = self.dropped.wrapping_add(1);
                return false;
            }
        };
        if needed <= self.free {
            self.free -= needed;
            self.accepted = self.accepted.wrapping_add(1);
            true
        } else {
            self.dropped = self.dropped.wrapping_add(1);
            false
        }
    }

    /// Release space after draining a packet to user-mode.
    #[inline]
    pub fn release(&mut self, cap_len: u32) {
        let freed = (BPF_HDR_SIZE as u32).saturating_add(cap_len);
        self.free = self.free.saturating_add(freed).min(self.size);
    }

    #[inline]
    pub fn should_signal_read(&self) -> bool {
        self.used() >= self.min_to_copy
    }

    #[inline]
    pub fn record_stat(&mut self, packet_len: u32) {
        self.stat_packets = self.stat_packets.wrapping_add(1);
        self.stat_bytes = self.stat_bytes.wrapping_add(packet_len as i64);
    }

    #[inline]
    pub fn take_stats(&mut self) -> (i64, i64) {
        let out = (self.stat_packets, self.stat_bytes);
        self.stat_packets = 0;
        self.stat_bytes = 0;
        out
    }
}

/// Serialize a `bpf_hdr` + packet payload into `dst`, returning the aligned total bytes written.
pub fn write_bpf_packet(
    dst: &mut [u8],
    tstamp: TimeVal,
    data: &[u8],
    orig_len: u32,
) -> Option<usize> {
    let hdr_bytes = BPF_HDR_SIZE;
    let total_unaligned = hdr_bytes.checked_add(data.len())?;
    let total_aligned = packet_wordalign(total_unaligned);
    if dst.len() < hdr_bytes {
        return None;
    }
    let caplen = if total_unaligned > dst.len() {
        dst.len() - hdr_bytes
    } else {
        data.len()
    };

    let hdr = BpfHdr {
        bh_tstamp: tstamp,
        bh_caplen: caplen as u32,
        bh_datalen: orig_len,
        bh_hdrlen: hdr_bytes as u16,
    };

    unsafe {
        core::ptr::copy_nonoverlapping(
            (&hdr as *const BpfHdr).cast::<u8>(),
            dst.as_mut_ptr(),
            hdr_bytes,
        );
    }
    dst[hdr_bytes..hdr_bytes + caplen].copy_from_slice(&data[..caplen]);

    let end = hdr_bytes + caplen;
    let aligned_end = packet_wordalign(end).min(dst.len());
    for b in &mut dst[end..aligned_end] {
        *b = 0;
    }
    let _ = total_aligned;
    Some(aligned_end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bpf::*;
    use crate::defs::*;
    use crate::helper::*;
    use crate::ioctls::*;
    use crate::radiotap::*;
    use crate::time::*;

    #[test]
    fn ioctl_codes_match_windows_ctl_code() {
        assert_eq!(BIOCSETBUFFERSIZE, (0x21 << 16) | (1 << 14) | (0xa01 << 2));
        assert_eq!(BIOCSETF, (0x21 << 16) | (1 << 14) | (0xa02 << 2));
        assert_eq!(BIOCSWRITEREP, (0x21 << 16) | (2 << 14) | (0xa06 << 2));
        assert_eq!(BIOCGETINFO, (0x21 << 16) | (1 << 14) | (0xb02 << 2));
        assert_eq!(method_from_ctl_code(BIOCGETINFO), METHOD_BUFFERED);
    }

    #[test]
    fn bpf_validate_and_filter_ipv4_eth() {
        // Accept Ethernet frames with EtherType == 0x0800 (IPv4)
        let prog = [
            BpfInsn::stmt(BPF_LD | BPF_H | BPF_ABS, 12),
            BpfInsn::jump(BPF_JMP | BPF_JEQ | BPF_K, 0x0800, 0, 1),
            BpfInsn::stmt(BPF_RET | BPF_K, 65535),
            BpfInsn::stmt(BPF_RET | BPF_K, 0),
        ];
        assert!(bpf_validate(&prog));

        let mut ipv4_frame = [0u8; 60];
        ipv4_frame[12] = 0x08;
        ipv4_frame[13] = 0x00;
        assert_eq!(bpf_filter_slice(&prog, &ipv4_frame), 65535);

        let mut arp_frame = [0u8; 60];
        arp_frame[12] = 0x08;
        arp_frame[13] = 0x06;
        assert_eq!(bpf_filter_slice(&prog, &arp_frame), 0);
    }

    #[test]
    fn bpf_rejects_invalid_programs() {
        // Empty
        assert!(!bpf_validate(&[]));
        // Division by zero constant
        assert!(!bpf_validate(&[
            BpfInsn::stmt(BPF_ALU | BPF_DIV | BPF_K, 0),
            BpfInsn::stmt(BPF_RET | BPF_K, 0),
        ]));
        // Shift >= 32
        assert!(!bpf_validate(&[
            BpfInsn::stmt(BPF_ALU | BPF_LSH | BPF_K, 32),
            BpfInsn::stmt(BPF_RET | BPF_K, 0),
        ]));
        // Out-of-bounds jump
        assert!(!bpf_validate(&[
            BpfInsn::stmt(BPF_JMP | BPF_JA, 5),
            BpfInsn::stmt(BPF_RET | BPF_K, 0),
        ]));
        // Doesn't end with RET
        assert!(!bpf_validate(&[BpfInsn::stmt(BPF_LD | BPF_IMM, 1)]));
        // Out-of-range scratch memory slot
        assert!(!bpf_validate(&[
            BpfInsn::stmt(BPF_ST, BPF_MEMWORDS as u32),
            BpfInsn::stmt(BPF_RET | BPF_K, 0),
        ]));
    }

    #[test]
    fn bpf_vlan_extensions_work() {
        let prog = [
            BpfInsn::stmt(
                BPF_LD | BPF_W | BPF_ABS,
                (NPCAP_AD_OFF + NPCAP_AD_VLAN_TAG_PRESENT) as u32,
            ),
            BpfInsn::jump(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 2),
            BpfInsn::stmt(
                BPF_LD | BPF_W | BPF_ABS,
                (NPCAP_AD_OFF + NPCAP_AD_VLAN_TAG) as u32,
            ),
            BpfInsn::stmt(BPF_RET | BPF_A, 0),
            BpfInsn::stmt(BPF_RET | BPF_K, 0),
        ];
        assert!(bpf_validate(&prog));

        let pkt_vlan = SlicePacket {
            data: &[0u8; 64],
            vlan_meta: VlanMetadata {
                present: true,
                user_priority: 5,
                canonical_format_id: 0,
                vlan_id: 100,
            },
        };
        assert_eq!(bpf_filter(&prog, &pkt_vlan), (5 << 13) | 100);

        let pkt_no_vlan = SlicePacket {
            data: &[0u8; 64],
            vlan_meta: VlanMetadata::default(),
        };
        assert_eq!(bpf_filter(&prog, &pkt_no_vlan), 0);
    }

    #[test]
    fn timestamp_conversion_matches_epoch() {
        // 2020-01-01T00:00:00Z = 1577836800s since Unix epoch
        let unix_sec: i64 = 1_577_836_800;
        let sys_time = (unix_sec + MS_EPOCH) * NUM_SYSTIME + 1_234_567;
        let tv_us = timeval_from_system_time(sys_time, false);
        assert_eq!(tv_us.tv_sec, unix_sec as i32);
        assert_eq!(tv_us.tv_usec, 123_456);

        let tv_ns = timeval_from_system_time(sys_time, true);
        assert_eq!(tv_ns.tv_sec, unix_sec as i32);
        assert_eq!(tv_ns.tv_usec, 123_456_700);
    }

    #[test]
    fn loopback_and_radiotap_helpers() {
        let mut hdr = [0u8; ETHER_HDR_LEN];
        assert_eq!(build_loopback_header(true, true, &mut hdr), DLT_NULL_HDR_LEN);
        assert_eq!(u32::from_le_bytes(hdr[0..4].try_into().unwrap()), DLTNULLTYPE_IP);
        assert_eq!(build_loopback_header(false, false, &mut hdr), ETHER_HDR_LEN);
        assert_eq!(u16::from_be_bytes(hdr[12..14].try_into().unwrap()), ETHERTYPE_IPV6);

        assert_eq!(wifi_channel_to_freq_mhz(1), Some(2412));
        assert_eq!(wifi_channel_to_freq_mhz(11), Some(2462));
        assert_eq!(wifi_channel_to_freq_mhz(14), Some(2484));
        assert_eq!(wifi_channel_to_freq_mhz(36), Some(5180));
    }

    #[test]
    fn capture_counters_and_serialization() {
        let mut c = CaptureCounters::new(100);
        c.min_to_copy = 40;
        assert!(c.try_reserve(30));
        assert!(c.should_signal_read());
        assert!(!c.try_reserve(80));
        assert_eq!(c.dropped, 1);
        c.release(30);
        assert_eq!(c.free, 100);

        let mut buf = [0u8; 64];
        let payload = [1u8, 2, 3, 4, 5];
        let n = write_bpf_packet(&mut buf, TimeVal { tv_sec: 1, tv_usec: 2 }, &payload, 5).unwrap();
        assert_eq!(n % PACKET_ALIGNMENT, 0);
        assert!(n >= BPF_HDR_SIZE + 5);
    }

    #[test]
    fn helper_pipe_name_validation() {
        assert!(is_valid_pipe_name_part("npcap-helper-1234"));
        assert!(!is_valid_pipe_name_part(""));
        assert!(!is_valid_pipe_name_part("evil\\pipe"));
        assert!(!is_valid_pipe_name_part("evil/pipe"));
    }
}
