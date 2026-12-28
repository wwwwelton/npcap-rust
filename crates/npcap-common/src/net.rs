//! Network address formatting (`sockaddr_storage`), prefix-to-mask helpers,
//! adapter name matching, and `dump_bpf_hdr` buffered-write stream parsing.

use core::mem::size_of;

use crate::defs::{DumpBpfHdr, SockAddrStorage};

pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 23;

/// Compute an IPv4 subnet mask from a CIDR prefix length (`0..=32`).
#[inline]
pub const fn ipv4_prefix_to_mask(prefix_len: u8) -> [u8; 4] {
    let bits: u32 = if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix_len)
    };
    bits.to_be_bytes()
}

/// Compute an IPv4 broadcast address from an IP and netmask.
#[inline]
pub const fn ipv4_broadcast(ip: [u8; 4], mask: [u8; 4]) -> [u8; 4] {
    [
        ip[0] | !mask[0],
        ip[1] | !mask[1],
        ip[2] | !mask[2],
        ip[3] | !mask[3],
    ]
}

/// Compute an IPv6 subnet mask from a CIDR prefix length (`0..=128`).
#[inline]
pub const fn ipv6_prefix_to_mask(prefix_len: u8) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut rem = if prefix_len > 128 { 128 } else { prefix_len };
    let mut i = 0;
    while i < 16 && rem > 0 {
        if rem >= 8 {
            out[i] = 0xff;
            rem -= 8;
        } else {
            out[i] = 0xffu8 << (8 - rem);
            rem = 0;
        }
        i += 1;
    }
    out
}

/// Build a Windows `SOCKADDR_IN` packed inside `SockAddrStorage`.
#[inline]
pub fn sockaddr_storage_ipv4(ip: [u8; 4]) -> SockAddrStorage {
    let mut s = SockAddrStorage::default();
    s.ss_family = AF_INET;
    // Offset 2..4 = sin_port (0), offset 4..8 = sin_addr
    s.__pad1[2..6].copy_from_slice(&ip);
    s
}

/// Build a Windows `SOCKADDR_IN6` packed inside `SockAddrStorage`.
#[inline]
pub fn sockaddr_storage_ipv6(ip: [u8; 16], scope_id: u32) -> SockAddrStorage {
    let mut s = SockAddrStorage::default();
    s.ss_family = AF_INET6;
    // Offset 0..2: sin6_family (ss_family)
    // Offset 2..4: sin6_port (0)
    // Offset 4..8: sin6_flowinfo (0)
    // Offset 8..24: sin6_addr (__align = 8..16, __pad2[0..8] = 16..24)
    // Offset 24..28: sin6_scope_id (__pad2[8..12])
    let raw = &mut s as *mut SockAddrStorage as *mut u8;
    unsafe {
        core::ptr::copy_nonoverlapping(ip.as_ptr(), raw.add(8), 16);
        let scope_bytes = scope_id.to_ne_bytes();
        core::ptr::copy_nonoverlapping(scope_bytes.as_ptr(), raw.add(24), 4);
    }
    s
}

/// Zero-allocation iterator over a `BIOCSENDPACKETSNOSYNC`/`BIOCSENDPACKETSSYNC`
/// buffer consisting of consecutive `(DumpBpfHdr, payload[caplen])` records.
pub struct DumpPacketIter<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> DumpPacketIter<'a> {
    #[inline]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
}

impl<'a> Iterator for DumpPacketIter<'a> {
    type Item = (DumpBpfHdr, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let hdr_sz = size_of::<DumpBpfHdr>();
        if self.pos.checked_add(hdr_sz)? > self.buf.len() {
            return None;
        }
        let mut hdr = DumpBpfHdr::default();
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.buf.as_ptr().add(self.pos),
                (&mut hdr as *mut DumpBpfHdr).cast::<u8>(),
                hdr_sz,
            );
        }
        let data_start = self.pos + hdr_sz;
        let data_end = data_start.checked_add(hdr.caplen as usize)?;
        if data_end > self.buf.len() {
            return None;
        }
        self.pos = data_end;
        Some((hdr, &self.buf[data_start..data_end]))
    }
}

/// Extract the adapter GUID substring `{XXXXXXXX-...}` from a UTF-16 device path
/// or `FilterModuleGuidName` (case-insensitive ASCII comparison).
pub fn extract_guid_utf16(name: &[u16]) -> Option<&[u16]> {
    let start = name.iter().position(|&c| c == b'{' as u16)?;
    let rel_end = name[start..].iter().position(|&c| c == b'}' as u16)?;
    Some(&name[start..=start + rel_end])
}

/// Case-insensitive ASCII equality for two UTF-16 slices.
pub fn eq_ignore_ascii_case_utf16(a: &[u16], b: &[u16]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b.iter()).all(|(&x, &y)| {
        let lx = if x < 128 { (x as u8).to_ascii_lowercase() as u16 } else { x };
        let ly = if y < 128 { (y as u8).to_ascii_lowercase() as u16 } else { y };
        lx == ly
    })
}

/// Check if a UTF-16 path refers to the fake loopback adapter (`Loopback`).
pub fn is_loopback_name_utf16(name: &[u16]) -> bool {
    const NEEDLE: &[u8] = b"loopback";
    if name.len() < NEEDLE.len() {
        return false;
    }
    name.windows(NEEDLE.len()).any(|w| {
        w.iter().zip(NEEDLE.iter()).all(|(&c, &n)| {
            c < 128 && (c as u8).to_ascii_lowercase() == n
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::defs::TimeVal;

    #[test]
    fn ipv4_and_ipv6_masks() {
        assert_eq!(ipv4_prefix_to_mask(0), [0, 0, 0, 0]);
        assert_eq!(ipv4_prefix_to_mask(24), [255, 255, 255, 0]);
        assert_eq!(ipv4_prefix_to_mask(25), [255, 255, 255, 128]);
        assert_eq!(ipv4_prefix_to_mask(32), [255, 255, 255, 255]);
        assert_eq!(
            ipv4_broadcast([192, 168, 1, 42], [255, 255, 255, 0]),
            [192, 168, 1, 255]
        );

        let v6_64 = ipv6_prefix_to_mask(64);
        assert_eq!(&v6_64[..8], &[0xff; 8]);
        assert_eq!(&v6_64[8..], &[0x00; 8]);
        let v6_60 = ipv6_prefix_to_mask(60);
        assert_eq!(v6_60[7], 0xf0);
        assert_eq!(v6_60[8], 0x00);
    }

    #[test]
    fn sockaddr_storage_layouts() {
        let s4 = sockaddr_storage_ipv4([10, 0, 0, 1]);
        assert_eq!(s4.ss_family, AF_INET);
        assert_eq!(&s4.__pad1[2..6], &[10, 0, 0, 1]);

        let ip6 = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let s6 = sockaddr_storage_ipv6(ip6, 7);
        assert_eq!(s6.ss_family, AF_INET6);
        let raw = unsafe { core::slice::from_raw_parts((&s6 as *const SockAddrStorage).cast::<u8>(), 28) };
        assert_eq!(&raw[8..24], &ip6);
        assert_eq!(u32::from_ne_bytes(raw[24..28].try_into().unwrap()), 7);
    }

    #[test]
    fn dump_packet_iter_parses_stream() {
        let mut buf = [0u8; 64];
        let h1 = DumpBpfHdr { ts: TimeVal { tv_sec: 1, tv_usec: 10 }, caplen: 3, len: 3 };
        let h2 = DumpBpfHdr { ts: TimeVal { tv_sec: 2, tv_usec: 20 }, caplen: 4, len: 10 };
        let sz = size_of::<DumpBpfHdr>();
        unsafe {
            core::ptr::copy_nonoverlapping((&h1 as *const DumpBpfHdr).cast::<u8>(), buf.as_mut_ptr(), sz);
            buf[sz..sz + 3].copy_from_slice(&[0xaa, 0xbb, 0xcc]);
            core::ptr::copy_nonoverlapping((&h2 as *const DumpBpfHdr).cast::<u8>(), buf.as_mut_ptr().add(sz + 3), sz);
            buf[sz + 3 + sz..sz + 3 + sz + 4].copy_from_slice(&[1, 2, 3, 4]);
        }
        let stream = &buf[..sz + 3 + sz + 4];
        let items: alloc::vec::Vec<_> = DumpPacketIter::new(stream).collect();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].1, &[0xaa, 0xbb, 0xcc]);
        assert_eq!(items[1].0.len, 10);
        assert_eq!(items[1].1, &[1, 2, 3, 4]);
    }

    #[test]
    fn guid_and_loopback_matching_utf16() {
        let a: alloc::vec::Vec<u16> = r"\Device\NPCAP_{9356AC83-E24F-4F16-B69C-9BF0EF7A890D}".encode_utf16().collect();
        let b: alloc::vec::Vec<u16> = "{9356ac83-e24f-4f16-b69c-9bf0ef7a890d}-{7daf2ac8-e9f6-4765-a842-f1f5d2501341}".encode_utf16().collect();
        let ga = extract_guid_utf16(&a).unwrap();
        let gb = extract_guid_utf16(&b).unwrap();
        assert!(eq_ignore_ascii_case_utf16(ga, gb));

        let lo: alloc::vec::Vec<u16> = r"\Device\NPCAP\Loopback".encode_utf16().collect();
        assert!(is_loopback_name_utf16(&lo));
        assert!(!is_loopback_name_utf16(&a));
    }
}
