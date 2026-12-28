//! Classic BPF bytecode validator and virtual machine ported from
//! `Common/npcap-bpf.h`, `packetWin7/npf/npf/win_bpf.h`,
//! `packetWin7/npf/npf/valid_insns.h`, and `packetWin7/npf/npf/win_bpf_filter.c`.

use core::mem::size_of;

pub const BPF_MAJOR_VERSION: u32 = 1;
pub const BPF_MINOR_VERSION: u32 = 1;
pub const BPF_MAXINSNS: usize = 4096;
pub const BPF_MEMWORDS: usize = 16;

// Instruction classes
#[inline]
pub const fn bpf_class(code: u16) -> u16 {
    code & 0x07
}
pub const BPF_LD: u16 = 0x00;
pub const BPF_LDX: u16 = 0x01;
pub const BPF_ST: u16 = 0x02;
pub const BPF_STX: u16 = 0x03;
pub const BPF_ALU: u16 = 0x04;
pub const BPF_JMP: u16 = 0x05;
pub const BPF_RET: u16 = 0x06;
pub const BPF_MISC: u16 = 0x07;

// ld/ldx size
#[inline]
pub const fn bpf_size(code: u16) -> u16 {
    code & 0x18
}
pub const BPF_W: u16 = 0x00;
pub const BPF_H: u16 = 0x08;
pub const BPF_B: u16 = 0x10;

// ld/ldx mode
#[inline]
pub const fn bpf_mode(code: u16) -> u16 {
    code & 0xe0
}
pub const BPF_IMM: u16 = 0x00;
pub const BPF_ABS: u16 = 0x20;
pub const BPF_IND: u16 = 0x40;
pub const BPF_MEM: u16 = 0x60;
pub const BPF_LEN: u16 = 0x80;
pub const BPF_MSH: u16 = 0xa0;

// alu/jmp op
#[inline]
pub const fn bpf_op(code: u16) -> u16 {
    code & 0xf0
}
pub const BPF_ADD: u16 = 0x00;
pub const BPF_SUB: u16 = 0x10;
pub const BPF_MUL: u16 = 0x20;
pub const BPF_DIV: u16 = 0x30;
pub const BPF_OR: u16 = 0x40;
pub const BPF_AND: u16 = 0x50;
pub const BPF_LSH: u16 = 0x60;
pub const BPF_RSH: u16 = 0x70;
pub const BPF_NEG: u16 = 0x80;
pub const BPF_MOD: u16 = 0x90;
pub const BPF_XOR: u16 = 0xa0;

pub const BPF_JA: u16 = 0x00;
pub const BPF_JEQ: u16 = 0x10;
pub const BPF_JGT: u16 = 0x20;
pub const BPF_JGE: u16 = 0x30;
pub const BPF_JSET: u16 = 0x40;

#[inline]
pub const fn bpf_src(code: u16) -> u16 {
    code & 0x08
}
pub const BPF_K: u16 = 0x00;
pub const BPF_X: u16 = 0x08;

// ret
#[inline]
pub const fn bpf_rval(code: u16) -> u16 {
    code & 0x18
}
pub const BPF_A: u16 = 0x10;

// misc
pub const BPF_TAX: u16 = 0x00;
pub const BPF_TXA: u16 = 0x80;

// Npcap BPF extensions (matching Linux SKF_AD_*)
pub const NPCAP_AD_OFF: i32 = -0x1000;
pub const NPCAP_AD_VLAN_TAG: i32 = 0;
pub const NPCAP_AD_VLAN_TAG_PRESENT: i32 = 4;
pub const NPCAP_AD_MAX: i32 = 4;

/// Single BPF instruction (`sizeof == 8` on Windows LLP64 where `ULONG == u32`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BpfInsn {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

const _: () = assert!(size_of::<BpfInsn>() == 8);

impl BpfInsn {
    #[inline]
    pub const fn stmt(code: u16, k: u32) -> Self {
        Self {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }

    #[inline]
    pub const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> Self {
        Self { code, jt, jf, k }
    }
}

/// `struct bpf_program` ABI layout.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct BpfProgram {
    pub bf_len: u32,
    pub bf_insns: *mut BpfInsn,
}

/// `struct bpf_stat` ABI layout (`sizeof == 16`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BpfStat {
    pub bs_recv: u32,
    pub bs_drop: u32,
    pub ps_ifdrop: u32,
    pub bs_capt: u32,
}

const _: () = assert!(size_of::<BpfStat>() == 16);

/// 802.1Q VLAN metadata attached to a packet (mirrors `NDIS_NET_BUFFER_LIST_8021Q_INFO`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VlanMetadata {
    pub present: bool,
    pub user_priority: u8,
    pub canonical_format_id: u8,
    pub vlan_id: u16,
}

impl VlanMetadata {
    #[inline]
    pub const fn is_present(&self) -> bool {
        self.present || self.user_priority != 0 || self.canonical_format_id != 0 || self.vlan_id != 0
    }

    #[inline]
    pub const fn tag_tci(&self) -> u32 {
        (((self.user_priority & 0x7) as u32) << 13)
            | (((self.canonical_format_id & 0x1) as u32) << 12)
            | ((self.vlan_id & 0xfff) as u32)
    }
}

/// Abstraction over contiguous slices and Windows kernel `NET_BUFFER` MDL chains.
pub trait PacketReader {
    fn wire_len(&self) -> u32;
    fn read_u8(&self, offset: u32) -> Option<u8>;
    fn read_u16_be(&self, offset: u32) -> Option<u16> {
        let hi = self.read_u8(offset)? as u16;
        let lo = self.read_u8(offset.checked_add(1)?)? as u16;
        Some((hi << 8) | lo)
    }
    fn read_u32_be(&self, offset: u32) -> Option<u32> {
        let b0 = self.read_u8(offset)? as u32;
        let b1 = self.read_u8(offset.checked_add(1)?)? as u32;
        let b2 = self.read_u8(offset.checked_add(2)?)? as u32;
        let b3 = self.read_u8(offset.checked_add(3)?)? as u32;
        Some((b0 << 24) | (b1 << 16) | (b2 << 8) | b3)
    }
    fn vlan(&self) -> VlanMetadata {
        VlanMetadata::default()
    }
}

impl PacketReader for &[u8] {
    #[inline]
    fn wire_len(&self) -> u32 {
        self.len().min(u32::MAX as usize) as u32
    }

    #[inline]
    fn read_u8(&self, offset: u32) -> Option<u8> {
        self.get(offset as usize).copied()
    }
}

/// Wrapper attaching VLAN metadata to a contiguous slice.
pub struct SlicePacket<'a> {
    pub data: &'a [u8],
    pub vlan_meta: VlanMetadata,
}

impl<'a> PacketReader for SlicePacket<'a> {
    #[inline]
    fn wire_len(&self) -> u32 {
        self.data.len().min(u32::MAX as usize) as u32
    }

    #[inline]
    fn read_u8(&self, offset: u32) -> Option<u8> {
        self.data.get(offset as usize).copied()
    }

    #[inline]
    fn vlan(&self) -> VlanMetadata {
        self.vlan_meta
    }
}

const VALID_INSTRUCTIONS: &[u16] = &[
    BPF_RET | BPF_K,
    BPF_RET | BPF_A,
    BPF_LD | BPF_IMM,
    BPF_LDX | BPF_IMM,
    BPF_LD | BPF_MEM,
    BPF_LDX | BPF_MEM,
    BPF_LD | BPF_LEN,
    BPF_LDX | BPF_LEN,
    BPF_LD | BPF_ABS | BPF_W,
    BPF_LD | BPF_ABS | BPF_H,
    BPF_LD | BPF_ABS | BPF_B,
    BPF_LDX | BPF_ABS | BPF_W,
    BPF_LDX | BPF_ABS | BPF_H,
    BPF_LDX | BPF_ABS | BPF_B,
    BPF_LD | BPF_IND | BPF_W,
    BPF_LD | BPF_IND | BPF_H,
    BPF_LD | BPF_IND | BPF_B,
    BPF_LDX | BPF_MSH | BPF_B,
    BPF_ST,
    BPF_STX,
    BPF_JMP | BPF_JA,
    BPF_JMP | BPF_JGT | BPF_K,
    BPF_JMP | BPF_JGT | BPF_X,
    BPF_JMP | BPF_JGE | BPF_K,
    BPF_JMP | BPF_JGE | BPF_X,
    BPF_JMP | BPF_JEQ | BPF_K,
    BPF_JMP | BPF_JEQ | BPF_X,
    BPF_JMP | BPF_JSET | BPF_K,
    BPF_JMP | BPF_JSET | BPF_X,
    BPF_ALU | BPF_ADD | BPF_K,
    BPF_ALU | BPF_ADD | BPF_X,
    BPF_ALU | BPF_SUB | BPF_K,
    BPF_ALU | BPF_SUB | BPF_X,
    BPF_ALU | BPF_MUL | BPF_K,
    BPF_ALU | BPF_MUL | BPF_X,
    BPF_ALU | BPF_DIV | BPF_K,
    BPF_ALU | BPF_DIV | BPF_X,
    BPF_ALU | BPF_AND | BPF_K,
    BPF_ALU | BPF_AND | BPF_X,
    BPF_ALU | BPF_OR | BPF_K,
    BPF_ALU | BPF_OR | BPF_X,
    BPF_ALU | BPF_LSH | BPF_K,
    BPF_ALU | BPF_LSH | BPF_X,
    BPF_ALU | BPF_RSH | BPF_K,
    BPF_ALU | BPF_RSH | BPF_X,
    BPF_ALU | BPF_NEG,
    BPF_ALU | BPF_MOD | BPF_K,
    BPF_ALU | BPF_MOD | BPF_X,
    BPF_ALU | BPF_XOR | BPF_K,
    BPF_ALU | BPF_XOR | BPF_X,
    BPF_MISC | BPF_TAX,
    BPF_MISC | BPF_TXA,
];

#[inline]
const fn is_extension_offset(k: u32) -> bool {
    (k as i32) < 0
}

#[inline]
const fn valid_extension_offset(k: u32) -> bool {
    let signed = k as i32;
    signed == NPCAP_AD_OFF + NPCAP_AD_VLAN_TAG_PRESENT
        || signed == NPCAP_AD_OFF + NPCAP_AD_VLAN_TAG
}

#[inline]
fn do_extension(k: u32, vlan: VlanMetadata) -> u32 {
    let signed = k as i32;
    if signed == NPCAP_AD_OFF + NPCAP_AD_VLAN_TAG_PRESENT {
        if vlan.is_present() { 1 } else { 0 }
    } else if signed == NPCAP_AD_OFF + NPCAP_AD_VLAN_TAG {
        vlan.tag_tci()
    } else {
        0
    }
}

/// Validates a BPF program arriving from user-mode (`win_bpf_filter.c::bpf_validate`).
pub fn bpf_validate(insns: &[BpfInsn]) -> bool {
    let len = insns.len();
    if len == 0 || len > BPF_MAXINSNS {
        return false;
    }

    for (i, p) in insns.iter().enumerate() {
        if !VALID_INSTRUCTIONS.contains(&p.code) {
            return false;
        }
        match bpf_class(p.code) {
            BPF_LD | BPF_LDX => match bpf_mode(p.code) {
                BPF_ABS | BPF_MSH => {
                    if is_extension_offset(p.k) && !valid_extension_offset(p.k) {
                        return false;
                    }
                }
                BPF_MEM => {
                    if p.k as usize >= BPF_MEMWORDS {
                        return false;
                    }
                }
                BPF_IND | BPF_IMM | BPF_LEN => {}
                _ => return false,
            },
            BPF_ST | BPF_STX => {
                if p.k as usize >= BPF_MEMWORDS {
                    return false;
                }
            }
            BPF_ALU => match bpf_op(p.code) {
                BPF_LSH | BPF_RSH => {
                    if bpf_src(p.code) == BPF_K && p.k >= 32 {
                        return false;
                    }
                }
                BPF_DIV | BPF_MOD => {
                    if bpf_src(p.code) == BPF_K && p.k == 0 {
                        return false;
                    }
                }
                BPF_ADD | BPF_SUB | BPF_MUL | BPF_OR | BPF_AND | BPF_NEG | BPF_XOR => {}
                _ => return false,
            },
            BPF_JMP => {
                let from = i + 1;
                match bpf_op(p.code) {
                    BPF_JA => {
                        let k = p.k as usize;
                        if k >= len || from.saturating_add(k) >= len {
                            return false;
                        }
                    }
                    BPF_JEQ | BPF_JGT | BPF_JGE | BPF_JSET => {
                        if from + (p.jt as usize) >= len || from + (p.jf as usize) >= len {
                            return false;
                        }
                    }
                    _ => return false,
                }
            }
            BPF_RET | BPF_MISC => {}
            _ => return false,
        }
    }

    bpf_class(insns[len - 1].code) == BPF_RET
}

/// Executes a validated BPF program against any `PacketReader`.
/// Empty program accepts the entire packet (`u32::MAX`).
pub fn bpf_filter<P: PacketReader>(insns: &[BpfInsn], pkt: &P) -> u32 {
    if insns.is_empty() {
        return u32::MAX;
    }

    let wirelen = pkt.wire_len();
    let mut a: u32 = 0;
    let mut x: u32 = 0;
    let mut mem = [0u32; BPF_MEMWORDS];
    let mut pc: usize = 0;

    while pc < insns.len() {
        let insn = &insns[pc];
        pc += 1;

        match insn.code {
            c if c == (BPF_RET | BPF_K) => return insn.k,
            c if c == (BPF_RET | BPF_A) => return a,

            // LD ABS
            c if c == (BPF_LD | BPF_W | BPF_ABS) => {
                if is_extension_offset(insn.k) {
                    a = do_extension(insn.k, pkt.vlan());
                } else {
                    a = match pkt.read_u32_be(insn.k) {
                        Some(v) => v,
                        None => return 0,
                    };
                }
            }
            c if c == (BPF_LD | BPF_H | BPF_ABS) => {
                if is_extension_offset(insn.k) {
                    a = do_extension(insn.k, pkt.vlan());
                } else {
                    a = match pkt.read_u16_be(insn.k) {
                        Some(v) => v as u32,
                        None => return 0,
                    };
                }
            }
            c if c == (BPF_LD | BPF_B | BPF_ABS) => {
                if is_extension_offset(insn.k) {
                    a = do_extension(insn.k, pkt.vlan());
                } else {
                    a = match pkt.read_u8(insn.k) {
                        Some(v) => v as u32,
                        None => return 0,
                    };
                }
            }

            // LDX ABS
            c if c == (BPF_LDX | BPF_W | BPF_ABS) => {
                x = if is_extension_offset(insn.k) {
                    do_extension(insn.k, pkt.vlan())
                } else {
                    match pkt.read_u32_be(insn.k) {
                        Some(v) => v,
                        None => return 0,
                    }
                };
            }
            c if c == (BPF_LDX | BPF_H | BPF_ABS) => {
                x = if is_extension_offset(insn.k) {
                    do_extension(insn.k, pkt.vlan())
                } else {
                    match pkt.read_u16_be(insn.k) {
                        Some(v) => v as u32,
                        None => return 0,
                    }
                };
            }
            c if c == (BPF_LDX | BPF_B | BPF_ABS) => {
                x = if is_extension_offset(insn.k) {
                    do_extension(insn.k, pkt.vlan())
                } else {
                    match pkt.read_u8(insn.k) {
                        Some(v) => v as u32,
                        None => return 0,
                    }
                };
            }

            // LD IND
            c if c == (BPF_LD | BPF_W | BPF_IND) => {
                let off = match x.checked_add(insn.k) {
                    Some(v) => v,
                    None => return 0,
                };
                a = match pkt.read_u32_be(off) {
                    Some(v) => v,
                    None => return 0,
                };
            }
            c if c == (BPF_LD | BPF_H | BPF_IND) => {
                let off = match x.checked_add(insn.k) {
                    Some(v) => v,
                    None => return 0,
                };
                a = match pkt.read_u16_be(off) {
                    Some(v) => v as u32,
                    None => return 0,
                };
            }
            c if c == (BPF_LD | BPF_B | BPF_IND) => {
                let off = match x.checked_add(insn.k) {
                    Some(v) => v,
                    None => return 0,
                };
                a = match pkt.read_u8(off) {
                    Some(v) => v as u32,
                    None => return 0,
                };
            }

            // LDX MSH
            c if c == (BPF_LDX | BPF_MSH | BPF_B) => {
                let b = match pkt.read_u8(insn.k) {
                    Some(v) => v,
                    None => return 0,
                };
                x = ((b & 0x0f) as u32) << 2;
            }

            // IMM / MEM / LEN
            c if c == (BPF_LD | BPF_IMM) => a = insn.k,
            c if c == (BPF_LDX | BPF_IMM) => x = insn.k,
            c if c == (BPF_LD | BPF_MEM) => {
                if (insn.k as usize) >= BPF_MEMWORDS {
                    return 0;
                }
                a = mem[insn.k as usize];
            }
            c if c == (BPF_LDX | BPF_MEM) => {
                if (insn.k as usize) >= BPF_MEMWORDS {
                    return 0;
                }
                x = mem[insn.k as usize];
            }
            c if c == (BPF_LD | BPF_LEN) => a = wirelen,
            c if c == (BPF_LDX | BPF_LEN) => x = wirelen,

            // ST / STX
            BPF_ST => {
                if (insn.k as usize) >= BPF_MEMWORDS {
                    return 0;
                }
                mem[insn.k as usize] = a;
            }
            BPF_STX => {
                if (insn.k as usize) >= BPF_MEMWORDS {
                    return 0;
                }
                mem[insn.k as usize] = x;
            }

            // JMP (upstream win_bpf_filter.c compares as signed int)
            c if c == (BPF_JMP | BPF_JA) => {
                let next = pc.checked_add(insn.k as usize);
                match next {
                    Some(n) if n <= insns.len() => pc = n,
                    _ => return 0,
                }
            }
            c if c == (BPF_JMP | BPF_JGT | BPF_K) => {
                pc += if (a as i32) > (insn.k as i32) {
                    insn.jt as usize
                } else {
                    insn.jf as usize
                };
            }
            c if c == (BPF_JMP | BPF_JGE | BPF_K) => {
                pc += if (a as i32) >= (insn.k as i32) {
                    insn.jt as usize
                } else {
                    insn.jf as usize
                };
            }
            c if c == (BPF_JMP | BPF_JEQ | BPF_K) => {
                pc += if (a as i32) == (insn.k as i32) {
                    insn.jt as usize
                } else {
                    insn.jf as usize
                };
            }
            c if c == (BPF_JMP | BPF_JSET | BPF_K) => {
                pc += if (a & insn.k) != 0 {
                    insn.jt as usize
                } else {
                    insn.jf as usize
                };
            }
            c if c == (BPF_JMP | BPF_JGT | BPF_X) => {
                pc += if (a as i32) > (x as i32) {
                    insn.jt as usize
                } else {
                    insn.jf as usize
                };
            }
            c if c == (BPF_JMP | BPF_JGE | BPF_X) => {
                pc += if (a as i32) >= (x as i32) {
                    insn.jt as usize
                } else {
                    insn.jf as usize
                };
            }
            c if c == (BPF_JMP | BPF_JEQ | BPF_X) => {
                pc += if (a as i32) == (x as i32) {
                    insn.jt as usize
                } else {
                    insn.jf as usize
                };
            }
            c if c == (BPF_JMP | BPF_JSET | BPF_X) => {
                pc += if (a & x) != 0 {
                    insn.jt as usize
                } else {
                    insn.jf as usize
                };
            }

            // ALU
            c if c == (BPF_ALU | BPF_ADD | BPF_K) => a = a.wrapping_add(insn.k),
            c if c == (BPF_ALU | BPF_SUB | BPF_K) => a = a.wrapping_sub(insn.k),
            c if c == (BPF_ALU | BPF_MUL | BPF_K) => a = a.wrapping_mul(insn.k),
            c if c == (BPF_ALU | BPF_DIV | BPF_K) => {
                if insn.k == 0 {
                    return 0;
                }
                a /= insn.k;
            }
            c if c == (BPF_ALU | BPF_MOD | BPF_K) => {
                if insn.k == 0 {
                    return 0;
                }
                a %= insn.k;
            }
            c if c == (BPF_ALU | BPF_AND | BPF_K) => a &= insn.k,
            c if c == (BPF_ALU | BPF_OR | BPF_K) => a |= insn.k,
            c if c == (BPF_ALU | BPF_XOR | BPF_K) => a ^= insn.k,
            c if c == (BPF_ALU | BPF_LSH | BPF_K) => a = if insn.k >= 32 { 0 } else { a << insn.k },
            c if c == (BPF_ALU | BPF_RSH | BPF_K) => a = if insn.k >= 32 { 0 } else { a >> insn.k },

            c if c == (BPF_ALU | BPF_ADD | BPF_X) => a = a.wrapping_add(x),
            c if c == (BPF_ALU | BPF_SUB | BPF_X) => a = a.wrapping_sub(x),
            c if c == (BPF_ALU | BPF_MUL | BPF_X) => a = a.wrapping_mul(x),
            c if c == (BPF_ALU | BPF_DIV | BPF_X) => {
                if x == 0 {
                    return 0;
                }
                a /= x;
            }
            c if c == (BPF_ALU | BPF_MOD | BPF_X) => {
                if x == 0 {
                    return 0;
                }
                a %= x;
            }
            c if c == (BPF_ALU | BPF_AND | BPF_X) => a &= x,
            c if c == (BPF_ALU | BPF_OR | BPF_X) => a |= x,
            c if c == (BPF_ALU | BPF_XOR | BPF_X) => a ^= x,
            c if c == (BPF_ALU | BPF_LSH | BPF_X) => a = if x >= 32 { 0 } else { a << x },
            c if c == (BPF_ALU | BPF_RSH | BPF_X) => a = if x >= 32 { 0 } else { a >> x },
            c if c == (BPF_ALU | BPF_NEG) => a = (-(a as i32)) as u32,

            // MISC
            c if c == (BPF_MISC | BPF_TAX) => x = a,
            c if c == (BPF_MISC | BPF_TXA) => a = x,

            _ => return 0,
        }
    }

    0
}

#[inline]
pub fn bpf_filter_slice(insns: &[BpfInsn], packet: &[u8]) -> u32 {
    bpf_filter(insns, &packet)
}
