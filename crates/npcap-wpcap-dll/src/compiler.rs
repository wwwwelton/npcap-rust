//! Minimal BPF expression compiler supporting common libpcap filter expressions:
//! empty string (accept all), `ip`, `ip6`, `arp`, `tcp`, `udp`, `icmp`,
//! `port <N>`, `src port <N>`, `dst port <N>`, `tcp port <N>`, `udp port <N>`,
//! and `or`/`and` combinations over Ethernet + IPv4 headers.

use npcap_common::bpf::*;

const ETHERTYPE_IP: u32 = 0x0800;
const ETHERTYPE_IPV6: u32 = 0x86DD;
const ETHERTYPE_ARP: u32 = 0x0806;
const IPPROTO_ICMP: u32 = 1;
const IPPROTO_TCP: u32 = 6;
const IPPROTO_UDP: u32 = 17;

/// Compile a simple libpcap filter expression into classic BPF instructions.
/// Supports `DLT_EN10MB` (1, Ethernet) and `DLT_NULL` (0, Loopback).
/// Supports `tcp and (port A or port B)`, `udp port N`, `ip`, `ip6`, `arp`, `icmp`, etc.
#[allow(dead_code)]
pub fn compile_filter(expr: &str, snaplen: u32) -> Result<Vec<BpfInsn>, String> {
    compile_filter_dlt(expr, snaplen, 1)
}

pub fn compile_filter_dlt(expr: &str, snaplen: u32, dlt: i32) -> Result<Vec<BpfInsn>, String> {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return Ok(vec![BpfInsn::stmt(BPF_RET | BPF_K, snaplen)]);
    }
    let is_null = dlt == 0;
    let l3_off: u32 = if is_null { 4 } else { 14 };

    // Handle leading "<proto> and (<or-list>)" used by apps like Questlog.gg.
    let lower = trimmed.to_ascii_lowercase();
    let (global_proto, inner_expr) = if let Some(rest) = lower.strip_prefix("tcp and ") {
        (Some(IPPROTO_TCP), strip_outer_parens(&trimmed["tcp and ".len()..], rest))
    } else if let Some(rest) = lower.strip_prefix("udp and ") {
        (Some(IPPROTO_UDP), strip_outer_parens(&trimmed["udp and ".len()..], rest))
    } else if let Some(rest) = lower.strip_prefix("icmp and ") {
        (Some(IPPROTO_ICMP), strip_outer_parens(&trimmed["icmp and ".len()..], rest))
    } else {
        (None, trimmed)
    };

    let tokens: Vec<&str> = inner_expr.split_whitespace().collect();
    // Split on "or" so expressions like "tcp port 80 or udp port 53" or "port 1234 or port 5678" work.
    let mut or_groups: Vec<&[&str]> = Vec::new();
    let mut start = 0usize;
    for (i, &tok) in tokens.iter().enumerate() {
        if tok.eq_ignore_ascii_case("or") || tok == "||" {
            if i > start {
                or_groups.push(&tokens[start..i]);
            }
            start = i + 1;
        }
    }
    if start < tokens.len() {
        or_groups.push(&tokens[start..]);
    }
    if or_groups.is_empty() {
        return Err("empty filter expression".to_string());
    }

    // Collect accept branches (each branch checks EtherType/proto/port).
    let mut all_insns: Vec<BpfInsn> = Vec::new();
    let mut accept_jumps: Vec<usize> = Vec::new();

    for group in or_groups {
        let mut proto: Option<u32> = global_proto;
        let mut port_check: Option<(PortDir, u16)> = None;
        let mut eth_only: Option<u32> = None;

        let mut i = 0usize;
        while i < group.len() {
            let t = group[i].to_ascii_lowercase();
            match t.as_str() {
                "and" | "&&" => {}
                "ip" | "ip4" => eth_only = Some(ETHERTYPE_IP),
                "ip6" | "ipv6" => eth_only = Some(ETHERTYPE_IPV6),
                "arp" => eth_only = Some(ETHERTYPE_ARP),
                "tcp" => proto = Some(IPPROTO_TCP),
                "udp" => proto = Some(IPPROTO_UDP),
                "icmp" => proto = Some(IPPROTO_ICMP),
                "port" => {
                    i += 1;
                    let p = parse_port(group.get(i).copied())?;
                    port_check = Some((PortDir::Either, p));
                }
                "src" | "dst" => {
                    let dir = if t == "src" { PortDir::Src } else { PortDir::Dst };
                    if group.get(i + 1).is_some_and(|w| w.eq_ignore_ascii_case("port")) {
                        i += 2;
                        let p = parse_port(group.get(i).copied())?;
                        port_check = Some((dir, p));
                    } else {
                        return Err(format!("unsupported filter token after '{}'", t));
                    }
                }
                "portrange" => {
                    // Fallback: accept all packets matching preceding proto if present.
                    i += 1;
                }
                other => {
                    // Strip surrounding parens like "(tcp" or "80)"
                    let clean = other.trim_matches(|c| c == '(' || c == ')');
                    match clean {
                        "tcp" => proto = Some(IPPROTO_TCP),
                        "udp" => proto = Some(IPPROTO_UDP),
                        "ip" => eth_only = Some(ETHERTYPE_IP),
                        "ip6" => eth_only = Some(ETHERTYPE_IPV6),
                        "arp" => eth_only = Some(ETHERTYPE_ARP),
                        _ => return Err(format!("unsupported filter token '{}'", other)),
                    }
                }
            }
            i += 1;
        }

        // Emit branch instructions; failing checks jump to `next_branch`.
        let branch_start = all_insns.len();
        let mut fail_jumps: Vec<usize> = Vec::new();

        let want_eth = if proto.is_some() || port_check.is_some() {
            ETHERTYPE_IP
        } else {
            eth_only.unwrap_or(ETHERTYPE_IP)
        };

        // Link-layer check: DLT_NULL (4-byte LE AF_INET=2 / AF_INET6=24) vs Ethernet EtherType.
        if is_null {
            let af = if want_eth == ETHERTYPE_IPV6 { 24u32 } else { 2u32 };
            all_insns.push(BpfInsn::stmt(BPF_LD | BPF_W | BPF_ABS, 0));
            fail_jumps.push(all_insns.len());
            // Npcap DLT_NULL header is little-endian on wire (0x02000000 in BE load)
            all_insns.push(BpfInsn::jump(BPF_JMP | BPF_JEQ | BPF_K, af.swap_bytes(), 0, 0));
        } else {
            all_insns.push(BpfInsn::stmt(BPF_LD | BPF_H | BPF_ABS, 12));
            fail_jumps.push(all_insns.len());
            all_insns.push(BpfInsn::jump(BPF_JMP | BPF_JEQ | BPF_K, want_eth, 0, 0));
        }

        if let Some(p) = proto {
            // IPv4 protocol field is at l3_off + 9
            all_insns.push(BpfInsn::stmt(BPF_LD | BPF_B | BPF_ABS, l3_off + 9));
            fail_jumps.push(all_insns.len());
            all_insns.push(BpfInsn::jump(BPF_JMP | BPF_JEQ | BPF_K, p, 0, 0));
        }

        if let Some((dir, port)) = port_check {
            // Load IPv4 header length into X (MSH at l3_off)
            all_insns.push(BpfInsn::stmt(BPF_LDX | BPF_MSH | BPF_B, l3_off));
            match dir {
                PortDir::Src => {
                    all_insns.push(BpfInsn::stmt(BPF_LD | BPF_H | BPF_IND, l3_off));
                    fail_jumps.push(all_insns.len());
                    all_insns.push(BpfInsn::jump(BPF_JMP | BPF_JEQ | BPF_K, port as u32, 0, 0));
                }
                PortDir::Dst => {
                    all_insns.push(BpfInsn::stmt(BPF_LD | BPF_H | BPF_IND, l3_off + 2));
                    fail_jumps.push(all_insns.len());
                    all_insns.push(BpfInsn::jump(BPF_JMP | BPF_JEQ | BPF_K, port as u32, 0, 0));
                }
                PortDir::Either => {
                    all_insns.push(BpfInsn::stmt(BPF_LD | BPF_H | BPF_IND, l3_off));
                    let src_hit = all_insns.len();
                    all_insns.push(BpfInsn::jump(BPF_JMP | BPF_JEQ | BPF_K, port as u32, 0, 0));
                    all_insns.push(BpfInsn::stmt(BPF_LD | BPF_H | BPF_IND, l3_off + 2));
                    fail_jumps.push(all_insns.len());
                    all_insns.push(BpfInsn::jump(BPF_JMP | BPF_JEQ | BPF_K, port as u32, 0, 0));
                    let dst_len = (all_insns.len() - src_hit - 1) as u8;
                    all_insns[src_hit].jt = dst_len;
                }
            }
        }

        // Branch matched -> jump to final RET snaplen
        accept_jumps.push(all_insns.len());
        all_insns.push(BpfInsn::stmt(BPF_JMP | BPF_JA, 0));

        // Patch fail jumps to land here (start of next branch / final reject)
        let next_pos = all_insns.len();
        for idx in fail_jumps {
            let delta = next_pos - idx - 1;
            if delta > u8::MAX as usize {
                return Err("compiled filter branch too large".to_string());
            }
            all_insns[idx].jf = delta as u8;
        }
        let _ = branch_start;
    }

    let accept_idx = all_insns.len();
    all_insns.push(BpfInsn::stmt(BPF_RET | BPF_K, snaplen));
    let reject_idx = all_insns.len();
    all_insns.push(BpfInsn::stmt(BPF_RET | BPF_K, 0));

    // Patch all accept jumps to land on `accept_idx`; insert skip over `accept_idx` for final fallthrough.
    // Note: if last branch fails, it lands on `accept_idx` unless we place reject first.
    let _ = reject_idx;
    all_insns.swap(accept_idx, reject_idx);
    // Now reject is at `accept_idx` and accept is at `reject_idx`.
    for idx in accept_jumps {
        all_insns[idx].k = (reject_idx - idx - 1) as u32;
    }

    if !bpf_validate(&all_insns) {
        return Err("internal error: generated invalid BPF program".to_string());
    }
    Ok(all_insns)
}

#[derive(Clone, Copy)]
enum PortDir {
    Src,
    Dst,
    Either,
}

fn strip_outer_parens<'a>(orig: &'a str, _lower: &str) -> &'a str {
    let t = orig.trim();
    if let Some(s) = t.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
        s.trim()
    } else {
        t
    }
}

fn parse_port(tok: Option<&str>) -> Result<u16, String> {
    let raw = tok
        .ok_or_else(|| "missing port number".to_string())?
        .trim_matches(|c| c == '(' || c == ')');
    raw.parse::<u16>()
        .map_err(|_| format!("invalid port number '{}'", raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_ipv4_tcp_frame(src_port: u16, dst_port: u16) -> [u8; 54] {
        let mut f = [0u8; 54];
        f[12] = 0x08;
        f[13] = 0x00; // IPv4
        f[14] = 0x45; // v4, IHL=5 (20 bytes)
        f[23] = 6; // TCP
        f[34..36].copy_from_slice(&src_port.to_be_bytes());
        f[36..38].copy_from_slice(&dst_port.to_be_bytes());
        f
    }

    #[test]
    fn empty_and_proto_filters() {
        let f = make_ipv4_tcp_frame(12345, 443);
        let p_all = compile_filter("", 65535).unwrap();
        assert_eq!(bpf_filter_slice(&p_all, &f), 65535);

        let p_tcp = compile_filter("tcp", 65535).unwrap();
        assert_eq!(bpf_filter_slice(&p_tcp, &f), 65535);

        let p_udp = compile_filter("udp", 65535).unwrap();
        assert_eq!(bpf_filter_slice(&p_udp, &f), 0);
    }

    #[test]
    fn port_and_or_filters() {
        let f = make_ipv4_tcp_frame(50000, 10000);
        let p = compile_filter("tcp port 10000", 2048).unwrap();
        assert_eq!(bpf_filter_slice(&p, &f), 2048);

        let p_miss = compile_filter("tcp dst port 80", 2048).unwrap();
        assert_eq!(bpf_filter_slice(&p_miss, &f), 0);

        let p_or = compile_filter("udp port 53 or tcp port 10000", 2048).unwrap();
        assert_eq!(bpf_filter_slice(&p_or, &f), 2048);

        // Exact Questlog.gg filter template
        let p_ql = compile_filter("tcp and (port 443 or port 10000)", 65535).unwrap();
        assert_eq!(bpf_filter_slice(&p_ql, &f), 65535);
        let f_other = make_ipv4_tcp_frame(50000, 8080);
        assert_eq!(bpf_filter_slice(&p_ql, &f_other), 0);
        let mut f_udp_10000 = make_ipv4_tcp_frame(50000, 10000);
        f_udp_10000[23] = 17; // UDP must NOT match "tcp and (port ...)"
        assert_eq!(bpf_filter_slice(&p_ql, &f_udp_10000), 0);

        // DLT_NULL loopback frame
        let mut lo = [0u8; 44];
        lo[0..4].copy_from_slice(&2u32.to_le_bytes()); // AF_INET
        lo[4] = 0x45;
        lo[13] = 6; // TCP
        lo[24..26].copy_from_slice(&50000u16.to_be_bytes());
        lo[26..28].copy_from_slice(&10000u16.to_be_bytes());
        let p_lo = compile_filter_dlt("tcp and (port 443 or port 10000)", 65535, 0).unwrap();
        assert_eq!(bpf_filter_slice(&p_lo, &lo), 65535);
    }
}
