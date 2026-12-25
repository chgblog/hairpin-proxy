use std::net::Ipv4Addr;

pub const ETH_HDR_LEN: usize = 14;
const ETH_TYPE_IPV4: u16 = 0x0800;
const IP_PROTO_TCP: u8 = 6;
const IP_FRAG_MASK: u16 = 0x3fff; // More Fragments (0x2000) | Fragment Offset (0x1fff)
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_ACK: u8 = 0x10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpPacketMeta {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub is_syn_only: bool,
    pub ip_hdr_len: usize,
    pub ip_total_len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseResult {
    Tcp(TcpPacketMeta),
    /// IPv4 TCP packet with `total_len == 0` (typically caused by NIC LSO/TSO offload)
    PossibleLso,
    NotTarget,
}

pub fn parse_ipv4_tcp(frame: &[u8]) -> ParseResult {
    if frame.len() < ETH_HDR_LEN + 20 {
        return ParseResult::NotTarget;
    }
    let eth_type = u16::from_be_bytes([frame[12], frame[13]]);
    if eth_type != ETH_TYPE_IPV4 {
        return ParseResult::NotTarget;
    }

    let ip = &frame[ETH_HDR_LEN..];
    if (ip[0] >> 4) != 4 {
        return ParseResult::NotTarget;
    }
    let ip_hdr_len = ((ip[0] & 0x0f) as usize) * 4;
    if ip_hdr_len < 20 || ip.len() < ip_hdr_len {
        return ParseResult::NotTarget;
    }
    if ip[9] != IP_PROTO_TCP {
        return ParseResult::NotTarget;
    }

    // Skip fragmented IPv4 packets so we never misinterpret fragment payload as a TCP header
    let frag_field = u16::from_be_bytes([ip[6], ip[7]]);
    if (frag_field & IP_FRAG_MASK) != 0 {
        return ParseResult::NotTarget;
    }

    let ip_total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    if ip_total_len == 0 {
        return ParseResult::PossibleLso;
    }
    if ip_total_len < ip_hdr_len + 20 || ETH_HDR_LEN + ip_total_len > frame.len() {
        return ParseResult::NotTarget;
    }

    let tcp = &ip[ip_hdr_len..ip_total_len];
    let tcp_hdr_len = ((tcp[12] >> 4) as usize) * 4;
    if tcp_hdr_len < 20 || tcp.len() < tcp_hdr_len {
        return ParseResult::NotTarget;
    }

    let flags = tcp[13];
    ParseResult::Tcp(TcpPacketMeta {
        src_ip: Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]),
        dst_ip: Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]),
        src_port: u16::from_be_bytes([tcp[0], tcp[1]]),
        dst_port: u16::from_be_bytes([tcp[2], tcp[3]]),
        is_syn_only: (flags & TCP_FLAG_SYN) != 0 && (flags & TCP_FLAG_ACK) == 0,
        ip_hdr_len,
        ip_total_len,
    })
}

/// Forward Hairpin NAT: `LocalIP:AppPort -> Remote:OrigDstPort`
/// rewritten to `Remote:AppPort -> LocalIP:ProxyPort` for MSTCP reinjection.
pub fn rewrite_forward_hairpin(frame: &mut [u8], meta: &TcpPacketMeta, proxy_port: u16) {
    swap_mac(frame);
    swap_ipv4(frame);

    let tcp_off = ETH_HDR_LEN + meta.ip_hdr_len;
    frame[tcp_off + 2..tcp_off + 4].copy_from_slice(&proxy_port.to_be_bytes());

    recompute_ipv4_and_tcp_checksums(frame, meta.ip_hdr_len, meta.ip_total_len);
}

/// Reverse Hairpin NAT: `LocalIP:ProxyPort -> Remote:AppPort`
/// restored to `Remote:OrigDstPort -> LocalIP:AppPort` for MSTCP delivery to app.
pub fn rewrite_reverse_hairpin(frame: &mut [u8], meta: &TcpPacketMeta, orig_dst_port: u16) {
    swap_mac(frame);
    swap_ipv4(frame);

    let tcp_off = ETH_HDR_LEN + meta.ip_hdr_len;
    frame[tcp_off..tcp_off + 2].copy_from_slice(&orig_dst_port.to_be_bytes());

    recompute_ipv4_and_tcp_checksums(frame, meta.ip_hdr_len, meta.ip_total_len);
}

fn swap_mac(frame: &mut [u8]) {
    let mut dst = [0u8; 6];
    dst.copy_from_slice(&frame[0..6]);
    frame.copy_within(6..12, 0);
    frame[6..12].copy_from_slice(&dst);
}

fn swap_ipv4(frame: &mut [u8]) {
    let src_start = ETH_HDR_LEN + 12;
    let dst_start = ETH_HDR_LEN + 16;
    let mut src = [0u8; 4];
    src.copy_from_slice(&frame[src_start..src_start + 4]);
    frame.copy_within(dst_start..dst_start + 4, src_start);
    frame[dst_start..dst_start + 4].copy_from_slice(&src);
}

/// Full software recalculation of IPv4 header checksum and TCP checksum (RFC 1071),
/// avoiding dropped packets caused by NIC hardware checksum offload on `OnSend`.
pub fn recompute_ipv4_and_tcp_checksums(frame: &mut [u8], ip_hdr_len: usize, ip_total_len: usize) {
    let ip_end = ETH_HDR_LEN + ip_hdr_len;
    frame[ETH_HDR_LEN + 10] = 0;
    frame[ETH_HDR_LEN + 11] = 0;
    let ip_cksum = internet_checksum(&frame[ETH_HDR_LEN..ip_end], 0);
    frame[ETH_HDR_LEN + 10..ETH_HDR_LEN + 12].copy_from_slice(&ip_cksum.to_be_bytes());

    let tcp_start = ip_end;
    let tcp_end = ETH_HDR_LEN + ip_total_len;
    let tcp_len = (tcp_end - tcp_start) as u16;

    frame[tcp_start + 16] = 0;
    frame[tcp_start + 17] = 0;

    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&frame[ETH_HDR_LEN + 12..ETH_HDR_LEN + 16]);
    pseudo[4..8].copy_from_slice(&frame[ETH_HDR_LEN + 16..ETH_HDR_LEN + 20]);
    pseudo[8] = 0;
    pseudo[9] = IP_PROTO_TCP;
    pseudo[10..12].copy_from_slice(&tcp_len.to_be_bytes());

    let pseudo_sum = sum_bytes(&pseudo);
    let tcp_cksum = internet_checksum(&frame[tcp_start..tcp_end], pseudo_sum);
    frame[tcp_start + 16..tcp_start + 18].copy_from_slice(&tcp_cksum.to_be_bytes());
}

fn sum_bytes(data: &[u8]) -> u32 {
    let mut acc: u64 = 0;

    // Accumulate 8 bytes per iteration as two u32 words into a u64 to eliminate
    // 64-bit carry-chain dependencies and enable SIMD auto-vectorization while
    // guaranteeing zero overflow for any IPv4 packet size.
    let mut chunks8 = data.chunks_exact(8);
    for c in &mut chunks8 {
        acc += u32::from_be_bytes([c[0], c[1], c[2], c[3]]) as u64;
        acc += u32::from_be_bytes([c[4], c[5], c[6], c[7]]) as u64;
    }

    let mut rem = chunks8.remainder();
    if rem.len() >= 4 {
        acc += u32::from_be_bytes([rem[0], rem[1], rem[2], rem[3]]) as u64;
        rem = &rem[4..];
    }
    if rem.len() >= 2 {
        acc += u16::from_be_bytes([rem[0], rem[1]]) as u64;
        rem = &rem[2..];
    }
    if let Some(&last) = rem.first() {
        acc += (last as u64) << 8;
    }

    // Fold 64-bit accumulator down to <= 0x1_0001 so callers can safely add an initial u32 sum.
    acc = (acc & 0xffff_ffff) + (acc >> 32);
    acc = (acc & 0xffff) + (acc >> 16);
    acc = (acc & 0xffff) + (acc >> 16);
    acc as u32
}

fn internet_checksum(data: &[u8], initial: u32) -> u16 {
    let mut sum = initial + sum_bytes(data);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn internet_checksum_u16_ref(data: &[u8], initial: u32) -> u16 {
        let mut sum = initial;
        let mut chunks = data.chunks_exact(2);
        for c in &mut chunks {
            sum += u16::from_be_bytes([c[0], c[1]]) as u32;
        }
        if let Some(&rem) = chunks.remainder().first() {
            sum += (rem as u32) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn build_tcp_frame(payload: &[u8], flags: u8, pad_to_min_eth: bool) -> Vec<u8> {
        let ip_total_len = 20 + 20 + payload.len();
        let total_len = if pad_to_min_eth {
            (ETH_HDR_LEN + ip_total_len).max(60)
        } else {
            ETH_HDR_LEN + ip_total_len
        };
        let mut frame = vec![0u8; total_len];
        frame[0..6].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        frame[6..12].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        frame[12..14].copy_from_slice(&ETH_TYPE_IPV4.to_be_bytes());

        let ip = &mut frame[ETH_HDR_LEN..ETH_HDR_LEN + 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(ip_total_len as u16).to_be_bytes());
        ip[8] = 64;
        ip[9] = IP_PROTO_TCP;
        ip[12..16].copy_from_slice(&[192, 168, 1, 10]);
        ip[16..20].copy_from_slice(&[93, 184, 216, 34]);

        let tcp = &mut frame[ETH_HDR_LEN + 20..ETH_HDR_LEN + 40];
        tcp[0..2].copy_from_slice(&54321u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = flags;

        frame[ETH_HDR_LEN + 40..ETH_HDR_LEN + 40 + payload.len()].copy_from_slice(payload);
        frame
    }

    fn verify_tcp_checksum(frame: &[u8], ip_hdr_len: usize, ip_total_len: usize) -> u16 {
        let tcp_start = ETH_HDR_LEN + ip_hdr_len;
        let tcp_end = ETH_HDR_LEN + ip_total_len;
        let tcp_len = (tcp_end - tcp_start) as u16;
        let mut pseudo = [0u8; 12];
        pseudo[0..4].copy_from_slice(&frame[ETH_HDR_LEN + 12..ETH_HDR_LEN + 16]);
        pseudo[4..8].copy_from_slice(&frame[ETH_HDR_LEN + 16..ETH_HDR_LEN + 20]);
        pseudo[9] = IP_PROTO_TCP;
        pseudo[10..12].copy_from_slice(&tcp_len.to_be_bytes());
        internet_checksum(&frame[tcp_start..tcp_end], sum_bytes(&pseudo))
    }

    #[test]
    fn hairpin_forward_and_reverse_roundtrip() {
        let mut frame = build_tcp_frame(&[], TCP_FLAG_SYN, true);
        let ParseResult::Tcp(meta) = parse_ipv4_tcp(&frame) else {
            panic!("expected valid TCP SYN");
        };
        assert!(meta.is_syn_only);

        rewrite_forward_hairpin(&mut frame, &meta, 18080);
        let ParseResult::Tcp(fwd) = parse_ipv4_tcp(&frame) else {
            panic!("expected valid rewritten TCP");
        };
        assert_eq!(fwd.src_ip, Ipv4Addr::new(93, 184, 216, 34));
        assert_eq!(fwd.dst_ip, Ipv4Addr::new(192, 168, 1, 10));
        assert_eq!(fwd.src_port, 54321);
        assert_eq!(fwd.dst_port, 18080);
        assert_eq!(
            internet_checksum(&frame[ETH_HDR_LEN..ETH_HDR_LEN + 20], 0),
            0
        );
        assert_eq!(verify_tcp_checksum(&frame, 20, 40), 0);

        // Simulate proxy reply (192.168.1.10:18080 -> 93.184.216.34:54321)
        swap_mac(&mut frame);
        swap_ipv4(&mut frame);
        let tcp_off = ETH_HDR_LEN + 20;
        frame[tcp_off..tcp_off + 2].copy_from_slice(&18080u16.to_be_bytes());
        frame[tcp_off + 2..tcp_off + 4].copy_from_slice(&54321u16.to_be_bytes());
        let ParseResult::Tcp(ret_meta) = parse_ipv4_tcp(&frame) else {
            panic!("expected valid proxy reply");
        };

        rewrite_reverse_hairpin(&mut frame, &ret_meta, 443);
        let ParseResult::Tcp(rev) = parse_ipv4_tcp(&frame) else {
            panic!("expected valid reverse-NAT frame");
        };
        assert_eq!(rev.src_ip, Ipv4Addr::new(93, 184, 216, 34));
        assert_eq!(rev.dst_ip, Ipv4Addr::new(192, 168, 1, 10));
        assert_eq!(rev.src_port, 443);
        assert_eq!(rev.dst_port, 54321);
        assert_eq!(
            internet_checksum(&frame[ETH_HDR_LEN..ETH_HDR_LEN + 20], 0),
            0
        );
        assert_eq!(verify_tcp_checksum(&frame, 20, 40), 0);
    }

    #[test]
    fn odd_length_payload_checksum_is_valid() {
        let mut frame = build_tcp_frame(b"hello!", TCP_FLAG_ACK, false);
        frame.push(0x41); // make payload 7 bytes (odd)
        let new_total = 47u16;
        frame[ETH_HDR_LEN + 2..ETH_HDR_LEN + 4].copy_from_slice(&new_total.to_be_bytes());

        let ParseResult::Tcp(meta) = parse_ipv4_tcp(&frame) else {
            panic!("expected valid TCP frame");
        };
        rewrite_forward_hairpin(&mut frame, &meta, 18081);
        assert_eq!(
            internet_checksum(&frame[ETH_HDR_LEN..ETH_HDR_LEN + 20], 0),
            0
        );
        assert_eq!(verify_tcp_checksum(&frame, 20, 47), 0);
    }

    #[test]
    fn fast_checksum_matches_u16_reference_across_lengths_and_all_ff() {
        for len in (0..=64).chain([1459, 1460, 1500, 4097]) {
            let data: Vec<u8> = (0..len)
                .map(|i| ((i * 73 + 19) & 0xff) as u8)
                .collect();
            assert_eq!(
                internet_checksum(&data, 0),
                internet_checksum_u16_ref(&data, 0),
                "mismatch at len={len} with initial=0"
            );
            assert_eq!(
                internet_checksum(&data, 0x1_2345),
                internet_checksum_u16_ref(&data, 0x1_2345),
                "mismatch at len={len} with initial=0x1_2345"
            );
        }

        // Maximum carry stress: all-0xFF payload with large pseudo-header initial sum
        let all_ff = vec![0xffu8; 4097];
        let pseudo_max = sum_bytes(&[0xffu8; 12]);
        assert_eq!(
            internet_checksum(&all_ff, pseudo_max),
            internet_checksum_u16_ref(&all_ff, pseudo_max)
        );

        // Full MTU TCP frame rewrite roundtrip
        let payload: Vec<u8> = (0..1460).map(|i| (i & 0xff) as u8).collect();
        let mut frame = build_tcp_frame(&payload, TCP_FLAG_ACK, false);
        let ParseResult::Tcp(meta) = parse_ipv4_tcp(&frame) else {
            panic!("expected valid MTU TCP frame");
        };
        rewrite_forward_hairpin(&mut frame, &meta, 18080);
        assert_eq!(
            internet_checksum(&frame[ETH_HDR_LEN..ETH_HDR_LEN + 20], 0),
            0
        );
        assert_eq!(verify_tcp_checksum(&frame, 20, 40 + 1460), 0);
    }

    #[test]
    fn fragmented_ipv4_is_ignored() {
        let mut frame = build_tcp_frame(b"abcd", TCP_FLAG_ACK, false);
        // Set More Fragments flag (0x2000)
        frame[ETH_HDR_LEN + 6] = 0x20;
        assert_eq!(parse_ipv4_tcp(&frame), ParseResult::NotTarget);
    }

    #[test]
    fn lso_zero_total_length_is_detected() {
        let mut frame = build_tcp_frame(b"abcd", TCP_FLAG_ACK, false);
        frame[ETH_HDR_LEN + 2] = 0;
        frame[ETH_HDR_LEN + 3] = 0;
        assert_eq!(parse_ipv4_tcp(&frame), ParseResult::PossibleLso);
    }
}
