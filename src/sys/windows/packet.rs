//! Minimal IPv4/IPv6 + TCP/UDP header access. Checksums are fixed later by WinDivert.
use std::net::{IpAddr, SocketAddr};

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Info {
    pub proto: u8,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    /// Offset of the TCP/UDP header.
    pub l4: usize,
}

fn u16_at(p: &[u8], o: usize) -> u16 {
    u16::from_be_bytes([p[o], p[o + 1]])
}

pub fn parse(p: &[u8]) -> Option<Info> {
    let (proto, l4, src, dst): (u8, usize, IpAddr, IpAddr) = match p.first()? >> 4 {
        4 if p.len() >= 20 => {
            let ihl = (p[0] & 15) as usize * 4;
            // Later fragments carry no port numbers.
            if ihl < 20 || u16_at(p, 6) & 0x1fff != 0 {
                return None;
            }
            let a = |o: usize| <[u8; 4]>::try_from(&p[o..o + 4]).unwrap();
            (p[9], ihl, a(12).into(), a(16).into())
        }
        6 if p.len() >= 40 => {
            let a = |o: usize| <[u8; 16]>::try_from(&p[o..o + 16]).unwrap();
            (p[6], 40, a(8).into(), a(24).into())
        }
        _ => return None,
    };
    let min = match proto {
        TCP => 20,
        UDP => 8,
        _ => return None,
    };
    if p.len() < l4 + min {
        return None;
    }
    Some(Info {
        proto,
        l4,
        src: SocketAddr::new(src, u16_at(p, l4)),
        dst: SocketAddr::new(dst, u16_at(p, l4 + 2)),
    })
}

pub fn is_syn(p: &[u8], i: &Info) -> bool {
    p[i.l4 + 13] & (SYN | ACK | RST) == SYN
}

pub fn udp_payload<'a>(p: &'a [u8], i: &Info) -> &'a [u8] {
    let end = p.len().min(i.l4 + u16_at(p, i.l4 + 4) as usize).max(i.l4 + 8);
    &p[i.l4 + 8..end]
}

/// Replace source and destination. Both must be of the packet's own IP family.
pub fn set_addrs(p: &mut [u8], l4: usize, src: SocketAddr, dst: SocketAddr) {
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            p[12..16].copy_from_slice(&s.octets());
            p[16..20].copy_from_slice(&d.octets());
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            p[8..24].copy_from_slice(&s.octets());
            p[24..40].copy_from_slice(&d.octets());
        }
        _ => unreachable!("mixed address families"),
    }
    p[l4..l4 + 2].copy_from_slice(&src.port().to_be_bytes());
    p[l4 + 2..l4 + 4].copy_from_slice(&dst.port().to_be_bytes());
}

fn set_ip_len(p: &mut [u8]) {
    let n = p.len();
    if p[0] >> 4 == 4 {
        p[2..4].copy_from_slice(&(n as u16).to_be_bytes());
    } else {
        p[4..6].copy_from_slice(&((n - 40) as u16).to_be_bytes());
    }
}

/// The RST a remote host would send to refuse this TCP segment.
pub fn make_rst(p: &[u8], i: &Info) -> Vec<u8> {
    let mut r = p[..i.l4 + 20].to_vec();
    set_addrs(&mut r, i.l4, i.dst, i.src);
    set_ip_len(&mut r);
    let seq = u32::from_be_bytes(p[i.l4 + 4..i.l4 + 8].try_into().unwrap());
    let ack = seq.wrapping_add((p[i.l4 + 13] & (SYN | FIN) != 0) as u32);
    let t = &mut r[i.l4..];
    t[4..8].fill(0);
    t[8..12].copy_from_slice(&ack.to_be_bytes());
    t[12] = 5 << 4;
    t[13] = RST | ACK;
    t[14..20].fill(0);
    r
}

/// A UDP reply to packet `p` carrying `payload`.
pub fn make_udp_reply(p: &[u8], i: &Info, payload: &[u8]) -> Vec<u8> {
    let mut r = p[..i.l4 + 8].to_vec();
    r.extend_from_slice(payload);
    set_addrs(&mut r, i.l4, i.dst, i.src);
    set_ip_len(&mut r);
    r[i.l4 + 4..i.l4 + 6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    r[i.l4 + 6..i.l4 + 8].fill(0);
    r
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub const SYN_FLAG: u8 = SYN;
    pub const ACK_FLAG: u8 = ACK;

    pub fn v4(proto: u8, src: &str, dst: &str, l4: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        p[8] = 64;
        p[9] = proto;
        p.extend_from_slice(l4);
        set_addrs(&mut p, 20, src.parse().unwrap(), dst.parse().unwrap());
        set_ip_len(&mut p);
        p
    }
    pub fn v6(proto: u8, src: &str, dst: &str, l4: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x60;
        p[6] = proto;
        p[7] = 64;
        p.extend_from_slice(l4);
        set_addrs(&mut p, 40, src.parse().unwrap(), dst.parse().unwrap());
        set_ip_len(&mut p);
        p
    }
    pub fn tcp(seq: u32, flags: u8) -> Vec<u8> {
        let mut t = vec![0u8; 24];
        t[4..8].copy_from_slice(&seq.to_be_bytes());
        t[12] = 6 << 4;
        t[13] = flags;
        t
    }

    #[test]
    fn parse_and_rewrite_v4() {
        let mut p = v4(TCP, "10.0.0.2:5000", "1.2.3.4:443", &tcp(7, SYN));
        let i = parse(&p).unwrap();
        assert_eq!(i.src, "10.0.0.2:5000".parse().unwrap());
        assert_eq!(i.dst, "1.2.3.4:443".parse().unwrap());
        assert!(is_syn(&p, &i));
        set_addrs(&mut p, i.l4, "1.2.3.4:5000".parse().unwrap(), "10.0.0.2:9".parse().unwrap());
        assert_eq!(parse(&p).unwrap().dst, "10.0.0.2:9".parse().unwrap());
    }

    #[test]
    fn parse_and_rewrite_v6() {
        let mut p = vec![0u8; 40];
        p[0] = 0x60;
        p[6] = TCP;
        p.extend(tcp(1, SYN | ACK));
        let (a, b) = ("[2001:db8::1]:10".parse().unwrap(), "[2001:db8::2]:20".parse().unwrap());
        set_addrs(&mut p, 40, a, b);
        let i = parse(&p).unwrap();
        assert_eq!((i.src, i.dst), (a, b));
        assert!(!is_syn(&p, &i));
    }

    #[test]
    fn rst_acknowledges_syn() {
        let p = v4(TCP, "10.0.0.2:5000", "1.2.3.4:443", &tcp(0xffff_ffff, SYN));
        let r = make_rst(&p, &parse(&p).unwrap());
        assert_eq!((r.len(), u16_at(&r, 2)), (40, 40));
        assert_eq!(&r[28..32], &[0, 0, 0, 0]); // seq + 1 wraps
        assert_eq!(r[33], RST | ACK);
        assert_eq!(parse(&r).unwrap().dst, "10.0.0.2:5000".parse().unwrap());
    }

    #[test]
    fn malformed_is_ignored() {
        assert!(parse(&[]).is_none());
        assert!(parse(&[0x45; 10]).is_none());
        let p = v4(TCP, "1.1.1.1:1", "2.2.2.2:2", &tcp(1, SYN));
        assert!(parse(&p[..30]).is_none());
    }

    #[test]
    fn udp_reply() {
        let p =
            v4(UDP, "10.0.0.2:5000", "8.8.8.8:53", &[0, 0, 0, 0, 0, 10, 0, 0, b'h', b'i']);
        let i = parse(&p).unwrap();
        assert_eq!(udp_payload(&p, &i), b"hi");
        let r = make_udp_reply(&p, &i, b"hello");
        let j = parse(&r).unwrap();
        assert_eq!((j.src, j.dst, udp_payload(&r, &j)), (i.dst, i.src, &b"hello"[..]));
    }
}
