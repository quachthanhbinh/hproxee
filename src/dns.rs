//! DNS: placeholder ("fake") IPs, passive IP -> name learning, and a small resolver.
use crate::sys::{self, redirect::State};
use anyhow::{Result, bail};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const A: u16 = 1;
pub const AAAA: u16 = 28;
/// HTTPS records can carry IP hints, which would let an app skip the placeholder IP.
pub const HTTPS: u16 = 65;

/// 198.18.0.0/15 is reserved for benchmarking, so it never appears on the internet.
const FAKE_BASE: u32 = 0xC612_0000;
const FAKE_SIZE: u32 = 1 << 17;

#[derive(Debug, PartialEq)]
pub struct Question {
    pub name: String,
    pub qtype: u16,
    /// Offset just past the question.
    end: usize,
}

fn be16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(o..o + 2)?.try_into().ok()?))
}

fn read_name(b: &[u8], mut o: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut end = None;
    // Bounded, so looping compression pointers cannot hang us.
    for _ in 0..128 {
        let n = *b.get(o)? as usize;
        match n {
            0 => return Some((name, end.unwrap_or(o + 1))),
            1..=63 => {
                if !name.is_empty() {
                    name.push('.');
                }
                name.push_str(&String::from_utf8_lossy(b.get(o + 1..o + 1 + n)?));
                o += 1 + n;
            }
            192.. => {
                end.get_or_insert(o + 2);
                o = (be16(b, o)? & 0x3fff) as usize;
            }
            _ => return None,
        }
    }
    None
}

fn question(b: &[u8]) -> Option<Question> {
    if be16(b, 4)? != 1 {
        return None;
    }
    let (name, o) = read_name(b, 12)?;
    Some(Question { name, qtype: be16(b, o)?, end: o + 4 }).filter(|q| b.len() >= q.end)
}

pub fn parse_query(b: &[u8]) -> Option<Question> {
    // Standard query only: QR and opcode are zero.
    if be16(b, 2)? & 0xf800 != 0 { None } else { question(b) }
}

/// Successful reply to `query`; no `ip` means the name has no record of that type.
pub fn answer(query: &[u8], q: &Question, ip: Option<Ipv4Addr>) -> Vec<u8> {
    let mut r = query[..q.end].to_vec();
    r[2] = 0x80 | (query[2] & 1); // response, RD copied
    r[3] = 0x80; // RA, no error
    r[6..12].fill(0);
    if let Some(ip) = ip {
        r[7] = 1;
        r.extend([0xc0, 12, 0, A as u8, 0, 1, 0, 0, 0, 1, 0, 4]); // TTL 1 s
        r.extend(ip.octets());
    }
    r
}

/// Question name and address records of a response.
pub fn parse_answers(b: &[u8]) -> Option<(String, Vec<IpAddr>)> {
    if be16(b, 2)? & 0x8000 == 0 {
        return None;
    }
    let q = question(b)?;
    let mut o = q.end;
    let mut ips = vec![];
    for _ in 0..be16(b, 6)? {
        o = read_name(b, o)?.1;
        let (t, len) = (be16(b, o)?, be16(b, o + 8)? as usize);
        let data = b.get(o + 10..o + 10 + len)?;
        match (t, len) {
            (A, 4) => ips.push(IpAddr::from(<[u8; 4]>::try_from(data).ok()?)),
            (AAAA, 16) => ips.push(IpAddr::from(<[u8; 16]>::try_from(data).ok()?)),
            _ => {}
        }
        o += 10 + len;
    }
    Some((q.name, ips))
}

fn build_query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>> {
    let mut b = vec![];
    b.extend(id.to_be_bytes());
    b.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for l in name.trim_end_matches('.').split('.') {
        if l.is_empty() || l.len() > 63 {
            bail!("invalid host name '{name}'");
        }
        b.push(l.len() as u8);
        b.extend(l.as_bytes());
    }
    b.push(0);
    b.extend(qtype.to_be_bytes());
    b.extend([0, 1]);
    Ok(b)
}

#[derive(Default)]
struct Fake {
    next: u32,
    by_name: HashMap<String, Ipv4Addr>,
    by_ip: HashMap<Ipv4Addr, String>,
}

#[derive(Default)]
pub struct Dns {
    fake: Mutex<Fake>,
    learned: Mutex<HashMap<IpAddr, (String, Instant)>>,
    /// Local UDP ports of our own resolver, which must bypass interception.
    own_ports: Mutex<HashSet<u16>>,
}

pub fn is_fake(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(a) if u32::from(a) & !(FAKE_SIZE - 1) == FAKE_BASE)
}

impl Dns {
    pub fn fake_for(&self, name: &str) -> Ipv4Addr {
        let name = name.to_lowercase();
        let mut f = self.fake.lock().unwrap();
        if let Some(ip) = f.by_name.get(&name) {
            return *ip;
        }
        // Skips .0; wraps around and reuses the oldest address when the range is full.
        let ip = Ipv4Addr::from(FAKE_BASE + 1 + f.next);
        f.next = (f.next + 1) % (FAKE_SIZE - 2);
        if let Some(old) = f.by_ip.insert(ip, name.clone()) {
            f.by_name.remove(&old);
        }
        f.by_name.insert(name, ip);
        ip
    }

    pub fn learn(&self, response: &[u8]) {
        let Some((name, ips)) = parse_answers(response) else { return };
        let mut m = self.learned.lock().unwrap();
        if m.len() > 20_000 {
            m.retain(|_, (_, t)| t.elapsed() < Duration::from_secs(1800));
        }
        for ip in ips {
            m.insert(ip, (name.to_lowercase(), Instant::now()));
        }
    }

    pub fn name_of(&self, ip: IpAddr) -> Option<String> {
        match ip {
            IpAddr::V4(a) if is_fake(ip) => self.fake.lock().unwrap().by_ip.get(&a).cloned(),
            _ => self.learned.lock().unwrap().get(&ip).map(|x| x.0.clone()),
        }
    }

    pub fn is_own_port(&self, port: u16) -> bool {
        self.own_ports.lock().unwrap().contains(&port)
    }

    /// Resolve for real. With `bypass`, ask the DNS servers from a socket that our own
    /// interception ignores; the system resolver would return placeholder IPs.
    pub(crate) async fn resolve(
        &self,
        sockets: &State,
        host: &str,
        port: u16,
        bypass: bool,
    ) -> Result<Vec<SocketAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        if bypass && host.contains('.') {
            for server in sys::dns_servers() {
                if let Ok(ips) = self.ask(sockets, server, host).await
                    && !ips.is_empty()
                {
                    return Ok(ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect());
                }
            }
        }
        // Names our DNS query cannot find may still be in the hosts file or on the LAN.
        let found = tokio::net::lookup_host((host, port)).await;
        let v: Vec<_> = found.into_iter().flatten().filter(|a| !is_fake(a.ip())).collect();
        if v.is_empty() {
            bail!("cannot resolve '{host}'");
        }
        Ok(v)
    }

    async fn ask(&self, sockets: &State, server: IpAddr, host: &str) -> Result<Vec<IpAddr>> {
        let sock = sockets.udp(server).await?;
        let port = sock.local_addr()?.port();
        self.own_ports.lock().unwrap().insert(port);
        let _guard = PortGuard(self, port);
        sock.connect((server, 53)).await?;
        let id = port ^ std::process::id() as u16;
        sock.send(&build_query(id, host, A)?).await?;
        let mut buf = [0u8; 4096];
        let wait = async {
            loop {
                let n = sock.recv(&mut buf).await?;
                if be16(&buf[..n], 0) == Some(id)
                    && let Some((name, ips)) = parse_answers(&buf[..n])
                    && name.eq_ignore_ascii_case(host.trim_end_matches('.'))
                {
                    return Ok(ips);
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(3), wait).await?
    }
}

struct PortGuard<'a>(&'a Dns, u16);
impl Drop for PortGuard<'_> {
    fn drop(&mut self) {
        self.0.own_ports.lock().unwrap().remove(&self.1);
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn query(name: &str, qtype: u16) -> Vec<u8> {
        build_query(0x1234, name, qtype).unwrap()
    }

    #[test]
    fn query_and_answer() {
        let b = query("www.Example.com", A);
        let q = parse_query(&b).unwrap();
        assert_eq!((q.name.as_str(), q.qtype), ("www.Example.com", A));
        let r = answer(&b, &q, Some("198.18.0.1".parse().unwrap()));
        assert_eq!(&r[..2], &[0x12, 0x34]);
        let (n, ips) = parse_answers(&r).unwrap();
        assert_eq!((n.as_str(), ips), ("www.Example.com", vec!["198.18.0.1".parse().unwrap()]));
        assert!(parse_answers(&answer(&b, &q, None)).unwrap().1.is_empty());
        assert!(parse_query(&r).is_none());
    }

    #[test]
    fn hostile_input() {
        let mut b = query("a.com", A);
        b[12] = 0xc0;
        b[13] = 12; // a pointer to itself
        assert!(parse_query(&b).is_none());
        for n in 0..b.len() {
            let _ = (parse_query(&b[..n]), parse_answers(&b[..n]));
        }
    }

    #[test]
    fn fake_ips_are_stable() {
        let d = Dns::default();
        let a = d.fake_for("A.com");
        assert_eq!(a, d.fake_for("a.com"));
        assert_ne!(a, d.fake_for("b.com"));
        assert!(is_fake(a.into()) && !is_fake("198.20.0.0".parse().unwrap()));
        assert_eq!(d.name_of(a.into()).as_deref(), Some("a.com"));
    }

    #[test]
    fn learns_names() {
        let d = Dns::default();
        let b = query("Site.com", A);
        d.learn(&answer(&b, &parse_query(&b).unwrap(), Some("5.6.7.8".parse().unwrap())));
        assert_eq!(d.name_of("5.6.7.8".parse().unwrap()).as_deref(), Some("site.com"));
    }
}
