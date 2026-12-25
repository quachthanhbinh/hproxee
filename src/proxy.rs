//! Client side of SOCKS4/4A/5 and HTTP proxies, and tunnelling through several of them.
use crate::config::{Protocol, ProxyServer};
use crate::dns::Dns;
use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use std::fmt;
use std::net::IpAddr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

pub const MAX_HEAD: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq)]
pub enum Host {
    Name(String),
    Ip(IpAddr),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Target {
    pub host: Host,
    pub port: u16,
}

impl Target {
    pub fn new(host: &str, port: u16) -> Self {
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        let host = bare.parse().map_or_else(|_| Host::Name(host.into()), Host::Ip);
        Self { host, port }
    }
    /// Parse `host:port`, `[v6]:port` or `host`.
    pub fn parse(s: &str, default_port: u16) -> Result<Self> {
        let (h, p) = match s.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') || h.ends_with(']') => {
                (h, p.parse().with_context(|| format!("bad port in '{s}'"))?)
            }
            _ => (s, default_port),
        };
        if h.is_empty() || h.contains(|c: char| c.is_whitespace() || c.is_control()) {
            bail!("bad address '{s}'");
        }
        Ok(Self::new(h, p))
    }
    pub fn host_text(&self) -> String {
        match &self.host {
            Host::Name(n) => n.clone(),
            Host::Ip(ip) => ip.to_string(),
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match &self.host {
            Host::Ip(IpAddr::V6(a)) => write!(f, "[{a}]:{}", self.port),
            _ => write!(f, "{}:{}", self.host_text(), self.port),
        }
    }
}

/// The proxy works but could not (or would not) reach the target.
#[derive(Debug)]
pub struct TargetRefused(pub String);
impl fmt::Display for TargetRefused {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for TargetRefused {}

pub struct Resolver<'a> {
    pub dns: &'a Dns,
    pub(crate) sockets: &'a crate::sys::redirect::State,
    /// See [`Dns::resolve`].
    pub bypass: bool,
}

impl Resolver<'_> {
    pub async fn connect(&self, t: &Target) -> Result<TcpStream> {
        let mut last = anyhow!("no address for {t}");
        for a in self.dns.resolve(self.sockets, &t.host_text(), t.port, self.bypass).await? {
            match self.sockets.connect(a).await {
                Ok(s) => {
                    let _ = s.set_nodelay(true);
                    return Ok(s);
                }
                Err(e) => last = anyhow!("cannot connect to {a}: {e}"),
            }
        }
        Err(last)
    }
}

/// Connect to `target` through `proxies`, in order. When the last proxy is
/// [`Protocol::Http`] the caller must rewrite the request with [`to_proxy_form`].
pub async fn connect(
    proxies: &[&ProxyServer],
    target: &Target,
    r: &Resolver<'_>,
    timeout: Duration,
) -> Result<TcpStream> {
    let first = proxies.first().context("the chain has no proxies")?;
    let work = async {
        let mut s = r
            .connect(&Target::new(&first.host, first.port))
            .await
            .with_context(|| format!("proxy '{}'", first.name))?;
        for (n, p) in proxies.iter().enumerate() {
            let hop = proxies.get(n + 1).map(|q| Target::new(&q.host, q.port));
            if p.protocol == Protocol::Http {
                if hop.is_some() {
                    bail!("'{}': a plain HTTP proxy can only be last in a chain", p.name);
                }
                continue;
            }
            handshake(&mut s, p, hop.as_ref().unwrap_or(target), r)
                .await
                .with_context(|| format!("proxy '{}'", p.name))?;
        }
        Ok(s)
    };
    match tokio::time::timeout(timeout, work).await {
        Ok(x) => x,
        Err(_) => bail!("timed out after {} s", timeout.as_secs()),
    }
}

pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    p: &ProxyServer,
    t: &Target,
    r: &Resolver<'_>,
) -> Result<()> {
    match p.protocol {
        Protocol::Socks5 => socks5(s, p, t).await,
        Protocol::Socks4 | Protocol::Socks4a => socks4(s, p, t, r).await,
        Protocol::Https => http_connect(s, p, t).await,
        Protocol::Http => Ok(()),
    }
}

async fn socks5<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    p: &ProxyServer,
    t: &Target,
) -> Result<()> {
    let auth = !p.username.is_empty();
    s.write_all(if auth { &[5, 2, 0, 2] } else { &[5, 1, 0] }).await?;
    let mut b = [0u8; 2];
    s.read_exact(&mut b).await.context("no SOCKS5 reply")?;
    match b {
        [5, 0] => {}
        [5, 2] if auth => {
            let (u, w) = (p.username.as_bytes(), p.password.as_bytes());
            if u.len() > 255 || w.len() > 255 {
                bail!("user name or password is longer than 255 bytes");
            }
            let mut m = vec![1, u.len() as u8];
            m.extend(u);
            m.push(w.len() as u8);
            m.extend(w);
            s.write_all(&m).await?;
            s.read_exact(&mut b).await.context("no authentication reply")?;
            if b[1] != 0 {
                bail!("wrong user name or password");
            }
        }
        [5, _] => bail!("the proxy requires authentication that is not configured"),
        _ => bail!("not a SOCKS5 proxy"),
    }
    let mut m = vec![5, 1, 0];
    match &t.host {
        Host::Ip(IpAddr::V4(a)) => {
            m.push(1);
            m.extend(a.octets());
        }
        Host::Ip(IpAddr::V6(a)) => {
            m.push(4);
            m.extend(a.octets());
        }
        Host::Name(n) => {
            if n.len() > 255 {
                bail!("host name is too long");
            }
            m.extend([3, n.len() as u8]);
            m.extend(n.as_bytes());
        }
    }
    m.extend(t.port.to_be_bytes());
    s.write_all(&m).await?;
    let mut h = [0u8; 4];
    s.read_exact(&mut h).await.context("no reply to the connect request")?;
    if h[0] != 5 {
        bail!("not a SOCKS5 proxy");
    }
    if h[1] != 0 {
        let why = match h[1] {
            1 => "general failure",
            2 => "not allowed by the proxy's rules",
            3 => "network unreachable",
            4 => "host unreachable",
            5 => "connection refused",
            6 => "TTL expired",
            7 => "command not supported",
            8 => "address type not supported",
            _ => "unknown error",
        };
        return Err(TargetRefused(format!("{t}: {why} (SOCKS5 code {})", h[1])).into());
    }
    let len = match h[3] {
        1 => 4,
        4 => 16,
        3 => s.read_u8().await? as usize,
        _ => bail!("bad SOCKS5 reply"),
    };
    s.read_exact(&mut vec![0; len + 2]).await?;
    Ok(())
}

async fn socks4<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    p: &ProxyServer,
    t: &Target,
    r: &Resolver<'_>,
) -> Result<()> {
    let mut name = None;
    let ip = match &t.host {
        Host::Ip(IpAddr::V4(a)) => *a,
        Host::Ip(_) => bail!("SOCKS4 does not support IPv6"),
        // 0.0.0.x tells a SOCKS4A server to resolve the name itself.
        Host::Name(n) if p.protocol == Protocol::Socks4a => {
            name = Some(n);
            [0, 0, 0, 1].into()
        }
        Host::Name(n) => r
            .dns
            .resolve(r.sockets, n, t.port, r.bypass)
            .await?
            .iter()
            .find_map(|a| match a.ip() {
                IpAddr::V4(x) => Some(x),
                _ => None,
            })
            .with_context(|| format!("no IPv4 address for '{n}'"))?,
    };
    let mut m = vec![4, 1];
    m.extend(t.port.to_be_bytes());
    m.extend(ip.octets());
    m.extend(p.username.bytes().filter(|b| *b != 0));
    m.push(0);
    if let Some(n) = name {
        m.extend(n.bytes().filter(|b| *b != 0));
        m.push(0);
    }
    s.write_all(&m).await?;
    let mut b = [0u8; 8];
    s.read_exact(&mut b).await.context("no SOCKS4 reply")?;
    match b[..2] {
        [0, 90] => Ok(()),
        [0, 91] => Err(TargetRefused(format!("{t}: rejected or failed (SOCKS4 code 91)")).into()),
        [0, c] => bail!("the proxy rejected the user id (SOCKS4 code {c})"),
        _ => bail!("not a SOCKS4 proxy"),
    }
}

fn basic_auth(p: &ProxyServer) -> Option<String> {
    (!p.username.is_empty()).then(|| {
        let cred = B64.encode(format!("{}:{}", p.username, p.password));
        format!("Proxy-Authorization: Basic {cred}\r\n")
    })
}

/// Read up to and including the blank line, never past it.
pub async fn read_head<S: AsyncRead + Unpin>(s: &mut S, mut head: Vec<u8>) -> Result<Vec<u8>> {
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= MAX_HEAD {
            bail!("HTTP header is too long");
        }
        head.push(s.read_u8().await.context("connection closed inside an HTTP header")?);
    }
    Ok(head)
}

async fn http_connect<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    p: &ProxyServer,
    t: &Target,
) -> Result<()> {
    let auth = basic_auth(p).unwrap_or_default();
    s.write_all(format!("CONNECT {t} HTTP/1.1\r\nHost: {t}\r\n{auth}\r\n").as_bytes()).await?;
    let head = read_head(s, vec![]).await?;
    let line = String::from_utf8_lossy(&head);
    let line = line.lines().next().unwrap_or_default().to_string();
    let mut w = line.split_whitespace();
    if !w.next().is_some_and(|v| v.starts_with("HTTP/")) {
        bail!("not an HTTP proxy");
    }
    match w.next().and_then(|c| c.parse::<u16>().ok()) {
        Some(200..=299) => Ok(()),
        Some(407) => bail!("authentication failed: {line}"),
        Some(_) => Err(TargetRefused(format!("{t}: {line}")).into()),
        None => bail!("bad reply from the HTTP proxy"),
    }
}

fn split_head(head: &[u8]) -> Result<(String, String, String, Vec<String>)> {
    let text = std::str::from_utf8(head).context("HTTP header is not text")?;
    let mut lines = text.trim_end().split("\r\n").map(String::from);
    let first = lines.next().unwrap_or_default();
    let w: Vec<&str> = first.split(' ').collect();
    let [method, uri, version] = w[..] else { bail!("not an HTTP request") };
    if !version.starts_with("HTTP/1.") {
        bail!("not an HTTP/1 request");
    }
    // One request per connection: later ones could name another host unnoticed.
    let headers = lines
        .filter(|h| {
            let k = h.split(':').next().unwrap_or_default().to_lowercase();
            !matches!(k.as_str(), "connection" | "proxy-connection" | "proxy-authorization")
        })
        .collect();
    Ok((method.into(), uri.into(), version.into(), headers))
}

fn join_head(first: String, headers: &[String], extra: &str) -> Vec<u8> {
    let mut o = first + "\r\n";
    for h in headers {
        o += h;
        o += "\r\n";
    }
    (o + extra + "Connection: close\r\n\r\n").into_bytes()
}

/// `GET /x` becomes `GET http://host/x`, as a plain HTTP proxy expects.
pub fn to_proxy_form(head: &[u8], t: &Target, p: &ProxyServer) -> Result<Vec<u8>> {
    let (method, uri, version, headers) = split_head(head)?;
    let host = headers
        .iter()
        .find_map(|h| h.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("host")))
        .map(|(_, v)| v.trim().to_string())
        .unwrap_or_else(|| t.to_string());
    let uri = if uri.starts_with('/') { format!("http://{host}{uri}") } else { uri };
    let auth = basic_auth(p).unwrap_or_default();
    Ok(join_head(format!("{method} {uri} {version}"), &headers, &auth))
}

/// `GET http://host/x` becomes `GET /x` plus the host to connect to.
pub fn from_proxy_form(head: &[u8]) -> Result<(Target, Vec<u8>)> {
    let (method, uri, version, headers) = split_head(head)?;
    let rest = uri
        .get(..7)
        .filter(|s| s.eq_ignore_ascii_case("http://"))
        .map(|_| &uri[7..])
        .context("only http:// addresses can be requested without CONNECT")?;
    let cut = rest.find(['/', '?']).unwrap_or(rest.len());
    let (host, path) = rest.split_at(cut);
    let slash = if path.starts_with('/') { "" } else { "/" };
    let first = format!("{method} {slash}{path} {version}");
    Ok((Target::parse(host, 80)?, join_head(first, &headers, "")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_text() {
        assert_eq!(Target::parse("a.com:8080", 80).unwrap(), Target::new("a.com", 8080));
        assert_eq!(Target::parse("a.com", 80).unwrap().port, 80);
        let v6 = Target::parse("[::1]:443", 80).unwrap();
        assert_eq!((v6.to_string().as_str(), &v6.host), ("[::1]:443", &Host::Ip("::1".parse().unwrap())));
        assert!(Target::parse("a:b", 1).is_err() && Target::parse(":80", 1).is_err());
        assert!(Target::parse("a\r\nb:80", 1).is_err());
    }

    #[test]
    fn http_forms() {
        let p = ProxyServer {
            username: "u".into(),
            password: "p".into(),
            protocol: Protocol::Http,
            ..Default::default()
        };
        let req = b"GET /x?y HTTP/1.1\r\nHost: a.com\r\nConnection: keep-alive\r\n\r\n";
        let out = to_proxy_form(req, &Target::new("1.2.3.4", 80), &p).unwrap();
        assert_eq!(
            String::from_utf8(out.clone()).unwrap(),
            "GET http://a.com/x?y HTTP/1.1\r\nHost: a.com\r\n\
             Proxy-Authorization: Basic dTpw\r\nConnection: close\r\n\r\n"
        );
        let (t, back) = from_proxy_form(&out).unwrap();
        assert_eq!(t, Target::new("a.com", 80));
        assert_eq!(
            String::from_utf8(back).unwrap(),
            "GET /x?y HTTP/1.1\r\nHost: a.com\r\nConnection: close\r\n\r\n"
        );
        assert!(to_proxy_form(b"\x16\x03\x01\r\n\r\n", &t, &p).is_err());
    }
}
