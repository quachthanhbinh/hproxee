//! The packet filter of macOS: loading our rules and asking where a connection was going.
//! Everything here needs administrator rights and runs in the helper.
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsRawFd;
use std::process::{Command, Stdio};

/// The rules that come with macOS evaluate every anchor below com.apple, so ours is used
/// without touching /etc/pf.conf.
const ANCHOR: &str = "com.apple/hproxee";
/// Sockets of this group are ours and are left alone. No account belongs to it.
pub const GROUP: libc::gid_t = 64999;
/// Remembers, until the next restart of the Mac, that we turned the filter on.
const TOKEN: &str = "/var/run/hproxee.token";

/// What to redirect, and to which local ports.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Rules {
    pub tcp4: u16,
    pub dns4: u16,
    /// None when this Mac has no IPv6.
    pub v6: Option<(u16, u16)>,
    pub block_quic: bool,
    pub block_ipv6: bool,
}

impl Rules {
    /// pf cannot tell programs apart, so everything goes to the relay, which can.
    fn text(&self) -> String {
        // Packets to our own addresses also pass lo0, and must stay as they are.
        let mut rdr = vec![];
        let mut filter = vec![];
        let out = "out quick on ! lo0";
        let foreign = format!("group != {GROUP}");
        let mut family = |inet: &str, home: &str, to: &str, tcp: u16, dns: u16| {
            rdr.push(format!(
                "rdr pass on lo0 {inet} proto tcp from any to ! (self) -> {home} port {tcp}"
            ));
            rdr.push(format!(
                "rdr pass on lo0 {inet} proto udp from any to ! (self) port 53 -> {home} port {dns}"
            ));
            let via = format!("pass {out} route-to (lo0 {home}) {inet}");
            filter.push(format!("{via} proto tcp from any to {to} {foreign} flags S/SA keep state"));
            // Routers often offer DNS at a link-local address, and names must not leak there.
            filter.push(format!("{via} proto udp from any to any port 53 {foreign} keep state"));
        };
        // A link-local address means nothing without its network card, which pf does not tell us.
        let v6 = "! fe80::/10";
        let mut block = vec![];
        if self.block_ipv6 {
            block.push(format!("block return {out} inet6 proto tcp from any to {v6} {foreign}"));
        }
        family("inet", "127.0.0.1", "any", self.tcp4, self.dns4);
        match self.v6 {
            Some((tcp, dns)) => family("inet6", "::1", v6, tcp, dns),
            // Not redirected means not proxied, so nothing may leave this way.
            None => {
                block.push(format!("block return {out} inet6 proto tcp from any to {v6} {foreign}"));
                block.push(format!("block return {out} inet6 proto udp from any to any port 53 {foreign}"));
            }
        }
        if self.block_quic {
            block.push(format!("block return {out} proto udp from any to any port 443 {foreign}"));
        }
        // Placeholder addresses lead nowhere.
        block.push(format!("block return {out} inet proto udp from any to 198.18.0.0/15 {foreign}"));
        [rdr, block, filter].concat().join("\n") + "\n"
    }
}

fn pfctl(args: &[&str], input: &str) -> Result<String> {
    let mut child = Command::new("/sbin/pfctl")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("cannot run pfctl")?;
    child.stdin.take().context("no input")?.write_all(input.as_bytes())?;
    let out = child.wait_with_output()?;
    // pfctl reports most things, good or bad, on the error output.
    let text = [out.stdout, out.stderr].concat();
    let text = String::from_utf8_lossy(&text).into_owned();
    ensure!(out.status.success(), "the macOS packet filter refused: {}", text.trim());
    Ok(text)
}

/// Load the rules and make sure the filter is on.
pub fn apply(r: &Rules) -> Result<()> {
    let used = |what: &str, line: &str| -> Result<bool> {
        Ok(pfctl(&["-s", what], "")?.lines().any(|l| l.starts_with(line)))
    };
    ensure!(
        used("rules", "anchor \"com.apple/*\"")? && used("nat", "rdr-anchor \"com.apple/*\"")?,
        "the packet filter does not use Apple's standard rules; restore /etc/pf.conf and restart"
    );
    pfctl(&["-a", ANCHOR, "-f", "-"], &r.text())?;
    if !std::path::Path::new(TOKEN).exists() {
        // Counted by macOS: the filter goes off again when everybody has returned their token.
        let text = pfctl(&["-E"], "")?;
        let token = text.lines().find_map(|l| l.strip_prefix("Token : "));
        std::fs::write(TOKEN, token.context("cannot turn on the packet filter")?.trim())?;
    }
    Ok(())
}

/// Remove everything [`apply`] did, also when a crashed copy did it.
pub fn remove() -> Result<()> {
    let flushed = pfctl(&["-a", ANCHOR, "-F", "all"], "");
    if let Ok(token) = std::fs::read_to_string(TOKEN) {
        let _ = pfctl(&["-X", token.trim()], "");
        let _ = std::fs::remove_file(TOKEN);
    }
    flushed.map(drop)
}

/// struct pfioc_natlook of Apple's open source kernel; the SDK does not contain it.
#[repr(C)]
#[derive(Default)]
struct Natlook {
    saddr: [u8; 16],
    daddr: [u8; 16],
    rsaddr: [u8; 16],
    rdaddr: [u8; 16],
    sport: [u8; 4],
    dport: [u8; 4],
    rsport: [u8; 4],
    rdport: [u8; 4],
    af: u8,
    proto: u8,
    variant: u8,
    direction: u8,
}
const _: () = assert!(size_of::<Natlook>() == 84);
/// _IOWR('D', 23, struct pfioc_natlook)
const DIOCNATLOOK: libc::c_ulong = 0xc000_0000 | (84 << 16) | ((b'D' as libc::c_ulong) << 8) | 23;
const PF_OUT: u8 = 2;
/// How pf files its UDP connections; without it none is found.
const PF_EXTFILTER_APD: u8 = 1;

fn put(to: &mut [u8; 16], port: &mut [u8; 4], a: SocketAddr) {
    match a.ip() {
        IpAddr::V4(ip) => to[..4].copy_from_slice(&ip.octets()),
        IpAddr::V6(ip) => *to = ip.octets(),
    }
    port[..2].copy_from_slice(&a.port().to_be_bytes());
}

pub struct Filter(File);

impl Filter {
    pub fn open() -> Result<Self> {
        Ok(Self(File::options().read(true).write(true).open("/dev/pf").context("cannot open pf")?))
    }

    /// Where the connection was going before it was redirected to `relay`.
    pub fn destination(&self, peer: SocketAddr, relay: SocketAddr, udp: bool) -> Result<SocketAddr> {
        let mut q = Natlook {
            af: if peer.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 } as u8,
            proto: if udp { libc::IPPROTO_UDP } else { libc::IPPROTO_TCP } as u8,
            variant: if udp { PF_EXTFILTER_APD } else { 0 },
            direction: PF_OUT,
            ..Default::default()
        };
        put(&mut q.saddr, &mut q.sport, peer);
        put(&mut q.daddr, &mut q.dport, relay);
        // SAFETY: the kernel reads and writes exactly one struct.
        if unsafe { libc::ioctl(self.0.as_raw_fd(), DIOCNATLOOK, &mut q) } != 0 {
            bail!("not a redirected connection: {}", std::io::Error::last_os_error());
        }
        let ip: IpAddr = if peer.is_ipv4() {
            <[u8; 4]>::try_from(&q.rdaddr[..4])?.into()
        } else {
            q.rdaddr.into()
        };
        Ok(SocketAddr::new(ip, u16::from_be_bytes([q.rdport[0], q.rdport[1]])))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Checks the syntax only, so it runs without administrator rights.
    #[test]
    fn rules_are_valid() {
        for v6 in [None, Some((3, 4))] {
            for on in [false, true] {
                let r = Rules { tcp4: 1, dns4: 2, v6, block_quic: on, block_ipv6: on };
                pfctl(&["-n", "-f", "-"], &r.text()).unwrap_or_else(|e| panic!("{e}\n{}", r.text()));
            }
        }
        assert!(pfctl(&["-n", "-f", "-"], "pass sideways\n").is_err());
    }

    #[test]
    fn nothing_but_our_own_traffic_escapes() {
        let r = Rules { tcp4: 1, dns4: 2, v6: None, block_quic: true, block_ipv6: false };
        for l in r.text().lines().filter(|l| !l.starts_with("rdr")) {
            assert!(l.contains("group != 64999"), "{l}");
        }
        assert!(r.text().contains("block return out quick on ! lo0 inet6 proto tcp"));
    }
}
