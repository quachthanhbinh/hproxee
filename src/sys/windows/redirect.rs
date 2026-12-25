//! Transparent redirection with WinDivert: packets of proxied connections are turned around to
//! a relay port of our own, and its answers are made to look like the real server's.
use super::divert::{Divert, Verdict};
use super::{packet, process};
use crate::config::Action;
use crate::dns;
use crate::engine::{Flow, Level, Reply, Shared, spawn_accept};
use crate::proxy::{Host, Target};
use crate::rules::file_name;
use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;

/// Remote IP, local port, local IP. Reflected packets keep exactly these three.
type NatKey = (IpAddr, u16, IpAddr);

struct NatEntry {
    remote_port: u16,
    created: Instant,
    /// None: the connection goes out untouched.
    flow: Option<Arc<Flow>>,
    accepted: bool,
    closed: Option<Instant>,
}

pub(crate) struct State {
    nat: Mutex<HashMap<NatKey, NatEntry>>,
    last_gc: Mutex<Instant>,
    quic: Mutex<HashMap<(u16, IpAddr), (Instant, bool)>>,
    relay_port: AtomicU16,
}

impl Default for State {
    fn default() -> Self {
        Self {
            nat: Default::default(),
            last_gc: Mutex::new(Instant::now()),
            quic: Default::default(),
            relay_port: AtomicU16::new(0),
        }
    }
}

impl State {
    /// Our own connections need no special treatment: they are recognised by process id.
    pub async fn connect(&self, a: SocketAddr) -> std::io::Result<TcpStream> {
        TcpStream::connect(a).await
    }
    pub async fn udp(&self, server: IpAddr) -> std::io::Result<UdpSocket> {
        UdpSocket::bind(if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await
    }
    pub fn listener_pid(&self, port: u16) -> Option<u32> {
        process::tcp_listener_pid(port)
    }
    /// Another profile is in use.
    pub fn profile_changed(&self, _: &Shared, dns_changed: bool) -> Result<()> {
        self.quic.lock().unwrap().clear();
        if dns_changed {
            super::flush_dns_cache();
        }
        Ok(())
    }
}

/// Checks that need no change to the system.
pub(crate) struct Ready;

pub(crate) struct Redirect {
    divert: Arc<Divert>,
    thread: std::thread::JoinHandle<()>,
}

impl Redirect {
    pub fn prepare() -> Result<Ready> {
        if crate::STORE {
            bail!("the Microsoft Store edition only offers the local proxy");
        }
        if !process::is_elevated() {
            bail!("administrator rights are required");
        }
        Ok(Ready)
    }

    pub fn start(
        _: Ready,
        sh: &Arc<Shared>,
        rt: &Runtime,
        tasks: &mut Vec<JoinHandle<()>>,
    ) -> Result<Self> {
        let listeners = rt.block_on(bind_relay())?;
        let port = listeners[0].local_addr()?.port();
        sh.redirect.relay_port.store(port, Relaxed);
        sh.redirect.nat.lock().unwrap().clear();
        allow_relay(port)?;
        for l in listeners {
            tasks.push(spawn_accept(rt, sh, l, Shared::on_relay));
        }
        let divert = Divert::open().inspect_err(|_| remove_relay_rule())?;
        let (d, sh2) = (divert.clone(), sh.clone());
        let thread = std::thread::Builder::new()
            .name("divert".into())
            .spawn(move || d.run(|p, out| sh2.on_packet(p, out)))?;
        // Old cache entries would hide host names from us.
        super::flush_dns_cache();
        Ok(Self { divert, thread })
    }

    pub fn stop(self) {
        // Relayed connections were just reset; let those packets be translated first.
        std::thread::sleep(Duration::from_millis(200));
        self.divert.stop();
        let _ = self.thread.join();
        remove_relay_rule();
        super::flush_dns_cache();
    }
}

impl Shared {
    /// Decide what happens to one captured packet, editing it if needed.
    pub fn on_packet(&self, p: &mut [u8], outbound: bool) -> Verdict {
        let Some(i) = packet::parse(p) else { return Verdict::Pass };
        if !outbound {
            if i.proto == packet::UDP {
                self.dns.learn(packet::udp_payload(p, &i));
            }
            return Verdict::Pass;
        }
        match (i.proto, i.dst.port()) {
            (packet::UDP, 53) => self.on_dns(p, &i),
            (packet::UDP, _) => self.on_quic(&i),
            _ => self.on_tcp(p, &i),
        }
    }

    fn on_dns(&self, p: &[u8], i: &packet::Info) -> Verdict {
        let c = self.compiled();
        if !c.profile.settings.dns_via_proxy || self.dns.is_own_port(i.src.port()) {
            return Verdict::Pass;
        }
        let body = packet::udp_payload(p, i);
        let Some(q) = dns::parse_query(body) else { return Verdict::Pass };
        if c.dns_excluded(&q.name) {
            return Verdict::Pass;
        }
        let ip = match q.qtype {
            dns::A => Some(self.dns.fake_for(&q.name)),
            dns::AAAA | dns::HTTPS => None,
            _ => return Verdict::Pass,
        };
        Verdict::Reply(packet::make_udp_reply(p, i, &dns::answer(body, &q, ip)))
    }

    fn on_quic(&self, i: &packet::Info) -> Verdict {
        let c = self.compiled();
        // A placeholder IP leads nowhere; dropping makes the app fall back to TCP.
        if dns::is_fake(i.dst.ip()) {
            return Verdict::Drop;
        }
        if !c.profile.settings.block_quic {
            return Verdict::Pass;
        }
        let mut m = self.redirect.quic.lock().unwrap();
        m.retain(|_, (t, _)| t.elapsed() < Duration::from_secs(5));
        let (_, drop) = *m.entry((i.src.port(), i.dst.ip())).or_insert_with(|| {
            let pid = process::udp_owner(i.src.port());
            let app = pid.map_or("unknown".into(), |p| self.names.path(p));
            let own = pid.is_some_and(|p| self.is_exempt(p));
            let d = self.decide(&app, i.dst);
            (Instant::now(), !own && d.action != Action::Direct)
        });
        if drop { Verdict::Drop } else { Verdict::Pass }
    }

    fn on_tcp(&self, p: &mut [u8], i: &packet::Info) -> Verdict {
        let relay = self.redirect.relay_port.load(Relaxed);
        if i.src.port() == relay {
            // Our relay answers: make it look like the real server.
            let key = (i.dst.ip(), i.dst.port(), i.src.ip());
            return match self.redirect.nat.lock().unwrap().get(&key) {
                Some(NatEntry { remote_port, flow: Some(_), .. }) => {
                    let from = SocketAddr::new(i.dst.ip(), *remote_port);
                    packet::set_addrs(p, i.l4, from, SocketAddr::new(i.src.ip(), i.dst.port()));
                    Verdict::Reflect
                }
                _ => Verdict::Pass,
            };
        }
        let key = (i.dst.ip(), i.src.port(), i.src.ip());
        if packet::is_syn(p, i) && !self.is_repeat_syn(&key, i.dst.port()) {
            let flow = self.classify(i);
            if let Some(f) = &flow
                && f.decision.action == Action::Block
            {
                self.log(
                    Level::Info,
                    format!("{} -> {}: blocked by '{}'", file_name(&f.app), f.target, f.decision.rule),
                );
                return Verdict::Reply(packet::make_rst(p, i));
            }
            if let Some(f) = &flow
                && f.decision.action != Action::Direct
                && i.dst.is_ipv6()
                && self.compiled().profile.settings.refuse_ipv6
            {
                self.log(
                    Level::Debug,
                    format!("{} -> {}: IPv6 refused, expecting IPv4", file_name(&f.app), f.target),
                );
                return Verdict::Reply(packet::make_rst(p, i));
            }
            let entry = NatEntry {
                remote_port: i.dst.port(),
                created: Instant::now(),
                flow,
                accepted: false,
                closed: None,
            };
            self.redirect.nat.lock().unwrap().insert(key, entry);
            self.collect_garbage();
        }
        match self.redirect.nat.lock().unwrap().get(&key) {
            Some(e) if e.flow.is_some() && e.remote_port == i.dst.port() => {
                let from = SocketAddr::new(i.dst.ip(), i.src.port());
                packet::set_addrs(p, i.l4, from, SocketAddr::new(i.src.ip(), relay));
                Verdict::Reflect
            }
            // Untouched, or opened before we started.
            _ => Verdict::Pass,
        }
    }

    /// A retransmitted SYN must keep the decision made for the first one.
    fn is_repeat_syn(&self, key: &NatKey, port: u16) -> bool {
        self.redirect.nat.lock().unwrap().get(key).is_some_and(|e| {
            e.remote_port == port
                && !e.accepted
                && e.closed.is_none()
                && e.created.elapsed() < Duration::from_secs(30)
        })
    }

    fn classify(&self, i: &packet::Info) -> Option<Arc<Flow>> {
        let pid = process::tcp_owner(i.src, i.dst).unwrap_or(0);
        if pid != 0 && self.is_exempt(pid) {
            return None;
        }
        let app = if pid == 0 { "unknown".into() } else { self.names.path(pid) };
        let decision = self.decide(&app, i.dst);
        let fake = dns::is_fake(i.dst.ip());
        let name = self.dns.name_of(i.dst.ip());
        let host = match (&name, fake) {
            (Some(n), true) => Host::Name(n.clone()),
            _ => Host::Ip(i.dst.ip()),
        };
        let target = Target { host, port: i.dst.port() };
        if decision.action == Action::Direct && !fake {
            let shown = name.map(|n| format!(" ({n})")).unwrap_or_default();
            self.log(
                Level::Info,
                format!("{} -> {target}{shown}: direct, rule '{}'", file_name(&app), decision.rule),
            );
            return None;
        }
        Some(Arc::new(Flow { pid, app, target, decision }))
    }

    fn collect_garbage(&self) {
        let mut last = self.redirect.last_gc.lock().unwrap();
        if last.elapsed() < Duration::from_secs(10) {
            return;
        }
        *last = Instant::now();
        self.redirect.nat.lock().unwrap().retain(|_, e| match (e.closed, e.accepted) {
            // Leave time for the last FIN and ACK packets.
            (Some(t), _) => t.elapsed() < Duration::from_secs(60),
            (None, true) => true,
            (None, false) => e.created.elapsed() < Duration::from_secs(60),
        });
    }

    async fn on_relay(self: Arc<Self>, client: TcpStream) {
        let (Ok(peer), Ok(local)) = (client.peer_addr(), client.local_addr()) else { return };
        let key = (peer.ip(), peer.port(), local.ip());
        let (flow, port) = {
            let mut nat = self.redirect.nat.lock().unwrap();
            match nat.get_mut(&key) {
                Some(NatEntry { flow: Some(f), accepted, remote_port, .. }) if !*accepted => {
                    *accepted = true;
                    (f.clone(), *remote_port)
                }
                // Not a redirected connection: somebody on the network found the port.
                _ => {
                    let _ = client.set_zero_linger();
                    return;
                }
            }
        };
        let _ = client.set_nodelay(true);
        self.serve(client, &flow, vec![], Reply::None).await;
        if let Some(e) = self.redirect.nat.lock().unwrap().get_mut(&key)
            && e.remote_port == port
            && e.flow.as_ref().is_some_and(|f| Arc::ptr_eq(f, &flow))
        {
            e.closed = Some(Instant::now());
        }
    }
}

const FIREWALL_RULE: &str = "hproxee relay";

fn netsh(args: &[&str]) -> bool {
    process::system_tool("netsh.exe", &[&["advfirewall", "firewall"], args].concat()).is_some()
}

/// Undo what running leaves in Windows; the uninstaller calls this. The WinDivert driver may
/// belong to another program, so it is unloaded only when it was started from our folder.
pub fn cleanup() -> Result<()> {
    remove_relay_rule();
    let exe = std::env::current_exe()?;
    let dir = exe.parent().context("no program directory")?.to_string_lossy().to_lowercase();
    if let Some(info) = process::system_tool("sc.exe", &["qc", "WinDivert"])
        && info.to_lowercase().contains(&format!("{dir}\\windivert64.sys"))
    {
        process::system_tool("sc.exe", &["stop", "WinDivert"]);
    }
    Ok(())
}

/// Reflected packets look like incoming connections, which the firewall blocks by default.
fn allow_relay(port: u16) -> Result<()> {
    remove_relay_rule();
    let exe = std::env::current_exe()?;
    let ok = netsh(&[
        "add",
        "rule",
        &format!("name={FIREWALL_RULE}"),
        "dir=in",
        "action=allow",
        "protocol=TCP",
        &format!("localport={port}"),
        &format!("program={}", exe.display()),
    ]);
    if ok { Ok(()) } else { bail!("cannot add the Windows Firewall rule") }
}
fn remove_relay_rule() {
    netsh(&["delete", "rule", &format!("name={FIREWALL_RULE}")]);
}

/// IPv4 and IPv6 listeners on one common port.
async fn bind_relay() -> Result<Vec<TcpListener>> {
    for _ in 0..20 {
        let v4 = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
        let port = v4.local_addr()?.port();
        match TcpListener::bind((Ipv6Addr::UNSPECIFIED, port)).await {
            Ok(v6) => return Ok(vec![v4, v6]),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(_) => return Ok(vec![v4]), // IPv6 is disabled
        }
    }
    bail!("no free port for the relay")
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::packet::tests::{ACK_FLAG, SYN_FLAG, tcp, v4, v6};
    use super::packet::{TCP, UDP, parse};
    use crate::config::{Profile, Rule};
    use crate::dns::tests::query;
    use crate::rules::Compiled;

    fn shared(p: Profile) -> Shared {
        let s = Shared::new(Compiled::new(p).unwrap());
        s.redirect.relay_port.store(9999, Relaxed);
        s
    }
    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }
    const ME: &str = "192.168.1.2:5000";

    #[test]
    fn proxied_connection_is_translated_both_ways() {
        let s = shared(Profile { default_action: Action::Proxy("p".into()), ..Default::default() });
        let mut p = v4(TCP, ME, "1.2.3.4:443", &tcp(1, SYN_FLAG));
        assert_eq!(s.on_packet(&mut p, true), Verdict::Reflect);
        let i = parse(&p).unwrap();
        assert_eq!((i.src, i.dst), (addr("1.2.3.4:5000"), addr("192.168.1.2:9999")));
        let mut p = v4(TCP, "192.168.1.2:9999", "1.2.3.4:5000", &tcp(1, SYN_FLAG | ACK_FLAG));
        assert_eq!(s.on_packet(&mut p, true), Verdict::Reflect);
        let i = parse(&p).unwrap();
        assert_eq!((i.src, i.dst), (addr("1.2.3.4:443"), addr(ME)));
        let mut p = v4(TCP, ME, "1.2.3.4:443", &tcp(2, ACK_FLAG));
        assert_eq!(s.on_packet(&mut p, true), Verdict::Reflect);
    }

    #[test]
    fn direct_and_existing_connections_are_untouched() {
        let s = shared(Profile { default_action: Action::Proxy("p".into()), ..Default::default() });
        // LAN rule
        let orig = v4(TCP, ME, "192.168.1.9:80", &tcp(1, SYN_FLAG));
        let mut p = orig.clone();
        assert_eq!(s.on_packet(&mut p, true), Verdict::Pass);
        assert_eq!(p, orig);
        // no SYN seen
        assert_eq!(s.on_packet(&mut v4(TCP, ME, "9.9.9.9:80", &tcp(1, ACK_FLAG)), true), Verdict::Pass);
    }

    #[test]
    fn decision_survives_profile_change_during_handshake() {
        let s = shared(Profile::default());
        let mut syn = v4(TCP, ME, "1.2.3.4:443", &tcp(1, SYN_FLAG));
        assert_eq!(s.on_packet(&mut syn, true), Verdict::Pass);
        let p = Profile { default_action: Action::Block, ..Default::default() };
        *s.compiled.write().unwrap() = Arc::new(Compiled::new(p).unwrap());
        assert_eq!(s.on_packet(&mut syn, true), Verdict::Pass);
    }

    #[test]
    fn blocked_connection_is_reset() {
        let s = shared(Profile { default_action: Action::Block, ..Default::default() });
        let v = s.on_packet(&mut v4(TCP, ME, "1.2.3.4:443", &tcp(1, SYN_FLAG)), true);
        let Verdict::Reply(r) = v else { panic!("{v:?}") };
        assert_eq!(parse(&r).unwrap().dst, addr(ME));
    }

    #[test]
    fn proxied_ipv6_is_refused_so_apps_fall_back_to_ipv4() {
        let syn = || v6(TCP, "[2001:db8::1]:5000", "[2606:4700::1]:443", &tcp(1, SYN_FLAG));
        let mut p = Profile { default_action: Action::Proxy("p".into()), ..Default::default() };
        let Verdict::Reply(r) = shared(p.clone()).on_packet(&mut syn(), true) else {
            panic!("IPv6 was not refused")
        };
        assert_eq!(parse(&r).unwrap().dst, addr("[2001:db8::1]:5000"));
        // Direct IPv6 keeps working, and proxies with IPv6 can be used by turning this off.
        assert_eq!(shared(Profile::default()).on_packet(&mut syn(), true), Verdict::Pass);
        p.settings.refuse_ipv6 = false;
        assert_eq!(shared(p).on_packet(&mut syn(), true), Verdict::Reflect);
    }

    fn dns_packet(name: &str, qtype: u16) -> Vec<u8> {
        let body = query(name, qtype);
        let mut l4 = vec![0u8; 8];
        l4[4..6].copy_from_slice(&((8 + body.len()) as u16).to_be_bytes());
        l4.extend(body);
        v4(UDP, "192.168.1.2:6000", "8.8.8.8:53", &l4)
    }

    #[test]
    fn placeholder_dns_carries_the_name_to_rules_and_proxy() {
        let mut p = Profile { default_action: Action::Block, ..Default::default() };
        p.settings.dns_via_proxy = true;
        p.rules.push(Rule {
            name: "site".into(),
            hosts: "*.site.com".into(),
            action: Action::Proxy("p".into()),
            ..Default::default()
        });
        let s = shared(p);
        let Verdict::Reply(r) = s.on_packet(&mut dns_packet("www.site.com", dns::A), true) else {
            panic!()
        };
        let (_, ips) = dns::parse_answers(packet::udp_payload(&r, &parse(&r).unwrap())).unwrap();
        assert!(dns::is_fake(ips[0]));
        let mut syn = v4(TCP, ME, &format!("{}:443", ips[0]), &tcp(1, SYN_FLAG));
        assert_eq!(s.on_packet(&mut syn, true), Verdict::Reflect);
        let nat = s.redirect.nat.lock().unwrap();
        let flow = nat.values().next().unwrap().flow.clone().unwrap();
        assert_eq!(flow.target, Target::new("www.site.com", 443));
        assert_eq!(flow.decision.rule, "site");
        drop(nat);
        assert_eq!(s.on_packet(&mut dns_packet("nas.local", dns::A), true), Verdict::Pass);
        assert!(matches!(s.on_packet(&mut dns_packet("a.com", dns::AAAA), true), Verdict::Reply(_)));
        let quic = &mut v4(UDP, ME, &format!("{}:443", ips[0]), &[0; 8]);
        assert_eq!(s.on_packet(quic, true), Verdict::Drop);
    }

    #[test]
    fn quic_is_dropped_only_when_proxied() {
        let s = shared(Profile { default_action: Action::Proxy("p".into()), ..Default::default() });
        let mut wan = v4(UDP, ME, "1.2.3.4:443", &[0; 8]);
        let mut lan = v4(UDP, ME, "192.168.1.5:443", &[0; 8]);
        assert_eq!(s.on_packet(&mut wan, true), Verdict::Drop);
        assert_eq!(s.on_packet(&mut lan, true), Verdict::Pass);
    }
}
