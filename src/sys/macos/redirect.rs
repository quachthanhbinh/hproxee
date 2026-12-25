//! Transparent redirection with the packet filter (pf) of macOS. pf sends every new connection
//! to our relay, which asks the helper where it was going and applies the rules.
use super::helper::{Helper, Request};
use super::pf::Rules;
use super::process;
use crate::config::Action;
use crate::dns;
use crate::engine::{Flow, Level, Reply, Shared, spawn_accept};
use crate::proxy::{Host, Target};
use crate::rules::{Decision, file_name};
use anyhow::{Context, Result, bail};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;

pub use super::helper::cleanup;

const DNS_TIMEOUT: Duration = Duration::from_secs(5);

/// Local ports of the relay, needed again when the rules change.
#[derive(Clone, Copy)]
struct Ports {
    tcp4: u16,
    dns4: u16,
    v6: Option<(u16, u16)>,
}

#[derive(Default)]
pub(crate) struct State {
    /// Whether the rules in force make every DNS query pass through us.
    private_dns: AtomicBool,
    helper: RwLock<Option<Arc<Helper>>>,
    ports: Mutex<Option<Ports>>,
}

impl State {
    fn helper(&self) -> Option<Arc<Helper>> {
        self.helper.read().unwrap().clone()
    }

    /// Ask the helper without holding up other connections.
    async fn ask(&self, r: Request) -> io::Result<(super::helper::Answer, Option<std::os::fd::OwnedFd>)> {
        let h = self.helper().ok_or_else(|| io::Error::other("not redirecting"))?;
        let r = tokio::task::spawn_blocking(move || h.ask(&r)).await;
        r.map_err(io::Error::other)?.map_err(|e| io::Error::other(format!("{e:#}")))
    }

    /// While redirecting, our own connections need a socket that is not sent back to us.
    async fn socket(&self, v6: bool, udp: bool) -> io::Result<std::os::fd::OwnedFd> {
        let (_, fd) = self.ask(Request::Socket { v6, udp }).await?;
        fd.ok_or_else(|| io::Error::other("the helper sent no socket"))
    }

    pub async fn connect(&self, a: SocketAddr) -> io::Result<TcpStream> {
        if self.helper().is_none() {
            return TcpStream::connect(a).await;
        }
        let s = std::net::TcpStream::from(self.socket(a.is_ipv6(), false).await?);
        s.set_nonblocking(true)?;
        TcpSocket::from_std_stream(s).connect(a).await
    }

    pub async fn udp(&self, server: IpAddr) -> io::Result<UdpSocket> {
        let any: IpAddr =
            if server.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
        if self.helper().is_none() {
            return UdpSocket::bind((any, 0)).await;
        }
        let s = std::net::UdpSocket::from(self.socket(server.is_ipv6(), true).await?);
        s.set_nonblocking(true)?;
        UdpSocket::from_std(s)
    }

    pub fn listener_pid(&self, port: u16) -> Option<u32> {
        match self.helper() {
            Some(h) => h.ask(&Request::ListenerPid(port)).ok()?.0.pid,
            None => process::tcp_listener_pid(port),
        }
    }

    /// Returns whether the DNS cache is empty now.
    fn apply(&self, sh: &Shared) -> Result<bool> {
        let h = self.helper().context("not redirecting")?;
        // Kept locked, so that the last rules loaded are always those of the current profile.
        let ports = self.ports.lock().unwrap();
        let p = ports.context("not redirecting")?;
        let c = sh.compiled();
        // pf cannot tell programs apart: these two hold for all of them, but only while
        // something is proxied at all.
        let proxied = |a: &Action| !matches!(a, Action::Direct);
        let any = proxied(&c.profile.default_action)
            || c.profile.rules.iter().any(|r| r.enabled && proxied(&r.action));
        // Such a rule needs the DNS answers, or the connection would silently go elsewhere.
        let by_name =
            c.profile.rules.iter().any(|r| r.enabled && proxied(&r.action) && !r.hosts.is_empty());
        let s = &c.profile.settings;
        let private_dns = s.dns_via_proxy || by_name;
        h.ask(&Request::Apply(Rules {
            tcp4: p.tcp4,
            dns4: p.dns4,
            v6: p.v6,
            block_quic: any && s.block_quic,
            block_ipv6: any && s.refuse_ipv6,
            private_dns,
        }))?;
        // The system may still remember answers that it got elsewhere.
        let forget = private_dns && !self.private_dns.load(Ordering::Relaxed);
        if forget {
            // The new rules do not end encrypted DNS that already runs through us.
            sh.connections().iter().filter(|c| file_name(&c.app) == "mDNSResponder").for_each(|c| c.close());
            h.ask(&Request::RestartDns)?;
        }
        self.private_dns.store(private_dns, Ordering::Relaxed);
        Ok(forget)
    }

    /// Another profile is in use.
    pub fn profile_changed(&self, sh: &Shared, dns_changed: bool) -> Result<()> {
        let forgotten = self.apply(sh)?;
        if dns_changed && !forgotten {
            self.helper().context("not redirecting")?.ask(&Request::FlushDns)?;
        }
        Ok(())
    }
}

/// The user agreed: a helper with administrator rights is waiting.
pub(crate) struct Ready(Helper);

pub(crate) struct Redirect {
    sh: Arc<Shared>,
    helper: Arc<Helper>,
}

impl Redirect {
    pub fn prepare() -> Result<Ready> {
        Helper::launch().map(Ready)
    }

    pub fn start(
        Ready(helper): Ready,
        sh: &Arc<Shared>,
        rt: &Runtime,
        tasks: &mut Vec<JoinHandle<()>>,
    ) -> Result<Self> {
        let (tcp4, dns4) = rt.block_on(listen(Ipv4Addr::LOCALHOST.into()))?;
        let v6 = rt.block_on(listen(Ipv6Addr::LOCALHOST.into())).ok();
        let port = |(t, d): &(TcpListener, UdpSocket)| -> Result<(u16, u16)> {
            Ok((t.local_addr()?.port(), d.local_addr()?.port()))
        };
        let v4 = (tcp4, dns4);
        let (tcp4, dns4) = port(&v4)?;
        let ports = Ports { tcp4, dns4, v6: v6.as_ref().map(port).transpose()? };
        for (tcp, dns) in [Some(v4), v6].into_iter().flatten() {
            tasks.push(spawn_accept(rt, sh, tcp, Shared::on_relay));
            tasks.push(rt.spawn(serve_dns(sh.clone(), dns)));
        }
        let helper = Arc::new(helper);
        *sh.redirect.ports.lock().unwrap() = Some(ports);
        *sh.redirect.helper.write().unwrap() = Some(helper.clone());
        let r = Self { sh: sh.clone(), helper };
        // Old cache entries would hide host names from us.
        let applied = r.sh.redirect.profile_changed(sh, true);
        match applied {
            Ok(()) => Ok(r),
            Err(e) => {
                r.stop();
                Err(e)
            }
        }
    }

    /// Why nothing is redirected any more, although nobody asked for that.
    pub fn failure(&self) -> Option<&'static str> {
        (!self.helper.is_alive()).then_some(
            "Redirection has ended unexpectedly. Programs now connect directly, without a proxy.",
        )
    }

    pub fn stop(self) {
        self.helper.stop();
        *self.sh.redirect.helper.write().unwrap() = None;
        *self.sh.redirect.ports.lock().unwrap() = None;
    }
}

async fn listen(home: IpAddr) -> io::Result<(TcpListener, UdpSocket)> {
    Ok((TcpListener::bind((home, 0)).await?, UdpSocket::bind((home, 0)).await?))
}

impl Shared {
    /// A network card that came later, such as a VPN, is missing in the rules. Connecting to its
    /// address would only lead back to us, so renew the rules and let the program try again.
    async fn leads_back(self: &Arc<Self>, to: SocketAddr) -> bool {
        if !super::is_own(to.ip()) {
            return false;
        }
        self.log(Level::Debug, format!("relay: {to} is this Mac, renewing the rules"));
        let sh = self.clone();
        let renewed = tokio::task::spawn_blocking(move || sh.redirect.apply(&sh)).await;
        if let Ok(Err(e)) = renewed {
            self.log(Level::Error, format!("cannot renew the redirection rules: {e:#}"));
        }
        true
    }

    /// macOS asks servers under this name whether they also offer encrypted DNS, and then moves
    /// there, out of our sight. Say no when we need to see the queries.
    fn no_encryption(&self, query: &[u8]) -> Option<Vec<u8>> {
        let q = dns::parse_query(query)?;
        let ask = q.name.eq_ignore_ascii_case("_dns.resolver.arpa");
        (ask && self.redirect.private_dns.load(Ordering::Relaxed)).then(|| dns::answer(query, &q, None))
    }

    async fn on_relay(self: Arc<Self>, client: TcpStream) {
        let (Ok(peer), Ok(relay)) = (client.peer_addr(), client.local_addr()) else { return };
        let refuse = |c: TcpStream| drop(c.set_zero_linger());
        let (to, pid, app) = match self.redirect.ask(Request::Connection { peer, relay }).await {
            Ok((super::helper::Answer { address: Some(to), pid, app, .. }, _)) => {
                (to, pid.unwrap_or(0), app.unwrap_or_else(|| "unknown".into()))
            }
            // Somebody connected to the relay itself, or the helper is gone.
            Ok(_) => return refuse(client),
            Err(e) => {
                self.log(Level::Debug, format!("relay: {e}"));
                return refuse(client);
            }
        };
        if self.leads_back(to).await {
            return refuse(client);
        }
        let sh = self.clone();
        let exempt = tokio::task::spawn_blocking(move || pid != 0 && sh.is_exempt(pid)).await;
        let decision = if exempt.unwrap_or(false) {
            Decision { rule: "Local proxy program".into(), action: Action::Direct }
        } else {
            self.decide(&app, to)
        };
        let host = match self.dns.name_of(to.ip()) {
            Some(n) if dns::is_fake(to.ip()) => Host::Name(n),
            _ => Host::Ip(to.ip()),
        };
        let flow = Flow { pid, app, target: Target { host, port: to.port() }, decision };
        if flow.decision.action == Action::Block {
            let (app, rule) = (file_name(&flow.app), &flow.decision.rule);
            self.log(Level::Info, format!("{app} -> {}: blocked by '{rule}'", flow.target));
            return refuse(client);
        }
        let _ = client.set_nodelay(true);
        self.serve(client, &flow, vec![], Reply::None).await;
    }
}

/// Answer redirected DNS queries, or pass them on to the server they were meant for.
async fn serve_dns(sh: Arc<Shared>, sock: UdpSocket) {
    let sock = Arc::new(sock);
    let mut buf = vec![0u8; 65535];
    loop {
        let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let (sh, sock, query) = (sh.clone(), sock.clone(), buf[..n].to_vec());
        tokio::spawn(async move {
            let answer = match sh.no_encryption(&query).or_else(|| sh.placeholder_answer(&query)) {
                Some(a) => Ok(a),
                None => forward_dns(&sh, &sock, peer, &query).await,
            };
            match answer {
                Ok(a) => drop(sock.send_to(&a, peer).await),
                Err(e) => sh.log(Level::Debug, format!("DNS: {e:#}")),
            }
        });
    }
}

async fn forward_dns(sh: &Arc<Shared>, sock: &UdpSocket, peer: SocketAddr, query: &[u8]) -> Result<Vec<u8>> {
    let relay = sock.local_addr()?;
    let (a, _) = sh.redirect.ask(Request::DnsServer { peer, relay }).await?;
    let server = a.address.context("unknown server")?;
    if sh.leads_back(server).await {
        bail!("{server} is this Mac");
    }
    let up = sh.redirect.udp(server.ip()).await?;
    up.connect(server).await?;
    up.send(query).await?;
    let mut buf = vec![0u8; 65535];
    let n = tokio::time::timeout(DNS_TIMEOUT, up.recv(&mut buf))
        .await
        .with_context(|| format!("no answer from {server}"))??;
    buf.truncate(n);
    sh.dns.learn(&buf);
    Ok(buf)
}
