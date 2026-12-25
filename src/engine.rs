//! Ties everything together: decides about packets, relays connections, keeps statistics.
use crate::config::{Action, ChainKind, Profile, Protocol, ProxyServer, data_dir};
use crate::dns::{self, Dns};
use crate::process::{self, Names};
use crate::proxy::{self, Host, Resolver, Target, TargetRefused};
use crate::rules::{Compiled, Decision, Query, file_name};
use crate::sys::{self, redirect::{self, Redirect}};
use anyhow::{Context, Result, anyhow, bail};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

const KEEP_CLOSED: usize = 200;
const KEEP_LOG: usize = 2000;
const PROXY_RETRY: Duration = Duration::from_secs(30);

/// One relayed connection, shown in the Connections tab.
pub struct Conn {
    pub id: u64,
    pub app: String,
    pub pid: u32,
    pub target: String,
    pub rule: String,
    pub via: Mutex<String>,
    pub status: Mutex<String>,
    pub up: AtomicU64,
    pub down: AtomicU64,
    pub started: Instant,
    pub ended: Mutex<Option<Instant>>,
    kill: Notify,
}

impl Conn {
    pub fn close(&self) {
        self.kill.notify_one();
    }
    pub fn is_active(&self) -> bool {
        self.ended.lock().unwrap().is_none()
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Level {
    Debug,
    Info,
    Error,
}

#[derive(Clone)]
pub struct LogLine {
    pub time: String,
    pub level: Level,
    pub text: String,
}

pub(crate) struct Flow {
    pub pid: u32,
    pub app: String,
    pub target: Target,
    pub decision: Decision,
}

pub struct Shared {
    pub(crate) compiled: RwLock<Arc<Compiled>>,
    pub dns: Dns,
    pub(crate) names: Names,
    /// What the interception of this operating system keeps.
    pub(crate) redirect: redirect::State,
    /// Local programs that are themselves configured as proxies (Tor, ssh, ...).
    local_proxies: Mutex<(Option<Instant>, Vec<u32>)>,
    conns: Mutex<BTreeMap<u64, Arc<Conn>>>,
    log: Mutex<VecDeque<LogLine>>,
    dead: Mutex<HashMap<String, Instant>>,
    round_robin: AtomicUsize,
    next_id: AtomicU64,
    /// Packet interception is on.
    diverting: AtomicBool,
    pub total_up: AtomicU64,
    pub total_down: AtomicU64,
}

impl Shared {
    pub(crate) fn new(c: Compiled) -> Self {
        Self {
            compiled: RwLock::new(Arc::new(c)),
            dns: Dns::default(),
            names: Names::default(),
            redirect: Default::default(),
            local_proxies: Default::default(),
            conns: Default::default(),
            log: Default::default(),
            dead: Default::default(),
            round_robin: AtomicUsize::new(0),
            next_id: AtomicU64::new(1),
            diverting: AtomicBool::new(false),
            total_up: AtomicU64::new(0),
            total_down: AtomicU64::new(0),
        }
    }

    pub fn compiled(&self) -> Arc<Compiled> {
        self.compiled.read().unwrap().clone()
    }

    pub fn log(&self, level: Level, text: impl Into<String>) {
        let c = self.compiled();
        let s = &c.profile.settings;
        if level == Level::Debug && !s.verbose {
            return;
        }
        let line = LogLine { time: sys::local_time(), level, text: text.into() };
        let mut l = self.log.lock().unwrap();
        if s.log_to_file {
            let dir = data_dir().join("logs");
            let _ = std::fs::create_dir_all(&dir);
            let path = dir.join(format!("{}.log", &line.time[..10]));
            if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
                let _ = writeln!(f, "{} {:?} {}", line.time, line.level, line.text);
            }
        }
        if l.len() >= KEEP_LOG {
            l.pop_front();
        }
        l.push_back(line);
    }

    pub fn log_lines(&self) -> Vec<LogLine> {
        self.log.lock().unwrap().iter().cloned().collect()
    }
    pub fn clear_log(&self) {
        self.log.lock().unwrap().clear();
    }
    /// Newest first.
    pub fn connections(&self) -> Vec<Arc<Conn>> {
        self.conns.lock().unwrap().values().rev().cloned().collect()
    }

    fn resolver(&self) -> Resolver<'_> {
        let bypass = self.diverting.load(Relaxed) && self.compiled().profile.settings.dns_via_proxy;
        Resolver { dns: &self.dns, sockets: &self.redirect, bypass }
    }

    // ---- decisions ----

    /// Our own answer to a DNS query, or None when the real server has to answer it.
    pub(crate) fn placeholder_answer(&self, query: &[u8]) -> Option<Vec<u8>> {
        let c = self.compiled();
        if !c.profile.settings.dns_via_proxy {
            return None;
        }
        let q = dns::parse_query(query)?;
        if c.dns_excluded(&q.name) {
            return None;
        }
        let ip = match q.qtype {
            dns::A => Some(self.dns.fake_for(&q.name)),
            dns::AAAA | dns::HTTPS => None,
            _ => return None,
        };
        Some(dns::answer(query, &q, ip))
    }

    pub(crate) fn decide(&self, app: &str, dst: SocketAddr) -> Decision {
        let name = self.dns.name_of(dst.ip());
        let ip = (!dns::is_fake(dst.ip())).then_some(dst.ip());
        self.compiled().decide(&Query { app, host: name.as_deref(), ip, port: dst.port() })
    }

    /// Our own traffic, and that of local proxy programs, must go out directly or it would loop.
    pub(crate) fn is_exempt(&self, pid: u32) -> bool {
        if pid == std::process::id() {
            return true;
        }
        let mut lp = self.local_proxies.lock().unwrap();
        if lp.0.is_none_or(|t| t.elapsed() > Duration::from_secs(5)) {
            let local = |h: &str| {
                h.eq_ignore_ascii_case("localhost")
                    || h.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
            };
            let c = self.compiled();
            let ports = c.profile.proxies.iter().filter(|p| local(&p.host)).map(|p| p.port);
            *lp = (Some(Instant::now()), ports.filter_map(|p| self.redirect.listener_pid(p)).collect());
        }
        lp.1.contains(&pid)
    }

    // ---- connections ----

    /// Try the proxies an action allows. Returns the stream, a description of the route, and
    /// the plain HTTP proxy at its end, if any.
    async fn dial(
        &self,
        action: &Action,
        app: &str,
        t: &Target,
    ) -> Result<(TcpStream, String, Option<ProxyServer>)> {
        let c = self.compiled();
        let pr = &c.profile;
        let limit = Duration::from_secs(pr.settings.connect_timeout_secs.clamp(1, 300));
        let r = self.resolver();
        let direct = async || match tokio::time::timeout(limit, r.connect(t)).await {
            Ok(x) => x.map(|s| (s, "Direct".to_string(), None)),
            Err(_) => Err(anyhow!("timed out after {} s", limit.as_secs())),
        };
        let find = |n: &str| pr.proxy(n).with_context(|| format!("proxy '{n}' does not exist"));
        let plain = |p: &ProxyServer| (p.protocol == Protocol::Http).then(|| p.clone());
        let (names, chain) = match action {
            Action::Direct => return direct().await,
            Action::Block => bail!("blocked"),
            Action::Proxy(n) => {
                let p = find(n)?;
                let s = proxy::connect(&[p], t, &r, limit).await?;
                return Ok((s, n.clone(), plain(p)));
            }
            Action::Chain(n) => {
                let ch = pr.chain(n).with_context(|| format!("chain '{n}' does not exist"))?;
                (ch.proxies.clone(), ch)
            }
        };
        if names.is_empty() {
            bail!("chain '{}' has no proxies", chain.name);
        }
        if chain.kind == ChainKind::Simple {
            let ps = names.iter().map(|n| find(n)).collect::<Result<Vec<_>>>()?;
            let s = proxy::connect(&ps, t, &r, limit).await?;
            return Ok((s, names.join(" > "), ps.last().and_then(|p| plain(p))));
        }
        let mut last = anyhow!("no proxy available");
        for n in self.order(names, chain.kind, chain.sticky_per_app.then_some(app)) {
            let p = find(&n)?;
            match proxy::connect(&[p], t, &r, limit).await {
                Ok(s) => {
                    self.dead.lock().unwrap().remove(&n);
                    return Ok((s, format!("{}: {n}", chain.name), plain(p)));
                }
                Err(e) => {
                    if !e.is::<TargetRefused>() {
                        self.dead.lock().unwrap().insert(n.clone(), Instant::now());
                    }
                    self.log(Level::Error, format!("{}: {e:#}", chain.name));
                    last = e;
                }
            }
        }
        if chain.kind == ChainKind::Redundancy && chain.fallback_direct {
            return direct().await;
        }
        Err(last)
    }

    /// Order in which a chain's proxies are tried; recently failed ones go last.
    fn order(&self, mut v: Vec<String>, kind: ChainKind, sticky: Option<&str>) -> Vec<String> {
        if kind == ChainKind::LoadBalancing {
            let n = match sticky {
                Some(app) => {
                    let mut h = DefaultHasher::new();
                    app.to_lowercase().hash(&mut h);
                    h.finish() as usize
                }
                None => self.round_robin.fetch_add(1, Relaxed),
            };
            let len = v.len();
            v.rotate_left(n % len);
        }
        let dead = self.dead.lock().unwrap();
        v.sort_by_key(|n| dead.get(n).is_some_and(|t| t.elapsed() < PROXY_RETRY));
        v
    }

    fn track(&self, f: &Flow) -> Arc<Conn> {
        let conn = Arc::new(Conn {
            id: self.next_id.fetch_add(1, Relaxed),
            app: f.app.clone(),
            pid: f.pid,
            target: f.target.to_string(),
            rule: f.decision.rule.clone(),
            via: Mutex::new(f.decision.action.label()),
            status: Mutex::new("Connecting".into()),
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
            started: Instant::now(),
            ended: Mutex::new(None),
            kill: Notify::new(),
        });
        let mut m = self.conns.lock().unwrap();
        m.insert(conn.id, conn.clone());
        let closed: Vec<u64> = m.values().filter(|c| !c.is_active()).map(|c| c.id).collect();
        for id in closed.iter().take(closed.len().saturating_sub(KEEP_CLOSED)) {
            m.remove(id);
        }
        conn
    }

    /// Connect and copy data both ways until either side ends or the user closes it.
    pub(crate) async fn serve(&self, mut client: TcpStream, flow: &Flow, initial: Vec<u8>, reply: Reply) {
        let conn = self.track(flow);
        let app = file_name(&flow.app).to_string();
        // The client was told about the failure, and must get to read that.
        let mut told = false;
        let work = async {
            let dialed = self.dial(&flow.decision.action, &flow.app, &flow.target).await;
            let answer = reply.bytes(dialed.is_ok());
            client.write_all(answer).await?;
            told = dialed.is_err() && !answer.is_empty();
            let (mut remote, via, http) = dialed?;
            self.log(
                Level::Info,
                format!("{app} -> {}: via {via}, rule '{}'", flow.target, flow.decision.rule),
            );
            *conn.via.lock().unwrap() = via;
            *conn.status.lock().unwrap() = "Active".into();
            let initial = match http {
                Some(p) => {
                    let head = proxy::read_head(&mut client, initial).await?;
                    proxy::to_proxy_form(&head, &flow.target, &p)
                        .with_context(|| format!("plain HTTP proxy '{}'", p.name))?
                }
                None => initial,
            };
            remote.write_all(&initial).await?;
            let sent = initial.len() as u64;
            conn.up.fetch_add(sent, Relaxed);
            self.total_up.fetch_add(sent, Relaxed);
            let (cr, cw) = client.split();
            let (rr, rw) = remote.split();
            tokio::try_join!(
                pump(cr, rw, [&conn.up, &self.total_up]),
                pump(rr, cw, [&conn.down, &self.total_down])
            )?;
            anyhow::Ok(())
        };
        let result = tokio::select! {
            r = work => r,
            _ = conn.kill.notified() => Err(anyhow!("closed by user")),
        };
        *conn.status.lock().unwrap() = match &result {
            Ok(()) => "Closed".into(),
            Err(e) => {
                // Reset instead of a clean close, so the app sees a failure.
                if !told {
                    let _ = client.set_zero_linger();
                }
                self.log(Level::Error, format!("{app} -> {}: {e:#}", flow.target));
                format!("{e:#}")
            }
        };
        *conn.ended.lock().unwrap() = Some(Instant::now());
    }

    /// A client of the local SOCKS/HTTP listener.
    async fn on_local(self: Arc<Self>, mut client: TcpStream) {
        let limit = Duration::from_secs(30);
        let (target, initial, reply) =
            match tokio::time::timeout(limit, read_request(&mut client)).await {
                Ok(Ok(x)) => x,
                Ok(Err(e)) => return self.log(Level::Debug, format!("local listener: {e:#}")),
                Err(_) => return,
            };
        let pid = match (client.peer_addr(), client.local_addr()) {
            (Ok(peer), Ok(me)) => process::tcp_owner(peer, me).unwrap_or(0),
            _ => 0,
        };
        let app = if pid == 0 { "unknown".into() } else { self.names.path(pid) };
        let (name, ip) = match &target.host {
            Host::Name(n) => (Some(n.clone()), None),
            Host::Ip(ip) => (self.dns.name_of(*ip), Some(*ip)),
        };
        let q = Query { app: &app, host: name.as_deref(), ip, port: target.port };
        let decision = self.compiled().decide(&q);
        self.serve(client, &Flow { pid, app, target, decision }, initial, reply).await;
    }
}

/// How the local listener reports the result of connecting.
#[derive(Clone, Copy)]
pub(crate) enum Reply {
    None,
    Socks4,
    Socks5,
    Connect,
    Http,
}

impl Reply {
    fn bytes(self, ok: bool) -> &'static [u8] {
        const BAD: &[u8] =
            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        match (self, ok) {
            (Self::None, _) | (Self::Http, true) => b"",
            (Self::Socks4, true) => &[0, 90, 0, 0, 0, 0, 0, 0],
            (Self::Socks4, false) => &[0, 91, 0, 0, 0, 0, 0, 0],
            (Self::Socks5, true) => &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0],
            (Self::Socks5, false) => &[5, 1, 0, 1, 0, 0, 0, 0, 0, 0],
            (Self::Connect, true) => b"HTTP/1.1 200 Connection established\r\n\r\n",
            (Self::Connect | Self::Http, false) => BAD,
        }
    }
}

async fn pump(
    mut from: impl AsyncReadExt + Unpin,
    mut to: impl AsyncWriteExt + Unpin,
    counters: [&AtomicU64; 2],
) -> std::io::Result<()> {
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        let n = from.read(&mut buf).await?;
        if n == 0 {
            // Pass on the half-close; the other direction may still have data.
            let _ = to.shutdown().await;
            return Ok(());
        }
        to.write_all(&buf[..n]).await?;
        counters.iter().for_each(|c| {
            c.fetch_add(n as u64, Relaxed);
        });
    }
}

async fn read_cstr(s: &mut TcpStream) -> Result<String> {
    let mut v = vec![];
    loop {
        match s.read_u8().await? {
            0 => return Ok(String::from_utf8(v)?),
            _ if v.len() >= 255 => bail!("string is too long"),
            b => v.push(b),
        }
    }
}

async fn read_request(s: &mut TcpStream) -> Result<(Target, Vec<u8>, Reply)> {
    match s.read_u8().await? {
        5 => {
            let n = s.read_u8().await? as usize;
            let mut methods = vec![0; n];
            s.read_exact(&mut methods).await?;
            if !methods.contains(&0) {
                s.write_all(&[5, 0xff]).await?;
                bail!("the client insists on authentication");
            }
            s.write_all(&[5, 0]).await?;
            let mut h = [0u8; 4];
            s.read_exact(&mut h).await?;
            let host = match h[3] {
                1 => Host::Ip(Ipv4Addr::from(s.read_u32().await?).into()),
                4 => Host::Ip(Ipv6Addr::from(s.read_u128().await?).into()),
                3 => {
                    let mut b = vec![0; s.read_u8().await? as usize];
                    s.read_exact(&mut b).await?;
                    Target::new(&String::from_utf8(b)?, 0).host
                }
                _ => bail!("bad SOCKS5 address type"),
            };
            let port = s.read_u16().await?;
            if h[1] != 1 {
                s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                bail!("only the SOCKS5 CONNECT command is supported");
            }
            Ok((Target { host, port }, vec![], Reply::Socks5))
        }
        4 => {
            if s.read_u8().await? != 1 {
                bail!("only the SOCKS4 CONNECT command is supported");
            }
            let port = s.read_u16().await?;
            let ip = s.read_u32().await?;
            read_cstr(s).await?;
            let target = match ip {
                1..=255 => Target::new(&read_cstr(s).await?, port),
                _ => Target { host: Host::Ip(Ipv4Addr::from(ip).into()), port },
            };
            Ok((target, vec![], Reply::Socks4))
        }
        b => {
            let head = proxy::read_head(s, vec![b]).await?;
            let text = String::from_utf8_lossy(&head).to_string();
            if let Some(rest) = text.strip_prefix("CONNECT ") {
                let addr = rest.split_whitespace().next().unwrap_or_default();
                return Ok((Target::parse(addr, 443)?, vec![], Reply::Connect));
            }
            let (target, head) = proxy::from_proxy_form(&head)?;
            Ok((target, head, Reply::Http))
        }
    }
}

// ---- control ----

struct Running {
    tasks: Vec<JoinHandle<()>>,
    redirect: Option<Redirect>,
}

pub struct Engine {
    rt: tokio::runtime::Runtime,
    pub shared: Arc<Shared>,
    running: Mutex<Option<Running>>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Mode {
    /// Intercept every program. Needs administrator rights.
    Transparent,
    /// Only the local SOCKS/HTTP listener.
    ListenerOnly,
}

/// Serve every connection to `l` until the task is aborted.
pub(crate) fn spawn_accept<F>(
    rt: &tokio::runtime::Runtime,
    sh: &Arc<Shared>,
    l: TcpListener,
    serve: impl Fn(Arc<Shared>, TcpStream) -> F + Send + 'static,
) -> JoinHandle<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let sh = sh.clone();
    rt.spawn(async move {
        loop {
            match l.accept().await {
                Ok((s, _)) => drop(tokio::spawn(serve(sh.clone(), s))),
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    })
}

/// Undo what running leaves in the system; the uninstaller calls this.
pub use crate::sys::redirect::cleanup;

impl Engine {
    pub fn new(profile: Profile) -> Result<Self> {
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
        let shared = Arc::new(Shared::new(Compiled::new(profile)?));
        Ok(Self { rt, shared, running: Mutex::new(None) })
    }

    /// Apply an edited profile. New connections use it at once; the old one stays on error.
    pub fn set_profile(&self, p: Profile) -> Result<()> {
        let dns_mode = |p: &Profile| p.settings.dns_via_proxy;
        let old = self.shared.compiled();
        let changed = dns_mode(&old.profile) != dns_mode(&p);
        *self.shared.compiled.write().unwrap() = Arc::new(Compiled::new(p)?);
        self.shared.local_proxies.lock().unwrap().0 = None;
        self.shared.dead.lock().unwrap().clear();
        if self.is_transparent()
            && let Err(e) = self.shared.redirect.profile_changed(&self.shared, changed)
        {
            *self.shared.compiled.write().unwrap() = old;
            return Err(e);
        }
        Ok(())
    }

    pub fn is_running(&self) -> bool {
        self.running.lock().unwrap().is_some()
    }
    /// Stops when redirection has broken down, and returns the reason. To be called regularly:
    /// programs connect without a proxy from that moment on, and the user has to know.
    pub fn failure(&self) -> Option<&'static str> {
        let running = self.running.lock().unwrap();
        let why = running.as_ref()?.redirect.as_ref()?.failure()?;
        drop(running);
        self.shared.log(Level::Error, why);
        self.stop();
        Some(why)
    }
    pub fn is_transparent(&self) -> bool {
        self.shared.diverting.load(Relaxed)
    }

    pub fn start(&self, mode: Mode) -> Result<()> {
        // May wait for the user to type a password, so without holding the lock.
        let ready = match mode {
            Mode::Transparent if !self.is_running() => Some(Redirect::prepare()?),
            _ => None,
        };
        let mut running = self.running.lock().unwrap();
        if running.is_some() {
            return Ok(());
        }
        let s = self.shared.compiled().profile.settings.clone();
        let mut r = Running { tasks: vec![], redirect: None };
        if s.local_listener || mode == Mode::ListenerOnly {
            let l = self
                .rt
                .block_on(TcpListener::bind((Ipv4Addr::LOCALHOST, s.local_port)))
                .with_context(|| format!("cannot listen on 127.0.0.1:{}", s.local_port))?;
            let at = l.local_addr()?;
            r.tasks.push(spawn_accept(&self.rt, &self.shared, l, Shared::on_local));
            self.shared.log(Level::Info, format!("SOCKS/HTTP listener on {at}"));
        }
        if let Some(ready) = ready {
            match Redirect::start(ready, &self.shared, &self.rt, &mut r.tasks) {
                Ok(x) => r.redirect = Some(x),
                Err(e) => {
                    r.tasks.iter().for_each(|t| t.abort());
                    return Err(e);
                }
            }
            self.shared.diverting.store(true, Relaxed);
        }
        *running = Some(r);
        self.shared.log(Level::Info, "Started");
        Ok(())
    }

    pub fn stop(&self) {
        let Some(r) = self.running.lock().unwrap().take() else { return };
        r.tasks.iter().for_each(|t| t.abort());
        // Reset relayed connections while their packets can still be translated.
        self.shared.connections().iter().filter(|c| c.is_active()).for_each(|c| c.close());
        if let Some(x) = r.redirect {
            x.stop();
            self.shared.diverting.store(false, Relaxed);
        }
        self.shared.log(Level::Info, "Stopped");
    }

    /// Test a proxy step by step. Returns success and a readable report.
    pub fn check_proxy(&self, p: &ProxyServer, target: &str) -> (bool, String) {
        self.rt.block_on(check(&self.shared, p, target))
    }

    /// Same as [`Engine::check_proxy`], in the background.
    pub fn check_proxy_async(&self, p: ProxyServer, target: String) -> Arc<Mutex<Option<(bool, String)>>> {
        let out = Arc::new(Mutex::new(None));
        let (o, sh) = (out.clone(), self.shared.clone());
        self.rt.spawn(async move {
            let r = check(&sh, &p, &target).await;
            *o.lock().unwrap() = Some(r);
        });
        out
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn check(sh: &Shared, p: &ProxyServer, target: &str) -> (bool, String) {
    let mut out = format!("{} {}:{}\n", p.protocol.label(), p.host, p.port);
    let limit = Duration::from_secs(15);
    let steps = async {
        let r = sh.resolver();
        let t = Target::parse(target, 80)?;
        let at = Instant::now();
        let first = Target::new(&p.host, p.port);
        drop(tokio::time::timeout(limit, r.connect(&first)).await.context("timed out")??);
        out += &format!("[OK] Connected to the proxy in {} ms\n", at.elapsed().as_millis());
        let at = Instant::now();
        let mut s = proxy::connect(&[p], &t, &r, limit).await?;
        if p.protocol != Protocol::Http {
            out += &format!("[OK] Tunnel to {t} in {} ms\n", at.elapsed().as_millis());
        }
        if t.port != 80 {
            return anyhow::Ok(());
        }
        let host = t.host_text();
        let mut req = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").into_bytes();
        if p.protocol == Protocol::Http {
            req = proxy::to_proxy_form(&req, &t, p)?;
        }
        s.write_all(&req).await?;
        let head = tokio::time::timeout(limit, proxy::read_head(&mut s, vec![]))
            .await
            .context("no HTTP reply")??;
        let head = String::from_utf8_lossy(&head);
        let line = head.lines().next().unwrap_or_default();
        if !line.starts_with("HTTP/") || line.contains(" 407") {
            bail!("unexpected reply: {line}");
        }
        out += &format!("[OK] {line} in {} ms\n", at.elapsed().as_millis());
        Ok(())
    };
    match steps.await {
        Ok(()) => (true, out + "The proxy works."),
        Err(e) => (false, format!("{out}[FAILED] {e:#}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_order() {
        let s = Shared::new(Compiled::new(Profile::default()).unwrap());
        let v = || vec!["a".to_string(), "b".into(), "c".into()];
        let lb = ChainKind::LoadBalancing;
        assert_eq!(s.order(v(), lb, None)[0], "a");
        assert_eq!(s.order(v(), lb, None)[0], "b");
        assert_eq!(s.order(v(), lb, Some("X.exe")), s.order(v(), lb, Some("x.exe")));
        s.dead.lock().unwrap().insert("a".into(), Instant::now());
        assert_eq!(s.order(v(), ChainKind::Redundancy, None), ["b", "c", "a"]);
    }
}
