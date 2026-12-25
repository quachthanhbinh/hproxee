//! The one part that runs with administrator rights: `hproxee-cli helper`, a process that only
//! controls the packet filter, looks up connections and hands out sockets. The window and the
//! relay stay ordinary programs of the user.
//!
//! hproxee listens on a socket in the user's private temporary folder and the helper connects
//! to it. When that connection ends, for whatever reason, the helper removes its rules and
//! ends, so a crash of hproxee cannot leave the Mac without a network. The other way round,
//! hproxee stops with an error when the helper ends, because nothing is redirected any more.
use super::pf::{self, Filter, Rules};
use super::process;
use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering::Relaxed};
use std::time::Duration;

/// Ask for the password in the terminal instead of a window.
pub static ASK_IN_TERMINAL: AtomicBool = AtomicBool::new(false);
/// One helper at a time, whoever started it.
const LOCK: &str = "/var/run/hproxee.lock";

#[derive(Debug, Serialize, Deserialize)]
pub(super) enum Request {
    Apply(Rules),
    /// Forget cached DNS answers, so no app keeps a placeholder IP (or skips getting one).
    FlushDns,
    RestartDns,
    /// Where a connection to the relay was going and which program made it.
    Connection { peer: SocketAddr, relay: SocketAddr },
    /// The server that a redirected DNS query was sent to.
    DnsServer { peer: SocketAddr, relay: SocketAddr },
    ListenerPid(u16),
    /// A socket that the packet filter leaves alone.
    Socket { v6: bool, udp: bool },
    Stop,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub(super) struct Answer {
    pub error: Option<String>,
    pub address: Option<SocketAddr>,
    pub pid: Option<u32>,
    pub app: Option<String>,
}

// ---- messages: one line of JSON, with a socket attached to it when one was asked for ----

fn send(s: &UnixStream, msg: &impl Serialize, fd: Option<RawFd>) -> Result<()> {
    let mut line = serde_json::to_vec(msg)?;
    line.push(b'\n');
    let Some(fd) = fd else { return Ok((&*s).write_all(&line)?) };
    let mut iov = libc::iovec { iov_base: line.as_mut_ptr().cast(), iov_len: line.len() };
    let mut control = [0u64; 4];
    // SAFETY: `control` is aligned and large enough for one descriptor.
    let n = unsafe {
        let mut m: libc::msghdr = std::mem::zeroed();
        m.msg_iov = &mut iov;
        m.msg_iovlen = 1;
        m.msg_control = control.as_mut_ptr().cast();
        m.msg_controllen = libc::CMSG_SPACE(size_of::<RawFd>() as u32);
        let c = libc::CMSG_FIRSTHDR(&m);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as u32);
        libc::CMSG_DATA(c).cast::<RawFd>().write_unaligned(fd);
        libc::sendmsg(s.as_raw_fd(), &m, 0)
    };
    if n < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok((&*s).write_all(&line[n as usize..])?)
}

/// None when the other side is gone. Requests and answers alternate, so nothing can follow
/// the end of the line.
fn receive<T: for<'a> Deserialize<'a>>(s: &UnixStream) -> Result<Option<(T, Option<OwnedFd>)>> {
    let (mut line, mut fd) = (vec![], None);
    while line.last() != Some(&b'\n') {
        let mut buf = [0u8; 4096];
        let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
        let mut control = [0u64; 4];
        // SAFETY: as in `send`; a received descriptor belongs to nobody else.
        let n = unsafe {
            let mut m: libc::msghdr = std::mem::zeroed();
            m.msg_iov = &mut iov;
            m.msg_iovlen = 1;
            m.msg_control = control.as_mut_ptr().cast();
            m.msg_controllen = size_of_val(&control) as _;
            let n = libc::recvmsg(s.as_raw_fd(), &mut m, 0);
            let c = libc::CMSG_FIRSTHDR(&m);
            if n > 0 && !c.is_null() && (*c).cmsg_type == libc::SCM_RIGHTS {
                let raw = libc::CMSG_DATA(c).cast::<RawFd>().read_unaligned();
                libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC);
                fd = Some(OwnedFd::from_raw_fd(raw));
            }
            n
        };
        match n {
            0 => return Ok(None),
            1.. => line.extend_from_slice(&buf[..n as usize]),
            _ => {
                let e = std::io::Error::last_os_error();
                if e.kind() != std::io::ErrorKind::Interrupted {
                    return Err(e.into());
                }
            }
        }
        ensure!(line.len() <= 64 * 1024, "message is too long");
    }
    Ok(Some((serde_json::from_slice(&line)?, fd)))
}

fn peer_uid(s: &UnixStream) -> Result<libc::uid_t> {
    let (mut uid, mut gid) = (0, 0);
    ensure!(unsafe { libc::getpeereid(s.as_raw_fd(), &mut uid, &mut gid) } == 0, "unknown peer");
    Ok(uid)
}

// ---- in hproxee ----

pub(crate) struct Helper {
    stream: Mutex<UnixStream>,
    process: Mutex<Child>,
}

impl Helper {
    /// Start the helper. Returns once the user has typed the password.
    pub fn launch() -> Result<Self> {
        let mut id = [0u8; 8];
        getrandom::fill(&mut id).map_err(|e| anyhow!("no random numbers: {e}"))?;
        let path = std::env::temp_dir().join(format!("hproxee-{:x}.sock", u64::from_ne_bytes(id)));
        let listener = UnixListener::bind(&path)
            .with_context(|| format!("cannot create {}", path.display()))?;
        let r = Self::wait_for(&listener, &path);
        let _ = std::fs::remove_file(&path);
        r
    }

    fn wait_for(listener: &UnixListener, path: &Path) -> Result<Self> {
        listener.set_nonblocking(true)?;
        let exe = std::env::current_exe()?.with_file_name("hproxee-cli");
        ensure!(exe.is_file(), "{} is missing", exe.display());
        let uid = unsafe { libc::getuid() }.to_string();
        let terminal = ASK_IN_TERMINAL.load(Relaxed);
        let mut cmd = if terminal {
            let mut c = Command::new("/usr/bin/sudo");
            c.arg("-p").arg("Password for %p, to redirect other programs: ");
            c.arg("--").arg(&exe).arg("helper").arg(path).arg(&uid);
            c
        } else {
            let mut c = Command::new("/usr/bin/osascript");
            c.stdin(Stdio::null());
            c.arg("-e").arg(ASK).arg(&exe).arg(path).arg(&uid);
            c
        };
        if !terminal {
            cmd.stdout(Stdio::null()).stderr(Stdio::piped());
        }
        let mut process = cmd.spawn().context("cannot ask for administrator rights")?;
        loop {
            match listener.accept() {
                Ok((s, _)) if peer_uid(&s)? == 0 => {
                    s.set_nonblocking(false)?;
                    s.set_read_timeout(Some(Duration::from_secs(20)))?;
                    return Ok(Self { stream: Mutex::new(s), process: Mutex::new(process) });
                }
                Ok(_) => continue, // not the helper
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e.into()),
            }
            if process.try_wait()?.is_some() {
                let mut why = String::new();
                if let Some(mut e) = process.stderr.take() {
                    let _ = e.read_to_string(&mut why);
                }
                // -128: the user pressed Cancel.
                if terminal || why.contains("(-128)") {
                    bail!("administrator rights are required to redirect other programs");
                }
                bail!("the helper did not start: {}", why.trim());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    pub(super) fn ask(&self, r: &Request) -> Result<(Answer, Option<OwnedFd>)> {
        let s = self.stream.lock().unwrap();
        // A helper that gave up has said why, even if it no longer takes requests.
        let _ = send(&s, r, None);
        let answer = receive::<Answer>(&s);
        let Ok(Some((a, fd))) = answer else {
            // A late answer would be taken for that of the next request.
            let _ = s.shutdown(std::net::Shutdown::Both);
            bail!("the helper is gone; stop hproxee and start it again");
        };
        match a.error {
            Some(e) => Err(anyhow!(e)),
            None => Ok((a, fd)),
        }
    }

    /// False once the helper ended or stopped answering; its rules are gone then.
    pub fn is_alive(&self) -> bool {
        matches!(self.process.lock().unwrap().try_wait(), Ok(None))
    }

    /// Returns when the rules are gone.
    pub fn stop(&self) {
        let _ = self.ask(&Request::Stop);
        let _ = self.stream.lock().unwrap().shutdown(std::net::Shutdown::Both);
        let _ = self.process.lock().unwrap().wait();
    }
}

/// Arguments instead of text pasted into the script, so no path can change its meaning.
const ASK: &str = r#"on run argv
    set c to quoted form of (item 1 of argv) & " helper " & quoted form of (item 2 of argv) & " " & quoted form of (item 3 of argv)
    do shell script c with prompt "hproxee needs administrator rights to redirect the connections of other programs." with administrator privileges
end run"#;

// ---- in the helper ----

static STREAM: AtomicI32 = AtomicI32::new(-1);

extern "C" fn on_terminate(_: libc::c_int) {
    // Ends the wait for the next request, after which `run` cleans up.
    unsafe { libc::shutdown(STREAM.load(Relaxed), libc::SHUT_RDWR) };
}

/// `hproxee-cli helper SOCKET UID`
pub fn run(path: &str, uid: &str) -> Result<()> {
    ensure!(process::is_elevated(), "administrator rights are required");
    let uid: libc::uid_t = uid.parse()?;
    let s = UnixStream::connect(path).context("hproxee is not waiting for a helper")?;
    ensure!(peer_uid(&s)? == uid, "the socket belongs to somebody else");
    STREAM.store(s.as_raw_fd(), Relaxed);
    // SAFETY: plain calls; the handler only uses shutdown(), which signal handlers may do.
    unsafe {
        let handler = on_terminate as extern "C" fn(libc::c_int);
        libc::signal(libc::SIGTERM, handler as libc::sighandler_t);
        // Ctrl+C in a terminal reaches us too, but hproxee decides when to stop.
        for sig in [libc::SIGINT, libc::SIGHUP, libc::SIGPIPE] {
            libc::signal(sig, libc::SIG_IGN);
        }
        ensure!(libc::setegid(pf::GROUP) == 0, "cannot change the group");
    }
    let r = serve(&s);
    if r.is_err() {
        let error = r.as_ref().err().map(|e| format!("{e:#}"));
        let _ = send(&s, &Answer { error, ..Default::default() }, None);
    }
    r
}

fn serve(s: &UnixStream) -> Result<()> {
    let _lock = process::lock(Path::new(LOCK)).context("another copy of hproxee is redirecting")?;
    // What a copy left behind that was killed.
    let _ = pf::remove();
    let filter = Filter::open()?;
    let mut stopped = false;
    while let Ok(Some((request, _))) = receive::<Request>(s) {
        stopped = matches!(request, Request::Stop);
        if stopped {
            break;
        }
        let sent = match handle(&filter, request) {
            Ok((a, fd)) => send(s, &a, fd.as_ref().map(|f| f.as_raw_fd())),
            Err(e) => send(s, &Answer { error: Some(format!("{e:#}")), ..Default::default() }, None),
        };
        if sent.is_err() {
            break;
        }
    }
    let r = pf::remove();
    flush_dns();
    r?;
    if stopped {
        let _ = send(s, &Answer::default(), None);
    }
    Ok(())
}

fn handle(filter: &Filter, r: Request) -> Result<(Answer, Option<OwnedFd>)> {
    let mut a = Answer::default();
    match r {
        Request::Apply(rules) => pf::apply(&rules)?,
        Request::FlushDns => flush_dns(),
        Request::RestartDns => restart_dns(),
        Request::Connection { peer, relay } => {
            let to = filter.destination(peer, relay, false)?;
            a.address = Some(to);
            a.pid = process::tcp_owner(peer, to);
            a.app = a.pid.and_then(process::program);
        }
        Request::DnsServer { peer, relay } => {
            a.address = Some(filter.destination(peer, relay, true)?);
        }
        Request::ListenerPid(port) => a.pid = process::tcp_listener_pid(port),
        Request::Socket { v6, udp } => {
            if udp {
                let any = if v6 { "[::]:0" } else { "0.0.0.0:0" };
                return Ok((a, Some(std::net::UdpSocket::bind(any)?.into())));
            }
            let family = if v6 { libc::AF_INET6 } else { libc::AF_INET };
            let fd = unsafe { libc::socket(family, libc::SOCK_STREAM, 0) };
            ensure!(fd >= 0, "no socket: {}", std::io::Error::last_os_error());
            // SAFETY: just created.
            return Ok((a, Some(unsafe { OwnedFd::from_raw_fd(fd) })));
        }
        Request::Stop => {}
    }
    Ok((a, None))
}

/// Makes the system forget its encrypted connections to DNS servers as well. Otherwise it takes ten
/// seconds or more to give up on them, and no program can look up names meanwhile.
fn restart_dns() {
    let running = || {
        let o = Command::new("/usr/bin/pgrep").args(["-x", "mDNSResponder"]).output();
        o.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default()
    };
    let old = running();
    // A polite end takes a while, in which it still takes questions but does not answer them.
    let _ = Command::new("/usr/bin/killall")
        .args(["-KILL", "mDNSResponder"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    // macOS starts it again by itself.
    for _ in 0..60 {
        let new = running();
        if !new.is_empty() && new != old {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn flush_dns() {
    for (tool, args) in
        [("/usr/bin/dscacheutil", ["-flushcache"].as_slice()), ("/usr/bin/killall", &["-HUP", "mDNSResponder"])]
    {
        let _ = Command::new(tool).args(args).stdout(Stdio::null()).stderr(Stdio::null()).status();
    }
}

/// `hproxee-cli cleanup`, for when even the helper was killed.
pub fn cleanup() -> Result<()> {
    ensure!(process::is_elevated(), "run this with sudo");
    let _lock = process::lock(Path::new(LOCK)).context("hproxee is still running; close it first")?;
    pf::remove()?;
    flush_dns();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn messages_carry_sockets() {
        let (a, b) = UnixStream::pair().unwrap();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap();
        // Needs several reads, but fits the socket's buffer because nobody reads meanwhile.
        let long = Answer { app: Some("x".repeat(6_000)), address: Some(at), ..Default::default() };
        send(&a, &long, Some(l.as_raw_fd())).unwrap();
        drop(l);
        let (got, fd) = receive::<Answer>(&b).unwrap().unwrap();
        assert_eq!((got.app, got.address), (long.app, Some(at)));
        // The socket lives on in its new owner.
        let l = TcpListener::from(fd.unwrap());
        TcpStream::connect(at).unwrap();
        l.accept().unwrap();
        send(&a, &Request::Stop, None).unwrap();
        assert!(matches!(receive::<Request>(&b).unwrap().unwrap(), (Request::Stop, None)));
        drop(a);
        assert!(receive::<Answer>(&b).unwrap().is_none());
    }

    #[test]
    fn needs_administrator_rights() {
        if !process::is_elevated() {
            assert!(run("/nowhere", "0").is_err() && cleanup().is_err());
        }
    }
}
