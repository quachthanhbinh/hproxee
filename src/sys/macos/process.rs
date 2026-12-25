//! Find which process owns a socket, plus small macOS helpers.
use std::collections::HashMap;
use std::ffi::{CStr, c_int, c_void};
use std::fs::File;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::sync::Mutex;
use std::time::{Duration, Instant};

// From <sys/proc_info.h>.
const PROC_PIDLISTFDS: c_int = 1;
const PROC_PIDFDSOCKETINFO: c_int = 3;
const PROX_FDTYPE_SOCKET: u32 = 2;
const SOCKINFO_TCP: i32 = 2;
const TSI_S_LISTEN: i32 = 1;

/// struct proc_fdinfo
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Fd {
    fd: i32,
    kind: u32,
}

/// struct socket_fdinfo, of which only a few fields matter here.
#[repr(C, align(8))]
struct SocketInfo([u8; 792]);

impl SocketInfo {
    fn i32_at(&self, o: usize) -> i32 {
        i32::from_ne_bytes(self.0[o..o + 4].try_into().unwrap())
    }
    /// Ports are kept in network order in the low half of an int.
    fn port_at(&self, o: usize) -> u16 {
        u16::from_be_bytes([self.0[o], self.0[o + 1]])
    }
    /// A 16 byte union; an IPv4 address is at its end.
    fn ip_at(&self, o: usize) -> IpAddr {
        const INI_IPV4: u8 = 1;
        if self.0[288] & INI_IPV4 != 0 {
            Ipv4Addr::from(<[u8; 4]>::try_from(&self.0[o + 12..o + 16]).unwrap()).into()
        } else {
            Ipv6Addr::from(<[u8; 16]>::try_from(&self.0[o..o + 16]).unwrap()).to_canonical()
        }
    }
    fn is_tcp(&self) -> bool {
        self.i32_at(256) == SOCKINFO_TCP
    }
    fn is_listening(&self) -> bool {
        self.i32_at(344) == TSI_S_LISTEN
    }
    fn local_port(&self) -> u16 {
        self.port_at(268)
    }
    fn local(&self) -> SocketAddr {
        SocketAddr::new(self.ip_at(312), self.local_port())
    }
    fn remote(&self) -> SocketAddr {
        SocketAddr::new(self.ip_at(296), self.port_at(264))
    }
}

/// Call `get` with ever larger buffers until everything fits.
fn read_list<T: Copy + Default>(get: impl Fn(*mut c_void, c_int) -> c_int, full: usize) -> Vec<T> {
    let mut len = 1024;
    loop {
        let mut v = vec![T::default(); len];
        let bytes = get(v.as_mut_ptr().cast(), (len * size_of::<T>()) as c_int).max(0) as usize;
        let n = bytes / full;
        if n < len {
            v.truncate(n);
            return v;
        }
        len *= 2;
    }
}

/// The oldest process with a TCP socket that `wanted` accepts: a child also holds the
/// sockets it inherited, but did not open them. Without administrator rights only the user's
/// own processes are visible.
fn find_tcp(wanted: impl Fn(&SocketInfo) -> bool) -> Option<u32> {
    // SAFETY (all calls): the sizes passed are those of the buffers.
    // proc_listallpids returns a count, the others return bytes.
    let pids: Vec<i32> = read_list(|p, n| unsafe { libc::proc_listallpids(p, n) }, 1);
    let mut info = SocketInfo([0; 792]);
    for &pid in pids.iter().rev() {
        let fds: Vec<Fd> = read_list(
            |p, n| unsafe { libc::proc_pidinfo(pid, PROC_PIDLISTFDS, 0, p, n) },
            size_of::<Fd>(),
        );
        for f in fds.iter().filter(|f| f.kind == PROX_FDTYPE_SOCKET) {
            let size = size_of::<SocketInfo>() as c_int;
            let p = (&raw mut info).cast();
            let n = unsafe { libc::proc_pidfdinfo(pid, f.fd, PROC_PIDFDSOCKETINFO, p, size) };
            if n == size && info.is_tcp() && wanted(&info) {
                return Some(pid as u32);
            }
        }
    }
    None
}

/// Owner of the TCP connection `local` -> `remote`.
pub fn tcp_owner(local: SocketAddr, remote: SocketAddr) -> Option<u32> {
    // Ports first: they are cheap to compare and nearly always enough to rule a socket out.
    let same = |a: SocketAddr, b: SocketAddr| a.ip() == b.ip() && a.port() == b.port();
    find_tcp(|s| {
        s.local_port() == local.port() && same(s.local(), local) && same(s.remote(), remote)
    })
}

/// Process listening on a local TCP port.
pub fn tcp_listener_pid(port: u16) -> Option<u32> {
    find_tcp(|s| s.local_port() == port && s.is_listening())
}

fn image_path(pid: u32) -> Option<String> {
    let mut buf = vec![0u8; 4096]; // PROC_PIDPATHINFO_MAXSIZE
    let n = unsafe { libc::proc_pidpath(pid as c_int, buf.as_mut_ptr().cast(), buf.len() as u32) };
    (n > 0).then(|| String::from_utf8_lossy(&buf[..n as usize]).into_owned())
}

/// The app on whose behalf a process works, as the privacy settings of macOS see it.
fn responsible_pid(pid: u32) -> Option<u32> {
    type Lookup = unsafe extern "C" fn(c_int) -> c_int;
    const NAME: &CStr = c"responsibility_get_pid_responsible_for_pid";
    // SAFETY: not in the public headers, so it may be missing; its type has not changed since 10.14.
    unsafe {
        let f = libc::dlsym(libc::RTLD_DEFAULT, NAME.as_ptr());
        if f.is_null() {
            return None;
        }
        let r = std::mem::transmute::<*mut c_void, Lookup>(f)(pid as c_int);
        (r > 0).then_some(r as u32)
    }
}

/// Program behind a process. Safari and other WebKit apps leave their connections to a system
/// process, whose own name would be useless in a rule.
pub(super) fn program(pid: u32) -> Option<String> {
    let path = image_path(pid)?;
    if path.contains("/com.apple.WebKit.Networking") {
        return responsible_pid(pid).and_then(image_path).or(Some(path));
    }
    Some(path)
}

/// Short-lived cache, because process ids are reused.
#[derive(Default)]
pub struct Names(Mutex<HashMap<u32, (Instant, String)>>);

impl Names {
    pub fn path(&self, pid: u32) -> String {
        let mut m = self.0.lock().unwrap();
        m.retain(|_, (t, _)| t.elapsed() < Duration::from_secs(5));
        let load = || (Instant::now(), program(pid).unwrap_or_else(|| "unknown".into()));
        m.entry(pid).or_insert_with(load).1.clone()
    }
}

pub fn is_elevated() -> bool {
    unsafe { libc::geteuid() == 0 }
}

/// Lock `path` for as long as the file stays open. None when another process has it.
pub(super) fn lock(path: &std::path::Path) -> Option<File> {
    let f = File::options().create(true).write(true).truncate(false).open(path).ok()?;
    (unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0).then_some(f)
}

/// Claim to be the only running copy, waiting up to `patience` for another one to close.
/// The claim lasts until this process ends.
pub fn claim_single_instance(name: &str, patience: Duration) -> bool {
    let dir = crate::config::data_dir();
    let _ = std::fs::create_dir_all(&dir);
    let start = Instant::now();
    loop {
        if let Some(f) = lock(&dir.join(format!("{name}.lock"))) {
            std::mem::forget(f);
            return true;
        }
        if start.elapsed() >= patience {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Open a web page in its usual program.
pub fn open_link(url: &str) -> bool {
    std::process::Command::new("/usr/bin/open").arg(url).status().is_ok_and(|s| s.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_own_sockets() {
        let me = std::process::id();
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let l = std::net::TcpListener::bind(bind).unwrap();
            let c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
            assert_eq!(tcp_owner(c.local_addr().unwrap(), c.peer_addr().unwrap()), Some(me));
            assert_eq!(tcp_listener_pid(l.local_addr().unwrap().port()), Some(me));
        }
        // An IPv4 connection of a dual-stack socket counts as IPv4.
        let l = std::net::TcpListener::bind("[::]:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let c = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let (s, _) = l.accept().unwrap();
        let v4 = |a: SocketAddr| SocketAddr::new(a.ip().to_canonical(), a.port());
        assert_eq!(tcp_owner(v4(s.local_addr().unwrap()), c.local_addr().unwrap()), Some(me));
        let exe = std::env::current_exe().unwrap().canonicalize().unwrap();
        assert_eq!(Names::default().path(me), exe.to_string_lossy());
    }

    #[test]
    fn only_one_instance() {
        let path = std::env::temp_dir().join(format!("hproxee-test-{}.lock", std::process::id()));
        let first = lock(&path);
        assert!(first.is_some() && lock(&path).is_none());
        drop(first);
        // A program that another test starts right now may hold a copy for a moment.
        let free = (0..50).any(|_| {
            std::thread::sleep(Duration::from_millis(20));
            lock(&path).is_some()
        });
        assert!(free);
        let _ = std::fs::remove_file(path);
    }
}
