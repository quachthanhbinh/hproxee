//! Find which process owns a socket, plus small Windows helpers.
use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::Threading::*;

fn read_table(get: impl Fn(*mut c_void, *mut u32) -> u32) -> Vec<u32> {
    let mut size = 32 * 1024u32;
    for _ in 0..6 {
        // u32 elements keep the buffer aligned for the row structs.
        let mut buf = vec![0u32; size as usize / 4 + 1];
        let mut n = (buf.len() * 4) as u32;
        match get(buf.as_mut_ptr() as _, &mut n) {
            0 => return buf,
            122 => size = n + 8 * 1024, // ERROR_INSUFFICIENT_BUFFER
            _ => break,
        }
    }
    vec![0]
}

/// Every table is a u32 row count followed by rows made only of 4-byte aligned fields.
fn rows<T: Copy>(buf: &[u32]) -> Vec<T> {
    let per = size_of::<T>() / 4;
    let n = (buf[0] as usize).min((buf.len() - 1) / per);
    // SAFETY: `n` rows fit in the buffer, and T is a plain Win32 row struct.
    (0..n).map(|k| unsafe { std::ptr::read_unaligned(buf[1 + k * per..].as_ptr().cast()) }).collect()
}

fn tcp_table<T: Copy>(family: u16, class: i32) -> Vec<T> {
    rows(&read_table(|p, n| unsafe { GetExtendedTcpTable(p, n, 0, family as u32, class, 0) }))
}
fn udp_table<T: Copy>(family: u16) -> Vec<T> {
    let class = UDP_TABLE_OWNER_PID;
    rows(&read_table(|p, n| unsafe { GetExtendedUdpTable(p, n, 0, family as u32, class, 0) }))
}

fn port(raw: u32) -> u16 {
    u16::from_be(raw as u16)
}

/// Owner of the TCP connection `local` -> `remote`.
pub fn tcp_owner(local: SocketAddr, remote: SocketAddr) -> Option<u32> {
    let ports = |l: u32, r: u32| port(l) == local.port() && port(r) == remote.port();
    match (local.ip(), remote.ip()) {
        (IpAddr::V4(l), IpAddr::V4(r)) => {
            let (l, r) = (u32::from_ne_bytes(l.octets()), u32::from_ne_bytes(r.octets()));
            tcp_table::<MIB_TCPROW_OWNER_PID>(AF_INET, TCP_TABLE_OWNER_PID_ALL)
                .iter()
                .find(|x| {
                    ports(x.dwLocalPort, x.dwRemotePort)
                        && x.dwLocalAddr == l
                        && x.dwRemoteAddr == r
                })
                .map(|x| x.dwOwningPid)
        }
        (IpAddr::V6(l), IpAddr::V6(r)) => {
            tcp_table::<MIB_TCP6ROW_OWNER_PID>(AF_INET6, TCP_TABLE_OWNER_PID_ALL)
                .iter()
                .find(|x| {
                    ports(x.dwLocalPort, x.dwRemotePort)
                        && x.ucLocalAddr == l.octets()
                        && x.ucRemoteAddr == r.octets()
                })
                .map(|x| x.dwOwningPid)
        }
        _ => None,
    }
}

/// Process listening on a local TCP port.
pub fn tcp_listener_pid(p: u16) -> Option<u32> {
    let v4 = tcp_table::<MIB_TCPROW_OWNER_PID>(AF_INET, TCP_TABLE_OWNER_PID_LISTENER);
    if let Some(x) = v4.iter().find(|x| port(x.dwLocalPort) == p) {
        return Some(x.dwOwningPid);
    }
    let v6 = tcp_table::<MIB_TCP6ROW_OWNER_PID>(AF_INET6, TCP_TABLE_OWNER_PID_LISTENER);
    v6.iter().find(|x| port(x.dwLocalPort) == p).map(|x| x.dwOwningPid)
}

/// Owner of a UDP port. Dual-stack sockets appear only in the IPv6 table, so check both.
pub fn udp_owner(p: u16) -> Option<u32> {
    let v4 = udp_table::<MIB_UDPROW_OWNER_PID>(AF_INET);
    if let Some(x) = v4.iter().find(|x| port(x.dwLocalPort) == p) {
        return Some(x.dwOwningPid);
    }
    let v6 = udp_table::<MIB_UDP6ROW_OWNER_PID>(AF_INET6);
    v6.iter().find(|x| port(x.dwLocalPort) == p).map(|x| x.dwOwningPid)
}

fn image_path(pid: u32) -> Option<String> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 32768];
        let mut n = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut n);
        CloseHandle(h);
        (ok != 0).then(|| String::from_utf16_lossy(&buf[..n as usize]))
    }
}

/// Short-lived cache, because Windows reuses process ids.
#[derive(Default)]
pub struct Names(Mutex<HashMap<u32, (Instant, String)>>);

impl Names {
    pub fn path(&self, pid: u32) -> String {
        if pid == 4 {
            return "System".into();
        }
        let mut m = self.0.lock().unwrap();
        m.retain(|_, (t, _)| t.elapsed() < Duration::from_secs(5));
        let load = || (Instant::now(), image_path(pid).unwrap_or_else(|| "unknown".into()));
        m.entry(pid).or_insert_with(load).1.clone()
    }
}

pub fn is_elevated() -> bool {
    unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
}

/// Run a Windows tool without showing a console. Returns its output on success.
pub(crate) fn system_tool(name: &str, args: &[&str]) -> Option<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let out = std::process::Command::new(format!(r"{root}\System32\{name}"))
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn shell(verb: &str, file: &str, args: &str) -> bool {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL};
    let (verb, file, args) = (wide(verb), wide(file), wide(args));
    let (verb, file, args) = (verb.as_ptr(), file.as_ptr(), args.as_ptr());
    // ShellExecute reports success with a value above 32.
    unsafe { ShellExecuteW(null_mut(), verb, file, args, null(), SW_SHOWNORMAL) as isize > 32 }
}

/// Tells the new copy that the old one is about to close.
pub const RESTARTED: &str = "--restarted";

/// Start this program again through the UAC prompt. True when the user accepted.
pub fn relaunch_elevated() -> bool {
    std::env::current_exe().is_ok_and(|exe| shell("runas", &exe.to_string_lossy(), RESTARTED))
}

/// Claim to be the only running copy, waiting up to `patience` for another one to close.
/// The claim lasts until this process ends.
pub fn claim_single_instance(name: &str, patience: Duration) -> bool {
    use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError};
    let name = wide(&format!("Local\\{name}"));
    let start = Instant::now();
    loop {
        // No handle at all means that a copy with administrator rights owns the name.
        let (h, err) = unsafe { (CreateMutexW(std::ptr::null(), 0, name.as_ptr()), GetLastError()) };
        if !h.is_null() {
            if err != ERROR_ALREADY_EXISTS {
                return true;
            }
            unsafe { CloseHandle(h) };
        }
        if start.elapsed() >= patience {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Open a web page or Windows settings page in its usual program.
pub fn open_link(url: &str) -> bool {
    shell("open", url, "")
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
        let u = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert_eq!(udp_owner(u.local_addr().unwrap().port()), Some(me));
        assert!(Names::default().path(me).to_lowercase().ends_with(".exe"));
    }

    #[test]
    fn only_one_instance() {
        let name = format!("hproxee-test-{}", std::process::id());
        assert!(claim_single_instance(&name, Duration::ZERO));
        assert!(!claim_single_instance(&name, Duration::ZERO));
    }
}
