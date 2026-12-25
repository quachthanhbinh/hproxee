//! Everything that talks to macOS itself.
use std::ffi::{CStr, OsString};
use std::net::IpAddr;
use std::path::PathBuf;

pub mod autostart;
pub mod helper;
mod pf;
pub mod process;
pub(crate) mod redirect;
mod secret;

pub(crate) use secret::{SEALED, seal, unseal};

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

pub(crate) fn data_dir() -> Option<PathBuf> {
    Some(home()?.join("Library/Application Support"))
}

/// Value of `%name%` in a rule. The default rules use `%ComputerName%`, which only Windows sets.
pub(crate) fn variable(name: &str) -> Option<OsString> {
    if !name.eq_ignore_ascii_case("ComputerName") {
        return std::env::var_os(name);
    }
    // Not gethostname: that name can come from the network, which must not get a say in the rules.
    let o = std::process::Command::new("/usr/sbin/scutil").args(["--get", "LocalHostName"]).output();
    own_name(&String::from_utf8(o.ok()?.stdout).ok()?).map(Into::into)
}

/// The name under which this Mac is reached, unless it could mean anything else in a rule.
fn own_name(label: &str) -> Option<String> {
    let label = label.trim();
    let plain = label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    (plain && !label.is_empty()).then(|| format!("{label}.local"))
}

pub(crate) fn local_time() -> String {
    // SAFETY: localtime_r only writes to `t`.
    let t = unsafe {
        let mut t: libc::tm = std::mem::zeroed();
        libc::localtime_r(&libc::time(std::ptr::null_mut()), &mut t);
        t
    };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        t.tm_year + 1900, t.tm_mon + 1, t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec
    )
}

/// DNS servers of the primary network; macOS keeps this file up to date.
pub(crate) fn dns_servers() -> Vec<IpAddr> {
    let text = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    text.lines().filter_map(|l| l.strip_prefix("nameserver")?.trim().parse().ok()).collect()
}

/// Name and address, if any, of everything this Mac connects with.
fn addresses() -> Vec<(String, Option<IpAddr>)> {
    let mut out = vec![];
    // SAFETY: the list is only read, and freed once. An address is as long as its family says.
    unsafe {
        let mut first = std::ptr::null_mut();
        if libc::getifaddrs(&mut first) != 0 {
            return out;
        }
        let mut next = first;
        while let Some(i) = next.as_ref() {
            let ip = i.ifa_addr.as_ref().and_then(|a| match a.sa_family as i32 {
                libc::AF_INET => {
                    let a = &*i.ifa_addr.cast::<libc::sockaddr_in>();
                    Some(IpAddr::from(a.sin_addr.s_addr.to_ne_bytes()))
                }
                libc::AF_INET6 => {
                    Some(IpAddr::from((*i.ifa_addr.cast::<libc::sockaddr_in6>()).sin6_addr.s6_addr))
                }
                _ => None,
            });
            out.push((CStr::from_ptr(i.ifa_name).to_string_lossy().into_owned(), ip));
            next = i.ifa_next;
        }
        libc::freeifaddrs(first);
    }
    out
}

fn network_cards() -> Vec<String> {
    let mut v: Vec<_> = addresses().into_iter().map(|(name, _)| name).collect();
    v.sort();
    v.dedup();
    v
}

/// Whether this is an address of this Mac.
fn is_own(ip: IpAddr) -> bool {
    addresses().iter().any(|(_, a)| *a == Some(ip))
}

#[cfg(test)]
mod tests {
    use super::own_name;

    #[test]
    fn own_name_is_only_a_name() {
        assert_eq!(own_name("Annas-Mac\n").as_deref(), Some("Annas-Mac.local"));
        for bad in ["", "*", "example.com", "a; *", "a b", "%HOME%"] {
            assert_eq!(own_name(bad), None, "{bad}");
        }
    }
}
