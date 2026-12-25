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
    let mut buf = [0 as libc::c_char; 256];
    // SAFETY: one byte is kept for the terminating zero.
    let ok = unsafe { libc::gethostname(buf.as_mut_ptr(), buf.len() - 1) } == 0;
    ok.then(|| unsafe { CStr::from_ptr(buf.as_ptr()) }.to_string_lossy().into_owned().into())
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
