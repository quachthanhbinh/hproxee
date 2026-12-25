//! Everything that talks to Windows itself.
use anyhow::{Context, Result};
use std::ffi::OsString;
use std::net::IpAddr;
use std::path::PathBuf;

pub mod autostart;
mod divert;
mod packet;
pub mod process;
pub(crate) mod redirect;

pub(crate) const PATH_SEPARATOR: char = '\\';

pub(crate) fn data_dir() -> Option<PathBuf> {
    std::env::var_os("APPDATA").map(PathBuf::from)
}

/// Value of `%name%` in a rule.
pub(crate) fn variable(name: &str) -> Option<OsString> {
    std::env::var_os(name)
}

pub(crate) fn local_time() -> String {
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    unsafe {
        let mut t = std::mem::zeroed();
        GetLocalTime(&mut t);
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond
        )
    }
}

/// Marks a password encrypted by [`seal`].
pub(crate) const SEALED: &str = "dpapi:";

pub(crate) fn seal(data: &[u8]) -> Result<Vec<u8>> {
    dpapi(data, true).context("DPAPI could not encrypt the password")
}

/// None when the data belongs to another user or PC.
pub(crate) fn unseal(data: &[u8]) -> Result<Option<Vec<u8>>> {
    Ok(dpapi(data, false))
}

fn dpapi(data: &[u8], encrypt: bool) -> Option<Vec<u8>> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{Foundation::LocalFree, Security::Cryptography::*};
    const NO_UI: u32 = CRYPTPROTECT_UI_FORBIDDEN;
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
    let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: null_mut() };
    unsafe {
        let ok = if encrypt {
            CryptProtectData(&input, null(), null(), null(), null(), NO_UI, &mut out)
        } else {
            CryptUnprotectData(&input, null_mut(), null(), null(), null(), NO_UI, &mut out)
        };
        if ok == 0 {
            return None;
        }
        let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(out.pbData as _);
        Some(v)
    }
}

/// IPv4 DNS servers configured in Windows.
pub(crate) fn dns_servers() -> Vec<IpAddr> {
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    let mut out = vec![];
    let mut buf = vec![0u64; 2048];
    let mut n = (buf.len() * 8) as u32;
    unsafe {
        let info = buf.as_mut_ptr() as *mut FIXED_INFO_W2KSP1;
        if GetNetworkParams(info, &mut n) != 0 {
            return out;
        }
        let mut node: *const IP_ADDR_STRING = &(*info).DnsServerList;
        while !node.is_null() {
            let text = (*node).IpAddress.String.iter().take_while(|c| **c != 0);
            let text: String = text.map(|c| *c as u8 as char).collect();
            if let Ok(ip) = text.parse() {
                out.push(ip);
            }
            node = (*node).Next;
        }
    }
    out
}

/// Forget cached answers, so no app keeps a placeholder IP (or skips getting one).
pub(crate) fn flush_dns_cache() {
    windows_link::link!("dnsapi.dll" "system" fn DnsFlushResolverCache() -> i32);
    unsafe { DnsFlushResolverCache() };
}
