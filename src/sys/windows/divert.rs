//! Binding to WinDivert, the signed driver that hands us packets. Needs administrator rights.
use anyhow::{Context, Result, anyhow, bail};
use libloading::Library;
use std::ffi::{CString, c_char, c_void};
use std::path::PathBuf;
use std::sync::Arc;
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;

/// WINDIVERT_ADDRESS for the network layer.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct Address {
    timestamp: i64,
    /// Layer:8, Event:8, Sniffed, Outbound, Loopback, Impostor, IPv6, checksum flags...
    bits: u32,
    reserved: u32,
    data: [u32; 16],
}
const _: () = assert!(size_of::<Address>() == 80);

impl Address {
    const OUTBOUND: u32 = 1 << 17;
    fn zeroed() -> Self {
        Self { timestamp: 0, bits: 0, reserved: 0, data: [0; 16] }
    }
    pub fn outbound(&self) -> bool {
        self.bits & Self::OUTBOUND != 0
    }
    pub fn set_inbound(&mut self) {
        self.bits &= !Self::OUTBOUND;
    }
}

type OpenFn = unsafe extern "C" fn(*const c_char, i32, i16, u64) -> *mut c_void;
type RecvFn = unsafe extern "C" fn(*mut c_void, *mut u8, u32, *mut u32, *mut Address) -> i32;
type SendFn = unsafe extern "C" fn(*mut c_void, *const u8, u32, *mut u32, *const Address) -> i32;
type ShutdownFn = unsafe extern "C" fn(*mut c_void, i32) -> i32;
type CloseFn = unsafe extern "C" fn(*mut c_void) -> i32;
type ParamFn = unsafe extern "C" fn(*mut c_void, i32, u64) -> i32;
type ChecksumFn = unsafe extern "C" fn(*mut u8, u32, *mut Address, u64) -> i32;

/// New TCP connections, DNS and QUIC leaving this PC, plus DNS replies.
/// Loopback is skipped, and so are packets injected by other WinDivert programs.
const FILTER: &str = "(outbound and not loopback and not impostor and \
    (tcp or udp.DstPort == 53 or udp.DstPort == 443)) or \
    (inbound and not loopback and udp.SrcPort == 53)";

/// What to do with a captured packet.
#[derive(Debug, PartialEq)]
pub enum Verdict {
    Pass,
    Drop,
    /// The packet was edited; deliver it to this PC.
    Reflect,
    /// Swallow the packet and deliver this one to this PC.
    Reply(Vec<u8>),
}

pub struct Divert {
    handle: *mut c_void,
    recv: RecvFn,
    send: SendFn,
    shutdown: ShutdownFn,
    close: CloseFn,
    checksum: ChecksumFn,
    _lib: Library,
}
// SAFETY: WinDivert handles may be used from several threads.
unsafe impl Send for Divert {}
unsafe impl Sync for Divert {}

/// Always a full path: a bare name would search other directories, as administrator.
fn dll_path() -> Result<PathBuf> {
    let dir = if cfg!(test) {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vendor/windivert")
    } else {
        std::env::current_exe()?.parent().context("no program directory")?.to_path_buf()
    };
    let p = dir.join("WinDivert.dll");
    if !p.is_file() || !dir.join("WinDivert64.sys").is_file() {
        bail!("WinDivert.dll and WinDivert64.sys must be in {}", dir.display());
    }
    Ok(p)
}

impl Divert {
    pub fn open() -> Result<Arc<Self>> {
        unsafe {
            let lib = Library::new(dll_path()?).context("cannot load WinDivert.dll")?;
            let open = *lib.get::<OpenFn>(b"WinDivertOpen")?;
            let param = *lib.get::<ParamFn>(b"WinDivertSetParam")?;
            let mut d = Self {
                handle: INVALID_HANDLE_VALUE as _,
                recv: *lib.get::<RecvFn>(b"WinDivertRecv")?,
                send: *lib.get::<SendFn>(b"WinDivertSend")?,
                shutdown: *lib.get::<ShutdownFn>(b"WinDivertShutdown")?,
                close: *lib.get::<CloseFn>(b"WinDivertClose")?,
                checksum: *lib.get::<ChecksumFn>(b"WinDivertHelperCalcChecksums")?,
                _lib: lib,
            };
            let filter = CString::new(FILTER)?;
            d.handle = open(filter.as_ptr(), 0, 0, 0);
            if std::ptr::eq(d.handle, INVALID_HANDLE_VALUE) {
                let e = std::io::Error::last_os_error();
                return Err(match e.raw_os_error() {
                    Some(5) => anyhow!("administrator rights are required"),
                    Some(577) => anyhow!("Windows rejected the driver signature"),
                    Some(1275) => anyhow!("the driver is blocked by security software"),
                    _ => anyhow!("cannot start the WinDivert driver: {e}"),
                });
            }
            param(d.handle, 0, 16384); // queue length, packets
            param(d.handle, 2, 32 << 20); // queue size, bytes
            Ok(Arc::new(d))
        }
    }

    /// Handle packets until [`Divert::stop`].
    pub fn run(&self, mut decide: impl FnMut(&mut [u8], bool) -> Verdict) {
        let mut buf = vec![0u8; 65535 + 40];
        loop {
            let mut addr = Address::zeroed();
            let mut n = 0u32;
            let ok = unsafe {
                (self.recv)(self.handle, buf.as_mut_ptr(), buf.len() as u32, &mut n, &mut addr)
            };
            if ok == 0 {
                match std::io::Error::last_os_error().raw_os_error() {
                    Some(122) => continue, // packet larger than the buffer
                    _ => return,           // shut down
                }
            }
            let pkt = &mut buf[..n as usize];
            match decide(pkt, addr.outbound()) {
                Verdict::Pass => self.inject(pkt, &addr),
                Verdict::Drop => {}
                Verdict::Reflect => self.inject_local(pkt, addr),
                Verdict::Reply(mut p) => self.inject_local(&mut p, addr),
            }
        }
    }

    fn inject_local(&self, p: &mut [u8], mut addr: Address) {
        addr.set_inbound();
        unsafe { (self.checksum)(p.as_mut_ptr(), p.len() as u32, &mut addr, 0) };
        self.inject(p, &addr);
    }

    fn inject(&self, p: &[u8], addr: &Address) {
        // A failed send equals a lost packet, which TCP already recovers from.
        unsafe {
            (self.send)(self.handle, p.as_ptr(), p.len() as u32, std::ptr::null_mut(), addr)
        };
    }

    pub fn stop(&self) {
        unsafe { (self.shutdown)(self.handle, 3) };
    }
}

impl Drop for Divert {
    fn drop(&mut self) {
        if !std::ptr::eq(self.handle, INVALID_HANDLE_VALUE) {
            unsafe { (self.close)(self.handle) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Compiles without the driver, so it runs without administrator rights.
    #[test]
    fn filter_is_valid() {
        type CompileFn = unsafe extern "C" fn(
            *const c_char, i32, *mut c_char, u32, *mut *const c_char, *mut u32,
        ) -> i32;
        unsafe {
            let lib = Library::new(dll_path().unwrap()).unwrap();
            let f = lib.get::<CompileFn>(b"WinDivertHelperCompileFilter").unwrap();
            let text = CString::new(FILTER).unwrap();
            let (mut err, mut pos) = (std::ptr::null(), 0);
            let ok = f(text.as_ptr(), 0, std::ptr::null_mut(), 0, &mut err, &mut pos);
            assert!(ok != 0, "{:?} at {pos}", std::ffi::CStr::from_ptr(err));
        }
    }
}
