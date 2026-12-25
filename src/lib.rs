//! hproxee: rule-based transparent proxy client for Windows and macOS.
/// Microsoft Store edition, which must not use a driver or administrator rights.
pub const STORE: bool = cfg!(feature = "store");

pub mod config;
pub mod dns;
pub mod engine;
pub mod proxy;
pub mod rules;
pub mod sys;

pub use sys::{autostart, process};
