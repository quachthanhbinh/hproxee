//! Profile: proxies, chains, rules and settings, stored as JSON.
use crate::sys;
use anyhow::{Context, Result};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Socks4,
    Socks4a,
    Socks5,
    /// HTTP proxy using the CONNECT method (any TCP port).
    Https,
    /// Plain HTTP proxy without CONNECT (HTTP requests only).
    Http,
}

impl Protocol {
    pub const ALL: [Protocol; 5] =
        [Self::Socks5, Self::Socks4, Self::Socks4a, Self::Https, Self::Http];
    pub fn label(self) -> &'static str {
        match self {
            Self::Socks4 => "SOCKS4",
            Self::Socks4a => "SOCKS4A",
            Self::Socks5 => "SOCKS5",
            Self::Https => "HTTPS (CONNECT)",
            Self::Http => "HTTP (plain only)",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProxyServer {
    pub name: String,
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub username: String,
    /// Encrypted with Windows DPAPI (current user) in the profile file.
    #[serde(default, serialize_with = "ser_secret", deserialize_with = "de_secret")]
    pub password: String,
}

impl Default for ProxyServer {
    fn default() -> Self {
        Self {
            name: String::new(),
            protocol: Protocol::Socks5,
            host: String::new(),
            port: 1080,
            username: String::new(),
            password: String::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChainKind {
    /// Traffic passes through every proxy, in order.
    Simple,
    /// The first working proxy is used.
    Redundancy,
    /// Connections are spread across the proxies.
    LoadBalancing,
}

impl ChainKind {
    pub const ALL: [ChainKind; 3] = [Self::Simple, Self::Redundancy, Self::LoadBalancing];
    pub fn label(self) -> &'static str {
        match self {
            Self::Simple => "Simple",
            Self::Redundancy => "Redundancy",
            Self::LoadBalancing => "Load balancing",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Chain {
    pub name: String,
    pub kind: ChainKind,
    pub proxies: Vec<String>,
    /// Redundancy: connect directly when every proxy fails.
    #[serde(default)]
    pub fallback_direct: bool,
    /// Load balancing: keep the same proxy for the same application.
    #[serde(default)]
    pub sticky_per_app: bool,
}

impl Default for Chain {
    fn default() -> Self {
        Self {
            name: String::new(),
            kind: ChainKind::Simple,
            proxies: vec![],
            fallback_direct: false,
            sticky_per_app: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", tag = "type", content = "name")]
pub enum Action {
    Direct,
    Block,
    Proxy(String),
    Chain(String),
}

impl Action {
    pub fn label(&self) -> String {
        match self {
            Self::Direct => "Direct".into(),
            Self::Block => "Block".into(),
            Self::Proxy(n) => format!("Proxy: {n}"),
            Self::Chain(n) => format!("Chain: {n}"),
        }
    }
}

/// Empty `applications`, `hosts` or `ports` means "Any".
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    pub name: String,
    pub enabled: bool,
    #[serde(default)]
    pub applications: String,
    #[serde(default)]
    pub hosts: String,
    #[serde(default)]
    pub ports: String,
    pub action: Action,
}

impl Default for Rule {
    fn default() -> Self {
        Self {
            name: String::new(),
            enabled: true,
            applications: String::new(),
            hosts: String::new(),
            ports: String::new(),
            action: Action::Direct,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Answer DNS queries with placeholder IPs and let the proxy resolve names.
    pub dns_via_proxy: bool,
    /// Names (wildcards) always resolved by the system DNS.
    pub dns_exclude: String,
    /// Drop QUIC (UDP 443) for traffic that should be proxied, so apps use TCP.
    pub block_quic: bool,
    /// Refuse IPv6 connections that should be proxied, so apps retry over IPv4. Many proxies
    /// have no IPv6, and SSH tunnels report success before finding out, which stops apps
    /// from falling back on their own.
    pub refuse_ipv6: bool,
    pub connect_timeout_secs: u64,
    /// Local SOCKS4/4A/5 + HTTP proxy on 127.0.0.1 that applies the same rules.
    pub local_listener: bool,
    pub local_port: u16,
    /// Closing the window keeps the program running next to the clock.
    pub close_to_tray: bool,
    pub log_to_file: bool,
    pub verbose: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            dns_via_proxy: false,
            dns_exclude: "localhost; *.local; *.lan; *.arpa; %ComputerName%".into(),
            block_quic: true,
            refuse_ipv6: true,
            connect_timeout_secs: 15,
            local_listener: false,
            local_port: 1088,
            close_to_tray: true,
            log_to_file: false,
            verbose: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Profile {
    pub proxies: Vec<ProxyServer>,
    pub chains: Vec<Chain>,
    pub rules: Vec<Rule>,
    /// Used when no rule matches.
    pub default_action: Action,
    pub settings: Settings,
}

impl Default for Profile {
    fn default() -> Self {
        let lan = "10.0.0.0/8; 172.16.0.0/12; 192.168.0.0/16; 169.254.0.0/16; fe80::/10";
        Self {
            proxies: vec![],
            chains: vec![],
            rules: vec![
                Rule {
                    name: "Localhost".into(),
                    hosts: "localhost; 127.0.0.0/8; ::1; %ComputerName%".into(),
                    ..Default::default()
                },
                Rule { name: "LAN".into(), hosts: lan.into(), ..Default::default() },
            ],
            default_action: Action::Direct,
            settings: Settings::default(),
        }
    }
}

impl Profile {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read {}", path.display()))?;
        serde_json::from_str(text.trim_start_matches('\u{feff}'))
            .with_context(|| format!("invalid profile {}", path.display()))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        // Write beside the target, then replace it, so a crash cannot truncate a profile.
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(self)?)?;
        std::fs::rename(&tmp, path).with_context(|| format!("cannot write {}", path.display()))
    }

    pub fn proxy(&self, name: &str) -> Option<&ProxyServer> {
        self.proxies.iter().find(|p| p.name == name)
    }
    pub fn chain(&self, name: &str) -> Option<&Chain> {
        self.chains.iter().find(|c| c.name == name)
    }

    fn replace_action(&mut self, old: Action, new: Action) {
        let actions = self.rules.iter_mut().map(|r| &mut r.action);
        for a in actions.chain([&mut self.default_action]) {
            if *a == old {
                *a = new.clone();
            }
        }
    }

    /// Keep rules and chains pointing at a proxy after it is renamed.
    pub fn rename_proxy(&mut self, old: &str, new: &str) {
        self.replace_action(Action::Proxy(old.into()), Action::Proxy(new.into()));
        for n in self.chains.iter_mut().flat_map(|c| c.proxies.iter_mut()) {
            if n == old {
                *n = new.into();
            }
        }
    }

    pub fn rename_chain(&mut self, old: &str, new: &str) {
        self.replace_action(Action::Chain(old.into()), Action::Chain(new.into()));
    }

    fn action_in_use(&self, a: Action) -> bool {
        self.default_action == a || self.rules.iter().any(|r| r.action == a)
    }
    pub fn proxy_in_use(&self, name: &str) -> bool {
        self.action_in_use(Action::Proxy(name.into()))
            || self.chains.iter().any(|c| c.proxies.iter().any(|p| p == name))
    }
    pub fn chain_in_use(&self, name: &str) -> bool {
        self.action_in_use(Action::Chain(name.into()))
    }
}

pub fn data_dir() -> PathBuf {
    sys::data_dir().unwrap_or_else(|| ".".into()).join("hproxee")
}
pub fn default_profile_path() -> PathBuf {
    data_dir().join("default.json")
}

/// What every operating system puts before an encrypted password.
const SEALED: [&str; 2] = ["dpapi:", "keychain:"];

fn ser_secret<S: Serializer>(v: &str, s: S) -> Result<S::Ok, S::Error> {
    if v.is_empty() {
        return s.serialize_str("");
    }
    let enc = sys::seal(v.as_bytes()).map_err(serde::ser::Error::custom)?;
    s.serialize_str(&format!("{}{}", sys::SEALED, B64.encode(enc)))
}

/// Accepts plain text too, so a profile can be written by hand.
fn de_secret<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let s = String::deserialize(d)?;
    let Some(b) = s.strip_prefix(sys::SEALED) else {
        // Sealed by hproxee on another operating system.
        return Ok(if SEALED.iter().any(|x| s.starts_with(x)) { String::new() } else { s });
    };
    // A profile from another user or PC cannot be decrypted: the password must be re-entered.
    let Some(b) = B64.decode(b).ok() else { return Ok(String::new()) };
    let b = sys::unseal(&b).map_err(serde::de::Error::custom)?;
    Ok(b.and_then(|b| String::from_utf8(b).ok()).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_roundtrip_encrypts_password() {
        let mut p = Profile::default();
        p.proxies.push(ProxyServer {
            name: "a".into(),
            password: "s3cret!".into(),
            ..Default::default()
        });
        p.default_action = Action::Proxy("a".into());
        let j = serde_json::to_string(&p).unwrap();
        assert!(!j.contains("s3cret!") && j.contains(sys::SEALED));
        assert_eq!(serde_json::from_str::<Profile>(&j).unwrap(), p);
    }

    #[test]
    fn rename_updates_references() {
        let mut p = Profile { default_action: Action::Proxy("a".into()), ..Default::default() };
        p.chains.push(Chain { name: "c".into(), proxies: vec!["a".into()], ..Default::default() });
        p.rename_proxy("a", "b");
        assert_eq!(p.default_action, Action::Proxy("b".into()));
        assert_eq!(p.chains[0].proxies, ["b"]);
        assert!(p.proxy_in_use("b") && !p.proxy_in_use("a"));
    }
}
