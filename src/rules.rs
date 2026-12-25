//! Rule parsing and matching. Rules are checked top to bottom; the first match wins.
use crate::config::{Action, Profile};
use crate::sys;
use anyhow::{Context, Result, bail};
use std::net::IpAddr;

#[derive(Clone, Debug)]
enum HostPat {
    /// Wildcard matched against the host name and the textual IP.
    Wild(String),
    Range(IpAddr, IpAddr),
}

#[derive(Clone, Debug)]
struct CompiledRule {
    name: String,
    apps: Vec<String>,
    hosts: Vec<HostPat>,
    ports: Vec<(u16, u16)>,
    action: Action,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Decision {
    pub rule: String,
    pub action: Action,
}

/// A profile with its rules parsed.
#[derive(Clone, Debug)]
pub struct Compiled {
    pub profile: Profile,
    rules: Vec<CompiledRule>,
    dns_exclude: Vec<String>,
}

/// Case-insensitive match with `*` and `?`.
pub fn wildcard(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let (mut i, mut j, mut star, mut mark) = (0, 0, None, 0);
    while j < t.len() {
        if i < p.len() && p[i] == '*' {
            star = Some(i);
            mark = j;
            i += 1;
        } else if i < p.len() && (p[i] == '?' || p[i] == t[j]) {
            i += 1;
            j += 1;
        } else if let Some(s) = star {
            i = s + 1;
            mark += 1;
            j = mark;
        } else {
            return false;
        }
    }
    p[i..].iter().all(|&c| c == '*')
}

/// Replace `%NAME%` with the environment variable; unknown names stay as written.
fn expand(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(a) = rest.find('%') {
        let Some(len) = rest[a + 1..].find('%') else { break };
        let name = &rest[a + 1..a + 1 + len];
        out.push_str(&rest[..a]);
        match sys::variable(name).filter(|_| !name.is_empty()) {
            Some(v) => out.push_str(&v.to_string_lossy()),
            None => out.push_str(&rest[a..a + len + 2]),
        }
        rest = &rest[a + len + 2..];
    }
    out + rest
}

fn split(s: &str) -> Vec<String> {
    expand(s)
        .split([';', ',', '\n'])
        .map(|x| x.trim().trim_matches('"').trim().to_string())
        .filter(|x| !x.is_empty() && !x.eq_ignore_ascii_case("any"))
        .collect()
}

fn to_num(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(a) => u32::from(a) as u128,
        IpAddr::V6(a) => a.into(),
    }
}

fn parse_host(s: &str) -> Result<HostPat> {
    if let Some((ip, bits)) = s.split_once('/') {
        let bad = || format!("bad network '{s}'");
        let ip: IpAddr = ip.trim().parse().with_context(bad)?;
        let bits: u32 = bits.trim().parse().with_context(bad)?;
        let width = if ip.is_ipv4() { 32 } else { 128 };
        if bits > width {
            bail!(bad());
        }
        let host = 1u128.checked_shl(width - bits).map_or(u128::MAX, |x| x - 1);
        let mk = |n: u128| -> IpAddr {
            if ip.is_ipv4() { IpAddr::V4((n as u32).into()) } else { IpAddr::V6(n.into()) }
        };
        return Ok(HostPat::Range(mk(to_num(ip) & !host), mk(to_num(ip) | host)));
    }
    // Host names may contain '-', so it is a range only when both ends are IPs.
    if let Some((a, b)) = s.split_once('-')
        && let (Ok(a), Ok(b)) = (a.trim().parse::<IpAddr>(), b.trim().parse::<IpAddr>())
    {
        if a.is_ipv4() != b.is_ipv4() || to_num(a) > to_num(b) {
            bail!("bad IP range '{s}'");
        }
        return Ok(HostPat::Range(a, b));
    }
    match s.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
        Ok(ip) => Ok(HostPat::Range(ip, ip)),
        Err(_) => Ok(HostPat::Wild(s.into())),
    }
}

fn parse_ports(s: &str) -> Result<Vec<(u16, u16)>> {
    split(s)
        .iter()
        .map(|p| {
            let (a, b) = p.split_once('-').unwrap_or((p, p));
            let num = |x: &str| x.trim().parse::<u16>().with_context(|| format!("bad port '{p}'"));
            let (a, b) = (num(a)?, num(b)?);
            if a > b {
                bail!("bad port range '{p}'");
            }
            Ok((a, b))
        })
        .collect()
}

/// What is known about a connection.
#[derive(Clone, Copy, Debug)]
pub struct Query<'a> {
    /// Full path of the executable, or just its name.
    pub app: &'a str,
    pub host: Option<&'a str>,
    pub ip: Option<IpAddr>,
    pub port: u16,
}

pub fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

impl CompiledRule {
    fn matches(&self, q: &Query) -> bool {
        let app = |p: &String| wildcard(p, if p.contains(['\\', '/']) { q.app } else { file_name(q.app) });
        let host = |h: &HostPat| match h {
            HostPat::Wild(w) => {
                q.host.is_some_and(|n| wildcard(w, n))
                    || q.ip.is_some_and(|ip| wildcard(w, &ip.to_string()))
            }
            HostPat::Range(a, b) => q.ip.is_some_and(|ip| {
                ip.is_ipv4() == a.is_ipv4() && (to_num(*a)..=to_num(*b)).contains(&to_num(ip))
            }),
        };
        (self.apps.is_empty() || self.apps.iter().any(app))
            && (self.ports.is_empty() || self.ports.iter().any(|&(a, b)| (a..=b).contains(&q.port)))
            && (self.hosts.is_empty() || self.hosts.iter().any(host))
    }
}

impl Compiled {
    pub fn new(profile: Profile) -> Result<Self> {
        let mut rules = vec![];
        for r in profile.rules.iter().filter(|r| r.enabled) {
            let ctx = || format!("rule '{}'", r.name);
            let hosts = split(&r.hosts).iter().map(|h| parse_host(h)).collect::<Result<_>>();
            rules.push(CompiledRule {
                name: r.name.clone(),
                apps: split(&r.applications),
                hosts: hosts.with_context(ctx)?,
                ports: parse_ports(&r.ports).with_context(ctx)?,
                action: r.action.clone(),
            });
        }
        let dns_exclude = split(&profile.settings.dns_exclude);
        Ok(Self { profile, rules, dns_exclude })
    }

    pub fn decide(&self, q: &Query) -> Decision {
        match self.rules.iter().find(|r| r.matches(q)) {
            Some(r) => Decision { rule: r.name.clone(), action: r.action.clone() },
            None => Decision { rule: "Default".into(), action: self.profile.default_action.clone() },
        }
    }

    /// Names that must never get a placeholder IP. Single-label names are local by nature.
    pub fn dns_excluded(&self, name: &str) -> bool {
        !name.contains('.') || self.dns_exclude.iter().any(|p| wildcard(p, name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Rule;

    fn one(apps: &str, hosts: &str, ports: &str) -> Compiled {
        let rule = Rule {
            name: "r".into(),
            applications: apps.into(),
            hosts: hosts.into(),
            ports: ports.into(),
            action: Action::Block,
            ..Default::default()
        };
        Compiled::new(Profile { rules: vec![rule], ..Default::default() }).unwrap()
    }
    fn hit(c: &Compiled, app: &str, host: Option<&str>, ip: Option<&str>, port: u16) -> bool {
        c.decide(&Query { app, host, ip: ip.map(|i| i.parse().unwrap()), port }).rule == "r"
    }

    #[test]
    fn wildcards() {
        assert!(wildcard("*.Example.com", "a.b.example.COM"));
        assert!(!wildcard("*.example.com", "example.com"));
        assert!(wildcard("fire?ox*", "firefox.exe"));
        assert!(wildcard("*", ""));
        assert!(!wildcard("abc", "abcd"));
    }

    #[test]
    fn applications() {
        let c = one("chrome.exe; \"my app.exe\"; C:\\Games\\*", "", "");
        assert!(hit(&c, r"C:\Program Files\Chrome.exe", None, None, 1));
        assert!(hit(&c, r"D:\my app.exe", None, None, 1));
        assert!(hit(&c, r"c:\games\x\y.exe", None, None, 1));
        assert!(!hit(&c, r"C:\other.exe", None, None, 1));
        let c = one("curl; /Applications/My App.app/*", "", "");
        assert!(hit(&c, "/usr/bin/curl", None, None, 1));
        assert!(hit(&c, "/Applications/My App.app/Contents/MacOS/x", None, None, 1));
        assert!(!hit(&c, "/usr/bin/My App.app", None, None, 1));
    }

    #[test]
    fn hosts_and_ports() {
        let hosts = "*.google.com; 10.0.0.0/8; 1.1.1.1-1.1.1.9; 192.168.*; fe80::/10; my-host";
        let c = one("", hosts, "80; 1000-2000");
        assert!(hit(&c, "a", Some("www.google.com"), None, 80));
        assert!(hit(&c, "a", Some("my-host"), None, 80));
        assert!(!hit(&c, "a", Some("www.google.com"), None, 443));
        assert!(hit(&c, "a", None, Some("10.255.1.2"), 1500));
        assert!(!hit(&c, "a", None, Some("11.0.0.1"), 1500));
        assert!(hit(&c, "a", None, Some("1.1.1.9"), 2000));
        assert!(!hit(&c, "a", None, Some("1.1.1.10"), 2000));
        assert!(hit(&c, "a", None, Some("192.168.3.4"), 80));
        assert!(hit(&c, "a", None, Some("fe80::1"), 80));
        // An unknown host name must not satisfy a rule restricted to hosts.
        assert!(!hit(&c, "a", None, None, 80));
    }

    #[test]
    fn whole_address_space() {
        assert!(hit(&one("", "0.0.0.0/0", ""), "a", None, Some("8.8.8.8"), 1));
        assert!(!hit(&one("", "::/0", ""), "a", None, Some("8.8.8.8"), 1));
        assert!(hit(&one("", "::/0", ""), "a", None, Some("2001::1"), 1));
    }

    #[test]
    fn bad_rules_are_rejected() {
        for (h, p) in
            [("1.2.3.4/33", ""), ("2.0.0.0-1.0.0.0", ""), ("", "x"), ("", "9-1"), ("", "70000")]
        {
            let mut pr = Profile::default();
            pr.rules[0].hosts = h.into();
            pr.rules[0].ports = p.into();
            assert!(Compiled::new(pr).is_err(), "{h} {p}");
        }
    }

    #[test]
    fn first_match_wins_and_disabled_is_skipped() {
        let rules = vec![
            Rule { name: "off".into(), enabled: false, ..Default::default() },
            Rule { name: "a".into(), ports: "80".into(), ..Default::default() },
            Rule { name: "b".into(), action: Action::Block, ..Default::default() },
        ];
        let c = Compiled::new(Profile { rules, ..Default::default() }).unwrap();
        assert_eq!(c.decide(&Query { app: "x", host: None, ip: None, port: 80 }).rule, "a");
        assert_eq!(c.decide(&Query { app: "x", host: None, ip: None, port: 81 }).rule, "b");
    }
}
