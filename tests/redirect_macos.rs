//! Redirects this Mac for real, so it needs administrator rights and is not run by default:
//!   cargo build && sudo -v && cargo test --test redirect_macos -- --ignored --nocapture
#![cfg(target_os = "macos")]
use hproxee::config::*;
use hproxee::engine::{Engine, Mode};
use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

struct Running(Child);
impl Running {
    fn start(profile: &Path) -> Self {
        let mut c = Command::new(env!("CARGO_BIN_EXE_hproxee-cli"))
            .args(["run", "--profile"])
            .arg(profile)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(c.stdout.take().unwrap()).lines();
        assert!(lines.any(|l| l.unwrap().contains("Running.")), "did not start");
        std::thread::spawn(move || lines.for_each(|l| println!("    {}", l.unwrap())));
        Self(c)
    }
    fn end(&mut self, signal: &str) {
        let _ = Command::new("kill").args([signal, &self.0.id().to_string()]).status();
        let _ = self.0.wait();
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        self.end("-INT");
    }
}

fn curl(url: &str) -> String {
    let args = ["-sS", "-m", "10", "-o", "/dev/null", "-w", "%{http_code} %{remote_ip}", url];
    let o = Command::new("/usr/bin/curl").args(args).output().unwrap();
    String::from_utf8_lossy(&[o.stdout, o.stderr].concat()).into_owned()
}

fn assert_loads(url: &str) {
    let r = curl(url);
    assert!(r.starts_with("200 "), "{url}: {r}");
}

fn sudo(args: &[&str]) -> String {
    let o = Command::new("sudo").arg("-n").args(args).output().unwrap();
    String::from_utf8_lossy(&[o.stdout, o.stderr].concat()).into_owned()
}

fn our_rules() -> bool {
    sudo(&["pfctl", "-a", "com.apple/hproxee", "-s", "rules"]).contains("group")
}

fn save(p: &Profile) -> PathBuf {
    let f = std::env::temp_dir().join(format!("hproxee-redirect-{}.json", std::process::id()));
    p.save(&f).unwrap();
    f
}

#[test]
#[ignore = "redirects this Mac; needs sudo"]
fn programs_are_redirected_and_released() {
    // The proxy is this very process, so connections made here count as those of a local proxy
    // program. Everything that should be redirected is done by curl.
    let port = free_port();
    let mut up = Profile { default_action: Action::Direct, ..Default::default() };
    up.settings.local_port = port;
    up.settings.verbose = true;
    let up = Engine::new(up).unwrap();
    up.start(Mode::ListenerOnly).unwrap();
    let seen = |t: &str| up.shared.connections().iter().any(|c| c.target == t);

    let rule = |name: &str, applications: &str, ports: &str, action| Rule {
        name: name.into(),
        applications: applications.into(),
        ports: ports.into(),
        action,
        ..Default::default()
    };
    let mut p = Profile::default();
    p.settings.verbose = true;
    p.proxies.push(ProxyServer {
        name: "up".into(),
        protocol: Protocol::Socks5,
        host: "127.0.0.1".into(),
        port,
        ..Default::default()
    });
    p.rules.push(rule("blocked", "curl", "81", Action::Block));
    p.rules.push(rule("curl", "curl", "", Action::Proxy("up".into())));

    // Names are learned from DNS answers; the proxy gets the address.
    let mut run = Running::start(&save(&p));
    assert!(our_rules());
    assert_loads("http://example.com/");
    let first = &up.shared.connections()[0].target;
    assert!(first.ends_with(":80") && first.parse::<SocketAddr>().is_ok(), "{first}");

    // Another program goes out directly, through the relay.
    let count = up.shared.connections().len();
    let nc = Command::new("/usr/bin/nc").args(["-z", "-w", "5", "example.com", "80"]).status();
    assert!(nc.unwrap().success());
    assert_eq!(up.shared.connections().len(), count);

    let t = Instant::now();
    assert!(!curl("http://example.com:81/").starts_with("200"));
    assert!(t.elapsed() < Duration::from_secs(5) && !seen("example.com:81"));

    // QUIC is refused at once, so browsers use TCP.
    let u = UdpSocket::bind("0.0.0.0:0").unwrap();
    u.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    u.connect("1.1.1.1:443").unwrap();
    let _ = u.send(b"x");
    let e = u.recv(&mut [0; 9]).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::ConnectionRefused);

    // Killed without a chance to clean up: the helper gives the network back.
    run.end("-KILL");
    let t = Instant::now();
    while our_rules() {
        assert!(t.elapsed() < Duration::from_secs(10), "rules were left behind");
        std::thread::sleep(Duration::from_millis(200));
    }
    let count = up.shared.connections().len();
    assert_loads("http://example.com/");
    assert_eq!(up.shared.connections().len(), count);

    // Placeholder addresses: the proxy gets the name. It cannot resolve that here, because its
    // own queries are answered with placeholders as well; a real proxy is on another computer.
    p.settings.dns_via_proxy = true;
    p.settings.refuse_ipv6 = false;
    let mut run = Running::start(&save(&p));
    let r = curl("http://example.com/");
    assert!(r.contains(" 198.1") && seen("example.com:80"), "{r}");

    // A made-up IPv6 network behind a made-up router, so this works without IPv6 internet. The
    // proxy cannot reach it, but must have been asked to.
    let nic = Command::new("sh")
        .args(["-c", "route -n get 1.1.1.1 | awk '/interface:/{print $2}'"])
        .output()
        .unwrap();
    let nic = String::from_utf8(nic.stdout).unwrap();
    let nic = nic.trim();
    let route = |what: &str| {
        let net = ["-inet6", "-net", "2001:db8::", "-prefixlen", "32", "fd68:7072::2"];
        sudo(&[&["route", "-n", what], &net[..]].concat())
    };
    sudo(&["ifconfig", nic, "inet6", "fd68:7072::1", "prefixlen", "64", "alias"]);
    // Until duplicate address detection is over, the address is not used.
    let t = Instant::now();
    while sudo(&["ifconfig", nic]).contains("tentative") {
        assert!(t.elapsed() < Duration::from_secs(10), "the address is not ready");
        std::thread::sleep(Duration::from_millis(200));
    }
    route("add");
    let r = curl("http://[2001:db8::1]/");
    route("delete");
    sudo(&["ifconfig", nic, "inet6", "fd68:7072::1", "-alias"]);
    assert!(seen("[2001:db8::1]:80"), "{r}");

    // Connections to this Mac itself are left alone, whatever address they use.
    let web = TcpListener::bind("0.0.0.0:0").unwrap();
    let web_port = web.local_addr().unwrap().port();
    let probe = UdpSocket::bind("0.0.0.0:0").unwrap();
    probe.connect("1.1.1.1:9").unwrap();
    let count = up.shared.connections().len();
    for ip in [std::net::IpAddr::from([127, 0, 0, 1]), probe.local_addr().unwrap().ip()] {
        let nc = Command::new("/usr/bin/nc")
            .args(["-z", "-w", "3", &format!("{ip}"), &web_port.to_string()])
            .status();
        assert!(nc.unwrap().success(), "{ip}");
        let (_, from) = web.accept().unwrap();
        assert_eq!(from.ip(), ip);
    }
    assert_eq!(up.shared.connections().len(), count);

    // Without its helper hproxee must not pretend that programs still use the proxy.
    sudo(&["pkill", "-TERM", "-f", "hproxee-cli helper"]);
    let t = Instant::now();
    let status = loop {
        if let Some(s) = run.0.try_wait().unwrap() {
            break s;
        }
        assert!(t.elapsed() < Duration::from_secs(5), "still running without its helper");
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(!status.success() && !our_rules());

    // The normal way out.
    let mut run = Running::start(&save(&p));
    run.end("-INT");
    assert!(!our_rules());
    assert_loads("http://example.com/");
    assert!(TcpStream::connect("example.com:80").is_ok());
}
