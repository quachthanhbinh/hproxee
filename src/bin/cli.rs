//! Command line front end, for scripts and for running without a window.
use anyhow::{Context, Result, bail};
use hproxee::config::{Profile, default_profile_path};
use hproxee::engine::{Engine, Mode};
use std::path::PathBuf;
use std::time::Duration;

#[cfg(windows)]
const HELP: &str = "\
hproxee-cli - rule-based proxy client

  hproxee-cli run [--profile FILE] [--listener-only]
      Redirect programs according to the profile's rules (needs administrator).
      --listener-only: only open the local SOCKS/HTTP proxy (no administrator).
  hproxee-cli check NAME [--profile FILE] [--target HOST:PORT]
      Test one proxy of the profile.
  hproxee-cli init [--profile FILE]
      Write a new profile with the default rules.
  hproxee-cli startup on|off
      Start the window with Windows and redirect at once (needs administrator rights).
  hproxee-cli cleanup
      Remove the firewall rule and unload the driver (used by the uninstaller).";

#[cfg(target_os = "macos")]
const HELP: &str = "\
hproxee-cli - rule-based proxy client

  hproxee-cli run [--profile FILE] [--listener-only]
      Redirect programs according to the profile's rules (asks for your password).
      Run it without sudo.
      --listener-only: only open the local SOCKS/HTTP proxy (no password).
  hproxee-cli check NAME [--profile FILE] [--target HOST:PORT]
      Test one proxy of the profile.
  hproxee-cli init [--profile FILE]
      Write a new profile with the default rules.
  hproxee-cli startup on|off
      Open the window when you sign in and redirect at once.
  sudo hproxee-cli cleanup
      Remove the redirection rules, if hproxee was killed and could not do it.";

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let cmd = args.next().unwrap_or_default();
    #[cfg(target_os = "macos")]
    if cmd == "helper" {
        // Started by hproxee itself, with administrator rights.
        let mut arg = || args.next().context("only for hproxee itself");
        return hproxee::sys::helper::run(&arg()?, &arg()?);
    }
    let (mut path, mut only, mut name) = (default_profile_path(), false, None);
    let mut target = "www.google.com:80".to_string();
    while let Some(a) = args.next() {
        match a.as_str() {
            "--profile" => path = PathBuf::from(args.next().context("--profile needs a file")?),
            "--target" => target = args.next().context("--target needs an address")?,
            "--listener-only" => only = true,
            _ if name.is_none() && !a.starts_with('-') => name = Some(a),
            _ => bail!("unknown argument '{a}'\n\n{HELP}"),
        }
    }
    match cmd.as_str() {
        "run" => run(Profile::load(&path)?, only),
        "check" => {
            let p = Profile::load(&path)?;
            let name = name.context("which proxy?")?;
            let px = p.proxy(&name).with_context(|| format!("no proxy named '{name}'"))?.clone();
            let (ok, report) = Engine::new(p)?.check_proxy(&px, &target);
            println!("{report}");
            std::process::exit(!ok as i32)
        }
        "init" => {
            if path.exists() {
                bail!("{} already exists", path.display());
            }
            Profile::default().save(&path)?;
            println!("{}", path.display());
            Ok(())
        }
        "startup" => match name.as_deref() {
            Some("on") => hproxee::autostart::set(true),
            Some("off") => hproxee::autostart::set(false),
            _ => bail!("use 'startup on' or 'startup off'"),
        },
        "cleanup" => hproxee::engine::cleanup(),
        _ => {
            println!("{HELP}");
            Ok(())
        }
    }
}

fn run(p: Profile, only: bool) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        // Only the helper needs those rights; as another user we would also miss the Keychain.
        if hproxee::process::is_elevated() {
            bail!("run this without sudo; it asks for your password when it needs to");
        }
        hproxee::sys::helper::ASK_IN_TERMINAL.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    let engine = Engine::new(p)?;
    engine.start(if only { Mode::ListenerOnly } else { Mode::Transparent })?;
    println!("Running. Press Ctrl+C to stop.");
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let print = || {
        for l in engine.shared.log_lines() {
            println!("{} {:?} {}", l.time, l.level, l.text);
        }
        engine.shared.clear_log();
    };
    let failure = rt.block_on(async {
        let stop = tokio::signal::ctrl_c();
        tokio::pin!(stop);
        loop {
            tokio::select! {
                _ = &mut stop => return None,
                _ = tokio::time::sleep(Duration::from_millis(200)) => print(),
            }
            if let Some(why) = engine.failure() {
                return Some(why);
            }
        }
    });
    engine.stop();
    print();
    failure.map_or(Ok(()), |why| bail!(why))
}
