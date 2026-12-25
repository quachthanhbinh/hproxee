//! Start when the user signs in, with a launch agent. It has no administrator rights, so macOS
//! asks for the password before anything is redirected.
use anyhow::{Context, Result, ensure};
use std::path::{Path, PathBuf};

const LABEL: &str = "io.github.huynhhh.hproxee";
/// Tells the window to start redirecting at once and stay in the menu bar.
pub const ARGUMENT: &str = "--autostart";

fn file() -> Result<PathBuf> {
    let home = super::home().context("no home folder")?;
    Ok(home.join("Library/LaunchAgents").join(format!("{LABEL}.plist")))
}

fn program() -> Result<PathBuf> {
    Ok(std::env::current_exe()?.with_file_name("hproxee"))
}

/// Whether this copy will still be here at the next sign-in. A disk image goes away, and macOS
/// runs a freshly downloaded app from a temporary place until it is moved.
pub fn is_installed() -> bool {
    program().is_ok_and(|p| {
        !p.starts_with("/Volumes") && !p.to_string_lossy().contains("/AppTranslocation/")
    })
}

/// The agent may start a copy in another folder; that one is not ours to report or remove.
pub fn is_on() -> bool {
    let (Ok(file), Ok(exe)) = (file(), program()) else { return false };
    std::fs::read_to_string(file).is_ok_and(|x| x.contains(&escape(&exe.to_string_lossy())))
}

pub fn set(on: bool) -> Result<()> {
    if !on {
        if is_on() {
            std::fs::remove_file(file()?).context("cannot remove the launch agent")?;
        }
        return Ok(());
    }
    ensure!(is_installed(), "move hproxee to the Applications folder first");
    let file = file()?;
    std::fs::create_dir_all(file.parent().context("no folder")?)?;
    std::fs::write(file, plist(&program()?)).context("cannot write the launch agent")
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn plist(exe: &Path) -> String {
    let exe = escape(&exe.to_string_lossy());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{LABEL}</string>
  <key>ProgramArguments</key><array><string>{exe}</string><string>{ARGUMENT}</string></array>
  <key>RunAtLoad</key><true/>
  <key>ProcessType</key><string>Interactive</string>
</dict>
</plist>
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_accepts_the_agent() {
        let file = std::env::temp_dir().join(format!("hproxee-{}.plist", std::process::id()));
        std::fs::write(&file, plist(Path::new("/Applications/R&D/hproxee"))).unwrap();
        let out = std::process::Command::new("/usr/bin/plutil")
            .args(["-extract", "ProgramArguments.0", "raw"])
            .arg(&file)
            .output()
            .unwrap();
        let _ = std::fs::remove_file(&file);
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "/Applications/R&D/hproxee");
    }
}
