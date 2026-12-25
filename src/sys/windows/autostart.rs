//! Start with Windows. A scheduled task is used because it is the only way to start with
//! administrator rights without a UAC prompt at every sign-in.
use crate::process::{is_elevated, system_tool};
use anyhow::{Context, Result, ensure};
use std::path::{Path, PathBuf};

const TASK: &str = "hproxee";
/// Tells the window to start redirecting at once and stay next to the clock.
pub const ARGUMENT: &str = "--autostart";

fn program() -> Result<PathBuf> {
    let exe = std::env::current_exe()?;
    Ok(exe.parent().context("no program directory")?.join("hproxee.exe"))
}

/// Whether only administrators can replace this program. Windows would otherwise give
/// administrator rights to whatever another program puts in its place.
pub fn is_protected() -> bool {
    let (Ok(exe), Ok(dir)) = (std::env::current_exe(), std::env::var("ProgramFiles")) else {
        return false;
    };
    exe.to_string_lossy().to_lowercase().starts_with(&format!("{}\\", dir.to_lowercase()))
}

/// The task may belong to a copy in another folder; that one is not ours to report or remove.
fn our_task() -> Option<String> {
    let xml = system_tool("schtasks.exe", &["/query", "/tn", TASK, "/xml"])?;
    let exe = escape(&program().ok()?.to_string_lossy()).to_lowercase();
    xml.to_lowercase().contains(&exe).then_some(xml)
}

pub fn is_on() -> bool {
    our_task().is_some_and(|xml| !xml.contains("<Enabled>false</Enabled>"))
}

pub fn set(on: bool) -> Result<()> {
    if !on {
        let gone = our_task().is_none()
            || system_tool("schtasks.exe", &["/delete", "/tn", TASK, "/f"]).is_some();
        ensure!(gone, "Windows did not remove the startup task");
        return Ok(());
    }
    ensure!(is_elevated(), "starting with Windows can only be set up by an administrator");
    ensure!(is_protected(), "install hproxee with its installer first");
    let who = system_tool("whoami.exe", &["/user", "/fo", "csv", "/nh"]);
    let who = who.context("cannot find the current user")?;
    let sid = who.trim().trim_end_matches('"').rsplit('"').next().unwrap_or_default();
    ensure!(sid.starts_with("S-1-"), "cannot find the current user");
    let exe = program()?;
    // Not in the temporary folder, where another program could change the file before it is read.
    let file = exe.with_file_name("startup-task.xml");
    let xml = task_xml(&exe, sid);
    let utf16: Vec<u8> =
        "\u{feff}".encode_utf16().chain(xml.encode_utf16()).flat_map(u16::to_le_bytes).collect();
    std::fs::write(&file, utf16)?;
    let path = file.to_string_lossy();
    let made = system_tool("schtasks.exe", &["/create", "/tn", TASK, "/xml", &path, "/f"]);
    let _ = std::fs::remove_file(&file);
    made.context("Windows did not accept the startup task")?;
    Ok(())
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// The defaults would skip the start on battery, end the program after three days and give it
/// a low priority. The user may read the task, so the window can show whether it is on.
fn task_xml(exe: &Path, sid: &str) -> String {
    let exe = escape(&exe.to_string_lossy());
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Starts hproxee when you sign in.</Description>
    <SecurityDescriptor>D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{sid})</SecurityDescriptor>
  </RegistrationInfo>
  <Triggers><LogonTrigger><UserId>{sid}</UserId></LogonTrigger></Triggers>
  <Principals>
    <Principal id="user">
      <UserId>{sid}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="user">
    <Exec><Command>"{exe}"</Command><Arguments>{ARGUMENT}</Arguments></Exec>
  </Actions>
</Task>"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Asks Windows to check the task without creating it.
    #[test]
    fn windows_accepts_the_task() {
        let file = std::env::temp_dir().join(format!("hproxee-task-{}.xml", std::process::id()));
        let check = |xml: &str| {
            std::fs::write(&file, xml).unwrap();
            let script = format!(
                "$ErrorActionPreference='Stop'; $s=New-Object -ComObject Schedule.Service; \
                 $s.Connect(); $x=[IO.File]::ReadAllText('{}'); \
                 [void]$s.GetFolder('\\').RegisterTask('hproxee-check',$x,1,$null,$null,3); 'valid'",
                file.display()
            );
            system_tool(
                r"WindowsPowerShell\v1.0\powershell.exe",
                &["-NoProfile", "-Command", &script],
            )
            .is_some_and(|out| out.contains("valid"))
        };
        let xml = task_xml(Path::new(r"C:\Program Files\R&D\hproxee.exe"), "S-1-5-18");
        assert!(check(&xml));
        assert!(!check(&xml.replace("PT0S", "never")));
        let _ = std::fs::remove_file(&file);
    }
}
