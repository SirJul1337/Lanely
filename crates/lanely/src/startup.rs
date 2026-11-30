//! Keep this machine's runner going without a window: it starts when you sign in to the computer and
//! runs in the background (`lanely join ... --startup`, `lanely startup on|off|status`).
//!
//! The program is copied to the Lanely folder first, so the copy in Downloads can be thrown away.
//! - Windows: an entry under "Run" for your user; `conhost --headless` starts it with no window.
//! - macOS: a LaunchAgent, started again by launchd if it stops.
//! - Linux: a systemd user service, started again if it stops.
use lanely_runner::config::RunnerConfig;
use std::path::{Path, PathBuf};
#[allow(unused_imports)]
use std::process::Command;

/// Where the program lives once it starts by itself: next to the runner's settings.
pub fn program_home() -> PathBuf {
    RunnerConfig::dir(None).join(format!("lanely{}", std::env::consts::EXE_SUFFIX))
}

/// What the background runner is started with.
fn runner_args(config: Option<&Path>) -> Vec<String> {
    let mut a = vec!["runner".to_string()];
    if let Some(c) = config {
        let abs = std::fs::canonicalize(c).unwrap_or_else(|_| c.to_path_buf());
        a.extend(["--config".to_string(), plain(&abs)]);
    }
    a
}

/// A path as text, without Windows' `\\?\` prefix (other programs don't all read it).
fn plain(p: &Path) -> String {
    let s = p.to_string_lossy().to_string();
    s.strip_prefix(r"\\?\").map(String::from).unwrap_or(s)
}

/// Put the running program in the Lanely folder (unless that is where it runs from).
fn settle() -> anyhow::Result<PathBuf> {
    let (me, home) = (std::env::current_exe()?, program_home());
    let same = std::fs::canonicalize(&me).ok().zip(std::fs::canonicalize(&home).ok()).map(|(a, b)| a == b).unwrap_or(false);
    if !same {
        if let Some(d) = home.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::copy(&me, &home).map_err(|e| anyhow::anyhow!(
            "couldn't copy the program to {} ({e}). Is Lanely already running from there? Stop it first.", home.display()))?;
    }
    Ok(home)
}

/// Start with the computer, and start now. Returns a line saying what was set up.
pub fn on(config: Option<&Path>) -> anyhow::Result<String> {
    let home = settle()?;
    let args = runner_args(config);
    install(&home, &args)?;
    Ok(format!("Lanely now runs in the background and starts again when you sign in to this computer.\n\
                The program is in {}. Turn this off with: lanely startup off", home.display()))
}

// ---------------------------------------------------------------------- Windows

#[cfg(windows)]
const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";

#[cfg(windows)]
fn install(home: &Path, args: &[String]) -> anyhow::Result<()> {
    use std::os::windows::process::CommandExt;
    // conhost --headless gives a console program its console without showing a window
    let line = format!("conhost.exe --headless \"{}\" {}", plain(home),
                       args.iter().map(|a| if a.contains(' ') { format!("\"{a}\"") } else { a.clone() }).collect::<Vec<_>>().join(" "));
    let ok = Command::new("reg").args(["add", RUN_KEY, "/v", "Lanely", "/t", "REG_SZ", "/d", &line, "/f"]).output()?;
    if !ok.status.success() {
        anyhow::bail!("couldn't add Lanely to the programs that start with Windows: {}", String::from_utf8_lossy(&ok.stderr).trim());
    }
    // start it now, on its own: closing this window doesn't stop it
    Command::new("conhost.exe").arg("--headless").arg(home).args(args)
        .creation_flags(0x0000_0008 | 0x0000_0200) // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
        .stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
        .spawn().map_err(|e| anyhow::anyhow!("it will start at your next sign-in, but couldn't be started now: {e}"))?;
    Ok(())
}

#[cfg(windows)]
pub fn off() -> anyhow::Result<String> {
    let out = Command::new("reg").args(["delete", RUN_KEY, "/v", "Lanely", "/f"]).output()?;
    Ok(if out.status.success() {
        "Lanely no longer starts with Windows. If it is running now, it stops when you sign out (or end lanely.exe in Task Manager).".into()
    } else {
        "Lanely wasn't set to start with Windows.".into()
    })
}

#[cfg(windows)]
pub fn status() -> String {
    match Command::new("reg").args(["query", RUN_KEY, "/v", "Lanely"]).output() {
        Ok(o) if o.status.success() => format!("On: Lanely starts when you sign in to Windows.\n{}",
            String::from_utf8_lossy(&o.stdout).lines().find(|l| l.contains("REG_SZ")).unwrap_or("").trim()),
        _ => "Off: Lanely doesn't start by itself. Turn it on with: lanely startup on".into(),
    }
}

// ---------------------------------------------------------------------- macOS

#[cfg(any(target_os = "macos", test))]
fn plist(home: &Path, args: &[String], path_env: &str, log: &Path) -> String {
    let x = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let argv: String = std::iter::once(plain(home)).chain(args.iter().cloned()).map(|a| format!("    <string>{}</string>\n", x(&a))).collect();
    format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\"><dict>\n\
  <key>Label</key><string>cloud.lanely.runner</string>\n\
  <key>ProgramArguments</key><array>\n{argv}  </array>\n\
  <key>RunAtLoad</key><true/>\n\
  <key>KeepAlive</key><true/>\n\
  <key>EnvironmentVariables</key><dict>\n\
    <key>PATH</key><string>{}</string>\n\
    <key>LANELY_SUPERVISED</key><string>1</string>\n\
  </dict>\n\
  <key>StandardOutPath</key><string>{log}</string>\n\
  <key>StandardErrorPath</key><string>{log}</string>\n\
</dict></plist>\n", x(path_env), log = x(&plain(log)))
}

#[cfg(target_os = "macos")]
fn agent_file() -> PathBuf {
    PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join("Library/LaunchAgents/cloud.lanely.runner.plist")
}

#[cfg(target_os = "macos")]
fn install(home: &Path, args: &[String]) -> anyhow::Result<()> {
    // a program downloaded with a browser is held back by macOS until this mark is gone
    let _ = Command::new("xattr").args(["-d", "com.apple.quarantine"]).arg(home).output();
    let file = agent_file();
    if let Some(d) = file.parent() {
        std::fs::create_dir_all(d)?;
    }
    // the agents (claude, codex ...) are found through the PATH this terminal has
    let path_env = std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin".into());
    std::fs::write(&file, plist(home, args, &path_env, &RunnerConfig::dir(None).join("runner.log")))?;
    let _ = Command::new("launchctl").arg("unload").arg(&file).output();
    let out = Command::new("launchctl").args(["load", "-w"]).arg(&file).output()?;
    if !out.status.success() {
        anyhow::bail!("launchctl couldn't load {}: {}", file.display(), String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn off() -> anyhow::Result<String> {
    let file = agent_file();
    if !file.exists() {
        return Ok("Lanely wasn't set to start by itself.".into());
    }
    let _ = Command::new("launchctl").arg("unload").arg(&file).output();
    std::fs::remove_file(&file)?;
    Ok("Lanely is stopped and no longer starts when you sign in.".into())
}

#[cfg(target_os = "macos")]
pub fn status() -> String {
    if agent_file().exists() {
        format!("On: Lanely starts when you sign in ({}).", agent_file().display())
    } else {
        "Off: Lanely doesn't start by itself. Turn it on with: lanely startup on".into()
    }
}

// ---------------------------------------------------------------------- Linux (and other Unix)

#[cfg(any(all(unix, not(target_os = "macos")), test))]
fn unit(home: &Path, args: &[String], path_env: &str) -> String {
    // systemd reads % as its own; a quoted word may hold spaces
    let q = |s: &str| format!("\"{}\"", s.replace('%', "%%").replace('\\', "\\\\").replace('"', "\\\""));
    let exec = std::iter::once(plain(home)).chain(args.iter().cloned()).map(|a| q(&a)).collect::<Vec<_>>().join(" ");
    format!("[Unit]\nDescription=Lanely runner\nAfter=network-online.target\nWants=network-online.target\n\n\
[Service]\nExecStart={exec}\nRestart=always\nRestartSec=5\nEnvironment=LANELY_SUPERVISED=1\nEnvironment={}\n\n\
[Install]\nWantedBy=default.target\n", q(&format!("PATH={path_env}")))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn unit_file() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".config"));
    base.join("systemd/user/lanely.service")
}

#[cfg(all(unix, not(target_os = "macos")))]
fn install(home: &Path, args: &[String]) -> anyhow::Result<()> {
    let file = unit_file();
    if let Some(d) = file.parent() {
        std::fs::create_dir_all(d)?;
    }
    let path_env = std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into());
    std::fs::write(&file, unit(home, args, &path_env))?;
    let run = |a: &[&str]| Command::new("systemctl").arg("--user").args(a).output();
    let reload = run(&["daemon-reload"]).map_err(|e| anyhow::anyhow!("this system has no systemd for your user ({e}); start Lanely your own way with: {} runner", home.display()))?;
    if !reload.status.success() {
        anyhow::bail!("systemd for your user isn't running here ({}); start Lanely your own way with: {} runner",
                      String::from_utf8_lossy(&reload.stderr).trim(), home.display());
    }
    let out = run(&["enable", "--now", "lanely.service"])?;
    if !out.status.success() {
        anyhow::bail!("systemctl couldn't start lanely.service: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    let _ = run(&["restart", "lanely.service"]);
    // keep it running when nobody is signed in (a server, a machine you only reach over SSH); may need rights
    if let Ok(user) = std::env::var("USER") {
        let _ = Command::new("loginctl").args(["enable-linger", &user]).output();
    }
    Ok(())
}

#[cfg(all(unix, not(target_os = "macos")))]
pub fn off() -> anyhow::Result<String> {
    let file = unit_file();
    if !file.exists() {
        return Ok("Lanely wasn't set to start by itself.".into());
    }
    let _ = Command::new("systemctl").args(["--user", "disable", "--now", "lanely.service"]).output();
    std::fs::remove_file(&file)?;
    let _ = Command::new("systemctl").args(["--user", "daemon-reload"]).output();
    Ok("Lanely is stopped and no longer starts by itself.".into())
}

#[cfg(all(unix, not(target_os = "macos")))]
pub fn status() -> String {
    if !unit_file().exists() {
        return "Off: Lanely doesn't start by itself. Turn it on with: lanely startup on".into();
    }
    let active = Command::new("systemctl").args(["--user", "is-active", "lanely.service"]).output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    format!("On: Lanely starts by itself (now: {}). Its log: journalctl --user -u lanely", if active.is_empty() { "unknown" } else { &active })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_unit() {
        let u = unit(Path::new("/home/a b/.config/lanely/lanely"), &["runner".into()], "/usr/bin:/home/a b/.local/bin");
        assert!(u.contains("ExecStart=\"/home/a b/.config/lanely/lanely\" \"runner\"\n"), "{u}");
        assert!(u.contains("Environment=\"PATH=/usr/bin:/home/a b/.local/bin\"\n"), "{u}");
        assert!(u.contains("Restart=always") && u.contains("WantedBy=default.target"));
        assert!(unit(Path::new("/x/100%/lanely"), &[], "/bin").contains("\"/x/100%%/lanely\""));
    }

    #[test]
    fn mac_plist() {
        let p = plist(Path::new("/Users/a/Library/Application Support/lanely/lanely"), &["runner".into(), "--config".into(), "/tmp/a&b.toml".into()],
                      "/opt/homebrew/bin:/usr/bin", Path::new("/tmp/runner.log"));
        assert!(p.contains("<string>/Users/a/Library/Application Support/lanely/lanely</string>\n    <string>runner</string>"), "{p}");
        assert!(p.contains("<string>/tmp/a&amp;b.toml</string>"));
        assert!(p.contains("<key>PATH</key><string>/opt/homebrew/bin:/usr/bin</string>"));
        assert!(p.contains("<key>KeepAlive</key><true/>"));
    }
}
