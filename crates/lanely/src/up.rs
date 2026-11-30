//! `lanely up`: first-run setup and everyday start, in one command.
//!
//! The first time it asks where the board should be reachable:
//! - this PC only: nothing is reachable from outside; no sign-in needed.
//! - home network: phones on the same Wi-Fi; devices sign in by scanning a QR code.
//! - online: an https address from the user's own free Tailscale (Funnel) or, with no account, an
//!   instant Cloudflare quick tunnel; devices sign in by QR code.
//! - an own address: you already point a domain at this PC (e.g. a Cloudflare tunnel hostname).
//!
//! When the board is reachable from other devices it also asks who uses it: just you (single
//! account), or several people who make their own accounts with a passkey and pair their own
//! machines (multi). Same binary, same hub; it's one setting.
//!
//! Then it starts the hub and this machine's runner in one process, pairs them, and prints the
//! addresses (and a sign-in QR code when the board is reachable from other devices).
use anyhow::{bail, Context};
use lanely_hub::config::HubConfig;
use lanely_runner::config::RunnerConfig;
use serde::{Deserialize, Serialize};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::io::AsyncBufReadExt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Reach {
    Local,
    Network,
    Online,
}

impl Reach {
    pub fn parse(s: &str) -> Option<Reach> {
        match s.to_lowercase().as_str() {
            "local" | "pc" | "1" => Some(Reach::Local),
            "network" | "lan" | "home" | "2" => Some(Reach::Network),
            "online" | "internet" | "3" => Some(Reach::Online),
            _ => None,
        }
    }
}

/// What `lanely up` remembers between runs (in setup.toml next to the other files).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Setup {
    reach: Reach,
    port: u16,
    projects_root: PathBuf,
    name: String,
    /// single | multi
    #[serde(default = "single")]
    accounts: String,
    /// Online with your own address (a domain you point at this PC); no tunnel is started.
    #[serde(default)]
    public_url: String,
}

fn single() -> String {
    "single".into()
}

pub struct UpArgs {
    pub dir: Option<PathBuf>,
    pub reach: Option<String>,
    pub projects: Option<PathBuf>,
    pub name: Option<String>,
    pub port: Option<u16>,
    pub reconfigure: bool,
    pub yes: bool,
    pub open: bool,
    pub accounts: Option<String>,
    pub public_url: Option<String>,
}

fn ask(question: &str, default: &str) -> String {
    print!("{question} [{default}]: ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    let _ = std::io::stdin().lock().read_line(&mut line);
    let v = line.trim();
    if v.is_empty() { default.to_string() } else { v.to_string() }
}

pub fn guess_projects_root() -> PathBuf {
    let home = dirs_home();
    for d in ["Development", "dev", "code", "projects", "src", "repos"] {
        let p = home.join(d);
        if p.is_dir() {
            return p;
        }
    }
    home.join("Development")
}

fn dirs_home() -> PathBuf {
    std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."))
}

/// This PC's address on the home network (no packets are sent: a UDP "connect" only picks a route).
fn lan_ip() -> Option<String> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:80").ok()?;
    Some(s.local_addr().ok()?.ip().to_string())
}

fn which(cmd: &str) -> Option<PathBuf> {
    let finder = if cfg!(windows) { "where" } else { "which" };
    let out = std::process::Command::new(finder).arg(cmd).output().ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout).lines().next().map(|l| PathBuf::from(l.trim())).filter(|p| !p.as_os_str().is_empty())
}

pub fn print_qr(text: &str) {
    if let Ok(code) = qrcode::QrCode::new(text.as_bytes()) {
        let s = code.render::<qrcode::render::unicode::Dense1x2>()
            .dark_color(qrcode::render::unicode::Dense1x2::Light)
            .light_color(qrcode::render::unicode::Dense1x2::Dark)
            .quiet_zone(true)
            .build();
        println!("{s}");
    }
}

fn open_browser(url: &str) {
    let r = if cfg!(windows) {
        std::process::Command::new("explorer").arg(url).spawn()
    } else if cfg!(target_os = "macos") {
        std::process::Command::new("open").arg(url).spawn()
    } else {
        std::process::Command::new("xdg-open").arg(url).spawn()
    };
    let _ = r;
}

// ------------------------------------------------------------------ tunnels (the user's own accounts)

struct Tunnel {
    url: String,
    via: &'static str,
    _child: Option<tokio::process::Child>,
}

/// Tailscale Funnel: a permanent https address on the user's own (free, personal) Tailscale account.
async fn tailscale_funnel(port: u16) -> anyhow::Result<Tunnel> {
    let ts = which("tailscale").context("tailscale isn't installed")?;
    let out = tokio::process::Command::new(&ts).args(["funnel", "--bg", &port.to_string()]).output().await?;
    if !out.status.success() {
        bail!("tailscale funnel failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    let st = tokio::process::Command::new(&ts).args(["status", "--json"]).output().await?;
    let v: serde_json::Value = serde_json::from_slice(&st.stdout).unwrap_or_default();
    let dns = v["Self"]["DNSName"].as_str().unwrap_or("").trim_end_matches('.').to_string();
    if dns.is_empty() {
        bail!("couldn't read this machine's Tailscale name (is Tailscale signed in?)");
    }
    Ok(Tunnel { url: format!("https://{dns}"), via: "Tailscale Funnel", _child: None })
}

/// A Cloudflare quick tunnel: no account, an instant https address that changes when it restarts.
/// Runs with an empty config file so an existing cloudflared setup on this machine is never touched.
async fn cloudflare_quick(port: u16, dir: &Path) -> anyhow::Result<Tunnel> {
    let cf = which("cloudflared").context("cloudflared isn't installed")?;
    let empty = dir.join("cloudflared-quick.yml");
    std::fs::write(&empty, "")?;
    let mut child = tokio::process::Command::new(&cf)
        .args(["tunnel", "--no-autoupdate", "--config"]).arg(&empty)
        .args(["--url", &format!("http://127.0.0.1:{port}")])
        .stdout(Stdio::null()).stderr(Stdio::piped()).kill_on_drop(true)
        .spawn().context("couldn't start cloudflared")?;
    let mut lines = tokio::io::BufReader::new(child.stderr.take().unwrap()).lines();
    let re = regex_lite_find;
    let url = tokio::time::timeout(std::time::Duration::from_secs(40), async {
        while let Ok(Some(line)) = lines.next_line().await {
            if let Some(u) = re(&line) {
                return Some(u);
            }
        }
        None
    }).await.ok().flatten().context("cloudflared didn't report an address within 40 s")?;
    // keep draining its log so it never blocks on a full pipe
    tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
    Ok(Tunnel { url, via: "Cloudflare quick tunnel", _child: Some(child) })
}

/// Find https://<name>.trycloudflare.com in a log line.
fn regex_lite_find(line: &str) -> Option<String> {
    let i = line.find("https://")?;
    let rest = &line[i..];
    let end = rest.find(|c: char| c.is_whitespace() || c == '|' || c == '"').unwrap_or(rest.len());
    let url = &rest[..end];
    url.ends_with(".trycloudflare.com").then(|| url.to_string())
}

// ------------------------------------------------------------------ setup + start

pub async fn up(a: UpArgs) -> anyhow::Result<()> {
    let dir = a.dir.clone().unwrap_or_else(lanely_runner::config::config_dir);
    std::fs::create_dir_all(&dir)?;
    let setup_path = dir.join("setup.toml");
    let existing: Option<Setup> = std::fs::read_to_string(&setup_path).ok().and_then(|s| toml::from_str(&s).ok());

    let setup = match existing {
        Some(s) if !a.reconfigure && a.reach.is_none() && a.accounts.is_none() && a.public_url.is_none() => s,
        prev => {
            let prev_reach = prev.as_ref().map(|p| p.reach);
            let reach = match a.reach.as_deref().map(Reach::parse) {
                Some(Some(r)) => r,
                Some(None) => bail!("--reach must be local, network or online"),
                None if a.yes => prev_reach.unwrap_or(Reach::Local),
                None => {
                    println!("\nWhere should your Lanely board be reachable?");
                    println!("  1  Only this PC        nothing is reachable from other devices");
                    println!("  2  Your home network   phones and laptops on the same Wi-Fi; they sign in with a QR code");
                    println!("  3  Online              an https address you can use from anywhere; devices sign in with a QR code");
                    loop {
                        if let Some(r) = Reach::parse(&ask("Choose 1, 2 or 3", "1")) { break r; }
                        println!("Type 1, 2 or 3.");
                    }
                }
            };
            let default_root = prev.as_ref().map(|p| p.projects_root.clone()).unwrap_or_else(guess_projects_root);
            let projects_root = a.projects.clone().unwrap_or_else(|| {
                if a.yes { default_root.clone() } else { PathBuf::from(ask("Folder with your projects", &default_root.display().to_string())) }
            });
            let default_name = prev.as_ref().map(|p| p.name.clone()).unwrap_or_else(lanely_runner::config::hostname);
            let name = a.name.clone().unwrap_or_else(|| if a.yes { default_name.clone() } else { ask("Name for this machine", &default_name) });
            let port = a.port.or(prev.as_ref().map(|p| p.port)).unwrap_or(7420);
            // Online: an address of your own (no tunnel started), or an automatic one.
            let prev_url = prev.as_ref().map(|p| p.public_url.clone()).unwrap_or_default();
            let public_url = match (&a.public_url, reach) {
                (Some(u), _) => u.trim_end_matches('/').to_string(),
                (None, Reach::Online) if !a.yes => {
                    println!("\nDo you have your own https address for this PC (for example a Cloudflare tunnel hostname)?");
                    let u = ask("Your address, or Enter for an automatic one", if prev_url.is_empty() { "automatic" } else { &prev_url });
                    if u == "automatic" { String::new() } else { u.trim_end_matches('/').to_string() }
                }
                (None, Reach::Online) => prev_url,
                _ => String::new(),
            };
            if !public_url.is_empty() && !public_url.starts_with("https://") {
                bail!("your own address must start with https:// (got {public_url})");
            }
            // Who uses it: only asked when other devices can reach the board.
            let prev_acc = prev.as_ref().map(|p| p.accounts.clone()).unwrap_or_else(single);
            let accounts = match a.accounts.as_deref() {
                Some("single") | Some("1") => "single".to_string(),
                Some("multi") | Some("2") => "multi".to_string(),
                Some(o) => bail!("--accounts must be single or multi (got {o})"),
                None if reach == Reach::Local => "single".to_string(),
                None if a.yes => prev_acc,
                None => {
                    println!("\nWho will use this board?");
                    println!("  1  Just me             your machines, your tasks");
                    println!("  2  Several people      each makes an account with a passkey and pairs their own machines;");
                    println!("                         nobody sees anyone else's work");
                    loop {
                        match ask("Choose 1 or 2", if prev_acc == "multi" { "2" } else { "1" }).as_str() {
                            "1" => break "single".to_string(),
                            "2" => break "multi".to_string(),
                            _ => println!("Type 1 or 2."),
                        }
                    }
                }
            };
            let s = Setup { reach, port, projects_root, name, accounts, public_url };
            std::fs::write(&setup_path, toml::to_string_pretty(&s)?)?;
            s
        }
    };
    if !setup.projects_root.is_dir() {
        bail!("{} doesn't exist; run `lanely up --reconfigure` and pick your projects folder", setup.projects_root.display());
    }

    // The tunnel first (it only needs the port), so the hub knows its public address from the start.
    let mut tunnel: Option<Tunnel> = None;
    if setup.reach == Reach::Online && !setup.public_url.is_empty() {
        tunnel = Some(Tunnel { url: setup.public_url.clone(), via: "your own address", _child: None });
    } else if setup.reach == Reach::Online {
        println!("Getting an https address...");
        tunnel = match tailscale_funnel(setup.port).await {
            Ok(t) => Some(t),
            Err(e_ts) => match cloudflare_quick(setup.port, &dir).await {
                Ok(t) => Some(t),
                Err(e_cf) => {
                    println!("Couldn't get an online address:\n  Tailscale: {e_ts}\n  Cloudflare: {e_cf}");
                    println!("Install Tailscale (free for personal use, https://tailscale.com/download) or cloudflared, then run `lanely up` again.");
                    println!("Starting on your home network for now.\n");
                    None
                }
            },
        };
    }
    let reach = if setup.reach == Reach::Online && tunnel.is_none() { Reach::Network } else { setup.reach };

    // Hub settings follow from the choice: only reachable from outside together with sign-in.
    // Advanced settings (a home page, GitHub/Google sign-in ...) come from lanely.toml next to setup.toml;
    // the setup answers below always win for address, data folder and accounts.
    let extra = dir.join("lanely.toml");
    let mut hub_cfg = if extra.exists() { HubConfig::load(Some(&extra))? } else { HubConfig::default() };
    hub_cfg.hub.data_dir = dir.join("hub-data");
    hub_cfg.hub.name = "Lanely".into();
    hub_cfg.hub.listen = match reach {
        Reach::Network => format!("0.0.0.0:{}", setup.port),
        _ => format!("127.0.0.1:{}", setup.port),
    };
    hub_cfg.auth.mode = if reach == Reach::Local { "local".into() } else { "devices".into() };
    hub_cfg.hub.accounts = if reach == Reach::Local { "single".into() } else { setup.accounts.clone() };
    if let Some(t) = &tunnel {
        hub_cfg.hub.public_url = t.url.clone();
    } else if reach == Reach::Network {
        // QR codes made on this PC must point phones at the network address, not 127.0.0.1.
        if let Some(ip) = lan_ip() {
            hub_cfg.hub.public_url = format!("http://{ip}:{}", setup.port);
        }
    }
    hub_cfg.hub.default_machine = setup.name.clone();
    let hub = lanely_hub::build(hub_cfg)?;

    // This machine's runner: paired directly with the hub the first time.
    let runner_path = dir.join("runner.toml");
    let token_path = lanely_runner::config::token_path(&dir);
    if !token_path.exists() {
        let code = hub.new_pair_code(lanely_hub::hub::OWNER);
        let paired = hub.pair_again(&code, &setup.name)?;
        lanely_runner::config::write_private(&token_path, paired["token"].as_str().unwrap_or(""))?;
    }
    let mut rc = RunnerConfig::load(Some(&runner_path)).unwrap_or_default();
    rc.hub = format!("http://127.0.0.1:{}", setup.port);
    rc.name = setup.name.clone();
    rc.projects_root = setup.projects_root.clone();
    rc.hook_port = setup.port + 1;
    rc.save(Some(&runner_path))?;

    let local_url = format!("http://127.0.0.1:{}", setup.port);
    let reachable_url = match reach {
        Reach::Online => tunnel.as_ref().map(|t| t.url.clone()),
        Reach::Network => lan_ip().map(|ip| format!("http://{ip}:{}", setup.port)),
        Reach::Local => None,
    };

    let hub_task = tokio::spawn(lanely_hub::serve_hub(hub.clone()));
    let runner_task = tokio::spawn(lanely_runner::run(Some(runner_path.clone())));

    println!("\nLanely is running.\n");
    println!("  On this PC     {local_url}");
    println!("  For AI apps    {local_url}/mcp   (Claude Code, Cursor, VS Code ... on this PC)");
    if let Some(u) = &reachable_url {
        let code = hub.new_claim_code(lanely_hub::hub::OWNER, 600.0);
        let claim = format!("{u}/claim?c={code}");
        let how = match (&tunnel, reach) {
            (Some(t), _) => format!("online via {}", t.via),
            (None, _) => "on your home network".to_string(),
        };
        println!("  Other devices  {u}   ({how})");
        if tunnel.as_ref().map(|t| t.via == "Cloudflare quick tunnel").unwrap_or(false) {
            println!("                 This address changes each time; install Tailscale for a permanent one.");
        }
        if reach == Reach::Network {
            println!("                 Push notifications need https; choose Online for those.");
        }
        if setup.accounts == "multi" {
            println!("  Accounts       several people: anyone who opens {u} can make an account with a passkey");
            println!("                 and pair their own machines. This PC's machine belongs to your account (the owner).");
        }
        println!("\nScan to sign in on your phone as the owner (works once, for 10 minutes):\n");
        print_qr(&claim);
        println!("  or open: {claim}\n");
        println!("Then add a passkey under Machines > Passkeys, so you can sign in anywhere without a QR code.");
        println!("More devices: Machines > Signed-in devices > Add a device, on any signed-in device.");
    } else {
        println!("  Only this PC can open it. Run `lanely up --reconfigure` to use it from your phone.");
    }
    println!("\nThis machine is '{}', with projects in {}. Press Ctrl+C to stop.\n", setup.name, setup.projects_root.display());
    if a.open {
        open_browser(&local_url);
    }

    tokio::select! {
        r = hub_task => { r??; }
        r = runner_task => { r??; }
        _ = tokio::signal::ctrl_c() => { println!("Stopping."); }
    }
    drop(tunnel);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_quick_tunnel_address() {
        let l = "2026-11-28T20:00:00Z INF |  https://brave-lamp-river-sun.trycloudflare.com                          |";
        assert_eq!(regex_lite_find(l).as_deref(), Some("https://brave-lamp-river-sun.trycloudflare.com"));
        assert_eq!(regex_lite_find("INF Requesting new quick Tunnel on trycloudflare.com..."), None);
        assert_eq!(regex_lite_find("see https://developers.cloudflare.com/docs"), None);
    }

    #[test]
    fn reach_words() {
        assert_eq!(Reach::parse("2"), Some(Reach::Network));
        assert_eq!(Reach::parse("Online"), Some(Reach::Online));
        assert_eq!(Reach::parse("x"), None);
    }
}
