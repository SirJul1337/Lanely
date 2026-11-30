//! `lanely.toml` for the hub. Every value has a default, so an empty file (or none) works on
//! localhost. Environment variables `LANELY_*` override the file.
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct HubConfig {
    pub hub: HubSection,
    pub auth: AuthSection,
    pub mail: MailSection,
}

/// Mail to whoever runs the hub (today: when the last place is taken). Empty: nothing is sent.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct MailSection {
    /// The mail server, with its sign-in: `smtps://user:password@smtp.example.com:465`, or
    /// `smtp://user:password@smtp.example.com:587?tls=required`. Keep it out of the file with LANELY_SMTP_URL.
    pub smtp_url: String,
    /// The sender's address (default: the same as `to`).
    pub from: String,
    /// Where the hub's mails go.
    pub to: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct HubSection {
    /// Address to listen on. One port serves the board, /api, /mcp and /runner/ws.
    pub listen: String,
    /// How the outside world reaches the hub (e.g. https://tasks.example.com). Used for allowed
    /// origins and the runner install command.
    pub public_url: String,
    pub data_dir: PathBuf,
    /// Machine used when a task names none and no online machine fits.
    pub default_machine: String,
    /// Shown in the board's title and in the MCP server name.
    pub name: String,
    /// `single`: one person (the owner) and their machines. `multi`: people make their own accounts
    /// (passkeys) and pair their own machines; each account sees only its own work.
    pub accounts: String,
    /// multi only. `open`: anyone who can open the hub can make an account. `invite`: only accounts
    /// made with `lanely hub account create` (sign-in link from `account signin`).
    pub signup: String,
    /// multi with open sign-up only. How many accounts people may make; when they are taken, sign-up
    /// closes, `[mail] to` gets a mail and the sign-in page offers a waiting list. 0: no limit.
    pub max_accounts: u32,
    /// A GitHub repository whose latest release carries the `lanely-<os>-<arch>` files
    /// (https://github.com/owner/repo). Set: the board's download buttons go there. Empty: the hub
    /// hands out the builds it has itself.
    pub releases: String,
    /// A product or welcome page shown at `/` to people who aren't signed in (its Sign in button
    /// goes to `/signin`). Without it, `/` is the board's sign-in screen.
    pub home: Option<PathBuf>,
    /// Who runs this hub and how to reach them, shown on /privacy (e.g. "Jane Doe, jane@example.com").
    pub operator: String,
    /// Whether a request from this machine itself (127.0.0.1, not through a proxy) is the owner
    /// without signing in. Unset: yes on a `single` hub, no on a `multi` hub. Set it to false on any
    /// hosted hub, and whenever a reverse proxy on the same machine forwards to the hub.
    pub trust_local: Option<bool>,
    /// Keep the hub's data in PostgreSQL instead of a file in `data_dir`:
    /// `postgres://user:password@host:5432/database` (or LANELY_DATABASE_URL, which keeps the password
    /// out of the file). For a hosted hub whose container has no disk of its own.
    pub database: String,
}

impl HubSection {
    pub fn trusts_local(&self) -> bool {
        self.trust_local.unwrap_or(self.accounts != "multi")
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct AuthSection {
    /// local | devices | token | cloudflare-access | trusted-header
    /// `devices`: phones and browsers sign in by scanning a one-time QR code; API tokens work too.
    pub mode: String,
    /// cloudflare-access: the team name (<team>.cloudflareaccess.com) and the application AUD tag.
    pub cf_team: String,
    pub cf_aud: String,
    /// trusted-header: header carrying the user, honoured only from these proxy IPs.
    pub user_header: String,
    pub trusted_proxies: Vec<String>,
    /// "Continue with GitHub / Google" (an OAuth app registered by the hub's owner).
    pub github: Option<Provider>,
    pub google: Option<Provider>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct Provider {
    pub client_id: String,
    pub client_secret: String,
    /// Only for tests: other endpoints than the provider's own.
    pub authorize_url: Option<String>,
    pub token_url: Option<String>,
    pub user_url: Option<String>,
}

impl AuthSection {
    /// The sign-in providers that are set up (with a client id and secret).
    pub fn providers(&self) -> Vec<(&'static str, &Provider)> {
        [("github", &self.github), ("google", &self.google)].into_iter()
            .filter_map(|(n, p)| p.as_ref().filter(|p| !p.client_id.is_empty() && !p.client_secret.is_empty()).map(|p| (n, p)))
            .collect()
    }
}

impl Default for HubConfig {
    fn default() -> Self {
        Self { hub: HubSection::default(), auth: AuthSection::default(), mail: MailSection::default() }
    }
}

impl Default for HubSection {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:7420".into(),
            public_url: String::new(),
            data_dir: PathBuf::from("data"),
            default_machine: String::new(),
            name: "Lanely".into(),
            accounts: "single".into(),
            signup: "open".into(),
            max_accounts: 0,
            releases: String::new(),
            home: None,
            operator: String::new(),
            trust_local: None,
            database: String::new(),
        }
    }
}

impl Default for AuthSection {
    fn default() -> Self {
        Self {
            mode: "local".into(),
            cf_team: String::new(),
            cf_aud: String::new(),
            user_header: "X-Forwarded-User".into(),
            trusted_proxies: vec!["127.0.0.1".into(), "::1".into()],
            github: None,
            google: None,
        }
    }
}

impl HubConfig {
    pub fn load(path: Option<&Path>) -> anyhow::Result<Self> {
        let mut cfg: HubConfig = match path {
            Some(p) if p.exists() => toml::from_str(&std::fs::read_to_string(p)?)?,
            Some(p) => anyhow::bail!("config file {} not found", p.display()),
            None if Path::new("lanely.toml").exists() => {
                toml::from_str(&std::fs::read_to_string("lanely.toml")?)?
            }
            None => HubConfig::default(),
        };
        let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        if let Some(v) = env("LANELY_LISTEN") { cfg.hub.listen = v; }
        if let Some(v) = env("LANELY_PUBLIC_URL") { cfg.hub.public_url = v; }
        if let Some(v) = env("LANELY_DATA_DIR") { cfg.hub.data_dir = v.into(); }
        if let Some(v) = env("LANELY_AUTH_MODE") { cfg.auth.mode = v; }
        if let Some(v) = env("LANELY_CF_TEAM") { cfg.auth.cf_team = v; }
        if let Some(v) = env("LANELY_CF_AUD") { cfg.auth.cf_aud = v; }
        if let Some(v) = env("LANELY_ACCOUNTS") { cfg.hub.accounts = v; }
        if let Some(v) = env("LANELY_SIGNUP") { cfg.hub.signup = v; }
        if let Some(v) = env("LANELY_TRUST_LOCAL") { cfg.hub.trust_local = Some(matches!(v.as_str(), "1" | "true" | "yes")); }
        if let Some(v) = env("LANELY_DATABASE_URL") { cfg.hub.database = v; }
        if let Some(v) = env("LANELY_HOME") { cfg.hub.home = Some(v.into()); }
        if let Some(v) = env("LANELY_OPERATOR") { cfg.hub.operator = v; }
        if let Some(v) = env("LANELY_MAX_ACCOUNTS") {
            cfg.hub.max_accounts = v.trim().parse().map_err(|_| anyhow::anyhow!("LANELY_MAX_ACCOUNTS must be a number (got {v})"))?;
        }
        if let Some(v) = env("LANELY_RELEASES") { cfg.hub.releases = v.trim_end_matches('/').to_string(); }
        if let Some(v) = env("LANELY_SMTP_URL") { cfg.mail.smtp_url = v; }
        if let Some(v) = env("LANELY_MAIL_FROM") { cfg.mail.from = v; }
        if let Some(v) = env("LANELY_MAIL_TO") { cfg.mail.to = v; }
        // "172.30.0.2, ::1": the addresses of the proxies in front of the hub (a reverse proxy in another container)
        if let Some(v) = env("LANELY_TRUSTED_PROXIES") {
            cfg.auth.trusted_proxies = v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        }
        for (p, id) in [(&mut cfg.auth.github, "LANELY_GITHUB_ID"), (&mut cfg.auth.google, "LANELY_GOOGLE_ID")] {
            if let Some(v) = env(id) { p.get_or_insert_with(Provider::default).client_id = v; }
        }
        if let Some(v) = env("LANELY_GITHUB_SECRET") { if let Some(p) = cfg.auth.github.as_mut() { p.client_secret = v; } }
        if let Some(v) = env("LANELY_GOOGLE_SECRET") { if let Some(p) = cfg.auth.google.as_mut() { p.client_secret = v; } }
        cfg.hub.public_url = cfg.hub.public_url.trim_end_matches('/').to_string();
        match cfg.auth.mode.as_str() {
            "local" | "devices" | "token" | "cloudflare-access" | "trusted-header" => {}
            m => anyhow::bail!("auth.mode must be local, devices, token, cloudflare-access or trusted-header (got {m})"),
        }
        match (cfg.hub.accounts.as_str(), cfg.hub.signup.as_str()) {
            ("single" | "multi", "open" | "invite") => {}
            _ => anyhow::bail!("hub.accounts must be single or multi, and hub.signup open or invite"),
        }
        // Several accounts need per-person sign-in: devices (passkeys, QR codes, tokens).
        if cfg.hub.accounts == "multi" {
            match cfg.auth.mode.as_str() {
                "local" | "devices" => cfg.auth.mode = "devices".into(),
                m => anyhow::bail!("hub.accounts = multi signs people in itself; auth.mode can't be {m} (use devices)"),
            }
        }
        if cfg.auth.mode == "cloudflare-access" && (cfg.auth.cf_team.is_empty() || cfg.auth.cf_aud.is_empty()) {
            anyhow::bail!("auth.mode = cloudflare-access needs auth.cf_team and auth.cf_aud");
        }
        Ok(cfg)
    }
}
