//! `runner.toml`: where this machine's projects live, its labels, agents and limits.
//! Lives in the OS config dir (`%APPDATA%\lanely`, `~/Library/Application Support/lanely`,
//! `~/.config/lanely`) unless `--config` points elsewhere. The token from pairing sits next to it
//! in `runner.token`.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RunnerConfig {
    /// The hub's URL, e.g. https://tasks.example.com or http://127.0.0.1:7420
    pub hub: String,
    /// This machine's name on the hub (what you say: "on the dell").
    pub name: String,
    /// Folder whose subfolders are the projects.
    pub projects_root: PathBuf,
    /// Where task worktrees go. Default: <projects_root>/.task-worktrees
    pub worktrees_dir: Option<PathBuf>,
    pub labels: Vec<String>,
    pub max_parallel: usize,
    /// Agent used when a task names none (first installed one if empty).
    pub default_agent: String,
    /// Local port for `lanely hook` (127.0.0.1 only).
    pub hook_port: u16,
    /// Per-agent overrides: command to run and extra arguments.
    pub agents: BTreeMap<String, AgentOverride>,
    /// Max $ per turn for agents that report cost and support a cap (Claude).
    pub max_usd_per_turn: Option<f64>,
    /// Max $ per day on this machine, over all tasks (agents that report cost). Resets at 00:00 UTC.
    pub max_usd_per_day: Option<f64>,
    /// Projects whose task branches this machine may push to their `origin` remote, so a task can move
    /// to another machine with its work (["*"] = all). Empty = never push. Agents can never push.
    pub push_projects: Vec<String>,
    /// Tell the hub how much of the AI subscriptions' limits is used (read with the tools' own sign-in on
    /// this machine; only percentages and reset times are sent).
    pub report_limits: bool,
    /// Refuse all work that isn't signed by a trusted device key, even before any key is trusted.
    /// Without it, signatures are demanded from the moment the first key is trusted.
    pub require_signed: bool,
    /// Take the first device key the hub offers while this machine trusts none (trust on first use).
    /// false: the first key must come with pairing or be added on the machine by hand.
    pub trust_first_key: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AgentOverride {
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub disabled: bool,
    /// Extra model names to offer for this agent (added to what the runner finds itself).
    #[serde(default)]
    pub models: Vec<String>,
    /// Model to use when a task names none (otherwise the agent's own default).
    pub default_model: Option<String>,
}

impl Default for RunnerConfig {
    fn default() -> Self {
        let host = hostname();
        Self {
            hub: "http://127.0.0.1:7420".into(),
            name: host,
            projects_root: dirs::home_dir().unwrap_or_default().join("Development"),
            worktrees_dir: None,
            labels: vec![],
            max_parallel: 4,
            default_agent: String::new(),
            hook_port: 7421,
            agents: BTreeMap::new(),
            max_usd_per_turn: Some(5.0),
            max_usd_per_day: Some(25.0),
            push_projects: vec![],
            report_limits: true,
            require_signed: false,
            trust_first_key: true,
        }
    }
}

pub fn hostname() -> String {
    std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "machine".into())
}

pub fn config_dir() -> PathBuf {
    if let Ok(d) = std::env::var("LANELY_RUNNER_DIR") {
        return PathBuf::from(d);
    }
    dirs::config_dir().unwrap_or_else(|| PathBuf::from(".")).join("lanely")
}

impl RunnerConfig {
    pub fn path(custom: Option<&Path>) -> PathBuf {
        custom.map(PathBuf::from).unwrap_or_else(|| config_dir().join("runner.toml"))
    }

    pub fn load(custom: Option<&Path>) -> anyhow::Result<Self> {
        let p = Self::path(custom);
        if !p.exists() {
            anyhow::bail!("{} not found: run `lanely runner pair --hub <url> --code <code>` first", p.display());
        }
        Ok(toml::from_str(&std::fs::read_to_string(&p)?)?)
    }

    pub fn save(&self, custom: Option<&Path>) -> anyhow::Result<PathBuf> {
        let p = Self::path(custom);
        std::fs::create_dir_all(p.parent().unwrap())?;
        std::fs::write(&p, toml::to_string_pretty(self)?)?;
        Ok(p)
    }

    pub fn dir(custom: Option<&Path>) -> PathBuf {
        Self::path(custom).parent().map(PathBuf::from).unwrap_or_else(config_dir)
    }

    pub fn worktrees(&self) -> PathBuf {
        self.worktrees_dir.clone().unwrap_or_else(|| self.projects_root.join(".task-worktrees"))
    }

    pub fn hub_ws(&self) -> String {
        let h = self.hub.trim_end_matches('/');
        let ws = if let Some(r) = h.strip_prefix("https://") { format!("wss://{r}") } else if let Some(r) = h.strip_prefix("http://") { format!("ws://{r}") } else { h.to_string() };
        format!("{ws}/runner/ws")
    }
}

pub fn token_path(dir: &Path) -> PathBuf {
    dir.join("runner.token")
}

pub fn write_private(path: &Path, content: &str) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        // made for the owner only (not made readable first and closed afterwards)
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
        f.write_all(content.as_bytes())?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    std::fs::write(path, content)?;
    Ok(())
}
