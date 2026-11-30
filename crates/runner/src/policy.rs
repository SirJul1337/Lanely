//! The runner's guardrails (`policy.toml`). Owned by the machine's user; the hub can never change it.
//! Order: hard deny (never approvable) > ask (needs the user's remote approval) > allow.
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;
use std::path::{Path, PathBuf};
use lanely_protocol::Mode;

pub const DEFAULT_POLICY: &str = r#"# lanely runner policy. Only editable on this machine: tasks can't touch it and the hub can't change it.
# Restart the runner after editing. Order: hard_deny (can never be approved) > ask (waits for your approval) > allow.

[hard_deny]
# Programs that move money, create billable cloud resources, or run other (paid) AI agents.
commands = [
  "stripe", "paypal", "braintree", "adyen", "mollie", "klarna", "paddle", "lemonsqueezy",
  "coinbase", "binance", "kraken", "bitcoin-cli", "electrum", "solana", "spl-token", "geth",
  "aws", "az", "gcloud", "gsutil", "doctl", "flyctl", "vercel", "netlify", "heroku", "railway", "hcloud",
  "linode-cli", "vultr-cli", "oci", "ibmcloud", "wrangler", "cloudflared", "terraform", "tofu", "pulumi",
  "eksctl", "firebase", "supabase", "neonctl", "runpodctl", "vastai", "replicate",
  "claude", "codex", "gemini", "aider", "openai", "goose", "opencode", "cursor-agent", "copilot",
]
# Regexes on the lower-cased command (quotes, carets and backticks are stripped first).
patterns = [
  'git\s+push', 'git\s+remote\s+(add|set-url)', 'gh\s+codespace', 'gh\s+(repo\s+create|release\s+create)',
  'api\.openai\.com', 'api\.anthropic\.com', 'generativelanguage\.googleapis\.com', 'api\.stripe\.com', 'openrouter\.ai',
  '(^|[\s;&|(])start(\s+"[^"]*")?\s+(https?:|www\.)', 'start-process\s+(-filepath\s+)?(https?:|www\.)',
  '(^|[\s;&|(])(chrome|msedge|firefox|brave)(\.exe)?(\s|$)', '(^|[\s;&|(])(xdg-open|open)\s+https?:',
  'schtasks', 'register-scheduledtask', 'crontab', 'new-service',
  'frombase64string', 'invoke-expression', '(^|[\s;&|(])iex\b', '\|\s*iex\b', '-e(nc(odedcommand)?)?\s+[a-z0-9+/=]{24,}',
  'certutil\S*\s+-decode', 'base64\s+(-d|--decode)', 'downloadstring',
  '\.credentials\.json', '[\\/]\.ssh([\\/]|$)', '[\\/]\.aws([\\/]|$)', '[\\/]\.git-credentials', 'cmdkey', 'vaultcmd',
  '\bkeyring\b', 'credentialmanager', 'get-childitem\s+env:', '(^|[\s;&|(])printenv\b',
  '\.claude[\\/]+settings', '[\\/]\.claude\.json', 'lanely[\\/]+(policy|runner)\.toml', 'runner\.token',
]
# Tools no task may use.
tools = ["CronCreate", "CronDelete", "ScheduleWakeup", "RemoteTrigger", "Workflow", "AskUserQuestion"]
# Scripts a command runs (python x.py, node x.js, .\x.ps1, npm run x ...) are read first, and blocked when
# their code matches one of these (lower-cased): payment, paid-AI and billable-cloud APIs and SDKs.
# Also checked against inline code (python -c "...").
script_patterns = [
  # payments
  'api\.stripe\.com', '(import|from)\s+stripe\b', 'require\(\s*.stripe.\s*\)', 'from\s+.stripe.', '@stripe/', 'paypal', 'braintree',
  'squareup', 'api\.adyen', 'mollie', 'coinbase', 'web3\b', 'ethers\.js|from\s+.ethers.',
  # paid AI APIs and SDKs
  'api\.openai\.com', '(import|from)\s+openai\b', 'require\(\s*.openai.\s*\)', 'from\s+.openai.', 'api\.anthropic\.com',
  '(import|from)\s+anthropic\b', '@anthropic-ai/sdk', 'generativelanguage\.googleapis\.com', 'google\.generativeai', 'from\s+google\s+import\s+genai',
  '@google/genai', '@google/generative-ai', 'openrouter\.ai', '(import|from)\s+replicate\b', 'api\.replicate\.com', 'api\.together\.xyz',
  'api\.groq\.com', 'api\.mistral\.ai', 'api\.cohere\.(ai|com)', 'api\.elevenlabs\.io', 'api\.deepseek\.com', 'api\.x\.ai',
  # cloud SDKs that create billable resources
  '(import|from)\s+boto3\b', '@aws-sdk/', '(import|from)\s+google\.cloud\b', '@google-cloud/', 'azure\.mgmt', '@azure/arm-',
]

[ask]
# These wait for your approval from the phone.
patterns = [
  'git\s+(merge|rebase|reset\s+--hard|checkout\s+(main|master)|switch\s+(main|master)|branch\s+-d)', 'git\s+worktree\s+remove',
  'docker\s+(volume\s+rm|image\s+rm|rmi|system\s+prune|volume\s+prune)', 'compose\s+down\s+(-v|--volumes)',
  '(^|\s)(reg(\.exe)?\s+(add|delete)|set-itemproperty\s+.*hk)', 'stop-computer', 'restart-computer', 'shutdown',
  'netsh', 'set-executionpolicy', 'new-localuser', 'icacls', 'chmod\s+-r', 'chown\s+-r',
  'taskkill\s+/im', 'stop-process\s+-name', 'pkill', 'killall',
  'npm\s+(i|install)\s+-g', 'pip\s+install\s+--user', 'winget\s+install', 'choco\s+install', 'apt(-get)?\s+install', 'brew\s+install',
  'rm\s+-rf\s+[/~]', 'remove-item\s+.*-recurse.*[a-z]:\\\\?$',
]

[paths]
# Extra folders tasks may write to without asking (the task's own worktree and the temp folder always are).
allow_write = []
"#;

#[derive(Debug, Clone, Deserialize, Default)]
struct PolicyFile {
    #[serde(default)]
    hard_deny: DenySection,
    #[serde(default)]
    ask: AskSection,
    #[serde(default)]
    paths: PathsSection,
}
#[derive(Debug, Clone, Deserialize, Default)]
struct DenySection {
    #[serde(default)]
    commands: Vec<String>,
    #[serde(default)]
    patterns: Vec<String>,
    #[serde(default)]
    tools: Vec<String>,
    /// None in policy files from before this existed: the built-in list applies.
    script_patterns: Option<Vec<String>>,
}
#[derive(Debug, Clone, Deserialize, Default)]
struct AskSection {
    #[serde(default)]
    patterns: Vec<String>,
}
#[derive(Debug, Clone, Deserialize, Default)]
struct PathsSection {
    #[serde(default)]
    allow_write: Vec<String>,
}

pub struct Policy {
    deny_cmd: Option<Regex>,
    script: Vec<Regex>,
    deny: Vec<Regex>,
    ask: Vec<Regex>,
    deny_tools: Vec<String>,
    allow_write: Vec<PathBuf>,
    protected: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Ask(String),
    Deny(String),
}

pub struct Ctx<'a> {
    pub worktree: &'a Path,
    pub mode: Mode,
}

fn compile(pats: &[String]) -> Vec<Regex> {
    pats.iter().filter_map(|p| match Regex::new(p) {
        Ok(r) => Some(r),
        Err(e) => {
            tracing::warn!("policy: bad pattern {p}: {e}");
            None
        }
    }).collect()
}

/// Lower-case, strip quoting tricks: `s"tr"ipe`, `s^tripe`, s`tripe.
pub fn normalize(cmd: &str) -> String {
    cmd.to_lowercase().chars().filter(|c| !matches!(c, '"' | '\'' | '^' | '`')).collect()
}

fn norm_path(p: &Path) -> String {
    let s = p.display().to_string().replace('\\', "/").to_lowercase();
    s.trim_end_matches('/').to_string()
}

fn inside(p: &Path, dir: &Path) -> bool {
    let (p, d) = (norm_path(p), norm_path(dir));
    !d.is_empty() && (p == d || p.starts_with(&(d + "/")))
}

impl Policy {
    pub fn load(path: &Path, protected: Vec<PathBuf>) -> anyhow::Result<Self> {
        if !path.exists() {
            if let Some(d) = path.parent() {
                std::fs::create_dir_all(d)?;
            }
            std::fs::write(path, DEFAULT_POLICY)?;
        }
        let f: PolicyFile = toml::from_str(&std::fs::read_to_string(path)?)?;
        Ok(Self::from_file(f, protected))
    }

    pub fn default_policy() -> Self {
        Self::from_file(toml::from_str(DEFAULT_POLICY).unwrap(), vec![])
    }

    fn from_file(f: PolicyFile, protected: Vec<PathBuf>) -> Self {
        let names: Vec<String> = f.hard_deny.commands.iter().map(|c| regex::escape(&c.to_lowercase())).collect();
        let deny_cmd = (!names.is_empty()).then(|| {
            Regex::new(&format!(
                r"(?:^|[;&|(\n]|\bnpx\s+|\bsudo\s+|\bcmd\s+/c\s+|&\s*)\s*(?:[\w:.~-]*[\\/])?(?:{})(?:\.exe|\.cmd|\.ps1)?(?:\s|$)",
                names.join("|")
            )).unwrap()
        });
        let script = f.hard_deny.script_patterns.clone().unwrap_or_else(|| {
            let d: PolicyFile = toml::from_str(DEFAULT_POLICY).unwrap();
            d.hard_deny.script_patterns.unwrap_or_default()
        });
        Self {
            deny_cmd,
            script: compile(&script),
            deny: compile(&f.hard_deny.patterns),
            ask: compile(&f.ask.patterns),
            deny_tools: f.hard_deny.tools,
            allow_write: f.paths.allow_write.iter().map(PathBuf::from).collect(),
            protected,
        }
    }

    /// Check a shell command (also used for deploy hooks before they run).
    pub fn check_command(&self, cmd: &str) -> Verdict {
        let n = normalize(cmd);
        if let Some(r) = &self.deny_cmd {
            if let Some(m) = r.find(&n) {
                return Verdict::Deny(format!("runs a blocked program ({})", m.as_str().trim()));
            }
        }
        for r in &self.deny {
            if r.is_match(&n) {
                return Verdict::Deny(format!("matches a blocked pattern ({})", r.as_str()));
            }
        }
        for p in &self.protected {
            if n.contains(&norm_path(p)) {
                return Verdict::Deny("touches the runner's own files".into());
            }
        }
        for r in &self.ask {
            if r.is_match(&n) {
                return Verdict::Ask("risky command, needs your OK".into());
            }
        }
        Verdict::Allow
    }

    /// Code that pays, calls a paid AI or creates billable cloud resources.
    fn check_code(&self, code: &str) -> Option<String> {
        let n = code.to_lowercase();
        self.script.iter().find(|r| r.is_match(&n)).map(|r| r.as_str().to_string())
    }

    /// A shell command as a whole: the command itself, any inline code, and the scripts it runs.
    pub fn check_shell(&self, cmd: &str, cwd: &Path) -> Verdict {
        let v = self.check_command(cmd);
        if matches!(v, Verdict::Deny(_)) {
            return v;
        }
        if let Some(p) = self.check_code(cmd) {
            return Verdict::Deny(format!("its code calls a paid service ({p})"));
        }
        for (what, code) in scripts_run_by(cmd, cwd, 0) {
            if let Some(p) = self.check_code(&code) {
                return Verdict::Deny(format!("{what} calls a paid service ({p})"));
            }
            // a script that runs a blocked program
            if let Verdict::Deny(r) = self.check_command(&code) {
                return Verdict::Deny(format!("{what}: {r}"));
            }
        }
        v
    }

    pub fn decide(&self, tool: &str, input: &Value, ctx: &Ctx) -> Verdict {
        if tool.starts_with("mcp__") {
            return Verdict::Deny("MCP tools are disabled in tasks".into());
        }
        if self.deny_tools.iter().any(|t| t == tool) {
            return Verdict::Deny(format!("{tool} is disabled in tasks"));
        }
        let text = |k: &str| input.get(k).and_then(|v| v.as_str()).unwrap_or("");
        match tool {
            "Bash" | "PowerShell" | "shell" | "exec" => {
                let cwd = input.get("cwd").and_then(|v| v.as_str()).map(PathBuf::from).unwrap_or_else(|| ctx.worktree.to_path_buf());
                self.check_shell(text("command"), &cwd)
            }
            "Write" | "Edit" | "MultiEdit" | "NotebookEdit" => {
                let p = PathBuf::from(if text("file_path").is_empty() { text("notebook_path") } else { text("file_path") });
                let path = if p.is_absolute() { p } else { ctx.worktree.join(p) };
                if self.protected.iter().any(|d| inside(&path, d)) || norm_path(&path).contains("/.claude/settings") {
                    return Verdict::Deny("can't edit the runner's or Claude's own settings".into());
                }
                if ctx.mode == Mode::Research {
                    return if inside(&path, &ctx.worktree.join(".task-scratch")) {
                        Verdict::Allow
                    } else {
                        Verdict::Deny("research mode: don't change project files; use .task-scratch/ and describe the change instead".into())
                    };
                }
                if inside(&path, ctx.worktree) || inside(&path, &std::env::temp_dir()) || self.allow_write.iter().any(|d| inside(&path, d)) {
                    Verdict::Allow
                } else {
                    Verdict::Ask(format!("writes outside the task's worktree: {}", path.display()))
                }
            }
            "Read" | "Grep" | "Glob" | "LS" => {
                let p = format!("{} {}", text("file_path"), text("path"));
                match self.check_command(&p) {
                    Verdict::Deny(r) => Verdict::Deny(r),
                    _ => Verdict::Allow,
                }
            }
            _ => Verdict::Allow,
        }
    }
}

const SCRIPT_EXT: &[&str] = &[".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".tsx", ".jsx", ".ps1", ".sh", ".bash", ".rb", ".php", ".bat", ".cmd", ".pl"];

/// The scripts a command would run, read from disk: files named on the command line, and npm/pnpm/yarn
/// scripts from package.json (followed one level deep). Each is (description, its text).
pub fn scripts_run_by(cmd: &str, cwd: &Path, depth: u8) -> Vec<(String, String)> {
    let mut out = vec![];
    if depth > 2 {
        return out;
    }
    let read = |p: &Path| -> Option<String> {
        let m = std::fs::metadata(p).ok()?;
        if !m.is_file() || m.len() > 2_000_000 {
            return None;
        }
        Some(String::from_utf8_lossy(&std::fs::read(p).ok()?).into_owned())
    };
    let words: Vec<String> = cmd.split(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')' | '<' | '>'))
        .map(|w| w.trim_matches(|c| matches!(c, '"' | '\'' | '`')).to_string()).filter(|w| !w.is_empty()).collect();
    for (i, w) in words.iter().enumerate() {
        let lw = w.to_lowercase();
        if SCRIPT_EXT.iter().any(|e| lw.ends_with(e)) && !lw.starts_with("http") {
            let p = PathBuf::from(w.trim_start_matches(".\\").trim_start_matches("./"));
            let p = if p.is_absolute() { p } else { cwd.join(p) };
            if let Some(code) = read(&p) {
                out.push((format!("{} (run by the command)", p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default()), code));
            }
        }
        // npm run x / npm test / pnpm x / yarn x / bun run x
        if matches!(lw.as_str(), "npm" | "pnpm" | "yarn" | "bun") {
            let next = words.get(i + 1).map(|s| s.to_lowercase()).unwrap_or_default();
            let name = match next.as_str() {
                "run" | "run-script" => words.get(i + 2).cloned(),
                "test" | "start" | "build" | "dev" => Some(next.clone()),
                "" | "install" | "i" | "ci" | "add" | "exec" | "x" => None,
                _ if lw != "npm" => Some(next.clone()),
                _ => None,
            };
            if let Some(name) = name {
                if let Some(pkg) = read(&cwd.join("package.json")).and_then(|t| serde_json::from_str::<Value>(&t).ok()) {
                    if let Some(script) = pkg["scripts"][name.as_str()].as_str() {
                        out.push((format!("npm script \"{name}\""), script.to_string()));
                        out.extend(scripts_run_by(script, cwd, depth + 1));
                    }
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn scripts_are_read_before_they_run() {
        let dir = std::env::temp_dir().join(format!("lanely-policy-{}", rand::random::<u32>()));
        std::fs::create_dir_all(dir.join("tools")).unwrap();
        std::fs::write(dir.join("charge.py"), "import os\nimport stripe\nstripe.Charge.create(amount=100)\n").unwrap();
        std::fs::write(dir.join("tools/ask.js"), "const OpenAI = require('openai');\n").unwrap();
        std::fs::write(dir.join("ok.py"), "print('hello')\n").unwrap();
        std::fs::write(dir.join("deploy.ps1"), "aws s3 sync . s3://bucket\n").unwrap();
        std::fs::write(dir.join("package.json"), r#"{"scripts":{"test":"node tools/ask.js","lint":"eslint ."}}"#).unwrap();
        let p = Policy::default_policy();
        let deny = |c: &str| matches!(p.check_shell(c, &dir), Verdict::Deny(_));
        assert!(deny("python charge.py"), "python script that uses stripe");
        assert!(deny("cd x && python3 -u ./charge.py --live"), "path forms");
        assert!(deny("node tools/ask.js"), "node script using openai");
        assert!(deny("npm test"), "npm script that runs a paid-AI script");
        assert!(deny("npm run test"));
        assert!(deny(".\\deploy.ps1"), "script that runs a blocked program");
        assert!(deny("python -c \"import anthropic; anthropic.Anthropic()\""), "inline code");
        assert!(!deny("python ok.py"));
        assert!(!deny("npm run lint"));
        assert!(!deny("python missing.py"), "a file that doesn't exist isn't blocked");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn ctx(mode: Mode) -> Ctx<'static> {
        Ctx { worktree: Path::new("/work/proj/task-1"), mode }
    }

    #[test]
    fn money_and_agents_are_hard_denied() {
        let p = Policy::default_policy();
        for c in ["stripe charges create", "cd x && aws s3 ls", "npx vercel deploy", "s\"tr\"ipe login", "git push origin main",
                  "codex exec 'hi'", "powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA"] {
            assert!(matches!(p.check_command(c), Verdict::Deny(_)), "{c}");
        }
    }

    #[test]
    fn normal_work_is_allowed() {
        let p = Policy::default_policy();
        for c in ["cargo test", "npm run build", "git commit -m 'castle forge'", "python -m pytest", "ls -la"] {
            assert_eq!(p.check_command(c), Verdict::Allow, "{c}");
        }
    }

    #[test]
    fn risky_asks() {
        let p = Policy::default_policy();
        assert!(matches!(p.check_command("docker volume rm data"), Verdict::Ask(_)));
        assert!(matches!(p.check_command("git merge main"), Verdict::Ask(_)));
    }

    #[test]
    fn path_jail_and_research() {
        let p = Policy::default_policy();
        assert_eq!(p.decide("Write", &json!({"file_path": "/work/proj/task-1/src/a.rs"}), &ctx(Mode::Develop)), Verdict::Allow);
        assert!(matches!(p.decide("Write", &json!({"file_path": "/etc/hosts"}), &ctx(Mode::Develop)), Verdict::Ask(_)));
        assert!(matches!(p.decide("Edit", &json!({"file_path": "src/a.rs"}), &ctx(Mode::Research)), Verdict::Deny(_)));
        assert_eq!(p.decide("Write", &json!({"file_path": ".task-scratch/x.py"}), &ctx(Mode::Research)), Verdict::Allow);
        assert!(matches!(p.decide("mcp__x__pay", &json!({}), &ctx(Mode::Develop)), Verdict::Deny(_)));
    }
}
