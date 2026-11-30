//! Machine facts reported to the hub on every connect: OS, CPU, RAM, GPU, installed agents, projects.
use crate::config::RunnerConfig;
use std::process::Command;
use lanely_protocol::{AgentInfo, MachineFacts};

fn run(cmd: &str, args: &[&str]) -> Option<String> {
    let mut c = Command::new(cmd);
    c.args(args);
    crate::no_window_std(&mut c);
    let o = c.output().ok()?;
    if !o.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// On Windows, npm-installed CLIs are .cmd shims: `claude` must be run as `claude.cmd`.
pub fn resolve_program(cmd: &str) -> String {
    if cfg!(windows) && !cmd.contains('.') {
        for ext in ["exe", "cmd", "bat"] {
            if run("where", &[&format!("{cmd}.{ext}")]).is_some() {
                return format!("{cmd}.{ext}");
            }
        }
    }
    cmd.to_string()
}

fn powershell(script: &str) -> Option<String> {
    run("powershell", &["-NoProfile", "-Command", script])
}

/// Kept in the program file as text, so a hub can read a download's runner version without running it.
#[used]
pub static RUNNER_MARK: &str = concat!("LANELY_RUNNER_CODE=", env!("LANELY_RUNNER_CODE"), ";BUILT=", env!("LANELY_RUNNER_BUILT"), ";VERSION=", env!("CARGO_PKG_VERSION"), ";");

/// This program's build: the first 12 hex characters of its sha256.
pub fn own_build() -> String {
    use sha2::Digest;
    static B: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    B.get_or_init(|| std::env::current_exe().ok().and_then(|p| std::fs::read(p).ok())
        .map(|b| hex::encode(&sha2::Sha256::digest(&b)[..6])).unwrap_or_default()).clone()
}

pub fn detect(cfg: &RunnerConfig) -> MachineFacts {
    let os = std::env::consts::OS.to_string();
    let (os_version, cpu, cores, ram_gb, gpu) = if cfg!(windows) {
        let v = powershell("(Get-CimInstance Win32_OperatingSystem).Caption").unwrap_or_default();
        let cpu = powershell("(Get-CimInstance Win32_Processor | Select-Object -First 1).Name").unwrap_or_default();
        let ram = powershell("[math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory/1GB,1)")
            .and_then(|s| s.replace(',', ".").parse().ok()).unwrap_or(0.0);
        let gpu = powershell("(Get-CimInstance Win32_VideoController | Where-Object { $_.Name -notmatch 'Basic|Virtual|Remote' } | Select-Object -First 1).Name");
        (v, cpu, num_cpus(), ram, gpu)
    } else if cfg!(target_os = "macos") {
        let v = run("sw_vers", &["-productVersion"]).map(|v| format!("macOS {v}")).unwrap_or_default();
        let cpu = run("sysctl", &["-n", "machdep.cpu.brand_string"]).unwrap_or_default();
        let ram = run("sysctl", &["-n", "hw.memsize"]).and_then(|s| s.parse::<f64>().ok()).map(|b| (b / 1e9 * 10.0).round() / 10.0).unwrap_or(0.0);
        (v, cpu.clone(), num_cpus(), ram, if cpu.contains("Apple") { Some(cpu) } else { None })
    } else {
        let v = std::fs::read_to_string("/etc/os-release").ok()
            .and_then(|s| s.lines().find(|l| l.starts_with("PRETTY_NAME=")).map(|l| l[12..].trim_matches('"').to_string()))
            .unwrap_or_default();
        let cpu = std::fs::read_to_string("/proc/cpuinfo").ok()
            .and_then(|s| s.lines().find(|l| l.starts_with("model name")).and_then(|l| l.split(':').nth(1)).map(|s| s.trim().to_string()))
            .unwrap_or_default();
        let ram = std::fs::read_to_string("/proc/meminfo").ok()
            .and_then(|s| s.lines().next().and_then(|l| l.split_whitespace().nth(1)).and_then(|k| k.parse::<f64>().ok()))
            .map(|kb| (kb / 1048576.0 * 10.0).round() / 10.0).unwrap_or(0.0);
        let gpu = run("nvidia-smi", &["--query-gpu=name", "--format=csv,noheader"]).map(|s| s.lines().next().unwrap_or("").to_string());
        (v, cpu, num_cpus(), ram, gpu)
    };
    let mut labels = cfg.labels.clone();
    let low = cpu.to_lowercase();
    for (needle, label) in [("intel", "intel"), ("amd", "amd"), ("apple", "apple-silicon")] {
        if low.contains(needle) && !labels.iter().any(|l| l == label) {
            labels.push(label.into());
        }
    }
    if gpu.as_deref().map(|g| g.to_lowercase().contains("nvidia")).unwrap_or(false) && !labels.iter().any(|l| l == "nvidia") {
        labels.push("nvidia".into());
    }
    labels.push(os.clone());
    MachineFacts {
        hostname: crate::config::hostname(),
        os,
        os_version,
        arch: std::env::consts::ARCH.into(),
        cpu,
        cores,
        ram_gb,
        gpu,
        agents: agents(cfg),
        labels,
        projects: projects(cfg),
        max_parallel: cfg.max_parallel,
        runner_version: env!("CARGO_PKG_VERSION").into(),
        build: own_build(),
        runner_code: env!("LANELY_RUNNER_CODE").into(),
        runner_built: env!("LANELY_RUNNER_BUILT").into(),
        target: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        // the trusted keys are filled in by the running runner, which knows them
        signing: true,
        signers: vec![],
        unsigned_apps: vec![],
        box_key: String::new(),
        sealed: false,
    }
}

fn num_cpus() -> usize {
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1)
}

pub fn agents(cfg: &RunnerConfig) -> Vec<AgentInfo> {
    let mut out = vec![];
    for id in crate::adapters::KNOWN {
        let ov = cfg.agents.get(*id).cloned().unwrap_or_default();
        if ov.disabled {
            continue;
        }
        if *id == "fake" {
            if cfg.agents.contains_key("fake") {
                let (models, default_model) = models_for("fake", &ov);
                out.push(AgentInfo { id: "fake".into(), version: "built-in".into(), control: "full".into(), models, default_model });
            }
            continue;
        }
        let cmd = resolve_program(&ov.command.clone().unwrap_or_else(|| id.to_string()));
        if let Some(v) = run(&cmd, &["--version"]) {
            let (models, default_model) = models_for(id, &ov);
            out.push(AgentInfo {
                id: id.to_string(),
                version: v.lines().next().unwrap_or("").to_string(),
                control: if *id == "claude" { "full".into() } else { "reduced".into() },
                models,
                default_model,
            });
        }
    }
    out
}

fn read_json(p: std::path::PathBuf) -> serde_json::Value {
    std::fs::read_to_string(p).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(serde_json::Value::Null)
}

/// Which models an agent offers here, and its default. Built from the agent's own settings, the
/// model it last reported in a session on this machine, and runner.toml additions. CLIs have no
/// "list models" command, so only stable names are built in (Claude's aliases).
pub fn models_for(id: &str, ov: &crate::config::AgentOverride) -> (Vec<String>, Option<String>) {
    let home = dirs::home_dir().unwrap_or_default();
    let (mut models, configured): (Vec<String>, Option<String>) = match id {
        "claude" => {
            let s = read_json(home.join(".claude").join("settings.json"));
            let m = s["model"].as_str().map(String::from).or_else(|| std::env::var("ANTHROPIC_MODEL").ok());
            (vec!["opus".into(), "sonnet".into(), "haiku".into()], m)
        }
        "codex" => {
            let m = std::fs::read_to_string(home.join(".codex").join("config.toml")).ok()
                .and_then(|s| toml::from_str::<toml::Value>(&s).ok())
                .and_then(|v| v.get("model").and_then(|m| m.as_str()).map(String::from));
            (vec![], m)
        }
        "gemini" => {
            let s = read_json(home.join(".gemini").join("settings.json"));
            let m = s["model"]["name"].as_str().or(s["model"].as_str()).map(String::from);
            (vec![], m)
        }
        "fake" => (vec!["fake-1".into(), "fake-2".into()], Some("fake-1".into())),
        _ => (vec![], None),
    };
    let last = last_seen_model(id);
    let default = ov.default_model.clone().or(configured).or(last.clone());
    for m in ov.models.iter().cloned().chain(default.clone()).chain(last) {
        if !models.contains(&m) {
            models.push(m);
        }
    }
    (models, default)
}

/// The runner's data folder (set at start; defaults to the OS config dir).
pub static DATA_DIR: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

fn seen_path() -> std::path::PathBuf {
    DATA_DIR.get().cloned().unwrap_or_else(|| crate::config::config_dir().join("data")).join("models_seen.json")
}

pub fn last_seen_model(agent: &str) -> Option<String> {
    read_json(seen_path())[agent].as_str().map(String::from)
}

/// Remember the model an agent actually reported, so the machine can show it next time.
pub fn remember_model(agent: &str, model: &str) {
    let p = seen_path();
    let mut v = read_json(p.clone());
    if !v.is_object() {
        v = serde_json::json!({});
    }
    if v[agent].as_str() == Some(model) {
        return;
    }
    v[agent] = serde_json::json!(model);
    if let Some(d) = p.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let _ = std::fs::write(p, v.to_string());
}

pub fn projects(cfg: &RunnerConfig) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(&cfg.projects_root).map(|rd| {
        rd.filter_map(|e| e.ok())
            .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| !n.starts_with('.') && !n.starts_with('_'))
            .collect()
    }).unwrap_or_default();
    v.sort_by_key(|s| s.to_lowercase());
    v
}
