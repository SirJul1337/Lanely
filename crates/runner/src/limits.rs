//! Subscription limits of the AI tools on this machine (read where they run), as the tools themselves know them:
//! how much of Claude's 5-hour and weekly allowance is used (Anthropic's usage endpoint, with Claude
//! Code's own sign-in), and Codex's windows (asked from `codex app-server`). Only the percentages
//! and reset times go to the hub; the sign-in never leaves this machine. Reading the limits costs nothing.
//! Turn it off with `report_limits = false` in runner.toml.
use crate::config::RunnerConfig;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

fn now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

/// Every installed tool's limits: {"fetched_at", "agents": [{"agent", "plan", "windows": [{"label", "used", "resets_at"}], "note"}]}
pub async fn collect(cfg: &RunnerConfig) -> Value {
    let installed: Vec<String> = crate::facts::agents(cfg).into_iter().map(|a| a.id).collect();
    let mut agents = vec![];
    if installed.iter().any(|a| a == "claude") {
        agents.push(claude().await);
    }
    if installed.iter().any(|a| a == "codex") {
        agents.push(codex(cfg).await);
    }
    json!({"fetched_at": now(), "agents": agents})
}

fn pct(v: &Value) -> Option<f64> {
    let x = v.as_f64()?;
    Some(if x > 1.0 { x / 100.0 } else { x }.clamp(0.0, 1.0))
}

// ---------------------------------------------------------------- Claude

fn claude_credentials() -> Option<Value> {
    let dir = std::env::var_os("CLAUDE_CONFIG_DIR").map(PathBuf::from)
        .or_else(|| dirs::home_dir().map(|h| h.join(".claude")))?;
    if let Ok(t) = std::fs::read_to_string(dir.join(".credentials.json")) {
        return serde_json::from_str(&t).ok();
    }
    if cfg!(target_os = "macos") {
        // Claude Code keeps its sign-in in the login keychain on macOS
        let out = std::process::Command::new("security").args(["find-generic-password", "-s", "Claude Code-credentials", "-w"]).output().ok()?;
        return serde_json::from_slice(&out.stdout).ok();
    }
    None
}

async fn claude() -> Value {
    let mut out = json!({"agent": "claude", "windows": [], "note": ""});
    let Some(creds) = claude_credentials() else {
        out["note"] = json!("Not signed in to Claude Code on this machine");
        return out;
    };
    let o = &creds["claudeAiOauth"];
    if let Some(p) = o["subscriptionType"].as_str() {
        out["plan"] = json!(p);
    }
    let token = o["accessToken"].as_str().unwrap_or("");
    let expires = o["expiresAt"].as_f64().unwrap_or(0.0) / 1000.0;
    if token.is_empty() {
        out["note"] = json!("Not signed in to Claude Code on this machine");
        return out;
    }
    if expires > 0.0 && expires < now() {
        out["note"] = json!("Claude Code's sign-in needs a refresh: it updates the next time Claude Code runs here");
        return out;
    }
    let r = reqwest::Client::new().get("https://api.anthropic.com/api/oauth/usage")
        .bearer_auth(token).header("anthropic-beta", "oauth-2025-04-20").header("Accept", "application/json")
        .timeout(Duration::from_secs(10)).send().await;
    let v: Value = match r {
        Ok(r) if r.status().is_success() => r.json().await.unwrap_or_default(),
        Ok(r) if r.status().as_u16() == 429 => { out["note"] = json!("Anthropic asked to check less often; trying again later"); return out; }
        Ok(r) => { out["note"] = json!(format!("Anthropic answered {}", r.status())); return out; }
        Err(_) => { out["note"] = json!("Couldn't reach Anthropic"); return out; }
    };
    let mut w = vec![];
    for (key, label) in [("five_hour", "5-hour"), ("seven_day", "Week")] {
        if let Some(used) = pct(&v[key]["utilization"]) {
            w.push(json!({"label": label, "used": used, "resets_at": v[key]["resets_at"]}));
        }
    }
    // model-only allowances (e.g. a weekly window just for one model)
    for e in v["limits"].as_array().cloned().unwrap_or_default() {
        let name = e["scope"]["model"]["display_name"].as_str().or(e["scope"]["model"]["id"].as_str()).unwrap_or("");
        if let (false, Some(used)) = (name.is_empty(), pct(&e["percent"])) {
            let kind = e["kind"].as_str().unwrap_or("").to_lowercase();
            let span = if kind.contains("week") || kind.contains("day") { " week" } else if kind.contains("hour") || kind.contains("session") { " 5-hour" } else { "" };
            w.push(json!({"label": format!("{name}{span}"), "used": used, "resets_at": e["resets_at"]}));
        }
    }
    out["windows"] = json!(w);
    out
}

// ---------------------------------------------------------------- Codex

async fn codex(cfg: &RunnerConfig) -> Value {
    let mut out = json!({"agent": "codex", "windows": [], "note": ""});
    let ov = cfg.agents.get("codex").cloned().unwrap_or_default();
    let program = crate::facts::resolve_program(&ov.command.unwrap_or_else(|| "codex".into()));
    let mut cmd = tokio::process::Command::new(&program);
    cmd.args(["-s", "read-only", "-a", "on-request", "app-server"])
        .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null()).kill_on_drop(true);
    crate::no_window(&mut cmd);
    let Ok(mut child) = cmd.spawn() else {
        out["note"] = json!("Couldn't ask Codex");
        return out;
    };
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let ask = async {
        for m in [json!({"id": 1, "method": "initialize", "params": {"clientInfo": {"name": "lanely-runner", "version": env!("CARGO_PKG_VERSION")}}}),
                  json!({"method": "initialized", "params": {}}),
                  json!({"id": 2, "method": "account/rateLimits/read", "params": {}})] {
            stdin.write_all(format!("{m}\n").as_bytes()).await.ok()?;
        }
        stdin.flush().await.ok()?;
        while let Ok(Some(l)) = lines.next_line().await {
            if let Ok(v) = serde_json::from_str::<Value>(&l) {
                if v["id"] == 2 {
                    return Some(v);
                }
            }
        }
        None
    };
    let answer = tokio::time::timeout(Duration::from_secs(12), ask).await.ok().flatten();
    let _ = child.kill().await;
    let Some(v) = answer else {
        out["note"] = json!("Codex didn't answer");
        return out;
    };
    if let Some(e) = v["error"]["message"].as_str() {
        out["note"] = json!(if e.to_lowercase().contains("auth") { "Not signed in to Codex with ChatGPT on this machine".to_string() } else { e.chars().take(160).collect() });
        return out;
    }
    let r = &v["result"];
    if let Some(p) = r["planType"].as_str().or(r["rateLimits"]["planType"].as_str()) {
        out["plan"] = json!(p);
    }
    let buckets: Vec<(String, Value)> = match r["rateLimitsByLimitId"].as_object() {
        Some(m) if !m.is_empty() => m.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        _ => r["rateLimits"].is_object().then(|| vec![("codex".to_string(), r["rateLimits"].clone())]).unwrap_or_default(),
    };
    let mut w = vec![];
    for (id, b) in buckets {
        let prefix = if id == "codex" { String::new() } else { format!("{} ", b["limitName"].as_str().unwrap_or(&id)) };
        for win in [&b["primary"], &b["secondary"]] {
            let Some(used) = pct(&win["usedPercent"]) else { continue };
            let mins = win["windowDurationMins"].as_i64().unwrap_or(0);
            let span = match mins { 10080 => "Week".to_string(), 300 => "5-hour".to_string(), m if m > 0 && m % 60 == 0 => format!("{}-hour", m / 60), m if m > 0 => format!("{m} min"), _ => "Limit".into() };
            let reset = win["resetsAt"].as_f64().map(|s| json!(s)).unwrap_or(Value::Null);
            w.push(json!({"label": format!("{prefix}{span}"), "used": used, "resets_at": reset}));
        }
    }
    out["windows"] = json!(w);
    out
}
