//! Accept-time deploy decision and the project's deploy hook.
//!
//! `decide` is a pure function so the rules are easy to test:
//! 1. research -> no deploy
//! 2. no commits / empty diff vs main -> no deploy
//! 3. `.lanely/project.toml` `[deploy] paths` / `ignore` filter the changed files
//! 4. the user's choice: `skip` never deploys, `force` always does, `auto` applies 1-3
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::Deserialize;
use std::path::Path;
use lanely_protocol::{DeployChoice, DeployDecision, Mode};

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ProjectFile {
    #[serde(default)]
    pub deploy: DeploySection,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct DeploySection {
    pub windows: Option<String>,
    pub unix: Option<String>,
    pub any: Option<String>,
    /// Deploy only if a changed file matches one of these globs.
    #[serde(default)]
    pub paths: Vec<String>,
    /// Changes to only these files never deploy (e.g. "**/*.md", "docs/**").
    #[serde(default)]
    pub ignore: Vec<String>,
    /// Seconds before the hook is killed.
    pub timeout: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct Filter {
    pub paths: Vec<String>,
    pub ignore: Vec<String>,
}

fn globs(pats: &[String]) -> Option<GlobSet> {
    if pats.is_empty() {
        return None;
    }
    let mut b = GlobSetBuilder::new();
    for p in pats {
        if let Ok(g) = Glob::new(p) {
            b.add(g);
        }
    }
    b.build().ok()
}

pub fn decide(mode: Mode, commits: usize, changed: &[String], filter: &Filter, choice: DeployChoice) -> DeployDecision {
    let files: Vec<String> = changed.iter().map(|f| f.replace('\\', "/")).collect();
    let mk = |deploy: bool, reason: &str| DeployDecision {
        deploy,
        reason: reason.to_string(),
        changed_files: files.iter().take(20).cloned().collect(),
    };
    match choice {
        DeployChoice::Skip => return mk(false, "you chose merge only (skip)"),
        DeployChoice::Force => return mk(true, "you chose to always deploy (force)"),
        DeployChoice::Auto => {}
    }
    if mode == Mode::Research {
        return mk(false, "research task: nothing to deploy");
    }
    if commits == 0 || files.is_empty() {
        return mk(false, "no changes vs main");
    }
    if let Some(set) = globs(&filter.paths) {
        if !files.iter().any(|f| set.is_match(f)) {
            return mk(false, "no changed file matches the project's deploy.paths");
        }
    }
    if let Some(set) = globs(&filter.ignore) {
        if files.iter().all(|f| set.is_match(f)) {
            return mk(false, "only files in the project's deploy.ignore changed");
        }
    }
    mk(true, &format!("{} file(s) changed", files.len()))
}

pub fn read_project_file(project: &Path) -> ProjectFile {
    std::fs::read_to_string(project.join(".lanely").join("project.toml"))
        .ok()
        .and_then(|s| toml::from_str(&s).ok())
        .unwrap_or_default()
}

/// The command written in the project's `.lanely/project.toml`, if any.
pub fn file_command(project: &Path) -> Option<(String, Vec<String>, String)> {
    let pf = read_project_file(project);
    let d = &pf.deploy;
    let cmd = if cfg!(windows) { d.windows.clone() } else { d.unix.clone() }.or(d.any.clone());
    cmd.filter(|c| !c.trim().is_empty()).map(|c| shell(&c))
}

/// What to run for a project: the owner's command from the hub, else the project file's. `None` from the
/// hub means an older hub, which expects the old behaviour: the project file, else a detected script.
pub fn command_for(project: &Path, from_hub: Option<&str>) -> Option<(String, Vec<String>, String)> {
    match from_hub {
        Some(c) if !c.trim().is_empty() => Some(shell(c.trim())),
        Some(_) => file_command(project),
        None => hook(project),
    }
}

/// The deploy hook as (program, args, label). `.lanely/project.toml` wins; otherwise detected from
/// common script names (only for older hubs, which don't send the owner's own choice).
pub fn hook(project: &Path) -> Option<(String, Vec<String>, String)> {
    if let Some(c) = file_command(project) {
        return Some(c);
    }
    for name in ["docker-up.ps1", "deploy.ps1", "redeploy.ps1"] {
        if project.join(name).is_file() {
            let ps = if cfg!(windows) { "powershell" } else { "pwsh" };
            return Some((ps.into(), vec!["-NoProfile".into(), "-ExecutionPolicy".into(), "Bypass".into(), "-File".into(),
                                         project.join(name).display().to_string()], format!("{ps} -File {name}")));
        }
    }
    if project.join("deploy.sh").is_file() {
        return Some(("bash".into(), vec![project.join("deploy.sh").display().to_string()], "bash deploy.sh".into()));
    }
    for name in ["compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml"] {
        if project.join(name).is_file() {
            return Some(("docker".into(), vec!["compose".into(), "up".into(), "-d".into(), "--build".into()],
                         "docker compose up -d --build".into()));
        }
    }
    None
}

fn shell(cmd: &str) -> (String, Vec<String>, String) {
    if cfg!(windows) {
        ("powershell".into(), vec!["-NoProfile".into(), "-ExecutionPolicy".into(), "Bypass".into(), "-Command".into(), cmd.into()], cmd.into())
    } else {
        ("sh".into(), vec!["-c".into(), cmd.into()], cmd.into())
    }
}

pub fn filter(project: &Path) -> Filter {
    let pf = read_project_file(project);
    Filter { paths: pf.deploy.paths, ignore: pf.deploy.ignore }
}

pub async fn run_hook(project: &Path, program: &str, args: &[String]) -> (i32, String) {
    let timeout = read_project_file(project).deploy.timeout.unwrap_or(1800);
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args).current_dir(project).kill_on_drop(true);
    crate::no_window(&mut cmd);
    match tokio::time::timeout(std::time::Duration::from_secs(timeout), cmd.output()).await {
        Ok(Ok(o)) => {
            let mut s = String::from_utf8_lossy(&o.stdout).to_string();
            let e = String::from_utf8_lossy(&o.stderr);
            if !e.trim().is_empty() {
                s.push('\n');
                s.push_str(&e);
            }
            (o.status.code().unwrap_or(-1), tail(&s, 3000))
        }
        Ok(Err(e)) => (-1, format!("could not start {program}: {e}")),
        Err(_) => (-1, format!("deploy hook timed out after {timeout}s")),
    }
}

fn tail(s: &str, n: usize) -> String {
    let c: Vec<char> = s.trim().chars().collect();
    if c.len() <= n { c.iter().collect() } else { c[c.len() - n..].iter().collect() }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn v(x: &[&str]) -> Vec<String> {
        x.iter().map(|s| s.to_string()).collect()
    }
    fn none() -> Filter {
        Filter::default()
    }

    #[test]
    fn research_never_deploys() {
        let d = decide(Mode::Research, 3, &v(&["src/a.rs"]), &none(), DeployChoice::Auto);
        assert!(!d.deploy);
        assert!(d.reason.contains("research"));
    }

    #[test]
    fn empty_branch_does_not_deploy() {
        // task #20's case: nothing changed, but the old code rebuilt OpenBrain's containers
        assert!(!decide(Mode::Develop, 0, &[], &none(), DeployChoice::Auto).deploy);
        assert!(!decide(Mode::Deploy, 1, &[], &none(), DeployChoice::Auto).deploy);
    }

    #[test]
    fn docs_only_skipped_by_ignore() {
        let f = Filter { paths: vec![], ignore: v(&["**/*.md", "docs/**"]) };
        assert!(!decide(Mode::Develop, 1, &v(&["README.md", "docs/x.png"]), &f, DeployChoice::Auto).deploy);
        assert!(decide(Mode::Develop, 1, &v(&["README.md", "src/main.rs"]), &f, DeployChoice::Auto).deploy);
    }

    #[test]
    fn paths_filter() {
        let f = Filter { paths: v(&["src/**", "Dockerfile"]), ignore: vec![] };
        assert!(!decide(Mode::Develop, 2, &v(&["tests/a.py"]), &f, DeployChoice::Auto).deploy);
        assert!(decide(Mode::Develop, 2, &v(&["src\\server.py"]), &f, DeployChoice::Auto).deploy);
    }

    #[test]
    fn user_choice_overrides() {
        assert!(decide(Mode::Research, 0, &[], &none(), DeployChoice::Force).deploy);
        assert!(!decide(Mode::Develop, 5, &v(&["src/a.rs"]), &none(), DeployChoice::Skip).deploy);
    }

    #[test]
    fn normal_change_deploys() {
        assert!(decide(Mode::Develop, 1, &v(&["src/a.rs"]), &none(), DeployChoice::Auto).deploy);
    }
}
