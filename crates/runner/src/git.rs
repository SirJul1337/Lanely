//! Local-only git: one branch + worktree per task, merge on accept. Never pushes, never adds remotes.
use anyhow::{bail, Context};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;

const BOT: [&str; 4] = ["-c", "user.name=lanely", "-c", "user.email=lanely@localhost"];
const SAFE: [&str; 6] = ["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "protocol.ext.allow=never"];

const DEFAULT_GITIGNORE: &str = "# added by lanely when this folder became a git repo\nnode_modules/\n.venv/\n__pycache__/\n\
target/\ndist/\nbuild/\n.next/\n*.log\n.env\n.env.*\n!.env.example\n*.pem\n*.key\n.task-scratch/\n";

pub fn git(cwd: &Path, args: &[&str]) -> anyhow::Result<String> {
    let mut c = Command::new("git");
    // The runner runs git with everything the agent was not given (its full environment). A task can write
    // into its repository, so nothing the repository can point git at is run here: no hooks, no file watcher.
    c.args(SAFE);
    if !has_identity(cwd) {
        c.args(BOT);
    }
    c.arg("-C").arg(cwd).args(args);
    crate::no_window_std(&mut c);
    let o = c.output().with_context(|| "git is not installed or not on PATH")?;
    if !o.status.success() {
        bail!("git {}: {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&o.stdout).trim().to_string())
}

fn git_ok(cwd: &Path, args: &[&str]) -> String {
    git(cwd, args).unwrap_or_default()
}

fn has_identity(cwd: &Path) -> bool {
    let mut c = Command::new("git");
    c.arg("-C").arg(cwd).args(["config", "user.email"]);
    crate::no_window_std(&mut c);
    c.output().map(|o| o.status.success() && !o.stdout.is_empty()).unwrap_or(false)
}

pub fn is_repo(p: &Path) -> bool {
    p.join(".git").exists()
}

pub fn main_branch(project: &Path) -> String {
    let cur = git_ok(project, &["symbolic-ref", "--short", "HEAD"]);
    for b in ["main", "master"] {
        if !git_ok(project, &["rev-parse", "--verify", "--quiet", b]).is_empty() {
            return b.into();
        }
    }
    if cur.is_empty() { "main".into() } else { cur }
}

/// Make the folder a git repo with a first commit if it isn't one. Returns a note if it did.
pub fn ensure_repo(project: &Path) -> anyhow::Result<Option<String>> {
    if is_repo(project) {
        if git(project, &["rev-parse", "--verify", "--quiet", "HEAD"]).is_err() {
            git(project, &["add", "-A"])?;
            git(project, &["commit", "--allow-empty", "-m", "Initial snapshot (before lanely)"])?;
        }
        return Ok(None);
    }
    std::fs::create_dir_all(project)?;
    git(project, &["init", "-b", "main"])?;
    if !project.join(".gitignore").exists() {
        std::fs::write(project.join(".gitignore"), DEFAULT_GITIGNORE)?;
    }
    git(project, &["add", "-A"])?;
    git(project, &["commit", "--allow-empty", "-m", "Initial snapshot (before lanely)"])?;
    Ok(Some(format!("{} wasn't a git repo: made it one, with a commit of its current state", project.display())))
}

pub fn slug(s: &str, n: usize) -> String {
    let mut out = String::new();
    for c in s.to_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').chars().take(n).collect::<String>().trim_end_matches('-').to_string()
}

pub struct Prepared {
    pub worktree: PathBuf,
    pub branch: String,
    pub base: String,
    pub notes: Vec<String>,
}

pub fn prepare(project: &Path, worktrees: &Path, id: i64, title: &str) -> anyhow::Result<Prepared> {
    let mut notes = vec![];
    if let Some(n) = ensure_repo(project)? {
        notes.push(n);
    }
    let base = main_branch(project);
    let dirty = git_ok(project, &["status", "--porcelain"]);
    if !dirty.is_empty() {
        notes.push(format!("{} uncommitted change(s) in the main folder; the task starts from the last commit on {base}",
                           dirty.lines().count()));
    }
    // .task-scratch/ is for throwaway helper scripts: keep it out of git (local exclude only)
    let common = PathBuf::from(git(project, &["rev-parse", "--git-common-dir"])?);
    let excl = if common.is_absolute() { common } else { project.join(common) }.join("info").join("exclude");
    let cur = std::fs::read_to_string(&excl).unwrap_or_default();
    if !cur.contains(".task-scratch/") {
        if let Some(d) = excl.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(&excl, format!("{cur}\n.task-scratch/\n"))?;
    }
    let branch = format!("task/{id}-{}", slug(title, 32));
    let name = project.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "project".into());
    let wt = worktrees.join(name).join(format!("task-{id}-{}", slug(title, 24)));
    if !wt.exists() {
        std::fs::create_dir_all(wt.parent().unwrap())?;
        let wts = wt.display().to_string();
        if git_ok(project, &["rev-parse", "--verify", "--quiet", &branch]).is_empty() {
            git(project, &["worktree", "add", "-b", &branch, &wts, &base])?;
        } else {
            git(project, &["worktree", "add", &wts, &branch])?;
        }
    }
    Ok(Prepared { worktree: wt, branch, base, notes })
}

/// The project's `origin` remote, if it has one (credentials in the URL are not returned).
pub fn origin(project: &Path) -> Option<String> {
    let u = git_ok(project, &["remote", "get-url", "origin"]);
    if u.is_empty() {
        return None;
    }
    Some(match (u.find("://"), u.find('@')) {
        (Some(s), Some(a)) if a > s => format!("{}{}", &u[..s + 3], &u[a + 1..]),
        _ => u,
    })
}

/// Push a task branch (and only a task branch) to `origin`.
pub fn push_task_branch(project: &Path, branch: &str) -> anyhow::Result<()> {
    anyhow::ensure!(branch.starts_with("task/"), "only task branches are pushed");
    git(project, &["push", "origin", &format!("refs/heads/{branch}:refs/heads/{branch}")])?;
    Ok(())
}

/// Push the main branch to `origin` (after a merge, when the owner asked for it).
pub fn push_base(project: &Path, base: &str) -> anyhow::Result<()> {
    git(project, &["push", "origin", &format!("refs/heads/{base}:refs/heads/{base}")])?;
    Ok(())
}

/// Remove a task's worktree but keep its branch.
pub fn remove_worktree(project: &Path, worktree: &Path) {
    if worktree.exists() {
        let _ = git(project, &["worktree", "remove", "--force", &worktree.display().to_string()]);
    }
    let _ = git(project, &["worktree", "prune"]);
}

/// A worktree on a task branch that another machine pushed to `origin`.
pub fn prepare_handoff(project: &Path, worktrees: &Path, id: i64, title: &str, branch: &str) -> anyhow::Result<Prepared> {
    anyhow::ensure!(branch.starts_with("task/"), "not a task branch");
    anyhow::ensure!(is_repo(project), "{} isn't a git repository here", project.display());
    anyhow::ensure!(origin(project).is_some(), "{} has no 'origin' remote here, so it can't get the work", project.display());
    git(project, &["fetch", "origin", &format!("+refs/heads/{branch}:refs/remotes/origin/{branch}")])?;
    let base = main_branch(project);
    let name = project.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "project".into());
    let wt = worktrees.join(name).join(format!("task-{id}-{}", slug(title, 24)));
    if !wt.exists() {
        std::fs::create_dir_all(wt.parent().unwrap())?;
        let wts = wt.display().to_string();
        if git_ok(project, &["rev-parse", "--verify", "--quiet", branch]).is_empty() {
            git(project, &["worktree", "add", "-b", branch, &wts, &format!("origin/{branch}")])?;
        } else {
            git(project, &["branch", "-f", branch, &format!("origin/{branch}")])?;
            git(project, &["worktree", "add", &wts, branch])?;
        }
    }
    Ok(Prepared { worktree: wt, branch: branch.to_string(), base, notes: vec![format!("picked up {branch} from origin")] })
}

/// Commit what the agent left uncommitted in its worktree.
pub fn commit_leftovers(worktree: &Path, id: i64) -> anyhow::Result<bool> {
    if !worktree.exists() || git_ok(worktree, &["status", "--porcelain"]).is_empty() {
        return Ok(false);
    }
    git(worktree, &["add", "-A"])?;
    git(worktree, &["commit", "-m", &format!("Task #{id}: remaining changes")])?;
    Ok(true)
}

pub fn commit_count(project: &Path, base: &str, branch: &str) -> usize {
    git_ok(project, &["rev-list", "--count", &format!("{base}..{branch}")]).parse().unwrap_or(0)
}

pub fn changed_files(project: &Path, base: &str, branch: &str) -> Vec<String> {
    git_ok(project, &["diff", "--name-only", &format!("{base}...{branch}")]).lines().map(String::from).collect()
}

pub fn diff_summary(project: &Path, base: &str, branch: &str) -> Value {
    let rng = format!("{base}...{branch}");
    let stat = git_ok(project, &["diff", "--stat", &rng]);
    let commits = git_ok(project, &["log", "--pretty=%h %s", &format!("{base}..{branch}")]);
    let patch = git_ok(project, &["diff", &rng]);
    let truncated = patch.len() > 60_000;
    json!({"branch": branch, "base": base,
           "stat": stat.lines().last().unwrap_or("no changes"),
           "files": changed_files(project, base, branch),
           "commits": commits.lines().collect::<Vec<_>>(),
           "patch": if truncated { format!("{}\n… (diff truncated)", &patch[..patch.char_indices().nth(60_000).map(|(i, _)| i).unwrap_or(patch.len())]) } else { patch }})
}

/// Merge into the main branch in the project's main folder. Errors on conflict (merge aborted).
pub fn merge(project: &Path, branch: &str, base: &str, id: i64, title: &str) -> anyhow::Result<String> {
    let cur = git_ok(project, &["branch", "--show-current"]);
    if cur != base {
        bail!("the main folder is on '{cur}', not '{base}'; switch it back first");
    }
    let dirty = git_ok(project, &["status", "--porcelain", "--untracked-files=no"]);
    if !dirty.is_empty() {
        bail!("the main folder has {} uncommitted change(s) to tracked files; commit or stash them first", dirty.lines().count());
    }
    if let Err(e) = git(project, &["merge", "--no-ff", "-m", &format!("Merge task #{id}: {title}"), branch]) {
        let _ = git(project, &["merge", "--abort"]);
        bail!("merge conflict with {base}: {e}");
    }
    git(project, &["rev-parse", "HEAD"])
}

pub fn cleanup(project: &Path, worktree: &Path, branch: &str, force: bool) {
    if worktree.exists() {
        let _ = git(project, &["worktree", "remove", "--force", &worktree.display().to_string()]);
    }
    let _ = git(project, &["worktree", "prune"]);
    if !git_ok(project, &["rev-parse", "--verify", "--quiet", branch]).is_empty() {
        let _ = git(project, &["branch", if force { "-D" } else { "-d" }, branch]);
    }
}
