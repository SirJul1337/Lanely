//! lanely runner: dials out to the hub, owns this machine's repos, worktrees, agents, guardrails,
//! merges and deploy hooks. The hub sends intents (start, message, approve, accept, cancel), and with
//! them the text of a task and the command to run on accept. A machine that hasn't turned signing on
//! trusts its hub with those; with signing on, it only acts on what one of the owner's own devices signed.
pub mod adapters;
pub mod config;
pub mod deploy;
pub mod facts;
pub mod git;
pub mod limits;
pub mod policy;
pub mod trust;

use adapters::{Gate, Sink, TurnRequest};
use config::RunnerConfig;
use futures_util::{SinkExt, StreamExt};
use policy::{Ctx, Policy, Verdict};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use lanely_protocol::*;
use tokio::sync::{mpsc, oneshot, Semaphore};
use tokio_tungstenite::tungstenite::Message as WsMsg;

pub fn no_window(cmd: &mut tokio::process::Command) {
    #[cfg(windows)]
    {
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let _ = cmd;
}

pub fn no_window_std(cmd: &mut std::process::Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let _ = cmd;
}

/// What the runner remembers about a task (survives runner restarts).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct TaskState {
    spec: TaskSpec,
    project_dir: PathBuf,
    worktree: Option<PathBuf>,
    branch: String,
    base: String,
    session_id: Option<String>,
    agent: String,
    turns: u32,
    /// Deploy mode: what the owner signed for "finish by itself" when they started the task. The hub's
    /// automatic accept must ask for exactly this.
    #[serde(default)]
    auto_plan: Option<AcceptPlan>,
    /// The signed request this task was started with here (its nonce). A reply, accept, reject or move
    /// must name it, so one signed for another task with the same number can't be used on this one.
    #[serde(default)]
    root: String,
    /// The last turn finished by itself with nothing left to ask (not stopped, not failed).
    #[serde(default)]
    clean: bool,
}

struct Active {
    handle: tokio::task::JoinHandle<()>,
    inbox: Vec<String>,
}

pub struct Runner {
    cfg: RunnerConfig,
    data_dir: PathBuf,
    policy: Policy,
    out: mpsc::UnboundedSender<Msg>,
    tasks: Mutex<HashMap<i64, TaskState>>,
    active: Mutex<HashMap<i64, Active>>,
    /// Steps waiting for the owner's yes or no: id -> (task, what was asked as the owner is shown it, answer).
    approvals: Mutex<HashMap<String, (i64, String, oneshot::Sender<(bool, String)>)>>,
    sem: Arc<Semaphore>,
    hook_secret: String,
    self_exe: PathBuf,
    /// Today's spend on this machine: (UTC day number, dollars). Kept in data/spend.json.
    spend: Mutex<(u64, f64)>,
    /// When the subscription limits were last read (they're asked at most once a minute).
    limits_at: Mutex<f64>,
    /// How to start this runner again after an update (a `join` restarts as `runner`).
    restart_args: Vec<String>,
    /// The device keys this machine trusts, and the signed requests it has already carried out.
    trust: Mutex<trust::Trust>,
    /// Signed "finish by itself" plans of tasks that are about to start (see TaskState.auto_plan).
    auto_plans: Mutex<HashMap<i64, AcceptPlan>>,
    /// The signed start request (its nonce) of tasks that are about to start (see TaskState.root).
    roots: Mutex<HashMap<i64, String>>,
}

fn tail(s: &str, n: usize) -> String {
    let c: Vec<char> = s.chars().collect();
    if c.len() <= n { s.to_string() } else { c[c.len() - n..].iter().collect() }
}

impl Runner {
    fn emit(&self, task_id: i64, event: AgentEvent) {
        let _ = self.out.send(Msg::TaskEvent { task_id, event });
    }

    fn today() -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() / 86400).unwrap_or(0)
    }

    /// Dollars spent today on this machine (all tasks).
    fn spent_today(&self) -> f64 {
        let mut s = self.spend.lock().unwrap();
        if s.0 != Self::today() {
            *s = (Self::today(), 0.0);
        }
        s.1
    }

    fn add_spend(&self, usd: f64) {
        let mut s = self.spend.lock().unwrap();
        if s.0 != Self::today() {
            *s = (Self::today(), 0.0);
        }
        s.1 += usd.max(0.0);
        let _ = std::fs::write(self.data_dir.join("spend.json"), serde_json::json!({"day": s.0, "usd": s.1}).to_string());
    }

    fn status(&self, task_id: i64, status: &str, stage: &str, needs: Option<&str>) {
        let _ = self.out.send(Msg::TaskStatus { task_id, status: status.into(), stage: stage.into(), needs: needs.map(String::from),
                                               last_message: None, session_id: None, branch: None, changes: None });
    }

    fn save(&self, st: &TaskState) {
        let dir = self.data_dir.join("tasks");
        let _ = std::fs::create_dir_all(&dir);
        let _ = config::write_private(&dir.join(format!("{}.json", st.spec.id)), &serde_json::to_string_pretty(st).unwrap());
        self.tasks.lock().unwrap().insert(st.spec.id, st.clone());
    }

    fn forget(&self, id: i64) {
        let _ = std::fs::remove_file(self.data_dir.join("tasks").join(format!("{id}.json")));
        let _ = std::fs::remove_file(self.data_dir.join("tasks").join(format!("{id}.hooks.json")));
        self.tasks.lock().unwrap().remove(&id);
    }

    fn load_tasks(&self) {
        let Ok(rd) = std::fs::read_dir(self.data_dir.join("tasks")) else { return };
        for e in rd.flatten() {
            if let Some(st) = std::fs::read_to_string(e.path()).ok().and_then(|s| serde_json::from_str::<TaskState>(&s).ok()) {
                self.tasks.lock().unwrap().insert(st.spec.id, st);
            }
        }
    }

    fn installed_agents(&self) -> Vec<String> {
        facts::agents(&self.cfg).into_iter().map(|a| a.id).collect()
    }

    fn pick_agent(&self, want: &str) -> Result<String, String> {
        let have = self.installed_agents();
        let want = if !want.is_empty() { want.to_string() } else if !self.cfg.default_agent.is_empty() { self.cfg.default_agent.clone() }
                   else { have.first().cloned().unwrap_or_default() };
        if want.is_empty() {
            return Err("no AI agent is installed on this machine (claude, codex, gemini)".into());
        }
        if !have.contains(&want) {
            return Err(format!("{want} isn't installed on {} (has: {})", self.cfg.name, if have.is_empty() { "none".into() } else { have.join(", ") }));
        }
        Ok(want)
    }

    fn program(&self, agent: &str) -> (String, Vec<String>) {
        let ov = self.cfg.agents.get(agent).cloned().unwrap_or_default();
        (facts::resolve_program(&ov.command.unwrap_or_else(|| agent.to_string())), ov.args)
    }

    // ====================================================================== gate (policy + approval)

    /// Every tool call goes through here: the runner's policy first (a hard deny can never be
    /// approved), then, if the policy says ask, the user's answer from the hub.
    pub async fn gate(self: &Arc<Self>, task_id: i64, tool: String, input: Value) -> (bool, String) {
        let st = self.tasks.lock().unwrap().get(&task_id).cloned();
        let Some(st) = st else { return (false, "unknown task".into()) };
        let wt = st.worktree.clone().unwrap_or(st.project_dir.clone());
        let detail = input.get("command").or(input.get("file_path")).and_then(|v| v.as_str()).map(String::from)
            .unwrap_or_else(|| input.to_string());
        let summary = format!("{tool}: {detail}");
        match self.policy.decide(&tool, &input, &Ctx { worktree: &wt, mode: st.spec.mode }) {
            Verdict::Allow => (true, String::new()),
            Verdict::Deny(reason) => {
                self.emit(task_id, AgentEvent::Blocked { summary: tail(&summary, 200), reason: reason.clone() });
                (false, format!("Blocked by the runner's guardrails: {reason}. This cannot be approved remotely; tell the user what is needed so they can do it themselves."))
            }
            Verdict::Ask(reason) => {
                let id = format!("{}-{}", task_id, hex::encode(rand::random::<[u8; 3]>()));
                let (tx, rx) = oneshot::channel();
                // What the phone shows: the command itself for shell tools, "Write <file>" otherwise, plus the
                // reason only when it says something the command doesn't (e.g. a write outside the worktree).
                let shell = matches!(tool.as_str(), "Bash" | "PowerShell" | "shell" | "exec");
                let what = if shell { detail.clone() } else { format!("{tool} {detail}") };
                let what = if reason.starts_with("risky command") { tail(&what, 300) } else { format!("{} ({reason})", tail(&what, 300)) };
                self.approvals.lock().unwrap().insert(id.clone(), (task_id, what.clone(), tx));
                let _ = self.out.send(Msg::ApprovalRequest { approval_id: id.clone(), task_id, tool: tool.clone(), summary: what, input });
                let (allow, note) = match tokio::time::timeout(Duration::from_secs(86400), rx).await {
                    Ok(Ok(v)) => v,
                    _ => (false, "no answer within 24 hours".into()),
                };
                self.approvals.lock().unwrap().remove(&id);
                self.emit(task_id, AgentEvent::ApprovalResolved { approval_id: id, allow, note: note.clone(), by: "user".into() });
                self.status(task_id, "running", "in_progress", Some(""));
                (allow, if allow { note } else { format!("The user denied this.{}", if note.is_empty() { String::new() } else { format!(" They said: {note}") }) })
            }
        }
    }

    // ====================================================================== tasks

    fn assign(self: &Arc<Self>, spec: TaskSpec) {
        let mut spec = spec;
        // the session to resume is handed to the agent's own program: only a plain id, never something that reads as an option
        spec.session_id = spec.session_id.filter(|s| !s.is_empty() && s.len() <= 128 && !s.starts_with('-')
            && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':')));
        let id = spec.id;
        if self.active.lock().unwrap().contains_key(&id) {
            return; // already running (the hub re-sent it)
        }
        let known = self.tasks.lock().unwrap().get(&id).cloned();
        let auto_plan = self.auto_plans.lock().unwrap().remove(&id);
        let root = self.roots.lock().unwrap().remove(&id);
        let st = match known {
            Some(mut st) => { st.spec = spec; if auto_plan.is_some() { st.auto_plan = auto_plan; } if let Some(r) = root { st.root = r; } st.clean = false; st }
            None => {
                let project_dir = self.cfg.projects_root.join(&spec.project);
                TaskState { project_dir, worktree: None, branch: String::new(), base: String::new(),
                            session_id: spec.session_id.clone(), agent: String::new(), turns: 0, spec, auto_plan, root: root.unwrap_or_default(), clean: false }
            }
        };
        let prompt = st.spec.prompt.clone();
        self.save(&st);
        self.spawn_turns(id, prompt);
    }

    fn spawn_turns(self: &Arc<Self>, id: i64, prompt: String) {
        if let Some(t) = self.tasks.lock().unwrap().get_mut(&id) {
            t.clean = false; // working again: not finished until this turn ends well
        }
        let me = self.clone();
        let mut active = self.active.lock().unwrap();
        let handle = tokio::spawn(async move { me.run_task(id, prompt).await });
        active.insert(id, Active { handle, inbox: vec![] });
    }

    async fn run_task(self: Arc<Self>, id: i64, mut prompt: String) {
        self.status(id, "queued", "in_progress", Some(""));
        let _permit = self.sem.clone().acquire_owned().await.unwrap();
        self.status(id, "running", "in_progress", Some(""));
        let Some(mut st) = self.tasks.lock().unwrap().get(&id).cloned() else { return };
        if let Err(e) = self.prepare(&mut st) {
            self.status(id, "failed", "needs_you", Some(&format!("Couldn't set up the task on {}: {e}", self.cfg.name)));
            self.emit(id, AgentEvent::Error { message: e });
            self.active.lock().unwrap().remove(&id);
            return;
        }
        // Model: what the task asked for, else runner.toml's default for this agent, else the agent's own.
        let ov = self.cfg.agents.get(&st.agent).cloned().unwrap_or_default();
        let model = st.spec.model.clone().filter(|m| !m.is_empty()).or(ov.default_model.clone());
        let (fallback_model, agent) = (model.clone().or_else(|| facts::models_for(&st.agent, &ov).1), st.agent.clone());
        let me = self.clone();
        let sink: Sink = Arc::new(move |ev| {
            // Report the model the agent says it is using (or what we asked for if it doesn't say).
            let ev = match ev {
                AgentEvent::SessionStarted { session_id, agent: a, model: m } => {
                    let m = m.or_else(|| fallback_model.clone());
                    if let Some(m) = &m {
                        facts::remember_model(&agent, m);
                    }
                    AgentEvent::SessionStarted { session_id, agent: a, model: m }
                }
                AgentEvent::Usage { cost_usd } => {
                    if let Some(c) = cost_usd {
                        me.add_spend(c);
                    }
                    AgentEvent::Usage { cost_usd }
                }
                other => other,
            };
            me.emit(id, ev)
        });
        let me = self.clone();
        let gate: Gate = Arc::new(move |tool, input| {
            let me = me.clone();
            Box::pin(async move { me.gate(id, tool, input).await })
        });
        let (program, extra_args) = self.program(&st.agent);
        let mut last = String::new();
        loop {
            // Daily cap: stop before a turn once today's spend reaches it, and never let one turn go past it.
            let left = self.cfg.max_usd_per_day.map(|cap| cap - self.spent_today());
            if let Some(left) = left {
                if left <= 0.05 {
                    let why = format!("Stopped: this machine reached its daily spend cap (${:.0}). It resets at 00:00 UTC; the cap is max_usd_per_day in runner.toml on {}.",
                                      self.cfg.max_usd_per_day.unwrap_or(0.0), self.cfg.name);
                    self.emit(id, AgentEvent::Blocked { summary: "spend cap".into(), reason: why.clone() });
                    let _ = self.out.send(Msg::TaskStatus { task_id: id, status: "failed".into(), stage: "needs_you".into(),
                        needs: Some(why), last_message: Some(last.clone()), session_id: st.session_id.clone(), branch: Some(st.branch.clone()), changes: None });
                    self.active.lock().unwrap().remove(&id);
                    return;
                }
            }
            let turn_cap = match (self.cfg.max_usd_per_turn, left) {
                (Some(t), Some(l)) => Some(t.min(l)),
                (t, l) => t.or(l),
            };
            let req = TurnRequest {
                task_id: id, agent: st.agent.clone(), program: program.clone(), extra_args: extra_args.clone(),
                cwd: st.worktree.clone().unwrap(), prompt: prompt.clone(), first_turn: st.turns == 0, mode: st.spec.mode,
                branch: st.branch.clone(), base: st.base.clone(), resume: st.session_id.clone(), model: model.clone(),
                hook_url: format!("http://127.0.0.1:{}/hook", self.cfg.hook_port), hook_secret: self.hook_secret.clone(),
                hook_settings: self.data_dir.join("tasks").join(format!("{id}.hooks.json")), self_exe: self.self_exe.clone(),
                max_usd: turn_cap,
            };
            let res = adapters::run_turn(req, sink.clone(), gate.clone()).await;
            st.turns += 1;
            if let Some(s) = res.session_id.clone() {
                st.session_id = Some(s);
            }
            self.save(&st);
            if !res.last_message.is_empty() {
                last = res.last_message.clone();
            }
            if !res.ok {
                let err = res.error.unwrap_or_else(|| "the agent failed".into());
                self.emit(id, AgentEvent::Error { message: err.clone() });
                let _ = self.out.send(Msg::TaskStatus { task_id: id, status: "failed".into(), stage: "needs_you".into(),
                    needs: Some(format!("It failed: {}", tail(&err, 300))), last_message: Some(last.clone()),
                    session_id: st.session_id.clone(), branch: Some(st.branch.clone()), changes: None });
                self.active.lock().unwrap().remove(&id);
                return;
            }
            let queued = self.active.lock().unwrap().get_mut(&id).map(|a| std::mem::take(&mut a.inbox)).unwrap_or_default();
            if queued.is_empty() {
                break;
            }
            prompt = queued.join("\n\n");
        }
        self.emit(id, AgentEvent::SessionEnded { status: "completed".into() });
        let changes = tokio::task::block_in_place(|| {
            if let Some(wt) = &st.worktree {
                let _ = git::commit_leftovers(wt, id);
            }
            git::diff_summary(&st.project_dir, &st.base, &st.branch)
        });
        let (msg, asks) = split_needs_answer(&last);
        st.clean = !asks;
        self.save(&st);
        let _ = self.out.send(Msg::TaskStatus {
            task_id: id, status: "idle".into(), stage: if asks { "needs_you" } else { "review" }.into(),
            needs: Some(if asks { "It has a question for you. Reply to it.".into() } else { String::new() }),
            last_message: Some(msg), session_id: st.session_id.clone(), branch: Some(st.branch.clone()), changes: Some(changes),
        });
        self.active.lock().unwrap().remove(&id);
    }

    fn prepare(&self, st: &mut TaskState) -> Result<(), String> {
        if st.agent.is_empty() {
            st.agent = self.pick_agent(&st.spec.agent)?;
        }
        if st.worktree.as_ref().map(|w| w.exists()).unwrap_or(false) {
            self.save(st);
            return Ok(());
        }
        let root = &self.cfg.projects_root;
        if !st.project_dir.starts_with(root) || st.spec.project.contains("..") || st.spec.project.trim().is_empty() {
            return Err(format!("projects must be inside {}", root.display()));
        }
        if !st.project_dir.exists() {
            if !st.spec.create_project {
                return Err(format!("{} doesn't exist on {} (set create_project to make it)", st.spec.project, self.cfg.name));
            }
            std::fs::create_dir_all(&st.project_dir).map_err(|e| e.to_string())?;
        }
        let p = match st.spec.handoff_branch.clone() {
            Some(b) => tokio::task::block_in_place(|| git::prepare_handoff(&st.project_dir, &self.cfg.worktrees(), st.spec.id, &st.spec.title, &b)),
            None => tokio::task::block_in_place(|| git::prepare(&st.project_dir, &self.cfg.worktrees(), st.spec.id, &st.spec.title)),
        }.map_err(|e| e.to_string())?;
        for n in &p.notes {
            self.emit(st.spec.id, AgentEvent::Status { text: n.clone() });
        }
        self.emit(st.spec.id, AgentEvent::Status { text: format!("on {} with {}: branch {} in {}", self.cfg.name, st.agent, p.branch, p.worktree.display()) });
        st.worktree = Some(p.worktree);
        st.branch = p.branch;
        st.base = p.base;
        self.save(st);
        Ok(())
    }

    fn message(self: &Arc<Self>, id: i64, text: String) {
        if let Some(a) = self.active.lock().unwrap().get_mut(&id) {
            a.inbox.push(text);
            return;
        }
        if !self.tasks.lock().unwrap().contains_key(&id) {
            tracing::warn!("message for unknown task {id}");
            return;
        }
        self.spawn_turns(id, text);
    }

    fn cancel(&self, id: i64) {
        if let Some(a) = self.active.lock().unwrap().remove(&id) {
            a.handle.abort();
        }
        if let Some(t) = self.tasks.lock().unwrap().get_mut(&id) {
            t.clean = false;
        }
        let ids: Vec<String> = self.approvals.lock().unwrap().iter().filter(|(_, (t, _, _))| *t == id).map(|(k, _)| k.clone()).collect();
        for k in ids {
            if let Some((_, _, tx)) = self.approvals.lock().unwrap().remove(&k) {
                let _ = tx.send((false, "task stopped".into()));
            }
        }
        self.status(id, "stopped", "needs_you", Some("You stopped it. Send it a message to continue, or accept it as it is."));
    }

    fn accept_failed(&self, id: i64, why: &str) {
        let _ = self.out.send(Msg::AcceptResult { task_id: id, outcome: AcceptOutcome::Failed, push_error: None,
            decision: DeployDecision { deploy: false, reason: why.into(), changed_files: vec![] }, log: why.into(), deploy_exit: None });
    }

    async fn accept(self: &Arc<Self>, id: i64, choice: DeployChoice, plan: Option<AcceptPlan>) {
        let st = self.tasks.lock().unwrap().get(&id).cloned();
        let Some(st) = st else { return self.accept_failed(id, &format!("{} has no record of task #{id}", self.cfg.name)) };
        if self.active.lock().unwrap().contains_key(&id) {
            return self.accept_failed(id, "it is still running");
        }
        // an older hub sends no plan: merge, and run the detected deploy hook
        let hub_command = plan.as_ref().map(|p| p.command.clone());
        let plan = plan.unwrap_or_else(|| AcceptPlan { merge: "main".into(), ..Default::default() });
        let mut push_error = None;
        let (outcome, commits, changed, mut log) = tokio::task::block_in_place(|| {
            let wt = st.worktree.clone().unwrap_or_default();
            if st.branch.is_empty() {
                return (AcceptOutcome::NothingToMerge, 0, vec![], String::new());
            }
            let commits = git::commit_count(&st.project_dir, &st.base, &st.branch);
            // Research changes nothing in the project. If the agent committed anyway (the file tools are closed
            // to it, a shell is not), the commits are left on the branch for the owner to look at, never merged.
            if st.spec.mode == Mode::Research {
                git::cleanup(&st.project_dir, &wt, &st.branch, commits == 0);
                let log = if commits == 0 { "research closed: removed the branch and worktree".to_string() }
                          else { format!("research closed: nothing was merged. The task made {commits} commit(s) it shouldn't have; they are still on {} if you want to look.", st.branch) };
                return (AcceptOutcome::Discarded, 0, vec![], log);
            }
            let _ = git::commit_leftovers(&wt, id);
            let commits = git::commit_count(&st.project_dir, &st.base, &st.branch);
            let changed = git::changed_files(&st.project_dir, &st.base, &st.branch);
            if commits == 0 || changed.is_empty() {
                git::cleanup(&st.project_dir, &wt, &st.branch, true);
                return (AcceptOutcome::NothingToMerge, commits, changed, "no changes vs main: nothing merged".into());
            }
            match plan.merge.as_str() {
                "keep" => {
                    git::remove_worktree(&st.project_dir, &wt);
                    (AcceptOutcome::Kept, commits, changed, format!("kept {} on {}; nothing merged", st.branch, self.cfg.name))
                }
                "push_branch" => {
                    let Some(origin) = git::origin(&st.project_dir) else {
                        return (AcceptOutcome::Failed, commits, changed,
                                format!("{} has no 'origin' remote on {}, so the branch can't be pushed", st.spec.project, self.cfg.name));
                    };
                    match git::push_task_branch(&st.project_dir, &st.branch) {
                        Ok(()) => {
                            git::remove_worktree(&st.project_dir, &wt);
                            (AcceptOutcome::Pushed, commits, changed, format!("pushed {} to {origin}", st.branch))
                        }
                        Err(e) => (AcceptOutcome::Failed, commits, changed, format!("couldn't push {}: {e}", st.branch)),
                    }
                }
                _ => match git::merge(&st.project_dir, &st.branch, &st.base, id, &st.spec.title) {
                    Ok(head) => {
                        git::cleanup(&st.project_dir, &wt, &st.branch, false);
                        let mut log = format!("merged {} into {} ({})", st.branch, st.base, &head[..8.min(head.len())]);
                        if plan.push {
                            let pushed = git::origin(&st.project_dir).ok_or_else(|| anyhow::anyhow!("there's no 'origin' remote"))
                                .and_then(|o| git::push_base(&st.project_dir, &st.base).map(|_| o));
                            match pushed {
                                Ok(o) => log.push_str(&format!("\npushed {} to {o}", st.base)),
                                Err(e) => {
                                    log.push_str(&format!("\ncouldn't push {}: {e}", st.base));
                                    push_error = Some(e.to_string());
                                }
                            }
                        }
                        (AcceptOutcome::Merged, commits, changed, log)
                    }
                    Err(e) => (AcceptOutcome::Conflict, commits, changed, e.to_string()),
                },
            }
        });
        if matches!(outcome, AcceptOutcome::Conflict | AcceptOutcome::Failed) {
            let reason = if outcome == AcceptOutcome::Conflict { "merge failed" } else { "accept failed" };
            let _ = self.out.send(Msg::AcceptResult { task_id: id, outcome, log, push_error: None,
                decision: DeployDecision { deploy: false, reason: reason.into(), changed_files: changed }, deploy_exit: None });
            return;
        }
        let mut decision = if outcome == AcceptOutcome::Merged {
            deploy::decide(st.spec.mode, commits, &changed, &deploy::filter(&st.project_dir), choice)
        } else {
            DeployDecision { deploy: false, reason: "nothing was merged, so no command runs".into(),
                             changed_files: changed.iter().take(20).cloned().collect() }
        };
        let mut exit = None;
        // The command comes from the project's own files when the owner set none on the board. A task that
        // changed those files would be choosing what runs with the machine's full rights, so then nothing runs.
        let from_files = hub_command.as_deref().map(|c| c.trim().is_empty()).unwrap_or(true);
        let own_command = ["deploy.sh", "deploy.ps1", "docker-up.ps1", "redeploy.ps1"];
        let rewrote = changed.iter().map(|f| f.replace('\\', "/").to_lowercase())
            .find(|f| f == ".lanely/project.toml" || (hub_command.is_none() && own_command.contains(&f.as_str())));
        if decision.deploy && from_files {
            if let Some(file) = rewrote {
                decision.deploy = false;
                decision.reason = format!("this task changed {file}, which holds the command, so the command didn't run. Look at the change, then run it yourself");
            }
        }
        if decision.deploy {
            match deploy::command_for(&st.project_dir, hub_command.as_deref()) {
                None => {
                    decision.deploy = false;
                    decision.reason = format!("{}, but no command is set for this project", decision.reason);
                }
                Some((prog, args, label)) => match self.policy.check_shell(&format!("{prog} {}", args.join(" ")), &st.project_dir) {
                    Verdict::Deny(r) => {
                        decision.deploy = false;
                        decision.reason = format!("the command was blocked by the guardrails: {r}");
                    }
                    _ => {
                        self.emit(id, AgentEvent::Status { text: format!("running on {}: {label}", self.cfg.name) });
                        let (code, out) = deploy::run_hook(&st.project_dir, &prog, &args).await;
                        log = format!("{log}\n$ {label}\n{out}");
                        exit = Some(code);
                    }
                },
            }
        }
        self.emit(id, AgentEvent::DeployDecision { decision: decision.clone() });
        let _ = self.out.send(Msg::AcceptResult { task_id: id, outcome, decision, log, deploy_exit: exit, push_error });
        self.forget(id);
    }

    /// Hand a task's work to another machine: push its branch to `origin` (if this machine's owner allows
    /// it for the project), then let go of it here.
    fn handoff(&self, id: i64) {
        let reply = |ok: bool, branch: &str, message: String| {
            let _ = self.out.send(Msg::HandoffResult { task_id: id, ok, branch: branch.into(), message });
        };
        if self.active.lock().unwrap().contains_key(&id) {
            return reply(false, "", format!("It's still running on {}. Stop it first.", self.cfg.name));
        }
        let Some(st) = self.tasks.lock().unwrap().get(&id).cloned() else {
            return reply(false, "", format!("{} doesn't have task #{id}.", self.cfg.name));
        };
        let allowed = self.cfg.push_projects.iter().any(|p| p == "*" || p.eq_ignore_ascii_case(&st.spec.project));
        if !allowed {
            return reply(false, "", format!("{} doesn't push {}. To allow moving its tasks, add \"{}\" to push_projects in runner.toml on {}.",
                                            self.cfg.name, st.spec.project, st.spec.project, self.cfg.name));
        }
        if st.branch.is_empty() {
            return reply(false, "", "It hasn't made a branch yet.".into());
        }
        let r = tokio::task::block_in_place(|| -> anyhow::Result<String> {
            let origin = git::origin(&st.project_dir).ok_or_else(|| anyhow::anyhow!("{} has no 'origin' remote on {}", st.spec.project, self.cfg.name))?;
            if let Some(wt) = &st.worktree {
                git::commit_leftovers(wt, id)?;
            }
            git::push_task_branch(&st.project_dir, &st.branch)?;
            Ok(origin)
        });
        match r {
            Ok(origin) => {
                if let Some(a) = self.active.lock().unwrap().remove(&id) {
                    a.handle.abort();
                }
                tokio::task::block_in_place(|| git::cleanup(&st.project_dir, &st.worktree.clone().unwrap_or_default(), &st.branch, true));
                self.forget(id);
                reply(true, &st.branch, format!("{} pushed {} to {origin}", self.cfg.name, st.branch));
            }
            Err(e) => reply(false, "", format!("Couldn't push {}: {e}", st.branch)),
        }
    }

    /// Read the AI subscriptions' limits and tell the hub (at most once a minute).
    async fn send_limits(&self, asked: bool) {
        if !self.cfg.report_limits {
            return;
        }
        {
            let mut at = self.limits_at.lock().unwrap();
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0);
            if *at > now - if asked { 60.0 } else { 300.0 } {
                return;
            }
            *at = now;
        }
        let limits = limits::collect(&self.cfg).await;
        let _ = self.out.send(Msg::AgentLimits { limits });
    }

    /// Download a newer build, check it, put it in place of this program and start again.
    async fn update(&self, url: String, sha256: String) {
        let reply = |ok: bool, message: String| { let _ = self.out.send(Msg::UpdateResult { ok, message }); };
        if !self.active.lock().unwrap().is_empty() {
            return reply(false, format!("{} is working on a task; update it when it's idle.", self.cfg.name));
        }
        let bytes = match reqwest::Client::new().get(&url).timeout(Duration::from_secs(300)).send().await {
            Ok(r) if r.status().is_success() => match r.bytes().await { Ok(b) => b, Err(e) => return reply(false, format!("download failed: {e}")) },
            Ok(r) => return reply(false, format!("download failed: {}", r.status())),
            Err(e) => return reply(false, format!("download failed: {e}")),
        };
        use sha2::Digest;
        let got = hex::encode(sha2::Sha256::digest(&bytes));
        if sha256.trim().is_empty() {
            return reply(false, "the hub sent an update without a checksum; nothing was changed".into());
        }
        if got != sha256.trim().to_lowercase() {
            return reply(false, "the download didn't match the hub's checksum; nothing was changed".into());
        }
        let exe = match std::env::current_exe() { Ok(p) => p, Err(e) => return reply(false, e.to_string()) };
        let new = exe.with_extension("new");
        let old = exe.with_extension("old");
        let r = (|| -> std::io::Result<()> {
            std::fs::write(&new, &bytes)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755))?;
            }
            let _ = std::fs::remove_file(&old);
            // a running program can be renamed (Windows too), not overwritten
            std::fs::rename(&exe, &old)?;
            if let Err(e) = std::fs::rename(&new, &exe) {
                let _ = std::fs::rename(&old, &exe);
                return Err(e);
            }
            Ok(())
        })();
        if let Err(e) = r {
            let _ = std::fs::remove_file(&new);
            return reply(false, format!("couldn't replace {}: {e}", exe.display()));
        }
        reply(true, format!("{} updated; restarting", self.cfg.name));
        tokio::time::sleep(Duration::from_millis(800)).await;
        // A supervisor (lanely up's start script, systemd ...) starts us again; otherwise start ourselves.
        if std::env::var_os("LANELY_SUPERVISED").is_none() {
            let mut c = std::process::Command::new(&exe);
            c.args(&self.restart_args);
            crate::no_window_std(&mut c);
            if let Err(e) = c.spawn() {
                tracing::error!("updated, but couldn't start again: {e}; start lanely again by hand");
            }
        }
        std::process::exit(0);
    }

    fn reject(&self, id: i64) {
        if let Some(a) = self.active.lock().unwrap().remove(&id) {
            a.handle.abort();
        }
        let st = self.tasks.lock().unwrap().get(&id).cloned();
        if let Some(st) = st {
            if !st.branch.is_empty() {
                tokio::task::block_in_place(|| git::cleanup(&st.project_dir, &st.worktree.clone().unwrap_or_default(), &st.branch, true));
            }
        }
        self.forget(id);
    }

    async fn deploy_project(&self, project: String, task_id: Option<i64>, command: Option<String>) {
        let dir = self.cfg.projects_root.join(&project);
        let (code, out) = match deploy::command_for(&dir, command.as_deref()) {
            None => (-1, format!("no command is set for {project} on {}", self.cfg.name)),
            Some((prog, args, label)) => match self.policy.check_command(&format!("{prog} {}", args.join(" "))) {
                Verdict::Deny(r) => (-1, format!("blocked by the guardrails: {r}")),
                _ => {
                    let (c, o) = deploy::run_hook(&dir, &prog, &args).await;
                    (c, format!("$ {label}\n{o}"))
                }
            },
        };
        let _ = self.out.send(Msg::DeployResult { task_id, project, exit_code: code, output: out });
    }

    fn trust_state(&self) -> Msg {
        let t = self.trust.lock().unwrap();
        Msg::TrustState { signers: t.ids(), unsigned_apps: t.apps.clone(), sealed: t.keys().ready() }
    }

    /// May this frame be carried out? Once this machine trusts a device key, only if one of those keys
    /// signed a request that says the same thing (or it can only make the machine do less).
    fn checked(&self, msg: Msg) -> Result<Msg, (Msg, String)> {
        let me = { let t = self.trust.lock().unwrap(); if t.known_as.is_empty() { self.cfg.name.clone() } else { t.known_as.clone() } };
        let (mut msg, auth) = match msg {
            Msg::Authorized { msg, auth } => (*msg, Some(auth)),
            m => (m, None),
        };
        if matches!(msg, Msg::SignerAdd { .. } | Msg::SignerRemove { .. } | Msg::Grant { .. } | Msg::ContentKey { .. } | Msg::MachineName { .. }) {
            // `require_signed` means: nothing from the hub is taken on trust, a first key included
            let r = self.trust.lock().unwrap().change(&msg, auth.as_ref(), &me, self.cfg.trust_first_key && !self.cfg.require_signed);
            return match r {
                Ok(what) => {
                    if !what.is_empty() {
                        tracing::warn!("{} {what}", self.cfg.name);
                        let _ = self.out.send(self.trust_state());
                    }
                    Ok(Msg::LimitsRefresh) // nothing more to do
                }
                Err(why) => Err((msg, why)),
            };
        }
        let mut trust = self.trust.lock().unwrap();
        if !trust.enforcing(self.cfg.require_signed) {
            return Ok(msg);
        }
        if sign::harmless(&msg) {
            // Saying no needs no signature, but then it carries no words: the note with a "no" goes to the
            // agent as what the owner said, so an unsigned one is dropped.
            let proven = auth.as_ref().filter(|a| a.signed()).and_then(|a| trust.verified(a).ok())
                .map(|i| sign::covers(&i, &msg, &me).is_ok()).unwrap_or(false);
            if let Msg::ApprovalResolve { note, .. } = &mut msg {
                if !proven { note.clear(); }
            }
            return Ok(msg);
        }
        // Deploy mode: the hub's automatic accept, for exactly what the owner signed with the task, once.
        if let Msg::TaskAccept { task_id, deploy: DeployChoice::Auto, plan: Some(plan) } = &msg {
            if auth.as_ref().map(|a| !a.signed()).unwrap_or(true) {
                let st = {
                    let mut tasks = self.tasks.lock().unwrap();
                    match tasks.get_mut(task_id) {
                        // only right after the task finished by itself: not after a stop, a failure or a question
                        Some(t) if t.clean && t.auto_plan.as_ref() == Some(plan) => { t.auto_plan = None; Some(t.clone()) }
                        _ => None,
                    }
                };
                if let Some(st) = st {
                    self.save(&st);
                    return Ok(msg);
                }
            }
        }
        let Some(auth) = auth else { return Err((msg, "it isn't signed by one of your devices".into())) };
        if !auth.signed() {
            // An app the owner lets work without signatures (their choice; it means trusting the hub about who
            // asked). Never for anything that runs a command of the hub's choosing.
            let risky = match &msg {
                Msg::RunnerUpdate { .. } | Msg::ProjectDeploy { .. } => true,
                Msg::TaskAccept { deploy, plan, .. } => *deploy == DeployChoice::Force || plan.as_ref().map(|p| !p.command.trim().is_empty()).unwrap_or(false),
                _ => false,
            };
            return if !auth.via.is_empty() && trust.apps.contains(&auth.via) && !risky { Ok(msg) }
                   else if risky { Err((msg, "it runs a command, and it isn't signed by one of your devices".into())) }
                   else { Err((msg, "it isn't signed by one of your devices".into())) };
        }
        let i = match trust.verified(&auth) { Ok(i) => i, Err(why) => return Err((msg, why)) };
        if let Err(why) = sign::covers(&i, &msg, &me) {
            return Err((msg, why));
        }
        // A reply, accept, reject or move names its task by number, and the hub hands out the numbers:
        // it must also name the signed request this task was started with here.
        if let Msg::TaskMessage { task_id, .. } | Msg::TaskAccept { task_id, .. } | Msg::TaskReject { task_id } | Msg::TaskHandoff { task_id } = &msg {
            let root = self.tasks.lock().unwrap().get(task_id).map(|t| t.root.clone()).unwrap_or_default();
            if !root.is_empty() && i.s("root") != root {
                return Err((msg, "it was signed for another task than the one with this number here".into()));
            }
        }
        // A yes to a step is a yes to what this machine asked, in the words it asked it: not to whatever the hub showed.
        if let Msg::ApprovalResolve { approval_id, allow: true, .. } = &msg {
            let asked = self.approvals.lock().unwrap().get(approval_id).map(|(_, what, _)| what.clone());
            if let Some(what) = asked {
                let sum = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(what.as_bytes()));
                if i.s("what") != sum {
                    return Err((msg, "the step you were shown isn't the step this machine is asking about".into()));
                }
            }
        }
        if let Msg::TaskAssign { task } = &msg {
            // a signed start runs once: sent again (after a restart) is fine, run again from the top is not
            // No record left means the task was finished here (accepted, rejected or moved away) and then
            // forgotten: the same signed start must not bring it back to run from the top.
            let ran = self.tasks.lock().unwrap().get(&task.id).map(|t| t.turns > 0).unwrap_or(true);
            if ran && trust.was_used(&i) {
                return Err((msg, "this signed task already ran here".into()));
            }
        }
        let (what, again) = match &msg {
            Msg::TaskAssign { task } => (format!("task {}", task.id), true),
            Msg::TaskHandoff { task_id } => (format!("task {task_id}"), true),
            other => (format!("{} {}", i.kind(), serde_json::to_string(other).map(|s| hex::encode(&<sha2::Sha256 as sha2::Digest>::digest(s.as_bytes())[..6])).unwrap_or_default()), false),
        };
        if let Err(why) = trust.use_once(&i, &what, again) {
            return Err((msg, why));
        }
        if let Msg::TaskAssign { task } = &mut msg {
            if task.mode == Mode::Deploy {
                if let Some(p) = i.plan() {
                    self.auto_plans.lock().unwrap().insert(task.id, p);
                }
            }
            self.roots.lock().unwrap().insert(task.id, i.nonce().to_string());
            // What the owner left open is decided here, not by the hub: which AI and model when they named
            // none, and the wording around work that moved from another machine.
            if i.s("agent").is_empty() { task.agent.clear(); }
            if i.s("model").is_empty() { task.model = None; }
            if let Some(branch) = task.handoff_branch.clone() {
                let ok = branch.starts_with(&format!("task/{}-", task.id)) && branch.len() < 200
                    && branch.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.')) && !branch.contains("..");
                if !ok {
                    return Err((msg, "the branch it names isn't this task's".into()));
                }
                task.prompt = sign::handoff_local(i.0["handoff"].as_str().unwrap_or(""), task.id, &branch, i.s("body"));
            }
        }
        Ok(msg)
    }

    /// Tell the owner that this machine refused something, and why.
    fn refused(&self, msg: &Msg, why: &str) {
        let me = &self.cfg.name;
        tracing::warn!("refused a request from the hub: {why}");
        let say = format!("{me} refused this: {why}.");
        match msg {
            Msg::TaskAssign { task } => {
                self.emit(task.id, AgentEvent::Error { message: say.clone() });
                self.status(task.id, "failed", "needs_you", Some(&format!("{say} Start it from one of your signed-in devices.")));
            }
            Msg::TaskMessage { task_id, .. } | Msg::TaskAccept { task_id, .. } | Msg::TaskReject { task_id } | Msg::TaskHandoff { task_id } => {
                self.emit(*task_id, AgentEvent::Error { message: say.clone() });
                if matches!(msg, Msg::TaskAccept { .. }) { self.accept_failed(*task_id, &say); }
                if matches!(msg, Msg::TaskHandoff { .. }) {
                    let _ = self.out.send(Msg::HandoffResult { task_id: *task_id, ok: false, branch: String::new(), message: say });
                }
            }
            Msg::ApprovalResolve { approval_id, .. } => {
                let task = self.approvals.lock().unwrap().get(approval_id).map(|(t, _, _)| *t);
                if let Some(t) = task {
                    self.emit(t, AgentEvent::Error { message: format!("{say} The step is still waiting for your answer.") });
                    self.status(t, "needs_approval", "needs_you", Some("Allow or deny this step on one of your signed-in devices."));
                }
            }
            Msg::ProjectDeploy { project, task_id, .. } => {
                let _ = self.out.send(Msg::DeployResult { task_id: *task_id, project: project.clone(), exit_code: -1, output: say });
            }
            Msg::RunnerUpdate { .. } => { let _ = self.out.send(Msg::UpdateResult { ok: false, message: say }); }
            _ => {}
        }
    }

    fn handle(self: &Arc<Self>, msg: Msg) {
        let mut msg = match self.checked(msg) {
            Ok(m) => m,
            Err((m, why)) => return self.refused(&m, &why),
        };
        // Sealed text (the task, a reply) is opened here, after the signature was checked on it as sent.
        let keys = self.trust.lock().unwrap().keys();
        let mut unread = false;
        seal::content(&mut msg, &mut |s| if seal::has_token(s) {
            match keys.open(s) { Some(plain) => *s = plain, None => unread = true }
        });
        if unread {
            return self.refused(&msg, "it's encrypted and this machine doesn't have your content key yet (share it under Settings > Signing)");
        }
        match msg {
            Msg::TaskAssign { task } => self.assign(task),
            Msg::TaskMessage { task_id, text } => self.message(task_id, text),
            Msg::TaskCancel { task_id } => self.cancel(task_id),
            Msg::ApprovalResolve { approval_id, allow, note } => {
                if let Some((_, _, tx)) = self.approvals.lock().unwrap().remove(&approval_id) {
                    let _ = tx.send((allow, note));
                }
            }
            Msg::TaskAccept { task_id, deploy, plan } => {
                let me = self.clone();
                tokio::spawn(async move { me.accept(task_id, deploy, plan).await });
            }
            Msg::TaskReject { task_id } => self.reject(task_id),
            Msg::TaskHandoff { task_id } => self.handoff(task_id),
            Msg::LimitsRefresh => { let me = self.clone(); tokio::spawn(async move { me.send_limits(true).await }); }
            Msg::RunnerUpdate { url, sha256 } => { let me = self.clone(); tokio::spawn(async move { me.update(url, sha256).await }); }
            Msg::ProjectDeploy { project, task_id, command } => {
                let me = self.clone();
                tokio::spawn(async move { me.deploy_project(project, task_id, command).await });
            }
            other => tracing::debug!("ignored frame {other:?}"),
        }
    }
}

// ========================================================================== local hook endpoint

#[derive(Deserialize)]
struct HookReq {
    task_id: i64,
    payload: Value,
}

async fn hook_endpoint(axum::extract::State(r): axum::extract::State<Arc<Runner>>, headers: axum::http::HeaderMap,
                       axum::Json(req): axum::Json<HookReq>) -> axum::Json<Value> {
    if headers.get("x-lanely-secret").and_then(|v| v.to_str().ok()) != Some(r.hook_secret.as_str()) {
        return axum::Json(hook_json(false, "bad hook secret"));
    }
    let tool = req.payload["tool_name"].as_str().unwrap_or("").to_string();
    let input = req.payload["tool_input"].clone();
    let (allow, why) = r.gate(req.task_id, tool, input).await;
    axum::Json(hook_json(allow, &why))
}

fn hook_json(allow: bool, why: &str) -> Value {
    json!({"hookSpecificOutput": {"hookEventName": "PreToolUse",
        "permissionDecision": if allow { "allow" } else { "deny" }, "permissionDecisionReason": why}})
}

/// `lanely hook`: Claude Code runs this for every tool call. Reads the hook input on stdin, asks
/// the runner, prints the decision. If the runner can't be reached the call is denied (fail closed).
pub fn hook_main() -> i32 {
    use std::io::Read;
    let mut input = String::new();
    let _ = std::io::stdin().read_to_string(&mut input);
    let payload: Value = serde_json::from_str(&input).unwrap_or(json!({}));
    let (Ok(url), Ok(secret), Ok(task)) = (std::env::var("LANELY_HOOK_URL"), std::env::var("LANELY_HOOK_SECRET"), std::env::var("LANELY_TASK_ID")) else {
        println!("{}", hook_json(false, "lanely hook: not started by a lanely runner"));
        return 0;
    };
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let res = rt.block_on(async {
        let c = reqwest::Client::builder().timeout(Duration::from_secs(86400 + 60)).build()?;
        c.post(&url).header("x-lanely-secret", secret)
            .json(&json!({"task_id": task.parse::<i64>().unwrap_or(0), "payload": payload}))
            .send().await?.error_for_status()?.json::<Value>().await
    });
    match res {
        Ok(v) => println!("{v}"),
        Err(e) => println!("{}", hook_json(false, &format!("lanely runner unreachable ({e}); blocked to be safe"))),
    }
    0
}

// ========================================================================== pairing

pub async fn pair(hub: &str, code: &str, name: Option<String>, projects_root: Option<PathBuf>, labels: Vec<String>,
                  custom: Option<&Path>) -> anyhow::Result<PathBuf> {
    let mut cfg = RunnerConfig::load(custom).unwrap_or_default();
    cfg.hub = hub.trim_end_matches('/').to_string();
    if let Some(n) = name { cfg.name = n; }
    if let Some(p) = projects_root { cfg.projects_root = p; }
    if !labels.is_empty() { cfg.labels = labels; }
    let r: Value = reqwest::Client::new().post(format!("{}/api/pair", cfg.hub))
        .json(&json!({"code": code, "name": cfg.name})).send().await?.json().await?;
    let token = r["token"].as_str().ok_or_else(|| anyhow::anyhow!("pairing failed: {}", r["error"].as_str().unwrap_or("unknown error")))?;
    cfg.name = r["machine"].as_str().unwrap_or(&cfg.name).to_string();
    let path = cfg.save(custom)?;
    let dir = RunnerConfig::dir(custom);
    config::write_private(&config::token_path(&dir), token)?;
    // The account's device keys, if it signs its requests: from now on this machine only does work
    // one of them signed. Compare the fingerprints with Settings > Signing on the board.
    let signers: Vec<sign::Signer> = serde_json::from_value(r["signers"].clone()).unwrap_or_default();
    let signers: Vec<sign::Signer> = signers.into_iter().filter(|s| sign::key_id(&s.public).as_deref() == Some(s.id.as_str())).collect();
    let mut t = trust::Trust::load(&dir);
    if !t.signers.is_empty() {
        // Pairing again never changes whose word this machine takes: a hub could ask for a new pairing
        // to slip in a key of its own. Only the machine's owner, here, can start over.
        println!("This machine keeps the device keys it already trusts:");
        for s in &t.signers {
            println!("  {}  {}", sign::show_id(&s.id), s.name);
        }
        println!("To trust other devices instead, run `lanely runner signers --reset` first, then pair again.");
    } else if !signers.is_empty() {
        println!("This machine will only do work signed by these devices of yours (check them under Settings > Signing on the board):");
        for s in &signers {
            println!("  {}  {}", sign::show_id(&s.id), s.name);
        }
        t.signers = signers;
        t.apps.clear();
        t.forget_keys();
        t.save();
    }
    // a new pairing gives the machine its name anew
    let mut t = trust::Trust::load(&dir);
    if !t.known_as.is_empty() {
        t.known_as.clear();
        t.save();
    }
    Ok(path)
}

// ========================================================================== main loop

pub async fn run(custom: Option<PathBuf>) -> anyhow::Result<()> {
    let mut cfg = RunnerConfig::load(custom.as_deref())?;
    // the program this one replaced in an update (Windows can't delete a running program, so it waits)
    if let Ok(exe) = std::env::current_exe() {
        let _ = std::fs::remove_file(exe.with_extension("old"));
    }
    let dir = RunnerConfig::dir(custom.as_deref());
    // Claude Code's approval hook calls back on this port. If it's taken (another Lanely on this
    // computer, or another program), use any free port: the hook is told the address per task.
    let listener = match tokio::net::TcpListener::bind(("127.0.0.1", cfg.hook_port)).await {
        Ok(l) => l,
        Err(_) => tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?,
    };
    if let Ok(a) = listener.local_addr() {
        if a.port() != cfg.hook_port {
            tracing::info!("hook port {} is busy; using {}", cfg.hook_port, a.port());
            cfg.hook_port = a.port();
        }
    }
    let token = std::fs::read_to_string(config::token_path(&dir))
        .map_err(|_| anyhow::anyhow!("no runner.token in {}: pair this machine first", dir.display()))?.trim().to_string();
    let data_dir = dir.join("data");
    std::fs::create_dir_all(data_dir.join("tasks"))?;
    let _ = facts::DATA_DIR.set(data_dir.clone());
    let self_exe = std::env::current_exe()?;
    // Protect the runner's config folder (token, policy) and its own binary, not the binary's whole
    // folder: that could be a projects folder.
    let policy = Policy::load(&dir.join("policy.toml"), vec![dir.clone(), self_exe.clone()])?;
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Msg>();
    let r = Arc::new(Runner {
        sem: Arc::new(Semaphore::new(cfg.max_parallel.max(1))),
        cfg: cfg.clone(), data_dir, policy, out: out_tx, tasks: Mutex::new(HashMap::new()), active: Mutex::new(HashMap::new()),
        approvals: Mutex::new(HashMap::new()), hook_secret: hex::encode(rand::random::<[u8; 24]>()), self_exe,
        limits_at: Mutex::new(0.0),
        trust: Mutex::new(trust::Trust::load(&dir)),
        auto_plans: Mutex::new(HashMap::new()),
        roots: Mutex::new(HashMap::new()),
        restart_args: {
            let a: Vec<String> = std::env::args().skip(1).collect();
            if a.first().map(|s| s == "join").unwrap_or(false) {
                let mut v = vec!["runner".to_string()];
                if let Some(c) = &custom { v.push("--config".into()); v.push(c.display().to_string()); }
                v
            } else { a }
        },
        spend: Mutex::new(std::fs::read_to_string(dir.join("data").join("spend.json")).ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .map(|v| (v["day"].as_u64().unwrap_or(0), v["usd"].as_f64().unwrap_or(0.0))).unwrap_or((0, 0.0))),
    });
    r.load_tasks();

    let app = axum::Router::new().route("/hook", axum::routing::post(hook_endpoint)).with_state(r.clone());
    tokio::spawn(async move { let _ = axum::serve(listener, app).await; });

    let url = cfg.hub_ws();
    tracing::info!("runner '{}' -> {url} (projects: {}, worktrees: {})", cfg.name, cfg.projects_root.display(), cfg.worktrees().display());
    let mut retry: VecDeque<Msg> = VecDeque::new();
    let mut backoff = 2u64;
    loop {
        let ws = match tokio_tungstenite::connect_async(url.as_str()).await {
            Ok((ws, _)) => ws,
            Err(e) => {
                tracing::warn!("hub unreachable ({e}); retrying in {backoff}s. Tasks keep running; their events wait.");
                tokio::time::sleep(Duration::from_secs(backoff)).await;
                backoff = (backoff * 2).min(30);
                continue;
            }
        };
        let (mut sink, mut stream) = ws.split();
        let mut facts = tokio::task::block_in_place(|| facts::detect(&cfg));
        facts.signing = true;
        {
            let t = r.trust.lock().unwrap();
            facts.signers = t.ids();
            facts.unsigned_apps = t.apps.clone();
            facts.sealed = t.keys().ready();
        }
        facts.box_key = r.trust.lock().unwrap().box_public();
        {
        }
        let hello = Envelope::new(0, Msg::Hello { machine: cfg.name.clone(), token: token.clone(), facts, protocol: PROTOCOL_VERSION });
        if sink.send(WsMsg::Text(serde_json::to_string(&hello)?.into())).await.is_err() {
            continue;
        }
        match stream.next().await {
            Some(Ok(WsMsg::Text(t))) => match serde_json::from_str::<Envelope>(t.as_str()).map(|e| e.msg) {
                Ok(Msg::Welcome { machine_id }) => tracing::info!("connected to the hub as machine #{machine_id}"),
                Ok(Msg::Rejected { reason }) => {
                    tracing::error!("hub refused this runner: {reason}");
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    continue;
                }
                _ => continue,
            },
            _ => continue,
        }
        backoff = 2;
        let mut seq = 1u64;
        let mut beat = tokio::time::interval(Duration::from_secs(20));
        // the subscription limits: soon after connecting, then every few minutes
        { let me = r.clone(); tokio::spawn(async move { tokio::time::sleep(Duration::from_secs(5)).await; me.send_limits(true).await }); }
        'conn: loop {
            if let Some(m) = retry.pop_front() {
                if sink.send(WsMsg::Text(serde_json::to_string(&Envelope::new(seq, m.clone()))?.into())).await.is_err() {
                    retry.push_front(m);
                    break 'conn;
                }
                seq += 1;
                continue;
            }
            tokio::select! {
                _ = beat.tick() => {
                    { let me = r.clone(); tokio::spawn(async move { me.send_limits(false).await }); }
                    let running: Vec<i64> = r.active.lock().unwrap().keys().copied().collect();
                    if sink.send(WsMsg::Text(serde_json::to_string(&Envelope::new(seq, Msg::Heartbeat { running }))?.into())).await.is_err() { break 'conn; }
                    seq += 1;
                }
                m = out_rx.recv() => {
                    let Some(mut m) = m else { return Ok(()) };
                    // with the account's content key, everything this machine says about the work is sealed
                    let keys = r.trust.lock().unwrap().keys();
                    if keys.ready() {
                        seal::content(&mut m, &mut |s| *s = keys.seal(s));
                    }
                    if sink.send(WsMsg::Text(serde_json::to_string(&Envelope::new(seq, m.clone()))?.into())).await.is_err() {
                        retry.push_front(m);
                        break 'conn;
                    }
                    seq += 1;
                }
                f = stream.next() => match f {
                    Some(Ok(WsMsg::Text(t))) => match serde_json::from_str::<Envelope>(t.as_str()) {
                        Ok(env) => r.handle(env.msg),
                        Err(e) => tracing::warn!("bad frame from hub: {e}"),
                    },
                    Some(Ok(WsMsg::Ping(p))) => { let _ = sink.send(WsMsg::Pong(p)).await; }
                    Some(Ok(WsMsg::Close(_))) | None | Some(Err(_)) => break 'conn,
                    _ => {}
                }
            }
        }
        tracing::warn!("lost the hub connection; reconnecting");
    }
}
