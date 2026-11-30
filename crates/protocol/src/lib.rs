//! Shared types between the hub and its runners: the WebSocket frames, the agent-neutral event
//! model, and the task / machine records both sides pass around.
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub mod seal;
pub mod sign;

/// Bumped when a frame changes incompatibly. Sent in every envelope and checked in `hello`.
pub const PROTOCOL_VERSION: u32 = 1;

/// The last line an agent writes when it needs an answer from the user.
pub const NEEDS_MARKER: &str = "NEEDS-ANSWER";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    pub v: u32,
    pub seq: u64,
    pub msg: Msg,
}

impl Envelope {
    pub fn new(seq: u64, msg: Msg) -> Self {
        Self { v: PROTOCOL_VERSION, seq, msg }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Develop,
    Deploy,
    Research,
}

impl Mode {
    pub fn parse(s: &str) -> Option<Mode> {
        match s.to_ascii_lowercase().as_str() {
            "develop" | "" => Some(Mode::Develop),
            "deploy" => Some(Mode::Deploy),
            "research" => Some(Mode::Research),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Mode::Develop => "develop",
            Mode::Deploy => "deploy",
            Mode::Research => "research",
        }
    }
}

/// The user's choice when accepting: `auto` applies the deploy rules, `skip` merges only,
/// `force` always runs the deploy hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DeployChoice {
    #[default]
    Auto,
    Skip,
    Force,
}

impl DeployChoice {
    pub fn parse(s: &str) -> Option<DeployChoice> {
        match s.to_ascii_lowercase().as_str() {
            "auto" | "" => Some(DeployChoice::Auto),
            "skip" => Some(DeployChoice::Skip),
            "force" => Some(DeployChoice::Force),
            _ => None,
        }
    }
}

/// What the hub sends a runner to start a task.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskSpec {
    pub id: i64,
    pub title: String,
    pub project: String,
    pub prompt: String,
    pub mode: Mode,
    pub agent: String,
    #[serde(default)]
    pub model: Option<String>,
    /// Set when the task already ran once (resume after a hub/runner restart).
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub create_project: bool,
    /// Work moved here from another machine: start from this branch on the project's `origin`.
    #[serde(default)]
    pub handoff_branch: Option<String>,
}

/// Facts a runner reports about its machine on every connect.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MachineFacts {
    pub hostname: String,
    pub os: String,
    pub os_version: String,
    pub arch: String,
    pub cpu: String,
    pub cores: usize,
    pub ram_gb: f64,
    #[serde(default)]
    pub gpu: Option<String>,
    /// agent id -> version string, only for agents that are installed.
    #[serde(default)]
    pub agents: Vec<AgentInfo>,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub projects: Vec<String>,
    pub max_parallel: usize,
    pub runner_version: String,
    /// This runner's build (first 12 hex of the program's sha256) and target ("windows-x86_64"), so the
    /// hub can tell when a newer build is available for it.
    #[serde(default)]
    pub build: String,
    #[serde(default)]
    pub target: String,
    /// The runner's code fingerprint (its own source and the protocol's) and the day it was built.
    #[serde(default)]
    pub runner_code: String,
    #[serde(default)]
    pub runner_built: String,
    /// This runner understands signed requests (`Msg::Authorized`).
    #[serde(default)]
    pub signing: bool,
    /// The device keys this machine trusts (fingerprints). With any here, it refuses work that isn't
    /// signed by one of them.
    #[serde(default)]
    pub signers: Vec<String>,
    /// AI apps the owner lets work on this machine without a signature.
    #[serde(default)]
    pub unsigned_apps: Vec<String>,
    /// This machine's own public key (P-256, base64url): the owner's devices seal the content key for it.
    #[serde(default)]
    pub box_key: String,
    /// It has the account's content key: what it sends is sealed, and it can read sealed tasks.
    #[serde(default)]
    pub sealed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentInfo {
    pub id: String,
    pub version: String,
    /// "full": every tool call passes the runner's policy and remote approvals.
    /// "reduced": the agent's own sandbox plus the worktree, no per-call approvals.
    pub control: String,
    /// Models this agent can use on this machine (names you can pass as a task's `model`).
    #[serde(default)]
    pub models: Vec<String>,
    /// What it uses when a task names no model (from the agent's own settings), if known.
    #[serde(default)]
    pub default_model: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AcceptOutcome {
    Merged,
    NothingToMerge,
    Discarded,
    Conflict,
    Failed,
    /// The task branch was pushed to origin and kept (the owner opens the pull request).
    Pushed,
    /// The task branch was kept on the machine; nothing merged.
    Kept,
}

/// What accepting a task does, chosen by the owner per project (board: Settings > When you accept a task).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct AcceptPlan {
    /// "main": merge into the main branch (default); "push_branch": push the task branch to origin;
    /// "keep": keep the task branch on the machine.
    #[serde(default)]
    pub merge: String,
    /// After merging, push the main branch to origin.
    #[serde(default)]
    pub push: bool,
    /// After merging, run this (empty: the project's .lanely/project.toml command, if any).
    #[serde(default)]
    pub command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeployDecision {
    pub deploy: bool,
    pub reason: String,
    #[serde(default)]
    pub changed_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanStep {
    pub step: String,
    pub status: String,
}

/// The agent-neutral event model. Every adapter maps its native stream into these.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AgentEvent {
    SessionStarted { session_id: String, agent: String, #[serde(default)] model: Option<String> },
    Message { text: String },
    ToolCall { name: String, summary: String },
    ToolResult { ok: bool, summary: String },
    PlanUpdated { steps: Vec<PlanStep> },
    ApprovalRequested { approval_id: String, tool: String, summary: String },
    ApprovalResolved { approval_id: String, allow: bool, note: String, by: String },
    Blocked { summary: String, reason: String },
    Usage { #[serde(default)] cost_usd: Option<f64> },
    Status { text: String },
    DeployDecision { decision: DeployDecision },
    Error { message: String },
    SessionEnded { status: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Msg {
    // ---------------------------------------------------------------- runner -> hub
    Hello { machine: String, token: String, facts: MachineFacts, protocol: u32 },
    Heartbeat { running: Vec<i64> },
    TaskEvent { task_id: i64, event: AgentEvent },
    TaskStatus {
        task_id: i64,
        /// queued | running | needs_approval | idle | failed | stopped
        status: String,
        /// in_progress | needs_you | review | done
        stage: String,
        #[serde(default)]
        needs: Option<String>,
        #[serde(default)]
        last_message: Option<String>,
        #[serde(default)]
        session_id: Option<String>,
        #[serde(default)]
        branch: Option<String>,
        #[serde(default)]
        changes: Option<Value>,
    },
    ApprovalRequest { approval_id: String, task_id: i64, tool: String, summary: String, input: Value },
    AcceptResult {
        task_id: i64,
        outcome: AcceptOutcome,
        decision: DeployDecision,
        log: String,
        #[serde(default)]
        deploy_exit: Option<i32>,
        /// Set when the merge worked but pushing main to origin didn't.
        #[serde(default)]
        push_error: Option<String>,
    },
    DeployResult { task_id: Option<i64>, project: String, exit_code: i32, output: String },
    /// The AI tools' subscription limits on this machine (see the runner's limits.rs).
    AgentLimits { limits: Value },
    /// Answer to RunnerUpdate.
    UpdateResult { ok: bool, #[serde(default)] message: String },
    /// Answer to TaskHandoff: the branch is on `origin` (ok), or why not.
    HandoffResult { task_id: i64, ok: bool, #[serde(default)] branch: String, #[serde(default)] message: String },

    /// The device keys this machine trusts now, and the apps it lets work unsigned (after a change).
    TrustState { signers: Vec<String>, unsigned_apps: Vec<String>, #[serde(default)] sealed: bool },

    // ---------------------------------------------------------------- hub -> runner
    Welcome { machine_id: i64 },
    Rejected { reason: String },
    TaskAssign { task: TaskSpec },
    TaskMessage { task_id: i64, text: String },
    TaskCancel { task_id: i64 },
    ApprovalResolve { approval_id: String, allow: bool, note: String },
    /// `plan` is absent from older hubs: then the runner merges and uses the project's detected deploy hook.
    TaskAccept { task_id: i64, deploy: DeployChoice, #[serde(default)] plan: Option<AcceptPlan> },
    TaskReject { task_id: i64 },
    /// `command`: the owner's command for the project ("" = the project file's); absent from older hubs.
    ProjectDeploy { project: String, task_id: Option<i64>, #[serde(default)] command: Option<String> },
    /// Push this task's branch to the project's `origin` so another machine can take it over.
    TaskHandoff { task_id: i64 },
    /// Read the subscription limits again now.
    LimitsRefresh,
    /// Replace this runner with the build at `url` (checked against `sha256`) and restart.
    RunnerUpdate { url: String, sha256: String },
    /// A frame together with the owner's signed request for it (see sign.rs). Only sent to runners
    /// that report `signing`.
    Authorized { msg: Box<Msg>, auth: sign::Auth },
    /// Trust this device key from now on. The first one a runner ever gets may come unsigned; every
    /// later one must be signed by a key it already trusts.
    SignerAdd { signer: sign::Signer },
    /// Stop trusting a device key (signed by a trusted key).
    SignerRemove { id: String },
    /// Let an AI app start and steer work without a signature, or stop letting it (signed).
    Grant { app: String, allow: bool },
    /// The account's content key, sealed for this machine's own key by one of the owner's devices
    /// (signed), with the account's private key sealed under that content key. See seal.rs.
    ContentKey { wrap: String, #[serde(default)] account: String },
    /// The owner gave this machine another name on the board (signed, when the machine checks signatures).
    MachineName { name: String },
}

/// Strip a trailing NEEDS-ANSWER line. Returns (text, asks_question).
pub fn split_needs_answer(msg: &str) -> (String, bool) {
    let t = msg.trim_end();
    if let Some(rest) = t.strip_suffix(NEEDS_MARKER) {
        return (rest.trim_end().to_string(), true);
    }
    (t.to_string(), t.ends_with('?'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_frame() {
        let e = Envelope::new(3, Msg::TaskAccept { task_id: 7, deploy: DeployChoice::Skip, plan: None });
        let s = serde_json::to_string(&e).unwrap();
        assert!(s.contains("\"type\":\"task_accept\""));
        let back: Envelope = serde_json::from_str(&s).unwrap();
        matches!(back.msg, Msg::TaskAccept { task_id: 7, deploy: DeployChoice::Skip, .. });
        // an older hub's frame (no plan) still reads
        let old = s.replace(",\"plan\":null", "");
        assert!(!old.contains("plan"));
        let back: Envelope = serde_json::from_str(&old).unwrap();
        assert!(matches!(back.msg, Msg::TaskAccept { plan: None, .. }));
    }

    #[test]
    fn needs_answer() {
        assert_eq!(split_needs_answer("Which one?\nNEEDS-ANSWER\n"), ("Which one?".into(), true));
        assert_eq!(split_needs_answer("Done."), ("Done.".into(), false));
    }
}
