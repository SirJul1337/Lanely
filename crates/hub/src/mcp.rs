//! The MCP endpoint (`POST /mcp`, JSON-RPC 2.0, plain JSON responses): the board's tools for AI apps,
//! with `machine` / `agent` routing, `list_machines`, `deploy_now` and the accept `deploy` choice.
use crate::hub::{Acct, Hub, UserError};
use crate::signing::By;
use serde_json::{json, Value};
use lanely_protocol::DeployChoice;

const PROTOCOL_VERSION: &str = "2025-06-18";

fn obj(props: Value, required: &[&str]) -> Value {
    json!({"type": "object", "properties": props, "required": required})
}

/// What a tool does, told to AI apps as MCP tool annotations. `Read` changes nothing; `Change` adds
/// or edits something that is easy to put back; `Destroy` can lose something or act outside the board
/// (run an agent, merge, deploy, push, throw a branch away, replace or delete).
#[derive(Clone, Copy)]
enum Kind { Read, Change, Destroy }

pub fn tools() -> Vec<Value> {
    use Kind::*;
    // title and hints: what AI apps show the person, and how they decide when to ask first
    let t = |name: &str, title: &str, kind: Kind, desc: &str, schema: Value| json!({
        "name": name, "title": title, "description": desc, "inputSchema": schema,
        "annotations": {"title": title, "readOnlyHint": matches!(kind, Read), "destructiveHint": matches!(kind, Destroy)}});
    vec![
        t("overview", "Overview", Read, "Running and waiting tasks, approvals waiting, machines (online or not) and how many thoughts are open.", obj(json!({}), &[])),
        t("board", "Board", Read, "The whole Kanban board: backlog thoughts and tasks per column (Queued, In progress, Needs you, Ready for review, Done).", obj(json!({}), &[])),
        t("list_machines", "List machines", Read, "Paired machines: online or not, OS, CPU, RAM, GPU, installed agents (claude, codex, gemini ...) with their models, default model and control level, labels, projects, and which task uses which model there.", obj(json!({}), &[])),
        t("list_projects", "List projects", Read, "Projects each machine has (folders under its projects root).", obj(json!({}), &[])),
        t("start_task", "Start a task", Destroy, "Start an AI coding task on one of the user's machines. machine: a machine name (\"the dell\" -> \"dell\") if the user names one; else the hub picks an online machine with the project and agent. agent: claude | codex | gemini if the user names one, else empty (the machine's default). model: a model the user names (e.g. opus, sonnet or haiku for claude; list_machines shows each machine's models), else empty for the agent's default. labels: required machine labels (e.g. [\"intel\"]). tags: the user's own labels for the card (e.g. [\"priority: high\", \"bug\"]), only when they ask for them. mode: develop (stops in review), deploy (merges and deploys when finished), research (no changes). Write prompt as ## Goal / ## Details / ## Done when, and pass the user's words verbatim as original_request.",
          obj(json!({"project": {"type": "string"}, "prompt": {"type": "string"}, "title": {"type": "string"},
                     "mode": {"type": "string", "enum": ["develop", "deploy", "research"]},
                     "machine": {"type": "string"}, "agent": {"type": "string"}, "model": {"type": "string"},
                     "labels": {"type": "array", "items": {"type": "string"}},
                     "tags": {"type": "array", "items": {"type": "string"}},
                     "subtasks": {"type": "array", "items": {"type": "string"}},
                     "original_request": {"type": "string"}, "thought_id": {"type": "integer"},
                     "create_project": {"type": "boolean"}}), &["project", "prompt"])),
        t("list_tasks", "List tasks", Read, "Tasks, newest first. stage: queued, in_progress, needs_you, review, done or all.",
          obj(json!({"stage": {"type": "string"}, "limit": {"type": "integer"}}), &[])),
        t("task_status", "Task status", Read, "One task in full: machine, agent, plan, recent activity, approvals, last message, deploy decision.",
          obj(json!({"task_id": {"type": "integer"}, "events": {"type": "integer"}}), &["task_id"])),
        t("message_task", "Message a task", Change, "Reply to a task or give it new instructions (queued if it is mid-turn; delivered when its machine reconnects if offline).",
          obj(json!({"task_id": {"type": "integer"}, "text": {"type": "string"}}), &["task_id", "text"])),
        t("answer_approval", "Answer an approval", Destroy, "Allow or deny a tool call a task is waiting on. Always show the user what it wants to run first; never approve on your own. Hard guardrail blocks on the machine can't be approved.",
          obj(json!({"approval_id": {"type": "string"}, "allow": {"type": "boolean"}, "note": {"type": "string"}}), &["approval_id", "allow"])),
        t("accept_task", "Accept a task", Destroy, "The user's approval of a task in review: the machine merges the branch into main (local, no push), then decides whether to deploy. deploy: auto (default: skip research, empty diffs and changes the project's ignore filter covers), skip (merge only), force (always deploy).",
          obj(json!({"task_id": {"type": "integer"}, "deploy": {"type": "string", "enum": ["auto", "skip", "force"]}, "note": {"type": "string"}}), &["task_id"])),
        t("reject_task", "Reject a task", Destroy, "Throw a task's branch and worktree away; main is untouched.",
          obj(json!({"task_id": {"type": "integer"}, "note": {"type": "string"}}), &["task_id"])),
        t("stop_task", "Stop a task", Destroy, "Interrupt a running task.", obj(json!({"task_id": {"type": "integer"}}), &["task_id"])),
        t("deploy_now", "Deploy now", Destroy, "Run a project's deploy hook now without merging anything (e.g. after a skipped deploy).",
          obj(json!({"project": {"type": "string"}, "machine": {"type": "string"}, "task_id": {"type": "integer"}}), &["project"])),
        t("move_task", "Move a task", Change, "Move a task card to another lane: Backlog, Needs you, Ready for review, Done, or one of the user's own lanes (list_lanes). Running tasks can't be moved until they stop or finish.",
          obj(json!({"task_id": {"type": "integer"}, "to": {"type": "string", "description": "lane name or key, e.g. \"Backlog\", \"review\", \"Testing\""}}), &["task_id", "to"])),
        t("list_lanes", "List lanes", Read, "The board's lanes in order: the built-in ones (Backlog, Queued, In progress, Needs you, Ready for review, Done) and the user's own (custom: true).",
          obj(json!({}), &[])),
        t("add_lane", "Add a lane", Change, "Add a lane of the user's own to the board (e.g. Testing, Waiting on client). after: the lane it goes after (default: Ready for review).",
          obj(json!({"name": {"type": "string"}, "after": {"type": "string"}}), &["name"])),
        t("update_lane", "Update a lane", Change, "Rename one of the user's own lanes and/or move it to just after another lane.",
          obj(json!({"lane": {"type": "string"}, "name": {"type": "string"}, "after": {"type": "string"}}), &["lane"])),
        t("delete_lane", "Delete a lane", Destroy, "Remove one of the user's own lanes; its cards go back to the column of their stage.",
          obj(json!({"lane": {"type": "string"}}), &["lane"])),
        t("list_labels", "List labels", Read, "The user's own labels for task cards (e.g. priority: high, bug), each with its colour and how many cards carry it. Not machine labels.",
          obj(json!({}), &[])),
        t("label_task", "Label a task", Destroy, "Set the user's own labels on a task card: the whole set, so leaving one out takes it off, and [] clears them. A new name becomes a label.",
          obj(json!({"task_id": {"type": "integer"}, "labels": {"type": "array", "items": {"type": "string"}}}), &["task_id", "labels"])),
        t("update_label", "Update a label", Destroy, "Rename one of the user's own labels, give it a colour (grey, red, amber, green, blue, purple), or remove it from every card (delete: true).",
          obj(json!({"label": {"type": "string"}, "name": {"type": "string"}, "color": {"type": "string"}, "delete": {"type": "boolean"}}), &["label"])),
        t("set_machine_defaults", "Set machine defaults", Change, "Choose what a machine runs when a task doesn't say: agent (claude, codex, gemini ... from list_machines) and/or the model for an agent (e.g. opus, sonnet, haiku for claude). Empty string = back to the machine's own default.",
          obj(json!({"machine": {"type": "string"}, "agent": {"type": "string"}, "model": {"type": "string"}, "model_agent": {"type": "string", "description": "which agent the model is for (default: the machine's default agent)"}}), &["machine"])),
        t("change_machine", "Change machine", Destroy, "Give a task to another machine. Not started yet: it simply goes there. Started: its machine pushes the task branch to the project's origin (only if that machine's owner allows pushing that project), and the new machine continues from it with instruction (default: run the tests and build, fix what fails, report).",
          obj(json!({"task_id": {"type": "integer"}, "machine": {"type": "string"}, "instruction": {"type": "string"}}), &["task_id", "machine"])),
        t("add_thoughts", "Add thoughts", Change, "Save thoughts/ideas/todos, each in a backlog (created if new). Split a dictated dump into separate items.",
          obj(json!({"thoughts": {"type": "array", "items": {"type": "object", "properties": {"text": {"type": "string"}, "backlog": {"type": "string"}, "priority": {"type": "integer"}}, "required": ["text"]}}}), &["thoughts"])),
        t("list_thoughts", "List thoughts", Read, "Find thoughts by backlog, status (open|doing|done|dropped|all) or a search word.",
          obj(json!({"backlog": {"type": "string"}, "status": {"type": "string"}, "search": {"type": "string"}, "limit": {"type": "integer"}}), &[])),
        t("update_thought", "Update a thought", Change, "Edit a thought: text, backlog, status, priority, or add a note.",
          obj(json!({"id": {"type": "integer"}, "text": {"type": "string"}, "backlog": {"type": "string"}, "status": {"type": "string"}, "priority": {"type": "integer"}, "add_note": {"type": "string"}}), &["id"])),
        t("list_backlogs", "List backlogs", Read, "Backlogs with how many open thoughts each has.", obj(json!({}), &[])),
    ]
}

const INSTRUCTIONS: &str = "The user's task hub. Two halves: (1) thoughts — ideas and todos in backlogs; (2) tasks — AI coding \
sessions (Claude Code, Codex, Gemini ...) running on the user's own machines, each paired with this hub.\n\
- Board: Backlog -> Queued (waiting for a machine) -> In progress -> Needs you -> Ready for review -> Done.\n\
- When the user names a machine (\"on the dell\", \"on my mac\") pass it as machine; when they name an AI (\"with codex\") pass agent. \
Call list_machines if unsure which exist. A task for an offline machine waits in Queued and starts when it connects.\n\
- Mode from the user's words: \"make X and deploy it\" -> deploy; \"make X\" -> develop; \"look into / research / plan X\" -> research.\n\
- The user's own labels on cards (priority, bug, a client's name ...): tags on start_task, label_task afterwards; they are not machine labels.\n\
- Approvals: show the user what the task wants to run and let them decide; never approve on your own.\n\
- Accept: by default the deploy runs only when something deployable changed; offer deploy=skip or force if the user asks.";

fn i64_arg(a: &Value, k: &str) -> anyhow::Result<i64> {
    a[k].as_i64().ok_or_else(|| UserError(format!("{k} is required")).into())
}

fn s<'a>(a: &'a Value, k: &str) -> &'a str {
    a[k].as_str().unwrap_or("")
}

fn strs(a: &Value, k: &str) -> Vec<String> {
    a[k].as_array().map(|v| v.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()
}

/// Run one tool for the account the caller signed in to.
pub fn call(hub: &Hub, acct: Acct, by: &By, name: &str, a: &Value) -> anyhow::Result<Value> {
    match name {
        "overview" => hub.overview(acct),
        "board" => hub.board(acct),
        "list_machines" => Ok(json!(hub.machines_view(acct)?)),
        "list_projects" => hub.projects(acct),
        "start_task" => {
            let r = hub.start_task(acct, by, s(a, "project"), s(a, "prompt"), a["title"].as_str(), s(a, "mode"), s(a, "agent"), s(a, "model"),
                                   s(a, "machine"), strs(a, "labels"), s(a, "original_request"), strs(a, "subtasks"),
                                   a["thought_id"].as_i64(), a["create_project"].as_bool().unwrap_or(false))?;
            // the user's own labels for the card: they don't reach the machine
            if let (Some(id), false) = (r["task_id"].as_i64(), strs(a, "tags").is_empty()) {
                hub.set_task_tags(acct, id, &strs(a, "tags"))?;
            }
            Ok(r)
        }
        "list_labels" => Ok(json!(hub.task_labels(acct)?)),
        "label_task" => hub.set_task_tags(acct, i64_arg(a, "task_id")?, &strs(a, "labels")),
        "update_label" => hub.update_task_label(acct, s(a, "label"), a["name"].as_str(), a["color"].as_str(), a["delete"].as_bool().unwrap_or(false)),
        "list_tasks" => hub.list_tasks(acct, a["stage"].as_str().unwrap_or("all"), a["limit"].as_i64().unwrap_or(20)),
        "task_status" => hub.task_detail(acct, i64_arg(a, "task_id")?, a["events"].as_i64().unwrap_or(25)),
        "message_task" => hub.message_task(acct, by, i64_arg(a, "task_id")?, s(a, "text")),
        "answer_approval" => {
            let id = match &a["approval_id"] { Value::Number(n) => n.to_string(), v => v.as_str().unwrap_or("").to_string() };
            hub.answer_approval(acct, by, &id, a["allow"].as_bool().unwrap_or(false), s(a, "note"))
        }
        "accept_task" => {
            let d = DeployChoice::parse(s(a, "deploy")).ok_or_else(|| UserError("deploy must be auto, skip or force".into()))?;
            hub.accept_task(acct, by, i64_arg(a, "task_id")?, d, s(a, "note"))
        }
        "reject_task" => hub.reject_task(acct, by, i64_arg(a, "task_id")?, s(a, "note")),
        "stop_task" => hub.stop_task(acct, i64_arg(a, "task_id")?),
        "deploy_now" => hub.deploy_now(acct, by, s(a, "project"), s(a, "machine"), a["task_id"].as_i64()),
        "move_task" => hub.move_task(acct, i64_arg(a, "task_id")?, if s(a, "to").is_empty() { s(a, "stage") } else { s(a, "to") }),
        "list_lanes" => Ok(json!(hub.lanes(acct)?)),
        "add_lane" => hub.add_lane(acct, s(a, "name"), s(a, "after")),
        "update_lane" => hub.update_lane(acct, s(a, "lane"), a["name"].as_str(), a["after"].as_str()),
        "delete_lane" => hub.delete_lane(acct, s(a, "lane")),
        "set_machine_defaults" => hub.set_machine_defaults(acct, s(a, "machine"), a["agent"].as_str(), a["model"].as_str(), a["model_agent"].as_str()),
        "change_machine" => hub.change_machine(acct, by, i64_arg(a, "task_id")?, s(a, "machine"), s(a, "instruction")),
        "add_thoughts" => hub.add_thoughts(acct, a["thoughts"].as_array().map(|v| v.as_slice()).unwrap_or(&[])),
        "list_thoughts" => Ok(json!(hub.thoughts(acct, a["backlog"].as_str(), a["status"].as_str().unwrap_or("open"),
                                                 a["search"].as_str(), a["limit"].as_i64().unwrap_or(50))?)),
        "update_thought" => hub.update_thought(acct, i64_arg(a, "id")?, a),
        "list_backlogs" => hub.backlogs(acct),
        _ => Err(UserError(format!("Unknown tool: {name}")).into()),
    }
}

fn resp(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn err(id: Value, code: i64, msg: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": msg}})
}

pub fn handle(hub: &Hub, acct: Acct, by: &By, msg: &Value) -> Option<Value> {
    let id = msg.get("id").cloned()?; // notifications get no answer
    let params = msg.get("params").cloned().unwrap_or(json!({}));
    Some(match msg["method"].as_str().unwrap_or("") {
        "initialize" => resp(id, json!({
            "protocolVersion": params["protocolVersion"].as_str().unwrap_or(PROTOCOL_VERSION),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": hub.cfg.hub.name, "version": env!("CARGO_PKG_VERSION")},
            "instructions": INSTRUCTIONS})),
        "ping" => resp(id, json!({})),
        "tools/list" => resp(id, json!({"tools": tools()})),
        "tools/call" => {
            let name = params["name"].as_str().unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            match call(hub, acct, by, name, &args).map(|mut v| {
                // an app can't have the keys: it sees that something is sealed, not what
                if by.via.is_some() { lanely_protocol::seal::redact_json(&mut v); }
                v
            }) {
                Ok(v) => resp(id, json!({"content": [{"type": "text", "text": serde_json::to_string_pretty(&v).unwrap()}]})),
                Err(e) => resp(id, json!({"content": [{"type": "text", "text": e.to_string()}], "isError": true})),
            }
        }
        m => err(id, -32601, &format!("Method not found: {m}")),
    })
}

pub fn handle_payload(hub: &Hub, acct: Acct, by: &By, payload: &Value) -> Option<Value> {
    match payload {
        Value::Array(items) => {
            let out: Vec<Value> = items.iter().filter_map(|m| handle(hub, acct, by, m)).collect();
            if out.is_empty() { None } else { Some(Value::Array(out)) }
        }
        m => handle(hub, acct, by, m),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_tool_has_a_title_and_hints() {
        for t in tools() {
            let name = t["name"].as_str().unwrap();
            assert!(name.len() <= 64, "{name}");
            assert!(!t["title"].as_str().unwrap_or("").is_empty(), "{name}");
            let a = &t["annotations"];
            let (read, destroy) = (a["readOnlyHint"].as_bool().unwrap(), a["destructiveHint"].as_bool().unwrap());
            assert!(!(read && destroy), "{name}");
            // a tool that only looks is named that way
            assert_eq!(read, ["overview", "board", "task_status"].contains(&name) || name.starts_with("list_"), "{name}");
        }
    }
}
