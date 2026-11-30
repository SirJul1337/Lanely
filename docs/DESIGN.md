# Lanely — design

One binary, three roles:

| Command | Role |
|---|---|
| `lanely hub` | The hub: board, REST API, MCP endpoint (`/mcp`), runner gateway (`/runner/ws`), SQLite store. **Never runs agents.** |
| `lanely runner pair --hub <url> --code ABCD-EFGH` | Pair this machine with a hub once (stores a runner token in the OS config dir). |
| `lanely runner` | The runner daemon: dials out to the hub over WebSocket, owns repos, worktrees, agents, guardrails, merges and deploys on this machine. |
| `lanely hook` | Called by Claude Code's PreToolUse hook. Asks the local runner (127.0.0.1:7421) for a decision, so the runner's policy and the user's remote approval gate every tool call. |

## Ports
- Hub: `0.0.0.0:7420` by default (`[hub] listen`). Everything — `/`, `/api/*`, `/mcp`, `/runner/ws` — is on that one port, so any tunnel works.
- Runner: `127.0.0.1:7421`, local only, for `lanely hook`.

## Crates
```
crates/protocol   hub<->runner frames, AgentEvent, task/machine types (serde)
crates/hub        axum server, SQLite (rusqlite), auth modes, MCP tools, scheduler/routing, web board
crates/runner     WS client, machine facts, git worktrees, deploy decision, policy, agent adapters
crates/lanely    the single binary (clap subcommands)
```

## Hub <-> runner protocol (`/runner/ws`, JSON frames)
Envelope: `{ "v": 1, "seq": 12, "msg": { "type": "...", ... } }`.

Runner -> hub: `hello {machine, token, facts}`, `heartbeat`, `task_event {task_id, event}`,
`task_status {task_id, status, stage, needs?, last_message?, session_id?, changes?}`,
`approval_request {approval_id, task_id, tool, input, reason}`,
`accept_result {task_id, result: merged|nothing_to_merge|conflict|discarded, deploy: {ran|skipped, reason}, log}`.

Hub -> runner: `welcome {machine_id}`, `task_assign {task}`, `task_message {task_id, text}`,
`task_cancel {task_id}`, `approval_resolve {approval_id, allow, note}`,
`task_accept {task_id, deploy: auto|skip|force}`, `task_reject {task_id}`, `project_deploy {project}`.

Runners only dial out. If the hub is down, tasks keep running; the runner buffers events and
re-sends them after `welcome`. Tasks for an offline machine wait in **Queued** and are assigned when
it connects.

## Routing
A task has `machine` (a name, or empty) and `agent` (`claude`, `codex`, `gemini`, `fake`, or empty).
- `machine` set -> that machine only (queued if offline).
- else: an online machine that reports the project and the agent; labels can be required with
  `labels=["intel","gpu"]`; else the hub's `default_machine`.
Machine facts (OS, arch, CPU, cores, RAM, GPU, agents + versions, projects) come in `hello`.

## Agents (adapters on the runner)
| Adapter | How it runs | Resume | Approvals | Plan |
|---|---|---|---|---|
| `claude` | `claude -p --output-format stream-json --verbose` with `--append-system-prompt` | `--resume <session>` | PreToolUse hook -> `lanely hook` -> runner policy -> hub approval | TodoWrite events |
| `codex` | `codex exec --json` (`--sandbox workspace-write`) | `codex exec resume <id>` | sandbox only ("reduced control") | none / text |
| `gemini` | `gemini -p --output-format stream-json` | `--resume <id>` | approval-mode default + policy ("reduced control") | none |
| `fake` | built-in, for tests and demos | yes | yes | yes |
The task rules (background task, branch only, `NEEDS-ANSWER` on the last line, "How to check:")
are one template, rendered per agent. Next adapter: generic ACP.

## Models
`hello.facts.agents[]` carries `models` and `default_model` per agent. A task has `model`; the
runner passes it as `--model` (Claude, Codex, Gemini) and reports the model the agent actually uses in
`session_started`. The hub shows it on the task and on the machine ("now: #18 · claude-haiku-4-5").

## Notifications
Web Push (RFC 8291 aes128gcm + RFC 8292 VAPID) from the hub to devices that subscribed on the
board. A store hook sees every change of a task's stage, outcome or deploy, and `notify::classify`
decides whether it's news: review, published, or needs_you. The hub also sends `machines` pushes
when a machine with running tasks goes offline, or comes back and starts queued tasks.

## Guardrails (runner `policy.toml`, can't be changed from the hub)
Order: runner hard deny > runner ask rules > remote user approval > allow. A remote "allow" can never
beat a local hard deny. Default hard deny = today's money list (payments, cloud CLIs, other AI CLIs,
push/remotes, secrets, browser). Path jail: writes only inside the worktree.

## Accept and deploy (Phase 1a rules)
Pure function `deploy::decide(mode, commits, changed_files, filter, choice) -> {deploy, reason}`:
1. research -> no merge, no deploy
2. 0 commits / empty diff -> no merge, no deploy ("no changes vs main")
3. `.lanely/project.toml` `[deploy] paths` / `ignore` globs filter the changed files
4. user choice `skip` / `force` overrides; `auto` = rules 1-3
Every decision is logged on the task as `deploy.decision`. "Deploy now" runs the hook without a merge.
Deploy hook: `.lanely/project.toml` `[deploy] windows/unix/any`, else detected like today
(`docker-up.ps1`, `deploy.ps1`, `redeploy.ps1`, `deploy.sh`, compose file).

## Auth (`[auth] mode`)
- `local`: only 127.0.0.1 / localhost (default).
- `token`: `Authorization: Bearer <token>` or the board's login cookie; tokens stored hashed.
- `cloudflare-access`: validates `Cf-Access-Jwt-Assertion` against the team's certs and AUD
  (today's setup; Cloudflare also does the OAuth for Claude.ai's connector).
- `trusted-header`: a user header from a proxy, only from `trusted_proxies`.

## An example setup
One PC runs `lanely hub` + `lanely runner` (machine "main"), a tunnel points a hostname such as
`tasks.example.com` at the hub, and the projects are in `~/Development` with worktrees in
`~/Development/.task-worktrees`. Other machines (a laptop, a Mac, a Linux box) run only
`lanely runner` and pair with a code.
