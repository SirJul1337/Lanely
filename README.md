# Lanely (v0.1 preview)

Your agents, your machines, one board: one hub, any number of machines, and Claude Code, Codex or
Gemini on each.

- **Design and protocol:** [docs/DESIGN.md](docs/DESIGN.md)


## Start in one command

```powershell
lanely up
```

The first run asks three things: where the board should be reachable, your projects folder, and a
name for this PC. Then it starts the hub and this PC's runner together and pairs them. Later runs
reuse the answers; `lanely up --reconfigure` asks again.

| Choice | Who can open the board | Sign-in |
|---|---|---|
| **Only this PC** | this PC (it listens on 127.0.0.1 only) | none needed |
| **Home network** | devices on the same Wi-Fi (`http://<this PC's IP>:7420`) | QR code per device |
| **Online** | anyone with the https address: your own free Tailscale Funnel if installed, else an instant Cloudflare quick tunnel (no account, the address changes each start) | QR code per device |

**Sign-in when it's reachable from other devices:**
- Nothing is open without signing in. The board, the API and `/mcp` answer 401 to strangers; only
  this PC itself is trusted.
- `lanely up` prints a QR code. Scanning it signs that phone in, once, within 10 minutes, and the
  phone keeps a long-lived, HttpOnly session cookie.
- More devices: **Machines → Signed-in devices → Add a device** on any signed-in device shows a new
  QR code (2 minutes, one use). The same list has **Revoke** and **Sign out here**.
- 10 wrong codes from one address locks it out for 10 minutes.
- Scripts and widgets (such as the Omarchy plugin) use API tokens: `lanely hub token create <name>`.
- The Cloudflare quick tunnel runs with an empty config file, so an existing cloudflared setup on the
  PC is never touched.

Tested: home network and this-PC modes, including the typed answers, QR sign-in, one-time codes,
lockout, revoke and sign out. Online mode isn't tested yet.

## One binary, three jobs

```powershell
lanely hub                       # board + REST + MCP (/mcp) + runner gateway (/runner/ws), one port (7420)
lanely runner pair --hub http://127.0.0.1:7420 --code ABCD-EFGH --name main --projects-root ~/Development
lanely runner                    # this machine's runner: dials out to the hub, runs the agents
lanely runner facts              # what this machine reports (OS, CPU, RAM, GPU, agents, projects)
lanely hub token create phone    # API token, for auth.mode = "token" (tested)
```

`lanely hook` is called by Claude Code's PreToolUse hook. It isn't meant to be run by hand.

## What's in v0.1

| Area | Status |
|---|---|
| Hub: board (Kanban + Machines + New task), REST, MCP tools, SQLite | works |
| Pairing with a one-time code, runner token, machine facts | works |
| Routing by machine name (fuzzy: "the Dell"), labels, agent, project; least-busy pick | works |
| Offline machines: task waits in **Queued**, starts when the machine connects; frames for it wait in an outbox | works |
| Worktree per task, leftovers committed, merge on accept, conflicts → Needs you | works |
| What accepting does, per project: merge (+ push main, + your command), push the branch, or keep it | works, tested end to end |
| Runner `policy.toml`: hard deny (money, cloud, other AI CLIs, push, secrets, browser) > ask > allow | works, unit-tested |
| Remote approvals (board button or MCP `answer_approval`), hard deny never becomes an approval | works |
| Questions (`NEEDS-ANSWER`), replies resume the same session | works |
| Deploy mode: merges + deploys by itself, waits in review | works |
| Auth: `local`, `token`, `cloudflare-access` (JWT checked against Access certs + AUD), `trusted-header` | `local` and `token` tested; the other two built, not tested |
| Claude Code adapter (stream-json, `--resume`, hook-based approvals, TodoWrite → plan) | works: tested with real Claude Code 2.1.73 (task, reply/resume, remote approval, hard block, accept + deploy) |
| Codex (`codex exec --json`) and Gemini (`gemini -p --output-format stream-json`) adapters | built, **not tested** (not installed here) |
| `fake` agent for tests and demos | works |
| Models: each machine reports every agent's models + default; pick one per task; the task shows the model actually used | works (real Claude: `haiku` → `claude-haiku-4-5-20251001`) |
| Device on each task: machine, online/offline, OS · CPU · GPU · RAM; Machines page shows which task runs which model | works |
| Phone notifications (Web Push, PWA), per device: Ready for review, Published, Needs you, Machines | works up to the push service; crypto checked against Python `http_ece`. **Not yet received on a real phone** |

Tested on Windows 11 with a hub and two runners ("main", "dell") on one PC, using the fake agent.
The flows covered: develop, no-change, research, force deploy, merge-only, deploy mode, deny an
approval, allow an approval from the board, a blocked payment command, a question and reply, a task
queued for an offline machine, label routing, and an unknown machine or agent.
Also one real Claude Code task: add a function and a test ($0.15). A reply resumed the same
session, `git merge main` waited for a remote approval, `gemini --version` was hard-blocked, and
accepting merged it and ran the deploy hook.

The runner strips credential-like environment variables from agents. If it was started from inside
a Claude Code session, it also strips that session's `CLAUDE*` variables and `ANTHROPIC_BASE_URL`;
without that, Claude refuses to start as a nested session.

## Sign-in for AI apps (OAuth)

When the hub is reachable from other devices, `/mcp` uses OAuth 2.1, so AI apps sign in by
themselves. Add `<your hub address>/mcp` as a connector in Claude, ChatGPT or another MCP app, and
it opens Lanely's sign-in page:
- On a signed-in device, or on the PC, you see **"Allow <app> to use your Lanely board?"** with
  Allow / Deny.
- Elsewhere, the page shows a code. Type that code under **Settings → AI apps** on any signed-in
  device, check the app it names, and allow it; the page continues by itself. Waiting requests are
  never listed, and five wrong codes lock an account out of this for 10 minutes. Only type a code
  from a page you opened yourself.

Tokens last an hour and refresh automatically; each refresh token works once.
**Machines → AI apps → Disconnect** signs an app out. Under the hood: Protected Resource Metadata
(RFC 9728), Authorization Server Metadata (RFC 8414), Dynamic Client Registration and Client ID
Metadata Documents, and authorization code with PKCE (S256 only).

Tested end to end with a simulated app over the network, 22 checks:
- discovery and registration
- consent on a signed-in device, and approval from the board by code
- PKCE, one-use codes, refresh rotation, Deny, and Disconnect

Not yet tried with the real Claude.ai or ChatGPT connectors; that needs an online (https) hub.

## Accounts: just you, or several people

The same `lanely` binary runs a hub for one person or for many. It's one setting, asked by `lanely up`
(or `lanely up --accounts multi`) and stored in the hub config:

```toml
[hub]
accounts = "multi"     # single (default): just you. multi: people make their own accounts
signup   = "open"      # multi only. open: anyone who opens the hub can sign up. invite: only accounts you create
public_url = "https://lanely.example.com"
```

- **single**: your machines and your tasks. Devices sign in with a QR code or a passkey.
- **multi**: people open the hub, make an account with a **passkey** (Face ID, a fingerprint,
  Windows Hello or a security key; no password), then pair their own machines from Machines.
  Each account sees only its own machines, tasks, thoughts, devices, passkeys and AI apps. The
  machine `lanely up` pairs on the hub's own PC belongs to the owner (account 1).

Passkeys need HTTPS (or localhost). A signed-in person can add more passkeys under Machines,
Passkeys, and sign other devices in with a QR code.

```powershell
lanely up --reach online --public-url https://lanely.example.com --accounts multi   # your own domain, e.g. a Cloudflare tunnel hostname
lanely hub --config lanely.toml account create "Alice"   # invite-only hubs: make the account
lanely hub --config lanely.toml account signin 2         # a 24-hour sign-in link and QR code for account 2
lanely hub --config lanely.toml account list
```

**Adding a machine** (yours or, on a multi hub, anyone's): Machines > Add a machine shows a pairing
code, a download of the `lanely` program, and one command to run on that machine:

```powershell
.\lanely-windows-x86_64.exe join https://lanely.example.com ABCD-EFGH
```

The hub offers its own build, plus any `lanely-<os>-<arch>[.exe]` files in `<data_dir>/downloads`
(see `scripts/build-all.ps1` below).

**A home page and GitHub/Google sign-in** (lanely.toml, also read by `lanely up` from its folder):

```toml
[hub]
home = "site/index.html"        # shown at / to people who aren't signed in; its Sign in goes to /signin
                                # pictures and video in a `media` folder next to it are served at /media/<file>

[auth.github]                   # OAuth app callback: <public_url>/auth/github/callback
client_id = "..."
client_secret = "..."           # or LANELY_GITHUB_SECRET
[auth.google]                   # OAuth client redirect URI: <public_url>/auth/google/callback
client_id = "..."
client_secret = "..."           # or LANELY_GOOGLE_SECRET
```

A first sign-in with GitHub or Google makes an account (on hubs with open sign-up); a signed-in
person can connect GitHub or Google to their account under Machines.

**Builds for every system**: `.\scripts\build-all.ps1 -Hub <hub folder>` builds Windows here and
Linux (x86_64, arm64, static) and macOS (Intel, Apple Silicon) in Docker with cargo-zigbuild, and
copies them into the hub's downloads. `.github/workflows/release.yml` does the same on GitHub for a
`v*` tag.

With your own domain, point it at the hub's port with a Cloudflare tunnel route (or any reverse
proxy) and **don't** put Cloudflare Access in front: the hub signs people in itself, and runners and
AI apps must reach `/runner/ws`, `/mcp` and `/oauth/*`.

**This PC is the owner, unless you say otherwise.** On a `single` hub, a request that comes straight
from the hub's own machine (127.0.0.1, with no proxy headers) is the owner without signing in. A
`multi` hub never does that. If a reverse proxy on the same machine forwards to the hub without adding
`X-Forwarded-For` (plain nginx `proxy_pass` does this), every visitor would look local, so turn it off:

```toml
[hub]
trust_local = false     # or LANELY_TRUST_LOCAL=false
```

To host a hub for several people in a container, see [docs/HOSTING.md](docs/HOSTING.md). Every hub
serves a setup guide written for AI assistants at `/setup.md`.

## Use it from any MCP app

The hub's `/mcp` endpoint works with any AI app that speaks MCP. You type or talk to the assistant
you already use, and it calls Lanely's tools: start a task on a named machine with an agent and
model, list machines, allow or deny, accept. That works from Claude (app, voice, Claude Code),
ChatGPT, Cursor, VS Code, LM Studio and others. Apps on your own machine connect directly. Cloud apps
(Claude.ai, ChatGPT) need the hub on HTTPS; they then sign in with Lanely's built-in OAuth.

## Omarchy bar widget

[integrations/omarchy](integrations/omarchy) is an Omarchy plugin: a lamp in the bar (amber when
something needs you, green while tasks run) and a panel with Allow / Deny, running tasks and
machines. It also sends desktop notifications. It was tested in an Omarchy 4.0 VM against a hub on
the host.

## Models and devices

- `list_machines` (MCP) and the **Machines** page show, per machine, each agent's models, its
  default model (marked), and which task is running with which model right now.
- Models come from what the runner can find: Claude's aliases (`opus`, `sonnet`, `haiku`), each
  agent's own default from its settings (`~/.claude/settings.json`, `~/.codex/config.toml`,
  `~/.gemini/settings.json`), and the last model the agent reported on that machine. Add more in
  `runner.toml`:
  ```toml
  [agents.codex]
  models = ["gpt-5-codex"]        # offered in the board and MCP
  default_model = "gpt-5-codex"   # used when a task names no model
  ```
- Start a task with `model` (MCP `start_task`, or the board's New task form). The card and the
  task view show the machine, its device line (OS · CPU · GPU · RAM) and the model the agent says
  it's using, e.g. `claude · claude-haiku-4-5-20251001`.

## Lanes, moving tasks and machines

- **Your own lanes:** + Add lane on the board; each has Rename, Move left/right and Remove. Drag a card
  (or use Move to in the task panel) into Backlog, Needs you, Ready for review, Done or a lane of yours.
  Running tasks stay where the work is; when a task runs again it leaves the lane by itself.
- **Model per machine:** on Machines, click a model to make that machine use it when a task names none;
  Make default picks the AI on machines with several. A model named in the task still wins.
- **Change machine:** a task that hasn't started simply moves. Started work moves through the project's
  own git remote, and only if the machine that has it allows that:

  ```toml
  # runner.toml on the machine that has the work
  push_projects = ["shop-api"]   # or ["*"]; empty (the default) = never push
  ```

  That machine pushes just the task branch (`task/...`) to `origin`; the other machine fetches it and
  carries on with your instruction (default: run the tests and build, fix what fails, report). Agents
  still can't run `git push` themselves, and main is never pushed.
- **Guardrails per machine:** `max_usd_per_turn` (5) and `max_usd_per_day` (25) in runner.toml; scripts a
  command runs are read first and blocked if they pay, call a paid AI or create billable cloud resources
  (`script_patterns` in policy.toml). `overview` lists what was blocked in the last 24 hours.

## Phone notifications

Install the board as an app (Android Chrome: menu →
Install app; iPhone Safari: Share → Add to Home Screen, which iOS requires for push). Then tap
**Notifications** → **Turn on notifications** → **Send a test**. Each device chooses what it wants:

- **Ready for review** (on by default): a task finished.
- **Published** (on by default): the deploy hook succeeded or failed after accepting, or a
  deploy-mode task was merged (and whether the deploy ran or was skipped, and why).
- **Needs you** (off): a question, an approval, or a stopped or failed task.
- **Machines** (off): a machine with running tasks went offline, or came back and started queued
  tasks.

**In a chat instead, or as well:** Settings > Notifications > Discord and Telegram.
- Discord: paste a channel's webhook address (channel settings > Integrations > Webhooks).
- Telegram: paste the token of a bot you made with @BotFather, send the bot the code the board shows
  (in the chat or group you want), and press Link.

Each chat picks its own kinds, and has Send a test and Remove. Messages only go out: nothing written in
the chat reaches Lanely. They carry the task's title and a link, never its content. The hub keeps the
webhook address or bot token (it needs it to post), never shows it again, and only a person signed in
on the board can add or remove a chat. Test: `python scripts/chat-check.py`.

Tapping a notification opens the task (`/#/task/<id>`). Pushes go only to known push services:
Google, Apple, Mozilla and Microsoft. A device that's gone is removed automatically. The VAPID key
is created on first start and kept in the hub's database. Code:
[crates/hub/src/notify.rs](crates/hub/src/notify.rs), [crates/hub/web/sw.js](crates/hub/web/sw.js).
Push needs HTTPS or localhost. The Claude desktop app's built-in browser can't run the
notification service; the board says so.

## Hub and runner by hand, behind Cloudflare Access

`lanely up` does all of this for one PC. To run the parts yourself (see [examples/](examples/) for
runner settings):

1. Build: `cargo build --release`. The binary is `target/release/lanely` (`lanely.exe` on Windows).
2. Hub: write a `lanely.toml` with `[auth] mode = "cloudflare-access"`, your Access team (`cf_team`) and
   the application's AUD tag (`cf_aud`). Run `lanely hub --config <file>` (port 7420).
3. In Cloudflare, add a hostname or path for 7420. Give `/runner/ws` and `/api/pair` an Access
   **Bypass** policy: runners log in with their own token, and the hub checks it.
4. Runner on the PC: get a code on the board (Machines → Add machine), then
   `lanely runner pair --hub http://127.0.0.1:7420 --code … --name main --projects-root ~/Development`.
5. Choose what accepting a task does in Settings > When you accept a task, for all projects or one
   project at a time: merge into main (then, if you like, push main to `origin` and run your own
   command), push the task branch so you open the pull request yourself, or keep the branch. By
   default it only merges. Nothing is guessed from file names, and the guardrails still apply to your command.
   A project can also keep its command and filters in `.lanely/project.toml` (used when Settings has no command):
   ```toml
   [deploy]
   windows = "powershell -File deploy.ps1"      # or unix / any
   ignore  = ["**/*.md", "docs/**"]             # docs-only changes don't run it
   paths   = ["src/**", "Dockerfile"]           # optional: run it only when these change
   ```

## Tests

```powershell
cargo test
```
