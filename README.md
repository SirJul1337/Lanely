# Lanely

Your agents, your machines, one board. Lanely runs Claude Code, Codex and Gemini tasks on your own
computers and shows them on one board you can check from your phone.

It is one program, `lanely`, with two jobs:

- **The hub** serves the board, signs people in, and answers AI apps (Claude, ChatGPT, Cursor ...) over
  MCP. It never runs agents.
- **A runner** on each machine connects out to the hub, runs each task in its own git worktree, and
  checks every tool call against that machine's own rules.

Lanely is a v0.1 preview. [Status](#status) says what is tested and what is not.

## Contents

- [Start on one PC](#start-on-one-pc)
- [Add more machines](#add-more-machines)
- [Use it from Claude, ChatGPT and other AI apps](#use-it-from-claude-chatgpt-and-other-ai-apps)
- [Run the hub in Docker](#run-the-hub-in-docker)
- [Accounts and sign-in](#accounts-and-sign-in)
- [Working with tasks](#working-with-tasks)
- [Notifications](#notifications)
- [Running the parts by hand](#running-the-parts-by-hand)
- [Build and test](#build-and-test)
- [Status](#status)

More detail: [design and protocol](docs/DESIGN.md), [hosting a hub](docs/HOSTING.md),
[signing](docs/SIGNING.md), [encryption](docs/ENCRYPTION.md).

## Start on one PC

Get `lanely` for your system from the [latest release](https://github.com/SirJul1337/Lanely/releases/latest)
(or [build it](#build-and-test)), then:

```
lanely up
```

The first run asks three things: where the board should be reachable, your projects folder, and a
name for this PC. Then it starts the hub and this PC's runner together and pairs them. Later runs
reuse the answers; `lanely up --reconfigure` asks again.

| Choice | Who can open the board | Sign-in |
|---|---|---|
| **Only this PC** | this PC (it listens on 127.0.0.1 only) | none needed |
| **Home network** | devices on the same Wi-Fi (`http://<this PC's IP>:7420`) | QR code per device |
| **Online** | anyone with the https address: your own Tailscale Funnel if installed, else a Cloudflare quick tunnel (no account, the address changes each start) | QR code per device |

When the board is reachable from other devices, nothing is open without signing in:

- `lanely up` prints a QR code. Scanning it signs that phone in, once, within 10 minutes.
- More devices: **Settings > Account > Signed-in devices > Add a device** on any signed-in device.
- Ten wrong codes from one address lock it out for 10 minutes.
- Scripts and widgets use API tokens: `lanely hub token create <name>`.

## Add more machines

On the board, **Machines > Add a machine** shows a pairing code. Pick the machine's system (Windows,
macOS or Linux), download `lanely` for it, and run the one command it shows there, for example:

```
./lanely-linux-x86_64 join https://lanely.example.com ABCD-EFGH --startup
```

- The code works once, for 10 minutes. It can't be used to replace a machine the board already has.
- `--startup` keeps the runner going in the background with no window, and starts it again when you
  sign in to that computer (Windows: a Run entry; macOS: a LaunchAgent; Linux: a systemd user
  service). `lanely startup status` shows it and `lanely startup off` undoes it.
- Without `--startup` the runner lives in that terminal.
- It uses your projects folder (`~/Development`, `~/dev`, `~/code`, `~/projects` ...); `--projects
  <folder>` picks another.

A task for a machine that is offline waits in **Queued** and starts when the machine connects.

## Use it from Claude, ChatGPT and other AI apps

The hub's `/mcp` endpoint works with any app that speaks MCP. Add `<your hub address>/mcp` as a
connector (custom MCP server), and talk to the assistant you already use: "start a task on the Dell
with Codex", "what needs me?", "accept task 12".

- Apps on your own machine connect directly. Cloud apps (Claude.ai, ChatGPT) need the hub on HTTPS.
- The app signs in by itself with OAuth 2.1. On a signed-in device you see **"Allow <app> to use your
  Lanely board?"**. Elsewhere the page shows a code that you type under **Settings > AI apps** on a
  signed-in device.
- Tokens last an hour and refresh automatically. **Settings > AI apps > Disconnect** signs an app out.
- Every tool tells the app whether it only reads or can change things, so apps can ask you first.

Claude Code:

```
claude mcp add --transport http lanely https://lanely.example.com/mcp
```

## Run the hub in Docker

A hosted hub is the same program in a container. It needs a server with Docker, a domain whose DNS
points at that server, and ports 80 and 443 open. [docs/HOSTING.md](docs/HOSTING.md) has the details.

**The hub with HTTPS, using docker compose** (Caddy gets and renews the certificate):

```
git clone https://github.com/SirJul1337/Lanely
cd Lanely/examples/docker/hub
cp .env.example .env            # put your domain in it
docker compose up -d --build
docker compose exec hub lanely hub account create "Jane"     # prints a one-time sign-in link
```

The settings live in `.env`:

| Setting | Meaning |
|---|---|
| `LANELY_DOMAIN` | The address people open, without `https://`. |
| `LANELY_OPERATOR` | Who runs the hub, shown on its privacy page. |
| `LANELY_SIGNUP` | `invite` (default): only accounts you create. `open`: anyone can make one. |
| `LANELY_MAX_ACCOUNTS` | With open sign-up: how many accounts people may make. Then sign-up closes and the sign-in page offers a waiting list (`lanely hub waitlist`). |
| `LANELY_SMTP_URL`, `LANELY_MAIL_FROM`, `LANELY_MAIL_TO` | A mail to you when the last place is taken. |
| `LANELY_GITHUB_ID` / `_SECRET`, `LANELY_GOOGLE_ID` / `_SECRET` | "Continue with GitHub / Google". |
| `LANELY_DATABASE_URL` | PostgreSQL instead of the SQLite file in the data volume. |
| `LANELY_RELEASES` | A GitHub repository whose latest release the board's download buttons point to. |

Everything the hub keeps is in the `data` volume. Back that up.

**Without compose**, behind your own reverse proxy:

```
docker build -t lanely-hub .
docker run -d --name lanely --restart unless-stopped -p 7420:7420 -v lanely-data:/data \
  -e LANELY_PUBLIC_URL=https://lanely.example.com lanely-hub
```

**A machine in a container** takes tasks from a hub and runs the agents inside the container:

```
cd Lanely/examples/docker/runner
cp .env.example .env            # the hub's address and a pairing code
docker compose up -d --build
docker compose exec runner claude     # sign the agent in once
```

Each release also publishes both images, so you can replace `build:` with
`image: ghcr.io/sirjul1337/lanely:latest` (the hub) or `ghcr.io/sirjul1337/lanely-runner:latest`.

## Accounts and sign-in

The same program runs a hub for one person or for many. `lanely up` asks, and the container image
defaults to many:

```toml
[hub]
accounts = "multi"     # single (default): just you. multi: people make their own accounts
signup   = "open"      # multi only. open: anyone can sign up. invite: only accounts you create
max_accounts = 50      # open sign-up only: then a waiting list. 0 = no limit
public_url = "https://lanely.example.com"
```

- **single**: your machines and your tasks. Devices sign in with a QR code or a passkey.
- **multi**: each account sees only its own machines, tasks, devices and AI apps.
- **Ways to sign in:** a passkey (Face ID, a fingerprint, Windows Hello or a security key; no
  password), GitHub or Google if the hub has them set up, or a QR code from a signed-in device.
  Passkeys need HTTPS or localhost.
- **Two-step sign-in:** under **Settings > Account**, add a code from an authenticator app on top of a
  passkey, GitHub or Google. You get one-time recovery codes.
- **Delete your account:** **Settings > Account > Delete my account** removes the account and everything
  in it from the hub.

For the person who runs the hub:

```
lanely hub account create "Alice"    # an account and a 24-hour sign-in link
lanely hub account signin 2          # a new sign-in link for account 2
lanely hub account list
lanely hub waitlist                  # who is waiting for a place
```

GitHub and Google sign-in, and a home page for people who aren't signed in:

```toml
[hub]
home = "site/index.html"        # shown at / to people who aren't signed in

[auth.github]                   # OAuth app callback: <public_url>/auth/github/callback
client_id = "..."
client_secret = "..."           # or LANELY_GITHUB_SECRET
[auth.google]                   # OAuth client redirect URI: <public_url>/auth/google/callback
client_id = "..."
client_secret = "..."           # or LANELY_GOOGLE_SECRET
```

**The hub's own PC is the owner on a `single` hub**: a request straight from 127.0.0.1 needs no
sign-in. A `multi` hub never does that. If a reverse proxy on the same machine forwards to a `single`
hub without adding `X-Forwarded-For`, every visitor would look local, so set `trust_local = false`
(or `LANELY_TRUST_LOCAL=false`).

Machines can also demand that requests are signed by your own devices, and task content can be
sealed so the hub can't read it: see [docs/SIGNING.md](docs/SIGNING.md) and
[docs/ENCRYPTION.md](docs/ENCRYPTION.md).

## Working with tasks

**The board:** Backlog, Queued, In progress, Needs you, Ready for review, Done, plus lanes of your
own (+ Add lane). Start a task from the board or from an AI app, with a project, a machine, an agent
and a model if you want to choose.

**Modes:** `develop` stops in review; `deploy` merges and deploys when finished; `research` changes
nothing.

**What accepting does**, per project, in **Settings > Tasks**: merge into main (then, if you like,
push main and run your own command), push the task branch so you open the pull request yourself, or
keep the branch. By default it only merges. A project can keep its command in `.lanely/project.toml`:

```toml
[deploy]
windows = "powershell -File deploy.ps1"      # or unix / any
ignore  = ["**/*.md", "docs/**"]             # docs-only changes don't run it
paths   = ["src/**", "Dockerfile"]           # optional: run it only when these change
```

**Guardrails per machine** (`policy.toml` and `runner.toml` next to the runner):

- Hard blocks that nobody can approve: paying, creating billable cloud resources, other AI CLIs,
  `git push`, reading secrets, driving a browser.
- Everything else is allowed or asked about. Approvals come to the board or to your AI app.
- `max_usd_per_turn` (5) and `max_usd_per_day` (25). Claude Code stops a turn at the cap; Codex and
  Gemini don't report what they spend, so the caps don't count them.
- The rules read each command before it runs. They are not a sandbox: for work you don't trust, run
  the runner in a container ([examples/docker/runner](examples/docker/runner)) or as its own user.
- Without signing, a machine trusts its hub, which sends the task text and the command to run on
  accept. With [signing](docs/SIGNING.md) it only acts on what one of your own devices signed.
- The runner strips credential-like environment variables from agents.

**Models:** each machine reports its agents and their models. Click a model on **Machines** to make it
that machine's default; a model named in the task wins. Add more in `runner.toml`:

```toml
[agents.codex]
models = ["gpt-5-codex"]
default_model = "gpt-5-codex"
```

**Moving a task to another machine:** a task that hasn't started simply moves. Started work moves
through the project's own git remote, and only if the machine that has it allows that
(`push_projects = ["shop-api"]` in its `runner.toml`). Only the task branch is pushed, never main.

## Notifications

- **On your phone:** install the board as an app (Android Chrome: Install app; iPhone Safari: Share >
  Add to Home Screen), then **Settings > Notifications > Turn on notifications**. Each device picks
  what it gets: Ready for review, Published, Needs you, Machines.
- **In a chat:** **Settings > Notifications > Discord and Telegram**. Paste a Discord channel's webhook
  address, or a Telegram bot's token. Messages carry the task's title and a link, never its content.
- **In the Omarchy bar:** [integrations/omarchy](integrations/omarchy) is a widget with a lamp, Allow /
  Deny and desktop notifications.

## Running the parts by hand

`lanely up` does all of this for one PC. The parts on their own:

```
lanely hub                       # board + REST + MCP (/mcp) + runner gateway (/runner/ws), one port (7420)
lanely runner pair --hub http://127.0.0.1:7420 --code ABCD-EFGH --name main --projects-root ~/Development
lanely runner                    # this machine's runner: dials out to the hub, runs the agents
lanely runner facts              # what this machine reports (OS, CPU, RAM, GPU, agents, projects)
lanely hub token create phone    # an API token
```

The hub reads `lanely.toml` (every setting also has a `LANELY_*` environment variable, see
[docs/HOSTING.md](docs/HOSTING.md)). Runner settings are in [examples/](examples/).

With your own domain, point it at the hub's port with a tunnel or reverse proxy and don't put a login
wall in front: the hub signs people in itself, and runners and AI apps must reach `/runner/ws`,
`/mcp`, `/oauth/*` and `/api/pair`.

If you would rather have Cloudflare Access do the sign-in for a `single` hub: set `[auth] mode =
"cloudflare-access"` with your team (`cf_team`) and the application's AUD tag (`cf_aud`), and give
`/runner/ws` and `/api/pair` an Access **Bypass** policy, since runners sign in with their own token.

Every hub serves a setup guide written for AI assistants at `/setup.md`.

## Build and test

```
cargo build --release      # target/release/lanely (lanely.exe on Windows)
cargo test
```

`scripts/build-all.ps1` builds all five targets on Windows with Docker (Linux x86_64 and arm64,
macOS Intel and Apple silicon, Windows). On GitHub, pull requests run the tests, and a `v*` tag
builds the five programs and both container images and attaches them to a release.

## Status

| Area | State |
|---|---|
| Hub: board, REST, MCP tools, SQLite or PostgreSQL | works |
| Pairing, routing by machine, label, agent and project, queueing for offline machines | works |
| Worktree per task, merge on accept, what accepting does per project | works, tested end to end |
| Guardrails, remote approvals, questions and replies | works |
| Claude Code adapter | works, tested with real Claude Code |
| Codex and Gemini adapters | built, **not tested** with the real tools |
| Sign-in: QR codes, passkeys, GitHub, Google, two-step, API tokens | works |
| `cloudflare-access` and `trusted-header` sign-in | built, **not tested** |
| OAuth for AI apps | tested with a simulated app; not yet with the real Claude.ai or ChatGPT connectors |
| Phone notifications | work up to the push service; **not yet received on a real phone** |
| Start at sign-in (`--startup`) | built; starting with no window is tested on Windows, the whole command is **not yet tested** on any system |
| `lanely up` online mode (tunnel) | **not tested** |

Most testing so far was on Windows 11.

## Licence

[MIT](LICENSE).
