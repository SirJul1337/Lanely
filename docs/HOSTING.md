# Hosting a hub in a container

A hosted hub is the same `lanely` program with `accounts = "multi"`. It runs no agents: it serves the
board, signs people in, answers AI apps on `/mcp`, and holds the WebSocket each person's runner dials
out on. People who use it need no tunnel; only the hub needs a public HTTPS address.

## What the hub needs from a host

| Need | Why |
|---|---|
| One process that stays up | Runners hold a WebSocket to it. If the hub sleeps, every board and every notification stops. |
| A persistent disk at `/data` | The SQLite database (accounts, tasks, sign-ins) lives there. |
| HTTPS in front, WebSockets passed through | Passkeys and phone notifications need HTTPS; runners need `/runner/ws`. |
| No login wall in front | The hub signs people in itself. Runners and AI apps must reach `/runner/ws`, `/mcp`, `/oauth/*`, `/api/pair`. |

256 MB of memory and a fraction of a CPU are enough for a small hub.

## Run it

```
docker build -t lanely-hub .
docker run -d --name lanely --restart unless-stopped -p 7420:7420 -v lanely-data:/data \
  -e LANELY_PUBLIC_URL=https://lanely.example.com \
  -e LANELY_OPERATOR="Jane Doe, jane@example.com" \
  lanely-hub
docker exec lanely lanely hub account create "Jane"     # prints a one-time sign-in link
```

The image starts with these settings; change them with `-e`:

| Variable | In the image | Meaning |
|---|---|---|
| `LANELY_PUBLIC_URL` | (required) | The https address people open. |
| `LANELY_ACCOUNTS` | `multi` | Several people, each with their own board and machines. |
| `LANELY_SIGNUP` | `invite` | `open` lets anyone who opens the hub make an account. |
| `LANELY_MAX_ACCOUNTS` | `0` | With open sign-up: how many accounts people may make. When they are taken, sign-up closes and the sign-in page offers a waiting list (`lanely hub waitlist` shows it). `0`: no limit. |
| `LANELY_RELEASES` | | A GitHub repository (`https://github.com/owner/repo`): the board's download buttons then go to its latest release instead of the builds in the image. |
| `LANELY_SMTP_URL`, `LANELY_MAIL_FROM`, `LANELY_MAIL_TO` | | Mail to you when the last place is taken, e.g. `smtps://user:password@smtp.example.com:465`. |
| `LANELY_TRUST_LOCAL` | `false` | Requests from inside the container are not the owner. Leave it off on a hosted hub. |
| `LANELY_HOME` | `/app/site/index.html` | The page shown at `/` to people who aren't signed in. |
| `LANELY_GITHUB_ID`, `LANELY_GITHUB_SECRET` | | "Continue with GitHub" (callback `<public url>/auth/github/callback`). |
| `LANELY_GOOGLE_ID`, `LANELY_GOOGLE_SECRET` | | "Continue with Google" (redirect `<public url>/auth/google/callback`). |
| `LANELY_OPERATOR` | | Who runs the hub, shown on `/privacy`. |
| `LANELY_DATABASE_URL` | | Keep the data in PostgreSQL instead of `/data/lanely.db` (see below). |
| `LANELY_TRUSTED_PROXIES` | | The addresses of the proxies in front of the hub, separated by commas (see below). |

Builds for people's machines: run `scripts/build-all.ps1` before `docker build`, and the image carries
`dist/lanely-*` for Windows, Linux and macOS. Without `dist/`, the hub offers only its own Linux build.

Back up `/data/lanely.db` (with `sqlite3 lanely.db ".backup copy.db"`, or stop the container and copy it).

## With docker compose: the hub and HTTPS in one go

[examples/docker/hub](../examples/docker/hub) starts the hub with Caddy in front of it. Caddy gets and
renews the certificate, so the server needs nothing but Docker. Point the domain's A (and AAAA)
record at the server and open ports 80 and 443 first.

```
git clone <this repository> lanely && cd lanely/examples/docker/hub
cp .env.example .env                    # put your domain in it
docker compose up -d --build
docker compose exec hub lanely hub account create "Jane"     # prints a one-time sign-in link
```

The first build compiles Lanely and takes a few minutes. To update: `git pull`, then
`docker compose up -d --build` again. The data is in the volume `data`, the certificate in `caddy`.

A newer hub brings its database up to date by itself when it starts (SQLite and PostgreSQL alike):
there is no migration step to run. It only adds tables and columns, and there is no way back to an
older version's database, so take a backup before an update.

## A machine in a container

The same Dockerfile builds a runner (`--target runner`): a machine that takes tasks from a hub and
runs the agents inside the container. It holds git, Node and Claude Code; the build argument `AGENTS`
names the agent CLIs to install. [examples/docker/runner](../examples/docker/runner) starts one:

```
cd lanely/examples/docker/runner
cp .env.example .env                    # the hub's address and a code from Machines > Add a machine
mkdir projects                          # or point LANELY_PROJECTS_DIR at your projects
docker compose up -d --build
docker compose exec runner claude       # sign the agent in once: type /login
```

- **Projects** are the folders in `/projects`. The container works as user 1000; the folder you mount
  must be writable by that user.
- **The agent's sign-in** is kept in the volume `home`. An API key in the environment does not reach
  the agents: the runner removes keys and tokens from what it starts.
- **The pairing** (and the device keys the machine trusts, with signing on) is in the volume `config`.
  The code in `.env` is used once. To pair again, remove that volume.
- **What an agent can reach** is the container: the projects you mounted and the network. That is a
  narrower place than your own PC, and a good fit for a server that is always on.

## The database: a file, or PostgreSQL

By default the hub keeps everything in one SQLite file, `/data/lanely.db`. Set a PostgreSQL address
and it keeps its data there instead, so the container needs no disk of its own:

```
-e LANELY_DATABASE_URL="postgres://user:password@host:5432/database"
```

(or `[hub] database = "..."` in lanely.toml; the variable keeps the password out of the file).

- The tables are made on the first start. Nothing is copied from an existing SQLite file: a hub that
  switches starts empty.
- The connection uses TLS and checks the server's certificate. `?sslmode=disable` turns TLS off (only
  for a database on the same machine or a private network); `?sslmode=no-verify` keeps TLS but doesn't
  check who answers.
- The database must accept connections from where the hub runs. Keep the two close: the hub asks the
  database several things per page, and each one is a round trip.
- With PostgreSQL, `/data` only holds the downloads for people's machines.
- Tested against PostgreSQL 17 (`LANELY_TEST_PG=<container> python scripts/signing-check.py`).

## Where to run it

Any host that gives a container a persistent volume and keeps it running works: a small VPS with
Docker, Fly.io with a volume, Railway, Render, a home server. Put Cloudflare (proxied DNS or a tunnel)
in front for HTTPS if the host doesn't provide it.

### A rented server (Hetzner and the like)

A server at a fixed monthly price is the simplest home for a hub: it stays up, it has a real disk,
and the compose example above is the whole setup.

- **Size.** The hub runs in 256 MB. What needs room is building the image on the server: take 4 GB of
  memory for that, or build the image elsewhere and push it to a registry. x86 and Arm both work.
- **DNS.** At your domain's registrar, an A record to the server's IPv4 address and an AAAA record to
  its IPv6 address. Nothing else is needed; mail for the domain can stay where it is.
- **Firewall.** Allow 22 (ssh), 80 and 443 (TCP) and 443 (UDP) in the provider's firewall. Use the
  provider's firewall, not `ufw` on the server: Docker opens published ports past `ufw`. The hub's own
  port 7420 is not published.
- **Database.** Keep the default file in the data volume. PostgreSQL at another provider makes every
  page slower; if you want PostgreSQL, run it on the same server.
- **Backups.** Turn on the provider's server backups, or copy `lanely.db` off the server on a schedule.
- **A runner on the same server** works (it is its own container) and gives you a machine that is
  always on. It needs more: 4 GB of memory or more, depending on what your projects build.

**Cloudflare Containers do not fit as they are** (checked against their documentation on 2026-11-29):

- The disk is temporary. Each start gets a fresh disk from the image, so the database would be lost.
  There is no persistent volume; their answers are Durable Object storage, snapshots (beta) or R2
  through FUSE.
- A container stops after it has been idle, at most 6 hours, and Cloudflare restarts hosts without a
  schedule. There is no always-on mode.

With `LANELY_DATABASE_URL` the temporary disk no longer loses data. What remains is that a container
there stops when idle and is restarted without notice: every machine's connection drops and comes
back, and the board is away meanwhile.

## A proxy in front of the hub

The hub limits wrong codes per visitor address. It only believes a proxy about who the visitor is when
the proxy is listed in `[auth] trusted_proxies` (default: the hub's own machine, which covers
cloudflared and a reverse proxy on the same host). In a container the platform's router has another
address: list it (`LANELY_TRUSTED_PROXIES`), or every visitor counts as that one address. The compose
example gives Caddy a fixed address for this.

## Before letting strangers in

`LANELY_SIGNUP=open` makes the hub a service for people you don't know. Two things to know first:

- **Without signing, the person who runs the hub can start tasks on every connected machine.** Each
  machine's own rules (`policy.toml`) still apply, and its hard blocks can't be approved by anyone,
  but the hub is trusted to say "this person asked for this task". Each account can turn that trust
  off: Settings > Signing ([SIGNING.md](SIGNING.md)). Tell the people who use your hub to turn it on.
- **The hub stores task text, messages, diffs and logs** for every account, readable by whoever runs
  it unless the account turns on Encryption (Settings > Signing, [ENCRYPTION.md](ENCRYPTION.md)). Then
  the hub, and whatever database it uses, hold only ciphertext for task content. Titles, project and
  machine names, status and thoughts stay readable.
