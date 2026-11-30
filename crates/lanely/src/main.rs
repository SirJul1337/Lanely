//! lanely: one binary for the hub, the runner and the Claude Code hook.
mod startup;
mod up;

use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "lanely", version, about = "Your agents, your machines, one board.")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Set up and start Lanely on this PC: hub, this machine's runner, and (if you choose) a sign-in QR
    /// for your phone. The first run asks where the board should be reachable.
    Up {
        /// Where the board is reachable: local (this PC), network (home Wi-Fi) or online (https).
        #[arg(long)]
        reach: Option<String>,
        /// Folder with your projects.
        #[arg(long)]
        projects: Option<PathBuf>,
        /// This machine's name on the board.
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        /// Where Lanely keeps its settings and data (default: the OS config dir).
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Ask the setup questions again.
        #[arg(long)]
        reconfigure: bool,
        /// Don't ask; use the flags and defaults.
        #[arg(long, short)]
        yes: bool,
        /// Don't open the board in the browser.
        #[arg(long)]
        no_open: bool,
        /// Who uses the board: single (just you) or multi (people make their own accounts).
        #[arg(long)]
        accounts: Option<String>,
        /// Your own https address for this PC (e.g. a Cloudflare tunnel hostname); no tunnel is started.
        #[arg(long)]
        public_url: Option<String>,
    },
    /// Run the hub (board, API, MCP endpoint, runner gateway). Never runs agents itself.
    Hub {
        /// lanely.toml (default: ./lanely.toml if it exists)
        #[arg(long)]
        config: Option<PathBuf>,
        #[command(subcommand)]
        action: Option<HubAction>,
    },
    /// Run this machine's runner, or pair it with a hub.
    Runner {
        /// runner.toml (default: the OS config dir, e.g. %APPDATA%\lanely\runner.toml)
        #[arg(long)]
        config: Option<PathBuf>,
        #[command(subcommand)]
        action: Option<RunnerAction>,
    },
    /// Join a hub from this machine: pair with the code from the board's Machines page, then keep running.
    /// Example: lanely join https://lanely.example.com ABCD-EFGH
    Join {
        /// The hub's address, as shown on the board.
        hub: String,
        /// The pairing code from Machines > Add a machine.
        code: String,
        /// Name on the board. Default: this computer's name.
        #[arg(long)]
        name: Option<String>,
        /// Folder whose subfolders are your projects. Default: ~/Development (or dev, code, projects ...).
        #[arg(long)]
        projects: Option<PathBuf>,
        /// runner.toml to write and use (default: the OS config dir).
        #[arg(long)]
        config: Option<PathBuf>,
        /// Run in the background and start again whenever you sign in to this computer: no window to keep open.
        #[arg(long)]
        startup: bool,
    },
    /// Start this machine's runner by itself when you sign in, in the background: on, off or status.
    Startup {
        /// on | off | status
        #[arg(default_value = "status")]
        action: String,
        /// runner.toml to start it with (default: the OS config dir).
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Used by Claude Code's PreToolUse hook; not for direct use.
    Hook,
}

#[derive(Subcommand)]
enum HubAction {
    /// Create an API token (shown once), for scripts and widgets.
    Token {
        #[command(subcommand)]
        action: TokenAction,
    },
    /// Accounts on this hub: each has its own board, machines, devices and AI apps.
    Account {
        #[command(subcommand)]
        action: AccountAction,
    },
    /// The waiting list of a hub whose places are taken (`max_accounts`): who left their email address.
    /// `--remove <email>` takes one off.
    Waitlist {
        #[arg(long)]
        remove: Option<String>,
    },
}

#[derive(Subcommand)]
enum TokenAction {
    /// Create a named API token (shown once), e.g. `lanely hub token create phone`.
    Create {
        name: String,
        /// Account the token acts for (default 1, the owner).
        #[arg(long, default_value_t = 1)]
        account: i64,
    },
}

#[derive(Subcommand)]
enum AccountAction {
    /// Create an account and print a one-time sign-in link + QR code for its first device (24 hours).
    Create { name: String },
    /// List accounts with their machines and signed-in devices.
    List,
    /// A new one-time sign-in link for an existing account (24 hours), e.g. after losing a phone.
    Signin { account: i64 },
}

#[derive(Subcommand)]
enum RunnerAction {
    /// Pair with a hub using the code from the board's Machines page.
    Pair {
        #[arg(long)]
        hub: String,
        #[arg(long)]
        code: String,
        /// Name on the hub ("dell", "mac"). Default: the hostname.
        #[arg(long)]
        name: Option<String>,
        /// Folder whose subfolders are the projects.
        #[arg(long)]
        projects_root: Option<PathBuf>,
        /// Extra labels for routing, e.g. --label test-hw --label gpu
        #[arg(long = "label")]
        labels: Vec<String>,
    },
    /// Show what this runner reports to the hub (OS, CPU, RAM, GPU, agents, projects).
    Facts,
    /// The device keys this machine trusts. With any, it only does work signed by one of them.
    /// `--reset` forgets them all: the machine takes unsigned work again until it gets a new first key.
    Signers {
        #[arg(long)]
        reset: bool,
    },
}

fn main() {
    let cli = Cli::parse();
    if let Cmd::Hook = cli.cmd {
        std::process::exit(lanely_runner::hook_main());
    }
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let res: anyhow::Result<()> = rt.block_on(async move {
        match cli.cmd {
            Cmd::Up { reach, projects, name, port, dir, reconfigure, yes, no_open, accounts, public_url } => {
                up::up(up::UpArgs { dir, reach, projects, name, port, reconfigure, yes, open: !no_open, accounts, public_url }).await
            }
            Cmd::Hub { config, action } => {
                let cfg = lanely_hub::config::HubConfig::load(config.as_deref())?;
                match action {
                    Some(HubAction::Account { action }) => {
                        let base = if cfg.hub.public_url.is_empty() {
                            format!("http://{}", cfg.hub.listen.replace("0.0.0.0", "127.0.0.1"))
                        } else { cfg.hub.public_url.clone() };
                        let hub = lanely_hub::build(cfg)?;
                        let signin = |acct: i64| {
                            let code = hub.new_claim_code(acct, 24.0 * 3600.0);
                            let url = format!("{base}/claim?c={code}");
                            println!("Sign-in link for its first device (works once, for 24 hours):

  {url}
");
                            up::print_qr(&url);
                        };
                        match action {
                            AccountAction::Create { name } => {
                                let id = hub.create_account(&name)?;
                                println!("Created account {id} ({name}).");
                                signin(id);
                            }
                            AccountAction::List => {
                                for a in hub.accounts()?.as_array().cloned().unwrap_or_default() {
                                    println!("{:>4}  {:<24} {} machine(s), {} device(s)", a["id"], a["name"].as_str().unwrap_or(""), a["machines"], a["devices"]);
                                }
                            }
                            AccountAction::Signin { account } => {
                                if hub.account_name(account).is_empty() { anyhow::bail!("no account {account}"); }
                                signin(account);
                            }
                        }
                        Ok(())
                    }
                    Some(HubAction::Waitlist { remove }) => {
                        let (max, hub) = (cfg.hub.max_accounts, lanely_hub::build(cfg)?);
                        if let Some(email) = remove {
                            println!("{}", if lanely_hub::waitlist::remove(&hub, &email)? { "Removed." } else { "Not on the list." });
                            return Ok(());
                        }
                        let list = lanely_hub::waitlist::list(&hub)?;
                        println!("{} of {} places taken, {} waiting.", lanely_hub::waitlist::people(&hub),
                                 if max == 0 { "unlimited".to_string() } else { max.to_string() }, list.len());
                        for (email, _) in list {
                            println!("  {email}");
                        }
                        Ok(())
                    }
                    Some(HubAction::Token { action: TokenAction::Create { name, account } }) => {
                        let store = lanely_hub::store::Store::open(&cfg)?;
                        let t = lanely_hub::auth::create_token(&store, account, &name)?;
                        println!("{t}\n(shown once; use it as 'Authorization: Bearer <token>' or paste it into the board)");
                        Ok(())
                    }
                    None => lanely_hub::serve(cfg).await,
                }
            }
            Cmd::Runner { config, action } => match action {
                Some(RunnerAction::Pair { hub, code, name, projects_root, labels }) => {
                    let p = lanely_runner::pair(&hub, &code, name, projects_root, labels, config.as_deref()).await?;
                    println!("Paired. Config: {}\nStart it with: lanely runner{}", p.display(),
                             config.map(|c| format!(" --config {}", c.display())).unwrap_or_default());
                    Ok(())
                }
                Some(RunnerAction::Facts) => {
                    let cfg = lanely_runner::config::RunnerConfig::load(config.as_deref()).unwrap_or_default();
                    println!("{}", serde_json::to_string_pretty(&lanely_runner::facts::detect(&cfg))?);
                    Ok(())
                }
                Some(RunnerAction::Signers { reset }) => {
                    use lanely_protocol::sign::show_id;
                    let dir = lanely_runner::config::RunnerConfig::dir(config.as_deref());
                    let mut t = lanely_runner::trust::Trust::load(&dir);
                    if reset {
                        t.signers.clear();
                        t.apps.clear();
                        t.forget_keys();
                        t.save();
                        println!("Forgot every device key. Restart the runner. It takes unsigned work again, and trusts the next first key it is given.");
                    } else if t.signers.is_empty() {
                        println!("No device keys: this machine does what the hub passes on, signed or not.\nTurn signing on under Settings > Signing on the board.");
                    } else {
                        println!("This machine only does work signed by:");
                        for s in &t.signers {
                            println!("  {}  {}", show_id(&s.id), s.name);
                        }
                        println!("This machine's own key: {}", lanely_protocol::sign::key_id(&t.box_public()).map(|i| show_id(&i)).unwrap_or_default());
                        println!("Content key: {}", if t.keys().ready() { "yes, what this machine sends is sealed" } else { "not shared with this machine" });
                        if !t.apps.is_empty() {
                            println!("Apps that may work without a signature: {}", t.apps.join(", "));
                        }
                    }
                    Ok(())
                }
                None => lanely_runner::run(config).await,
            },
            Cmd::Startup { action, config } => {
                match action.as_str() {
                    "on" => {
                        lanely_runner::config::RunnerConfig::load(config.as_deref())?; // paired first
                        println!("{}", startup::on(config.as_deref())?);
                    }
                    "off" => println!("{}", startup::off()?),
                    "status" => println!("{}", startup::status()),
                    a => anyhow::bail!("lanely startup takes on, off or status (got {a})"),
                }
                Ok(())
            }
            Cmd::Join { hub, code, name, projects, config, startup } => {
                let projects = projects.unwrap_or_else(up::guess_projects_root);
                println!("Projects folder: {}", projects.display());
                lanely_runner::pair(&hub, &code, name, Some(projects), vec![], config.as_deref()).await?;
                if startup {
                    match startup::on(config.as_deref()) {
                        Ok(msg) => {
                            println!("Joined {hub}. This machine now shows up on your board.\n{msg}\nYou can close this window.");
                            return Ok(());
                        }
                        Err(e) => println!("Couldn't set Lanely up to start by itself: {e:#}\nIt runs in this window instead."),
                    }
                }
                println!("Joined {hub}. This machine now shows up on your board. Keep this window open (Ctrl+C stops it);");
                let me = std::env::current_exe().ok().and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
                    .unwrap_or_else(|| "lanely".into());
                println!("next time, start it again with: {me} runner{}\n",
                         config.as_ref().map(|c| format!(" --config {}", c.display())).unwrap_or_default());
                lanely_runner::run(config).await
            }
            Cmd::Hook => unreachable!(),
        }
    });
    if let Err(e) = res {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}
