//! The hub's core: connected runners, routing, the outbox for offline machines, and every task
//! operation (used by both the MCP tools and the board's REST API). The hub never runs agents: it
//! only sends intents to runners and records what they report.
//!
//! Accounts: every task, machine, thought, device, token and notification belongs to one account,
//! and every operation takes the account it acts for (`acct`). A self-hosted hub is account 1 (the
//! owner). A runner can only see and change its own account's tasks that were sent to it.
use crate::config::HubConfig;
use crate::signing::By;
use crate::store::{now, random_token, sha256_hex, Store};
use lanely_protocol::*;
use lanely_protocol::sign;
use crate::db::{params, OptionalExtension};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc::UnboundedSender;

/// Live updates: (account, what changed) for every open board. Boards then fetch what they show.
pub fn bus() -> &'static tokio::sync::broadcast::Sender<(Acct, &'static str)> {
    static B: std::sync::OnceLock<tokio::sync::broadcast::Sender<(Acct, &'static str)>> = std::sync::OnceLock::new();
    B.get_or_init(|| tokio::sync::broadcast::channel(256).0)
}

pub fn changed(acct: Acct, what: &'static str) {
    let _ = bus().send((acct, what));
}

/// The account a request or a runner acts for.
pub type Acct = i64;
/// The first account; on a self-hosted hub, the person who runs it.
pub const OWNER: Acct = 1;

pub struct Conn {
    pub conn_id: u64,
    pub acct: Acct,
    pub name: String,
    pub tx: UnboundedSender<Msg>,
    pub facts: MachineFacts,
    pub connected: f64,
}

/// Runners and outbox entries are keyed by account and machine name, so two accounts can both have
/// a machine called "main".
pub fn mkey(acct: Acct, name: &str) -> String {
    format!("{acct}:{name}")
}

/// A frame as this runner can read it: older runners don't know signed frames, so they get the frame
/// alone (and, having no keys, do it as before).
fn for_runner(signing: bool, msg: Msg) -> Msg {
    match msg {
        Msg::Authorized { msg, .. } if !signing => *msg,
        m => m,
    }
}

/// The task a frame is about, signed or not.
fn frame_task(v: &Value) -> Option<i64> {
    let v = if v["type"] == "authorized" { &v["msg"] } else { v };
    v["task"]["id"].as_i64().or(v["task_id"].as_i64())
}

pub struct Hub {
    pub cfg: HubConfig,
    pub store: Arc<Store>,
    pub notifier: Arc<crate::notify::Notifier>,
    pub auth: Arc<crate::auth::Auth>,
    pub runners: Mutex<HashMap<String, Conn>>,
    /// Machine pairing codes -> (expiry, account).
    pub pair_codes: Mutex<HashMap<String, (f64, Acct)>>,
    /// Failed sign-in attempts per client address, for a simple lockout.
    pub claim_failures: Mutex<HashMap<String, (u32, f64)>>,
    next_conn: AtomicU64,
}

#[derive(Debug)]
pub struct UserError(pub String);

impl std::fmt::Display for UserError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for UserError {}

/// The longest text one task, message or agent reply may carry, in bytes.
const MAX_TEXT: usize = 200_000;
/// How many tasks that aren't done, and how many thoughts, one account may hold.
const MAX_OPEN_TASKS: i64 = 500;
const MAX_THOUGHTS: i64 = 5000;

/// `s`, cut to at most `max` bytes at a character boundary.
fn clip(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) { end -= 1; }
    format!("{}\n[cut here: the rest was too long to keep]", &s[..end])
}

pub fn user_err<T>(msg: impl Into<String>) -> anyhow::Result<T> {
    Err(UserError(msg.into()).into())
}

pub const STAGES: &[(&str, &str)] = &[
    ("queued", "Queued"),
    ("in_progress", "In progress"),
    ("needs_you", "Needs you"),
    ("review", "Ready for review"),
    ("done", "Done"),
];

impl Hub {
    pub fn new(cfg: HubConfig, store: Store) -> anyhow::Result<Arc<Self>> {
        let auth = crate::auth::Auth::new(cfg.auth.clone(), cfg.hub.trusts_local());
        let store = Arc::new(store);
        let notifier = crate::notify::Notifier::new(&store, &cfg.hub.public_url)?;
        // Task changes that are news become phone notifications, to that account's devices only.
        let (n, st) = (notifier.clone(), Arc::downgrade(&store));
        let _ = store.on_change.set(Box::new(move |old, new| {
            if let (Some((kind, title, body)), Some(st)) = (crate::notify::classify(old, new), st.upgrade()) {
                let id = new["id"].as_i64().unwrap_or(0);
                let acct = new["account_id"].as_i64().unwrap_or(OWNER);
                n.send(&st, acct, kind, &seal::redact(&title), &seal::redact(&body), &format!("/#/task/{id}"), &format!("task-{id}"), None);
            }
        }));
        Ok(Arc::new(Self {
            cfg,
            store,
            notifier,
            auth,
            runners: Mutex::new(HashMap::new()),
            pair_codes: Mutex::new(HashMap::new()),
            claim_failures: Mutex::new(HashMap::new()),
            next_conn: AtomicU64::new(1),
        }))
    }

    /// A phone notification that isn't about one task's stage (e.g. machines).
    pub fn notify(&self, acct: Acct, kind: &str, title: &str, body: &str, url: &str, tag: &str) {
        self.notifier.send(&self.store, acct, kind, title, body, url, tag, None);
    }

    pub fn online(&self, acct: Acct, machine: &str) -> bool {
        self.runners.lock().unwrap().contains_key(&mkey(acct, machine))
    }

    /// Send a frame to a machine now, or keep it in the outbox until the machine reconnects.
    pub fn send(&self, acct: Acct, machine: &str, msg: Msg) -> anyhow::Result<bool> {
        let key = mkey(acct, machine);
        if let Some(c) = self.runners.lock().unwrap().get(&key) {
            if c.tx.send(for_runner(c.facts.signing, msg.clone())).is_ok() {
                return Ok(true);
            }
        }
        self.store.outbox_push(&key, &serde_json::to_value(&msg)?)?;
        Ok(false)
    }

    /// Tasks of one account (the clause must not use `?` for anything but `args`).
    fn tasks(&self, acct: Acct, clause: &str, args: &[&dyn crate::db::ToVal]) -> anyhow::Result<Vec<Value>> {
        self.store.tasks_where(&format!("account_id={acct} AND {clause}"), args)
    }

    // ================================================================== accounts

    pub fn create_account(&self, name: &str) -> anyhow::Result<Acct> {
        let name: String = name.trim().chars().take(60).collect();
        if name.is_empty() {
            return user_err("account name is empty");
        }
        let id = self.store.with(|db| {
            // A number is never handed out twice. SQLite would give the newest account's number to the next
            // person once that account is deleted, and anything still pointing at the old number (a sign-in
            // half way through, a token in a log) would then point at a stranger. PostgreSQL counts on by itself.
            let id = if db.is_postgres() {
                db.insert("INSERT INTO accounts(name, created) VALUES(?,?)", params![name, now()])?
            } else {
                let last: i64 = db.query_row("SELECT value FROM meta WHERE key='last_account_id'", (), |r| r.get::<_, String>(0))
                    .ok().and_then(|v| v.parse().ok()).unwrap_or(0);
                let top: i64 = db.query_row("SELECT COALESCE(MAX(id), 0) FROM accounts", (), |r| r.get(0))?;
                let id = last.max(top) + 1;
                db.execute("INSERT INTO accounts(id, name, created) VALUES(?,?,?)", params![id, name, now()])?;
                db.execute("INSERT OR REPLACE INTO meta(key, value) VALUES('last_account_id', ?)", params![id.to_string()])?;
                id
            };
            db.execute("INSERT OR IGNORE INTO backlogs(account_id, name, description, created) VALUES(?, 'inbox', 'Unsorted thoughts', ?)",
                       params![id, now()])?;
            Ok(id)
        })?;
        // the account that takes the last place tells whoever runs the hub
        crate::waitlist::account_created(self);
        Ok(id)
    }

    /// A new account for someone signing up by themselves: the check for a free place and the new account
    /// happen as one step, so several people finishing at once can't go past the limit.
    pub fn signup_account(&self, name: &str) -> anyhow::Result<Acct> {
        static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
        let _held = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        if !self.signup_open() {
            return user_err(crate::waitlist::refusal(self));
        }
        self.create_account(name)
    }

    pub fn accounts(&self) -> anyhow::Result<Value> {
        Ok(json!(self.store.with(|db| {
            let mut st = db.prepare("SELECT a.id, a.name, a.created, \
                (SELECT COUNT(*) FROM machines m WHERE m.account_id=a.id AND m.revoked=0), \
                (SELECT COUNT(*) FROM devices d WHERE d.account_id=a.id AND d.revoked=0) FROM accounts a ORDER BY a.id")?;
            let rows = st.query_map((), |r| Ok(json!({"id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?,
                "created": r.get::<_, Option<f64>>(2)?, "machines": r.get::<_, i64>(3)?, "devices": r.get::<_, i64>(4)?})))?;
            rows.collect::<Result<Vec<_>, _>>()
        })?))
    }

    /// Can people make their own accounts here?
    pub fn signup_open(&self) -> bool {
        self.cfg.hub.accounts == "multi" && self.cfg.hub.signup == "open" && !crate::waitlist::full(self)
    }

    /// A signed-in browser or phone for an account. Returns the session secret for the cookie.
    pub fn new_session(&self, acct: Acct, name: &str) -> anyhow::Result<String> {
        let secret = random_token(32);
        let name: String = name.chars().take(60).collect();
        self.notify(acct, "access", "New sign-in", &format!("{} signed in to your board. Not you? Sign it out in Settings.",
                    if name.is_empty() { "A device" } else { name.as_str() }), "/#/settings", "signin");
        self.store.with(|db| {
            db.execute("INSERT INTO devices(account_id, name, hash, created, last_seen) VALUES(?,?,?,?,?)",
                       params![acct, if name.is_empty() { "Device".to_string() } else { name }, sha256_hex(&secret), now(), now()])?;
            Ok(())
        })?;
        Ok(secret)
    }

    /// The account's board preferences (e.g. what the side bar shows for each machine).
    pub fn prefs(&self, acct: Acct) -> anyhow::Result<Value> {
        let s: Option<String> = self.store.with(|db| db.query_row("SELECT prefs FROM accounts WHERE id=?", [acct], |r| r.get(0)).optional())?;
        Ok(s.and_then(|s| serde_json::from_str(&s).ok()).filter(|v: &Value| v.is_object()).unwrap_or_else(|| json!({})))
    }

    /// What accepting a task in `project` does: the project's own setting, else the account's default
    /// ("*"), else merge into main and nothing more.
    pub fn accept_plan(&self, acct: Acct, project: &str) -> AcceptPlan {
        let p = self.prefs(acct).unwrap_or_default();
        let a = &p["accept"];
        let v = if a[project].is_object() { &a[project] } else { &a["*"] };
        let merge = match v["merge"].as_str().unwrap_or("main") { m @ ("keep" | "push_branch") => m, _ => "main" };
        AcceptPlan { merge: merge.into(), push: merge == "main" && v["push"].as_bool().unwrap_or(false),
                     command: if merge == "main" { v["command"].as_str().unwrap_or("").trim().chars().take(500).collect() } else { String::new() } }
    }

    /// Merge preferences in (top-level keys replace; null removes one). Kept small.
    pub fn set_prefs(&self, acct: Acct, changes: &Value) -> anyhow::Result<Value> {
        let Some(ch) = changes.as_object() else { return user_err("send an object") };
        let mut p = self.prefs(acct)?;
        for (k, v) in ch {
            if v.is_null() { p.as_object_mut().unwrap().remove(k); } else { p[k.as_str()] = v.clone(); }
        }
        let text = p.to_string();
        if text.len() > 8_000 {
            return user_err("preferences are too big");
        }
        self.store.with(|db| db.execute("UPDATE accounts SET prefs=? WHERE id=?", params![text, acct]))?;
        Ok(p)
    }

    /// Delete an account and everything in it: its tasks and their history, thoughts, machines, lanes and
    /// labels, signed-in devices, passkeys, linked sign-ins, tokens, connected AI apps, notification
    /// addresses and keys. Its machines are cut off at once. The hub's own account can't be deleted.
    pub fn delete_account(&self, acct: Acct) -> anyhow::Result<()> {
        if acct == OWNER {
            return user_err("This is the hub's own account. It can't be deleted.");
        }
        self.store.with(|db| {
            let tx = db.unchecked_transaction()?;
            let own_tasks = "(SELECT id FROM tasks WHERE account_id=?)";
            for t in ["events", "approvals", "task_auth"] {
                tx.execute(&format!("DELETE FROM {t} WHERE task_id IN {own_tasks}"), [acct])?;
            }
            tx.execute("DELETE FROM outbox WHERE machine LIKE ?", [format!("{acct}:%")])?;
            for t in ["tasks", "thoughts", "backlogs", "machines", "lanes", "task_labels", "tokens", "devices", "claim_codes",
                      "passkeys", "identities", "oauth_codes", "oauth_tokens", "push_subs", "chat_dests",
                      "signers", "trust_log", "content_keys", "key_wraps", "totp", "totp_codes"] {
                tx.execute(&format!("DELETE FROM {t} WHERE account_id=?"), [acct])?;
            }
            tx.execute("DELETE FROM accounts WHERE id=?", [acct])?;
            tx.commit()
        })?;
        // cut the machines' live connections, and codes that would still lead into the account
        let mine = format!("{acct}:");
        self.runners.lock().unwrap().retain(|k, _| !k.starts_with(&mine));
        self.pair_codes.lock().unwrap().retain(|_, (_, a)| *a != acct);
        // and every sign-in or approval that is half way through and still names it
        crate::oauth::forget_account(acct);
        crate::passkey::forget_account(acct);
        crate::social::forget_account(acct);
        tracing::info!("account {acct} deleted by its owner");
        changed(acct, "task");
        Ok(())
    }

    pub fn account_name(&self, acct: Acct) -> String {
        self.store.with(|db| db.query_row("SELECT name FROM accounts WHERE id=?", [acct], |r| r.get::<_, String>(0)).optional())
            .ok().flatten().unwrap_or_default()
    }

    // ================================================================== pairing & connections

    pub fn new_pair_code(&self, acct: Acct) -> String {
        use rand::Rng;
        const A: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        let mut r = rand::thread_rng();
        let mut s = String::new();
        for i in 0..8 {
            if i == 4 {
                s.push('-');
            }
            s.push(A[r.gen_range(0..A.len())] as char);
        }
        let mut codes = self.pair_codes.lock().unwrap();
        codes.retain(|_, (exp, _)| *exp > now());
        codes.insert(s.clone(), (now() + 600.0, acct));
        s
    }

    // ================================================================== device sign-in (QR)

    /// A one-time sign-in code for `acct`, valid for `ttl` seconds. Scanning the QR (which holds
    /// `/claim?c=<code>`) signs that phone or browser in to that account. Stored in the database, so
    /// the CLI can make the first one for a new account.
    pub fn new_claim_code(&self, acct: Acct, ttl: f64) -> String {
        new_claim_code(&self.store, acct, ttl)
    }

    /// Too many wrong sign-in codes from one address: refuse for 10 minutes.
    pub fn claim_locked(&self, who: &str) -> bool {
        self.locked(who, 10)
    }

    /// The lockout behind every guessable code (sign-in, pairing, AI app codes): `key` has `max` or
    /// more wrong tries in the last 10 minutes.
    pub fn locked(&self, key: &str, max: u32) -> bool {
        let f = self.claim_failures.lock().unwrap();
        matches!(f.get(key), Some((n, until)) if *n >= max && *until > now())
    }

    /// Count a wrong try for `key` (see `locked`).
    pub fn note_failure(&self, key: &str) {
        let mut f = self.claim_failures.lock().unwrap();
        f.retain(|_, (_, until)| *until > now());
        let e = f.entry(key.to_string()).or_insert((0, 0.0));
        e.0 += 1;
        e.1 = now() + 600.0;
    }

    /// Exchange a one-time code for a device session. Returns the session secret for the cookie.
    pub fn claim(&self, code: &str, device_name: &str, who: &str) -> anyhow::Result<String> {
        let hash = sha256_hex(code);
        let acct: Option<Acct> = self.store.with(|db| {
            let a = db.query_row("SELECT account_id FROM claim_codes WHERE hash=? AND expires>?", params![hash, now()],
                                 |r| r.get::<_, i64>(0)).optional()?;
            db.execute("DELETE FROM claim_codes WHERE hash=? OR expires<=?", params![hash, now()])?;
            Ok(a)
        })?;
        let Some(acct) = acct else {
            self.note_failure(who);
            return user_err("This sign-in code is wrong, used or expired. Make a new one on a signed-in device or with `lanely up`.");
        };
        self.claim_failures.lock().unwrap().remove(who);
        self.new_session(acct, device_name)
    }

    pub fn devices(&self, acct: Acct) -> anyhow::Result<Value> {
        Ok(json!(self.store.with(|db| {
            let mut st = db.prepare("SELECT id, name, created, last_seen FROM devices WHERE account_id=? AND revoked=0 ORDER BY last_seen DESC")?;
            let rows = st.query_map([acct], |r| Ok(json!({"id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?,
                "created": r.get::<_, f64>(2)?, "last_seen": r.get::<_, Option<f64>>(3)?})))?;
            rows.collect::<Result<Vec<_>, _>>()
        })?))
    }

    pub fn revoke_device(&self, acct: Acct, id: i64) -> anyhow::Result<Value> {
        let n = self.store.with(|db| db.execute("UPDATE devices SET revoked=1 WHERE id=? AND account_id=?", params![id, acct]))?;
        if n == 0 {
            return user_err(format!("No device {id}"));
        }
        Ok(json!({"id": id, "revoked": true}))
    }

    /// A runner exchanges a one-time pairing code for its machine token (in the code's account).
    pub fn pair(&self, code: &str, name: &str) -> anyhow::Result<Value> {
        self.pair_inner(code, name, false)
    }

    /// The hub's own computer setting its runner up again (`lanely up` after its key was lost): done on
    /// that computer by whoever runs the hub, so it may take the machine's place.
    pub fn pair_again(&self, code: &str, name: &str) -> anyhow::Result<Value> {
        self.pair_inner(code, name, true)
    }

    fn pair_inner(&self, code: &str, name: &str, replace: bool) -> anyhow::Result<Value> {
        let code = code.trim().to_ascii_uppercase();
        let wrong = || user_err("pairing code is wrong or expired (codes last 10 minutes and work once)");
        let acct = match self.pair_codes.lock().unwrap().get(&code) {
            Some((exp, acct)) if *exp > now() => *acct,
            _ => return wrong(),
        };
        let name = clean_name(name);
        if name.is_empty() {
            return user_err("machine name is empty");
        }
        // A code never replaces a machine the account already has: whoever holds one could otherwise take a
        // machine's name, cut the real one off and get its tasks. The code stays good for another name.
        let taken: bool = self.store.with(|db| db.query_row("SELECT COUNT(*) FROM machines WHERE account_id=? AND name=? AND revoked=0",
            params![acct, name], |r| r.get::<_, i64>(0)))? > 0;
        if taken && !replace {
            return user_err(format!("This board already has a machine called {name}. Give this one another name with --name <name>,                                      or remove the old one under Machines first if this is that machine set up again."));
        }
        // the code is used up now (once), and only by whoever got this far first
        if self.pair_codes.lock().unwrap().remove(&code).is_none() {
            return wrong();
        }
        let token = format!("thr_{}", random_token(32));
        self.store.with(|db| {
            db.execute(
                "INSERT INTO machines(account_id, name, token_hash, created, revoked) VALUES(?,?,?,?,0) \
                 ON CONFLICT(account_id, name) DO UPDATE SET token_hash=excluded.token_hash, revoked=0",
                params![acct, name, sha256_hex(&token), now()],
            )?;
            Ok(())
        })?;
        self.notify(acct, "access", &format!("New machine: {name}"),
                    &format!("{name} was paired with your board. Not you? Remove it under Machines."), "/#/machines", &format!("machine-new-{name}"));
        changed(acct, "machine");
        // an account that signs its requests: the new machine trusts these device keys from the start
        Ok(json!({"machine": name, "token": token, "signers": self.signers(acct, "active")}))
    }

    /// Called for a runner's `hello`. Returns (account, machine name, conn id).
    /// Rename a machine. Its tasks, queued frames and live connection follow; the runner keeps its token.
    pub fn rename_machine(&self, acct: Acct, by: &By, old: &str, new: &str) -> anyhow::Result<Value> {
        let new = clean_name(new);
        if new.is_empty() {
            return user_err("Use letters, numbers, - or _ for the name.");
        }
        if new.len() > 40 {
            return user_err("Keep the name under 40 characters.");
        }
        if new == old {
            return Ok(json!({"name": new}));
        }
        // the machine checks signed requests against its name, so it is told its new one (signed, when the account signs)
        let frame = self.gate(acct, by, old, Msg::MachineName { name: new.clone() })?;
        let found = self.store.with(|db| {
            let exists: bool = db.query_row("SELECT COUNT(*) FROM machines WHERE account_id=? AND name=?", params![acct, new], |r| r.get::<_, i64>(0))? > 0;
            if exists {
                return Ok(None);
            }
            let tx = db.unchecked_transaction()?;
            let n = tx.execute("UPDATE machines SET name=? WHERE account_id=? AND name=? AND revoked=0", params![new, acct, old])?;
            if n == 0 {
                return Ok(Some(false));
            }
            tx.execute("UPDATE tasks SET machine=? WHERE account_id=? AND machine=?", params![new, acct, old])?;
            tx.execute("UPDATE outbox SET machine=? WHERE machine=?", params![mkey(acct, &new), mkey(acct, old)])?;
            tx.commit()?;
            Ok(Some(true))
        })?;
        match found {
            None => return user_err(&format!("You already have a machine called {new}.")),
            Some(false) => return user_err(&format!("No machine called {old}.")),
            Some(true) => {}
        }
        // A connected runner carries on under its new name.
        {
            let mut r = self.runners.lock().unwrap();
            if let Some(mut c) = r.remove(&mkey(acct, old)) {
                c.name = new.clone();
                r.insert(mkey(acct, &new), c);
            }
        }
        let knows = self.store.machines(acct)?.iter().find(|m| m["name"] == new.as_str()).map(|m| m["facts"]["signing"].as_bool().unwrap_or(false)).unwrap_or(false);
        if knows {
            self.send(acct, &new, frame)?;
        }
        tracing::info!("machine {old} renamed to {new} (account {acct})");
        Ok(json!({"name": new}))
    }

    /// Remove a machine (exact name). Refused while it has work in hand. Its key stops working at once.
    pub fn remove_machine(&self, acct: Acct, name: &str) -> anyhow::Result<Value> {
        let exists = self.store.machines(acct)?.iter().any(|m| m["name"] == name);
        if !exists {
            return user_err(format!("No machine called {name}"));
        }
        let busy = self.tasks(acct, "machine=? AND stage<>'done' AND status IN ('queued','running','needs_approval','accepting')", &[&name])?;
        if let Some(t) = busy.first() {
            return user_err(format!("{name} has work in hand (task #{}: {}). Stop it or move it to another machine first.",
                                    t["id"], t["title"].as_str().unwrap_or("")));
        }
        self.store.with(|db| {
            db.execute("DELETE FROM machines WHERE account_id=? AND name=?", params![acct, name])?;
            db.execute("DELETE FROM outbox WHERE machine=?", [mkey(acct, name)])?;
            Ok(())
        })?;
        // cut the live connection: its session notices the machine is gone and closes
        self.runners.lock().unwrap().remove(&mkey(acct, name));
        tracing::info!("machine {name} removed (account {acct})");
        changed(acct, "machine");
        Ok(json!({"removed": name}))
    }

    /// A connected machine's current name (it can be renamed while connected). None once the machine
    /// is removed or paired again with a new key: `token_hash` must still be the one it connected with,
    /// so an old connection can never speak for a machine that took over its row or its name.
    pub fn machine_name(&self, acct: Acct, id: i64, token_hash: &str) -> Option<String> {
        self.store.with(|db| db.query_row("SELECT name FROM machines WHERE id=? AND account_id=? AND token_hash=? AND revoked=0",
            params![id, acct, token_hash], |r| r.get::<_, String>(0)).optional()).ok().flatten()
    }

    pub fn connect(&self, token: &str, facts: MachineFacts, tx: UnboundedSender<Msg>) -> anyhow::Result<(Acct, String, u64, i64)> {
        let Some((id, name, acct)) = self.store.machine_by_token(&sha256_hex(token))? else {
            return user_err("unknown or revoked runner token; pair the machine again");
        };
        let conn_id = self.next_conn.fetch_add(1, Ordering::Relaxed);
        self.store.with(|db| {
            db.execute("UPDATE machines SET facts=?, last_seen=? WHERE id=?",
                       params![serde_json::to_string(&facts).unwrap(), now(), id])?;
            Ok(())
        })?;
        let _ = tx.send(Msg::Welcome { machine_id: id });
        // the account's device keys first, so signed work that waited for this machine can be checked
        if facts.signing {
            for f in self.trust_frames(acct) {
                let _ = tx.send(f);
            }
            if let Some(f) = self.key_frame(acct, &facts.box_key) {
                let _ = tx.send(f);
            }
        }
        let key = mkey(acct, &name);
        for f in self.store.outbox_take(&key)? {
            if let Ok(m) = serde_json::from_value::<Msg>(f) {
                let _ = tx.send(for_runner(facts.signing, m));
            }
        }
        self.runners.lock().unwrap().insert(key, Conn { conn_id, acct, name: name.clone(), tx, facts, connected: now() });
        // tasks that were waiting for this machine are now on their way
        let queued = self.tasks(acct, "machine=? AND stage='queued'", &[&name])?;
        for t in &queued {
            let id = t["id"].as_i64().unwrap();
            self.store.set_task(id, &[("needs", json!(""))])?;
            self.store.event(id, "status", &format!("{name} is online: task sent to it"), None)?;
        }
        if !queued.is_empty() {
            let titles: Vec<&str> = queued.iter().filter_map(|t| t["title"].as_str()).collect();
            self.notify(acct, "machines", &format!("{name} is online"),
                        &format!("Started {} queued task(s): {}", queued.len(), titles.join(", ")),
                        "/#/machines", &format!("machine-{name}"));
        }
        self.assign_unrouted(acct)?;
        tracing::info!("runner {name} (account {acct}) connected");
        changed(acct, "machine");
        Ok((acct, name, conn_id, id))
    }

    pub fn disconnect(&self, acct: Acct, name: &str, conn_id: u64) {
        let key = mkey(acct, name);
        let mut r = self.runners.lock().unwrap();
        if r.get(&key).map(|c| c.conn_id) == Some(conn_id) {
            r.remove(&key);
            drop(r);
            tracing::info!("runner {name} (account {acct}) disconnected");
            changed(acct, "machine");
            let active = self.active_on(acct, name);
            if active > 0 {
                self.notify(acct, "machines", &format!("{name} went offline"),
                            &format!("{active} task(s) were running there. They keep running on the machine; updates arrive when it is back."),
                            "/#/machines", &format!("machine-{name}"));
            }
        }
    }

    pub fn heartbeat(&self, acct: Acct, name: &str) {
        let _ = self.store.with(|db| db.execute("UPDATE machines SET last_seen=? WHERE account_id=? AND name=?", params![now(), acct, name]));
    }

    // ================================================================== routing

    /// Resolve a machine the user named ("the dell", "Dell", "dell-xps") to one of their machines.
    pub fn resolve_machine(&self, acct: Acct, want: &str) -> anyhow::Result<String> {
        let w = clean_name(want.trim().trim_start_matches("the "));
        let names: Vec<String> = self.store.machines(acct)?.iter().filter_map(|m| m["name"].as_str().map(String::from)).collect();
        if let Some(n) = names.iter().find(|n| n.eq_ignore_ascii_case(&w)) {
            return Ok(n.clone());
        }
        let hits: Vec<&String> = names.iter().filter(|n| n.to_lowercase().contains(&w) || w.contains(&n.to_lowercase())).collect();
        match hits.as_slice() {
            [one] => Ok((*one).clone()),
            [] => user_err(format!("No machine called '{want}'. Known: {}", if names.is_empty() { "none yet".into() } else { names.join(", ") })),
            many => user_err(format!("'{want}' matches several machines: {}", many.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", "))),
        }
    }

    fn active_on(&self, acct: Acct, machine: &str) -> usize {
        self.tasks(acct, "machine=? AND stage IN ('in_progress','needs_you') AND status IN ('queued','running','needs_approval')", &[&machine])
            .map(|v| v.len())
            .unwrap_or(0)
    }

    /// Pick one of the account's online machines that has the agent, all the labels and the project.
    pub fn pick_machine(&self, acct: Acct, project: &str, agent: &str, labels: &[String], create_project: bool) -> Option<String> {
        let runners = self.runners.lock().unwrap();
        let mut fits: Vec<&Conn> = runners
            .values()
            .filter(|c| c.acct == acct)
            .filter(|c| agent.is_empty() || c.facts.agents.iter().any(|a| a.id == agent))
            .filter(|c| labels.iter().all(|l| c.facts.labels.iter().any(|x| x.eq_ignore_ascii_case(l))))
            .filter(|c| create_project || c.facts.projects.iter().any(|p| p.eq_ignore_ascii_case(project)))
            .collect();
        fits.sort_by_key(|c| (self.active_on(acct, &c.name) * 100 / c.facts.max_parallel.max(1), c.name.clone()));
        fits.first().map(|c| c.name.clone())
    }

    fn spec(&self, t: &Value) -> TaskSpec {
        TaskSpec {
            id: t["id"].as_i64().unwrap(),
            title: t["title"].as_str().unwrap_or("").into(),
            project: t["project"].as_str().unwrap_or("").into(),
            prompt: t["prompt"].as_str().unwrap_or("").into(),
            mode: Mode::parse(t["mode"].as_str().unwrap_or("")).unwrap_or_default(),
            agent: t["agent"].as_str().unwrap_or("").into(),
            model: t["want_model"].as_str().filter(|m| !m.is_empty()).map(String::from),
            session_id: t["session_id"].as_str().map(String::from),
            create_project: t["create_project"].as_bool().unwrap_or(false),
            handoff_branch: None,
        }
    }

    /// Route a queued task and send it. Returns the machine, or None if nothing fits yet.
    fn route_and_send(&self, acct: Acct, t: &Value) -> anyhow::Result<Option<String>> {
        let id = t["id"].as_i64().unwrap();
        let want = t["want_machine"].as_str().unwrap_or("");
        let labels: Vec<String> = serde_json::from_value(t["labels"].clone()).unwrap_or_default();
        let machine = if !want.is_empty() {
            Some(want.to_string())
        } else {
            self.pick_machine(acct, t["project"].as_str().unwrap_or(""), t["agent"].as_str().unwrap_or(""), &labels,
                              t["create_project"].as_bool().unwrap_or(false))
                // the default machine, if it still exists under that name (it can be renamed on the board)
                .or_else(|| Some(self.cfg.hub.default_machine.clone()).filter(|m| !m.is_empty() && acct == OWNER
                    && self.store.machines(acct).map(|v| v.iter().any(|x| x["name"] == m.as_str())).unwrap_or(false)))
        };
        let Some(m) = machine else { return Ok(None) };
        self.store.set_task(id, &[("machine", json!(m))])?;
        let mut spec = self.spec(t);
        self.apply_machine_defaults(acct, &m, &mut spec);
        let online = self.send(acct, &m, self.with_task_auth(id, Msg::TaskAssign { task: spec }))?;
        if online {
            self.store.event(id, "status", &format!("sent to {m}"), None)?;
        } else {
            self.store.set_task(id, &[("stage", json!("queued")), ("status", json!("queued")),
                                      ("needs", json!(format!("Waiting for {m} to come online")))])?;
            self.store.event(id, "status", &format!("{m} is offline: queued until it connects"), None)?;
        }
        Ok(Some(m))
    }

    /// Tasks that had no machine yet (nothing fit): try again, e.g. after a runner connects.
    pub fn assign_unrouted(&self, acct: Acct) -> anyhow::Result<()> {
        for t in self.tasks(acct, "machine='' AND stage='queued' ORDER BY id", &[])? {
            self.route_and_send(acct, &t)?;
        }
        Ok(())
    }

    // ================================================================== runner frames

    /// A runner may only report on its own account's tasks that were sent to it.
    fn runner_owns(&self, acct: Acct, machine: &str, task_id: i64) -> anyhow::Result<bool> {
        Ok(self.store.task(task_id)?.map(|t| t["account_id"].as_i64() == Some(acct) && t["machine"] == machine).unwrap_or(false))
    }

    pub fn on_runner_msg(&self, acct: Acct, machine: &str, msg: Msg) -> anyhow::Result<()> {
        // An account that encrypts: nothing a machine reports is stored readable, also from a machine
        // that doesn't have the content key yet.
        let mut msg = msg;
        self.seal_frame(acct, &mut msg);
        let task_of = |m: &Msg| -> Option<i64> {
            match m {
                Msg::TaskEvent { task_id, .. } | Msg::TaskStatus { task_id, .. } | Msg::ApprovalRequest { task_id, .. }
                | Msg::AcceptResult { task_id, .. } | Msg::HandoffResult { task_id, .. } => Some(*task_id),
                Msg::DeployResult { task_id, .. } => *task_id,
                _ => None,
            }
        };
        if let Some(id) = task_of(&msg) {
            if !self.runner_owns(acct, machine, id)? {
                tracing::warn!("runner {machine} (account {acct}) reported on task {id}, which isn't its own: ignored");
                return Ok(());
            }
        }
        match msg {
            Msg::Heartbeat { .. } => self.heartbeat(acct, machine),
            Msg::TrustState { signers, unsigned_apps, sealed } => self.on_trust_state(acct, machine, signers, unsigned_apps, sealed)?,
            Msg::AgentLimits { limits } => {
                self.store.with(|db| db.execute("UPDATE machines SET limits=? WHERE account_id=? AND name=?", params![limits.to_string(), acct, machine]))?;
                changed(acct, "machine");
            }
            Msg::UpdateResult { ok, message } => {
                tracing::info!("update on {machine}: {message}");
                updates().lock().unwrap().insert(mkey(acct, machine), (ok, message, now()));
                changed(acct, "machine");
            }
            Msg::HandoffResult { task_id, ok, branch, message } => self.on_handoff(acct, machine, task_id, ok, &branch, &message)?,
            Msg::TaskEvent { task_id, event } => self.on_event(task_id, event)?,
            Msg::TaskStatus { task_id, status, stage, needs, last_message, session_id, branch, changes } => {
                // these two are shown as they are and steer the board: only the known words are taken from a machine
                if !matches!(stage.as_str(), "queued" | "in_progress" | "needs_you" | "review" | "done")
                    || !matches!(status.as_str(), "queued" | "running" | "needs_approval" | "idle" | "failed" | "stopped") {
                    tracing::warn!("runner {machine} (account {acct}) reported an unknown stage or status for task {task_id}: ignored");
                    return Ok(());
                }
                if status == "needs_approval" {
                    self.store.with(|db| db.execute("UPDATE approvals SET status='pending', answered=NULL WHERE id=(SELECT id FROM approvals \
                        WHERE task_id=? AND status<>'pending' ORDER BY answered DESC LIMIT 1)", [task_id]))?;
                }
                let mut f: Vec<(&str, Value)> = vec![("status", json!(status)), ("stage", json!(stage))];
                if let Some(n) = needs { f.push(("needs", json!(n))); }
                if let Some(m) = last_message { f.push(("last_message", json!(m))); }
                if let Some(s) = session_id { f.push(("session_id", json!(s))); }
                if let Some(b) = branch { f.push(("branch", json!(b))); }
                if let Some(c) = changes { f.push(("changes", c)); }
                self.store.set_task(task_id, &f)?;
                // deploy mode: finished without questions -> merge and deploy automatically
                if stage == "review" {
                    if let Some(t) = self.store.task(task_id)? {
                        if t["mode"] == "deploy" && t["outcome"] == "" {
                            self.store.set_task(task_id, &[("outcome", json!("auto_deploying"))])?;
                            self.store.event(task_id, "status", "finishing by itself: doing what you set for accepting", None)?;
                            // what the owner signed for "finish by itself" when they started it, if they sign
                            let signed = self.task_auth(task_id).filter(|a| a.signed())
                                .and_then(|a| sign::Intent::parse(&a.intent).ok()).and_then(|i| i.plan());
                            let plan = signed.unwrap_or_else(|| self.accept_plan(acct, t["project"].as_str().unwrap_or("")));
                            self.send(acct, machine, Msg::TaskAccept { task_id, deploy: DeployChoice::Auto, plan: Some(plan) })?;
                        }
                    }
                }
            }
            Msg::ApprovalRequest { approval_id, task_id, tool, summary, input } => {
                // Approval ids are made by the runner and are one key for the whole hub. An id must carry
                // its own task's number, and may only replace a row of that same task, so one machine can
                // never overwrite an approval that belongs to someone else's task.
                if !approval_id.starts_with(&format!("{task_id}-")) || approval_id.len() > 64 {
                    tracing::warn!("runner {machine} (account {acct}) sent approval id {approval_id} for task {task_id}: ignored");
                    return Ok(());
                }
                let n = self.store.with(|db| Ok(db.execute(
                    "INSERT INTO approvals(id, task_id, tool, summary, input, created) VALUES(?,?,?,?,?,?) \
                     ON CONFLICT(id) DO UPDATE SET tool=excluded.tool, summary=excluded.summary, input=excluded.input, \
                       created=excluded.created, status='pending', note='', answered=NULL WHERE approvals.task_id=excluded.task_id",
                    params![approval_id, task_id, tool, summary, input.to_string(), now()])?))?;
                if n == 0 {
                    tracing::warn!("runner {machine} (account {acct}) reused approval id {approval_id} of another task: ignored");
                    return Ok(());
                }
                self.store.set_task(task_id, &[("status", json!("needs_approval")), ("stage", json!("needs_you")),
                                               ("needs", json!(if matches!(tool.as_str(), "Bash" | "PowerShell" | "shell" | "exec") {
                                                   format!("Wants to run: {summary}") } else { format!("Wants your OK: {summary}") }))])?;
                self.store.event(task_id, "approval", &format!("{approval_id} waiting: {summary}"), None)?;
            }
            Msg::AcceptResult { task_id, outcome, decision, log, deploy_exit, push_error } => {
                self.on_accept_result(task_id, outcome, decision, log, deploy_exit, push_error)?
            }
            Msg::DeployResult { task_id, project, exit_code, output } => {
                let text = format!("deploy of {project} on {machine}: exit {exit_code}");
                if let Some(id) = task_id {
                    self.store.set_task(id, &[("deploy", json!({"status": if exit_code == 0 {"ok"} else {"failed"},
                        "exit_code": exit_code, "output": shown(&output, 3000), "finished": now()}))])?;
                    self.store.event(id, if exit_code == 0 { "status" } else { "error" }, &text, None)?;
                }
                tracing::info!("{text}");
            }
            other => tracing::warn!("unexpected frame from {machine}: {other:?}"),
        }
        Ok(())
    }

    fn on_event(&self, task_id: i64, ev: AgentEvent) -> anyhow::Result<()> {
        let (kind, text) = match &ev {
            AgentEvent::SessionStarted { session_id, agent, model } => {
                self.store.set_task(task_id, &[("session_id", json!(session_id))])?;
                self.store.set_task(task_id, &[("agent", json!(agent)), ("model", json!(model.clone().unwrap_or_default()))])?;
                ("status", format!("{agent} session started{}", model.as_ref().map(|m| format!(" ({m})")).unwrap_or_default()))
            }
            // a machine belongs to whoever paired it: what it sends is kept to a size the hub can hold
            AgentEvent::Message { text } => ("agent", clip(text, MAX_TEXT)),
            AgentEvent::ToolCall { name, summary } => ("tool", clip(&format!("{name}: {summary}"), 8000)),
            AgentEvent::ToolResult { .. } => return Ok(()),
            AgentEvent::PlanUpdated { steps } => {
                self.store.set_task(task_id, &[("plan", serde_json::to_value(steps)?)])?;
                return Ok(());
            }
            AgentEvent::ApprovalRequested { .. } => return Ok(()),
            AgentEvent::ApprovalResolved { approval_id, allow, note, by } => {
                ("approval", format!("{approval_id} {} by {by}{}", if *allow { "allowed" } else { "denied" },
                                     if note.is_empty() { String::new() } else { format!(": {note}") }))
            }
            AgentEvent::Blocked { summary, reason } => ("blocked", format!("{summary} — {reason}")),
            AgentEvent::Usage { cost_usd } => match cost_usd {
                Some(c) => ("usage", format!("turn cost ${c:.2}")),
                None => return Ok(()),
            },
            AgentEvent::Status { text } => ("status", text.clone()),
            AgentEvent::DeployDecision { decision } => {
                ("deploy", format!("deploy {}: {}", if decision.deploy { "runs" } else { "skipped" }, decision.reason))
            }
            AgentEvent::Error { message } => ("error", message.clone()),
            AgentEvent::SessionEnded { status } => ("status", format!("turn ended ({status})")),
        };
        self.store.event(task_id, kind, &text, None)
    }

    fn on_accept_result(&self, task_id: i64, outcome: AcceptOutcome, d: DeployDecision, log: String,
                        deploy_exit: Option<i32>, push_error: Option<String>) -> anyhow::Result<()> {
        let t = self.store.task(task_id)?.ok_or_else(|| anyhow::anyhow!("no task {task_id}"))?;
        let auto = t["outcome"] == "auto_deploying";
        let dep = json!({"decision": d, "status": match deploy_exit { None => "skipped", Some(0) => "ok", Some(_) => "failed" },
                         "exit_code": deploy_exit, "output": shown(&log, 3000), "finished": now()});
        self.store.set_task(task_id, &[("deploy", dep), ("status", json!("idle"))])?;
        self.store.event(task_id, "deploy", &format!("deploy {}: {}", if d.deploy { "ran" } else { "skipped" }, d.reason),
                         Some(&json!({"changed_files": d.changed_files})))?;
        match outcome {
            AcceptOutcome::Conflict | AcceptOutcome::Failed => {
                self.store.set_task(task_id, &[("stage", json!("needs_you")), ("outcome", json!("")),
                    ("needs", json!(format!("Couldn't merge: {}. Ask the task to merge main into its branch and fix it.", shown(&log, 400))))])?;
                self.store.event(task_id, "error", &format!("merge failed: {}", shown(&log, 600)), None)?;
            }
            _ => {
                let what = match outcome {
                    AcceptOutcome::Merged => "merged into main".to_string(),
                    AcceptOutcome::NothingToMerge => "nothing to merge (no changes vs main)".to_string(),
                    AcceptOutcome::Pushed | AcceptOutcome::Kept => log.lines().next().unwrap_or("").to_string(),
                    _ => "closed (research, nothing committed)".to_string(),
                };
                self.store.event(task_id, "status", &what, None)?;
                if let Some(e) = &push_error {
                    self.store.event(task_id, "error", &format!("merged, but pushing to origin failed: {e}"), None)?;
                }
                if matches!(deploy_exit, Some(c) if c != 0) {
                    self.store.set_task(task_id, &[("stage", json!("needs_you")), ("outcome", json!("merged")),
                        ("needs", json!(format!("Merged, but your command failed: {}", shown(&log, 300))))])?;
                } else if let Some(e) = push_error {
                    self.store.set_task(task_id, &[("stage", json!("needs_you")), ("outcome", json!("merged")),
                        ("needs", json!(format!("Merged on the machine, but pushing to origin failed: {}", shown(&e, 300))))])?;
                } else if auto {
                    self.store.set_task(task_id, &[("stage", json!("review")), ("outcome", json!("deployed")),
                        ("needs", json!(""))])?;
                    let what = match (outcome, deploy_exit.is_some()) {
                        (AcceptOutcome::Pushed, _) => "branch pushed",
                        (AcceptOutcome::Kept, _) => "branch kept",
                        (_, true) => "merged and your command ran",
                        _ => "merged",
                    };
                    self.store.event(task_id, "status", &format!("{what}: test it, then accept to close it or reply to change something"), None)?;
                } else {
                    self.store.set_task(task_id, &[("stage", json!("done")), ("done_at", json!(now())),
                        ("outcome", json!(match outcome { AcceptOutcome::Merged => "merged", AcceptOutcome::Pushed => "pushed",
                                                          AcceptOutcome::Kept => "kept", _ => "accepted" })), ("needs", json!(""))])?;
                    self.close_thought(&t)?;
                }
            }
        }
        Ok(())
    }

    fn close_thought(&self, t: &Value) -> anyhow::Result<()> {
        if let (Some(tid), Some(acct)) = (t["thought_id"].as_i64(), t["account_id"].as_i64()) {
            self.store.with(|db| db.execute("UPDATE thoughts SET status='done', updated=? WHERE id=? AND account_id=? AND status IN ('open','doing')",
                                            params![now(), tid, acct]))?;
        }
        Ok(())
    }

    // ================================================================== task operations

    #[allow(clippy::too_many_arguments)]
    pub fn start_task(&self, acct: Acct, by: &By, project: &str, prompt: &str, title: Option<&str>, mode: &str, agent: &str, model: &str, machine: &str,
                      labels: Vec<String>, original_request: &str, subtasks: Vec<String>, thought_id: Option<i64>,
                      create_project: bool) -> anyhow::Result<Value> {
        // One account must not be able to fill the hub's memory or disk for everyone else.
        if prompt.len() > MAX_TEXT || original_request.len() > MAX_TEXT || subtasks.len() > 50 || subtasks.iter().any(|s| s.len() > 4000)
            || labels.len() > 30 || labels.iter().any(|l| l.len() > 200) {
            return user_err("That task is too long. Keep the text under 200,000 characters and the subtasks under 50.");
        }
        let open: i64 = self.store.with(|db| db.query_row("SELECT COUNT(*) FROM tasks WHERE account_id=? AND stage<>'done'", [acct], |r| r.get(0)))?;
        if open >= MAX_OPEN_TASKS {
            return user_err(format!("This account has {MAX_OPEN_TASKS} tasks that aren't done. Finish or remove some before starting more."));
        }
        // A signed start: the task is exactly what the device signed (its text arrives whole, as `body`).
        let signed = match &by.auth {
            Some(a) => {
                let i = self.verified(acct, a)?;
                if i.kind() != "task" || i.task().is_some() {
                    return user_err("That signed request isn't for a new task.");
                }
                Some(i)
            }
            None => None,
        };
        let from = |k: &str, v: &str| signed.as_ref().map(|i| i.s(k).to_string()).unwrap_or_else(|| v.to_string());
        let (project, mode, agent, model, machine) = (from("project", project), from("mode", mode), from("agent", agent), from("model", model), from("machine", machine));
        let (project, mode, agent, model, machine) = (project.as_str(), mode.as_str(), agent.as_str(), model.as_str(), machine.as_str());
        let create_project = signed.as_ref().map(|i| i.0["create"].as_bool().unwrap_or(false)).unwrap_or(create_project);
        let prompt = signed.as_ref().map(|i| i.s("body")).unwrap_or(prompt);
        let mode = Mode::parse(mode).ok_or_else(|| UserError("mode must be develop, deploy or research".into()))?;
        if project.trim().is_empty() || prompt.trim().is_empty() {
            return user_err("project and prompt are required");
        }
        let want = if machine.trim().is_empty() { String::new() } else { self.resolve_machine(acct, machine)? };
        if signed.is_some() && !want.eq_ignore_ascii_case(machine.trim()) {
            return user_err(format!("A signed task names its machine exactly: did you mean {want}?"));
        }
        if !want.is_empty() && !agent.is_empty() {
            // the machine's last report says which agents it has (offline machines: last known facts)
            let facts = self.store.machines(acct)?.into_iter().find(|m| m["name"] == want.as_str()).map(|m| m["facts"].clone());
            if let Some(agents) = facts.as_ref().and_then(|f| f["agents"].as_array()) {
                if !agents.iter().any(|a| a["id"] == agent) {
                    let have: Vec<&str> = agents.iter().filter_map(|a| a["id"].as_str()).collect();
                    return user_err(format!("{want} doesn't have {agent} (it has: {})", if have.is_empty() { "none".into() } else { have.join(", ") }));
                }
            }
        }
        // a thought from another account can't be linked
        let thought_id = match thought_id {
            Some(t) if self.store.with(|db| db.query_row("SELECT 1 FROM thoughts WHERE id=? AND account_id=?", params![t, acct], |_| Ok(())).optional())?.is_some() => Some(t),
            Some(t) => return user_err(format!("No thought #{t}")),
            None => None,
        };
        let encrypts = self.account_public(acct).is_some();
        let title = title.map(String::from).filter(|t| !t.trim().is_empty()).unwrap_or_else(||
            if seal::has_token(prompt) || encrypts { format!("Task in {project}") } else { prompt.lines().next().unwrap_or("").chars().take(60).collect() });
        let mut body = prompt.to_string();
        if signed.is_none() {
            if !subtasks.is_empty() {
                body.push_str("\n\n## Subtasks\n");
                for s in &subtasks { body.push_str(&format!("- {s}\n")); }
            }
            if !original_request.is_empty() {
                body.push_str(&format!("\n\n## The user's own words\n{original_request}\n"));
            }
            // an account that encrypts: an app's task is sealed before it is stored (the signed ones arrive sealed)
            body = self.seal_text(acct, &body);
        }
        let original_request = &self.seal_text(acct, original_request);
        let id = self.store.with(|db| {
            db.insert("INSERT INTO tasks(account_id, title, project, prompt, original_request, mode, agent, want_model, want_machine, labels, stage, status, \
                        thought_id, create_project, created, updated) VALUES(?,?,?,?,?,?,?,?,?,?,'queued','queued',?,?,?,?)",
                       params![acct, title, project, body, original_request, mode.as_str(), agent, model.trim(), want,
                               serde_json::to_string(&labels).unwrap(), thought_id, create_project as i64, now(), now()])
        })?;
        if !subtasks.is_empty() {
            let plan: Vec<PlanStep> = subtasks.iter().map(|s| PlanStep { step: self.seal_text(acct, s), status: "pending".into() }).collect();
            self.store.set_task(id, &[("plan", serde_json::to_value(plan)?)])?;
        }
        if let Some(tid) = thought_id {
            self.store.with(|db| db.execute("UPDATE thoughts SET status='doing', updated=? WHERE id=?", params![now(), tid]))?;
        }
        self.store.event(id, "status", &format!("created ({} mode)", mode.as_str()), None)?;
        if let Some(a) = &by.auth {
            self.set_task_auth(id, a)?;
        } else if self.must_confirm(acct, by) {
            // The account signs its requests and this caller can't: nothing goes to a machine until the
            // owner confirms (signs) it on one of their devices.
            let who = if by.label.is_empty() { "an app".to_string() } else { by.label.clone() };
            self.store.set_task(id, &[("stage", json!("needs_you")), ("status", json!("unsigned")),
                ("needs", json!(format!("Started by {who}. Confirm it on one of your signed-in devices to let it run.")))])?;
            self.store.event(id, "status", &format!("started by {who}: waiting for you to confirm it"), None)?;
            return Ok(json!({"task_id": id, "title": title, "mode": mode.as_str(), "stage": "needs_you", "online": false,
                "note": "Not started yet. The owner signs their requests: they have to confirm this task on one of their own devices first. Tell them it is waiting under Needs you."}));
        } else if let (Some(app), true) = (&by.via, self.signing_on(acct)) {
            self.set_task_auth(id, &sign::Auth::via(app))?;
        }
        let t = self.store.task(id)?.unwrap();
        let routed = self.route_and_send(acct, &t)?;
        if routed.is_none() {
            self.store.set_task(id, &[("needs", json!("Waiting for a machine that has this project and agent"))])?;
        }
        let t = self.store.task(id)?.unwrap();
        Ok(json!({"task_id": id, "title": title, "mode": mode.as_str(), "machine": t["machine"],
                  "agent": if agent.is_empty() { "runner default" } else { agent },
                  "model": if model.trim().is_empty() { "agent default" } else { model.trim() },
                  "stage": t["stage"], "online": routed.as_deref().map(|m| self.online(acct, m)).unwrap_or(false)}))
    }

    /// The task, if it belongs to this account (another account's task looks like it doesn't exist).
    fn task_or_err(&self, acct: Acct, id: i64) -> anyhow::Result<Value> {
        match self.store.task(id)? {
            Some(t) if t["account_id"].as_i64() == Some(acct) => Ok(t),
            _ => user_err(format!("No task #{id}")),
        }
    }

    fn machine_of(&self, t: &Value) -> anyhow::Result<String> {
        match t["machine"].as_str() {
            Some(m) if !m.is_empty() => Ok(m.to_string()),
            _ => user_err("This task hasn't been sent to a machine yet."),
        }
    }

    /// The owner confirms (signs) a task that an app started, so it may run.
    pub fn confirm_task(&self, acct: Acct, by: &By, id: i64) -> anyhow::Result<Value> {
        let t = self.task_or_err(acct, id)?;
        if t["status"] != "unsigned" {
            return user_err("That task isn't waiting to be confirmed.");
        }
        let Some(auth) = &by.auth else { return user_err("Confirm it on one of your signed-in devices.") };
        let i = self.verified(acct, auth)?;
        if i.task() != Some(id) {
            return user_err("That signed request is for another task.");
        }
        let want = if i.s("machine").is_empty() { String::new() } else { self.resolve_machine(acct, i.s("machine"))? };
        let mut spec = self.spec(&t);
        if !i.s("agent").is_empty() { spec.agent = i.s("agent").into(); }
        if !i.s("model").is_empty() { spec.model = Some(i.s("model").into()); }
        sign::covers(&i, &Msg::TaskAssign { task: spec }, &want).map_err(UserError)?;
        self.set_task_auth(id, auth)?;
        self.store.set_task(id, &[("want_machine", json!(want)), ("stage", json!("queued")), ("status", json!("queued")), ("needs", json!(""))])?;
        self.store.event(id, "status", "confirmed by you", None)?;
        let t = self.task_or_err(acct, id)?;
        let routed = self.route_and_send(acct, &t)?;
        if routed.is_none() {
            self.store.set_task(id, &[("needs", json!("Waiting for a machine that has this project and agent"))])?;
        }
        Ok(json!({"task_id": id, "confirmed": true, "machine": routed}))
    }

    pub fn message_task(&self, acct: Acct, by: &By, id: i64, text: &str) -> anyhow::Result<Value> {
        if text.len() > MAX_TEXT {
            return user_err("That message is too long. Keep it under 200,000 characters.");
        }
        let t = self.task_or_err(acct, id)?;
        if t["stage"] == "done" {
            return user_err("That task is done. Start a new one.");
        }
        let m = self.machine_of(&t)?;
        let text = &if by.auth.is_some() { text.to_string() } else { self.seal_text(acct, text) };
        let frame = self.gate(acct, by, &m, Msg::TaskMessage { task_id: id, text: text.into() })?;
        self.store.event(id, "you", text, None)?;
        let online = self.send(acct, &m, frame)?;
        self.store.set_task(id, &[("stage", json!("in_progress")), ("needs", json!(""))])?;
        Ok(json!({"task_id": id, "delivered": if online { "now" } else { "when the machine reconnects" }}))
    }

    pub fn stop_task(&self, acct: Acct, id: i64) -> anyhow::Result<Value> {
        let t = self.task_or_err(acct, id)?;
        let m = self.machine_of(&t)?;
        self.send(acct, &m, Msg::TaskCancel { task_id: id })?;
        Ok(json!({"task_id": id, "note": "stop sent"}))
    }

    pub fn answer_approval(&self, acct: Acct, by: &By, approval_id: &str, allow: bool, note: &str) -> anyhow::Result<Value> {
        let row: Option<(i64, String)> = self.store.with(|db| {
            db.query_row("SELECT a.task_id, a.status FROM approvals a JOIN tasks t ON t.id=a.task_id WHERE a.id=? AND t.account_id=?",
                         params![approval_id, acct], |r| Ok((r.get(0)?, r.get(1)?))).optional()
        })?;
        let Some((task_id, status)) = row else { return user_err(format!("No approval {approval_id}")) };
        let note = &if by.auth.is_some() { note.to_string() } else { self.seal_text(acct, note) };
        if status != "pending" {
            return user_err(format!("Approval {approval_id} is already {status}"));
        }
        let t = self.task_or_err(acct, task_id)?;
        let m = self.machine_of(&t)?;
        let frame = self.gate(acct, by, &m, Msg::ApprovalResolve { approval_id: approval_id.into(), allow, note: note.into() })?;
        self.store.with(|db| db.execute("UPDATE approvals SET status=?, note=?, answered=? WHERE id=?",
                                        params![if allow { "allowed" } else { "denied" }, note, now(), approval_id]))?;
        self.send(acct, &m, frame)?;
        self.store.set_task(task_id, &[("status", json!("running")), ("stage", json!("in_progress")), ("needs", json!(""))])?;
        Ok(json!({"approval": approval_id, "task_id": task_id, "answer": if allow { "allowed" } else { "denied" }}))
    }

    pub fn accept_task(&self, acct: Acct, by: &By, id: i64, deploy: DeployChoice, note: &str) -> anyhow::Result<Value> {
        let t = self.task_or_err(acct, id)?;
        if t["stage"] == "done" {
            return user_err(format!("Task #{id} is already done."));
        }
        let note = &self.seal_text(acct, note);
        if t["outcome"] == "deployed" {
            self.store.set_task(id, &[("stage", json!("done")), ("done_at", json!(now())), ("needs", json!(""))])?;
            self.store.event(id, "status", &format!("tested and accepted by you{}", if note.is_empty() { String::new() } else { format!(": {note}") }), None)?;
            self.close_thought(&t)?;
            return Ok(json!({"task_id": id, "stage": "done", "note": "It was already merged and deployed; now closed."}));
        }
        if matches!(t["status"].as_str(), Some("running" | "queued" | "needs_approval")) && t["stage"] == "in_progress" {
            return user_err("It's still running. Accept it when it's in review.");
        }
        let m = self.machine_of(&t)?;
        // signed: what accepting does is what the device signed, not what the hub has on file
        let signed_plan = match &by.auth { Some(a) => self.verified(acct, a)?.plan(), None => None };
        let plan = signed_plan.unwrap_or_else(|| self.accept_plan(acct, t["project"].as_str().unwrap_or("")));
        let frame = self.gate(acct, by, &m, Msg::TaskAccept { task_id: id, deploy, plan: Some(plan.clone()) })?;
        let doing = match plan.merge.as_str() {
            "keep" => "keep the branch".to_string(),
            "push_branch" => "push the branch".to_string(),
            _ => format!("merge{}{}", if plan.push { ", push" } else { "" },
                         if plan.command.is_empty() || deploy == DeployChoice::Skip { String::new() } else { format!(", run {}", plan.command) }),
        };
        self.store.event(id, "status", &format!("accepted by you ({doing}){}", if note.is_empty() { String::new() } else { format!(": {note}") }), None)?;
        let online = self.send(acct, &m, frame)?;
        self.store.set_task(id, &[("status", json!("accepting")), ("needs", json!(""))])?;
        Ok(json!({"task_id": id, "machine": m, "deploy": format!("{deploy:?}").to_lowercase(),
                  "note": if online { format!("doing it on the machine now: {doing}") } else { "the machine is offline; it does it when it reconnects".to_string() }}))
    }

    pub fn reject_task(&self, acct: Acct, by: &By, id: i64, note: &str) -> anyhow::Result<Value> {
        let t = self.task_or_err(acct, id)?;
        if t["outcome"] == "deployed" {
            return user_err("Already merged and deployed: there's no branch to throw away. Reply to it to change something.");
        }
        let note = &self.seal_text(acct, note);
        if let Ok(m) = self.machine_of(&t) {
            let frame = self.gate(acct, by, &m, Msg::TaskReject { task_id: id })?;
            self.send(acct, &m, frame)?;
        }
        self.store.set_task(id, &[("stage", json!("done")), ("outcome", json!("rejected")), ("done_at", json!(now())), ("needs", json!(""))])?;
        self.store.event(id, "status", &format!("rejected by you{}", if note.is_empty() { String::new() } else { format!(": {note}") }), None)?;
        Ok(json!({"task_id": id, "stage": "done", "outcome": "rejected"}))
    }

    pub fn deploy_now(&self, acct: Acct, by: &By, project: &str, machine: &str, task_id: Option<i64>) -> anyhow::Result<Value> {
        let m = if !machine.is_empty() {
            self.resolve_machine(acct, machine)?
        } else if let Some(id) = task_id {
            self.machine_of(&self.task_or_err(acct, id)?)?
        } else {
            self.pick_machine(acct, project, "", &[], false).ok_or_else(|| UserError(format!("No online machine has {project}")))?
        };
        let signed_command = match &by.auth { Some(a) => Some(self.verified(acct, a)?.s("command").to_string()), None => None };
        let command = signed_command.unwrap_or_else(|| self.accept_plan(acct, project).command);
        if let Some(id) = task_id {
            self.task_or_err(acct, id)?;
        }
        let frame = self.gate(acct, by, &m, Msg::ProjectDeploy { project: project.into(), task_id, command: Some(command) })?;
        if let Some(id) = task_id {
            self.store.event(id, "status", &format!("deploy now requested on {m}"), None)?;
        }
        let online = self.send(acct, &m, frame)?;
        Ok(json!({"project": project, "machine": m, "note": if online { "running the command" } else { "queued until the machine connects" }}))
    }

    // ================================================================== lanes

    /// Where the built-in columns sit; your own lanes go between them (pos), in any order you like.
    const BUILTIN: &'static [(&'static str, &'static str, f64)] = &[("backlog", "Backlog", 0.0), ("queued", "Queued", 1.0),
        ("in_progress", "In progress", 2.0), ("needs_you", "Needs you", 3.0), ("review", "Ready for review", 4.0), ("done", "Done", 5.0)];

    fn custom_lanes(&self, acct: Acct) -> anyhow::Result<Vec<(i64, String, f64)>> {
        self.store.with(|db| {
            let mut st = db.prepare("SELECT id, name, pos FROM lanes WHERE account_id=? ORDER BY pos, id")?;
            let rows = st.query_map([acct], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            rows.collect::<Result<Vec<_>, _>>()
        })
    }

    /// Every column in board order: key ("review", "lane:7" ...), label, built-in or yours, position.
    pub fn lanes(&self, acct: Acct) -> anyhow::Result<Vec<Value>> {
        let mut all: Vec<Value> = Self::BUILTIN.iter().map(|(k, l, p)| json!({"key": k, "label": l, "custom": false, "pos": p})).collect();
        all.extend(self.custom_lanes(acct)?.into_iter().map(|(id, n, p)| json!({"key": format!("lane:{id}"), "id": id, "label": n, "custom": true, "pos": p})));
        all.sort_by(|a, b| a["pos"].as_f64().unwrap_or(0.0).total_cmp(&b["pos"].as_f64().unwrap_or(0.0)));
        Ok(all)
    }

    /// Find a column by key ("review", "lane:7"), label ("Ready for review", "Testing") or number.
    fn find_lane(&self, acct: Acct, want: &str) -> anyhow::Result<Value> {
        let w = want.trim().to_lowercase();
        let all = self.lanes(acct)?;
        let hit = all.iter().find(|l| l["key"].as_str().map(|k| k.to_lowercase()) == Some(w.clone())
                || l["label"].as_str().map(|k| k.to_lowercase()) == Some(w.clone())
                || l["id"].as_i64().map(|i| i.to_string()) == Some(w.clone())
                || (w == "review" && l["key"] == "review") || (w.replace(' ', "_") == l["key"].as_str().unwrap_or("")));
        match hit {
            Some(l) => Ok(l.clone()),
            None => user_err(format!("No lane called '{want}'. Lanes: {}",
                all.iter().filter_map(|l| l["label"].as_str()).collect::<Vec<_>>().join(", "))),
        }
    }

    /// A position just after `after` (a column key or name), before whatever comes next.
    fn pos_after(&self, acct: Acct, after: &str, skip: Option<i64>) -> anyhow::Result<f64> {
        let all: Vec<Value> = self.lanes(acct)?.into_iter().filter(|l| l["id"].as_i64() != skip || skip.is_none()).collect();
        let a = self.find_lane(acct, after)?;
        let p = a["pos"].as_f64().unwrap_or(0.0);
        let next = all.iter().map(|l| l["pos"].as_f64().unwrap_or(0.0)).filter(|q| *q > p).fold(f64::INFINITY, f64::min);
        Ok(if next.is_finite() { (p + next) / 2.0 } else { p + 1.0 })
    }

    pub fn add_lane(&self, acct: Acct, name: &str, after: &str) -> anyhow::Result<Value> {
        let name: String = name.trim().chars().take(40).collect();
        if name.is_empty() {
            return user_err("Give the lane a name.");
        }
        if self.lanes(acct)?.iter().any(|l| l["label"].as_str().map(|s| s.eq_ignore_ascii_case(&name)) == Some(true)) {
            return user_err(format!("There's already a lane called {name}."));
        }
        if self.custom_lanes(acct)?.len() >= 12 {
            return user_err("That's 12 lanes of your own; remove one first.");
        }
        let pos = self.pos_after(acct, if after.trim().is_empty() { "review" } else { after }, None)?;
        let id = self.store.with(|db| {
            db.insert("INSERT INTO lanes(account_id, name, pos, created) VALUES(?,?,?,?)", params![acct, name, pos, now()])
        })?;
        Ok(json!({"key": format!("lane:{id}"), "id": id, "label": name, "pos": pos}))
    }

    /// Rename a lane of yours and/or move it to just after another column.
    pub fn update_lane(&self, acct: Acct, lane: &str, name: Option<&str>, after: Option<&str>) -> anyhow::Result<Value> {
        let l = self.find_lane(acct, lane)?;
        let Some(id) = l["id"].as_i64() else { return user_err("The built-in columns can't be renamed or moved.") };
        if let Some(n) = name.map(|n| n.trim()).filter(|n| !n.is_empty()) {
            let n: String = n.chars().take(40).collect();
            if self.lanes(acct)?.iter().any(|x| x["id"].as_i64() != Some(id) && x["label"].as_str().map(|s| s.eq_ignore_ascii_case(&n)) == Some(true)) {
                return user_err(format!("There's already a lane called {n}."));
            }
            self.store.with(|db| db.execute("UPDATE lanes SET name=? WHERE id=? AND account_id=?", params![n, id, acct]))?;
        }
        if let Some(a) = after.map(|a| a.trim()).filter(|a| !a.is_empty()) {
            let pos = self.pos_after(acct, a, Some(id))?;
            self.store.with(|db| db.execute("UPDATE lanes SET pos=? WHERE id=? AND account_id=?", params![pos, id, acct]))?;
        }
        self.find_lane(acct, &format!("lane:{id}"))
    }

    /// Remove a lane of yours; its cards go back to the column of their stage.
    pub fn delete_lane(&self, acct: Acct, lane: &str) -> anyhow::Result<Value> {
        let l = self.find_lane(acct, lane)?;
        let Some(id) = l["id"].as_i64() else { return user_err("The built-in columns can't be removed.") };
        let key = format!("lane:{id}");
        let moved = self.store.with(|db| {
            let n = db.execute("UPDATE tasks SET lane='' WHERE account_id=? AND lane=?", params![acct, key])?;
            db.execute("DELETE FROM lanes WHERE id=? AND account_id=?", params![id, acct])?;
            Ok(n)
        })?;
        Ok(json!({"removed": l["label"], "cards_moved_back": moved}))
    }

    /// Move a task card. To a built-in stage you can move by hand (Needs you, Ready for review, Done), to
    /// Backlog, or to one of your own lanes. Cards that are running stay where the work is.
    pub fn move_task(&self, acct: Acct, id: i64, to: &str) -> anyhow::Result<Value> {
        let t = self.task_or_err(acct, id)?;
        let l = self.find_lane(acct, to)?;
        let key = l["key"].as_str().unwrap_or("").to_string();
        let running = matches!(t["status"].as_str(), Some("queued") | Some("running") | Some("needs_approval") | Some("accepting"))
            && t["stage"] != "done";
        let label = l["label"].as_str().unwrap_or("").to_string();
        match key.as_str() {
            "queued" | "in_progress" => user_err("Tasks get to Queued and In progress by running. To run it again, reply to it."),
            "needs_you" | "review" | "done" => {
                if running && key != "done" {
                    return user_err("It's running. Stop it first, or wait until it's done.");
                }
                if t["stage"] == key.as_str() {
                    self.store.set_task(id, &[("lane", json!(""))])?;
                } else {
                    let mut f = vec![("stage", json!(key))];
                    if key == "done" {
                        f.push(("done_at", json!(now())));
                    }
                    self.store.set_task(id, &f)?;
                }
                self.store.event(id, "status", &format!("moved to {label}"), None)?;
                Ok(json!({"task_id": id, "lane": key, "label": label}))
            }
            _ => {
                if running {
                    return user_err("It's running. Stop it first, or wait until it's done, then move it.");
                }
                self.store.set_task(id, &[("lane", json!(key))])?;
                self.store.event(id, "status", &format!("moved to {label}"), None)?;
                Ok(json!({"task_id": id, "lane": key, "label": label}))
            }
        }
    }

    // ================================================================== labels of your own

    /// Your own labels with their colour and how many cards carry each.
    pub fn task_labels(&self, acct: Acct) -> anyhow::Result<Vec<Value>> {
        let (defs, used) = self.store.with(|db| {
            let mut st = db.prepare("SELECT name, color FROM task_labels WHERE account_id=? ORDER BY name")?;
            let defs: Vec<(String, String)> = st.query_map([acct], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
            let mut st = db.prepare("SELECT tags FROM tasks WHERE account_id=? AND tags<>'[]'")?;
            let used: Vec<String> = st.query_map([acct], |r| r.get(0))?.collect::<Result<_, _>>()?;
            Ok((defs, used))
        })?;
        let mut n: std::collections::HashMap<String, i64> = Default::default();
        for u in used {
            for l in serde_json::from_str::<Vec<String>>(&u).unwrap_or_default() { *n.entry(l).or_default() += 1; }
        }
        Ok(defs.into_iter().map(|(name, color)| json!({"tasks": n.get(&name).copied().unwrap_or(0), "name": name, "color": color})).collect())
    }

    /// A new label's colour, from its words: you can change it afterwards.
    fn label_color_guess(name: &str) -> &'static str {
        let l = name.to_lowercase();
        let has = |ws: &[&str]| ws.iter().any(|w| l.contains(w));
        if has(&["high", "urgent", "critical", "bug", "blocker"]) { "red" }
        else if has(&["medium", "soon", "waiting"]) { "amber" }
        else if has(&["low", "later", "someday"]) { "grey" }
        else { ["green", "blue", "purple"][l.bytes().map(|b| b as usize).sum::<usize>() % 3] }
    }

    /// Put your own labels on a card: the whole set, so leaving one out takes it off. A new name becomes a label.
    pub fn set_task_tags(&self, acct: Acct, id: i64, tags: &[String]) -> anyhow::Result<Value> {
        self.task_or_err(acct, id)?;
        let known = self.task_labels(acct)?;
        let mut out: Vec<String> = vec![];
        for t in tags {
            let t = t.split_whitespace().collect::<Vec<_>>().join(" ");
            if t.is_empty() { continue; }
            if t.chars().count() > 32 {
                return user_err(format!("A label is at most 32 characters: {t}"));
            }
            let name = known.iter().filter_map(|k| k["name"].as_str()).find(|k| k.eq_ignore_ascii_case(&t)).map(String::from).unwrap_or(t);
            if !out.iter().any(|o| o.eq_ignore_ascii_case(&name)) { out.push(name); }
        }
        if out.len() > 8 {
            return user_err("A card takes up to 8 labels.");
        }
        let new: Vec<&String> = out.iter().filter(|o| !known.iter().any(|k| k["name"] == o.as_str())).collect();
        if known.len() + new.len() > 60 {
            return user_err("That's 60 labels; remove one you don't use first.");
        }
        self.store.with(|db| {
            for n in &new {
                db.execute("INSERT OR IGNORE INTO task_labels(account_id, name, color, created) VALUES(?,?,?,?)", params![acct, n.as_str(), Self::label_color_guess(n), now()])?;
            }
            Ok(())
        })?;
        self.store.set_task(id, &[("tags", json!(out))])?;
        self.store.event(id, "status", &if out.is_empty() { "labels removed".to_string() } else { format!("labels: {}", out.join(", ")) }, None)?;
        Ok(json!({"task_id": id, "labels": out}))
    }

    /// Rename a label, give it another colour, or remove it (from every card).
    pub fn update_task_label(&self, acct: Acct, label: &str, name: Option<&str>, color: Option<&str>, delete: bool) -> anyhow::Result<Value> {
        const COLORS: &[&str] = &["grey", "red", "amber", "green", "blue", "purple"];
        let known = self.task_labels(acct)?;
        let Some(old) = known.iter().filter_map(|k| k["name"].as_str()).find(|k| k.eq_ignore_ascii_case(label.trim())).map(String::from) else {
            return user_err(format!("No label called '{label}'."));
        };
        let new = match name.map(|n| n.split_whitespace().collect::<Vec<_>>().join(" ")).filter(|n| !n.is_empty() && *n != old) {
            Some(n) if n.chars().count() > 32 => return user_err("A label is at most 32 characters."),
            Some(n) if known.iter().any(|k| k["name"].as_str().map(|s| s.eq_ignore_ascii_case(&n) && s != old) == Some(true)) =>
                return user_err(format!("There's already a label called {n}.")),
            n => n,
        };
        if let Some(c) = color {
            if !COLORS.contains(&c) {
                return user_err(format!("colour is one of: {}", COLORS.join(", ")));
            }
        }
        self.store.with(|db| {
            if delete || new.is_some() {
                let mut st = db.prepare("SELECT id, tags FROM tasks WHERE account_id=? AND tags<>'[]'")?;
                let rows: Vec<(i64, String)> = st.query_map([acct], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
                for (id, tags) in rows {
                    let mut t: Vec<String> = serde_json::from_str(&tags).unwrap_or_default();
                    if !t.contains(&old) { continue; }
                    if delete { t.retain(|x| *x != old); } else { for x in t.iter_mut() { if *x == old { *x = new.clone().unwrap(); } } }
                    db.execute("UPDATE tasks SET tags=? WHERE id=?", params![serde_json::to_string(&t).unwrap(), id])?;
                }
            }
            if delete {
                db.execute("DELETE FROM task_labels WHERE account_id=? AND name=?", params![acct, old.as_str()])?;
            } else {
                if let Some(c) = color {
                    db.execute("UPDATE task_labels SET color=? WHERE account_id=? AND name=?", params![c, acct, old.as_str()])?;
                }
                if let Some(n) = &new {
                    db.execute("UPDATE task_labels SET name=? WHERE account_id=? AND name=?", params![n.as_str(), acct, old.as_str()])?;
                }
            }
            Ok(())
        })?;
        changed(acct, "task");
        Ok(json!({"label": new.unwrap_or(old), "removed": delete}))
    }

    /// The machine's defaults from the board: its AI when the task didn't name one, and that AI's model
    /// when the task didn't name a model.
    fn apply_machine_defaults(&self, acct: Acct, machine: &str, spec: &mut lanely_protocol::TaskSpec) {
        let Some(m) = self.store.machines(acct).ok().and_then(|v| v.into_iter().find(|x| x["name"] == machine)) else { return };
        let prefs = &m["prefs"];
        if spec.agent.is_empty() {
            let installed: Vec<&str> = m["facts"]["agents"].as_array().map(|a| a.iter().filter_map(|x| x["id"].as_str()).collect()).unwrap_or_default();
            if let Some(a) = prefs["agent"].as_str().filter(|a| installed.contains(a)) {
                spec.agent = a.to_string();
            } else if installed.len() == 1 {
                spec.agent = installed[0].to_string();
            }
        }
        if spec.model.is_none() && !spec.agent.is_empty() {
            if let Some(model) = prefs["models"][spec.agent.as_str()].as_str().filter(|x| !x.is_empty()) {
                spec.model = Some(model.to_string());
            }
        }
    }

    /// Set which AI a machine uses by default, and/or which model an AI uses on it ("" = back to its own default).
    pub fn set_machine_defaults(&self, acct: Acct, machine: &str, agent: Option<&str>, model: Option<&str>, model_agent: Option<&str>) -> anyhow::Result<Value> {
        let name = self.resolve_machine(acct, machine)?;
        let m = self.store.machines(acct)?.into_iter().find(|x| x["name"] == name.as_str()).ok_or_else(|| UserError("no such machine".into()))?;
        let agents: Vec<Value> = m["facts"]["agents"].as_array().cloned().unwrap_or_default();
        let ids: Vec<&str> = agents.iter().filter_map(|a| a["id"].as_str()).collect();
        let mut prefs = m["prefs"].clone();
        if !prefs.is_object() {
            prefs = json!({});
        }
        if let Some(a) = agent {
            if a.is_empty() {
                prefs.as_object_mut().unwrap().remove("agent");
            } else if !ids.contains(&a) {
                return user_err(format!("{name} doesn't have {a} (it has: {})", if ids.is_empty() { "none".into() } else { ids.join(", ") }));
            } else {
                prefs["agent"] = json!(a);
            }
        }
        if let Some(model) = model {
            // which AI the model is for: named, else the machine's default AI, else its only one
            let for_agent = model_agent.filter(|a| !a.is_empty()).map(String::from)
                .or_else(|| prefs["agent"].as_str().map(String::from))
                .or_else(|| (ids.len() == 1).then(|| ids[0].to_string()))
                .ok_or_else(|| UserError(format!("Say which AI the model is for ({}).", ids.join(", "))))?;
            if !ids.contains(&for_agent.as_str()) {
                return user_err(format!("{name} doesn't have {for_agent}"));
            }
            if !prefs["models"].is_object() {
                prefs["models"] = json!({});
            }
            if model.is_empty() {
                prefs["models"].as_object_mut().unwrap().remove(&for_agent);
            } else {
                prefs["models"][for_agent.as_str()] = json!(model);
            }
        }
        self.store.with(|db| db.execute("UPDATE machines SET prefs=? WHERE account_id=? AND name=?", params![prefs.to_string(), acct, name]))?;
        Ok(json!({"machine": name, "defaults": prefs}))
    }

    /// The first machine answered a handoff: carry on on the new machine from the pushed branch, or say why not.
    fn on_handoff(&self, acct: Acct, from: &str, id: i64, ok: bool, branch: &str, message: &str) -> anyhow::Result<()> {
        let Some((a, to, what, auth)) = handoffs().lock().unwrap().remove(&id) else { return Ok(()) };
        if a != acct {
            return Ok(());
        }
        if !ok {
            self.store.set_task(id, &[("needs", json!(format!("Not moved to {to}: {message}")))])?;
            self.store.event(id, "error", &format!("not moved to {to}: {message}"), None)?;
            return Ok(());
        }
        self.store.event(id, "status", message, None)?;
        let t = self.task_or_err(acct, id)?;
        let prompt = sign::handoff_prompt(&what, id, t["title"].as_str().unwrap_or(""), from, branch, t["prompt"].as_str().unwrap_or(""));
        if let Some(a) = &auth {
            self.set_task_auth(id, a)?;
        }
        self.store.set_task(id, &[("machine", json!(to)), ("want_machine", json!(to)), ("session_id", Value::Null), ("branch", json!(branch)),
                                  ("stage", json!("queued")), ("status", json!("queued")), ("needs", json!(""))])?;
        let t = self.task_or_err(acct, id)?;
        let mut spec = self.spec(&t);
        spec.prompt = prompt;
        spec.session_id = None;
        spec.handoff_branch = Some(branch.to_string());
        self.apply_machine_defaults(acct, &to, &mut spec);
        let online = self.send(acct, &to, self.with_task_auth(id, Msg::TaskAssign { task: spec }))?;
        self.store.event(id, "status", &format!("moved from {from} to {to}{}", if online { "" } else { " (queued until it's online)" }), None)?;
        if !online {
            self.store.set_task(id, &[("needs", json!(format!("Waiting for {to} to come online")))])?;
        }
        Ok(())
    }

    /// Ask a machine to read its subscription limits again.
    pub fn refresh_limits(&self, acct: Acct, machine: &str) -> anyhow::Result<Value> {
        let name = self.resolve_machine(acct, machine)?;
        if !self.online(acct, &name) {
            return user_err(format!("{name} is offline"));
        }
        self.send(acct, &name, Msg::LimitsRefresh)?;
        Ok(json!({"asked": name}))
    }

    /// Tell a machine to update itself to `url` (the hub's download for its system).
    pub fn update_runner(&self, acct: Acct, by: &By, machine: &str, url: &str, sha256: &str) -> anyhow::Result<Value> {
        let name = self.resolve_machine(acct, machine)?;
        if !self.online(acct, &name) {
            return user_err(format!("{name} is offline; update it when it's back"));
        }
        let frame = self.gate(acct, by, &name, Msg::RunnerUpdate { url: url.to_string(), sha256: sha256.to_string() })?;
        updates().lock().unwrap().remove(&mkey(acct, &name));
        self.send(acct, &name, frame)?;
        Ok(json!({"updating": name}))
    }

    /// Give a task to another machine. Only before it has started: work already done lives on the
    /// first machine's branch, and Lanely never pushes branches between machines.
    pub fn change_machine(&self, acct: Acct, by: &By, id: i64, machine: &str, instruction: &str) -> anyhow::Result<Value> {
        let t = self.task_or_err(acct, id)?;
        let to = self.resolve_machine(acct, machine)?;
        let from = t["machine"].as_str().unwrap_or("").to_string();
        if from == to {
            return Ok(json!({"task_id": id, "machine": to}));
        }
        // Moving is starting the task on another machine, so it's signed like a start: a task request
        // for this task, naming the new machine (and the instruction, when work moves with it).
        let move_auth = match &by.auth {
            Some(a) => {
                let i = self.verified(acct, a)?;
                if i.kind() != "task" || i.task() != Some(id) || !i.s("machine").eq_ignore_ascii_case(&to) || i.s("body") != t["prompt"].as_str().unwrap_or("") {
                    return user_err("That signed request isn't for moving this task to that machine.");
                }
                Some(a.clone())
            }
            None if !self.signing_on(acct) => None,
            None => match &by.via {
                Some(app) if !self.must_confirm(acct, by) => Some(sign::Auth::via(app)),
                _ => return user_err("This account signs its requests: move the task on one of your signed-in devices."),
            },
        };
        let started = t["branch"].as_str().map(|b| !b.is_empty()).unwrap_or(false) || t["session_id"].as_str().map(|s| !s.is_empty()).unwrap_or(false);
        if started {
            // The work is on `from`'s branch: ask `from` to push it (if its owner allows that project), then `to` picks it up.
            if matches!(t["status"].as_str(), Some("queued") | Some("running") | Some("needs_approval") | Some("accepting")) {
                return user_err("It's running. Stop it first, or wait until it's done, then move it.");
            }
            if !self.online(acct, &from) {
                return user_err(format!("{from} is offline, and the work is on {from}. Move it when {from} is back."));
            }
            let what = instruction.trim().to_string();
            let frame = match &move_auth {
                Some(a) => Msg::Authorized { msg: Box::new(Msg::TaskHandoff { task_id: id }), auth: a.clone() },
                None => Msg::TaskHandoff { task_id: id },
            };
            handoffs().lock().unwrap().insert(id, (acct, to.clone(), what, move_auth));
            self.send(acct, &from, frame)?;
            self.store.set_task(id, &[("needs", json!(format!("Moving to {to}: waiting for {from} to push the branch")))])?;
            self.store.event(id, "status", &format!("moving to {to}: asked {from} to push the branch"), None)?;
            return Ok(json!({"task_id": id, "moving_to": to, "note": format!("{from} pushes the branch to the project's origin, then {to} picks it up")}));
        }
        if !from.is_empty() {
            // take it back from the first machine: cancel it there, or drop it from the queue for it
            let key = mkey(acct, &from);
            self.store.with(|db| {
                let mut st = db.prepare("SELECT id, frame FROM outbox WHERE machine=?")?;
                let rows: Vec<(i64, String)> = st.query_map([&key], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
                for (oid, f) in rows {
                    let v: Value = serde_json::from_str(&f).unwrap_or_default();
                    if frame_task(&v) == Some(id) {
                        db.execute("DELETE FROM outbox WHERE id=?", [oid])?;
                    }
                }
                Ok(())
            })?;
            if self.online(acct, &from) {
                let _ = self.send(acct, &from, Msg::TaskCancel { task_id: id });
            }
        }
        self.store.set_task(id, &[("machine", json!("")), ("want_machine", json!(to)), ("stage", json!("queued")),
                                  ("status", json!("queued")), ("needs", json!(""))])?;
        self.store.event(id, "status", &format!("moved from {} to {to}", if from.is_empty() { "no machine" } else { &from }), None)?;
        if let Some(a) = &move_auth {
            self.set_task_auth(id, a)?;
        }
        let t = self.task_or_err(acct, id)?;
        self.route_and_send(acct, &t)?;
        Ok(json!({"task_id": id, "machine": to}))
    }

    // ================================================================== views

    pub fn machines_view(&self, acct: Acct) -> anyhow::Result<Vec<Value>> {
        let list = self.store.machines(acct)?;
        let online: Vec<String> = self.runners.lock().unwrap().values().filter(|c| c.acct == acct).map(|c| c.name.clone()).collect();
        Ok(list.into_iter().map(|mut m| {
            let name = m["name"].as_str().unwrap_or("").to_string();
            m["online"] = json!(online.contains(&name));
            m["active_tasks"] = json!(self.active_on(acct, &name));
            if let Some((ok, msg, at)) = updates().lock().unwrap().get(&mkey(acct, &name)) {
                if now() - at < 3600.0 {
                    m["update_result"] = json!({"ok": ok, "message": msg});
                }
            }
            // which task is using which agent/model on this machine right now
            m["running"] = json!(self
                .tasks(acct, "machine=? AND stage IN ('queued','in_progress','needs_you') ORDER BY id", &[&name])
                .unwrap_or_default().iter()
                .map(|t| json!({"id": t["id"], "title": t["title"], "agent": t["agent"], "stage": t["stage"],
                                "model": t["model"].as_str().filter(|m| !m.is_empty()).or(t["want_model"].as_str()).unwrap_or("")}))
                .collect::<Vec<_>>());
            m
        }).collect())
    }

    pub fn task_brief(&self, t: &Value) -> Value {
        let acct = t["account_id"].as_i64().unwrap_or(OWNER);
        let plan: Vec<PlanStep> = serde_json::from_value(t["plan"].clone()).unwrap_or_default();
        let done = plan.iter().filter(|s| s.status == "completed").count();
        let current = plan.iter().find(|s| s.status == "in_progress").map(|s| s.step.clone());
        let machine = t["machine"].as_str().unwrap_or("");
        let model = t["model"].as_str().filter(|m| !m.is_empty()).or(t["want_model"].as_str().filter(|m| !m.is_empty())).unwrap_or("");
        json!({"lane": t["lane"], "id": t["id"], "title": t["title"], "project": t["project"], "mode": t["mode"], "agent": t["agent"], "model": model,
               "tags": t["tags"], "machine": machine, "machine_online": !machine.is_empty() && self.online(acct, machine), "device": self.device(acct, machine),
               "stage": t["stage"], "status": t["status"], "needs": t["needs"], "outcome": t["outcome"],
               "progress": {"done": done, "total": plan.len(), "now": current},
               "deploy": t["deploy"].get("decision").cloned().unwrap_or(Value::Null),
               "updated": t["updated"]})
    }

    /// One line about the machine a task runs on, e.g. "Microsoft Windows 11 Pro · Intel i9-13900KF · RTX 4070 Ti · 96 GB".
    pub fn device(&self, acct: Acct, machine: &str) -> Value {
        if machine.is_empty() {
            return Value::Null;
        }
        let live = self.runners.lock().unwrap().get(&mkey(acct, machine)).map(|c| serde_json::to_value(&c.facts).unwrap_or_default());
        let f = live
            .or_else(|| self.store.machines(acct).ok()?.into_iter().find(|m| m["name"] == machine).map(|m| m["facts"].clone()))
            .unwrap_or(Value::Null);
        if f["os"].is_null() {
            return Value::Null;
        }
        let short = |s: &str| s.replace("(R)", "").replace("(TM)", "").replace("13th Gen Intel Core ", "Intel ")
            .replace("NVIDIA GeForce ", "").split_whitespace().collect::<Vec<_>>().join(" ");
        let mut parts = vec![f["os_version"].as_str().filter(|s| !s.is_empty()).unwrap_or(f["os"].as_str().unwrap_or("")).to_string(),
                             short(f["cpu"].as_str().unwrap_or(""))];
        if let Some(g) = f["gpu"].as_str() {
            parts.push(short(g));
        }
        if let Some(r) = f["ram_gb"].as_f64().filter(|r| *r > 0.0) {
            parts.push(format!("{r:.0} GB"));
        }
        json!({"summary": parts.into_iter().filter(|p| !p.is_empty()).collect::<Vec<_>>().join(" · "),
               "hostname": f["hostname"], "os": f["os"], "arch": f["arch"], "labels": f["labels"]})
    }

    pub fn task_detail(&self, acct: Acct, id: i64, events: i64) -> anyhow::Result<Value> {
        let t = self.task_or_err(acct, id)?;
        let mut out = self.task_brief(&t);
        for k in ["prompt", "original_request", "last_message", "session_id", "branch", "changes", "plan", "deploy", "labels", "want_machine", "want_model", "create_project"] {
            out[k] = t[k].clone();
        }
        out["root"] = json!(self.task_auth(id).filter(|a| a.signed()).and_then(|a| sign::Intent::parse(&a.intent).ok())
            .map(|i| i.nonce().to_string()).unwrap_or_default());
        out["events"] = json!(self.store.events(id, events)?);
        out["approvals"] = json!(self.store.with(|db| {
            let mut st = db.prepare("SELECT id, summary, status, note FROM approvals WHERE task_id=? ORDER BY created DESC LIMIT 20")?;
            let rows = st.query_map([id], |r| Ok(json!({"id": r.get::<_, String>(0)?, "summary": r.get::<_, String>(1)?,
                                                        "status": r.get::<_, String>(2)?, "note": r.get::<_, String>(3)?})))?;
            rows.collect::<Result<Vec<_>, _>>()
        })?);
        if let Some(s) = t["session_id"].as_str() {
            out["open_at_machine"] = json!(format!("on {}, in the task's worktree: claude --resume {s}", t["machine"].as_str().unwrap_or("?")));
        }
        Ok(out)
    }

    pub fn list_tasks(&self, acct: Acct, stage: &str, limit: i64) -> anyhow::Result<Value> {
        let rows = if stage == "all" {
            self.tasks(acct, "1=1 ORDER BY id DESC LIMIT ?", &[&limit])?
        } else {
            self.tasks(acct, "stage=? ORDER BY id DESC LIMIT ?", &[&stage, &limit])?
        };
        Ok(json!(rows.iter().map(|t| self.task_brief(t)).collect::<Vec<_>>()))
    }

    pub fn board(&self, acct: Acct) -> anyhow::Result<Value> {
        let mut cols = serde_json::Map::new();
        for (stage, label) in STAGES {
            let tasks = if *stage == "done" {
                self.tasks(acct, "stage='done' AND lane='' ORDER BY done_at DESC LIMIT 15", &[])?
            } else {
                self.tasks(acct, "stage=? AND lane='' ORDER BY updated DESC LIMIT 300", &[stage])?
            };
            cols.insert(stage.to_string(), json!({"label": label, "tasks": tasks.iter().map(|t| self.task_brief(t)).collect::<Vec<_>>()}));
        }
        // Your own lanes, and cards moved by hand (Backlog or a lane of yours)
        let moved = self.tasks(acct, "lane<>'' ORDER BY updated DESC LIMIT 600", &[])?;
        let mut lanes = self.lanes(acct)?;
        for l in lanes.iter_mut() {
            let key = l["key"].as_str().unwrap_or("").to_string();
            if l["custom"] == true || key == "backlog" {
                l["tasks"] = json!(moved.iter().filter(|t| t["lane"] == key.as_str()).map(|t| self.task_brief(t)).collect::<Vec<_>>());
            }
        }
        Ok(json!({"name": self.cfg.hub.name, "account": self.account_name(acct), "columns": cols, "lanes": lanes, "labels": self.task_labels(acct)?,
                  "backlog": self.thoughts(acct, None, "open", None, 200)?, "machines": self.machines_view(acct)?}))
    }

    pub fn overview(&self, acct: Acct) -> anyhow::Result<Value> {
        let active = self.tasks(acct, "stage IN ('queued','in_progress','needs_you','review') ORDER BY updated DESC", &[])?;
        let pending: Vec<Value> = self.store.with(|db| {
            let mut st = db.prepare("SELECT a.id, a.task_id, a.summary FROM approvals a JOIN tasks t ON t.id=a.task_id \
                                     WHERE a.status='pending' AND t.account_id=? ORDER BY a.created")?;
            let rows = st.query_map([acct], |r| Ok(json!({"approval_id": r.get::<_, String>(0)?, "task_id": r.get::<_, i64>(1)?, "what": r.get::<_, String>(2)?})))?;
            rows.collect::<Result<Vec<_>, _>>()
        })?;
        Ok(json!({
            "tasks": active.iter().map(|t| self.task_brief(t)).collect::<Vec<_>>(),
            "approvals_waiting": pending,
            "machines": self.machines_view(acct)?.iter().map(|m| json!({"name": m["name"], "online": m["online"],
                "os": m["facts"]["os"], "agents": m["facts"]["agents"].as_array().map(|a| a.iter().map(|x| x["id"].clone()).collect::<Vec<_>>()),
                "active_tasks": m["active_tasks"]})).collect::<Vec<_>>(),
            "open_thoughts": self.store.with(|db| db.query_row("SELECT COUNT(*) FROM thoughts WHERE status='open' AND account_id=?", [acct], |r| r.get::<_, i64>(0)))?,
            // what the machines' guardrails refused in the last day (never approvable)
            "blocked_by_guardrails_last_24h": self.store.with(|db| {
                let mut st = db.prepare("SELECT e.task_id, t.title, t.machine, e.text, e.at FROM events e JOIN tasks t ON t.id=e.task_id                                          WHERE e.kind='blocked' AND t.account_id=? AND e.at>? ORDER BY e.at DESC LIMIT 20")?;
                let rows = st.query_map(params![acct, now() - 86400.0], |r| Ok(json!({"task_id": r.get::<_, i64>(0)?, "task": r.get::<_, String>(1)?,
                    "machine": r.get::<_, String>(2)?, "what": r.get::<_, String>(3)?, "at": r.get::<_, f64>(4)?})))?;
                rows.collect::<Result<Vec<_>, _>>()
            })?,
        }))
    }

    pub fn projects(&self, acct: Acct) -> anyhow::Result<Value> {
        let mut out: Vec<Value> = vec![];
        for m in self.machines_view(acct)? {
            for p in m["facts"]["projects"].as_array().cloned().unwrap_or_default() {
                out.push(json!({"project": p, "machine": m["name"], "online": m["online"]}));
            }
        }
        Ok(json!(out))
    }

    // ================================================================== thoughts

    pub fn add_thoughts(&self, acct: Acct, items: &[Value]) -> anyhow::Result<Value> {
        if items.len() > 200 || items.iter().any(|it| it["text"].as_str().map(|t| t.len()).unwrap_or(0) > 20_000) {
            return user_err("Too much at once: at most 200 thoughts, each under 20,000 characters.");
        }
        let have: i64 = self.store.with(|db| db.query_row("SELECT COUNT(*) FROM thoughts WHERE account_id=?", [acct], |r| r.get(0)))?;
        if have + items.len() as i64 > MAX_THOUGHTS {
            return user_err(format!("This account already holds {have} thoughts (the most is {MAX_THOUGHTS}). Remove some first."));
        }
        let mut saved = vec![];
        for it in items {
            let text = it["text"].as_str().unwrap_or("").trim();
            if text.is_empty() { continue; }
            let backlog = it["backlog"].as_str().filter(|s| !s.is_empty()).unwrap_or("inbox").to_lowercase();
            let prio = it["priority"].as_i64().unwrap_or(2).clamp(1, 3);
            let id = self.store.with(|db| {
                db.execute("INSERT OR IGNORE INTO backlogs(account_id, name, created) VALUES(?,?,?)", params![acct, backlog, now()])?;
                db.insert("INSERT INTO thoughts(account_id, text, backlog, priority, created, updated) VALUES(?,?,?,?,?,?)",
                          params![acct, text, backlog, prio, now(), now()])
            })?;
            saved.push(json!({"id": id, "backlog": backlog}));
        }
        Ok(json!({"saved": saved}))
    }

    pub fn thoughts(&self, acct: Acct, backlog: Option<&str>, status: &str, search: Option<&str>, limit: i64) -> anyhow::Result<Vec<Value>> {
        self.store.with(|db| {
            let mut st = db.prepare("SELECT id, text, backlog, status, priority, notes, created FROM thoughts \
                WHERE account_id=?5 AND (CAST(?1 AS TEXT) IS NULL OR backlog=?1) AND (CAST(?2 AS TEXT)='all' OR status=?2) \
                AND (CAST(?3 AS TEXT) IS NULL OR text LIKE '%'||?3||'%') \
                ORDER BY priority, id DESC LIMIT ?4")?;
            let rows = st.query_map(params![backlog, status, search, limit, acct], |r| Ok(json!({
                "id": r.get::<_, i64>(0)?, "text": r.get::<_, String>(1)?, "backlog": r.get::<_, String>(2)?,
                "status": r.get::<_, String>(3)?, "priority": r.get::<_, i64>(4)?, "notes": r.get::<_, String>(5)?,
                "created": r.get::<_, f64>(6)?})))?;
            rows.collect()
        })
    }

    pub fn update_thought(&self, acct: Acct, id: i64, a: &Value) -> anyhow::Result<Value> {
        let mine = self.store.with(|db| db.query_row("SELECT 1 FROM thoughts WHERE id=? AND account_id=?", params![id, acct], |_| Ok(())).optional())?;
        if mine.is_none() {
            return user_err(format!("No thought #{id}"));
        }
        self.store.with(|db| {
            if let Some(v) = a["text"].as_str() { db.execute("UPDATE thoughts SET text=? WHERE id=?", params![v, id])?; }
            if let Some(v) = a["backlog"].as_str() {
                db.execute("INSERT OR IGNORE INTO backlogs(account_id, name, created) VALUES(?,?,?)", params![acct, v, now()])?;
                db.execute("UPDATE thoughts SET backlog=? WHERE id=?", params![v, id])?;
            }
            if let Some(v) = a["status"].as_str() { db.execute("UPDATE thoughts SET status=? WHERE id=?", params![v, id])?; }
            if let Some(v) = a["priority"].as_i64() { db.execute("UPDATE thoughts SET priority=? WHERE id=?", params![v, id])?; }
            if let Some(v) = a["add_note"].as_str() {
                db.execute("UPDATE thoughts SET notes = notes || CASE WHEN notes='' THEN '' ELSE char(10) END || ? WHERE id=?", params![v, id])?;
            }
            db.execute("UPDATE thoughts SET updated=? WHERE id=?", params![now(), id])?;
            Ok(())
        })?;
        Ok(json!({"id": id, "updated": true}))
    }

    pub fn backlogs(&self, acct: Acct) -> anyhow::Result<Value> {
        Ok(json!(self.store.with(|db| {
            let mut st = db.prepare("SELECT b.name, b.description, (SELECT COUNT(*) FROM thoughts t WHERE t.account_id=b.account_id \
                                     AND t.backlog=b.name AND t.status='open') FROM backlogs b WHERE b.account_id=? ORDER BY b.name")?;
            let rows = st.query_map([acct], |r| Ok(json!({"name": r.get::<_, String>(0)?, "description": r.get::<_, String>(1)?, "open": r.get::<_, i64>(2)?})))?;
            rows.collect::<Result<Vec<_>, _>>()
        })?))
    }
}

/// The last update answer per machine: (ok, message, when).
pub fn updates() -> &'static Mutex<HashMap<String, (bool, String, f64)>> {
    static U: std::sync::OnceLock<Mutex<HashMap<String, (bool, String, f64)>>> = std::sync::OnceLock::new();
    U.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Tasks waiting for their first machine to push the branch: task -> (account, new machine, instruction).
type Handoff = (Acct, String, String, Option<sign::Auth>);
fn handoffs() -> &'static Mutex<HashMap<i64, Handoff>> {
    static H: std::sync::OnceLock<Mutex<HashMap<i64, Handoff>>> = std::sync::OnceLock::new();
    H.get_or_init(|| Mutex::new(HashMap::new()))
}

/// A one-time sign-in code for an account (stored hashed; usable by the CLI without a running hub).
pub fn new_claim_code(store: &Store, acct: Acct, ttl: f64) -> String {
    let code = random_token(18);
    let _ = store.with(|db| {
        db.execute("DELETE FROM claim_codes WHERE expires<=?", [now()])?;
        db.execute("INSERT INTO claim_codes(hash, account_id, expires) VALUES(?,?,?)", params![sha256_hex(&code), acct, now() + ttl])
    });
    code
}

pub fn clean_name(s: &str) -> String {
    s.trim().to_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' }).collect::<String>()
        .trim_matches('-').to_string()
}

/// The end of a log, for a line on the board. A sealed log can't be cut (the hub can't read it): it is kept whole.
fn shown(s: &str, n: usize) -> String {
    if seal::has_token(s) { s.to_string() } else { tail(s, n) }
}

pub fn tail(s: &str, n: usize) -> String {
    let c: Vec<char> = s.chars().collect();
    if c.len() <= n { s.to_string() } else { c[c.len() - n..].iter().collect() }
}

#[cfg(test)]
mod account_tests {
    use super::*;

    #[test]
    fn a_pairing_code_never_replaces_a_machine() {
        let dir = std::env::temp_dir().join(format!("lanely-pair-{}", rand::random::<u32>()));
        let h = Hub::new(HubConfig::default(), Store::open_file(&dir.join("t.db")).unwrap()).unwrap();
        let first = h.pair(&h.new_pair_code(OWNER), "dell").unwrap();
        let hash = |h: &Hub| h.store.with(|db| db.query_row("SELECT token_hash FROM machines WHERE name='dell'", (), |r| r.get::<_, String>(0))).unwrap();
        let before = hash(&h);
        assert_eq!(before, sha256_hex(first["token"].as_str().unwrap()));
        // a second code, used with the same name: refused, the machine keeps its key, the code still works for another name
        let code = h.new_pair_code(OWNER);
        let e = h.pair(&code, "Dell").unwrap_err().to_string();
        assert!(e.contains("already has a machine called dell"), "{e}");
        assert_eq!(hash(&h), before);
        assert!(h.pair(&code, "dell-2").is_ok());
        assert!(h.pair(&code, "dell-3").is_err(), "a code works once");
        // removed first, the name is free again
        h.remove_machine(OWNER, "dell").unwrap();
        assert!(h.pair(&h.new_pair_code(OWNER), "dell").is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }

    fn count(h: &Hub, table: &str, acct: Acct) -> i64 {
        let col = if table == "accounts" { "id" } else { "account_id" };
        h.store.with(|db| db.query_row(&format!("SELECT COUNT(*) FROM {table} WHERE {col}=?"), [acct], |r| r.get(0))).unwrap()
    }

    #[test]
    fn deleting_an_account_takes_everything_of_it_and_nothing_else() {
        let dir = std::env::temp_dir().join(format!("lanely-del-{}", rand::random::<u32>()));
        let h = Hub::new(HubConfig::default(), Store::open_file(&dir.join("t.db")).unwrap()).unwrap();
        let (a, b) = (h.create_account("ann").unwrap(), h.create_account("bo").unwrap());
        for acct in [a, b] {
            h.new_session(acct, "Phone").unwrap();
            h.store.with(|db| {
                db.execute("INSERT INTO machines(account_id, name, token_hash, created) VALUES(?, 'dell', ?, 0)", params![acct, format!("h{acct}")])?;
                let t = db.insert("INSERT INTO tasks(account_id, title, project, prompt) VALUES(?, 't', 'p', 'x')", params![acct])?;
                db.execute("INSERT INTO events(task_id, at, kind, text) VALUES(?, 0, 'note', 'hi')", params![t])?;
                db.execute("INSERT INTO thoughts(account_id, text, backlog) VALUES(?, 'idea', 'inbox')", params![acct])?;
                db.execute("INSERT INTO outbox(machine, frame, created) VALUES(?, '{}', 0)", params![mkey(acct, "dell")])?;
                db.execute("INSERT INTO oauth_tokens(hash, account_id, kind, client_id, client_name, user, resource, created, expires)                             VALUES(?, ?, 'access', 'c', 'Claude', 'u', 'r', 0, 9e12)", params![format!("tok{acct}"), acct])?;
                Ok(())
            }).unwrap();
        }
        h.delete_account(a).unwrap();
        for t in ["accounts", "tasks", "thoughts", "backlogs", "machines", "devices", "oauth_tokens"] {
            assert_eq!(count(&h, t, a), 0, "{t} of the deleted account");
            assert!(count(&h, t, b) > 0, "{t} of the other account");
        }
        let left = |sql: &str| h.store.with(|db| db.query_row(sql, (), |r| r.get::<_, i64>(0))).unwrap();
        assert_eq!(left("SELECT COUNT(*) FROM events"), 1);
        assert_eq!(left("SELECT COUNT(*) FROM outbox"), 1);
        // the hub's own account stays
        assert!(h.delete_account(OWNER).is_err());
        assert_eq!(count(&h, "accounts", OWNER), 1);
        let _ = std::fs::remove_dir_all(dir);
    }
}
