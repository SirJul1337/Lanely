//! The hub's store (SQLite or PostgreSQL, see db.rs): thoughts and backlogs, tasks, their timeline, approvals, machines, tokens and the
//! outbox of frames waiting for an offline machine.
use crate::db::{params, Db, OptionalExtension, Row};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Mutex;

pub fn now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64()
}

pub type ChangeHook = Box<dyn Fn(&Value, &Value) + Send + Sync>;

pub struct Store {
    db: Mutex<Db>,
    /// Called with (old, new) after a task's stage, outcome or deploy changed (notifications).
    pub on_change: std::sync::OnceLock<ChangeHook>,
}

const SCHEMA: &str = r#"
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS accounts(id INTEGER PRIMARY KEY, name TEXT NOT NULL, created REAL);
CREATE TABLE IF NOT EXISTS backlogs(account_id INTEGER NOT NULL DEFAULT 1, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
  created REAL, PRIMARY KEY(account_id, name));
CREATE TABLE IF NOT EXISTS thoughts(
  id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL DEFAULT 1, text TEXT NOT NULL, backlog TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open',
  priority INTEGER NOT NULL DEFAULT 2, notes TEXT NOT NULL DEFAULT '', created REAL, updated REAL);
CREATE TABLE IF NOT EXISTS machines(
  id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL DEFAULT 1, name TEXT NOT NULL, token_hash TEXT NOT NULL,
  facts TEXT NOT NULL DEFAULT '{}', created REAL, last_seen REAL, revoked INTEGER NOT NULL DEFAULT 0, UNIQUE(account_id, name));
CREATE TABLE IF NOT EXISTS tasks(
  id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL DEFAULT 1, title TEXT NOT NULL, project TEXT NOT NULL, prompt TEXT NOT NULL,
  original_request TEXT NOT NULL DEFAULT '', mode TEXT NOT NULL DEFAULT 'develop', agent TEXT NOT NULL DEFAULT '',
  machine TEXT NOT NULL DEFAULT '', want_machine TEXT NOT NULL DEFAULT '', labels TEXT NOT NULL DEFAULT '[]',
  stage TEXT NOT NULL DEFAULT 'queued', status TEXT NOT NULL DEFAULT 'queued', needs TEXT NOT NULL DEFAULT '',
  last_message TEXT NOT NULL DEFAULT '', session_id TEXT, branch TEXT, changes TEXT NOT NULL DEFAULT '{}',
  plan TEXT NOT NULL DEFAULT '[]', deploy TEXT NOT NULL DEFAULT '{}', outcome TEXT NOT NULL DEFAULT '',
  thought_id INTEGER, create_project INTEGER NOT NULL DEFAULT 0, created REAL, updated REAL, done_at REAL,
  model TEXT NOT NULL DEFAULT '', want_model TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY, task_id INTEGER NOT NULL, at REAL, kind TEXT NOT NULL, text TEXT NOT NULL, data TEXT);
CREATE INDEX IF NOT EXISTS events_task ON events(task_id, id);
CREATE TABLE IF NOT EXISTS approvals(
  id TEXT PRIMARY KEY, task_id INTEGER NOT NULL, tool TEXT NOT NULL, summary TEXT NOT NULL, input TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending', note TEXT NOT NULL DEFAULT '', created REAL, answered REAL);
CREATE TABLE IF NOT EXISTS outbox(id INTEGER PRIMARY KEY, machine TEXT NOT NULL, frame TEXT NOT NULL, created REAL);
CREATE TABLE IF NOT EXISTS tokens(id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL DEFAULT 1, name TEXT NOT NULL, hash TEXT UNIQUE NOT NULL, created REAL);
CREATE TABLE IF NOT EXISTS devices(id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL DEFAULT 1, name TEXT NOT NULL, hash TEXT UNIQUE NOT NULL,
  created REAL, last_seen REAL, revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS claim_codes(hash TEXT PRIMARY KEY, account_id INTEGER NOT NULL, expires REAL NOT NULL);
"#;

pub const TASK_COLS: &str = "id, title, project, prompt, original_request, mode, agent, machine, want_machine, labels, \
    stage, status, needs, last_message, session_id, branch, changes, plan, deploy, outcome, thought_id, \
    create_project, created, updated, done_at, model, want_model, account_id, lane, tags";

fn parse(s: Option<String>, default: Value) -> Value {
    s.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(default)
}

pub fn task_from_row(r: &Row) -> crate::db::Result<Value> {
    Ok(json!({
        "id": r.get::<_, i64>(0)?, "title": r.get::<_, String>(1)?, "project": r.get::<_, String>(2)?,
        "prompt": r.get::<_, String>(3)?, "original_request": r.get::<_, String>(4)?,
        "mode": r.get::<_, String>(5)?, "agent": r.get::<_, String>(6)?, "machine": r.get::<_, String>(7)?,
        "want_machine": r.get::<_, String>(8)?, "labels": parse(r.get(9)?, json!([])),
        "stage": r.get::<_, String>(10)?, "status": r.get::<_, String>(11)?, "needs": r.get::<_, String>(12)?,
        "last_message": r.get::<_, String>(13)?, "session_id": r.get::<_, Option<String>>(14)?,
        "branch": r.get::<_, Option<String>>(15)?, "changes": parse(r.get(16)?, json!({})),
        "plan": parse(r.get(17)?, json!([])), "deploy": parse(r.get(18)?, json!({})),
        "outcome": r.get::<_, String>(19)?, "thought_id": r.get::<_, Option<i64>>(20)?,
        "create_project": r.get::<_, i64>(21)? != 0,
        "created": r.get::<_, Option<f64>>(22)?, "updated": r.get::<_, Option<f64>>(23)?,
        "done_at": r.get::<_, Option<f64>>(24)?,
        "model": r.get::<_, String>(25)?, "want_model": r.get::<_, String>(26)?,
        "account_id": r.get::<_, i64>(27)?,
        // '' = the column of its stage; 'backlog' or 'lane:<id>' when moved there by hand
        "lane": r.get::<_, String>(28)?,
        // your own labels on the card ("priority: high", "bug"); `labels` above are the machine's
        "tags": parse(r.get(29)?, json!([])),
    }))
}

/// Databases from before accounts (SQLite only: PostgreSQL hubs started after them): everything
/// becomes account 1 (the owner). Tables whose unique keys change (machines, backlogs) are rebuilt; the
/// rest get a column.
fn migrate_accounts(db: &Db) -> crate::db::Result<()> {
    for t in ["tasks", "thoughts", "tokens", "devices", "push_subs", "oauth_codes", "oauth_tokens"] {
        let exists = db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?")?.exists([t])?;
        if exists && !db.has_column(t, "account_id") {
            db.execute(&format!("ALTER TABLE {t} ADD COLUMN account_id INTEGER NOT NULL DEFAULT 1"), ())?;
        }
    }
    if !db.has_column("machines", "account_id") {
        db.execute_batch("BEGIN;
            CREATE TABLE machines_new(id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL DEFAULT 1, name TEXT NOT NULL, token_hash TEXT NOT NULL,
              facts TEXT NOT NULL DEFAULT '{}', created REAL, last_seen REAL, revoked INTEGER NOT NULL DEFAULT 0, UNIQUE(account_id, name));
            INSERT INTO machines_new(id, account_id, name, token_hash, facts, created, last_seen, revoked)
              SELECT id, 1, name, token_hash, facts, created, last_seen, revoked FROM machines;
            DROP TABLE machines; ALTER TABLE machines_new RENAME TO machines;
            UPDATE outbox SET machine = '1:' || machine WHERE machine NOT LIKE '%:%';
            COMMIT;")?;
    }
    if !db.has_column("backlogs", "account_id") {
        db.execute_batch("BEGIN;
            CREATE TABLE backlogs_new(account_id INTEGER NOT NULL DEFAULT 1, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
              created REAL, PRIMARY KEY(account_id, name));
            INSERT INTO backlogs_new(account_id, name, description, created) SELECT 1, name, description, created FROM backlogs;
            DROP TABLE backlogs; ALTER TABLE backlogs_new RENAME TO backlogs;
            COMMIT;")?;
    }
    Ok(())
}

/// The PostgreSQL driver waits on a runtime of its own, which it can't do on one of the hub's
/// own async threads: step off it for the length of the call.
fn off_the_runtime<R>(f: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current() {
        Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => tokio::task::block_in_place(f),
        _ => f(),
    }
}

impl Store {
    /// The hub's store: PostgreSQL when `[hub] database` (or LANELY_DATABASE_URL) is set, else the
    /// file `lanely.db` in the data folder.
    pub fn open(cfg: &crate::config::HubConfig) -> anyhow::Result<Self> {
        if cfg.hub.database.trim().is_empty() {
            return Self::open_file(&cfg.hub.data_dir.join("lanely.db"));
        }
        let db = off_the_runtime(|| Db::postgres(cfg.hub.database.trim()))?;
        off_the_runtime(|| Self::prepare(&db))?;
        tracing::debug!("the hub's data is in PostgreSQL");
        Ok(Self { db: Mutex::new(db), on_change: std::sync::OnceLock::new() })
    }

    pub fn open_file(path: &Path) -> anyhow::Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let db = Db::sqlite(path)?;
        Self::prepare(&db)?;
        Ok(Self { db: Mutex::new(db), on_change: std::sync::OnceLock::new() })
    }

    /// Make the tables, and bring an older database up to date.
    fn prepare(db: &Db) -> crate::db::Result<()> {
        db.execute_batch(SCHEMA)?;
        db.execute_batch(crate::oauth::SCHEMA)?;
        db.execute_batch(crate::passkey::SCHEMA)?;
        db.execute_batch(crate::social::SCHEMA)?;
        db.execute_batch(crate::signing::SCHEMA)?;
        db.execute_batch(crate::waitlist::SCHEMA)?;
        db.execute_batch(crate::totp::SCHEMA)?;
        // columns added after the first version (PostgreSQL: ADD COLUMN IF NOT EXISTS; SQLite: the error just means it's there)
        let added = ["ALTER TABLE tasks ADD COLUMN model TEXT NOT NULL DEFAULT ''",
                     "ALTER TABLE tasks ADD COLUMN want_model TEXT NOT NULL DEFAULT ''",
                     "ALTER TABLE tasks ADD COLUMN lane TEXT NOT NULL DEFAULT ''",
                     "ALTER TABLE tasks ADD COLUMN tags TEXT NOT NULL DEFAULT '[]'",
                     "ALTER TABLE machines ADD COLUMN prefs TEXT NOT NULL DEFAULT '{}'",
                     "ALTER TABLE machines ADD COLUMN limits TEXT NOT NULL DEFAULT '{}'",
                     "ALTER TABLE accounts ADD COLUMN prefs TEXT NOT NULL DEFAULT '{}'"];
        for sql in added.iter().chain(crate::signing::MIGRATE) {
            let _ = db.execute_batch(sql);
        }
        if !db.is_postgres() {
            migrate_accounts(db)?;
        }
        db.execute_batch("CREATE INDEX IF NOT EXISTS tasks_account ON tasks(account_id, stage);
                          CREATE INDEX IF NOT EXISTS machines_token ON machines(token_hash);
                          CREATE TABLE IF NOT EXISTS lanes(id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL, name TEXT NOT NULL,
                            pos REAL NOT NULL, created REAL);
                          CREATE INDEX IF NOT EXISTS lanes_account ON lanes(account_id, pos);
                          CREATE TABLE IF NOT EXISTS task_labels(account_id INTEGER NOT NULL, name TEXT NOT NULL, color TEXT NOT NULL DEFAULT 'grey',
                            created REAL, PRIMARY KEY(account_id, name))")?;
        db.execute("INSERT OR IGNORE INTO accounts(id, name, created) VALUES(1, 'owner', ?)", params![now()])?;
        db.execute("INSERT OR IGNORE INTO backlogs(account_id, name, description, created) VALUES(1, 'inbox','Unsorted thoughts',?)",
                   params![now()])?;
        if db.is_postgres() {
            // account 1 was put in by number: the next account must not get that number again
            db.query_row("SELECT setval(pg_get_serial_sequence('accounts', 'id'), (SELECT MAX(id) FROM accounts))", (), |_| Ok(()))?;
        }
        Ok(())
    }

    pub fn with<T>(&self, f: impl FnOnce(&Db) -> crate::db::Result<T>) -> anyhow::Result<T> {
        let db = self.db.lock().unwrap();
        if db.is_postgres() {
            return Ok(off_the_runtime(|| { db.check(); f(&db) })?);
        }
        Ok(f(&db)?)
    }

    // ------------------------------------------------------------------ tasks

    pub fn task(&self, id: i64) -> anyhow::Result<Option<Value>> {
        self.with(|db| {
            db.query_row(&format!("SELECT {TASK_COLS} FROM tasks WHERE id=?"), [id], task_from_row).optional()
        })
    }

    pub fn tasks_where(&self, clause: &str, args: &[&dyn crate::db::ToVal]) -> anyhow::Result<Vec<Value>> {
        self.with(|db| {
            let mut st = db.prepare(&format!("SELECT {TASK_COLS} FROM tasks WHERE {clause}"))?;
            let rows = st.query_map(args, task_from_row)?;
            rows.collect()
        })
    }

    /// Update task fields. Values are JSON; objects/arrays are stored as JSON text.
    pub fn set_task(&self, id: i64, fields: &[(&str, Value)]) -> anyhow::Result<()> {
        const ALLOWED: &[&str] = &["stage", "status", "needs", "last_message", "session_id", "branch", "changes",
            "plan", "deploy", "outcome", "machine", "done_at", "title", "model", "agent", "lane", "want_machine", "tags"];
        // When the work moves on (a new stage), the card leaves a lane it was put in by hand.
        let clear_lane = fields.iter().any(|(k, _)| *k == "stage") && !fields.iter().any(|(k, _)| *k == "lane");
        let mut fields = fields.to_vec();
        if clear_lane {
            fields.push(("lane", serde_json::Value::String(String::new())));
        }
        let fields = &fields[..];
        let watch = self.on_change.get().is_some() && fields.iter().any(|(k, _)| matches!(*k, "stage" | "outcome" | "deploy"));
        let old = if watch { self.task(id)? } else { None };
        self.write_task(id, fields, ALLOWED)?;
        if let (Some(old), Some(hook)) = (old, self.on_change.get()) {
            if let Some(new) = self.task(id)? {
                hook(&old, &new);
            }
        }
        Ok(())
    }

    fn write_task(&self, id: i64, fields: &[(&str, Value)], allowed: &[&str]) -> anyhow::Result<()> {
        let r = self.write_task_inner(id, fields, allowed);
        // tell that account's open boards
        if let Ok(Some(acct)) = self.with(|db| db.query_row("SELECT account_id FROM tasks WHERE id=?", [id], |r| r.get::<_, i64>(0)).optional()) {
            crate::hub::changed(acct, "task");
        }
        r
    }

    fn write_task_inner(&self, id: i64, fields: &[(&str, Value)], allowed: &[&str]) -> anyhow::Result<()> {
        self.with(|db| {
            for (k, v) in fields {
                assert!(allowed.contains(k), "set_task: {k} not allowed");
                let sql = format!("UPDATE tasks SET {k}=?, updated=? WHERE id=?");
                match v {
                    Value::Null => db.execute(&sql, params![Option::<String>::None, now(), id])?,
                    Value::String(s) => db.execute(&sql, params![s, now(), id])?,
                    Value::Number(n) => db.execute(&sql, params![n.as_f64(), now(), id])?,
                    other => db.execute(&sql, params![other.to_string(), now(), id])?,
                };
            }
            Ok(())
        })
    }

    pub fn event(&self, task_id: i64, kind: &str, text: &str, data: Option<&Value>) -> anyhow::Result<()> {
        self.with(|db| {
            db.execute("INSERT INTO events(task_id, at, kind, text, data) VALUES(?,?,?,?,?)",
                       params![task_id, now(), kind, text, data.map(|d| d.to_string())])?;
            Ok(())
        })
    }

    pub fn events(&self, task_id: i64, limit: i64) -> anyhow::Result<Vec<Value>> {
        self.with(|db| {
            let mut st = db.prepare(
                "SELECT at, kind, text FROM (SELECT * FROM events WHERE task_id=? ORDER BY id DESC LIMIT ?) AS recent ORDER BY id")?;
            let rows = st.query_map(params![task_id, limit], |r| {
                Ok(json!({"at": r.get::<_, f64>(0)?, "kind": r.get::<_, String>(1)?, "text": r.get::<_, String>(2)?}))
            })?;
            rows.collect()
        })
    }

    // ------------------------------------------------------------------ machines

    /// (machine id, name, account) for a runner token.
    pub fn machine_by_token(&self, token_hash: &str) -> anyhow::Result<Option<(i64, String, i64)>> {
        self.with(|db| {
            db.query_row("SELECT id, name, account_id FROM machines WHERE token_hash=? AND revoked=0", [token_hash],
                         |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional()
        })
    }

    /// One account's machines.
    pub fn machines(&self, acct: i64) -> anyhow::Result<Vec<Value>> {
        self.with(|db| {
            let mut st = db.prepare("SELECT id, name, facts, created, last_seen, prefs, limits FROM machines WHERE account_id=? AND revoked=0 ORDER BY name")?;
            let rows = st.query_map([acct], |r| {
                Ok(json!({"id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?,
                          "facts": parse(r.get(2)?, json!({})), "created": r.get::<_, Option<f64>>(3)?,
                          "last_seen": r.get::<_, Option<f64>>(4)?,
                          // set on the board: {"agent": "claude", "models": {"claude": "opus"}}
                          "prefs": parse(r.get(5)?, json!({})),
                          // the AI subscriptions' limits, as the machine last read them
                          "limits": parse(r.get(6)?, json!({}))}))
            })?;
            rows.collect()
        })
    }

    // ------------------------------------------------------------------ outbox

    pub fn outbox_push(&self, machine: &str, frame: &Value) -> anyhow::Result<()> {
        self.with(|db| {
            db.execute("INSERT INTO outbox(machine, frame, created) VALUES(?,?,?)",
                       params![machine, frame.to_string(), now()])?;
            Ok(())
        })
    }

    pub fn outbox_take(&self, machine: &str) -> anyhow::Result<Vec<Value>> {
        self.with(|db| {
            let mut st = db.prepare("SELECT frame FROM outbox WHERE machine=? ORDER BY id")?;
            let rows: Vec<String> = st.query_map([machine], |r| r.get(0))?.collect::<Result<_, _>>()?;
            db.execute("DELETE FROM outbox WHERE machine=?", [machine])?;
            Ok(rows.into_iter().filter_map(|s| serde_json::from_str(&s).ok()).collect())
        })
    }
}

pub fn sha256_hex(s: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(s.as_bytes()))
}

pub fn random_token(bytes: usize) -> String {
    use rand::RngCore;
    let mut b = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut b);
    hex::encode(b)
}
