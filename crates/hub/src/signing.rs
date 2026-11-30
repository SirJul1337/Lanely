//! Signed requests, on the hub's side. The hub is not the judge here: each machine checks the owner's
//! signature itself (protocol sign.rs, runner trust.rs). The hub keeps the account's device keys so it
//! can hand them to that account's machines, checks signatures early to give a clear answer, passes
//! each signed request along with its frame, and holds what an AI app starts until the owner confirms
//! it on one of their devices.
use crate::hub::{changed, mkey, user_err, Acct, Hub};
use crate::store::now;
use lanely_protocol::seal;
use lanely_protocol::sign::{self, Auth, Intent, Signer};
use lanely_protocol::Msg;
use crate::db::{params, OptionalExtension};
use serde_json::{json, Value};

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS signers(account_id INTEGER NOT NULL, id TEXT NOT NULL, name TEXT NOT NULL DEFAULT '', public TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending', created REAL, PRIMARY KEY(account_id, id));
CREATE TABLE IF NOT EXISTS trust_log(id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL, frame TEXT NOT NULL, created REAL);
CREATE TABLE IF NOT EXISTS task_auth(task_id INTEGER PRIMARY KEY, auth TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS content_keys(account_id INTEGER PRIMARY KEY, public TEXT NOT NULL, secret TEXT NOT NULL, created REAL);
CREATE TABLE IF NOT EXISTS key_wraps(account_id INTEGER NOT NULL, recipient TEXT NOT NULL, wrap TEXT NOT NULL, frame TEXT NOT NULL DEFAULT '',
  created REAL, PRIMARY KEY(account_id, recipient));";

/// Columns added to `signers` after the first version.
pub const MIGRATE: &[&str] = &["ALTER TABLE signers ADD COLUMN box TEXT NOT NULL DEFAULT ''", "ALTER TABLE signers ADD COLUMN box_sig TEXT NOT NULL DEFAULT ''"];

/// Who is asking, beyond the account: `auth` is the device's signed request when there is one; `via`
/// names a caller that can't sign (an AI app, a script with a token, something on the hub's own PC).
#[derive(Debug, Clone, Default)]
pub struct By {
    pub via: Option<String>,
    pub label: String,
    pub auth: Option<Auth>,
}

impl By {
    /// From a request body's `auth` and the caller.
    pub fn from(who: &crate::auth::Who, body: &Value) -> By {
        let auth: Option<Auth> = serde_json::from_value(body["auth"].clone()).ok().filter(|a: &Auth| a.signed());
        By { via: who.app.clone(), label: who.app_label.clone(), auth }
    }
    /// The hub itself (nobody is asking): never signed.
    pub fn hub() -> By {
        By::default()
    }
    fn who(&self) -> String {
        if self.label.is_empty() { "an app".into() } else { self.label.clone() }
    }
}

const NEEDS_DEVICE: &str = "This account signs its requests, so this has to be done on one of your signed-in devices";

impl Hub {
    pub fn signers(&self, acct: Acct, status: &str) -> Vec<Signer> {
        self.store.with(|db| {
            let mut st = db.prepare("SELECT id, name, public FROM signers WHERE account_id=? AND status=? ORDER BY created, id")?;
            let rows = st.query_map(params![acct, status], |r| Ok(Signer { id: r.get(0)?, name: r.get(1)?, public: r.get(2)? }))?;
            rows.collect::<Result<Vec<_>, _>>()
        }).unwrap_or_default()
    }

    /// Does this account sign its requests (has at least one trusted device key)?
    pub fn signing_on(&self, acct: Acct) -> bool {
        !self.signers(acct, "active").is_empty()
    }

    fn unsigned_apps(&self, acct: Acct) -> Vec<String> {
        self.prefs(acct).ok().and_then(|p| serde_json::from_value(p["unsigned_apps"].clone()).ok()).unwrap_or_default()
    }

    /// The intent of a signed request, if one of the account's trusted keys signed it.
    pub fn verified(&self, acct: Acct, auth: &Auth) -> anyhow::Result<Intent> {
        let Some(s) = self.signers(acct, "active").into_iter().find(|s| s.id == auth.key) else {
            return user_err("This device's key isn't trusted for your account yet. Approve it under Settings > Signing on a device that is.");
        };
        if !sign::verify(&s.public, &auth.intent, &auth.sig) {
            return user_err("That request's signature is wrong.");
        }
        Intent::parse(&auth.intent).map_err(|e| crate::hub::UserError(e).into())
    }

    /// The frame to send for a request to `machine`: with the owner's signature when they signed it,
    /// as it is when the account doesn't sign, marked with the app's name when the owner lets that app
    /// work unsigned. Otherwise the request is refused here (the machine would refuse it anyway).
    pub fn gate(&self, acct: Acct, by: &By, machine: &str, msg: Msg) -> anyhow::Result<Msg> {
        if let Some(auth) = &by.auth {
            let i = self.verified(acct, auth)?;
            sign::covers(&i, &msg, machine).map_err(crate::hub::UserError)?;
            return Ok(Msg::Authorized { msg: Box::new(msg), auth: auth.clone() });
        }
        if !self.signing_on(acct) || sign::harmless(&msg) {
            return Ok(msg);
        }
        match &by.via {
            Some(app) if self.unsigned_apps(acct).contains(app) && !matches!(msg, Msg::RunnerUpdate { .. } | Msg::ProjectDeploy { .. }) =>
                Ok(Msg::Authorized { msg: Box::new(msg), auth: Auth::via(app) }),
            Some(_) => user_err(format!("{NEEDS_DEVICE}, not from {}. (You can let an app work without it under Settings > AI apps.)", by.who())),
            None => user_err(format!("{NEEDS_DEVICE}. This browser has no trusted key: open Settings > Signing.")),
        }
    }

    pub fn task_auth(&self, id: i64) -> Option<Auth> {
        self.store.with(|db| db.query_row("SELECT auth FROM task_auth WHERE task_id=?", [id], |r| r.get::<_, String>(0)).optional())
            .ok().flatten().and_then(|s| serde_json::from_str(&s).ok())
    }

    pub fn set_task_auth(&self, id: i64, auth: &Auth) -> anyhow::Result<()> {
        self.store.with(|db| db.execute("INSERT INTO task_auth(task_id, auth) VALUES(?,?) ON CONFLICT(task_id) DO UPDATE SET auth=excluded.auth",
                                        params![id, serde_json::to_string(auth).unwrap()]))?;
        Ok(())
    }

    /// A task's start frame, with the signature (or app mark) the task was started with.
    pub fn with_task_auth(&self, id: i64, msg: Msg) -> Msg {
        match self.task_auth(id) {
            Some(auth) => Msg::Authorized { msg: Box::new(msg), auth },
            None => msg,
        }
    }

    /// Should this unsigned new task wait for the owner's confirmation? (The account signs, and the
    /// caller is not an app the owner lets work unsigned.)
    pub fn must_confirm(&self, acct: Acct, by: &By) -> bool {
        by.auth.is_none() && self.signing_on(acct) && !by.via.as_ref().map(|a| self.unsigned_apps(acct).contains(a)).unwrap_or(false)
    }

    // ------------------------------------------------------------------ keys and what machines are told

    /// Add a frame to the account's trust log and send it to every machine that's online. Machines
    /// that are off get the whole log, in order, when they connect.
    fn tell_machines(&self, acct: Acct, frame: Msg) -> anyhow::Result<()> {
        self.store.with(|db| db.execute("INSERT INTO trust_log(account_id, frame, created) VALUES(?,?,?)",
                                        params![acct, serde_json::to_string(&frame).unwrap(), now()]))?;
        for c in self.runners.lock().unwrap().values().filter(|c| c.acct == acct && c.facts.signing) {
            let _ = c.tx.send(frame.clone());
        }
        Ok(())
    }

    /// Everything a connecting machine needs to know about the account's keys and apps.
    pub fn trust_frames(&self, acct: Acct) -> Vec<Msg> {
        self.store.with(|db| {
            let mut st = db.prepare("SELECT frame FROM trust_log WHERE account_id=? ORDER BY id")?;
            let rows = st.query_map([acct], |r| r.get::<_, String>(0))?;
            rows.collect::<Result<Vec<_>, _>>()
        }).unwrap_or_default().into_iter().filter_map(|f| serde_json::from_str(&f).ok()).collect()
    }

    /// A machine reports which keys it trusts now.
    pub fn on_trust_state(&self, acct: Acct, machine: &str, signers: Vec<String>, apps: Vec<String>, sealed: bool) -> anyhow::Result<()> {
        if let Some(c) = self.runners.lock().unwrap().get_mut(&mkey(acct, machine)) {
            c.facts.signers = signers.clone();
            c.facts.unsigned_apps = apps.clone();
            c.facts.sealed = sealed;
        }
        self.store.with(|db| {
            let facts: Option<String> = db.query_row("SELECT facts FROM machines WHERE account_id=? AND name=?", params![acct, machine], |r| r.get(0)).optional()?;
            let Some(mut f) = facts.and_then(|f| serde_json::from_str::<Value>(&f).ok()).filter(|f| f.is_object()) else { return Ok(0) };
            f["signers"] = json!(signers);
            f["unsigned_apps"] = json!(apps);
            f["sealed"] = json!(sealed);
            db.execute("UPDATE machines SET facts=? WHERE account_id=? AND name=?", params![f.to_string(), acct, machine])
        })?;
        changed(acct, "machine");
        Ok(())
    }

    pub fn signing_view(&self, acct: Acct) -> anyhow::Result<Value> {
        let keys: Vec<Value> = self.store.with(|db| {
            let mut st = db.prepare("SELECT id, name, public, status, created, box, box_sig FROM signers WHERE account_id=? AND status<>'removed' ORDER BY created, id")?;
            let rows = st.query_map([acct], |r| Ok(json!({"id": r.get::<_, String>(0)?, "show": sign::show_id(&r.get::<_, String>(0)?),
                "name": r.get::<_, String>(1)?, "public": r.get::<_, String>(2)?, "status": r.get::<_, String>(3)?, "created": r.get::<_, Option<f64>>(4)?,
                "box": r.get::<_, String>(5)?, "box_sig": r.get::<_, String>(6)?})))?;
            rows.collect::<Result<Vec<_>, _>>()
        })?;
        let machines: Vec<Value> = self.machines_view(acct)?.into_iter().map(|m| json!({"name": m["name"], "online": m["online"],
            "can_check": m["facts"]["signing"].as_bool().unwrap_or(false), "signers": m["facts"]["signers"], "unsigned_apps": m["facts"]["unsigned_apps"],
            "box": m["facts"]["box_key"], "sealed": m["facts"]["sealed"]})).collect();
        // Encryption: the account's public key, its private key sealed under the content key, and the
        // content key sealed for each device and machine it was shared with. All of it is ciphertext.
        let enc = self.store.with(|db| db.query_row("SELECT public, secret FROM content_keys WHERE account_id=?", [acct],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))).optional())?;
        let wraps: serde_json::Map<String, Value> = self.store.with(|db| {
            let mut st = db.prepare("SELECT recipient, wrap FROM key_wraps WHERE account_id=?")?;
            let rows = st.query_map([acct], |r| Ok((r.get::<_, String>(0)?, Value::String(r.get::<_, String>(1)?))))?;
            rows.collect::<Result<_, _>>()
        })?;
        Ok(json!({"on": self.signing_on(acct), "keys": keys, "machines": machines, "unsigned_apps": self.unsigned_apps(acct),
                  "enc": {"on": enc.is_some(), "public": enc.as_ref().map(|e| e.0.clone()), "secret": enc.as_ref().map(|e| e.1.clone()), "wraps": wraps}}))
    }

    /// A browser offers its key. The account's first key is trusted at once (and given to its
    /// machines, which take a first key on trust); later ones wait for a trusted device to approve them,
    /// unless a trusted device signed for it right away.
    pub fn signer_enroll(&self, acct: Acct, by: &By, public: &str, name: &str, boxkey: &str, box_sig: &str) -> anyhow::Result<Value> {
        if by.via.is_some() {
            return user_err("Only a signed-in browser can add its key.");
        }
        let Some(id) = sign::key_id(public) else { return user_err("That isn't a valid key.") };
        let name: String = name.chars().take(60).collect();
        let signer = Signer { id: id.clone(), name: name.clone(), public: public.trim().to_string() };
        let known: Option<String> = self.store.with(|db| db.query_row("SELECT status FROM signers WHERE account_id=? AND id=?", params![acct, id], |r| r.get(0)).optional())?;
        if known.as_deref() == Some("active") {
            // a device from before encryption adds its second key (signed with the first)
            if seal::parse_public(boxkey).is_some() && sign::verify(&signer.public, &format!("lanely-box:{}", boxkey.trim()), box_sig) {
                self.store.with(|db| db.execute("UPDATE signers SET box=?, box_sig=? WHERE account_id=? AND id=?", params![boxkey.trim(), box_sig, acct, id]))?;
            }
            return Ok(json!({"id": id, "status": "active"}));
        }
        let first = !self.signing_on(acct);
        let frame = if first {
            Some(Msg::SignerAdd { signer: signer.clone() })
        } else if by.auth.is_some() {
            Some(self.gate(acct, by, "", Msg::SignerAdd { signer: signer.clone() })?)
        } else {
            None
        };
        let status = if frame.is_some() { "active" } else { "pending" };
        // the device's second key (for receiving the content key), which it signed with the first
        let boxkey = if seal::parse_public(boxkey).is_some() && sign::verify(&signer.public, &format!("lanely-box:{}", boxkey.trim()), box_sig) { boxkey.trim() } else { "" };
        self.store.with(|db| db.execute(
            "INSERT INTO signers(account_id, id, name, public, status, created, box, box_sig) VALUES(?,?,?,?,?,?,?,?) \
             ON CONFLICT(account_id, id) DO UPDATE SET name=excluded.name, status=excluded.status, box=excluded.box, box_sig=excluded.box_sig",
            params![acct, id, name, signer.public, status, now(), boxkey, if boxkey.is_empty() { "" } else { box_sig }]))?;
        if let Some(f) = frame {
            self.tell_machines(acct, f)?;
            if first {
                self.notify(acct, "access", "Signing is on", &format!("Your machines now only do work signed by your devices. First device: {name}. \
                    Not you? Run `lanely runner signers --reset` on each machine."), "/#/settings/signing", "signing-on");
            }
        } else {
            self.notify(acct, "access", &format!("A device wants to sign: {name}"),
                        "Approve it under Settings > Signing on a device you already trust. Not you? Remove it there.", "/#/settings/signing", &format!("signer-{id}"));
        }
        changed(acct, "machine");
        Ok(json!({"id": id, "status": status, "first": first}))
    }

    /// A trusted device signs for a waiting key.
    pub fn signer_approve(&self, acct: Acct, by: &By, id: &str) -> anyhow::Result<Value> {
        let row: Option<(String, String)> = self.store.with(|db| db.query_row(
            "SELECT name, public FROM signers WHERE account_id=? AND id=? AND status='pending'", params![acct, id], |r| Ok((r.get(0)?, r.get(1)?))).optional())?;
        let Some((name, public)) = row else { return user_err("No device is waiting with that key.") };
        if by.auth.is_none() {
            return user_err(format!("{NEEDS_DEVICE}."));
        }
        let frame = self.gate(acct, by, "", Msg::SignerAdd { signer: Signer { id: id.to_string(), name, public } })?;
        self.store.with(|db| db.execute("UPDATE signers SET status='active' WHERE account_id=? AND id=?", params![acct, id]))?;
        self.tell_machines(acct, frame)?;
        changed(acct, "machine");
        Ok(json!({"id": id, "status": "active"}))
    }

    /// Stop trusting a key (signed by a trusted device), or drop one that's still waiting.
    pub fn signer_remove(&self, acct: Acct, by: &By, id: &str) -> anyhow::Result<Value> {
        let status: Option<String> = self.store.with(|db| db.query_row("SELECT status FROM signers WHERE account_id=? AND id=?", params![acct, id], |r| r.get(0)).optional())?;
        match status.as_deref() {
            Some("pending") => {
                self.store.with(|db| db.execute("DELETE FROM signers WHERE account_id=? AND id=?", params![acct, id]))?;
            }
            Some("active") => {
                if self.signers(acct, "active").len() == 1 {
                    return user_err("That's your last device key. To turn signing off, run `lanely runner signers --reset` on each machine, then choose Turn signing off here.");
                }
                if by.auth.is_none() {
                    return user_err(format!("{NEEDS_DEVICE}."));
                }
                let frame = self.gate(acct, by, "", Msg::SignerRemove { id: id.to_string() })?;
                self.store.with(|db| db.execute("UPDATE signers SET status='removed' WHERE account_id=? AND id=?", params![acct, id]))?;
                self.tell_machines(acct, frame)?;
            }
            _ => return user_err("No such device key."),
        }
        changed(acct, "machine");
        Ok(json!({"id": id, "removed": true}))
    }

    /// Let an AI app start and steer work without the owner's signature, or stop letting it.
    pub fn signer_grant(&self, acct: Acct, by: &By, app: &str, allow: bool) -> anyhow::Result<Value> {
        if !self.signing_on(acct) {
            return user_err("Signing isn't on for this account.");
        }
        if by.auth.is_none() {
            return user_err(format!("{NEEDS_DEVICE}."));
        }
        let frame = self.gate(acct, by, "", Msg::Grant { app: app.to_string(), allow })?;
        let mut apps = self.unsigned_apps(acct);
        apps.retain(|a| a != app);
        if allow { apps.push(app.to_string()); }
        self.set_prefs(acct, &json!({"unsigned_apps": apps}))?;
        self.tell_machines(acct, frame)?;
        Ok(json!({"app": app, "unsigned": allow}))
    }

    /// Forget the account's keys, once no machine of the account trusts one any more (each machine is
    /// reset on the machine itself: that is the one place a hub can't reach).
    pub fn signing_off(&self, acct: Acct, by: &By) -> anyhow::Result<Value> {
        if by.via.is_some() {
            return user_err("Only a signed-in browser can do this.");
        }
        if self.account_public(acct).is_some() {
            return user_err("Encryption is on for this account, and it needs signing: your content can only be opened with your devices' keys.");
        }
        let still: Vec<String> = self.machines_view(acct)?.into_iter()
            .filter(|m| m["facts"]["signers"].as_array().map(|a| !a.is_empty()).unwrap_or(false))
            .filter_map(|m| m["name"].as_str().map(String::from)).collect();
        if !still.is_empty() {
            return user_err(format!("These machines still only take signed work: {}. Run `lanely runner signers --reset` on each (and restart it), then try again.", still.join(", ")));
        }
        self.store.with(|db| {
            db.execute("DELETE FROM signers WHERE account_id=?", [acct])?;
            db.execute("DELETE FROM trust_log WHERE account_id=?", [acct])
        })?;
        self.set_prefs(acct, &json!({"unsigned_apps": []}))?;
        changed(acct, "machine");
        Ok(json!({"on": false}))
    }
}

// ====================================================================== sealed content

impl Hub {
    /// The account's public key, if it encrypts its content. Anything the hub receives readable for
    /// such an account is sealed with it before it is stored.
    pub fn account_public(&self, acct: Acct) -> Option<String> {
        self.store.with(|db| db.query_row("SELECT public FROM content_keys WHERE account_id=?", [acct], |r| r.get::<_, String>(0)).optional()).ok().flatten()
    }

    /// Seal one text for the account (a task an app started, a reply from an app). Unchanged when the
    /// account doesn't encrypt, or the text is sealed already.
    pub fn seal_text(&self, acct: Acct, s: &str) -> String {
        match self.account_public(acct) {
            Some(p) => seal::seal_for(&p, s),
            None => s.to_string(),
        }
    }

    /// Seal whatever is still readable in a frame from a machine (a machine without the content key yet).
    pub fn seal_frame(&self, acct: Acct, msg: &mut Msg) {
        if let Some(p) = self.account_public(acct) {
            seal::content(msg, &mut |s| *s = seal::seal_for(&p, s));
        }
    }

    /// Turn encryption on: the first device made the content key and the account's key pair. The hub
    /// gets the public key, the private key sealed under the content key, and the content key sealed
    /// for that device. From here on it can't read task content, and what is already stored is sealed.
    pub fn encryption_on(&self, acct: Acct, by: &By, public: &str, secret: &str, wraps: &Value) -> anyhow::Result<Value> {
        let Some(auth) = &by.auth else { return user_err("Turn encryption on from a device that signs (Settings > Signing).") };
        let i = self.verified(acct, auth)?;
        if i.kind() != "encrypt" || i.s("public") != public || seal::parse_public(public).is_none() || !seal::is_token(secret) {
            return user_err("That request doesn't match the key it carries.");
        }
        if self.account_public(acct).is_some() {
            return user_err("Encryption is already on for this account.");
        }
        self.store.with(|db| {
            db.execute("INSERT INTO content_keys(account_id, public, secret, created) VALUES(?,?,?,?)", params![acct, public, secret, now()])?;
            for (to, w) in wraps.as_object().into_iter().flatten() {
                if let Some(w) = w.as_str().filter(|w| seal::is_token(w)) {
                    db.execute("INSERT INTO key_wraps(account_id, recipient, wrap, created) VALUES(?,?,?,?) ON CONFLICT(account_id, recipient) DO UPDATE SET wrap=excluded.wrap, frame='', created=excluded.created", params![acct, to, w, now()])?;
                }
            }
            Ok(())
        })?;
        let n = self.seal_stored(acct, public)?;
        self.notify(acct, "access", "Encryption is on", "Task text, messages and changes are now sealed with keys only your devices and machines hold.", "/#/settings/signing", "encryption-on");
        changed(acct, "task");
        Ok(json!({"on": true, "sealed_existing": n}))
    }

    /// Seal what the account already had stored in the clear.
    fn seal_stored(&self, acct: Acct, public: &str) -> anyhow::Result<usize> {
        let s = |v: String| seal::seal_for(public, &v);
        self.store.with(|db| {
            let mut n = 0;
            // every string inside a stored JSON value (changed files, plan steps, deploy logs), not its keys or numbers
            fn leaves(v: &mut Value, public: &str) {
                match v {
                    Value::String(x) => *x = seal::seal_for(public, x),
                    Value::Array(a) => a.iter_mut().for_each(|x| leaves(x, public)),
                    Value::Object(o) => o.iter_mut().for_each(|(k, x)| if k != "status" { leaves(x, public) }),
                    _ => {}
                }
            }
            let js = |text: String| match serde_json::from_str::<Value>(&text) {
                Ok(mut v) => { leaves(&mut v, public); v.to_string() }
                Err(_) => text,
            };
            type TaskRow = (i64, String, String, String, String, String, String, String);
            let tasks: Vec<TaskRow> = db.prepare("SELECT id, prompt, original_request, last_message, needs, changes, plan, deploy FROM tasks WHERE account_id=?")?
                .query_map([acct], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?)))?.collect::<Result<_, _>>()?;
            for (id, p, o, l, needs, changes, plan, deploy) in tasks {
                db.execute("UPDATE tasks SET prompt=?, original_request=?, last_message=?, needs=?, changes=?, plan=?, deploy=? WHERE id=?",
                           params![s(p), s(o), s(l), s(needs), js(changes), js(plan), js(deploy), id])?;
                n += 1;
            }
            // what earlier requests said in the clear (their signed text), for work that is finished; and frames still waiting for a machine
            db.execute("DELETE FROM task_auth WHERE task_id IN (SELECT id FROM tasks WHERE account_id=? AND stage='done')", [acct])?;
            // frames waiting for a machine that is off: sealed too, unless signed (a signed one must arrive as it was signed)
            let waiting: Vec<(i64, String)> = db.prepare("SELECT id, frame FROM outbox WHERE machine LIKE ?")?
                .query_map([format!("{acct}:%")], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
            for (id, frame) in waiting {
                if let Ok(mut m) = serde_json::from_str::<Msg>(&frame) {
                    if !matches!(m, Msg::Authorized { .. }) {
                        seal::content(&mut m, &mut |x| *x = seal::seal_for(public, x));
                        db.execute("UPDATE outbox SET frame=? WHERE id=?", params![serde_json::to_string(&m).unwrap(), id])?;
                    }
                }
            }
            let events: Vec<(i64, String)> = db.prepare("SELECT e.id, e.text FROM events e JOIN tasks t ON t.id=e.task_id WHERE t.account_id=?")?
                .query_map([acct], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
            for (id, text) in events {
                if !seal::is_token(&text) {
                    // a line the hub wrote around sealed parts stays as it is; anything else is sealed whole
                    let text = if seal::has_token(&text) && seal::redact(&text) != text { text } else { s(text) };
                    db.execute("UPDATE events SET text=?, data=NULL WHERE id=?", params![text, id])?;
                    n += 1;
                }
            }
            let approvals: Vec<(String, String, String, String)> = db.prepare("SELECT a.id, a.summary, a.input, a.note FROM approvals a JOIN tasks t ON t.id=a.task_id WHERE t.account_id=?")?
                .query_map([acct], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?.collect::<Result<_, _>>()?;
            for (id, sm, inp, note) in approvals {
                db.execute("UPDATE approvals SET summary=?, input=?, note=? WHERE id=?", params![s(sm), s(inp), s(note), id])?;
                n += 1;
            }
            Ok(n)
        })
    }

    /// A device shares the content key with another device or a machine: the key sealed for the
    /// receiver's own public key, signed. A machine also gets the account's private key (sealed under
    /// the content key), and gets all of it again whenever it connects.
    pub fn share_key(&self, acct: Acct, by: &By, to: &str, wrap: &str) -> anyhow::Result<Value> {
        let Some(secret) = self.store.with(|db| db.query_row("SELECT secret FROM content_keys WHERE account_id=?", [acct], |r| r.get::<_, String>(0)).optional())? else {
            return user_err("Encryption isn't on for this account.");
        };
        if by.auth.is_none() || !seal::is_token(wrap) || seal::parse_public(to).is_none() {
            return user_err("Share the key from a device that signs.");
        }
        let frame = self.gate(acct, by, "", Msg::ContentKey { wrap: wrap.to_string(), account: secret })?;
        self.store.with(|db| db.execute("INSERT INTO key_wraps(account_id, recipient, wrap, frame, created) VALUES(?,?,?,?,?) ON CONFLICT(account_id, recipient) DO UPDATE SET wrap=excluded.wrap, frame=excluded.frame, created=excluded.created",
                                        params![acct, to, wrap, serde_json::to_string(&frame).unwrap(), now()]))?;
        for c in self.runners.lock().unwrap().values().filter(|c| c.acct == acct && c.facts.box_key == to) {
            let _ = c.tx.send(frame.clone());
        }
        changed(acct, "machine");
        Ok(json!({"shared": true}))
    }

    /// The signed content key for a machine that connects, if a device shared it.
    pub fn key_frame(&self, acct: Acct, box_key: &str) -> Option<Msg> {
        if box_key.is_empty() { return None; }
        self.store.with(|db| db.query_row("SELECT frame FROM key_wraps WHERE account_id=? AND recipient=? AND frame<>''", params![acct, box_key], |r| r.get::<_, String>(0)).optional())
            .ok().flatten().and_then(|f| serde_json::from_str(&f).ok())
    }
}
