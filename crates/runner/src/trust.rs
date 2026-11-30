//! Whose word this machine takes. Once it trusts at least one device key, it only does work that one
//! of those keys signed (see the protocol's sign.rs); the hub can pass requests along but not make
//! them. Kept in `signers.json` next to runner.toml, a folder the agents can't write to.
//!
//! The keys get here in three ways: with the pairing answer, as the first key the hub offers while
//! the list is still empty (trust on first use, see `trust_first_key`), and after that only signed by
//! a key already in the list. `lanely runner signers reset` on the machine itself starts over.
use lanely_protocol::seal;
use lanely_protocol::sign::{self, Auth, Intent, Signer};
use lanely_protocol::Msg;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Signed requests older than this are refused (a task can wait a long time for a machine that's off).
const MAX_AGE_S: f64 = 45.0 * 86400.0;

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Trust {
    #[serde(default)]
    pub signers: Vec<Signer>,
    /// AI apps (by the hub's id for them) that may start and steer work without a signature.
    #[serde(default)]
    pub apps: Vec<String>,
    /// Signed requests already carried out: nonce -> (when, what it was used for). Each works once.
    #[serde(default)]
    used: HashMap<String, (f64, String)>,
    /// This machine's own private key (hex): the owner's devices seal the content key for its public half.
    #[serde(default)]
    box_secret: String,
    /// The account's content key and private key (hex), once a device has shared them. With these the
    /// machine reads sealed tasks and seals everything it sends, so the hub can't read it.
    #[serde(default)]
    content_key: String,
    #[serde(default)]
    account_secret: String,
    /// The name the owner gave this machine on the board, when it differs from runner.toml. Signed
    /// requests that name a machine are checked against it.
    #[serde(default)]
    pub known_as: String,
    #[serde(skip)]
    path: PathBuf,
}

fn now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

pub fn path(dir: &Path) -> PathBuf {
    dir.join("signers.json")
}

impl Trust {
    pub fn load(dir: &Path) -> Trust {
        let p = path(dir);
        let mut t: Trust = std::fs::read_to_string(&p).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
        t.path = p;
        t
    }

    fn box_key(&self) -> Option<p256::SecretKey> {
        p256::SecretKey::from_slice(&hex::decode(&self.box_secret).ok()?).ok()
    }

    /// This machine's public key, made (and saved) the first time it's asked for.
    pub fn box_public(&mut self) -> String {
        if self.box_key().is_none() {
            self.box_secret = hex::encode(seal::new_secret().to_bytes());
            self.save();
        }
        seal::public_of(&self.box_key().expect("just made"))
    }

    /// The keys for sealed content, if a device has shared them with this machine.
    pub fn keys(&self) -> seal::Keys {
        let content = hex::decode(&self.content_key).ok().and_then(|b| <[u8; 32]>::try_from(b).ok());
        let account = hex::decode(&self.account_secret).ok().and_then(|b| p256::SecretKey::from_slice(&b).ok());
        seal::Keys { content, account }
    }

    pub fn was_used(&self, i: &Intent) -> bool {
        self.used.contains_key(i.nonce())
    }

    pub fn forget_keys(&mut self) {
        self.content_key.clear();
        self.account_secret.clear();
    }

    pub fn save(&self) {
        if let Ok(text) = serde_json::to_string_pretty(self) {
            if let Err(e) = crate::config::write_private(&self.path, &text) {
                tracing::error!("couldn't save {}: {e}", self.path.display());
            }
        }
    }

    /// Does this machine demand signatures?
    pub fn enforcing(&self, require: bool) -> bool {
        require || !self.signers.is_empty()
    }

    pub fn ids(&self) -> Vec<String> {
        self.signers.iter().map(|s| s.id.clone()).collect()
    }

    /// The intent behind a signed request, if a trusted key really signed it and it isn't too old.
    pub fn verified(&self, auth: &Auth) -> Result<Intent, String> {
        if !auth.signed() {
            return Err("it isn't signed by one of your devices".into());
        }
        let Some(s) = self.signers.iter().find(|s| s.id == auth.key) else {
            return Err(format!("it's signed by a device this machine doesn't trust ({})", sign::show_id(&auth.key)));
        };
        if !sign::verify(&s.public, &auth.intent, &auth.sig) {
            return Err("its signature is wrong".into());
        }
        let i = Intent::parse(&auth.intent)?;
        if i.at() > 0.0 && i.at() < now() - MAX_AGE_S {
            return Err("it was signed too long ago".into());
        }
        Ok(i)
    }

    /// Each signed request works once. The same task may be sent again (after a restart): `what` is
    /// what the request is being used for, and only the very same use passes twice when `again` is set.
    pub fn use_once(&mut self, i: &Intent, what: &str, again: bool) -> Result<(), String> {
        self.used.retain(|_, (at, _)| *at > now() - MAX_AGE_S - 86400.0);
        match self.used.get(i.nonce()) {
            Some((_, w)) if again && w == what => Ok(()),
            Some(_) => Err("this signed request was already used".into()),
            None => {
                self.used.insert(i.nonce().to_string(), (now(), what.to_string()));
                self.save();
                Ok(())
            }
        }
    }

    /// A change to the list itself: a new device key, a removed one, or an AI app allowed to work
    /// without signatures. Returns what to write in the log.
    pub fn change(&mut self, msg: &Msg, auth: Option<&Auth>, me: &str, trust_first_key: bool) -> Result<String, String> {
        // A signed change, checked once here. Each one is applied a single time: the hub sends the whole
        // history again whenever a machine connects, and an old "trust this key" or "let this app run"
        // must not come back to life after the owner took it away.
        let proof: Result<Intent, String> = auth.ok_or_else(|| "it isn't signed by one of your devices".to_string())
            .and_then(|a| self.verified(a)).and_then(|i| sign::covers(&i, msg, me).map(|_| i));
        let seen = |t: &Trust, i: &Intent| t.used.contains_key(i.nonce());
        let mark = |t: &mut Trust, i: &Intent| { t.used.insert(i.nonce().to_string(), (now(), "trust".to_string())); };
        match msg {
            Msg::SignerAdd { signer } => {
                if sign::key_id(&signer.public).as_deref() != Some(signer.id.as_str()) {
                    return Err("that isn't a valid device key".into());
                }
                if self.signers.iter().any(|s| s.id == signer.id) {
                    return Ok(String::new());
                }
                let first = self.signers.is_empty();
                if first && !trust_first_key {
                    return Err("this machine doesn't take a first device key from the hub: pair it again (lanely join) to give it your keys".into());
                }
                if !first {
                    let i = proof?;
                    if seen(self, &i) {
                        return Ok(String::new());
                    }
                    mark(self, &i);
                }
                self.signers.push(signer.clone());
                self.save();
                Ok(if first {
                    format!("now only does work signed by your devices. First device key trusted: {} ({})", sign::show_id(&signer.id), signer.name)
                } else {
                    format!("trusts another device key: {} ({})", sign::show_id(&signer.id), signer.name)
                })
            }
            Msg::SignerRemove { id } => {
                if !self.signers.iter().any(|s| &s.id == id) {
                    return Ok(String::new());
                }
                let i = proof?;
                if seen(self, &i) {
                    return Ok(String::new());
                }
                if self.signers.len() == 1 {
                    return Err("that's the last device key. To turn signing off, run `lanely runner signers reset` on the machine".into());
                }
                mark(self, &i);
                self.signers.retain(|s| &s.id != id);
                self.save();
                Ok(format!("no longer trusts device key {}", sign::show_id(id)))
            }
            Msg::MachineName { name } => {
                if !self.signers.is_empty() {
                    let i = proof?;
                    if seen(self, &i) {
                        return Ok(String::new());
                    }
                    mark(self, &i);
                }
                let ok = !name.is_empty() && name.len() <= 40 && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
                if !ok {
                    return Err("that isn't a name a machine can have".into());
                }
                self.known_as = name.clone();
                self.save();
                Ok(format!("is now called {name} on your board"))
            }
            Msg::Grant { app, allow } => {
                let i = proof?;
                if seen(self, &i) {
                    return Ok(String::new());
                }
                mark(self, &i);
                let has = self.apps.contains(app);
                if *allow && !has { self.apps.push(app.clone()); }
                if !*allow { self.apps.retain(|a| a != app); }
                self.save();
                if *allow == has {
                    return Ok(String::new());
                }
                Ok(if *allow { format!("lets the app {app} work without your signature") } else { format!("asks for your signature again for the app {app}") })
            }
            Msg::ContentKey { wrap, account } => {
                let i = proof?;
                // the same key again is fine (a machine that forgot it gets it back); a used request can't replace one it has
                if seen(self, &i) && !self.content_key.is_empty() {
                    return Ok(String::new());
                }
                mark(self, &i);
                let Some(secret) = self.box_key() else { return Err("this machine has no key of its own yet".into()) };
                let Some(key) = seal::open2(&secret, wrap).and_then(|b| <[u8; 32]>::try_from(b).ok()) else {
                    return Err("that content key wasn't sealed for this machine".into());
                };
                let acct = seal::open1(&key, account).filter(|b| p256::SecretKey::from_slice(b).is_ok());
                let (new_key, new_acct) = (hex::encode(key), acct.map(hex::encode).unwrap_or_default());
                if new_key == self.content_key && new_acct == self.account_secret {
                    return Ok(String::new());
                }
                self.content_key = new_key;
                self.account_secret = new_acct;
                self.save();
                Ok("has your content key: it reads sealed tasks, and seals what it sends so the hub can't read it".into())
            }
            _ => Err("not a change to trusted keys".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_work_once() {
        let mut t = Trust::default();
        t.path = std::env::temp_dir().join(format!("lanely-trust-test-{}.json", std::process::id()));
        let i = Intent::parse(r#"{"k":"task","n":"abcdefgh12","t":0}"#).unwrap();
        assert!(t.use_once(&i, "task 7", true).is_ok());
        assert!(t.use_once(&i, "task 7", true).is_ok(), "the same task sent again");
        assert!(t.use_once(&i, "task 8", true).is_err(), "the same request as a second task");
        let m = Intent::parse(r#"{"k":"message","n":"zzzzzzzz12","t":0}"#).unwrap();
        assert!(t.use_once(&m, "message 7", false).is_ok());
        assert!(t.use_once(&m, "message 7", false).is_err(), "a message replayed");
        let _ = std::fs::remove_file(&t.path);
    }

    #[test]
    fn unsigned_is_refused_once_a_key_is_trusted() {
        let t = Trust::default();
        assert!(!t.enforcing(false));
        assert!(t.enforcing(true));
        assert!(t.verified(&Auth::default()).is_err());
        assert!(t.verified(&Auth { intent: "{}".into(), key: "ab".into(), sig: "cd".into(), via: String::new() }).is_err());
    }
}
