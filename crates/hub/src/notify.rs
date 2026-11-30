//! Phone notifications (Web Push) for the board installed as a PWA:
//! each device subscribes from the board and picks which kinds it wants.
//!
//! Kinds: `review` (a task is ready for review), `published` (the deploy hook finished or failed,
//! or a deploy-mode task was merged), `needs_you` (question, approval, stopped/failed; off by
//! default) and `machines` (a machine with running tasks went offline, or came back and picked up
//! queued work; off by default).
//!
//! The push itself is RFC 8291 (aes128gcm payload encryption) with RFC 8292 VAPID, in pure Rust.
//! The VAPID key is created on first use and kept in the hub's database.
use crate::store::{now, Store};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use hkdf::Hkdf;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey, SecretKey};
use crate::db::{params, OptionalExtension};
use serde_json::{json, Value};
use sha2::Sha256;
use std::sync::Arc;

pub const KINDS: &[&str] = &["review", "published", "needs_you", "machines", "access"];
pub const DEFAULT_KINDS: &[&str] = &["review", "published", "access"];
/// Only real push services ever get a request from the hub (a subscription is just a URL).
const PUSH_HOSTS: &[&str] = &["fcm.googleapis.com", "android.googleapis.com", "push.services.mozilla.com",
                              "web.push.apple.com", "notify.windows.com"];

pub const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS push_subs(
  endpoint TEXT PRIMARY KEY, account_id INTEGER NOT NULL DEFAULT 1, keys TEXT NOT NULL, kinds TEXT NOT NULL, label TEXT NOT NULL DEFAULT '',
  created REAL, last_ok REAL, failures INTEGER NOT NULL DEFAULT 0);";

pub struct Notifier {
    /// Where people reach the hub: links in chat notifications start with it.
    site: String,
    key: SigningKey,
    subject: String,
    http: reqwest::Client,
}

fn host_of(url: &str) -> Option<(String, String)> {
    // parsed the way the request will be sent: "https://fcm.googleapis.com:x@other-host/" is other-host
    let u = reqwest::Url::parse(url).ok().filter(|u| u.scheme() == "https" && u.username().is_empty() && u.password().is_none())?;
    let host = u.host_str()?.to_lowercase();
    let origin = match u.port() { Some(p) => format!("https://{host}:{p}"), None => format!("https://{host}") };
    Some((host, origin))
}

pub fn allowed_endpoint(url: &str) -> bool {
    host_of(url).map(|(h, _)| PUSH_HOSTS.iter().any(|p| h == *p || h.ends_with(&format!(".{p}")))).unwrap_or(false)
}

impl Notifier {
    pub fn new(store: &Store, public_url: &str) -> anyhow::Result<Arc<Self>> {
        store.with(|db| db.execute_batch(SCHEMA))?;
        store.with(|db| db.execute_batch(crate::chat::SCHEMA))?;
        // `access` (new machine, AI app or sign-in) came later: turn it on once for existing devices.
        store.with(|db| {
            let done: Option<String> = db.query_row("SELECT value FROM meta WHERE key='kinds_access'", (), |r| r.get(0)).optional()?;
            if done.is_none() {
                let rows: Vec<(String, String)> = {
                    let mut st = db.prepare("SELECT endpoint, kinds FROM push_subs")?;
                    let r = st.query_map((), |r| Ok((r.get(0)?, r.get(1)?)))?;
                    r.collect::<Result<_, _>>()?
                };
                for (e, k) in rows {
                    let mut v: Vec<String> = serde_json::from_str(&k).unwrap_or_default();
                    if !v.iter().any(|x| x == "access") {
                        v.push("access".into());
                        db.execute("UPDATE push_subs SET kinds=? WHERE endpoint=?", crate::db::params![serde_json::to_string(&v).unwrap(), e])?;
                    }
                }
                db.execute("INSERT INTO meta(key, value) VALUES('kinds_access', '1') ON CONFLICT(key) DO UPDATE SET value=excluded.value", ())?;
            }
            Ok(())
        })?;
        let hex_key: Option<String> = store.with(|db| {
            db.query_row("SELECT value FROM meta WHERE key='vapid_private'", (), |r| r.get(0)).optional()
        })?;
        let key = match hex_key.and_then(|h| hex::decode(h).ok()).and_then(|b| SigningKey::from_slice(&b).ok()) {
            Some(k) => k,
            None => {
                let k = SigningKey::random(&mut rand::rngs::OsRng);
                store.with(|db| db.execute("INSERT INTO meta(key, value) VALUES('vapid_private', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                                           [hex::encode(k.to_bytes())]))?;
                k
            }
        };
        let subject = if public_url.starts_with("https://") { public_url.to_string() } else { "mailto:lanely@localhost".into() };
        Ok(Arc::new(Self { site: public_url.to_string(), key, subject, http: reqwest::Client::builder().timeout(std::time::Duration::from_secs(15)).build()? }))
    }

    /// The VAPID public key the browser needs to subscribe (base64url, uncompressed point).
    pub fn public_key(&self) -> String {
        B64.encode(self.key.verifying_key().to_encoded_point(false).as_bytes())
    }

    fn vapid_header(&self, endpoint: &str) -> anyhow::Result<String> {
        let (_, aud) = host_of(endpoint).ok_or_else(|| anyhow::anyhow!("bad endpoint"))?;
        let header = B64.encode(br#"{"typ":"JWT","alg":"ES256"}"#);
        let claims = B64.encode(json!({"aud": aud, "exp": (now() as u64) + 12 * 3600, "sub": self.subject}).to_string());
        let signing_input = format!("{header}.{claims}");
        let sig: Signature = self.key.sign(signing_input.as_bytes());
        Ok(format!("vapid t={signing_input}.{}, k={}", B64.encode(sig.to_bytes()), self.public_key()))
    }

    // ------------------------------------------------------------------ subscriptions

    pub fn subscribe(&self, store: &Store, acct: i64, sub: &Value, kinds: Option<&Value>, label: &str) -> anyhow::Result<Value> {
        let endpoint = sub["endpoint"].as_str().unwrap_or("");
        if !allowed_endpoint(endpoint) {
            return crate::hub::user_err("That isn't a known push service");
        }
        let (p256dh, auth) = (sub["keys"]["p256dh"].as_str().unwrap_or(""), sub["keys"]["auth"].as_str().unwrap_or(""));
        if p256dh.is_empty() || auth.is_empty() {
            return crate::hub::user_err("Subscription has no keys");
        }
        let kinds: Vec<&str> = match kinds.and_then(|k| k.as_array()) {
            Some(a) => a.iter().filter_map(|v| v.as_str()).filter(|k| KINDS.contains(k)).collect(),
            None => DEFAULT_KINDS.to_vec(),
        };
        let label: String = label.chars().take(80).collect();
        let keys = json!({"p256dh": p256dh, "auth": auth}).to_string();
        // A push address is one row for the whole hub. Another account may take it over only by showing
        // the same keys, which only that browser has (someone else signing in on the same device).
        // Knowing the address alone must not let anyone move or silence a person's notifications.
        let other: Option<(i64, String)> = store.with(|db| db.query_row("SELECT account_id, keys FROM push_subs WHERE endpoint=?", [endpoint],
            |r| Ok((r.get(0)?, r.get(1)?))).optional())?;
        if matches!(&other, Some((a, k)) if *a != acct && *k != keys) {
            return crate::hub::user_err("This device's notifications belong to another account. Turn them off there first.");
        }
        store.with(|db| db.execute(
            "INSERT INTO push_subs(endpoint, account_id, keys, kinds, label, created) VALUES(?,?,?,?,?,?) ON CONFLICT(endpoint) DO UPDATE SET \
             account_id=excluded.account_id, keys=excluded.keys, kinds=excluded.kinds, label=excluded.label, failures=0",
            params![endpoint, acct, keys, json!(kinds).to_string(), label, now()]))?;
        Ok(json!({"ok": true, "kinds": kinds}))
    }

    pub fn unsubscribe(&self, store: &Store, acct: i64, endpoint: &str) -> anyhow::Result<Value> {
        store.with(|db| db.execute("DELETE FROM push_subs WHERE endpoint=? AND account_id=?", params![endpoint, acct]))?;
        Ok(json!({"ok": true}))
    }

    pub fn status(&self, store: &Store, acct: i64, endpoint: &str) -> anyhow::Result<Value> {
        let kinds: Option<String> = store.with(|db| db.query_row("SELECT kinds FROM push_subs WHERE endpoint=? AND account_id=?",
                                                                 params![endpoint, acct], |r| r.get(0)).optional())?;
        Ok(match kinds {
            Some(k) => json!({"subscribed": true, "kinds": serde_json::from_str::<Value>(&k).unwrap_or(json!([]))}),
            None => json!({"subscribed": false, "kinds": DEFAULT_KINDS}),
        })
    }

    // ------------------------------------------------------------------ sending

    /// Push to every device of account `acct` that wants `kind` (or only to `endpoint`). Returns how
    /// many devices; the sending itself happens in the background.
    #[allow(clippy::too_many_arguments)]
    pub fn send(self: &Arc<Self>, store: &Arc<Store>, acct: i64, kind: &str, title: &str, body: &str, url: &str, tag: &str,
                endpoint: Option<&str>) -> usize {
        // the same news to the account's chats (Discord, Telegram), unless this is a test for one device
        if endpoint.is_none() {
            crate::chat::deliver(store, &self.site, acct, kind, title, body, url);
        }
        let rows: Vec<(String, String, String)> = store.with(|db| {
            let mut st = db.prepare("SELECT endpoint, keys, kinds FROM push_subs WHERE account_id=?")?;
            let rows = st.query_map([acct], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            rows.collect::<Result<Vec<_>, _>>()
        }).unwrap_or_default();
        let rows: Vec<(String, String)> = rows.into_iter()
            .filter(|(e, _, k)| match endpoint { Some(x) => e == x, None => serde_json::from_str::<Vec<String>>(k).unwrap_or_default().iter().any(|k| k == kind) })
            .map(|(e, keys, _)| (e, keys)).collect();
        if rows.is_empty() {
            return 0;
        }
        let body: String = body.chars().take(240).collect();
        let payload = json!({"title": title, "body": body, "url": url, "tag": tag, "kind": kind}).to_string();
        let n = rows.len();
        let (me, store) = (self.clone(), store.clone());
        let Ok(rt) = tokio::runtime::Handle::try_current() else { return 0 };
        rt.spawn(async move {
            for (endpoint, keys) in rows {
                let keys: Value = serde_json::from_str(&keys).unwrap_or(json!({}));
                let res = me.push_one(&endpoint, keys["p256dh"].as_str().unwrap_or(""), keys["auth"].as_str().unwrap_or(""), &payload).await;
                let _ = store.with(|db| match &res {
                    Ok(()) => db.execute("UPDATE push_subs SET last_ok=?, failures=0 WHERE endpoint=?", params![now(), endpoint]),
                    Err(Gone) => db.execute("DELETE FROM push_subs WHERE endpoint=?", [&endpoint]),
                    Err(Failed(_)) => Ok(0),
                });
                if let Err(Failed(why)) = &res {
                    tracing::warn!("push to {} failed: {why}", host_of(&endpoint).map(|h| h.0).unwrap_or_default());
                    let _ = store.with(|db| {
                        db.execute("UPDATE push_subs SET failures=failures+1 WHERE endpoint=?", [&endpoint])?;
                        db.execute("DELETE FROM push_subs WHERE endpoint=? AND failures>=20", [&endpoint])
                    });
                }
            }
        });
        n
    }

    async fn push_one(&self, endpoint: &str, p256dh: &str, auth: &str, payload: &str) -> Result<(), PushErr> {
        let fail = |e: String| PushErr::Failed(e);
        let body = encrypt(p256dh, auth, payload.as_bytes()).map_err(|e| fail(e.to_string()))?;
        let r = self.http.post(endpoint)
            .header("Authorization", self.vapid_header(endpoint).map_err(|e| fail(e.to_string()))?)
            .header("Content-Encoding", "aes128gcm").header("Content-Type", "application/octet-stream")
            .header("TTL", "86400").header("Urgency", "normal")
            .body(body).send().await.map_err(|e| fail(e.without_url().to_string()))?;
        match r.status().as_u16() {
            200..=299 => Ok(()),
            404 | 410 => Err(PushErr::Gone),
            c => Err(fail(format!("{c}: {}", r.text().await.unwrap_or_default().chars().take(200).collect::<String>()))),
        }
    }
}

pub enum PushErr {
    Gone,
    Failed(String),
}
use PushErr::{Failed, Gone};

/// RFC 8291 Web Push message encryption (aes128gcm, one record).
pub fn encrypt(p256dh_b64: &str, auth_b64: &str, plaintext: &[u8]) -> anyhow::Result<Vec<u8>> {
    use rand::RngCore;
    let ua_public_bytes = B64.decode(p256dh_b64.trim_end_matches('='))?;
    let auth = B64.decode(auth_b64.trim_end_matches('='))?;
    let ua_public = PublicKey::from_sec1_bytes(&ua_public_bytes).map_err(|_| anyhow::anyhow!("bad p256dh key"))?;
    let as_secret = SecretKey::random(&mut rand::rngs::OsRng);
    let mut salt = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    encrypt_with(&ua_public_bytes, &ua_public, &auth, &as_secret, &salt, plaintext)
}

fn encrypt_with(ua_public_bytes: &[u8], ua_public: &PublicKey, auth: &[u8], as_secret: &SecretKey, salt: &[u8; 16],
                plaintext: &[u8]) -> anyhow::Result<Vec<u8>> {
    let as_public = as_secret.public_key().to_encoded_point(false);
    let shared = p256::ecdh::diffie_hellman(as_secret.to_nonzero_scalar(), ua_public.as_affine());
    // IKM = HKDF(auth, ecdh, "WebPush: info" || 0 || ua_public || as_public)
    let mut info = b"WebPush: info\0".to_vec();
    info.extend_from_slice(ua_public_bytes);
    info.extend_from_slice(as_public.as_bytes());
    let mut ikm = [0u8; 32];
    Hkdf::<Sha256>::new(Some(auth), shared.raw_secret_bytes()).expand(&info, &mut ikm).map_err(|_| anyhow::anyhow!("hkdf"))?;
    let hk = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let (mut cek, mut nonce) = ([0u8; 16], [0u8; 12]);
    hk.expand(b"Content-Encoding: aes128gcm\0", &mut cek).map_err(|_| anyhow::anyhow!("hkdf"))?;
    hk.expand(b"Content-Encoding: nonce\0", &mut nonce).map_err(|_| anyhow::anyhow!("hkdf"))?;
    let mut padded = plaintext.to_vec();
    padded.push(2); // last-record delimiter
    let ct = Aes128Gcm::new_from_slice(&cek)?.encrypt(Nonce::from_slice(&nonce), padded.as_ref()).map_err(|_| anyhow::anyhow!("aes-gcm"))?;
    let mut out = Vec::with_capacity(86 + ct.len());
    out.extend_from_slice(salt);
    out.extend_from_slice(&4096u32.to_be_bytes());
    out.push(as_public.as_bytes().len() as u8);
    out.extend_from_slice(as_public.as_bytes());
    out.extend_from_slice(&ct);
    Ok(out)
}

// ====================================================================== what is worth a push

fn first_line(s: &str) -> String {
    // sealed text can't go in a notification: the general wording is used instead
    if lanely_protocol::seal::has_token(s) {
        return String::new();
    }
    s.lines().map(|l| l.trim().trim_start_matches(['#', '*', '-', '>', ' ']).trim()).find(|l| !l.is_empty())
        .map(|l| l.chars().take(200).collect()).unwrap_or_default()
}

/// Decide whether a task change is news. Returns (kind, title, body).
pub fn classify(old: &Value, new: &Value) -> Option<(&'static str, String, String)> {
    let title = new["title"].as_str().unwrap_or("");
    let machine = new["machine"].as_str().unwrap_or("");
    let on = if machine.is_empty() { String::new() } else { format!(" (on {machine})") };
    let (dep_old, dep_new) = (old["deploy"]["status"].as_str().unwrap_or(""), new["deploy"]["status"].as_str().unwrap_or(""));
    let deploy_mode = new["mode"] == "deploy";
    if dep_new == "ok" && dep_old != "ok" {
        let tail = if deploy_mode { " Test it, then accept to close it." } else { "" };
        return Some(("published", format!("Published: {title}"), format!("It's live{on}.{tail}")));
    }
    if dep_new == "failed" && dep_old != "failed" {
        return Some(("published", format!("Deploy failed: {title}"), format!("Merged, but the deploy hook failed{on}.")));
    }
    if new["outcome"] == "deployed" && old["outcome"] != "deployed" && dep_new == "skipped" {
        let why = new["deploy"]["decision"]["reason"].as_str().filter(|w| !lanely_protocol::seal::has_token(w)).unwrap_or("no deploy needed");
        return Some(("published", format!("Merged: {title}"), format!("Merged into main; deploy skipped ({why}). Test it, then accept to close it.")));
    }
    if new["stage"] == "review" && old["stage"] != "review" && !deploy_mode && new["outcome"] != "deployed" {
        let msg = first_line(new["last_message"].as_str().unwrap_or(""));
        return Some(("review", format!("Ready for review: {title}"), if msg.is_empty() { format!("Finished{on}. Check it and accept or reject.") } else { msg }));
    }
    if new["stage"] == "needs_you" && old["stage"] != "needs_you" {
        let msg = first_line(new["needs"].as_str().unwrap_or(""));
        return Some(("needs_you", format!("Needs you: {title}"), if msg.is_empty() { "It's waiting for you.".into() } else { msg }));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(stage: &str, extra: Value) -> Value {
        let mut v = json!({"id": 1, "title": "Fix it", "mode": "develop", "stage": stage, "outcome": "", "machine": "dell",
                           "deploy": {}, "needs": "", "last_message": ""});
        for (k, x) in extra.as_object().unwrap() { v[k] = x.clone(); }
        v
    }

    #[test]
    fn develop_flow() {
        let a = t("in_progress", json!({}));
        let b = t("review", json!({"last_message": "## Done\nAdded it."}));
        assert_eq!(classify(&a, &b).unwrap(), ("review", "Ready for review: Fix it".into(), "Done".into()));
        assert!(classify(&b, &b).is_none());
        let done = t("done", json!({"outcome": "merged", "deploy": {"status": "ok"}}));
        assert_eq!(classify(&b, &done).unwrap().0, "published");
        let skipped = t("done", json!({"outcome": "merged", "deploy": {"status": "skipped"}}));
        assert!(classify(&b, &skipped).is_none(), "a skipped deploy after a normal accept is not news");
    }

    #[test]
    fn deploy_mode_and_needs_you() {
        let a = t("review", json!({"mode": "deploy", "outcome": "auto_deploying"}));
        let b = t("review", json!({"mode": "deploy", "outcome": "deployed", "deploy": {"status": "skipped", "decision": {"reason": "no changes vs main"}}}));
        let (k, title, body) = classify(&a, &b).unwrap();
        assert_eq!((k, title.as_str()), ("published", "Merged: Fix it"));
        assert!(body.contains("no changes vs main"));
        let r = t("review", json!({"mode": "deploy"}));
        assert!(classify(&t("in_progress", json!({"mode": "deploy"})), &r).is_none(), "deploy mode doesn't ping for review");
        let n = t("needs_you", json!({"needs": "Approve or deny (5-ab12): Bash: git merge main"}));
        assert_eq!(classify(&a, &n).unwrap().0, "needs_you");
    }

    #[test]
    fn endpoints() {
        assert!(allowed_endpoint("https://fcm.googleapis.com/fcm/send/abc"));
        assert!(allowed_endpoint("https://web.push.apple.com/QO"));
        assert!(!allowed_endpoint("https://evil.example.com/fcm.googleapis.com"));
        assert!(!allowed_endpoint("http://fcm.googleapis.com/x"));
    }

    /// Writes an encrypted message + VAPID header for an independent check (see docs: run with
    /// LANELY_PUSH_VECTOR=<file> cargo test -- --ignored, then verify with Python http_ece).
    #[test]
    #[ignore]
    fn export_vector() {
        let path = std::env::var("LANELY_PUSH_VECTOR").expect("set LANELY_PUSH_VECTOR");
        let ua = SecretKey::random(&mut rand::rngs::OsRng);
        let ua_pub = B64.encode(ua.public_key().to_encoded_point(false).as_bytes());
        let auth = B64.encode([9u8; 16]);
        let plaintext = r#"{"title":"Ready for review: Add add()","body":"Done","url":"/#/task/16"}"#;
        let ct = encrypt(&ua_pub, &auth, plaintext.as_bytes()).unwrap();
        let dir = std::env::temp_dir().join(format!("th-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::open_file(&dir.join("t.db")).unwrap();
        let n = Notifier::new(&store, "https://tasks.example.com").unwrap();
        let v = json!({"ua_private": B64.encode(ua.to_bytes()), "ua_public": ua_pub, "auth": auth,
                       "ciphertext": B64.encode(&ct), "plaintext": plaintext,
                       "vapid": n.vapid_header("https://fcm.googleapis.com/fcm/send/xyz").unwrap(), "vapid_public": n.public_key()});
        std::fs::write(path, v.to_string()).unwrap();
    }

    #[test]
    fn payload_shape() {
        let ua = SecretKey::random(&mut rand::rngs::OsRng);
        let ua_pub = B64.encode(ua.public_key().to_encoded_point(false).as_bytes());
        let out = encrypt(&ua_pub, &B64.encode([7u8; 16]), b"{\"title\":\"x\"}").unwrap();
        assert_eq!(&out[16..20], &4096u32.to_be_bytes());
        assert_eq!(out[20], 65);
        assert_eq!(out.len(), 16 + 4 + 1 + 65 + 13 + 1 + 16);
    }
}
