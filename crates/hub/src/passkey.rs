//! Passkeys (WebAuthn): sign in with Face ID, a fingerprint or Windows Hello, no password.
//!
//! - **Sign-up** (hubs with `accounts = "multi"` and `signup = "open"`): makes a new account and
//!   its first passkey, and signs this browser in.
//! - **Add a passkey** (any hub, while signed in): attaches a passkey to the current account.
//! - **Sign-in** (any hub): discoverable credentials, so no user name is typed.
//!
//! The browser gives us the public key as SPKI (`getPublicKey()`), so there is no CBOR to parse.
//! Attestation is "none": we trust the key the person registers for themselves, and every sign-in
//! must prove it holds that key (signature over authenticatorData + hash of clientDataJSON) for
//! this site (rpIdHash), this origin, a fresh challenge, with the user present.
//! Supported algorithms: ES256 (-7, phones and most keys) and RS256 (-257, Windows Hello).
use crate::hub::{Acct, Hub, UserError};
use crate::store::{now, random_token, Store};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use crate::db::{params, OptionalExtension};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

pub const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS passkeys(id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL,
  cred_id TEXT UNIQUE NOT NULL, public_key BLOB NOT NULL, alg INTEGER NOT NULL, sign_count INTEGER NOT NULL DEFAULT 0,
  name TEXT NOT NULL DEFAULT '', created REAL, last_used REAL);
CREATE INDEX IF NOT EXISTS passkeys_account ON passkeys(account_id);";

const ES256: i64 = -7;
const RS256: i64 = -257;
const TTL: f64 = 300.0;

/// Where this ceremony happens: the site's origin (`https://lanely.example.com`) and the RP ID
/// (its host name, which passkeys are bound to).
#[derive(Clone)]
pub struct Site {
    pub origin: String,
    pub rp_id: String,
}

impl Site {
    pub fn from_base(base: &str) -> Self {
        let origin = base.trim_end_matches('/').to_string();
        let host = origin.split("://").nth(1).unwrap_or("").split('/').next().unwrap_or("");
        let rp_id = if host.starts_with('[') { host.to_string() } else { host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host).to_string() };
        Site { origin, rp_id }
    }
}

enum Kind {
    /// A new account called `name`, or a passkey for an existing account.
    Register { acct: Option<Acct>, name: String },
    Login,
}

struct Pending {
    challenge: Vec<u8>,
    kind: Kind,
    site: Site,
    expires: f64,
}

fn pending() -> &'static Mutex<HashMap<String, Pending>> {
    static P: OnceLock<Mutex<HashMap<String, Pending>>> = OnceLock::new();
    P.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Sign-ups per address in the last hour, and failed sign-ins (count, lock until).
fn limits() -> &'static Mutex<HashMap<String, (u32, f64)>> {
    static L: OnceLock<Mutex<HashMap<String, (u32, f64)>>> = OnceLock::new();
    L.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn bump(key: String, window: f64) -> u32 {
    let mut l = limits().lock().unwrap();
    l.retain(|_, (_, until)| *until > now());
    let e = l.entry(key).or_insert((0, now() + window));
    e.0 += 1;
    e.0
}

pub(crate) fn count(key: &str) -> u32 {
    limits().lock().unwrap().get(key).filter(|(_, until)| *until > now()).map(|(n, _)| *n).unwrap_or(0)
}

fn user_err<T>(m: &str) -> anyhow::Result<T> {
    Err(UserError(m.into()).into())
}

fn new_ceremony(kind: Kind, site: Site) -> (String, Vec<u8>) {
    let id = random_token(16);
    let challenge: Vec<u8> = (0..32).map(|_| rand::random::<u8>()).collect();
    let mut p = pending().lock().unwrap();
    p.retain(|_, v| v.expires > now());
    // Anyone can start one without signing in, so the room is limited: the oldest make way.
    while p.len() >= MAX_OPEN {
        let Some(oldest) = p.iter().min_by(|a, b| a.1.expires.total_cmp(&b.1.expires)).map(|(k, _)| k.clone()) else { break };
        p.remove(&oldest);
    }
    p.insert(id.clone(), Pending { challenge: challenge.clone(), kind, site, expires: now() + TTL });
    (id, challenge)
}

/// How many sign-ins may be half way through at once, on the whole hub.
const MAX_OPEN: usize = 5000;

/// An account is gone: a passkey that was being added to it must not land on whoever comes next.
pub fn forget_account(acct: Acct) {
    pending().lock().unwrap().retain(|_, p| !matches!(p.kind, Kind::Register { acct: Some(a), .. } if a == acct));
}

fn take(id: &str) -> anyhow::Result<Pending> {
    match pending().lock().unwrap().remove(id) {
        Some(p) if p.expires > now() => Ok(p),
        _ => user_err("This took too long. Try again."),
    }
}

/// Start making a passkey: for a new account (`attach_to` = None, needs open sign-up) or for the
/// signed-in account. Returns the options for `navigator.credentials.create()`.
pub fn register_start(h: &Hub, site: Site, attach_to: Option<Acct>, name: &str, ip: &str) -> anyhow::Result<Value> {
    let name: String = name.trim().chars().take(60).collect();
    let (acct, user_name) = match attach_to {
        Some(a) => (Some(a), h.account_name(a)),
        None => {
            if !h.signup_open() {
                return user_err(crate::waitlist::refusal(h));
            }
            if name.is_empty() {
                return user_err("Type a name for your account.");
            }
            // counted when it starts as well as when it finishes: starting many at once and then
            // finishing them all would otherwise go straight past the limit
            if count(&format!("signup:{ip}")) >= 5 || bump(format!("signup-start:{ip}"), 3600.0) > 15 {
                return user_err("Too many new accounts from this address. Try again in an hour.");
            }
            (None, name.clone())
        }
    };
    let (id, challenge) = new_ceremony(Kind::Register { acct, name: user_name.clone() }, site.clone());
    // A fresh, random user handle per account keeps the account number out of the authenticator.
    let handle = B64.encode((0..16).map(|_| rand::random::<u8>()).collect::<Vec<u8>>());
    let exclude: Vec<Value> = match acct {
        Some(a) => h.store.with(|db| {
            let mut st = db.prepare("SELECT cred_id FROM passkeys WHERE account_id=?")?;
            let rows = st.query_map([a], |r| r.get::<_, String>(0))?;
            rows.collect::<Result<Vec<_>, _>>()
        })?.into_iter().map(|c| json!({"type": "public-key", "id": c})).collect(),
        None => vec![],
    };
    Ok(json!({"id": id, "publicKey": {
        "challenge": B64.encode(&challenge),
        "rp": {"name": h.cfg.hub.name, "id": site.rp_id},
        "user": {"id": handle, "name": user_name, "displayName": user_name},
        "pubKeyCredParams": [{"type": "public-key", "alg": ES256}, {"type": "public-key", "alg": RS256}],
        "authenticatorSelection": {"residentKey": "required", "requireResidentKey": true, "userVerification": "preferred"},
        "excludeCredentials": exclude,
        "attestation": "none",
        "timeout": (TTL * 1000.0) as i64,
    }}))
}

fn b64(v: &Value, field: &str) -> anyhow::Result<Vec<u8>> {
    let s = v[field].as_str().unwrap_or("");
    if s.is_empty() {
        return user_err(&format!("missing {field}"));
    }
    B64.decode(s.trim_end_matches('=')).or_else(|_| user_err(&format!("{field} isn't base64url")))
}

/// Check clientDataJSON: the right ceremony, our challenge, our origin.
fn check_client_data(raw: &[u8], want_type: &str, p: &Pending) -> anyhow::Result<()> {
    let c: Value = serde_json::from_slice(raw).or_else(|_| user_err("clientDataJSON isn't JSON"))?;
    if c["type"] != want_type {
        return user_err("wrong ceremony type");
    }
    let got = B64.decode(c["challenge"].as_str().unwrap_or("").trim_end_matches('=')).unwrap_or_default();
    if got != p.challenge {
        return user_err("wrong challenge");
    }
    if c["origin"].as_str() != Some(p.site.origin.as_str()) {
        return user_err(&format!("This passkey was made for {}, not {}", c["origin"].as_str().unwrap_or("?"), p.site.origin));
    }
    if c["crossOrigin"] == true {
        return user_err("cross-origin passkey requests aren't allowed");
    }
    Ok(())
}

/// Check authenticatorData: for our RP ID, with the user present. Returns the signature counter.
fn check_auth_data(ad: &[u8], site: &Site) -> anyhow::Result<u32> {
    if ad.len() < 37 {
        return user_err("authenticatorData is too short");
    }
    if ad[..32] != Sha256::digest(site.rp_id.as_bytes())[..] {
        return user_err("This passkey belongs to another site");
    }
    if ad[32] & 0x01 == 0 {
        return user_err("The authenticator didn't confirm you were there");
    }
    Ok(u32::from_be_bytes([ad[33], ad[34], ad[35], ad[36]]))
}

fn verify(alg: i64, spki: &[u8], msg: &[u8], sig: &[u8]) -> anyhow::Result<()> {
    match alg {
        ES256 => {
            use p256::ecdsa::signature::Verifier;
            use p256::pkcs8::DecodePublicKey;
            let key = p256::ecdsa::VerifyingKey::from_public_key_der(spki)?;
            let sig = p256::ecdsa::Signature::from_der(sig)?;
            key.verify(msg, &sig)?;
        }
        RS256 => {
            use rsa::pkcs8::DecodePublicKey;
            use rsa::signature::Verifier;
            let key = rsa::RsaPublicKey::from_public_key_der(spki)?;
            let vk = rsa::pkcs1v15::VerifyingKey::<Sha256>::new(key);
            let sig = rsa::pkcs1v15::Signature::try_from(sig)?;
            vk.verify(msg, &sig)?;
        }
        a => anyhow::bail!("unsupported algorithm {a}"),
    }
    Ok(())
}

/// What a finished ceremony gives the web layer: the account, and a new session for this browser
/// (None when a signed-in browser only added a passkey).
pub struct Done {
    pub account: Acct,
    pub session: Option<String>,
    /// Two-step sign-in is on: no session yet, a ticket for the code page instead.
    pub code: Option<String>,
}

/// Finish making a passkey. `cred` is the browser's PublicKeyCredential, base64url-encoded:
/// rawId, clientDataJSON, authenticatorData, publicKey (SPKI), publicKeyAlgorithm.
pub fn register_finish(h: &Hub, id: &str, cred: &Value, device: &str, ip: &str) -> anyhow::Result<Done> {
    let p = take(id)?;
    let raw_id = b64(cred, "rawId")?;
    let client_data = b64(cred, "clientDataJSON")?;
    check_client_data(&client_data, "webauthn.create", &p)?;
    let ad = b64(cred, "authenticatorData")?;
    check_auth_data(&ad, &p.site)?;
    let spki = b64(cred, "publicKey")?;
    let alg = cred["publicKeyAlgorithm"].as_i64().unwrap_or(0);
    // The key must be one we can check later.
    match alg {
        ES256 => { use p256::pkcs8::DecodePublicKey; p256::ecdsa::VerifyingKey::from_public_key_der(&spki).or_else(|_| user_err("bad ES256 key"))?; }
        RS256 => { use rsa::pkcs8::DecodePublicKey; rsa::RsaPublicKey::from_public_key_der(&spki).or_else(|_| user_err("bad RS256 key"))?; }
        _ => return user_err("This authenticator uses a key type Lanely doesn't support yet. Try your phone or Windows Hello."),
    }
    let Kind::Register { acct, name } = p.kind else { return user_err("not a sign-up") };
    let new_account = acct.is_none();
    let account = match acct {
        Some(a) => a,
        None => {
            if bump(format!("signup:{ip}"), 3600.0) > 5 {
                return user_err("Too many new accounts from this address. Try again in an hour.");
            }
            h.signup_account(&name)?
        }
    };
    let label = if device.is_empty() { "Passkey".to_string() } else { device.chars().take(60).collect() };
    h.store.with(|db| db.execute(
        "INSERT INTO passkeys(account_id, cred_id, public_key, alg, sign_count, name, created) VALUES(?,?,?,?,0,?,?)",
        params![account, B64.encode(&raw_id), spki, alg, label, now()]))
        .or_else(|_| user_err("This passkey is already registered."))?;
    let session = if new_account { Some(h.new_session(account, &label)?) } else { None };
    Ok(Done { account, session, code: None })
}

/// Start a sign-in. Discoverable credentials: the browser offers the passkeys it has for this site.
pub fn login_start(h: &Hub, site: Site) -> Value {
    let (id, challenge) = new_ceremony(Kind::Login, site.clone());
    json!({"id": id, "publicKey": {"challenge": B64.encode(&challenge), "rpId": site.rp_id,
        "allowCredentials": [], "userVerification": "preferred", "timeout": (TTL * 1000.0) as i64},
        "hub": h.cfg.hub.name})
}

/// Finish a sign-in: verify the signature with the stored key, then start a session.
pub fn login_finish(h: &Hub, id: &str, cred: &Value, device: &str, ip: &str) -> anyhow::Result<Done> {
    let lock = format!("login:{ip}");
    if count(&lock) >= 10 {
        return user_err("Too many failed sign-ins. Wait ten minutes.");
    }
    let r = (|| {
        let p = take(id)?;
        if !matches!(p.kind, Kind::Login) {
            return user_err("not a sign-in");
        }
        let raw_id = B64.encode(b64(cred, "rawId")?);
        let client_data = b64(cred, "clientDataJSON")?;
        check_client_data(&client_data, "webauthn.get", &p)?;
        let ad = b64(cred, "authenticatorData")?;
        let counter = check_auth_data(&ad, &p.site)?;
        let sig = b64(cred, "signature")?;
        let row: Option<(i64, Acct, Vec<u8>, i64, i64)> = h.store.with(|db| db.query_row(
            "SELECT id, account_id, public_key, alg, sign_count FROM passkeys WHERE cred_id=?", [&raw_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))).optional())?;
        let Some((pk_id, account, spki, alg, stored)) = row else {
            return user_err("This hub doesn't know that passkey. Was it made for another hub, or removed?");
        };
        let mut msg = ad.clone();
        msg.extend_from_slice(&Sha256::digest(&client_data));
        verify(alg, &spki, &msg, &sig).or_else(|_| user_err("The passkey's signature didn't check out."))?;
        // A counter that goes backwards means a cloned key (counters of 0 mean "not used").
        if counter != 0 && stored != 0 && (counter as i64) <= stored {
            return user_err("This passkey's counter went backwards; it may have been copied. Remove it and make a new one.");
        }
        h.store.with(|db| db.execute("UPDATE passkeys SET sign_count=?, last_used=? WHERE id=?", params![counter as i64, now(), pk_id]))?;
        let label = if device.is_empty() { "Passkey".to_string() } else { device.chars().take(60).collect() };
        Ok(match crate::totp::enter(h, account, &label)? {
            crate::totp::Entry::Session(s) => Done { account, session: Some(s), code: None },
            crate::totp::Entry::Code(t) => Done { account, session: None, code: Some(t) },
        })
    })();
    if r.is_err() {
        bump(lock, 600.0);
    }
    r
}

/// The signed-in account's passkeys.
pub fn list(store: &Store, acct: Acct) -> anyhow::Result<Value> {
    Ok(json!(store.with(|db| {
        let mut st = db.prepare("SELECT id, name, created, last_used FROM passkeys WHERE account_id=? ORDER BY id")?;
        let rows = st.query_map([acct], |r| Ok(json!({"id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?,
            "created": r.get::<_, Option<f64>>(2)?, "last_used": r.get::<_, Option<f64>>(3)?})))?;
        rows.collect::<Result<Vec<_>, _>>()
    })?))
}

pub fn remove(store: &Store, acct: Acct, id: i64) -> anyhow::Result<Value> {
    let n = store.with(|db| db.execute("DELETE FROM passkeys WHERE id=? AND account_id=?", params![id, acct]))?;
    if n == 0 {
        return user_err("No such passkey");
    }
    Ok(json!({"removed": id}))
}
