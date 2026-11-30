//! "Continue with GitHub" and "Continue with Google": sign-in through an account people already have.
//!
//! Set up per hub in lanely.toml (the hub owner registers an OAuth app with each provider):
//!
//! ```toml
//! [auth.github]
//! client_id = "..."
//! client_secret = "..."          # or the LANELY_GITHUB_SECRET environment variable
//! [auth.google]
//! client_id = "....apps.googleusercontent.com"
//! client_secret = "..."          # or LANELY_GOOGLE_SECRET
//! ```
//!
//! The provider's callback is `<public_url>/auth/<provider>/callback`. A person's provider account
//! (GitHub user id, Google subject) is linked to one Lanely account. First sign-in on a hub with open
//! sign-up makes the account; a signed-in person can link GitHub or Google to their account too.
//! Login CSRF is prevented with a one-time `state` that's also bound to a short-lived cookie; Google
//! additionally uses PKCE.
use crate::config::Provider;
use crate::hub::{Acct, Hub, UserError};
use crate::store::{now, random_token, sha256_hex};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use crate::db::{params, OptionalExtension};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

pub const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS identities(provider TEXT NOT NULL, subject TEXT NOT NULL, account_id INTEGER NOT NULL,
  name TEXT NOT NULL DEFAULT '', created REAL, last_used REAL, PRIMARY KEY(provider, subject));";

pub const STATE_COOKIE: &str = "lanely_signin_state";

/// The providers this build knows, with their default endpoints (overridable in config, for tests).
pub fn defaults(name: &str) -> Option<(&'static str, &'static str, &'static str, &'static str)> {
    // (authorize, token, user info, scope)
    match name {
        "github" => Some(("https://github.com/login/oauth/authorize", "https://github.com/login/oauth/access_token",
                          "https://api.github.com/user", "read:user")),
        "google" => Some(("https://accounts.google.com/o/oauth2/v2/auth", "https://oauth2.googleapis.com/token",
                          "https://openidconnect.googleapis.com/v1/userinfo", "openid profile")),
        _ => None,
    }
}

pub fn label(name: &str) -> &'static str {
    match name { "github" => "GitHub", "google" => "Google", _ => "" }
}

struct Pending {
    provider: String,
    verifier: String,
    /// Link to this (signed-in) account instead of signing in.
    link: Option<Acct>,
    expires: f64,
}

fn pending() -> &'static Mutex<HashMap<String, Pending>> {
    static P: OnceLock<Mutex<HashMap<String, Pending>>> = OnceLock::new();
    P.get_or_init(|| Mutex::new(HashMap::new()))
}

/// An account is gone: a GitHub or Google identity that was being linked to it must not land on whoever comes next.
pub fn forget_account(acct: Acct) {
    pending().lock().unwrap().retain(|_, p| p.link != Some(acct));
}

fn provider<'a>(h: &'a Hub, name: &str) -> anyhow::Result<&'a Provider> {
    h.cfg.auth.providers().into_iter().find(|(n, _)| *n == name).map(|(_, p)| p)
        .ok_or_else(|| UserError(format!("Sign-in with {name} isn't set up on this hub.")).into())
}

/// Start: returns (the provider's authorize URL, the state for the cookie).
pub fn start(h: &Hub, name: &str, base: &str, link: Option<Acct>) -> anyhow::Result<(String, String)> {
    let p = provider(h, name)?;
    let (auth_url, _, _, scope) = defaults(name).unwrap();
    let state = random_token(24);
    let verifier = random_token(32);
    let challenge = B64.encode(Sha256::digest(verifier.as_bytes()));
    {
        let mut all = pending().lock().unwrap();
        all.retain(|_, v| v.expires > now());
        // anyone can start one without signing in, so the room is limited: the oldest make way
        while all.len() >= 5000 {
            let Some(oldest) = all.iter().min_by(|a, b| a.1.expires.total_cmp(&b.1.expires)).map(|(k, _)| k.clone()) else { break };
            all.remove(&oldest);
        }
        all.insert(sha256_hex(&state), Pending { provider: name.into(), verifier, link, expires: now() + 600.0 });
    }
    let redirect = format!("{base}/auth/{name}/callback");
    let mut q = vec![("client_id", p.client_id.clone()), ("redirect_uri", redirect), ("state", state.clone()),
                     ("scope", scope.to_string()), ("response_type", "code".into())];
    if name == "google" {
        q.push(("code_challenge", challenge));
        q.push(("code_challenge_method", "S256".into()));
        q.push(("prompt", "select_account".into()));
    } else {
        q.push(("allow_signup", "true".into()));
    }
    let url = format!("{}?{}", p.authorize_url.as_deref().unwrap_or(auth_url),
                      q.iter().map(|(k, v)| format!("{k}={}", urlencode(v))).collect::<Vec<_>>().join("&"));
    Ok((url, state))
}

fn urlencode(s: &str) -> String {
    s.bytes().map(|b| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
        _ => format!("%{b:02X}"),
    }).collect()
}

/// What a finished sign-in gives the web layer.
pub struct Done {
    pub account: Acct,
    /// A new session for this browser (None when a signed-in person only linked a provider).
    pub session: Option<String>,
    /// Two-step sign-in is on: no session yet, a ticket for the code page instead.
    pub code: Option<String>,
}

/// The provider sent the person back: check state, swap the code for a token, read who they are,
/// then sign in to (or make, or link) the Lanely account.
pub async fn callback(h: &Hub, name: &str, base: &str, code: &str, state: &str, cookie_state: Option<&str>,
                      device: &str, ip: &str) -> anyhow::Result<Done> {
    let err = |m: &str| -> anyhow::Error { UserError(m.into()).into() };
    if cookie_state != Some(state) {
        return Err(err("This sign-in didn't start in this browser. Start again from the sign-in page."));
    }
    let p = pending().lock().unwrap().remove(&sha256_hex(state)).filter(|p| p.expires > now() && p.provider == name)
        .ok_or_else(|| err("This sign-in expired. Start again."))?;
    let cfg = provider(h, name)?;
    let (_, token_url, user_url, _) = defaults(name).unwrap();
    let http = reqwest::Client::builder().user_agent("lanely-hub").build()?;
    let mut form = vec![("client_id", cfg.client_id.clone()), ("client_secret", cfg.client_secret.clone()),
                        ("code", code.to_string()), ("redirect_uri", format!("{base}/auth/{name}/callback")),
                        ("grant_type", "authorization_code".to_string())];
    if name == "google" {
        form.push(("code_verifier", p.verifier.clone()));
    }
    let tok: Value = http.post(cfg.token_url.as_deref().unwrap_or(token_url)).header("Accept", "application/json")
        .form(&form).send().await?.json().await?;
    let access = tok["access_token"].as_str().ok_or_else(|| err(&format!("{} didn't accept the sign-in ({})", label(name),
        tok["error_description"].as_str().or(tok["error"].as_str()).unwrap_or("no token"))))?;
    let me: Value = http.get(cfg.user_url.as_deref().unwrap_or(user_url)).bearer_auth(access)
        .header("Accept", "application/json").send().await?.error_for_status()?.json().await?;
    let (subject, display) = match name {
        "github" => (me["id"].as_i64().map(|i| i.to_string()).unwrap_or_default(),
                     me["name"].as_str().filter(|s| !s.is_empty()).or(me["login"].as_str()).unwrap_or("GitHub user").to_string()),
        _ => (me["sub"].as_str().unwrap_or("").to_string(),
              me["name"].as_str().filter(|s| !s.is_empty()).or(me["given_name"].as_str()).unwrap_or("Google user").to_string()),
    };
    if subject.is_empty() {
        return Err(err(&format!("{} didn't say who you are.", label(name))));
    }
    let linked: Option<Acct> = h.store.with(|db| db.query_row(
        "SELECT account_id FROM identities WHERE provider=? AND subject=?", params![name, subject], |r| r.get(0)).optional())?;
    let label_dev = if device.is_empty() { label(name).to_string() } else { format!("{device} ({})", label(name)) };
    match (p.link, linked) {
        // A signed-in person links GitHub/Google to their account.
        (Some(acct), None) => {
            h.store.with(|db| db.execute("INSERT INTO identities(provider, subject, account_id, name, created) VALUES(?,?,?,?,?)",
                                         params![name, subject, acct, display, now()]))?;
            Ok(Done { account: acct, session: None, code: None })
        }
        (Some(acct), Some(a)) if a == acct => Ok(Done { account: acct, session: None, code: None }),
        (Some(_), Some(_)) => Err(err(&format!("That {} account already signs in to another Lanely account here.", label(name)))),
        // Known person: sign in.
        (None, Some(acct)) => {
            h.store.with(|db| db.execute("UPDATE identities SET last_used=? WHERE provider=? AND subject=?", params![now(), name, subject]))?;
            Ok(match crate::totp::enter(h, acct, &label_dev)? {
                crate::totp::Entry::Session(s) => Done { account: acct, session: Some(s), code: None },
                crate::totp::Entry::Code(t) => Done { account: acct, session: None, code: Some(t) },
            })
        }
        // New person: make an account, if this hub takes new ones.
        (None, None) => {
            if !h.signup_open() {
                return Err(err(crate::waitlist::refusal(h)));
            }
            if crate::passkey::count(&format!("signup:{ip}")) >= 5 {
                return Err(err("Too many new accounts from this address. Try again in an hour."));
            }
            crate::passkey::bump(format!("signup:{ip}"), 3600.0);
            let acct = h.signup_account(&display)?;
            h.store.with(|db| db.execute("INSERT INTO identities(provider, subject, account_id, name, created, last_used) VALUES(?,?,?,?,?,?)",
                                         params![name, subject, acct, display, now(), now()]))?;
            Ok(Done { account: acct, session: Some(h.new_session(acct, &label_dev)?), code: None })
        }
    }
}

/// The signed-in account's linked GitHub/Google accounts.
pub fn list(h: &Hub, acct: Acct) -> anyhow::Result<Value> {
    Ok(json!(h.store.with(|db| {
        let mut st = db.prepare("SELECT provider, name, created, last_used FROM identities WHERE account_id=? ORDER BY created")?;
        let rows = st.query_map([acct], |r| Ok(json!({"provider": r.get::<_, String>(0)?, "label": label(&r.get::<_, String>(0)?),
            "name": r.get::<_, String>(1)?, "created": r.get::<_, Option<f64>>(2)?, "last_used": r.get::<_, Option<f64>>(3)?})))?;
        rows.collect::<Result<Vec<_>, _>>()
    })?))
}

pub fn unlink(h: &Hub, acct: Acct, name: &str) -> anyhow::Result<Value> {
    let n = h.store.with(|db| db.execute("DELETE FROM identities WHERE account_id=? AND provider=?", params![acct, name]))?;
    if n == 0 {
        return Err(UserError("Not linked".into()).into());
    }
    Ok(json!({"unlinked": name}))
}
