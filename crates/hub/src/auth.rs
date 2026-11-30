//! Who may use the board, /api and /mcp. Pluggable: `local`, `token`, `cloudflare-access`,
//! `trusted-header`. Runners authenticate separately with their own token in `hello`.
use crate::config::AuthSection;
use crate::hub::OWNER;
use crate::store::{sha256_hex, Store};
use axum::http::{HeaderMap, StatusCode};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

pub struct Auth {
    cfg: AuthSection,
    /// A request from this machine itself is the owner (see `[hub] trust_local`).
    trust_local: bool,
    cf_keys: Mutex<(Option<Instant>, Vec<Jwk>)>,
    http: reqwest::Client,
}

#[derive(Debug, Clone, Deserialize)]
struct Jwk {
    kid: String,
    n: String,
    e: String,
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct CfClaims {
    #[serde(default)]
    email: String,
}

pub struct Denied(pub StatusCode, pub String);

/// The signed-in caller: which account they act for, and a name for the timeline.
#[derive(Debug, Clone)]
pub struct Who {
    pub account: i64,
    pub name: String,
    /// Set when the caller is not a person's browser: an AI app's id, or `token:<name>` for a script.
    /// Such callers can't sign requests (see signing.rs).
    pub app: Option<String>,
    /// How to name that caller to the owner ("ChatGPT").
    pub app_label: String,
}

impl Who {
    fn person(account: i64, name: String) -> Who {
        Who { account, name, app: None, app_label: String::new() }
    }
}

fn is_loopback(addr: &SocketAddr) -> bool {
    addr.ip().is_loopback()
}

fn host_is_local(headers: &HeaderMap) -> bool {
    let host = headers.get("host").and_then(|h| h.to_str().ok()).unwrap_or("");
    let name = host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host);
    matches!(name, "127.0.0.1" | "localhost" | "[::1]")
}

impl Auth {
    pub fn new(cfg: AuthSection, trust_local: bool) -> Arc<Self> {
        Arc::new(Self { cfg, trust_local, cf_keys: Mutex::new((None, vec![])), http: reqwest::Client::new() })
    }

    /// Whether this request is the hub's own machine acting as the owner without signing in.
    pub fn is_local_owner(&self, headers: &HeaderMap, peer: SocketAddr) -> bool {
        // Any sign of a proxy in front means the real caller is someone else.
        let via_proxy = ["cf-connecting-ip", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip", "forwarded", "via",
                         "cf-ray", "cf-access-jwt-assertion"].iter().any(|h| headers.contains_key(*h));
        self.trust_local && is_loopback(&peer) && host_is_local(headers) && !via_proxy
    }

    pub fn mode(&self) -> &str {
        &self.cfg.mode
    }

    /// Who is calling (account and name), or why the request is refused.
    pub async fn check(&self, store: &Store, headers: &HeaderMap, peer: SocketAddr) -> Result<Who, Denied> {
        // A request straight from this machine (not through a tunnel or proxy) is the owner (account 1),
        // unless the hub is hosted for several people (`trust_local`).
        if self.is_local_owner(headers, peer) {
            // A script or app on this PC that shows its own token is that script or app, not the owner
            // at the keyboard: what it may do (and whether it must be confirmed) goes by the token.
            if let Some(w) = bearer(headers).and_then(|t| token_who(store, &t)) {
                return Ok(w);
            }
            return Ok(Who::person(OWNER, "local".into()));
        }
        let db_err = |e: anyhow::Error| Denied(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        match self.cfg.mode.as_str() {
            "local" => Err(Denied(StatusCode::FORBIDDEN, "auth.mode = local: only requests from this machine".into())),
            "devices" => {
                // A signed-in device (cookie from a QR sign-in), or a token (API token or an AI app's OAuth token).
                if let Some(c) = cookie(headers, SESSION_COOKIE) {
                    let h = sha256_hex(&c);
                    let who = store.with(|db| {
                        use crate::db::OptionalExtension;
                        let w = db.query_row("SELECT account_id, name FROM devices WHERE hash=? AND revoked=0", [&h],
                                             |r| Ok(Who::person(r.get(0)?, r.get(1)?))).optional()?;
                        if w.is_some() {
                            db.execute("UPDATE devices SET last_seen=? WHERE hash=?", crate::db::params![crate::store::now(), h])?;
                        }
                        Ok(w)
                    }).map_err(db_err)?;
                    if let Some(w) = who {
                        return Ok(w);
                    }
                }
                if let Some(tok) = bearer(headers) {
                    if let Some(w) = token_who(store, &tok) {
                        return Ok(w);
                    }
                }
                Err(Denied(StatusCode::UNAUTHORIZED, "Sign in: scan the QR code from `lanely up`, or from Devices on a signed-in device".into()))
            }
            "token" => {
                let tok = bearer(headers).ok_or(Denied(StatusCode::UNAUTHORIZED, "Bearer token required".into()))?;
                token_who(store, &tok).ok_or(Denied(StatusCode::UNAUTHORIZED, "unknown token".into()))
            }
            "cloudflare-access" => {
                let jwt = headers.get("cf-access-jwt-assertion").and_then(|v| v.to_str().ok())
                    .ok_or(Denied(StatusCode::FORBIDDEN, "Cloudflare Access login required".into()))?;
                self.validate_cf(jwt).await.map(|name| Who::person(OWNER, name))
            }
            "trusted-header" => {
                let ip = peer.ip().to_string();
                if !self.cfg.trusted_proxies.iter().any(|p| p == &ip) {
                    return Err(Denied(StatusCode::FORBIDDEN, format!("{ip} is not a trusted proxy")));
                }
                headers.get(self.cfg.user_header.as_str()).and_then(|v| v.to_str().ok()).map(String::from)
                    .filter(|s| !s.is_empty())
                    .map(|name| Who::person(OWNER, name))
                    .ok_or(Denied(StatusCode::UNAUTHORIZED, format!("missing {}", self.cfg.user_header)))
            }
            m => Err(Denied(StatusCode::INTERNAL_SERVER_ERROR, format!("unknown auth mode {m}"))),
        }
    }

    async fn keys(&self, force: bool) -> Result<Vec<Jwk>, Denied> {
        let mut g = self.cf_keys.lock().await;
        let fresh = g.0.map(|t| t.elapsed() < Duration::from_secs(3600)).unwrap_or(false);
        if fresh && !force {
            return Ok(g.1.clone());
        }
        let url = format!("https://{}.cloudflareaccess.com/cdn-cgi/access/certs", self.cfg.cf_team);
        let jwks: Jwks = self.http.get(&url).send().await
            .and_then(|r| r.error_for_status())
            .map_err(|e| Denied(StatusCode::SERVICE_UNAVAILABLE, format!("could not fetch Access certs: {e}")))?
            .json().await
            .map_err(|e| Denied(StatusCode::SERVICE_UNAVAILABLE, format!("bad Access certs: {e}")))?;
        *g = (Some(Instant::now()), jwks.keys);
        Ok(g.1.clone())
    }

    async fn validate_cf(&self, jwt: &str) -> Result<String, Denied> {
        let bad = |m: String| Denied(StatusCode::FORBIDDEN, format!("Cloudflare Access login required ({m})"));
        let kid = decode_header(jwt).map_err(|e| bad(e.to_string()))?.kid.ok_or_else(|| bad("no kid".into()))?;
        let mut keys = self.keys(false).await?;
        if !keys.iter().any(|k| k.kid == kid) {
            keys = self.keys(true).await?;
        }
        let k = keys.iter().find(|k| k.kid == kid).ok_or_else(|| bad("unknown key".into()))?;
        let key = DecodingKey::from_rsa_components(&k.n, &k.e).map_err(|e| bad(e.to_string()))?;
        let mut v = Validation::new(Algorithm::RS256);
        v.set_audience(&[self.cfg.cf_aud.as_str()]);
        v.set_issuer(&[format!("https://{}.cloudflareaccess.com", self.cfg.cf_team)]);
        let data = decode::<CfClaims>(jwt, &key, &v).map_err(|e| bad(e.to_string()))?;
        Ok(if data.claims.email.is_empty() { "cloudflare".into() } else { data.claims.email })
    }
}

pub const SESSION_COOKIE: &str = "lanely_session";

/// Who a bearer token belongs to: a live OAuth access token (an AI app that signed in) or an API token.
fn token_who(store: &Store, token: &str) -> Option<Who> {
    use crate::db::OptionalExtension;
    let h = sha256_hex(token);
    store.with(|db| {
        if let Some(w) = db.query_row(
            "SELECT account_id, user, client_id, client_name FROM oauth_tokens WHERE hash=? AND kind='access' AND revoked=0 AND expires>?",
            crate::db::params![h, crate::store::now()], |r| Ok(Who { account: r.get(0)?, name: format!("{} (via app)", r.get::<_, String>(1)?),
                app: Some(r.get(2)?), app_label: crate::oauth::app_label(&r.get::<_, String>(3)?) })).optional()? {
            return Ok(Some(w));
        }
        db.query_row("SELECT account_id, name FROM tokens WHERE hash=?", [&h], |r| {
            let n: String = r.get(1)?;
            Ok(Who { account: r.get(0)?, app: Some(format!("token:{n}")), app_label: n.clone(), name: n })
        }).optional()
    }).ok().flatten()
}

pub fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for v in headers.get_all("cookie") {
        for part in v.to_str().ok()?.split(';') {
            if let Some((k, val)) = part.trim().split_once('=') {
                if k == name && !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn bearer(headers: &HeaderMap) -> Option<String> {
    let v = headers.get("authorization")?.to_str().ok()?;
    v.strip_prefix("Bearer ").map(|s| s.trim().to_string())
}

/// Create an API token for an account (printed once, stored hashed).
pub fn create_token(store: &Store, acct: i64, name: &str) -> anyhow::Result<String> {
    let tok = format!("th_{}", crate::store::random_token(24));
    store.with(|db| {
        db.execute("INSERT INTO tokens(account_id, name, hash, created) VALUES(?,?,?,?)",
                   crate::db::params![acct, name, sha256_hex(&tok), crate::store::now()])?;
        Ok(())
    })?;
    Ok(tok)
}
