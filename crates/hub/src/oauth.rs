//! OAuth 2.1 for the MCP endpoint, so AI apps like Claude.ai and ChatGPT can sign in to a hub
//! themselves (MCP authorization spec): Protected Resource Metadata (RFC 9728), Authorization Server
//! Metadata (RFC 8414), Dynamic Client Registration (RFC 7591) and Client ID Metadata Documents,
//! authorization code + PKCE (S256 only), short-lived access tokens and rotating refresh tokens.
//!
//! Who approves: the person on a signed-in device (or this PC itself) sees "Allow <app> to use your
//! Lanely board?". Someone who isn't signed in where the app opened the page gets a short code and can
//! approve the request from the board on any signed-in device.
use crate::auth::Who;
use crate::hub::Hub;
use crate::store::{now, random_token, sha256_hex};
use axum::extract::{ConnectInfo, Form, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use crate::db::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS oauth_clients(client_id TEXT PRIMARY KEY, name TEXT NOT NULL, redirect_uris TEXT NOT NULL, created REAL);
CREATE TABLE IF NOT EXISTS oauth_codes(hash TEXT PRIMARY KEY, account_id INTEGER NOT NULL DEFAULT 1, client_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL, challenge TEXT NOT NULL, resource TEXT NOT NULL, user TEXT NOT NULL, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS oauth_tokens(hash TEXT PRIMARY KEY, account_id INTEGER NOT NULL DEFAULT 1, kind TEXT NOT NULL, client_id TEXT NOT NULL,
  client_name TEXT NOT NULL, user TEXT NOT NULL, resource TEXT NOT NULL, created REAL, expires REAL NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);";

const ACCESS_TTL: f64 = 3600.0;
const REFRESH_TTL: f64 = 30.0 * 86400.0;

type S = State<Arc<Hub>>;

/// A sign-in request waiting for someone to say yes or no.
#[derive(Clone)]
struct Pending {
    client_id: String,
    client_name: String,
    redirect_uri: String,
    state: String,
    challenge: String,
    resource: String,
    ip: String,             // who started it (a limit per address)
    secret: String,         // only the page that started it knows this
    short: String,          // what the page shows, to match it on the board
    created: f64,
    decision: Option<(bool, Who)>, // (allowed, who decided: their account gets the access)
}

fn pending() -> &'static Mutex<HashMap<String, Pending>> {
    static P: OnceLock<Mutex<HashMap<String, Pending>>> = OnceLock::new();
    P.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn base(h: &Hub, headers: &HeaderMap) -> String {
    if !h.cfg.hub.public_url.is_empty() {
        return h.cfg.hub.public_url.clone();
    }
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("127.0.0.1:7420");
    let proto = headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()).unwrap_or("http");
    format!("{proto}://{host}")
}

/// The `WWW-Authenticate` value for a 401 from /mcp, pointing apps at the metadata.
pub fn challenge_header(h: &Hub, headers: &HeaderMap) -> String {
    format!("Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource\"", base(h, headers))
}

// ====================================================================== discovery

pub async fn protected_resource(State(h): S, headers: HeaderMap) -> Response {
    let b = base(&h, &headers);
    Json(json!({"resource": format!("{b}/mcp"), "authorization_servers": [b], "bearer_methods_supported": ["header"],
                "resource_name": h.cfg.hub.name})).into_response()
}

pub async fn server_metadata(State(h): S, headers: HeaderMap) -> Response {
    let b = base(&h, &headers);
    Json(json!({
        "issuer": b,
        "authorization_endpoint": format!("{b}/oauth/authorize"),
        "token_endpoint": format!("{b}/oauth/token"),
        "registration_endpoint": format!("{b}/oauth/register"),
        "revocation_endpoint": format!("{b}/oauth/revoke"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": ["lanely"],
        "client_id_metadata_document_supported": true,
    })).into_response()
}

// ====================================================================== client registration

/// Redirects must be https, or http on this machine (local apps such as Claude Code).
fn redirect_ok(uri: &str) -> bool {
    if uri.starts_with("https://") {
        return true;
    }
    if let Some(rest) = uri.strip_prefix("http://") {
        let host = rest.split(['/', '?', '#']).next().unwrap_or("");
        let host = host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host);
        return matches!(host, "localhost" | "127.0.0.1" | "[::1]");
    }
    false
}

pub async fn register(State(h): S, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Json(b): Json<Value>) -> Response {
    // anyone may register an app; not without end. Registrations nobody signed in with are dropped after a day.
    let who = format!("reg:{}", crate::client_ip(&h, &headers, peer));
    if h.locked(&who, 30) {
        return (StatusCode::TOO_MANY_REQUESTS, Json(json!({"error": "too_many_requests", "error_description": "Too many apps registered from this address. Try again in ten minutes."}))).into_response();
    }
    h.note_failure(&who);
    let _ = h.store.with(|db| db.execute("DELETE FROM oauth_clients WHERE created<? AND client_id NOT IN (SELECT client_id FROM oauth_tokens)", params![now() - 86400.0]));
    let uris: Vec<String> = b["redirect_uris"].as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect()).unwrap_or_default();
    if uris.is_empty() || uris.len() > 10 || uris.iter().any(|u| u.len() > 500) || !uris.iter().all(|u| redirect_ok(u)) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid_redirect_uri",
            "error_description": "redirect_uris must be https, or http on localhost"}))).into_response();
    }
    // The name is the app's own word for itself. An address as a name would be shown as that site ("claude.ai"):
    // only an app that really is at an address (its client id is that address) gets shown that way.
    let name: String = b["client_name"].as_str().filter(|n| !n.trim().is_empty() && !n.contains("://")).unwrap_or("An AI app")
        .chars().filter(|c| !c.is_control()).take(80).collect();
    let id = format!("lanely_{}", random_token(12));
    let _ = h.store.with(|db| db.execute("INSERT INTO oauth_clients(client_id, name, redirect_uris, created) VALUES(?,?,?,?)",
                                         params![id, name, json!(uris).to_string(), now()]));
    (StatusCode::CREATED, Json(json!({"client_id": id, "client_id_issued_at": now() as u64, "client_name": name,
        "redirect_uris": uris, "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"]}))).into_response()
}

/// A registered client, or a Client ID Metadata Document (the client_id is an https URL that serves
/// its own name and redirect URIs).
async fn client(h: &Hub, client_id: &str) -> Option<(String, Vec<String>)> {
    if client_id.starts_with("https://") {
        // Anyone can make the hub fetch this address, so only public sites, no redirects, a small answer.
        // the address that was checked is the one that is fetched (not looked up a second time)
        let (host, addr) = public_https(client_id).await?;
        let res = reqwest::Client::builder().timeout(std::time::Duration::from_secs(8))
            .redirect(reqwest::redirect::Policy::none()).resolve(&host, addr).build().ok()?
            .get(client_id).send().await.ok()?.error_for_status().ok()?;
        if res.content_length().unwrap_or(0) > 64 * 1024 {
            return None;
        }
        let body = res.bytes().await.ok()?;
        if body.len() > 64 * 1024 {
            return None;
        }
        let doc: Value = serde_json::from_slice(&body).ok()?;
        if doc["client_id"].as_str() != Some(client_id) {
            return None;
        }
        let uris = doc["redirect_uris"].as_array()?.iter().filter_map(|v| v.as_str().map(String::from)).collect();
        // The document's own name for itself is not used: anyone can host a document that says "Claude".
        // The address is the one thing that is checked, and it is shown as its site (see `app_label`).
        return Some((client_id.to_string(), uris));
    }
    h.store.with(|db| db.query_row("SELECT name, redirect_uris FROM oauth_clients WHERE client_id=?", [client_id],
        |r| Ok((r.get::<_, String>(0)?, serde_json::from_str::<Vec<String>>(&r.get::<_, String>(1)?).unwrap_or_default()))).optional())
        .ok().flatten()
}

/// An https address on the public internet: a host name (not an IP literal, not a local name) that
/// resolves only to public addresses. Keeps the hub from being used to reach its own network.
async fn public_https(url: &str) -> Option<(String, std::net::SocketAddr)> {
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') || authority.starts_with('[') {
        return None;
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().unwrap_or(0)),
        None => (authority, 443),
    };
    let host = host.to_ascii_lowercase();
    if port == 0 || host.is_empty() || !host.contains('.') || host.parse::<std::net::IpAddr>().is_ok()
        || host == "localhost" || [".localhost", ".local", ".internal", ".lan", ".home", ".test"].iter().any(|s| host.ends_with(s)) {
        return None;
    }
    let all: Vec<std::net::SocketAddr> = tokio::net::lookup_host(format!("{host}:{port}")).await.ok()?.collect();
    if all.is_empty() || !all.iter().all(|a| public_ip(a.ip())) {
        return None;
    }
    Some((host, all[0]))
}

fn public_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_loopback() || v.is_private() || v.is_link_local() || v.is_unspecified() || v.is_broadcast() || v.is_multicast()
                || o[0] == 0 || (o[0] == 100 && (64..128).contains(&o[1])) || o[0] >= 240)
        }
        std::net::IpAddr::V6(v) => {
            if let Some(m) = v.to_ipv4_mapped() {
                return public_ip(std::net::IpAddr::V4(m));
            }
            let s = v.segments();
            // an IPv4 address written inside an IPv6 one (::a.b.c.d, NAT64, 6to4) is judged as that IPv4 address
            let inner = if s[..6] == [0; 6] || (s[0] == 0x64 && s[1] == 0xff9b) { Some((s[6], s[7])) } else if s[0] == 0x2002 { Some((s[1], s[2])) } else { None };
            if let Some((a, b)) = inner {
                return public_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::new((a >> 8) as u8, a as u8, (b >> 8) as u8, b as u8)));
            }
            !(v.is_loopback() || v.is_unspecified() || v.is_multicast() || (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80)
        }
    }
}

/// Is this POST coming from the hub's own pages? Browsers send Origin on every form POST; a missing
/// or foreign one means another site is trying to press a button for the person.
pub fn same_origin(h: &Hub, headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|o| o.to_str().ok()) else { return false };
    let host = headers.get(header::HOST).and_then(|o| o.to_str().ok()).unwrap_or("");
    (!host.is_empty() && (origin == format!("http://{host}") || origin == format!("https://{host}")))
        || (!h.cfg.hub.public_url.is_empty() && origin == h.cfg.hub.public_url)
}

// ====================================================================== authorize + consent

fn page(title: &str, body: &str) -> Html<String> {
    Html(format!("<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>Lanely</title>\
      <style>body{{font:16px system-ui;background:#12171E;color:#E6EBF0;display:grid;place-items:center;min-height:90vh;margin:0}}\
      .b{{max-width:440px;padding:24px}}h1{{font-size:22px}}p{{color:#8B98A7}}b{{color:#E6EBF0}}\
      button{{font:inherit;padding:9px 16px;border-radius:3px;border:1px solid #2A333E;background:#1A2129;color:#E6EBF0;cursor:pointer;margin-right:8px}}\
      .ok{{background:#2F6BC9;border-color:#2F6BC9;color:#fff}}.code{{font-size:28px;letter-spacing:.12em;font-weight:700;color:#F0B429}}.small{{font-size:13px;overflow-wrap:anywhere}}</style>\
      <div class=b><h1>{title}</h1>{body}</div>"))
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn redirect_with(uri: &str, pairs: &[(&str, &str)]) -> String {
    let q: Vec<String> = pairs.iter().filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| format!("{k}={}", urlencode(v))).collect();
    format!("{uri}{}{}", if uri.contains('?') { "&" } else { "?" }, q.join("&"))
}

fn urlencode(s: &str) -> String {
    s.bytes().map(|b| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
        _ => format!("%{b:02X}"),
    }).collect()
}

#[derive(Deserialize)]
pub struct AuthorizeQ {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    state: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    resource: Option<String>,
}

pub async fn authorize(State(h): S, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Query(q): Query<AuthorizeQ>) -> Response {
    let client_id = q.client_id.unwrap_or_default();
    // An address as a client id makes the hub fetch it. Not more than a few a minute for one visitor, so the
    // hub can't be pointed at other sites over and over.
    if client_id.starts_with("https://") && crate::passkey::bump(format!("fetch:{}", crate::client_ip(&h, &headers, peer)), 60.0) > 12 {
        return (StatusCode::TOO_MANY_REQUESTS, page("Busy", "<p>Too many sign-ins from here. Try again in a minute.</p>")).into_response();
    }
    let Some((client_name, uris)) = client(&h, &client_id).await else {
        return (StatusCode::BAD_REQUEST, page("Unknown app", "<p>This app isn't registered with this Lanely hub.</p>")).into_response();
    };
    let redirect_uri = q.redirect_uri.unwrap_or_else(|| uris.first().cloned().unwrap_or_default());
    if !uris.contains(&redirect_uri) || !redirect_ok(&redirect_uri) {
        return (StatusCode::BAD_REQUEST, page("Wrong return address", "<p>The app asked to come back to an address it didn't register.</p>")).into_response();
    }
    let client_name = honest_name(&client_name, &redirect_uri);
    // A request that is wrong is answered here. Nobody is sent on to the app's address before they said yes or no:
    // anyone can register an app, and a link to this hub must not be a way to send people somewhere else.
    let state = q.state.unwrap_or_default();
    if q.response_type.as_deref() != Some("code") {
        return (StatusCode::BAD_REQUEST, page("This app can't sign in", "<p>It asked in a way this hub doesn't support (response_type must be code).</p>")).into_response();
    }
    let challenge = q.code_challenge.unwrap_or_default();
    if challenge.len() < 43 || q.code_challenge_method.as_deref() != Some("S256") {
        return (StatusCode::BAD_REQUEST, page("This app can't sign in", "<p>It asked in a way this hub doesn't support (PKCE with S256 is required).</p>")).into_response();
    }
    let ip = crate::client_ip(&h, &headers, peer);
    let resource = q.resource.unwrap_or_else(|| format!("{}/mcp", base(&h, &headers)));
    let id = random_token(12);
    let p = Pending { client_id, client_name: client_name.clone(), redirect_uri, state, challenge, resource,
        ip: ip.clone(), secret: random_token(16), short: short_code(), created: now(), decision: None };
    {
        let mut all = pending().lock().unwrap();
        all.retain(|_, p| p.created > now() - 900.0);
        // per address, so one visitor can't use up everyone's room
        if all.values().filter(|p| p.ip == ip).count() >= 20 || all.len() >= 50_000 {
            return (StatusCode::TOO_MANY_REQUESTS, page("Busy", "<p>Too many apps are signing in right now. Try again in a few minutes.</p>")).into_response();
        }
        all.insert(id.clone(), p.clone());
    }
    let signed_in = h.auth.check(&h.store, &headers, peer).await.ok();
    // Where the app's sign-in goes back to: the one thing an app can't fake about itself.
    let back = redirect_host(&p.redirect_uri);
    if let Some(who) = signed_in {
        let acct = h.account_name(who.account);
        return no_frame(page(&format!("Allow {} to use your Lanely board?", esc(&app_label(&client_name))), &format!(
            "<p class=small>App: {app}<br>It returns to: <b>{back}</b><br>Your account: <b>{acct}</b></p>\
             <p>It will be able to <b>see your tasks and machines, start tasks, answer approvals and accept work</b>. \
             Each machine's own rules still apply, and hard blocks can't be approved by anyone.</p>\
             <p>Only allow this if you just started connecting this app yourself.</p>\
             <form method=post action=/oauth/decide><input type=hidden name=id value={id}><input type=hidden name=secret value={s}>\
             <button class=ok name=allow value=yes>Allow</button><button name=allow value=no>Deny</button></form>",
            s = p.secret, app = esc(&client_name), back = esc(&back), acct = esc(if acct.is_empty() { "this hub" } else { &acct }))));
    }
    no_frame(page(&format!("Approve {} on your board", esc(&app_label(&client_name))), &format!(
        "<p>This browser isn't signed in to Lanely. On a device that is signed in, open the board, go to <b>Settings &gt; AI apps</b> \
         and type this code:</p><p class=code>{short}</p><p>This page continues by itself. The code works for 15 minutes.</p>\
         <p class=small>Or <a style='color:#7AA7F2' href='/signin' target=_blank>sign in in this browser</a>, then reload this page.</p>\
         <script>setInterval(async()=>{{const r=await fetch('/oauth/wait/{id}?s={s}');const j=await r.json();\
         if(j.redirect)location.href=j.redirect;}},2000)</script>", short = p.short, s = p.secret)))
}

/// Consent pages must never be shown inside another site's frame (clickjacking). The referrer stays
/// inside the hub (`same-origin`), not `no-referrer`: with that the browser sends "Origin: null" with the
/// Allow / Deny form, and `decide` refuses it as not coming from this page.
fn no_frame(page: Html<String>) -> Response {
    ([(header::X_FRAME_OPTIONS, "DENY"), (header::CONTENT_SECURITY_POLICY, "frame-ancestors 'none'"),
      (header::CACHE_CONTROL, "no-store"), (header::REFERRER_POLICY, "same-origin")], page).into_response()
}

/// The site an app's sign-in returns to (`claude.ai`, or `this computer` for a local app).
fn redirect_host(uri: &str) -> String {
    let rest = uri.split_once("://").map(|(_, r)| r).unwrap_or(uri);
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let name = if host.starts_with('[') { host } else { host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host) };
    if uri.starts_with("http://") { "a program on the computer that opened the sign-in page".to_string() } else { name.to_string() }
}

fn redirect(to: &str) -> Response {
    (StatusCode::SEE_OTHER, [(header::LOCATION, to.to_string())]).into_response()
}

/// The code a not-signed-in page shows, typed on the board to approve it: XXXX-XXXX, 40 bits.
fn short_code() -> String {
    use rand::Rng;
    const A: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut r = rand::thread_rng();
    (0..8).map(|i| {
        let c = A[r.gen_range(0..A.len())] as char;
        if i == 3 { format!("{c}-") } else { c.to_string() }
    }).collect()
}

/// A typed code, tidied: upper case, without spaces, with the dash put back.
fn tidy_code(code: &str) -> String {
    let c: String = code.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_uppercase()).collect();
    if c.len() == 8 { format!("{}-{}", &c[..4], &c[4..]) } else { c }
}

/// Issue the one-time code for a decided request and give the browser the address to return to.
fn finish(h: &Hub, p: &Pending) -> String {
    match &p.decision {
        // the account that said yes must still be there (it may have been deleted since)
        Some((true, who)) if h.store.with(|db| db.prepare("SELECT 1 FROM accounts WHERE id=?")?.exists([who.account])).unwrap_or(false) => {
            let code = random_token(24);
            let _ = h.store.with(|db| db.execute(
                "INSERT INTO oauth_codes(hash, account_id, client_id, redirect_uri, challenge, resource, user, expires) VALUES(?,?,?,?,?,?,?,?)",
                params![sha256_hex(&code), who.account, p.client_id, p.redirect_uri, p.challenge, p.resource, who.name, now() + 120.0]));
            redirect_with(&p.redirect_uri, &[("code", &code), ("state", &p.state)])
        }
        _ => redirect_with(&p.redirect_uri, &[("error", "access_denied"), ("state", &p.state)]),
    }
}

#[derive(Deserialize)]
pub struct DecideForm {
    id: String,
    secret: String,
    allow: String,
}

/// The Allow / Deny buttons on the consent page (the browser is signed in).
pub async fn decide(State(h): S, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Form(f): Form<DecideForm>) -> Response {
    // Only the hub's own consent page may press these buttons, never a form on another site.
    if !same_origin(&h, &headers) {
        return (StatusCode::FORBIDDEN, page("Not from this page", "<p>Start the connection again from the app.</p>")).into_response();
    }
    let who = match h.auth.check(&h.store, &headers, peer).await {
        // a person in a browser decides this, never another app or a script with a token
        Ok(w) if w.app.is_none() => w,
        _ => return (StatusCode::UNAUTHORIZED, page("Sign in first", "<p>This browser isn't signed in to Lanely.</p>")).into_response(),
    };
    let p = {
        let mut all = pending().lock().unwrap();
        match all.remove(&f.id) {
            Some(mut p) if p.secret == f.secret => { p.decision = Some((f.allow == "yes", who)); p }
            _ => return (StatusCode::BAD_REQUEST, page("This request expired", "<p>Start the connection again from the app.</p>")).into_response(),
        }
    };
    redirect(&finish(&h, &p))
}

#[derive(Deserialize)]
pub struct WaitQ {
    s: String,
}

/// The not-signed-in page polls this until someone decides on the board.
pub async fn wait(State(h): S, Path(id): Path<String>, Query(q): Query<WaitQ>) -> Response {
    let mut all = pending().lock().unwrap();
    all.retain(|_, p| p.created > now() - 900.0);
    let ready = matches!(all.get(&id), Some(p) if p.secret == q.s && p.decision.is_some());
    if ready {
        let p = all.remove(&id).unwrap();
        drop(all);
        return Json(json!({"redirect": finish(&h, &p)})).into_response();
    }
    Json(json!({"waiting": all.contains_key(&id)})).into_response()
}

/// The board lists requests waiting for a decision (signed-in only).
/// A readable name for an app. Some apps name themselves by an address with an id in it
/// (ChatGPT: https://chatgpt.com/oauth/<id>/client.json): show the site instead.
/// An app that registered itself chose its own name, and anyone can register. A name that borrows a
/// well-known app's name is only kept when the app really returns to that app's own site, or to this
/// computer (Claude Code, Cursor). Otherwise the person is told where it goes and what it calls itself.
fn honest_name(name: &str, redirect_uri: &str) -> String {
    if name.starts_with("https://") {
        return name.to_string();
    }
    let brands: [(&str, &[&str]); 5] = [("claude", &["claude.ai", "claude.com", "anthropic.com"]), ("anthropic", &["claude.ai", "claude.com", "anthropic.com"]),
        ("chatgpt", &["chatgpt.com", "openai.com"]), ("openai", &["chatgpt.com", "openai.com"]), ("cursor", &["cursor.com", "cursor.sh"])];
    // letters only, so "C l a u d e" and "Chat-GPT" are seen too
    let plain: String = name.to_lowercase().chars().filter(|c| c.is_alphanumeric()).collect();
    let host = redirect_host(redirect_uri).to_lowercase();
    let host = host.rsplit_once(':').filter(|(_, p)| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())).map(|(h, _)| h.to_string()).unwrap_or(host);
    // a plain http return address is only ever accepted for this computer itself (see `redirect_ok`)
    let local = redirect_uri.starts_with("http://");
    let borrowed = brands.iter().any(|(word, sites)| plain.contains(word)
        && !local && !sites.iter().any(|s| host == *s || host.ends_with(&format!(".{s}"))));
    if borrowed || !plain.chars().any(|c| c.is_ascii_alphanumeric()) {
        return format!("An app at {host} (it calls itself \u{201c}{}\u{201d})", name.trim());
    }
    name.to_string()
}

/// An account is gone: no request that it decided may still be turned into access.
pub fn forget_account(acct: i64) {
    pending().lock().unwrap().retain(|_, p| !matches!(&p.decision, Some((_, who)) if who.account == acct));
}

pub fn app_label(name: &str) -> String {
    let n = name.trim();
    let Some(rest) = n.strip_prefix("https://").or_else(|| n.strip_prefix("http://")) else { return n.to_string() };
    let host = rest.split(['/', '?', '#', ':']).next().unwrap_or("").trim_start_matches("www.").to_lowercase();
    let known = [("chatgpt.com", "ChatGPT"), ("openai.com", "ChatGPT"), ("claude.ai", "Claude"), ("claude.com", "Claude"),
                 ("anthropic.com", "Claude"), ("cursor.com", "Cursor"), ("cursor.sh", "Cursor")];
    known.iter().find(|(d, _)| host == *d || host.ends_with(&format!(".{d}"))).map(|(_, l)| l.to_string())
        .unwrap_or(if host.is_empty() { n.to_string() } else { host })
}

/// Waiting requests are never listed: one hub serves many accounts, and a request belongs to nobody
/// until someone proves they are looking at its page by typing the code shown there. Five wrong codes
/// lock that account out of this for 10 minutes.
fn by_code<'a>(h: &Hub, all: &'a mut HashMap<String, Pending>, code: &str, who: &Who) -> anyhow::Result<(String, &'a mut Pending)> {
    let key = format!("oauth:{}", who.account);
    if h.locked(&key, 5) {
        return crate::hub::user_err("Too many wrong codes. Wait ten minutes, then start again from the app.");
    }
    let code = tidy_code(code);
    match all.iter_mut().find(|(_, p)| p.decision.is_none() && p.created > now() - 900.0 && p.short == code) {
        Some((id, p)) => Ok((id.clone(), p)),
        None => {
            h.note_failure(&key);
            crate::hub::user_err("No app is waiting with that code. Check the code on the app's sign-in page; it works for 15 minutes.")
        }
    }
}

/// The request waiting with this code: which app it is and where it returns to, to confirm.
pub fn pending_find(h: &Hub, code: &str, who: &Who) -> anyhow::Result<Value> {
    let mut all = pending().lock().unwrap();
    let (_, p) = by_code(h, &mut all, code, who)?;
    Ok(json!({"app": p.client_name, "label": app_label(&p.client_name), "returns_to": redirect_host(&p.redirect_uri), "code": p.short}))
}

/// Allow or deny the request waiting with this code, from the board (signed-in only). The app gets
/// the account of the person who typed the code.
pub fn pending_decide(h: &Hub, code: &str, allow: bool, who: &Who) -> anyhow::Result<Value> {
    let mut all = pending().lock().unwrap();
    let (_, p) = by_code(h, &mut all, code, who)?;
    p.decision = Some((allow, who.clone()));
    Ok(json!({"allowed": allow, "label": app_label(&p.client_name)}))
}

// ====================================================================== token

#[derive(Deserialize)]
pub struct TokenForm {
    grant_type: String,
    code: Option<String>,
    redirect_uri: Option<String>,
    client_id: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
}

fn token_error(code: &str, desc: &str) -> Response {
    (StatusCode::BAD_REQUEST, [(header::CACHE_CONTROL, "no-store")], Json(json!({"error": code, "error_description": desc}))).into_response()
}

fn issue(h: &Hub, client_id: &str, acct: i64, user: &str, resource: &str) -> anyhow::Result<Value> {
    let name: String = h.store.with(|db| db.query_row("SELECT name FROM oauth_clients WHERE client_id=?", [client_id], |r| r.get(0)).optional())?
        .unwrap_or_else(|| client_id.to_string());
    let (access, refresh) = (format!("lat_{}", random_token(32)), format!("lrt_{}", random_token(32)));
    // the first sign-in of this app for this account (refreshes don't count)
    let known: bool = h.store.with(|db| db.query_row("SELECT COUNT(*) FROM oauth_tokens WHERE account_id=? AND client_id=? AND revoked=0 AND expires>?",
        crate::db::params![acct, client_id, now()], |r| r.get::<_, i64>(0)))? > 0;
    if !known {
        h.notify(acct, "access", &format!("AI app connected: {}", app_label(&name)),
                 "It can now see your board and start tasks. Not you? Disconnect it in Settings > AI apps.", "/#/settings", &format!("app-{client_id}"));
    }
    h.store.with(|db| {
        for (tok, kind, ttl) in [(&access, "access", ACCESS_TTL), (&refresh, "refresh", REFRESH_TTL)] {
            db.execute("INSERT INTO oauth_tokens(hash, account_id, kind, client_id, client_name, user, resource, created, expires) VALUES(?,?,?,?,?,?,?,?,?)",
                       params![sha256_hex(tok), acct, kind, client_id, name, user, resource, now(), now() + ttl])?;
        }
        Ok(())
    })?;
    Ok(json!({"access_token": access, "token_type": "Bearer", "expires_in": ACCESS_TTL as u64,
              "refresh_token": refresh, "scope": "lanely"}))
}

pub async fn token(State(h): S, Form(f): Form<TokenForm>) -> Response {
    let client_id = f.client_id.clone().unwrap_or_default();
    match f.grant_type.as_str() {
        "authorization_code" => {
            let code = f.code.unwrap_or_default();
            let row: Option<(String, String, String, String, String, f64, i64)> = h.store.with(|db| {
                let r = db.query_row("SELECT client_id, redirect_uri, challenge, resource, user, expires, account_id FROM oauth_codes WHERE hash=?",
                    [sha256_hex(&code)], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?))).optional()?;
                db.execute("DELETE FROM oauth_codes WHERE hash=?", [sha256_hex(&code)])?; // one use, whatever happens
                Ok(r)
            }).ok().flatten();
            let Some((cid, ruri, challenge, resource, user, exp, acct)) = row else { return token_error("invalid_grant", "unknown or used code") };
            if exp < now() { return token_error("invalid_grant", "code expired"); }
            if cid != client_id || Some(&ruri) != f.redirect_uri.as_ref() { return token_error("invalid_grant", "client or redirect_uri mismatch"); }
            let verifier = f.code_verifier.unwrap_or_default();
            if B64.encode(Sha256::digest(verifier.as_bytes())) != challenge { return token_error("invalid_grant", "PKCE verification failed"); }
            match issue(&h, &cid, acct, &user, &resource) {
                Ok(v) => ([(header::CACHE_CONTROL, "no-store")], Json(v)).into_response(),
                Err(e) => token_error("server_error", &e.to_string()),
            }
        }
        "refresh_token" => {
            let rt = f.refresh_token.unwrap_or_default();
            let row: Option<(String, String, String, i64)> = h.store.with(|db| {
                let r = db.query_row("SELECT client_id, user, resource, account_id FROM oauth_tokens WHERE hash=? AND kind='refresh' AND revoked=0 AND expires>?",
                    params![sha256_hex(&rt), now()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).optional()?;
                db.execute("UPDATE oauth_tokens SET revoked=1 WHERE hash=?", [sha256_hex(&rt)])?; // rotate: each refresh token works once
                Ok(r)
            }).ok().flatten();
            let Some((cid, user, resource, acct)) = row else { return token_error("invalid_grant", "unknown, used or expired refresh token") };
            if !client_id.is_empty() && cid != client_id { return token_error("invalid_grant", "client mismatch"); }
            match issue(&h, &cid, acct, &user, &resource) {
                Ok(v) => ([(header::CACHE_CONTROL, "no-store")], Json(v)).into_response(),
                Err(e) => token_error("server_error", &e.to_string()),
            }
        }
        _ => token_error("unsupported_grant_type", "use authorization_code or refresh_token"),
    }
}

#[derive(Deserialize)]
pub struct RevokeForm {
    token: String,
}

pub async fn revoke(State(h): S, Form(f): Form<RevokeForm>) -> Response {
    let _ = h.store.with(|db| db.execute("UPDATE oauth_tokens SET revoked=1 WHERE hash=?", [sha256_hex(&f.token)]));
    StatusCode::OK.into_response()
}

/// Connected apps (signed-in only): one row per app with live tokens.
pub fn connected_apps(h: &Hub, acct: i64) -> anyhow::Result<Value> {
    Ok(json!(h.store.with(|db| {
        let mut st = db.prepare("SELECT client_id, MAX(client_name), MIN(created), MAX(created) FROM oauth_tokens \
                                 WHERE account_id=? AND revoked=0 AND expires>? GROUP BY client_id ORDER BY MAX(created) DESC")?;
        let rows = st.query_map(params![acct, now()], |r| Ok(json!({"client_id": r.get::<_, String>(0)?, "app": r.get::<_, String>(1)?,
            "label": app_label(&r.get::<_, String>(1)?),
            "since": r.get::<_, f64>(2)?, "last": r.get::<_, f64>(3)?})))?;
        rows.collect::<Result<Vec<_>, _>>()
    })?))
}

pub fn disconnect_app(h: &Hub, acct: i64, client_id: &str) -> anyhow::Result<Value> {
    h.store.with(|db| db.execute("UPDATE oauth_tokens SET revoked=1 WHERE client_id=? AND account_id=?", params![client_id, acct]))?;
    Ok(json!({"client_id": client_id, "disconnected": true}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_borrowed_name_is_shown_for_what_it_is() {
        // really Claude or ChatGPT: the sign-in returns to their own site
        assert_eq!(honest_name("Claude", "https://claude.ai/api/mcp/auth_callback"), "Claude");
        assert_eq!(honest_name("ChatGPT", "https://chatgpt.com/connector_platform_oauth_redirect"), "ChatGPT");
        // a program on this computer
        assert_eq!(honest_name("Claude Code", "http://localhost:33418/callback"), "Claude Code");
        assert_eq!(honest_name("My own tool", "https://tools.example.org/cb"), "My own tool");
        // anyone else calling themselves that
        for name in ["Claude", "claude", "C l a u d e", "ChatGPT (official)", "Open-AI", "Cursor"] {
            let shown = honest_name(name, "https://evil.example/cb");
            assert!(shown.starts_with("An app at evil.example"), "{name} -> {shown}");
        }
        assert!(honest_name("Claude", "https://claude.ai.evil.example/cb").starts_with("An app at claude.ai.evil.example"));
        // an address as a client id is shown as its site, whatever the document calls itself
        assert_eq!(app_label(&honest_name("https://chatgpt.com/oauth/x/client.json", "https://chatgpt.com/cb")), "ChatGPT");
    }

    #[test]
    fn ipv4_inside_ipv6_is_judged_as_ipv4() {
        for ip in ["::10.0.0.1", "::127.0.0.1", "64:ff9b::a00:1", "64:ff9b::7f00:1", "2002:a00:1::1", "2002:c0a8:101::"] {
            assert!(!public_ip(ip.parse().unwrap()), "{ip}");
        }
        assert!(public_ip("64:ff9b::808:808".parse().unwrap()));
        assert!(public_ip("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn redirects() {
        assert!(redirect_ok("https://claude.ai/api/mcp/auth_callback"));
        assert!(redirect_ok("http://localhost:33418/callback"));
        assert!(redirect_ok("http://127.0.0.1:5000/cb"));
        assert!(!redirect_ok("http://evil.example.com/cb"));
        assert!(!redirect_ok("http://localhost.evil.com/cb"));
        assert!(!redirect_ok("javascript:alert(1)"));
    }

    #[test]
    fn query_building() {
        assert_eq!(redirect_with("https://a.b/cb", &[("code", "x y"), ("state", "")]), "https://a.b/cb?code=x%20y");
        assert_eq!(redirect_with("https://a.b/cb?v=1", &[("error", "access_denied")]), "https://a.b/cb?v=1&error=access_denied");
    }

    #[test]
    fn short_codes() {
        let c = short_code();
        assert_eq!(c.len(), 9);
        assert_eq!(&c[4..5], "-");
        assert_eq!(tidy_code(&c.to_lowercase().replace('-', " ")), c);
    }

    #[test]
    fn only_public_addresses() {
        for ip in ["127.0.0.1", "10.1.2.3", "192.168.1.10", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fd00::1", "fe80::1", "::ffff:10.0.0.1"] {
            assert!(!public_ip(ip.parse().unwrap()), "{ip}");
        }
        assert!(public_ip("1.1.1.1".parse().unwrap()));
        assert!(public_ip("2606:4700::1111".parse().unwrap()));
    }

    #[tokio::test]
    async fn metadata_addresses() {
        for u in ["https://127.0.0.1/c.json", "https://localhost/c.json", "https://[::1]/c.json", "https://db.internal/c.json",
                  "https://user@claude.ai/c.json", "https://intranet/c.json", "http://claude.ai/c.json"] {
            assert!(public_https(u).await.is_none(), "{u}");
        }
    }

    #[test]
    fn where_an_app_returns() {
        assert_eq!(redirect_host("https://claude.ai/api/mcp/auth_callback"), "claude.ai");
        assert_eq!(redirect_host("https://evil.example:8443/cb?x=1"), "evil.example");
        assert_eq!(redirect_host("http://localhost:33418/callback"), "a program on the computer that opened the sign-in page");
    }
}

#[cfg(test)]
mod label_tests {
    use super::app_label;
    #[test]
    fn readable_app_names() {
        assert_eq!(app_label("https://chatgpt.com/oauth/wVAvPHBWhYMe/client.json"), "ChatGPT");
        assert_eq!(app_label("https://claude.ai/oauth/x"), "Claude");
        assert_eq!(app_label("https://www.example.org:8443/app"), "example.org");
        assert_eq!(app_label("Cursor"), "Cursor");
    }
}
