//! lanely hub: board, REST API, MCP endpoint and runner gateway on one port.
pub mod auth;
pub mod chat;
pub mod config;
pub mod db;
pub mod hub;
pub mod mcp;
pub mod notify;
pub mod oauth;
pub mod omarchy;
pub mod passkey;
pub mod signing;
pub mod social;
pub mod store;
pub mod totp;
pub mod waitlist;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Extension, Path, Query, Request, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use hub::{Hub, UserError};
use signing::By;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use lanely_protocol::{DeployChoice, Envelope, Msg, PROTOCOL_VERSION};

type S = State<Arc<Hub>>;
/// The signed-in caller, put on each protected request by `guard`.
type W = Extension<auth::Who>;

const INDEX: &str = include_str!("../web/index.html");
const APP_JS: &str = include_str!("../web/app.js");

/// The board page, pointing at this build's app.js (`/app.js?v=<hash>`). Proxies like Cloudflare can
/// override no-cache with hours of browser caching; a new URL per build means nobody runs an old board.
fn index_page() -> &'static str {
    static P: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    P.get_or_init(|| INDEX.replace("<script src=\"/app.js\"></script>", &format!("<script src=\"/app.js?v={}\"></script>", board_version())))
}

/// This build of the board (page + script), so an open board or installed app can tell it's out of date.
fn board_version() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        h.update(INDEX.as_bytes());
        h.update(APP_JS.as_bytes());
        h.update(SW_JS.as_bytes());
        hex::encode(&h.finalize()[..6])
    })
}
const SW_JS: &str = include_str!("../web/sw.js");
const MANIFEST: &str = include_str!("../web/manifest.webmanifest");
const ICON_192: &[u8] = include_bytes!("../web/icons/icon-192.png");
const ICON_512: &[u8] = include_bytes!("../web/icons/icon-512.png");
const ICON_MASKABLE: &[u8] = include_bytes!("../web/icons/icon-maskable-512.png");
const ICON_APPLE: &[u8] = include_bytes!("../web/icons/apple-touch-icon.png");

pub async fn serve(cfg: config::HubConfig) -> anyhow::Result<()> {
    serve_hub(build(cfg)?).await
}

/// Open the store and make the hub (without listening yet), e.g. for `lanely up`, which also pairs the
/// local runner and makes sign-in codes before serving.
pub fn build(cfg: config::HubConfig) -> anyhow::Result<Arc<Hub>> {
    let store = store::Store::open(&cfg)?;
    Hub::new(cfg, store)
}

pub async fn serve_hub(hub: Arc<Hub>) -> anyhow::Result<()> {
    let listen = hub.cfg.hub.listen.clone();
    let mode = hub.cfg.auth.mode.clone();
    let app = router(hub.clone());
    let listener = tokio::net::TcpListener::bind(&listen).await?;
    let data = if hub.cfg.hub.database.trim().is_empty() { "a file in the data folder" } else { "PostgreSQL" };
    tracing::info!("lanely hub on http://{listen}  (MCP: /mcp, runners: /runner/ws, auth: {mode}, data: {data})");
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await?;
    Ok(())
}

pub fn router(hub: Arc<Hub>) -> Router {
    let protected = Router::new()
        .route("/api/board", get(api_board))
        .route("/api/overview", get(|State(h): S, Extension(w): W| async move { wrap(for_caller(&w, h.overview(w.account))) }))
        .route("/api/machines", get(|State(h): S, Extension(w): W| async move { wrap(h.machines_view(w.account).map(|v| json!(v))) }))
        .route("/api/machines/pair-code", post(api_pair_code))
        .route("/api/omarchy/install-code", post(|State(h): S, Extension(w): W, headers: HeaderMap, body: Option<Json<Value>>| async move {
            let label = body.as_ref().and_then(|b| b["label"].as_str().map(String::from)).unwrap_or_default();
            wrap(omarchy::install_code(&h, w.account, &base_url(&h, &headers), &label)) }))
        .route("/api/omarchy/plugin.tar", get(|| async { ([(header::CONTENT_TYPE, "application/x-tar".to_string()),
            (header::CONTENT_DISPOSITION, "attachment; filename=\"lanely-omarchy-plugin.tar\"".to_string())], omarchy::plugin_tar()) }))
        .route("/api/omarchy/connections", get(|State(h): S, Extension(w): W| async move { wrap(omarchy::connections(&h, w.account)) }))
        .route("/api/omarchy/connections/{id}/revoke", post(|State(h): S, Extension(w): W, Path(id): Path<i64>| async move { wrap(omarchy::revoke(&h, w.account, id)) }))
        .route("/api/events", get(api_events))
        .route("/api/prefs", get(|State(h): S, Extension(w): W| async move { wrap(h.prefs(w.account)) })
            .post(|State(h): S, Extension(w): W, Json(b): Json<Value>| async move {
                // what accepting runs, and who may work unsigned, are the owner's to set in a browser
                if w.app.is_some() && (b.get("accept").is_some() || b.get("unsigned_apps").is_some()) {
                    return wrap(Err(UserError("Change that on the board, in a signed-in browser.".into()).into()));
                }
                if b.get("unsigned_apps").is_some() {
                    return wrap(Err(UserError("Use Settings > AI apps for that.".into()).into()));
                }
                wrap(h.set_prefs(w.account, &b)) }))
        .route("/api/lanes", get(|State(h): S, Extension(w): W| async move { wrap(h.lanes(w.account).map(|v| json!(v))) })
            .post(|State(h): S, Extension(w): W, Json(b): Json<Value>| async move {
                wrap(h.add_lane(w.account, b["name"].as_str().unwrap_or(""), b["after"].as_str().unwrap_or(""))) }))
        .route("/api/lanes/{lane}", post(|State(h): S, Extension(w): W, Path(l): Path<String>, Json(b): Json<Value>| async move {
            wrap(h.update_lane(w.account, &l, b["name"].as_str(), b["after"].as_str())) }))
        .route("/api/lanes/{lane}/delete", post(|State(h): S, Extension(w): W, Path(l): Path<String>| async move { wrap(h.delete_lane(w.account, &l)) }))
        .route("/api/labels", get(|State(h): S, Extension(w): W| async move { wrap(h.task_labels(w.account).map(|v| json!(v))) })
            .post(|State(h): S, Extension(w): W, Json(b): Json<Value>| async move {
                wrap(h.update_task_label(w.account, b["label"].as_str().unwrap_or(""), b["name"].as_str(), b["color"].as_str(), b["delete"].as_bool().unwrap_or(false))) }))
        .route("/api/machines/{name}/defaults", post(|State(h): S, Extension(w): W, Path(n): Path<String>, Json(b): Json<Value>| async move {
            wrap(h.set_machine_defaults(w.account, &n, b["agent"].as_str(), b["model"].as_str(), b["model_agent"].as_str())) }))
        .route("/api/machines/{name}/limits", post(|State(h): S, Extension(w): W, Path(n): Path<String>| async move { wrap(h.refresh_limits(w.account, &n)) }))
        .route("/api/machines/{name}/update", post(|State(h): S, Extension(w): W, headers: HeaderMap, Path(n): Path<String>, body: Option<Json<Value>>| async move {
            let by = By::from(&w, &body.map(|Json(v)| v).unwrap_or(json!({})));
            // the hub's own download for that machine's system, if it has a newer build
            let m = match h.store.machines(w.account) { Ok(v) => v.into_iter().find(|m| m["name"] == n.as_str()), Err(e) => return wrap(Err(e)) };
            let Some(m) = m else { return wrap(Err(UserError(format!("No machine called {n}")).into())) };
            let target = m["facts"]["target"].as_str().unwrap_or("").to_string();
            let Some(d) = downloads(&h).into_iter().find(|d| d["target"] == target.as_str()) else {
                return wrap(Err(UserError(format!("This hub has no build for {}", if target.is_empty() { "that machine (it's too old to say which)" } else { &target })).into()))
            };
            let url = format!("{}{}", base_url(&h, &headers), d["url"].as_str().unwrap_or(""));
            wrap(h.update_runner(w.account, &by, &n, &url, d["sha256"].as_str().unwrap_or("")))
        }))
        .route("/api/machines/{name}/remove", post(|State(h): S, Extension(w): W, Path(n): Path<String>| async move { wrap(h.remove_machine(w.account, &n)) }))
        .route("/api/machines/{name}/rename", post(|State(h): S, Extension(w): W, Path(n): Path<String>, Json(b): Json<Value>| async move {
            wrap(h.rename_machine(w.account, &By::from(&w, &b), &n, b["name"].as_str().unwrap_or(""))) }))
        .route("/api/tasks", post(api_start))
        .route("/api/tasks/{id}", get(api_task))
        .route("/api/tasks/{id}/{action}", post(api_task_action))
        .route("/api/approvals/{id}", post(api_approval))
        .route("/api/thoughts", post(api_thoughts))
        .route("/api/deploy", post(api_deploy))
        .route("/api/me", get(|State(h): S, Extension(w): W| async move {
            Json(json!({"signedIn": true, "name": w.name, "account": w.account, "accountName": h.account_name(w.account)})) }))
        .route("/api/devices", get(|State(h): S, Extension(w): W| async move { wrap(h.devices(w.account)) }))
        .route("/api/devices/code", post(api_device_code))
        .route("/api/signout", post(api_signout))
        .route("/api/oauth/code", post(api_oauth_code))
        .route("/api/signing", get(|State(h): S, Extension(w): W| async move { wrap(h.signing_view(w.account)) }))
        .route("/api/signing/{action}", post(api_signing))
        .route("/api/oauth/apps", get(|State(h): S, Extension(w): W| async move { wrap(oauth::connected_apps(&h, w.account)) }))
        .route("/api/oauth/apps/{client_id}/disconnect", post(|State(h): S, Extension(w): W, Path(c): Path<String>| async move {
            wrap(oauth::disconnect_app(&h, w.account, &c)) }))
        .route("/api/identities", get(|State(h): S, Extension(w): W| async move { wrap(social::list(&h, w.account)) }))
        .route("/api/identities/{provider}/unlink", post(|State(h): S, Extension(w): W, Path(p): Path<String>| async move { wrap(social::unlink(&h, w.account, &p)) }))
        .route("/api/totp", get(|State(h): S, Extension(w): W| async move { wrap(totp::status(&h, w.account)) }))
        .route("/api/totp/{action}", post(api_totp))
        .route("/api/passkeys", get(|State(h): S, Extension(w): W| async move { wrap(passkey::list(&h.store, w.account)) }))
        .route("/api/passkeys/{id}/remove", post(|State(h): S, Extension(w): W, Path(id): Path<i64>| async move { wrap(passkey::remove(&h.store, w.account, id)) }))
        .route("/api/devices/{id}/revoke", post(|State(h): S, Extension(w): W, Path(id): Path<i64>| async move { wrap(h.revoke_device(w.account, id)) }))
        .route("/api/push/key", get(|State(h): S| async move { Json(json!({"publicKey": h.notifier.public_key()})) }))
        .route("/api/push/{action}", post(api_push))
        .route("/api/chat", get(|State(h): S, Extension(w): W| async move { wrap(chat::list(&h, w.account)) }))
        .route("/api/chat/{action}", post(api_chat))
        .route("/mcp", post(api_mcp).get(|| async { (StatusCode::METHOD_NOT_ALLOWED, "POST JSON-RPC here") }))
        .layer(middleware::from_fn_with_state(hub.clone(), guard));
    Router::new()
        // no-cache: browsers revalidate, so an updated hub never leaves people on an old board
        .route("/", get(root))
        .route("/omarchy/install", get(|State(h): S, headers: HeaderMap, Query(q): Query<ClaimQ>| async move {
            match omarchy::install_script(&base_url(&h, &headers), q.c.as_deref().unwrap_or("")) {
                Some(sh) => ([(header::CONTENT_TYPE, "text/x-shellscript; charset=utf-8"), (header::CACHE_CONTROL, "no-store")], sh).into_response(),
                None => (StatusCode::NOT_FOUND, "echo 'This install command is wrong, used or older than 10 minutes. Make a new one in Lanely: Settings > Omarchy.' >&2; exit 1
").into_response(),
            } }))
        .route("/omarchy/preview.png", get(|| async { ([(header::CONTENT_TYPE, "image/png"), (header::CACHE_CONTROL, "max-age=86400")], omarchy::PREVIEW) }))
        .route("/robots.txt", get(robots))
        .route("/sitemap.xml", get(sitemap))
        .route("/privacy", get(|State(h): S| async move { privacy(&h) }))
        .route("/account/delete", get(account_delete_page).post(account_delete))
        .route("/signin/code", get(signin_code_page).post(signin_code))
        .route("/api/waitlist", post(api_waitlist))
        // Pictures and video for the home page: files in the `media` folder next to it.
        .route("/media/{file}", get(home_media))
        // Setup written for AI assistants, with this hub's own address filled in.
        .route("/setup.md", get(setup_guide))
        .route("/llms.txt", get(|State(h): S, headers: HeaderMap| async move {
            let b = base_url(&h, &headers);
            ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], format!(
                "# {}\n\n> Lanely runs coding agents (Claude Code, Codex, Gemini) on your own computers from one board. \
                 This is a Lanely hub.\n\n- [Set up Lanely: a guide for AI assistants]({b}/setup.md): add a computer to this hub, or host your own\n\
                 - MCP endpoint for AI apps: {b}/mcp\n", h.cfg.hub.name)) }))
        .route("/signin", get(|| async { board_page() }))
        .route("/board", get(|| async { board_page() }))
        .route("/auth/{provider}/start", get(social_start))
        .route("/auth/{provider}/callback", get(social_callback))
        .route("/app.js", get(|| async { ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8"), (header::CACHE_CONTROL, "no-cache")], APP_JS) }))
        .route("/sw.js", get(|| async { ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8"), (header::CACHE_CONTROL, "no-cache")], SW_JS) }))
        .route("/manifest.webmanifest", get(|| async { ([(header::CONTENT_TYPE, "application/manifest+json")], MANIFEST) }))
        .route("/icon-192.png", get(|| async { ([(header::CONTENT_TYPE, "image/png")], ICON_192) }))
        .route("/favicon.ico", get(|| async { ([(header::CONTENT_TYPE, "image/png")], ICON_192) }))
        .route("/icon-512.png", get(|| async { ([(header::CONTENT_TYPE, "image/png")], ICON_512) }))
        .route("/icon-maskable-512.png", get(|| async { ([(header::CONTENT_TYPE, "image/png")], ICON_MASKABLE) }))
        .route("/apple-touch-icon.png", get(|| async { ([(header::CONTENT_TYPE, "image/png")], ICON_APPLE) }))
        .route("/version", get(|| async { ([(header::CACHE_CONTROL, "no-store")], Json(json!({"board": board_version(), "version": env!("CARGO_PKG_VERSION")}))) }))
        .route("/health", get(|| async { Json(json!({"ok": true, "version": env!("CARGO_PKG_VERSION")})) }))
        .route("/api/pair", post(api_pair))
        .route("/api/downloads", get(|State(h): S| async move { Json(json!(downloads(&h))) }))
        .route("/download/{file}", get(download))
        .route("/claim", get(claim_page).post(claim))
        .route("/api/hub", get(|State(h): S, headers: HeaderMap| async move { Json(json!({"name": h.cfg.hub.name, "accounts": h.cfg.hub.accounts,
            "url": base_url(&h, &headers),
            "signup": h.signup_open(), "auth": h.auth.mode(),
            "waitlist": waitlist::taking_names(&h), "max_accounts": h.cfg.hub.max_accounts,
            "providers": h.cfg.auth.providers().iter().map(|(n, _)| json!({"id": n, "label": social::label(n)})).collect::<Vec<_>>()})) }))
        .route("/api/passkey/register/start", post(pk_register_start))
        .route("/api/passkey/register/finish", post(pk_register_finish))
        .route("/api/passkey/login/start", post(|State(h): S, headers: HeaderMap| async move {
            Json(passkey::login_start(&h, passkey::Site::from_base(&base_url(&h, &headers)))) }))
        .route("/api/passkey/login/finish", post(pk_login_finish))
        .route("/.well-known/oauth-protected-resource", get(oauth::protected_resource))
        .route("/.well-known/oauth-protected-resource/mcp", get(oauth::protected_resource))
        .route("/.well-known/oauth-authorization-server", get(oauth::server_metadata))
        .route("/oauth/register", post(oauth::register))
        .route("/oauth/authorize", get(oauth::authorize))
        .route("/oauth/decide", post(oauth::decide))
        .route("/oauth/wait/{id}", get(oauth::wait))
        .route("/oauth/token", post(oauth::token))
        .route("/oauth/revoke", post(oauth::revoke))
        .route("/runner/ws", get(runner_ws))
        .merge(protected)
        .layer(middleware::from_fn(hardened))
        .with_state(hub)
}

/// User auth for /api and /mcp, plus an Origin check on state-changing board requests.
async fn guard(State(h): S, ConnectInfo(peer): ConnectInfo<SocketAddr>, req: Request, next: Next) -> Response {
    let headers = req.headers().clone();
    let mut req = req;
    let who = h.auth.check(&h.store, &headers, peer).await;
    if let Ok(w) = &who {
        if w.app.is_some() && !app_may(req.method(), req.uri().path()) {
            return (StatusCode::FORBIDDEN, Json(json!({"error": "That is done on the board, by a person who is signed in. A script or app can't do it."}))).into_response();
        }
        req.extensions_mut().insert(w.clone());
    }
    if let Err(d) = who {
        // AI apps learn where to sign in from this header (MCP authorization spec).
        if req.uri().path() == "/mcp" && d.0 == StatusCode::UNAUTHORIZED {
            return (d.0, [(header::WWW_AUTHENTICATE, oauth::challenge_header(&h, &headers))], Json(json!({"error": d.1}))).into_response();
        }
        return (d.0, Json(json!({"error": d.1}))).into_response();
    }
    // A page on another site must never act for someone through their cookie or through this PC's
    // own trust. Callers with their own token (AI apps, scripts) carry no such ambient sign-in.
    let own_token = headers.get(header::AUTHORIZATION).is_some();
    if req.method() != Method::GET && headers.contains_key(header::ORIGIN) && !oauth::same_origin(&h, &headers)
        && !(own_token && !h.auth.is_local_owner(&headers, peer)) {
        return (StatusCode::FORBIDDEN, Json(json!({"error": "cross-site request refused"}))).into_response();
    }
    next.run(req).await
}

/// Headers on every page: no framing by other sites, no content sniffing, no address leaks.
async fn hardened(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let hs = res.headers_mut();
    for (k, v) in [(header::X_FRAME_OPTIONS, "DENY"), (header::X_CONTENT_TYPE_OPTIONS, "nosniff"), (header::REFERRER_POLICY, "same-origin"),
                   (header::CONTENT_SECURITY_POLICY, CSP)] {
        if !hs.contains_key(&k) {
            hs.insert(k, v.parse().unwrap());
        }
    }
    res
}

fn wrap(r: anyhow::Result<Value>) -> Response {
    match r {
        Ok(v) => Json(v).into_response(),
        Err(e) if e.downcast_ref::<UserError>().is_some() => (StatusCode::BAD_REQUEST, Json(json!({"error": e.to_string()}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))).into_response(),
    }
}

async fn api_board(State(h): S, Extension(w): W) -> Response {
    wrap(for_caller(&w, h.board(w.account)))
}

/// Scripts and apps can't have the keys: they see that something is sealed, not rows of ciphertext.
fn for_caller(w: &auth::Who, r: anyhow::Result<Value>) -> anyhow::Result<Value> {
    r.map(|mut v| { if w.app.is_some() { lanely_protocol::seal::redact_json(&mut v); } v })
}

async fn api_pair_code(State(h): S, Extension(w): W, headers: HeaderMap) -> Response {
    let code = h.new_pair_code(w.account);
    let base = if h.cfg.hub.public_url.is_empty() {
        format!("http://{}", headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("127.0.0.1:7420"))
    } else {
        h.cfg.hub.public_url.clone()
    };
    Json(json!({"code": code, "expires_in_s": 600, "hub": base,
                "command": format!("lanely join {base} {code}")})).into_response()
}

/// The lanely program for new machines: this hub's own build, plus any `lanely-<os>-<arch>[.exe]`
/// files put in `<data_dir>/downloads` (builds for other systems).
fn downloads(h: &Hub) -> Vec<Value> {
    let own = format!("lanely-{}-{}{}", std::env::consts::OS, std::env::consts::ARCH, std::env::consts::EXE_SUFFIX);
    let mut files: Vec<(String, u64)> = std::fs::read_dir(h.cfg.hub.data_dir.join("downloads")).into_iter().flatten().flatten()
        .filter_map(|e| { let n = e.file_name().to_string_lossy().to_string(); download_name_ok(&n).then(|| (n, e.metadata().map(|m| m.len()).unwrap_or(0))) })
        .collect();
    if !files.iter().any(|(n, _)| *n == own) {
        if let Ok(m) = std::env::current_exe().and_then(std::fs::metadata) {
            files.push((own, m.len()));
        }
    }
    files.sort();
    files.into_iter().map(|(n, size)| {
        let (build, sha) = file_hash(h, &n);
        let (code, built, ver) = runner_mark(h, &n);
        let parts: Vec<&str> = n.trim_end_matches(".exe").splitn(3, '-').collect();
        let (os, arch) = (parts.get(1).copied().unwrap_or(""), parts.get(2).copied().unwrap_or(""));
        let label = match os { "windows" => "Windows", "macos" => "macOS", "linux" => "Linux", o => o };
        let chip = match arch { "x86_64" => "Intel/AMD 64-bit", "aarch64" => "ARM 64-bit", a => a };
        json!({"file": n, "os": os, "arch": arch, "target": format!("{os}-{arch}"), "label": format!("{label}, {chip}"), "size": size,
               // the build in the link: a cache in front of the hub (Cloudflare) keeps a file for hours by its URL
               "url": format!("/download/{n}?v={build}"), "build": build, "sha256": sha,
               // what a person clicks: the latest release on GitHub when the hub names one, else this hub's own file
               "get": if h.cfg.hub.releases.is_empty() { format!("/download/{n}?v={build}") }
                      else { format!("{}/releases/latest/download/{n}", h.cfg.hub.releases.trim_end_matches('/')) },
               "from_github": !h.cfg.hub.releases.is_empty(),
               "runner_code": code, "runner_built": built, "runner_version": ver})
    }).collect()
}

/// The runner version written into a download (see the runner's RUNNER_MARK): (code, built, version).
fn runner_mark(h: &Hub, name: &str) -> (String, String, String) {
    let own = format!("lanely-{}-{}{}", std::env::consts::OS, std::env::consts::ARCH, std::env::consts::EXE_SUFFIX);
    let p = h.cfg.hub.data_dir.join("downloads").join(name);
    let p = if !p.exists() && name == own { std::env::current_exe().unwrap_or(p) } else { p };
    // Read once per file, not once per request: /api/downloads is open to everyone, and reading tens of
    // megabytes each time would let a few requests a second stall the hub.
    type Seen = (u64, std::time::SystemTime, (String, String, String));
    static CACHE: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, Seen>>> = std::sync::OnceLock::new();
    let Ok(meta) = std::fs::metadata(&p) else { return Default::default() };
    let stamp = (meta.len(), meta.modified().unwrap_or(std::time::UNIX_EPOCH));
    let cache = CACHE.get_or_init(Default::default);
    if let Some((l, t, mark)) = cache.lock().unwrap().get(name) {
        if (*l, *t) == stamp {
            return mark.clone();
        }
    }
    let mark = read_runner_mark(&p);
    cache.lock().unwrap().insert(name.to_string(), (stamp.0, stamp.1, mark.clone()));
    mark
}

fn read_runner_mark(p: &std::path::Path) -> (String, String, String) {
    let Ok(bytes) = std::fs::read(p) else { return Default::default() };
    let key = b"LANELY_RUNNER_CODE=";
    let mut i = 0;
    while let Some(off) = bytes[i..].windows(key.len()).position(|w| w == key) {
        let start = i + off + key.len();
        let end = bytes[start..].iter().take(120).position(|b| *b == 0).map(|e| start + e).unwrap_or((start + 120).min(bytes.len()));
        let text = String::from_utf8_lossy(&bytes[start..end]).to_string();
        let parts: Vec<&str> = text.split(';').collect();
        let code = parts.first().copied().unwrap_or("");
        if code.len() == 8 && code.chars().all(|c| c.is_ascii_hexdigit()) {
            let get = |k: &str| parts.iter().find_map(|p| p.strip_prefix(k)).unwrap_or("").to_string();
            return (code.to_string(), get("BUILT="), get("VERSION="));
        }
        i = start;
    }
    Default::default()
}

/// A download's sha256 (and its short build id), cached by size and time.
fn file_hash(h: &Hub, name: &str) -> (String, String) {
    use sha2::Digest;
    static CACHE: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, (u64, std::time::SystemTime, String)>>> = std::sync::OnceLock::new();
    let own = format!("lanely-{}-{}{}", std::env::consts::OS, std::env::consts::ARCH, std::env::consts::EXE_SUFFIX);
    let p = h.cfg.hub.data_dir.join("downloads").join(name);
    let p = if !p.exists() && name == own { std::env::current_exe().unwrap_or(p) } else { p };
    let Ok(meta) = std::fs::metadata(&p) else { return (String::new(), String::new()) };
    let key = (meta.len(), meta.modified().unwrap_or(std::time::UNIX_EPOCH));
    let cache = CACHE.get_or_init(Default::default);
    if let Some((l, t, s)) = cache.lock().unwrap().get(name) {
        if (*l, *t) == key {
            return (s[..12].to_string(), s.clone());
        }
    }
    let Ok(bytes) = std::fs::read(&p) else { return (String::new(), String::new()) };
    let s = hex::encode(sha2::Sha256::digest(&bytes));
    cache.lock().unwrap().insert(name.to_string(), (key.0, key.1, s.clone()));
    (s[..12].to_string(), s)
}

fn download_name_ok(n: &str) -> bool {
    n.starts_with("lanely-") && n.len() < 64 && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.') && !n.contains("..")
}

async fn download(State(h): S, Path(file): Path<String>) -> Response {
    if !download_name_ok(&file) || !downloads(&h).iter().any(|d| d["file"] == file.as_str()) {
        return (StatusCode::NOT_FOUND, "no such download").into_response();
    }
    let own = format!("lanely-{}-{}{}", std::env::consts::OS, std::env::consts::ARCH, std::env::consts::EXE_SUFFIX);
    let path = h.cfg.hub.data_dir.join("downloads").join(&file);
    let path = if !path.exists() && file == own { std::env::current_exe().unwrap_or(path) } else { path };
    match tokio::fs::read(&path).await {
        Ok(bytes) => ([(header::CONTENT_TYPE, "application/octet-stream".to_string()),
                       (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{file}\"")),
                       (header::CACHE_CONTROL, "no-cache".to_string())], bytes).into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "no such download").into_response(),
    }
}

async fn setup_guide(State(h): S, headers: HeaderMap) -> Response {
    let text = include_str!("../web/setup.md").replace("{HUB}", &base_url(&h, &headers));
    ([(header::CONTENT_TYPE, "text/markdown; charset=utf-8"), (header::CACHE_CONTROL, "no-cache")], text).into_response()
}

/// Where people reach this hub: the configured public address, else what the request came in on.
fn base_url(h: &Hub, headers: &HeaderMap) -> String {
    if !h.cfg.hub.public_url.is_empty() {
        return h.cfg.hub.public_url.clone();
    }
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("127.0.0.1:7420");
    let proto = headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()).unwrap_or("http");
    format!("{proto}://{host}")
}

/// A QR code (SVG) for a link.
pub fn qr_svg(text: &str) -> String {
    use qrcode::render::svg;
    match qrcode::QrCode::new(text.as_bytes()) {
        Ok(code) => code.render::<svg::Color>().min_dimensions(220, 220).quiet_zone(true)
            .dark_color(svg::Color("#000000")).light_color(svg::Color("#ffffff")).build(),
        Err(_) => String::new(),
    }
}

/// An AI app's sign-in request, by the code its page shows: `{code}` says which app is waiting,
/// `{code, allow}` allows or denies it (the app gets this account).
async fn api_oauth_code(State(h): S, Extension(w): W, Json(b): Json<Value>) -> Response {
    let code = b["code"].as_str().unwrap_or("");
    wrap(match b["allow"].as_bool() {
        Some(allow) => oauth::pending_decide(&h, code, allow, &w),
        None => oauth::pending_find(&h, code, &w),
    })
}

/// Sign this browser out: revoke its device session and clear the (HttpOnly) cookie.
async fn api_signout(State(h): S, headers: HeaderMap) -> Response {
    if let Some(c) = auth::cookie(&headers, auth::SESSION_COOKIE) {
        let _ = h.store.with(|db| db.execute("UPDATE devices SET revoked=1 WHERE hash=?", [store::sha256_hex(&c)]));
    }
    let clear = format!("{}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0", auth::SESSION_COOKIE);
    ([(header::SET_COOKIE, clear)], Json(json!({"signedOut": true}))).into_response()
}

/// A signed-in device makes a one-time QR code for another device (2 minutes).
async fn api_device_code(State(h): S, Extension(w): W, headers: HeaderMap) -> Response {
    let code = h.new_claim_code(w.account, 120.0);
    let url = format!("{}/claim?c={code}", base_url(&h, &headers));
    Json(json!({"url": url, "svg": qr_svg(&url), "expires_in_s": 120})).into_response()
}

fn device_name(headers: &HeaderMap) -> String {
    let ua = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("");
    let os = if ua.contains("iPhone") { "iPhone" } else if ua.contains("iPad") { "iPad" } else if ua.contains("Android") { "Android" }
        else if ua.contains("Windows") { "Windows" } else if ua.contains("Mac OS") { "Mac" } else if ua.contains("Linux") { "Linux" } else { "Device" };
    let browser = if ua.contains("Edg/") { "Edge" } else if ua.contains("Firefox/") { "Firefox" } else if ua.contains("Chrome/") { "Chrome" }
        else if ua.contains("Safari/") { "Safari" } else { "" };
    if browser.is_empty() { os.to_string() } else { format!("{os}, {browser}") }
}

/// The look of the hub's own small pages (privacy, deleting an account): the home page's colours, light
/// and dark, with no script and nothing loaded from elsewhere.
const PAGE_CSS: &str = r#"
:root { --ground:#EEF0F2; --surface:#FFFFFF; --ink:#17202B; --muted:#5A6674; --line:#D5DBE1; --link:#2F6BC9; --deny:#B3261E; --deny-soft:#F8E3E1; }
@media (prefers-color-scheme: dark) { :root { --ground:#11161C; --surface:#1A2129; --ink:#E4E9EE; --muted:#96A2AF; --line:#29323C; --link:#7AA7F2; --deny:#F27C71; --deny-soft:#3A1D1B; color-scheme: dark; } }
* { box-sizing: border-box; }
body { margin:0; background:var(--ground); color:var(--ink); font:17px/1.6 "IBM Plex Sans","Segoe UI",system-ui,-apple-system,sans-serif; padding:0 16px 72px; }
a { color:var(--link); text-underline-offset:3px; }
:focus-visible { outline:2px solid var(--link); outline-offset:3px; }
.wrap { max-width:720px; margin:0 auto; }
.top { display:flex; justify-content:space-between; align-items:baseline; gap:16px; padding:22px 0; }
.top .name { font-weight:700; font-size:1.25rem; letter-spacing:-.01em; color:var(--ink); text-decoration:none; }
.top a.back { color:var(--muted); text-decoration:none; font-size:.95rem; }
.top a.back:hover { color:var(--ink); }
h1 { font-size:clamp(2rem,5vw,2.8rem); line-height:1.08; font-weight:600; letter-spacing:-.03em; margin:28px 0 14px; text-wrap:balance; }
h2 { font-size:1.3rem; line-height:1.25; font-weight:600; letter-spacing:-.015em; margin:44px 0 12px; }
p { margin:0 0 14px; max-width:64ch; }
.lead { font-size:1.15rem; color:var(--muted); }
.card { background:var(--surface); border:1px solid var(--line); border-radius:6px; }
dl.card { margin:0; }
dl.card > div { display:grid; grid-template-columns:170px 1fr; gap:4px 20px; padding:14px 18px; border-top:1px solid var(--line); }
dl.card > div:first-child { border-top:0; }
dt { font-weight:600; } dd { margin:0; color:var(--muted); }
@media (max-width:560px) { dl.card > div { grid-template-columns:1fr; } }
ul { margin:0 0 14px; padding-left:20px; max-width:64ch; } li { margin-bottom:6px; }
.danger { padding:18px; border-color:var(--deny); }
.danger p:last-child, .danger form { margin-bottom:0; }
.btn { display:inline-block; font:inherit; font-weight:600; padding:9px 16px; border-radius:4px; border:1px solid var(--line); background:var(--surface); color:var(--ink); text-decoration:none; cursor:pointer; margin:4px 8px 0 0; }
.btn.deny { background:var(--deny); border-color:var(--deny); color:#fff; }
@media (prefers-color-scheme: dark) { .btn.deny { color:#11161C; } }
.small { font-size:.92rem; color:var(--muted); }
input.code { font:inherit; font-size:1.3rem; letter-spacing:.12em; width:15ch; padding:8px 12px; border-radius:4px; border:1px solid var(--line); background:var(--surface); color:var(--ink); margin:4px 8px 0 0; }
.err { color:var(--deny); font-weight:600; }
"#;

fn site_page(h: &Hub, title: &str, body: &str) -> Html<String> {
    let name = esc_html(&h.cfg.hub.name);
    Html(format!("<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\">\
        <link rel=icon href=/favicon.ico><title>{}, {name}</title><style>{PAGE_CSS}</style>\
        <div class=wrap><div class=top><a class=name href=/>{name}</a><a class=back href=/>Back to {name}</a></div>{body}</div></html>", esc_html(title)))
}

/// What this hub keeps about people, for sign-in providers' consent screens and for the people themselves.
fn privacy(h: &Hub) -> Response {
    let named = !h.cfg.hub.operator.trim().is_empty();
    let who = if named { esc_html(&h.cfg.hub.operator) } else { "the person who set it up".to_string() };
    let body = r#"<h1>Privacy</h1>
<p class=lead>{name} is a Lanely hub run by {who}. This page says what it keeps about you, who else gets any of it, and how you delete it.</p>
<h2>What the hub keeps</h2>
<dl class=card>
<div><dt>Your account</dt><dd>Its name. If you sign in with GitHub or Google: that account's id and display name, with no email address and no access to anything else there. If you use a passkey: its public key. The private key never leaves your device.</dd></div>
<div><dt>Signed-in devices</dt><dd>A name such as "iPhone, Safari" and when each was last used. One cookie keeps a device signed in.</dd></div>
<div><dt>Your machines</dt><dd>The computers you pair: their name, system and hardware, the AI tools on them and the names of your project folders.</dd></div>
<div><dt>Your work</dt><dd>Your tasks with their progress, messages, approvals and changes, and the ideas you save.</dd></div>
<div><dt>Notifications</dt><dd>If you turn them on: your browser's push address. If you add a Discord channel or a Telegram chat: the webhook address or bot token needed to post there.</dd></div>
<div><dt>Connected AI apps</dt><dd>Which apps you allowed, and their sign-in tokens.</dd></div>
<div><dt>Two-step sign-in</dt><dd>If you turn it on: the secret your authenticator app shares with the hub, and your recovery codes in a form that can't be read back.</dd></div>
<div><dt>Waiting list</dt><dd>If every place is taken and you join the list: your email address, until you are invited or ask to be taken off.</dd></div>
</dl>
<h2>What stays on your machines</h2>
<p>Your code. The agents run on your own computers and work in your own folders. The hub gets what a task says, how it is going and the changes it made, so the board can show them.</p>
<h2>Who else gets any of it</h2>
<ul>
<li>Nothing is sold or shared, and there are no ads or trackers. Each account sees only its own data.</li>
<li>GitHub or Google learn that you signed in here, if you sign in with them.</li>
<li>Notifications go through your browser's push service, and through Discord or Telegram if you add them.</li>
<li>An AI app you connect, such as Claude or ChatGPT, can read your board and act on it until you disconnect it in Settings.</li>
<li>The home page and the board load their typeface from Google Fonts.</li>
</ul>
<h2>Delete your data</h2>
<p>In Settings on the board you can sign out devices, remove passkeys, unlink GitHub or Google, disconnect AI apps and remove machines one at a time.</p>
<p>To delete your account and everything in it (tasks, ideas, machines, sign-ins and connected apps), sign in, open <b>Settings &gt; Account</b> on the board and choose <b>Delete my account</b>. You are asked to confirm first.</p>
{contact}"#
        .replace("{name}", &esc_html(&h.cfg.hub.name)).replace("{who}", &who)
        .replace("{contact}", &if named { format!("<h2>Questions</h2><p>Ask {who}.</p>") } else { String::new() });
    site_page(h, "Privacy", &body).into_response()
}

/// Two-step sign-in, the second step: the page that asks for the code from the authenticator app.
#[derive(serde::Deserialize)]
struct CodeQ {
    t: Option<String>,
    code: Option<String>,
}

fn code_page(h: &Hub, ticket: &str, error: &str) -> Response {
    let ticket: String = ticket.chars().filter(|c| c.is_ascii_alphanumeric()).take(80).collect();
    let body = if totp::waiting(&ticket) {
        format!("<h1>Enter your code</h1><p class=lead>Two-step sign-in is on for this account. Type the six digits your authenticator app shows for {name}.</p>\
            {err}<form method=post action=/signin/code><input type=hidden name=t value=\"{ticket}\">\
            <input class=code name=code inputmode=numeric autocomplete=one-time-code autofocus required maxlength=12 aria-label=\"Code\">\
            <button class=btn>Sign in</button></form>\
            <p class=small>Lost the app? Type one of your recovery codes instead. Each works once.</p>",
            name = esc_html(&h.cfg.hub.name), err = if error.is_empty() { String::new() } else { format!("<p class=err role=alert>{}</p>", esc_html(error)) })
    } else {
        "<h1>This sign-in took too long</h1><p>Start again from the sign-in page.</p><p><a class=btn href=/signin>Sign in</a></p>".to_string()
    };
    // (the default Referrer-Policy stays: with no-referrer the browser sends "Origin: null" with the form, and the POST is refused)
    ([(header::CACHE_CONTROL, "no-store")], site_page(h, "Enter your code", &body)).into_response()
}

async fn signin_code_page(State(h): S, Query(q): Query<CodeQ>) -> Response {
    code_page(&h, q.t.as_deref().unwrap_or(""), "")
}

async fn signin_code(State(h): S, headers: HeaderMap, axum::extract::Form(q): axum::extract::Form<CodeQ>) -> Response {
    if !oauth::same_origin(&h, &headers) {
        return (StatusCode::FORBIDDEN, site_page(&h, "Enter your code", "<h1>Not from this page</h1><p><a href=/signin>Start again</a>.</p>")).into_response();
    }
    let ticket = q.t.unwrap_or_default();
    match totp::redeem(&h, &ticket, q.code.as_deref().unwrap_or("")) {
        Ok(session) => (StatusCode::SEE_OTHER, [(header::SET_COOKIE, session_cookie(&h, &headers, &session)), (header::LOCATION, "/".to_string())]).into_response(),
        Err(e) => code_page(&h, &ticket, &e.to_string()),
    }
}

/// Two-step sign-in in Settings: set it up, confirm it with a first code, turn it off. For a person on
/// the board only (see `app_may`).
async fn api_totp(State(h): S, Extension(w): W, Path(action): Path<String>, Json(b): Json<Value>) -> Response {
    let code = b["code"].as_str().unwrap_or("");
    wrap(match action.as_str() {
        "setup" => totp::setup(&h, w.account),
        "confirm" => totp::confirm(&h, w.account, code),
        "off" => totp::disable(&h, w.account, code),
        _ => Err(UserError(format!("unknown action {action}")).into()),
    })
}

/// The waiting list of a hub whose places are taken: anyone may leave an email address.
async fn api_waitlist(State(h): S, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Json(b): Json<Value>) -> Response {
    wrap(waitlist::join(&h, b["email"].as_str().unwrap_or(""), &client_ip(&h, &headers, peer)))
}

/// A person signed in with a browser (never a script or an AI app), or the page that says why not.
async fn account_owner(h: &Hub, headers: &HeaderMap, peer: SocketAddr) -> Result<auth::Who, Response> {
    let no_store = |status: StatusCode, page: Html<String>| (status, [(header::CACHE_CONTROL, "no-store")], page).into_response();
    match h.auth.check(&h.store, headers, peer).await {
        Ok(w) if w.app.is_some() => Err(no_store(StatusCode::FORBIDDEN, site_page(h, "Delete my account",
            "<h1>Delete my account</h1><p>Only a person signed in on the board can do this, not a script or an app.</p>"))),
        Ok(w) if w.account == hub::OWNER => Err(no_store(StatusCode::BAD_REQUEST, site_page(h, "Delete my account",
            "<h1>This account can't be deleted</h1><p>You are signed in as the hub's own account, the one that runs this hub. \
             To remove everything, remove the hub's data folder or database.</p><p><a href=/privacy>Back to Privacy</a></p>"))),
        Ok(w) => Ok(w),
        Err(_) => Err(no_store(StatusCode::UNAUTHORIZED, site_page(h, "Delete my account",
            "<h1>Sign in first</h1><p>To delete your account, this browser must be signed in to it.</p>\
             <p><a class=btn href=/signin>Sign in</a></p><p class=small>Then open this page again.</p>"))),
    }
}

/// "Are you sure?": what will be removed, with Yes and Cancel.
async fn account_delete_page(State(h): S, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    let w = match account_owner(&h, &headers, peer).await { Ok(w) => w, Err(r) => return r };
    let n = |sql: &str| h.store.with(|db| db.query_row(sql, [w.account], |r| r.get::<_, i64>(0))).unwrap_or(0);
    let (tasks, thoughts, machines) = (n("SELECT COUNT(*) FROM tasks WHERE account_id=?"), n("SELECT COUNT(*) FROM thoughts WHERE account_id=?"),
                                       n("SELECT COUNT(*) FROM machines WHERE account_id=?"));
    let apps = oauth::connected_apps(&h, w.account).ok().and_then(|v| v.as_array().map(|a| a.len())).unwrap_or(0);
    let some = |n: i64, what: &str| match n { 0 => format!("your {what}s (none yet)"), 1 => format!("your 1 {what}"), n => format!("your {n} {what}s") };
    let body = format!("<h1>Delete your account?</h1>\
        <p class=lead>You are signed in as <b>{acct}</b>. This can't be undone.</p>\
        <div class=\"card danger\"><p>This removes from {name}:</p><ul>\
        <li>{tasks} with their history, and {thoughts}</li>\
        <li>{machines}, disconnected at once</li>\
        <li>{apps}, which lose access at once</li>\
        <li>your sign-ins: devices, passkeys, linked GitHub or Google, tokens and notification addresses</li></ul>\
        <p class=small>Nothing on your own computers is touched: your code, branches and the Lanely program stay where they are.</p>\
        <form method=post action=/account/delete><button class=\"btn deny\">Yes, delete my account</button><a class=btn href=\"/#/settings/account\">Cancel</a></form></div>",
        acct = esc_html(&h.account_name(w.account)), name = esc_html(&h.cfg.hub.name),
        tasks = some(tasks, "task"), thoughts = some(thoughts, "idea"), machines = some(machines, "machine"), apps = some(apps as i64, "connected AI app"));
    ([(header::CACHE_CONTROL, "no-store")], site_page(&h, "Delete my account", &body)).into_response()
}

/// The Yes button: delete the signed-in person's account, and sign this browser out.
async fn account_delete(State(h): S, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    // only the hub's own confirm page may press this button, never a form on another site
    if !oauth::same_origin(&h, &headers) {
        return (StatusCode::FORBIDDEN, site_page(&h, "Delete my account", "<h1>Not from this page</h1><p>Open <a href=/privacy>Privacy</a> and start again.</p>")).into_response();
    }
    let w = match account_owner(&h, &headers, peer).await { Ok(w) => w, Err(r) => return r };
    if let Err(e) = h.delete_account(w.account) {
        return (StatusCode::INTERNAL_SERVER_ERROR, site_page(&h, "Delete my account",
            &format!("<h1>Nothing was deleted</h1><p>Something went wrong: {}</p><p><a href=/account/delete>Try again</a></p>", esc_html(&e.to_string())))).into_response();
    }
    let clear = format!("{}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0", auth::SESSION_COOKIE);
    ([(header::SET_COOKIE, clear), (header::CACHE_CONTROL, "no-store".to_string())], site_page(&h, "Account deleted",
        "<h1>Your account is deleted</h1><p>Your tasks, ideas, machines, sign-ins and connected apps are gone from this hub, and this browser is signed out.</p>\
         <p class=small>The Lanely program on your computers no longer has a hub to talk to. You can remove it, or pair it with a new account.</p>")).into_response()
}

fn small_claim_page(title: &str, body: &str) -> String {
    format!("<!doctype html><meta name=viewport content='width=device-width,initial-scale=1'><title>Lanely</title>\
         <body style='font:16px system-ui;background:#12171E;color:#E6EBF0;display:grid;place-items:center;min-height:90vh;margin:0'>\
         <div style='max-width:420px;padding:24px'><h1 style='font-size:22px'>{}</h1><p style='color:#8B98A7'>{}</p></div>", esc_html(title), esc_html(body))
}

/// What a page from this hub may load and run: its own script file and nothing written into the page.
/// So text that ends up in a page (a task's words, an agent's output, an error) can never run as script.
const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; \
    font-src 'self' data: https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; \
    base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
/// The home page file carries a script of its own in the page.
const CSP_STATIC: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; \
    font-src 'self' data: https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

/// What a script or AI app with a token may ask for. Everything about the account itself (devices,
/// passkeys, sign-in links, pairing machines, new tokens, other apps, signing and encryption) is for a
/// person in a browser: a token must never be able to turn itself into one.
fn app_may(method: &Method, path: &str) -> bool {
    if path == "/mcp" {
        return true;
    }
    if method == Method::GET {
        return !(path.starts_with("/api/devices") || path.starts_with("/api/passkeys") || path.starts_with("/api/identities")
            || path.starts_with("/api/oauth") || path.starts_with("/api/omarchy/connections") || path.starts_with("/api/chat")
            || path.starts_with("/api/totp"));
    }
    let seg: Vec<&str> = path.trim_start_matches("/api/").split('/').collect();
    match seg.as_slice() {
        ["tasks"] | ["tasks", _, _] | ["approvals", _] | ["thoughts"] | ["deploy"] | ["prefs"] => true,
        ["lanes"] | ["lanes", _] | ["lanes", _, "delete"] | ["labels"] => true,
        ["machines", _, "defaults"] | ["machines", _, "limits"] => true,
        // a token may ask whether notifications are on, but not add a device that gets them: that would
        // outlive the token, and the owner couldn't see it
        ["push", "status"] | ["push", "key"] => true,
        _ => false,
    }
}

fn esc_html(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// Live updates for the signed-in account's board: `machine` or `task`, and a keep-alive.
async fn api_events(Extension(w): W) -> Response {
    use axum::response::sse::{Event, KeepAlive, Sse};
    let rx = hub::bus().subscribe();
    let acct = w.account;
    let stream = futures_util::stream::unfold(rx, move |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok((a, what)) if a == acct => return Some((Ok::<_, std::convert::Infallible>(Event::default().data(what)), rx)),
                Ok(_) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => return Some((Ok(Event::default().data("task")), rx)),
                Err(_) => return None,
            }
        }
    });
    let mut r = Sse::new(stream).keep_alive(KeepAlive::new().interval(std::time::Duration::from_secs(20))).into_response();
    r.headers_mut().insert("x-accel-buffering", "no".parse().unwrap());
    r.headers_mut().insert(header::CACHE_CONTROL, "no-cache, no-transform".parse().unwrap());
    r
}

/// `/`: the board for people who are signed in (and on this PC); the home page, when the hub has one,
/// for everyone else.
async fn root(State(h): S, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    if let Some(home) = &h.cfg.hub.home {
        let signed_in = h.auth.check(&h.store, &headers, peer).await.is_ok();
        if !signed_in {
            if let Ok(page) = tokio::fs::read_to_string(home).await {
                // the page's own address, for its canonical link and the picture shown when it is shared
                let page = page.replace("__LANELY_URL__", &base_url(&h, &headers));
                return ([(header::CACHE_CONTROL, "no-cache"), (header::CONTENT_SECURITY_POLICY, CSP_STATIC)], Html(page)).into_response();
            }
        }
    }
    board_page().into_response()
}

/// The board (and its sign-in screen). It is an app behind a sign-in, so search engines are told to leave it out.
fn board_page() -> impl IntoResponse {
    ([(header::CACHE_CONTROL, "no-cache"), (header::HeaderName::from_static("x-robots-tag"), "noindex")], Html(index_page()))
}

/// `/robots.txt`. A hub with a home page is a public site: its pages may be found, the board and the
/// API may not. A hub without one is somebody's own board, and nothing on it is for search engines.
async fn robots(State(h): S, headers: HeaderMap) -> impl IntoResponse {
    let text = if h.cfg.hub.home.is_some() {
        format!("User-agent: *
Allow: /
Disallow: /api/
Disallow: /mcp
Disallow: /oauth/
Disallow: /auth/
Disallow: /claim
Disallow: /board
Disallow: /download/

Sitemap: {}/sitemap.xml
", base_url(&h, &headers))
    } else {
        "User-agent: *
Disallow: /
".to_string()
    };
    ([(header::CONTENT_TYPE, "text/plain; charset=utf-8"), (header::CACHE_CONTROL, "public, max-age=3600")], text)
}

/// `/sitemap.xml`: the public pages of a hub that has a home page.
async fn sitemap(State(h): S, headers: HeaderMap) -> Response {
    if h.cfg.hub.home.is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let b = base_url(&h, &headers);
    let urls: String = ["/", "/privacy"].iter().map(|p| format!("<url><loc>{b}{p}</loc></url>")).collect();
    ([(header::CONTENT_TYPE, "application/xml; charset=utf-8"), (header::CACHE_CONTROL, "public, max-age=3600")],
     format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">{urls}</urlset>
")).into_response()
}

/// A picture or video for the home page, from the `media` folder next to the home page file. Only plain
/// file names of a few kinds, so nothing else on the disk can be asked for. Answers `Range` requests,
/// which phones need before they will play a video.
async fn home_media(State(h): S, Path(file): Path<String>, headers: HeaderMap) -> Response {
    let kind = match file.rsplit_once('.').map(|(_, e)| e) {
        Some("mp4") => "video/mp4",
        Some("webm") => "video/webm",
        Some("jpg") => "image/jpeg",
        Some("png") => "image/png",
        Some("webp") => "image/webp",
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    let plain = !file.starts_with('.') && file.len() <= 80 && file.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
    let Some(dir) = h.cfg.hub.home.as_ref().and_then(|p| p.parent()).filter(|_| plain) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(bytes) = tokio::fs::read(dir.join("media").join(&file)).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let common = [(header::CONTENT_TYPE, kind), (header::CACHE_CONTROL, "public, max-age=3600"), (header::ACCEPT_RANGES, "bytes")];
    let range = headers.get(header::RANGE).and_then(|v| v.to_str().ok()).and_then(|v| byte_range(v, bytes.len()));
    match range {
        Some((from, to)) => {
            let span = format!("bytes {from}-{to}/{}", bytes.len());
            (StatusCode::PARTIAL_CONTENT, common, [(header::CONTENT_RANGE, span)], bytes[from..=to].to_vec()).into_response()
        }
        None => (common, bytes).into_response(),
    }
}

/// `bytes=from-to`, `bytes=from-` or `bytes=-last` as the first and last byte to send, when it fits the file.
fn byte_range(v: &str, len: usize) -> Option<(usize, usize)> {
    let (a, b) = v.strip_prefix("bytes=")?.split_once('-')?;
    if len == 0 || b.contains(',') {
        return None;
    }
    let (from, to) = if a.is_empty() {
        (len.saturating_sub(b.parse::<usize>().ok()?), len - 1)
    } else {
        (a.parse().ok()?, if b.is_empty() { len - 1 } else { b.parse::<usize>().ok()?.min(len - 1) })
    };
    (from <= to && from < len).then_some((from, to))
}

#[derive(serde::Deserialize)]
struct SocialQ {
    link: Option<String>,
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

fn small_page(title: &str, body: &str) -> Html<String> {
    // what is shown here can come from the address someone was sent (an error text, a provider name): text only
    let (title, body) = (esc_html(title), esc_html(body));
    Html(format!(
        "<!doctype html><meta name=viewport content='width=device-width,initial-scale=1'><title>Lanely</title>\
         <body style='font:16px system-ui;background:#12171E;color:#E6EBF0;display:grid;place-items:center;min-height:90vh;margin:0'>\
         <div style='max-width:440px;padding:24px'><h1 style='font-size:22px'>{title}</h1><p style='color:#8B98A7'>{body}</p>\
         <p><a style='color:#7AA7F2' href='/signin'>Back to sign-in</a></p></div>"))
}

/// Off to GitHub or Google. `?link=1` (signed in) links that account instead of signing in.
async fn social_start(State(h): S, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap,
                      Path(provider): Path<String>, Query(q): Query<SocialQ>) -> Response {
    let link = if q.link.is_some() {
        match h.auth.check(&h.store, &headers, peer).await {
            Ok(w) if w.app.is_none() => Some(w.account),
            Ok(_) => return (StatusCode::FORBIDDEN, small_page("Not for apps", "Linking an account is done by a person in a signed-in browser.")).into_response(),
            Err(_) => return (StatusCode::UNAUTHORIZED, small_page("Sign in first", "Linking an account needs a signed-in browser.")).into_response(),
        }
    } else { None };
    let base = base_url(&h, &headers);
    match social::start(&h, &provider, &base, link) {
        Ok((url, state)) => {
            let secure = if base.starts_with("https://") { "; Secure" } else { "" };
            let c = format!("{}={state}; Path=/auth; HttpOnly; SameSite=Lax; Max-Age=600{secure}", social::STATE_COOKIE);
            (StatusCode::SEE_OTHER, [(header::SET_COOKIE, c), (header::LOCATION, url)]).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, small_page("Can't sign in that way", &e.to_string())).into_response(),
    }
}

async fn social_callback(State(h): S, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap,
                         Path(provider): Path<String>, Query(q): Query<SocialQ>) -> Response {
    let clear = format!("{}=; Path=/auth; HttpOnly; SameSite=Lax; Max-Age=0", social::STATE_COOKIE);
    if let Some(e) = q.error {
        let msg = if e == "access_denied" { "You cancelled the sign-in.".to_string() } else { format!("{} said: {e}", social::label(&provider)) };
        return ([(header::SET_COOKIE, clear)], small_page("Not signed in", &msg)).into_response();
    }
    let base = base_url(&h, &headers);
    let cookie_state = auth::cookie(&headers, social::STATE_COOKIE);
    let r = social::callback(&h, &provider, &base, q.code.as_deref().unwrap_or(""), q.state.as_deref().unwrap_or(""),
                             cookie_state.as_deref(), &device_name(&headers), &client_ip(&h, &headers, peer)).await;
    match r {
        Ok(d) => {
            let to = match &d.code {
                Some(t) => format!("/signin/code?t={t}"),
                None => if d.session.is_some() { "/" } else { "/#/machines" }.to_string(),
            };
            let mut res = (StatusCode::SEE_OTHER, [(header::LOCATION, to)]).into_response();
            res.headers_mut().append(header::SET_COOKIE, clear.parse().unwrap());
            if let Some(s) = d.session {
                res.headers_mut().append(header::SET_COOKIE, session_cookie(&h, &headers, &s).parse().unwrap());
            }
            res
        }
        Err(e) => ([(header::SET_COOKIE, clear)], small_page("Not signed in", &e.to_string())).into_response(),
    }
}

/// The long-lived, HttpOnly cookie that keeps a browser signed in.
fn session_cookie(h: &Hub, headers: &HeaderMap, secret: &str) -> String {
    let https = base_url(h, headers).starts_with("https://");
    format!("{}={secret}; Path=/; HttpOnly; SameSite=Lax; Max-Age=31536000{}", auth::SESSION_COOKIE, if https { "; Secure" } else { "" })
}

/// The caller's address (behind Cloudflare, the visitor's), for rate limits.
pub(crate) fn client_ip(h: &Hub, headers: &HeaderMap, peer: SocketAddr) -> String {
    // Only a proxy the hub knows (`[auth] trusted_proxies`, by default this machine itself: cloudflared, a
    // reverse proxy next to the hub) is believed about who the visitor is, and then its own entry: the last
    // one in X-Forwarded-For, or Cloudflare's header. Anyone else could write these headers.
    let ip = peer.ip().to_canonical().to_string();
    if !h.cfg.auth.trusted_proxies.iter().any(|p| p == &ip) {
        return ip;
    }
    // X-Forwarded-For comes first: a proxy writes (or adds to) it itself. Cloudflare's header is only
    // believed when there is no X-Forwarded-For at all, because a proxy such as Caddy passes a
    // CF-Connecting-IP that the visitor wrote straight through.
    let cf = headers.get("cf-connecting-ip").and_then(|v| v.to_str().ok()).map(|s| s.trim().to_string());
    let xff = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()).and_then(|s| s.rsplit(',').next().map(|x| x.trim().to_string()));
    return xff.or(cf).filter(|s| s.parse::<std::net::IpAddr>().is_ok()).unwrap_or(ip);
}

#[allow(dead_code)]
fn client_ip_old(headers: &HeaderMap, peer: SocketAddr) -> String {
    // Only a proxy next to the hub (this machine or its private network: cloudflared, a container
    // platform's router) is believed about who the visitor is. Anyone else could write the header.
    let near = match peer.ip().to_canonical() {
        std::net::IpAddr::V4(v) => v.is_loopback() || v.is_private() || v.is_link_local() || (v.octets()[0] == 100 && (64..128).contains(&v.octets()[1])),
        std::net::IpAddr::V6(v) => v.is_loopback() || (v.segments()[0] & 0xfe00) == 0xfc00 || (v.segments()[0] & 0xffc0) == 0xfe80,
    };
    let fwd = if near { headers.get("cf-connecting-ip").or(headers.get("x-forwarded-for")).and_then(|v| v.to_str().ok()) } else { None };
    fwd.map(|s| s.split(',').next().unwrap_or("").trim().to_string()).filter(|s| !s.is_empty()).unwrap_or_else(|| peer.ip().to_string())
}

/// Start a passkey: `{"name": ...}` makes a new account (open sign-up), `{"attach": true}` adds one
/// to the signed-in account.
async fn pk_register_start(State(h): S, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Json(b): Json<Value>) -> Response {
    let site = passkey::Site::from_base(&base_url(&h, &headers));
    let attach = if b["attach"] == true {
        match h.auth.check(&h.store, &headers, peer).await {
            Ok(w) if w.app.is_none() => Some(w.account),
            Ok(_) => return (StatusCode::FORBIDDEN, Json(json!({"error": "A passkey is added by a person in a signed-in browser."}))).into_response(),
            Err(d) => return (d.0, Json(json!({"error": d.1}))).into_response(),
        }
    } else {
        None
    };
    wrap(passkey::register_start(&h, site, attach, b["name"].as_str().unwrap_or(""), &client_ip(&h, &headers, peer)))
}

fn signed_in(h: &Hub, headers: &HeaderMap, r: anyhow::Result<passkey::Done>) -> Response {
    match r {
        Ok(passkey::Done { code: Some(t), .. }) => Json(json!({"ok": true, "twofactor": format!("/signin/code?t={t}")})).into_response(),
        Ok(d) => {
            let body = Json(json!({"ok": true, "account": d.account, "accountName": h.account_name(d.account)}));
            match d.session {
                Some(s) => ([(header::SET_COOKIE, session_cookie(h, headers, &s))], body).into_response(),
                None => body.into_response(),
            }
        }
        Err(e) => wrap(Err(e)),
    }
}

async fn pk_register_finish(State(h): S, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Json(b): Json<Value>) -> Response {
    let r = passkey::register_finish(&h, b["id"].as_str().unwrap_or(""), &b["credential"], &device_name(&headers), &client_ip(&h, &headers, peer));
    signed_in(&h, &headers, r)
}

async fn pk_login_finish(State(h): S, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Json(b): Json<Value>) -> Response {
    let r = passkey::login_finish(&h, b["id"].as_str().unwrap_or(""), &b["credential"], &device_name(&headers), &client_ip(&h, &headers, peer));
    signed_in(&h, &headers, r)
}

#[derive(serde::Deserialize)]
struct ClaimQ {
    c: Option<String>,
}

/// The QR code's link. A valid one-time code signs this browser in (a long-lived, HttpOnly cookie).
/// The QR code's link opens this: one button. A page elsewhere can't press it for the person, so nobody is
/// signed in to someone else's account by a link or an image they didn't mean to open.
async fn claim_page(Query(q): Query<ClaimQ>) -> Response {
    let code: String = q.c.unwrap_or_default().chars().filter(|c| c.is_ascii_alphanumeric()).take(80).collect();
    Html(format!(
        "<!doctype html><meta name=viewport content='width=device-width,initial-scale=1'><title>Lanely</title>\
         <body style='font:16px system-ui;background:#12171E;color:#E6EBF0;display:grid;place-items:center;min-height:90vh;margin:0'>\
         <div style='max-width:420px;padding:24px'><h1 style='font-size:22px'>Sign this device in to Lanely?</h1>\
         <p style='color:#8B98A7'>Only go on if you made this sign-in code yourself, on your own board or with <code>lanely up</code>.</p>\
         <form method=post action=/claim><input type=hidden name=c value='{code}'>\
         <button style='font:inherit;padding:10px 18px;border-radius:3px;border:0;background:#2F6BC9;color:#fff;cursor:pointer'>Sign in</button></form></div>")).into_response()
}

async fn claim(State(h): S, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, axum::extract::Form(q): axum::extract::Form<ClaimQ>) -> Response {
    if !oauth::same_origin(&h, &headers) {
        return (StatusCode::FORBIDDEN, Html(small_claim_page("Not from this page", "Open the sign-in link again."))).into_response();
    }
    let who = client_ip(&h, &headers, peer);
    let page = |title: &str, body: &str| Html(small_claim_page(title, body));
    if h.claim_locked(&who) {
        return (StatusCode::TOO_MANY_REQUESTS, page("Too many tries", "Wait ten minutes, then scan a new code.")).into_response();
    }
    match h.claim(q.c.as_deref().unwrap_or(""), &device_name(&headers), &who) {
        Ok(secret) => {
            let cookie = session_cookie(&h, &headers, &secret);
            (StatusCode::SEE_OTHER, [(header::SET_COOKIE, cookie), (header::LOCATION, "/".to_string())]).into_response()
        }
        Err(e) => (StatusCode::FORBIDDEN, page("This code doesn't work", &e.to_string())).into_response(),
    }
}

async fn api_pair(State(h): S, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Json(b): Json<Value>) -> Response {
    // Pairing codes are short enough to type, so wrong ones are counted: 10 from one address locks it
    // out for 10 minutes, and 200 on the whole hub pauses pairing (someone is guessing from many addresses).
    let who = format!("pair:{}", client_ip(&h, &headers, peer));
    if h.locked(&who, 10) || h.locked("pair:everyone", 200) {
        return (StatusCode::TOO_MANY_REQUESTS, Json(json!({"error": "Too many wrong pairing codes. Wait ten minutes, then make a new code under Machines."}))).into_response();
    }
    let r = h.pair(b["code"].as_str().unwrap_or(""), b["name"].as_str().unwrap_or(""));
    if matches!(&r, Err(e) if e.to_string().starts_with("pairing code is wrong")) {
        h.note_failure(&who);
        h.note_failure("pair:everyone");
    }
    wrap(r)
}

async fn api_start(State(h): S, Extension(w): W, Json(a): Json<Value>) -> Response {
    wrap(mcp::call(&h, w.account, &By::from(&w, &a), "start_task", &a))
}

/// Device keys for signed requests (Settings > Signing): add this browser's key, approve another
/// device's, remove one, let an AI app work unsigned, or turn signing off.
async fn api_signing(State(h): S, Extension(w): W, Path(action): Path<String>, Json(b): Json<Value>) -> Response {
    let (a, by) = (w.account, By::from(&w, &b));
    let s = |k: &str| b[k].as_str().unwrap_or("");
    wrap(match action.as_str() {
        "enroll" => h.signer_enroll(a, &by, s("public"), s("name"), s("box"), s("box_sig")),
        "encrypt" => h.encryption_on(a, &by, s("public"), s("secret"), &b["wraps"]),
        "share" => h.share_key(a, &by, s("to"), s("wrap")),
        "approve" => h.signer_approve(a, &by, s("id")),
        "remove" => h.signer_remove(a, &by, s("id")),
        "grant" => h.signer_grant(a, &by, s("app"), b["allow"].as_bool().unwrap_or(false)),
        "off" => h.signing_off(a, &by),
        _ => Err(UserError(format!("unknown action {action}")).into()),
    })
}

#[derive(serde::Deserialize)]
struct EventsQ {
    events: Option<i64>,
}

async fn api_task(State(h): S, Extension(w): W, Path(id): Path<i64>, Query(q): Query<EventsQ>) -> Response {
    wrap(for_caller(&w, h.task_detail(w.account, id, q.events.unwrap_or(60))))
}

async fn api_task_action(State(h): S, Extension(w): W, Path((id, action)): Path<(i64, String)>, body: Option<Json<Value>>) -> Response {
    let a = w.account;
    let b = body.map(|Json(v)| v).unwrap_or(json!({}));
    let by = By::from(&w, &b);
    let note = b["note"].as_str().unwrap_or("");
    wrap(match action.as_str() {
        "accept" => match DeployChoice::parse(b["deploy"].as_str().unwrap_or("auto")) {
            Some(d) => h.accept_task(a, &by, id, d, note),
            None => Err(UserError("deploy must be auto, skip or force".into()).into()),
        },
        "reject" => h.reject_task(a, &by, id, note),
        "confirm" => h.confirm_task(a, &by, id),
        "message" => h.message_task(a, &by, id, b["text"].as_str().unwrap_or("")),
        "stop" => h.stop_task(a, id),
        "move" => h.move_task(a, id, b["to"].as_str().or(b["stage"].as_str()).unwrap_or("")),
        "tags" => h.set_task_tags(a, id, &b["tags"].as_array().map(|v| v.iter().filter_map(|x| x.as_str().map(String::from)).collect::<Vec<_>>()).unwrap_or_default()),
        "machine" => h.change_machine(a, &by, id, b["machine"].as_str().unwrap_or(""), b["instruction"].as_str().unwrap_or("")),
        _ => Err(UserError(format!("unknown action {action}")).into()),
    })
}

async fn api_approval(State(h): S, Extension(w): W, Path(id): Path<String>, Json(b): Json<Value>) -> Response {
    wrap(h.answer_approval(w.account, &By::from(&w, &b), &id, b["allow"].as_bool().unwrap_or(false), b["note"].as_str().unwrap_or("")))
}

async fn api_thoughts(State(h): S, Extension(w): W, Json(b): Json<Value>) -> Response {
    wrap(h.add_thoughts(w.account, b["thoughts"].as_array().map(|v| v.as_slice()).unwrap_or(&[])))
}

async fn api_deploy(State(h): S, Extension(w): W, Json(b): Json<Value>) -> Response {
    wrap(h.deploy_now(w.account, &By::from(&w, &b), b["project"].as_str().unwrap_or(""), b["machine"].as_str().unwrap_or(""), b["task_id"].as_i64()))
}

/// Chat notifications (Settings > Notifications): add a Discord webhook or a Telegram bot, link the bot to
/// a chat, choose what it gets, test it, remove it. For a person on the board only (see `app_may`).
async fn api_chat(State(h): S, Extension(w): W, Path(action): Path<String>, Json(b): Json<Value>) -> Response {
    let (a, id) = (w.account, b["id"].as_i64().unwrap_or(0));
    let s = |k: &str| b[k].as_str().unwrap_or("");
    wrap(match action.as_str() {
        "discord" => chat::add_discord(&h, a, s("url"), s("label"), b.get("kinds")).await,
        "telegram" => chat::add_telegram(&h, a, s("token"), b.get("kinds")).await,
        "link" => chat::link_telegram(&h, a, id).await,
        "kinds" => chat::set_kinds(&h, a, id, b.get("kinds")),
        "remove" => chat::remove(&h, a, id),
        "test" => chat::test(&h, a, id).await,
        _ => Err(UserError(format!("unknown action {action}")).into()),
    })
}

/// Phone notifications: subscribe / unsubscribe / status / test (per device, by push endpoint).
async fn api_push(State(h): S, Extension(w): W, Path(action): Path<String>, Json(b): Json<Value>) -> Response {
    let endpoint = b["endpoint"].as_str().or(b["subscription"]["endpoint"].as_str()).unwrap_or("").to_string();
    let a = w.account;
    wrap(match action.as_str() {
        "subscribe" => h.notifier.subscribe(&h.store, a, &b["subscription"], b.get("kinds"), b["label"].as_str().unwrap_or("")),
        "unsubscribe" => h.notifier.unsubscribe(&h.store, a, &endpoint),
        "status" => h.notifier.status(&h.store, a, &endpoint),
        "test" => match h.notifier.status(&h.store, a, &endpoint) {
            Ok(s) if s["subscribed"] == true => {
                h.notifier.send(&h.store, a, "test", "Notifications work",
                                "You'll get a ping here when a task is ready for review or goes live.", "/", "test", Some(&endpoint));
                Ok(json!({"ok": true}))
            }
            Ok(_) => Err(UserError("This device isn't subscribed".into()).into()),
            Err(e) => Err(e),
        },
        _ => Err(UserError(format!("unknown push action {action}")).into()),
    })
}

async fn api_mcp(State(h): S, Extension(w): W, Json(payload): Json<Value>) -> Response {
    match mcp::handle_payload(&h, w.account, &By::from(&w, &json!({})), &payload) {
        Some(v) => Json(v).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

// ====================================================================== runner gateway

async fn runner_ws(State(h): S, ws: WebSocketUpgrade) -> Response {
    // a machine's frame is a few kilobytes; a diff for review is the big one
    ws.max_message_size(8 << 20).max_frame_size(8 << 20).on_upgrade(move |sock| runner_session(h, sock))
}

async fn runner_session(h: Arc<Hub>, sock: WebSocket) {
    let (mut sink, mut stream) = sock.split();
    // The first frame must be hello with a valid runner token.
    let first = match tokio::time::timeout(std::time::Duration::from_secs(15), stream.next()).await {
        Ok(Some(Ok(Message::Text(t)))) => serde_json::from_str::<Envelope>(t.as_str()).ok(),
        _ => None,
    };
    let Some(Envelope { msg: Msg::Hello { token, facts, protocol, machine: claimed }, .. }) = first else {
        let _ = sink.send(text(&Msg::Rejected { reason: "expected hello".into() }, 0)).await;
        return;
    };
    if protocol != PROTOCOL_VERSION {
        let _ = sink.send(text(&Msg::Rejected { reason: format!("hub speaks protocol {PROTOCOL_VERSION}, runner {protocol}: update one of them") }, 0)).await;
        return;
    }
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Msg>();
    let token_hash = store::sha256_hex(&token);
    let (acct, first_name, conn_id, machine_id) = match h.connect(&token, facts, tx) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!("runner '{claimed}' refused: {e}");
            let _ = sink.send(text(&Msg::Rejected { reason: e.to_string() }, 0)).await;
            return;
        }
    };
    let writer = tokio::spawn(async move {
        let mut seq = 1u64;
        while let Some(m) = rx.recv().await {
            if sink.send(text(&m, seq)).await.is_err() {
                break;
            }
            seq += 1;
        }
    });
    while let Some(Ok(frame)) = stream.next().await {
        match frame {
            Message::Text(t) => match serde_json::from_str::<Envelope>(t.as_str()) {
                Ok(env) => {
                    // the machine may have been renamed while connected, or removed
                    let Some(name) = h.machine_name(acct, machine_id, &token_hash) else { break };
                    if let Err(e) = h.on_runner_msg(acct, &name, env.msg) {
                        tracing::error!("frame from {name}: {e}");
                    }
                }
                Err(e) => tracing::warn!("bad frame from {first_name}: {e}"),
            },
            Message::Close(_) => break,
            _ => {}
        }
    }
    let name = h.machine_name(acct, machine_id, &token_hash).unwrap_or(first_name);
    h.disconnect(acct, &name, conn_id);
    writer.abort();
}

fn text(m: &Msg, seq: u64) -> Message {
    Message::Text(serde_json::to_string(&Envelope::new(seq, m.clone())).unwrap().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_visitor_cant_choose_their_own_address() {
        let dir = std::env::temp_dir().join(format!("lanely-ip-{}", rand::random::<u32>()));
        let mut cfg = config::HubConfig::default();
        cfg.auth.trusted_proxies = vec!["172.30.74.2".into()];
        let h = Hub::new(cfg, store::Store::open_file(&dir.join("t.db")).unwrap()).unwrap();
        let proxy: SocketAddr = "172.30.74.2:5555".parse().unwrap();
        let stranger: SocketAddr = "203.0.113.9:5555".parse().unwrap();
        let mut hd = HeaderMap::new();
        // the proxy wrote X-Forwarded-For; the visitor added a Cloudflare header of their own
        hd.insert("x-forwarded-for", "198.51.100.7".parse().unwrap());
        hd.insert("cf-connecting-ip", "1.2.3.4".parse().unwrap());
        assert_eq!(client_ip(&h, &hd, proxy), "198.51.100.7");
        // a visitor's own X-Forwarded-For entry comes before the proxy's, and the proxy's is the one used
        hd.insert("x-forwarded-for", "1.2.3.4, 198.51.100.7".parse().unwrap());
        assert_eq!(client_ip(&h, &hd, proxy), "198.51.100.7");
        // someone who isn't the proxy is never believed
        assert_eq!(client_ip(&h, &hd, stranger), "203.0.113.9");
        // behind cloudflared alone (no X-Forwarded-For), Cloudflare's header still names the visitor
        let mut cf = HeaderMap::new();
        cf.insert("cf-connecting-ip", "198.51.100.8".parse().unwrap());
        assert_eq!(client_ip(&h, &cf, proxy), "198.51.100.8");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
