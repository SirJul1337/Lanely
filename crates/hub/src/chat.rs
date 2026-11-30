//! Notifications to a chat: a Discord channel (through a webhook the owner makes there) or a Telegram
//! chat (through a bot the owner makes with BotFather). The same news as phone notifications, with
//! the same kinds to choose from; one way only, nothing is read back from the chat.
//!
//! The webhook address and the bot token are the keys to post in that chat, and the hub needs them
//! readable to send. They are never given back to a browser or an app once saved, and only a person
//! signed in on the board can add, change or remove a destination.
use crate::hub::{user_err, Acct, Hub, UserError};
use crate::notify::KINDS;
use crate::store::{now, Store};
use crate::db::{params, OptionalExtension};
use serde_json::{json, Value};
use std::sync::Arc;

pub const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS chat_dests(
  id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL, kind TEXT NOT NULL, label TEXT NOT NULL DEFAULT '', secret TEXT NOT NULL,
  chat TEXT NOT NULL DEFAULT '', link_code TEXT NOT NULL DEFAULT '', kinds TEXT NOT NULL, created REAL, last_ok REAL,
  failures INTEGER NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT '');";

const MAX_PER_ACCOUNT: i64 = 10;
/// After this many failures in a row a destination is left alone until the owner tests it again.
const GIVE_UP: i64 = 20;

fn http() -> &'static reqwest::Client {
    static C: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    // no redirects: the hub only ever talks to the address it checked
    C.get_or_init(|| reqwest::Client::builder().timeout(std::time::Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none()).build().expect("http client"))
}

/// Telegram's API. (LANELY_TEST_TELEGRAM_API points the tests at a stand-in.)
fn telegram_api() -> String {
    std::env::var("LANELY_TEST_TELEGRAM_API").ok().filter(|v| !v.is_empty()).unwrap_or_else(|| "https://api.telegram.org".into())
}

/// A Discord webhook address, and nothing else: https, Discord's own host, the webhook path.
pub fn discord_ok(url: &str) -> bool {
    if let Ok(test) = std::env::var("LANELY_TEST_DISCORD_HOOK") {
        if !test.is_empty() && url.starts_with(&test) {
            return true;
        }
    }
    let Ok(u) = reqwest::Url::parse(url) else { return false };
    let host = u.host_str().unwrap_or("").to_lowercase();
    u.scheme() == "https" && u.username().is_empty() && u.password().is_none() && u.port().is_none()
        && matches!(host.as_str(), "discord.com" | "discordapp.com" | "ptb.discord.com" | "canary.discord.com")
        && u.path().starts_with("/api/webhooks/") && u.path().len() > 30 && u.query().is_none() && u.fragment().is_none()
}

/// A bot token as BotFather gives it: digits, a colon, a long key.
pub fn telegram_token_ok(t: &str) -> bool {
    match t.split_once(':') {
        Some((id, key)) => !id.is_empty() && id.len() <= 12 && id.bytes().all(|b| b.is_ascii_digit())
            && (30..=60).contains(&key.len()) && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
        None => false,
    }
}

fn kinds_from(v: Option<&Value>) -> Vec<String> {
    match v.and_then(|k| k.as_array()) {
        Some(a) => a.iter().filter_map(|x| x.as_str()).filter(|k| KINDS.contains(k)).map(String::from).collect(),
        None => crate::notify::DEFAULT_KINDS.iter().map(|s| s.to_string()).collect(),
    }
}

async fn send_discord(url: &str, text: &str) -> Result<(), String> {
    if !discord_ok(url) {
        return Err("not a Discord webhook address".into());
    }
    let text: String = text.chars().take(1900).collect();
    // allowed_mentions: a task title can't ping @everyone
    let r = http().post(url).json(&json!({"content": text, "allowed_mentions": {"parse": []}})).send().await.map_err(|e| e.without_url().to_string())?;
    match r.status().as_u16() {
        200..=299 => Ok(()),
        401 | 403 | 404 => Err("Discord says this webhook no longer exists".into()),
        c => Err(format!("Discord answered {c}")),
    }
}

async fn telegram(token: &str, method: &str, body: Value) -> Result<Value, String> {
    if !telegram_token_ok(token) {
        return Err("that isn't a bot token".into());
    }
    let r = http().post(format!("{}/bot{token}/{method}", telegram_api())).json(&body).send().await
        // the address has the token in it: never repeat the driver's own error text
        .map_err(|e| if e.is_timeout() { "Telegram didn't answer in time".to_string() } else { "couldn't reach Telegram".to_string() })?;
    let status = r.status().as_u16();
    let v: Value = r.json().await.unwrap_or(json!({}));
    if v["ok"] == true {
        return Ok(v["result"].clone());
    }
    Err(match status {
        401 | 404 => "Telegram doesn't know this bot token".to_string(),
        403 => "the bot can't write to that chat (it was blocked or removed)".to_string(),
        _ => format!("Telegram said: {}", v["description"].as_str().unwrap_or("no").chars().take(120).collect::<String>()),
    })
}

async fn send_telegram(token: &str, chat: &str, text: &str) -> Result<(), String> {
    let text: String = text.chars().take(3900).collect();
    // plain text: nothing in a title is read as formatting or a command
    telegram(token, "sendMessage", json!({"chat_id": chat, "text": text, "disable_web_page_preview": true})).await.map(|_| ())
}

fn record(store: &Store, id: i64, res: &Result<(), String>) {
    let _ = store.with(|db| match res {
        Ok(()) => db.execute("UPDATE chat_dests SET last_ok=?, failures=0, last_error='' WHERE id=?", params![now(), id]),
        Err(e) => db.execute("UPDATE chat_dests SET failures=failures+1, last_error=? WHERE id=?", params![e, id]),
    });
}

/// Send one piece of news to every chat of the account that wants this kind. In the background.
pub fn deliver(store: &Arc<Store>, site: &str, acct: Acct, kind: &str, title: &str, body: &str, url: &str) {
    let rows: Vec<(i64, String, String, String, String)> = store.with(|db| {
        let mut st = db.prepare("SELECT id, kind, secret, chat, kinds FROM chat_dests WHERE account_id=? AND failures<?")?;
        let rows = st.query_map(params![acct, GIVE_UP], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?;
        rows.collect::<Result<Vec<_>, _>>()
    }).unwrap_or_default();
    let rows: Vec<_> = rows.into_iter().filter(|(_, k, _, chat, kinds)| (k != "telegram" || !chat.is_empty())
        && serde_json::from_str::<Vec<String>>(kinds).unwrap_or_default().iter().any(|x| x == kind)).collect();
    if rows.is_empty() {
        return;
    }
    let link = if site.starts_with("http") { format!("\n{site}{url}") } else { String::new() };
    let text = format!("{title}\n{}{link}", body.chars().take(400).collect::<String>());
    let store = store.clone();
    let Ok(rt) = tokio::runtime::Handle::try_current() else { return };
    rt.spawn(async move {
        for (id, kind, secret, chat, _) in rows {
            let res = if kind == "discord" { send_discord(&secret, &text).await } else { send_telegram(&secret, &chat, &text).await };
            if let Err(e) = &res {
                tracing::warn!("chat notification {id} ({kind}) failed: {e}");
            }
            record(&store, id, &res);
        }
    });
}

/// The account's chat destinations, without what gives access to them.
pub fn list(h: &Hub, acct: Acct) -> anyhow::Result<Value> {
    Ok(json!(h.store.with(|db| {
        let mut st = db.prepare("SELECT id, kind, label, chat, link_code, kinds, last_ok, failures, last_error FROM chat_dests WHERE account_id=? ORDER BY id")?;
        let rows = st.query_map([acct], |r| {
            let (kind, chat, code): (String, String, String) = (r.get(1)?, r.get(3)?, r.get(4)?);
            let failures: i64 = r.get(7)?;
            Ok(json!({"id": r.get::<_, i64>(0)?, "kind": kind, "label": r.get::<_, String>(2)?,
                "linked": kind == "discord" || !chat.is_empty(), "code": if chat.is_empty() { code } else { String::new() },
                "kinds": serde_json::from_str::<Value>(&r.get::<_, String>(5)?).unwrap_or(json!([])),
                "last_ok": r.get::<_, Option<f64>>(6)?, "failures": failures, "stopped": failures >= GIVE_UP,
                "last_error": r.get::<_, String>(8)?}))
        })?;
        rows.collect::<Result<Vec<_>, _>>()
    })?))
}

fn room(h: &Hub, acct: Acct) -> anyhow::Result<()> {
    let n: i64 = h.store.with(|db| db.query_row("SELECT COUNT(*) FROM chat_dests WHERE account_id=?", [acct], |r| r.get(0)))?;
    if n >= MAX_PER_ACCOUNT { user_err(format!("You have {MAX_PER_ACCOUNT} chats already. Remove one first.")) } else { Ok(()) }
}

pub async fn add_discord(h: &Hub, acct: Acct, url: &str, label: &str, kinds: Option<&Value>) -> anyhow::Result<Value> {
    let url = url.trim();
    if !discord_ok(url) {
        return user_err("That isn't a Discord webhook address. In Discord: channel settings > Integrations > Webhooks > New Webhook > Copy Webhook URL.");
    }
    room(h, acct)?;
    // it has to work before it is saved
    send_discord(url, &format!("{} will post here when a task needs you or is ready.", h.cfg.hub.name)).await.map_err(UserError)?;
    let label: String = if label.trim().is_empty() { "Discord channel".to_string() } else { label.trim().chars().take(60).collect() };
    let id = h.store.with(|db| db.insert("INSERT INTO chat_dests(account_id, kind, label, secret, kinds, created, last_ok) VALUES(?,?,?,?,?,?,?)",
        params![acct, "discord", label, url, json!(kinds_from(kinds)).to_string(), now(), now()]))?;
    Ok(json!({"id": id, "kind": "discord", "linked": true}))
}

/// Save a Telegram bot. The owner then sends the bot the code, and `link` finds out which chat that was.
pub async fn add_telegram(h: &Hub, acct: Acct, token: &str, kinds: Option<&Value>) -> anyhow::Result<Value> {
    let token = token.trim();
    if !telegram_token_ok(token) {
        return user_err("That isn't a bot token. In Telegram, talk to @BotFather, send /newbot, and copy the token it gives you.");
    }
    room(h, acct)?;
    let me = telegram(token, "getMe", json!({})).await.map_err(UserError)?;
    let bot: String = me["username"].as_str().unwrap_or("").chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(40).collect();
    if bot.is_empty() {
        return user_err("Telegram didn't say which bot that is.");
    }
    let code = crate::store::random_token(4);
    let id = h.store.with(|db| db.insert("INSERT INTO chat_dests(account_id, kind, label, secret, link_code, kinds, created) VALUES(?,?,?,?,?,?,?)",
        params![acct, "telegram", format!("@{bot}"), token, code, json!(kinds_from(kinds)).to_string(), now()]))?;
    Ok(json!({"id": id, "kind": "telegram", "linked": false, "bot": bot, "code": code, "open": format!("https://t.me/{bot}?start={code}")}))
}

fn own(h: &Hub, acct: Acct, id: i64) -> anyhow::Result<(String, String, String, String)> {
    h.store.with(|db| db.query_row("SELECT kind, secret, chat, link_code FROM chat_dests WHERE id=? AND account_id=?", params![id, acct],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).optional())?.ok_or_else(|| UserError("No such chat.".into()).into())
}

/// Find the chat where the owner sent the code to the bot, and write there from now on.
pub async fn link_telegram(h: &Hub, acct: Acct, id: i64) -> anyhow::Result<Value> {
    let (kind, token, chat, code) = own(h, acct, id)?;
    if kind != "telegram" || !chat.is_empty() || code.is_empty() {
        return user_err("That chat is linked already.");
    }
    let updates = telegram(&token, "getUpdates", json!({"timeout": 0, "allowed_updates": ["message"]})).await.map_err(UserError)?;
    let found = updates.as_array().into_iter().flatten().rev().find(|u| u["message"]["text"].as_str().map(|t| t.contains(&code)).unwrap_or(false))
        .map(|u| (u["message"]["chat"]["id"].clone(), u["message"]["chat"]["title"].as_str().or(u["message"]["chat"]["first_name"].as_str()).unwrap_or("").to_string()));
    let Some((chat_id, name)) = found else {
        return user_err(format!("The bot hasn't received the code yet. Send it /start {code} in the chat you want, then press Link again."));
    };
    let chat_id = match &chat_id { Value::Number(n) => n.to_string(), v => v.as_str().unwrap_or("").to_string() };
    if chat_id.is_empty() {
        return user_err("Telegram didn't say which chat that was.");
    }
    send_telegram(&token, &chat_id, &format!("{} will post here when a task needs you or is ready.", h.cfg.hub.name)).await.map_err(UserError)?;
    let name: String = name.chars().filter(|c| !c.is_control()).take(40).collect();
    h.store.with(|db| db.execute("UPDATE chat_dests SET chat=?, link_code='', last_ok=?, label=label || ? WHERE id=? AND account_id=?",
        params![chat_id, now(), if name.is_empty() { String::new() } else { format!(" in {name}") }, id, acct]))?;
    Ok(json!({"id": id, "linked": true}))
}

pub fn set_kinds(h: &Hub, acct: Acct, id: i64, kinds: Option<&Value>) -> anyhow::Result<Value> {
    own(h, acct, id)?;
    let kinds = kinds_from(kinds);
    h.store.with(|db| db.execute("UPDATE chat_dests SET kinds=? WHERE id=? AND account_id=?", params![json!(kinds).to_string(), id, acct]))?;
    Ok(json!({"id": id, "kinds": kinds}))
}

pub fn remove(h: &Hub, acct: Acct, id: i64) -> anyhow::Result<Value> {
    own(h, acct, id)?;
    h.store.with(|db| db.execute("DELETE FROM chat_dests WHERE id=? AND account_id=?", params![id, acct]))?;
    Ok(json!({"id": id, "removed": true}))
}

/// Send a test now (also starts a destination again that was left alone after failing).
pub async fn test(h: &Hub, acct: Acct, id: i64) -> anyhow::Result<Value> {
    let (kind, secret, chat, _) = own(h, acct, id)?;
    let text = format!("Notifications work\n{} will post here when a task needs you or is ready.", h.cfg.hub.name);
    let res = if kind == "discord" { send_discord(&secret, &text).await }
        else if chat.is_empty() { Err("this bot isn't linked to a chat yet".to_string()) }
        else { send_telegram(&secret, &chat, &text).await };
    record(&h.store, id, &res);
    res.map_err(UserError)?;
    Ok(json!({"id": id, "sent": true}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_discord_webhooks() {
        assert!(discord_ok("https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz"));
        assert!(discord_ok("https://discordapp.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz"));
        for bad in ["http://discord.com/api/webhooks/123456789012345678/abcdefghijklmnop",
                    "https://discord.com.evil.example/api/webhooks/123456789012345678/abcdefghijklmnop",
                    "https://discord.com@internal/api/webhooks/123456789012345678/abcdefghijklmnop",
                    "https://discord.com:8443/api/webhooks/123456789012345678/abcdefghijklmnop",
                    "https://discord.com/api/users/@me/whatever/123456789012345678",
                    "https://127.0.0.1/api/webhooks/123456789012345678/abcdefghijklmnop",
                    "https://discord.com/api/webhooks/1/a?wait=true#x", "not an address"] {
            assert!(!discord_ok(bad), "{bad}");
        }
    }

    #[test]
    fn only_bot_tokens() {
        assert!(telegram_token_ok("123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw_"));
        for bad in ["", "123456789", "abc:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw_", "123:short", "123456789:AAHdq/../../getMe?x=AAAAAAAAAAAAAAAAAAAAAAA",
                    "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw_/sendMessage"] {
            assert!(!telegram_token_ok(bad), "{bad}");
        }
    }
}
