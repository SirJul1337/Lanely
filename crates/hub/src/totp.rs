//! Two-step sign-in: a six-digit code from an authenticator app (TOTP, RFC 6238) on top of a
//! passkey, GitHub or Google sign-in. Turned on per account under Settings > Account.
//!
//! When it is on, a sign-in that checked out doesn't get a session yet: it gets a short-lived ticket,
//! and the session is made when the code (or a one-time recovery code) is right. A sign-in code made
//! on a signed-in device, or by the hub's owner with `lanely hub account signin`, doesn't ask: that
//! is how a device is added by someone already inside, and the way back in when the app is lost.
use crate::hub::{user_err, Acct, Hub};
use crate::store::{now, sha256_hex};
use crate::db::{params, OptionalExtension};
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS totp(account_id INTEGER PRIMARY KEY, secret TEXT NOT NULL, confirmed INTEGER NOT NULL DEFAULT 0,
  last_step INTEGER NOT NULL DEFAULT 0, created REAL);
CREATE TABLE IF NOT EXISTS totp_codes(account_id INTEGER NOT NULL, hash TEXT NOT NULL, PRIMARY KEY(account_id, hash));";

const STEP: u64 = 30;
const TICKET_TTL: f64 = 300.0;

// ---------------------------------------------------------------------- the codes themselves

const B32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn base32(bytes: &[u8]) -> String {
    let (mut out, mut buf, mut bits) = (String::new(), 0u32, 0u32);
    for b in bytes {
        buf = (buf << 8) | *b as u32;
        bits += 8;
        while bits >= 5 {
            out.push(B32[((buf >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(B32[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn unbase32(s: &str) -> Option<Vec<u8>> {
    let (mut out, mut buf, mut bits) = (Vec::new(), 0u32, 0u32);
    for c in s.bytes() {
        let v = B32.iter().position(|x| *x == c.to_ascii_uppercase())? as u32;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            out.push((buf >> (bits - 8)) as u8);
            bits -= 8;
        }
    }
    Some(out)
}

/// The six digits for one 30-second step.
fn code_at(secret: &[u8], step: u64) -> String {
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(secret).expect("any key length");
    mac.update(&step.to_be_bytes());
    let d = mac.finalize().into_bytes();
    let o = (d[19] & 15) as usize;
    let n = ((d[o] as u32 & 0x7f) << 24) | ((d[o + 1] as u32) << 16) | ((d[o + 2] as u32) << 8) | d[o + 3] as u32;
    format!("{:06}", n % 1_000_000)
}

/// The step a code is right for, looking one step back and ahead (clocks differ a little).
fn matching_step(secret: &[u8], code: &str, at: f64) -> Option<u64> {
    let t = (at as u64) / STEP;
    [t, t.saturating_sub(1), t + 1].into_iter().find(|s| code_at(secret, *s) == code)
}

// ---------------------------------------------------------------------- per account

/// Whether this account asks for a code at sign-in.
pub fn enabled(h: &Hub, acct: Acct) -> bool {
    h.store.with(|db| db.query_row("SELECT 1 FROM totp WHERE account_id=? AND confirmed=1", [acct], |_| Ok(())).optional())
        .ok().flatten().is_some()
}

pub fn status(h: &Hub, acct: Acct) -> anyhow::Result<Value> {
    let left: i64 = h.store.with(|db| db.query_row("SELECT COUNT(*) FROM totp_codes WHERE account_id=?", [acct], |r| r.get(0)))?;
    Ok(json!({"enabled": enabled(h, acct), "recovery_left": left}))
}

/// Start turning it on: a new secret, as text and as a QR code for the authenticator app. Nothing
/// changes at sign-in until `confirm` gets a right code.
pub fn setup(h: &Hub, acct: Acct) -> anyhow::Result<Value> {
    if enabled(h, acct) {
        return user_err("Two-step sign-in is already on. Turn it off first to set it up again.");
    }
    use rand::RngCore;
    let mut raw = [0u8; 20];
    rand::thread_rng().fill_bytes(&mut raw);
    let secret = base32(&raw);
    h.store.with(|db| {
        db.execute("DELETE FROM totp WHERE account_id=?", [acct])?;
        db.execute("INSERT INTO totp(account_id, secret, confirmed, created) VALUES(?,?,0,?)", params![acct, secret, now()])
    })?;
    let enc = |s: &str| s.bytes().map(|b| if b.is_ascii_alphanumeric() { (b as char).to_string() } else { format!("%{b:02X}") }).collect::<String>();
    let (issuer, who) = (enc(&h.cfg.hub.name), enc(&h.account_name(acct)));
    let uri = format!("otpauth://totp/{issuer}:{who}?secret={secret}&issuer={issuer}&digits=6&period=30");
    Ok(json!({"secret": secret, "svg": crate::qr_svg(&uri)}))
}

/// Finish turning it on with a code from the app. Returns the recovery codes, shown once.
pub fn confirm(h: &Hub, acct: Acct, code: &str) -> anyhow::Result<Value> {
    if enabled(h, acct) {
        return user_err("Two-step sign-in is already on.");
    }
    if !check(h, acct, code, false)? {
        return user_err("That code isn't right. Check the app shows this hub, and that the device's clock is right.");
    }
    use rand::Rng;
    const A: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut r = rand::thread_rng();
    let codes: Vec<String> = (0..8).map(|_| (0..10).map(|i| {
        let c = A[r.gen_range(0..A.len())] as char;
        if i == 5 { format!("-{c}") } else { c.to_string() }
    }).collect()).collect();
    h.store.with(|db| {
        db.execute("UPDATE totp SET confirmed=1 WHERE account_id=?", [acct])?;
        db.execute("DELETE FROM totp_codes WHERE account_id=?", [acct])?;
        for c in &codes {
            db.execute("INSERT INTO totp_codes(account_id, hash) VALUES(?,?)", params![acct, sha256_hex(&tidy(c))])?;
        }
        Ok(())
    })?;
    h.notify(acct, "access", "Two-step sign-in is on", "Signing in now also asks for a code from your authenticator app.", "/#/settings/account", "totp");
    Ok(json!({"enabled": true, "recovery": codes}))
}

/// Turn it off: needs a code from the app or a recovery code.
pub fn disable(h: &Hub, acct: Acct, code: &str) -> anyhow::Result<Value> {
    if !enabled(h, acct) {
        return user_err("Two-step sign-in isn't on.");
    }
    if !check(h, acct, code, true)? {
        return user_err("That code isn't right.");
    }
    h.store.with(|db| {
        db.execute("DELETE FROM totp WHERE account_id=?", [acct])?;
        db.execute("DELETE FROM totp_codes WHERE account_id=?", [acct])
    })?;
    h.notify(acct, "access", "Two-step sign-in is off", "Not you? Turn it on again in Settings and check your signed-in devices.", "/#/settings/account", "totp");
    Ok(json!({"enabled": false}))
}

/// Letters and digits only, lower case: how a typed code is compared.
fn tidy(code: &str) -> String {
    code.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_lowercase()).collect()
}

/// Is this code right for the account? A code from the app works once (the same one can't be used
/// twice); with `recovery`, a recovery code works too and is used up. Eight wrong tries lock the
/// account's codes for ten minutes.
fn check(h: &Hub, acct: Acct, code: &str, recovery: bool) -> anyhow::Result<bool> {
    let key = format!("totp:{acct}");
    if h.locked(&key, 8) {
        return user_err("Too many wrong codes. Wait ten minutes.");
    }
    let code = tidy(code);
    let row: Option<(String, i64)> = h.store.with(|db| db.query_row("SELECT secret, last_step FROM totp WHERE account_id=?", [acct],
        |r| Ok((r.get(0)?, r.get(1)?))).optional())?;
    let Some((secret, last)) = row else { return Ok(false) };
    if code.len() == 6 && code.chars().all(|c| c.is_ascii_digit()) {
        let secret = unbase32(&secret).unwrap_or_default();
        if let Some(step) = matching_step(&secret, &code, now()).filter(|s| (*s as i64) > last) {
            h.store.with(|db| db.execute("UPDATE totp SET last_step=? WHERE account_id=?", params![step as i64, acct]))?;
            return Ok(true);
        }
    } else if recovery && code.len() == 10 {
        if h.store.with(|db| db.execute("DELETE FROM totp_codes WHERE account_id=? AND hash=?", params![acct, sha256_hex(&code)]))? > 0 {
            return Ok(true);
        }
    }
    h.note_failure(&key);
    Ok(false)
}

// ---------------------------------------------------------------------- at sign-in

/// A sign-in that checked out and waits for its code.
struct Ticket {
    acct: Acct,
    device: String,
    expires: f64,
    tries: u32,
}

fn tickets() -> &'static Mutex<HashMap<String, Ticket>> {
    static T: OnceLock<Mutex<HashMap<String, Ticket>>> = OnceLock::new();
    T.get_or_init(|| Mutex::new(HashMap::new()))
}

/// What a sign-in that checked out gets: a session at once, or a ticket to trade for one with a code.
pub enum Entry {
    Session(String),
    Code(String),
}

pub fn enter(h: &Hub, acct: Acct, device: &str) -> anyhow::Result<Entry> {
    if !enabled(h, acct) {
        return Ok(Entry::Session(h.new_session(acct, device)?));
    }
    let id = crate::store::random_token(24);
    let mut all = tickets().lock().unwrap();
    all.retain(|_, t| t.expires > now());
    all.insert(sha256_hex(&id), Ticket { acct, device: device.to_string(), expires: now() + TICKET_TTL, tries: 0 });
    Ok(Entry::Code(id))
}

/// Is this ticket still waiting for its code?
pub fn waiting(ticket: &str) -> bool {
    matches!(tickets().lock().unwrap().get(&sha256_hex(ticket)), Some(t) if t.expires > now())
}

/// Trade a ticket and a right code for a session. Five wrong codes end the ticket.
pub fn redeem(h: &Hub, ticket: &str, code: &str) -> anyhow::Result<String> {
    let key = sha256_hex(ticket);
    let (acct, device) = {
        let mut all = tickets().lock().unwrap();
        match all.get_mut(&key) {
            Some(t) if t.expires > now() && t.tries < 5 => { t.tries += 1; (t.acct, t.device.clone()) }
            _ => { all.remove(&key); return user_err("This sign-in took too long. Start again from the sign-in page."); }
        }
    };
    if !check(h, acct, code, true)? {
        return user_err("That code isn't right. Try the next one the app shows.");
    }
    tickets().lock().unwrap().remove(&key);
    h.new_session(acct, &device)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::HubConfig;
    use crate::store::Store;

    #[test]
    fn rfc_6238_codes() {
        // the RFC's SHA-1 test secret; its 8-digit values end in these six
        let s = b"12345678901234567890";
        assert_eq!(code_at(s, 59 / 30), "287082");
        assert_eq!(code_at(s, 1111111109 / 30), "081804");
        assert_eq!(code_at(s, 1234567890 / 30), "005924");
        assert_eq!(code_at(s, 20000000000 / 30), "353130");
    }

    #[test]
    fn base32_round_trip() {
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
        assert_eq!(unbase32("mzxw6ytboi").unwrap(), b"foobar");
        let raw: Vec<u8> = (0..20).collect();
        assert_eq!(unbase32(&base32(&raw)).unwrap(), raw);
    }

    #[test]
    fn a_sign_in_waits_for_its_code() {
        let dir = std::env::temp_dir().join(format!("lanely-totp-{}", rand::random::<u32>()));
        let h = Hub::new(HubConfig::default(), Store::open_file(&dir.join("t.db")).unwrap()).unwrap();
        let a = h.create_account("ann").unwrap();
        assert!(matches!(enter(&h, a, "Phone").unwrap(), Entry::Session(_)), "off: straight in");

        let secret = setup(&h, a).unwrap()["secret"].as_str().unwrap().to_string();
        let raw = unbase32(&secret).unwrap();
        let code = |back: u64| code_at(&raw, (now() as u64) / STEP - back);
        assert!(confirm(&h, a, "000000").is_err() || code(0) == "000000");
        assert!(!enabled(&h, a), "a wrong code turns nothing on");
        let recovery: Vec<String> = confirm(&h, a, &code(1)).unwrap()["recovery"].as_array().unwrap()
            .iter().map(|c| c.as_str().unwrap().to_string()).collect();
        assert_eq!(recovery.len(), 8);
        assert!(enabled(&h, a));

        let Entry::Code(ticket) = enter(&h, a, "Phone").unwrap() else { panic!("on: a ticket, not a session") };
        assert!(waiting(&ticket));
        assert!(redeem(&h, &ticket, &code(1)).is_err(), "a code that was used doesn't work twice");
        assert!(redeem(&h, &ticket, &code(0)).is_ok());
        assert!(!waiting(&ticket), "a ticket works once");

        // a recovery code works once, at sign-in and to turn it off
        let Entry::Code(t2) = enter(&h, a, "Laptop").unwrap() else { panic!() };
        assert!(redeem(&h, &t2, &recovery[0].to_uppercase()).is_ok());
        let Entry::Code(t3) = enter(&h, a, "Laptop").unwrap() else { panic!() };
        assert!(redeem(&h, &t3, &recovery[0]).is_err());
        assert!(disable(&h, a, &recovery[1]).is_ok());
        assert!(!enabled(&h, a));
        assert_eq!(status(&h, a).unwrap()["recovery_left"], 0);
        let _ = std::fs::remove_dir_all(dir);
    }
}
