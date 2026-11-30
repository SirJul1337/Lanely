//! A hub that takes new accounts up to a number (`[hub] max_accounts`): when the places are taken,
//! sign-up closes, whoever runs the hub gets a mail, and people can leave their email address on a
//! waiting list.
use crate::hub::{user_err, Hub, OWNER};
use crate::store::now;
use crate::db::params;
use serde_json::{json, Value};

pub const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS waitlist(email TEXT PRIMARY KEY, created REAL);";

/// How many addresses the list holds at most (nobody can fill the disk through it).
const MAX_LIST: i64 = 10_000;

/// Accounts people made (the hub's own account isn't one of the places).
pub fn people(h: &Hub) -> i64 {
    h.store.with(|db| db.query_row("SELECT COUNT(*) FROM accounts WHERE id<>?", [OWNER], |r| r.get(0))).unwrap_or(0)
}

/// Every place is taken (never on a hub without a limit).
pub fn full(h: &Hub) -> bool {
    let max = h.cfg.hub.max_accounts as i64;
    max > 0 && people(h) >= max
}

/// Sign-up is open on this hub but the places are taken: the waiting list takes names.
pub fn taking_names(h: &Hub) -> bool {
    h.cfg.hub.accounts == "multi" && h.cfg.hub.signup == "open" && full(h)
}

/// What to tell someone who can't make an account here.
pub fn refusal(h: &Hub) -> &'static str {
    if taking_names(h) {
        "Every place on this hub is taken. Go back to the sign-in page to join the waiting list."
    } else {
        "This hub doesn't take new accounts. Ask whoever runs it to invite you."
    }
}

fn email_ok(e: &str) -> bool {
    let Some((name, host)) = e.rsplit_once('@') else { return false };
    e.len() <= 254 && !name.is_empty() && host.contains('.') && !host.starts_with('.') && !host.ends_with('.')
        && e.chars().all(|c| !c.is_whitespace() && !c.is_control() && !matches!(c, '<' | '>' | '"' | ',' | ';'))
        && e.matches('@').count() == 1
}

/// Put an email address on the waiting list. Saying it twice is fine.
pub fn join(h: &Hub, email: &str, ip: &str) -> anyhow::Result<Value> {
    if !taking_names(h) {
        return user_err("This hub has no waiting list right now.");
    }
    let email = email.trim().to_lowercase();
    if !email_ok(&email) {
        return user_err("That doesn't look like an email address.");
    }
    let key = format!("wait:{ip}");
    if crate::passkey::count(&key) >= 5 {
        return user_err("Too many addresses from here. Try again in an hour.");
    }
    crate::passkey::bump(key, 3600.0);
    let n: i64 = h.store.with(|db| db.query_row("SELECT COUNT(*) FROM waitlist", (), |r| r.get(0)))?;
    if n >= MAX_LIST {
        return user_err("The waiting list is full too. Try again later.");
    }
    h.store.with(|db| db.execute("INSERT OR IGNORE INTO waitlist(email, created) VALUES(?,?)", params![email, now()]))?;
    Ok(json!({"joined": true}))
}

/// The list, oldest first: (email, when).
pub fn list(h: &Hub) -> anyhow::Result<Vec<(String, f64)>> {
    h.store.with(|db| {
        let mut st = db.prepare("SELECT email, created FROM waitlist ORDER BY created, email")?;
        let rows = st.query_map((), |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<f64>>(1)?.unwrap_or(0.0))))?;
        rows.collect::<Result<Vec<_>, _>>()
    })
}

pub fn remove(h: &Hub, email: &str) -> anyhow::Result<bool> {
    Ok(h.store.with(|db| db.execute("DELETE FROM waitlist WHERE email=?", [email.trim().to_lowercase()]))? > 0)
}

/// Called after an account is made: the one that takes the last place sends the mail.
pub fn account_created(h: &Hub) {
    let max = h.cfg.hub.max_accounts as i64;
    if max > 0 && people(h) == max {
        tracing::warn!("all {max} places on this hub are taken: sign-up is closed, the waiting list is open");
        send_mail(&h.cfg, &format!("{}: all {max} places are taken", h.cfg.hub.name),
                  &format!("The last of the {max} places on {} was just taken.\n\n\
                            Sign-up is closed now and the sign-in page offers a waiting list instead.\n\
                            See who is waiting with:  lanely hub waitlist\n\
                            Make room by raising LANELY_MAX_ACCOUNTS (or max_accounts in lanely.toml) and restarting the hub.\n\n{}\n",
                           h.cfg.hub.name, h.cfg.hub.public_url));
    }
}

/// Send a mail to whoever runs the hub (`[mail] to`), in the background. Without `[mail]` settings it
/// only says so in the log.
pub fn send_mail(cfg: &crate::config::HubConfig, subject: &str, body: &str) {
    let m = cfg.mail.clone();
    if m.smtp_url.is_empty() || m.to.is_empty() {
        tracing::warn!("no mail sent ({subject}): set LANELY_SMTP_URL and LANELY_MAIL_TO to get these by mail");
        return;
    }
    let (subject, body) = (subject.to_string(), body.to_string());
    let job = async move {
        if let Err(e) = deliver(&m, &subject, &body).await {
            tracing::warn!("mail not sent ({subject}): {e}");
        } else {
            tracing::info!("mail sent to {}: {subject}", m.to);
        }
    };
    match tokio::runtime::Handle::try_current() {
        Ok(rt) => { rt.spawn(job); }
        Err(_) => tracing::warn!("no mail sent: not running as a hub"),
    }
}

async fn deliver(m: &crate::config::MailSection, subject: &str, body: &str) -> anyhow::Result<()> {
    use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
    let from = if m.from.is_empty() { &m.to } else { &m.from };
    let msg = Message::builder().from(from.parse()?).to(m.to.parse()?).subject(subject).body(body.to_string())?;
    let transport = AsyncSmtpTransport::<Tokio1Executor>::from_url(&m.smtp_url)?
        .timeout(Some(std::time::Duration::from_secs(20))).build();
    transport.send(msg).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::HubConfig;
    use crate::store::Store;

    #[test]
    fn email_addresses() {
        for ok in ["a@b.dk", "first.last+tag@mail.example.com"] {
            assert!(email_ok(ok), "{ok}");
        }
        for bad in ["", "a", "a@b", "@b.dk", "a b@c.dk", "a@b.dk,c@d.dk", "a@@b.dk", "a@.dk", "<a@b.dk>"] {
            assert!(!email_ok(bad), "{bad}");
        }
    }

    #[test]
    fn a_deleted_accounts_number_is_never_given_to_someone_else() {
        let dir = std::env::temp_dir().join(format!("lanely-ids-{}", rand::random::<u32>()));
        let mut cfg = HubConfig::default();
        cfg.hub.accounts = "multi".into();
        let h = Hub::new(cfg, Store::open_file(&dir.join("t.db")).unwrap()).unwrap();
        let ann = h.create_account("ann").unwrap();
        let bo = h.create_account("bo").unwrap();
        // the newest account goes: without care, SQLite hands its number to the next person
        h.delete_account(bo).unwrap();
        let cy = h.create_account("cy").unwrap();
        assert!(cy > bo && bo > ann, "ann {ann}, bo {bo}, cy {cy}");
        h.delete_account(cy).unwrap();
        h.delete_account(ann).unwrap();
        assert!(h.create_account("di").unwrap() > cy);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sign_up_checks_for_a_free_place_as_it_makes_the_account() {
        let dir = std::env::temp_dir().join(format!("lanely-cap2-{}", rand::random::<u32>()));
        let mut cfg = HubConfig::default();
        cfg.hub.accounts = "multi".into();
        cfg.hub.signup = "open".into();
        cfg.hub.max_accounts = 1;
        let h = Hub::new(cfg, Store::open_file(&dir.join("t.db")).unwrap()).unwrap();
        assert!(h.signup_account("ann").is_ok());
        assert!(h.signup_account("bo").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_last_place_closes_sign_up_and_opens_the_list() {
        let dir = std::env::temp_dir().join(format!("lanely-cap-{}", rand::random::<u32>()));
        let mut cfg = HubConfig::default();
        cfg.hub.accounts = "multi".into();
        cfg.hub.max_accounts = 2;
        let h = Hub::new(cfg, Store::open_file(&dir.join("t.db")).unwrap()).unwrap();
        assert!(h.signup_open() && !taking_names(&h));
        assert!(join(&h, "early@example.com", "1.2.3.4").is_err(), "no list while there is room");
        h.create_account("ann").unwrap();
        assert!(h.signup_open());
        let bo = h.create_account("bo").unwrap();
        assert!(!h.signup_open() && taking_names(&h));
        join(&h, " Late@Example.com ", "1.2.3.4").unwrap();
        join(&h, "late@example.com", "1.2.3.4").unwrap();
        assert_eq!(list(&h).unwrap().iter().map(|(e, _)| e.as_str()).collect::<Vec<_>>(), ["late@example.com"]);
        assert!(join(&h, "not an address", "1.2.3.4").is_err());
        // a place that comes free opens sign-up again
        h.delete_account(bo).unwrap();
        assert!(h.signup_open() && !taking_names(&h));
        let _ = std::fs::remove_dir_all(dir);
    }
}
