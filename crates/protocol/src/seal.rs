//! Sealed content: task text, replies, what the agent says and does, approvals and diffs, readable
//! only with keys that the owner's devices and machines hold. The hub stores and passes on sealed
//! text without being able to read it.
//!
//! A sealed piece of text is a token, `enc1:<base64url>` or `enc2:<base64url>`, that can stand
//! anywhere a string can, also inside a longer text the hub put together ("Wants to run: enc1:...").
//! - `enc1`: AES-256-GCM with the account's content key (nonce, then ciphertext). Made by devices and
//!   machines, which have that key.
//! - `enc2`: for when the writer doesn't have the content key (the hub sealing something an AI app
//!   sent, or a device handing the content key to another one): an ephemeral P-256 key, ECDH with the
//!   reader's public key, HKDF-SHA256, then AES-256-GCM (ephemeral public key, nonce, ciphertext).
use crate::{AgentEvent, Msg};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use hkdf::Hkdf;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey, SecretKey};
use rand::RngCore;
use serde_json::Value;
use sha2::Sha256;

pub const P1: &str = "enc1:";
pub const P2: &str = "enc2:";
const INFO: &[u8] = b"lanely-enc2";
/// What a reader without the key sees in place of sealed text.
pub const LOCKED: &str = "[encrypted: only your own devices can read this]";

fn aes(key: &[u8]) -> Option<Aes256Gcm> {
    Aes256Gcm::new_from_slice(key).ok()
}

pub fn seal1(key: &[u8; 32], plain: &[u8]) -> String {
    let mut nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let ct = aes(key).unwrap().encrypt(Nonce::from_slice(&nonce), plain).expect("aes-gcm");
    format!("{P1}{}", B64.encode([&nonce[..], &ct].concat()))
}

pub fn open1(key: &[u8; 32], token: &str) -> Option<Vec<u8>> {
    let raw = B64.decode(token.strip_prefix(P1)?).ok()?;
    if raw.len() < 12 + 16 { return None; }
    aes(key)?.decrypt(Nonce::from_slice(&raw[..12]), &raw[12..]).ok()
}

fn shared_key(secret: &SecretKey, public: &PublicKey) -> [u8; 32] {
    let dh = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), public.as_affine());
    let mut out = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&[]), dh.raw_secret_bytes()).expand(INFO, &mut out).expect("hkdf");
    out
}

pub fn public_of(secret: &SecretKey) -> String {
    B64.encode(secret.public_key().to_encoded_point(false).as_bytes())
}

pub fn parse_public(b64: &str) -> Option<PublicKey> {
    PublicKey::from_sec1_bytes(&B64.decode(b64.trim()).ok()?).ok()
}

pub fn new_secret() -> SecretKey {
    SecretKey::random(&mut rand::rngs::OsRng)
}

/// Seal for whoever holds the private half of `public` (raw P-256 point, base64url).
pub fn seal2(public: &str, plain: &[u8]) -> Option<String> {
    let to = parse_public(public)?;
    let eph = new_secret();
    let key = shared_key(&eph, &to);
    let mut nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let ct = aes(&key)?.encrypt(Nonce::from_slice(&nonce), plain).ok()?;
    let eph_pub = eph.public_key().to_encoded_point(false);
    Some(format!("{P2}{}", B64.encode([eph_pub.as_bytes(), &nonce[..], &ct].concat())))
}

pub fn open2(secret: &SecretKey, token: &str) -> Option<Vec<u8>> {
    let raw = B64.decode(token.strip_prefix(P2)?).ok()?;
    if raw.len() < 65 + 12 + 16 { return None; }
    let eph = PublicKey::from_sec1_bytes(&raw[..65]).ok()?;
    let key = shared_key(secret, &eph);
    aes(&key)?.decrypt(Nonce::from_slice(&raw[65..77]), &raw[77..]).ok()
}

fn token_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'-' || c == b'_'
}

/// The whole string is exactly one token.
pub fn is_token(s: &str) -> bool {
    let rest = s.strip_prefix(P1).or_else(|| s.strip_prefix(P2));
    matches!(rest, Some(r) if r.len() >= 38 && r.bytes().all(token_char))
}

pub fn has_token(s: &str) -> bool {
    s.contains(P1) || s.contains(P2)
}

/// Replace every token in a text with what `f` makes of it.
pub fn map_tokens(text: &str, mut f: impl FnMut(&str) -> String) -> String {
    if !has_token(text) {
        return text.to_string();
    }
    let (b, mut out, mut i) = (text.as_bytes(), String::with_capacity(text.len()), 0);
    while i < b.len() {
        let rest = &text[i..];
        if rest.starts_with(P1) || rest.starts_with(P2) {
            let end = i + P1.len() + b[i + P1.len()..].iter().take_while(|c| token_char(**c)).count();
            out.push_str(&f(&text[i..end]));
            i = end;
        } else {
            let ch = rest.chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// A text with its sealed parts replaced by a note, for readers that can't have the key (AI apps,
/// phone notifications).
pub fn redact(text: &str) -> String {
    map_tokens(text, |_| LOCKED.to_string())
}

/// The same for a whole JSON answer.
pub fn redact_json(v: &mut Value) {
    match v {
        Value::String(s) if has_token(s) => *s = redact(s),
        Value::Array(a) => a.iter_mut().for_each(redact_json),
        Value::Object(o) => o.values_mut().for_each(redact_json),
        _ => {}
    }
}

/// What a device or machine holds: the account's content key, and the private key that opens what the
/// hub sealed for the account.
#[derive(Clone, Default)]
pub struct Keys {
    pub content: Option<[u8; 32]>,
    pub account: Option<SecretKey>,
}

impl Keys {
    pub fn ready(&self) -> bool {
        self.content.is_some()
    }

    /// Seal a text with the content key (empty stays empty). Also text that looks sealed already: an
    /// agent could otherwise write something token-shaped to get it past this unsealed.
    pub fn seal(&self, s: &str) -> String {
        match &self.content {
            Some(k) if !s.is_empty() => seal1(k, s.as_bytes()),
            _ => s.to_string(),
        }
    }

    fn open_token(&self, token: &str) -> Option<String> {
        let plain = if token.starts_with(P1) { open1(self.content.as_ref()?, token)? } else { open2(self.account.as_ref()?, token)? };
        String::from_utf8(plain).ok()
    }

    /// Open every sealed part of a text. None if any part can't be opened.
    pub fn open(&self, text: &str) -> Option<String> {
        let mut ok = true;
        let out = map_tokens(text, |t| self.open_token(t).unwrap_or_else(|| { ok = false; String::new() }));
        ok.then_some(out)
    }
}

/// Seal for the account, by someone without the content key (the hub): unless it's already sealed.
pub fn seal_for(public: &str, s: &str) -> String {
    if s.is_empty() || is_token(s) { return s.to_string(); }
    seal2(public, s.as_bytes()).unwrap_or_else(|| s.to_string())
}

fn each_string(v: &mut Value, f: &mut dyn FnMut(&mut String)) {
    match v {
        Value::String(s) => f(s),
        Value::Array(a) => a.iter_mut().for_each(|x| each_string(x, f)),
        Value::Object(o) => o.values_mut().for_each(|x| each_string(x, f)),
        _ => {}
    }
}

/// Every piece of content in a frame: what people and agents wrote, the commands and file names, the
/// logs. Not the labels (titles, project and machine names, tool names, statuses), which the hub needs.
pub fn content(msg: &mut Msg, f: &mut dyn FnMut(&mut String)) {
    match msg {
        Msg::Authorized { msg, .. } => content(msg, f),
        Msg::TaskAssign { task } => f(&mut task.prompt),
        Msg::TaskMessage { text, .. } => f(text),
        Msg::ApprovalResolve { note, .. } => f(note),
        Msg::TaskEvent { event, .. } => match event {
            AgentEvent::Message { text } | AgentEvent::Status { text } => f(text),
            AgentEvent::ToolCall { summary, .. } | AgentEvent::ToolResult { summary, .. } | AgentEvent::ApprovalRequested { summary, .. } => f(summary),
            AgentEvent::PlanUpdated { steps } => steps.iter_mut().for_each(|s| f(&mut s.step)),
            AgentEvent::ApprovalResolved { note, .. } => f(note),
            AgentEvent::Blocked { summary, reason } => { f(summary); f(reason) }
            AgentEvent::DeployDecision { decision } => { f(&mut decision.reason); decision.changed_files.iter_mut().for_each(|x| f(x)) }
            AgentEvent::Error { message } => f(message),
            AgentEvent::SessionStarted { .. } | AgentEvent::Usage { .. } | AgentEvent::SessionEnded { .. } => {}
        },
        Msg::TaskStatus { needs, last_message, changes, .. } => {
            if let Some(n) = needs { f(n) }
            if let Some(m) = last_message { f(m) }
            if let Some(c) = changes { each_string(c, f) }
        }
        Msg::ApprovalRequest { summary, input, .. } => {
            f(summary);
            // the whole input (a command, a file and its new text) as one sealed piece
            let mut text = match &*input { Value::String(s) => s.clone(), other => other.to_string() };
            f(&mut text);
            *input = Value::String(text);
        }
        Msg::AcceptResult { decision, log, push_error, .. } => {
            f(&mut decision.reason);
            decision.changed_files.iter_mut().for_each(|x| f(x));
            f(log);
            if let Some(e) = push_error { f(e) }
        }
        Msg::DeployResult { output, .. } => f(output),
        Msg::HandoffResult { message, .. } => f(message),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PlanStep, TaskSpec, Mode};

    fn keys() -> Keys {
        Keys { content: Some([7u8; 32]), account: Some(new_secret()) }
    }

    #[test]
    fn round_trips() {
        let k = keys();
        let t = k.seal("Fix the footer. Ærø øl.");
        assert!(is_token(&t) && t.starts_with(P1));
        assert_eq!(k.open(&t).as_deref(), Some("Fix the footer. Ærø øl."));
        assert_ne!(k.seal(&t), t, "text that looks sealed is sealed like any other");
        assert_eq!(k.seal(""), "");
        let other = Keys { content: Some([8u8; 32]), account: None };
        assert_eq!(other.open(&t), None, "another account's key");
        let mut bad = t.clone(); bad.pop(); bad.push(if t.ends_with('A') { 'B' } else { 'A' });
        assert_eq!(k.open(&bad), None, "changed in storage");
    }

    #[test]
    fn sealed_for_the_account_by_someone_without_the_key() {
        let k = keys();
        let public = public_of(k.account.as_ref().unwrap());
        let t = seal_for(&public, "started by an app");
        assert!(t.starts_with(P2) && is_token(&t));
        assert_eq!(k.open(&t).as_deref(), Some("started by an app"));
        assert_eq!(keys().open(&t), None);
        assert_eq!(seal_for(&public, &t), t);
    }

    #[test]
    fn tokens_inside_a_longer_text() {
        let k = keys();
        let cmd = k.seal("git merge main");
        let text = format!("Wants to run: {cmd}. Then: {}!", k.seal("deploy"));
        assert_eq!(k.open(&text).as_deref(), Some("Wants to run: git merge main. Then: deploy!"));
        assert_eq!(redact(&text), format!("Wants to run: {LOCKED}. Then: {LOCKED}!"));
        assert!(!is_token(&text) && has_token(&text));
        // cut short by the hub: can't be opened, and says so instead of showing rubbish
        assert_eq!(k.open(&text[..40]), None);
        assert_eq!(redact("nothing sealed here"), "nothing sealed here");
        assert!(!is_token("enc1:short"));
    }

    #[test]
    fn every_content_field_is_covered() {
        let k = keys();
        let mut seal = |s: &mut String| *s = k.seal(s);
        let spec = TaskSpec { id: 1, title: "Fix it".into(), project: "shop".into(), prompt: "secret text".into(), mode: Mode::Develop,
                              agent: "claude".into(), model: None, session_id: None, create_project: false, handoff_branch: None };
        let mut m = Msg::TaskAssign { task: spec };
        content(&mut m, &mut seal);
        let Msg::TaskAssign { task } = &m else { unreachable!() };
        assert!(is_token(&task.prompt));
        assert_eq!((task.title.as_str(), task.project.as_str()), ("Fix it", "shop"), "labels stay readable");

        let mut m = Msg::ApprovalRequest { approval_id: "1-ab".into(), task_id: 1, tool: "Bash".into(), summary: "rm -rf build".into(),
                                           input: serde_json::json!({"command": "rm -rf build"}) };
        content(&mut m, &mut seal);
        let text = serde_json::to_string(&m).unwrap();
        assert!(!text.contains("rm -rf") && text.contains("\"tool\":\"Bash\""), "{text}");

        let mut m = Msg::TaskEvent { task_id: 1, event: AgentEvent::PlanUpdated { steps: vec![PlanStep { step: "Read the code".into(), status: "pending".into() }] } };
        content(&mut m, &mut seal);
        let text = serde_json::to_string(&m).unwrap();
        assert!(!text.contains("Read the code") && text.contains("pending"));

        let mut m = Msg::TaskStatus { task_id: 1, status: "idle".into(), stage: "review".into(), needs: Some("Which colour?".into()),
            last_message: Some("Done".into()), session_id: Some("s1".into()), branch: Some("task/1".into()),
            changes: Some(serde_json::json!({"files": ["src/secret.rs"], "commits": 2})) };
        content(&mut m, &mut seal);
        let text = serde_json::to_string(&m).unwrap();
        assert!(!text.contains("colour") && !text.contains("secret.rs") && text.contains("\"commits\":2") && text.contains("review"), "{text}");
    }
}
