//! The Omarchy bar widget, handed out by the hub to signed-in people.
//!
//! Settings > Omarchy makes a one-time install command: `curl -fsSL <hub>/omarchy/install?c=CODE | bash`.
//! The code (10 minutes, one use) gives a script that writes the plugin to
//! `~/.config/omarchy/plugins/ai.lanely.board/`, turns it on and points it at this hub with an API token
//! made for that computer (revocable in Settings). The plain files are also a download (.tar) for
//! installing by hand.
use crate::hub::{Acct, Hub, UserError};
use crate::store::{now, random_token, sha256_hex};
use crate::db::params;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

pub const PLUGIN_ID: &str = "ai.lanely.board";
const MANIFEST: &str = include_str!("../../../integrations/omarchy/manifest.json");
const PANEL: &str = include_str!("../../../integrations/omarchy/Panel.qml");
const README: &str = include_str!("../../../integrations/omarchy/README.md");
pub const PREVIEW: &[u8] = include_bytes!("../../../integrations/omarchy/preview.png");
/// What a token made for an Omarchy widget is called (so Settings can list them).
pub const TOKEN_PREFIX: &str = "Omarchy widget";

fn codes() -> &'static Mutex<HashMap<String, (Acct, String, f64)>> {
    static C: OnceLock<Mutex<HashMap<String, (Acct, String, f64)>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(HashMap::new()))
}

/// A one-time install command for the signed-in account. Makes the API token the widget will use.
pub fn install_code(h: &Hub, acct: Acct, base: &str, label: &str) -> anyhow::Result<Value> {
    let label: String = label.trim().chars().take(40).collect();
    let name = format!("{TOKEN_PREFIX}{}", if label.is_empty() { String::new() } else { format!(": {label}") });
    let token = crate::auth::create_token(&h.store, acct, &name)?;
    let code = random_token(12);
    let mut c = codes().lock().unwrap();
    c.retain(|_, (_, _, exp)| *exp > now());
    c.insert(sha256_hex(&code), (acct, token, now() + 600.0));
    Ok(json!({"command": format!("curl -fsSL '{base}/omarchy/install?c={code}' | bash"), "expires_in_s": 600}))
}

/// The installer for a one-time code (None if the code is wrong, used or old).
pub fn install_script(base: &str, code: &str) -> Option<String> {
    let (_, token, exp) = codes().lock().unwrap().remove(&sha256_hex(code))?;
    if exp < now() {
        return None;
    }
    let file = |name: &str, body: &str| format!("cat > \"$dir/{name}\" <<'LANELY_EOF'\n{body}\nLANELY_EOF\n");
    let q = |s: &str| s.replace('\'', "'\\''");
    Some(format!(r#"#!/usr/bin/env bash
# Lanely for Omarchy: puts your Lanely board in the Omarchy bar.
set -euo pipefail
if ! command -v omarchy >/dev/null 2>&1; then
  echo "This installs the Lanely widget for Omarchy, and the omarchy command isn't here." >&2
  exit 1
fi
dir="$HOME/.config/omarchy/plugins/{PLUGIN_ID}"
mkdir -p "$dir"
{manifest}{panel}{readme}
omarchy-shell shell rescanPlugins >/dev/null 2>&1 || true
# Omarchy needs a moment to discover a new plugin: retry until it takes.
retry() {{ for _ in $(seq 1 20); do if "$@" >/dev/null 2>&1; then return 0; fi; sleep 1; done; "$@"; }}
retry omarchy plugin enable {PLUGIN_ID}
retry omarchy bar set {PLUGIN_ID} hubUrl '{hub}'
retry omarchy bar set {PLUGIN_ID} token '{token}'
echo "Lanely is in your Omarchy bar (right side). It shows {hub}."
echo "Revoke this computer's access any time in Lanely: Settings > Omarchy."
"#, manifest = file("manifest.json", MANIFEST.trim_end()), panel = file("Panel.qml", PANEL.trim_end()),
        readme = file("README.md", README.trim_end()), hub = q(base), token = q(&token)))
}

/// The plugin as a plain .tar (folder ai.lanely.board/), for installing by hand.
pub fn plugin_tar() -> Vec<u8> {
    let files: [(&str, &[u8]); 4] = [("manifest.json", MANIFEST.as_bytes()), ("Panel.qml", PANEL.as_bytes()),
                                     ("README.md", README.as_bytes()), ("preview.png", PREVIEW)];
    let mut out = Vec::new();
    for (name, data) in files {
        let mut h = [0u8; 512];
        let path = format!("{PLUGIN_ID}/{name}");
        h[..path.len()].copy_from_slice(path.as_bytes());
        let mut put = |at: usize, s: &str| h[at..at + s.len()].copy_from_slice(s.as_bytes());
        put(100, "0000644\0");
        put(108, "0000000\0");
        put(116, "0000000\0");
        put(124, &format!("{:011o}\0", data.len()));
        put(136, &format!("{:011o}\0", now() as u64));
        put(148, "        ");
        put(156, "0");
        put(257, "ustar\0");
        put(263, "00");
        let sum: u32 = h.iter().map(|b| *b as u32).sum();
        let ck = format!("{sum:06o}\0 ");
        h[148..156].copy_from_slice(ck.as_bytes());
        out.extend_from_slice(&h);
        out.extend_from_slice(data);
        out.extend(std::iter::repeat(0u8).take((512 - data.len() % 512) % 512));
    }
    out.extend(std::iter::repeat(0u8).take(1024));
    out
}

/// The account's Omarchy widgets (their API tokens).
pub fn connections(h: &Hub, acct: Acct) -> anyhow::Result<Value> {
    Ok(json!(h.store.with(|db| {
        let mut st = db.prepare("SELECT id, name, created FROM tokens WHERE account_id=? AND name LIKE ? ORDER BY id DESC")?;
        let rows = st.query_map(params![acct, format!("{TOKEN_PREFIX}%")], |r| Ok(json!({"id": r.get::<_, i64>(0)?,
            "name": r.get::<_, String>(1)?, "created": r.get::<_, Option<f64>>(2)?})))?;
        rows.collect::<Result<Vec<_>, _>>()
    })?))
}

pub fn revoke(h: &Hub, acct: Acct, id: i64) -> anyhow::Result<Value> {
    let n = h.store.with(|db| db.execute("DELETE FROM tokens WHERE id=? AND account_id=? AND name LIKE ?",
                                         params![id, acct, format!("{TOKEN_PREFIX}%")]))?;
    if n == 0 {
        return Err(UserError("No such widget".into()).into());
    }
    Ok(json!({"revoked": id}))
}
