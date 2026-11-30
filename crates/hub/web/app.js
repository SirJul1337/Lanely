// lanely board: Kanban, task sheet, machines (with pairing), new task, notifications. Plain JS, no build step.
const $ = (s, el = document) => el.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const ago = (t) => { if (!t) return ""; const s = Date.now() / 1000 - t; return s < 90 ? "just now" : s < 5400 ? `${Math.round(s / 60)} min ago` : s < 129600 ? `${Math.round(s / 3600)} h ago` : `${Math.round(s / 86400)} d ago`; };
const STAGE_LABEL = { queued: "Queued", in_progress: "In progress", needs_you: "Needs you", review: "Ready for review", done: "Done" };

function token() { try { return localStorage.getItem("lanely_token") || ""; } catch { return ""; } }
async function api(path, body) {
  const h = { "Content-Type": "application/json" };
  if (token()) h.Authorization = "Bearer " + token();
  const r = await fetch(path, body === undefined ? { headers: h } : { method: "POST", headers: h, body: JSON.stringify(body) });
  if (r.status === 401) { showSignIn(); throw new Error("Sign in first"); }
  const text = await r.text();
  let j = {};
  try { j = JSON.parse(text); } catch {}
  if (!r.ok) throw new Error(j.error || r.statusText);
  // sealed task content is opened here, with keys only this device has
  if (!path.startsWith("/api/signing") && /enc[12]:/.test(text)) j = await unsealDeep(j);
  return j;
}

// ---------------------------------------------------------------- signed requests
// When an account signs its requests, its machines only do work that one of the owner's own devices
// signed. This browser's key is made here and the private half can't be taken out of the browser.
// The hub passes the signed text along; each machine checks it. See crates/protocol/src/sign.rs.
const b64uBytes = (u8) => {
  let s = "";
  for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000)); // in pieces: long texts
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
const hex = (u8) => [...u8].map((b) => b.toString(16).padStart(2, "0")).join("");
const showKey = (id) => (id.match(/.{1,4}/g) || []).join("-");
const sha256hex = async (s) => hex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s))));
// Device keys this browser has dealt with itself (its own, ones it approved, the ones around when it got the
// content key). The list of devices comes from the hub: one that is new here is pointed out before a key is shared with it.
const knownKeys = () => { try { return JSON.parse(localStorage.getItem("lanely_known") || "[]"); } catch { return []; } };
const addKnown = (...ids) => { try { localStorage.setItem("lanely_known", JSON.stringify([...new Set([...knownKeys(), ...ids])])); } catch {} };
const SIGNING = { on: false, keys: [], machines: [], unsigned_apps: [], enc: { on: false, wraps: {} }, mine: null, loaded: false };
const canHoldKey = () => !!(window.isSecureContext && window.crypto && crypto.subtle && window.indexedDB);
function keyStore(mode) {
  return new Promise((res, rej) => {
    const r = indexedDB.open("lanely-keys", 1);
    r.onupgradeneeded = () => r.result.createObjectStore("k");
    r.onsuccess = () => res(r.result.transaction("k", mode).objectStore("k"));
    r.onerror = () => rej(r.error);
  });
}
const idbDone = (q) => new Promise((res, rej) => { q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
async function myKey(make) {
  if ((SIGNING.mine && (SIGNING.mine.box || !make)) || !canHoldKey()) return SIGNING.mine;
  let k = SIGNING.mine || await idbDone((await keyStore("readonly")).get("device")).catch(() => null);
  if (!k && make) {
    const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
    const raw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
    k = { priv: pair.privateKey, public: b64uBytes(raw), id: hex(new Uint8Array(await crypto.subtle.digest("SHA-256", raw)).slice(0, 8)) };
    await idbDone((await keyStore("readwrite")).put(k, "device"));
  }
  if (k && !k.box && make) {
    // a second key, for receiving the account's content key (sealed for it by another device)
    const pair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
    k.box = { priv: pair.privateKey, public: b64uBytes(new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey))) };
    await idbDone((await keyStore("readwrite")).put(k, "device"));
  }
  return (SIGNING.mine = k || null);
}

// ---------------------------------------------------------------- sealed content
// Task text, replies, what the agent says and does, approvals and diffs are sealed with the account's
// content key, which only the owner's devices and machines hold: the hub stores text it can't read.
// A sealed piece is a token, enc1:... (content key) or enc2:... (sealed for a public key), that can
// also sit inside a longer text. See crates/protocol/src/seal.rs.
const cat = (...parts) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out; };
const CONTENT = { raw: null, key: null, account: null, tried: false };
const LOCKED_TEXT = "[encrypted: this device doesn't have the key yet]";
async function ecdhKey(priv, pubRaw) {
  const pub = await crypto.subtle.importKey("raw", pubRaw, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const bits = await crypto.subtle.deriveBits({ name: "ECDH", public: pub }, priv, 256);
  const ikm = await crypto.subtle.importKey("raw", bits, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: new TextEncoder().encode("lanely-enc2") },
    ikm, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
async function seal2(pubB64, bytes) {
  const eph = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const key = await ecdhKey(eph.privateKey, unb64u(pubB64));
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, bytes));
  return "enc2:" + b64uBytes(cat(new Uint8Array(await crypto.subtle.exportKey("raw", eph.publicKey)), nonce, ct));
}
async function open2(priv, token) {
  const raw = unb64u(token.slice(5));
  const key = await ecdhKey(priv, raw.slice(0, 65));
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: raw.slice(65, 77) }, key, raw.slice(77)));
}
async function seal1(bytes) {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  return "enc1:" + b64uBytes(cat(nonce, new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, CONTENT.key, bytes))));
}
async function open1(token) {
  const raw = unb64u(token.slice(5));
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: raw.slice(0, 12) }, CONTENT.key, raw.slice(12)));
}
async function useContentKey(raw) {
  CONTENT.raw = raw;
  CONTENT.key = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
  // the account's private key (it opens what the hub sealed for the account, e.g. a task an app started)
  try {
    const e = SIGNING.enc, pub = unb64u(e.public), d = await open1(e.secret);
    CONTENT.account = await crypto.subtle.importKey("jwk", { kty: "EC", crv: "P-256", d: b64uBytes(d), x: b64uBytes(pub.slice(1, 33)), y: b64uBytes(pub.slice(33, 65)), ext: true },
      { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  } catch { CONTENT.account = null; }
}
// This device's copy of the content key: sealed for its own second key by the device that shared it.
async function loadContentKey() {
  CONTENT.tried = true;
  const e = SIGNING.enc || {}, mine = SIGNING.mine;
  if (mine && mine.content) {
    try { await useContentKey(mine.content); return true; } catch { CONTENT.key = null; return false; }
  }
  if (!e.on || !mine || !mine.box) return false;
  const wrap = (e.wraps || {})[mine.box.public];
  if (!wrap) return false;
  try {
    const raw = await open2(mine.box.priv, wrap);
    await useContentKey(raw);
    mine.content = raw;
    await idbDone((await keyStore("readwrite")).put(mine, "device"));
    addKnown(...SIGNING.keys.filter((k) => k.status === "active").map((k) => k.id));
    return true;
  } catch { CONTENT.key = null; return false; }
}
// Whether the account encrypts is the hub's word. Once this device has seen it on, it stays on here:
// a hub that later says "off" would otherwise get everything typed on this device in the clear.
const encPinned = () => { try { return localStorage.getItem("lanely_enc") || ""; } catch { return ""; } };
const encOn = () => {
  const on = !!(SIGNING.enc && SIGNING.enc.on);
  if (on && SIGNING.enc.public) { try { localStorage.setItem("lanely_enc", SIGNING.enc.public); } catch {} }
  return on || !!encPinned();
};
// Seal a text before it leaves this device (when the account encrypts).
async function sealText(s) {
  if (!SIGNING.loaded) await loadSigning();
  if (!encOn() || !s) return s;
  if (!(SIGNING.enc && SIGNING.enc.on) || (encPinned() && SIGNING.enc.public !== encPinned()))
    throw new Error("This hub says your encryption is off or changed, but it was on. Nothing was sent. If you didn't expect this, don't use this hub.");
  if (!CONTENT.key) throw new Error("This device doesn't have your content key yet. Open Settings > Signing on a device that has it and share it with this one.");
  return seal1(new TextEncoder().encode(s));
}
async function openToken(tok) {
  try {
    const bytes = tok.startsWith("enc1:") ? (CONTENT.key ? await open1(tok) : null) : (CONTENT.account ? await open2(CONTENT.account, tok) : null);
    return bytes ? new TextDecoder().decode(bytes) : LOCKED_TEXT;
  } catch { return LOCKED_TEXT; }
}
async function openText(s) {
  const toks = s.match(/enc[12]:[A-Za-z0-9_-]+/g);
  if (!toks) return s;
  const plain = await Promise.all(toks.map(openToken));
  let i = 0;
  return s.replace(/enc[12]:[A-Za-z0-9_-]+/g, () => plain[i++]);
}
// Open every sealed string in an answer from the hub. A task keeps its sealed text too (`prompt_sealed`):
// that exact text is what gets signed when the task is confirmed or moved.
async function unsealDeep(v) {
  if (!SIGNING.loaded) await loadSigning();
  if (!CONTENT.tried) await loadContentKey();
  const walk = async (x) => {
    if (typeof x === "string") return /enc[12]:/.test(x) ? openText(x) : x;
    if (Array.isArray(x)) return Promise.all(x.map(walk));
    if (x && typeof x === "object") {
      const out = {};
      for (const [k, val] of Object.entries(x)) {
        if (k === "prompt_sealed") continue;
        out[k] = await walk(val);
        if (k === "prompt" && typeof val === "string" && out[k] !== val) out.prompt_sealed = val;
      }
      return out;
    }
    return x;
  };
  return walk(v);
}
async function loadSigning() {
  try { Object.assign(SIGNING, await api("/api/signing"), { loaded: true }); } catch {}
  await myKey(false).catch(() => null);
  await loadContentKey().catch(() => false);
  return SIGNING;
}
const myKeyStatus = () => (SIGNING.mine && (SIGNING.keys.find((k) => k.id === SIGNING.mine.id) || {}).status) || "";
const canSign = () => SIGNING.on && myKeyStatus() === "active";
async function signIntent(obj) {
  const intent = JSON.stringify({ ...obj, n: hex(crypto.getRandomValues(new Uint8Array(12))), t: Math.floor(Date.now() / 1000) });
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, SIGNING.mine.priv, new TextEncoder().encode(intent)));
  return { intent, key: SIGNING.mine.id, sig: b64uBytes(sig) };
}
// The body of a request that makes a machine do something: with this device's signature when the account signs.
async function signed(obj, body = {}) {
  if (!SIGNING.loaded) await loadSigning();
  return canSign() ? { ...body, auth: await signIntent(obj) } : body;
}
// "Run this task": also used to confirm a task an app started, and to move one to another machine.
const taskIntent = (t, extra = {}) => ({ k: "task", task: t.id, root: t.root || "", project: t.project, mode: t.mode, agent: "", model: "", machine: "",
  create: !!t.create_project, body: t.prompt_sealed || t.prompt, ...(t.mode === "deploy" ? { plan: acceptPlan(t.project) } : {}), ...extra });

let openTask = null;
let signedOut = false;   // set when the hub says 401: every view shows the sign-in screen
let holdUntil = 0;       // don't auto-refresh while a pairing or sign-in code is on screen

// ---------------------------------------------------------------- passkeys (WebAuthn)
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
const canPasskey = () => !!(window.PublicKeyCredential && navigator.credentials && window.isSecureContext);

async function post(path, body) {
  const r = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || r.statusText);
  return j;
}

// Make a passkey: a new account (name) or, with attach, one more passkey for the signed-in account.
async function passkeyRegister(name, attach) {
  const start = await post("/api/passkey/register/start", attach ? { attach: true } : { name });
  const o = start.publicKey;
  o.challenge = unb64u(o.challenge);
  o.user.id = unb64u(o.user.id);
  o.excludeCredentials = (o.excludeCredentials || []).map((c) => ({ ...c, id: unb64u(c.id) }));
  const cred = await navigator.credentials.create({ publicKey: o });
  const r = cred.response;
  if (!r.getPublicKey || !r.getPublicKey()) throw new Error("This browser is too old for passkeys here. Update it, or use your phone.");
  return post("/api/passkey/register/finish", { id: start.id, credential: {
    rawId: b64u(cred.rawId), clientDataJSON: b64u(r.clientDataJSON), authenticatorData: b64u(r.getAuthenticatorData()),
    publicKey: b64u(r.getPublicKey()), publicKeyAlgorithm: r.getPublicKeyAlgorithm() } });
}

async function passkeyLogin() {
  const start = await post("/api/passkey/login/start", {});
  const o = start.publicKey;
  o.challenge = unb64u(o.challenge);
  const cred = await navigator.credentials.get({ publicKey: o });
  const r = cred.response;
  return post("/api/passkey/login/finish", { id: start.id, credential: {
    rawId: b64u(cred.rawId), clientDataJSON: b64u(r.clientDataJSON), authenticatorData: b64u(r.authenticatorData),
    signature: b64u(r.signature), userHandle: r.userHandle ? b64u(r.userHandle) : "" } });
}

// A cancelled passkey prompt isn't an error worth shouting about.
const pkError = (e) => e && e.name === "NotAllowedError" ? "Cancelled, or no passkey for this site on this device." : (e.message || String(e));

// Not signed in: passkey sign-in (and sign-up, when this hub takes new accounts), a QR code from a
// signed-in device, or an API token.
async function showSignIn() {
  signedOut = true;
  if ($("#signin")) return;
  document.body.classList.remove("sheet");
  $("#lamps").innerHTML = "";
  $(".side").hidden = true;          // nothing to navigate to until you're signed in
  const info = await fetch("/api/hub").then((r) => r.json()).catch(() => ({}));
  if ($("#signin")) return;
  const pk = canPasskey();
  const multi = info.accounts === "multi";
  $("#main").innerHTML = `<section id="signin" class="signin">
    <h2>${multi ? `Sign in to ${esc(info.name || "Lanely")}` : "Sign in to this board"}</h2>
    ${(info.providers || []).length ? `<div class="si-block">${info.providers.map((p) => `<a class="btn-social" href="/auth/${esc(p.id)}/start">Continue with ${esc(p.label)}</a>`).join("")}
      <p class="spec">${info.signup ? "New here? This makes your account." : info.waitlist ? "For accounts that already exist. New here? Join the waiting list below." : "For accounts that already exist on this hub."}</p></div>` : ""}
    ${pk ? `<div class="si-block"><button class="primary" id="pklogin">Sign in with a passkey</button>
      <p class="spec">Face ID, a fingerprint, Windows Hello or a security key. No password.</p></div>` : ""}
    ${pk && info.signup ? `<form class="si-block" id="pksignup" autocomplete="off">
      <h3>New here? Make an account</h3>
      <label>Your name or your team's<input id="pkname" required maxlength="60" placeholder="e.g. Alex"></label>
      <button type="submit">Create account with a passkey</button>
      <p class="spec">Then pair your own machines from Machines. Nobody else on this hub sees your work.</p></form>` : ""}
    ${!pk ? `<p class="spec">Passkeys need HTTPS (or localhost). Use a QR code instead.</p>` : ""}
    ${info.waitlist ? `<form class="si-block" id="waitform" autocomplete="on">
      <h3>Every place is taken</h3>
      <p class="spec">${esc(info.name || "Lanely")} has room for ${esc(String(info.max_accounts))} accounts for now, and they are all in use. Leave your email address and you'll hear when there is a place for you.</p>
      <label>Your email address<input id="waitmail" type="email" required maxlength="254" placeholder="you@example.com" autocomplete="email"></label>
      <button type="submit">Join the waiting list</button>
      <p class="spec" id="waitmsg" role="status"></p></form>` : ""}
    <p id="sierr" class="si-err" role="alert"></p>
    <details><summary>Use a QR code from a signed-in device</summary>
      <p class="spec">${multi ? "On a phone or PC that's signed in" : "Scan the code that <code>lanely up</code> shows on your PC, or on a signed-in device"}: Machines, Signed-in devices, Add a device.</p></details>
    <details><summary>Use an API token instead</summary>
      <div class="reply"><input id="tok" placeholder="th_..." autocomplete="off"><button id="tokgo">Use token</button></div>
      <p class="spec">Made on the hub's computer: <code>lanely hub token create my-laptop</code></p></details></section>`;
  const fail = (e) => { $("#sierr").textContent = pkError(e); };
  // with two-step sign-in on, the hub asks for the code on a page of its own
  const done = (r) => { if (r && r.twofactor) { location.href = r.twofactor; return; } signedOut = false; location.hash = "#/"; location.reload(); };
  if ($("#waitform")) $("#waitform").onsubmit = (ev) => {
    ev.preventDefault();
    post("/api/waitlist", { email: $("#waitmail").value.trim() }).then(
      () => { $("#waitform").querySelector("button").disabled = true; $("#waitmsg").textContent = "You're on the list. You'll get a mail when there is a place."; },
      (e) => { $("#waitmsg").textContent = e.message || String(e); });
  };
  if ($("#pklogin")) $("#pklogin").onclick = () => passkeyLogin().then(done, fail);
  if ($("#pksignup")) $("#pksignup").onsubmit = (ev) => { ev.preventDefault(); passkeyRegister($("#pkname").value.trim(), false).then(done, fail); };
  $("#tokgo").onclick = () => { try { localStorage.setItem("lanely_token", $("#tok").value.trim()); } catch {} location.reload(); };
}

// Agent messages are Markdown; render the common parts (escaped first, so nothing unsafe gets through).
function md(src) {
  const inline = (s) => esc(s)
    .replace(/`([^`]+)`/g, "<code>$1</code>")
    .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
    .replace(/\[([^\]]+)\]\((https?:[^)\s]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>');
  const out = []; let list = null, code = null;
  const NL = String.fromCharCode(10);
  for (const line of String(src || "").split(NL)) {
    if (/^\s*```/.test(line)) { if (code) { out.push(`<pre>${esc(code.join(NL))}</pre>`); code = null; } else code = []; continue; }
    if (code) { code.push(line); continue; }
    const li = line.match(/^\s*(?:[-*]|\d+[.)])\s+(.*)$/);
    if (li) { (list ||= []).push(`<li>${inline(li[1])}</li>`); continue; }
    if (list) { out.push(`<ul>${list.join("")}</ul>`); list = null; }
    const h = line.match(/^\s*#{1,6}\s+(.*)$/);
    if (h) out.push(`<h4>${inline(h[1])}</h4>`);
    else if (line.trim()) out.push(`<p>${inline(line)}</p>`);
  }
  if (list) out.push(`<ul>${list.join("")}</ul>`);
  if (code) out.push(`<pre>${esc(code.join(NL))}</pre>`);
  return out.join("");
}
const agentModel = (agent, model) => (model && agent && model.startsWith(agent) ? model : [agent, model].filter(Boolean).join(" "));

// ---------------------------------------------------------------- header lamps (one per machine)

// Machines in the side bar: a light, the name, and what you chose to see (Settings > Side bar).
const SIDEBAR_DEFAULT = { logo: true, os: false, ai: true, status: true, count: true };
let SIDEBAR = { ...SIDEBAR_DEFAULT };
let BOARD_GROUP = "none";
let LAST_MACHINES = [];
const shortOs = (f) => String(f.os_version || f.os || "").replace(/^Microsoft\s+/, "").replace(/\s*\(.*\)$/, "").replace(/\s+(Pro|Home|Enterprise|Education)$/i, "");
function osBrand(f) {
  const v = `${f.os || ""} ${f.os_version || ""}`.toLowerCase();
  return v.includes("windows") ? "windows" : /mac|darwin/.test(v) ? "apple" : v.includes("omarchy") ? "omarchy" : v.includes("arch") ? "archlinux"
    : v.includes("ubuntu") ? "ubuntu" : /raspbian|raspberry/.test(v) ? "raspberrypi" : v.includes("linux") ? "linux" : "";
}
function lampHtml(m, o) {
  const f = m.facts || {}, pref = m.prefs || {};
  const agent = pref.agent || (f.agents || [])[0]?.id || "";
  const model = (pref.models || {})[agent] || ((f.agents || []).find((a) => a.id === agent) || {}).default_model || "";
  const parts = [];
  if (o.status) parts.push(m.online ? (m.active_tasks ? `${m.active_tasks} running` : "Idle") : `Offline${m.last_seen ? `, ${ago(m.last_seen)}` : ""}`);
  if (o.ai && agent) parts.push(`${agent}${model ? ` ${model}` : ""}`);
  if (o.os && shortOs(f)) parts.push(shortOs(f));
  const b = o.logo ? osBrand(f) : "";
  const logo = b ? `<svg class="lamp-os" viewBox="0 0 24 24" aria-hidden="true"><path d="${BRAND[b]}"/></svg>` : "";
  return `<a class="lamp ${m.online ? "on" : "off"}" href="#/machines" title="${esc(m.name)}: ${m.online ? "online" : "offline"}${shortOs(f) ? `, ${esc(shortOs(f))}` : ""}">
    <i></i><span class="lamp-text"><span class="lamp-name">${logo}${esc(m.name)}</span>${parts.length ? `<small>${esc(parts.join(", "))}</small>` : ""}</span>
    ${o.count && m.active_tasks ? `<b class="lamp-n">${m.active_tasks}</b>` : ""}</a>`;
}
function lamps(machines) {
  LAST_MACHINES = machines;
  $("#lamps").innerHTML = machines.map((m) => lampHtml(m, SIDEBAR)).join("");
}
// what Accept does, per project ("*" = all projects); the hub uses the same rule (hub.rs accept_plan)
let ACCEPT = {};
function acceptPlan(project) {
  const v = ACCEPT[project] || ACCEPT["*"] || {};
  const merge = ["keep", "push_branch"].includes(v.merge) ? v.merge : "main";
  return { merge, push: merge === "main" && !!v.push, command: merge === "main" ? (v.command || "").trim() : "" };
}
// In full, for the moment before signing: exactly what the machine will do, the command word for word.
function planWords(pl, deploy) {
  if (pl.merge === "keep") return "Keep the branch on the machine. Nothing is merged, pushed or run.";
  if (pl.merge === "push_branch") return "Push the task branch to the project's origin. Nothing is merged or run.";
  const run = !pl.command ? "No command is run." : deploy === "skip" ? "No command is run this time."
    : `Then run this command on the machine${deploy === "force" ? "" : " (if files changed)"}:\n${pl.command}`;
  return `Merge into main${pl.push ? " and push main to origin" : ""}.\n${run}`;
}
function acceptSummary(pl) {
  if (pl.merge === "keep") return "keep the branch on the machine. Nothing is merged or pushed.";
  if (pl.merge === "push_branch") return "push the branch to the project's origin, so you can open a pull request.";
  return ["merge it into main", pl.push ? "push main to origin" : "", pl.command ? `run <code>${esc(pl.command)}</code>` : ""].filter(Boolean).join(", then ") + ".";
}
// your choices, from the hub (so every device shows the same)
fetch("/api/prefs", { headers: token() ? { Authorization: "Bearer " + token() } : {} }).then((r) => (r.ok ? r.json() : null))
  .then((p) => {
    if (!p) return;
    if (p.sidebar) { SIDEBAR = { ...SIDEBAR_DEFAULT, ...p.sidebar }; if (LAST_MACHINES.length) lamps(LAST_MACHINES); }
    if (p.accept) ACCEPT = p.accept;
    if (p.board_group && p.board_group !== BOARD_GROUP) { BOARD_GROUP = p.board_group; if ($(".board") && !$("#settings")) viewBoard(); }
  }).catch(() => {});

// ---------------------------------------------------------------- board

function where(t) {
  if (!t.machine) return `<div class="where"><span class="dot"></span><span class="ag">Waiting for a machine</span></div>`;
  const ag = agentModel(t.agent, t.model);
  return `<div class="where" title="${esc(t.device ? t.device.summary : "")}"><span class="dot ${t.machine_online ? "on" : ""}"></span>
    <span class="m">${esc(t.machine)}</span>${ag ? `<span class="ag">${esc(ag)}</span>` : ""}</div>`;
}

// Your own labels for cards ("priority: high", "bug"): name -> colour, from the board.
let LABELS = {}, BOARD_LABEL = "";
const LABEL_COLORS = ["grey", "red", "amber", "green", "blue", "purple"];
function labelChip(name, x) {
  return `<span class="lbl ${esc(LABELS[name] || "grey")}">${esc(name)}${x ? `<button type="button" class="lbl-x" data-unlabel="${esc(name)}" aria-label="Take off ${esc(name)}">×</button>` : ""}</span>`;
}

function card(t) {
  const p = t.progress || {};
  const pct = p.total ? Math.round((100 * p.done) / p.total) : 0;
  const failed = t.status === "failed" ? "failed" : "";
  return `<article class="card ${esc(t.stage)} ${failed} ${openTask === t.id ? "sel" : ""}" data-id="${t.id}" data-movable="${MOVABLE(t) ? 1 : 0}" tabindex="0">
    <div class="t">${esc(t.title)}<span class="id">#${t.id}</span></div>
    <div class="sub">${esc(t.project)}${t.mode !== "develop" ? `<span class="mode ${esc(t.mode)}">${esc(t.mode)}</span>` : ""}</div>
    ${(t.tags || []).length ? `<div class="lbls">${t.tags.map((l) => labelChip(l)).join("")}</div>` : ""}
    ${where(t)}
    ${p.total && ["in_progress", "queued"].includes(t.stage) ? `<div class="prog"><div class="bar"><i style="width:${pct}%"></i></div>
      <div class="now">Step ${p.done} of ${p.total}${p.now ? `: ${esc(p.now)}` : ""}</div></div>` : ""}
    ${t.needs ? `<div class="needs">${esc(t.needs)}</div>` : ""}
    ${t.deploy ? `<div class="dep">${t.deploy.deploy ? "Deployed" : "Not deployed"}: ${esc(t.deploy.reason)}</div>` : ""}
  </article>`;
}

async function viewBoard() {
  const b = await api("/api/board");
  $("#name").textContent = b.name;
  lamps(b.machines);
  const ideas = b.backlog.map((x) => `<article class="card idea"><div>${esc(x.text)}</div><div class="sub">${esc(x.backlog)}</div></article>`).join("");
  // Every lane in order: the built-in ones and your own. Cards moved by hand sit in Backlog or your lanes.
  const lanes = b.lanes || ["backlog", "queued", "in_progress", "needs_you", "review", "done"].map((k) => ({ key: k, label: k === "backlog" ? "Backlog" : b.columns[k].label, custom: false }));
  BOARD_LANES = lanes;
  LABELS = Object.fromEntries((b.labels || []).map((l) => [l.name, l.color]));
  if (BOARD_LABEL && !(BOARD_LABEL in LABELS)) BOARD_LABEL = "";
  const hasLabel = (t) => !BOARD_LABEL || (t.tags || []).includes(BOARD_LABEL);
  // Group by: one row per machine, project, AI company or system (each row has all the lanes).
  const machineOs = Object.fromEntries((b.machines || []).map((m) => [m.name, m.facts || {}]));
  const company = (a) => ({ claude: "Anthropic", codex: "OpenAI", gemini: "Google", fake: "Test agent" }[a] || (a ? a[0].toUpperCase() + a.slice(1) : ""));
  const groupOf = {
    machine: (t) => t.machine || "",
    project: (t) => t.project || "",
    company: (t) => company(t.agent),
    os: (t) => (t.machine && machineOs[t.machine] ? shortOs(machineOs[t.machine]) : ""),
  }[BOARD_GROUP];
  const noneLabel = { machine: "No machine yet", project: "No project", company: "No AI yet", os: "No machine yet" }[BOARD_GROUP];
  const col = (l, only, withIdeas = true, first = true) => {
    let tasks = l.custom || l.key === "backlog" ? (l.tasks || []) : (b.columns[l.key] || { tasks: [] }).tasks;
    tasks = tasks.filter(hasLabel);
    if (only) tasks = tasks.filter(only);
    const showIdeas = l.key === "backlog" && withIdeas && !BOARD_LABEL;
    const inner = (showIdeas ? ideas : "") + tasks.map(card).join("");
    const n = tasks.length + (showIdeas ? b.backlog.length : 0);
    const cls = l.custom ? "custom" : l.key;
    return `<section class="col ${cls} ${n || l.custom ? "" : "empty-col"}" data-lane="${esc(l.key)}">
      <h2><span class="lname">${esc(l.label)}</span><span class="n">${n}</span>${l.custom && first ? `<button class="quiet lane-menu" data-menu="${esc(l.key)}" aria-label="Lane options for ${esc(l.label)}" title="Rename, move or remove">⋯</button>` : ""}</h2>
      ${inner || `<div class="empty">${l.custom ? "Drag cards here" : "Nothing here"}</div>`}</section>`;
  };
  const addLane = `<section class="col addlane"><button class="quiet" id="addlane">+ Add lane</button></section>`;
  let body;
  if (!groupOf) {
    body = `<div class="board">${lanes.map((l) => col(l)).join("")}${addLane}</div>`;
  } else {
    const all = lanes.flatMap((l) => (l.custom || l.key === "backlog" ? (l.tasks || []) : (b.columns[l.key] || { tasks: [] }).tasks)).filter(hasLabel);
    const counts = {};
    all.forEach((t) => { const g = groupOf(t); counts[g] = (counts[g] || 0) + 1; });
    const keys = Object.keys(counts).sort((a, z) => (a === "") - (z === "") || a.localeCompare(z));
    const rows = keys.map((g, i) => `<section class="swim"><h3 class="swim-head"><span>${esc(g || noneLabel)}</span><span class="n">${counts[g]}</span></h3>
      <div class="board">${lanes.map((l) => col(l, (t) => groupOf(t) === g, false, i === 0)).join("")}</div></section>`);
    // ideas don't belong to a machine or project yet: their own row, last
    if (b.backlog.length && !BOARD_LABEL) rows.push(`<section class="swim ideas"><h3 class="swim-head"><span>Ideas</span><span class="n">${b.backlog.length}</span></h3>
      <div class="board">${col(lanes.find((l) => l.key === "backlog"), () => false, true, false)}</div></section>`);
    body = rows.join("") || `<div class="board">${lanes.map((l) => col(l)).join("")}${addLane}</div>`;
  }
  $("#main").innerHTML = `<div class="pagehead"><h2>Board</h2><span class="grow"></span>
      <label class="groupby">Group by <select id="groupby">${[["none", "Nothing"], ["machine", "Machine"], ["project", "Project"], ["company", "AI company"], ["os", "System"]]
        .map(([v, t]) => `<option value="${v}" ${v === BOARD_GROUP ? "selected" : ""}>${t}</option>`).join("")}</select></label>
      ${(b.labels || []).length ? `<label class="groupby">Label <select id="bylabel"><option value="">All</option>${b.labels
        .map((l) => `<option value="${esc(l.name)}" ${l.name === BOARD_LABEL ? "selected" : ""}>${esc(l.name)} (${l.tasks})</option>`).join("")}</select></label>
        <button class="quiet" id="editlabels">Edit labels</button>` : ""}
      ${groupOf ? `<span class="addlane-top"><button class="quiet" id="addlane">+ Add lane</button></span>` : ""}
      <button class="primary" id="newbtn">New task</button></div>
    ${body}`;
  $("#newbtn").onclick = () => { location.hash = "#/new"; };
  $("#groupby").onchange = (e) => {
    BOARD_GROUP = e.target.value;
    viewBoard();
    api("/api/prefs", { board_group: BOARD_GROUP }).catch(() => {});
  };
  if ($("#bylabel")) $("#bylabel").onchange = (e) => { BOARD_LABEL = e.target.value; viewBoard(); };
  if ($("#editlabels")) $("#editlabels").onclick = () => editLabels();
  laneControls();
  $("#main").querySelectorAll(".card[data-id]").forEach((el) => {
    el.onclick = () => showTask(+el.dataset.id);
    el.onkeydown = (e) => { if (e.key === "Enter") showTask(+el.dataset.id); };
  });
}

// Your labels in one list: rename one, give it a colour, or remove it from every card.
async function editLabels() {
  const ls = await api("/api/labels");
  openTask = null;
  openSheet(`<div class="sheet-head"><div class="top"><h2>Labels</h2><button class="quiet x" id="lclose" aria-label="Close">×</button></div></div>
    <div class="sheet-body"><p class="small">Your own words for cards, such as a priority, a kind of work or a client. Add one to a card from the card itself.</p>
    ${ls.map((l) => `<div class="lblrow" data-label="${esc(l.name)}"><input class="lname" value="${esc(l.name)}" maxlength="32" aria-label="Name of ${esc(l.name)}">
      <select class="lcolor" aria-label="Colour of ${esc(l.name)}">${LABEL_COLORS.map((c) => `<option ${c === l.color ? "selected" : ""}>${c}</option>`).join("")}</select>
      <span class="small">${l.tasks} card${l.tasks === 1 ? "" : "s"}</span><button class="quiet danger ldel">Remove</button></div>`).join("") || `<p class="small">No labels yet.</p>`}
    <div class="err" id="lout"></div></div>`);
  $("#lclose").onclick = closeSheet;
  const send = (body) => api("/api/labels", body).then(() => { viewBoard(); return editLabels(); }, (e) => { $("#lout").textContent = e.message; });
  $("#panel").querySelectorAll(".lblrow").forEach((row) => {
    const label = row.dataset.label;
    row.querySelector(".lname").onchange = (e) => send({ label, name: e.target.value });
    row.querySelector(".lcolor").onchange = (e) => send({ label, color: e.target.value });
    row.querySelector(".ldel").onclick = () => confirm(`Remove the label ${label} from every card?`) && send({ label, delete: true });
  });
}

let BOARD_LANES = [];
const MOVABLE = (t) => !(t.stage !== "done" && ["queued", "running", "needs_approval", "accepting"].includes(t.status));

// Your own lanes: add one, and rename / move / remove from its ⋯ menu. Cards can be dragged between lanes.
function laneControls() {
  const hold = () => { holdUntil = Date.now() + 5 * 60 * 1000; };
  const done = () => { holdUntil = 0; refresh(); };
  const fail = (e) => alert(e.message);
  $("#addlane").onclick = () => {
    hold();
    const box = $("#addlane").parentElement;
    box.innerHTML = `<form class="lane-form"><input placeholder="Lane name, e.g. Testing" maxlength="40" aria-label="New lane name">
      <div class="row"><button class="primary" type="submit">Add</button><button type="button" class="quiet">Cancel</button></div></form>`;
    const f = box.querySelector("form"), input = f.querySelector("input");
    input.focus();
    f.querySelector("button[type=button]").onclick = done;
    input.onkeydown = (e) => { if (e.key === "Escape") done(); };
    // new lanes go just before Done
    const before = BOARD_LANES.findIndex((l) => l.key === "done");
    const after = BOARD_LANES[Math.max(0, before - 1)].key;
    f.onsubmit = (e) => { e.preventDefault(); if (input.value.trim()) api("/api/lanes", { name: input.value, after }).then(done, fail); };
  };
  document.querySelectorAll("[data-menu]").forEach((b) => (b.onclick = (ev) => {
    ev.stopPropagation();
    document.querySelectorAll(".lane-pop").forEach((x) => x.remove());
    const key = b.dataset.menu, i = BOARD_LANES.findIndex((l) => l.key === key), l = BOARD_LANES[i];
    const pop = document.createElement("div");
    pop.className = "lane-pop";
    pop.innerHTML = `<button data-do="rename">Rename</button>${i > 1 ? `<button data-do="left">Move left</button>` : ""}
      ${i < BOARD_LANES.length - 1 ? `<button data-do="right">Move right</button>` : ""}<button data-do="remove" class="danger">Remove lane</button>`;
    b.parentElement.append(pop);
    hold();
    pop.onclick = (e) => {
      const d = e.target.dataset.do; if (!d) return;
      pop.remove();
      if (d === "left") return api(`/api/lanes/${encodeURIComponent(key)}`, { after: BOARD_LANES[i - 2].key }).then(done, fail);
      if (d === "right") return api(`/api/lanes/${encodeURIComponent(key)}`, { after: BOARD_LANES[i + 1].key }).then(done, fail);
      if (d === "remove") return confirm(`Remove the lane ${l.label}? Its cards go back to their own columns.`) ? api(`/api/lanes/${encodeURIComponent(key)}/delete`, {}).then(done, fail) : done();
      const h = b.parentElement, name = h.querySelector(".lname");
      name.innerHTML = `<form class="lane-rename"><input value="${esc(l.label)}" maxlength="40" aria-label="Lane name"></form>`;
      const input = name.querySelector("input");
      input.focus(); input.select();
      input.onkeydown = (e) => { if (e.key === "Escape") done(); };
      input.onblur = () => done();
      name.querySelector("form").onsubmit = (e) => { e.preventDefault(); input.onblur = null; api(`/api/lanes/${encodeURIComponent(key)}`, { name: input.value }).then(done, fail); };
    };
    setTimeout(() => document.addEventListener("click", function off(e) { if (!pop.contains(e.target)) { pop.remove(); holdUntil = 0; } document.removeEventListener("click", off); }), 0);
  }));
  // drag a card to another lane (desktop)
  document.querySelectorAll(".card[data-id]").forEach((c) => {
    c.draggable = c.dataset.movable === "1";
    c.ondragstart = (e) => { e.dataTransfer.setData("text/plain", c.dataset.id); c.classList.add("dragging"); hold(); };
    c.ondragend = () => { c.classList.remove("dragging"); holdUntil = 0; };
  });
  document.querySelectorAll(".col[data-lane]").forEach((col) => {
    const k = col.dataset.lane;
    if (k === "queued" || k === "in_progress") return;
    col.ondragover = (e) => { e.preventDefault(); col.classList.add("drop"); };
    col.ondragleave = () => col.classList.remove("drop");
    col.ondrop = (e) => {
      e.preventDefault(); col.classList.remove("drop");
      const id = e.dataTransfer.getData("text/plain");
      if (id) api(`/api/tasks/${id}/move`, { to: k }).then(done, fail);
    };
  });
}

// ---------------------------------------------------------------- task sheet

function openSheet(html) {
  $("#panel").innerHTML = html;
  document.body.classList.add("sheet");
}
function closeSheet() {
  document.body.classList.remove("sheet");
  openTask = null;
  if (location.hash.startsWith("#/task/")) location.hash = "#/";
  document.querySelectorAll(".card.sel").forEach((c) => c.classList.remove("sel"));
}
$("#scrim").onclick = closeSheet;
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && document.body.classList.contains("sheet")) closeSheet(); });

async function showTask(id) {
  const keepReply = openTask === id ? ($("#reply")?.value || "") : "";
  openTask = id;
  const t = await api(`/api/tasks/${id}`);
  const pend = (t.approvals || []).filter((a) => a.status === "pending");
  const unsigned = t.status === "unsigned"; // an app started it; it runs once you confirm it here
  const canAccept = ["review", "needs_you"].includes(t.stage) && t.status !== "accepting" && !unsigned;
  const files = (t.changes && t.changes.files) || [];
  const dec = t.deploy && t.deploy.decision;
  const status = t.status === "failed" ? "Failed" : t.status === "accepting" ? "Accepting" : STAGE_LABEL[t.stage] || t.stage;
  const plan = acceptPlan(t.project);
  openSheet(`
    <div class="sheet-head"><div class="top"><h2>${esc(t.title)}</h2><button class="quiet x" id="close" aria-label="Close">×</button></div>
      <span class="state ${esc(t.stage)}"><span class="dot"></span>${esc(status)}</span></div>
    <div class="sheet-body">
      <dl class="facts">
        <dt>Project</dt><dd>${esc(t.project)} <span class="small">#${t.id}, ${esc(t.mode)} mode</span></dd>
        <dt>Machine</dt><dd>${t.machine ? `<span class="dot ${t.machine_online ? "on" : ""}" style="display:inline-block;margin-right:6px"></span>${esc(t.machine)} <span class="small">${t.machine_online ? "online" : "offline"}</span>` : "Not sent to a machine yet"}
          ${t.device ? `<div class="small">${esc(t.device.summary)}</div>` : ""}</dd>
        <dt>Agent</dt><dd>${esc(t.agent || "Machine default")}</dd>
        <dt>Model</dt><dd>${esc(t.model || "Agent default")}</dd>
        <dt>Labels</dt><dd class="lbledit">${(t.tags || []).map((l) => labelChip(l, true)).join("")}<input id="addlabel" list="dl-labels" maxlength="32" placeholder="Add a label" aria-label="Add a label">
          <datalist id="dl-labels">${Object.keys(LABELS).filter((l) => !(t.tags || []).includes(l)).map((l) => `<option value="${esc(l)}">`).join("")}</datalist></dd>
      </dl>
      ${pend.map((a) => `<div class="ask"><p>Waiting for your OK to run <code>${esc(a.summary)}</code></p>
        <div class="actions" style="margin:0"><button class="primary" data-ap="${esc(a.id)}" data-allow="1">Allow</button><button data-ap="${esc(a.id)}" data-allow="0">Deny</button></div></div>`).join("")}
      ${t.needs && !pend.length ? `<div class="ask"><p>${esc(t.needs)}</p>${unsigned ? `<div class="msg" style="margin:8px 0">${md(t.prompt || "")}</div>
        <div class="actions" style="margin:0"><button class="primary" id="confirm">Confirm and start</button><button id="rej" class="danger">Reject</button></div>` : ""}</div>` : ""}
      ${canAccept ? `<div class="actions"><button class="primary" id="acc">Accept</button>
        ${plan.command ? `<select id="dep" aria-label="Your command after merging"><option value="auto">Run it if files changed</option><option value="skip">Don't run it this time</option><option value="force">Always run it</option></select>` : ""}
        <button id="rej" class="danger">Reject</button></div>
        <p class="small">Accept will ${acceptSummary(plan)} <a href="#/settings/tasks">Change this</a></p>` : ""}
      ${dec ? `<p class="small">${dec.deploy ? "Command ran" : "No command ran"}: ${esc(dec.reason)}</p>` : ""}
      ${t.last_message ? `<h3>Last message</h3><div class="msg">${md(t.last_message)}</div>` : ""}
      ${t.stage !== "done" ? `<div class="reply"><textarea id="reply" placeholder="Reply, or give it new instructions">${esc(keepReply)}</textarea><button id="send">Send reply</button></div>` : ""}
      ${(t.plan || []).length ? `<h3>Plan</h3><ul class="plan">${t.plan.map((s) => `<li class="${esc(s.status)}">${esc(s.step)}</li>`).join("")}</ul>` : ""}
      ${files.length ? `<h3>Changed files</h3><ul class="files">${files.map((f) => `<li>${esc(f)}</li>`).join("")}</ul>` : ""}
      <div class="actions">${t.stage === "in_progress" ? `<button id="stop">Stop</button>` : ""}${plan.command ? `<button id="dnow" class="quiet">Run ${esc(plan.command.length > 28 ? plan.command.slice(0, 26) + "…" : plan.command)} now</button>` : ""}</div>
      <div class="moves">
        ${MOVABLE(t) ? `<label>Move to <select id="moveto"><option value="">Choose a lane</option>${(BOARD_LANES.length ? BOARD_LANES : [])
          .filter((l) => !["queued", "in_progress"].includes(l.key) && l.key !== (t.lane || t.stage)).map((l) => `<option value="${esc(l.key)}">${esc(l.label)}</option>`).join("")}</select></label>` : ""}
        ${t.stage !== "done" && MOVABLE(t) ? `<label>Machine <select id="mach"><option value="">${esc(t.machine || "Any")}</option></select></label>` : ""}
      </div>
      <form id="moveform" class="moveform" hidden><p class="small">The work is on ${esc(t.machine)}'s branch. ${esc(t.machine)} pushes it to the project's
        <code>origin</code> (if its owner allows that project), then the new machine carries on.</p>
        <textarea id="minstr" rows="2" placeholder="What should it do there? Default: run the tests and build, fix what fails, report."></textarea>
        <div class="row"><button class="primary" type="submit">Move it</button><button type="button" class="quiet" id="mcancel">Cancel</button></div></form>
      <div>
      </div>
      <h3>Activity</h3>
      ${(t.events || []).slice().reverse().map((e) => `<div class="ev ${esc(e.kind)}"><span class="k">${esc(e.kind)}</span>
        <div><div class="tx">${esc(e.text)}</div><span class="when">${ago(e.at)}</span></div></div>`).join("")}
    </div>`);
  document.querySelectorAll(".card").forEach((c) => c.classList.toggle("sel", +c.dataset.id === id));
  $("#close").onclick = closeSheet;
  const act = async (fn) => { try { await fn(); await refresh(); } catch (e) { alert(e.message); } };
  $("#panel").querySelectorAll("[data-ap]").forEach((b) => (b.onclick = () => act(async () => {
    const allow = b.dataset.allow === "1";
    const asked = (pend.find((a) => a.id === b.dataset.ap) || {}).summary || "";
    return api(`/api/approvals/${b.dataset.ap}`, await signed({ k: "approval", id: b.dataset.ap, allow, note: "", what: await sha256hex(asked) }, { allow }));
  })));
  if ($("#acc")) $("#acc").onclick = () => act(async () => {
    const deploy = $("#dep") ? $("#dep").value : "auto";
    if (!SIGNING.loaded) await loadSigning();
    if (canSign() && !confirm(`You are signing this for task #${id} on ${t.machine || "its machine"}:\n\n${planWords(plan, deploy)}`)) return;
    return api(`/api/tasks/${id}/accept`, await signed({ k: "accept", task: id, deploy, plan, root: t.root || "" }, { deploy }));
  });
  if ($("#confirm")) $("#confirm").onclick = () => act(async () => {
    if (!SIGNING.loaded) await loadSigning();
    if (!canSign()) throw new Error("This browser can't sign yet. Open Settings > Signing.");
    if (t.mode === "deploy" && !confirm(`This task finishes by itself. You are also signing what happens then:\n\n${planWords(acceptPlan(t.project), "auto")}`)) return;
    if (t.create_project && !confirm(`It also makes a new project folder called ${t.project}. Go on?`)) return;
    return api(`/api/tasks/${id}/confirm`, await signed(taskIntent(t, { agent: t.agent || "", model: t.want_model || "", machine: t.want_machine || "" })));
  });
  if ($("#rej")) $("#rej").onclick = () => confirm(unsigned ? "Reject this task? It never starts." : "Throw this task's branch away? Main stays as it is.")
    && act(async () => api(`/api/tasks/${id}/reject`, unsigned ? {} : await signed({ k: "reject", task: id, root: t.root || "" })));
  if ($("#stop")) $("#stop").onclick = () => act(() => api(`/api/tasks/${id}/stop`, {}));
  if ($("#dnow")) $("#dnow").onclick = () => confirm(`Run ${plan.command} in ${t.project} on ${t.machine || "a machine"} now?`) && act(async () =>
    api("/api/deploy", await signed({ k: "deploy", project: t.project, machine: t.machine || "", command: plan.command }, { project: t.project, machine: t.machine, task_id: id })));
  if ($("#send")) $("#send").onclick = () => $("#reply").value.trim() && act(async () => {
    const text = await sealText($("#reply").value);
    await api(`/api/tasks/${id}/message`, await signed({ k: "message", task: id, text, root: t.root || "" }, { text })); $("#reply").value = "";
  });
  if ($("#moveto")) $("#moveto").onchange = (e) => e.target.value && act(() => api(`/api/tasks/${id}/move`, { to: e.target.value }));
  const setLabels = (tags) => act(async () => { const r = await api(`/api/tasks/${id}/tags`, { tags }); r.labels.forEach((l) => { LABELS[l] = LABELS[l] || "grey"; }); });
  $("#panel").querySelectorAll("[data-unlabel]").forEach((b) => (b.onclick = () => setLabels((t.tags || []).filter((l) => l !== b.dataset.unlabel))));
  if ($("#addlabel")) {
    const add = () => { const v = $("#addlabel").value.trim(); if (v) setLabels([...(t.tags || []), v]); };
    $("#addlabel").onkeydown = (e) => { if (e.key === "Enter") { e.preventDefault(); add(); } };
    // picked from the list of labels you already have
    $("#addlabel").oninput = (e) => { if (e.inputType === "insertReplacementText" || (!e.inputType && e.target.value in LABELS)) add(); };
  }
  if ($("#mach")) {
    api("/api/machines").then((ms) => {
      $("#mach").innerHTML += ms.filter((m) => m.name !== t.machine).map((m) => `<option value="${esc(m.name)}">${esc(m.name)}${m.online ? "" : " (offline)"}</option>`).join("");
    }).catch(() => {});
    const started = !!(t.branch || t.session_id);
    $("#mach").onchange = (e) => {
      const to = e.target.value; if (!to) return;
      if (!started) return act(async () => api(`/api/tasks/${id}/machine`, await signed(taskIntent(t, { machine: to, handoff: "" }), { machine: to })));
      $("#moveform").hidden = false; holdUntil = Date.now() + 5 * 60 * 1000;
      $("#mcancel").onclick = () => { $("#moveform").hidden = true; e.target.value = ""; holdUntil = 0; };
      $("#moveform").onsubmit = (ev) => { ev.preventDefault(); holdUntil = 0; act(async () => {
        const instruction = await sealText($("#minstr").value.trim());
        return api(`/api/tasks/${id}/machine`, await signed(taskIntent(t, { machine: to, handoff: instruction }), { machine: to, instruction }));
      }); };
    };
  }
}

// ---------------------------------------------------------------- machines

// A machine's hardware, as tiles: what it runs, its processor, memory and graphics.
const HW_ICON = {
  os: '<svg viewBox="0 0 20 20"><rect x="2.5" y="3.5" width="15" height="11" rx="1.2"/><path d="M2.5 7h15M7 17.5h6"/></svg>',
  cpu: '<svg viewBox="0 0 20 20"><rect x="5" y="5" width="10" height="10" rx="1"/><rect x="8" y="8" width="4" height="4"/><path d="M8 2.5V5M12 2.5V5M8 15v2.5M12 15v2.5M2.5 8H5M2.5 12H5M15 8h2.5M15 12h2.5"/></svg>',
  ram: '<svg viewBox="0 0 20 20"><rect x="2.5" y="6" width="15" height="7.5" rx="1"/><path d="M6 9h1.5M9.25 9h1.5M12.5 9H14M5 13.5V16M9 13.5V16M11 13.5V16M15 13.5V16"/></svg>',
  gpu: '<svg viewBox="0 0 20 20"><rect x="2.5" y="5" width="15" height="9" rx="1"/><circle cx="12.5" cy="9.5" r="2.4"/><path d="M5.5 8h2.5M5.5 11h2.5M4 14v2.5h5V14"/></svg>',
};
// Brand marks for machine tags (Simple Icons, CC0; Omarchy's mark from its own MIT-licensed icon font; Windows drawn as four panes). Names and logos belong to their owners.
const BRAND = {"omarchy":"M1.64 22.35H12.86V24.0H0.0V0.0H24.0V24.0H14.67V22.35H22.35V1.64H1.64ZM20.71 20.71H3.28V3.28H12.91V4.92H4.92V19.07H19.07V4.92H17.25V3.28H20.71ZM11.03 20.71H12.86V22.35H11.03ZM11.08 1.64H12.91V3.28H11.08ZM0.0 11.08H4.92V12.91H0.0Z","apple":"M12.152 6.896c-.948 0-2.415-1.078-3.96-1.04-2.04.027-3.91 1.183-4.961 3.014-2.117 3.675-.546 9.103 1.519 12.09 1.013 1.454 2.208 3.09 3.792 3.039 1.52-.065 2.09-.987 3.935-.987 1.831 0 2.35.987 3.96.948 1.637-.026 2.676-1.48 3.676-2.948 1.156-1.688 1.636-3.325 1.662-3.415-.039-.013-3.182-1.221-3.22-4.857-.026-3.04 2.48-4.494 2.597-4.559-1.429-2.09-3.623-2.324-4.39-2.376-2-.156-3.675 1.09-4.61 1.09zM15.53 3.83c.843-1.012 1.4-2.427 1.245-3.83-1.207.052-2.662.805-3.532 1.818-.78.896-1.454 2.338-1.273 3.714 1.338.104 2.715-.688 3.559-1.701","nvidia":"M8.948 8.798v-1.43a6.7 6.7 0 0 1 .424-.018c3.922-.124 6.493 3.374 6.493 3.374s-2.774 3.851-5.75 3.851c-.398 0-.787-.062-1.158-.185v-4.346c1.528.185 1.837.857 2.747 2.385l2.04-1.714s-1.492-1.952-4-1.952a6.016 6.016 0 0 0-.796.035m0-4.735v2.138l.424-.027c5.45-.185 9.01 4.47 9.01 4.47s-4.08 4.964-8.33 4.964c-.37 0-.733-.035-1.095-.097v1.325c.3.035.61.062.91.062 3.957 0 6.82-2.023 9.593-4.408.459.371 2.34 1.263 2.73 1.652-2.633 2.208-8.772 3.984-12.253 3.984-.335 0-.653-.018-.971-.053v1.864H24V4.063zm0 10.326v1.131c-3.657-.654-4.673-4.46-4.673-4.46s1.758-1.944 4.673-2.262v1.237H8.94c-1.528-.186-2.73 1.245-2.73 1.245s.68 2.412 2.739 3.11M2.456 10.9s2.164-3.197 6.5-3.533V6.201C4.153 6.59 0 10.653 0 10.653s2.35 6.802 8.948 7.42v-1.237c-4.84-.6-6.492-5.936-6.492-5.936z","intel":"M20.42 7.345v9.18h1.651v-9.18zM0 7.475v1.737h1.737V7.474zm9.78.352v6.053c0 .513.044.945.13 1.292.087.34.235.618.44.828.203.21.475.359.803.451.334.093.754.136 1.255.136h.216v-1.533c-.24 0-.445-.012-.593-.037a.672.672 0 0 1-.39-.173.693.693 0 0 1-.173-.377 4.002 4.002 0 0 1-.037-.606v-2.182h1.193v-1.416h-1.193V7.827zm-3.505 2.312c-.396 0-.76.08-1.082.241-.327.161-.6.384-.822.668l-.087.117v-.902H2.658v6.256h1.639v-3.214c.018-.588.16-1.02.433-1.299.29-.297.642-.445 1.044-.445.476 0 .841.149 1.082.433.235.284.359.686.359 1.2v3.324h1.663V12.97c.006-.89-.229-1.595-.686-2.09-.458-.495-1.1-.742-1.917-.742zm10.065.006a3.252 3.252 0 0 0-2.306.946c-.29.29-.525.637-.692 1.033a3.145 3.145 0 0 0-.254 1.273c0 .452.08.878.241 1.274.161.395.39.742.674 1.032.284.29.637.526 1.045.693.408.173.86.26 1.342.26 1.397 0 2.262-.637 2.782-1.23l-1.187-.904c-.248.297-.841.699-1.583.699-.464 0-.847-.105-1.138-.321a1.588 1.588 0 0 1-.593-.872l-.019-.056h4.915v-.587c0-.451-.08-.872-.235-1.267a3.393 3.393 0 0 0-.661-1.033 3.013 3.013 0 0 0-1.02-.692 3.345 3.345 0 0 0-1.311-.248zm-16.297.118v6.256h1.651v-6.256zm16.278 1.286c1.132 0 1.664.797 1.664 1.255l-3.32.006c0-.458.525-1.255 1.656-1.261zm7.073 3.814a.606.606 0 0 0-.606.606.606.606 0 0 0 .606.606.606.606 0 0 0 .606-.606.606.606 0 0 0-.606-.606zm-.008.105a.5.5 0 0 1 .002 0 .5.5 0 0 1 .5.501.5.5 0 0 1-.5.5.5.5 0 0 1-.5-.5.5.5 0 0 1 .498-.5zm-.233.155v.699h.13v-.285h.093l.173.285h.136l-.18-.297a.191.191 0 0 0 .118-.056c.03-.03.05-.074.05-.136 0-.068-.02-.117-.063-.154-.037-.038-.105-.056-.185-.056zm.13.099h.154c.019 0 .037.006.056.012a.064.064 0 0 1 .037.031c.013.013.012.031.012.056a.124.124 0 0 1-.012.055.164.164 0 0 1-.037.031c-.019.006-.037.013-.056.013h-.154Z","amd":"M18.324 9.137l1.559 1.56h2.556v2.557L24 14.814V9.137zM2 9.52l-2 4.96h1.309l.37-.982H3.9l.408.982h1.338L3.432 9.52zm4.209 0v4.955h1.238v-3.092l1.338 1.562h.188l1.338-1.556v3.091h1.238V9.52H10.47l-1.592 1.845L7.287 9.52zm6.283 0v4.96h2.057c1.979 0 2.88-1.046 2.88-2.472 0-1.36-.937-2.488-2.747-2.488zm1.237.91h.792c1.17 0 1.63.711 1.63 1.57 0 .728-.372 1.572-1.616 1.572h-.806zm-10.985.273l.791 1.932H2.008zm17.137.307l-1.604 1.603v2.25h2.246l1.604-1.607h-2.246z","linux":"M12.504 0c-.155 0-.315.008-.48.021-4.226.333-3.105 4.807-3.17 6.298-.076 1.092-.3 1.953-1.05 3.02-.885 1.051-2.127 2.75-2.716 4.521-.278.832-.41 1.684-.287 2.489a.424.424 0 00-.11.135c-.26.268-.45.6-.663.839-.199.199-.485.267-.797.4-.313.136-.658.269-.864.68-.09.189-.136.394-.132.602 0 .199.027.4.055.536.058.399.116.728.04.97-.249.68-.28 1.145-.106 1.484.174.334.535.47.94.601.81.2 1.91.135 2.774.6.926.466 1.866.67 2.616.47.526-.116.97-.464 1.208-.946.587-.003 1.23-.269 2.26-.334.699-.058 1.574.267 2.577.2.025.134.063.198.114.333l.003.003c.391.778 1.113 1.132 1.884 1.071.771-.06 1.592-.536 2.257-1.306.631-.765 1.683-1.084 2.378-1.503.348-.199.629-.469.649-.853.023-.4-.2-.811-.714-1.376v-.097l-.003-.003c-.17-.2-.25-.535-.338-.926-.085-.401-.182-.786-.492-1.046h-.003c-.059-.054-.123-.067-.188-.135a.357.357 0 00-.19-.064c.431-1.278.264-2.55-.173-3.694-.533-1.41-1.465-2.638-2.175-3.483-.796-1.005-1.576-1.957-1.56-3.368.026-2.152.236-6.133-3.544-6.139zm.529 3.405h.013c.213 0 .396.062.584.198.19.135.33.332.438.533.105.259.158.459.166.724 0-.02.006-.04.006-.06v.105a.086.086 0 01-.004-.021l-.004-.024a1.807 1.807 0 01-.15.706.953.953 0 01-.213.335.71.71 0 00-.088-.042c-.104-.045-.198-.064-.284-.133a1.312 1.312 0 00-.22-.066c.05-.06.146-.133.183-.198.053-.128.082-.264.088-.402v-.02a1.21 1.21 0 00-.061-.4c-.045-.134-.101-.2-.183-.333-.084-.066-.167-.132-.267-.132h-.016c-.093 0-.176.03-.262.132a.8.8 0 00-.205.334 1.18 1.18 0 00-.09.4v.019c.002.089.008.179.02.267-.193-.067-.438-.135-.607-.202a1.635 1.635 0 01-.018-.2v-.02a1.772 1.772 0 01.15-.768c.082-.22.232-.406.43-.533a.985.985 0 01.594-.2zm-2.962.059h.036c.142 0 .27.048.399.135.146.129.264.288.344.465.09.199.14.4.153.667v.004c.007.134.006.2-.002.266v.08c-.03.007-.056.018-.083.024-.152.055-.274.135-.393.2.012-.09.013-.18.003-.267v-.015c-.012-.133-.04-.2-.082-.333a.613.613 0 00-.166-.267.248.248 0 00-.183-.064h-.021c-.071.006-.13.04-.186.132a.552.552 0 00-.12.27.944.944 0 00-.023.33v.015c.012.135.037.2.08.334.046.134.098.2.166.268.01.009.02.018.034.024-.07.057-.117.07-.176.136a.304.304 0 01-.131.068 2.62 2.62 0 01-.275-.402 1.772 1.772 0 01-.155-.667 1.759 1.759 0 01.08-.668 1.43 1.43 0 01.283-.535c.128-.133.26-.2.418-.2zm1.37 1.706c.332 0 .733.065 1.216.399.293.2.523.269 1.052.468h.003c.255.136.405.266.478.399v-.131a.571.571 0 01.016.47c-.123.31-.516.643-1.063.842v.002c-.268.135-.501.333-.775.465-.276.135-.588.292-1.012.267a1.139 1.139 0 01-.448-.067 3.566 3.566 0 01-.322-.198c-.195-.135-.363-.332-.612-.465v-.005h-.005c-.4-.246-.616-.512-.686-.71-.07-.268-.005-.47.193-.6.224-.135.38-.271.483-.336.104-.074.143-.102.176-.131h.002v-.003c.169-.202.436-.47.839-.601.139-.036.294-.065.466-.065zm2.8 2.142c.358 1.417 1.196 3.475 1.735 4.473.286.534.855 1.659 1.102 3.024.156-.005.33.018.513.064.646-1.671-.546-3.467-1.089-3.966-.22-.2-.232-.335-.123-.335.59.534 1.365 1.572 1.646 2.757.13.535.16 1.104.021 1.67.067.028.135.06.205.067 1.032.534 1.413.938 1.23 1.537v-.043c-.06-.003-.12 0-.18 0h-.016c.151-.467-.182-.825-1.065-1.224-.915-.4-1.646-.336-1.77.465-.008.043-.013.066-.018.135-.068.023-.139.053-.209.064-.43.268-.662.669-.793 1.187-.13.533-.17 1.156-.205 1.869v.003c-.02.334-.17.838-.319 1.35-1.5 1.072-3.58 1.538-5.348.334a2.645 2.645 0 00-.402-.533 1.45 1.45 0 00-.275-.333c.182 0 .338-.03.465-.067a.615.615 0 00.314-.334c.108-.267 0-.697-.345-1.163-.345-.467-.931-.995-1.788-1.521-.63-.4-.986-.87-1.15-1.396-.165-.534-.143-1.085-.015-1.645.245-1.07.873-2.11 1.274-2.763.107-.065.037.135-.408.974-.396.751-1.14 2.497-.122 3.854a8.123 8.123 0 01.647-2.876c.564-1.278 1.743-3.504 1.836-5.268.048.036.217.135.289.202.218.133.38.333.59.465.21.201.477.335.876.335.039.003.075.006.11.006.412 0 .73-.134.997-.268.29-.134.52-.334.74-.4h.005c.467-.135.835-.402 1.044-.7zm2.185 8.958c.037.6.343 1.245.882 1.377.588.134 1.434-.333 1.791-.765l.211-.01c.315-.007.577.01.847.268l.003.003c.208.199.305.53.391.876.085.4.154.78.409 1.066.486.527.645.906.636 1.14l.003-.007v.018l-.003-.012c-.015.262-.185.396-.498.595-.63.401-1.746.712-2.457 1.57-.618.737-1.37 1.14-2.036 1.191-.664.053-1.237-.2-1.574-.898l-.005-.003c-.21-.4-.12-1.025.056-1.69.176-.668.428-1.344.463-1.897.037-.714.076-1.335.195-1.814.12-.465.308-.797.641-.984l.045-.022zm-10.814.049h.01c.053 0 .105.005.157.014.376.055.706.333 1.023.752l.91 1.664.003.003c.243.533.754 1.064 1.189 1.637.434.598.77 1.131.729 1.57v.006c-.057.744-.48 1.148-1.125 1.294-.645.135-1.52.002-2.395-.464-.968-.536-2.118-.469-2.857-.602-.369-.066-.61-.2-.723-.4-.11-.2-.113-.602.123-1.23v-.004l.002-.003c.117-.334.03-.752-.027-1.118-.055-.401-.083-.71.043-.94.16-.334.396-.4.69-.533.294-.135.64-.202.915-.47h.002v-.002c.256-.268.445-.601.668-.838.19-.201.38-.336.663-.336zm7.159-9.074c-.435.201-.945.535-1.488.535-.542 0-.97-.267-1.28-.466-.154-.134-.28-.268-.373-.335-.164-.134-.144-.333-.074-.333.109.016.129.134.199.2.096.066.215.2.36.333.292.2.68.467 1.167.467.485 0 1.053-.267 1.398-.466.195-.135.445-.334.648-.467.156-.136.149-.267.279-.267.128.016.034.134-.147.332a8.097 8.097 0 01-.69.468zm-1.082-1.583V5.64c-.006-.02.013-.042.029-.05.074-.043.18-.027.26.004.063 0 .16.067.15.135-.006.049-.085.066-.135.066-.055 0-.092-.043-.141-.068-.052-.018-.146-.008-.163-.065zm-.551 0c-.02.058-.113.049-.166.066-.047.025-.086.068-.14.068-.05 0-.13-.02-.136-.068-.01-.066.088-.133.15-.133.08-.031.184-.047.259-.005.019.009.036.03.03.05v.02h.003z","archlinux":"M11.39.605C10.376 3.092 9.764 4.72 8.635 7.132c.693.734 1.543 1.589 2.923 2.554-1.484-.61-2.496-1.224-3.252-1.86C6.86 10.842 4.596 15.138 0 23.395c3.612-2.085 6.412-3.37 9.021-3.862a6.61 6.61 0 01-.171-1.547l.003-.115c.058-2.315 1.261-4.095 2.687-3.973 1.426.12 2.534 2.096 2.478 4.409a6.52 6.52 0 01-.146 1.243c2.58.505 5.352 1.787 8.914 3.844-.702-1.293-1.33-2.459-1.929-3.57-.943-.73-1.926-1.682-3.933-2.713 1.38.359 2.367.772 3.137 1.234-6.09-11.334-6.582-12.84-8.67-17.74zM22.898 21.36v-.623h-.234v-.084h.562v.084h-.234v.623h.331v-.707h.142l.167.5.034.107a2.26 2.26 0 01.038-.114l.17-.493H24v.707h-.091v-.593l-.206.593h-.084l-.205-.602v.602h-.091","ubuntu":"M17.61.455a3.41 3.41 0 0 0-3.41 3.41 3.41 3.41 0 0 0 3.41 3.41 3.41 3.41 0 0 0 3.41-3.41 3.41 3.41 0 0 0-3.41-3.41zM12.92.8C8.923.777 5.137 2.941 3.148 6.451a4.5 4.5 0 0 1 .26-.007 4.92 4.92 0 0 1 2.585.737A8.316 8.316 0 0 1 12.688 3.6 4.944 4.944 0 0 1 13.723.834 11.008 11.008 0 0 0 12.92.8zm9.226 4.994a4.915 4.915 0 0 1-1.918 2.246 8.36 8.36 0 0 1-.273 8.303 4.89 4.89 0 0 1 1.632 2.54 11.156 11.156 0 0 0 .559-13.089zM3.41 7.932A3.41 3.41 0 0 0 0 11.342a3.41 3.41 0 0 0 3.41 3.409 3.41 3.41 0 0 0 3.41-3.41 3.41 3.41 0 0 0-3.41-3.41zm2.027 7.866a4.908 4.908 0 0 1-2.915.358 11.1 11.1 0 0 0 7.991 6.698 11.234 11.234 0 0 0 2.422.249 4.879 4.879 0 0 1-.999-2.85 8.484 8.484 0 0 1-.836-.136 8.304 8.304 0 0 1-5.663-4.32zm11.405.928a3.41 3.41 0 0 0-3.41 3.41 3.41 3.41 0 0 0 3.41 3.41 3.41 3.41 0 0 0 3.41-3.41 3.41 3.41 0 0 0-3.41-3.41z","raspberrypi":"m19.8955 10.8961-.1726-.3028c.0068-2.1746-1.0022-3.061-2.1788-3.7348.356-.0938.7237-.1711.8245-.6182.6118-.1566.7397-.4398.8011-.7398.16-.1066.6955-.4061.6394-.9211.2998-.2069.4669-.4725.3819-.8487.3222-.3515.407-.6419.2702-.9096.3868-.4805.2152-.7295.05-.9817.2897-.5254.0341-1.0887-.7758-.9944-.3221-.4733-1.0244-.3659-1.133-.3637-.1215-.1519-.2819-.2821-.7755-.219-.3197-.2851-.6771-.2364-1.0458-.0964-.4378-.3403-.7275-.0675-1.0584.0356-.53-.1706-.6513.0631-.9117.1583-.5781-.1203-.7538.1416-1.0309.4182l-.3224-.0063c-.8719.5061-1.305 1.5366-1.4585 2.0664-.1536-.5299-.5858-1.5604-1.4575-2.0664l-.3223.0063C9.942.5014 9.7663.2394 9.1883.3597 8.9279.2646 8.807.0309 8.2766.2015c-.2172-.0677-.417-.2084-.6522-.2012l.0004.0002C7.5017.0041 7.369.049 7.2185.166c-.3688-.1401-.7262-.1887-1.0459.0964-.4936-.0631-.654.0671-.7756.219C5.2887.4791 4.5862.3717 4.264.845c-.8096-.0943-1.0655.4691-.7756.9944-.1653.2521-.3366.5013.05.9819-.1367.2677-.0519.5581.2703.9096-.085.3763.0822.6418.3819.8487-.0561.515.4795.8144.6394.9211.0614.3001.1894.5832.8011.7398.1008.4472.4685.5244.8245.6183-1.1766.6737-2.1856 1.56-2.1788 3.7348l-.1724.3028c-1.3491.8082-2.5629 3.4056-.6648 5.5167.124.6609.3319 1.1355.5171 1.6609.2769 2.117 2.0841 3.1082 2.5608 3.2255.6984.524 1.4423 1.0212 2.449 1.3696.949.964 1.977 1.3314 3.0107 1.3308.0152 0 .0306.0002.0457 0 1.0337.0006 2.0618-.3668 3.0107-1.3308 1.0067-.3483 1.7506-.8456 2.4491-1.3696.4766-.1173 2.2838-1.1085 2.5607-3.2255.1851-.5253.3931-1 .517-1.6609 1.8981-2.1113.6843-4.7089-.6649-5.517zm-1.0386-.3715c-.0704.8759-4.6354-3.0504-3.8472-3.1808 2.1391-.3558 3.9191.896 3.8472 3.1808zm-2.0155 4.3649c-1.1481.7409-2.8025.2626-3.6953-1.0681-.8928-1.3306-.6858-3.0101.4623-3.7509 1.1481-.7409 2.8025-.2627 3.6953 1.068.8927 1.3307.6858 3.0101-.4623 3.751zM13.6591 1.3721c.0396.1967.0843.321.1354.3577.2537-.272.4611-.5506.7878-.8123.0011.1537-.0776.3205.1169.4425.1752-.2356.4119-.4459.7263-.6244-.1514.2611-.026.3404.0554.4486.24-.2059.4681-.4144.9109-.5759-.121.1474-.2902.2914-.1108.4607.2473-.1544.496-.3086 1.0833-.4183-.1323.1475-.4059.295-.2401.4426.3104-.1186.6539-.2047 1.034-.2546-.182.1496-.3337.2963-.1846.4122.3323-.1022.7899-.2398 1.2372-.1212l-.2832.2849c-.0314.0382.6623.0297 1.1202.0364-.167.2321-.3375.4562-.437.8548.0454.0459.2723.0204.4862 0-.2194.4618-.6004.5783-.6893.776.134.1015.32.075.5232.006-.158.3254-.4892.5484-.7509.8123.0662.047.1818.075.4555.0425-.2418.257-.5339.492-.8802.7032.0614.0708.2722.0681.4678.0727-.3136.3069-.7173.466-1.0955.6668.1885.1288.3234.0988.4678.097-.2676.2198-.7225.3342-1.1448.4668.0803.1249.1607.1589.3324.194-.447.2473-1.0873.1343-1.2679.2607.0435.1243.1665.2053.3139.2728-.7197.0418-2.6879-.0262-3.0652-1.5156.7367-.8094 2.0813-1.7593 4.394-2.934-1.7994.6022-3.4229 1.405-4.7817 2.5096-1.5978-.7436-.4965-2.6197.283-3.3645zm-1.6126 5.3718c1.1329-.0123 2.5356.8325 2.53 1.6286-.005.7027-.9851 1.2715-2.5213 1.2607-1.5043-.0177-2.5172-.7148-2.5137-1.3957.003-.5603 1.2282-1.5263 2.505-1.4936zm-5.7646-.6006c.1717-.0351.252-.0692.3323-.194-.4223-.1327-.8772-.247-1.1448-.4668.1444.0018.2792.0318.4678-.097-.3783-.2008-.782-.3599-1.0956-.6668.1955-.0048.4064-.002.4677-.0728-.3462-.2113-.6383-.4463-.8801-.7033.2738.0325.3893.0045.4555-.0425-.2617-.264-.593-.487-.7509-.8123.2032.069.3892.0954.5232-.006-.089-.1977-.47-.3142-.6894-.776.214.0204.4409.0459.4863 0-.0994-.3985-.2698-.6226-.4369-.8547.4579-.0067 1.1516.0018 1.1202-.0364l-.2831-.2849c.4472-.1186.9049.019 1.2371.1213.1492-.1159-.0026-.2626-.1847-.4123.3801.05.7236.1361 1.034.2547.1659-.1476-.1076-.2951-.24-.4426.5872.1097.8361.2639 1.0833.4183.1794-.1694.0103-.3133-.1108-.4607.4428.1615.6709.37.911.5759.0814-.1082.2068-.1875.0554-.4486.3143.1785.5511.3888.7263.6244.1945-.122.1159-.2888.1169-.4426.3267.2618.534.5404.7879.8124.0511-.0366.0959-.161.1354-.3577.7794.7448 1.8807 2.6208.2831 3.3646-1.3589-1.1039-2.9817-1.9064-4.78-2.5086 2.3115 1.174 3.6556 2.1239 4.392 2.9328-.3773 1.4895-2.3455 1.5575-3.0651 1.5157.1473-.0676.2703-.1485.3139-.2728-.1806-.1264-.8209-.0134-1.2679-.2607zm2.8175 1.1334c.7881.1304-3.7769 4.0567-3.8472 3.1809-.0719-2.2846 1.7079-3.5367 3.8472-3.1809zm-4.847 8.7567c-1.1094-.8789-1.4668-3.4529.5901-4.6097 1.2394-.3273.4184 5.051-.5901 4.6097zm4.2656 4.5989c-.6257.3719-2.1452.2187-3.2252-1.3095-.7283-1.2823-.6345-2.5872-.123-2.9705.7648-.4589 1.9464.1609 2.8559 1.2003.7923.9405 1.1536 2.5927.4923 3.0797zm-1.2415-5.6086c-1.1481-.7409-1.3551-2.4203-.4623-3.7511.8928-1.3307 2.5472-1.8089 3.6952-1.068 1.1481.7409 1.3551 2.4203.4623 3.7509-.8926 1.3308-2.5471 1.809-3.6952 1.0682zm4.7948 8.2279c-1.3763.0584-2.7258-1.1105-2.7081-1.5157-.0206-.594 1.6758-1.0578 2.782-1.0306 1.1131-.0479 2.6068.3531 2.6097.8851.0184.5166-1.3547 1.6838-2.6836 1.6612zm2.7584-5.8578c.0081 1.3899-1.226 2.5225-2.7562 2.5299-1.5302.0073-2.7773-1.1135-2.7854-2.5033v-.0265c-.008-1.3899 1.2259-2.5226 2.7562-2.5299 1.5302-.0073 2.7773 1.1134 2.7853 2.5033a.7794.7794 0 0 1 .0001.0265zm3.855 2.0029c-1.186 1.6208-2.7916 1.684-3.3896 1.2325-.6255-.5811-.148-2.3854.7094-3.3747v-.0003c.9812-1.0912 2.0302-1.8037 2.7609-1.2469.4919.4828.7805 2.3008-.0807 3.3894zm1.0724-3.4301c-1.0086.4413-1.8298-4.9372-.5901-4.61 2.0568 1.1569 1.6994 3.731.5901 4.61zm-.0256-8.3279h.2985v-.5304h.2986c.1502 0 .2053.0624.2262.2052.0152.1088.0113.2395.0477.3253h.2984c-.0533-.0763-.0515-.2358-.0571-.3213-.0097-.1373-.0513-.2796-.1977-.3176v-.0037c.1502-.061.2149-.1807.2149-.341 0-.2048-.1539-.3738-.3974-.3738h-.732v1.3573zm.2985-1.1255h.3269c.1333 0 .2054.0573.2054.188 0 .1369-.0721.1942-.2054.1942H20.03v-.3822zm-1.0337.4633c0 .7009.5682 1.2694 1.2695 1.2694s1.2695-.5684 1.2695-1.2694c0-.7013-.5683-1.2697-1.2695-1.2697-.7013 0-1.2695.5684-1.2695 1.2697zm2.3275 0c0 .5845-.4737 1.058-1.058 1.058s-1.058-.4735-1.058-1.058c0-.5849.4737-1.058 1.058-1.058s1.058.4731 1.058 1.058z","windows":"M3 3h8.5v8.5H3zM12.5 3H21v8.5h-8.5zM3 12.5h8.5V21H3zM12.5 12.5H21V21h-8.5z"};
const TAG_BRAND = { apple: "apple", "apple-silicon": "apple", macos: "apple", mac: "apple", nvidia: "nvidia", cuda: "nvidia", intel: "intel",
  amd: "amd", linux: "linux", omarchy: "omarchy", arch: "archlinux", archlinux: "archlinux", ubuntu: "ubuntu", raspberrypi: "raspberrypi",
  "raspberry-pi": "raspberrypi", windows: "windows", win: "windows" };
function tagChip(l) {
  const b = TAG_BRAND[String(l).toLowerCase()];
  const icon = b ? `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="${BRAND[b]}"/></svg>`
    : String(l).toLowerCase() === "gpu" ? HW_ICON.gpu : "";
  return `<span class="chip tag${icon ? " has-icon" : ""}">${icon}${esc(l)}</span>`;
}

const PENCIL = '<svg viewBox="0 0 20 20" aria-hidden="true"><path d="M13.5 3.5l3 3L7 16H4v-3z"/><path d="M11.5 5.5l3 3"/></svg>';

function hwTiles(f) {
  const clean = (x) => String(x || "").replace(/\((R|TM|C)\)/gi, "").replace(/\s+CPU\b/i, "").replace(/\s+@.*$/, "")
    .replace(/\s+\d+-Core Processor$/i, "").replace(/\s+Processor$/i, "").replace(/\s+/g, " ").trim();
  const arch = { x86_64: "64-bit Intel/AMD", aarch64: "64-bit ARM", arm64: "64-bit ARM" }[f.arch] || f.arch || "";
  let cpu = clean(f.cpu), cpuSub = [];
  const gen = cpu.match(/^(\d+)(st|nd|rd|th) Gen (.*)$/i);
  if (gen) { cpu = gen[3]; cpuSub.push(`${gen[1]}${gen[2]} gen`); }
  if (f.cores) cpuSub.push(`${f.cores} cores`);
  const os = String(f.os_version || f.os || "").replace(/^Microsoft\s+/, "");
  const gpu = clean(f.gpu);
  const tiles = [
    ["os", "System", os, arch],
    ["cpu", "Processor", cpu, cpuSub.join(", ")],
    ["ram", "Memory", f.ram_gb ? `${Math.round(f.ram_gb)} GB` : "", ""],
    ["gpu", "Graphics", gpu, gpu && gpu === cpu ? "Built into the processor" : ""],
  ].filter((t) => t[2]);
  if (!tiles.length) return `<p class="spec">Hasn't reported its hardware yet.</p>`;
  return `<div class="hw">${tiles.map(([k, label, value, sub]) => `<div class="hw-tile"><span class="hw-icon" aria-hidden="true">${HW_ICON[k]}</span>
    <div><div class="hw-label">${label}</div><div class="hw-value" title="${esc(value)}">${esc(value)}</div>${sub ? `<div class="hw-sub">${esc(sub)}</div>` : ""}</div></div>`).join("")}</div>`;
}

// "in 2 h 10 min" / "Mon 14:00" for a reset time (ISO text or unix seconds)
function resetsIn(r) {
  if (r === null || r === undefined || r === "") return "";
  const t = typeof r === "number" ? r * 1000 : Date.parse(r);
  if (!t) return "";
  const s = (t - Date.now()) / 1000;
  if (s <= 0) return "resets now";
  if (s < 3600) return `resets in ${Math.max(1, Math.round(s / 60))} min`;
  if (s < 86400) return `resets in ${Math.floor(s / 3600)} h ${Math.round((s % 3600) / 60)} min`;
  return `resets ${new Date(t).toLocaleString([], { weekday: "short", hour: "2-digit", minute: "2-digit" })}`;
}
// One AI's limits: a bar per window showing what's left.
function limitRows(m, agent) {
  const a = ((m.limits || {}).agents || []).find((x) => x.agent === agent);
  if (!a) return "";
  const rows = (a.windows || []).map((w) => {
    const left = Math.round((1 - w.used) * 100);
    return `<div class="lim ${left <= 10 ? "low" : left <= 25 ? "warn" : ""}"><span class="lim-l">${esc(w.label)}</span>
      <span class="lim-bar" role="img" aria-label="${left}% left"><i style="width:${left}%"></i></span><span class="lim-t">${left}% left${resetsIn(w.resets_at) ? `, ${resetsIn(w.resets_at)}` : ""}</span></div>`;
  }).join("");
  return `<div class="lims">${a.plan ? `<div class="lim-plan">${esc(a.plan[0].toUpperCase() + a.plan.slice(1))} plan</div>` : ""}${rows}${a.note ? `<div class="lim-note">${esc(a.note)}</div>` : ""}</div>`;
}

async function viewMachines() {
  const [ms, dls] = await Promise.all([api("/api/machines"), fetch("/api/downloads").then((r) => r.json()).catch(() => [])]);
  lamps(ms);
  $("#main").innerHTML = `<div class="pagehead"><h2>Machines</h2><span class="grow"></span><button id="pair" class="primary">Add a machine</button></div><div id="paircode"></div>
  <div class="machines">${ms.map((m) => {
    const f = m.facts || {};
    const extra = [f.hostname && f.hostname !== m.name ? `Computer name ${f.hostname}` : "", f.max_parallel ? `Runs up to ${f.max_parallel} tasks at once` : "",
      (f.projects || []).length ? `${f.projects.length} projects` : ""].filter(Boolean);
    return `<section class="machine ${m.online ? "" : "off"}">
      <div class="head"><span class="lamp ${m.online ? "on" : "off"}"><i></i>${esc(m.name)}</span>
        <button class="quiet rename" data-rename="${esc(m.name)}" title="Rename ${esc(m.name)}" aria-label="Rename ${esc(m.name)}">${PENCIL}</button>
        <span class="seen">${m.online ? "Online" : `Offline, last seen ${ago(m.last_seen) || "never"}`}</span></div>
      ${hwTiles(f)}
      ${extra.length ? `<div class="hw-extra">${extra.map((x) => `<span>${esc(x)}</span>`).join("")}</div>` : ""}
      ${(f.agents || []).length ? `<table class="agents"><thead><tr><th>Agent</th><th>Model it uses <span class="ver">(click to choose)</span></th></tr></thead><tbody>
        ${f.agents.map((a) => {
          const pref = (m.prefs || {}).models?.[a.id], cur = pref || a.default_model, isDef = (m.prefs || {}).agent === a.id;
          return `<tr><td><b>${esc(a.id)}</b>${f.agents.length > 1 ? (isDef ? ` <span class="chip def">Default</span>` : ` <button class="quiet usedef" data-m="${esc(m.name)}" data-agent="${esc(a.id)}">Make default</button>`) : ""}
            <div class="ver">${esc(a.version)}</div>${a.control === "reduced" ? `<div class="reduced">Sandbox only, no approvals</div>` : ""}</td>
          <td>${(a.models || []).map((x) => `<button class="chip pick ${x === cur ? "def" : ""}" data-m="${esc(m.name)}" data-agent="${esc(a.id)}" data-model="${esc(x)}" aria-pressed="${x === cur}"
              title="${x === cur ? "Used when a task doesn't name a model" : `Use ${esc(x)} on ${esc(m.name)}`}">${esc(x)}</button>`).join("") || `<span class="ver">Agent default</span>`}
            ${pref ? `<button class="quiet reset" data-m="${esc(m.name)}" data-agent="${esc(a.id)}" title="Back to ${esc(a.default_model || "the agent's own default")}">Reset</button>` : ""}</td></tr>
          ${limitRows(m, a.id) ? `<tr class="limrow"><td colspan="2">${limitRows(m, a.id)}</td></tr>` : ""}`;
        }).join("")}
        </tbody></table>` : `<p class="spec">No agents installed.</p>`}
      ${(m.running || []).length ? `<div class="running"><b>Working on</b>${m.running.map((r) =>
        `<a href="#/task/${r.id}">${esc(r.title)} <span class="ag">${esc(agentModel(r.agent, r.model))}</span></a>`).join("")}</div>` : ""}
      <div class="tags">${(f.labels || []).map(tagChip).join("")}</div>
      ${(() => {
        // the runner's version: newest, or an Update button when this hub has a newer build for it
        const d = dls.find((x) => x.target === f.target);
        // newer = the runner's own code differs (hub-only changes don't count); older runners only had a build hash
        const old = d && (f.runner_code ? (d.runner_code && d.runner_code !== f.runner_code) : (f.build && d.build && d.build !== f.build));
        const ver = f.runner_code ? `Lanely runner ${esc(f.runner_version || "")} (${esc(f.runner_code)}${f.runner_built ? `, built ${esc(f.runner_built)}` : ""})`
          : f.build ? `Lanely runner ${esc(f.runner_version || "")} (build ${esc(f.build)})` : "Lanely runner, too old to tell its version";
        const res = m.update_result;
        const checked = (m.limits || {}).fetched_at;
        return `<div class="mfoot">
          <span title="${old ? `This hub has ${esc(d.runner_version || "")} (${esc(d.runner_code || d.build)}${d.runner_built ? `, built ${esc(d.runner_built)}` : ""})` : "The newest runner this hub has"}">${ver}</span>
          ${old ? `<span class="upd">Update available</span>` : f.build ? `<span>Up to date</span>` : ""}
          ${old && m.online ? `<button class="primary small" data-upd="${esc(m.name)}">Update</button>` : ""}
          ${res ? `<span class="${res.ok ? "" : "err"}">${esc(res.ok && !old ? "Updated" : res.message)}</span>` : ""}
          <span class="grow"></span>
          ${checked ? `<span>Limits checked ${ago(checked)}</span>` : ""}${m.online ? `<button class="quiet small" data-lim="${esc(m.name)}">Check limits</button>` : ""}
          <button class="quiet small danger" data-remove="${esc(m.name)}">Remove</button>
        </div>`;
      })()}
    </section>`;
  }).join("") || `<p>No machines yet. Add one: the hub shows a code, and you run one command on that machine.</p>`}</div>`;
  $("#main").querySelectorAll("[data-remove]").forEach((b) => (b.onclick = async () => {
    const n = b.dataset.remove;
    if (!confirm(`Remove ${n}? It can't connect any more, and its tasks keep their history. To use it again, add it again with a new pairing code.`)) return;
    try { await api(`/api/machines/${encodeURIComponent(n)}/remove`, {}); refresh(); } catch (e) { alert(e.message); }
  }));
  $("#main").querySelectorAll("[data-lim]").forEach((b) => (b.onclick = async () => {
    b.textContent = "Checking..."; b.disabled = true;
    try { await api(`/api/machines/${encodeURIComponent(b.dataset.lim)}/limits`, {}); } catch (e) { alert(e.message); }
  }));
  $("#main").querySelectorAll("[data-upd]").forEach((b) => (b.onclick = async () => {
    if (!confirm(`Update ${b.dataset.upd}? Its runner downloads the new version from this hub and restarts (a few seconds).`)) return;
    b.textContent = "Updating..."; b.disabled = true;
    try {
      const m = ms.find((x) => x.name === b.dataset.upd), d = dls.find((x) => x.target === ((m || {}).facts || {}).target) || {};
      await api(`/api/machines/${encodeURIComponent(b.dataset.upd)}/update`, await signed({ k: "update", machine: b.dataset.upd, sha256: d.sha256 || "" }));
    } catch (e) { alert(e.message); b.textContent = "Update"; b.disabled = false; }
  }));
  // Defaults: which model an AI uses on this machine, and which AI it uses, when a task doesn't say.
  const setDef = (b, body) => api(`/api/machines/${encodeURIComponent(b.dataset.m)}/defaults`, body).then(() => refresh(), (e) => alert(e.message));
  $("#main").querySelectorAll(".chip.pick").forEach((b) => (b.onclick = () => setDef(b, { model: b.dataset.model, model_agent: b.dataset.agent })));
  $("#main").querySelectorAll(".reset").forEach((b) => (b.onclick = () => setDef(b, { model: "", model_agent: b.dataset.agent })));
  $("#main").querySelectorAll(".usedef").forEach((b) => (b.onclick = () => setDef(b, { agent: b.dataset.agent })));
  // Rename: the name turns into a field; Enter saves, Escape cancels.
  $("#main").querySelectorAll("[data-rename]").forEach((b) => (b.onclick = () => {
    const old = b.dataset.rename, head = b.closest(".head");
    holdUntil = Date.now() + 5 * 60 * 1000;
    head.innerHTML = `<form class="rename-form"><input value="${esc(old)}" maxlength="40" aria-label="New name for ${esc(old)}" spellcheck="false">
      <button class="primary" type="submit">Save</button><button type="button" class="quiet">Cancel</button><span class="err"></span></form>`;
    const f = head.querySelector("form"), input = f.querySelector("input");
    input.focus(); input.select();
    const done = () => { holdUntil = 0; refresh(); };
    f.querySelector("button[type=button]").onclick = done;
    input.onkeydown = (e) => { if (e.key === "Escape") done(); };
    f.onsubmit = async (e) => {
      e.preventDefault();
      try {
        const name = input.value.trim().toLowerCase().replace(/[^a-z0-9_-]/g, "-").replace(/^-+|-+$/g, "");
        await api(`/api/machines/${encodeURIComponent(old)}/rename`, await signed({ k: "rename", machine: old, to: name }, { name })); done();
      }
      catch (err) { f.querySelector(".err").textContent = err.message; }
    };
  }));
  $("#pair").onclick = async () => {
    const r = await api("/api/machines/pair-code", {});
    holdUntil = Date.now() + 10 * 60 * 1000;
    const dl = await fetch("/api/downloads").then((x) => x.json()).catch(() => []);
    const ua = navigator.userAgent;
    // pick the system first; then its download and the one command to run
    const OSES = [["windows", "Windows", "windows"], ["macos", "macOS", "apple"], ["linux", "Linux", "linux"]];
    const CHIP = { "macos-aarch64": "Apple silicon (M1 and newer)", "macos-x86_64": "Intel Mac", "linux-x86_64": "Intel or AMD", "linux-aarch64": "ARM (Raspberry Pi and others)", "windows-x86_64": "64-bit" };
    let os = /Windows/.test(ua) ? "windows" : /Mac OS/.test(ua) ? "macos" : /Linux/.test(ua) ? "linux" : "windows";
    let arch = "", auto = true;
    const mb = (n) => `${Math.round(n / 1048576)} MB`;
    const run = (d) => {
      const tail = `join ${r.hub} ${r.code}${auto ? " --startup" : ""}`;
      return d.os === "windows" ? `cd ~\\Downloads; .\\${d.file} ${tail}`
        : d.os === "macos" ? `cd ~/Downloads && xattr -d com.apple.quarantine ${d.file}; chmod +x ${d.file} && ./${d.file} ${tail}`
        : `cd ~/Downloads && chmod +x ${d.file} && ./${d.file} ${tail}`;
    };
    const draw = () => {
      const usual = os === "macos" ? "aarch64" : "x86_64";
      const mine = dl.filter((d) => d.os === os).sort((a, b) => (b.arch === usual) - (a.arch === usual));
      const d = mine.find((x) => x.arch === arch) || mine.find((x) => x.arch === usual) || mine[0];
      const label = OSES.find((o) => o[0] === os)[1];
      $("#paircode").innerHTML = `<div class="pair steps">
        <p>Pairing code <span class="code">${esc(r.code)}</span> works once, for 10 minutes.</p>
        <ol>
          <li><b>Which system does that machine run?</b>
            <div class="os-pick" role="group" aria-label="System">${OSES.map(([k, t, b]) => `<button type="button" data-os="${k}" class="${k === os ? "on" : ""}" aria-pressed="${k === os}">
              <svg viewBox="0 0 24 24" aria-hidden="true"><path d="${BRAND[b]}"/></svg>${t}</button>`).join("")}</div></li>
          ${d ? `<li><b>Download Lanely for ${label}.</b>
            ${mine.length > 1 ? `<div class="arch-pick" role="group" aria-label="Processor">${mine.map((x) => `<button type="button" data-arch="${esc(x.arch)}" class="${x === d ? "on" : ""}" aria-pressed="${x === d}">${esc(CHIP[x.target] || x.arch)}</button>`).join("")}</div>` : ""}
            <div class="dl"><a class="btn-dl primary" href="${esc(d.get || d.url)}" ${d.from_github ? `target="_blank" rel="noopener"` : "download"}>Download for ${label} <small>${d.from_github ? "latest release on GitHub" : mb(d.size)}</small></a></div>
            <p class="spec">One file, nothing to install: <code>${esc(d.file)}</code>.</p></li>
          <li><b>Run this on that machine</b>, in ${os === "windows" ? "PowerShell" : "a terminal"}:
            <div class="cmd"><code id="paircmd">${esc(run(d))}</code><button type="button" id="copycmd">Copy</button></div>
            <label class="check"><input type="checkbox" id="autostart" ${auto ? "checked" : ""}> Keep it running in the background, and start it again when I sign in to that computer</label>
            <p class="spec">${auto ? "Lanely moves itself to its own folder and runs without a window, so you can close the terminal and delete the download. Turn it off later with <code>lanely startup off</code>."
              : "It runs in that window: keep it open. Start it again later with the same file and <code>runner</code>."}
              Saved the file somewhere else than Downloads? Change the first part. It uses your projects folder (Development, dev, code or projects in your home folder); add <code>--projects &lt;folder&gt;</code> to pick another.</p></li>
          <li><b>The machine shows up here</b> when it connects, with the AI tools it has.</li>`
          : `<li><p class="spec">This hub has no Lanely for ${label}. Ask whoever runs it for the <code>lanely</code> program, then run <code>${esc(`lanely join ${r.hub} ${r.code}${auto ? " --startup" : ""}`)}</code> on that machine.</p></li>`}
        </ol></div>`;
      $("#paircode").querySelectorAll("[data-os]").forEach((b) => (b.onclick = () => { os = b.dataset.os; arch = ""; draw(); }));
      $("#paircode").querySelectorAll("[data-arch]").forEach((b) => (b.onclick = () => { arch = b.dataset.arch; draw(); }));
      if ($("#autostart")) $("#autostart").onchange = (ev) => { auto = ev.target.checked; draw(); };
      if ($("#copycmd")) $("#copycmd").onclick = () => navigator.clipboard.writeText($("#paircmd").textContent)
        .then(() => { $("#copycmd").textContent = "Copied"; }, () => { $("#copycmd").textContent = "Select and copy it"; });
    };
    draw();
  };
}

// ---------------------------------------------------------------- settings (you, devices, sign-in, AI apps)

// An app's own address (it can carry an id), hidden until you press the eye
function appAddr(a) {
  if (!a.app || !a.label || a.label === a.app) return "";
  return ` <span class="app-addr"><span class="mask">••••••••</span><code class="full">${esc(a.app)}</code>
    <button type="button" class="eye" data-eye aria-label="Show the app's address" title="Show the app's address"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg></button></span>`;
}

const SETTING_CATS = [
  { k: "account", t: "Account", d: "You, signed-in devices, passkeys, GitHub and Google" },
  { k: "tasks", t: "Tasks", d: "What happens when you accept a task" },
  { k: "ai", t: "AI apps", d: "The MCP address, and apps that use your board" },
  { k: "signing", t: "Signing", d: "Only your own devices can start work on your machines" },
  { k: "notifications", t: "Notifications", d: "Pushes on this device, Discord and Telegram" },
  { k: "sidebar", t: "Side bar", d: "What your machines show in the side bar", wide: true },
  { k: "omarchy", t: "Omarchy", d: "Your board in the Omarchy bar" },
  { k: "updates", t: "Updates", d: "This board's version" },
];
const phoneWidth = () => matchMedia("(max-width: 760px)").matches;
function settingsCat() {
  const want = location.hash.split("/")[2] || "";
  const cats = SETTING_CATS.filter((c) => !(c.wide && phoneWidth()));
  return cats.some((c) => c.k === want) ? want : phoneWidth() ? "" : "account";
}
// Show one category (on a phone without one: just the menu)
function showSettingsCat() {
  const S = $("#settings");
  if (!S) return;
  const cat = settingsCat();
  const cats = SETTING_CATS.filter((c) => !(c.wide && phoneWidth()));
  $("#setnav").innerHTML = cats.map((c) => `<a href="#/settings/${c.k}" class="${c.k === cat ? "on" : ""}"${c.k === cat ? ' aria-current="page"' : ""}>
    <b>${esc(c.t)}</b><small>${esc(c.d)}</small></a>`).join("");
  const c0 = SETTING_CATS.find((x) => x.k === cat);
  S.querySelectorAll(":scope > section").forEach((sec) => {
    sec.hidden = sec.dataset.cat !== cat;
    // on a phone the page title already says it
    const h = sec.querySelector(":scope > h3");
    if (h) h.hidden = !!(c0 && phoneWidth() && h.textContent.trim() === c0.t);
  });
  const layout = $("#setlayout");
  layout.classList.toggle("menu-only", !cat);
  const c = SETTING_CATS.find((x) => x.k === cat);
  $("#settitle").innerHTML = cat && phoneWidth() ? `<a href="#/settings" class="set-back" aria-label="All settings">‹</a> ${esc(c.t)}` : "Settings";
}

async function viewSettings() {
  const me = await api("/api/me");
  api("/api/machines").then(lamps).catch(() => {});
  $("#main").innerHTML = `<div class="pagehead"><h2 id="settitle">Settings</h2></div><div class="set-layout" id="setlayout"><nav class="set-nav" id="setnav" aria-label="Settings"></nav>
    <div class="settings" id="settings">
    <section data-cat="account"><h3>You</h3>
      <div class="row"><span class="avatar">${esc(initial(me))}</span><div><b>${esc(displayName(me))}</b>
        <div class="spec">${me.name === "local" ? "Open on the hub's own computer, no sign-in needed." : `Signed in on ${esc(me.name)}`}</div></div>
        <span class="grow" style="flex:1"></span>${me.name === "local" ? "" : `<button id="signout">Sign out</button>`}</div></section>
    <section class="sb-section" data-cat="sidebar"><h3>Side bar</h3>
      <p class="spec" style="margin:0 0 10px">Choose what each machine shows under Your machines.</p>
      <div class="sb-set">
        <div class="sb-opts" id="sbopts">
          ${[["logo", "Logo of its system", "Windows, Apple, Omarchy, Linux"], ["status", "What it's doing", "Running, idle, or how long it's been offline"],
             ["ai", "AI and model", "e.g. claude opus"], ["os", "System name", "e.g. Windows 11, macOS 15"], ["count", "Number of tasks", "A small count beside the name"]]
            .map(([k, t, d]) => `<label class="sb-opt"><input type="checkbox" data-k="${k}" ${SIDEBAR[k] ? "checked" : ""}><span><b>${t}</b><small>${d}</small></span></label>`).join("")}
          <p class="note" id="sbsaved"></p>
        </div>
        <div class="sb-preview" aria-label="Preview"><div class="sb-preview-head">Preview</div><div class="side-like"><div class="lamps" id="sbprev"></div></div></div>
      </div></section>
    <section data-cat="tasks"><h3>When you accept a task</h3>
      <p class="spec" style="margin:0 0 10px">Choose what happens to the work. Each project can have its own choice; the others use All projects.</p>
      <label class="acc-proj">Project <select id="accproj"></select></label>
      <div class="sb-opts" id="accopts">
        <label class="sb-opt"><input type="radio" name="accm" value="main"><span><b>Merge into main</b><small>On the machine that did the work.</small></span></label>
        <div class="acc-after" id="accafter">
          <label class="sb-opt"><input type="checkbox" id="accpush"><span><b>Then push main to origin</b><small>Uses the git sign-in on that machine.</small></span></label>
          <label class="acc-cmd"><b>Then run</b><input id="acccmd" maxlength="500" placeholder="Nothing. For example ./deploy.sh or npm run deploy" spellcheck="false">
            <small>Runs in the project folder on that machine, only when files changed. The guardrails still apply.</small></label>
        </div>
        <label class="sb-opt"><input type="radio" name="accm" value="push_branch"><span><b>Push the branch</b><small>To the project's origin. You open the pull request yourself.</small></span></label>
        <label class="sb-opt"><input type="radio" name="accm" value="keep"><span><b>Keep the branch</b><small>Nothing is merged or pushed. You take it from there.</small></span></label>
        <div class="row"><button id="accsave" class="primary" type="button">Save</button><button id="accreset" class="quiet" type="button" hidden>Use All projects</button><span class="note" id="accsaved"></span></div>
      </div></section>
    <section data-cat="omarchy"><h3>Omarchy</h3>
      <div class="om">
        <img src="/omarchy/preview.png?v=mark" alt="The Lanely mark and panel in the Omarchy bar" width="200" height="187" loading="lazy">
        <div>
          <p class="spec" style="margin:0 0 10px">Put your board in the Omarchy bar: a lamp that turns amber when a task needs you, and a panel with Allow and Deny.
            Each computer gets its own access, which you can revoke here.</p>
          <div class="row"><input id="omlabel" placeholder="Name this computer, e.g. Dell" maxlength="40" style="max-width:240px">
            <button class="primary" id="omcode">Make install command</button></div>
          <div id="omout"></div>
          <p class="spec" style="margin:10px 0 0">Or <a href="/api/omarchy/plugin.tar" download>download the plugin files</a> and follow its README.</p>
          <div id="omlist"></div>
        </div>
      </div></section>
    <section data-cat="updates"><h3>Updates</h3>
      <div class="row"><button id="chkupd" type="button">Check for updates</button><span class="spec" id="updmsg">This board: build ${esc(MY_BUILD || "unknown")}</span></div>
      <p class="spec" style="margin:8px 0 0">Lanely updates itself: when there's a new version, a bar offers Reload. The installed app keeps its icon and name from when you added it.</p></section>
    <section data-cat="notifications"><h3>Notifications</h3><div class="row"><button id="bell" type="button">Notifications</button>
      <span class="spec">Get a push on this device when a task needs you or is ready.</span></div>
      <div id="chatbox" style="margin-top:22px"></div></section></div></div>`;
  showSettingsCat();
  chatBox();
  const S = $("#settings");
  $("#chkupd").onclick = async () => {
    $("#updmsg").textContent = "Checking...";
    const r = await checkForUpdate(true);
    $("#updmsg").textContent = r.error ? "Couldn't reach the hub." : r.newer ? "A new version is ready: press Reload in the bar." : `You have the newest version (build ${r.build}).`;
  };
  // Omarchy: a one-time install command (its own access token), and the computers that have one
  const omList = async () => {
    const cs = await api("/api/omarchy/connections").catch(() => []);
    $("#omlist").innerHTML = cs.length ? `<table class="agents" style="max-width:520px;margin-top:12px"><thead><tr><th>Connected Omarchy</th><th>Added</th><th></th></tr></thead><tbody>
      ${cs.map((c) => `<tr><td>${esc(c.name.replace(/^Omarchy widget:?\s*/, "") || "Omarchy")}</td><td>${ago(c.created)}</td>
        <td><button class="danger" data-omrev="${c.id}">Revoke</button></td></tr>`).join("")}</tbody></table>` : "";
    $("#omlist").querySelectorAll("[data-omrev]").forEach((b) => (b.onclick = async () => {
      if (!confirm("Revoke this computer's widget? It stops showing your board.")) return;
      await api(`/api/omarchy/connections/${b.dataset.omrev}/revoke`, {}); omList();
    }));
  };
  omList();
  $("#omcode").onclick = async () => {
    try {
      const r = await api("/api/omarchy/install-code", { label: $("#omlabel").value });
      holdUntil = Date.now() + 10 * 60 * 1000;
      $("#omout").innerHTML = `<p class="spec" style="margin:12px 0 6px">Run this in a terminal on the Omarchy computer. It works once, for 10 minutes.</p>
        <div class="copyline"><code id="omcmd">${esc(r.command)}</code><button id="omcopy" type="button">Copy</button></div>`;
      $("#omcopy").onclick = async () => {
        try { await navigator.clipboard.writeText(r.command); $("#omcopy").textContent = "Copied"; }
        catch { const g = document.createRange(); g.selectNodeContents($("#omcmd")); getSelection().removeAllRanges(); getSelection().addRange(g); }
      };
      omList();
    } catch (e) { $("#omout").innerHTML = `<p class="err">${esc(e.message)}</p>`; }
  };
  // Side bar: preview with your real machines (or examples), saved when you tick a box
  const sample = [
    { name: "main", online: true, active_tasks: 2, facts: { os: "windows", os_version: "Microsoft Windows 11 Pro", agents: [{ id: "claude", default_model: "sonnet" }] }, prefs: { models: { claude: "opus" } } },
    { name: "mac", online: true, active_tasks: 0, facts: { os: "macos", os_version: "macOS 15", agents: [{ id: "claude", default_model: "sonnet" }] } },
    { name: "dell", online: false, last_seen: Date.now() / 1000 - 3 * 3600, active_tasks: 0, facts: { os: "linux", os_version: "Omarchy 4.5 (Arch Linux)", agents: [{ id: "codex" }] } },
  ];
  const opts = () => Object.fromEntries([...document.querySelectorAll("#sbopts input")].map((i) => [i.dataset.k, i.checked]));
  const preview = () => { $("#sbprev").innerHTML = (LAST_MACHINES.length ? LAST_MACHINES : sample).map((m) => lampHtml(m, opts())).join(""); };
  preview();
  api("/api/machines").then((ms) => { LAST_MACHINES = ms; preview(); }).catch(() => {});
  document.querySelectorAll("#sbopts input").forEach((i) => (i.onchange = async () => {
    preview();
    SIDEBAR = opts();
    lamps(LAST_MACHINES);
    try { await api("/api/prefs", { sidebar: SIDEBAR }); $("#sbsaved").textContent = "Saved for all your devices."; }
    catch (e) { $("#sbsaved").textContent = `Couldn't save: ${e.message}`; }
  }));
  // When you accept a task: per project, saved in your preferences on the hub
  const accFill = () => {
    const k = $("#accproj").value;
    const own = ACCEPT[k];
    const pl = acceptPlan(k === "*" ? "\u0000" : k);
    const v = own || ACCEPT["*"] || {};
    document.querySelectorAll("input[name=accm]").forEach((r) => (r.checked = r.value === pl.merge));
    $("#accpush").checked = !!v.push;
    $("#acccmd").value = v.command || "";
    $("#accreset").hidden = k === "*" || !own;
    $("#accsaved").textContent = k !== "*" && !own ? "Uses All projects now." : "";
    accShow();
  };
  const accShow = () => { $("#accafter").hidden = document.querySelector("input[name=accm]:checked")?.value !== "main"; };
  const accSave = async (val) => {
    const k = $("#accproj").value;
    const next = { ...ACCEPT };
    if (val === null) delete next[k]; else next[k] = val;
    try { await api("/api/prefs", { accept: next }); ACCEPT = next; accFill(); $("#accsaved").textContent = "Saved."; }
    catch (e) { $("#accsaved").textContent = `Couldn't save: ${e.message}`; }
  };
  api("/api/prefs").then((p) => { ACCEPT = (p && p.accept) || {}; return api("/api/machines"); }).then((ms) => {
    const names = new Set(Object.keys(ACCEPT).filter((k) => k !== "*"));
    (ms || []).forEach((m) => ((m.facts && m.facts.projects) || []).forEach((p) => names.add(typeof p === "string" ? p : p.name)));
    $("#accproj").innerHTML = `<option value="*">All projects</option>` + [...names].filter(Boolean).sort((a, b) => a.localeCompare(b))
      .map((n) => `<option value="${esc(n)}">${esc(n)}${ACCEPT[n] ? " (own choice)" : ""}</option>`).join("");
    accFill();
  }).catch(() => {});
  $("#accproj").onchange = accFill;
  document.querySelectorAll("input[name=accm]").forEach((r) => (r.onchange = accShow));
  $("#accsave").onclick = () => {
    const merge = document.querySelector("input[name=accm]:checked")?.value || "main";
    accSave(merge === "main" ? { merge, push: $("#accpush").checked, command: $("#acccmd").value.trim() } : { merge });
  };
  $("#accreset").onclick = () => accSave(null);
  if ($("#signout")) $("#signout").onclick = signOut;
  $("#bell").onclick = showNotify;
  $("#bell").hidden = !("serviceWorker" in navigator);
  updateBell();
  // Signed-in devices (only when this hub uses device sign-in; locally it's open without one).
  const devs = await api("/api/devices").catch(() => null);
  if (devs) {
    const box = document.createElement("section");
    box.className = "devices";
    box.dataset.cat = "account";
    box.innerHTML = `<h3>Signed-in devices</h3>
      <div class="toolbar"><button id="adddev">Add a device</button></div><div id="devcode"></div>
      ${devs.length ? `<table class="agents" style="max-width:640px"><thead><tr><th>Device</th><th>Signed in</th><th>Last used</th><th></th></tr></thead><tbody>
        ${devs.map((d) => `<tr><td>${esc(d.name)}</td><td>${ago(d.created)}</td><td>${ago(d.last_seen)}</td>
          <td><button class="danger" data-rev="${d.id}">Revoke</button></td></tr>`).join("")}</tbody></table>`
        : `<p class="spec">No devices signed in yet. This PC doesn't need to sign in.</p>`}`;
    S.append(box);
    // Passkeys: sign in on any device without a QR code.
    const keys = await api("/api/passkeys").catch(() => []);
    const pkbox = document.createElement("section");
    pkbox.dataset.cat = "account";
    pkbox.innerHTML = `<h3>Passkeys</h3>
      ${canPasskey() ? `<div class="toolbar"><button id="addpk">Add a passkey</button></div><p id="pkmsg" class="spec"></p>` : `<p class="spec">Open the board over HTTPS (or localhost) to add a passkey.</p>`}
      ${keys.length ? `<table class="agents" style="max-width:640px"><thead><tr><th>Passkey</th><th>Added</th><th>Last used</th><th></th></tr></thead><tbody>
        ${keys.map((k) => `<tr><td>${esc(k.name)}</td><td>${ago(k.created)}</td><td>${ago(k.last_used) || "not yet"}</td>
          <td><button class="danger" data-pk="${k.id}">Remove</button></td></tr>`).join("")}</tbody></table>`
        : `<p class="spec">No passkeys yet. With one you sign in using Face ID, a fingerprint or Windows Hello.</p>`}`;
    S.append(pkbox);
    // GitHub / Google accounts that sign in to this one
    const hubinfo = await fetch("/api/hub").then((x) => x.json()).catch(() => ({}));
    const ids = await api("/api/identities").catch(() => []);
    const provs = hubinfo.providers || [];
    if (provs.length || ids.length) {
      const idbox = document.createElement("section");
      idbox.dataset.cat = "account";
      idbox.innerHTML = `<h3>GitHub and Google</h3>
        <div class="toolbar">${provs.filter((p) => !ids.some((i) => i.provider === p.id)).map((p) => `<a class="btn-social" href="/auth/${esc(p.id)}/start?link=1">Connect ${esc(p.label)}</a>`).join("")}</div>
        ${ids.length ? `<table class="agents" style="max-width:640px"><thead><tr><th>Account</th><th>Linked</th><th>Last used</th><th></th></tr></thead><tbody>
          ${ids.map((i) => `<tr><td>${esc(i.label)}: ${esc(i.name)}</td><td>${ago(i.created)}</td><td>${ago(i.last_used) || "not yet"}</td>
            <td><button class="danger" data-unlink="${esc(i.provider)}">Unlink</button></td></tr>`).join("")}</tbody></table>`
          : `<p class="spec">Connect one to sign in with it on any device.</p>`}`;
      S.append(idbox);
      idbox.querySelectorAll("[data-unlink]").forEach((b) => (b.onclick = async () => {
        if (!confirm("Unlink this account? It won't sign you in any more.")) return;
        await api(`/api/identities/${b.dataset.unlink}/unlink`, {}); refresh();
      }));
    }
    // Two-step sign-in: a code from an authenticator app on top of a passkey, GitHub or Google.
    const two = await api("/api/totp").catch(() => null);
    if (two) {
      const tbox = document.createElement("section");
      tbox.dataset.cat = "account";
      tbox.innerHTML = `<h3>Two-step sign-in</h3>` + (two.enabled
        ? `<p class="spec" style="margin:0 0 10px;max-width:640px"><b>On.</b> Signing in with a passkey, GitHub or Google also asks for a code from your authenticator app. ${two.recovery_left} recovery code${two.recovery_left === 1 ? "" : "s"} left.</p>
           <div class="reply" style="max-width:420px"><input id="twocode" inputmode="numeric" autocomplete="one-time-code" placeholder="Code from the app"><button class="danger" id="twooff">Turn off</button></div>`
        : `<p class="spec" style="margin:0 0 10px;max-width:640px">Off. Turn it on and signing in with a passkey, GitHub or Google also asks for a six-digit code from an authenticator app on your phone (Google Authenticator, 1Password, Authy and others).</p>
           <div class="toolbar"><button id="twoon">Set up two-step sign-in</button></div>`)
        + `<div id="twobody"></div><p id="twomsg" class="spec" role="alert"></p>`;
      S.append(tbox);
      const say = (e) => { $("#twomsg").textContent = e.message || String(e); };
      if ($("#twooff")) $("#twooff").onclick = () => api("/api/totp/off", { code: $("#twocode").value.trim() }).then(() => refresh(), say);
      if ($("#twoon")) $("#twoon").onclick = async () => {
        const r = await api("/api/totp/setup", {}).catch(say);
        if (!r) return;
        holdUntil = Date.now() + 10 * 60 * 1000;   // don't redraw the page under the QR code
        $("#twoon").hidden = true;
        $("#twobody").innerHTML = `<div class="pair" style="display:flex;gap:16px;align-items:center;flex-wrap:wrap">
          <div style="background:#fff;padding:6px;border-radius:3px;width:180px">${r.svg}</div>
          <div style="max-width:340px">1. Scan this with your authenticator app, or type the key into it:<code style="display:block;overflow-wrap:anywhere;margin:6px 0">${esc(r.secret)}</code>
            2. Type the six digits the app shows:
            <div class="reply"><input id="twofirst" inputmode="numeric" autocomplete="one-time-code" placeholder="123456"><button class="primary" id="twoconfirm">Turn on</button></div></div></div>`;
        const svg = $("#twobody svg"); if (svg) { svg.setAttribute("width", "168"); svg.setAttribute("height", "168"); }
        $("#twoconfirm").onclick = async () => {
          const c = await api("/api/totp/confirm", { code: $("#twofirst").value.trim() }).catch(say);
          if (!c) return;
          $("#twomsg").textContent = "";
          $("#twobody").innerHTML = `<p><b>Two-step sign-in is on.</b> Save these recovery codes somewhere safe. Each one signs you in once if you lose the app, and they are not shown again.</p>
            <pre style="font-size:15px;line-height:1.7;max-width:420px">${c.recovery.map(esc).join("\n")}</pre>
            <div class="toolbar"><button id="twodone">I saved them</button></div>`;
          $("#twodone").onclick = () => { holdUntil = 0; refresh(); };
        };
      };
    }
    // Deleting the account: the hub's own page asks "are you sure?" and does it. Not for the hub's own account.
    if (me.account !== 1) {
      const del = document.createElement("section");
      del.dataset.cat = "account";
      del.innerHTML = `<h3>Delete your account</h3>
        <p class="spec" style="margin:0 0 10px;max-width:640px">Removes your account and everything in it from this hub: tasks, ideas, machines, sign-ins and connected AI apps. Nothing on your own computers is touched. You are asked to confirm first.</p>
        <div class="toolbar"><button class="danger" id="delacct">Delete my account</button></div>`;
      S.append(del);
      $("#delacct").onclick = () => { location.href = "/account/delete"; };
    }
    if ($("#addpk")) $("#addpk").onclick = () => passkeyRegister("", true)
      .then(() => refresh(), (e) => { $("#pkmsg").textContent = pkError(e); });
    pkbox.querySelectorAll("[data-pk]").forEach((b) => (b.onclick = async () => {
      if (!confirm("Remove this passkey? It won't sign you in any more.")) return;
      await api(`/api/passkeys/${b.dataset.pk}/remove`, {}); refresh();
    }));
    $("#adddev").onclick = async () => {
      const r = await api("/api/devices/code", {});
      holdUntil = Date.now() + 2 * 60 * 1000;
      $("#devcode").innerHTML = `<div class="pair" style="display:flex;gap:16px;align-items:center;flex-wrap:wrap">
        <div style="background:#fff;padding:6px;border-radius:3px;width:180px">${r.svg}</div>
        <div>Scan with the phone's camera to sign it in. Works once, for 2 minutes.<code>${esc(r.url)}</code></div></div>`;
      const svg = $("#devcode svg"); if (svg) { svg.setAttribute("width", "168"); svg.setAttribute("height", "168"); }
    };
    // AI apps (Claude.ai, ChatGPT ...) that signed in with OAuth, and requests waiting for a yes or no.
    const apps = await api("/api/oauth/apps").catch(() => []);
    await loadSigning();
    S.append(signingSection());
    const ai = document.createElement("section");
    ai.dataset.cat = "ai";
    const mcpUrl = `${hubinfo.url || location.origin}/mcp`;
    ai.innerHTML = `<h3>AI apps</h3>
      <p class="spec" style="margin:0 0 6px">Add this address as a connector (custom MCP server) in Claude, ChatGPT, Cursor or any MCP app. It asks you to allow it here.</p>
      <div class="copyline"><code id="mcpurl">${esc(mcpUrl)}</code><button id="copymcp" type="button">Copy</button></div>
      <p class="spec" style="margin:10px 0 6px">If the app's sign-in page shows a code, type it here. Only type a code from a page you opened yourself: whoever's code you allow gets to use your board.</p>
      <form id="oacode" class="copyline" style="max-width:640px"><input id="oacodein" placeholder="ABCD-EFGH" autocomplete="off" autocapitalize="characters" spellcheck="false" maxlength="12" style="flex:1;min-width:0;font:inherit;letter-spacing:.08em;text-transform:uppercase"><button type="submit">Check code</button></form>
      <div id="oaask"></div>
      ${apps.length ? `<table class="agents" style="max-width:640px"><thead><tr><th>App</th><th>Connected</th><th>Last sign-in</th>${SIGNING.on ? "<th>Tasks it starts</th>" : ""}<th></th></tr></thead><tbody>
        ${apps.map((a) => { const free = SIGNING.unsigned_apps.includes(a.client_id); return `<tr><td><b>${esc(a.label || a.app)}</b>${appAddr(a)}</td><td>${ago(a.since)}</td><td>${ago(a.last)}</td>
          ${SIGNING.on ? `<td>${free ? "Run at once" : "Wait for you to confirm"} <button class="quiet small" data-grant="${esc(a.client_id)}" data-allow="${free ? "0" : "1"}">${free ? "Ask me first" : "Let it run at once"}</button></td>` : ""}
          <td><button class="danger" data-dc="${esc(a.client_id)}">Disconnect</button></td></tr>`; }).join("")}</tbody></table>
        ${SIGNING.on ? `<p class="spec" style="max-width:640px">An app can't sign. "Let it run at once" means your machines take that app's requests on the hub's word that they came from it.</p>` : ""}`
        : `<p class="spec">No AI apps connected yet.</p>`}`;
    S.append(ai);
    ai.querySelectorAll("[data-eye]").forEach((b) => (b.onclick = () => {
      const box = b.closest(".app-addr");
      const show = box.classList.toggle("shown");
      b.setAttribute("aria-label", show ? "Hide the app's address" : "Show the app's address");
      b.title = b.getAttribute("aria-label");
    }));
    $("#copymcp").onclick = async () => {
      try { await navigator.clipboard.writeText(mcpUrl); $("#copymcp").textContent = "Copied"; }
      catch { const r = document.createRange(); r.selectNodeContents($("#mcpurl")); getSelection().removeAllRanges(); getSelection().addRange(r); }
      setTimeout(() => { if ($("#copymcp")) $("#copymcp").textContent = "Copy"; }, 1600);
    };
    // An app waiting with a code: check the code first, show which app it is, then Allow or Deny.
    $("#oacode").onsubmit = async (ev) => {
      ev.preventDefault();
      const code = $("#oacodein").value.trim();
      if (!code) return;
      holdUntil = Date.now() + 5 * 60 * 1000; // keep this section still while the person decides
      const say = (html) => ($("#oaask").innerHTML = html);
      try {
        const r = await api("/api/oauth/code", { code });
        say(`<div class="ask" style="max-width:640px"><p><b>${esc(r.label || r.app)}</b> wants to use your board. It returns to <b>${esc(r.returns_to)}</b>. Code: <b>${esc(r.code)}</b></p>
          <div class="actions" style="margin:0"><button class="primary" data-oa="1">Allow</button><button data-oa="0">Deny</button></div></div>`);
        document.querySelectorAll("#oaask [data-oa]").forEach((b) => (b.onclick = async () => {
          try { await api("/api/oauth/code", { code, allow: b.dataset.oa === "1" }); holdUntil = 0; refresh(); }
          catch (e) { say(`<p class="spec">${esc(e.message)}</p>`); }
        }));
      } catch (e) { say(`<p class="spec">${esc(e.message)}</p>`); }
    };
    ai.querySelectorAll("[data-grant]").forEach((b) => (b.onclick = async () => {
      const allow = b.dataset.allow === "1";
      if (allow && !confirm("Let this app start and steer work on your machines without asking you each time?")) return;
      try {
        if (!canSign()) throw new Error("Do this on a device that signs (Settings > Signing).");
        await api("/api/signing/grant", await signed({ k: "grant", app: b.dataset.grant, allow }, { app: b.dataset.grant, allow })); refresh();
      } catch (e) { alert(e.message); }
    }));
    ai.querySelectorAll("[data-dc]").forEach((b) => (b.onclick = async () => {
      if (!confirm("Disconnect this app? It will have to ask again.")) return;
      await api(`/api/oauth/apps/${encodeURIComponent(b.dataset.dc)}/disconnect`, {}); refresh();
    }));
    box.querySelectorAll("[data-rev]").forEach((b) => (b.onclick = async () => {
      if (!confirm("Sign this device out? It will need a new QR code to come back.")) return;
      await api(`/api/devices/${b.dataset.rev}/revoke`, {}); refresh();
    }));
  }
  showSettingsCat();
}

async function enrollKey(k) {
  const text = new TextEncoder().encode("lanely-box:" + k.box.public);
  const sig = b64uBytes(new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, k.priv, text)));
  return api("/api/signing/enroll", { public: k.public, name: deviceLabel(), box: k.box.public, box_sig: sig });
}
const fingerprint = async (pubB64) => showKey(hex(new Uint8Array(await crypto.subtle.digest("SHA-256", unb64u(pubB64))).slice(0, 8)));
// Did this device's signing key really sign its second key? (So a swapped key is noticed.)
async function boxSigOk(k) {
  try {
    const pub = await crypto.subtle.importKey("raw", unb64u(k.public), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, unb64u(k.box_sig), new TextEncoder().encode("lanely-box:" + k.box));
  } catch { return false; }
}
async function shareKey(to) {
  const wrap = await seal2(to, CONTENT.raw);
  const sum = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`${wrap}|${SIGNING.enc.secret}`))));
  return api("/api/signing/share", await signed({ k: "key", to, sum }, { to, wrap }));
}
async function turnOnEncryption() {
  const k = await myKey(true);
  if (!k.box) throw new Error("This browser can't make a key.");
  if (!(SIGNING.keys.find((x) => x.id === k.id) || {}).box) await enrollKey(k);
  const raw = crypto.getRandomValues(new Uint8Array(32));
  const acct = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const pub = b64uBytes(new Uint8Array(await crypto.subtle.exportKey("raw", acct.publicKey)));
  const d = unb64u((await crypto.subtle.exportKey("jwk", acct.privateKey)).d);
  CONTENT.key = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
  const secret = await seal1(d);
  const wraps = { [k.box.public]: await seal2(k.box.public, raw) };
  await api("/api/signing/encrypt", await signed({ k: "encrypt", public: pub }, { public: pub, secret, wraps }));
  CONTENT.raw = raw;
  k.content = raw;
  await idbDone((await keyStore("readwrite")).put(k, "device"));
  addKnown(k.id);
}

// Settings > Signing: this device's key, the account's other device keys, and which machines check them.
function signingSection() {
  const sec = document.createElement("section");
  sec.dataset.cat = "signing";
  const mine = SIGNING.mine, st = myKeyStatus();
  const state = !canHoldKey() ? `<p class="spec">This browser can't hold a key here: signing needs the board on HTTPS (or on the PC itself).</p>`
    : !SIGNING.on ? `<div class="row"><button class="primary" id="sgon">Turn on signing</button></div>`
    : st === "active" ? `<p>This device signs your requests. Its key: <code>${esc(showKey(mine.id))}</code></p>`
    : st === "pending" ? `<p>This device is waiting. Approve <code>${esc(showKey(mine.id))}</code> below on a device that already signs.</p>`
    : `<div class="row"><button class="primary" id="sgadd">Add this device</button></div><p class="spec">A device that already signs then approves it.</p>`;
  const keys = SIGNING.keys.map((k) => `<tr><td><b>${esc(k.name || "Device")}</b>${mine && k.id === mine.id ? ' <span class="chip def">This device</span>' : ""}</td>
    <td><code>${esc(k.show)}</code></td><td>${k.status === "active" ? "Signs" : "Waiting for approval"}</td>
    <td>${k.status === "pending" && canSign() ? `<button class="primary small" data-sgok="${esc(k.id)}">Approve</button> ` : ""}<button class="quiet small danger" data-sgrm="${esc(k.id)}">Remove</button></td></tr>`).join("");
  const machines = SIGNING.machines.map((m) => {
    const n = (m.signers || []).length;
    const what = !m.can_check ? "Its runner is too old to check signatures: update it" : n ? `Only does signed work (trusts ${n} device key${n === 1 ? "" : "s"})`
      : m.online ? "Takes unsigned work" : "Gets your keys when it's back online";
    return `<tr><td><b>${esc(m.name)}</b></td><td>${esc(what)}</td></tr>`;
  }).join("");
  sec.innerHTML = `<h3>Signing</h3>
    <p class="spec" style="max-width:640px;margin-top:0">With signing on, your machines only do work that one of your own devices signed: starting a task, replies, allowing a step, accepting.
      The hub passes requests along but can't make them, so work only starts on your machines when you ask for it from one of your own devices.
      Stopping a task and saying no to a step never need a signature.</p>
    ${state}
    ${SIGNING.keys.length ? `<table class="agents" style="max-width:640px"><thead><tr><th>Device</th><th>Key</th><th></th><th></th></tr></thead><tbody>${keys}</tbody></table>` : ""}
    ${SIGNING.on ? `<h3>Your machines</h3>${machines ? `<table class="agents" style="max-width:640px"><tbody>${machines}</tbody></table>` : `<p class="spec">No machines yet.</p>`}
      <p class="spec" style="max-width:640px">On a machine, <code>lanely runner signers</code> lists the keys it trusts: compare them with the ones here.
        Tasks that AI apps start wait under Needs you until you confirm them; change that per app under AI apps.</p>
      <details style="max-width:640px"><summary>Turn signing off, or lost every device that signs</summary>
        <p class="spec">Run <code>lanely runner signers --reset</code> on each machine and restart its runner. A machine only gives up its keys on the machine itself. Then:</p>
        <button id="sgoff">Turn signing off</button></details>` : ""}
    ${SIGNING.on ? `<h3>Encryption</h3>
      <p class="spec" style="max-width:640px;margin-top:0">With encryption on, task text, replies, what the agent says and does, approvals and changed files are sealed with a key only your devices and machines hold.
        The hub stores them without being able to read them. Titles, project and machine names, status and your thoughts stay readable, so AI apps and notifications keep working.</p>
      <div id="encbox"></div>` : ""}
    <p class="spec" style="max-width:640px">What this doesn't cover: the board itself comes from the hub, so someone in control of the hub could still change this page while you use it.
      And a machine believes the first key it is given.</p>
    <p class="spec" id="sgmsg"></p>`;
  const say = (m) => { const e = sec.querySelector("#sgmsg"); if (e) e.textContent = m; };
  const enroll = async (first) => {
    try {
      if (first && !confirm("Turn on signing? From then on your machines refuse work that isn't signed by one of your devices. Apps like ChatGPT can still ask, and you confirm here.")) return;
      const k = await myKey(true);
      if (!k) throw new Error("This browser can't make a key.");
      await enrollKey(k);
      addKnown(k.id);
      refresh();
    } catch (e) { say(e.message); }
  };
  const on = (sel, fn) => sec.querySelectorAll(sel).forEach((b) => (b.onclick = () => fn(b).then(() => refresh(), (e) => say(e.message))));
  if (sec.querySelector("#sgon")) sec.querySelector("#sgon").onclick = () => enroll(true);
  if (sec.querySelector("#sgadd")) sec.querySelector("#sgadd").onclick = () => enroll(false);
  on("[data-sgok]", async (b) => {
    const k = SIGNING.keys.find((x) => x.id === b.dataset.sgok);
    if (!confirm(`Let ${k.name || "this device"} (${k.show}) sign for you? Check that the key matches what that device shows.`)) return;
    await api("/api/signing/approve", await signed({ k: "signer", add: k.public }, { id: k.id }));
    addKnown(k.id);
  });
  on("[data-sgrm]", async (b) => {
    if (!confirm("Remove this device's key? It can't sign for you any more.")) return;
    await api("/api/signing/remove", await signed({ k: "signer", remove: b.dataset.sgrm }, { id: b.dataset.sgrm }));
  });
  on("#sgoff", async () => { await api("/api/signing/off", {}); });
  if (SIGNING.on) encryptionBox(sec.querySelector("#encbox"), say);
  return sec;
}

// Settings > Notifications: the same news in a Discord channel or a Telegram chat.
async function chatBox() {
  const box = $("#chatbox");
  if (!box) return;
  const list = await api("/api/chat").catch(() => null);
  if (!list) { box.innerHTML = ""; return; }
  const kindBoxes = (c) => NOTIFY_KINDS.map((k) => `<label style="display:inline-flex;gap:5px;align-items:center;margin:0 12px 4px 0;font-weight:400">
    <input type="checkbox" data-ck="${c.id}" value="${k.key}" ${c.kinds.includes(k.key) ? "checked" : ""}>${esc(k.title)}</label>`).join("");
  const state = (c) => c.stopped ? `Stopped after failing ${c.failures} times: ${esc(c.last_error)}. Press Send a test to start it again.`
    : !c.linked ? `Not linked yet. In Telegram, send <code>/start ${esc(c.code)}</code> to ${esc(c.label)} in the chat you want (in a group: add the bot first), then press Link.`
    : c.failures ? `Last try failed: ${esc(c.last_error)}` : c.last_ok ? `Worked ${ago(c.last_ok)}` : "Ready";
  box.innerHTML = `<h3>Discord and Telegram</h3>
    <p class="spec" style="max-width:640px;margin-top:0">Get the same notifications in a chat. They only go out: nothing you write in the chat reaches Lanely.
      The hub keeps the webhook address or bot token to be able to post, so whoever runs the hub could post there too. Messages carry the task's title, never its content.</p>
    ${list.map((c) => `<div class="ask" style="max-width:640px;margin-bottom:10px"><p style="margin:0 0 6px"><b>${c.kind === "discord" ? "Discord" : "Telegram"}</b> ${esc(c.label)}</p>
      <p class="spec" style="margin:0 0 8px">${state(c)}</p>
      <div style="margin-bottom:8px">${kindBoxes(c)}</div>
      <div class="actions" style="margin:0">${c.linked ? "" : `<button class="primary small" data-clink="${c.id}">Link</button>`}
        <button class="small" data-ctest="${c.id}">Send a test</button><button class="quiet small danger" data-crm="${c.id}">Remove</button></div></div>`).join("")}
    <form id="adddiscord" class="copyline" style="max-width:640px;margin-top:10px"><input id="dhook" placeholder="Discord webhook address (https://discord.com/api/webhooks/...)" autocomplete="off" spellcheck="false" style="flex:1;min-width:0;font:inherit"><button type="submit">Add Discord</button></form>
    <p class="spec" style="max-width:640px">In Discord: the channel's settings > Integrations > Webhooks > New Webhook > Copy Webhook URL.</p>
    <form id="addtelegram" class="copyline" style="max-width:640px"><input id="ttoken" type="password" placeholder="Telegram bot token (123456:ABC...)" autocomplete="off" spellcheck="false" style="flex:1;min-width:0;font:inherit"><button type="submit">Add Telegram</button></form>
    <p class="spec" style="max-width:640px">In Telegram: talk to @BotFather, send /newbot, and paste the token it gives you. Use a bot of your own, made for this.</p>
    <p class="spec" id="chatmsg"></p>`;
  const say = (m) => { if ($("#chatmsg")) $("#chatmsg").textContent = m; };
  box.onfocusin = () => { holdUntil = Date.now() + 5 * 60 * 1000; }; // don't redraw the page under someone typing
  const run = async (fn, wait) => { say(wait || ""); try { await fn(); await chatBox(); } catch (e) { say(e.message); } };
  $("#adddiscord").onsubmit = (ev) => { ev.preventDefault(); const url = $("#dhook").value.trim(); if (url) run(() => api("/api/chat/discord", { url }), "Posting a first message..."); };
  $("#addtelegram").onsubmit = (ev) => { ev.preventDefault(); const token = $("#ttoken").value.trim(); if (token) run(() => api("/api/chat/telegram", { token }), "Asking Telegram about the bot..."); };
  box.querySelectorAll("[data-clink]").forEach((b) => (b.onclick = () => run(() => api("/api/chat/link", { id: +b.dataset.clink }), "Looking for your message...")));
  box.querySelectorAll("[data-ctest]").forEach((b) => (b.onclick = () => run(async () => { await api("/api/chat/test", { id: +b.dataset.ctest }); }, "Sending...")));
  box.querySelectorAll("[data-crm]").forEach((b) => (b.onclick = () => confirm("Stop sending notifications to this chat?") && run(() => api("/api/chat/remove", { id: +b.dataset.crm }))));
  box.querySelectorAll("[data-ck]").forEach((cb) => (cb.onchange = () => {
    const id = +cb.dataset.ck;
    const kinds = [...box.querySelectorAll(`[data-ck="${id}"]`)].filter((x) => x.checked).map((x) => x.value);
    api("/api/chat/kinds", { id, kinds }).then(() => say("Saved."), (e) => say(e.message));
  }));
}

// The Encryption part of Settings > Signing: turn it on, and share the key with devices and machines.
async function encryptionBox(box, say) {
  const e = SIGNING.enc || {}, mine = SIGNING.mine;
  if (!e.on) {
    box.innerHTML = canSign() ? `<div class="row"><button class="primary" id="encon">Turn on encryption</button></div>
      <p class="spec" style="max-width:640px">It can't be turned off again, and what is stored now is sealed too. Share the key with each machine afterwards, or it can't read your tasks.</p>`
      : `<p class="spec">Turn it on from a device that signs.</p>`;
    if (box.querySelector("#encon")) box.querySelector("#encon").onclick = async () => {
      if (!confirm("Turn on encryption? The hub can no longer read your task content, and neither can AI apps. This can't be undone.")) return;
      try { await turnOnEncryption(); refresh(); } catch (err) { say(err.message); }
    };
    return;
  }
  const have = !!CONTENT.raw, wraps = e.wraps || {};
  const rows = [];
  for (const k of SIGNING.keys.filter((k) => k.status === "active")) {
    const me = mine && k.id === mine.id;
    const state = !k.box ? "Open Settings > Signing on that device once" : wraps[k.box] ? "Has the key" : !(await boxSigOk(k)) ? "Its key doesn't check out: remove this device" : "";
    rows.push(`<tr><td><b>${esc(k.name || "Device")}</b>${me ? ' <span class="chip def">This device</span>' : ""}</td><td>${state || (have ? `<button class="primary small" data-share="${esc(k.box)}" data-kid="${esc(k.id)}" data-who="${esc(k.name || "that device")}">Share the key</button>${knownKeys().includes(k.id) ? "" : ' <span class="ver">New to this device</span>'}` : "Doesn't have the key yet")}</td></tr>`);
  }
  for (const m of SIGNING.machines) {
    const state = !m.box ? "Its runner is too old: update it" : m.sealed ? "Has the key: what it sends is sealed" : wraps[m.box] ? (m.online ? "Key sent" : "Gets the key when it's back online") : "";
    rows.push(`<tr><td><b>${esc(m.name)}</b> <span class="ver">machine</span></td><td>${state || (have ? `<button class="primary small" data-share="${esc(m.box)}" data-who="${esc(m.name)}" data-machine="1">Share the key</button>
      <div class="ver">Can't read your tasks until it has it</div>` : "Doesn't have the key yet")}</td></tr>`);
  }
  box.innerHTML = `<p>${have ? "Encryption is on, and this device has the key." : "Encryption is on, but <b>this device doesn't have the key yet</b>: it can't read or write task content. Share the key with it from a device that has it."}</p>
    <table class="agents" style="max-width:640px"><tbody>${rows.join("")}</tbody></table>`;
  if (mine && mine.box && !(SIGNING.keys.find((x) => x.id === mine.id) || {}).box && myKeyStatus()) enrollKey(mine).then(() => refresh(), () => {});
  box.querySelectorAll("[data-share]").forEach((b) => (b.onclick = async () => {
    try {
      const fp = await fingerprint(b.dataset.share);
      const how = b.dataset.machine ? `On that machine, "lanely runner signers" shows "This machine's own key": it should be ${fp}.`
        : knownKeys().includes(b.dataset.kid) ? `Its key ends up as ${fp}.`
        : `This browser hasn't dealt with that device before: only go on if you approved it yourself and it shows the key ${showKey(b.dataset.kid)} under Settings > Signing.`;
      if (!confirm(`Share your content key with ${b.dataset.who}? It can then read your task content. ${how}`)) return;
      await shareKey(b.dataset.share); refresh();
    } catch (err) { say(err.message); }
  }));
}

// ---------------------------------------------------------------- new task

function viewNew() {
  openSheet(`<div class="sheet-head"><div class="top"><h2>New task</h2><button class="quiet x" id="nclose" aria-label="Close">×</button></div></div>
    <div class="sheet-body"><form class="form" id="newtask" autocomplete="off">
    <label>Project<input id="project" required placeholder="Folder name, e.g. OpenBrain"></label>
    <label>What should it do?<textarea id="prompt" required rows="8" placeholder="## Goal&#10;&#10;## Details&#10;&#10;## Done when"></textarea></label>
    <label>Title <small id="titlehint">optional, taken from the first line otherwise</small><input id="title"></label>
    <div><div style="font-size:13px;font-weight:600;margin-bottom:5px">Mode</div>
      <div class="seg" role="radiogroup">
        <input type="radio" name="mode" id="m-dev" value="develop" checked><label for="m-dev">Develop</label>
        <input type="radio" name="mode" id="m-dep" value="deploy"><label for="m-dep">Develop and accept by itself</label>
        <input type="radio" name="mode" id="m-res" value="research"><label for="m-res">Research</label></div></div>
    <div class="three">
      <label>Machine<input id="machine" list="dl-machines" placeholder="Any free machine"></label>
      <label>Agent<input id="agent" list="dl-agents" placeholder="Machine default"></label>
      <label>Model<input id="model" list="dl-models" placeholder="Agent default"></label></div>
    <datalist id="dl-machines"></datalist><datalist id="dl-agents"></datalist><datalist id="dl-models"></datalist>
    <label>Labels <small>optional, your own words with commas between, e.g. priority: high, bug</small><input id="tags" placeholder="${esc(Object.keys(LABELS).slice(0, 3).join(", "))}"></label>
    <div><button class="primary" type="submit">Start task</button></div><div class="err" id="out"></div></form></div>`);
  $("#nclose").onclick = () => { location.hash = "#/"; };
  loadSigning().then(() => { if (encOn() && $("#titlehint")) $("#titlehint").textContent = "optional. The hub can read the title; the task text is encrypted"; });
  setTimeout(() => $("#project").focus(), 50);
  $("#newtask").onsubmit = async (e) => {
    e.preventDefault();
    try {
      const f = { project: $("#project").value.trim(), title: $("#title").value || undefined, prompt: $("#prompt").value,
        mode: document.querySelector("input[name=mode]:checked").value, machine: $("#machine").value.trim(), agent: $("#agent").value.trim(), model: $("#model").value.trim(),
        tags: $("#tags").value.split(",").map((s) => s.trim()).filter(Boolean) };
      if (!SIGNING.loaded) await loadSigning();
      if (encOn()) {
        // The hub can read titles, so one is never taken from the task text: without a title of your own it gets a plain one.
        f.title = f.title || `Task in ${f.project}`;
        f.prompt = await sealText(f.prompt);
      }
      if (canSign() && f.machine) {
        // a signed task names its machine exactly
        const m = (await api("/api/machines")).find((x) => x.name.toLowerCase() === f.machine.toLowerCase());
        if (!m) throw new Error(`No machine is called ${f.machine}. Pick one from the list.`);
        f.machine = m.name;
      }
      if (canSign() && f.mode === "deploy" && !confirm(`This task finishes by itself. You are also signing what happens then:\n\n${planWords(acceptPlan(f.project), "auto")}`)) return;
      const r = await api("/api/tasks", await signed({ k: "task", project: f.project, mode: f.mode, agent: f.agent, model: f.model, machine: f.machine,
        create: false, body: f.prompt, ...(f.mode === "deploy" ? { plan: acceptPlan(f.project) } : {}) }, f));
      location.hash = `#/task/${r.task_id}`;
    } catch (err) { $("#out").textContent = err.message; }
  };
  api("/api/machines").then((ms) => {
    lamps(ms);
    const opt = (v, label) => `<option value="${esc(v)}">${esc(label || "")}</option>`;
    $("#dl-machines").innerHTML = ms.map((m) => opt(m.name, m.online ? "online" : "offline")).join("");
    const fill = () => {
      const pick = ms.filter((m) => !$("#machine").value || m.name === $("#machine").value);
      const agents = pick.flatMap((m) => (m.facts.agents || []));
      $("#dl-agents").innerHTML = [...new Set(agents.map((a) => a.id))].map((a) => opt(a)).join("");
      const models = agents.filter((a) => !$("#agent").value || a.id === $("#agent").value).flatMap((a) => (a.models || []).map((x) => [x, a.id]));
      $("#dl-models").innerHTML = models.map(([x, a]) => opt(x, a)).join("");
    };
    $("#machine").oninput = fill; $("#agent").oninput = fill; fill();
  }).catch(() => {});
}

// ---------------------------------------------------------------- routing

async function refresh() {
  let v = (location.hash.split("/")[1] || "board");
  if (v === "task") { // #/task/15: the board with that task open (links from notifications)
    const id = +location.hash.split("/")[2];
    if (id) openTask = id;
    v = "board";
  }
  document.querySelectorAll(".side [data-v]").forEach((a) => a.classList.toggle("on", a.dataset.v === (v === "new" ? "board" : v)));
  if (signedOut) { showSignIn(); return; }
  try {
    if (v === "machines") await viewMachines();
    else if (v === "settings") { if (!$("#settings") || Date.now() > holdUntil) await viewSettings(); }
    else if (v === "new") { if (!$("#newtask")) { await viewBoard(); viewNew(); } }
    else await viewBoard();
    if (openTask && !$("#panel .kinds")) await showTask(openTask);
    $("#err").textContent = "";
  } catch (e) { if (!signedOut && !$("#signin")) $("#err").textContent = `Can't reach the hub: ${e.message}`; }
}

// ---------------------------------------------------------------- phone notifications (PWA + Web Push)
// Install the board as an app, turn notifications on per device, pick kinds.

const NOTIFY_KINDS = [
  { key: "review", title: "Ready for review", note: "A task finished and is waiting for you to check it." },
  { key: "published", title: "Published", note: "The deploy finished or failed after you accepted, or a deploy-mode task was merged." },
  { key: "needs_you", title: "Needs you", note: "A task has a question, wants an approval, stopped or failed." },
  { key: "machines", title: "Machines", note: "A machine with running tasks went offline, or came back and started queued tasks." },
  { key: "access", title: "New machine, AI app or sign-in", note: "A machine was paired, an AI app was connected, or a device signed in to your board." },
];
const pushOk = "serviceWorker" in navigator && "PushManager" in window && "Notification" in window;
const isIOS = /iPad|iPhone|iPod/.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
const standalone = window.matchMedia("(display-mode: standalone)").matches || navigator.standalone === true;
let swReg = null, pushKey = null, swError = "";

if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("/sw.js", { scope: "/" }).then((r) => { swReg = r; updateBell(); }).catch((e) => { swError = e.message; updateBell(); });
  navigator.serviceWorker.addEventListener("message", (e) => { if (e.data && e.data.open) location.href = e.data.open; });
}
const deviceLabel = () => { const u = navigator.userAgent; return /iPhone/.test(u) ? "iPhone" : /iPad/.test(u) ? "iPad" : /Android/.test(u) ? "Android" : /Windows/.test(u) ? "Windows" : /Mac/.test(u) ? "Mac" : "Browser"; };
const pushPost = (path, body) => api(`/api/push/${path}`, body);
async function currentSub() { if (!pushOk || !swReg) return null; return swReg.pushManager.getSubscription(); }
async function updateBell() {
  const b = $("#bell"); if (!b) return; b.hidden = !("serviceWorker" in navigator);
  const sub = await currentSub().catch(() => null);
  const on = !!sub && Notification.permission === "granted";
  b.classList.toggle("on", on); b.textContent = on ? "Notifications on" : "Notifications";
}
function b64ToBytes(s) { const raw = atob((s + "=".repeat((4 - (s.length % 4)) % 4)).replace(/-/g, "+").replace(/_/g, "/")); return Uint8Array.from(raw, (c) => c.charCodeAt(0)); }

async function showNotify() {
  openTask = null;
  const head = (state) => `<div class="sheet-head"><div class="top"><h2>Notifications</h2><button class="quiet x" id="nclose" aria-label="Close">×</button></div>
    <span class="state ${state ? "in_progress" : ""}"><span class="dot"></span>${state ? `On for this ${esc(deviceLabel())}` : "Off on this device"}</span></div>`;
  const show = (html) => { openSheet(html); $("#nclose").onclick = closeSheet; };
  if (pushOk && !swReg && swError) {
    return show(head(false) + `<div class="sheet-body"><p class="hint">This window can't run the notification service (${esc(swError)}). Open the board in Chrome, Edge, Firefox or Safari, or install it as an app on your phone.</p></div>`);
  }
  if (!pushOk) {
    return show(head(false) + `<div class="sheet-body"><p class="hint">${isIOS && !standalone
      ? "On iPhone, add the board to your home screen first: Share, then Add to Home Screen. Open it from there and turn notifications on."
      : "This browser can't receive push notifications. On Android use Chrome; on iPhone add the board to the home screen first."}</p></div>`);
  }
  if (!pushKey) { try { pushKey = (await api("/api/push/key")).publicKey; } catch {} }
  let sub = await currentSub().catch(() => null);
  let kinds = ["review", "published"];
  if (sub) { try { kinds = (await pushPost("status", { endpoint: sub.endpoint })).kinds; } catch {} }
  const on = () => !!sub && Notification.permission === "granted";
  const render = (msg = "") => {
    show(head(on()) + `<div class="sheet-body"><h3>Send a notification to this device when</h3>
      <div class="kinds">${NOTIFY_KINDS.map((k) => `<label><input type="checkbox" data-k="${k.key}" ${kinds.includes(k.key) ? "checked" : ""}><span>${k.title}<small>${k.note}</small></span></label>`).join("")}</div>
      <div class="actions">${on() ? `<button id="ntest" class="primary">Send a test</button><button id="noff">Turn off on this device</button>`
        : `<button id="non" class="primary" ${!pushKey || Notification.permission === "denied" ? "disabled" : ""}>Turn on notifications</button>`}</div>
      <p class="note" id="nmsg">${esc(msg)}</p>
      ${Notification.permission === "denied" ? `<p class="hint">Notifications are blocked for this site. Allow them in the browser or phone settings, then come back.</p>` : ""}
      ${!standalone && !on() ? `<p class="hint">Install the board as an app first for the best result (${isIOS ? "Share, then Add to Home Screen" : "browser menu, then Install app"}).</p>` : ""}</div>`);
    document.querySelectorAll("[data-k]").forEach((cb) => (cb.onchange = async () => {
      kinds = NOTIFY_KINDS.map((x) => x.key).filter((k) => (k === cb.dataset.k ? cb.checked : kinds.includes(k)));
      if (on()) { try { await pushPost("subscribe", { subscription: sub.toJSON(), kinds, label: deviceLabel() }); $("#nmsg").textContent = "Saved."; } catch (e) { $("#nmsg").textContent = e.message; } }
    }));
    if ($("#ntest")) $("#ntest").onclick = async () => { try { await pushPost("test", { endpoint: sub.endpoint }); render("Sent. It should arrive in a few seconds."); } catch (e) { render(`Couldn't send it: ${e.message}`); } };
    if ($("#noff")) $("#noff").onclick = async () => { try { await pushPost("unsubscribe", { endpoint: sub.endpoint }); } catch {} await sub.unsubscribe().catch(() => {}); sub = null; render("Turned off on this device."); updateBell(); };
    if ($("#non")) $("#non").onclick = async () => {
      try {
        const perm = await Notification.requestPermission();
        if (perm !== "granted") return render("Notifications are blocked for this site. Allow them in the settings.");
        const reg = swReg || await navigator.serviceWorker.ready;
        swReg = reg;
        sub = await reg.pushManager.getSubscription() || await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: b64ToBytes(pushKey) });
        await pushPost("subscribe", { subscription: sub.toJSON(), kinds, label: deviceLabel() });
        render("Turned on. Try Send a test."); updateBell();
      } catch (e) { render(`Couldn't turn it on: ${e.message}`); }
    };
  };
  render();
}

// Sign out, in the header for anyone who signed in (on the hub's own PC there's nothing to sign out of).
async function signOut() {
  // this device's notifications belong to the account that's leaving: stop them first
  try { const sub = await currentSub(); if (sub) { await pushPost("unsubscribe", { endpoint: sub.endpoint }).catch(() => {}); await sub.unsubscribe().catch(() => {}); } } catch {}
  await fetch("/api/signout", { method: "POST" }).catch(() => {});
  try { localStorage.removeItem("lanely_token"); } catch {}
  location.href = "/";
}
const displayName = (me) => me.name === "local" ? "This PC" : (me.accountName && me.accountName !== "owner" ? me.accountName : "Owner");
const initial = (me) => (displayName(me).trim()[0] || "?").toUpperCase();
fetch("/api/me", { headers: token() ? { Authorization: "Bearer " + token() } : {} })
  .then((r) => (r.ok ? r.json() : null))
  .then((me) => {
    if (!me) return;
    $("#avatar").textContent = initial(me);
    $("#uname").textContent = displayName(me);
    $("#usub").textContent = me.name === "local" ? "Owner" : me.name;
    $("#me").hidden = false;
  })
  .catch(() => {});

window.addEventListener("hashchange", (e) => {
  if (!location.hash.startsWith("#/task/") && location.hash !== "#/new") { document.body.classList.remove("sheet"); openTask = null; }
  if ($("#settings") && location.hash.startsWith("#/settings") && (e.oldURL || "").includes("#/settings")) { showSettingsCat(); scrollTo(0, 0); return; }
  refresh();
});
addEventListener("resize", () => { if ($("#settings")) showSettingsCat(); });
refresh();
// Live: the hub says when a machine or task changed. The side bar's machines always follow; the page
// follows unless you're in the middle of something (typing, a form, a menu).
const quietPage = () => ["reply", "prompt", "project", "title", "machine", "agent", "model"].includes(document.activeElement?.id)
  || $("#newtask") || $("#panel .kinds") || $("#settings") || Date.now() < holdUntil;
const sideMachines = () => { if (!signedOut) fetch("/api/machines", { headers: token() ? { Authorization: "Bearer " + token() } : {} })
  .then((r) => (r.ok ? r.json() : null)).then((ms) => ms && lamps(ms)).catch(() => {}); };
let liveTimer = 0;
function onLive(what) {
  clearTimeout(liveTimer);
  liveTimer = setTimeout(() => {
    sideMachines();
    if (!quietPage()) refresh();
    else if (openTask && what === "task" && !$("#reply")?.value) showTask(openTask).catch(() => {});
  }, 250);
}
if (window.EventSource && !token()) {
  const es = new EventSource("/api/events");
  es.onmessage = (e) => onLive(e.data);
}
setInterval(sideMachines, 8000);   // and every few seconds anyway (tokens, proxies that drop the stream)

// Updates: the board knows which build it runs (from its own script address); when the hub has a
// newer one, it offers to reload. In the installed app this is how you update: no reinstall needed.
const MY_BUILD = (document.querySelector('script[src^="/app.js"]')?.getAttribute("src") || "").split("v=")[1] || "";
let updateShown = false;
async function checkForUpdate(manual) {
  try {
    const v = await fetch("/version", { cache: "no-store" }).then((r) => r.json());
    if (swReg) swReg.update().catch(() => {});
    const newer = MY_BUILD && v.board && v.board !== MY_BUILD;
    if (newer && !updateShown) {
      updateShown = true;
      const bar = document.createElement("div");
      bar.className = "update-bar"; bar.setAttribute("role", "status");
      bar.innerHTML = `<span>A new version is ready.</span><button class="primary" id="doupdate">Reload</button><button class="quiet" id="later">Later</button>`;
      document.body.append(bar);
      $("#doupdate").onclick = () => location.reload();
      $("#later").onclick = () => bar.remove();
    }
    return { newer, build: v.board, version: v.version };
  } catch { return { newer: false, error: true }; }
}
setInterval(() => checkForUpdate(), 5 * 60 * 1000);
document.addEventListener("visibilitychange", () => { if (!document.hidden) checkForUpdate(); });   // back in the app
setTimeout(() => checkForUpdate(), 3000);

// live refresh, but never while you're typing or reading the notification settings
setInterval(() => {
  const typing = ["reply", "prompt", "project", "title", "machine", "agent", "model"].includes(document.activeElement?.id);
  if (!typing && !$("#newtask") && !$("#panel .kinds") && !$("#settings") && Date.now() > holdUntil) refresh();
}, 5000);
