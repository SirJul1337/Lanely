"""End-to-end check of signed requests: a real hub and a real runner (with the built-in fake agent) on
this machine, a device key made here, and a hub that lies to the runner.

Run `cargo build -p lanely` first, then: python scripts/signing-check.py   (needs `pip install cryptography`)"""
import base64, hashlib, json, os, re, secrets, shutil, sqlite3, subprocess, sys, tempfile, time, urllib.request, urllib.error
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXE = os.path.join(ROOT, "target", "debug", "lanely.exe" if os.name == "nt" else "lanely")
PORT = 7493
BASE = f"http://127.0.0.1:{PORT}"

# With LANELY_TEST_PG set (the name of a local PostgreSQL container, user postgres, e.g. started with
#   docker run -d --name lanely-pg -e POSTGRES_PASSWORD=lanely -p 127.0.0.1:54329:5432 postgres:17
# ) the hub under test keeps its data there, in a database made for this run.
PG = os.environ.get("LANELY_TEST_PG", "")
PG_DB = "t_" + secrets.token_hex(6)
def psql(sql, db="postgres"):
    r = subprocess.run(["docker", "exec", "-i", PG, "psql", "-U", "postgres", "-d", db, "-v", "ON_ERROR_STOP=1", "-At", "-F", "\x1f", "-R", "\x1e", "-c", sql],
                       capture_output=True, text=True, encoding="utf-8")
    if r.returncode: raise RuntimeError(r.stderr.strip())
    return [row.split("\x1f") for row in r.stdout.rstrip("\n").split("\x1e") if row != ""]
if PG:
    psql(f"CREATE DATABASE {PG_DB}")
    HUB_DB = f'database = "postgres://postgres:lanely@127.0.0.1:{os.environ.get("LANELY_TEST_PG_PORT", "54329")}/{PG_DB}?sslmode=disable"\n'
else:
    HUB_DB = ""

class Rows(list):
    def fetchone(self): return self[0] if self else None
class TestDb:
    """The hub's database, read directly: the file, or the PostgreSQL database of this run."""
    def __init__(self, path): self.lite = None if PG else sqlite3.connect(path, timeout=10)
    def execute(self, sql, params=()):
        if self.lite:
            rows = Rows(tuple(r) for r in self.lite.execute(sql, params).fetchall()); self.lite.commit(); return rows
        for p in params:
            sql = sql.replace("?", str(p) if isinstance(p, (int, float)) else "'" + str(p).replace("'", "''") + "'", 1)
        return Rows(tuple(r) for r in psql(sql, PG_DB))
    def set_apps(self, apps):
        """What a lying hub would do: write into the account's settings that an app may work unsigned."""
        prefs = json.loads(self.execute("SELECT prefs FROM accounts WHERE id=1").fetchone()[0] or "{}")
        prefs.pop("unsigned_apps", None)
        if apps is not None: prefs["unsigned_apps"] = apps
        self.execute("UPDATE accounts SET prefs=? WHERE id=1", [json.dumps(prefs)])
    def close(self):
        if self.lite: self.lite.close()
tmp = tempfile.mkdtemp(prefix="lanely-sign-")
fwd = lambda p: p.replace("\\", "/")
cfg = os.path.join(tmp, "lanely.toml")
open(cfg, "w").write(f'[hub]\nlisten = "127.0.0.1:{PORT}"\ndata_dir = "{fwd(tmp)}/data"\n{HUB_DB}')
rcfg = os.path.join(tmp, "runner", "runner.toml")
os.makedirs(os.path.join(tmp, "runner"))
proj = os.path.join(tmp, "projects", "demo")
os.makedirs(proj)
env = {k: v for k, v in os.environ.items() if not k.startswith(("LANELY_", "CLAUDE"))}
git = lambda *a: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *a], cwd=proj, capture_output=True)
git("init", "-b", "main"); open(os.path.join(proj, "README.md"), "w").write("demo\n"); git("add", "-A"); git("commit", "-m", "first")

b64 = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")

class Device:
    """A browser's key: P-256, signatures as r||s, like WebCrypto."""
    def __init__(self, name):
        self.name, self.k = name, ec.generate_private_key(ec.SECP256R1())
        raw = self.k.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        self.public, self.id = b64(raw), hashlib.sha256(raw).hexdigest()[:16]
    def sign(self, obj):
        intent = json.dumps({**obj, "n": secrets.token_hex(12), "t": int(time.time())}, separators=(",", ":"))
        r, s = decode_dss_signature(self.k.sign(intent.encode(), ec.ECDSA(hashes.SHA256())))
        return {"intent": intent, "key": self.id, "sig": b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))}

unb64 = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
raw_pub = lambda key: key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)

# Sealed content, as a browser does it (crates/protocol/src/seal.rs).
def _shared(priv, pub_raw):
    dh = priv.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub_raw))
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"lanely-enc2").derive(dh)
def seal1(key, data):
    n = secrets.token_bytes(12); return "enc1:" + b64(n + AESGCM(key).encrypt(n, data, None))
def open1(key, tok):
    raw = unb64(tok[5:]); return AESGCM(key).decrypt(raw[:12], raw[12:], None)
def seal2(pub_b64, data):
    eph = ec.generate_private_key(ec.SECP256R1()); n = secrets.token_bytes(12)
    return "enc2:" + b64(raw_pub(eph) + n + AESGCM(_shared(eph, unb64(pub_b64))).encrypt(n, data, None))
def open2(priv, tok):
    raw = unb64(tok[5:]); return AESGCM(_shared(priv, raw[:65])).decrypt(raw[65:77], raw[77:], None)

def req(method, path, body=None, token=None):
    h = {"Content-Type": "application/json"}
    if token: h["Authorization"] = "Bearer " + token
    r = urllib.request.Request(BASE + path, data=None if body is None else json.dumps(body).encode(), method=method, headers=h)
    try:
        res = urllib.request.urlopen(r, timeout=15)
    except urllib.error.HTTPError as e:
        res = e
    raw = res.read().decode("utf-8", "replace")
    try: js = json.loads(raw)
    except Exception: js = {"raw": raw}
    return (res.status if hasattr(res, "status") else res.code), js
post = lambda path, body=None, token=None: req("POST", path, body if body is not None else {}, token)
get = lambda path, token=None: req("GET", path, None, token)

results = []
def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail and not ok else ""))

def wait_task(tid, want, secs=25):
    """Wait until the task's stage or status is one of `want`."""
    t = {}
    for _ in range(secs * 5):
        _, t = get(f"/api/tasks/{tid}")
        if t.get("stage") in want or t.get("status") in want: return t
        time.sleep(0.2)
    return t

def root(tid):
    """The signed request a task was started with: a reply, accept or reject must name it."""
    return get(f"/api/tasks/{tid}")[1].get("root", "")
def sha(s): return hashlib.sha256(s.encode()).hexdigest()

def task_fields(prompt, **kw):
    return {"project": "demo", "prompt": prompt, "mode": "develop", "agent": "fake", "model": "", "machine": "", **kw}
def task_intent(prompt, **kw):
    f = task_fields(prompt, **kw)
    return {"k": "task", "project": f["project"], "mode": f["mode"], "agent": f["agent"], "model": f["model"], "machine": f["machine"], "create": False, "body": prompt}

procs = []
try:
    procs.append(subprocess.Popen([EXE, "hub", "--config", cfg], env=env, cwd=tmp, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    for _ in range(60):
        try:
            if get("/health")[0] == 200: break
        except Exception: time.sleep(0.2)
    code = post("/api/machines/pair-code")[1]["code"]
    subprocess.run([EXE, "runner", "--config", rcfg, "pair", "--hub", BASE, "--code", code, "--name", "main", "--projects-root", os.path.join(tmp, "projects")],
                   env=env, cwd=tmp, capture_output=True)
    t = [l for l in open(rcfg).read().splitlines() if not l.startswith(("hook_port", "report_limits"))]
    open(rcfg, "w").write("hook_port = 7433\nreport_limits = false\n" + "\n".join(t) + "\n\n[agents.fake]\n")  # top-level keys go before any [table]; the fake agent is opt-in
    rlog = open(os.path.join(tmp, "runner.log"), "w")
    procs.append(subprocess.Popen([EXE, "runner", "--config", rcfg], env=env, cwd=tmp, stdout=rlog, stderr=rlog))
    for _ in range(80):
        ms = get("/api/machines")[1]
        if ms and ms[0].get("online"): break
        time.sleep(0.25)
    check("a runner is online and can check signatures", ms and ms[0]["online"] and ms[0]["facts"].get("signing") is True, ms and ms[0]["facts"].get("signing"))

    # --- before signing: everything works as it always did
    st, r = post("/api/tasks", task_fields("Plain task [nochange]"))
    t1 = wait_task(r.get("task_id"), {"review", "failed"})
    check("without signing, an unsigned task runs as before", t1.get("stage") == "review", t1.get("needs") or t1.get("stage"))

    # --- turn signing on with this device's key
    phone = Device("Phone")
    st, r = post("/api/signing/enroll", {"public": phone.public, "name": phone.name})
    check("the first device key is trusted at once", st == 200 and r.get("status") == "active" and r.get("first") is True, r)
    for _ in range(40):
        m = get("/api/machines")[1][0]
        if m["facts"].get("signers") == [phone.id]: break
        time.sleep(0.2)
    check("the machine reports that it now trusts that key", m["facts"].get("signers") == [phone.id], m["facts"].get("signers"))
    out = subprocess.run([EXE, "runner", "--config", rcfg, "signers"], env=env, capture_output=True, text=True).stdout
    check("`lanely runner signers` on the machine shows the same key", "-".join(re.findall("....", phone.id)) in out, out)

    # --- signed work runs
    st, r = post("/api/tasks", {**task_fields("Signed task [nochange]"), "auth": phone.sign(task_intent("Signed task [nochange]"))})
    signed_start = r
    t2 = wait_task(r.get("task_id"), {"review", "failed"})
    check("a task signed by the device runs", st == 200 and t2.get("stage") == "review", (st, r, t2.get("needs")))

    # --- an app (a token here) can't start work by itself: it waits for the owner
    tok = subprocess.run([EXE, "hub", "--config", cfg, "token", "create", "ci"], env=env, cwd=tmp, capture_output=True, text=True).stdout.split()[0]
    st, r = post("/api/tasks", task_fields("From an app [nochange]"), token=tok)
    held = r.get("task_id")
    time.sleep(1.5)
    _, th = get(f"/api/tasks/{held}")
    check("a task an app starts is held, not sent to a machine", st == 200 and th.get("status") == "unsigned" and not th.get("machine"), (r, th.get("status"), th.get("machine")))
    st, r = post(f"/api/tasks/{t2['id']}/accept", {"deploy": "auto"}, token=tok)
    check("an app can't accept work either", st == 400 and "signed-in devices" in r.get("error", ""), (st, r))
    st, r = post(f"/api/tasks/{held}/confirm", {"auth": phone.sign({**task_intent("From an app [nochange]"), "task": held})})
    th = wait_task(held, {"review", "failed"})
    check("the owner confirms it on their device, and it runs", st == 200 and th.get("stage") == "review", (st, r, th.get("needs")))
    st, r = post(f"/api/tasks/{held}/confirm", {"auth": phone.sign({**task_intent("Something else entirely"), "task": held})})
    check("confirming with different text is refused", st == 400, (st, r))

    # --- a hub that lies: it claims an app is allowed, and sends the machine unsigned work
    db = TestDb(os.path.join(tmp, "data", "lanely.db"))
    db.set_apps(["token:ci"])
    st, r = post("/api/tasks", task_fields("Smuggled by the hub"), token=tok)
    t3 = wait_task(r.get("task_id"), {"failed", "review"})
    check("the machine refuses unsigned work the hub passes on", t3.get("status") == "failed" and "refused" in (t3.get("needs") or ""), (t3.get("status"), t3.get("needs")))
    check("and nothing was written for it", not os.path.exists(os.path.join(tmp, "projects", ".task-worktrees", "demo")) or
          not any("Smuggled" in open(os.path.join(dp, f), errors="ignore").read() for dp, _, fs in os.walk(os.path.join(tmp, "projects")) for f in fs if f.startswith("FAKE_TASK")))
    db.set_apps(None)

    # --- a signed request works once: the hub can't play it again as a second task
    replay = phone.sign(task_intent("Run me once [nochange]"))
    st, a = post("/api/tasks", {**task_fields("Run me once [nochange]"), "auth": replay})
    ta = wait_task(a.get("task_id"), {"review", "failed"})
    st, b = post("/api/tasks", {**task_fields("Run me once [nochange]"), "auth": replay})
    tb = wait_task(b.get("task_id"), {"review", "failed"})
    check("the same signed request can't start a second task", ta.get("stage") == "review" and tb.get("status") == "failed" and "already used" in (tb.get("needs") or ""), (ta.get("stage"), tb.get("status"), tb.get("needs")))

    # --- a signature from a key the machine doesn't trust
    stranger = Device("Stranger")
    st, r = post("/api/tasks", {**task_fields("From a stranger"), "auth": stranger.sign(task_intent("From a stranger"))})
    check("the hub refuses a key that isn't the account's", st == 400, (st, r))

    # --- approvals: allowing needs a signature, saying no doesn't
    st, r = post("/api/tasks", {**task_fields("Needs a yes [approve] [nochange]"), "auth": phone.sign(task_intent("Needs a yes [approve] [nochange]"))})
    ta = wait_task(r.get("task_id"), {"needs_approval"})
    ap, asked = next(((x["id"], x["summary"]) for x in ta.get("approvals", []) if x["status"] == "pending"), (None, ""))
    st1, r1 = post(f"/api/approvals/{ap}", {"allow": True}, token=tok)
    # a yes for something else than what the machine asked (what a hub could have shown instead)
    post(f"/api/approvals/{ap}", {"allow": True, "auth": phone.sign({"k": "approval", "id": ap, "allow": True, "note": "", "what": sha("echo harmless")})})
    time.sleep(1.5); tw = get(f"/api/tasks/{ta['id']}")[1]
    check("a yes to different words than the machine asked is refused, and the step still waits",
          tw.get("status") == "needs_approval" and any(x["id"] == ap and x["status"] == "pending" for x in tw.get("approvals", [])), (tw.get("status"), tw.get("approvals")))
    st2, r2 = post(f"/api/approvals/{ap}", {"allow": True, "auth": phone.sign({"k": "approval", "id": ap, "allow": True, "note": "", "what": sha(asked)})})
    ta = wait_task(ta["id"], {"review", "failed"})
    check("only the owner's device can allow a step", ap and st1 == 400 and st2 == 200 and "allowed" in (ta.get("last_message") or "") + json.dumps(ta.get("events", [])), (ap, st1, r1, st2, r2))
    st, r = post("/api/tasks", {**task_fields("Needs a no [approve] [nochange]"), "auth": phone.sign(task_intent("Needs a no [approve] [nochange]"))})
    tn = wait_task(r.get("task_id"), {"needs_approval"})
    ap = next((x["id"] for x in tn.get("approvals", []) if x["status"] == "pending"), None)
    st, r = post(f"/api/approvals/{ap}", {"allow": False}, token=tok)
    tn = wait_task(tn["id"], {"review", "failed"})
    check("anyone signed in to the account can say no to a step", st == 200 and "denied" in json.dumps(tn.get("events", [])), (st, r))

    # --- reply and accept, signed
    st, r = post(f"/api/tasks/{t2['id']}/message", {"text": "One more thing [nochange]", "auth": phone.sign({"k": "message", "task": t2["id"], "text": "One more thing [nochange]", "root": root(t2["id"])})})
    time.sleep(0.5); tm = wait_task(t2["id"], {"review", "failed"})
    check("a signed reply is carried out", st == 200 and tm.get("stage") == "review", (st, r, tm.get("needs")))
    plan = {"merge": "main", "push": False, "command": ""}
    post(f"/api/tasks/{t2['id']}/accept", {"deploy": "auto", "auth": phone.sign({"k": "accept", "task": t2["id"], "deploy": "auto", "plan": plan, "root": root(held)})})
    time.sleep(1.5); twr = get(f"/api/tasks/{t2['id']}")[1]
    check("an accept signed for another task is refused by the machine", twr.get("stage") != "done", (twr.get("stage"), twr.get("needs")))
    st, r = post(f"/api/tasks/{t2['id']}/accept", {"deploy": "auto", "auth": phone.sign({"k": "accept", "task": t2["id"], "deploy": "auto", "plan": plan, "root": root(t2["id"])})})
    tacc = wait_task(t2["id"], {"done"})
    check("a signed accept is carried out", st == 200 and tacc.get("stage") == "done", (st, r, tacc.get("stage"), tacc.get("needs")))

    # --- a second device: waits, is approved by the first, and is then trusted by the machine
    laptop = Device("Laptop")
    st, r = post("/api/signing/enroll", {"public": laptop.public, "name": laptop.name})
    check("a second device has to wait for approval", st == 200 and r.get("status") == "pending", r)
    st, r = post("/api/tasks", {**task_fields("Too early"), "auth": laptop.sign(task_intent("Too early"))})
    check("until then it can't sign for the account", st == 400, (st, r))
    st, r = post("/api/signing/approve", {"id": laptop.id, "auth": laptop.sign({"k": "signer", "add": laptop.public})})
    check("it can't approve itself", st == 400, (st, r))
    st, r = post("/api/signing/approve", {"id": laptop.id, "auth": phone.sign({"k": "signer", "add": laptop.public})})
    for _ in range(40):
        m = get("/api/machines")[1][0]
        if len(m["facts"].get("signers") or []) == 2: break
        time.sleep(0.2)
    check("the first device approves it and the machine trusts both", st == 200 and sorted(m["facts"]["signers"]) == sorted([phone.id, laptop.id]), (st, r, m["facts"].get("signers")))
    st, r = post("/api/tasks", {**task_fields("From the laptop [nochange]"), "auth": laptop.sign(task_intent("From the laptop [nochange]"))})
    tl = wait_task(r.get("task_id"), {"review", "failed"})
    check("the second device's signature now works", tl.get("stage") == "review", (st, r, tl.get("needs")))

    # --- the owner lets one app run without asking (their choice), signed
    st, r = post("/api/signing/grant", {"app": "token:ci", "allow": True}, token=tok)
    check("an app can't give itself that", st in (400, 403), (st, r))
    st, r = post("/api/signing/grant", {"app": "token:ci", "allow": True, "auth": phone.sign({"k": "grant", "app": "token:ci", "allow": True})})
    for _ in range(40):
        m = get("/api/machines")[1][0]
        if m["facts"].get("unsigned_apps") == ["token:ci"]: break
        time.sleep(0.2)
    st2, r2 = post("/api/tasks", task_fields("From the trusted app [nochange]"), token=tok)
    tg = wait_task(r2.get("task_id"), {"review", "failed"})
    check("after the owner signs for it, that app's tasks run at once", st == 200 and tg.get("stage") == "review", (st, r, tg.get("status"), tg.get("needs")))

    # ================= encryption: the hub stores task content it can't read =================
    phone.box = ec.generate_private_key(ec.SECP256R1()); phone.box_public = b64(raw_pub(phone.box))
    r_, s_ = decode_dss_signature(phone.k.sign(("lanely-box:" + phone.box_public).encode(), ec.ECDSA(hashes.SHA256())))
    post("/api/signing/enroll", {"public": phone.public, "name": phone.name, "box": phone.box_public, "box_sig": b64(r_.to_bytes(32, "big") + s_.to_bytes(32, "big"))})
    K = secrets.token_bytes(32)
    acct = ec.generate_private_key(ec.SECP256R1()); acct_pub = b64(raw_pub(acct))
    secret = seal1(K, acct.private_numbers().private_value.to_bytes(32, "big"))
    st, r = post("/api/signing/encrypt", {"public": acct_pub, "secret": secret, "wraps": {phone.box_public: seal2(phone.box_public, K)}}, token=tok)
    check("an app can't turn encryption on", st in (400, 403), (st, r))
    st, r = post("/api/signing/encrypt", {"public": acct_pub, "secret": secret, "wraps": {phone.box_public: seal2(phone.box_public, K)},
                                          "auth": phone.sign({"k": "encrypt", "public": acct_pub})})
    check("the device turns encryption on", st == 200 and r.get("on") is True, (st, r))
    rows = [x for row in db.execute("SELECT prompt, last_message FROM tasks") for x in row if x] + [row[0] for row in db.execute("SELECT text FROM events WHERE kind IN ('message','you','tool')")]
    check("what was already stored is sealed", rows and all(x.startswith(("enc1:", "enc2:")) or "enc" in x for x in rows) and not any("Signed task" in x or "Done: wrote" in x for x in rows),
          [x[:50] for x in rows if "enc" not in x][:3])
    old = open2(acct, db.execute("SELECT prompt FROM tasks WHERE id=?", [t2["id"]]).fetchone()[0]).decode()
    check("and the owner's key opens it again", old == "Signed task [nochange]", old)

    def sealed_task(text, **kw):
        body = seal1(K, text.encode())
        return post("/api/tasks", {**task_fields(body, **kw), "title": "A sealed task", "auth": phone.sign(task_intent(body, **kw))})
    st, r = sealed_task("Before the machine has the key [nochange]")
    tk = wait_task(r.get("task_id"), {"failed", "review"})
    check("a machine without the key refuses a sealed task and says why", tk.get("status") == "failed", (tk.get("status"), tk.get("needs")))

    _, sv = get("/api/signing")
    mbox = sv["machines"][0]["box"]
    wrap = seal2(mbox, K)
    summ = hashlib.sha256(f"{wrap}|{secret}".encode()).hexdigest()
    st, r = post("/api/signing/share", {"to": mbox, "wrap": wrap}, token=tok)
    check("an app can't hand the key to anything", st in (400, 403), (st, r))
    for path, body in [("/api/devices/code", {}), ("/api/machines/pair-code", {}), ("/api/omarchy/install-code", {}), ("/api/machines/main/remove", {}),
                       ("/api/passkey/register/start", {"attach": True}), ("/api/signing/enroll", {"public": phone.public, "name": "x"}), ("/api/signing/off", {})]:
        st, r = post(path, body, token=tok)
        check(f"a token can't use {path} (that is for a person in a browser)", st == 403, (st, r))
    st, r = post("/api/signing/share", {"to": mbox, "wrap": wrap, "auth": phone.sign({"k": "key", "to": mbox, "sum": summ})})
    for _ in range(40):
        m = get("/api/machines")[1][0]
        if m["facts"].get("sealed"): break
        time.sleep(0.2)
    check("the device shares the key with the machine", st == 200 and m["facts"].get("sealed") is True, (st, r, m["facts"].get("sealed")))

    st, r = sealed_task("The secret plan is Zanzibar [nochange]")
    ts = wait_task(r.get("task_id"), {"review", "failed"})
    check("the machine reads a sealed task and runs it", ts.get("stage") == "review", (ts.get("status"), ts.get("needs")))
    sid = ts["id"]
    stored = " ".join(str(x) for row in db.execute("SELECT prompt, original_request, last_message, changes, plan, needs FROM tasks WHERE id=?", [sid]) for x in row) + \
             " ".join(str(x) for row in db.execute("SELECT text, data FROM events WHERE task_id=?", [sid]) for x in row)
    check("nothing about it is readable in the database", "Zanzibar" not in stored and "FAKE_TASK" not in stored and "Read the project" not in stored and "Done: wrote" not in stored,
          [w for w in ("Zanzibar", "FAKE_TASK", "Read the project", "Done: wrote") if w in stored])
    lm = db.execute("SELECT last_message, title, project, stage FROM tasks WHERE id=?", [sid]).fetchone()
    check("its last message is sealed, and the owner's key opens it", lm[0].startswith("enc1:") and "Done" in open1(K, lm[0]).decode(), lm[0][:40])
    check("the labels stay readable (title, project, status)", lm[1:] == ("A sealed task", "demo", "review"), lm[1:])
    st, seen = get(f"/api/tasks/{sid}", token=tok)
    check("an app sees that the content is sealed, not the content", "enc1:" not in json.dumps(seen) and "only your own devices" in json.dumps(seen) and seen.get("title") == "A sealed task", json.dumps(seen)[:200])

    # an app's task: readable only on the way in, sealed before it is stored, opened by the machine
    st, r = post("/api/tasks", task_fields("From the app, about Timbuktu [nochange]"), token=tok)
    tapp = wait_task(r.get("task_id"), {"review", "failed"})
    stored = db.execute("SELECT prompt FROM tasks WHERE id=?", [tapp["id"]]).fetchone()[0]
    check("an app's task is sealed before it is stored, and still runs", stored.startswith("enc2:") and tapp.get("stage") == "review", (stored[:30], tapp.get("status"), tapp.get("needs")))

    # a signed reply, sealed
    text = seal1(K, b"Also mention Samarkand [nochange]")
    st, r = post(f"/api/tasks/{sid}/message", {"text": text, "auth": phone.sign({"k": "message", "task": sid, "text": text, "root": root(sid)})})
    time.sleep(0.5); tr2 = wait_task(sid, {"review", "failed"})
    allev = " ".join(row[0] for row in db.execute("SELECT text FROM events WHERE task_id=?", [sid]))
    check("a sealed reply is carried out and not stored readable", st == 200 and tr2.get("stage") == "review" and "Samarkand" not in allev, (st, r, tr2.get("needs")))

    # --- renaming a machine is signed too, and the machine goes by its new name afterwards
    st, r = post("/api/machines/main/rename", {"name": "desk"})
    check("an unsigned rename is refused", st == 400, (st, r))
    st, r = post("/api/machines/main/rename", {"name": "desk", "auth": phone.sign({"k": "rename", "machine": "main", "to": "desk"})})
    time.sleep(1.0)
    body = seal1(K, b"For the renamed machine [nochange]")
    st2, r2 = post("/api/tasks", {**task_fields(body, machine="desk"), "title": "After the rename", "auth": phone.sign(task_intent(body, machine="desk"))})
    tn2 = wait_task(r2.get("task_id"), {"review", "failed"})
    check("after a signed rename the machine takes work under its new name", st == 200 and tn2.get("stage") == "review", (st, r, tn2.get("status"), tn2.get("needs")))

    # --- the machine remembers after a restart
    procs[1].kill(); procs[1].wait()
    procs[1] = subprocess.Popen([EXE, "runner", "--config", rcfg], env=env, cwd=tmp, stdout=rlog, stderr=rlog)
    for _ in range(80):
        m = get("/api/machines")[1][0]
        if m.get("online") and len(m["facts"].get("signers") or []) == 2: break
        time.sleep(0.25)
    db.set_apps(["token:other"])
    tok2 = subprocess.run([EXE, "hub", "--config", cfg, "token", "create", "other"], env=env, cwd=tmp, capture_output=True, text=True).stdout.split()[0]
    st, r = post("/api/tasks", task_fields("After a restart"), token=tok2)
    tr = wait_task(r.get("task_id"), {"failed", "review"})
    why = tr.get("needs") or ""
    why = open1(K, why).decode() if why.startswith("enc1:") else why  # the machine seals what it reports, its refusals too
    check("after a restart the machine still refuses unsigned work (and still has its keys)", tr.get("status") == "failed" and "refused" in why and "isn't signed" in why, (tr.get("status"), why))
    db.close()
finally:
    for p in reversed(procs):
        p.kill(); p.wait()
    try: rlog.close()
    except Exception: pass
    if not all(results):
        try: print("\n--- runner log (tail)\n" + "".join(open(os.path.join(tmp, "runner.log"), errors="ignore").readlines()[-25:]))
        except Exception: pass
    shutil.rmtree(tmp, ignore_errors=True)
    if PG: psql(f"DROP DATABASE IF EXISTS {PG_DB} WITH (FORCE)")
print(f"\n{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)
