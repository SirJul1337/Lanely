"""End-to-end check of Discord and Telegram notifications, against a real hub and stand-ins for
Discord's webhook and Telegram's bot API on this machine (nothing is sent to the real services).

Run `cargo build -p lanely` first, then: python scripts/chat-check.py"""
import http.server, json, os, shutil, subprocess, sys, tempfile, threading, time, urllib.request, urllib.error

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXE = os.path.join(ROOT, "target", "debug", "lanely.exe" if os.name == "nt" else "lanely")
PORT, FAKE = 7491, 7480
BASE = f"http://127.0.0.1:{PORT}"
TOKEN = "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw_"
HOOK = f"http://127.0.0.1:{FAKE}/hook/123456789012345678/abcdefghijklmnopqrstuvwxyz"

# With LANELY_TEST_PG set (a local PostgreSQL container, see scripts/signing-check.py) the hub keeps its data there.
PG = os.environ.get("LANELY_TEST_PG", "")
PG_DB = "t_" + os.urandom(6).hex()
def psql(sql, db="postgres"):
    r = subprocess.run(["docker", "exec", "-i", PG, "psql", "-U", "postgres", "-d", db, "-v", "ON_ERROR_STOP=1", "-At", "-c", sql], capture_output=True, text=True)
    if r.returncode: raise RuntimeError(r.stderr.strip())
    return r.stdout
HUB_DB = ""
if PG:
    psql(f"CREATE DATABASE {PG_DB}")
    HUB_DB = f'database = "postgres://postgres:lanely@127.0.0.1:{os.environ.get("LANELY_TEST_PG_PORT", "54329")}/{PG_DB}?sslmode=disable"\n'

sent = {"discord": [], "telegram": []}   # what the stand-ins received
updates = []                              # what "people wrote to the bot"
discord_gone = [False]

class Fake(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        def answer(code, obj=None):
            data = b"" if obj is None else json.dumps(obj).encode()
            self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
        if self.path.startswith("/hook/"):
            if discord_gone[0]: return answer(404, {"message": "Unknown Webhook"})
            sent["discord"].append(body); return answer(204)
        if self.path == f"/bot{TOKEN}/getMe": return answer(200, {"ok": True, "result": {"id": 1, "is_bot": True, "username": "lanely_test_bot"}})
        if self.path == f"/bot{TOKEN}/getUpdates": return answer(200, {"ok": True, "result": updates})
        if self.path == f"/bot{TOKEN}/sendMessage": sent["telegram"].append(body); return answer(200, {"ok": True, "result": {"message_id": len(sent["telegram"])}})
        return answer(401, {"ok": False, "error_code": 401, "description": "Unauthorized"})
srv = http.server.ThreadingHTTPServer(("127.0.0.1", FAKE), Fake)
threading.Thread(target=srv.serve_forever, daemon=True).start()

tmp = tempfile.mkdtemp(prefix="lanely-chat-")
cfg = os.path.join(tmp, "lanely.toml")
open(cfg, "w").write(f'[hub]\nlisten = "127.0.0.1:{PORT}"\ndata_dir = "{tmp.replace(chr(92), "/")}/data"\npublic_url = "{BASE}"\n{HUB_DB}')
env = {k: v for k, v in os.environ.items() if not k.startswith("LANELY_")}
env.update(LANELY_TEST_TELEGRAM_API=f"http://127.0.0.1:{FAKE}", LANELY_TEST_DISCORD_HOOK=f"http://127.0.0.1:{FAKE}/hook/")

def req(method, path, body=None, token=None):
    h = {"Content-Type": "application/json"}
    if token: h["Authorization"] = "Bearer " + token
    r = urllib.request.Request(BASE + path, data=None if body is None else json.dumps(body).encode(), method=method, headers=h)
    try: res = urllib.request.urlopen(r, timeout=20)
    except urllib.error.HTTPError as e: res = e
    raw = res.read().decode("utf-8", "replace")
    try: js = json.loads(raw)
    except Exception: js = {"raw": raw}
    return (res.status if hasattr(res, "status") else res.code), js
post = lambda p, b=None, token=None: req("POST", p, b if b is not None else {}, token)
get = lambda p, token=None: req("GET", p, None, token)

results = []
def check(name, ok, detail=""):
    results.append(bool(ok)); print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail and not ok else ""))
def wait_for(fn, secs=6):
    for _ in range(secs * 10):
        if fn(): return True
        time.sleep(0.1)
    return False
def pair(name):
    code = post("/api/machines/pair-code")[1]["code"]
    return post("/api/pair", {"code": code, "name": name})

hub = None
try:
    hub = subprocess.Popen([EXE, "hub", "--config", cfg], env=env, cwd=tmp, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(60):
        try:
            if get("/health")[0] == 200: break
        except Exception: time.sleep(0.2)

    # --- Discord
    for bad in ["https://evil.example/api/webhooks/123456789012345678/abcdefghijklmnop", "http://127.0.0.1:1/x", "https://discord.com@127.0.0.1/api/webhooks/1/a", ""]:
        st, r = post("/api/chat/discord", {"url": bad})
        if st != 400: break
    check("only a Discord webhook address is accepted", st == 400, (bad, st, r))
    st, r = post("/api/chat/discord", {"url": HOOK, "label": "#builds"})
    did = r.get("id")
    check("a Discord webhook is added, and gets a first message", st == 200 and len(sent["discord"]) == 1 and sent["discord"][0].get("allowed_mentions") == {"parse": []}, (st, r, sent["discord"]))

    # --- Telegram
    st, r = post("/api/chat/telegram", {"token": "nonsense"})
    st2, r2 = post("/api/chat/telegram", {"token": "987654321:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw_"})
    check("a wrong bot token is refused (also one Telegram doesn't know)", st == 400 and st2 == 400 and "987654321" not in json.dumps(r2), (st, r, st2, r2))
    st, r = post("/api/chat/telegram", {"token": TOKEN})
    tid, code = r.get("id"), r.get("code", "")
    check("a bot is added and waits for its code", st == 200 and r.get("bot") == "lanely_test_bot" and len(code) >= 8 and r.get("linked") is False, r)
    st, r = post("/api/chat/link", {"id": tid})
    check("linking before the code was sent says what to do", st == 400 and "/start" in r.get("error", ""), (st, r))
    updates.append({"update_id": 1, "message": {"message_id": 1, "chat": {"id": 999, "type": "private", "first_name": "Someone"}, "text": "/start wrongcode"}})
    updates.append({"update_id": 2, "message": {"message_id": 2, "chat": {"id": -4242, "type": "group", "title": "Team"}, "text": f"/start {code}"}})
    st, r = post("/api/chat/link", {"id": tid})
    check("the bot is linked to the chat where the code was sent, and says hello there",
          st == 200 and len(sent["telegram"]) == 1 and str(sent["telegram"][0]["chat_id"]) == "-4242", (st, r, sent["telegram"]))

    # --- what the board (and an app) gets to see
    st, lst = get("/api/chat")
    raw = json.dumps(lst)
    check("the list never gives the webhook address or the bot token back", st == 200 and len(lst) == 2 and TOKEN not in raw and "abcdefghijklmnop" not in raw and "/hook/" not in raw, raw[:300])
    tok = subprocess.run([EXE, "hub", "--config", cfg, "token", "create", "ci"], env=env, cwd=tmp, capture_output=True, text=True).stdout.split()[0]
    s1 = get("/api/chat", token=tok)[0]
    s2 = post("/api/chat/discord", {"url": HOOK}, token=tok)[0]
    s3 = post("/api/chat/remove", {"id": did}, token=tok)[0]
    check("a script or AI app can't see, add or remove chats", (s1, s2, s3) == (403, 403, 403), (s1, s2, s3))

    # --- real news reaches both
    n = (len(sent["discord"]), len(sent["telegram"]))
    st, r = pair("laptop")
    ok = wait_for(lambda: len(sent["discord"]) > n[0] and len(sent["telegram"]) > n[1])
    d, t = sent["discord"][-1].get("content", ""), sent["telegram"][-1].get("text", "")
    check("a new machine is announced in both chats", ok and "New machine: laptop" in d and "New machine: laptop" in t, (d, t))
    check("with a link back to the board", f"{BASE}/#/machines" in d and f"{BASE}/#/machines" in t, (d, t))

    # --- kinds per chat
    st, r = post("/api/chat/kinds", {"id": did, "kinds": ["review"]})
    n = (len(sent["discord"]), len(sent["telegram"]))
    pair("desktop")
    wait_for(lambda: len(sent["telegram"]) > n[1]); time.sleep(0.5)
    check("a chat only gets the kinds chosen for it", st == 200 and len(sent["discord"]) == n[0] and len(sent["telegram"]) == n[1] + 1, (n, len(sent["discord"]), len(sent["telegram"])))

    # --- test, failure, remove
    st, r = post("/api/chat/test", {"id": tid})
    check("Send a test posts in that chat", st == 200 and "Notifications work" in sent["telegram"][-1]["text"], (st, r))
    discord_gone[0] = True
    st, r = post("/api/chat/test", {"id": did})
    lst = get("/api/chat")[1]
    check("a webhook that is gone is reported, not hidden", st == 400 and any(c["id"] == did and c["failures"] >= 1 and c["last_error"] for c in lst), (st, r, lst))
    st, r = post("/api/chat/remove", {"id": tid})
    n = len(sent["telegram"])
    pair("server"); time.sleep(1.0)
    check("a removed chat gets nothing more", st == 200 and len(sent["telegram"]) == n and len(get("/api/chat")[1]) == 1, (st, r, n, len(sent["telegram"])))
    discord_gone[0] = False
    for i in range(12):
        st, r = post("/api/chat/discord", {"url": HOOK + str(i)})
        if st != 200: break
    check("there is a limit to how many chats an account can add", st == 400 and "Remove one" in r.get("error", ""), (i, st, r))
finally:
    if hub: hub.kill(); hub.wait()
    srv.shutdown()
    shutil.rmtree(tmp, ignore_errors=True)
    if PG: psql(f"DROP DATABASE IF EXISTS {PG_DB} WITH (FORCE)")
print(f"\n{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)
