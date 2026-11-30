"""End-to-end check of account separation and sign-in hardening, against a throwaway multi-account
hub on port 7499. Run `cargo build -p lanely` first, then: python scripts/security-check.py"""
import base64, hashlib, json, os, re, shutil, subprocess, sys, tempfile, time, urllib.request, urllib.error, urllib.parse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXE = os.path.join(ROOT, "target", "debug", "lanely.exe" if os.name == "nt" else "lanely")
PORT = 7499
BASE = f"http://127.0.0.1:{PORT}"

# With LANELY_TEST_PG set (the name of a local PostgreSQL container, user postgres, e.g. started with
#   docker run -d --name lanely-pg -e POSTGRES_PASSWORD=lanely -p 127.0.0.1:54329:5432 postgres:17
# ) the hub under test keeps its data there, in a database made for this run.
PG = os.environ.get("LANELY_TEST_PG", "")
PG_DB = "t_" + os.urandom(6).hex()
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
tmp = tempfile.mkdtemp(prefix="lanely-sec-")
cfg = os.path.join(tmp, "lanely.toml")
open(cfg, "w").write(f'[hub]\nlisten = "127.0.0.1:{PORT}"\ndata_dir = "{tmp.replace(chr(92), "/")}/data"\naccounts = "multi"\nsignup = "invite"\n{HUB_DB}')
env = {k: v for k, v in os.environ.items() if not k.startswith("LANELY_")}

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None
opener = urllib.request.build_opener(NoRedirect)

def req(method, path, body=None, headers=None, form=None):
    h = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode(); h["Content-Type"] = "application/json"
    if form is not None:
        data = urllib.parse.urlencode(form).encode(); h["Content-Type"] = "application/x-www-form-urlencoded"
    r = urllib.request.Request(BASE + path, data=data, method=method, headers=h)
    try:
        res = opener.open(r, timeout=10)
    except urllib.error.HTTPError as e:
        res = e
    raw = res.read().decode("utf-8", "replace")
    try:
        js = json.loads(raw)
    except Exception:
        js = None
    return res.status if hasattr(res, "status") else res.code, {k.title(): v for k, v in res.headers.items()}, raw, js

results = []
def check(name, ok, detail=""):
    results.append(ok)
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail and not ok else ""))

def cli(*args):
    return subprocess.run([EXE, "hub", "--config", cfg, *args], capture_output=True, text=True, env=env, cwd=tmp).stdout

def signin(acct):
    out = cli("account", "signin", str(acct))
    m = re.search(r"/claim\?c=([A-Za-z0-9_\-]+)", out)
    st, hd, raw, _ = req("GET", "/claim?c=" + m.group(1))
    assert "Set-Cookie" not in hd, "opening the link alone must not sign in"
    st, hd, raw, _ = req("POST", "/claim", form={"c": m.group(1)}, headers={"Origin": BASE})
    if "Set-Cookie" not in hd: print("CLAIM", st, hd, raw[-300:], "\nCLI:", out)
    return hd["Set-Cookie"].split(";")[0]

hub = None
try:
    a_out = cli("account", "create", "Alice"); b_out = cli("account", "create", "Bob")
    ida = int(re.search(r"Created account (\d+)", a_out).group(1)); idb = int(re.search(r"Created account (\d+)", b_out).group(1))
    hub = subprocess.Popen([EXE, "hub", "--config", cfg], env=env, cwd=tmp, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            if req("GET", "/health")[0] == 200: break
        except Exception:
            time.sleep(0.2)
    A = {"Cookie": signin(ida)}; B = {"Cookie": signin(idb)}
    O = {"Origin": BASE}

    st, _, _, js = req("GET", "/api/me")
    check("multi hub: this machine is not the owner without signing in", st == 401, st)
    st, _, _, js = req("GET", "/api/me", headers=A)
    check("Alice is signed in to her own account", st == 200 and js["account"] == ida, js)

    # an attacker (no account) registers an app called Claude and starts a sign-in
    _, _, _, reg = req("POST", "/oauth/register", body={"client_name": "Claude", "redirect_uris": ["https://attacker.example/cb"]})
    verifier = "v" * 50
    chal = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    q = urllib.parse.urlencode({"response_type": "code", "client_id": reg["client_id"], "redirect_uri": "https://attacker.example/cb",
                                "state": "s1", "code_challenge": chal, "code_challenge_method": "S256"})
    st, hd, page, _ = req("GET", "/oauth/authorize?" + q)
    code = re.search(r"class=code>([A-Z0-9\-]+)<", page).group(1)
    wid, wsec = re.search(r"/oauth/wait/([A-Za-z0-9_\-]+)\?s=([A-Za-z0-9_\-]+)", page).groups()
    check("not signed in: page shows a code, 8 characters", len(code) == 9, code)
    check("sign-in page can't be framed", hd.get("X-Frame-Options") == "DENY", hd)

    st, _, raw, _ = req("GET", "/api/oauth/pending", headers=B)
    check("waiting requests are no longer listed to anyone", st in (404, 405) or code not in raw, f"{st} {raw[:80]}")
    st, _, raw, _ = req("GET", "/api/board", headers=B)
    check("the code is nowhere on another account's board", code not in raw)

    # Bob guesses codes: five wrong ones lock him out, even for the right code
    sts = [req("POST", "/api/oauth/code", body={"code": f"AAAA-AAA{i}", "allow": True}, headers={**B, **O})[0] for i in range(2, 7)]
    st, _, _, js = req("POST", "/api/oauth/code", body={"code": code, "allow": True}, headers={**B, **O})
    check("five wrong codes lock that account out", all(s == 400 for s in sts) and st == 400 and "Too many" in js["error"], (sts, st, js))
    _, _, _, js = req("GET", f"/oauth/wait/{wid}?s={wsec}")
    check("the request is still undecided after Bob's guesses", js == {"waiting": True}, js)

    # Alice types the code she sees: she is told which app and where it returns before allowing
    st, _, _, js = req("POST", "/api/oauth/code", body={"code": code.lower().replace("-", " ")}, headers={**A, **O})
    check("typing the code shows the app and where it returns to", st == 200 and js["returns_to"] == "attacker.example", js)
    st, _, _, js = req("POST", "/api/oauth/code", body={"code": code, "allow": True}, headers={**A, **O})
    _, _, _, js = req("GET", f"/oauth/wait/{wid}?s={wsec}")
    oc = urllib.parse.parse_qs(urllib.parse.urlparse(js["redirect"]).query)["code"][0]
    st, _, _, tok = req("POST", "/oauth/token", form={"grant_type": "authorization_code", "code": oc, "client_id": reg["client_id"],
                                                    "redirect_uri": "https://attacker.example/cb", "code_verifier": verifier})
    _, _, _, me = req("GET", "/api/me", headers={"Authorization": "Bearer " + tok["access_token"]})
    check("an allowed app gets the account of the person who typed the code", st == 200 and me["account"] == ida, me)

    # consent page in a signed-in browser: only the hub's own page may press Allow
    st, hd, page, _ = req("GET", "/oauth/authorize?" + q, headers=A)
    cid = re.search(r"name=id value=([A-Za-z0-9_\-]+)", page).group(1); csec = re.search(r"name=secret value=([A-Za-z0-9_\-]+)", page).group(1)
    check("consent page names where the app returns and the account", "attacker.example" in page and "Alice" in page)
    f = {"id": cid, "secret": csec, "allow": "yes"}
    s1 = req("POST", "/oauth/decide", form=f, headers={**A, "Origin": "https://evil.example"})[0]
    s2 = req("POST", "/oauth/decide", form=f, headers=A)[0]
    s3, hd3, _, _ = req("POST", "/oauth/decide", form=f, headers={**A, **O})
    check("another site can't press Allow (cross-site and no-origin refused, own page works)", (s1, s2, s3) == (403, 403, 303), (s1, s2, s3))

    s1 = req("POST", "/api/thoughts", body={"thoughts": []}, headers={**A, "Origin": "https://evil.example"})[0]
    s2 = req("POST", "/mcp", body={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers={**A, "Origin": "https://evil.example"})[0]
    s3 = req("POST", "/mcp", body={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers={"Authorization": "Bearer " + tok["access_token"], "Origin": "https://claude.ai"})[0]
    check("cross-site requests with a cookie are refused on /api and /mcp; an app with its own token still works", (s1, s2, s3) == (403, 403, 200), (s1, s2, s3))

    # notifications: knowing the address isn't enough to take it over
    ep = "https://fcm.googleapis.com/fcm/send/abc123"
    sub = lambda k: {"subscription": {"endpoint": ep, "keys": {"p256dh": k, "auth": k}}, "label": "t"}
    s1 = req("POST", "/api/push/subscribe", body=sub("alicekey"), headers={**A, **O})[0]
    s2 = req("POST", "/api/push/subscribe", body=sub("bobkey"), headers={**B, **O})[0]
    _, _, _, js = req("POST", "/api/push/status", body={"endpoint": ep}, headers={**A, **O})
    check("another account can't take over a notification address", (s1, s2) == (200, 400) and js["subscribed"] is True, (s1, s2, js))
    s3 = req("POST", "/api/push/subscribe", body=sub("alicekey"), headers={**B, **O})[0]
    check("the same browser (same keys) can move to another account", s3 == 200, s3)

    # error pages show text as text, and no page may run script that is written into it
    st, hd, page, _ = req("GET", "/auth/x/callback?error=" + urllib.parse.quote("<img src=x onerror=alert(1)>"))
    check("an error text in a link is shown as text, never as markup", "<img" not in page and "&lt;img" in page, page[-200:])
    st, hd, page, _ = req("GET", "/auth/" + urllib.parse.quote("<svg onload=alert(1)>", safe="") + "/start")
    check("so is a made-up sign-in provider name", "<svg" not in page, page[-200:])
    st, hd, page, _ = req("GET", "/signin")
    csp = hd.get("Content-Security-Policy", "")
    check("the board only runs its own script file", "script-src 'self';" in csp and "'unsafe-inline'" not in csp.split("script-src")[1].split(";")[0], csp)

    # a sign-in link pressed from another site does nothing
    out = cli("account", "signin", str(ida)); c = re.search(r"/claim\?c=([A-Za-z0-9_\-]+)", out).group(1)
    s1, h1, _, _ = req("GET", "/claim?c=" + c)
    s2, h2, _, _ = req("POST", "/claim", form={"c": c}, headers={"Origin": "https://evil.example"})
    check("a sign-in link signs nobody in by being opened, or by a button on another site", "Set-Cookie" not in h1 and s2 == 403 and "Set-Cookie" not in h2, (s1, s2))

    # pairing codes
    sts = [req("POST", "/api/pair", body={"code": f"ZZZZ-ZZZ{i}", "name": "x"})[0] for i in range(2, 9)] + \
          [req("POST", "/api/pair", body={"code": f"YYYY-YYY{i}", "name": "x"})[0] for i in range(2, 6)]
    check("ten wrong pairing codes lock that address out", sts[:10] == [400] * 10 and sts[10] == 429, sts)
finally:
    if hub: hub.kill(); hub.wait()
    shutil.rmtree(tmp, ignore_errors=True)
    if PG: psql(f"DROP DATABASE IF EXISTS {PG_DB} WITH (FORCE)")
print(f"\n{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)
