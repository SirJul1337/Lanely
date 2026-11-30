"""End-to-end check of your own labels on task cards, against a real hub on this machine.

Run `cargo build -p lanely` first, then: python scripts/labels-check.py"""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request, urllib.error

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXE = os.path.join(ROOT, "target", "debug", "lanely.exe" if os.name == "nt" else "lanely")
PORT = 7493
BASE = f"http://127.0.0.1:{PORT}"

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

tmp = tempfile.mkdtemp(prefix="lanely-labels-")
cfg = os.path.join(tmp, "lanely.toml")
open(cfg, "w").write(f'[hub]\nlisten = "127.0.0.1:{PORT}"\ndata_dir = "{tmp.replace(chr(92), "/")}/data"\n{HUB_DB}')
env = {k: v for k, v in os.environ.items() if not k.startswith("LANELY_")}

def req(method, path, body=None):
    r = urllib.request.Request(BASE + path, data=None if body is None else json.dumps(body).encode(), method=method, headers={"Content-Type": "application/json"})
    try: res = urllib.request.urlopen(r, timeout=20)
    except urllib.error.HTTPError as e: res = e
    raw = res.read().decode("utf-8", "replace")
    try: js = json.loads(raw)
    except Exception: js = {"raw": raw}
    return (res.status if hasattr(res, "status") else res.code), js
post = lambda p, b=None: req("POST", p, b if b is not None else {})
get = lambda p: req("GET", p)
def mcp(name, args):
    s, r = post("/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}})
    res = r.get("result", {})
    text = (res.get("content") or [{}])[0].get("text", "")
    try: return not res.get("isError"), json.loads(text)
    except Exception: return not res.get("isError"), text

results = []
def check(name, ok, detail=""):
    results.append(bool(ok)); print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail and not ok else ""))

hub = subprocess.Popen([EXE, "hub", "--config", cfg], env=env, cwd=tmp, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(100):
        try:
            if get("/health")[0] == 200: break
        except Exception: time.sleep(0.1)

    s, a = post("/api/tasks", {"project": "shop", "prompt": "## Goal\nFix the cart", "title": "Fix the cart", "tags": ["Priority: high", " bug ", "BUG"]})
    A = a.get("task_id")
    s, t = get(f"/api/tasks/{A}")
    check("a new task takes labels, tidied and without doubles", t.get("tags") == ["Priority: high", "bug"], t.get("tags"))
    s, ls = get("/api/labels")
    by = {l["name"]: l for l in ls}
    check("new names become labels, with a colour from their words", by.get("Priority: high", {}).get("color") == "red" and by.get("bug", {}).get("color") == "red" and by["bug"]["tasks"] == 1, ls)

    s, b = post("/api/tasks", {"project": "shop", "prompt": "## Goal\nWrite the docs", "title": "Write the docs"})
    B = b.get("task_id")
    s, r = post(f"/api/tasks/{B}/tags", {"tags": ["priority: HIGH", "docs"]})
    check("a label is found whatever its capitals", s == 200 and r.get("labels") == ["Priority: high", "docs"], r)
    s, board = get("/api/board")
    cards = {c["id"]: c for col in board["columns"].values() for c in col["tasks"]}
    check("the board shows labels on cards and lists them", cards[B].get("tags") == ["Priority: high", "docs"] and {l["name"] for l in board["labels"]} == {"Priority: high", "bug", "docs"}, board.get("labels"))
    check("a label knows how many cards carry it", {l["name"]: l["tasks"] for l in board["labels"]}["Priority: high"] == 2)

    s, r = post(f"/api/tasks/{B}/tags", {"tags": ["x" * 33]})
    check("a label that is too long is refused", s == 400 and "32" in r.get("error", ""), (s, r))
    s, r = post(f"/api/tasks/{B}/tags", {"tags": [f"l{i}" for i in range(9)]})
    check("more than 8 labels on a card is refused", s == 400, (s, r))
    s, r = post("/api/tasks/9999/tags", {"tags": ["bug"]})
    check("no labels on a task that isn't there", s == 400, (s, r))

    s, r = post("/api/labels", {"label": "docs", "color": "pink"})
    check("an unknown colour is refused", s == 400, (s, r))
    s, r = post("/api/labels", {"label": "docs", "name": "BUG"})
    check("a label can't take another label's name", s == 400, (s, r))
    s, r = post("/api/labels", {"label": "priority: high", "name": "P1", "color": "purple"})
    s2, t = get(f"/api/tasks/{A}")
    s3, ls = get("/api/labels")
    check("renaming and recolouring a label changes it on every card", s == 200 and t.get("tags") == ["P1", "bug"]
          and {l["name"]: l["color"] for l in ls}.get("P1") == "purple" and get(f"/api/tasks/{B}")[1]["tags"] == ["P1", "docs"], (r, t.get("tags"), ls))
    s, r = post("/api/labels", {"label": "P1", "delete": True})
    check("removing a label takes it off every card", s == 200 and get(f"/api/tasks/{A}")[1]["tags"] == ["bug"] and get(f"/api/tasks/{B}")[1]["tags"] == ["docs"]
          and "P1" not in {l["name"] for l in get("/api/labels")[1]}, r)
    s, r = post(f"/api/tasks/{A}/tags", {"tags": []})
    check("an empty set clears a card's labels", s == 200 and get(f"/api/tasks/{A}")[1]["tags"] == [], r)
    check("the timeline says what changed", any(e["text"].startswith("labels") for e in get(f"/api/tasks/{B}")[1]["events"]))

    ok, r = mcp("start_task", {"project": "shop", "prompt": "## Goal\nSpeed up search", "tags": ["priority: low"]})
    C = r.get("task_id") if ok else None
    check("an AI app can start a task with labels", ok and get(f"/api/tasks/{C}")[1].get("tags") == ["priority: low"], r)
    ok, r = mcp("label_task", {"task_id": C, "labels": ["priority: low", "search"]})
    ok2, ls = mcp("list_labels", {})
    check("an AI app can label a task and list the labels", ok and ok2 and {"priority: low", "search"} <= {l["name"] for l in ls}
          and {l["name"]: l["color"] for l in ls}["priority: low"] == "grey", ls)
    ok, r = mcp("update_label", {"label": "search", "delete": True})
    check("an AI app can remove a label", ok and get(f"/api/tasks/{C}")[1]["tags"] == ["priority: low"], r)
    ok, r = mcp("list_tasks", {})
    check("task lists carry the labels", ok and any(t.get("tags") == ["priority: low"] for t in r), r)
finally:
    hub.kill(); hub.wait()
    shutil.rmtree(tmp, ignore_errors=True)
    if PG:
        try: psql(f"DROP DATABASE {PG_DB} WITH (FORCE)")
        except Exception as e: print("could not drop", PG_DB, e)

print(f"\n{sum(results)} of {len(results)} passed")
sys.exit(0 if all(results) else 1)
