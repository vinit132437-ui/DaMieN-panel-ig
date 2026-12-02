# pip install fastapi uvicorn instagrapi pydantic
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from instagrapi import Client
from instagrapi.exceptions import (
    LoginRequired, ChallengeRequired, PleaseWaitFewMinutes,
    RateLimitError, ClientError, ClientLoginRequired, FeedbackRequired,
)
import threading, time, json, queue, re, asyncio, os, secrets, hashlib

app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True,
                   allow_methods=["*"], allow_headers=["*"])

clients = {}
session_map = {}
spam_controls = {}
nc_controls = {}
log_bus = {}
account_target = {}
account_counts = {}
account_delay = {}
nc_counts = {}
nc_delay = {}

users = {
    "admin": {
        "password_hash": hashlib.sha256("admin".encode()).hexdigest(),
        "is_admin": True,
        "key_used": True,
        "token": None,
    }
}
keys = {}
tokens = {}

class AuthReq(BaseModel):
    session_id: str

class SpamReq(BaseModel):
    session_id: str
    target_name: str = "DaMieN"
    delay_ms: int = 0
    pattern_id: int = 1
    gc_links: list[str]

class NCReq(BaseModel):
    session_id: str
    target_name: str = "DaMieN"
    delay_ms: int = 0
    gc_links: list[str]

class SignupReq(BaseModel):
    username: str
    password: str

class LoginReq(BaseModel):
    username: str
    password: str

class KeyReq(BaseModel):
    token: str
    key: str

class GenKeyReq(BaseModel):
    token: str

THREAD_RE = re.compile(r"/direct/t/(\d+)")

# ---- PATTERN 1 (7-block stacked, exact gaps) ----
PATTERN_1 = (
    "{T}      ‌𝙈𝘼𝘿𝘼𝙍𝘾𝙃⭕𝘿 💀"
    "\n\n\n\n\n\n"
    "⁠{T}       𝙈𝘼𝘿𝘼𝙍𝘾𝙃⭕𝘿 💀‌"
    "\n\n\n\n\n\n"
    "{T}       𝙈𝘼𝘿𝘼𝙍𝘾𝙃⭕𝘿 💀"
    "\n\n\n\n\n\n"
    "{T}       𝙈𝘼𝘿𝘼𝙍𝘾𝙃⭕𝘿 💀"
    "\n\n\n\n\n"
    "\n"
    "{T}       𝙈𝘼𝘿𝘼𝙍𝘾𝙃⭕𝘿💀"
    "\n\n\n\n\n\n\n"
    "{T}       𝙈𝘼𝘿𝘼𝙍𝘾𝙃⭕𝘿💀"
    "\n\n"
    "𒀱ꪳ𒀱ꪳ𒀱ꪳ𒀱ꪳ𒀱ꪳ𒀱ꪳ"
)

# ---- PATTERN 2 (30 identical lines, plain newline between each) ----
_LINE2 = "{T} 𝑴ᴀᴅᴀʀᴄʜᴏᴅ قاصر (💖)"
PATTERN_2 = "\n".join([_LINE2] * 30)

NC_TEMPLATE = "{T}     𝙈𝘼𝘿𝘼𝙍𝘾𝙃⭕𝘿 💀 𒀱ꪳ"

PATTERNS = {1: PATTERN_1, 2: PATTERN_2}

def clamp_delay(v):
    try: v = int(v)
    except: v = 0
    return max(0, min(v, 5000))

def parse_thread(link):
    m = THREAD_RE.search(link)
    return m.group(1) if m else link.strip().strip('/')

def build_spam_message(target_name, pattern_id):
    tpl = PATTERNS.get(pattern_id, PATTERN_1)
    return tpl.replace("{T}", target_name)

def build_nc_message(t): return NC_TEMPLATE.replace("{T}", t)

def emit(username, msg, level="info", event=None, thread=None):
    q = log_bus.get(username)
    if q is None: return
    payload = {"msg": msg, "level": level}
    if event: payload["event"] = event
    if thread: payload["thread"] = thread
    try: q.put_nowait(json.dumps(payload))
    except queue.Full: pass

def bump(store, username, thread, ok):
    c = store.setdefault(username, {"sent": 0, "errors": 0, "per_thread": {}})
    if ok:
        c["sent"] += 1
        c["per_thread"].setdefault(thread, {"sent": 0, "errors": 0})["sent"] += 1
    else:
        c["errors"] += 1
        c["per_thread"].setdefault(thread, {"sent": 0, "errors": 0})["errors"] += 1

def classify_exception(e):
    if isinstance(e, PleaseWaitFewMinutes): return ("err", "RATE LIMITED — wait a few minutes")
    if isinstance(e, RateLimitError): return ("err", "RATE LIMIT HIT")
    if isinstance(e, ChallengeRequired): return ("err", "CHALLENGE REQUIRED — re-login in browser")
    if isinstance(e, LoginRequired): return ("err", "LOGIN REQUIRED — session expired")
    if isinstance(e, ClientLoginRequired): return ("err", "CLIENT LOGIN REQUIRED — invalidated")
    if isinstance(e, FeedbackRequired): return ("err", "FEEDBACK REQUIRED — flagged")
    if isinstance(e, ClientError): return ("err", f"IG CLIENT ERROR — {type(e).__name__}: {e}")
    return ("err", f"SEND FAILED — {type(e).__name__}: {e}")

@app.post("/api/signup")
def signup(req: SignupReq):
    u = req.username.strip()
    if not u or not req.password: raise HTTPException(400, "username/password required")
    if u in users: raise HTTPException(400, "username already exists")
    users[u] = {
        "password_hash": hashlib.sha256(req.password.encode()).hexdigest(),
        "is_admin": False, "key_used": False, "token": None,
    }
    return {"status": "ok", "username": u}

@app.post("/api/login")
def login(req: LoginReq):
    u = req.username.strip()
    if u not in users: raise HTTPException(401, "invalid credentials")
    if users[u]["password_hash"] != hashlib.sha256(req.password.encode()).hexdigest():
        raise HTTPException(401, "invalid credentials")
    token = secrets.token_urlsafe(32)
    users[u]["token"] = token
    tokens[token] = u
    return {"status": "ok", "username": u, "token": token,
            "is_admin": users[u]["is_admin"], "key_used": users[u]["key_used"]}

@app.post("/api/verify_key")
def verify_key(req: KeyReq):
    u = tokens.get(req.token)
    if not u: raise HTTPException(401, "invalid token")
    if users[u]["is_admin"] or users[u]["key_used"]:
        return {"status": "ok", "already": True}
    k = req.key.strip()
    if k not in keys: raise HTTPException(400, "invalid key")
    if keys[k]["used"]: raise HTTPException(400, "key already used")
    keys[k]["used"] = True
    keys[k]["used_by"] = u
    users[u]["key_used"] = True
    return {"status": "ok"}

@app.post("/api/admin/genkey")
def gen_key(req: GenKeyReq):
    u = tokens.get(req.token)
    if not u or not users[u]["is_admin"]: raise HTTPException(403, "admin only")
    code = "DMN-" + secrets.token_hex(8).upper()
    keys[code] = {"used": False, "used_by": None}
    return {"status": "ok", "key": code}

@app.get("/api/admin/keys")
def list_keys(token: str):
    u = tokens.get(token)
    if not u or not users[u]["is_admin"]: raise HTTPException(403, "admin only")
    return {"keys": [{"key": k, **v} for k, v in keys.items()]}

@app.get("/api/me")
def me(token: str):
    u = tokens.get(token)
    if not u: raise HTTPException(401, "invalid token")
    return {"username": u, "is_admin": users[u]["is_admin"], "key_used": users[u]["key_used"]}

@app.post("/api/auth")
def auth_session(req: AuthReq):
    try:
        cl = Client(); cl.login_by_sessionid(req.session_id)
        username = cl.username
        clients[username] = cl
        session_map[req.session_id] = username
        log_bus.setdefault(username, queue.Queue(maxsize=2000))
        account_counts[username] = {"sent": 0, "errors": 0, "per_thread": {}}
        nc_counts[username] = {"sent": 0, "errors": 0, "per_thread": {}}
        account_delay[username] = 0
        nc_delay[username] = 0
        emit(username, f"session authenticated as @{username}", "ok", event="conn")
        return {"status": "success", "username": username}
    except ChallengeRequired:
        raise HTTPException(401, "challenge required — re-login in browser")
    except LoginRequired:
        raise HTTPException(401, "session expired/invalid")
    except Exception as e:
        raise HTTPException(401, f"{type(e).__name__}: {e}")

def spam_worker(username, thread_id, target_name, pattern_id, delay_s, stop_ev):
    cl = clients.get(username)
    if not cl: return
    while not stop_ev.is_set():
        try:
            cl.direct_send(build_spam_message(target_name, pattern_id), thread_ids=[thread_id])
            bump(account_counts, username, thread_id, ok=True)
            emit(username, f"[SPAM] pattern {pattern_id} sent → thread {thread_id}", "ok", event="sent", thread=thread_id)
        except Exception as e:
            bump(account_counts, username, thread_id, ok=False)
            level, reason = classify_exception(e)
            emit(username, f"[SPAM] {reason} · thread {thread_id}", level, event="error", thread=thread_id)
            if stop_ev.wait(max(0.5, delay_s)): break
            continue
        if delay_s > 0:
            if stop_ev.wait(delay_s): break
    emit(username, f"[SPAM] worker stopped on thread {thread_id}", "warn")

def nc_worker(username, thread_id, target_name, delay_s, stop_ev):
    cl = clients.get(username)
    if not cl: return
    while not stop_ev.is_set():
        try:
            cl.direct_send(build_nc_message(target_name), thread_ids=[thread_id])
            bump(nc_counts, username, thread_id, ok=True)
            emit(username, f"[NC] sent → thread {thread_id}", "ok", event="sent", thread=thread_id)
        except Exception as e:
            bump(nc_counts, username, thread_id, ok=False)
            level, reason = classify_exception(e)
            emit(username, f"[NC] {reason} · thread {thread_id}", level, event="error", thread=thread_id)
            if stop_ev.wait(max(0.5, delay_s)): break
            continue
        if delay_s > 0:
            if stop_ev.wait(delay_s): break
    emit(username, f"[NC] worker stopped on thread {thread_id}", "warn")

def _launch_spam(username, target_name, delay_ms, pattern_id, gc_links):
    stop_ev = threading.Event(); spam_controls[username] = stop_ev
    account_target[username] = target_name or "DaMieN"
    account_delay[username] = clamp_delay(delay_ms)
    delay_s = account_delay[username] / 1000.0
    account_counts[username] = {"sent": 0, "errors": 0, "per_thread": {}}
    emit(username, f"[SPAM] spawning {len(gc_links)} worker(s) → '{account_target[username]}' · pattern {pattern_id} · delay {account_delay[username]}ms", "info")
    for link in gc_links:
        tid = parse_thread(link)
        threading.Thread(target=spam_worker, args=(username, tid, account_target[username], pattern_id, delay_s, stop_ev), daemon=True).start()
    return stop_ev

def _launch_nc(username, target_name, delay_ms, gc_links):
    stop_ev = threading.Event(); nc_controls[username] = stop_ev
    nc_delay[username] = clamp_delay(delay_ms)
    delay_s = nc_delay[username] / 1000.0
    nc_counts[username] = {"sent": 0, "errors": 0, "per_thread": {}}
    emit(username, f"[NC] spawning {len(gc_links)} worker(s) → '{target_name or 'DaMieN'}' · delay {nc_delay[username]}ms", "info")
    for link in gc_links:
        tid = parse_thread(link)
        threading.Thread(target=nc_worker, args=(username, tid, target_name or "DaMieN", delay_s, stop_ev), daemon=True).start()
    return stop_ev

@app.post("/api/start")
def start_spam(req: SpamReq):
    username = session_map.get(req.session_id)
    if not username or username not in clients: raise HTTPException(401, "session not authenticated")
    existing = spam_controls.get(username)
    if existing and not existing.is_set(): return {"status": "already_running"}
    _launch_spam(username, req.target_name, req.delay_ms, req.pattern_id, req.gc_links)
    return {"status": "started", "threads": len(req.gc_links), "delay_ms": clamp_delay(req.delay_ms), "pattern_id": req.pattern_id}

@app.post("/api/stop")
def stop_spam(req: AuthReq):
    username = session_map.get(req.session_id)
    ev = spam_controls.get(username)
    if ev:
        ev.set()
        counts = account_counts.get(username, {})
        emit(username, f"[SPAM] stop · {counts.get('sent',0)} sent / {counts.get('errors',0)} errors", "warn", event="conn")
    return {"status": "stopped"}

@app.post("/api/restart")
def restart_spam(req: SpamReq):
    username = session_map.get(req.session_id)
    if not username or username not in clients: raise HTTPException(401, "session not authenticated")
    old = spam_controls.get(username)
    if old and not old.is_set():
        old.set(); emit(username, "[SPAM] old workers signalled to stop.", "warn")
    time.sleep(0.25)
    _launch_spam(username, req.target_name, req.delay_ms, req.pattern_id, req.gc_links)
    emit(username, f"[SPAM] restarted → '{req.target_name}' · pattern {req.pattern_id} · delay {clamp_delay(req.delay_ms)}ms", "ok", event="conn")
    return {"status": "restarted", "threads": len(req.gc_links), "delay_ms": clamp_delay(req.delay_ms), "pattern_id": req.pattern_id}

@app.post("/api/nc/start")
def nc_start(req: NCReq):
    username = session_map.get(req.session_id)
    if not username or username not in clients: raise HTTPException(401, "session not authenticated")
    existing = nc_controls.get(username)
    if existing and not existing.is_set(): return {"status": "already_running"}
    _launch_nc(username, req.target_name, req.delay_ms, req.gc_links)
    return {"status": "started", "threads": len(req.gc_links), "delay_ms": clamp_delay(req.delay_ms)}

@app.post("/api/nc/stop")
def nc_stop(req: AuthReq):
    username = session_map.get(req.session_id)
    ev = nc_controls.get(username)
    if ev:
        ev.set()
        counts = nc_counts.get(username, {})
        emit(username, f"[NC] stop · {counts.get('sent',0)} sent / {counts.get('errors',0)} errors", "warn", event="conn")
    return {"status": "stopped"}

@app.post("/api/nc/restart")
def nc_restart(req: NCReq):
    username = session_map.get(req.session_id)
    if not username or username not in clients: raise HTTPException(401, "session not authenticated")
    old = nc_controls.get(username)
    if old and not old.is_set():
        old.set(); emit(username, "[NC] old worker signalled to stop.", "warn")
    time.sleep(0.25)
    _launch_nc(username, req.target_name, req.delay_ms, req.gc_links)
    emit(username, f"[NC] restarted → '{req.target_name}' · delay {clamp_delay(req.delay_ms)}ms", "ok", event="conn")
    return {"status": "restarted", "threads": len(req.gc_links), "delay_ms": clamp_delay(req.delay_ms)}

@app.get("/api/stats/{session_id}")
def stats(session_id: str):
    username = session_map.get(session_id)
    if not username: raise HTTPException(401, "session not authenticated")
    return {
        "spam": account_counts.get(username, {"sent": 0, "errors": 0, "per_thread": {}}),
        "nc": nc_counts.get(username, {"sent": 0, "errors": 0, "per_thread": {}}),
        "delay_ms": account_delay.get(username, 0),
        "nc_delay_ms": nc_delay.get(username, 0),
    }

@app.get("/api/logs/{session_id}")
async def logs(session_id: str):
    username = session_map.get(session_id)
    if not username: raise HTTPException(401, "session not authenticated")
    q = log_bus.setdefault(username, queue.Queue(maxsize=2000))
    async def stream():
        yield f"data: {json.dumps({'msg':'terminal attached','level':'info','event':'conn'})}\n\n"
        while True:
            try:
                item = q.get_nowait()
                yield f"data: {item}\n\n"
            except queue.Empty:
                await asyncio.sleep(0.15)
                yield ": keep-alive\n\n"
    return StreamingResponse(stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

@app.get("/")
def root():
    return {"status": "ok", "service": "DaMieN IG PANEL"}

if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run(app, host="0.0.0.0", port=port)