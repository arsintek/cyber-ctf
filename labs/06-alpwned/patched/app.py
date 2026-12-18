#!/usr/bin/env python3
"""LAB 06 — Alpwned: SQLi -> Dashboard Credential Leak -> SSH -> Root (PATCHED)

Perbaikan dibanding versi vulnerable:
  FIX 1  Query login memakai parameterized statement (?) — SQLi tidak mungkin.
  FIX 2  Password disimpan sebagai hash PBKDF2-HMAC-SHA256 + salt; tidak ada
         password plaintext di database.
  FIX 3  Session memakai ID acak opaque yang disimpan di server; role tidak
         pernah dibaca dari cookie/klaim client.
  FIX 4  Panel admin tidak pernah menampilkan kredensial SSH.
  FIX 5  Rate limit login gagal per IP + pesan error generik.
  FIX 6  Validasi input tidak bergantung pada blocklist karakter.

Jalankan: python3 app.py   (port 8016)
Akun web : guest / guest  (admin memakai password acak yang tidak dipublikasikan)
"""
from http.server import BaseHTTPRequestHandler, HTTPServer
from http.cookies import SimpleCookie
from urllib.parse import urlparse, parse_qs
import hashlib
import hmac
import html
import json
import os
import secrets
import sqlite3
import threading
import time

PORT = int(os.environ.get("LAB06_WEB_PORT", "8016"))
PBKDF2_ROUNDS = 120_000

DB_LOCK = threading.Lock()
DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.row_factory = sqlite3.Row

SESSION_LOCK = threading.Lock()
SESSIONS = {}
ATTEMPTS = {}
LOGIN_WINDOW = 60
MAX_FAILURES = 8


def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS)
    return salt, digest


def verify_password(password, salt, digest):
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS)
    return hmac.compare_digest(candidate, digest)


def init_db():
    guest_salt, guest_hash = hash_password("guest")
    # Password admin acak penuh; tidak ada yang tahu plaintext-nya.
    admin_salt, admin_hash = hash_password(secrets.token_urlsafe(32))
    with DB_LOCK:
        DB.execute(
            "CREATE TABLE users ("
            "username TEXT PRIMARY KEY, "
            "salt BLOB NOT NULL, "
            "pw_hash BLOB NOT NULL, "
            "role TEXT NOT NULL)"
        )
        DB.execute(
            "INSERT INTO users (username, salt, pw_hash, role) VALUES (?, ?, ?, ?)",
            ("admin", admin_salt, admin_hash, "admin"),
        )
        DB.execute(
            "INSERT INTO users (username, salt, pw_hash, role) VALUES (?, ?, ?, ?)",
            ("guest", guest_salt, guest_hash, "user"),
        )
        DB.commit()


DUMMY_SALT, DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


def get_user(username):
    with DB_LOCK:
        row = DB.execute(
            "SELECT username, salt, pw_hash, role FROM users WHERE username = ?",
            (username,),
        ).fetchone()
    return dict(row) if row else None


def create_session(username, role):
    sid = secrets.token_urlsafe(32)
    with SESSION_LOCK:
        SESSIONS[sid] = {
            "u": username, "r": role, "exp": time.time() + 3600,
        }
    return sid


def read_session(sid):
    if not sid:
        return None
    with SESSION_LOCK:
        data = SESSIONS.get(sid)
        if not data:
            return None
        if data["exp"] < time.time():
            SESSIONS.pop(sid, None)
            return None
        return dict(data)


def drop_session(sid):
    if not sid:
        return
    with SESSION_LOCK:
        SESSIONS.pop(sid, None)


def client_ip(handler):
    return handler.client_address[0] if handler.client_address else "?"


def rate_limited(ip):
    now = time.time()
    with SESSION_LOCK:
        recent = [t for t in ATTEMPTS.get(ip, []) if now - t < LOGIN_WINDOW]
        ATTEMPTS[ip] = recent
        return len(recent) >= MAX_FAILURES


def record_failure(ip):
    with SESSION_LOCK:
        ATTEMPTS.setdefault(ip, []).append(time.time())


def clear_failures(ip):
    with SESSION_LOCK:
        ATTEMPTS.pop(ip, None)


class H(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8", cookie=None):
        data = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(data)

    def _html(self, code, body, cookie=None):
        self._send(code, body, cookie=cookie)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj), "application/json")

    def _redirect(self, location, cookie=None):
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()

    def _sid(self):
        cookie = SimpleCookie(self.headers.get("Cookie", "")).get("session")
        return cookie.value if cookie else None

    def _session(self):
        return read_session(self._sid())

    def do_GET(self):
        path = urlparse(self.path).path
        sess = self._session()

        if path in ("/", "/login"):
            if sess:
                return self._redirect("/dashboard")
            return self._html(200, LOGIN_PAGE)

        if path == "/dashboard":
            if not sess:
                return self._redirect("/")
            if sess.get("r") == "admin":
                return self._html(200, admin_dashboard_html(sess.get("u", "admin")))
            return self._html(200, user_dashboard_html(sess.get("u", "guest")))

        if path in ("/admin", "/admin/"):
            if not sess:
                return self._json(401, {"error": "unauthorized"})
            if sess.get("r") != "admin":
                return self._json(403, {"error": "admin access required"})
            return self._redirect("/dashboard")

        if path == "/logout":
            drop_session(self._sid())
            return self._redirect("/", "session=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax")

        if path == "/api/":
            return self._json(
                200,
                {
                    "service": "Tech Corp Employee Portal (patched)",
                    "auth": "server-side session",
                    "endpoints": {"/login": "POST username & password", "/dashboard": "Area user/admin"},
                },
            )

        return self._json(404, {"error": "not found"})

    def do_POST(self):
        if urlparse(self.path).path != "/login":
            return self._json(404, {"error": "not found"})

        ip = client_ip(self)
        if rate_limited(ip):
            return self._html(
                429,
                LOGIN_PAGE.replace("<!--ERR-->", "Terlalu banyak percobaan login. Coba lagi nanti."),
            )

        try:
            length = min(int(self.headers.get("Content-Length") or 0), 16 * 1024)
        except ValueError:
            length = 0
        raw = self.rfile.read(length).decode("utf-8", "replace")
        form = parse_qs(raw)
        username = form.get("username", [""])[0]
        password = form.get("password", [""])[0]

        # FIX 1: parameterized query — input tidak pernah menjadi bagian SQL.
        user = get_user(username)
        if user is not None:
            ok = verify_password(password, user["salt"], user["pw_hash"])
        else:
            # Tetap hitung PBKDF2 agar waktu respons tidak membocorkan username.
            verify_password(password, DUMMY_SALT, DUMMY_HASH)
            ok = False

        if not ok:
            record_failure(ip)
            return self._html(
                401, LOGIN_PAGE.replace("<!--ERR-->", "Invalid credentials.")
            )

        clear_failures(ip)
        # FIX 3: cookie hanya berisi ID sesi acak; role diambil dari server.
        sid = create_session(user["username"], user["role"])
        cookie = (
            f"session={sid}; HttpOnly; Path=/; SameSite=Lax; Max-Age=3600"
        )
        return self._redirect("/dashboard", cookie)


LOGIN_PAGE = """<!DOCTYPE html><html><head><meta charset="utf-8">
<title>Tech Corp — Employee Portal</title>
<style>body{font-family:system-ui,Arial;background:#0b1220;color:#e2e8f0;
display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}
.card{background:#111c33;padding:32px;border-radius:12px;width:380px;border:1px solid #1e3a5f}
input{width:100%;padding:10px;margin-bottom:12px;box-sizing:border-box;
background:#0b1220;border:1px solid #2b4a70;border-radius:6px;color:#e2e8f0}
button{width:100%;padding:10px;background:#2563eb;color:#fff;border:0;
border-radius:6px;cursor:pointer}.err{color:#f87171;font-size:13px;min-height:18px}
small{color:#94a3b8}</style></head><body><div class="card">
<h1>Tech Corp</h1><p><small>Employee Portal — Internal Systems</small></p>
<div class="err"><!--ERR--></div>
<form method="POST" action="/login">
<input name="username" placeholder="Username" autocomplete="off">
<input name="password" type="password" placeholder="Password" autocomplete="off">
<button>Sign In</button></form>
<p><small>Demo account: <code>guest</code> / <code>guest</code></small></p>
</div></body></html>"""


def user_dashboard_html(username: str) -> str:
    u = html.escape(username)
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>Tech Corp — Employee Dashboard</title>
<style>body{{font-family:system-ui,Arial;background:#0b1220;color:#e2e8f0;padding:40px}}
a{{color:#60a5fa}}code{{background:#111c33;padding:2px 6px;border-radius:4px}}</style></head>
<body><h1>Employee Dashboard</h1>
<p>Welcome, <strong>{u}</strong>.</p>
<p>Status: <span style="color:#4ade80">Your workstation is online</span></p>
<p><small>Catatan keamanan: panel ini tidak menampilkan kredensial sistem.</small></p>
<ul><li><a href="/dashboard">Dashboard</a></li><li><a href="/logout">Sign Out</a></li></ul>
</body></html>"""


def admin_dashboard_html(username: str) -> str:
    u = html.escape(username)
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>Tech Corp — Admin Dashboard</title>
<style>body{{font-family:system-ui,Arial;background:#0b1220;color:#e2e8f0;padding:40px}}
.box{{background:#111c33;border:1px solid #2b4a70;border-radius:10px;padding:24px;max-width:700px}}
code{{background:#0b1220;padding:2px 6px;border-radius:4px}}
a{{color:#60a5fa}}</style></head><body><div class="box">
<h1>Admin Dashboard</h1>
<p>Welcome, <strong>{u}</strong>.</p>
<p>Status sistem: <span style="color:#4ade80">sehat</span>.</p>
<p><small>Kredensial SSH dan rahasia sistem tidak pernah ditampilkan di UI.
Gunakan secret manager dan rotasi kredensial secara berkala.</small></p>
<p><a href="/logout">Sign Out</a></p>
</div></body></html>"""


if __name__ == "__main__":
    init_db()
    print(f"LAB 06 patched web -> http://127.0.0.1:{PORT}  (guest / guest)", flush=True)
    HTTPServer(("0.0.0.0", PORT), H).serve_forever()
