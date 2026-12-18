#!/usr/bin/env python3
"""LAB 06 — Alpwned: SQLi -> Dashboard Credential Leak -> SSH -> Root (VULNERABLE)

Rantai serangan (ditiru dari HackerDNA *Alpwned*):
  Tahap 1 (Web)      : form login rentan SQL Injection (query dirakit dengan f-string)
  Tahap 2 (Bypass)   : username `admin' OR '1'='1` -> login sebagai admin
  Tahap 3 (Cred leak): /dashboard menampilkan kredensial SSH akun `ctf`
  Tahap 4 (SSH)      : login ke host Alpine simulasi (port 8022) -> flag user
  Tahap 5 (Privesc)  : /etc/passwd world-writable + proses reset periodik
                       -> tanam akun UID 0 -> menangkan race -> flag root

Jalankan: python3 app.py   (port 8006)
Akun web : guest / guest  (admin punya password acak yang tidak diketahui)
Flag user: dibaca lewat SSH  /home/flag-user.txt
Flag root: dibaca setelah root /root/flag-root.txt
"""
from http.server import BaseHTTPRequestHandler, HTTPServer
from http.cookies import SimpleCookie
from urllib.parse import urlparse, parse_qs
import base64
import hashlib
import hmac
import html
import json
import secrets
import sqlite3
import threading
import time
import os

PORT = int(os.environ.get("LAB06_WEB_PORT", "8006"))
SESSION_SECRET = secrets.token_bytes(32)

# Kredensial SSH yang "bocor" di dashboard admin (dipakai host simulasi port 8022).
SSH_HOST = "127.0.0.1"
SSH_PORT = int(os.environ.get("LAB06_SSH_PORT", "8022"))
SSH_USER = "ctf"
SSH_PASS = "Alpwn3d_Ctf_2026"

DB_LOCK = threading.Lock()
DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.row_factory = sqlite3.Row


def init_db():
    cur = DB.cursor()
    cur.execute(
        "CREATE TABLE users (username TEXT PRIMARY KEY, password TEXT NOT NULL, role TEXT NOT NULL)"
    )
    # Admin tidak bisa ditebak password-nya; satu-satunya jalan adalah SQLi.
    cur.execute(
        "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
        ("admin", secrets.token_urlsafe(24), "admin"),
    )
    cur.execute(
        "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
        ("guest", "guest", "user"),
    )
    DB.commit()


def b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def b64d(txt: str) -> bytes:
    return base64.urlsafe_b64decode(txt + "=" * (-len(txt) % 4))


def sign(data: str) -> str:
    return hmac.new(SESSION_SECRET, data.encode(), hashlib.sha256).hexdigest()


def make_session(username: str, role: str) -> str:
    payload = b64e(
        json.dumps(
            {"u": username, "r": role, "exp": int(time.time()) + 3600},
            separators=(",", ":"),
        ).encode()
    )
    return payload + "." + sign(payload)


def read_session(value: str):
    try:
        payload, sig = value.rsplit(".", 1)
        if not hmac.compare_digest(sign(payload), sig):
            return None
        data = json.loads(b64d(payload))
        if data.get("exp", 0) < time.time():
            return None
        return data
    except Exception:
        return None


# BUG 1: blocklist karakter, bukan query berparameter.
# `--`, `/*`, dan `union` diblokir, tetapi tautologi OR tetap lolos.
BLOCKED = ("--", "/*", "union")


def blocked_input(text: str) -> bool:
    low = text.lower()
    return any(p in low for p in BLOCKED)


class H(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8", cookie=None):
        data = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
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
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()

    def _session(self):
        cookie = SimpleCookie(self.headers.get("Cookie", "")).get("session")
        return read_session(cookie.value) if cookie else None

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
            return self._redirect("/", "session=; Max-Age=0; Path=/")

        if path == "/api/":
            return self._json(
                200,
                {
                    "service": "Tech Corp Employee Portal (vulnerable)",
                    "auth": "session cookie",
                    "endpoints": {"/login": "POST username & password", "/dashboard": "Area user/admin"},
                },
            )

        return self._json(404, {"error": "not found"})

    def do_POST(self):
        if urlparse(self.path).path != "/login":
            return self._json(404, {"error": "not found"})

        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        raw = self.rfile.read(length).decode("utf-8", "replace")
        form = parse_qs(raw)
        username = form.get("username", [""])[0]
        password = form.get("password", [""])[0]

        if blocked_input(username) or blocked_input(password):
            return self._html(
                401, LOGIN_PAGE.replace("<!--ERR-->", "Request ditolak oleh filter input.")
            )

        # BUG 2: query dirakit dengan f-string -> SQL Injection.
        query = (
            f"SELECT username, password, role FROM users "
            f"WHERE username = '{username}' AND password = '{password}';"
        )
        with DB_LOCK:
            try:
                row = DB.execute(query).fetchone()
            except sqlite3.Error:
                row = None

        if row is None:
            return self._html(
                401, LOGIN_PAGE.replace("<!--ERR-->", "Invalid credentials.")
            )

        # BUG 3: role dari hasil query langsung dipercaya dan disimpan di cookie.
        cookie = (
            f"session={make_session(row['username'], row['role'])}; "
            "HttpOnly; Path=/; SameSite=Lax"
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
<ul><li><a href="/dashboard">Dashboard</a></li><li><a href="/logout">Sign Out</a></li></ul>
</body></html>"""


def admin_dashboard_html(username: str) -> str:
    u = html.escape(username)
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>Tech Corp — Admin Dashboard</title>
<style>body{{font-family:system-ui,Arial;background:#0b1220;color:#e2e8f0;padding:40px}}
.box{{background:#111c33;border:1px solid #2b4a70;border-radius:10px;padding:24px;max-width:700px}}
table{{border-collapse:collapse;margin-top:12px}}td{{padding:6px 14px 6px 0;vertical-align:top}}
code{{background:#0b1220;padding:2px 6px;border-radius:4px}} .warn{{color:#fbbf24;font-size:13px}}
a{{color:#60a5fa}}</style></head><body><div class="box">
<h1>Admin Dashboard</h1>
<p>Welcome, <strong>{u}</strong>. Internal system access is restricted.</p>
<h3>Internal System Access</h3>
<table>
<tr><td>Host</td><td><code>{SSH_HOST}</code></td></tr>
<tr><td>SSH Port</td><td><code>{SSH_PORT}</code></td></tr>
<tr><td>Username</td><td><code>{SSH_USER}</code></td></tr>
<tr><td>Password</td><td><code>{SSH_PASS}</code></td></tr>
</table>
<p class="warn">Production Alpine Linux host. Jangan sebarkan kredensial ini.</p>
<p><a href="/logout">Sign Out</a></p>
</div></body></html>"""


if __name__ == "__main__":
    init_db()
    print(f"LAB 06 vulnerable web -> http://127.0.0.1:{PORT}  (guest / guest)")
    HTTPServer(("0.0.0.0", PORT), H).serve_forever()
