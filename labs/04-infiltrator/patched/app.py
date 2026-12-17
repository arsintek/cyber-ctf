#!/usr/bin/env python3
"""LAB 4 — Infiltrator: JWT -> Admin Panel -> SSH -> Root (PATCHED)

Perbaikan dibanding versi vulnerable:
  FIX 1  Secret JWT acak 256-bit (bukan '!!!secret!!!' yang ada di wordlist)
  FIX 2  Token hanya menyimpan 'sub' (username); role diambil dari database
         sisi server, bukan dari klaim client
  FIX 3  Validasi algoritma (hanya HS256), signature, dan exp
  FIX 4  Panel admin tidak pernah menampilkan kredensial SSH (lewat vault)

Jalankan: python3 app.py   (port 8014)
Akun web: user / password123
"""
from http.server import BaseHTTPRequestHandler, HTTPServer
from http.cookies import SimpleCookie
from urllib.parse import urlparse, parse_qs
import base64, hashlib, hmac, html, json, os, secrets, time

# FIX 1: secret acak per start (atau dari environment), bukan passphrase kamus
SECRET = os.environ.get("LAB04_SECRET") or secrets.token_hex(32)

# FIX 2: role adalah data server-side, bukan isi token
USERS = {
    "user": {"password": "password123", "role": "user"},
    # admin tidak bisa login dengan password; role hanya ada di sisi server
    "admin": {"password": None, "role": "admin"},
}


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def unb64u(txt):
    return base64.urlsafe_b64decode(txt + "=" * (-len(txt) % 4))


def sign(signing_input):
    return b64u(hmac.new(SECRET.encode(), signing_input.encode(), hashlib.sha256).digest())


def make_token(username, ttl=3600):
    header = b64u(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = b64u(json.dumps(
        {"sub": username, "exp": int(time.time()) + ttl},
        separators=(",", ":"),
    ).encode())
    return f"{header}.{payload}.{sign(header + '.' + payload)}"


def read_token(tok):
    try:
        header_b64, payload_b64, sig = tok.split(".")
        # FIX 3: hanya izinkan HS256 — tolak 'none' dan algoritma lain
        header = json.loads(unb64u(header_b64))
        if header.get("alg") != "HS256":
            return None
        expected = sign(header_b64 + "." + payload_b64)
        if not hmac.compare_digest(expected, sig):
            return None
        payload = json.loads(unb64u(payload_b64))
        if payload.get("exp", 0) < time.time():
            return None
        sub = payload.get("sub")
        return sub if isinstance(sub, str) else None
    except Exception:
        return None


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _html(self, code, body, cookie=None):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(b)

    def _json(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _redirect(self, to):
        self.send_response(303)
        self.send_header("Location", to)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _current_user(self):
        c = SimpleCookie(self.headers.get("Cookie", "")).get("token")
        return read_token(c.value) if c else None

    def _role_of(self, username):
        # FIX 2: otorisasi selalu dilihat dari data server-side
        return USERS.get(username, {}).get("role")

    def do_GET(self):
        path = urlparse(self.path).path
        username = self._current_user()

        if path == "/":
            return self._redirect("/dashboard") if username else self._html(200, LOGIN_PAGE)

        if path == "/logout":
            return self._html(303, "", cookie="token=; Max-Age=0; Path=/")

        if path == "/dashboard":
            if not username:
                return self._redirect("/")
            role = self._role_of(username) or "?"
            return self._html(200, dashboard_html(username, role))

        if path in ("/admin", "/admin/"):
            if not username:
                return self._json(401, {"error": "unauthorized"})
            # FIX 2: role dicek di server, bukan dari klaim token
            if self._role_of(username) != "admin":
                return self._json(403, {"error": "admin access required"})
            return self._html(200, admin_html(username))

        if path == "/api/":
            return self._json(200, {
                "service": "CyberSec Corp Vulnerability Manager (patched)",
                "authentication": "JWT HS256 di cookie 'token' (role sisi server)",
                "endpoints": {"/login": "POST username & password",
                              "/dashboard": "Area user",
                              "/admin": "Area admin (role dari database)"},
            })

        return self._json(404, {"error": "not found"})

    def do_POST(self):
        if urlparse(self.path).path != "/login":
            return self._json(404, {"error": "not found"})
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode())
        u = (form.get("username", [""])[0]).strip()
        p = form.get("password", [""])[0]
        account = USERS.get(u)
        if account and account["password"] and hmac.compare_digest(account["password"], p):
            return self._html(303, "", cookie=f"token={make_token(u)}; HttpOnly; Path=/")
        return self._html(401, LOGIN_PAGE.replace("<!--ERR-->", "Invalid credentials."))


LOGIN_PAGE = """<!DOCTYPE html><html><head><meta charset="utf-8">
<title>CyberSec Corp — Vulnerability Manager</title>
<style>body{font-family:system-ui,Arial;background:#0b1220;color:#e2e8f0;
display:flex;align-items:center;justify-content:center;height:100vh;margin:0}
.card{background:#111c33;padding:32px;border-radius:12px;width:360px;border:1px solid #1e3a5f}
input{width:100%;padding:10px;margin-bottom:12px;box-sizing:border-box;
background:#0b1220;border:1px solid #2b4a70;border-radius:6px;color:#e2e8f0}
button{width:100%;padding:10px;background:#2563eb;color:#fff;border:0;
border-radius:6px;cursor:pointer}.err{color:#f87171;font-size:13px}
small{color:#94a3b8}</style></head><body><div class="card">
<h1>CyberSec Corp</h1><p><small>Vulnerability Management Platform</small></p>
<div class="err"><!--ERR--></div>
<form method="POST" action="/login">
<input name="username" placeholder="Username" autocomplete="off">
<input name="password" type="password" placeholder="Password" autocomplete="off">
<button>Sign In</button></form></div></body></html>"""


def dashboard_html(username, role):
    u = html.escape(username)
    r = html.escape(role)
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>CyberSec Corp — Dashboard</title>
<style>body{{font-family:system-ui,Arial;background:#0b1220;color:#e2e8f0;padding:40px}}
a{{color:#60a5fa}}code{{background:#111c33;padding:2px 6px;border-radius:4px}}</style></head>
<body><h1>Vulnerability Manager</h1>
<p>Signed in as <strong>{u}</strong> (role: <code>{r}</code>)</p>
<p>Status: <span style="color:#4ade80">All systems operational</span></p>
<h3>Quick links</h3>
<ul><li><a href="/api/">API index</a></li>
<li><a href="/admin">Admin panel</a> <small>(restricted)</small></li></ul>
<p><a href="/logout">Sign Out</a></p></body></html>"""


def admin_html(username):
    u = html.escape(username)
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>System Administration Panel</title>
<style>body{{font-family:system-ui,Arial;background:#0b1220;color:#e2e8f0;padding:40px}}
.box{{background:#111c33;border:1px solid #2b4a70;border-radius:10px;padding:24px;max-width:560px}}
code{{background:#0b1220;padding:2px 6px;border-radius:4px}} h1{{margin-top:0}}</style></head>
<body><div class="box">
<h1>System Administration Panel</h1>
<p>Welcome, <strong>{u}</strong>.</p>
<p>SSH credentials are delivered through the secure password vault and are
never displayed in this panel.</p>
</div></body></html>"""


if __name__ == "__main__":
    print("LAB 4 patched -> http://127.0.0.1:8014  (user / password123)")
    HTTPServer(("0.0.0.0", 8014), H).serve_forever()
