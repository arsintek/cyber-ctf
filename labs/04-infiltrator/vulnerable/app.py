#!/usr/bin/env python3
"""LAB 4 — Infiltrator: JWT -> Admin Panel -> SSH -> Root (VULNERABLE)

Rantai serangan:
  Tahap 1 (Recon)       : login user / password123 -> cookie token JWT HS256
  Tahap 2 (Weak secret) : secret '!!!secret!!!' ada di wordlist -> crack offline
  Tahap 3 (Forge admin) : ubah klaim role=admin lalu tanda tangani ulang
  Tahap 4 (Cred leak)   : /admin menampilkan kredensial akun Linux ctf
  Tahap 5 (Privesc)     : watcher root mengeval /var/log/cyber-ctf-04.log
                          yang world-writable -> SUID bash -> flag root

Jalankan: python3 app.py   (port 8004)
Akun web: user / password123
Flag user : /home/ctf/flag-user.txt
Flag root : /root/flag-root.txt
"""
from http.server import BaseHTTPRequestHandler, HTTPServer
from http.cookies import SimpleCookie
from urllib.parse import urlparse, parse_qs
import base64, hashlib, hmac, html, json, time

# BUG 1: secret HS256 lemah dan ada di wordlist (bisa di-crack offline)
SECRET = "!!!secret!!!"

# Kredensial akun Linux yang "bocor" di panel admin (dibuat oleh setup.sh)
SSH_USER = "ctf"
SSH_PASS = "1nfiltr4tor_Ctf_2026"
SSH_HOST = "127.0.0.1"

USERS = {
    "user": {"password": "password123", "role": "user"},
}


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def unb64u(txt):
    return base64.urlsafe_b64decode(txt + "=" * (-len(txt) % 4))


def sign(signing_input):
    return b64u(hmac.new(SECRET.encode(), signing_input.encode(), hashlib.sha256).digest())


def make_token(username, role, ttl=3600):
    header = b64u(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = b64u(json.dumps(
        {"username": username, "role": role, "exp": int(time.time()) + ttl},
        separators=(",", ":"),
    ).encode())
    return f"{header}.{payload}.{sign(header + '.' + payload)}"


def read_token(tok):
    try:
        header, payload, sig = tok.split(".")
        if not hmac.compare_digest(sign(header + "." + payload), sig):
            return None
        data = json.loads(unb64u(payload))
        if data.get("exp", 0) < time.time():
            return None
        # BUG 2: klaim username/role dari token langsung dipercaya
        return data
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

    def _token_data(self):
        c = SimpleCookie(self.headers.get("Cookie", "")).get("token")
        return read_token(c.value) if c else None

    def do_GET(self):
        path = urlparse(self.path).path
        data = self._token_data()

        if path == "/":
            return self._redirect("/dashboard") if data else self._html(200, LOGIN_PAGE)

        if path == "/logout":
            return self._html(303, "", cookie="token=; Max-Age=0; Path=/")

        if path == "/dashboard":
            if not data:
                return self._redirect("/")
            return self._html(200, dashboard_html(data))

        # BUG 3: otorisasi admin hanya dari klaim role di token (client-side)
        if path in ("/admin", "/admin/"):
            if not data:
                return self._json(401, {"error": "unauthorized"})
            if data.get("role") != "admin":
                return self._json(403, {"error": "admin access required"})
            return self._html(200, admin_html(data))

        if path == "/api/":
            return self._json(200, {
                "service": "CyberSec Corp Vulnerability Manager",
                "authentication": "JWT HS256 di cookie 'token'",
                "endpoints": {"/login": "POST username & password",
                              "/dashboard": "Area user",
                              "/admin": "Area admin (role=admin)"},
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
        if account and account["password"] == p:
            tok = make_token(u, account["role"])
            return self._html(303, "", cookie=f"token={tok}; HttpOnly; Path=/")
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


def dashboard_html(data):
    u = html.escape(str(data.get("username", "?")))
    r = html.escape(str(data.get("role", "?")))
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


def admin_html(data):
    u = html.escape(str(data.get("username", "admin")))
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>System Administration Panel</title>
<style>body{{font-family:system-ui,Arial;background:#0b1220;color:#e2e8f0;padding:40px}}
.box{{background:#111c33;border:1px solid #2b4a70;border-radius:10px;padding:24px;max-width:560px}}
code{{background:#0b1220;padding:2px 6px;border-radius:4px}}
.warn{{color:#fbbf24;font-size:13px}} h1{{margin-top:0}}</style></head>
<body><div class="box">
<h1>System Administration Panel</h1>
<p>Critical Infrastructure Access — restricted to authorized personnel only.</p>
<p>Welcome, <strong>{u}</strong>.</p>
<h3>SSH Access Credentials</h3>
<p>Production Server Access</p>
<table>
<tr><td>Host</td><td><code>{SSH_HOST}</code></td></tr>
<tr><td>Port</td><td><code>22</code></td></tr>
<tr><td>Username</td><td><code>{SSH_USER}</code></td></tr>
<tr><td>Password</td><td><code>{SSH_PASS}</code></td></tr>
</table>
<p class="warn">Jika sshd tidak aktif di VM ini, gunakan: <code>su - {SSH_USER}</code>
lalu masukkan password di atas.</p>
<p class="warn">Warning: these credentials provide direct access to production
systems. Share only through secure channels.</p>
</div></body></html>"""


if __name__ == "__main__":
    print("LAB 4 vulnerable -> http://127.0.0.1:8004  (user / password123)")
    HTTPServer(("0.0.0.0", 8004), H).serve_forever()
