#!/usr/bin/env python3
"""LAB 2 — Client Auth Bypass (PATCHED)

Perbedaan kunci dengan versi vulnerable:
  - Kredensial & flag TIDAK pernah dikirim ke browser.
  - Validasi di server. Client hanya menerima hasil akhir (session cookie).
  - Flag tidak pernah ada di HTML/JS.

Jalankan: python3 server.py  (port 8002)
Login benar: admin / 7f3a9c2e1b5d8f4a
"""
from http.server import BaseHTTPRequestHandler, HTTPServer
from http.cookies import SimpleCookie
import hashlib, hmac, html, os, secrets, urllib.parse

USER = "admin"
# ponytail: password plaintext di demo; produksi pakai argon2/bcrypt + DB.
PASS = "7f3a9c2e1b5d8f4a"
FLAG = "FLAG{client_side_auth_is_not_auth_f4a4dea8}"

SESSIONS = set()   # ponytail: in-memory, cukup untuk demo single-process.
LOGIN_HTML = """<!DOCTYPE html><html><head><meta charset="utf-8">
<title>Restricted Dashboard — Login</title>
<style>body{{font-family:system-ui,Arial;background:#111827;color:#e5e7eb;
display:flex;align-items:center;justify-content:center;height:100vh;margin:0}}
.card{{background:#1f2937;padding:32px;border-radius:12px;width:340px}}
input{{width:100%;padding:10px;margin-bottom:12px;box-sizing:border-box;
background:#111827;border:1px solid #374151;border-radius:6px;color:#e5e7eb}}
button{{width:100%;padding:10px;background:#2563eb;color:#fff;border:0;
border-radius:6px;cursor:pointer}}#err{{color:#f87171;font-size:13px}}</style></head>
<body><div class="card"><h1>Restricted Dashboard</h1>
<form method="POST" action="/login">
<input name="user" placeholder="Username" autocomplete="off">
<input name="pass" type="password" placeholder="Password" autocomplete="off">
<button>Sign In</button></form><div id="err">{err}</div></div></body></html>"""


class H(BaseHTTPRequestHandler):
    def _send(self, code, body, cookie=None):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/":
            return self._send(200, LOGIN_HTML.format(err=""))
        if path == "/dashboard":
            sid = SimpleCookie(self.headers.get("Cookie", "")).get("sid")
            if sid and sid.value in SESSIONS:
                return self._send(200, f"<h1>Welcome, {USER}</h1>"
                                       f"<p>Flag: <code>{html.escape(FLAG)}</code></p>")
            return self._send(403, "<h1>403</h1><p>Not authenticated.</p>")
        return self._send(404, "<h1>404</h1>")

    def do_POST(self):
        if urllib.parse.urlparse(self.path).path != "/login":
            return self._send(404, "<h1>404</h1>")
        n = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(n).decode())
        u = (form.get("user", [""])[0]).strip().lower()
        p = form.get("pass", [""])[0]
        # FIX: perbandingan di server, constant-time
        if hmac.compare_digest(u, USER) and hmac.compare_digest(p, PASS):
            sid = secrets.token_urlsafe(32)
            SESSIONS.add(sid)
            return self._send(303, "", cookie=f"sid={sid}; HttpOnly; Path=/; SameSite=Lax")
        return self._send(401, LOGIN_HTML.format(err="Invalid credentials. Access denied."))


if __name__ == "__main__":
    print("LAB 2 patched -> http://127.0.0.1:8002  (admin / 7f3a9c2e1b5d8f4a)")
    HTTPServer(("0.0.0.0", 8002), H).serve_forever()
