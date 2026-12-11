#!/usr/bin/env python3
"""LAB 3 — IDOR -> Credential Leak -> Path Traversal (VULNERABLE)

Rantai 3 tahap, sengaja dibuat berurutan seperti target asli:
  Tahap 1 (IDOR)          : /api/ticket/<id> tak cek owner -> bocor flag user
  Tahap 2 (Cred leak)     : tiket #8 berisi password admin
  Tahap 3 (Path traversal): /admin/logs?file=../../../../root/flag-root.txt

Jalankan: python3 app.py   (port 8003)
Akun: guest / guest2026
"""
from http.server import BaseHTTPRequestHandler, HTTPServer
from http.cookies import SimpleCookie
from urllib.parse import urlparse, parse_qs
import base64, hmac, hashlib, html, json, os, time

SECRET = "cleardesk-dev-secret-key-2026"
LOG_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs")
os.makedirs(LOG_DIR, exist_ok=True)

USERS = {
    1: {"id": 1, "name": "Sarah Chen",   "department": "IT Administration", "email": "s.chen@hdna.me",   "role": "IT Director"},
    2: {"id": 2, "name": "Mike Roberts", "department": "Engineering",       "email": "m.roberts@hdna.me", "role": "Senior Developer"},
    3: {"id": 3, "name": "Alex Kim",     "department": "IT Support",        "email": "a.kim@hdna.me",     "role": "Intern"},
    4: {"id": 4, "name": "Dana Wu",      "department": "Design",            "email": "d.wu@hdna.me",      "role": "Designer"},
}
PASSWORDS = {"guest": (3, "guest2026"), "admin": (1, "Cl3arD3sk_Adm1n_2026")}

FLAG_USER = "FLAG{idor_breaks_access_control_e8ef8880}"
FLAG_ROOT = "FLAG{path_traversal_to_root_4574a709}"

TICKETS = {
    1: {"id": 1, "owner_id": 1, "subject": "Confidential: Annual Security Audit",
        "priority": "critical", "status": "open", "created": "2026-03-08T09:15:00Z",
        "description": "Annual security audit findings - CONFIDENTIAL.\n\nFLAG: " + FLAG_USER},
    2: {"id": 2, "owner_id": 3, "subject": "WiFi not working in Conference Room B",
        "priority": "medium", "status": "open", "created": "2026-03-09T11:30:00Z",
        "description": "The WiFi in Conference Room B has been intermittent since Monday."},
    3: {"id": 3, "owner_id": 3, "subject": "Request: New monitor for workstation",
        "priority": "low", "status": "pending", "created": "2026-03-09T14:00:00Z",
        "description": "Requesting a second monitor for my workstation (Desk 42, Floor 3)."},
    8: {"id": 8, "owner_id": 1, "subject": "Password Reset: Admin Portal Access",
        "priority": "high", "status": "open", "created": "2026-03-09T16:45:00Z",
        "description": "Temporary admin password has been reset per policy. "
                       "New credentials: admin / Cl3arD3sk_Adm1n_2026. "
                       "Also: the nightly backup job is failing to read /root/flag-root.txt "
                       "(permission denied)."},
}

SESSIONS = {}


def make_cookie(uid):
    payload = base64.urlsafe_b64encode(json.dumps({"user_id": uid}, separators=(",", ":")).encode()).decode().rstrip("=")
    ts = base64.urlsafe_b64encode(int(time.time()).to_bytes(4, "big")).decode().rstrip("=")
    sig = base64.urlsafe_b64encode(
        hmac.new(SECRET.encode(), f"{payload}.{ts}".encode(), hashlib.sha1).digest()
    ).decode().rstrip("=")
    return f"{payload}.{ts}.{sig}"


def read_cookie(ck):
    try:
        p, ts, sig = ck.split(".")
        want = base64.urlsafe_b64encode(
            hmac.new(SECRET.encode(), f"{p}.{ts}".encode(), hashlib.sha1).digest()
        ).decode().rstrip("=")
        if not hmac.compare_digest(want, sig):
            return None
        return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))["user_id"]
    except Exception:
        return None


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _html(self, code, body, cookie=None):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(b)

    def _uid(self):
        c = SimpleCookie(self.headers.get("Cookie", "")).get("session")
        return read_cookie(c.value) if c else None

    def do_GET(self):
        u = urlparse(self.path)
        path, q = u.path, parse_qs(u.query)
        uid = self._uid()

        if path == "/":
            if uid:
                return self._html(303, "", cookie=None) if False else self._redirect("/dashboard")
            return self._html(200, LOGIN_PAGE)
        if path == "/logout":
            return self._redirect("/")

        if path == "/dashboard":
            if not uid:
                return self._redirect("/")
            return self._html(200, dashboard_html(uid))
        if path == "/admin/":
            if not uid or USERS.get(uid, {}).get("role") != "IT Director":
                return self._json(403, {"error": "Admin access required"})
            return self._json(200, {"panel": "ClearDesk Admin", "user": USERS[uid]["name"],
                "tools": {"log_viewer": {"endpoint": "/admin/logs?file=<filename>",
                                         "available_logs": sorted(os.listdir(LOG_DIR))}}})
        if path == "/admin/logs":
            if not uid or USERS.get(uid, {}).get("role") != "IT Director":
                return self._json(403, {"error": "Admin access required"})
            f = (q.get("file") or ["app.log"])[0]
            # BUG: path user digabung langsung, tanpa basename / whitelist
            target = os.path.join(LOG_DIR, f)
            try:
                with open(target, "r", errors="replace") as fh:
                    return self._json(200, {"file": f, "content": fh.read()})
            except Exception:
                return self._json(404, {"error": f"Log file '{f}' not found"})

        if path == "/api/":
            return self._json(200, {"service": "ClearDesk API", "version": "1.0",
                "authentication": "Session-based. Log in via /login first.",
                "endpoints": {"/api/tickets": "List your tickets",
                              "/api/ticket/<id>": "Get ticket by ID",
                              "/api/user/<id>": "Get user by ID",
                              "/api/users": "List all users"}})
        if path == "/api/users":
            if not uid:
                return self._json(401, {"error": "unauthorized"})
            return self._json(200, {"users": list(USERS.values())})
        if path.startswith("/api/user/"):
            if not uid:
                return self._json(401, {"error": "unauthorized"})
            try:
                tid = int(path.rsplit("/", 1)[1])
            except ValueError:
                return self._json(400, {"error": "bad id"})
            if tid not in USERS:
                return self._json(404, {"error": "User not found"})
            # BUG: tidak ada cek apakah user boleh lihat user lain
            return self._json(200, USERS[tid])
        if path == "/api/tickets":
            if not uid:
                return self._json(401, {"error": "unauthorized"})
            mine = [t for t in TICKETS.values() if t["owner_id"] == uid]
            return self._json(200, {"tickets": mine})
        if path.startswith("/api/ticket/"):
            if not uid:
                return self._json(401, {"error": "unauthorized"})
            try:
                tid = int(path.rsplit("/", 1)[1])
            except ValueError:
                return self._json(400, {"error": "bad id"})
            # BUG UTAMA: TIDAK cek t["owner_id"] == uid  (IDOR)
            if tid not in TICKETS:
                return self._json(404, {"error": "Ticket not found"})
            return self._json(200, TICKETS[tid])

        return self._json(404, {"error": "not found"})

    def _redirect(self, to):
        b = b""
        self.send_response(303)
        self.send_header("Location", to)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        if urlparse(self.path).path != "/login":
            return self._json(404, {"error": "not found"})
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode())
        u = (form.get("username", [""])[0]).strip().lower()
        p = form.get("password", [""])[0]
        if u in PASSWORDS and PASSWORDS[u][1] == p:
            uid = PASSWORDS[u][0]
            ck = make_cookie(uid)
            return self._html(303, "", cookie=f"session={ck}; HttpOnly; Path=/")
        return self._html(401, LOGIN_PAGE.replace("<!--ERR-->", "Invalid credentials."))


LOGIN_PAGE = """<!DOCTYPE html><html><head><meta charset="utf-8">
<title>ClearDesk - IT Helpdesk</title>
<style>body{font-family:system-ui,Arial;background:#0f172a;color:#e2e8f0;
display:flex;align-items:center;justify-content:center;height:100vh;margin:0}
.card{background:#1e293b;padding:32px;border-radius:12px;width:360px}
input{width:100%;padding:10px;margin-bottom:12px;box-sizing:border-box;
background:#0f172a;border:1px solid #334155;border-radius:6px;color:#e2e8f0}
button{width:100%;padding:10px;background:#3b82f6;color:#fff;border:0;
border-radius:6px;cursor:pointer}</style></head><body><div class="card">
<h1>ClearDesk</h1><p style="color:#94a3b8;font-size:13px">IT Helpdesk Portal</p>
<!--ERR--><form method="POST" action="/login">
<input name="username" placeholder="Username" autocomplete="off">
<input name="password" type="password" placeholder="Password" autocomplete="off">
<button>Sign In</button></form></div></body></html>"""


def dashboard_html(uid):
    u = USERS.get(uid, {})
    mine = [t for t in TICKETS.values() if t["owner_id"] == uid]
    links = "".join(
        f'<li><a href="/api/ticket/{t["id"]}">{html.escape(t["subject"])}</a></li>' for t in mine
    ) or "<li><em>no tickets</em></li>"
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>ClearDesk - Dashboard</title>
<style>body{{font-family:system-ui,Arial;background:#0f172a;color:#e2e8f0;padding:40px}}
a{{color:#60a5fa}}code{{background:#1e293b;padding:2px 6px;border-radius:4px}}</style></head>
<body><h1>ClearDesk</h1>
<p>Employee ID: <span>{u.get('id')}</span></p>
<p>Department: <span>{u.get('department')}</span></p>
<p>Email: <span>{u.get('email')}</span></p>
<p><a href="/api/user/{uid}">View Profile (API)</a></p>
<h3>My Tickets</h3><ul>{links}</ul>
<p><a href="/logout">Sign Out</a></p></body></html>"""


if __name__ == "__main__":
    with open(os.path.join(LOG_DIR, "app.log"), "w") as fh:
        fh.write("[2026-03-10 08:00:01] INFO: ClearDesk service started\n"
                 "[2026-03-10 08:15:30] INFO: User login: guest (employee_id=3)\n")
    print("LAB 3 vulnerable -> http://127.0.0.1:8003  (guest / guest2026)")
    HTTPServer(("0.0.0.0", 8003), H).serve_forever()
