#!/usr/bin/env python3
"""LAB 5 — Nmap Commands: Port Scanning to Privilege Escalation (PATCHED)

Pembanding versi vulnerable — kredensial default/lemah DITOLAK:
  - Hanya akun 'admin' dengan password kuat acak yang boleh login lewat Telnet
  - Login 'user' (password 'user') dan 'root' ditolak; root tidak boleh login
    langsung lewat Telnet
  - Password root kuat (bukan 'root'), sehingga `su root` dengan password
    default gagal
  - User admin tidak bisa membaca flag milik user maupun root
  - Catatan produksi: Telnet tetap harus dimatikan dan diganti SSH

Port 8024 (berdampingan dengan versi vulnerable di 8023, tanpa sudo).
Jalankan: python3 telnet_server.py
"""
import fnmatch
import hmac
import os
import posixpath
import shlex
import socketserver

BIND = os.environ.get("LAB05_BIND", "127.0.0.1")
PORT = int(os.environ.get("LAB05_PORT", "8024"))
HOSTNAME = "target"

FLAG_USER = "FLAG{telnet_default_creds_user_shell_4b7d2a91}"
FLAG_ROOT = "FLAG{su_root_default_password_privesc_8c3e6f52}"

# FIX: kredensial kuat, akun default dikunci, root tidak boleh login Telnet.
ADMIN_USER = "admin"
ADMIN_PASS = "L4b05-Hard3n3d-Str0ng!"
ROOT_PASS = "R00t-L4b05-Str0ng!-9f2c"

USERS = {
    "admin": {"password": ADMIN_PASS, "uid": 1001, "home": "/home/admin"},
    "user": {"password": None, "uid": 1000, "home": "/home/user"},   # dikunci
    "root": {"password": ROOT_PASS, "uid": 0, "home": "/root"},
}
LOGIN_ALLOWED = {"admin"}  # user locked; root login via Telnet dinonaktifkan

IAC, WILL, WONT, DO, DONT, SB, SE = 255, 251, 252, 253, 254, 250, 240
ECHO, SGA = 1, 3

DIRS = {
    "/": {"owner": "root", "mode": 0o755},
    "/bin": {"owner": "root", "mode": 0o755},
    "/boot": {"owner": "root", "mode": 0o755},
    "/dev": {"owner": "root", "mode": 0o755},
    "/etc": {"owner": "root", "mode": 0o755},
    "/home": {"owner": "root", "mode": 0o755},
    "/home/admin": {"owner": "admin", "mode": 0o700},
    "/home/user": {"owner": "user", "mode": 0o700},
    "/proc": {"owner": "root", "mode": 0o755},
    "/root": {"owner": "root", "mode": 0o700},
    "/run": {"owner": "root", "mode": 0o755},
    "/sys": {"owner": "root", "mode": 0o755},
    "/tmp": {"owner": "root", "mode": 0o1777},
    "/usr": {"owner": "root", "mode": 0o755},
    "/usr/bin": {"owner": "root", "mode": 0o755},
    "/var": {"owner": "root", "mode": 0o755},
    "/var/log": {"owner": "root", "mode": 0o755},
}

FILES = {
    "/home/admin/README.txt": {
        "owner": "admin", "mode": 0o644,
        "content": "Telnet sudah dikeraskan: kredensial default ditolak, root tidak\n"
                   "boleh login lewat Telnet, dan password root kuat. Untuk produksi,\n"
                   "matikan Telnet dan pakai SSH dengan kunci publik.\n",
    },
    "/home/user/flag-user.txt": {
        "owner": "user", "mode": 0o600, "content": FLAG_USER + "\n",
    },
    "/root/flag-root-lab05.txt": {
        "owner": "root", "mode": 0o600, "content": FLAG_ROOT + "\n",
    },
    "/etc/passwd": {
        "owner": "root", "mode": 0o644,
        "content": "root:x:0:0:root:/root:/bin/bash\n"
                   "user:x:1000:1000:user:/home/user:/bin/bash\n"
                   "admin:x:1001:1001:admin:/home/admin:/bin/bash\n",
    },
    "/etc/shadow": {
        "owner": "root", "mode": 0o640,
        "content": "root:$6$lab05$STRONGROOTHASH:19000:0:99999:7:::\n"
                   "user:!:19000:0:99999:7:::\n"
                   "admin:$6$lab05$STRONGADMINHASH:19000:0:99999:7:::\n",
    },
    "/etc/hostname": {"owner": "root", "mode": 0o644, "content": HOSTNAME + "\n"},
    "/etc/os-release": {
        "owner": "root", "mode": 0o644,
        "content": 'PRETTY_NAME="CyberAppliance 3000 (Ubuntu 22.04 LTS)"\n',
    },
    "/var/log/auth.log": {
        "owner": "root", "mode": 0o640,
        "content": "lab05 telnetd: hardened (default creds rejected)\n",
    },
}


# ------------------------------------------------------------------ helper FS
def parent_dir(path):
    if path == "/":
        return "/"
    return posixpath.dirname(path)


def abspath(cwd, arg):
    if not arg:
        return cwd
    if arg.startswith("/"):
        return posixpath.normpath(arg)
    return posixpath.normpath(posixpath.join(cwd, arg))


def can(entry, user, bits):
    if user["uid"] == 0:
        return True
    if entry["owner"] == user["name"]:
        shift = 6
    else:
        shift = 0
    need = bits << shift
    return (entry["mode"] & need) == need


def locate(path, user):
    if path == "/":
        return "dir", DIRS["/"], None
    parts = [p for p in path.split("/") if p]
    cur = "/"
    for i, comp in enumerate(parts):
        last = (i == len(parts) - 1)
        cur = posixpath.join(cur, comp)
        if cur in DIRS:
            if not last and not can(DIRS[cur], user, 0o1):
                return None, None, f"{cur}: Permission denied"
            if last:
                return "dir", DIRS[cur], None
        elif cur in FILES:
            if not last:
                return None, None, f"{cur}: Not a directory"
            return "file", FILES[cur], None
        else:
            return None, None, f"{cur}: No such file or directory"
    return None, None, f"{path}: No such file or directory"


def format_long(name, entry, is_dir):
    mode = entry["mode"]
    bits = "d" if is_dir else "-"
    for shift in (6, 3, 0):
        b = (mode >> shift) & 7
        bits += "r" if b & 4 else "-"
        bits += "w" if b & 2 else "-"
        bits += "x" if b & 1 else "-"
    size = 4096 if is_dir else len(entry["content"].encode())
    return f"{bits} 1 {entry['owner']:<8} {entry['owner']:<8} {size:>5} {name}"


# ------------------------------------------------------------------ Telnet
class HardenedTelnetHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.conn = self.request
        self.conn.settimeout(180)
        self.shells = []
        try:
            self._raw(bytes([IAC, WILL, ECHO, IAC, WILL, SGA, IAC, DO, SGA]))
            self._send("CyberAppliance 3000 — Hardened Telnet Service")
            self._send("WARNING: akses hanya untuk admin berwenang.")
            self._send("")
            username = self._login()
            if not username:
                return
            self.shells = [{"username": username, "cwd": USERS[username]["home"]}]
            self._send("")
            self._send(f"Welcome to {HOSTNAME} (GNU/Linux 5.15.0-lab05 x86_64)")
            self._send("")
            while True:
                self._send(self._prompt(self.shells[-1]), newline=False)
                line = self._readline(echo=True)
                if line is None:
                    break
                if not self._dispatch(line):
                    break
        except (OSError, ValueError):
            pass
        finally:
            try:
                self.conn.close()
            except OSError:
                pass

    # ---- IO
    def _raw(self, data):
        self.conn.sendall(data)

    def _send(self, text="", newline=True):
        if newline:
            text += "\n"
        data = text.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8", "replace")
        self.conn.sendall(data)

    def _readline(self, echo=True):
        line = bytearray()
        state = "normal"
        skip_lf = False
        while True:
            data = self.conn.recv(1024)
            if not data:
                return None
            for b in data:
                if state == "normal":
                    if b == IAC:
                        state = "iac"
                        continue
                    if b in (10, 13):
                        if b == 10 and skip_lf:
                            skip_lf = False
                            continue
                        skip_lf = (b == 13)
                        if echo:
                            self._raw(b"\r\n")
                        return line.decode("utf-8", "replace")
                    skip_lf = False
                    if b in (8, 127):
                        if line:
                            line.pop()
                            if echo:
                                self._raw(b"\b \b")
                        continue
                    if b == 3:
                        if echo:
                            self._raw(b"^C\r\n")
                        line.clear()
                        continue
                    if b < 32 and b != 9:
                        continue
                    line.append(b)
                    if echo:
                        self._raw(bytes([b]))
                elif state == "iac":
                    if b == IAC:
                        line.append(b)
                        if echo:
                            self._raw(bytes([b]))
                        state = "normal"
                    elif b in (WILL, WONT, DO, DONT):
                        state = "opt"
                    elif b == SB:
                        state = "sb"
                    else:
                        state = "normal"
                elif state == "opt":
                    state = "normal"
                elif state == "sb":
                    if b == IAC:
                        state = "sb_iac"
                elif state == "sb_iac":
                    if b == SE:
                        state = "normal"
                    elif b != IAC:
                        state = "sb"

    def _prompt(self, shell):
        name = shell["username"]
        home = USERS[name]["home"]
        cwd = shell["cwd"]
        if cwd == home:
            shown = "~"
        elif cwd.startswith(home.rstrip("/") + "/"):
            shown = "~" + cwd[len(home.rstrip("/")):]
        else:
            shown = cwd
        sym = "#" if USERS[name]["uid"] == 0 else "$"
        return f"{name}@{HOSTNAME}:{shown}{sym} "

    def _current_user(self):
        u = dict(USERS[self.shells[-1]["username"]])
        u["name"] = self.shells[-1]["username"]
        return u

    # ---- Login
    def _login(self):
        for _ in range(3):
            self._send("target login: ", newline=False)
            username = self._readline(echo=True)
            if username is None:
                return None
            username = username.strip()
            self._send("Password: ", newline=False)
            password = self._readline(echo=False)
            if password is None:
                return None
            self._send("")
            info = USERS.get(username)
            # FIX: hanya akun yang diizinkan, password tidak boleh kosong/locked,
            # dan dibandingkan constant-time.
            ok = (
                username in LOGIN_ALLOWED
                and info is not None
                and info["password"] is not None
                and hmac.compare_digest(info["password"], password)
            )
            if ok:
                return username
            self._send("Login incorrect")
            self._send("")
        self._send("Too many failed login attempts.")
        return None

    # ---- Command
    def _dispatch(self, line):
        line = line.strip()
        if not line:
            return True

        quiet_err = "2>/dev/null" in line
        cleaned = line.replace("2>/dev/null", " ").replace("2> /dev/null", " ")
        try:
            tokens = shlex.split(cleaned)
        except ValueError:
            tokens = cleaned.split()
        if not tokens:
            return True
        cmd, args = tokens[0], tokens[1:]
        shell = self.shells[-1]
        user = self._current_user()

        if cmd in ("exit", "logout"):
            if len(self.shells) > 1:
                self.shells.pop()
                return True
            return False
        if cmd == "su":
            return self._cmd_su(args)
        if cmd == "help":
            self._send("Perintah yang tersedia: ls, cd, cat, find, su, id, whoami,")
            self._send("pwd, hostname, uname, echo, clear, exit")
            return True
        if cmd == "whoami":
            self._send(shell["username"])
        elif cmd == "id":
            uid = USERS[shell["username"]]["uid"]
            self._send(f"uid={uid}({shell['username']}) gid={uid}({shell['username']}) "
                       f"groups={uid}({shell['username']})")
        elif cmd == "hostname":
            self._send(HOSTNAME)
        elif cmd == "uname":
            if "-a" in args:
                self._send("Linux target 5.15.0-lab05 #1 SMP x86_64 GNU/Linux")
            else:
                self._send("Linux")
        elif cmd == "pwd":
            self._send(shell["cwd"])
        elif cmd == "echo":
            self._send(" ".join(args))
        elif cmd == "clear":
            self._raw(b"\x1b[2J\x1b[H")
        elif cmd == "ls":
            self._cmd_ls(shell, user, args)
        elif cmd == "cd":
            self._cmd_cd(shell, user, args)
        elif cmd == "cat":
            self._cmd_cat(shell, user, args)
        elif cmd == "find":
            self._cmd_find(shell, user, args, quiet_err)
        elif cmd == "sudo":
            self._send(f"sudo: {shell['username']} is not in the sudoers file. "
                       "This incident will be reported.")
        else:
            self._send(f"-bash: {cmd}: command not found")
        return True

    def _resolve(self, shell, arg):
        if arg == "~":
            return USERS[shell["username"]]["home"]
        if arg.startswith("~/"):
            return posixpath.normpath(posixpath.join(
                USERS[shell["username"]]["home"], arg[2:]))
        return abspath(shell["cwd"], arg)

    def _cmd_ls(self, shell, user, args):
        show_all = False
        long_fmt = False
        target = None
        for a in args:
            if a.startswith("--"):
                continue
            if a.startswith("-") and a != "-":
                if "a" in a:
                    show_all = True
                if "l" in a:
                    long_fmt = True
            else:
                target = a
        path = self._resolve(shell, target) if target else shell["cwd"]
        kind, entry, err = locate(path, user)
        if err:
            self._send(f"ls: {err}")
            return
        if kind == "file":
            name = posixpath.basename(path)
            self._send(format_long(name, entry, False) if long_fmt else name)
            return
        if not can(entry, user, 0o5):
            self._send(f"ls: cannot open directory '{path}': Permission denied")
            return
        items = []
        for full, d in DIRS.items():
            if full == "/" or parent_dir(full) != path:
                continue
            name = posixpath.basename(full)
            if not show_all and name.startswith("."):
                continue
            items.append((name, d, True))
        for full, f in FILES.items():
            if parent_dir(full) != path:
                continue
            name = posixpath.basename(full)
            if not show_all and name.startswith("."):
                continue
            items.append((name, f, False))
        items.sort(key=lambda it: it[0])
        if not items:
            return
        if long_fmt:
            total = sum(4096 if is_dir else len(f["content"].encode())
                        for _, f, is_dir in items) // 1024 or 4
            self._send(f"total {total}")
            for name, obj, is_dir in items:
                self._send(format_long(name, obj, is_dir))
        else:
            self._send("  ".join(name for name, _, _ in items))

    def _cmd_cd(self, shell, user, args):
        if not args:
            dest = USERS[shell["username"]]["home"]
        else:
            dest = self._resolve(shell, args[0])
        kind, entry, err = locate(dest, user)
        if err:
            self._send(f"bash: cd: {err}")
        elif kind != "dir":
            self._send(f"bash: cd: {dest}: Not a directory")
        elif not can(entry, user, 0o1):
            self._send(f"bash: cd: {dest}: Permission denied")
        else:
            shell["cwd"] = dest

    def _cmd_cat(self, shell, user, args):
        if not args:
            self._send("cat: missing operand")
            return
        for arg in args:
            if arg.startswith("-") and arg != "-":
                continue
            path = self._resolve(shell, arg)
            kind, entry, err = locate(path, user)
            if err:
                self._send(f"cat: {err}")
            elif kind == "dir":
                self._send(f"cat: {path}: Is a directory")
            elif not can(entry, user, 0o4):
                self._send(f"cat: {path}: Permission denied")
            else:
                self._send(entry["content"].rstrip("\n"))

    def _cmd_find(self, shell, user, args, quiet_err):
        pattern = None
        type_filter = None
        start = None
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-name", "-iname") and i + 1 < len(args):
                pattern = args[i + 1]
                i += 2
            elif a == "-type" and i + 1 < len(args):
                type_filter = args[i + 1]
                i += 2
            elif a.startswith("-"):
                i += 1
            else:
                if start is None:
                    start = a
                i += 1
        if start is None:
            start = "."
        base = self._resolve(shell, start)
        want_files = type_filter in (None, "f")
        want_dirs = type_filter in (None, "d")
        results = []
        errors = []

        def match(name):
            return pattern is None or fnmatch.fnmatch(name, pattern)

        def walk(path):
            kind, entry, err = locate(path, user)
            if err:
                if "Permission denied" in err:
                    errors.append(f"find: '{path}': Permission denied")
                return
            if kind == "file":
                if want_files and match(posixpath.basename(path)):
                    results.append(path)
                return
            if not can(entry, user, 0o5):
                errors.append(f"find: '{path}': Permission denied")
                return
            for full in sorted(list(DIRS) + list(FILES)):
                if full == "/" or parent_dir(full) != path:
                    continue
                name = posixpath.basename(full)
                if full in DIRS:
                    if want_dirs and match(name):
                        results.append(full)
                    walk(full)
                elif want_files and match(name):
                    results.append(full)

        walk(base)
        for p in results:
            self._send(p)
        if not quiet_err:
            for e in errors:
                self._send(e)

    def _cmd_su(self, args):
        target = "root"
        names = [a for a in args if not a.startswith("-")]
        if names:
            target = names[0]
        if target not in USERS:
            self._send(f"su: user {target} does not exist")
            return True
        cur = USERS[self.shells[-1]["username"]]
        if cur["uid"] == 0:
            self.shells.append({"username": target, "cwd": USERS[target]["home"]})
            return True
        self._send("Password: ", newline=False)
        password = self._readline(echo=False)
        self._send("")
        if password is None:
            return False
        info = USERS[target]
        # FIX: root password kuat; password default 'root' gagal. Akun terkunci
        # (password None) selalu gagal.
        if (info["password"] is not None
                and hmac.compare_digest(info["password"], password)):
            self.shells.append({"username": target, "cwd": info["home"]})
        else:
            self._send("su: Authentication failure")
        return True


class HardenedTelnetServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    print(f"LAB 05 patched Telnet -> telnet {BIND} {PORT}  "
          "(weak creds rejected, admin only)", flush=True)
    HardenedTelnetServer((BIND, PORT), HardenedTelnetHandler).serve_forever()
