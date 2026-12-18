#!/usr/bin/env python3
"""LAB 06 — Alpwned: SQLi -> SSH -> /etc/passwd Race -> Root (VULNERABLE, SSH)

Tiruan host Alpine Linux untuk tahap SSH di Lab 06. SELURUH filesystem, akun,
dan /etc/passwd disimulasikan di memori Python + server SSH Paramiko:
  - Tidak membuat akun OS sungguhan.
  - Tidak menyentuh /etc/passwd atau password host.
  - Tidak butuh sudo.

Kredensial SSH (bocor di dashboard admin web versi vulnerable):
  user: ctf   password: Alpwn3d_Ctf_2026   port: 8022

BUG yang sengaja dipertahankan:
  1. Password SSH statis yang sama dengan yang bocor di web.
  2. /etc/passwd mode 666 (world-writable).
  3. Proses root `passwd-reset.sh` menimpa /etc/passwd setiap 7 detik,
     tetapi tidak pernah memperbaiki permission-nya -> race condition.
  4. `su` langsung memakai hash password di field ke-2 /etc/passwd, sehingga
     akun UID 0 yang ditambahkan penyerang bisa dipakai untuk root.

Jalankan: python3 ssh_server.py   (port 8022)
Env: LAB06_SSH_BIND, LAB06_SSH_PORT, LAB06_RESET_INTERVAL, LAB06_HOST_KEY
"""
import fnmatch
import hashlib
import hmac
import os
import posixpath
import re
import secrets
import shlex
import socketserver
import threading
import time

import paramiko

BIND = os.environ.get("LAB06_SSH_BIND", "127.0.0.1")
PORT = int(os.environ.get("LAB06_SSH_PORT", "8022"))
HOSTNAME = "alpine-prod"
RESET_INTERVAL = float(os.environ.get("LAB06_RESET_INTERVAL", "7"))
HOST_KEY_PATH = os.environ.get(
    "LAB06_HOST_KEY", os.path.expanduser("~/.cyber-ctf/lab06-ssh-host-key-vuln")
)

SSH_USER = "ctf"
SSH_PASS = "Alpwn3d_Ctf_2026"

FLAG_USER = "FLAG{alpwned_sqli_ssh_credential_leak_to_user_7c4e1a92}"
FLAG_ROOT = "FLAG{alpwned_passwd_race_to_root_3f9b6d10}"

# ------------------------------------------------------------------ virtual FS
FS_LOCK = threading.RLock()

PASSWD_BASE = (
    "root:x:0:0:root:/root:/bin/ash\n"
    "ctf:x:1000:1000:ctf:/home/ctf:/bin/ash\n"
    "watchdog:x:999:999:passwd reset daemon:/nonexistent:/sbin/nologin\n"
)

RESET_SCRIPT = """#!/bin/sh
# VULNERABLE BY DESIGN: reset isi /etc/passwd secara periodik, tetapi
# permission file tetap world-writable (666).
while true; do
    sleep %s
    cat /etc/passwd.base > /etc/passwd
    chmod 666 /etc/passwd
done
""" % (int(RESET_INTERVAL) if RESET_INTERVAL.is_integer() else RESET_INTERVAL)

DIRS = {
    "/": {"owner": "root", "mode": 0o755},
    "/bin": {"owner": "root", "mode": 0o755},
    "/dev": {"owner": "root", "mode": 0o755},
    "/etc": {"owner": "root", "mode": 0o755},
    "/home": {"owner": "root", "mode": 0o755},
    "/home/ctf": {"owner": "ctf", "mode": 0o750},
    "/root": {"owner": "root", "mode": 0o700},
    "/tmp": {"owner": "root", "mode": 0o1777},
    "/usr": {"owner": "root", "mode": 0o755},
    "/usr/bin": {"owner": "root", "mode": 0o755},
    "/usr/local": {"owner": "root", "mode": 0o755},
    "/usr/local/sbin": {"owner": "root", "mode": 0o755},
    "/var": {"owner": "root", "mode": 0o755},
    "/var/log": {"owner": "root", "mode": 0o755},
}

FILES = {
    "/home/flag-user.txt": {
        "owner": "ctf", "mode": 0o640, "content": FLAG_USER + "\n",
    },
    "/home/ctf/README.txt": {
        "owner": "ctf", "mode": 0o644,
        "content": "Host produksi Alpine Linux (simulasi Lab 06).\n"
                   "Jangan menyimpan rahasia di file world-writable.\n",
    },
    "/root/flag-root.txt": {
        "owner": "root", "mode": 0o600, "content": FLAG_ROOT + "\n",
    },
    "/etc/passwd": {
        "owner": "root", "mode": 0o666, "content": PASSWD_BASE,
    },
    "/etc/passwd.base": {
        "owner": "root", "mode": 0o644, "content": PASSWD_BASE,
    },
    "/etc/shadow": {
        "owner": "root", "mode": 0o640,
        "content": "root:!::0:::::\n"
                   "ctf:!::0:::::\n"
                   "watchdog:!::0:::::\n",
    },
    "/etc/crontab": {
        "owner": "root", "mode": 0o644,
        "content": "@reboot root /usr/local/sbin/passwd-reset.sh\n",
    },
    "/etc/hostname": {"owner": "root", "mode": 0o644, "content": HOSTNAME + "\n"},
    "/etc/os-release": {
        "owner": "root", "mode": 0o644,
        "content": 'NAME="Alpine Linux"\n'
                   'ID=alpine\n'
                   'VERSION_ID=3.22.0\n'
                   'PRETTY_NAME="Alpine Linux v3.22 (Lab 06)"\n',
    },
    "/etc/motd": {
        "owner": "root", "mode": 0o644,
        "content": "Welcome to Alpine Linux 3.22 (simulasi Lab 06).\n",
    },
    "/bin/busybox": {
        "owner": "root", "mode": 0o4755,
        "content": "[binary busybox SUID; dinetralkan no_new_privs di container]\n",
    },
    "/usr/local/sbin/passwd-reset.sh": {
        "owner": "root", "mode": 0o755, "content": RESET_SCRIPT,
    },
    "/var/log/messages": {
        "owner": "root", "mode": 0o640,
        "content": "lab06: passwd-reset.sh aktif (mode /etc/passwd = 666).\n",
    },
}


# ------------------------------------------------------------------ hash SHA-256 crypt
# Implementasi ringkas SHA-256 crypt ($5$) yang kompatibel dengan openssl/mkpasswd,
# supaya `su` bisa memverifikasi hash yang ditulis peserta ke /etc/passwd.
_B64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _b64_from_24bit(b2, b1, b0, n):
    w = (b2 << 16) | (b1 << 8) | b0
    out = []
    for _ in range(n):
        out.append(_B64[w & 0x3F])
        w >>= 6
    return "".join(out)


def sha256_crypt(password, salt, rounds=5000):
    p = password.encode("utf-8")
    s = salt.encode("utf-8")
    b = hashlib.sha256(p + s + p).digest()
    a = hashlib.sha256(p + s)
    a.update((b * (len(p) // len(b) + 1))[:len(p)])
    i = len(p)
    while i:
        a.update(b if (i & 1) else p)
        i >>= 1
    c = a.digest()

    dp = hashlib.sha256(p * len(p)).digest()
    p_bytes = (dp * (len(p) // len(dp) + 1))[:len(p)]
    ds = hashlib.sha256(s * (16 + c[0])).digest()
    s_bytes = (ds * (len(s) // len(ds) + 1))[:len(s)]

    for i in range(rounds):
        h = hashlib.sha256()
        h.update(p_bytes if (i & 1) else c)
        if i % 3:
            h.update(s_bytes)
        if i % 7:
            h.update(p_bytes)
        h.update(c if (i & 1) else p_bytes)
        c = h.digest()

    out = ""
    out += _b64_from_24bit(c[0], c[10], c[20], 4)
    out += _b64_from_24bit(c[21], c[1], c[11], 4)
    out += _b64_from_24bit(c[12], c[22], c[2], 4)
    out += _b64_from_24bit(c[3], c[13], c[23], 4)
    out += _b64_from_24bit(c[24], c[4], c[14], 4)
    out += _b64_from_24bit(c[15], c[25], c[5], 4)
    out += _b64_from_24bit(c[6], c[16], c[26], 4)
    out += _b64_from_24bit(c[27], c[7], c[17], 4)
    out += _b64_from_24bit(c[18], c[28], c[8], 4)
    out += _b64_from_24bit(c[9], c[19], c[29], 4)
    out += _b64_from_24bit(0, c[31], c[30], 3)
    return f"$5${salt}${out}"


# ------------------------------------------------------------------ filesystem helpers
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
    """Cek bit izin owner/other (group tidak dipakai); root selalu boleh."""
    if user["uid"] == 0:
        return True
    if entry["owner"] == user["name"]:
        shift = 6
    else:
        shift = 0
    need = bits << shift
    return (entry["mode"] & need) == need


def locate(path, user):
    """Kembalikan (kind, entry, err) untuk path absolut virtual."""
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
    chars = ["d" if is_dir else "-"]
    for shift in (6, 3, 0):
        r = "r" if mode & (4 << shift) else "-"
        w = "w" if mode & (2 << shift) else "-"
        xbit = bool(mode & (1 << shift))
        x = "x" if xbit else "-"
        if shift == 6 and mode & 0o4000:
            x = "s" if xbit else "S"
        if shift == 3 and mode & 0o2000:
            x = "s" if xbit else "S"
        if shift == 0 and mode & 0o1000:
            x = "t" if xbit else "T"
        chars.extend([r, w, x])
    size = 4096 if is_dir else len(entry.get("content", "").encode("utf-8"))
    return f"{''.join(chars)} 1 {entry['owner']:<8} {entry['owner']:<8} {size:>5} {name}"


def current_passwd_entries():
    with FS_LOCK:
        content = FILES["/etc/passwd"]["content"]
    entries = {}
    for line in content.splitlines():
        parts = line.split(":")
        if len(parts) < 7:
            continue
        try:
            uid = int(parts[2])
            gid = int(parts[3])
        except ValueError:
            continue
        entries[parts[0]] = {
            "name": parts[0], "passwd": parts[1], "uid": uid, "gid": gid,
            "gecos": parts[4], "home": parts[5] or "/", "shell": parts[6],
        }
    return entries


def passwd_reset_loop():
    """Proses 'root' periodik: menimpa /etc/passwd, tapi mode 666 dibiarkan."""
    while True:
        time.sleep(RESET_INTERVAL)
        with FS_LOCK:
            FILES["/etc/passwd"]["content"] = PASSWD_BASE


# ------------------------------------------------------------------ line parsing
def _strip_stderr_redirects(line):
    line = re.sub(r"(?<!\S)2>\s*/dev/null(?=\s|$)", " ", line)
    line = re.sub(r"(?<!\S)2>&1(?=\s|$)", " ", line)
    return line


def _split_commands(line):
    """Pisahkan perintah dengan `;`, `&&`, atau newline di luar quote."""
    parts = []
    buf = []
    quote = None
    i = 0
    while i < len(line):
        c = line[i]
        if quote:
            if c == "\\" and quote == '"' and i + 1 < len(line):
                buf.append(c)
                buf.append(line[i + 1])
                i += 2
                continue
            if c == quote:
                quote = None
            buf.append(c)
            i += 1
            continue
        if c in ("'", '"'):
            quote = c
            buf.append(c)
            i += 1
            continue
        if c == "\\" and i + 1 < len(line):
            buf.append(c)
            buf.append(line[i + 1])
            i += 2
            continue
        if c == ";" or c == "\n":
            parts.append("".join(buf))
            buf = []
            i += 1
            continue
        if c == "&" and i + 1 < len(line) and line[i + 1] == "&":
            parts.append("".join(buf))
            buf = []
            i += 2
            continue
        buf.append(c)
        i += 1
    parts.append("".join(buf))
    return [p.strip() for p in parts if p.strip()]


def _split_redirection(line):
    quote = None
    i = 0
    while i < len(line):
        c = line[i]
        if quote:
            if c == "\\" and quote == '"' and i + 1 < len(line):
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
            continue
        if c in ("'", '"'):
            quote = c
            i += 1
            continue
        if c == "\\" and i + 1 < len(line):
            i += 2
            continue
        if c == ">":
            if i + 1 < len(line) and line[i + 1] == ">":
                return line[:i].strip(), ">>", line[i + 2:].strip()
            return line[:i].strip(), ">", line[i + 1:].strip()
        i += 1
    return line.strip(), None, None


def _first_token(text):
    try:
        parts = shlex.split(text)
    except ValueError:
        parts = text.split()
    return parts[0] if parts else ""


# ------------------------------------------------------------------ SSH session
WELCOME = (
    "Welcome to Alpine Linux 3.22 (x86_64) - LAB 06 vulnerable target\n"
    "Ketik 'help' untuk daftar perintah simulasi.\n"
    "\n"
)


class SSHSession:
    def __init__(self, chan, username):
        self.chan = chan
        self._inbuf = bytearray()
        self._skip_lf = False
        self._quiet_stderr = False
        self.shells = [{
            "username": username, "uid": 1000, "gid": 1000,
            "home": "/home/ctf", "cwd": "/home/ctf",
        }]

    # ---- IO
    def _send(self, text):
        if not text:
            return
        data = text.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8", "replace")
        self.chan.sendall(data)

    def _readline(self, echo=True):
        buf = bytearray()
        while not self.chan.closed:
            if not self._inbuf:
                if not self.chan.recv_ready():
                    time.sleep(0.01)
                    continue
                data = self.chan.recv(4096)
                if not data:
                    return None
                # Simpan sisa byte yang belum diproses supaya beberapa baris
                # yang datang dalam satu paket (paste / pipe) tidak hilang.
                self._inbuf.extend(data)
            b = self._inbuf.pop(0)
            if b == 10 and self._skip_lf:
                self._skip_lf = False
                continue
            if b in (10, 13):
                self._skip_lf = (b == 13)
                if echo:
                    self.chan.sendall(b"\r\n")
                return buf.decode("utf-8", "replace")
            self._skip_lf = False
            if b in (8, 127):
                if buf:
                    buf.pop()
                    if echo:
                        self.chan.sendall(b"\b \b")
                continue
            if b == 3:  # Ctrl-C
                if echo:
                    self.chan.sendall(b"^C\r\n")
                return ""
            if b == 4:  # Ctrl-D
                if not buf:
                    return None
                continue
            if b < 32 and b != 9:
                continue
            buf.append(b)
            if echo:
                self.chan.sendall(bytes([b]))
        return None

    def _prompt(self, sh):
        home = sh["home"]
        cwd = sh["cwd"]
        if cwd == home:
            shown = "~"
        elif cwd.startswith(home.rstrip("/") + "/"):
            shown = "~" + cwd[len(home.rstrip("/")):]
        else:
            shown = cwd
        sym = "#" if sh["uid"] == 0 else "$"
        return f"{sh['username']}@{HOSTNAME}:{shown}{sym} "

    # ---- helpers
    def _user(self, sh):
        return {"name": sh["username"], "uid": sh["uid"], "gid": sh["gid"]}

    def _resolve(self, sh, arg):
        if not arg:
            return sh["cwd"]
        if arg == "~":
            return sh["home"]
        if arg.startswith("~/"):
            return posixpath.normpath(posixpath.join(sh["home"], arg[2:]))
        return abspath(sh["cwd"], arg)

    # ---- main loops
    def run_shell(self):
        self._send(WELCOME)
        while not self.chan.closed:
            sh = self.shells[-1]
            self._send(self._prompt(sh))
            line = self._readline(echo=True)
            if line is None:
                break
            if not self._run_line(line):
                break

    def run_exec(self, command):
        for part in _split_commands(command):
            if not self._run_single(part):
                break

    def _run_line(self, line):
        for part in _split_commands(line):
            if not self._run_single(part):
                return False
        return True

    def _run_single(self, raw):
        self._quiet_stderr = bool(re.search(r"(?<!\S)2>\s*/dev/null(?=\s|$)", raw))
        clean = _strip_stderr_redirects(raw)
        cmdline, op, target = _split_redirection(clean)
        out = []
        sh = self.shells[-1]
        keep_going = True
        if cmdline:
            keep_going = self._dispatch(sh, cmdline, out)
        if op and target:
            target_path = self._resolve(sh, _first_token(target))
            if target_path != "/dev/null":
                self._write_redirect(sh, op, target_path, "".join(out))
                out = []
        if out:
            self._send("".join(out))
        return keep_going

    def _write_redirect(self, sh, op, path, text):
        user = self._user(sh)
        with FS_LOCK:
            kind, entry, err = locate(path, user)
            if kind == "dir":
                self._send(f"-ash: can't create {path}: Is a directory\n")
                return
            if kind == "file":
                if not can(entry, user, 0o2):
                    self._send(f"-ash: can't create {path}: Permission denied\n")
                    return
                if op == ">>":
                    entry["content"] = entry.get("content", "") + text
                else:
                    entry["content"] = text
                return
            parent = parent_dir(path) if path != "/" else "/"
            pkind, pentry, perr = locate(parent, user)
            if perr or pkind != "dir":
                reason = perr.split(": ", 1)[-1] if perr else "Not a directory"
                self._send(f"-ash: can't create {path}: {reason}\n")
                return
            if not can(pentry, user, 0o3):
                self._send(f"-ash: can't create {path}: Permission denied\n")
                return
            if not posixpath.basename(path):
                self._send(f"-ash: can't create {path}: Permission denied\n")
                return
            FILES[path] = {
                "owner": user["name"], "mode": 0o644, "content": text,
            }

    # ---- dispatch
    def _dispatch(self, sh, cmdline, out):
        try:
            tokens = shlex.split(cmdline)
        except ValueError:
            tokens = cmdline.split()
        if not tokens:
            return True
        cmd, args = tokens[0], tokens[1:]
        user = self._user(sh)

        if cmd in ("exit", "logout"):
            if len(self.shells) > 1:
                self.shells.pop()
                return True
            return False
        if cmd == "su":
            return self._cmd_su(sh, args, out)
        if cmd == "help":
            out.append(
                "Perintah simulasi: ls, cd, pwd, cat, echo, find, grep, head, tail,\n"
                "id, whoami, hostname, uname, ps, sudo, su, openssl passwd -5,\n"
                "clear, exit. Redirection '>' dan '>>' didukung untuk file biasa.\n"
            )
            return True
        if cmd == "whoami":
            out.append(sh["username"] + "\n")
        elif cmd == "id":
            if sh["uid"] == 0:
                out.append(f"uid=0({sh['username']}) gid=0(root) groups=0(root)\n")
            else:
                out.append(f"uid={sh['uid']}({sh['username']}) gid={sh['gid']}({sh['username']}) "
                           f"groups={sh['gid']}({sh['username']})\n")
        elif cmd == "hostname":
            out.append(HOSTNAME + "\n")
        elif cmd == "uname":
            if "-a" in args:
                out.append("Linux alpine-prod 6.6.0-lab06 #1-Alpine SMP PREEMPT_DYNAMIC "
                           "x86_64 Linux\n")
            else:
                out.append("Linux\n")
        elif cmd == "pwd":
            out.append(sh["cwd"] + "\n")
        elif cmd == "echo":
            no_nl = False
            if args and args[0] == "-n":
                no_nl = True
                args = args[1:]
            out.append(" ".join(args) + ("" if no_nl else "\n"))
        elif cmd == "clear":
            self.chan.sendall(b"\x1b[2J\x1b[H")
        elif cmd == "ls":
            self._cmd_ls(sh, args, out)
        elif cmd == "cd":
            self._cmd_cd(sh, args, out)
        elif cmd == "cat":
            self._cmd_cat(sh, args, out)
        elif cmd == "find":
            self._cmd_find(sh, args, out)
        elif cmd == "grep":
            self._cmd_grep(sh, args, out)
        elif cmd in ("head", "tail"):
            self._cmd_head_tail(sh, args, out, head=(cmd == "head"))
        elif cmd == "ps":
            self._cmd_ps(sh, out)
        elif cmd == "sudo":
            out.append(f"Sorry, user {sh['username']} may not run sudo on {HOSTNAME}.\n")
        elif cmd == "openssl":
            self._cmd_openssl(args, out)
        else:
            out.append(f"-ash: {cmd}: not found\n")
        return True

    # ---- filesystem commands
    def _cmd_ls(self, sh, args, out):
        show_all = False
        long_fmt = False
        targets = []
        for a in args:
            if a.startswith("--"):
                continue
            if a.startswith("-") and a != "-":
                if "a" in a:
                    show_all = True
                if "l" in a:
                    long_fmt = True
            else:
                targets.append(a)
        if not targets:
            targets = [sh["cwd"]]
        user = self._user(sh)
        for target in targets:
            path = self._resolve(sh, target)
            kind, entry, err = locate(path, user)
            if err:
                out.append(f"ls: {err}\n")
                continue
            if kind == "file":
                name = posixpath.basename(path)
                shown = target if "/" in target else name
                out.append((format_long(shown, entry, False) if long_fmt else shown) + "\n")
                continue
            if not can(entry, user, 0o5):
                out.append(f"ls: cannot open directory '{path}': Permission denied\n")
                continue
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
                continue
            if long_fmt:
                total = sum(4096 if is_dir else len(f.get("content", "").encode())
                            for _, f, is_dir in items) // 1024 or 4
                out.append(f"total {total}\n")
                for name, obj, is_dir in items:
                    out.append(format_long(name, obj, is_dir) + "\n")
            else:
                out.append("  ".join(name for name, _, _ in items) + "\n")

    def _cmd_cd(self, sh, args, out):
        dest = self._resolve(sh, args[0]) if args else sh["home"]
        user = self._user(sh)
        kind, entry, err = locate(dest, user)
        if err:
            out.append(f"-ash: cd: {err}\n")
        elif kind != "dir":
            out.append(f"-ash: cd: {dest}: Not a directory\n")
        elif not can(entry, user, 0o1):
            out.append(f"-ash: cd: {dest}: Permission denied\n")
        else:
            sh["cwd"] = dest

    def _cmd_cat(self, sh, args, out):
        files = [a for a in args if not (a.startswith("-") and a != "-")]
        if not files:
            out.append("cat: missing operand\n")
            return
        user = self._user(sh)
        for arg in files:
            path = self._resolve(sh, arg)
            kind, entry, err = locate(path, user)
            if err:
                out.append(f"cat: {err}\n")
            elif kind == "dir":
                out.append(f"cat: {path}: Is a directory\n")
            elif not can(entry, user, 0o4):
                out.append(f"cat: {path}: Permission denied\n")
            else:
                content = entry.get("content", "")
                out.append(content if content.endswith("\n") or not content else content + "\n")

    def _cmd_find(self, sh, args, out):
        pattern = None
        type_filter = None
        start = None
        permarg = None
        icase = False
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-name", "-iname") and i + 1 < len(args):
                pattern = args[i + 1]
                icase = (a == "-iname")
                i += 2
            elif a == "-type" and i + 1 < len(args):
                type_filter = args[i + 1]
                i += 2
            elif a == "-perm" and i + 1 < len(args):
                permarg = args[i + 1]
                i += 2
            elif a in ("-maxdepth", "-mindepth") and i + 1 < len(args):
                i += 2
            elif a.startswith("-"):
                i += 1
            else:
                if start is None:
                    start = a
                i += 1
        if start is None:
            start = "."
        base = self._resolve(sh, start)
        user = self._user(sh)
        want_files = type_filter in (None, "f")
        want_dirs = type_filter in (None, "d")
        results = []
        errors = []

        def match(name):
            if pattern is None:
                return True
            if icase:
                return fnmatch.fnmatch(name.lower(), pattern.lower())
            return fnmatch.fnmatch(name, pattern)

        def perm_match(entry, is_dir):
            if permarg is None:
                return True
            mode = entry["mode"] & 0o7777
            try:
                if permarg.startswith("-"):
                    need = int(permarg[1:], 8)
                    return (mode & need) == need
                if permarg.startswith("/"):
                    need = int(permarg[1:], 8)
                    return (mode & need) == need
                return mode == int(permarg, 8)
            except ValueError:
                return False

        def walk(path, is_dir_hint):
            kind, entry, err = locate(path, user)
            if err:
                if "Permission denied" in err:
                    errors.append(f"find: '{path}': Permission denied")
                return
            if kind == "file":
                if want_files and match(posixpath.basename(path)) and perm_match(entry, False):
                    results.append(path)
                return
            if not can(entry, user, 0o5):
                errors.append(f"find: '{path}': Permission denied")
                return
            for full in sorted(list(DIRS) + list(FILES)):
                if full == "/" or parent_dir(full) != path:
                    continue
                child_kind = "dir" if full in DIRS else "file"
                child_name = posixpath.basename(full)
                if child_kind == "dir":
                    if want_dirs and match(child_name) and perm_match(DIRS[full], True):
                        results.append(full)
                    walk(full, True)
                elif want_files and match(child_name) and perm_match(FILES[full], False):
                    results.append(full)

        walk(base, None)
        for p in results:
            out.append(p + "\n")
        if not self._quiet_stderr:
            for e in errors:
                out.append(e + "\n")

    def _cmd_grep(self, sh, args, out):
        quiet = False
        invert = False
        pattern = None
        files = []
        for a in args:
            if pattern is None and a.startswith("-") and a != "-":
                if "q" in a:
                    quiet = True
                if "v" in a:
                    invert = True
                continue
            if pattern is None:
                pattern = a
            else:
                files.append(a)
        if pattern is None:
            out.append("grep: missing pattern\n")
            return
        if not files:
            out.append("grep: no file specified (pipe belum didukung di simulasi ini)\n")
            return
        try:
            rx = re.compile(pattern)
        except re.error:
            rx = re.compile(re.escape(pattern))
        user = self._user(sh)
        for arg in files:
            path = self._resolve(sh, arg)
            kind, entry, err = locate(path, user)
            if err:
                out.append(f"grep: {err}\n")
                continue
            if kind == "dir":
                out.append(f"grep: {path}: Is a directory\n")
                continue
            if not can(entry, user, 0o4):
                out.append(f"grep: {path}: Permission denied\n")
                continue
            for line in entry.get("content", "").splitlines():
                hit = bool(rx.search(line))
                if hit != invert and not quiet:
                    out.append(line + "\n")

    def _cmd_head_tail(self, sh, args, out, head=False):
        n = 10
        files = []
        i = 0
        while i < len(args):
            a = args[i]
            if a == "-n" and i + 1 < len(args):
                try:
                    n = int(args[i + 1])
                except ValueError:
                    pass
                i += 2
            elif a.startswith("-n") and len(a) > 2:
                try:
                    n = int(a[2:])
                except ValueError:
                    pass
                i += 1
            elif a.startswith("-") and a[1:].isdigit():
                n = int(a[1:])
                i += 1
            elif a.startswith("-") and a != "-":
                i += 1
            else:
                files.append(a)
                i += 1
        if not files:
            out.append(("head" if head else "tail") + ": missing file operand\n")
            return
        user = self._user(sh)
        for arg in files:
            path = self._resolve(sh, arg)
            kind, entry, err = locate(path, user)
            if err:
                out.append(f"{'head' if head else 'tail'}: {err}\n")
            elif kind == "dir":
                out.append(f"{'head' if head else 'tail'}: {path}: Is a directory\n")
            elif not can(entry, user, 0o4):
                out.append(f"{'head' if head else 'tail'}: {path}: Permission denied\n")
            else:
                lines = entry.get("content", "").splitlines(True)
                picked = lines[:n] if head else lines[-n:] if n > 0 else []
                out.extend(picked)

    def _cmd_ps(self, sh, out):
        out.append("PID   USER      TIME  COMMAND\n")
        out.append("    1 root      0:00  /sbin/init\n")
        out.append("   42 root      0:00  /bin/sh /usr/local/sbin/passwd-reset.sh\n")
        out.append(f"   57 root      0:00  sleep {int(RESET_INTERVAL) if RESET_INTERVAL.is_integer() else RESET_INTERVAL}\n")
        out.append(f"  118 {sh['username']:<8}  0:00  -ash\n")

    def _cmd_openssl(self, args, out):
        if len(args) >= 3 and args[0] == "passwd" and args[1] == "-5":
            salt = None
            password = None
            i = 2
            while i < len(args):
                if args[i] == "-salt" and i + 1 < len(args):
                    salt = args[i + 1]
                    i += 2
                else:
                    password = args[i]
                    i += 1
            if password is not None:
                if not salt:
                    salt = "".join(secrets.choice(_B64) for _ in range(16))
                out.append(sha256_crypt(password, salt) + "\n")
                return
        out.append("openssl: hanya 'openssl passwd -5 <password>' yang didukung simulasi ini\n")

    # ---- su (BUG: mempercayai hash di field password /etc/passwd)
    def _cmd_su(self, sh, args, out):
        target = "root"
        names = [a for a in args if not a.startswith("-")]
        if names:
            target = names[0]

        entries = current_passwd_entries()
        info = entries.get(target)
        if info is None:
            out.append(f"su: unknown user {target}\n")
            return True

        if sh["uid"] != 0:
            self._send("Password: ")
            password = self._readline(echo=False)
            out.append("\n")
            if password is None:
                return False
            # Ambil ulang /etc/passwd SETELAH password diketik: di sinilah
            # race dengan passwd-reset.sh terjadi.
            info = current_passwd_entries().get(target)
            if info is None:
                out.append(f"su: unknown user {target}\n")
                return True
            stored = info["passwd"]
            ok = False
            if stored.startswith("$5$"):
                pieces = stored.split("$")
                if len(pieces) >= 4:
                    salt = pieces[2]
                    ok = hmac.compare_digest(sha256_crypt(password, salt), stored)
            elif stored == "":
                ok = True
            if not ok:
                out.append("su: Authentication failure\n")
                return True

        home = info["home"] or "/root"
        self.shells.append({
            "username": target, "uid": info["uid"], "gid": info["gid"],
            "home": home, "cwd": home,
        })
        return True


# ------------------------------------------------------------------ Paramiko server
class LabSSHServer(paramiko.ServerInterface):
    def __init__(self):
        self.event = threading.Event()
        self.command = None
        self.authenticated_user = None
        self.failures = 0

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        # BUG: password statis yang sama dengan yang bocor di dashboard web.
        if username == SSH_USER and hmac.compare_digest(
            password.encode("utf-8", "replace"), SSH_PASS.encode("utf-8")
        ):
            self.authenticated_user = username
            return paramiko.AUTH_SUCCESSFUL
        self.failures += 1
        return paramiko.AUTH_FAILED

    def check_channel_pty_request(self, channel, term, width, height,
                                  pixelwidth, pixelheight, modes):
        return True

    def check_channel_window_change_request(self, channel, width, height,
                                            pixelwidth, pixelheight):
        return True

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True

    def check_channel_exec_request(self, channel, command):
        self.command = command.decode("utf-8", "replace")
        self.event.set()
        return True


class SSHHandler(socketserver.BaseRequestHandler):
    def handle(self):
        transport = None
        try:
            transport = paramiko.Transport(self.request)
            transport.add_server_key(HOST_KEY)
            server = LabSSHServer()
            try:
                transport.start_server(server=server)
            except (paramiko.SSHException, EOFError, OSError):
                return
            chan = transport.accept(20)
            if chan is None:
                return
            # Tunggu request channel (shell atau exec) tiba. accept() bisa
            # kembali sebelum request selesai diproses Paramiko, jadi tanpa
            # wait() di sini `ssh host <perintah>` bisa salah dianggap shell.
            server.event.wait(3)
            session = SSHSession(chan, server.authenticated_user or SSH_USER)
            if server.command is not None:
                session.run_exec(server.command)
                try:
                    chan.send_exit_status(0)
                    # Beri waktu thread Transport mengirim output + exit-status
                    # sebelum koneksi ditutup; kalau tidak, output exec bisa
                    # hilang saat transport.close() langsung memutus socket.
                    chan.close()
                    time.sleep(0.2)
                except OSError:
                    pass
            else:
                session.run_shell()
                try:
                    chan.send_exit_status(0)
                    chan.close()
                    time.sleep(0.1)
                except OSError:
                    pass
        except (OSError, EOFError, paramiko.SSHException):
            pass
        finally:
            try:
                if transport is not None:
                    transport.close()
                else:
                    self.request.close()
            except OSError:
                pass


class SSHServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def load_host_key(path):
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    if os.path.exists(path):
        try:
            return paramiko.RSAKey(filename=path)
        except Exception:
            try:
                os.replace(path, path + ".rusak")
            except OSError:
                pass
    key = paramiko.RSAKey.generate(2048)
    key.write_private_key_file(path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key


HOST_KEY = None

if __name__ == "__main__":
    HOST_KEY = load_host_key(HOST_KEY_PATH)
    with FS_LOCK:
        FILES["/etc/passwd"]["content"] = PASSWD_BASE
    threading.Thread(target=passwd_reset_loop, daemon=True).start()
    print(
        f"LAB 06 vulnerable SSH -> ssh {SSH_USER}@{BIND} -p {PORT}  "
        f"(simulasi Alpine; reset /etc/passwd tiap {RESET_INTERVAL:g} dtk)",
        flush=True,
    )
    SSHServer((BIND, PORT), SSHHandler).serve_forever()
