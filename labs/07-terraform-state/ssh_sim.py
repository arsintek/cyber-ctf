#!/usr/bin/env python3
"""Engine SSH simulasi untuk Lab 07 — The value the plan would not print.

Mesin ini dipakai oleh versi vulnerable (port 8027) dan patched (port 8028).
Seluruh filesystem dan akun disimulasikan di memori Python + server SSH
Paramiko:
  - Tidak membuat akun OS sungguhan.
  - Tidak menyentuh filesystem host selain host key di ~/.cyber-ctf/.
  - Tidak butuh sudo.

Data filesystem tiap varian didefinisikan di vulnerable/ssh_server.py dan
patched/ssh_server.py, lalu diteruskan ke serve().
"""
import fnmatch
import hmac
import os
import posixpath
import re
import shlex
import socketserver
import threading
import time

import paramiko

HOSTNAME = "build02"
SSH_USER = "kofi"
SSH_PASS = ""
WELCOME = ""
DIRS = {}
FILES = {}
HOST_KEY = None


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


# ------------------------------------------------------------------ parsing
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


def _has_unquoted(text, chars):
    quote = None
    i = 0
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\" and quote == '"' and i + 1 < len(text):
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
            continue
        if c in ("'", '"'):
            quote = c
        elif c in chars:
            return True
        i += 1
    return False


# ------------------------------------------------------------------ SSH session
class SSHSession:
    def __init__(self, chan, username):
        self.chan = chan
        self._inbuf = bytearray()
        self._skip_lf = False
        self._quiet_stderr = False
        self.username = username
        self.uid = 1000
        self.home = f"/home/{username}"
        self.cwd = self.home
        self.user = {"name": username, "uid": self.uid}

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

    def _prompt(self):
        shown = self.cwd
        if self.cwd == self.home:
            shown = "~"
        elif self.cwd.startswith(self.home.rstrip("/") + "/"):
            shown = "~" + self.cwd[len(self.home.rstrip("/")):]
        return f"{self.username}@{HOSTNAME}:{shown}$ "

    def _resolve(self, arg):
        if not arg:
            return self.cwd
        if arg == "~":
            return self.home
        if arg.startswith("~/"):
            return posixpath.normpath(posixpath.join(self.home, arg[2:]))
        return abspath(self.cwd, arg)

    # ---- main loops
    def run_shell(self):
        self._send(WELCOME)
        while not self.chan.closed:
            self._send(self._prompt())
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
        raw = raw.strip()
        if not raw:
            return True
        if _has_unquoted(raw, "|"):
            self._send("-bash: pipe '|' belum didukung di shell simulasi Lab 07\n")
            return True
        self._quiet_stderr = bool(re.search(r"(?<!\S)2>\s*/dev/null(?=\s|$)", raw))
        clean = _strip_stderr_redirects(raw)
        out = []
        keep_going = self._dispatch(clean, out)
        if out:
            self._send("".join(out))
        return keep_going

    # ---- dispatch
    def _dispatch(self, cmdline, out):
        try:
            tokens = shlex.split(cmdline)
        except ValueError:
            tokens = cmdline.split()
        if not tokens:
            return True
        cmd, args = tokens[0], tokens[1:]

        if cmd in ("exit", "logout"):
            return False
        if cmd == "help":
            out.append(
                "Perintah simulasi Lab 07: ls, cd, pwd, cat, echo, find, grep,\n"
                "head, tail, id, whoami, hostname, uname, clear, exit.\n"
                "Pipe '|' dan redirection '>' tidak didukung di simulator ini.\n"
            )
        elif cmd == "whoami":
            out.append(self.username + "\n")
        elif cmd == "id":
            out.append(f"uid={self.uid}({self.username}) gid=1000({self.username}) "
                       f"groups=1000({self.username})\n")
        elif cmd == "hostname":
            out.append(HOSTNAME + "\n")
        elif cmd == "uname":
            if "-a" in args:
                out.append(f"Linux {HOSTNAME} 5.15.0-124-generic #134-Ubuntu "
                           "SMP x86_64 GNU/Linux\n")
            else:
                out.append("Linux\n")
        elif cmd == "pwd":
            out.append(self.cwd + "\n")
        elif cmd == "echo":
            no_nl = False
            if args and args[0] == "-n":
                no_nl = True
                args = args[1:]
            out.append(" ".join(args) + ("" if no_nl else "\n"))
        elif cmd == "clear":
            self.chan.sendall(b"\x1b[2J\x1b[H")
        elif cmd == "ls":
            self._cmd_ls(args, out)
        elif cmd == "cd":
            self._cmd_cd(args, out)
        elif cmd == "cat":
            self._cmd_cat(args, out)
        elif cmd == "find":
            self._cmd_find(args, out)
        elif cmd == "grep":
            self._cmd_grep(args, out)
        elif cmd in ("head", "tail"):
            self._cmd_head_tail(args, out, head=(cmd == "head"))
        elif cmd == "sudo":
            out.append(f"Sorry, user {self.username} may not run sudo on {HOSTNAME}.\n")
        else:
            out.append(f"-bash: {cmd}: command not found\n")
        return True

    # ---- filesystem commands
    def _cmd_ls(self, args, out):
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
            targets = [self.cwd]
        for target in targets:
            path = self._resolve(target)
            kind, entry, err = locate(path, self.user)
            if err:
                out.append(f"ls: {err}\n")
                continue
            if kind == "file":
                name = posixpath.basename(path)
                shown = target if "/" in target else name
                out.append((format_long(shown, entry, False) if long_fmt else shown) + "\n")
                continue
            if not can(entry, self.user, 0o5):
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

    def _cmd_cd(self, args, out):
        dest = self._resolve(args[0]) if args else self.home
        kind, entry, err = locate(dest, self.user)
        if err:
            out.append(f"-bash: cd: {err}\n")
        elif kind != "dir":
            out.append(f"-bash: cd: {dest}: Not a directory\n")
        elif not can(entry, self.user, 0o1):
            out.append(f"-bash: cd: {dest}: Permission denied\n")
        else:
            self.cwd = dest

    def _cmd_cat(self, args, out):
        files = [a for a in args if not (a.startswith("-") and a != "-")]
        if not files:
            out.append("cat: missing operand\n")
            return
        for arg in files:
            path = self._resolve(arg)
            kind, entry, err = locate(path, self.user)
            if err:
                out.append(f"cat: {err}\n")
            elif kind == "dir":
                out.append(f"cat: {path}: Is a directory\n")
            elif not can(entry, self.user, 0o4):
                out.append(f"cat: {path}: Permission denied\n")
            else:
                content = entry.get("content", "")
                out.append(content if content.endswith("\n") or not content else content + "\n")

    def _cmd_find(self, args, out):
        pattern = None
        type_filter = None
        start = None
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
        base = self._resolve(start)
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

        def walk(path):
            kind, entry, err = locate(path, self.user)
            if err:
                if "Permission denied" in err:
                    errors.append(f"find: '{path}': Permission denied")
                return
            if kind == "file":
                if want_files and match(posixpath.basename(path)):
                    results.append(path)
                return
            if not can(entry, self.user, 0o5):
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
            out.append(p + "\n")
        if not self._quiet_stderr:
            for e in errors:
                out.append(e + "\n")

    def _cmd_grep(self, args, out):
        ignore_case = False
        invert = False
        quiet = False
        line_num = False
        pattern = None
        files = []
        for a in args:
            if pattern is None and a.startswith("-") and a != "-":
                for ch in a[1:]:
                    if ch == "i":
                        ignore_case = True
                    elif ch == "v":
                        invert = True
                    elif ch == "q":
                        quiet = True
                    elif ch == "n":
                        line_num = True
                    # -E / -F diterima; Python re sudah mendukung regex dasar.
                continue
            if pattern is None:
                pattern = a
            else:
                files.append(a)
        if pattern is None:
            out.append("grep: missing pattern\n")
            return
        if not files:
            out.append("grep: no file specified (pipe belum didukung di simulator)\n")
            return
        flags = re.IGNORECASE if ignore_case else 0
        try:
            rx = re.compile(pattern, flags)
        except re.error:
            rx = re.compile(re.escape(pattern), flags)
        for arg in files:
            path = self._resolve(arg)
            kind, entry, err = locate(path, self.user)
            if err:
                out.append(f"grep: {err}\n")
                continue
            if kind == "dir":
                out.append(f"grep: {path}: Is a directory\n")
                continue
            if not can(entry, self.user, 0o4):
                out.append(f"grep: {path}: Permission denied\n")
                continue
            for n, line in enumerate(entry.get("content", "").splitlines(), 1):
                hit = bool(rx.search(line))
                if hit != invert and not quiet:
                    prefix = f"{path}:{n}:" if line_num else ""
                    out.append(prefix + line + "\n")

    def _cmd_head_tail(self, args, out, head=False):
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
        for arg in files:
            path = self._resolve(arg)
            kind, entry, err = locate(path, self.user)
            if err:
                out.append(f"{'head' if head else 'tail'}: {err}\n")
            elif kind == "dir":
                out.append(f"{'head' if head else 'tail'}: {path}: Is a directory\n")
            elif not can(entry, self.user, 0o4):
                out.append(f"{'head' if head else 'tail'}: {path}: Permission denied\n")
            else:
                lines = entry.get("content", "").splitlines(True)
                picked = lines[:n] if head else (lines[-n:] if n > 0 else [])
                out.extend(picked)


# ------------------------------------------------------------------ Paramiko server
class _LabSSHServer(paramiko.ServerInterface):
    def __init__(self):
        self.event = threading.Event()
        self.command = None
        self.authenticated_user = None

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        if username == SSH_USER and hmac.compare_digest(
            password.encode("utf-8", "replace"), SSH_PASS.encode("utf-8")
        ):
            self.authenticated_user = username
            return paramiko.AUTH_SUCCESSFUL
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
            server = _LabSSHServer()
            try:
                transport.start_server(server=server)
            except (paramiko.SSHException, EOFError, OSError):
                return
            chan = transport.accept(20)
            if chan is None:
                return
            # Tunggu request channel (shell atau exec) tiba.
            server.event.wait(3)
            session = SSHSession(chan, server.authenticated_user or SSH_USER)
            if server.command is not None:
                session.run_exec(server.command)
                try:
                    chan.send_exit_status(0)
                    # Beri waktu thread Transport mengirim output + exit-status.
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


def serve(*, bind, port, hostname, ssh_user, ssh_pass, host_key_path,
          dirs, files, welcome, label):
    global HOSTNAME, SSH_USER, SSH_PASS, WELCOME, DIRS, FILES, HOST_KEY
    HOSTNAME = hostname
    SSH_USER = ssh_user
    SSH_PASS = ssh_pass
    WELCOME = welcome
    DIRS = dirs
    FILES = files
    HOST_KEY = load_host_key(host_key_path)
    print(
        f"{label} -> ssh {SSH_USER}@{bind} -p {port}  "
        f"(simulasi host {HOSTNAME}; tanpa sudo)",
        flush=True,
    )
    SSHServer((bind, port), SSHHandler).serve_forever()
