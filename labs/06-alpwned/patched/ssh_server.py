#!/usr/bin/env python3
"""LAB 06 — Alpwned: SSH Simulation (PATCHED)

Perbaikan dibanding ssh_server.py vulnerable:
  FIX 1  Password authentication dimatikan; hanya publickey yang diizinkan.
  FIX 2  Tidak ada kredensial default / password statis yang bisa dipakai ulang.
  FIX 3  Tidak ada akun OS atau filesystem simulasi yang bisa ditulis peserta.
  FIX 4  Tidak ada /etc/passwd world-writable maupun proses reset yang bisa
         di-race. (Di sistem nyata: chmod 644 /etc/passwd, milik root:root,
         dan password auth SSH diganti key-based auth.)

Port 8026 (berdampingan dengan versi vulnerable di 8022, tanpa sudo).
Jalankan: python3 ssh_server.py
Env: LAB06_SSH_BIND, LAB06_SSH_PORT, LAB06_HOST_KEY
"""
import os
import socketserver
import threading

import paramiko

BIND = os.environ.get("LAB06_SSH_BIND", "127.0.0.1")
PORT = int(os.environ.get("LAB06_SSH_PORT", "8026"))
HOST_KEY_PATH = os.environ.get(
    "LAB06_HOST_KEY", os.path.expanduser("~/.cyber-ctf/lab06-ssh-host-key-patched")
)


class PatchedSSHServer(paramiko.ServerInterface):
    """Server SSH yang hanya menerima publickey; tidak ada key yang sah."""

    def __init__(self):
        self.event = threading.Event()

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def get_allowed_auths(self, username):
        # FIX 1: password auth tidak ditawarkan sama sekali.
        return "publickey"

    def check_auth_password(self, username, password):
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        # FIX 2: tidak ada authorized key yang dipasang untuk peserta lab.
        return paramiko.AUTH_FAILED

    def check_channel_pty_request(self, channel, term, width, height,
                                  pixelwidth, pixelheight, modes):
        return True

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True


class SSHHandler(socketserver.BaseRequestHandler):
    def handle(self):
        transport = None
        try:
            transport = paramiko.Transport(self.request)
            transport.add_server_key(HOST_KEY)
            server = PatchedSSHServer()
            try:
                transport.start_server(server=server)
            except (paramiko.SSHException, EOFError, OSError):
                return
            # Autentikasi seharusnya tidak pernah lolos. Kalau klien tetap
            # memaksa membuka channel, langsung tutup tanpa shell.
            chan = transport.accept(5)
            if chan is not None:
                chan.close()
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
    print(
        f"LAB 06 patched SSH -> ssh {BIND} -p {PORT}  "
        "(key-based auth saja; password ditolak)",
        flush=True,
    )
    SSHServer((BIND, PORT), SSHHandler).serve_forever()
