#!/bin/bash
# ==========================================================
# Setup Lab CTF — LKS Cyber Security
# Author  : Agung Ribowo, S.Kom., M.Kom. (PT Arsindo Solusi Teknologi)
# Repo    : https://github.com/arsintek/cyber-ctf
# ==========================================================
# Menyiapkan lingkungan untuk 8 lab: Command Injection, Client-side Auth
# Bypass, IDOR + Path Traversal, Infiltrator (JWT -> Root), Nmap Commands
# (Telnet -> Root), Alpwned (SQLi -> SSH -> Root), Terraform State
# (rahasia DB bocor di state file), dan Include Me (LFI -> baca flag.txt).
# Aman dijalankan berulang (idempoten).

set -euo pipefail

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE_DIR="$HOME/.cyber-ctf"
PID_DIR="$STATE_DIR/pids"

show_help() {
    cat <<EOF
Penggunaan: $0 [OPSI]

Opsi:
  --install-only   Hanya pasang paket, jangan jalankan lab
  --no-install     Jangan pasang paket (anggap sudah terpasang)
  --no-privesc     Jangan siapkan target privesc Lab 04 (user ctf + watcher)
  -h, --help       Tampilkan bantuan ini

Port yang dipakai:
  8001/8011  Lab 01 Command Injection   (php)
  8002       Lab 02 Auth Bypass         (python3)
  8003/8013  Lab 03 IDOR + Traversal    (python3)
  8004/8014  Lab 04 Infiltrator         (python3)
  8023/8024  Lab 05 Nmap Commands       (python3, simulasi Telnet)
  8006/8016  Lab 06 Alpwned (web)       (python3)
  8022/8026  Lab 06 Alpwned (SSH)       (python3 + paramiko, simulasi SSH)
  8027/8028  Lab 07 Terraform State     (python3 + paramiko, simulasi SSH)
  8008/8018  Lab 08 Include Me (LFI)    (php)

Catatan Lab 04: setup juga membuat user Linux 'ctf', flag user/root, dan
watcher root untuk latihan privilege escalation. Butuh sudo. Lewati dengan
--no-privesc jika hanya ingin menjalankan bagian web.

Catatan Lab 05, 06 & 07: Layanan Telnet/SSH dan filesystem target
disimulasikan di Python — tidak butuh sudo, tidak membuat akun OS, dan tidak
mengubah /etc/passwd atau password root sungguhan. Lab 07 tidak menyentuh
Terraform atau kredensial cloud sungguhan.

Catatan Lab 08: LFI lewat parameter page di PHP. Flag lab ada di
labs/08-include-me/vulnerable/rootfs/flag.txt. Path absolut /flag.txt dan
/etc/passwd dipetakan ke folder rootfs/ lab ini, jadi tidak butuh sudo dan
tidak menulis ke root filesystem. Hanya jalankan di 127.0.0.1.
EOF
}

INSTALL=ask
RUN=yes
PRIVESC=yes
for arg in "$@"; do
    case "$arg" in
        --install-only) INSTALL=yes; RUN=no ;;
        --no-install)   INSTALL=no ;;
        --no-privesc)   PRIVESC=no ;;
        -h|--help)      show_help; exit 0 ;;
        *) echo -e "${RED}[ERROR] Opsi tidak dikenal: $arg${NC}"; show_help; exit 1 ;;
    esac
done

[ -t 1 ] && clear 2>/dev/null || true
echo -e "${CYAN}==========================================================${NC}"
echo -e "${CYAN}   SETUP LAB CTF - LKS CYBER SECURITY (ARSINTEK)          ${NC}"
echo -e "${CYAN}==========================================================${NC}"
echo ""

if ! command -v apt-get >/dev/null 2>&1; then
    echo -e "${RED}[ERROR] Hanya mendukung Debian/Ubuntu/Kali (apt-get).${NC}"
    exit 1
fi

if [ "${EUID:-$(id -u)}" -eq 0 ]; then
    SUDO=""
else
    command -v sudo >/dev/null 2>&1 || {
        echo -e "${RED}[ERROR] 'sudo' tidak ada. Jalankan sebagai root.${NC}"; exit 1; }
    SUDO="sudo"
fi

# ---------- 1. Cek paket yang dibutuhkan ----------
echo -e "${YELLOW}[1] Memeriksa paket yang dibutuhkan...${NC}"

PHP_OK=no;  command -v php     >/dev/null 2>&1 && PHP_OK=yes
PY_OK=no;   command -v python3 >/dev/null 2>&1 && PY_OK=yes
NMAP_OK=no; command -v nmap    >/dev/null 2>&1 && NMAP_OK=yes
TELNET_OK=no; command -v telnet >/dev/null 2>&1 && TELNET_OK=yes
PARAMIKO_OK=no
if [ "$PY_OK" = "yes" ] && python3 -c "import paramiko" >/dev/null 2>&1; then
    PARAMIKO_OK=yes
fi

# Lab 01 butuh PHP CLI; Lab 05 butuh nmap + telnet; Lab 06 & 07 butuh paramiko.
# Lab 02/03/04 hanya butuh Python 3 stdlib; web Lab 06 juga stdlib.
MISSING=()
[ "$PHP_OK" = "no" ] && MISSING+=("php-cli")
[ "$PY_OK"  = "no" ] && MISSING+=("python3")
[ "$NMAP_OK" = "no" ] && MISSING+=("nmap")
[ "$TELNET_OK" = "no" ] && MISSING+=("telnet")
[ "$PARAMIKO_OK" = "no" ] && MISSING+=("python3-paramiko")

if [ ${#MISSING[@]} -eq 0 ]; then
    echo -e "    [${GREEN}OK${NC}] php-cli  : $(php -v 2>/dev/null | head -1 | cut -d' ' -f1-2)"
    echo -e "    [${GREEN}OK${NC}] python3  : $(python3 --version 2>&1)"
    echo -e "    [${GREEN}OK${NC}] paramiko : $(python3 -c 'import paramiko; print(paramiko.__version__)' 2>/dev/null)"
    echo -e "    [${GREEN}OK${NC}] nmap     : $(nmap --version 2>/dev/null | head -1)"
    echo -e "    [${GREEN}OK${NC}] telnet   : tersedia"
else
    echo -e "    [${YELLOW}MISSING${NC}] ${MISSING[*]}"
    DO_INSTALL=no
    if [ "$INSTALL" = "yes" ]; then
        DO_INSTALL=yes
    elif [ "$INSTALL" = "no" ]; then
        echo -e "    ${RED}Tidak bisa lanjut: paket belum ada & --no-install dipakai.${NC}"
        exit 1
    elif [ -t 0 ]; then
        read -r -p "    Pasang paket sekarang? [Y/n]: " A || A=""
        case "$A" in [nN]*) DO_INSTALL=no ;; *) DO_INSTALL=yes ;; esac
    else
        DO_INSTALL=yes
    fi

    if [ "$DO_INSTALL" = "yes" ]; then
        echo -e "    ${YELLOW}Memasang: ${MISSING[*]}${NC}"
        $SUDO apt-get update -qq
        $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${MISSING[@]}"
        echo -e "    [${GREEN}OK${NC}] Paket terpasang."
    else
        echo -e "    ${RED}[ERROR] Paket wajib belum ada. Setup dihentikan.${NC}"
        exit 1
    fi
fi
echo ""

# ---------- 2. Cek port bentrok ----------
echo -e "${YELLOW}[2] Memeriksa port yang akan dipakai...${NC}"
PORTS=(8001 8011 8002 8003 8013 8004 8014 8023 8024 8006 8016 8022 8026 8027 8028 8008 8018)
BUSY=()
for p in "${PORTS[@]}"; do
    if (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then
        exec 3>&- 2>/dev/null || true
        BUSY+=("$p")
    fi
done
if [ ${#BUSY[@]} -gt 0 ]; then
    echo -e "    [${YELLOW}WARN${NC}] Port sudah dipakai: ${BUSY[*]}"
    echo -e "    ${YELLOW}Kemungkinan lab sebelumnya masih jalan. Hentikan dulu:${NC}"
    echo -e "      ${CYAN}./cleanup.sh${NC}"
    echo ""
    echo -e "    ${RED}Setup dihentikan agar tidak menabrak proses lama.${NC}"
    exit 1
fi
echo -e "    [${GREEN}OK${NC}] Semua port bebas (${PORTS[*]})."
echo ""

# ---------- 3. Siapkan direktori state ----------
mkdir -p "$PID_DIR"
chmod 700 "$STATE_DIR"
echo -e "${YELLOW}[3] Direktori state disiapkan: ${NC}$STATE_DIR"
echo ""

# ---------- 4. Izin eksekusi ----------
chmod +x "$SCRIPT_DIR"/setup.sh "$SCRIPT_DIR"/cleanup.sh 2>/dev/null || true
echo -e "${YELLOW}[4] Izin skrip diterapkan (+x).${NC}"
echo ""

if [ "$RUN" = "no" ]; then
    echo -e "${GREEN}Setup selesai (mode --install-only).${NC}"
    echo -e "Jalankan lab nanti dengan: ${CYAN}./setup.sh${NC}"
    exit 0
fi

# ---------- 5. Jalankan server lab ----------
echo -e "${YELLOW}[5] Menjalankan server lab...${NC}"

start_srv() {   # start_srv <nama> <port> <dir> <perintah...>
    local name="$1" port="$2" dir="$3"; shift 3
    local log="$STATE_DIR/$name.log"
    # setsid + tutup semua fd: proses tidak boleh mewarisi stdin/stdout terminal,
    # kalau tidak shell pemanggil akan menggantung menunggu EOF.
    ( cd "$dir" && setsid "$@" </dev/null >"$log" 2>&1 & )
    # Tunggu port siap (maks ~6 detik). Server SSH perlu generate host key
    # pada start pertama, jadi bisa lebih lama dari 1 detik.
    local ready=no
    local _
    for _ in {1..24}; do
        sleep 0.25
        if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
            ready=yes
            break
        fi
    done
    # $! adalah pid pembungkus setsid, bukan pid server. Ambil pid sebenarnya
    # dari pemilik port supaya cleanup.sh bisa mematikannya dengan tepat.
    local real_pid
    real_pid="$(ss -tlnpH "sport = :$port" 2>/dev/null | grep -oP 'pid=\K[0-9]+' | head -1 || true)"
    [ -n "$real_pid" ] && echo "$real_pid" >"$PID_DIR/$name.pid"
    if [ "$ready" = "yes" ]; then
        case "$name" in
            lab05*)     echo -e "    [${GREEN}UP${NC}]   ${name}  telnet 127.0.0.1:${port}" ;;
            lab06-ssh*|lab07-ssh*) echo -e "    [${GREEN}UP${NC}]   ${name}  ssh 127.0.0.1:${port}" ;;
            *)          echo -e "    [${GREEN}UP${NC}]   ${name}  http://127.0.0.1:${port}" ;;
        esac
    else
        echo -e "    [${RED}FAIL${NC}] ${name}  (lihat: $log)"
        return 1
    fi
}

L="$SCRIPT_DIR/labs"
start_srv lab01-vuln  8001 "$L/01-command-injection/vulnerable" php -S 127.0.0.1:8001 -t . || true
start_srv lab01-patch 8011 "$L/01-command-injection/patched"    php -S 127.0.0.1:8011 -t . || true
start_srv lab02-patch 8002 "$L/02-client-auth-bypass/patched"    python3 server.py       || true
start_srv lab03-vuln  8003 "$L/03-idor-traversal/vulnerable"     python3 app.py          || true
start_srv lab03-patch 8013 "$L/03-idor-traversal/patched"        python3 app.py          || true
start_srv lab04-vuln  8004 "$L/04-infiltrator/vulnerable"       python3 app.py          || true
start_srv lab04-patch 8014 "$L/04-infiltrator/patched"          python3 app.py          || true
start_srv lab05-vuln  8023 "$L/05-nmap-telnet/vulnerable"       python3 telnet_server.py || true
start_srv lab05-patch 8024 "$L/05-nmap-telnet/patched"          python3 telnet_server.py || true
start_srv lab06-vuln  8006 "$L/06-alpwned/vulnerable"           python3 app.py          || true
start_srv lab06-patch 8016 "$L/06-alpwned/patched"              python3 app.py          || true
start_srv lab06-ssh-vuln  8022 "$L/06-alpwned/vulnerable" env LAB06_HOST_KEY="$STATE_DIR/lab06-ssh-host-key-vuln" python3 ssh_server.py || true
start_srv lab06-ssh-patch 8026 "$L/06-alpwned/patched"    env LAB06_HOST_KEY="$STATE_DIR/lab06-ssh-host-key-patched" python3 ssh_server.py || true
start_srv lab07-ssh-vuln  8027 "$L/07-terraform-state/vulnerable" env LAB07_PORT=8027 LAB07_HOST_KEY="$STATE_DIR/lab07-ssh-host-key-vuln" python3 ssh_server.py || true
start_srv lab07-ssh-patch 8028 "$L/07-terraform-state/patched"    env LAB07_PORT=8028 LAB07_HOST_KEY="$STATE_DIR/lab07-ssh-host-key-patched" python3 ssh_server.py || true
start_srv lab08-vuln  8008 "$L/08-include-me/vulnerable/public"  php -S 127.0.0.1:8008 -t . || true
start_srv lab08-patch 8018 "$L/08-include-me/patched/public"     php -S 127.0.0.1:8018 -t . || true

# ---------- 6. Target privesc Lab 04 (opsional) ----------
LAB04_USER="ctf"
LAB04_PASS="1nfiltr4tor_Ctf_2026"
LAB04_FLAG_USER="1b01279a-ba00-4fcb-8eb5-68b856b3df6b"
LAB04_FLAG_ROOT="d3f611f6-b08f-4bf0-9a69-42f8a404c39e"
LAB04_LOG="/var/log/cyber-ctf-04.log"
LAB04_WATCHER="/usr/local/bin/cyber-ctf-log-watcher.sh"

setup_privesc_target() {
    echo -e "${YELLOW}[6] Menyiapkan target privesc Lab 04 (user ctf + watcher root)...${NC}"
    if ! id "$LAB04_USER" >/dev/null 2>&1; then
        $SUDO useradd -m -s /bin/bash "$LAB04_USER"
    fi
    echo "$LAB04_USER:$LAB04_PASS" | $SUDO chpasswd
    $SUDO mkdir -p "/home/$LAB04_USER"
    printf '%s\n' "$LAB04_FLAG_USER" | $SUDO tee "/home/$LAB04_USER/flag-user.txt" >/dev/null
    $SUDO chown "$LAB04_USER:$LAB04_USER" "/home/$LAB04_USER/flag-user.txt"
    $SUDO chmod 640 "/home/$LAB04_USER/flag-user.txt"
    printf '%s\n' "$LAB04_FLAG_ROOT" | $SUDO tee /root/flag-root.txt >/dev/null
    $SUDO chmod 600 /root/flag-root.txt

    # Watcher sengaja rentan: eval isi log world-writable sebagai root.
    $SUDO tee "$LAB04_WATCHER" >/dev/null <<'SH'
#!/bin/bash
# LAB 04 — VULNERABLE BY DESIGN: mengeksekusi baris log dengan eval sebagai root.
LOG="/var/log/cyber-ctf-04.log"
touch "$LOG"
chmod 666 "$LOG"
while true; do
    sleep 30
    if [ -s "$LOG" ]; then
        while IFS= read -r line; do
            [ -z "$line" ] && continue
            eval "$line" 2>/dev/null || true
        done < "$LOG"
        : > "$LOG"
    fi
done
SH
    $SUDO chmod 755 "$LAB04_WATCHER"
    $SUDO touch "$LAB04_LOG"
    $SUDO chmod 666 "$LAB04_LOG"

    $SUDO pkill -f "[c]yber-ctf-log-watcher.sh" 2>/dev/null || true
    $SUDO setsid "$LAB04_WATCHER" </dev/null >/dev/null 2>&1 &
    sleep 0.5
    local wpid
    wpid="$($SUDO pgrep -f "[c]yber-ctf-log-watcher.sh" | head -1 || true)"
    if [ -n "$wpid" ]; then
        echo "$wpid" | $SUDO tee "$PID_DIR/lab04-watcher.pid" >/dev/null
        $SUDO chmod 644 "$PID_DIR/lab04-watcher.pid" 2>/dev/null || true
        echo -e "    [${GREEN}UP${NC}]   watcher root (pid $wpid, siklus 30 dtk)"
    else
        echo -e "    [${YELLOW}WARN${NC}] watcher root gagal dijalankan"
    fi
    echo -e "    [${GREEN}OK${NC}]   akun Linux: ${LAB04_USER}  (password ada di panel /admin)"
    echo -e "    [${GREEN}OK${NC}]   flag user : /home/${LAB04_USER}/flag-user.txt"
    echo -e "    [${GREEN}OK${NC}]   flag root : /root/flag-root.txt"
    echo ""
}

if [ "$PRIVESC" = "yes" ]; then
    setup_privesc_target
else
    echo -e "${YELLOW}[6] Target privesc Lab 04 dilewati (--no-privesc).${NC}"
    echo ""
fi

echo ""
echo -e "${CYAN}----------------------------------------------------------${NC}"
echo -e "${GREEN}LAB SIAP${NC}"
echo -e "${CYAN}----------------------------------------------------------${NC}"
cat <<EOF
Lab 01  Command Injection
  vulnerable : http://127.0.0.1:8001
  patched    : http://127.0.0.1:8011

Lab 02  Client-side Auth Bypass
  vulnerable : buka file labs/02-client-auth-bypass/vulnerable/index.html di browser
  patched    : http://127.0.0.1:8002     (admin / 7f3a9c2e1b5d8f4a)

Lab 03  IDOR -> Cred Leak -> Path Traversal
  vulnerable : http://127.0.0.1:8003     (guest / guest2026)
  patched    : http://127.0.0.1:8013     (guest / guest2026)

Lab 04  Infiltrator (JWT -> Admin -> SSH -> Root)
  vulnerable : http://127.0.0.1:8004     (user / password123)
  patched    : http://127.0.0.1:8014     (user / password123)
  wordlist   : labs/04-infiltrator/wordlist.txt  (atau /usr/share/wordlists/rockyou.txt)
  akun Linux : ctf  (password dari panel admin; ssh ctf@127.0.0.1 atau su - ctf)
  privesc    : watcher root mengeval /var/log/cyber-ctf-04.log (world-writable)

Lab 05  Nmap Commands: Telnet -> Root  (simulasi Telnet, tanpa sudo)
  vulnerable : telnet 127.0.0.1 8023     (user / user, root / root)
  patched    : telnet 127.0.0.1 8024     (admin / L4b05-Hard3n3d-Str0ng!)
  scan       : nmap -sV -p 8023 127.0.0.1   (target asli HackerDNA: port 23)
  catatan    : simulasi Python — tidak membuat akun OS / tidak mengubah
               password root sungguhan.

Lab 06  Alpwned: SQLi -> SSH -> /etc/passwd Race -> Root  (simulasi, tanpa sudo)
  vulnerable : http://127.0.0.1:8006     (guest / guest)
               ssh ctf@127.0.0.1 -p 8022 (kredensial bocor di dashboard admin)
  patched    : http://127.0.0.1:8016     (guest / guest)
               ssh 127.0.0.1 -p 8026     (key-based saja; password ditolak)
  catatan    : SQLi login -> dashboard bocorkan SSH ctf -> flag user
               /etc/passwd world-writable + race passwd-reset.sh -> flag root.
               Semua SSH & /etc/passwd disimulasikan di Python (Paramiko);
               tidak membuat akun OS dan tidak menyentuh /etc/passwd host.

Lab 07  The value the plan would not print (Terraform State -> DB password)
  vulnerable : ssh kofi@127.0.0.1 -p 8027   (kofi / K0fi-Ag3nt-2026!)
               baca state: /srv/jenkins/workspace/infra/terraform.tfstate.d/prod/
  patched    : ssh kofi@127.0.0.1 -p 8028   (kofi / K0fi-Ag3nt-2026!)
               state remote/terenkripsi; tidak ada password di agent.
  catatan    : simulasi agent Jenkins build02 (Dunmere) via Paramiko;
               tanpa sudo, tidak menyentuh host/Terraform/cloud sungguhan.

Lab 08  Include Me (LFI -> baca /flag.txt)
  vulnerable : http://127.0.0.1:8008     (LFI pada parameter ?page=)
  patched    : http://127.0.0.1:8018     (allowlist halaman)
  catatan    : flag lab di rootfs/flag.txt; path absolut /flag.txt dan
               /etc/passwd dipetakan ke rootfs/ lab (tanpa sudo).
               Hanya untuk latihan di 127.0.0.1.

Selesai praktik, matikan semua:
  ${CYAN}./cleanup.sh${NC}

Log server : $STATE_DIR/*.log
EOF
echo ""
