#!/bin/bash
# ==========================================================
# Setup Lab CTF — LKS Cyber Security
# Author  : Agung Ribowo, S.Kom., M.Kom. (PT Arsindo Solusi Teknologi)
# Repo    : https://github.com/arsintek/cyber-ctf
# ==========================================================
# Menyiapkan lingkungan untuk 3 lab: Command Injection,
# Client-side Auth Bypass, IDOR + Path Traversal.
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
  -h, --help       Tampilkan bantuan ini

Port yang dipakai:
  8001/8011  Lab 01 Command Injection   (php)
  8002       Lab 02 Auth Bypass         (python3)
  8003/8013  Lab 03 IDOR + Traversal    (python3)
EOF
}

INSTALL=ask
RUN=yes
for arg in "$@"; do
    case "$arg" in
        --install-only) INSTALL=yes; RUN=no ;;
        --no-install)   INSTALL=no ;;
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

# Lab 01 butuh PHP CLI. Lab 02/03 hanya butuh Python 3 stdlib.
MISSING=()
[ "$PHP_OK" = "no" ] && MISSING+=("php-cli")
[ "$PY_OK"  = "no" ] && MISSING+=("python3")

if [ ${#MISSING[@]} -eq 0 ]; then
    echo -e "    [${GREEN}OK${NC}] php-cli  : $(php -v 2>/dev/null | head -1 | cut -d' ' -f1-2)"
    echo -e "    [${GREEN}OK${NC}] python3  : $(python3 --version 2>&1)"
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
PORTS=(8001 8011 8002 8003 8013)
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
    sleep 1
    # $! adalah pid pembungkus setsid, bukan pid server. Ambil pid sebenarnya
    # dari pemilik port supaya cleanup.sh bisa mematikannya dengan tepat.
    local real_pid
    real_pid="$(ss -tlnpH "sport = :$port" 2>/dev/null | grep -oP 'pid=\K[0-9]+' | head -1)"
    [ -n "$real_pid" ] && echo "$real_pid" >"$PID_DIR/$name.pid"
    if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
        exec 3>&- 2>/dev/null || true
        echo -e "    [${GREEN}UP${NC}]   ${name}  http://127.0.0.1:${port}"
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

Selesai praktik, matikan semua:
  ${CYAN}./cleanup.sh${NC}

Log server : $STATE_DIR/*.log
EOF
echo ""
