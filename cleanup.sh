#!/bin/bash
# ==========================================================
# Cleanup Lab CTF — LKS Cyber Security
# Author  : Agung Ribowo, S.Kom., M.Kom. (PT Arsindo Solusi Teknologi)
# Repo    : https://github.com/arsintek/cyber-ctf
# ==========================================================
# Menghentikan semua server lab dan membersihkan sisa berkas.
# Aman dijalankan walau tidak ada lab yang aktif.

set -uo pipefail

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE_DIR="$HOME/.cyber-ctf"
PID_DIR="$STATE_DIR/pids"
PORTS=(8001 8011 8002 8003 8013 8004 8014 8023 8024 8006 8016 8022 8026 8027 8028 8008 8018)

# Lab 04 menyiapkan watcher root & user Linux; perlu sudo untuk membersihkan.
# Lab 05–08 sepenuhnya simulasi Python/PHP — tidak ada akun OS / /etc/passwd
# asli yang perlu dibersihkan (host key SSH disimpan di direktori state).
if [ "${EUID:-$(id -u)}" -eq 0 ]; then
    SUDO=""
elif command -v sudo >/dev/null 2>&1; then
    SUDO="sudo"
else
    SUDO=""
fi

show_help() {
    cat <<EOF
Penggunaan: $0 [OPSI]

Opsi:
  --keep-logs    Jangan hapus log server
  --purge        Hapus seluruh direktori state (termasuk log)
  -h, --help     Tampilkan bantuan ini

Yang dihentikan: server lab di port ${PORTS[*]}
EOF
}

KEEP_LOGS=no
PURGE=no
for arg in "$@"; do
    case "$arg" in
        --keep-logs) KEEP_LOGS=yes ;;
        --purge)     PURGE=yes ;;
        -h|--help)   show_help; exit 0 ;;
        *) echo -e "${RED}[ERROR] Opsi tidak dikenal: $arg${NC}"; show_help; exit 1 ;;
    esac
done

[ -t 1 ] && clear 2>/dev/null || true
echo -e "${CYAN}==========================================================${NC}"
echo -e "${CYAN}   CLEANUP LAB CTF - LKS CYBER SECURITY                   ${NC}"
echo -e "${CYAN}==========================================================${NC}"
echo ""

# ---------- 1. Hentikan proses dari PID file ----------
echo -e "${YELLOW}[1] Menghentikan proses dari PID file...${NC}"
STOPPED=0
if [ -d "$PID_DIR" ]; then
    for f in "$PID_DIR"/*.pid; do
        [ -e "$f" ] || continue
        pid="$(cat "$f" 2>/dev/null || true)"
        name="$(basename "$f" .pid)"
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
            sleep 0.4
            kill -9 "$pid" 2>/dev/null || true
            echo -e "    [${GREEN}STOP${NC}] $name (pid $pid)"
            STOPPED=$((STOPPED + 1))
        else
            echo -e "    [${YELLOW}SKIP${NC}] $name (sudah mati)"
        fi
        rm -f "$f"
    done
else
    echo -e "    ${YELLOW}Tidak ada PID file.${NC}"
fi
[ "$STOPPED" -eq 0 ] && echo -e "    ${YELLOW}Tidak ada proses yang dihentikan.${NC}"
echo ""

# ---------- 2. Sapu proses yang lolos (PID file hilang) ----------
echo -e "${YELLOW}[2] Menyapu sisa proses lab...${NC}"
SWEPT=0

# php -S yang menunjuk ke direktori lab ini
PHP_PIDS="$(ps -eo pid=,args= 2>/dev/null | grep -F "php -S 127.0.0.1:80" | grep -F "$SCRIPT_DIR" | awk '{print $1}')"
# fallback: php -S di port lab, walau working dir tidak terbaca
[ -z "$PHP_PIDS" ] && PHP_PIDS="$(ps -eo pid=,args= 2>/dev/null | grep -E "php -S 127\.0\.0\.1:(8001|8011|8008|8018)" | grep -v grep | awk '{print $1}')"

for pid in $PHP_PIDS; do
    [ -n "$pid" ] || continue
    kill "$pid" 2>/dev/null || true
    sleep 0.2
    kill -9 "$pid" 2>/dev/null || true
    echo -e "    [${GREEN}STOP${NC}] php pid $pid"
    SWEPT=$((SWEPT + 1))
done

# app.py / server.py / telnet_server.py / ssh_server.py milik repo ini saja
# (cek cwd, jangan sentuh proses lain)
for pid in $(pgrep -f "python3 (app|server|telnet_server|ssh_server)\.py" 2>/dev/null || true); do
    cwd="$(readlink -f "/proc/$pid/cwd" 2>/dev/null || true)"
    case "$cwd" in
        "$SCRIPT_DIR"/*)
            kill "$pid" 2>/dev/null || true
            sleep 0.2
            kill -9 "$pid" 2>/dev/null || true
            echo -e "    [${GREEN}STOP${NC}] python pid $pid  ($cwd)"
            SWEPT=$((SWEPT + 1))
            ;;
    esac
done

[ "$SWEPT" -eq 0 ] && echo -e "    ${YELLOW}Tidak ada sisa proses.${NC}"
echo ""

# ---------- 3. Verifikasi port bebas ----------
echo -e "${YELLOW}[3] Memverifikasi port...${NC}"
STILL=()
for p in "${PORTS[@]}"; do
    if (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then
        exec 3>&- 2>/dev/null || true
        STILL+=("$p")
    fi
done
if [ ${#STILL[@]} -gt 0 ]; then
    PORT_RE="$(IFS='|'; echo "${PORTS[*]}")"
    echo -e "    [${RED}MASIH DIPAKAI${NC}] ${STILL[*]}"
    echo -e "    ${YELLOW}Cek manual:${NC} ${CYAN}ss -tlnp | grep -E '${PORT_RE}'${NC}"
else
    echo -e "    [${GREEN}OK${NC}] Semua port bebas (${PORTS[*]})."
fi
echo ""

# ---------- 4. Bersihkan berkas sisa ----------
echo -e "${YELLOW}[4] Membersihkan berkas sisa praktik...${NC}"

# folder logs yang dibuat app.py saat runtime
for d in "$SCRIPT_DIR"/labs/*/*/logs; do
    [ -d "$d" ] || continue
    rm -rf "$d"
    echo -e "    [${GREEN}RM${NC}]   ${d#$SCRIPT_DIR/}"
done

# __pycache__
find "$SCRIPT_DIR" -name '__pycache__' -type d -prune -exec rm -rf {} + 2>/dev/null || true

# berkas sementara peserta di root repo (hasil curl, cookie jar, dsb)
for f in "$SCRIPT_DIR"/cj.txt "$SCRIPT_DIR"/ca.txt "$SCRIPT_DIR"/sess.txt "$SCRIPT_DIR"/token.txt; do
    [ -e "$f" ] && rm -f "$f" && echo -e "    [${GREEN}RM${NC}]   $(basename "$f")"
done

if [ "$KEEP_LOGS" = "no" ]; then
    rm -f "$STATE_DIR"/*.log 2>/dev/null || true
    echo -e "    [${GREEN}RM${NC}]   log server"
else
    echo -e "    [${YELLOW}KEEP${NC}] log server dipertahankan di $STATE_DIR"
fi

if [ "$PURGE" = "yes" ]; then
    rm -rf "$STATE_DIR"
    echo -e "    [${GREEN}RM${NC}]   seluruh direktori state ($STATE_DIR)"
fi
echo ""

# ---------- 5. Bersihkan target privesc Lab 04 ----------
echo -e "${YELLOW}[5] Membersihkan target privesc Lab 04...${NC}"
LAB04_WATCHER="/usr/local/bin/cyber-ctf-log-watcher.sh"
LAB04_LOG="/var/log/cyber-ctf-04.log"
LAB04_PIDFILE="$PID_DIR/lab04-watcher.pid"

if [ -n "$SUDO" ] || [ "${EUID:-$(id -u)}" -eq 0 ]; then
    # Hentikan watcher root (PID file atau sapuan pgrep)
    if [ -f "$LAB04_PIDFILE" ]; then
        wpid="$(cat "$LAB04_PIDFILE" 2>/dev/null || true)"
        if [ -n "$wpid" ] && kill -0 "$wpid" 2>/dev/null; then
            $SUDO kill "$wpid" 2>/dev/null || true
            sleep 0.3
            $SUDO kill -9 "$wpid" 2>/dev/null || true
            echo -e "    [${GREEN}STOP${NC}] watcher Lab 04 (pid $wpid)"
        fi
        rm -f "$LAB04_PIDFILE"
    fi
    for wpid in $($SUDO pgrep -f "[c]yber-ctf-log-watcher.sh" 2>/dev/null || true); do
        $SUDO kill -9 "$wpid" 2>/dev/null || true
        echo -e "    [${GREEN}STOP${NC}] watcher Lab 04 (pid $wpid)"
    done

    # Kembalikan bit SUID bila peserta memakai payload chmod +s /bin/bash
    $SUDO chmod u-s /bin/bash 2>/dev/null || true
    $SUDO rm -f /tmp/rootbash /tmp/rootbash-* 2>/dev/null || true

    # Hapus watcher, log, dan flag milik lab
    $SUDO rm -f "$LAB04_WATCHER" "$LAB04_LOG" /root/flag-root.txt 2>/dev/null || true
    echo -e "    [${GREEN}RM${NC}]   watcher, log & flag root Lab 04"

    # Hapus akun Linux ctf beserta home-nya
    if id ctf >/dev/null 2>&1; then
        $SUDO pkill -u ctf 2>/dev/null || true
        sleep 0.3
        $SUDO userdel -r ctf 2>/dev/null || true
        echo -e "    [${GREEN}RM${NC}]   akun Linux ctf"
    fi
else
    echo -e "    [${YELLOW}SKIP${NC}] sudo tidak tersedia; watcher/akun Lab 04 tidak dibersihkan."
fi
echo ""

echo -e "${CYAN}----------------------------------------------------------${NC}"
echo -e "${GREEN}CLEANUP SELESAI${NC} — lingkungan kembali bersih."
echo -e "${CYAN}----------------------------------------------------------${NC}"
echo -e "Untuk mulai lagi: ${CYAN}./setup.sh${NC}"
echo ""
