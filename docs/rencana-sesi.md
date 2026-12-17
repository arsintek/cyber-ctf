# Pemetaan Lab ke Sesi Pelatihan

| Sesi | Modul | Lab yang dipakai |
| :---: | :--- | :--- |
| 8 | Web Exploitation — inspeksi klien, broken access control | Lab 02 (auth bypass), Lab 03 tahap 1 (IDOR) |
| 9 | Web Exploitation — SQLi, XSS, command injection | Lab 01 (command injection) |
| 10 | Web Exploitation — traversal, LFI, upload | Lab 03 tahap 3 (path traversal) |
| 11 | Web & API Security — JWT, broken access control, credential leak | Lab 04 tahap 1–4 (web) |
| 12 | Linux Privilege Escalation — enumerasi, cron/log injection, SUID | Lab 04 tahap 5 (user `ctf` → root) |
| 13 | Layanan lama & kredensial default — Nmap, Telnet, privesc | Lab 05 (recon → telnet → `su root` → flag root) |
| 14 | Mock exam terpadu | Kelima lab, versi vulnerable, berbatas waktu |
| 15 | Evaluasi akhir | Bandingkan vulnerable vs patched, diskusi fix |

Lab 03 sengaja dipakai di dua sesi (8 dan 10) karena merupakan rantai —
tahap 1 diajarkan bersama broken access control, tahap 3 bersama traversal.

Lab 04 juga rantai: sesi 11 fokus ke sisi web (JWT crack → forge token admin →
kredensial SSH bocor), sesi 12 fokus ke sisi sistem (login `ctf` → cron root
yang mengeval log world-writable → SUID bash → root).

Lab 05 bisa dipakai di sesi 13 atau sebagai pemanasan sebelum Lab 04: peserta
belajar membaca hasil `nmap -sV` (menemukan Telnet), mencoba kredensial default,
mengambil flag user, lalu `su root` dengan password default dan menemukan flag
root lewat `find / -type f -name "flag*" 2>/dev/null`. Di lab lokal semuanya
disimulasikan di Python (port 8023/8024, tanpa sudo); di HackerDNA asli
Telnet ada di port 23.

---

## Prasyarat

| Lab | Kebutuhan |
| :---: | :--- |
| 01 | PHP 7.4+ CLI |
| 02 | Browser apa pun (vulnerable) · Python 3.8+ (patched) |
| 03 | Python 3.8+ (stdlib saja, tanpa dependensi) |
| 04 | Python 3.8+ (stdlib) · sudo untuk setup akun `ctf` + watcher root (opsional, lewati dengan `--no-privesc`) |
| 05 | Python 3.8+ (stdlib) · `nmap` + `telnet` untuk pengerjaan manual (dipasang `setup.sh`; `nc` bisa jadi alternatif) |

Tidak ada `pip install`, tidak ada Docker. Semua jalan dengan yang sudah ada
di VM Kali peserta.
