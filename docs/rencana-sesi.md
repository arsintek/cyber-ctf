# Pemetaan Lab ke Sesi Pelatihan

| Sesi | Modul | Lab yang dipakai |
| :---: | :--- | :--- |
| 8 | Web Exploitation — inspeksi klien, broken access control | Lab 02 (auth bypass), Lab 03 tahap 1 (IDOR) |
| 9 | Web Exploitation — SQLi, XSS, command injection | Lab 01 (command injection) |
| 10 | Web Exploitation — traversal, LFI, upload | Lab 03 tahap 3 (path traversal), Lab 08 (LFI `?page=`) |
| 11 | Web & API Security — JWT, broken access control, credential leak | Lab 04 tahap 1–4 (web) |
| 12 | Linux Privilege Escalation — enumerasi, cron/log injection, SUID | Lab 04 tahap 5 (user `ctf` → root) |
| 13 | Layanan lama & kredensial default — Nmap, Telnet, privesc | Lab 05 (recon → telnet → `su root` → flag root) |
| 14 | Web injection, kebocoran kredensial & file permission/TOCTOU | Lab 06 (SQLi → dashboard leak → SSH → race `/etc/passwd` → root) |
| 15 | CI/CD & IaC security — Terraform state, secret management | Lab 07 (state lokal → password DB → bandingkan patched) |
| 16 | Mock exam terpadu | Kedelapan lab, versi vulnerable, berbatas waktu |
| 17 | Evaluasi akhir | Bandingkan vulnerable vs patched, diskusi fix |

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

Lab 06 adalah lanjutan alami setelah Lab 04 dan Lab 05: peserta memakai **SQL
Injection** untuk melewati login, membaca **kredensial SSH yang bocor** di
dashboard admin, masuk sebagai `ctf`, lalu memanfaatkan `/etc/passwd` yang
world-writable dan **race condition** dengan script reset root untuk menambah
akun UID 0. Di lab lokal, web vulnerable/patched ada di port **8006/8016**,
sedangkan SSH dan `/etc/passwd` disimulasikan di Python + Paramiko pada port
**8022/8026** — tidak butuh sudo dan tidak menyentuh `/etc/passwd` host.

Lab 07 mengangkat tema **CI/CD dan Infrastructure as Code**: CI menyamarkan
password database di console (`(sensitive value)`), tetapi state Terraform
lokal di agent Jenkins `build02` menyimpannya dalam plaintext. Peserta login
SSH sebagai `kofi` (port **8027**), membaca
`/srv/jenkins/workspace/infra/terraform.tfstate.d/prod/terraform.tfstate`,
membedakan state aktif (serial 42) dari backup (serial 41), lalu mengambil
password DB master produksi. Versi patched (port **8028**) memindahkan state ke
backend S3+KMS dan memakai `manage_master_user_password = true` (Secrets
Manager) sehingga agent tidak menyimpan plaintext. Seluruh host dan state
disimulasikan di Python + Paramiko — tanpa sudo dan tanpa menyentuh Terraform
atau cloud sungguhan.

Lab 08 mengangkat tema **Local File Inclusion (LFI)** lewat parameter `?page=`
pada aplikasi PHP. Peserta membuka halaman palsu (mis.
`index.php?page=test123.html`) untuk melihat warning `include()`, menguji
`?page=/etc/passwd`, lalu membaca `/flag.txt`. Di lab lokal path absolut
dipetakan ke folder `rootfs/` (`vulnerable/rootfs/flag.txt`) sehingga tidak
butuh sudo dan tidak menulis ke root filesystem. Versi patched (port **8018**)
memakai allowlist halaman sehingga `/flag.txt`, traversal, dan wrapper
`php://filter` ditolak.

---

## Prasyarat

| Lab | Kebutuhan |
| :---: | :--- |
| 01 | PHP 7.4+ CLI |
| 02 | Browser apa pun (vulnerable) · Python 3.8+ (patched) |
| 03 | Python 3.8+ (stdlib saja, tanpa dependensi) |
| 04 | Python 3.8+ (stdlib) · sudo untuk setup akun `ctf` + watcher root (opsional, lewati dengan `--no-privesc`) |
| 05 | Python 3.8+ (stdlib) · `nmap` + `telnet` untuk pengerjaan manual (dipasang `setup.sh`; `nc` bisa jadi alternatif) |
| 06 | Python 3.8+ (web stdlib) · `python3-paramiko` untuk SSH simulasi (dipasang `setup.sh` bila belum ada) · tanpa sudo |
| 07 | Python 3.8+ (stdlib) · `python3-paramiko` untuk SSH simulasi (dipasang `setup.sh` bila belum ada) · tanpa sudo |
| 08 | PHP 7.4+ CLI (`php-cli`) · tanpa dependensi tambahan · tanpa sudo |

Tidak ada Docker. Semua kebutuhan dipasang lewat apt oleh `setup.sh`; tidak
ada langkah `pip install` manual. Lab 01–05 dan 08 cukup memakai yang sudah ada di VM
Kali peserta, sedangkan Lab 06–07 memakai `python3-paramiko` bila belum
terpasang.
