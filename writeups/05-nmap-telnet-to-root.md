# Writeup — Lab 05: Nmap Commands — Port Scanning, Telnet, Default Credentials → Root

**Tingkat:** Mudah–Sedang · **Target lokal:** `telnet 127.0.0.1 8023` (patched: `8024`) · **Target asli:** instance HackerDNA *Nmap Commands Lab: Port Scanning to Privilege Escalation* (`learn-102`, port **23**) · **Modul:** Recon & Enumerasi Layanan + Linux Privilege Escalation

Lab ini adalah **rantai dua tahap dengan dua flag** (user & root), tiruan
lab HackerDNA *Nmap Commands Lab* (`learn-102`). Banyak peserta berhenti
setelah mendapat flag user karena mengira hanya ada satu flag — padahal
setelah `su root` masih ada **flag root** yang menunggu di `/root/`.

> **Dua mode pengerjaan:**
> 1. **Lab lokal repo ini** (sudah tersedia): `labs/05-nmap-telnet/`,
>    dijalankan dengan `./setup.sh`. Vulnerable di port **8023**, patched di
>    port **8024**. Login default `user` / `user`; `su root` memakai password
>    `root`. Semua disimulasikan di Python — **tidak perlu sudo, tidak membuat
>    akun OS, dan tidak mengubah password root komputermu**.
> 2. **Lab asli HackerDNA**: target berupa VM sungguhan, Telnet terbuka di
>    port **23**. Alurnya sama: scan → login `user` → flag user → `su root`
>    (password `root`) → cari flag root.

---

## Peta serangan

```
[1] Recon: nmap -sV -p- <target> / nmap -sV -p 8023 127.0.0.1
        │  port telnet terbuka (asli: 23/tcp · lokal: 8023/tcp)
        ▼
[2] telnet <target> → login kredensial default: user / user
        │
        ▼
[3] cat /home/user/flag-user.txt          → FLAG USER
        │  enumerasi: notes.txt, /etc/passwd, coba su root
        ▼
[4] su root → Password: root              → root shell (uid=0)
        │
        ▼
[5] find / -type f -name "flag*" 2>/dev/null
        │  → /root/flag-root.txt (asli) · /root/flag-root-lab05.txt (lokal)
        ▼
[6] cat flag root                         → FLAG ROOT
```

| Flag | Lokasi (lokal) | Nilai lab lokal (repo ini) | Lokasi (HackerDNA) | Nilai HackerDNA |
| :--- | :--- | :--- | :--- | :--- |
| User | `/home/user/flag-user.txt` | `FLAG{telnet_default_creds_user_shell_4b7d2a91}` | `/home/user/flag-user.txt` | format UUID — ambil langsung dari target |
| Root | `/root/flag-root-lab05.txt` | `FLAG{su_root_default_password_privesc_8c3e6f52}` | `/root/flag-root.txt` | format UUID — ambil langsung dari target |

---

## Tahap 1 — Recon dengan Nmap

Sebelum menebak-nebak, lakukan **enumerasi**. Nmap adalah alat pemindai
port dan layanan. Untuk lab ini, cukup pahami beberapa opsi penting:

| Opsi | Fungsi |
| :--- | :--- |
| `-sV` | Deteksi **versi/nama layanan** di setiap port (mis. `telnet`) |
| `-p-` | Scan **semua 65.535 port** TCP (default nmap hanya 1000 port teratas) |
| `-p 23,80,443` | Scan port tertentu saja (lebih cepat) |
| `-sC` | Jalankan **default script** NSE (banner, info tambahan) |
| `-A` | Agresif: `-sV` + `-sC` + deteksi OS + traceroute |
| `-Pn` | Lewati ping (berguna kalau target memblokir ICMP) |
| `-sS` | SYN/stealth scan (butuh root) |

**Target HackerDNA (VM asli):**

```bash
nmap -sV -p- <IP_TARGET>
# atau lebih cepat kalau sudah tahu port 23 yang dicurigai:
nmap -sC -sV -p 23 <IP_TARGET>
```

Hasil yang dicari: ada port **23/tcp** terbuka dengan layanan **telnet**.

**Lab lokal repo ini:**

```bash
nmap -sV -p 8023 127.0.0.1
```

Contoh keluaran:

```
PORT     STATE SERVICE VERSION
8023/tcp open  telnet  CyberAppliance 3000 Telnet Service
```

> **Kenapa lokal memakai 8023, bukan 23?** Port 23 adalah port *privileged*
> (butuh root) dan bisa bertabrakan dengan `telnetd` sungguhan di komputermu.
> Lab lokal memakai **8023** agar bisa jalan tanpa `sudo` dan aman dijalankan
> di VM latihan. Di target HackerDNA, port-nya benar-benar **23**.

Kalau `nmap` belum ada, `setup.sh` akan mencoba memasangnya. Alternatif cepat
tanpa nmap (khusus lab lokal):

```bash
nc -zv 127.0.0.1 8023
```

**Apa yang kita pelajari di sini?** `nmap -sV` tidak hanya menemukan "ada
port terbuka", tapi juga **layanan apa** yang berjalan di atasnya. Melihat
`telnet` langsung menandakan protokol lama yang mengirim data **tanpa
enkripsi**.

---

## Tahap 2 — Konek ke Telnet & login kredensial default

**Target HackerDNA:**

```bash
telnet <IP_TARGET>
```

**Lab lokal:**

```bash
telnet 127.0.0.1 8023
```

Tampilan awal (lokal):

```
CyberAppliance 3000 — Telnet Service
WARNING: sistem ini untuk latihan resmi. Semua aktivitas dicatat.

target login: _
```

Coba kredensial default yang paling umum:

```
target login: user
Password: user
```

Jika berhasil, muncul shell biasa (bukan root):

```
Welcome to target (GNU/Linux 5.15.0-lab05 x86_64)

user@target:~$
```

Catatan:

- Di HackerDNA asli, kredensial yang dipakai juga kredensial lemah/default
  (`user` dengan password `user`).
- Password tidak ditampilkan saat diketik (echo dimatikan server) — itu normal.
- Jangan lupa: Telnet mengirim semuanya dalam **plaintext**. Di jaringan nyata,
  siapa pun di jalur yang sama bisa mengintip username/password dengan
  Wireshark/tcpdump.

---

## Tahap 3 — Ambil flag user

Setelah masuk sebagai `user`, lakukan enumerasi dasar:

```bash
id
whoami
pwd
ls -la
cat notes.txt
cat /etc/passwd
```

Temuan menarik di lab lokal:

```
uid=1000(user) gid=1000(user) groups=1000(user)
/home/user
-rw-r----- 1 user user  ... flag-user.txt
-rw-r--r-- 1 user user  ... notes.txt
```

Isi `notes.txt` (lokal):

```
TODO admin: ganti password default akun 'user' dan 'root' sebelum produksi!
```

Itu petunjuk yang sangat terang: **password akun `root` kemungkinan masih
default**.

Baca flag user:

```bash
cat /home/user/flag-user.txt
```

```
# lab lokal
FLAG{telnet_default_creds_user_shell_4b7d2a91}

# HackerDNA asli: flag berformat UUID, ambil langsung dari file di target
```

**Jangan berhenti di sini.** Masih ada flag root yang hanya bisa dibaca user
`root` — coba `cat /root/flag-root.txt` sebagai `user` (lokal:
`cat /root/flag-root-lab05.txt`), hasilnya pasti `Permission denied`.

---

## Tahap 4 — Privilege escalation: `su root` dengan password default

`su` (*substitute user*) dipakai untuk berpindah akun. Tanpa argumen, `su`
berpindah ke `root` dan meminta **password user root** (berbeda dengan
`sudo`, yang meminta password kita sendiri dan mengecek daftar sudoers).

Karena petunjuk tadi berbunyi "password default akun root", coba:

```bash
su root
Password: root
```

Jika password root memang masih default, kita langsung mendapat shell root:

```
root@target:~# id
uid=0(root) gid=0(root) groups=0(root)
```

Cara lain yang setara:

```bash
su -            # login shell root (password tetap diminta)
su - root       # sama
```

> Di lab lokal versi vulnerable, akun `root` / `root` juga sebenarnya diterima
> langsung di prompt login Telnet. Namun rantai yang dilatih mengikuti alur
> HackerDNA: masuk sebagai `user`, ambil flag user, lalu `su root` untuk naik
> hak akses.

**Kenapa berbahaya?** Password default `root` + `su` yang mengizinkan password
= siapa pun yang bisa menebak/menemukan password default langsung menjadi root
penuh di sistem.

---

## Tahap 5 — Cari & baca flag root

Sekarang kita `root`. Jangan menebak path — cari di seluruh filesystem:

```bash
find / -type f -name "flag*" 2>/dev/null
```

Penjelasan perintah:

- `find /` — mulai pencarian dari root filesystem
- `-type f` — hanya file biasa (bukan direktori)
- `-name "flag*"` — nama file diawali `flag`
- `2>/dev/null` — **buang pesan error** (mis. `Permission denied` di `/proc`,
  `/sys`) agar output bersih. Ini trik penting saat mencari file di seluruh
  sistem.

Hasil di lab lokal:

```
/home/user/flag-user.txt
/root/flag-root-lab05.txt
```

Hasil di HackerDNA asli: flag root ada di `/root/flag-root.txt`.

Baca flag root:

```bash
# lab lokal
cat /root/flag-root-lab05.txt
# HackerDNA asli
cat /root/flag-root.txt
```

```
# lab lokal
FLAG{su_root_default_password_privesc_8c3e6f52}
```

Selesai — kedua flag (user & root) sudah didapat. Di lab lokal, tutup sesi
dengan `exit` sampai koneksi tertutup, lalu jalankan `./cleanup.sh` bila
ingin mematikan semua lab.

---

## Rantai kelemahan

| # | Kelemahan | Dampak | Kategori |
| :---: | :--- | :--- | :--- |
| 1 | **Telnet (port 23) mengirim kredensial plaintext** | Password bisa disadap di jaringan | A02 Cryptographic Failures · CWE-319 |
| 2 | **Kredensial default `user` / `user`** | Akses awal ke sistem | A07 Identification and Authentication Failures · CWE-1392 |
| 3 | **Password default `root` / `root`** | `su root` langsung berhasil → root penuh | A07 · CWE-1392 |
| 4 | **Login `root` diizinkan lewat Telnet** (lokal) | Tidak perlu `su`; permukaan serangan lebih besar | A07 · Konfigurasi sistem |
| 5 | **Petunjuk password lemah ada di file user** (`notes.txt`) | Memudahkan penyerang menemukan jalur privesc | Information disclosure |
| 6 | **Flag root hanya dilindungi permission file, bukan kontrol akses yang kuat** | Setelah root, flag langsung terbaca | Defense in depth |

**Yang penting dipahami peserta:** Lab ini adalah contoh *chaining* paling
dasar: **recon → layanan lama → kredensial lemah → privesc → enumerasi flag
kedua**. Tanpa nmap, kita mungkin tidak tahu harus melihat Telnet. Tanpa
pemeriksaan petunjuk dan percobaan `su root`, kita berhenti di flag user.

---

## Perbaikan (versi patched)

| Tahap | Perbaikan |
| :---: | :--- |
| 1–2 | **Matikan Telnet** dan ganti dengan **SSH** (kunci publik + password kuat). Kalau terpaksa tetap ada, batasi akses lewat firewall/VPN. |
| 2 | Hapus/lock akun default (`usermod -L user`), wajibkan password unik kuat, terapkan MFA untuk akses administrasi. |
| 2 | Batasi percobaan login (rate limit / fail2ban), jangan tampilkan pesan yang membedakan username ada/tidak. |
| 4 | Jangan izinkan `root` login langsung lewat layanan jaringan (`PermitRootLogin no` di sshd); gunakan `sudo` dengan hak terbatas, bukan `su` ke root. |
| 4 | Ganti password root dengan nilai acak kuat, atau kunci akun root dan gunakan `sudo` dari akun admin. |
| 5 | Flag/rahasia disimpan dengan permission ketat dan dienkripsi; jangan taruh catatan password default di home user. |
| 5 | Logging & monitoring percobaan login Telnet, perubahan UID, dan akses file sensitif. |

**Versi patched di repo ini** (`labs/05-nmap-telnet/patched/telnet_server.py`,
port **8024**):

- Hanya akun `admin` dengan password kuat (`L4b05-Hard3n3d-Str0ng!`) yang
  boleh login lewat Telnet.
- Login `user` / `user` dan `root` / `root` **ditolak** (`Login incorrect`);
  akun `user` dikunci, dan `root` tidak boleh login lewat Telnet.
- Password root dibuat kuat (bukan `root`), jadi `su root` dengan password
  default **gagal** (`su: Authentication failure`).
- Setelah login `admin`, flag user maupun flag root tetap **tidak terbaca**
  (`Permission denied`) karena direktori & file diproteksi untuk pemiliknya
  masing-masing.
- Catatan: untuk produksi sungguhan, Telnet harus **dimatikan total** dan
  diganti SSH — versi patched ini hanya pembanding cara memperbaiki
  autentikasi, bukan anjuran memakai Telnet.

Cara membandingkan:

```bash
# vulnerable (port 8023)
telnet 127.0.0.1 8023   # user / user → berhasil → su root → root → flag root

# patched (port 8024)
telnet 127.0.0.1 8024   # user / user → ditolak; root / root → ditolak
                        # admin / L4b05-Hard3n3d-Str0ng! → berhasil
                        # su root (password root) → gagal
                        # cat /home/user/flag-user.txt → Permission denied
```

---

## Implementasi lokal di repo ini (sudah tersedia)

Lab 05 ditambahkan ke `cyber-ctf` mengikuti pola Lab 01–04: **Python 3
stdlib saja, tanpa pip, tanpa Docker, tanpa sudo**.

| Komponen | Lokasi |
| :--- | :--- |
| Telnet vulnerable (port 8023) | `labs/05-nmap-telnet/vulnerable/telnet_server.py` |
| Telnet patched (port 8024) | `labs/05-nmap-telnet/patched/telnet_server.py` |
| Menjalankan server | `./setup.sh` (atau `python3 telnet_server.py` di folder masing-masing) |
| Mematikan & membersihkan | `./cleanup.sh` |
| Verifikasi otomatis | `python3 solution/solve_all.py 5` (12 cek) |

**Kredensial & flag lokal:**

| Item | Nilai |
| :--- | :--- |
| Login vulnerable (user) | `user` / `user` |
| Login vulnerable (root, langsung) | `root` / `root` |
| Login patched | `admin` / `L4b05-Hard3n3d-Str0ng!` |
| Flag user | `FLAG{telnet_default_creds_user_shell_4b7d2a91}` |
| Flag root | `FLAG{su_root_default_password_privesc_8c3e6f52}` |

**Yang disimulasikan server vulnerable:**

- Negosiasi protokol Telnet (IAC `WILL ECHO`, `WILL SGA`, `DO SGA`) dan
  banner login, sehingga `nmap -sV` mengenali layanannya sebagai telnet.
- Login `user` / `user` (dan `root` / `root`), prompt shell `user@target:~$`,
  serta `su root` dengan password default `root` → `root@target:~#`.
- Filesystem virtual kecil: `/home/user/flag-user.txt`,
  `/home/user/notes.txt`, `/root/flag-root-lab05.txt`, `/etc/passwd`,
  `/etc/shadow` (tidak terbaca user), `/var/log/auth.log`.
- Perintah shell yang dipakai di lab: `id`, `whoami`, `pwd`, `ls [-la]`,
  `cd`, `cat`, `find`, `su`, `echo`, `uname`, `hostname`, `clear`, `exit`,
  `help`, `sudo`, `logout`. Permission file/direktori dicek (mis. user tidak
  bisa `cat /root/flag-root-lab05.txt`).
- `find / -type f -name "flag*" 2>/dev/null` sebagai root menemukan kedua file
  flag; sebagai `user` hanya flag user (error permission dibuang).

**Catatan keamanan:** Karena seluruh bagian "OS" disimulasikan di dalam
proses Python, lab ini **tidak** membuat akun Linux, **tidak** mengubah
`/etc/shadow`, dan **tidak** menyentuh password root komputermu. Hanya
mengikat port **8023/8024** di `127.0.0.1` (bisa diubah lewat env
`LAB05_BIND` / `LAB05_PORT`).

### Hint bertahap untuk fasilitator

| Level | Hint |
| :---: | :--- |
| 1 | "Jangan hanya buka browser. Jalankan `nmap -sV -p- 127.0.0.1` (lokal: `nmap -sV -p 8023 127.0.0.1`). Layanan apa yang muncul di luar HTTP?" |
| 2 | "Ada port Telnet. Coba `telnet 127.0.0.1 8023`, lalu coba kredensial default paling sederhana: `user` / `user`." |
| 3 | "Setelah masuk, baca file di home: `cat flag-user.txt`, lalu lihat `notes.txt` — ada petunjuk apa di situ?" |
| 4 | "Petunjuknya bilang password default akun root belum diganti. Coba `su root`, lalu masukkan password yang ditebak dari petunjuk itu." |
| 5 | "Jangan menebak lokasi flag kedua. Cari dengan `find / -type f -name \"flag*\" 2>/dev/null` — buang error permission-nya." |
| 6 | "Baca flag root dengan `cat /root/flag-root-lab05.txt` (lokal) atau `/root/flag-root.txt` (HackerDNA). Setelah itu bandingkan dengan port 8024: apa yang berubah?" |

---

## Pelajaran untuk lomba

1. **Recon dulu, jangan langsung tembak web.** `nmap -sV -p-` mengungkap
   layanan lama (Telnet, FTP, SMB) yang sering terlewat. Di lab ini, flag
   utama justru ada di layanan non-HTTP.
2. **Kenali protokol lama.** Telnet = plaintext. Di lomba, jika menemukan
   Telnet, langsung curigai kredensial default/lemah dan sadari kredensialnya
   bisa disadap.
3. **Selalu coba kredensial default saat latihan/lomba yang diizinkan.**
   `user`/`user`, `root`/`root`, `admin`/`admin` — tapi catat bahwa ini hanya
   sah pada target praktik yang punya izin.
4. **Berhenti sebentar untuk enumerasi.** `notes.txt`, `/etc/passwd`, `id`,
   `ls -la`, dan `find / -name "*flag*"` jauh lebih cepat daripada menebak.
5. **Jangan berhenti di flag pertama.** Setelah flag user didapat, cek apakah
   ada flag lain yang butuh privesc (user → root). Di HackerDNA *Nmap Commands
   Lab* ternyata ada flag root di `/root/`.
6. **Pahami beda `su` dan `sudo`.** `su root` butuh password root; `sudo`
   butuh password sendiri dan hak sudoers. Salah paham di sini membuat
   peserta bingung saat diminta password.
7. **`2>/dev/null` adalah sahabat enumerasi.** Error permission membanjiri
   output `find /`; menyaring stderr membuat file flag langsung terlihat.
8. **Perbaikan bukan cuma "ganti password".** Perbaikan sebenarnya: matikan
   Telnet → SSH, hapus akun default, larang root login jaringan, gunakan
   `sudo`/least privilege, dan jangan simpan petunjuk password di home user.

---

## Referensi

- HackerDNA — *Nmap Commands Lab: Port Scanning to Privilege Escalation*
  (`learn-102`, Very Easy)
- Nmap Reference Guide — opsi `-sV`, `-sC`, `-p-`, `-A`, `-Pn`
- OWASP Top 10: A02 Cryptographic Failures, A07 Identification and
  Authentication Failures
- CWE-319: Cleartext Transmission of Sensitive Information;
  CWE-1392: Use of Default Credentials
- MITRE ATT&CK: T1046 Network Service Discovery, T1078 Valid Accounts
