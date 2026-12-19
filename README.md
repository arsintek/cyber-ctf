# Lab CTF — Belajar Keamanan Siber dari Nol

Repositori ini berisi **8 latihan hacking** untuk pemula. Kamu tidak perlu
tahu apa itu cyber security sebelumnya. Kalau bisa pakai terminal dan browser,
kamu bisa mengerjakan semuanya.

Latihan ini dipakai untuk persiapan **LKS SMK Bidang Cyber Security**, tapi
bisa dipakai siapa saja yang ingin belajar.

Disusun oleh **Agung Ribowo, S.Kom., M.Kom.** — PT Arsindo Solusi Teknologi.

---

## Apa itu CTF?

**CTF** = *Capture The Flag*. Cara belajarnya seperti berburu harta karun.

Di dalam setiap latihan ada **"flag"** — sebuah teks rahasia yang disembunyikan.
Tugasmu: temukan teks itu. Kalau berhasil, artinya kamu sudah berhasil
menembus keamanan aplikasi tersebut.

Contoh flag:

```
b067c374-81f7-4b1f-b05b-7d884260355d
```

Flag di lab ini memakai format **UUID v4** (32 digit heksadesimal dengan pola
`8-4-4-4-12`), meniru format flag HackerDNA. Contoh di atas adalah flag Lab 01.
Pengecualian: jawaban Lab 07 berupa password database, bukan flag.

---

## Yang perlu kamu siapkan

| Kebutuhan | Keterangan |
| :--- | :--- |
| **Komputer** | Linux (Kali/Ubuntu) — disarankan pakai Virtual Machine |
| **Terminal** | Aplikasi untuk mengetik perintah |
| **Browser** | Chrome atau Firefox |
| **PHP CLI** | Untuk Lab 01 & 08 — paket `php-cli` dipasang otomatis oleh `./setup.sh` bila belum ada |
| **nmap & telnet** | Untuk Lab 05 — dipasang otomatis oleh `./setup.sh` bila belum ada |
| **paramiko** | Untuk SSH simulasi Lab 06 & 07 — paket `python3-paramiko` dipasang otomatis oleh `./setup.sh` bila belum ada |

Windows dan Mac juga bisa, tapi latihan ini paling mudah di Linux.

> **Belum punya Kali Linux?** Ini kesempatan belajar. Instal VirtualBox,
> lalu unduh Kali Linux, buat VM baru, dan instal. Panduan ada di internet —
> cari "cara install Kali Linux di VirtualBox". Kalau kesulitan, tanya
> fasilitator.

---

## Cara mulai — 3 langkah

### Langkah 1: Unduh materinya

Buka terminal, ketik:

```bash
git clone https://github.com/arsintek/cyber-ctf.git
cd cyber-ctf
```

Penjelasan: `git clone` artinya "salin semua file dari internet ke komputerku".
`cd` artinya "masuk ke folder itu".

### Langkah 2: Nyalakan lab

```bash
chmod +x setup.sh cleanup.sh
./setup.sh
```

Kalau ditanya soal memasang paket, jawab `y` (yes).

Tunggu sebentar. Kalau berhasil, layar akan menampilkan daftar alamat seperti:

```
Lab 01  Command Injection
  vulnerable : http://127.0.0.1:8001
...
```

**`127.0.0.1` artinya "komputerku sendiri".** Lab ini hanya jalan di
komputermu, tidak ada di internet.

### Langkah 3: Mulai berburu

Buka browser, kunjungi `http://127.0.0.1:8001`. Selamat berburu flag!

**Kalau sudah selesai praktik**, matikan semuanya:

```bash
./cleanup.sh
```

---

## Delapan latihan, dari mudah ke sulit

Kerjakan **berurutan**. Lab 1–2 pemanasan; Lab 3–8 makin menantang.

### Lab 01 — Command Injection (Mudah)

**Alamat:** http://127.0.0.1:8001

Ada website yang bisa mengubah teks jadi kode MD5. Terlihat tidak berbahaya.

**Rahasia yang bocor:** website ini menerima perintah dari pengunjung tanpa
menyaringnya. Kalau kamu mengetik perintah sistem (bukan teks biasa), perintah
itu akan dijalankan oleh server.

**Yang kamu pelajari:** bagaimana celah "menyisipkan perintah" bekerja.

---

### Lab 02 — Login Palsu (Mudah)

**Cara buka:** klik dua kali file `labs/02-client-auth-bypass/vulnerable/index.html`
di file manager, atau buka lewat browser.

Ada halaman login. Kelihatannya aman.

**Rahasia yang bocor:** semua kata sandi dan flag disimpan di dalam halaman
web itu sendiri. Tidak di server. Artinya, siapa pun yang bisa "melihat isi
dapur" halaman web bisa membaca semuanya.

**Yang kamu pelajari:** kenapa menyembunyikan sesuatu di browser tidak pernah
aman.

---

### Lab 03 — Rantai Tiga Tahap (Sedang)

**Alamat:** http://127.0.0.1:8003
**Login:** `guest` / `guest2026`

Ini yang paling menarik. Ada **dua flag**: satu untuk user biasa, satu untuk
admin (root). Kamu tidak bisa langsung mengambil yang kedua.

**Kenapa?** Karena butuh tiga langkah berurutan:

1. Ambil flag user → caranya dengan mengubah nomor di alamat web
2. Temukan kata sandi admin → tersembunyi di salah satu data
3. Pakai kata sandi itu → buka panel admin → ambil flag root

Kalau satu langkah terlewat, langkah berikutnya tidak akan berhasil.

**Yang kamu pelajari:** hacker sungguhan bekerja seperti ini. Bukan satu
serangan besar, tapi beberapa celah kecil yang dirangkai menjadi satu.

---

### Lab 04 — Infiltrator: JWT → Admin → SSH → Root (Sedang)

**Alamat:** http://127.0.0.1:8004 · **Login web:** `user` / `password123`
**Versi patched:** http://127.0.0.1:8014
**Wordlist:** `labs/04-infiltrator/wordlist.txt` (atau `rockyou.txt`)

Lab **rantai empat tahap** dengan **dua flag** (user & root), tiruan lab
HackerDNA *Infiltrator*:

1. Login biasa → server memberi cookie **JWT HS256**. Decode payload-nya:
   ada `role=user`.
2. **Crack secret JWT** dari wordlist (secret-nya lemah), lalu buat token
   palsu dengan `role=admin`.
3. Buka panel admin → di situ **bocor kredensial akun Linux `ctf`**.
4. Masuk sebagai `ctf` (`ssh ctf@127.0.0.1` atau `su - ctf`), ambil **flag
   user**, lalu naik ke root lewat watcher yang mengeksekusi file log
   world-writable → ambil **flag root**.

**Catatan:** `setup.sh` (dengan sudo) otomatis membuat akun Linux `ctf`,
flag user/root, dan watcher root untuk latihan privesc. Kalau tidak ingin
bagian OS, jalankan `./setup.sh --no-privesc` — bagian web tetap jalan.
`./cleanup.sh` menghapus akun, watcher, dan flag tersebut.

**Yang kamu pelajari:** kelemahan JWT, broken access control, kebocoran
kredensial, dan privilege escalation lewat cron/`eval`.

---

### Lab 05 — Nmap Commands: Telnet → Root (Mudah–Sedang)

**Alamat:** `telnet 127.0.0.1 8023` (atau `nc 127.0.0.1 8023`)
**Versi patched:** `telnet 127.0.0.1 8024`
**Login default:** `user` / `user`

Lab **recon + privesc** dengan **dua flag** (user & root), tiruan lab
HackerDNA *Nmap Commands Lab: Port Scanning to Privilege Escalation*:

1. **Scan** dengan `nmap -sV -p 8023 127.0.0.1` (di target HackerDNA asli:
   port **23**). Yang terbuka adalah layanan **Telnet** — protokol lama yang
   mengirim data tanpa enkripsi.
2. **Masuk** dengan kredensial default `user` / `user`, lalu baca **flag
   user** di `/home/user/flag-user.txt`.
3. Coba `su root`. Password root masih default (`root`) → dapat **root
   shell**.
4. Cari semua file flag: `find / -type f -name "flag*" 2>/dev/null` → ambil
   **flag root** di `/root/`.

> **Catatan:** di lab lokal semuanya **disimulasikan di Python** — tidak
> perlu sudo, tidak membuat akun Linux, dan **tidak mengubah password root
> komputermu**. `./cleanup.sh` mematikan kedua server Telnet. Di target
> HackerDNA asli, Telnet benar-benar ada di port 23 dan flag berformat UUID.

**Yang kamu pelajari:** enumerasi layanan dengan Nmap, bahaya Telnet dan
kredensial default, `su root`, serta berburu file flag dengan `find`.

---

### Lab 06 — Alpwned: SQLi → SSH → `/etc/passwd` Race → Root (Sedang)

**Alamat:** http://127.0.0.1:8006 · **Login web:** `guest` / `guest`
**Versi patched:** http://127.0.0.1:8016 · SSH patched: `127.0.0.1:8026`
**SSH vulnerable:** `ssh ctf@127.0.0.1 -p 8022`

Lab **rantai lima tahap** dengan **dua flag** (user & root), tiruan lab
HackerDNA *Alpwned*:

1. Di form login, coba **SQL Injection** dengan username
   `admin' OR '1'='1` dan password sembarang. Query yang dirakit dengan
   f-string menjadi tautologi `OR` → login sebagai admin.
2. **Admin Dashboard** ternyata menampilkan **kredensial SSH** akun `ctf`.
3. Login SSH di port **8022** dengan kredensial itu → baca **flag user** di
   `/home/flag-user.txt`.
4. Enumerasi sistem: `ls -l /etc/passwd` menunjukkan mode **666**
   (world-writable), dan `ps aux` menunjukkan proses root
   `passwd-reset.sh` yang menimpa file setiap 7 detik.
5. Tambahkan akun **UID 0** (mis. `pwnroot`) dengan hash password sendiri ke
   `/etc/passwd`, lalu **balapan** `su pwnroot` sebelum reset menghapus
   entri → root shell → baca **flag root** di `/root/flag-root.txt`.

> **Catatan:** di lab lokal, bagian web memakai Python stdlib, sedangkan
> **SSH, filesystem, akun, dan `/etc/passwd` seluruhnya disimulasikan** di
> Python + Paramiko. Tidak perlu sudo, **tidak membuat akun Linux**, dan
> **tidak menyentuh `/etc/passwd` atau password root komputermu**.
> `./setup.sh` menyalakan web 8006/8016 dan SSH simulasi 8022/8026.

**Yang kamu pelajari:** SQL Injection dan kenapa prepared statement penting,
kebocoran kredensial di UI admin, enumerasi permission file, format
`/etc/passwd`, `su`, serta race condition (TOCTOU) pada script reset root.

---

### Lab 07 — The value the plan would not print: Terraform State → DB Password (Mudah–Sedang)

**Alamat:** `ssh kofi@127.0.0.1 -p 8027` · **Login:** `kofi` / `K0fi-Ag3nt-2026!`
**Versi patched:** `ssh kofi@127.0.0.1 -p 8028`
**Host simulasi:** `build02` — Jenkins agent Dunmere · **Workspace job:** `/srv/jenkins/workspace/infra`

Skenario: CI Dunmere menyamarkan password database di layar (`terraform plan`
menampilkan `(sensitive value)`), tetapi **state file Terraform** yang
tertinggal di agent Jenkins menyimpannya dalam **plaintext**.

1. Login SSH ke agent `build02` sebagai `kofi` (akses awal memang sudah
   diberikan di lab ini).
2. Cari workspace job `infra` di `/srv/jenkins/workspace/infra`.
3. Perhatikan `terraform.tfstate.d/prod/` berisi `terraform.tfstate` (state
   aktif) dan `terraform.tfstate.backup` (state lama).
4. Baca `terraform.tfstate` (JSON), lalu ekstrak field `"password"` pada
   resource `aws_db_instance` atau output `db_master_password`.
   Ingat: **jalankan `cat` dengan path lengkap atau `cd` dulu** — kalau dari
   `~`, `cat terraform.tfstate.backup` akan gagal `No such file or directory`.
5. Jawaban lab ini **berupa password DB master produksi**, bukan flag UUID.
   Pastikan mengambil dari `terraform.tfstate` (serial aktif), bukan password
   lama dari `.backup`.

> **Catatan:** seluruh SSH, filesystem, dan state Terraform disimulasikan di
> Python + Paramiko pada port **8027/8028**. Tidak butuh sudo, tidak membuat
> akun OS, dan tidak menyentuh Terraform/cloud/rahasia sungguhan.

**Yang kamu pelajari:** kenapa `terraform plan` yang menyamarkan nilai
`(sensitive value)` **bukan** berarti nilainya aman; state Terraform bisa
menyimpan secret dalam plaintext; cara membedakan state aktif vs backup; serta
perbaikan dengan remote backend terenkripsi (S3 + KMS), `manage_master_user_password`
(RDS/Secrets Manager), dan pembersihan workspace agent.

---

### Lab 08 — Include Me: Local File Inclusion → `flag.txt` (Mudah)

**Alamat:** http://127.0.0.1:8008
**Versi patched:** http://127.0.0.1:8018

Situs "Lumen Notes" memuat halaman berdasarkan parameter `?page=`, misalnya
`index.php?page=about.html`. Tugasmu: baca **`/flag.txt`** dari server.

**Rahasia yang bocor:** nilai `page` langsung dipakai di `include()` PHP tanpa
validasi. Uji dulu dengan halaman palsu:

- `index.php?page=test123.html` memunculkan warning `include(...): Failed to
  open stream` — bukti file dimuat dinamis oleh `include()`.
- `index.php?page=/etc/passwd` menampilkan isi file passwd.
- `index.php?page=/flag.txt` menampilkan **flag**.

**Yang kamu pelajari:** Local File Inclusion (LFI), kenapa input pengguna
tidak boleh dijadikan path `include()`, bahaya pesan error yang membocorkan
path internal, dan perbaikan dengan **allowlist halaman**.

> **Catatan:** di lab lokal, path absolut `/flag.txt` dan `/etc/passwd`
> dipetakan ke folder `labs/08-include-me/vulnerable/rootfs/` supaya lab
> berjalan tanpa sudo dan tidak menulis ke root filesystem. Flag lab ada di
> `rootfs/flag.txt` (di luar document root `public/`) dan berformat
> **UUID v4** acak — sama seperti format flag HackerDNA. Di target HackerDNA
> asli, `?page=/flag.txt` membaca `/flag.txt` sungguhan di server lab.

---

## Bingung? Baca writeup

Kalau benar-benar macet, jawabannya ada di folder `writeups/`. Tapi
**coba sendiri dulu** — minimal 20 menit. Bertanya setelah berusaha itu
belajar; mencontek sebelum berusaha itu tidak.

| File | Isi |
| :--- | :--- |
| `writeups/01-command-injection.md` | Langkah Lab 01 |
| `writeups/02-client-auth-bypass.md` | Langkah Lab 02 |
| `writeups/03-idor-traversal.md` | Langkah Lab 03 |
| `writeups/04-infiltrator-jwt-to-root.md` | Langkah Lab 04 (analisis lengkap) |
| `writeups/05-nmap-telnet-to-root.md` | Langkah Lab 05 (Nmap → Telnet → root) |
| `writeups/06-alpwned-sqli-ssh-passwd-race-root.md` | Langkah Lab 06 lokal (SQLi → SSH → `/etc/passwd` race → root) |
| `writeups/07-terraform-state.md` | Langkah Lab 07 (Terraform state → password DB produksi) |
| `writeups/08-include-me.md` | Langkah Lab 08 (LFI `?page=` → `/flag.txt`) |
| `writeups/alpwned-hackerdna.md` | Writeup target eksternal HackerDNA *Alpwned* (SQLi → SSH → root) |

> `writeups/alpwned-hackerdna.md` adalah panduan untuk challenge HackerDNA
> asli; flag dan password target sengaja tidak ditampilkan. Untuk lab lokal
> yang aman dijalankan tanpa sudo, pakai `writeups/06-alpwned-sqli-ssh-passwd-race-root.md`.

Setiap writeup menjelaskan **kenapa** celah itu ada, bukan hanya langkahnya.

---

## Sesudah dapat flag, jangan berhenti

Ini bagian yang paling sering dilewatkan murid.

Setelah menemukan flag, buka versi **patched** (sudah diperbaiki):

| Lab | Versi rusak | Versi sudah diperbaiki |
| :--- | :--- | :--- |
| 01 | http://127.0.0.1:8001 | http://127.0.0.1:8011 |
| 02 | file `vulnerable/index.html` | http://127.0.0.1:8002 |
| 03 | http://127.0.0.1:8003 | http://127.0.0.1:8013 |
| 04 | http://127.0.0.1:8004 | http://127.0.0.1:8014 |
| 05 | `telnet 127.0.0.1 8023` | `telnet 127.0.0.1 8024` |
| 06 | http://127.0.0.1:8006 + `ssh ctf@127.0.0.1 -p 8022` | http://127.0.0.1:8016 + SSH `127.0.0.1:8026` |
| 07 | `ssh kofi@127.0.0.1 -p 8027` | `ssh kofi@127.0.0.1 -p 8028` |
| 08 | http://127.0.0.1:8008 | http://127.0.0.1:8018 |

Coba serang dengan cara yang sama. **Serangannya akan gagal.** Lalu buka
file kodenya dan bandingkan: apa yang diubah?

Di situlah kamu benar-benar belajar. Menemukan flag itu mudah; memahami
kenapa perbaikannya bekerja itu yang membuatmu jadi ahli.

---

## Perintah yang sering dipakai

```bash
./setup.sh              # nyalakan semua lab (01–08)
./setup.sh --no-privesc # nyalakan lab tanpa target privesc OS Lab 04
./cleanup.sh            # matikan semua lab, bersihkan sisa
./cleanup.sh --keep-logs    # matikan, tapi simpan log untuk diperiksa
./cleanup.sh --purge        # matikan dan hapus semua jejak
./setup.sh --help           # lihat bantuan
```

Untuk memastikan semua lab berjalan benar:

```bash
python3 solution/solve_all.py
```

Kalau semua cek berstatus `PASS` dan ringkasannya `cek lolos`, berarti
semuanya sehat. Untuk menguji Lab tertentu saja, misalnya:
`python3 solution/solve_all.py 6`, `python3 solution/solve_all.py 7`, atau
`python3 solution/solve_all.py 8`.

---

## ⚠️ Aturan penting — baca ini

Latihan ini sengaja dibuat **rentan**, seperti rumah dengan pintu terbuka.
Itu memang tujuannya, supaya kamu bisa belajar membobolnya.

**Karena itu:**

1. **Hanya jalankan di komputermu sendiri.** Alamat `127.0.0.1` sudah benar.
2. **JANGAN pernah menjalankan `./setup.sh` di server publik** atau komputer
   yang terhubung ke internet terbuka. Orang lain bisa masuk.
3. **JANGAN pakai teknik di sini untuk menyerang website orang lain.** Itu
   tindak pidana — diatur dalam UU ITE. Bisa dipenjara.
4. **Kalau mau latihan di target nyata**, pastikan ada izin tertulis dari
   pemiliknya. Tanpa izin = kejahatan, bukan latihan.
5. **Lab 04 menyiapkan akun Linux `ctf` dan watcher root yang sengaja rentan.**
   Hanya jalankan di VM praktik pribadi, dan jalankan `./cleanup.sh` setelah
   selesai agar akun, watcher, dan flag lab dihapus kembali.
6. **Lab 05 tidak mengubah akun atau password root sistem** — semua bagian
   Telnet/`su` disimulasikan di Python. Meski begitu, teknik di sini (scan
   layanan, kredensial default, `su root`) hanya boleh dipakai pada lab/target
   yang punya izin.
7. **Lab 06 juga sepenuhnya simulasi untuk bagian OS** — SSH (port 8022/8026)
   memakai Paramiko dengan filesystem dan `/etc/passwd` virtual. Lab ini tidak
   membuat akun Linux dan tidak menulis ke `/etc/passwd` host. Jangan
   menyalin konsep race `/etc/passwd` ke mesin mana pun tanpa izin.
8. **Lab 07 sepenuhnya simulasi** — SSH `build02` (port 8027/8028), filesystem,
   dan state Terraform disimulasikan di Python + Paramiko. Lab ini
   tidak menyentuh Terraform, cloud, atau kredensial produksi sungguhan.
   Membaca state Terraform tanpa izin pada sistem orang lain tetap merupakan
   tindakan ilegal.
9. **Lab 08 hanya untuk latihan LFI di komputer sendiri.** Path absolut
   `/flag.txt` dan `/etc/passwd` dipetakan ke folder `rootfs/` lab lokal,
   dan flag lab ada di folder repo — bukan flag HackerDNA asli. Jangan memakai
   payload LFI ke situs atau server milik orang lain tanpa izin tertulis.
   Di HackerDNA, kerjakan hanya pada instance lab milikmu sendiri.

Hacker sejati melindungi, bukan merusak. Kemampuan yang kamu pelajari di sini
adalah pisau — bisa dipakai memasak atau melukai. Pilihan ada di kamu.

---

## Struktur folder

```
cyber-ctf/
├── setup.sh              ← nyalakan lab
├── cleanup.sh            ← matikan lab
├── labs/                 ← kode latihan
│   ├── 01-command-injection/
│   ├── 02-client-auth-bypass/
│   ├── 03-idor-traversal/
│   ├── 04-infiltrator/   ← JWT → admin → SSH → root (+ wordlist.txt)
│   ├── 05-nmap-telnet/   ← Nmap → Telnet default creds → su root → flag root
│   ├── 06-alpwned/       ← SQLi → dashboard leak → SSH → /etc/passwd race → root
│   ├── 07-terraform-state/ ← Jenkins agent build02 → baca state → password DB
│   └── 08-include-me/    ← LFI ?page= → baca /flag.txt
├── writeups/             ← jawaban + penjelasan
├── docs/                 ← panduan untuk fasilitator
└── solution/             ← skrip pemeriksa otomatis
```

Folder `labs/` punya dua sub-folder di setiap latihan:

- **`vulnerable/`** — versi rusak, untuk kamu bobol
- **`patched/`** — versi sudah diperbaiki, untuk pembanding

---

## Untuk fasilitator

Panduan mengajar ada di [`docs/panduan_fasilitator_ctf.md`](docs/panduan_fasilitator_ctf.md):
alur sesi 180 menit, hint bertahap per lab, rubrik penilaian, dan
daftar kesalahan yang sering dilakukan peserta.

Pemetaan lab ke sesi pelatihan: [`docs/rencana-sesi.md`](docs/rencana-sesi.md).
