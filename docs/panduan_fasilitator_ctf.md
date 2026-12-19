# Panduan Fasilitator — Sesi CTF

Dokumen kerja untuk fasilitator. Peserta tidak perlu membaca ini.

---

## Alur sesi (180 menit)

```
00–10   Briefing: aturan, target, cara submit flag
10–30   Demo Lab 01 (fasilitator) — tunjukkan pola pikir, bukan jawaban
30–75   Peserta: Lab 01 & 02 mandiri (pasangan)
75–85   BREAK
85–150  Peserta: Lab 03 (rantai 3 tahap) — ini bagian tersulit
150–170 Pembahasan: buka versi patched, bandingkan kode
170–180 Penutup + preview sesi berikut
```

**Jangan** mendemokan Lab 03. Biarkan peserta menemukan rantainya sendiri —
itu inti pembelajarannya. Kalau macet, pakai hint bertahap di bawah.

**Lab 05 (Nmap → Telnet → `su root`)** adalah modul yang lebih ringan dan
mandiri. Cocok dipakai sebagai pemanasan 20–30 menit sebelum Lab 04, sesi
tambahan, atau latihan enumerasi layanan. Lab ini bisa dikerjakan berdampingan
dengan lab lain (`./setup.sh` menyalakan port 8023/8024) dan tidak butuh sudo.

**Lab 06 (Alpwned: SQLi → SSH → `/etc/passwd` race → root)** adalah modul
lanjutan yang menggabungkan SQL Injection, kebocoran kredensial SSH, dan
miskonfigurasi permission file/TOCTOU. Cocok untuk sesi 14 atau pengayaan
setelah Lab 04–05. Web vulnerable/patched ada di port 8006/8016; SSH simulasi
(Paramiko) di port 8022/8026. Seluruh filesystem, akun, dan `/etc/passwd`
disimulasikan — **tidak butuh sudo** dan tidak menyentuh sistem host. Peserta
perlu diingatkan bahwa latihan ini tidak menjalankan loop shell latar belakang
di dalam simulator; untuk memenangkan race, ulangi append + `su` dengan cepat.

**Lab 07 (The value the plan would not print: Terraform state → password DB)**
adalah modul CI/CD & cloud/IaC security. Peserta login SSH ke agent Jenkins
simulasi `build02` (port 8027/8028), menemukan workspace
`/srv/jenkins/workspace/infra`, lalu membaca `terraform.tfstate` milik
workspace `prod`. Nilai `(sensitive value)` di console `terraform plan`
hanya masking tampilan; state file menyimpan password DB dalam plaintext.
Jawaban lab ini berupa **password DB master produksi** (bukan flag UUID).
Versi patched memindahkan state ke backend S3+KMS dan memakai
`manage_master_user_password = true`. Seluruh filesystem/SSH disimulasikan —
tidak butuh sudo dan tidak menyentuh Terraform/cloud sungguhan.

**Lab 08 (Include Me: LFI `?page=` → `/flag.txt`)** adalah modul Web
Exploitation untuk sesi 10 bersama path traversal Lab 03. Peserta membuka
situs PHP "Lumen Notes" (port **8008**), mencoba halaman palsu untuk melihat
warning `include()`, mengonfirmasi LFI dengan `?page=/etc/passwd`, lalu
membaca `/flag.txt`. Di lab lokal path absolut dipetakan ke folder `rootfs/`
(`vulnerable/rootfs/flag.txt`) sehingga tidak butuh sudo dan tidak menulis ke
root filesystem. Versi patched (port **8018**) memakai allowlist halaman.
Ingatkan peserta: flag lab lokal berbeda dari flag HackerDNA asli, dan teknik
ini hanya boleh dipakai pada lab milik sendiri.

---

## Hint bertahap (berikan satu per satu, jangan sekaligus)

### Lab 01

| Level | Hint |
| :---: | :--- |
| 1 | "Perhatikan dua spasi dan tanda minus di akhir output. Itu berasal dari mana?" |
| 2 | "Kalau ada perintah shell, coba sisipkan perintah lain setelah `echo`." |
| 3 | "`;` memisahkan perintah. `#` mengomentari sisanya." |
| 4 | "Flag tidak di webroot. Cari di seluruh filesystem — dan buang error-nya." |

### Lab 02

| Level | Hint |
| :---: | :--- |
| 1 | "Coba lihat source halaman ini (`Ctrl+U`)." |
| 2 | "`\x61` itu apa? Bagaimana cara membacanya?" |
| 3 | "Flag disimpan sebagai deretan angka. Angka apa yang mewakili huruf `F`?" |
| 4 | "Buka Console DevTools, panggil fungsi yang ada di sana." |

### Lab 03

| Level | Hint |
| :---: | :--- |
| 1 | "Kamu user 3. Coba akses tiket nomor 1. Apa yang terjadi?" |
| 2 | "Ada 8 tiket. Coba semuanya, bukan hanya yang muncul di dashboard." |
| 3 | "Salah satu tiket berisi sesuatu yang bukan deskripsi keluhan biasa." |
| 4 | "Setelah dapat admin, lihat fitur apa yang terbuka di panel admin." |
| 5 | "Parameter `file` — apakah hanya menerima nama file, atau juga path?" |
| 6 | "Berapa level direktori dari folder log ke `/root/`?" |

### Lab 04

| Level | Hint |
| :---: | :--- |
| 1 | "Setelah login, buka DevTools → Cookies. Ada token tiga bagian dipisah titik — coba decode base64url." |
| 2 | "Header bilang HS256. Itu simetris: kalau secret-nya ada di wordlist, bisa dicoba offline dengan hashcat/jwt_tool." |
| 3 | "Kalau kamu bisa mengubah `role` jadi `admin` lalu tanda tangani ulang dengan secret itu, halaman apa yang terbuka?" |
| 4 | "Panel admin menampilkan kredensial akun Linux. Di VM ini bisa `ssh ctf@127.0.0.1` atau `su - ctf`." |
| 5 | "Setelah jadi `ctf`, jalankan `ps aux`, lihat `/usr/local/bin`, dan cek izin `/var/log/cyber-ctf-04.log`." |
| 6 | "Watcher root tidur 30 detik dan mengeval isi log. Tulis payload, tunggu, lalu cek `ls -la /bin/bash` sebelum `/bin/bash -p`." |

### Lab 05

| Level | Hint |
| :---: | :--- |
| 1 | "Jangan hanya buka browser. Jalankan `nmap -sV -p 8023 127.0.0.1` — layanan apa yang muncul di luar HTTP?" |
| 2 | "Ada port Telnet. Coba `user` / `user` — atau kalau ragu, cek `notes.txt` setelah berhasil masuk." |
| 3 | "Di home user ada `flag-user.txt` dan `notes.txt`. Petunjuk apa yang ditulis admin di situ?" |
| 4 | "Petunjuknya bilang password default akun root belum diganti. Coba `su root`, lalu masukkan password yang ditebak." |
| 5 | "Jangan menebak lokasi flag kedua. Cari dengan `find / -type f -name \"flag*\" 2>/dev/null` — buang error permission-nya." |
| 6 | "Baca flag root sebagai root, lalu bandingkan dengan port 8024 (patched): mengapa `user/user`, `root/root`, dan `su root` dengan password default gagal?" |

### Lab 06

| Level | Hint |
| :---: | :--- |
| 1 | "Form login memakai database. Coba masukkan `'` di username — apakah ada error atau perilaku aneh?" |
| 2 | "Kalau query-nya kira-kira `WHERE username = '<input>' AND password = '<input>'`, bagaimana membuat kondisi username selalu benar tanpa memakai komentar?" |
| 3 | "Login admin berhasil? Buka `/dashboard` dan lihat HTML mentahnya — kredensial apa yang tampil di tabel?" |
| 4 | "Kredensial itu untuk SSH di port 8022. Setelah masuk sebagai `ctf`, cari flag user di `/home`." |
| 5 | "Jalankan `ls -l /etc/passwd` dan `ps aux`. File apa yang world-writable, dan proses root apa yang berulang?" |
| 6 | "Kalau `/etc/passwd` bisa ditulis, buat akun UID 0 dengan hash password sendiri. Lalu `su` ke akun itu sebelum script reset menghapus entrinya." |

### Lab 07

| Level | Hint |
| :---: | :--- |
| 1 | "Login SSH ke `kofi@127.0.0.1 -p 8027` dengan password lab, lalu cek `hostname` dan isi home." |
| 2 | "Job `infra` jalan di `/srv/jenkins/workspace/infra`. Cari file yang namanya mengandung `tfstate`." |
| 3 | "`terraform plan` hanya menampilkan `(sensitive value)`. File apa yang menyimpan nilai asli state Terraform?" |
| 4 | "Ada dua file state: `terraform.tfstate` dan `.backup`. Lihat field `serial` — yang lebih besar adalah state aktif. Password lama di backup hanya pengalih perhatian." |
| 5 | "Baca JSON-nya dengan path lengkap/`cd` dulu, lalu cari field `password` atau output `db_master_password`. Bisa pakai `grep -iE 'password|master|secret' terraform.tfstate`." |
| 6 | "Bandingkan dengan port 8028 (patched): ke mana state pindah, bagaimana password DB dikelola, dan kenapa tidak ada lagi plaintext di agent?" |

### Lab 08

| Level | Hint |
| :---: | :--- |
| 1 | "Perhatikan alamat halaman: ada parameter `?page=home.html`. Coba ganti dengan nama file yang tidak ada, mis. `?page=test123.html`." |
| 2 | "Pesan `Warning: include(...): Failed to open stream` artinya isi parameter `page` langsung dipakai sebagai path file di `include()`." |
| 3 | "Kalau `include()` bisa membuka file apa pun yang bisa dibaca web server, file apa yang selalu ada di Linux untuk uji LFI? Coba `?page=/etc/passwd`." |
| 4 | "Sekarang cari file flag di root filesystem. Di target HackerDNA asli namanya `/flag.txt`; di lab lokal path absolut dipetakan ke `rootfs/`." |
| 5 | "Buka `http://127.0.0.1:8008/index.php?page=/flag.txt` atau pakai `curl`." |
| 6 | "Bandingkan dengan port 8018 (patched): kenapa `?page=/flag.txt`, `../rootfs/flag.txt`, dan `php://filter` ditolak? Apa bedanya dengan memblokir string `../` saja?" |

---

## Rubrik penilaian

| Komponen | Bobot | Indikator |
| :--- | :---: | :--- |
| Flag terkumpul | 40% | Lab 01: 1 flag · Lab 02: 1 flag · Lab 03: 2 flag · Lab 04: 2 flag (opsional) · Lab 05: 2 flag · Lab 06: 2 flag · Lab 07: 1 password DB (bukan flag UUID) · Lab 08: 1 flag |
| Writeup | 30% | Menjelaskan **akar masalah**, bukan hanya langkah |
| Analisis perbaikan | 20% | Menyebut fix yang benar (bukan blocklist) |
| Presentasi | 10% | Bisa menjelaskan rantai Lab 03 / Lab 04 / Lab 05 / Lab 06 / Lab 07 / Lab 08 tanpa membaca catatan |

**Bukan penilaian:** kecepatan menemukan flag pertama. Yang dinilai adalah
pemahaman setelah flag ketemu.

---

## Kesalahan peserta yang sering muncul

| Gejala | Penyebab | Koreksi |
| :--- | :--- | :--- |
| Payload tidak jalan | `#` tidak dipakai, sisa `\| md5sum` error | Tambahkan `#` |
| `find` output tidak terbaca | stderr tidak dibuang | Tambahkan `2>/dev/null` |
| Traversal 404 | Jumlah `../` kurang/lebih | Hitung kedalaman dari pesan error |
| Stop di flag user | Tidak menyisir semua tiket | Ingatkan: "ada 8 tiket" |
| Port 23 tidak terbuka di lokal | Lab lokal memakai port **8023** agar tanpa sudo | Arahkan ke `nmap -sV -p 8023 127.0.0.1` atau `telnet 127.0.0.1 8023` |
| Berhenti di flag user (Lab 05) | Mengira hanya ada satu flag | Ingatkan petunjuk `notes.txt` → `su root` → `find / ...` |
| `find /` penuh `Permission denied` | stderr tidak dibuang | Tambahkan `2>/dev/null` di akhir perintah |
| Bingung `su root` minta password siapa | `su` meminta password akun tujuan (root), beda dengan `sudo` | Jelaskan beda `su` vs `sudo` |
| SQLi Lab 06 tidak jalan | Memakai payload yang mengandung `--` / `union` (diblokir) atau lupa `OR '1'='1` | Pakai username `admin' OR '1'='1`, password `x` (tautologi) |
| `ssh: connect to port 22 refused` (Lab 06 lokal) | SSH simulasi sengaja di port 8022/8026, bukan 22 | Pakai `ssh ctf@127.0.0.1 -p 8022` |
| `cat /home/ctf/flag-user.txt` tidak ketemu | Flag user Alpwned ada di `/home/flag-user.txt` | Arahkan ke `/home/flag-user.txt` |
| `su pwnroot` gagal / `unknown user` | Entri terhapus script reset sebelum `su` selesai, atau password salah | Ulangi append UID 0 lalu langsung `su`; password akun baru `Pwn3d-Alpwned!`, bukan password SSH |
| Loop `while true ... &` tidak jalan di SSH simulasi | Shell simulator tidak mengeksekusi loop/background job | Cukup ulangi `echo ... >> /etc/passwd` + `su pwnroot` dengan cepat dalam jendela 7 detik |
| Hanya ganti password di kode | Menganggap obfuscation = keamanan | Tunjukkan fix sebenarnya (query berparameter, hash, key-based SSH, permission file) |
| `cat: terraform.tfstate.backup: No such file or directory` (Lab 07) | `cat` dijalankan dari `~`, bukan dari folder state | `cd /srv/jenkins/workspace/infra/terraform.tfstate.d/prod` atau pakai path absolut |
| Jawaban Lab 07 ditolak / salah | Mengambil password dari `terraform.tfstate.backup` (serial 41 = password lama) | Ambil dari `terraform.tfstate` (serial 42 = state aktif/live); cek field `serial` |
| `jq` atau `grep ... \| head` gagal di Lab 07 | Simulator hanya mendukung sebagian perintah dan tidak mendukung pipe | Pakai `grep -iE 'password|master|secret' terraform.tfstate` tanpa pipe, atau `cat` lalu baca JSON-nya |
| Mengira `(sensitive value)` membuat state aman | `sensitive` hanya masking tampilan `plan`/output | Jelaskan state Terraform tetap menyimpan nilai plaintext; perbaiki dengan remote backend terenkripsi + secret manager/RDS managed password |
| LFI Lab 08 hanya mencoba `/flag.txt` lalu bingung karena 404 | Di lab lokal `public/` adalah document root; `/flag.txt` bukan file di host | Gunakan `?page=/flag.txt` (dipetakan ke `rootfs/flag.txt`), atau `rootfs/flag.txt` lewat path traversal relatif dari `public/`; pastikan parameter ditulis di `index.php?page=...` |
| Payload Lab 08 `?page=/etc/passwd` hanya menampilkan 404 / halaman Home | URL diakses tanpa `/index.php?page=` atau server salah port | Buka `http://127.0.0.1:8008/index.php?page=/etc/passwd`; patched ada di port 8018 dan memang menolak dengan 404 |
| Mengira fix LFI cukup dengan menghapus string `../` | Blocklist mudah dilewati (path absolut, wrapper `php://filter`, encoding) | Tunjukkan allowlist halaman di `patched/public/index.php` — input user tidak pernah menjadi path file |

---

## Setelah sesi

Minta peserta menjawab satu pertanyaan tertulis:

> "Sebutkan satu kelemahan yang kamu temukan hari ini, dan jelaskan mengapa
> perbaikannya bukan sekadar menyaring karakter tertentu."

Jawaban ini menunjukkan apakah mereka paham konsep atau hanya hafal payload.
