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

---

## Rubrik penilaian

| Komponen | Bobot | Indikator |
| :--- | :---: | :--- |
| Flag terkumpul | 40% | Lab 01: 1 flag · Lab 02: 1 flag · Lab 03: 2 flag · Lab 04: 2 flag (opsional) · Lab 05: 2 flag |
| Writeup | 30% | Menjelaskan **akar masalah**, bukan hanya langkah |
| Analisis perbaikan | 20% | Menyebut fix yang benar (bukan blocklist) |
| Presentasi | 10% | Bisa menjelaskan rantai Lab 03 / Lab 04 / Lab 05 tanpa membaca catatan |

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
| Hanya ganti password di kode | Menganggap obfuscation = keamanan | Tunjukkan fix sebenarnya |

---

## Setelah sesi

Minta peserta menjawab satu pertanyaan tertulis:

> "Sebutkan satu kelemahan yang kamu temukan hari ini, dan jelaskan mengapa
> perbaikannya bukan sekadar menyaring karakter tertentu."

Jawaban ini menunjukkan apakah mereka paham konsep atau hanya hafal payload.
