# Lab CTF — Belajar Keamanan Siber dari Nol

Repositori ini berisi **3 latihan hacking** untuk pemula. Kamu tidak perlu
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
FLAG{command_injection_md5_e8ef8880}
```

Flag selalu diawali `FLAG{` dan diakhiri `}`.

---

## Yang perlu kamu siapkan

| Kebutuhan | Keterangan |
| :--- | :--- |
| **Komputer** | Linux (Kali/Ubuntu) — disarankan pakai Virtual Machine |
| **Terminal** | Aplikasi untuk mengetik perintah |
| **Browser** | Chrome atau Firefox |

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

## Tiga latihan, dari mudah ke sulit

Kerjakan **berurutan**. Lab 1 paling mudah, Lab 3 paling menantang.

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

## Bingung? Baca writeup

Kalau benar-benar macet, jawabannya ada di folder `writeups/`. Tapi
**coba sendiri dulu** — minimal 20 menit. Bertanya setelah berusaha itu
belajar; mencontek sebelum berusaha itu tidak.

| File | Isi |
| :--- | :--- |
| `writeups/01-command-injection.md` | Langkah Lab 01 |
| `writeups/02-client-auth-bypass.md` | Langkah Lab 02 |
| `writeups/03-idor-traversal.md` | Langkah Lab 03 |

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

Coba serang dengan cara yang sama. **Serangannya akan gagal.** Lalu buka
file kodenya dan bandingkan: apa yang diubah?

Di situlah kamu benar-benar belajar. Menemukan flag itu mudah; memahami
kenapa perbaikannya bekerja itu yang membuatmu jadi ahli.

---

## Perintah yang sering dipakai

```bash
./setup.sh              # nyalakan semua lab
./cleanup.sh            # matikan semua lab, bersihkan sisa
./cleanup.sh --keep-logs    # matikan, tapi simpan log untuk diperiksa
./cleanup.sh --purge        # matikan dan hapus semua jejak
./setup.sh --help           # lihat bantuan
```

Untuk memastikan semua lab berjalan benar:

```bash
python3 solution/solve_all.py
```

Kalau hasilnya `21/21 cek lolos`, berarti semuanya sehat.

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
│   └── 03-idor-traversal/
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
alur sesi 180 menit, hint bertahap (6 level per lab), rubrik penilaian, dan
daftar kesalahan yang sering dilakukan peserta.

Pemetaan lab ke sesi pelatihan: [`docs/rencana-sesi.md`](docs/rencana-sesi.md).
