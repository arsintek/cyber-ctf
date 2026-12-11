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

---

## Rubrik penilaian

| Komponen | Bobot | Indikator |
| :--- | :---: | :--- |
| Flag terkumpul | 40% | Lab 01: 1 flag · Lab 02: 1 flag · Lab 03: 2 flag |
| Writeup | 30% | Menjelaskan **akar masalah**, bukan hanya langkah |
| Analisis perbaikan | 20% | Menyebut fix yang benar (bukan blocklist) |
| Presentasi | 10% | Bisa menjelaskan rantai Lab 03 tanpa membaca catatan |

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
| Hanya ganti password di kode | Menganggap obfuscation = keamanan | Tunjukkan fix sebenarnya |

---

## Setelah sesi

Minta peserta menjawab satu pertanyaan tertulis:

> "Sebutkan satu kelemahan yang kamu temukan hari ini, dan jelaskan mengapa
> perbaikannya bukan sekadar menyaring karakter tertentu."

Jawaban ini menunjukkan apakah mereka paham konsep atau hanya hafal payload.
