# cyber-ctf — Lab Praktik LKS Cyber Security

Repositori lab CTF untuk pelatihan **LKS SMK Bidang Cyber Security**. Tiga lab
mandiri, masing-masing punya dua versi: **vulnerable** (untuk diserang) dan
**patched** (untuk dibandingkan setelah peserta menemukan flag).

Disusun oleh PT Arsindo Solusi Teknologi untuk Program Intensif 15 Sesi.

---

## Daftar Lab

| Lab | Topik | Modul / Sesi | Kesulitan | Port |
| :---: | :--- | :--- | :---: | :---: |
| [01](labs/01-command-injection/) | Command Injection via `echo` | Web Exploitation — Sesi 9 | Mudah | 8001 / 8011 |
| [02](labs/02-client-auth-bypass/) | Client-side auth bypass | Web Exploitation — Sesi 8 | Mudah | 8002 (patched) |
| [03](labs/03-idor-traversal/) | IDOR → credential leak → path traversal | Web Exploitation — Sesi 8 & 10 | Sedang | 8003 / 8013 |

Lab 03 adalah **rantai tiga kelemahan**: peserta harus menembus tahap 1 dulu
untuk mendapat kunci tahap 2, baru bisa mencapai flag root. Ini mengajarkan
bahwa eskalasi sering butuh beberapa bug kecil, bukan satu bug besar.

---

## Cara Menjalankan

Tidak perlu Docker. Semua lab berjalan dengan PHP CLI atau Python 3 stdlib.

```bash
# Lab 01 — Command Injection
cd labs/01-command-injection/vulnerable && php -S 0.0.0.0:8001 -t .
cd labs/01-command-injection/patched    && php -S 0.0.0.0:8011 -t .

# Lab 02 — Client auth bypass
cd labs/02-client-auth-bypass/vulnerable && php -S 0.0.0.0:8002 -t .
cd labs/02-client-auth-bypass/patched    && python3 server.py      # port 8002

# Lab 03 — IDOR + traversal
cd labs/03-idor-traversal/vulnerable && python3 app.py             # port 8003
cd labs/03-idor-traversal/patched    && python3 app.py             # port 8013
```

Buka di browser: `http://127.0.0.1:8001` dst.

**Peringatan:** jangan jalankan versi vulnerable di server publik. Semua lab
sengaja dibuat rentan. Gunakan `127.0.0.1` atau VM terisolasi.

---

## Kredensial Lab

| Lab | Akun |
| :---: | :--- |
| 02 | `admin` / `7f3a9c2e1b5d8f4a` |
| 03 | `guest` / `guest2026` · `admin` / `Cl3arD3sk_Adm1n_2026` |

---

## Struktur

```
labs/
  01-command-injection/
    vulnerable/   index.php + flag.txt
    patched/      index.php  (pakai hash(), tanpa shell)
  02-client-auth-bypass/
    vulnerable/   index.html  (kredensial & flag di JS)
    patched/      server.py   (validasi di server)
  03-idor-traversal/
    vulnerable/   app.py  (IDOR + cred leak + traversal)
    patched/      app.py  (3 fix, satu per tahap)
writeups/         panduan penyelesaian tiap lab
docs/             materi ajar + rubrik
solution/         solver otomatis (verifikasi lab)
```

---

## Untuk Fasilitator

Baca [`docs/panduan_fasilitator_ctf.md`](docs/panduan_fasilitator_ctf.md) —
berisi alur sesi, cara memberi hint bertahap, dan rubrik penilaian.

Untuk memverifikasi semua lab berjalan benar sebelum kelas:

```bash
python3 solution/solve_all.py
```

Skrip ini menyerang ketiga lab versi vulnerable, memastikan exploit berhasil,
lalu memastikan versi patched menolak serangan yang sama.

---

## Lisensi

Materi pelatihan internal. Jangan distribusikan ke luar program tanpa izin.
