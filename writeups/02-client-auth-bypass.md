# Writeup — Lab 02: Client-side Auth Bypass

**Tingkat:** Mudah · **Target:** `labs/02-client-auth-bypass/vulnerable/index.html` · **Modul:** Web Exploitation (Sesi 8)

---

## 1. Baca source-nya

Buka halaman, tekan `Ctrl+U` atau klik kanan → *View Page Source*.

Semua rahasia sudah terlihat:

```javascript
var CREDS = {
  user: '\x61\x64\x6d\x69\x6e',
  pass: '\x37\x66\x33\x61\x39\x63\x32\x65\x31\x62\x35\x64\x38\x66\x34\x61'
};

var FLAG_CODES = '53,54,98,57,101,100,101,56,45,56,...';
```

---

## 2. Decode — tidak perlu login sama sekali

`\x61\x64\x6d\x69\x6e` adalah escape hex. Decode:

```python
>>> bytes.fromhex('61646d696e').decode()
'admin'
>>> bytes.fromhex('37663361396332653162356438663461').decode()
'7f3a9c2e1b5d8f4a'
```

Flag disimpan sebagai kode ASCII desimal:

```python
>>> codes = '53,54,98,57,101,100,101,56,45,56,54,51,50,45,52,101,51,98,45,56,54,101,56,45,51,102,52,97,99,48,98,102,102,99,97,54'
>>> ''.join(chr(int(n)) for n in codes.split(','))
'56b9ede8-8632-4e3b-86e8-3f4ac0bffca6'
```

Selesai. Tidak perlu memasukkan kredensial.

---

## 3. Jalan alternatif: panggil fungsinya langsung

Kalau malas decode, buka DevTools → Console:

```javascript
retrieveFlag()
// "56b9ede8-8632-4e3b-86e8-3f4ac0bffca6"
```

Atau lewati validasi sama sekali:

```javascript
grantAccess()
```

Ini menunjukkan bahwa seluruh kontrol akses ada di browser — dan browser
sepenuhnya dikuasai pengguna.

---

## 4. Kredensial (untuk login normal)

| Field | Nilai |
| :--- | :--- |
| Username | `admin` |
| Password | `7f3a9c2e1b5d8f4a` |

---

## 5. Perbaikan

Versi patched ada di [`../labs/02-client-auth-bypass/patched/server.py`](../labs/02-client-auth-bypass/patched/server.py):

| Sebelum | Sesudah |
| :--- | :--- |
| Kredensial di JS | Kredensial hanya di server |
| Flag di JS | Flag hanya dikirim setelah sesi valid |
| Validasi di browser | Validasi di server, `hmac.compare_digest` |
| Tidak ada sesi | Session cookie `HttpOnly`, `SameSite=Lax` |
| Obfuscation hex | Tidak relevan lagi — tidak ada rahasia di client |

Uji: kirim payload yang sama ke versi patched. Tidak ada `CREDS` maupun
`FLAG_CODES` di HTML, dan `/dashboard` mengembalikan **403** tanpa sesi valid.

---

## Pelajaran untuk lomba

1. **Obfuscation bukan enkripsi.** Escape hex bisa di-decode dalam hitungan detik.
2. **Client-side validation bukan keamanan.** Attacker punya source code lengkap.
3. **Flag/secret di client = sudah bocor.** Tidak perlu diakali, cukup dibaca.
4. Perbaikan bukan "buat obfuscation lebih rumit" — tapi **pindahkan rahasia ke server**.
