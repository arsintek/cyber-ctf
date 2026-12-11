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

var FLAG_CODES = '102,52,97,52,100,101,97,56,45,...';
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
>>> codes = '102,52,97,52,100,101,97,56,45,99,51,100,53,45,52,100,48,55,45,56,50,52,100,45,50,52,97,97,50,97,48,100,102,56,101,101'
>>> ''.join(chr(int(n)) for n in codes.split(','))
'FLAG{client_side_auth_is_not_auth_f4a4dea8}'
```

Selesai. Tidak perlu memasukkan kredensial.

---

## 3. Jalan alternatif: panggil fungsinya langsung

Kalau malas decode, buka DevTools → Console:

```javascript
retrieveFlag()
// "FLAG{client_side_auth_is_not_auth_f4a4dea8}"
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
