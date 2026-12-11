# Pemetaan Lab ke Sesi Pelatihan

| Sesi | Modul | Lab yang dipakai |
| :---: | :--- | :--- |
| 8 | Web Exploitation — inspeksi klien, broken access control | Lab 02 (auth bypass), Lab 03 tahap 1 (IDOR) |
| 9 | Web Exploitation — SQLi, XSS, command injection | Lab 01 (command injection) |
| 10 | Web Exploitation — traversal, LFI, upload | Lab 03 tahap 3 (path traversal) |
| 14 | Mock exam terpadu | Ketiga lab, versi vulnerable, berbatas waktu |
| 15 | Evaluasi akhir | Bandingkan vulnerable vs patched, diskusi fix |

Lab 03 sengaja dipakai di dua sesi (8 dan 10) karena merupakan rantai —
tahap 1 diajarkan bersama broken access control, tahap 3 bersama traversal.

---

## Prasyarat

| Lab | Kebutuhan |
| :---: | :--- |
| 01 | PHP 7.4+ CLI |
| 02 | Browser apa pun (vulnerable) · Python 3.8+ (patched) |
| 03 | Python 3.8+ (stdlib saja, tanpa dependensi) |

Tidak ada `pip install`, tidak ada Docker. Semua jalan dengan yang sudah ada
di VM Kali peserta.
