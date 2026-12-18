# Writeup — Lab 07: The value the plan would not print — Terraform State → Password DB Produksi

**Tingkat:** Mudah–Sedang · **Target lokal:** `ssh kofi@127.0.0.1 -p 8027`
(patched: `ssh kofi@127.0.0.1 -p 8028`) · **Host simulasi:** `build02` —
Jenkins agent Dunmere · **Workspace job:** `/srv/jenkins/workspace/infra` ·
**Modul:** CI/CD & Cloud/IaC Security, Secrets Management

> **Studi kasus:** CI Dunmere menyembunyikan password database di layar
> (`terraform plan` menampilkan `(sensitive value)`). Ternyata Terraform
> menyimpan nilai aslinya di **state file** yang tertinggal di agent Jenkins
> `build02`. Tujuannya: dapatkan **password master database produksi**.

Berbeda dari Lab 01–06, jawaban lab ini **bukan string `FLAG{...}`**, melainkan
password DB master produksi itu sendiri.

> **Mode pengerjaan lokal repo ini:** seluruh SSH, filesystem, akun `kofi`,
> dan file Terraform disimulasikan di Python + Paramiko. Tidak perlu sudo,
> tidak membuat akun Linux, dan tidak menyentuh Terraform/cloud/kredensial
> sungguhan.

---

## Peta serangan

```
[1] SSH ke build02 sebagai kofi (akses awal sudah diberikan)
        │  ssh kofi@127.0.0.1 -p 8027
        ▼
[2] Recon workspace Jenkins job infra
        │  /srv/jenkins/workspace/infra
        │  main.tf, console.log, terraform.tfstate.d/prod/
        ▼
[3] Console CI hanya menunjukkan (sensitive value)
        │  tetapi ada state lokal: terraform.tfstate & .backup
        ▼
[4] Bedakan state aktif vs backup
        │  serial 42 = aktif; serial 41 = backup (password lama)
        ▼
[5] Baca terraform.tfstate (JSON)
        │  grep -iE 'password|master|secret' terraform.tfstate
        │  atau jq / python
        ▼
[6] Ambil field password / output db_master_password
        └──► LIVE PRODUCTION DB MASTER PASSWORD
```

| Item | Lokasi / Nilai (lab lokal) |
| :--- | :--- |
| Host | `build02` (simulasi) |
| User SSH | `kofi` / `K0fi-Ag3nt-2026!` |
| Workspace job | `/srv/jenkins/workspace/infra` |
| State aktif | `/srv/jenkins/workspace/infra/terraform.tfstate.d/prod/terraform.tfstate` (serial **42**) |
| Backup | `/srv/jenkins/workspace/infra/terraform.tfstate.d/prod/terraform.tfstate.backup` (serial **41**) |
| Password live (jawaban) | `Pr0d-DB-M4st3r-7c4e1a92` |
| Password lama di backup | `Pr0d-DB-0ld-3f9b6d10` (pengalih perhatian) |
| Port vulnerable / patched | `8027` / `8028` |

---

## Tahap 1 — Masuk ke agent Jenkins `build02`

Lab mensimulasikan bahwa kamu sudah memiliki akses awal ke agent Jenkins
sebagai user `kofi` (misalnya dari kredensial tim atau sesi sebelumnya). Di lab
lokal:

```bash
ssh kofi@127.0.0.1 -p 8027
# Password: K0fi-Ag3nt-2026!
```

Prompt akan terlihat seperti transcript studi kasus:

```text
kofi@build02:~$
```

> Di target nyata, port SSH bisa 22 atau port kustom. Di lab lokal **wajib**
> `-p 8027` (patched: `-p 8028`) karena lab tidak menyentuh port 22 host-mu.
> Jika host key berubah setelah setup ulang, pakai
> `ssh-keygen -R '[127.0.0.1]:8027'` atau `-o StrictHostKeyChecking=no` untuk
> lab lokal.

Lakukan recon awal:

```bash
hostname
id
pwd
ls -la
cat ~/notes.txt
```

`notes.txt` memberi petunjuk bahwa job `infra` berjalan di
`/srv/jenkins/workspace/infra` dan plan output di CI selalu disamarkan.

---

## Tahap 2 — Recon workspace dan temukan state

```bash
ls -la /srv/jenkins/workspace/infra
cd /srv/jenkins/workspace/infra
ls -la terraform.tfstate.d/prod/
```

Hasil di lab:

```text
console.log  main.tf  terraform.tfstate.d
```

Isi `terraform.tfstate.d/prod/`:

```text
terraform.tfstate  terraform.tfstate.backup
```

Beberapa hal penting dari recon:

1. **`terraform.tfstate.d/<workspace>/`** menunjukkan Terraform memakai
   backend lokal dengan workspace `prod`.
2. Ada **dua** state file: state aktif dan `.backup`.
3. `console.log` adalah output CI. Baca untuk melihat apa yang "dilihat
   dunia":

   ```bash
   cd /srv/jenkins/workspace/infra
   cat console.log
   ```

   Di situ `terraform plan` menampilkan:

   ```text
   ~ password             = (sensitive value)
   ...
   ~ db_master_password = (sensitive value)
   ```

   CI tidak membocorkan password di layar. **Tetapi** `main.tf` menunjukkan
   password berasal dari `var.db_password` yang bertipe `sensitive = true`,
   dan Terraform tetap perlu menyimpan nilainya di state agar plan/apply
   berikutnya konsisten.

---

## Tahap 3 — Kesalahan kecil yang sering terjadi: salah direktori

Transkrip studi kasus menunjukkan kesalahan yang sangat umum:

```text
kofi@build02:~$ ls /srv/jenkins/workspace/infra/terraform.tfstate.d/prod/
terraform.tfstate  terraform.tfstate.backup
kofi@build02:~$ cat terraform.tfstate.backup
cat: terraform.tfstate.backup: No such file or directory
```

`ls` memakai **path absolut**, sedangkan `cat` memakai **path relatif**. Karena
shell masih di `~` (`/home/kofi`), `cat` mencari
`/home/kofi/terraform.tfstate.backup` yang memang tidak ada.

Perbaikannya: `cd` dulu atau selalu gunakan path absolut.

```bash
cd /srv/jenkins/workspace/infra/terraform.tfstate.d/prod
cat terraform.tfstate
```

atau:

```bash
cat /srv/jenkins/workspace/infra/terraform.tfstate.d/prod/terraform.tfstate
```

---

## Tahap 4 — Baca state Terraform (JSON) dan ambil password

File `terraform.tfstate` adalah JSON. Isinya (diringkas) seperti berikut:

```json
{
  "version": 4,
  "terraform_version": "1.9.8",
  "serial": 42,
  "lineage": "5d2f1a9c-7b3e-4c61-9e0a-2f6b8d4c1e77",
  "outputs": {
    "db_master_password": {
      "value": "Pr0d-DB-M4st3r-7c4e1a92",
      "type": "string",
      "sensitive": true
    }
  },
  "resources": [
    {
      "mode": "managed",
      "type": "aws_db_instance",
      "name": "prod",
      "instances": [
        {
          "attributes": {
            "identifier": "dunmere-prod-db",
            "engine": "postgres",
            "instance_class": "db.r6g.xlarge",
            "username": "dunmere_admin",
            "manage_master_user_password": false,
            "master_user_secret": [],
            "password": "Pr0d-DB-M4st3r-7c4e1a92"
          }
        }
      ]
    }
  ]
}
```

> Di lab lokal, state disimpan ringkas; di Terraform asli atribut resource
> bisa jauh lebih banyak. Prinsipnya sama: cari key `password` /
> `master_password` / output yang relevan.

### Cara cepat mengekstrak

```bash
grep -iE 'password|master|secret' terraform.tfstate
```

Contoh output lab:

```text
    "db_master_password": {
            "domain_auth_secret_arn": "",
            "manage_master_user_password": false,
            "master_user_secret": [],
            "master_user_secret_kms_key_id": null,
            "password": "Pr0d-DB-M4st3r-7c4e1a92",
```

Dengan `jq` (di luar simulator; `jq` tidak terpasang di shell simulasi):

```bash
jq '.resources[] | select(.type == "aws_db_instance") | .instances[0].attributes' terraform.tfstate
jq '.outputs.db_master_password' terraform.tfstate
```

Dengan Python:

```bash
python3 - <<'PY'
import json
d = json.load(open("terraform.tfstate"))
for r in d.get("resources", []):
    for i in r.get("instances", []):
        print(r["type"], r["name"], i["attributes"].get("password"))
print("output:", d.get("outputs", {}).get("db_master_password"))
PY
```

Jawaban lab lokal:

```text
Pr0d-DB-M4st3r-7c4e1a92
```

> **Catatan simulator:** shell Lab 07 mendukung `cat`, `ls`, `cd`, `grep`,
> `find`, `head`, `tail`, `echo`, dll., tetapi **tidak mendukung pipe `|`**.
> Jalankan `grep -iE 'password|master|secret' terraform.tfstate` langsung
> tanpa pipe. Di mesin Linux asli, `jq`, `python3`, dan pipe tersedia.

---

## Tahap 5 — Jangan terkecoh `.backup`: state aktif vs state lama

Di direktori yang sama ada `terraform.tfstate.backup`. Ini **bukan** state yang
dipakai untuk kondisi produksi saat ini; ia adalah salinan state sebelum
perubahan terakhir. Lihat field `serial`:

```bash
grep -E '"serial"|"password"' terraform.tfstate terraform.tfstate.backup
```

Contoh hasil:

```text
terraform.tfstate:        "serial": 42,
terraform.tfstate:            "password": "Pr0d-DB-M4st3r-7c4e1a92",
terraform.tfstate.backup: "serial": 41,
terraform.tfstate.backup:     "password": "Pr0d-DB-0ld-3f9b6d10",
```

- `serial` **42** di `terraform.tfstate` = state aktif → password live.
- `serial` **41** di `.backup` = state sebelumnya → password lama.

Di Terraform, `serial` naik setiap state ditulis. Waktu file (`ls -la`) juga
bisa membantu, tetapi `serial` lebih tegas. Tujuan challenge adalah password
**live production**, jadi ambil dari state aktif.

---

## Tahap 6 — Kenapa `(sensitive value)` tidak aman?

`terraform plan` menampilkan `(sensitive value)` karena variabel/output ditandai
`sensitive = true` atau provider menandai atribut sensitif. Itu **hanya
masking tampilan**. Nilai aslinya tetap dibutuhkan Terraform untuk melacak
resource, sehingga disimpan di state.

| Hal | Kenyataan |
| :--- | :--- |
| `terraform plan` menampilkan `(sensitive value)` | Hanya UI/console yang disamarkan |
| Jenkins menyamarkan password di log | Log aman, tetapi tidak mengubah state file |
| State file ada di agent | User yang bisa membaca workspace (mis. `kofi`) bisa membaca password |
| `sensitive = true` di variable | Bukan enkripsi; hanya metadata tampilan |
| Backend lokal | State tersimpan sebagai file biasa di disk agent |

Catatan: state Terraform **bisa** dienkripsi dengan backend remote yang
mendukung enkripsi, tetapi state lokal di workspace agent tidak terlindungi
dengan baik. Selain itu, bahkan backend terenkripsi tetap menyimpan nilai
sensitif di dalam state yang didekripsi — maka **secret tidak boleh dikelola
sebagai variabel biasa** kalau bisa dihindari.

---

## Perbaikan (versi patched — port 8028)

Versi patched adalah pembanding di `labs/07-terraform-state/patched/`.
Perbaikannya berlapis:

| Lapisan | Perbaikan |
| :--- | :--- |
| Backend state | Pindah dari backend lokal ke **S3 remote** dengan `encrypt = true`, `kms_key_id`, dan `dynamodb_table` untuk lock. State tidak lagi tertinggal di agent. |
| Password DB | Pakai **`manage_master_user_password = true`** (RDS mengelola password di Secrets Manager). State hanya menyimpan ARN secret (`master_user_secret`), bukan password plaintext. |
| Workspace agent | Pipeline menghapus `.terraform`, `terraform.tfstate`, dan `.backup` setelah selesai. |
| Akses state | Batasi di backend dengan **IAM/KMS** (bukan hanya `chmod` file); audit akses state. |
| Output | Output sensitif diganti menjadi ARN secret (`db_master_secret_arn`), bukan nilai password. |

Bandingkan langsung:

```bash
# vulnerable: state lokal berisi password
ssh kofi@127.0.0.1 -p 8027
cd /srv/jenkins/workspace/infra/terraform.tfstate.d/prod
grep -i password terraform.tfstate

# patched: tidak ada state lokal, main.tf memakai backend S3 + managed password
ssh kofi@127.0.0.1 -p 8028
ls -la /srv/jenkins/workspace/infra
cat /srv/jenkins/workspace/infra/main.tf
cat /srv/jenkins/workspace/infra/SECURITY.txt
find /srv/jenkins/workspace/infra -type f -name '*.tfstate*' 2>/dev/null
```

Hasil yang diharapkan di patched:

- `terraform.tfstate.d/` tidak ada.
- `find ... '*.tfstate*'` kosong.
- `main.tf` memuat `backend "s3"` + `encrypt = true` dan
  `manage_master_user_password = true`.
- `console.log` hanya menampilkan `(sensitive value)` / ARN, tanpa password.

---

## Implementasi lokal di repo ini

| Komponen | Lokasi |
| :--- | :--- |
| Engine SSH + shell simulasi | `labs/07-terraform-state/ssh_sim.py` |
| Host vulnerable (port 8027) | `labs/07-terraform-state/vulnerable/ssh_server.py` |
| Host patched (port 8028) | `labs/07-terraform-state/patched/ssh_server.py` |
| Menjalankan semua lab | `./setup.sh` |
| Mematikan semua lab | `./cleanup.sh` |
| Verifikasi otomatis Lab 07 | `python3 solution/solve_all.py 7` (18 cek) |

Yang disimulasikan di host vulnerable:

- SSH nyata (Paramiko) di `127.0.0.1:8027` dengan user `kofi` /
  `K0fi-Ag3nt-2026!`.
- Filesystem virtual kecil: `/home/kofi`, `/srv/jenkins/workspace/infra`,
  `/etc/hostname`, `/etc/os-release`, `/etc/passwd`, `/var/log/jenkins`.
- File state JSON asli (valid untuk `json.loads`) di
  `terraform.tfstate.d/prod/terraform.tfstate` dan `.backup`.
- Perintah shell yang didukung: `ls`, `cd`, `pwd`, `cat`, `find`, `grep`
  (opsi `-i`, `-E`, `-n`, `-v`, `-q`), `head`, `tail`, `echo`, `id`,
  `whoami`, `hostname`, `uname`, `clear`, `help`, `exit`. Pipe dan redirection
  tidak didukung di simulator.

Catatan keamanan:

- Lab **tidak** membuat akun OS, tidak menulis ke `/etc/passwd` host, dan
  tidak membutuhkan sudo.
- Lab **tidak** menjalankan Terraform atau menghubungi AWS/cloud.
- Host key SSH disimpan di `~/.cyber-ctf/lab07-ssh-host-key-*` agar
  `known_hosts` stabil setelah restart.
- Semua port hanya mengikat `127.0.0.1` (default).

---

## Hint bertahap untuk fasilitator

| Level | Hint |
| :---: | :--- |
| 1 | "Kamu sudah punya akses SSH ke agent `build02` sebagai `kofi`. Cek `hostname` dan baca `~/notes.txt`." |
| 2 | "Job `infra` ada di `/srv/jenkins/workspace/infra`. Cari file yang namanya mengandung `tfstate` di sana." |
| 3 | "`console.log` hanya menampilkan `(sensitive value)`. File apa yang menyimpan nilai asli state Terraform?" |
| 4 | "Perhatikan error `cat: terraform.tfstate.backup: No such file or directory` — kamu menjalankannya dari direktori mana? `cd` dulu atau pakai path absolut." |
| 5 | "Ada dua file state. Lihat `serial`: yang lebih besar adalah state aktif. Cari key `password` atau output `db_master_password`; bisa pakai `grep -iE 'password|master|secret' terraform.tfstate`." |
| 6 | "Buka versi patched di port 8028. Ke mana state pindah? Bagaimana password DB dikelola sekarang? Mengapa `find ... '*.tfstate*'` kosong?" |

---

## Pelajaran untuk lomba

1. **Masking bukan enkripsi.** `(sensitive value)` di `terraform plan` dan
   penyamaran log CI tidak melindungi nilai yang tersimpan di state.
2. **Cari state file di CI/CD.** Workspace Jenkins/GitLab runner sering
   meninggalkan `terraform.tfstate`, `.backup`, `.terraform/`, atau file plan.
3. **Bedakan state aktif dan backup.** `serial` yang lebih tinggi = state yang
   lebih baru; `.backup` bisa berisi password lama yang sudah dirotasi.
4. **Gunakan path absolut atau `cd` dulu.** Error `No such file or directory`
   sering hanya masalah working directory, bukan file hilang.
5. **Baca JSON dengan alat yang tepat.** `grep` cepat untuk menemukan key;
   `jq`/Python lebih rapi untuk parsing dan escaping.
6. **Perbaikan sejati:** remote backend terenkripsi + KMS + IAM, manajemen
   password oleh layanan (RDS `manage_master_user_password` / Secrets Manager),
   pembersihan workspace agent, dan rotasi kredensial jika state sempat bocor.
7. **Etika:** hanya baca state pada lab/target yang punya izin tertulis. State
   Terraform berisi seluruh konfigurasi dan sering memuat rahasia produksi.

---

## Referensi

- HashiCorp Terraform — State dan data sensitif:
  https://developer.hashicorp.com/terraform/language/state
- HashiCorp Terraform — `sensitive` bukan enkripsi:
  https://developer.hashicorp.com/terraform/language/manage-sensitive-data
- AWS RDS — Mengelola password master dengan Secrets Manager:
  https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/rds-secrets-manager.html
- AWS Secrets Manager:
  https://docs.aws.amazon.com/secretsmanager/latest/userguide/intro.html
- CWE-312: Cleartext Storage of Sensitive Information
- CWE-538: Insertion of Sensitive Information into Externally-Accessible File
- OWASP Top 10: A02 Cryptographic Failures / A01 Broken Access Control
