#!/usr/bin/env python3
"""LAB 07 — The value the plan would not print (PATCHED, SSH)

Versi yang sudah diperbaiki. Bandingkan dengan vulnerable/ssh_server.py:

  FIX 1  State tidak disimpan lokal di agent Jenkins. State dipindah ke
         backend remote S3 yang terenkripsi KMS + lock DynamoDB.
  FIX 2  Password DB tidak lagi dikelola sebagai variabel Terraform.
         RDS membuat & menyimpan password di Secrets Manager
         (`manage_master_user_password = true`), state hanya menyimpan ARN.
  FIX 3  Workspace job dibersihkan setelah pipeline; tidak ada
         terraform.tfstate / terraform.tfstate.backup yang tertinggal.
  FIX 4  Akses state dibatasi di backend (IAM/KMS), bukan hanya permission file.

Tidak ada password plaintext di file mana pun yang bisa dibaca user `kofi`.

Jalankan: python3 ssh_server.py   (port 8028)
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ssh_sim import serve  # noqa: E402

BIND = os.environ.get("LAB07_BIND", "127.0.0.1")
PORT = int(os.environ.get("LAB07_PORT", "8028"))
HOST_KEY_PATH = os.environ.get(
    "LAB07_HOST_KEY", os.path.expanduser("~/.cyber-ctf/lab07-ssh-host-key-patched")
)

HOSTNAME = "build02"
SSH_USER = "kofi"
SSH_PASS = "K0fi-Ag3nt-2026!"

WORKSPACE = "/srv/jenkins/workspace/infra"

MAIN_TF = """terraform {
  backend "s3" {
    bucket         = "dunmere-tfstate-prod"
    key            = "infra/prod/terraform.tfstate"
    region         = "eu-west-1"
    encrypt        = true
    kms_key_id     = "arn:aws:kms:eu-west-1:482901736451:key/9a1c2f6b-3d7e-4b8a-a1c4-72f0b6d9e310"
    dynamodb_table = "dunmere-tfstate-lock"
  }
}

provider "aws" {
  region = "eu-west-1"
}

resource "aws_db_instance" "prod" {
  identifier                    = "dunmere-prod-db"
  engine                        = "postgres"
  engine_version                = "16.3"
  instance_class                = "db.r6g.xlarge"
  allocated_storage             = 200
  storage_encrypted             = true
  multi_az                      = true
  publicly_accessible           = false
  username                      = "dunmere_admin"
  manage_master_user_password   = true
  master_user_secret_kms_key_id = "arn:aws:kms:eu-west-1:482901736451:key/3f9b6d10-8e2a-4f6c-9b7d-1c5e3a2f4d6b"
  backup_retention_period       = 14
}

output "db_master_secret_arn" {
  value       = aws_db_instance.prod.master_user_secret[0].secret_arn
  description = "ARN Secrets Manager untuk password master DB (dikelola RDS)"
  sensitive   = true
}
"""

CONSOLE_LOG = """Started by user dunmere-admin
[Pipeline] node
Running on build02 in /srv/jenkins/workspace/infra
[Pipeline] sh
+ terraform init -input=false -no-color
Initializing the backend...
Initializing provider plugins...
Terraform has been successfully initialized!
[Pipeline] sh
+ terraform plan -input=false -no-color
aws_db_instance.prod: Refreshing state... [id=dunmere-prod-db]

Terraform used the selected providers to generate the following execution plan.
Resource actions are indicated with the following symbols:
  ~ update in-place

Terraform will perform the following actions:

  # aws_db_instance.prod will be updated in-place
  ~ resource "aws_db_instance" "prod" {
        id                          = "dunmere-prod-db"
        identifier                  = "dunmere-prod-db"
        engine                      = "postgres"
        instance_class              = "db.r6g.xlarge"
        username                    = "dunmere_admin"
      ~ manage_master_user_password = false -> true
        # (148 unchanged attributes hidden)
    }

Changes to Outputs:
  + db_master_secret_arn = (sensitive value)

Note: You didn't use the -out option to save this plan, so Terraform can't
guarantee to take exactly these actions if you run "terraform apply" now.
[Pipeline] sh
+ rm -rf .terraform terraform.tfstate terraform.tfstate.backup
[Pipeline] }
[Pipeline] // node
Finished: SUCCESS
"""

SECURITY_TXT = """Perbaikan Lab 07 — The value the plan would not print

1. State TIDAK lagi disimpan lokal di agent Jenkins. Backend remote S3
   (encrypt = true, kms_key_id, dynamodb_table lock) memegang state.
2. Password master DB dikelola oleh RDS lewat Secrets Manager
   (manage_master_user_password = true). Terraform state hanya menyimpan
   ARN secret, bukan password.
3. Workspace dibersihkan setelah job selesai; backup state lokal dihapus.
4. Akses ke state dibatasi di backend dengan IAM/KMS, bukan hanya chmod.
5. `terraform plan` tetap menampilkan (sensitive value), tetapi sekarang
   nilai aslinya juga tidak ada di state lokal agent.
"""

DIRS = {
    "/": {"owner": "root", "mode": 0o755},
    "/bin": {"owner": "root", "mode": 0o755},
    "/etc": {"owner": "root", "mode": 0o755},
    "/home": {"owner": "root", "mode": 0o755},
    "/home/kofi": {"owner": "kofi", "mode": 0o750},
    "/root": {"owner": "root", "mode": 0o700},
    "/srv": {"owner": "root", "mode": 0o755},
    "/srv/jenkins": {"owner": "root", "mode": 0o755},
    "/srv/jenkins/workspace": {"owner": "root", "mode": 0o755},
    WORKSPACE: {"owner": "kofi", "mode": 0o755},
    "/tmp": {"owner": "root", "mode": 0o1777},
    "/usr": {"owner": "root", "mode": 0o755},
    "/usr/bin": {"owner": "root", "mode": 0o755},
    "/var": {"owner": "root", "mode": 0o755},
    "/var/log": {"owner": "root", "mode": 0o755},
    "/var/log/jenkins": {"owner": "root", "mode": 0o755},
}

FILES = {
    "/home/kofi/notes.txt": {
        "owner": "kofi", "mode": 0o644,
        "content": (
            "build02 — Jenkins agent Dunmere (lab, hardened).\n"
            "Job infra berjalan di /srv/jenkins/workspace/infra.\n"
            "State Terraform ada di backend remote terenkripsi, bukan di agent.\n"
            "Password DB dikelola RDS/Secrets Manager.\n"
        ),
    },
    "/etc/hostname": {"owner": "root", "mode": 0o644, "content": HOSTNAME + "\n"},
    "/etc/os-release": {
        "owner": "root", "mode": 0o644,
        "content": 'PRETTY_NAME="Ubuntu 22.04.5 LTS"\n',
    },
    "/etc/passwd": {
        "owner": "root", "mode": 0o644,
        "content": "root:x:0:0:root:/root:/bin/bash\n"
                   "kofi:x:1000:1000:Kofi (Jenkins agent):/home/kofi:/bin/bash\n",
    },
    WORKSPACE + "/main.tf": {
        "owner": "kofi", "mode": 0o644, "content": MAIN_TF,
    },
    WORKSPACE + "/console.log": {
        "owner": "root", "mode": 0o644, "content": CONSOLE_LOG,
    },
    WORKSPACE + "/SECURITY.txt": {
        "owner": "kofi", "mode": 0o644, "content": SECURITY_TXT,
    },
    "/var/log/jenkins/infra-build.log": {
        "owner": "root", "mode": 0o644,
        "content": (
            "[INFO] build02: job infra selesai; state remote di S3/KMS, "
            "tidak ada terraform.tfstate lokal di workspace.\n"
        ),
    },
}

WELCOME = (
    "Welcome to Ubuntu 22.04.5 LTS (GNU/Linux 5.15.0-124-generic x86_64)\n"
    "LAB 07 patched — Jenkins agent build02 (Dunmere, hardened)\n"
    "Ketik 'help' untuk daftar perintah simulasi.\n\n"
)

if __name__ == "__main__":
    serve(
        bind=BIND, port=PORT, hostname=HOSTNAME,
        ssh_user=SSH_USER, ssh_pass=SSH_PASS,
        host_key_path=HOST_KEY_PATH, dirs=DIRS, files=FILES,
        welcome=WELCOME, label="LAB 07 patched SSH",
    )
