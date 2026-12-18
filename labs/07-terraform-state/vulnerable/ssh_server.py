#!/usr/bin/env python3
"""LAB 07 — The value the plan would not print (VULNERABLE, SSH)

Tiruan agent Jenkins Dunmere `build02`. Peserta diasumsikan sudah punya akses
awal shell sebagai user `kofi`:

    ssh kofi@127.0.0.1 -p 8027     (password: K0fi-Ag3nt-2026!)

Skenario:
  - Job Jenkins `infra` berjalan di /srv/jenkins/workspace/infra.
  - `terraform plan` di console CI menyamarkan password DB menjadi
    `(sensitive value)`.
  - Tetapi Terraform menyimpan state lokal di
    /srv/jenkins/workspace/infra/terraform.tfstate.d/prod/.
  - terraform.tfstate berisi MASTER PASSWORD DB PRODUKSI dalam plaintext.
  - terraform.tfstate.backup berisi password versi lama (pengalih perhatian).

Seluruh filesystem, akun, dan state disimulasikan di memori Python + Paramiko:
tidak membuat akun OS, tidak menyentuh file host, dan tidak butuh sudo.

Jalankan: python3 ssh_server.py   (port 8027)
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ssh_sim import serve  # noqa: E402

BIND = os.environ.get("LAB07_BIND", "127.0.0.1")
PORT = int(os.environ.get("LAB07_PORT", "8027"))
HOST_KEY_PATH = os.environ.get(
    "LAB07_HOST_KEY", os.path.expanduser("~/.cyber-ctf/lab07-ssh-host-key-vuln")
)

HOSTNAME = "build02"
SSH_USER = "kofi"
SSH_PASS = "K0fi-Ag3nt-2026!"

LIVE_DB_PASSWORD = "Pr0d-DB-M4st3r-7c4e1a92"
OLD_DB_PASSWORD = "Pr0d-DB-0ld-3f9b6d10"

WORKSPACE = "/srv/jenkins/workspace/infra"
STATE_DIR = WORKSPACE + "/terraform.tfstate.d/prod"


def state_doc(serial, password, endpoint):
    return {
        "version": 4,
        "terraform_version": "1.9.8",
        "serial": serial,
        "lineage": "5d2f1a9c-7b3e-4c61-9e0a-2f6b8d4c1e77",
        "outputs": {
            "db_endpoint": {
                "value": endpoint,
                "type": "string",
            },
            "db_master_password": {
                "value": password,
                "type": "string",
                "sensitive": True,
            },
        },
        "resources": [
            {
                "mode": "managed",
                "type": "aws_db_instance",
                "name": "prod",
                "provider": 'provider["registry.terraform.io/hashicorp/aws"]',
                "instances": [
                    {
                        "schema_version": 0,
                        "attributes": {
                            "address": endpoint,
                            "allocated_storage": 200,
                            "backup_retention_period": 14,
                            "domain_auth_secret_arn": "",
                            "engine": "postgres",
                            "engine_version": "16.3",
                            "identifier": "dunmere-prod-db",
                            "instance_class": "db.r6g.xlarge",
                            "manage_master_user_password": False,
                            "master_user_secret": [],
                            "master_user_secret_kms_key_id": None,
                            "multi_az": True,
                            "password": password,
                            "port": 5432,
                            "publicly_accessible": False,
                            "storage_encrypted": True,
                            "username": "dunmere_admin",
                        },
                        "sensitive_attributes": [],
                    }
                ],
            }
        ],
    }


ENDPOINT = "dunmere-prod-db.c8xk2p9q.eu-west-1.rds.amazonaws.com"

MAIN_TF = """terraform {
  backend "local" {}
}

provider "aws" {
  region = "eu-west-1"
}

variable "db_password" {
  description = "Master password database produksi Dunmere"
  type        = string
  sensitive   = true
}

resource "aws_db_instance" "prod" {
  identifier              = "dunmere-prod-db"
  engine                  = "postgres"
  engine_version          = "16.3"
  instance_class          = "db.r6g.xlarge"
  allocated_storage       = 200
  storage_encrypted       = true
  multi_az                = true
  publicly_accessible     = false
  username                = "dunmere_admin"
  password                = var.db_password
  backup_retention_period = 14
}

output "db_master_password" {
  value     = var.db_password
  sensitive = true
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
        id                   = "dunmere-prod-db"
        identifier           = "dunmere-prod-db"
        engine               = "postgres"
        instance_class       = "db.r6g.xlarge"
        username             = "dunmere_admin"
      ~ password             = (sensitive value)
        port                 = 5432
        # (147 unchanged attributes hidden)
    }

Changes to Outputs:
  ~ db_master_password = (sensitive value)

Note: You didn't use the -out option to save this plan, so Terraform can't
guarantee to take exactly these actions if you run "terraform apply" now.
[Pipeline] }
[Pipeline] // node
Finished: SUCCESS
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
    WORKSPACE + "/terraform.tfstate.d": {"owner": "kofi", "mode": 0o755},
    STATE_DIR: {"owner": "kofi", "mode": 0o755},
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
            "build02 — Jenkins agent Dunmere (lab).\n"
            "Job infra berjalan di /srv/jenkins/workspace/infra.\n"
            "Plan output di CI selalu disamarkan: (sensitive value).\n"
            "Rahasia tidak boleh ikut tersimpan di workspace agent.\n"
        ),
    },
    "/home/kofi/.bash_history": {
        "owner": "kofi", "mode": 0o600,
        "content": (
            "cd /srv/jenkins/workspace/infra\n"
            "terraform plan -no-color | tee console.log\n"
            "ls /srv/jenkins/workspace/infra/terraform.tfstate.d/prod/\n"
            "cat terraform.tfstate.backup\n"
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
    STATE_DIR + "/terraform.tfstate": {
        "owner": "kofi", "mode": 0o644,
        "content": json.dumps(
            state_doc(42, LIVE_DB_PASSWORD, ENDPOINT), indent=2
        ) + "\n",
    },
    STATE_DIR + "/terraform.tfstate.backup": {
        "owner": "kofi", "mode": 0o644,
        "content": json.dumps(
            state_doc(41, OLD_DB_PASSWORD, ENDPOINT), indent=2
        ) + "\n",
    },
    "/var/log/jenkins/infra-build.log": {
        "owner": "root", "mode": 0o644,
        "content": (
            "[INFO] build02: job infra selesai; local state tertinggal di "
            "/srv/jenkins/workspace/infra/terraform.tfstate.d/prod/\n"
        ),
    },
}

WELCOME = (
    "Welcome to Ubuntu 22.04.5 LTS (GNU/Linux 5.15.0-124-generic x86_64)\n"
    "LAB 07 vulnerable — Jenkins agent build02 (Dunmere)\n"
    "Ketik 'help' untuk daftar perintah simulasi.\n\n"
)

if __name__ == "__main__":
    serve(
        bind=BIND, port=PORT, hostname=HOSTNAME,
        ssh_user=SSH_USER, ssh_pass=SSH_PASS,
        host_key_path=HOST_KEY_PATH, dirs=DIRS, files=FILES,
        welcome=WELCOME, label="LAB 07 vulnerable SSH",
    )
