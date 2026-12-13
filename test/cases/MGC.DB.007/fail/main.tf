terraform {
  required_providers {
    mgc = {
      source  = "MagaluCloud/mgc"
      version = ">= 0.56.0"
    }
  }
}

provider "mgc" {
  api_key = var.api_key
  region  = var.region
}

variable "api_key" {
  type    = string
  default = ""
}

variable "region" {
  type    = string
  default = "br-ne1"
}

resource "mgc_dbaas_instances" "fail" {
  name                  = "db-fail"
  instance_type         = "cloud-dbaas-gp1.small"
  volume_size           = 10
  engine_name           = "mysql"
  engine_version        = "8.0"
  user                  = "adminuser"
  password              = "StrongPassword123!"
  backup_retention_days = 7
}
