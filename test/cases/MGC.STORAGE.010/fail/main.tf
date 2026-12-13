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

resource "mgc_block_storage_volumes" "fail" {
  name      = "vol-no-backup"
  size      = 20
  type      = "cloud_nvme1k"
  encrypted = true
}
