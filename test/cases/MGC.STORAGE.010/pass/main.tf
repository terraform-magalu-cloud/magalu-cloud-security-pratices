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

resource "mgc_block_storage_volumes" "pass" {
  name      = "vol-with-backup"
  size      = 20
  type      = "cloud_nvme1k"
  encrypted = true
}

resource "mgc_block_storage_schedule_attach" "pass" {
  schedule_id = "00000000-0000-0000-0000-000000000001"
  volume_id   = mgc_block_storage_volumes.pass.id
}
