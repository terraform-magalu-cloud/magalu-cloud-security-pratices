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

resource "mgc_network_public_ips_attach" "fail" {
  public_ip_id = "00000000-0000-0000-0000-000000000001"
  interface_id = "00000000-0000-0000-0000-000000000002"
}
