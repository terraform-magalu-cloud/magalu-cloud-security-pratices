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

resource "mgc_network_subnetpools" "pass" {
  name        = "pool-pass"
  description = "Primary production subnet pool"
  cidr        = "10.10.0.0/16"
}
