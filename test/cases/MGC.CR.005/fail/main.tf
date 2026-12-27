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
  default = "00000000-0000-0000-0000-000000000000"
}

variable "region" {
  type    = string
  default = "br-ne1"
}

resource "mgc_container_registry_user" "fail" {
  username = "static-ci-user"
}
