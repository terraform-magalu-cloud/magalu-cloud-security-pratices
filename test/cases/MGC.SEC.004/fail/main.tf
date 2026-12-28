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

resource "mgc_virtual_machine_instances" "fail" {
  name         = "vm-secret-userdata"
  machine_type = "BV1-1-40"
  image        = "cloud-ubuntu-24.04 LTS"
  ssh_key_name = "my-key"
  user_data    = base64encode("#!/bin/bash\nexport API_KEY=SuperSecretToken12345\n")
}
