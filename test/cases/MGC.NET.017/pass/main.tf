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

resource "mgc_network_nat_gateway" "pass" {
  name              = "nat-pass"
  description       = "NAT Gateway for private application subnets"
  vpc_id            = "00000000-0000-0000-0000-000000000001"
  availability_zone = "br-ne1-a"
}
