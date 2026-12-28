terraform {
  required_providers {
    mgc = {
      source  = "MagaluCloud/mgc"
      version = ">= 0.39.0" # Use a versão relevante
    }
  }
}

provider "mgc" {
  api_key = var.api_key
  region  = var.region
}

variable "api_key" {
  description = "API Key para autenticação no Magalu Cloud"
  type        = string
  default     = ""
}

variable "region" {
  description = "Região do Magalu Cloud"
  type        = string
  default     = ""
}

resource "mgc_network_vpcs_interfaces" "iface_fail" {
  name   = "iface-fail"
  vpc_id = "vpc-123"
  # subnet_ids is missing # FAIL
}
