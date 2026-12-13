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

resource "mgc_container_registry_proxy_cache" "pass" {
  name          = "proxy-pass"
  provider_name = "docker-hub"
  url           = "https://registry-1.docker.io"
  description   = "Docker Hub proxy cache for production"
}
